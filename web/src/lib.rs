//! ntoseye's REPL as a WASI reactor (`wasm32-wasip1`), for the browser
//! example in `www/`. The page owns the terminal: it puts the dump in the
//! module's filesystem, opens it with [`ntoseye_open`], and hands each line
//! typed to [`ntoseye_exec`]. Commands print to stdout, as at the plain
//! prompt. Symbol downloads go through the page (see [`fetch`]).
//!
//! Every export runs to completion on the caller's thread: WASI starts no
//! threads, so symbol fetches block the line that needs them.

#![cfg(target_os = "wasi")]

mod fetch;
mod interrupt;
mod progress;
mod repl;

use std::cell::RefCell;
use std::path::Path;

use ntoseye::base::diagnostics::print_error;
use ntoseye::hosts::repl::Suggestion;
use repl::LineRepl;

thread_local! {
    static REPL: RefCell<Option<LineRepl>> = const { RefCell::new(None) };
    /// The text the last [`ntoseye_prompt`] or [`ntoseye_complete`]
    /// returned, kept alive for the page to read.
    static REPLY: RefCell<String> = const { RefCell::new(String::new()) };
}

unsafe extern "C" {
    fn __wasm_call_ctors();
}

/// Runs the constructors (the command registry's `inventory` submissions),
/// for a module that exports no `_initialize`; the page calls it once, before
/// any other export, and only then. Referring to `__wasm_call_ctors` is also
/// what keeps the linker from wrapping every export in a constructor and
/// destructor run of its own.
///
/// It is not `_initialize` itself: from 1.100, rustc links wasi-libc's
/// `crt1-reactor.o` into a cdylib, which defines `_initialize` (running the
/// constructors), and a second definition fails the link. Before 1.100
/// nothing defines it, and the page calls this instead.
#[unsafe(no_mangle)]
pub extern "C" fn ntoseye_init() {
    // SAFETY: the linker's constructor list, run once, before any export.
    unsafe { __wasm_call_ctors() }
}

/// `len` bytes for the page to write an argument into; freed with
/// [`ntoseye_free`].
#[unsafe(no_mangle)]
pub extern "C" fn ntoseye_alloc(len: usize) -> *mut u8 {
    let mut buffer = Vec::<u8>::with_capacity(len);
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr
}

/// Free a buffer [`ntoseye_alloc`] returned.
///
/// # Safety
///
/// `ptr` and `len` are one [`ntoseye_alloc`]'s pointer and length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntoseye_free(ptr: *mut u8, len: usize) {
    // SAFETY: the caller hands back an allocation of `len` bytes' capacity.
    drop(unsafe { Vec::from_raw_parts(ptr, 0, len) });
}

/// Open the dump at `path` (in the module's filesystem), replacing any
/// session open: 0 when it opened, -1 when it did not (the reason printed).
///
/// # Safety
///
/// `path` is valid for `len` bytes of UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntoseye_open(path: *const u8, len: usize) -> i32 {
    // SAFETY: as the caller promises.
    let path = unsafe { text(path, len) };
    fetch::install();
    interrupt::install();
    progress::install();
    REPL.with_borrow_mut(|repl| {
        *repl = None;
        match LineRepl::open(Path::new(&path)) {
            Ok(opened) => {
                *repl = Some(opened);
                0
            }
            Err(error) => {
                print_error(error);
                -1
            }
        }
    })
}

/// Run one line at the prompt: 0 to go on, 1 when it quit (the session is
/// closed), -1 when no session is open.
///
/// # Safety
///
/// `line` is valid for `len` bytes of UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntoseye_exec(line: *const u8, len: usize) -> i32 {
    // SAFETY: as the caller promises.
    let line = unsafe { text(line, len) };
    REPL.with_borrow_mut(|repl| {
        let Some(open) = repl.as_mut() else {
            return -1;
        };
        if open.run_line(&line) {
            *repl = None;
            1
        } else {
            0
        }
    })
}

/// The prompt to show before the next line, UTF-8, its length stored at
/// `len`; valid until the next call that returns text. Empty when no
/// session is open.
///
/// # Safety
///
/// `len` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntoseye_prompt(len: *mut usize) -> *const u8 {
    let prompt = REPL.with_borrow_mut(|repl| repl.as_mut().map(LineRepl::prompt));
    // SAFETY: as the caller promises.
    unsafe { reply(prompt.unwrap_or_default(), len) }
}

/// ntoseye's version (the workspace's, which this crate shares), UTF-8, its
/// length stored at `len`; valid for as long as the module runs.
///
/// # Safety
///
/// `len` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntoseye_version(len: *mut usize) -> *const u8 {
    const VERSION: &str = env!("CARGO_PKG_VERSION");
    // SAFETY: as the caller promises.
    unsafe { *len = VERSION.len() };
    VERSION.as_ptr()
}

/// The completions for the word that ends at byte `cursor` of `line`, one
/// per line as `start\tend\tappend\tvalue\tdescription`: the byte range of
/// `line` the value replaces, and `1` in `append` when a space follows it.
/// UTF-8, its length stored at `out_len`; valid until the next call that
/// returns text. Empty when no session is open or `cursor` is not on a
/// character boundary of `line`.
///
/// # Safety
///
/// `line` is valid for `len` bytes of UTF-8, and `out_len` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntoseye_complete(
    line: *const u8,
    len: usize,
    cursor: usize,
    out_len: *mut usize,
) -> *const u8 {
    // SAFETY: as the caller promises.
    let line = unsafe { text(line, len) };
    let suggestions = REPL.with_borrow_mut(|repl| match repl.as_mut() {
        Some(open) if line.is_char_boundary(cursor) => open.complete(&line, cursor),
        _ => Vec::new(),
    });
    let rows: String = suggestions.iter().map(completion_row).collect();
    // SAFETY: as the caller promises.
    unsafe { reply(rows, out_len) }
}

/// One row of [`ntoseye_complete`]'s list, its fields free of the tabs and
/// line breaks that separate them.
fn completion_row(suggestion: &Suggestion) -> String {
    let field = |text: &str| text.replace(['\t', '\n', '\r'], " ");
    format!(
        "{}\t{}\t{}\t{}\t{}\n",
        suggestion.span.start,
        suggestion.span.end,
        u8::from(suggestion.append_whitespace),
        field(&suggestion.value),
        field(suggestion.description.as_deref().unwrap_or_default()),
    )
}

/// Keep `text` for the page and hand it its address, its length stored at
/// `len`.
///
/// # Safety
///
/// `len` is writable.
unsafe fn reply(text: String, len: *mut usize) -> *const u8 {
    REPLY.with_borrow_mut(|kept| {
        *kept = text;
        // SAFETY: as the caller promises.
        unsafe { *len = kept.len() };
        kept.as_ptr()
    })
}

/// # Safety
///
/// `ptr` is valid for `len` bytes.
unsafe fn text(ptr: *const u8, len: usize) -> String {
    // SAFETY: as the caller promises.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf8_lossy(bytes).into_owned()
}
