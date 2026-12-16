//! Progress bars drawn for the page's terminal. indicatif sizes a bar's
//! line from the terminal's width, which WASI cannot tell it (it assumes 79
//! columns): a wider line, which the page's terminal shows on one row, is
//! counted as two, and clearing it erased the line above. Each bar ntoseye
//! shows (`output::set_progress_hook`) draws instead to a terminal whose
//! width the page reports, but for downloads, which the fetcher draws
//! itself (see [`crate::fetch`]).

use std::cell::Cell;
use std::io::{self, Write};

use indicatif::{ProgressDrawTarget, ProgressStyle, TermLike, WeakProgressBar};
use ntoseye::base::output;

use crate::fetch;

#[link(wasm_import_module = "ntoseye_host")]
unsafe extern "C" {
    /// The page's terminal width, in columns.
    fn term_columns() -> u32;
}

/// How often a bar may redraw, per second.
const REFRESH_HZ: u8 = 10;

thread_local! {
    /// Set while a completion runs: the page's cursor sits in the line being
    /// edited, which a bar would draw over.
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` with ntoseye's bars left hidden.
pub fn quietly<T>(f: impl FnOnce() -> T) -> T {
    QUIET.set(true);
    let result = f();
    QUIET.set(false);
    result
}

/// Draw every bar ntoseye shows on the page's terminal.
pub fn install() {
    output::set_progress_hook(follow);
}

/// The page's terminal, for bars of the module's own.
pub fn page_target() -> ProgressDrawTarget {
    ProgressDrawTarget::term_like_with_hz(Box::new(PageTerm), REFRESH_HZ)
}

fn follow(bar: WeakProgressBar, label: &'static str) {
    if label == fetch::DOWNLOAD_LABEL || QUIET.get() {
        return;
    }
    let Some(bar) = bar.upgrade() else {
        return;
    };
    // Labeled as at the native prompt, until its task gives it a style. Set
    // while the bar is still hidden, so nothing is drawn before the task's
    // first update.
    if let Ok(style) = ProgressStyle::with_template("{prefix} [{wide_bar}] {pos}/{len}") {
        bar.set_style(style.progress_chars("#-"));
    }
    bar.set_prefix(label);
    bar.set_draw_target(page_target());
}

/// The page's terminal, through stderr, at the width it reports.
#[derive(Debug)]
struct PageTerm;

impl PageTerm {
    fn write(&self, text: &str) -> io::Result<()> {
        io::stderr().write_all(text.as_bytes())
    }
}

impl TermLike for PageTerm {
    fn width(&self) -> u16 {
        // SAFETY: an import that only returns a number.
        u16::try_from(unsafe { term_columns() }).unwrap_or(u16::MAX)
    }

    fn move_cursor_up(&self, n: usize) -> io::Result<()> {
        if n == 0 {
            Ok(())
        } else {
            self.write(&format!("\x1b[{n}A"))
        }
    }

    fn move_cursor_down(&self, n: usize) -> io::Result<()> {
        if n == 0 {
            Ok(())
        } else {
            self.write(&format!("\x1b[{n}B"))
        }
    }

    fn move_cursor_right(&self, n: usize) -> io::Result<()> {
        if n == 0 {
            Ok(())
        } else {
            self.write(&format!("\x1b[{n}C"))
        }
    }

    fn move_cursor_left(&self, n: usize) -> io::Result<()> {
        if n == 0 {
            Ok(())
        } else {
            self.write(&format!("\x1b[{n}D"))
        }
    }

    fn write_line(&self, line: &str) -> io::Result<()> {
        self.write(&format!("{line}\n"))
    }

    fn write_str(&self, text: &str) -> io::Result<()> {
        self.write(text)
    }

    fn clear_line(&self) -> io::Result<()> {
        self.write("\r\x1b[2K")
    }

    fn flush(&self) -> io::Result<()> {
        io::stderr().flush()
    }
}
