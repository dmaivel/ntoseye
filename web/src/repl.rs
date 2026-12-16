//! The prompt, handed its lines one at a time by the page, which owns the
//! terminal and the line editing and has no stdin to block on. Each line
//! runs as if typed at the interactive prompt, and prints to stdout as the
//! plain REPL does.

use std::path::Path;
use std::sync::atomic::Ordering;

use ntoseye::TargetSpec;
use ntoseye::base::diagnostics::{print_error, print_notice};
use ntoseye::base::error::Result;
use ntoseye::base::output::{drop_leading_blank_lines, log_input_line, separate_prompt, write_fmt};
use ntoseye::hosts::repl::{
    DispatchContext, Flow, MyCompleter, ReplState, ReplStore, Suggestion, TargetLoan, open_session,
    print_opening,
};
use ntoseye::hosts::ui::muted;
use ntoseye::session::Session;

use crate::progress;

/// A session and the REPL state its lines run in, between lines.
pub struct LineRepl {
    session: Session,
    /// Taken while a line runs; always present between calls.
    store: Option<ReplStore>,
}

impl LineRepl {
    /// Open the dump at `path` as the CLI opens one before its first
    /// prompt: a line naming it, the session's progress lines as they come,
    /// the warnings the attach raised (unreadable PRCB contexts, a corrupt
    /// triage signature), what the dump is and where it stopped, then a
    /// blank line before the prompt.
    pub fn open(path: &Path) -> Result<Self> {
        drop_leading_blank_lines();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let mib = std::fs::metadata(path).map_or(0.0, |meta| meta.len() as f64 / 1048576.0);
        write_fmt(format_args!(
            "{}\n",
            muted(&format!("opening {name} ({mib:.1} MiB)"))
        ));
        let spec = TargetSpec::Dump(path.to_owned());
        let mut session = open_session(&spec, &mut |line| write_fmt(format_args!("{line}\n")))?;
        for notice in session.take_notices() {
            print_notice(&notice);
        }
        print_opening(&mut session)?;
        let store = ReplStore::new(&session, DispatchContext::Interactive);
        let mut repl = Self {
            session,
            store: Some(store),
        };
        // As the native prompt does before its first line: the symbol and
        // type indexes, so the first Tab does not wait on them, and the
        // registers and variables, which commands then keep current.
        repl.with_state(|state| {
            state.caches.refresh_loaded_symbols(&state.ctx.target);
            state.caches.refresh_expression_context(&state.ctx.target);
        });
        separate_prompt();
        Ok(repl)
    }

    /// The completions for the word that ends at byte `pos` of `line`, as
    /// Tab at the native prompt offers them. A rebuild of the indexes
    /// (PDBs loaded since) shows no bar: the page's cursor is in the line.
    pub fn complete(&mut self, line: &str, pos: usize) -> Vec<Suggestion> {
        self.with_state(|state| {
            let mut completer = MyCompleter {
                caches: state.caches.clone(),
                target: TargetLoan::default(),
            };
            let loan = completer.target.clone();
            progress::quietly(|| loan.lend(&state.ctx.target, || completer.complete(line, pos)))
        })
    }

    /// The prompt to show before the next line, `ntoseye>` or `0: kd>`:
    /// what the plain REPL prints.
    pub fn prompt(&mut self) -> String {
        self.with_state(|state| state.plain_prompt())
    }

    /// Run `line` as if typed at the prompt; `true` when it quits (`q`).
    /// A command's failure is printed, as at the prompt, and the session
    /// goes on.
    pub fn run_line(&mut self, line: &str) -> bool {
        let line = line.trim();
        if line.is_empty() {
            drop_leading_blank_lines();
            return false;
        }
        let flow = self.with_state(|state| {
            log_input_line(line);
            drop_leading_blank_lines();
            state.line = line.to_string();
            state.ctx.target.interrupt.store(false, Ordering::SeqCst);
            state.dispatch_line(line)
        });
        let quit = match flow {
            Ok(flow) => flow == Flow::Quit,
            Err(error) => {
                print_error(error);
                false
            }
        };
        separate_prompt();
        quit
    }

    fn with_state<T>(&mut self, f: impl FnOnce(&mut ReplState<'_>) -> T) -> T {
        let store = self
            .store
            .take()
            .expect("the REPL state is put back after every line");
        let mut state = ReplState::attach(&mut self.session, store);
        let result = f(&mut state);
        self.store = Some(state.detach());
        result
    }
}
