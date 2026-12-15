//! A host handed the prompt's lines one at a time by its embedder, which
//! owns the terminal and the line editing: the WASI build's (`web/`), whose
//! page has no stdin to block on. Each line runs as if typed at the
//! interactive prompt, and prints to stdout as the plain REPL does.

use std::sync::atomic::Ordering;

use crate::TargetSpec;
use crate::base::diagnostics::{print_error, print_notice};
use crate::base::error::Result;
use crate::base::output::{drop_leading_blank_lines, log_input_line, separate_prompt};
use crate::hosts::repl::{DispatchContext, Flow, ReplState, ReplStore, open_session};
use crate::session::Session;

/// A session and the REPL state its lines run in, between lines.
pub struct LineRepl {
    session: Session,
    /// Taken while a line runs; always present between calls.
    store: Option<ReplStore>,
}

impl LineRepl {
    /// Open `spec`, printing the session's progress lines as they come,
    /// then the warnings the attach raised (unreadable PRCB contexts, a
    /// corrupt triage signature), as the CLI does before its first prompt.
    pub fn open(spec: &TargetSpec) -> Result<Self> {
        let mut session = open_session(spec, &mut |line| outln!("{line}"))?;
        for notice in session.take_notices() {
            print_notice(&notice);
        }
        let store = ReplStore::new(&session, DispatchContext::Interactive);
        Ok(Self {
            session,
            store: Some(store),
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
