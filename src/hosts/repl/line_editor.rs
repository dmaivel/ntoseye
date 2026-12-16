use nu_ansi_term::Style;
use reedline::{
    Completer, Prompt, PromptEditMode, PromptHistorySearch, PromptHistorySearchStatus, Span,
    Suggestion,
};
use reedline::{Highlighter, StyledText};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use owo_colors::OwoColorize;
use std::borrow::Cow;

use crate::base::output;
use crate::hosts::repl::*;

/// The REPL prompt, WinDbg's `3: kd>`: the processor (or a user-mode dump's
/// thread) in the cyan identity accent, the backend muted. Rebuilt each
/// read_line so it tracks switches.
#[derive(Clone)]
pub struct CustomPrompt {
    pub left: String,
}
const DEFAULT_MULTILINE_INDICATOR: &str = "     ::: ";

impl CustomPrompt {
    /// The prompt for `thread`, as [`ReplState::prompt_thread`] names it,
    /// on `backend`.
    pub fn new(backend: &str, thread: &str) -> Self {
        let left = if thread.is_empty() {
            "ntoseye>".bright_black().to_string()
        } else {
            // WinDbg's `3: kd>`: the processor, then the backend.
            format!(
                "{}{}",
                thread.cyan(),
                format!(": {backend}>").bright_black()
            )
        };
        let left = if output::stdout_styled() {
            left
        } else {
            output::strip_ansi(&left)
        };
        CustomPrompt { left }
    }
}

impl Prompt for CustomPrompt {
    fn render_prompt_left(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.left)
    }

    fn render_prompt_right(&self) -> Cow<'_, str> {
        Cow::Owned("".into())
    }

    fn render_prompt_indicator(&self, _edit_mode: PromptEditMode) -> Cow<'_, str> {
        Cow::Owned(" ".to_string())
    }

    fn render_prompt_multiline_indicator(&self) -> Cow<'_, str> {
        Cow::Borrowed(DEFAULT_MULTILINE_INDICATOR)
    }

    fn render_prompt_history_search_indicator(
        &self,
        history_search: PromptHistorySearch,
    ) -> Cow<'_, str> {
        let prefix = match history_search.status {
            PromptHistorySearchStatus::Passing => "",
            PromptHistorySearchStatus::Failing => "failing ",
        };

        Cow::Owned(format!(
            "({}reverse-search: {}) ",
            prefix, history_search.term
        ))
    }
}

pub struct TrackingHighlighter {
    pub had_content: Arc<AtomicBool>,
}

impl Highlighter for TrackingHighlighter {
    fn highlight(&self, line: &str, _cursor: usize) -> StyledText {
        self.had_content.store(!line.is_empty(), Ordering::Relaxed);

        let mut styled = StyledText::new();
        styled.push((Style::new(), line.to_string()));
        styled
    }
}

/// reedline's completion menu, over [`MyCompleter`].
impl Completer for MyCompleter {
    fn complete(&mut self, line: &str, pos: usize) -> Vec<Suggestion> {
        // The inherent `complete`: a path finds it before the trait's.
        MyCompleter::complete(self, line, pos)
            .into_iter()
            .map(|suggestion| Suggestion {
                value: suggestion.value,
                description: suggestion.description,
                style: None,
                extra: None,
                span: Span::new(suggestion.span.start, suggestion.span.end),
                append_whitespace: suggestion.append_whitespace,
                match_indices: None,
                display_override: None,
            })
            .collect()
    }
}
