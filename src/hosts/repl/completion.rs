use std::collections::BTreeMap;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use crate::backend::dbg_backend::{DebugBackend, thread_label};
use crate::base::types::{Dtb, VirtAddr};
use crate::hosts::repl::{
    CommandStyle, CompletionSpec, ParsedCommand, command_registry, last_command_start,
    parse_command, split_command_list,
};
use crate::nt::breakpoints::BreakpointManager;
use crate::nt::expr::Expr;
use crate::nt::guest::ProcessInfo;
use crate::nt::layout::ParsedType;
use crate::nt::symbols::{SymbolIndex, SymbolStore};
use crate::nt::target::object::DriverObjectInfo;
use crate::nt::target::{Target, ThreadInfo};

const PROCESS_COMPLETION_LIMIT: usize = 4096;

/// [`ReplCaches::indexed_at`] of symbol and type indexes not built yet. The
/// store's load generation counts up from zero and never reaches it.
pub const NOT_INDEXED: u64 = u64::MAX;

/// The most symbols or types one completion search returns: past it the
/// completer stops looking, so a list this long may leave matches out.
pub(crate) const SEARCH_LIMIT: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionStrategy {
    None,
    Symbol,
    Expression,
    Type,
    Process,
    Thread,
    Vcpu,
    Breakpoint,
    Driver,
    Alias,
    /// A full registry key path, completed one key at a time.
    RegistryKey,
}

impl CompletionStrategy {
    pub fn from_kebab(s: &str) -> Option<Self> {
        Some(match s {
            "none" | "" => Self::None,
            "symbol" => Self::Symbol,
            "expression" => Self::Expression,
            "type" => Self::Type,
            "process" => Self::Process,
            "thread" => Self::Thread,
            "vcpu" => Self::Vcpu,
            "breakpoint" => Self::Breakpoint,
            "driver" => Self::Driver,
            "alias" => Self::Alias,
            "registry-key" => Self::RegistryKey,
            _ => return None,
        })
    }
}

/// Cached process info for completion (image name, PID).  The process command
/// accepts both forms, so completion deliberately keeps the image spelling
/// instead of reducing entries to numeric IDs.
pub type ProcessCache = Vec<(String, u64)>;

/// Cached execution-context IDs for completion
pub type VcpuCache = Vec<String>;

/// Cached Windows thread info for completion
pub type ThreadCache = Vec<ThreadInfo>;

/// Cached breakpoint info for completion (id, enabled, address, symbol)
pub type BreakpointCache = Vec<(u32, bool, VirtAddr, Option<String>)>;

/// Cached driver object info for completion
pub type DriverObjectCache = Vec<DriverObjectInfo>;

/// Cached expression variable name and display kind
pub type ExpressionVariableCache = Vec<(String, &'static str)>;

/// Cached (name, help, per-arg strategies) for script-registered commands
pub type UserCommandCache = Vec<(String, String, Vec<CompletionStrategy>)>;

/// Cached user alias definitions for completion
pub type AliasCache = Vec<(String, String)>;

/// Completion-facing state shared between the REPL loop (which rewrites the
/// caches as the target's state changes) and the tab completer. Every field is
/// a cheap-to-clone handle, so the loop and the completer each hold a clone.
#[derive(Clone)]
pub struct ReplCaches {
    pub symbols: Arc<RwLock<SymbolIndex>>,
    pub types: Arc<RwLock<SymbolIndex>>,
    pub symbol_store: Arc<SymbolStore>,
    pub dtb: Arc<RwLock<Dtb>>,
    pub processes: Arc<RwLock<ProcessCache>>,
    pub threads: Arc<RwLock<ThreadCache>>,
    pub vcpus: Arc<RwLock<VcpuCache>>,
    pub breakpoints: Arc<RwLock<BreakpointCache>>,
    pub drivers: Arc<RwLock<DriverObjectCache>>,
    pub registers: Arc<Vec<String>>,
    pub expression_variables: Arc<RwLock<ExpressionVariableCache>>,
    pub user_commands: Arc<RwLock<UserCommandCache>>,
    pub aliases: Arc<RwLock<AliasCache>>,
    /// The guest partition whose view the symbol and thread caches were
    /// built for, or 0 for the target's: no partition has ID 0, which the
    /// hypervisor reserves as invalid (see [`Self::refresh_partition`]).
    pub partition: Arc<AtomicU64>,
    /// The symbol store's load generation when `symbols` and `types` were
    /// built (see [`Self::refresh_loaded_symbols`]), or [`NOT_INDEXED`].
    /// Merging every module's names takes a noticeable part of a second
    /// with many PDBs loaded, so a host without a tab completer leaves them
    /// unbuilt until a search reads them.
    pub indexed_at: Arc<AtomicU64>,
}

impl ReplCaches {
    /// Processes for completion: enumerated from the target on demand (served
    /// from the halt memo after the first walk) and remembered as the fallback
    /// for when the target cannot be read, e.g. while the guest runs.
    pub fn processes_for_completion(&self, target: Option<&Target>) -> ProcessCache {
        if let Some(processes) = target.and_then(|target| target.matching_processes(None).ok()) {
            let processes: ProcessCache = processes
                .into_iter()
                .take(PROCESS_COMPLETION_LIMIT)
                .map(|p| (p.name, p.pid))
                .collect();
            *self.processes.write().unwrap() = processes.clone();
            return processes;
        }
        self.processes.read().unwrap().clone()
    }

    /// Remember `processes` for completion, as a listing just read them.
    pub fn remember_processes(&self, processes: &[ProcessInfo]) {
        *self.processes.write().unwrap() = processes
            .iter()
            .map(|process| (process.name.clone(), process.pid))
            .collect();
    }

    /// Driver objects for completion; same on-demand policy as
    /// [`Self::processes_for_completion`].
    pub fn drivers_for_completion(&self, target: Option<&Target>) -> DriverObjectCache {
        if let Some(drivers) = target.and_then(|target| target.enumerate_driver_objects().ok()) {
            *self.drivers.write().unwrap() = drivers.clone();
            return drivers;
        }
        self.drivers.read().unwrap().clone()
    }

    pub fn refresh_vcpus(&self, client: &mut dyn DebugBackend) {
        if let Ok(vcpus) = client.thread_list() {
            *self.vcpus.write().unwrap() = vcpus;
        }
    }

    /// The thread cache is only populated on demand (threads/thread commands);
    /// a full thread walk is far too expensive to run on every stop, especially
    /// over serial KD. Reloads just drop the now-stale entries.
    pub fn clear_threads(&self) {
        self.threads.write().unwrap().clear();
    }

    /// Snapshot the current breakpoint set into the completion cache
    pub fn refresh_breakpoints(&self, breakpoints: &BreakpointManager) {
        *self.breakpoints.write().unwrap() = breakpoints
            .list()
            .iter()
            .map(|bp| (bp.id, bp.enabled, bp.address, bp.symbol.clone()))
            .collect();
    }

    /// Rebuild the symbol/type/DTB completion caches after the active context
    /// changes (kernel reload, process attach/detach). Called on every stop, so
    /// the expensive rebuild is skipped when the DTB hasn't moved.
    pub fn refresh_symbol_context(&self, debugger: &Target) {
        let new_dtb = debugger.current_dtb();
        if *self.dtb.read().unwrap() == new_dtb {
            return;
        }
        self.rebuild_symbol_context(debugger);
    }

    /// Rebuild the symbol and thread caches for the partition view shown
    /// (`partition`, `None` for the target) when it is not the one they were
    /// built for: `.partition` changes it, a resume leaves a view, and a
    /// partition breakpoint's hit shows one. Its kernel is another, whose
    /// page-table root can equal the target's, so the DTB check of
    /// [`Self::refresh_symbol_context`] cannot tell them apart.
    pub fn refresh_partition(&self, partition: Option<u64>, debugger: &Target) {
        if self
            .partition
            .swap(partition.unwrap_or(0), Ordering::Relaxed)
            == partition.unwrap_or(0)
        {
            return;
        }
        self.clear_threads();
        self.rebuild_symbol_context(debugger);
    }

    /// Rebuild the symbol and type indexes when PDBs loaded since they were
    /// built, or build them if they never were: a module whose symbols load
    /// when first needed, or a download that finished, so completion offers
    /// its names. Anything that reads `symbols` or `types` calls this first.
    pub fn refresh_loaded_symbols(&self, debugger: &Target) {
        if debugger.symbols.load_generation() != self.indexed_at.load(Ordering::Acquire) {
            self.build_symbol_indexes(debugger);
        }
    }

    /// Rebuild the symbol and type indexes for the current context, if they
    /// were built: indexes nothing has read yet are left for
    /// [`Self::refresh_loaded_symbols`] to build.
    pub fn rebuild_symbol_context(&self, debugger: &Target) {
        if self.indexed_at.load(Ordering::Acquire) == NOT_INDEXED {
            *self.dtb.write().unwrap() = debugger.current_dtb();
            return;
        }
        self.build_symbol_indexes(debugger);
    }

    /// Leave the symbol and type indexes for the next reader to rebuild: a
    /// module unloaded, which advances neither the address space nor the
    /// symbol store's load generation. Merging every module's names is too
    /// slow to do at each stop that changed the module set.
    pub fn invalidate_symbol_indexes(&self) {
        self.indexed_at.store(NOT_INDEXED, Ordering::Release);
    }

    fn build_symbol_indexes(&self, debugger: &Target) {
        // Read first: a load during the rebuild then shows as a newer
        // generation, and the next refresh picks it up.
        let generation = debugger.symbols.load_generation();
        *self.symbols.write().unwrap() = debugger.current_symbol_index();
        *self.types.write().unwrap() = debugger.current_types_index();
        *self.dtb.write().unwrap() = debugger.current_dtb();
        self.indexed_at.store(generation, Ordering::Release);
    }

    pub fn refresh_expression_context(&self, debugger: &Target) {
        let mut variables = BTreeMap::new();
        for name in debugger.user_vars.keys() {
            if !self.registers.contains(name) {
                variables.insert(name.clone(), "Variable");
            }
        }
        for index in 0..debugger.results.len() {
            variables.insert(index.to_string(), "Result");
        }
        for var in debugger.builtin_variables() {
            variables.entry(var.name.to_string()).or_insert("Builtin");
        }
        *self.expression_variables.write().unwrap() = variables.into_iter().collect();
    }
}

/// A read-only loan of the REPL's [`Target`] to the `'static` tab completer
/// for the duration of one `read_line` ([`lend`](Self::lend)).
#[derive(Clone, Default)]
pub struct TargetLoan(Arc<Mutex<Option<LentTarget>>>);

#[derive(Clone, Copy)]
struct LentTarget(NonNull<Target>);

// SAFETY: the pointer comes from a `&Target` that stays borrowed for the whole
// loan window (`lend`), and `Target: Sync` (asserted below) makes that shared
// reference usable from any thread the editor happens to complete on.
unsafe impl Send for LentTarget {}

const _: () = {
    fn assert_sync<T: Sync>() {}
    let _ = assert_sync::<Target>;
};

impl TargetLoan {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<LentTarget>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Run `f` with `target` visible to the completer. The shared borrow held
    /// for the call keeps the target alive and unmutated meanwhile.
    pub fn lend<R>(&self, target: &Target, f: impl FnOnce() -> R) -> R {
        struct Reset<'a>(&'a TargetLoan);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                *self.0.slot() = None;
            }
        }
        let _reset = Reset(self);
        *self.slot() = Some(LentTarget(NonNull::from(target)));
        f()
    }

    /// The lent target, if a loan is active. The loan's lock is held for the
    /// whole call, so `lend` cannot return (and drop the borrow) while `f`
    /// still reads the target; `f` must not call back into the loan.
    pub fn with<R>(&self, f: impl FnOnce(Option<&Target>) -> R) -> R {
        let slot = self.slot();
        match *slot {
            // SAFETY: the pointer is set only inside `lend`, from a `&Target`
            // whose borrow outlives that call, and is cleared (under this same
            // lock) before `lend` returns, also on unwind; holding the lock
            // here means the borrow stays live for the whole of `f`.
            Some(LentTarget(ptr)) => f(Some(unsafe { ptr.as_ref() })),
            None => f(None),
        }
    }
}

/// One completion: `value` replaces the line's bytes `span`, followed by a
/// space when `append_whitespace`; `description` says what it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Suggestion {
    pub value: String,
    pub description: Option<String>,
    pub span: Range<usize>,
    pub append_whitespace: bool,
}

fn make_suggestions(
    names: Vec<String>,
    description: &str,
    span_start: usize,
    pos: usize,
) -> Vec<Suggestion> {
    names
        .into_iter()
        .map(|name| Suggestion {
            value: name,
            description: Some(description.to_string()),
            span: span_start..pos,
            append_whitespace: false,
        })
        .collect()
}

/// Tab completion over the REPL's caches, for any line editor: the native
/// prompts (through reedline's `Completer`, and the Tern prompt) and the
/// browser build's page.
pub struct MyCompleter {
    pub caches: ReplCaches,
    /// Target lent by the REPL loop for the current `read_line`; absent in
    /// tests and outside a prompt.
    pub target: TargetLoan,
}

#[derive(Clone, Copy)]
struct CompletionInput<'a> {
    raw_prefix: &'a str,
    ident_start: usize,
    prefix: &'a str,
    arg_start: usize,
    span_start: usize,
    pos: usize,
}

impl<'a> CompletionInput<'a> {
    /// The word `text` ends with, where `text` starts at byte `offset` of
    /// the line.
    fn new(text: &'a str, offset: usize, pos: usize) -> Self {
        let arg_start = offset
            + text
                .char_indices()
                .rfind(|(_, ch)| ch.is_whitespace())
                .map(|(i, ch)| i + ch.len_utf8())
                .unwrap_or(0);
        let raw_prefix = &text[arg_start - offset..];

        // Find the start of the identifier being typed by scanning backward for
        // expression boundary characters (operators, parens, dereference).
        let ident_start = raw_prefix
            .char_indices()
            .rfind(|(_, c)| !c.is_ascii_alphanumeric() && *c != '_')
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        let prefix = &raw_prefix[ident_start..];
        let span_start = arg_start + ident_start;

        Self {
            raw_prefix,
            ident_start,
            prefix,
            arg_start,
            span_start,
            pos,
        }
    }

    fn preceding(self) -> &'a str {
        &self.raw_prefix[..self.ident_start]
    }
}

fn completion_arg_index(text_before_cursor: &str) -> usize {
    let Ok(Some(parsed)) = parse_command(text_before_cursor) else {
        return 0;
    };
    let style = command_registry()
        .get(parsed.name)
        .map(|spec| spec.style)
        .unwrap_or(CommandStyle::StructuredArgs);
    let Ok(invocation) = parsed.invocation(style) else {
        return 0;
    };
    let count =
        1 + invocation.argv.len() + usize::from(text_before_cursor.ends_with(char::is_whitespace));
    count.saturating_sub(2)
}

/// What a caret at the end of a line is in: the command word of the last
/// command of the line, or one of its arguments.
pub(crate) enum CaretContext<'a> {
    /// The command word, `name` typed so far from byte `start`.
    Command { name: &'a str, start: usize },
    /// An argument that completes as `strategy`, of the command that starts
    /// at byte `start`.
    Argument {
        strategy: CompletionStrategy,
        start: usize,
    },
}

/// Where `text_before_cursor` leaves the caret, judged in the last command
/// of a `;` list: a built-in's, a script command's or an alias's argument
/// strategy. `None` when the line does not parse.
pub(crate) fn caret_context<'a>(
    caches: &ReplCaches,
    text_before_cursor: &'a str,
) -> Option<CaretContext<'a>> {
    let start = last_command_start(text_before_cursor);
    let command = &text_before_cursor[start..];
    let parsed = parse_command(command).ok()?;
    let name = parsed.as_ref().map(|parsed| parsed.name).unwrap_or("");
    if parsed
        .as_ref()
        .is_none_or(|parsed| parsed.raw_tail.is_empty() && !command.ends_with(char::is_whitespace))
    {
        return Some(CaretContext::Command {
            name,
            start: text_before_cursor.len() - name.len(),
        });
    }

    let arg_index = completion_arg_index(command);
    let strategy = if let Some(spec) = command_registry().get(name) {
        spec.completion.strategy_for_arg(arg_index)
    } else {
        let user_cmds = caches.user_commands.read().unwrap();
        if let Some((_, _, strategies)) = user_cmds.iter().find(|(n, _, _)| n == name) {
            strategies
                .get(arg_index)
                .copied()
                .unwrap_or(CompletionStrategy::None)
        } else {
            let aliases = caches.aliases.read().unwrap();
            aliases
                .iter()
                .find(|(alias, _)| alias == name)
                .map(|(_, expansion)| {
                    infer_alias_completion_strategy(expansion, arg_index, &user_cmds)
                })
                .unwrap_or(CompletionStrategy::None)
        }
    };
    Some(CaretContext::Argument { strategy, start })
}

impl MyCompleter {
    /// The completions for the word that ends at byte `pos` of `line`.
    pub fn complete(&mut self, line: &str, pos: usize) -> Vec<Suggestion> {
        // PDBs that loaded since the indexes were built (a module whose
        // symbols load when first needed, a finished download) join them.
        self.target.with(|target| {
            if let Some(target) = target {
                self.caches.refresh_loaded_symbols(target);
            }
        });
        let text_before_cursor = &line[..pos];
        match caret_context(&self.caches, text_before_cursor) {
            None => vec![],
            Some(CaretContext::Command { name, start }) => self.complete_command(name, start, pos),
            Some(CaretContext::Argument { strategy, start }) => {
                let input = CompletionInput::new(&text_before_cursor[start..], start, pos);
                self.apply_strategy(strategy, input)
            }
        }
    }

    /// The built-ins, script commands and aliases whose names start with
    /// `typed`, replacing it from byte `start`.
    fn complete_command(&self, typed: &str, start: usize, pos: usize) -> Vec<Suggestion> {
        let mut suggestions: Vec<Suggestion> = command_registry()
            .command_names()
            .into_iter()
            .filter_map(|(name, spec)| {
                if name.starts_with(typed) {
                    Some(Suggestion {
                        value: name.to_string(),
                        description: Some(spec.summary.to_string()),
                        span: start..pos,
                        append_whitespace: true,
                    })
                } else {
                    None
                }
            })
            .collect();

        {
            let user_cmds = self.caches.user_commands.read().unwrap();
            for (name, help, _) in user_cmds.iter() {
                if name.starts_with(typed) {
                    suggestions.push(Suggestion {
                        value: name.clone(),
                        description: Some(help.clone()),
                        span: start..pos,
                        append_whitespace: true,
                    });
                }
            }
        }
        {
            let aliases = self.caches.aliases.read().unwrap();
            for (name, _) in aliases.iter() {
                if name.starts_with(typed) {
                    suggestions.push(Suggestion {
                        value: name.clone(),
                        description: Some("Alias".to_string()),
                        span: start..pos,
                        append_whitespace: true,
                    });
                }
            }
        }
        suggestions
    }

    fn apply_strategy(
        &self,
        strategy: CompletionStrategy,
        input: CompletionInput<'_>,
    ) -> Vec<Suggestion> {
        match strategy {
            CompletionStrategy::None => vec![],

            CompletionStrategy::Symbol => self.complete_symbol(input, true),
            CompletionStrategy::Expression => self.complete_expression(input),

            CompletionStrategy::Type => {
                let types = self.caches.types.read().unwrap();
                let results = types.search(input.prefix, SEARCH_LIMIT);
                make_suggestions(results, "Structure", input.span_start, input.pos)
            }

            CompletionStrategy::Process => {
                let processes = self
                    .target
                    .with(|target| self.caches.processes_for_completion(target));
                let prefix_lower = input.prefix.to_lowercase();
                processes
                    .iter()
                    .filter(|(name, pid)| {
                        name.to_lowercase().contains(&prefix_lower)
                            || pid.to_string().starts_with(input.prefix)
                    })
                    .map(|(name, pid)| Suggestion {
                        value: pid.to_string(),
                        description: Some(format!("{} (PID {})", name, pid)),
                        span: input.span_start..input.pos,
                        append_whitespace: false,
                    })
                    .collect()
            }

            CompletionStrategy::Thread => {
                let threads = self.caches.threads.read().unwrap();
                let prefix_lower = input.prefix.to_lowercase();
                threads
                    .iter()
                    .filter(|thread| {
                        thread
                            .tid
                            .is_some_and(|tid| tid.to_string().starts_with(input.prefix))
                            || format!("{:#x}", thread.ethread.0).starts_with(input.prefix)
                            || thread
                                .process_name
                                .as_deref()
                                .is_some_and(|name| name.to_lowercase().contains(&prefix_lower))
                    })
                    .map(|thread| {
                        let value = thread
                            .tid
                            .map(|tid| tid.to_string())
                            .unwrap_or_else(|| format!("{:#x}", thread.ethread.0));
                        let process = thread.process_name.as_deref().unwrap_or("unknown");
                        let tid = thread
                            .tid
                            .map(|tid| tid.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        Suggestion {
                            value,
                            description: Some(format!(
                                "{} TID {} ETHREAD {:#x}",
                                process, tid, thread.ethread.0
                            )),
                            span: input.span_start..input.pos,
                            append_whitespace: false,
                        }
                    })
                    .collect()
            }

            CompletionStrategy::Vcpu => {
                let vcpus = self.caches.vcpus.read().unwrap();
                vcpus
                    .iter()
                    .map(|tid| thread_label(tid))
                    .filter(|label| label.starts_with(input.prefix))
                    .map(|label| Suggestion {
                        value: label,
                        description: Some("processor".to_string()),
                        span: input.span_start..input.pos,
                        append_whitespace: false,
                    })
                    .collect()
            }

            CompletionStrategy::Breakpoint => {
                let breakpoints = self.caches.breakpoints.read().unwrap();
                breakpoints
                    .iter()
                    .filter(|(id, _, _, _)| id.to_string().starts_with(input.prefix))
                    .map(|(id, _, addr, symbol)| {
                        let sym_str = symbol.as_deref().unwrap_or("-");
                        Suggestion {
                            value: id.to_string(),
                            description: Some(format!("{} @ {:#x}", sym_str, addr.0)),
                            span: input.span_start..input.pos,
                            append_whitespace: false,
                        }
                    })
                    .collect()
            }

            CompletionStrategy::Driver => {
                let drivers = self
                    .target
                    .with(|target| self.caches.drivers_for_completion(target));
                let prefix_lower = input.prefix.to_lowercase();
                drivers
                    .iter()
                    .filter(|driver| {
                        driver.name.to_lowercase().contains(&prefix_lower)
                            || format!("{:#x}", driver.object.0).starts_with(input.prefix)
                    })
                    .map(|driver| Suggestion {
                        value: format!("{:#x}", driver.object.0),
                        description: Some(format!(
                            "{} start={:#x}",
                            driver.name, driver.driver_start.0
                        )),
                        span: input.arg_start..input.pos,
                        append_whitespace: false,
                    })
                    .collect()
            }

            CompletionStrategy::Alias => self.complete_aliases(input),
            CompletionStrategy::RegistryKey => self.complete_registry_key(input),
        }
    }

    /// A registry path: the roots, then the subkeys of the key before the
    /// last backslash, each with a backslash after it.
    fn complete_registry_key(&self, input: CompletionInput<'_>) -> Vec<Suggestion> {
        const ROOTS: [&str; 5] = ["HKLM\\", "HKU\\", "HKCR\\", "HKCC\\", "\\REGISTRY\\"];
        // A path with spaces is quoted; keep the quote that opens it.
        let (quote, typed) = match input.raw_prefix.strip_prefix('"') {
            Some(typed) => ("\"", typed),
            None => ("", input.raw_prefix),
        };
        let candidates: Vec<String> = match typed.rfind('\\') {
            Some(at) if at > 0 => {
                let parent = &typed[..at];
                self.target
                    .with(|target| {
                        target.and_then(|target| target.registry_subkey_names(parent).ok())
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(|name| format!("{parent}\\{name}\\"))
                    .collect()
            }
            _ => ROOTS.iter().map(|root| root.to_string()).collect(),
        };
        candidates
            .into_iter()
            .filter(|candidate| completion_name_matches(candidate, typed))
            .map(|candidate| Suggestion {
                value: format!("{quote}{candidate}"),
                description: Some("registry key".to_string()),
                span: input.arg_start..input.pos,
                append_whitespace: false,
            })
            .collect()
    }

    fn complete_aliases(&self, input: CompletionInput<'_>) -> Vec<Suggestion> {
        let aliases = self.caches.aliases.read().unwrap();
        aliases
            .iter()
            .filter(|(name, _)| name.starts_with(input.prefix))
            .map(|(name, expansion)| Suggestion {
                value: name.clone(),
                description: Some(expansion.clone()),
                span: input.span_start..input.pos,
                append_whitespace: false,
            })
            .collect()
    }

    fn complete_expression(&self, input: CompletionInput<'_>) -> Vec<Suggestion> {
        let preceding = input.preceding();
        if preceding.ends_with("$$") {
            return vec![];
        }
        if preceding.ends_with('$') {
            return self.complete_expression_variables(input);
        }
        if preceding.ends_with('@') {
            return self.complete_registers(input);
        }
        if preceding.ends_with("$!") {
            return self.complete_locals(input);
        }

        if preceding.ends_with('[') {
            return vec![];
        }
        if preceding.ends_with("->") || preceding.ends_with('.') || preceding.ends_with('!') {
            return self.complete_symbol(input, false);
        }

        let mut suggestions = Vec::new();
        if !input.prefix.is_empty() {
            append_unique(&mut suggestions, self.complete_registers(input));
        }
        if is_cast_completion_context(preceding) {
            append_unique(&mut suggestions, self.complete_cast_types(input));
        }
        append_unique(&mut suggestions, self.complete_locals(input));
        append_unique(
            &mut suggestions,
            self.complete_symbol_names(input, SEARCH_LIMIT),
        );
        suggestions
    }

    fn complete_locals(&self, input: CompletionInput<'_>) -> Vec<Suggestion> {
        let names = self.target.with(|target| {
            let Some(target) = target else {
                return Vec::new();
            };
            let Some(frame) = target.scope_frame() else {
                return Vec::new();
            };
            let Ok(Some(locals)) = target.frame_locals(frame) else {
                return Vec::new();
            };
            let mut names: Vec<_> = locals
                .iter()
                .filter(|local| local.name.starts_with(input.prefix))
                .map(|local| local.name.clone())
                .collect();
            names.sort();
            names.dedup();
            names
        });
        make_suggestions(names, "Local", input.span_start, input.pos)
    }

    fn complete_symbol(
        &self,
        input: CompletionInput<'_>,
        suppress_after_operator: bool,
    ) -> Vec<Suggestion> {
        if input.ident_start > 0 {
            let preceding = input.preceding();

            if suppress_after_operator
                && (preceding.ends_with('+')
                    || preceding.ends_with('-')
                    || preceding.ends_with('['))
            {
                return vec![];
            }

            if let Some(expr_text) = preceding
                .strip_suffix("->")
                .or_else(|| preceding.strip_suffix('.'))
            {
                if let Ok(expr) = Expr::parse(expr_text) {
                    let dtb = *self.caches.dtb.read().unwrap();
                    let static_fields =
                        expr.complete_fields(&self.caches.symbol_store, dtb, input.prefix);
                    if !static_fields.is_empty() {
                        return make_suggestions(
                            static_fields,
                            "Field",
                            input.span_start,
                            input.pos,
                        );
                    }
                    let fields = self
                        .target
                        .with(|target| {
                            let target = target?;
                            let value = expr.evaluate(target).ok()?;
                            let mut type_data = value.type_data()?;
                            if preceding.ends_with("->") {
                                let ParsedType::Pointer(inner) = type_data else {
                                    return None;
                                };
                                type_data = inner;
                            }
                            let (ParsedType::Struct(name) | ParsedType::Union(name)) = type_data
                            else {
                                return None;
                            };
                            let layout = target
                                .symbols
                                .find_type_across_modules(target.current_dtb(), name)?;
                            let mut fields: Vec<_> = layout
                                .fields
                                .keys()
                                .filter(|name| name.starts_with(input.prefix))
                                .cloned()
                                .collect();
                            fields.sort();
                            Some(fields)
                        })
                        .unwrap_or_default();
                    if !fields.is_empty() {
                        return make_suggestions(fields, "Field", input.span_start, input.pos);
                    }
                }
                return vec![];
            }

            if is_cast_completion_context(preceding) {
                let suggestions = self.complete_cast_types(input);
                if !suggestions.is_empty() {
                    return suggestions;
                }
            }

            // `module!<prefix>` -> complete symbols within that module
            if let Some(module_part) = preceding.strip_suffix('!') {
                let module = module_part
                    .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if !module.is_empty() {
                    let dtb = *self.caches.dtb.read().unwrap();
                    let results = self.caches.symbol_store.search_symbols_in_module(
                        dtb,
                        module,
                        input.prefix,
                        1024,
                    );
                    return make_suggestions(results, "Symbol", input.span_start, input.pos);
                }
            }
        }

        self.complete_symbol_names(input, SEARCH_LIMIT)
    }

    fn complete_cast_types(&self, input: CompletionInput<'_>) -> Vec<Suggestion> {
        let types = self.caches.types.read().unwrap();
        let mut results = types.search(input.prefix, 512);
        if !input.prefix.starts_with('_') {
            for result in types.search(&format!("_{}", input.prefix), 512) {
                if !results.contains(&result) {
                    results.push(result);
                }
            }
        }
        make_suggestions(results, "Type", input.span_start, input.pos)
    }

    fn complete_symbol_names(&self, input: CompletionInput<'_>, limit: usize) -> Vec<Suggestion> {
        // A prefix naming a module offers `module!` first, so one Tab selects
        // the namespace and the next completes inside it; symbol matches are
        // module-qualified so the inserted text resolves unambiguously.
        let mut suggestions = if input.prefix.is_empty() {
            Vec::new()
        } else {
            let dtb = *self.caches.dtb.read().unwrap();
            let modules = self
                .caches
                .symbol_store
                .module_short_names_with_prefix(dtb, input.prefix)
                .into_iter()
                .map(|module| format!("{module}!"))
                .collect();
            make_suggestions(modules, "Module", input.span_start, input.pos)
        };
        let symbols = self.caches.symbols.read().unwrap();
        let results = symbols.search(input.prefix, limit);
        suggestions.extend(make_suggestions(
            results,
            "Symbol",
            input.span_start,
            input.pos,
        ));
        suggestions
    }

    fn complete_expression_variables(&self, input: CompletionInput<'_>) -> Vec<Suggestion> {
        let variables = self.caches.expression_variables.read().unwrap();
        variables
            .iter()
            .filter(|(name, _)| completion_name_matches(name, input.prefix))
            .map(|(name, kind)| Suggestion {
                value: name.clone(),
                description: Some((*kind).to_string()),
                span: input.span_start..input.pos,
                append_whitespace: false,
            })
            .collect()
    }

    fn complete_registers(&self, input: CompletionInput<'_>) -> Vec<Suggestion> {
        self.caches
            .registers
            .iter()
            .filter(|name| completion_name_matches(name, input.prefix))
            .map(|name| Suggestion {
                value: name.clone(),
                description: Some("Register".to_string()),
                span: input.span_start..input.pos,
                append_whitespace: false,
            })
            .collect()
    }
}

fn completion_name_matches(name: &str, prefix: &str) -> bool {
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn append_unique(suggestions: &mut Vec<Suggestion>, additions: Vec<Suggestion>) {
    for suggestion in additions {
        if !suggestions.iter().any(|s| s.value == suggestion.value) {
            suggestions.push(suggestion);
        }
    }
}

fn is_cast_completion_context(preceding: &str) -> bool {
    let Some(before_paren) = preceding.strip_suffix('(') else {
        return false;
    };
    !before_paren.trim_end().ends_with("poi")
}

fn infer_alias_completion_strategy(
    expansion: &str,
    alias_arg_index: usize,
    user_cmds: &UserCommandCache,
) -> CompletionStrategy {
    let Ok(commands) = split_command_list(expansion) else {
        return CompletionStrategy::None;
    };
    let mut strategy = None;
    for command in commands {
        let Some(candidate) =
            infer_alias_command_completion_strategy(command, alias_arg_index, user_cmds)
        else {
            continue;
        };
        if !merge_completion_strategy(&mut strategy, candidate) {
            return CompletionStrategy::None;
        }
    }
    strategy.unwrap_or(CompletionStrategy::None)
}

fn infer_alias_command_completion_strategy(
    command: &str,
    alias_arg_index: usize,
    user_cmds: &UserCommandCache,
) -> Option<CompletionStrategy> {
    let Ok(Some(parsed)) = parse_command(command) else {
        return None;
    };

    if let Some(spec) = command_registry().get(parsed.name) {
        return match spec.style {
            CommandStyle::StructuredArgs => {
                infer_structured_alias_completion(&parsed, spec.completion, alias_arg_index)
            }
            CommandStyle::RawTail | CommandStyle::ExpressionTail => {
                alias_placeholder_matches(parsed.raw_tail, alias_arg_index)
                    .then(|| spec.completion.strategy_for_arg(0))
            }
        };
    }

    let (_, _, strategies) = user_cmds.iter().find(|(name, _, _)| name == parsed.name)?;
    let Ok(invocation) = parsed.invocation(CommandStyle::StructuredArgs) else {
        return None;
    };
    let mut strategy = None;
    for (index, arg) in invocation.argv.iter().enumerate() {
        if !alias_placeholder_matches(arg.as_ref(), alias_arg_index) {
            continue;
        }
        let candidate = strategies
            .get(index)
            .copied()
            .unwrap_or(CompletionStrategy::None);
        if !merge_completion_strategy(&mut strategy, candidate) {
            return Some(CompletionStrategy::None);
        }
    }
    strategy
}

fn infer_structured_alias_completion(
    parsed: &ParsedCommand<'_>,
    completion: CompletionSpec,
    alias_arg_index: usize,
) -> Option<CompletionStrategy> {
    let Ok(invocation) = parsed.invocation(CommandStyle::StructuredArgs) else {
        return None;
    };
    let mut strategy = None;
    for (index, arg) in invocation.argv.iter().enumerate() {
        if !alias_placeholder_matches(arg.as_ref(), alias_arg_index) {
            continue;
        }
        let candidate = completion.strategy_for_arg(index);
        if !merge_completion_strategy(&mut strategy, candidate) {
            return Some(CompletionStrategy::None);
        }
    }
    strategy
}

fn merge_completion_strategy(
    strategy: &mut Option<CompletionStrategy>,
    candidate: CompletionStrategy,
) -> bool {
    match *strategy {
        Some(existing) => existing == candidate,
        None => {
            *strategy = Some(candidate);
            true
        }
    }
}

fn alias_placeholder_matches(text: &str, alias_arg_index: usize) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find('}') else {
            return false;
        };
        let key = &after_start[..end];
        if key == "*" {
            return true;
        }
        if key
            .parse::<usize>()
            .ok()
            .and_then(|index| index.checked_sub(1))
            == Some(alias_arg_index)
        {
            return true;
        }
        rest = &after_start[end + 1..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::repl::{DispatchContext, ReplStore};
    use crate::nt::layout::TypeInfo;
    use crate::session::session_over_memory;

    #[test]
    fn tab_offers_names_from_a_pdb_that_loaded_after_the_indexes_were_built() {
        let session = session_over_memory(0x1000, &[0u8; 8]);
        let dtb = session.target.current_dtb();
        session.target.symbols.set_kernel(Some(1), dtb);
        session
            .target
            .symbols
            .register_module_for_test(1, "late", dtb);
        // The REPL's indexes are built here, before the module's PDB loads.
        let store = ReplStore::new(&session, DispatchContext::Interactive);
        session.target.symbols.inject_module_for_test(
            1,
            vec![TypeInfo {
                name: "_LATE_LAYOUT".to_string(),
                pointer_size: 8,
                size: 8,
                fields: Default::default(),
            }],
            &[("LateRoutine", 0x10)],
        );

        let complete = |line: &str| -> Vec<String> {
            let mut completer = MyCompleter {
                caches: store.caches.clone(),
                target: TargetLoan::default(),
            };
            let loan = completer.target.clone();
            loan.lend(&session.target, || completer.complete(line, line.len()))
                .into_iter()
                .map(|suggestion| suggestion.value)
                .collect()
        };

        let types = complete("dt _LATE_L");
        assert_eq!(types, ["_LATE_LAYOUT"]);

        let symbols = complete("bp LateRou");
        assert!(
            symbols.contains(&"late!LateRoutine".to_string()),
            "{symbols:?}"
        );
    }

    fn completer() -> MyCompleter {
        MyCompleter {
            target: TargetLoan::default(),
            caches: ReplCaches {
                symbols: Arc::new(RwLock::new(SymbolIndex::default())),
                types: Arc::new(RwLock::new(SymbolIndex::default())),
                symbol_store: Arc::new(SymbolStore::new()),
                dtb: Arc::new(RwLock::new(0)),
                processes: Arc::new(RwLock::new(Vec::new())),
                threads: Arc::new(RwLock::new(Vec::new())),
                vcpus: Arc::new(RwLock::new(Vec::new())),
                breakpoints: Arc::new(RwLock::new(Vec::new())),
                drivers: Arc::new(RwLock::new(Vec::new())),
                registers: Arc::new(vec!["rax".into(), "rip".into()]),
                expression_variables: Arc::new(RwLock::new(vec![
                    ("0".into(), "Result"),
                    ("foo".into(), "Variable"),
                    ("thread".into(), "Builtin"),
                ])),
                user_commands: Arc::new(RwLock::new(Vec::new())),
                aliases: Arc::new(RwLock::new(Vec::new())),
                partition: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                indexed_at: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            },
        }
    }

    fn add_alias(completer: &mut MyCompleter, name: &str, expansion: &str) {
        completer
            .caches
            .aliases
            .write()
            .unwrap()
            .push((name.to_string(), expansion.to_string()));
    }

    fn values(suggestions: Vec<Suggestion>) -> Vec<String> {
        suggestions
            .into_iter()
            .map(|suggestion| suggestion.value)
            .collect()
    }

    #[test]
    fn expression_completion_uses_dollar_for_debugger_variables() {
        let mut completer = completer();

        assert_eq!(values(completer.complete("ev $t", 5)), vec!["thread"]);
        assert!(completer.complete("ev $$", 5).is_empty());
    }

    #[test]
    fn expression_completion_uses_at_for_registers() {
        let mut completer = completer();

        assert_eq!(values(completer.complete("ev @r", 5)), vec!["rax", "rip"]);
    }

    #[test]
    fn expression_completion_includes_bare_registers() {
        let mut completer = completer();

        assert_eq!(values(completer.complete("ev r", 4)), vec!["rax", "rip"]);
    }

    #[test]
    fn expression_completion_includes_registers_in_groups() {
        let mut completer = completer();

        assert_eq!(values(completer.complete("ev (r", 5)), vec!["rax", "rip"]);
    }

    #[test]
    fn expression_completion_stays_empty_in_numeric_index() {
        let mut completer = completer();

        assert!(completer.complete("ev addr[r", 9).is_empty());
    }

    #[test]
    fn symbol_completion_does_not_use_debugger_variables() {
        let mut completer = completer();

        assert!(completer.complete("x $t", 4).is_empty());
    }

    #[test]
    fn unalias_completes_alias_names() {
        let mut completer = completer();
        add_alias(&mut completer, "ubp", "bp ${1}; g");

        assert_eq!(values(completer.complete("unalias u", 9)), vec!["ubp"]);
    }

    #[test]
    fn alias_completion_infers_placeholder_strategy_from_target_command() {
        let mut completer = completer();
        add_alias(&mut completer, "ubp", "bp ${1}; g");

        assert_eq!(values(completer.complete("ubp r", 5)), vec!["rax", "rip"]);
    }

    #[test]
    fn alias_completion_infers_star_placeholder_strategy() {
        let mut completer = completer();
        add_alias(&mut completer, "allbp", "bp ${*}; g");

        assert_eq!(values(completer.complete("allbp r", 7)), vec!["rax", "rip"]);
    }

    #[test]
    fn alias_completion_uses_target_command_arg_index() {
        let mut completer = completer();
        add_alias(&mut completer, "cbc", "bc ${1}");
        completer.caches.breakpoints.write().unwrap().push((
            12,
            true,
            VirtAddr(0x1234),
            Some("nt!Foo".into()),
        ));

        assert_eq!(values(completer.complete("cbc 1", 5)), vec!["12"]);
    }

    #[test]
    fn alias_completion_ignores_conflicting_placeholder_strategies() {
        let user_cmds = Vec::new();

        assert_eq!(
            infer_alias_completion_strategy("bp ${1}; bc ${1}", 0, &user_cmds),
            CompletionStrategy::None
        );
    }

    /// After a `;` the next command completes on its own: its command word
    /// replaces only itself, and its arguments complete as that command's.
    #[test]
    fn completion_works_in_the_last_command_of_a_list() {
        let mut completer = completer();

        let line = "g; ev @r";
        assert_eq!(
            values(completer.complete(line, line.len())),
            vec!["rax", "rip"]
        );

        let line = "g; unal";
        let suggestions = completer.complete(line, line.len());
        assert_eq!(values(suggestions.clone()), vec!["unalias"]);
        assert_eq!(suggestions[0].span, 3..line.len());
    }

    #[test]
    fn completion_span_starts_after_any_whitespace_separator() {
        let mut completer = completer();
        completer
            .caches
            .drivers
            .write()
            .unwrap()
            .push(DriverObjectInfo {
                name: "FooDriver".into(),
                object: VirtAddr(0x1234),
                driver_start: VirtAddr(0x1000),
                driver_size: 0x100,
                device_object: VirtAddr(0),
                driver_unload: VirtAddr(0),
            });

        let suggestions = completer.complete("drvobj\tfoo", 10);

        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].span, 7..10);
    }
}
