use std::collections::BTreeMap;

use ntoseye_macros::record;

use crate::backend::dbg_backend::{ContinueDisposition, ModuleEvent, StopEvent};
use crate::base::ntstatus::{STATUS_BREAKPOINT, STATUS_SINGLE_STEP};
use crate::nt::symbols::glob_matches;

/// An exception or module-event filter's mode: `break`, `second_chance`,
/// `notify`, or `ignore`.
#[record]
#[derive(Copy, PartialEq, Eq)]
pub enum ExceptionPolicyMode {
    Break,
    SecondChance,
    Notify,
    Ignore,
}

impl ExceptionPolicyMode {
    pub fn command(self) -> &'static str {
        match self {
            Self::Break => "sxe",
            Self::SecondChance => "sxd",
            Self::Notify => "sxn",
            Self::Ignore => "sxi",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Break => "break",
            Self::SecondChance => "second chance",
            Self::Notify => "notify",
            Self::Ignore => "ignore",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionPolicyFinalAction {
    Break,
    Continue(ContinueDisposition),
}

impl ExceptionPolicyFinalAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Break => "break",
            Self::Continue(ContinueDisposition::Handled) => "gh",
            Self::Continue(ContinueDisposition::NotHandled) => "gn",
        }
    }
}

pub fn parse_exception_final_action(value: &str) -> Result<ExceptionPolicyFinalAction, String> {
    match value.to_ascii_lowercase().as_str() {
        "break" => Ok(ExceptionPolicyFinalAction::Break),
        "g" | "gh" | "handled" => Ok(ExceptionPolicyFinalAction::Continue(
            ContinueDisposition::Handled,
        )),
        "gn" | "not-handled" | "not_handled" => Ok(ExceptionPolicyFinalAction::Continue(
            ContinueDisposition::NotHandled,
        )),
        _ => Err(format!(
            "invalid final action '{value}' (use break, gh, or gn)"
        )),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExceptionPolicyAction {
    Surface {
        command: Option<String>,
    },
    Continue {
        notify: bool,
        disposition: ContinueDisposition,
        command: Option<String>,
    },
}

/// One exception stop policy (`sx`).
#[record(impl)]
#[derive(PartialEq, Eq)]
pub struct ExceptionPolicy {
    /// The exception code.
    #[record(hex)]
    pub code: u32,
    /// `break`, `second_chance`, `notify`, or `ignore`.
    pub mode: ExceptionPolicyMode,
    /// The commands that run when the exception occurs.
    pub command: Option<String>,
    #[record(skip)]
    pub final_action: Option<ExceptionPolicyFinalAction>,
    /// How the exception continues when the mode passes it, or a plain `g`
    /// on a live process resumes from it: WinDbg's handling status, which
    /// `sx*` leaves as it was.
    #[record(skip)]
    pub handling: ContinueDisposition,
}

#[record]
impl ExceptionPolicy {
    /// The WinDbg alias of the code (`av`, `bpe`, ...), if it has one.
    #[record(getter)]
    pub fn alias(&self) -> Option<&'static str> {
        exception_alias(self.code)
    }

    /// An explicit final action: `break`, or continue as `handled` or
    /// `not_handled`. None for the default action of the mode.
    #[record(getter)]
    pub fn disposition(&self) -> Option<FinalDisposition> {
        self.final_action.map(|action| match action {
            ExceptionPolicyFinalAction::Continue(ContinueDisposition::Handled) => {
                FinalDisposition::Handled
            }
            ExceptionPolicyFinalAction::Continue(ContinueDisposition::NotHandled) => {
                FinalDisposition::NotHandled
            }
            ExceptionPolicyFinalAction::Break => FinalDisposition::Break,
        })
    }
}

/// An exception policy's explicit final action: `break`, `handled` or
/// `not_handled`.
#[record]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalDisposition {
    Break,
    Handled,
    NotHandled,
}

/// One module load or unload filter (`sx* ld[:<module>]` or
/// `sx* ud[:<module>]`). Only `break` stops and only `notify` reports;
/// `command` runs at a `break` stop.
#[record(impl)]
#[derive(PartialEq, Eq)]
pub struct ModuleEventPolicy {
    #[record(skip)]
    pub event: ModuleEvent,
    /// The image-name glob that the filter matches (case-insensitive `*`
    /// and `?`), with or without extension. None for all modules (bare
    /// `ld` or `ud`).
    pub module: Option<String>,
    /// `break` stops at the event, and `notify` reports it.
    /// `second_chance` and `ignore` let the load or unload continue with
    /// no output.
    pub mode: ExceptionPolicyMode,
    /// The commands that run at a `break` stop.
    pub command: Option<String>,
}

#[record]
impl ModuleEventPolicy {
    /// `ld` for a load filter, `ud` for an unload filter.
    #[record(getter, rename = "event")]
    pub fn event_kind(&self) -> &'static str {
        self.event.as_str()
    }
}

/// The configured exception policies and module load and unload filters
/// (`sx`).
#[record]
pub struct EventPolicies {
    /// In code order.
    pub exceptions: Vec<ExceptionPolicy>,
    /// In the order they were set.
    pub module_events: Vec<ModuleEventPolicy>,
    /// The mode of every exception with no policy of its own (WinDbg's `*`
    /// row): `None` when each one breaks at its first chance.
    #[record(skip)]
    pub other: Option<ExceptionPolicyMode>,
}

impl ModuleEventPolicy {
    /// Whether this filter names the image `name` (a file name or path).
    pub fn matches(&self, name: &str) -> bool {
        let Some(pattern) = self.module.as_deref() else {
            return true;
        };
        let file = name.rsplit(['\\', '/']).next().unwrap_or(name);
        let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
        glob_matches(pattern, file, true) || glob_matches(pattern, stem, true)
    }

    /// The filter as `sx` spells it: `ld`, `ld:<module>`, `ud`, or
    /// `ud:<module>`.
    pub fn event_name(&self) -> String {
        let event = self.event.as_str();
        match &self.module {
            Some(module) => format!("{event}:{module}"),
            None => event.to_string(),
        }
    }
}

/// What an `sx*` argument names: an exception code, or a module event with
/// its optional module filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventFilter {
    Exception(u32),
    Module(ModuleEvent, Option<String>),
}

/// The defaults an exception policy table starts from, and `sxr` returns to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExceptionDefaults {
    /// Every exception breaks at its first chance: a kernel's exceptions are
    /// few and each one matters, and a dump runs none.
    #[default]
    BreakAll,
    /// cdb's for a live user-mode process: [`USER_DEFAULTS`] as cdb sets
    /// them, and every other exception at its second chance, so the C++
    /// throws, CLR notifications and handled faults of a running program do
    /// not stop it.
    UserLive,
}

#[derive(Default)]
pub struct ExceptionPolicyTable {
    defaults: ExceptionDefaults,
    policies: BTreeMap<u32, ExceptionPolicy>,
    /// In the order they were set; the latest setting for an event and
    /// module replaces the earlier one.
    module_events: Vec<ModuleEventPolicy>,
}

impl ExceptionPolicyTable {
    /// A table holding `defaults`.
    pub fn new(defaults: ExceptionDefaults) -> Self {
        let mut table = Self {
            defaults,
            ..Self::default()
        };
        table.seed_defaults();
        table
    }

    fn seed_defaults(&mut self) {
        if self.defaults != ExceptionDefaults::UserLive {
            return;
        }
        for &(code, mode, handling) in USER_DEFAULTS {
            self.policies.insert(
                code,
                ExceptionPolicy {
                    code,
                    mode,
                    command: None,
                    final_action: None,
                    handling,
                },
            );
        }
    }

    /// The mode of an exception with no policy of its own (`sx`'s `*`):
    /// `None` when it surfaces at its first chance.
    pub fn other_mode(&self) -> Option<ExceptionPolicyMode> {
        match self.defaults {
            ExceptionDefaults::BreakAll => None,
            ExceptionDefaults::UserLive => Some(ExceptionPolicyMode::SecondChance),
        }
    }

    /// How `code` continues when its policy passes it, or a plain `g` on a
    /// live process resumes from it.
    pub fn handling_for(&self, code: u32) -> ContinueDisposition {
        self.policies
            .get(&code)
            .map_or(ContinueDisposition::NotHandled, |policy| policy.handling)
    }

    pub fn set(&mut self, code: u32, mode: ExceptionPolicyMode) {
        self.set_with_options(code, mode, None, None);
    }

    pub fn set_with_options(
        &mut self,
        code: u32,
        mode: ExceptionPolicyMode,
        command: Option<String>,
        final_action: Option<ExceptionPolicyFinalAction>,
    ) {
        let handling = self.handling_for(code);
        self.policies.insert(
            code,
            ExceptionPolicy {
                code,
                mode,
                command,
                final_action,
                handling,
            },
        );
    }

    /// Return to the defaults the table started from, and clear the module
    /// load and unload filters (`sxr`).
    pub fn reset(&mut self) {
        self.policies.clear();
        self.module_events.clear();
        self.seed_defaults();
    }

    pub fn defaults(&self) -> ExceptionDefaults {
        self.defaults
    }

    pub fn entries(&self) -> impl Iterator<Item = &ExceptionPolicy> + '_ {
        self.policies.values()
    }

    #[cfg(test)]
    pub fn mode_for(&self, code: u32) -> Option<ExceptionPolicyMode> {
        self.policies.get(&code).map(|policy| policy.mode)
    }

    /// Set the `event` filter for `module` (`None`: every module), replacing
    /// an earlier one for the same event and module.
    pub fn set_module_event(
        &mut self,
        event: ModuleEvent,
        module: Option<String>,
        mode: ExceptionPolicyMode,
        command: Option<String>,
    ) {
        let same = |policy: &ModuleEventPolicy| {
            policy.event == event
                && match (&policy.module, &module) {
                    (Some(existing), Some(module)) => existing.eq_ignore_ascii_case(module),
                    (None, None) => true,
                    _ => false,
                }
        };
        self.module_events.retain(|policy| !same(policy));
        self.module_events.push(ModuleEventPolicy {
            event,
            module,
            mode,
            command,
        });
    }

    pub fn module_event_entries(&self) -> impl Iterator<Item = &ModuleEventPolicy> + '_ {
        self.module_events.iter()
    }

    /// Whether an `event` filter stops or reports: something waits on that
    /// event.
    pub fn module_event_awaited(&self, event: ModuleEvent) -> bool {
        self.module_events.iter().any(|policy| {
            policy.event == event
                && matches!(
                    policy.mode,
                    ExceptionPolicyMode::Break | ExceptionPolicyMode::Notify
                )
        })
    }

    /// The filter that applies to `event` for the image `name`: the most
    /// recently set one naming it, else the bare `ld`/`ud` filter.
    pub fn module_event_policy(
        &self,
        event: ModuleEvent,
        name: &str,
    ) -> Option<&ModuleEventPolicy> {
        let mut filters = self
            .module_events
            .iter()
            .filter(|policy| policy.event == event);
        let named = filters
            .clone()
            .rev()
            .find(|policy| policy.module.is_some() && policy.matches(name));
        named.or_else(|| filters.find(|policy| policy.module.is_none()))
    }

    /// Classify only ordinary target exceptions. Debugger-managed control stops
    /// retain their existing handlers and never run policy command strings.
    pub fn action_for(&self, event: &StopEvent) -> ExceptionPolicyAction {
        let surface_without_command = || ExceptionPolicyAction::Surface { command: None };
        if event.is_bugcheck
            || event.target_reloaded
            || event.assisted_breakin
            || matches!(
                event.exception_code,
                Some(STATUS_BREAKPOINT | STATUS_SINGLE_STEP)
            )
        {
            return surface_without_command();
        }

        let Some(code) = event.exception_code else {
            return surface_without_command();
        };
        let (mode, handling, command, final_action) = match self.policies.get(&code) {
            Some(policy) => (
                policy.mode,
                policy.handling,
                policy.command.as_ref(),
                policy.final_action,
            ),
            None => match self.other_mode() {
                Some(mode) => (mode, ContinueDisposition::NotHandled, None, None),
                None => return surface_without_command(),
            },
        };

        let default_action = match (mode, event.first_chance) {
            (ExceptionPolicyMode::Break, _)
            | (ExceptionPolicyMode::SecondChance, Some(false))
            | (ExceptionPolicyMode::SecondChance, None)
            | (ExceptionPolicyMode::Notify | ExceptionPolicyMode::Ignore, None) => {
                ExceptionPolicyFinalAction::Break
            }
            (ExceptionPolicyMode::SecondChance, Some(true))
            | (ExceptionPolicyMode::Notify, Some(_))
            | (ExceptionPolicyMode::Ignore, Some(_)) => {
                ExceptionPolicyFinalAction::Continue(handling)
            }
        };
        match final_action.unwrap_or(default_action) {
            ExceptionPolicyFinalAction::Break => ExceptionPolicyAction::Surface {
                command: command.cloned(),
            },
            ExceptionPolicyFinalAction::Continue(disposition) => ExceptionPolicyAction::Continue {
                notify: mode == ExceptionPolicyMode::Notify,
                disposition,
                command: command.cloned(),
            },
        }
    }
}

/// Parse an `sx*` event argument: `ld`, `ld:<module>`, `ud`, `ud:<module>`,
/// or an exception code or alias.
pub fn parse_event_filter(value: &str) -> Result<EventFilter, String> {
    let trimmed = value.trim();
    let (event, argument) = match trimmed.split_once(':') {
        Some((event, argument)) => (event, Some(argument.trim())),
        None => (trimmed, None),
    };
    let module_event = [ModuleEvent::Load, ModuleEvent::Unload]
        .into_iter()
        .find(|kind| event.eq_ignore_ascii_case(kind.as_str()));
    if let Some(module_event) = module_event {
        return match argument {
            Some("") => {
                let name = module_event.as_str();
                Err(format!(
                    "'{value}' names no module (use {name} or {name}:<module>)"
                ))
            }
            argument => Ok(EventFilter::Module(
                module_event,
                argument.map(str::to_string),
            )),
        };
    }
    parse_exception_code(trimmed).map(EventFilter::Exception)
}

/// What an `sx*` command names, as given: an exception code, or text (an
/// alias, a hexadecimal code, `ld[:<module>]`, `ud[:<module>]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventName {
    Code(u64),
    Text(String),
}

impl EventName {
    /// The filter it names.
    pub fn resolve(&self) -> Result<EventFilter, String> {
        match self {
            EventName::Code(code) => u32::try_from(*code)
                .map(EventFilter::Exception)
                .map_err(|_| format!("exception code {code:#x} does not fit in 32 bits")),
            EventName::Text(text) => parse_event_filter(text),
        }
    }
}

fn parse_exception_code(value: &str) -> Result<u32, String> {
    let normalized = value.trim().to_ascii_lowercase();
    if let Some((_, code)) = EXCEPTION_ALIASES
        .iter()
        .find(|(alias, _)| *alias == normalized)
    {
        return Ok(*code);
    }

    let digits = normalized.strip_prefix("0x").unwrap_or(&normalized);
    u32::from_str_radix(digits, 16)
        .map_err(|_| format!("unknown exception alias or hexadecimal code '{value}'"))
}

pub fn exception_alias(code: u32) -> Option<&'static str> {
    EXCEPTION_ALIASES
        .iter()
        .find_map(|(alias, alias_code)| (*alias_code == code).then_some(*alias))
}

// The exception event codes of WinDbg's event table ("Controlling Exceptions
// and Events"). Where WinDbg names one exception twice, once for its break
// status and once for its handling status (`bpe`/`bpec`, `sse`/`ssec`,
// `cce`/`cc`, `ch`/`hc`), both names select the same policy here, and the
// break-status name, listed first, is the one shown. Event aliases that are
// not exception codes (process/thread/module creation) intentionally do not
// live in this numeric exception policy table.
const EXCEPTION_ALIASES: &[(&str, u32)] = &[
    ("asrt", 0xc000_0420), // STATUS_ASSERTION_FAILURE
    ("av", 0xc000_0005),
    ("dm", 0x8000_0002),
    ("dz", 0xc000_0094),
    ("eh", 0xe06d_7363),
    ("gp", 0x8000_0001),
    ("ii", 0xc000_001d),
    ("iov", 0xc000_0095),
    ("ip", 0xc000_0006),
    ("isc", 0xc000_001c),
    ("lsq", 0xc000_001e),
    ("sbo", 0xc000_0409),
    ("sov", 0xc000_00fd),
    ("wkd", 0x8000_0007), // STATUS_WAKE_SYSTEM_DEBUGGER
    ("aph", 0xcfff_ffff), // STATUS_APPLICATION_HANG
    ("svh", 0xefff_ffff), // service hang
    ("vs", 0xc000_0421),  // STATUS_VERIFIER_STOP
    ("3c", 0xc000_0037),  // STATUS_PORT_DISCONNECTED
    ("rto", 0x4008_0201), // a Windows Runtime originate error
    ("rtt", 0x4008_0202), // a Windows Runtime transform error
    ("ch", 0xc000_0008),  // STATUS_INVALID_HANDLE
    ("hc", 0xc000_0008),
    ("dbce", 0x4001_0009), // DBG_COMMAND_EXCEPTION
    ("vcpp", 0x406d_1388), // the Visual C++ thread-naming exception
    ("wos", 0x4000_001e),
    ("wob", 0x4000_001f),
    ("sse", STATUS_SINGLE_STEP),
    ("ssec", STATUS_SINGLE_STEP),
    ("bpe", STATUS_BREAKPOINT),
    ("bpec", STATUS_BREAKPOINT),
    // DBG_CONTROL_C; a console's Ctrl+Break raises DBG_CONTROL_BREAK
    // (0x40010008), which takes its code.
    ("cce", 0x4001_0005),
    ("cc", 0x4001_0005),
    ("clr", 0xe043_4352),  // the CLR's managed exception
    ("clrn", 0xe044_4143), // the CLR's debugger notification
];

/// cdb's exception defaults for a live user-mode process, as its `sx` lists
/// them: each exception's break status, and its handling status, the status
/// it continues with. An exception not listed breaks at its second chance
/// and continues not handled.
const USER_DEFAULTS: &[(u32, ExceptionPolicyMode, ContinueDisposition)] = {
    use ContinueDisposition::{Handled, NotHandled};
    use ExceptionPolicyMode::{Break, Ignore, SecondChance};
    &[
        (0xc000_0005, Break, NotHandled),        // av
        (0xc000_0420, Break, NotHandled),        // asrt
        (0xcfff_ffff, Break, NotHandled),        // aph
        (STATUS_BREAKPOINT, Break, Handled),     // bpe, bpec
        (0xe06d_7363, SecondChance, NotHandled), // eh
        (0xe043_4352, SecondChance, NotHandled), // clr
        (0xe044_4143, SecondChance, Handled),    // clrn
        (0x4001_0005, Break, Handled),           // cce, cc (Ctrl+C)
        (0x4001_0008, Break, Handled),           // cce, cc (Ctrl+Break)
        (0x8000_0002, Break, NotHandled),        // dm
        (0x4001_0009, Ignore, Handled),          // dbce
        (0x8000_0001, Break, NotHandled),        // gp
        (0xc000_001d, SecondChance, NotHandled), // ii
        (0xc000_0006, Break, NotHandled),        // ip
        (0xc000_0094, Break, NotHandled),        // dz
        (0xc000_0095, Break, NotHandled),        // iov
        (0xc000_0008, Break, NotHandled),        // ch, hc
        (0xc000_001e, Break, NotHandled),        // lsq
        (0xc000_001c, Break, NotHandled),        // isc
        (0xc000_0037, SecondChance, NotHandled), // 3c
        (0xefff_ffff, Break, NotHandled),        // svh
        (STATUS_SINGLE_STEP, Break, Handled),    // sse, ssec
        (0xc000_0409, Break, NotHandled),        // sbo
        (0xc000_00fd, Break, NotHandled),        // sov
        (0xc000_0421, Break, NotHandled),        // vs
        (0x406d_1388, Ignore, Handled),          // vcpp
        (0x8000_0007, Break, NotHandled),        // wkd
        (0x4008_0201, SecondChance, NotHandled), // rto
        (0x4008_0202, SecondChance, NotHandled), // rtt
        (0x4000_001f, Break, Handled),           // wob
        (0x4000_001e, Break, Handled),           // wos
    ]
};

#[cfg(test)]
mod tests {
    use super::*;

    fn event(code: u32, first_chance: Option<bool>) -> StopEvent {
        StopEvent {
            thread_id: Some("p1.1".into()),
            exception_code: Some(code),
            first_chance,
            exception_address: Some(0xffff_f800_1234_5678),
            program_counter: Some(0xffff_f800_1234_5678),
            watchpoint_address: None,
            is_bugcheck: false,
            bugcheck: None,
            target_reloaded: false,
            target_kernel_base_hint: None,
            modules_changed: false,
            module_event: None,
            assisted_breakin: false,
            break_in: false,
            process_exit: None,
        }
    }

    #[test]
    fn parses_common_aliases_and_hex_codes() {
        assert_eq!(parse_exception_code("av").unwrap(), 0xc000_0005);
        assert_eq!(parse_exception_code("bpe").unwrap(), STATUS_BREAKPOINT);
        assert_eq!(parse_exception_code("sse").unwrap(), STATUS_SINGLE_STEP);
        assert_eq!(parse_exception_code("asrt").unwrap(), 0xc000_0420);
        assert_eq!(parse_exception_code("cc").unwrap(), 0x4001_0005);
        // Two names for one exception: the break-status one is shown.
        assert_eq!(exception_alias(0x4001_0005), Some("cce"));
        assert_eq!(exception_alias(STATUS_BREAKPOINT), Some("bpe"));
        assert!(parse_exception_code("bp").is_err());
        assert_eq!(parse_exception_code("SOV").unwrap(), 0xc000_00fd);
        assert_eq!(parse_exception_code("0xC0000094").unwrap(), 0xc000_0094);
        assert_eq!(parse_exception_code("c000001d").unwrap(), 0xc000_001d);
        assert!(parse_exception_code("not-an-event").is_err());
    }

    #[test]
    fn second_chance_policy_passes_first_and_surfaces_second() {
        let mut policies = ExceptionPolicyTable::default();
        policies.set(0xc000_0005, ExceptionPolicyMode::SecondChance);

        assert_eq!(
            policies.action_for(&event(0xc000_0005, Some(true))),
            ExceptionPolicyAction::Continue {
                notify: false,
                disposition: ContinueDisposition::NotHandled,
                command: None,
            }
        );
        assert_eq!(
            policies.action_for(&event(0xc000_0005, Some(false))),
            ExceptionPolicyAction::Surface { command: None }
        );
        assert_eq!(
            policies.action_for(&event(0xc000_0005, None)),
            ExceptionPolicyAction::Surface { command: None }
        );
    }

    fn pass(disposition: ContinueDisposition) -> ExceptionPolicyAction {
        ExceptionPolicyAction::Continue {
            notify: false,
            disposition,
            command: None,
        }
    }

    const SURFACE: ExceptionPolicyAction = ExceptionPolicyAction::Surface { command: None };
    const UNKNOWN: u32 = 0x0424_2420;
    const AV: u32 = 0xc000_0005;
    const CLRN: u32 = 0xe044_4143;

    #[test]
    fn a_live_process_passes_unknown_exceptions_to_their_second_chance() {
        let policies = ExceptionPolicyTable::new(ExceptionDefaults::UserLive);
        assert_eq!(
            policies.action_for(&event(UNKNOWN, Some(true))),
            pass(ContinueDisposition::NotHandled)
        );
        assert_eq!(policies.action_for(&event(UNKNOWN, Some(false))), SURFACE);
        // cdb's listed break exceptions still stop at their first chance.
        assert_eq!(policies.action_for(&event(AV, Some(true))), SURFACE);
        assert_eq!(policies.handling_for(AV), ContinueDisposition::NotHandled);
    }

    #[test]
    fn a_live_process_continues_debugger_notifications_handled() {
        let policies = ExceptionPolicyTable::new(ExceptionDefaults::UserLive);
        assert_eq!(
            policies.action_for(&event(CLRN, Some(true))),
            pass(ContinueDisposition::Handled)
        );
        assert_eq!(policies.action_for(&event(CLRN, Some(false))), SURFACE);
        for code in [
            parse_exception_code("vcpp").unwrap(),
            parse_exception_code("dbce").unwrap(),
        ] {
            assert_eq!(
                policies.action_for(&event(code, Some(true))),
                pass(ContinueDisposition::Handled)
            );
        }
        assert_eq!(
            policies.action_for(&event(parse_exception_code("eh").unwrap(), Some(true))),
            pass(ContinueDisposition::NotHandled)
        );
    }

    #[test]
    fn sx_overrides_a_default_and_sxr_restores_it() {
        let mut policies = ExceptionPolicyTable::new(ExceptionDefaults::UserLive);
        policies.set(CLRN, ExceptionPolicyMode::Break);
        assert_eq!(policies.action_for(&event(CLRN, Some(true))), SURFACE);
        // The break status changes; the handling status stays cdb's.
        assert_eq!(policies.handling_for(CLRN), ContinueDisposition::Handled);
        policies.set(AV, ExceptionPolicyMode::SecondChance);
        policies.set(UNKNOWN, ExceptionPolicyMode::Break);
        assert_eq!(
            policies.action_for(&event(AV, Some(true))),
            pass(ContinueDisposition::NotHandled)
        );
        assert_eq!(policies.action_for(&event(UNKNOWN, Some(true))), SURFACE);

        policies.reset();
        assert_eq!(
            policies.action_for(&event(CLRN, Some(true))),
            pass(ContinueDisposition::Handled)
        );
        assert_eq!(policies.action_for(&event(AV, Some(true))), SURFACE);
        assert_eq!(
            policies.action_for(&event(UNKNOWN, Some(true))),
            pass(ContinueDisposition::NotHandled)
        );
    }

    #[test]
    fn a_kernel_table_breaks_on_every_first_chance() {
        let mut policies = ExceptionPolicyTable::new(ExceptionDefaults::BreakAll);
        for code in [UNKNOWN, CLRN, AV] {
            assert_eq!(policies.action_for(&event(code, Some(true))), SURFACE);
        }
        policies.set(CLRN, ExceptionPolicyMode::Ignore);
        assert_eq!(
            policies.action_for(&event(CLRN, Some(true))),
            pass(ContinueDisposition::NotHandled)
        );
        policies.reset();
        assert_eq!(policies.action_for(&event(CLRN, Some(true))), SURFACE);
    }

    #[test]
    fn policies_never_absorb_debugger_control_stops() {
        let mut policies = ExceptionPolicyTable::default();
        policies.set(STATUS_BREAKPOINT, ExceptionPolicyMode::Ignore);
        policies.set(STATUS_SINGLE_STEP, ExceptionPolicyMode::Ignore);
        policies.set(0xc000_0005, ExceptionPolicyMode::Ignore);

        assert_eq!(
            policies.action_for(&event(STATUS_BREAKPOINT, Some(true))),
            ExceptionPolicyAction::Surface { command: None }
        );
        assert_eq!(
            policies.action_for(&event(STATUS_SINGLE_STEP, Some(true))),
            ExceptionPolicyAction::Surface { command: None }
        );

        let mut protected = event(0xc000_0005, Some(true));
        protected.is_bugcheck = true;
        assert_eq!(
            policies.action_for(&protected),
            ExceptionPolicyAction::Surface { command: None }
        );
        protected.is_bugcheck = false;
        protected.target_reloaded = true;
        assert_eq!(
            policies.action_for(&protected),
            ExceptionPolicyAction::Surface { command: None }
        );
        protected.target_reloaded = false;
        protected.assisted_breakin = true;
        assert_eq!(
            policies.action_for(&protected),
            ExceptionPolicyAction::Surface { command: None }
        );
    }

    #[test]
    fn command_and_explicit_final_action_are_typed_policy_outcomes() {
        let mut policies = ExceptionPolicyTable::default();
        policies.set_with_options(
            0xc000_0005,
            ExceptionPolicyMode::Break,
            Some("registers".into()),
            Some(ExceptionPolicyFinalAction::Continue(
                ContinueDisposition::Handled,
            )),
        );

        assert_eq!(
            policies.action_for(&event(0xc000_0005, Some(true))),
            ExceptionPolicyAction::Continue {
                notify: false,
                disposition: ContinueDisposition::Handled,
                command: Some("registers".into()),
            }
        );
        assert_eq!(
            parse_exception_final_action("break").unwrap(),
            ExceptionPolicyFinalAction::Break
        );
        assert_eq!(
            parse_exception_final_action("gn").unwrap(),
            ExceptionPolicyFinalAction::Continue(ContinueDisposition::NotHandled)
        );
        assert!(parse_exception_final_action("continue-somehow").is_err());
    }

    #[test]
    fn event_filters_parse_module_loads_and_unloads() {
        assert_eq!(
            parse_event_filter("ld").unwrap(),
            EventFilter::Module(ModuleEvent::Load, None)
        );
        assert_eq!(
            parse_event_filter("LD:PdbProbe.sys").unwrap(),
            EventFilter::Module(ModuleEvent::Load, Some("PdbProbe.sys".into()))
        );
        assert_eq!(
            parse_event_filter("ud").unwrap(),
            EventFilter::Module(ModuleEvent::Unload, None)
        );
        assert_eq!(
            parse_event_filter("UD:pdbprobe").unwrap(),
            EventFilter::Module(ModuleEvent::Unload, Some("pdbprobe".into()))
        );
        assert_eq!(
            parse_event_filter("av").unwrap(),
            EventFilter::Exception(0xc000_0005)
        );
        assert!(parse_event_filter("ld:").is_err());
        assert!(parse_event_filter("ud:").is_err());
    }

    #[test]
    fn module_filters_match_image_names_with_or_without_extension() {
        let filter = |module: &str| ModuleEventPolicy {
            event: ModuleEvent::Load,
            module: Some(module.into()),
            mode: ExceptionPolicyMode::Break,
            command: None,
        };
        assert!(filter("pdbprobe").matches("PdbProbe.sys"));
        assert!(filter("PDBPROBE.SYS").matches("PdbProbe.sys"));
        assert!(filter("pdbprobe").matches(r"\SystemRoot\System32\drivers\PdbProbe.sys"));
        assert!(filter("pdb*").matches("PdbProbe.sys"));
        assert!(filter("pdbprob?").matches("PdbProbe.sys"));
        assert!(filter("*.sys").matches("PdbProbe.sys"));
        assert!(!filter("pdbprobe").matches("PdbProbe2.sys"));
        assert!(!filter("probe").matches("PdbProbe.sys"));
        assert!(!filter("pdbprobe.dll").matches("PdbProbe.sys"));
    }

    #[test]
    fn a_named_module_filter_takes_precedence_over_the_bare_event() {
        let load = ModuleEvent::Load;
        let mut policies = ExceptionPolicyTable::default();
        assert_eq!(policies.module_event_policy(load, "PdbProbe.sys"), None);

        policies.set_module_event(load, None, ExceptionPolicyMode::Break, None);
        policies.set_module_event(
            load,
            Some("pdbprobe".into()),
            ExceptionPolicyMode::Ignore,
            None,
        );
        let mode = |policies: &ExceptionPolicyTable, name| {
            policies
                .module_event_policy(load, name)
                .map(|policy| policy.mode)
        };
        assert_eq!(
            mode(&policies, "PdbProbe.sys"),
            Some(ExceptionPolicyMode::Ignore)
        );
        assert_eq!(
            mode(&policies, "appid.sys"),
            Some(ExceptionPolicyMode::Break)
        );

        // Setting a module again replaces its filter, whatever its case.
        policies.set_module_event(
            load,
            Some("PDBPROBE".into()),
            ExceptionPolicyMode::Notify,
            None,
        );
        assert_eq!(policies.module_event_entries().count(), 2);
        assert_eq!(
            mode(&policies, "PdbProbe.sys"),
            Some(ExceptionPolicyMode::Notify)
        );

        // Of two named filters for one image, the later one applies.
        policies.set_module_event(load, Some("pdb*".into()), ExceptionPolicyMode::Break, None);
        assert_eq!(
            mode(&policies, "PdbProbe.sys"),
            Some(ExceptionPolicyMode::Break)
        );

        policies.reset();
        assert_eq!(mode(&policies, "PdbProbe.sys"), None);
    }

    /// Load and unload filters are separate: one never applies to the other
    /// event, and setting one does not replace the other.
    #[test]
    fn load_and_unload_filters_apply_to_their_own_event() {
        let mut policies = ExceptionPolicyTable::default();
        policies.set_module_event(
            ModuleEvent::Load,
            Some("pdbprobe".into()),
            ExceptionPolicyMode::Break,
            None,
        );
        assert_eq!(
            policies.module_event_policy(ModuleEvent::Unload, "PdbProbe.sys"),
            None
        );
        assert!(policies.module_event_awaited(ModuleEvent::Load));
        assert!(!policies.module_event_awaited(ModuleEvent::Unload));

        policies.set_module_event(
            ModuleEvent::Unload,
            Some("pdbprobe".into()),
            ExceptionPolicyMode::Notify,
            None,
        );
        assert_eq!(policies.module_event_entries().count(), 2);
        let mode = |event| {
            policies
                .module_event_policy(event, "PdbProbe.sys")
                .map(|policy| policy.mode)
        };
        assert_eq!(mode(ModuleEvent::Load), Some(ExceptionPolicyMode::Break));
        assert_eq!(mode(ModuleEvent::Unload), Some(ExceptionPolicyMode::Notify));
        assert!(policies.module_event_awaited(ModuleEvent::Unload));

        policies.set_module_event(ModuleEvent::Unload, None, ExceptionPolicyMode::Ignore, None);
        policies.set_module_event(
            ModuleEvent::Unload,
            Some("pdbprobe".into()),
            ExceptionPolicyMode::Ignore,
            None,
        );
        assert!(!policies.module_event_awaited(ModuleEvent::Unload));
    }
}
