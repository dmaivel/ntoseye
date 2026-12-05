//! MCP server: the debugger's REPL command language over the Model Context
//! Protocol, for clients that cannot run Python themselves.
//!
//! One `command` tool runs a REPL line with REPL semantics, bounded: a
//! resuming command waits up to `timeout_ms` for the next stop and otherwise
//! hands control back with the target running, a halted-only command sent
//! while it runs waits for that stop first, `break` interrupts. Guest debug output and a run-state trailer
//! ride along with every result. A long result shows its first page, and
//! `output` reads the rest (see [`output`]). `open`/`close` manage the single
//! session slot.

mod output;

use rmcp::{
    ErrorData as McpError, ServiceExt,
    handler::server::router::tool::ToolRouter,
    handler::server::wrapper::Parameters,
    model::{
        CallToolResult, ContentBlock, Implementation, ProtocolVersion, ServerCapabilities,
        ServerInfo,
    },
    tool, tool_handler, tool_router,
    transport::stdio,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::backend::dbg_backend::{thread_kind, thread_label};
use crate::backend::kd::KdMemorySource;
use crate::base::diagnostics;
use crate::base::error::Error;
use crate::hosts::repl::{
    RemoteClient, ReplStore, StopWaitBudget, open_session, run_remote_command,
};
use crate::session::{COMMAND_THREAD_STACK, RunStatus, Session};
use crate::{Backend, DbgsrvTarget, TargetSpec};

use self::output::OutputStore;

/// The long results of one client's `command` calls, for its `output` calls.
type SharedOutputs = Arc<std::sync::Mutex<OutputStore>>;

/// The kept outputs, still usable after a call panicked while holding them:
/// each change to the store leaves it whole, so a poisoned lock holds nothing
/// half-written.
fn lock_outputs(outputs: &std::sync::Mutex<OutputStore>) -> std::sync::MutexGuard<'_, OutputStore> {
    outputs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The session actor's state: the (`!Send`) session plus the REPL state the
/// `command` tool keeps between calls (built on first use).
struct Actor {
    ctx: Session,
    repl: Option<ReplStore>,
    /// Cursor into the guest debug-output stream (DbgPrint); every `command`
    /// result carries the lines captured since the previous one.
    debug_seq: u64,
}

/// A unit of work run on the actor thread. MCP handlers are async/`Send`
/// but `Session` is not, so a dedicated thread owns it; handlers send
/// closures and await one reply.
type Job = Box<dyn FnOnce(&mut Actor) -> CallToolResult + Send>;

enum Command {
    Run {
        job: Job,
        reply: oneshot::Sender<Result<CallToolResult, McpError>>,
    },
    /// Clean up the session and stop the actor. The guest resumes only after
    /// every debugger-owned breakpoint is restored; cleanup failure is reported
    /// and leaves the target halted rather than running with an orphaned int3.
    Shutdown { ack: oneshot::Sender<()> },
    /// A periodic nudge (from the background ticker) for the actor to service
    /// the guest while otherwise idle, absorbing wrong-process hits on a
    /// shared-page breakpoint so they don't leave it frozen between calls.
    Service,
}

/// How often the background ticker nudges the actor (see [`Command::Service`]).
const SERVICE_TICK: Duration = Duration::from_millis(20);

const CONTINUE_DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// The longest wait a client may ask for. Bounded so a resuming command always
/// hands control back with the target running and frees the single-session
/// actor; a client that waits this long must raise its own request timeout
/// past its default (30 s is typical). No indefinite wait is offered over MCP.
const CONTINUE_MAX_TIMEOUT_MS: u64 = 300_000;

fn cleanup_session(ctx: &mut Session) {
    if let Err(error) = ctx.cleanup_for_exit() {
        diagnostics::eprint_warning(format!(
            "debugger cleanup failed; target was not resumed: {error}"
        ));
    }
}

/// What `open` reports of the contexts a session has: a user-mode minidump's
/// process, threads, selected thread, and exception, a live user-mode
/// process's name, threads, and selected thread, or a kernel target's
/// processor count.
fn opened_contexts(ctx: &mut Session) -> Value {
    if let Some(process) = live_process_label(ctx) {
        let threads = ctx
            .target
            .live_user_process()
            .map_or(0, |live| live.thread_count());
        return json!({
            "target": "user-mode process",
            "process": process,
            "threads": threads,
            "thread": ctx.current_thread,
        });
    }
    let Some(info) = ctx.target.user_dump_info() else {
        let processors = ctx.backend.thread_list().map(|t| t.len()).unwrap_or(1);
        return json!({ "processors": processors });
    };
    json!({
        "target": "user-mode minidump",
        "process": info.process_label(),
        "threads": info.threads.len(),
        "thread": ctx.current_thread,
        "exception": ctx.target.user_exception_summary(),
    })
}

/// Spawn the actor thread that owns the session. The backend is constructed
/// *on this thread* so the non-`Send` state never crosses a thread boundary.
/// A live target that runs between calls also gets the service ticker.
/// Returns the sender the handlers use to reach it and [`opened_contexts`].
fn spawn_session(spec: TargetSpec) -> anyhow::Result<(mpsc::UnboundedSender<Command>, Value)> {
    // The contexts ride back with the ready signal because a processor count
    // can only be asked for while the target is halted, which a live target
    // stops being before the signal.
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<Value, String>>();
    let (tx, mut rx) = mpsc::unbounded_channel::<Command>();

    // Coalesces the background `Service` nudges: the ticker only enqueues one
    // when this is false (and sets it), the actor clears it as it services, so
    // a long wait can't let a burst of them pile up in the unbounded channel.
    let service_pending = Arc::new(AtomicBool::new(false));
    let service_pending_actor = service_pending.clone();

    // A dump never runs, and the memory backend has no guest to service.
    let needs_ticker = !matches!(
        spec,
        TargetSpec::Dump(_)
            | TargetSpec::Live {
                backend: Backend::Memory,
                ..
            }
    );
    let actor_thread = std::thread::Builder::new().stack_size(COMMAND_THREAD_STACK);
    actor_thread.spawn(move || {
        // A dump never runs. A created process is held at its first event so
        // the agent can set breakpoints before any of its code runs.
        let stays_halted = matches!(
            spec,
            TargetSpec::Dump(_)
                | TargetSpec::Dbgsrv {
                    target: DbgsrvTarget::Create { .. },
                    ..
                }
        );
        let mut actor = match open_session(&spec, &mut |line| eprintln!("{line}")) {
            Ok(mut ctx) => {
                let mut contexts = opened_contexts(&mut ctx);
                // An agent reads every stop; a step shows what changed.
                ctx.compact_stops = true;
                // For live targets the MCP keeps the guest running between
                // calls, as a VM or an attached process would run without a
                // debugger; tools that need a stopped target ask the client
                // to `break`.
                if !stays_halted && !ctx.backend.is_running() {
                    let _ = ctx.backend.continue_execution();
                }
                if let Value::Object(contexts) = &mut contexts {
                    contexts.insert("running".into(), ctx.backend.is_running().into());
                }
                let _ = ready_tx.send(Ok(contexts));
                Actor {
                    ctx,
                    repl: None,
                    debug_seq: 0,
                }
            }
            Err(e) => {
                let _ = ready_tx.send(Err(e.to_string()));
                return;
            }
        };

        // `blocking_recv` is valid here: a plain std thread, no runtime. Clean
        // up on an explicit `Shutdown` (Ctrl+C / client disconnect) and if the
        // channel closes outright, so the VM is never left frozen.
        loop {
            match rx.blocking_recv() {
                Some(Command::Run { job, reply }) => {
                    // A bug in one tool call must fail that call, not end the
                    // session and leave its target uncleaned.
                    let result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&mut actor)))
                            .map_err(|payload| {
                                let message = payload
                                    .downcast_ref::<&str>()
                                    .map(|message| (*message).to_string())
                                    .or_else(|| payload.downcast_ref::<String>().cloned())
                                    .unwrap_or_else(|| "unknown panic".to_string());
                                McpError::internal_error(
                                    format!("the request failed: {message}"),
                                    None,
                                )
                            });
                    let _ = reply.send(result);
                }
                Some(Command::Service) => {
                    service_pending_actor.store(false, Ordering::Release);
                    actor.ctx.service_idle();
                }
                Some(Command::Shutdown { ack }) => {
                    cleanup_session(&mut actor.ctx);
                    drop(actor);
                    let _ = ack.send(());
                    break;
                }
                None => {
                    cleanup_session(&mut actor.ctx);
                    break;
                }
            }
        }
    })?;

    match ready_rx.recv() {
        Ok(Ok(contexts)) => {
            if needs_ticker {
                spawn_service_ticker(tx.downgrade(), service_pending);
            }
            Ok((tx, contexts))
        }
        Ok(Err(e)) => Err(anyhow::anyhow!("failed to attach: {e}")),
        Err(_) => Err(anyhow::anyhow!("session thread exited before attaching")),
    }
}

/// The one shared session slot all transports funnel into. `Opening(gen)`
/// reserves the slot while `open` builds a session off-thread, so a concurrent
/// open can't race the vacancy check and leak a second actor. The generation
/// lets [`OpeningGuard`] detect that its reservation was canceled by a
/// concurrent `close`.
enum SessionSlot {
    Vacant,
    Opening(u64),
    Active(mpsc::UnboundedSender<Command>),
}

static OPENING_GENERATION: AtomicU64 = AtomicU64::new(0);

type SharedSession = Arc<std::sync::Mutex<SessionSlot>>;

/// RAII guard that rolls `SessionSlot` back to `Vacant` if the opening future
/// is canceled (e.g. MCP client timeout). [`OpeningGuard::promote`] installs
/// the active sender and defuses the rollback.
struct OpeningGuard {
    session: SharedSession,
    generation: u64,
}

impl OpeningGuard {
    fn claim(session: &SharedSession) -> Result<Self, McpError> {
        let mut guard = session.lock().unwrap();
        match *guard {
            SessionSlot::Vacant => {
                let id = OPENING_GENERATION.fetch_add(1, Ordering::Relaxed);
                *guard = SessionSlot::Opening(id);
                Ok(Self {
                    session: session.clone(),
                    generation: id,
                })
            }
            _ => Err(McpError::invalid_request(
                "a debugger session is already active or opening",
                None,
            )),
        }
    }

    fn promote(self, tx: mpsc::UnboundedSender<Command>) -> Result<(), McpError> {
        let mut guard = self.session.lock().unwrap();
        match *guard {
            SessionSlot::Opening(id) if id == self.generation => {
                *guard = SessionSlot::Active(tx);
                Ok(())
            }
            _ => Err(McpError::internal_error("session open was canceled", None)),
        }
    }
}

impl Drop for OpeningGuard {
    fn drop(&mut self) {
        let mut guard = self.session.lock().unwrap();
        if matches!(*guard, SessionSlot::Opening(id) if id == self.generation) {
            *guard = SessionSlot::Vacant;
        }
    }
}

struct InterruptResetGuard(Arc<AtomicBool>);

impl Drop for InterruptResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct NtoseyeMcp {
    session: SharedSession,
    tool_router: ToolRouter<Self>,
    /// Flipped on shutdown so an in-flight bounded wait bails out promptly
    /// and the actor can run cleanup (resume the VM) before exit.
    interrupt: Arc<AtomicBool>,
    /// Kept here, not on the session actor, so `output` answers while a
    /// long wait holds the actor, and after `close`.
    outputs: SharedOutputs,
    /// The memory source the operator named (`--memory-source`), for a KD or
    /// KDNET target the client opens: which memory to trust is the
    /// operator's call, so `open` takes no such argument.
    memory_source: KdMemorySource,
}

#[derive(Clone, Copy, Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum BackendArg {
    Kd,
    #[serde(rename = "kdnet")]
    KdNet,
    Gdb,
    Memory,
    #[serde(rename = "dbgsrv")]
    DbgSrv,
    Dump,
}

/// Where guest memory comes from for a live kd/kdnet session.
#[derive(Clone, Copy, Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum MemorySourceArg {
    Auto,
    Host,
    Kd,
}

impl From<MemorySourceArg> for KdMemorySource {
    fn from(value: MemorySourceArg) -> Self {
        match value {
            MemorySourceArg::Auto => Self::Auto,
            MemorySourceArg::Host => Self::Host,
            MemorySourceArg::Kd => Self::Kd,
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct OpenArgs {
    #[schemars(
        description = "What to attach to: kd (KD over a serial pipe), kdnet (KDNET over encrypted UDP), gdb (GDB remote stub), memory (physical memory only, no debug transport), dbgsrv (a live user-mode process behind a DbgRpc process server), or dump (a Windows kernel crash dump or user-mode minidump file)"
    )]
    backend: BackendArg,
    #[schemars(
        description = "Connection target: KD serial endpoint for kd (a Unix socket path, or a Windows named pipe path; defaults to the platform default), listen address for kdnet (default 0.0.0.0:50000), host:port for gdb (default 127.0.0.1:1234), tcp:server=<host>,port=<port> or npipe:[server=<host>,]pipe=<name>, with optional ,password=<secret>, for dbgsrv (required), absolute .dmp path for dump (required). Not used by memory."
    )]
    connect: Option<String>,
    #[schemars(
        description = "KDNET encryption key as four base-36 components. Required for kdnet only."
    )]
    key: Option<String>,
    #[schemars(
        range(min = 1),
        description = "KD/KDNET handshake timeout in positive integer seconds. Only valid for kd and kdnet; overrides NTOSEYE_KD_TIMEOUT. When omitted, uses NTOSEYE_KD_TIMEOUT or the default of 8 seconds."
    )]
    kd_handshake_timeout: Option<u64>,
    #[schemars(
        description = "Guest memory source for kd and kdnet: auto (default; validate host memory, then fall back to KD reads), host (read the hypervisor process, which needs an elevated ntoseye), or kd (read memory over KD; slower, but works while the target is halted and never relies on the hypervisor's process layout). Use kd for VMware/Hyper-V under ULM/WHP, where the VM process holds several unrelated large mappings."
    )]
    memory_source: Option<MemorySourceArg>,
    #[schemars(
        range(min = 1),
        description = "The process to debug over dbgsrv, by process id. It keeps running once attached; 'break' stops it. Exactly one of 'process' and 'create' is required for dbgsrv, and neither is valid for any other backend."
    )]
    process: Option<u32>,
    #[schemars(
        description = "A command line to start under the debugger over dbgsrv. The process is held at its first debug event, before its own code runs, so breakpoints can be set before 'g'. Exactly one of 'process' and 'create' is required for dbgsrv, and neither is valid for any other backend."
    )]
    create: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct CommandArgs {
    #[schemars(
        description = "A REPL command line in ntoseye's WinDbg-style syntax, e.g. `!process 0 0`, `dt nt!_EPROCESS ffff...`, `k`, `bp nt!NtCreateFile`, `dq rsp l8`, `u rip`, `lm`, `g`, `p`, `break`. Several commands may be separated by `;`. Run `help` for the list and `help <cmd>` for one command."
    )]
    line: String,
    #[schemars(
        range(min = 0, max = 300000),
        description = "How long the call may wait for the target to stop before returning with it still running (default 10000, max 300000; 0 = default): a resuming command (g, p, gu, pa, ...) waits for the stop it causes, and a halted-only command (k, r, bp, ...) issued while the target runs waits for the stop before running. Command loops (.for, .while, .foreach, !for_each_*, scripts) and .sleep stop when it elapses; other commands that work on a running target ignore it."
    )]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct OutputArgs {
    #[schemars(description = "The id in a paged `command` result's `[output <id>: ...]` footer.")]
    id: u64,
    #[schemars(
        description = "How many lines to skip: the offset the previous page's footer names, or one a filtered line starts with. Default 0."
    )]
    offset: Option<u64>,
    #[schemars(
        description = "The most lines to return. A page also ends at about 24k characters."
    )]
    limit: Option<u64>,
    #[schemars(
        description = "Return only the lines that contain this text, ignoring case, each after its offset."
    )]
    filter: Option<String>,
}

fn invalid_params(message: impl Into<String>) -> McpError {
    McpError::invalid_params(message.into(), None)
}

fn optional_timeout_ms(value: Option<u64>) -> Result<u64, McpError> {
    let ms = match value {
        None | Some(0) => CONTINUE_DEFAULT_TIMEOUT_MS,
        Some(ms) => ms,
    };
    if ms > CONTINUE_MAX_TIMEOUT_MS {
        Err(invalid_params(format!(
            "timeout_ms must be 0 (use default) or in range 1..={CONTINUE_MAX_TIMEOUT_MS}"
        )))
    } else {
        Ok(ms)
    }
}

/// One line of run state appended to every text result so a client always
/// knows whether the next call may inspect registers or must wait.
fn status_trailer(status: &RunStatus) -> String {
    if status.running {
        return "[target running]".to_string();
    }
    let mut line = format!(
        "[target halted @ {} {}",
        thread_kind(&status.current_thread),
        thread_label(&status.current_thread)
    );
    match (status.rip, status.symbol.as_deref()) {
        (Some(rip), Some(symbol)) => line.push_str(&format!(" {rip:#x} {symbol}")),
        (Some(rip), None) => line.push_str(&format!(" {rip:#x}")),
        (None, _) => {}
    }
    for saved in status.saved_vtl.iter().filter(|saved| saved.summarized()) {
        line.push_str(&format!(" | saved {}", saved.summary()));
    }
    if let Some(served) = &status.serving {
        line.push_str(&format!(
            " | serving {} {}",
            served.label(),
            served.describe()
        ));
    }
    if let Some(vp) = &status.running_vp {
        line.push_str(&format!(" | runs {vp}"));
    }
    if let Some(process) = &status.stopped_process {
        line.push_str(&format!(" | process {} ({})", process.name, process.pid));
    }
    if let Some(scope) = &status.attached_process {
        line.push_str(&format!(" | scope {} ({})", scope.name, scope.pid));
    }
    if !status.coherent {
        line.push_str(" | boot in progress");
    }
    if let Some(partition) = status.partition {
        line.push_str(&format!(" | inspecting partition {partition:#x}"));
    }
    line.push(']');
    line
}

/// [`status_trailer`] on a user-mode minidump, which has threads rather than
/// processors and never runs: the process, the selected thread and where its
/// context stopped, and the exception the dump was written for. `None` on a
/// kernel target.
fn user_dump_trailer(ctx: &Session, status: &RunStatus) -> Option<String> {
    let info = ctx.target.user_dump_info()?;
    let position = |id: &str| {
        info.thread_for_backend_id(id)
            .and_then(|thread| info.thread_index(thread.tid))
            .map_or_else(|| id.to_string(), |index| format!("~{index} {id}"))
    };
    let mut line = format!(
        "[minidump {}, {} threads | thread {}",
        info.process_label(),
        info.threads.len(),
        position(&status.current_thread)
    );
    match (status.rip, status.symbol.as_deref()) {
        (Some(rip), Some(symbol)) => line.push_str(&format!(" {rip:#x} {symbol}")),
        (Some(rip), None) => line.push_str(&format!(" {rip:#x}")),
        (None, _) => {}
    }
    if let Some(exception) = &info.exception {
        line.push_str(&format!(
            " | exception {:#010x} on {}",
            exception.code,
            position(&info.backend_thread_id(exception.thread_id))
        ));
    }
    line.push(']');
    Some(line)
}

/// A live user-mode process as `open` and the trailer name it:
/// `PING.EXE (PID 4321)`. `None` on any other target.
fn live_process_label(ctx: &Session) -> Option<String> {
    let process = ctx.target.live_user_process()?;
    let pid = process.pid();
    // A process stopped at its creation has no loader list yet; its image is
    // then the one module it has.
    let name = match process.modules.first() {
        Some(module) => Some(module.name.clone()),
        None => ctx.target.live_process_image().map(|module| module.name),
    };
    Some(match name {
        Some(name) => format!("{name} (PID {pid})"),
        None => format!("PID {pid}"),
    })
}

/// [`status_trailer`] on a live user-mode process, which has threads rather
/// than processors: the stopped thread's `~` number, and the process, or how
/// the process exited once it has. `None` on any other target, and while the
/// process runs, which [`status_trailer`] already says.
fn user_live_trailer(ctx: &mut Session, status: &RunStatus) -> Option<String> {
    if status.running {
        return None;
    }
    let process = live_process_label(ctx)?;
    // A halted process with no location is one that exited, which every
    // backend call then answers with its exit code.
    if status.rip.is_none()
        && let Err(Error::ProcessExited(code)) =
            ctx.backend.set_current_thread(&status.current_thread)
    {
        return Some(format!("[target exited ({code:#x}) | process {process}]"));
    }
    let id = &status.current_thread;
    let mut line = match ctx.target.user_thread_index_for_backend_id(id) {
        Some(index) => format!("[target halted @ thread ~{index} {id}"),
        None => format!("[target halted @ thread {id}"),
    };
    match (status.rip, status.symbol.as_deref()) {
        (Some(rip), Some(symbol)) => line.push_str(&format!(" {rip:#x} {symbol}")),
        (Some(rip), None) => line.push_str(&format!(" {rip:#x}")),
        (None, _) => {}
    }
    line.push_str(&format!(" | process {process}]"));
    Some(line)
}

/// Run one line through the shared remote REPL dispatch: its output, the
/// guest's debug output since the last call, paged to fit, and the run-state
/// trailer.
fn run_command(
    actor: &mut Actor,
    line: &str,
    budget: StopWaitBudget,
    outputs: &std::sync::Mutex<OutputStore>,
) -> CallToolResult {
    let remote = run_remote_command(
        &mut actor.ctx,
        &mut actor.repl,
        RemoteClient::Mcp,
        line,
        budget,
    );
    let mut text = remote.text;
    let page = actor.ctx.read_debug_output(actor.debug_seq);
    actor.debug_seq = page.next_seq;
    for line in &page.lines {
        text.push_str(&format!("[dbgprint] {}\n", line.text));
    }
    let mut text = lock_outputs(outputs).fit(&text);
    let trailer = user_dump_trailer(&actor.ctx, &remote.status)
        .or_else(|| user_live_trailer(&mut actor.ctx, &remote.status))
        .unwrap_or_else(|| status_trailer(&remote.status));
    text.push_str(&trailer);
    let content = vec![ContentBlock::text(text)];
    if remote.ok && !remote.reported_error {
        CallToolResult::success(content)
    } else {
        CallToolResult::error(content)
    }
}

#[tool_router]
impl NtoseyeMcp {
    fn new(session: SharedSession, interrupt: Arc<AtomicBool>) -> Self {
        Self {
            session,
            tool_router: Self::tool_router(),
            interrupt,
            outputs: SharedOutputs::default(),
            memory_source: KdMemorySource::Auto,
        }
    }

    /// Ship a job to the session actor and await its reply.
    async fn run<F>(&self, job: F) -> Result<CallToolResult, McpError>
    where
        F: FnOnce(&mut Actor) -> CallToolResult + Send + 'static,
    {
        let tx = {
            let guard = self.session.lock().unwrap();
            match &*guard {
                SessionSlot::Active(tx) => tx.clone(),
                SessionSlot::Opening(_) => {
                    return Err(McpError::invalid_request(
                        "a debugger session is still opening; retry shortly",
                        None,
                    ));
                }
                SessionSlot::Vacant => {
                    return Err(McpError::invalid_request(
                        "no debugger session is active; call open to attach",
                        None,
                    ));
                }
            }
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(Command::Run {
            job: Box::new(job),
            reply: reply_tx,
        })
        .map_err(|_| McpError::internal_error("debugger session is gone", None))?;
        reply_rx
            .await
            .map_err(|_| McpError::internal_error("debugger session dropped the request", None))?
    }

    #[tool(
        description = "Run one line of ntoseye's WinDbg-style REPL (`;` separates commands) and return its text (styling stripped) followed by a `[target ...]` trailer with the run state (`[minidump ...]` on a user-mode minidump: its process, thread count, selected thread, and exception; on a dbgsrv process, the halted form names the `~` thread and the process, and `[target exited (<code>) | process ...]` follows its exit). This is the whole debugger: `help` lists every command; `help <cmd>` explains one. Common: `!process 0 0` / `!process <pid|name>` (processes), `.process /p <pid>` / `.process 0` (address-space scope), `lm` (modules), `dt <type> [addr]` (struct layout/read), `x <mod>!<pat>` (symbols), `dq/dd/db <addr> [l<n>]` (memory), `u <addr>` (disassemble), `k` (backtrace; halted), `r` (registers; halted), `bp/bl/bc/bd/be` (breakpoints; halted), `!analyze`. Run control is bounded by timeout_ms: `g`/`p`/`t`/`gu`/`pa`... resume and wait for the next stop; if none arrives the result ends with `[target running]` and the target keeps running. A step on the same thread shows only what changed. Like typing at a running WinDbg, a halted-only command (`k`, `r`, `bp`, ...) or another resuming command sent while the target runs waits for the stop a breakpoint causes, then runs (a resuming one is instead refused once, so the stop is seen before it is continued past); with no breakpoint set it is refused at once, so send `break` first (an empty line waits anyway). Each command on a `;` line is admitted against the target's state at that point, so `break; bp <addr>; g` works as one line. A command that reports an error ends its line, and the result is then an error. A stop that happened between calls is shown at the top of the next result. A result over about 24k characters shows its first page and an `[output <id>: ...]` footer for the `output` tool. Guest DbgPrint lines captured since the previous call are appended as `[dbgprint] ...`.",
        annotations(
            title = "Run a debugger command",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn command(
        &self,
        Parameters(CommandArgs { line, timeout_ms }): Parameters<CommandArgs>,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let timeout_ms = optional_timeout_ms(timeout_ms)?;
        // Per-request cancel flag the REPL's bounded wait polls. Set when the
        // client cancels this request (`ct`) or the server is shutting down
        // (`self.interrupt`), so an in-flight wait returns and frees the actor
        // instead of pinning it for the whole timeout.
        let cancel = Arc::new(AtomicBool::new(false));
        let watcher = {
            let cancel = cancel.clone();
            let shutdown = self.interrupt.clone();
            tokio::spawn(async move {
                loop {
                    if shutdown.load(Ordering::Relaxed) {
                        cancel.store(true, Ordering::Relaxed);
                        return;
                    }
                    tokio::select! {
                        _ = ct.cancelled() => {
                            cancel.store(true, Ordering::Relaxed);
                            return;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                }
            })
        };
        let outputs = self.outputs.clone();
        let result = self
            .run(move |actor| {
                let budget = StopWaitBudget::new(Duration::from_millis(timeout_ms), cancel);
                run_command(actor, &line, budget, &outputs)
            })
            .await;
        watcher.abort();
        result
    }

    #[tool(
        description = "Read more of a long `command` result. A result over about 24k characters shows its first page and ends with an `[output <id>: ...]` footer; this returns the lines from `offset` on, or with `filter` only the lines that contain that text (ignoring case), each after its offset, so a long listing such as `x nt!*` or `!process 0 7` is searched instead of run again. The server keeps the latest long results in memory, and reading them needs no session.",
        annotations(
            title = "Read a long result",
            read_only_hint = true,
            open_world_hint = false
        )
    )]
    async fn output(
        &self,
        Parameters(OutputArgs {
            id,
            offset,
            limit,
            filter,
        }): Parameters<OutputArgs>,
    ) -> Result<CallToolResult, McpError> {
        let to_usize = |value: u64| usize::try_from(value).unwrap_or(usize::MAX);
        let text = lock_outputs(&self.outputs)
            .read(
                id,
                offset.map_or(0, to_usize),
                limit.map(to_usize),
                filter.as_deref(),
            )
            .map_err(invalid_params)?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    #[tool(
        description = "Attach to a target: a live Windows VM over kd/kdnet/gdb/memory, a live user-mode process behind a DbgRpc process server (backend=dbgsrv, connect=<endpoint>, and process=<pid> to attach, which leaves it running, or create=<command line> to start one, which is held at its creation so breakpoints can be set before `g`; kernel commands are refused), or a dump file (backend=dump, connect=<path>): a kernel crash dump, or a Windows user-mode minidump (one process's modules, threads, and memory, with no kernel; it never runs, so run control, breakpoints, and writes are refused, as are kernel commands). Must be called before other tools when the server was started without a target. Only one session can be active at a time. Returns {status:\"connected\", backend, connect, running, processors}; for a dbgsrv process {status, backend, connect, running, target, process, threads, thread (the selected one)}; for a user-mode minidump {status, backend, connect, running, target, process, threads, thread, exception (or null)} instead of processors.",
        annotations(
            title = "Attach to a target",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn open(
        &self,
        Parameters(args): Parameters<OpenArgs>,
    ) -> Result<CallToolResult, McpError> {
        let connect = args.connect.clone();
        let spec = self.open_spec(args)?;
        let label = spec_label(&spec);

        let opening = OpeningGuard::claim(&self.session)?;
        let (tx, contexts) = tokio::task::spawn_blocking(move || spawn_session(spec))
            .await
            .map_err(|e| McpError::internal_error(format!("spawn_blocking failed: {e}"), None))?
            .map_err(|e| {
                McpError::internal_error(format!("failed to open ({label}): {e}"), None)
            })?;
        opening.promote(tx)?;

        let mut result = json!({
            "status": "connected",
            "backend": label,
            "connect": connect,
        });
        if let (Some(result), Value::Object(contexts)) = (result.as_object_mut(), contexts) {
            result.extend(contexts);
        }
        Ok(CallToolResult::structured(result))
    }

    #[tool(
        description = "Close the active debugger session (restores breakpoints and resumes the guest; a dbgsrv process is detached and keeps running, including one that create started) so a new one can be opened. Returns {status:\"closed\"}, or {status:\"pending\", warning} if the shutdown timed out (retry shortly). Cancels an in-progress open if one is pending.",
        annotations(
            title = "Detach from the target",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn close(&self) -> Result<CallToolResult, McpError> {
        let tx = {
            let mut guard = self.session.lock().unwrap();
            match &*guard {
                SessionSlot::Active(tx) => tx.clone(),
                SessionSlot::Opening(_) => {
                    *guard = SessionSlot::Vacant;
                    return Ok(CallToolResult::structured(serde_json::json!({
                        "status": "closed",
                        "note": "canceled a pending open; the old connection may take a moment to release, so retry if the next open reports AlreadyRunning",
                    })));
                }
                SessionSlot::Vacant => {
                    return Err(McpError::invalid_request(
                        "no debugger session is active; nothing to close",
                        None,
                    ));
                }
            }
        };

        self.interrupt.store(true, Ordering::Relaxed);
        let _reset = InterruptResetGuard(self.interrupt.clone());

        let (ack_tx, ack_rx) = oneshot::channel();
        let clean = if tx.send(Command::Shutdown { ack: ack_tx }).is_ok() {
            tokio::time::timeout(Duration::from_secs(5), ack_rx)
                .await
                .is_ok_and(|r| r.is_ok())
        } else {
            true
        };
        drop(tx);

        Ok(CallToolResult::structured(if clean {
            // Vacate only after the actor has acked (and released its
            // instance lock), so a subsequent open() can acquire the same
            // target.
            *self.session.lock().unwrap() = SessionSlot::Vacant;
            serde_json::json!({ "status": "closed" })
        } else {
            // The actor is still running (and still holds the instance lock),
            // so leave the slot Active; vacating now would let a concurrent
            // open() past `claim` only to fail on the lock.
            serde_json::json!({
                "status": "pending",
                "warning": "shutdown timed out; the session is still closing. Retry close shortly",
            })
        }))
    }
}

#[tool_handler(router = self.tool_router)]
impl rmcp::ServerHandler for NtoseyeMcp {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::LATEST)
            .with_server_info(Implementation::new(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "ntoseye: a WinDbg-like kernel debugger for a Windows VM (KVM/QEMU, \
                 VMware, UTM), a kernel crash dump, a Windows user-mode minidump, or a \
                 live user-mode process behind a dbgsrv process server. \
                 Drive it with the `command` tool, which \
                 runs one REPL line in WinDbg-style syntax and returns its text plus a \
                 `[target ...]` trailer; `help` lists commands. A user-mode minidump \
                 holds one process and no kernel: its trailer is `[minidump ...]`, naming \
                 the selected thread and the exception; `~` lists its threads and `~Ns` \
                 selects one; `k`, `r`, `.ecxr`, `.exr -1`, `!analyze`, `lm`, `dt`, and \
                 memory commands work; it never runs, and kernel commands are refused. \
                 A dbgsrv process is the same user-mode session with live memory and \
                 threads: one that `open` attaches to keeps running (`break` stops it), \
                 one that `open` creates is held at its creation, before its DLLs load, \
                 so set breakpoints first (`bu iphlpapi!IcmpSendEcho2Ex` waits for the \
                 module; no `/p` is needed) and then `g`, whose first stop is the \
                 loader's initial breakpoint; its trailer names the `~` thread and the \
                 process, and says `exited` once the process ends. \
                 The guest runs freely by \
                 default: memory, process, module, and struct commands work live, while \
                 registers, backtraces, stepping, and breakpoint changes need the VM \
                 halted (`break` first, or be stopped at a breakpoint). Resuming commands \
                 (`g`, `p`, `t`, `gu`, ...) wait up to timeout_ms for the next stop and \
                 render it; if the trailer says running and a breakpoint is set, the \
                 next halted-only command (`k`, `r`, ...) waits for its stop before \
                 running, so just carry on (no stop is lost between calls); with no \
                 breakpoint set, such a command is refused at once. To set a breakpoint \
                 on a freely running guest, halt it on the same line: \
                 `break; bp nt!NtCreateFile; g`, then `k` once it hits. A command that \
                 reports an error ends its line. A user-mode symbol like \
                 `user32!PeekMessageW` lives in a process, so name it: \
                 `break; bu /p <pid> user32!PeekMessageW; g` resolves the symbol in that \
                 process without a prior `.process /p`. The gdb backend cannot patch \
                 user space, so there use a debug register instead: \
                 `break; ba /p <pid> e1 user32!PeekMessageW; g`. A backtrace through a module \
                 whose PDB is not cached shows `module+offset` and fetches it in the \
                 background; run `k` again for the names. A result over about 24k \
                 characters shows its first page and an `[output <id>: ...]` footer: \
                 the `output` tool reads on, or finds lines with a filter, without \
                 running the command again. After a \
                 reboot the target stops (over KD, at the new kernel's first boot \
                 notification) and the trailer says boot in progress until its module \
                 list exists: kernel \
                 symbols and `bp nt!...` work there, process and module lists do not yet. \
                 `g` lets boot continue; while running, wait rather than enumerating \
                 stale state. If no session is open and the user has not said \
                 how the VM is exposed (kd socket path, kdnet key, gdb address, a dump \
                 file, or a dbgsrv endpoint and the process), ask them before calling \
                 `open` rather than guessing; the defaults only fit the documented QEMU \
                 setup.",
            )
    }
}

/// Whether a host string (`localhost`, an IP literal, optionally bracketed)
/// names the loopback interface.
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// A loopback HTTP authority, without userinfo or a malformed host suffix.
fn is_loopback_authority(value: &str) -> bool {
    if value.contains('@') {
        return false;
    }
    let Ok(authority) = axum::http::uri::Authority::try_from(value) else {
        return false;
    };
    let host = authority.host();
    // Authority::host() stops at an IPv6 closing bracket even if invalid
    // text follows it, so validate the entire remainder as an optional port.
    let suffix = &value[host.len()..];
    is_loopback_host(host)
        && (suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .is_some_and(|port| port.bytes().all(|b| b.is_ascii_digit())))
}

/// DNS-rebinding protection: only answer requests addressed to a loopback
/// host (localhost, 127.0.0.0/8, ::1/128).
async fn require_loopback_host(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let host = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| request.uri().authority().map(|a| a.as_str()));
    match host {
        Some(host) if is_loopback_authority(host) => next.run(request).await,
        _ => (
            axum::http::StatusCode::FORBIDDEN,
            "Forbidden: Host header is not allowed",
        )
            .into_response(),
    }
}

fn is_loopback_http_bind(addr: &str) -> bool {
    if let Ok(socket) = addr.parse::<std::net::SocketAddr>() {
        return socket.ip().is_loopback();
    }
    addr.rsplit_once(':')
        .is_some_and(|(host, _port)| is_loopback_host(host))
}

/// Whether a browser `Origin` header (`scheme://host[:port]`, no path) names a
/// loopback host. Gates cross-origin access to the loopback HTTP bind so a
/// website the user merely visits can't reach the debugger via 127.0.0.1.
fn is_loopback_origin(origin: &str) -> bool {
    let Some((_scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    // host[:port]; a bracketed IPv6 literal ([::1]:port) keeps the colons
    // inside the brackets, so peel those off before splitting on the port.
    let host = if let Some(after_bracket) = rest.strip_prefix('[') {
        match after_bracket.split_once(']') {
            Some((host, _port)) => host,
            None => return false,
        }
    } else {
        rest.split(':').next().unwrap_or(rest)
    };
    is_loopback_host(host)
}

fn check_http_bind_policy(addr: &str, unsafe_http: bool) -> anyhow::Result<()> {
    if is_loopback_http_bind(addr) {
        return Ok(());
    }
    if unsafe_http {
        eprintln!(
            "ntoseye-mcp: warning: HTTP bind {addr} is not loopback; debugger control tools are reachable by clients that can access this address"
        );
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "refusing non-loopback MCP HTTP bind {addr}; use 127.0.0.1:PORT for local browser clients or pass --unsafe-http to expose debugger control tools on the network"
        ))
    }
}

/// Attach (on a dedicated thread) per `spec`, if given, and serve the MCP
/// protocol until the client disconnects. Synchronous entry point; it owns
/// its own tokio runtime, so the rest of the binary stays runtime-free.
///
/// `http` selects the transport: `None` serves over **stdio** (the client
/// launches this binary as a subprocess), `Some(addr)` serves **Streamable
/// HTTP** on `addr` for web clients. HTTP binds are loopback-only unless
/// `unsafe_http` is set. Both transports drive the same single session actor.
pub fn run(
    spec: Option<TargetSpec>,
    memory_source: KdMemorySource,
    http: Option<String>,
    unsafe_http: bool,
) -> anyhow::Result<()> {
    if let Some(addr) = http.as_deref() {
        check_http_bind_policy(addr, unsafe_http)?;
    }

    // The stdio transport speaks MCP on stdout, so all logging goes to stderr.
    let session: SharedSession = Arc::new(std::sync::Mutex::new(SessionSlot::Vacant));
    match spec {
        Some(spec) => {
            eprintln!("ntoseye-mcp: attaching ({})...", spec_label(&spec));
            let (tx, _contexts) = spawn_session(spec)?;
            *session.lock().unwrap() = SessionSlot::Active(tx);
        }
        None => eprintln!("ntoseye-mcp: starting without a session (use open to attach)"),
    }

    // Shared with the handlers so shutdown can interrupt an in-flight
    // `wait_for_stop` (otherwise the actor stays busy and never reaches
    // cleanup, leaving the VM frozen).
    let interrupt = Arc::new(AtomicBool::new(false));
    let interrupt_for_signal = interrupt.clone();
    let session_for_shutdown = session.clone();

    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async move {
        let serve = async {
            match http {
                Some(addr) => {
                    eprintln!("ntoseye-mcp: serving Streamable HTTP at http://{addr}/mcp");
                    serve_http(session, addr, unsafe_http, interrupt, memory_source).await
                }
                None => {
                    eprintln!("ntoseye-mcp: serving over stdio");
                    let service = NtoseyeMcp::new(session, interrupt)
                        .with_memory_source(memory_source)
                        .serve(stdio())
                        .await?;
                    service.waiting().await?;
                    Ok(())
                }
            }
        };

        // Serve until the client disconnects (or the server errors), or until
        // a termination signal; either way fall through to teardown.
        let result = tokio::select! {
            r = serve => r,
            signal = termination_signal() => {
                eprintln!("ntoseye-mcp: {signal} received");
                Ok(())
            }
        };

        // Ask the actor to remove our breakpoints and resume the VM before we
        // exit, so a signal doesn't leave a live guest frozen with int3s
        // installed (a no-op for dumps). Set the interrupt first so any
        // in-flight wait returns and the actor is free to process the Shutdown.
        eprintln!("ntoseye-mcp: cleaning up...");
        interrupt_for_signal.store(true, Ordering::Relaxed);
        // Clone the sender out so the slot's mutex isn't held across the await.
        let shutdown_tx = match &*session_for_shutdown.lock().unwrap() {
            SessionSlot::Active(tx) => Some(tx.clone()),
            _ => None,
        };
        if let Some(tx) = shutdown_tx {
            let (ack_tx, ack_rx) = oneshot::channel();
            if tx.send(Command::Shutdown { ack: ack_tx }).is_ok() {
                let _ = tokio::time::timeout(Duration::from_secs(5), ack_rx).await;
            }
        }
        result
    });
    runtime.shutdown_background();
    result
}

/// Resolves on SIGINT, SIGTERM, or SIGHUP (the signals the REPL and DAP server
/// also detach on) with the signal's name. Clients and process managers stop a
/// stdio server with SIGTERM, whose default action would skip the cleanup.
async fn termination_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        async fn recv(kind: SignalKind) {
            match signal(kind) {
                Ok(mut stream) => {
                    stream.recv().await;
                }
                Err(_) => std::future::pending().await,
            }
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = recv(SignalKind::terminate()) => "SIGTERM",
            _ = recv(SignalKind::hangup()) => "SIGHUP",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "Ctrl+C"
    }
}

/// Background servicing ticker: periodically nudge the actor to service the
/// guest while idle (see [`Command::Service`]). `service_pending` keeps at
/// most one `Service` queued even if the actor is busy in a long wait; the
/// thread exits once the actor's channel closes (send fails).
/// The ticker holds the sender weakly so it never keeps the channel open: an
/// open the client canceled drops the last real sender, and the actor then
/// cleans up and exits, which ends the ticker too.
fn spawn_service_ticker(tx: mpsc::WeakUnboundedSender<Command>, service_pending: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(SERVICE_TICK);
            if service_pending.swap(true, Ordering::AcqRel) {
                continue;
            }
            let Some(tx) = tx.upgrade() else {
                break;
            };
            if tx.send(Command::Service).is_err() {
                break;
            }
        }
    });
}

/// How `open` and the startup log name the target.
fn spec_label(spec: &TargetSpec) -> String {
    match spec {
        TargetSpec::Dump(_) => "dump".to_string(),
        TargetSpec::Live { backend, .. } => backend.to_string(),
        TargetSpec::Dbgsrv { .. } => Backend::DbgSrv.to_string(),
    }
}

impl NtoseyeMcp {
    fn with_memory_source(mut self, memory_source: KdMemorySource) -> Self {
        self.memory_source = memory_source;
        self
    }

    /// The target an `open` names, validated as every host validates one.
    fn open_spec(&self, args: OpenArgs) -> Result<TargetSpec, McpError> {
        let OpenArgs {
            backend,
            connect,
            key,
            kd_handshake_timeout,
            memory_source,
            process,
            create,
        } = args;
        let spec = match backend {
            BackendArg::Dump => {
                if kd_handshake_timeout.is_some() {
                    return Err(invalid_params("dump does not use 'kd_handshake_timeout'"));
                }
                if key.is_some() {
                    return Err(invalid_params("dump does not use 'key'"));
                }
                if memory_source.is_some() {
                    return Err(invalid_params("dump does not use 'memory_source'"));
                }
                if process.is_some() {
                    return Err(invalid_params("dump does not use 'process'"));
                }
                if create.is_some() {
                    return Err(invalid_params("dump does not use 'create'"));
                }
                let path = connect
                    .ok_or_else(|| invalid_params("dump requires 'connect' (the .dmp path)"))?;
                TargetSpec::Dump(PathBuf::from(path))
            }
            BackendArg::DbgSrv => {
                for (name, given) in [
                    ("key", key.is_some()),
                    ("kd_handshake_timeout", kd_handshake_timeout.is_some()),
                    ("memory_source", memory_source.is_some()),
                ] {
                    if given {
                        return Err(invalid_params(format!("dbgsrv does not use '{name}'")));
                    }
                }
                let connect = connect
                    .ok_or_else(|| invalid_params("dbgsrv requires 'connect' (the endpoint)"))?;
                let target = DbgsrvTarget::from_options(process, create).map_err(|err| {
                    invalid_params(match err {
                        Error::InvalidArgument(message) => message,
                        other => other.to_string(),
                    })
                })?;
                TargetSpec::Dbgsrv { connect, target }
            }
            live => {
                if process.is_some() {
                    return Err(invalid_params("'process' is only valid for dbgsrv"));
                }
                if create.is_some() {
                    return Err(invalid_params("'create' is only valid for dbgsrv"));
                }
                let backend = match live {
                    BackendArg::Kd => Backend::Kd,
                    BackendArg::KdNet => Backend::KdNet,
                    BackendArg::Gdb => Backend::Gdb,
                    BackendArg::Memory => Backend::Memory,
                    BackendArg::DbgSrv | BackendArg::Dump => unreachable!("handled above"),
                };
                // Only KD and KDNET read memory either way; the others
                // refuse a memory source. A call's own source wins over the
                // server's `--memory-source`, which decides for the sessions
                // a client opens later.
                let memory_source = match backend {
                    Backend::Kd | Backend::KdNet => memory_source
                        .map(KdMemorySource::from)
                        .unwrap_or(self.memory_source),
                    Backend::Gdb | Backend::Memory | Backend::DbgSrv => {
                        if memory_source.is_some() {
                            return Err(invalid_params(
                                "'memory_source' is only valid for kd and kdnet",
                            ));
                        }
                        KdMemorySource::Auto
                    }
                };
                TargetSpec::Live {
                    backend,
                    connect,
                    kdnet_key: key,
                    memory_source,
                    kd_handshake_timeout,
                }
            }
        };
        spec.validate().map_err(|error| match error {
            Error::InvalidArgument(message) => invalid_params(message),
            other => invalid_params(other.to_string()),
        })?;
        Ok(spec)
    }
}

/// Serve the Streamable HTTP transport on `addr`, mounting the MCP service at
/// `/mcp`. Every HTTP session gets a clone of the handler (cheap; it holds
/// only the actor's channel sender), so all connections funnel to the one
/// live debugger session.
async fn serve_http(
    session: SharedSession,
    addr: String,
    unsafe_http: bool,
    interrupt: Arc<AtomicBool>,
    memory_source: KdMemorySource,
) -> anyhow::Result<()> {
    let router = http_router(session, unsafe_http, interrupt, memory_source);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, router).await?;
    Ok(())
}

fn http_router(
    session: SharedSession,
    unsafe_http: bool,
    interrupt: Arc<AtomicBool>,
    memory_source: KdMemorySource,
) -> axum::Router {
    use rmcp::transport::StreamableHttpService;
    use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
    use tower_http::cors::{AllowOrigin, Any, CorsLayer};

    let template = NtoseyeMcp::new(session, interrupt).with_memory_source(memory_source);
    // rmcp's own Host check accepts only the literal names localhost,
    // 127.0.0.1 and ::1; `require_loopback_host` checks the whole loopback
    // range instead.
    let config = rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default()
        .disable_allowed_hosts();
    let service = StreamableHttpService::new(
        move || Ok(template.clone()),
        LocalSessionManager::default().into(),
        config,
    );

    // Methods/headers stay permissive for the Streamable HTTP handshake.
    // Origin is the exposure that matters: loopback binds trust only loopback
    // browser origins, while `--unsafe-http` widens it to any origin.
    let allow_origin = if unsafe_http {
        AllowOrigin::any()
    } else {
        AllowOrigin::predicate(|origin, _parts| origin.to_str().is_ok_and(is_loopback_origin))
    };
    let cors = CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers(Any);

    let router = axum::Router::new().nest_service("/mcp", service);
    let router = if unsafe_http {
        router
    } else {
        router.layer(axum::middleware::from_fn(require_loopback_host))
    };
    router.layer(cors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_host_policy_respects_unsafe_http() {
        use axum::http::{Request, StatusCode, header};
        use tower::ServiceExt;

        const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#;

        for (unsafe_http, host, allowed) in [
            (false, "localhost:8080", true),
            (false, "192.168.1.2:8080", false),
            (false, "debugger.example.com:8080", false),
            (true, "192.168.1.2:8080", true),
            (true, "debugger.example.com:8080", true),
        ] {
            let router = http_router(
                Arc::new(std::sync::Mutex::new(SessionSlot::Vacant)),
                unsafe_http,
                Arc::new(AtomicBool::new(false)),
                KdMemorySource::Auto,
            );
            let response = router
                .oneshot(
                    Request::post("/mcp")
                        .header(header::HOST, host)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::ACCEPT, "application/json, text/event-stream")
                        .body(axum::body::Body::from(INITIALIZE))
                        .unwrap(),
                )
                .await
                .unwrap();
            // A permitted host's initialize opens a session.
            let expected = if allowed {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(
                response.status(),
                expected,
                "unsafe_http={unsafe_http}, host={host}, status={}",
                response.status()
            );
        }
    }

    #[test]
    fn loopback_host_headers() {
        for host in [
            "localhost",
            "localhost:8080",
            "127.0.0.1:8080",
            "127.0.0.2:8080",
            "127.1.2.3",
            "[::1]:8080",
            "[::1]",
        ] {
            assert!(is_loopback_authority(host), "{host}");
        }
        for host in [
            "example.com",
            "example.com:8080",
            "10.0.0.1:8080",
            "[::2]:8080",
            "127.0.0.1.example.com",
            "[::1]@example.com",
            "[::1].example.com",
            "[::1]:8080.example.com",
            "[::1",
        ] {
            assert!(!is_loopback_authority(host), "{host}");
        }
    }

    fn empty_mcp() -> NtoseyeMcp {
        NtoseyeMcp::new(
            Arc::new(std::sync::Mutex::new(SessionSlot::Vacant)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// The memory source the operator started the server with applies to a
    /// KD or KDNET target the client opens later; a GDB or memory target,
    /// which takes none, still opens.
    #[test]
    fn open_takes_the_operators_memory_source() {
        let mcp = empty_mcp().with_memory_source(KdMemorySource::Kd);
        let open = |backend, key: Option<&str>| {
            mcp.open_spec(OpenArgs {
                backend,
                connect: None,
                key: key.map(str::to_string),
                kd_handshake_timeout: None,
                memory_source: None,
                process: None,
                create: None,
            })
        };
        let source = |spec: TargetSpec| match spec {
            TargetSpec::Live { memory_source, .. } => memory_source,
            TargetSpec::Dump(_) => panic!("a live target"),
            TargetSpec::Dbgsrv { .. } => panic!("a process-server target"),
        };

        assert_eq!(
            source(open(BackendArg::Kd, None).unwrap()),
            KdMemorySource::Kd
        );
        assert_eq!(
            source(open(BackendArg::KdNet, Some("1.2.3.4")).unwrap()),
            KdMemorySource::Kd
        );
        for backend in [BackendArg::Gdb, BackendArg::Memory] {
            assert_eq!(source(open(backend, None).unwrap()), KdMemorySource::Auto);
        }
    }

    fn fake_active_mcp() -> (NtoseyeMcp, mpsc::UnboundedReceiver<Command>) {
        let (tx, rx) = mpsc::unbounded_channel::<Command>();
        let mcp = NtoseyeMcp::new(
            Arc::new(std::sync::Mutex::new(SessionSlot::Active(tx))),
            Arc::new(AtomicBool::new(false)),
        );
        (mcp, rx)
    }

    fn open_kd(
        mcp: &NtoseyeMcp,
        connect: &str,
    ) -> impl Future<Output = Result<CallToolResult, McpError>> {
        mcp.open(Parameters(OpenArgs {
            backend: BackendArg::Kd,
            connect: Some(connect.into()),
            key: None,
            kd_handshake_timeout: None,
            memory_source: None,
            process: None,
            create: None,
        }))
    }

    #[test]
    fn loopback_origins_are_trusted() {
        assert!(is_loopback_origin("http://localhost"));
        assert!(is_loopback_origin("http://localhost:8080"));
        assert!(is_loopback_origin("http://127.0.0.1:3000"));
        assert!(is_loopback_origin("https://127.0.0.1"));
        assert!(is_loopback_origin("http://[::1]:9000"));
        assert!(is_loopback_origin("http://LOCALHOST:1234"));
    }

    #[test]
    fn non_loopback_origins_are_rejected() {
        assert!(!is_loopback_origin("http://meow.example.com"));
        assert!(!is_loopback_origin("https://meow.test:443"));
        assert!(!is_loopback_origin("http://10.0.0.5:8080"));
        assert!(!is_loopback_origin("null"));
        assert!(!is_loopback_origin("127.0.0.1"));
        assert!(!is_loopback_origin(""));
    }

    #[test]
    fn loopback_binds_are_recognized() {
        assert!(is_loopback_http_bind("127.0.0.1:8080"));
        assert!(is_loopback_http_bind("[::1]:8080"));
        assert!(is_loopback_http_bind("localhost:8080"));
        assert!(!is_loopback_http_bind("0.0.0.0:8080"));
        assert!(!is_loopback_http_bind("192.168.1.2:8080"));
    }

    #[tokio::test]
    async fn open_rejects_when_session_active() {
        let (mcp, _rx) = fake_active_mcp();
        let err = open_kd(&mcp, "/tmp/fake.sock").await.unwrap_err();
        assert!(
            err.message.contains("already active"),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn open_validates_backend_arguments() {
        let mcp = empty_mcp();
        let err = mcp
            .open(Parameters(OpenArgs {
                backend: BackendArg::KdNet,
                connect: None,
                key: None,
                kd_handshake_timeout: None,
                memory_source: None,
                process: None,
                create: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.contains("requires a key"), "{err:?}");

        let err = mcp
            .open(Parameters(OpenArgs {
                backend: BackendArg::Memory,
                connect: Some("127.0.0.1:1234".into()),
                key: None,
                kd_handshake_timeout: None,
                memory_source: None,
                process: None,
                create: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.contains("does not use"), "{err:?}");

        // A process is what the process server debugs: one of --process and
        // --create, never both and never neither.
        for (process, create, expected) in [
            (Some(42), None, None),
            (None, Some("notepad.exe".to_string()), None),
            (None, None, Some("exactly one")),
            (
                Some(42),
                Some("notepad.exe".to_string()),
                Some("mutually exclusive"),
            ),
        ] {
            let result = mcp.open_spec(OpenArgs {
                backend: BackendArg::DbgSrv,
                connect: Some("tcp:server=127.0.0.1,port=5005".into()),
                key: None,
                kd_handshake_timeout: None,
                memory_source: None,
                process,
                create,
            });
            match expected {
                None => assert!(result.is_ok(), "{result:?}"),
                Some(text) => {
                    let error = result.expect_err("a refused dbgsrv open");
                    assert!(error.message.contains(text), "{error:?}");
                }
            }
        }
        // A process is not a kernel backend's argument.
        for backend in [BackendArg::Kd, BackendArg::Gdb, BackendArg::Memory] {
            let error = mcp
                .open_spec(OpenArgs {
                    backend,
                    connect: None,
                    key: None,
                    kd_handshake_timeout: None,
                    memory_source: None,
                    process: Some(42),
                    create: None,
                })
                .expect_err("a refused process argument");
            assert!(error.message.contains("only valid for dbgsrv"), "{error:?}");
        }

        let err = mcp
            .open(Parameters(OpenArgs {
                backend: BackendArg::Dump,
                connect: None,
                key: None,
                kd_handshake_timeout: None,
                memory_source: None,
                process: None,
                create: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.contains("requires 'connect'"), "{err:?}");
    }

    #[tokio::test]
    async fn open_rejects_invalid_kd_handshake_timeouts_before_connecting() {
        let mcp = empty_mcp();
        for backend in ["kd", "kdnet"] {
            for timeout in [0, u64::MAX] {
                let args = serde_json::from_value(json!({
                    "backend": backend,
                    "key": if backend == "kdnet" { Some("1.2.3.4") } else { None },
                    "kd_handshake_timeout": timeout
                }))
                .unwrap();
                let err = mcp.open(Parameters(args)).await.unwrap_err();
                assert_eq!(err.code, invalid_params("").code, "{err:?}");
                assert!(err.message.contains("timeout"), "{err:?}");
            }
        }
        assert!(matches!(&*mcp.session.lock().unwrap(), SessionSlot::Vacant));
    }

    #[tokio::test]
    async fn open_rejects_kd_handshake_timeout_for_other_backends() {
        let mcp = empty_mcp();
        for backend in ["gdb", "memory", "dump"] {
            let args = serde_json::from_value(json!({
                "backend": backend,
                "connect": if backend == "dump" { Some("/tmp/crash.dmp") } else { None },
                "kd_handshake_timeout": 30
            }))
            .unwrap();
            let err = mcp.open(Parameters(args)).await.unwrap_err();
            assert_eq!(err.code, invalid_params("").code, "{err:?}");
            assert!(err.message.contains("timeout"), "{err:?}");
        }
        assert!(matches!(&*mcp.session.lock().unwrap(), SessionSlot::Vacant));
    }

    #[tokio::test]
    async fn open_reports_connect_failure_and_frees_the_slot() {
        let mcp = empty_mcp();
        let err = open_kd(&mcp, "/tmp/ntoseye-test-does-not-exist.sock")
            .await
            .unwrap_err();
        assert!(err.message.contains("failed to open"), "{err:?}");
        assert!(matches!(&*mcp.session.lock().unwrap(), SessionSlot::Vacant));
    }

    #[tokio::test]
    async fn close_when_no_session() {
        let mcp = empty_mcp();
        let err = mcp.close().await.unwrap_err();
        assert!(err.message.contains("no debugger session"), "{err:?}");
    }

    #[tokio::test]
    async fn close_active_session_then_reopen_allowed() {
        let (mcp, mut rx) = fake_active_mcp();
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                if let Command::Shutdown { ack } = cmd {
                    let _ = ack.send(());
                    break;
                }
            }
        });

        let result = mcp.close().await.expect("close should succeed");
        assert_eq!(result.structured_content.unwrap()["status"], "closed");
        assert!(matches!(&*mcp.session.lock().unwrap(), SessionSlot::Vacant));
        assert!(!mcp.interrupt.load(Ordering::Relaxed));

        let err = open_kd(&mcp, "/tmp/ntoseye-test-close-reopen-does-not-exist.sock")
            .await
            .unwrap_err();
        assert!(err.message.contains("failed to open"), "{err:?}");
        assert!(matches!(&*mcp.session.lock().unwrap(), SessionSlot::Vacant));
    }

    #[tokio::test]
    async fn close_cancels_opening_session() {
        let mcp = NtoseyeMcp::new(
            Arc::new(std::sync::Mutex::new(SessionSlot::Opening(0))),
            Arc::new(AtomicBool::new(false)),
        );
        let result = mcp.close().await.expect("close of Opening should succeed");
        assert_eq!(result.structured_content.unwrap()["status"], "closed");
        assert!(matches!(&*mcp.session.lock().unwrap(), SessionSlot::Vacant));
    }

    #[tokio::test]
    async fn command_requires_session() {
        let mcp = empty_mcp();
        let err = mcp
            .command(
                Parameters(CommandArgs {
                    line: "lm".into(),
                    timeout_ms: None,
                }),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(err.message.contains("no debugger session"), "{err:?}");
    }

    /// A dbgsrv process opens as a process with threads, not processors, and
    /// runs; once it exits, the trailer says so instead of a halted thread
    /// with no location.
    #[test]
    fn a_dbgsrv_process_opens_as_a_process_and_its_exit_ends_the_trailer() {
        use crate::arch::Arch;
        use crate::backend::dbgsrv::tests::{FakeServer, PID, endpoint, serve};
        use std::net::TcpListener;

        let server = Arc::new(FakeServer::new(Arch::Amd64).running_code());
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let connect = endpoint(&listener);
        let _server = serve(listener, server);
        let (tx, contexts) = spawn_session(TargetSpec::Dbgsrv {
            connect,
            target: DbgsrvTarget::Attach { pid: PID },
        })
        .expect("an attach");
        assert_eq!(contexts["target"], "user-mode process", "{contexts}");
        assert!(
            contexts["process"]
                .as_str()
                .is_some_and(|process| process.ends_with(&format!("(PID {PID})"))),
            "{contexts}"
        );
        assert_eq!(contexts["threads"], 1, "{contexts}");
        assert_eq!(contexts["running"], true, "{contexts}");
        assert!(contexts.get("processors").is_none(), "{contexts}");

        // The attach runs the fake process off the end of its code, and an
        // empty line waits for that exit.
        let (reply, result) = oneshot::channel();
        let outputs = SharedOutputs::default();
        tx.send(Command::Run {
            job: Box::new(move |actor| {
                let cancel = Arc::new(AtomicBool::new(false));
                let budget = StopWaitBudget::new(Duration::from_secs(10), cancel);
                run_command(actor, "", budget, &outputs)
            }),
            reply,
        })
        .expect("the actor");
        let result = result.blocking_recv().expect("a reply").expect("a result");
        let text = result.content[0].as_text().expect("text").text.clone();
        let trailer = text.lines().last().unwrap_or_default();
        assert!(
            trailer.starts_with("[target exited (0x0) | process "),
            "{text}"
        );
        assert!(trailer.ends_with(&format!("(PID {PID})]")), "{text}");

        let (ack, acked) = oneshot::channel();
        tx.send(Command::Shutdown { ack }).expect("the actor");
        acked.blocking_recv().expect("a shutdown");
    }
}
