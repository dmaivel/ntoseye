//! A live user-mode target behind a DbgRpc process server: one process, its
//! threads, and its registers, with breakpoints patched into the process's
//! own code or delegated to the server.
//!
//! The server supplies the primitives (`ReadVirtual`, `GetContext`,
//! `WaitForEvent`, ...); everything above — symbols, the Windows model,
//! stacks, the REPL — shares the user-mode model with minidumps.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::arch::debug_registers::invalid_slot;
use crate::arch::{Arch, HardwareWatch, HwBreakpointAccess, RegisterMap};
use crate::backend::dbg_backend::{
    BackendCapability, ContinueDisposition, DebugBackend, DebugCapability, DebugLog,
    DebugOutputPage, ExceptionRecord, ModuleEvent, ModuleNotification, StopEvent,
};
use crate::backend::userlive::{
    LiveImage, LiveProcessInfo, LiveProcessState, LiveUserThread, backend_thread_id,
    parse_backend_thread_id,
};
use crate::base::bytes::{before_nul, c_string_lossy, utf16le_nul_terminated};
use crate::base::error::{Error, Result};
use crate::base::memory::PAGE_SIZE;
use crate::base::ntstatus::{DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, native_trap_code};
use crate::base::types::VirtAddr;

use super::client::{DbgsrvClient, DbgsrvUserMemory, OwnedHandle, ProcessHandle};
use super::events::{self, DebugEvent};
use super::service::{
    DEBUG_PROCESS_DETACH_ON_EXIT, DEBUG_PROCESS_ONLY_THIS_PROCESS, E_ACCESSDENIED, E_INVALIDARG,
    MAX_PROCESS_THREADS, PROC_INFO_NO_SUSPEND,
};

/// `DBG_TERMINATE_PROCESS`: the exit status of a process its debugger ends.
const DBG_TERMINATE_PROCESS: u32 = 0x4001_0004;

/// How long one `WaitForEvent` may take, so a Ctrl+C seen between polls can
/// break the process in without a second thread.
const EVENT_POLL_MS: u32 = 100;

/// How long the attach waits for its first debug event: the server has
/// already queued the process's creation by then, so this only waits for
/// delivery.
const ATTACH_EVENT_MS: u32 = 4_000;

/// How many break-in attempts [`DebugBackend::interrupt`] waits through, each
/// [`EVENT_POLL_MS`] long, before giving up.
const BREAK_IN_TRIES: usize = 100;

/// How many threads a single `GetProcessInfo` asks for before growing the
/// request.
const THREAD_INFO_START: u32 = 64;

/// Retained debug-output lines (`OUTPUT_DEBUG_STRING_EVENT`), matching KD's
/// ring capacity.
const DEBUG_LOG_CAPACITY: usize = 4096;

/// The longest image path a load event's name is read to, in bytes: a
/// UTF-16 `UNICODE_STRING` holds at most this many.
const IMAGE_NAME_MAX_BYTES: usize = 0xfffe;

/// One thread tracked by the backend: its server handle plus the public
/// metadata mirrored to [`LiveProcessState`].
struct BackendThread {
    /// Closes the server's handle when the thread goes away.
    handle: OwnedHandle,
    info: LiveUserThread,
}

/// What the debugger is attached to: an existing process, or one it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbgsrvTarget {
    /// `--process <pid>`: attach to a running process.
    Attach { pid: u32 },
    /// `--create <command line>`: start a process under the debugger.
    Create { command_line: String },
}

impl DbgsrvTarget {
    /// Resolve the mutually exclusive `(process, create)` options shared by
    /// the CLI, MCP, DAP, and Python SDK hosts.
    pub fn from_options(process: Option<u32>, create: Option<String>) -> Result<Self> {
        match (process, create) {
            (Some(pid), None) => Ok(Self::Attach { pid }),
            (None, Some(command_line)) => Ok(Self::Create { command_line }),
            (None, None) => Err(Error::InvalidArgument(
                "dbgsrv requires exactly one of 'process' and 'create'".to_string(),
            )),
            (Some(_), Some(_)) => Err(Error::InvalidArgument(
                "'process' and 'create' are mutually exclusive".to_string(),
            )),
        }
    }
}

pub struct DbgsrvBackend {
    client: Arc<DbgsrvClient>,
    pid: u32,
    arch: Arch,
    register_map: RegisterMap,
    /// Shared live metadata (PEB, image base/hint, threads) read by `Target`.
    live_state: LiveProcessState,
    threads: Vec<BackendThread>,
    /// Thread handles deferred from `ExitProcess` so `g` returns immediately
    /// instead of issuing N synchronous `CloseHandle` RPCs; they close when
    /// the vector drops.
    pending_close: Vec<OwnedHandle>,
    /// The process server's handle and exit status, shared with
    /// [`DbgsrvUserMemory`] so handle updates and process exit stay in sync.
    /// Declared after the thread handles: dropping the backend closes the
    /// threads, then the process, as WinDbg's process teardown does.
    process: Arc<ProcessHandle>,
    current: usize,
    /// The stop the target is held at, when it is not running.
    stop: Option<StopEvent>,
    /// The exception record of the last exception stop, for `.exr -1`.
    last_exception: Option<ExceptionRecord>,
    running: bool,
    /// Sites this debugger patched into the process, and the instructions
    /// they displaced, when the server has no breakpoint implementation.
    patched: HashMap<u64, Vec<u8>>,
    /// Sites the server planted, with the storage it filled.
    service_plants: HashMap<u64, Vec<u8>>,
    debug_log: DebugLog,
    /// A module load or unload the backend saw, not yet taken by the session.
    modules_changed: bool,
    /// Raised by the host (Ctrl+C) and by [`Self::interrupt`]'s caller: the
    /// stop wait breaks the process in when it sees it.
    interrupt: Arc<AtomicBool>,
    /// The thread whose single-step flag is armed by a step that has not
    /// stopped yet.
    armed_step: Option<u64>,
    /// The watchpoints armed in this process's threads, by slot: debug
    /// registers are per thread, so threads created later are armed from here.
    hardware: BTreeMap<usize, HardwareWatch>,
    /// Set once the process is detached from, or its exit continued: dropping
    /// the backend leaves the process the same way otherwise, so no error
    /// path keeps it frozen under a debugger that is gone.
    left: bool,
    /// Whether this backend started the process (`Create`) rather than
    /// attached to one.
    created: bool,
}

impl DbgsrvBackend {
    /// Attach to, or create, the process `target` names, and hold it at its
    /// first debug event.
    pub fn connect(
        client: Arc<DbgsrvClient>,
        target: &DbgsrvTarget,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Self> {
        let arch = client.arch();
        let (pid, process_handle, image_hint) = match target {
            DbgsrvTarget::Attach { pid } => {
                // Attach first: enumerating the machine's processes is a
                // separate privilege, and the attach itself says whether the
                // process is there.
                progress(&format!("dbgsrv: attaching to process {pid}"));
                let attached =
                    client
                        .server()
                        .attach_process(*pid, 0)
                        .map_err(|error| match error {
                            Error::DbgsrvStatus {
                                status: E_INVALIDARG,
                                ..
                            } => Error::Dbgsrv(format!(
                                "process {pid} not found (HRESULT {E_INVALIDARG:#010x})"
                            )),
                            Error::DbgsrvStatus {
                                status: E_ACCESSDENIED,
                                ..
                            } => Error::Dbgsrv(format!(
                                "access denied attaching to process {pid} (HRESULT {E_ACCESSDENIED:#010x}); \
                                 ensure dbgsrv has permission (e.g. run as Administrator with SeDebugPrivilege)"
                            )),
                            other => other,
                        })?;
                // The server kills a process its debugger leaves without
                // detaching (a lost connection, a killed ntoseye); one the
                // user was running before the attach should outlive that.
                if let Err(error) = client
                    .server()
                    .set_debug_object_options(DEBUG_PROCESS_DETACH_ON_EXIT)
                {
                    progress(&format!(
                        "dbgsrv: process {pid} will be killed if the connection is lost \
                         (SetDebugObjectOptions failed: {error})"
                    ));
                }
                (*pid, attached.handle, None)
            }
            DbgsrvTarget::Create { command_line } => {
                progress(&format!("dbgsrv: creating '{command_line}'"));
                let hint = program_file_name(command_line);
                let created = client
                    .server()
                    .create_process(command_line, DEBUG_PROCESS_ONLY_THIS_PROCESS)?;
                progress(&format!(
                    "dbgsrv: created process {} (thread {:#x})",
                    created.pid, created.tid
                ));
                // `reload_threads` fetches fresh handles for every thread, so
                // the one the create call also returns is close-only.
                drop(OwnedHandle::new(Arc::clone(&client), created.thread_handle));
                (created.pid, created.process_handle, hint)
            }
        };
        let peb = client
            .server()
            .process_data_offset(process_handle)
            .ok()
            .filter(|peb| *peb != 0);
        progress(&format!(
            "dbgsrv: process {pid} attached (handle {process_handle:#x}, PEB {:#x})",
            peb.unwrap_or(0)
        ));
        // Nonzero for a WOW64 process only.
        let peb32 = client
            .server()
            .process_wow_data_offset(process_handle)
            .ok()
            .filter(|peb32| *peb32 != 0);
        let live_state = LiveProcessState::new(LiveProcessInfo {
            pid,
            peb,
            peb32,
            image_base: None,
            image_hint,
            threads: Vec::new(),
            images: Vec::new(),
        });
        // From here on, dropping the backend on an error detaches.
        let mut backend = Self {
            client: Arc::clone(&client),
            pid,
            process: Arc::new(ProcessHandle::new(Arc::clone(&client), process_handle)),
            arch,
            register_map: arch.register_map().clone(),
            live_state,
            threads: Vec::new(),
            pending_close: Vec::new(),
            current: 0,
            stop: None,
            last_exception: None,
            running: false,
            patched: HashMap::new(),
            service_plants: HashMap::new(),
            debug_log: DebugLog::new(DEBUG_LOG_CAPACITY),
            modules_changed: false,
            interrupt: Arc::new(AtomicBool::new(false)),
            armed_step: None,
            hardware: BTreeMap::new(),
            left: false,
            created: matches!(target, DbgsrvTarget::Create { .. }),
        };
        backend.reload_threads()?;
        progress(&format!("dbgsrv: {} thread(s)", backend.threads.len()));
        if backend.threads.is_empty() {
            progress(&format!(
                "dbgsrv: process {pid} lists no threads; select one with ~<n>s once it has one"
            ));
        }
        // The process's creation is already queued: it is the stop the target
        // sits at until a run command.
        let mut stop = backend
            .next_stop(ATTACH_EVENT_MS)?
            .ok_or_else(|| Error::Dbgsrv("attach produced no initial debug event".to_string()))?;
        // An attach replays the process's creation and its loaded images
        // before the break-in thread's breakpoint, which is where WinDbg
        // stops: pass the replay, or the first `g` would only run into it.
        if matches!(target, DbgsrvTarget::Attach { .. }) {
            while stop.exception_code.is_none() && stop.process_exit.is_none() {
                backend.client.server().continue_event(DBG_CONTINUE)?;
                match backend.next_stop(ATTACH_EVENT_MS)? {
                    Some(next) => stop = next,
                    None => {
                        return Err(Error::Dbgsrv(
                            "attach produced no break-in after the process's replayed events"
                                .to_string(),
                        ));
                    }
                }
            }
        }
        backend.stop = Some(stop);
        backend.running = false;
        Ok(backend)
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The event the process is held at, `None` while it runs.
    pub fn held_stop(&self) -> Option<&StopEvent> {
        self.stop.as_ref().filter(|_| !self.running)
    }

    /// The process server's handle to the process.
    pub fn process_handle(&self) -> u64 {
        self.process.handle()
    }

    /// End the process if this backend started it: for an open that fails
    /// once the process exists (a refused WOW64 process), whose user never
    /// got a session to run it in. Dropping the backend then detaches.
    pub fn end_created(&mut self) {
        if self.created && !self.left {
            let _ = self
                .client
                .server()
                .terminate_process(self.process_handle(), DBG_TERMINATE_PROCESS);
        }
    }

    /// The virtual-memory adapter bound to this process.
    pub fn user_memory(&self) -> Arc<DbgsrvUserMemory> {
        Arc::new(DbgsrvUserMemory::new(
            Arc::clone(&self.client),
            Arc::clone(&self.process),
        ))
    }

    /// The shared live process metadata read by `Target`.
    pub fn live_state(&self) -> LiveProcessState {
        self.live_state.clone()
    }

    /// The thread id selected at open time, if any.
    pub fn selected_tid(&self) -> Option<u32> {
        self.threads.get(self.current).map(|thread| thread.info.tid)
    }

    /// The flag a host raises to interrupt work on this target: the stop wait
    /// breaks the process in when it sees it, and Ctrl+C raises it.
    pub fn interrupt_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.interrupt)
    }

    pub fn client(&self) -> &Arc<DbgsrvClient> {
        &self.client
    }

    fn require_alive(&self) -> Result<()> {
        self.process.require_alive().map(|_| ())
    }

    /// Take ownership of a server handle: it closes when the returned value
    /// drops, if the server leaves handles to the caller.
    fn own(&self, value: u64) -> OwnedHandle {
        OwnedHandle::new(Arc::clone(&self.client), value)
    }

    /// Close a handle the server handed us that this client does not keep.
    /// `ours` is the value already held for the same thing: closing it again
    /// would close the live handle, so it is left alone.
    fn discard(&self, value: u64, ours: u64) {
        if value == 0 || value == ours {
            return;
        }
        drop(self.own(value));
    }

    /// Drop every thread handle (deferred ones included) and close the
    /// process handle: what WinDbg does when its process and thread objects
    /// are destroyed at detach or exit.
    fn release_handles(&mut self) {
        self.pending_close.clear();
        self.threads.clear();
        self.current = 0;
        self.sync_live_threads();
        self.process.close();
    }

    fn current_thread(&self) -> Result<&BackendThread> {
        self.threads
            .get(self.current)
            .ok_or_else(|| Error::Dbgsrv(format!("process {} has no thread to inspect", self.pid)))
    }

    fn sync_live_threads(&self) {
        self.live_state.update(|info| {
            info.threads = self
                .threads
                .iter()
                .map(|thread| thread.info.clone())
                .collect();
        });
    }

    /// Ask the server for the process's threads and their TEBs, growing the
    /// request once if it listed more than fit.
    fn reload_threads(&mut self) -> Result<()> {
        let mut wanted = THREAD_INFO_START;
        let process = self.process_handle();
        let records = loop {
            let (info_process, mut records, total) =
                self.client
                    .server()
                    .process_info(self.pid, PROC_INFO_NO_SUSPEND, wanted)?;
            self.discard(info_process, process);
            if total <= wanted || wanted >= MAX_PROCESS_THREADS {
                for extra in records.drain((wanted as usize).min(records.len())..) {
                    self.discard(extra.handle, 0);
                }
                break records;
            }
            for record in records {
                self.discard(record.handle, 0);
            }
            // Clamp to avoid trusting a corrupt count from the server.
            wanted = total.min(MAX_PROCESS_THREADS);
        };
        let mut threads = Vec::with_capacity(records.len());
        for record in records {
            let handle = self.own(record.handle);
            let teb = self
                .client
                .server()
                .thread_data_offset(handle.value())
                .ok()
                .filter(|teb| *teb != 0);
            let start_address = self
                .client
                .server()
                .thread_start_address(process, handle.value())
                .ok()
                .filter(|address| *address != 0);
            threads.push(BackendThread {
                handle,
                info: LiveUserThread {
                    tid: record.tid,
                    teb,
                    start_address,
                    name: None,
                },
            });
        }
        if let Some(current) = self.threads.get(self.current)
            && let Some(index) = threads
                .iter()
                .position(|thread| thread.info.tid == current.info.tid)
        {
            self.current = index;
        } else if self.current >= threads.len() {
            self.current = 0;
        }
        self.threads = threads;
        self.sync_live_threads();
        Ok(())
    }

    /// Read the debuggee's memory through the server.
    fn read_virtual(&self, address: u64, buf: &mut [u8]) -> Result<()> {
        self.client
            .read_virtual(self.process_handle(), address, buf)
    }

    fn add_thread(&mut self, tid: u32, handle: u64, teb: u64, start_address: u64) {
        if let Some(existing) = self.threads.iter().find(|thread| thread.info.tid == tid) {
            self.discard(handle, existing.handle.value());
            return;
        }
        let start_address = (start_address != 0).then_some(start_address).or_else(|| {
            self.client
                .server()
                .thread_start_address(self.process_handle(), handle)
                .ok()
                .filter(|address| *address != 0)
        });
        let owned = self.own(handle);
        self.threads.push(BackendThread {
            handle: owned,
            info: LiveUserThread {
                tid,
                teb: (teb != 0).then_some(teb),
                start_address,
                name: None,
            },
        });
        self.sync_live_threads();
        // Debug registers are per thread: arm any existing watchpoints on the
        // newly arrived thread.
        for (slot, watch) in self.hardware.clone() {
            let _ = self.arm_slot_on_thread(handle, slot, Some(watch));
        }
    }

    fn remove_thread(&mut self, tid: u32) {
        if let Some(index) = self
            .threads
            .iter()
            .position(|thread| thread.info.tid == tid)
        {
            // Dropping the thread closes its handle.
            self.threads.remove(index);
            if index < self.current {
                self.current -= 1;
            } else if self.current >= self.threads.len() {
                self.current = self.threads.len().saturating_sub(1);
            }
            self.sync_live_threads();
        }
    }

    /// Read a thread's `CONTEXT` into the architecture's register buffer.
    fn read_thread_context(&self, handle: u64) -> Result<Vec<u8>> {
        let flags = self.arch.context_flags();
        let (context, _used) = self.client.server().get_context(
            handle,
            flags.all,
            flags.offset as u32,
            self.arch.context_size() as u32,
        )?;
        Ok(self.arch.register_buffer(&context))
    }

    /// Write the `CONTEXT` prefix of `registers` back to `handle`.
    fn write_thread_context(&self, handle: u64, registers: &[u8]) -> Result<()> {
        let size = self.arch.context_size();
        if registers.len() < size {
            return Err(Error::Dbgsrv(format!(
                "a register write needs a {size}-byte CONTEXT, {} bytes given",
                registers.len()
            )));
        }
        let _used = self
            .client
            .server()
            .set_context(handle, &registers[..size])?;
        Ok(())
    }

    /// Read `handle`'s context, apply `edit`, and write it back.
    fn modify_thread_context(
        &self,
        handle: u64,
        edit: impl FnOnce(&mut [u8]) -> Result<()>,
    ) -> Result<()> {
        let mut registers = self.read_thread_context(handle)?;
        edit(&mut registers)?;
        self.write_thread_context(handle, &registers)
    }

    /// Program slot `slot` in one thread's `CONTEXT`, or clear it.
    fn arm_slot_on_thread(
        &self,
        handle: u64,
        slot: usize,
        watch: Option<HardwareWatch>,
    ) -> Result<()> {
        self.modify_thread_context(handle, |registers| {
            self.arch
                .debug_registers()
                .arm(&self.register_map, registers, slot, watch)?;
            self.localize_enables(registers)
        })
    }

    /// [`Self::arm_slot_on_thread`] on every thread of the process; reports the
    /// first failure after trying the rest.
    fn arm_slot_on_all_threads(&self, slot: usize, watch: Option<HardwareWatch>) -> Result<()> {
        let mut first_error = None;
        for thread in &self.threads {
            if let Err(error) = self.arm_slot_on_thread(thread.handle.value(), slot, watch)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Program every armed slot into every thread again before a run: a
    /// thread's debug registers need not stay as armed, since a register
    /// write from a `CONTEXT` read before the slot was armed clears them, as
    /// does the loader's `NtContinue` to the initial thread's start context.
    fn rearm_hardware(&self) {
        if self.hardware.is_empty() {
            return;
        }
        let debug_registers = self.arch.debug_registers();
        for thread in &self.threads {
            let _ = self.modify_thread_context(thread.handle.value(), |registers| {
                for (&slot, &watch) in &self.hardware {
                    debug_registers.arm(&self.register_map, registers, slot, Some(watch))?;
                }
                self.localize_enables(registers)
            });
        }
    }

    /// Windows keeps only the local enables (`Ln`) of the `DR7` a user-mode
    /// context sets, dropping the global ones (`Gn`) the shared encoding uses
    /// and, with them, the slots' addresses: enable each such slot locally.
    fn localize_enables(&self, registers: &mut [u8]) -> Result<()> {
        if self.arch != Arch::Amd64 {
            return Ok(());
        }
        const GLOBAL_ENABLES: u64 = 0b1010_1010;
        let dr7 = self.register_map.read_u64("dr7", registers)?;
        let local = (dr7 & GLOBAL_ENABLES) >> 1;
        self.register_map
            .write_u64("dr7", registers, (dr7 & !GLOBAL_ENABLES) | local)
    }

    /// Set or clear the architecture's single-step flag on `handle` without
    /// altering `self.current`.
    fn set_step_flag(&self, handle: u64, enabled: bool) -> Result<()> {
        let flags = self.arch.flags_register();
        let mask = self.arch.single_step_flag_mask();
        self.modify_thread_context(handle, |registers| {
            let value = self.register_map.read_u64(flags, registers)?;
            let updated = if enabled { value | mask } else { value & !mask };
            self.register_map.write_u64(flags, registers, updated)
        })
    }

    /// Record a freshly observed stop, mark the target halted, and clear any
    /// armed single-step on the stopping thread.
    fn record_stop(&mut self, stop: StopEvent) -> StopEvent {
        self.stop = Some(stop.clone());
        self.running = false;
        if let Some(handle) = self.pending_step_thread(&stop) {
            self.armed_step = None;
            let _ = self.set_step_flag(handle, false);
        }
        stop
    }

    fn resume_with(&mut self, status: u32) -> Result<()> {
        self.require_alive()?;
        self.rearm_hardware();
        self.client.server().continue_event(status)?;
        self.running = true;
        self.stop = None;
        Ok(())
    }

    /// One `WaitForEvent`, decoded into the stop it reports. Non-stop events
    /// (debug output, thread creations and exits, other processes) are
    /// absorbed and continued here so the target never stalls on them.
    fn next_stop(&mut self, timeout_ms: u32) -> Result<Option<StopEvent>> {
        loop {
            // Release the connection lock before `absorb` issues follow-up RPCs.
            let event = self.client.server().wait_for_event(timeout_ms);
            let Some(bytes) = event? else {
                return Ok(None);
            };
            if let Some(stop) = self.absorb(&bytes)? {
                return Ok(Some(stop));
            }
        }
    }

    /// Fold one debug event into the target's state: `Some` when it is a stop
    /// the session should see, `None` after continuing an absorbed event.
    fn absorb(&mut self, bytes: &[u8]) -> Result<Option<StopEvent>> {
        let event = events::decode(bytes)?;
        let event_pid = event.process_id();
        if event_pid != self.pid && event_pid != 0 {
            // Another process the server also debugs: continue it so its
            // threads are not left frozen. This client does not track it, but
            // the handles its creation events carry are still its to close --
            // WinDbg would close them when the process object it made for the
            // event dies.
            match &event {
                DebugEvent::CreateProcess {
                    process_handle,
                    thread_handle,
                    ..
                } => {
                    self.discard(*process_handle, 0);
                    self.discard(*thread_handle, 0);
                }
                DebugEvent::CreateThread { handle, .. } => self.discard(*handle, 0),
                _ => {}
            }
            let status = match event {
                DebugEvent::Exception { .. } => DBG_EXCEPTION_NOT_HANDLED,
                _ => DBG_CONTINUE,
            };
            self.client.server().continue_event(status)?;
            return Ok(None);
        }
        Ok(match event {
            DebugEvent::Exception {
                thread_id,
                record,
                first_chance,
                ..
            } => {
                let stop = StopEvent {
                    thread_id: Some(backend_thread_id(thread_id)),
                    // A WOW64 thread's x86 breakpoint and single step are
                    // the native ones to the session, as under KD; the
                    // record keeps the code Windows raised.
                    exception_code: Some(native_trap_code(record.code, &record.parameters)),
                    first_chance: Some(first_chance),
                    exception_address: Some(record.address),
                    program_counter: Some(record.address),
                    ..StopEvent::default()
                };
                self.last_exception = Some(record);
                Some(stop)
            }
            DebugEvent::CreateProcess {
                thread_id,
                process_handle,
                thread_handle,
                image_base,
                teb,
                ..
            } => {
                self.process.adopt(process_handle);
                self.live_state.update(|info| {
                    info.image_base = (image_base != 0).then_some(image_base);
                });
                self.add_thread(thread_id, thread_handle, teb, 0);
                self.modules_changed = true;
                // The pc is the thread's, read from its context: the image
                // base is no instruction it executes.
                Some(StopEvent {
                    thread_id: Some(backend_thread_id(thread_id)),
                    ..StopEvent::default()
                })
            }
            DebugEvent::CreateThread {
                thread_id,
                handle,
                teb,
                start_address,
                ..
            } => {
                self.add_thread(thread_id, handle, teb, start_address);
                self.client.server().continue_event(DBG_CONTINUE)?;
                None
            }
            DebugEvent::ExitThread { thread_id, .. } => {
                self.remove_thread(thread_id);
                self.client.server().continue_event(DBG_CONTINUE)?;
                None
            }
            DebugEvent::ExitProcess { exit_code, .. } => {
                self.process.set_exited(exit_code);
                self.modules_changed = false;
                // Defer closing surviving thread handles to `prepare_for_exit`
                // / `Drop` so `g` returns without N synchronous RPCs.
                self.pending_close.extend(
                    std::mem::take(&mut self.threads)
                        .into_iter()
                        .map(|thread| thread.handle),
                );
                self.current = 0;
                self.sync_live_threads();
                self.process.close();
                Some(StopEvent {
                    process_exit: Some(exit_code),
                    ..StopEvent::default()
                })
            }
            DebugEvent::LoadDll {
                thread_id,
                base,
                image_name,
                image_name_wide,
                ..
            } => {
                let path = self.read_image_name(image_name, image_name_wide);
                self.live_state.update(|info| {
                    info.images.retain(|image| image.base != base);
                    info.images.push(LiveImage {
                        base,
                        path: path.clone(),
                    });
                });
                Some(self.module_stop(ModuleEvent::Load, thread_id, base, path))
            }
            DebugEvent::UnloadDll {
                thread_id, base, ..
            } => {
                self.live_state
                    .update(|info| info.images.retain(|image| image.base != base));
                Some(self.module_stop(ModuleEvent::Unload, thread_id, base, None))
            }
            DebugEvent::OutputDebugString {
                address,
                wide,
                length,
                ..
            } => {
                let text = self.read_debug_string(address, wide, length);
                self.debug_log.record(&text);
                self.client.server().continue_event(DBG_CONTINUE)?;
                None
            }
            DebugEvent::Rip { error, kind, .. } => {
                return Err(Error::Dbgsrv(format!(
                    "the process server lost the process (RIP event {kind}, error {error})"
                )));
            }
        })
    }

    /// The stop a module load or unload is: the process's own image, so it
    /// names no kernel process.
    fn module_stop(
        &mut self,
        kind: ModuleEvent,
        thread_id: u32,
        base: u64,
        path: Option<String>,
    ) -> StopEvent {
        self.modules_changed = true;
        StopEvent {
            thread_id: Some(backend_thread_id(thread_id)),
            modules_changed: true,
            module_event: Some(ModuleNotification {
                kind,
                base: VirtAddr(base),
                size: 0,
                path,
                process: None,
            }),
            ..StopEvent::default()
        }
    }

    /// The path a load event names. `image_name` is the address of a pointer
    /// to the name (the loader's `NtTib.ArbitraryUserPointer` as it maps the
    /// image); either may be null or unreadable, and the name is optional.
    fn read_image_name(&self, image_name: u64, wide: bool) -> Option<String> {
        if image_name == 0 {
            return None;
        }
        let mut pointer = [0u8; 8];
        self.read_virtual(image_name, &mut pointer).ok()?;
        let address = u64::from_le_bytes(pointer);
        if address == 0 {
            return None;
        }
        // Read a page at a time to the terminator, so a name ending short of
        // an unmapped page still reads.
        let mut bytes = Vec::new();
        let mut at = address;
        while bytes.len() < IMAGE_NAME_MAX_BYTES {
            let len = (PAGE_SIZE - (at as usize & (PAGE_SIZE - 1)))
                .min(IMAGE_NAME_MAX_BYTES - bytes.len());
            let start = bytes.len();
            bytes.resize(start + len, 0);
            if self.read_virtual(at, &mut bytes[start..]).is_err() {
                bytes.truncate(start);
                break;
            }
            let chunk = &bytes[start..];
            let ended = if wide {
                chunk.as_chunks::<2>().0.contains(&[0, 0])
            } else {
                chunk.contains(&0)
            };
            if ended {
                break;
            }
            at += len as u64;
        }
        let name = if wide {
            utf16le_nul_terminated(&bytes)
        } else {
            c_string_lossy(&bytes)
        };
        (!name.is_empty()).then_some(name)
    }

    /// Read a debug string the process printed (`OUTPUT_DEBUG_STRING_EVENT`),
    /// up to its terminator: its length counts the terminator, and the
    /// string carries its own line ends.
    fn read_debug_string(&self, address: u64, wide: bool, length: u16) -> Vec<u8> {
        if address == 0 || length == 0 {
            return Vec::new();
        }
        let byte_len = if wide {
            usize::from(length) * 2
        } else {
            usize::from(length)
        };
        let mut buffer = vec![0u8; byte_len];
        if self.read_virtual(address, &mut buffer).is_err() {
            return Vec::new();
        }
        if wide {
            return utf16le_nul_terminated(&buffer).into_bytes();
        }
        buffer.truncate(before_nul(&buffer).len());
        buffer
    }

    /// The thread handle whose step trap this stop ended, if any.
    fn pending_step_thread(&self, stop: &StopEvent) -> Option<u64> {
        let armed = self.armed_step?;
        let tid = parse_backend_thread_id(stop.thread_id.as_deref()?)?;
        let thread = self.threads.iter().find(|thread| thread.info.tid == tid)?;
        (thread.handle.value() == armed).then_some(armed)
    }

    /// Write the architecture's breakpoint instruction over the site's first
    /// bytes, keeping what it displaced.
    fn patch_site(&mut self, address: u64) -> Result<()> {
        if self.patched.contains_key(&address) {
            return Ok(());
        }
        let instruction = self.arch.breakpoint_instruction();
        let mut original = vec![0u8; instruction.len()];
        self.read_virtual(address, &mut original)?;
        self.client
            .write_virtual(self.process_handle(), address, instruction)?;
        self.patched.insert(address, original);
        Ok(())
    }

    /// Put the instruction [`Self::patch_site`] displaced back.
    fn restore_site(&mut self, address: u64) -> Result<()> {
        let Some(original) = self.patched.remove(&address) else {
            return Ok(());
        };
        self.client
            .write_virtual(self.process_handle(), address, &original)
            .map_err(|error| {
                Error::Dbgsrv(format!(
                    "cannot restore the instruction at {address:#x}: {error}"
                ))
            })
    }
}

impl DebugBackend for DbgsrvBackend {
    fn name(&self) -> &'static str {
        "dbgsrv"
    }

    fn register_map(&self) -> &RegisterMap {
        &self.register_map
    }

    fn registers_are_context(&self) -> bool {
        true
    }

    fn last_exception_record(&self) -> Option<ExceptionRecord> {
        self.last_exception.clone()
    }

    fn capabilities(&self) -> Vec<BackendCapability> {
        use DebugCapability::*;
        DebugCapability::matrix(|capability| match capability {
            MemoryIntrospection | ExecutionControl | InterruptTarget | SingleStep
            | ReadRegisters | WriteRegisters | ThreadList | ThreadSelection
            | UserModeBreakpoints | ModuleLoadEvents | DebugOutput => true,
            Watchpoints => self.supports_watchpoints(),
            _ => false,
        })
    }

    fn read_debug_output(&self, since_seq: u64) -> DebugOutputPage {
        self.debug_log.read_since(since_seq)
    }

    fn read_registers(&mut self) -> Result<Vec<u8>> {
        self.require_alive()?;
        let handle = self.current_thread()?.handle.value();
        self.read_thread_context(handle)
    }

    fn write_registers(&mut self, data: &[u8]) -> Result<()> {
        self.require_alive()?;
        let handle = self.current_thread()?.handle.value();
        self.write_thread_context(handle, data)
    }

    fn supports_user_mode_breakpoints(&self) -> bool {
        true
    }

    fn supports_watchpoints(&self) -> bool {
        self.client.generic_data_breakpoints()
            && self.arch.debug_registers().exposed_in(&self.register_map)
    }

    fn hardware_breakpoint_slots(&self) -> usize {
        self.arch.debug_registers().slots()
    }

    fn hardware_slot_range(&self, access: HwBreakpointAccess) -> Range<usize> {
        self.arch.debug_registers().slots_for(access)
    }

    fn set_hardware_breakpoint(
        &mut self,
        slot: usize,
        addr: u64,
        access: HwBreakpointAccess,
        len: u8,
    ) -> Result<()> {
        if !self.supports_watchpoints() {
            return Err(Error::NotSupported);
        }
        let slots = self.hardware_breakpoint_slots();
        if slot >= slots {
            return Err(invalid_slot(slot, slots));
        }
        // Debug registers set through an x86 thread's context never fire
        // (checked on Windows 11); the WOW64 layer keeps that thread's
        // debug registers in its own saved x86 context.
        if self.live_state.with(|info| info.peb32.is_some()) {
            return Err(Error::Breakpoint(
                "hardware breakpoints are not supported in a 32-bit (WOW64) process; use a \
                 software breakpoint (bp)"
                    .to_string(),
            ));
        }
        let watch = HardwareWatch {
            address: addr,
            access,
            len,
        };
        self.arch.debug_registers().validate(watch)?;
        self.arm_slot_on_all_threads(slot, Some(watch))?;
        self.hardware.insert(slot, watch);
        Ok(())
    }

    fn clear_hardware_breakpoint(&mut self, slot: usize) -> Result<()> {
        if !self.supports_watchpoints() {
            return Err(Error::NotSupported);
        }
        self.arm_slot_on_all_threads(slot, None)?;
        self.hardware.remove(&slot);
        Ok(())
    }

    fn reclaims_abandoned_breakpoints(&self) -> bool {
        true
    }

    fn set_breakpoint(&mut self, addr: u64) -> Result<()> {
        self.require_alive()?;
        if self.client.generic_code_breakpoints() {
            return self.patch_site(addr);
        }
        if self.service_plants.contains_key(&addr) {
            return Ok(());
        }
        let storage = self.client.server().insert_code_breakpoint(
            self.process_handle(),
            addr,
            self.client.info().machine_type,
        )?;
        self.service_plants.insert(addr, storage);
        Ok(())
    }

    fn remove_breakpoint(&mut self, addr: u64) -> Result<()> {
        // An exited process has no memory left to restore the site in.
        if self.process.exit_code().is_some() {
            self.patched.remove(&addr);
            self.service_plants.remove(&addr);
            return Ok(());
        }
        if self.client.generic_code_breakpoints() {
            return self.restore_site(addr);
        }
        let Some(storage) = self.service_plants.remove(&addr) else {
            return Ok(());
        };
        self.client.server().remove_code_breakpoint(
            self.process_handle(),
            addr,
            self.client.info().machine_type,
            &storage,
        )
    }

    fn target_manages_breakpoint_sites(&self) -> bool {
        false
    }

    fn pc_past_breakpoint(&self, _arch: Arch) -> bool {
        // Windows' user-mode exception dispatch steps past an ARM64 `brk`
        // too, as `int3` does by itself.
        true
    }

    fn continue_execution(&mut self) -> Result<()> {
        self.resume_with(DBG_CONTINUE)
    }

    fn continue_execution_with_disposition(
        &mut self,
        disposition: ContinueDisposition,
    ) -> Result<()> {
        self.resume_with(disposition.ntstatus())
    }

    fn step(&mut self) -> Result<()> {
        self.require_alive()?;
        let handle = self.current_thread()?.handle.value();
        self.set_step_flag(handle, true)?;
        self.armed_step = Some(handle);
        self.resume_with(DBG_CONTINUE)
    }

    fn interrupt(&mut self) -> Result<StopEvent> {
        if !self.running
            && let Some(stop) = &self.stop
        {
            return Ok(stop.clone());
        }
        self.require_alive()?;
        self.client
            .server()
            .request_break_in(self.process_handle())?;
        for _ in 0..BREAK_IN_TRIES {
            if let Some(stop) = self.next_stop(EVENT_POLL_MS)? {
                return Ok(self.record_stop(stop));
            }
        }
        Err(Error::Dbgsrv(format!(
            "the process did not break in after {BREAK_IN_TRIES} tries"
        )))
    }

    fn wait_for_stop(&mut self) -> Result<StopEvent> {
        if !self.running
            && let Some(stop) = &self.stop
        {
            return Ok(stop.clone());
        }
        let interrupt = Arc::clone(&self.interrupt);
        loop {
            if let Some(stop) = self.next_stop(EVENT_POLL_MS)? {
                return Ok(self.record_stop(stop));
            }
            if interrupt.swap(false, Ordering::SeqCst) {
                self.client
                    .server()
                    .request_break_in(self.process_handle())?;
            }
        }
    }

    fn try_wait_for_stop(&mut self, timeout: Duration) -> Result<Option<StopEvent>> {
        if !self.running
            && let Some(stop) = &self.stop
        {
            return Ok(Some(stop.clone()));
        }
        let timeout = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        let Some(stop) = self.next_stop(timeout.max(1))? else {
            return Ok(None);
        };
        Ok(Some(self.record_stop(stop)))
    }

    fn thread_list(&mut self) -> Result<Vec<String>> {
        Ok(self
            .threads
            .iter()
            .map(|thread| backend_thread_id(thread.info.tid))
            .collect())
    }

    fn set_current_thread(&mut self, thread_id: &str) -> Result<()> {
        self.require_alive()?;
        let tid = parse_backend_thread_id(thread_id).ok_or_else(|| {
            Error::Dbgsrv(format!(
                "thread id '{thread_id}' is not a hexadecimal thread id"
            ))
        })?;
        self.current = self
            .threads
            .iter()
            .position(|thread| thread.info.tid == tid)
            .ok_or_else(|| {
                Error::Dbgsrv(format!("process {} has no thread {thread_id}", self.pid))
            })?;
        Ok(())
    }

    fn stopped_thread_id(&mut self) -> Result<String> {
        self.require_alive()?;
        if let Some(stop) = &self.stop
            && let Some(id) = &stop.thread_id
            && let Some(tid) = parse_backend_thread_id(id)
            && let Some(index) = self
                .threads
                .iter()
                .position(|thread| thread.info.tid == tid)
        {
            self.current = index;
            return Ok(id.clone());
        }
        self.threads
            .get(self.current)
            .map(|thread| backend_thread_id(thread.info.tid))
            .ok_or_else(|| Error::Dbgsrv(format!("process {} has no threads", self.pid)))
    }

    fn is_running(&self) -> bool {
        self.running
    }

    fn take_modules_changed(&mut self) -> bool {
        std::mem::take(&mut self.modules_changed)
    }

    fn prepare_for_exit(&mut self, _leave_running: bool) -> Result<()> {
        self.leave();
        Ok(())
    }
}

impl DbgsrvBackend {
    /// Let the process go: restore every breakpoint and watchpoint planted in
    /// it, continue the event it is held at, and detach so it runs on
    /// without a debugger; an exited process has its exit continued. Runs
    /// once, from `prepare_for_exit` or from `Drop`.
    fn leave(&mut self) {
        if std::mem::replace(&mut self.left, true) {
            return;
        }
        // An event left pending at detach is handed back to the process as
        // unhandled (a breakpoint would kill it), so it is continued first,
        // as dbgeng does.
        let pending = !self.running && self.stop.is_some();
        self.running = false;
        self.stop = None;
        if self.process.exit_code().is_some() {
            self.patched.clear();
            self.service_plants.clear();
            self.hardware.clear();
            if pending {
                let _ = self.client.server().continue_event(DBG_CONTINUE);
            }
            self.release_handles();
            return;
        }
        let process = self.process_handle();
        let machine_type = self.client.info().machine_type;
        for (address, original) in std::mem::take(&mut self.patched) {
            let _ = self.client.write_virtual(process, address, &original);
        }
        for (address, storage) in std::mem::take(&mut self.service_plants) {
            let _ = self.client.server().remove_code_breakpoint(
                process,
                address,
                machine_type,
                &storage,
            );
        }
        for slot in std::mem::take(&mut self.hardware).into_keys() {
            let _ = self.arm_slot_on_all_threads(slot, None);
        }
        if pending {
            let _ = self.client.server().continue_event(DBG_CONTINUE);
        }
        let _ = self.client.server().detach_process(self.pid);
        self.release_handles();
    }
}

impl Drop for DbgsrvBackend {
    fn drop(&mut self) {
        self.leave();
    }
}

/// The file name of the program a command line runs, as `CreateProcess`
/// takes it: a quoted first token may hold spaces, an unquoted one ends at
/// the first.
fn program_file_name(command_line: &str) -> Option<String> {
    let line = command_line.trim_start();
    let program = match line.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => line.split(char::is_whitespace).next()?,
    };
    program
        .rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::program_file_name;

    #[test]
    fn the_image_hint_is_the_program_token_not_an_argument() {
        assert_eq!(
            program_file_name(r#""C:\Program Files\App\app.exe" --log C:\tmp\out.txt"#).as_deref(),
            Some("app.exe")
        );
        assert_eq!(
            program_file_name(r"C:\Windows\notepad.exe C:\notes\a.txt").as_deref(),
            Some("notepad.exe")
        );
        assert_eq!(program_file_name(r"C:\dir\").as_deref(), None);
    }
}
