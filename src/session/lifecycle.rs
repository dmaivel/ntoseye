//! Attaching a session to a backend (construction and the per-target
//! instance lock) and leaving the target usable when a frontend exits.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(not(target_os = "wasi"))]
use single_instance::SingleInstance;

/// A WASI module is the only instance its sandbox holds, and has no lock to
/// share with another: a lock that always holds.
#[cfg(target_os = "wasi")]
struct SingleInstance;

#[cfg(target_os = "wasi")]
impl SingleInstance {
    fn new(_key: &str) -> std::result::Result<Self, std::convert::Infallible> {
        Ok(Self)
    }

    fn is_single(&self) -> bool {
        true
    }
}

use crate::arch::Arch;
use crate::backend::dbg_backend::{BugcheckInfo, DebugBackend, DebugCapability};
use crate::backend::dbgsrv::{DbgsrvBackend, DbgsrvClient, DbgsrvTarget, parse_endpoint};
use crate::backend::gdb::GdbClient;
use crate::backend::kd::{KdBackend, KdMemorySource};
use crate::backend::memory_backend::MemoryBackend;
use crate::backend::phys::{HaltClock, PhysMem};
use crate::base::env;
use crate::base::error::{Error, Result};
use crate::base::memory::MemoryOps;
use crate::base::notice::Notice;
use crate::base::types::VirtAddr;
use crate::nt::breakpoints::{BreakpointManager, Published, SiteFrames, SiteJournal};
use crate::nt::bugchecks::plausible_bugcheck_code;
use crate::nt::cpu_state;
use crate::nt::dmp::{DmpBackend, DmpInfo};
use crate::nt::expr::NumberRadix;
use crate::nt::symbols::ntoseye_home;
use crate::nt::target::hang::bugcheck_processor_from_freeze_states;
use crate::nt::target::{LiveUserProcess, Target, TargetKind};
use crate::nt::userdump::{self, UserDump, UserDumpBackend};
use crate::session::exception_policy::{ExceptionDefaults, ExceptionPolicyTable};
use crate::session::{ContinueOutcome, Session, StopResolution};
use crate::{Backend, TargetSpec};

/// How long [`Session::halt_for_exit`] gives an already-pending stop to land
/// before breaking in.
const EXIT_STOP_POLL: Duration = Duration::from_millis(200);

/// Point a kernel `target` at its kernel's `KDDEBUGGER_DATA64`, trying the
/// transport's candidate first. A user dump has no kernel to look in.
fn locate_debugger_data(target: &mut Target, backend: &mut dyn DebugBackend) {
    if target.kind() == TargetKind::Kernel {
        let hint = backend.target_debugger_data_hint().ok().flatten();
        target.refresh_debugger_data(hint);
    }
}

/// Give a kernel dump's `backend` each processor's register context from
/// its PRCB; the dump header holds only the crashing processor's. Failures
/// become the backend's notices, and the header's context still stands. An
/// AMD64 dump whose PRCB context offset is unknown keeps the header's
/// context alone, though its PRCBs still give the control registers.
fn read_processor_contexts(target: &Target, info: &DmpInfo, backend: &mut DmpBackend) {
    let processors = backend.processor_count();
    let saved = match info.context.arch() {
        Arch::Arm64 => cpu_state::read_arm64_prcb_contexts(target, processors),
        Arch::Amd64 => {
            // Triage dumps carry the offset from their embedded KDBG copy; full
            // dumps read it from the KDBG the header names.
            let offset = info.offset_prcb_context.or_else(|| {
                cpu_state::prcb_context_offset(target, VirtAddr(info.debugger_data_block?))
            });
            cpu_state::read_amd64_prcb_contexts(target, processors, offset)
        }
    };
    backend.set_processor_contexts(saved.contexts, saved.special_registers, saved.warnings);
    // Without a header context to match, the processor that bugchecked is
    // the one it did not freeze.
    if backend.header_context_is_empty()
        && let Some(index) = target
            .ipi_frozen_states()
            .ok()
            .as_deref()
            .and_then(bugcheck_processor_from_freeze_states)
    {
        backend.select_bugcheck_processor(index);
    }
}

pub(super) fn prepare_backend_after_cleanup(
    backend: &mut dyn DebugBackend,
    cleanup: Result<()>,
) -> Result<()> {
    match cleanup {
        Ok(()) => backend.prepare_for_exit(true),
        Err(cleanup_error) => match backend.prepare_for_exit(false) {
            Ok(()) => Err(cleanup_error),
            Err(teardown_error) => Err(Error::DebugInfo(format!(
                "{cleanup_error}; backend teardown also failed: {teardown_error}"
            ))),
        },
    }
}

impl Session {
    /// Attach per `spec`: open a dump, or connect the chosen live backend.
    /// The one construction path shared by the CLI, MCP, and Python hosts, so
    /// backend selection, endpoint defaults, and instance locking cannot
    /// drift between them.
    ///
    /// kd/kdnet/gdb take a per-target instance lock before building the
    /// backend, so a second attach against the same resource fails fast rather
    /// than racing on the handshake, as does a dbgsrv attach, per process;
    /// dumps and passive memory are read-only and coexist with anything.
    pub fn open(spec: &TargetSpec) -> Result<Self> {
        Self::open_with_progress(spec, &mut |_| {})
    }

    /// [`Self::open`], reporting connection progress (transport banners, the
    /// KD wait for a target, the memory-source decision) through `progress`
    /// one line at a time. Only live KD attaches report anything.
    pub fn open_with_progress(spec: &TargetSpec, progress: &mut dyn FnMut(&str)) -> Result<Self> {
        spec.validate()?;
        match spec {
            TargetSpec::Dump(path) => {
                if userdump::file_is_minidump(path)? {
                    return Self::open_user_dump(path);
                }
                Self::open_kernel_dump(path)
            }
            TargetSpec::Live {
                backend: backend @ (Backend::Kd | Backend::KdNet),
                kdnet_key,
                kd_handshake_timeout,
                memory_source,
                ..
            } => {
                let endpoint = spec.endpoint().expect("KD/KDNET always have an endpoint");
                Self::connect_kd(
                    endpoint,
                    *memory_source,
                    progress,
                    |progress| match backend {
                        Backend::Kd => {
                            KdBackend::connect(endpoint, *kd_handshake_timeout, progress)
                        }
                        Backend::KdNet => {
                            let key = kdnet_key.as_deref().expect("validated above");
                            KdBackend::connect_net(endpoint, key, *kd_handshake_timeout, progress)
                        }
                        Backend::Gdb | Backend::Memory | Backend::DbgSrv => {
                            unreachable!("matched KD above")
                        }
                    },
                )
            }
            TargetSpec::Dbgsrv { connect, target } => Self::open_dbgsrv(connect, target, progress),
            TargetSpec::Live { backend, .. } => {
                // The GDB stub halts and resumes the VM; the passive memory
                // backend never does, so its memory stays unmemoized.
                let halts = Arc::new(HaltClock::default());
                let phys = match backend {
                    Backend::Gdb => PhysMem::live()?.with_halt_clock(Arc::clone(&halts)),
                    _ => PhysMem::live()?,
                };
                // Checked before the stub sees a packet: the first one already
                // makes QEMU enable guest debugging. QEMU 10.1 fixed the
                // abort; NTOSEYE_GDB_ON_HVF=1 is for a VM running a fixed one.
                if *backend == Backend::Gdb
                    && phys.guest_debug_aborts_vm()
                    && !env::switch_on("NTOSEYE_GDB_ON_HVF")
                {
                    return Err(Error::GdbAbortsHvfVm);
                }
                let endpoint = spec.endpoint();
                Self::connect(Arc::new(phys), endpoint, || {
                    Ok(match backend {
                        Backend::Gdb => Box::new(GdbClient::connect(
                            endpoint.expect("gdb always has an endpoint"),
                            halts,
                        )?),
                        Backend::Memory => Box::new(MemoryBackend::new()),
                        Backend::Kd | Backend::KdNet => unreachable!("matched above"),
                        Backend::DbgSrv => unreachable!("rejected by validate"),
                    })
                })
            }
        }
    }

    /// Acquire the single-instance lock for `target` (`None` for read-only
    /// backends that are safe to share), then connect a backend via
    /// `make_backend` and build the owned session.
    pub fn connect<F>(phys: Arc<PhysMem>, target: Option<&str>, make_backend: F) -> Result<Self>
    where
        F: FnOnce() -> Result<Box<dyn DebugBackend>>,
    {
        let guard = target.map(acquire_instance_guard).transpose()?;
        let backend = make_backend()?;
        let mut session = Self::new_with_target(Target::with_phys(phys)?, backend, target)?;
        session._instance_guard = guard;
        Ok(session)
    }

    /// Open a Windows user-mode minidump: its threads are the backend's
    /// contexts, its captured memory the address space, and no kernel is
    /// looked for. Read-only, so no instance lock is taken.
    fn open_user_dump(path: &std::path::Path) -> Result<Self> {
        let dump = UserDump::open(path)?;
        let backend = UserDumpBackend::new(dump.info());
        let target = Target::with_user_dump(Arc::new(PhysMem::minidump(dump)))?;
        Self::new_with_target(target, Box::new(backend), None)
    }

    /// Attach to (or create) a live user-mode process behind `connect`, a
    /// DbgRpc process server: the server supplies the process's memory,
    /// threads, registers, and run control, and the module list comes from the
    /// process's own loader lists. The target holds the process at its first
    /// debug event until a run command.
    fn open_dbgsrv(
        connect: &str,
        target: &DbgsrvTarget,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Self> {
        // Take the instance lock before touching the server so a second
        // attach to the same process fails fast without disturbing the first.
        // A server debugs many processes, so the lock names the process too;
        // a created process is new and nothing else can hold it.
        let guard = match target {
            DbgsrvTarget::Attach { pid } => {
                let endpoint = parse_endpoint(connect)?;
                let label = endpoint.target_label();
                let server =
                    normalize_host_port(&label).unwrap_or_else(|| label.to_ascii_lowercase());
                Some(lock_instance(format!("process {pid} on {server}"))?)
            }
            DbgsrvTarget::Create { .. } => None,
        };
        let client = Arc::new(DbgsrvClient::connect(connect, progress)?);
        let mut backend = DbgsrvBackend::connect(Arc::clone(&client), target, progress)?;
        // The process is held at a real event (its creation, or the attach's
        // break-in), which `.lastevent` reports as cdb's does.
        let initial = backend.held_stop().cloned();
        let phys = Arc::new(PhysMem::user_live(backend.user_memory(), backend.arch()));
        let process = LiveUserProcess::new(backend.live_state(), backend.selected_tid());
        let mut debugger = match Target::with_live_user_process(phys, process) {
            Ok(debugger) => debugger,
            Err(error) => {
                // A process this open created (one it refuses, such as a
                // WOW64 one) is ended rather than left running unasked.
                backend.end_created();
                return Err(error);
            }
        };
        // Ctrl+C raises the target's flag; the backend's stop wait polls it,
        // so one thread services a break-in.
        debugger.set_interrupt(backend.interrupt_flag());
        // A process whose loader lists cannot be read still attaches: it has
        // no `lm` until they can be, which is what a notice says.
        if let Err(error) = debugger.refresh_live_user_modules() {
            debugger.notices.push(Notice::warning(format!(
                "the process's module list could not be read: {error}"
            )));
        }
        let mut session = Self::new_with_target(debugger, Box::new(backend), None)?;
        session._instance_guard = guard;
        if let Some(stop) = initial {
            session.target.last_exception_code = stop.exception_code;
            session.record_stop_event(&stop);
        }
        Ok(session)
    }

    /// Open a kernel crash or triage dump. Each processor's context is read
    /// out of that processor's PRCB, which takes the kernel's symbols, so
    /// the backend gets them once the target has located the kernel and
    /// before the session takes the backend over. Read-only, so no instance
    /// lock is taken.
    fn open_kernel_dump(path: &std::path::Path) -> Result<Self> {
        let phys = Arc::new(PhysMem::dmp(path)?);
        let info = phys
            .dmp_info()
            .expect("a kernel dump's memory carries its dump header");
        let mut backend = DmpBackend::new(info);
        let mut target = Target::with_phys(Arc::clone(&phys))?;
        locate_debugger_data(&mut target, &mut backend);
        read_processor_contexts(&target, info, &mut backend);
        Self::with_located_target(target, Box::new(backend), None)
    }

    /// Connect KD/KDNET, select a validated memory source, and build the
    /// session. `Auto` prefers matching host VM memory and safely falls back to
    /// target-mediated KD physical-memory requests. Connection progress and
    /// the memory-source decision are reported through `progress`.
    pub fn connect_kd<F>(
        resource: &str,
        memory_source: KdMemorySource,
        progress: &mut dyn FnMut(&str),
        make_backend: F,
    ) -> Result<Self>
    where
        F: FnOnce(&mut dyn FnMut(&str)) -> Result<KdBackend>,
    {
        let guard = Some(acquire_instance_guard(resource)?);
        let mut backend = make_backend(progress)?;
        let hints = backend.target_hints()?;

        let host_phys: Option<PhysMem> = match memory_source {
            KdMemorySource::Kd => None,
            KdMemorySource::Host => {
                let phys = PhysMem::live().map_err(|error| {
                    Error::Kd(format!("host memory source unavailable: {error}"))
                })?;
                backend.validate_host_memory(&phys, hints)?;
                Some(phys)
            }
            KdMemorySource::Auto => match PhysMem::live() {
                Ok(phys) => match backend.validate_host_memory(&phys, hints) {
                    Ok(()) => Some(phys),
                    Err(error) => {
                        progress(&format!(
                            "{}: host memory rejected ({error}); falling back to KD memory",
                            backend.name()
                        ));
                        backend.note_host_memory_unavailable();
                        None
                    }
                },
                Err(error) => {
                    progress(&format!(
                        "{}: host memory unavailable ({error}); falling back to KD memory",
                        backend.name()
                    ));
                    backend.note_host_memory_unavailable();
                    None
                }
            },
        };

        let backend_name = backend.name();
        let (target, backend): (Target, Box<dyn DebugBackend>) = match host_phys {
            Some(host) => {
                progress(&format!(
                    "{backend_name}: memory source host (validated VM-process memory)"
                ));
                // Host reads can bypass KD, but writes must preserve guest protection,
                // copy-on-write, and residency handling.
                let (backend, memory) = backend.into_remote_memory();
                let phys = Arc::new(host.with_mediated_writes(memory));
                (
                    Target::with_remote_phys(
                        phys,
                        hints.kernel_dtb,
                        hints.kernel_base,
                        hints.arch,
                    )?,
                    Box::new(backend),
                )
            }
            None => {
                let (backend, memory) = backend.into_remote_memory();
                progress(&kd_memory_source_notice(backend_name));
                let phys = Arc::new(PhysMem::remote(memory));
                (
                    Target::with_remote_phys(
                        phys,
                        hints.kernel_dtb,
                        hints.kernel_base,
                        hints.arch,
                    )?,
                    Box::new(backend),
                )
            }
        };
        let mut session = Self::new_with_target(target, backend, Some(resource))?;
        session._instance_guard = guard;
        Ok(session)
    }

    /// Take over the breakpoint-site journal of `resource`, whose instance
    /// lock this session holds, and put back every breakpoint instruction a
    /// previous session left patched into guest memory in this boot: through
    /// this endpoint, or through another whose session is gone (its instance
    /// lock is free, and held here while its journal is repaired).
    fn open_site_journal(&mut self, resource: &str) {
        let Some(kernel_base) = self.target.kernel_base() else {
            return;
        };
        let Some(dir) = ntoseye_home()
            .map(|home| home.join("sites"))
            .filter(|dir| std::fs::create_dir_all(dir).is_ok())
        else {
            return;
        };
        let key = instance_key(resource);
        let journal = SiteJournal::open(&dir, &key, kernel_base.0);
        let opcode = self.target.arch().breakpoint_instruction();
        let frames = SiteFrames::new(&self.target);
        let mut repair = journal.repair(&frames, opcode);
        let orphaned = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| *name != key && !name.ends_with(".tmp"));
        for other in orphaned {
            let Some(_lock) = instance_lock(&other).ok().filter(SingleInstance::is_single) else {
                continue;
            };
            let found = SiteJournal::repair_orphaned(&dir, &other, kernel_base.0, &frames, opcode);
            repair.restored += found.restored;
            repair.failed += found.failed;
        }
        if repair.restored != 0 {
            self.notices.push(Notice::info(format!(
                "restored {} breakpoint instruction(s) a previous session left in guest memory",
                repair.restored
            )));
        }
        if repair.failed != 0 {
            self.notices.push(Notice::warning(format!(
                "{} breakpoint instruction(s) a previous session left in guest memory could not \
                 be restored; they are retried on the next attach",
                repair.failed
            )));
        }
        self.target.site_journal = Some(journal);
    }

    /// Build a session around an already-connected backend and physical-memory
    /// source. Hosts normally use [`Self::connect`] or [`Self::connect_kd`].
    pub fn new(phys: Arc<PhysMem>, backend: Box<dyn DebugBackend>) -> Result<Self> {
        let target = Target::with_phys(phys)?;
        Self::new_with_target(target, backend, None)
    }

    /// `journal` is the endpoint whose breakpoint-site journal the session
    /// takes over, when it holds that endpoint's instance lock.
    fn new_with_target(
        mut target: Target,
        mut backend: Box<dyn DebugBackend>,
        journal: Option<&str>,
    ) -> Result<Self> {
        locate_debugger_data(&mut target, backend.as_mut());
        Self::with_located_target(target, backend, journal)
    }

    /// [`Self::new_with_target`] for a target that has already looked for
    /// its kernel's debugger data.
    fn with_located_target(
        mut target: Target,
        mut backend: Box<dyn DebugBackend>,
        journal: Option<&str>,
    ) -> Result<Self> {
        // A user dump has no kernel: no debugger data, DbgPrint buffer, or
        // kernel functions to trap.
        let kernel = target.kind() == TargetKind::Kernel;
        let exception_defaults = if target.kind() == TargetKind::UserLive {
            ExceptionDefaults::UserLive
        } else {
            ExceptionDefaults::BreakAll
        };
        // ARM64 register snapshots expose TTBR1 via the synthetic `cr3` slot;
        // hand the resolved kernel root to the backend so it can fill it.
        backend.set_kernel_dtb(target.kernel_dtb());
        backend.set_thread_layout(crate::nt::cpu_state::thread_layout(&target));
        if let Ok(count) = crate::nt::cpu_state::processor_count(&target) {
            backend.set_processor_count(count);
        }
        backend.set_windows_hypervisor(target.windows_hypervisor_running());
        if backend.reports_kernel_module_changes() {
            target.keep_kernel_modules();
        }
        let register_map = backend.register_map().clone();

        // Seed the selected thread from the backend when it exposes register
        // context; otherwise the first processor it lists.
        let has_register_context = backend.supports(DebugCapability::ReadRegisters);
        let first_listed = |backend: &mut Box<dyn DebugBackend>| {
            backend
                .thread_list()
                .ok()
                .and_then(|ids| ids.into_iter().next())
                .unwrap_or_else(|| "1".to_string())
        };
        let current_thread = if has_register_context {
            backend
                .stopped_thread_id()
                .unwrap_or_else(|_| first_listed(&mut backend))
        } else {
            first_listed(&mut backend)
        };

        static NEXT_SESSION_ID: AtomicUsize = AtomicUsize::new(1);

        // An empty module list means the attach landed mid-boot, before
        // rediscovery could complete.
        let reload_module_list_pending = target
            .startup_message_data()
            .is_ok_and(|startup| startup.loaded_module_list.is_zero());
        let sites = &target.code_sites;
        let breakpoints = Published::new(BreakpointManager::new(), Arc::clone(sites));
        let bugcheck_trap = Published::new(None, Arc::clone(sites));
        let module_traps = Published::new(Vec::new(), Arc::clone(sites));
        let mut session = Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            target,
            backend,
            breakpoints,
            register_map,
            current_thread,
            exception_policies: ExceptionPolicyTable::new(exception_defaults),
            parked_windows_thread: None,
            reload_module_list_pending,
            bugcheck_trap,
            module_traps,
            trap_interrupted: None,
            step_in_flight: None,
            last_user_image: None,
            hold_declined_hits: false,
            reload_surface_pending: false,
            parked_stop: None,
            pending_walk: None,
            handed_back_run: None,
            current_stop: None,
            stop_snapshot: None,
            halt_requested: false,
            action_runner: None,
            module_refresh_report: None,
            notices: Vec::new(),
            symbols_reconciled_at: 0,
            unreported_module_change: false,
            last_event: None,
            partition_view: None,
            kept_partition: None,
            shown_stop: None,
            compact_stops: false,
            brief_stops: false,
            radix: NumberRadix::Hexadecimal,
            displays: Vec::new(),
            kernel_prints: Default::default(),
            _instance_guard: None,
        };

        // Populate target.registers so register names resolve in expressions
        // (important for dump sessions where no stop event fires).
        if has_register_context {
            session.refresh_context_for_current_thread();
        }
        // Debug output read from the kernel's buffer starts after attach,
        // as KD's stream does.
        if kernel && !session.backend_streams_debug_output() {
            session.poll_kernel_prints();
        }

        // Repair what a dead session left before planting anything: a trap
        // armed over a leftover breakpoint would save it as the code.
        if let Some(resource) = journal {
            session.open_site_journal(resource);
        }
        // Arm here rather than at the first resume, so the operator reads
        // about them in the attach output alongside the capability warning
        // that explains why they are needed, instead of beside an unrelated
        // stop.
        if kernel {
            session.arm_traps();
        }

        // A crash dump sits at its bugcheck: that is the stop it is halted at.
        if let Some(dump) = session.target.phys.dmp_info()
            && plausible_bugcheck_code(u64::from(dump.bug_check_code))
        {
            let info = BugcheckInfo {
                code: dump.bug_check_code,
                parameters: dump.bug_check_parameters,
                driver: None,
            };
            let rip = Some(session.current_rip()).filter(|&rip| rip != 0);
            session.set_current_stop(Some(ContinueOutcome::Bugcheck {
                rip,
                info: Some(info),
            }));
        }
        // A user dump written for an exception sits at that exception.
        if let Some(exception) = session.target.user_exception() {
            let (code, address) = (exception.code, exception.address);
            session.target.last_exception_code = Some(code);
            session.set_current_stop(Some(ContinueOutcome::Stopped {
                rip: address,
                exception_code: Some(code),
                first_chance: None,
                exception_address: Some(address),
            }));
        }

        Ok(session)
    }

    /// Bring the target to a real halt before teardown: consume a stop that is
    /// already pending if it is meaningful, else break in, so the exit does
    /// not stack a break-in on a stop that already landed.
    fn halt_for_exit(&mut self) -> Result<()> {
        if let Some(event) = self.backend.try_wait_for_stop(EXIT_STOP_POLL)?
            && !matches!(
                self.classify_stop_event(event)?,
                StopResolution::Resumed | StopResolution::ModulesChanged
            )
        {
            return Ok(());
        }
        self.interrupt().map(drop)
    }

    /// Leave the target in a usable state when a frontend exits: halt first if
    /// needed, restore every debugger-owned breakpoint site, and resume only
    /// when both operations succeed. Any failure explicitly prepares the
    /// backend to leave the target halted.
    pub fn cleanup_for_exit(&mut self) -> Result<()> {
        // The breakpoints, traps and backend to clean up are the target's,
        // which a partition view keeps aside while it is shown.
        self.leave_partition();
        // Halting is only for restoring sites; with none to restore a passive
        // backend (which cannot interrupt) exits cleanly too.
        let halted = if self.backend.is_running() && self.has_installed_sites() {
            self.halt_for_exit()
        } else {
            Ok(())
        };
        if halted.is_err() {
            return prepare_backend_after_cleanup(self.backend.as_mut(), halted);
        }

        let cleanup = self
            .remove_all_breakpoints()
            .and_then(|()| self.disarm_traps());
        // Past this, the sites are restored and the target resumed.
        prepare_backend_after_cleanup(self.backend.as_mut(), cleanup)?;
        self.mark_kd_debugger_absent();
        Ok(())
    }

    /// Tell the kernel its KD debugger is leaving, by setting
    /// `nt!KdDebuggerNotPresent` as a boot without a debugger leaves it.
    /// Otherwise its next debug print, and every driver load, which asks the
    /// debugger for a replacement image (`KdPullRemoteFile`, behind
    /// `.kdfiles`), waits for an answer from a debugger that is gone, and the
    /// guest hangs until KD gives up on it, more than a minute for a driver
    /// load. A debugger that attaches later sends a break-in, which clears
    /// the flag.
    ///
    /// Call it once the target runs on its own: the kernel marks its debugger
    /// present again on every packet it receives, so the continue that resumes
    /// a halted target would undo a flag set before it. That needs guest
    /// memory the host writes while the target runs; over a KD memory source,
    /// which reaches memory only through a halted target, the flag is left as
    /// it is.
    pub fn mark_kd_debugger_absent(&self) {
        if !matches!(self.backend.name(), "kd" | "kdnet") {
            return;
        }
        let Some(address) = self
            .target
            .guest()
            .ok()
            .and_then(|guest| guest.ntoskrnl.symbol("KdDebuggerNotPresent").ok())
            .map(|symbol| symbol.address())
        else {
            return;
        };
        let _ = self
            .target
            .kernel_address_space()
            .write_bytes(address, &[1]);
    }
}

/// Per-target guard that one ntoseye session owns a given backend resource at a
/// time; a second attach against the same target would corrupt both. Held
/// inside [`Session`] for its lifetime (see [`Session::connect`]); dropping it
/// releases the lock.
pub(super) struct InstanceGuard(#[allow(dead_code)] SingleInstance);

/// Take the single-instance lock for `target`, or [`Error::AlreadyRunning`] if
/// another ntoseye already holds it. `target` is the backend resource identifier
/// (socket path, address, dump file) so instances on *different* targets can
/// coexist. Internal to [`Session::connect`], which calls it before connecting
/// a backend so a second instance fails fast rather than racing on the transport
/// handshake.
fn acquire_instance_guard(target: &str) -> Result<InstanceGuard> {
    lock_instance(canonicalize_target(target))
}

/// [`acquire_instance_guard`] for an already canonical target name, which is
/// also what [`Error::AlreadyRunning`] reports.
fn lock_instance(canonical: String) -> Result<InstanceGuard> {
    let instance = instance_lock(&hashed_key(&canonical))?;
    if !instance.is_single() {
        return Err(Error::AlreadyRunning(canonical));
    }
    Ok(InstanceGuard(instance))
}

/// The single-instance lock named `key`; held when [`SingleInstance::is_single`].
fn instance_lock(key: &str) -> Result<SingleInstance> {
    // macOS backs the lock with a flock file at this path; keep it out of cwd.
    #[cfg(target_os = "macos")]
    let key = std::env::temp_dir().join(key).display().to_string();
    #[cfg(target_os = "macos")]
    let key = key.as_str();
    SingleInstance::new(key)
        .map_err(|err| Error::DebugInfo(format!("failed to create single-instance guard: {err:?}")))
}

/// The name a target is known by across sessions: its instance lock, and
/// the file its breakpoint-site journal lives in.
fn instance_key(target: &str) -> String {
    hashed_key(&canonicalize_target(target))
}

fn hashed_key(canonical: &str) -> String {
    format!("ntoseye-{:016x}", fnv1a_64(canonical.as_bytes()))
}

/// Normalize a target identifier for lock-key stability: equivalent targets
/// must produce the same canonical string. Existing filesystem entries
/// (sockets, files) are resolved first so that different relative paths to
/// the same socket produce the same key.
fn canonicalize_target(target: &str) -> String {
    // A pipe path is not a filesystem path: walking its components would
    // fold the `\\` prefix away and lose the endpoint.
    #[cfg(windows)]
    if target.starts_with(r"\\.\pipe\") || target.starts_with(r"\\?\pipe\") {
        return target.to_ascii_lowercase();
    }
    if let Some(normalized) = normalize_host_port(target) {
        return normalized;
    }
    let path = std::path::Path::new(target);
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon.to_string_lossy().into_owned();
    }
    let full = if path.is_relative() {
        std::env::current_dir().unwrap_or_default().join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = std::path::PathBuf::new();
    for component in full.components() {
        match component {
            std::path::Component::RootDir => out.push("/"),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(s) => out.push(s),
            _ => {}
        }
    }
    out.to_string_lossy().into_owned()
}

/// Detect `host:port` targets and normalize the host component so that
/// `localhost:1234` and `127.0.0.1:1234` map to the same lock key.
fn normalize_host_port(target: &str) -> Option<String> {
    let (host, port_str) = target.rsplit_once(':')?;
    if host.contains('/') {
        return None;
    }
    // Reject bare (unbracketed) IPv6 because the host part would contain extra
    // colons (e.g. "fe80:" from "fe80::5678").
    if host.contains(':') && !host.starts_with('[') {
        return None;
    }
    let _port: u16 = port_str.parse().ok()?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let host = match host.as_str() {
        "localhost" | "ip6-localhost" | "::1" => "127.0.0.1",
        other => other,
    };
    Some(format!("{host}:{port_str}"))
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// What to tell the operator when every memory access goes over KD. An
/// emulated UART hands the guest one byte per hypervisor main-loop iteration,
/// so every request costs milliseconds; KDNET has no such floor.
fn kd_memory_source_notice(backend_name: &str) -> String {
    match backend_name {
        "kdnet" => "kdnet: memory source kd; remote reads may be slow.".to_string(),
        name => format!(
            "{name}: memory source kd; prefer --memory-source host if the VM is local, or KDNET"
        ),
    }
}
