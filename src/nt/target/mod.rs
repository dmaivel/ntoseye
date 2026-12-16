use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

#[cfg(test)]
use parking_lot::Mutex;

pub mod alpc;
pub mod apic;
mod blocklist;
pub mod breaks;
pub mod classpnp;
mod context;
pub mod cpu;
pub mod dbgprint;
pub mod etw;
pub mod fltmgr;
pub mod fs;
pub mod gflag;
pub mod hang;
pub mod heap;
pub mod htrace;
pub mod image;
pub mod irpfind;
pub mod job;
mod lifecycle;
pub mod list;
pub mod memory;
pub mod meta;
pub mod mm;
pub mod ndis;
pub mod object;
pub mod pci;
pub mod pnp;
pub mod pool;
pub mod power;
pub mod rcdr;
pub mod registry;
pub mod sched;
pub mod security;
pub mod smbios;
pub mod srb;
pub mod storport;
mod symbols;
pub mod userdump;
pub mod userlive;
pub mod usermode;
mod variables;
pub mod virtio;
pub mod virtio_request;
pub mod vtl;
pub mod wdf;
pub mod workqueue;
pub mod zombies;

pub use crate::backend::userlive::LiveUserThread;
pub use list::{
    ListCursor, ListTermination, bounded_list_walk, bounded_record_list_walk, links_back_to,
};
pub use memory::{
    CompareResult, ExpressionMemory, ExpressionScope, MAX_SEARCH_BYTES, MAX_SEARCH_MATCHES,
    MemoryKind, PhysicalSearchResult, SearchResult, SearchStop,
};
pub use symbols::ReloadScope;
pub use userdump::{TargetKind, UserProcess};
pub use userlive::LiveUserProcess;
pub use vtl::{
    BreakpointStop, CodeExtent, ForeignCode, ForeignModules, GuestCode, HYPERVISOR_CONTEXT,
    SavedVtlContext, ServedVp, VP_STATE_REGISTERS, exit_registers,
};

use crate::arch::Arch;
use crate::{
    backend::{
        debugger_data::{DebuggerDataBlock, MetadataSource, MetadataValue},
        phys::PhysMem,
    },
    base::{
        error::{Error, Result},
        memory::DTB_IDENTITY,
        types::{CodeMachine, Dtb, VirtAddr},
    },
    nt::{
        breakpoints::{CodeSites, SiteJournal},
        dmp::DmpInfo,
        guest::{Guest, ModuleInfo, ModuleSymbolLoadReport, ProcessInfo},
        symbols::{CodeFrame, SymbolStore},
        unwind::RecoveredStackTrace,
    },
};
use ntoseye_macros::record;

/// A host's handle on [`Target::interrupt`], usable from any thread.
#[derive(Clone)]
pub struct InterruptRequester {
    flag: Arc<AtomicBool>,
    requests: Arc<AtomicU64>,
}

impl InterruptRequester {
    /// Ask long-running work to stop, as Ctrl+C does.
    pub fn raise(&self) {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Lower an interrupt the work it was meant for did not take.
    pub fn clear(&self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// Where an embedder's Ctrl+C arrives when it cannot raise
/// [`Target::interrupt`] itself while a command runs: the WASI module's
/// page shares no memory with it, and cannot call in until the command
/// returns. The source answers whether a request came since it last did.
static INTERRUPT_SOURCE: OnceLock<fn() -> bool> = OnceLock::new();

/// Have [`Target::interrupted`] ask `source` for interrupts from now on;
/// false (and `source` unused) if one is already installed.
pub fn set_interrupt_source(source: fn() -> bool) -> bool {
    INTERRUPT_SOURCE.set(source).is_ok()
}

pub struct Target {
    pub phys: Arc<PhysMem>,
    pub symbols: Arc<SymbolStore>,
    pub guest: Option<Guest>,
    debugger_data: Option<DebuggerDataBlock>,
    /// The attached process (`.process`/`attach`), or `None` for the kernel
    /// scope. Its `dtb` roots the process address space; see
    /// [`Self::process_dtb`].
    process: Option<ProcessInfo>,
    /// The attached process is a `.process` context, which WinDbg keeps
    /// only until the target executes again; `attach` keeps its own.
    process_until_run: bool,
    /// Secure-kernel or trustlet root selected for read-only inspection.
    secure_root: Option<Dtb>,
    /// `.effmach`: the instruction set code is disassembled as, whatever the
    /// address; `None` follows the context and the image.
    pub effmach: Option<CodeMachine>,
    triage_modules_cache: Option<Vec<ModuleInfo>>,
    /// The captured process of a user-mode minidump; `None` for a kernel
    /// target.
    user_process: Option<UserProcess>,
    /// The live process a user-mode debugger is attached to; `None` for every
    /// other target. Kept apart from `user_process`, which is the minidump's.
    user_live: Option<LiveUserProcess>,
    context_dtb_override: Option<Dtb>,
    pub registers: Option<HashMap<String, u64>>,
    /// Whose memory expressions read, which a hypercall breakpoint's
    /// condition sets to its caller's for as long as it is evaluated, as it
    /// sets `registers`; see [`Self::expression_memory`].
    pub expression_scope: ExpressionScope,
    /// Frontend-selected stack/context frame. The REPL owns the lifetime and
    /// mirrors it into this target so expression and local evaluation see the
    /// same recovered register context across command calls.
    pub selected_frame: Option<SelectedFrame>,
    /// Windows thread metadata selected for inspection. Whether it is live on
    /// the backend vCPU or parked is session state; Target only owns identity
    /// and the corresponding process/address-space view.
    pub windows_thread_selection: Option<ThreadInfo>,
    /// User-defined convenience variables (`$name`), sticky for the session
    pub user_vars: HashMap<String, UserVar>,
    /// Volatile result slots (`$0`, `$1`, ...) repopulated by the most recent
    /// result-producing command (search, ev, ...)
    pub results: Vec<u64>,
    /// The command that produced the current result slots, for `vars`
    pub results_origin: Option<String>,
    /// Exception code of the current stop's exception record, behind
    /// WinDbg's `$exr_code`. Recorded by the session at the one stop-
    /// ingestion boundary so every host sees the same value.
    pub last_exception_code: Option<u32>,
    /// The vCPU that stopped on an instruction breakpoint at the current
    /// stop, recorded at the same boundary and dropped when the target
    /// runs; see [`Self::saved_vtl_contexts`].
    pub breakpoint_stop: Option<BreakpointStop>,
    /// Host interrupt flag. Long scans (pool, heap, list walks) stop early
    /// once it is raised; the host sets it (Ctrl-C in the REPL) and clears it
    /// before the next command. Replace it with [`Self::set_interrupt`],
    /// which hands it to the target's memory too.
    pub interrupt: Arc<AtomicBool>,
    /// How many times a host raised `interrupt` through an
    /// [`InterruptRequester`]. Work that takes the flag (a stack walk, a
    /// trace, a resume's wait) does not lower this, so a command loop can
    /// still tell that Ctrl+C arrived during one of its commands.
    interrupt_requests: Arc<AtomicU64>,
    /// Diagnostics raised while building or reloading the target (kernel
    /// discovery that fell back to bare memory access). Never printed here;
    /// the session forwards them to the host.
    pub notices: Vec<crate::base::notice::Notice>,
    /// Bumped each time [`Self::reload_guest`] rebuilds the guest. Hosts stamp
    /// the handles they hand out with it, so an address from before a reboot
    /// is refused instead of read through the new kernel's layout.
    generation: Arc<AtomicU64>,
    /// Whether every guest keeps its kernel module list across halts, the
    /// backend reporting each load and unload; see
    /// [`Self::keep_kernel_modules`].
    keep_kernel_modules: bool,
    /// The on-disk record of breakpoint instructions this session patched
    /// into guest memory itself, so a session that dies with them in place is
    /// repaired by the next; `None` for targets nothing is patched into.
    pub site_journal: Option<SiteJournal>,
    /// Where the session's breakpoints and traps are planted and the code
    /// they displaced, which reads mask back ([`Self::mask_code`]).
    pub code_sites: Arc<CodeSites>,
    /// The `_ETHREAD` each processor runs, standing in for the KPRCB walk
    /// in tests over bare memory; shared so a mock backend can switch it.
    #[cfg(test)]
    pub test_current_threads: Option<Arc<Mutex<HashMap<u16, VirtAddr>>>>,
    /// The kernel stack (limit, base) of each `_ETHREAD` a test gives one;
    /// [`Target::thread_info_from_ethread`] answers those threads without
    /// reading them.
    #[cfg(test)]
    pub test_thread_stacks: HashMap<VirtAddr, (VirtAddr, VirtAddr)>,
}

/// The inspection scope a host has selected (`.process`, `.context`, `.frame`,
/// `.thread`), moved out whole by [`Target::take_selection`] so a host can run
/// one operation in a scope of its own and put the user's selection back.
pub struct TargetSelection {
    process: Option<ProcessInfo>,
    process_until_run: bool,
    secure_root: Option<Dtb>,
    context_dtb_override: Option<Dtb>,
    selected_frame: Option<SelectedFrame>,
    windows_thread_selection: Option<ThreadInfo>,
    registers: Option<HashMap<String, u64>>,
}

impl TargetSelection {
    pub fn holds_live_registers(&self) -> bool {
        self.selected_frame
            .as_ref()
            .is_none_or(SelectedFrame::is_live)
    }

    /// Move the register cache out when it holds the live vCPU file rather
    /// than a selected frame's or context record's recovered registers.
    pub fn take_live_registers(&mut self) -> Option<HashMap<String, u64>> {
        if self.holds_live_registers() {
            self.registers.take()
        } else {
            None
        }
    }

    /// Put back a live register cache moved out with
    /// [`Self::take_live_registers`] (as the operation left it).
    pub fn put_live_registers(&mut self, registers: Option<HashMap<String, u64>>) {
        if self.holds_live_registers() {
            self.registers = registers;
        }
    }
}

/// A debugger-selected register context. Register values are kept as a sparse
/// map because unwind metadata can recover only a subset of the full live
/// register file for caller frames; `seed_registers` keeps the original
/// context available when `.frame N` navigates repeatedly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedFrame {
    pub index: usize,
    pub ip: u64,
    pub sp: u64,
    /// Where the frame is in code: which of the frames at `ip` its locals
    /// and source line are, the innermost for a context with no walk behind
    /// it.
    pub code: CodeFrame,
    pub frame_base: Option<u64>,
    pub registers: HashMap<String, u64>,
    /// Sparse register context from which this selection's stack walk started.
    /// It remains stable as `.frame N` moves through the recovered trace.
    pub seed_registers: HashMap<String, u64>,
    /// Whether `seed_registers` is the live vCPU register file, as opposed to
    /// a `.cxr`/`.trap` context read from memory. Decides [`Self::is_live`].
    pub seed_live: bool,
    /// The address space the stack walk recovered this frame in. A context
    /// with no walk behind it (`.cxr`, `.trap`) takes its root from its
    /// registers instead, and without one keeps the current scope.
    pub dtb: Option<Dtb>,
    /// The parked thread whose walk this frame is from
    /// ([`RecoveredStackTrace::thread`]); `.frame N` walks it again.
    pub thread: Option<VirtAddr>,
}

impl SelectedFrame {
    /// A frame at the stopped address of a walk seeded from the live vCPU
    /// register file (frame 0, or the inline frames and physical frame
    /// there): the context the target is halted in, so its registers are
    /// the target's and can be written. Caller frames and `.cxr`/`.trap`
    /// contexts are recovered from memory or unwind metadata and are
    /// read-only.
    pub fn is_live(&self) -> bool {
        self.seed_live && self.code.in_first_frame(self.index)
    }

    /// Select frame `index` of a recovered trace, keeping the walk's seed
    /// context so repeated selections stay anchored to the same register file.
    /// `seed_live` says whether that seed was the vCPU's own register file.
    /// `None` when the trace has no frame `index`.
    pub fn from_recovered(
        trace: &RecoveredStackTrace,
        index: usize,
        seed_registers: Option<&HashMap<String, u64>>,
        seed_live: bool,
    ) -> Option<Self> {
        let frame = trace.frames.get(index)?;
        Some(Self {
            index,
            ip: frame.frame.ip,
            sp: frame.frame.sp,
            code: frame.frame.code,
            frame_base: frame.frame_base,
            registers: frame.registers.clone(),
            seed_registers: seed_registers
                .filter(|registers| !registers.is_empty())
                .cloned()
                .unwrap_or_else(|| frame.registers.clone()),
            seed_live,
            dtb: Some(trace.dtb),
            thread: trace.thread,
        })
    }

    /// Select a context given only register values (`.cxr`, `.ecxr`, `.trap`),
    /// which carry no unwind metadata and therefore no frame base.
    pub fn from_registers(arch: Arch, index: usize, registers: HashMap<String, u64>) -> Self {
        let ip = registers.get(arch.pc_register()).copied().unwrap_or(0);
        let sp = registers.get(arch.sp_register()).copied().unwrap_or(0);
        let seed_registers = registers.clone();
        Self {
            index,
            ip,
            sp,
            code: CodeFrame::at(VirtAddr(ip)),
            frame_base: None,
            registers,
            seed_registers,
            seed_live: false,
            dtb: None,
            thread: None,
        }
    }
}

/// A user-defined convenience variable and the expression it was defined from
#[derive(Debug, Clone)]
pub struct UserVar {
    pub value: u64,
    pub source: String,
}

pub struct BuiltinVar {
    pub name: &'static str,
    pub value: u64,
    pub source: &'static str,
}

pub const CODE_BITNESS_X86: u32 = 32;
pub const CODE_BITNESS_AMD64: u32 = 64;

/// A counted string descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringDescriptor {
    /// `_UNICODE_STRING` (`dS`).
    Unicode,
    /// `_STRING` / `ANSI_STRING` (`ds`).
    Ansi,
}

impl StringDescriptor {
    /// The PDB name, then older spellings to try: some PDBs spell `_STRING`
    /// only as `_ANSI_STRING`.
    fn type_names(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Unicode => ("_UNICODE_STRING", &[]),
            Self::Ansi => ("_STRING", &["_ANSI_STRING"]),
        }
    }
}

/// A symbol that a name search matched.
#[record]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolSearchMatch {
    pub name: String,
    /// `None` if the match does not resolve to a unique address.
    pub address: Option<VirtAddr>,
    pub module: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arm64SavedRegisters {
    pub x: [Option<u64>; 31],
    pub sp: Option<u64>,
    pub pc: Option<u64>,
    pub cpsr: Option<u64>,
    pub fp: Option<u64>,
    pub lr: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Amd64SavedRegisters {
    pub rip: Option<u64>,
    pub rsp: Option<u64>,
    pub rax: Option<u64>,
    pub rcx: Option<u64>,
    pub rdx: Option<u64>,
    pub rbx: Option<u64>,
    pub rbp: Option<u64>,
    pub rsi: Option<u64>,
    pub rdi: Option<u64>,
    pub r8: Option<u64>,
    pub r9: Option<u64>,
    pub r10: Option<u64>,
    pub r11: Option<u64>,
    pub r12: Option<u64>,
    pub r13: Option<u64>,
    pub r14: Option<u64>,
    pub r15: Option<u64>,
    pub rflags: Option<u64>,
}

impl Amd64SavedRegisters {
    pub fn get(&self, name: &str) -> Option<u64> {
        match name {
            "rip" => self.rip,
            "rsp" => self.rsp,
            "rax" => self.rax,
            "rcx" => self.rcx,
            "rdx" => self.rdx,
            "rbx" => self.rbx,
            "rbp" => self.rbp,
            "rsi" => self.rsi,
            "rdi" => self.rdi,
            "r8" => self.r8,
            "r9" => self.r9,
            "r10" => self.r10,
            "r11" => self.r11,
            "r12" => self.r12,
            "r13" => self.r13,
            "r14" => self.r14,
            "r15" => self.r15,
            "rflags" | "eflags" => self.rflags,
            _ => None,
        }
    }
}

impl Arm64SavedRegisters {
    pub fn get(&self, name: &str) -> Option<u64> {
        if let Some(index) = name
            .strip_prefix('x')
            .and_then(|index| index.parse::<usize>().ok())
            .filter(|&index| index < 31)
        {
            return self.x[index];
        }
        match name {
            "sp" => self.sp,
            "pc" => self.pc,
            "cpsr" => self.cpsr,
            "fp" => self.fp,
            "lr" => self.lr,
            _ => None,
        }
    }
}

/// Registers a thread saved when it left the processor, per architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavedThreadRegisters {
    Amd64(Amd64SavedRegisters),
    Arm64(Arm64SavedRegisters),
}

impl SavedThreadRegisters {
    /// The architecture whose registers these are.
    pub fn arch(&self) -> Arch {
        match self {
            Self::Amd64(_) => Arch::Amd64,
            Self::Arm64(_) => Arch::Arm64,
        }
    }

    pub fn get(&self, name: &str) -> Option<u64> {
        let name = name.to_ascii_lowercase();
        match self {
            Self::Amd64(registers) => registers.get(&name),
            Self::Arm64(registers) => registers.get(&name),
        }
    }
}

/// A Windows thread, as `threads`, `!thread`, and all scheduler listings
/// show it. A field that the walk could not read is `None`.
#[record(impl)]
pub struct ThreadInfo {
    /// The `_ETHREAD` address, which identifies the thread.
    pub ethread: VirtAddr,
    /// The `_KTHREAD` address.
    pub kthread: VirtAddr,
    /// The thread ID, or `None` if the thread has no ID (for example, an
    /// idle thread).
    pub tid: Option<u64>,
    /// The ID of the process that owns the thread.
    pub pid: Option<u64>,
    /// The image name of the owning process.
    pub process_name: Option<String>,
    /// The owning `_EPROCESS`.
    pub eprocess: Option<VirtAddr>,
    /// `_KTHREAD.State`.
    pub state: Option<u8>,
    /// `_KTHREAD.WaitReason`.
    pub wait_reason: Option<u8>,
    /// The current scheduling priority.
    pub priority: Option<u8>,
    pub base_priority: Option<u8>,
    pub wait_irql: Option<u8>,
    pub kernel_stack_resident: Option<bool>,
    pub start_address: Option<VirtAddr>,
    pub win32_start_address: Option<VirtAddr>,
    pub teb: Option<VirtAddr>,
    /// `_KTHREAD.KernelStack`, the saved stack pointer of a thread that is
    /// not running.
    pub kernel_stack: Option<VirtAddr>,
    pub stack_base: Option<VirtAddr>,
    pub stack_limit: Option<VirtAddr>,
    pub trap_frame: Option<VirtAddr>,
    /// The IRPs on the thread's `IrpList`.
    pub pending_irps: Option<Vec<VirtAddr>>,
}

#[record]
impl ThreadInfo {
    /// The name of the state (`Running`, `Waiting`, ...).
    #[record(getter)]
    pub fn state_name(&self) -> Option<&'static str> {
        self.state.map(kthread_state_name)
    }

    /// The name of the wait reason (`Executive`, `UserRequest`, ...).
    #[record(getter)]
    pub fn wait_reason_name(&self) -> Option<&'static str> {
        self.wait_reason.map(wait_reason_name)
    }
}

#[cfg(test)]
pub fn sample_thread() -> ThreadInfo {
    ThreadInfo {
        ethread: VirtAddr(0xffff_8000_0000_1000),
        kthread: VirtAddr(0xffff_8000_0000_1100),
        tid: Some(0x44),
        pid: Some(0x22),
        process_name: Some("sample.exe".to_string()),
        eprocess: Some(VirtAddr(0xffff_8000_0000_2000)),
        state: Some(5),
        wait_reason: Some(6),
        priority: Some(13),
        base_priority: Some(8),
        wait_irql: Some(2),
        kernel_stack_resident: Some(true),
        start_address: Some(VirtAddr(0x7ff7_0000_1234)),
        win32_start_address: Some(VirtAddr(0x7ff7_0000_5678)),
        teb: Some(VirtAddr(0x0000_0000_0050_0000)),
        kernel_stack: Some(VirtAddr(0xffff_f000_0000_8000)),
        stack_base: Some(VirtAddr(0xffff_f000_0000_a000)),
        stack_limit: Some(VirtAddr(0xffff_f000_0000_6000)),
        trap_frame: Some(VirtAddr(0xffff_f000_0000_7000)),
        pending_irps: Some(vec![VirtAddr(0xffff_8000_0000_3000)]),
    }
}

/// Name for an `IRP_MJ_*` major function code (without the `IRP_MJ_` prefix).
pub fn irp_major_function_name(major: u8) -> &'static str {
    match major {
        0x00 => "CREATE",
        0x01 => "CREATE_NAMED_PIPE",
        0x02 => "CLOSE",
        0x03 => "READ",
        0x04 => "WRITE",
        0x05 => "QUERY_INFORMATION",
        0x06 => "SET_INFORMATION",
        0x07 => "QUERY_EA",
        0x08 => "SET_EA",
        0x09 => "FLUSH_BUFFERS",
        0x0a => "QUERY_VOLUME_INFORMATION",
        0x0b => "SET_VOLUME_INFORMATION",
        0x0c => "DIRECTORY_CONTROL",
        0x0d => "FILE_SYSTEM_CONTROL",
        0x0e => "DEVICE_CONTROL",
        0x0f => "INTERNAL_DEVICE_CONTROL",
        0x10 => "SHUTDOWN",
        0x11 => "LOCK_CONTROL",
        0x12 => "CLEANUP",
        0x13 => "CREATE_MAILSLOT",
        0x14 => "QUERY_SECURITY",
        0x15 => "SET_SECURITY",
        0x16 => "POWER",
        0x17 => "SYSTEM_CONTROL",
        0x18 => "DEVICE_CHANGE",
        0x19 => "QUERY_QUOTA",
        0x1a => "SET_QUOTA",
        0x1b => "PNP",
        _ => "?",
    }
}

/// Name for an `IRP_MN_*` minor function code of `major` (without the
/// `IRP_MN_` prefix), for the major functions whose minor codes have names:
/// Plug and Play, power, WMI, and SCSI. `None` for the rest, whose minor
/// code is unused or the driver's own.
pub fn irp_minor_function_name(major: u8, minor: u8) -> Option<&'static str> {
    Some(match (major, minor) {
        (0x1b, 0x00) => "START_DEVICE",
        (0x1b, 0x01) => "QUERY_REMOVE_DEVICE",
        (0x1b, 0x02) => "REMOVE_DEVICE",
        (0x1b, 0x03) => "CANCEL_REMOVE_DEVICE",
        (0x1b, 0x04) => "STOP_DEVICE",
        (0x1b, 0x05) => "QUERY_STOP_DEVICE",
        (0x1b, 0x06) => "CANCEL_STOP_DEVICE",
        (0x1b, 0x07) => "QUERY_DEVICE_RELATIONS",
        (0x1b, 0x08) => "QUERY_INTERFACE",
        (0x1b, 0x09) => "QUERY_CAPABILITIES",
        (0x1b, 0x0a) => "QUERY_RESOURCES",
        (0x1b, 0x0b) => "QUERY_RESOURCE_REQUIREMENTS",
        (0x1b, 0x0c) => "QUERY_DEVICE_TEXT",
        (0x1b, 0x0d) => "FILTER_RESOURCE_REQUIREMENTS",
        (0x1b, 0x0f) => "READ_CONFIG",
        (0x1b, 0x10) => "WRITE_CONFIG",
        (0x1b, 0x11) => "EJECT",
        (0x1b, 0x12) => "SET_LOCK",
        (0x1b, 0x13) => "QUERY_ID",
        (0x1b, 0x14) => "QUERY_PNP_DEVICE_STATE",
        (0x1b, 0x15) => "QUERY_BUS_INFORMATION",
        (0x1b, 0x16) => "DEVICE_USAGE_NOTIFICATION",
        (0x1b, 0x17) => "SURPRISE_REMOVAL",
        (0x1b, 0x18) => "QUERY_LEGACY_BUS_INFORMATION",
        (0x16, 0x00) => "WAIT_WAKE",
        (0x16, 0x01) => "POWER_SEQUENCE",
        (0x16, 0x02) => "SET_POWER",
        (0x16, 0x03) => "QUERY_POWER",
        (0x17, 0x00) => "QUERY_ALL_DATA",
        (0x17, 0x01) => "QUERY_SINGLE_INSTANCE",
        (0x17, 0x02) => "CHANGE_SINGLE_INSTANCE",
        (0x17, 0x03) => "CHANGE_SINGLE_ITEM",
        (0x17, 0x04) => "ENABLE_EVENTS",
        (0x17, 0x05) => "DISABLE_EVENTS",
        (0x17, 0x06) => "ENABLE_COLLECTION",
        (0x17, 0x07) => "DISABLE_COLLECTION",
        (0x17, 0x08) => "REGINFO",
        (0x17, 0x09) => "EXECUTE_METHOD",
        (0x0f, 0x01) => "SCSI_CLASS",
        _ => return None,
    })
}

/// The one process-filter policy shared by `ps` (REPL), the `processes` MCP
/// tool, and the Python SDK: a numeric filter is an exact pid, anything else is
/// a case-insensitive name substring.
pub fn process_matches(process: &ProcessInfo, filter: &str) -> bool {
    match filter.parse::<u64>() {
        Ok(pid) => process.pid == pid,
        Err(_) => process
            .name
            .to_ascii_lowercase()
            .contains(&filter.to_ascii_lowercase()),
    }
}

/// The one process whose name contains `name`, ignoring case. A name
/// matched whole wins over the processes it is only a substring of
/// (`System` over `Secure System`).
pub fn process_by_name<'a>(processes: &'a [ProcessInfo], name: &str) -> Result<&'a ProcessInfo> {
    let needle = name.to_ascii_lowercase();
    let matching: Vec<&ProcessInfo> = processes
        .iter()
        .filter(|process| process.name.to_ascii_lowercase().contains(&needle))
        .collect();
    let mut exact = matching
        .iter()
        .filter(|process| process.name.eq_ignore_ascii_case(name));
    if let (Some(process), None) = (exact.next(), exact.next()) {
        return Ok(process);
    }
    match matching.as_slice() {
        [process] => Ok(process),
        [] => Err(Error::InvalidArgument(format!(
            "no process matches '{name}'"
        ))),
        many => Err(Error::InvalidArgument(format!(
            "ambiguous process '{name}': {} matches; give a PID",
            many.len()
        ))),
    }
}

/// Parse bare decimal digits as a PID, matching display and completion output.
/// Other selectors fall back to radix-sensitive expression evaluation.
pub fn decimal_pid_literal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Object pointer held in an `EX_FAST_REF`; the low four bits carry the
/// cached reference count, not address bits.
pub fn fast_ref_address(raw: u64) -> VirtAddr {
    VirtAddr(raw & !0xf)
}

/// `KTHREAD.State` of a thread executing on a processor.
pub const KTHREAD_STATE_RUNNING: u8 = 2;

/// `KTHREAD.State` of a thread a processor has selected to run next.
pub const KTHREAD_STATE_STANDBY: u8 = 3;

/// `KTHREAD.State` of a thread whose kernel stack has been freed.
pub const KTHREAD_STATE_TERMINATED: u8 = 4;

/// `KTHREAD.State` of a thread blocked on a dispatcher object.
pub const KTHREAD_STATE_WAITING: u8 = 5;

pub fn kthread_state_name(state: u8) -> &'static str {
    match state {
        0 => "Initialized",
        1 => "Ready",
        KTHREAD_STATE_RUNNING => "Running",
        KTHREAD_STATE_STANDBY => "Standby",
        KTHREAD_STATE_TERMINATED => "Terminated",
        KTHREAD_STATE_WAITING => "Waiting",
        6 => "Transition",
        7 => "DeferredReady",
        // Windows 10 names it GateWaitObsolete, no longer setting it.
        8 => "GateWait",
        9 => "WaitingForProcessInSwap",
        _ => "?",
    }
}

/// Case-insensitive lookup in a recovered register set, also under a
/// register's other name (`rfl` for `eflags`) and of a part of one (`eax`,
/// `w0`), as PDB locations name them. Never reconstruct a wider register from
/// a narrower recovered value.
pub fn lookup_register(arch: Arch, registers: &HashMap<String, u64>, name: &str) -> Option<u64> {
    let direct = |name: &str| {
        registers.get(name).copied().or_else(|| {
            registers
                .iter()
                .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                .map(|(_, value)| *value)
        })
    };
    let name = name.to_ascii_lowercase();
    direct(&name)
        .or_else(|| direct(arch.other_register_name(&name)?))
        .or_else(|| {
            let part = arch.subregister(&name)?;
            direct(part.register).map(|value| part.of(value))
        })
}

pub fn wait_reason_name(reason: u8) -> &'static str {
    match reason {
        0 => "Executive",
        1 => "FreePage",
        2 => "PageIn",
        3 => "PoolAllocation",
        4 => "DelayExecution",
        5 => "Suspended",
        6 => "UserRequest",
        7 => "WrExecutive",
        8 => "WrFreePage",
        9 => "WrPageIn",
        10 => "WrPoolAllocation",
        11 => "WrDelayExecution",
        12 => "WrSuspended",
        13 => "WrUserRequest",
        14 => "WrEventPair",
        15 => "WrQueue",
        16 => "WrLpcReceive",
        17 => "WrLpcReply",
        18 => "WrVirtualMemory",
        19 => "WrPageOut",
        20 => "WrRendezvous",
        21 => "WrKeyedEvent",
        22 => "WrTerminated",
        23 => "WrProcessInSwap",
        24 => "WrCpuRateControl",
        25 => "WrCalloutStack",
        26 => "WrKernel",
        27 => "WrResource",
        28 => "WrPushLock",
        29 => "WrMutex",
        30 => "WrQuantumEnd",
        31 => "WrDispatchInt",
        32 => "WrPreempted",
        33 => "WrYieldExecution",
        34 => "WrFastMutex",
        35 => "WrGuardedMutex",
        36 => "WrRundown",
        37 => "WrAlertByThreadId",
        38 => "WrDeferredPreempt",
        _ => "?",
    }
}

/// A diagnostic field that can be decoded independently of its siblings.
///
/// Kernel layouts and dump capture are frequently partial.  Keeping the
/// precise failure beside each field lets presentation layers report honest
/// gaps without discarding the rest of a useful diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticValue<T> {
    Available(T),
    Unavailable(String),
}

impl<T> DiagnosticValue<T> {
    /// The value mapped by `f`, or the same error.
    pub fn map<U>(&self, f: impl FnOnce(&T) -> U) -> DiagnosticValue<U> {
        match self {
            Self::Available(value) => DiagnosticValue::Available(f(value)),
            Self::Unavailable(error) => DiagnosticValue::unavailable(error.clone()),
        }
    }

    /// A value that could not be read, and why.
    pub fn unavailable(error: impl Into<String>) -> Self {
        Self::Unavailable(error.into())
    }

    /// The value, or why it could not be read, as a `Result` to match or
    /// chain on.
    pub fn as_result(&self) -> std::result::Result<&T, &str> {
        match self {
            Self::Available(value) => Ok(value),
            Self::Unavailable(error) => Err(error),
        }
    }

    /// The value of `result`, or its error's text.
    pub fn from_result(result: Result<T>) -> Self {
        match result {
            Ok(value) => Self::Available(value),
            Err(error) => Self::Unavailable(error.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticMetric<T> {
    pub value: DiagnosticValue<T>,
    pub source: Option<MetadataSource>,
}

impl<T> DiagnosticMetric<T> {
    fn available(value: MetadataValue<T>) -> Self {
        Self {
            value: DiagnosticValue::Available(value.value),
            source: Some(value.source),
        }
    }

    fn unavailable(errors: Vec<String>) -> Self {
        Self {
            value: DiagnosticValue::unavailable(errors.join("; ")),
            source: None,
        }
    }
}

pub struct StartupMessage {
    pub build_number: u16,
    pub base_address: VirtAddr,
    pub loaded_module_list: VirtAddr,
}

pub struct ReloadReport {
    pub previous_base_address: VirtAddr,
    pub startup: Option<StartupMessage>,
    pub symbol_report: Option<ModuleSymbolLoadReport>,
    pub symbol_error: Option<String>,
}

pub struct AttachReport {
    pub name: String,
    pub symbol_report: ModuleSymbolLoadReport,
    /// Why the process's user modules could not be listed (its loader data
    /// is unreadable: paged out, or the process has exited); the process is
    /// selected all the same.
    pub modules_error: Option<String>,
}

impl Target {
    /// Access the guest, returning `Err(NtoskrnlNotFound)` when no kernel was
    /// discovered (e.g. triage dumps that don't contain the kernel PE header),
    /// and `Err(KernelRequired)` on a user-mode minidump, which has none.
    pub fn guest(&self) -> Result<&Guest> {
        self.guest.as_ref().ok_or_else(|| match self.kind() {
            TargetKind::Kernel => Error::NtoskrnlNotFound,
            TargetKind::UserDump | TargetKind::UserLive => Error::KernelRequired,
        })
    }

    pub fn kernel_base(&self) -> Option<VirtAddr> {
        self.guest
            .as_ref()
            .map(|g| g.ntoskrnl.base_address)
            .or_else(|| {
                self.triage_modules_cache.as_ref().and_then(|mods| {
                    mods.iter()
                        .find(|m| m.name.to_ascii_lowercase().contains("ntoskrnl"))
                        .map(|m| m.base_address)
                })
            })
    }

    pub fn kernel_dtb(&self) -> Dtb {
        self.guest
            .as_ref()
            .map(|g| g.ntoskrnl.dtb())
            .unwrap_or(DTB_IDENTITY)
    }

    /// Whether the host has asked long-running work to stop. An installed
    /// [`set_interrupt_source`] is asked first, and a request it reports is
    /// raised as Ctrl+C raises one.
    pub fn interrupted(&self) -> bool {
        if INTERRUPT_SOURCE.get().is_some_and(|source| source()) {
            self.interrupt_requests.fetch_add(1, Ordering::SeqCst);
            self.interrupt.store(true, Ordering::SeqCst);
        }
        self.interrupt.load(Ordering::Relaxed)
    }

    /// What a host holds to raise the interrupt from another thread (a
    /// Ctrl+C handler, a Python thread).
    pub fn interrupt_requester(&self) -> InterruptRequester {
        InterruptRequester {
            flag: Arc::clone(&self.interrupt),
            requests: Arc::clone(&self.interrupt_requests),
        }
    }

    /// How many interrupts hosts have raised so far; a later value that
    /// differs means one arrived in between.
    pub fn interrupt_requests(&self) -> u64 {
        self.interrupt_requests.load(Ordering::SeqCst)
    }

    /// Guest architecture: the discovered kernel's, else the target's own
    /// declared machine type (a kernel dump's header, a user dump's system
    /// info, a live process's server), else AMD64.
    pub fn arch(&self) -> Arch {
        match &self.guest {
            Some(guest) => guest.ntoskrnl.arch(),
            None => self
                .phys
                .user_live_arch()
                .or_else(|| self.phys.dmp_info().and_then(DmpInfo::arch))
                .or_else(|| self.user_dump_arch())
                .unwrap_or(Arch::Amd64),
        }
    }
}
