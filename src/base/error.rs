use std::num::ParseIntError;
use std::path::PathBuf;

use hex::FromHexError;
use indicatif::style::TemplateError;
use thiserror::Error;

use crate::base::types::{PhysAddr, VirtAddr};

#[derive(Debug, Error)]
pub enum Error {
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Nix(#[from] nix::Error),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Pdb2(#[from] pdb2::Error),

    #[cfg(not(target_os = "wasi"))]
    #[error(transparent)]
    Reqwest(#[from] reqwest::Error),

    #[error(transparent)]
    PeLite(#[from] pelite::Error),

    #[error(transparent)]
    ParseInt(#[from] ParseIntError),

    #[error(transparent)]
    Hex(#[from] FromHexError),

    #[error(transparent)]
    Indicatif(#[from] TemplateError),

    #[cfg(feature = "cli")]
    #[error(transparent)]
    CtrlC(#[from] ctrlc::Error),

    #[error("GDB protocol failure: {0}")]
    Rsp(String),

    /// Invalid command input, independent of the backend.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("KD protocol failure: {0}")]
    Kd(String),
    #[error("KD protocol failure: send exceeded retry budget: {0}")]
    KdSendExhausted(String),
    #[error("KD protocol failure: kernel returned NTSTATUS {ntstatus:#x} for api {api:#x}")]
    KdStatus { ntstatus: u32, api: u32 },

    #[error("dbgsrv protocol failure: {0}")]
    Dbgsrv(String),
    #[error("dbgsrv protocol failure: {method}(stub {stub:#x}) failed: HRESULT {status:#010x}")]
    DbgsrvStatus {
        method: &'static str,
        stub: u16,
        status: u32,
    },

    #[error("breakpoint: {0}")]
    Breakpoint(String),

    /// The stub refused a site; optional step markers can be skipped, unlike
    /// a transport failure that leaves the state of the site unknown.
    #[error(
        "breakpoint: the GDB stub refused a hardware breakpoint at {address:#x} ({response}); it may \
         have none left, as under KVM, which has the processor's four debug registers. Clear one \
         with `bc`."
    )]
    HardwareBreakpointRefused { address: u64, response: String },

    /// The target's breakpoint table has no entry left: every later install
    /// fails the same way until one is freed, so a batch stops at the first.
    #[error("breakpoint: {0}")]
    BreakpointTableFull(String),

    /// A code breakpoint refused because its address is not code: a
    /// non-executable page or section.
    #[error("breakpoint: refusing breakpoint at {address:#x}: {reason}")]
    NotCode { address: u64, reason: String },

    #[error("register '{0}' not found")]
    RegisterNotFound(String),

    #[error("register '{0}' is wider than 64 bits (a 128-bit register has '{0}l' / '{0}h' halves)")]
    RegisterTooWide(String),

    #[error("breakpoint '{0}' not found")]
    BPNotFound(u32),

    #[error("the current backend does not support this")]
    NotSupported,

    /// The payload says what the halted target is needed for.
    #[error("target is running; `break` first, or wait for the next stop. {0}")]
    TargetRunning(&'static str),

    /// A live user-mode process has already terminated.
    #[error("the process exited ({0:#x})")]
    ProcessExited(u32),

    #[error("the current backend does not support register writes")]
    RegisterWriteUnsupported,

    #[error("the current backend cannot continue an exception as not handled")]
    ExceptionDispositionUnsupported,

    #[error("{0}")]
    DebugInfo(String),

    #[error("step-until limit ({0} instructions) reached")]
    StepLimit(usize),

    #[error("PDB file not found for {0:?}")]
    PdbNotFound(PathBuf),

    #[error("ntoskrnl not found")]
    NtoskrnlNotFound,

    /// A kernel operation on a user-mode target (a minidump or a live process).
    #[error("this needs a kernel target; a user-mode target has one process and no kernel")]
    KernelRequired,

    /// A physical-memory or page-table operation on a user-mode target.
    #[error(
        "a user-mode target reads process memory by virtual address; it has no physical \
         memory or page tables"
    )]
    NoPhysicalMemory,

    #[error("unsupported dump: {0}")]
    UnsupportedDump(String),

    #[error("secure kernel (VTL1): {0}")]
    SecureKernel(String),

    #[error("hypervisor-saved VTL state: {0}")]
    SavedVtlState(String),

    #[error("Windows hypervisor: {0}")]
    Hypervisor(String),

    #[error("PE view failed")]
    ViewFailed,

    #[error("storage directory wasn't found")]
    StorageNotFound,

    #[error("symbol '{0}' not found")]
    SymbolNotFound(String),

    #[error("symbol '{name}' is ambiguous: {candidates}", candidates = .candidates.join(", "))]
    AmbiguousSymbol {
        name: String,
        candidates: Vec<String>,
    },

    #[error("unsupported target architecture: {0}")]
    UnsupportedArchitecture(String),

    #[error("process '{0}' not found")]
    ProcessNotFound(u64),

    #[error("structure '{0}' not found")]
    StructNotFound(String),

    #[error("field '{0}' not found")]
    FieldNotFound(String),

    #[error("field '{0}' is not a {1}")]
    FieldTypeMismatch(String, String),

    #[error("invalid expression: {0}")]
    InvalidExpression(String),

    #[error("expected loaded symbols")]
    ExpectedSymbols,

    #[error("the process has no PEB (a kernel process?)")]
    MissingPEB,

    #[error("the process has no ImageBase")]
    MissingImageBase,

    #[error("process image not found")]
    MissingImage,

    #[error("no usable guest RAM mapping found in the VM process")]
    NoVmMemoryRegion,

    #[error(
        "VM process not found\n  KVM (QEMU/Linux): no process has /dev/kvm open\n  VMware: no vmware-vmx process found with /dev/vmmon open. Is the VM powered on?\n  macOS (UTM): no qemu-aarch64-softmmu process found. Is the VM powered on?{}",
        windows_vm_hint()
    )]
    VmNotFound,

    #[error(
        "permission denied accessing VM process (PID {pid}): {detail}\n\
         Windows: ntoseye enables SeDebugPrivilege, which opening a hypervisor's VM process\n\
         requires; that needs an elevated (administrator) token, so run ntoseye from an\n\
         elevated prompt. A protected or higher-integrity hypervisor process can still refuse."
    )]
    #[cfg(windows)]
    VmProcessDenied { pid: u32, detail: String },

    #[error(
        "permission denied accessing VM process (PID {pid}): {detail}\n\
         macOS restricts task_for_pid to root or the com.apple.security.cs.debugger entitlement.\n\
         UTM's QEMU is a normal (sandboxed) third-party process, not SIP-protected, so run ntoseye as root:\n\
         sudo ntoseye ...\n\
         (or sign ntoseye with the debugger entitlement and approve it in System Settings > Privacy & Security > Developer Tools)"
    )]
    TaskForPidDenied { pid: i32, detail: String },

    #[error(
        "the VM runs under HVF (QEMU's -accel hvf), and QEMU before 10.1 (UTM 5.0.5 ships \
         10.0.12) aborts such a VM as soon as a debugger connects to its GDB stub and enables \
         guest debugging.\n\
         Turn off \"Use Hypervisor\" in the VM's QEMU settings in UTM to use the gdb backend, \
         or use --backend memory, kd, or kdnet, which never enable it (see the UTM setup guide). \
         With QEMU 10.1 or later, set NTOSEYE_GDB_ON_HVF=1 to connect anyway"
    )]
    GdbAbortsHvfVm,

    #[error(
        "permission denied reading from VM process (PID {pid}).\n\
         /proc/sys/kernel/yama/ptrace_scope is currently {scope}. To allow attaching, run:\n    \
             echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope\n\
         (or run ntoseye as root)"
    )]
    PtraceDenied { pid: i32, scope: String },

    #[error("another instance of ntoseye is already attached to {0}")]
    AlreadyRunning(String),

    #[error("data doesn't fit in buffer")]
    BufferNotEnough,

    #[error("invalid range")]
    InvalidRange,

    #[error("partial read: {0}b")]
    PartialRead(usize),

    #[error("partial write: {0}b")]
    PartialWrite(usize),

    #[error("bad virtual address: {0:#x}")]
    BadVirtualAddress(VirtAddr),

    /// A read of a triage dump's memory reached `address`, which the dump
    /// did not capture; the bytes before it were read. `resumes` is where
    /// captured memory starts again, `None` when nothing above does. A
    /// triage dump captures by the byte, as a user-mode minidump does (see
    /// [`Error::NotCaptured`]): its call stack starts at the stack pointer,
    /// in the middle of a page.
    #[error("address {address:#x} is not captured in the triage dump's memory snapshot")]
    AddressNotInDump {
        address: VirtAddr,
        resumes: Option<VirtAddr>,
    },

    /// A read of a user-mode minidump's memory reached `address`, which the
    /// dump did not capture; the bytes before it were read. `resumes` is
    /// where captured memory starts again, `None` when nothing above does.
    #[error("address {address:#x} is not in the minidump's captured memory")]
    NotCaptured {
        address: VirtAddr,
        resumes: Option<VirtAddr>,
    },

    #[error("bad physical address: {0:#x}")]
    BadPhysicalAddress(PhysAddr),

    #[error("crash dump is read-only")]
    ReadOnlyDump,

    #[error("invalid crash dump: {0}")]
    InvalidDump(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// The extra line [`Error::VmNotFound`] carries on Windows, where the VM is
/// found by process image name rather than by an open kernel device.
fn windows_vm_hint() -> &'static str {
    if cfg!(windows) {
        "\n  Windows: no qemu-system-*.exe or vmware-vmx.exe process found. Is the VM powered on?"
    } else {
        ""
    }
}

/// Tolerate a failed read in a best-effort reader (a missing page becomes
/// `None`), except a running target: that refusal is not about the page and
/// stands for the whole operation.
pub fn best_effort<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error @ Error::TargetRunning(_)) => Err(error),
        Err(_) => Ok(None),
    }
}
