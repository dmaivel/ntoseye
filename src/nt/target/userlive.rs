//! A target over a live Windows user-mode process: one process debugged
//! through a process server (the `dbgsrv` backend), its modules from the
//! process's own loader lists, and its threads.
//!
//! Like a user-mode minidump it is one address space with no kernel, and its
//! memory is keyed by virtual address: the root is
//! [`DTB_IDENTITY`](crate::base::memory::DTB_IDENTITY) and every read is
//! served by the process server. Unlike a dump it can be written, run, and
//! stopped, which is what the backend above it provides.

use std::sync::Arc;

use pelite::image::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR;

use crate::arch::Arch;
use crate::backend::phys::PhysMem;
use crate::backend::userlive::{
    LiveImage, LiveProcessState, LiveUserThread, MemoryBasicInformation,
};
use crate::base::error::{Error, Result};
use crate::base::memory::{DTB_IDENTITY, MemoryOps};
use crate::base::notice::Notice;
use crate::base::types::VirtAddr;
use crate::nt::guest::{
    Guest, ModuleInfo, PEB64_LDR_OFFSET, UNKNOWN_MODULE_NAME, merge_wow64_modules,
    walk_loader_list32, walk_loader_list64,
};
use crate::nt::pe::read_pe_header_page;
use crate::nt::symbols::SymbolStore;
use crate::nt::target::Target;
use crate::nt::userdump::MemoryRegion;

/// `PEB.ImageBaseAddress` in a 64-bit `_PEB` (stable across Windows builds).
const PEB64_IMAGE_BASE_OFFSET: u64 = 0x10;
/// `PEB32.Ldr` in a WOW64 process's 32-bit `_PEB32`.
const PEB32_LDR_OFFSET: u64 = 0x0c;

/// The WOW64 layer every WOW64 process's native loader list holds.
const WOW64_LAYER: &str = "wow64.dll";

fn holds_wow64_layer(modules: &[ModuleInfo]) -> bool {
    modules
        .iter()
        .any(|module| module.name.eq_ignore_ascii_case(WOW64_LAYER))
}

/// The refusal of a 32-bit process running under WOW64 on ARM64, where the
/// x86 code is emulated: its registers are the emulator's, kept apart from
/// the thread's context. (On AMD64 an x86 thread's context is its own.)
fn wow64_unsupported() -> Error {
    Error::UnsupportedArchitecture(
        "the process is 32-bit (WOW64) on ARM64, where its x86 code is emulated; ntoseye debugs WOW64 processes on x64 Windows only"
            .to_string(),
    )
}

/// The live process a user-mode target inspects: shared live metadata updated
/// by the backend as threads arrive and exit, plus the target's module list
/// and thread selection.
#[derive(Clone, Debug)]
pub struct LiveUserProcess {
    state: LiveProcessState,
    /// The process's modules, as its loader lists them; filled by
    /// [`Target::refresh_live_user_modules`].
    pub modules: Vec<ModuleInfo>,
    /// The thread selected for inspection (`~Ns`), by thread id.
    pub selected_tid: Option<u32>,
}

impl LiveUserProcess {
    pub fn new(state: LiveProcessState, selected_tid: Option<u32>) -> Self {
        Self {
            state,
            modules: Vec::new(),
            selected_tid,
        }
    }

    pub fn state(&self) -> &LiveProcessState {
        &self.state
    }

    pub fn pid(&self) -> u32 {
        self.state.with(|info| info.pid)
    }

    pub fn peb(&self) -> Option<u64> {
        self.state.with(|info| info.peb.filter(|peb| *peb != 0))
    }

    /// A WOW64 process's 32-bit PEB.
    pub fn peb32(&self) -> Option<u64> {
        self.state
            .with(|info| info.peb32.filter(|peb32| *peb32 != 0))
    }

    pub fn image_base(&self) -> Option<u64> {
        self.state.with(|info| info.image_base)
    }

    pub fn image_hint(&self) -> Option<String> {
        self.state.with(|info| info.image_hint.clone())
    }

    pub fn threads(&self) -> Vec<LiveUserThread> {
        self.state.with(|info| info.threads.clone())
    }

    /// The images load events reported and no unload has removed, in load
    /// order.
    pub fn images(&self) -> Vec<LiveImage> {
        self.state.with(|info| info.images.clone())
    }

    pub fn thread_count(&self) -> usize {
        self.state.with(|info| info.threads.len())
    }

    /// The thread selected for inspection.
    pub fn thread(&self) -> Option<LiveUserThread> {
        let tid = self.selected_tid?;
        self.thread_by_id(tid)
    }

    /// The thread `tid` names.
    pub fn thread_by_id(&self, tid: u32) -> Option<LiveUserThread> {
        self.state.with(|info| info.thread_by_id(tid).cloned())
    }

    /// The thread a backend id names (see [`backend_thread_id`]).
    pub fn thread_by_backend_id(&self, backend_id: &str) -> Option<LiveUserThread> {
        self.state
            .with(|info| info.thread_by_backend_id(backend_id).cloned())
    }

    /// The place the thread a backend id names holds in the process's thread
    /// list, which is the number `~` selects it by.
    pub fn thread_index_by_backend_id(&self, backend_id: &str) -> Option<usize> {
        self.state
            .with(|info| info.thread_index_by_backend_id(backend_id))
    }
}

/// A live `VirtualQuery` answer as the dump model records a region: the same
/// seven fields, under the names `!address` reports.
impl From<MemoryBasicInformation> for MemoryRegion {
    fn from(info: MemoryBasicInformation) -> Self {
        Self {
            base: info.base_address,
            allocation_base: info.allocation_base,
            allocation_protect: info.allocation_protect,
            size: info.region_size,
            state: info.state,
            protect: info.protect,
            kind: info.kind,
        }
    }
}

impl Target {
    /// Build a target over the live user-mode `process`, whose memory `phys`
    /// serves. No kernel is looked for, and the module list stays empty until
    /// [`Self::refresh_live_user_modules`] reads it from the process's own
    /// loader lists. A 32-bit process running under WOW64 is refused.
    pub fn with_live_user_process(phys: Arc<PhysMem>, process: LiveUserProcess) -> Result<Self> {
        if !phys.is_user_live() {
            return Err(Error::DebugInfo(
                "the memory source is not a live user-mode process".to_string(),
            ));
        }
        let mut target =
            Self::from_parts(phys, Arc::new(SymbolStore::new()), None, None, Vec::new());
        target.user_live = Some(process);
        if target.arch() == Arch::Arm64 && target.live_process_is_wow64() {
            return Err(wow64_unsupported());
        }
        Ok(target)
    }

    /// Whether the live process runs under WOW64. Its image's headers tell
    /// first: a native process's image is PE32+, and a PE32 one runs under
    /// WOW64 unless it is a .NET image, which an AnyCPU build runs native.
    /// When they cannot tell, the native loader list does: every WOW64
    /// process loads the WOW64 layer.
    fn live_process_is_wow64(&self) -> bool {
        let Some(process) = self.live_user_process() else {
            return false;
        };
        let memory = self.context_memory();
        let peb = process.peb();
        let image_base = process.image_base().or_else(|| {
            memory
                .read::<u64>(VirtAddr(peb? + PEB64_IMAGE_BASE_OFFSET))
                .ok()
        });
        let headers = image_base.and_then(|base| read_pe_header_page(VirtAddr(base), &memory).ok());
        let verdict = headers.as_ref().and_then(|headers| {
            let view = pelite::PeView::from_bytes(&headers[..]).ok()?;
            match view.optional_header() {
                pelite::Wrap::T64(_) => Some(false),
                pelite::Wrap::T32(_) => {
                    let clr = view
                        .data_directory()
                        .get(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
                        .is_some_and(|directory| directory.VirtualAddress != 0);
                    (!clr).then_some(true)
                }
            }
        });
        verdict.unwrap_or_else(|| {
            peb.and_then(|peb| memory.read::<u64>(VirtAddr(peb + PEB64_LDR_OFFSET)).ok())
                .is_some_and(|ldr| holds_wow64_layer(&walk_loader_list64(&memory, ldr).0))
        })
    }

    /// The live process this target inspects, `None` for every other target.
    pub fn live_user_process(&self) -> Option<&LiveUserProcess> {
        self.user_live.as_ref()
    }

    /// Select the live thread a backend id names; an id no thread has clears
    /// the selection.
    pub fn select_live_user_thread(&mut self, backend_id: &str) -> Option<u32> {
        let process = self.user_live.as_mut()?;
        process.selected_tid = process
            .thread_by_backend_id(backend_id)
            .map(|thread| thread.tid);
        process.selected_tid
    }

    /// Read the process's loader lists and start loading the symbols of what
    /// it loaded, with the images load events reported that the loader has
    /// not linked yet (a load event comes as the image is mapped, before the
    /// loader lists it). A process with no module to list keeps the module
    /// list it has, and one the WOW64 layer turns up in is refused.
    ///
    /// Symbol files are fetched in the background (see
    /// [`Guest::load_module_symbols_or_fetch_later`]): attaching must not wait
    /// on the network for them, and `lm` lists the modules the loader walk
    /// found either way.
    pub fn refresh_live_user_modules(&mut self) -> Result<()> {
        let Some(process) = self.user_live.as_ref() else {
            return Err(Error::DebugInfo(
                "this target is not a live user-mode process".to_string(),
            ));
        };
        let arch = self
            .phys
            .user_live_arch()
            .ok_or_else(|| Error::DebugInfo("the memory source has no architecture".into()))?;
        let (mut modules, walk_notice) = match process.peb() {
            Some(peb) => {
                let memory = self.context_memory();
                let ldr = memory.read::<u64>(VirtAddr(peb + PEB64_LDR_OFFSET))?;
                let (modules, termination) = walk_loader_list64(&memory, ldr);
                // A null `Ldr` is a process stopped before its loader ran,
                // not a broken list.
                let notice = termination.diagnostic().filter(|_| ldr != 0).map(|why| {
                    Notice::warning(format!(
                        "the process's loader list walk ended early ({why}); lm may miss modules"
                    ))
                });
                (modules, notice)
            }
            None => (Vec::new(), None),
        };
        let mut walk32_notice = None;
        if holds_wow64_layer(&modules) {
            if arch == Arch::Arm64 {
                return Err(wow64_unsupported());
            }
            // The 32-bit images are on the WOW64 PEB's own loader list.
            if let Some(peb32) = process.peb32() {
                let memory = self.context_memory();
                let ldr32 = memory.read::<u32>(VirtAddr(peb32 + PEB32_LDR_OFFSET))?;
                let (modules32, termination) = walk_loader_list32(&memory, ldr32);
                walk32_notice = termination.diagnostic().filter(|_| ldr32 != 0).map(|why| {
                    Notice::warning(format!(
                        "the process's 32-bit loader list walk ended early ({why}); lm may miss modules"
                    ))
                });
                merge_wow64_modules(&mut modules, modules32);
            }
        }
        // A process stopped at its creation has no loader list yet: its
        // image is a module all the same.
        if process
            .image_base()
            .is_some_and(|base| !modules.iter().any(|m| m.base_address.0 == base))
            && let Some(image) = self.live_process_image()
        {
            modules.insert(0, image);
        }
        for image in process.images() {
            if !modules.iter().any(|m| m.base_address.0 == image.base) {
                let mut module = self.live_image_module(image.base, image.path.as_deref(), None);
                module.path = image.path;
                modules.push(module);
            }
        }
        self.notices.extend(walk_notice);
        self.notices.extend(walk32_notice);
        if modules.is_empty() {
            return Err(Error::MissingPEB);
        }
        let report = Guest::load_module_symbols_or_fetch_later(
            &self.phys,
            &self.symbols,
            modules.clone(),
            DTB_IDENTITY,
            arch,
        );
        if report.failed_count() != 0 {
            self.notices.push(Notice::warning(format!(
                "{} of the live process's modules could not have their symbols loaded",
                report.failed_count()
            )));
        }
        if let Some(process) = self.user_live.as_mut() {
            process.modules = modules;
        }
        Ok(())
    }

    /// The image a live process was created from, as a module: a process
    /// stopped at its creation has no loader list yet, and its image is still
    /// the one module it has.
    ///
    /// The name comes from the image's own `CodeView` record, falling back to
    /// the command line file name and then the unknown marker.
    pub fn live_process_image(&self) -> Option<ModuleInfo> {
        let process = self.live_user_process()?;
        let base = process.image_base()?;
        Some(self.live_image_module(base, None, process.image_hint()))
    }

    /// The image mapped at `base` as a module, sized by its headers. It is
    /// named by the file name of `path`, else by its own `CodeView` record,
    /// else `hint`, else the unknown marker.
    fn live_image_module(&self, base: u64, path: Option<&str>, hint: Option<String>) -> ModuleInfo {
        let memory = self.context_memory();
        let probed = read_pe_header_page(VirtAddr(base), &memory)
            .ok()
            .and_then(|headers| {
                let view = pelite::PeView::from_bytes(&headers[..]).ok()?;
                let characteristics = view.file_header().Characteristics;
                let name = view
                    .debug()
                    .ok()
                    .and_then(|debug| debug.pdb_file_name())
                    .and_then(|pdb| pdb.to_str().ok())
                    .map(|pdb| crate::nt::pe::image_file_name(pdb, characteristics));
                let size = match view.optional_header() {
                    pelite::Wrap::T32(optional) => optional.SizeOfImage,
                    pelite::Wrap::T64(optional) => optional.SizeOfImage,
                };
                Some((name, size))
            });
        let (name, size) = probed.unwrap_or((None, 0));
        let name = path
            .and_then(|path| path.rsplit(['\\', '/']).next())
            .filter(|file| !file.is_empty())
            .map(str::to_string)
            .or(name)
            .or(hint)
            .unwrap_or_else(|| UNKNOWN_MODULE_NAME.to_string());
        ModuleInfo::new(name, VirtAddr(base), size)
    }

    /// The module list a live process reports, as `lm` lists it.
    pub fn live_modules(&self) -> Option<&[ModuleInfo]> {
        self.user_live
            .as_ref()
            .map(|process| process.modules.as_slice())
    }

    /// The live process's address space, one region per `VirtualQuery`, walked
    /// from the bottom of user space up. Windows answers a query for every
    /// user address (an unallocated one as `MEM_FREE`), so the first that
    /// fails is past the top of user space and ends the walk.
    pub fn live_memory_regions(&self) -> Result<Vec<MemoryRegion>> {
        /// How many regions one walk may list: a process mapping every
        /// reservation separately still fits.
        const MAX_REGIONS: usize = 65_536;

        let arch = self
            .phys
            .user_live_arch()
            .ok_or_else(|| Error::DebugInfo("this target is not a live process".into()))?;
        let (user_end, _) = arch.paging().canonical_halves();
        let mut regions = Vec::new();
        let mut address = 0u64;
        while address < user_end && regions.len() < MAX_REGIONS {
            let query = match self.phys.user_live_query(address) {
                Some(Ok(query)) => query,
                // Not even the bottom of user space answers: the process
                // cannot be queried at all.
                Some(Err(error)) if regions.is_empty() => return Err(error),
                Some(Err(_)) | None => break,
            };
            let region = MemoryRegion::from(query);
            if region.size == 0 {
                break;
            }
            let next = region.base.saturating_add(region.size);
            regions.push(region);
            if next <= address {
                // A region that does not advance the walk would repeat it.
                break;
            }
            address = next;
        }
        Ok(regions)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::arch::Arch;
    use crate::backend::phys::PhysMem;
    use crate::backend::userlive::{LiveProcessInfo, UserLiveMemory};

    /// A process address space as a sparse map of bytes: reads inside a
    /// mapped page succeed, anything else faults like an unmapped address.
    /// `VirtualQuery` answers one 64 KiB region at a time up to
    /// [`QUERY_TOP`] and fails above it, as Windows does past the top of user
    /// space; `queries` counts the questions asked.
    #[derive(Default)]
    struct FakeMemory {
        bytes: std::sync::Mutex<BTreeMap<u64, u8>>,
        queries: AtomicUsize,
    }

    const QUERY_TOP: u64 = 0x10_0000;
    const QUERY_REGION: u64 = 0x1_0000;

    impl FakeMemory {
        fn put(&self, address: u64, bytes: &[u8]) {
            let mut map = self.bytes.lock().unwrap();
            for (offset, byte) in bytes.iter().enumerate() {
                map.insert(address + offset as u64, *byte);
            }
        }

        fn put_u16(&self, address: u64, value: u16) {
            self.put(address, &value.to_le_bytes());
        }

        fn put_u32(&self, address: u64, value: u32) {
            self.put(address, &value.to_le_bytes());
        }

        fn put_u64(&self, address: u64, value: u64) {
            self.put(address, &value.to_le_bytes());
        }

        /// A `UNICODE_STRING` at `address` naming `text`, whose characters
        /// live at `buffer`.
        fn put_unicode_string(&self, address: u64, buffer: u64, text: &str) {
            let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            self.put(buffer, &wide);
            self.put_u16(address, wide.len() as u16);
            self.put_u16(address + 2, wide.len() as u16 + 2);
            self.put_u64(address + 8, buffer);
        }
    }

    impl UserLiveMemory for FakeMemory {
        fn read(&self, address: u64, buf: &mut [u8]) -> Result<()> {
            let map = self.bytes.lock().unwrap();
            for (offset, byte) in buf.iter_mut().enumerate() {
                *byte = *map
                    .get(&(address + offset as u64))
                    .ok_or(Error::BadVirtualAddress(VirtAddr(address + offset as u64)))?;
            }
            Ok(())
        }

        fn write(&self, address: u64, buf: &[u8]) -> Result<()> {
            self.put(address, buf);
            Ok(())
        }

        fn query(&self, address: u64) -> Result<MemoryBasicInformation> {
            self.queries.fetch_add(1, Ordering::Relaxed);
            if address >= QUERY_TOP {
                return Err(Error::BadVirtualAddress(VirtAddr(address)));
            }
            Ok(MemoryBasicInformation {
                base_address: address & !(QUERY_REGION - 1),
                allocation_base: address & !(QUERY_REGION - 1),
                allocation_protect: 0x04,
                partition_id: 0,
                reserved0: [0; 2],
                region_size: QUERY_REGION,
                state: 0x1000,
                protect: 0x04,
                kind: 0x2_0000,
                reserved1: [0; 4],
            })
        }
    }

    const PEB: u64 = 0x1000;
    const LDR: u64 = 0x2000;
    const LDR_HEAD: u64 = LDR + 0x10;
    const ENTRY_BOOT: u64 = 0x3000;
    const ENTRY_NTDLL: u64 = 0x4000;
    const BOOT_BASE: u64 = 0x0040_0000;
    const NTDLL_BASE: u64 = 0x1000_0000;

    /// A process whose loader list holds the image and `ntdll.dll`, wired the
    /// way a 64-bit Windows keeps it.
    fn process() -> (Arc<FakeMemory>, Target) {
        let memory = Arc::new(FakeMemory::default());
        memory.put_u64(PEB + PEB64_LDR_OFFSET, LDR);
        memory.put_u64(LDR_HEAD, ENTRY_BOOT);
        // Zero-fill each 0x68-byte `_LDR_DATA_TABLE_ENTRY` so single-read
        // walks read resident bytes for the whole record.
        memory.put(ENTRY_BOOT, &[0u8; 0x68]);
        memory.put(ENTRY_NTDLL, &[0u8; 0x68]);
        memory.put_u64(ENTRY_BOOT, ENTRY_NTDLL);
        memory.put_u64(ENTRY_NTDLL, LDR_HEAD);
        for (entry, base, size, name, path, path_buffer, name_buffer) in [
            (
                ENTRY_BOOT,
                BOOT_BASE,
                0x2000u32,
                "boot.exe",
                "C:\\app\\boot.exe",
                0x5000u64,
                0x5200u64,
            ),
            (
                ENTRY_NTDLL,
                NTDLL_BASE,
                0x1f0000,
                "ntdll.dll",
                "C:\\Windows\\System32\\ntdll.dll",
                0x6000,
                0x6300,
            ),
        ] {
            memory.put_u64(entry + 0x30, base);
            memory.put_u64(entry + 0x38, base + 0x1000);
            memory.put_u32(entry + 0x40, size);
            memory.put_unicode_string(entry + 0x48, path_buffer, path);
            memory.put_unicode_string(entry + 0x58, name_buffer, name);
        }
        let phys = Arc::new(PhysMem::user_live(memory.clone(), Arch::Amd64));
        let state = LiveProcessState::new(LiveProcessInfo {
            pid: 0x1234,
            peb: Some(PEB),
            peb32: None,
            image_base: None,
            image_hint: None,
            threads: vec![LiveUserThread {
                tid: 0x5678,
                teb: Some(0x7ff0_1000),
                start_address: Some(BOOT_BASE + 0x1000),
                name: None,
            }],
            images: Vec::new(),
        });
        let process = LiveUserProcess::new(state, Some(0x5678));
        let target = Target::with_live_user_process(phys, process).expect("a live target");
        (memory, target)
    }

    #[test]
    fn a_live_target_is_a_user_target_that_refuses_kernel_operations() {
        let (_memory, target) = process();
        assert_eq!(target.kind(), crate::nt::target::TargetKind::UserLive);
        assert!(target.is_user_target());
        assert!(matches!(
            target.require_kernel(),
            Err(Error::KernelRequired)
        ));
        assert!(target.user_dump().is_none());
        assert_eq!(
            target.live_user_process().map(LiveUserProcess::pid),
            Some(0x1234)
        );
        assert_eq!(
            target
                .live_user_process()
                .and_then(LiveUserProcess::thread)
                .and_then(|thread| thread.start_address),
            Some(BOOT_BASE + 0x1000)
        );
    }

    #[test]
    fn live_user_pseudo_registers_report_process_and_selected_thread() {
        let (_memory, target) = process();
        assert_eq!(target.builtin_variable_value("pid"), Some(0x1234));
        assert_eq!(target.builtin_variable_value("tpid"), Some(0x1234));
        assert_eq!(target.builtin_variable_value("peb"), Some(PEB));
        assert_eq!(target.builtin_variable_value("tid"), Some(0x5678));
        assert_eq!(target.builtin_variable_value("teb"), Some(0x7ff0_1000));
    }

    #[test]
    fn the_loader_walk_lists_the_image_and_ntdll() {
        let (_memory, mut target) = process();
        target.refresh_live_user_modules().expect("a module list");
        let modules = target.modules().expect("modules");
        assert_eq!(
            modules
                .iter()
                .map(|module| (module.name.as_str(), module.base_address.0))
                .collect::<Vec<_>>(),
            vec![("boot.exe", BOOT_BASE), ("ntdll.dll", NTDLL_BASE)]
        );
        assert_eq!(modules[0].path.as_deref(), Some("C:\\app\\boot.exe"));
        assert_eq!(modules[1].size, 0x1f0000);
        assert_eq!(target.user_modules().map(<[_]>::len), Some(2));
    }

    #[test]
    fn a_process_the_server_gives_no_peb_for_keeps_its_module_list() {
        let (_memory, mut target) = process();
        target
            .live_user_process()
            .expect("a live process")
            .state()
            .update(|info| info.peb = None);
        assert!(matches!(
            target.refresh_live_user_modules(),
            Err(Error::MissingPEB)
        ));
        assert!(target.modules().expect("modules").is_empty());
    }

    #[test]
    fn selecting_a_live_thread_is_by_hex_id_and_an_unknown_id_clears_it() {
        let (_memory, mut target) = process();
        assert_eq!(target.select_live_user_thread("5678"), Some(0x5678));
        assert_eq!(target.select_live_user_thread("99"), None);
        assert!(
            target
                .live_user_process()
                .and_then(LiveUserProcess::thread)
                .is_none()
        );
    }

    /// A process stopped at its creation has no loader list yet: its image is
    /// the one module it has, named from the command line this session
    /// created when its own headers cannot be read.
    #[test]
    fn a_process_with_no_loader_list_lists_its_creation_image() {
        let (_memory, mut target) = process();
        target
            .live_user_process()
            .expect("a live process")
            .state()
            .update(|info| {
                info.peb = None;
                info.image_base = Some(0x0040_0000);
                info.image_hint = Some("boot.exe".to_string());
            });
        let _ = target.refresh_live_user_modules();
        let modules = target.modules().expect("modules");
        assert_eq!(modules.len(), 1, "{modules:?}");
        assert_eq!(modules[0].name, "boot.exe");
        assert_eq!(modules[0].base_address.0, 0x0040_0000);
    }

    #[test]
    fn a_virtual_query_walk_ends_at_the_first_query_past_user_space() {
        let (memory, target) = process();
        memory.queries.store(0, Ordering::Relaxed);
        let regions = target.live_memory_regions().expect("regions");
        assert_eq!(
            regions
                .iter()
                .map(|region| (region.base, region.size))
                .collect::<Vec<_>>(),
            (0..QUERY_TOP)
                .step_by(QUERY_REGION as usize)
                .map(|base| (base, QUERY_REGION))
                .collect::<Vec<_>>()
        );
        // One query per region and the one that failed: nothing above the
        // top of user space is stepped through page by page.
        assert_eq!(memory.queries.load(Ordering::Relaxed), regions.len() + 1);
    }
}
