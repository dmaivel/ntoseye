use crate::arch::RegisterFile;
#[cfg(test)]
use crate::arch::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, amd64, arm64};
use crate::backend::debugger_data::KdDebuggerData64;
use crate::base::bytes::utf16le_nul_terminated;
use crate::base::bytes::{c_string_lossy, read_u16, read_u32, read_u64};
use crate::base::error::{Error, Result};
use crate::base::types::VirtAddr;
use crate::nt::dmp::structs::{ExceptionRecord64, Header64};
use crate::nt::dmp::tagged::tagged_blocks_at;
use crate::nt::dmp::{
    DmpException, DmpInfo, DmpSystemInfo, UnloadedDriver, clamp_processors, dump_arch,
};
use crate::nt::guest::ModuleInfo;
use std::mem::{offset_of, size_of};

const DUMP_HEADER64_SIZE: usize = size_of::<Header64>();
const SIGNATURE_PAGEDU64: &[u8; 8] = b"PAGEDU64";
const DUMP_TYPE_TRIAGE: u32 = 0x4;

// DUMP_HEADER64 is a stable dump-container ABI. Derive its offsets from
// the SDK-sourced `#[repr(C)]` definition in `crate::nt::dmp::structs`.
const OFF_MAJOR_VERSION: usize = offset_of!(Header64, major_version);
const OFF_MINOR_VERSION: usize = offset_of!(Header64, minor_version);
const OFF_DIRECTORY_TABLE_BASE: usize = offset_of!(Header64, directory_table_base);
const OFF_PS_LOADED_MODULE_LIST: usize = offset_of!(Header64, ps_loaded_module_list);
const OFF_MACHINE_IMAGE_TYPE: usize = offset_of!(Header64, machine_image_type);
const OFF_NUMBER_PROCESSORS: usize = offset_of!(Header64, number_processors);
const OFF_BUG_CHECK_CODE: usize = offset_of!(Header64, bug_check_code);
const OFF_BUG_CHECK_PARAMETERS: usize = offset_of!(Header64, bug_check_code_parameters);
const OFF_KD_DEBUGGER_DATA_BLOCK: usize = offset_of!(Header64, kd_debugger_data_block);
const OFF_CONTEXT_RECORD: usize = offset_of!(Header64, context_record_buffer);
const OFF_EXCEPTION_RECORD: usize = offset_of!(Header64, exception);
const OFF_DUMP_TYPE: usize = offset_of!(Header64, dump_type);
const OFF_SYSTEM_TIME: usize = offset_of!(Header64, system_time);
const OFF_SYSTEM_UP_TIME: usize = offset_of!(Header64, system_up_time);
const OFF_PRODUCT_TYPE: usize = offset_of!(Header64, product_type);
const OFF_SUITE_MASK: usize = offset_of!(Header64, suite_mask);

const EXCEPTION_CODE: usize = offset_of!(ExceptionRecord64, exception_code);
const EXCEPTION_FLAGS: usize = offset_of!(ExceptionRecord64, exception_flags);
const EXCEPTION_ADDRESS: usize = offset_of!(ExceptionRecord64, exception_address);
const EXCEPTION_NUM_PARAMS: usize = offset_of!(ExceptionRecord64, number_parameters);
const EXCEPTION_INFORMATION: usize = offset_of!(ExceptionRecord64, exception_information);

// TRIAGE_DUMP64 field offsets (within the triage header, relative to 0x2000).
// Layout confirmed against Singularity RDK Dump.h and nforest/dumplib.
const TRIAGE_SERVICE_PACK_BUILD: usize = 0x00;
const TRIAGE_SIZE_OF_DUMP: usize = 0x04;
const TRIAGE_VALID_OFFSET: usize = 0x08;
const TRIAGE_CONTEXT_OFFSET: usize = 0x0C;
const TRIAGE_EXCEPTION_OFFSET: usize = 0x10;
const TRIAGE_UNLOADED_DRIVERS_OFFSET: usize = 0x18;
const TRIAGE_PRCB_OFFSET: usize = 0x1C;
const TRIAGE_PROCESS_OFFSET: usize = 0x20;
const TRIAGE_THREAD_OFFSET: usize = 0x24;
const TRIAGE_CALL_STACK_OFFSET: usize = 0x28;
const TRIAGE_SIZE_OF_CALL_STACK: usize = 0x2C;
const TRIAGE_DRIVER_LIST_OFFSET: usize = 0x30;
const TRIAGE_DRIVER_COUNT: usize = 0x34;
const TRIAGE_STRING_POOL_OFFSET: usize = 0x38;
const TRIAGE_STRING_POOL_SIZE: usize = 0x3C;
const TRIAGE_BROKEN_DRIVER_OFFSET: usize = 0x40;
const TRIAGE_OPTIONS: usize = 0x44;
const TRIAGE_OPTION_OVERFLOWED: u32 = 0x0100;
const TRIAGE_TOP_OF_STACK: usize = 0x48;
const TRIAGE_DATA_PAGE_ADDRESS: usize = 0x60;
const TRIAGE_DATA_PAGE_OFFSET: usize = 0x68;
const TRIAGE_DATA_PAGE_SIZE: usize = 0x6C;
const TRIAGE_DEBUGGER_DATA_OFFSET: usize = 0x70;
const TRIAGE_DEBUGGER_DATA_SIZE: usize = 0x74;
const TRIAGE_DATA_BLOCKS_OFFSET: usize = 0x78;
const TRIAGE_DATA_BLOCKS_COUNT: usize = 0x7C;

// Each TRIAGE_DATA_BLOCK is 16 bytes: Address(u64) + Offset(u32) + Size(u32)
const DATA_BLOCK_SIZE: usize = 16;

// Driver list: DRIVER_ENTRY64 structures, 0x90 bytes each.
// Layout: NameOffset(u32) reserved[52] DllBase(u64) EntryPoint(u64)
//         SizeOfImage(u64) reserved[48] CheckSum(u64) TimeDateStamp(u64)
const DRIVER_ENTRY_SIZE: usize = 0x90;
const DRIVER_OFF_NAME_OFFSET: usize = 0x00;
const DRIVER_OFF_DLL_BASE: usize = 0x38;
const DRIVER_OFF_SIZE_OF_IMAGE: usize = 0x48;
const DRIVER_OFF_CHECKSUM: usize = 0x80;
const DRIVER_OFF_TIME_DATE_STAMP: usize = 0x88;

// Unloaded driver entry: DUMP_UNLOADED_DRIVERS64 (0x38 bytes)
// Layout: UNICODE_STRING64(16) DriverName(WCHAR[12]=24) StartAddress(u64) EndAddress(u64)
const UNLOADED_DRIVER_ENTRY_SIZE: usize = 0x38;
const UNLOADED_DRIVER_OFF_NAME: usize = 0x10;
const UNLOADED_DRIVER_NAME_LEN: usize = 12;
const UNLOADED_DRIVER_OFF_START: usize = 0x28;
const UNLOADED_DRIVER_OFF_END: usize = 0x30;
const MAX_UNLOADED_DRIVERS: usize = 50;
/// The list's ULONG count, padded to 8 bytes; the entries follow it.
const UNLOADED_DRIVERS_HEADER_SIZE: usize = 8;

#[derive(Debug, Clone)]
pub struct TriageBlock {
    pub address: u64,
    pub offset: u64,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct TriageDriver {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub checksum: u32,
    pub time_date_stamp: u32,
}

impl TriageDriver {
    pub fn to_module_info(&self) -> ModuleInfo {
        ModuleInfo::new(self.name.clone(), VirtAddr(self.base), self.size)
            .with_time_date_stamp(self.time_date_stamp)
            .with_checksum(self.checksum)
    }
}

/// The main `_KPRCB` data of the crashed processor, as a triage dump
/// recorded it.
#[ntoseye_macros::record]
#[derive(Debug, Clone, Default)]
pub struct TriagePrcbInfo {
    /// The `_KTHREAD` running on the processor.
    #[record(hex)]
    pub current_thread: u64,
    pub processor_number: u16,
    /// The processor's clock speed in MHz.
    pub mhz: u32,
    /// `_KPRCB.CpuType`, the processor family.
    pub cpu_type: u8,
    /// The CPU vendor (`GenuineIntel`, `AuthenticAMD`, ...).
    pub vendor_string: String,
}

/// Returns true if the mmap looks like a PAGEDU64 triage dump.
pub fn is_triage_dump(mmap: &[u8]) -> bool {
    mmap.len() > DUMP_HEADER64_SIZE + 0x80
        && &mmap[..8] == SIGNATURE_PAGEDU64
        && read_u32(mmap, OFF_DUMP_TYPE) == DUMP_TYPE_TRIAGE
}

/// Parse a kernel triage dump from a raw memory-mapped file.
///
/// Returns `(DmpInfo, Vec<TriageBlock>)` — the same `DmpInfo` that the
/// full-dump path produces (so `DmpBackend` works unchanged), plus the
/// sorted block map for memory reads.
pub fn parse_triage(mmap: &[u8]) -> Result<(DmpInfo, Vec<TriageBlock>)> {
    if !is_triage_dump(mmap) {
        return Err(Error::InvalidDump("not a PAGEDU64 triage dump".into()));
    }

    // --- DUMP_HEADER64 fields ---
    let directory_table_base = read_u64(mmap, OFF_DIRECTORY_TABLE_BASE);
    let number_processors = read_u32(mmap, OFF_NUMBER_PROCESSORS);
    let bug_check_code = read_u32(mmap, OFF_BUG_CHECK_CODE);
    let machine_image_type = read_u32(mmap, OFF_MACHINE_IMAGE_TYPE);
    let arch = dump_arch(machine_image_type)?;
    let bug_check_parameters = [
        read_u64(mmap, OFF_BUG_CHECK_PARAMETERS),
        read_u64(mmap, OFF_BUG_CHECK_PARAMETERS + 8),
        read_u64(mmap, OFF_BUG_CHECK_PARAMETERS + 16),
        read_u64(mmap, OFF_BUG_CHECK_PARAMETERS + 24),
    ];

    // --- TRIAGE_DUMP64 directory (at offset 0x2000) ---
    // Read header fields from the triage struct (field offsets are relative to
    // 0x2000), but the VALUES of all offset fields are absolute file offsets.
    let triage_hdr = &mmap[DUMP_HEADER64_SIZE..];

    // Prefer the triage-specific ContextOffset over the DUMP_HEADER64 fixed
    // position — in practice they point to the same data, but the triage
    // offset is authoritative for minidumps.
    let ctx_offset = read_u32(triage_hdr, TRIAGE_CONTEXT_OFFSET) as usize;
    // The context must reach at least as far as its program counter.
    let pc_end = arch
        .register_map()
        .info(arch.pc_register())
        .map_or(0, |pc| pc.offset + pc.size);
    let ctx_offset = if ctx_offset > 0
        && ctx_offset
            .checked_add(pc_end)
            .is_some_and(|end| end <= mmap.len())
    {
        ctx_offset
    } else {
        OFF_CONTEXT_RECORD
    };
    if mmap.len() < ctx_offset.saturating_add(pc_end) {
        return Err(Error::InvalidDump(
            "dump too small for context record".into(),
        ));
    }
    let context = RegisterFile::from_context(arch, &mmap[ctx_offset..]);

    let call_stack_offset = read_u32(triage_hdr, TRIAGE_CALL_STACK_OFFSET) as u64;
    let size_of_call_stack = read_u32(triage_hdr, TRIAGE_SIZE_OF_CALL_STACK);
    let top_of_stack = read_u64(triage_hdr, TRIAGE_TOP_OF_STACK);
    let data_blocks_offset = read_u32(triage_hdr, TRIAGE_DATA_BLOCKS_OFFSET) as usize;
    let data_blocks_count = read_u32(triage_hdr, TRIAGE_DATA_BLOCKS_COUNT) as usize;

    // --- Build the block map ---

    // Validate data block bounds before allocating, to avoid OOM on
    // malformed dumps with a huge data_blocks_count.
    let blocks_end = data_blocks_offset + data_blocks_count * DATA_BLOCK_SIZE;
    if blocks_end > mmap.len() {
        return Err(Error::InvalidDump(
            "data blocks extend past dump file".into(),
        ));
    }
    if data_blocks_count > 0 && data_blocks_offset < DUMP_HEADER64_SIZE {
        return Err(Error::InvalidDump(
            "data blocks offset falls inside the dump header".into(),
        ));
    }

    let mut blocks = Vec::with_capacity(data_blocks_count + 1);

    // Add the call stack as a memory region (with the same bounds check
    // that data blocks receive below).  call_stack_offset is an absolute
    // file offset.
    //
    // TopOfStack is the stack pointer the capture started at, the lowest
    // address it holds: the call stack is [TopOfStack,
    // TopOfStack + SizeOfCallStack). On Windows 10 and 11 triage dumps
    // TopOfStack equals the context's rsp when the capture started there,
    // and the frame pointers the stack holds point into that range, never
    // below it.
    if size_of_call_stack > 0
        && call_stack_offset > 0
        && top_of_stack != 0
        && top_of_stack
            .checked_add(size_of_call_stack as u64)
            .is_some()
        && call_stack_offset + size_of_call_stack as u64 <= mmap.len() as u64
    {
        blocks.push(TriageBlock {
            address: top_of_stack,
            offset: call_stack_offset,
            size: size_of_call_stack,
        });
    }

    // Parse TRIAGE_DATA_BLOCK entries (data_blocks_offset is an absolute
    // file offset, so read entries directly from mmap).
    for i in 0..data_blocks_count {
        let base = data_blocks_offset + i * DATA_BLOCK_SIZE;
        let address = read_u64(mmap, base);
        let offset = read_u32(mmap, base + 8) as u64;
        let size = read_u32(mmap, base + 12);

        if size == 0 || offset + size as u64 > mmap.len() as u64 {
            continue;
        }

        blocks.push(TriageBlock {
            address,
            offset,
            size,
        });
    }

    // DataPage: a contiguous region of additional memory captured alongside
    // the call stack and data blocks.
    let dp_address = read_u64(triage_hdr, TRIAGE_DATA_PAGE_ADDRESS);
    let dp_offset = read_u32(triage_hdr, TRIAGE_DATA_PAGE_OFFSET) as u64;
    let dp_size = read_u32(triage_hdr, TRIAGE_DATA_PAGE_SIZE);
    if dp_size > 0 && dp_offset + dp_size as u64 <= mmap.len() as u64 && dp_address != 0 {
        blocks.push(TriageBlock {
            address: dp_address,
            offset: dp_offset,
            size: dp_size,
        });
    }

    blocks.sort_by_key(|b| b.address);
    blocks.dedup_by(|b, a| {
        if a.address == b.address {
            if b.size > a.size {
                a.size = b.size;
                a.offset = b.offset;
            }
            true
        } else {
            false
        }
    });

    let exception = parse_exception_record(mmap, triage_hdr);

    let service_pack_build = read_u32(triage_hdr, TRIAGE_SERVICE_PACK_BUILD);

    let system_info = Some(DmpSystemInfo {
        major_version: read_u32(mmap, OFF_MAJOR_VERSION),
        minor_version: read_u32(mmap, OFF_MINOR_VERSION),
        system_time: read_u64(mmap, OFF_SYSTEM_TIME) as i64,
        system_up_time: read_u64(mmap, OFF_SYSTEM_UP_TIME) as i64,
        product_type: read_u32(mmap, OFF_PRODUCT_TYPE),
        suite_mask: read_u32(mmap, OFF_SUITE_MASK),
        machine_image_type,
        service_pack_build,
    });

    let unloaded_drivers = parse_unloaded_drivers(mmap, triage_hdr);
    let debugger_data = parse_debugger_data(mmap, triage_hdr);

    // Extract EPROCESS / ETHREAD snapshots if the embedded
    // KDDEBUGGER_DATA64 tells us their sizes.
    let (triage_process_snapshot, triage_thread_snapshot) = match &debugger_data {
        Some(dd) => {
            let proc = extract_snapshot(
                mmap,
                read_u32(triage_hdr, TRIAGE_PROCESS_OFFSET) as usize,
                dd.size_eprocess as usize,
            );
            let thread = extract_snapshot(
                mmap,
                read_u32(triage_hdr, TRIAGE_THREAD_OFFSET) as usize,
                dd.size_ethread as usize,
            );
            (proc, thread)
        }
        None => (None, None),
    };

    let info = DmpInfo {
        directory_table_base,
        bug_check_code,
        bug_check_parameters,
        offset_prcb_context: debugger_data.as_ref().and_then(|d| d.offset_prcb_context),
        number_processors: clamp_processors(number_processors),
        is_triage: true,
        ps_loaded_module_list: read_u64(mmap, OFF_PS_LOADED_MODULE_LIST),
        debugger_data_block: match read_u64(mmap, OFF_KD_DEBUGGER_DATA_BLOCK) {
            0 => None,
            address => Some(address),
        },
        triage_drivers: Vec::new(),
        exception,
        system_info,
        unloaded_drivers,
        // The tagged blocks follow the triage data, which `SizeOfDump`
        // bounds; the `TRGD` signature at `ValidOffset` is its last word.
        tagged_blocks: tagged_blocks_at(mmap, read_u32(triage_hdr, TRIAGE_SIZE_OF_DUMP) as usize),
        triage_process_snapshot,
        triage_thread_snapshot,
        triage_prcb_info: debugger_data
            .as_ref()
            .and_then(|dd| parse_prcb_info(mmap, triage_hdr, dd)),
        broken_driver: parse_broken_driver(mmap, triage_hdr),
        triage_overflowed: read_u32(triage_hdr, TRIAGE_OPTIONS) & TRIAGE_OPTION_OVERFLOWED != 0,
        triage_signature_valid: triage_signature_valid(mmap, triage_hdr),
        kern_base: debugger_data.as_ref().and_then(|d| d.kern_base),
        context,
    };

    Ok((info, blocks))
}

/// Parse the driver list from a triage dump.
///
/// Each DRIVER_ENTRY64 is 0x90 bytes with NameOffset at +0x00, DllBase at
/// +0x38, SizeOfImage at +0x48, and TimeDateStamp at +0x88.  NameOffset
/// points into the string pool (null-terminated UTF-16LE strings).
pub fn parse_drivers(mmap: &[u8]) -> Vec<TriageDriver> {
    let mmap_len = mmap.len();
    // The four header fields below end at 0x40 into the triage header.
    if mmap_len < DUMP_HEADER64_SIZE + TRIAGE_STRING_POOL_SIZE + 4 {
        return Vec::new();
    }

    // Read header fields from the triage struct (field offsets are relative
    // to 0x2000), but the VALUES are absolute file offsets — index mmap, not
    // the triage slice.
    let triage_hdr = &mmap[DUMP_HEADER64_SIZE..];
    let dl_offset = read_u32(triage_hdr, TRIAGE_DRIVER_LIST_OFFSET) as usize;
    let dl_count = read_u32(triage_hdr, TRIAGE_DRIVER_COUNT) as usize;
    let sp_offset = read_u32(triage_hdr, TRIAGE_STRING_POOL_OFFSET) as usize;
    let sp_size = read_u32(triage_hdr, TRIAGE_STRING_POOL_SIZE) as usize;

    if dl_offset >= mmap_len || sp_offset >= mmap_len || dl_count == 0 || dl_count > 4096 {
        return Vec::new();
    }

    let mut drivers = Vec::with_capacity(dl_count);

    for i in 0..dl_count {
        let entry_off = dl_offset + i * DRIVER_ENTRY_SIZE;
        if entry_off + DRIVER_ENTRY_SIZE > mmap_len {
            break;
        }

        let base = read_u64(mmap, entry_off + DRIVER_OFF_DLL_BASE);
        if base >> 48 != 0xFFFF {
            break;
        }

        let size = read_u32(mmap, entry_off + DRIVER_OFF_SIZE_OF_IMAGE);
        let checksum = read_u32(mmap, entry_off + DRIVER_OFF_CHECKSUM);
        let time_date_stamp = read_u32(mmap, entry_off + DRIVER_OFF_TIME_DATE_STAMP);
        let name_offset = read_u32(mmap, entry_off + DRIVER_OFF_NAME_OFFSET) as usize;

        let name = read_string_pool_entry(mmap, sp_offset, sp_size, name_offset, mmap_len)
            .unwrap_or_default();
        if name.is_empty() {
            break;
        }

        drivers.push(TriageDriver {
            name,
            base,
            size,
            checksum,
            time_date_stamp,
        });
    }
    drivers
}

fn read_string_pool_entry(
    data: &[u8],
    sp_offset: usize,
    sp_size: usize,
    name_offset: usize,
    data_len: usize,
) -> Option<String> {
    // NameOffset is an absolute file offset. Each entry is:
    //   u32(char_count)  WCHAR[char_count]  \0  [padding]
    let pos = name_offset;
    let sp_end = (sp_offset + sp_size).min(data_len);
    if pos < sp_offset || pos + 4 > sp_end {
        return None;
    }
    let char_count = read_u32(data, pos) as usize;
    if char_count == 0 || char_count > 500 || pos + 4 + char_count * 2 > sp_end {
        return None;
    }
    let wchar_buf = &data[pos + 4..pos + 4 + char_count * 2];
    Some(utf16le_nul_terminated(wchar_buf)).filter(|name| !name.is_empty())
}

/// Whether the DGRT ('TRGD' LE) integrity signature at the offset stored in
/// ValidOffset is intact. An absent offset is not a mismatch, but one past
/// the end of the file is: the signature is the last word of the triage
/// data, so a truncated file loses it first.
fn triage_signature_valid(mmap: &[u8], triage_hdr: &[u8]) -> bool {
    let valid_offset = read_u32(triage_hdr, TRIAGE_VALID_OFFSET) as usize;
    valid_offset == 0
        || mmap.get(valid_offset..valid_offset.saturating_add(4)) == Some(b"TRGD".as_slice())
}

fn parse_broken_driver(mmap: &[u8], triage_hdr: &[u8]) -> Option<String> {
    let name_offset = read_u32(triage_hdr, TRIAGE_BROKEN_DRIVER_OFFSET) as usize;
    if name_offset == 0 {
        return None;
    }
    let sp_offset = read_u32(triage_hdr, TRIAGE_STRING_POOL_OFFSET) as usize;
    let sp_size = read_u32(triage_hdr, TRIAGE_STRING_POOL_SIZE) as usize;
    read_string_pool_entry(mmap, sp_offset, sp_size, name_offset, mmap.len())
}

fn parse_exception_record(mmap: &[u8], triage_hdr: &[u8]) -> Option<DmpException> {
    // Try triage-specific exception offset first, fall back to header position
    let exc_offset = read_u32(triage_hdr, TRIAGE_EXCEPTION_OFFSET) as usize;
    let exc_buf = if exc_offset > 0 && exc_offset + EXCEPTION_INFORMATION + 15 * 8 <= mmap.len() {
        &mmap[exc_offset..]
    } else if mmap.len() >= OFF_EXCEPTION_RECORD + EXCEPTION_INFORMATION + 15 * 8 {
        &mmap[OFF_EXCEPTION_RECORD..]
    } else {
        return None;
    };

    let code = read_u32(exc_buf, EXCEPTION_CODE);
    let address = read_u64(exc_buf, EXCEPTION_ADDRESS);
    if code == 0 && address == 0 {
        return None;
    }

    let n_params = (read_u32(exc_buf, EXCEPTION_NUM_PARAMS) as usize).min(15);
    let parameters: Vec<u64> = (0..n_params)
        .map(|i| read_u64(exc_buf, EXCEPTION_INFORMATION + i * 8))
        .collect();

    Some(DmpException {
        code,
        flags: read_u32(exc_buf, EXCEPTION_FLAGS),
        address,
        parameters,
    })
}

fn extract_snapshot(mmap: &[u8], offset: usize, size: usize) -> Option<Vec<u8>> {
    if offset == 0 || size == 0 {
        return None;
    }
    let end = offset.checked_add(size)?;
    if end > mmap.len() {
        return None;
    }
    Some(mmap[offset..end].to_vec())
}

/// The fields of the embedded KDDEBUGGER_DATA64 blob a triage dump needs:
/// the kernel base, the `_EPROCESS`, `_ETHREAD` and PRCB sizes, and the
/// offsets of the PRCB fields (context, current thread, clock speed, ...)
/// that per-processor reads need.
///
/// `None` when the dump has no blob, the blob ends before
/// `OffsetPrcbContext`, or it runs past the end of the file.
fn parse_debugger_data(mmap: &[u8], triage_hdr: &[u8]) -> Option<DebuggerDataFields> {
    let offset = read_u32(triage_hdr, TRIAGE_DEBUGGER_DATA_OFFSET) as usize;
    let size = read_u32(triage_hdr, TRIAGE_DEBUGGER_DATA_SIZE) as usize;
    let min_size = offset_of!(KdDebuggerData64, offset_prcb_context) + 2;
    if offset == 0 || size < min_size {
        return None;
    }
    let end = offset.checked_add(size)?;
    if end > mmap.len() {
        return None;
    }

    // Read individual fields at their repr(C) offsets rather than transmuting
    // the whole struct — avoids alignment concerns on mmap'd data.
    let base = offset;
    let off_prcb_ctx = base + std::mem::offset_of!(KdDebuggerData64, offset_prcb_context);
    let off_sz_eprocess = base + std::mem::offset_of!(KdDebuggerData64, size_eprocess);
    let off_sz_ethread = base + std::mem::offset_of!(KdDebuggerData64, size_ethread);

    let kern_base_raw = read_u64(
        mmap,
        base + std::mem::offset_of!(KdDebuggerData64, kern_base),
    );
    let kern_base = if kern_base_raw >= 0xfffff800_00000000 {
        Some(kern_base_raw)
    } else {
        None
    };

    let prcb_context = read_u16(mmap, off_prcb_ctx);
    let size_eprocess = read_u16(mmap, off_sz_eprocess);
    let size_ethread = read_u16(mmap, off_sz_ethread);

    let size_prcb = read_u16(
        mmap,
        base + std::mem::offset_of!(KdDebuggerData64, size_prcb),
    );
    let offset_prcb_current_thread = read_u16(
        mmap,
        base + std::mem::offset_of!(KdDebuggerData64, offset_prcb_current_thread),
    );
    let offset_prcb_mhz = read_u16(
        mmap,
        base + std::mem::offset_of!(KdDebuggerData64, offset_prcb_mhz),
    );
    let offset_prcb_cpu_type = read_u16(
        mmap,
        base + std::mem::offset_of!(KdDebuggerData64, offset_prcb_cpu_type),
    );
    let offset_prcb_vendor_string = read_u16(
        mmap,
        base + std::mem::offset_of!(KdDebuggerData64, offset_prcb_vendor_string),
    );
    let offset_prcb_number = read_u16(
        mmap,
        base + std::mem::offset_of!(KdDebuggerData64, offset_prcb_number),
    );

    Some(DebuggerDataFields {
        kern_base,
        offset_prcb_context: if prcb_context > 0 {
            Some(prcb_context)
        } else {
            None
        },
        size_eprocess,
        size_ethread,
        size_prcb,
        offset_prcb_current_thread,
        offset_prcb_mhz,
        offset_prcb_cpu_type,
        offset_prcb_vendor_string,
        offset_prcb_number,
    })
}

struct DebuggerDataFields {
    kern_base: Option<u64>,
    offset_prcb_context: Option<u16>,
    size_eprocess: u16,
    size_ethread: u16,
    size_prcb: u16,
    offset_prcb_current_thread: u16,
    offset_prcb_mhz: u16,
    offset_prcb_cpu_type: u16,
    offset_prcb_vendor_string: u16,
    offset_prcb_number: u16,
}

fn parse_prcb_info(
    mmap: &[u8],
    triage_hdr: &[u8],
    dd: &DebuggerDataFields,
) -> Option<TriagePrcbInfo> {
    let prcb_offset = read_u32(triage_hdr, TRIAGE_PRCB_OFFSET) as usize;
    if prcb_offset == 0 || dd.size_prcb == 0 {
        return None;
    }
    let prcb_size = dd.size_prcb as usize;
    let end = prcb_offset.checked_add(prcb_size)?;
    if end > mmap.len() {
        return None;
    }
    let prcb = &mmap[prcb_offset..];

    let current_thread = if dd.offset_prcb_current_thread > 0
        && (dd.offset_prcb_current_thread as usize) + 8 <= prcb_size
    {
        read_u64(prcb, dd.offset_prcb_current_thread as usize)
    } else {
        0
    };

    let processor_number =
        if dd.offset_prcb_number > 0 && (dd.offset_prcb_number as usize) + 2 <= prcb_size {
            read_u16(prcb, dd.offset_prcb_number as usize)
        } else {
            0
        };

    let mhz = if dd.offset_prcb_mhz > 0 && (dd.offset_prcb_mhz as usize) + 4 <= prcb_size {
        read_u32(prcb, dd.offset_prcb_mhz as usize)
    } else {
        0
    };

    // `_KPRCB.CpuType` is a UCHAR; the byte after it is `CpuID`.
    let cpu_type = if dd.offset_prcb_cpu_type > 0 && (dd.offset_prcb_cpu_type as usize) < prcb_size
    {
        prcb[dd.offset_prcb_cpu_type as usize]
    } else {
        0
    };

    let vendor_string = if dd.offset_prcb_vendor_string > 0
        && (dd.offset_prcb_vendor_string as usize) + 13 <= prcb_size
    {
        let off = dd.offset_prcb_vendor_string as usize;
        c_string_lossy(&prcb[off..off + 13])
    } else {
        String::new()
    };

    Some(TriagePrcbInfo {
        current_thread,
        processor_number,
        mhz,
        cpu_type,
        vendor_string,
    })
}

/// The unloaded-driver list: a ULONG count padded to 8 bytes, then that
/// many DUMP_UNLOADED_DRIVERS64 entries.
fn parse_unloaded_drivers(mmap: &[u8], triage_hdr: &[u8]) -> Vec<UnloadedDriver> {
    let offset = read_u32(triage_hdr, TRIAGE_UNLOADED_DRIVERS_OFFSET) as usize;
    if offset == 0 || offset + UNLOADED_DRIVERS_HEADER_SIZE > mmap.len() {
        return Vec::new();
    }
    let count = (read_u32(mmap, offset) as usize).min(MAX_UNLOADED_DRIVERS);
    let entries = offset + UNLOADED_DRIVERS_HEADER_SIZE;

    let mut drivers = Vec::new();
    for i in 0..count {
        let entry = entries + i * UNLOADED_DRIVER_ENTRY_SIZE;
        if entry + UNLOADED_DRIVER_ENTRY_SIZE > mmap.len() {
            break;
        }

        let start = read_u64(mmap, entry + UNLOADED_DRIVER_OFF_START);
        let end = read_u64(mmap, entry + UNLOADED_DRIVER_OFF_END);
        if start == 0 && end == 0 {
            break;
        }

        let name_start = entry + UNLOADED_DRIVER_OFF_NAME;
        let name =
            utf16le_nul_terminated(&mmap[name_start..name_start + UNLOADED_DRIVER_NAME_LEN * 2]);
        if name.is_empty() {
            break;
        }

        drivers.push(UnloadedDriver {
            name,
            start_address: start,
            end_address: end,
        });
    }
    drivers
}

/// Build a minimal AMD64 triage dump image: one data block per `blocks`
/// entry, filled from the matching `mem_regions` address.
#[cfg(test)]
pub fn make_triage_dump(blocks: &[TriageBlock], mem_regions: &[(u64, &[u8])]) -> Vec<u8> {
    // DUMP_HEADER64 (0x2000) + TRIAGE_DUMP64 + data
    let mut buf = vec![0u8; 0x10000];
    // Signature
    buf[..8].copy_from_slice(SIGNATURE_PAGEDU64);
    // DumpType = 4
    buf[OFF_DUMP_TYPE..OFF_DUMP_TYPE + 4].copy_from_slice(&DUMP_TYPE_TRIAGE.to_le_bytes());
    // BugCheckCode
    buf[OFF_BUG_CHECK_CODE..OFF_BUG_CHECK_CODE + 4].copy_from_slice(&0x50u32.to_le_bytes());
    // NumberProcessors = 1
    buf[OFF_NUMBER_PROCESSORS..OFF_NUMBER_PROCESSORS + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[OFF_MACHINE_IMAGE_TYPE..OFF_MACHINE_IMAGE_TYPE + 4]
        .copy_from_slice(&u32::from(IMAGE_FILE_MACHINE_AMD64).to_le_bytes());
    // DTB
    buf[OFF_DIRECTORY_TABLE_BASE..OFF_DIRECTORY_TABLE_BASE + 8]
        .copy_from_slice(&0x1ad000u64.to_le_bytes());
    // Context: set RIP
    let ctx_base = OFF_CONTEXT_RECORD;
    buf[ctx_base + amd64::OFFSET_RIP..ctx_base + amd64::OFFSET_RIP + 8]
        .copy_from_slice(&0xfffff80012345678u64.to_le_bytes());

    // TRIAGE_DUMP64 at 0x2000
    let triage_base = DUMP_HEADER64_SIZE;

    // DataBlocksOffset — absolute file offset, right after triage header
    let db_offset: u32 = (DUMP_HEADER64_SIZE + 0x80) as u32;
    buf[triage_base + TRIAGE_DATA_BLOCKS_OFFSET..triage_base + TRIAGE_DATA_BLOCKS_OFFSET + 4]
        .copy_from_slice(&db_offset.to_le_bytes());
    buf[triage_base + TRIAGE_DATA_BLOCKS_COUNT..triage_base + TRIAGE_DATA_BLOCKS_COUNT + 4]
        .copy_from_slice(&(blocks.len() as u32).to_le_bytes());

    let mut data_cursor = (DUMP_HEADER64_SIZE + 0x200) as u32;
    for (i, block) in blocks.iter().enumerate() {
        let entry_off = db_offset as usize + i * DATA_BLOCK_SIZE;
        buf[entry_off..entry_off + 8].copy_from_slice(&block.address.to_le_bytes());
        buf[entry_off + 8..entry_off + 12].copy_from_slice(&data_cursor.to_le_bytes());
        buf[entry_off + 12..entry_off + 16].copy_from_slice(&block.size.to_le_bytes());

        if let Some((_, content)) = mem_regions.iter().find(|(a, _)| *a == block.address) {
            let file_off = data_cursor as usize;
            let len = content.len().min(block.size as usize);
            buf[file_off..file_off + len].copy_from_slice(&content[..len]);
        }

        data_cursor += block.size;
    }

    let total = data_cursor as usize - DUMP_HEADER64_SIZE + 0x200;
    buf[triage_base + TRIAGE_SIZE_OF_DUMP..triage_base + TRIAGE_SIZE_OF_DUMP + 4]
        .copy_from_slice(&(total as u32).to_le_bytes());

    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::bytes::{write_u16, write_u32, write_u64};

    /// A triage dump's call stack starts at TopOfStack, the stack pointer
    /// the capture began at, and runs SizeOfCallStack bytes up from it.
    #[test]
    fn call_stack_is_mapped_up_from_top_of_stack() {
        const TOP: u64 = 0xffff_ca86_47cc_a678;
        let mut dump = make_triage_dump(&[], &[]);
        let call_stack = DUMP_HEADER64_SIZE + 0x1000;
        write_u32(
            &mut dump,
            DUMP_HEADER64_SIZE + TRIAGE_CALL_STACK_OFFSET,
            call_stack as u32,
        );
        write_u32(
            &mut dump,
            DUMP_HEADER64_SIZE + TRIAGE_SIZE_OF_CALL_STACK,
            0x100,
        );
        write_u64(&mut dump, DUMP_HEADER64_SIZE + TRIAGE_TOP_OF_STACK, TOP);

        let (_, blocks) = parse_triage(&dump).unwrap();
        let spans: Vec<_> = blocks
            .iter()
            .map(|block| (block.address, block.offset, block.size))
            .collect();
        assert_eq!(spans, [(TOP, call_stack as u64, 0x100)]);
    }

    /// The unloaded-driver list as a Windows 11 triage dump holds it: a
    /// count padded to 8 bytes, then that many entries.
    #[test]
    fn unloaded_drivers_follow_their_count() {
        let want = [
            ("hiber_storpo", 0xffff_f802_42d7_0000, 0xffff_f802_42d8_6000),
            ("hiber_storah", 0xffff_f802_424f_0000, 0xffff_f802_4252_e000),
            ("dam.sys", 0xffff_f802_4000_0000, 0xffff_f802_4001_0000),
        ];
        const LIST: usize = 0x100;
        let mut data = vec![0u8; 0x400];
        // The count, then a stale entry past it that must not be read.
        write_u32(&mut data, LIST, want.len() as u32);
        for (i, (name, start, end)) in want
            .iter()
            .copied()
            .chain([("stale.sys", 1, 2)])
            .enumerate()
        {
            let entry = LIST + UNLOADED_DRIVERS_HEADER_SIZE + i * UNLOADED_DRIVER_ENTRY_SIZE;
            let units: Vec<u16> = name.encode_utf16().collect();
            // UNICODE_STRING64: lengths, then a pointer that is not text.
            write_u16(&mut data, entry, 2 * units.len() as u16);
            write_u16(&mut data, entry + 2, 2 * units.len() as u16);
            write_u64(&mut data, entry + 8, 0xffff_ac84_136a_6360);
            for (j, unit) in units.iter().enumerate() {
                write_u16(&mut data, entry + UNLOADED_DRIVER_OFF_NAME + 2 * j, *unit);
            }
            write_u64(&mut data, entry + UNLOADED_DRIVER_OFF_START, start);
            write_u64(&mut data, entry + UNLOADED_DRIVER_OFF_END, end);
        }
        let mut header = vec![0u8; 0x100];
        write_u32(&mut header, TRIAGE_UNLOADED_DRIVERS_OFFSET, LIST as u32);

        let got = parse_unloaded_drivers(&data, &header);
        let got: Vec<_> = got
            .iter()
            .map(|driver| {
                (
                    driver.name.as_str(),
                    driver.start_address,
                    driver.end_address,
                )
            })
            .collect();
        assert_eq!(got, want);

        // A list whose count lies past the file reads as none.
        write_u32(
            &mut header,
            TRIAGE_UNLOADED_DRIVERS_OFFSET,
            (data.len() - 4) as u32,
        );
        assert!(parse_unloaded_drivers(&data, &header).is_empty());
    }

    #[test]
    fn is_triage_dump_detects_signature_and_type() {
        let dump = make_triage_dump(&[], &[]);
        assert!(is_triage_dump(&dump));

        let mut bad = dump.clone();
        bad[0] = b'X';
        assert!(!is_triage_dump(&bad));

        let mut bad = dump.clone();
        bad[OFF_DUMP_TYPE] = 0x01;
        assert!(!is_triage_dump(&bad));
    }

    #[test]
    fn parse_triage_extracts_header_fields() {
        let dump = make_triage_dump(&[], &[]);
        let (info, blocks) = parse_triage(&dump).unwrap();
        assert_eq!(info.bug_check_code, 0x50);
        assert_eq!(info.number_processors, 1);
        assert!(info.is_triage);
        assert_eq!(info.context.instruction_pointer(), 0xfffff80012345678);
        assert!(blocks.is_empty());
    }

    #[test]
    fn dgrt_signature_state_is_reported_not_printed() {
        let mut dump = make_triage_dump(&[], &[]);
        assert!(parse_triage(&dump).unwrap().0.triage_signature_valid);

        let valid_offset = 0x8000u32;
        let field = DUMP_HEADER64_SIZE + TRIAGE_VALID_OFFSET;
        dump[field..field + 4].copy_from_slice(&valid_offset.to_le_bytes());
        dump[valid_offset as usize..valid_offset as usize + 4].copy_from_slice(b"TRGD");
        assert!(parse_triage(&dump).unwrap().0.triage_signature_valid);

        dump[valid_offset as usize] = b'X';
        assert!(!parse_triage(&dump).unwrap().0.triage_signature_valid);

        // A file cut short before the signature lost it.
        dump.truncate(valid_offset as usize + 2);
        assert!(!parse_triage(&dump).unwrap().0.triage_signature_valid);
    }

    #[test]
    fn parse_triage_extracts_arm64_context_layout() {
        let mut dump = make_triage_dump(&[], &[]);
        dump[OFF_MACHINE_IMAGE_TYPE..OFF_MACHINE_IMAGE_TYPE + 4]
            .copy_from_slice(&u32::from(IMAGE_FILE_MACHINE_ARM64).to_le_bytes());
        let ctx_base = OFF_CONTEXT_RECORD;
        dump[ctx_base + arm64::OFFSET_PC..ctx_base + arm64::OFFSET_PC + 8]
            .copy_from_slice(&0xffff_0000_0000_1000u64.to_le_bytes());
        dump[ctx_base + arm64::OFFSET_SP..ctx_base + arm64::OFFSET_SP + 8]
            .copy_from_slice(&0xffff_0000_1234_5000u64.to_le_bytes());
        dump[ctx_base + arm64::OFFSET_BCR0..ctx_base + arm64::OFFSET_BCR0 + 4]
            .copy_from_slice(&0x0000_e9e1u32.to_le_bytes());

        let (info, _) = parse_triage(&dump).unwrap();
        assert_eq!(info.context.read("pc"), Some(0xffff_0000_0000_1000));
        assert_eq!(info.context.read("sp"), Some(0xffff_0000_1234_5000));
        assert_eq!(info.context.read("bcr0"), Some(0x0000_e9e1));
    }

    #[test]
    fn parse_triage_builds_sorted_block_map() {
        let blk_b = TriageBlock {
            address: 0x2000,
            offset: 0,
            size: 0x100,
        };
        let blk_a = TriageBlock {
            address: 0x1000,
            offset: 0,
            size: 0x80,
        };
        let data_a = vec![0xAAu8; 0x80];
        let data_b = vec![0xBBu8; 0x100];

        let dump = make_triage_dump(
            &[blk_b.clone(), blk_a.clone()],
            &[(0x2000, &data_b), (0x1000, &data_a)],
        );
        let (_, blocks) = parse_triage(&dump).unwrap();

        assert_eq!(blocks.len(), 2);
        assert!(blocks[0].address < blocks[1].address);
        assert_eq!(blocks[0].address, 0x1000);
        assert_eq!(blocks[1].address, 0x2000);
    }
}
