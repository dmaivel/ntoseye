use super::machine::machine;
use std::collections::HashSet;
use std::env::VarError;
use std::io::ErrorKind;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::transport::KdTransport;
use crate::arch::{Arch, RegisterMap};
use crate::backend::dbg_backend::{DebugLog, ExceptionRecord};
use crate::backend::kd::api;
use crate::backend::kd::framing::{
    DataPacket, KdFraming, PACKET_TYPE_KD_DEBUG_IO, PACKET_TYPE_KD_FILE_IO,
    PACKET_TYPE_KD_STATE_CHANGE64, is_temporary_io_error,
};
use crate::base::bytes::{read_u16, read_u32, read_u64};
use crate::base::env::Trace;
use crate::base::error::{Error, Result};
use crate::base::types::VirtAddr;

use super::breakpoints::breakpoint_instruction_at;
use super::{
    BugcheckCapture, CONTROL_REPORT_OFFSET, ControlReport, DBG_KD_COMMAND_STRING_STATE_CHANGE,
    DBG_KD_EXCEPTION_STATE_CHANGE, DBG_KD_LOAD_SYMBOLS_STATE_CHANGE, KD_INITIAL_PROBE_TIMEOUT,
    KD_INITIAL_PROGRESS_INTERVAL, KD_INITIAL_TIMEOUT_DEFAULT, KD_INITIAL_TIMEOUT_ENV,
    KD_RECONNECT_BREAKIN_INTERVAL, KD_RECONNECT_BREAKIN_TRACE_EVERY, KD_REQUEST_TIMEOUT,
    LoadSymbols, PUMP_POLL, STATUS_BREAKPOINT, StateChange, handle_debug_io_with_output,
    handle_file_io, native_trap_code,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialHandshakeStimulus {
    BreakIn,
    Reset,
}

/// Break-in first, then alternate with RESET. A running target answers the
/// break-in at once and drops the RESET; a stopped target answers RESET by
/// resending its state change, while a break-in only does so if it arrives
/// in the target's request loop rather than while it retransmits a reply.
pub fn initial_handshake_stimulus(attempt: u32) -> InitialHandshakeStimulus {
    if attempt.is_multiple_of(2) {
        InitialHandshakeStimulus::BreakIn
    } else {
        InitialHandshakeStimulus::Reset
    }
}

pub fn parse_state_change(payload: &[u8]) -> Result<StateChange> {
    // DBGKD_ANY_WAIT_STATE_CHANGE on x64 starts with:
    //   ULONG NewState         @ 0
    //   USHORT ProcessorLevel  @ 4
    //   USHORT Processor       @ 6
    //   ULONG NumberProcessors @ 8
    //   <4 bytes pad to 8-byte align>
    //   ULONG64 Thread         @ 16
    //   ULONG64 ProgramCounter @ 24
    //   <union starts at 32>:
    //     DBGKM_EXCEPTION64.ExceptionRecord.ExceptionCode    @ 32
    //     DBGKM_EXCEPTION64.ExceptionRecord.ExceptionAddress @ 48
    //     DBGKM_EXCEPTION64.FirstChance                       @ 184
    //   DBGKD_ANY_CONTROL_REPORT ControlReport @ 192
    //
    // EXCEPTION_RECORD64 is 0x98 bytes: its 15 ULONG64 information
    // parameters end at offset 0x98. DBGKM_EXCEPTION64 then stores the ULONG
    // FirstChance field immediately after it, and the union pads to 0xa0,
    // which is where the control report begins. These are the windbgkd.h wire
    // structure offsets, not host Rust layout.
    if payload.len() < 32 {
        return Err(Error::Kd(format!(
            "state-change payload too short: {} bytes",
            payload.len()
        )));
    }
    let new_state = read_u32(payload, 0);
    let exception_address = if new_state == DBG_KD_EXCEPTION_STATE_CHANGE && payload.len() >= 56 {
        Some(read_u64(payload, 48))
    } else {
        None
    };
    // DBGKM_EXCEPTION64 at 32: ExceptionCode u32 @32, ExceptionFlags u32
    // @36, ExceptionRecord u64 @40, ExceptionAddress u64 @48,
    // NumberParameters u32 @56, ExceptionInformation[15] u64 @64.
    let exception_record = (new_state == DBG_KD_EXCEPTION_STATE_CHANGE && payload.len() >= 184)
        .then(|| {
            let count = (read_u32(payload, 56) as usize).min(EXCEPTION_MAXIMUM_PARAMETERS);
            ExceptionRecord {
                code: read_u32(payload, 32),
                flags: read_u32(payload, 36),
                record: read_u64(payload, 40),
                address: read_u64(payload, 48),
                parameters: (0..count)
                    .map(|index| read_u64(payload, 64 + index * 8))
                    .collect(),
            }
        });
    let exception_code = if new_state == DBG_KD_EXCEPTION_STATE_CHANGE && payload.len() >= 36 {
        let parameters = exception_record
            .as_ref()
            .map_or(&[][..], |record| &record.parameters[..]);
        native_trap_code(read_u32(payload, 32), parameters)
    } else {
        0
    };
    let exception_first_chance =
        if new_state == DBG_KD_EXCEPTION_STATE_CHANGE && payload.len() >= 188 {
            Some(read_u32(payload, 184) != 0)
        } else {
            None
        };
    let load_symbols = (new_state == DBG_KD_LOAD_SYMBOLS_STATE_CHANGE)
        .then(|| load_symbols(payload))
        .flatten();
    // A user-mode image (`!gflag +ksl` reports them) lies in the lower half
    // on both architectures, and is no hint at where the kernel is.
    let kernel_base_hint = load_symbols
        .as_ref()
        .map(|image| image.base)
        .filter(|base| base.0 >> 63 == 1);
    let processor = read_u16(payload, 6);
    let number_processors = read_u32(payload, 8);
    // Both drive thread ids and per-processor requests; a malformed count
    // would fan out tens of thousands of requests, a bad index would target
    // a CPU that doesn't exist. A zero count (seen on some state changes)
    // means "at least this one".
    let number_processors = u16::try_from(number_processors)
        .ok()
        .map(|count| count.max(1))
        .filter(|&count| processor < count)
        .ok_or_else(|| {
            Error::Kd(format!(
                "state change names processor {processor} of {number_processors}"
            ))
        })?;
    Ok(StateChange {
        new_state,
        processor,
        number_processors,
        exception_code,
        exception_first_chance,
        exception_address,
        program_counter: read_u64(payload, 24),
        kernel_base_hint,
        load_symbols,
        exception_record,
        is_bugcheck: false,
        bugcheck: None,
        target_reloaded: false,
        assisted_breakin: false,
        control_report: control_report(payload),
    })
}

/// `EXCEPTION_MAXIMUM_PARAMETERS`: the room `ExceptionInformation` has.
const EXCEPTION_MAXIMUM_PARAMETERS: usize = 15;

/// The `DBGKD_LOAD_SYMBOLS64` of a load-symbols state change, at 32:
/// PathNameLength u32 @32, BaseOfDll u64 @40, ProcessId u64 @48, CheckSum
/// u32 @56, SizeOfImage u32 @60, UnloadSymbols BOOLEAN @64. The path, ANSI
/// and NUL-terminated, is the payload's last PathNameLength bytes. `None`
/// for a payload too short to hold the base or with no image base; a field
/// past a short payload's end reads as 0.
fn load_symbols(payload: &[u8]) -> Option<LoadSymbols> {
    if payload.len() < 48 {
        return None;
    }
    let base = read_u64(payload, 40);
    if base == 0 {
        return None;
    }
    let path_len = read_u32(payload, 32) as usize;
    let path = payload
        .len()
        .checked_sub(path_len)
        .filter(|&start| path_len != 0 && start >= 65)
        .map(|start| {
            let bytes = &payload[start..];
            let end = bytes
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        })
        .filter(|path| !path.is_empty());
    kd_trace!(
        "kd: load-symbols {} {} at {base:#x}, process {:#x}",
        if payload.get(64).is_some_and(|&flag| flag != 0) {
            "unload"
        } else {
            "load"
        },
        path.as_deref().unwrap_or("<no path>"),
        if payload.len() >= 56 {
            read_u64(payload, 48)
        } else {
            0
        }
    );
    Some(LoadSymbols {
        base: VirtAddr(base),
        size: if payload.len() >= 64 {
            read_u32(payload, 60)
        } else {
            0
        },
        process: if payload.len() >= 56 {
            read_u64(payload, 48)
        } else {
            0
        },
        unload: payload.get(64).is_some_and(|&flag| flag != 0),
        path,
    })
}

/// The control report trailing a state change, when the target sent a whole
/// one. A short payload is not an error: only opportunistic readers want
/// these fields, and every one of them has a register fetch to fall back on.
fn control_report(payload: &[u8]) -> Option<ControlReport> {
    payload
        .get(CONTROL_REPORT_OFFSET..)
        .filter(|report| !report.is_empty())
        .map(|report| ControlReport(report.to_vec()))
}

pub fn kd_socket_connect_error(socket_path: &str, err: std::io::Error) -> Error {
    #[cfg(windows)]
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    #[cfg(target_os = "wasi")]
    let message = format!("cannot connect to KD serial socket '{socket_path}': {err}");
    #[cfg(unix)]
    let message = match err.kind() {
        ErrorKind::NotFound => format!(
            "KD serial socket '{socket_path}' does not exist.\n\
             Start the VM with a Unix serial socket at this path, or pass --connect <path>.\n\
             If this guest is not configured for Windows KD, use --backend gdb or --backend memory."
        ),
        ErrorKind::ConnectionRefused => format!(
            "KD serial socket '{socket_path}' exists but is not accepting connections.\n\
             Start or restart the VM so QEMU owns the socket, or pass --connect <path>.\n\
             If this guest is not configured for Windows KD, use --backend gdb or --backend memory."
        ),
        ErrorKind::PermissionDenied => format!(
            "permission denied connecting to KD serial socket '{socket_path}'.\n\
             Check the socket owner/mode or run ntoseye with sufficient permissions."
        ),
        _ => format!("failed to connect to KD serial socket '{socket_path}': {err}"),
    };
    #[cfg(windows)]
    let message = match err.raw_os_error().map(|code| code as u32) {
        Some(ERROR_PIPE_BUSY) => format!(
            "KD serial pipe '{socket_path}' is already connected (QEMU accepts one client).\n\
             Close the other debugger and retry."
        ),
        _ => match err.kind() {
            ErrorKind::NotFound => format!(
                "KD serial pipe '{socket_path}' does not exist.\n\
                 Start QEMU with -chardev pipe,id=kd,path=<name> -serial chardev:kd, \
                 then connect with --connect \\\\.\\pipe\\<name>."
            ),
            ErrorKind::PermissionDenied => {
                format!("permission denied opening KD serial pipe '{socket_path}'.")
            }
            _ => format!("failed to open KD serial pipe '{socket_path}': {err}"),
        },
    };
    Error::Kd(message)
}

pub fn parse_kd_initial_timeout(value: Option<&str>) -> Result<Duration> {
    let Some(value) = value else {
        return Ok(KD_INITIAL_TIMEOUT_DEFAULT);
    };
    let value = value.trim();
    let seconds = value.parse::<u64>().map_err(|_| {
        Error::Kd(format!(
            "invalid {KD_INITIAL_TIMEOUT_ENV}='{value}': expected positive integer seconds"
        ))
    })?;
    if seconds == 0 {
        return Err(Error::Kd(format!(
            "invalid {KD_INITIAL_TIMEOUT_ENV}=0: expected positive integer seconds"
        )));
    }
    Ok(Duration::from_secs(seconds))
}

/// An initial-handshake wait of `seconds`, which must be positive and leave
/// a deadline the clock can hold.
pub fn handshake_timeout(seconds: u64) -> Result<Duration> {
    if seconds == 0 {
        return Err(Error::InvalidArgument(
            "kd_handshake_timeout must be positive integer seconds".into(),
        ));
    }
    let timeout = Duration::from_secs(seconds);
    if Instant::now().checked_add(timeout).is_none() {
        return Err(Error::InvalidArgument(
            "kd_handshake_timeout is too large".into(),
        ));
    }
    Ok(timeout)
}

pub fn kd_initial_timeout() -> Result<Duration> {
    match std::env::var(KD_INITIAL_TIMEOUT_ENV) {
        Ok(value) => parse_kd_initial_timeout(Some(&value)),
        Err(VarError::NotPresent) => parse_kd_initial_timeout(None),
        Err(VarError::NotUnicode(_)) => Err(Error::Kd(format!(
            "{KD_INITIAL_TIMEOUT_ENV} must be valid UTF-8 integer seconds"
        ))),
    }
}

/// Initial break-in: send break-in first, then alternate RESET and break-in.
/// KDCOM attempts last two seconds because a stopped kernel takes up to its
/// one-second leader timeout to react to a break-in and reads one byte per
/// clock tick while running; KDNET reacts within a datagram round trip, and
/// its stimuli are cheap, so it retries at the target's own 500 ms cadence.
pub fn poll_for_initial_break(
    framing: &mut KdFraming<KdTransport>,
    budget: Duration,
    progress: &mut dyn FnMut(&str),
) -> Result<StateChange> {
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| Error::InvalidArgument("KD handshake timeout is too large".into()))?;

    let is_network = framing
        .transport_mut()
        .network_datagrams_received()
        .is_some();
    let attempt_timeout = if is_network {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(2)
    };
    framing
        .transport_mut()
        .set_read_timeout(Some(attempt_timeout))?;

    let mut attempts = 0u32;
    let mut next_progress_at = Instant::now() + KD_INITIAL_PROGRESS_INTERVAL;
    loop {
        match initial_handshake_stimulus(attempts) {
            InitialHandshakeStimulus::BreakIn => framing.send_breakin()?,
            InitialHandshakeStimulus::Reset => {
                framing.send_reset()?;
                kd_trace!("kd: RESET sent during initial handshake");
            }
        }
        attempts += 1;

        // Initial handshake: surface whatever state-change arrives first,
        // before the architecture is known.
        match await_state_change(
            framing,
            AwaitStateOptions {
                arch: None,
                saw_kd_refresh: None,
                filter: StateChangeFilter::Handshake,
                bugcheck: None,
                bugcheck_capture: None,
                deadline: None,
                debug_log: None,
            },
        ) {
            Ok(stop) => break Ok(stop),
            Err(Error::Io(e)) if is_temporary_io_error(e.kind()) => {
                let elapsed =
                    budget.saturating_sub(deadline.saturating_duration_since(Instant::now()));
                let now = Instant::now();
                if now >= next_progress_at {
                    progress(&format!("kd: no response after {}s", elapsed.as_secs()));
                    next_progress_at += KD_INITIAL_PROGRESS_INTERVAL;
                }
                if now >= deadline {
                    let message = match framing.transport_mut().network_datagrams_received() {
                        Some(0) => format!(
                            "KDNET listener received no UDP datagrams within {}s.\n\
                             Check:\n\
                               - Windows has `bcdedit /debug on` enabled\n\
                               - `bcdedit /dbgsettings net hostip:HOST port:PORT` matches this listener\n\
                               - the guest was rebooted after changing BCD settings\n\
                               - the host firewall permits inbound UDP on the KDNET port\n\
                               - the guest debug NIC and its `busparams` are supported and correct",
                            budget.as_secs()
                        ),
                        Some(received) => format!(
                            "KDNET listener received {received} UDP datagram(s), but none contained a usable target packet within {}s.\n\
                             Check that Windows targets this UDP port and that `--kdnet-key` exactly matches the key printed by bcdedit",
                            budget.as_secs()
                        ),
                        None => format!(
                            "host serial socket is connected, but Windows KD did not send packets within {}s.\n\
                             Check:\n\
                               - Windows has `bcdedit /debug on` enabled\n\
                               - `bcdedit /dbgsettings serial debugport:N baudrate:115200` matches the QEMU serial port\n\
                               - the guest was rebooted after changing BCD settings\n\
                               - the VM is not paused or suspended\n\
                               - virt-manager/libvirt may reserve COM1 for its console serial; use debugport:2 if KD is wired as COM2\n\
                               - raise the wait with --kd-handshake-timeout <seconds> (or NTOSEYE_KD_TIMEOUT) if the guest is unusually slow to reach KD\n\
                               - use `--backend gdb` for gdbstub guests, or `--backend memory` for passive memory introspection",
                            budget.as_secs()
                        ),
                    };
                    break Err(Error::Kd(message));
                }
            }
            Err(e) => break Err(e),
        }
    }
}

/// Send one break-in byte and wait for the resulting state-change
pub fn breakin_and_wait(
    framing: &mut KdFraming<KdTransport>,
    arch: Arch,
    budget: Duration,
) -> Result<StateChange> {
    framing.send_breakin()?;
    framing.transport_mut().set_read_timeout(Some(budget))?;
    match await_state_change(
        framing,
        AwaitStateOptions {
            arch: Some(arch),
            saw_kd_refresh: None,
            filter: StateChangeFilter::Runtime,
            bugcheck: None,
            bugcheck_capture: None,
            deadline: None,
            debug_log: None,
        },
    ) {
        Ok(stop) => Ok(stop),
        Err(Error::Io(e)) if is_temporary_io_error(e.kind()) => Err(Error::Kd(format!(
            "no break-in response within {}s",
            budget.as_secs()
        ))),
        Err(e) => Err(e),
    }
}

/// Run a KD request under `timeout`, then leave the socket with that timeout
/// still set: restoring `SO_RCVTIMEO` races with peer writes on macOS, and
/// every operation sets its own timeout before reading anyway.
pub fn with_framing_read_timeout_raw<R>(
    framing: &mut KdFraming<KdTransport>,
    timeout: Duration,
    f: impl FnOnce(&mut KdFraming<KdTransport>) -> Result<R>,
) -> Result<R> {
    framing.transport_mut().set_read_timeout(Some(timeout))?;
    f(framing)
}

/// Read timeout long enough to behave like a blocking read.
pub const fn blocking_read_timeout() -> Duration {
    Duration::from_secs(3600)
}

pub fn with_framing_read_timeout<R>(
    framing: &mut KdFraming<KdTransport>,
    timeout: Duration,
    f: impl FnOnce(&mut KdFraming<KdTransport>) -> Result<R>,
) -> Result<R> {
    match with_framing_read_timeout_raw(framing, timeout, f) {
        Err(Error::Io(e)) if is_temporary_io_error(e.kind()) => Err(Error::Kd(format!(
            "KD request timed out after {}s",
            timeout.as_secs()
        ))),
        other => other,
    }
}

pub fn is_initial_resync_error(error: &Error) -> bool {
    match error {
        Error::Io(e) => is_temporary_io_error(e.kind()),
        Error::KdSendExhausted(_) => true,
        _ => false,
    }
}

pub fn probe_initial_request(
    framing: &mut KdFraming<KdTransport>,
    processor: u16,
) -> Result<api::Version> {
    with_framing_read_timeout_raw(framing, KD_INITIAL_PROBE_TIMEOUT, |framing| {
        api::get_version(framing, processor)
    })
}

/// Whether a wait-state-change is a transparent notification (symbol load/unload
/// or command string) for transport handling. Load/unload notifications are
/// surfaced to the foreground for internal breakpoint reconciliation, while
/// command strings are acknowledged and continued here. Unknown kinds are
/// treated as breaks to be safe.
pub fn is_transparent_state_change(new_state: u32) -> bool {
    matches!(
        new_state,
        DBG_KD_LOAD_SYMBOLS_STATE_CHANGE | DBG_KD_COMMAND_STRING_STATE_CHANGE
    )
}

/// Acknowledge a non-exception wait-state-change by sending a continue, so the
/// kernel resumes past it. The await loop uses this for command strings and
/// post-continue drain traffic; load/unload notifications first reach the
/// foreground so deferred breakpoints can be armed.
pub fn continue_transparent_state_change(
    framing: &mut KdFraming<KdTransport>,
    arch: Arch,
    stop: &StateChange,
) -> Result<()> {
    framing
        .transport_mut()
        .set_read_timeout(Some(KD_REQUEST_TIMEOUT))?;
    machine(arch).resume_from_pump(framing, stop.processor, api::DBG_CONTINUE)
}

/// Which state-changes [`await_state_change`] hands back to its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateChangeFilter {
    /// The initial handshake: surface the first state-change of any kind.
    Handshake,
    /// A live session: continue command-string notifications transparently
    /// (like WinDbg), surface load/unload notifications for internal
    /// reconciliation, and surface exception breaks.
    Runtime,
}

pub struct AwaitStateOptions<'a> {
    /// The target's architecture; unknown during the handshake, which
    /// continues nothing.
    pub arch: Option<Arch>,
    pub saw_kd_refresh: Option<&'a mut bool>,
    pub filter: StateChangeFilter,
    pub bugcheck: Option<&'a mut bool>,
    pub bugcheck_capture: Option<&'a mut BugcheckCapture>,
    pub deadline: Option<Instant>,
    pub debug_log: Option<&'a DebugLog>,
}

/// Receive packets until a state-change we should surface arrives.
///
/// - `filter`: which state-changes surface outside a bugcheck
/// - `bugcheck`: when `Some`, run in bugcheck-aware mode; the kernel's
///   `*** Fatal System Error` print sets the flag, after which the next
///   state-change is surfaced with the captured bugcheck data. The flag is the
///   caller's so it survives poll timeouts between the print and the
///   state-change. `KDTARGET: Refreshing KD connection` alone is not a crash
///   marker: the kernel prints it at boot and whenever it re-probes the
///   debugger, and `.crash` (MANUALLY_INITIATED_CRASH) skips the fatal print
///   and the first break entirely, writing its dump and rebooting.
///
/// `deadline` bounds the *total* time servicing transparent traffic: when it is
/// reached between packets, the call returns a [`ErrorKind::TimedOut`] error so
/// the caller treats it like an idle gap. `None` waits indefinitely for a
/// surfaceable change.
pub fn await_state_change(
    framing: &mut KdFraming<KdTransport>,
    options: AwaitStateOptions<'_>,
) -> Result<StateChange> {
    let AwaitStateOptions {
        arch,
        mut saw_kd_refresh,
        filter,
        mut bugcheck,
        mut bugcheck_capture,
        deadline,
        debug_log,
    } = options;
    let mut target_reloaded = false;
    loop {
        // A stop the target reached while answering a request comes first:
        // it has been the target's state since. It takes no wait, so a
        // deadline already reached (a poll) still reports it.
        let held = framing.take_held_stop();
        if held.is_none()
            && let Some(deadline) = deadline
            && Instant::now() >= deadline
        {
            return Err(Error::Io(std::io::Error::from(ErrorKind::TimedOut)));
        }
        let held_bugcheck = held.as_ref().and_then(|held| held.bugcheck.clone());
        if let Some(held) = &held {
            kd_trace!(
                "kd: await: reporting the stop held since a request: p{} at {:#x}, bugcheck {:?}",
                held.key.0 + 1,
                held.key.1,
                held_bugcheck.as_ref().map(|info| info.code)
            );
        }
        let pkt = match held {
            Some(held) => DataPacket {
                packet_type: PACKET_TYPE_KD_STATE_CHANGE64,
                payload: held.payload,
            },
            None => framing.recv_data()?,
        };
        match pkt.packet_type {
            PACKET_TYPE_KD_STATE_CHANGE64 => {
                if Trace::Kd.enabled() {
                    eprintln!("kd: state-change payload ({} bytes):", pkt.payload.len());
                    for chunk in pkt.payload.chunks(16) {
                        eprintln!(
                            "    {}",
                            chunk
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        );
                    }
                }
                let mut stop = parse_state_change(&pkt.payload)?;
                target_reloaded |= framing.take_peer_reset_seen();
                stop.target_reloaded = target_reloaded;
                let in_bugcheck =
                    held_bugcheck.is_some() || bugcheck.as_deref().copied().unwrap_or(false);
                // Surface exception breaks (and anything unrecognised); during a
                // bugcheck, surface even the notification kinds. Otherwise the
                // load-symbols notification is surfaced for reconciliation while
                // command-string notifications remain transparent.
                if filter == StateChangeFilter::Handshake
                    || target_reloaded
                    || in_bugcheck
                    || !is_transparent_state_change(stop.new_state)
                {
                    if in_bugcheck {
                        stop.is_bugcheck = true;
                        stop.bugcheck = held_bugcheck.or_else(|| {
                            bugcheck_capture
                                .as_ref()
                                .and_then(|capture| capture.finish())
                        });
                    }
                    framing.note_current_stop(stop.key());
                    return Ok(stop);
                }
                // Load/unload notifications are surfaced to the foreground as
                // an internal stop. Command-string notifications remain fully
                // transparent and are acknowledged here as before.
                if stop.new_state == DBG_KD_LOAD_SYMBOLS_STATE_CHANGE {
                    framing.note_current_stop(stop.key());
                    return Ok(stop);
                }
                kd_trace!(
                    "kd: await: transparent state-change new_state={:#x} at {:#x}, continuing",
                    stop.new_state,
                    stop.program_counter
                );
                // The handshake surfaces every state change, so only a
                // session that knows its architecture continues one here.
                let arch = arch.ok_or_else(|| {
                    Error::Kd(
                        "a state change to continue arrived before the architecture was known"
                            .into(),
                    )
                })?;
                continue_transparent_state_change(framing, arch, &stop)?;
            }
            PACKET_TYPE_KD_DEBUG_IO => {
                let detect = saw_kd_refresh.is_some();
                let saw_refresh = handle_debug_io_with_output(
                    framing,
                    &pkt.payload,
                    detect,
                    bugcheck_capture.as_deref_mut(),
                    bugcheck.as_deref().copied().unwrap_or(false),
                    debug_log,
                    &mut std::io::stderr(),
                )?;
                if saw_refresh && let Some(flag) = saw_kd_refresh.as_deref_mut() {
                    *flag = true;
                }
                if let Some(flag) = bugcheck.as_deref_mut()
                    && !*flag
                    && bugcheck_capture
                        .as_deref()
                        .is_some_and(|capture| capture.code().is_some())
                {
                    // The fatal print precedes the first-chance bugcheck break;
                    // "Driver at fault" may follow as a separate packet, so wait
                    // for the kernel's own break rather than poking it.
                    *flag = true;
                    kd_trace!("kd: await: fatal system error seen, will surface next state-change");
                }
            }
            PACKET_TYPE_KD_FILE_IO => {
                // Allow a full reply ACK; the pump restores PUMP_POLL next iteration.
                with_framing_read_timeout_raw(framing, KD_REQUEST_TIMEOUT, |framing| {
                    handle_file_io(framing, &pkt.payload)
                })?;
            }
            _ => {
                // Orphan packet, likely a manipulate reply from a previous
                // session. Discard and keep listening
            }
        }
    }
}

pub fn pump_assist_breakin(
    framing: &mut KdFraming<KdTransport>,
    next_breakin: &mut Instant,
    breakin_count: &mut u32,
) -> Result<()> {
    let now = Instant::now();
    if now < *next_breakin {
        return Ok(());
    }

    framing.send_breakin()?;
    *next_breakin = now + KD_RECONNECT_BREAKIN_INTERVAL;
    *breakin_count = breakin_count.saturating_add(1);
    if *breakin_count == 1 || breakin_count.is_multiple_of(KD_RECONNECT_BREAKIN_TRACE_EVERY) {
        kd_trace!("kd: pump: sent reconnect break-in #{}", *breakin_count);
    }
    Ok(())
}

/// The program counter `processor` will resume from, read from the target
/// rather than from a recorded stop: hosts rewind and rewrite the PC between a
/// stop and the resume, so only the target knows what is about to execute.
pub fn read_program_counter(
    framing: &mut KdFraming<KdTransport>,
    register_map: &RegisterMap,
    arch: Arch,
    processor: u16,
) -> Result<u64> {
    let context = with_framing_read_timeout(framing, KD_REQUEST_TIMEOUT, |framing| {
        api::get_context(framing, processor, arch.context_flags().all)
    })?;
    register_map.read_u64(arch.pc_register(), &context)
}

/// KD reports software-breakpoint stops with the program counter still
/// pointing at the breakpoint instruction; step it past before resuming.
///
/// `expected_pc` is the PC the caller decided about. Advancing a PC that has
/// moved since would step past a byte nobody inspected, so a mismatch is an
/// error rather than a best guess.
pub fn advance_pc_past_breakpoint(
    framing: &mut KdFraming<KdTransport>,
    register_map: &RegisterMap,
    arch: Arch,
    processor: u16,
    expected_pc: u64,
) -> Result<()> {
    let context_flags = arch.context_flags().all;
    let mut context = with_framing_read_timeout(framing, KD_REQUEST_TIMEOUT, |framing| {
        api::get_context(framing, processor, context_flags)
    })?;
    let pc = register_map.read_u64(arch.pc_register(), &context)?;
    if pc != expected_pc {
        return Err(Error::Kd(format!(
            "refusing to step p{} past a breakpoint: the PC moved from {expected_pc:#x} to \
             {pc:#x} after the decision was made",
            processor + 1
        )));
    }
    let next_pc = pc.wrapping_add(u64::from(arch.breakpoint_size()));
    register_map.write_u64(arch.pc_register(), &mut context, next_pc)?;
    kd_trace!(
        "kd: advance_pc: p{} read pc={:#x}, writing {}-byte CONTEXT",
        processor + 1,
        pc,
        context.len()
    );
    with_framing_read_timeout(framing, KD_REQUEST_TIMEOUT, |framing| {
        api::set_context(framing, processor, context_flags, &context)
    })?;
    if Trace::Kd.enabled()
        && let Ok(verify_context) =
            with_framing_read_timeout(framing, KD_REQUEST_TIMEOUT, |framing| {
                api::get_context(framing, processor, context_flags)
            })
        && let Ok(verify_pc) = register_map.read_u64(arch.pc_register(), &verify_context)
    {
        kd_trace!(
            "kd: advance_pc: p{} wrote {:#x}, read back {:#x}",
            processor + 1,
            next_pc,
            verify_pc
        );
    }
    Ok(())
}

/// Stops the pump absorbs right after a continue: a stale break-in byte makes
/// the kernel re-break at the resumed-from instruction or the KD break-in
/// instruction, and a processor that hit one of our breakpoints just before
/// the host removed it reports that trap once it runs again. Managed
/// breakpoints, stops after the window closes, and stops the foreground asked
/// for are never absorbed.
pub struct ContinueDrain {
    resumed_from_rip: u64,
    managed_bp_addresses: HashSet<u64>,
    breakin_addresses: HashSet<u64>,
    /// Our breakpoints removed while the target was halted.
    retired_bp_addresses: HashSet<u64>,
    register_map: RegisterMap,
    deadline: Instant,
    remaining: u32,
    interrupt_requested: Arc<AtomicBool>,
    /// A break here was asked for and must be reported. See
    /// [`crate::backend::dbg_backend::DebugBackend::surface_next_break_at`].
    surface_address: Option<u64>,
    /// The report window of each stop absorbed (see
    /// [`StateChange::report_window`]): the target deleted the breakpoint
    /// table entries there as it reported a stop the foreground never sees.
    absorbed_windows: Arc<Mutex<Vec<Range<u64>>>>,
}

impl ContinueDrain {
    /// Re-breaks land within a clock tick of the resume; the budget only
    /// matters while boot traffic streams in without an idle gap.
    const WINDOW: Duration = Duration::from_secs(2);
    const MAX_ABSORBED: u32 = 64;

    pub fn new(
        resumed_from_rip: u64,
        managed_bp_addresses: HashSet<u64>,
        breakin_addresses: HashSet<u64>,
        retired_bp_addresses: HashSet<u64>,
        register_map: RegisterMap,
        surface_address: Option<u64>,
    ) -> Self {
        Self {
            resumed_from_rip,
            managed_bp_addresses,
            breakin_addresses,
            retired_bp_addresses,
            register_map,
            deadline: Instant::now() + Self::WINDOW,
            remaining: Self::MAX_ABSORBED,
            interrupt_requested: Arc::new(AtomicBool::new(false)),
            surface_address,
            absorbed_windows: Arc::default(),
        }
    }

    /// Set by the foreground before it sends a break-in, so the resulting
    /// stop is reported rather than absorbed.
    pub fn interrupt_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.interrupt_requested)
    }

    /// Where the windows of the stops absorbed are kept, for the foreground
    /// to drop the entries they deleted once it takes the framing back.
    pub fn absorbed_windows(&self) -> Arc<Mutex<Vec<Range<u64>>>> {
        Arc::clone(&self.absorbed_windows)
    }

    pub fn is_spurious(&self, stop: &StateChange) -> bool {
        if self.remaining == 0
            || self.surface_address == Some(stop.program_counter)
            || Instant::now() >= self.deadline
            || self.interrupt_requested.load(Ordering::SeqCst)
            || stop.target_reloaded
            || stop.is_bugcheck
            || stop.assisted_breakin
            || stop.new_state != DBG_KD_EXCEPTION_STATE_CHANGE
            || stop.exception_code != STATUS_BREAKPOINT
            || self.managed_bp_addresses.contains(&stop.program_counter)
        {
            return false;
        }
        stop.program_counter == self.resumed_from_rip
            || self.breakin_addresses.contains(&stop.program_counter)
            || self.retired_bp_addresses.contains(&stop.program_counter)
    }

    /// Resume past an absorbed stop, always as handled: it is debugger noise
    /// and must never reach Windows exception dispatch.
    fn absorb(
        &mut self,
        framing: &mut KdFraming<KdTransport>,
        arch: Arch,
        stop: &StateChange,
    ) -> Result<()> {
        self.remaining -= 1;
        self.resumed_from_rip = stop.program_counter;
        self.absorbed_windows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(stop.report_window(arch));
        kd_trace!(
            "kd: pump: absorbing re-break at {:#x} on p{} ({} left)",
            stop.program_counter,
            stop.processor + 1,
            self.remaining
        );
        // Absorbed stops sit on a break-in instruction or the site we resumed
        // from. Only step the PC when the byte there really is a breakpoint
        // instruction: a displaced one belongs to whoever installed it, and
        // stepping past it would resume inside the instruction it replaced.
        if stop.exception_code == STATUS_BREAKPOINT
            && breakpoint_instruction_at(framing, arch, stop.processor, stop.program_counter)
        {
            advance_pc_past_breakpoint(
                framing,
                &self.register_map,
                arch,
                stop.processor,
                stop.program_counter,
            )?;
        }
        continue_transparent_state_change(framing, arch, stop)
    }
}

/// Handle to the background servicing pump (see [`run_pump`])
pub struct PumpHandle {
    pub join: JoinHandle<KdFraming<KdTransport>>,
    pub stop_rx: Receiver<std::result::Result<StateChange, String>>,
    pub shutdown: Arc<AtomicBool>,
    /// Set by the pump the instant it places a result in `stop_rx` and exits.
    /// Lets the foreground tell "running" from "stopped but not yet drained"
    /// without consuming the result (see `KdBackend::has_pending_stop`).
    pub reported_stop: Arc<AtomicBool>,
    /// Raised by the foreground before it writes a break-in byte, so the
    /// pump reports the stop instead of absorbing it as post-continue noise.
    pub breakin_requested: Arc<AtomicBool>,
    /// See [`ContinueDrain::absorbed_windows`].
    pub absorbed_windows: Arc<Mutex<Vec<Range<u64>>>>,
}

/// The pump's side of its link to the foreground: where it reports the stop
/// and how it learns to shut down.
pub struct PumpLink {
    pub stop_tx: mpsc::Sender<std::result::Result<StateChange, String>>,
    pub shutdown: Arc<AtomicBool>,
    /// See [`PumpHandle::reported_stop`].
    pub reported_stop: Arc<AtomicBool>,
}

/// Background servicing pump. While the VM runs this thread owns the framing
/// and is the *sole* socket reader: it ACKs and prints debug I/O as it arrives,
/// which keeps the connection live so the kernel never marks the debugger absent
/// (`KdDebuggerNotPresent`). It reports the first state-change to the foreground
/// before exiting, handing the framing back via its join value.
///
/// Break-in bytes for an explicit interrupt are written from the foreground via
/// a cloned socket fd, so they don't need the framing this thread holds
pub fn run_pump(
    mut framing: KdFraming<KdTransport>,
    arch: Arch,
    link: PumpLink,
    reconnect_assist_delay: Option<Duration>,
    debug_log: DebugLog,
    mut drain: Option<ContinueDrain>,
) -> KdFraming<KdTransport> {
    // Flag the result the moment it lands in the channel, before we exit, so a
    // concurrent foreground `is_running()`/status read sees "stopped, undrained"
    // rather than the stale running value.
    let report = |result| {
        link.reported_stop.store(true, Ordering::SeqCst);
        let _ = link.stop_tx.send(result);
    };
    // Persists across poll iterations: once the fatal-error print is seen, the
    // next state-change is surfaced even if a timeout intervened first
    let mut bugcheck = false;
    let reconnect_assist_at = reconnect_assist_delay.map(|delay| Instant::now() + delay);
    let mut bugcheck_capture = BugcheckCapture::default();
    let mut next_assist_breakin = Instant::now();
    let mut assist_breakin_count = 0u32;
    let mut assisted_breakin_pending = false;
    while !link.shutdown.load(Ordering::SeqCst) {
        // Request handlers leave a longer timeout installed. Restore the poll
        // interval to keep shutdown and assist-poke scheduling responsive.
        let _ = framing.transport_mut().set_read_timeout(Some(PUMP_POLL));
        // Bound each await to a poll interval so assist-poke scheduling runs on
        // time even while boot traffic streams in continuously (otherwise the
        // WouldBlock branch below, where assists are sent, never runs).
        match await_state_change(
            &mut framing,
            AwaitStateOptions {
                arch: Some(arch),
                saw_kd_refresh: None,
                filter: StateChangeFilter::Runtime,
                bugcheck: Some(&mut bugcheck),
                bugcheck_capture: Some(&mut bugcheck_capture),
                deadline: Some(Instant::now() + PUMP_POLL),
                debug_log: Some(&debug_log),
            },
        ) {
            Ok(mut stop) => {
                stop.assisted_breakin = assisted_breakin_pending;
                if let Some(drain) = drain.as_mut()
                    && drain.is_spurious(&stop)
                {
                    if let Err(e) = drain.absorb(&mut framing, arch, &stop) {
                        // The target is still halted at this stop, so hand it to
                        // the foreground as a real one; reporting the error
                        // instead would leave the backend believing it runs.
                        kd_trace!("kd: pump: absorbing re-break failed: {e}");
                        report(Ok(stop));
                        break;
                    }
                    continue;
                }
                report(Ok(stop));
                break;
            }
            Err(Error::Io(e)) if is_temporary_io_error(e.kind()) => {
                // The re-break a stale break-in causes lands within a clock
                // tick of the resume; an idle gap means there is none.
                drain = None;
                // Idle gap between packets. After a reboot/reset, KDCOM may be
                // waiting for the debugger to break in before it emits the
                // state-change we need to rediscover the new kernel.
                let now = Instant::now();
                let reconnect_assist_ready =
                    reconnect_assist_at.is_some_and(|assist_at| now >= assist_at);
                if reconnect_assist_ready || framing.peer_reset_seen() {
                    if let Err(e) = pump_assist_breakin(
                        &mut framing,
                        &mut next_assist_breakin,
                        &mut assist_breakin_count,
                    ) {
                        report(Err(e.to_string()));
                        break;
                    }
                    assisted_breakin_pending = true;
                } else {
                    next_assist_breakin = Instant::now();
                    assist_breakin_count = 0;
                }
            }
            Err(e) => {
                report(Err(e.to_string()));
                break;
            }
        }
    }
    framing
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::arch::amd64;
    use crate::backend::kd::api::test_wire::{ack_then_reply, build_reply, first_outbound_id};
    use crate::backend::kd::framing::INITIAL_PACKET_ID;
    use crate::backend::kd::transport::serial_pair;

    #[test]
    fn advance_pc_refuses_a_program_counter_that_moved_since_the_decision() {
        let register_map = Arch::Amd64.register_map();
        let mut guest_context = vec![0u8; amd64::CONTEXT_SIZE];
        register_map
            .write_u64("rip", &mut guest_context, 0xffff_f800_0011_2233)
            .unwrap();
        let reply = build_reply(api::DBGKD_GET_CONTEXT, 0, &[], &guest_context);
        let stream = ack_then_reply(first_outbound_id(), INITIAL_PACKET_ID, &reply);

        let (local, mut peer) = serial_pair().unwrap();
        peer.write_all(&stream).unwrap();
        let mut framing = KdFraming::new(KdTransport::Serial(local));

        let error = advance_pc_past_breakpoint(
            &mut framing,
            register_map,
            Arch::Amd64,
            0,
            0xffff_f800_0011_0000,
        )
        .unwrap_err();

        match error {
            Error::Kd(message) => assert!(
                message.contains("the PC moved"),
                "unexpected message: {message}"
            ),
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
