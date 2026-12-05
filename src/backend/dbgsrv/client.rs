//! The connection a live user-mode target is debugged over: one process
//! server, the architecture it reports, and the virtual-memory adapter bound
//! to the attached process handle.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::arch::{Arch, IMAGE_FILE_MACHINE_I386};
use crate::backend::userlive::{MemoryBasicInformation, UserLiveMemory};
use crate::base::error::{Error, Result};
use crate::base::types::VirtAddr;

use super::service::{
    CLOSE_PROC_THREAD_HANDLES, GENERIC_CODE_BREAKPOINTS, GENERIC_DATA_BREAKPOINTS, ProcessServer,
    RpcService, TargetInfo,
};

/// The most one `ReadVirtual` or `WriteVirtual` moves, far below the largest
/// reply the service accepts, so a transfer of any size is a run of calls.
const TRANSFER_CHUNK: usize = 64 * 1024;
/// `HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY)` and `(ERROR_NOACCESS)`: what
/// `ReadVirtual` answers for memory it could not read at all.
const HRESULT_PARTIAL_COPY: u32 = 0x8007_012b;
const HRESULT_NOACCESS: u32 = 0x8007_03e6;

/// A DbgRpc process server connection.
///
/// Every call goes through one lock: DbgRpc's stream has no framing of its
/// own, so a call's header and body cannot interleave with another's. The
/// target is halted while a call is made, so there is nothing to poll in the
/// background; `WaitForEvent` polls with a short timeout instead, which lets
/// the same thread service a break-in request.
pub struct DbgsrvClient {
    server: Mutex<Box<dyn ProcessServer>>,
    /// `DBGSVC_*` flags `Initialize` returned.
    flags: u32,
    info: TargetInfo,
    arch: Arch,
}

impl DbgsrvClient {
    /// Connect `endpoint`, initialize the server, and read the machine it
    /// debugs.
    pub fn connect(endpoint: &str, progress: &mut dyn FnMut(&str)) -> Result<Self> {
        let mut server: Box<dyn ProcessServer> = Box::new(RpcService::connect(endpoint, progress)?);
        let flags = server.initialize()?;
        // The server must be told which connection it serves before it will
        // attach a process.
        let connection = server.connection_info()?;
        let info = server.target_info()?;
        let arch = arch_for(info.machine_type)?;
        let machine = if connection.machine.is_empty() {
            "the remote machine"
        } else {
            &connection.machine
        };
        let transport = if connection.transport.is_empty() {
            String::new()
        } else {
            format!(" ({})", connection.transport)
        };
        let checked = if info.checked_build != 0 {
            " (checked)"
        } else {
            ""
        };
        progress(&format!(
            "dbgsrv: {} target on {machine}{transport}, {} processor(s), Windows {}.{}.{}{checked}",
            arch.label(),
            info.processors,
            info.major_version,
            info.minor_version,
            info.build_number,
        ));
        Ok(Self {
            server: Mutex::new(server),
            flags,
            info,
            arch,
        })
    }

    /// Build a client over a pre-constructed server, for tests.
    #[cfg(test)]
    pub fn with_server(mut server: Box<dyn ProcessServer>, info: TargetInfo) -> Result<Self> {
        let arch = arch_for(info.machine_type)?;
        let flags = server.initialize()?;
        Ok(Self {
            server: Mutex::new(server),
            flags,
            info,
            arch,
        })
    }

    /// The server, for one call. Held for the length of that call.
    pub fn server(&self) -> MutexGuard<'_, Box<dyn ProcessServer>> {
        self.server.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn info(&self) -> &TargetInfo {
        &self.info
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    /// Whether the debugger patches code breakpoints into the process itself,
    /// because the server has no implementation of its own.
    pub fn generic_code_breakpoints(&self) -> bool {
        self.flags & GENERIC_CODE_BREAKPOINTS != 0
    }

    /// Whether the debugger programs data breakpoints in the thread's own
    /// registers, because the server has no implementation of its own.
    pub fn generic_data_breakpoints(&self) -> bool {
        self.flags & GENERIC_DATA_BREAKPOINTS != 0
    }

    /// Whether the debugger owns the process and thread handles a debug event
    /// hands out, and must close them (`DBGSVC_CLOSE_PROC_THREAD_HANDLES`).
    pub fn closes_handles(&self) -> bool {
        self.flags & CLOSE_PROC_THREAD_HANDLES != 0
    }

    pub fn read_virtual(&self, process: u64, address: u64, buf: &mut [u8]) -> Result<()> {
        let mut server = self.server();
        let mut done = 0;
        for chunk in buf.chunks_mut(TRANSFER_CHUNK) {
            let at = address.wrapping_add(done as u64);
            let read = match server.read_virtual(process, at, chunk) {
                Ok(read) => read,
                // Nothing readable at `at`: an address error, as the other
                // memory backends report, not the server's raw HRESULT.
                Err(Error::DbgsrvStatus {
                    status: HRESULT_PARTIAL_COPY | HRESULT_NOACCESS,
                    ..
                }) if done == 0 => return Err(Error::BadVirtualAddress(VirtAddr(at))),
                Err(Error::DbgsrvStatus {
                    status: HRESULT_PARTIAL_COPY | HRESULT_NOACCESS,
                    ..
                }) => return Err(Error::PartialRead(done)),
                Err(error) => return Err(error),
            };
            if read != chunk.len() {
                return Err(Error::PartialRead(done + read.min(chunk.len())));
            }
            done += read;
        }
        Ok(())
    }

    pub fn write_virtual(&self, process: u64, address: u64, buf: &[u8]) -> Result<()> {
        let mut server = self.server();
        let mut done = 0;
        for chunk in buf.chunks(TRANSFER_CHUNK) {
            let written =
                server.write_virtual(process, address.wrapping_add(done as u64), chunk)?;
            if written != chunk.len() {
                return Err(Error::PartialWrite(done + written.min(chunk.len())));
            }
            done += written;
        }
        Ok(())
    }

    /// `VirtualQuery` at `address`: the decoded `MEMORY_BASIC_INFORMATION`.
    pub fn query_virtual(&self, process: u64, address: u64) -> Result<MemoryBasicInformation> {
        let (bytes, used) =
            self.server()
                .query_virtual(process, address, MemoryBasicInformation::SIZE as u32)?;
        let used = (used as usize).min(bytes.len());
        MemoryBasicInformation::decode(&bytes[..used])
    }
}

/// Flag bit set in [`ProcessHandle::exit`] once the process has exited,
/// distinguishing exit code 0 from a live process.
const EXIT_RECORDED: u64 = 1 << 32;

/// A server handle this client owns.
///
/// `dbgsvc` uses `NtWaitForDebugEvent`/`NtContinue`, which do not manage
/// process and thread handles, so a server that reports
/// `DBGSVC_CLOSE_PROC_THREAD_HANDLES` leaves every handle it hands out to the
/// caller. Ownership lives in this type: the handle closes when the object
/// holding it goes away, the way WinDbg's `ThreadInfo`/`ProcessInfo`
/// destructors close theirs. One owner per handle, one close site, and
/// nothing to keep in step by hand.
pub(super) struct OwnedHandle {
    value: u64,
    /// The client to close through; `None` when the server manages the
    /// handles itself, or when there is no handle to close.
    closer: Option<Arc<DbgsrvClient>>,
}

impl OwnedHandle {
    pub(super) fn new(client: Arc<DbgsrvClient>, value: u64) -> Self {
        Self {
            value,
            closer: (value != 0 && client.closes_handles()).then_some(client),
        }
    }

    pub(super) fn value(&self) -> u64 {
        self.value
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if let Some(closer) = self.closer.take() {
            let _ = closer.server().close_handle(self.value);
        }
    }
}

/// Shared process handle and exit status between [`super::DbgsrvBackend`] and
/// [`DbgsrvUserMemory`]: the memory adapter reads the handle, the backend
/// updates it when `CreateProcess` reports one, and both see the exit.
pub(super) struct ProcessHandle {
    handle: AtomicU64,
    exit: AtomicU64,
    /// See [`OwnedHandle`]: the process handle is the caller's to close.
    closer: Option<Arc<DbgsrvClient>>,
}

impl ProcessHandle {
    pub(super) fn new(client: Arc<DbgsrvClient>, handle: u64) -> Self {
        let closer = client.closes_handles().then_some(client);
        Self {
            handle: AtomicU64::new(handle),
            exit: AtomicU64::new(0),
            closer,
        }
    }

    pub(super) fn handle(&self) -> u64 {
        self.handle.load(Ordering::Acquire)
    }

    /// Take the process handle a `CreateProcess` event reports, closing the
    /// one the attach or create call returned: it names the same process, and
    /// the server handed the new one to this client. WinDbg's pending process
    /// does the same when the first event hands over the handle.
    pub(super) fn adopt(&self, handle: u64) {
        if handle == 0 {
            return;
        }
        let previous = self.handle.swap(handle, Ordering::AcqRel);
        if previous != 0 && previous != handle {
            self.close_value(previous);
        }
    }

    /// Close the process handle now, keeping the exit status readable.
    /// Idempotent, so the exit, `prepare_for_exit` and drop can each ask.
    pub(super) fn close(&self) {
        let value = self.handle.swap(0, Ordering::AcqRel);
        if value != 0 {
            self.close_value(value);
        }
    }

    fn close_value(&self, value: u64) {
        if let Some(closer) = &self.closer {
            let _ = closer.server().close_handle(value);
        }
    }

    pub(super) fn exit_code(&self) -> Option<u32> {
        let raw = self.exit.load(Ordering::Acquire);
        (raw & EXIT_RECORDED != 0).then_some(raw as u32)
    }

    pub(super) fn set_exited(&self, code: u32) {
        self.exit
            .store(EXIT_RECORDED | u64::from(code), Ordering::Release);
    }

    pub(super) fn require_alive(&self) -> Result<u64> {
        if let Some(code) = self.exit_code() {
            return Err(Error::ProcessExited(code));
        }
        let handle = self.handle();
        if handle == 0 {
            return Err(Error::Dbgsrv(
                "the process is no longer attached".to_string(),
            ));
        }
        Ok(handle)
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        self.close();
    }
}

/// The memory of the attached process behind a [`DbgsrvClient`], holding the
/// shared process handle internally so layers above never see server handles.
pub struct DbgsrvUserMemory {
    client: Arc<DbgsrvClient>,
    process: Arc<ProcessHandle>,
}

impl DbgsrvUserMemory {
    pub(super) fn new(client: Arc<DbgsrvClient>, process: Arc<ProcessHandle>) -> Self {
        Self { client, process }
    }
}

impl UserLiveMemory for DbgsrvUserMemory {
    fn read(&self, address: u64, buf: &mut [u8]) -> Result<()> {
        let process = self.process.require_alive()?;
        self.client.read_virtual(process, address, buf)
    }

    fn write(&self, address: u64, buf: &[u8]) -> Result<()> {
        let process = self.process.require_alive()?;
        self.client.write_virtual(process, address, buf)
    }

    fn query(&self, address: u64) -> Result<MemoryBasicInformation> {
        let process = self.process.require_alive()?;
        self.client.query_virtual(process, address)
    }
}

/// Map a Windows `IMAGE_FILE_MACHINE_*` value to an [`Arch`], naming an x86
/// server (32-bit Windows) explicitly as unsupported.
fn arch_for(machine_type: u32) -> Result<Arch> {
    if let Ok(machine) = u16::try_from(machine_type) {
        if let Some(arch) = Arch::from_machine_type(machine) {
            return Ok(arch);
        }
        if machine == IMAGE_FILE_MACHINE_I386 {
            return Err(Error::Dbgsrv(
                "the process server runs on 32-bit (x86) Windows, which ntoseye does not \
                 support; a WOW64 process is debugged through the 64-bit dbgsrv.exe on x64 \
                 Windows"
                    .to_string(),
            ));
        }
    }
    Err(Error::Dbgsrv(format!(
        "the server reports machine type {machine_type:#06x}, which is neither AMD64 nor ARM64"
    )))
}

impl std::fmt::Debug for DbgsrvClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbgsrvClient")
            .field("arch", &self.arch)
            .field("flags", &self.flags)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;

    use crate::arch::Arch;

    use super::super::tests::{FakeServer, endpoint, serve};
    use super::super::wire::{Method, stub_index};
    use super::*;

    #[test]
    fn a_transfer_larger_than_a_chunk_round_trips_in_pieces() {
        const ADDRESS: u64 = 0x10_0000;
        let size = 3 * TRANSFER_CHUNK + 123;
        let server = Arc::new(FakeServer::new(Arch::Amd64));
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let endpoint = endpoint(&listener);
        let handle = serve(listener, Arc::clone(&server));
        let client = DbgsrvClient::connect(&endpoint, &mut |_| {}).expect("a connection");

        let written: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        client
            .write_virtual(1, ADDRESS, &written)
            .expect("a chunked write");
        let mut read = vec![0u8; size];
        client
            .read_virtual(1, ADDRESS, &mut read)
            .expect("a chunked read");
        assert!(read == written, "the bytes read back differ");
        drop(client);
        handle.join().expect("the server thread");

        let calls = server.calls.lock().unwrap();
        for method in [Method::WriteVirtual, Method::ReadVirtual] {
            let count = calls
                .iter()
                .filter(|(stub, _)| *stub == stub_index(method))
                .count();
            assert_eq!(count, size.div_ceil(TRANSFER_CHUNK), "{method:?}");
        }
    }
}
