//! Stand-ins for what a WASI sandbox (the `web/` build) does not have: no
//! other process, socket, pipe, file map or machine name. Each takes the
//! name and the calls of the native item it replaces, so the modules that
//! use one only import it from here; the types are uninhabited where the
//! thing can never be opened, so every call on one is unreachable.

use std::io::{self, Read, Write};
use std::time::Duration;

use crate::base::error::{Error, Result};
use crate::base::memory::MemoryOps;
use crate::base::types::PhysAddr;

/// A VM's RAM, read from its process: a sandbox has no other process to
/// read, so the handle never exists and the live memory backend reports
/// that it found no VM.
pub enum VmHandle {}

impl VmHandle {
    pub fn new() -> Result<Self> {
        Err(Error::VmNotFound)
    }

    pub fn guest_debug_aborts_vm(&self) -> bool {
        match *self {}
    }

    pub fn describe(&self) -> String {
        match *self {}
    }

    pub fn ram_base(&self) -> u64 {
        match *self {}
    }

    pub fn ram_size(&self) -> u64 {
        match *self {}
    }

    pub fn ram_runs(&self) -> Vec<(u64, u64)> {
        match *self {}
    }
}

impl MemoryOps<PhysAddr> for VmHandle {
    fn read_bytes(&self, _addr: PhysAddr, _buf: &mut [u8]) -> Result<()> {
        match *self {}
    }

    fn write_bytes(&self, _addr: PhysAddr, _buf: &[u8]) -> Result<()> {
        match *self {}
    }
}

/// The KDCOM stream: there is no socket or pipe to reach one through, so
/// the KD backend builds but never connects.
pub enum SerialStream {}

impl SerialStream {
    pub fn connect(_path: &str) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a WASI build has no KD serial transport",
        ))
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        match *self {}
    }

    pub fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        match *self {}
    }
}

impl Read for SerialStream {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        match *self {}
    }
}

impl Write for SerialStream {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        match *self {}
    }

    fn flush(&mut self) -> io::Result<()> {
        match *self {}
    }
}

/// The per-target instance lock: a module is the only instance its sandbox
/// holds, and has no lock to share with another, so it always holds.
pub struct SingleInstance;

impl SingleInstance {
    pub fn new(_key: &str) -> std::result::Result<Self, std::convert::Infallible> {
        Ok(Self)
    }

    pub fn is_single(&self) -> bool {
        true
    }
}

/// A file read into memory, for a target with no `mmap` (`memmap2` builds
/// for WASI but refuses every map at run time): the same `map` and slice
/// access as [`memmap2::Mmap`], so the readers need no second path.
pub struct Mmap(Box<[u8]>);

impl Mmap {
    /// Read all of `file`. `unsafe` only to match `memmap2::Mmap::map`,
    /// whose callers this serves unchanged.
    ///
    /// # Safety
    ///
    /// None: the bytes are copied, so a later change to the file is not seen.
    pub unsafe fn map(file: &std::fs::File) -> io::Result<Self> {
        let mut bytes = Vec::new();
        let mut file = file;
        file.read_to_end(&mut bytes)?;
        Ok(Self(bytes.into_boxed_slice()))
    }
}

impl std::ops::Deref for Mmap {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Mmap {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// The machine's name, for `file://` links: a module has none to give.
#[cfg(feature = "repl")]
pub fn hostname() -> String {
    String::new()
}
