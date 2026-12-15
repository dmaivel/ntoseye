// On MSVC, link.exe prints "Creating library ..." for a target that exports
// symbols, which this crate's test binaries do; rustc reports that as
// `linker_messages`. The line says nothing about the build, and the library
// itself is an rlib that never links.
#![cfg_attr(test, allow(linker_messages))]

pub use backend::dbgsrv::DbgsrvTarget;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows, target_os = "wasi")))]
compile_error!("This application only runs on Linux, macOS, Windows, and WASI hosts.");

use crate::backend::dbgsrv::parse_endpoint;
use crate::backend::kd::{self, KdMemorySource};
use crate::base::error::{Error, Result};

pub const DEFAULT_GDB_ADDR: &str = "127.0.0.1:1234";
#[cfg(unix)]
pub const DEFAULT_KD_SOCKET: &str = "/tmp/ntoseye-kd.sock";
#[cfg(windows)]
pub const DEFAULT_KD_SOCKET: &str = r"\\.\pipe\ntoseye-kd";
/// WASI has no KD transport (see `backend::kd::transport`); the name only
/// fills in the default.
#[cfg(target_os = "wasi")]
pub const DEFAULT_KD_SOCKET: &str = "ntoseye-kd";
pub const DEFAULT_KDNET_ADDR: &str = "0.0.0.0:50000";

/// A live debug transport. The one enum every host (CLI, MCP, Python SDK)
/// parses its backend choice into; [`session::Session::open`] builds from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// KD over a serial pipe (Unix socket; Windows named pipe).
    Kd,
    /// KD over UDP (KDNET); needs a key.
    KdNet,
    /// QEMU GDB stub.
    Gdb,
    /// A DbgRpc process server: a live user-mode process.
    DbgSrv,
    /// Passive host-memory introspection, no debug transport.
    Memory,
}

impl Backend {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kd => "kd",
            Self::KdNet => "kdnet",
            Self::Gdb => "gdb",
            Self::DbgSrv => "dbgsrv",
            Self::Memory => "memory",
        }
    }

    /// The transport endpoint used when the host passes no `connect`; `None`
    /// for the passive memory backend, which has no endpoint at all, and for
    /// the process server, which has no default address to find.
    pub const fn default_endpoint(self) -> Option<&'static str> {
        match self {
            Self::Kd => Some(DEFAULT_KD_SOCKET),
            Self::KdNet => Some(DEFAULT_KDNET_ADDR),
            Self::Gdb => Some(DEFAULT_GDB_ADDR),
            Self::DbgSrv | Self::Memory => None,
        }
    }
}

impl std::str::FromStr for Backend {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "kd" => Ok(Self::Kd),
            "kdnet" => Ok(Self::KdNet),
            "gdb" => Ok(Self::Gdb),
            "dbgsrv" => Ok(Self::DbgSrv),
            "memory" => Ok(Self::Memory),
            other => Err(format!(
                "unknown backend '{other}': expected 'kd', 'kdnet', 'gdb', 'dbgsrv', or 'memory'"
            )),
        }
    }
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What to attach to: a crash dump, a live VM over one [`Backend`], or a live
/// user-mode process behind a process server.
#[derive(Clone, Debug)]
pub enum TargetSpec {
    Dump(std::path::PathBuf),
    Live {
        backend: Backend,
        /// Transport endpoint; `None` means the backend's default.
        connect: Option<String>,
        /// KDNET encryption key (four base-36 components).
        kdnet_key: Option<String>,
        /// Initial KD/KDNET handshake timeout in positive integer seconds.
        /// `None` uses `NTOSEYE_KD_TIMEOUT`, or 8 seconds when it is unset.
        kd_handshake_timeout: Option<u64>,
        memory_source: KdMemorySource,
    },
    /// A live user-mode process over a DbgRpc process server (`dbgsrv`).
    Dbgsrv {
        /// The server's endpoint, `tcp:server=<host>,port=<port>`.
        connect: String,
        /// The process to attach to, or to create under the debugger.
        target: DbgsrvTarget,
    },
}

impl TargetSpec {
    /// Reject argument combinations that cannot work before touching any
    /// transport, with the same wording for every host.
    pub fn validate(&self) -> Result<()> {
        let invalid = |message: &str| Error::InvalidArgument(message.to_string());
        let Self::Live {
            backend,
            connect,
            kdnet_key,
            kd_handshake_timeout,
            memory_source,
        } = self
        else {
            if let Self::Dbgsrv { connect, target } = self {
                if connect.trim().is_empty() {
                    return Err(invalid("dbgsrv backend requires a connect endpoint"));
                }
                // The endpoint shape is checked before connecting, so a typo
                // fails here rather than after the server is touched.
                parse_endpoint(connect)?;
                match target {
                    DbgsrvTarget::Attach { pid } if *pid == 0 => {
                        return Err(invalid("a dbgsrv process to attach to needs a nonzero id"));
                    }
                    DbgsrvTarget::Create { command_line } if command_line.trim().is_empty() => {
                        return Err(invalid("a dbgsrv process to create needs a command line"));
                    }
                    DbgsrvTarget::Attach { .. } | DbgsrvTarget::Create { .. } => {}
                }
            }
            return Ok(());
        };
        match backend {
            // A process server debugs a process, which only `Dbgsrv` names.
            Backend::DbgSrv => {
                return Err(invalid(
                    "dbgsrv backend needs a process to attach to or a command line to create",
                ));
            }
            Backend::KdNet if kdnet_key.is_none() => {
                return Err(invalid("kdnet backend requires a key"));
            }
            Backend::Kd | Backend::Gdb | Backend::Memory if kdnet_key.is_some() => {
                return Err(invalid("key is only valid for the kdnet backend"));
            }
            Backend::Memory if connect.is_some() => {
                return Err(invalid("memory backend does not use a connect endpoint"));
            }
            _ => {}
        }
        if !matches!(backend, Backend::Kd | Backend::KdNet)
            && *memory_source != KdMemorySource::Auto
        {
            return Err(invalid(
                "memory_source is only valid for kd and kdnet backends",
            ));
        }
        if let Some(seconds) = kd_handshake_timeout {
            if !matches!(backend, Backend::Kd | Backend::KdNet) {
                return Err(invalid(
                    "kd_handshake_timeout is only valid for kd and kdnet backends",
                ));
            }
            kd::handshake_timeout(*seconds)?;
        }
        Ok(())
    }

    /// The resolved transport endpoint for a live spec (`None` for dumps and
    /// the memory backend).
    pub fn endpoint(&self) -> Option<&str> {
        match self {
            Self::Dump(_) => None,
            Self::Live {
                backend, connect, ..
            } => connect.as_deref().or(backend.default_endpoint()),
            Self::Dbgsrv { connect, .. } => Some(connect),
        }
    }
}

// The layers, bottom to top. Each uses only the layers before it, and
// build.rs fails the build on a reference to a later one (see
// docs/internals/architecture.md for the map and its exceptions).

/// Byte and text helpers, errors, notices, output and the core types.
#[macro_use]
pub mod base;

/// What ntoseye knows about each CPU architecture: part of the base layer.
#[macro_use]
pub mod arch;

/// The debug transports: KD, the GDB stub, host and partition memory.
pub mod backend;

/// The Windows model over a backend: the target, its guest, symbols, stacks,
/// dump formats and breakpoints.
pub mod nt;

/// A debugging session: run control, stops and inspection.
pub mod session;

/// Reports built over a session: `!analyze` triage and the blackbox.
pub mod analysis;

/// The front ends: the REPL, the Python SDK, MCP, DAP, gdbserver and the CLI.
pub mod hosts;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kd_handshake_timeout_is_valid_only_for_kd_backends() {
        for backend in [Backend::Kd, Backend::KdNet, Backend::Gdb, Backend::Memory] {
            let spec = TargetSpec::Live {
                backend,
                connect: None,
                kdnet_key: (backend == Backend::KdNet).then(|| "1.2.3.4".into()),
                kd_handshake_timeout: Some(20),
                memory_source: KdMemorySource::Auto,
            };
            assert_eq!(
                spec.validate().is_ok(),
                matches!(backend, Backend::Kd | Backend::KdNet)
            );
        }
    }

    #[test]
    fn kd_handshake_timeout_rejects_zero_and_deadline_overflow_before_connecting() {
        for seconds in [0, u64::MAX] {
            let spec = TargetSpec::Live {
                backend: Backend::Kd,
                connect: None,
                kdnet_key: None,
                kd_handshake_timeout: Some(seconds),
                memory_source: KdMemorySource::Auto,
            };
            assert!(matches!(spec.validate(), Err(Error::InvalidArgument(_))));
        }
    }
}
