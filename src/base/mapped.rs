//! A file's bytes as one slice: mapped where the host can map files, read
//! whole on WASI (see [`super::wasi::Mmap`]).

#[cfg(target_os = "wasi")]
pub use super::wasi::Mmap;
#[cfg(not(target_os = "wasi"))]
pub use memmap2::Mmap;
