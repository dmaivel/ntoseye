//! A file's bytes as one slice: mapped where the host can map files, read
//! whole on WASI, whose `memmap2` builds but refuses every map at run time.

#[cfg(not(target_os = "wasi"))]
pub use memmap2::Mmap;

/// A file read into memory, for a target with no `mmap`: the same `map` and
/// slice access as [`memmap2::Mmap`], so the readers need no second path.
#[cfg(target_os = "wasi")]
pub struct Mmap(Box<[u8]>);

#[cfg(target_os = "wasi")]
impl Mmap {
    /// Read all of `file`. `unsafe` only to match `memmap2::Mmap::map`,
    /// whose callers this serves unchanged.
    ///
    /// # Safety
    ///
    /// None: the bytes are copied, so a later change to the file is not seen.
    pub unsafe fn map(file: &std::fs::File) -> std::io::Result<Self> {
        use std::io::Read;

        let mut bytes = Vec::new();
        let mut file = file;
        file.read_to_end(&mut bytes)?;
        Ok(Self(bytes.into_boxed_slice()))
    }
}

#[cfg(target_os = "wasi")]
impl std::ops::Deref for Mmap {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(target_os = "wasi")]
impl AsRef<[u8]> for Mmap {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
