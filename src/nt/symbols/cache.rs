//! The managed on-disk cache: its location and symbol-store layout, module
//! identities persisted across sessions, and complete module images kept in it.

use super::download::{download_job, install_local_file};
use super::ntoseye_home;
use super::{DownloadJob, ImageFetch, SymbolSource, SymbolStore};
use crate::base::mapped::Mmap;
use crate::{
    base::{
        error::{Error, Result},
        notice::Notice,
        output,
    },
    nt::{
        guest::ModuleInfo,
        pe::{
            PeImage, headers_match_relocated, image_file_identity, pe_headers_end,
            read_pe_image_from_file,
        },
    },
};
use indicatif::ProgressBar;
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, mpsc},
};

pub(super) fn symbols_directory() -> Option<PathBuf> {
    let symbols_path = ntoseye_home()?.join("symbols");
    // SymSrv treats a directory as a symbol store only when `pingme.txt`
    // exists at its root; Ghidra also wants `000admin` (symstore's
    // transaction directory) or it guesses the layout and warns.
    std::fs::create_dir_all(symbols_path.join("000admin")).ok()?;
    let pingme = symbols_path.join("pingme.txt");
    if !pingme.exists() {
        File::create(pingme).ok()?;
    }
    Some(symbols_path)
}

/// Where a symbol store keeps `file_name` under `key`: the layout DbgHelp,
/// symstore, and the public symbol servers share, so the cache is a store
/// any of them can read and any of theirs can serve as the cache.
pub(super) fn store_path(root: &Path, file_name: &str, key: &str) -> PathBuf {
    root.join(file_name).join(key).join(file_name)
}

/// The key a symbol store files an image under: its `TimeDateStamp` and
/// `SizeOfImage`, in hex.
pub fn image_key(time_date_stamp: u32, size_of_image: u32) -> String {
    format!("{time_date_stamp:08X}{size_of_image:X}")
}

/// The first file in the local symbol stores `roots` that is image
/// `file_name` of the build `time_date_stamp`/`size_of_image`: at its
/// symbol-store path, or bare at a store's root as a copy from the guest
/// lands. Each candidate's own header must carry the key, since a bare file
/// can be any build.
pub fn find_image_in_local_stores<'a>(
    roots: impl IntoIterator<Item = &'a Path>,
    file_name: &str,
    time_date_stamp: u32,
    size_of_image: u32,
) -> Option<PathBuf> {
    let key = image_key(time_date_stamp, size_of_image);
    roots
        .into_iter()
        .flat_map(|root| [store_path(root, file_name, &key), root.join(file_name)])
        .find(|candidate| {
            image_identity_at(candidate)
                .is_some_and(|(_, stamp, size)| stamp == time_date_stamp && size == size_of_image)
        })
}

/// The identity [`image_file_identity`] gives the file at `path`, when it is
/// a readable PE file.
fn image_identity_at(path: &Path) -> Option<(String, u32, u32)> {
    let file = File::open(path).ok()?;
    // SAFETY: the map is read for this call only; a file changed under it
    // reads as some other header, which the caller's key check rejects.
    let data = unsafe { Mmap::map(&file) }.ok()?;
    image_file_identity(path, &data).ok()
}

/// Copy the PE file at `source` into the symbol store at `root`, under the
/// name and key its own header gives ([`image_file_identity`]), and return
/// where it went. For an image no symbol server has, such as the Windows
/// hypervisor's, copied from the guest.
pub fn import_image_into(root: &Path, source: &Path) -> Result<PathBuf> {
    let (name, time_date_stamp, size_of_image) = image_identity_at(source).ok_or_else(|| {
        Error::InvalidArgument(format!("{} is not a readable PE file", source.display()))
    })?;
    let destination = store_path(root, &name, &image_key(time_date_stamp, size_of_image));
    install_local_file(source, &destination)?;
    Ok(destination)
}

/// The image identity the symbol server keys on: file name, `TimeDateStamp`,
/// `SizeOfImage`. The loader's module record carries all three.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ModuleIdentity {
    pub(super) name: String,
    pub(super) time_date_stamp: u32,
    pub(super) size_of_image: u32,
}

impl ModuleIdentity {
    pub(super) fn of(module: &ModuleInfo) -> Option<Self> {
        Some(Self {
            name: SymbolStore::symbol_server_file_name(&module.name).to_ascii_lowercase(),
            time_date_stamp: module.time_date_stamp?,
            size_of_image: module.size,
        })
    }
}

/// What [`SymbolStore::build_download_job`] needs to name a PDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PdbReference {
    pub(super) server_name: String,
    pub(super) guid: u128,
    pub(super) age: u32,
}

/// Module identity to PDB map persisted across sessions, one tab-separated
/// line per module, so a module seen before is identified without reading
/// its headers, debug directory, and CodeView record from the target.
pub(super) struct ModuleIdentities {
    path: Option<PathBuf>,
    entries: std::sync::Mutex<HashMap<ModuleIdentity, PdbReference>>,
}

impl ModuleIdentities {
    pub(super) fn open(path: Option<PathBuf>) -> Self {
        let entries = path
            .as_deref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|text| text.lines().filter_map(Self::parse_line).collect())
            .unwrap_or_default();
        Self {
            path,
            entries: std::sync::Mutex::new(entries),
        }
    }

    fn parse_line(line: &str) -> Option<(ModuleIdentity, PdbReference)> {
        let mut fields = line.split('\t');
        let name = fields.next()?.to_string();
        let time_date_stamp = u32::from_str_radix(fields.next()?, 16).ok()?;
        let size_of_image = u32::from_str_radix(fields.next()?, 16).ok()?;
        let guid = u128::from_str_radix(fields.next()?, 16).ok()?;
        let age = u32::from_str_radix(fields.next()?, 16).ok()?;
        let server_name = fields.next()?.to_string();
        if fields.next().is_some() || name.is_empty() || server_name.is_empty() {
            return None;
        }
        Some((
            ModuleIdentity {
                name,
                time_date_stamp,
                size_of_image,
            },
            PdbReference {
                server_name,
                guid,
                age,
            },
        ))
    }

    fn format_line(identity: &ModuleIdentity, reference: &PdbReference) -> String {
        format!(
            "{}\t{:08x}\t{:x}\t{:032X}\t{:X}\t{}\n",
            identity.name,
            identity.time_date_stamp,
            identity.size_of_image,
            reference.guid,
            reference.age,
            reference.server_name
        )
    }

    pub(super) fn get(&self, identity: &ModuleIdentity) -> Option<PdbReference> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(identity)
            .cloned()
    }

    /// Record a module's PDB. A failure to persist only costs the next
    /// session the reads this one already paid.
    pub(super) fn insert(&self, identity: ModuleIdentity, reference: PdbReference) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.get(&identity) == Some(&reference) {
            return;
        }
        let line = Self::format_line(&identity, &reference);
        let replaced = entries.insert(identity, reference).is_some();
        if let Some(path) = &self.path {
            let _ = if replaced {
                Self::write_all(path, &entries)
            } else {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut file| file.write_all(line.as_bytes()))
            };
        }
    }

    /// Drop a module whose recorded PDB could not be loaded.
    pub(super) fn remove(&self, identity: &ModuleIdentity) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.remove(identity).is_some()
            && let Some(path) = &self.path
        {
            let _ = Self::write_all(path, &entries);
        }
    }

    fn write_all(path: &Path, entries: &HashMap<ModuleIdentity, PdbReference>) -> io::Result<()> {
        let text: String = entries
            .iter()
            .map(|(identity, reference)| Self::format_line(identity, reference))
            .collect();
        std::fs::write(path, text)
    }
}

impl SymbolStore {
    /// Ensure the module's on-disk PE image (matched by TimeDateStamp +
    /// SizeOfImage, the symbol-server image key) is in the image cache,
    /// downloading it if absent, and return its path.
    pub fn ensure_module_image_on_disk(
        &self,
        image_file_name: &str,
        time_date_stamp: u32,
        size_of_image: u32,
    ) -> Result<PathBuf> {
        let job = self.build_image_download_job(image_file_name, time_date_stamp, size_of_image)?;
        match self.local_image(&job, time_date_stamp, size_of_image) {
            Some(local) => install_local_file(&local, &job.path)?,
            None => download_job(&job, output::progress_bar(0, "downloading symbols"))?,
        }
        Ok(job.path)
    }

    /// Copy the PE file at `source` into the cache under its own key (see
    /// [`import_image_into`]) and return its cache path. A copy already
    /// expanded this session is dropped, so the next lookup reads the file.
    pub fn import_image(&self, source: &Path) -> Result<PathBuf> {
        let root = symbols_directory().ok_or(Error::StorageNotFound)?;
        let path = import_image_into(&root, source)?;
        self.on_disk_images.remove(&path);
        self.unavailable.lock().remove(&path);
        Ok(path)
    }

    /// Where `job`'s image already is on this machine: the cache, or a local
    /// symbol store on the symbol path.
    fn local_image(
        &self,
        job: &DownloadJob,
        time_date_stamp: u32,
        size_of_image: u32,
    ) -> Option<PathBuf> {
        if !job.needs_download() {
            return Some(job.path.clone());
        }
        let roots: Vec<PathBuf> = self
            .symbol_sources()
            .into_iter()
            .filter_map(|source| match source {
                SymbolSource::LocalDirectory(root) => Some(root),
                SymbolSource::Cache | SymbolSource::Http(_) => None,
            })
            .collect();
        find_image_in_local_stores(
            roots.iter().map(PathBuf::as_path),
            &job.filename,
            time_date_stamp,
            size_of_image,
        )
    }

    /// The module image's path when it is already in the cache; otherwise
    /// `None`, with the download queued for a background thread (once, however
    /// often this is asked) and its outcome reported through the store's
    /// notices. An image whose download failed is not queued again until
    /// `.reload` or a change of the symbol path (see
    /// [`Self::forget_unavailable`]); asking for it returns why it failed. For
    /// callers that must answer at once, such as a protocol request with a
    /// client-side timeout.
    pub fn image_or_fetch_later(
        self: &Arc<Self>,
        image_file_name: &str,
        time_date_stamp: u32,
        size_of_image: u32,
    ) -> Result<Option<PathBuf>> {
        let job = self.build_image_download_job(image_file_name, time_date_stamp, size_of_image)?;
        self.fetch_image_later(job)
    }

    /// The image `job` names when it is already in place; otherwise `None`,
    /// with `job` queued as [`Self::image_or_fetch_later`] describes.
    pub fn fetch_image_later(self: &Arc<Self>, job: DownloadJob) -> Result<Option<PathBuf>> {
        if !job.needs_download() {
            return Ok(Some(job.path));
        }
        {
            // Checked under the fetch set's lock: the worker records a
            // failure before it takes the path out of the set, so a request
            // cannot slip between the two and queue the image again.
            let mut fetches = self.image_fetches.lock();
            if let Some(reason) = self.unavailable(&job) {
                return Err(Error::DebugInfo(reason));
            }
            if !fetches.insert(job.path.clone()) {
                return Ok(None);
            }
        }
        let path = job.path.clone();
        let name = job.filename.clone();
        if let Err(error) = self.queue_image_fetch(job) {
            self.image_fetches.lock().remove(&path);
            return Err(Error::DebugInfo(format!(
                "could not start the background fetch of {name}: {error}"
            )));
        }
        self.push_notice(Notice::info(format!("fetching {name} in the background")));
        Ok(None)
    }

    /// Hand `job` to the background fetch worker, starting it on first use.
    /// The worker holds the store weakly, so it ends once the store is gone.
    fn queue_image_fetch(self: &Arc<Self>, job: DownloadJob) -> io::Result<()> {
        let mut queue = self.image_queue.lock();
        let sender = match &mut *queue {
            Some(sender) => sender,
            None => {
                let (sender, jobs) = mpsc::channel::<DownloadJob>();
                let store = Arc::downgrade(self);
                std::thread::Builder::new()
                    .name("ntoseye-image-fetch".to_string())
                    .spawn(move || {
                        for job in jobs {
                            let outcome = download_job(&job, ProgressBar::hidden());
                            let Some(store) = store.upgrade() else {
                                return;
                            };
                            let name = &job.filename;
                            let notice = match outcome {
                                Ok(()) => {
                                    Notice::info(format!("background fetch finished for {name}"))
                                }
                                Err(error) => {
                                    // Any failure, not only a server's
                                    // "not found", as a download in the
                                    // foreground does: every gdb client asks
                                    // for every loaded module's image when it
                                    // connects, so an image no server has, or
                                    // a host offline, would cost a request
                                    // and two notices per module per client.
                                    // `.reload` or a new symbol path retries.
                                    let error = error.to_string();
                                    store.remember_unavailable(&job, &error);
                                    Notice::warning(format!(
                                        "background fetch failed for {name}: {error}"
                                    ))
                                }
                            };
                            store.image_fetches.lock().remove(&job.path);
                            store.push_notice(notice);
                        }
                    })?;
                queue.insert(sender)
            }
        };
        sender
            .send(job)
            .map_err(|_| io::Error::other("the background fetch worker has stopped"))
    }

    /// The module's complete on-disk PE image from the image cache, expanded
    /// once per session, looked for where `fetch` allows when absent. Lets
    /// the unwinder read unwind tables without the target, or recover them
    /// when the in-memory `.pdata` is paged out or, as in the Windows
    /// hypervisor, never mapped. A copy in a local store is read in place.
    /// A download that fails is not tried again until `.reload` or a change
    /// of the symbol path (see [`Self::forget_unavailable`]).
    pub fn module_image_on_disk(
        &self,
        image_file_name: &str,
        time_date_stamp: u32,
        size_of_image: u32,
        fetch: ImageFetch,
    ) -> Result<Arc<PeImage>> {
        let job = self.build_image_download_job(image_file_name, time_date_stamp, size_of_image)?;
        if let Some(image) = self.on_disk_images.get(&job.path) {
            return Ok(Arc::clone(&image));
        }
        let path = match fetch {
            ImageFetch::CacheOnly => job.path.clone(),
            ImageFetch::Local | ImageFetch::Download => {
                match self.local_image(&job, time_date_stamp, size_of_image) {
                    Some(path) => path,
                    None if fetch == ImageFetch::Download => {
                        // A stack walk asks again for every thread it walks
                        // and every walk after, and an image no server has
                        // (any module not Microsoft's) or a host offline
                        // would cost a request each time.
                        if let Some(reason) = self.unavailable(&job) {
                            return Err(Error::DebugInfo(reason));
                        }
                        if let Err(error) =
                            download_job(&job, output::progress_bar(0, "downloading symbols"))
                        {
                            self.remember_unavailable(&job, &error.to_string());
                            return Err(error);
                        }
                        job.path.clone()
                    }
                    None => {
                        return Err(Error::DebugInfo(format!(
                            "{} ({}) is in neither the symbol cache nor a local symbol store",
                            job.filename,
                            image_key(time_date_stamp, size_of_image)
                        )));
                    }
                }
            }
        };
        let image = Arc::new(read_pe_image_from_file(&path)?);
        self.on_disk_images.insert(job.path, Arc::clone(&image));
        Ok(image)
    }

    /// The module's on-disk image when it is the file the image whose
    /// header page is `mapped` was loaded from: found by the header's
    /// `TimeDateStamp` and `SizeOfImage` where `fetch` allows, and opening
    /// with the same headers but for `ImageBase`, which the loader rewrites.
    pub fn module_image_matching(
        &self,
        image_file_name: &str,
        mapped: &[u8],
        fetch: ImageFetch,
    ) -> Option<Arc<PeImage>> {
        use pelite::pe64::{Pe, PeView};
        let view = PeView::from_bytes(mapped).ok()?;
        let disk = self
            .module_image_on_disk(
                image_file_name,
                view.file_header().TimeDateStamp,
                view.optional_header().SizeOfImage,
                fetch,
            )
            .ok()?;
        let end = pe_headers_end(mapped)?;
        headers_match_relocated(disk.headers().get(..end)?, mapped.get(..end)?).then_some(disk)
    }

    pub fn build_image_download_job(
        &self,
        image_file_name: &str,
        time_date_stamp: u32,
        size_of_image: u32,
    ) -> Result<DownloadJob> {
        let server_name = Self::symbol_server_file_name(image_file_name);
        let key = image_key(time_date_stamp, size_of_image);
        let urls = self
            .sources
            .read()
            .iter()
            .filter_map(|source| match source {
                SymbolSource::Http(base) => Some(format!(
                    "{}/{server_name}/{key}/{server_name}",
                    base.trim_end_matches('/')
                )),
                _ => None,
            })
            .collect();
        let storage_dir = symbols_directory().ok_or(Error::StorageNotFound)?;
        let path = store_path(&storage_dir, server_name, &key);

        Ok(DownloadJob {
            urls,
            path,
            filename: server_name.to_string(),
            pdb: None,
        })
    }

    pub(super) fn symbol_server_file_name(path: &str) -> &str {
        path.rsplit(['\\', '/']).next().unwrap_or(path)
    }

    pub(super) fn module_identities(&self) -> &ModuleIdentities {
        self.identities.get_or_init(|| {
            ModuleIdentities::open(symbols_directory().map(|dir| dir.join("identities")))
        })
    }

    /// Record which PDB `job` names for `module`. A module whose record
    /// lacks a `TimeDateStamp` has no identity to key on.
    pub fn remember_module_identity(&self, module: &ModuleInfo, job: &DownloadJob) {
        if let (Some(identity), Some(request)) = (ModuleIdentity::of(module), &job.pdb) {
            self.module_identities().insert(
                identity,
                PdbReference {
                    server_name: request.server_name.clone(),
                    guid: request.identity.guid,
                    age: request.identity.age,
                },
            );
        }
    }

    /// Forget a recorded PDB that failed to load.
    pub fn forget_module_identity(&self, module: &ModuleInfo) {
        if let Some(identity) = ModuleIdentity::of(module) {
            self.module_identities().remove(&identity);
        }
    }
}
