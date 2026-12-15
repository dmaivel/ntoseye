//! Acquiring files named by a [`DownloadJob`]: local stores, symbol servers,
//! PDB identity validation, and parallel download with progress.

use super::cache::{store_path, symbols_directory};
use super::{DownloadJob, FORCE_DOWNLOADS, PdbIdentity, PdbRequest, SymbolSource, SymbolStore};
use crate::base::error::{Error, Result};
use crate::base::output;
use dashmap::DashMap;
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};
use rayon::iter::{IntoParallelIterator, ParallelIterator};
use spin::Mutex;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

impl DownloadJob {
    pub fn needs_download(&self) -> bool {
        self.pdb.is_some() || !self.path.exists() || *FORCE_DOWNLOADS.get_or_init(|| false)
    }

    pub(super) fn matches_loaded_identity(&self, ages: &DashMap<u128, u32>) -> bool {
        self.pdb.as_ref().is_some_and(|request| {
            ages.get(&request.identity.guid)
                .is_some_and(|age| *age >= request.identity.age)
        })
    }

    /// Whether the managed cache already holds this job's PDB with the right
    /// identity, so acquiring it needs no source at all (only indexing).
    pub fn cached_pdb_matches(&self) -> bool {
        if *FORCE_DOWNLOADS.get_or_init(|| false) {
            return false;
        }
        self.pdb.as_ref().is_some_and(|request| {
            self.path.is_file() && validate_pdb_identity(&self.path, request.identity).is_ok()
        })
    }

    pub(super) fn expected_identity(&self) -> Option<PdbIdentity> {
        self.pdb.as_ref().map(|request| request.identity)
    }

    /// The identity the PDB must have, for a PDB job.
    pub fn pdb_identity(&self) -> Option<PdbIdentity> {
        self.expected_identity()
    }

    /// The path the image records for its PDB, when it has directories.
    pub fn recorded_pdb_path(&self) -> Option<&str> {
        self.pdb.as_ref()?.recorded_path.as_deref()
    }

    /// Acquire the PDB from the cache or a local symbol directory only,
    /// installing it in the cache: whether one had it.
    pub fn acquire_locally(&self) -> Result<bool> {
        let Some(request) = &self.pdb else {
            return Ok(false);
        };
        resolve_local_sources(self, request, &mut Vec::new(), &mut HashSet::new())
    }

    /// Install `bytes` as this job's PDB in the cache, when they are a PDB
    /// with the identity the image records.
    pub fn install_pdb_bytes(&self, bytes: &[u8]) -> Result<()> {
        let expected = self
            .expected_identity()
            .ok_or_else(|| Error::DebugInfo("not a PDB job".into()))?;
        expected
            .matches(pdb_bytes_identity(bytes)?)
            .map_err(Error::DebugInfo)?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_path = unique_temp_path(&self.path);
        if let Err(error) = std::fs::write(&tmp_path, bytes) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error.into());
        }
        std::fs::rename(tmp_path, &self.path)?;
        Ok(())
    }
}

fn format_progress_name(name: &str) -> String {
    const WIDTH: usize = 32;
    format!("{name:<WIDTH$}")
}

const DOWNLOAD_PROGRESS_TEMPLATE: &str = "{msg} [{bar:40}] {bytes}/{total_bytes} ({eta})";

const TASK_PROGRESS_TEMPLATE: &str = "{msg} [{bar:40}] {pos}/{len}";

fn download_progress_style() -> Result<ProgressStyle> {
    Ok(ProgressStyle::with_template(DOWNLOAD_PROGRESS_TEMPLATE)?.progress_chars("#-"))
}

pub(super) fn task_progress_style() -> ProgressStyle {
    ProgressStyle::with_template(TASK_PROGRESS_TEMPLATE)
        .unwrap()
        .progress_chars("#-")
}

pub(super) fn download_job(job: &DownloadJob, pb: ProgressBar) -> Result<()> {
    if let Some(request) = &job.pdb {
        return resolve_pdb_job(job, request, pb);
    }
    if !job.needs_download() {
        return Ok(());
    }

    let mut last_err = None;
    for url in &job.urls {
        match download_url_to_path(url, &job.path, &job.filename, &pb) {
            Ok(()) => {
                pb.finish_and_clear();
                return Ok(());
            }
            Err(error) => last_err = Some(error),
        }
    }
    pb.finish_and_clear();
    Err(last_err
        .unwrap_or_else(|| Error::DebugInfo("no symbol server URL to download from".into())))
}

/// The one HTTP client every download shares. Building a client reads every
/// root certificate in the system's store (hundreds of files) and starts
/// the thread that drives its requests, and a shared client also keeps its
/// connection to a symbol server open for the next request.
#[cfg(not(target_os = "wasi"))]
fn http_client() -> Result<&'static reqwest::blocking::Client> {
    static CLIENT: LazyLock<std::result::Result<reqwest::blocking::Client, String>> =
        LazyLock::new(|| {
            reqwest::blocking::Client::builder()
                .build()
                .map_err(|error| error.to_string())
        });
    CLIENT
        .as_ref()
        .map_err(|error| Error::DebugInfo(error.clone()))
}

#[cfg(not(target_os = "wasi"))]
fn download_url_to_path(url: &str, path: &Path, filename: &str, pb: &ProgressBar) -> Result<()> {
    let response = http_client()?.get(url).send()?;
    let response = response.error_for_status()?;
    let total_size = response.content_length().unwrap_or(0);

    pb.set_style(download_progress_style()?);
    pb.set_length(total_size);
    pb.set_message(format_progress_name(filename));

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Rename into place: truncating the final path would corrupt concurrent
    // jobs and any existing mmap of it.
    let tmp_path = unique_temp_path(path);
    let mut file = File::create(&tmp_path)?;
    let mut downloaded = pb.wrap_read(response);

    let copied = std::io::copy(&mut downloaded, &mut file);
    drop(file);
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// WASI has no sockets: the embedder fetches the URL for the module (the
/// browser example with a synchronous request from its worker, so a symbol
/// server reached through the page's own origin needs no CORS), and the
/// body is written to the file as a download is.
#[cfg(target_os = "wasi")]
fn download_url_to_path(url: &str, path: &Path, filename: &str, pb: &ProgressBar) -> Result<()> {
    pb.set_style(download_progress_style()?);
    pb.set_message(format_progress_name(filename));
    let body = wasi_http::get(url)?;
    pb.set_length(body.len() as u64);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = unique_temp_path(path);
    if let Err(error) = std::fs::write(&tmp_path, &body) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    std::fs::rename(&tmp_path, path)?;
    pb.set_position(body.len() as u64);
    Ok(())
}

/// The HTTP GET a WASI embedder provides, as the `ntoseye_host` imports.
#[cfg(target_os = "wasi")]
mod wasi_http {
    use crate::base::error::{Error, Result};

    #[link(wasm_import_module = "ntoseye_host")]
    unsafe extern "C" {
        /// Fetch `url`: the HTTP status, or 0 when no response came, with
        /// the body's length stored at `body_len`. The embedder keeps the
        /// body for the [`http_body`] that follows.
        fn http_get(url: *const u8, url_len: usize, body_len: *mut u32) -> u32;
        /// Copy the last [`http_get`]'s body, `len` bytes, to `dst`.
        fn http_body(dst: *mut u8, len: usize);
    }

    pub fn get(url: &str) -> Result<Vec<u8>> {
        let mut len = 0u32;
        // SAFETY: `url` is valid for its length and `len` is writable; the
        // embedder writes only the length.
        let status = unsafe { http_get(url.as_ptr(), url.len(), &mut len) };
        if !(200..300).contains(&status) {
            return Err(Error::DebugInfo(if status == 0 {
                format!("{url}: request failed")
            } else {
                format!("{url}: HTTP status {status}")
            }));
        }
        let mut body = vec![0u8; len as usize];
        // SAFETY: `body` is writable for the `len` bytes the embedder copies.
        unsafe { http_body(body.as_mut_ptr(), body.len()) };
        Ok(body)
    }
}

fn unique_temp_path(path: &Path) -> PathBuf {
    static DOWNLOAD_SEQ: AtomicU64 = AtomicU64::new(0);
    path.with_extension(format!(
        "tmp-{}-{}",
        crate::base::process::process_id(),
        DOWNLOAD_SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

fn pdb_identity(path: &Path) -> Result<PdbIdentity> {
    let file = File::open(path)?;
    let mut pdb = pdb2::PDB::open(file)?;
    let info = pdb.pdb_information()?;
    Ok(PdbIdentity {
        guid: info.guid.as_u128(),
        age: info.age,
    })
}

fn validate_pdb_identity(path: &Path, expected: PdbIdentity) -> std::result::Result<(), String> {
    let actual = pdb_identity(path).map_err(|err| format!("invalid PDB: {err}"))?;
    expected.matches(actual)
}

/// The identity of the PDB `bytes` hold.
pub fn pdb_bytes_identity(bytes: &[u8]) -> Result<PdbIdentity> {
    let mut pdb = pdb2::PDB::open(std::io::Cursor::new(bytes))?;
    let info = pdb.pdb_information()?;
    Ok(PdbIdentity {
        guid: info.guid.as_u128(),
        age: info.age,
    })
}

pub(super) fn local_source_candidates(
    root: &Path,
    server_name: &str,
    identity: PdbIdentity,
) -> Vec<PathBuf> {
    let bare = root.join(server_name);
    let mut candidates = vec![
        bare.clone(),
        store_path(root, server_name, &identity.symbol_store_key()),
    ];
    // Then every PDB of that name further down, as a virtio-win ISO keeps
    // them (`viostor/w11/amd64/viostor.pdb`), except the other builds that
    // the symbol-store layout keeps under the bare name.
    candidates.extend(
        nested_pdbs(root, server_name)
            .into_iter()
            .filter(|path| !path.starts_with(&bare)),
    );
    candidates
}

/// How many directory levels [`index_nested_pdbs`] reads under a local
/// directory on the symbol path.
const NESTED_PDB_DEPTH: usize = 8;

/// The PDB files under a local directory on the symbol path, by lowercased
/// file name.
type NestedPdbs = HashMap<String, Vec<PathBuf>>;

/// Each local directory's [`NestedPdbs`], indexed on the first lookup there
/// and kept until [`forget_nested_pdbs`]: the modules of a kernel look up
/// their PDBs together, and a walk for each would read the whole tree as
/// many times.
static NESTED_PDBS: LazyLock<Mutex<HashMap<PathBuf, Arc<OnceLock<NestedPdbs>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Index each local directory again on its next lookup, to find the PDBs
/// put there since.
pub fn forget_nested_pdbs() {
    NESTED_PDBS.lock().clear();
}

/// The PDB files named `name` (in any case) under `root`.
fn nested_pdbs(root: &Path, name: &str) -> Vec<PathBuf> {
    // Lookups in other directories go on while this one is indexed.
    let index = Arc::clone(NESTED_PDBS.lock().entry(root.to_path_buf()).or_default());
    index
        .get_or_init(|| index_nested_pdbs(root))
        .get(&name.to_ascii_lowercase())
        .cloned()
        .unwrap_or_default()
}

/// Walk `root` for PDB files, [`NESTED_PDB_DEPTH`] levels down. A symbolic
/// link to a directory is not followed: it can lead back up the tree.
fn index_nested_pdbs(root: &Path) -> NestedPdbs {
    let mut pdbs = NestedPdbs::new();
    let mut directories = vec![(root.to_path_buf(), 1)];
    while let Some((directory, depth)) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if depth < NESTED_PDB_DEPTH {
                    directories.push((path, depth + 1));
                }
            } else if path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("pdb"))
                && let Some(name) = entry.file_name().to_str()
            {
                pdbs.entry(name.to_ascii_lowercase())
                    .or_default()
                    .push(path);
            }
        }
    }
    pdbs
}

/// Copy `source` to `destination` in the cache, through a temporary file
/// renamed into place, so a reader never sees a partial file.
pub fn install_local_file(source: &Path, destination: &Path) -> Result<()> {
    if source == destination {
        return Ok(());
    }
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = unique_temp_path(destination);
    if let Err(err) = std::fs::copy(source, &tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    std::fs::rename(tmp_path, destination)?;
    Ok(())
}

/// Try the cache and the local symbol directories in `request`'s sources,
/// in order, noting each miss in `attempts`: whether one had the PDB (it is
/// then in the cache).
fn resolve_local_sources(
    job: &DownloadJob,
    request: &PdbRequest,
    attempts: &mut Vec<String>,
    seen_paths: &mut HashSet<PathBuf>,
) -> Result<bool> {
    let force = *FORCE_DOWNLOADS.get_or_init(|| false);
    for source in &request.sources {
        match source {
            SymbolSource::Cache => {
                if force {
                    attempts.push(format!("{}: skipped by force-download", source));
                    continue;
                }
                seen_paths.insert(job.path.clone());
                if !job.path.is_file() {
                    attempts.push(format!("{}: not found", job.path.display()));
                    continue;
                }
                match validate_pdb_identity(&job.path, request.identity) {
                    Ok(()) => return Ok(true),
                    Err(reason) => attempts.push(format!("{}: {}", job.path.display(), reason)),
                }
            }
            SymbolSource::LocalDirectory(root) => {
                for candidate in
                    local_source_candidates(root, &request.server_name, request.identity)
                {
                    if !seen_paths.insert(candidate.clone()) {
                        continue;
                    }
                    if !candidate.is_file() {
                        attempts.push(format!("{}: not found", candidate.display()));
                        continue;
                    }
                    match validate_pdb_identity(&candidate, request.identity) {
                        Ok(()) => {
                            install_local_file(&candidate, &job.path)?;
                            return Ok(true);
                        }
                        Err(reason) => {
                            attempts.push(format!("{}: {}", candidate.display(), reason))
                        }
                    }
                }
            }
            SymbolSource::Http(_) => {}
        }
    }
    Ok(false)
}

fn resolve_pdb_job(job: &DownloadJob, request: &PdbRequest, pb: ProgressBar) -> Result<()> {
    let mut attempts = Vec::new();
    let mut seen_paths = HashSet::new();
    if resolve_local_sources(job, request, &mut attempts, &mut seen_paths)? {
        return Ok(());
    }

    for source in &request.sources {
        match source {
            SymbolSource::Cache | SymbolSource::LocalDirectory(_) => {}
            SymbolSource::Http(root) => {
                let url = format!(
                    "{}/{}/{}/{}",
                    root.trim_end_matches('/'),
                    request.server_name,
                    request.identity.symbol_store_key(),
                    request.server_name
                );
                let tmp_path = unique_temp_path(&job.path);
                match download_url_to_path(&url, &tmp_path, &job.filename, &pb) {
                    Ok(()) => match validate_pdb_identity(&tmp_path, request.identity) {
                        Ok(()) => {
                            if let Some(parent) = job.path.parent() {
                                std::fs::create_dir_all(parent)?;
                            }
                            std::fs::rename(&tmp_path, &job.path)?;
                            pb.finish_and_clear();
                            return Ok(());
                        }
                        Err(reason) => {
                            let _ = std::fs::remove_file(&tmp_path);
                            attempts.push(format!("{}: {}", url, reason));
                        }
                    },
                    Err(err) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        attempts.push(format!("{}: {}", url, err));
                    }
                }
            }
        }
    }

    pb.finish_and_clear();
    Err(Error::DebugInfo(format!(
        "no matching PDB found; attempted {}",
        attempts.join("; ")
    )))
}

/// `quiet` hides the progress bars: a background fetch must not draw over
/// the prompt of the thread that spawned it.
pub fn download_jobs_parallel(jobs: Vec<DownloadJob>, quiet: bool) -> Vec<Result<PathBuf>> {
    let mp = Arc::new(if quiet {
        MultiProgress::with_draw_target(ProgressDrawTarget::hidden())
    } else {
        MultiProgress::new()
    });

    jobs.into_par_iter()
        .map(|job| {
            let mp = Arc::clone(&mp);
            let bar = (!quiet)
                .then(|| output::native_progress_bar(0, "downloading symbols"))
                .flatten()
                .unwrap_or_else(|| mp.add(ProgressBar::new(0)));
            download_job(&job, bar).map(|_| job.path)
        })
        .collect::<Vec<_>>()
}

impl SymbolStore {
    pub(super) fn build_download_job(
        &self,
        pdb_file_name: &str,
        guid: u128,
        age: u32,
    ) -> Result<(DownloadJob, u128)> {
        let server_name = Self::symbol_server_file_name(pdb_file_name);
        let identity = PdbIdentity { guid, age };
        let key = identity.symbol_store_key();
        let storage_dir = symbols_directory().ok_or(Error::StorageNotFound)?;
        let path = store_path(&storage_dir, server_name, &key);

        // A PDB job is resolved against `sources`, which also covers local
        // stores and compressed files, so it has no fixed URL list.
        let job = DownloadJob {
            urls: Vec::new(),
            path,
            filename: server_name.to_string(),
            pdb: Some(PdbRequest {
                identity,
                server_name: server_name.to_string(),
                sources: self.symbol_sources(),
                recorded_path: (pdb_file_name.contains(['\\', '/']))
                    .then(|| pdb_file_name.to_string()),
            }),
        };

        Ok((job, guid))
    }
}
