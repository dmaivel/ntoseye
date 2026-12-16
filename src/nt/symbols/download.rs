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
    match acquire_local(job)? {
        Acquisition::Done => Ok(()),
        Acquisition::Download { urls, attempts } => download_from(job, &urls, attempts, &pb),
    }
}

/// What acquiring a job takes once its local sources are checked.
enum Acquisition {
    /// Nothing more: the file is in place.
    Done,
    /// A download from the first of `urls` that has the file; `attempts`
    /// says why each local source did not, for a PDB job's error.
    Download {
        urls: Vec<String>,
        attempts: Vec<String>,
    },
}

/// The local half of acquiring `job`: whether its file is in place, or a
/// local symbol directory has it, and if neither, the URLs to download it
/// from, in order.
fn acquire_local(job: &DownloadJob) -> Result<Acquisition> {
    let Some(request) = &job.pdb else {
        return Ok(if job.needs_download() {
            Acquisition::Download {
                urls: job.urls.clone(),
                attempts: Vec::new(),
            }
        } else {
            Acquisition::Done
        });
    };
    let mut attempts = Vec::new();
    if resolve_local_sources(job, request, &mut attempts, &mut HashSet::new())? {
        return Ok(Acquisition::Done);
    }
    let urls = request
        .sources
        .iter()
        .filter_map(|source| match source {
            SymbolSource::Http(root) => Some(pdb_url(root, request)),
            SymbolSource::Cache | SymbolSource::LocalDirectory(_) => None,
        })
        .collect();
    Ok(Acquisition::Download { urls, attempts })
}

/// The remote half of acquiring `job`: download it from the first of
/// `urls` that has it (for a PDB, with the identity the image records).
fn download_from(
    job: &DownloadJob,
    urls: &[String],
    attempts: Vec<String>,
    pb: &ProgressBar,
) -> Result<()> {
    let result = match &job.pdb {
        Some(request) => download_pdb(job, request, urls, attempts, pb),
        None => download_image(job, urls, pb),
    };
    pb.finish_and_clear();
    result
}

fn download_image(job: &DownloadJob, urls: &[String], pb: &ProgressBar) -> Result<()> {
    let mut last_err = None;
    for url in urls {
        match download_url_to_path(url, &job.path, &job.filename, pb) {
            Ok(()) => return Ok(()),
            Err(error) => last_err = Some(error),
        }
    }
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

/// How a download reaches a symbol server when ntoseye's own HTTP client
/// cannot: an embedder without sockets (a WASI host, say) installs one with
/// [`set_fetcher`], and every download goes through it.
pub trait Fetcher: Send + Sync {
    /// GET `url`'s body, calling `progress` with the bytes received so far
    /// and the whole length (`None` while it is unknown) as they come.
    fn get(&self, url: &str, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<Vec<u8>>;

    /// The URLs a batch of downloads asks for next, in order, for a fetcher
    /// that can start them early, all at once. Each call replaces the last;
    /// a batch ends with an empty one, after which any not asked for since
    /// can be dropped.
    fn prefetch(&self, _urls: &[String]) {}
}

static FETCHER: OnceLock<Box<dyn Fetcher>> = OnceLock::new();

/// Send every download through `fetcher` from now on; false (and `fetcher`
/// unused) if one is already installed.
pub fn set_fetcher(fetcher: Box<dyn Fetcher>) -> bool {
    FETCHER.set(fetcher).is_ok()
}

fn download_url_to_path(url: &str, path: &Path, filename: &str, pb: &ProgressBar) -> Result<()> {
    match FETCHER.get() {
        Some(fetcher) => fetch_to_path(fetcher.as_ref(), url, path, filename, pb),
        None => download_with_client(url, path, filename, pb),
    }
}

/// A download through an installed [`Fetcher`]. Its bar shows once the
/// body's length is known (or a body without one has come): drawn before,
/// a bar of length 0 is a full one, and a missing file draws none.
fn fetch_to_path(
    fetcher: &dyn Fetcher,
    url: &str,
    path: &Path,
    filename: &str,
    pb: &ProgressBar,
) -> Result<()> {
    let style = download_progress_style()?;
    let mut shown = false;
    let body = fetcher.get(url, &mut |received, total| {
        if !shown && (total.is_some() || received > 0) {
            pb.set_style(style.clone());
            pb.set_length(total.unwrap_or(received));
            pb.set_message(format_progress_name(filename));
            shown = true;
        }
        if shown {
            pb.set_position(received);
        }
    })?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = unique_temp_path(path);
    if let Err(error) = std::fs::write(&tmp_path, &body) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// WASI has no sockets, and so no client of ntoseye's own.
#[cfg(target_os = "wasi")]
fn download_with_client(url: &str, _: &Path, _: &str, _: &ProgressBar) -> Result<()> {
    Err(Error::DebugInfo(format!(
        "{url}: no fetcher installed to download with"
    )))
}

#[cfg(not(target_os = "wasi"))]
fn download_with_client(url: &str, path: &Path, filename: &str, pb: &ProgressBar) -> Result<()> {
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

fn download_pdb(
    job: &DownloadJob,
    request: &PdbRequest,
    urls: &[String],
    mut attempts: Vec<String>,
    pb: &ProgressBar,
) -> Result<()> {
    for url in urls {
        let tmp_path = unique_temp_path(&job.path);
        match download_url_to_path(url, &tmp_path, &job.filename, pb) {
            Ok(()) => match validate_pdb_identity(&tmp_path, request.identity) {
                Ok(()) => {
                    if let Some(parent) = job.path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::rename(&tmp_path, &job.path)?;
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
    Err(Error::DebugInfo(format!(
        "no matching PDB found; attempted {}",
        attempts.join("; ")
    )))
}

/// Where the symbol server at `root` keeps `request`'s PDB.
fn pdb_url(root: &str, request: &PdbRequest) -> String {
    format!(
        "{}/{}/{}/{}",
        root.trim_end_matches('/'),
        request.server_name,
        request.identity.symbol_store_key(),
        request.server_name
    )
}

/// `quiet` hides the progress bars: a background fetch must not draw over
/// the prompt of the thread that spawned it.
pub fn download_jobs_parallel(jobs: Vec<DownloadJob>, quiet: bool) -> Vec<Result<PathBuf>> {
    let mp = Arc::new(if quiet {
        MultiProgress::with_draw_target(ProgressDrawTarget::hidden())
    } else {
        MultiProgress::new()
    });

    // Every job's local sources first: a fetcher then hears the URL each
    // remaining job asks for first before any is asked for, to start them
    // all at once.
    let plans: Vec<_> = jobs
        .into_par_iter()
        .map(|job| {
            let plan = acquire_local(&job);
            (job, plan)
        })
        .collect();
    let fetcher = FETCHER.get();
    if let Some(fetcher) = fetcher {
        let first: Vec<String> = plans
            .iter()
            .filter_map(|(_, plan)| match plan {
                Ok(Acquisition::Download { urls, .. }) => urls.first().cloned(),
                Ok(Acquisition::Done) | Err(_) => None,
            })
            .collect();
        fetcher.prefetch(&first);
    }
    let results = plans
        .into_par_iter()
        .map(|(job, plan)| -> Result<PathBuf> {
            if let Acquisition::Download { urls, attempts } = plan? {
                let bar = (!quiet)
                    .then(|| output::native_progress_bar(0, "downloading symbols"))
                    .flatten()
                    .unwrap_or_else(|| mp.add(ProgressBar::new(0)));
                download_from(&job, &urls, attempts, &bar)?;
            }
            Ok(job.path)
        })
        .collect::<Vec<_>>();
    if let Some(fetcher) = fetcher {
        fetcher.prefetch(&[]);
    }
    results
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
