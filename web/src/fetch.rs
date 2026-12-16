//! Symbol downloads through the page: the module has no sockets, so the
//! page fetches each URL (from its own origin, where `/symbols` is proxied
//! to Microsoft's server, so no request needs CORS) and the module waits on
//! it in short steps. A batch's URLs are all started at once (see
//! [`Fetcher::prefetch`]) and taken in the order ntoseye asks for them.
//!
//! ntoseye takes a batch's downloads one at a time here (there are no
//! threads), so its own bar would show only the one it waits on. The
//! fetcher draws them instead: a line for each request the page has under
//! way, as a native session shows its parallel downloads, redrawn while
//! ntoseye waits on any of them.

use std::collections::HashMap;
use std::sync::Mutex;

use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use ntoseye::base::error::{Error, Result};
use ntoseye::nt::symbols::download::{Fetcher, set_fetcher};

use crate::progress;

/// How long [`PageFetcher::get`] waits before reporting progress again.
const WAIT_MS: u32 = 100;

#[link(wasm_import_module = "ntoseye_host")]
unsafe extern "C" {
    /// Start fetching `url`: a handle for the calls below.
    fn http_start(url: *const u8, url_len: usize) -> u32;
    /// How `handle`'s request stands, without waiting: 0 while it runs, the
    /// HTTP status once it is done, or 1 when it failed without a response.
    /// Stores the bytes received so far and the body's whole length
    /// (`u64::MAX` while that is unknown) at `counts`; once done, the bytes
    /// received are the body's length.
    fn http_poll(handle: u32, counts: *mut [u64; 2]) -> u32;
    /// Block until a request finishes, or `ms` milliseconds pass.
    fn http_wait(ms: u32);
    /// Copy the finished request's body, `len` bytes, to `dst`.
    fn http_body(handle: u32, dst: *mut u8, len: usize);
    /// Forget `handle`'s request, stopping it if it still runs.
    fn http_release(handle: u32);
}

const RUNNING: u32 = 0;
const NO_RESPONSE: u32 = 1;

/// Install the page's fetcher for every download ntoseye makes.
pub fn install() {
    // Installed by the first open; later ones find it there.
    let _ = set_fetcher(Box::new(PageFetcher {
        started: Mutex::default(),
        bars: MultiProgress::with_draw_target(progress::page_target()),
    }));
}

/// One request the page runs, released when dropped.
struct Request(u32);

impl Request {
    fn start(url: &str) -> Self {
        // SAFETY: `url` is valid for its length.
        Self(unsafe { http_start(url.as_ptr(), url.len()) })
    }

    fn poll(&self) -> (u32, u64, Option<u64>) {
        let mut counts = [0u64; 2];
        // SAFETY: `counts` is writable; the page writes only it.
        let status = unsafe { http_poll(self.0, &mut counts) };
        (
            status,
            counts[0],
            (counts[1] != u64::MAX).then_some(counts[1]),
        )
    }

    fn body(&self, len: u64) -> Result<Vec<u8>> {
        // A body the module's memory cannot hold fails its download, rather
        // than the allocation aborting the module.
        let too_large = || Error::DebugInfo(format!("a {len}-byte body does not fit in memory"));
        let len = usize::try_from(len).map_err(|_| too_large())?;
        let mut body = Vec::new();
        body.try_reserve_exact(len).map_err(|_| too_large())?;
        body.resize(len, 0);
        // SAFETY: `body` is writable for the `len` bytes the page copies.
        unsafe { http_body(self.0, body.as_mut_ptr(), body.len()) };
        Ok(body)
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // SAFETY: the handle came from `http_start` and is released once.
        unsafe { http_release(self.0) };
    }
}

/// A download ntoseye's own bars show: [`progress`] leaves these hidden.
pub const DOWNLOAD_LABEL: &str = "downloading symbols";

/// A request with its line among the page's download bars, shown once the
/// body's length is known (or some of it has come) and gone once it is
/// done. Shown before, a bar of length 0 is a full one, and a file the
/// server does not have, or one still queued in the browser, draws none.
struct Download {
    request: Request,
    name: String,
    bars: MultiProgress,
    bar: Option<ProgressBar>,
}

impl Download {
    fn start(url: &str, bars: &MultiProgress) -> Self {
        Self {
            request: Request::start(url),
            name: url.rsplit('/').next().unwrap_or(url).to_owned(),
            bars: bars.clone(),
            bar: None,
        }
    }

    /// Poll the request and redraw its line.
    fn update(&mut self) -> (u32, u64, Option<u64>) {
        let (status, received, total) = self.request.poll();
        if status != RUNNING {
            self.hide();
        } else if total.is_some() || received > 0 {
            let bar = self.bar.get_or_insert_with(|| {
                let bar = self.bars.add(ProgressBar::new(0));
                // ntoseye's style for a download (nt::symbols::download).
                if let Ok(style) =
                    ProgressStyle::with_template("{msg} [{bar:40}] {bytes}/{total_bytes} ({eta})")
                {
                    bar.set_style(style.progress_chars("#-"));
                }
                bar.set_message(format!("{:<32}", self.name));
                bar
            });
            bar.set_length(total.unwrap_or(received));
            bar.set_position(received);
        }
        (status, received, total)
    }

    fn hide(&mut self) {
        if let Some(bar) = self.bar.take() {
            bar.finish_and_clear();
            self.bars.remove(&bar);
        }
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        self.hide();
    }
}

struct PageFetcher {
    /// The batch's requests not yet asked for, by URL.
    started: Mutex<HashMap<String, Download>>,
    /// A line for each download under way.
    bars: MultiProgress,
}

impl Fetcher for PageFetcher {
    fn get(&self, url: &str, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<Vec<u8>> {
        let started = self.started.lock().unwrap().remove(url);
        let mut download = started.unwrap_or_else(|| Download::start(url, &self.bars));
        let (status, received) = loop {
            let (status, received, total) = download.update();
            progress(received, total);
            // The batch's other downloads run on meanwhile.
            for other in self.started.lock().unwrap().values_mut() {
                other.update();
            }
            if status != RUNNING {
                break (status, received);
            }
            // SAFETY: an import that only blocks.
            unsafe { http_wait(WAIT_MS) };
        };
        match status {
            200..300 => download.request.body(received),
            NO_RESPONSE => Err(Error::DebugInfo(format!("{url}: request failed"))),
            status => Err(Error::DebugInfo(format!("{url}: HTTP status {status}"))),
        }
    }

    fn prefetch(&self, urls: &[String]) {
        let mut started = self.started.lock().unwrap();
        // Keep what is already running; drop (and stop) what is not asked for.
        let mut previous = std::mem::take(&mut *started);
        for url in urls {
            let download =
                (previous.remove(url)).unwrap_or_else(|| Download::start(url, &self.bars));
            started.insert(url.clone(), download);
        }
    }
}
