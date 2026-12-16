//! Symbol downloads through the page: the module has no sockets, so the
//! page fetches each URL (from its own origin, where `/symbols` is proxied
//! to Microsoft's server, so no request needs CORS) and the module waits on
//! it in short steps, drawing its progress between them. A batch's URLs
//! are all started at once (see [`Fetcher::prefetch`]) and taken in the
//! order ntoseye asks for them.

use std::collections::HashMap;
use std::sync::Mutex;

use ntoseye::base::error::{Error, Result};
use ntoseye::nt::symbols::download::{Fetcher, set_fetcher};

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
    let _ = set_fetcher(Box::new(PageFetcher::default()));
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
        let len = usize::try_from(len).map_err(|_| Error::DebugInfo("body too large".into()))?;
        let mut body = vec![0u8; len];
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

#[derive(Default)]
struct PageFetcher {
    /// The batch's requests not yet asked for, by URL.
    started: Mutex<HashMap<String, Request>>,
}

impl Fetcher for PageFetcher {
    fn get(&self, url: &str, progress: &mut dyn FnMut(u64, Option<u64>)) -> Result<Vec<u8>> {
        let started = self.started.lock().unwrap().remove(url);
        let request = started.unwrap_or_else(|| Request::start(url));
        let (status, received) = loop {
            let (status, received, total) = request.poll();
            progress(received, total);
            if status != RUNNING {
                break (status, received);
            }
            // SAFETY: an import that only blocks.
            unsafe { http_wait(WAIT_MS) };
        };
        match status {
            200..300 => request.body(received),
            NO_RESPONSE => Err(Error::DebugInfo(format!("{url}: request failed"))),
            status => Err(Error::DebugInfo(format!("{url}: HTTP status {status}"))),
        }
    }

    fn prefetch(&self, urls: &[String]) {
        let mut started = self.started.lock().unwrap();
        // Keep what is already running; drop (and stop) what is not asked for.
        let mut previous = std::mem::take(&mut *started);
        for url in urls {
            let request = previous.remove(url).unwrap_or_else(|| Request::start(url));
            started.insert(url.clone(), request);
        }
    }
}
