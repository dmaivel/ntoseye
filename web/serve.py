#!/usr/bin/env python3
"""Serve the browser example: the page in www/, the WASI module, and
/symbols/, which reaches Microsoft's symbol server for the page.

The module fetches symbols from the page's own origin (its default symbol
server is "/symbols"): Microsoft's server redirects every file to its
storage without the CORS header a browser needs, so the page cannot ask it
directly. By default this server forwards each request upstream, follows
the redirect, and returns the file. Each file it fetches is kept in
~/.ntoseye/symbols, the store native ntoseye downloads into, with the same
<file>/<key>/<file> layout: a file either one fetched is served from disk,
and survives page reloads and server restarts.

With --redirect it passes the upstream's redirect on instead: the storage
serves its files to any origin, so the browser downloads each one from
there, and none of its bytes pass through this server.

    cargo build --release --target wasm32-wasip1 -p ntoseye-web
    python3 web/serve.py            # then open http://127.0.0.1:8000/

Only the standard library is used.
"""

from __future__ import annotations

import argparse
import http.server
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The module: beside this script in ntoseye-web.zip, else where cargo builds
# it in a checkout.
DEFAULT_WASM = HERE / "ntoseye_web.wasm"
if not DEFAULT_WASM.is_file():
    DEFAULT_WASM = HERE.parent / "target" / "wasm32-wasip1" / "release" / "ntoseye_web.wasm"
DEFAULT_UPSTREAM = "https://msdl.microsoft.com/download/symbols"
# Native ntoseye's symbol store (src/nt/symbols/cache.rs).
DEFAULT_CACHE = Path.home() / ".ntoseye" / "symbols"
# A symbol server's paths are <file>/<key>/<file>; a name is one segment of
# plain characters, so a request cannot climb out of the cache or the
# upstream's path.
SYMBOL_PATH = re.compile(r"^/symbols/((?:[A-Za-z0-9_.\-$~]+/){2}[A-Za-z0-9_.\-$~]+)$")
CHUNK = 1 << 16
# A symbol server's file never changes: its path names the build it is for.
# The browser may keep it, which also spares the next page load the fetch.
IMMUTABLE = "public, max-age=31536000, immutable"
REDIRECTS = {301, 302, 303, 307, 308}
# Anyone can ask for made-up symbol paths, and each one the upstream does
# not have is remembered: the set starts over once it holds this many.
MISSING_LIMIT = 10_000


class KeepRedirect(urllib.request.HTTPRedirectHandler):
    """Leave a redirect to the caller, as an HTTPError, instead of following it."""

    def redirect_request(self, *args, **kwargs):
        return None


NO_FOLLOW = urllib.request.build_opener(KeepRedirect)


class Handler(http.server.SimpleHTTPRequestHandler):
    server_version = "ntoseye-web"
    # The page's worker compiles the module as it streams in, which a
    # browser does only for this type.
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm"}
    # Seconds a connection may stall, sending its request or taking the
    # response, before its thread drops it.
    timeout = 60

    def __init__(self, *args, config: argparse.Namespace, **kwargs):
        self.config = config
        # The page and the module are rebuilt during development: the
        # browser checks each time whether they changed (Last-Modified),
        # unless a response says otherwise.
        self.cache_control = "no-cache"
        super().__init__(*args, directory=str(HERE / "www"), **kwargs)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", self.cache_control)
        # Cross-origin isolation, which the page needs for shared memory:
        # the worker waits on the page's download of a symbol file in short
        # steps, to show its progress.
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        super().end_headers()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path.startswith("/symbols/"):
            self.proxy_symbol(path)
            return
        if path == "/ntoseye_web.wasm" and not self.config.wasm.is_file():
            self.send_error(404, "ntoseye_web.wasm is not built; see README.md beside serve.py")
            return
        super().do_GET()

    def translate_path(self, path: str) -> str:
        # The module is served from --wasm rather than www/, by the same
        # code as the page's files, which answers a browser that already
        # has the current one with 304.
        if path.split("?", 1)[0] == "/ntoseye_web.wasm":
            return str(self.config.wasm)
        return super().translate_path(path)

    def list_directory(self, path):
        # Serve files only: a directory without an index.html is not found,
        # rather than listed.
        self.send_error(404, "File not found")

    def send_file(self, path: Path, content_type: str) -> None:
        with open(path, "rb") as handle:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(os.fstat(handle.fileno()).st_size))
            self.end_headers()
            shutil.copyfileobj(handle, self.wfile, CHUNK)

    def proxy_symbol(self, path: str) -> None:
        match = SYMBOL_PATH.match(path)
        if not match or ".." in match.group(1).split("/"):
            self.send_error(400, "expected /symbols/<file>/<key>/<file>")
            return
        relative = match.group(1)
        # Third-party drivers are mostly not on Microsoft's server, and a
        # triage dump asks for every module's image at each open: answer a
        # file already found missing without asking again.
        if relative in self.config.missing:
            self.send_error(404, "not on the symbol server")
            return
        cache = self.config.cache
        if cache is not None:
            cached = cache / relative
            if cached.is_file():
                self.cache_control = IMMUTABLE
                self.send_file(cached, "application/octet-stream")
                return

        url = f"{self.config.upstream}/{relative}"
        request = urllib.request.Request(
            url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"}
        )
        open_upstream = NO_FOLLOW.open if self.config.redirect else urllib.request.urlopen
        try:
            upstream = open_upstream(request, timeout=self.config.timeout)
        except urllib.error.HTTPError as error:
            with error:
                location = error.headers.get("Location")
            if error.code in REDIRECTS and location:
                self.redirect_symbol(relative, urllib.parse.urljoin(url, location))
                return
            # 404 is the common answer: the server has no such file.
            if error.code == 404:
                if len(self.config.missing) >= MISSING_LIMIT:
                    self.config.missing.clear()
                self.config.missing.add(relative)
            self.send_error(error.code, error.reason)
            return
        except (urllib.error.URLError, OSError) as error:
            self.send_error(502, f"upstream unreachable: {error}")
            return

        with upstream:
            length = upstream.headers.get("Content-Length")
            if length is None or not length.isdigit():
                size = self.relay_whole(upstream, relative)
            else:
                size = self.relay_streaming(upstream, int(length), relative)
        if size is not None:
            self.log_message("symbol %s (%d bytes)", relative, size)

    def redirect_symbol(self, relative: str, location: str) -> None:
        """Send the browser where the upstream sent this server. The location
        is signed and expires, so the browser must not keep the redirect."""
        self.cache_control = "no-store"
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()
        self.log_message("symbol %s redirected to %s", relative, urllib.parse.urlsplit(location).netloc)

    def relay_streaming(self, upstream, length: int, relative: str) -> int | None:
        """Pass the upstream's body on as it comes, so the page can show the
        download's progress, and keep it in the cache once all of it came."""
        cache = self.config.cache
        partial = None
        if cache is not None:
            try:
                partial = Partial(cache / relative)
            except OSError as error:
                self.log_message("could not cache %s: %s", relative, error)
        self.cache_control = IMMUTABLE
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(length))
        self.end_headers()
        size = 0
        try:
            while chunk := upstream.read(CHUNK):
                self.wfile.write(chunk)
                size += len(chunk)
                if partial is not None:
                    try:
                        partial.write(chunk)
                    except OSError as error:
                        # The client still gets its file; only the next one misses.
                        self.log_message("could not cache %s: %s", relative, error)
                        partial.discard()
                        partial = None
        except OSError as error:
            # Either side went away: the page sees a short body and fails
            # the download, and the cache keeps nothing.
            self.log_message("symbol %s cut off after %d bytes: %s", relative, size, error)
            self.close_connection = True
            size = None
        if partial is not None:
            if size == length:
                try:
                    partial.commit()
                except OSError as error:
                    self.log_message("could not cache %s: %s", relative, error)
            else:
                partial.discard()
        return size

    def relay_whole(self, upstream, relative: str) -> int:
        """Read a body of no stated length whole before answering: the page
        wants its length first, and a cached file must never be a partial one."""
        cache = self.config.cache
        with tempfile.SpooledTemporaryFile(max_size=32 << 20) as body:
            shutil.copyfileobj(upstream, body, CHUNK)
            size = body.tell()
            body.seek(0)
            self.cache_control = IMMUTABLE
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            shutil.copyfileobj(body, self.wfile, CHUNK)
            if cache is not None:
                body.seek(0)
                try:
                    store(cache / relative, body)
                except OSError as error:
                    # The client has its file; only the next one misses.
                    self.log_message("could not cache %s: %s", relative, error)
        return size


class Partial:
    """A file being written under a temporary name next to `destination`,
    renamed into place only when complete, so a reader never sees half."""

    def __init__(self, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=destination.parent, prefix=".partial-")
        self.destination = destination
        self.temporary = temporary
        self.out = os.fdopen(fd, "wb")

    def write(self, chunk: bytes) -> None:
        self.out.write(chunk)

    def commit(self) -> None:
        try:
            self.out.close()
            os.replace(self.temporary, self.destination)
        except OSError:
            self.discard()
            raise

    def discard(self) -> None:
        self.out.close()
        try:
            os.unlink(self.temporary)
        except OSError:
            pass


def store(destination: Path, body) -> None:
    """Write `body` to `destination` through a temporary name, so a reader
    never sees half a file."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=destination.parent, prefix=".partial-")
    try:
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(body, out, CHUNK)
        os.replace(temporary, destination)
    except OSError:
        os.unlink(temporary)
        raise


class Server(http.server.ThreadingHTTPServer):
    # Python's default lets 5 connections wait to be accepted; a page load
    # opens several at once, and each request comes on its own connection.
    request_queue_size = 128


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--bind", default="127.0.0.1", help="address to listen on (127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="port to listen on (8000)")
    parser.add_argument("--wasm", type=Path, default=DEFAULT_WASM, help="the built module")
    parser.add_argument("--upstream", default=DEFAULT_UPSTREAM, help="symbol server to proxy")
    cache = parser.add_mutually_exclusive_group()
    cache.add_argument(
        "--cache",
        type=Path,
        default=DEFAULT_CACHE,
        help=f"keep proxied files here and serve them from it next time ({DEFAULT_CACHE})",
    )
    cache.add_argument(
        "--no-cache", dest="cache", action="store_const", const=None, help="keep no files"
    )
    parser.add_argument(
        "--timeout", type=float, default=60, help="seconds to wait for the upstream (60)"
    )
    parser.add_argument(
        "--redirect",
        action="store_true",
        help="pass the upstream's redirect to the browser instead of relaying the file",
    )
    config = parser.parse_args()
    config.upstream = config.upstream.rstrip("/")
    # Paths the upstream answered 404 for, while this server runs.
    config.missing = set()
    if not config.wasm.is_file():
        print(f"warning: {config.wasm} does not exist yet; see README.md beside serve.py", file=sys.stderr)

    server = Server(
        (config.bind, config.port),
        lambda *args, **kwargs: Handler(*args, config=config, **kwargs),
    )
    print(f"serving http://{config.bind}:{config.port}/ (symbols from {config.upstream})")
    if config.redirect:
        print("redirecting the browser to the upstream's storage for each file")
    if config.cache is not None:
        print(f"caching symbols in {config.cache}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
