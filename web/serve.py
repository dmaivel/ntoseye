#!/usr/bin/env python3
"""Serve the browser example: the page in www/, the WASI module, and a
proxy at /symbols/ to Microsoft's symbol server.

The module fetches symbols from the page's own origin (its default symbol
server is "/symbols"), so the browser makes no cross-origin request and
needs no CORS. This server forwards each request upstream, follows the
redirect to the server's storage, and returns the file.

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
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_WASM = HERE.parent / "target" / "wasm32-wasip1" / "release" / "ntoseye_web.wasm"
DEFAULT_UPSTREAM = "https://msdl.microsoft.com/download/symbols"
# A symbol server's paths are <file>/<key>/<file>; a name is one segment of
# plain characters, so a request cannot climb out of the cache or the
# upstream's path.
SYMBOL_PATH = re.compile(r"^/symbols/((?:[A-Za-z0-9_.\-$~]+/){2}[A-Za-z0-9_.\-$~]+)$")
CHUNK = 1 << 16
# A symbol server's file never changes: its path names the build it is for.
# The browser may keep it, which also spares the next page load the fetch.
IMMUTABLE = "public, max-age=31536000, immutable"


class Handler(http.server.SimpleHTTPRequestHandler):
    server_version = "ntoseye-web"

    def __init__(self, *args, config: argparse.Namespace, **kwargs):
        self.config = config
        # The page and the module are rebuilt during development: the
        # browser asks again each time, unless a response says otherwise.
        self.cache_control = "no-cache"
        super().__init__(*args, directory=str(HERE / "www"), **kwargs)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", self.cache_control)
        super().end_headers()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/ntoseye_web.wasm":
            if not self.config.wasm.is_file():
                self.send_error(404, "ntoseye_web.wasm is not built; see web/README.md")
                return
            self.send_file(self.config.wasm, "application/wasm")
        elif path.startswith("/symbols/"):
            self.proxy_symbol(path)
        else:
            super().do_GET()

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
        try:
            upstream = urllib.request.urlopen(request, timeout=self.config.timeout)
        except urllib.error.HTTPError as error:
            # 404 is the common answer: the server has no such file.
            if error.code == 404:
                self.config.missing.add(relative)
            self.send_error(error.code, error.reason)
            return
        except (urllib.error.URLError, OSError) as error:
            self.send_error(502, f"upstream unreachable: {error}")
            return

        with upstream:
            # Read the whole body before answering: the module's request is
            # synchronous and wants the length first, and a cached file must
            # never be a partial one.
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
        self.log_message("symbol %s (%d bytes)", relative, size)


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--bind", default="127.0.0.1", help="address to listen on (127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="port to listen on (8000)")
    parser.add_argument("--wasm", type=Path, default=DEFAULT_WASM, help="the built module")
    parser.add_argument("--upstream", default=DEFAULT_UPSTREAM, help="symbol server to proxy")
    parser.add_argument(
        "--cache", type=Path, help="keep proxied files here and serve them from it next time"
    )
    parser.add_argument(
        "--timeout", type=float, default=60, help="seconds to wait for the upstream (60)"
    )
    config = parser.parse_args()
    config.upstream = config.upstream.rstrip("/")
    # Paths the upstream answered 404 for, while this server runs.
    config.missing = set()
    if not config.wasm.is_file():
        print(f"warning: {config.wasm} does not exist yet; see web/README.md", file=sys.stderr)

    server = http.server.ThreadingHTTPServer(
        (config.bind, config.port),
        lambda *args, **kwargs: Handler(*args, config=config, **kwargs),
    )
    print(f"serving http://{config.bind}:{config.port}/ (symbols from {config.upstream})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
