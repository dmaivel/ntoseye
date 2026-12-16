# ntoseye in the browser (WASI)

This directory builds ntoseye's REPL as a WASI module (`wasm32-wasip1`) and
runs it in a web page. You open a crash dump in the page and type commands
into a terminal, as at `ntoseye --dump <file>`. It is meant for dumps,
kernel triage dumps above all. Live debugging is not available here (KD, the
GDB stub, a VM's memory, dbgsrv), and neither are the MCP, DAP, GDB-server
and Python hosts.

```
web/
  Cargo.toml, src/lib.rs   the module: a WASI reactor around ntoseye's REPL
  serve.py                 serves the page and the module, and proxies /symbols/
  www/                     the page: a terminal (xterm.js) and the worker
```

## Run it

You need the `wasm32-wasip1` target and Python 3.

```sh
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1 -p ntoseye-web
python3 web/serve.py                       # http://127.0.0.1:8000/
```

Open the page and choose a `.dmp` file, or drop one onto the terminal. The
toolbar buttons run common commands. Any other command can be typed at the
prompt.

`serve.py` takes these options:

| Option | Default | Meaning |
|---|---|---|
| `--port`, `--bind` | `8000`, `127.0.0.1` | where to listen |
| `--wasm` | `target/wasm32-wasip1/release/ntoseye_web.wasm` | the module to serve |
| `--upstream` | `https://msdl.microsoft.com/download/symbols` | the symbol server to proxy |
| `--cache DIR` | none | keep proxied files in `DIR` and serve them from there next time |

The page loads xterm.js and the WASI shim
([`@bjorn3/browser_wasi_shim`](https://github.com/bjorn3/browser_wasi_shim))
from jsDelivr, so the browser needs to reach that CDN.

## How it works

**Files.** The module sees a single preopened directory, `/work`, which is
also its `HOME`. The page writes the dump into it as `/work/dumps/<name>`,
and ntoseye opens that path as it would a file on disk. ntoseye keeps its
symbol cache in the same place, at `/work/.ntoseye/symbols/<file>/<key>/<file>`,
as it does natively. The filesystem lives in the worker's memory and is
gone when the page reloads. Because the cache does not survive a reload,
use `serve.py --cache` to keep repeat opens fast.

**Symbols.** WASI has no sockets. The module therefore imports one function
from the page, `ntoseye_host.http_get`. The worker serves it with a
synchronous `XMLHttpRequest`, which is allowed in a worker. On WASI,
ntoseye's default symbol server is the relative path `/symbols`, so every
request goes to the page's own origin and CORS never applies. `serve.py`
forwards each `/symbols/<file>/<key>/<file>` request to Microsoft's server
and follows the redirect to its storage. Other servers can still be added
with `NTOSEYE_PDB_SERVERS`, but only same-origin ones work from a page.

**The prompt.** The module is a reactor. It exports `ntoseye_open`,
`ntoseye_exec` (one line) and `ntoseye_prompt`, and does not read stdin.
Before any of them, the page runs the constructors once: with `_initialize`,
which rustc 1.100 and later link in from wasi-libc, or with `ntoseye_init`
when the module has no `_initialize` (older rustc). The
page edits the line itself (history, cursor keys, Ctrl+A/E/U/K/L) and sends
the line when you press Enter. Command output goes to stdout. The shim
reports stdout as a character device, so ntoseye colors its output as it
would in a terminal.

**Threads.** WASI has no threads, so everything runs to completion on the
worker's thread. Symbols that a native session would fetch in the
background are fetched before the command that needs them returns. rayon
runs its work on that same thread.

## Limits

- **The first open of a triage dump is slow.** A triage dump holds almost
  no memory. To read each module's PDB identity, ntoseye downloads the
  module's image, and each download is one synchronous request after
  another. For a typical kernel triage dump that is a couple of hundred
  images. With `--cache`, the next open is quick.
- **Commands cannot be interrupted.** Ctrl+C clears the line being edited;
  it cannot stop a command that is already running.
- **Memory is limited.** wasm32 can address 4 GiB at most, and the dump is
  held in memory. Triage and small kernel dumps fit; full memory dumps
  generally do not.
- **Some commands are unavailable.** Commands that start host programs
  (`.shell`) or need a live target report that they cannot run here.
