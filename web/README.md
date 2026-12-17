# ntoseye in the browser (WASI)

This directory builds ntoseye's REPL as a WASI module (`wasm32-wasip1`) and runs it in a web page: open a crash dump and type commands, as with `ntoseye --dump <file>`. Only dumps are supported. Live targets (KD, the GDB stub, a VM's memory, dbgsrv) and the MCP, DAP, GDB-server and Python hosts are not.

A hosted copy runs at [web.ntoseye.com](https://web.ntoseye.com).

```
web/
  Cargo.toml, src/   the module: a WASI reactor around ntoseye's REPL
  serve.py           serves the page, the module and /symbols/
  www/               the page and its worker; vendor/ holds the third-party scripts
```

## Run it

Each GitHub release has `ntoseye-web.zip`: the module already built, the page, and `serve.py`. With Python 3, unpack it and run:

```sh
python3 ntoseye-web/serve.py   # http://127.0.0.1:8000/
```

To build it from a checkout instead, you need the `wasm32-wasip1` target and Python 3.

```sh
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1 -p ntoseye-web
python3 web/serve.py   # http://127.0.0.1:8000/
```

Open a `.dmp` file, or drop one onto the terminal. Tab completes, and Ctrl+C stops a running command.

| Option | Default | Meaning |
|---|---|---|
| `--port`, `--bind` | `8000`, `127.0.0.1` | where to listen |
| `--wasm` | `ntoseye_web.wasm` beside `serve.py` (as in `ntoseye-web.zip`), else `target/wasm32-wasip1/release/ntoseye_web.wasm` | the module to serve |
| `--upstream` | `https://msdl.microsoft.com/download/symbols` | the symbol server behind `/symbols/` |
| `--cache DIR` | `~/.ntoseye/symbols` | keep fetched files in `DIR` and serve them from there next time |
| `--no-cache` | | keep no files |
| `--redirect` | | send the browser to the upstream's storage instead of relaying each file |

## Vendored scripts

`www/vendor/` holds pinned, unmodified copies from npm, each with its license, so the page loads nothing from anywhere else. The ES modules are renamed to `.js` so that any server sends them as JavaScript.

| Directory | Package | Files |
|---|---|---|
| `xterm/` | `@xterm/xterm@6.0.0` | `lib/xterm.mjs` (as `xterm.js`), `css/xterm.css` |
| `addon-fit/` | `@xterm/addon-fit@0.11.0` | `lib/addon-fit.mjs` (as `addon-fit.js`) |
| `browser_wasi_shim/` | [`@bjorn3/browser_wasi_shim@0.4.2`](https://github.com/bjorn3/browser_wasi_shim) | `dist/*.js` |

## How it works

**Files.** The module sees one preopened directory, `/work`, which is also its `HOME`. The page puts the dump at `/work/dumps/<name>`, and ntoseye keeps its symbol cache under `/work/.ntoseye/symbols`, as it does natively. That filesystem lives in the worker's memory and is gone on reload, so `serve.py` caches what it fetches in `~/.ntoseye/symbols`, the native cache.

**Symbols.** WASI has no sockets, so ntoseye downloads through a fetcher the module installs (`nt::symbols::download::Fetcher`, in `src/fetch.rs`), which asks the page for each URL through the `ntoseye_host.http_*` imports. The worker waits in short steps and draws the download's progress in between; once the download is done, the body comes over in a shared buffer of its exact size. When ntoseye downloads a batch, the page starts every file in it at once. A download that stops receiving data for 30 seconds fails, as a native one does, and `.reload` tries it again.

On WASI the default symbol server is `/symbols`, on the page's own origin: Microsoft's server answers each file with a redirect to Azure storage that lacks the CORS header a browser needs. `serve.py` follows the redirect and relays the file. With `--redirect` it hands the redirect to the browser instead, which then downloads from the storage directly, since the storage sends `Access-Control-Allow-Origin: *`. Servers in `NTOSEYE_PDB_SERVERS` work only if they are on the page's origin.

**Shared memory.** Waiting on downloads and Ctrl+C both need a `SharedArrayBuffer`, which browsers give only to cross-origin-isolated pages; `serve.py` sends the `Cross-Origin-Opener-Policy` and `Cross-Origin-Embedder-Policy` headers for that. Served without them, downloads fall back to one synchronous `XMLHttpRequest` at a time with no progress, and Ctrl+C only clears the line being edited.

**The prompt.** The module is a reactor: it exports `ntoseye_open`, `ntoseye_exec`, `ntoseye_prompt`, `ntoseye_complete` and `ntoseye_version`, and never reads stdin. The page runs its constructors once before any other export, through `_initialize` (which rustc 1.100 and later link in) or `ntoseye_init` (older rustc). The page edits the line itself, and Tab uses ntoseye's own completer.

**Threads.** WASI has none. Everything runs on the worker's thread, symbols a native session would fetch in the background are fetched before the command returns, and rayon runs its work serially; downloads still overlap, in the page.

**Progress bars.** indicatif cannot learn the terminal's width under WASI, so `src/progress.rs` draws each bar at the width the page reports.

## Limits

- **Memory.** wasm32 addresses at most 4 GiB, which has to hold the whole dump and the symbols, so the page refuses a dump larger than 3 GiB. Full memory dumps generally do not fit.
- **The first open of a triage dump is slow.** A triage dump holds almost no memory, so ntoseye downloads each module's image to read its PDB identity, often hundreds of files. `serve.py`'s cache makes later opens quick.
- **32-bit.** The dump readers reject a file offset the module cannot address, but the code that reads kernel structures assumes a 64-bit `usize` in places, so a corrupt structure may be misread rather than rejected.
- **No host programs or live targets.** `.shell` and commands that need a live target report that they cannot run.
