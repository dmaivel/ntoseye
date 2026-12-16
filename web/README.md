# ntoseye in the browser (WASI)

This directory builds ntoseye's REPL as a WASI module (`wasm32-wasip1`) and
runs it in a web page. You open a crash dump in the page and type commands
into a terminal, as at `ntoseye --dump <file>`. It is meant for dumps,
kernel triage dumps above all. Live debugging is not available here (KD, the
GDB stub, a VM's memory, dbgsrv), and neither are the MCP, DAP, GDB-server
and Python hosts.

```
web/
  Cargo.toml, src/         the module: a WASI reactor around ntoseye's REPL,
                           with the symbol downloads and progress bars it
                           hands to the page
  serve.py                 serves the page and the module, and proxies /symbols/
  www/                     the page: a terminal (xterm.js) and the worker;
                           vendor/ holds the third-party scripts it loads
```

## Run it

Each GitHub release has `ntoseye-web.zip`: the module already built, the
page, and `serve.py`. With Python 3, unpack it and run:

```sh
python3 ntoseye-web/serve.py               # http://127.0.0.1:8000/
```

To build it from a checkout instead, you need the `wasm32-wasip1` target and
Python 3.

```sh
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1 -p ntoseye-web
python3 web/serve.py                       # http://127.0.0.1:8000/
```

Open the page and choose a `.dmp` file, or drop one onto the terminal. The
shortcuts menu runs common commands. Any other command can be typed at the
prompt.

`serve.py` takes these options:

| Option | Default | Meaning |
|---|---|---|
| `--port`, `--bind` | `8000`, `127.0.0.1` | where to listen |
| `--wasm` | `target/wasm32-wasip1/release/ntoseye_web.wasm`; in `ntoseye-web.zip`, only `ntoseye_web.wasm` beside `serve.py` | the module to serve |
| `--upstream` | `https://msdl.microsoft.com/download/symbols` | the symbol server to proxy |
| `--cache DIR` | `~/.ntoseye/symbols` | keep proxied files in `DIR` and serve them from there next time |
| `--no-cache` | | keep no files; every request goes upstream |
| `--redirect` | | send the browser to the upstream's storage for each file instead of relaying it |

The page needs nothing from outside `serve.py`: `www/vendor/` holds pinned
copies of the scripts it runs, each with its license, unchanged from npm
(through jsDelivr):

| Directory | Package | Files |
|---|---|---|
| `xterm/` | `@xterm/xterm@6.0.0` | `lib/xterm.mjs` (as `xterm.js`), `css/xterm.css` |
| `addon-fit/` | `@xterm/addon-fit@0.11.0` | `lib/addon-fit.mjs` (as `addon-fit.js`) |
| `browser_wasi_shim/` | [`@bjorn3/browser_wasi_shim@0.4.2`](https://github.com/bjorn3/browser_wasi_shim) | `dist/*.js` |

The ES modules are kept under `.js` names so that any server sends them as
JavaScript.

## How it works

**Files.** The module sees a single preopened directory, `/work`, which is
also its `HOME`. The page writes the dump into it as `/work/dumps/<name>`,
and ntoseye opens that path as it would a file on disk. ntoseye keeps its
symbol cache in the same place, at `/work/.ntoseye/symbols/<file>/<key>/<file>`,
as it does natively. The filesystem lives in the worker's memory and is
gone when the page reloads. `serve.py` therefore keeps every file it
proxies in `~/.ntoseye/symbols`, the store native ntoseye downloads into,
and serves repeat requests from there: after a reload, a restart, or a
native session that fetched the same files.

**Symbols.** WASI has no sockets. ntoseye sends its downloads through a
fetcher an embedder installs (`nt::symbols::download::Fetcher`), and the
module's (`src/fetch.rs`) asks the page for each URL through the
`ntoseye_host.http_*` imports. The page fetches it and keeps the body as it
comes, while the worker blocks on the request in short waits, so the module
can draw the download's progress between them. Once the download is done,
the worker hands the page a shared buffer of exactly the body's length,
waits while the page copies the body in, and copies it into the module.
When ntoseye downloads a batch (every module's image, then every PDB), it
tells the fetcher the URLs first, and the page starts them all at once; the
browser runs six at a time against `serve.py`.

Shared memory needs the page to be cross-origin isolated, which `serve.py`
asks for with the `Cross-Origin-Opener-Policy` and
`Cross-Origin-Embedder-Policy` headers. Served without them, the worker
falls back to one synchronous `XMLHttpRequest` per download: one at a
time, with no progress until each is done.

On WASI, ntoseye's default symbol server is the relative path `/symbols`,
so every request goes to the page's own origin. Microsoft's server answers
each file with a redirect to its storage that lacks the CORS header a
browser needs, so a page cannot fetch from it directly. By default
`serve.py` forwards each `/symbols/<file>/<key>/<file>` request to it,
follows the redirect, and passes the body on as it arrives. With
`--redirect` it passes the redirect itself on instead: the storage sends
`Access-Control-Allow-Origin: *`, so the browser downloads the file from
there and no bytes go through `serve.py`, which suits a server many people
use. A file still in the cache is served from it either way, and a file the
upstream serves without a redirect is relayed. Other servers can still be
added with `NTOSEYE_PDB_SERVERS`, but only same-origin ones work from a page.

**Progress bars.** WASI cannot tell indicatif how wide the terminal is, and
it would assume 79 columns. The module (`src/progress.rs`) draws each bar
ntoseye shows to a terminal whose width the page reports instead.

**The prompt.** The module is a reactor. It exports `ntoseye_open`,
`ntoseye_exec` (one line), `ntoseye_prompt` and `ntoseye_complete`, and
does not read stdin. Before any of them, the page runs the constructors
once: with `_initialize`, which rustc 1.100 and later link in from
wasi-libc, or with `ntoseye_init` when the module has no `_initialize`
(older rustc). The page edits the line itself (history, cursor keys,
Ctrl+A/E/U/K/L) and sends the line when you press Enter. Tab completes the
word before the cursor with ntoseye's own completer, as at the native
prompt: one completion is taken, and several open a list under the cursor
that follows typing. Up, Down, Tab and Shift+Tab move in it, Enter takes
the selected completion and Escape closes it. Command output goes to
stdout. The shim reports stdout as a character device, so ntoseye colors
its output as it would in a terminal.

**Threads.** WASI has no threads, so everything runs to completion on the
worker's thread. Symbols that a native session would fetch in the
background are fetched before the command that needs them returns. rayon
runs its work on that same thread; downloads still overlap, on the page.

## Limits

- **The first open of a triage dump is slow.** A triage dump holds almost
  no memory. To read each module's PDB identity, ntoseye downloads the
  module's image. For a typical kernel triage dump that is a couple of
  hundred images, which takes a minute or two from Microsoft's server even
  six at a time. `serve.py` caches them, so the next open is quick.
- **Ctrl+C needs shared memory.** While a command runs, Ctrl+C raises a
  flag the page shares with the worker, and ntoseye stops wherever it
  already checks for an interrupt. Served without cross-origin isolation,
  the page has no such memory and Ctrl+C only clears the line being edited.
- **Memory is limited.** wasm32 can address 4 GiB at most, and the dump is
  held in memory beside the symbols, so the page refuses a dump larger than
  3 GiB. Triage and small kernel dumps fit; full memory dumps generally do
  not.
- **wasm32 is 32-bit.** The dump readers reject a file offset the module
  cannot address, but the code that reads kernel structures from guest
  memory assumes a 64-bit `usize` in places, so a corrupt structure may be
  misread rather than rejected.
- **Some commands are unavailable.** Commands that start host programs
  (`.shell`) or need a live target report that they cannot run here.
