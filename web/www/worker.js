// Runs ntoseye_web.wasm off the page's thread: every export blocks until
// its command finishes (symbol downloads included), so the page stays
// responsive while it runs.
//
// Messages in:  {type: "open", name, bytes}  put a dump in /work/dumps, open it
//               {type: "exec", line}         run one prompt line
//               {type: "resize", cols}       the terminal's width
//               {type: "complete", id, line, cursor}  Tab at `cursor` of `line`
// Messages out: {type: "ready", interrupt} | {type: "out", data} | {type: "prompt", text}
//               {type: "closed"} | {type: "fatal", message}
//               {type: "completions", id, items: [{start, end, append, value, description}]}
//               {type: "fetch", handle, url, control, finished}
//               {type: "body", handle, body} | {type: "release", handle}
//                 the symbol downloads the page makes for the module
//                 (main.js, fetchFor) while this thread waits

import {
  ConsoleStdout,
  Directory,
  File,
  OpenFile,
  PreopenDirectory,
  WASI,
} from "./vendor/browser_wasi_shim/index.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// The module's whole filesystem: one preopened directory, its HOME, where
// ntoseye keeps its symbol cache (/work/.ntoseye/symbols) and the page puts
// the dumps it opens.
const dumps = new Directory(new Map());
const work = new PreopenDirectory("/work", new Map([["dumps", dumps]]));

const out = (data) => postMessage({ type: "out", data: data.slice() });
const wasi = new WASI(
  ["ntoseye"],
  ["HOME=/work", "TERM=xterm-256color"],
  [
    new OpenFile(new File(new Uint8Array())), // stdin: lines come through ntoseye_exec
    new ConsoleStdout(out), // a character device, so ntoseye styles its output
    new ConsoleStdout(out),
    work,
  ],
  // The shim logs every call to the console unless told not to.
  { debug: false },
);

let instance;
const memory = () => new Uint8Array(instance.exports.memory.buffer);
const view = () => new DataView(instance.exports.memory.buffer);

// The page's terminal width, as it last reported it.
let columns = 80;

// The module's requests (web/src/fetch.rs), by handle. With cross-origin
// isolation the page fetches each one and keeps its body until the module
// takes it, and this thread blocks on them in short waits; without it, each
// is one synchronous request, made when the module first asks about it.
const requests = new Map();
let nextHandle = 1;
// Bumped by the page each time a request finishes, for http_wait.
const finished = self.crossOriginIsolated ? new Int32Array(new SharedArrayBuffer(4)) : null;
// Raised by the page's Ctrl+C while a command runs; taken by
// interrupt_requested (web/src/interrupt.rs), cleared before each line.
const interrupt = self.crossOriginIsolated ? new Int32Array(new SharedArrayBuffer(4)) : null;

// wasm32 passes pointers and lengths as i32, which JS reads as signed: one
// at or past 2 GiB would come out negative.
const u32 = (value) => value >>> 0;

// ntoseye_host: the imports the module declares for what WASI lacks.
// ntoseye's symbol path defaults to "/symbols", which serve.py proxies to
// Microsoft's server, so every request stays on this origin.
const host = {
  // The terminal's width, for progress bars (web/src/progress.rs).
  term_columns: () => columns,
  interrupt_requested: () => (interrupt ? Atomics.exchange(interrupt, 0, 0) : 0),
  http_start(urlPtr, urlLen) {
    const start = u32(urlPtr);
    const url = decoder.decode(memory().subarray(start, start + u32(urlLen)));
    const handle = nextHandle++;
    if (finished) {
      const control = new SharedArrayBuffer(32);
      const request = {
        state: new Int32Array(control, 0, 3), // [done, status, delivered]
        counts: new BigInt64Array(control, 16, 2), // [received, total or -1]
      };
      Atomics.store(request.counts, 1, -1n);
      requests.set(handle, request);
      postMessage({ type: "fetch", handle, url, control, finished });
    } else {
      requests.set(handle, { url });
    }
    return handle;
  },
  http_poll(handle, countsPtr) {
    const request = requests.get(handle);
    let done, status, received, total;
    if (!finished) {
      request.result ??= syncGet(request.url);
      ({ status } = request.result);
      done = true;
      received = total = request.result.bytes.length;
    } else {
      done = Atomics.load(request.state, 0) !== 0;
      status = Atomics.load(request.state, 1);
      received = Atomics.load(request.counts, 0);
      total = Atomics.load(request.counts, 1);
    }
    const counts = u32(countsPtr);
    view().setBigUint64(counts, BigInt(received), true);
    view().setBigUint64(counts + 8, total < 0 ? 2n ** 64n - 1n : BigInt(total), true);
    return done ? status || 1 : 0;
  },
  http_wait(ms) {
    if (finished) Atomics.wait(finished, 0, Atomics.load(finished, 0), ms);
  },
  http_body(handle, dst, len) {
    const request = requests.get(handle);
    let bytes = request.result?.bytes;
    if (!bytes) {
      // The page holds the body: hand it a buffer of exactly its length to
      // copy it into, and wait until it has.
      const body = new SharedArrayBuffer(u32(len));
      postMessage({ type: "body", handle, body });
      while (Atomics.load(request.state, 2) === 0) Atomics.wait(request.state, 2, 0);
      bytes = new Uint8Array(body);
    }
    memory().set(bytes.subarray(0, u32(len)), u32(dst));
  },
  http_release(handle) {
    requests.delete(handle);
    if (finished) postMessage({ type: "release", handle });
  },
};

function syncGet(url) {
  const xhr = new XMLHttpRequest();
  xhr.open("GET", url, false);
  xhr.responseType = "arraybuffer";
  try {
    xhr.send();
  } catch {
    return { status: 1, bytes: new Uint8Array() };
  }
  const ok = xhr.status >= 200 && xhr.status < 300;
  return { status: xhr.status, bytes: ok ? new Uint8Array(xhr.response) : new Uint8Array() };
}

// Call `fn(ptr, len)` with `text` copied into the module's memory.
function withString(fn, text) {
  const bytes = encoder.encode(text);
  const ptr = u32(instance.exports.ntoseye_alloc(bytes.length));
  memory().set(bytes, ptr);
  try {
    return fn(ptr, bytes.length);
  } finally {
    instance.exports.ntoseye_free(ptr, bytes.length);
  }
}

// The text an export returns: it stores the length at a pointer it is given.
function reply(fn) {
  const lenPtr = u32(instance.exports.ntoseye_alloc(4));
  try {
    const ptr = u32(fn(lenPtr));
    const len = view().getUint32(lenPtr, true);
    return decoder.decode(memory().slice(ptr, ptr + len));
  } finally {
    instance.exports.ntoseye_free(lenPtr, 4);
  }
}

function prompt() {
  return reply((lenPtr) => instance.exports.ntoseye_prompt(lenPtr));
}

// The completions for the word that ends at `cursor` (a string index) of
// `line`: the module counts in UTF-8 bytes, the page in string indices.
function completions(line, cursor) {
  const bytes = encoder.encode(line);
  const at = encoder.encode(line.slice(0, cursor)).length;
  const rows = withString(
    (ptr, len) => reply((lenPtr) => instance.exports.ntoseye_complete(ptr, len, at, lenPtr)),
    line,
  );
  const index = (offset) => decoder.decode(bytes.subarray(0, offset)).length;
  return rows
    .split("\n")
    .filter(Boolean)
    .map((row) => {
      const [start, end, append, value, description] = row.split("\t");
      return { start: index(+start), end: index(+end), append: append === "1", value, description };
    });
}

// A trap (a panic aborts) leaves the module's state undefined: report it
// and take no more lines.
function guarded(fn) {
  if (!instance) return;
  try {
    fn();
  } catch (error) {
    instance = undefined;
    // Only V8's `stack` starts with the error itself; JSC's and
    // SpiderMonkey's hold the frames alone.
    const stack = error?.stack ?? "";
    const message = String(error);
    postMessage({ type: "fatal", message: stack.startsWith(message) ? stack : `${message}\n${stack}` });
  }
}

const handlers = {
  resize({ cols }) {
    columns = cols;
  },
  open({ name, bytes }) {
    guarded(() => {
      // The transferred buffer itself, not a copy: a dump can be large.
      dumps.contents.set(name, new File(bytes, { readonly: true }));
      if (interrupt) Atomics.store(interrupt, 0, 0);
      const status = withString(instance.exports.ntoseye_open, `/work/dumps/${name}`);
      postMessage(status === 0 ? { type: "prompt", text: prompt() } : { type: "closed" });
    });
  },
  exec({ line }) {
    guarded(() => {
      if (interrupt) Atomics.store(interrupt, 0, 0);
      const status = withString(instance.exports.ntoseye_exec, line);
      postMessage(status === 0 ? { type: "prompt", text: prompt() } : { type: "closed" });
    });
  },
  complete({ id, line, cursor }) {
    guarded(() => postMessage({ type: "completions", id, items: completions(line, cursor) }));
  },
};

onmessage = ({ data }) => handlers[data.type]?.(data);

try {
  const module = await WebAssembly.compileStreaming(fetch("ntoseye_web.wasm"));
  instance = await WebAssembly.instantiate(module, {
    wasi_snapshot_preview1: wasi.wasiImport,
    ntoseye_host: host,
  });
  // Runs the constructors exactly once: through the `_initialize` that
  // rustc 1.100 and later link in, or, before that, `ntoseye_init`.
  wasi.initialize(instance);
  if (!instance.exports._initialize) instance.exports.ntoseye_init();
  postMessage({ type: "ready", interrupt, version: reply((lenPtr) => instance.exports.ntoseye_version(lenPtr)) });
} catch (error) {
  postMessage({ type: "fatal", message: `could not load ntoseye_web.wasm: ${error}` });
}
