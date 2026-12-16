// Runs ntoseye_web.wasm off the page's thread: every export blocks until
// its command finishes (symbol downloads included), so the page stays
// responsive while it runs.
//
// Messages in:  {type: "open", name, bytes}  put a dump in /work/dumps, open it
//               {type: "exec", line}         run one prompt line
// Messages out: {type: "ready"} | {type: "out", data} | {type: "prompt", text}
//               {type: "closed"} | {type: "fatal", message}

import {
  ConsoleStdout,
  Directory,
  File,
  OpenFile,
  PreopenDirectory,
  WASI,
} from "https://cdn.jsdelivr.net/npm/@bjorn3/browser_wasi_shim@0.4.2/dist/index.js";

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

// The body of the last http_get, for the http_body that follows it.
let body = new Uint8Array();

// ntoseye_host: the imports the module declares for what WASI lacks.
const host = {
  // A synchronous GET (a worker may block): ntoseye's symbol path defaults
  // to "/symbols", which serve.py proxies to Microsoft's server, so the
  // request stays on this origin.
  http_get(urlPtr, urlLen, bodyLenPtr) {
    const url = decoder.decode(memory().subarray(urlPtr, urlPtr + urlLen));
    body = new Uint8Array();
    const request = new XMLHttpRequest();
    request.open("GET", url, false);
    request.responseType = "arraybuffer";
    try {
      request.send();
    } catch {
      view().setUint32(bodyLenPtr, 0, true);
      return 0;
    }
    if (request.status >= 200 && request.status < 300) {
      body = new Uint8Array(request.response);
    }
    view().setUint32(bodyLenPtr, body.length, true);
    return request.status;
  },
  http_body(dst, len) {
    memory().set(body.subarray(0, len), dst);
    body = new Uint8Array();
  },
};

// Call `fn(ptr, len)` with `text` copied into the module's memory.
function withString(text, fn) {
  const bytes = encoder.encode(text);
  const ptr = instance.exports.ntoseye_alloc(bytes.length);
  memory().set(bytes, ptr);
  try {
    return fn(ptr, bytes.length);
  } finally {
    instance.exports.ntoseye_free(ptr, bytes.length);
  }
}

function prompt() {
  const lenPtr = instance.exports.ntoseye_alloc(4);
  try {
    const ptr = instance.exports.ntoseye_prompt(lenPtr);
    const len = view().getUint32(lenPtr, true);
    return decoder.decode(memory().slice(ptr, ptr + len));
  } finally {
    instance.exports.ntoseye_free(lenPtr, 4);
  }
}

// A trap (a panic aborts) leaves the module's state undefined: report it
// and take no more lines.
function guarded(fn) {
  if (!instance) return;
  try {
    fn();
  } catch (error) {
    instance = undefined;
    postMessage({ type: "fatal", message: String(error?.stack ?? error) });
  }
}

const handlers = {
  open({ name, bytes }) {
    guarded(() => {
      // The transferred buffer itself, not a copy: a dump can be large.
      dumps.contents.set(name, new File(bytes, { readonly: true }));
      const status = withString(`/work/dumps/${name}`, instance.exports.ntoseye_open);
      postMessage(status === 0 ? { type: "prompt", text: prompt() } : { type: "closed" });
    });
  },
  exec({ line }) {
    guarded(() => {
      const status = withString(line, instance.exports.ntoseye_exec);
      postMessage(status === 0 ? { type: "prompt", text: prompt() } : { type: "closed" });
    });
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
  postMessage({ type: "ready" });
} catch (error) {
  postMessage({ type: "fatal", message: `could not load ntoseye_web.wasm: ${error}` });
}
