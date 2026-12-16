// The page: a terminal with its own line editing, handing each line to the
// worker that runs ntoseye (worker.js). The module has no stdin to block
// on, so the page edits the line and sends it whole when Enter is pressed.

import { Terminal } from "https://cdn.jsdelivr.net/npm/@xterm/xterm@6.0.0/+esm";
import { FitAddon } from "https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.11.0/+esm";

// xterm sizes its cells from the font when it opens: wait for the page's
// own (index.html), or it measures a fallback and keeps that size.
const fontFamily = getComputedStyle(document.documentElement).getPropertyValue("--mono").trim();
await Promise.all(["13px", "bold 13px"].map((font) => document.fonts.load(`${font} 'JetBrains Mono'`)))
  .catch(() => {});

const term = new Terminal({
  convertEol: true,
  cursorBlink: true,
  scrollback: 20000,
  fontFamily,
  fontSize: 13,
  theme: { background: "#0f1115" },
});
const fit = new FitAddon();
term.loadAddon(fit);
term.open(document.getElementById("terminal"));
fit.fit();
new ResizeObserver(() => fit.fit()).observe(document.getElementById("terminal"));

const status = document.getElementById("status");
const commandButtons = [...document.querySelectorAll("#commands button")];
const worker = new Worker(new URL("worker.js", import.meta.url), { type: "module" });
// The module sizes its progress bars to the terminal: tell it the width
// (it hears of a change between commands, not during one).
worker.postMessage({ type: "resize", cols: term.cols });
term.onResize(({ cols }) => worker.postMessage({ type: "resize", cols }));

// What the prompt shows; empty while no session is open.
let prompt = "";
// The line being edited, and the cursor's place in it.
let line = "";
let cursor = 0;
const history = [];
let historyIndex = 0;
// While the worker runs a line (or opens a dump), typing is not echoed.
let busy = true;

function setBusy(value, text) {
  busy = value;
  status.textContent = text;
  status.classList.toggle("busy", value);
  for (const button of commandButtons) button.disabled = value || !prompt;
}

// Redraw the prompt and line, with the cursor where it belongs.
function redraw() {
  term.write(`\r\x1b[K${prompt} ${line}`);
  const back = line.length - cursor;
  if (back > 0) term.write(`\x1b[${back}D`);
}

function showPrompt(text) {
  prompt = text;
  line = "";
  cursor = 0;
  setBusy(false, "ready");
  redraw();
}

function run(command) {
  if (busy || !prompt) return;
  line = command;
  cursor = line.length;
  redraw();
  submit();
}

function submit() {
  const command = line;
  term.write("\r\n");
  if (command.trim() && history[history.length - 1] !== command) history.push(command);
  historyIndex = history.length;
  line = "";
  cursor = 0;
  setBusy(true, `running ${command.trim() || "(empty line)"}`);
  worker.postMessage({ type: "exec", line: command });
}

function insert(text) {
  line = line.slice(0, cursor) + text + line.slice(cursor);
  cursor += text.length;
  redraw();
}

function recall(index) {
  if (index < 0 || index > history.length) return;
  historyIndex = index;
  line = history[index] ?? "";
  cursor = line.length;
  redraw();
}

// Keys as xterm reports them: escape sequences for the editing keys,
// anything else typed or pasted as text.
const keys = {
  "\r": submit,
  "\x7f": () => {
    if (cursor === 0) return;
    line = line.slice(0, cursor - 1) + line.slice(cursor);
    cursor -= 1;
    redraw();
  },
  "\x1b[3~": () => {
    line = line.slice(0, cursor) + line.slice(cursor + 1);
    redraw();
  },
  "\x1b[D": () => cursor > 0 && (cursor -= 1, redraw()),
  "\x1b[C": () => cursor < line.length && (cursor += 1, redraw()),
  "\x1b[H": () => ((cursor = 0), redraw()),
  "\x01": () => ((cursor = 0), redraw()),
  "\x1b[F": () => ((cursor = line.length), redraw()),
  "\x05": () => ((cursor = line.length), redraw()),
  "\x1b[A": () => recall(historyIndex - 1),
  "\x1b[B": () => recall(historyIndex + 1),
  "\x15": () => ((line = line.slice(cursor)), (cursor = 0), redraw()),
  "\x0b": () => ((line = line.slice(0, cursor)), redraw()),
  "\x03": () => {
    term.write("^C\r\n");
    line = "";
    cursor = 0;
    redraw();
  },
  "\x0c": () => {
    term.clear();
    redraw();
  },
};

term.onData((data) => {
  if (busy || !prompt) return;
  const key = keys[data];
  if (key) {
    key();
    return;
  }
  if (data.startsWith("\x1b")) return;
  // Text, typed or pasted: a pasted line break runs what precedes it, and
  // the rest of the paste is dropped while that command runs.
  const [first, ...rest] = data.replace(/\r\n?/g, "\n").split("\n");
  insert(first.replace(/[\x00-\x1f\x7f]/g, ""));
  if (rest.length) submit();
});

worker.onmessage = ({ data }) => {
  switch (data.type) {
    case "ready":
      setBusy(false, "open a dump to start");
      term.writeln("ntoseye, built for WASI. Open a .dmp file (or drop one here) to start.");
      term.writeln("Symbols come from this server's /symbols/, which proxies Microsoft's symbol server.");
      break;
    case "out":
      term.write(data.data);
      break;
    case "prompt":
      showPrompt(data.text);
      break;
    case "closed":
      prompt = "";
      setBusy(false, "no session; open a dump");
      break;
    case "fetch":
      fetchFor(data);
      break;
    case "abort":
      downloads.get(data.handle)?.abort();
      break;
    case "fatal":
      prompt = "";
      term.writeln(`\r\n\x1b[31m${data.message}\x1b[0m`);
      term.writeln("The module stopped; reload the page to start again.");
      setBusy(true, "stopped");
      status.classList.remove("busy");
      break;
  }
};

// The downloads the worker asked for (web/www/worker.js, http_start) and
// waits on, by handle, to stop one it no longer wants.
const downloads = new Map();

// Stream `url`'s body into the shared `body` buffer, keeping `control`'s
// counts current for the progress bar, and wake the worker when it is done.
async function fetchFor({ handle, url, control, body, finished }) {
  const state = new Int32Array(control, 0, 2); // [done, status]
  const counts = new BigInt64Array(control, 8, 2); // [received, total or -1]
  const abort = new AbortController();
  downloads.set(handle, abort);
  let result = 1; // no response
  try {
    const response = await fetch(url, { signal: abort.signal });
    result = response.status;
    if (response.ok) {
      const length = Number(response.headers.get("Content-Length"));
      if (length > 0) {
        body.grow(length);
        Atomics.store(counts, 1, BigInt(length));
      }
      let received = 0;
      for (const reader = response.body.getReader(); ; ) {
        const { done, value } = await reader.read();
        if (done) break;
        if (received + value.length > body.byteLength) {
          body.grow(Math.min(body.maxByteLength, Math.max(received + value.length, 2 * body.byteLength)));
        }
        new Uint8Array(body).set(value, received);
        received += value.length;
        Atomics.store(counts, 0, BigInt(received));
      }
      // A body shorter than its length was cut off. (Without one, the buffer
      // grew past the end; the worker copies only what was received.)
      if (length > 0 && received !== length) result = 1;
    }
  } catch {
    result = 1; // no response, a cut-off body, one too large, or stopped
  }
  downloads.delete(handle);
  Atomics.store(state, 1, result);
  Atomics.store(state, 0, 1);
  Atomics.add(finished, 0, 1);
  Atomics.notify(finished, 0);
}

async function open(file) {
  if (busy) return;
  setBusy(true, `opening ${file.name}`);
  prompt = "";
  term.write(`\r\n\x1b[2mopening ${file.name} (${(file.size / 1048576).toFixed(1)} MiB); `);
  term.write("the first open downloads the symbols the dump needs\x1b[0m\r\n");
  const bytes = await file.arrayBuffer();
  const name = file.name.replace(/[^A-Za-z0-9_.-]/g, "_");
  worker.postMessage({ type: "open", name, bytes }, [bytes]);
}

document.getElementById("file").addEventListener("change", (event) => {
  const [file] = event.target.files;
  if (file) open(file);
  event.target.value = "";
});

for (const button of commandButtons) {
  button.addEventListener("click", () => {
    run(button.dataset.command);
    term.focus();
  });
}

const main = document.querySelector("main");
main.addEventListener("dragover", (event) => {
  event.preventDefault();
  main.classList.add("dragging");
});
main.addEventListener("dragleave", () => main.classList.remove("dragging"));
main.addEventListener("drop", (event) => {
  event.preventDefault();
  main.classList.remove("dragging");
  const [file] = event.dataTransfer.files;
  if (file) open(file);
});

term.focus();
