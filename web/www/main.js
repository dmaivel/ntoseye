// The page: a terminal with its own line editing, handing each line to the
// worker that runs ntoseye (worker.js). The module has no stdin to block
// on, so the page edits the line and sends it whole when Enter is pressed.

import { Terminal } from "./vendor/xterm/xterm.js";
import { FitAddon } from "./vendor/addon-fit/addon-fit.js";

// The page's colors (index.html), light or dark as its `data-theme` is, with
// an ANSI palette that reads on either background. ntoseye uses black only
// as the stop banner's plate and white only as its BREAK badge's text on red
// (ui::plate, ui::badge): black is a band just off the background, and white
// whichever of light or dark reads on that theme's red.
const palettes = {
  light: {
    black: "#ededed", red: "#b42318", green: "#1a7f37", yellow: "#9a6700",
    blue: "#0550ae", magenta: "#8250df", cyan: "#1b7c83", white: "#ffffff",
    brightBlack: "#6e6e6e", brightRed: "#cf222e", brightGreen: "#2da44e", brightYellow: "#bf8700",
    brightBlue: "#0969da", brightMagenta: "#a475f9", brightCyan: "#3192aa", brightWhite: "#000000",
  },
  dark: {
    black: "#262626", red: "#ff7b72", green: "#3fb950", yellow: "#d29922",
    blue: "#58a6ff", magenta: "#bc8cff", cyan: "#39c5cf", white: "#0e0e0e",
    brightBlack: "#868686", brightRed: "#ffa198", brightGreen: "#56d364", brightYellow: "#e3b341",
    brightBlue: "#79c0ff", brightMagenta: "#d2a8ff", brightCyan: "#56d4dd", brightWhite: "#f4f4f4",
  },
};
const root = document.documentElement;
const css = (name) => getComputedStyle(root).getPropertyValue(name).trim();

function theme() {
  return {
    ...palettes[root.dataset.theme === "dark" ? "dark" : "light"],
    background: css("--bg"),
    foreground: css("--text"),
    cursor: css("--strong"),
    cursorAccent: css("--bg"),
    selectionBackground: css("--strong"),
    selectionForeground: css("--bg"),
    scrollbarSliderBackground: css("--faint"),
    scrollbarSliderHoverBackground: css("--muted"),
    scrollbarSliderActiveBackground: css("--muted"),
  };
}

const term = new Terminal({
  convertEol: true,
  cursorBlink: true,
  scrollback: 20000,
  // The system's monospace fonts (index.html): no web font to wait for.
  fontFamily: css("--mono"),
  fontSize: 14,
  // xterm's DOM renderer clips each row to its cell, and DejaVu Sans Mono
  // (and Menlo, drawn from it) puts `_` a pixel below the font's descent:
  // at 1.0 the underscores in `module!__symbol` vanish.
  lineHeight: 1.2,
  theme: theme(),
});

function setTheme(name) {
  root.dataset.theme = name;
  term.options.theme = theme();
}

// The toggle's pick holds from then on (index.html applies it before the
// first paint); until there is one, the theme follows the system's.
document.getElementById("theme").addEventListener("click", () => {
  const next = root.dataset.theme === "dark" ? "light" : "dark";
  localStorage.setItem("theme", next);
  setTheme(next);
  term.focus();
});
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", ({ matches }) => {
  if (!localStorage.getItem("theme")) setTheme(matches ? "dark" : "light");
});

const fit = new FitAddon();
term.loadAddon(fit);
term.open(document.getElementById("terminal"));
fit.fit();
new ResizeObserver(() => fit.fit()).observe(document.getElementById("terminal"));

const fileInput = document.getElementById("file");
const shortcuts = document.getElementById("shortcuts");
const shortcutsSummary = shortcuts.querySelector("summary");
const commandButtons = [...shortcuts.querySelectorAll("button")];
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
// Until the worker has loaded the module. A dump picked meanwhile waits in
// `pending` and opens once the module is ready, so the module's download
// overlaps the time it takes to pick a file.
let loading = true;
let pending = null;
// The worker's Ctrl+C flag (worker.js), when the page has shared memory.
let interrupt = null;

// Opening a dump is greyed out while one opens or a line runs, and the
// shortcuts too while no dump is open.
function setBusy(value) {
  busy = value;
  fileInput.disabled = value && !loading;
  const idle = !value && prompt;
  for (const button of commandButtons) button.disabled = !idle;
  shortcutsSummary.setAttribute("aria-disabled", String(!idle));
  if (!idle) shortcuts.open = false;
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
  closePopup();
  setBusy(false);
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
  closePopup();
  term.write("\r\n");
  if (command.trim() && history[history.length - 1] !== command) history.push(command);
  historyIndex = history.length;
  line = "";
  cursor = 0;
  setBusy(true);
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

// Tab completion (worker.js, complete): the word before the cursor, as the
// native prompt completes it. One completion is taken; several open a list
// under the cursor, which follows typing until the word ends. The list holds
// every completion: the completer already stops a symbol search at 1024.
const popupElement = document.getElementById("completions");
let popup = null; // { items, selected }
let completionRequest = null; // { id, line, cursor, refill }
let completionId = 0;

function requestCompletions(refill) {
  completionRequest = { id: ++completionId, line, cursor, refill };
  worker.postMessage({ type: "complete", id: completionId, line, cursor });
}

function showCompletions({ id, items }) {
  const request = completionRequest;
  if (request?.id !== id) return;
  completionRequest = null;
  // The line changed since: a newer request follows, or none is wanted.
  if (busy || request.line !== line || request.cursor !== cursor) return;
  if (!request.refill && items.length === 1) {
    apply(items[0]);
    return;
  }
  const first = items[0];
  const word = first ? line.slice(first.start, Math.min(first.end, line.length)) : "";
  // As typing refills the list, it closes once nothing matches, the one
  // match is what was typed, or no word (or a number) is being typed.
  const finished = items.length === 1 && first.value === word;
  if (!items.length || (request.refill && (finished || !word || /^\d/.test(word)))) {
    closePopup();
    return;
  }
  showPopup(items, popup?.items[popup.selected]?.value);
}

function apply(item) {
  const end = Math.min(item.end, line.length);
  const start = Math.min(item.start, end);
  line = line.slice(0, start) + item.value + line.slice(end);
  cursor = start + item.value.length;
  if (item.append) {
    line = `${line.slice(0, cursor)} ${line.slice(cursor)}`;
    cursor += 1;
  }
  closePopup();
  redraw();
}

function closePopup() {
  popup = null;
  popupElement.hidden = true;
}

function showPopup(items, keep) {
  const rows = items.map((item) => {
    const row = document.createElement("div");
    const value = document.createElement("span");
    value.textContent = item.value;
    const description = document.createElement("span");
    description.className = "muted";
    description.textContent = item.description;
    row.append(value, description);
    row.addEventListener("mousedown", (event) => {
      event.preventDefault();
      apply(item);
    });
    return row;
  });
  popupElement.replaceChildren(...rows);
  popupElement.hidden = false;
  popup = { items, selected: 0 };
  select(Math.max(0, items.findIndex((item) => item.value === keep)));
  // Placed once xterm has drawn the line, where its cursor then is.
  term.write("", placePopup);
}

function select(index) {
  popupElement.children[popup.selected].classList.remove("selected");
  popup.selected = index;
  const row = popupElement.children[index];
  row.classList.add("selected");
  row.scrollIntoView({ block: "nearest" });
}

// Under the start of the word being completed, or above the line when the
// list does not fit below it.
function placePopup() {
  if (!popup) return;
  const main = popupElement.offsetParent;
  const origin = main.getBoundingClientRect();
  const screen = term.element.querySelector(".xterm-screen").getBoundingClientRect();
  const cellWidth = screen.width / term.cols;
  const cellHeight = screen.height / term.rows;
  const { cursorX, cursorY } = term.buffer.active;
  const column = Math.max(0, cursorX - (cursor - popup.items[0].start));
  const left = screen.left - origin.left - main.clientLeft + column * cellWidth;
  const top = screen.top - origin.top - main.clientTop + (cursorY + 1) * cellHeight;
  const fitsBelow = top + popupElement.offsetHeight <= main.clientHeight;
  popupElement.style.left = `${Math.max(0, Math.min(left, main.clientWidth - popupElement.offsetWidth))}px`;
  popupElement.style.top = `${fitsBelow ? top : top - cellHeight - popupElement.offsetHeight}px`;
}

// The list's keys, while it is open: moving, taking and closing.
function popupKey(data) {
  const step = { "\x1b[A": -1, "\x1b[B": 1, "\t": 1, "\x1b[Z": -1 }[data];
  if (step) {
    const count = popup.items.length;
    select((popup.selected + step + count) % count);
  } else if (data === "\r") {
    apply(popup.items[popup.selected]);
  } else if (data === "\x1b") {
    closePopup();
  } else {
    return false;
  }
  return true;
}

// Keys as xterm reports them: escape sequences for the editing keys,
// anything else typed or pasted as text.
const keys = {
  "\r": submit,
  "\t": () => requestCompletions(false),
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
  if (busy) {
    // Ctrl+C stops the line that runs.
    if (data === "\x03" && interrupt) {
      Atomics.store(interrupt, 0, 1);
      term.write("^C");
    }
    return;
  }
  if (!prompt) return;
  if (popup && popupKey(data)) return;
  const refill = popup !== null;
  const key = keys[data];
  if (key) {
    key();
  } else if (!data.startsWith("\x1b")) {
    // Text, typed or pasted: a pasted line break runs what precedes it,
    // and the rest of the paste is dropped while that command runs.
    const [first, ...rest] = data.replace(/\r\n?/g, "\n").split("\n");
    insert(first.replace(/[\x00-\x1f\x7f]/g, ""));
    if (rest.length) submit();
  }
  // An open list follows the word at the cursor as it is edited.
  if (refill && popup && !busy) requestCompletions(true);
});

worker.onmessage = ({ data }) => {
  switch (data.type) {
    case "ready":
      interrupt = data.interrupt;
      document.getElementById("version").textContent = `v${data.version}`;
      loading = false;
      setBusy(false);
      if (pending) {
        open(pending);
        pending = null;
      }
      break;
    case "out":
      term.write(data.data);
      break;
    case "prompt":
      showPrompt(data.text);
      break;
    case "closed":
      prompt = "";
      setBusy(false);
      break;
    case "completions":
      showCompletions(data);
      break;
    case "fetch":
      fetchFor(data);
      break;
    case "body":
      deliver(data);
      break;
    case "release": {
      // Stops the download if it still runs, and drops its body.
      downloads.get(data.handle)?.abort.abort();
      downloads.delete(data.handle);
      break;
    }
    case "fatal":
      stop(data.message);
      break;
  }
};

// A worker that fails to load (worker.js, or the WASI shim it imports)
// posts nothing; this is the only word of it the page gets.
worker.onerror = (event) => {
  stop(event.message || "could not start the worker: worker.js or the WASI shim it imports failed to load");
};

function stop(message) {
  prompt = "";
  term.writeln(`\r\n\x1b[31m${message}\x1b[0m`);
  term.writeln("The module stopped; reload the page to start again.");
  loading = false;
  setBusy(true);
  interrupt = null;
}

// The downloads the worker asked for (web/www/worker.js, http_start), by
// handle: each one's body, kept here until the worker takes it, and what
// stops it.
const downloads = new Map();

// A download that receives nothing for this long is given up, as ntoseye's
// own client gives up a read after 30 s (reqwest's default), and ntoseye
// goes on without the file. The wait starts at the response, not the
// request: the browser may queue a request behind others to the same host.
const STALL_MS = 30_000;

// Fetch `url`, keeping its body and `control`'s counts current for the
// progress bar, and wake the worker when it is done.
async function fetchFor({ handle, url, control, finished }) {
  const state = new Int32Array(control, 0, 3); // [done, status, delivered]
  const counts = new BigInt64Array(control, 16, 2); // [received, total or -1]
  const download = { state, abort: new AbortController(), chunks: [] };
  downloads.set(handle, download);
  let result = 1; // no response
  let stall;
  const expectMore = () => {
    clearTimeout(stall);
    stall = setTimeout(() => download.abort.abort(), STALL_MS);
  };
  try {
    const response = await fetch(url, { signal: download.abort.signal });
    result = response.status;
    if (response.ok) {
      const length = Number(response.headers.get("Content-Length"));
      if (length > 0) Atomics.store(counts, 1, BigInt(length));
      let received = 0;
      expectMore();
      for (const reader = response.body.getReader(); ; ) {
        const { done, value } = await reader.read();
        if (done) break;
        expectMore();
        download.chunks.push(value);
        received += value.length;
        Atomics.store(counts, 0, BigInt(received));
      }
      // A body shorter than its length was cut off.
      if (length > 0 && received !== length) result = 1;
    }
  } catch {
    result = 1; // no response, a cut-off or stalled body, or stopped
  }
  clearTimeout(stall);
  Atomics.store(state, 1, result);
  Atomics.store(state, 0, 1);
  Atomics.add(finished, 0, 1);
  Atomics.notify(finished, 0);
}

// Copy a finished download's body into `body`, the buffer of its length
// the worker made for it (http_body), and wake the worker waiting on it.
function deliver({ handle, body }) {
  const { state, chunks } = downloads.get(handle);
  const into = new Uint8Array(body);
  let at = 0;
  for (const chunk of chunks) {
    if (at >= into.length) break;
    into.set(chunk.subarray(0, into.length - at), at);
    at += chunk.length;
  }
  Atomics.store(state, 2, 1);
  Atomics.notify(state, 2);
}

// The module reads the whole dump into its memory, which wasm32 caps at
// 4 GiB, and the symbols, indexes and ntoseye itself need room beside it.
const MAX_DUMP_BYTES = 3 * 2 ** 30;

// Leave the line the cursor is on, unless it is at the start of an empty one.
function leaveLine() {
  if (term.buffer.active.cursorX) term.write("\r\n");
}

async function open(file) {
  if (loading) {
    pending = file;
    return;
  }
  if (busy) return;
  if (file.size > MAX_DUMP_BYTES) {
    const gib = (file.size / 2 ** 30).toFixed(1);
    leaveLine();
    // Set apart from what follows by a blank line, as a command's output is.
    term.write(`\x1b[31m${file.name} is ${gib} GiB; the browser build opens dumps up to 3 GiB.\x1b[0m\r\n\r\n`);
    if (prompt) redraw();
    return;
  }
  setBusy(true);
  prompt = "";
  leaveLine();
  const bytes = await file.arrayBuffer();
  // The module names the dump as it opens it: keep all but what a path
  // cannot hold.
  const name = file.name.replace(/[/\\\x00-\x1f]/g, "_");
  worker.postMessage({ type: "open", name, bytes }, [bytes]);
}

fileInput.addEventListener("change", (event) => {
  const [file] = event.target.files;
  if (file) open(file);
  event.target.value = "";
});

// The shortcuts open only while a command can run, and close once one
// runs, on a click elsewhere, or on Escape.
shortcutsSummary.addEventListener("click", (event) => {
  if (shortcutsSummary.getAttribute("aria-disabled") === "true") event.preventDefault();
});
document.addEventListener("click", (event) => {
  if (shortcuts.open && !shortcuts.contains(event.target)) shortcuts.open = false;
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && shortcuts.open) {
    shortcuts.open = false;
    term.focus();
  }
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
