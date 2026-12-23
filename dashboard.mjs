// Local approval dashboard, started by --dashboard. A start page and
// the approval page on 127.0.0.1: calls waiting on an ask, the
// decisions as they happen, and the rules in use. Node built-ins only.
//
// The page can approve tool calls, so the agent being supervised must
// not be able to use it. Three checks on every request:
//   - the listener is bound to 127.0.0.1, never a routable address;
//   - the Host header must be this listener (a DNS-rebinding page
//     reaches the port under its own hostname);
//   - a random token, printed once on stderr and carried in the link.
//     Another site cannot read it, so it cannot forge a decision.
// A process that can read may-i's stderr or memory can approve its own
// calls. That is the same boundary the /dev/tty prompt has.

import { createServer } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describeArgs } from "./prompt.mjs";

const MAX_EVENTS = 200;
const MAX_BODY_BYTES = 4096;
const MAX_ARGS_CHARS = 20000;
export const DEFAULT_DASHBOARD_PORT = 7421;
const PORT_ATTEMPTS = 20;

function sameToken(given, token) {
  if (typeof given !== "string") return false;
  const a = Buffer.from(given);
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

// The link carries the token, and a command line is visible to other
// users of the machine. So the opener is given a file only this user
// can read, and that file sends the browser on to the link.
function openInBrowser(url) {
  try {
    const dir = mkdtempSync(join(tmpdir(), "mayi-dashboard-"));
    const page = join(dir, "open.html");
    const target = JSON.stringify(url).replace(/</g, "\\u003c");
    writeFileSync(page, `<!doctype html><meta charset="utf-8"><title>may-i</title><script>location.replace(${target})</script>\n`, { mode: 0o600 });
    const cleanup = setTimeout(() => rmSync(dir, { recursive: true, force: true }), 15000);
    cleanup.unref();
    const [command, args] = process.platform === "darwin" ? ["open", [page]]
      : process.platform === "win32" ? ["cmd", ["/c", "start", "", page]]
      : ["xdg-open", [page]];
    const opener = spawn(command, args, { stdio: "ignore", detached: true });
    opener.on("error", () => {});
    opener.unref();
  } catch {
    // No browser to open. The link is on stderr.
  }
}

function listen(server, port) {
  return new Promise((done, fail) => {
    const onError = (err) => { server.off("listening", onListening); fail(err); };
    const onListening = () => { server.off("error", onError); done(); };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, "127.0.0.1");
  });
}

// port: null tries DEFAULT_DASHBOARD_PORT and the ones after it, so
// several may-i processes (one per MCP server) each get a page. A
// number is used as given, and a busy port rejects.
export async function startDashboard({
  port = null,
  token = randomBytes(24).toString("hex"),
  getRules = () => [],
  info = {},
  open = openInBrowser,
  now = () => Date.now(),
} = {}) {
  const pending = new Map(); // askId -> { view, settle }
  const events = [];
  const clients = new Set();
  let askCounter = 0;
  let lastOpenAt = -Infinity;

  function send(message) {
    const frame = `data: ${JSON.stringify(message)}\n\n`;
    for (const client of clients) client.write(frame);
  }

  let client = null;

  function snapshot() {
    return {
      type: "state",
      info: { ...info, client },
      now: now(),
      pending: Array.from(pending.values(), (entry) => entry.view),
      events,
      rules: getRules(),
    };
  }

  function refuse(res, status, text) {
    res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
    res.end(text);
  }

  let address = null;

  function sendPage(res, html, { formAction = "'none'" } = {}) {
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action ${formAction}; frame-ancestors 'none'`,
    });
    res.end(html);
  }

  const server = createServer((req, res) => {
    const host = req.headers.host;
    if (host !== `127.0.0.1:${address.port}` && host !== `localhost:${address.port}`) {
      return refuse(res, 403, "may-i dashboard: unexpected Host header.\n");
    }
    let url;
    try {
      url = new URL(req.url, `http://${host}`);
    } catch {
      return refuse(res, 400, "may-i dashboard: bad request.\n");
    }
    const given = req.headers["x-mayi-token"] ?? url.searchParams.get("token");
    const authed = sameToken(given, token);
    // The start page has no token and no call data. It is how a person
    // opens the dashboard when the browser did not, without hunting
    // for a long link. Approve and deny still need the token.
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/start") && !authed) {
      return sendPage(res, START_PAGE, { formAction: "'self'" });
    }
    if (!authed) {
      return refuse(res, 403, "may-i dashboard: missing or wrong token. Open the start page may-i printed, or the full link with the token.\n");
    }

    if (req.method === "GET" && url.pathname === "/") {
      return sendPage(res, PAGE);
    }
    if (req.method === "GET" && url.pathname === "/start") {
      res.writeHead(302, { location: `/?token=${encodeURIComponent(token)}`, "cache-control": "no-store", "referrer-policy": "no-referrer" });
      return res.end();
    }

    if (req.method === "GET" && url.pathname === "/events") {
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-store",
        "x-accel-buffering": "no",
      });
      res.write(`data: ${JSON.stringify(snapshot())}\n\n`);
      clients.add(res);
      const beat = setInterval(() => res.write(": keep-alive\n\n"), 15000);
      req.on("close", () => { clearInterval(beat); clients.delete(res); });
      return;
    }

    if (req.method === "POST" && url.pathname === "/decide") {
      // A form posted from another site cannot set this content type
      // without a preflight, and has no token anyway.
      if (!String(req.headers["content-type"] || "").startsWith("application/json")) {
        return refuse(res, 415, "may-i dashboard: send JSON.\n");
      }
      let body = "";
      let tooBig = false;
      req.on("data", (chunk) => {
        body += chunk;
        if (body.length > MAX_BODY_BYTES) { tooBig = true; req.destroy(); }
      });
      req.on("end", () => {
        if (tooBig) return;
        let parsed;
        try {
          parsed = JSON.parse(body);
        } catch {
          return refuse(res, 400, "may-i dashboard: body is not JSON.\n");
        }
        const entry = parsed && typeof parsed.askId === "string" ? pending.get(parsed.askId) : undefined;
        if (!entry) return refuse(res, 409, "may-i dashboard: that call is no longer waiting.\n");
        const answer = parsed.answer;
        // Anything that is not one of the two approvals is a deny.
        if (answer === "approve") entry.settle({ outcome: "approved(dashboard)", remember: false });
        else if (answer === "remember" && entry.view.canRemember) entry.settle({ outcome: "approved(dashboard)", remember: true });
        else entry.settle({ outcome: "denied(dashboard)", remember: false });
        res.writeHead(204, { "cache-control": "no-store" });
        res.end();
      });
      return;
    }

    refuse(res, 404, "may-i dashboard: not found.\n");
  });

  if (port === null) {
    let lastError = null;
    for (let attempt = 0; attempt < PORT_ATTEMPTS; attempt++) {
      try {
        await listen(server, DEFAULT_DASHBOARD_PORT + attempt);
        lastError = null;
        break;
      } catch (err) {
        if (err.code !== "EADDRINUSE") throw err;
        lastError = err;
      }
    }
    if (lastError) throw new Error(`ports ${DEFAULT_DASHBOARD_PORT}-${DEFAULT_DASHBOARD_PORT + PORT_ATTEMPTS - 1} are all in use; pass --dashboard-port`);
  } else {
    await listen(server, port);
  }
  address = server.address();
  // The page must never keep may-i alive after its server is gone.
  server.unref();
  const url = `http://127.0.0.1:${address.port}/?token=${token}`;
  const startUrl = `http://127.0.0.1:${address.port}/`;
  if (open) {
    lastOpenAt = now();
    open(url);
  }

  return {
    url,
    startUrl,
    port: address.port,
    token,

    // Resolves with { outcome, remember }. Only a click on an approve
    // button approves: the timeout, a closed dashboard, and any other
    // answer deny.
    ask(callId, tool, args, { timeoutMs, canRemember = false, rule = null, onPending = null } = {}) {
      return new Promise((resolve) => {
        const askId = `${++askCounter}-${randomBytes(6).toString("hex")}`;
        let argsText;
        try {
          argsText = JSON.stringify(args, null, 2) ?? "undefined";
        } catch {
          argsText = "(arguments could not be shown)";
        }
        const truncated = argsText.length > MAX_ARGS_CHARS;
        const view = {
          askId,
          callId: callId === undefined ? null : callId,
          tool: String(tool),
          rule,
          preview: describeArgs(args),
          args: truncated ? argsText.slice(0, MAX_ARGS_CHARS) : argsText,
          argsOmittedChars: truncated ? argsText.length - MAX_ARGS_CHARS : 0,
          canRemember: !!canRemember,
          askedAt: now(),
          deadline: now() + timeoutMs,
        };
        const timer = setTimeout(() => settle({ outcome: "denied(dashboard-timeout)", remember: false }), timeoutMs);
        function settle(result) {
          if (!pending.has(askId)) return;
          pending.delete(askId);
          clearTimeout(timer);
          send({ type: "resolved", askId, outcome: result.outcome });
          resolve(result);
        }
        pending.set(askId, { view, settle });
        send({ type: "ask", ask: view, now: now() });
        // Lets the proxy withdraw the prompt when the client cancels the
        // call. Settles as a deny and tells open pages to drop the card.
        if (typeof onPending === "function") {
          onPending(() => settle({ outcome: "denied(dashboard-cancelled)", remember: false }));
        }
        // Nobody is looking: bring the page up. At most once every 10s,
        // so a burst of asks opens one tab.
        if (clients.size === 0 && open && now() - lastOpenAt > 10000) {
          lastOpenAt = now();
          open(url);
        }
      });
    },

    // The MCP client's name from initialize. Display only.
    setClient(name) {
      client = typeof name === "string" && name ? name : null;
      send({ type: "client", client });
    },

    record(entry) {
      events.push(entry);
      if (events.length > MAX_EVENTS) events.shift();
      send({ type: "event", entry });
    },

    rulesChanged() {
      send({ type: "rules", rules: getRules() });
    },

    close() {
      for (const entry of Array.from(pending.values())) entry.settle({ outcome: "denied(dashboard-closed)", remember: false });
      for (const client of clients) client.end();
      clients.clear();
      return new Promise((done) => server.close(() => done()));
    },
  };
}

const PAGE = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>may-i</title>
<style>
:root{--accent:#8fa0ff;--fg:#ececec;--mut:#9a9a9a;--allow:#35dfb4;--deny:#ff5c6c;--ask:#f5b83d;--line:rgba(255,255,255,.13);--mono:"SF Mono","Menlo","Consolas","Liberation Mono",ui-monospace,monospace}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{background:#07070b;color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
  background-image:radial-gradient(60% 50% at 15% 0%,rgba(143,160,255,.14),transparent 70%),radial-gradient(50% 45% at 100% 100%,rgba(53,223,180,.06),transparent 70%);background-attachment:fixed;overflow-x:hidden}
button,input{font:inherit;color:inherit}
button{cursor:pointer}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:14px;padding:14px 24px;border-bottom:1px solid var(--line);
  background:rgba(7,7,11,.82);-webkit-backdrop-filter:blur(18px);backdrop-filter:blur(18px)}
header svg{width:28px;height:28px;flex:none}
.brand b{display:block;letter-spacing:.08em;font-size:15px;font-weight:600;color:#fff}
.brand span{display:block;font-size:12px;color:var(--mut)}
.grow{flex:1}
.pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;border:1px solid var(--line);background:rgba(255,255,255,.05);font-size:12px;color:var(--mut);max-width:100%}
.pill i{width:7px;height:7px;border-radius:50%;background:var(--mut);flex:none}
.pill.live i{background:var(--allow);box-shadow:0 0 10px var(--allow)}
.pill.down{color:var(--deny)}.pill.down i{background:var(--deny)}
.pill b{color:#fff;font-weight:500;overflow-wrap:anywhere}
main{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr);gap:20px;padding:22px 24px 40px;max-width:1500px;margin:0 auto}
.col-asks,.col-side{min-width:0}
@media (max-width:980px){
  header{flex-wrap:wrap;padding:12px 16px}
  main{display:flex;flex-direction:column;padding:14px 14px 32px;gap:14px}
  .col-asks,.col-side{display:contents}
  #sec-pending{order:1}#sec-stats{order:2}#sec-feed{order:3}#sec-rules{order:4}
}
.glass{position:relative;border-radius:18px;border:1px solid var(--line);
  background:linear-gradient(135deg,rgba(255,255,255,.08),rgba(255,255,255,.02) 42%,rgba(143,160,255,.04)),rgba(10,10,16,.78);
  box-shadow:0 18px 40px -24px rgba(0,0,0,.8)}
section{padding:18px 18px 16px;margin-bottom:16px;min-width:0}
h2{margin:0 0 12px;font-size:13px;font-weight:600;letter-spacing:.02em;color:#fff;display:flex;gap:10px;align-items:center}
h2 .n{margin-left:auto;color:var(--mut);font-weight:500}
.empty{padding:22px 6px;color:var(--mut);text-align:center}
.empty b{display:block;color:var(--fg);font-weight:600;font-size:16px;margin-bottom:6px}
.ask{padding:16px 16px 14px;margin-bottom:12px;border-color:rgba(245,184,61,.45);overflow:hidden;animation:in .35s cubic-bezier(.2,.7,.2,1)}
@keyframes in{from{opacity:0;transform:translateY(10px) scale(.99)}}
.ask .bar{position:absolute;left:0;top:0;height:3px;width:100%;background:var(--ask);transform-origin:0 50%}
.ask .top{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.ask .tool{font:600 18px/1.3 var(--mono);color:#fff;overflow-wrap:anywhere}
.ask .left{margin-left:auto;color:var(--ask);font-variant-numeric:tabular-nums;font-size:13px}
.ask .meta{color:var(--mut);font-size:13px;margin:6px 0 12px;overflow-wrap:anywhere}
pre{margin:0;padding:12px 14px;border-radius:12px;border:1px solid rgba(255,255,255,.08);background:rgba(0,0,0,.45);overflow:auto;max-height:340px;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 var(--mono)}
pre .del{color:var(--deny);background:rgba(255,92,108,.09);display:block}
pre .add{color:var(--allow);background:rgba(53,223,180,.08);display:block}
pre .dim{color:var(--mut)}
details{margin-top:10px}
summary{cursor:pointer;color:var(--mut);font-size:13px}
details pre{margin-top:8px}
.acts{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}
.btn{padding:10px 18px;border-radius:12px;border:1px solid var(--line);background:rgba(255,255,255,.06);font-size:14px;font-weight:600;min-height:42px;transition:background .15s,border-color .15s,transform .1s}
.btn:hover{background:rgba(255,255,255,.12)}.btn:active{transform:scale(.97)}
.btn:focus-visible,summary:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.btn.ok{background:var(--allow);border-color:var(--allow);color:#00140e}
.btn.ok:hover{background:#5cf0c8}
.btn.no{border-color:rgba(255,92,108,.55);color:var(--deny)}
.btn.no:hover{background:rgba(255,92,108,.14)}
.btn[disabled]{opacity:.45;cursor:default}
.stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:16px}
.stat{padding:12px 14px}
.stat b{display:block;font-size:24px;font-weight:600;color:#fff;font-variant-numeric:tabular-nums}
.stat span{font-size:12px;color:var(--mut)}
.c-allow{color:var(--allow)}.c-deny{color:var(--deny)}.c-ask{color:var(--ask)}
.feed{max-height:460px;overflow:auto;margin:0 -6px}
.row{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:10px;padding:8px 6px;border-radius:9px;align-items:start}
.row:hover{background:rgba(255,255,255,.04)}
.row time{color:var(--mut);font-variant-numeric:tabular-nums;font-size:12px}
.row .t{overflow-wrap:anywhere;font-family:var(--mono);font-size:13px}
.tag{font-size:12px;padding:2px 9px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}
.rules .row{grid-template-columns:auto minmax(0,1fr) auto}
.rules .i{color:var(--mut);font-variant-numeric:tabular-nums}
.note{color:var(--mut);font-size:13px;margin-top:12px}
@media (min-width:981px){.recent{display:none !important}}
.recent{margin-top:14px;border-top:1px solid var(--line);padding-top:10px}
.recent h3{margin:0 0 6px;font-size:12px;font-weight:600;color:var(--mut)}
.recent .row{padding:5px 4px}
.acts .hint{display:none}
.gone{margin:0 0 12px;padding:10px 14px;border-radius:12px;border:1px solid var(--line);color:var(--mut);font-size:13px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
@media (max-width:640px){
  .ask .left{margin-left:0;width:100%}
  .acts{flex-direction:column}
  .btn{width:100%}
  .row{grid-template-columns:minmax(0,1fr) auto}
  .row time{grid-column:1/-1}
  .rules .row{grid-template-columns:auto minmax(0,1fr)}
  .rules .tag{grid-column:2;justify-self:start}
  .pill{white-space:normal}
  header .pill#target{display:none}
  section{padding:14px 12px 12px}
  .ask{padding:14px 12px 12px}
  pre{max-height:220px}
  .btn{min-height:48px;font-size:15px}
  /* Keep the decision buttons reachable while a long argument list scrolls. */
  .acts{position:sticky;bottom:0;z-index:2;margin:10px -12px -12px;padding:10px 12px calc(12px + env(safe-area-inset-bottom));
    background:linear-gradient(rgba(12,12,18,0),rgba(12,12,18,.96) 22%);border-radius:0 0 18px 18px}
}
@media (max-width:420px){
  header{gap:8px}
  .brand span{display:none}
}
@media (prefers-reduced-motion:reduce){.ask{animation:none}.btn{transition:none}}
</style>
</head>
<body>
<header>
  <svg viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="18.5" fill="none" stroke="#fff" stroke-width="1.4"/><path d="M20 8.5 24.5 13 20 17.5 15.5 13z" fill="#fff"/><path d="M15.5 20h9v11h-9z" fill="#fff"/><path d="M11 31.5 15.5 24v7.5zM29 31.5 24.5 24v7.5z" fill="#fff"/></svg>
  <div class="brand"><b>may-i</b><span>Approval dashboard</span></div>
  <div class="grow"></div>
  <span class="pill" id="client" hidden></span>
  <span class="pill" id="target" hidden></span>
  <span class="pill" id="conn" role="status"><i></i><span>connecting</span></span>
</header>
<main>
  <div class="col-asks">
    <section class="glass" id="sec-pending" aria-labelledby="h-pending">
      <h2 id="h-pending">Waiting for you <span class="n" id="n-pending">0</span></h2>
      <div id="pending" aria-live="polite"></div>
      <div class="recent" id="recent" hidden></div>
    </section>
    <section class="glass rules" id="sec-rules" aria-labelledby="h-rules">
      <h2 id="h-rules">Rules in use <span class="n" id="n-rules">0</span></h2>
      <div id="rules"></div>
      <div class="note">Checked top to bottom. The first rule that matches decides. A call no rule matches asks.</div>
    </section>
  </div>
  <div class="col-side">
    <div class="stats" id="sec-stats">
      <div class="glass stat"><b id="s-allow">0</b><span class="c-allow">allowed</span></div>
      <div class="glass stat"><b id="s-deny">0</b><span class="c-deny">denied</span></div>
      <div class="glass stat"><b id="s-ask">0</b><span class="c-ask">asked</span></div>
    </div>
    <section class="glass" id="sec-feed" aria-labelledby="h-feed">
      <h2 id="h-feed">Decisions <span class="n" id="n-feed">0</span></h2>
      <div class="feed" id="feed"></div>
      <div class="note" id="feed-note"></div>
    </section>
  </div>
</main>
<script>
"use strict";
let token = new URLSearchParams(location.search).get("token");
try {
  if (token) {
    sessionStorage.setItem("mayi-dashboard-token", token);
    history.replaceState(null, "", location.pathname);
  } else {
    token = sessionStorage.getItem("mayi-dashboard-token");
  }
} catch {}
if (!token) location.replace("/");
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const asks = new Map();
let events = [];
let skew = 0;
let connected = false;
let clientLabel = null;

function kind(verdict) {
  if (verdict === "allow") return "allow";
  if (verdict.startsWith("deny")) return "deny";
  if (verdict.startsWith("ask")) return /approved|granted/.test(verdict) ? "ask-yes" : "ask-no";
  return "deny";
}
function verdictText(verdict) {
  const v = String(verdict);
  if (v === "allow") return "allowed";
  if (v.startsWith("deny")) return v.includes("blocked-allow") ? "denied (blocked allow)" : "denied";
  if (v.startsWith("ask")) {
    const rest = v.slice(4);
    if (rest.startsWith("granted")) return "allowed, remembered";
    if (rest.includes("approved")) return rest.includes("dashboard") ? "approved by you" : "approved";
    if (rest.includes("cancelled(client)")) return "cancelled by the agent";
    if (rest.includes("timeout")) return "denied, no answer in time";
    if (rest.includes("cancelled")) return "denied, prompt cancelled";
    if (rest.includes("closed")) return "denied, dashboard closed";
    return "denied after asking";
  }
  return v;
}

function tone(verdict) { const k = kind(verdict); return k === "allow" || k === "ask-yes" ? "c-allow" : "c-deny"; }

function renderPreview(pre, ask) {
  if (!ask.preview) { pre.textContent = ask.args; return; }
  for (const line of ask.preview) {
    const cls = /^\s+- /.test(line) ? "del" : /^\s+\+ /.test(line) ? "add" : /^\s+\(|^\s+\| …|not shown$/.test(line) ? "dim" : "";
    const span = el("span", cls, line + "\n");
    pre.appendChild(span);
  }
}

function decide(askId, answer) {
  const entry = asks.get(askId);
  if (!entry || entry.sent) return;
  entry.sent = true;
  entry.node.querySelectorAll("button").forEach((b) => { b.disabled = true; });
  const clicked = entry.node.querySelector('[data-answer="' + answer + '"]');
  if (clicked) clicked.textContent = answer === "deny" ? "Denying…" : "Approving…";
  fetch("/decide", { method: "POST", headers: { "content-type": "application/json", "x-mayi-token": token }, body: JSON.stringify({ askId, answer }) })
    .then((res) => { if (!res.ok && res.status !== 409) throw new Error(String(res.status)); })
    .catch(() => {
      entry.sent = false;
      entry.node.querySelectorAll("button").forEach((b) => {
        b.disabled = !connected;
        b.textContent = b.dataset.answer === "approve" ? "Approve" : b.dataset.answer === "remember" ? "Approve + remember" : "Deny";
      });
      entry.node.querySelector(".meta").textContent = "Could not reach may-i. The call is still waiting; try again.";
    });
}

function addAsk(ask) {
  if (asks.has(ask.askId)) return;
  const node = el("article", "glass ask");
  node.setAttribute("aria-label", "Approve tool call " + ask.tool);
  const bar = el("div", "bar");
  const top = el("div", "top");
  top.append(el("span", "tag c-ask", "ASK"), el("span", "tool", ask.tool), el("span", "left"));
  const meta = el("div", "meta", (ask.rule ? "rule: " + ask.rule : "no rule matched, default ask") + (ask.callId === null ? "" : " · call id " + ask.callId));
  const pre = el("pre");
  renderPreview(pre, ask);
  node.append(bar, top, meta, pre);
  if (ask.preview || ask.argsOmittedChars) {
    const details = el("details");
    details.append(el("summary", "", "full arguments"));
    const full = el("pre", "", ask.args + (ask.argsOmittedChars ? "\n… " + ask.argsOmittedChars + " more characters not shown" : ""));
    details.append(full);
    node.append(details);
  }
  const acts = el("div", "acts");
  const ok = el("button", "btn ok", "Approve");
  ok.dataset.answer = "approve";
  ok.onclick = () => decide(ask.askId, "approve");
  acts.append(ok);
  if (ask.canRemember) {
    const rem = el("button", "btn", "Approve + remember");
    rem.dataset.answer = "remember";
    rem.title = "Approve, and stop asking for this tool under this rule for the rest of the session";
    rem.onclick = () => decide(ask.askId, "remember");
    acts.append(rem);
  }
  const no = el("button", "btn no", "Deny");
  no.dataset.answer = "deny";
  no.onclick = () => decide(ask.askId, "deny");
  acts.append(no);
  node.append(acts);
  asks.set(ask.askId, { ask, node, sent: false });
  $("pending").append(node);
  renderPending();
  if (document.hidden && "Notification" in window && Notification.permission === "granted") {
    try { new Notification("may-i: approve " + ask.tool + "?", { tag: ask.askId, body: clientLabel ? "Asked by " + clientLabel : undefined }); } catch {}
  }
}

function removeAsk(askId, outcome) {
  const entry = asks.get(askId);
  if (!entry) return;
  if (outcome === "denied(dashboard-cancelled)" || outcome === "denied(dashboard-timeout)") {
    const note = el("div", "gone", (outcome === "denied(dashboard-cancelled)"
      ? "The agent cancelled "
      : "No answer in time, so may-i denied ") + entry.ask.tool + ".");
    note.setAttribute("role", "status");
    entry.node.replaceWith(note);
    setTimeout(() => note.remove(), 8000);
  } else {
    entry.node.remove();
  }
  asks.delete(askId);
  renderPending();
}

function renderPending() {
  $("n-pending").textContent = asks.size;
  let empty = $("pending").querySelector(".empty");
  if (asks.size === 0 && !empty) {
    empty = el("div", "empty");
    empty.append(el("b", "", "Nothing waiting"), document.createTextNode("Calls that need a person show up here. Approve or Deny on this page. No answer in time is a deny."));
    $("pending").append(empty);
  } else if (asks.size > 0 && empty) empty.remove();
  document.title = asks.size ? "(" + asks.size + ") may-i: approval needed" : "may-i";
}

function tick() {
  const now = Date.now() + skew;
  for (const { ask, node } of asks.values()) {
    const total = ask.deadline - ask.askedAt;
    const left = Math.max(0, ask.deadline - now);
    node.querySelector(".bar").style.transform = "scaleX(" + (total > 0 ? left / total : 0) + ")";
    node.querySelector(".left").textContent = Math.ceil(left / 1000) + "s, then deny";
  }
  requestAnimationFrame(tick);
}

function renderFeed() {
  const feed = $("feed");
  feed.textContent = "";
  let allow = 0, deny = 0, asked = 0;
  for (const e of events) {
    const k = kind(e.verdict);
    if (k === "allow" || k === "ask-yes") allow++; else deny++;
    if (k.startsWith("ask")) asked++;
  }
  for (const e of events.slice().reverse()) {
    const row = el("div", "row");
    const time = el("time", "", new Date(e.timestamp).toLocaleTimeString([], { hour12: false }));
    time.dateTime = e.timestamp;
    const tool = el("span", "t", e.tool);
    tool.title = e.tool;
    const tag = el("span", "tag " + tone(e.verdict), verdictText(e.verdict));
    tag.title = e.verdict;
    row.append(time, tool, tag);
    feed.append(row);
  }
  if (events.length === 0) {
    const empty = el("div", "empty");
    empty.append(el("b", "", "No calls yet"), document.createTextNode("Every tool call the agent makes is listed here with its verdict."));
    feed.append(empty);
  }
  $("n-feed").textContent = events.length;
  renderRecent();
  $("s-allow").textContent = allow;
  $("s-deny").textContent = deny;
  $("s-ask").textContent = asked;
}

// On a narrow screen the Decisions list sits below the waiting calls,
// so the last few outcomes are repeated right under them.
function renderRecent() {
  const box = $("recent");
  box.textContent = "";
  const last = events.slice(-3).reverse();
  box.hidden = last.length === 0;
  if (last.length === 0) return;
  box.append(el("h3", "", "Latest decisions"));
  for (const e of last) {
    const row = el("div", "row");
    const time = el("time", "", new Date(e.timestamp).toLocaleTimeString([], { hour12: false }));
    const tag = el("span", "tag " + tone(e.verdict), verdictText(e.verdict));
    tag.title = e.verdict;
    row.append(time, el("span", "t", e.tool), tag);
    box.append(row);
  }
}

function setClient(name) {
  clientLabel = name || null;
  const pill = $("client");
  pill.hidden = !name;
  pill.textContent = "";
  if (name) {
    pill.append(document.createTextNode("agent "), el("b", "", name));
    pill.title = name;
  }
}

function renderRules(rules) {
  const box = $("rules");
  box.textContent = "";
  rules.forEach((rule, index) => {
    const row = el("div", "row");
    const label = el("span", "t", rule.label);
    label.title = rule.label;
    row.append(el("span", "i", String(index + 1).padStart(2, "0")), label, el("span", "tag c-" + rule.action, rule.action));
    box.append(row);
  });
  if (rules.length === 0) box.append(el("div", "empty", "No rules. Every call asks."));
  $("n-rules").textContent = rules.length;
}

function setConn(up) {
  connected = up;
  for (const entry of asks.values()) {
    if (!entry.sent) entry.node.querySelectorAll("button").forEach((b) => { b.disabled = !up; });
  }
  const pill = $("conn");
  pill.className = "pill " + (up ? "live" : "down");
  pill.lastElementChild.textContent = up ? "live" : "may-i is not running";
}

function connect() {
  const source = new EventSource("/events?token=" + encodeURIComponent(token));
  source.onopen = () => setConn(true);
  source.onerror = () => {
    setConn(false);
    // Calls that were waiting are denied by may-i when it goes away.
    for (const id of Array.from(asks.keys())) removeAsk(id);
  };
  source.onmessage = (message) => {
    const data = JSON.parse(message.data);
    if (data.type === "state") {
      skew = data.now - Date.now();
      for (const id of Array.from(asks.keys())) removeAsk(id);
      data.pending.forEach(addAsk);
      events = data.events;
      renderFeed();
      renderRules(data.rules);
      renderPending();
      setClient(data.info && data.info.client);
      const target = $("target");
      if (data.info && data.info.target) {
        target.hidden = false;
        target.textContent = "";
        target.append(document.createTextNode("in front of "), el("b", "", data.info.target));
        target.title = data.info.target;
      }
      $("feed-note").textContent = "Last 200 decisions since may-i started. The full record is " + ((data.info && data.info.audit) || "the audit file") + ".";
    } else if (data.type === "ask") addAsk(data.ask);
    else if (data.type === "resolved") removeAsk(data.askId, data.outcome);
    else if (data.type === "event") { events.push(data.entry); if (events.length > 200) events.shift(); renderFeed(); }
    else if (data.type === "rules") renderRules(data.rules);
    else if (data.type === "client") setClient(data.client);
  };
}

document.addEventListener("click", () => {
  if ("Notification" in window && Notification.permission === "default") Notification.requestPermission().catch(() => {});
}, { once: true });

renderPending();
renderFeed();
connect();
requestAnimationFrame(tick);
</script>
</body>
</html>`;

const START_PAGE = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>may-i: start here</title>
<style>
:root{--fg:#ececec;--mut:#9a9a9a;--allow:#35dfb4;--line:rgba(255,255,255,.13);--accent:#8fa0ff}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{background:#07070b;color:var(--fg);font:16px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
  background-image:radial-gradient(60% 50% at 15% 0%,rgba(143,160,255,.14),transparent 70%);overflow-x:hidden}
main{max-width:36rem;margin:0 auto;padding:28px 18px 48px}
h1{margin:0 0 8px;font-size:28px;letter-spacing:-.02em}
p{margin:0 0 14px;color:var(--mut)}
.card{padding:20px 18px;border-radius:18px;border:1px solid var(--line);background:rgba(255,255,255,.04)}
label{display:block;font-weight:600;margin:16px 0 8px}
input{width:100%;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:#000;color:var(--fg);min-height:46px}
button{width:100%;margin-top:14px;padding:12px 16px;border:0;border-radius:12px;background:var(--allow);color:#00140e;font:inherit;font-weight:700;min-height:46px;cursor:pointer}
button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.err{color:#ff5c6c;margin-top:12px}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.92em;color:var(--fg);overflow-wrap:anywhere}
.steps{margin:4px 0 6px;padding-left:22px;color:var(--mut)}
.steps li{margin:0 0 8px}
.steps b{color:var(--fg)}
</style>
</head>
<body>
<main>
  <h1>Start here</h1>
  <p>This is the local approval page for may-i. It only works on this computer.</p>
  <div class="card">
    <p>may-i tries to open the dashboard in a browser. If that did not happen, stay on this page and open the dashboard from here.</p>
    <ol class="steps">
      <li>Find the lines may-i printed in the terminal where it started:<br><code>[CONFIG] dashboard: http://127.0.0.1:…/?token=…</code></li>
      <li>Copy that whole link, or just the token after <code>token=</code>.</li>
      <li>Paste it below and choose <b>Open dashboard</b>.</li>
    </ol>
    <p>Anyone who has the full link can approve tool calls, so keep it on this machine. The token is new every time may-i starts.</p>
    <form id="open" action="/" method="get">
      <label for="token">Token or full dashboard link</label>
      <input id="token" name="token" autocomplete="off" spellcheck="false" inputmode="text" placeholder="Paste the token or the printed link">
      <button type="submit">Open dashboard</button>
    </form>
    <p class="err" id="err" hidden>That token was not accepted. Paste the token from this may-i start.</p>
  </div>
</main>
<script>
"use strict";
const params = new URLSearchParams(location.search);
if (params.get("token")) {
  document.getElementById("err").hidden = false;
  // A token in the address that was not accepted is from an earlier start.
  try { sessionStorage.removeItem("mayi-dashboard-token"); } catch {}
} else {
  // The dashboard page keeps its token in this tab and drops it from the
  // address bar, so a reload lands here. Go back with the saved token.
  try {
    const saved = sessionStorage.getItem("mayi-dashboard-token");
    if (saved) location.replace("/?token=" + encodeURIComponent(saved));
  } catch {}
}
document.getElementById("open").addEventListener("submit", (event) => {
  const input = document.getElementById("token");
  let raw = input.value.trim();
  try {
    if (/^https?:\/\//i.test(raw) || raw.includes("token=")) {
      const parsed = new URL(raw, location.origin);
      raw = parsed.searchParams.get("token") || raw;
    }
  } catch {}
  input.value = raw;
  if (!raw) event.preventDefault();
});
</script>
</body>
</html>`;
