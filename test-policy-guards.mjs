// Regression checks for the stdio/HTTP policy path:
// JSON-RPC batches must not skip allow/ask/deny, a JSON null line must
// not crash the proxy, elicitation {} is form mode, url-only clients
// are not sent a form prompt, and a late elicitation reply after
// timeout is not forwarded to the child.

import { spawn } from "node:child_process";
import http from "node:http";
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { configureForTest, handleClientLine } from "./mayi.mjs";

const mayiPath = fileURLToPath(new URL("./mayi.mjs", import.meta.url));
const node = process.execPath;
const dir = mkdtempSync(join(tmpdir(), "mayi-guards-"));
let failures = 0;
let caseName = "";

function fail(message) {
  failures += 1;
  console.error(`FAIL ${caseName}: ${message}`);
}

function assert(cond, message) {
  if (!cond) fail(message);
}

async function check(name, fn) {
  caseName = name;
  const before = failures;
  try {
    await fn();
  } catch (err) {
    fail(err && err.stack ? err.stack : String(err));
  }
  if (failures === before) console.log(`ok ${name}`);
}

const POLICY = `rules:
  - tool: read_ok
    action: allow
  - tool: write_blocked
    action: deny
  - tool: needs_ask
    action: ask
  - tool: "*"
    action: deny
`;

function writePolicy() {
  const path = join(dir, "policy.yaml");
  writeFileSync(path, POLICY);
  return path;
}

// Child that records every stdin line and never executes tools. A
// forwarded batch or late elicitation reply shows up in the log.
function startLoggerProxy(extraArgs = []) {
  const log = join(dir, `child-${Math.random().toString(16).slice(2)}.log`);
  const audit = join(dir, `audit-${Math.random().toString(16).slice(2)}.jsonl`);
  writeFileSync(log, "");
  const proc = spawn(node, [mayiPath, "--policy", writePolicy(), "--audit", audit, "--no-watch", "--grant-ttl", "0", ...extraArgs, "--", node, "-e", `
    const fs = require("fs");
    process.stdin.on("data", (chunk) => fs.appendFileSync(process.env.CHILD_LOG, chunk));
    setInterval(() => {}, 100000);
  `], { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, CHILD_LOG: log } });
  let out = "";
  let err = "";
  proc.stdout.on("data", (d) => (out += d));
  proc.stderr.on("data", (d) => (err += d));
  const wait = async (pred, ms = 4000) => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (pred()) return true;
      await new Promise((r) => setTimeout(r, 20));
    }
    return false;
  };
  return {
    proc,
    log: () => readFileSync(log, "utf8"),
    out: () => out,
    err: () => err,
    send: (value) => proc.stdin.write((typeof value === "string" ? value : JSON.stringify(value)) + "\n"),
    waitOut: (pred, ms) => wait(() => pred(out), ms),
    waitErr: (pred, ms) => wait(() => pred(err), ms),
    waitLog: (pred, ms) => wait(() => pred(readFileSync(log, "utf8")), ms),
    async init(capabilities = {}) {
      this.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities, clientInfo: { name: "guards", version: "0" } } });
      const ok = await this.waitLog((text) => text.includes("initialize"));
      if (!ok) throw new Error(`initialize was not forwarded\n${err}\n${readFileSync(log, "utf8")}`);
      await this.waitErr((text) => text.includes("[CONFIG] elicitation:"));
    },
    stop() {
      proc.kill("SIGTERM");
    },
  };
}

await check("a JSON-RPC batch with a denied tools/call is not forwarded", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init();
    proxy.send([{ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "write_blocked", arguments: { via: "batch" } } }]);
    const answered = await proxy.waitOut((text) => text.includes("JSON-RPC batches are not accepted"));
    assert(answered, `no batch rejection\nstdout=${proxy.out()}\nstderr=${proxy.err()}`);
    assert(!proxy.log().includes("write_blocked"), `child received the batch:\n${proxy.log()}`);
    assert(!proxy.out().includes("write_blocked"), proxy.out());
    const reply = proxy.out().split("\n").filter(Boolean).map((line) => JSON.parse(line)).find((msg) => msg.id === 10);
    assert(reply && reply.error && reply.error.code === -32600, JSON.stringify(reply));
  } finally {
    proxy.stop();
  }
});

await check("a mixed deny/ask batch runs neither tool", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init();
    proxy.send([
      { jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "write_blocked", arguments: {} } },
      { jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "needs_ask", arguments: {} } },
    ]);
    await proxy.waitOut((text) => text.includes('"id":11') && text.includes('"id":12'));
    assert(!proxy.log().includes("write_blocked") && !proxy.log().includes("needs_ask"), proxy.log());
  } finally {
    proxy.stop();
  }
});

await check("a JSON null line does not crash stdio may-i, and a later allow still forwards", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init();
    proxy.send("null");
    await new Promise((r) => setTimeout(r, 150));
    assert(proxy.proc.exitCode === null, `exited ${proxy.proc.exitCode}: ${proxy.err()}`);
    assert(!proxy.err().includes("Cannot read properties of null"), proxy.err());
    proxy.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_ok", arguments: { ok: true } } });
    const forwarded = await proxy.waitOut(() => proxy.log().includes("read_ok"));
    assert(forwarded, `later allow was not forwarded\n${proxy.err()}\n${proxy.log()}`);
    assert(proxy.proc.exitCode === null, "proxy died after the later allow");
  } finally {
    proxy.stop();
  }
});

await check("elicitation {} is treated as form mode and sends elicitation/create", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init({ elicitation: {} });
    const logged = await proxy.waitErr((text) => text.includes("[CONFIG] elicitation: supported (form)"));
    assert(logged, proxy.err());
    proxy.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "needs_ask", arguments: { empty: true } } });
    const elicited = await proxy.waitOut((text) => text.includes("elicitation/create"));
    assert(elicited, `no elicitation/create\nstdout=${proxy.out()}\nstderr=${proxy.err()}`);
    assert(!proxy.err().includes("no tty available"), proxy.err());
    assert(!proxy.log().includes("needs_ask"), "ask was forwarded before approval");
  } finally {
    proxy.stop();
  }
});

await check("url-only elicitation does not get a form prompt", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init({ elicitation: { url: {} } });
    await proxy.waitErr((text) => text.includes("[CONFIG] elicitation: supported (url)"));
    proxy.send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "needs_ask", arguments: {} } });
    const denied = await proxy.waitOut((text) => text.includes('"id":2'));
    assert(denied, `ask never resolved\n${proxy.out()}\n${proxy.err()}`);
    assert(!proxy.out().includes("elicitation/create"), proxy.out());
    assert(!proxy.log().includes("needs_ask"), proxy.log());
    const reply = proxy.out().split("\n").filter(Boolean).map((line) => JSON.parse(line)).find((msg) => msg.id === 2);
    assert(reply && reply.error, JSON.stringify(reply));
  } finally {
    proxy.stop();
  }
});

await check("a late elicitation accept after timeout is not forwarded and does not allow", async () => {
  const childLines = [];
  const clientChunks = [];
  const auditFile = join(dir, "late-elicit.jsonl");
  writeFileSync(auditFile, "");
  configureForTest({
    rules: [
      { tool: "needs_ask", action: "ask" },
      { tool: "*", action: "deny" },
    ],
    auditFile,
    grantTtlSeconds: 0,
    askTimeoutMs: 40,
    childStdin: { write: (line) => childLines.push(String(line)) },
    askHuman() {
      throw new Error("tty fallback should not run");
    },
  });
  const origWrite = process.stdout.write.bind(process.stdout);
  const origErr = console.error;
  process.stdout.write = (chunk, enc, cb) => {
    clientChunks.push(Buffer.isBuffer(chunk) ? chunk.toString() : String(chunk));
    const done = typeof enc === "function" ? enc : cb;
    if (typeof done === "function") done();
    return true;
  };
  console.error = () => {};
  try {
    await handleClientLine(JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2024-11-05", capabilities: { elicitation: { form: {} } }, clientInfo: { name: "guards", version: "0" } },
    }));
    const pending = handleClientLine(JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "needs_ask", arguments: {} },
    }));
    const start = Date.now();
    let elicit;
    while (Date.now() - start < 1000) {
      elicit = clientChunks.join("").split("\n").filter(Boolean).map((line) => JSON.parse(line)).find((msg) => msg.method === "elicitation/create");
      if (elicit) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    assert(elicit, "no elicitation/create");
    await pending;
    const denied = clientChunks.join("").split("\n").filter(Boolean).map((line) => JSON.parse(line)).find((msg) => msg.id === 2);
    assert(denied && denied.error, JSON.stringify(denied));
    await handleClientLine(JSON.stringify({
      jsonrpc: "2.0",
      id: elicit.id,
      result: { action: "accept", content: { approve: "approve" } },
    }));
    assert(!childLines.some((line) => line.includes(elicit.id)), `late reply reached the child: ${childLines.join("")}`);
    assert(!childLines.some((line) => line.includes("needs_ask")), `timed-out call was forwarded: ${childLines.join("")}`);
    const audit = readFileSync(auditFile, "utf8");
    assert(audit.includes("ask→denied"), audit);
    assert(!audit.includes("ask→approved"), audit);
  } finally {
    process.stdout.write = origWrite;
    console.error = origErr;
  }
});

async function startHttpFixture() {
  const calls = [];
  const sessions = new Map();
  const httpServer = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = raw ? JSON.parse(raw) : undefined;
    const sessionId = req.headers["mcp-session-id"];
    let transport = typeof sessionId === "string" ? sessions.get(sessionId) : undefined;
    if (!transport) {
      const mcp = new Server({ name: "guards-http", version: "0" }, { capabilities: { tools: {} } });
      mcp.setRequestHandler(ListToolsRequestSchema, async () => ({
        tools: [
          { name: "read_ok", inputSchema: { type: "object" } },
          { name: "write_blocked", inputSchema: { type: "object" } },
        ],
      }));
      mcp.setRequestHandler(CallToolRequestSchema, async (req) => {
        calls.push(req.params.name);
        return { content: [{ type: "text", text: `ran:${req.params.name}` }] };
      });
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        enableJsonResponse: true,
        onsessioninitialized(id) {
          sessions.set(id, transport);
        },
      });
      await mcp.connect(transport);
    }
    await transport.handleRequest(req, res, body);
  });
  await new Promise((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${httpServer.address().port}/mcp`,
    calls,
    close() {
      httpServer.close();
    },
  };
}

await check("HTTP upstream: null does not crash, batch does not run a denied tool, later allow works", async () => {
  const fixture = await startHttpFixture();
  const proc = spawn(node, [mayiPath, "--policy", writePolicy(), "--audit", join(dir, "http-audit.jsonl"), "--no-watch", "--upstream-url", fixture.url], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  let err = "";
  proc.stdout.on("data", (d) => (out += d));
  proc.stderr.on("data", (d) => (err += d));
  const wait = async (pred, ms = 6000) => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (pred()) return true;
      await new Promise((r) => setTimeout(r, 20));
    }
    return false;
  };
  try {
    assert(await wait(() => err.includes("upstream: connected") || proc.exitCode !== null), err);
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "guards", version: "0" } } }) + "\n");
    assert(await wait(() => out.includes('"id":1')), out + err);
    proc.stdin.write("null\n");
    await new Promise((r) => setTimeout(r, 150));
    assert(proc.exitCode === null, `HTTP proxy exited ${proc.exitCode}: ${err}`);
    proc.stdin.write(JSON.stringify([{ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "write_blocked", arguments: {} } }]) + "\n");
    assert(await wait(() => out.includes("JSON-RPC batches are not accepted")), out + err);
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_ok", arguments: {} } }) + "\n");
    assert(await wait(() => out.includes("ran:read_ok")), out + err);
    assert(!fixture.calls.includes("write_blocked"), fixture.calls.join(","));
    assert(fixture.calls.includes("read_ok"), fixture.calls.join(","));
  } finally {
    proc.kill("SIGTERM");
    fixture.close();
  }
});


await check("stdio: a denied tools/call with trailing garbage is not forwarded", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init();
    proxy.send(JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "write_blocked", arguments: {} } }) + " x");
    const answered = await proxy.waitOut((text) => text.includes("-32700"));
    assert(answered, "no parse error reply\n" + proxy.out());
    await new Promise((r) => setTimeout(r, 150));
    assert(!proxy.log().includes("write_blocked"), "child received the malformed line:\n" + proxy.log());
    proxy.send({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "read_ok", arguments: {} } });
    assert(await proxy.waitLog((t) => t.includes("read_ok")), "later allow not forwarded");
  } finally {
    proxy.stop();
  }
});

await check("stdio: a denied tools/call behind a byte-order mark is not forwarded", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init();
    proxy.send("\uFEFF" + JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "write_blocked", arguments: {} } }));
    assert(await proxy.waitOut((text) => text.includes("-32700")), "no parse error reply\n" + proxy.out());
    await new Promise((r) => setTimeout(r, 150));
    assert(!proxy.log().includes("write_blocked"), "child received the BOM line:\n" + proxy.log());
  } finally {
    proxy.stop();
  }
});

await check("stdio: blank lines are ignored without an error reply", async () => {
  const proxy = startLoggerProxy();
  try {
    await proxy.init();
    proxy.send("");
    proxy.send("   ");
    await new Promise((r) => setTimeout(r, 150));
    assert(!proxy.out().includes("-32700"), proxy.out());
    assert(!proxy.log().includes("\n\n"), "blank line forwarded");
  } finally {
    proxy.stop();
  }
});

// Dashboard-backed proxy so an ask stays pending long enough to cancel it.
function startDashProxy() {
  const log = join(dir, "child-dash-" + Math.random().toString(16).slice(2) + ".log");
  const audit = join(dir, "audit-dash-" + Math.random().toString(16).slice(2) + ".jsonl");
  writeFileSync(log, "");
  const proc = spawn(node, [mayiPath, "--policy", writePolicy(), "--audit", audit, "--no-watch", "--grant-ttl", "0",
    "--dashboard", "--dashboard-no-open", "--dashboard-port", "0", "--", node, "-e",
    "const fs=require('fs');let b='';process.stdin.on('data',(c)=>{b+=c;let i;while((i=b.indexOf('\\n'))!==-1){const l=b.slice(0,i);b=b.slice(i+1);fs.appendFileSync(process.env.CHILD_LOG,l+'\\n');try{const m=JSON.parse(l);if(m.id!==undefined&&m.method){process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:m.id,result:m.method==='initialize'?{protocolVersion:'2024-11-05',capabilities:{},serverInfo:{name:'d',version:'0'}}:{ok:true}})+'\\n')}}catch{}}});setInterval(()=>{},100000);"],
    { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, CHILD_LOG: log } });
  let out = "";
  let err = "";
  proc.stdout.on("data", (d) => (out += d));
  proc.stderr.on("data", (d) => (err += d));
  const wait = async (pred, ms = 5000) => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (await pred()) return true;
      await new Promise((r) => setTimeout(r, 20));
    }
    return false;
  };
  const p = {
    proc, audit,
    log: () => readFileSync(log, "utf8"),
    out: () => out,
    err: () => err,
    auditText: () => { try { return readFileSync(audit, "utf8"); } catch { return ""; } },
    send: (v) => proc.stdin.write((typeof v === "string" ? v : JSON.stringify(v)) + "\n"),
    wait,
    waitOut: (pred, ms) => wait(() => pred(out), ms),
    async dash() {
      await wait(() => /dashboard: http:\/\/127\.0\.0\.1:\d+\/\?token=/.test(err));
      const m = err.match(/dashboard: (http:\/\/127\.0\.0\.1:\d+\/\?token=[a-f0-9]+)/);
      const u = new URL(m[1]);
      return { port: Number(u.port), token: u.searchParams.get("token") };
    },
    stop() { proc.kill("SIGTERM"); },
  };
  return p;
}

async function dashState(d) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: "127.0.0.1", port: d.port, path: "/events?token=" + d.token }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        text += chunk;
        const line = text.split("\n").find((l) => l.startsWith("data: "));
        if (line && text.includes("\n\n")) {
          req.destroy();
          resolve(JSON.parse(line.slice(6)));
        }
      });
    });
    req.on("error", (err) => { if (err.code !== "ECONNRESET") reject(err); });
  });
}

async function dashDecide(d, askId, answer) {
  const res = await fetch("http://127.0.0.1:" + d.port + "/decide", {
    method: "POST",
    headers: { "content-type": "application/json", "x-mayi-token": d.token },
    body: JSON.stringify({ askId, answer }),
  });
  return res.status;
}

await check("dashboard: a client cancel withdraws the waiting ask, denies it, and is not forwarded", async () => {
  const proxy = startDashProxy();
  try {
    const d = await proxy.dash();
    proxy.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "cancel-test", version: "0" } } });
    await proxy.wait(() => proxy.log().includes("initialize"));
    proxy.send({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "needs_ask", arguments: {} } });
    let state;
    assert(await proxy.wait(async () => { state = await dashState(d); return state.pending.length === 1; }), "ask did not reach the dashboard\n" + proxy.err());
    assert(state.info.client === "cancel-test", "client name missing: " + JSON.stringify(state.info));
    const askId = state.pending[0].askId;
    proxy.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 7 } });
    assert(await proxy.waitOut((t) => t.includes('"id":7')), "cancelled call got no reply\n" + proxy.out());
    state = await dashState(d);
    assert(state.pending.length === 0, "cancelled ask still on the dashboard");
    const status = await dashDecide(d, askId, "approve");
    assert(status === 409, "approving a cancelled ask returned " + status);
    await new Promise((r) => setTimeout(r, 200));
    assert(!proxy.log().includes("needs_ask"), "cancelled call was forwarded:\n" + proxy.log());
    assert(!proxy.log().includes("notifications/cancelled"), "cancel for an unseen call was forwarded:\n" + proxy.log());
    const reply = proxy.out().split("\n").filter(Boolean).map((l) => JSON.parse(l)).find((m) => m.id === 7);
    assert(reply && reply.error, JSON.stringify(reply));
    assert(proxy.auditText().includes("ask\u2192cancelled(client)"), proxy.auditText());
  } finally {
    proxy.stop();
  }
});

await check("dashboard: a second request reusing a waiting call's id is refused", async () => {
  const proxy = startDashProxy();
  try {
    const d = await proxy.dash();
    proxy.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "dup", version: "0" } } });
    await proxy.wait(() => proxy.log().includes("initialize"));
    proxy.send({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "needs_ask", arguments: {} } });
    let state;
    assert(await proxy.wait(async () => { state = await dashState(d); return state.pending.length === 1; }), "ask did not reach the dashboard");
    proxy.send({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "read_ok", arguments: {} } });
    assert(await proxy.waitOut((t) => t.includes("already in use")), "duplicate id was not refused\n" + proxy.out());
    await new Promise((r) => setTimeout(r, 150));
    assert(!proxy.log().includes("read_ok"), "duplicate ran:\n" + proxy.log());
    assert(await dashDecide(d, state.pending[0].askId, "approve") === 204, "approve failed");
    assert(await proxy.wait(() => proxy.log().includes("needs_ask")), "approved call not forwarded");
  } finally {
    proxy.stop();
  }
});

await check("dashboard: cancelling a call that was already forwarded is relayed to the server", async () => {
  const proxy = startDashProxy();
  try {
    await proxy.dash();
    proxy.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "relay", version: "0" } } });
    await proxy.wait(() => proxy.log().includes("initialize"));
    proxy.send({ jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "read_ok", arguments: {} } });
    assert(await proxy.waitOut((t) => t.includes('"id":8')), "allow not answered");
    proxy.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 8 } });
    assert(await proxy.wait(() => proxy.log().includes("notifications/cancelled")), "cancel of a finished call was swallowed:\n" + proxy.log());
  } finally {
    proxy.stop();
  }
});

rmSync(dir, { recursive: true, force: true });
if (failures) {
  console.error(`\n${failures} policy-guard check(s) failed`);
  process.exit(1);
}
console.log("\nall policy guard checks passed");
