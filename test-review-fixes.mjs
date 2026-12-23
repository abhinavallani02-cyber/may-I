// Regression checks for the five review fixes on PR 14:
// cancelled terminal prompts, nested approvals, duplicate ids,
// cancelling an elicitation form, and cancelled forwarded stdio calls.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const mayiPath = fileURLToPath(new URL("./mayi.mjs", import.meta.url));
const node = process.execPath;
const dir = mkdtempSync(join(tmpdir(), "mayi-review-"));
let failures = 0;
let caseName = "";
function fail(m) { failures += 1; console.error("FAIL " + caseName + ": " + m); }
function assert(c, m) { if (!c) fail(m); }
async function check(name, fn) {
  caseName = name;
  const before = failures;
  try { await fn(); } catch (e) { fail(e && e.stack ? e.stack : String(e)); }
  if (failures === before) console.log("ok " + name);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function wait(pred, ms = 5000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await pred()) return true; await sleep(20); }
  return false;
}
const parse = (t) => t.split("\n").filter(Boolean).flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });

function policy(name, text) { const p = join(dir, name); writeFileSync(p, text); return p; }
const ASK_ALL = policy("ask.yaml", 'rules:\n  - tool: "*"\n    action: ask\n');
const ALLOW_WRITE_ASK_EDIT = policy("mixed.yaml", 'rules:\n  - tool: write_file\n    action: allow\n  - tool: "*"\n    action: ask\n');

// A child MCP server. hold: tools/call is never answered, and a
// cancellation is honoured silently. echo: answers with the id it saw.
function childScript() {
  const p = join(dir, "child.mjs");
  writeFileSync(p, [
    'import fs from "node:fs";',
    'let b = "";',
    'const log = (l) => fs.appendFileSync(process.env.CHILD_LOG, l + "\\n");',
    'process.stdin.on("data", (c) => { b += c; let i; while ((i = b.indexOf("\\n")) !== -1) { const l = b.slice(0, i); b = b.slice(i + 1); log(l); let m; try { m = JSON.parse(l); } catch { continue; }',
    '  if (m.method === undefined && m.id !== undefined && process.env.SERVER_REQUEST) { continue; }',
    '  if (m.id === undefined || !m.method) continue;',
    '  if (m.method === "initialize") { process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2024-11-05", capabilities: {}, serverInfo: { name: "c", version: "0" } } }) + "\\n");',
    '    if (process.env.SERVER_REQUEST) process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: "mayi-elicit-1", method: "elicitation/create", params: { message: "server asks", requestedSchema: { type: "object" } } }) + "\\n");',
    '    continue; }',
    '  if (m.method !== "tools/call") { process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: {} }) + "\\n"); continue; }',
    '  if (process.env.HOLD && m.params?.name === "slow") continue;',
    '  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { content: [], sawId: m.id } }) + "\\n");',
    '} });',
    'setInterval(() => {}, 100000);',
  ].join("\n"));
  return p;
}
const CHILD = childScript();
writeFileSync(join(dir, "pty-wrap.py"), "import os, pty, sys, select, fcntl, termios, signal\n# argv[1:]: command. fd 0: protocol in, inherited by the child as stdin.\n# fd 1: child's stdout. fd 2: child's stderr, plus \"TTY:\" lines from the terminal.\n# fd 3: bytes typed on the terminal. The pseudo-terminal is only the\n# child's controlling terminal, so /dev/tty is separate from the protocol.\nmaster, slave = pty.openpty()\npid = os.fork()\nif pid == 0:\n    os.close(master)\n    os.setsid()\n    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)\n    os.close(slave)\n    os.execvp(sys.argv[1], sys.argv[1:])\nos.close(slave)\nins = [master]\ntry:\n    os.fstat(3)\n    ins.append(3)\nexcept OSError:\n    pass\nstatus = 0\nwhile True:\n    try:\n        r, _, _ = select.select(ins, [], [], 0.2)\n    except InterruptedError:\n        continue\n    if master in r:\n        try:\n            d = os.read(master, 65536)\n        except OSError:\n            d = b\"\"\n        if d:\n            os.write(2, b\"TTY:\" + d.replace(b\"\\n\", b\"\\nTTY:\"))\n    if 3 in r:\n        d = os.read(3, 65536)\n        if not d:\n            ins.remove(3)\n        else:\n            os.write(master, d)\n    done, status = os.waitpid(pid, os.WNOHANG)\n    if done:\n        break\nsys.exit(os.waitstatus_to_exitcode(status))\n");

function start(args, { env = {}, pty = false } = {}) {
  const log = join(dir, "child-" + Math.random().toString(16).slice(2) + ".log");
  writeFileSync(log, "");
  let proc;
  if (pty) {
    // Run under a pseudo-terminal so /dev/tty exists for terminal prompts.
    proc = spawn("python3", [join(dir, "pty-wrap.py"), node, mayiPath, ...args],
      { stdio: ["pipe", "pipe", "pipe", "pipe"], env: { ...process.env, CHILD_LOG: log, ...env } });
  } else {
    proc = spawn(node, [mayiPath, ...args], { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, CHILD_LOG: log, ...env } });
  }
  let out = "", err = "";
  proc.stdout.on("data", (d) => (out += d));
  const tty = () => err;
  proc.stderr.on("data", (d) => (err += d));
  return {
    proc,
    out: () => out, err: () => err, msgs: () => parse(out),
    log: () => readFileSync(log, "utf8"),
    send: (v) => proc.stdin.write((typeof v === "string" ? v : JSON.stringify(v)) + "\n"),
    stop: () => proc.kill("SIGTERM"),
  };
}
const init = (caps = {}) => ({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: caps, clientInfo: { name: "review", version: "0" } } });
const call = (id, name) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });
const cancel = (id) => ({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: id } });

// ---------- Bug 3 ----------
await check("duplicate id: the rejection does not carry the original call's id (stdio)", async () => {
  const p = start(["--policy", ALLOW_WRITE_ASK_EDIT, "--no-watch", "--grant-ttl", "0", "--dashboard", "--dashboard-no-open", "--dashboard-port", "0", "--", node, CHILD]);
  try {
    p.send(init());
    await wait(() => p.log().includes("initialize"));
    p.send(call(7, "edit_file"));
    assert(await wait(() => p.msgs().some((m) => m.method === "elicitation/create") || p.err().includes("dashboard: http")), "no ask");
    p.send(call(7, "write_file"));
    assert(await wait(() => p.out().includes("already in use")), "duplicate not reported\n" + p.out());
    const dup = p.msgs().find((m) => m.error && String(m.error.message).includes("already in use"));
    assert(dup.id === null, "duplicate rejection used id " + JSON.stringify(dup.id));
    assert(!p.msgs().some((m) => m.id === 7), "a reply for id 7 arrived before the original finished");
    assert(!p.log().includes("write_file"), "duplicate ran");
  } finally { p.stop(); }
});

// ---------- Bug 4 ----------
await check("cancelled call: the elicitation form is cancelled toward the client", async () => {
  const p = start(["--policy", ASK_ALL, "--no-watch", "--grant-ttl", "0", "--", node, CHILD]);
  try {
    p.send(init({ elicitation: { form: {} } }));
    await wait(() => p.log().includes("initialize"));
    p.send(call(7, "write_file"));
    assert(await wait(() => p.msgs().some((m) => m.method === "elicitation/create")), "no form\n" + p.out() + p.err());
    const form = p.msgs().find((m) => m.method === "elicitation/create");
    p.send(cancel(7));
    assert(await wait(() => p.msgs().some((m) => m.id === 7)), "cancelled call not answered");
    assert(p.msgs().some((m) => m.method === "notifications/cancelled" && m.params?.requestId === form.id), "form was not cancelled\n" + p.out());
    p.send({ jsonrpc: "2.0", id: form.id, result: { action: "accept", content: { approve: "approve" } } });
    assert(!p.log().includes("write_file"), "late approval ran the cancelled call");
  } finally { p.stop(); }
});

// ---------- Bug 5 ----------
await check("cancelled forwarded stdio call: tracking released, late reply dropped, reused id answered correctly", async () => {
  const p = start(["--policy", policy("allow.yaml", 'rules:\n  - tool: "*"\n    action: allow\n'), "--no-watch", "--grant-ttl", "0", "--", node, CHILD], { env: { HOLD: "1" } });
  try {
    p.send(init());
    await wait(() => p.log().includes("initialize"));
    p.send(call(8, "slow"));
    assert(await wait(() => p.log().includes('"slow"')), "slow call not forwarded");
    p.send(cancel(8));
    assert(await wait(() => p.log().includes("notifications/cancelled")), "cancel not relayed");
    await sleep(100);
    // The client reuses id 8. The server still owes nothing for the old
    // call, but might answer it late.
    p.send(call(8, "fast"));
    assert(await wait(() => p.log().includes('"fast"')), "reused id was refused\n" + p.out() + p.err());
    assert(!p.out().includes("already in use"), "reused id treated as duplicate");
    const fwd = parse(p.log()).find((m) => m.params?.name === "fast");
    assert(await wait(() => p.msgs().some((m) => m.id === 8 && m.result)), "reused call got no answer\n" + p.out());
    const answers = p.msgs().filter((m) => m.id === 8 && m.result);
    assert(answers.length === 1, "expected one answer for id 8, got " + answers.length);
    assert(answers[0].result.sawId === fwd.id, "answer mismatch");
  } finally { p.stop(); }
});

await check("cancelled forwarded stdio call: a late reply is not delivered", async () => {
  const late = join(dir, "late-child.mjs");
  writeFileSync(late, [
    'let b = "";',
    'process.stdin.on("data", (c) => { b += c; let i; while ((i = b.indexOf("\\n")) !== -1) { const l = b.slice(0, i); b = b.slice(i + 1); let m; try { m = JSON.parse(l); } catch { continue; }',
    '  if (m.method === "initialize") process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2024-11-05", capabilities: {}, serverInfo: { name: "c", version: "0" } } }) + "\\n");',
    '  if (m.method === "notifications/cancelled") setTimeout(() => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.params.requestId, result: { late: true } }) + "\\n"), 100);',
    '} });',
    'setInterval(() => {}, 100000);',
  ].join("\n"));
  const p = start(["--policy", policy("allow2.yaml", 'rules:\n  - tool: "*"\n    action: allow\n'), "--no-watch", "--grant-ttl", "0", "--", node, late]);
  try {
    p.send(init());
    await wait(() => p.out().includes('"id":1'));
    p.send(call(9, "slow"));
    await sleep(200);
    p.send(cancel(9));
    await sleep(600);
    assert(!p.msgs().some((m) => m.id === 9), "late reply for a cancelled call reached the client\n" + p.out());
  } finally { p.stop(); }
});

// ---------- Bug 2 ----------
await check("nested proxies: the outer proxy relays the inner proxy's approval reply", async () => {
  const inner = [mayiPath, "--policy", ASK_ALL, "--no-watch", "--grant-ttl", "0", "--", node, CHILD];
  const p = start(["--policy", ALLOW_WRITE_ASK_EDIT, "--no-watch", "--grant-ttl", "0", "--", node, ...inner]);
  try {
    p.send(init({ elicitation: { form: {} } }));
    await wait(() => p.log().includes("initialize"));
    p.send(call(5, "write_file"));
    assert(await wait(() => p.msgs().some((m) => m.method === "elicitation/create")), "inner form not relayed\n" + p.out() + p.err());
    const form = p.msgs().find((m) => m.method === "elicitation/create");
    await sleep(900); // past the auto-decline threshold
    p.send({ jsonrpc: "2.0", id: form.id, result: { action: "accept", content: { approve: "approve" } } });
    assert(await wait(() => p.msgs().some((m) => m.id === 5), 4000), "approved nested call never answered\n" + p.out() + p.err());
    const reply = p.msgs().find((m) => m.id === 5);
    assert(reply.result, "approved nested call was denied: " + JSON.stringify(reply));
  } finally { p.stop(); }
});

await check("nested proxies: a server request whose id collides with our own approval id is translated", async () => {
  const p = start(["--policy", ASK_ALL, "--no-watch", "--grant-ttl", "0", "--", node, CHILD], { env: { SERVER_REQUEST: "1" } });
  try {
    p.send(init({ elicitation: { form: {} } }));
    // First approval so this proxy issues mayi-elicit-1.
    await wait(() => p.log().includes("initialize"));
    p.send(call(3, "edit_file"));
    assert(await wait(() => p.msgs().filter((m) => m.method === "elicitation/create").length >= 1), "no own form");
    const own = p.msgs().find((m) => m.method === "elicitation/create");
    await sleep(900);
    p.send({ jsonrpc: "2.0", id: own.id, result: { action: "accept", content: { approve: "deny" } } });
    await wait(() => p.msgs().some((m) => m.id === 3));
    // The child sends a request with id mayi-elicit-1 after initialize... it
    // was sent right after initialize, so check it was rewritten.
    const relayed = p.msgs().find((m) => m.method === "elicitation/create" && m.params?.message === "server asks");
    assert(relayed, "server request not relayed\n" + p.out());
    assert(!/^mayi-elicit-/.test(String(relayed.id)), "server request kept an approval-format id: " + relayed.id);
    p.send({ jsonrpc: "2.0", id: relayed.id, result: { action: "decline" } });
    assert(await wait(() => parse(p.log()).some((m) => m.method === undefined && m.id === "mayi-elicit-1")), "reply not restored to the server's id\n" + p.log());
  } finally { p.stop(); }
});

// ---------- Bug 1 ----------
await check("cancelled terminal prompt: the next approval is asked right away", async () => {
  const p = start(["--policy", ASK_ALL, "--no-watch", "--grant-ttl", "0", "--", node, CHILD], { pty: true });
  try {
    p.send(init());
    await wait(() => p.log().includes("initialize"));
    p.send(call(11, "write_file"));
    assert(await wait(() => (p.out() + p.err()).includes("id=11 tool=write_file")), "first terminal prompt not shown\n" + p.out() + p.err());
    p.send(cancel(11));
    p.send(call(12, "edit_file"));
    const asked = await wait(() => (p.out() + p.err()).includes("id=12 tool=edit_file"), 4000);
    assert(asked, "second prompt waited on the cancelled first prompt\n" + p.out() + p.err());
    p.proc.stdio[3].write("y\n");
    await sleep(1500);
    assert(p.log().includes("edit_file"), "approved second call not forwarded\n" + p.out() + p.err());
    assert(!p.log().includes("write_file"), "cancelled first call ran");
  } finally { p.stop(); }
});

rmSync(dir, { recursive: true, force: true });
if (failures) { console.error("\n" + failures + " review check(s) failed"); process.exit(1); }
console.log("\nall review checks passed");
