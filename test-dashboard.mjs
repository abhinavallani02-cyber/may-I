// Checks for --dashboard: who can reach the page, how an ask is
// answered, and that everything except an explicit approval denies.
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import { startDashboard } from "./dashboard.mjs";

let failed = false;
function assert(cond, msg) {
  if (!cond) throw new Error(msg || "assertion failed");
}
async function check(name, fn) {
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failed = true;
    console.log(`FAIL ${name}: ${err.message}`);
  }
}

// fetch() does not allow a custom Host header, so requests are made
// with node:http.
function request(port, { method = "GET", path = "/", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function decide(dash, askId, answer, token = dash.token) {
  return request(dash.port, {
    method: "POST",
    path: "/decide",
    headers: { "content-type": "application/json", "x-mayi-token": token },
    body: JSON.stringify({ askId, answer }),
  });
}

// Opens the event stream and collects parsed messages.
function listen(dash) {
  const messages = [];
  const req = http.get({ host: "127.0.0.1", port: dash.port, path: `/events?token=${dash.token}` }, (res) => {
    let buffer = "";
    res.setEncoding("utf8");
    res.on("data", (chunk) => {
      buffer += chunk;
      let cut;
      while ((cut = buffer.indexOf("\n\n")) !== -1) {
        const block = buffer.slice(0, cut);
        buffer = buffer.slice(cut + 2);
        for (const line of block.split("\n")) {
          if (line.startsWith("data: ")) messages.push(JSON.parse(line.slice(6)));
        }
      }
    });
  });
  req.on("error", () => {});
  return {
    messages,
    close: () => req.destroy(),
    // An ask raised before the stream opened arrives in the first
    // "state" message; a later one arrives as its own "ask" message.
    async ask(callId) {
      const hit = await this.waitFor((m) => (m.type === "ask" && m.ask.callId === callId) || (m.type === "state" && m.pending.some((a) => a.callId === callId)));
      return hit.type === "ask" ? hit.ask : hit.pending.find((a) => a.callId === callId);
    },
    async waitFor(pred, ms = 3000) {
      const deadline = Date.now() + ms;
      for (;;) {
        const hit = messages.find(pred);
        if (hit) return hit;
        if (Date.now() > deadline) throw new Error(`no matching event in ${JSON.stringify(messages).slice(0, 400)}`);
        await new Promise((r) => setTimeout(r, 10));
      }
    },
  };
}

const start = (extra = {}) => startDashboard({ port: 0, open: null, getRules: () => [{ label: "*", action: "ask" }], ...extra });

await check("listens on 127.0.0.1 only and puts the token in the link", async () => {
  const dash = await start();
  try {
    assert(dash.url === `http://127.0.0.1:${dash.port}/?token=${dash.token}`, dash.url);
    assert(dash.startUrl === `http://127.0.0.1:${dash.port}/`, dash.startUrl);
    assert(/^[a-f0-9]{48}$/.test(dash.token), dash.token);
  } finally {
    await dash.close();
  }
});

await check("the start page opens without a token and does not show calls or the token", async () => {
  const dash = await start();
  try {
    const pending = dash.ask(1, "write_file", { path: "secret.txt", content: "do-not-leak" }, { timeoutMs: 2000, rule: "write_*" });
    for (const path of ["/", "/start", "/?token=", `/?token=${"0".repeat(dash.token.length)}`, "/start?token=nope"]) {
      const res = await request(dash.port, { path });
      assert(res.status === 200, `${path} -> ${res.status}`);
      assert((res.headers["content-type"] || "").includes("text/html"), path);
      assert(res.body.includes("Start here"), path);
      assert(res.body.includes("Open dashboard"), path);
      assert(res.body.includes("token"), path);
      assert(!res.body.includes(dash.token), `${path} leaked the token`);
      assert(!res.body.includes("write_file") && !res.body.includes("secret.txt") && !res.body.includes("do-not-leak"), `${path} showed a waiting call`);
      assert(res.body.includes("viewport"), path);
    }
    const dashPage = await request(dash.port, { path: `/?token=${dash.token}` });
    assert(dashPage.status === 200 && dashPage.body.includes("Waiting for you") && dashPage.body.includes("Approve") && dashPage.body.includes("Deny"), "token link did not open the approval page");
    assert(dashPage.body.includes("max-width:640px") || dashPage.body.includes("max-width: 640px"), "approval page has no narrow layout");
    assert(dashPage.body.includes("overflow-wrap:anywhere"), "rule labels can still be clipped");
    const stream = listen(dash);
    try {
      const ask = await stream.ask(1);
      assert((await decide(dash, ask.askId, "deny")).status === 204, "deny from the page failed");
      assert((await pending).outcome === "denied(dashboard)", "start-page check left the ask hanging");
    } finally {
      stream.close();
    }
  } finally {
    await dash.close();
  }
});

await check("a request without the token, or with a wrong one, gets nothing", async () => {
  const dash = await start();
  try {
    const wrong = "0".repeat(dash.token.length);
    for (const path of ["/events", `/events?token=${wrong}`, "/events?token=", `/events?token=${dash.token.slice(0, 10)}`, `/decide?token=${wrong}`]) {
      const res = await request(dash.port, { path, method: path.startsWith("/decide") ? "POST" : "GET" });
      assert(res.status === 403, `${path} -> ${res.status}`);
      assert(!res.body.includes(dash.token), `${path} leaked the token`);
    }
    const pending = dash.ask(1, "write_file", { path: "a" }, { timeoutMs: 2000 });
    const stream = listen(dash);
    const ask = await stream.ask(1);
    assert((await decide(dash, ask.askId, "approve", wrong)).status === 403, "wrong token was accepted");
    const noToken = await request(dash.port, { method: "POST", path: "/decide", headers: { "content-type": "application/json" }, body: JSON.stringify({ askId: ask.askId, answer: "approve" }) });
    assert(noToken.status === 403, `no token -> ${noToken.status}`);
    assert((await decide(dash, ask.askId, "deny")).status === 204, "real token was refused");
    assert((await pending).outcome === "denied(dashboard)", "ask did not stay pending through the refused requests");
    stream.close();
  } finally {
    await dash.close();
  }
});

await check("a request under another hostname is refused even with the token", async () => {
  const dash = await start();
  try {
    for (const host of ["evil.example", `evil.example:${dash.port}`, "127.0.0.1:1", `[::1]:${dash.port}`]) {
      const res = await request(dash.port, { path: `/?token=${dash.token}`, headers: { host } });
      assert(res.status === 403, `${host} -> ${res.status}`);
    }
    const ok = await request(dash.port, { path: `/?token=${dash.token}`, headers: { host: `localhost:${dash.port}` } });
    assert(ok.status === 200, `localhost -> ${ok.status}`);
    const startHost = await request(dash.port, { path: "/", headers: { host: `evil.example:${dash.port}` } });
    assert(startHost.status === 403, `start page under another host -> ${startHost.status}`);
  } finally {
    await dash.close();
  }
});

await check("a request line that is not a URL is refused and the dashboard keeps running", async () => {
  const dash = await start();
  try {
    const res = await request(dash.port, { path: "//" });
    assert(res.status === 400, `// -> ${res.status}`);
    assert((await request(dash.port, { path: `/?token=${dash.token}` })).status === 200, "dashboard stopped answering");
  } finally {
    await dash.close();
  }
});

await check("the page is served with a policy that allows no outside content", async () => {
  const dash = await start();
  try {
    const res = await request(dash.port, { path: `/?token=${dash.token}` });
    assert(res.status === 200, `status ${res.status}`);
    const csp = res.headers["content-security-policy"] || "";
    assert(csp.includes("default-src 'none'"), csp);
    assert(res.headers["x-frame-options"] === "DENY" || csp.includes("frame-ancestors 'none'"), "page can be framed");
    assert(res.headers["referrer-policy"] === "no-referrer", "token can leak in a referrer");
    assert(!/https?:\/\/(?!127\.0\.0\.1)/.test(res.body.replace(/http:\/\/www\.w3\.org\/2000\/svg/g, "")), "page loads something from outside");
  } finally {
    await dash.close();
  }
});

await check("approve, approve and remember, and deny each settle the ask", async () => {
  const dash = await start();
  const stream = listen(dash);
  try {
    const cases = [
      ["approve", true, { outcome: "approved(dashboard)", remember: false }],
      ["remember", true, { outcome: "approved(dashboard)", remember: true }],
      ["deny", true, { outcome: "denied(dashboard)", remember: false }],
      // Remember is refused when may-i did not offer it.
      ["remember", false, { outcome: "denied(dashboard)", remember: false }],
    ];
    let n = 0;
    for (const [answer, canRemember, expected] of cases) {
      const callId = ++n;
      const pending = dash.ask(callId, "write_file", { path: "a.txt", content: "x" }, { timeoutMs: 3000, canRemember, rule: "write_*" });
      const ask = await stream.ask(callId);
      assert(ask.tool === "write_file" && ask.rule === "write_*" && ask.canRemember === canRemember, JSON.stringify(ask));
      assert((await decide(dash, ask.askId, answer)).status === 204, "decide failed");
      const result = await pending;
      assert(JSON.stringify(result) === JSON.stringify(expected), `${answer}/${canRemember}: ${JSON.stringify(result)}`);
      await stream.waitFor((m) => m.type === "resolved" && m.askId === ask.askId && m.outcome === expected.outcome);
    }
  } finally {
    stream.close();
    await dash.close();
  }
});

await check("an answer may-i does not know denies, and a second answer changes nothing", async () => {
  const dash = await start();
  const stream = listen(dash);
  try {
    let n = 100;
    for (const answer of ["yes", "APPROVE", true, 1, null, ["approve"], { answer: "approve" }]) {
      const callId = ++n;
      const pending = dash.ask(callId, "t", {}, { timeoutMs: 3000, canRemember: true });
      const ask = await stream.ask(callId);
      await decide(dash, ask.askId, answer);
      assert((await pending).outcome === "denied(dashboard)", `${JSON.stringify(answer)} approved`);
    }
    const pending = dash.ask(200, "t", {}, { timeoutMs: 3000 });
    const ask = await stream.ask(200);
    await decide(dash, ask.askId, "deny");
    const late = await decide(dash, ask.askId, "approve");
    assert(late.status === 404 || late.status === 409 || late.status === 410, `late answer -> ${late.status}`);
    assert((await pending).outcome === "denied(dashboard)", "late answer flipped the decision");
    const unknown = await decide(dash, "nope", "approve");
    assert(unknown.status >= 400, `unknown ask -> ${unknown.status}`);
    const bad = await request(dash.port, { method: "POST", path: "/decide", headers: { "x-mayi-token": dash.token, "content-type": "application/json" }, body: "{not json" });
    assert(bad.status >= 400 && bad.status < 500, `bad json -> ${bad.status}`);
    const big = await request(dash.port, { method: "POST", path: "/decide", headers: { "x-mayi-token": dash.token, "content-type": "application/json" }, body: JSON.stringify({ askId: "x".repeat(10000), answer: "approve" }) }).catch(() => ({ status: 413 }));
    assert(big.status >= 400, `oversized body -> ${big.status}`);
  } finally {
    stream.close();
    await dash.close();
  }
});

await check("no answer denies when the time runs out", async () => {
  const dash = await start();
  try {
    const started = Date.now();
    const result = await dash.ask(1, "t", {}, { timeoutMs: 150, canRemember: true });
    assert(result.outcome === "denied(dashboard-timeout)" && result.remember === false, JSON.stringify(result));
    assert(Date.now() - started >= 140, "denied before the timeout");
  } finally {
    await dash.close();
  }
});

await check("closing the dashboard denies whatever is still waiting", async () => {
  const dash = await start();
  const pending = dash.ask(1, "t", {}, { timeoutMs: 5000 });
  await dash.close();
  assert((await pending).outcome === "denied(dashboard-closed)", "close did not deny");
  const after = await dash.ask(2, "t", {}, { timeoutMs: 5000 }).catch((err) => ({ outcome: `threw ${err.message}` }));
  assert(!String(after.outcome).startsWith("approved"), JSON.stringify(after));
});

await check("a page that opens late gets the waiting asks, the decisions, and the rules", async () => {
  let rules = [{ label: "read_*", action: "allow" }];
  const dash = await start({ getRules: () => rules });
  try {
    dash.record({ ts: "2026-01-01T00:00:00.000Z", tool: "read_file", verdict: "allow", rule: "read_*" });
    const pending = dash.ask(7, "write_file", { content: "line\n".repeat(40) }, { timeoutMs: 3000 });
    const stream = listen(dash);
    const hello = await stream.waitFor((m) => m.type === "state");
    const text = JSON.stringify(hello);
    assert(text.includes("read_file") && text.includes("write_file") && text.includes("read_*"), text.slice(0, 400));
    const ask = hello.pending.find((a) => a.callId === 7);
    assert(ask && ask.preview.join("\n").includes("40 lines"), JSON.stringify(ask).slice(0, 300));
    rules = [{ label: "*", action: "deny" }];
    dash.rulesChanged();
    await stream.waitFor((m) => m.type === "rules" && JSON.stringify(m.rules).includes("deny"));
    await decide(dash, ask.askId, "deny");
    await pending;
    stream.close();
  } finally {
    await dash.close();
  }
});

await check("the browser is opened at startup, and again for a waiting ask only when no page is listening", async () => {
  const opened = [];
  let clock = 0;
  const dash = await start({ open: (url) => opened.push(url), now: () => clock });
  try {
    assert(opened.length === 1 && opened[0] === dash.url, "not opened at startup: " + JSON.stringify(opened));
    await dash.ask(1, "t", {}, { timeoutMs: 30 });
    assert(opened.length === 1, "opened a second tab within ten seconds of startup");
    clock = 20000;
    await dash.ask(2, "t", {}, { timeoutMs: 30 });
    assert(opened.length === 2 && opened[1] === dash.url, JSON.stringify(opened));
    await dash.ask(3, "t", {}, { timeoutMs: 30 });
    assert(opened.length === 2, "opened another tab within ten seconds");
  } finally {
    await dash.close();
  }
  const quiet = [];
  let clock2 = 0;
  const dash2 = await start({ open: (url) => quiet.push(url), now: () => clock2 });
  const stream = listen(dash2);
  try {
    await stream.waitFor(() => true);
    clock2 = 20000;
    await dash2.ask(1, "t", {}, { timeoutMs: 30 });
    assert(quiet.length === 1, "opened a tab although a page was listening");
  } finally {
    stream.close();
    await dash2.close();
  }
});

// End to end through the CLI: `cat` stands in for the server, so a
// call that is let through comes back on stdout unchanged.
function startProxy(dir, extra = []) {
  const proc = spawn(process.execPath, [join(process.cwd(), "mayi.mjs"), "--policy", "policy.yaml", "--audit", "audit.jsonl", "--dashboard", "--dashboard-port", "0", "--dashboard-no-open", ...extra, "--", "cat"], { cwd: dir, stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  let err = "";
  proc.stdout.on("data", (d) => (out += d));
  proc.stderr.on("data", (d) => (err += d));
  const waitFor = async (get, pred, ms = 5000) => {
    const deadline = Date.now() + ms;
    for (;;) {
      const hit = pred(get());
      if (hit) return hit;
      if (Date.now() > deadline) throw new Error(`timed out; stdout=${out.slice(-300)} stderr=${err.slice(-600)}`);
      await new Promise((r) => setTimeout(r, 20));
    }
  };
  return {
    proc,
    call: (id, name, args) => proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }) + "\n"),
    waitOut: (pred) => waitFor(() => out, pred),
    waitErr: (pred) => waitFor(() => err, pred),
    lines: () => out.split("\n").filter(Boolean).map((l) => JSON.parse(l)),
  };
}

await check("through the CLI: approve forwards, deny blocks, remember skips the next ask, the log says dashboard", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-dash-"));
  writeFileSync(join(dir, "policy.yaml"), "rules:\n  - tool: read_file\n    action: allow\n  - tool: \"*\"\n    action: ask\n");
  const proxy = startProxy(dir);
  let stream;
  try {
    const start = await proxy.waitErr((e) => (e.match(/\[CONFIG\] dashboard start: (http:\/\/127\.0\.0\.1:\d+\/)/) || [])[1]);
    const url = await proxy.waitErr((e) => (e.match(/\[CONFIG\] dashboard: (http:\/\/127\.0\.0\.1:\d+\/\?token=[a-f0-9]+)/) || [])[1]);
    assert(start === url.replace(/\?token=[a-f0-9]+$/, ""), `start ${start} does not match ${url}`);
    const startPage = await request(Number(new URL(start).port), { path: "/" });
    assert(startPage.status === 200 && startPage.body.includes("Start here") && startPage.body.includes("token"), "CLI start page missing");
    const parsed = new URL(url);
    const dash = { port: Number(parsed.port), token: parsed.searchParams.get("token") };
    stream = listen(dash);
    const answer = async (callId, how) => {
      const ask = await stream.ask(callId);
      await decide(dash, ask.askId, how);
    };
    const forwarded = (id) => proxy.waitOut(() => proxy.lines().find((m) => m.id === id && m.method === "tools/call"));
    const blocked = (id) => proxy.waitOut(() => proxy.lines().find((m) => m.id === id && (m.error || m.result?.isError)));

    proxy.call(1, "write_file", { path: "a", content: "x" });
    await answer(1, "approve");
    await forwarded(1);

    proxy.call(2, "write_file", { path: "a", content: "x" });
    await answer(2, "deny");
    await blocked(2);

    proxy.call(3, "delete_file", { path: "a" });
    await answer(3, "remember");
    await forwarded(3);
    proxy.call(4, "delete_file", { path: "b" });
    await forwarded(4);

    proxy.call(5, "read_file", { path: "a" });
    await forwarded(5);
    await stream.waitFor((m) => m.type === "event" && JSON.stringify(m).includes("read_file"));

    const verdicts = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l).verdict);
    assert(JSON.stringify(verdicts) === JSON.stringify(["ask→approved(dashboard)", "ask→denied(dashboard)", "ask→approved(dashboard)", "ask→granted(session)", "allow"]), JSON.stringify(verdicts));
    const events = JSON.stringify(stream.messages.filter((m) => m.type === "event"));
    assert(!events.includes('"content"') && !events.includes('"args"'), "decision feed carries arguments");
  } finally {
    if (stream) stream.close();
    proxy.proc.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("through the CLI: the dashboard options are checked at startup", async () => {
  const run = (args) =>
    new Promise((resolve) => {
      const proc = spawn(process.execPath, ["mayi.mjs", ...args, "--", "cat"], { stdio: ["pipe", "pipe", "pipe"] });
      let err = "";
      proc.stderr.on("data", (d) => (err += d));
      const timer = setTimeout(() => proc.kill(), 3000);
      proc.on("exit", (code) => {
        clearTimeout(timer);
        resolve({ code, err });
      });
    });
  for (const [args, text] of [
    [["--dashboard-port", "7000"], "require --dashboard"],
    [["--dashboard-no-open"], "require --dashboard"],
    [["--dashboard", "--dashboard-port", "70000"], "0-65535"],
    [["--dashboard", "--dashboard-port", "abc"], "--dashboard-port"],
    [["--dashbord"], "--dashboard"],
  ]) {
    const { code, err } = await run(args);
    assert(code === 1 && err.includes(text), `${args.join(" ")} -> ${code} ${err.slice(0, 200)}`);
  }
  const holder = http.createServer().listen(0, "127.0.0.1");
  await new Promise((r) => holder.once("listening", r));
  const { code, err } = await run(["--dashboard", "--dashboard-port", String(holder.address().port)]);
  holder.close();
  assert(code === 1 && err.includes("in use"), `busy port -> ${code} ${err.slice(0, 200)}`);
});

if (failed) process.exit(1);
console.log("\nall dashboard checks passed");
