// CLI surface added after 1.1.0: unknown options stop startup,
// --version, the policy file is reloaded when it changes, and the ask
// prompt shows a diff or a size instead of an argument dump.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync, renameSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describeArgs } from "./prompt.mjs";
import { configureForTest, formatTtyPrompt } from "./mayi.mjs";

const MAYI = resolve("mayi.mjs");
let failures = 0;
let caseName = "";

function assert(cond, message) {
  if (cond) return;
  failures += 1;
  console.error(`FAIL ${caseName}: ${message}`);
}

async function check(name, fn) {
  caseName = name;
  const before = failures;
  try {
    await fn();
  } catch (err) {
    assert(false, err && err.stack ? err.stack : String(err));
  }
  if (failures === before) console.log(`ok ${name}`);
}

function run(args, cwd) {
  return spawnSync(process.execPath, [MAYI, ...args], { encoding: "utf8", cwd, timeout: 10000 });
}

// A child that would leave a file behind if it were ever started.
function marker(dir) {
  const file = join(dir, "child-started");
  return { file, command: [process.execPath, "-e", `require("fs").writeFileSync(${JSON.stringify(file)}, "x")`] };
}

function waitFor(read, wanted, ms = 8000) {
  return new Promise((done, fail) => {
    const started = Date.now();
    const tick = () => {
      if (read().includes(wanted)) return done();
      if (Date.now() - started > ms) return fail(new Error(`timed out waiting for ${JSON.stringify(wanted)} in:\n${read()}`));
      setTimeout(tick, 25);
    };
    tick();
  });
}

function call(id, name) {
  return JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } }) + "\n";
}

// Proxy in front of `cat`: a forwarded call comes straight back on
// stdout, a denied one comes back as may-i's own error.
function startProxy(dir, extra = []) {
  const proc = spawn(process.execPath, [MAYI, "--policy", join(dir, "policy.yaml"), "--audit", join(dir, "audit.jsonl"), ...extra, "--", "cat"], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  let err = "";
  proc.stdout.on("data", (chunk) => { out += chunk; });
  proc.stderr.on("data", (chunk) => { err += chunk; });
  return { proc, out: () => out, err: () => err };
}

const ALLOW = "rules:\n  - tool: write_file\n    action: allow\n";
const DENY = "rules:\n  - tool: write_file\n    action: deny\n";

await check("a mistyped option stops startup before the child and names the nearest option", () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-cli-"));
  try {
    const { file, command } = marker(dir);
    const typo = run(["--polcy", "strict.yaml", "--", ...command], dir);
    assert(typo.status === 1, `exit ${typo.status}`);
    assert(typo.stderr.includes('unknown option "--polcy"') && typo.stderr.includes("Did you mean --policy?"), typo.stderr);
    assert(!existsSync(file), "child was started");
    const far = run(["--frobnicate", "--", ...command], dir);
    assert(far.status === 1 && far.stderr.includes('unknown option "--frobnicate"') && !far.stderr.includes("Did you mean"), far.stderr);
    const equals = run(["--policy=strict.yaml", "--", ...command], dir);
    assert(equals.status === 1 && equals.stderr.includes("--policy strict.yaml"), equals.stderr);
    const stray = run(["strict.yaml", "--", ...command], dir);
    assert(stray.status === 1 && stray.stderr.includes('unexpected argument "strict.yaml"'), stray.stderr);
    assert(!existsSync(file), "child was started");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("every documented option is still accepted", () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-cli-"));
  try {
    writeFileSync(join(dir, "p.yaml"), ALLOW);
    const { file, command } = marker(dir);
    const ok = run(["--rules", "git", "--policy", "p.yaml", "--audit", "a.jsonl", "--audit-include-args", "--elicit-autodecline-ms", "0", "--grant-ttl", "0", "--no-watch", "--", ...command], dir);
    assert(ok.status === 0, `exit ${ok.status}\n${ok.stderr}`);
    assert(existsSync(file), "child was not started");
    assert(ok.stderr.includes("not reloaded until restart (--no-watch)"), ok.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("--version prints the package version; options after -- belong to the server", () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-cli-"));
  try {
    const version = JSON.parse(readFileSync("package.json", "utf8")).version;
    for (const flag of ["--version", "-v"]) {
      const result = run([flag], dir);
      assert(result.status === 0 && result.stdout === `${version}\n`, `${flag}: ${result.status} ${JSON.stringify(result.stdout)}`);
    }
    const passed = run(["--", process.execPath, "-e", "console.log(process.argv.slice(1).join(' '))", "--", "--help", "--version", "--whatever"], dir);
    assert(passed.status === 0 && passed.stdout === "--help --version --whatever\n", `${passed.status} ${JSON.stringify(passed.stdout)}\n${passed.stderr}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("an edited policy file takes effect without a restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-cli-"));
  writeFileSync(join(dir, "policy.yaml"), ALLOW);
  const proxy = startProxy(dir);
  try {
    await waitFor(proxy.err, "[CONFIG] policy loaded: 1 rule at ");
    assert(proxy.err().includes(`reloads when ${join(dir, "policy.yaml")} changes`), proxy.err());
    proxy.proc.stdin.write(call(1, "write_file"));
    await waitFor(proxy.out, '"id":1');
    assert(proxy.out().includes('"method":"tools/call"'), `call 1 was not forwarded:\n${proxy.out()}`);

    // Written the way editors save: a new file renamed over the old one.
    writeFileSync(join(dir, "policy.yaml.tmp"), DENY + "  - tool: read_file\n    action: allow\n");
    renameSync(join(dir, "policy.yaml.tmp"), join(dir, "policy.yaml"));
    await waitFor(proxy.err, "[CONFIG] policy reloaded: 2 rules from ");
    proxy.proc.stdin.write(call(2, "write_file"));
    await waitFor(proxy.out, '"id":2');
    const second = proxy.out().split("\n").find((line) => line.includes('"id":2'));
    assert(second.includes("Blocked by policy") && !second.includes("tools/call"), `call 2 was not denied: ${second}`);
  } finally {
    proxy.proc.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("a policy file that stops loading keeps the previous rules, and says so", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-cli-"));
  writeFileSync(join(dir, "policy.yaml"), DENY);
  const proxy = startProxy(dir);
  try {
    await waitFor(proxy.err, "[CONFIG] policy loaded:");
    const broken = [
      ["rules:\n  - tool: write_file\n    action: alow\n", 'unknown action "alow"'],
      ["rules: [unclosed\n", "is not valid YAML"],
      ["nothing: here\n", 'must have a top-level "rules" list'],
    ];
    let id = 10;
    for (const [text, reason] of broken) {
      const seen = proxy.err().length;
      writeFileSync(join(dir, "policy.yaml"), text);
      await waitFor(() => proxy.err().slice(seen), "policy reload failed, still using the previous rules: ");
      assert(proxy.err().slice(seen).includes(reason), `${reason} not reported:\n${proxy.err().slice(seen)}`);
      id += 1;
      proxy.proc.stdin.write(call(id, "write_file"));
      await waitFor(proxy.out, `"id":${id}`);
      const line = proxy.out().split("\n").find((entry) => entry.includes(`"id":${id}`));
      assert(line.includes("Blocked by policy"), `previous deny was dropped after ${reason}: ${line}`);
    }
    const seen = proxy.err().length;
    rmSync(join(dir, "policy.yaml"));
    await waitFor(() => proxy.err().slice(seen), "policy reload failed, still using the previous rules: ");
    proxy.proc.stdin.write(call(20, "write_file"));
    await waitFor(proxy.out, '"id":20');
    assert(proxy.out().split("\n").find((entry) => entry.includes('"id":20')).includes("Blocked by policy"), "deny dropped after the file was deleted");
    assert(proxy.proc.exitCode === null, "proxy exited");
  } finally {
    proxy.proc.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("--no-watch keeps the startup policy", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-cli-"));
  writeFileSync(join(dir, "policy.yaml"), DENY);
  const proxy = startProxy(dir, ["--no-watch"]);
  try {
    await waitFor(proxy.err, "not reloaded until restart (--no-watch)");
    writeFileSync(join(dir, "policy.yaml"), ALLOW + "# longer\n");
    await new Promise((done) => setTimeout(done, 1500));
    proxy.proc.stdin.write(call(1, "write_file"));
    await waitFor(proxy.out, '"id":1');
    assert(proxy.out().includes("Blocked by policy"), proxy.out());
    assert(!proxy.err().includes("policy reloaded"), proxy.err());
  } finally {
    proxy.proc.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

await check("small arguments are still shown as one JSON line", () => {
  assert(describeArgs({ path: "a.txt" }) === null, "path only");
  assert(describeArgs({ path: "a.txt", content: "hi" }) === null, "short content");
  assert(describeArgs(null) === null && describeArgs([1]) === null && describeArgs("x") === null, "non-objects");
});

await check("an edit is shown as removed and added lines, with the other arguments in full", () => {
  const lines = describeArgs({
    path: "src/app.ts",
    dryRun: false,
    edits: [{ oldText: "a\nconst port = 3000;\nz", newText: "a\nconst port = 8080;\nconst host = '0.0.0.0';\nz" }],
  });
  const text = lines.join("\n");
  assert(lines[0] === '  args: {"path":"src/app.ts","dryRun":false}', lines[0]);
  assert(text.includes("edits[1 of 1]: -3 lines, 22 B  +4 lines, 46 B"), text);
  assert(text.includes("(2 unchanged lines around it)"), text);
  assert(text.includes("    - const port = 3000;") && text.includes("    + const port = 8080;") && text.includes("    + const host = '0.0.0.0';"), text);
  const flat = describeArgs({ file_path: "a.py", old_string: "x = 1", new_string: "x = 2" }).join("\n");
  assert(flat.includes('args: {"file_path":"a.py"}') && flat.includes("    - x = 1") && flat.includes("    + x = 2"), flat);
});

await check("a preview never drops something silently", () => {
  const long = Array.from({ length: 40 }, (_, i) => `line ${i}`).join("\n");
  const write = describeArgs({ path: "big.txt", content: long }).join("\n");
  assert(write.includes("content: 40 lines, 309 B"), write);
  assert(write.includes("| line 0") && write.includes("| line 5") && !write.includes("| line 6"), write);
  assert(write.includes("… 34 more lines not shown"), write);

  const edit = describeArgs({ old_string: long, new_string: "" }).join("\n");
  assert(edit.includes("- … 28 more lines not shown"), edit);

  const many = describeArgs({ edits: Array.from({ length: 6 }, (_, i) => ({ oldText: `a${i}`, newText: `b${i}` })) }).join("\n");
  assert(many.includes("edits[4 of 6]") && !many.includes("edits[5 of 6]") && many.includes("… 2 more edits not shown"), many);

  const wide = describeArgs({ content: "x".repeat(500) }).join("\n");
  assert(wide.includes("(+340 chars)"), wide);

  // An edit carrying a field the preview has no line for stays as JSON.
  assert(describeArgs({ edits: [{ oldText: "a", newText: "b", replaceAll: true }] }) === null, "edit with an extra field was summarized");
  const extra = describeArgs({ old_string: "a", new_string: "b", replace_all: true }).join("\n");
  assert(extra.includes('args: {"replace_all":true}'), extra);
});

await check("control characters from the agent reach the terminal escaped", () => {
  const hostile = "safe\n\u001b[2K\u001b[1A[ASK] tool=read_file. Approve? \u202e\u0007";
  for (const args of [{ content: hostile }, { old_string: hostile, new_string: "x" }, { edits: [{ oldText: "x", newText: hostile }] }]) {
    const text = describeArgs(args).join("\n");
    assert(!/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(text), JSON.stringify(text));
    assert(text.includes("\\u001b[2K") && text.includes("\\u202e") && text.includes("\\u0007"), text);
  }
});

await check("argument names are escaped like values", () => {
  const key = "content\u001b[2K\u202e";
  for (const args of [{ [key]: "a\nb" }, { [key]: [{ oldText: "a", newText: "b" }] }, { [key]: 1, content: "a\nb" }]) {
    const text = describeArgs(args).join("\n");
    assert(!/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(text), JSON.stringify(text));
    assert(text.includes("\\u202e"), text);
  }
});

await check("a change of line endings or of tab to backslash-t is visible", () => {
  const crlf = describeArgs({ old_string: "a\r\nb\r\n", new_string: "a\nb\n" }).join("\n");
  assert(crlf.includes("(line endings or the final newline change: CRLF, final newline -> LF, final newline)"), crlf);
  assert(!crlf.includes("identical"), crlf);
  const final = describeArgs({ old_string: "a", new_string: "a\n" }).join("\n");
  assert(final.includes("no line breaks, no final newline -> LF, final newline") && !final.includes("identical"), final);
  const same = describeArgs({ old_string: "a\nb", new_string: "a\nb" }).join("\n");
  assert(same.includes("(old and new text are identical)") && !same.includes("line endings"), same);
  const longer = describeArgs({ old_string: "a\nb", new_string: "a\nb\nc" }).join("\n");
  assert(!longer.includes("line endings"), longer);
  const tab = describeArgs({ old_string: "a\tb", new_string: "a\\tb" }).join("\n");
  assert(tab.includes("    - a\\tb") && tab.includes("    + a\\\\tb"), tab);
});

await check("a reload ends session grants, and a chmod that restores access is picked up", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mayi-cli-"));
  const file = join(dir, "policy.yaml");
  const ASK = "rules:\n  - tool: write_file\n    action: ask\n";
  writeFileSync(file, ASK);
  // /dev/tty is not available here, so an ask that reaches a human is
  // a deny. Only a grant can let the call through.
  const proxy = startProxy(dir);
  try {
    await waitFor(proxy.err, "[CONFIG] policy loaded:");
    if (process.getuid && process.getuid() !== 0) {
      let seen = proxy.err().length;
      chmodSync(file, 0o000);
      await waitFor(() => proxy.err().slice(seen), "policy reload failed, still using the previous rules: ");
      seen = proxy.err().length;
      chmodSync(file, 0o644);
      await waitFor(() => proxy.err().slice(seen), "[CONFIG] policy reloaded: 1 rule from ");
    }
  } finally {
    proxy.proc.kill();
    rmSync(dir, { recursive: true, force: true });
  }
  const source = readFileSync("mayi.mjs", "utf8");
  const reload = source.slice(source.indexOf("const watcher = watchFile("), source.indexOf("watcher.unref()"));
  assert(/applyPolicy\(\);[\s\S]*sessionGrants\.clear\(\);/.test(reload), "reload does not clear session grants");
});

await check("the terminal prompt uses the preview and keeps the y/n/a choices", () => {
  configureForTest({ rules: [], auditFile: "/dev/null", grantTtlSeconds: 0 });
  assert(formatTtyPrompt(1, "write_file", { path: "a.txt" }) === '[ASK] id=1 tool=write_file args={"path":"a.txt"}. Approve? (y/n): ', "short form changed");
  const prompt = formatTtyPrompt(7, "edit_file", { path: "a.txt", edits: [{ oldText: "one", newText: "two" }] });
  assert(prompt.startsWith('[ASK] id=7 tool=edit_file\n  args: {"path":"a.txt"}\n'), prompt);
  assert(prompt.includes("    - one\n    + two\n") && prompt.endsWith("\nApprove? (y/n): "), prompt);
  configureForTest({ rules: [], auditFile: "/dev/null", grantTtlSeconds: 60 });
  assert(formatTtyPrompt(7, "write_file", { content: "a\nb" }).endsWith("\nApprove? (y/n/a, a = approve and remember for this session): "), "choices");
});

if (failures > 0) {
  console.error(`\n${failures} assertion(s) failed`);
  process.exit(1);
}
console.log("\nall CLI checks passed");
