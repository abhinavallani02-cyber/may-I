// Sends five real tool calls through may-i so you can try the dashboard.
// Run from the may-I folder:  node try-dashboard.mjs
import { spawn } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

const box = resolve("dashboard-demo");
// Start clean, so the result at the end is from this run only.
rmSync(box, { recursive: true, force: true });
mkdirSync(box, { recursive: true });
const file = join(box, "server.ts");
writeFileSync(file, "import http from 'node:http';\n\nconst port = 3000;\nconst server = http.createServer();\nserver.listen(port);\n");

const mayi = spawn(
  process.execPath,
  ["mayi.mjs", "--dashboard", "--policy", "policy.yaml", "--audit", join(box, "audit.jsonl"),
   "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", box],
  { stdio: ["pipe", "pipe", "pipe"] }
);
let started = false;
let log = "";
mayi.stderr.on("data", (d) => {
  log = (log + d).slice(-4000);
  for (const line of String(d).split("\n")) {
    if (line.startsWith("[CONFIG] dashboard start: ")) console.log("\nStart here if no tab opened:\n  " + line.replace("[CONFIG] dashboard start: ", "") + "\n");
    if (line.startsWith("[CONFIG] dashboard: http")) console.log("Then paste this token link on the start page:\n  " + line.replace("[CONFIG] dashboard: ", "") + "\n");
  }
});
mayi.on("exit", (code) => {
  if (started) return;
  console.error("may-i stopped before it was ready (exit " + code + "). Its output:\n" + log);
  console.error("If a package is missing, run: npm install");
  process.exit(1);
});
const waiting = new Map();
createInterface({ input: mayi.stdout }).on("line", (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  const done = waiting.get(msg.id);
  if (done) { waiting.delete(msg.id); done(msg); }
});
let nextId = 1;
let moved = false;
const send = (method, params) => new Promise((res) => {
  const id = nextId++;
  waiting.set(id, res);
  mayi.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
});
const call = async (label, name, args) => {
  console.log(label);
  const r = await send("tools/call", { name, arguments: args });
  const text = r.error ? r.error.message : (r.result?.content?.[0]?.text ?? "");
  const blocked = r.error || r.result?.isError;
  if (!blocked && name === "move_file") moved = true;
  console.log("   -> " + (blocked ? "BLOCKED: " : "ran: ") + String(text).split("\n")[0].slice(0, 110) + "\n");
};

await send("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "try-dashboard", version: "1" } });
mayi.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
started = true;
console.log("may-i is running. Waiting 6 seconds so you can get the dashboard on screen...\n");
await new Promise((r) => setTimeout(r, 6000));

await call("1. read_file  (rule: allow, no card)", "read_file", { path: file });
await call("2. write_file /etc/hosts  (rule: deny, no card)", "write_file", { path: "/etc/hosts", content: "127.0.0.1 evil.example\n" });
await call("3. edit_file  (ask)  ->  click APPROVE on the dashboard", "edit_file", {
  path: file,
  edits: [{ oldText: "const port = 3000;", newText: "const port = Number(process.env.PORT) || 8080;" }],
});
await call("4. write_file notes.md  (ask)  ->  click DENY", "write_file", { path: join(box, "notes.md"), content: "# Notes\n" + "A line of text the agent wants to write.\n".repeat(40) });
await call("5. move_file  (ask)  ->  do nothing for 30 seconds, it denies itself", "move_file", { source: file, destination: join(box, "moved.ts") });

console.log("Result on disk:");
console.log("   server.ts port line: " + (readFileSync(moved ? join(box, "moved.ts") : file, "utf8").match(/const port.*/) || ["?"])[0]);
console.log("   notes.md written:    " + existsSync(join(box, "notes.md")));
console.log("   server.ts moved:     " + existsSync(join(box, "moved.ts")));
console.log("   audit log:           " + join(box, "audit.jsonl"));
mayi.kill();
process.exit(0);
