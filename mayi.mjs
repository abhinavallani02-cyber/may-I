#!/usr/bin/env node
// may-i -- MCP proxy with a policy engine and human-in-the-loop approval.
// The client always talks stdio to may-i. The upstream is a spawned
// child (the default) or, with --upstream-url, a remote MCP server
// reached through the SDK's Streamable HTTP or SSE client transport.
// The SDK is imported only on that remote path. Stdio never loads it.
// Stdio forwards every line stdin -> child.stdin and child.stdout ->
// stdout unchanged, EXCEPT tools/call requests: those are checked
// against policy.yaml first.
//   allow -> forwarded to the server, like any other line
//   deny  -> never reaches the server; a JSON-RPC error goes back to
//            the client instead, on the same id
//   ask   -> a human approves or denies. If the client declared MCP
//            elicitation support at initialize, the prompt is a real
//            elicitation/create request sent to the client -- it
//            renders in the client's own UI, not a terminal. Otherwise
//            this falls back to /dev/tty (not stdin -- stdin is the
//            MCP client's channel, not a human's). A decline or cancel
//            that comes back faster than a human could have answered is
//            the same fallback: the client claimed support but did not
//            actually ask (Claude Code VS Code bug
//            anthropics/claude-code#79174). Either way: approve ->
//            forwarded like allow. deny/cancel/timeout -> denied like
//            deny. An approval can also be remembered for this process:
//            later calls that hit the same tool and the same ask rule
//            are allowed without asking again, until the grant expires
//            or may-i exits. Grants are never written to disk, and a
//            deny rule is never satisfied by one. Other in-flight lines
//            are NOT blocked while a prompt is pending -- only that one
//            request waits.
// Everything that isn't a tools/call request is still pure passthrough,
// with one exception in the client->server direction: replies to
// elicitation requests may-i itself originated. Those are addressed to
// may-i, not the server, so they're consumed here and never forwarded.

import { readFileSync, createReadStream, createWriteStream, appendFileSync, existsSync, realpathSync, watchFile } from "node:fs";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { parse as parseYaml } from "yaml";
import { describeArgs } from "./prompt.mjs";
import { startDashboard } from "./dashboard.mjs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  compileStructural,
  evaluateStructural,
  quoteValue,
  ruleFailure,
  NOTE_FORWARDED,
  NOTE_TYPEERROR,
  NOTE_EMPTY_TOOL,
} from "./structural.mjs";

const HELP_TEXT = `mayi -- an MCP proxy that enforces allow/deny/ask policy on tool calls

Usage:
  mayi [--rules <pack>] [--policy <file>] [--audit <file>] [--audit-include-args] [--elicit-autodecline-ms <n>] [--grant-ttl <seconds>] [--dashboard] -- <command> [args...]
  mayi [--rules <pack>] [--policy <file>] [--audit <file>] [--audit-include-args] [--elicit-autodecline-ms <n>] [--grant-ttl <seconds>] [--dashboard] --upstream-url <url> [--transport http|sse] [--bearer-env <NAME>]

Stdio is the default: everything after -- is the MCP server to spawn.
--upstream-url fronts a remote server instead. It cannot be combined
with a child command. --transport defaults to http (streamable HTTP).
sse is explicit; a failed http connection does not switch to sse.

Options:
  --rules <pack>        Rule pack from rules/<pack>.yaml (filesystem, git,
                         github, postgres). Checked before --policy. An
                         unknown name is a startup error. See the README.
  --policy <file>       Policy YAML file. Defaults to ./policy.yaml if it
                         exists and --rules was not given, otherwise a
                         built-in conservative default (reads allowed,
                         everything else asks).
  --audit <file>        Audit log path. Defaults to ./audit.jsonl.
  --audit-include-args  Include call arguments in the audit log. Off by
                         default -- arguments can carry file contents,
                         paths, or other sensitive data.
  --elicit-autodecline-ms <n>
                        A decline or cancel faster than <n> milliseconds
                         is treated as the client auto-declining (no UI)
                         and falls back to the /dev/tty prompt. Default
                         750. 0 disables it.
  --grant-ttl <seconds>
                        How long an approval remembered for this session
                         stays in effect. Default 1800 (30 minutes).
                         0 disables session grants: every ask asks, and
                         the remember option is not offered.
  --upstream-url <url>  Remote MCP endpoint (http or https). Mutually
                         exclusive with a child command. Unreachable at
                         startup is a non-zero exit.
  --transport <http|sse>
                        Upstream transport. http is streamable HTTP
                         (default). sse is the legacy HTTP+SSE transport.
                         Requires --upstream-url.
  --bearer-env <NAME>   Send Authorization: Bearer from environment
                         variable NAME. The value is never logged. Requires
                         --upstream-url. OAuth is not supported.
  --dashboard           Serve a local approval page on 127.0.0.1 and send
                         every ask there instead of to the client or the
                         terminal. A start page and the token link are
                         printed. The token link is opened in a browser
                         at startup, and opened again when a call is
                         waiting and no page is open. If no tab opens,
                         open the start page and paste the token.
  --dashboard-port <n>  Port for --dashboard. Default 7421, or the next
                         free port after it. 0 picks any free port.
  --dashboard-no-open   Never open a browser; use the printed start page.
  --no-watch            Do not reload the policy file when it changes.
                         By default an edited policy file is reloaded
                         without a restart; a file that fails to load
                         leaves the previous rules in place.
  -v, --version         Print the version and exit.
  -h, --help            Show this help and exit.

An option may-i does not know is a startup error.

Example:
  mayi --policy policy.yaml -- npx -y @modelcontextprotocol/server-filesystem /path/to/allow
  mayi --policy policy.yaml --upstream-url http://127.0.0.1:3000/mcp --bearer-env MAYI_TOKEN`;

// Set in main() from argv, or by configureForTest(). Defaults match the
// CLI defaults so a direct run that hasn't finished parsing yet still
// fails closed if anything asks early.
let auditPath = "audit.jsonl";
let auditIncludeArgs = false;
// Bearer tokens from --bearer-env. Empty in stdio mode, so audit and
// inspect lines stay exactly as they were. When set, every log and
// audit write passes through redact before it hits disk.
let secretValues = [];
// 750ms is above the ~400ms headless Claude Code auto-decline reported
// on anthropics/claude-code#79174 (koshak01, rmcp 3.1.2, Claude Code
// v2.1.227) and below the 1.8s human click may-i measured in Cursor
// (inspect to verdict ask→approved). The earlier 250ms default was a
// guess and would miss that ~400ms decline. A Claude Code CLI
// auto-decline has not been timed here. See the README.
let elicitAutoDeclineMs = 750;
// How long a remembered approval stays in effect, in seconds. 0 turns
// session grants off entirely (the remember option is not offered, and
// a scope/answer that asks to remember is ignored).
const DEFAULT_GRANT_TTL_SECONDS = 1800;
let grantTtlSeconds = DEFAULT_GRANT_TTL_SECONDS;

// Replaced in tests so the suite can stub the terminal prompt and the
// monotonic clock. The CLI leaves these null: askHuman reads /dev/tty,
// and timestamps come from performance.now(). ttyAnswerOverride, when
// set, skips opening /dev/tty but still runs the y/n/a classifier.
let askHumanOverride = null;
// Set by --dashboard (or configureForTest). When set, every ask goes
// to the dashboard page and nowhere else.
let dashboard = null;
let ttyAnswerOverride = null;
let clockOverride = null;

function grantsEnabled() {
  return grantTtlSeconds > 0;
}

function monotonicNow() {
  // performance.now() is monotonic (the same clock family as
  // process.hrtime), so a wall-clock step can't make a slow reply look
  // instant or stretch a same-tick auto-decline past the threshold.
  return clockOverride ? clockOverride() : performance.now();
}

// Non-negative integer, same indexOf-and-next-arg shape as --policy
// and --audit, plus a check those flags don't need because they aren't
// numbers. 0 is valid and disables the auto-decline heuristic.
function parseNonNegativeInt(raw, flag) {
  if (typeof raw !== "string" || !/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
    console.error(`mayi: ${flag} requires a non-negative integer, got ${raw === undefined ? "nothing" : JSON.stringify(raw)}`);
    process.exit(1);
  }
  return Number(raw);
}

// Zero-config fallback: if no --policy was given and there's no
// policy.yaml in the current directory, use a built-in conservative
// default rather than requiring a config file to exist before may-i can
// run at all. Reads are safe on their own; everything else asks, so a
// brand-new user gets prompted rather than silently allowed or blocked.
const BUILTIN_DEFAULT_POLICY = {
  rules: [
    { tool: "read_*", action: "allow" },
    { tool: "list_*", action: "allow" },
    { tool: "get_*", action: "allow" },
    { tool: "search_*", action: "allow" },
    { tool: "*", action: "ask" },
  ],
};

let policy = BUILTIN_DEFAULT_POLICY;

// Reads and parses a policy YAML file, exiting with a clear message
// instead of a raw stack trace on malformed YAML or a missing/invalid
// rules list -- the two ways a hand-edited policy file commonly breaks.
function readPolicyFile(path) {
  let raw;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    throw new Error(`couldn't read policy file ${path}: ${err.message}`);
  }
  let parsed;
  try {
    parsed = parseYaml(raw);
  } catch (err) {
    throw new Error(`policy file ${path} is not valid YAML: ${err.message}`);
  }
  if (!parsed || !Array.isArray(parsed.rules)) {
    throw new Error(`policy file ${path} must have a top-level "rules" list.`);
  }
  return parsed;
}

function loadPolicyFile(path) {
  try {
    return readPolicyFile(path);
  } catch (err) {
    console.error(`mayi: ${err.message}`);
    process.exit(1);
  }
}

// Packs live next to this file, not in the process cwd, so `mayi
// --rules filesystem` loads the installed pack rather than whatever
// rules/ happens to be in the working directory. The name is not a
// path: slashes, dots, and `..` are rejected so this cannot be pointed
// at an arbitrary file.
const RULES_DIR = join(dirname(fileURLToPath(import.meta.url)), "rules");
const PACK_NAME = /^[a-z0-9][a-z0-9-]*$/;

function loadPack(name) {
  if (typeof name !== "string" || !PACK_NAME.test(name)) {
    console.error(`mayi: --rules needs a pack name (lowercase letters, digits, hyphens), got ${name === undefined ? "nothing" : JSON.stringify(name)}`);
    process.exit(1);
  }
  const path = join(RULES_DIR, `${name}.yaml`);
  if (!existsSync(path)) {
    console.error(`mayi: unknown rules pack ${JSON.stringify(name)}`);
    process.exit(1);
  }
  return { path, policy: loadPolicyFile(path) };
}

// Appends one decision to the audit log. fs.appendFileSync issues a
// single write syscall per call with the O_APPEND flag, so concurrent
// appends from this process can't interleave mid-line -- each call is
// atomic at the line level. Deliberately excludes the response payload
// always. Whether it includes the call arguments is controlled by
// --audit-include-args -- off by default, since arguments can carry
// file contents, paths, or other sensitive data that shouldn't land on
// disk in plaintext without the operator opting in explicitly.
function redactString(text, secrets) {
  let out = String(text);
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length > 0) out = out.split(secret).join("[redacted]");
  }
  return out;
}

// With no secrets (stdio, or HTTP without --bearer-env) this returns
// the same value, so the audit line is unchanged. With a bearer token,
// the token is replaced before the line is written.
function redactValue(value, secrets) {
  if (!secrets || secrets.length === 0) return value;
  if (typeof value === "string") return redactString(value, secrets);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, secrets));
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) out[key] = redactValue(item, secrets);
    return out;
  }
  return value;
}

function appendAudit(id, name, verdict, callArgs) {
  const entry = { timestamp: new Date().toISOString(), id, tool: name, verdict };
  // The page gets the decision, never the arguments: only a call that
  // is waiting on a human shows its arguments there.
  if (dashboard) dashboard.record({ ...entry });
  if (auditIncludeArgs) entry.args = redactValue(callArgs, secretValues);
  appendFileSync(auditPath, JSON.stringify(entry) + "\n");
}

// Converts a glob like "fs.write_*" into a fully-anchored RegExp. Only
// "*" is special (matches any run of characters); every other character
// is escaped literally, so tool names containing regex metacharacters
// (e.g. a tool literally named "a+b") still match exactly as written.
function globToRegex(glob) {
  const escaped = glob.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}
let compiledRules = [];

// One source file's rules, in that file's order. `number` is 1-based in
// the file, not in the combined list. The combined position is assigned
// later and is what a session grant keys on.
function locateRules(rules, label) {
  return rules.map((rule, index) => ({ rule, label, number: index + 1 }));
}

function compileRules(entries) {
  if (!Array.isArray(entries)) {
    throw new Error('policy must have a top-level "rules" list');
  }
  // Build the whole list before publishing it, so a bad rule doesn't
  // leave a half-compiled policy in place for the next call.
  const compiled = entries.map((entry, index) => {
    const rule = entry.rule;
    const place = `${entry.label} rule ${entry.number}`;
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
      throw ruleFailure(place, `is ${quoteValue(rule)}, not a mapping.`, NOTE_TYPEERROR);
    }
    if (!Object.prototype.hasOwnProperty.call(rule, "tool") || typeof rule.tool === "undefined") {
      throw ruleFailure(place, "is missing tool. tool must be a non-empty string.", NOTE_TYPEERROR);
    }
    if (typeof rule.tool !== "string") {
      throw ruleFailure(place, `has tool ${quoteValue(rule.tool)}, not a string.`, NOTE_TYPEERROR);
    }
    if (rule.tool.length === 0) {
      throw ruleFailure(place, 'has empty tool "".', NOTE_EMPTY_TOOL);
    }
    if (!Object.prototype.hasOwnProperty.call(rule, "action") || typeof rule.action === "undefined") {
      throw ruleFailure(place, "is missing action. Valid actions: allow, deny, ask.", NOTE_FORWARDED);
    }
    if (rule.action !== "allow" && rule.action !== "deny" && rule.action !== "ask") {
      throw ruleFailure(place, `has unknown action ${quoteValue(rule.action)}. Valid actions: allow, deny, ask.`, NOTE_FORWARDED);
    }
    const structural = compileStructural(rule, place);
    const compiledRule = { ...rule, regex: globToRegex(rule.tool), ...structural };
    // Non-enumerable so a hand-written `index:` field in the YAML stays
    // part of the rule content, and the position we assign here can't be
    // confused with it. ruleIdentity reads this property explicitly.
    // The index is the position in the compiled list, including pack
    // rules that were placed in front of --policy.
    Object.defineProperty(compiledRule, "index", { value: index });
    return compiledRule;
  });
  compiledRules = compiled;
}

function ruleLabel(rule) {
  const notes = [];
  if (rule.hasPath) notes.push(`path_prefix: ${rule.path_prefix}`);
  if (rule.hasSql) notes.push(`sql.single: ${rule.sqlSingle.join("|")}`);
  return notes.length === 0 ? rule.tool : `${rule.tool} (${notes.join(", ")})`;
}

// Glob first. Structural checks (canonical path_prefix, sql.single)
// run only for a rule that declares them, and only after the tool name
// matches. First match wins. A compound or unparseable SQL statement,
// or a path that cannot be resolved, does not match an allow rule and
// suppresses later allow rules for this call, so the result is a later
// deny or ask, or the default ask. Never an allow from that failure.
// `rule` is the compiled rule object so a session grant can key on its
// identity. The default ask has no rule.
export function decide(toolName, callArgs) {
  let blockAllows = false;
  const cache = { paths: new Map(), prefixes: new Map() };
  for (const rule of compiledRules) {
    if (typeof toolName !== "string" || !rule.regex.test(toolName)) continue;
    if (blockAllows && rule.action === "allow") continue;
    const outcome = (rule.hasPath || rule.hasSql)
      ? evaluateStructural(rule, callArgs, cache)
      : { match: true, blockLaterAllows: false };
    if (outcome.blockLaterAllows) blockAllows = true;
    if (!outcome.match) continue;
    return { action: rule.action, matchedRule: ruleLabel(rule), blockedAllow: blockAllows, rule };
  }
  return {
    action: "ask",
    matchedRule: blockAllows ? "(structural reject, default ask)" : "(no match, default)",
    blockedAllow: blockAllows,
    rule: null,
  };
}

// Session grants. In memory only -- this Map is the whole store. Nothing
// here is written to the audit log or anywhere else on disk, and the
// entries die when the process does. There is no sweep timer: expired
// entries are dropped the next time an ask decision looks one up.
//
// Key design: exact tool name + rule identity, not the call arguments.
// A rule that matches on a path_prefix (or on a tool glob alone) already
// says which arguments count as the same kind of call. Remembering the
// rule means sandbox/a and sandbox/b don't each prompt, while a
// write_file that matched a different rule (another prefix, or a deny)
// still does. Keying on the raw arguments would barely cut down prompts
// -- content and paths change every call -- and would hide the boundary
// the policy author already drew.
//
// The tool name is the name in the tools/call, not the rule's glob, so
// approving write_file under a write_* rule does not also approve
// write_notes. On any doubt, the next call asks again.
//
// Rule identity is the rule's index plus its content (every own field
// except the compiled regex). Index keeps two rules that would otherwise
// stringify the same from sharing a grant; content keeps a grant from
// surviving an edit that leaves the index in place. A missing or
// unidentifiable rule does not match.
const sessionGrants = new Map(); // key -> { expiresAt }

function ruleIdentity(rule) {
  if (!rule) return "implicit-default-ask";
  if (typeof rule.index !== "number") return null;
  const content = { "#index": rule.index };
  for (const key of Object.keys(rule).filter((name) => name !== "regex").sort()) {
    content[key] = rule[key];
  }
  return JSON.stringify(content);
}

function grantKey(toolName, rule) {
  const identity = ruleIdentity(rule);
  if (identity == null) return null;
  return JSON.stringify([String(toolName), identity]);
}

function purgeExpiredGrants() {
  const now = monotonicNow();
  for (const [key, grant] of sessionGrants) {
    if (!grant || typeof grant.expiresAt !== "number" || now >= grant.expiresAt) {
      sessionGrants.delete(key);
    }
  }
}

// True only for an unexpired grant on this tool and this ask rule.
// Deny (and allow) rules are not consulted. A key we can't build is
// treated as "no grant" -- ask again rather than guess.
function matchingSessionGrant(toolName, rule) {
  if (!grantsEnabled()) return false;
  if (rule && rule.action !== "ask") return false;
  purgeExpiredGrants();
  const key = grantKey(toolName, rule);
  if (key == null) return false;
  return sessionGrants.has(key);
}

function rememberSessionGrant(toolName, rule, matchedRule) {
  if (!grantsEnabled()) return;
  if (rule && rule.action !== "ask") return;
  const key = grantKey(toolName, rule);
  if (key == null) return;
  sessionGrants.set(key, { expiresAt: monotonicNow() + grantTtlSeconds * 1000 });
  console.error(`[GRANT] tool=${toolName} rule=${matchedRule} ttl=${grantTtlSeconds}s`);
}

// A structural check that blocked an allow (compound or unparseable SQL,
// or a path that could not be resolved) gets its own audit annotation,
// including when the call then hits a later deny or ask. Parentheses
// already used by tty-fallback stay one pair: the annotation is added
// inside them.
function annotateVerdict(verdict, tag) {
  if (!tag) return verdict;
  if (verdict.endsWith(")")) return `${verdict.slice(0, -1)},${tag})`;
  return `${verdict}(${tag})`;
}

function verdictWithBlockedAllow(verdict, blockedAllow) {
  if (!blockedAllow) return verdict;
  return annotateVerdict(verdict, "blocked-allow");
}

const DEFAULT_ASK_TIMEOUT_MS = 30000;
// Overridden only by configureForTest so a late elicitation reply can be
// checked without waiting the real 30 seconds. The CLI never changes it.
let askTimeoutMs = DEFAULT_ASK_TIMEOUT_MS;

// Whether the connected client declared elicitation support, and in which
// mode(s). Set once, from the client's own `initialize` request as it
// passes through -- may-i reads this in transit without altering it, so
// the server still sees the client's real declared capabilities. Starts
// as "not supported" and stays that way until the client's `initialize`
// line is actually seen, since nothing should be asked via elicitation
// before the client has said it can handle one.
let elicitationSupport = { form: false, url: false };

// The client's own name from initialize, shown on the dashboard so the
// person approving knows which agent is asking. Display only.
let clientName = null;

function inspectInitialize(msg) {
  const name = msg.params?.clientInfo?.name;
  if (typeof name === "string" && name.trim()) {
    clientName = name.trim().slice(0, 80);
    if (dashboard && typeof dashboard.setClient === "function") dashboard.setClient(clientName);
  }
  const capabilities = msg.params?.capabilities?.elicitation;
  // MCP: a declared elicitation capability of {} is form mode. URL mode
  // counts only when the client names it. may-i can send form prompts
  // only, so url-only support is recorded and then not used for asks.
  const declared = capabilities !== null && typeof capabilities === "object" && !Array.isArray(capabilities);
  const url = !!(declared && capabilities.url);
  const form = !!(declared && (capabilities.form || !capabilities.url));
  elicitationSupport = { form, url };
  const supported = elicitationSupport.form || elicitationSupport.url;
  const modes = [elicitationSupport.form && "form", elicitationSupport.url && "url"].filter(Boolean).join("+");
  console.error(`[CONFIG] elicitation: ${supported ? `supported (${modes})` : "not supported"}`);
}

// JSON.parse can return null, an array, or a primitive. Those are not
// JSON-RPC objects: reading .method on null throws, and an array is a
// batch whose tools/call entries would otherwise skip policy.
function isJsonRpcObject(msg) {
  return msg !== null && typeof msg === "object" && !Array.isArray(msg);
}

function isMayiElicitId(id) {
  return typeof id === "string" && /^mayi-elicit-[1-9]\d*$/.test(id);
}

const BATCH_REJECTED = { code: -32600, message: "mayi: JSON-RPC batches are not accepted" };

function batchErrorReplies(batch) {
  const replies = [];
  for (const item of batch) {
    if (isJsonRpcObject(item) && item.id !== undefined && item.id !== null) {
      replies.push({ jsonrpc: "2.0", id: item.id, error: BATCH_REJECTED });
    }
  }
  if (replies.length === 0) replies.push({ jsonrpc: "2.0", id: null, error: BATCH_REJECTED });
  return replies;
}

// A line that is not valid JSON is not a message any MCP peer should
// act on. Forwarding it on stdio let a denied tools/call with trailing
// garbage (or a leading byte-order mark) reach a lenient server, which
// parsed the JSON part and ran the tool with no verdict and no audit.
const PARSE_ERROR = { jsonrpc: "2.0", id: null, error: { code: -32700, message: "mayi: line is not valid JSON" } };

// Calls the client sent that may-i has not finished answering: still
// being checked or waiting on a person ("waiting"), or forwarded to the
// server and not yet answered ("forwarded"). Used to notice a client
// cancelling a call that is waiting for approval, and to refuse a
// second request that reuses an id still in flight.
const openCalls = new Map(); // JSON key of id -> { id, state, cancelled, abort }

// stdio only. Server-side ids of forwarded tools/call requests that the
// client cancelled. A server may honour a cancellation by stopping
// without replying, so the openCalls entry is released at cancel time
// and the id may be used again. A late reply for a cancelled request is
// dropped here. If the client reused the id, the new call is forwarded
// under a fresh mayi-fwd-N id (see serverIds), so the late reply can
// never be mistaken for the new call's answer.
const cancelledForwarded = new Set(); // JSON key of server-side id
// stdio only. Forwarded calls whose server-side id differs from the
// client id: server id key -> { serverId, clientKey, entry }.
const serverIds = new Map();
const clientToServer = new Map(); // client id key -> server id, while forwarded
let forwardCounter = 0;

function isForwardId(id) {
  return typeof id === "string" && /^mayi-fwd-[1-9]\d*$/.test(id);
}

function idKey(id) {
  if (typeof id === "string") return "s:" + id;
  if (typeof id === "number") return "n:" + id;
  return null;
}

function openCall(id) {
  const key = idKey(id);
  if (key === null) return null;
  const entry = { id, state: "waiting", cancelled: false, abort: null };
  openCalls.set(key, entry);
  return entry;
}

function closeCall(entry) {
  if (!entry) return;
  const key = idKey(entry.id);
  if (openCalls.get(key) === entry) openCalls.delete(key);
}

// A line from the stdio child, as text to relay to the client, or null
// to drop it. Tracks forwarded calls and relayed server requests.
function relayServerLine(line) {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return line; // Not JSON. Relayed unchanged.
  }
  return relayServerMessage(msg, line);
}

function relayServerMessage(msg, line) {
  if (Array.isArray(msg)) {
    let changed = false;
    const kept = [];
    for (const item of msg) {
      const out = relayServerMessage(item, null);
      if (out === null) { changed = true; continue; }
      if (out !== item) changed = true;
      kept.push(out);
    }
    if (!changed) return line ?? JSON.stringify(msg);
    return kept.length ? JSON.stringify(kept) : null;
  }
  if (!isJsonRpcObject(msg)) return line ?? JSON.stringify(msg);
  const key = idKey(msg.id);

  if (msg.method === undefined) {
    // A response to a request the client sent.
    if (key === null) return line ?? JSON.stringify(msg);
    const mapped = serverIds.get(key);
    if (mapped) {
      serverIds.delete(key);
      cancelledForwarded.delete(key);
      if (clientToServer.get(mapped.clientKey) === msg.id) clientToServer.delete(mapped.clientKey);
      closeCall(mapped.entry);
      if (mapped.entry.cancelled) return null;
      return JSON.stringify({ ...msg, id: mapped.entry.id });
    }
    if (cancelledForwarded.has(key)) {
      // Late answer to a call the client cancelled.
      cancelledForwarded.delete(key);
      return null;
    }
    if (isForwardId(msg.id)) return null; // ours, already forgotten
    const entry = openCalls.get(key);
    if (entry && entry.state === "forwarded") openCalls.delete(key);
    return line ?? JSON.stringify(msg);
  }

  // A request from the server. If its id is in the approval-id format,
  // this proxy may issue the same id (now or later), and the client's
  // reply would be consumed here as the form's answer. Give it a
  // distinct id and restore it on the reply.
  if (key !== null && (isMayiElicitId(msg.id) || isForwardId(msg.id))) {
    forwardCounter += 1;
    const rewritten = "mayi-fwd-" + forwardCounter;
    relayedServerRequests.set(idKey(rewritten), msg.id);
    return JSON.stringify({ ...msg, id: rewritten });
  }
  if (msg.method === "notifications/cancelled") {
    const rkey = idKey(msg.params?.requestId);
    for (const [rk, original] of relayedServerRequests) {
      if (idKey(original) === rkey && rkey !== null) {
        return JSON.stringify({ ...msg, params: { ...msg.params, requestId: rk.slice(2) } });
      }
    }
  }
  return line ?? JSON.stringify(msg);
}

// rewritten server-request id key -> original id
const relayedServerRequests = new Map();

function idInFlight(id) {
  const key = idKey(id);
  return key !== null && openCalls.has(key);
}

// notifications/cancelled from the client. Returns true when may-i
// consumed it: the call was still waiting on policy or a person, so the
// server never saw it and must not see the cancel either. The waiting
// ask is denied. A cancel for a call already forwarded is relayed.
function handleClientCancel(msg) {
  if (msg.method !== "notifications/cancelled") return false;
  const key = idKey(msg.params?.requestId);
  const entry = key === null ? undefined : openCalls.get(key);
  if (!entry) return false;
  if (entry.state === "forwarded") {
    // stdio: release the tracking entry now, since the server may stop
    // without replying. Remember the server-side id so a late reply is
    // dropped, and relay the cancel (with the server-side id).
    if (!stdioTracking) return false;
    entry.cancelled = true;
    closeCall(entry);
    const serverId = clientToServer.get(key) ?? entry.id;
    clientToServer.delete(key);
    cancelledForwarded.add(idKey(serverId));
    if (serverId !== entry.id) {
      child.stdin.write(JSON.stringify({ ...msg, params: { ...msg.params, requestId: serverId } }) + "\n");
      return true;
    }
    return false;
  }
  if (entry.state !== "waiting") return false;
  entry.cancelled = true;
  console.error("[ASK] id=" + entry.id + " cancelled by the client while waiting, denying");
  if (entry.abort) entry.abort();
  return true;
}

// Set by runStdio. The HTTP transport answers forwarded calls itself.
let stdioTracking = false;

// Restore a relayed server request id on a client reply or cancel.
function restoreRelayedId(msg) {
  if (msg.method === undefined) {
    const key = idKey(msg.id);
    if (key !== null && relayedServerRequests.has(key) && isForwardId(msg.id)) {
      const original = relayedServerRequests.get(key);
      relayedServerRequests.delete(key);
      return JSON.stringify({ ...msg, id: original });
    }
    return null;
  }
  if (msg.method === "notifications/cancelled" && isForwardId(msg.params?.requestId)) {
    const key = idKey(msg.params.requestId);
    if (relayedServerRequests.has(key)) {
      return JSON.stringify({ ...msg, params: { ...msg.params, requestId: relayedServerRequests.get(key) } });
    }
  }
  return null;
}

// Forward an approved stdio call. If its id is still owed a late reply
// from an earlier cancelled call, send it under a fresh id.
function forwardStdioCall(line, msg, open) {
  if (open) open.state = "forwarded";
  const key = open ? idKey(open.id) : null;
  if (key !== null && (cancelledForwarded.has(key) || isForwardId(open.id))) {
    forwardCounter += 1;
    const serverId = "mayi-fwd-" + forwardCounter;
    serverIds.set(idKey(serverId), { serverId, clientKey: key, entry: open });
    clientToServer.set(key, serverId);
    child.stdin.write(JSON.stringify({ ...msg, id: serverId }) + "\n");
    return;
  }
  child.stdin.write(line + "\n");
}

// Sent with id null: a reply carrying the duplicated id would settle
// the original, still-pending call in the client.
const DUPLICATE_ID = { code: -32600, message: "mayi: request id is already in use by a call that has not finished" };

// may-i's own outstanding requests toward the client -- elicitation/create
// calls it originated itself, as opposed to the client's or server's
// traffic, which it only ever relays. Kept in a separate map from
// anything proxied so the two id spaces can never be confused: a
// tools/call id from the client is never looked up here, and an id in
// here is never mistaken for one of the client's.
//
// Id scheme: every id may-i generates is the string "mayi-elicit-<n>"
// (a monotonic counter), never a bare number. This is collision-safe
// because the client and server each generate their own ids
// independently and may-i never rewrites either -- it only relays them
// verbatim in both directions. The only way a collision could happen is
// if the CLIENT itself ever generated the literal string "mayi-elicit-N"
// as one of its own ids, which no real MCP client does (ids are
// typically small sequential integers or UUIDs). A numeric id range
// (e.g. "use ids above 1e9") was considered and rejected: it's not
// actually safe against a client or server that also picks large
// numbers, and it silently breaks if a peer ever does. A string prefix
// no real peer would independently produce is a stronger guarantee than
// picking a numeric range and hoping nothing else lands in it.
let elicitCounter = 0;
const pendingElicitations = new Map(); // id -> { resolve, sentAt }
// Every approval id this proxy issued (as JSON keys). Ids stay reserved
// after timeout or settle so a late reply is not forwarded. A reply
// with a mayi-elicit id this proxy never issued -- for example an
// approval form from a nested may-i child -- is relayed, not dropped.
const issuedElicitIds = new Set();

function nextElicitId() {
  elicitCounter += 1;
  const id = `mayi-elicit-${elicitCounter}`;
  issuedElicitIds.add(idKey(id));
  return id;
}

// Sends an elicitation/create request toward the client (on stdout, the
// same channel the server's real responses travel on -- from the
// client's perspective, may-i IS the server) and waits for the matching
// reply. The reply arrives back on process.stdin (client -> may-i), same
// as any client request, and is intercepted in handleClientLine before
// it would otherwise be forwarded to the child -- see there. Resolves to
// { outcome, remember } and never rejects. outcome is "approved",
// "denied", "cancelled", "approved(tty-fallback)", or
// "denied(tty-fallback)". remember is true only when the human picked
// session scope (or tty `a`) and grants are enabled. An elicitation
// error or timeout resolves to denied with remember false. A tty
// fallback that throws, times out, or returns anything other than an
// explicit approval resolves to "denied(tty-fallback)" with remember
// false. A fast auto-decline is not itself an approval and cannot
// remember anything -- only the fallback answer can, and only via `a`.
// A failure here can never fail open into an unapproved tools/call
// going through.
//
// callId is the client's tools/call id, used only if a too-fast
// non-accept has to fall back to askHuman. The elicitation's own id
// stays in the mayi-elicit-N space.
function askViaElicitation(callId, name, args, open = null) {
  const id = nextElicitId();
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      pendingElicitations.delete(id);
      console.error(`[ASK] id=${id} elicitation timed out after ${askTimeoutMs}ms, defaulting to deny`);
      resolve({ outcome: "denied", remember: false });
    }, askTimeoutMs);

    // Stamp the send with a monotonic clock at dispatch, before the
    // bytes go out, so the reply's elapsed time can't start late.
    const sentAt = monotonicNow();
    if (open) {
      open.abort = () => {
        const pending = pendingElicitations.get(id);
        if (!pending) return;
        // Tell the client the form request itself is withdrawn, so a
        // client that keeps the form open until cancellation closes it.
        process.stdout.write(JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/cancelled",
          params: { requestId: id, reason: "the tool call was cancelled" },
        }) + "\n");
        pending.resolve({ outcome: "cancelled(client)", remember: false });
      };
      if (open.cancelled) open.abort();
    }
    pendingElicitations.set(id, {
      sentAt,
      resolve(result) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        pendingElicitations.delete(id);
        if (result && result.autoDeclined) {
          console.error("[ASK] elicitation auto-declined by client (likely unsupported), falling back to terminal prompt");
          // askHuman resolves "approved", "approved-remember", or
          // "denied", or rejects if something outside promptOnce throws.
          // Anything other than an explicit approval -- including a
          // throw, a timeout, or no tty -- is a deny. Never allow on an
          // error. Remember only when that approval was an explicit `a`.
          Promise.resolve()
            .then(() => askHuman(callId, name, args, open))
            .then(
              (human) => resolve(outcomeFromHuman(human, { fallback: true })),
              (err) => {
                const detail = err && err.message ? err.message : err;
                console.error(`[ASK] id=${callId} tty fallback failed (${detail}), defaulting to deny`);
                resolve({ outcome: "denied(tty-fallback)", remember: false });
              }
            );
          return;
        }
        const outcome = result && typeof result.outcome === "string" ? result.outcome : "denied";
        // Scope is ignored entirely when grants are disabled, even if a
        // client sends session anyway. The call can still be approved
        // once; it just isn't remembered.
        const remember = !!(result && result.remember && grantsEnabled());
        resolve({ outcome, remember });
      },
    });

    const request = {
      jsonrpc: "2.0",
      id,
      method: "elicitation/create",
      params: {
        mode: "form",
        message: grantsEnabled()
          ? `${formatElicitQuestion(name, args)} You can approve just this call, or remember it for the rest of this may-i session.`
          : formatElicitQuestion(name, args),
        requestedSchema: elicitationSchema(),
      },
    };
    process.stdout.write(JSON.stringify(request) + "\n");
  });
}

// Two questions when grants are on: approve/deny, and whether to
// remember. `once` is the default -- a missing scope does not remember.
// When --grant-ttl is 0 the scope field is left out entirely, so the
// form doesn't offer a choice that would be discarded.
function elicitationSchema() {
  const properties = {
    approve: {
      type: "string",
      enum: ["approve", "deny"],
      title: "Approve this tool call?",
    },
  };
  const required = ["approve"];
  if (grantsEnabled()) {
    properties.scope = {
      type: "string",
      enum: ["once", "session"],
      title: "Remember this approval?",
      description: "once (default): this call only. session: remember this tool and rule until may-i exits or the grant expires.",
      default: "once",
    };
    required.push("scope");
  }
  return { type: "object", properties, required };
}

// True when a decline or cancel arrived too fast to be a person
// answering the prompt. At or over the threshold it's a real decision.
// 0 disables the heuristic entirely.
function isFastAutoDecline(pending) {
  if (!(elicitAutoDeclineMs > 0)) return false;
  const elapsed = monotonicNow() - pending.sentAt;
  return elapsed < elicitAutoDeclineMs;
}

// Handles a reply on process.stdin matching one of may-i's own
// outstanding elicitation ids. Maps the client's response to an outcome:
//   action "accept" + content.approve === "approve" -> "approved"
//      (+ remember when content.scope === "session"; anything else,
//       including a missing scope, is once)
//   action "accept" + content.approve === "deny"     -> "denied"
//   action "decline"                                 -> "denied"
//      (or { autoDeclined } if it arrived under the threshold)
//   action "cancel"                                  -> "cancelled"
//      (or { autoDeclined } if it arrived under the threshold)
//   anything else (malformed, error response, unexpected content) -> "denied"
// Never resolves to "approved" except on an explicit accept+approve --
// every other shape of reply denies, so a malformed or unexpected
// response can't accidentally let a call through. remember is set only
// on that same explicit approval, and only for the exact scope string
// "session". A decline or cancel never remembers, however fast it was
// and whatever else the payload contains. The accept branch is
// intentionally not timed: a fast explicit approval is still an approval.
function handleElicitResponse(msg) {
  const pending = pendingElicitations.get(msg.id);
  if (!pending) return; // not one of ours (shouldn't happen -- caller checks first)

  if (msg.error) {
    pending.resolve({ outcome: "denied", remember: false });
    return;
  }
  const action = msg.result?.action;
  if (action === "cancel") {
    pending.resolve(isFastAutoDecline(pending) ? { autoDeclined: true } : { outcome: "cancelled", remember: false });
  } else if (action === "accept" && msg.result?.content?.approve === "approve") {
    const remember = msg.result.content.scope === "session";
    pending.resolve({ outcome: "approved", remember });
  } else if (action === "decline" && isFastAutoDecline(pending)) {
    pending.resolve({ autoDeclined: true });
  } else {
    // slow decline, or accept with any other content -- both deny, and
    // neither remembers. A scope field on a denial is ignored.
    pending.resolve({ outcome: "denied", remember: false });
  }
}

// Maps a tty answer (already classified) onto the verdict outcome.
// fallback true is the elicitation auto-decline path: any non-approval
// collapses to denied(tty-fallback), matching the pre-grant behavior.
// The direct tty path (no elicitation support) keeps the raw non-approval
// string so a stub that returns "denied" still audits as ask→denied.
// `a` remembers only when grants are enabled; with --grant-ttl 0 the
// classifier never returns approved-remember, and this function would
// drop the flag anyway.
function outcomeFromHuman(human, { fallback }) {
  if (human === "approved" || human === "approved-remember") {
    const outcome = fallback ? "approved(tty-fallback)" : "approved";
    return { outcome, remember: human === "approved-remember" && grantsEnabled() };
  }
  if (fallback) return { outcome: "denied(tty-fallback)", remember: false };
  const outcome = typeof human === "string" && human ? human : "denied";
  return { outcome, remember: false };
}

function formatTtyPrompt(id, name, args) {
  const choices = grantsEnabled()
    ? "y/n/a, a = approve and remember for this session"
    : "y/n";
  const preview = describeArgs(args);
  if (!preview) return `[ASK] id=${id} tool=${name} args=${JSON.stringify(args)}. Approve? (${choices}): `;
  return `[ASK] id=${id} tool=${name}\n${preview.join("\n")}\nApprove? (${choices}): `;
}

function formatElicitQuestion(name, args) {
  const preview = describeArgs(args);
  if (!preview) return `may-i: approve tool call ${name}(${JSON.stringify(args)})?`;
  return `may-i: approve tool call ${name}?\n${preview.join("\n")}\n`;
}

// y approves once. a approves and remembers, and only when grants are
// enabled -- otherwise the letter isn't offered, and it falls through
// to deny like any other non-y answer. n and everything else deny.
// Case and surrounding whitespace don't matter.
function classifyTtyAnswer(answer) {
  const normalized = String(answer ?? "").trim().toLowerCase();
  if (normalized === "y") return "approved";
  if (normalized === "a" && grantsEnabled()) return "approved-remember";
  return "denied";
}

// Opens /dev/tty and asks one y/n/a question (y/n when grants are off),
// then closes it immediately.
// /dev/tty is deliberately NOT held open between prompts: on macOS (and
// most Unixes) it resolves to the same underlying terminal device as
// process.stdin when stdin is a tty. Two independent readers on that
// one device race for every keystroke the OS delivers, and readline
// reliably wins that race -- so a persistent /dev/tty reader silently
// starves process.stdin for the entire life of the process, not just
// during a prompt. Opening lazily, only for the duration of a single
// question, means /dev/tty is only ever in that race for the brief
// window an answer is actually being read.
//
// Not exported directly -- see askHuman below, which serializes calls
// to this so two concurrent tools/call requests needing "ask" can never
// open two /dev/tty readers at once and reintroduce the same race.
//
// Needs BOTH a read stream and a write stream on /dev/tty: readline
// writes the prompt text to `output`, and reads the answer from
// `input`. Without an output, question() has nowhere to put the prompt
// and it's silently never shown, even though the interface is still
// correctly reading answers. Both are opened lazily and closed in
// finish(), same as the read side alone was before -- this doubles the
// fds involved but not the duration either is held open for.
function promptOnce(id, name, args, open = null) {
  // Test hook: same classifier as the real prompt, without opening
  // /dev/tty. An explicit `a` is the only tty answer that remembers.
  if (ttyAnswerOverride !== null && ttyAnswerOverride !== undefined) {
    const answer = typeof ttyAnswerOverride === "function"
      ? ttyAnswerOverride(id, name, args)
      : ttyAnswerOverride;
    return Promise.resolve(classifyTtyAnswer(answer));
  }

  return new Promise((resolve) => {
    let settled = false;
    let aborted = false;
    let ttyIn, ttyOut, rl;
    let inReady = false, outReady = false;
    const reused = heldTty;
    if (reused) {
      ttyIn = reused.ttyIn;
      ttyOut = reused.ttyOut;
      rl = reused.rl;
    }
    if (open) {
      open.abort = () => abortPrompt();
      if (open.cancelled) queueMicrotask(() => abortPrompt());
    }

    function closeTty() {
      if (rl) rl.close();
      if (ttyIn) ttyIn.destroy();
      if (ttyOut) ttyOut.destroy();
      rl = ttyIn = ttyOut = null;
    }

    function finish(outcome) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (open && open.abort === abortPrompt) open.abort = null;
      if (heldTty && heldTty.rl === rl) heldTty = null;
      closeTty();
      resolve(outcome);
    }

    // The client cancelled this call. Stop waiting, but do not close
    // /dev/tty yet: closing a terminal reader while a read is pending
    // makes that read swallow the next line typed, which may be the
    // answer to the next prompt. Keep the reader and hand the next
    // line to the next prompt, or discard it if none is waiting.
    function abortPrompt() {
      if (settled || aborted) return;
      if (!rl) {
        finish("denied");
        return;
      }
      aborted = true;
      settled = true;
      clearTimeout(timer);
      heldTty = { ttyIn, ttyOut, rl, deliver: null };
      const held = heldTty;
      held.onOrphan = () => {
        if (heldTty === held) {
          heldTty = null;
          rl.close();
          ttyIn.destroy();
          ttyOut.destroy();
        }
      };
      resolve("denied");
    }

    function onTtyError(err) {
      if (settled) return;
      console.error(`[ASK] id=${id} tool=${name} args=${JSON.stringify(args)} -- no tty available (${err.message}), defaulting to deny`);
      finish("denied");
    }

    function ask() {
      rl.question(formatTtyPrompt(id, name, args), (answer) => {
        if (aborted) {
          const held = heldTty;
          if (held && held.rl === rl && held.deliver) {
            heldTty = null;
            held.deliver(answer);
          } else if (held && held.rl === rl) {
            // Nobody is waiting for a terminal answer. Drop the line.
            held.onOrphan();
          }
          return;
        }
        finish(classifyTtyAnswer(answer));
      });
    }

    function maybeAsk() {
      if (!inReady || !outReady || settled) return;
      rl = createInterface({ input: ttyIn, output: ttyOut });
      ask();
    }

    timer = setTimeout(() => {
      console.error(`\n[ASK] id=${id} timed out after ${askTimeoutMs}ms, defaulting to deny`);
      finish("denied");
    }, askTimeoutMs);

    if (reused) {
      // Take over the reader left open by a cancelled prompt.
      reused.deliver = (answer) => {
        if (settled) return;
        finish(classifyTtyAnswer(answer));
      };
      ttyOut.write(formatTtyPrompt(id, name, args));
      if (open && open.cancelled) abortPrompt();
      return;
    }

    ttyIn = createReadStream("/dev/tty");
    ttyIn.on("error", onTtyError);
    ttyIn.on("open", () => { inReady = true; maybeAsk(); });

    ttyOut = createWriteStream("/dev/tty");
    ttyOut.on("error", onTtyError);
    ttyOut.on("open", () => { outReady = true; maybeAsk(); });
  });
}

// A terminal reader kept open after its prompt was cancelled, so the
// next prompt can take the next typed line instead of losing it.
let heldTty = null;
let timer;

// Serializes prompts: if a second tools/call needs "ask" while a prompt
// is already pending, its question waits for the current one to finish
// (answered or timed out) before /dev/tty is opened again. This is the
// only thing that queues -- handleClientLine is still fired-and-not-
// awaited per line, so other allow/deny decisions and server traffic
// keep flowing while a prompt (or several, queued) is pending.
let askQueue = Promise.resolve();
function askHuman(id, name, args, open = null) {
  if (askHumanOverride) return askHumanOverride(id, name, args);
  const result = askQueue.then(() => {
    // Cancelled while queued: never open the terminal for it.
    if (open && open.cancelled) return "denied";
    return promptOnce(id, name, args, open);
  });
  askQueue = result.catch(() => {}); // keep the chain alive even if a link ever rejects
  return result;
}

let child = null;

// Parses a raw line from the client. Non-JSON-RPC lines are forwarded
// untouched. Two kinds of lines get special handling before the general
// tools/call check:
//   - `initialize` requests are inspected (not modified) to learn whether
//     the client supports elicitation, then forwarded like anything else.
//   - Replies to may-i's own outstanding elicitation requests are
//     recognized by id, consumed here, and NOT forwarded -- the child
//     server never sent that request and knows nothing about it.
// A tools/call line is checked against policy before forwarding; on
// deny (including an ask that gets refused, cancelled, or times out),
// the line never reaches the server and an error goes back to the
// client on stdout instead. This is async because "ask" waits on a
// human, but the caller (the stdin drain loop) does NOT await it -- so a
// slow human answering one prompt never blocks any other line already
// in flight.
// Policy decision shared by stdio and HTTP. Does not forward and does
// not write the audit line: the caller does, so a later upstream
// failure can record a different verdict than a completed allow.
// Only the exact approval string approves. A page that goes away, an
// answer in a shape may-i does not expect, or a rejection all deny.
async function askViaDashboard(id, name, args, matchedRule, blockedAllow, open = null) {
  console.error(`[ASK] id=${id} tool=${name} waiting on the dashboard: ${dashboard.url}`);
  let result;
  try {
    result = await dashboard.ask(id, name, redactValue(args, secretValues), {
      timeoutMs: askTimeoutMs,
      onPending: open ? (cancel) => { open.abort = cancel; if (open.cancelled) cancel(); } : null,
      canRemember: grantsEnabled() && !blockedAllow,
      rule: matchedRule,
    });
  } catch (err) {
    console.error(`[ASK] id=${id} dashboard failed (${safeErrorText(err)}), defaulting to deny`);
    return { outcome: "denied(dashboard-error)", remember: false };
  }
  const outcome = result && typeof result.outcome === "string" ? result.outcome : "denied(dashboard-error)";
  if (outcome === "denied(dashboard-timeout)") {
    console.error(`[ASK] id=${id} dashboard timed out after ${askTimeoutMs}ms, defaulting to deny`);
  }
  const approved = outcome === "approved(dashboard)";
  return { outcome, remember: approved && result.remember === true && grantsEnabled() };
}

function dashboardRules() {
  return compiledRules.map((rule) => ({ label: ruleLabel(rule), action: rule.action }));
}

async function adjudicateToolCall(id, name, args, open = null) {
  let { action, matchedRule, blockedAllow, rule } = decide(name, args);
  // decide() skips allows after a structural block. If that invariant
  // ever slipped, do not forward: an allow that was blocked is a deny.
  if (blockedAllow && action === "allow") {
    action = "deny";
    matchedRule = `${matchedRule} (blocked-allow)`;
  }
  let decision = action;
  let verdictLabel = action;

  if (action === "ask") {
    // A remembered approval applies only while the rule that matches
    // NOW is still an ask, and only when no allow was structurally
    // blocked. A deny never enters this branch. A grant is not a plain
    // allow: the audit label stays ask→granted(session). Remembering
    // is also skipped when the allow was blocked, so a later compound
    // statement or unresolvable path cannot ride an earlier approval.
    if (!blockedAllow && matchingSessionGrant(name, rule)) {
      decision = "allow";
      verdictLabel = "ask→granted(session)";
    } else {
      // "approved" | "denied" | "cancelled" from elicitation, or
      // "approved" | "denied" from the tty path. A too-fast decline or
      // cancel comes back as "approved(tty-fallback)" or
      // "denied(tty-fallback)" after askHuman runs. Only an explicit
      // approval allows the call; the fallback forms are explicit too,
      // and every error shape stays a deny. remember is a separate
      // flag: the creating call is still an approval, and only later
      // calls log ask→granted(session).
      const { outcome, remember } = dashboard
        ? await askViaDashboard(id, name, args, matchedRule, blockedAllow, open)
        : elicitationSupport.form
          ? await askViaElicitation(id, name, args, open)
          : outcomeFromHuman(await askHuman(id, name, args, open), { fallback: false });
      let approved = outcome === "approved" || outcome === "approved(tty-fallback)" || outcome === "approved(dashboard)";
      // The client withdrew the request while it waited. Even an approval
      // that raced the cancel does not run it.
      if (open && open.cancelled) approved = false;
      decision = approved ? "allow" : "deny";
      verdictLabel = open && open.cancelled ? `ask→cancelled(client)` : `ask→${outcome}`;
      if (approved && remember && !blockedAllow) rememberSessionGrant(name, rule, matchedRule);
    }
  }
  verdictLabel = verdictWithBlockedAllow(verdictLabel, blockedAllow);
  return { decision, verdictLabel, matchedRule };
}

async function handleClientLine(line) {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    // Not JSON. Never forwarded: a lenient server could still read a
    // tools/call out of it (trailing garbage, a byte-order mark).
    if (line.trim() === "") return;
    console.error("mayi: rejecting a line from the client that is not valid JSON");
    process.stdout.write(JSON.stringify(PARSE_ERROR) + "\n");
    return;
  }

  if (Array.isArray(msg)) {
    // A batch is not inspected tool-by-tool. Forwarding it would let a
    // denied or ask tools/call reach the child with no verdict.
    for (const reply of batchErrorReplies(msg)) process.stdout.write(JSON.stringify(reply) + "\n");
    return;
  }
  if (!isJsonRpcObject(msg)) {
    console.error("mayi: ignoring a non-object JSON line from the client");
    return;
  }

  if (msg.method === "initialize") {
    inspectInitialize(msg);
    child.stdin.write(line + "\n");
    return;
  }

  // A response (has an id, no method) addressed to one of may-i's own
  // elicitation requests. Checked before the tools/call branch since
  // these are responses, not requests, and would otherwise just fall
  // through untouched to the child -- which must never see them, since
  // it never sent the matching request and has no id to match it to.
  // Ids stay reserved after timeout or settle, so a late reply cannot
  // be forwarded either.
  if (msg.method === undefined && isMayiElicitId(msg.id) && issuedElicitIds.has(idKey(msg.id))) {
    if (pendingElicitations.has(msg.id)) handleElicitResponse(msg);
    return; // consumed -- not the server's traffic, never forwarded
  }

  if (msg.method === undefined || msg.method === "notifications/cancelled") {
    const restored = restoreRelayedId(msg);
    if (restored !== null) {
      child.stdin.write(restored + "\n");
      return;
    }
  }

  if (handleClientCancel(msg)) return;

  if (msg.method !== "tools/call") {
    child.stdin.write(line + "\n");
    return;
  }

  if (idInFlight(msg.id)) {
    console.error("[DROP] id=" + msg.id + " reused by a second tools/call while the first is still in flight, dropping the second");
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { ...DUPLICATE_ID, message: DUPLICATE_ID.message + " (id " + JSON.stringify(msg.id) + ")" } }) + "\n");
    return;
  }
  const open = openCall(msg.id);

  const { name, arguments: args } = msg.params ?? {};
  console.error(`[INSPECT] id=${msg.id} tool=${name} args=${JSON.stringify(args)}`);

  let { decision, verdictLabel, matchedRule } = await adjudicateToolCall(msg.id, name, args, open);
  if (open) open.abort = null;
  const forward = !(decision === "deny" || (open && open.cancelled));
  if (open && open.cancelled && decision !== "deny" && verdictLabel.indexOf("cancelled(client)") === -1) {
    // Cancelled after the decision but before forwarding.
    verdictLabel = "ask→cancelled(client)";
  }

  console.error(`[VERDICT] id=${msg.id} tool=${name} decision=${verdictLabel}`);
  appendAudit(msg.id, name, verdictLabel, args);

  if (!forward) {
    const errorResponse = {
      jsonrpc: "2.0",
      id: msg.id,
      error: { code: -32602, message: `Blocked by policy: ${matchedRule}` },
    };
    closeCall(open);
    // A notification has no id and gets no response.
    if (msg.id !== undefined && msg.id !== null) process.stdout.write(JSON.stringify(errorResponse) + "\n");
    return; // never forwarded to the server
  }

  forwardStdioCall(line, msg, open);
}

// A flag that takes a value. Missing or looking like another flag is a
// startup error. Returns null when the flag is absent.
function readFlag(argv, flag) {
  const index = argv.indexOf(flag);
  if (index === -1) return null;
  const value = argv[index + 1];
  if (value === undefined || value.startsWith("--")) {
    console.error(`mayi: ${flag} needs a value`);
    process.exit(1);
  }
  return value;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

// --upstream-url, --transport, and --bearer-env. Exits on a bad
// combination. Returns null when the operator asked for a stdio child.
// The child command and a remote URL cannot both be set: there is no
// defined order for two upstreams, and guessing would fail open.
function resolveUpstream(beforeSep, commandArgs) {
  const urlRaw = readFlag(beforeSep, "--upstream-url");
  const transportRaw = readFlag(beforeSep, "--transport");
  const bearerEnv = readFlag(beforeSep, "--bearer-env");
  const wantsRemote = urlRaw !== null || transportRaw !== null || bearerEnv !== null;

  if (!wantsRemote) return null;

  if (urlRaw === null) {
    console.error("mayi: --transport and --bearer-env require --upstream-url");
    process.exit(1);
  }
  if (commandArgs.length > 0) {
    console.error("mayi: --upstream-url cannot be combined with a child command. Use one upstream.");
    process.exit(1);
  }

  let url;
  try {
    url = new URL(urlRaw);
  } catch {
    console.error("mayi: --upstream-url is not a URL");
    process.exit(1);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    console.error("mayi: --upstream-url must be http or https");
    process.exit(1);
  }
  // user:password@ would put a credential in argv and in the CONFIG
  // line. Refuse it. The bearer token comes from the environment.
  if (url.username || url.password) {
    console.error("mayi: --upstream-url must not include a username or password; use --bearer-env");
    process.exit(1);
  }

  const transport = transportRaw === null ? "http" : transportRaw;
  if (transport !== "http" && transport !== "sse") {
    console.error(`mayi: --transport must be http or sse, got ${JSON.stringify(transport)}`);
    process.exit(1);
  }

  let bearerToken = null;
  if (bearerEnv !== null) {
    if (!ENV_NAME.test(bearerEnv)) {
      console.error("mayi: --bearer-env needs an environment variable name");
      process.exit(1);
    }
    const value = process.env[bearerEnv];
    if (typeof value !== "string" || value.length === 0) {
      console.error(`mayi: --bearer-env ${bearerEnv} is unset or empty`);
      process.exit(1);
    }
    bearerToken = value;
  }

  return { url: url.href, transport, bearerEnv, bearerToken };
}

function writeClient(message) {
  process.stdout.write(JSON.stringify(message) + "\n");
}

function safeErrorText(err) {
  const message = err && err.message ? err.message : String(err);
  return redactString(message, secretValues);
}

const SDK_MISSING_MESSAGE = "HTTP transport requires @modelcontextprotocol/sdk. Install it with npm install @modelcontextprotocol/sdk.";

// True only when the missing module is the SDK itself. A different
// missing package imported from inside the SDK (zod, for example) also
// has @modelcontextprotocol/sdk in the path, and that must not take
// this exit. Node quotes the missing specifier: the path form does not.
function isMissingSdk(err) {
  const seen = new Set();
  let current = err;
  while (current && typeof current === "object" && !seen.has(current)) {
    seen.add(current);
    if (
      current.code === "ERR_MODULE_NOT_FOUND" &&
      typeof current.message === "string" &&
      /['"]@modelcontextprotocol\/sdk['"/]/.test(current.message)
    ) {
      return true;
    }
    current = current.cause;
  }
  return false;
}

// upstream.mjs imports the SDK statically, and the protocol constants
// come from a second import of @modelcontextprotocol/sdk/types.js.
// Both run here, before any client line is read and before the
// upstream connection. A missing SDK exits with one line and no stack.
// Any other import error is thrown so the caller still fails closed
// on the existing path, without the install hint and without an allow.
async function loadHttpTransport() {
  try {
    const upstreamMod = await import("./upstream.mjs");
    const typesMod = await import("@modelcontextprotocol/sdk/types.js");
    return {
      openUpstream: upstreamMod.openUpstream,
      SUPPORTED_PROTOCOL_VERSIONS: typesMod.SUPPORTED_PROTOCOL_VERSIONS,
      DEFAULT_NEGOTIATED_PROTOCOL_VERSION: typesMod.DEFAULT_NEGOTIATED_PROTOCOL_VERSION,
    };
  } catch (err) {
    if (isMissingSdk(err)) {
      console.error(SDK_MISSING_MESSAGE);
      process.exit(1);
    }
    throw err;
  }
}

// HTTP/SSE mode. loadHttpTransport has already run, before this
// function and before any client line is read. If the connection
// fails, the process exits non-zero and no tools/call is answered
// with a result. Policy is the same function as stdio. A tools/call
// that policy allows is forwarded with client.callTool; if the
// upstream drops, the client gets a JSON-RPC error and the audit
// label is allow(upstream-error) or ask→approved(upstream-error),
// never a bare allow.
async function runUpstream(upstream, http) {
  if (upstream.bearerToken) secretValues = [upstream.bearerToken];

  console.error(`[CONFIG] upstream: ${upstream.transport} ${upstream.url}`);
  console.error(`[CONFIG] upstream auth: ${upstream.bearerEnv ? `bearer from env ${upstream.bearerEnv}` : "none"}`);

  let session;
  try {
    session = await http.openUpstream({
      url: upstream.url,
      transport: upstream.transport,
      bearerToken: upstream.bearerToken,
    });
  } catch (err) {
    console.error(`mayi: upstream unreachable (${safeErrorText(err)})`);
    process.exit(1);
  }

  const { SUPPORTED_PROTOCOL_VERSIONS, DEFAULT_NEGOTIATED_PROTOCOL_VERSION } = http;

  function protocolVersionFor(requested) {
    if (typeof requested === "string" && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)) return requested;
    return DEFAULT_NEGOTIATED_PROTOCOL_VERSION;
  }

  console.error("[CONFIG] upstream: connected");

  async function handleUpstreamLine(line) {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      // No byte pipe to forward on. A non-JSON line cannot be allowed.
      console.error("mayi: ignoring a non-JSON line from the client");
      return;
    }

    if (Array.isArray(msg)) {
      for (const reply of batchErrorReplies(msg)) writeClient(reply);
      return;
    }
    if (!isJsonRpcObject(msg)) {
      console.error("mayi: ignoring a non-object JSON line from the client");
      return;
    }

    if (msg.method === "initialize") {
      inspectInitialize(msg);
      writeClient({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          protocolVersion: protocolVersionFor(msg.params?.protocolVersion),
          capabilities: session.capabilities,
          serverInfo: session.serverVersion,
        },
      });
      return;
    }

    if (msg.method === undefined && isMayiElicitId(msg.id)) {
      if (pendingElicitations.has(msg.id)) handleElicitResponse(msg);
      return;
    }

    if (handleClientCancel(msg)) return;

    // Notifications have no result. Do not answer them with a success.
    if (msg.id === undefined || msg.id === null) return;

    if (msg.method === "tools/list" || msg.method === "ping") {
      try {
        const result = msg.method === "ping" ? await session.ping() : await session.listTools();
        writeClient({ jsonrpc: "2.0", id: msg.id, result });
      } catch (err) {
        writeClient({
          jsonrpc: "2.0",
          id: msg.id,
          error: { code: -32000, message: `Upstream error: ${safeErrorText(err)}` },
        });
      }
      return;
    }

    if (msg.method !== "tools/call") {
      writeClient({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32601, message: `mayi: method not proxied over this transport: ${msg.method}` },
      });
      return;
    }

    if (idInFlight(msg.id)) {
      console.error("[DROP] id=" + msg.id + " reused by a second tools/call while the first is still in flight, dropping the second");
      writeClient({ jsonrpc: "2.0", id: null, error: { ...DUPLICATE_ID, message: DUPLICATE_ID.message + " (id " + JSON.stringify(msg.id) + ")" } });
      return;
    }
    const open = openCall(msg.id);

    const { name, arguments: args } = msg.params ?? {};
    console.error(`[INSPECT] id=${msg.id} tool=${name} args=${redactString(JSON.stringify(args), secretValues)}`);

    let { decision, verdictLabel, matchedRule } = await adjudicateToolCall(msg.id, name, args, open);
    if (open) open.abort = null;
    if (decision === "deny" || (open && open.cancelled)) {
      console.error(`[VERDICT] id=${msg.id} tool=${name} decision=${verdictLabel}`);
      appendAudit(msg.id, name, verdictLabel, args);
      closeCall(open);
      writeClient({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32602, message: `Blocked by policy: ${matchedRule}` },
      });
      return;
    }

    if (open) open.state = "forwarded";
    try {
      const result = await session.callTool(name, args ?? {});
      console.error(`[VERDICT] id=${msg.id} tool=${name} decision=${verdictLabel}`);
      appendAudit(msg.id, name, verdictLabel, args);
      closeCall(open);
      writeClient({ jsonrpc: "2.0", id: msg.id, result });
    } catch (err) {
      // Policy said allow (or a human approved) but the upstream did
      // not return a result. That is not an allow.
      const label = annotateVerdict(verdictLabel, "upstream-error");
      console.error(`[VERDICT] id=${msg.id} tool=${name} decision=${label}`);
      closeCall(open);
      appendAudit(msg.id, name, label, args);
      writeClient({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32000, message: `Upstream error: ${safeErrorText(err)}` },
      });
    }
  }

  let stdinBuffer = "";
  process.stdin.on("data", (chunk) => {
    stdinBuffer += chunk.toString();
    let newlineIndex;
    while ((newlineIndex = stdinBuffer.indexOf("\n")) !== -1) {
      const line = stdinBuffer.slice(0, newlineIndex);
      stdinBuffer = stdinBuffer.slice(newlineIndex + 1);
      handleUpstreamLine(line);
    }
  });
  process.stdin.on("end", () => {
    session.close().finally(() => process.exit(0));
  });

  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(sig, () => {
      session.close().finally(() => process.exit(0));
    });
  }
}

const VALUE_FLAGS = ["--dashboard-port", "--rules", "--policy", "--audit", "--elicit-autodecline-ms", "--grant-ttl", "--upstream-url", "--transport", "--bearer-env"];
const SWITCH_FLAGS = ["--dashboard", "--dashboard-no-open", "--audit-include-args", "--no-watch", "--help", "-h", "--version", "-v"];

function readVersion() {
  const manifest = join(dirname(fileURLToPath(import.meta.url)), "package.json");
  return JSON.parse(readFileSync(manifest, "utf8")).version;
}

function editDistance(a, b) {
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) {
      next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    row = next;
  }
  return row[b.length];
}

// A mistyped option used to be ignored. `--polcy strict.yaml` started
// may-i on ./policy.yaml or the built-in default with no word about
// it, which can be a looser policy than the one that was asked for.
// Anything may-i does not recognize before "--" now stops startup.
function rejectUnknownOptions(argv) {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (VALUE_FLAGS.includes(arg)) {
      i++;
      continue;
    }
    if (SWITCH_FLAGS.includes(arg)) continue;
    if (!arg.startsWith("-")) {
      console.error(`mayi: unexpected argument ${JSON.stringify(arg)}. The server command goes after "--".`);
      process.exit(1);
    }
    const name = arg.split("=")[0];
    if (name !== arg && VALUE_FLAGS.includes(name)) {
      console.error(`mayi: write ${name} and its value as two arguments: ${name} ${arg.slice(name.length + 1)}`);
      process.exit(1);
    }
    const nearest = [...VALUE_FLAGS, ...SWITCH_FLAGS]
      .map((flag) => ({ flag, distance: editDistance(name, flag) }))
      .sort((x, y) => x.distance - y.distance)[0];
    const hint = nearest.distance <= 2 ? ` Did you mean ${nearest.flag}?` : "";
    console.error(`mayi: unknown option ${JSON.stringify(arg)}.${hint} Run mayi --help for the list.`);
    process.exit(1);
  }
}

// Wires stdio, spawns the real server, and stays alive. Not run when
// this file is imported by the test suite -- see isDirectRun() below.
async function main() {
  const sepIndex = process.argv.indexOf("--");
  const beforeSep = sepIndex === -1 ? process.argv.slice(2) : process.argv.slice(2, sepIndex);
  const commandArgs = sepIndex === -1 ? [] : process.argv.slice(sepIndex + 1);
  // Only may-i's own options. A --help after "--" belongs to the server.
  if (beforeSep.includes("--help") || beforeSep.includes("-h")) {
    console.log(HELP_TEXT);
    process.exit(0);
  }
  if (beforeSep.includes("--version") || beforeSep.includes("-v")) {
    console.log(readVersion());
    process.exit(0);
  }
  rejectUnknownOptions(beforeSep);
  const upstream = resolveUpstream(beforeSep, commandArgs);
  if (!upstream && (sepIndex === -1 || commandArgs.length === 0)) {
    console.error("mayi: no server command given -- everything after \"--\" is the command to run.");
    console.error();
    console.error(HELP_TEXT);
    process.exit(1);
  }
  // HTTP only, before policy logs and before stdin is read. Stdio
  // skips this and never resolves the SDK. A missing SDK exits inside
  // the loader with one line. Any other import error rejects, and the
  // handler at the bottom prints it without a stack. No call is answered.
  let http = null;
  if (upstream) http = await loadHttpTransport();
  const policyFlagIndex = beforeSep.indexOf("--policy");
  const explicitPolicyPath = policyFlagIndex === -1 ? null : beforeSep[policyFlagIndex + 1];
  const auditFlagIndex = beforeSep.indexOf("--audit");
  auditPath = auditFlagIndex === -1 ? "audit.jsonl" : beforeSep[auditFlagIndex + 1];
  auditIncludeArgs = beforeSep.includes("--audit-include-args");
  const elicitFlagIndex = beforeSep.indexOf("--elicit-autodecline-ms");
  if (elicitFlagIndex !== -1) {
    elicitAutoDeclineMs = parseNonNegativeInt(beforeSep[elicitFlagIndex + 1], "--elicit-autodecline-ms");
  }
  const grantFlagIndex = beforeSep.indexOf("--grant-ttl");
  if (grantFlagIndex !== -1) {
    grantTtlSeconds = parseNonNegativeInt(beforeSep[grantFlagIndex + 1], "--grant-ttl");
  }
  sessionGrants.clear();
  const rulesFlagIndex = beforeSep.indexOf("--rules");
  const packName = rulesFlagIndex === -1 ? null : beforeSep[rulesFlagIndex + 1];
  if (rulesFlagIndex !== -1 && (packName === undefined || packName.startsWith("--"))) {
    console.error("mayi: --rules needs a pack name");
    process.exit(1);
  }
  const [command, ...args] = commandArgs;

  // Pack rules are always first when --rules is set, then --policy.
  // First match wins, so a pack deny or ask cannot be relaxed by a
  // later allow. --rules without --policy does not also read
  // ./policy.yaml: that file is only the fallback when neither flag
  // is present. An unknown pack exits in loadPack before the server
  // is spawned.
  const packLocated = [];
  const sources = [];
  if (packName !== null) {
    const pack = loadPack(packName);
    packLocated.push(...locateRules(pack.policy.rules, `rules pack ${packName}`));
    sources.push(`rules pack ${packName} (${pack.path})`);
  }
  let policyFile = null;
  if (explicitPolicyPath) {
    if (!existsSync(explicitPolicyPath)) {
      console.error(`mayi: policy file not found: ${explicitPolicyPath}`);
      process.exit(1);
    }
    policyFile = explicitPolicyPath;
  } else if (packName === null && existsSync("policy.yaml")) {
    policyFile = "policy.yaml";
  }
  // Reads the policy file again and compiles pack + file as one list.
  // Throws without touching the rules in use, so a reload that fails
  // leaves the previous policy in place.
  const applyPolicy = () => {
    const located = [...packLocated];
    if (policyFile !== null) {
      located.push(...locateRules(readPolicyFile(policyFile).rules, policyFile));
    } else if (packName === null) {
      located.push(...locateRules(BUILTIN_DEFAULT_POLICY.rules, "built-in default"));
    }
    compileRules(located);
    policy = { rules: located.map((entry) => entry.rule) };
    return located.length;
  };
  if (policyFile !== null) sources.push(policyFile);
  else if (packName === null) sources.push("built-in default (reads allowed, everything else asks)");
  const policySource = sources.join(", then ");
  const printPolicyError = (err, prefix) => {
    const text = err && err.message ? String(err.message) : String(err);
    for (const line of text.split("\n")) {
      if (line.length > 0) console.error(`${prefix}${line}`);
    }
  };
  let ruleCount;
  try {
    ruleCount = applyPolicy();
  } catch (err) {
    printPolicyError(err, "mayi: ");
    process.exit(1);
  }

  console.error(`[CONFIG] policy: ${policySource}`);
  const watching = policyFile !== null && !beforeSep.includes("--no-watch");
  console.error(`[CONFIG] policy loaded: ${ruleCount} ${ruleCount === 1 ? "rule" : "rules"} at ${new Date().toISOString()}, ${
    watching ? `reloads when ${policyFile} changes` : policyFile !== null ? "not reloaded until restart (--no-watch)" : "no policy file to watch"
  }`);
  if (watching) {
    // Polling, not fs.watch: editors save by writing a new file over
    // the old one, which a watch on the original inode stops seeing.
    const watcher = watchFile(policyFile, { interval: 500 }, (now, before) => {
      // ctime too: a chmod that makes the file readable again changes
      // nothing else.
      if (now.mtimeMs === before.mtimeMs && now.ctimeMs === before.ctimeMs && now.size === before.size && now.ino === before.ino) return;
      try {
        const count = applyPolicy();
        // A grant is keyed on the rule's position and content. Editing
        // a rule and then putting it back would bring an old approval
        // back with it, so a reload ends every session grant.
        sessionGrants.clear();
        if (dashboard) dashboard.rulesChanged();
        console.error(`[CONFIG] policy reloaded: ${count} ${count === 1 ? "rule" : "rules"} from ${policySource} at ${new Date().toISOString()}`);
      } catch (err) {
        printPolicyError(err, "[CONFIG] policy reload failed, still using the previous rules: ");
      }
    });
    watcher.unref();
  }
  console.error(`[CONFIG] audit mode: ${auditIncludeArgs ? "decisions + args" : "decisions only"}`);
  console.error(`[CONFIG] elicit auto-decline: ${elicitAutoDeclineMs === 0 ? "off" : elicitAutoDeclineMs + "ms"}`);
  console.error(`[CONFIG] session grants: ${grantsEnabled() ? grantTtlSeconds + "s" : "off"}`);

  const dashboardPortRaw = readFlag(beforeSep, "--dashboard-port");
  const wantsDashboard = beforeSep.includes("--dashboard");
  if (!wantsDashboard && (dashboardPortRaw !== null || beforeSep.includes("--dashboard-no-open"))) {
    console.error("mayi: --dashboard-port and --dashboard-no-open require --dashboard");
    process.exit(1);
  }
  if (wantsDashboard) {
    const port = dashboardPortRaw === null ? null : parseNonNegativeInt(dashboardPortRaw, "--dashboard-port");
    if (port !== null && port > 65535) {
      console.error(`mayi: --dashboard-port must be 0-65535, got ${port}`);
      process.exit(1);
    }
    // Started before the server is spawned or the upstream is dialed:
    // if the page cannot be served, no call is ever left waiting on it.
    try {
      dashboard = await startDashboard({
        port,
        getRules: dashboardRules,
        info: { target: upstream ? new URL(upstream.url).origin : commandArgs.join(" "), audit: auditPath, version: readVersion() },
        ...(beforeSep.includes("--dashboard-no-open") ? { open: null } : {}),
      });
    } catch (err) {
      console.error(`mayi: could not start the dashboard: ${err && err.code === "EADDRINUSE" ? `port ${port} is in use` : safeErrorText(err)}`);
      process.exit(1);
    }
    console.error(`[CONFIG] dashboard start: ${dashboard.startUrl}`);
    console.error(`[CONFIG] dashboard: ${dashboard.url}`);
    console.error("[CONFIG] dashboard: if no tab opened, open the start page and paste the token from the dashboard link. Every ask waits there. Anyone with the full link can approve calls; it works only on this machine.");
  }

  if (upstream) {
    await runUpstream(upstream, http);
    return;
  }

  child = spawn(command, args, { stdio: ["pipe", "pipe", "inherit"] });
  stdioTracking = true;

  // stdin -> child.stdin, buffered and split on newlines. Every line is
  // still forwarded verbatim UNLESS it's a tools/call request that policy
  // denies -- that's the one case where the raw `line` is deliberately not
  // written to child.stdin. Buffering/splitting logic is unchanged from
  // the pure-passthrough version: preserves line boundaries regardless of
  // how bytes were chunked on the way in.
  let stdinBuffer = "";
  process.stdin.on("data", (chunk) => {
    stdinBuffer += chunk.toString();
    let newlineIndex;
    while ((newlineIndex = stdinBuffer.indexOf("\n")) !== -1) {
      const line = stdinBuffer.slice(0, newlineIndex);
      stdinBuffer = stdinBuffer.slice(newlineIndex + 1);
      handleClientLine(line);
    }
  });
  process.stdin.on("end", () => child.stdin.end());

  // child.stdout -> stdout, same buffering treatment in the other direction.
  let stdoutBuffer = "";
  child.stdout.on("data", (chunk) => {
    stdoutBuffer += chunk.toString();
    let newlineIndex;
    while ((newlineIndex = stdoutBuffer.indexOf("\n")) !== -1) {
      const line = stdoutBuffer.slice(0, newlineIndex);
      stdoutBuffer = stdoutBuffer.slice(newlineIndex + 1);
      const relayed = relayServerLine(line);
      if (relayed !== null) process.stdout.write(relayed + "\n");
    }
  });

  // child.stderr is already wired straight through via stdio: "inherit"
  // above -- no buffering needed, it's not part of the framed protocol.

  // If the child dies, we die the same way, so the client sees the same
  // failure mode as if it had spawned the real server itself.
  child.on("exit", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
    } else {
      process.exit(code ?? 0);
    }
  });

  child.on("error", (err) => {
    console.error(`mayi: failed to start child process: ${err.message}`);
    process.exit(1);
  });

  // If may-i itself is killed, kill the child too -- no orphaned processes.
  // Registering a signal listener at all disables Node's default behavior
  // of exiting on that signal, so this handler must exit explicitly --
  // otherwise may-i hangs forever after Ctrl+C, waiting on nothing.
  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(sig, () => {
      child.kill(sig);
      process.exit(0);
    });
  }
}

// In-process harness for test-elicit-fallback.mjs. The CLI never calls
// this. askHuman is stubbed here so tests don't open /dev/tty.
export function configureForTest({
  rules,
  rulePlaces = null,
  auditFile,
  includeArgs = false,
  autoDeclineMs = 750,
  grantTtlSeconds: grantTtl = DEFAULT_GRANT_TTL_SECONDS,
  childStdin,
  askHuman: askHumanFn = null,
  ttyAnswer = null,
  now = null,
  resetGrants = true,
  dashboard: dashboardForTest = null,
  askTimeoutMs: askTimeout = DEFAULT_ASK_TIMEOUT_MS,
}) {
  dashboard = dashboardForTest;
  askTimeoutMs = askTimeout;
  openCalls.clear();
  policy = { rules };
  const places = Array.isArray(rulePlaces) ? rulePlaces : [];
  compileRules(rules.map((rule, index) => ({
    rule,
    label: places[index] ? places[index].label : "policy",
    number: places[index] ? places[index].number : index + 1,
  })));
  auditPath = auditFile;
  auditIncludeArgs = includeArgs;
  elicitAutoDeclineMs = autoDeclineMs;
  grantTtlSeconds = grantTtl;
  elicitationSupport = { form: false, url: false };
  pendingElicitations.clear();
  elicitCounter = 0;
  issuedElicitIds.clear();
  cancelledForwarded.clear();
  serverIds.clear();
  clientToServer.clear();
  relayedServerRequests.clear();
  askQueue = Promise.resolve();
  askHumanOverride = askHumanFn;
  ttyAnswerOverride = ttyAnswer;
  clockOverride = now;
  if (resetGrants) sessionGrants.clear();
  child = { stdin: childStdin };
}

// True when this file is the process entry point, including when the
// npm bin is a symlink to it. Both sides are realpath'd so a symlink
// still starts the proxy. On any uncertainty, start -- a silent no-op
// would look like a hung client. Importing from the test script does
// not match, so the suite can call handleClientLine without spawning.
function isDirectRun() {
  const entry = process.argv[1];
  if (!entry) return true;
  try {
    const entryUrl = pathToFileURL(realpathSync(entry)).href;
    const selfUrl = pathToFileURL(realpathSync(fileURLToPath(import.meta.url))).href;
    return entryUrl === selfUrl;
  } catch {
    return true;
  }
}

export { handleClientLine, formatTtyPrompt, classifyTtyAnswer };

if (isDirectRun()) {
  main().catch((err) => {
    console.error(`mayi: ${safeErrorText(err)}`);
    process.exit(1);
  });
}
