// What a human sees when may-i asks. A raw argument dump makes every
// approval a wall of escaped JSON, so edits are shown as a line diff
// and large text payloads as a size plus the first lines. Nothing is
// hidden: every argument is either printed in full or replaced by a
// summary that names the argument and says how much was left out.

const MAX_DIFF_LINES = 12; // per side, per edit
const MAX_EDITS = 4;
const MAX_HEAD_LINES = 6;
const MAX_LINE_CHARS = 160;
const SUMMARIZE_OVER_CHARS = 120;

const EDIT_PAIRS = [
  ["old_string", "new_string"],
  ["old_str", "new_str"],
  ["oldText", "newText"],
  ["old_text", "new_text"],
];

// Arguments come from the agent. A raw escape sequence could repaint
// the terminal and rewrite the question, so control characters are
// shown escaped, the way JSON.stringify would show them.
function visible(text) {
  let out = "";
  for (const ch of text) {
    const code = ch.codePointAt(0);
    if (ch === "\t") out += "\\t";
    else if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029 || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069)) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else out += ch;
  }
  return out;
}

function clip(line) {
  const chars = Array.from(line);
  if (chars.length <= MAX_LINE_CHARS) return visible(line);
  return `${visible(chars.slice(0, MAX_LINE_CHARS).join(""))} … (+${chars.length - MAX_LINE_CHARS} chars)`;
}

function splitLines(text) {
  const lines = text.split(/\r\n|\n|\r/);
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function sizeOf(text) {
  const bytes = Buffer.byteLength(text, "utf8");
  const lines = splitLines(text).length;
  const size = bytes < 1024 ? `${bytes} B` : bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} kB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${lines} ${lines === 1 ? "line" : "lines"}, ${size}`;
}

function pushSide(out, sign, lines) {
  for (const line of lines.slice(0, MAX_DIFF_LINES)) out.push(`    ${sign} ${clip(line)}`);
  if (lines.length > MAX_DIFF_LINES) out.push(`    ${sign} … ${lines.length - MAX_DIFF_LINES} more lines not shown`);
}

// Lines shared at the start and end are dropped, and what is left is
// shown as removed then added. Not a minimal diff, but it never
// claims a line is unchanged when it isn't.
function diffLines(oldText, newText) {
  const a = splitLines(oldText);
  const b = splitLines(newText);
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const out = [];
  if (head + tail > 0) out.push(`      (${head + tail} unchanged ${head + tail === 1 ? "line" : "lines"} around it)`);
  pushSide(out, "-", a.slice(head, a.length - tail));
  pushSide(out, "+", b.slice(head, b.length - tail));
  if (out.length === 0 || (head + tail > 0 && out.length === 1)) out.push("      (old and new text are identical)");
  return out;
}

function editPair(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  for (const [oldKey, newKey] of EDIT_PAIRS) {
    if (typeof value[oldKey] === "string" && typeof value[newKey] === "string") return [oldKey, newKey];
  }
  return null;
}

// Returns the lines of a readable preview, or null when the arguments
// are small enough that the plain JSON dump is already the best view.
export function describeArgs(args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return null;
  const rest = { ...args };
  const lines = [];

  const top = editPair(args);
  if (top) {
    lines.push(`  edit: -${sizeOf(args[top[0]])}  +${sizeOf(args[top[1]])}`);
    lines.push(...diffLines(args[top[0]], args[top[1]]));
    delete rest[top[0]];
    delete rest[top[1]];
  }

  for (const [key, value] of Object.entries(args)) {
    if (!Array.isArray(value) || value.length === 0) continue;
    const pairs = value.map(editPair);
    if (pairs.some((pair) => pair === null)) continue;
    // Extra fields on an edit (a replace-all switch, say) change what
    // it does, so an edit list that has any is left as plain JSON.
    if (value.some((edit) => Object.keys(edit).length !== 2)) continue;
    value.slice(0, MAX_EDITS).forEach((edit, index) => {
      const [oldKey, newKey] = pairs[index];
      lines.push(`  ${key}[${index + 1} of ${value.length}]: -${sizeOf(edit[oldKey])}  +${sizeOf(edit[newKey])}`);
      lines.push(...diffLines(edit[oldKey], edit[newKey]));
    });
    if (value.length > MAX_EDITS) lines.push(`  … ${value.length - MAX_EDITS} more ${key} not shown`);
    delete rest[key];
  }

  for (const [key, value] of Object.entries(rest)) {
    if (typeof value !== "string") continue;
    if (value.length <= SUMMARIZE_OVER_CHARS && !/[\r\n]/.test(value)) continue;
    const textLines = splitLines(value);
    lines.push(`  ${key}: ${sizeOf(value)}`);
    for (const line of textLines.slice(0, MAX_HEAD_LINES)) lines.push(`    | ${clip(line)}`);
    if (textLines.length > MAX_HEAD_LINES) lines.push(`    | … ${textLines.length - MAX_HEAD_LINES} more lines not shown`);
    delete rest[key];
  }

  if (lines.length === 0) return null;
  const head = Object.keys(rest).length > 0 ? [`  args: ${JSON.stringify(rest)}`] : [];
  return [...head, ...lines];
}
