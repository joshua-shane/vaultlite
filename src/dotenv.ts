/**
 * Minimal .env parser for `import`. Supports:
 *   # comments, blank lines, optional `export ` prefix, KEY=VALUE with
 *   single/double quotes (double quotes expand \n and \t), unquoted values,
 *   inline comments after unquoted values only.
 * Deliberately tiny and strict: a line that is not parseable is an error with
 * its line number — silent skips are how half a secrets file goes missing.
 */
import { UsageError } from "./errors.js";
import { KEY_PATTERN } from "./vault.js";

export interface EnvEntry {
  key: string;
  value: string;
}

export function parseEnvFile(text: string, source = "<input>"): EnvEntry[] {
  const out: EnvEntry[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/.exec(line);
    if (!m) {
      throw new UsageError(`${source}:${i + 1}: not a KEY=VALUE line: ${JSON.stringify(line.slice(0, 40))}`);
    }
    const key = m[1];
    if (!KEY_PATTERN.test(key)) {
      throw new UsageError(`${source}:${i + 1}: invalid key ${JSON.stringify(key)}`);
    }
    let rest = m[2].trim();
    let value: string;
    try {
      if (rest.startsWith('"')) {
        const end = findClosing(rest, 0, '"');
        value = unescapeDouble(rest.slice(1, end));
        rest = rest.slice(end + 1).trim();
      } else if (rest.startsWith("'")) {
        const end = findClosing(rest, 0, "'");
        value = rest.slice(1, end);
        rest = rest.slice(end + 1).trim();
      } else {
        const hash = rest.indexOf(" #");
        if (hash !== -1) rest = rest.slice(0, hash);
        value = rest.trim();
        rest = "";
      }
    } catch {
      throw new UsageError(`${source}:${i + 1}: unterminated quote for ${key}`);
    }
    if (rest !== "" && !rest.startsWith("#")) {
      throw new UsageError(`${source}:${i + 1}: trailing garbage after value for ${key}`);
    }
    out.push({ key, value });
  }
  return out;
}

function findClosing(s: string, openIdx: number, q: string): number {
  for (let i = openIdx + 1; i < s.length; i++) {
    if (s[i] === "\\" && q === '"' && i + 1 < s.length) {
      i++;
      continue;
    }
    if (s[i] === q) return i;
  }
  throw new Error("unterminated quote");
}

const DOUBLE_ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r", '"': '"', "\\": "\\" };

/**
 * One left-to-right pass. Replacing `\n` before `\\` lets the second backslash
 * of `\\n` pair with the `n` and invent a newline, so a path like
 * `C:\\new_folder` silently became `C:\` + LF + `ew_folder`.
 */
function unescapeDouble(v: string): string {
  return v.replace(/\\(.)/g, (_, c: string) => DOUBLE_ESCAPES[c] ?? "\\" + c);
}
