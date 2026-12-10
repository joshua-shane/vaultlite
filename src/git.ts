/**
 * Thin git helpers. Everything degrades to null/false when git is absent —
 * vaultlite must never crash because a machine lacks git, and tests run
 * without touching any repository (no git calls in unit tests).
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

function git(args: string[], cwd: string): string | null {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 32 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

export function gitRoot(cwd = process.cwd()): string | null {
  const out = git(["rev-parse", "--show-toplevel"], cwd);
  return out ? path.normalize(out.trim()) : null;
}

/**
 * Windows-safe containment: resolve realpaths of the nearest existing
 * ancestor (the same dir may exist as `Joshua Shane` and `JOSHUA~1` short
 * forms), compare case-insensitively on win32.
 */
export function isInside(child: string, parent: string): boolean {
  const cmp = (s: string) => (process.platform === "win32" ? s.toLowerCase() : s);
  const rel = path.relative(cmp(deepRealpath(parent)), cmp(deepRealpath(child)));
  return rel !== "" && !path.isAbsolute(rel) && !rel.split(path.sep).includes("..");
}

function realPathOne(cur: string): string {
  // .native uses the OS resolver, which on Windows also expands 8.3 short
  // names (`JOSHUA~1` -> `Joshua Shane`) — the plain version does not, and
  // git reports long paths. Fall back if native is unavailable.
  try {
    return fs.realpathSync.native(cur);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ERR_FS_REALPATH_NATIVE_UNSUPPORTED") {
      return fs.realpathSync(cur);
    }
    throw err;
  }
}

function deepRealpath(p: string): string {
  const abs = path.resolve(p);
  const missing: string[] = [];
  let cur = abs;
  for (let i = 0; i < 12; i++) {
    try {
      const real = realPathOne(cur);
      return missing.length ? path.join(real, ...missing.reverse()) : real;
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return path.normalize(abs);
      missing.push(path.basename(cur));
      cur = parent;
    }
  }
  return path.normalize(abs);
}

/** null when not in a repo; otherwise whether git ignores `file`. */
export function isIgnored(file: string, cwd = process.cwd()): boolean | null {
  if (gitRoot(cwd) === null) return null;
  const out = git(["check-ignore", "-q", file], cwd);
  return out !== null; // exit 0 => ignored; exit 1 => not ignored; else null
}

export function isTracked(file: string, cwd = process.cwd()): boolean {
  if (gitRoot(cwd) === null) return false;
  const out = git(["ls-files", "--error-unmatch", file], cwd);
  return out !== null;
}

/** Names of files staged for commit (added/copied/modified). */
export function stagedFiles(cwd = process.cwd()): string[] | null {
  const out = git(["diff", "--cached", "--name-only", "--diff-filter=ACM"], cwd);
  if (out === null) return null;
  return out.split(/\r?\n/).filter((l) => l.length > 0);
}

/** Content of a file AS STAGED (index blob), not as it sits on disk. */
export function stagedContent(relPath: string, cwd = process.cwd()): string | null {
  const out = git(["show", `:${relPath}`], cwd);
  if (out === null) return null;
  return out;
}

export function sameFile(a: string, b: string): boolean {
  return deepRealpath(a) === deepRealpath(b) ||
    deepRealpath(a).toLowerCase() === deepRealpath(b).toLowerCase();
}
