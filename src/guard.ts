/**
 * `guard` / `pre-commit`: the writer-side tripwire.
 *
 * Checks the staged set for exactly three ways a secret leaves the vault by
 * accident:
 *   1. the vault file itself (or a sibling temp/backup of it) got staged;
 *   2. a plaintext-secrets BYNAME file (.env, secrets.json, *.key ...) got
 *      staged;
 *   3. staged content contains a credential shape from secretrules.ts.
 *
 * Content that cannot be read at all — an index blob past `git show`'s buffer
 * limit — is a separate fourth case: reported, never treated as clean, because a
 * passing guard has to mean the staged set was actually looked at.
 *
 * It reads the INDEX (git show :path), so what gets checked is what would be
 * committed, not what happens to sit on disk. Findings carry redacted
 * snippets only.
 *
 * NOT a whole-tree scanner — see README "How it compares".
 */
import fs from "node:fs";
import path from "node:path";
import { scanContent } from "./secretrules.js";
import type { GuardFinding } from "./secretrules.js";
import { isInside, sameFile, stagedContent, stagedFiles } from "./git.js";

const BYNAME_PATTERNS: Array<{ re: RegExp; why: string; exempt?: RegExp }> = [
  {
    re: /(^|[\\/])\.env(\.|$)/i,
    why: "dotenv file staged with its literal name",
    exempt: /(^|[\\/])\.env\.(example|sample|template|rc)$/i,
  },
  { re: /(^|[\\/])(secrets?|credentials?)(\.[a-z]+)?$/i, why: "secrets-named file staged" },
  { re: /\.(key|pfx|p12|kdbx)$/i, why: "key material / password database staged" },
  { re: /(^|[\\/])\.netrc$/i, why: "netrc holds plaintext logins" },
  { re: /(^|[\\/])id_(rsa|ed25519|ecdsa|dsa)$/i, why: "SSH private key staged" },
];

export interface GuardReport {
  findings: GuardFinding[];
  stagedCount: number;
  root: string;
}

export function runGuard(
  vaultPath: string,
  opts: { cwd?: string; extraFiles?: string[] } = {}
): GuardReport {
  const cwd = opts.cwd ?? process.cwd();
  const names = stagedFiles(cwd);
  if (names === null) {
    // Caller distinguishes "git missing" (usage, exit 2) from clean.
    throw new Error("not-a-git-repository");
  }
  const findings: GuardFinding[] = [];

  const check = (rel: string, content: string | null) => {
    const abs = path.resolve(cwd, rel);
    if (sameFile(abs, vaultPath) || isInside(vaultPath, abs)) {
      findings.push({
        rule: "vault-file-staged",
        severity: "critical",
        file: rel,
        line: 0,
        snippet: path.basename(abs),
        why: "the encrypted vault file itself is staged — it belongs outside the repo",
      });
      return; // no content scan needed
    }
    for (const p of BYNAME_PATTERNS) {
      if (p.re.test(rel) && !(p.exempt && p.exempt.test(rel))) {
        findings.push({
          rule: "plaintext-secrets-filename",
          severity: "high",
          file: rel,
          line: 0,
          snippet: path.basename(abs),
          why: p.why,
        });
      }
    }
    if (content === null) {
      // git.ts caps `git show` at 32 MiB, so a bigger staged blob arrives as null
      // instead of throwing. Certifying it as clean would mean passing a file the
      // guard never read.
      findings.push({
        rule: "unscanned-content",
        severity: "high",
        file: rel,
        line: 0,
        snippet: path.basename(abs),
        why: "the staged blob could not be read, so guard cannot certify its contents",
      });
      return;
    }
    findings.push(...scanContent(rel, content));
  };

  for (const rel of names) check(rel, stagedContent(rel, cwd));
  for (const rel of opts.extraFiles ?? []) check(rel, safeRead(path.resolve(cwd, rel)));

  return { findings, stagedCount: names.length + (opts.extraFiles?.length ?? 0), root: cwd };
}

function safeRead(abs: string): string | null {
  try {
    return fs.readFileSync(abs, "utf8");
  } catch {
    return null;
  }
}
