/**
 * Non-secret scan of the repository's own tracked files (used in CI as a
 * self-test of the guard ruleset — a security tool whose own repo trips its
 * detectors is not credible).
 *
 * Scans every file git tracks with vaultlite's own detection rules. Any
 * finding is a build failure. Test fixtures that MUST contain
 * credential-shaped text are assembled at runtime from tests/values.mjs
 * fragments and never committed whole.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const distIndex = path.resolve("dist/index.js");
if (!fs.existsSync(distIndex)) {
  console.error("dist/index.js not found — run `npm run build` first");
  process.exit(2);
}
const { scanContent } = await import(pathToFileURL(distIndex).href);

let files;
try {
  files = execFileSync("git", ["ls-files"], { encoding: "utf8" })
    .split(/\r?\n/)
    .filter((f) => f.length > 0);
} catch {
  console.error("git ls-files failed — not a repository?");
  process.exit(2);
}

let bad = 0;
const SKIP = /\.(png|jpg|ico|lock)$/i;
for (const f of files) {
  if (SKIP.test(f)) continue;
  let text;
  try {
    text = fs.readFileSync(f, "utf8");
  } catch {
    continue;
  }
  for (const finding of scanContent(f, text)) {
    // The rules registry legitimately contains PREFIX patterns (ghp_, AKIA…).
    if (f.replaceAll("\\", "/").endsWith("src/secretrules.ts")) continue;
    console.error(
      `LEAK-SHAPE ${finding.severity} ${finding.rule} at ${finding.file}:${finding.line} -> ${finding.snippet}`
    );
    bad++;
  }
}
if (bad > 0) {
  console.error(`${bad} credential-shaped literal(s) found in tracked files.`);
  process.exit(1);
}
console.log(`self-scan clean: ${files.length} tracked files, 0 credential shapes`);
