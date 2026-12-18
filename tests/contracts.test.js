/**
 * .env parser edge cases + registry/version contract tests (the sibling
 * repo's "fixtures-contract" equivalent: assertions that keep the tracked
 * test values exactly as format-exact as the detectors assume).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { parseEnvFile, VERSION, COMMANDS, scanContent } from "../dist/index.js";
import { fake } from "./values.mjs";

test("dotenv: comments, export prefix, quotes, escapes", () => {
  const out = parseEnvFile(
    [
      "# comment",
      "",
      "PLAIN=value",
      "export SPACED=\"has spaces\"",
      "SINGLE='raw \\n not a newline'",
      "ESCAPED=\"tab\\there\"",
      "TRAIL=#notcomment",
      "INLINE=value # trailing comment",
    ].join("\n")
  );
  const map = Object.fromEntries(out.map((e) => [e.key, e.value]));
  assert.equal(map.PLAIN, "value");
  assert.equal(map.SPACED, "has spaces");
  assert.equal(map.SINGLE, "raw \\n not a newline");
  assert.equal(map.ESCAPED, "tab\there");
  assert.equal(map.TRAIL, "#notcomment");
  assert.equal(map.INLINE, "value");
});

test("dotenv: escaped backslashes are consumed left to right", () => {
  const B = String.raw;
  const val = (src) => parseEnvFile(src)[0].value;
  // `\\` is one literal backslash, so the `n` after it belongs to the filename.
  // Substituting \n before \\ let that n pair with the second backslash and
  // invent a newline, silently truncating the path.
  assert.equal(val(B`DB_PATH="C:\\new_folder"`), "C:\\new_folder");
  assert.ok(!val(B`DB_PATH="C:\\new_folder"`).includes("\n"), "no invented newline");
  assert.equal(val(B`TEXT="line1\nline2"`), "line1\nline2", "a real \\n still expands");
  assert.equal(val(B`TAIL="back\\"`), "back\\");
  assert.equal(val(B`ODD="a\qb"`), "a\\qb", "unknown escapes keep their backslash");
});

test("dotenv: invalid line names the file and line number", () => {
  assert.throws(
    () => parseEnvFile("GOOD=1\nbroken line here\n", "x.env"),
    (e) => e.exitCode === 2 && /x\.env:2/.test(e.message)
  );
  assert.throws(() => parseEnvFile('OPEN="oops\n', "y.env"), (e) => /unterminated/.test(e.message));
});

test("version.ts matches package.json", () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
  assert.equal(VERSION, pkg.version);
});

test("every command in the registry has docs and an exit-code line", () => {
  const names = COMMANDS.map((c) => c.name);
  assert.equal(new Set(names).size, names.length, "command names must be unique");
  for (const c of COMMANDS) {
    assert.ok(c.usage.startsWith("vaultlite " + c.name), `${c.name}: usage must match name`);
    assert.match(c.exitCodes, /\d/);
    assert.ok(c.summary.length > 20);
  }
});

test("docs/COMMANDS.md exists and covers every registry command", () => {
  const doc = fs.readFileSync(path.resolve("docs", "COMMANDS.md"), "utf8");
  for (const c of COMMANDS) assert.ok(doc.includes(`vaultlite ${c.name}`), `docs missing ${c.name}`);
});

test("synthetic test values are format-exact (assembled, never stored whole)", () => {
  assert.match(fake.githubToken, /^ghp_[A-Za-z0-9]{36}$/, "36-char body required");
  assert.equal(fake.githubToken.length, 40);
  assert.match(fake.awsAccessKeyId, /^AKIA[0-9A-Z]{16}$/);
  assert.equal(fake.awsAccessKeyId.length, 20);
  assert.match(fake.npmToken, /^npm_[A-Za-z0-9]{36}$/);
  assert.equal(fake.npmToken.length, 40);
  assert.match(fake.stripeLiveKey, /^sk_live_[0-9a-zA-Z]{24}$/);
  assert.match(fake.slackToken, /^xoxb-\d{13}-\d{13}-[A-Za-z0-9]{24}$/);
  assert.match(fake.googleApiKey, /^AIza[0-9A-Za-z_-]{35}$/);
  assert.equal(fake.googleApiKey.length, 39);
  assert.equal(fake.pemHeader, "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----");
  assert.equal(fake.pemBodyLine.length, 64);
});

test("no tracked file contains a contiguous credential-shaped literal", () => {
  // Self-scan: run our own ruleset over every tracked text file. This is the
  // repo hygiene gate that the spec demands (Push Protection would reject the
  // same shapes).
  const roots = ["src", "tests", "scripts", "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "docs"];
  const files = [];
  for (const r of roots) {
    const abs = path.resolve(r);
    if (!fs.existsSync(abs)) continue;
    if (fs.statSync(abs).isDirectory()) {
      for (const f of fs.readdirSync(abs)) files.push(path.join(abs, f));
    } else files.push(abs);
  }
  const hits = [];
  for (const f of files) {
    if (!fs.statSync(f).isFile()) continue;
    const text = fs.readFileSync(f, "utf8");
    for (const finding of scanContent(f, text)) {
      // The rules file legitimately contains PREFIX patterns like `ghp_`.
      if (f.includes("secretrules") && finding.rule === "github-token") continue;
      hits.push(finding);
    }
  }
  assert.deepEqual(hits.map((h) => `${h.rule}@${h.file}:${h.line}`), []);
});
