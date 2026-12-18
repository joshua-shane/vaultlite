/**
 * End-to-end CLI: exit codes, the no-stack-trace rule, redaction in
 * non-explicit outputs, run injection, export refusal, CI env support.
 * Every vault is created in os.tmpdir() and removed after the test.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parse as parseVault } from "../dist/index.js";
import { fake } from "./values.mjs";

const CLI = path.resolve("dist/cli.js");
const STRONG = "elevate horse battery staple ninety 42";
const hasGit = (() => {
  try {
    execFileSync("git", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

function tmpdir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/** Create a temp workspace with a passphrase file + initialized vault. */
function workspace(init = true, vaultName = ".vaultlite", pass = STRONG) {
  const dir = tmpdir("vl-cli-");
  const pf = path.join(dir, "pass.txt");
  fs.writeFileSync(pf, pass + "\n");
  const vault = path.join(dir, vaultName);
  if (init) cli(["--vault", vault, "--passphrase-from-file", pf, "init", "--quiet"]);
  return { dir, pf, vault, pass };
}

function cli(args, opts = {}) {
  // spawnSync keeps stdout AND stderr on success — several assertions check
  // that warnings appear on stderr for exit-0 runs.
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
    ...opts,
  });
  if (r.error) throw r.error;
  return { code: r.status ?? 2, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

test("--help exits 0 and documents every command", () => {
  const r = cli(["--help"]);
  assert.equal(r.code, 0);
  for (const c of ["init", "set", "get", "list", "unset", "rename", "run", "export", "import", "audit", "guard", "change-password", "rotate"]) {
    assert.match(r.stdout, new RegExp(`\\b${c}\\b`), `help must mention ${c}`);
  }
  assert.match(r.stdout, /Exit codes/);
  assert.match(r.stdout, /VAULTLITE_PASSPHRASE_FILE/);
});

test("--version prints semver; --json variant is machine-readable", () => {
  const r = cli(["--version"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout.trim(), /^\d+\.\d+\.\d+$/);
  const j = cli(["--version", "--json"]);
  assert.deepEqual(JSON.parse(j.stdout).name, "vaultlite");
});

test("unknown command and unknown flag exit 2 with one line, no stack", () => {
  const r = cli(["frobnicate"]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /unknown command/);
  assert.ok(!r.stderr.includes("    at "), "usage errors must not dump stacks");
  assert.equal(cli(["--nonexistent-flag", "list"]).code, 2);
});

test("missing vault file: exit 2 with an actionable hint", () => {
  const dir = tmpdir("vl-missing-");
  const pf = path.join(dir, "p.txt");
  fs.writeFileSync(pf, STRONG + "\n");
  const r = cli(["--vault", path.join(dir, "nope"), "--passphrase-from-file", pf, "list"]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /vaultlite init/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("init refuses to overwrite (1), --force allows (0)", () => {
  const ws = workspace();
  try {
    const again = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "init"]);
    assert.equal(again.code, 1);
    assert.match(again.stderr, /already exists/);
    const forced = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "init", "--force", "--quiet"]);
    assert.equal(forced.code, 0);
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("init with a weak passphrase is refused (1) unless --force with warning", () => {
  const dir = tmpdir("vl-weak-");
  try {
    const pf = path.join(dir, "p.txt");
    fs.writeFileSync(pf, "password\n");
    const r = cli(["--vault", path.join(dir, ".vaultlite"), "--passphrase-from-file", pf, "init"]);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /passphrase rejected/);
    const f = cli(["--vault", path.join(dir, ".vaultlite"), "--passphrase-from-file", pf, "init", "--force"]);
    assert.equal(f.code, 0);
    assert.match(f.stderr + f.stdout, /WARNING/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("set/get/list: redaction everywhere except explicit get", () => {
  const ws = workspace();
  try {
    const value = "hunter2-correct-value-for-cli-test-9";
    const s = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "set", "CLI_KEY", value]);
    assert.equal(s.code, 0);
    assert.ok(!s.stdout.includes(value), "set confirmation must be redacted");
    assert.match(s.stdout, /\*{8}/);

    const l = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "list"]);
    assert.ok(!l.stdout.includes(value), "list must NEVER print the value");
    assert.match(l.stdout, /CLI_KEY/);
    assert.match(l.stdout, /format v1/);

    const g = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "get", "CLI_KEY"]);
    assert.equal(g.stdout.trim(), value, "get prints plaintext only when asked");

    const lj = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "list", "--json"]);
    const parsed = JSON.parse(lj.stdout);
    assert.equal(parsed.count, 1);
    assert.ok(!parsed.entries[0].preview.includes(value));
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("get on a missing key exits 1; bad key name exits 2", () => {
  const ws = workspace();
  try {
    const g = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "get", "NOPE"]);
    assert.equal(g.code, 1);
    assert.equal(cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "set", "bad name", "x"]).code, 2);
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("unset and rename work and persist", () => {
  const ws = workspace();
  try {
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "AAA", "value-aaa-0001"]);
    cli([...base, "set", "BBB", "value-bbb-0001"]);
    assert.equal(cli([...base, "rename", "AAA", "CCC"]).code, 0);
    assert.equal(cli([...base, "rename", "BBB", "CCC"]).code, 1, "collision must fail");
    assert.equal(cli([...base, "unset", "BBB"]).code, 0);
    assert.equal(cli([...base, "unset", "BBB"]).code, 1, "already gone");
    const l = JSON.parse(cli([...base, "list", "--json"]).stdout);
    assert.deepEqual(l.entries.map((e) => e.key), ["CCC"]);
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("wrong passphrase: exit 1, clear message, NO stack trace", () => {
  const ws = workspace();
  try {
    const bad = path.join(ws.dir, "bad.txt");
    fs.writeFileSync(bad, "definitely-the-wrong-passphrase-99\n");
    const r = cli(["--vault", ws.vault, "--passphrase-from-file", bad, "get", "ANY"]);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /authentication failed/i);
    assert.ok(!r.stderr.includes("    at "), "must not dump a stack trace");
    assert.ok(!r.stdout.includes("value"), "must not print partial plaintext");
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("tampered ciphertext: exit 1, loud, no partial decrypt", () => {
  const ws = workspace();
  try {
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "T1", "tamper-target-value-001"]);
    const bytes = fs.readFileSync(ws.vault);
    const last = bytes.length - 20; // inside the final record's ciphertext
    bytes[last] ^= 0xff;
    fs.writeFileSync(ws.vault, bytes);
    const r = cli([...base, "list"]);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /authentication failed|tampered/i);
    assert.ok(!r.stderr.includes("    at "));
    assert.equal(r.stdout, "", "a tampered vault must not list ANY entries");
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("truncated vault file: exit 2 (never 0, never 1)", () => {
  const ws = workspace();
  try {
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "K", "some-value-001"]);
    const bytes = fs.readFileSync(ws.vault);
    fs.writeFileSync(ws.vault, bytes.subarray(0, bytes.length - 10));
    const r = cli([...base, "list"]);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /malformed or truncated/);
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("run injects into the child ENV only — never argv, never the parent", () => {
  const ws = workspace();
  try {
    const value = "RUN_SECRET_abcdef123456_!";
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "RUN_SECRET", value]);
    const probe = [
      "run", "--quiet", "--",
      process.execPath, "-e",
      "console.log(JSON.stringify({v: process.env.RUN_SECRET, argv: process.argv.slice(2).join(' ')}))",
    ];
    const r = cli([...base, ...probe]);
    assert.equal(r.code, 0, r.stderr);
    const seen = JSON.parse(r.stdout.trim().split("\n").pop());
    assert.equal(seen.v, value, "child must see the secret in its environment");
    assert.ok(!seen.argv.includes(value), "secret must never appear in the child command line");
    assert.ok(process.env.RUN_SECRET === undefined, "parent environment must stay clean");
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("run --only and --except filter the injection; child exit code propagates", () => {
  const ws = workspace();
  try {
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "ONE", "value-one-0001"]);
    cli([...base, "set", "TWO", "value-two-0001"]);
    const probe = (extra) =>
      ["run", "--quiet", ...extra, "--", process.execPath, "-e",
        "console.log(JSON.stringify({one: !!process.env.ONE, two: !!process.env.TWO}))"];
    const onlyR = cli([...base, ...probe(["--only", "ONE"])]);
    const only = JSON.parse(onlyR.stdout.trim().split("\n").pop());
    assert.deepEqual(only, { one: true, two: false });
    const except = JSON.parse(cli([...base, ...probe(["--except", "ONE"])]).stdout.trim().split("\n").pop());
    assert.deepEqual(except, { one: false, two: true });
    const failing = cli([...base, "run", "--quiet", "--", process.execPath, "-e", "process.exit(3)"]);
    assert.equal(failing.code, 3, "child exit code must propagate");
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("export refuses to write into a git worktree without --force", { skip: !hasGit && "git unavailable" }, () => {
  const dir = tmpdir("vl-export-");
  try {
    execFileSync("git", ["init", "-q", "."], { cwd: dir, stdio: "ignore" });
    const pf = path.join(dir, "p.txt");
    fs.writeFileSync(pf, STRONG + "\n");
    const vault = path.join(dir, ".vaultlite");
    const base = ["--vault", vault, "--passphrase-from-file", pf];
    cli([...base, "init", "--quiet"], { cwd: dir });
    cli([...base, "set", "EX1", "export-value-0001"], { cwd: dir });
    const blocked = cli([...base, "export", "--format", "env", "--output", path.join(dir, "dump.env")], { cwd: dir });
    assert.equal(blocked.code, 1);
    assert.match(blocked.stderr, /refusing to write plaintext/i);
    assert.match(blocked.stderr, /gitignore/);
    const forced = cli([...base, "export", "--format", "env", "--output", path.join(dir, "dump.env"), "--force"], { cwd: dir });
    assert.equal(forced.code, 0, forced.stderr);
    assert.match(fs.readFileSync(path.join(dir, "dump.env"), "utf8"), /^EX1=export-value-0001$/m);
    const sh = cli([...base, "export", "--format", "shell", "--output", path.join(dir, "dump.sh"), "--force"], { cwd: dir });
    assert.equal(sh.code, 0);
    assert.match(fs.readFileSync(path.join(dir, "dump.sh"), "utf8"), /^export EX1='export-value-0001'$/m);
    assert.equal(cli([...base, "export", "--format", "yaml", "--output", path.join(dir, "x"), "--force"], { cwd: dir }).code, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("import bulk-loads a .env file without echoing values", () => {
  const ws = workspace();
  try {
    const src = path.join(ws.dir, "load.env");
    const v1 = "imported-one-value-01";
    fs.writeFileSync(src, `# comment\nIMPORT_ONE=${v1}\nexport IMPORT_TWO="quoted two"\n`);
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    const r = cli([...base, "import", "--from", src]);
    assert.equal(r.code, 0);
    assert.ok(!r.stdout.includes(v1), "import must never echo values");
    assert.match(r.stdout, /2 entries/);
    assert.equal(cli([...base, "get", "IMPORT_ONE"]).stdout.trim(), v1);
    const bad = path.join(ws.dir, "bad.env");
    fs.writeFileSync(bad, "OK_ONE=x\nthis is not valid\n");
    const rr = cli([...base, "import", "--from", bad]);
    assert.equal(rr.code, 2);
    assert.match(rr.stderr, /bad\.env:2/);
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("change-password via env vars: old pw fails, new pw works, bytes all change", () => {
  const ws = workspace();
  const newer = STRONG.replace("42", "77");
  try {
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "CP1", "change-pw-value-01"]);
    cli([...base, "set", "CP2", "change-pw-value-02"]);
    const before = fs.readFileSync(ws.vault);
    const npf = path.join(ws.dir, "new.txt");
    fs.writeFileSync(npf, newer + "\n");
    const cp = cli(["--vault", ws.vault, "--passphrase-from-file", ws.pf, "change-password"], {
      env: { ...process.env, VAULTLITE_NEW_PASSPHRASE_FILE: npf },
    });
    assert.equal(cp.code, 0, cp.stderr);
    const after = fs.readFileSync(ws.vault);
    assert.ok(!before.equals(after));
    const fb = parseVault(before);
    const fa = parseVault(after);
    assert.ok(!fb.salt.equals(fa.salt));
    for (let i = 0; i < fb.records.length; i++) {
      assert.ok(!fb.records[i].ct.equals(fa.records[i].ct), `record ${i} must be re-encrypted`);
    }
    const nbase = ["--vault", ws.vault, "--passphrase-from-file", npf];
    assert.equal(cli(nbase.concat(["get", "CP1"])).stdout.trim(), "change-pw-value-01");
    assert.equal(cli(base.concat(["get", "CP1"])).code, 1, "old passphrase must stop working");
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("rotate replaces the value, prints it exactly once, and persists it", () => {
  const ws = workspace();
  try {
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "ROT", "original-value-001"]);
    const r = cli([...base, "rotate", "ROT"]);
    assert.equal(r.code, 0);
    const lines = r.stdout.trim().split("\n");
    const value = lines[0];
    assert.equal(value.length >= 22, true);
    assert.equal(lines.filter((l) => l === value).length, 1, "printed exactly once");
    assert.equal(cli([...base, "get", "ROT"]).stdout.trim(), value);
    const r2 = cli([...base, "rotate", "ROT"]);
    assert.notEqual(r2.stdout.trim().split("\n")[0], value, "second rotation differs");
    assert.equal(cli([...base, "rotate", "MISSING"]).code, 1);
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("VAULTLITE_FILE and VAULTLITE_PASSPHRASE_FILE drive CI usage", () => {
  const ws = workspace();
  try {
    const env = {
      ...process.env,
      VAULTLITE_FILE: ws.vault,
      VAULTLITE_PASSPHRASE_FILE: ws.pf,
    };
    delete env.VAULTLITE_FILE; // ws init already used flags; set both now
    env.VAULTLITE_FILE = ws.vault;
    cli(["set", "CI_KEY", "ci-value-0001"], { env });
    const g = cli(["get", "CI_KEY"], { env });
    assert.equal(g.stdout.trim(), "ci-value-0001");
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("--passphrase on the command line prints a loud warning", () => {
  const dir = tmpdir("vl-flagwarn-");
  try {
    const vault = path.join(dir, ".vaultlite");
    const r = cli([
      "--vault", vault, "--passphrase", STRONG, "init", "--quiet",
    ]);
    assert.equal(r.code, 0);
    // --quiet suppresses; the warning is emitted when not quiet:
    const r2 = cli([
      "--vault", path.join(dir, "v2"), "--passphrase", STRONG, "init",
    ]);
    assert.match(r2.stderr, /process listings|shell history/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("audit: clean vault exits 0; weak + stale + credential-shaped exits 1", async () => {
  const ws = workspace();
  try {
    const base = ["--vault", ws.vault, "--passphrase-from-file", ws.pf];
    cli([...base, "set", "APP_URL", "https://example.invalid/app"]);
    const clean = cli([...base, "audit", "--stale-days", "90"]);
    assert.equal(clean.code, 0, clean.stdout + clean.stderr);

    // Backdate one entry's accessed field via the library, then re-seal.
    const { Vault, parse, TEST_KDF } = await import("../dist/index.js");
    const backdated = Vault.createEmpty(TEST_KDF);
    backdated.set("OLD_KEY", "ancient-stale-value-0001");
    backdated.records[0].accessed = new Date(Date.now() - 400 * 864e5).toISOString();
    backdated.set("GHISH", fake.githubToken);
    fs.writeFileSync(ws.vault, await backdated.seal(ws.pass));
    const r = cli([...base, "audit", "--json"]);
    assert.equal(r.code, 1);
    const out = JSON.parse(r.stdout);
    const ids = out.findings.map((f) => f.id);
    assert.ok(ids.includes("stale-entry"), `expected stale-entry, got ${ids}`);
    assert.ok(ids.includes("credential-shaped-value"), `expected credential-shaped-value, got ${ids}`);
  } finally {
    fs.rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("guard: refuses staged .env and credential content outside git exits 2", { skip: !hasGit && "git unavailable" }, () => {
  const dir = tmpdir("vl-guard-");
  try {
    execFileSync("git", ["init", "-q", "."], { cwd: dir, stdio: "ignore" });
    const base = ["--vault", path.join(dir, ".vaultlite")];
    const outside = cli([...base, "guard"], { cwd: tmpdir("vl-nogit-") });
    assert.equal(outside.code, 2, "guard without a repository is exit 2, not clean");

    fs.writeFileSync(path.join(dir, ".env"), `SECRET_APP=${"env-file-value-001"}\n`);
    fs.writeFileSync(path.join(dir, "app.js"), `const t = "${fake.githubToken}";\n`);
    fs.writeFileSync(path.join(dir, "clean.txt"), "just prose about the weather\n");
    execFileSync("git", ["add", ".env", "app.js", "clean.txt"], { cwd: dir, stdio: "ignore" });
    const r = cli([...base, "guard"], { cwd: dir });
    assert.equal(r.code, 1);
    assert.match(r.stdout, /plaintext-secrets-filename/);
    assert.match(r.stdout, /github-token/);
    assert.ok(!r.stdout.includes(fake.githubToken), "findings must be redacted");

    execFileSync("git", ["reset", "-q"], { cwd: dir, stdio: "ignore" });
    execFileSync("git", ["add", "clean.txt"], { cwd: dir, stdio: "ignore" });
    const ok = cli([...base, "guard"], { cwd: dir });
    assert.equal(ok.code, 0, ok.stdout);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("guard: staged content past the old 4 MiB ceiling is still scanned", { skip: !hasGit && "git unavailable" }, () => {
  const dir = tmpdir("vl-guardbig-");
  try {
    execFileSync("git", ["init", "-q", "."], { cwd: dir, stdio: "ignore" });
    const pad = "const config = { name: \"svc\", reps: 0 };\n";
    fs.writeFileSync(path.join(dir, "bundle.js"), `const t = "${fake.githubToken}";\n` + pad.repeat(150000), "utf8");
    execFileSync("git", ["add", "bundle.js"], { cwd: dir, stdio: "ignore" });
    const r = cli(["--vault", path.join(dir, ".vaultlite"), "guard"], { cwd: dir });
    assert.equal(r.code, 1, `a token in a ~6 MiB bundle must not pass: ${r.stdout}`);
    assert.match(r.stdout, /github-token/);
    assert.ok(!r.stdout.includes(fake.githubToken), "findings must be redacted");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("guard: staged content it cannot read is reported, never certified clean", { skip: !hasGit && "git unavailable" }, () => {
  const dir = tmpdir("vl-guardhuge-");
  try {
    execFileSync("git", ["init", "-q", "."], { cwd: dir, stdio: "ignore" });
    // git.ts caps `git show` at 32 MiB, so this blob reaches guard as null
    // content. Before, a null meant "nothing to report" and the commit passed.
    fs.writeFileSync(path.join(dir, "vendor.bin"), "x".repeat(33 * 1024 * 1024), "utf8");
    execFileSync("git", ["add", "vendor.bin"], { cwd: dir, stdio: "ignore" });
    const r = cli(["--vault", path.join(dir, ".vaultlite"), "guard"], { cwd: dir });
    assert.equal(r.code, 1, `unreadable staged content must not exit clean: ${r.stdout}`);
    assert.match(r.stdout, /unscanned-content/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
