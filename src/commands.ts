/**
 * Command implementations. Each returns { exitCode } using the contract in
 * errors.ts. Nothing here prints a plaintext secret except:
 *   - `get` (explicit request),
 *   - `rotate` (prints the one fresh value once),
 *   - `export` (after an explicit warning),
 *   - `run` (secrets reach the CHILD ENVIRONMENT only — never argv, never
 *     printed),
 *   - machine mode `--json` on those same explicit surfaces.
 * Everything else shows previews via redact().preview() — first 6, last 4.
 */
import fs from "node:fs";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { InternalError, PolicyError, UsageError, VaultliteError } from "./errors.js";
import { DEFAULT_KDF, TEST_KDF, newSalt } from "./crypto.js";
import { Vault, assertKeyName } from "./vault.js";
import { loadVault, resolveVaultPath, saveVault, assertVaultStructurallyValid, permissionWarning } from "./vaultfile.js";
import { enforceStrength, evaluatePassphrase } from "./strength.js";
import { promptHidden, readPassphraseFile, readStdinAll, readStdinLine, resolvePassphrase } from "./prompt.js";
import { preview } from "./redact.js";
import { runGuard } from "./guard.js";
import { auditFails, runAudit } from "./audit.js";
import { gitRoot, isInside } from "./git.js";
import { parseEnvFile } from "./dotenv.js";
import { VERSION } from "./version.js";
import type { KdfParams } from "./crypto.js";

export interface CliFlags {
  vault?: string;
  passphrase?: string;
  passphraseFromFile?: string;
  json: boolean;
  quiet: boolean;
  noColor: boolean;
  force: boolean;
  output?: string;
  from?: string;
  format?: string;
  only: string[];
  except: string[];
  staleDays: number;
  length?: number;
  raw: boolean;
  /** internal/test-only: override KDF params for creation (never CLI-exposed) */
  kdf?: KdfParams;
}

export interface CmdResult {
  exitCode: number;
  /** structured payload for --json output */
  data?: unknown;
}

export interface Ctx {
  flags: CliFlags;
  env: NodeJS.ProcessEnv;
  cwd: string;
  out: (s: string) => void;
  warn: (s: string) => void;
  /** ANSI paint when color is enabled; identity otherwise. */
  paint: (code: string, s: string) => string;
}

export const vaultPathOf = (ctx: Ctx): string => resolveVaultPath(ctx.flags.vault, ctx.env, ctx.cwd);

async function unlock(ctx: Ctx): Promise<{ vault: Vault; passphrase: string }> {
  const vaultPath = vaultPathOf(ctx);
  const passphrase = await resolvePassphrase(ctx.flags, ctx.env, { ttyPrompt: "vault passphrase: " });
  const vault = await loadVault(vaultPath, passphrase);
  return { vault, passphrase };
}

async function unlockInitPassphrase(ctx: Ctx, confirm: boolean): Promise<string> {
  return resolvePassphrase(ctx.flags, ctx.env, { confirm, ttyPrompt: confirm ? "new passphrase: " : "vault passphrase: " });
}

// ---------------------------------------------------------------- init

export async function cmdInit(ctx: Ctx): Promise<CmdResult> {
  const vaultPath = vaultPathOf(ctx);
  if (fs.existsSync(vaultPath)) {
    if (!ctx.flags.force) {
      throw new PolicyError(`vault already exists at ${vaultPath} (use --force to overwrite — this DESTROYS all stored entries)`);
    }
    fs.rmSync(vaultPath, { force: true });
  }
  const passphrase = await unlockInitPassphrase(ctx, true);
  enforceStrength(passphrase, ctx.flags.force, ctx.warn);
  const vault = Vault.createEmpty(ctx.flags.kdf ?? DEFAULT_KDF);
  await saveVault(vault, vaultPath, passphrase);
  if (ctx.flags.json) {
    ctx.out(JSON.stringify({ ok: true, command: "init", vault: vaultPath, kdf: vault.kdf }));
  } else {
    ctx.out(`created vault ${vaultPath}`);
    ctx.out(`format v1 · scrypt N=2^${vault.kdf.logN} r=${vault.kdf.r} p=${vault.kdf.p} · 0 entries`);
    ctx.out("reminder: keep this file out of git (see: vaultlite guard)");
  }
  return { exitCode: 0 };
}

// ---------------------------------------------------------------- set / get

export async function cmdSet(ctx: Ctx, key: string | undefined, argValue: string | undefined): Promise<CmdResult> {
  if (!key) throw new UsageError("set requires a KEY: vaultlite set <KEY> [value]");
  assertKeyName(key);
  let value = argValue;
  if (value === undefined) {
    if (process.stdin.isTTY) {
      value = await promptHidden(`value for ${key} (input hidden): `);
    } else {
      const all = await readStdinAll();
      value = all.replace(/\r?\n$/, "");
      if (value === "") throw new UsageError("no value: pass as argument, type at the prompt, or pipe on stdin");
    }
  }
  const vaultPath = vaultPathOf(ctx);
  const { vault, passphrase } = await unlock(ctx);
  const { created } = vault.set(key, value);
  await saveVault(vault, vaultPath, passphrase);
  if (ctx.flags.json) {
    ctx.out(JSON.stringify({ ok: true, command: "set", key, created, preview: preview(value) }));
  } else {
    ctx.out(`${created ? "stored" : "updated"} ${key} = ${preview(value)}`);
  }
  return { exitCode: 0 };
}

export async function cmdGet(ctx: Ctx, key: string | undefined): Promise<CmdResult> {
  if (!key) throw new UsageError("get requires a KEY: vaultlite get <KEY>");
  const vaultPath = vaultPathOf(ctx);
  const { vault, passphrase } = await unlock(ctx);
  const rec = vault.require(key);
  const value = rec.value;
  // Touch-and-persist records the access for `audit` staleness. A failed
  // write must not block reading the value.
  vault.touch(key);
  try {
    await saveVault(vault, vaultPath, passphrase);
  } catch {
    ctx.warn("warning: could not record access time");
  }
  if (ctx.flags.json) {
    ctx.out(JSON.stringify({ ok: true, command: "get", key, value }));
  } else {
    // THE explicit surface: plaintext on stdout, once, because it was asked for.
    ctx.out(value);
  }
  return { exitCode: 0 };
}

// ---------------------------------------------------------------- list

export async function cmdList(ctx: Ctx): Promise<CmdResult> {
  const vaultPath = vaultPathOf(ctx);
  const { vault } = await unlock(ctx);
  if (ctx.flags.json) {
    ctx.out(
      JSON.stringify({
        ok: true,
        command: "list",
        vault: vaultPath,
        formatVersion: 1,
        kdf: vault.kdf,
        count: vault.size,
        entries: vault.records.map((r) => ({
          key: r.key,
          preview: preview(r.value),
          created: r.created,
          modified: r.modified,
          accessed: r.accessed,
        })),
      })
    );
    return { exitCode: 0 };
  }
  const w = Math.max(6, ...vault.records.map((r) => r.key.length));
  ctx.out("KEY".padEnd(w) + "  " + "VALUE".padEnd(22) + "MODIFIED".padEnd(26) + "ACCESSED");
  ctx.out("─".repeat(w + 57));
  for (const r of vault.records) {
    ctx.out(
      r.key.padEnd(w) + "  " + preview(r.value).padEnd(24) + r.modified.padEnd(26) + r.accessed
    );
  }
  const perm = permissionWarning(vaultPath);
  const stat = fs.statSync(vaultPath);
  ctx.out("");
  ctx.out(
    `${vault.size} entries · format v1 · scrypt N=2^${vault.kdf.logN} r=${vault.kdf.r} p=${vault.kdf.p} · ` +
      `created ${stat.birthtime.toISOString()} · file ${vaultPath}`
  );
  if (perm) ctx.warn(`warning: ${perm}`);
  if (vault.size === 0) ctx.out("(empty — add one with: vaultlite set <KEY>)");
  return { exitCode: 0 };
}

// ---------------------------------------------------------------- unset / rename

export async function cmdUnset(ctx: Ctx, key: string | undefined): Promise<CmdResult> {
  if (!key) throw new UsageError("unset requires a KEY");
  const vaultPath = vaultPathOf(ctx);
  const { vault, passphrase } = await unlock(ctx);
  vault.unset(key);
  await saveVault(vault, vaultPath, passphrase);
  ctx.out(ctx.flags.json ? JSON.stringify({ ok: true, command: "unset", key }) : `removed ${key}`);
  return { exitCode: 0 };
}

export async function cmdRename(ctx: Ctx, oldKey: string | undefined, newKey: string | undefined): Promise<CmdResult> {
  if (!oldKey || !newKey) throw new UsageError("rename requires <OLD> <NEW>");
  const vaultPath = vaultPathOf(ctx);
  const { vault, passphrase } = await unlock(ctx);
  vault.rename(oldKey, newKey);
  await saveVault(vault, vaultPath, passphrase);
  ctx.out(
    ctx.flags.json
      ? JSON.stringify({ ok: true, command: "rename", from: oldKey, to: newKey })
      : `renamed ${oldKey} -> ${newKey}`
  );
  return { exitCode: 0 };
}

// ---------------------------------------------------------------- run

export async function cmdRun(ctx: Ctx, argv: string[]): Promise<CmdResult> {
  if (argv.length === 0) {
    throw new UsageError("usage: vaultlite run [--only KEY] [--except KEY] -- <cmd> [args...]");
  }
  const { vault, passphrase } = await unlock(ctx);
  const selected = vault.records.filter((r) => {
    if (ctx.flags.only.length > 0) return ctx.flags.only.includes(r.key);
    if (ctx.flags.except.length > 0) return !ctx.flags.except.includes(r.key);
    return true;
  });
  const childEnv: NodeJS.ProcessEnv = { ...ctx.env };
  for (const r of selected) childEnv[r.key] = r.value;

  // Update access times without failing the run. THE UNLOCK PASSPHRASE is
  // reused here — re-resolving could yield "" on a TTY prompt and silently
  // re-encrypt the vault under an empty passphrase. Never do that.
  const vaultPath = vaultPathOf(ctx);
  for (const r of selected) vault.touch(r.key);
  try {
    await saveVault(vault, vaultPath, passphrase);
  } catch {
    /* best-effort metadata */
  }

  if (!ctx.flags.quiet) {
    ctx.warn(`vaultlite: injected ${selected.length} secret${selected.length === 1 ? "" : "s"} into the child environment (never argv)`);
  }
  const code = await spawnChild(argv[0], argv.slice(1), childEnv);
  // Values are dropped with childEnv as this function returns.
  return { exitCode: code };
}

async function peekPassphrase(ctx: Ctx): Promise<string> {
  if (ctx.flags.passphraseFromFile) return readPassphraseFile(ctx.flags.passphraseFromFile);
  if (ctx.env.VAULTLITE_PASSPHRASE_FILE) return readPassphraseFile(ctx.env.VAULTLITE_PASSPHRASE_FILE);
  return "";
}

/**
 * The NEW passphrase for change-password cannot come from the same file as
 * the old one — that would silently "change" it to itself. Order:
 * VAULTLITE_NEW_PASSPHRASE_FILE (CI) > TTY double prompt. --passphrase is
 * accepted for the old key only.
 */
async function resolveNewPassphrase(ctx: Ctx): Promise<string> {
  const envFile = ctx.env.VAULTLITE_NEW_PASSPHRASE_FILE;
  if (envFile) return readPassphraseFile(envFile);
  if (process.stdin.isTTY) {
    const first = await promptHidden("new passphrase: ");
    const again = await promptHidden("repeat passphrase: ");
    if (first !== again) throw new UsageError("passphrases do not match; nothing was changed");
    return first;
  }
  throw new UsageError(
    "change-password needs a new passphrase from a TTY prompt or " +
      "VAULTLITE_NEW_PASSPHRASE_FILE (deliberately NOT the unlock passphrase file)"
  );
}

function spawnChild(cmd: string, args: string[], env: NodeJS.ProcessEnv): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: "inherit", env, shell: false });
    child.on("error", (err) => reject(new InternalError(`cannot spawn ${JSON.stringify(cmd)}: ${(err as Error).message}`)));
    child.on("exit", (code, signal) => resolve(signal ? 1 : (code ?? 1)));
  });
}

// ---------------------------------------------------------------- export / import

export async function cmdExport(ctx: Ctx): Promise<CmdResult> {
  const format = ctx.flags.format ?? "env";
  if (!["env", "json", "shell"].includes(format)) {
    throw new UsageError(`--format must be env, json, or shell (got ${JSON.stringify(format)})`);
  }
  const { vault, passphrase } = await unlock(ctx);
  const target = path.resolve(ctx.cwd, ctx.flags.output ?? `vault-export.${format === "shell" ? "sh" : format}`);

  const root = gitRoot(ctx.cwd);
  if (root && isInside(target, root) && !ctx.flags.force) {
    throw new PolicyError(
      `refusing to write plaintext INTO the repository worktree (${target}). ` +
        `Export outside the repo, or re-run with --force after adding ` +
        `"vault-export.*" to .gitignore.`
    );
  }
  ctx.warn(
    `WARNING: writing ${vault.size} plaintext secret(s) to ${target}. ` +
      `This file is unencrypted. Delete it when done, and add this to .gitignore: vault-export.*`
  );
  let body: string;
  if (format === "json") {
    body = JSON.stringify(Object.fromEntries(vault.records.map((r) => [r.key, r.value])), null, 2) + "\n";
  } else if (format === "shell") {
    body = vault.records.map((r) => `export ${r.key}=${shellQuote(r.value)}`).join("\n") + "\n";
  } else {
    body = vault.records.map((r) => `${r.key}=${r.value}`).join("\n") + "\n";
  }
  fs.writeFileSync(target, body, { mode: 0o600 });
  try {
    fs.chmodSync(target, 0o600);
  } catch {
    /* windows */
  }
  ctx.out(
    ctx.flags.json
      ? JSON.stringify({ ok: true, command: "export", file: target, format, count: vault.size })
      : `wrote ${vault.size} entries to ${target} (format: ${format})`
  );
  void passphrase;
  return { exitCode: 0 };
}

function shellQuote(v: string): string {
  return `'${v.replace(/'/g, `'\\''`)}'`;
}

export async function cmdImport(ctx: Ctx, from: string | undefined): Promise<CmdResult> {
  const file = from ?? ctx.flags.from;
  if (!file) throw new UsageError("import requires --from <file>");
  let text: string;
  try {
    text = fs.readFileSync(path.resolve(ctx.cwd, file), "utf8");
  } catch {
    throw new UsageError(`cannot read ${file}`);
  }
  const entries = parseEnvFile(text, file);
  const vaultPath = vaultPathOf(ctx);
  const { vault, passphrase } = await unlock(ctx);
  let created = 0;
  let updated = 0;
  for (const e of entries) {
    const res = vault.set(e.key, e.value);
    if (res.created) created++;
    else updated++;
  }
  await saveVault(vault, vaultPath, passphrase);
  if (ctx.flags.json) {
    ctx.out(JSON.stringify({ ok: true, command: "import", file, created, updated, keys: entries.map((e) => e.key) }));
  } else {
    // Keys and previews only — imported VALUES are never echoed.
    ctx.out(`imported ${entries.length} entries from ${file} (${created} new, ${updated} updated)`);
    for (const e of entries) ctx.out(`  ${e.key.padEnd(28)} ${preview(e.value)}`);
  }
  return { exitCode: 0 };
}

// ---------------------------------------------------------------- audit

export async function cmdAudit(ctx: Ctx): Promise<CmdResult> {
  const vaultPath = vaultPathOf(ctx);
  // Structural first: a corrupt vault is exit 2, never "0 findings".
  assertVaultStructurallyValid(vaultPath);
  const { vault, passphrase } = await unlock(ctx);
  const strength = evaluatePassphrase(passphrase);
  const result = runAudit(vault, vaultPath, strength, { staleDays: ctx.flags.staleDays, cwd: ctx.cwd });
  const fail = auditFails(result);
  if (ctx.flags.json) {
    ctx.out(JSON.stringify({ ok: !fail, command: "audit", ...result }));
    return { exitCode: fail ? 1 : 0 };
  }
  if (result.findings.length === 0) {
    ctx.out(`audit clean — ${vault.size} entries, no findings (${ctx.flags.staleDays}-day staleness window)`);
    return { exitCode: 0 };
  }
  ctx.out("SEVERITY  CHECK                     DETAIL");
  ctx.out("─".repeat(72));
  for (const f of result.findings) {
    const sevColor = f.severity === "high" ? "31" : f.severity === "medium" ? "33" : "90";
    ctx.out(
      ctx.paint(sevColor, f.severity.padEnd(10)) +
        f.id.padEnd(26) +
        f.detail +
        (f.key ? ` [${f.key}]` : "")
    );
  }
  const nFail = result.findings.filter((f) => f.severity !== "info").length;
  ctx.out("");
  ctx.out(`${result.findings.length} findings (${nFail} failing) · vault ${vaultPath}`);
  return { exitCode: fail ? 1 : 0 };
}

// ---------------------------------------------------------------- guard / pre-commit

export async function cmdGuard(ctx: Ctx): Promise<CmdResult> {
  const vaultPath = vaultPathOf(ctx);
  if (fs.existsSync(vaultPath)) {
    // exit 2 on a corrupt vault — a broken guard is not a passing guard.
    assertVaultStructurallyValid(vaultPath);
  }
  let report;
  try {
    report = runGuard(vaultPath, { cwd: ctx.cwd });
  } catch {
    throw new UsageError("guard needs a git repository (and git on PATH)");
  }
  const fail = report.findings.length > 0;
  if (ctx.flags.json) {
    ctx.out(JSON.stringify({ ok: !fail, command: "guard", ...report }));
    return { exitCode: fail ? 1 : 0 };
  }
  if (!fail) {
    ctx.out(`guard clean — ${report.stagedCount} staged file(s), no vault exposure or credential shapes found`);
    return { exitCode: 0 };
  }
  ctx.out("vaultlite guard: refusing this commit");
  ctx.out("SEVERITY  RULE                       LOCATION");
  ctx.out("─".repeat(72));
  for (const f of report.findings) {
    const sevColor = f.severity === "critical" ? "31" : f.severity === "high" ? "33" : "90";
    ctx.out(
      ctx.paint(sevColor, f.severity.padEnd(10)) +
        f.rule.padEnd(27) +
        `${f.file}${f.line ? ":" + f.line : ""}  ${f.snippet}`
    );
    ctx.out(`${" ".repeat(38)}${f.why}`);
  }
  ctx.out("");
  ctx.out(
    `${report.findings.length} finding(s). Unstage the offending files (git restore --staged <file>), ` +
      `or --force is NOT offered: fix the content instead.`
  );
  return { exitCode: 1 };
}

// ---------------------------------------------------------------- change-password / rotate

export async function cmdChangePassword(ctx: Ctx): Promise<CmdResult> {
  const vaultPath = vaultPathOf(ctx);
  const { vault } = await unlock(ctx);
  const newPass = await resolveNewPassphrase(ctx);
  if (newPass.length === 0) throw new UsageError("new passphrase is empty; nothing was changed");
  enforceStrength(newPass, ctx.flags.force, ctx.warn);
  // Fresh salt + fresh IV per record: every ciphertext byte changes.
  vault.salt = newSalt();
  await saveVault(vault, vaultPath, newPass);
  ctx.out(
    ctx.flags.json
      ? JSON.stringify({ ok: true, command: "change-password", records: vault.size, rekeyed: true })
      : `re-encrypted ${vault.size} record(s) under a new salt and fresh IVs`
  );
  return { exitCode: 0 };
}

// ---------------------------------------------------------------- rotate

export async function cmdRotate(ctx: Ctx, key: string | undefined): Promise<CmdResult> {
  if (!key) throw new UsageError("rotate requires a KEY");
  assertKeyName(key);
  const bytes = ctx.flags.length ?? 32;
  if (bytes < 16 || bytes > 512) throw new UsageError("--length must be between 16 and 512 (bytes of entropy)");
  const vaultPath = vaultPathOf(ctx);
  const { vault, passphrase } = await unlock(ctx);
  vault.require(key); // rotation applies to existing entries only
  const value = randomBytes(bytes).toString("base64url");
  vault.set(key, value);
  await saveVault(vault, vaultPath, passphrase);
  // Printed EXACTLY ONCE. This is the handoff moment to the provider.
  ctx.out(value);
  ctx.warn(
    `rotated ${key}: use this value at the provider now — it is shown once and ` +
      `cannot be recovered without reading it back with \`get\`.`
  );
  return { exitCode: 0 };
}

// ---------------------------------------------------------------- test-only fast-kdf init

/** Used by the test suite to build vaults quickly; NOT a CLI surface. */
export async function initTestVault(ctx: Ctx, passphrase: string): Promise<CmdResult> {
  const saved = ctx.flags.kdf;
  ctx.flags.kdf = TEST_KDF;
  try {
    ctx.flags.passphrase = passphrase;
    return await cmdInit(ctx);
  } finally {
    ctx.flags.kdf = saved;
    delete ctx.flags.passphrase;
  }
}

export { readStdinLine, VERSION };
