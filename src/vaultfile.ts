/**
 * Vault file location and durable IO.
 *
 * Path resolution order: --vault flag > VAULTLITE_FILE env > `.vaultlite` in
 * the current directory. Atomic write = temp file in the same directory
 * (mode 0600 best-effort) + fsync + rename with a short retry loop, because
 * Windows antivirus/indexer locks can make the first rename EPERM.
 *
 * The vault file is plaintext NEVER. Every failure mode distinguishes
 * "structurally broken" (CorruptVaultError, exit 2) from "refused access"
 * (AuthError, exit 1).
 */
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { CorruptVaultError, InternalError, UsageError } from "./errors.js";
import { Vault, parseFileBytes } from "./vault.js";
import { wipe } from "./crypto.js";

export const DEFAULT_VAULT_BASENAME = ".vaultlite";

export function resolveVaultPath(flag: string | undefined, env: NodeJS.ProcessEnv, cwd = process.cwd()): string {
  const raw = flag ?? env.VAULTLITE_FILE ?? path.join(cwd, DEFAULT_VAULT_BASENAME);
  return path.resolve(cwd, raw);
}

export async function loadVault(vaultPath: string, passphrase: string): Promise<Vault> {
  let buf: Buffer;
  try {
    buf = fs.readFileSync(vaultPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      throw new UsageError(
        `no vault file at ${vaultPath}. Run \`vaultlite init\` first, or pass --vault <path>.`
      );
    }
    throw new InternalError(`cannot read vault file ${vaultPath}: ${code ?? "IO error"}`);
  }
  const file = parseFileBytes(buf);
  wipe(buf);
  return Vault.open(file, passphrase);
}

/** Persist a vault: seal under the passphrase, atomic 0600 write. */
export async function saveVault(vault: Vault, vaultPath: string, passphrase: string): Promise<void> {
  const dir = path.dirname(vaultPath);
  fs.mkdirSync(dir, { recursive: true });
  const bytes = await vault.seal(passphrase);
  const tmp = path.join(dir, `.${path.basename(vaultPath)}.tmp-${randomBytes(4).toString("hex")}`);
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmp, "wx", 0o600);
    fs.writeSync(fd, bytes);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    try {
      fs.chmodSync(tmp, 0o600); // belt-and-braces when the file pre-existed
    } catch {
      /* Windows: ACLs govern; best effort */
    }
    renameWithRetry(tmp, vaultPath);
  } catch (err) {
    try {
      if (fd !== undefined) fs.closeSync(fd);
    } catch {
      /* ignore */
    }
    fs.rmSync(tmp, { force: true });
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" && !fs.existsSync(dir)) {
      throw new InternalError(`vault directory ${dir} disappeared mid-write`);
    }
    throw new InternalError(
      `failed to write vault file ${vaultPath}: ${code ?? (err as Error).message}`
    );
  }
}

function renameWithRetry(from: string, to: string): void {
  let lastErr: unknown;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (err) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException).code;
      // EPERM/EBUSY/EACCES on Windows: a scanner briefly holds the target.
      if (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES") break;
      sleepSync(25 * (attempt + 1));
    }
  }
  throw new InternalError(
    `could not replace vault file: ${(lastErr as Error)?.message ?? "unknown rename error"}`
  );
}

/** Synchronous sleep — sub-100ms retry backoff only. */
function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Structural pre-flight: confirm the file parses (exit 2 on corruption)
 * WITHOUT needing the passphrase. Used by `guard` and `audit` so a corrupt
 * vault is reported as broken (2), not as clean (0) or refused (1).
 */
export function assertVaultStructurallyValid(vaultPath: string): void {
  let buf: Buffer;
  try {
    buf = fs.readFileSync(vaultPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") throw new UsageError(`no vault file at ${vaultPath}`);
    throw new InternalError(`cannot read vault file ${vaultPath}`);
  }
  try {
    parseFileBytes(buf);
  } catch (err) {
    if (err instanceof CorruptVaultError) throw err;
    throw new CorruptVaultError(`vault file ${vaultPath} failed structural parse`);
  } finally {
    wipe(buf);
  }
}

/** World/group permission exposure on POSIX; informative no-op on Windows. */
export function permissionWarning(vaultPath: string): string | null {
  if (process.platform === "win32") return null;
  try {
    const st = fs.statSync(vaultPath);
    if ((st.mode & 0o077) !== 0) {
      return `vault file permissions are ${(st.mode & 0o777).toString(8)} — group/other can read it`;
    }
  } catch {
    return null;
  }
  return null;
}
