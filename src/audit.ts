/**
 * `audit`: post-hoc hygiene report on the vault itself.
 *
 *   - passphrase below the strength policy
 *   - entries whose KEY looks credential-shaped but whose VALUE is short or
 *     low-entropy (a placeholder nobody rotated)
 *   - entries whose VALUE matches a known credential format (these MUST be
 *     treated as live secrets once exported)
 *   - vault file permissions (world/group readable on POSIX)
 *   - vault file git exposure (tracked, or would be committed if staged)
 *   - stale entries by last-accessed date
 *   - an empty vault
 *
 * Findings are severity-tagged; anything `high` or `medium` fails the audit
 * (exit 1). `info` never fails. Output contains previews, never values.
 */
import path from "node:path";
import { shannon, valueLooksCredential, keyLooksCredential } from "./secretrules.js";
import { isIgnored, isTracked, gitRoot, isInside } from "./git.js";
import type { Vault } from "./vault.js";
import type { StrengthReport } from "./strength.js";
import { permissionWarning } from "./vaultfile.js";

export interface AuditFinding {
  id: string;
  severity: "high" | "medium" | "info";
  detail: string;
  key?: string;
}

export interface AuditResult {
  findings: AuditFinding[];
  recordCount: number;
  vaultPath: string;
  formatVersion: number;
}

const FAILING: ReadonlySet<string> = new Set(["high", "medium"]);

export function auditFails(result: AuditResult): boolean {
  return result.findings.some((f) => FAILING.has(f.severity));
}

export function runAudit(
  vault: Vault,
  vaultPath: string,
  strength: StrengthReport,
  opts: { staleDays: number; cwd?: string }
): AuditResult {
  const cwd = opts.cwd ?? process.cwd();
  const findings: AuditFinding[] = [];

  if (!strength.ok) {
    findings.push({
      id: "weak-passphrase",
      severity: "high",
      detail: `passphrase is below policy (${strength.reasons.join("; ") || `~${strength.bits} bits`}) — change-password to a stronger one`,
    });
  }

  const perm = permissionWarning(vaultPath);
  if (perm) findings.push({ id: "permission-exposure", severity: "high", detail: perm });

  // Git exposure of the vault file itself.
  const root = gitRoot(cwd);
  if (root && isInside(vaultPath, root)) {
    if (isTracked(vaultPath, cwd)) {
      findings.push({
        id: "vault-tracked",
        severity: "high",
        detail: `vault file is TRACKED by git (${path.basename(vaultPath)}) — remove it from history`,
      });
    } else if (isIgnored(vaultPath, cwd) === false) {
      findings.push({
        id: "vault-not-ignored",
        severity: "medium",
        detail: `vault file sits in the repo and is not ignored — \`git add .\` would stage it`,
      });
    }
  }

  const now = Date.now();
  for (const rec of vault.records) {
    const credRule = valueLooksCredential(rec.value);
    if (credRule) {
      findings.push({
        id: "credential-shaped-value",
        severity: "medium",
        key: rec.key,
        detail: `value matches the ${credRule} format — fine to store, but treat every export of it as live`,
      });
    }
    if (keyLooksCredential(rec.key) && (rec.value.length < 12 || shannon(rec.value) < 3.0)) {
      findings.push({
        id: "weak-credential-entry",
        severity: "medium",
        key: rec.key,
        detail: `key looks like a credential but the value is short/low-entropy — placeholder nobody rotated?`,
      });
    }
    if (opts.staleDays > 0) {
      const accessed = Date.parse(rec.accessed);
      if (Number.isFinite(accessed) && now - accessed > opts.staleDays * 86400_000) {
        const days = Math.floor((now - accessed) / 86400_000);
        findings.push({
          id: "stale-entry",
          severity: "medium",
          key: rec.key,
          detail: `not accessed in ${days} days (${opts.staleDays}-day threshold) — rotate or remove it`,
        });
      }
    }
  }

  if (vault.size === 0) {
    findings.push({ id: "empty-vault", severity: "info", detail: "vault holds no entries yet" });
  }

  return { findings, recordCount: vault.size, vaultPath, formatVersion: 1 };
}
