/**
 * Passphrase minimum-strength policy. Documented in README "CRYPTO".
 *
 * The estimate is a deliberate upper-bound-on-optimism model:
 *
 *   bits ~= length * log2(charset pool)   minus structural penalties
 *
 * with penalties for what actually makes passwords crackable: everything
 * from one character class, repeated runs, keyboard sequences, and entries on
 * a built-in common-password list. The policy PASSES when
 *
 *   length >= 12  AND  estimated entropy >= 55 bits
 *
 * `init` refuses weaker passphrases; `--force` overrides with a loud warning.
 * This is a tripwire against typos and defaults, not a zxcvbn replacement —
 * say so, and the README does.
 */
import { PolicyError } from "./errors.js";

export interface StrengthReport {
  ok: boolean;
  length: number;
  bits: number;
  reasons: string[];
}

const COMMON = [
  "password", "passw0rd", "123456", "12345678", "qwerty", "qwertyuiop",
  "letmein", "welcome", "admin", "iloveyou", "abc123", "monkey", "dragon",
  "sunshine", "princess", "football", "password1", "changeme", "trustno1",
  "master", "hello", "charlie", "donald", "login", "starwars", "whatever",
  "superman", "batman", "hunter2", "hunter", "michael", "jennifer",
];

const SEQUENCES = [
  "abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl",
  "zxcvbnm",
];

function poolSize(pw: string): number {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  return Math.max(pool, 1);
}

function hasRepeatedRun(pw: string): boolean {
  return /(.)\1{2,}/.test(pw) || /(.{1,3})\1{2,}/.test(pw);
}

/** True if any 4-char window of the passphrase is a known key sequence. */
function hasSequence(pw: string): boolean {
  const lower = pw.toLowerCase();
  for (const seq of SEQUENCES) {
    for (let i = 0; i + 4 <= seq.length; i++) {
      if (lower.includes(seq.slice(i, i + 4))) return true;
    }
  }
  return false;
}

export function evaluatePassphrase(pw: string): StrengthReport {
  const reasons: string[] = [];
  if (pw.length === 0) {
    return { ok: false, length: 0, bits: 0, reasons: ["passphrase is empty"] };
  }
  let bits = pw.length * Math.log2(poolSize(pw));

  // Multiplicity penalty: 20 characters drawn from 1 distinct letter is not
  // 20 characters of entropy. Scales bits by the fraction of distinct chars.
  const unique = new Set(pw).size;
  bits *= unique / pw.length;

  const lower = pw.toLowerCase();
  if (COMMON.includes(lower)) {
    bits = Math.min(bits, 10);
    reasons.push("matches a well-known leaked password");
  } else {
    // "Password123!" is "password" wearing a hat: strip non-letters, recheck,
    // and also penalise passphrases that merely START with a leaked word.
    const stripped = lower.replace(/[^a-z]/g, "");
    if (COMMON.includes(stripped)) {
      bits = Math.min(bits, 10);
      reasons.push("is a well-known leaked password with decoration");
    } else if (COMMON.some((c) => c.length >= 5 && stripped.startsWith(c))) {
      bits *= 0.5;
      reasons.push("begins with a well-known leaked password");
    }
  }
  if (hasRepeatedRun(pw)) {
    bits *= 0.6;
    reasons.push("contains repeated characters or a short repeated pattern");
  }
  if (hasSequence(pw)) {
    bits *= 0.4;
    reasons.push("contains a keyboard or alphabetical sequence");
  }
  const classes =
    (/[a-z]/.test(pw) ? 1 : 0) + (/[A-Z]/.test(pw) ? 1 : 0) +
    (/[0-9]/.test(pw) ? 1 : 0) + (/[^A-Za-z0-9]/.test(pw) ? 1 : 0);
  if (classes === 1) {
    bits *= 0.8;
    reasons.push("single character class");
  }
  bits = Math.floor(bits);

  const ok = pw.length >= 12 && bits >= 55;
  if (pw.length < 12) reasons.unshift(`length ${pw.length} is below the 12-character minimum`);
  if (ok) reasons.length = 0;
  return { ok, length: pw.length, bits, reasons };
}

/**
 * Enforce the policy. `force` downgrades refusal to a printed warning.
 * warn is injected so cli.ts controls the message channel (stderr).
 */
export function enforceStrength(
  pw: string,
  force: boolean,
  warn: (msg: string) => void
): StrengthReport {
  const report = evaluatePassphrase(pw);
  if (report.ok) return report;
  const detail = report.reasons.join("; ");
  if (force) {
    warn(
      `WARNING: passphrase is below the strength policy (${detail}). ` +
        `--force was given, so the weak passphrase was accepted. ` +
        `Offline attackers with the vault file get an easier job.`
    );
    return report;
  }
  throw new PolicyError(
    `passphrase rejected: ${detail}. Policy requires >=12 characters and ` +
      `>=55 estimated bits. Use a longer passphrase, or --force to override ` +
      `with a warning.`
  );
}
