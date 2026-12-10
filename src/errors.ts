/**
 * Error taxonomy, mapped to the exit-code contract:
 *
 *   0  success / clean audit
 *   1  policy or authentication failure (wrong passphrase, auth-tag mismatch,
 *      guard/audit finding) — the vault refused, but the tool worked
 *   2  usage error, corrupt/truncated vault file, or internal failure —
 *      "the answer is unknown", CI must not read this as clean
 *
 * Messages are user-facing one-liners. cli.ts prints `message` for the
 * expected failure classes and NEVER a stack trace for them.
 */

export class VaultliteError extends Error {
  readonly exitCode: number;
  constructor(message: string, exitCode: number) {
    super(message);
    this.name = new.target.name;
    this.exitCode = exitCode;
  }
}

/** Bad flags, missing arguments, unknown commands. */
export class UsageError extends VaultliteError {
  constructor(message: string) {
    super(message, 2);
  }
}

/** I/O and internal failures the user cannot interpret as a clean result. */
export class InternalError extends VaultliteError {
  constructor(message: string) {
    super(message, 2);
  }
}

/**
 * The file is structurally invalid: bad magic, unknown format version,
 * truncated framing, garbage after the last record. Distinct from
 * AuthError because the answer to "is my secret intact?" is unknowable.
 */
export class CorruptVaultError extends VaultliteError {
  constructor(message: string) {
    super(message, 2);
  }
}

/**
 * Wrong passphrase, or a GCM auth-tag mismatch on a well-formed file.
 * Exit 1 with a clear single-line message; never a stack trace, never
 * partial plaintext.
 */
export class AuthError extends VaultliteError {
  constructor(message: string) {
    super(message, 1);
  }
}

/** A policy refused the action (weak passphrase, export into worktree...). */
export class PolicyError extends VaultliteError {
  constructor(message: string) {
    super(message, 1);
  }
}
