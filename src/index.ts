/**
 * Library surface. The CLI is the product; this exists so tooling (and the
 * test suite) can use the crypto/vault/guard primitives directly without
 * spawning processes. Anything that handles plaintext is opt-in and named.
 */
export {
  DEFAULT_KDF,
  TEST_KDF,
  deriveKey,
  encryptRecord,
  decryptRecord,
  aadFor,
  constantTimeEqual,
  wipe,
  newSalt,
  newIv,
  scryptMaxmem,
  CIPHER,
  SALT_LEN,
  IV_LEN,
  KEY_LEN,
  TAG_LEN,
  VERIFIER_PLAINTEXT,
} from "./crypto.js";
export type { KdfParams } from "./crypto.js";
export { MAGIC, FORMAT_VERSION, parse, serialize } from "./format.js";
export type { VaultFile, StoredRecord } from "./format.js";
export { Vault, KEY_PATTERN, assertKeyName, parseFileBytes } from "./vault.js";
export type { VaultRecord } from "./vault.js";
export { preview, redactLine } from "./redact.js";
export { evaluatePassphrase, enforceStrength } from "./strength.js";
export type { StrengthReport } from "./strength.js";
export { SECRET_RULES, scanContent, keyLooksCredential, valueLooksCredential, shannon } from "./secretrules.js";
export type { GuardFinding, SecretRule } from "./secretrules.js";
export { runGuard } from "./guard.js";
export type { GuardReport } from "./guard.js";
export { runAudit, auditFails } from "./audit.js";
export type { AuditFinding, AuditResult } from "./audit.js";
export { parseEnvFile } from "./dotenv.js";
export type { EnvEntry } from "./dotenv.js";
export { resolveVaultPath, loadVault, saveVault, DEFAULT_VAULT_BASENAME } from "./vaultfile.js";
export { UsageError, InternalError, CorruptVaultError, AuthError, PolicyError, VaultliteError } from "./errors.js";
export { COMMANDS } from "./commands-meta.js";
export type { CommandMeta } from "./commands-meta.js";
export { VERSION } from "./version.js";
