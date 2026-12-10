/**
 * The decrypted vault model. Plaintext records live ONLY inside a Vault
 * instance in memory; seal() re-encrypts everything with a fresh IV per
 * record, and no method ever writes a plaintext value to disk or logs one.
 */
import { AuthError, PolicyError, UsageError } from "./errors.js";
import {
  DEFAULT_KDF,
  VERIFIER_PLAINTEXT,
  aadFor,
  constantTimeEqual,
  decryptRecord,
  deriveKey,
  encryptRecord,
  newIv,
  newSalt,
  wipe,
} from "./crypto.js";
import type { KdfParams } from "./crypto.js";
import type { VaultFile } from "./format.js";
import { FORMAT_VERSION, parse, serialize } from "./format.js";

export interface VaultRecord {
  key: string;
  value: string;
  /** ISO timestamps — metadata is inside the ciphertext, not the header. */
  created: string;
  modified: string;
  accessed: string;
}

/** Secret names double as environment variable names: restrict them. */
export const KEY_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function assertKeyName(key: string): void {
  if (!KEY_PATTERN.test(key)) {
    throw new UsageError(
      "invalid key name " +
        JSON.stringify(key) +
        ": use letters, digits, and underscores, not starting with a " +
        "digit (the key must be a valid environment variable name)"
    );
  }
  if (key.length > 256) throw new UsageError("key name too long (max 256)");
}

function now(): string {
  return new Date().toISOString();
}

export class Vault {
  kdf: KdfParams;
  salt: Buffer;
  records: VaultRecord[];

  constructor(kdf: KdfParams, salt: Buffer, records: VaultRecord[] = []) {
    this.kdf = kdf;
    this.salt = salt;
    this.records = records;
  }

  static createEmpty(kdf: KdfParams = DEFAULT_KDF): Vault {
    return new Vault({ ...kdf }, newSalt(), []);
  }

  /** Number of stored entries. */
  get size(): number {
    return this.records.length;
  }

  find(key: string): VaultRecord | undefined {
    return this.records.find((r) => r.key === key);
  }

  require(key: string): VaultRecord {
    const rec = this.find(key);
    if (!rec) throw new PolicyError(`no entry named ${key} in this vault`);
    return rec;
  }

  set(key: string, value: string): { created: boolean } {
    assertKeyName(key);
    const existing = this.find(key);
    if (existing) {
      existing.value = value;
      existing.modified = now();
      existing.accessed = now();
      return { created: false };
    }
    this.records.push({
      key,
      value,
      created: now(),
      modified: now(),
      accessed: now(),
    });
    return { created: true };
  }

  unset(key: string): void {
    this.require(key);
    this.records = this.records.filter((r) => r.key !== key);
  }

  rename(oldKey: string, newKey: string): void {
    const rec = this.require(oldKey);
    assertKeyName(newKey);
    if (oldKey === newKey) throw new UsageError("old and new key are identical");
    if (this.find(newKey)) {
      throw new PolicyError(`cannot rename ${oldKey}: ${newKey} already exists`);
    }
    rec.key = newKey;
    rec.modified = now();
  }

  touch(key: string): void {
    const rec = this.find(key);
    if (rec) rec.accessed = now();
  }

  /**
   * Encrypt every record (fresh salt is the caller's choice — changePassword
   * replaces it; plain saves keep the existing one) and return file bytes.
   * A derived key is wiped before this function returns.
   */
  async seal(passphrase: string): Promise<Buffer> {
    const key = await deriveKey(passphrase, this.salt, this.kdf);
    try {
      const verifier = this.encryptSlot(key, "verifier", 0, VERIFIER_PLAINTEXT);
      const records = this.records.map((rec, i) =>
        this.encryptSlot(key, "record", i, Buffer.from(encodeRecord(rec), "utf8"))
      );
      const file: VaultFile = { kdf: this.kdf, salt: this.salt, verifier, records };
      return serialize(file);
    } finally {
      wipe(key);
    }
  }

  private encryptSlot(
    key: Buffer,
    purpose: "verifier" | "record",
    index: number,
    plaintext: Buffer
  ) {
    const iv = newIv();
    const ct = encryptRecord(key, iv, plaintext, aadFor(FORMAT_VERSION, purpose, index, this.salt));
    return { iv, ct };
  }

  /**
   * Open a parsed file with a passphrase. The verifier is authenticated and
   * compared in constant time FIRST; only then are records decrypted. Every
   * record decrypts or the whole open fails — never a partial vault.
   */
  static async open(file: VaultFile, passphrase: string): Promise<Vault> {
    const key = await deriveKey(passphrase, file.salt, file.kdf);
    try {
      // 1. Verifier: wrong passphrase surfaces here as a tag mismatch.
      let recovered: Buffer;
      try {
        recovered = decryptRecord(
          key,
          file.verifier.iv,
          file.verifier.ct,
          aadFor(FORMAT_VERSION, "verifier", 0, file.salt)
        );
      } catch (err) {
        if (err instanceof AuthError) {
          throw new AuthError(
            "authentication failed: wrong passphrase (or the vault file was modified)"
          );
        }
        throw err;
      }
      if (!constantTimeEqual(recovered, VERIFIER_PLAINTEXT)) {
        throw new AuthError("authentication failed: verifier mismatch");
      }
      // 2. Records. Any single auth failure fails the entire open.
      const records = file.records.map((rec, i) => {
        let plain: Buffer;
        try {
          plain = decryptRecord(
            key,
            rec.iv,
            rec.ct,
            aadFor(FORMAT_VERSION, "record", i, file.salt)
          );
        } catch (err) {
          if (err instanceof AuthError) {
            throw new AuthError(
              `authentication failed at record ${i}: this vault is tampered or mismatched`
            );
          }
          throw err;
        }
        try {
          return decodeRecord(plain);
        } catch {
          throw new AuthError(`record ${i} decrypted but is not a valid entry`);
        }
      });
      return new Vault(file.kdf, file.salt, records);
    } finally {
      wipe(key);
    }
  }
}

/** vault file bytes -> parsed framing (structure only; no crypto here). */
export function parseFileBytes(buf: Buffer): VaultFile {
  return parse(buf);
}

function encodeRecord(rec: VaultRecord): string {
  return JSON.stringify({
    k: rec.key,
    v: rec.value,
    c: rec.created,
    m: rec.modified,
    a: rec.accessed,
  });
}

function decodeRecord(plain: Buffer): VaultRecord {
  const obj = JSON.parse(plain.toString("utf8")) as Record<string, unknown>;
  if (
    typeof obj.k !== "string" ||
    typeof obj.v !== "string" ||
    typeof obj.c !== "string" ||
    typeof obj.m !== "string" ||
    typeof obj.a !== "string"
  ) {
    throw new Error("record fields failed schema check");
  }
  assertKeyName(obj.k);
  return { key: obj.k, value: obj.v, created: obj.c, modified: obj.m, accessed: obj.a };
}
