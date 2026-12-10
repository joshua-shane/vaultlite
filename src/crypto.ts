/**
 * vaultlite crypto core — node:crypto ONLY, construction documented in
 * README.md ("CRYPTO"). Read this file alongside that section.
 *
 *   - Key derivation: scrypt(passphrase, 16-byte random salt) -> 32-byte key.
 *     Default parameters N=2^15, r=8, p=1 (OWASP Password Hashing Competition
 *     era minimum guidance for interactive logins; ~32 MiB memory cost makes
 *     offline GPU cracking expensive without locking up a CLI).
 *   - Encryption: AES-256-GCM per record. 12-byte IV drawn fresh from
 *     crypto.randomBytes for EVERY record on every write — never reused.
 *     GCM authenticates: decryption verifies the 16-byte tag before a single
 *     plaintext byte is handed back.
 *   - Domain separation: each ciphertext is bound via additional authenticated
 *     data (AAD) to the format version, its slot purpose, its index, and the
 *     file salt. Ciphertext cannot be moved between files, slots, or records
 *     and still authenticate.
 *   - Verifier: a fixed-known plaintext record encrypted under the same key
 *     with its own IV; the GCM tag check plus a timingSafeEqual comparison of
 *     the recovered plaintext decides "wrong passphrase" from "corrupt file".
 *   - Hygiene: derived key material is wiped (fill(0)) as soon as an
 *     operation finishes; plaintext only ever lives in explicitly returned
 *     buffers the caller is responsible for.
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from "node:crypto";
import { AuthError } from "./errors.js";

/** scrypt parameters, stored in the file header so they can evolve. */
export interface KdfParams {
  /** scrypt cost N = 2^logN. Stored as logN (one byte) in the header. */
  logN: number;
  r: number;
  p: number;
}

/**
 * The SHIPPED defaults used by `init`. tests/crypto.test.js asserts these
 * exact values, and asserts that nothing in the test suite changes them:
 * the fast TEST_KDF below must never become the shipped config.
 */
export const DEFAULT_KDF: Readonly<KdfParams> = Object.freeze({
  logN: 15, // N = 32768
  r: 8,
  p: 1,
});

/**
 * Fast parameters for the automated test suite ONLY (imported by tests via
 * an explicit opt-in argument). ~4x cheaper than the default so hundreds of
 * derivations stay quick. Never a default for any real vault file.
 */
export const TEST_KDF: Readonly<KdfParams> = Object.freeze({
  logN: 12, // N = 4096
  r: 8,
  p: 1,
});

export const SALT_LEN = 16;
export const IV_LEN = 12; // 96-bit GCM nonce — the size the spec recommends
export const KEY_LEN = 32; // AES-256
export const TAG_LEN = 16; // GCM auth tag

export const CIPHER = "aes-256-gcm";

/** Known plaintext of the verifier record; compared with timingSafeEqual. */
export const VERIFIER_PLAINTEXT = Buffer.from("vaultlite:v1:verifier", "utf8");

export function newSalt(): Buffer {
  return randomBytes(SALT_LEN);
}

/** A fresh 96-bit IV per record per write. Callers must never cache these. */
export function newIv(): Buffer {
  return randomBytes(IV_LEN);
}

/**
 * scrypt memory budget for a given parameter set, plus headroom. Node's
 * scrypt defaults maxmem to 32 MiB, which the DEFAULT logN=15,r=8 set
 * legitimately exceeds — passing this is required, not optional tuning.
 */
export function scryptMaxmem(kdf: KdfParams): number {
  const n = 2 ** kdf.logN;
  return 128 * n * kdf.r * 2 + (1 << 20);
}

/** Derive the 256-bit vault key. The caller must wipe the result. */
export function deriveKey(
  passphrase: string,
  salt: Buffer,
  kdf: KdfParams
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(
      Buffer.from(passphrase, "utf8"),
      salt,
      KEY_LEN,
      { N: 2 ** kdf.logN, r: kdf.r, p: kdf.p, maxmem: scryptMaxmem(kdf) },
      (err, key) => (err ? reject(err) : resolve(key))
    );
  });
}

/**
 * Additional authenticated data: binds a ciphertext to this format version,
 * a purpose ("verifier" or "record"), its slot index, and the file salt.
 */
export function aadFor(
  formatVersion: number,
  purpose: "verifier" | "record",
  index: number,
  salt: Buffer
): Buffer {
  return Buffer.from(`VLTV|v${formatVersion}|${purpose}|${index}|${salt.toString("hex")}`, "utf8");
}

/**
 * Encrypt one plaintext under key/iv with AAD. Returns ciphertext||tag.
 * An empty AAD is a bug, not an option — every call site passes one.
 */
export function encryptRecord(
  key: Buffer,
  iv: Buffer,
  plaintext: Buffer,
  aad: Buffer
): Buffer {
  if (iv.length !== IV_LEN) throw new Error("iv must be 12 bytes");
  if (key.length !== KEY_LEN) throw new Error("key must be 32 bytes");
  const cipher = createCipheriv(CIPHER, key, iv, { authTagLength: TAG_LEN });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([ct, cipher.getAuthTag()]);
}

/**
 * Decrypt one record. The GCM tag is verified by final(); a mismatch means
 * wrong key OR tampering, and NO plaintext is returned either way.
 */
export function decryptRecord(
  key: Buffer,
  iv: Buffer,
  blob: Buffer,
  aad: Buffer
): Buffer {
  if (blob.length < TAG_LEN) {
    throw new AuthError("record is too short to contain an auth tag");
  }
  if (iv.length !== IV_LEN) throw new Error("iv must be 12 bytes");
  const ct = blob.subarray(0, blob.length - TAG_LEN);
  const tag = blob.subarray(blob.length - TAG_LEN);
  const decipher = createDecipheriv(CIPHER, key, iv, { authTagLength: TAG_LEN });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    // Do not surface the crypto stack: an attacker learns nothing from it and
    // a user learns more from the one-line explanation in cli.ts.
    throw new AuthError("GCM authentication tag mismatch");
  }
}

/**
 * Constant-time equality of two equal-length buffers. For different lengths
 * still consume comparable work and return false, never throw.
 */
export function constantTimeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) {
    // Hash both sides to fixed length so the comparison below still runs and
    // length differences do not shortcut the timing profile.
    return timingSafeEqual(
      createHash("sha256").update(a).digest(),
      createHash("sha256").update(b).digest()
    );
  }
  return timingSafeEqual(a, b);
}

/** Overwrite sensitive buffer contents in place. Best effort, documented. */
export function wipe(buf: Buffer | null | undefined): void {
  if (buf && Buffer.isBuffer(buf)) buf.fill(0);
}
