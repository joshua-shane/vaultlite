/**
 * Versioned vault file format. Everything after the magic is opaque
 * ciphertext; the header exists so the format can evolve without guessing.
 *
 *   offset  size  field
 *   0       4     magic "VLTV"
 *   4       1     format version (currently 1)
 *   5       1     KDF id (1 = scrypt)
 *   6       1     scrypt log2(N)
 *   7       1     scrypt r
 *   8       1     scrypt p
 *   9       16    salt (random, per file)
 *   25      12    verifier IV
 *   37      4     verifier ciphertext length (uint32BE, includes 16B tag)
 *   41      n     verifier ciphertext||tag
 *   ...     4     record count (uint32BE)
 *   per record:
 *           12    IV (random, never reused)
 *           4     ciphertext length (uint32BE, includes 16B tag)
 *           n     ciphertext||tag of JSON {k,v,c,m,a}
 *
 * Parsing is strict: bad magic, unknown version, truncated framing, an
 * out-of-range length, or garbage after the final record ALL raise
 * CorruptVaultError (exit 2). The parser never invents defaults for bytes it
 * cannot read, and never returns a partial record set.
 */
import { CorruptVaultError } from "./errors.js";
import type { KdfParams } from "./crypto.js";
import { IV_LEN, SALT_LEN, TAG_LEN } from "./crypto.js";

export const MAGIC = Buffer.from("VLTV", "utf8");
export const FORMAT_VERSION = 1;
export const KDF_SCRYPT = 1;

/** Hard framing ceilings: a vault record larger than this is a corrupt length field. */
export const MAX_RECORD_BYTES = 1 << 20; // 1 MiB
export const MAX_RECORDS = 1 << 16; // 65 536

export interface StoredRecord {
  iv: Buffer;
  ct: Buffer; // ciphertext || 16-byte GCM tag
}

export interface VaultFile {
  kdf: KdfParams;
  salt: Buffer;
  verifier: StoredRecord;
  records: StoredRecord[];
}

const HEADER_LEN = 4 + 1 + 1 + 1 + 1 + 1 + SALT_LEN; // 25

export function serialize(file: VaultFile): Buffer {
  const parts: Buffer[] = [];
  const header = Buffer.alloc(HEADER_LEN);
  MAGIC.copy(header, 0);
  header.writeUInt8(FORMAT_VERSION, 4);
  header.writeUInt8(KDF_SCRYPT, 5);
  header.writeUInt8(file.kdf.logN, 6);
  header.writeUInt8(file.kdf.r, 7);
  header.writeUInt8(file.kdf.p, 8);
  file.salt.copy(header, 9);
  if (file.salt.length !== SALT_LEN) throw new Error("salt must be 16 bytes");
  parts.push(header);

  parts.push(frameRecord(file.verifier, "verifier"));

  const count = Buffer.alloc(4);
  count.writeUInt32BE(file.records.length, 0);
  parts.push(count);
  file.records.forEach((rec, i) => parts.push(frameRecord(rec, `record ${i}`)));
  return Buffer.concat(parts);
}

function frameRecord(rec: StoredRecord, label: string): Buffer {
  if (rec.iv.length !== IV_LEN) throw new Error(`${label}: iv must be 12 bytes`);
  if (rec.ct.length < TAG_LEN) throw new Error(`${label}: ciphertext too short`);
  if (rec.ct.length > MAX_RECORD_BYTES) throw new Error(`${label}: ciphertext too large`);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(rec.ct.length, 0);
  return Buffer.concat([rec.iv, len, rec.ct]);
}

export function parse(buf: Buffer): VaultFile {
  const fail = (why: string): never => {
    throw new CorruptVaultError(
      `vault file is malformed or truncated: ${why}. ` +
        `Refusing to guess — restore from backup or re-init.`
    );
  };

  if (buf.length < HEADER_LEN + 4 + IV_LEN + TAG_LEN + 4) {
    fail(`file is ${buf.length} bytes, shorter than the minimum frame`);
  }
  if (!buf.subarray(0, 4).equals(MAGIC)) {
    fail("magic bytes are not 'VLTV' — this is not a vaultlite vault");
  }
  const version = buf.readUInt8(4);
  if (version !== FORMAT_VERSION) {
    fail(`format version ${version} is not supported by vaultlite ${FORMAT_VERSION}`);
  }
  const kdfId = buf.readUInt8(5);
  if (kdfId !== KDF_SCRYPT) fail(`unknown KDF id ${kdfId}`);
  const logN = buf.readUInt8(6);
  const r = buf.readUInt8(7);
  const p = buf.readUInt8(8);
  if (logN < 1 || logN > 30 || r < 1 || r > 18 || p < 1 || p > 64) {
    fail(`implausible scrypt parameters N=2^${logN} r=${r} p=${p}`);
  }
  const salt = Buffer.from(buf.subarray(9, HEADER_LEN));

  let off = HEADER_LEN;
  const readRecord = (label: string): StoredRecord => {
    if (off + IV_LEN + 4 > buf.length) fail(`${label}: truncated framing header`);
    const iv = Buffer.from(buf.subarray(off, off + IV_LEN));
    off += IV_LEN;
    const ctLen = buf.readUInt32BE(off);
    off += 4;
    if (ctLen < TAG_LEN) fail(`${label}: declared length ${ctLen} < auth tag size`);
    if (ctLen > MAX_RECORD_BYTES) fail(`${label}: declared length ${ctLen} exceeds ceiling`);
    if (off + ctLen > buf.length) fail(`${label}: declared ${ctLen} bytes, ${buf.length - off} present`);
    const ct = Buffer.from(buf.subarray(off, off + ctLen));
    off += ctLen;
    return { iv, ct };
  };

  const verifier = readRecord("verifier");
  if (off + 4 > buf.length) fail("missing record count");
  const count = buf.readUInt32BE(off);
  off += 4;
  if (count > MAX_RECORDS) fail(`declared record count ${count} exceeds ceiling`);

  const records: StoredRecord[] = [];
  for (let i = 0; i < count; i++) records.push(readRecord(`record ${i}`));
  if (off !== buf.length) {
    fail(`${buf.length - off} trailing bytes after the final record`);
  }
  return { kdf: { logN, r, p }, salt, verifier, records };
}
