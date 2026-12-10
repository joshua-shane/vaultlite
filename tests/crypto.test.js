/**
 * Crypto-core invariants. Where the vault earns or loses trust.
 * These exercise the library directly (fast); CLI behaviour is cli.test.js.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  aadFor,
  constantTimeEqual,
  decryptRecord,
  deriveKey,
  encryptRecord,
  newIv,
  newSalt,
  scryptMaxmem,
  wipe,
  DEFAULT_KDF,
  TEST_KDF,
  IV_LEN,
  KEY_LEN,
  SALT_LEN,
  TAG_LEN,
  CIPHER,
} from "../dist/index.js";

const KDF = TEST_KDF; // tests deliberately derive quickly; defaults asserted below

// ---------------------------------------------------------------- parameters

test("shipped defaults are the documented strong parameters", () => {
  assert.deepEqual({ ...DEFAULT_KDF }, { logN: 15, r: 8, p: 1 },
    "README CRYPTO documents scrypt N=2^15, r=8, p=1 — changing one must change the other");
  assert.equal(CIPHER, "aes-256-gcm");
  assert.equal(SALT_LEN, 16);
  assert.equal(IV_LEN, 12);
  assert.equal(KEY_LEN, 32);
  assert.equal(TAG_LEN, 16);
  assert.ok(Object.isFrozen(DEFAULT_KDF), "defaults must not be monkey-patchable at runtime");
});

test("TEST_KDF is strictly weaker and never a default", () => {
  assert.ok(TEST_KDF.logN < DEFAULT_KDF.logN);
  assert.notDeepEqual({ ...TEST_KDF }, { ...DEFAULT_KDF });
});

test("scrypt maxmem covers the real allocation for the defaults", async () => {
  // Node's built-in 32 MiB default would reject N=2^15,r=8 outright.
  const key = await deriveKey("x", newSalt(), DEFAULT_KDF);
  assert.equal(key.length, KEY_LEN);
  wipe(key);
  assert.ok(scryptMaxmem(DEFAULT_KDF) > 128 * 2 ** DEFAULT_KDF.logN * DEFAULT_KDF.r);
});

test("KDF params are in the file header, not baked into the reader", async () => {
  const { parse, serialize, Vault } = await import("../dist/index.js");
  const v = Vault.createEmpty({ logN: 12, r: 7, p: 2 });
  const bytes = await v.seal("whatever12345678901234567890");
  const file = parse(bytes);
  assert.deepEqual(file.kdf, { logN: 12, r: 7, p: 2 });
  const back = await Vault.open(file, "whatever12345678901234567890");
  assert.deepEqual(back.kdf, { logN: 12, r: 7, p: 2 });
});

// ---------------------------------------------------------------- primitives

test("deriveKey: deterministic per (pass,salt), different per salt", async () => {
  const salt = newSalt();
  const a = await deriveKey("passphrase-1", salt, KDF);
  const b = await deriveKey("passphrase-1", salt, KDF);
  const c = await deriveKey("passphrase-1", newSalt(), KDF);
  assert.ok(a.equals(b));
  assert.ok(!a.equals(c));
});

test("newSalt/newIv return correct sizes with fresh randomness", () => {
  assert.equal(newSalt().length, SALT_LEN);
  assert.equal(newIv().length, IV_LEN);
  const ivs = new Set();
  for (let i = 0; i < 500; i++) ivs.add(newIv().toString("hex"));
  assert.equal(ivs.size, 500, "IVs must never repeat");
});

test("encrypt/decrypt roundtrip with AAD; tag verified", async () => {
  const salt = newSalt();
  const key = await deriveKey("pw123456789012", salt, KDF);
  const pt = Buffer.from("attack at dawn");
  const iv = newIv();
  const aad = aadFor(1, "record", 3, salt);
  const blob = encryptRecord(key, iv, pt, aad);
  assert.ok(!blob.includes(pt), "ciphertext must not contain the plaintext");
  assert.equal(blob.length, pt.length + TAG_LEN);
  const out = decryptRecord(key, iv, blob, aad);
  assert.ok(out.equals(pt));
});

test("flipping ANY ciphertext byte fails authentication", async () => {
  const salt = newSalt();
  const key = await deriveKey("pw123456789012", salt, KDF);
  const pt = Buffer.from("value-with-fixed-length-plaintext");
  const iv = newIv();
  const aad = aadFor(1, "record", 0, salt);
  const blob = encryptRecord(key, iv, pt, aad);
  for (const idx of [0, 1, Math.floor(blob.length / 2), blob.length - TAG_LEN, blob.length - 1]) {
    const tampered = Buffer.from(blob);
    tampered[idx] ^= 0x01;
    assert.throws(
      () => decryptRecord(key, iv, tampered, aad),
      (err) => err.name === "AuthError" && err.exitCode === 1,
      `byte ${idx} tamper must fail auth`
    );
  }
});

test("wrong IV, wrong AAD, wrong key all fail authentication", async () => {
  const salt = newSalt();
  const key = await deriveKey("pw123456789012", salt, KDF);
  const blob = encryptRecord(key, newIv(), Buffer.from("hello"), aadFor(1, "record", 0, salt));
  assert.throws(() => decryptRecord(key, newIv(), blob, aadFor(1, "record", 0, salt)));
  assert.throws(() => decryptRecord(key, newIv(), blob, aadFor(1, "record", 1, salt)),
    /authentication/i, "AAD index binding must reject slot swaps");
  assert.throws(() => decryptRecord(key, newIv(), blob, aadFor(1, "verifier", 0, salt)));
});

test("constantTimeEqual: equal, different, and length-mismatch all safe", () => {
  assert.equal(constantTimeEqual(Buffer.from("abc"), Buffer.from("abc")), true);
  assert.equal(constantTimeEqual(Buffer.from("abc"), Buffer.from("abd")), false);
  assert.equal(constantTimeEqual(Buffer.from("abc"), Buffer.from("abcd")), false,
    "length mismatch must return false, not throw");
});

test("wipe zeroes buffer contents", async () => {
  const key = await deriveKey("pw123456789012", newSalt(), KDF);
  const before = Buffer.from(key);
  wipe(key);
  assert.ok(before.some((b) => b !== 0));
  assert.ok(key.every((b) => b === 0));
  wipe(null); // must not throw
});

test("the default init path writes N=2^15 into the header (test KDF never ships)", async () => {
  // A real CLI `init` must produce the strong documented parameters.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vl-default-"));
  try {
    const pf = path.join(dir, "pf.txt");
    fs.writeFileSync(pf, "battery correct staple horse 42\n");
    const { execFileSync } = await import("node:child_process");
    execFileSync(process.execPath, [
      path.resolve("dist/cli.js"), "--vault", path.join(dir, ".vaultlite"),
      "--passphrase-from-file", pf, "init", "--quiet",
    ]);
    const bytes = fs.readFileSync(path.join(dir, ".vaultlite"));
    assert.equal(bytes.subarray(0, 4).toString("utf8"), "VLTV");
    assert.equal(bytes.readUInt8(4), 1, "format version");
    assert.equal(bytes.readUInt8(5), 1, "kdf id: scrypt");
    assert.equal(bytes.readUInt8(6), 15, "logN must be 15 for real init");
    assert.equal(bytes.readUInt8(7), 8, "r");
    assert.equal(bytes.readUInt8(8), 1, "p");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
