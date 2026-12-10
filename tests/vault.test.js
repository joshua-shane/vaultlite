/**
 * Vault-level security properties from the spec:
 *   - tampering with one ciphertext byte fails authentication
 *   - wrong passphrase fails
 *   - the same plaintext yields different ciphertext across two vaults
 *   - change-password changes ALL stored bytes
 *   - the file never contains the plaintext or the passphrase
 *   - corrupt/truncated files fail loudly and never partially decrypt
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  Vault,
  parse,
  serialize,
  TEST_KDF,
  newSalt,
  CorruptVaultError,
  AuthError,
} from "../dist/index.js";

const OLD = "old-passphrase-for-tests-91";
const NEW = "brand-new-passphrase-for-tests-77";

async function buildVault(passphrase, entries = []) {
  const v = Vault.createEmpty(TEST_KDF);
  for (const [k, val] of entries) v.set(k, val);
  return { v, bytes: await v.seal(passphrase) };
}

test("roundtrip: seal -> parse -> open recovers every entry", async () => {
  const { bytes } = await buildVault(OLD, [
    ["DB_URL", "postgres://db.internal:5432/prod"],
    ["API_TOKEN", "a-moderately-long-random-looking-value-9f3"],
  ]);
  const back = await Vault.open(parse(bytes), OLD);
  assert.equal(back.size, 2);
  assert.equal(back.find("DB_URL").value, "postgres://db.internal:5432/prod");
});

test("single-byte ciphertext tampering fails authentication (loud, complete)", async () => {
  const { v, bytes } = await buildVault(OLD, [["KEY1", "value-one"], ["KEY2", "value-two"]]);
  const file = parse(bytes);
  // Flip one bit in the LAST record's ciphertext body.
  const ct = file.records[1].ct;
  ct[Math.floor(ct.length / 2)] ^= 0x01;
  const tampered = serialize({ ...file, records: file.records });
  await assert.rejects(
    Vault.open(parse(tampered), OLD),
    (err) => err instanceof AuthError && err.exitCode === 1,
    "tamper must surface as AuthError, exit 1"
  );
  void v;
});

test("record swaps across slots fail authentication (AAD binding)", async () => {
  const { bytes } = await buildVault(OLD, [["KEY1", "value-one"], ["KEY2", "value-two"]]);
  const file = parse(bytes);
  const swapped = { ...file, records: [file.records[1], file.records[0]] };
  await assert.rejects(Vault.open(swapped, OLD), (err) => err instanceof AuthError,
    "swapping two whole records must not authenticate");
});

test("wrong passphrase fails with a clear AuthError, never partial data", async () => {
  const { bytes } = await buildVault(OLD, [["KEY1", "value-one"]]);
  await assert.rejects(
    Vault.open(parse(bytes), "totally-wrong-passphrase-00"),
    (err) => {
      assert.ok(err instanceof AuthError);
      assert.equal(err.exitCode, 1);
      assert.match(err.message, /wrong passphrase/i);
      return true;
    }
  );
});

test("same plaintext in two vaults produces different ciphertext (salt+IV randomisation)", async () => {
  const a = await buildVault(OLD, [["SAME_KEY", "identical value string 123"]]);
  const b = await buildVault(OLD, [["SAME_KEY", "identical value string 123"]]);
  assert.ok(!a.bytes.equals(b.bytes), "two vaults with identical content must not be byte-identical");
  const fa = parse(a.bytes);
  const fb = parse(b.bytes);
  assert.ok(!fa.salt.equals(fb.salt), "salts must differ");
  assert.ok(!fa.records[0].iv.equals(fb.records[0].iv), "IVs must differ");
  assert.ok(!fa.records[0].ct.equals(fb.records[0].ct), "ciphertexts must differ");
});

test("sealing twice without a password change still rotates IVs", async () => {
  const { v } = await buildVault(OLD, [["K", "v"]]);
  const s1 = await v.seal(OLD);
  const s2 = await v.seal(OLD);
  assert.ok(!s1.equals(s2), "IVs are drawn per write; byte-identical seals would risk nonce reuse");
});

test("change-password: new salt, new IVs, every record byte changes", async () => {
  const { v } = await buildVault(OLD, [["A", "alpha value"], ["B", "bravo value"], ["C", "charlie value"]]);
  const before = await v.seal(OLD);
  const fBefore = parse(before);

  v.salt = newSalt(); // what cmdChangePassword does
  const after = await v.seal(NEW);
  const fAfter = parse(after);

  assert.ok(!fBefore.salt.equals(fAfter.salt), "salt must be regenerated");
  assert.ok(!fBefore.verifier.iv.equals(fAfter.verifier.iv));
  assert.ok(!fBefore.verifier.ct.equals(fAfter.verifier.ct), "verifier bytes must change");
  assert.equal(fBefore.records.length, fAfter.records.length);
  for (let i = 0; i < fBefore.records.length; i++) {
    assert.ok(!fBefore.records[i].iv.equals(fAfter.records[i].iv), `record ${i} IV must change`);
    assert.ok(!fBefore.records[i].ct.equals(fAfter.records[i].ct), `record ${i} ciphertext must change`);
  }
  // The new file opens only with the new passphrase, old fails.
  const back = await Vault.open(fAfter, NEW);
  assert.equal(back.find("B").value, "bravo value");
  await assert.rejects(Vault.open(fAfter, OLD), (err) => err instanceof AuthError);
});

test("the vault file never contains plaintext values, keys, or the passphrase", async () => {
  const value = "super-secret-database-password-42";
  const key = "DATABASE_PASSWORD";
  const { bytes } = await buildVault(OLD, [[key, value]]);
  for (const probe of [value, key, OLD, "created", "modified", "accessed"]) {
    assert.ok(!bytes.includes(Buffer.from(probe, "utf8")),
      `vault bytes must not contain ${JSON.stringify(probe)}`);
  }
  // UTF-16 as well: some writers could leak wide strings.
  assert.ok(!bytes.includes(Buffer.from(value, "utf16le")));
});

test("truncated files fail as CorruptVaultError (exit 2), never as 'clean' or partial", async () => {
  const { bytes } = await buildVault(OLD, [["K", "v"]]);
  for (const cut of [1, 8, 24, 40, bytes.length - 5, bytes.length - 1]) {
    assert.throws(
      () => parse(bytes.subarray(0, cut)),
      (err) => err instanceof CorruptVaultError && err.exitCode === 2,
      `truncation at ${cut} must be corrupt, exit 2`
    );
  }
});

test("garbage after the last record fails loudly", async () => {
  const { bytes } = await buildVault(OLD, [["K", "v"]]);
  assert.throws(
    () => parse(Buffer.concat([bytes, Buffer.from("extra")])),
    (err) => err instanceof CorruptVaultError && /trailing bytes/.test(err.message)
  );
});

test("wrong magic and unknown format version are CorruptVaultError", async () => {
  const { bytes } = await buildVault(OLD, [["K", "v"]]);
  const badMagic = Buffer.from(bytes);
  badMagic.write("XXXX", 0);
  assert.throws(() => parse(badMagic), (err) => err instanceof CorruptVaultError && /magic/.test(err.message));
  const badVersion = Buffer.from(bytes);
  badVersion.writeUInt8(99, 4);
  assert.throws(() => parse(badVersion), (err) => err instanceof CorruptVaultError && /version/.test(err.message));
});

test("key name validation: env-var shaped or rejected", () => {
  const v = Vault.createEmpty(TEST_KDF);
  assert.doesNotThrow(() => v.set("GOOD_NAME1", "x"));
  assert.throws(() => v.set("bad name", "x"), (e) => e.exitCode === 2);
  assert.throws(() => v.set("1starts-with-digit", "x"), (e) => e.exitCode === 2);
  assert.throws(() => v.set("has-dash", "x"), (e) => e.exitCode === 2);
});

test("rename refuses collisions; unset refuses missing keys (exit 1)", () => {
  const v = Vault.createEmpty(TEST_KDF);
  v.set("ONE", "a");
  v.set("TWO", "b");
  assert.throws(() => v.rename("ONE", "TWO"), (e) => e.exitCode === 1);
  assert.throws(() => v.unset("THREE"), (e) => e.exitCode === 1);
  assert.doesNotThrow(() => v.rename("ONE", "THREE"));
});
