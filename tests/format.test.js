/**
 * File framing strictness. The vault NEVER answers a structurally-broken
 * question with 0 (clean) or 1 (refused): it answers 2 (unknown).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { parse, serialize, CorruptVaultError, SALT_LEN, IV_LEN, TAG_LEN } from "../dist/index.js";

function validFile() {
  const rec = (n) => ({ iv: Buffer.alloc(IV_LEN, n), ct: Buffer.concat([Buffer.alloc(32, n), Buffer.alloc(TAG_LEN)]) });
  return {
    kdf: { logN: 12, r: 8, p: 1 },
    salt: Buffer.alloc(SALT_LEN, 7),
    verifier: rec(1),
    records: [rec(2), rec(3)],
  };
}

test("roundtrip preserves every header field and record", () => {
  const f = validFile();
  const back = parse(serialize(f));
  assert.deepEqual(back.kdf, f.kdf);
  assert.ok(back.salt.equals(f.salt));
  assert.equal(back.records.length, 2);
  assert.ok(back.records[0].ct.equals(f.records[0].ct));
  assert.ok(back.verifier.iv.equals(f.verifier.iv));
});

test("empty record list is legal (a fresh vault)", () => {
  const f = validFile();
  f.records = [];
  const back = parse(serialize(f));
  assert.equal(back.records.length, 0);
});

test("oversized declared lengths and record counts are rejected, not allocated", () => {
  const f = validFile();
  f.records[0].ct = Buffer.alloc(2 * 1024 * 1024); // over the 1 MiB ceiling
  assert.throws(() => serialize(f), /too large/);

  // Forge a file claiming 4 billion records: framing must reject the count.
  const g = validFile();
  const bytes = serialize(g);
  // record count sits right after the verifier framing; easier to assert via
  // a crafted buffer: magic+version+kdf+salt then verifier, then count.
  const countOffset = 25 + IV_LEN + 4 + g.verifier.ct.length;
  bytes.writeUInt32BE(70000, countOffset); // > MAX_RECORDS (65536)
  assert.throws(() => parse(bytes), (e) => e instanceof CorruptVaultError && /ceiling/.test(e.message));
});

test("implausible kdf parameter bytes are corruption, not a slow boot", () => {
  const bytes = serialize(validFile());
  bytes.writeUInt8(0, 6); // logN = 0
  assert.throws(() => parse(bytes), (e) => e instanceof CorruptVaultError && /implausible/.test(e.message));
});
