/**
 * Passphrase strength policy — the gate `init` and `change-password` run,
 * with the documented thresholds (>=12 chars, >=55 estimated bits).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluatePassphrase, enforceStrength } from "../dist/index.js";
import { PolicyError } from "../dist/index.js";

test("short passphrases are refused", () => {
  assert.equal(evaluatePassphrase("Sh0rt!x").ok, false);
});

test("known leaked passwords are refused regardless of length", () => {
  assert.equal(evaluatePassphrase("password").ok, false);
  assert.equal(evaluatePassphrase("Password123!").ok, false);
});

test("single-class long-but-boring passphrases are refused", () => {
  assert.equal(evaluatePassphrase("aaaaaaaaaaaaaaaaaaaa").ok, false);
  assert.equal(evaluatePassphrase("abcdefghij1234567890").ok, false); // runs + sequence
});

test("four-random-words style passes", () => {
  assert.equal(evaluatePassphrase("elevate horse battery staple ninety").ok, true);
});

test("mixed-class 12+ char passphrases pass", () => {
  assert.equal(evaluatePassphrase("Zk9!mq2$Wp47vx").ok, true);
});

test("enforceStrength throws exit-1 unless --force, which warns", () => {
  const warns = [];
  assert.throws(
    () => enforceStrength("password", false, (m) => warns.push(m)),
    (e) => e instanceof PolicyError && e.exitCode === 1
  );
  const report = enforceStrength("password", true, (m) => warns.push(m));
  assert.equal(report.ok, false);
  assert.equal(warns.length, 1);
  assert.match(warns[0], /WARNING/);
});
