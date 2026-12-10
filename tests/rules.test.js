/**
 * Detection rules: every shape must fire, and realistic CLEAN content must
 * not. Same two-direction discipline as the sibling scanner.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { scanContent, valueLooksCredential, keyLooksCredential } from "../dist/index.js";
import { fake, pemFile } from "./values.mjs";

const fired = (file, text, rule) =>
  scanContent(file, text).some((f) => f.rule === rule);

test("each credential shape fires its rule", () => {
  assert.ok(fired("a.js", `const t = "${fake.githubToken}";`, "github-token"));
  assert.ok(fired("a.js", `key = "${fake.awsAccessKeyId}"`, "aws-access-key-id"));
  assert.ok(fired("a.js", `k="${fake.stripeLiveKey}"`, "stripe-live-key"));
  assert.ok(fired("a.json", `{"npm": "${fake.npmToken}"}`, "npm-token"));
  assert.ok(fired("a.env", `SLACK=${fake.slackToken}`, "slack-token"));
  assert.ok(fired("a.env", `GOOGLE=${fake.googleApiKey}`, "google-api-key"));
  assert.ok(fired("key.pem", pemFile(), "private-key-pem"));
  assert.ok(fired("a.txt", `url = ${fake.credUrl}`, "credential-url"));
  assert.ok(fired("a.env", fake.highEntropyAssignment, "generic-secret-assignment"));
});

test("findings are always redacted — never the whole secret", () => {
  const fs_ = scanContent("a.js", `const t = "${fake.githubToken}";`);
  assert.equal(fs_.length >= 1, true);
  for (const f of fs_) {
    assert.ok(!f.snippet.includes(fake.githubToken.slice(6, -4)));
    assert.match(f.snippet, /\*{8}/);
  }
});

test("realistic clean content produces zero findings", () => {
  const clean = [
    // npm integrity hashes: long base64, must not light up.
    `"integrity": "sha512-oXrvVC4o0ZFIabCDyzmPGmwdWJ6Cd4oY9toFHhCNhNLYS18nB6k9Qw=="`,
    // docs placeholders.
    "AWS_ACCESS_KEY_ID=<your-access-key-id>",
    "GITHUB_TOKEN=${{ secrets.GITHUB_TOKEN }}",
    "// read the token from process.env at runtime",
    `const url = "https://example.com/docs/getting-started";`,
    "import { createHash } from 'node:crypto';",
  ].join("\n");
  const findings = scanContent("clean-sample", clean);
  assert.deepEqual(findings.map((f) => `${f.rule}:${f.line}`), []);
});

test("valueLooksCredential: shapes yes, innocent values no", () => {
  assert.equal(valueLooksCredential(fake.githubToken), "github-token");
  assert.equal(valueLooksCredential(fake.stripeLiveKey), "stripe-live-key");
  assert.equal(valueLooksCredential("just a friendly config string"), null);
  assert.equal(valueLooksCredential("short"), null);
});

test("keyLooksCredential matches names, not values", () => {
  assert.ok(keyLooksCredential("STRIPE_API_KEY"));
  assert.ok(keyLooksCredential("db_password"));
  assert.ok(!keyLooksCredential("APP_PORT"));
});
