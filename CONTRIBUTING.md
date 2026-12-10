# Contributing

vaultlite is small on purpose: `node:crypto` only, zero runtime dependencies,
and a file format with an explicit version byte. Keep it that way.

## Layout

- `src/crypto.ts` — KDF, AEAD, AAD binding, verifier, buffer wiping.
- `src/format.ts` — strict binary framing for the versioned file.
- `src/vault.ts` — decrypted vault model + seal/open.
- `src/vaultfile.ts` — path resolution, atomic 0600 writes.
- `src/commands.ts` / `src/cli.ts` — one function per command; argv parsing
  and the exit-code error boundary live in `cli.ts`.
- `src/secretrules.ts` / `src/guard.ts` / `src/audit.ts` — the detection and
  reporting surfaces.
- `src/commands-meta.ts` — the command registry feeding `--help` and
  `docs/COMMANDS.md`.

## Non-negotiable rules

1. **Never add a runtime dependency.** The zero-dep property is the product.
   If something feels impossible with `node:crypto`, it is probably a sign it
   does not belong in 0.x.
2. **Never weaken the crypto defaults.** Changing scrypt parameters, IV
   handling, AAD construction, or the verifier is a **format-version** change,
   and needs a migration path and tests for old files. `DEFAULT_KDF` is frozen
   and asserted in `tests/crypto.test.js`.
3. **Never let plaintext reach an unlisted output.** The only plaintext
   surfaces are `get`, `rotate` (once), `export` (warned), and `run`'s child
   environment. New output paths use `preview()` — first 6, last 4.
4. **Exit codes are a contract** (`src/errors.ts`): auth failure → 1, corrupt
   file → 2, and no stack traces for expected failures. If a change makes a
   corrupt vault exit 0, it is wrong.
5. **No credential-shaped literals in tracked files — ever.** GitHub Push
   Protection rejects them and a security tool whose repo trips scanners is
   not credible. Assemble synthetic values from fragments in
   `tests/values.mjs` at run time, and keep `npm run test`'s self-scan and CI
   `scripts/self-scan.mjs` green.

## Adding or changing a command

1. Implement in `src/commands.ts`.
2. Add/update its entry in `src/commands-meta.ts` (usage, summary, exit
   codes). The registry test fails if `--help` and the registry drift.
3. `npm run docs:commands` regenerates `docs/COMMANDS.md`; CI fails if it is
   stale, so commit it.
4. Cover it in `tests/cli.test.js` at minimum for: happy path, exit codes,
   and that non-`get` output is redacted.

## Tests

- `npm test` (build + `node scripts/run-tests.mjs`) must pass offline on
  Node 20 and 22 — no glob in test invocation, no network, no global state.
- Tests create vaults under `os.tmpdir()` and must `rmSync` them in
  `finally`.
- Use `TEST_KDF` (N=2^12) only via explicit library arguments; anything
  asserting the shipped format must go through the real `init`.

## Before opening a PR

```bash
npm run typecheck && npm test && npm run docs:commands
node scripts/self-scan.mjs
```
