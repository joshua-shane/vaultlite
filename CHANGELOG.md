# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **`guard` no longer certifies content it never read.** Staged content above
  4 MiB was excluded from the content scan with no finding, and anything past the
  32 MiB `git show` buffer limit came back as `null` and was excluded the same
  way — so a credential in a generated bundle or a large vendored file passed a
  `pre-commit` hook that printed "guard clean" and exited 0. Content is now
  scanned at any size the index hands back (measured ~60 ms per 4 MiB), and a blob
  that cannot be read is a `high` `unscanned-content` finding rather than a pass.
- **`import` no longer corrupts escaped backslashes in double-quoted `.env`
  values.** Escapes were substituted one pass per sequence, so in
  `DB_PATH="C:\\new_folder"` the second backslash paired with the `n` and emitted
  a real newline: the stored value became `C:\` + LF + `ew_folder`. Escapes are
  consumed in one left-to-right pass now, and a genuine `\n` still expands.

## [0.1.0] - 2026-12-10

First release.

### Added

- **AES-256-GCM vault with scrypt-derived keys** (N=2^15, r=8, p=1; 16-byte
  random salt in the header, fresh 12-byte IV per record per write, GCM tag
  verified on every decrypt, per-record AAD binding to format version, slot
  index, and salt). `node:crypto` only, zero runtime dependencies.
- **Versioned file format** (`VLTV` magic + format version + KDF params + salt
  + framed records) with strict parsing: wrong magic, unknown version,
  truncated or trailing bytes fail as corrupt with exit 2, never silently.
- Commands: `init`, `set`, `get`, `list`, `unset`, `rename`, `run`, `export`,
  `import`, `audit`, `guard`/`pre-commit`, `change-password`, `rotate`.
- `run` injects vault entries into the child's environment only — never argv,
  never the parent shell — with `--only`/`--except` filtering and child exit
  code propagation.
- **Passphrase strength policy** (≥ 12 chars, ≥ 55 estimated bits, common-
  password/decoration/sequence penalties) with a loud `--force` escape hatch.
- **Redaction everywhere except explicit `get`** — previews keep only the
  first 6 and last 4 characters, matching the style of sibling scanner
  secretguard.
- `change-password` re-encrypts all records under a **new salt and fresh
  IVs**; verified by test that every stored byte changes and the old
  passphrase stops working.
- `guard`: git-index-based pre-commit tripwire — refuses staged vault files,
  plaintext-secrets filenames, and ten credential formats with structural
  validators. `audit`: passphrase strength, credential-shaped entries, file
  permissions, vault-in-git exposure, staleness.
- CI ergonomics: `VAULTLITE_FILE`, `VAULTLITE_PASSPHRASE_FILE`,
  `VAULTLITE_NEW_PASSPHRASE_FILE`, `--passphrase-from-file`, `--json`.
- Atomic 0600 vault writes (temp + fsync + rename with Windows retry).
- 69 tests (Node's built-in runner via `scripts/run-tests.mjs`, fully
  offline), including the crypto tamper/wrong-passphrase/randomisation/
  rekey/no-plaintext suite and a repo self-scan for credential-shaped
  literals.
- Generated command reference: `docs/COMMANDS.md` from the command registry
  (`npm run docs:commands`), with CI staleness enforcement.
