# vaultlite

A local encrypted secrets vault for developers. Secrets live in one
AES-256-GCM encrypted file, get injected into a child process's environment
at run time, and never touch a commit — vaultlite's `guard` refuses them if
they try. No server, no database, **zero runtime dependencies**: `node:crypto`
and Node 20+ are the entire requirement.

![CI](https://github.com/joshua-shane/vaultlite/actions/workflows/ci.yml/badge.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **13 commands** · **69 passing tests** · **0 runtime dependencies** ·
> scrypt N=2^15 · AES-256-GCM per record

---

## What it does
- `init` / `set` / `get` / `list` / `unset` / `rename` — manage entries in one
  encrypted file. Every output except an explicit `get` shows a redacted
  preview (`tk_liv********1dA6`), the same first-6/last-4 style as its sibling
  scanner [secretguard](https://github.com/joshua-shane/secretguard).
- `run -- <cmd>` — spawn a command with vault entries **in its environment
  only**: never in argv, never in the parent shell.
- `guard` / `pre-commit` — a git hook that refuses a commit containing the
  vault file, a `.env`, or staged content shaped like a live credential.
- `audit` — hygiene report: weak passphrase, permission exposure, a vault
  file that would be committed, stale entries.
- `export` / `import` / `rotate` / `change-password` — the lifecycle edges.

## What it does NOT do

Blunt limits, because a security tool that oversells itself gets trusted
where it shouldn't be:

- **Not a secrets manager.** No access control, no per-secret policies, no
  audit trail, no team sharing, no MFA. One passphrase unlocks everything.
- **No recovery. A lost passphrase means lost secrets.** There is no reset
  link, no backup key, no escape hatch. If you cannot remember the
  passphrase, the vault's contents are cryptographically gone. Keep a
  separate backup of the vault file *and* store the passphrase somewhere
  that isn't only in your head.
- **Not protection against a compromised machine.** A keylogger captures the
  passphrase; anything running as you can read the decrypted child
  environment while a secret is in use.
- **No provider-side rotation.** `rotate` generates a strong value locally
  and stores it; *you* must go update it at GitHub/Stripe/whoever.
- **`run` injection is not isolation.** The child process inherits secrets
  in its environment, which is readable by anything running as the same
  user (on Windows, via the PEB; on Linux, via `/proc/<pid>/environ`).
- **The git guard is a write-side tripwire**, not a whole-repository scanner.
  For that, use [secretguard](https://github.com/joshua-shane/secretguard) —
  32+ format-validated detectors, SARIF output, history scanning. vaultlite
  stops secrets leaving the vault; it is not a rival to a scanner.
- **No sync, no devices.** It's a file. You can back it up with your normal
  file backup; it won't follow you between laptops by itself.

## Install

```bash
git clone https://github.com/joshua-shane/vaultlite && cd vaultlite
npm install
npm run build
npm link            # puts `vaultlite` (and `vl`) on your PATH
```

Node 20+ and nothing else — no Go/Rust binary to download, no GPG, no
container. The same command works on Windows, macOS, and Linux.

## Quickstart

All output below is real, from a Windows 11 / Node 24 session. The passphrase
and every value shown are fabricated test data.

```bash
$ vaultlite --vault $HOME/secrets/.vaultlite init
created vault C:\Users\you\AppData\Local\Temp\tmp.nmnMrJlFEu\.vaultlite
format v1 · scrypt N=2^15 r=8 p=1 · 0 entries
reminder: keep this file out of git (see: vaultlite guard)

$ printf 'demo-value-001\n' | vaultlite set API_TOKEN
stored API_TOKEN = demo-v********-001

$ vaultlite set DEPLOY_SSH_PASS
value for DEPLOY_SSH_PASS (input hidden):
stored DEPLOY_SSH_PASS = demo-v********-002

$ vaultlite list
KEY              VALUE                 MODIFIED                  ACCESSED
────────────────────────────────────────────────────────────────────────
API_TOKEN        demo-v********-001      2026-12-10T05:02:58.161Z  2026-12-10T05:02:58.161Z
DEPLOY_SSH_PASS  demo-v********-002      2026-12-10T05:02:58.461Z  2026-12-10T05:02:58.461Z

2 entries · format v1 · scrypt N=2^15 r=8 p=1 · created 2026-12-10T05:02:58.541Z

$ vaultlite get API_TOKEN          # the ONLY command that prints plaintext
demo-value-001
```

Running a command with the vault's entries as environment variables:

```bash
$ vaultlite run --quiet -- node -e 'console.log("child sees API_TOKEN =", process.env.API_TOKEN); console.log("secret in argv?", process.argv.slice(1).join(" ").includes(process.env.API_TOKEN))'
child sees API_TOKEN = demo-value-001
secret in argv? false
```

The vault file after those writes (414 bytes total; the demo values are
fabricated and deliberately not credential-shaped):

```bash
$ node -e 'const b=require("fs").readFileSync(process.argv[1]);console.log("contains plaintext value:", b.includes(Buffer.from("demo-value-001")));console.log("contains passphrase:", b.includes(Buffer.from("elevate horse battery staple ninety 42")));console.log("contains key names:", b.includes(Buffer.from("API_TOKEN")));' .vaultlite
contains plaintext value: false
contains passphrase: false
contains key names: false
```

Tamper with one ciphertext byte and the vault refuses to open — exit 1, one
line, no partial data, no stack trace:

```bash
$ node -e 'const f=require("fs"),p=".vaultlite",b=f.readFileSync(p);b[b.length-20]^=0xff;f.writeFileSync(p,b)'
$ vaultlite list
vaultlite: authentication failed at record 1: this vault is tampered or mismatched
(exit 1)
```

## Commands

| Command | Purpose |
| --- | --- |
| `init` | Create the vault file under a passphrase (hidden prompt on a TTY) |
| `set <KEY> [value]` | Store/update an entry; value from arg, piped stdin, or hidden prompt |
| `get <KEY>` | Print the plaintext — explicit request only |
| `list` | Keys with redacted previews + vault metadata |
| `unset <KEY>` / `rename <OLD> <NEW>` | Remove / rename (rename refuses collisions) |
| `run [--only K] [--except K] -- cmd…` | Spawn with entries in the child's ENV, never argv, never the parent |
| `export --format env\|json\|shell` | Plaintext file after an explicit warning; refuses inside a git worktree without `--force` |
| `import --from <file>` | Bulk-load a .env file; values are never echoed |
| `audit` | Weak/stale/credential-shaped entries, permission + git exposure |
| `guard` / `pre-commit` | Git staged-content tripwire |
| `change-password` | Re-encrypt everything under a new salt + fresh IVs |
| `rotate <KEY>` | New `randomBytes` value, printed exactly once |

Full per-command reference (generated from the registry, CI-enforced):
**[docs/COMMANDS.md](docs/COMMANDS.md)**.

## Flags

| Flag | Applies to | Notes |
| --- | --- | --- |
| `--vault <path>` | all | Vault file location; default `.vaultlite` in cwd |
| `--passphrase-from-file <p>` | all | CI-friendly; first non-empty line |
| `--passphrase <literal>` | all | **Warns loudly** — leaks via process listings and shell history |
| `VAULTLITE_FILE` / `VAULTLITE_PASSPHRASE_FILE` (env) | all | CI configuration without flags |
| `VAULTLITE_NEW_PASSPHRASE_FILE` (env) | `change-password` | The new passphrase must come from somewhere that isn't the unlock file |
| `--format env\|json\|shell`, `--output <file>` | `export` | |
| `--from <file>` | `import` | |
| `--only <KEY>` / `--except <KEY>` (repeatable) | `run` | Filter what gets injected |
| `--stale-days <n>` | `audit` | Default 90; 0 disables the staleness check |
| `--length <bytes>` | `rotate` | Default 32 bytes of entropy |
| `--force` | `init`, `change-password`, `export` | Weak passphrase / overwrite / worktree write — each warns |
| `--json`, `--quiet`, `--no-color`, `--help`, `--version` | all | |

## CRYPTO

The entire construction, so you can audit it instead of trusting it.
Implementation: [`src/crypto.ts`](src/crypto.ts),
[`src/format.ts`](src/format.ts), [`src/vault.ts`](src/vault.ts). Tests:
[`tests/crypto.test.js`](tests/crypto.test.js),
[`tests/vault.test.js`](tests/vault.test.js).

**Encryption — AES-256-GCM, per record.** Every entry (and the verifier) is
encrypted independently with a fresh **12-byte IV** drawn from
`crypto.randomBytes` on every write — IVs are never reused. GCM is an
authenticated mode: the 16-byte tag is verified on every decrypt, and a
mismatch surfaces as *one* exit-1 error. CBC and ECB are not implemented and
not offered; unauthenticated modes do not exist in this file.

**Key derivation — scrypt(N=2^15, r=8, p=1), 16-byte random salt in the file
header.** 2^15 is the low end of the OWASP recommendation for interactive
scrypt use: ~32 MiB and ~100 ms per unlock on a laptop — heavy enough to make
offline GPU cracking of a stolen file expensive, light enough that a CLI
doesn't feel broken. N, r, and p are *stored in the file header*, so a future
release can raise the default while still opening old vaults. Node's scrypt
`maxmem` default would reject these parameters; vaultlite passes an explicit
budget (see `scryptMaxmem`).

**AAD domain separation.** Each ciphertext authenticates additional data
binding it to `format version | purpose (verifier|record) | slot index | file
salt`. You cannot swap two records, move a record between files, or move a
record between slots and still pass verification — tested explicitly.

**Verifier record.** A fixed known plaintext, encrypted under the derived key
with its own IV. On unlock the verifier decrypts first and its plaintext is
compared with `timingSafeEqual` (length mismatches are hashed to a fixed
length first, so the comparison never short-circuits on length). A wrong
passphrase fails the GCM tag on the verifier — "wrong passphrase" and
"tampered file" are both loud, single-line, exit-1 errors; neither dumps a
stack trace and neither lets partial plaintext through.

**Versioned file format.** Magic `VLTV`, format version byte, KDF id, scrypt
params, salt, verifier framing, record count, then records. Framing parse is
strict: wrong magic, unknown version, truncated records, absurd declared
lengths, or trailing garbage all fail as *corrupt* with **exit 2** — an
unambiguous "we did not read your vault" — never exit 0 and never a partial
record set.

**Plaintext hygiene.** Key material buffers are `fill(0)`-wiped as soon as
crypto operations finish (JS strings for passphrases/values cannot be reliably
zeroed by the language; that is documented, not hidden). Plaintext appears on
stdout only where the CLI contract says so: `get`, `rotate` (once), `export`
(after warning), and `run` (child environment only). Everything else shows
`first6********last4`.

**Passphrase policy.** `init` and `change-password` require ≥ 12 characters
and ≥ 55 estimated bits (charset-pool estimate with penalties for common
leaked passwords — including decorated variants like `Password123!` — runs,
keyboard sequences, and character multiplicity). `--force` overrides with a
printed warning. It is a tripwire against typos and defaults, not a zxcvbn
replacement.

**`change-password`** generates a **new salt**, re-derives the key, and
re-encrypts every record with fresh IVs, so *every ciphertext byte in the
file changes* — verified by test, including that record count and values
survive the rewrite and the old passphrase stops working.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success; `audit`/`guard` clean; injected child's own exit code for `run` |
| `1` | Refused: wrong passphrase, auth-tag failure (tampering), policy rejection, audit/guard findings |
| `2` | Usage error, **corrupt or truncated vault file**, internal failure — never a clean result |

`2` for corruption matters exactly like a scanner exiting `2`: CI must be able
to tell "checked and clean" from "could not check".

## Git pre-commit hook

`guard` checks the staged set (reading the git index, so it inspects what
would actually be committed) against four failure modes: the vault file
itself staged, plaintext-secrets filenames (`.env`, `secrets.json`, key/keystore
files — `.env.example` exempted), staged content matching credential
formats (GitHub, AWS, Stripe, npm, Slack, SendGrid, Google API keys, PEM
private keys, credential-bearing URLs, high-entropy assignments), and staged
blobs whose content could not be read at all. The last one is a finding, not a
pass: scanning costs about 60 ms per 4 MiB, so size is never a reason to certify
a file that was never opened.

```bash
# .git/hooks/pre-commit   (POSIX)
exec vaultlite guard
```

```powershell
# .git/hooks/pre-commit.ps1 (Windows — git for Windows runs .ps1 hooks when sh fails)
vaultlite guard
exit $LASTEXITCODE
```

Real output from a temp repo with a synthetic format-exact GitHub token
staged (never in a tracked file — assembled at test time):

```bash
$ vaultlite guard
vaultlite guard: refusing this commit
SEVERITY  RULE                       LOCATION
────────────────────────────────────────────────────────────────────────
critical  github-token               app.js:1  ghp_Ab********6789
                                      GitHub personal access token staged in a commit; anyone with repo read gets API access.

1 finding(s). Unstage the offending files (git restore --staged <file>), or --force is NOT offered: fix the content instead.
(exit 1)
```

`export`'s sibling protection: it refuses to write plaintext inside a git
worktree unless you pass `--force`, and tells you the `.gitignore` line to
add either way.

`audit` with real findings (weak passphrase created via `--force`, one stale
entry, one credential-shaped value — output is redacted by construction):

```bash
$ vaultlite audit
SEVERITY  CHECK                     DETAIL
────────────────────────────────────────────────────────────────────────
high      weak-passphrase           passphrase is below policy (length 11 is below the 12-character minimum; is a well-known leaked password with decoration) — change-password to a stronger one
medium    credential-shaped-value   value matches the github-token format — fine to store, but treat every export of it as live [GH_TOKEN]
medium    stale-entry               not accessed in 400 days (90-day threshold) — rotate or remove it [OLD_KEY]

3 findings (3 failing) · vault C:\Users\you\AppData\Local\Temp\vl-audit-idBpfx\.vaultlite
(exit 1)
```

## CI usage

No interactive prompts needed — a gitignored passphrase file plus env vars:

```bash
# repo-local, and in .gitignore: .ci-passphrase
vaultlite --vault "$HOME/.vaultlite" --passphrase-from-file .ci-passphrase \
  run --quiet -- npm publish
```

Or with the env variables alone:

```bash
export VAULTLITE_FILE=$HOME/.vaultlite
export VAULTLITE_PASSPHRASE_FILE=/run/secrets/vaultlite-pf   # mounted by CI
vaultlite run --only NPM_TOKEN -- npm publish
```

GitHub Actions sketch:

```yaml
- name: inject secrets for deploy
  env:
    VAULTLITE_FILE: ${{ github.workspace }}/.vaultlite   # from an artifact, not the repo
    VAULTLITE_PASSPHRASE_FILE: ${{ runner.temp }}/pf.txt
  run: |
    printf '%s\n' "$VAULT_PASSPHRASE" > "$VAULTLITE_PASSPHRASE_FILE"
    vaultlite run --quiet -- node scripts/deploy.js
```

## How it compares

These are mature, widely deployed tools. vaultlite does not outclass any of
them; it occupies a specific, honest niche: **one `npm install`, no server,
no external binary, Windows-native, local single file.**

| Tool | What it does better | What vaultlite is instead |
| --- | --- | --- |
| [sops](https://github.com/getsops/sops) | Team-friendly in-place encryption of structured files with KMS/PGP/age backends; decryption with access control | A single-file vault; no KMS, no teams. If you have a team, use sops |
| [age](https://github.com/FiloSottile/age) | A superb, minimal, formally-reviewed encryption *primitive* (X25519) | More than a cipher: an entry store with env injection, a git tripwire, and an audit surface. age is the better building block; vaultlite is an application |
| [pass](https://www.passwordstore.org/) | The unix-standard: GPG + git, decades of use, per-secret files | No GPG dependency and native Windows ergonomics — pass's Windows story is painful. But pass's threat model (your keyring protects the keys) is stronger |
| [1Password CLI](https://developer.1password.com/docs/cli/) | A real secrets manager: teams, ACLs, audit logs, device sync, biometrics | Nothing — if you use 1Password, keep using it. vaultlite is for when that is not available or wanted |
| [Doppler](https://doppler.com/) | Server-side synced env management, per-environment, rollback, integrations | No server at all. That means no sync and no recovery, but also no network dependency and no third party holding your ciphertext |

Default password managers (Bitwarden, KeePass) remain the right tool for
*human* secrets. vaultlite is aimed at the developer-with-a-shell workflow:
`.env` is plaintext on disk and leaks into commits; vaultlite makes the file
encrypted, the injection typed, and the commit checked.

## Development

```bash
npm install          # dev deps only: typescript + @types/node
npm run build        # tsc -> dist/
npm test             # build + 69 tests, node:test, fully offline
npm run typecheck
npm run docs:commands
```

Tests create vaults under `os.tmpdir()` and always clean up. The suite uses a
fast test-only scrypt parameter set (N=2^12) *only through library APIs that
take it explicitly*; `tests/crypto.test.js` asserts that real `init` writes
N=2^15 into the header, so the test config can never silently become the
shipped config.

`npm test` never globs (see `scripts/run-tests.mjs`: `node --test "…*.js"`
only expands from Node 21, which broke sibling repos' Node 20 CI; files are
enumerated explicitly).

## Roadmap

Cut from 0.1.0 deliberately, not accidentally:

- Hardware-key / FIDO2 unlock as an alternative to passphrase-only KDF.
- An optional per-entry `require-confirmation` flag for `run` injection.
- Auto-migration of older format versions when v2 exists (header already
  supports it).
- SSH-agent-style in-memory daemon (would change the threat model; needs
  care, not speed).
- Team features (shared salt / recipient lists) — out of scope until sops-style
  comparisons are explicitly addressed in code, not README.

## License

MIT — see [LICENSE](LICENSE).
