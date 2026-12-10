#!/usr/bin/env node
/**
 * vaultlite CLI. Hand-rolled argv parsing (zero runtime dependencies), one
 * dispatch table, and an error boundary that enforces the exit-code contract:
 *
 *   0 success / clean guard or audit
 *   1 refused: wrong passphrase, auth-tag failure, policy, audit finding
 *   2 usage error, corrupt vault, internal failure
 *
 * The error boundary prints ONE stderr line for expected failures — never a
 * stack trace, because an auth-failure stack tells the user nothing. Internal
 * stacks only appear behind VAULTLITE_DEBUG=1.
 */
import { COMMANDS, GLOBAL_FLAGS } from "./commands-meta.js";
import { UsageError, VaultliteError } from "./errors.js";
import { VERSION } from "./version.js";
import * as cmd from "./commands.js";
import type { CliFlags, Ctx } from "./commands.js";
import path from "node:path";
import { fileURLToPath } from "node:url";

interface FlagSpec {
  name: string;
  takesValue: boolean;
  repeatable: boolean;
}

const FLAGS: FlagSpec[] = [
  { name: "vault", takesValue: true, repeatable: false },
  { name: "passphrase", takesValue: true, repeatable: false },
  { name: "passphrase-from-file", takesValue: true, repeatable: false },
  { name: "output", takesValue: true, repeatable: false },
  { name: "from", takesValue: true, repeatable: false },
  { name: "format", takesValue: true, repeatable: false },
  { name: "only", takesValue: true, repeatable: true },
  { name: "except", takesValue: true, repeatable: true },
  { name: "stale-days", takesValue: true, repeatable: false },
  { name: "length", takesValue: true, repeatable: false },
  { name: "json", takesValue: false, repeatable: false },
  { name: "quiet", takesValue: false, repeatable: false },
  { name: "no-color", takesValue: false, repeatable: false },
  { name: "force", takesValue: false, repeatable: false },
  { name: "raw", takesValue: false, repeatable: false },
  { name: "help", takesValue: false, repeatable: false },
  { name: "version", takesValue: false, repeatable: false },
];

export interface ParsedArgs {
  command: string | null;
  flags: CliFlags;
  rest: string[];
  help: boolean;
  version: boolean;
}

function need(name: string, value: string | undefined): string {
  if (value === undefined) throw new UsageError(`--${name} requires a value`);
  return value;
}

export function parseArgs(argv: string[]): ParsedArgs {
  const flags: CliFlags = {
    json: false,
    quiet: false,
    noColor: false,
    force: false,
    raw: false,
    only: [],
    except: [],
    staleDays: 90,
  };
  let command: string | null = null;
  const rest: string[] = [];
  let help = false;
  let version = false;
  let literal = false; // everything after `--` belongs to the command

  const setFlag = (name: string, value: string | undefined): void => {
    switch (name) {
      case "vault": flags.vault = need(name, value); break;
      case "passphrase": flags.passphrase = need(name, value); break;
      case "passphrase-from-file": flags.passphraseFromFile = need(name, value); break;
      case "output": flags.output = need(name, value); break;
      case "from": flags.from = need(name, value); break;
      case "format": flags.format = need(name, value); break;
      case "only": flags.only.push(need(name, value)); break;
      case "except": flags.except.push(need(name, value)); break;
      case "stale-days": {
        const n = Number(need(name, value));
        if (!Number.isFinite(n) || n < 0) throw new UsageError("--stale-days must be a non-negative number");
        flags.staleDays = n;
        break;
      }
      case "length": {
        const n = Number(need(name, value));
        if (!Number.isFinite(n)) throw new UsageError("--length must be a number");
        flags.length = n;
        break;
      }
      case "json": flags.json = true; break;
      case "quiet": flags.quiet = true; break;
      case "no-color": flags.noColor = true; break;
      case "force": flags.force = true; break;
      case "raw": flags.raw = true; break;
      default: throw new UsageError(`unknown flag --${name}`);
    }
  };

  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (literal) {
      rest.push(tok);
      continue;
    }
    if (tok === "--") {
      literal = true;
      continue;
    }
    if (tok === "-h") {
      help = true;
      continue;
    }
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      const name = eq === -1 ? tok.slice(2) : tok.slice(2, eq);
      const spec = FLAGS.find((f) => f.name === name);
      if (!spec) throw new UsageError(`unknown option ${tok}`);
      let value: string | undefined;
      if (spec.takesValue) {
        if (eq !== -1) value = tok.slice(eq + 1);
        else {
          value = argv[i + 1];
          i++;
        }
      }
      if (name === "help") help = true;
      else if (name === "version") version = true;
      else setFlag(name, value);
      continue;
    }
    if (tok.startsWith("-") && tok !== "-") {
      throw new UsageError(`unknown option ${tok} (single-dash flags are not supported)`);
    }
    if (command === null) command = tok;
    else rest.push(tok);
  }

  return { command, flags, rest, help, version };
}

export function buildCtx(
  flags: CliFlags,
  env: NodeJS.ProcessEnv,
  cwd = process.cwd()
): Ctx {
  const useColor = !flags.noColor && process.stdout.isTTY === true;
  return {
    flags,
    env,
    cwd,
    out: (s) => process.stdout.write(s + "\n"),
    warn: (s) => {
      if (!flags.quiet) process.stderr.write(s + "\n");
    },
    paint: (code, s) => (useColor ? `\u001b[${code}m${s}\u001b[0m` : s),
  };
}

export async function main(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env
): Promise<number> {
  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    if (err instanceof VaultliteError) {
      process.stderr.write(`vaultlite: ${err.message}\n`);
      return err.exitCode;
    }
    throw err;
  }
  const { command, flags, rest } = parsed;

  if (parsed.version) {
    process.stdout.write(
      `${flags.json ? JSON.stringify({ name: "vaultlite", version: VERSION }) : VERSION}\n`
    );
    return 0;
  }
  if (parsed.help || command === null || command === "help") {
    process.stdout.write(usage());
    return 0;
  }

  const ctx = buildCtx(flags, env);
  try {
    return (await dispatch(command, ctx, rest)).exitCode;
  } catch (err) {
    if (err instanceof VaultliteError) {
      process.stderr.write(`vaultlite: ${err.message}\n`);
      return err.exitCode;
    }
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`vaultlite: internal error: ${msg}\n`);
    if (env.VAULTLITE_DEBUG === "1" && err instanceof Error && err.stack) {
      process.stderr.write(err.stack + "\n");
    }
    return 2;
  }
}

async function dispatch(
  command: string,
  ctx: Ctx,
  rest: string[]
): Promise<{ exitCode: number }> {
  switch (command) {
    case "init": return cmd.cmdInit(ctx);
    case "set": return cmd.cmdSet(ctx, rest[0], rest[1]);
    case "get": return cmd.cmdGet(ctx, rest[0]);
    case "list": return cmd.cmdList(ctx);
    case "unset": return cmd.cmdUnset(ctx, rest[0]);
    case "rename": return cmd.cmdRename(ctx, rest[0], rest[1]);
    case "run": return cmd.cmdRun(ctx, rest);
    case "export": return cmd.cmdExport(ctx);
    case "import": return cmd.cmdImport(ctx, rest[0]);
    case "audit": return cmd.cmdAudit(ctx);
    case "guard":
    case "pre-commit": return cmd.cmdGuard(ctx);
    case "change-password": return cmd.cmdChangePassword(ctx);
    case "rotate": return cmd.cmdRotate(ctx, rest[0]);
    default:
      throw new UsageError(
        `unknown command ${JSON.stringify(command)}. Run \`vaultlite --help\` for the command list.`
      );
  }
}

export function usage(): string {
  const lines: string[] = [];
  lines.push(`vaultlite ${VERSION} — local encrypted secrets vault (AES-256-GCM + scrypt, zero runtime deps)`);
  lines.push("");
  lines.push("Usage: vaultlite [global flags] <command> [args]");
  lines.push("");
  const w = Math.max(...COMMANDS.map((c) => c.name.length));
  for (const c of COMMANDS) {
    const alias = c.aliases?.length ? ` (${c.aliases.join(", ")})` : "";
    lines.push(("  " + c.name + alias).padEnd(w + 14) + c.summary);
  }
  lines.push(GLOBAL_FLAGS);
  lines.push("Exit codes:");
  lines.push("  0  success / clean audit / clean guard");
  lines.push("  1  refused: wrong passphrase, tampered vault, policy failure, audit findings");
  lines.push("  2  usage error, corrupt vault file, internal failure — NOT a clean result");
  lines.push("");
  lines.push("The vault file must never be committed. See README: guard + export rules.");
  return lines.join("\n") + "\n";
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (invokedDirectly) {
  main(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      process.stderr.write(`vaultlite: fatal: ${err?.message ?? err}\n`);
      process.exit(2);
    });
}
