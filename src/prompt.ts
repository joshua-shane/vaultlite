/**
 * Passphrase and secret input. Resolution order (documented in README):
 *
 *   1. --passphrase-from-file <path>   (explicit; CI-friendly)
 *   2. VAULTLITE_PASSPHRASE_FILE env   (CI-friendly)
 *   3. --passphrase <literal>          (LOUD warning: leaks via process
 *      listings and shell history; kept only as a last-resort escape hatch)
 *   4. hidden interactive prompt       (TTY attached; raw-mode, no echo)
 *   5. piped stdin, single line        (non-interactive fallback)
 *
 * Nothing read here is ever echoed. Prompts go to stderr, so stdout stays
 * machine-parseable.
 */
import fs from "node:fs";
import path from "node:path";
import { UsageError } from "./errors.js";

export interface GlobalInputFlags {
  passphrase?: string;
  passphraseFromFile?: string;
  quiet?: boolean;
}

/** Read a passphrase file: first non-empty line, trimmed of trailing CR/LF. */
export function readPassphraseFile(file: string): string {
  const abs = path.resolve(file);
  let text: string;
  try {
    text = fs.readFileSync(abs, "utf8");
  } catch {
    throw new UsageError(`cannot read passphrase file ${file}`);
  }
  const line = text.split(/\r?\n/).find((l) => l.trim().length > 0);
  if (line === undefined) throw new UsageError(`passphrase file ${file} is empty`);
  return line.trim();
}

/**
 * Resolve the unlock/create passphrase. `confirm` requests a second prompt
 * when input is interactive (used by `init`); file/flag sources cannot be
 * confirmed and are taken as-is.
 */
export async function resolvePassphrase(
  flags: GlobalInputFlags,
  env: NodeJS.ProcessEnv,
  opts: { confirm?: boolean; ttyPrompt?: string } = {}
): Promise<string> {
  if (flags.passphraseFromFile) {
    return readPassphraseFile(flags.passphraseFromFile);
  }
  const envFile = env.VAULTLITE_PASSPHRASE_FILE;
  if (envFile) return readPassphraseFile(envFile);
  if (flags.passphrase !== undefined) {
    if (!flags.quiet) {
      process.stderr.write(
        "WARNING: the passphrase was passed on the command line. It leaks via\n" +
          "process listings (`ps`, Task Manager) and shell history. Use\n" +
          "--passphrase-from-file or VAULTLITE_PASSPHRASE_FILE instead.\n"
      );
    }
    if (flags.passphrase === "") throw new UsageError("--passphrase is empty");
    return flags.passphrase;
  }
  if (process.stdin.isTTY) {
    const pw = await promptHidden(opts.ttyPrompt ?? "passphrase: ");
    if (!opts.confirm) return pw;
    const again = await promptHidden("repeat passphrase: ");
    if (pw !== again) throw new UsageError("passphrases do not match; nothing was changed");
    return pw;
  }
  const line = await readStdinLine();
  if (line === null) {
    throw new UsageError(
      "no passphrase available: attach a TTY, pipe one line on stdin, or " +
        "set VAULTLITE_PASSPHRASE_FILE / --passphrase-from-file"
    );
  }
  return line;
}

/**
 * Prompt with echo disabled by reading raw keystrokes. Resolves to the typed
 * line; the line NEVER appears on any stream. Handles Enter, backspace, and
 * Ctrl+C only — the pragmatic set for a passphrase field.
 */
export function promptHidden(question: string): Promise<string> {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new UsageError("interactive prompt requires a TTY on stdin"));
      return;
    }
    const stdin = process.stdin;
    process.stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    let buf = "";
    const cleanup = () => {
      stdin.removeListener("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
    };
    const onData = (chunk: Buffer) => {
      for (const c of chunk.toString("utf8")) {
        if (c === "\r" || c === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve(buf);
          return;
        } else if (c === "\u0003") {
          cleanup();
          reject(new UsageError("cancelled"));
          return;
        } else if (c === "\u007f" || c === "\b") {
          buf = buf.slice(0, -1);
        } else if (c >= " ") {
          buf += c; // printable: accept silently, never echo
        }
      }
    };
    stdin.on("data", onData);
  });
}

/** Read one trimmed line from a piped stdin; null if the stream is empty. */
export function readStdinLine(): Promise<string | null> {
  return readStdinAll().then((all) => {
    const line = all.split(/\r?\n/).find((l) => l.trim().length > 0);
    return line === undefined ? null : line.trim();
  });
}

/** Consume all of stdin (no TTY). Used for secret values and .env imports. */
export function readStdinAll(): Promise<string> {
  return new Promise((resolve, reject) => {
    if (process.stdin.isTTY) {
      resolve("");
      return;
    }
    const chunks: Buffer[] = [];
    process.stdin.on("data", (c: Buffer) => chunks.push(c));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}
