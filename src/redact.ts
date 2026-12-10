/**
 * Value redaction. NEVER let a secret escape through a non-`get` output path.
 * Same display style as the sibling scanner secretguard: first 6 and last 4
 * characters survive, everything between is a fixed-length mask, so previews
 * are safe to paste into tickets, PRs, and CI logs.
 */

export function preview(value: string): string {
  const flat = value.replace(/\s+/g, " ");
  if (flat.length <= 10) return "*".repeat(Math.max(flat.length, 3));
  return `${flat.slice(0, 6)}${"*".repeat(8)}${flat.slice(-4)}`;
}

/** Redact every long token-shaped span inside a line of context. */
export function redactLine(line: string): string {
  return line
    .replace(/[A-Za-z0-9+/_-]{16,}/g, (m) => preview(m))
    .slice(0, 160);
}
