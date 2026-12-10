/**
 * Self-contained credential-shape rules for `guard` and `audit`.
 *
 * DESIGN NOTE: this is intentionally a small set — just enough to catch the
 * shapes that most commonly leak into commits from a developer workstation.
 * For whole-tree, history, and CI scanning, use secretguard
 * (https://github.com/joshua-shane/secretguard): it ships 32+ format-validated
 * detectors, SARIF output, and baselining. vaultlite is the writer-side
 * control — it stops a secret leaving the vault into a commit — not a rival
 * scanner, and the README says so plainly.
 *
 * Each rule: id, severity, pattern, and a structural validator so a prefix
 * match alone never fires. Snippets in output always go through redact().
 */
import { preview } from "./redact.js";

export interface SecretRule {
  id: string;
  severity: "critical" | "high" | "medium";
  why: string;
  pattern: RegExp;
  validate?: (match: string, groups: Record<string, string>) => boolean;
  secretGroup?: number;
}

const BASE64STD = /^[A-Za-z0-9+/=]+$/;
const HEX = /^[0-9a-f]+$/i;

function isAlnum(s: string): boolean {
  return /^[A-Za-z0-9]+$/.test(s);
}

/** Shannon entropy per character — generic high-entropy assignment rule. */
export function shannon(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export const SECRET_RULES: SecretRule[] = [
  {
    id: "github-token",
    severity: "critical",
    why: "GitHub personal access token staged in a commit; anyone with repo read gets API access.",
    pattern: /\b(gh[pousr]_([A-Za-z0-9]{36})|github_pat_([A-Za-z0-9]{11})_([A-Za-z0-9]{36}))\b/g,
    validate: (m) =>
      /^gh[pousr]_[A-Za-z0-9]{36}$/.test(m) || /^github_pat_[A-Za-z0-9]{11}_[A-Za-z0-9]{36}$/.test(m),
  },
  {
    id: "aws-access-key-id",
    severity: "critical",
    why: "AWS access key id; paired with any secret key it is account access.",
    pattern: /\b((AK|AS|AB|AC)IA[0-9A-Z]{16})\b/g,
    validate: (m) => m.length === 20 && /^[A-Z2-7]{4}[A-Z0-9]{16}$/.test(m),
  },
  {
    id: "stripe-live-key",
    severity: "critical",
    why: "Stripe production secret key — full payment and customer data access.",
    pattern: /\b((sk|rk)_live_([0-9a-zA-Z]{24,99}))\b/g,
    validate: (m) => /[a-z]/.test(m) && /[A-Z0-9]/.test(m),
  },
  {
    id: "npm-token",
    severity: "high",
    why: "npm automation token — allows publishing malicious versions of your packages.",
    pattern: /\b(npm_([A-Za-z0-9]{36}))\b/g,
    validate: (m) => /^npm_[A-Za-z0-9]{36}$/.test(m),
  },
  {
    id: "slack-token",
    severity: "high",
    why: "Slack bot/user token; grants workspace read/write.",
    pattern: /\b(xox[baprs]-([A-Za-z0-9-]{20,}))\b/g,
    validate: (m) => m.split("-").length >= 2,
  },
  {
    id: "sendgrid-key",
    severity: "high",
    why: "SendGrid API key — send mail as your domain, including phishing.",
    pattern: /\b(SG\.([A-Za-z0-9_\-\.]{20,}))\b/g,
    validate: (m) => m.split(".").length >= 2 && m.length >= 40,
  },
  {
    id: "private-key-pem",
    severity: "critical",
    why: "A private key is staged. A committed key cannot be un-shared.",
    pattern: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENHANCED PRIVATE-KEY )?PRIVATE KEY-----)/g,
    secretGroup: 1,
  },
  {
    id: "google-api-key",
    severity: "high",
    why: "Google API key; billable and often granted broad project scopes.",
    pattern: /\b(AIza([0-9A-Za-z_\-]{35}))\b/g,
    validate: (m) => m.length === 39,
  },
  {
    id: "credential-url",
    severity: "high",
    why: "URL embedding a username:password — leaks the credential into logs and diffs.",
    pattern: /\b([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]{4,})@[^/\s]+)/gi,
    secretGroup: 2,
  },
  {
    id: "generic-secret-assignment",
    severity: "medium",
    why: "A key named like a credential is assigned a long high-entropy value.",
    pattern:
      /\b([A-Za-z0-9_]*(?:secret|token|password|passwd|api_?key|credential|private_?key)[A-Za-z0-9_]*)\s*[=:]\s*["']?([A-Za-z0-9+\/_\-=.]{20,})["']?/gi,
    secretGroup: 2,
    validate: (_m, g) => shannon(g["2"] ?? "") >= 3.5 && (g["2"] ?? "").length >= 20,
  },
];

export interface GuardFinding {
  rule: string;
  severity: "critical" | "high" | "medium";
  file: string;
  line: number;
  /** Redacted snippet only — a finding never contains the secret itself. */
  snippet: string;
  why: string;
}

/** Scan file content against the ruleset. Returns redacted findings. */
export function scanContent(file: string, content: string): GuardFinding[] {
  const findings: GuardFinding[] = [];
  const lines = content.split(/\r?\n/);
  for (const rule of SECRET_RULES) {
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    for (let ln = 0; ln < lines.length; ln++) {
      const line = lines[ln];
      let m: RegExpExecArray | null;
      while ((m = re.exec(line)) !== null) {
        const secretIdx = (rule.secretGroup ?? 0) || 0;
        const secret = m[secretIdx] ?? m[0];
        const groups: Record<string, string> = {};
        for (let g = 1; g < m.length; g++) groups[String(g)] = m[g] ?? "";
        if (!rule.validate || rule.validate(m[0], groups)) {
          findings.push({
            rule: rule.id,
            severity: rule.severity,
            file,
            line: ln + 1,
            snippet: preview(secret),
            why: rule.why,
          });
        }
        if (m.index === re.lastIndex) re.lastIndex++;
      }
    }
  }
  return findings;
}

/** Does a vault KEY name suggest it should hold a credential-shaped value? */
export function keyLooksCredential(key: string): boolean {
  return /(secret|token|password|passwd|api[_-]?key|apikey|credential|private[_-]?key|access[_-]?key|auth)/i.test(
    key
  );
}

/** Heuristic: does this VALUE look like a live credential of any known shape? */
export function valueLooksCredential(value: string): string | null {
  for (const rule of SECRET_RULES) {
    const re = new RegExp(rule.pattern.source, rule.pattern.flags.replace("g", "") + "g");
    const m = re.exec(value);
    if (m) {
      const groups: Record<string, string> = {};
      for (let g = 1; g < m.length; g++) groups[String(g)] = m[g] ?? "";
      const secret = m[(rule.secretGroup ?? 0) || 0] ?? m[0];
      if (!rule.validate || rule.validate(m[0], groups)) {
        if (rule.id === "generic-secret-assignment") {
          return shannon(secret) >= 4.0 ? rule.id : null;
        }
        return rule.id;
      }
    }
  }
  if (BASE64STD.test(value) && value.length >= 32 && HEX.test(value) === false && shannon(value) >= 4.2) {
    return "high-entropy-value";
  }
  return null;
}
