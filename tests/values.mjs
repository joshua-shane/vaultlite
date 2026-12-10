/**
 * Synthetic credential-shaped values for guard/audit tests.
 *
 * Same discipline as the sibling repo's scripts/fixture-values.mjs: no
 * contiguous credential-shaped literal ever exists in a tracked file —
 * values are assembled from fragments at runtime, and tests/values.test.js
 * asserts each assembled length and alphabet so a fragment typo cannot
 * silently weaken a detector test.
 *
 * Every value here is fabricated. Nothing has ever authenticated anywhere.
 */
const ALPHA = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
const rep = (seed, n) => {
  let out = "";
  while (out.length < n) out += seed;
  return out.slice(0, n);
};
const join = (...parts) => parts.join("");

export const fake = {
  githubToken: join("ghp_", ALPHA.slice(0, 36)),
  awsAccessKeyId: join("AKIA", "Q7Z3LMNB4XKP2RVT".slice(0, 16)),
  stripeLiveKey: join("sk_live_", rep("8KzR3mNpQ2sTvW7yB4cD6eFg", 24).slice(0, 24)),
  npmToken: join("npm_", rep(ALPHA, 36)),
  slackToken: join("xoxb-", "1234567890121", "-", "2345678901234", "-", rep(ALPHA, 24)),
  googleApiKey: join("AIza", rep("SyDz8rQ2mNpR4sTvW6yB8cD0eF2gH4iJ", 35).slice(0, 35)),
  // PEM header assembled so the literal never sits contiguous in git.
  pemHeader: join("-----BEGIN ", "OPENSSH PRIVATE KEY", "-----"),
  pemBodyLine: rep("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW", 64),
  pemFooter: join("-----END ", "OPENSSH PRIVATE KEY", "-----"),
  credUrl: join("https://deploy-bot:", "Sup3rS3cr3tP4ssw0rdAbCd", "@api.example.com/v1"),
  highEntropyAssignment: join("API_TOKEN=", rep("Kx9Q7zR2mNpV4", 40)),
  lowEntropyPlaceholder: "abc",
};

export function pemFile() {
  return `${fake.pemHeader}\n${fake.pemBodyLine}\n${fake.pemFooter}\n`;
}
