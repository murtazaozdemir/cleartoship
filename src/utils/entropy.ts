/**
 * Shannon entropy in bits per character. Real credentials are near-random and
 * score high; words, paths and placeholders score low. gitleaks ships a
 * threshold with many of its rules, and applying it is most of what keeps a
 * broad credential ruleset from drowning a report in noise.
 */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  let total = 0;
  // By code point on both sides: dividing by the UTF-16 length made the
  // probabilities of two emoji sum to 1/2, and scored them 1 bit instead of 0.
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
    total++;
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * How a credential is shown in a report: enough of each end to recognise which
 * key it is, never enough to use it. Every finding that quotes a secret-shaped
 * value — in its detail or in its snippet — goes through this one function, so
 * no rule prints more of a key than another does. A report is pasted into pull
 * requests, CI logs and chat; the full value must never reach one.
 */
export function redactCredential(value: string): string {
  return maskSecret(value);
}

/**
 * The one masked form of a credential, shared by every report and by the pass
 * that runs after every scanner. A long value keeps a short prefix (usually the
 * provider's own, `sk-proj-`) and its last few characters, never more than
 * three-eighths of it; a short one keeps at most one character. It used to show
 * 12 of a 15-character secret, and a value of six characters or fewer whole.
 */
export function maskSecret(value: string): string {
  const chars = [...value];
  const n = chars.length;
  if (n > 14) {
    const pre = Math.min(8, Math.floor(n / 4));
    const suf = Math.min(4, Math.floor(n / 8));
    return `${chars.slice(0, pre).join('')}\u2026${chars.slice(n - suf).join('')}`;
  }
  return `${chars.slice(0, Math.floor(n / 8)).join('')}\u2026`;
}

/** A lower-case hyphenated phrase after `sk-` is a package or tutorial name, not a key. The real prefixes (`sk-ant-`, `sk-proj-`, `sk-svcacct-`) are never taken for one, even in lower case. */
export const SK_SLUG = /^sk-(?!ant-|proj-|svcacct-)(?:[a-z0-9]+-){2,}[a-z0-9]+$/;
