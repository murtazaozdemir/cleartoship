import { basename } from 'node:path';
import { GITLEAKS_RULES } from '../vendor/gitleaks/rules.js';
import { shannonEntropy, maskSecret } from './entropy.js';

export { maskSecret };
import type { Finding } from '../types.js';

/**
 * Masks credential values in every finding, whichever rule produced it.
 *
 * CTS030 has always redacted the key it reports. Nothing else did: CTS031 on a
 * `NEXT_PUBLIC_…_SECRET` line, and a dozen vendored community rules (VG003,
 * VG603, …) quote the offending line verbatim, so the same key CTS030 printed
 * as `sk-proj-…EfGh` was printed in full two lines further down — in the
 * terminal, the JSON, the PR comment and the fix prompt. And CTS030 itself
 * printed any value of 14 characters or fewer whole.
 *
 * So this runs once, after every scanner, on every finding: it finds the
 * credential-shaped values on each finding's source line (and in its own
 * snippet and detail), and masks each one everywhere it appears in any finding
 * for that file.
 */

/** Credential shapes worth masking wherever they appear. Mirrors secrets.ts. */
const BUILTIN: RegExp[] = [
  /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /\bsb_secret_[A-Za-z0-9_-]{16,}/g,
  /\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{24,}/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}/g,
  /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}|\bxoxe(?:\.xox[bp])?-[A-Za-z0-9-]{10,}/g,
  /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g,
  /\bnpm_[A-Za-z0-9]{36}\b/g,
];

/**
 * `scheme://user:password@host` — the password part. Greedy up to the last `@`
 * before the path, so a password that holds an `@` is taken whole.
 */
const URL_PASSWORD = /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@/'"`]{1,200}:([^\s/'"`]{1,200})@/gi;

/** A lower-case hyphenated phrase after `sk-` is a package or tutorial name, not a key. */
const SK_SLUG = /^sk-(?:[a-z0-9]+-){2,}[a-z0-9]+$/;

/** A name that says its value is a credential. */
const SECRET_NAME =
  String.raw`(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,60}?(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|apikey|private[_-]?key|access[_-]?key|credential|auth[_-]?key|signing[_-]?key)[A-Za-z0-9_.-]{0,60}`;

/**
 * Names that hold a credential word without being a credential: `max_tokens`,
 * `token_type`, `password_min_length`, `tokenCount`, `secret_name`.
 */
const NOT_A_CREDENTIAL =
  /(?:^|[_.-])(?:max|min|num|total|count)[a-z0-9_.-]*tokens?$|tokens$|(?:type|length|len|count|limit|ttl|expiry|expires|expiration|expire|size|url|uri|endpoint|header|name|label|prefix|policy|strength|rotation|pattern|regex|format|algorithm)$/i;

/** A value with spaces in it is only taken from a name that says it is a password or secret. */
const SPACED_OK = /(?:pass(?:word|wd|phrase)?|pwd|secret)$/i;

/** `password: "…"`, `API_KEY = '…'`: a quoted literal assigned to a credential name. */
const QUOTED_ASSIGNMENT = new RegExp(
  `(${SECRET_NAME})["'\`]?[ \\t]*(?::|=|=>|:=)[ \\t]*(["'\`])((?:(?!\\2)[^\\n\\\\]|\\\\.){6,200})\\2`,
  'gi',
);

/** `API_KEY=value` in an env-style file, where values are not quoted. */
const ENV_ASSIGNMENT = new RegExp(`^[ \\t]*(?:export[ \\t]+)?(${SECRET_NAME})[ \\t]*[=:][ \\t]*([^\\s"'\`#]{6,200})`, 'gim');

/** Files where `NAME=value` with no quotes is an assignment. */
function envStyle(file: string): boolean {
  const base = basename(file);
  return base.startsWith('.env') || /\.(env|toml|ya?ml|tfvars|properties|ini|cfg|conf)$/i.test(base) || base === '.npmrc';
}

/** Gitleaks rules that match things which are not credentials often enough to hurt snippets. */
const NOISY = new Set(['sourcegraph-access-token', 'generic-api-key']);

/**
 * A detector never runs over more than this much text at once (a minified line
 * can be megabytes), but the text is read in overlapping windows so a key far
 * down a long line is still found. Beyond MAX_TEXT characters nothing is read.
 */
const WINDOW = 8192;
const OVERLAP = 1024;
const MAX_TEXT = 1_048_576;

function* windows(text: string): Generator<string> {
  const end = Math.min(text.length, MAX_TEXT);
  if (end <= WINDOW) {
    yield text.slice(0, end);
    return;
  }
  for (let at = 0; at < end; at += WINDOW - OVERLAP) {
    yield text.slice(at, Math.min(end, at + WINDOW));
    if (at + WINDOW >= end) return;
  }
}

/** Every credential-shaped value in `text`. */
export function findSecretValues(text: string, file = ''): string[] {
  const out = new Set<string>();
  let first = true;
  for (const src of windows(text)) {
    scanWindow(src, file, out, first);
    first = false;
  }
  return [...out];
}

function scanWindow(src: string, file: string, out: Set<string>, vendored: boolean): void {
  const add = (v: string | undefined, min = 6) => {
    if (v && v.length >= min && !v.includes('\u2026')) out.add(v);
  };
  for (const re of BUILTIN) {
    re.lastIndex = 0;
    for (const m of src.matchAll(re)) if (!SK_SLUG.test(m[0])) add(m[0]);
  }
  URL_PASSWORD.lastIndex = 0;
  // Four is the shortest taken: a value is masked wherever it appears in the
  // file's findings, and a shorter one would mangle the text around it.
  for (const m of src.matchAll(URL_PASSWORD)) add(m[1], 4);
  QUOTED_ASSIGNMENT.lastIndex = 0;
  for (const m of src.matchAll(QUOTED_ASSIGNMENT)) {
    if (NOT_A_CREDENTIAL.test(m[1]!)) continue;
    if (/\s/.test(m[3]!) && !SPACED_OK.test(m[1]!)) continue;
    add(m[3]);
  }
  if (envStyle(file)) {
    ENV_ASSIGNMENT.lastIndex = 0;
    for (const m of src.matchAll(ENV_ASSIGNMENT)) if (!NOT_A_CREDENTIAL.test(m[1]!)) add(m[2]);
  }
  // The vendored ruleset is the slow part (about 200 ms a window): the first
  // window gets it, later ones only the fast detectors above.
  if (!vendored) return;
  const lower = src.toLowerCase();
  for (const rule of GITLEAKS_RULES) {
    if (NOISY.has(rule.id)) continue;
    if (rule.keywords.length > 0 && !rule.keywords.some((k) => lower.includes(k))) continue;
    rule.pattern.lastIndex = 0;
    let g: RegExpExecArray | null;
    let guard = 0;
    while ((g = rule.pattern.exec(src)) !== null && guard++ < 20) {
      if (g[0].length === 0) {
        rule.pattern.lastIndex++;
        continue;
      }
      const name = /^([A-Za-z0-9_.-]+)["'`]?\s*[:=]/.exec(g[0])?.[1];
      if (name && NOT_A_CREDENTIAL.test(name)) continue;
      const secret = g[1] ?? g[0];
      if (rule.entropy !== null && shannonEntropy(secret) < rule.entropy) continue;
      add(secret);
    }
    rule.pattern.lastIndex = 0;
  }
}

const escapeRe = (v: string) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Replaces each value in `text` by its masked form. One pass, longest value
 * first at any position, so a mask is never searched again: a shorter value
 * equal to the prefix a longer mask shows (`sk-proj-`) cannot eat into it.
 * With `cut`, text that was clipped (a snippet) may end part-way into a value;
 * that tail is masked too, with or without an ellipsis after it.
 */
export function maskValues(text: string, values: readonly string[], cut = false): string {
  const vs = [...new Set(values)].filter((v) => v.length > 0).sort((a, b) => b.length - a.length);
  if (vs.length === 0) return text;
  const out = text.replace(new RegExp(vs.map(escapeRe).join('|'), 'g'), (m) => maskSecret(m));
  const marker = /(\.\.\.|\u2026)$/.exec(out);
  if (!marker && !cut) return out;
  const body = marker ? out.slice(0, -marker[0].length) : out;
  for (const v of vs) {
    for (let k = v.length - 1; k >= (marker ? 6 : 8); k--) {
      if (body.endsWith(v.slice(0, k))) {
        return body.slice(0, body.length - k) + maskSecret(v.slice(0, k)) + (marker ? marker[0] : '');
      }
    }
  }
  return out;
}

/** Meta keys that name a credential: their value is masked whatever it looks like. */
const CREDENTIAL_KEY =
  /^(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|credential)$/i;

function maskDeep(value: unknown, values: readonly string[], depth: number): unknown {
  if (typeof value === 'string') return maskValues(value, values);
  if (depth <= 0 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => maskDeep(v, values, depth - 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] = typeof v === 'string' && CREDENTIAL_KEY.test(k) ? maskSecret(v) : maskDeep(v, values, depth - 1);
  }
  return out;
}

/**
 * Returns the findings with every credential value masked. `sourceLine(file,
 * line)` supplies the raw source line a finding points at, or null.
 */
export function redactFindings(
  findings: readonly Finding[],
  sourceLine: (file: string, line: number) => string | null,
): Finding[] {
  const byFile = new Map<string, Set<string>>();
  const collect = (f: Finding) => {
    const key = f.file ?? '';
    let set = byFile.get(key);
    if (!set) byFile.set(key, (set = new Set()));
    const texts = [f.snippet ?? '', f.detail ?? ''];
    if (f.file && f.line) {
      const raw = sourceLine(f.file, f.line);
      if (raw !== null) texts.push(raw);
    }
    for (const t of texts) for (const v of findSecretValues(t, f.file ?? '')) set.add(v);
  };
  for (const f of findings) collect(f);

  return findings.map((f) => {
    const values = [...(byFile.get(f.file ?? '') ?? [])].sort((a, b) => b.length - a.length);
    if (values.length === 0) return f.meta ? { ...f, meta: maskDeep(f.meta, values, 4) as Record<string, unknown> } : f;
    const next: Finding = {
      ...f,
      title: maskValues(f.title, values),
      detail: maskValues(f.detail, values),
      fix: maskValues(f.fix, values),
    };
    if (f.snippet !== undefined) next.snippet = maskValues(f.snippet, values, true);
    if (f.meta) next.meta = maskDeep(f.meta, values, 4) as Record<string, unknown>;
    return next;
  });
}
