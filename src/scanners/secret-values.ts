/**
 * Whether a matched credential is a stand-in, for the parts of that question
 * that have to be answered by looking at the value itself. Split out of
 * `secrets.ts` when the private-key check was added (2026-12-23).
 */

/**
 * Values that are obviously stand-ins rather than live credentials. Docs,
 * READMEs and rule fixtures are full of these and reporting them is pure noise.
 */
export const PLACEHOLDER_STRONG =
  /(your[_-]?|example|placeholder|sample|template|<[a-z_ -]+>|\.\.\.|\u2026|changeme|change_me|dummy|redacted|notreal|fake|mock)/i;

const PEM_HEADER = /^-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----/i;
const PEM_FOOTER = /-----END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----/i;

/**
 * Whether a private-key block is a stand-in. `isPlaceholder` cannot judge one:
 * its run test matches the `-----` of the armour itself, so every PEM block,
 * real or not, used to be discarded — no private key was ever reported. The
 * body is what to judge, and not by the run test either: a genuine OpenSSH key
 * body is full of `AAAAA` (the zero bytes of its length fields).
 *
 * `text` starts at the BEGIN line; the body runs to the END line, or 4 KB.
 */
export function pemBlockIsPlaceholder(text: string): boolean {
  const header = PEM_HEADER.exec(text);
  const rest = text.slice(header ? header[0].length : 0, 4096 + 200);
  const footer = PEM_FOOTER.exec(rest);
  const raw = footer ? rest.slice(0, footer.index) : rest.slice(0, 4096);
  if (PLACEHOLDER_STRONG.test(raw)) return true;
  // Drop line breaks written as escapes (a key inside a JSON or JS string),
  // then everything that is not base64: what is left is the key material.
  const body = raw.replace(/\\[nr]/g, '').replace(/[^A-Za-z0-9+/=]/g, '');
  // The smallest real key (Ed25519, PKCS#8) is ~64 base64 characters.
  if (body.length < 64) return true;
  // Filler throughout (`XXXX…`, `AAAA…`): a real key uses most of the alphabet.
  return new Set(body).size < 20;
}
