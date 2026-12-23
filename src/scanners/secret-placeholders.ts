/** Words tutorials and compose files build placeholder passwords from, longest first. */
const WORDS = [
  'placeholder', 'changeme', 'password', 'example', 'passwd', 'secret', 'strong', 'super', 'dummy',
  'your', 'some', 'pass', 'test', 'the', 'pwd', 'my', 'db',
];

/**
 * Passwords that ship in tutorials and compose files. A live database never uses them.
 * The whole password has to be made of those words (plus up to four digits), after
 * `<…>`/`[…]` and `-`/`_` are dropped: `[YOUR-PASSWORD]`, `mysecretpassword`,
 * `password123`, `change_me`. Matching the word anywhere also passed `Prod-Secret-9fK2…`
 * and `xPasswordy…` as placeholders, so a real password was dropped (self-audit item 7).
 * Read word by word rather than with `(a|b)+`, which backtracks.
 */
export function isPlaceholderDbPassword(raw: string): boolean {
  let p = raw.toLowerCase().replace(/^[<[{(]+|[>\]})]+$/g, '').replace(/[-_\s]/g, '');
  if (/^(postgres|root|admin|user|pass|dev|test|supabase|1234+5*6*)$/.test(p)) return true;
  p = p.replace(/\d{1,4}$/, '');
  if (p === '') return false;
  while (p !== '') {
    const w = WORDS.find((x) => p.startsWith(x));
    if (!w) return false;
    p = p.slice(w.length);
  }
  return true;
}
