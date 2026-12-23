import type { Finding } from '../internal.js';
import { normaliseTable, readBalanced, QUALIFIED_NAME } from '../utils/sql.js';

/* ------------------------------------------------------------------------- *
 * Resolving a function across a migration series.
 *
 * A Postgres function's current definition is the LAST one in timestamp order
 * across the whole migrations directory, and a `DROP FUNCTION` later in the
 * series means there is no current definition at all. The RLS scanner replays
 * migrations in order and already models `DROP POLICY` that way, but it used to
 * push the function findings as it met each statement, so a definition that a
 * later migration replaced or dropped still reported -- the finding's subject
 * did not exist once the series finished replaying.
 *
 * Reported by the session that owns app B, 2026-11-12, as two symptoms of the
 * same defect: `CTS052` on a zero-argument `get_admin_user_ids()` with an anon
 * grant, which a later migration deletes and replaces with a `uuid[]` version
 * that returns only the intersection with ids the caller already holds; and
 * `CTS015` on the migration that pins `search_path` on that same zero-argument
 * function, one file before it is deleted.
 *
 * **What this does not claim.** The surviving definition is what the *repository*
 * says, and says nothing about what is deployed. Measured by that session three
 * days after the replacing migration was committed, the production database
 * still answered the wide zero-argument RPC for an anonymous caller -- the
 * migration had never been applied. So the findings below say "after the
 * migration series replays" rather than "in your database", and a probe that
 * claimed the second would be lying about evidence it does not have.
 * ------------------------------------------------------------------------- */

/**
 * How a function is identified here: qualified name plus argument count.
 *
 * Postgres identifies a function by name *and argument types*, so
 * `f()` and `f(uuid[])` are two different functions and dropping one leaves the
 * other. Arity separates those two reliably; full type resolution does not pay
 * for itself, because a `CREATE` carries names, types and defaults while a
 * `DROP` carries bare types, so matching them is guesswork on the exact cases
 * where guessing wrong loses a finding.
 *
 * Where arity cannot separate two overloads, this errs toward **keeping** the
 * finding: see `dropUnambiguous`.
 */
function key(name: string, arity: number): string {
  return `${name}/${arity}`;
}

/** Top-level argument count of a parenthesised list, 0 for `()`. */
export function arityOf(argText: string): number {
  const inner = argText.trim().replace(/^\(/, '').replace(/\)$/, '').trim();
  if (inner === '') return 0;
  let depth = 0;
  let commas = 0;
  let quote: string | null = null;
  for (const c of inner) {
    if (quote) {
      if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"') quote = c;
    else if (c === '(' || c === '[') depth++;
    else if (c === ')' || c === ']') depth--;
    else if (c === ',' && depth === 0) commas++;
  }
  return commas + 1;
}

interface Definition {
  name: string;
  arity: number;
  definer: boolean;
  pinnedSearchPath: boolean;
  file: string;
  line: number;
  /** Raw argument text, so two same-arity overloads can be told apart. */
  argText: string;
}

interface AnonGrant {
  /** Qualified name, or `schema.*` for `ALL FUNCTIONS IN SCHEMA`. */
  name: string;
  arity: number | null;
  grantees: string[];
  file: string;
  line: number;
  /** Replay position; a schema-wide grant covers only functions that existed then. */
  seq?: number;
}

/** Roles a grant to which makes a function callable without signing in. */
const UNAUTHENTICATED = new Set(['anon', 'public']);

/** One function a GRANT or REVOKE names. */
export interface FunctionTarget {
  name: string;
  arity: number | null;
}

/**
 * Every function a privilege statement's target names: `FUNCTION a(int), b(varchar(255))`,
 * or `ALL FUNCTIONS IN SCHEMA public, api` as `public.*`, `api.*`. Arguments are read with
 * balanced parentheses: cut at the first `)`, `varchar(255)` and `default now()` miscounted
 * the arity, and a second function in the list was never read. Null if not a function target.
 */
export function functionTargets(target: string): FunctionTarget[] | null {
  const all = /^\s*all\s+(?:functions|routines|procedures)\s+in\s+schema\s+([\s\S]+)$/i.exec(target);
  if (all) return all[1]!.split(',').map((sch) => ({ name: `${normaliseTable(sch.trim() + '.x').split('.')[0]}.*`, arity: null }));
  const head = /^\s*(?:function|routine|procedure)s?\s+/i.exec(target);
  if (!head) return null;
  const out: FunctionTarget[] = [];
  const nameRe = new RegExp(`\\s*(${QUALIFIED_NAME})\\s*`, 'y');
  let pos = head[0].length;
  for (;;) {
    nameRe.lastIndex = pos;
    const m = nameRe.exec(target);
    if (!m) break;
    pos = nameRe.lastIndex;
    let arity: number | null = null;
    if (target[pos] === '(') {
      const inner = readBalanced(target, pos);
      if (inner === null) break;
      arity = arityOf(`(${inner})`);
      pos += inner.length + 2;
    }
    out.push({ name: normaliseTable(m[1]!), arity });
    const comma = /^\s*,/.exec(target.slice(pos));
    if (!comma) break;
    pos += comma[0].length;
  }
  return out;
}

/** Same function, or a schema-wide target covering it; null arity matches every overload. */
function covers(a: FunctionTarget, b: FunctionTarget): boolean {
  const nameHit =
    a.name === b.name ||
    (a.name.endsWith('.*') && b.name.startsWith(a.name.slice(0, -1))) ||
    (b.name.endsWith('.*') && a.name.startsWith(b.name.slice(0, -1)));
  return nameHit && (a.arity === null || b.arity === null || a.arity === b.arity);
}

/**
 * The state of every function the series declares, and the anon grants on them.
 *
 * Nothing is reported until `findings()` runs, after the whole series has been
 * replayed -- that is the entire point.
 */
export class FunctionLedger {
  private defs = new Map<string, Definition>();
  /** Every definition ever seen for a key, to spot same-arity overloads. */
  private seen = new Map<string, Set<string>>();
  private dropped = new Set<string>();
  private grants: AnonGrant[] = [];
  /** Replay position each key was first declared at, kept across `CREATE OR REPLACE`. */
  private born = new Map<string, number>();
  private seq = 0;

  /** `CREATE [OR REPLACE] FUNCTION`. Last one in series order wins. */
  declare(d: Definition): void {
    const k = key(d.name, d.arity);
    this.defs.set(k, d);
    this.dropped.delete(k);
    if (!this.born.has(k)) this.born.set(k, ++this.seq);
    const shapes = this.seen.get(k) ?? new Set<string>();
    shapes.add(d.argText.replace(/\s+/g, ' ').trim().toLowerCase());
    this.seen.set(k, shapes);
  }

  /**
   * `DROP FUNCTION`. Only takes effect when the signature is unambiguous.
   *
   * If two definitions with this name and arity had different argument text,
   * one `DROP` naming bare types cannot be matched to one of them, so the
   * definition is kept and the finding stands. Keeping a finding that should
   * have gone is a cost in attention; dropping one that should have stayed is a
   * missed vulnerability, and the asymmetry decides it.
   */
  drop(name: string, arity: number): void {
    const k = key(name, arity);
    if (!this.dropUnambiguous(k)) return;
    this.defs.delete(k);
    this.dropped.add(k);
    // Dropping a function drops its privileges; a later CREATE starts without them.
    this.born.delete(k);
    this.grants = this.grants.filter((g) => !(g.name === name && (g.arity === null || g.arity === arity)));
  }

  /** `ALTER FUNCTION`: change what a surviving definition says about itself. */
  alter(t: FunctionTarget, patch: { definer?: boolean; pinnedSearchPath?: boolean; renameTo?: string }): void {
    for (const [k, d] of [...this.defs]) {
      if (d.name !== t.name || (t.arity !== null && d.arity !== t.arity)) continue;
      const next = { ...d, ...(patch.definer === undefined ? {} : { definer: patch.definer }) };
      if (patch.pinnedSearchPath !== undefined) next.pinnedSearchPath = patch.pinnedSearchPath;
      if (patch.renameTo) {
        this.defs.delete(k);
        next.name = patch.renameTo;
        this.defs.set(key(next.name, next.arity), next);
        for (const g of this.grants) if (g.name === d.name && (g.arity === null || g.arity === d.arity)) g.name = next.name;
      } else {
        this.defs.set(k, next);
      }
    }
  }

  private dropUnambiguous(k: string): boolean {
    return (this.seen.get(k)?.size ?? 0) <= 1;
  }

  /** `GRANT EXECUTE ON FUNCTION … TO anon`. */
  grantToUnauthenticated(g: AnonGrant): void {
    // Granting again what is already granted is one privilege, reported where it was last given.
    const same = this.grants.filter((e) => e.name === g.name && e.arity === g.arity);
    const grantees = [...new Set([...same.flatMap((e) => e.grantees), ...g.grantees])];
    this.grants = this.grants.filter((e) => !same.includes(e));
    this.grants.push({ ...g, grantees, seq: same[0]?.seq ?? ++this.seq });
  }

  /**
   * `REVOKE EXECUTE ON FUNCTION … FROM anon` takes those roles off the grants it covers.
   * Only the roles it names: `REVOKE … FROM authenticated` used to cancel an anon grant.
   */
  revoke(target: FunctionTarget, roles: string[]): void {
    this.grants = this.grants
      .map((g) => (covers(target, g) ? { ...g, grantees: g.grantees.filter((r) => !roles.includes(r)) } : g))
      .filter((g) => g.grantees.some((r) => UNAUTHENTICATED.has(r)));
  }

  /** The surviving definition for a name/arity, or null if dropped or never made. */
  private surviving(name: string, arity: number | null): Definition | null {
    if (arity !== null) return this.defs.get(key(name, arity)) ?? null;
    // A grant that named no argument types matches whatever single definition
    // of that name survives; with several, it cannot be pinned to one.
    const all = [...this.defs.values()].filter((d) => d.name === name);
    return all.length === 1 ? all[0]! : null;
  }

  /** Judged once, after the series has replayed. */
  findings(): Finding[] {
    const out: Finding[] = [];

    for (const d of this.defs.values()) {
      if (!d.definer || d.pinnedSearchPath) continue;
      out.push({
        id: 'CTS015',
        severity: 'medium',
        title: 'SECURITY DEFINER function without a pinned search_path',
        detail:
          `\`${d.name}\` runs with the definer's privileges but inherits the caller's \`search_path\`. ` +
          'A caller who can create objects in a schema earlier on that path can shadow a table or ' +
          'operator the function uses and have their own code run as the definer. This is the ' +
          'definition that survives after the migration series replays.',
        fix: 'Add `SET search_path = \'\'` (or an explicit schema list) to the function definition.',
        file: d.file,
        line: d.line,
        cwe: 'CWE-426: Untrusted Search Path',
        owasp: 'A01:2025 - Broken Access Control',
        meta: { function: d.name, arity: d.arity },
      });
    }

    for (const g of this.grants) {
      const subjects = g.name.endsWith('.*')
        ? [...this.defs.entries()]
            .filter(([k, d]) => d.name.startsWith(g.name.slice(0, -1)) && (this.born.get(k) ?? 0) < (g.seq ?? 0))
            .map(([, d]) => d)
        : [this.surviving(g.name, g.arity)];
      for (const d of subjects) {
      if (!d || !d.definer) continue;
      out.push({
        id: 'CTS052',
        severity: 'high',
        title: 'SECURITY DEFINER function is callable without signing in',
        detail:
          `\`${d.name}\` runs with its owner's privileges and EXECUTE is granted to ` +
          `${g.grantees.join(', ')}. Anyone holding the public anon key can call it, and whatever ` +
          'it does happens with the definer’s rights rather than theirs — Row Level Security ' +
          'included. Both the grant and the definition survive the migration series.',
        fix:
          `REVOKE EXECUTE ON FUNCTION ${d.name} FROM anon, public;\n` +
          'Grant it to `authenticated` only, and check the caller inside the function body.',
        file: g.file,
        line: g.line,
        cwe: 'CWE-269: Improper Privilege Management',
        owasp: 'A01:2025 - Broken Access Control',
        meta: { function: d.name, grantees: g.grantees },
      });
      }
    }

    return out;
  }
}

const DROP_FUNCTION = new RegExp(
  `^drop\\s+function\\s+(?:if\\s+exists\\s+)?(${QUALIFIED_NAME})\\s*(\\([^)]*\\))?`,
  'i',
);
/**
 * `REVOKE [GRANT OPTION FOR] EXECUTE|ALL … ON <target> FROM <roles> [CASCADE|RESTRICT]`, split
 * by searching for the keywords rather than one pattern with three open-ended parts.
 */
function parseRevoke(flat: string): { target: string; roles: string } | null {
  if (!/^revoke\s+(?:grant\s+option\s+for\s+)?(?:execute|all)\b/i.test(flat)) return null;
  const on = /\son\s/i.exec(flat);
  const from = flat.toLowerCase().lastIndexOf(' from ');
  if (!on || from < on.index) return null;
  const roles = flat.slice(from + 6).replace(/\b(?:cascade|restrict)\b/gi, '').replace(/[;\s]+$/, '');
  return { target: flat.slice(on.index + on[0].length, from), roles };
}

/** `anon, "public", authenticated` → lower-cased bare role names. */
export function roleList(text: string): string[] {
  return text.split(',').map((r) => r.trim().replace(/^group\s+/i, '').replace(/^"(.*)"$/, '$1').toLowerCase());
}

/**
 * A function statement with its body and string literals blanked, so that what the body
 * does is not read as what the function is. `set search_path` run *inside* the body was
 * taken for a pinned search path, and the words `security definer` in a comment or string
 * for the attribute. Dollar quotes are matched by search, not by a backreference pattern.
 */
export function functionHeader(flat: string): string {
  let out = '';
  let i = 0;
  while (i < flat.length) {
    const c = flat[i]!;
    const tag = c === '$' ? /^\$[A-Za-z_]*\$/.exec(flat.slice(i, i + 64))?.[0] : undefined;
    if (tag) {
      const end = flat.indexOf(tag, i + tag.length);
      out += ' $$ ';
      i = end === -1 ? flat.length : end + tag.length;
    } else if (c === "'") {
      let j = i + 1;
      while (j < flat.length && !(flat[j] === "'" && flat[j + 1] !== "'")) j += flat[j] === "'" ? 2 : 1;
      out += "''";
      i = j + 1;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/**
 * Record any `CREATE [OR REPLACE] FUNCTION`, definer or not: replacing a definer function
 * with an invoker one ends the definer state, and recording only definer definitions left
 * the old one standing. Returns whether the surviving definition is a definer.
 */
export function declareFunction(fns: FunctionLedger, flat: string, name: string, file: string, line: number): boolean {
  const header = functionHeader(flat);
  const open = flat.indexOf('(');
  const argText = `(${(open === -1 ? null : readBalanced(flat, open)) ?? ''})`;
  const definer = /\bsecurity\s+definer\b/i.test(header);
  fns.declare({ name, arity: arityOf(argText), argText, definer, pinnedSearchPath: /\bset\s+search_path\b/i.test(header), file, line });
  return definer;
}

/** `ALTER FUNCTION name[(args)] SET search_path … | RESET … | SECURITY … | RENAME TO …`. */
function applyAlterFunction(fns: FunctionLedger, flat: string): boolean {
  const head = /^alter\s+(?:function|procedure|routine)\s+/i.exec(flat);
  if (!head) return false;
  const [target] = functionTargets('function ' + flat.slice(head[0].length)) ?? [];
  if (!target) return false;
  const rest = functionHeader(flat.slice(head[0].length));
  const security = /\bsecurity\s+(definer|invoker)\b/i.exec(rest)?.[1]?.toLowerCase();
  const pinned = /\bset\s+search_path\b/i.test(rest) ? true : /\breset\s+(?:search_path|all)\b/i.test(rest) ? false : undefined;
  const renamed = new RegExp(`\\brename\\s+to\\s+(${QUALIFIED_NAME})`, 'i').exec(rest)?.[1];
  const schema = new RegExp(`\\bset\\s+schema\\s+(${QUALIFIED_NAME})`, 'i').exec(rest)?.[1];
  const renameTo = renamed
    ? `${target.name.split('.')[0]}.${normaliseTable(renamed).split('.').pop()}`
    : schema
      ? `${normaliseTable(schema + '.x').split('.')[0]}.${target.name.split('.').pop()}`
      : undefined;
  fns.alter(target, { definer: security === undefined ? undefined : security === 'definer', pinnedSearchPath: pinned, renameTo });
  return true;
}

/**
 * Apply a `DROP FUNCTION` or `REVOKE … ON FUNCTION` to the ledger.
 *
 * Returns true when the statement was one of those, so the caller's replay loop
 * can move on. Both live here rather than in the scanner because they are the
 * two statements that *undo* what the ledger recorded, and splitting a model
 * from the statements that mutate it is how one of them gets forgotten -- which
 * is exactly what happened: `DROP POLICY` was modelled and `DROP FUNCTION`
 * never was.
 */
export function applyFunctionStatement(fns: FunctionLedger, flat: string): boolean {
  if (applyAlterFunction(fns, flat)) return true;
  const drop = DROP_FUNCTION.exec(flat);
  if (drop) {
    fns.drop(normaliseTable(drop[1]!), arityOf(drop[2] ?? '()'));
    return true;
  }
  const revoke = parseRevoke(flat.replace(/\s+/g, ' '));
  const targets = revoke ? functionTargets(revoke.target) : null;
  if (revoke && targets) {
    for (const t of targets) fns.revoke(t, roleList(revoke.roles));
    return true;
  }
  return false;
}
