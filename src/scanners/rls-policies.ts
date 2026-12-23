/**
 * Pieces of the RLS replay split out of `rls.ts` (2026-12-23): the order a
 * migration series is applied in, how a policy is named, and ALTER POLICY.
 */
import { QUALIFIED_NAME, normaliseTable, readBalanced } from '../utils/sql.js';

/** The fields of a policy that ALTER POLICY can change, and where it was last shaped. */
export interface AlterablePolicy {
  name: string;
  table: string;
  roles: string[];
  using: string | null;
  withCheck: string | null;
  file: string;
  line: number;
}

export interface PolicyTail {
  command: string;
  roles: string[];
  permissive: boolean;
  using: string | null;
  withCheck: string | null;
}

/** The clauses after `CREATE POLICY name ON table` (or ALTER POLICY's). */
export function parsePolicyTail(tail: string): PolicyTail {
  const bodyStart = /\busing\s*\(|\bwith\s+check\s*\(/i.exec(tail);
  const header = bodyStart ? tail.slice(0, bodyStart.index) : tail;
  const body = bodyStart ? tail.slice(bodyStart.index) : '';

  const permissive = !/^\s*as\s+restrictive\b/i.test(header);
  const command = /\bfor\s+(all|select|insert|update|delete)\b/i.exec(header)?.[1]?.toUpperCase() ?? 'ALL';
  const toClause = /\bto\s+(.+?)\s*$/i.exec(header)?.[1];
  const roles = toClause
    ? toClause.split(',').map((r) => r.trim().replace(/^"(.*)"$/, '$1').toLowerCase()).filter(Boolean)
    : ['public'];

  let using: string | null = null;
  let withCheck: string | null = null;
  let rest = body;
  const usingKw = /^\s*using\s*(?=\()/i.exec(rest);
  if (usingKw) {
    const open = usingKw[0].length;
    using = readBalanced(rest, open);
    if (using !== null) rest = rest.slice(open + using.length + 2);
  }
  const checkKw = /^\s*with\s+check\s*(?=\()/i.exec(rest);
  if (checkKw) withCheck = readBalanced(rest, checkKw[0].length);
  return { command, roles, permissive, using, withCheck };
}

/**
 * A policy name as Postgres stores it: quoted names keep their case, unquoted
 * ones fold to lower case. Comparing them raw let `drop policy anyone_write`
 * miss `create policy Anyone_Write`, and the dropped policy was still reported.
 */
export function policyName(raw: string): string {
  return /^".*"$/.test(raw) ? raw.slice(1, -1) : raw.toLowerCase();
}

/**
 * The order a migration runner applies files in: digit runs compare as
 * numbers, everything else by code point. Plain `.sort()` put `10_debug.sql`
 * before `2_rls.sql`, so a later `disable row level security` was replayed
 * first and the table reported as protected. Zero-padded and timestamped
 * names (the Supabase CLI's) sort exactly as before.
 */
export function migrationOrder(a: string, b: string): number {
  const chunks = (s: string) => s.match(/\d+|\D+/g) ?? [];
  const x = chunks(a);
  const y = chunks(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const p = x[i]!;
    const q = y[i]!;
    if (p === q) continue;
    if (/^\d/.test(p) && /^\d/.test(q)) {
      const pn = p.replace(/^0+(?=\d)/, '');
      const qn = q.replace(/^0+(?=\d)/, '');
      if (pn.length !== qn.length) return pn.length - qn.length;
      if (pn !== qn) return pn < qn ? -1 : 1;
      return p.length - q.length; // `01` and `1`: keep it deterministic
    }
    return p < q ? -1 : 1;
  }
  return x.length - y.length;
}

/**
 * ALTER POLICY replaces only the clauses it carries. Not modelled, a policy
 * widened later (`alter policy p on t to anon using (true)`) was judged on its
 * original, narrow text and the hole was never reported. Returns whether the
 * statement was an ALTER POLICY.
 */
export function applyAlterPolicy(
  flat: string,
  policies: AlterablePolicy[],
  relPath: string,
  line: number,
): boolean {
  const m = new RegExp(`^alter\\s+policy\\s+(${QUALIFIED_NAME}|"[^"]+")\\s+on\\s+(${QUALIFIED_NAME})`, 'i').exec(flat);
  if (!m) return false;
  const pname = policyName(m[1]!);
  const ptable = normaliseTable(m[2]!);
  const tail = flat.slice(m[0].length);
  const target = policies.find((p) => p.name === pname && p.table === ptable);
  if (!target) return true;
  const rename = /^\s*rename\s+to\s+("[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)/i.exec(tail);
  if (rename) {
    target.name = policyName(rename[1]!);
    return true;
  }
  const parsed = parsePolicyTail(tail);
  const bodyStart = /\busing\s*\(|\bwith\s+check\s*\(/i.exec(tail);
  const header = bodyStart ? tail.slice(0, bodyStart.index) : tail;
  if (/\bto\s+\S/i.test(header)) target.roles = parsed.roles;
  if (/\busing\s*\(/i.test(tail)) target.using = parsed.using;
  if (/\bwith\s+check\s*\(/i.test(tail)) target.withCheck = parsed.withCheck;
  // Report it where the policy took its current shape.
  target.file = relPath;
  target.line = line;
  return true;
}

const ALTER_TABLE_HEAD = new RegExp(
  `^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:if\\s+exists\\s+)?(${QUALIFIED_NAME})\\s+(rename\\s+to|set\\s+schema)\\s+(${QUALIFIED_NAME})`,
  'i',
);

/**
 * `ALTER TABLE a RENAME TO b` and `… SET SCHEMA s` move a table, its RLS state and its
 * policies to the new name. Unmodelled, the old name kept its findings (a table moved to a
 * private schema still reported as exposed) and the new one started without its policies.
 * `RENAME COLUMN … TO` and `RENAME CONSTRAINT` are not this. True when the statement was one.
 */
export function applyTableRename<T extends { name: string; createdInPublic: boolean }>(
  flat: string,
  tables: Map<string, T>,
  policies: { table: string }[],
): boolean {
  const m = ALTER_TABLE_HEAD.exec(flat);
  if (!m) return false;
  const from = normaliseTable(m[1]!);
  const target = normaliseTable(m[3]!).split('.').pop()!;
  const to = /^rename/i.test(m[2]!)
    ? `${from.split('.')[0]}.${target}`
    : `${normaliseTable(m[3]! + '.x').split('.')[0]}.${from.split('.').pop()}`;
  const t = tables.get(from);
  if (t) {
    tables.delete(from);
    t.name = to;
    t.createdInPublic = to.startsWith('public.');
    tables.set(to, t);
  }
  for (const p of policies) if (p.table === from) p.table = to;
  return true;
}
