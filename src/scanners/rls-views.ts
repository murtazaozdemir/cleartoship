import type { Finding } from '../internal.js';
import { normaliseTable, QUALIFIED_NAME } from '../utils/sql.js';

/* ------------------------------------------------------------------------- *
 * Views across a migration series.
 *
 * A view was judged at its CREATE and never again, so a later
 * `ALTER VIEW … SET (security_invoker = on)`, a `DROP VIEW`, or a replacement
 * that adds the option still reported the first definition (and an `ALTER …
 * RESET` that removes it reported nothing). Like functions (`sql-functions.ts`),
 * each view's state is recorded through the replay and judged once at the end.
 * ------------------------------------------------------------------------- */

interface ViewState {
  name: string;
  materialized: boolean;
  overAuthUsers: boolean;
  invoker: boolean;
  file: string;
  line: number;
}

/**
 * `security_invoker` in a `WITH (…)` or `SET (…)` list: `= on|true|yes|1`, or bare, which
 * Postgres reads as true. Undefined when the list does not mention it.
 */
export function invokerOption(text: string): boolean | undefined {
  const m = /\bsecurity_invoker\b\s*(?:=\s*'?(\w+)'?)?/i.exec(text);
  if (!m) return undefined;
  return m[1] === undefined || /^(on|true|yes|1)$/i.test(m[1]);
}

const CREATE = new RegExp(
  `^create\\s+(?:or\\s+replace\\s+)?(materialized\\s+)?(?:(?:temp|temporary|recursive)\\s+)*view\\s+(?:if\\s+not\\s+exists\\s+)?(${QUALIFIED_NAME})`,
  'i',
);
const DROP = /^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?/i;
const ALTER = new RegExp(`^alter\\s+(?:materialized\\s+)?view\\s+(?:if\\s+exists\\s+)?(${QUALIFIED_NAME})\\s+([\\s\\S]*)$`, 'i');

export class ViewLedger {
  private views = new Map<string, ViewState>();

  /** Apply a CREATE, DROP or ALTER of a view. True when the statement was one. */
  apply(flat: string, file: string, line: number): boolean {
    const create = CREATE.exec(flat);
    if (create) {
      // The options precede `AS`; the query after it may mention the word in a string.
      const afterName = flat.slice(create[0].length);
      const options = afterName.slice(0, /\bas\b/i.exec(afterName)?.index ?? afterName.length);
      const name = normaliseTable(create[2]!);
      this.views.set(name, {
        name,
        materialized: Boolean(create[1]),
        overAuthUsers: /\bauth\s*\.\s*users\b/i.test(flat),
        invoker: invokerOption(options) ?? false,
        file,
        line,
      });
      return true;
    }
    const drop = DROP.exec(flat);
    if (drop) {
      const list = flat.slice(drop[0].length).replace(/\b(?:cascade|restrict)\b/gi, '').replace(/[;\s]+$/, '');
      for (const n of list.split(',')) this.views.delete(normaliseTable(n));
      return true;
    }
    const alter = ALTER.exec(flat);
    if (!alter) return false;
    const name = normaliseTable(alter[1]!);
    const rest = alter[2]!;
    const v = this.views.get(name);
    if (!v) return true;
    if (/^reset\b/i.test(rest) && invokerOption(rest) !== undefined) v.invoker = false;
    else if (/^set\s*\(/i.test(rest)) v.invoker = invokerOption(rest) ?? v.invoker;
    const renamed = new RegExp(`^rename\\s+to\\s+(${QUALIFIED_NAME})`, 'i').exec(rest)?.[1];
    const schema = new RegExp(`^set\\s+schema\\s+(${QUALIFIED_NAME})`, 'i').exec(rest)?.[1];
    if (renamed || schema) {
      this.views.delete(name);
      v.name = renamed
        ? `${name.split('.')[0]}.${normaliseTable(renamed).split('.').pop()}`
        : `${normaliseTable(schema! + '.x').split('.')[0]}.${name.split('.').pop()}`;
      this.views.set(v.name, v);
    }
    return true;
  }

  /** Judged once, after the series has replayed. */
  findings(): Finding[] {
    const out: Finding[] = [];
    for (const v of this.views.values()) {
      if (!v.name.startsWith('public.')) continue;
      const base = { file: v.file, line: v.line, owasp: 'A01:2025 - Broken Access Control' };
      // A view over auth.users republishes every account's email and, on
      // older projects, the encrypted password, through the REST API.
      if (v.overAuthUsers) {
        out.push({
          id: 'CTS019',
          severity: 'critical',
          title: 'auth.users is republished through the public schema',
          detail:
            `${v.materialized ? 'Materialized view' : 'View'} \`${v.name}\` selects from \`auth.users\` ` +
            'and lives in the schema PostgREST exposes. Supabase keeps that table out of the API ' +
            'precisely because it holds every user’s email address, phone number and auth metadata; ' +
            'a view over it hands all of that back to the API.',
          fix:
            `Drop the view, or move it to a private schema and expose only the columns you need ` +
            'through a `security_invoker` view over your own `profiles` table.',
          ...base,
          cwe: 'CWE-200: Exposure of Sensitive Information to an Unauthorized Actor',
          meta: { view: v.name, materialized: v.materialized },
        });
      } else if (v.materialized) {
        // Materialized views never consult the RLS of their base tables.
        out.push({
          id: 'CTS016',
          severity: 'high',
          title: 'Materialized view is exposed over the Data API',
          detail:
            `Materialized view \`${v.name}\` is in the public schema. Materialized views hold their ` +
            'own copy of the data and never evaluate the Row Level Security policies of the tables ' +
            'they were built from, so every row in the snapshot is readable by anyone who can reach ' +
            'the API.',
          fix:
            'Move the materialized view into a private schema and expose a filtered, ' +
            '`security_invoker` view over it, or revoke SELECT from `anon` and `authenticated`.',
          ...base,
          cwe: 'CWE-863: Incorrect Authorization',
          meta: { view: v.name, materialized: true },
        });
      } else if (!v.invoker) {
        out.push({
          id: 'CTS016',
          severity: 'medium',
          title: 'API-exposed view runs with definer rights',
          detail:
            `View \`${v.name}\` is in the public schema, so PostgREST exposes it over the REST API. ` +
            'Without `security_invoker`, it queries its base tables as the view owner and the ' +
            'caller-side RLS policies on those tables are not applied. This is the definition that ' +
            'survives after the migration series replays.',
          fix:
            "Recreate the view with `WITH (security_invoker = on)`, or move it out of the `public` " +
            'schema so it is not exposed through the API.',
          ...base,
          cwe: 'CWE-863: Incorrect Authorization',
        });
      }
    }
    return out;
  }
}
