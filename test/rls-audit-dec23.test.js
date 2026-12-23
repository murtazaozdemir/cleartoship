import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { scan } from '../dist/index.js';
import { migrationOrder } from '../dist/scanners/rls-policies.js';
import { splitStatements, blankSqlComments } from '../dist/utils/sql.js';

// The 2026-12-23 self-audit: four ways a migration series with a real RLS hole
// was reported clear. Each case is paired with the look-alike that must keep
// its current answer, so none of these can be fixed by going quiet.

async function rls(migrations) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-rls-dec23-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ dependencies: { '@supabase/supabase-js': '2.45.0' } }));
  mkdirSync(join(dir, 'supabase', 'migrations'), { recursive: true });
  for (const [name, sql] of Object.entries(migrations)) {
    writeFileSync(join(dir, 'supabase', 'migrations', name), sql);
  }
  const result = await scan({ root: dir, offline: true, noCommunity: true });
  return result.findings.filter((f) => /^CTS01\d$|^CTS05\d$/.test(f.id)).map((f) => `${f.id}:${f.severity}`);
}

const NOTES = [
  'create table public.notes (id uuid primary key, user_id uuid, body text);',
  'alter table public.notes enable row level security;',
  'create policy "own" on public.notes for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());',
  'create policy "own read" on public.notes for select to authenticated using (user_id = auth.uid());',
].join('\n');

test('ALTER POLICY that widens a policy to anon is judged on its new text', async () => {
  const widened = await rls({ '001.sql': NOTES + '\nalter policy "own" on public.notes to anon, authenticated using (true) with check (true);\n' });
  assert.ok(widened.includes('CTS012:critical'), JSON.stringify(widened));

  // Narrowing, or only renaming, must not invent a finding.
  assert.deepEqual(await rls({ '001.sql': NOTES + '\nalter policy "own" on public.notes rename to "owner only";\n' }), []);
  assert.deepEqual(await rls({ '001.sql': NOTES + '\nalter policy "own" on public.notes to authenticated;\n' }), []);
  assert.deepEqual(await rls({ '001.sql': NOTES }), []);
});

test('ALTER POLICY keeps the clauses it does not mention', async () => {
  // Only the role list changes; the owner predicate stays, so this is still safe.
  assert.deepEqual(await rls({ '001.sql': NOTES + '\nalter policy "own read" on public.notes to authenticated, anon;\n' }), []);
  // Only USING changes, to always-true, on the write policy: a hole.
  const out = await rls({ '001.sql': NOTES + '\nalter policy "own" on public.notes using (true) with check (true);\n' });
  assert.ok(out.some((x) => x.startsWith('CTS012')), JSON.stringify(out));
});

test('a renamed policy is dropped under its new name, and unquoted names fold case', async () => {
  const anyoneWrite = [
    'create table public.items (id uuid primary key, user_id uuid);',
    'alter table public.items enable row level security;',
    'create policy "own" on public.items for select using (user_id = auth.uid());',
    'create policy Anyone_Write on public.items for update to anon using (true);',
  ].join('\n');
  assert.ok((await rls({ '001.sql': anyoneWrite })).includes('CTS012:critical'));
  assert.deepEqual(await rls({ '001.sql': anyoneWrite + '\ndrop policy anyone_write on public.items;\n' }), []);
  assert.deepEqual(
    await rls({ '001.sql': anyoneWrite + '\nalter policy anyone_write on public.items rename to tmp;\ndrop policy tmp on public.items;\n' }),
    [],
  );
  // A quoted name keeps its case: dropping the lower-case one drops nothing.
  const quoted = anyoneWrite.replace('Anyone_Write', '"Anyone_Write"');
  assert.ok((await rls({ '001.sql': quoted + '\ndrop policy anyone_write on public.items;\n' })).includes('CTS012:critical'));
});

test('an E-string escape or a nested comment no longer hides the rest of the file', async () => {
  const secrets = 'create table public.secrets (id uuid primary key, api_key text);\n';
  assert.ok((await rls({ '001.sql': "comment on table public.secrets is E'User\\'s table';\n" + secrets })).some((x) => x.startsWith('CTS010')));
  assert.ok((await rls({ '001.sql': '/* setup /* nested */ done */\n' + secrets })).some((x) => x.startsWith('CTS010')));
  // Control: a plain string with a doubled quote, and a backslash in a non-E string, still split right.
  assert.ok((await rls({ '001.sql': "comment on table public.x is 'it''s';\n" + secrets })).some((x) => x.startsWith('CTS010')));
  const parts = splitStatements("select 'a\\'; select 2;");
  assert.equal(parts.length, 2, 'a backslash only escapes inside E strings');
  assert.equal(splitStatements("select e'a\\';b'; select 2;").length, 2);
  // An identifier ending in e is not an E prefix.
  assert.equal(splitStatements("select name'a\\'; select 2;").length, 2);
  // Line numbers survive both.
  const lines = splitStatements("/* a\n/* b\n*/\n*/\nselect E'x\\\ny';\nselect 1;");
  assert.deepEqual(lines.map((s) => s.line), [5, 7]);
  assert.equal(blankSqlComments('/* a /* b */ c */ x').trim(), 'x');
});

test('migrations replay in the order a runner applies them: 2 before 10', async () => {
  const create = 'create table public.secrets (id uuid primary key, user_id uuid, api_key text);';
  const enable = 'alter table public.secrets enable row level security;\ncreate policy p on public.secrets for select using (user_id = auth.uid());';
  const disable = 'alter table public.secrets disable row level security;';
  assert.ok((await rls({ '1_init.sql': create, '2_rls.sql': enable, '10_debug.sql': disable })).some((x) => x.startsWith('CTS010')));
  assert.deepEqual(await rls({ '1_init.sql': create, '2_disable.sql': disable, '10_rls.sql': enable }), []);
  // Timestamped names are unaffected.
  assert.deepEqual(
    await rls({ '20240101000000_init.sql': create, '20240201000000_rls.sql': enable }),
    [],
  );

  const sorted = ['10_x.sql', '2_x.sql', '1_x.sql', '0002_a.sql', '20240101_b.sql', 'a/10.sql', 'a/9.sql'].sort(migrationOrder);
  assert.deepEqual(sorted, ['1_x.sql', '2_x.sql', '0002_a.sql', '10_x.sql', '20240101_b.sql', 'a/9.sql', 'a/10.sql']);
});

test('ALTER TABLE IF EXISTS ONLY is read', async () => {
  assert.deepEqual(
    await rls({ '001.sql': 'create table public.a (id uuid primary key);\nalter table if exists only public.a enable row level security;\ncreate policy p on public.a for select using (true);\n' }),
    [],
  );
});

// --- item 12: which functions a GRANT or REVOKE names, and to whom ---------------
const DEFINER = (name, args = '') =>
  `create function public.${name}(${args}) returns void language sql security definer set search_path = '' as $$ select 1 $$;`;
const cts052 = async (sql) => (await rls({ '0001_f.sql': sql.join('\n') })).filter((f) => f.startsWith('CTS052')).length;

test('CTS052: REVOKE takes off only the roles it names (item 12)', async () => {
  const grant = [DEFINER('wipe'), 'grant execute on function public.wipe() to anon;'];
  assert.equal(await cts052([...grant, 'revoke execute on function public.wipe() from authenticated;']), 1);
  assert.equal(await cts052([...grant, 'revoke execute on function public.wipe() from anon;']), 0);
  assert.equal(await cts052([...grant, 'revoke all on function public.wipe() from public, anon cascade;']), 0);
});

test('CTS052: arity is read with balanced parentheses, and every function in a grant counts (item 12)', async () => {
  // Two arguments, one of them varchar(255): the revoke names the same function.
  assert.equal(
    await cts052([
      DEFINER('rename', 'id uuid, label varchar(255)'),
      'grant execute on function public.rename(uuid, varchar(255)) to anon;',
      'revoke execute on function public.rename(uuid, varchar) from anon;',
    ]),
    0,
  );
  // A second function in the same grant was never read.
  assert.equal(
    await cts052([DEFINER('a'), DEFINER('b'), 'grant execute on function public.a(), public.b() to anon;']),
    2,
  );
  // A default with a call in it does not cut the argument list short.
  assert.equal(
    await cts052([
      DEFINER('stamp', 'at timestamptz default now(), who uuid'),
      'grant execute on function public.stamp(timestamptz, uuid) to anon;',
    ]),
    1,
  );
});

test('CTS052: ALL FUNCTIONS IN SCHEMA covers the functions that existed then (item 12)', async () => {
  assert.equal(await cts052([DEFINER('a'), DEFINER('b'), 'grant execute on all functions in schema public to anon;']), 2);
  assert.equal(await cts052(['grant execute on all functions in schema public to anon;', DEFINER('later')]), 0);
  assert.equal(
    await cts052([DEFINER('a'), 'grant execute on all functions in schema public to anon;', 'revoke execute on all functions in schema public from anon;']),
    0,
  );
  // Dropping a function drops its privileges; re-creating it does not bring the grant back.
  assert.equal(
    await cts052([DEFINER('a'), 'grant execute on function public.a() to anon;', 'drop function public.a();', DEFINER('a')]),
    0,
  );
});

test('CTS052: the same grant given again is one finding, not one per copy', async () => {
  const copy = [DEFINER('bump', 'id uuid'), 'revoke all on function public.bump(uuid) from public;', 'grant execute on function public.bump(uuid) to anon, authenticated;'];
  assert.equal(await cts052([...copy, ...copy, ...copy]), 1);
});

// --- item 14: the definer state after the series, not at the first CREATE ---------
const cts015 = async (sql) => (await rls({ '0001_f.sql': sql.join('\n') })).filter((f) => f.startsWith('CTS015')).length;
const UNPINNED = (name, body = 'select 1') => `create or replace function public.${name}() returns void language plpgsql security definer as $$ begin ${body}; end $$;`;

test('CTS015/CTS052: ALTER FUNCTION and an invoker replacement change the definer state (item 14)', async () => {
  assert.equal(await cts015([UNPINNED('f')]), 1);
  assert.equal(await cts015([UNPINNED('f'), "alter function public.f() set search_path = '';"]), 0);
  assert.equal(await cts015([UNPINNED('f'), "alter function public.f() set search_path = '';", 'alter function public.f() reset search_path;']), 1);
  // Replaced by an invoker function: no longer a definer at all.
  const invoker = 'create or replace function public.f() returns void language sql security invoker as $$ select 1 $$;';
  assert.equal(await cts015([UNPINNED('f'), invoker]), 0);
  assert.equal(await cts052([UNPINNED('f'), 'grant execute on function public.f() to anon;', invoker]), 0);
  assert.equal(await cts052([invoker, 'grant execute on function public.f() to anon;', 'alter function public.f() security definer;']), 1);
  // Renamed: the grant and the definition move together.
  assert.equal(await cts052([UNPINNED('f'), 'grant execute on function public.f() to anon;', 'alter function public.f() rename to g;']), 1);
});

test('CTS015: set search_path run inside the body is not a pinned search path (item 14)', async () => {
  assert.equal(await cts015([UNPINNED('f', "perform set_config('search_path', 'public', true); set search_path = public")]), 1);
  assert.equal(await cts015(["create function public.f() returns void language sql security definer set search_path = '' as $$ select 1 $$;"]), 0);
  // The words in a string or the body are not the attribute.
  assert.equal(await cts015(["create function public.f() returns text language sql as $$ select 'security definer' $$;"]), 0);
});

// --- item 15: a view's state after the series, not at its CREATE ---------------
const cts016 = async (sql) => (await rls({ '0001_v.sql': sql.join('\n') })).filter((f) => f.startsWith('CTS016') || f.startsWith('CTS019'));
const VIEW = 'create view public.v as select id from public.notes;';

test('CTS016: ALTER VIEW, DROP and a replacement are applied before a view is judged (item 15)', async () => {
  assert.deepEqual(await cts016([VIEW]), ['CTS016:medium']);
  assert.deepEqual(await cts016([VIEW, 'alter view public.v set (security_invoker = on);']), []);
  assert.deepEqual(await cts016([VIEW, 'alter view public.v set (security_invoker = on);', 'alter view public.v reset (security_invoker);']), ['CTS016:medium']);
  assert.deepEqual(await cts016([VIEW, 'drop view if exists public.v cascade;']), []);
  assert.deepEqual(await cts016([VIEW, 'create or replace view public.v with (security_invoker = true) as select id from public.notes;']), []);
  assert.deepEqual(await cts016([VIEW, 'alter view public.v set schema private;']), []);
  // Bare `security_invoker` is true in Postgres; `= off` is not.
  assert.deepEqual(await cts016(['create view public.v with (security_invoker) as select 1;']), []);
  assert.deepEqual(await cts016(['create view public.v with (security_invoker = off) as select 1;']), ['CTS016:medium']);
  // The word in the query is not the option.
  assert.deepEqual(await cts016(["create view public.v as select 'security_invoker = on' as x;"]), ['CTS016:medium']);
  // Materialized and auth.users views keep their findings until dropped.
  assert.deepEqual(await cts016(['create materialized view public.m as select 1;']), ['CTS016:high']);
  assert.deepEqual(await cts016(['create materialized view public.m as select 1;', 'drop materialized view public.m;']), []);
  assert.deepEqual(await cts016(['create view public.u as select email from auth.users;']), ['CTS019:critical']);
});

// --- item 13: a renamed or moved table keeps its state under its new name ------
test('ALTER TABLE RENAME TO / SET SCHEMA move the table, its RLS state and its policies (item 13)', async () => {
  const bare = ['create table public.t (id uuid primary key, user_id uuid);'];
  const unprotected = async (sql) => (await rls({ '0001_t.sql': sql.join('\n') })).filter((f) => /^CTS01[0-4]/.test(f));
  const base = await unprotected(bare);
  assert.ok(base.length > 0, 'a public table without RLS is reported');
  // Moved out of the exposed schema: nothing to report.
  assert.deepEqual(await unprotected([...bare, 'alter table public.t set schema private;']), []);
  // Renamed: the new name is the same unprotected table, reported once, not zero times.
  assert.deepEqual(await unprotected([...bare, 'alter table public.t rename to t2;']), base);
  // Renamed after RLS and an owner policy: still protected under the new name.
  assert.deepEqual(
    await unprotected([
      ...bare,
      'alter table public.t enable row level security;',
      'create policy "own" on public.t for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());',
      'alter table if exists only public.t rename to t2;',
    ]),
    [],
  );
  // A column rename is not a table rename.
  assert.deepEqual(await unprotected([...bare, 'alter table public.t rename column user_id to owner_id;']), base);
});
