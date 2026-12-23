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
