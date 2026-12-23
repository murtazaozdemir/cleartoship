import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';

import { scan } from '../dist/index.js';

// The 2026-12-23 self-audit: two ways an unauthenticated write was reported
// clean. Each positive is paired with the look-alike that must stay clean.

async function run(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-sa-dec23-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { next: '15.5.24', react: '19.0.0' } }));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), Array.isArray(body) ? body.join('\n') : body);
  }
  return scan({ root: dir, offline: true, noCommunity: true });
}
const cts001 = (r) => r.findings.filter((f) => f.id === 'CTS001').map((f) => `${f.severity} ${f.meta?.route ?? f.file}`).sort();

const HANDLERS = [
  "import { auth } from '@/lib/auth'",
  'export async function deleteUser(req: Request) {',
  '  const body = await req.json()',
  '  await db.user.delete({ where: { id: body.id } })',
  '}',
  'export async function safeDelete(req: Request) {',
  '  const session = await auth()',
  "  if (!session) return new Response('no', { status: 401 })",
  '  const body = await req.json()',
  '  await db.user.delete({ where: { id: body.id, ownerId: session.user.id } })',
  '}',
  'export default async function (req: Request) { await db.post.deleteMany({}) }',
];

test('a route whose handler is imported is analysed, under the route it is served at', async () => {
  const r = await run({
    'lib/handlers.ts': HANDLERS,
    'lib/auth.ts': 'export async function auth() { return null }',
    'app/api/a/route.ts': "export { deleteUser as POST } from '@/lib/handlers'",
    'app/api/b/route.ts': ["import { deleteUser } from '@/lib/handlers'", 'export const POST = deleteUser'],
    'app/api/c/route.ts': ["import { deleteUser } from '@/lib/handlers'", "import { withRateLimit } from '@/lib/rate'", 'export const POST = withRateLimit(deleteUser)'],
    'app/api/d/route.ts': ["import h from '@/lib/handlers'", 'export { h as DELETE }'],
    'app/api/safe/route.ts': "export { safeDelete as POST } from '@/lib/handlers'",
  });
  assert.deepEqual(cts001(r), [
    'critical app/api/a/route.ts',
    'critical app/api/b/route.ts',
    'critical app/api/c/route.ts',
    'critical app/api/d/route.ts',
  ]);
  // Reported where the code is, and saying which endpoint it is.
  const a = r.findings.find((f) => f.meta?.route === 'app/api/a/route.ts');
  assert.equal(a.file, 'lib/handlers.ts');
  assert.match(a.detail, /POST \/api\/a/);
  assert.deepEqual(r.incomplete, []);
});

test('an imported handler that cannot be followed makes the run incomplete, never clear', async () => {
  const r = await run({
    'lib/handlers.ts': HANDLERS,
    'app/api/e/route.ts': "export { POST } from 'some-package'",
    'app/api/f/route.ts': "export * from '@/lib/handlers'",
    'app/api/g/route.ts': "export { nothere as POST } from '@/lib/handlers'",
    'app/api/h/route.ts': ["import { make } from '@/lib/handlers'", 'export const { GET, POST } = make()'],
  });
  assert.deepEqual(cts001(r), []);
  const notes = r.incomplete.join('\n');
  for (const route of ['app/api/e', 'app/api/f', 'app/api/g', 'app/api/h']) assert.match(notes, new RegExp(route));
  // A type-only re-export is not a handler.
  const t = await run({ 'lib/t.ts': 'export type X = 1', 'app/api/t/route.ts': "export type { X } from '@/lib/t'\nexport async function GET() { return Response.json(1) }" });
  assert.deepEqual(t.incomplete, []);
});

test('database writes the verb list did not know are writes', async () => {
  const r = await run({
    'app/actions/bad.ts': [
      "'use server'",
      'export async function a1(id: string, title: string) { await Post.findByIdAndUpdate(id, { title }) }',
      'export async function a2(id: string) { await Post.findByIdAndDelete(id) }',
      'export async function a3(id: string) { await prisma.$executeRaw`DELETE FROM "User" WHERE id = ${id}` }',
      "export async function a4(id: string) { await prisma.$executeRawUnsafe('DELETE FROM \"User\" WHERE id = $1', id) }",
      "export async function a5(uid: string, data: any) { await getFirestore().collection('profiles').doc(uid).set(data) }",
      "export async function a6(uid: string) { await deleteDoc(doc(db, 'profiles', uid)) }",
      "export async function a7(id: string) { await knex('orders').where({ id }).del() }",
    ],
  });
  const actions = r.findings.filter((f) => f.id === 'CTS001').map((f) => f.meta.action).sort();
  assert.deepEqual(actions, ['a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7']);
  // An id is not a payload: only the object written whole is CTS002.
  assert.deepEqual(r.findings.filter((f) => f.id === 'CTS002').map((f) => f.meta.action), ['a5']);
});

test('set and del stay unrecognised outside a database chain', async () => {
  const r = await run({
    'app/actions/fine.ts': [
      "'use server'",
      'const cache = new Map<string, string>()',
      "export async function b1(k: string) { cache.set(k, 'x'); return 1 }",
      "export async function b2(k: string) { const p = new URLSearchParams(); p.set('q', k); return p.toString() }",
      'export async function b3(k: string) { await redis.del(k) }',
      'export async function b4(id: string) { return prisma.$queryRaw`SELECT * FROM "Post" WHERE id = ${id}` }',
    ],
  });
  assert.deepEqual(r.findings.filter((f) => f.id === 'CTS001'), []);
});

test('an admin-SDK accessor bound to a name is not credited as authentication (item 20)', async () => {
  const route = (body) => [
    "import { getAuth } from 'firebase-admin/auth'",
    "import { clerkClient, auth } from '@clerk/nextjs/server'",
    'export async function POST(req: Request) {',
    '  const { uid } = await req.json()',
    ...body,
    "  return Response.json({ ok: true })",
    '}',
  ];
  const r = await run({
    'app/api/named/route.ts': route(['  const a = getAuth()', '  await a.deleteUser(uid)']),
    'app/api/member/route.ts': route(['  const c = await clerkClient()', '  await c.users.deleteUser(uid)']),
    // Look-alikes that check the caller: the result is tested, or a property of it is read.
    'app/api/tested/route.ts': route(['  const s = await auth()', "  if (!s.userId) return new Response('no', { status: 401 })", '  await db.user.delete({ where: { id: s.userId } })']),
    'app/api/verify/route.ts': route(['  const a = getAuth()', "  const t = await a.verifyIdToken(req.headers.get('authorization') ?? '')", '  await db.user.delete({ where: { id: t.uid } })']),
  });
  const got = cts001(r);
  assert.ok(got.some((g) => g.includes('app/api/named/')), got.join('\n'));
  assert.ok(got.some((g) => g.includes('app/api/member/')), got.join('\n'));
  assert.ok(!got.some((g) => g.includes('app/api/tested/')), got.join('\n'));
  assert.ok(!got.some((g) => g.includes('app/api/verify/')), got.join('\n'));
});

test('public-by-design is the endpoint’s own last segment, whole, and never under admin (item 21)', async () => {
  const del = (verb) => [`export async function ${verb}(req: Request) {`, '  const { id } = await req.json()', '  await db.lead.deleteMany({ where: { id } })', '  return Response.json({})', '}'];
  const r = await run({
    'app/api/admin/leads/route.ts': del('DELETE'),
    'app/api/leads/[id]/route.ts': del('DELETE'),
    'app/api/users/[id]/login-as/route.ts': del('POST'),
    'app/api/lead-export/route.ts': del('POST'),
    // Still public by design.
    'app/api/leads/route.ts': del('POST'),
    'app/(auth)/api/login/route.ts': del('POST'),
    'app/api/contact-us/route.ts': del('POST'),
    'pages/api/subscribe.ts': ['export default async function handler(req, res) {', '  await db.sub.create({ data: req.body })', '  res.json({})', '}'],
  });
  const got = cts001(r);
  const sev = (p) => got.filter((g) => g.includes(p)).map((g) => g.split(' ')[0]);
  for (const p of ['app/api/admin/leads/', 'app/api/leads/[id]/', 'login-as/', 'lead-export/']) {
    assert.ok(sev(p).some((s) => s === 'critical' || s === 'high'), `${p}: ${got.join('\n')}`);
  }
  for (const p of ['app/api/leads/route', 'api/login/', 'contact-us/', 'pages/api/subscribe']) {
    assert.ok(!sev(p).some((s) => s === 'critical' || s === 'high'), `${p}: ${got.join('\n')}`);
  }
});

// --- item 22: what clears CTS046 (a cron route anyone can trigger) ---------------
test('CTS046 is cleared by a secret checked against a credential header, not by any header read (item 22)', async () => {
  const cron = (check) => run({ 'app/api/cron/purge/route.ts': [
    'export async function GET(req: Request) {', check, '  await db.session.deleteMany({ where: { expired: true } })', "  return Response.json({ ok: true })", '}',
  ] });
  const cts046 = (r) => r.findings.filter((f) => f.id === 'CTS046').length;
  // Not checks: a user-agent read, a bare mention of the secret, a forgeable header.
  assert.equal(cts046(await cron("  console.log(req.headers.get('user-agent'))")), 1);
  assert.equal(cts046(await cron("  if (!process.env.CRON_SECRET) throw new Error('unset')")), 1);
  assert.equal(cts046(await cron("  if (!req.headers.get('x-vercel-cron')) return new Response('no', { status: 401 })")), 1);
  // Checks: Authorization (both spellings) or the query against the secret.
  assert.equal(cts046(await cron("  if (req.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return new Response('no', { status: 401 })")), 0);
  assert.equal(cts046(await cron("  if ((req as any).headers.authorization !== `Bearer ${process.env.CRON_SECRET}`) return new Response('no', { status: 401 })")), 0);
  assert.equal(cts046(await cron("  if (new URL(req.url).searchParams.get('key') !== process.env.CRON_SECRET) return new Response('no', { status: 401 })")), 0);
});

// --- item 23: where a route root is, and what beats it ----------------------------
test('a route under a monorepo app, or in a folder named like tooling or a test, is production (item 23)', async () => {
  const { pathClass } = await import('../dist/utils/paths.js');
  for (const p of ['apps/web/app/docs/page.tsx', 'app/tools/page.tsx', 'app/speed-test/page.tsx', 'app/blood-tests/page.tsx', 'packages/site/src/pages/index.tsx']) {
    assert.equal(pathClass(p), 'production', p);
  }
  for (const p of ['app/api/x/route.test.ts', 'app/__tests__/a.ts', 'app/e2e-tests/a.ts', 'apps/web/app/tests_integration/a.ts', 'test/fixtures/x/app/page.tsx', 'examples/app/page.tsx', 'app/x/smoke-test.mjs', 'docs/guide.md']) {
    assert.equal(pathClass(p), 'non-production', p);
  }
  assert.equal(pathClass('scripts/seed.ts'), 'dev-tooling');
  assert.equal(pathClass('tools/app/page.tsx'), 'dev-tooling');
});
