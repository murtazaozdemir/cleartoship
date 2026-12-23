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
