import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { execFileSync } from 'node:child_process';

import { scan } from '../dist/index.js';

// The 2026-12-23 self-audit, items 24 and 25: two ways the walk left committed
// route code unread and the run reported it clean.

const ROUTE = [
  'export async function DELETE(req: Request) {',
  '  const { id } = await req.json()',
  '  await db.user.delete({ where: { id } })',
  '  return Response.json({})',
  '}',
].join('\n');

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-walk-dec23-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), body);
  }
  return dir;
}
const pkg = JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { next: '15.5.24', react: '19.0.0' } });
const routes = (r) => r.findings.filter((f) => f.id === 'CTS001').map((f) => f.file).sort();

test('a scan rooted below .git still knows what git tracks (item 24)', async () => {
  const dir = project({
    'web/package.json': pkg,
    'web/.gitignore': 'app/api/admin/\n',
    'web/app/api/admin/route.ts': ROUTE,
    'web/app/api/local/route.ts': ROUTE,
  });
  const git = (...a) => execFileSync('git', ['-C', dir, ...a], { stdio: 'pipe' });
  git('init', '-q');
  // Committed despite the ignore rule, the way a .gitignore added later leaves it.
  git('add', '-f', 'web');
  git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'x');
  // Untracked and ignored: must stay unread.
  mkdirSync(join(dir, 'web/app/api/admin/scratch'), { recursive: true });
  writeFileSync(join(dir, 'web/app/api/admin/scratch/route.ts'), ROUTE);
  const r = await scan({ root: join(dir, 'web'), offline: true, noCommunity: true });
  assert.deepEqual(routes(r), ['app/api/admin/route.ts', 'app/api/local/route.ts']);
});

test('a build-style name under a router directory is a URL segment, and is read (item 25)', async () => {
  const dir = project({
    'package.json': pkg,
    'app/vendor/[id]/route.ts': ROUTE,
    'src/app/api/build/route.ts': ROUTE,
    'apps/web/app/out/route.ts': ROUTE,
    // Still output, still skipped.
    'dist/app/api/x/route.ts': ROUTE,
    'build/server/app/api/y/route.ts': ROUTE,
    'app/node_modules/z/route.ts': ROUTE,
  });
  const r = await scan({ root: dir, offline: true, noCommunity: true });
  assert.deepEqual(routes(r), ['app/vendor/[id]/route.ts', 'apps/web/app/out/route.ts', 'src/app/api/build/route.ts']);
});

test('an ignored symlink does not hide the real directory it points at (item 26)', async () => {
  const dir = project({
    'package.json': pkg,
    '.gitignore': 'linked\n',
    'zz-real/app/api/x/route.ts': ROUTE,
  });
  execFileSync('ln', ['-s', 'zz-real', join(dir, 'linked')]);
  // `linked` sorts before `zz-real`, so the walk meets the ignored link first.
  const r = await scan({ root: dir, offline: true, noCommunity: true });
  assert.deepEqual(routes(r), ['zz-real/app/api/x/route.ts']);
});

import { Suppressions } from '../dist/utils/suppress.js';

test('only a real comment suppresses, and only a wholly-comment line reaches down (item 27)', () => {
  const js = (src) => new Suppressions(src, 'a.ts');
  // `"<!--"` in JavaScript is a string, so `cts-ignore` after it is code.
  assert.equal(js('const s = "<!--"; cts-ignore; eval(x)').suppressed(1, 'VG001'), false);
  // A block comment followed by code on the line above does not reach the next line.
  assert.equal(js('/* cts-ignore */ doSomething();\neval(x)').suppressed(2, 'VG001'), false);
  // Still honoured: a comment line above, a block comment above, the same line, Markdown.
  assert.equal(js('// cts-ignore VG001 -- fixture\neval(x)').suppressed(2, 'VG001'), true);
  assert.equal(js('/* cleartoship-ignore VG001 */\neval(x)').suppressed(2, 'VG001'), true);
  assert.equal(js('/**\n * cleartoship-ignore VG001 — reason\n */\neval(x)').suppressed(4, 'VG001'), true);
  assert.equal(js('eval(x) // cts-ignore').suppressed(1, 'VG001'), true);
  assert.equal(new Suppressions('<!-- cleartoship-ignore VG001 -->\nrm -rf /', 'README.md').suppressed(2, 'VG001'), true);
});
