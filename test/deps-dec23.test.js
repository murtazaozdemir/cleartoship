import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';

import { scan } from '../dist/index.js';
import { rangeFloor } from '../dist/scanners/dep-versions.js';

// The 2026-12-23 self-audit, items 2 and 8: which installed version OSV is asked
// about. The network is stubbed: every package exists, and only next@13.0.0 has
// an advisory. `asked` records every name@version sent to OSV.

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-deps-dec23-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), typeof body === 'string' ? body : JSON.stringify(body));
  }
  return dir;
}

async function online(root) {
  const asked = [];
  const real = globalThis.fetch;
  const prevCache = process.env.CLEARTOSHIP_CACHE;
  process.env.CLEARTOSHIP_CACHE = mkdtempSync(join(tmpdir(), 'cts-cache-'));
  const json = (v) => new Response(JSON.stringify(v), { status: 200, headers: { 'content-type': 'application/json' } });
  const vulnerable = (q) => q.package.name === 'next' && q.version === '13.0.0';
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.includes('api.osv.dev/v1/querybatch')) {
      const { queries } = JSON.parse(init.body);
      for (const q of queries) asked.push(`${q.package.name}@${q.version}`);
      return json({ results: queries.map((q) => (vulnerable(q) ? { vulns: [{ id: 'GHSA-test' }] } : {})) });
    }
    if (u.includes('api.osv.dev/v1/query')) {
      return json({ vulns: [{ id: 'GHSA-test', summary: 'test advisory', aliases: ['CVE-2099-0001'], database_specific: { severity: 'HIGH' } }] });
    }
    if (u.includes('api.npmjs.org/downloads')) return json({ downloads: 5_000_000 });
    if (u.includes('registry.npmjs.org/')) return json({ name: 'x', versions: { '1.0.0': {} }, time: { created: '2015-01-01T00:00:00Z' } });
    return new Response('not stubbed', { status: 500 });
  };
  try {
    const r = await scan({ root, noCommunity: true });
    return { r, asked: asked.sort(), cts024: r.findings.filter((f) => f.id === 'CTS024').map((f) => `${f.file} ${f.meta?.version}`) };
  } finally {
    globalThis.fetch = real;
    if (prevCache === undefined) delete process.env.CLEARTOSHIP_CACHE;
    else process.env.CLEARTOSHIP_CACHE = prevCache;
  }
}

test('a workspace that pins its own vulnerable version is queried at that version (item 2)', async () => {
  const root = project({
    'package.json': { name: 'mono', private: true, workspaces: ['apps/*'], dependencies: { next: '^14.2.3' } },
    'apps/web/package.json': { name: 'web', dependencies: { next: '13.0.0' } },
    'package-lock.json': {
      lockfileVersion: 3,
      packages: {
        '': { name: 'mono' },
        'apps/web/node_modules/next': { version: '13.0.0' },
        'node_modules/next': { version: '14.2.3' },
      },
    },
  });
  const { asked, cts024 } = await online(root);
  assert.deepEqual(asked, ['next@13.0.0', 'next@14.2.3']);
  assert.deepEqual(cts024, ['apps/web/package.json 13.0.0']);
});

test('a transitive copy nested under another package does not stand in for the direct one (item 8)', async () => {
  const root = project({
    'package.json': { name: 'app', dependencies: { next: '^14.2.3' } },
    'package-lock.json': {
      lockfileVersion: 3,
      packages: {
        '': { name: 'app' },
        'node_modules/aaa/node_modules/next': { version: '13.0.0' },
        'node_modules/next': { version: '14.2.3' },
      },
    },
  });
  const { asked, cts024 } = await online(root);
  assert.deepEqual(asked, ['next@14.2.3']);
  assert.deepEqual(cts024, []);
});

test('yarn.lock is matched on the declared spec, not the first entry for the name', async () => {
  const root = project({
    'package.json': { name: 'app', dependencies: { next: '^14.0.0' } },
    'yarn.lock': ['next@^13.0.0:', '  version "13.0.0"', '', 'next@^14.0.0:', '  version "14.2.3"', ''].join('\n'),
  });
  const { asked } = await online(root);
  assert.deepEqual(asked, ['next@14.2.3']);
});

test('x-ranges and bare majors have a floor to query; the rest say they were not checked', async () => {
  assert.equal(rangeFloor('14.x'), '14.0.0');
  assert.equal(rangeFloor('^1'), '1.0.0');
  assert.equal(rangeFloor('1.2.x'), '1.2.0');
  assert.equal(rangeFloor('^14.2.3'), '14.2.3');
  assert.equal(rangeFloor('>=1.0.0 <2'), '1.0.0');
  assert.equal(rangeFloor('latest'), undefined);
  const root = project({ 'package.json': { name: 'app', dependencies: { next: '13.x', react: 'latest' } } });
  const { r, asked } = await online(root);
  assert.deepEqual(asked, ['next@13.0.0']);
  const dep = r.checks.find((c) => c.label.startsWith('Dependency verification'));
  assert.match(dep?.note ?? '', /1 with no installed version/);
});
