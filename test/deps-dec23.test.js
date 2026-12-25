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
  const registryAsked = [];
  const real = globalThis.fetch;
  const prevCache = process.env.CLEARTOSHIP_CACHE;
  process.env.CLEARTOSHIP_CACHE = mkdtempSync(join(tmpdir(), 'cts-cache-'));
  const json = (v) => new Response(JSON.stringify(v), { status: 200, headers: { 'content-type': 'application/json' } });
  const vulnerable = (q) => (q.package.name === 'next' && q.version === '13.0.0') || (q.package.name === 'requests' && q.version === '2.19.0');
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
    if (u.includes('pypi.org/')) registryAsked.push('pypi:' + u.split('/pypi/')[1]?.split('/')[0]);
    if (u.includes('pypi.org/')) return json({ info: { name: 'x' }, releases: { '1.0': [{ upload_time_iso_8601: '2015-01-01T00:00:00Z' }] } });
    return new Response('not stubbed', { status: 500 });
  };
  try {
    const r = await scan({ root, noCommunity: true });
    return { r, registryAsked, asked: asked.sort(), cts024: r.findings.filter((f) => f.id === 'CTS024').map((f) => `${f.file} ${f.meta?.version}`) };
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

test('pyproject.toml dependencies carry a version to check, from the range or a Python lockfile (item 3)', async () => {
  const root = project({
    'pyproject.toml': [
      '[project]',
      'name = "svc"',
      'dependencies = [',
      '  "requests[socks]>=2.19.0,!=2.20.0; python_version >= \'3.8\'",',
      '  "flask<3",',
      ']',
      '',
      '[tool.poetry.dependencies]',
      'python = "^3.11"',
      'pydantic = { version = "^2.5", extras = ["email"] }',
      'mylib = { path = "../mylib" }',
      '',
      '[tool.poetry.group.dev.dependencies]',
      'pytest = "^8.0"',
    ].join('\n'),
    'services/api/pyproject.toml': ['[project]', 'name = "api"', 'dependencies = ["Django>=4.0"]'].join('\n'),
    'services/api/poetry.lock': ['[[package]]', 'name = "django"', 'version = "4.2.7"', ''].join('\n'),
  });
  const { asked, cts024, registryAsked } = await online(root);
  assert.deepEqual(asked, ['Django@4.2.7', 'pydantic@2.5', 'pytest@8.0', 'requests@2.19.0']);
  assert.deepEqual(cts024, ['pyproject.toml 2.19.0']);
  assert.ok(!registryAsked.includes('pypi:mylib'), registryAsked.join(' '));
});

test('a VCS, URL or path requirement is not a PyPI package (item 4)', async () => {
  const root = project({
    'requirements.txt': [
      'git+https://github.com/example/lib.git#egg=lib',
      'https://example.com/pkgs/thing-1.0-py3-none-any.whl',
      './vendor/localpkg',
      'otherlib @ git+https://github.com/example/otherlib.git',
      '-e .',
      'requests==2.19.0',
    ].join('\n'),
  });
  const { r, asked, registryAsked } = await online(root);
  assert.deepEqual(asked, ['requests@2.19.0']);
  assert.deepEqual(registryAsked.filter((n) => n.startsWith('pypi:')), ['pypi:requests']);
  assert.equal(r.findings.filter((f) => f.id === 'CTS020').length, 0);
});

test('an upper bound or an exclusion is not a floor', () => {
  assert.equal(rangeFloor('!=1.0,>=2.0'), '2.0');
  assert.equal(rangeFloor('<3'), undefined);
  assert.equal(rangeFloor('==2'), '2.0.0');
  assert.equal(rangeFloor('~=1.4.2'), '1.4.2');
});

// --- items 5-7 ------------------------------------------------------------------
test('optional and peer dependencies ship, so their advisories are not "dev only" (item 5)', async () => {
  for (const field of ['optionalDependencies', 'peerDependencies']) {
    const root = project({ 'package.json': { name: 'a', [field]: { next: '13.0.0' } } });
    const { r } = await online(root);
    const hit = r.findings.find((f) => f.meta?.package === 'next' || /next/.test(f.title));
    assert.ok(hit, `${field}: ${r.findings.map((f) => f.id + ' ' + f.title).join('; ')}`);
    assert.notEqual(hit.severity, 'low', `${field} reported as ${hit.severity}`);
  }
});

test('the fix version is the one closing this version\'s range, never a git SHA (item 6)', async () => {
  const { queryOsv } = await import('../dist/utils/osv.js');
  const real = globalThis.fetch;
  const record = {
    id: 'GHSA-x', summary: 's',
    affected: [
      { package: { name: 'next', ecosystem: 'npm' }, ranges: [
        { type: 'GIT', events: [{ introduced: '0' }, { fixed: 'a1b2c3d4e5' }] },
        { type: 'SEMVER', events: [{ introduced: '13.0.0' }, { fixed: '13.5.9' }, { introduced: '14.0.0' }, { fixed: '14.2.25' }] },
      ] },
      { package: { name: 'other', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '99.0.0' }] }] },
    ],
  };
  globalThis.fetch = async (url) => new Response(JSON.stringify(String(url).endsWith('querybatch') ? { results: [{ vulns: [{ id: 'GHSA-x' }] }] } : { vulns: [record] }), { status: 200 });
  try {
    const fixed = async (version) => (await queryOsv([{ name: 'next', version, ecosystem: 'npm' }])).results[0][0].fixedIn;
    assert.equal(await fixed('14.1.0'), '14.2.25');
    assert.equal(await fixed('13.4.0'), '13.5.9');
    assert.equal(await fixed('14.2.25-canary.3'), '14.2.25');
  } finally {
    globalThis.fetch = real;
  }
});

test('a Postgres password that only contains "secret" or "password" is still a leak (item 7)', async () => {
  const { isPlaceholderDbPassword: placeholder } = await import('../dist/scanners/secret-placeholders.js');
  for (const p of ['[YOUR-PASSWORD]', 'mysecretpassword', 'password123', 'change_me', 'postgres', '<password>']) assert.ok(placeholder(p), p);
  for (const p of ['Prod-Secret-9fK2xq', 'xPasswordy81', 's3cretpassword']) assert.ok(!placeholder(p), p);
  const root = project({ 'lib/db.ts': "export const url = 'postgres://app:Prod-Secret-" + "9fK2xqW7@db.acmecorp-prod.net:5432/app'\n" });
  const r = await scan({ root, offline: true, noCommunity: true });
  assert.ok(r.findings.some((f) => /postgres|database/i.test(f.title)), r.findings.map((f) => f.id + ' ' + f.title).join('; '));
});
