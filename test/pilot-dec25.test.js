import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';

import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scan } from '../dist/index.js';
import { renderTerminal, verdictOf } from '../dist/report.js';

// Cases from the 2026-12-24 pilot: each was a project with a real problem that
// was reported clear. Credential-shaped values are made at run time, never
// written here: this repository is public.

const rand = (n) => randomBytes(n).toString('base64url').replace(/[-_]/g, 'x').slice(0, n);

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-pilot-'));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), body);
  }
  return dir;
}
const run = (files, opts = {}) => scan({ root: project(files), offline: true, noCommunity: true, ...opts });
const ids = (result, id) => result.findings.filter((f) => f.id === id);
const client = (expr) => `'use client';\nexport default function A() {\n  return <p>{${expr}}</p>;\n}\n`;

test('P4: a client component reading any secret-named env var is CTS033 critical', async () => {
  for (const name of ['JWT_SECRET', 'OPENAI_API_KEY', 'DATABASE_PASSWORD']) {
    for (const expr of [`process.env.${name}`, `process.env['${name}']`]) {
      const r = await run({ 'app/a.tsx': client(expr) });
      const hit = ids(r, 'CTS033');
      assert.equal(hit.length, 1, `${expr}: ${JSON.stringify(r.findings.map((f) => f.id))}`);
      assert.equal(hit[0].severity, 'critical');
      assert.match(hit[0].detail, new RegExp(name));
    }
  }
  // The three names the rule always knew still report.
  assert.equal(ids(await run({ 'app/a.tsx': client('process.env.STRIPE_SECRET_KEY') }), 'CTS033').length, 1);
});

test('P4: look-alikes that are not a secret read stay out of CTS033', async () => {
  // A harmless server variable is CTS040 (undefined at runtime), not a secret.
  const host = await run({ 'app/a.tsx': client('process.env.ANALYTICS_HOST') });
  assert.equal(ids(host, 'CTS033').length, 0);
  assert.equal(ids(host, 'CTS040').length, 1);
  // Public by design, and a NEXT_PUBLIC_ name (CTS031's business), are not CTS033.
  const pub = await run({ 'app/a.tsx': client('process.env.SHOPIFY_API_KEY') });
  assert.equal(ids(pub, 'CTS033').length, 0);
  assert.equal(ids(pub, 'CTS040').length, 1, 'still undefined in the browser, so CTS040 says so');
  assert.equal(ids(await run({ 'app/a.tsx': client('process.env.NEXT_PUBLIC_SITE_KEY') }), 'CTS033').length, 0);
  // Named in a message or a comment, not read.
  const text = await run({
    'app/a.tsx': `'use client';\n// reads process.env.JWT_SECRET on the server\nexport const m = 'set process.env.JWT_SECRET first';\n`,
  });
  assert.equal(ids(text, 'CTS033').length, 0);
  // The same read in a server file is ordinary code.
  assert.equal(ids(await run({ 'app/a.tsx': 'export const s = process.env.JWT_SECRET;\n' }), 'CTS033').length, 0);
});

test('P5: a hardcoded Supabase secret key (sb_secret_) is CTS030 critical', async () => {
  const key = `sb_secret_${rand(32)}`;
  const r = await run({ 'src/db.ts': `export const admin = '${key}';\n` });
  const hit = ids(r, 'CTS030');
  assert.equal(hit.length, 1);
  assert.equal(hit[0].severity, 'critical');
  assert.match(hit[0].title, /Supabase secret key/);
  assert.ok(!JSON.stringify(r).includes(key), 'the key itself is never printed');
  // The publishable key is public by design; a placeholder is not a key.
  const safe = await run({
    'src/db.ts': `export const pub = 'sb_publishable_${rand(32)}';\nexport const doc = 'sb_secret_your_key_goes_here';\n`,
  });
  assert.equal(ids(safe, 'CTS030').length, 0);
});

test('P7: a comment naming dangerouslyAllowBrowser does not hide the real flag below it', async () => {
  const body = 'export const c = new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true });\n';
  const r = await run({ 'app/ai.ts': `// Never use dangerouslyAllowBrowser: true in production\n${body}` });
  const hit = ids(r, 'CTS045');
  assert.equal(hit.length, 1);
  assert.equal(hit[0].line, 2, 'reported on the line that sets it');
  // Only mentioned: in a comment, in a block comment and in a string.
  const talk = await run({
    'app/ai.ts':
      "// dangerouslyAllowBrowser: true is forbidden here\n/* dangerouslyAllowBrowser: true */\nexport const m = 'dangerouslyAllowBrowser: true';\n",
  });
  assert.equal(ids(talk, 'CTS045').length, 0);
});

test('P8: a long licence header does not hide the use client directive', async () => {
  const header = `/*\n${' * Licensed under the MIT licence; see the LICENSE file in the project root.\n'.repeat(12)} */\n// second comment\n`;
  assert.ok(header.length > 800);
  const r = await run({
    'app/a.tsx': `${header}"use client";\nexport default function A() {\n  return <p>{process.env.STRIPE_SECRET_KEY}</p>;\n}\n`,
  });
  assert.equal(ids(r, 'CTS033').length, 1);
  // A header that only talks about the directive, on a server file, is not one.
  const server = await run({
    'app/a.tsx': `${header}// not a 'use client' file\nexport const s = process.env.STRIPE_SECRET_KEY;\n`,
  });
  assert.equal(ids(server, 'CTS033').length, 0);
  // A string deep in the body is an expression, not a directive.
  const late = await run({
    'app/a.tsx': `${header}import x from 'x';\nexport const mode = x ? 'a' : 'b';\n'use client';\nexport const s = process.env.STRIPE_SECRET_KEY;\n`,
  });
  assert.equal(ids(late, 'CTS033').length, 0);
});

test('P9: a bad argument exits 2, not the code that means findings', () => {
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const at = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const bad = at('--fail-on', 'bogus', project({}));
  assert.equal(bad.status, 2, bad.stderr);
  assert.match(bad.stderr, /bogus/);
  assert.equal(at('--no-such-flag').status, 2);
  // Asking for help or the version is not an error.
  assert.equal(at('--help').status, 0);
  assert.equal(at('--version').status, 0);
  // A real finding is still 1.
  const dir = project({ 'src/db.ts': `export const k = 'sb_secret_${rand(32)}';\n` });
  assert.equal(at('-C', dir, '--offline', '--no-community').status, 1);
});

test('P10: a secrets pass that hit its match cap is not printed as a pass', async () => {
  const filler = Array.from({ length: 250 }, (_, i) => `const k${i} = 'sk_live_${'X'.repeat(24)}';`).join('\n');
  const capped = await run({ 'src/keys.ts': `${filler}\nexport const real = 'sk_live_${rand(28)}';\n` });
  assert.ok(capped.incomplete.length > 0, 'the cap makes the run incomplete');
  const line = (r) =>
    renderTerminal(r, { showPassed: true }).replace(/\x1b\[[0-9;]*m/g, '').split('\n').find((l) => l.includes('Secret & client-bundle boundary'));
  assert.match(line(capped), /! PARTIAL/);
  assert.doesNotMatch(line(capped), /PASS/);
  // A pass that finished keeps its tick.
  assert.match(line(await run({ 'src/a.ts': 'export const a = 1;\n' })), /✔ PASS/);
});

test('P6: no tracked symlink points at an absolute path', (t) => {
  // Two fixture links were committed with this machine's absolute path as their
  // target, so they dangled in every other clone. fixture-setup.js builds them.
  const root = fileURLToPath(new URL('..', import.meta.url));
  const git = (...args) => spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' });
  const listed = git('ls-files', '-s');
  if (listed.status !== 0) return t.skip('not a git checkout');
  const absolute = listed.stdout
    .split('\n')
    .filter((l) => l.startsWith('120000 '))
    .map((l) => ({ path: l.split('\t')[1], target: git('cat-file', '-p', l.split(' ')[1]).stdout }))
    .filter((l) => l.target.startsWith('/'));
  assert.deepEqual(absolute, []);
});

test('P2: a project named by path is judged the same from any folder', () => {
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const json = (cwd, ...args) => {
    const r = spawnSync(process.execPath, [cli, ...args, '--offline', '--no-community', '--json'], { cwd, encoding: 'utf8' });
    return { status: r.status, findings: JSON.parse(r.stdout).findings.filter((f) => f.id === 'CTS030') };
  };
  const source = `export const k = 'sk_live_${rand(28)}';\n`;
  // A folder of projects, not a project: no manifest, no repository.
  const shelf = project({ 'examples/shop/src/pay.ts': source });
  const shop = join(shelf, 'examples', 'shop');
  const views = {
    'from inside': json(shop),
    'with -C': json(shelf, '-C', 'examples/shop'),
    'by relative path from the parent': json(shelf, 'examples/shop'),
    'by absolute path from elsewhere': json(project({}), shop),
  };
  for (const [how, r] of Object.entries(views)) {
    assert.equal(r.status, 1, how);
    assert.deepEqual(r.findings.map((f) => [f.severity, f.file]), [['critical', 'src/pay.ts']], how);
  }
  // Inside a real project a subtree stays a subtree: the root does not move to it.
  const repo = project({ 'package.json': '{"name":"x","version":"1.0.0"}', 'packages/shop/src/pay.ts': source });
  const sub = json(repo, 'packages/shop');
  assert.deepEqual(sub.findings.map((f) => [f.severity, f.file]), [['critical', 'packages/shop/src/pay.ts']]);
  // Two paths are never a root.
  const two = json(shelf, 'examples/shop', 'examples');
  assert.equal(two.findings[0].file, 'examples/shop/src/pay.ts');
});

test('P3: a project the scan read nothing of is incomplete, and unread file types are counted', async () => {
  const key = `sk_live_${rand(28)}`;
  const note = (r) => r.checks.find((c) => c.label.startsWith('Files of types not read'));

  // Only file types the scan does not read: this was "CLEAR TO SHIP — all checks passed".
  const java = await run({
    'src/Pay.cs': `class Pay { string k = "${key}"; }\n`,
    'src/Cart.cs': 'class Cart {}\n',
    'conf/app.plist': `stripe.key=${key}\n`,
    'scripts/deploy': `#!/bin/sh\nexport STRIPE_SECRET_KEY=${key}\n`,
  });
  assert.equal(java.fileCount, 0);
  assert.equal(verdictOf(java), 'conditional');
  assert.ok(java.incomplete.some((m) => /No file was read/.test(m)), JSON.stringify(java.incomplete));
  assert.equal(note(java).label, 'Files of types not read (4)');
  assert.match(note(java).note, /\.cs ×2/);
  assert.match(note(java).note, /\.plist ×1/);
  assert.match(note(java).note, /\(no extension\) ×1/);

  // An empty directory was clear too.
  const empty = await run({});
  assert.ok(empty.incomplete.some((m) => /No file was read/.test(m)));
  assert.equal(note(empty), undefined);

  // An uppercase extension is the same language: read, and the key found.
  const upper = await run({ 'src/C.TS': `export const k = '${key}';\n` });
  assert.equal(upper.fileCount, 1);
  assert.equal(ids(upper, 'CTS030')[0]?.severity, 'critical');

  // A normal project with an image beside its source is complete, and says what it skipped.
  const mixed = await run({ 'src/a.ts': 'export const a = 1;\n', 'public/logo.png': 'not really a png', 'src/Pay.cs': 'class Pay {}\n' });
  assert.deepEqual(mixed.incomplete, []);
  assert.equal(verdictOf(mixed), 'clear');
  assert.equal(note(mixed).label, 'Files of types not read (2)');
});

test('P3: from the command line, a project with nothing readable exits 3, not 0', () => {
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const dir = project({ 'src/Pay.cs': `class Pay { string k = "sk_live_${rand(28)}"; }\n` });
  const r = spawnSync(process.execPath, [cli, '-C', dir, '--offline'], { encoding: 'utf8' });
  assert.equal(r.status, 3, r.stdout);
  assert.doesNotMatch(r.stdout, /CLEAR TO SHIP/);
  assert.equal(spawnSync(process.execPath, [cli, '-C', dir, '--offline', '--allow-incomplete']).status, 0);
});

test('P1: a folder name does not demote a secret, under a route root or anywhere else', async () => {
  const secrets = {
    'app/docs/page.tsx': `export const k = 'xoxb-${Date.now()}-${rand(24)}';\n`,
    'app/examples/route.ts': `export const u = 'postgres://admin:${rand(20)}@db.prod-cluster.aws.com:5432/app';\n`,
    'app/demo/page.tsx': `export const k = 'sb_secret_${rand(32)}';\n`,
    'src/pages/samples/index.tsx': `export const k = 'sk_live_${rand(28)}';\n`,
    'apps/web/app/docs/page.tsx': `export const k = 'sk_live_${rand(28)}';\n`,
  };
  const r = await run(secrets);
  const got = Object.fromEntries(ids(r, 'CTS030').map((f) => [f.file, f.severity]));
  assert.deepEqual(got, Object.fromEntries(Object.keys(secrets).map((f) => [f, 'critical'])));

  // A folder name demotes nowhere, route root or not (decided 2026-12-25)...
  const folders = ['tests/setup.ts', 'test/fixtures/shop/app/page.tsx', 'docs/guide/setup.ts', 'examples/basic/index.ts', 'src/doc/index.ts', 'demo/server.ts'];
  // ...and neither does the file's own name (decided the same day, after the folders).
  const names = ['app/__tests__/page.test.tsx', 'app/billing/page.spec.tsx', 'src/pay.stories.tsx', 'README.md'];
  const both = await run(Object.fromEntries([...folders, ...names].map((f) => [f, `const k = 'sk_live_${rand(28)}';\n`])));
  assert.deepEqual(
    Object.fromEntries(ids(both, 'CTS030').map((f) => [f.file, f.severity])),
    Object.fromEntries([...folders, ...names].map((f) => [f, 'critical'])),
  );
});

test('a run that exits 0 with high findings says they did not fail it', () => {
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const at = (dir, ...args) => spawnSync(process.execPath, [cli, '-C', dir, '--offline', '--no-community', ...args], { encoding: 'utf8' });
  const high = project({ 'src/config.ts': `export const g = 'AIza${rand(35)}';\n` });
  const r = at(high);
  assert.equal(r.status, 0);
  assert.match(r.stderr, /1 HIGH finding did not fail this run \(--fail-on is critical\); use --fail-on high/);
  // JSON on stdout stays JSON.
  assert.doesNotThrow(() => JSON.parse(at(high, '--json').stdout));
  // Told to fail on high, it fails, and there is nothing to add.
  const strict = at(high, '--fail-on', 'high');
  assert.equal(strict.status, 1);
  assert.doesNotMatch(strict.stderr, /did not fail/);
  // No high findings, a critical that already fails the run, or --fail-on none: silent.
  assert.doesNotMatch(at(project({ 'src/a.ts': 'export const a = 1;\n' })).stderr, /did not fail/);
  const both = at(project({ 'src/config.ts': `export const g = 'AIza${rand(35)}';\nexport const k = 'sb_secret_${rand(32)}';\n` }));
  assert.equal(both.status, 1);
  assert.doesNotMatch(both.stderr, /did not fail/);
  assert.doesNotMatch(at(high, '--fail-on', 'none').stderr, /did not fail/);
});

test('JVM source and config text are read for credentials', async () => {
  const aws = `AKIA${randomBytes(16).toString('hex').toUpperCase().replace(/[^A-Z0-9]/g, 'Q').slice(0, 16)}`;
  const files = {
    'src/main/java/Pay.java': `class Pay { String k = "sk_live_${rand(28)}"; }\n`,
    'src/main/kotlin/Pay.kt': `val k = "sk_live_${rand(28)}"\n`,
    'src/main/resources/application.properties': `aws.accessKeyId=${aws}\n`,
    'conf/settings.ini': `[stripe]\nkey = sk_live_${rand(28)}\n`,
    'conf/app.conf': `slack_token = xoxb-${Date.now()}-${rand(24)}\n`,
    'conf/setup.cfg': `token = ghp_${rand(36)}\n`,
    'pom.xml': `<project><properties><stripe.key>sk_live_${rand(28)}</stripe.key></properties></project>\n`,
    'build.gradle': `ext.stripeKey = "sk_live_${rand(28)}"\n`,
  };
  const r = await run(files);
  assert.equal(r.fileCount, Object.keys(files).length, 'each is counted as read');
  assert.deepEqual(r.incomplete, []);
  const got = Object.fromEntries(ids(r, 'CTS030').map((f) => [f.file, f.severity]));
  assert.deepEqual(got, Object.fromEntries(Object.keys(files).map((f) => [f, 'critical'])));
  assert.equal(r.checks.find((c) => c.label.startsWith('Files of types not read')), undefined);

  // The same files with nothing in them are clean; a `#` comment and a placeholder stay quiet.
  const quiet = await run({
    'src/main/java/Pay.java': 'class Pay {\n  String k = System.getenv("STRIPE_KEY");\n}\n',
    'src/main/resources/application.properties': `# aws.accessKeyId=${aws}\nstripe.key=your_stripe_key_here\nspring.datasource.url=jdbc:postgresql://localhost:5432/app\n`,
    'pom.xml': '<project><modelVersion>4.0.0</modelVersion><artifactId>shop</artifactId></project>\n',
  });
  assert.deepEqual(quiet.findings.map((f) => `${f.id} ${f.file}`), []);
});

test('P1: a real-shaped AWS key under specs/ is critical and fails the run; an obviously fake one does not', () => {
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const at = (dir, ...args) => spawnSync(process.execPath, [cli, '-C', dir, '--offline', '--json', ...args], { encoding: 'utf8' });
  const aws = `AKIA${Array.from(randomBytes(16), (b) => 'ABCDEFGHJKLMNPQRSTUVWXYZ234567'[b % 30]).join('')}`;
  const real = at(project({ 'src/api/v1/specs/handler.ts': `export const accessKeyId = '${aws}';\n` }));
  assert.equal(real.status, 1);
  const hit = JSON.parse(real.stdout).findings.filter((f) => f.id === 'CTS030');
  assert.deepEqual(hit.map((f) => [f.severity, f.file]), [['critical', 'src/api/v1/specs/handler.ts']]);

  // AWS's own published example key, runs of one character, and placeholders: in the same
  // file, and in a production one, none of them blocks.
  const fake = [
    "export const a = 'AKIAIOSFODNN7EXAMPLE';",
    `export const b = 'AKIA${'X'.repeat(16)}';`,
    `export const c = 'AKIA${'0'.repeat(16)}';`,
    "export const d = 'sk_live_your_key_goes_here_please';",
    "export const e = '<your-key>';",
  ].join('\n');
  for (const file of ['src/api/v1/specs/handler.ts', 'src/config.ts']) {
    const r = at(project({ [file]: `${fake}\n` }), '--no-community');
    assert.equal(r.status, 0, `${file}: ${r.stdout.slice(0, 400)}`);
    assert.deepEqual(JSON.parse(r.stdout).findings.filter((f) => f.id === 'CTS030'), []);
  }
});

test("a file's own name does not demote a real-looking secret; a stand-in is still not reported", async () => {
  const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
  const at = (dir) => spawnSync(process.execPath, [cli, '-C', dir, '--offline', '--no-community', '--json'], { encoding: 'utf8' });
  const names = [
    'src/pay.test.ts', 'src/pay.spec.ts', 'src/Pay.stories.tsx', 'src/pay.fixture.ts', 'pkg/pay_test.go',
    'svc/test_pay.py', 'svc/conftest.py', '.env.example', '.env.sample', 'README.md', 'CHANGELOG.md', 'docs/setup.md',
  ];
  const line = (file, value) => (/\.env|\.md$/.test(file) ? `STRIPE_SECRET_KEY=${value}\n` : /\.py$/.test(file) ? `key = "${value}"\n` : /\.go$/.test(file) ? `package pay\n\nconst key = "${value}"\n` : `export const key = '${value}';\n`);
  for (const file of names) {
    const real = at(project({ [file]: line(file, `sk_live_${rand(28)}`) }));
    const hit = JSON.parse(real.stdout).findings.filter((f) => f.id === 'CTS030');
    assert.deepEqual(hit.map((f) => [f.file, f.severity]), [[file, 'critical']], file);
    assert.equal(real.status, 1, file);
    assert.doesNotMatch(hit[0].detail, /severity is reduced/);

    // The same file holding a stand-in: nothing to report, exit 0.
    for (const fake of ['sk_live_your_key_goes_here_please', `sk_live_${'X'.repeat(24)}`, `sk_live_${'EXAMPLE'.repeat(3)}00`]) {
      const r = at(project({ [file]: line(file, fake) }));
      assert.equal(r.status, 0, `${file} ${fake}: ${r.stdout.slice(0, 300)}`);
      assert.deepEqual(JSON.parse(r.stdout).findings.filter((f) => f.id === 'CTS030'), []);
    }
  }
  // An ordinary file is as it was: real is critical, a local database URL is low.
  const plain = await run({
    'src/config.ts': `export const key = 'sk_live_${rand(28)}';\n`,
    'src/db.ts': `export const u = 'postgres://dev:${rand(16)}@localhost:5432/app';\n`,
  });
  assert.deepEqual(
    Object.fromEntries(ids(plain, 'CTS030').map((f) => [f.file, f.severity])),
    { 'src/config.ts': 'critical', 'src/db.ts': 'low' },
  );
});
