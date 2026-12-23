import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { scan } from '../dist/index.js';
import { verdictOf, renderSarif } from '../dist/report.js';
import { CTS_RULE_IDS } from '../dist/data/rule-ids.js';

// The 2026-12-23 self-audit, items 28-30: a named path outside the project, three
// vacuous "clear"s, and SARIF URIs.

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-core-dec23-'));
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    writeFileSync(join(dir, p), c);
  }
  return dir;
}
const pkg = JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { next: '15.5.24', react: '19.0.0' } });
const ROUTE = ['export async function DELETE(req: Request) {', '  const { id } = await req.json()', '  await db.user.delete({ where: { id } })', '  return Response.json({})', '}'].join('\n');

test('a named path that resolves outside the project is not read (item 28)', async () => {
  const outside = project({ 'app/api/leak/route.ts': ROUTE });
  const dir = project({ 'package.json': pkg });
  symlinkSync(outside, join(dir, 'vendor-config'));
  const r = await scan({ root: dir, paths: ['vendor-config'], offline: true, noCommunity: true });
  assert.equal(r.findings.length, 0);
  assert.ok(r.incomplete.some((m) => /outside the project root/.test(m)), r.incomplete.join('\n'));
  assert.notEqual(verdictOf(r), 'clear');
});

test('--only with no such rule, and a named file nothing reads, are not "clear" (item 29)', async () => {
  const dir = project({ 'package.json': pkg, 'app/api/x/route.ts': ROUTE, 'logo.png': 'not an image' });
  const only = await scan({ root: dir, only: ['CTS999'], offline: true, noCommunity: true });
  assert.ok(only.incomplete.some((m) => /CTS999/.test(m)));
  assert.notEqual(verdictOf(only), 'clear');
  const real = await scan({ root: dir, only: ['CTS001'], offline: true, noCommunity: true });
  assert.ok(!real.incomplete.some((m) => /--only/.test(m)));
  const png = await scan({ root: dir, paths: ['logo.png'], offline: true, noCommunity: true });
  assert.ok(png.incomplete.some((m) => /not a file type/.test(m)), png.incomplete.join('\n'));
});

test('--min-severity hides findings from the report, not from the verdict (item 29)', async () => {
  // Worst finding is high (CTS083), so the verdict is conditional, not hold.
  const dir = project({
    'package.json': JSON.stringify({ dependencies: { ai: '4.0.0', zod: '3.23.8' } }),
    'lib/tools.ts': [
      "import { tool } from 'ai'", "import { z } from 'zod'",
      'export const tools = { purge: tool({',
      "  description: 'Delete a customer account', parameters: z.object({ id: z.string() }),",
      '  execute: async ({ id }) => db.user.delete({ where: { id } }),',
      '}) }',
    ].join('\n'),
  });
  const all = await scan({ root: dir, offline: true, noCommunity: true });
  assert.equal(verdictOf(all), 'conditional');
  const floor = await scan({ root: dir, minSeverity: 'critical', offline: true, noCommunity: true });
  assert.equal(floor.findings.length, 0);
  assert.ok(floor.warnings.some((w) => /hidden by --min-severity/.test(w)));
  assert.equal(verdictOf(floor), verdictOf(all));
  assert.deepEqual(floor.counts, all.counts);
});

test('SARIF URIs are percent-encoded, and a file-less finding has no fake location (item 30)', () => {
  const base = { severity: 'high', title: 't', detail: 'd', fix: 'f' };
  const out = JSON.parse(
    renderSarif({
      root: '/x', framework: 'x', fileCount: 1, findings: [{ ...base, id: 'CTS001', file: 'app/a b/#n%.ts', line: 3 }, { ...base, id: 'CTS024' }],
      checks: [], warnings: [], incomplete: [], counts: { critical: 0, high: 2, medium: 0, low: 0, info: 0 }, durationMs: 1,
    }),
  );
  const [a, b] = out.runs[0].results;
  assert.equal(a.locations[0].physicalLocation.artifactLocation.uri, 'app/a%20b/%23n%25.ts');
  assert.equal(b.locations, undefined);
});

test('the rule-id list matches the ids the scanners emit', () => {
  const src = join(dirname(fileURLToPath(import.meta.url)), '..', 'src');
  const ids = new Set();
  const visit = (d) => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) visit(p);
      else if (p.endsWith('.ts')) for (const m of readFileSync(p, 'utf8').matchAll(/id: '(CTS\d{3})'/g)) ids.add(m[1]);
    }
  };
  visit(src);
  assert.deepEqual([...CTS_RULE_IDS].sort(), [...ids].sort());
});
