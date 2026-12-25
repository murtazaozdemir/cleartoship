import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { before, confirm, deployedVersion, parseBefore, parseDeployment, judge, fullVersion } from '../scripts/deploy-check.mjs';

// The deploy checks, from the 2026-12-25 audit by the reusable-kits session. The workflow
// itself cannot run here (it needs the Cloudflare token), so what can be proved is the
// logic, with a pretend wrangler, and the shape of the workflow file.
const HERE = dirname(fileURLToPath(import.meta.url));
const A = '11111111-1111-4111-8111-111111111111';
const B = '22222222-2222-4222-8222-222222222222';
const status = (...v) => JSON.stringify({ id: 'd', created_on: 't', versions: v.map(([version_id, percentage]) => ({ version_id, percentage })) });
const wrangler = (...answers) => {
  let i = 0;
  return async () => answers[Math.min(i++, answers.length - 1)];
};
const ok = (...v) => ({ code: 0, stdout: status(...v), stderr: '' });
const broken = { code: 1, stdout: '', stderr: 'fetch failed' };
const quiet = { sleep: async () => {}, log: () => {} };
const env = { WORKER_NAME: 'cleartoship' };

test('D1: when every read before the deploy fails, the job stops instead of letting any version pass', async () => {
  await assert.rejects(before({ env, dir: '.', run: wrangler(broken), ...quiet }), /nothing was deployed/);
  // Only a person who says it is the first deploy gets "none".
  assert.equal(await before({ env: { ...env, FIRST_DEPLOY: 'true' }, dir: '.', run: wrangler(broken), ...quiet }), 'none');
  // A Worker wrangler says has no deployments is "none" without asking anyone.
  const never = { code: 1, stdout: '', stderr: 'Worker cleartoship has no deployments' };
  assert.equal(await before({ env, dir: '.', run: wrangler(never), ...quiet }), 'none');
  assert.equal(await before({ env, dir: '.', run: wrangler(broken, ok([A, 100])), ...quiet }), A);
});

test('D2: the live version is read as JSON, and a gradual deployment is not a version', async () => {
  assert.equal(fullVersion(parseDeployment(status([A, 100]))), A);
  assert.equal(fullVersion(parseDeployment(status([A, 60], [B, 40]))), null);
  assert.throws(() => parseDeployment('Created: ' + A), /no JSON/);
  // The old text parse took the last UUID: during a split that is whichever line came last.
  const split = parseDeployment(status([B, 10], [A, 90]));
  assert.equal(judge({ before: parseBefore(A), deployment: split, expected: B }).done, false);
});

test('D3: only the version this job uploaded counts, not any other change', async () => {
  const out = `{"type":"version-upload","version_id":"${B}"}\n{"type":"deploy","version_id":"${A}"}\n`;
  assert.equal(deployedVersion(out), A);
  assert.equal(deployedVersion('not json\n'), null);
  // Another deploy landed between the reads: the live version is neither before nor uploaded.
  const other = '33333333-3333-4333-8333-333333333333';
  const files = { out: `{"type":"deploy","version_id":"${A}"}\n` };
  const e = { ...env, BEFORE_VERSIONS: B, WRANGLER_OUTPUT_FILE_PATH: 'out' };
  await assert.rejects(confirm({ env: e, dir: '.', run: wrangler(ok([other, 100])), readFile: (p) => files[p], ...quiet }), /did not change to the new version/);
  await confirm({ env: e, dir: '.', run: wrangler(ok([other, 100]), ok([A, 100])), readFile: (p) => files[p], ...quiet });
  // A deploy that printed a version that was already live shipped nothing.
  await assert.rejects(confirm({ env: { ...e, BEFORE_VERSIONS: A }, dir: '.', run: wrangler(ok([A, 100])), readFile: (p) => files[p], ...quiet }), /already live/);
});

test('D4: with no version printed, the live version must at least differ from before', async () => {
  const e = { ...env, BEFORE_VERSIONS: A };
  await assert.rejects(confirm({ env: e, dir: '.', run: wrangler(ok([A, 100])), readFile: () => '', ...quiet }), /still serves/);
  await confirm({ env: e, dir: '.', run: wrangler(ok([B, 100])), readFile: () => '', ...quiet });
  assert.throws(() => parseBefore(''), /did not record/);
});

test('D5: the workflow passes values through env, bounds its time, and never lets npx download wrangler', () => {
  const yml = readFileSync(join(HERE, '..', '.github', 'workflows', 'deploy-site.yml'), 'utf8');
  // No ${{ }} inside a run: script (a step output there is script injection).
  const runs = [...yml.matchAll(/^\s+run: \|\n((?:\s{10,}.*\n?|\n)+)/gm)].map((m) => m[1]);
  assert.ok(runs.length >= 3);
  for (const r of runs) assert.doesNotMatch(r, /\$\{\{/);
  assert.match(yml, /timeout-minutes: \d+/);
  assert.doesNotMatch(yml, /npx wrangler/);
  assert.match(yml, /scripts\/deploy-check\.mjs before/);
  assert.match(yml, /scripts\/deploy-check\.mjs confirm/);
  assert.match(yml, /--max-time/);
  assert.doesNotMatch(yml, /Workers Scripts -> Edit on this account\./); // whoami cannot show what a token may do
});
