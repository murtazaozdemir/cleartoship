import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

// CTS030 read a lower-case hyphenated `sk-` phrase in prose as an OpenAI key (found by the repo's own self-scan, 2026-12-26).
const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');

function ids(name, body) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-sk-'));
  writeFileSync(join(dir, name), body);
  const r = spawnSync(process.execPath, [CLI, '-C', dir, '--json', '--offline', '--no-banner', '--no-community'], { encoding: 'utf8' });
  return JSON.parse(r.stdout).findings.map((f) => f.id);
}

// Joined at run time so no source line holds a whole key-shaped value.
const SLUG = 'sk-' + 'learn-tutorial-for-beginners-2024';
const PROJ = 'sk-' + 'proj-' + 'Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC2eF4hJ6kL8n';
const OLD = 'sk-' + 'Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC2eF4hJ6kL8nR2tU4wX6';

test('S1: a hyphenated lower-case sk- phrase in prose or a string is not a key', () => {
  assert.deepEqual(ids('notes.md', `The ${SLUG} course is not a key.\n`), []);
  assert.deepEqual(ids('a.ts', `const course = '${SLUG}';\n`), []);
});

test('S2: real key shapes still fire (project key, older key, key with underscore)', () => {
  assert.ok(ids('a.ts', `const k = '${PROJ}';\n`).includes('CTS030'));
  assert.ok(ids('a.ts', `const k = '${OLD}';\n`).includes('CTS030'));
  assert.ok(ids('a.ts', `const k = 'sk-${'proj-'}Ab3dE5gH7jK9mN1pQ3sT5v_W7yZ9bC2eF4hJ6kL8n';\n`).includes('CTS030'));
  // A lower-case key under a real prefix is still a key.
  assert.ok(ids('a.ts', `const k = 'sk-${'ant-'}api03-abc123xyz-456def789hij-klmnopqrstuvwx-3456yza789bcde';\n`).includes('CTS030'));
  assert.ok(ids('a.ts', `const k = 'sk-${'proj-'}abc123xyz-456def789hij-klmnopqrstuvwx-3456yza789bcde';\n`).includes('CTS030'));
});
