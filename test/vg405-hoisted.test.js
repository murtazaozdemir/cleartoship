import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

// VG405 (vendored) reported "no security headers" when they were hoisted into a const above headers(); reported by another session 2026-12-25.
const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
function ids(body) {
  const dir = mkdtempSync(join(tmpdir(), 'vg405-'));
  writeFileSync(join(dir, 'package.json'), '{"name":"x","dependencies":{"next":"15.0.0"}}');
  writeFileSync(join(dir, 'next.config.ts'), body);
  const r = spawnSync(process.execPath, [CLI, '-C', dir, '--json', '--offline', '--no-banner'], { encoding: 'utf8' });
  return JSON.parse(r.stdout).findings.map((f) => f.id);
}

const HOISTED = `const securityHeaders = [
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
];
export default {
  async headers() {
    return [{ source: '/(.*)', headers: securityHeaders }];
  },
};
`;
const INLINE = HOISTED.replace('headers: securityHeaders', "headers: [{ key: 'X-Frame-Options', value: 'DENY' }]");
const NONE = `export default {
  async headers() {
    return [{ source: '/(.*)', headers: [{ key: 'X-Custom', value: '1' }] }];
  },
};
`;

test('H1: headers hoisted into a const above headers() are not reported missing', () => {
  assert.ok(!ids(HOISTED).includes('VG405'));
});
test('H2: inline headers are still not reported', () => {
  assert.ok(!ids(INLINE.replace(/^const securityHeaders[\s\S]*?\];\n/, '')).includes('VG405'));
});
test('H3: a headers() with none of the three headers anywhere is still reported', () => {
  assert.ok(ids(NONE).includes('VG405'));
});
