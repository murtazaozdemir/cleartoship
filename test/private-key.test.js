import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';

import { scan } from '../dist/index.js';
import { pemBlockIsPlaceholder } from '../dist/scanners/secret-values.js';

// Until 2026-12-23 no private key was ever reported: the placeholder test's
// "same character five times running" matched the `-----` of the armour, so
// every block was discarded as filler, by the built-in rule and the vendored
// gitleaks one alike. Keys are generated here, never committed: a PEM block in
// a public repository is exactly the thing this rule exists to report.

const pem = (type, format = 'pkcs8') =>
  generateKeyPairSync(type, type === 'rsa' ? { modulusLength: 2048 } : {}).privateKey.export({ type: format, format: 'pem' });
const openssh = () =>
  // Node cannot write the OpenSSH container; build its shape: base64 whose
  // decoded length fields put long runs of `A` in the body, as real ones do.
  '-----BEGIN OPENSSH PRIV' + 'ATE KEY-----\n' +
  ('b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACD' +
    generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') +
    'AAAAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BB')
    .match(/.{1,70}/g)
    .join('\n') +
  '\n-----END OPENSSH PRIV' + 'ATE KEY-----\n';

async function findings(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-pem-'));
  writeFileSync(join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}');
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), body);
  }
  const result = await scan({ root: dir, offline: true, noCommunity: true });
  return result.findings.filter((f) => /private-key/.test(f.id) || f.meta?.pattern === 'private-key' || /private key/i.test(f.title));
}

test('a real private key is reported, in every shape it is committed in', async () => {
  const rsa = pem('rsa');
  const ec = pem('ed25519');
  const pkcs1 = pem('rsa', 'pkcs1');
  const out = await findings({
    'src/key.ts': `export const signingKey = \`${rsa}\`;\n`,
    'keys/server-key.txt': pkcs1,
    'keys/AuthKey_ABC123.p8': ec,
    'keys/id_ed25519': openssh(),
    // A service-account file: the key inside a JSON string, line breaks as `\n` escapes.
    'config/service-account.json': JSON.stringify({ type: 'service_account', private_key: rsa }, null, 2),
  });
  const files = new Set(out.map((f) => f.file));
  for (const f of ['src/key.ts', 'keys/server-key.txt', 'keys/AuthKey_ABC123.p8', 'keys/id_ed25519', 'config/service-account.json']) {
    assert.ok(files.has(f), `no private-key finding in ${f}: ${JSON.stringify(out.map((x) => [x.id, x.file]))}`);
  }
  assert.ok(out.some((f) => f.file === 'src/key.ts' && f.severity === 'critical'));
  // Each block reported once, not by both the built-in and the vendored rule.
  assert.equal(out.filter((f) => f.file === 'src/key.ts').length, 1);
  // The key never appears in the report.
  const body = rsa.split('\n')[5];
  assert.ok(!JSON.stringify(out).includes(body), 'key material leaked into a finding');
});

test('documentation stand-ins for a key are still not reported', async () => {
  const out = await findings({
    'a.ts': 'const k = `-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----`;\n',
    'b.ts': 'const k = "-----BEGIN RSA PRIVATE KEY-----\\n<your private key here>\\n-----END RSA PRIVATE KEY-----";\n',
    'c.ts': `const k = \`-----BEGIN PRIVATE KEY-----\n${'X'.repeat(64 * 4).match(/.{64}/g).join('\n')}\n-----END PRIVATE KEY-----\`;\n`,
    'd.ts': "if (pem.startsWith('-----BEGIN PRIVATE KEY-----')) return parse(pem);\n",
  });
  assert.deepEqual(out.map((f) => f.file), []);
});

test('pemBlockIsPlaceholder judges the body, not the armour', () => {
  assert.equal(pemBlockIsPlaceholder(pem('rsa')), false);
  assert.equal(pemBlockIsPlaceholder(openssh()), false);
  assert.equal(pemBlockIsPlaceholder('-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----'), true);
  assert.equal(pemBlockIsPlaceholder('-----BEGIN PRIVATE KEY-----'), true);
});
