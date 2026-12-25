import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { redactCredential, shannonEntropy } from '../dist/utils/entropy.js';
import { maskSecret, maskValues, findSecretValues, redactFindings } from '../dist/utils/redact.js';

// From the 2026-12-25 audit by the reusable-kits session (register: registry/outbox/cleartoship.md).
// Credential-shaped values are built at run time: this repository is public.
const rand = (n) => randomBytes(n).toString('base64url').replace(/[-_]/g, 'x').slice(0, n);
const finding = (o) => ({ id: 'X', severity: 'low', title: 't', detail: 'd', fix: 'f', file: 'a.ts', line: 1, ...o });

test('K1: a redacted value shows at most three-eighths of itself, and a short one nothing whole', () => {
  for (const n of [3, 4, 6, 7, 10, 12, 14, 15, 18, 24, 32, 60]) {
    const v = rand(n);
    for (const out of [redactCredential(v), maskSecret(v)]) {
      const shown = out.replace('\u2026', '').length;
      assert.ok(shown <= Math.floor((n * 3) / 8), `${n} chars showed ${shown}`);
      assert.notEqual(out, v);
    }
  }
  // The usual shape for a real key is kept.
  const key = `sk_live_${rand(28)}`;
  assert.equal(redactCredential(key), `${key.slice(0, 8)}\u2026${key.slice(-4)}`);
});

test('K2: a short URL password and one holding an @ are found whole', () => {
  assert.ok(findSecretValues('postgres://app:pw12@db.internal:5432/x').includes('pw12'));
  assert.ok(findSecretValues('postgres://app:p@ss@word@db.internal:5432/x').includes('p@ss@word'));
  assert.ok(findSecretValues('redis://u:Ab3$x9@cache.internal').includes('Ab3$x9'));
});

test('K3: a key far down a long line is still found', () => {
  const key = `sk_live_${rand(28)}`;
  assert.deepEqual(findSecretValues(`${'x'.repeat(20000)} const k = '${key}'`), [key]);
  const t0 = Date.now();
  findSecretValues('a'.repeat(1_000_000));
  assert.ok(Date.now() - t0 < 8000, `${Date.now() - t0} ms for 1 MB`);
});

test('K4: masking a value never shows more than the shared rule allows', () => {
  const v = rand(12);
  assert.ok(maskSecret(v).replace('\u2026', '').length <= 1);
});

test('K5: a shorter value equal to the prefix of a longer one does not re-mask its mask', () => {
  const long = `sk-proj-${rand(40)}`;
  const text = `a ${long} b sk-proj-`;
  const want = `a ${maskSecret(long)} b ${maskSecret('sk-proj-')}`;
  assert.equal(maskValues(text, [long, 'sk-proj-']), want);
  assert.equal(maskValues(text, ['sk-proj-', long]), want);
});

test('K6: a snippet cut mid-key with no marker is still masked', () => {
  const key = `sk_live_${rand(28)}`;
  const line = `const k = '${key}'`;
  const [out] = redactFindings([finding({ snippet: line.slice(0, 25) })], () => line);
  assert.ok(!out.snippet.includes(key.slice(0, 14)), out.snippet);
});

test('K7: a hyphenated word is not an OpenAI key; a real shape still is', () => {
  assert.deepEqual(findSecretValues('see sk-learn-tutorial-for-beginners-2024 for more'), []);
  const real = `sk-proj-${rand(40)}`;
  assert.deepEqual(findSecretValues(`k = ${real}`), [real]);
});

test('K8: names that carry a credential word but are not credentials are left alone', () => {
  for (const s of ['max_tokens = "4096000"', 'token_type: "Bearer"', 'password_min_length = "12345678"', 'const tokenCount = "1234567"']) {
    assert.deepEqual(findSecretValues(s), [], s);
  }
  assert.ok(findSecretValues('password = "hunter22"').includes('hunter22'));
});

test('K9: entropy counts a character outside the BMP once', () => {
  assert.equal(shannonEntropy('\u{1F600}\u{1F600}'), 0);
  assert.equal(shannonEntropy('\u{1F600}\u{1F600}\u{1F600}\u{1F600}'), 0);
  assert.equal(shannonEntropy('\u{1F600}\u{1F601}'), 1);
});

test('K10: a credential-named key in finding meta is masked whatever its value looks like', () => {
  const [out] = redactFindings([finding({ meta: { password: 'hunter2', kind: 'secret-name', secretName: 'STRIPE_SECRET_KEY' } })], () => null);
  assert.notEqual(out.meta.password, 'hunter2');
  assert.equal(out.meta.kind, 'secret-name');
  assert.equal(out.meta.secretName, 'STRIPE_SECRET_KEY');
});

test('K11: a Google key ending in - or _ is found; so are Slack refresh and config tokens', () => {
  const g = `AIza${rand(34)}-`;
  assert.ok(findSecretValues(`x ${g} y`).includes(g));
  assert.ok(findSecretValues(`x ${g}`).includes(g));
  const r = `xoxe-1-${rand(30)}`;
  const c = `xoxe.xoxp-1-${rand(30)}`;
  assert.ok(findSecretValues(`t = ${r}`).includes(r));
  assert.ok(findSecretValues(`t = ${c}`).includes(c));
});

test('K12: a quoted password with spaces in it is found', () => {
  assert.ok(findSecretValues('password = "correct horse battery"').includes('correct horse battery'));
});
