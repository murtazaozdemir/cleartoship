import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from 'node:fs';
import { PassThrough } from 'node:stream';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { runMcpServer } from '../dist/mcp.js';
import * as mcp from '../dist/mcp.js';

// From the 2026-12-25 audit by the reusable-kits session (register: registry/outbox/cleartoship.md).
const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = join(HERE, '..', 'dist', 'cli.js');
const MCP_URL = pathToFileURL(join(HERE, '..', 'dist', 'mcp.js')).href;

/** Run a child (the CLI's --mcp, or a script), write these raw lines in one go, and return stdout lines. */
function child(lines, script) {
  return new Promise((resolve, reject) => {
    const args = script ? ['--input-type=module', '-e', script] : [CLI, '--mcp'];
    const c = spawn(process.execPath, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    c.stdout.on('data', (d) => (out += d));
    c.on('error', reject);
    c.on('close', () => resolve(out.split('\n').filter(Boolean)));
    c.stdin.end(lines.map((l) => (typeof l === 'string' ? l : JSON.stringify({ jsonrpc: '2.0', ...l }))).join('\n') + '\n');
  });
}
const json = (lines) => lines.map((l) => JSON.parse(l));
const project = () => {
  const dir = mkdtempSync(join(tmpdir(), 'cts-kmcp-'));
  writeFileSync(join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}');
  return dir;
};
const SCAN = (id, dir) => ({ id, method: 'tools/call', params: { name: 'scan', arguments: { path: dir, offline: true } } });

test('M1: nothing but protocol reaches stdout, even process.stdout.write and console.debug', async () => {
  const script = `import { runMcpServer } from ${JSON.stringify(MCP_URL)};
    const done = runMcpServer({ version: 't' });
    process.stdout.write('STRAY\\n'); console.debug('DBG'); console.log('LOG');
    await done;`;
  const out = (await child([{ id: 1, method: 'ping' }], script)).join('\n');
  assert.match(out, /"id":1/);
  assert.doesNotMatch(out, /STRAY|DBG|LOG/);
});

test('M2: ping is answered at once, ahead of a scan queued before it', async () => {
  const out = json(await child([SCAN(1, project()), { id: 2, method: 'ping' }]));
  assert.deepEqual(out.map((m) => m.id), [2, 1]);
});

test('M3: line separators are escaped, and a number JSON cannot carry is an error', () => {
  const line = mcp.encodeMessage({ id: 1, result: { text: 'a\u2028b\u2029c' } });
  assert.ok(!line.includes('\u2028') && !line.includes('\u2029'));
  assert.equal(JSON.parse(line).result.text, 'a\u2028b\u2029c');
  assert.throws(() => mcp.encodeMessage({ id: 1, result: { n: NaN } }), /NaN or Infinity/);
  assert.throws(() => mcp.encodeMessage({ id: 1, result: [Infinity] }), /NaN or Infinity/);
});

test('M4: a batch is refused, a response is ignored, jsonrpc and id types are checked', async () => {
  const out = json(
    await child([
      '[{"jsonrpc":"2.0","id":1,"method":"ping"}]',
      '{"jsonrpc":"2.0","id":9,"result":{}}',
      '{"id":2,"method":"ping"}',
      '{"jsonrpc":"2.0","id":true,"method":"ping"}',
      '{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}',
      { id: 3, method: 'ping' },
    ]),
  );
  assert.deepEqual(
    out.map((m) => [m.id, m.error?.code ?? 'ok']),
    [[null, -32600], [2, -32600], [null, -32600], [null, -32600], [3, 'ok']],
  );
});

test('M5: a request method sent without an id is not answered', async () => {
  const out = json(await child([{ method: 'ping' }, { method: 'tools/list' }, { method: 'initialize', params: {} }, { id: 1, method: 'ping' }]));
  assert.deepEqual(out.map((m) => m.id), [1]);
});

test('M6: a line over the limit is refused and the next one is still served', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const seen = [];
  output.on('data', (d) => seen.push(...String(d).split('\n').filter(Boolean).map((l) => JSON.parse(l))));
  const done = runMcpServer({ version: 't', input, output, maxLineLength: 200 });
  input.write('x'.repeat(5000)); // no newline yet: must not be held
  input.write('y'.repeat(300) + '\n');
  input.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) + '\n');
  input.end();
  await done;
  assert.deepEqual(seen.map((m) => [m.id, m.error?.code ?? 'ok']), [[null, -32600], [1, 'ok']]);
});

test('M7: a write error on the output ends the server instead of crashing it', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const done = runMcpServer({ version: 't', input, output });
  assert.doesNotThrow(() => output.emit('error', Object.assign(new Error('write EPIPE'), { code: 'EPIPE' })));
  await done;
});

test('M8: console is put back when the server ends, and left alone on a stream that is not stdout', async () => {
  const lines = await child(
    [{ id: 1, method: 'ping' }],
    `import { runMcpServer } from ${JSON.stringify(MCP_URL)};
     const log = console.log, write = process.stdout.write;
     await runMcpServer({ version: 't' });
     process.stdout.write(JSON.stringify({ restored: console.log === log && process.stdout.write === write }) + '\\n');`,
  );
  assert.equal(json(lines).at(-1).restored, true);

  const log = console.log;
  const input = new PassThrough();
  const done = runMcpServer({ version: 't', input, output: new PassThrough() });
  assert.equal(console.log, log);
  input.end();
  await done;
  assert.equal(console.log, log);
});

test('M9: a request cancelled before it starts is not run and not answered', async () => {
  const out = json(
    await child([SCAN(5, project()), { method: 'notifications/cancelled', params: { requestId: 5 } }, { id: 7, method: 'tools/list' }]),
  );
  assert.deepEqual(out.map((m) => m.id), [7]);
});
