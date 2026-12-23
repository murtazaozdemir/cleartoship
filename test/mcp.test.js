import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { scan } from '../dist/index.js';
import { scanPayload, parseScanArgs } from '../dist/mcp.js';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');

function app(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-mcp-'));
  writeFileSync(
    join(dir, 'package.json'),
    JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { next: '15.5.24', react: '19.0.0', '@supabase/supabase-js': '2.45.0' } }),
  );
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), body);
  }
  return dir;
}

const UNAUTHED_ACTION = [
  "'use server'",
  "import { createClient } from '@/lib/supabase/server'",
  'export async function deleteWorkspace(id: string) {',
  '  const supabase = await createClient()',
  "  await supabase.from('workspaces').delete().eq('id', id)",
  '}',
].join('\n');

/** Start `cleartoship --mcp`, send these messages, and collect every reply by id. */
function session(messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, '--mcp'], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (err += d));
    child.on('error', reject);
    child.on('close', (code) => {
      const lines = out.split('\n').filter(Boolean);
      // Every line on stdout must be a protocol message: one stray log line
      // breaks the client's stream.
      const parsed = lines.map((l) => JSON.parse(l));
      resolve({ code, stderr: err, byId: Object.fromEntries(parsed.map((m) => [m.id, m])), all: parsed });
    });
    for (const m of messages) child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
    child.stdin.end();
  });
}

const INIT = { id: 0, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } };

test('mcp: initialize, list tools and prompts, and stdout carries nothing but protocol', async () => {
  const { byId, all, code } = await session([
    INIT,
    { method: 'notifications/initialized' },
    { id: 1, method: 'tools/list' },
    { id: 2, method: 'prompts/list' },
    { id: 3, method: 'ping' },
    { id: 4, method: 'no/such/method' },
  ]);
  assert.equal(code, 0);
  assert.equal(byId[0].result.protocolVersion, '2025-06-18');
  assert.equal(byId[0].result.serverInfo.name, 'cleartoship');
  assert.deepEqual(byId[1].result.tools.map((t) => t.name), ['scan', 'triage_guide']);
  assert.equal(byId[1].result.tools[0].annotations.readOnlyHint, true);
  assert.deepEqual(byId[2].result.prompts.map((p) => p.name), ['triage']);
  assert.deepEqual(byId[3].result, {});
  assert.equal(byId[4].error.code, -32601);
  // The notification got no reply.
  assert.equal(all.length, 5);
});

test('mcp: an unknown protocol version is answered with the newest one supported', async () => {
  const { byId } = await session([{ ...INIT, params: { ...INIT.params, protocolVersion: '1999-01-01' } }]);
  assert.equal(byId[0].result.protocolVersion, '2025-06-18');
});

test('mcp: scan finds the same thing the library finds, and says it blocks', async () => {
  const dir = app({ 'app/actions/workspace.ts': UNAUTHED_ACTION });
  const { byId } = await session([
    INIT,
    { id: 1, method: 'tools/call', params: { name: 'scan', arguments: { path: dir, offline: true, community: false } } },
  ]);
  const res = byId[1].result;
  assert.notEqual(res.isError, true);
  const payload = res.structuredContent;
  assert.deepEqual(JSON.parse(res.content[0].text), payload);
  const direct = await scan({ root: dir, offline: true, noCommunity: true });
  assert.deepEqual(payload.findings.map((f) => f.id).sort(), direct.findings.map((f) => f.id).sort());
  assert.ok(payload.findings.some((f) => f.id === 'CTS001' && f.severity === 'critical' && f.file === 'app/actions/workspace.ts'));
  assert.equal(payload.verdict, 'hold');
  assert.ok(Array.isArray(payload.incomplete));
  assert.ok(Array.isArray(payload.checks));
});

test('mcp: other formats come back as text', async () => {
  const dir = app({ 'app/actions/workspace.ts': UNAUTHED_ACTION });
  const call = (id, format) => ({ id, method: 'tools/call', params: { name: 'scan', arguments: { path: dir, offline: true, community: false, format } } });
  const { byId } = await session([INIT, call(1, 'sarif'), call(2, 'markdown'), call(3, 'fix_prompt')]);
  const sarif = JSON.parse(byId[1].result.content[0].text);
  assert.equal(sarif.version, '2.1.0');
  assert.match(byId[2].result.content[0].text, /CTS001/);
  assert.match(byId[3].result.content[0].text, /CTS001/);
});

test('mcp: bad arguments are tool errors the model can read, never a scan of somewhere else', async () => {
  const call = (id, args) => ({ id, method: 'tools/call', params: { name: 'scan', arguments: args } });
  const { byId } = await session([
    INIT,
    call(1, {}),
    call(2, { path: 'relative/dir' }),
    call(3, { path: '/definitely/not/here/xyz' }),
    call(4, { path: tmpdir(), min_severity: 'severe' }),
    call(5, { path: tmpdir(), frobnicate: true }),
    call(6, { path: CLI }),
    { id: 7, method: 'tools/call', params: { name: 'nope', arguments: {} } },
  ]);
  for (const id of [1, 2, 3, 4, 5, 6]) {
    assert.equal(byId[id].result.isError, true, `call ${id} should be a tool error`);
  }
  assert.match(byId[2].result.content[0].text, /absolute/);
  assert.match(byId[5].result.content[0].text, /frobnicate/);
  assert.match(byId[6].result.content[0].text, /Not a directory/);
  assert.equal(byId[7].error.code, -32602);
});

test('mcp: triage guide and prompt carry the method', async () => {
  const { byId } = await session([
    INIT,
    { id: 1, method: 'tools/call', params: { name: 'triage_guide', arguments: {} } },
    { id: 2, method: 'prompts/get', params: { name: 'triage', arguments: { path: '/x/app' } } },
    { id: 3, method: 'prompts/get', params: { name: 'triage', arguments: {} } },
  ]);
  assert.match(byId[1].result.content[0].text, /Verify every finding by reading the code/);
  assert.match(byId[2].result.messages[0].content.text, /\/x\/app/);
  assert.match(byId[2].result.messages[0].content.text, /incomplete/);
  assert.equal(byId[3].error.code, -32602);
});

test('mcp: malformed input gets a parse error and the server keeps serving', async () => {
  const child = spawn(process.execPath, [CLI, '--mcp'], { stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (d) => (out += d));
  child.stdin.write('{not json\n');
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'ping' }) + '\n');
  child.stdin.end();
  await new Promise((r) => child.on('close', r));
  const msgs = out.split('\n').filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(msgs[0].error.code, -32700);
  assert.deepEqual(msgs[1], { jsonrpc: '2.0', id: 9, result: {} });
});

test('mcp: --mcp refuses paths rather than ignoring them', async () => {
  const child = spawn(process.execPath, [CLI, '--mcp', '.'], { stdio: ['pipe', 'pipe', 'pipe'] });
  child.stdin.end();
  const code = await new Promise((r) => child.on('close', r));
  assert.equal(code, 2);
});

test('mcp payload: an incomplete run is never clear, and truncation is stated with full counts', () => {
  const f = (severity, file) => ({ id: 'X', severity, title: 't', detail: 'd', fix: 'f', file, line: 1 });
  const base = {
    root: '/r', framework: 'x', fileCount: 1, gitIgnoredCount: 0, escapingSymlinkCount: 0, oversizeCount: 0,
    generatedCount: 0, skippedDirs: [], unreadable: [], checks: [], warnings: [], durationMs: 1,
  };
  const incomplete = scanPayload({ ...base, findings: [], incomplete: ['registry did not answer'], counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } }, 10);
  assert.equal(incomplete.verdict, 'conditional');
  assert.match(incomplete.meaning, /Not a pass/);

  const many = scanPayload({
    ...base, incomplete: [],
    findings: [f('low', 'a'), f('critical', 'b'), f('medium', 'c')],
    counts: { critical: 1, high: 0, medium: 1, low: 1, info: 0 },
  }, 2);
  assert.deepEqual(many.findings.map((x) => x.severity), ['critical', 'medium']);
  assert.equal(many.findingsTotal, 3);
  assert.match(many.truncated, /1 lower-severity/);
  assert.equal(many.counts.low, 1);
});

test('mcp args: defaults are the CLI defaults', () => {
  const a = parseScanArgs({ path: tmpdir() });
  assert.equal(a.format, 'json');
  assert.equal(a.minSeverity, 'low');
  assert.equal(a.offline, false);
  assert.equal(a.community, true);
  assert.equal(a.includeGitignored, false);
});
