import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';

import { scan } from '../dist/index.js';

// The 2026-12-23 self-audit, item 31: CTS083 took any matching name in the tool
// for a person in the loop, including fields the model itself fills in.

async function cts083(body) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-agent-dec23-'));
  const files = {
    'package.json': JSON.stringify({ dependencies: { ai: '4.0.0', zod: '3.23.8' } }),
    'lib/tools.ts': ["import { tool } from 'ai'", "import { z } from 'zod'", 'export const tools = {', body, '}'].join('\n'),
  };
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    writeFileSync(join(dir, p), c);
  }
  const r = await scan({ root: dir, offline: true, noCommunity: true });
  return r.findings.filter((f) => f.id === 'CTS083').length;
}

const tool = (params, execute) =>
  [
    '  purge: tool({',
    "    description: 'Delete a customer account',",
    `    parameters: z.object({ id: z.string(), ${params} }),`,
    `    execute: ${execute},`,
    '  }),',
  ].join('\n');

test('a confirm field the model fills in is not an approval gate (item 31)', async () => {
  assert.equal(await cts083(tool('confirm: z.boolean()', 'async ({ id, confirm }) => { if (!confirm) return; await db.user.delete({ where: { id } }) }')), 1);
  assert.equal(await cts083(tool('confirmed: z.boolean()', 'async (args) => { if (!args.confirmed) return; await db.user.delete({ where: { id: args.id } }) }')), 1);
  assert.equal(await cts083(tool('approved: z.boolean()', 'async (input) => db.user.delete({ where: { id: input.id } })')), 1);
});

test('an Authorization header is the tool’s credential, not a check (item 31)', async () => {
  const exec = "async ({ id }) => { await fetch(`https://api.example.com/users/${id}`, { method: 'DELETE', headers: { Authorization: `Bearer ${process.env.KEY}` } }); await db.user.delete({ where: { id } }) }";
  assert.equal(await cts083(tool('reason: z.string()', exec)), 1);
});

test('a gate the code itself calls still stands the rule down', async () => {
  assert.equal(await cts083(tool('reason: z.string()', 'async ({ id }) => { await requireHumanApproval(id); await db.user.delete({ where: { id } }) }')), 0);
  assert.equal(await cts083(tool('reason: z.string()', "async ({ id }) => { const ok = await confirmWithOperator('delete ' + id); if (!ok) return; await db.user.delete({ where: { id } }) }")), 0);
});
