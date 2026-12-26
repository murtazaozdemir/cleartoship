import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

// CTS086, CTS087 and CTS088: offered by the 2026-12-25 kits audit as classes no scan caught.
const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');

function scan(files) {
  const dir = mkdtempSync(join(tmpdir(), 'cts-ci-'));
  for (const [name, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), body);
  }
  const r = spawnSync(process.execPath, [CLI, '-C', dir, '--json', '--offline', '--no-banner', '--no-community'], { encoding: 'utf8' });
  return JSON.parse(r.stdout).findings;
}
const ids = (f) => f.map((x) => x.id).sort();
const WF = '.github/workflows/w.yml';
const head = 'name: w\non: workflow_dispatch\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n';

test('C1: an input pasted into a run script is CTS086, on its own line of a block', () => {
  const f = scan({ [WF]: head + '      - run: |\n          echo one\n          echo "${{ inputs.name }}"\n' });
  assert.deepEqual(ids(f), ['CTS086']);
  assert.equal(f[0].line, 10);
});

test('C1b: step and job outputs are not reported (they are mostly verdicts and counts)', () => {
  const f = scan({ [WF]: head + '      - id: v\n        run: echo x=1 >> "$GITHUB_OUTPUT"\n      - run: echo "${{ steps.v.outputs.x }} ${{ needs.a.outputs.y }}"\n' });
  assert.deepEqual(ids(f), []);
});

test('C2: the head ref is high, an input is medium', () => {
  const f = scan({ [WF]: head + '      - run: git checkout ${{ github.head_ref }}\n      - run: echo ${{ github.event.inputs.n }}\n' });
  assert.equal(f.find((x) => x.meta.expression === 'github.head_ref').severity, 'high');
  assert.equal(f.find((x) => x.meta.expression === 'github.event.inputs.n').severity, 'medium');
});

test('C3: values passed through env, secrets, the commit sha, and uses-with are not reported', () => {
  const f = scan({
    [WF]:
      head +
      '      - run: echo "$V" "$S"\n        env:\n          V: ${{ steps.v.outputs.x }}\n          S: ${{ secrets.TOKEN }}\n' +
      '      - run: echo ${{ github.sha }} ${{ github.repository }} ${{ runner.os }}\n' +
      '      - uses: actions/setup-node@v4\n        with:\n          node-version: ${{ inputs.node }}\n',
  });
  assert.deepEqual(ids(f), []);
});

test('C4: a job with no timeout is CTS087 (low); with one, or a reusable-workflow job, it is not', () => {
  const none = scan({ [WF]: 'name: w\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n' });
  assert.deepEqual(ids(none), ['CTS087']);
  assert.equal(none[0].severity, 'low');
  assert.equal(none[0].line, 4);
  const ok = scan({
    [WF]: 'name: w\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n  call:\n    uses: ./.github/workflows/other.yml\n',
  });
  assert.deepEqual(ids(ok), []);
});

test('C5: a timeout on a step does not stand in for one on the job', () => {
  const f = scan({ [WF]: 'name: w\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        timeout-minutes: 5\n' });
  assert.deepEqual(ids(f), ['CTS087']);
});

test('C6: a suppression comment above the job silences CTS087', () => {
  const f = scan({ [WF]: 'name: w\non: push\njobs:\n  # cleartoship-ignore CTS087 - short job, runner is ephemeral\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n' });
  assert.deepEqual(ids(f), []);
});

test('C7: an MCP stdio server that logs to stdout is CTS088; stderr, comments and tests are not', () => {
  const server = "import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';\nconsole.log('listening');\nconsole.error('fine');\n// console.log('comment')\nprocess.stdout.write('x');\n";
  const f = scan({ 'src/server.ts': server });
  assert.deepEqual(ids(f), ['CTS088']);
  assert.equal(f[0].line, 2);
  assert.deepEqual(f[0].meta.lines, [2, 5]);
  assert.deepEqual(ids(scan({ 'src/server.ts': server.replace(/console\.log/, 'console.error').replace('process.stdout.write', 'process.stderr.write') })), []);
  assert.deepEqual(ids(scan({ 'test/server.test.ts': server })), []);
  assert.deepEqual(ids(scan({ 'src/cli.ts': "console.log('hello');\n" })), []);
});
