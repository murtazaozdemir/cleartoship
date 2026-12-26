import { read, rel, isScript } from '../utils/files.js';
import { Suppressions } from '../utils/suppress.js';
import { emptyResult } from '../types.js';
import type { Finding, ScanResult, Scanner } from '../types.js';

/**
 * CTS088: a file that starts an MCP server on stdio also writes to stdout.
 *
 * On the stdio transport, stdout is the protocol: every line is a JSON-RPC
 * message. A `console.log` of a progress line or a stray `process.stdout.write`
 * lands in the middle of that stream, and the client either drops the
 * connection or reads garbage as a reply. Diagnostics belong on stderr.
 *
 * Only files that import the MCP SDK's `StdioServerTransport` are read. A server
 * written without the SDK has no marker a scanner can rely on, so it is not
 * covered; saying so here is better than guessing at one.
 */

const STDIO_SERVER = /\bStdioServerTransport\b/;
const STDOUT_WRITE = /\bconsole\.(?:log|info|debug)\s*\(|\bprocess\.stdout\.write\s*\(/;
const COMMENT_LINE = /^\s*(?:\/\/|\*|\/\*)/;
const TEST_PATH = /(^|\/)(tests?|__tests__|spec)\/|\.(test|spec)\.[cm]?[jt]sx?$/;

export const mcpStdoutScanner: Scanner = {
  name: 'MCP stdio servers',

  applies(ctx) {
    return ctx.files.some((f) => isScript(f));
  },

  async run(ctx): Promise<ScanResult> {
    const result = emptyResult();
    let servers = 0;

    for (const file of ctx.files) {
      if (!isScript(file)) continue;
      const relPath = rel(ctx.root, file);
      if (TEST_PATH.test(relPath.replace(/\\/g, '/'))) continue;
      const source = read(file);
      if (source === null || !STDIO_SERVER.test(source)) continue;
      servers++;
      const lines = source.split(/\r?\n/);
      const suppress = new Suppressions(source, relPath);
      const hits: number[] = [];
      lines.forEach((text, i) => {
        if (COMMENT_LINE.test(text) || !STDOUT_WRITE.test(text)) return;
        if (suppress.suppressed(i + 1, 'CTS088')) return;
        hits.push(i + 1);
      });
      if (!hits.length) continue;
      const first = hits[0] ?? 1;
      const finding: Finding = {
        id: 'CTS088',
        severity: 'medium',
        title: 'MCP stdio server writes to stdout',
        detail:
          `This file starts an MCP server on stdio and also writes to stdout (${hits.length} place` +
          `${hits.length === 1 ? '' : 's'}, first at line ${first}). On this transport stdout carries the ` +
          'JSON-RPC stream, so a stray line corrupts it and the client can drop the connection.',
        fix: 'Write diagnostics with `console.error` (stderr). Keep stdout for the protocol only.',
        file: relPath,
        line: first,
        snippet: lines[first - 1]?.trim(),
        cwe: 'CWE-116: Improper Encoding or Escaping of Output',
        meta: { lines: hits.slice(0, 20) },
      };
      result.findings.push(finding);
    }

    result.checks.push({
      label: `MCP stdio servers (${servers} found)`,
      passed: !result.findings.some((f) => f.id === 'CTS088' && (f.severity === 'critical' || f.severity === 'high')),
    });
    return result;
  },
};
