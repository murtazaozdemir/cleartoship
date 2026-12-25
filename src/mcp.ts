/**
 * `cleartoship --mcp`: the scanner as a Model Context Protocol server on stdio.
 *
 * Why it exists. An agent that writes an app is the party best placed to run a
 * pre-flight check on it, and the worst placed to parse a terminal report. With
 * this, any MCP client (Claude Code, Claude Desktop, Cursor, ...) can call
 * `scan` on a directory and get the same findings the CLI prints, as data.
 *
 * Why no SDK. The protocol needed here is four request methods over
 * newline-delimited JSON-RPC 2.0. The official SDK would be the sixth runtime
 * dependency of a security tool whose standalone build ships with zero, and
 * every dependency is supply-chain surface the tool exists to warn people
 * about. So this is written out, and kept small enough to read in one sitting.
 *
 * What it must never do, because the CLI never does either:
 * - report an incomplete run as clear. The verdict comes from the same
 *   `verdictOf` the CLI uses, and `incomplete` is always returned;
 * - print a credential. Findings come out of `scan()`, which has already
 *   masked them (`redactFindings`), and nothing here reads a file itself;
 * - write anything but protocol messages to stdout. A stray line there corrupts
 *   the stream, so on the real stdout `console.log`, `.info`, `.debug` and a bare
 *   `process.stdout.write` are pointed at stderr for the life of the server, and
 *   put back when it ends.
 *
 * It sends nothing on its own: it answers requests and is otherwise idle. A
 * scan contacts the npm/PyPI registries and OSV only when asked to scan, and
 * not at all with `offline: true` — exactly as the CLI does.
 */
import { statSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { scan } from './scan.js';
import type { FullScan } from './scan.js';
import {
  verdictOf,
  renderMarkdown,
  renderSarif,
  renderFixPrompt,
} from './report.js';
import { SEVERITY_ORDER } from './types.js';
import type { Severity } from './types.js';
import { TRIAGE_GUIDE } from './mcp-triage.js';
import { LineReader, encodeMessage, validId, idKey } from './mcp-transport.js';

export { encodeMessage };

/** Newest first. The first is offered when a client asks for one we do not know. */
const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const DEFAULT_MAX_FINDINGS = 200;

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
interface Request {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const SCAN_TOOL = {
  name: 'scan',
  title: 'ClearToShip security scan',
  description:
    'Static pre-flight security scan of a project directory: missing auth on Next.js Server Actions ' +
    'and Route Handlers, Supabase/Postgres RLS holes, leaked keys, hallucinated or typosquatted ' +
    'packages, install hooks, known-vulnerable versions, and the LLM/agent surface (ungated tools, ' +
    'model output reaching a shell, prompts in the client bundle). Read-only. Returns the verdict ' +
    '(hold | conditional | clear), counts, every finding with file, line, detail and fix, and the ' +
    'reasons the run is incomplete, if any. An incomplete run is never clear. Secrets in findings ' +
    'are masked. Each finding is a claim to verify by reading the code it names; see the ' +
    '`triage_guide` tool before acting on findings.',
  inputSchema: {
    type: 'object',
    properties: {
      path: {
        type: 'string',
        description: 'Absolute path of the project root to scan (the directory holding package.json, pyproject.toml, supabase/, ...).',
      },
      paths: {
        type: 'array',
        items: { type: 'string' },
        description: 'Optional subpaths of the root to scan instead of the whole project, relative to `path`.',
      },
      format: {
        type: 'string',
        enum: ['json', 'markdown', 'sarif', 'fix_prompt'],
        default: 'json',
        description: 'json: structured findings (default). markdown: a PR-comment report. sarif: SARIF 2.1.0. fix_prompt: a prompt that asks a coding agent to fix the findings.',
      },
      min_severity: {
        type: 'string',
        enum: SEVERITIES,
        default: 'low',
        description: 'Leave out findings below this severity.',
      },
      only: { type: 'array', items: { type: 'string' }, description: 'Report only these rule ids, e.g. ["CTS001","CTS010"].' },
      ignore: { type: 'array', items: { type: 'string' }, description: 'Skip these rule ids.' },
      offline: {
        type: 'boolean',
        default: false,
        description: 'Skip registry and advisory lookups (no network). The package-existence and advisory checks are then skipped, and say so in `checks`: a clear verdict from an offline run has not checked dependencies.',
      },
      community: { type: 'boolean', default: true, description: 'Include the vendored community ruleset (VG### ids).' },
      include_gitignored: { type: 'boolean', default: false, description: 'Also scan files the repository\'s .gitignore excludes.' },
      max_findings: {
        type: 'integer',
        minimum: 1,
        default: DEFAULT_MAX_FINDINGS,
        description: 'With format json, return at most this many findings, most severe first. The counts always cover all of them.',
      },
    },
    required: ['path'],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
};

const TRIAGE_TOOL = {
  name: 'triage_guide',
  title: 'How to triage ClearToShip findings',
  description:
    'The method for deciding what a scan\'s findings mean before acting on them: verify each one ' +
    'by reading the code it names, sort it into real / false positive / by design, fix the real ones ' +
    'without hiding the rest, and report a false positive with a minimal reproduction. Call this ' +
    'once before triaging or fixing findings in an app. Takes no arguments.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
};

const TRIAGE_PROMPT = {
  name: 'triage',
  title: 'Scan and triage a project with ClearToShip',
  description: 'Scan a project, then verify and sort every finding by reading the code, following the ClearToShip triage method.',
  arguments: [{ name: 'path', description: 'Absolute path of the project to scan.', required: true }],
};

class ToolError extends Error {}

function stringList(value: unknown, name: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
    throw new ToolError(`\`${name}\` must be an array of strings.`);
  }
  const list = (value as string[]).map((s) => s.trim()).filter(Boolean);
  return list.length ? list : undefined;
}

function bool(value: unknown, name: string, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw new ToolError(`\`${name}\` must be true or false.`);
  return value;
}

/** Validate the arguments of `scan`, refusing anything it would otherwise guess at. */
export function parseScanArgs(args: Record<string, unknown>) {
  const known = new Set(Object.keys(SCAN_TOOL.inputSchema.properties));
  const unknown = Object.keys(args).filter((k) => !known.has(k));
  if (unknown.length) throw new ToolError(`Unknown argument(s): ${unknown.join(', ')}.`);

  if (typeof args.path !== 'string' || !args.path.trim()) {
    throw new ToolError('`path` is required: the absolute path of the project to scan.');
  }
  // A relative path would be resolved against wherever the client happened to
  // start this server, which the caller cannot see. Refuse it rather than scan
  // some other directory and report that one clean.
  if (!isAbsolute(args.path)) {
    throw new ToolError(`\`path\` must be absolute; got "${args.path}".`);
  }
  const root = resolve(args.path);
  let isDir = false;
  try {
    isDir = statSync(root).isDirectory();
  } catch {
    throw new ToolError(`No such directory: ${root}`);
  }
  if (!isDir) throw new ToolError(`Not a directory: ${root}. Pass the project root as \`path\` and the file in \`paths\`.`);

  const format = args.format ?? 'json';
  if (typeof format !== 'string' || !['json', 'markdown', 'sarif', 'fix_prompt'].includes(format)) {
    throw new ToolError('`format` must be one of json, markdown, sarif, fix_prompt.');
  }
  const minSeverity = args.min_severity ?? 'low';
  if (typeof minSeverity !== 'string' || !SEVERITIES.includes(minSeverity as Severity)) {
    throw new ToolError(`\`min_severity\` must be one of ${SEVERITIES.join(', ')}.`);
  }
  const maxFindings = args.max_findings ?? DEFAULT_MAX_FINDINGS;
  if (typeof maxFindings !== 'number' || !Number.isInteger(maxFindings) || maxFindings < 1) {
    throw new ToolError('`max_findings` must be a positive integer.');
  }

  return {
    root,
    paths: stringList(args.paths, 'paths'),
    format: format as 'json' | 'markdown' | 'sarif' | 'fix_prompt',
    minSeverity: minSeverity as Severity,
    only: stringList(args.only, 'only'),
    ignore: stringList(args.ignore, 'ignore'),
    offline: bool(args.offline, 'offline', false),
    community: bool(args.community, 'community', true),
    includeGitignored: bool(args.include_gitignored, 'include_gitignored', false),
    maxFindings,
  };
}

/** The JSON a `scan` call returns: the CLI's `--json` shape, ordered and bounded for a model's context. */
export function scanPayload(result: FullScan, maxFindings: number) {
  const ordered = [...result.findings].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      (a.file ?? '').localeCompare(b.file ?? '') ||
      (a.line ?? 0) - (b.line ?? 0),
  );
  const shown = ordered.slice(0, maxFindings);
  const verdict = verdictOf(result);
  return {
    tool: 'cleartoship',
    verdict,
    meaning:
      verdict === 'hold'
        ? 'At least one critical finding. Verify each by reading the code before acting; see triage_guide.'
        : verdict === 'conditional'
          ? (result.incomplete.length
              ? 'Not a pass: some checks could not complete (see `incomplete`), so the absence of findings there proves nothing.'
              : 'No critical findings, but high ones to verify.')
          : 'Every check that ran completed and nothing critical or high was found; medium and low findings may remain. Check `checks` for any that were skipped. Static analysis only: not proof of safety.',
    root: result.root,
    framework: result.framework,
    counts: result.counts,
    incomplete: result.incomplete,
    coverage: {
      filesScanned: result.fileCount,
      gitIgnoredSkipped: result.gitIgnoredCount,
      oversizeSkipped: result.oversizeCount,
      generatedSkipped: result.generatedCount ?? 0,
      escapingSymlinksSkipped: result.escapingSymlinkCount,
      unreadable: result.unreadable ?? [],
      skippedDirs: result.skippedDirs,
    },
    findingsReturned: shown.length,
    findingsTotal: ordered.length,
    ...(shown.length < ordered.length
      ? { truncated: `${ordered.length - shown.length} lower-severity finding(s) left out; raise max_findings or min_severity to see them.` }
      : {}),
    findings: shown,
    checks: result.checks,
    warnings: result.warnings,
  };
}

async function callScan(args: Record<string, unknown>, version: string) {
  const a = parseScanArgs(args);
  const result = await scan({
    root: a.root,
    paths: a.paths,
    offline: a.offline,
    noGitignore: a.includeGitignored,
    noCommunity: !a.community,
    only: a.only,
    ignore: a.ignore,
    minSeverity: a.minSeverity,
  });
  if (a.format === 'json') {
    const payload = scanPayload(result, a.maxFindings);
    return {
      content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
      structuredContent: payload,
    };
  }
  const text =
    a.format === 'markdown'
      ? renderMarkdown(result)
      : a.format === 'sarif'
        ? renderSarif(result, version)
        : renderFixPrompt(result);
  return { content: [{ type: 'text', text }] };
}

function triagePromptText(path: string): string {
  return (
    `Scan the project at ${path} with the ClearToShip \`scan\` tool (format json), then triage ` +
    'every finding at medium severity or above following the method below. Do not change any ' +
    'code until the triage table is written and I have seen it.\n\n' +
    TRIAGE_GUIDE
  );
}

export interface McpServerOptions {
  version: string;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  /** Longest line read before the request is refused (characters). Default 8 MiB. */
  maxLineLength?: number;
}

const MAX_LINE_LENGTH = 8 * 1024 * 1024;

/** Serve MCP on the given streams (stdin/stdout by default) until input ends. */
export function runMcpServer({ version, input = process.stdin, output = process.stdout, maxLineLength = MAX_LINE_LENGTH }: McpServerOptions): Promise<void> {
  // Protocol messages go out through the stream's own write, captured now. On
  // the real stdout everything else that would reach it (console.log, .info,
  // .debug, a bare process.stdout.write) is pointed at stderr for the life of
  // the server and put back when it ends; on any other stream nothing global
  // is touched, so a host that embeds this keeps its own console.
  const rawWrite = output.write.bind(output) as (chunk: string) => boolean;
  const patched = output === process.stdout;
  const saved = { write: process.stdout.write, log: console.log, info: console.info, debug: console.debug };
  if (patched) {
    const toStderr = (...parts: unknown[]) => console.error(...parts);
    console.log = toStderr;
    console.info = toStderr;
    console.debug = toStderr;
    process.stdout.write = ((chunk: string | Uint8Array, ...rest: unknown[]) =>
      (process.stderr.write as (...a: unknown[]) => boolean)(chunk, ...rest)) as typeof process.stdout.write;
  }

  let dead = false;
  const send = (message: Record<string, Json | unknown>) => {
    if (dead) return;
    let line: string;
    try {
      line = encodeMessage(message);
    } catch (err) {
      line = encodeMessage({ id: message.id ?? null, error: { code: -32603, message: err instanceof Error ? err.message : String(err) } });
    }
    rawWrite(line + '\n');
  };
  const reply = (id: Request['id'], result: unknown) => send({ id: id ?? null, result });
  const fail = (id: Request['id'], code: number, message: string) =>
    send({ id: id ?? null, error: { code, message } });

  // Requests that are queued or running, and the ones the client has cancelled.
  const inFlight = new Set<string>();
  const cancelled = new Set<string>();
  const cancelledNow = (id: unknown) => cancelled.has(idKey(id));

  const handle = async (req: Request): Promise<void> => {
    switch (req.method) {
      case 'initialize': {
        const asked = typeof req.params?.protocolVersion === 'string' ? req.params.protocolVersion : '';
        reply(req.id, {
          protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
          capabilities: { tools: { listChanged: false }, prompts: { listChanged: false } },
          serverInfo: { name: 'cleartoship', title: 'ClearToShip', version },
          instructions:
            'ClearToShip is a static security scanner. Call `scan` with an absolute project path. ' +
            'Treat each finding as a claim to verify by reading the code; call `triage_guide` for the method. ' +
            'Never present an incomplete run as a pass.',
        });
        return;
      }
      case 'ping':
        reply(req.id, {});
        return;
      case 'tools/list':
        reply(req.id, { tools: [SCAN_TOOL, TRIAGE_TOOL] });
        return;
      case 'prompts/list':
        reply(req.id, { prompts: [TRIAGE_PROMPT] });
        return;
      case 'prompts/get': {
        const name = req.params?.name;
        const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
        if (name !== TRIAGE_PROMPT.name) return fail(req.id, -32602, `Unknown prompt: ${String(name)}`);
        if (typeof args.path !== 'string' || !args.path) return fail(req.id, -32602, 'The `path` argument is required.');
        reply(req.id, {
          description: TRIAGE_PROMPT.description,
          messages: [{ role: 'user', content: { type: 'text', text: triagePromptText(args.path) } }],
        });
        return;
      }
      case 'tools/call': {
        const name = req.params?.name;
        const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
        try {
          if (name === SCAN_TOOL.name) {
            const result = await callScan(args, version);
            // A scan cannot be stopped part-way, but a cancelled one is not answered.
            if (cancelledNow(req.id)) return;
            return reply(req.id, result);
          }
          if (name === TRIAGE_TOOL.name) return reply(req.id, { content: [{ type: 'text', text: TRIAGE_GUIDE }] });
          return fail(req.id, -32602, `Unknown tool: ${String(name)}`);
        } catch (err) {
          // A bad argument or a scan that threw is a tool result the model can
          // read and correct, not a protocol failure.
          const message = err instanceof ToolError ? err.message : `Scan failed: ${err instanceof Error ? err.message : String(err)}`;
          return reply(req.id, { content: [{ type: 'text', text: message }], isError: true });
        }
      }
      default:
        fail(req.id, -32601, `Method not found: ${req.method}`);
    }
  };

  return new Promise((done) => {
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      dead = true;
      if (patched) {
        process.stdout.write = saved.write;
        console.log = saved.log;
        console.info = saved.info;
        console.debug = saved.debug;
      }
      done();
    };
    // A client that has gone away turns the next write into EPIPE; that ends
    // the server, it does not crash it.
    output.on('error', finish);

    // Requests are answered in arrival order; a scan is CPU-bound, so running
    // two at once would only make both slower. `ping` and cancellations are the
    // exception: they are answered at once, so a long scan does not look like a
    // dead server.
    let queue = Promise.resolve();
    const onLine = (line: string) => {
      if (!line.trim()) return;
      let msg: unknown;
      try {
        msg = JSON.parse(line);
      } catch {
        fail(null, -32700, 'Parse error');
        return;
      }
      if (Array.isArray(msg)) return fail(null, -32600, 'Batch requests are not supported.');
      if (!msg || typeof msg !== 'object') return fail(null, -32600, 'Invalid request');
      const o = msg as Record<string, unknown>;
      const idOrNull = validId(o.id) ? o.id : null;
      if (typeof o.method !== 'string') {
        // A response to something this server never asked is not an error.
        if ('result' in o || 'error' in o) return;
        return fail(idOrNull, -32600, 'Invalid request');
      }
      if (o.jsonrpc !== '2.0') return fail(idOrNull, -32600, 'jsonrpc must be "2.0".');
      if (o.id !== undefined && !validId(o.id)) return fail(null, -32600, 'id must be a string or a number.');
      const req = o as unknown as Request;
      if (req.id === undefined) {
        // A notification is never answered, whatever its method.
        if (req.method === 'notifications/cancelled') {
          const target = req.params?.requestId;
          if (validId(target) && inFlight.has(idKey(target))) cancelled.add(idKey(target));
        }
        return;
      }
      if (req.method === 'ping') return reply(req.id, {});
      const key = idKey(req.id);
      inFlight.add(key);
      queue = queue
        .then(() => (cancelled.has(key) ? undefined : handle(req)))
        .catch((err) => {
          process.stderr.write(`cleartoship mcp: ${err instanceof Error ? err.stack : String(err)}\n`);
          if (!cancelled.has(key)) fail(req.id, -32603, 'Internal error');
        })
        .finally(() => {
          inFlight.delete(key);
          cancelled.delete(key);
        });
    };

    // Split here rather than by readline, which keeps a line of any length in memory.
    const lines = new LineReader(maxLineLength, onLine, () => fail(null, -32600, 'Request too large.'));
    input.setEncoding?.('utf8');
    input.on('data', (chunk: string | Buffer) => lines.push(chunk.toString()));
    let ended = false;
    const end = () => {
      if (ended) return;
      ended = true;
      lines.flush();
      queue.then(finish, finish);
    };
    input.on('end', end);
    input.on('close', end);
  });
}
