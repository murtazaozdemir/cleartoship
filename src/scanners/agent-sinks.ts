import { calleeName, traverse } from '../internal.js';
import type { Severity } from '../internal.js';

/* ------------------------------------------------------------------------- *
 * Where a model's answer stops being text (CTS084), and which calls in a tool
 * cannot be taken back (CTS083). Self-audit 2026-12-23, items 32 and 33.
 * ------------------------------------------------------------------------- */

const CHILD_PROCESS = /^(node:)?child_process$/;
const SHELL_FN = /^(exec|execSync)$/;
const ARGV_FN = /^(execFile|execFileSync|spawn|spawnSync|fork)$/;

/**
 * What this file calls the `child_process` functions: `cp` from
 * `require('child_process')`, `{ exec: run }`, `import * as proc from 'node:child_process'`,
 * and `const run = promisify(exec)`. A sink spelled through an alias was never seen.
 * Values are the function the name stands for, or `*` for the module.
 */
export function childProcessNames(ast: any): Map<string, string> {
  const names = new Map<string, string>([['child_process', '*'], ['cp', '*']]);
  const fromModule = (node: any) =>
    (node?.type === 'CallExpression' && calleeName(node.callee) === 'require' && CHILD_PROCESS.test(node.arguments?.[0]?.value ?? '')) ||
    false;
  const bind = (id: any, init: any) => {
    if (fromModule(init)) {
      if (id?.type === 'Identifier') names.set(id.name, '*');
      for (const p of id?.type === 'ObjectPattern' ? id.properties ?? [] : []) {
        const key = p.key?.name ?? p.key?.value;
        if (key && p.value?.type === 'Identifier') names.set(p.value.name, key);
      }
      return;
    }
    // `promisify(exec)` / `util.promisify(cp.execFile)`
    if (init?.type === 'CallExpression' && /(^|\.)promisify$/.test(calleeName(init.callee)) && id?.type === 'Identifier') {
      const target = resolveName(calleeName(init.arguments?.[0]) || init.arguments?.[0]?.name || '', names);
      if (target) names.set(id.name, target);
    }
  };
  for (let pass = 0; pass < 2; pass++) {
    traverse(ast, {
      ImportDeclaration(path: any) {
        if (!CHILD_PROCESS.test(path.node.source?.value ?? '')) return;
        for (const s of path.node.specifiers ?? []) {
          if (s.type === 'ImportSpecifier') names.set(s.local.name, s.imported?.name ?? s.local.name);
          else names.set(s.local.name, '*');
        }
      },
      VariableDeclarator(path: any) {
        bind(path.node.id, path.node.init);
      },
    });
  }
  return names;
}

/** `cp.exec` → `exec`, `run` (an alias) → `exec`; null if not a child_process function. */
function resolveName(full: string, names: Map<string, string>): string | null {
  const parts = full.split('.');
  if (parts.length === 1) {
    const v = names.get(full);
    if (v && v !== '*') return v;
    return SHELL_FN.test(full) || ARGV_FN.test(full) ? full : null;
  }
  if (parts.length === 2 && names.get(parts[0]!) === '*' && (SHELL_FN.test(parts[1]!) || ARGV_FN.test(parts[1]!))) return parts[1]!;
  return null;
}

/** `{ shell: true }` among the call's arguments. */
function asksForShell(args: any[]): boolean {
  return args.some(
    (a) =>
      a?.type === 'ObjectExpression' &&
      (a.properties ?? []).some((p: any) => (p.key?.name ?? p.key?.value) === 'shell' && !(p.value?.type === 'BooleanLiteral' && p.value.value === false)),
  );
}

/** A database handle by name: `pool`, `db`, `client`, `conn`, `knex`, `sql`, `DB`, `env.DB`. */
const DB_HANDLE = /^(pool|db|DB|database|client|conn|connection|knex|sql|pg|mysql|sqlite|prisma|tx|trx)$/;
const DB_METHOD = /^(query|execute|prepare|exec|raw|unsafe)$/;

export interface Sink {
  effect: string;
  severity: Severity;
  /** The arguments a model value is dangerous in. */
  args: any[];
}

/**
 * The sink a call is, and which of its arguments matter, or null.
 *
 * - `exec(cmd)` runs a string through `/bin/sh`: the command.
 * - `spawn('git', [answer])` and `execFile` take an argv, and no shell parses it
 *   (item 32: this was a critical "shell command"). The program they run still
 *   matters, and with `shell: true` every argument does again.
 * - A database driver's SQL text is the first argument; `pool.query(sql, [answer])`
 *   binds the answer as a value and is the safe shape (item 33 added these drivers).
 * - `Function(answer)` without `new` compiles it as well as `new Function` does.
 */
export function outputSink(full: string, node: any, names: Map<string, string>): Sink | null {
  const args: any[] = node.arguments ?? [];
  if (full === 'eval') return { effect: 'evaluated as code', severity: 'critical', args: args.slice(0, 1) };
  if (full === 'Function' || full === 'globalThis.Function') {
    return { effect: 'compiled into a function', severity: 'critical', args };
  }
  const fn = resolveName(full, names);
  if (fn && SHELL_FN.test(fn)) return { effect: 'run as a shell command', severity: 'critical', args: args.slice(0, 1) };
  if (fn && ARGV_FN.test(fn)) {
    return asksForShell(args)
      ? { effect: 'run as a shell command', severity: 'critical', args: args.slice(0, 2) }
      : { effect: 'run as the program to execute', severity: 'critical', args: args.slice(0, 1) };
  }
  if (/(^|\.)\$(execute|query)RawUnsafe$/.test(full)) {
    return { effect: 'concatenated into raw SQL', severity: 'critical', args: args.slice(0, 1) };
  }
  const parts = full.split('.');
  if (parts.length >= 2 && DB_METHOD.test(parts[parts.length - 1]!) && DB_HANDLE.test(parts[parts.length - 2]!)) {
    // A tagged-template driver (`sql\`…\``) is not this call shape; a string is.
    return { effect: 'run as SQL', severity: 'critical', args: args.slice(0, 1) };
  }
  return null;
}

/** Calls that only carry a value through: `JSON.parse(answer)` is still the answer. */
export const PASS_THROUGH = /^(JSON\.parse|String|decodeURIComponent|decodeURI|atob|Buffer\.from|structuredClone|JSON5\.parse|yaml\.parse|YAML\.parse)$/;

/** What this file calls an SMS or chat client: `const client = twilio(sid, token)`, `new WebClient(token)`. */
export function senderClients(ast: any): Map<string, 'sms' | 'chat'> {
  const out = new Map<string, 'sms' | 'chat'>();
  traverse(ast, {
    VariableDeclarator(path: any) {
      let init = path.node.init;
      if (init?.type === 'AwaitExpression') init = init.argument;
      if ((init?.type !== 'CallExpression' && init?.type !== 'NewExpression') || path.node.id?.type !== 'Identifier') return;
      const callee = calleeName(init.callee);
      if (/(^|\.)(twilio|Twilio)$/.test(callee)) out.set(path.node.id.name, 'sms');
      else if (/(^|\.)WebClient$/.test(callee)) out.set(path.node.id.name, 'chat');
    },
  });
  return out;
}

/**
 * The call sends a message or deletes something remote, which the IRREVERSIBLE name list
 * cannot see: a text through a Twilio client, a Slack post, `fetch(url, { method: 'DELETE' })`,
 * `axios.delete(url)`. Item 33: only email counted as a side effect.
 */
export function remoteEffect(node: any, full: string, senders: Map<string, 'sms' | 'chat'>): string | null {
  const root = full.split('.')[0]!;
  if (/^(twilio\.)?messages\.create$/.test(full.slice(root.length + 1)) && (senders.get(root) === 'sms' || root === 'twilio')) return 'sends a text message';
  if (/(^|\.)chat\.(postMessage|scheduleMessage)$/.test(full) && (senders.get(root) === 'chat' || root === 'slack')) return 'posts to a chat channel';
  if (/^(axios|ky|got|superagent)\.delete$/.test(full)) return 'deletes a remote resource';
  if (full === 'fetch') {
    const opts = node.arguments?.[1];
    const method = (opts?.properties ?? []).find((p: any) => (p.key?.name ?? p.key?.value) === 'method')?.value?.value;
    if (typeof method === 'string' && /^delete$/i.test(method)) return 'deletes a remote resource';
  }
  return null;
}
