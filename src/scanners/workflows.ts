import { read, rel } from '../utils/files.js';
import { Suppressions } from '../utils/suppress.js';
import { emptyResult } from '../types.js';
import type { Finding, ScanResult, Scanner } from '../types.js';

/**
 * Two narrow checks on GitHub Actions workflow files.
 *
 *   CTS086  a value a person or an earlier step controls is pasted into a `run:`
 *           script with `${{ }}`. The shell sees the text after substitution, so a
 *           branch name or an input holding `"; curl ... | sh; "` runs.
 *   CTS087  a job with no `timeout-minutes`. The default is six hours, so a hung
 *           step holds a runner, and any deploy it guards, until then.
 *
 * `github.event.issue.title`, `.pull_request.title` and the like are VG214 in the
 * community rules; this file does not repeat them. It takes what VG214 does not
 * name: the head ref and workflow inputs. Step and job outputs (`steps.*.outputs.*`,
 * `needs.*.outputs.*`) are left out on purpose: whether one holds outside text depends
 * on what produced it, and a scan of this repo's own workflows reported fifteen that
 * were verdicts and counts from its own action. A rule that cannot tell those apart
 * from a branch name would be ignored.
 *
 * It reads lines, not a YAML tree: the shapes it needs (a `run:` key and its
 * block, a job's key and indent) are all line-visible, and a parser would add a
 * dependency to a scanner that has none for this.
 */

const WORKFLOW_PATH = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/;

/** Expressions worth reporting inside a script, and how bad each is. */
const RISKY: Array<{ test: RegExp; severity: 'high' | 'medium'; what: string }> = [
  { test: /^github\.head_ref$/, severity: 'high', what: 'the pull request branch name, which its author chooses' },
  { test: /^github\.event\.inputs\.[\w-]+$/, severity: 'medium', what: 'a workflow_dispatch input' },
  { test: /^inputs\.[\w-]+$/, severity: 'medium', what: 'a workflow input' },
];

const EXPRESSION = /\$\{\{\s*([^}]*?)\s*\}\}/g;

const at = (a: string[], i: number): string => a[i] ?? '';

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/** Each `run:` script in the file: the line it starts on and its text. */
export function runScripts(lines: string[]): Array<{ line: number; text: string }> {
  const out: Array<{ line: number; text: string }> = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:-\s+)?run:\s*(.*)$/.exec(at(lines, i));
    if (!m) continue;
    const keyIndent = (m[1] ?? '').length + (/^\s*-\s/.test(at(lines, i)) ? 2 : 0);
    const value = (m[2] ?? '').replace(/\s+#.*$/, '');
    if (/^[|>][+-]?\d*$/.test(value)) {
      const block: string[] = [];
      let j = i + 1;
      for (; j < lines.length; j++) {
        if (at(lines, j).trim() === '') { block.push(''); continue; }
        if (indentOf(at(lines, j)) <= keyIndent) break;
        block.push(at(lines, j));
      }
      // Report each expression on its own line, not the line of `run:`.
      block.forEach((text, k) => out.push({ line: i + 2 + k, text }));
      i = j - 1;
    } else {
      out.push({ line: i + 1, text: value });
    }
  }
  return out;
}

/** Each job: its name, the line it starts on, and its lines. */
export function jobs(lines: string[]): Array<{ name: string; line: number; body: string[] }> {
  const start = lines.findIndex((l) => /^jobs:\s*(#.*)?$/.test(l));
  if (start < 0) return [];
  let keyIndent = -1;
  const found: Array<{ name: string; line: number; body: string[] }> = [];
  for (let i = start + 1; i < lines.length; i++) {
    const l = at(lines, i);
    if (l.trim() === '' || /^\s*#/.test(l)) continue;
    if (indentOf(l) === 0) break;
    if (keyIndent < 0) keyIndent = indentOf(l);
    const m = indentOf(l) === keyIndent ? /^\s*["']?([\w.-]+)["']?:\s*(#.*)?$/.exec(l) : null;
    if (m) found.push({ name: m[1] ?? '', line: i + 1, body: [] });
    else found[found.length - 1]?.body.push(l);
  }
  return found;
}

export const workflowScanner: Scanner = {
  name: 'GitHub Actions workflows',

  applies(ctx) {
    return ctx.files.some((f) => WORKFLOW_PATH.test(f.replace(/\\/g, '/')));
  },

  async run(ctx): Promise<ScanResult> {
    const result = emptyResult();
    let count = 0;

    for (const file of ctx.files) {
      if (!WORKFLOW_PATH.test(file.replace(/\\/g, '/'))) continue;
      const source = read(file);
      if (source === null) continue;
      count++;
      const relPath = rel(ctx.root, file);
      const lines = source.split(/\r?\n/);
      const suppress = new Suppressions(source, relPath);
      const push = (f: Omit<Finding, 'file'> & { line: number }) => {
        if (suppress.suppressed(f.line, f.id)) return;
        result.findings.push({ ...f, file: relPath, snippet: lines[f.line - 1]?.trim() });
      };

      for (const script of runScripts(lines)) {
        for (const m of script.text.matchAll(EXPRESSION)) {
          const expr = (m[1] ?? '').trim();
          const hit = RISKY.find((r) => r.test.test(expr));
          if (!hit) continue;
          push({
            id: 'CTS086',
            severity: hit.severity,
            title: 'Workflow script built from an expression it does not control',
            detail:
              `\`\${{ ${expr} }}\` is ${hit.what}, and it is pasted into a \`run:\` script before the shell ` +
              'reads it. A value containing a quote and a command runs as part of the script. Check whether ' +
              'the value can ever hold text from outside the repository.',
            fix:
              'Pass it through an environment variable and read it as a shell variable: ' +
              '`env: VALUE: ${{ ' + expr + ' }}`, then `"$VALUE"` in the script.',
            line: script.line,
            cwe: 'CWE-94: Improper Control of Generation of Code',
            owasp: 'A05:2025 - Injection',
            meta: { expression: expr },
          });
        }
      }

      for (const job of jobs(lines)) {
        const own = job.body.filter((l) => indentOf(l) === indentOf(at(job.body, 0)));
        const reusable = own.some((l) => /^\s*uses:/.test(l));
        const hasTimeout = own.some((l) => /^\s*timeout-minutes:/.test(l));
        if (reusable || hasTimeout) continue;
        push({
          id: 'CTS087',
          severity: 'low',
          title: 'Workflow job has no timeout',
          detail:
            `Job \`${job.name}\` sets no \`timeout-minutes\`. GitHub's default is 360 minutes, so a step ` +
            'that hangs holds the runner, and anything waiting on this job, for six hours.',
          fix: 'Add `timeout-minutes:` to the job, at a few times its normal run time.',
          line: job.line,
          cwe: 'CWE-400: Uncontrolled Resource Consumption',
          meta: { job: job.name },
        });
      }
    }

    result.checks.push({
      label: `GitHub Actions workflows (${count} file${count === 1 ? '' : 's'})`,
      passed: !result.findings.some((f) => f.severity === 'critical' || f.severity === 'high'),
    });
    return result;
  },
};
