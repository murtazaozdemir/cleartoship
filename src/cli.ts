#!/usr/bin/env node
import { Command, Option, CommanderError } from 'commander';
import { writeFileSync, readFileSync, statSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve, relative, isAbsolute } from 'node:path';
import pc from 'picocolors';
import { scan } from './scan.js';
import { banner } from './banner.js';
import {
  renderTerminal,
  renderJson,
  renderSarif,
  renderFixPrompt,
  renderBadge,
  renderMarkdown,
} from './report.js';
import { SEVERITY_ORDER } from './types.js';
import type { Severity } from './types.js';
import { runMcpServer } from './mcp.js';

const here = dirname(fileURLToPath(import.meta.url));
// The standalone bundle is a single file with no sibling manifest to read, so
// the build stamps the version in. Undefined in the normal build, which falls
// through to the manifest exactly as before.
let version = process.env.CLEARTOSHIP_VERSION ?? '0.0.0';
if (version === '0.0.0') {
  try {
    version = JSON.parse(readFileSync(join(here, '..', 'package.json'), 'utf8')).version;
  } catch {
    /* running from an unusual layout; version is cosmetic */
  }
}

/**
 * Decide what the project root is, given the cwd and whatever paths were typed.
 *
 * `cleartoship /path/to/some/repo` means "scan that project". Rooting the scan
 * at the shell's cwd instead reports every finding as
 * `../../../tmp/x/app/page.tsx` — accurate, unreadable, and impossible to click
 * in an editor.
 *
 * Only a lone directory argument is promoted, and not one inside the current
 * project. Several paths, a file, or a path inside the current project all keep
 * the cwd as root: `cleartoship app supabase` must not re-root at `app/`,
 * because framework detection and `.gitignore` resolution both hang off the
 * project's own `package.json`. An explicit `--cwd` always wins.
 *
 * "Inside the cwd" is not "inside the current project". From a folder that
 * holds several projects, or from `/` with an absolute path, the cwd is no
 * project at all, and rooting there judged every file by the names of the
 * folders above the project: `examples/shop/src/pay.ts` was a file under
 * `examples/`, so a live key in it was a fixture's, low, and the run was clear,
 * while `-C examples/shop` called the same key critical.
 */
const MANIFESTS = ['package.json', 'pyproject.toml', 'requirements.txt', 'go.mod', 'Cargo.toml', 'Gemfile', 'composer.json'];

/** Whether a directory is a project: it holds a manifest, or it is inside a git repository. */
function isProject(dir: string): boolean {
  if (MANIFESTS.some((m) => existsSync(join(dir, m)))) return true;
  for (let at = resolve(dir); ; at = dirname(at)) {
    if (existsSync(join(at, '.git'))) return true;
    if (dirname(at) === at) return false;
  }
}

export function resolveRoot(
  cwd: string,
  paths: string[],
  cwdWasExplicit: boolean,
): { root: string; paths: string[] } {
  const only = paths.length === 1 ? paths[0] : undefined;
  if (cwdWasExplicit || only === undefined) return { root: cwd, paths };

  const candidate = resolve(cwd, only);
  const inside = !relative(cwd, candidate).startsWith('..') && !isAbsolute(relative(cwd, candidate));
  if (inside && (candidate === resolve(cwd) || isProject(cwd))) return { root: cwd, paths };

  try {
    if (!statSync(candidate).isDirectory()) return { root: cwd, paths };
  } catch {
    // Unreadable or missing: leave it alone and let the scanner report it.
    return { root: cwd, paths };
  }
  return { root: candidate, paths: [] };
}

const program = new Command();

program
  .name('cleartoship')
  .description(
    'Pre-flight security check for AI-built apps, agents included.\n' +
      'Finds missing Server Action auth, Supabase RLS holes, hallucinated npm\n' +
      'packages and leaked keys before you deploy.',
  )
  .version(version, '-v, --version')
  .argument('[paths...]', 'files or directories to scan (default: the whole project)')
  .option('-C, --cwd <dir>', 'project root', process.cwd())
  .addOption(
    new Option('--fail-on <severity>', 'exit non-zero at or above this severity')
      .choices(['critical', 'high', 'medium', 'low', 'none'])
      .default('critical'),
  )
  .addOption(
    new Option('--min-severity <severity>', 'hide findings below this severity')
      .choices(['critical', 'high', 'medium', 'low', 'info'])
      .default('low'),
  )
  .option('--json', 'emit machine-readable JSON instead of the report')
  .option('--sarif', 'emit SARIF 2.1.0 (upload to GitHub code scanning)')
  .option('--fix-prompt', 'emit a ready-to-paste prompt for Cursor / Claude Code')
  .option('--badge', 'print the markdown status badge for your README')
  .option('--markdown', 'emit a markdown report (for PR comments / job summaries)')
  .option('-o, --output <file>', 'write the chosen output to a file instead of stdout')
  .option('--offline', 'skip registry lookups (no network)')
  .option('--no-community', 'run only ClearToShip rules, skipping the vendored community ruleset')
  .option('--no-gitignore', 'also scan files your .gitignore excludes')
  .option(
    '--allow-incomplete',
    'exit 0 when nothing blocking was found even if some checks could not complete (default: exit 3)',
  )
  .option('--ignore <ids>', 'comma-separated rule ids to skip, e.g. CTS004,CTS022')
  .option('--only <ids>', 'comma-separated rule ids to report exclusively')
  .option('--no-banner', 'suppress the ASCII header')
  .option('--quiet', 'only print findings, no passed checks')
  .option('--verbose', 'extra diagnostic output')
  .option('--mcp', 'run as a Model Context Protocol server on stdio (for Claude Code, Cursor, ...)')
  .action(async (paths: string[], opts) => {
    if (opts.mcp) {
      // The server takes every option per call, so a path or flag given here
      // would be silently ignored. Refuse instead.
      if (paths.length) throw new Error('--mcp takes no paths; the client passes one to each scan.');
      await runMcpServer({ version });
      return;
    }
    const machineReadable = Boolean(
      opts.json || opts.sarif || opts.fixPrompt || opts.badge || opts.markdown,
    );
    const interactive = !machineReadable && !opts.output;

    if (interactive && opts.banner !== false) {
      process.stderr.write(banner(version) + '\n');
    }

    const list = (value?: string) =>
      value ? value.split(',').map((s) => s.trim()).filter(Boolean) : undefined;

    // `cleartoship /path/to/some/repo` means "scan that project", not "scan that
    // path as part of the one I happen to be standing in". Without this, every
    // reported path is relative to the shell's cwd, so scanning a repo from
    // anywhere else produces `../../../private/tmp/.../app/page.tsx` — accurate,
    // unreadable, and impossible to match against a file in an editor.
    //
    // Only a single directory argument that sits outside the cwd is treated this
    // way. `cleartoship app supabase` still scans subtrees of the current
    // project, because rooting at `app/` would move the project root away from
    // the `package.json` that framework detection and .gitignore depend on.
    // `--cwd` carries a default, so it is always "set"; only the source says
    // whether the user actually passed it.
    const cwdWasExplicit = program.getOptionValueSource('cwd') === 'cli';
    const { root, paths: scanPaths } = resolveRoot(opts.cwd, paths, cwdWasExplicit);

    // `--min-severity` is a display control, but the exit code is computed from
    // the findings that survive it — so `--min-severity high --fail-on low` used
    // to hide the very findings it was told to fail on, and exit 0. The floor is
    // clamped to the gate instead: you can quieten a report, never the build.
    const minSeverity: Severity =
      opts.failOn !== 'none' &&
      SEVERITY_ORDER[opts.minSeverity as Severity] > SEVERITY_ORDER[opts.failOn as Severity]
        ? (opts.failOn as Severity)
        : (opts.minSeverity as Severity);

    const result = await scan({
      root,
      paths: scanPaths,
      offline: opts.offline,
      // commander maps --no-gitignore to `gitignore: false`.
      noGitignore: opts.gitignore === false,
      noCommunity: opts.community === false,
      ignore: list(opts.ignore),
      only: list(opts.only),
      minSeverity,
      verbose: opts.verbose,
      onProgress: interactive
        ? (step, total, name) => {
            process.stderr.write(pc.dim(`  [${step}/${total}] ${name}…\n`));
          }
        : undefined,
    });

    if (interactive) {
      process.stderr.write(
        `\n  ${pc.dim('root')}      ${result.root}\n` +
          `  ${pc.dim('stack')}     ${result.framework}\n`,
      );
    }

    let output: string;
    if (opts.json) output = renderJson(result);
    else if (opts.sarif) output = renderSarif(result, version);
    else if (opts.fixPrompt) output = renderFixPrompt(result);
    else if (opts.badge) output = renderBadge(result);
    else if (opts.markdown) output = renderMarkdown(result);
    else output = renderTerminal(result, { showPassed: !opts.quiet });

    if (opts.output) {
      writeFileSync(opts.output, output.endsWith('\n') ? output : output + '\n');
      process.stderr.write(pc.dim(`\n  wrote ${opts.output}\n`));
    } else {
      process.stdout.write(output.endsWith('\n') ? output : output + '\n');
    }

    // Exit codes -- the contract CI and the Action depend on:
    //   0  nothing at or above --fail-on, and every check completed
    //   1  at least one finding at or above --fail-on (wins over 3)
    //   2  the scan itself crashed
    //   3  nothing blocking found, but the run is incomplete (a registry that
    //      did not answer, a file that could not be read or parsed, a scanner
    //      that threw); --allow-incomplete turns this back into 0
    // --fail-on none always exits 0. An incomplete run used to exit 0, so a
    // gate that could not look passed exactly like one that looked and found
    // nothing.
    process.exitCode = exitCodeFor(result, opts.failOn, Boolean(opts.allowIncomplete));
    // The default gate is `critical`, so a run with high findings exits 0 unless an
    // incomplete check stops it. That is documented, and easy to miss in a CI log
    // that only shows a green step: say so where the exit code is decided.
    const notice = highBelowGate(result.findings, opts.failOn, process.exitCode);
    if (notice) process.stderr.write(pc.yellow(`\n  cleartoship: ${notice}\n`));
    if (process.exitCode === 3) {
      const n = result.incomplete.length;
      process.stderr.write(
        pc.yellow(
          `\n  cleartoship: ${n} check${n === 1 ? '' : 's'} could not complete, so this run is not ` +
            'a pass (exit 3). Pass --allow-incomplete to accept an incomplete run.\n',
        ),
      );
    }
  });

/** The line that says high findings did not fail the run, or null when there is nothing to say. */
export function highBelowGate(findings: { severity: Severity }[], failOn: string, exitCode: number): string | null {
  if (exitCode === 1 || failOn === 'none' || SEVERITY_ORDER[failOn as Severity] <= SEVERITY_ORDER.high) return null;
  const n = findings.filter((f) => f.severity === 'high').length;
  if (n === 0) return null;
  return `${n} HIGH finding${n === 1 ? '' : 's'} did not fail this run (--fail-on is ${failOn}); use --fail-on high to block on ${n === 1 ? 'it' : 'them'}.`;
}

/** The process exit code for a finished scan; see the contract above. */
export function exitCodeFor(
  result: { findings: { severity: Severity }[]; incomplete?: string[] },
  failOn: string,
  allowIncomplete: boolean,
): 0 | 1 | 3 {
  if (failOn === 'none') return 0;
  const floor = SEVERITY_ORDER[failOn as Severity];
  if (result.findings.some((f) => SEVERITY_ORDER[f.severity] >= floor)) return 1;
  if ((result.incomplete ?? []).length > 0 && !allowIncomplete) return 3;
  return 0;
}

// Commander exits 1 on a bad argument, which is this tool's code for "findings":
// a typo in `--fail-on` read to CI as a report to show. Usage errors are 2.
program.exitOverride();

program.parseAsync(process.argv).catch((err) => {
  if (err instanceof CommanderError) {
    // Commander has already printed its message (or the help or version asked for).
    process.exitCode = err.exitCode === 0 ? 0 : 2;
    return;
  }
  process.stderr.write(pc.red(`cleartoship: ${err instanceof Error ? err.message : String(err)}\n`));
  process.exitCode = 2;
});
