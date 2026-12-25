import { resolve, sep } from 'node:path';
import { realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { walk, safeRead, rel } from './utils/files.js';
import { redactFindings } from './utils/redact.js';
import { takeParseFailures } from './utils/ast.js';
import { detectFramework } from './utils/detect.js';
import { SCANNERS, communityScanner } from './scanners/index.js';
import { GUARDVIBE_CVE_RULE_IDS, GUARDVIBE_RULES } from './vendor/guardvibe/index.js';
import { CTS_RULE_IDS } from './data/rule-ids.js';
import { SEVERITY_ORDER } from './types.js';
import { normaliseOwasp, llmCategory } from './utils/owasp.js';
import type { CheckSummary, Finding, ProjectContext, Severity } from './types.js';

export interface ScanOptions {
  root: string;
  paths?: string[];
  offline?: boolean;
  ignore?: string[];
  only?: string[];
  minSeverity?: Severity;
  /** Skip the vendored community ruleset, leaving only ClearToShip's own checks. */
  noCommunity?: boolean;
  /** Scan files the repository ignores too. Off by default — see `walk`. */
  noGitignore?: boolean;
  verbose?: boolean;
  onProgress?: (step: number, total: number, name: string) => void;
}

export interface FullScan {
  root: string;
  framework: string;
  fileCount: number;
  /** Paths left unscanned because the repository's own ignore rules exclude them. */
  gitIgnoredCount: number;
  /** Symlinks that pointed outside the scan root and were not followed. */
  escapingSymlinkCount: number;
  /** Files left unread because they exceed the walker's size cap. */
  oversizeCount: number;
  /** Files left unread because they look machine-generated. */
  generatedCount: number;
  /** Build and dependency directories skipped whole, by name. */
  skippedDirs: string[];
  /**
   * Files and directories the walk could not open, relative to the root. None
   * of them was checked, so any entry here also makes the run incomplete.
   */
  unreadable: string[];
  findings: Finding[];
  checks: CheckSummary[];
  warnings: string[];
  /**
   * Checks that could not finish (registry unreachable, a scanner that threw, a
   * path that was not there). Each is also in `warnings`. Any entry means the
   * result is incomplete, so the verdict is never "clear".
   */
  incomplete: string[];
  counts: Record<Severity, number>;
  durationMs: number;
}

export async function scan(options: ScanOptions): Promise<FullScan> {
  const started = Date.now();
  const root = resolve(options.root);
  const roots = options.paths?.length ? options.paths.map((p) => resolve(root, p)) : [root];

  // A path that is not there scans nothing and finds nothing, which is
  // indistinguishable from a clean result unless it is said out loud. A typo in
  // a CI invocation is exactly how a check silently stops checking.
  const missingRoots = roots.filter((r) => {
    try {
      statSync(r);
      return false;
    } catch {
      return true;
    }
  });

  // A named path is held to the same containment as a symlink met in the walk: one that
  // resolves outside the project (`paths: [vendor-config]` -> `~/.ssh`) was walked and
  // its contents quoted — in the Action, into a pull-request comment. It is not read.
  const real = (p: string) => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };
  const rootReal = real(root);
  const outsideRoots = roots.filter((r) => real(r) !== rootReal && !real(r).startsWith(rootReal.endsWith(sep) ? rootReal : rootReal + sep));
  const walked = roots
    .filter((r) => !outsideRoots.includes(r))
    .map((r) => walk(r, { respectGitignore: !options.noGitignore, projectRoot: root }));
  // A file named outright that the walk does not read (`cleartoship logo.png`) was a clean
  // run over nothing. Said, and counted as incomplete.
  const unscannedRoots = roots.filter((r) => {
    try {
      return statSync(r).isFile() && !outsideRoots.includes(r) && !walked.some((w) => w.files.includes(r));
    } catch {
      return false;
    }
  });
  const files = [...new Set(walked.flatMap((w) => w.files))];
  const gitIgnoredCount = walked.reduce((n, w) => n + w.gitIgnored, 0);
  const escapingSymlinkCount = walked.reduce((n, w) => n + w.escapingSymlinks, 0);
  const oversizeCount = walked.reduce((n, w) => n + w.oversize, 0);
  const generatedFiles = [...new Set(walked.flatMap((w) => w.generatedFiles))]
    .map((p) => rel(root, p))
    .sort();
  const skippedDirs = [...new Set(walked.flatMap((w) => w.skippedDirs))].sort();
  const unsupported = new Map<string, number>();
  for (const w of walked) for (const [kind, n] of Object.entries(w.unsupported)) unsupported.set(kind, (unsupported.get(kind) ?? 0) + n);
  const unreadable = [...new Set(walked.flatMap((w) => w.unreadable))].map((p) => rel(root, p)).sort();
  const walkWarnings = [...new Set(walked.flatMap((w) => w.warnings))];
  const framework = detectFramework(root, files);

  const ctx: ProjectContext = {
    root,
    files,
    framework,
    offline: Boolean(options.offline),
    cacheDir: process.env.CLEARTOSHIP_CACHE ?? join(homedir(), '.cache', 'cleartoship'),
    verbose: Boolean(options.verbose),
  };

  const active = SCANNERS.filter(
    (s) => s.applies(ctx) && !(options.noCommunity && s === communityScanner),
  );
  // Exactly the scanners compiled into this build. Nothing is loaded by package
  // name at run time: a scan that imports whatever module of a given name it finds
  // beside it runs a stranger's code, and the project being scanned is where that
  // module would come from.
  const activeAll = active;

  const findings: Finding[] = [];
  const checks: CheckSummary[] = [];
  const missingRootNotes = [
    ...missingRoots.map((r) => `${r} does not exist; nothing there was scanned.`),
    ...outsideRoots
      .filter((r) => !missingRoots.includes(r))
      .map((r) => `${r} resolves outside the project root, so it was NOT scanned.`),
    ...unscannedRoots.map((r) => `${r} is not a file type ClearToShip reads (or it is ignored), so it was NOT scanned.`),
  ];
  // A file the walk could not open was checked by nothing. Every scanner used
  // to meet it as a `read()` that returned null and carry on, so a `chmod 000`
  // file counted as scanned and the run was reported clear.
  const unreadableNotes =
    unreadable.length > 0
      ? [
          `${unreadable.length} path${unreadable.length === 1 ? '' : 's'} could not be read ` +
            `(permission denied?) and ${unreadable.length === 1 ? 'was' : 'were'} NOT scanned: ` +
            unreadable.slice(0, 5).join(', ') +
            (unreadable.length > 5 ? `, and ${unreadable.length - 5} more` : ''),
        ]
      : [];
  // A run that opened no file at all checked nothing: an empty directory, or a
  // project made only of file types the scan does not read, was "all checks passed".
  const nothingReadNotes =
    files.length === 0 && missingRootNotes.length === 0 && unreadableNotes.length === 0
      ? ['No file was read: there is nothing here of a type ClearToShip reads, so nothing was checked.']
      : [];
  const warnings: string[] = [...missingRootNotes, ...walkWarnings, ...unreadableNotes, ...nothingReadNotes];
  // A source file over the size cap was opened by nothing either. It used to
  // get only a passing "too large to read" line, and the run came out clear:
  // pad a file past 2 MB and whatever is in it is never looked at.
  const oversizeFiles = [...new Set(walked.flatMap((w) => w.oversizeFiles))]
    .map((p) => rel(root, p))
    .sort();
  const oversizeNotes =
    oversizeFiles.length > 0
      ? [
          `${oversizeFiles.length} file${oversizeFiles.length === 1 ? ' is' : 's are'} over the 2 MB ` +
            `read cap and ${oversizeFiles.length === 1 ? 'was' : 'were'} NOT scanned: ` +
            oversizeFiles.slice(0, 5).join(', ') +
            (oversizeFiles.length > 5 ? `, and ${oversizeFiles.length - 5} more` : ''),
        ]
      : [];
  warnings.push(...oversizeNotes);
  const incomplete: string[] = [...missingRootNotes, ...unreadableNotes, ...nothingReadNotes, ...oversizeNotes];

  takeParseFailures(files); // start from a clean slate for these files
  for (let i = 0; i < activeAll.length; i++) {
    const scanner = activeAll[i]!;
    options.onProgress?.(i + 1, activeAll.length, scanner.name);
    try {
      const result = await scanner.run(ctx);
      findings.push(...result.findings);
      warnings.push(...result.warnings);
      // Reported once as a warning and once as a reason the verdict is not clear.
      const notVerified = result.incomplete ?? [];
      // A scanner that could not finish does not get a green tick on its own line.
      checks.push(...(notVerified.length > 0 ? result.checks.map((c) => ({ ...c, incomplete: true })) : result.checks));
      warnings.push(...notVerified);
      incomplete.push(...notVerified);
    } catch (err) {
      // A scanner that threw produced no findings, which is not the same thing as
      // finding nothing.
      const reason = `${scanner.name} failed: ${err instanceof Error ? err.message : String(err)}`;
      warnings.push(reason);
      incomplete.push(reason);
    }
  }

  // Files an AST rule could not parse or walk were not checked by it. Scanners
  // are expected to say so themselves; anything they did not mention is said
  // here, once, so a null parse can never quietly read as a clean file.
  const unparsed = [...takeParseFailures(files)]
    .map(([file, reason]) => ({ file: rel(root, file), reason }))
    .filter(({ file }) => !incomplete.some((note) => note.includes(file)));
  if (unparsed.length > 0) {
    const shown = unparsed.slice(0, 5).map(({ file, reason }) => `${file} (${reason})`);
    const note =
      `${unparsed.length} file${unparsed.length === 1 ? '' : 's'} could not be parsed, so the ` +
      `AST rules did NOT check ${unparsed.length === 1 ? 'it' : 'them'}: ${shown.join('; ')}` +
      (unparsed.length > 5 ? `; and ${unparsed.length - 5} more` : '');
    warnings.push(note);
    incomplete.push(note);
  }

  // Credentials are masked once, here, for every rule: CTS030 always redacted
  // what it reported, but other rules quoted the same line whole.
  const lines = new Map<string, string[] | null>();
  const sourceLine = (file: string, line: number): string | null => {
    if (!lines.has(file)) {
      const text = safeRead(root, file);
      lines.set(file, text === null ? null : text.split('\n'));
    }
    return lines.get(file)?.[line - 1] ?? null;
  };
  const redacted = redactFindings(findings, sourceLine);

  // OSV.dev is authoritative and current; the vendored CVE-version regexes are
  // neither. Where OSV answered for a manifest, they stand down there rather than
  // report one advisory twice. Only there: standing them down run-wide once OSV
  // answered for anything hid a workspace's vulnerable pin that --offline reported.
  const osvDirs = new Set(checks.flatMap((c) => (c.label.startsWith('Known vulnerabilities') ? c.covers ?? [] : [])));
  const dirOf = (file: string) => (file.includes('/') ? file.slice(0, file.lastIndexOf('/')) : '');
  let filtered = redacted.filter((f) => !(GUARDVIBE_CVE_RULE_IDS.has(f.id) && osvDirs.has(dirOf(f.file ?? ''))));
  // A rule id no rule has: `--only CTS99` ran nothing, found nothing and exited 0 "clear".
  const known = new Set([...CTS_RULE_IDS, ...GUARDVIBE_RULES.map((r) => r.id), ...redacted.map((f) => f.id)].map((id) => id.toUpperCase()));
  const unknownIds = (ids?: string[]) => (ids ?? []).filter((id) => !known.has(id.toUpperCase()));
  if (unknownIds(options.only).length > 0) {
    incomplete.push(`--only names ${unknownIds(options.only).join(', ')}, which no rule here has, so nothing was checked for it.`);
  }
  if (unknownIds(options.ignore).length > 0) warnings.push(`--ignore names ${unknownIds(options.ignore).join(', ')}, which no rule here has.`);
  if (options.ignore?.length) {
    const ignored = new Set(options.ignore.map((s) => s.toUpperCase()));
    filtered = filtered.filter((f) => !ignored.has(f.id.toUpperCase()));
  }
  if (options.only?.length) {
    const only = new Set(options.only.map((s) => s.toUpperCase()));
    filtered = filtered.filter((f) => only.has(f.id.toUpperCase()));
  }
  // `--min-severity` hides findings from the report; it does not make them go away. The
  // counts, and so the verdict and the badge, are the whole run's: `--min-severity critical`
  // used to report "clear" over a run with highs in it.
  const counted = filtered;
  if (options.minSeverity) {
    const floor = SEVERITY_ORDER[options.minSeverity];
    filtered = filtered.filter((f) => SEVERITY_ORDER[f.severity] >= floor);
    const hidden = counted.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.high && SEVERITY_ORDER[f.severity] < floor);
    if (hidden.length > 0) {
      warnings.push(
        `${hidden.length} high finding${hidden.length === 1 ? ' is' : 's are'} hidden by --min-severity ${options.minSeverity} ` +
          'and still count toward the verdict.',
      );
    }
  }

  // One taxonomy on the way out, and a second label for the findings that are
  // about an LLM or an agent rather than a web app. Both are applied here, so
  // every scanner's output is consistent without each one having to know.
  filtered = filtered.map((f) => {
    const canonical = normaliseOwasp(f.owasp);
    const llm = llmCategory(`${f.title} ${f.detail}`);
    if (!canonical && !llm) return f;
    return {
      ...f,
      owasp: canonical ?? f.owasp,
      meta: {
        ...f.meta,
        ...(canonical && canonical !== f.owasp ? { owaspUpstream: f.owasp } : {}),
        ...(llm ? { llm } : {}),
      },
    };
  });

  filtered.sort((a, b) => {
    const bySeverity = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (bySeverity !== 0) return bySeverity;
    const byFile = (a.file ?? '').localeCompare(b.file ?? '');
    if (byFile !== 0) return byFile;
    return (a.line ?? 0) - (b.line ?? 0);
  });

  if (gitIgnoredCount > 0) {
    checks.push({
      label: `Ignored paths skipped (${gitIgnoredCount} ${gitIgnoredCount === 1 ? 'entry' : 'entries'})`,
      passed: true,
      note:
        'excluded by your own .gitignore, and a skipped directory takes its whole ' +
        'subtree with it. They are not part of the project and never reach a CI ' +
        'checkout. Use --no-gitignore to scan them anyway.',
    });
  }

  if (skippedDirs.length > 0) {
    checks.push({
      label: `Build and dependency directories skipped (${skippedDirs.join(', ')})`,
      passed: true,
      note:
        'dependency trees and build output, regenerated from source rather than written ' +
        'by hand. Nothing in them was read, so nothing in them was checked.',
    });
  }

  if (unsupported.size > 0) {
    const kinds = [...unsupported].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]));
    const total = kinds.reduce((n, [, c]) => n + c, 0);
    checks.push({
      label: `Files of types not read (${total})`,
      passed: true,
      note:
        kinds.slice(0, 8).map(([kind, c]) => `${kind} ×${c}`).join(', ') +
        (kinds.length > 8 ? `, and ${kinds.length - 8} more types` : '') +
        '. ClearToShip does not read these file types, so nothing in them was checked.',
    });
  }

  if (oversizeCount > 0) {
    checks.push({
      label: `Files too large to read (${oversizeCount})`,
      passed: true,
      note:
        'over the 2 MB cap, which is bundles and generated data rather than source. ' +
        'They produced no findings because they were never opened — not because they are clean.',
    });
  }

  // Generated files are skipped on purpose — a Prisma client ships its own
  // credentials and its own `queryRawUnsafe` calls — but the skip was silent,
  // and silence is indistinguishable from a clean read. `admin.gen.ts` and
  // `src/generated/client/admin.ts`, byte-identical to a file reported critical
  // beside them, were left out of a 🟢 report that named neither.
  if (generatedFiles.length > 0) {
    checks.push({
      label: `Generated files skipped (${generatedFiles.length})`,
      passed: true,
      note:
        'machine-generated code (a codegen path or a generated-file banner), which is ' +
        'regenerated from source rather than written by hand: ' +
        generatedFiles.slice(0, 5).join(', ') +
        (generatedFiles.length > 5 ? `, and ${generatedFiles.length - 5} more` : '') +
        '. Nothing in them was read, so nothing in them was checked.',
    });
  }

  if (escapingSymlinkCount > 0) {
    checks.push({
      label: `Symlinks leaving the scan root not followed (${escapingSymlinkCount})`,
      passed: true,
      note:
        'they point outside the directory you asked about, so their contents are not ' +
        'this project and are never read or quoted in this report',
    });
  }

  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of counted) counts[f.severity]++;

  return {
    root,
    framework: framework.describe(),
    fileCount: files.length,
    gitIgnoredCount,
    escapingSymlinkCount,
    oversizeCount,
    generatedCount: generatedFiles.length,
    skippedDirs,
    unreadable,
    findings: filtered,
    checks,
    warnings,
    incomplete,
    counts,
    durationMs: Date.now() - started,
  };
}
