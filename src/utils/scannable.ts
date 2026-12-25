/**
 * Which files the walk reads. Split out of `files.ts` on 2026-12-25, when the
 * files it does not read started being counted.
 */

const SCAN_EXTS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.sql',
  '.json', '.txt', '.toml', '.env', '.yaml', '.yml',
  // A static page is shipped source like any other: a `public/index.html` with
  // a Supabase service-role key in an inline `<script>` was read by nothing and
  // counted nowhere, and this project's own landing pages were in the
  // self-scan's argument list while no HTML file was ever opened.
  '.html', '.htm',
  // Single-file components are where a Svelte, Vue or Astro app keeps most of
  // its code — and none of them was read at all: a `sk_live_` key that was a
  // critical in the `.ts` file beside them produced nothing in any of the
  // three. SKIP_DIRS already names `.svelte-kit` and `.nuxt`, so these users
  // were always expected; their source files were not.
  '.svelte', '.vue', '.astro',
  // Prose files matter: AI agents copy `npm install <hallucination>` out of
  // READMEs and agent instruction files long before it reaches a manifest.
  '.md', '.mdc', '.mdx',
  // Reachable by the vendored community ruleset, which covers more ecosystems
  // than the AST scanners do.
  '.py', '.go', '.sh', '.bash', '.tf', '.tfvars', '.rb', '.php', '.pem', '.p8', // not .key: Keynote's zip
  // Read as text, for the credential patterns: no rule here understands Java or
  // XML, but a key is a key in any syntax, and `application.properties` is where
  // a Spring app keeps its database password. Until 2026-12-25 a project made of
  // these was "all checks passed, 0 files".
  '.java', '.kt', '.gradle', '.properties', '.ini', '.cfg', '.conf', '.xml',
]);

/** Extensionless files worth reading. */
const NAMED_FILES = new Set([
  'Dockerfile', 'Makefile', 'Procfile', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519',
  // Firebase security rules: the two vendored rules that read them (VG750,
  // VG753 — `allow read, write: if true`) could never match, because nothing
  // read a `.rules` file and `languagesFor` never answered `firestore`.
  'firestore.rules', 'storage.rules', 'database.rules.json',
]);

/** Instruction files read by coding agents. No extension, but high signal. */
export const AGENT_FILES = new Set([
  '.cursorrules', '.windsurfrules', '.clinerules', '.aiderrules', '.goosehints',
]);

/** The extension as the lists above spell it: `.TS` is TypeScript on any filesystem. */
export function extOf(entry: string): string {
  const dot = entry.lastIndexOf('.');
  return dot === -1 ? '' : entry.slice(dot).toLowerCase();
}

/** Whether a file of this name is read. .env, .env.local, requirements.txt and friends have no useful extension. */
export function isScannable(entry: string): boolean {
  return (
    SCAN_EXTS.has(extOf(entry)) ||
    AGENT_FILES.has(entry) ||
    NAMED_FILES.has(entry) ||
    entry.startsWith('Dockerfile') ||
    entry.startsWith('.env') ||
    entry === 'requirements.txt'
  );
}
