/**
 * Route Handlers whose function is defined in another module (2026-12-23).
 *
 * `export { POST } from '@/lib/handlers'`, `export const POST = deleteUser` with
 * `deleteUser` imported, and `export const POST = withRateLimit(deleteUser)`
 * were not analysed at all: the export scan only resolved functions declared in
 * the route file itself. The route then read "no Route Handlers found", passed —
 * a scanner reporting clean on code it never read. These helpers find such
 * exports and the function they name, so the handler is analysed in the file it
 * is written in, under the route's path and method. What cannot be followed
 * (`export *`, a package, a second re-export) is reported as incomplete.
 *
 * Plain AST nodes, no Babel paths: the caller maps a name back to its path.
 */
import type { Finding } from '../types.js';

export interface ForeignHandler {
  method: string;
  /** The import specifier, as written in the route file. */
  spec: string;
  /** The name it is exported under there; `default` for a default export. */
  imported: string;
  /** Calls wrapping it in the route file, outermost first. */
  wrappers: string[];
  line: number;
}

const unwrapTs = (n: any): any =>
  n && /^(TSAsExpression|TSSatisfiesExpression|TSNonNullExpression|ParenthesizedExpression|TypeCastExpression)$/.test(n.type)
    ? unwrapTs(n.expression)
    : n;

/** Exports of a route file that name an HTTP method and a function imported from elsewhere. */
export function foreignHandlers(
  program: any,
  isMethod: (name: string) => boolean,
  calleeName: (callee: any) => string,
): { found: ForeignHandler[]; unfollowed: string[] } {
  const imports = new Map<string, { spec: string; imported: string }>();
  for (const st of program.body as any[]) {
    if (st.type !== 'ImportDeclaration' || st.importKind === 'type') continue;
    for (const s of st.specifiers ?? []) {
      const imported =
        s.type === 'ImportDefaultSpecifier' ? 'default' : s.type === 'ImportSpecifier' ? (s.imported?.name ?? s.imported?.value) : null;
      if (imported) imports.set(s.local.name, { spec: st.source.value, imported });
    }
  }
  /** An imported function an expression stands for, and the calls around it. */
  const viaImport = (n: any, depth = 0): { spec: string; imported: string; wrappers: string[] } | null => {
    const e = unwrapTs(n);
    if (!e || depth > 4) return null;
    if (e.type === 'Identifier') {
      const i = imports.get(e.name);
      return i ? { ...i, wrappers: [] } : null;
    }
    if (e.type === 'CallExpression' || e.type === 'OptionalCallExpression') {
      for (const arg of e.arguments ?? []) {
        const inner = viaImport(arg, depth + 1);
        if (inner) return { ...inner, wrappers: [calleeName(e.callee), ...inner.wrappers] };
      }
    }
    return null;
  };

  const found: ForeignHandler[] = [];
  const unfollowed: string[] = [];
  for (const st of program.body as any[]) {
    const line = st.loc?.start.line ?? 1;
    if (st.type === 'ExportAllDeclaration' && st.exportKind !== 'type') {
      unfollowed.push(`\`export * from '${st.source.value}'\``);
      continue;
    }
    if (st.type !== 'ExportNamedDeclaration' || st.exportKind === 'type') continue;
    if (st.source) {
      for (const s of st.specifiers ?? []) {
        const exported = s.exported?.name ?? s.exported?.value;
        if (s.type === 'ExportSpecifier' && isMethod(exported)) {
          found.push({ method: exported, spec: st.source.value, imported: s.local?.name ?? s.local?.value, wrappers: [], line });
        }
      }
    } else if (!st.declaration) {
      for (const s of st.specifiers ?? []) {
        const exported = s.exported?.name ?? s.exported?.value;
        const i = imports.get(s.local?.name);
        if (i && isMethod(exported)) found.push({ method: exported, ...i, wrappers: [], line });
      }
    } else if (st.declaration.type === 'VariableDeclaration') {
      for (const d of st.declaration.declarations) {
        if (d.id?.type === 'ObjectPattern' && d.id.properties.some((p: any) => isMethod(p.value?.name ?? p.key?.name))) {
          unfollowed.push('a destructured `export const { … }`');
          continue;
        }
        if (d.id?.type !== 'Identifier' || !isMethod(d.id.name)) continue;
        const v = viaImport(d.init);
        if (v) found.push({ method: d.id.name, ...v, line });
      }
    }
  }
  return { found, unfollowed };
}

/**
 * The top-level name a module's export `name` is bound to, or where it is
 * re-exported from. `default` maps to `default`: the caller resolves the
 * default-export declaration itself.
 */
export function exportedBinding(program: any, name: string): { local: string } | { from: string } | null {
  if (name === 'default') {
    return (program.body as any[]).some((st) => st.type === 'ExportDefaultDeclaration') ? { local: 'default' } : null;
  }
  for (const st of program.body as any[]) {
    if (st.type === 'ExportAllDeclaration') continue;
    if (st.type !== 'ExportNamedDeclaration') continue;
    const d = st.declaration;
    if (d?.type === 'FunctionDeclaration' && d.id?.name === name) return { local: name };
    if (d?.type === 'VariableDeclaration' && d.declarations.some((x: any) => x.id?.type === 'Identifier' && x.id.name === name)) {
      return { local: name };
    }
    for (const s of st.specifiers ?? []) {
      if ((s.exported?.name ?? s.exported?.value) !== name) continue;
      return st.source ? { from: st.source.value } : { local: s.local?.name };
    }
  }
  return null;
}

/** The authorization check rows, once every file has been analysed. Moved out of server-actions.ts. */
export function authorizationChecks(
  findings: Finding[],
  nameOnly: Map<string, string[]>,
  actionCount: number,
  routeCount: number,
): { checks: { label: string; passed: boolean; note?: string }[]; warnings: string[] } {
  // A wrapper credited on its name alone is a guess, not a verified check. Not a finding —
  // most are fine, and a finding per handler would bury the real ones — but the scan
  // must not present it as verified either, so it is said, with the handlers it covers.
  const warnings: string[] = [];
  let nameOnlyCount = 0;
  for (const [wrapper, handlers] of nameOnly) {
    nameOnlyCount += handlers.length;
    warnings.push(
      `${handlers.length} Server Action / Route Handler${handlers.length === 1 ? ' was' : 's were'} counted as ` +
        `authenticated because ${wrapper} is named like an auth wrapper; its source was not read, so that is ` +
        `unverified (${handlers.slice(0, 3).join(', ')}${handlers.length > 3 ? ', …' : ''})`,
    );
  }
  const note = nameOnlyCount ? { note: `${nameOnlyCount} credited to a wrapper by name only, unverified` } : {};
  const checks: { label: string; passed: boolean; note?: string }[] = [];
  if (actionCount > 0) {
    checks.push({
      label: `Server Action authorization (${actionCount} action${actionCount === 1 ? '' : 's'} analysed)`,
      passed: !findings.some((f) => f.id === 'CTS001' || f.id === 'CTS003'),
      ...note,
    });
  }
  if (routeCount > 0) {
    checks.push({
      label: `Route Handler authorization (${routeCount} handler${routeCount === 1 ? '' : 's'} analysed)`,
      passed: !findings.some((f) => f.id === 'CTS001' && f.meta?.kind === 'Route Handler'),
      ...note,
    });
  }
  if (actionCount === 0 && routeCount === 0) {
    checks.push({ label: 'Server Action authorization', passed: true, note: 'no Server Actions or Route Handlers found' });
  }
  return { checks, warnings };
}
