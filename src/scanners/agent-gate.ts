/**
 * Anything that puts a person between the model's decision and the effect —
 * a confirmation step, a permission check, a dry run. Its presence is taken as
 * the gate; judging whether the gate is *correct* is not something a static
 * read can do, and claiming otherwise would be the kind of coverage theatre
 * this project avoids.
 *
 * Matched against identifiers and property keys only, never string values. A
 * tool whose `description` says "review this before approving" has written
 * prose, not a gate, and must not be able to talk the rule out of firing.
 */
const APPROVAL_GATE =
  /(confirm|approv|consent|agree|acknowledg|human|operator|reviewer|dry[_-]?run|checkpermission|haspermission|require(admin|user|owner|human)|assertowner|authoriz|authoris|verifyowner|pending)/i;

/**
 * Where a matching name is not a person in the loop (self-audit 2026-12-23, item 31):
 * - the tool's input schema — `confirm: z.boolean()` is a field the *model* fills in, so a
 *   model that has decided to delete also decides it confirmed;
 * - the execute function's own parameters and reads off them (`args.confirm`,
 *   `({ confirmed }) =>`), for the same reason;
 * - `headers` — an `Authorization` header is the tool's credential to the API, which is
 *   what lets it take the action, not a check on whether it should.
 */
const SCHEMA_KEYS = /^(parameters|inputSchema|input_schema|schema|argsSchema|args_schema|headers)$/;

function paramNames(fn: any, out: Set<string>): void {
  const add = (p: any): void => {
    if (!p) return;
    if (p.type === 'Identifier') out.add(p.name);
    else if (p.type === 'AssignmentPattern') add(p.left);
    else if (p.type === 'RestElement') add(p.argument);
    else if (p.type === 'ObjectPattern') for (const prop of p.properties ?? []) add(prop.value ?? prop.argument);
    else if (p.type === 'ArrayPattern') for (const el of p.elements ?? []) add(el);
    else if (p.type === 'TSParameterProperty') add(p.parameter);
  };
  for (const p of fn.params ?? []) add(p);
}

const isFunction = (n: any) =>
  n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression' || n.type === 'FunctionDeclaration' || n.type === 'ObjectMethod';

/** Is there anything here that puts a person in front of the effect? */
export function hasApprovalGate(scope: any): boolean {
  // The names the model fills in: every parameter of a function inside the tool.
  const filled = new Set<string>();
  const collect = (n: any, depth: number): void => {
    if (!n || typeof n !== 'object' || depth > 20) return;
    if (Array.isArray(n)) {
      for (const child of n) collect(child, depth + 1);
      return;
    }
    if (typeof n.type !== 'string') return;
    if (isFunction(n)) paramNames(n, filled);
    for (const key of Object.keys(n)) {
      if (key === 'loc' || key === 'leadingComments' || key === 'trailingComments') continue;
      collect(n[key], depth + 1);
    }
  };
  collect(scope, 0);

  let found = false;
  const seen = new Set<any>();
  const walk = (n: any, depth: number): void => {
    if (found || !n || typeof n !== 'object' || depth > 20 || seen.has(n)) return;
    seen.add(n);
    if (Array.isArray(n)) {
      for (const child of n) walk(child, depth + 1);
      return;
    }
    if (typeof n.type !== 'string') return;
    if (n.type === 'Identifier') {
      if (APPROVAL_GATE.test(n.name) && !filled.has(n.name)) found = true;
      return;
    }
    // `args.confirm`: a read off what the model passed in.
    if ((n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') && !n.computed) {
      let root = n.object;
      while (root && (root.type === 'MemberExpression' || root.type === 'OptionalMemberExpression')) root = root.object;
      if (root?.type === 'Identifier' && filled.has(root.name)) return;
      walk(n.object, depth + 1);
      return;
    }
    if (isFunction(n)) {
      walk(n.body, depth + 1);
      return;
    }
    if ((n.type === 'ObjectProperty' || n.type === 'ObjectMethod') && n.key) {
      const key = n.key.name ?? n.key.value;
      if (typeof key === 'string' && SCHEMA_KEYS.test(key)) return;
      if (typeof key === 'string' && APPROVAL_GATE.test(key)) {
        found = true;
        return;
      }
    }
    for (const key of Object.keys(n)) {
      if (key === 'loc' || key === 'start' || key === 'end' || key === 'range' || key === 'extra') continue;
      if (key === 'leadingComments' || key === 'trailingComments' || key === 'comments') continue;
      walk((n as any)[key], depth + 1);
    }
  };
  walk(scope, 0);
  return found;
}
