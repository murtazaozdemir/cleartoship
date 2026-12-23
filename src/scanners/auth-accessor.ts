/**
 * `const auth = getAuth(); await auth.deleteUser(uid)` is the same admin-SDK accessor as
 * `getAuth().deleteUser(uid)`, only with the result named first. The chained form was
 * already judged an accessor (`isAccessorOnly`); the named form credited `getAuth()` as the
 * caller's authentication and let an unauthenticated user deletion pass.
 *
 * Given the path of a call, this returns the method made on its result when the result is
 * bound to a `const`/`let` that is never reassigned and every use of which is a method
 * call — `auth.deleteUser(…)`, or a member then a call, `client.users.deleteUser(…)`.
 * Any other use (`if (!session)`, `session.user.id`, passing it on) returns null, so the
 * call is judged as a check, as before.
 */
export function boundAccessorMethod(p: any): string | null {
  let cur = p;
  while (cur.parentPath && /^(AwaitExpression|TSNonNullExpression|ParenthesizedExpression)$/.test(cur.parentPath.node.type)) {
    cur = cur.parentPath;
  }
  const decl = cur.parentPath?.node;
  if (decl?.type !== 'VariableDeclarator' || decl.init !== cur.node || decl.id?.type !== 'Identifier') return null;
  const binding = cur.parentPath.scope?.getBinding?.(decl.id.name);
  if (!binding || (binding.constantViolations ?? []).length > 0) return null;
  const refs: any[] = binding.referencePaths ?? [];
  if (refs.length === 0) return null;
  let first: string | null = null;
  for (const ref of refs) {
    let up = ref;
    while (
      up.parentPath &&
      (up.parentPath.node.type === 'MemberExpression' || up.parentPath.node.type === 'OptionalMemberExpression') &&
      up.parentPath.node.object === up.node
    ) {
      up = up.parentPath;
    }
    const call = up.parentPath?.node;
    if (up === ref || (call?.type !== 'CallExpression' && call?.type !== 'OptionalCallExpression') || call.callee !== up.node) {
      return null;
    }
    const name = up.node.property?.name ?? '*';
    first ??= name;
    // `const p = getUser(); p.then(…)` is still the auth call.
    if (name === 'then' || name === 'catch' || name === 'finally') return name;
  }
  return first;
}
