/**
 * Database writes that `MUTATION_CALLS`' plain verb list in server-actions.ts
 * cannot recognise by their last segment alone (2026-12-23). Each read as no
 * write at all, so an unauthenticated Server Action doing one was reported
 * clean: Mongoose's `findByIdAnd*`, the Firebase v9 functions, Prisma's raw
 * executes, and two verbs that are only writes in a particular chain —
 * Firestore's `.doc(id).set(…)` and knex's `.where(…).del()`. `set` and `del`
 * alone stay unrecognised on purpose: `map.set`, `params.set`, `redis.del`.
 */
const WRITE_TAILS = new Set([
  'findByIdAndUpdate', 'findByIdAndDelete', 'findByIdAndRemove', 'findOneAndReplace', 'findOneAndRemove',
  'setDoc', 'updateDoc', 'deleteDoc', 'addDoc',
  '$executeRaw', '$executeRawUnsafe',
]);

/** `tail` is the callee's last segment, `full` the dotted chain `calleeName` gives. */
export function isChainedWrite(tail: string, full: string): boolean {
  if (WRITE_TAILS.has(tail)) return true;
  // Segment tests, not `(\w+\.)*set$`: that shape backtracks, and this tool reports it.
  const earlier = full.split('.').slice(0, -1);
  if (tail === 'set') return earlier.some((s) => /^(collection|doc|ref|child)$/.test(s));
  if (tail === 'del') return earlier.some((s) => /^(knex|where\w*|from|table)$/.test(s));
  return false;
}

/** A tagged template that runs SQL: `sql\`…\``, and Prisma's `$executeRaw\`…\`` / `$queryRaw\`…\``. */
export const SQL_TAG = /(^|\.)(sql|\$executeRaw|\$queryRaw)$/;
/** Tags that always write, whatever the text says. */
export const WRITE_TAG = /(^|\.)\$executeRaw$/;

/**
 * The arguments of a write call that carry the data written, for CTS002's
 * "the caller's payload reaches the columns" test. Every argument used to be
 * read as written data, so `findByIdAndDelete(id)` — an id, deleting — looked
 * like the caller's object written whole. The old verbs only ever took an
 * object, where the payload keys decide; these take an id or a reference first.
 */
export function writtenArgs<T>(tail: string, args: T[]): T[] {
  if (/^(findByIdAndDelete|findByIdAndRemove|findOneAndRemove|deleteDoc|del|\$executeRaw(Unsafe)?)$/.test(tail)) return [];
  if (/^(findByIdAndUpdate|findOneAndReplace|setDoc|updateDoc|addDoc)$/.test(tail)) return args.slice(1);
  return args;
}
