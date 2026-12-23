/**
 * The triage method an agent follows after a scan, served by `triage_guide`
 * and the `triage` prompt. It is the method this project's own calibration
 * work settled on: every removal of a false positive here was decided by
 * reading the code a finding was about, never by moving a threshold, and the
 * same discipline is what makes a scan of somebody else's app worth acting on.
 *
 * Written for a model reading it cold, in any project. It names no rule
 * behaviour that could drift from the code — the finding's own `detail` and
 * `fix` are the authority on what a rule means.
 */
export const TRIAGE_GUIDE = `# Triaging ClearToShip findings

A finding is a claim about a line of code, made by a static rule that cannot run the app. Your job is to decide whether the claim is true *here*, then act on the true ones. Do this before changing anything.

## 1. Read the verdict first
- \`hold\` — at least one critical finding. \`conditional\` — high findings, or the run is **incomplete**. \`clear\` — every check completed and nothing critical or high; medium and low findings can still be there and still need reading.
- If \`incomplete\` is non-empty, the run is **not a pass**, whatever the counts say: a check that could not run found nothing because it did not look. Say which checks did not complete and why (offline, registry unreachable, a file that did not parse) and, where you can, re-run with that fixed.
- Read \`checks\`: a check marked skipped (for instance the registry checks under \`offline\`) did not run, and a clear verdict says nothing about it.
- Look at \`coverage\` too. Files skipped as gitignored, oversize, generated or unreadable were not checked. A secret in a gitignored-but-tracked file is still a finding; a whole source directory under \`skippedDirs\` is worth a sentence.

## 2. Verify every finding by reading the code
For each finding at medium or above (and every critical — never sample criticals):
1. Open the file at the line. Read the whole function, plus whatever it calls for the decision the rule makes (the auth helper, the wrapper, the query builder, the later migration that redefines the function).
2. Decide one of:
   - **real** — the problem exists and is reachable. Say how (who can call it, with what).
   - **false positive** — the rule is wrong about this code. Say exactly what it missed (e.g. "auth is enforced in \`withAuth()\` at lib/auth.ts:12, which the rule did not read").
   - **by design** — the behaviour is real but intended (a public sign-up route, a public read-only table). Say what makes it safe.
   - **unsure** — you cannot tell without running it. Say what would settle it.
3. Note the severity as reported and whether the finding's own text says it was already demoted (e.g. "demoted: test file"). A demoted finding is not an unfixed one — do not report it as if it were.

Write the result as a table: rule id, file:line, severity, verdict, one-line reason. That table is the deliverable; a summary like "mostly false positives" is not.

## 3. Fix the real ones properly
- Fix the cause, not the symptom: add the missing authorization check, parameterise the query, enable RLS and write the policy, move the key server-side and **rotate it** (a leaked key stays leaked after the line is deleted, and a committed one stays in git history).
- Re-run \`scan\` afterwards and confirm the finding is gone *because the code changed*, and that nothing new appeared.
- Never make a finding disappear by hiding it: no suppression comment, \`ignore\` entry, renamed file or moved directory to dodge a rule unless the finding is genuinely false or by design — and then the suppression carries the reason in words.

## 4. Report false positives so the rule gets better
A false positive is a defect in the scanner, worth reporting at https://github.com/murtazaozdemir/cleartoship/issues with:
- the rule id, the severity reported, and the smallest code that reproduces it (a few lines, invented names — **never paste private code, paths, keys or the app's name**);
- what the rule missed, and one variant of the code that *should* still fire, so a fix cannot be made by just loosening the rule.

## 5. Report honestly
- Give the numbers: findings checked, how many real / false / by design / unsure.
- If the run was incomplete, say so in the first line.
- A scan that finds nothing is a statement about what these rules can see, not proof the app is safe. Authorization logic that spans services, business-logic flaws and anything decided at runtime are outside what static rules can judge.
`;
