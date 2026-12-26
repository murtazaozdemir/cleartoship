# ClearToShip — roadmap

Public backlog. Working notes, positioning and anything about other projects
live in `NOTES.private.md`, which is gitignored and stays on my machine.

_Current release: **v0.13.13** — linear-time matching for the vendored rules, one
RLS schema per project, CTS014 per command, auth wrappers judged by behaviour.
**v0.13.12** fixed a sticky-PR-comment regression in
0.13.11's Action (a new comment on every run). **v0.13.11** shipped the
2026-09-23 audit: incomplete scans exit 3, tracked files can no longer be hidden
by `.gitignore`, and it is the first release with build-provenance attestations,
which the Action verifies before it runs a downloaded bundle.
[The Action is on the GitHub Marketplace](https://github.com/marketplace/actions/cleartoship)
(since 2026-09-22), under Security / Code Scanning Ready. Every check is in the one free download,
including the RLS, Server Actions and LLM/agent suites, as of v0.13.9.
(They were split into a private package for v0.13.6–0.13.8, which left them in no
downloadable build; v0.13.8 also closed a hole where a scan would run a package of
that name found beside it.) v0.13.6's own release run is red — it ran the old
workflow, which still tried npm, and a re-run uses the workflow as it was at the
tag. The release itself is fine.
Install from
[cleartoship.app](https://cleartoship.app/cleartoship.mjs)
(`curl -fsSL https://cleartoship.app/cleartoship.mjs -o cleartoship.mjs && node cleartoship.mjs`);
the same file is on [the GitHub release](https://github.com/murtazaozdemir/cleartoship/releases/latest).
**Not distributed through npm, by decision (2026-09-21):** the maintainer can no
longer use npmjs.com. The package was unpublished on 2026-09-03 and the name is
unclaimed, so anything on the registry under it is **not from this project**:
the docs say so, and the Action and CI no longer run or recommend it.
`release.yml` has no npm publish steps any more (removed 2026-09-21); the
`NPM_TOKEN` secret it used is dead and can be deleted from the repository.
`release.yml` verifies that the release carries a bundle that runs and reports
its version, and `deploy-site.yml` serves that build from the domain and compares
its hash with the release asset after every deploy._
_v0.13.0 and earlier published **unsigned** — npm's registry refuses provenance
from a private source repo. The repository is public now, and `release.yml`
reads its visibility, so 0.13.1 is the first release signed with provenance._

## Where this stands

Twenty-one releases, 0.8.0 → 0.13.10. The calibration work is the point of the project
so far: across a five-repo corpus the tool went from 2,290 findings to a few
hundred, and from 157 criticals to a handful — **every removal verified by
reading the code it was about**, never by adjusting a threshold. Reports that
name a real problem are worth more than reports that cover a table.

0.13.0 added the three agent rules (CTS083/084/085) and made the LLM/agent
surface the headline rather than the fifth section. 0.13.1 was the first signed
release. 0.13.2 raised the Node floor onto Babel 8.

**0.13.3 is the first release fixed by code I did not write.** Scanning
vercel/ai-chatbot, modelcontextprotocol/servers and assistant-ui turned up two
real defects in one afternoon that six repositories of my own never showed: paths
were reported relative to the shell's cwd rather than the scanned repo, and
CTS083 matched `clients.delete(id)` on an in-memory `Set` because the root
pattern accepted a prefix instead of a whole segment. Both were exactly the kind
of thing dogfooding structurally cannot find — my repos all sit beside this one,
and I would never have written `clients` for a Set.

**0.13.5 is a full self-audit, and the self-scan is why most of it was found.**
Ten defects, every one reproduced before it was fixed and covered by a test
after. Three of them fired on other people's correct code — a repository with a
`site/` directory had that whole subtree reported clean without a file being
opened; a library whose README says `npm install <its own name>` before the
first publish got a *critical* hallucinated-dependency finding; and `/.env` or
`.env.local` in a `.gitignore` were both reported as failing to cover the file
sitting next to them, because CTS032 compared the text against five literal
strings instead of asking the matcher this repo already ships. A fourth was
quieter and worse: OSV publishes `severity[].score` as a CVSS *vector*, so
`Number()` returned `NaN` on every GitHub-sourced advisory and a 9.8 and a 5.3
were both reported `high` — the "by CVSS" column was not what happened.

The pattern worth keeping: the CI self-scan read `src` and nothing else, so the
README, the manifests, the shipped Action and the landing page were never
scanned by the tool that scans them for everyone else. Pointing it at all of
them found a credential-shaped literal in a comment written the same afternoon.

**0.13.9 re-ran the calibration on a fresh, seeded sample of 155 public repos**
(the prior corpus was lost when the machine crashed mid-session; nothing
committed was lost, only the scratch data). Hardcoded credentials (CTS030):
of 96 critical PostgreSQL connection-string findings, 63 were a default
password on localhost and 18 were templates — only 5, across 2 repos, were a
real password to a remote host; 222 → 51 findings. CTS001 (missing auth on a
Server Action or route handler that writes) got the same treatment: one
finding read per repo, 60 of 77 wrong. Fixed at the cause — a helper that
provably does nothing outside the process (new `src/scanners/effects.ts`),
signature and credential-header checks recognised more widely, an
authorization helper credited when its result gates the write before it
happens. **Verified by reading what the fix removed, not just what it kept**:
of 60 sampled removals, 2 were real bugs the first version of the fix had
hidden along with the noise (a caller-set `x-actor-role` header read as
authorization; an approval flag read from a row the caller's own request body
selected) — both restored, both have regression tests now. 732 → 603
findings on the full corpus, all 17 confirmed real findings still reported.
Also found and fixed in the same pass: the three registry/OSV-dependent
tests had been silently skipping on every run, local and in CI, since at
least 73abec9 — the probe that decides `online` sat below other tests in the
file and starved on the event loop before its own timeout fired.

**0.13.10 is the first release found by dogfooding a sibling project.**
Scanning `app A` (live on the Shopify App Store) with the newly
calibrated tool, then verifying its maintainer's fixes actually landed,
turned up two more scanner bugs that the 155-repo corpus never surfaced: a
`cleartoship-ignore` comment that silently didn't apply because a real
statement sat between it and the line it was suppressing, and a regex false
positive in the vendored "JWT algorithm none" rule (VG105) — it matched a
function's own declaration as a call when a helper shared the wrapped
function's name, and separately backtracked across nested parens in a
`jwt.verify` call's secret argument and missed the real options object.
Fixed with a `MATCH_GUARDS` entry rather than touching the vendored file,
verified against both the fixed code and the actual pre-fix vulnerable
version pulled from that repo's own git history. Also listed [the Action on
the GitHub Marketplace](https://github.com/marketplace/actions/cleartoship)
this release — the Developer Agreement acceptance was the last blocker, and
`action.yml`'s description turned out to be 83 characters over the
Marketplace's limit. The first attempted fix broke `action.yml` outright (an
unquoted colon reads as a YAML mapping key); the `Action integration test`
workflow caught it within a minute, before it reached a tag.

**The 2026-09-23 full audit (shipped as 0.13.11) found the
worst failure class this project exists to prevent — "clear" on code it never
read — in eight separate places, in this tool itself.** A committed `.gitignore`
could hide a tracked file (a PR adds `app/backdoor.ts` to `.gitignore` and the
scan is 🟢, exit 0); a `test/fixtures/x/package.json` named `minimist` switched
off the CVE and registry checks for the root's real `minimist@1.2.0`; a 40 KB
`a.b.b.b…` chain overflowed the stack and killed three whole scanners, taking a
real CTS001 in another file with it, and still exited 0; `.ts` files were
parsed with JSX on, so a `<string>x` cast made the file unparsed and the run
clear; unreadable files, files over the 2 MB cap and files the community ruleset
thought too big (400 KB–2 MB) were all silently skipped. Now every one of those
is `incomplete`, and **an incomplete run exits 3** unless `--allow-incomplete`
is passed; the Action fails on it by default. `.git/index` is parsed (v2–v4, no
child process) so a tracked file is always scanned. Detection gaps found in the
same pass and fixed: Pages Router API routes, `export { fn }` / `export default
fn` / `cache(async …)` / NextAuth `export { handler as POST }` were never
analysed; an auth call counted wherever it sat — after the write, in a
`NODE_ENV === 'test'` branch, in a closure never called, or as `if (session)
return`; Supabase's own default policy name "Enable read access **for all**
users" was parsed as `FOR ALL` (critical false positive) and a name containing
" to " swallowed the role list (missed critical); FORCE was read as ENABLE;
restrictive policies were judged as grants. The untrusted-input side: CTS031 and
vendored rules printed full secrets beside CTS030's redacted copy (now one
redaction pass over every finding); filenames and install scripts could inject
links, images and @-mentions into the PR comment and ANSI into the terminal;
lockfiles and `.gitignore` were read through symlinks (a `.gitignore ->
/dev/zero` ate 2 GB in two seconds); VG678 went 8 KB → 8.5 s (bounded override,
now 8 ms, same match positions on ~1.5M checked); a hostile `.gitignore` glob
spun past two minutes (linear matcher, 0 differences from the old one over 200k
fuzzed cases). Supply chain: releases now carry build-provenance attestations
from a publish job that never runs `npm ci`, the Action verifies the bundle's
attestation and version before running it, every action is SHA-pinned, and the
Cloudflare token no longer sits in the env of `npm ci`. And the landing page had
said `@v0.8.0` since 0.8.0 — the version-pin check only read the README; it now
reads `site/public/*.html` too. **Verification:** 101 → 205 tests, every new one
failing before its fix; each audit PoC re-run against the merged build; the
Server Actions changes run before/after on ten real Next.js repos here, which
caught and fixed two CTS004 false positives the first version introduced in
app A. Self-scan down to five lows; the self-scan also found the last
bug of the pass — the comment lexer did not know regex literals, so a backtick
in `/`\s*,/` opened a phantom template string in `community.ts` and VG105
fired on a sentence a hundred lines later.

**Shipping 0.13.11 was its own lesson in the rule the release skill opens
with.** Every run was green, and the release still had nothing on it as far as
two consumers could tell: for about two minutes after the draft was published,
GitHub served the release's embedded asset list empty while the assets endpoint
and the download URLs already had all three files. The site redeploy that
release.yml dispatches landed inside that window, failed with "no assets to
download", and left cleartoship.app on 0.13.10; the release job's own verify
step read the same list and passed only by timing. Both now read the assets
endpoint or the download URL, with retries (90a8d96), and a redeploy was
checked by hash against the attested asset, not by exit code. Then the Action
integration test on an open Dependabot PR found a second 0.13.11 bug: the sticky
PR comment's author lookup ran `me=$(gh api user --jq .login || true)`, and on
an HTTP error `gh api` prints the error body to stdout, `--jq` or not — so the
default token's 403 left `me` holding a JSON blob, no comment matched, and every
run posted a new one. 0.13.12 tests the exit status instead. The test that
caught it asserts exactly one comment, which is the assertion that could fail.

**0.13.13 closed the limits the audit had left open on purpose, and the
biggest one turned out to be six times larger than the audit thought.** The
audit counted ~35 super-linear vendored patterns; fuzzing all 435 active rules
on their own trigger words found 209 over 50 ms at 400 KB and 125 over 8 s —
`eval.*\(` alone spent 50 s in one uninterruptible `exec`, and a 396 KB file of
`eval` repeated kept 0.13.12 busy for more than 15 minutes. Rewriting 200
patterns by hand was not credible, so the vendored patterns V8 backtracks on
(382 of 435) now run on a memoizing matcher that takes V8's paths in V8's order
and remembers every (state, position) that failed: same matches, linear time.
Worst rule now 126 ms at 400 KB, all growing linearly; 0 differences from V8
over 27,391 matches in 129 MB of real code. Pointing the same matcher at the
gitleaks rules took a 396 KB one-identifier file from 10.8 s to 133 ms (two
patterns nest `[\w.-]{0,50}?` inside itself) — and running the existing suite
over it found a bug in the matcher before it shipped: it cached where the next
required text sat and reused that cache when the same text was searched again
from the start, so the **second of two files with identical content got no
community or gitleaks findings at all**. Proven by a test that fails without
the fix. The other limits: the RLS model is now one schema per project (a
whole-repo scan had mixed this repo's two fixtures, inventing a CTS050 on one
and dropping a CTS014 on the other), and CTS014 is judged per command, so an
`auth.role() = 'authenticated'` policy OR'd beside an `auth.uid()` one is
reported; Prisma's `migration_lock.toml` now marks non-Postgres migrations,
which removed 11 false CTS010 criticals from app C's SQLite app. Auth
wrappers are judged by what their definition does — iron-session and next-auth
v5 `auth()` attach a session without requiring one, so they no longer count as
auth on their own — and unknown package wrappers still credited by name are
now named in a warning. A guest-only action (`if (session) redirect(...)`) is
low only while everything it does is what a sign-up does; the two bugs a name
list once hid, `register` hardcoding an Admin role and `leads` running paid
enrichment, stay critical and are pinned by tests. **Verified:** 205 → 238
tests; before/after on 11 real repos differs only by app C's 11 removed
false criticals, with scan times unchanged.

**The 2026-10-13 full audit: eleven defects, and the worst class was again a
file or a rule that was never read at all.** Four of them were silent coverage holes,
every one reachable by naming a file. `looksGenerated` skips machine-generated
code on purpose — a Prisma client ships its own credentials and its own
`queryRawUnsafe` — and it skipped it *silently*: `app/actions/admin.gen.ts` and
`src/generated/client/admin.ts`, byte-identical to an `app/actions/admin.ts`
reported critical beside them, were left out of a 🟢 report that named neither.
There is a `Generated files skipped (n)` line now that names them, passing like
the skipped build directories rather than incomplete, since making it
incomplete would fail every Prisma project's CI. **HTML was not read at all**:
`.html` was not in `SCAN_EXTS`, so a `public/index.html` with a Supabase
service-role JWT and an `sk_live_` key in an inline `<script>` produced nothing
and said nothing — and this project's own self-scan has listed `site` since
0.13.5 while opening none of its four landing pages. **Five vendored rules
could never match any file**: VG517/518/520 are registered for `toml` and
VG750/753 for `firestore`, and `languagesFor` answered neither, so `.toml` files
were read by the walk and then skipped by the community scanner for having no
language, and no `.rules` file was read at all — all five counted as active in
the rule count the report prints, two of them critical. A test now asserts that
no vendored rule's language set is unreachable, and `firestore.rules` /
`storage.rules` make a repository a Firebase one, because the two rules that
read them are otherwise skipped as "not a Firebase project".

**Then four rules reporting on correct code, two of them critical.** A route
that calls `auth()`, returns 401, reads the caller's own `is_admin`, returns 403
and only then promotes somebody — the shape VG1008's own `fixCode` asks for —
got **two criticals**: VG1008, whose name is "Admin Role Elevation Without
Authorization Check" and whose pattern contains no notion of one, and VG154,
because an access-control gate has the same read-check-write shape as a credits
race. CTS001 read the same function and correctly said nothing, so the report
contradicted itself and would have failed the user's build at the default
`--fail-on=critical`. Both are guarded now, on VG1025's precedent; upstream's own
benchmark has a test named *"skips when requireAdmin guard is present"* that the
rule failed, and it passes. VG012 ("XSS via innerHTML") fired on 17 of 23 real
sites across eleven repositories: ten were `<style dangerouslySetInnerHTML={{
__html: css }}>` (shadcn's own `chart.tsx` among them), others a concatenation of
nothing but string literals, a value already through `sanitizeHTML` / `escHtml` /
DOMPurify — including guardvibe's own `fixCode` string demonstrating the fix —
and `showing ? '<path …/>' : '<path …/>'`, whose condition is a name and whose
two values cannot be anything else. A `<style>` element's CSS text, an
all-literal expression and one passed through an escaper are not HTML sinks; a
bare identifier still is, because proving that `userHtml` holds a module
constant is dataflow, and assuming it would drop the finding. VG999 duplicated
CTS081 line for line (13 times in the sweep) and is superseded.

**And two rules that described a different problem than the one they found.**
CTS012 told an always-true INSERT policy that "any signed-up user can overwrite
or delete every other user's rows" — an INSERT policy cannot, PostgreSQL needs
an UPDATE or DELETE policy for that. It is split per command now: critical when
anon-facing, or when an ownership column means the caller can attribute the row
to somebody else, and high for an append-only table with no such column, which
is the common correct shape of exactly that policy. CTS050 reported a widening
between two policies whose predicates are the same text — app F's
`uploads_own_prefix_insert` and `uploads_user_folder_insert`, identical `with
check`, one superseding the other across migrations — when the OR of a predicate
with itself is that predicate; it was also comparing clauses PostgreSQL does not
apply to the command in hand (a `FOR ALL` policy's `WITH CHECK` under SELECT).
The last two defects were quieter: every scanner built `Suppressions` from the
source alone, though the class takes the file path and its own comment says
scanners pass it — so the per-language path was dead outside its unit tests and
every check ran the fallback, where `//`, `#` and `--` all open a comment
whatever the file is, and `curl https://x cts-ignore` in a shell script
suppressed that line. All six call sites pass the path, and `commentStyleFor`
learned JSON-with-comments, TOML and HCL, which `secrets.ts` had been
compensating for on its own. Finally two README counts were wrong — "435
additional rules vendored" is the count that *runs* (468 are vendored, and the
same README's own per-category table counts all 468) and "21 carry a match
guard" was 22 — so `RULE_COUNTS` is exported and a test asserts the prose
against the code, the same move `check-version-pins.sh` makes for versions.

**The eleventh was the registry answering in a way that looks healthy**, which
is the failure the release skill opens with, in the one place it had not been
looked for. npm serves **HTTP 200** for a fully unpublished name — the packument
carries `time.unpublished` and an empty `versions` map — and `lookupNpm` read
the status rather than the content: `exists: true`, zero versions, and
`time.created` then made it *recent*, so the verdict was CTS021, "newly
published, barely used". The example is this project's own name, unpublished
2026-09-03, which is how the audit found it: scanning `README.md` on its own
reported the sentence that warns people off installing `cleartoship` as a
barely-used dependency of this repository. The truth is CTS027, critical, and it
already existed — an install of such a name fails, and the name is free for
anyone to claim and inherit the installs that still ask for it. The 404-plus-
traffic path had always said so; the 200 path never reached it. (The full
self-scan was never affected: `package.json` declares the name, so it is "defined
by this repository itself, so not looked up" — verified again with a cold cache.)

**Verification:** 238 → 252 tests; 12 of the 14 new ones fail against the
pre-fix build, and the other two are the true positives each fix had to keep
(VG1008 on an ungated `update({ is_admin: true })`, VG154 on the credits
race). Before/after over eleven real repositories (app A,
app C, app D, app B, app F, app E, app G, guardvibe,
splinter, dep-hallucinator, gitleaks): −17 VG012, −13 VG999, −1 VG1008, −1
CTS050, +6 VG012 on app G's HTML dashboards, which are newly read and really
do write `innerHTML=cpuTopHtml` built by concatenating scan data. **Every
removal was verified by reading the code it fired on**, and 2,291 → 2,313 files
scanned with the times unchanged. That sweep ran `--offline`, so the registry
fix is covered by a test that stubs `fetch` and asserts the facts rather than by
the corpus. The self-scan went 64 → 68 files — it reads
the landing pages now — and stayed 🟢 on the same five lows, after the first
HTML-reading run reported a `high` on `site/public/index.html`'s own
`innerHTML`, which was the escaped-constant false positive above. Not released
yet: the work sits on the branch `audit-2026-10-13`, unpushed, and reaches
users only once it is merged and a tag ships it.

**The 2026-10-21 full audit: the same two failure classes, one layer further
out — text the scanner decoded into mojibake, and ecosystems whose conventions
it did not know.** Every read in the tool was `utf8`, so a UTF-16LE `.env` —
what PowerShell's `>` redirect writes — decoded to NUL-riddled garbage no
pattern can match, counted as scanned, and said nothing; and a UTF-8 BOM in
front of `package.json` made `JSON.parse` throw inside collectors that swallow
the error, which switched off the entire dependency surface — hallucination,
typosquat, CVE and install-hook checks — while the report said "no dependencies
declared", passed, complete. Every read now goes through one BOM-aware decoder
(UTF-16LE/BE decoded, UTF-8 BOM stripped), and a manifest that exists but
cannot be parsed makes the run incomplete rather than clean. The other
never-read files: `.svelte`, `.vue` and `.astro` were not in `SCAN_EXTS` at all
— `SKIP_DIRS` has named `.svelte-kit` and `.nuxt` since it existed, so those
users were always expected while every line of their components went unread;
the same `sk_live_` key that was a critical in a `.ts` file produced nothing in
all three. They are read now as the HTML-shaped documents they are (secrets
plus the 7 html rules; the AST scanners skip them like inline `<script>` in
`.html`, the same documented limit). A `.env` whose *parent directory* is
gitignored was never reached although `SCAN_EVEN_IF_IGNORED` exists for exactly
ignored `.env` files — the walk now peeks one level into each directory the
ignore rules skip. And the manifests the tool read but asked nothing about:
`requirements-dev.txt` and `requirements/*.txt` were never collected (only the
exact name was), `[tool.poetry.group.*.dependencies]` and PEP 735
`[dependency-groups]` never matched the pyproject parser, and pnpm v9's quoted
scoped entries (`'@babel/core@7.24.0':`) resolved to nothing, so OSV was asked
about range floors instead of the versions actually installed.

**Rules on correct code, the sweep's second half.** The biggest cluster was
VG010/VG123 ("SQL injection"): three criticals on a QuickBooks integration
whose query strings are QBQL sent URL-encoded to Intuit's HTTP API —
`MAXRESULTS`/`STARTPOSITION` are keywords no SQL driver parses, and that API
has no parameterized form to recommend instead; two more on
`PRAGMA table_info(${quoteIdent(table)})`, where the interpolation *is* the
escaping — credited now when every hole is a SQL quoting call, with HTML
escapers deliberately excluded and bare identifiers still reported, the line
VG012 drew; and two on a rule-definition file's own `description:` strings,
cleared by refusing matches that sit inside a string literal. VG123 duplicated
VG010 on all 24 of its findings — upstream's own tests call VG010 "the concat
rule (which dedup-takes-over)" — and is superseded. VG001/VG062 ("hardcoded
credentials") reported a redaction helper's own replacement string
(`password="[REDACTED]"`), a docs sample whose body is `1234567890abcdef`
twice, a value ending in the ellipsis its author cut it with, and — on a login
route — `DUMMY_PASSWORD_HASH = '$2b$12$…'`, the standard timing-equalization
idiom: a PHC-format hash is a verifier, not a credential anyone can present.
VG060 ("weak *password* hashing") fired on `hashlib.md5(hostname + mac)`
deriving a stable device id; it now requires a password within sight of the
call. VG154 ("check-then-act race") hit four times, none a race worth the
word: count-based rate limiters that reject at the limit and append the row
being counted (overshoot bounded by in-flight requests is the accepted
property of every soft limiter), and pages that count one table and save
another, which is load-then-save. Same table with an update — the credits
race — stays reported, pinned by the 0.13.13 test. And an `sk-ant-…` key was
reported twice on its line, once correctly and once as "Hardcoded OpenAI API
key", because the OpenAI pattern had no exclusion in front of 24 free-form
characters.

**Third: test conventions from outside the JavaScript world.** `_test.go`,
`testdata/`, `test_*.py` and `conftest.py` were in neither of the two
non-production path definitions (secrets.ts's and paths.ts's — which had
drifted identically, the cost of one idea living in two places), so 187 of
gitleaks' own fixture keys were criticals while the identical string in a
`.test.ts` would have been low. Both lists know them now. And the RLS scanner
never placed findings by path at all, though community, logic and agent all
do: supabase/splinter's `test/sql/` lint fixtures — SQL whose *job* is to
contain the defect — carried 18 criticals and a HOLD verdict; they are low
with a stated reason now, and splinter scans CLEAR. `migrations/` remains
deliberately absent from the path classes: migrations are the production
schema.

**Verification:** 252 → 274 tests; 18 of the 20 behavioural tests fail against
the pre-fix build, and the two that pass are the keep-cases each fix had to
preserve (VG010 on a bare interpolated identifier, VG001 on an opaque value
under a credential name). Before/after over the same eleven repositories:
2,159 → 2,067 findings, criticals 401 → 151, **zero findings added**, and
every removal read: −24 VG123 (each a duplicate of a VG010 on the same line,
which stays), −28 VG010, −13 VG001, −10 VG062, −4 VG154, −4 VG060, with 187
CTS030 and 18 splinter RLS findings demoted to low on test paths. splinter
went HOLD → CLEAR, dep-hallucinator HOLD → CONDITIONAL; what stays is real or
honestly undecidable — gitleaks' `cmd/generate` keys are realistic by
construction, and app C's one remaining VG010 interpolates variables whose
QBQL markers the match cannot see, the bare-identifier line again. Self-scan
🟢 on the same five lows, 68 files. Not released: the work sits on
`audit-2026-10-21`, stacked on the unreleased `audit-2026-10-13`; one 0.13.14
release ships both.

**The 2026-10-28 full audit went where the last one said it had not looked —
the ~180 untriaged corpus `high` findings and `report.ts` — and the worst thing
it found was a guarded rule standing beside an unguarded copy of itself.**
VG408 ("Unsafe innerHTML Usage") matches `dangerouslySetInnerHTML={{ __html:`;
VG012 ("XSS via innerHTML") matches `innerHTML` followed by `=` or `:`, and
`dangerouslySetInnerHTML` *ends* in `InnerHTML`. So every VG408 match is a
VG012 match at the same position — 15 of 15 across the seven dogfooding repos,
and by construction, since VG408 requires a `{` after the `=`, which is exactly
what VG012's `(?!['"]<)` lookahead lets through. The 2026-10-13 audit spent a
whole pass teaching VG012 the difference between an HTML sink and a `<style>`
element's CSS text, an all-literal expression and a value already through an
escaper. VG408 carried no guard, so it reported all of it again under a
different id: **eight `<style dangerouslySetInnerHTML={{ __html: css }} />` on
app C and shadcn's own `chart.tsx` on app B — the exact findings that
audit cleared** — plus three `sanitizeJsonLd(…)` calls and three lines where it
only repeated what VG012 had already said. Fourteen findings, not one of them a
true positive VG012 does not already report. A guard beside an unguarded copy
of itself does nothing, and nothing in the build said so; it is superseded now,
the third instance of that shape after VG999→CTS081 and VG123→VG010.

**Then four rules whose name describes a problem their pattern cannot see** —
the VG1008 gap again, in four more places. VG120 is titled "SSRF via
User-Controlled URL" and its description says "user-controlled input is passed
directly to fetch()", but what it matches is `fetch(` plus any bare identifier.
That made `export default { fetch(request, env, ctx) { … } }` — the Cloudflare
Workers entry point, the most common shape there is — a high-severity SSRF
finding on a *method definition*, and the delegation one line below it too; a
three-argument `fetch` is never WHATWG `fetch`, which takes two. It reported
app E's `fetchNoOpenRedirect`, which calls `assertFetchableImageUrl`, sets
`redirect: 'manual'`, bounds the chain at three hops and re-validates every
`Location` — code that implements what the rule's own `fix` text asks for. And
it reported a URL built on an origin no caller can move: the pattern already
refuses `fetch("https://…")` written inline, and one `const` in between defeats
it, which is how it is normally written (`const endpoint =
"https://…/api/run"`, or `` `${base}/v3/company/${realmId}/query` `` over a
literal base). The origin is resolved up to four assignments back now, through
ternaries and concatenations, crediting a literal or env-derived scheme+host —
**and the host specifically, not the scheme**, which is the line that matters:
`https://${shop}/admin/api/…` where `shop` is a column from a database row
stays reported, and in `run-saved-query.ts` line 133 clears while line 167, six
lines of near-identical code away, does not. VG1021 ("AI Tool Schema Enum Built
From User Input") fired seven times on `case "enum": return "≡";` — a switch
over a JSON-Schema type name picking an icon, where the `"enum":` is a case
label and the lowercase identifier the pattern wants is the keyword `return`.
VG964 asked six Next.js **route handlers** to `import 'server-only'`; a
`route.ts` cannot be imported by a client component, which is the entire hazard
that rule exists for, so the import would guard nothing — the seventh finding,
a shared `src/lib/session.js` that really is importable from both sides, stays.
VG1006 ("Supabase select('*') Exposes All Columns") reported eight
`select('*', { count: 'exact', head: true })` — Supabase's documented way to
count rows, which returns **no rows at all**; the pattern stops at the `'*'`
and never reads the second argument. The eight real `select('*')` fetches
beside them are untouched.

**The renderers dropped findings they were handed, and told GitHub a run had
succeeded when it had not.** `renderMarkdown` partitioned findings into
critical|high and medium|low by naming the severities, so an `info` finding —
the Supabase anon key, asked for with `--min-severity info` — appeared in
neither table while the "lower-severity findings" count said one fewer than it
had; `renderFixPrompt` dropped them outright. Both are partitioned by what is
*not* blocking now, so a renderer can rank a finding last but cannot lose one.
Worse, the SARIF had no `invocations` block at all: an incomplete scan uploaded
to code scanning as an ordinary successful analysis, showing what was found and
nothing about what was never read — and with `allow-incomplete` or
`fail-on: none` the job is green too, so this was the last surface that could
have said so. It carries `executionSuccessful` and a notification per reason
now. And the Markdown had no size bound while the Action posts it as a PR
comment: GitHub refuses a body over 65,536 characters with a 422, which at
~125 characters a row is about 535 findings — a number the 155-repo corpus
reached twice (603 and 732) off nothing stranger than a large lockfile matched
against OSV. The 422 landed in `|| echo "::warning::Could not post… (does the
token have pull-requests: write?)"`, so the one surface a reviewer reads showed
nothing and blamed the wrong cause. It bisects down to a row count that fits
and says how many are not shown, keeping the heading, the counts and the
incomplete warning always.

**Three of this audit's own fixes were wrong first, and the corpus caught all
three** — worth recording, because each was an over-credit, the direction that
hides real findings rather than adding noise. The Workers-handler check asked
whether a `) {` followed within 120 characters, which an ordinary
`if (!response.ok) {` on the next line satisfies — that cleared an app B
edge function's `fetch(imageUrl)` on a value straight out of `searchParams`.
The arity check counted arguments with `[^(),]{1,40},` twice, and a character
class does not stop at an object literal, so `fetch(url, { ...opts, signal })`
read as three arguments — app G's `fetchTimeout`, on a bare parameter. Both
are read off the matching close paren now. And the forward lookup for a
module-level const declared below its use was unanchored, so a `const url =
new URL(request.url)` in a later function vouched for an earlier function's
`fetch(url)`; it is `^`-anchored to column 0. The first version of the origin
resolver also credited `` `https://${host}/path` `` on the literal `https://`
prefix alone, which would have hidden exactly the database-row host above. All
four are pinned by keep-case tests.

**Verification:** 274 → 299 tests; **15 of the 25 new ones fail against the
pre-fix build, and all 10 that pass are keep-cases** — the true positives each
fix had to preserve, three of them pinning the over-credits above. Before/after
over seven real repositories (app C, app F, app E, app A,
app D, app B, app G), 1,638 files, run back-to-back on the same
checkouts: **452 → 385 findings, criticals 9 → 9, highs 194 → 148, zero
findings added**, scan times unchanged (−31 VG120, −15 VG408, −8 VG1006,
−7 VG1021, −6 VG964). **Every removal was read**, and what stays is real or
honestly undecidable: app C's `downloadAndParseJSONL(url)` and app E's
LinkedIn `uploadUrl` take a URL from an external API's response, app F's
bridge follows a `Location` header to an arbitrary host and writes the result
into its own install directory, and the database-row host stays critical to the
rule's purpose. No verdict changed on any repo — these were noise, not
verdict-flipping bugs, which is the honest summary. Self-scan 🟢 on the same
five lows, 68 files — after the first build added a sixth: the tool reported
**this audit's own new code**, a `[\w-]+(?:\.[\w-]+)+` hostname pattern, as
VG153 ReDoS. It was bounded in practice (it only ever sees ≤400 characters) but
rewritten without the nesting rather than suppressed, since running the vendored
patterns through a linear matcher is the thing 0.13.13 exists for. The
identifiers this audit interpolates into dynamically built patterns are also
re-checked against `^[A-Za-z_$][\w$]*$` at the point of use rather than trusting
every caller. One live-corpus lesson: a first before/after showed "+1 finding"
that turned out to be `app E's invariants test` being **edited by
another session while the scan ran** (mtime four minutes old, a VG153 line
moving 5434 → 5443 → 5540), which is why the final sweep was run with both
builds back-to-back. Not released: the work sits on top of `audit-2026-10-21`,
itself stacked on the unreleased `audit-2026-10-13`; one 0.13.14 ships all
three.

**0.13.14 ships all three audits (2026-10-29).** `main` fast-forwarded onto
`audit-2026-10-28` — six commits, 22 files, +2,853/−54 — so the 2026-10-13,
2026-10-21 and 2026-10-28 audits all go out under one version instead of
accumulating further; the three audit branches were ancestors of the tip, so
nothing had to be merged by hand. Bumped `package.json`, both root `version`
fields in `package-lock.json`, and the six doc literals the pin check asserts.
One version literal that the check deliberately *does not* match was stale
anyway — README prose reading "so `@v0.13.13` runs ClearToShip 0.13.13" as a
generic illustration of ref pinning — and it is version-free now (`@vX.Y.Z`)
rather than bumped, which is the drift the check exists to catch, one line
outside its reach.

**The whole release gate was run locally before the tag, not just at the end.**
Version pins 6/6 at v0.13.14; `npm ci` 0 vulnerabilities; **299 tests pass, 0
fail, and — run file by file — 0 skipped in all 17 files**, which is the check
worth naming here, because three network-gated tests once skipped silently on
this machine for months; the three new audit files contribute 61 of the 299
(audit-coverage 14, audit-oct21 22, audit-oct28 25). Self-scan run with CI's
exact argument list, online and without `--allow-incomplete`: **exit 0, 🟢 CLEAR
TO SHIP, 68 files, the same 5 low-priority notes**, reaching OSV.dev (12
resolved versions) and npm (12 packages), so it was complete rather than exit-3
incomplete. All three release assets built and all four of `release.yml`'s
pre-signing assertions reproduced by hand: the bundle reports `0.13.14`, it
carries its Apache licence text, `cleartoship-standalone.tgz` ships
`package/LICENSES/`, and `cleartoship-0.13.14.tgz` exists. Also checked a
stale-file trap that the workflow's `cp standalone/cleartoship.mjs` would not
have caught on its own: `bundle.mjs` writes `bin/cleartoship.mjs` and copies it
up (line 121), and the two hashes are identical, so the bare file cannot be a
leftover from an earlier build.

**Shipped and verified, 2026-10-29 09:15 UTC.** `v0.13.14` is published,
not draft, with all three assets at the byte sizes the local build produced
(428,670 / 557,032 / 2,377,500). All four rows of the release skill's table
were checked rather than read off a green run, and two of them independently:
`gh release view` lists the assets; the downloaded bundle runs and reports
`0.13.14`; `gh attestation verify` exits 0 and its predicate names
`.github/workflows/release.yml` at `refs/tags/v0.13.14` with source digest
`cfef22a`, so the signature is tied to this workflow and this tag rather than
merely existing; `curl https://cleartoship.app/cleartoship.mjs | shasum -a 256`
is `0c4c2ad…871c`, which is the release asset's hash, and `deploy-site.yml`'s
own post-deploy comparison reported the same sha256 from the runner. The Worker
moved to version `b5f53e42-4293-495b-a8f1-6d81424f6dd5`, confirmed by the
workflow's `wrangler deployments list` read-back rather than by the deploy step
exiting 0, and the live footer pill reads `v0.13.14`. **The release bundle is
byte-identical to the one built here** — same `0c4c2ad…871c` — so the tag
reproduced the local build exactly. And it was run, not just version-checked:
the downloaded bundle scans this repo to the same 🟢, same 68 files, same 5
low-priority notes, same 402 community rules.

**One coordination note worth keeping.** A second session was working in this
repo at the same time and committed the version bump out from under this one —
`e597239`, at 05:08:47 local, while the self-scan was still running. Its
content was byte-for-byte the working tree this session had already gated
(including the version-free `@vX.Y.Z` README line), and its message is
accurate, so it was kept rather than rewritten; this session's own commit was
reworded, since it then held only `TODO.md` while still claiming the bump. The
check that caught it was reading `git status` after `git add -A` and seeing one
file where seven were expected — not something a test would have failed on.
Worth remembering with the audit's other concurrency surprise: the same
overlap produced the phantom "+1 finding" from a file edited mid-scan.

**2026-11-12 — `VG530` was fired by checksum verification, and the cause was two
defects in one regex.** Reported by the portfolio auditor against a build script
that does the *opposite* of pipe-to-shell: it downloads to a file with `curl -o`,
checks a SHA-256 against a hardcoded digest, and only then unpacks — which is
exactly what the rule's own `fix` text recommends. The rule called it critical
anyway. Upstream's pattern is
`(?:curl|wget)\s+[^|]*\|\s*(?:bash|sh|zsh|…)`, and it takes both of its
defects to produce the match: `[^|]*` is a negated class, so the span crosses
newlines and attaches the *next* line's pipe to this line's `curl`; and the
interpreter alternation carries no trailing `\b`, so `| shasum -a 256 -c -`
matches as `| sh`, ending mid-word. `| sha256sum -c` goes the same way, so the
rule fired on checksum verification in any shell script anywhere.

Fixed as a **corrected pattern** rather than a match guard, in a new
`PATTERN_FIXES` map beside `PATTERN_OVERRIDES` — and the distinction is the
point. `PATTERN_OVERRIDES` exists to bound backtracking and promises to match at
*exactly* upstream's positions, which `test/rules-audit.test.js` checks position
by position; a correction deliberately matches somewhere else, so it cannot live
there. A `MATCH_GUARDS` filter could not do this job either: a guard only rejects
a match the pattern already found, and by then `lastIndex` has moved past
everything that match swallowed — so a guard would have dropped the false
positive and taken any real `curl … | bash` inside that 1,277-character span
with it. `effectivePattern()` is now the one place that decides which pattern a
rule runs with, and a test holds the two maps disjoint.

The span fix alone was not enough, which is the part worth recording. On a
second script the unbounded span had run **32 lines**, from the word "curl"
inside `echo "🔨 Building … for curl installer"` down to a `| bash` far below,
and reported the finding on the echo; correcting the span merely *moved* that
finding to the real line — `echo "   curl -fsSL … | bash"`, a build script
printing an install command for a human to copy. Printing a command is not
running one, so that needs the guard after all: VG530's new `MATCH_GUARDS` entry
suppresses a match inside a string whose last preceding command is `echo`,
`printf` or `print`. Narrowly that, not "inside a string" — `bash -c "curl … |
bash"` and `ssh host "curl … | bash"` are strings too and both really do fetch
and run it, and both are pinned by tests.

**Verified by sweeping all 272 shell scripts on this machine with both
patterns.** Upstream matched in 12 files; the corrected one matches in 10, and
the three it stopped matching were all false (the checksum script, the 32-line
echo span, and a comment in a vendored reference repo that read "Libcurl is the
library for curl"). Nothing new matched anywhere — `fixed matched, upstream did
not: 0` — so the fix removed false positives without buying them with a missed
finding. End to end through the scanner the two genuine ones are still reported
critical (`curl -s …coverity_scan.sh | bash`, and golangci-lint's
`curl -sSfL … | sh -s --`, where `\b` has to accept `sh` followed by a space),
the eight `# curl … | bash` usage comments stay suppressed as comments, and both
original reports now scan to **0 VG530 findings**. Ten new tests, including the
two-line shape the reporter asked for verbatim plus `| sha256sum -c`; the suite
is 228 tests, 219 passing, the 9 failures all pre-existing `EPERM` on `.env`
fixtures from this session's sandbox (identical 9 on a stashed tree). Self-scan
unchanged: 🟢, 68 files, 5 low-priority notes.

**2026-11-12 — the portfolio auditor's 21 open findings on this repo, judged.**
Nobody had ever said whether they were real; the ledger could not tell an
undecided finding from an unseen one, so all 21 were being re-raised every run.
Five classes. **Seven were real and are fixed**: five dead `import type` names
(six, in fact — `secrets.ts` had both `Finding` and `ProjectContext` dead while
the finding named only the first), each verified to occur exactly once in its
file with no `export type` re-export, which is the check `HANDOFF.md` demands
before touching an unused-import finding; and one `SC2116`, the useless
`$(echo "$bad")` in `check-version-pins.sh:24`, replaced with `${bad}` after
running the failure branch against a two-mismatch fixture and getting
byte-identical output and the same exit 1. That one had already survived an
automated shellcheck safe-fix pass on the same file (`4f0b4fc`), so the
autofixer saw it and left it. The `unpushed-commits` finding was accurate and is
resolved: those five were the automated safe-fix commits, each of which said in
its own message that it was *not* verified against this app's tests, and they
went out with the VG530 fix after the suite had been run over all of them
together. All three went back as **re-check requests** rather than as `fixed`
claims, which is what that ledger accepts — a self-reported fix is refused there
by design, and it once recorded two live critical secrets as fixed because the
file had merely been gitignored.

`VG1070` (four `npm ci` steps with no `--ignore-scripts` / `--expect-provenance`)
is **accurate and waived, not dismissed**. What a dependency's install script can
do is bounded by what it can reach, and both workflows holding a credential
already keep it away from `npm ci` on purpose: `release.yml` splits into a build
job with a read-only token and a publish job that never checks out repository
code, and `deploy-site.yml` keeps the Cloudflare token out of job-level env for
the same stated reason. The flag is still worth adding and is below — but it is
not the one-liner the finding implies, because `esbuild`'s platform binary
arrives through an install script and `npm run bundle` has to be proven to still
work first. Shipping a release that cannot bundle is worse than the risk it
closes.

**The `over-500-lines` class is the one where reading the rule changed the
answer.** Ten files, cited as `Rule 26 step 6`, and the citation is exactly
right — step 6 *is* "a check lists source files over 500 lines and fails on any
new one, and files already over the line go on an allowlist with their current
size as a ceiling". So the findings are the first half of a rule this repo has
only half of, and the remedy is the ratchet, not ten splits: step 1 says files
are split by responsibility and the line count is only the smoke alarm, and nine
of the ten are one responsibility each (one scanner per file, one report
renderer, one file walk, one gitignore matcher) with none of step 1's triggers
firing. The row was **split**, because the tenth is real on step 1's own terms:
`community.ts` is 2,973 lines holding two unrelated jobs, and about 1,400 of
them are a general-purpose regex engine — pattern parser, compiler, and a
backtracking matcher that memoises failed `(state, position)` pairs — which
knows nothing about security rules and has its own narrow surface
(`matcherFor`, `linearInIrregexp`, `LinearMatcher`) already covered by its own
test file. Both halves went back as `open` with their reasons rather than
`waived`: waiving records acceptance, and neither is accepted. Both are below.

The judgement trail is `AUDIT-REPLY.json`, committed. `AUDIT-BRIEF.md` is
gitignored and must stay that way — it lists the file and line of every unfixed
finding here, and **this repo is public**, which makes it a map worth more to
someone hostile than the findings are. The auditor's own notices get the same
treatment for a different reason: they quote other, private apps by name, which
the rule at the top of `CLAUDE.md` forbids writing down here at all. The auditor
had this backwards — it warned that the brief needed gitignoring *because this
repo is private*. It is not.

**2026-11-12 — Rule 26 step 6 is now built, and the ratchet is the point.**
`scripts/check-file-sizes.sh` plus a checked-in ceiling table
(`scripts/file-size-ceilings.txt`), wired into `ci.yml` as its own
`file-sizes` job. It fails on two things: a tracked source file crossing 500
lines that is not on the allowlist, and an allowlisted file growing past the
size it was pinned at. Thirteen files are pinned — the ten `src/` ones the
auditor found, plus `test/scan.test.js` (1,424), `test/audit-core.test.js`
(509) and `site/public/index.html` (520), which the auditor had also reported
and which were waived rather than measured. `community.ts` went on the list at
**3,049**, not the 2,968 recorded a few paragraphs above: the VG530 fix added
85 lines, which is exactly the creep this gate exists to catch.

All four behaviours were proven rather than assumed, by making the check fail
on purpose: a new 501-line file errors and exits 1; appending 20 lines to
`report.ts` errors with `grew to 591 lines, past its ceiling of 571` and exits
1; cutting `report.ts` to 520 emits a `::notice::` asking for the ceiling to be
tightened and still exits 0; and a row for a file that does not exist emits a
notice to drop it. The last two are what keeps the list from rotting — good
news must not turn the gate red, which is the always-red-gate failure mode
another app in this portfolio pinned its dependency-audit gate at `critical` to
avoid, but it must not be silent either.

Scope is the git index, so a gitignored file cannot fail the gate. That is
deliberate and it resolves a disagreement with the auditor: it had reported
`marketing.html` (588 lines, gitignored) and 27 oxlint/size/deps findings
inside `standalone/` (a 2.3MB generated esbuild bundle, also gitignored) as
open findings against this app. Neither is hand-written and neither ships from
this tree. `src/vendor/` is excluded for a different reason — it is a faithful
copy of upstream and re-vendoring is a straight overwrite, so splitting it is
not an available move — and `test/fixtures/` because its shape is dictated by
what the rules must detect. A new job was added rather than a step inside
`version-consistency`, because that job's name is a status check and renaming
it would quietly break any branch protection requiring it. `actionlint` passes;
the self-scan over `scripts/` and `.github/` is clear; the suite is unchanged
at 228 tests.

**2026-11-12 — `VG1070` is closed for real, and the plan for it was wrong in
two places.** All four `npm ci` steps now carry `--ignore-scripts`
(`ci.yml:32`, `ci.yml:46`, `deploy-site.yml:47`, `release.yml:60`), so the
finding that was `waived` last week is now `fixed`: a self-scan of `.github`
returns **0** `VG1070` findings, and the whole-repo self-scan dropped from five
low notes to one.

The entry that planned this said `--expect-provenance` was "the cheap half" and
should go first. **There is no such npm flag.** `npm config get
expect-provenance` returns `undefined`, it appears nowhere in `npm help ci`, and
npm accepts it silently and exits 0 — so shipping it would have been a flag that
looks like supply-chain hardening and verifies nothing, which is worse than not
having it. The mechanism that does exist is `npm audit signatures`, now its own
`supply-chain` job: measured here, **29 of 29 packages have verified registry
signatures and 16 carry attestations**. It reaches `registry.npmjs.org` and
Sigstore's TUF root, so a Sigstore outage fails that job — the same trade the
self-scan already makes with npm and OSV, and the comment says to re-run rather
than delete the step.

The entry was also wrong about the risk: it said `esbuild`'s platform binary
comes through an install script and that the bundle had to be proven first.
Proven, and the premise no longer holds — esbuild 0.28 ships
`@esbuild/darwin-x64` as an *optional dependency*, not a postinstall download.
A clean `git archive` of HEAD with `npm ci --ignore-scripts` ran `npm run build`
and `npm run bundle` to a 2,324 KB standalone bundle, and the suite there passed
identically. `deploy-site.yml` was the one worth being careful with, since
breaking it stops the site updating: `wrangler` 4.135.0 installs and reports its
version under `--ignore-scripts`, with `workerd-darwin-64` arriving the same
optional-dependency way.

Two smaller things fixed alongside, both in CI's own output rather than in what
ships. `check-version-pins.sh` built its `::error::` annotation from a
newline-separated list, and GitHub renders only the *first* line of an
annotation — so with three wrong versions in the docs it showed
`docs name v0.7.1` and silently dropped the other two *and* the "but
package.json declares" clause, the half of the sentence saying what the right
answer is. Reproduced on a fixture before the fix and after: it is now one line
naming all three. And `deploy-site.yml`'s third retry loop named a counter it
never read, which tripped `SC2034` on every `actionlint` run; renamed to `_`,
so `actionlint` is now clean across all four workflows and a real warning will
not be buried under a known one. The other two loops do read their counter and
were left alone.

**2026-11-12 — a live-route XSS was being reported at `low`, and the item that found it was
pointing the wrong way.** The open item above proposed wiring `adjustForPath` into the four
scanners that skip it (`server-actions.ts`, `secrets.ts`, `dependencies.ts`,
`auth-helpers.ts`). Taking it through the calibration bar killed the idea and surfaced a real
defect underneath it.

`pathClass` classified any path containing a `docs/`, `examples?/`, `demo/`, `samples?/` or
`stories/` directory as `non-production`, which forces the severity to `low`. In Next.js those
are **route segments**: `app/docs/page.tsx` is the page served at `/docs`. Measured on a
two-file project with the identical `dangerouslySetInnerHTML` sink in each file:
`app/billing/page.tsx` reported `VG012` at **high**, `app/docs/page.tsx` reported it at **low**,
with the note *"Path looks like tests, fixtures or docs, so the severity is reduced."* Same for
an unauthenticated destructive Server Action: `critical` in `app/billing/`, and it would have
dropped to `low` in `app/docs/` the moment `server-actions.ts` started calling the helper. That
is the worst failure this scanner has available — not a false alarm someone argues with, but a
real one they never see, carrying a sentence that explains why it was quiet.

So the directory markers are split rather than extended. `NON_PRODUCTION_STRONG` keeps the ones
that mean the same thing anywhere — the `tests?`/`specs?`/`e2e`/`fixtures?`/`mocks?` family with
its affixes, `__tests__`, `cypress`, `playwright`, `testdata`, Go's `_test.go` and `testdata/`,
pytest's `test_*.py`/`conftest.py`, and the `.test.`/`.spec.`/`.stories.`/`.fixture.` **file**
suffixes. `NON_PRODUCTION_WEAK` holds the ambiguous directory names, and a weak marker loses to
`ROUTE_ROOT` (`^(src/)?(app|pages)/`). A `*.stories.tsx` file stays non-production wherever it
sits, because the file suffix is reliable even where the directory name is not; `demo-billing/`
was already production and still is.

`test/path-class-route-roots.test.js`, 6 tests. It was run against the pre-fix build first and
**3 of the 6 fail there**, which is the only evidence that a regression test is testing
anything; the other 3 are the regression guards for behaviour that had to stay put. It asserts
values rather than the absence of the worst case — `adjustForPath('critical',
'app/docs/actions.ts').severity === 'critical'` and an empty note, not `notEqual(..., 'low')` —
because this repo already lost a year to a CVSS assertion that only ruled out `low`. The
existing `pathClass` block in `test/scan.test.js` passes untouched, including
`app/e2e-tests/login.ts`, `src/app/api/document-samples/route.ts` and
`src/features/demo-billing/index.ts`. Suite 234 tests, self-scan unchanged at one low note.

One thing this did not change and is worth stating: the repo's own
`test/fixtures/vulnerable-app/` holds a full deliberately-vulnerable `app/` tree, and it still
classifies `non-production` — the strong marker matches first, before the route root is ever
consulted. A fixture tree is not anybody's route.

**2026-11-12 — the scanner was certifying a no-op, and a rule that cannot fire on its own
subject is now withheld.** Two classes came back from the portfolio, each reported by the
session that owns the code it fired on, each having read the file.

`VG1070` is the serious one. Upstream's pattern accepts **two** flags as satisfying it,
`--expect-provenance` and `--ignore-scripts`, and its `fix` text recommends the first one
first. There is no `--expect-provenance` flag: `npm config get expect-provenance` returns
`undefined`, it is absent from `npm help ci`, and npm takes the unknown flag silently and exits
0 (npm 10.9.2). Measured on a two-job workflow before the fix: `npm ci --expect-provenance`
produced **no finding** and the bare `npm ci` produced one. So an app following this tool's own
advice added a string that hardens nothing, the rule went quiet, and the green check was the
harm — worse than saying nothing. Reported independently by two apps here on the same day with
the same evidence, which is what settled it rather than one report.

Fixed in both halves. `PATTERN_FIXES.VG1070` drops the fake flag from the lookahead, so only
`--ignore-scripts` silences the rule; both lines of that workflow are now reported. And a new
mechanism, `TEXT_FIXES` in `src/scanners/community-text.ts`, corrects a vendored rule's
*words* — name, description, `fix`, `fixCode` — because a prose defect and a pattern defect are
different bugs: one reports the wrong line, the other sends the reader somewhere useless. The
corrected text names `--ignore-scripts`, points at `npm audit signatures` as the separate
provenance check (a step, not a flag), and says outright that `--expect-provenance` is not a
flag rather than quietly dropping it, since an app may already have it in CI. The scanner's own
note now states the count, so a reader comparing a finding against upstream GuardVibe's text is
told the wording is ours.

`VG146` is withheld rather than guarded, which is the more honest of the two. It is "Unquoted
.env Value with Special Characters" declared `languages: ["shell"]`, and `languagesFor` returns
`shell` only for `.sh`/`.bash` — so a `.env` file never reaches this scanner and **the rule
cannot fire on its own subject**. What it matched was `REPO=$(cd "$(dirname "$0")/../.." && pwd)`
and `BASE=${FOP_BASE:-HEAD}` in shell scripts: command substitution and parameter expansion,
where quoting them as the fix instructs would break the script. Read the file it fired on before
judging, per the calibration bar — `#!/bin/sh` on line 1, the flagged lines exactly as reported.
It fires on nearly every one of a 272-script corpus that sets a variable. A `MATCH_GUARDS` entry
was written first and then deleted: with `.env` unreachable, a guard would leave a rule that
looks active, can never match, and inflates the match-guard count. Withholding states it.
Reviving it means giving dotenv files a language token of their own, not feeding them to the
shell ruleset.

**The 500-line ratchet caught its own author twice**, which is the first evidence it does
anything. `community.ts` went to 3,153 and the gate failed; the answer was not to raise the
ceiling on its third day but to move the calibration out, so `community-text.ts` (71 lines) and
`community-patterns.ts` (119 lines, `PATTERN_FIXES` + `PATTERN_OVERRIDES` + `effectivePattern`,
re-exported so existing imports keep working) now hold it and `community.ts` is **2,968** — 81
lines below where this change started. It caught a second edit after the ceiling was tightened
mid-change, which is the lesson for using it: set the ceiling once, at the end.

Tests: `test/vg1070-and-vg146.test.js`, 6 tests, **4 of which fail against the pre-fix build**.
They assert line numbers rather than counts (a count passes whichever two lines it picked) and
assert the corrected text names the real remedy. Suite 240 tests.

**One pre-existing flake found and not fixed:** `test/redos-overrides.test.js`'s
"the audit-named rules grow linearly" asserts on wall-clock time and fails intermittently —
`VG102: 0.0 ms at 32 KB, 24.0 ms at 128 KB`, where the small measurement rounding to zero makes
the ratio meaningless. It appeared in 2 of 5 runs, and in the **unchanged** code as well as the
changed, confirmed by stashing. A timing assertion in a suite that is otherwise deterministic
teaches people to re-run on red, which is how a real failure gets waved through. It belongs in
`## Open` and is there now.

- [ ] **First live run of the deploy check.** `deploy-site.yml` has not run since 2026-10-29, before the checked-deploy script (`scripts/deploy-check.mjs`). The `wrangler deployments status --json` shape follows wrangler's `--help` and the kits audit, not a live answer. A manual run deploys the current `main` to the live site, so it needs the maintainer's yes; the "Confirm the live version actually changed" step is the one to read. If the shape is wrong the job stops before deploying. A peer session asked to be told the result.
- [ ] **A committed database dump is not flagged.** Reported 2026-12-25 by another session (a tracked SQL dump in an app); no rule covers it. Whether it deserves a rule for outside users is the maintainer's call; wait for anonymised example files before writing one. Held by the bugdetector session.
- [ ] **Cleanup when convenient:** re-copy the installed skill after any edit to `skills/cleartoship/SKILL.md`; decide whether `skills/` should ship in the npm package.

**2026-11-12 — the scanner was reading 7,454 files out of a virtualenv, and 98.6% of one app's
findings came from it.** Came out of a performance report: a 42-app portfolio sweep had gone
from a documented ~2m20s to **829s**, with one app accounting for 358s. The caller flagged it
without attributing it, which was right — and it turned out to be this scanner's.

`SKIP_DIRS` in `src/utils/files.ts` names `.venv` and `venv`, matched by exact name. That app
had a `.venv-convert/` beside its ordinary `.venv/`. `.py` is in `SCAN_EXTS`, so every file in
it was opened and run through the Python community rules. Measured directly on that app, before
and after, rather than reasoned about:

| | wall | findings | inside the virtualenv |
|---|---|---|---|
| before | 86s | 645 | **636** |
| after | 5s | 9 | 0 |

**17x faster, and 636 findings that were all in code nobody there wrote.** The caller
independently remembered "636 findings out of a `.venv-convert/` tree" from an earlier run,
which is the same number from the other side.

The fix is a `pyvenv.cfg` test on each directory before descending, because PEP 405 requires
that file: a directory is a virtualenv exactly when it has one. That matters for the bar
`SKIP_DIRS` has to meet — everything on it must be regenerable in *any* repository, not just
one of ours, because `site` and `_reference` were once on that list and every user with a
`site/` directory had the whole subtree reported clean without a file being opened. A name test
cannot do this job: `env/` is too ambiguous to skip blind, and that is the same conclusion this
folder's own `CLAUDE.md` records for the auditor's classifier, reached there first.

`test/virtualenv-skip.test.js`, 3 tests, **2 of which fail against the pre-fix build**. The
third is the guard that must pass both ways: `env/` and `environment/` with no `pyvenv.cfg` are
somebody's source and are still read. The skip is also asserted to be *named* in
`skippedDirs`, because "no findings" must never be indistinguishable from "nothing was read".

**Followed up the next day, and the scope of the fix is narrower than it first looked — worth
recording because the correction is the useful part.** A portfolio sweep for `pyvenv.cfg` outside
`.venv`/`venv` found **five** misnamed virtualenvs holding ~23,000 `.py` files between them, and
the obvious reading was that this fix saved all five. It does not. Measured by diffing the
scanner's own `fileCount` between the pre-fix and post-fix builds on each one:

| | files read, before → after | findings |
|---|---|---|
| the app measured above | 7,740 → 226 | 645 → 9 |
| the other four | unchanged (0 delta each) | unchanged |

Only one app was ever reading its virtualenv. Two of the other four have the directory
**gitignored**, and the walk already refuses to descend into an ignored directory — which is
where most of this scanner's saving has always come from. The remaining two are not git repos
and their venvs were still not read, with the counts merely moving between
`gitIgnoredCount` and `skippedDirs`. **A `.py` file count is not the same question as "was it
opened"**, and treating the two as interchangeable is how the five-app number appeared.

That makes the marker test *more* clearly right rather than less, which is the part to keep: the
four that cost nothing were covered **by luck of configuration**, not by anything structural.
Gitignore is a choice each repository makes; `pyvenv.cfg` is a fact about the directory. A repo
that forgets to ignore its venv, or has no git at all, gets the same 7,500-file read — and that
is the case a marker catches and a name never will.

One ceiling moved **up** for this: `files.ts` 591 → 615. A `pyvenv.cfg` test belongs in the file
whose job is file collection, and Rule 26 step 1 is explicit that files are split by
responsibility rather than by line count — a new file for one 6-line predicate would be the
worse mistake. `scripts/file-size-ceilings.txt` now carries a short log of upward moves and
their reasons, since that is the one direction the gate exists to resist. In the same day
`community.ts` went 3,049 → 2,968 by moving calibration out, so the ratchet is net tighter.

**2026-11-13 — `CTS070` called an upstream error payload a request body, and the fix was to
re-word it rather than drop it.** Reported through the auditor by the session that owns app B, on
a service-role read helper whose failure path is `const body = (await res.json().catch(() =>
({}))) as { code?: string; message?: string }` followed by `console.error(…, body)`. The rule's
`BODY_EXPR` is `/(?:^|\.)(body|rawBody|payload)$/`, and the leading `(?:^|\.)` means it matches a
*bare* local named `body` — so the finding went out with its central sentence, "whatever a caller
put in the request body — passwords, tokens, personal data", describing an object no caller ever
touched. That is the `VG1070` failure in a different costume: not a missed bug, but a true-looking
sentence that is false about the code it is printed next to.

Suppressing it would have been wrong, though, which is why this took a provenance check rather
than a narrower regex. PostgREST returns `details` and `hint` alongside `code` and `message`, and
`details` can quote the offending row; the `as { code, message }` cast narrows the *declared* type
without narrowing what arrives over the wire. So the body really is worth not dumping — the class
and the remedy were wrong, not the concern. It now reports at `low` as "Upstream response body
written to logs", and the fix text says to log `res.status` and `body.code` rather than "redact
the field", which was advice that did not apply.

The side is resolved from the binding chain, not from the identifier's name, because **the name is
the ambiguous part**: `await res.json()` and `await request.json()` are the same call shape, and
both results get called `body`. `bodySide()` walks `body` → `await res.json().catch(…)` → `res` →
`await fetch(…)`, which needs the `TSAsExpression`, the `await` and the `.catch()` all unwrapped
before the receiver is visible, and then takes `fetch` as the decisive signal rather than guessing
from `res` vs `req`. An unresolvable chain returns `'unknown'` and keeps the original wording, so
the fail-safe direction loses no detection; `meta.side` now carries `request`/`upstream`/`unknown`
so a consumer can filter on it. Six tests, five of which fail against the pre-fix build — the
sixth is the fail-safe guard, which must pass both ways by construction. On app B the single
real-world instance moved `medium`/"Request body" → `low`/"Upstream response body", and no other
`CTS070` in that app changed. Suite 243 → 249, the same 9 sandbox `.env` `EPERM` failures as
before; `logic.ts` 334 → 447, still unlisted and under the 500 ceiling.


**2026-11-13 — the ReDoS growth test was measuring the machine, not the matcher.**
`test/redos-overrides.test.js` asserted `b < 8 * a + 20` with `a` and `b` in milliseconds, and it
flaked in 2 runs out of 5 **against unchanged code** — proved by stashing the working tree and
watching it fail anyway. The mechanism: where the prefilter rejects early, `a` is a fraction of a
millisecond, so the bound collapses to roughly 20 ms and a single GC pause clears it. That is
worse than having no test, because a red run with no cause teaches you to re-run rather than to
look — the same lesson as a green push that is not a deploy, pointed the other way.

`LinearMatcher` now carries a `steps` counter, incremented once per executed instruction, so the
growth property is asserted on **work done** instead of elapsed time. Measured with
`REDOS_REPORT=1`: the worst growth across all 35 measurable (rule, shape) pairs is **4.001x for a
4x input** — linear to three digits, where quadratic would be 16x. So the bound is now `4.1 * a +
16`, which is both deterministic and far tighter than the 8x it replaces. Five consecutive runs,
no variation.

Two things this surfaced that are worth more than the fix. First, **25 of the 60 pairs execute
zero instructions**, because the prefilter or required-substring test rejects the input before the
program runs at all, and for `VG1070` that is true of every shape — so step counts say nothing
about prefilter cost, and the absolute 1-second wall-clock ceiling is kept as the only thing
covering it. It is a 1 s bound on single-digit-millisecond work, which is why it was never the
part that flaked. Second, the test now asserts the **measurable-pair count** itself: if a future
change let the prefilter swallow everything, all 35 step assertions would pass vacuously and the
test would report green while checking nothing. A vacuous assertion and a skipped test are the
same failure.

That last guard caught its own author immediately. The first draft set it to 16, measured with a
standalone re-implementation of the test's `fragments()` helper — which generates different
adversarial inputs, so the number was wrong by more than 2x and the test failed on its first run
with `35 of 60 pairs exercised the matcher, expected 16`. **Measure with the real harness, not a
replica of it.** `cost()` also went from best-of-three to a single timing, since its only
remaining job is a 1-second ceiling; that is roughly a third off the test's runtime.

**What the counter costs, and why the measurement does not deserve more confidence than this.**
It is one integer increment per executed instruction, in the hottest loop in the codebase, so it
was worth measuring rather than waving through. A/B on a 541-file app, three scans each:
`39.07 / 30.56 / 27.11 s` without it against `26.34 / 26.56 / 25.77 s` with it. The instrumented
build is *not* 1.3 s faster — nothing about adding an increment can speed a scan up. The
uninstrumented arm ran **first in both passes** and absorbed the cold-cache cost, which is visible
as the 39 → 30.6 → 27.1 slide inside that arm on its own. So the experiment was biased in the
change's favour and can only support an **upper bound**: no visible regression, the arms differing
by less than the run-order swing within one arm. That is the same cold-first-run artifact this file
records two entries above, in the correction sent to the auditor about a 6.2x portfolio speedup —
it showed up here in my own favour, which is the reason to discount it rather than bank it. A point
estimate would need alternating order with the first run of each arm discarded; it was not worth
another three minutes for an effect this far under the noise.

One ceiling moved up: `community.ts` 2,968 → 2,973, for the counter. Instrumentation for a class
belongs on that class, and the five lines cannot be moved anywhere that makes sense — the fourth
time this gate has caught its own author, and the second time the right answer was to raise the
number and say why rather than to move code.


**2026-11-13 — `CTS010` fired on a SQLite schema because its comments explained that it was
SQLite.** Reported through the auditor by the session that owns app B: six `CTS010` findings
("Public table with Row Level Security disabled", `critical`) on a Cloudflare **D1** schema. D1 is
SQLite — it has no row-level security and `ALTER TABLE … ENABLE ROW LEVEL SECURITY` is not a
statement it has — so **no edit to that file could ever have cleared the finding**. That is worse
than a false positive: a false positive wastes an afternoon, an unsatisfiable one teaches you the
scanner cannot be cleared.

The expected fix was to build dialect detection. Reading the code first showed it already exists:
`postgresSqlFiles()` judges every `.sql` file on its own and excludes the ones that are not
Postgres, with a documented bias toward *including* on doubt, because "dropping a Postgres file on
a guess is a clean report on unread code". The gap was narrower and funnier than a missing feature
— it judged the dialect from the **whole file, comments included**, so the schema read as Postgres
*because its comments explain that it is not*:

```
--      `has_role(auth.uid(),'admin')`. There is no auth.uid() here. Their
--   4. No gen_random_uuid(). The Worker supplies ids with crypto.randomUUID().
```

The first makes `PG_RLS_IDIOMS` match on `auth.uid(`, which skips the exclusion branch outright;
the second would have vetoed the SQLite reading anyway through `POSTGRES_ONLY`. Both are prose
about what the file deliberately does **not** do. Same class as the VG530 false positive and the
`-main` directory tell: a pattern reading a comment as code. `spans.ts` already carried that
lesson in its own doc comment — "every comment in them read as code and a vendored rule fired on a
sentence" — about this repo's own source.

So the fix is one line of behaviour: the dialect test now runs on `blankSqlComments(src)` rather
than `src`. That helper went into `utils/sql.ts`, beside `readBalanced`, using the existing
`lexSpans` lexer rather than a second comment scanner — which matters for the case a hand-rolled
stripper gets wrong, a `--` inside a string literal, asserted directly. **`rls.ts` grew by zero
lines**, because folding the import into the existing `utils/sql.js` line avoided raising a third
ceiling in one day; the file sits exactly at its 1,249 ceiling and that was the right forcing
function rather than an obstacle.

Measured: app B goes from **6 `CTS010` findings to 0**, and the D1 schema now produces no finding
of any kind, while that app's genuine `supabase/migrations/*.sql` findings (`CTS050`, `CTS052`,
`CTS015`) all still fire. Four tests; the regression one fails against the pre-fix build with
`expected no findings on the D1 schema, got CTS010`, and the two "nothing lost" tests — a real
Postgres table with RLS off still `critical`, and Postgres-only syntax in code still winning over
an RLS idiom that appears only in prose — pass both ways by design. Suite 249 → 253.

**What was deliberately not done, and why it is not a dodge.** The reported remedy was "detect the
dialect and skip or re-word". Re-wording was the wrong half: `CTS010` is a PostgreSQL/Supabase RLS
rule, and on a D1 schema there is no RLS to report on, so exclusion is the designed behaviour
rather than a suppression. The genuine concern the reporting session raised — after their cutover
the Worker is the only line, and nothing checks that it filters by caller — is real and is **not
this rule's subject**. It would need a rule about Worker-layer authorization, which does not exist.
That is a candidate, recorded in `## Open`, and it deliberately does not point at the
authorization-map artifact that app happens to keep: `/Users/Shared/CLAUDE.md` forbids shaping this
tool's rule set around this portfolio, and a rule satisfied by one app's filename is exactly that.
Dialect-correctness, by contrast, is general — telling any D1 user to enable RLS is wrong for every
D1 user.


**2026-11-13 — `CTS015` and `CTS052` judged a function from one migration instead of from the
series.** Reported through the auditor by the session that owns app B as two symptoms of one
defect. A Postgres function's current definition is the **last** one in timestamp order across the
whole migrations directory, and a later `DROP FUNCTION` means there is no current definition at
all. `rls.ts` already replays migrations in order and already models `DROP POLICY` that way — but
it pushed the *function* findings as it met each statement, so a definition a later migration
replaced or dropped still reported. The finding's subject did not exist once the series finished
replaying: `CTS052` on a zero-argument `get_admin_user_ids()` with an anon grant that a later
migration deletes, and `CTS015` on the migration that pins `search_path` on that same zero-argument
function, one file before it is dropped. Dead text in both cases.

The fix is a `FunctionLedger` in a new `src/scanners/sql-functions.ts`: declarations, drops,
grants and revokes accumulate during the replay, and **nothing is reported until the series has
finished**. `functionBodies` was already last-wins, which is why the policy-judgement side of the
scanner was always right and only these two emissions were wrong.

**Arity is load-bearing, not decoration, and the real file proves it.** The replacing migration
does `DROP FUNCTION IF EXISTS public.get_admin_user_ids();` — arity 0 — in the *same file* where it
creates `get_admin_user_ids(user_ids UUID[])` at arity 1 and grants `anon` EXECUTE on it. Keyed by
bare name, that `DROP` would have deleted the live function's finding too, turning a false positive
into a **false negative on a genuine issue**. Postgres identifies a function by name and argument
types; full type resolution does not pay for itself, because a `CREATE` carries names, types and
defaults while a `DROP` carries bare types, so matching them is guesswork precisely where guessing
wrong loses a finding. Arity separates the overloads that matter, and where it cannot — two
same-arity overloads with different argument text — the ledger **keeps** the finding rather than
dropping it, because keeping one that should have gone costs attention while dropping one that
should have stayed costs a vulnerability.

Measured on app B: `CTS015` goes to **0** (its subject is deleted), and `CTS052` goes from the dead
`20260419120000` file to **the surviving `20261109010000` one, where it is a true positive** — that
migration really does grant `anon` EXECUTE on a `SECURITY DEFINER` function, and I read the file to
confirm it rather than inferring. So this removed two dead findings and kept the live one, which is
the outcome that distinguishes resolution from suppression. Seven tests; five of the six
behavioural ones fail against the pre-fix build, and the sixth passes both ways by design, because
it asserts the direction where the series makes things *worse* (a pinned function replaced by an
unpinned one) — the old code caught that by accident and the new one catches it on purpose.

**What the findings now refuse to claim.** The surviving definition is what the *repository* says
and says nothing about what is deployed. The reporting session measured their production database
still answering the old wide zero-argument RPC for an anonymous caller **three days after** the
replacing migration was committed, because it had never been applied. So the text reads "after the
migration series replays" and "both the grant and the definition survive the migration series",
and a test asserts the findings do **not** contain "in your database", "currently deployed" or "is
live". A scanner that reads files may not claim evidence about a running system.

`rls.ts` ended up **1,257 → 1,243 lines**, below its old 1,249 ceiling, by moving the two statements
that *undo* ledger state into the module that owns the state — the split that was missing is
exactly why `DROP POLICY` was modelled and `DROP FUNCTION` never was. The gate emitted its
shrink notice and the ceiling was tightened to 1,243, so for once today the ratchet moved the right
way.


**2026-11-13 — the linear-time matcher moved out of `community.ts`.** Rule 26 step 7, the planned
refactor that had been sitting in `## Open` since the file passed 3,000 lines. `community.ts` went
**2,973 → 1,623** and the new `src/scanners/linear-regex.ts` is 1,383. The seam turned out to be
clean enough to cut in one pass: the engine occupied one contiguous block and shared exactly
**three names** with the rest of the file — `LinearMatcher`, `linearInIrregexp`, `matcherFor` —
re-exported from `community.ts` because the ReDoS and override tests import them from there. Zero
TypeScript errors on the first cut, which is the measurement that says the boundary was real and
not something imposed: the scanner decides *what to look for*, the engine decides *how to look*,
and nothing else crossed between them.

**Verified as a refactor, not as a change.** A test suite passing proves the tests still pass; it
does not prove the output is the same. So both builds scanned the same 541-file app and their
findings were hashed: **162 findings, SHA-256 `307d8591…` identical on both sides.** That is the
assertion a pure move deserves, and it is cheap — a sorted `id|severity|file|line|title` list
through `sha256`.

**The split tripped its own guard, exactly as predicted.** The gate failed with *"linear-regex.ts
is 1383 lines, over the 500-line limit, and is not on the allowlist"* — step 7 asks for the split,
step 6 fails on any new file over 500, and a giant cut in two lands two files over the line. That
tension was described to the rulebook session earlier the same day, with a prescription: each half
gets its own entry at its measured size in the same commit, with the reason logged, and the **sum
is not the thing guarded**, because a sum lets one half grow while the other shrinks and still
reports green. The gate's own error message already said the same thing. Applying it here: the sum
went 2,973 → 3,006, **+33 lines (1.1%)** of header and import, which is the price of the seam.

**Correction, 2026-11-13, after the rulebook session measured it:** this paragraph originally said
that cost sat "inside the 0.2–6.7% range measured on two earlier splits", and the 0.2% was wrong. At
`97721f6`, the split that moved the pattern and text overrides out, `community.ts` went 3,049 →
2,968 while `community-patterns.ts` (119) and `community-text.ts` (71) appeared: **3,049 → 3,158,
+109 lines, +3.6%**. The 0.2% figure was the five-line `steps` counter from a different commit
entirely, which I had mistaken for the split's cost. The 6.7% end of that range I cannot source at
all and withdraw it.

Measured properly, the three splits are **+3.6%, +1.1% and +1.9%**. The correction *strengthens* the
argument it was used for: at 0.2% a reader can fairly answer "then a 1% tolerance covers it", and a
hard "the sum may not grow" invariant looks almost affordable. At 3.6% the tolerance would have to
be large enough that a reviewer should be reading the reason rather than checking a number — which
is the actual conclusion, and it now rests on a figure that holds.

One limitation of the gate found while doing this, worth knowing rather than fixing: it reads the
**git index**, so a brand-new file is invisible until it is staged. That is deliberate — it is what
stops a gitignored local file failing the gate — but the side effect is that a local run on a fresh
untracked file reports "all allowlisted" and the failure only appears after `git add`. It did not
hide anything here, because the file was staged before the commit, and CI stages everything by
definition. Worth remembering before trusting a green local gate on new code.


**2026-11-13 — `CTS001` gave a sign-in *Server Action* a blocking `critical` for not checking a
session it cannot have.** From the `critical`-tier walk: 27 `CTS001` findings, 14 on endpoints that
cannot require a session. The entry asked for "a path-aware exception before anything else", and
reading the code first showed one has existed since **2026-09-01** — `PUBLIC_BY_DESIGN_ROUTE`,
which demotes to `low` with the reason stated. Verified on fixtures: `/register`,
`/forgot-password` and `pages/api/login.ts` all report `low`, `app/admin/delete-user` stays
`critical`. So that half was already done, the same way `CTS010`'s dialect detection was.

The half that was not done: `intentionallyPublic` was gated on `isRoute`, so **a Server Action
never qualified** — and backing a login form with a Server Action is the idiomatic App Router way
to do it. A `login` action drew `critical` for missing authorization.

**The `isRoute` gate was right to exist and is kept.** A route's path *is* its URL, so
`app/login/route.ts` really is `/login`. An action's path is *not* its URL: actions are invoked by
reference, so `app/login/actions.ts` may export anything at all, `deleteAllUsers()` included. So a
route is judged on its path and an action on **its own exported name**, which is the stronger
evidence for an action and the weaker one for a route. A test puts `login`, `signUp` and
`deleteAllUsers` in the *same file* and asserts `low`, `low`, `critical`, because the directory is
exactly what must not decide. `isPublicByDesign` lives in its own `src/scanners/public-by-design.ts`
— moving the two route patterns out with it left `server-actions.ts` a line *below* its ceiling
rather than above it, which is the second time today that putting a thing where it belongs paid for
itself.

It also caught a wording regression on the first run, which is why the suite dropped to 250 before
coming back: `guestOnly` was computed as `info.guestOnly && !intentionallyPublic`, so once actions
were judged by name, a sign-up action that reads the session *only to turn signed-in callers away*
lost the specific "reachable by signed-out callers (guest-only by design)" title for the vaguer
"appears public by design". An inverted session check is evidence from the code; a name is a
heuristic. Where both hold, the code picks the wording, so that guard is gone.

**What this does NOT do, stated plainly: it does not close the reported sub-item.** A/B on the two
local Next.js apps shows **zero change** — app A's 5 `CTS001` findings were already `low`
on both builds, app B has none — and the reason is that **no app in the local corpus uses
Server Actions at all**, outside this repo's own fixtures. So there was nothing here for the fix to
act on, which makes the zero delta expected rather than reassuring, and means the evidence for this
fix is a reproducible synthetic case in a real framework idiom and *not* a measured improvement on
anyone's code. The reporter's 14 findings were named as paths — `/login`, `/logout`, `/register`,
`/forgot-password`, `/reset-password`, `/verify-email` — and those paths already demote correctly,
so **I cannot account for them** and have asked the auditor for the file paths and `meta.kind` of
all 27. Three candidates remain: they are Server Actions (this fix), they are routes whose paths the
pattern does not match (an `(auth)` route group, `/api/v1/users` for registration), or `reasons` was
non-empty and the finding was correct. Guessing between those is what this entry refuses to do.


**2026-11-13 — `community.ts` again: the calibration guards came out too, 1,623 → 676.** Needed
rather than tidy: the next three `critical`-tier fixes all add `MATCH_GUARDS` entries, and the file
was sitting exactly on its ceiling, so the gate was about to refuse work that genuinely belonged in
it. The seam was checked the same way as the engine's — every one of the sixteen source-reading
helpers above `MATCH_GUARDS` (`statementAround`, `callArgs`, `enclosingBody`, `assignedExpression`,
`resolvesToOrigin` and the rest) is used **only** inside that block, and `enclosingBody`'s `export`
turned out to have no importer anywhere in `src/` or `test/`. Only `MATCH_GUARDS` itself crossed.

So `src/scanners/community-guards.ts` is 978 lines and `community.ts` is 676 — **down from 2,973
at the start of the day**, across two splits. Verified identical the same way: 162 findings on the
same 541-file app, matching SHA-256 on both builds. The division that falls out is the one worth
having — the scanner walks files and reports, `linear-regex.ts` matches, and `community-guards.ts`
decides whether a match survives contact with its context.

Its header now also records which instrument to reach for, because that is the thing a future
session will get wrong: wording goes in `community-text.ts`, a broken pattern in
`community-patterns.ts`, a rule that cannot apply is withheld in `community.ts`, and a guard is for
a match a correct pattern still cannot judge without the surrounding code. **A guard that is really
a pattern bug hides the bug and keeps the cost** — one more rule that looks active and does nothing.

Sum 1,623 → 1,654, **+31 lines (1.9%)**. With the first split's cost re-measured (see the
correction above), the three splits this repo has made cost **+3.6%, +1.1% and +1.9%** — all
verified from git at the commit that made each, not derived by subtraction.


**2026-11-13 — the auditor sent the 27 `CTS001` rows, and they refute its own entry. Candidate 2
was the one I thought most likely; its data kills it.** All 27 are `false-positive` in its ledger,
**`kind` is `Route Handler` on 23 of 27**, and the only `Server Action` rows in the whole portfolio
are the four in this repo's own `test/fixtures/vulnerable-app/`. Zero Server Actions anywhere else —
which is exactly why my A/B measured nothing, and the reason the zero delta was the honest number to
report rather than a disappointment to explain away.

More to the point: **no real app produced a `critical` `CTS001` at all.** Severity across the 27 was
17 `low`, 6 `high`, 4 `critical`, and all four criticals are this repo's fixtures. The class entered
the `critical`-tier walk by its *worst-ever* severity, which was my own vulnerable-app tree. And all
fourteen auth-shaped paths — `forgot-password`, `reset-password`, `verify-email`, `login`, `logout`,
`register`, `resend-verification`, `contact`, `lead`, across five apps — came through at `low`
**carrying the demotion text**. `PUBLIC_BY_DESIGN_ROUTE` fired on every one. Not one was a pattern
miss. The auditor's own account of its error is the useful part: *"I read demoted findings as unfixed
ones and filed the exception that had already fired as missing."* So the sub-item is **struck as
wrong, not closed as unresolvable** — the work it asked for shipped on 2026-09-01.

What survives from it is real and is the next `CTS001` fix, and it is not about paths at all:

> **`CTS001` equates "authenticated" with "checks a session".**

Three of the six `high` findings present a credential that is not a session, and the rule cannot see
any of them: a setup endpoint where *the token in the body is the credential* (with IP rate limiting
before the token is even parsed), a license-validation endpoint called by a desktop app that **has no
session** and presents a license key, and a trial endpoint gated on Cloudflare Turnstile that
*refuses with 503 if the secret is unset, so a misconfiguration fails closed*. That is a detectable
shape — a handler that reads a bearer-ish secret from the body or a header and gates on it before
touching a datastore — and it is a better rule, not a demotion. The other three are smaller and
separate: a deprecated stub whose POST returns `410 Gone` and does nothing (a handler with nothing to
authenticate, probably the cheapest of all to detect), and two that are public by design but not
auth-shaped, which no path pattern will ever reach.

**Also reported, with evidence, and a genuine defect of mine that today's re-wording made sharper
rather than smaller:** `VG1070` asks for `--ignore-scripts` on `npm ci` without reading `.npmrc`. One
app commits `.npmrc` with `ignore-scripts=true`, says so in a comment above each `npm ci`, and
follows each with a `rebuild:native` step that re-enables scripts for exactly three packages, with a
licence check that fails the build if that set drifts either way. Narrowing the title to name the flag
made the miss more pointed. Added to `## Open`.


**2026-11-13 — `VG011` called an argv list "command injection", 0-for-6.** The vendored pattern's
last alternative is `.*(?:req\.|request\.|params\.|body\.|input|argv)`, so *any* argument
mentioning `argv`, or merely containing the substring `input`, turns a command runner into a
`critical`. What it fired on included `subprocess.run(["make", "-C", sys.argv[1], target])` — the
form Python's own documentation recommends, **precisely because it never reaches a shell**.

The fix keys on the thing the rule's name depends on: **is a shell in the way at all?** Command
injection needs something to read `;`, `|` and `$(` and act on them. `subprocess.run([…])` execs
`make` directly, so a `target` of `x; rm -rf /` is one literal argument named `x; rm -rf /`. So:
`os.system`, `os.popen`, `shell_exec` and `child_process.exec` always have a shell and always report;
anything passing `shell=True` or `shell: true` has asked for one and reports; an argv form without it
does not. Unrecognised shapes **keep** the finding, because missing a real injection costs more than
one more read of a call that turns out to be fine.

It also fixes a second class nobody reported: `.exec(` matches this pattern just as well on
`re.exec(req.body.q)`, and `RegExp.prototype.exec` is not command execution. That one needs the
`child_process` import to be present in the file before an `exec`/`execSync` call counts.

**What it deliberately does not do is relabel the residual risk away.** An argv call still carries
*argument* injection — a `target` of `--output=/etc/passwd` is a flag `make` will honour. Real class,
different fix (`--`, or validation). It is not command injection, and reporting it as such at
`critical` is the specific thing that teaches people to skip the tier.

Verified both directions on fixtures: 5 genuine cases kept (`os.system`, `shell=True` on `run` and
`Popen`, `cp.execSync` with a template literal, and `spawn` with `shell: true` — the last one proving
it keys on the option and not the function name), and 3 false positives gone (list-form
`subprocess.run`, `spawnSync` with an argv array, `RegExp.exec`). **Independently corroborated:** the
auditor had already marked all 6 of its `VG011` rows `false-positive` for this exact reason, and swept
all 555 first-party `.py` files for `shell=True` without finding a real occurrence.

Two things went wrong on the way, both worth keeping:

- **My own new test passed vacuously.** The "unrecognised runner keeps its finding" case used a PHP
  `shell_exec` fixture, and PHP is not in `VG011`'s language list (`javascript, typescript, python,
  go, shell`), so the file was never read and the test asserted nothing. It is now a direct call on
  the function, which is honest about the fact that the vendored pattern cannot actually produce that
  shape — every callee it can match is one the new code recognises.
- **The first version rescanned the whole file for `child_process` on every match**, which is
  quadratic on a large file — the exact shape this scanner has a linear-time matcher and a budget to
  avoid, reintroduced inside a guard. A one-entry cache fixes it, and the doc comment says why it is
  there so nobody removes it as a micro-optimisation.

`shellIsInvolved` lives in `src/scanners/shell-exec.ts` and **imports nothing on purpose**. The
obvious alternative — importing `callArgs` from `community-guards.ts`, which imports this — is an
import cycle, and this ships as **one bundled file**, where a cycle can leave a binding `undefined`
at module-init time instead of failing loudly. The caller passes the argument text in as a callback
instead.


**2026-11-13 — `VG414` was named for a vulnerability it does not find: SSTI, at `critical`,
0-for-10.** The two are genuinely different and the distinction is the whole fix:

- **SSTI** is user input becoming part of the **template source**, so the engine evaluates
  attacker-written template expressions. `render_template_string("Hello " + name)` with a `name` of
  `{{7*7}}` returns `Hello 49`, and from there Jinja2's object graph reaches `os.system`. That is
  remote code execution, and `critical` is right for it.
- **What the pattern actually matches** is `<%- x %>`, `{{{ x }}}` and `{{ x | safe }}` — a
  developer-written template rendering a **value** without HTML-escaping it. The template is not
  attacker-controlled and the value is never evaluated as template syntax. The worst case is XSS.

The tell that this is a defect and not a difference of opinion: upstream's own *description* already
describes the mechanism correctly. It then overreaches with "JavaScript that executes **server-side**",
which this shape cannot do — and that sentence is what makes the name look justified. Both are fixed.

Severity moves `critical` → `high`, and that is a **class** correction rather than a threshold tweak:
`critical` was carrying SSTI's code-execution worst case, which this cannot reach. It stops at `high`
deliberately. An unescaped value an attacker can reach is real XSS, and the 0-for-10 means those ten
values were developer-controlled — which the rule cannot see, and which is precisely the one thing a
reader has to check. Demoting further on ten samples I have not read would be loosening a threshold
to make findings go away, which is the one thing the release skill forbids outright.

The fix text needed work too, because "escape it" is useless advice for a rendered-Markdown field.
It now says that where the value really is HTML, the escaping is not what should change: sanitise
first and keep the chain visible — `{{ body | markdown | sanitize | safe }}`, or DOMPurify /
`rehype-sanitize` upstream — because **an allow-list sanitiser is the control and `| safe` only says
escaping was skipped.**

`SEVERITY_ADJUSTERS` moved to `src/scanners/community-severity.ts`, which makes the calibration layer
four files that each answer one kind of defect — words, pattern, context, severity — and took
`community.ts` from 676 to **653** rather than raising a ceiling 19 lines. Its header states the bar,
because a severity file is the easiest of the four to abuse: *what does not qualify is a severity that
produces more findings than someone wants to read.* Six months on, a quietening and a correction look
identical, so every entry says which class it is reasoning about and why.

**The self-scan then caught the rule firing on its own remediation text**, which is worth recording
because it is the second time this exact shape has happened here. The first version of the fix
illustrated the safe chain with a complete `{{ body | markdown | sanitize | safe }}`; `VG414` read
its own advice string in `community-text.ts:53`, reported it at `high`, and the repo's self-scan
dropped from 🟢 CLEAR to 🟡 CONDITIONAL. The rule was right and the text was wrong — **advice about a
pattern tends to contain that pattern**, the same way a credential-shaped literal once landed in a
source comment. Fixing the *rule* to tolerate this repo's documentation would be shaping the ruleset
around this repo, which is the one thing it must not be shaped around, so the example moved into prose
and the libraries are named instead. There is now a test that runs the vendored pattern over every
field of `TEXT_FIXES.VG414` and fails if any of them trips it, checked non-vacuous against the
original string.

Tests assert the published-rule reason reaches the **report** (a reader seeing `high` where the rule
says `critical` is owed it there, not in a source file they will never open), that all three
syntaxes still match so it is a re-label and not a narrowing, and that `GUARDVIBE_RULES` still holds
the untouched vendored name and `critical` — so re-vendoring stays a straight overwrite.


**2026-11-13 — `VG014` was the `CTS001` mistake a second time, and the auditor said so before I
did.** 24 rows, all `false-positive`, and **21 already `low`** — the path classifier saw every one of
them. The entry said "cannot see a test harness"; what it had was 21 demotions read as 21 unfixed
findings. Struck, like `CTS001`. My own measurement before the data arrived said the same thing:
`test/`, `tests/`, `__tests__/`, `*.test.ts`, `*.spec.ts`, `e2e/`, `cypress/`, `playwright/`,
`testdata/`, `_test.go`, `test_*.py`, `conftest.py` and `mocks/` all classify `non-production`
already. **Asking for rows twice beat writing a fix twice**, and both times the data refuted the
entry rather than confirming it.

**One real gap came out of it, and it was worth more than the finding that exposed it.** A harness
named `<something>-test.mjs` — hyphen, not dot — matches no file pattern, and such a file usually sits
in `scripts/`, which demotes only one step, so a finding in a test harness arrived at `high`. The
count is what made it worth fixing: **38 files across the portfolio carry that shape, 23 of them in
one app, and only one had ever produced a finding.** The other 37 were a standing exposure for every
rule that demotes on a harness path. Go's `_test.go` was already in the strong list for exactly this
reason; this is the same convention everywhere else, now covering `[-_]test.{mjs,cjs,js,jsx,ts,tsx,py}`.

Before demoting anything I read the files: a smoke test with its own `assert()`, a
scoring-verification harness, a round-trip-cost harness — all run by name, none shipped. And the
exception is listed explicitly rather than hidden in a lookahead, because **A/B testing is a
production feature and `ab-test.ts` is what it gets called**; demoting that would turn a real finding
in request-handling code into a `low`, which is the expensive direction to be wrong in. Tests cover
`ab-test`, `a-b-test`, `split-test`, `multivariate-test`, and separately `latest.ts`, `protest.ts`,
`contest.js` and `attest.ts` — the separator is the whole signal.

**Not fixed, deliberately: `setupTests.ts` / `jest.setup.js` / `vitest.setup.ts` classify as
`production`.** They are harness files by any reading, and I suspected them from my own measurement
— but the auditor checked and there are **zero instances of any of them** anywhere under
`/Users/Shared`. So there is no evidence to calibrate against, and a demotion added on principle is
one I cannot verify in either direction. Recorded here so it is not re-litigated from scratch:
absence in one portfolio is not absence in the world, and if a real instance turns up this is a
one-line fix.

**2026-11-13 — two of my own rules described the same CVE, contradicted each other, and the wrong one
was the `critical`.** Reported as two unjudged `critical` rows that had sat for five days, which
briefly looked like the answer to "is `critical` ever used for something real". It was not — it was
this:

- **`VG1044`** (`high`) — 0.79.0 through 0.91.0, the local-filesystem Memory Tool, names both GHSAs
  and both CVE ids, fix 0.81.0 / 0.91.1. **Correct.**
- **`VG921`** (`critical`) — "versions before 0.81.0 … sandbox escape … access the host system, read
  files, and **execute arbitrary commands**." Wrong three ways.

I verified the advisory myself rather than from either rule's text, which is the only reason this is
actionable: **CVE-2026-34451 / GHSA-5474-4w2j-mq4c affects 0.79.0 up to 0.81.0**, CVSS **5.4 medium**,
a prefix check in the Memory Tool that omitted a trailing separator so a sibling directory
(`memory-evil` beside `memory`) passed validation — and reachable only by a project that uses that
tool at all.

So `VG921`'s pattern, `0\.(?:[0-7]\d|80)\.\d+`, matches **0.0.x through 0.80.x — the entire version
history before the vulnerability existed.** Its overlap with the truth is two minor versions out of
eighty-one. Measured on two real manifests declaring `^0.52.0` and `^0.39.0`: both matched, neither
can resolve into 0.79.x for a `0.x` package, both false. And the description overstates a
sibling-directory path escape into host-level arbitrary command execution — **the same overreach
removed from `VG414` today, for the same reason.** A rule that calls a medium path traversal a
critical RCE is how a `critical` tier stops being read.

Withheld rather than re-pointed: `VG1044` already owns the subject and states it better, and running
both would double-report one CVE. Verified a genuinely affected `0.79.5` still reports — once, from
`VG1044`, at `high`, naming the advisory and the 0.91.1 fix. A test asserts the withholding reason
carries the verified range, and a non-vacuity test confirms `VG921` really would fire on `^0.52.0`
without it.

While doing it the summary line turned out to be lying slightly: it said *"N withheld as noisy"*, and
this one is withheld for being **wrong**, not loud. Now "withheld as unusable as written".

**And the count guard caught me twice, the second time because I checked the wrong file.** Withholding
a rule changes the active count, which the README states — so `audit-coverage.test.js` failed, as it
should. I fixed "of which **431** run" → 430, re-ran *`rules-audit.test.js`*, saw it green, and said
the test passed. That is a different file; the assertion lives in `audit-coverage.test.js` and I had
not run it. It was still failing, because **the README states the active count in two places** and
the test reads both — the second is "the 431 vendored GuardVibe rules that remain", 300 lines further
down. Exactly the shape this repo already has a scar from: the landing page said `v0.8.0` through five
releases because the version check read the README and one example. A number in two places stays
wrong in one of them, and a green run from the wrong file is indistinguishable from a green run.

`SUPERSEDED`, `WITHHELD` and `MANIFEST_ONLY` moved to `src/scanners/community-roster.ts` — the fifth
and bluntest calibration layer, deciding whether a rule is consulted at all rather than what it says,
matches, survives or scores. `community.ts` **653 → 501**, so it began the day at 2,973 and ends at
501 across three splits, each verified output-identical.

**2026-12-23 — an MCP server, and a full self-audit that found the scanner reporting `clear` on
real holes in every area it covers.** `cleartoship --mcp` (`src/mcp.ts`, `src/mcp-triage.ts`) serves
the scanner over stdio JSON-RPC with no SDK — the protocol is four request methods, and a sixth
runtime dependency in a security tool whose standalone build has zero is supply-chain surface for
nothing. Tools: `scan` (an absolute path only — a relative one would resolve against wherever the
client launched the server, which the caller cannot see — with the CLI's options, `format` and a
`max_findings` cap that never touches the counts) and `triage_guide`, plus a `triage` prompt: the
read-the-code-behind-each-finding method this file has been practising since 0.8.0, written for a
model meeting it cold in someone else's repository. It works from the single-file bundle too
(`node cleartoship.mjs --mcp`, still 0 dependencies). `test/mcp.test.js`, 10 cases, all green,
including that stdout carries nothing but protocol and that a bad argument is a tool error rather
than a scan of somewhere else. Writing the server's own wording caught two things I would have
shipped wrong: `offline` does **not** make a run incomplete (the registry checks are listed as
skipped in `checks`, which the MCP payload now returns), and `clear` allows medium findings.

The audit ran five independent reviewers over the five areas, each required to reproduce every
claim against the built CLI on a fixture and to check this file and `test/` first. **44 reproduced
defects, none previously recorded**; I re-ran the most severe in each area myself and every one
reproduced. The headline is not precision but recall — the failure this project names as the worst
one, "reporting clean on code it never read", turned up in all five: an inline PEM private key
(`clear`), `ALTER POLICY … USING (true)` granting anon writes (`clear`), a route that re-exports its
handler (`clear`, with the auth check *passed*), a committed file hidden by a `.gitignore` once the
scan is rooted one directory below `.git` (`clear`), and online OSV lookups that hide a vulnerable
workspace dependency `--offline` reports. The list is under `## Open`. Also closed: the one real
bugdetect finding (an unused import in `linear-regex.ts`). Local test run: 278/287 + 10 new; the 9
failures are the session sandbox refusing to write or read `.env*` fixture files, not code — they
need a run outside it (or CI) before anything here ships.

**2026-12-23, later — the first eleven audit items fixed, most severe first.** Private keys
(item 1: judged on the PEM body, and `.pem`/`.p8`/`id_*` files read at all), six RLS items (9–11,
16, 17's `IF EXISTS ONLY`: `ALTER POLICY` modelled, the splitter fixed for `E'…'` and nested
comments, migrations replayed in numeric order), and four CTS001 items: imported route handlers
followed into their own file (18), Mongoose/Firebase/Prisma-raw/knex writes recognised (19), a
named admin accessor (`const a = getAuth(); a.deleteUser(uid)`) no longer credited as auth (20),
and public-by-design judged on the endpoint's own last segment so `admin/leads` and
`users/[id]/login-as` are no longer waved through (21). Every fix has a look-alike that must stay
clean, and each new test was run against the unfixed build first and failed there. For 20 and 21 the
old and new builds were also run over 46 local apps: 56 CTS001 findings in both, none added or lost.
CI green on every push but one: 45b3b44 shipped a `noUncheckedIndexedAccess` error that the
local build printed and I had silenced (`npm run build >/dev/null`); tsc still emitted, so the
tests passed. Fixed in 1d832d5; the build's exit status is now checked before each commit. Then
the walk (24, 25): a scan rooted below `.git` finds the repository's index again, and `vendor`,
`build`, `out` … under a router directory are read as the URL segments they are.
Then which version OSV is asked about (2, 8): it was resolved by package name from the root
lockfile only, first entry wins, and deduped by name across manifests, so a workspace's own
vulnerable pin was never queried and a transitive copy could stand in for the direct one; and the
vendored CVE rules stood down run-wide once OSV answered for anything, so `--offline` reported
what the online run hid. An online corpus run was not possible from the session sandbox (Node's
`fetch` does not use its proxy, so every lookup failed and the comparison came back vacuously
"unchanged" — caught by checking that OSV had answered at all). The comparison was redone with
the network stubbed in-process, recording every query instead.
Python (3, 4) followed: `pyproject.toml` dependencies had never carried a version, so not one
was ever sent to OSV, and requirement lines that install from a URL were looked up on PyPI by
whatever word came first.
RLS 12–15 closed the SQL area: function grants and revokes read whole (roles, every listed
function, balanced arguments, schema-wide grants), ALTER FUNCTION and invoker replacements,
function attributes read with the body blanked, a view ledger judged after the replay, and table
renames. The corpus check on 12 is what caught that one migration kept in three copies would
report its grant three times; repeated grants now merge.
Agent rules: CTS083 no longer takes a `confirm` field of the tool's own input schema, or an
`Authorization` header, for a person approving (31); and VG010's mismatched-quote `%` branch is
fixed (the reproduced part of 35; the Python precision work remains, to be measured first).
Scan core (26–30): an ignored symlink no longer hides its target, suppressions need a real
comment, a named path outside the root is not read, three vacuous "clear"s are not clear any
more, and SARIF URIs are URIs. One slip on the way: a test-file filter that matched nothing left
`node --test` with no arguments, and it began running third-party test files under the gitignored
`_reference/` before it was stopped; it wrote nothing (checked), and the filters use `xargs` now.
Agent rules (32–34): argv `spawn`/`execFile` no longer read as a shell, while the program they
run still counts; model taint survives `JSON.parse`; database drivers, `child_process` aliases,
`promisify(exec)` and bare `Function()` are sinks; texts, chat posts and remote DELETEs are
actions a tool cannot take back. The Python gap (34) is now stated, not closed.
Dependencies (5–7): optional and peer dependencies are runtime; the upgrade advice is the fix
for the installed line (it said "upgrade next 14.1.0 to 13.5.9", or gave a git SHA); a Postgres
password containing the word "secret" is no longer taken for a placeholder.
Auth and paths (22–23): a cron route is no longer cleared by reading any header, and a route in
a monorepo app or in a folder named like tooling or a test keeps its severity. The first cut
counted only bare test-folder names under a route root, which an existing test caught
(`app/e2e-tests/` is tests); affixes naming a kind of test count again.
Locally the same 9 sandbox-only `.env` failures throughout.

**2026-12-25: nine false clears from an outside judge pass, fixed.** `bugdetector` ran a judge
over a scratch clone at `69eb30b` and reported four projects with a real problem that came out
CLEAR TO SHIP, exit 0. All four reproduced here with keys generated at run time, as did four of
the judge's lesser claims; one (HIGH exits 0 under the default gate) is the documented threshold
and was not taken as a defect, and one (CTS032 and a `.git` above the root) could not be run here.
Client components: CTS040 skipped every secret-looking name as "covered by CTS033", and CTS033
knew three names, so `process.env.JWT_SECRET` in a `'use client'` file got nothing while
`ANALYTICS_HOST` got HIGH; both now share one test (`secret-names.ts`). The directive itself was
looked for in the first 400 characters, so a licence header hid it (`isClientModule` skips
leading comments, four call sites), and CTS045 judged only the first `dangerouslyAllowBrowser` in
a file, so a comment warning against the flag hid the line that set it.
Scan root: a lone directory argument inside the cwd kept the cwd as root, so `examples/shop`
scanned from its parent, or by absolute path from `/`, had every file judged as living under
`examples/`, and a live key was a fixture's. It is the root now unless the cwd is itself a
project (a manifest, or inside a repository) that contains it.
Walk: a project of only `.java`, one of `.properties` and extensionless scripts, and an empty
directory were each "all checks passed, 0 files". File types not read are tallied by extension
on their own line, a run that opened no file is incomplete (exit 3), and `C.TS` is read.
Fixture paths: the secrets scanner had its own any-depth folder list and never got the
route-root rule of 2026-11-12, so a database password in `app/examples/route.ts` was `low`. A
path is a fixture now only when that list and `pathClass` agree. The same list outside a route
root (`src/api/v1/specs/`) still demotes; that half is a product decision and is open below.
Smaller: a bad argument exits 2, not 1; a scanner that reported itself incomplete prints
`! PARTIAL`, not `✔ PASS`; `sb_secret_` has a test (lowering its severity to `info` passed the
suite before); two fixture symlinks with this machine's absolute path are no longer tracked.
Twelve tests in `test/pilot-dec25.test.js`, each seen failing before its fix, each with a
look-alike that must keep its old result. 352 of 361 pass locally; the other 9 are the
sandbox-only `.env` failures, which means `scan.test.js` and `server-actions.test.js` have not
run against any of this.
That run was then made by the `bugdetector` session, outside the sandbox, on a fresh clone at
`97335e6`: it reports 442 tests, 442 pass, both files included. Reported to this session, not
seen by it. Anything committed after `97335e6` that touches code needs the same run again.

**2026-12-25, later: the decisions the pilot left open, built.** Relayed by `bugdetector` as
Murtaza's, the same day. *A folder name no longer demotes a credential value, anywhere*: the
morning's fix covered route roots only, and an AWS key in `src/api/v1/specs/handler.ts` was
still `low`, exit 0. CTS030 and the gitleaks rules now demote only on the file's own name
(`*.test.*`, `*.spec.*`, `_test.go`, `conftest.py`, `.env.example`, README and its kin); the
name-based rules (CTS031, CTS040, CTS045) still use the folder judgement, since they report no
value. One existing test pinned the old behaviour and was rewritten, not deleted:
`testdata/config/sample.txt` is critical now, `detect_test.go` still low. The vendored VG003
keeps its own placement (`low` under `specs/`), which no longer matters to the verdict because
CTS030 holds it. Whether a *file* name should keep demoting was not part of the decision and is
the one thing to confirm. *JVM source and config text are read*: `.java`, `.kt`, `.gradle`,
`.properties`, `.ini`, `.cfg`, `.conf`, `.xml`, as text for the credential patterns. Found on
the way and left alone: a quoted key on a `//` line is reported in every language, TypeScript
included, because the comment test stops at the quote. *High findings that do not fail a run
are said so* on stderr with the flag that would; the default gate moves to `high` only in a
major version (under "Later"). *Tests that need a file named `.env` skip with that reason*
where one cannot be made (`NO_DOTENV` in `fixture-setup.js`): 50 skip in this session's
sandbox, 395 pass, none fail, where 9 used to fail and two files died at import. The pilot
section is gone from this file because every line in it is done. The full suite was then
run outside the sandbox by the `bugdetector` session on a fresh clone at `0430a8e`: it reports
445 of 445, none skipped. Reported to this session, not seen by it. Nothing after `69eb30b` is
pushed.

**2026-12-25, last: the push was refused, and the commits were rewritten.** GitHub's push
protection read one line of `test/pilot-dec25.test.js` as a live Stripe key: the filler for the
250-match cap test, `sk_live_` followed by 24 capital X, written out whole. Every other
key-shaped value in that file was already built at run time; this one was not. Nothing was
pushed, so the 13 local commits were rewritten to build it (and two `AKIA` look-alikes) with
`.repeat()`, and `git log -p origin/main..HEAD` now holds no `sk_live_` followed by eight or
more letters or digits. The rewrite changed every commit id: `97335e6` above is now `3a45966`
and `0430a8e` is now `08590e2`, the same trees but for those three lines. Suite after the
rewrite, in this session's sandbox: 445 tests, 395 pass, 0 fail, 50 skipped. The two
out-of-sandbox runs above were on the old ids and have to be repeated on the new ones.

**2026-12-25, pushed.** `main` on GitHub is at `360262c`, checked from this session with
`git ls-remote`. The `bugdetector` session pushed it after a fresh single-branch clone passed
445 of 445 outside the sandbox with none skipped, and reports CI and the Action integration
test green; those three are reported to this session, not seen by it.

**2026-12-25, after the push: a file's own name no longer demotes a secret either.** The
folder fix had left one demotion standing: a credential in `pay.test.ts`, `pay_test.go`,
`conftest.py`, `.env.example` or `README.md` was `low`, on the file's name alone. Decided the
same way as the folders: a real-looking value is full severity in every file, and the one
test of "looks real" is the placeholder test that already ran before any of this
(`isPlaceholder` in `secrets.ts`), which drops a stand-in outright. So the name check
(`isFixtureFileName`, and the `.example`/`.sample`/`.template` test beside it) is deleted, not
re-pointed, and so is the "severity is reduced" sentence in CTS030 and `GL-*` details. One new
test: a run-time-built Stripe-shaped key in each of twelve file names (`*.test.*`, `*.spec.*`,
`*.stories.*`, `*.fixture.*`, `_test.go`, `test_*.py`, `conftest.py`, `.env.example`,
`.env.sample`, `README.md`, `CHANGELOG.md`, `docs/setup.md`) is critical and exits 1; three
stand-ins in the same files report nothing and exit 0; an ordinary file and a local database
URL are as before. Two older tests asserted the `low` and were changed to `critical`. With the
old code put back, exactly those three tests fail; with the fix, none. Suite in this
session's sandbox: 446 tests, 396 pass, 0 fail, 50 skipped. Then pushed as `b2e7690` by the
`bugdetector` session (head checked from here with `git ls-remote`), which reports 446 of 446
outside the sandbox on a fresh clone, none skipped, and CI and the Action test green. It is stricter and unreleased: the README says so under "Behaviour change after

**2026-12-25, the rule turned on this repository's own tests.** A whole-repo scan, tests
included, then reported twelve credential findings in four test files: ten CTS030 (nine
critical, one high) and two `GL-*`. All were long-standing fakes written out whole: a
Stripe-shaped key (four places), an OpenAI-shaped one, a GitHub token, an npm token, a Linear
key, a Google API key, a Postgres URL with a password, and the OpenSSH armour lines around a
generated key body. Until today the file or folder name had made every one of them `low`.
Each is now joined from two string pieces at run time, so the values the tests use are
unchanged and no source line holds a whole one. After: the same scan reports no CTS030 and no
`GL-*` anywhere in the repository; suite in this session's sandbox 446 tests, 396 pass, 0
fail, 50 skipped. The fixture builder's `.env` values are among those changed and only run
outside the sandbox; the `bugdetector` session ran them on a fresh clone and reports 446 of
446, none skipped (pushed as `f755e13`). The CI self-scan does not read `test/`, which
is why CI stayed green.
0.13.14", and the next release notes have to carry it (there is no CHANGELOG file here).

**2026-12-25, last: 29 findings from the reusable-kits audit, fixed.** That session took
three pieces of this repo into kits, audited them line by line and listed 29 bugs
(`registry/outbox/cleartoship.md` in `reusable`); Murtaza said yes to fixing them here. All three
pieces were read first: the two most serious rows were true as written. *Redaction (14 rows,
`test/kits-redact.test.js`, 12 tests, 11 failing before):* one masking rule now (`maskSecret`, in
`entropy.ts`; `redactCredential` calls it) shows at most three-eighths of a value and at most
one character of a short one, where a 15-character secret showed 12 and one of six or fewer
showed whole; short URL passwords and ones containing `@` are found; a key past the old 8 KB cut
on a long line is found (windows, 1 MB cap, the slow vendored rules on the first window only,
255 ms for 1 MB); masking is one pass, so a mask is never masked again (`sk-proj-`); a snippet cut
with no ellipsis is masked; a lower-case hyphenated phrase that starts with `sk-` is not a key; `max_tokens`,
`token_type`, `password_min_length` are not credentials; entropy counts code points; a meta key
named `password` is masked whatever its value; Google keys ending in `-` or `_` and Slack `xoxe`
tokens are found; a quoted password with spaces is found. *MCP (8 rows, `test/kits-mcp.test.js`,
9 tests, all failing before):* stdout carries only protocol (`process.stdout.write` and
`console.debug` are pointed at stderr on the real stdout, and everything is put back when the
server ends, where before nothing was restored); `ping` and cancellation are answered at once;
a cancelled request is not run or answered; a notification is never answered; batches, a missing
`jsonrpc` and boolean or object ids are -32600 and a client's own response is ignored; a line over
8 MiB is refused instead of held; U+2028/2029 are escaped and NaN/Infinity is an error; an EPIPE on
the output ends the server (`mcp-transport.ts` split out to stay under the size ceiling).
*Deploy workflow (7 rows, `test/deploy-check.test.js`):* the version checks moved out of inline
shell into `scripts/deploy-check.mjs`, which reads `wrangler deployments status --json`, fails the
job before anything deploys when the live version cannot be read (a `first_deploy` input says
otherwise), compares the live version with the one wrangler's output file says this job uploaded,
and treats a gradual deployment as not settled; no `${{ }}` inside a script; `timeout-minutes: 30`,
90 s on wrangler, `--max-time` on every `curl`; `npm exec --no -- wrangler` instead of `npx`; the
`whoami` message says what `whoami` proves. **Not seen running:** the workflow itself needs the
Cloudflare token, so only the script's logic (with a pretend wrangler) and the workflow's shape
were tested, and `actionlint` passes. The JSON shape of `deployments status --json` follows the
kit's audit and wrangler's own `--help`, not a live answer; the first push to `main` that
touches `site/` is the real test, and if the shape is wrong the job stops before deploying,
not after. Suite in this session's sandbox: 472 tests, 422 pass, 0 fail, 50 skipped; pushed as
`64944e9` (checked from here with `git ls-remote`). Not seen from here: CI on that push, and a run of
the suite outside the sandbox. None of the three commits touches `site/`, so the deploy workflow
did not run; its first run, and the first live test of the `wrangler` JSON shape, is the next
push that does or a manual run. The kits section that tracked these is gone, every line done.

**2026-12-25, a skill for using the scanner from other apps.** The CLI (`bin`), the MCP server (`--mcp`, tools `scan` and `triage_guide`) and the GitHub Action already existed; what was missing was a skill telling another app's session when to scan and how to read the result. `skills/cleartoship/SKILL.md` is that: run the `scan` tool or the CLI, read the verdict and exit codes (an incomplete run is never clear, `3` is not a pass), triage before fixing, never hide a finding to pass, and report a false positive with an anonymised reproduction. It lives in `skills/`, not `.claude/skills/`, because the sandbox does not allow writes there; at that point nothing was installed (see the 2026-12-26 paragraph on the install). The new file scans clear (1 file, offline). The CLI-on-PATH line assumes an install the README describes; whether the package is on npm was not checked. Local commit, not pushed.

**2026-12-26, three new checks, and two things the self-scan showed.** The kits audit's four classes were offered as candidate checks; two were taken. CTS086 (high/medium) is a `run:` script with `github.head_ref` or a workflow input pasted in through `${{ }}`; VG214 already covers issue and PR titles, so it was not repeated. A first version also took `steps.*.outputs.*` and `needs.*.outputs.*`; on this repo's own workflows it reported fifteen, every one a verdict or a count from its own action, so those were dropped rather than shipped as noise (test C1b holds that). CTS087 (low) is a job with no `timeout-minutes`; it found ten of this repo's own jobs, and all ten now carry one (20 to 30 minutes), `actionlint` clean. CTS088 (medium) is a file that imports `StdioServerTransport` and also calls `console.log/info/debug` or `process.stdout.write`; a stdio server written without the SDK is not recognised, and the README says so. Not taken: partial secret masking and masking only the first part of a text (class 1 and 2: how a helper is written varies too much to name without false positives), and `npx` that may download a tool (an ordinary, correct pattern). Eight tests in `test/ci-mcp-rules.test.js`. Separately, the CI self-scan includes `TODO.md`, and the text pushed in `64944e9` held a lower-case hyphenated `sk-` phrase that CTS030 reads as an OpenAI key, so the self-scan very likely failed on that push and on the two after it; that sentence is reworded. CTS030 flagging such a phrase is itself a false positive for outside users (the redaction path skips it, the scanner does not) and is open below. Also today: `CHANGELOG.md` holds a draft entry for the changes after 0.13.14; a `scan` call through the MCP server (the path wired into the user configuration) returned CTS086 and CTS087 on a test workflow; the leftover `refs/original/` backup ref is deleted. None of this was seen in CI from here, and the full suite was not run outside the sandbox.

**2026-12-26, CTS030 no longer reads a tutorial slug as an OpenAI key.** The detector took any `sk-` followed by 24 or more letters, digits, `_` or `-`, so a lower-case hyphenated phrase in prose (a course or package name) was a critical finding; the redaction code already skipped these and the detector did not. The one rule (`SK_SLUG`, now in `src/utils/entropy.ts`) is used by both, and `isPlaceholder` applies it. A first version also hid an all-lower-case key under a real prefix: the existing Anthropic-key test failed, which is how that showed. It now never applies to `sk-ant-`, `sk-proj-` or `sk-svcacct-`. `test/sk-slug.test.js`: the phrase in prose and in a string is clear on the new code and was reported on the old; five key shapes (project, older, with an underscore, lower-case under `sk-ant-` and `sk-proj-`) still fire. Suite 432 pass, 0 fail, 50 skipped; self-scan exit 0. Not seen in CI. Known edge: a real key that is entirely lower-case with three or more hyphens and no real prefix would be dropped; no provider issues one.

**2026-12-26, VG405 no longer reports headers hoisted above `headers()`.** The vendored pattern looks for `X-Frame-Options`, `Strict-Transport-Security` or `Content-Security-Policy` only after `return [`, so a config that builds them in a const above the function (the usual way to share them) was reported as having none. Reported by another session on 2026-12-25, reproduced here the same day, fixed as a match guard in `community-guards.ts`: any of the three names anywhere in the file withdraws the finding, which is what the rule's own lookahead already accepted after the return. `test/vg405-hoisted.test.js`: the hoisted config was reported on the old code and is clear now; inline headers are clear; a `headers()` with none of the three is still reported. A header list imported from another file is still not seen, so that case still reports. Guard count in the README 29 to 30, and the guards file's ceiling 986 to 990 with the reason in `file-size-ceilings.txt`. Not seen in CI.


**2026-12-26, the skill and the MCP server are installed on the maintainer's machine, and what was verified.** Outside this repo, at the maintainer's request: a copy of `skills/cleartoship/SKILL.md` was placed in the user-level Claude Code skills folder, and the MCP server was added to the user-level configuration (`claude mcp add cleartoship -s user`, running `dist/cli.js --mcp`), so new sessions in any app get the skill and the `scan` tool; open sessions need a restart. Both writes were blocked by the sandbox and run once outside it, each at the maintainer's explicit yes. Two upkeep costs follow: the installed skill is a separate copy and must be re-copied when `skills/cleartoship/SKILL.md` changes, and the MCP server runs whatever `dist/` holds, so `npm run build` is needed after source changes or other apps scan with an old build. A `scan` call through the server returned CTS086 and CTS087 on a test workflow. `package.json` `files` does not include `skills/`, so the npm package does not carry the skill. Verified: CI green on `f04935e` (read from the public run list, since `gh` cannot run in the sandbox), and a full `npm test` run by the maintainer outside the sandbox: 485 tests, 485 pass, 0 skipped, which is the first run where the 50 `.env`-dependent tests ran. CI had failed once, on `6331314`, because the self-scan reads this file and a sentence in it held a key-shaped phrase; the lesson is now in `CLAUDE.md`.

## Open


- **Self-audit 2026-12-23: 44 reproduced defects.** Every item was reproduced on a fixture with the
  built CLI; ★ = re-reproduced independently. FN = reported clean, FP = reported wrongly. Ordered
  within each area by harm. Fix each with a test that also pins a look-alike that must keep firing.

  **Still open (as of 2026-12-23: 32 of the 44 are fixed, 19 and 30 with a remainder; details under each number below):**
  - [ ] 17 — RLS: only schema `public` is checked (exposed schemas in `config.toml` ignored); the
        CTS017 substring test skips a table named `sequence_*` / `*function*`.
  - [ ] 19 (rest) — no method-only fallback for actions (`supabase.rpc(…)` alone);
        `$queryRawUnsafe('DELETE …')` text is not read.
  - [ ] 30 (rest) — a file-less SARIF result now has no `locations`: valid SARIF 2.1.0, but not yet
        checked against GitHub's code-scanning upload.
  - [ ] 34 (rest) — CTS080–085 for Python agent code (`openai`, `anthropic`, `langchain`). Now
        reported as not covered; still not checked. Measure on real code first.
  - [ ] 35 (rest) — VG010's Python false positives (guard credits are backtick-only) and the
        400-char statement window. Reproduce the rows before building (rows-first rule).
  - [ ] 36–44 (lower; the audit grouped these, split here by what each one is):
    - [ ] GraphQL, redis and URL strings tripping VG010's weak SQL keywords.
    - [ ] `ORDER BY ${sort}` credited by a bind parameter elsewhere in the statement.
    - [ ] f-string, `.format` and triple-quoted (`"""`) VG010 false-negative variants.
    - [ ] One OSV advisory counted twice.
    - [ ] `preprepare` / `postprepare` script hooks not read.
    - [ ] Two secret maskers give different masks for the same value (no leak: six raw secrets
          grepped across all five output formats, zero hits).
    - (Not a defect: a network failure is correctly reported as incomplete, verified.)

  *Secrets and dependencies*
  1. ~~★ FN critical — every PEM private key discarded as a placeholder~~ **Fixed 2026-12-23.**
     `REPEATED_RUN` matched the `-----` armour. Both rules now judge the key *body*
     (`pemBlockIsPlaceholder`), not by the run test, which a real OpenSSH body (`AAAAA` length
     fields) would also fail. Fixing it exposed a second, larger gap: **the walker never opened a key
     file** — `.pem`, `.p8` and `id_rsa`/`id_ed25519` were not in its lists, so a committed
     `server.pem` was unread even with the rule fixed. Added. `.key` deliberately not: it is also
     Keynote's binary-zip extension, and every ruleset would read it as text — a content sniff would
     be the way to add it. `test/private-key.test.js`, keys generated at runtime: inline TS, PKCS#1,
     `.p8`, extensionless OpenSSH, service-account JSON all report once; `...`, `<your key>`,
     `XXXX…` bodies and a bare header in a `startsWith` check still don't. A `.pem` fixture could not
     be exercised in this session (its sandbox refuses `*.pem` writes); same `Set`, same path.
     The check lives in the new `secret-values.ts`: the first commit of this fix pushed `secrets.ts`
     and `files.ts` past their size ceilings, caught by `check-file-sizes.sh` only on the next run.
  2. ~~FN critical — online, a vulnerable workspace dependency disappears~~ **Fixed 2026-12-23**
     (`dep-versions.ts`): each manifest resolves through its nearest lockfile and its own
     `node_modules` upward, as Node does; OSV gets one query per name@version, not per name; the
     vendored CVE rules stand down only in directories OSV answered for (`CheckSummary.covers`);
     `14.x` / `^1` floor to `14.0.0` / `1.0.0`, and what still has no version is counted in the
     check's note. Not done: pnpm's per-importer versions (still name-keyed, first seen).
  3. ~~FN — `pyproject.toml` dependencies are never CVE-checked~~ **Fixed 2026-12-23**: PEP 508
     strings and Poetry tables carry their range (extras and markers dropped), `poetry.lock`,
     `uv.lock` and `Pipfile.lock` are read (PEP 503 names, nearest lockfile), Poetry dev groups and
     `[dependency-groups]` are dev, and the floor ignores `<…` and `!=…` (`!=1.0,>=2.0` was 1.0).
  4. ~~FP critical — a pip VCS line `git+https://…` is read as package `git`~~ **Fixed 2026-12-23**:
     VCS, URL, path and PEP 508 `name @ url` requirements, and Poetry `{ git/path/url = … }`, are
     not looked up. Corpus (71 projects, network stubbed): 9 change, 1138→1259 OSV queries, +124
     almost all Python projects that had sent none; the 3 dropped are a spaCy model declared
     `en_core_web_sm @ https://…whl`, which PyPI does not host — online it was a CTS020 critical
     in three apps.
  5. ~~Wrong severity — `optionalDependencies` / `peerDependencies` are treated as dev (`low`, "does
     not ship")~~ **Fixed 2026-12-23**: both are installed with the app (npm 7+ installs peers), so
     both are runtime. (The dedupe half was fixed with 2.)
  6. ~~Wrong advice — `firstFixed` takes the advisory's first `fixed` event: "upgrade next 14.1.0 to
     13.5.9", a git SHA as `fixedIn`~~ **Fixed 2026-12-23**: the fix is the `fixed` closing the range
     the installed version falls in; GIT ranges and other packages in the record are skipped; when
     the version can't be placed, the lowest fix above it, and otherwise none rather than a wrong one.
  7. ~~FN — a Postgres URL whose password contains `secret`/`password` is dropped~~ **Fixed
     2026-12-23** (`secret-placeholders.ts`): a password is a placeholder only when it is made
     wholly of tutorial words plus up to four digits (`[YOUR-PASSWORD]`, `mysecretpassword`,
     `password123`); `Prod-Secret-9fK2…` is a leak again.
     Corpus (offline, so it covers 7 only): 71 projects, no medium-or-higher change. 5 and 6 act
     on online OSV results, which the sandbox cannot reach; they rest on the stubbed tests.
  8. ~~Wrong version — a nested transitive copy stands in for the direct dependency~~ **Fixed
     2026-12-23** with 2: npm paths are looked up exactly, and yarn entries on the declared spec.
     Corpus (network stubbed, every name@version sent to OSV recorded): 13 of 46 apps change,
     614→627 queries. Spot-checked three against the apps' lockfiles; each was the old code
     reading a transitive copy (`node_modules/x/node_modules/zod` 3.22.3 for a direct 4.3.6) or
     the root lockfile for a subproject that has its own.

  *RLS / SQL*
  9. ~~★ FN critical — `ALTER POLICY` not modelled~~ **Fixed 2026-12-23** (`rls-policies.ts`
     `applyAlterPolicy`): replaces only the clauses the statement carries (`TO`, `USING`,
     `WITH CHECK`), `RENAME TO` renames, and the finding moves to the ALTER that shaped it.
  10. ~~★ FN all — splitter desyncs on `E'…\'…'` and nested `/* /* */ */`~~ **Fixed 2026-12-23**
      in `splitStatements`, and nesting in `lexSpans` for SQL. Found on the way: `blankSqlComments`
      read span ends as exclusive when they are inclusive, so it always left each comment's last
      character behind — harmless for the dialect test it feeds, now fixed.
  11. ~~★ FN/FP — migrations replayed in lexical order~~ **Fixed 2026-12-23**: `migrationOrder`
      compares digit runs as numbers; zero-padded and timestamped names sort as before.
  12. ~~FN high — CTS052: `REVOKE` ignores its `FROM` list; arity cut at the first `)`; only the first
      function in a grant read; `ALL FUNCTIONS IN SCHEMA` skipped~~ **Fixed 2026-12-23**
      (`functionTargets`, `parseRevoke` in `sql-functions.ts`): REVOKE takes off only the roles it
      names, arguments are read balanced, every listed function counts, a schema-wide grant covers
      the functions that existed when it ran, DROP FUNCTION drops the function's grants, and a
      grant given again merges into one. Corpus: 71 projects, one changed. Its first run showed the
      same anon grant three times (the migration exists in three copies), which is what made the
      merge necessary; after it, the one finding the old build gave, at the same line.
  13. ~~FP/FN — `ALTER TABLE … RENAME TO` / `SET SCHEMA` not modelled~~ **Fixed 2026-12-23**
      (`applyTableRename`, `rls-policies.ts`): the table, its RLS state and its policies move to
      the new name; a move out of `public` ends its exposure; `RENAME COLUMN` is left alone.
      Corpus: 71 projects, no medium-or-higher finding added or lost.
  14. ~~FP — CTS015/CTS052: `ALTER FUNCTION … SET search_path` and an invoker replacement don't
      clear the definer state; `set search_path` inside the body counts as pinned~~ **Fixed
      2026-12-23** (`declareFunction`, `applyAlterFunction`, `functionHeader`): every CREATE
      FUNCTION is recorded, definer or not; ALTER FUNCTION's SET/RESET search_path, SECURITY,
      RENAME TO and SET SCHEMA are applied (a rename carries its grants); attributes are read with
      the body and string literals blanked.
  15. ~~FP — CTS016 judges a view at creation, never after the replay~~ **Fixed 2026-12-23**
      (`rls-views.ts`, a view ledger like the function one): CREATE/REPLACE, DROP (lists,
      CASCADE), ALTER VIEW SET/RESET (security_invoker), RENAME TO and SET SCHEMA; bare
      `security_invoker` is true, and only the options before `AS` are read. Corpus for 14–15:
      71 projects, no medium-or-higher finding added or lost. rls.ts shrank 1219 → 1121.
  16. ~~FP critical — `DROP POLICY` case-sensitive on unquoted names~~ **Fixed 2026-12-23**
      (`policyName`: quoted keeps case, unquoted folds).
  17. Smaller: only schema `public` checked (exposed schemas in `config.toml` ignored); CTS017
      substring test skips a table named `sequence_*` / `*function*`. (`IF EXISTS ONLY` order: fixed
      2026-12-23.)

  *Server Actions / routes*
  18. ~~★ FN critical — a route whose handler is imported is not analysed~~ **Fixed 2026-12-23**
      (`route-reexports.ts`). `export { X as POST } from`, `export const POST = imported` and
      `= wrapper(imported)` are followed through the module index and the function analysed in the
      file it is written in (its imports and auth helpers, its line numbers) under the route's path
      and method — the finding says `POST /api/a` and carries `meta.route`. What cannot be followed
      — a package, `export *`, a destructured `export const { GET, POST }`, a second re-export, a
      name the target does not export — is now `incomplete`, never a pass. One level only.
  19. ~~★ FN critical — writes the verb list does not know~~ **Fixed 2026-12-23** (`write-calls.ts`):
      Mongoose `findByIdAnd*`/`findOneAndReplace|Remove`, Firebase v9 `setDoc|updateDoc|deleteDoc|addDoc`,
      Prisma `$executeRaw`/`$executeRawUnsafe` (and as a tag), Firestore `.doc(…).set`, knex
      `.where(…).del()`. `set` and `del` alone stay unrecognised (`map.set`, `params.set`,
      `redis.del` pinned clean). Adding them would have made CTS002 read `findByIdAndDelete(id)`'s
      id as a payload written whole; `writtenArgs` now names the data-carrying arguments per verb.
      Still open from the item: no method-only fallback for actions (`supabase.rpc(…)` alone), and
      `$queryRawUnsafe('DELETE …')` text is not read.
  20. ~~FN critical — `const auth = getAuth(); auth.deleteUser(uid)` credits the admin accessor~~
      **Fixed 2026-12-23** (`auth-accessor.ts`): a result bound to a never-reassigned name, every
      use of which is a method call (`a.deleteUser`, `c.users.deleteUser`), is an accessor like
      the chained form. `if (!s.userId)` and `a.verifyIdToken(…)` still count. Not done: the
      same shape inside a first-party helper (`auth-helpers.ts` walks the raw AST, no scope).
  21. ~~FN critical→low — public-by-design names match any segment and hyphen parts~~ **Fixed
      2026-12-23**: only the endpoint's own last segment counts (route groups dropped, `route.ts`
      defers to its folder), never under `admin`/`internal`/`staff`, and a hyphen part from
      `NOT_INTAKE` (`-as`, `-export`, `-delete` …) disqualifies it; `contact-us` still passes.
      Corpus: 46 local apps, 56 CTS001 before and after, no finding added or lost.
  22. ~~FN — CTS046 is cleared by any `headers.get(…)` (e.g. `user-agent`) or a bare `CRON_SECRET`
      mention~~ **Fixed 2026-12-23**: it is cleared by a secret env read together with a credential
      header (`headers.get('authorization')` or `req.headers.authorization`) or the query string.
      `x-vercel-cron` is forgeable and does not clear it.
  23. ~~Wrong severity — `ROUTE_ROOT` anchored at `^`, `DEV_TOOLING` beats route roots, affixed
      `*-test` beats them~~ **Fixed 2026-12-23**: a route root one or two folders down
      (`apps/web/app/`) counts unless a folder above it means "not shipped"; under a route root only
      a test file, a bare test folder or one affixed with a kind of test (`e2e-tests/`) is
      non-production, so `app/tools/`, `app/speed-test/` and `app/blood-tests/` are routes.
      Corpus for 22–23: 71 projects, no medium-or-higher change.

  *Scan core and outputs*
  24. ~~★ FN — scanning a subdirectory of a repo loses the tracked-file protection~~ **Fixed
      2026-12-23**: `findRepository` climbs to the first `.git` as git does, past the project root;
      only the index is read up there. `test/walk-dec23.test.js`, with an untracked ignored file
      beside the committed one that must stay unread.
  25. ~~★ FN — `SKIP_DIRS` names skipped at any depth, so `app/vendor/…` routes are never read~~
      **Fixed 2026-12-23** (`isRouteSegment`, `paths.ts`): those six names are read when an `app`,
      `pages` or `routes` directory sits above them; top-level `dist/`, `build/…/app/` and
      `node_modules` anywhere are still skipped. Corpus, items 24–25: 46 local apps, no medium-or-
      higher finding added or lost.
  26. ~~FN — an ignored symlink marks its target visited before the ignore decision~~ **Fixed
      2026-12-23**: a directory is marked visited only once the walk enters it.
  27. ~~FN — `"<!--"` earlier on a code line makes `cts-ignore` a suppression; `/* cts-ignore */
      code;` suppresses the next line~~ **Fixed 2026-12-23**: `<!-- -->` counts only in markup
      files, and the lookback walks only lines that are wholly comment.
  28. ~~Containment — an explicit `paths` entry that is a symlink out of the root is followed~~
      **Fixed 2026-12-23**: it is not walked, and the run says so and is incomplete.
  29. ~~Vacuous clear — `--only` unknown id, `--min-severity` hiding highs from the verdict, a named
      file nothing reads~~ **Fixed 2026-12-23**: an unknown `--only` id makes the run incomplete
      (`--ignore`: a warning; ids from `src/data/rule-ids.ts`, a test keeps it in step with the
      source); counts — so verdict and badge — are the whole run's, with a warning naming the highs
      `--min-severity` hid; a named file that is not read is incomplete.
  30. ~~SARIF URIs not percent-encoded; file-less findings get `uri: "."`~~ **Fixed 2026-12-23**:
      each segment is encoded, and a file-less result has no `locations` (valid SARIF 2.1.0; not
      checked against GitHub's upload, which may want one). Corpus for 26–27: 71 projects, no change.

  *Agent rules and VG010*
  31. ~~★ FN — CTS083 accepts any identifier in the tool as an approval gate, including a `confirm`
      field of the model-filled schema and an `Authorization` header~~ **Fixed 2026-12-23**
      (`agent-gate.ts`, moved out of `agent-logic.ts`): the tool's input schema and `headers` are not
      read for a gate, and neither are the execute function's parameters or reads off them
      (`args.confirm`) — the model fills those in. A gate the code calls (`requireHumanApproval`,
      `confirmWithOperator`) still stands the rule down. Corpus: 71 projects, no change.
  32. ~~FP critical — CTS084 calls `spawn('x', [modelOutput])` shell injection~~ **Fixed 2026-12-23**
      (`agent-sinks.ts`): each sink says which arguments matter. An argv call (`spawn`, `execFile`,
      `fork`) counts on the program it runs, or on every argument with `shell: true`.
  33. ~~FN — CTS084 loses taint through `JSON.parse`; DB drivers aren't SQL sinks; `promisify(exec)`,
      `require('child_process')` aliases, bare `Function(…)` missed; non-email senders not side
      effects~~ **Fixed 2026-12-23**: `JSON.parse` and other pass-throughs carry the answer; a
      database handle's `query`/`execute`/`prepare`/`exec`/`raw`/`unsafe` is a sink on its SQL text
      only (`pool.query(sql, [answer])` stays clean); `child_process` aliases, destructured names
      and `promisify` are resolved; `Function(…)` is a sink; CTS083 counts a Twilio text, a Slack
      post, `fetch(…, { method: 'DELETE' })` and `axios.delete` (a model call's
      `anthropic.messages.create` does not).
  34. ~~FN — agent rules don't run on Python at all; not documented~~ **Made visible 2026-12-23**,
      not fixed: the README says CTS080–085 read JS/TS only, and a scan that finds Python importing
      an LLM SDK says so in a warning and in the check's note. Python rules themselves remain open.
      Corpus for 32–34: 71 projects, no medium-or-higher change.
  35. ★ VG010 — the 72-of-104 critical false positives are overwhelmingly Python: every guard credit
      (params argument, `?`/`%s` placeholder, `'?'` builder) is backtick-only. Plus a pattern bug —
      the `%` branch opens on `"` and closes on the SQL `'`, so `LIKE '%…%'` with no interpolation is a
      critical. **That pattern bug is fixed (2026-12-23, `PATTERN_FIXES.VG010`: matched delimiters
      in the `%`, `.format` and `, req.` branches; `"… = '%s'" % uid` still fires). Corpus: 71
      projects, no change — none here has that shape, so the 72 false positives are the rest of
      this item.** Proposed, additive: bound the statement to the call's own arguments (the 400-char
      window also causes FNs — the next line's `$1` credits this line's concatenation); never credit a
      value-position hole; Python parity; credit same-file literal constants; matched delimiters in
      `PATTERN_FIXES.VG010`; boundaries + real SQL structure for weak verbs. Full shape table in the
      audit transcript; reproduce before building, per the rows-first rule.
  36–44. Lower: GraphQL/redis/URL strings tripping VG010 weak keywords; `ORDER BY ${sort}` credited
      by a bind elsewhere; f-string/`.format`/`"""` FN variants; duplicate OSV advisory counting;
      `preprepare`/`postprepare` hooks; two maskers giving different masks (no leak — six raw secrets
      grepped across all five output formats, zero hits); network failure correctly reported
      incomplete (verified, not a defect).

- **New rule candidate: row-level authorization on a database that has no RLS.** Surfaced by the
  `CTS010` dialect fix above (2026-11-13). Once a SQLite/D1 schema is correctly excluded from the
  Postgres RLS scanner, nothing checks the thing that actually matters there: that the single
  application layer in front of the database filters every query by the caller's identity. On
  Postgres the engine can be made to enforce it and `CTS010`-`CTS019` check that it is; on D1 the
  engine cannot, so the guarantee lives entirely in code that no rule currently reads.
  Shape it would need: for each table reachable from a Worker, is there a query path that does not
  constrain rows by an authenticated subject. That is a dataflow question, not a pattern, which is
  why it is a candidate and not a quick win — and it is the honest reason the `CTS010` fix *removed*
  a finding without replacing it. **It must not be satisfiable by naming a documentation file.** One
  app in the portfolio keeps an authorization map and it would be trivial to let its presence clear
  the rule; `/Users/Shared/CLAUDE.md` forbids shaping this tool's rule set around this portfolio,
  and a check satisfied by a filename is a box to tick rather than a control.


- **The whole `critical` tier, walked.** Reported 2026-11-08 by the caller running the scanner over
  42 projects, who decided every one with a written reason.

  **Status 2026-11-13: four of the five sub-items below are done, and the headline figure was
  wrong in the scanner's favour.** Re-measured by the same caller from its ledger: **122 `critical`
  rows — 104 false-positive, 16 `waived`, 2 `open`**, and the 2 `open` turned out to be false as
  well (see the `VG921` entry above — two of my own rules describing one CVE and contradicting each
  other). The "2 real" in the original framing counted only what was still undecided. **16 criticals
  were judged real and accepted**, with written reasons: `CTS030` ×8 (a `service_role` key, a
  database password and six more secrets in tracked or committed env files), `CTS010` ×6 (real and
  costed by the app that owns it), `VG139` ×2. So `critical` has correctly identified something a
  person should act on — it is secrets in env files and one schema — and nothing unjudged in that
  portfolio is a real critical.

  Done since: **`CTS001`** struck (the path exception had existed since 2026-09-01; the real gap was
  Server Actions, fixed) · **`VG011`** fixed (a shell has to be in the way) · **`VG414`** re-labelled
  XSS and moved to `high` · **`VG014`** struck (21 of 24 were already `low`), with its one real gap —
  hyphenated `-test.mjs` harness names, 38 files — fixed in `paths.ts`.

  **What remains is one rule, and it is 69% of the problem: `VG010` "SQL injection risk" accounts
  for 72 of the 104 false-positive criticals.** Not a scatter of misses across many rules — one rule
  producing more than two thirds of every wrong `critical` in the portfolio. That is the reason the
  tier reads as noise: the sixteen real findings are drowning in it, not absent from it. This is the
  next piece of work, and the first question for it is the one that paid off three times today —
  what did it actually fire on.
  `VG010` 113, `CTS001` 27, `VG014` 24, `CTS030` 19, `VG414` 10, `VG011` 6, `VG001` 34. **The two
  real findings were both `CTS030`** — a Supabase `service_role` key and a database password that
  had been committed and pushed, which is exactly the finding a scanner should exist to produce.
  So the instinct is right and the precision is not, and the one rule that earned its severity is
  the one resting on a **verifiable external fact** (is this file tracked? was it ever committed?)
  rather than on the shape of a line of code.

  Four more rules, each with the same cause as the two already reported below:

  - **`VG414` is labelled SSTI and is not finding SSTI.** Server-side template injection is when
    input becomes the template *source*. All ten findings were Jinja2 `| safe` applied to a
    *value* inside a static template file — which is an XSS question, a real one, but a different
    one. Seven of the ten passed through a custom filter that escapes every text segment before
    adding any markup; the rest were app-authored SVG constants, documentation strings, and a
    stylesheet read off disk (CSS cannot be HTML-escaped and still work). Re-labelling this
    would help more than re-tuning it.
  - **`VG011` "Command injection risk" fires on list-form `subprocess.run([...])`**, which is the
    *recommended* form — there is no shell to interpret anything. All six were literal argv,
    constant paths, or object attributes. Worth requiring `shell=True`, a `os.system`, or a
    string-form command before calling it command injection.
  - **`VG014` "Dynamic code execution" cannot see a test harness.** 21 of 24 were the standard
    way to unit-test a function with no module boundary: read the project's own source file and
    `new Function` / `vm.runInContext` / `eval` it. One more was a HuggingFace
    `from_pretrained()` weights load, which only executes code with `trust_remote_code=True`.
  - **`CTS001`'s own title says "appears public by design"**, and 14 of its 27 were `/login`,
    `/logout`, `/register`, `/forgot-password`, `/reset-password`, `/verify-email` — endpoints
    that *cannot* require a session. Five were public contact forms. Of the four read
    individually, one was a deprecated stub returning 410, one was gated by a one-time token
    plus IP rate limiting, one by Cloudflare Turnstile that fails closed, and one by a license
    key that is itself the credential. A rule that flags an auth endpoint for lacking auth needs
    a path-aware exception before anything else.

  **And one that is about this repo, not the rules: the scanner reports its own test corpus.**
  Scanning `cleartoship` itself produced 13+ findings inside `test/fixtures/vulnerable-app/` and
  `test/fixture-setup.js` — the deliberately insecure fixtures and fake secrets the suite needs
  in order to prove the rules fire. Four `CTS001`, seven `CTS030`, one `VG014`, one `VG010`. Every
  one is the scanner catching its own bait. A default exclusion for `test/fixtures/`, or a
  shipped ignore file, would fix it for this repo and for any user who vendors fixtures the same
  way — and it is the first thing a new user scanning a security tool's own repo would hit.

  **Re-measured 2026-11-12, and the diagnosis has changed — this is now a half-applied
  mechanism, not a missing one.** `src/utils/paths.ts` already does what the entry above asked
  for: `pathClass` returns `non-production` for `tests?|specs?|fixtures?|mocks?|__tests__|
  examples?|docs?|demo|samples?|testdata` and the Go/pytest spellings, and `adjustForPath` forces
  those to `low` with the reason stated in the finding rather than suppressing it — the demote,
  don't-exclude choice the entry below recommends. So the leverage item is built. What is not
  built is applying it everywhere: **`adjustForPath` is called by 4 scanners
  (`community.ts`, `rls.ts`, `logic.ts`, `agent-logic.ts`) and by none of `server-actions.ts`,
  `secrets.ts`, `dependencies.ts` or `auth-helpers.ts`.** A self-scan (`node dist/cli.js --json
  --offline .`) returns 203 findings, of which 187 are `low` and **all 16 that are not are inside
  `test/fixtures/vulnerable-app/`**: 8 critical (`CTS003`, `CTS001` x3, `CTS042`, `CTS033`,
  `CTS028`), 6 high (`CTS002` x2, `CTS043` x2, `CTS041`, `CTS046`), 2 medium (`CTS004`,
  `CTS044`). None of the 16 carries the path note, which is the tell: the adjustment never ran
  for them. Eleven distinct rules, and every one of them is owned by a scanner that skips the
  call. `CTS028` may be a deliberate exemption — the `paths.ts` doc comment says `CTS024` does
  its own ships-vs-dev-only separation for dependency CVEs — so that one needs a decision rather
  than a call added. The fix is a severity change in shipped output, so it goes through the
  calibration bar in the release skill rather than in passing.

  **Taken through that bar the same day, and the premise turned out to be backwards — see the
  narrative entry above.** Wiring `adjustForPath` into the remaining four scanners would have
  introduced a false negative worse than the noise it removed, because the demotion was already
  too aggressive: `pathClass` read `app/docs/`, `app/examples/`, `app/demo/` and `pages/docs/` as
  `non-production`, and in Next.js those are **routes**. Fixed in the other direction instead.
  What is still genuinely open here is the narrower question this started from — whether the four
  scanners should call `adjustForPath` at all now that the classifier is safe on route roots. The
  argument for it is consistency; the argument against is that a fixture tree is the only place
  it would change anything in this repo, and `test/fixtures/` is better served by the default
  exclusion discussed above than by demoting eleven rules one at a time. `CTS028` still needs a
  decision rather than a call added.


- **Two critical rules, 147 findings, 0 true positives — the pattern, not just the rules.**
  Reported 2026-11-08 by the same caller running the scanner over 42 projects. `VG010` (113,
  reported below) and `VG001` "Hardcoded credentials" (34) were both worked through finding by
  finding. Nothing in either was real. The two failures have the same shape, which is why this
  is one entry rather than two:

  **The rule matches the name of a thing, not the thing.** `VG001`'s clearest case is a map of
  credential *form fields* to DOM selectors — `sesAccessKey: '<a CSS selector>'` — in a file whose
  next line is the same strings as a selector list, and with no `AKIA`/`ASIA` anywhere in it. Also
  `api_key_name`, which holds the *name of which key to use*. `VG010` does the same thing with SQL,
  matching a `querySelectorAll('select, option, …')` argument.

  **Test fixtures are 26 of the 34.** A test that logs in needs a password in it; that is not an
  exposure. The sharpest example is in *this repo*: `test/audit-oct21.test.js:252` holds a fixture
  containing a fake `apiKey` so the scanner can be tested for detecting one — and it reports its
  own bait as a critical finding against itself.

  **The one change with the most leverage: know what a test path is.** `test/`, `tests/`,
  `__tests__/`, `*.test.*`, `test_*.py`, `*-test.*`. Not silence — a hardcoded credential in a
  test is worth `low`, or an `info` line saying how many were suppressed, because a real key does
  sometimes get pasted into a test. But `critical` is wrong, and at 26 of 34 it is most of the
  class. The same filter would help every rule of this family, not only `VG001`.

  **Second: require the match to be a value, not an identifier.** If the matched string is a
  variable or property *name* (`sesAccessKey`, `api_key_name`, `smtpHost`), the finding is about
  naming, not about a secret. Checking the right-hand side has a credential's shape — length,
  charset, a known prefix such as `AKIA`, `sk-`, `ghp_`, `eyJ` — would drop the rest of this class.

  For the record, the four findings that were *not* dismissed were accepted rather than denied:
  local demo-seed and screenshot-capture scripts that really do hardcode a dev password, waived on
  the condition that they stay local. So the rule's instinct is sound; its precision is not.

  The caveat from the entry below still applies: this is one portfolio, and a rule tuned for zero
  false negatives will reasonably accept false positives. The number worth weighing is that across
  147 consecutive critical findings a reviewer learned to skip the severity entirely.


- [ ] **Four findings reported from an outside caller's audit, 2026-10-28/29** (an outside app —
      MV3 Chrome extension + local Node bridge + a Cloudflare Worker — run as
      `node dist/cli.js --offline bridge extension d1`, 99 files, 2.7s, 47 findings:
      3 critical, 27 high, 3 medium, 14 low. **All 47 were checked by hand against the source
      and all 47 are false positives for that app**, which is the context for the first item):
      - **The XSS family is 19 of the 27 HIGHs, and they are all one correctly-escaped file.**
        `VG852` (9), `VG012` (8) and `VG121` (2) all land on the same six-file side panel, which
        has exactly one `escapeHtml` (escaping `& < > " '`) applied to every attacker-reachable
        value; the remaining interpolations are numbers, literal ternaries, or fragments already
        escaped when built. This is the **sink-level** limitation already filed above from the
        app G audit, but the proportion is the new information: a 🔴 HOLD verdict in which
        70% of the high findings are one correct file is a verdict a reader learns to discount,
        and the documented next step (`--fix-prompt`, "hand the fixes to your AI editor") would
        point an agent at correct code and invite it to change it. Worth considering whether a
        sink whose inputs all pass through a single-argument escaper in the same file can be
        downgraded, or at least counted once per file rather than once per sink.
      - **`VG020` "wildcard dependency" reads `engines`.** Two findings, both
        `bridge/package.json:8`, which is `"engines": { "node": ">=20" }` — a runtime constraint,
        not a dependency range. A `>=` in `engines` is the normal way to write that field, so
        this will fire on a large share of Node projects. Probably wants scoping to
        `dependencies` / `devDependencies` / `peerDependencies`.
      - **`VG010` SQL injection reads a CSS selector.** `extension/adapters/base.js:157` builds a
        `querySelectorAll('select, textarea, …')` string. The word `select` plus string
        concatenation is enough to return CRITICAL, and CRITICAL is what sets the HOLD — so a
        DOM query in a browser extension with no database anywhere in it decides the verdict.
        The other `VG010` is `d1/worker.js:66`, which interpolates a frozen `COLUMNS` literal and
        never input; that one is at least a real SQL string.
      - **`dist/` has to be built before the documented command works.** The published
        instruction is `node dist/cli.js`, and on a fresh checkout `dist/` does not exist, so the
        first run fails. `npm run build` first. Either the docs should say so or the CLI should
        say it when `dist/` is missing.

      Two things that worked well and are worth not losing: scoping by path
      (`cleartoship bridge extension d1`) cleanly excluded a vendored upstream that the project
      does not patch — which took 474 findings down to 47 — and the PASS lines that say what was
      skipped and why (`.gitignore` entries, build dirs) are the reason it was obvious the run
      had not quietly missed anything.

- [ ] **Three findings reported from the app G audit, 2026-10-28** (an outside
      app, run as `node dist/cli.js --offline` over 44 files, 2.8s):
      - **`VG120` SSRF — two false positives on a Cloudflare Worker.**
        `src/worker.js:10` is a generic `fetchTimeout(url, opts)` helper whose
        every caller passes `` `${env.SUPABASE_URL}` `` plus a fixed path, so the
        host is never user-controlled; a taint check would clear it. Worse,
        `src/worker.js:262` is `async fetch(request, env)` — the **Worker's own
        default export handler**, not an outbound request at all. Matching the
        method name `fetch` on a Workers entry point will fire on every Worker
        ever written, so this one is likely to recur across the portfolio.
      - **`VG146` "Unquoted .env Value" fires on shell scripts.**
        `macos/release.sh:17,19,26` and `public/install.sh:39,49,54`. These are
        `.sh` files assigning shell variables, not env files. Probably wants
        scoping to `.env*`.
      - **`VG012` is sink-level, so it cannot confirm a fix.** It flags
        `X.innerHTML = <non-literal>`, which stays flagged whether or not the
        inputs are escaped — the count was 7 before that app's XSS fix and 7
        after. The real defect was 9 unescaped interpolations feeding those
        sinks, which the scanner did not enumerate. It worked well as a pointer
        to *where to read*; it is not a signal of whether the taint is handled.
        Worth considering whether the finding can say "sink reached by a
        non-literal; check the inputs" rather than "XSS via innerHTML".
      - **Severity note on `CTS030`.** It returned CRITICAL, and so 🔴 HOLD, for a
        real secret in a `.env` that is gitignored, untracked and absent from
        every commit in every branch — the documented way that app's
        `wrangler dev` gets real secrets. The finding is correct; the severity
        cannot currently distinguish "secret in a committed file" from "secret in
        a gitignored local dev file", which is the difference between an incident
        and normal practice.
- [ ] **Maintainer-only settings the audit turned up** (not doable from the
      repo): **enable immutable releases** (release.yml publishes via a draft,
      so it is compatible), **delete the dead `NPM_TOKEN` secret**, and add a
      **Cloudflare rate-limit rule** on `/license/*` and `/webhooks/*`.
- [ ] **Found in the 2026-10-13 audit, deliberately not fixed yet.** CTS004
      ("authenticated but not owner-scoped", medium) says "any logged-in user can
      pass another tenant's id" about a route gated on `requireAdmin()`, where
      acting on someone else's row is the point. Fixing it properly needs the
      auth model to distinguish *authorization* from *authentication*, not a
      vocabulary match — a name list in this exact area has already hidden two
      real bugs — so it is recorded rather than patched. VG1008 still reports
      alongside CTS001 on an ungated admin write (same line, two criticals);
      kept because it also covers the authenticated-but-not-admin case CTS001
      rates lower. VG012 cannot prove `safeHtml` or `buildHTML()` is sanitised,
      so those stay reported. And an HTML file is read for credentials and by the
      7 HTML-language vendored rules, not by the JS AST scanners: an inline
      `<script>` in a `.html` is not analysed for CTS001/CTS070/CTS080-085.
      Since 2026-10-21 the same applies to `.svelte` / `.vue` / `.astro`
      single-file components: read for secrets and the html rules, their
      script blocks not AST-analysed.
- [ ] **Known limits still open after 0.13.13.** SQL inside a `DO $$ … $$`
      block is not parsed, so policies created there are invisible (a false
      CTS014 on app F's `forum_comment_likes`). A gate-only SELECT
      (`auth.role() = 'authenticated'`) on a table that is really private is not
      reported unless a scoped SELECT policy sits beside it — deliberate, to
      stay quiet on member-readable tables. Custom roles (`to
      supabase_auth_admin using (true)`) still trip the whole-table CTS014.
      Unknown package auth wrappers are credited by name, with a warning. The
      per-rule time budget has a ~2× margin on this machine (worst rule 126 ms
      per 400 KB vs 250 ms), so a slow runner could still see it fire.
- [ ] **Billing stays dormant (free in beta).** The Worker's webhook, key-id and
      missing-secret bugs were fixed in the audit, and migration
      `0002_license_per_subscription.sql` must be applied remotely
      (`wrangler d1 migrations apply cleartoship-licenses --remote`) before any
      payment is taken. There is no `/admin/license/issue` route and no
      client-side license verifier; both would have to be written first.
      `currentPeriodEnd()`'s field-name fallback still needs checking against
      whatever Stripe API version a real account is pinned to.
- [ ] **Get it in front of people, as early as possible.** Publish and publicize
      now; there is no minimum number of users to reach first (decided 2026-09-21).
      Every calibration decision so far was made against my own six repositories,
      which remains the biggest weakness in the tool's judgement, but the way to
      fix it is more people running it and reporting what comes back wrong, not
      recruiting a set number of testers before launching.
      **In progress 2026-09-22:** a Show HN post and a dev.to writeup are drafted
      (the CTS001 calibration story — 60 of 77 sampled findings were wrong, two
      real bugs hidden by the first version of the fix, both caught by reading
      what the fix removed). Neither is posted yet — blocked on logging into
      Hacker News and dev.to in the browser; nothing else is stopping it.
- [ ] **CTS001 still has real false-positive classes left, found but not fixed
      2026-09-22.** Of 60 sampled false positives from the 155-repo corpus, 24
      cleared with the false-positive fix that shipped (v0.13.9); the other 36
      are left on purpose, not by oversight:
      - **Name-based "public by design" cases** (analytics beacons, apps with no
        auth model at all, intake/lead forms) — only separable by route name
        today, and a name-list heuristic already hid two real bugs in this same
        pass (`register` hardcoding an Admin role, `leads` running paid
        enrichment), so widening it needs care, not just more names.
      - **Clerk middleware that already protects `/api`** — needs the
        `middleware.ts` matcher and `createRouteMatcher` public-route list
        actually parsed, not guessed at.
      - **Signature/auth checks delegated to a helper that itself calls an
        external service** (a Supabase REST call, a DB-backed API-key lookup)
        — not credited today because the scanner only follows first-party
        helpers, never into what they call out to.
- [ ] **New rule candidate, found during the same pass, not CTS001's job.**
      Unauthenticated `execa.command(\`...${formField}\`, { shell: true })` —
      direct shell-command injection from a request field, seen on a real public
      playground repo. Worth its own rule rather than folding into an existing
      one; not scoped yet.
- [ ] **Lockfile-vulnerability false positives, not yet triaged.** 148 of 154
      repos in the corpus still get a HOLD verdict, almost entirely from real
      `package-lock.json` / `pnpm-lock.yaml` versions matched against OSV — the
      overall verdict barely moved across the whole CTS001/CTS030 calibration
      pass. Unknown yet how much of that 148 is genuine (most likely) versus a
      severity-mapping or dev-dependency-splitting bug like the ones CTS024
      already exists to fix. Needs the same read-the-code treatment the other
      rules got; hasn't started.

- [ ] **Where the 2026-10-21 audit did not look — scope for the next one.**
      That pass went where the yield was (the walk/read layer, the dependency
      collectors, the vendored-rule guards, corpus triage of every critical on
      the seven real apps plus sampled removals on the fixture repos). It did
      NOT re-read `report.ts`'s five renderers beyond a skim, the
      `server-actions.ts` / `auth-helpers.ts` pair, the site Worker, or
      `action.yml` and the workflows — all last audited 2026-10-13 or
      2026-09-23 — and it triaged highs only where a critical led there, so
      the ~180 corpus highs (app C 59, app F 45, app E 39) have
      never had the read-the-code pass the criticals got. The next audit
      should start from one of those rather than re-walking this one's ground.
      **Done 2026-10-28** — see the entry above: the renderers and the ~180
      highs were the two it took. `server-actions.ts` / `auth-helpers.ts`
      (3,286 lines) is still the one nobody has re-read since 2026-10-13.
- [ ] **Three things the 2026-10-13 audit noticed and did not act on.**
      (The first sentence of this item was lost when `fb24b85` wrote over its
      opening line; restored here from the commit that introduced it.) 8
      vendored rules
      carry an `API:`-prefixed OWASP label (the API Security Top 10, a
      different list) that the README's OWASP table does not mention, so those
      rules' category reads as unmapped. Now that `site/public` HTML is
      actually read, static-site rules like VG142 (missing Subresource
      Integrity on a CDN `<script>`) can fire on landing pages where the CDN is
      a deliberate choice — no noise on this repo's four pages, but worth
      watching on the first user who scans a marketing site. And
      `/license/verify` on the Worker is unauthenticated by design (anyone can
      ask whether a key is valid); the mitigation is the Cloudflare rate-limit
      rule already listed in the maintainer-settings item above, not a code
      change.
- [ ] **Noticed in the 2026-10-21 audit, deliberately not acted on.**
      `bun.lock` / `bun.lockb` and `uv.lock` are not read by `resolveVersions`,
      so bun- and uv-only projects have their OSV queries made with range
      floors rather than installed versions — checked, but imprecise. A `.env`
      nested *deeper* than one level inside a gitignored directory is still
      never read (the peek is one `readdir` per skipped directory, by design).
      A UTF-16 file *without* a BOM still decodes as mojibake — PowerShell
      writes the BOM, so the no-BOM case was left. The non-production path idea
      lives in two places (`secrets.ts` `NON_PRODUCTION_PATH` and `paths.ts`
      `NON_PRODUCTION`) and they drifted identically once already; folding
      secrets onto `pathClass()` changes which secrets findings get demoted
      (paths.ts accepts affixed names like `transfer-tests/`), so it needs its
      own read-the-removals pass, not a refactor commit. `meta.resolvedFrom`
      on CTS024 always says `lockfile-or-range` — the ternary that was meant to
      distinguish them is decided after the lookup it reports on. And
      gitleaks' `cmd/generate/config/rules/*.go` keeps ~90 criticals: those
      sample keys are realistic by construction (that is their job), no path
      convention marks them, and a scanner that special-cases one repo's layout
      is shaping itself around its corpus.
- [ ] **Noticed in the 2026-10-28 audit, deliberately not acted on.**
      **`action.yml` runs the whole scan two or three times** — once for
      `--json`, once for `--markdown`, and again for `--sarif` when it is
      asked for. That is 2–3× the wall clock and 2–3× the registry and OSV
      traffic on every CI run, and worse than the cost: **the severity gate is
      computed from the JSON run and the PR comment is rendered from a
      different one**, so if the two disagree — a registry that answers once
      and times out the next — the comment and the verdict are from different
      scans. The fix is a CLI that writes several formats from one scan (a
      `--write <format>:<path>` option), then one invocation in the Action;
      that is a feature, not an audit patch, so it is recorded rather than
      half-built at the end of a pass.
      **VG926's name does not match what it matches.** "Next.js / React Server
      Components DoS" fires on `"react": "^19.2.4"` with no requirement that
      the project has Next.js or RSC at all — app F is a Vite SPA with
      no `next` dependency and no Server Functions, and got 5 highs, 3 of them
      on `package-lock.json` and 2 on the `package.json` beside it, so the
      same dependency is reported twice. The version range is correct and
      reachability analysis is deliberately out of scope, so this is a
      severity-and-wording problem rather than a false positive; it also only
      appears with `--offline`, since `GUARDVIBE_CVE_RULE_IDS` stand down once
      OSV has answered. Both halves (framework-gating a CVE rule, and
      de-duplicating a version rule across a manifest and its lockfile) need
      their own read-the-removals pass across the whole CVE ruleset.
      **`verdictOf` is documented as "the one place the verdict is decided"
      and `renderTerminal` still decides it again** from `scan.counts` inline.
      The two agree today, checked case by case; it is one idea in two places,
      which is how `NON_PRODUCTION` drifted.
- [ ] **Six new VG012 findings on app G, nothing written down yet.** The
      sweep read app G's HTML dashboards for the first time and they really
      do assign `innerHTML` from strings concatenated out of scan data
      (`innerHTML=cpuTopHtml`). Per the convention, new findings on one of my
      own apps belong in `security-scans/<date>-<time>.md` in *that* repo, not
      here — decide whether these are worth a report (the data is local machine
      telemetry, not attacker-controlled input) and write it there if so.
- [ ] **Where the 2026-10-28 audit did not look — scope for the next one.**
      That pass took the renderers and the corpus highs, which is what the last
      one left. What is still unread: **`server-actions.ts` /
      `auth-helpers.ts`, 3,286 lines between them, last audited 2026-10-13**
      and skipped by two audits running — the largest unexamined surface in the
      tool, and the one behind CTS001/CTS004, whose known false-positive
      classes are still open above. The site Worker and the workflows *were*
      re-read this time and nothing new came out of them: the Worker verifies
      Stripe signatures with SubtleCrypto, ignores stale events by `created`,
      re-reads the subscription rather than trusting the payload, and repeats
      the age check at the write; every third-party action is SHA-pinned, there
      is no `pull_request_target`, and `release.yml` is default-deny with
      per-job grants. Also untouched: the **~150 remaining highs** after this
      pass (app C 42, app F 38, app E 30) — this audit read every
      *cluster* of three or more and the singletons are unexamined — and the
      **mediums have never been triaged at all** on any repo.
- [x] **app C's hardcoded Shopify token is written up.** Reported at
      `/Users/Shared/app C's security-scan report` per the
      convention: a live `shpat_…` Admin API token for a development store,
      hardcoded as a `process.env.X || "shpat_…"` fallback in two server
      modules and a bare `const` in three scripts, duplicated across the
      `Shopify/ShopifyApp/` copy (10 source locations), plus two
      `.claude/settings.local.json` permission entries that embed it in an
      allowlisted `curl`. Not in any git history today — the app C root is
      not a repo and `saas/.env.local` is correctly ignored — which is exactly
      why it is worth fixing before either folder becomes one.

## Later — recorded, not being worked on

- **Next major version: make `high` the default `--fail-on`.** Decided 2026-12-25: the default
  stays `critical` for now, because changing it turns green pipelines red on an upgrade nobody
  chose. Until then a run that exits 0 with high findings says so on stderr ("N HIGH findings did
  not fail this run"). When the major is cut: change the default in `cli.ts` and `action.yml`,
  the README's first screen and exit-code table, and drop the notice for the default case.

- **Trademark "ClearToShip".** The code is MIT and the package is public, so the
  licence deliberately lets anyone copy, modify and sell it — that is the trade,
  and it is the same one gitleaks and GuardVibe made with this project. What MIT
  does *not* grant is the name, and a trademark is the only protection here that
  actually works: a fork may take every line and still cannot call itself
  ClearToShip, which leaves the discoverability with the original.
  **Parked deliberately, not forgotten.** At zero users there is nothing to pass
  off and nobody to confuse, which is what a trademark protects against. The
  moment to file is when the name starts carrying weight — real users, a
  Marketplace listing, or the first time somebody else ships something built on
  this. Revisit then rather than on a date.

## Settled

- **No npm distribution, as of 2026-09-21.** ClearToShip ships as a GitHub Release
  plus `cleartoship.app/cleartoship.mjs`. The Action resolves the release bundle,
  then a checkout build, and never `npx`es the name — with the name unclaimed, that
  would be code execution for whoever registered it. The scanner still *queries*
  the npm registry, because checking a user's dependencies against it is the
  feature; when it cannot, the run says so and is never "clear".

- **Node floor: `^22.18.0 || >=24.11.0`,** as of 0.13.2. That is Babel 8's own
  range copied exactly rather than approximated — a looser `>=22.18` would claim
  Node 23 and 24.0–24.10 work, and Babel 8 does not support them. Node 18 and 20
  are dropped. CI tests the declared floor (`22.18.0`) alongside the latest 22
  and 24, so a claim the code cannot meet fails the build rather than a user's.
  Worth being clear why the exactness matters here rather than being pedantry:
  had the range been wrong, the tool would have installed happily and then failed
  at *parse* time — and an unparsed file produces **no findings**, not an error.
  A scanner's worst failure is reporting clean on code it never read.
  ⚠️ **Local dev needs a newer Node than this machine's default.** `node` on the
  PATH here is v22.14, below the floor. **Homebrew's v26 no longer runs** (as of
  2026-10-29): the bottle links `libada.3` and `libsimdjson.33`, the Cellar has
  ada-url 4 and simdjson 5, and it dies in dyld before printing a version — so
  `export PATH="/usr/local/opt/node/bin:$PATH"` now buys a broken interpreter
  rather than a newer one. `brew reinstall node` builds from source on this
  macOS/Intel pair (no bottle), which takes long enough that it is not the
  unblocking move. What 0.13.14 was built with instead: the official
  `node-v22.23.4-darwin-x64` tarball, checksum-verified against nodejs.org's
  `SHASUMS256.txt`, unpacked outside the repo and put on the PATH for the
  build — and v22 is what `ci.yml` and `release.yml` set anyway, so it matches
  the release runner more closely than v26 did.

## Deliberately not covered, and why

These are decisions, not gaps waiting to be filled. Adding a rule for any of
them would be box-checking, which is the failure mode this project exists to
avoid.

- **OWASP A06 (Insecure Design).** Missing threat modelling is an architecture
  concern that no static read detects. Revisit only if a genuinely high-signal
  design-flaw pattern turns up.
- **OWASP LLM05 (Data & Model Poisoning).** Needs training-pipeline and dataset
  provenance. Nothing in a web app's source tree answers it.
- **Strengthening A04 / A02 first-party.** Parked on purpose rather than by
  neglect: five repos were triaged and no real gap showed up. Speculative rules
  are how a scanner becomes noise.

## Deliberately not built

- **A cross-finding risk graph** correlating web findings with LLM findings.
  It is an existing category, and a *Critical* assembled out of two mediums is
  exactly the false-positive behaviour that eight releases went into removing.
- **An auto-fix PR bot.** `--fix-prompt` and SARIF already cover the useful part
  at none of the cost.
- **Broader generic SAST/SCA.** Saturated, free at the entry point, and not a
  reason anyone would choose this tool.

## Pricing

**Everything is free while ClearToShip is in beta (decided 2026-09-21).** The
RLS, Server Actions and LLM/agent suites had been split into a private
`cleartoship-rules-pro` repository for a planned $5/month Pro tier. They are back
in this repository, MIT licensed, and ship in the free bundle. Why: a separate
package cannot be installed now that npm is out, so an unpublished paid tier
delivered nothing; the tool's headline features (the agent surface) were missing
from the download; and the same rules had been public under MIT since v0.4.

The private repository and the license-issuing Worker under `site/` (D1 database,
Ed25519 token signing, Stripe webhook code) remain, dormant, in case a paid tier
is ever wanted. Nothing charges anyone. No price is set — $5/month was only ever a
plan — and what is free now stays free.

## Contributing

The most useful bug report here is a **false positive, with the code that caused
it**. A rule that fires on correct code is a worse bug than a rule that misses
something: one wastes your afternoon and teaches you to ignore the tool, the
other you never knew about. Removing false positives is what most of this
project's history is actually made of, and every removal so far was verified by
reading the code it was about rather than by loosening a threshold.

Second most useful: a **missed finding**, with the code it should have caught.

New rules are welcome, but the bar is deliberately high — a rule that cannot
name a specific wrong thing a developer would act on does not go in, however
well it maps to a compliance table.

## Audit trail — bugdetect

Written by `bugdetect`, which audits this app from /Users/Shared/bugdetector.
Each line is a machine-made change or a recorded decision, not a task.

- 2026-11-09 — oxlint safe-fix applied by bugdetect to 2 file(s): src/scanners/dependencies.ts, src/scanners/server-actions.ts. 5 finding(s) were open in them (eslint(no-unused-vars), unicorn(no-new-array), unicorn(prefer-string-starts-ends-with)); which closed is settled by the next audit run. Not verified against this app's tests.
- 2026-11-09 — oxlint safe-fix applied by bugdetect to 5 file(s): src/scanners/auth-helpers.ts, src/utils/ast.ts, src/utils/modules.ts, src/utils/redact.ts, test/rules-audit.test.js. 5 finding(s) were open in them (unicorn(prefer-string-starts-ends-with)); which closed is settled by the next audit run. Not verified against this app's tests.
- 2026-11-09 — oxlint safe-fix applied by bugdetect to 1 file(s): src/report.ts. 2 finding(s) were open in them (eslint(no-control-regex), eslint(no-useless-escape)); which closed is settled by the next audit run. Not verified against this app's tests.
- 2026-11-09 — oxlint safe-fix applied by bugdetect to 1 file(s): src/scanners/community.ts. 3 finding(s) were open in them (eslint(no-unused-expressions), eslint(no-useless-escape), unicorn(no-new-array)); which closed is settled by the next audit run. Not verified against this app's tests.
- 2026-11-09 — shellcheck safe-fix applied by bugdetect to 1 file(s): scripts/check-version-pins.sh. 2 finding(s) were open in them (SC2086, SC2116); which closed is settled by the next audit run. Not verified against this app's tests.

## Audit findings — bugdetect

Open findings this app's own audit judged REAL and left standing, written
here by `bugdetect` (the auditor at /Users/Shared/bugdetector) because
Rule 25 makes this file the home of this app's findings. **This section is
yours from now on** — tick, reword, split or delete freely; a re-run only
ever appends findings this file does not already name, matching on the fid
in each line's comment, and never edits a line it wrote. The judgement is
truncated; `/Users/Shared/bugdetector/bugdetect brief cleartoship` has it in full.

Not a complete bill of health: ten rules need the code read and no probe
attempts them.

- [x] **low** `oxlint` — `eslint(no-unused-vars):src/scanners/linear-regex.ts` — eslint(no-unused-vars) Identifier 'commentStyleFor' is imported but never used. <!-- bugdetect:fid cleartoship/oxlint/eslint(no-unused-vars):src/scanners/linear-regex.ts -->
      - judged 2026-11-16: Real, and the only real scanner/linter finding in this report. `import { commentStyleFor } from '../utils/spans.js'` at line 26 is this file's sole import and the name occurs nowhere else in its 1,383 lines -- a leftover from the 4c820cb sp…
- [ ] **low** `size` — `over-500-lines:src/scanners/community.ts` — src/scanners/community.ts is 501 lines — over the 500-line smoke alarm. <!-- bugdetect:fid cleartoship/size/over-500-lines:src/scanners/community.ts -->
      - judged 2026-11-16: Split off from the waived rows because this one is not accepted. src/scanners/community.ts is 501 lines -- one over -- and that number is the tail of a deliberate reduction from 2,973 across five extractions on 2026-11-13 that stopped one l…

- [ ] **low** `gitstate` — `dirty-worktree` — 1 uncommitted change(s) in the working tree. <!-- bugdetect:fid cleartoship/gitstate/dirty-worktree -->
      - judged 2026-11-26: Real: TODO.md is modified, +18/-0, a content change rather than the mode-only case the probe distinguishes. The change is bugdetect's own write-back -- the `## Audit findings — bugdetect` section it appends with one `<!-- bugdetect:fid ...…
- [ ] **info** `auditfiles` — `audit-brief-describes-an-older-commit:AUDIT-BRIEF.md` — AUDIT-BRIEF.md here was measured with this repo at 5444be7; it is now at 4122950. A session reading it is judging code that has moved, which is the friction `measured_at` was added for — the brief asks the reader to run `git rev-parse --sho… <!-- bugdetect:fid cleartoship/auditfiles/audit-brief-describes-an-older-commit:AUDIT-BRIEF.md -->
      - judged 2026-11-26: Accurate, and the file is staler than the row says: AUDIT-BRIEF.md on disk is stamped `Measured: 2026-11-09, with this repo at commit 5444be7` (its header still lists 21 open findings and 10 over-500-lines rows, which is the pre-split shape…

- [ ] **low** `oxlint` — `eslint(no-unused-vars):src/scanners/agent-logic.ts` — eslint(no-unused-vars) Type 'Severity' is imported but never used. <!-- bugdetect:fid cleartoship/oxlint/eslint(no-unused-vars):src/scanners/agent-logic.ts -->
      - judged 2026-12-25: Real, and left standing for the fixing pass rather than waived -- there is no intent behind it. `Severity` is imported on the type-only line 8 and `grep -n 'Severity' src/scanners/agent-logic.ts` returns that line and nothing else, so it is…
