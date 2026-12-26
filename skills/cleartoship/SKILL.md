---
name: cleartoship
description: Scan an app for security problems before it ships, and decide what each finding means. Use when asked to check, audit or "clear to ship" a project, before a release or deploy, when a project holds auth, a database (Supabase/Postgres), API keys, dependencies or LLM/agent tools, or when a scan result needs triage. Runs the ClearToShip CLI or its MCP `scan` tool. Read-only.
---

# Using ClearToShip on a project

ClearToShip is a static, read-only pre-flight scan. It reads the project and
reports; it never edits it. Every finding is a claim to verify, not a verdict.

## Run it

Prefer the MCP tool if this session has one named `scan` (server `cleartoship`):
pass an **absolute** `path`. A relative path is refused. Useful arguments:
`min_severity`, `only`, `ignore`, `offline`, `max_findings`, `format`
(`json`, `markdown`, `sarif`, `fix_prompt`).

Otherwise use the CLI from the project root:

```bash
cleartoship --json --offline --no-banner              # if installed on PATH
node /absolute/path/to/cleartoship.mjs src supabase --fail-on=high   # chosen paths
```

Use `--offline` when the network is off or the project is private and you do
not want package names sent to the npm/PyPI/OSV registries. Say so in the report:
an offline "clear" has **not** checked dependencies.

## Read the result

- Verdict: `hold`, `conditional` or `clear`. An **incomplete run is never
  clear**. Read the `coverage` block and `checks` for what was not read.
- CLI exit codes: `0` clear, `1` findings at or above `--fail-on` (default
  `critical`), `2` crash or bad arguments, `3` incomplete. Treat `3` as "not
  checked", never as a pass.
- The default gate is `critical` only. High findings do not fail the run by
  default: look at them anyway.
- Secrets in findings are masked. Never paste a full credential into a report,
  an issue or a commit.

## Before acting on findings

Call the MCP `triage_guide` tool once, or read its method here:

1. Open the code each finding names and decide: **real**, **false positive**, or
   **by design**. Do not fix from the title alone.
2. Fix the real ones. Do not hide a finding with an ignore comment to make the
   scan pass. A `// cleartoship-ignore CTSxxx — reason` is only for a verified
   false positive or a deliberate design choice, and the reason must be written.
3. Stop for the owner's review before changing code on a large list.
4. Re-scan and report the numbers: what was found, what was fixed, what was
   left and why.

## Reporting a false positive or a missed bug

Make a minimal reproduction: the smallest file that triggers (or should trigger)
the rule, with the rule id. Anonymise it: no real app names, paths or key values.
File it at https://github.com/murtazaozdemir/cleartoship/issues.

## Do not

- Do not treat a scan as a security review. It cannot see most access
  control, backup, retention or MFA policy.
- Do not scan a project and send the report to an outside service.
- Do not run it against a folder you were not asked to check.
