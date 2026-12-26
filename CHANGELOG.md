# Changelog

## Unreleased (after 0.13.14)

**Behaviour changes**

- A file's own name never lowers the severity of a real-looking secret. Before, names such as `example.env`, `*.sample`, `*.dist` or `*.fixture.*` could demote a finding. Placeholders and stand-in values are still dropped by value. A folder name does not demote one either. If you relied on a fixture file name to quiet a finding, mark the line with `cleartoship-ignore` and a reason.
- Redaction: one masking rule everywhere. A value of 14 characters or fewer shows at most one eighth of its characters; a longer one shows a prefix and suffix, never more than three eighths in all. Findings and MCP output are masked the same way.
- Files ending `.java`, `.properties`, `.ini`, `.conf`, `.xml`, `.cfg`, `.kt` and `.gradle` are now read as text for secrets.
- When high findings exist but did not fail the run (the gate defaults to `critical`), the report says so.

**New checks**

- CTS086: a GitHub Actions `run:` script with `github.head_ref` or a workflow input pasted in through `${{ }}`.
- CTS087: a workflow job with no `timeout-minutes`.
- CTS088: a file that starts an MCP server on stdio and also writes to stdout.

**Fixed false positives**

- CTS030 no longer reports a lower-case hyphenated phrase starting `sk-` (a course or package name in prose) as an OpenAI key. Keys under `sk-ant-`, `sk-proj-` and `sk-svcacct-` are never exempt.
- VG405 no longer reports missing security headers when they are built in a const above `headers()`.

**MCP server**

- stdout carries the protocol only; stray `console.log` and `process.stdout.write` go to stderr.
- `ping` is answered while a scan runs; `notifications/cancelled` is honoured.
- Malformed input (batches, a missing `jsonrpc`, bad id types, an over-long line) is refused with a protocol error instead of crashing or hanging.

**Redaction fixes**

- Secrets past the first 8 KB of a long line are found. Masking runs in one pass, so a mask is never masked again.
- Fewer false positives on names such as `max_tokens`, `token_type` and `password_min_length`.

**Deploy workflow (this repo's site)**

- The version check is a tested script, and the job is bounded. A first deploy needs an explicit `first_deploy` input.
