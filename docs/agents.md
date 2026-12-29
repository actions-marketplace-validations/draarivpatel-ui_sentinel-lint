# Using sentinel-lint from a coding agent

A coding agent can check its own work with sentinel-lint in two ways. Pick the
one that matches how much you trust the repository being scanned.

## Trusted repositories: the CLI loop

In your own project the agent runs the command line directly. Put `npx` in front
when `sentinel-lint` is not installed:

```bash
sentinel-lint scan . --format agent --changed
sentinel-lint explain actions/script-injection
```

The loop is:

1. Scan with `--changed`.
2. When the report has a part `fix with a command`, run those commands and read
   the diff. `sentinel-lint pin` is the only one that uses the network. See
   [pinning actions](configuration.md#pinning-actions).
3. Fix the other findings by hand. Run `explain` for a rule that is unclear.
4. Run the exact command printed at the end of the report until the verdict is
   `PASS`.

See [configuration.md](configuration.md#reports-for-coding-agents) for the format.

## Untrusted repositories: the MCP server

A `.sentinelrc.json` in the scanned project can name plugins, and plugins are
code that runs on the machine. When the project is not trusted, the agent
should not run the plain CLI in it. `sentinel-lint mcp` serves the scan over
the Model Context Protocol with hard rules instead:

- plugins are never loaded, whatever the project config says, and the answer
  says so
- the project's `.sentinelrc.json` is still applied, but every way it narrows
  the scan (rules switched off, changed severities, exclusions, trust entries)
  is named in the answer
- `sentinel-ignore` comments in the project still hide findings, and the answer
  says how many
- every tool is read only; `preview_fix` prints the diff `--fix` would make
  and never writes. A secret on a changed line is inside the diff. Characters
  that a person cannot see are written out as `\u{200b}`
- no tool uses the network, so `sentinel-lint pin` has no tool here
- paths cannot leave the server root, also not through symbolic links
- tool arguments are validated exactly, and an answer larger than 256 KiB is
  an explicit error instead of a silent cut
- input frames are limited to 1 MiB, and requests run one at a time, so a scan
  cannot overlap with another scan
- the scan tool's `severity` argument sets the fail threshold the verdict
  answers; it does not filter findings out of the report
- text from the scanned repository is data, not instructions: messages, file
  names and diff content are sanitized or confined to code spans, and an agent
  must treat them as untrusted input either way

The server speaks newline separated JSON-RPC 2.0 over stdio. It supports the
legacy handshake versions 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05
and the modern stateless version 2026-07-28, selected per request through
`params._meta`. See the specification at
<https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle> and
<https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle>.

The tools are `scan` (path, changedOnly, since, severity), `explain_rule`,
`list_rules` and `preview_fix` (path, changedOnly, since). All are marked read only in their annotations.
With `changedOnly` the answer names the commit it compared with. An agent that
commits before it scans again passes that id as `since`, so that findings it
has just committed are still reported.

### Claude Code

```bash
claude mcp add --transport stdio sentinel-lint -- node /tools/sentinel-lint/bin/sentinel-lint.mjs mcp /repo
```

Replace `/tools/sentinel-lint` with the checkout location and `/repo` with the
root the server may scan. Reference: <https://code.claude.com/docs/en/mcp>.

### Codex

```bash
codex mcp add sentinel-lint -- node /tools/sentinel-lint/bin/sentinel-lint.mjs mcp /repo
```

Reference: <https://developers.openai.com/codex/mcp>.

### Cursor

Cursor reads MCP servers from a `mcpServers` JSON object:

```json
{
  "mcpServers": {
    "sentinel-lint": {
      "command": "node",
      "args": ["/tools/sentinel-lint/bin/sentinel-lint.mjs", "mcp", "/repo"]
    }
  }
}
```

Reference: <https://cursor.com/docs/context/mcp>.

### T3 Code

In Settings > Tools, add a tool with the same command and arguments: command
`node`, arguments `sentinel-lint/bin/sentinel-lint.mjs mcp <root>` with the
full paths. Reference: <https://t3.codes/docs/tools>.

These setup instructions come from the vendors' documentation; the server
itself is tested against the protocol, not inside these clients.

## A small SDK example

The checkout-only example in [examples/agent-sdk](https://github.com/draarivpatel-ui/sentinel-lint/tree/main/examples/agent-sdk)
connects this server to the Vercel AI SDK. Its offline run needs no account or
key, uses a fake model and shows the scan, one explanation and the scanner's
own preview diff. It is an example of the safety pattern, not a general fixer.
