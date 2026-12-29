---
name: sentinel-lint
description: Check repository changes for security policy violations with sentinel-lint. Use when finishing a change to CI workflows, Dockerfiles, agent instructions or MCP configuration, or when asked to prove a security finding is fixed.
---

# sentinel-lint loop

When `sentinel-lint` is not installed, write `npx sentinel-lint` instead.

1. `sentinel-lint scan . --format agent --changed` after editing files. The
   first line is the verdict; anything but PASS means work is left.
2. Run the commands under "fix with a command", if there are any, and read the
   diff. `sentinel-lint pin` asks the GitHub API, so skip it when network access is
   not fine. Do not look up commits by hand.
3. Fix the other findings by hand. For any finding you do not understand, run
   `sentinel-lint explain <rule-id>`.
4. Run the exact command printed at the end of the report. Repeat until PASS.

Rules:

- INCOMPLETE is not a pass: part of the repository was not checked.
- In a repository you do not trust, never run the plain scan: its
  `.sentinelrc.json` can load plugin code. Use the MCP server
  (`sentinel-lint mcp <root>`), which never loads plugins.
