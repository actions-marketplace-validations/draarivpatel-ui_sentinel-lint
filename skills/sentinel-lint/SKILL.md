---
name: sentinel-lint
description: Check repository changes for security policy violations with sentinel-lint. Use when finishing a change to CI workflows, Dockerfiles, agent instructions or MCP configuration, or when asked to prove a security finding is fixed.
---

# sentinel-lint loop

1. `sentinel-lint scan . --format agent --changed` after editing files. The
   first line is the verdict; anything but PASS means work is left.
2. For any finding you do not understand, run `sentinel-lint explain <rule-id>`.
3. Fix the files. Workflow `run:` injection findings can often be previewed
   with `sentinel-lint scan . --fix-dry-run`.
4. Run the exact command printed at the end of the report. Repeat until PASS.

Rules:

- INCOMPLETE is not a pass: part of the repository was not checked.
- In a repository you do not trust, never run the plain scan: its
  `.sentinelrc.json` can load plugin code. Use the MCP server
  (`sentinel-lint mcp <root>`), which never loads plugins.
