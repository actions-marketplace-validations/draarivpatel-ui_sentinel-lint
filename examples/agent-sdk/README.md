# sentinel-lint agent SDK example

This example shows how a small agent program can use the read only MCP server
of sentinel-lint. The agent scans changed files, explains one workflow script
injection finding, and shows the fix preview that the scanner returns.

Nothing is written to the scanned repository. The diff comes only from the
`preview_fix` tool, never from text written by the model.

You need Node.js 22 or newer. This is a narrow exception for this optional
example. The main sentinel-lint package still supports Node.js 18.18.

## Offline run

The offline run needs no account, no key and no network model call:

```bash
npm ci --ignore-scripts
npm start
```

The program makes a small temporary git repository. It first commits a
harmless workflow, then changes the workflow so it has a script injection.
It starts the MCP server from this sentinel-lint checkout and lets a fake
model walk through `scan`, `explain_rule`, `preview_fix` and a final answer.

The printed text says plainly that the explanation comes from a fake model
with prepared words. The fake model reads the rule id and file from the real
scan answer, so the run exercises the whole path. The temporary folder is
removed after success, failure or Ctrl+C.

The output has the arguments and full answer of each tool, the short model
explanation, and the exact diff returned by `preview_fix`.

## Real model run

A real model is your choice:

```bash
npm start -- /path/to/repository openai/gpt-6-astra
```

The folder must be a git repository with a changed workflow that has an
`actions/script-injection` finding. The first printed line says that code
from the changed lines goes to Vercel AI Gateway. Set `AI_GATEWAY_API_KEY`
in the environment before the run. The example never takes the key as an
argument and never prints it. Without the key it stops with one sentence.

Never run this with a repository whose changed lines may hold secrets unless
you accept that scan text and diff text go to the provider.

## Safety limits

The model can call only `scan`, `explain_rule` and `preview_fix`. It has no
shell, file writing, web or network tool. The scan always uses the repository
root and `changedOnly`. The preview path must be a plain repository relative
file, and the MCP server checks the root again. Tool answers, file names and
diff text are treated as data, not instructions. The run stops after at most
five model steps, and tool and model text are capped.

A hostile file can still mislead the explanation. Treat the explanation as
advisory. The diff is safer to inspect because the scanner creates it.

## What it cannot do

It does not apply a fix. It reviews only the first workflow script injection
finding. It does not review several findings, use plugins, scan folders that
are not git repositories, or prove that a real model will always follow the
sequence. Large scan or diff output can stop the example because of its caps.

## Files

`run.mjs` is the command line program. `review-core.mjs` holds the sample,
safety checks, capture and printing. `vercel-ai-sdk.mjs` is the only file
that uses the AI SDK, so another SDK can fit behind the same core.
