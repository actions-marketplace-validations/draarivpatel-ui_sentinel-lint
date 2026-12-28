# GitHub Action

sentinel-lint ships as a composite GitHub Action. It uses the Node.js runtime
already present on GitHub hosted runners, invokes no shell commands internally,
and writes SARIF 2.1.0 that GitHub Code Scanning accepts directly.

## Basic pull request check

```yaml
name: security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  sentinel-lint:
    runs-on: ubuntu-latest
    steps:
      - name: checkout
        uses: actions/checkout@v4
      - name: sentinel-lint
        uses: draarivpatel-ui/sentinel-lint@v0.18.0
        with:
          path: .
          fail-on: high
```

The step fails when a finding reaches the selected threshold. The default
`high` threshold means `error` and `critical` findings fail the step.

The step also fails, with exit code 4, when part of the repository could not be
checked. The log and the step summary name every part. See
[incomplete scans](configuration.md#incomplete-scans). `fail-on: none` never
fails after a scan, so read the `scan-complete` output in that case.

## GitHub Code Scanning

```yaml
name: security-scanning

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  sentinel-lint:
    runs-on: ubuntu-latest
    steps:
      - name: checkout
        uses: actions/checkout@v4
      - name: sentinel-lint
        id: sentinel
        uses: draarivpatel-ui/sentinel-lint@v0.18.0
        with:
          path: .
          format: sarif
          sarif-file: sentinel-lint.sarif
          fail-on: high
      - name: upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.sentinel.outputs.sarif-file }}
```

When `path` is a subdirectory, artifact URIs in the SARIF file are prefixed
back onto the workspace relative path so code scanning annotations land on the
correct files.

## Inputs

| Input | Default | Meaning |
| ----- | ------- | ------- |
| `path` | `.` | Directory or file to scan. The resolved path must stay inside the GitHub workspace. |
| `config` | empty | Optional path to a `.sentinelrc.json` file. |
| `format` | `sarif` | `sarif`, `text` or `json`. `text` uses the human terminal reporter. |
| `sarif-file` | `sentinel-lint.sarif` | SARIF output file used when `format` is `sarif`. It must stay inside the workspace. |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low` or `none`. |
| `baseline` | empty | Optional [baseline file](#baseline). Only findings that are not in it fail the step. It must stay inside the workspace. |
| `args` | empty | Extra validated scan flags. Supported flags are `--include`, `--exclude`, `--plugin`, `--max-findings`, `--quiet`, `--color` and `--no-color`. |

The action input severities map onto the CLI severity names like this:

| Action value | CLI threshold | Behavior |
| ------------ | ------------- | -------- |
| `critical` | `critical` | Only critical findings fail |
| `high` | `error` | Error and critical findings fail |
| `medium` | `warning` | Warning, error and critical findings fail |
| `low` | `info` | Every finding fails |
| `none` | `off` | Findings are reported but never fail the step |

## Outputs

| Output | Meaning |
| ------ | ------- |
| `sarif-file` | Path to the generated SARIF file, empty when `format` is not `sarif` |
| `findings-count` | Total findings reported by the scan, including known baseline findings |
| `exit-code` | sentinel-lint exit code, using the same contract as the CLI |
| `scan-complete` | `true` when everything could be checked, `false` otherwise |

Example using outputs:

```yaml
- name: sentinel-lint
  id: sentinel
  uses: draarivpatel-ui/sentinel-lint@v0.18.0
  with:
    fail-on: none
- name: print count
  run: echo "findings=${{ steps.sentinel.outputs.findings-count }}"
```

## Baseline

Write a [baseline](configuration.md#baseline) with the CLI, using the same scan
path as the `path` input, and commit it:

```bash
npx sentinel-lint scan . --write-baseline sentinel-baseline.json
```

```yaml
- name: sentinel-lint
  uses: draarivpatel-ui/sentinel-lint@v0.18.0
  with:
    baseline: sentinel-baseline.json
```

The `baseline` input needs `v0.5.1` or later. A
missing or invalid file fails the step with exit code 2. The step summary shows
how many findings are known and new, and lists stale entries. A baseline never
makes an [incomplete scan](configuration.md#incomplete-scans) pass: the step still fails with exit code 4.

A baseline inside the scanned folder can be edited by the pull request that is
being checked. Require review for changes to it, for example with a
`CODEOWNERS` entry and required code owner review:

```text
/sentinel-baseline.json @your-org/security
```

Or use the copy from the base branch, which the pull request cannot change:

```yaml
- uses: actions/checkout@v4
- name: take the baseline from the base branch
  if: github.event_name == 'pull_request'
  env:
    BASE_SHA: ${{ github.event.pull_request.base.sha }}
  run: |
    git fetch --no-tags --depth=1 origin "$BASE_SHA"
    rm -rf -- base-baseline.json
    git show "$BASE_SHA:sentinel-baseline.json" > base-baseline.json
- uses: draarivpatel-ui/sentinel-lint@v0.18.0
  with:
    baseline: ${{ github.event_name == 'pull_request' && 'base-baseline.json' || 'sentinel-baseline.json' }}
```

The base branch must already hold the baseline, or the second step fails. A
pull request can also edit the workflow, `.sentinelrc.json` and inline
suppressions, so those need the same review.

## Extra arguments

`args` is parsed as data, never evaluated by a shell. Quote values that contain
spaces. Flags that would override the dedicated action inputs, such as
`--format`, `--output`, `--config` and `--fail-on`, are rejected.

```yaml
- name: sentinel-lint
  uses: draarivpatel-ui/sentinel-lint@v0.18.0
  with:
    args: --exclude 'generated/**' --exclude 'vendor/**' --max-findings 50
```

A plugin is executable JavaScript. Use `--plugin` only for a trusted file in
the checked out workspace, exactly as you would treat a package install script.

## Step summary

Every completed scan appends a compact markdown table to
`GITHUB_STEP_SUMMARY`. Finding text is escaped before it is written so file
names and plugin messages cannot inject HTML, links or Markdown or break the
table. Text from the repository cannot start a workflow command in the log.

The table has room for 20 findings. When there are more, the most severe ones
come first, new ones before those that the baseline knows. Below it stand one
line per rule and the actions that are not pinned, each once with the number of
places that use it.

## SARIF details

The log is SARIF 2.1.0 and lists every rule under `tool.driver.rules`.

| sentinel-lint severity | SARIF level |
| ---------------------- | ----------- |
| `critical`, `error` | `error` |
| `warning` | `warning` |
| `info` | `note` |

Three rules report [inputs that only the project sets](rules.md#who-can-write-an-input)
as a `warning`. The level of such a result is `warning`. The severity label in
the Security tab of GitHub belongs to the rule, so it still says critical or high
there.

With a baseline, each result also has a `baselineState`.

Every result has a stable `partialFingerprints` hash that does not change when a
finding moves down a file. Rule metadata includes CWE and OWASP taxonomy tags,
precision, security severity, documentation links and remediation text.

## Security properties

- A configuration file in the workspace can load plugins, and plugins are code.
  Use the `pull_request` trigger with a read only token and no secrets. Do not
  use `pull_request_target`.

- Input expressions are assigned to environment variables in `action.yml` and
  are never interpolated into a shell script.
- The runner is a Node.js program that scans through the same engine as the
  CLI. It does not call a shell.
- Scan, config, plugin and SARIF paths must resolve inside the workspace after
  symbolic links are resolved.
- `args` accepts only known long options and treats shell metacharacters as
  literal argument text.
- The composite action itself is covered by the repository self-scan, which
  also scans composite action metadata for script injection.

## How this repository validates the action

The CI workflow runs `npm test` and `npm run self-scan` on Linux and Windows
with Node.js 18, 20, 22 and 24. A separate smoke job invokes `uses: ./` on both
operating systems against `examples/clean-repo` and `examples/vulnerable-repo`,
then validates the outputs and parses the generated SARIF as version 2.1.0.
