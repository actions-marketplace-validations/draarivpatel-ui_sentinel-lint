# Configuration

Put a `.sentinelrc.json` at the scan root, or pass `--config`. Comments and trailing
commas are accepted.

```json
{
  "failOn": "warning",
  "include": [],
  "exclude": ["vendor/**", "tests/fixtures/**"],
  "rules": {
    "repo/missing-security-policy": "off",
    "actions/unpinned-action": "error"
  },
  "plugins": ["./tools/sentinel/team-rules.mjs"],
  "trustedActions": ["example-org/example-action"],
  "trustedNonRootImages": ["images.example.com/team/"],
  "trustedArtifactOnlyScratchStages": ["artifacts"],
  "trustedActionsLockEnforcement": false,
  "maxFileSize": 1048576,
  "maxFiles": 20000
}
```

Rule values are `info`, `warning`, `error`, `critical` or `off`. Unknown rule
ids and unknown top level keys produce diagnostics instead of being ignored
silently. `trustedActions` is a narrow owner or repository prefix allowlist for
`actions/unpinned-action`; prefer a full commit SHA and use the allowlist only
for a deliberate exception. `trustedNonRootImages` is the matching deliberate
exception list for image families whose documented tag contract runs without
root. Entries are exact repositories, or namespaces only when they end in `/`,
and Docker tags remain case sensitive. The built in distroless prefix is
already recognized and every tag still needs lowercase `nonroot` as a whole
component. Tag inference never applies when a digest selects the image.
`trustedActionsLockEnforcement` is false by default because the scanner cannot
prove from repository contents that the hosting platform enforces
`.github/workflows/actions.lock`. It is operator policy, not repository policy:
when a config file inside the scan root sets it true, the scanner ignores that
value and emits a warning. Symlinks are resolved before making that decision,
and enforcement stays off if the scanner cannot resolve the config location.
Enable it only through a config file outside the scan root, or through a direct
scan API caller that has verified the external enforcement. Otherwise a valid
lockfile never suppresses an unpinned-action warning. `trustedArtifactOnlyScratchStages` is the explicit opt in for final scratch
stages that are only artifact exports; it names exact stage aliases and still
requires file-transfer-only content with a cross-stage copy proven through a
numeric stage index. Named stage references are not proof because a Docker
named build context can override them. Setting a rule
itself to `off` remains the broad opt out.

## Failing a build

| Code | Meaning |
| ---- | ------- |
| 0 | Scan completed, no finding reached the fail threshold |
| 1 | At least one finding reached the fail threshold |
| 2 | Usage error, missing path, invalid configuration or invalid baseline |
| 3 | Unexpected internal error |

By default the threshold is `warning`. `--fail-on critical` makes the command
advisory for errors but blocking for critical findings, and with
`--fail-on off` findings never fail the command. Usage and internal errors still
do.

## Baseline

A baseline records the findings a project already has, so that only new
findings fail the scan.

```bash
sentinel-lint scan . --write-baseline sentinel-baseline.json
sentinel-lint scan . --baseline sentinel-baseline.json
```

`--write-baseline` records every current finding, whatever its severity, and
exits 0. It cannot be combined with `--baseline`. To clean up or extend a
baseline, write it again. Use the same scan path to write and to read it,
because file paths in the baseline are relative to the scan root.

With `--baseline`, known findings are still reported and only new findings
count toward `--fail-on`:

| Format | Known and new findings | Stale entries |
| ------ | ---------------------- | ------------- |
| terminal | `[known]` before the message, counts in the summary | Listed in the report, only counted with `--quiet` |
| JSON | `baselineState` of `unchanged` or `new` on each finding | `baseline.stale` |
| SARIF | `baselineState` of `unchanged` or `new` on each result | `runs[0].properties.baseline.stale` |

A stale entry records more findings than the scan found. Write the baseline
again after a cleanup: until then, a new finding that matches the entry counts
as known, up to the recorded number. When `--max-findings` caps the terminal
report, new findings take the places first. A baseline file that is missing,
invalid or larger than 50 MB stops the scan with exit code 2.

Known findings stay in the SARIF log, so they can still appear as code scanning
alerts after an upload.

### What matches

The file holds, for each rule, file and message, a fingerprint and a count. It
holds no source text or messages. Line numbers are not part of the match, so a
finding that moves is still known. If a file has more matching findings than
the count, the extra ones are new. The scanner cannot tell which copy is the
new one, so the first ones in report order are treated as known.

This also means:

- Replacing a recorded mistake with another one that has the same rule, file
  and message is not noticed.
- Some rules report a problem once per file, job or step. Another copy there
  is not a separate finding, so it is not new.
- Rules stop at a fixed number of findings per file. In a file that already
  reaches that limit, an extra one may not be reported at all.
- A renamed file, or a changed message after an upgrade or an edit, makes the
  finding new and its old entry stale.
- A fingerprint is an unsalted hash of the rule id, file path and message. If a
  message quotes a short or guessable value, someone with the baseline could
  confirm a guess of it.

### Protect the baseline

A baseline inside the scanned folder can be edited by the pull request that is
being checked, so a pull request can add its own findings to it. Review every
change to the file, for example by listing it in `CODEOWNERS` with required
code owner review, or scan with a copy taken from the base branch. See
[the GitHub Action notes](GITHUB_ACTION.md#baseline).

## Inline suppression

```js
// sentinel-ignore-next-line
const parsed = eval(document); // documented exception

const parsed = eval(document); // sentinel-ignore-line repo/dangerous-eval

// sentinel-ignore-file repo/dangerous-html-sink -- generated template
```

A marker with no rule ids suppresses every rule for its target. Text after
`--` is a human reason and is ignored, so a sentence that mentions a rule id
cannot accidentally widen a suppression.
