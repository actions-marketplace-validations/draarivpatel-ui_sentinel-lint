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
| 2 | Usage error, missing path or invalid configuration |
| 3 | Unexpected internal error |

By default the threshold is `warning`. `--fail-on critical` makes the command
advisory for errors but blocking for critical findings, and with
`--fail-on off` findings never fail the command. Usage and internal errors still
do.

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
