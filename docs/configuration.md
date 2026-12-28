# Configuration

Put a `.sentinelrc.json` at the scan root, or in the current folder when scanning
another path. The file in the scan root comes first, then the one in the current
folder. Pass `--config` to use an explicit file instead. Comments and trailing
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
  "lowerTestFindings": true,
  "maxFileSize": 1048576,
  "maxFiles": 100000
}
```

Rule values are `info`, `warning`, `error`, `critical` or `off`. Unknown rule
ids and unknown top level keys produce diagnostics instead of being ignored
silently. Both `scan` and `rules` print configuration warnings to standard
error before loading plugins. Unknown rule ids are checked after plugins load.

`trustedActions` is a narrow owner or repository prefix allowlist for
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

## Findings in tests

A compiler test calls `eval` on purpose. So `repo/dangerous-eval` and
`repo/dangerous-html-sink` report a call as a warning, not as an error, when it is in a
test, a fixture or a benchmark and that file writes the whole value itself. Such a finding is still in every report, is counted, and
has a note that says why. No other rule looks at this, and tokens stay critical
everywhere.

A file counts as one of them by its path below the scan root, in small or capital letters:

| What | Names |
| ---- | ----- |
| Folder, at any depth | `test`, `tests`, `unit-tests`, `integration-tests`, `e2e-tests`, `e2e`, `spec`, `specs`, `testdata`, `testcases`, `testsuite`, `fixture`, `fixtures`, `bench`, `benches`, `benchmark`, `benchmarks`, and `__tests__`, `__specs__`, `__fixtures__`, `__mocks__`, `__snapshots__`, `__benchmarks__` |
| File | `test_*`, and names that end in `.test`, `.tests`, `.spec`, `.specs`, `.bench` or `.benchmark` before the extension, also with `-` or `_` in place of the first dot |

A `-` or `_` may stand between the words, as in `test-data`, and the last letter `s` may be
missing. Examples, documentation and everything below `.github` do not count.

A value is written in the file when it is only text and numbers, as in
`eval("1 + 1")`, or a `const` or `let` that never gets anything else in this file, as in
`const code = "1 + 1"; eval(code)`. Such pieces may be joined with `+`, in a template or in
a condition. In a plain `<script>` block on an HTML test page, a call such as
`document.write(["a", "b"].join(""))` also gets a warning when every item and the
separator are quoted strings in the call. It stays an error when a `<` or `>` stands before
it in the same block, or when the page holds `<svg>`, `<math>`, `<frameset>` or a broken
comment such as `<!-->`. Values from the network, a file, an artifact
or a message stay errors. So do parameters, imports, `var`, stored lists, objects,
properties and unknown call results. An assignment that can carry an earlier variable
value also stays an error, including `+=`, `||=`, `??=`, chained assignments and
assignments in brackets. In `.html`, `.htm`, `.vue` and `.svelte` files only text in
the call itself counts.

`--fail-on` compares the severity in the report. On the command line the default is
`warning`, so such a finding fails a build like before. With `--fail-on error` it does not.
**In the GitHub Action the default is `fail-on: high`, which means `error`, so there these
findings no longer fail the build.** Set `fail-on: medium` or `"lowerTestFindings": false`
to change that.

A name proves nothing about a file. To report tests like all other code, set
`"lowerTestFindings": false`. For one rule, give it a severity in `rules`, as in
`"repo/dangerous-eval": "error"`, which then goes for all of its findings. A baseline
that has a finding with the higher severity also knows it with the lower one.

## Failing a build

| Code | Meaning |
| ---- | ------- |
| 0 | Scan completed, no finding reached the fail threshold |
| 1 | At least one finding reached the fail threshold |
| 2 | Usage error, missing path, invalid configuration or invalid baseline |
| 3 | Unexpected internal error |
| 4 | No finding reached the threshold, but the scan is incomplete |

By default the threshold is `warning`. `--fail-on critical` makes the command
advisory for errors but blocking for critical findings, and with
`--fail-on off` neither findings nor an incomplete scan fail the command. Usage
and internal errors still do.

## Incomplete scans

A scan is incomplete when a finding could be missing:

- more than `maxFiles` files, which is 100,000 by default, more than a million files and
  folders in total, or folders deeper than 32 levels
- more text or more findings than fit into the memory, see below
- a file or folder that cannot be read
- a workflow, action, Dockerfile, Compose file, Kubernetes manifest, CircleCI config, agent
  instruction file, MCP manifest, `package.json` or `.npmrc` that is larger than `maxFileSize`
- one of those names as a symbolic link to a file that the scan did not read
- a rule or plugin that failed, or a file that is too large or too deeply nested for a rule
- a file with more findings of one rule than the rule lists. That is 50 for tokens and hidden characters and 100 for some other rules
- a workflow script with text from outside in which a quote or a command substitution never closes, or with a here-document ending that shells read in different ways
- a file that goes over a work limit, for example one that repeats a large block through YAML aliases or holds many quotes or lists that never close. For workflows there is also a limit on what all files of a scan together repeat through aliases. The container secret rule has its own limit for long paths, copies between stages and more than 1000 writes of secret data or file removals in one `RUN`

The reports name every reason, `summary.complete` is `false` in JSON and
`executionSuccessful` is `false` in SARIF. To get a complete scan, raise the
limit or put paths that you do not want to check into `exclude`. Files that
are excluded, binary files and other large files do not make a scan incomplete.

Security relevant files are read before all others, so `maxFiles` never hides
them behind ordinary files.

The texts of all files stay in memory during a scan. They may take 40 percent of the
memory that Node.js allows itself, and at most 1 GB. A character takes one byte, or two
in a file with any character outside Latin-1, such as an arrow or an emoji. By default
Node.js often allows itself about 2 GB, which leaves more than 800 MB for text. When a
scan reaches this limit (`text-limit`), put folders that need no check into `exclude`, or
give Node.js more memory, as in `NODE_OPTIONS=--max-old-space-size=3072`. That is enough
for 1 GB of text. A `maxFiles` above 100,000 raises the 1 GB, by 10 KB for each file.

A report holds up to 300,000 findings, or fewer when Node.js has less than about 1.8 GB of
memory. With more (`finding-scan-limit`), those with the lowest severity are left out first.

Many small Kubernetes, Compose, GitLab or CircleCI files can make a scan about three times
slower once their parsed form takes more than 15 percent of that memory, because each rule
then reads them again. In one test this began at about 10 MB of short manifests with 2 GB.
Nothing is left out. More memory for Node.js makes such a scan fast again.

Folders such as `node_modules`, `dist` and `vendor` are skipped. In a folder named
`build` only Dockerfiles are read, at any depth, because such a folder can hold
source or output. Folders in it that are too deep, cannot be read or are over the
limit for files and folders are left out and do not make a scan incomplete. Only one
that cannot be read because too many files are open does. Put `build/**` into
`exclude` to leave all of it out.

Below `.github` only `.git` and `node_modules` are skipped, and a `build` folder is
read in full. A `.github` inside a `build` folder is limited to Dockerfiles too.

A symbolic link is never followed. When `CLAUDE.md` or another file in the list
above is a link to a file that the same scan already read, the rules see that
text under both names. A `.github` or `.github/workflows` that is itself a link to
a folder is not followed and not reported, so scan the folder it points to.

## Fixing findings

```bash
sentinel-lint scan . --fix-dry-run
sentinel-lint scan . --fix
```

`--fix` repairs findings of `actions/script-injection`. It moves the expression
into the `env:` of the step and puts a quoted variable in its place:

```yaml
# before
- run: echo "${{ github.event.issue.title }}"

# after
- env:
    ISSUE_TITLE: ${{ github.event.issue.title }}
  run: echo "$ISSUE_TITLE"
```

All other bytes of the file stay as they are. The same expression gets one
variable per step, an `env:` entry holding exactly that value is reused, and a new
name is never one that the file already mentions. Then the folder is scanned
again, and the report and the exit code describe what is left.

`--fix-dry-run` prints a diff to stdout and writes nothing. Its exit code is the
one of a normal scan. Changed lines are printed as they are, so a secret on such a
line is in the output. Apply the diff with `git apply --unidiff-zero`.

Both list every finding that was fixed or skipped on stderr, or only the totals
with `--quiet`. The list never quotes the script.

### What is skipped

A finding is left alone, with a reason, when a quoted variable would not be safe
or could change what the script does:

- the value chooses a command, a file or a variable name, or is in arithmetic, a
  pattern, an array, backticks, `${...}`, `$'...'` or a shell comment
- the command can run its input as code, such as `eval`, `bash -c`, `python -c`,
  `ssh`, `sed`, `awk` or `find`, or the script does that later with a copy
- the value is piped or passed into a function of the script, or the script uses
  what one of its functions prints, as in `$(name)`
- the value is written to `GITHUB_ENV`, `GITHUB_PATH` or a script file
- the value is written to any other file, and the script also runs or reads
  files. Only a few commands such as `echo`, `mkdir` and `test` are known not to,
  and the order of the commands is not considered. Writing to `GITHUB_OUTPUT`,
  `GITHUB_STEP_SUMMARY` or `/dev/null` does not count
- the script uses `alias`, `coproc`, `>(...)`, `$_` or an integer variable such
  as `declare -i n`. Then nothing in it is changed
- the heredoc has a quoted delimiter, so a variable would not be expanded there
- the value has no quotes and is not a git branch name such as `github.head_ref`.
  Quoting a title or another free text would change how the shell reads it
- `cmd`, other shells and jobs whose shell is not known. Set `shell:` to help.
  In PowerShell, only a double quoted string that is printed, or assigned to a
  variable that the script does nothing but print, is changed
- steps with anchors, aliases, duplicate keys or in flow form, and files with
  YAML errors
- the file would still have the problem, or a new one, when it is checked again

The fix makes a value safe for the shell of the step. A program that receives it
can still treat it in its own way, for example as an option when it starts with
`-`, so review the change. An unquoted branch name that is empty used to
disappear and is an empty argument afterwards.

### With other options

- Suppressed findings, excluded files and a rule that is `off` are not changed.
  `--fail-on` does not limit what is fixed.
- Findings that a `--baseline` knows are not changed, and stderr says how many were left.
  To clean them up, run `--fix` without it and write the baseline again. An
  [equal copy](#what-matches) of a new finding is the exception.
- `--write-baseline` and `--output` get the result after the fix.
- `--fix-dry-run` cannot be combined with `--fix`, `--output`, `--write-baseline`
  or the JSON and SARIF formats.

Files are only written inside the scanned folder and never through a link. A
file that changed after the scan, is read-only or is not valid UTF-8 is skipped.
Each file is replaced in one step, so an interrupted run leaves the old or the new
text, and at worst a file that ends in `.tmp` next to it. A file with more hard
links is separated from them.

## Pinning actions

```bash
sentinel-lint pin .            # print a diff
sentinel-lint pin . --write    # change the files
```

`pin` repairs findings of `actions/unpinned-action`. It replaces the tag with the
commit that the tag leads to now, and puts the version in a comment:

```yaml
# before
- uses: some-org/some-action@v4

# after
- uses: some-org/some-action@0123456789abcdef0123456789abcdef01234567 # v4.2.2
```

A pin freezes the code that runs. It does not say that this code is good, so read
the diff, and let Dependabot or Renovate bring updates.

It works on what the rule reports: `trustedActions`, `exclude`, ignore comments and a
rule that is `off` count here too, and `actions/*` and `github/*` stay as they are.
`--changed`, `--include` and `--exclude` limit the files as in a scan, and what a
`--baseline` knows is neither changed nor looked up, except an
[equal copy](#what-matches) of a new finding.
Plugins are never loaded.

### What is sent

`pin` is the only command that uses the network. For each action it sends the
owner, the repository and the ref to `https://api.github.com`, once per repository
and ref. A branch takes a second request. So does an annotated tag, which is asked for
by the id that the first answer gave. Nothing else from your files is sent, but names of
private repositories in your workflows are sent there too.

- `GITHUB_TOKEN`, or else `GH_TOKEN`, is used when it is set. It raises the limit of 60
  requests an hour and gives access to private repositories. It only goes to that
  host, also when an answer redirects, and is never printed. It needs no write access.
- `GITHUB_API_URL` names a GitHub Enterprise server, as in
  `https://github.example.com/api/v3`. It must start with `https://`. Actions that are
  only on github.com are not found there.

### Which commit

- A tag wins over a branch with the same name, as it does when GitHub runs the
  workflow. An annotated tag is followed to its commit.
- For a tag that moves, such as `v4`, the comment names the most exact version tag on the
  same commit, such as `v4.2.2`. When none is found it names `v4`. If the version tags
  are annotated, only the newest is checked, because each one costs a request.
- A branch such as `main` is named and left. `--branches` pins the commit that it has now,
  with the comment `# main`.

### What is left alone

Only the ref and the version comment change. A comment that is only a version is
replaced. Any other comment stays behind the version, as in `# v4.2.2 # needed for x`.
Renovate updates such a line, while Dependabot only changes the version when it is
the last word of the comment.

These places are listed with a reason and stay as they are:

- a repository, tag or branch that is not there, or that needs a token
- a `uses:` without a ref, or one that is not written as `owner/repo@ref`
- a step in flow form, as in `{uses: a/b@v1}`, a block scalar and a value with escapes
- a YAML anchor that is also used for something other than `uses:`
- files with YAML errors, unusual line breaks or bytes that are not UTF-8, and links
- `slsa-framework/slsa-github-generator`, whose workflows fail without a version tag

### Exit codes and formats

| Code | Meaning |
| ---- | ------- |
| 0 | nothing is left to pin |
| 1 | references are not pinned: the diff would change them, or they were left |
| 2 | wrong options or configuration |
| 3 | internal error |
| 4 | some could not be looked up, or a file could not be read |

At the rate limit `pin` stops asking, keeps what it has found, says when to run it again and
exits with 4. After `--write` the next run only asks for the rest. One request without an answer,
or an answer over 20 MB, only leaves its own action. A second request without an answer in
a row stops the run. To check pins in CI,
`sentinel-lint scan` does it without the network.

`--format json` lists `pinned` with `file`, `line`, `column`, `uses`, `kind`, `commit` and
`version`, and `left` with a `code` and a `reason`. The codes are `branch`, `not-found`,
`no-ref`, `not-literal`, `needs-tag`, `not-editable`, `not-written`, `lookup-failed` and
`not-looked-up`.

## Baseline

A baseline records the findings a project already has, so that only new
findings fail the scan.

```bash
sentinel-lint scan . --write-baseline sentinel-baseline.json
sentinel-lint scan . --baseline sentinel-baseline.json
```

`--write-baseline` records every current finding, whatever its severity, and
exits 0. After an [incomplete scan](#incomplete-scans) it says that findings can be
missing from the file and exits 4, unless `--fail-on` is `off`. It cannot be
combined with `--baseline`. To clean up or extend a
baseline, write it again. Use the same scan path to write and to read it,
because file paths in the baseline are relative to the scan root.

With `--baseline`, known findings are still reported and only new findings
count toward `--fail-on`:

| Format | Known and new findings | Stale entries |
| ------ | ---------------------- | ------------- |
| terminal | `[known]` before the message, counts in the summary | The first 100 are listed, only counted with `--quiet` |
| JSON | `baselineState` of `unchanged` or `new` on each finding | `baseline.stale` |
| SARIF | `baselineState` of `unchanged` or `new` on each result | `runs[0].properties.baseline.stale` |

A stale entry records more findings than the scan found. Write the baseline
again after a cleanup: until then, a new finding that matches the entry counts
as known, up to the recorded number. When `--max-findings` caps the terminal
report, new findings take the places first. A baseline file that is missing,
invalid or larger than 50 MB stops the scan with exit code 2.

A baseline never makes an incomplete scan pass. When every finding is known but
a file could not be checked, the exit code is 4. Entries that were not found in
such a scan can belong to the part that was not checked, so do not remove them.

`--write-baseline` and `--output` refuse a path inside the scanned folder that is
a link to a file outside of it.

Known findings stay in the SARIF log, so they can still appear as code scanning
alerts after an upload.

### What matches

The file holds, for each rule, file and message, a fingerprint and a count. It
holds no source text or messages. Line numbers are not part of the match, so a
finding that moves is still known. If a file has more matching findings than
the count, the extra ones are new. The scanner cannot tell which copy is the
new one, so the first ones in report order are treated as known. For the same reason
`--fix` and `sentinel-lint pin` repair all copies in a file when one of them is new. When one
of the copies cannot be repaired, they leave all of them, so that the scan still fails.
After a repair the entry is stale, so write the baseline again.

This also means:

- Replacing a recorded mistake with another one that has the same rule, file
  and message is not noticed.
- Some rules report a problem once per file, job or step. Another copy there
  is not a separate finding, so it is not new.
- Some rules stop at 100 findings per file. A file with more makes the scan
  incomplete, because an extra one would not be reported.
- Some rules have a lower severity for text that only the project itself writes. A
  finding that was recorded with it is new when outside text reaches it later. An
  entry for the higher severity covers both, and so do entries of version 0.14.2
  and older.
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

## The text report

The text report lists every finding by file. When the findings fill more than
one screen, equal findings become one entry with all of their places. Critical
and error findings come first, by file, and the files with a critical one before
the others. Warnings and infos follow by rule:

```text
.github/workflows/triage.yml
  14:26     CRITICAL actions/script-injection  Untrusted expression "${{ github.event.issue.title }}" is interpolated directly into a shell script. [...]
            1 more in this file: 31:20 "${{ github.event.issue.body }}"
            fix: Put the value in an env: variable and reference the shell variable ("$TITLE"), which the shell treats as data. [...]

WARNING  actions/unpinned-action  48 findings
  fix: Pin the action to a full 40 character commit SHA and let a dependency bot update it deliberately.
  Third-party action "other-org/setup-tool@v4" uses ref "v4" but is not commit-pinned in the workflow or lockfile; [...]
    "other-org/setup-tool@v4", 41 places
      .github/workflows/build.yml:12:9, 48:9, 90:9
      [...]
  These actions belong to the owner of this repository. A tag or branch of them can move too.
    "example-org/app/.github/actions/sign@main", 7 places
      .github/workflows/release.yml:20:9, 41:9
      [...]
```

Only findings of one rule with the same severity, note and text are put together.
What may differ is a name in double quotes, and that is shown behind the place.
The fix of a rule stands below its first finding. A long report ends with what to
do first, because that is where a terminal stops:

```text
Findings by rule:
  CRITICAL   2  actions/script-injection
  ERROR      1  container/host-network
  WARNING   48  actions/unpinned-action, by action:
                41 places  other-org/setup-tool@v4
                 7 places with actions of the owner of this repository

Fix these first:
  CRITICAL  .github/workflows/triage.yml:14:26  actions/script-injection, 1 more in this file
            Put the value in an env: variable and reference the shell variable ("$TITLE"), which the shell treats as data.
  ERROR     deploy/compose.yml:9:5  container/host-network
            Use an explicit Compose network and publish only required ports.

Next, see how --fix would repair 2 critical or error findings:
  sentinel-lint scan . --fix-dry-run
```

At most five places are named, critical ones before errors, and one of each rule
before a second one of the same rule. Tests, examples, documentation, minified
files and findings whose note says "Not known who writes" come after others of the
same severity. The command is `--fix-dry-run` when `--fix`
can repair some of them. When there are only warnings, it is `pin` for actions
with a version tag, and otherwise `--write-baseline` when there is no baseline yet.
In all other cases it is `explain`. A baseline records everything that a scan finds. It is not
suggested with `--changed` or `--max-findings`, which leave findings out of the
report, when a file named `sentinel-baseline.json` is there already, or when the
configuration lowered a rule that is critical or error on its own. Findings that a
baseline knows are not counted in this part. The lists are shorter on a small terminal. In a log or a file, more than 50 lines count as
one screen. `--quiet` prints only the counts. The other formats do not group findings like
this, so read them with a program.

An action counts as one of the owner when it has the same owner as the git
remote `origin` on github.com. For that, `.git/config` in the scanned
folder is read as text, and git is not started. The finding stays: somebody who
cannot change this workflow may still be able to move that tag or branch, and
`./path` needs no pin. The other formats still call it a third-party action.

## Reports for coding agents

`--format agent` writes a short Markdown report meant to be read by a coding
agent such as Claude Code, Codex, Cursor or T3 Code:

```bash
sentinel-lint scan . --format agent
```

The first line is the verdict: `PASS`, `FAIL`, or `INCOMPLETE` when part of the
repository could not be checked, which is never a pass. Then each finding is
listed once, ordered by severity and file, with the rule id, the position, what
is wrong, how to fix it and the `sentinel-lint explain` command that explains
the rule. The last two stand only at the first finding of a rule. When `sentinel-lint pin`
or `--fix` may repair findings, the commands stand above the list, quoted for sh, bash and
zsh. They have the options of
the scan, so they only change findings that the report lists as new, and their equal copies. No command is printed
when a name in it has a line break or another control character. Identical findings at the same place are grouped with a count. At
most 50 groups are printed. New findings get priority over known ones when
space runs out. A line says how many findings were left out and that
`--format json` lists them all. The report ends with the exact command
that runs the same scan again, so an agent can fix the findings and prove they
are gone. Text that comes from the scanned repository is control stripped,
kept on one line and capped, so a hostile file name or message cannot start
a new Markdown block of its own. Finding text sits inside code spans, so links
or HTML in it are not active.

`sentinel-lint explain <rule-id>` prints the rule's section of the rule
reference as plain text, its default severity and the comment that ignores one
line. An unknown id exits 2 and names the closest known ids.

## Scanning only what changed

`--changed` keeps the scan over the whole repository, because some rules need
it, but reports and fails only on findings in files that changed against a git
revision:

```bash
sentinel-lint scan . --changed
sentinel-lint scan . --changed=main
```

Without a value the revision is `HEAD`. The changed set is what differs from
the revision in the working tree, plus staged and untracked files. The scan
reads the files as they are on disk, not the staged version. A finding in
an unchanged file still counts when one of its related locations is in a
changed file. The terminal and agent reports say how many findings were left
out and how many of those concern the whole repository. For example, a missing
`SECURITY.md` counts as a repository-wide omission unless the change removed it.

In the [JSON summary](../schemas/report-summary.schema.json),
`summary.omittedUnchanged` is the total left out and `summary.omittedRepository`
is the repository-wide part of that total. Do not add the two counts. SARIF
uses the same names under `runs[0].properties`. Both counts are present even
when zero and absent without `--changed`.

The agent format prints a command to check
again that names the commit id, because `HEAD` moves with the next commit.
When the scan path is not inside a git repository, git is missing or the
revision does not name a commit, the command exits 2. A revision that starts
with `-` is refused. Write the revision in the
`--changed=ref` form when anything else follows the flag on the command line.

The repository's own git configuration is not trusted: the diff runs with the
file system monitor and hooks pinned off, never through a shell and never with
the repository as its working folder. A repository that configures a `clean` or
`process` filter command is refused, because running git there would execute
it, and so is one whose configuration names another working tree. The files
themselves are compared with the commit, so no flag in the repository can hide a
change. Only a difference between Windows and Unix line endings does not count.
Everything in a submodule counts as changed. Leave one out with `--exclude`.
Files that git ignores count as unchanged. The global git configuration is not
read either, except for the folders in `safe.directory`.

A baseline is applied to the full scan before the changed filter, so a known
finding in a changed file stays known. `--write-baseline` still records every
finding of the full scan.

## Inline suppression

```js
// sentinel-ignore-next-line
const parsed = eval(document); // documented exception

const parsed = eval(document); // sentinel-ignore-line repo/dangerous-eval

// sentinel-ignore-file repo/dangerous-html-sink -- generated template
```

A marker with nothing behind it suppresses every rule for its target. Text after
`--` is a human reason and is ignored, so a sentence that mentions a rule id
cannot accidentally widen a suppression. If the text in front of `--` holds no
rule id, for example because it is mistyped, the marker suppresses nothing and
the scan says where it is.
