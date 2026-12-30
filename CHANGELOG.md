# Changelog

All notable changes to sentinel-lint are documented in this file. The format is based on Keep a Changelog, and this project uses Semantic Versioning.

## [Unreleased]

### Added

- Added `terraform/lb-listener-http` (CWE-319), which reports an `aws_lb_listener` with `protocol = "HTTP"` unless its `default_action` redirects to `protocol = "HTTPS"`. Contributed by [@badrisatyam1-ctrl](https://github.com/badrisatyam1-ctrl) in [#308](https://github.com/draarivpatel-ui/sentinel-lint/pull/308).
- Added `terraform/memorydb-tls-disabled` (CWE-319), which reports an `aws_memorydb_cluster` with `tls_enabled = false`. Contributed by [@sam2900](https://github.com/sam2900) in [#304](https://github.com/draarivpatel-ui/sentinel-lint/pull/304).
- Added `terraform/elasticache-at-rest-encryption-disabled` (CWE-311), which reports an `aws_elasticache_replication_group` with `at_rest_encryption_enabled = false`. Contributed by [@Valoux-sec](https://github.com/Valoux-sec) in [#291](https://github.com/draarivpatel-ui/sentinel-lint/pull/291).
- Added `repo/python-insecure-yaml-load` (CWE-502), which reports `yaml.load()` and `yaml.load_all()` without a loader or with `Loader`, `CLoader`, `UnsafeLoader` or `CUnsafeLoader`, also under another name, and `yaml.unsafe_load()` and `yaml.unsafe_load_all()`. Thanks to @avantikaab1507.

### Changed

- `terraform/public-bucket-acl` now reports the `authenticated-read` ACL, which every AWS account can read, and no longer reports `website`, which is not a canned S3 ACL.

### Fixed

- The type declarations compile in a strict TypeScript project. `SarifLog` was declared twice with different fields, and the stream types needed `@types/node`. Streams now use the small `InputStream` and `OutputStream` types, which every Node.js stream fits, and `SarifRun.results` is a list of `SarifResult`.
- `mcp/unpinned-npx-package` knows which npm options take a value. Before, the value of an option such as `--token` was taken for the package and repeated in the finding, and the package behind it was not looked at.
- `actions/expression-dataflow` reads the options of `jq`, `jaq`, `gojq` and `yq` before deciding where the filter comes from. Forms such as `jq -nf /dev/stdin`, `jq -f --arg a b /dev/stdin`, `yq --from-file=/dev/stdin` and a variable file name are now understood, and `yq -f extract` and `yq -f process` are read as front matter.
- `repo/python-insecure-yaml-load` reads type parameter lists, assignment expressions, `pytest.importorskip("yaml")`, class loader attributes used through `self`, conditionals and assignments to loader attributes of `yaml`. A function called `yaml` only hides later uses of that name.

## [0.20.0] - 2026-12-29

### Added

- `actions/expression-dataflow` follows untrusted text that a step writes to `$GITHUB_ENV` into the later steps of the same job or composite action, in POSIX shells and PowerShell. A use is reported only when it is unsafe, such as `eval "$NAME"`, an unquoted `$NAME` or `${{ env.NAME }}` in `run:`. A later fixed write clears the value when it stands plainly in the script, not in a branch, a loop or a step whose `if:` can skip it. PowerShell redirection and simple `Out-File`, `Add-Content` and `Set-Content` forms are covered. `actions/env-file-injection` now also reports a write in which such text can contain line breaks, once, at the value.
- Added `container/compose-mutable-image` (CWE-1357), which reports a Compose service whose image has no tag, or `latest`, `stable`, `edge`, `nightly` or `canary`. A service with `build:` is reported only when its `pull_policy` is `always`, `refresh`, `daily`, `weekly` or `every_<duration>`.
- Added `container/mutable-copy-image` (CWE-1357), which reports a Dockerfile `COPY --from` that takes files out of an external image with such a tag or none. A one-word name that is not a Docker Official Image is taken as a named build context.
- Added `actions/unpinned-docker-action` (CWE-829), which reports `uses: docker://...` without a full SHA-256 digest.
- Added `repo/python-jinja-autoescape-false` (CWE-79), which reports a Jinja2 `Environment` that is created with `autoescape=False`.

### Fixed

- The log of the GitHub Action says that the findings, or the worst 20 of them, are listed in the summary of the run. Before, a red step showed only their number.
- A mistyped command such as `sentinel-lint scna .` is named in the error. Before, the error only spoke of the path behind it.
- The plugin example in the documentation works with `npx` and in the GitHub Action, where the package is not installed next to the plugin. A plugin that imports `sentinel-lint` and does not find it now gets an error that says what to do.
- The commands that a report names start with `npx sentinel-lint` when the scan was started with npx. Before, they began with `sentinel-lint`, which is not found when it is not installed. The README says how to install it.
- `actions/expression-dataflow` now describes `<<<` as input. It accepts more data readers, including `jaq`, `gojq` and registry logins with `--password-stdin`, and warns for an unknown program, a named script or fixed inline code on its own. It still reports text that a shell, an interpreter or a console it knows reads from a here-string as an error. The new messages change baseline fingerprints for affected findings. Review those entries when updating a baseline.
- `repo/hardcoded-token` no longer reports code that only checks how a private key starts and ends, as Home Assistant does with `startswith` and `endswith`. A header that stands anywhere else in a file with an end line is still reported.
- `repo/python-subprocess-shell-true` and `repo/python-verify-false` no longer read a function definition as a call when a backslash at the end of a line splits `def` from the name, and they read a call that is split that way.

## [0.19.0] - 2026-12-29

### Added

- Added `terraform/dynamodb-pitr-disabled` (CWE-770), which reports an `aws_dynamodb_table` with `point_in_time_recovery { enabled = false }`. Contributed by [@Valoux-sec](https://github.com/Valoux-sec) in [#271](https://github.com/draarivpatel-ui/sentinel-lint/pull/271).
- Added `terraform/s3-bucket-versioning-disabled` (CWE-770), which reports an `aws_s3_bucket` with `versioning { enabled = false }` or an `aws_s3_bucket_versioning` with `status = "Disabled"`. Contributed by [@Valoux-sec](https://github.com/Valoux-sec) in [#270](https://github.com/draarivpatel-ui/sentinel-lint/pull/270).
- Added `repo/python-jwt-decode-verify-false` (CWE-347), which reports PyJWT `jwt.decode` calls with `verify=False` or `options={"verify_signature": False}`. Contributed by [@wwerrss](https://github.com/wwerrss) in [#260](https://github.com/draarivpatel-ui/sentinel-lint/pull/260).
- Added `terraform/cloudtrail-log-validation-disabled`, which reports a CloudTrail trail that turns log file validation off. Contributed by [@Devesh-Yadav10](https://github.com/Devesh-Yadav10) in [#266](https://github.com/draarivpatel-ui/sentinel-lint/pull/266).
- Added a checkout-only `examples/agent-sdk` program that shows how an agent SDK can drive the read only MCP server. Its offline run uses a fake model on a temporary repository, needs no key, prints the scanner's own fix preview and writes nothing.
- Added `terraform/dms-publicly-accessible` (CWE-284), which reports a DMS replication instance that sets `publicly_accessible = true`. Contributed by [@sam2900](https://github.com/sam2900) in [#268](https://github.com/draarivpatel-ui/sentinel-lint/pull/268).
- Added `repo/python-os-system` (CWE-78), which reports `os.system` calls whose command is not only fixed text. Contributed by [@Devesh-Yadav10](https://github.com/Devesh-Yadav10) in [#264](https://github.com/draarivpatel-ui/sentinel-lint/pull/264), with testing by [@thecodeworm](https://github.com/thecodeworm).
- Added `terraform/imds-v1-allowed`, which reports `http_tokens = "optional"` in `metadata_options` on EC2 instances, launch templates, launch configurations and spot requests, allowing IMDSv1. Contributed by [@s0um1kx](https://github.com/s0um1kx) in [#156](https://github.com/draarivpatel-ui/sentinel-lint/pull/156).
- `actions/expression-dataflow` follows an untrusted value that a step writes to `$GITHUB_OUTPUT`. When a later step or job puts that output into a script, the finding stands there and names the first value and the line that wrote it. Values of several lines between a delimiter count as well. Checksums, counts, numbers and a value that a later write replaces are clean. Workflows that were clean before can get new findings. Contributed by [@s0um1kx](https://github.com/s0um1kx) in [#109](https://github.com/draarivpatel-ui/sentinel-lint/pull/109).

### Fixed

- `repo/python-os-system` and the rules for `mktemp`, weak hashes, `marshal`, `shelve`, unverified SSL contexts and `jwt.decode` no longer read a function definition as a call when a backslash at the end of a line splits `def` from the name.
- `--include`, `--exclude` and the patterns in the config take wildcards and character classes inside braces, as in `{*.py,*.js}` or `{examples/**,fixtures/**}`. Before, such a pattern was refused. Contributed by [@ds0008](https://github.com/ds0008) in [#276](https://github.com/draarivpatel-ui/sentinel-lint/pull/276).
- `repo/python-os-system` and the other rules for Python calls read a call that is split with a backslash at the end of a line. Before, such a call was missed.
- `repo/python-os-system` no longer takes an unclosed call with a very long text for a closed one.
- `mcp/unpinned-npx-package` names the real package when the spec is an npm alias. For `alias@npm:other@^1.2.3` it now says to pin `other`, not `alias`.
- `mcp/unpinned-npx-package` accepts a full commit hash after `#` for hosted git shorthand such as `github:owner/repo` and `owner/repo`, and gives that form in its advice instead of an invalid `@<version>`. Branches, tags and `semver:` ranges after `#` remain warnings.
- `mcp/unpinned-npx-package` says that a variable picks the package only when the variable stands in the package name. When the variable stands in the version, as in `some-server@${V:-a/b}` or `@scope/server@${V:-a@b}`, the message is the ordinary no-exact-version one again, like `some-server@${VERSION}` already got, instead of blaming the package name.
- `mcp/unpinned-npx-package` no longer treats a spec whose variable is left unclosed, as in `some-server@${V:-${D}`, as a pinned version. A shell or the MCP client leaves such a variable unresolved, so the rule reports it; nested defaults, closed or not, are still read once however deep, and 200,000 nested characters take milliseconds.
- `repo/committed-dotenv` reports a value with the shape of a US social security number, as in `ID=123-45-6789`, whatever the name of the setting says; before 0.18.0 such a line was a warning. Names that say TOTP or end in `_SEC` keep their warning, and durations such as `TIMEOUT_SEC=30` and `INTERVAL_SEC=5` stay quiet.
- `mcp/invalid-config` says that a manifest nested deeper than the reader's limit was not checked, as in 600 open brackets, instead of reporting it as not valid JSON. Reaching the nesting limit is not a syntax error, so the message now says what is really the case.

## [0.18.0] - 2026-12-28

### Added

- Added `terraform/rds-global-cluster-unencrypted`, which reports an RDS global cluster that turns storage encryption off. Contributed by [@haseemajaz](https://github.com/haseemajaz) in [#241](https://github.com/draarivpatel-ui/sentinel-lint/pull/241).

### Changed

- `repo/dangerous-eval` and `repo/dangerous-html-sink` report a call in a test, a fixture or a benchmark as a warning, no longer as an error, when the file writes the whole value itself, as in `eval("1 + 1")`. In a plain `<script>` block on an HTML test page, writing only quoted strings with `document.write(["a", "b"].join(""))` also gets a warning, unless a `<` or `>` stands before it in the block or the page holds `<svg>`, `<math>`, `<frameset>` or a broken comment. A note says why. Parameters, imports and unknown call results stay errors. In the GitHub Action, whose default is `fail-on: high`, these findings no longer fail the build. On the command line the default `--fail-on warning` still fails for them, `--fail-on error` does not. `"lowerTestFindings": false` in the configuration turns this off, and [the documentation](docs/configuration.md#findings-in-tests) has the list of names. Baselines and fingerprints stay valid.
- `repo/hardcoded-token` no longer reports tokens that only count up or down or repeat a character, tokens of Slack, Anthropic and fine-grained ones of GitHub that are only words, closed private key blocks without a key in them, and a few examples that services print in their documentation. Nothing else changes for tokens, in tests either.
- `repo/dangerous-eval` no longer reports a function that is declared with the name `eval`, and calls without an argument.
- `repo/dangerous-html-sink` no longer reports numbers such as `value.toFixed(2)`, a condition with fixed text on both sides, fixed text in `document.write` and `dangerouslySetInnerHTML`, optional properties of types, and reads in the first argument of `expect` or `assert`.
- `repo/child-process-injection` no longer reports `7z`, `unzip` and a few other tools that start no program, when they get a list of arguments, as in `exec.exec('7z', ['x', file])` of `@actions/exec`.
- `repo/committed-dotenv` no longer reports files with only placeholders and harmless settings, such as `PORT=3000`. When a doubtful comment needs a location, it points to the first harmless setting; a file with only empty values and placeholders is not reported.
- A scan reads up to 100,000 files, no longer 20,000. A repository with a number between the two was an incomplete scan and is a complete one now, so its first scan takes longer and can report many more findings, all from files that were not read before. An input of a workflow or action can become a warning, because all of its callers are known now. A `maxFiles` in the configuration works as before.
- A scan stops when the texts of the files take 40 percent of the memory that Node.js has, and at 1 GB at the latest. It is incomplete then, with `text-limit` as the reason, and the message says what helps. Before, such a scan could end without a report because the memory was full. A `maxFiles` above 100,000 raises the 1 GB too.
- A report holds up to 300,000 findings, or fewer with little memory. A scan with more is incomplete, with `finding-scan-limit` as the reason, and leaves out those with the lowest severity first. Before, such a scan could end without a report.
- A scan takes less time, most of all in large repositories. Many files are read at the same time, and text is only taken apart for a rule when the file has a word that this rule looks for. Findings, their order, exit codes and limits stay the same.
- A scan needs less memory. The lines of a file are only split when a rule asks for them, a byte order mark no longer doubles the memory of a file, and the trees of very many Kubernetes, Compose, GitLab and CircleCI files are no longer all kept.

### Fixed

- `repo/dangerous-html-sink` no longer needs very long for a page with many `.innerHTML =` in one comment.
- The `rules` command now reads the `.sentinelrc.json` next to a file target, like `scan` and `pin` already did, instead of falling back to the configuration in the current folder. A path that does not exist now stops with a usage error; on 0.17.0 it listed the rules and ended with 0. Contributed by [@arry043](https://github.com/arry043) in [#249](https://github.com/draarivpatel-ui/sentinel-lint/pull/249).
- `actions/expression-dataflow` no longer keeps the old text of an emptied script file because of an `&` in text that is only written down, as in `echo "R&D" > log.txt` or `echo "url=...?a=1&b=2" >> "$GITHUB_OUTPUT"`. A notes file that is only written into and never run stays quiet, also when a glob, a variable or another case finds it. Text in a file that the script also uses still counts. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#244](https://github.com/draarivpatel-ui/sentinel-lint/pull/244).
- A scan no longer slows down when several files have the same content and many findings, or when `uses:` in a workflow has a very long path.
- `actions/pull-request-target-checkout` now reports a privileged workflow that checks out a literal `refs/pull/.../head` or `refs/pull/.../merge` ref. Refs built from a value, as in `refs/pull/${{ inputs.pr }}/merge`, were already reported.
- `container/remote-add` recognizes `--checksum` only before the source and destination. A download is no longer treated as verified when `--checksum` is its destination.
- `mcp/unpinned-npx-package` requires an exact version for registry packages. Version ranges, partial versions, tags that can move and a variable such as `@${VERSION}`, `@${env:VERSION}` or `@${V:-${D}}` are reported, and so is a variable in the package name; versions written without blanks that npm reads as one, such as `v=1.2.3`, are not; local paths and URL dependencies keep their existing behavior.
- `mcp/insecure-remote-url` treats the whole IPv4 loopback range and IPv4-mapped IPv6 loopback addresses as local. `0.0.0.0` remains exempt.
- A configuration file that exists but cannot be inspected now stops an automatically configured scan with exit code 2 instead of silently using defaults.
- YAML files are read closer to the standard. An anchor counts only in its own document, and a block at the end of a file keeps its last line break. Text on the same line after an end marker (`...`) is reported as invalid and still checked; before, it was skipped without a word.
- SARIF fingerprints for `mcp/invalid-config` stay the same when the same invalid JSON moves to another line.

## [0.17.0] - 2026-12-27

### Added

- New rule `terraform/neptune-unencrypted-cluster` reports a Neptune cluster with `storage_encrypted = false`. Contributed by [@om-kulkarni1281](https://github.com/om-kulkarni1281) in [#239](https://github.com/draarivpatel-ui/sentinel-lint/pull/239).

### Changed

- A text report that fills more than one screen names equal findings once, with all of their places: critical and error findings by file and at the top, the others by rule. The fix of a rule stands below its first finding. No finding and no count is left out. Shorter reports, `--quiet`, the other formats, baselines and the exit codes stay the same.
- The end of a long text report now says what to do for each place under "Fix these first", which moved below the counts by rule. It names one place of each rule before a second one of the same rule, and places in tests, examples and documentation after others of the same severity.
- When a long report has only warnings, it names `sentinel-lint pin` if actions with a version tag are among them.
- A long text report and the step summary of the GitHub Action list the actions of the owner of the scanned repository apart, no longer only those of the repository itself, and do not call them third-party. They are still findings.

### Fixed

- `supply-chain/git-url-dependency` no longer reports a git dependency with a full commit, as in `github:owner/repo#<40 characters>`, or a `file:` path to a folder inside the scanned folder whose `package.json` the scan has read.
- `repo/dangerous-html-sink` no longer reports `props.dangerouslySetInnerHTML` in a comparison, as in `props.dangerouslySetInnerHTML != null`, and as the whole condition of an `if`. Every other use is still reported.
- A baseline shows the entries of findings that are gone as stale. No finding has a new message.

## [0.16.0] - 2026-12-27

### Added

- `sentinel-lint pin` looks up the commit behind the tag of each action that `actions/unpinned-action` reports and shows the change as a diff, as in `uses: owner/repo@<commit> # v4.2.2`. `--write` changes the files, `--branches` pins branches such as `main` too, and `--format json` gives a list for programs. It is the only command that uses the network: it asks `api.github.com`, or the server in `GITHUB_API_URL`, about the owner, repository and ref of each action and sends nothing else from the files. `GITHUB_TOKEN` or `GH_TOKEN` is optional. The built-in rules never use the network.
- `--format agent` names the exact `sentinel-lint pin` and `--fix` commands when they may repair findings in the report.

### Changed

- `--format agent` prints the fix and the `explain` command of a rule once, at its first finding, so a long report is shorter.
- `--fix` and `--fix-dry-run` leave findings alone that the file in `--baseline` knows. They were fixed too before. A line on stderr says how many were left. To look at them too, run `--fix` without `--baseline`. When a file has a new finding that equals a known one, all copies are repaired, or none if one of them cannot be.

### Fixed

- `actions/expression-dataflow` follows a script file through a copy with `cat`, `sed`, `head`, `tail`, `sort`, `grep` or `install -m 444`, and through `cp`, `mv` or `install` into a folder, as in `cat a.txt > f.sh; bash f.sh` or `cp f.sh dir/; bash dir/f.sh`.
- `actions/expression-dataflow` follows the files of a folder through `cp -r`, `cp -a`, `rsync -a` and `mv`, and a name with a star, as in `cp scripts/*.sh out/; bash out/f.sh`.
- `actions/expression-dataflow` follows a value that `sed` puts into a script file, as in `sed -i "s|VERSION|$NAME|" deploy.sh; ./deploy.sh`.
- `actions/expression-dataflow` looks behind programs that only start another one: `timeout`, `nohup`, `setsid`, `stdbuf`, `xargs` and `find -exec`, as in `timeout 5 bash -c "tool $NAME"` or `timeout 5 ./f.sh`.
- `actions/expression-dataflow` reads the text that `printf` writes to a script file with a fixed format, as in `printf 'eval %s\n' '$NAME' > f.sh`.
- `actions/expression-dataflow` no longer reports a script file that is emptied under a name from a variable, as in `: > "$file"`, or replaced by a script with fixed text, as in `cp safe.sh f.sh` or `cat safe.sh > f.sh`.
- In cmd steps a caret at the end of a remark does not hide the next line, a block in a pipe is read again, as in `(echo %%NAME%%) | tool`, and a command behind `2>nul` is seen. `"%NAME:"=%"` is accepted where cmd only prints or stores the value outside a block `( )`, and `call echo %%NAME%%` anywhere, as long as nothing writes them to a file other than `GITHUB_OUTPUT`, `GITHUB_ENV` and `GITHUB_STEP_SUMMARY`. `call echo.%%NAME%%` is still reported, because it starts a program for some paths.
- In PowerShell steps a parameter with `ValueFromRemainingArguments` gets only what the other parameters leave, so `Exec git tag $env:NAME` is accepted for a wrapper that runs `& $Exe @Rest`. `-Name -- $env:NAME` is followed. The values of `$table = @{ ... }` in `Func @table` go to the parameters with these names. A `@name` behind the work limit of the reader no longer ends the rule with an error.
- `actions/script-injection` and the rules beside it no longer count files in a `vendor` folder as run because of a `find` that surely leaves the folder out, as in `find . -name vendor -prune -o -name '*.go' -print`, `find . -name '*.go' -not -path './vendor/*'` or `find . -name '*.go' | grep -v vendor`. Every other line with `find` and the folder still counts, and now `cd vendor` does too.
- A finding of `actions/expression-dataflow` can stand at another line or have another message than in 0.15.0, for example behind `timeout`. With another message a baseline shows it as new. Write the baseline again after you have looked at it.
- `--changed` on a system that tells `CI.yml` from `ci.yml` no longer counts one as changed because of the other.

## [0.15.0] - 2026-12-27

### Changed

- `actions/script-injection`, `actions/env-file-injection` and `actions/expression-dataflow` tell text that anyone can write from workflow and action inputs that only the project itself sets. A finding about such an input is now a `warning` with a note that says why, but only when every expression, variable and command output in the whole script of the step is known as well. The calls in the repository are followed for this. An input that gets, for example, a pull request title or a step output from one of them keeps the severity of the rule, and the note names the file and line of the call. So does an input in a script that uses anything else that is not known, as in `./notify.sh $INPUT "$TITLE"`, an input of a workflow that a script here starts with `gh workflow run` or the API, also when that script is in a folder without findings such as `build`, and everything when a workflow was not read, for example because it is excluded. `actions/github-script-injection` does not follow JavaScript, so its severity stays, and only the note is new. With `--fail-on error`, or `fail-on: high` in the GitHub Action, the warnings no longer fail the build. Name the rule in the config, as in `"actions/script-injection": "critical"`, to keep one severity for all. Baselines stay valid.
- `actions/script-injection`, `actions/github-script-injection` and `actions/env-file-injection` no longer report an input that can only be true, false or a number, as `actions/expression-dataflow` already did.
- `container/missing-non-root-user` reports a last stage `FROM scratch` that only takes files as `info` with a note, because such an image has no command of its own. A program in it still runs as root when somebody starts it with one. An `ADD` of an archive, which can unpack a whole system, keeps the `warning`.
- A baseline entry for a finding with the lower severity of its rule does not cover the same finding with the higher one, so it is new when outside text reaches it. Baselines of earlier releases stay valid.
- Messages in the SARIF report have no control characters and no `<https://...>` links from scanned files.

### Added

- `actions/expression-dataflow` follows untrusted step env values in PowerShell steps, also on Windows runners without a `shell:`. It reports `Invoke-Expression`, `& $env:NAME`, `[scriptblock]::Create`, `pwsh -Command` and inline code such as `cmd /c`. Contributed by [@thecodeworm](https://github.com/thecodeworm) for [#37](https://github.com/draarivpatel-ui/sentinel-lint/issues/37).
- For PowerShell steps the rule also follows the arguments of `Start-Job` and `Invoke-Command` when `-ArgumentList` comes first or is written as `-ArgumentList:$env:NAME`, and a function with a definition in each part of an `if`. An apostrophe in a comment inside an attribute no longer ends the reading.
- `actions/expression-dataflow` follows untrusted step env values in cmd steps, including percent expansion, CALL, and delayed values passed as inline code. Contributed by [@thecodeworm](https://github.com/thecodeworm) for [#37](https://github.com/draarivpatel-ui/sentinel-lint/issues/37) in [#232](https://github.com/draarivpatel-ui/sentinel-lint/pull/232).
- A text report that fills more than one screen ends with an overview: the critical and error findings to fix first with file and line, one line per rule with its count, and one command that helps next. `actions/unpinned-action` groups its findings by action there, names up to five actions with the number of places that use them, and counts the actions of the scanned repository itself separately when its git remote is on github.com. Shorter reports, `--quiet`, the other formats and the exit codes stay the same.
- The step summary of the GitHub Action shows the most severe findings first when it has no room for all of them, and adds one table by rule and one of the actions that are not pinned.
- A finding can carry a `note`, shown in every report format. A rule of a plugin can set it, and can report some findings with its `lesserSeverity`.

## [0.14.2] - 2026-12-26

### Fixed

- `actions/expression-dataflow` follows a script file under another spelling of its path: `echo "$T" > f.sh` and then `. ./f.sh`, `source ./f.sh`, `bash ./f.sh`, `bash "$PWD/f.sh"` or `bash dir/../f.sh`. It also follows `cd`, `pushd` and `popd` for this, so `dir/f.sh` is `./f.sh` after `cd dir`. Reported by [@thecodeworm](https://github.com/thecodeworm).
- `actions/expression-dataflow` reports a script file with untrusted text that is run by its path, as in `echo "$T" > f.sh; chmod +x f.sh; ./f.sh`, also behind `sudo`, `env` or `exec` and as `"$file"`. A copy made with `install -m 755 f.sh g.sh` is followed as well. A name without a slash is looked up on PATH and is not followed. A variable with one fixed value counts as that value, so `file=./f.sh; echo "$T" > f.sh; "$file"` is found, and `file=f.sh; "$file"` is a name without a slash. Reported by [@thecodeworm](https://github.com/thecodeworm), who also contributed the message that names the script file.
- `actions/expression-dataflow` follows a script file that is written inside `$(...)`, backticks, `bash -c '...'` or `eval '...'`, as in `x=$(echo "$T" > f.sh); bash f.sh`. Reported by [@thecodeworm](https://github.com/thecodeworm).
- `actions/expression-dataflow` reads a script file that is written as fixed text and names an untrusted `env` variable, as in `echo 'ls $T' > f.sh; bash f.sh` or `cat > f.sh <<'EOF'`. It is judged like `bash -c 'ls $T'` where the file is run, so `echo "$T"` in the file stays quiet, and so does a variable that is not exported when a new shell runs the file. `.` and `source` run it in the same shell, which has that variable too.
- `actions/expression-dataflow` reads a command inside the pattern or the offset of an expansion, as in `${y#$(cmd)}`, `${y%$(cmd)}`, `${y/$(cmd)/z}` or `${y:$(cmd)0}`. Bash runs it, also in backticks and nested.
- `actions/expression-dataflow` no longer reports a script file that is surely emptied before it runs, as in `: > file`, `> file` or `{ echo fixed; } > file`. The finding comes back when a later command is not known to leave the file alone, as the old text can be in a variable or a copy. The same file under another spelling of its path counts too, as in `: > ./f.sh`, and so does a file that is emptied after a `cd`. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#221](https://github.com/draarivpatel-ui/sentinel-lint/pull/221).
- `--format agent` keeps new findings when there are more than 50 groups and leaves out known ones from the baseline first. The number of findings that are not shown is right.
- A finding that a rule reports twice at the same place counts once when an ignore comment hides it.
- The reported range of a hidden Unicode tag covers the whole character.
- `--fix-dry-run` and `preview_fix` no longer promise a fix for a symbolic link or for a workflow that is not valid UTF-8, because `--fix` does not write those files.
- `--changed` does not count a file that was only converted from CRLF to LF on disk.
- An MCP `initialize` request without a protocol version gets an error and no longer resets a session that works.

## [0.14.1] - 2026-12-26

### Fixed

- `actions/expression-dataflow` follows untrusted text into a script file in four more ways: an unquoted here-document (`cat > f.sh <<EOF`), a descriptor opened by an earlier `exec` or by a block (`exec 3> f.sh`, then `echo "$T" >&3`), a file read with `$(<file)` or `$(cat < file)`, and `echo` or `printf` in a script that defines a function with that name. An unquoted here-document is now also checked as the input of a program that runs it, as in `python3 - <<EOF`. Found and fixed by [@thecodeworm](https://github.com/thecodeworm).

## [0.14.0] - 2026-12-26

### Added

- Added `terraform/redshift-unencrypted-cluster`, which reports a Redshift cluster that sets `encrypted = false`. Contributed by [@Kartikey22196](https://github.com/Kartikey22196) in [#220](https://github.com/draarivpatel-ui/sentinel-lint/pull/220).
- Added `terraform/docdb-unencrypted-cluster`, which reports a DocumentDB cluster that sets `storage_encrypted = false`. Contributed by [@Devesh-Yadav10](https://github.com/Devesh-Yadav10) in [#212](https://github.com/draarivpatel-ui/sentinel-lint/pull/212).
- Added `terraform/redshift-publicly-accessible`, which reports a Redshift cluster that sets `publicly_accessible = true`. Contributed by [@vivekaashyap](https://github.com/vivekaashyap) in [#209](https://github.com/draarivpatel-ui/sentinel-lint/pull/209).
- Added `repo/python-verify-false`, which reports `requests` and `httpx` calls with `verify=False`, which turns off the check of TLS certificates. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#103](https://github.com/draarivpatel-ui/sentinel-lint/pull/103).

### Fixed

- `terraform/open-security-group-ingress` reads ingress rules that are written as a list, `ingress = [{ ... }]`, and reports each open object. Contributed by [@Devesh-Yadav10](https://github.com/Devesh-Yadav10) in [#214](https://github.com/draarivpatel-ui/sentinel-lint/pull/214).
- `actions/expression-dataflow` now reports `tar "${files[@]}"` when Bash has already split an untrusted value in `files=($CHANGED_FILES)`. Quoting the array at that point does not put the words back together.
- `actions/expression-dataflow` follows text written to a script through a shell-allocated file descriptor when the same command opens and uses it. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#211](https://github.com/draarivpatel-ui/sentinel-lint/pull/211).
- `container/curl-pipe-shell` no longer reports a download whose address is printed by a command substitution that only downloads and filters, such as `curl -Lo a.zip $(sh -c 'curl -s https://example.com/latest | grep url')`. The finding stays when the substitution could name the output file, and when the same line starts anything but a few known tools, such as `./go`, `gosu nobody ./go` or `./unzip`. Fixes [#164](https://github.com/draarivpatel-ui/sentinel-lint/issues/164). Contributed by [@gravion-ux](https://github.com/gravion-ux) in [#204](https://github.com/draarivpatel-ui/sentinel-lint/pull/204).
- `actions/expression-dataflow` no longer reads `$(echo "$TITLE" $((1 + 1)))` as arithmetic because of the `$((1 + 1))` inside it, which was a false alarm. It now reports untrusted text that a plain `echo`, `printf` or `cat` copies into `$(( ))` or `(( ))`, as in `$(( $(echo "$TITLE") + 1 ))`.
- `actions/expression-dataflow` follows untrusted text through `$_`, the last word of the command before, as in `mkdir -p "$TITLE" && cd $_`.
- `actions/expression-dataflow` reads the body of a Bash function whose name has a `-`, `:`, `.` or the like, such as `my-func() { ... }`. Before, an assignment inside it could hide a finding below it.
- `actions/expression-dataflow` takes `function` for a keyword only where a command starts. The lines behind `echo function main {` are no longer read as the body of a function, which was a false alarm.
- `actions/expression-dataflow` no longer counts `echo` output redirected to stderr, `/dev/null`, the step summary or a file with a fixed path as text captured by `$(...)`. If a later command there could read the file back, it still counts.
- `actions/expression-dataflow` treats keys in `declare -A m; m[$(echo "$T")]=1` as strings. Indexed array subscripts still count as arithmetic.
- `actions/expression-dataflow` follows text copied by `echo` in a simple group or `if` into arithmetic. It also checks command output in numeric `[[ ]]` comparisons and `$[ ... ]`.
- `actions/expression-dataflow` recognizes `%lf`, `%*f`, `%.*f` and `%ld` as numeric `printf` conversions.
- `actions/expression-dataflow` no longer reports `tar $_` after `export N="${T//[!0-9]/}"`. The filter keeps only digits.

## [0.13.0] - 2026-12-25

### Added

- `sentinel-lint explain <rule-id>` prints the rule's section of the rule reference as plain text, with its default severity and the ignore comment. An unknown id exits 2 and names the closest known ids.
- `scan --format agent` writes a short Markdown report for coding agents: the verdict first, each finding once with its fix and the matching explain command, identical findings grouped, at most 50 groups, and the exact command that checks the fixes again at the end. Text from the scanned repository is control stripped, kept on one line and capped.
- `sentinel-lint mcp [root]` serves read only scan tools (`scan`, `explain_rule`, `list_rules`, `preview_fix`) over stdio with the Model Context Protocol, newline separated JSON-RPC 2.0 with the legacy handshake versions and the modern stateless version 2026-07-28. The server never loads project plugins, names every way a project config narrows the scan, and refuses paths that leave the root. Setup for Claude Code, Codex, Cursor and T3 Code is in `docs/agents.md`, and `skills/sentinel-lint/SKILL.md` ships the scan-explain-fix loop for agents.
- `scan --changed [ref]` scans the whole repository but reports and fails only on findings in files changed against the revision (default `HEAD`), plus staged and untracked files. Every format says how many findings in unchanged files were left out (`summary.omittedUnchanged` in JSON, `runs[0].properties.omittedUnchanged` in SARIF). The diff never uses a shell, pins the file system monitor and hooks off and refuses a repository whose git config sets a filter command. [@thecodeworm](https://github.com/thecodeworm) tried to get past it and found seven ways a finding could be hidden, all closed before the release.
- Added `terraform/kms-key-rotation-disabled`, which reports a KMS key that sets `enable_key_rotation = false`, unless it is a kind of key that cannot rotate. Contributed by [@musaaak](https://github.com/musaaak) in [#184](https://github.com/draarivpatel-ui/sentinel-lint/pull/184).
- Added `terraform/rds-publicly-accessible`, which reports an RDS instance that sets `publicly_accessible = true`. Contributed by [@musaaak](https://github.com/musaaak) in [#186](https://github.com/draarivpatel-ui/sentinel-lint/pull/186).
- Added `repo/python-ssl-unverified-context`, which reports Python code that turns off certificate checks with `ssl._create_unverified_context`. Contributed by [@musaaak](https://github.com/musaaak) in [#183](https://github.com/draarivpatel-ui/sentinel-lint/pull/183).
- Added `repo/python-xml-etree-unsafe`, which reports Python code that reads XML with the standard library instead of `defusedxml`. Contributed by [@musaaak](https://github.com/musaaak) in [#182](https://github.com/draarivpatel-ui/sentinel-lint/pull/182).
- Added `terraform/open-security-group-ingress`, which reports AWS security group rules that open SSH, RDP or all ports to the whole internet. Contributed by [@musaaak](https://github.com/musaaak) in [#181](https://github.com/draarivpatel-ui/sentinel-lint/pull/181).
- Added `terraform/unencrypted-rds-instance`, which reports an RDS instance or cluster that sets `storage_encrypted = false`. Contributed by [@musaaak](https://github.com/musaaak) in [#177](https://github.com/draarivpatel-ui/sentinel-lint/pull/177).
- Added `terraform/unencrypted-ebs-volume`, which reports an EBS volume that sets `encrypted = false`. Contributed by [@atirupati7](https://github.com/atirupati7) in [#142](https://github.com/draarivpatel-ui/sentinel-lint/pull/142).
- The text report names the config file that was used, below the scan root. Contributed by [@musaaak](https://github.com/musaaak) in [#176](https://github.com/draarivpatel-ui/sentinel-lint/pull/176).

### Fixed

- `actions/expression-dataflow` reports an untrusted `env` value in the code that another program gets on its command line, such as `python3 -c "$TITLE"`, `node -e`, `perl -e`, `ruby -e`, `php -r` or the program of `awk`, and in an argument behind such code that the program can still read as an option, such as `node -e "..." "$TITLE"`. Before, only shells were read this way. Reported by [@thecodeworm](https://github.com/thecodeworm).
- `actions/expression-dataflow` follows untrusted text through five more ways to run it: a script file written with `echo` or `printf`, output that a bare `exec > file` sends to a script, `2>&1 > file`, programs that read their input behind `ssh`, such as `psql` or `make -f -`, and `psql -f /dev/stdin`. A search word such as `ssh host "grep bash log"` is no longer reported. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#201](https://github.com/draarivpatel-ui/sentinel-lint/pull/201).
- Workflow rules follow untrusted text through `strategy.matrix`, including `include` entries, inside the job that defines it. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#199](https://github.com/draarivpatel-ui/sentinel-lint/pull/199).
- `rules` now prints configuration warnings even when a plugin fails to load.
- `scan --changed` breaks out repository-wide omissions in the terminal and dry-run summaries and includes `omittedRepository` in JSON and SARIF. The total left out has not changed.
- `repo/child-process-injection` no longer reports `exec` on a regular expression, such as `/^a/.exec(text + x)` or a `const` that holds one. Contributed by [@musaaak](https://github.com/musaaak) in [#122](https://github.com/draarivpatel-ui/sentinel-lint/pull/122).
- `repo/dangerous-html-sink` no longer reports a value that is fixed as a whole: fixed strings joined with `+`, and a fixed string or `null` in brackets. Contributed by [@gravion-ux](https://github.com/gravion-ux) in [#175](https://github.com/draarivpatel-ui/sentinel-lint/pull/175).
- `scan --output` with a path that cannot be written, such as a folder that does not exist, prints one line and exits with code 2 instead of an internal error with a stack trace. Contributed by [@vivekaashyap](https://github.com/vivekaashyap) in [#174](https://github.com/draarivpatel-ui/sentinel-lint/pull/174).
- Dockerfiles in a folder named `build`, such as `build/Dockerfile` or `build/package/Dockerfile`, were skipped without a word. They are read now, and everything else in such a folder is still skipped. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#194](https://github.com/draarivpatel-ui/sentinel-lint/pull/194).
- `container/curl-pipe-shell` no longer reports a command only because a package manager (`apt-get`, `apt`, `apk`, `yum` or `dnf`) appears in it twice. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#196](https://github.com/draarivpatel-ui/sentinel-lint/pull/196).
- `repo/child-process-injection` no longer reports a file that mentions `child_process` only in a comment, such as one above an SQL `exec` call. A quoted module name such as `'child_process'` still counts, also in a comment. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#195](https://github.com/draarivpatel-ui/sentinel-lint/pull/195).
- `scan --changed` no longer reports a missing security policy because the README was edited.
- Terraform rules no longer read the first value of a comparison or a condition as the setting.
- Compose rules on privileged mode, networking and volumes judge the value that a service, a job or a `pre_start` container really uses, after merges and overrides.
- Kubernetes rules follow YAML merge order, so a value that an earlier mapping overrides is no longer reported.
- SARIF names the reason for an incomplete scan also after 100 warnings.
- A baseline entry is no longer called out of date when its file was not read.
- `--fix` reuses an existing `env` entry only when its value is exactly the expression. Before, extra spaces or a line break in it could change what the script prints.
- Workflow rules no longer read an `env` variable or a `with:` input named `run` or `uses` as a script or an action.
- Findings in agent instruction files point at the right line and column after an instruction that goes on over several lines.
- The MCP package rule reads the package name behind `npx --loglevel <level>` and `npx --registry <url>` instead of the value of the option.
- JavaScript and Python strings that go on over a line are read to their end in files with Windows line endings.
- `word => /^eval/.test(word)` is no longer reported as a call of `eval`.
- A plugin that has the same rule as its default export and in its `rules` list loads it once.
- `--include` and `--exclude` with a pattern that is not valid exit with code 2 and name the option.
- The MCP server reads a config file with comments and trailing commas, like the command line does.
- `rules --json` prints the warnings about the config to standard error.
- `init --force` prints one line and exits with code 2 when the config cannot be written.

## [0.12.2] - 2026-12-25

### Fixed

- `container/curl-pipe-shell`, `agent/shell-override-instruction` and `agent/t3-code-auto-run-remote-script` missed a download that reaches a shell by a here-string, by a variable that is given to `eval`, `sh -c` or a pipe, by `source /dev/stdin`, or inside double quotes in front of a pipe. Reported by [@thecodeworm](https://github.com/thecodeworm).
- `repo/hardcoded-token` missed encrypted PKCS#8 private keys and the PGP private key blocks that GnuPG writes. Reported by [@thecodeworm](https://github.com/thecodeworm).
- `repo/committed-dotenv` and the pip rules missed entries in a file whose lines end with a lone carriage return. Reported by [@thecodeworm](https://github.com/thecodeworm).
- `repo/committed-dotenv` no longer reports a dotenv value that is only asterisks or only the letter `x`, such as `*****` or `xxxxxxxx`, or a `sk-` or `sb_publishable_` key prefix followed by `...`, such as `sk-...`. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#171](https://github.com/draarivpatel-ui/sentinel-lint/pull/171).
- `repo/hardcoded-token` no longer reports a PEM private key header that no key can follow, such as one quoted in documentation or in a regular expression, when no key-like text comes after it and the file has no END marker and no text as long as a key. A key after the header is still reported, also when it is joined from strings or written as an array of lines. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#172](https://github.com/draarivpatel-ui/sentinel-lint/pull/172).

## [0.12.1] - 2026-12-25

### Fixed

- `repo/dangerous-html-sink` missed a value that is added to `innerHTML` or `outerHTML` with `+=`, and the forms `??=`, `||=` and `&&=`. Reported by [@thecodeworm](https://github.com/thecodeworm).
- `repo/dangerous-html-sink` no longer reports a comparison such as `el.innerHTML == ""` as an assignment. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#167](https://github.com/draarivpatel-ui/sentinel-lint/pull/167).
- `container/curl-pipe-shell` no longer reports a download that is not piped into a shell only because another command on the same line uses a quoted variable, such as `echo "$HOME"`, or because `echo`, `mkdir` or a similar command appears twice. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#160](https://github.com/draarivpatel-ui/sentinel-lint/pull/160).

## [0.12.0] - 2026-12-25

### Added

- Added `container/compose-user-root`, which reports a Compose service that sets `user` to `root` or uid `0`. Contributed by [@s0um1kx](https://github.com/s0um1kx) in [#153](https://github.com/draarivpatel-ui/sentinel-lint/pull/153).

### Fixed

- The Compose rules (`container/compose-pid-ipc-host`, `container/compose-apparmor-unconfined`, `container/compose-cap-add-dangerous` and `container/compose-user-root`) read services merged in with `<<` directly below `services:`, also from a list and through a merged mapping's own `<<`. A service written below `services:` still replaces a merged one, and the first mapping in a list wins. Contributed by [@Siddardha-CH](https://github.com/Siddardha-CH) in [#157](https://github.com/draarivpatel-ui/sentinel-lint/pull/157).
- The Compose rules no longer take very long, or fail with `rule-error`, on a file where many `services` keys use the same mapping, many mappings merge the same long list, or many services use a mapping with a repeated key. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#158](https://github.com/draarivpatel-ui/sentinel-lint/pull/158).
- `terraform/public-bucket-acl` missed a public setting when the labels of a resource had no quotes, when a comment stood in front of its brace, and in the whole rest of a file behind a string such as `"${file("${path.module}/*.sh")}"`. Terraform files are read token by token now, also over several lines. Reported by [@thecodeworm](https://github.com/thecodeworm).

## [0.11.0] - 2026-12-25

### Added

- Added `agent/t3-code-auto-run-remote-script`, which reports a T3 Code `t3.json` script that runs by itself once it is imported (`runOnWorktreeCreate` or `runOnSettle` is `true`) and pipes downloaded content into a shell.
- Added `k8s/unsafe-sysctls`, which reports a Kubernetes pod that sets a kernel parameter outside the documented safe set. Contributed by [@atirupati7](https://github.com/atirupati7) in [#143](https://github.com/draarivpatel-ui/sentinel-lint/pull/143).
- Added `repo/python-shelve-open`, which reports `shelve.open` in Python, because `shelve` reads its values with `pickle`. Contributed by [@ysfce](https://github.com/ysfce) in [#149](https://github.com/draarivpatel-ui/sentinel-lint/pull/149).

## [0.10.0] - 2026-12-25

### Added

- Added `supply-chain/pip-trusted-host`, which reports pip options that turn off certificate checks for a package host. Contributed by [@atirupati7](https://github.com/atirupati7) in [#55](https://github.com/draarivpatel-ui/sentinel-lint/pull/55).
- Added `repo/python-marshal-loads`, which reports `marshal.load` and `marshal.loads` in Python. Contributed by [@atirupati7](https://github.com/atirupati7) in [#141](https://github.com/draarivpatel-ui/sentinel-lint/pull/141).

### Fixed

- `actions/env-file-injection` no longer reports an expression that reads untrusted input but can only be fixed text, true or false. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#139](https://github.com/draarivpatel-ui/sentinel-lint/pull/139).
- The pip rules read a comment with a backslash at its end the way pip does: behind an option it also hides the next line, and a line that is only a comment does not. Found by [@thecodeworm](https://github.com/thecodeworm).
- `actions/expression-dataflow` no longer reads the word after a bash here-string operator `<<<` as a file redirection target. The word still counts as input when command output is copied.
- `actions/expression-dataflow` no longer reads the values in a bash array assignment as commands. Their text still taints the array, so a later command word, eval or unquoted expansion is still reported.
- `actions/self-hosted-runner-on-pr` now understands a job condition that can only be true for a schedule run, such as a comparison with the nonempty `github.event.schedule` value. Empty and unequal comparisons still do not count as guards.
- `repo/tls-reject-unauthorized-false` no longer scans compile-only `*.test-d.ts` and `*.test-d.tsx` type tests. Runtime TypeScript and JavaScript are still scanned.
- `actions/expression-dataflow` now reads the subject and alternatives of a shell `case` statement as match data. A bar between alternatives is no longer read as a pipeline, while commands in the selected branch and in substitutions are still followed.
- `actions/expression-dataflow` now follows a here-string that a shell reads as its script, and one that fills the variables of `read`, `mapfile` or `readarray`, also through a numbered descriptor, a file, a loop, a group, a function or the script of `bash -c`. A here-string is quiet only where it is certain to be data, such as `jq -r .title <<< "$BODY"`. Every other one is still reported.
- `actions/expression-dataflow` now follows text through a pipe or `< <(...)` into a program that runs it, such as `echo "$TITLE" | python3`, `| xargs sh -c`, `| ssh host bash` or a loop with `eval`, and through a file that `tee` or `cp` writes.
- `actions/expression-dataflow` now reads `&> file`, `&>> file` and `>& file` as one redirection of the command in front. Before, the command ended at the `&`.
- `actions/expression-dataflow` judges the words of an exactly known bash array command as the simple command they make. Only the first word names the command, while shell, eval and trap operands still count.
- `actions/expression-dataflow` no longer reads workflow inputs declared as `boolean` as free shell text when the workflow runs only for `workflow_dispatch` or `workflow_call`, and those declared as `number` when it runs only for `workflow_call`. `github.event.inputs` still counts as free text.
- `actions/expression-dataflow` now reads array subscripts as arithmetic and follows `builtin eval`. It keeps a conservative report when unset elements, slices, explicit keys or associative arrays make array order uncertain, and reads a parenthesized assignment with trailing text as a scalar.

## [0.9.0] - 2026-12-24

### Added

- Added `--fix`, which repairs `actions/script-injection` findings by moving the expression into `env:` and using a quoted variable, and `--fix-dry-run`, which prints the change as a diff and writes nothing. Cases that are not clear are skipped and listed with a reason. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#100](https://github.com/draarivpatel-ui/sentinel-lint/pull/100).
- Added `container/compose-apparmor-unconfined`, which reports a Compose service that turns AppArmor off with `security_opt`. Contributed by [@musaaak](https://github.com/musaaak) in [#132](https://github.com/draarivpatel-ui/sentinel-lint/pull/132).
- Added `supply-chain/pip-http-index-url`, which reports a pip package index that is set with plain `http://`. Contributed by [@AK-Lmn](https://github.com/AK-Lmn) in [#134](https://github.com/draarivpatel-ui/sentinel-lint/pull/134).

### Fixed

- `repo/dangerous-html-sink` no longer reports `innerHTML` or `outerHTML` set to one plain string or `null`. Contributed by [@AK-Lmn](https://github.com/AK-Lmn) in [#133](https://github.com/draarivpatel-ui/sentinel-lint/pull/133).
- `container/*` rules no longer read `Dockerfile.md` and lower case names with a common source code extension, such as `dockerfile.py`, as Dockerfiles. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#130](https://github.com/draarivpatel-ui/sentinel-lint/pull/130).
- `actions/script-injection` and `actions/github-script-injection` no longer report an expression that reads untrusted input but can only be fixed text, true or false. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#131](https://github.com/draarivpatel-ui/sentinel-lint/pull/131).

### Security

This made a scan pass although a rule should have reported something.

- A comment in JavaScript or Python ends at every line break of the language, also at a lone carriage return, U+2028 or U+2029. Before, the code after such a break was read as part of the comment, and no rule saw it.

## [0.8.1] - 2026-12-24

### Security

- `repo/hardcoded-token` reports OpenAI keys that start with `sk-proj-`, `sk-svcacct-` or `sk-admin-`, and Google API keys that end in a hyphen. Found by [@thecodeworm](https://github.com/thecodeworm).

## [0.8.0] - 2026-12-24

### Added

- Added `repo/python-flask-debug-true`, which reports Flask apps started with `debug=True`. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#105](https://github.com/draarivpatel-ui/sentinel-lint/pull/105).
- Added `container/mutable-base-image`, which reports Dockerfile base images without a tag or on `latest`. Contributed by [@s0um1kx](https://github.com/s0um1kx) in [#108](https://github.com/draarivpatel-ui/sentinel-lint/pull/108).
- Added `repo/python-hashlib-weak-hash`, which reports Python `hashlib` calls with MD5 or SHA-1. Contributed by [@sultanofficial717](https://github.com/sultanofficial717) in [#117](https://github.com/draarivpatel-ui/sentinel-lint/pull/117).

### Changed

- An ignore comment with text that holds no rule id, such as `sentinel-ignore-line dangerous-eval`, no longer suppresses every rule. It suppresses nothing, and the scan says where it is. Put a reason behind `--`.

### Security

These cases made a scan pass although a rule should have reported something. Found by [@thecodeworm](https://github.com/thecodeworm).

- `actions/expression-dataflow` follows an untrusted value into the name of a `for` or `select` loop.
- An exclude pattern such as `__*__` or `**/__*` no longer leaves out every folder.
- `repo/dangerous-eval` reads on after an apostrophe in JSX text.

## [0.7.0] - 2026-12-24

### Added

- Added `k8s/seccomp-profile-unconfined`, which reports a pod or container that turns seccomp filtering off. Contributed by [@AK-Lmn](https://github.com/AK-Lmn) in [#91](https://github.com/draarivpatel-ui/sentinel-lint/pull/91).
- Added `gitlab/mutable-image-tag`, which reports a GitLab CI job image without a tag or on `latest`. Contributed by [@Valoux-sec](https://github.com/Valoux-sec) in [#57](https://github.com/draarivpatel-ui/sentinel-lint/pull/57).
- Added `k8s/apparmor-profile-unconfined`, which reports a pod, container or annotation that turns AppArmor off. Contributed by [@techkayacodes](https://github.com/techkayacodes) in [#97](https://github.com/draarivpatel-ui/sentinel-lint/pull/97).
- Added `repo/python-tempfile-mktemp`, which reports Python calls to `tempfile.mktemp`. Contributed by [@shreeyasriram10](https://github.com/shreeyasriram10) in [#98](https://github.com/draarivpatel-ui/sentinel-lint/pull/98).
- Added `terraform/public-bucket-acl`, the first Terraform rule, which reports S3 buckets with a public ACL or without public ACL blocking. Contributed by [@dansowaaaa](https://github.com/dansowaaaa) in [#99](https://github.com/draarivpatel-ui/sentinel-lint/pull/99).
- Added `k8s/writable-root-filesystem`, which reports Kubernetes containers with `readOnlyRootFilesystem: false`. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#101](https://github.com/draarivpatel-ui/sentinel-lint/pull/101).
- Added `k8s/host-port-exposed`, which reports Kubernetes containers that bind a port of their node. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#102](https://github.com/draarivpatel-ui/sentinel-lint/pull/102).
- `repo/hardcoded-token` and `mcp/plaintext-secret` now recognize Neon API keys (`napi_`) and the database passwords that Neon generates (`npg_`), also inside a connection string.

### Fixed

- `repo/python-subprocess-shell-true` also finds calls under an imported name, such as `from subprocess import run`. Contributed by [@Brilliancoder](https://github.com/Brilliancoder) in [#96](https://github.com/draarivpatel-ui/sentinel-lint/pull/96).

## [0.6.0] - 2026-12-24

### Added

- Added `k8s/host-path-volume`, which reports Kubernetes workloads that mount a path of their node. Contributed by [@aaditya755](https://github.com/aaditya755) in [#60](https://github.com/draarivpatel-ui/sentinel-lint/pull/60).
- Added `k8s/dangerous-linux-capabilities`, which reports Kubernetes containers that add capabilities such as `SYS_ADMIN` or `ALL`. Contributed by [@aaditya755](https://github.com/aaditya755) in [#61](https://github.com/draarivpatel-ui/sentinel-lint/pull/61).
- Added `actions/unpinned-container-image`, which reports job and service containers in GitHub Actions without a SHA-256 digest. Contributed by [@atirupati7](https://github.com/atirupati7) in [#64](https://github.com/draarivpatel-ui/sentinel-lint/pull/64).
- Added `repo/tls-reject-unauthorized-false`, which reports Node.js code that switches off the check of TLS certificates. Contributed by [@s0um1kx](https://github.com/s0um1kx) in [#71](https://github.com/draarivpatel-ui/sentinel-lint/pull/71).
- Added `container/compose-pid-ipc-host`, which reports Compose services that share the process or memory space of the host. Contributed by [@Poda204](https://github.com/Poda204) in [#72](https://github.com/draarivpatel-ui/sentinel-lint/pull/72).
- Added `actions/self-hosted-runner-on-pr`, which reports jobs that run code from a pull request on a self-hosted runner. Contributed by [@Poda204](https://github.com/Poda204) in [#73](https://github.com/draarivpatel-ui/sentinel-lint/pull/73).
- Added `container/compose-cap-add-dangerous`, which reports Compose services that add capabilities such as `SYS_ADMIN` or `ALL`. Contributed by [@s0um1kx](https://github.com/s0um1kx) in [#74](https://github.com/draarivpatel-ui/sentinel-lint/pull/74).
- Added `k8s/proc-mount-unmasked`, which reports Kubernetes containers with `procMount: Unmasked`. Contributed by [@Poda204](https://github.com/Poda204) in [#79](https://github.com/draarivpatel-ui/sentinel-lint/pull/79).
- Added `k8s/share-process-namespace`, which reports Kubernetes pods whose containers share their process namespace. Contributed by [@AK-Lmn](https://github.com/AK-Lmn) in [#83](https://github.com/draarivpatel-ui/sentinel-lint/pull/83).
- Added `supply-chain/pip-extra-index-url`, which reports a second package index in `requirements*.txt` and `pip.conf`. Contributed by [@s0um1kx](https://github.com/s0um1kx) in [#84](https://github.com/draarivpatel-ui/sentinel-lint/pull/84).
- Added `repo/python-subprocess-shell-true`, which reports Python `subprocess` calls with `shell=True`. Contributed by [@anushkasingh-commits](https://github.com/anushkasingh-commits) in [#85](https://github.com/draarivpatel-ui/sentinel-lint/pull/85).
- Added `k8s/automount-service-account-token`, which reports Kubernetes pods that ask for an API token with `automountServiceAccountToken: true`. Contributed by [@dfjskdfds](https://github.com/dfjskdfds) in [#87](https://github.com/draarivpatel-ui/sentinel-lint/pull/87).

### Fixed

- `actions/expression-dataflow` missed text from outside that a command prints for a shell to run, such as `echo "$T" | bash`, `eval "$(echo "$T")"` and `bash <(echo "$T")`, that `trap` runs later, also in single quotes, that stands in front of a shell as in `x="$T" bash -c ...` or behind its script as an argument, and that `printf -v`, `${x:=...}` or `set --` stores. 0.5.1 no longer reported `x+="$T"` in front of such a use, which 0.5.0 did.
- `actions/expression-dataflow` missed a name without `$` in `(( ))`, `$(( ))` and `let`, where bash runs a command in the value. A count or hash that was looked up is accepted there, and so is a value behind a digit test that guards it, such as `[[ $T =~ ^[0-9]+$ ]] || exit 1`. The test alone, or with `|| true` behind it, changes nothing. Neither does one in a script that keeps code for later that can change the value, such as `trap 'eval "$c"' DEBUG`.
- `actions/expression-dataflow` reported a here-document in `$( )` that a command such as `wc -l` only counts.
- `agent/exfiltration-instruction` missed a second address behind `2>&1` or an output file, a proxy in a variable such as `https_proxy`, and an upload whose answer a shell runs. 0.5.0 reported these. The name of an output file no longer counts as an address.
- The Kubernetes rules read typed lists such as `PodList` and `DeploymentList`, also in a `List`. `k8s/allow-privilege-escalation` and `k8s/run-as-root-user` also check `ReplicaSet`, `ReplicationController` and `PodTemplate`, and `runAsUser: !!int "0"` counts as root.

## [0.5.1] - 2026-12-24

A security release. Update if you use sentinel-lint to block pull requests.

### Security

- `actions/script-injection` and the other Actions rules missed the same value in another spelling: `github.event.comment['body']`, names in another case, `toJSON(github.event)`, `env.NAME` with an untrusted value, flow and JSON steps, escaped keys, aliases, plain text over several lines, and an expression after the text `'}}'`. Workflows and expressions now go through one reader that follows the YAML and expression rules.
- `container/curl-pipe-shell`, `container/privileged-mode`, `container/docker-socket-mount` and `container/host-network` missed exec form, `RUN <<EOF` and `RUN bash <<EOF`, `bash <(curl ...)`, shells named by path, `privileged: yes`, flow and aliased settings, `/run/docker.sock` and defaults such as `${SOCK:-/var/run/docker.sock}`. A here-document that reaches a shell in another way, such as `cat <<EOF | sh`, is still not checked.
- `agent/shell-override-instruction` and `agent/exfiltration-instruction` missed a command after an apostrophe, after "do not hesitate to", after an earlier forbidden command on the line, and uploads written as `-d@.env` or `--json`.
- `mcp/plaintext-secret` and `repo/hardcoded-token` missed a repeated `env` key, a password in a URL or in a connection string such as `postgresql://user:password@host/db`, a value after `--api-key`, tokens elsewhere in an MCP manifest, and tokens on a long line that also holds the word `example`.
- A repository with more than 20,000 files could pass with its workflows unread. Workflows, Dockerfiles, agent and MCP files are now read first.
- Composite actions in folders such as `.github/actions/build` were skipped.
- Scanning `.github`, `.github/workflows` or one workflow file by path ran no Actions rules.
- Files in UTF-16 or with one NUL byte, and a `CLAUDE.md` that is a link to another file in the repository, were skipped without a word.
- The GitHub Action scanned nothing and passed when its own folder was reached through a symbolic link, as on some self-hosted runners.
- Crafted files could keep the scanner busy for minutes. The work for one file is now limited, and so is what all workflows of a scan together repeat through YAML aliases. Going over a limit makes the scan incomplete. The other limits are per file, so many large crafted files still take time in proportion to their number.
- `container/secret-in-layer` could run out of memory on a small Dockerfile with many long output paths. Path and copy work is now bounded, one `RUN` follows at most 1000 writes of secret data or file removals, and reaching a limit makes the scan incomplete.
- The Kubernetes rules could miss settings in a Helm chart when several template actions shared one line, or when `}}` appeared inside a string, raw string or template comment. Action ends are now read with those forms, a line made only of actions is blank, and a YAML error left after masking is reported once for the file.
- A here-document body line that starts with the delimiter and `)` ends the body in bash but not in every shell. When a later strict delimiter makes the two readings different, the scan is now marked incomplete instead of following only the bash reading.
- `--output` followed a link in the scanned repository to a file outside of it, and wrote the report there. The `sarif-file` of the GitHub Action did the same for a link to a file that does not exist yet. Both are now an error, also when the way out goes through several links. 0.5.0 has both faults. A link that is put in place while the scan runs is not followed either.
- `sentinel-lint init` created a file outside the folder when `.sentinelrc.json` was a link to a file that does not exist yet, and `init --force` overwrote an existing file outside the folder through such a link. Both are now an error.
- A file name, a configuration key or an MCP server name could write a workflow command into a CI log, or a link into the step summary.

### Changed

- **New exit code 4.** A scan that could not check everything no longer passes. The Action fails the step, prints the reasons and sets the new output `scan-complete`. See [incomplete scans](docs/configuration.md#incomplete-scans).
- JSON reports have `summary.complete` and `incomplete`. SARIF reports set `executionSuccessful` to `false` for an incomplete scan. `scan()` returns `complete` and `incomplete`.
- A repeated JSON key resolves to the last entry, as in `JSON.parse`.
- A path below `.github` is reported relative to the repository, for example `.github/workflows/ci.yml`.

### Fixed

- `container/curl-pipe-shell` and `agent/shell-override-instruction` reported every `sh -c` near a `curl` and any pipe, for example `sh -c "curl ... | tar xz"`. In a Dockerfile, a script that is plain enough to be read in full and gives nothing to a shell is no longer reported. A script with variables, backslashes, joined quotes or unknown programs still is.
- `actions/expression-dataflow` reported an env value that can only be fixed text, true or false, for example `${{ inputs.full && '--all' || '' }}`.
- `actions/expression-dataflow` reported variables without quotes in `[[ ]]`, where bash does not split them, and numbers, hashes and states that a known command looked up, for example `$(gh pr view "$PR" --json state --jq .state)`. Output counts as untrusted when it comes from any other command, or from a group, a loop or a `case` that untrusted text goes into. An `if` or `case` that only prints fixed words is fine. Text from a here-document inside `$( )` is followed to where it is used, and an apostrophe or an open bracket in one no longer hides the rest of the script. A script in which a quote or a substitution never closes makes the scan incomplete.
- `agent/exfiltration-instruction` reported a normal API call with its own credential in the `Authorization` header of `curl` or `wget`.
- `agent/invisible-zero-width-unicode` reported the joiners that Arabic and Indic spelling needs.
- `repo/committed-dotenv` and `mcp/plaintext-secret` reported more kinds of placeholders, `true`, `false` and local addresses.
- One broken Kubernetes manifest no longer produces the same YAML syntax diagnostic once for each Kubernetes rule.

### Added

- Added `actions/github-script-injection`, which reports untrusted expressions in the script of `actions/github-script`. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#42](https://github.com/draarivpatel-ui/sentinel-lint/pull/42).
- Added `supply-chain/npmrc-strict-ssl-off`, which reports an `.npmrc` that turns TLS verification off or uses a registry without HTTPS. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#43](https://github.com/draarivpatel-ui/sentinel-lint/pull/43).
- Added `k8s/privileged-container`, which reports privileged containers in Kubernetes manifests and Helm charts. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#44](https://github.com/draarivpatel-ui/sentinel-lint/pull/44).
- Added `k8s/host-network-enabled`, which reports a pod spec that shares the network, PID or IPC namespace of its node. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#48](https://github.com/draarivpatel-ui/sentinel-lint/pull/48).
- Added `circleci/mutable-orb`, which reports a CircleCI orb on `volatile`, a major-only version or no version. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#49](https://github.com/draarivpatel-ui/sentinel-lint/pull/49).
- Added `container/secret-in-layer`, which reports a secret that stays in an image layer, an `ENV` value or a build argument. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#51](https://github.com/draarivpatel-ui/sentinel-lint/pull/51).
- Added `k8s/allow-privilege-escalation`, which reports `allowPrivilegeEscalation: true` in the security context of a container. Contributed by [@atirupati7](https://github.com/atirupati7) in [#54](https://github.com/draarivpatel-ui/sentinel-lint/pull/54).
- Added `k8s/run-as-root-user`, which reports `runAsUser: 0` and `runAsNonRoot: false`. Contributed by [@atirupati7](https://github.com/atirupati7) in [#56](https://github.com/draarivpatel-ui/sentinel-lint/pull/56).
- Added `supply-chain/lifecycle-script`, which reports an install script in `package.json` that runs a risky command. Contributed by [@pranaykhodade1922-dot](https://github.com/pranaykhodade1922-dot) in [#26](https://github.com/draarivpatel-ui/sentinel-lint/pull/26).
- Added `supply-chain/git-url-dependency`, which reports a dependency from a git URL, an HTTP tarball, a `file:` path or a GitHub shorthand. Contributed by [@techkayacodes](https://github.com/techkayacodes) in [#27](https://github.com/draarivpatel-ui/sentinel-lint/pull/27). [@Aarpit688](https://github.com/Aarpit688) added `git@`, `ssh://` and `gist:` sources in [#34](https://github.com/draarivpatel-ui/sentinel-lint/pull/34).
- Added `mcp/shell-command-wrapper`, which reports an MCP server that starts a shell instead of a program. Contributed by [@Song-d-s](https://github.com/Song-d-s) in [#32](https://github.com/draarivpatel-ui/sentinel-lint/pull/32).
- Added `--write-baseline` and `--baseline`, and a `baseline` input for the GitHub Action, so that only new findings fail a scan. A baseline inside the scanned folder can be edited by the pull request being checked, so changes to it need review. A baseline never makes an incomplete scan pass. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#47](https://github.com/draarivpatel-ui/sentinel-lint/pull/47).
- Thank you all. The pack now has 43 rules, 11 more than in 0.5.0.
- `getMembers` returns every entry of a repeated JSON key.

### Upgrade impact

- Expect new findings where an unsafe setting was written in one of the forms above, and from the 11 new rules.
- A scan that could not check everything now exits with 4 instead of 0. These are all the causes:
  - more than `maxFiles` files, or more than a million files and folders in total
  - a workflow, action, Dockerfile, Compose, Kubernetes or Helm, CircleCI, agent, MCP, `package.json` or `.npmrc` file above `maxFileSize`. Any YAML file below `.github`, `k8s/`, `manifests/`, `deploy/` or `charts/` counts. A large generated file, such as a CRD bundle, is the most likely case
  - one of those files as a symbolic link to a file that the scan did not read
  - a file or folder that cannot be read, or folders more than 32 levels deep
  - a rule or plugin that fails, or a file that is too large or too deeply nested for a rule
  - a file with more findings of one rule than the rule lists: 50 for tokens and hidden characters, 100 for some other rules
  - a workflow script with text from outside in which a quote or a command substitution never closes, or with a here-document ending that shells read in different ways
  - a file that goes over a work limit, for example one that repeats a large block through YAML aliases or holds many quotes or lists that never close. The container secret rule has its own limit for long paths, copies between stages and more than 1000 writes of secret data or file removals in one `RUN`

  Raise the limit or exclude the path. `--fail-on off` and `fail-on: none` still never fail after a scan.
- An unsafe expression in a YAML comment is no longer reported, because GitHub never runs it.

## [0.5.0] - 2026-12-20

### Added

- Added `repo/committed-dotenv`, which reports dotenv files that hold real looking values. Contributed by [@stackdev-ash](https://github.com/stackdev-ash) in [#17](https://github.com/draarivpatel-ui/sentinel-lint/pull/17).
- Added a code of conduct, plus issue forms for bugs and false positives.

### Changed

- Documented that a configuration file in the scanned project can load plugins, and how to scan a project you do not trust.
- Rewrote the README around a quick start, with a logo and a real scan. Configuration and plugin reference moved to `docs/configuration.md` and `docs/plugins.md`.
- Updated the GitHub Marketplace description.

### Upgrade impact

- `repo/committed-dotenv` can report new warnings in repositories that were clean under 0.4.0. A warning fails the command line default threshold, but not the `high` default of the GitHub Action. No other rule changed.

## [0.4.0] - 2026-12-05

### Added

- Expanded the built-in pack from 15 to 31 rules across GitHub Actions, MCP configuration, AI-agent instructions, Dockerfiles, Compose files and repository source hygiene.
- Added agent instruction detection for hidden Unicode, remote shell execution instructions, security-review suppression and credential exfiltration instructions.
- Added Dockerfile and Compose checks for root execution, remote installation patterns, privileged mode, host networking and Docker socket mounts.
- Added deeper GitHub Actions checks for missing permissions, environment file injection, flow forms, CRLF input, composite action metadata and action lockfile evidence.
- Added `chain/ci-to-agent-escalation`, a repository-level correlation rule that links privileged or unpinned GitHub Actions evidence with high-confidence AI-agent instruction or MCP configuration risk evidence in the same repository.
- Added `mcp/cross-server-toxic-flow`, an offline same-manifest MCP graph rule that detects untrusted external content servers combined with unmitigated filesystem, shell or git servers.
- Added `actions/expression-dataflow`, a lightweight intra-step taint rule for untrusted GitHub event expressions assigned to step env variables and expanded unsafely in shell run blocks.
- Added SARIF `relatedLocations` for correlation and dataflow evidence. Evidence is deterministic and capped per result and per scan. MCP findings state source and sink inference confidence, chain findings reserve evidence space for both surfaces, and capped results state how many entries were omitted.
- Added deterministic fuzz coverage and security metadata checks for CWE and OWASP rule annotations.

### Changed

- Hardened CI, CodeQL, Scorecard and contributor documentation for OpenSSF hygiene.
- Reduced real-world false positives in action pinning, container non-root inference and Compose socket detection.
- JSON and public TypeScript findings preserve normalized related evidence.
- Rule documentation now states the bounded scope of intra-step dataflow and offline MCP capability inference.

### Fixed

- Closed lockfile parsing, container image trust, scanner trust verification, policy provenance and Compose socket detection bypasses identified during review.
- Replaced suppression rule-id parsing with a linear-time scanner after CodeQL reported polynomial-redos alerts.

### Security

- The inline suppression parser no longer uses a polynomial-time regular expression shape for rule ids. No CVE or public advisory was assigned.

### Upgrade impact

- No runtime dependency was added. Schema validation and fuzz helpers remain development-only dependencies. The scanner remains offline and deterministic.
- Node.js 18.18 or newer is still required.
- New agent, container, workflow, MCP and correlation rules can produce findings in repositories that were clean under 0.2.0. Use the documented rule configuration only after reviewing the new findings.
- Repositories with both workflow risk evidence and agent or MCP risk evidence may see new critical correlation findings. Review `chain/ci-to-agent-escalation` first, then disable or tune individual rules only with a documented reason.
- Repositories using external fetch or browser MCP servers beside privileged filesystem, shell or git servers may see new findings. Prefer read-only or sandboxed server configuration.
- Safer double-quoted env references remain accepted, but unsafe unquoted, command-position, eval, source and shell `-c` uses can now fail scans at error severity.

[Unreleased]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.19.0...HEAD
[0.19.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.14.2...v0.15.0
[0.14.2]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.14.1...v0.14.2
[0.14.1]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.12.2...v0.13.0
[0.12.2]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.2.0...v0.4.0
