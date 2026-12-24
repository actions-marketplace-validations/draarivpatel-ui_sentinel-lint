# Changelog

All notable changes to sentinel-lint are documented in this file. The format is based on Keep a Changelog, and this project uses Semantic Versioning.

## [Unreleased]

### Added

- Added `k8s/host-path-volume`, which reports Kubernetes workloads that mount a path of their node. Contributed by [@aaditya755](https://github.com/aaditya755) in [#60](https://github.com/draarivpatel-ui/sentinel-lint/pull/60).
- Added `k8s/dangerous-linux-capabilities`, which reports Kubernetes containers that add capabilities such as `SYS_ADMIN` or `ALL`. Contributed by [@aaditya755](https://github.com/aaditya755) in [#61](https://github.com/draarivpatel-ui/sentinel-lint/pull/61).
- Added `actions/unpinned-container-image`, which reports job and service containers in GitHub Actions without a SHA-256 digest. Contributed by [@atirupati7](https://github.com/atirupati7) in [#64](https://github.com/draarivpatel-ui/sentinel-lint/pull/64).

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

[Unreleased]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.2.0...v0.4.0
