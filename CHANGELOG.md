# Changelog

All notable changes to sentinel-lint are documented in this file. The format is based on Keep a Changelog, and this project uses Semantic Versioning.

## [Unreleased]

### Added

- Added `--write-baseline` and `--baseline`, and a `baseline` input for the GitHub Action, so that only new findings fail a scan. A baseline inside the scanned folder can be edited by the pull request being checked, so changes to it need review.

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

[Unreleased]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.2.0...v0.4.0
