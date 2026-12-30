<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/draarivpatel-ui/sentinel-lint/main/.github/assets/logo-dark.png">
    <img src="https://raw.githubusercontent.com/draarivpatel-ui/sentinel-lint/main/.github/assets/logo-light.png" width="460" alt="sentinel-lint">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/draarivpatel-ui/sentinel-lint/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/draarivpatel-ui/sentinel-lint/ci.yml?branch=main&label=tests" alt="Test status"></a>
  <a href="https://www.npmjs.com/package/sentinel-lint"><img src="https://img.shields.io/npm/v/sentinel-lint?color=2f6bff" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/sentinel-lint"><img src="https://img.shields.io/npm/dm/sentinel-lint?color=2f6bff" alt="npm downloads per month"></a>
  <a href="https://github.com/marketplace/actions/sentinel-lint"><img src="https://img.shields.io/badge/GitHub_Marketplace-sentinel--lint-2f6bff?logo=githubactions&logoColor=white" alt="GitHub Marketplace"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/draarivpatel-ui/sentinel-lint"><img src="https://api.securityscorecards.dev/projects/github.com/draarivpatel-ui/sentinel-lint/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/npm/l/sentinel-lint?color=2f6bff" alt="MIT license"></a>
  <a href="https://github.com/draarivpatel-ui/sentinel-lint/graphs/contributors"><img src="https://img.shields.io/github/contributors/draarivpatel-ui/sentinel-lint?color=2f6bff" alt="Number of contributors"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> |
  <a href="docs/rules.md">Rules</a> |
  <a href="docs/GITHUB_ACTION.md">GitHub Action</a> |
  <a href="docs/configuration.md">Configuration</a> |
  <a href="docs/agents.md">Coding agents</a> |
  <a href="docs/plugins.md">Plugins</a> |
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

sentinel-lint finds the security mistakes that hide in configuration: GitHub
Actions and GitLab CI pipelines, MCP manifests, AI agent instruction files,
Dockerfiles, Compose files, Kubernetes manifests, Helm charts and Terraform. It
also finds committed credentials, such as cloud keys and database passwords. It
tells you what is wrong, where it is and how to fix it.

It ships **101 security rules**, scans offline and has no runtime dependencies.

<p align="center">
  <img src="https://raw.githubusercontent.com/draarivpatel-ui/sentinel-lint/main/.github/assets/demo.png" width="820" alt="sentinel-lint scanning the bundled vulnerable example and reporting one critical, two error and one warning finding">
</p>

## Quick start

You need Node.js 18.18 or newer.

```bash
npx sentinel-lint scan .
```

From a checkout, run `node bin/sentinel-lint.mjs scan .` instead.

> [!WARNING]
> A `.sentinelrc.json` in the scanned project can load plugins, and plugins are
> code that runs on your machine. To scan a project you do not trust, pass your
> own settings with `--config path/to/trusted.json`. The project's file is then
> ignored.

Or check every pull request with the GitHub Action:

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
      - uses: actions/checkout@v7
      - uses: draarivpatel-ui/sentinel-lint@v0.20.0
        with:
          fail-on: high
```

Keep the `pull_request` trigger and give the job no secrets, because a pull
request can change the plugins it loads. Never run it on `pull_request_target`.

To see findings in the Security tab of your repository, follow the
[code scanning setup](docs/GITHUB_ACTION.md#github-code-scanning).

A coding agent can scan its own changes with `--format agent` and `--changed`,
or drive the read only MCP server in a repository you do not trust; see
[using sentinel-lint from a coding agent](docs/agents.md), the shipped
[agent skill](skills/sentinel-lint/SKILL.md) and the checkout-only
[agent SDK example](https://github.com/draarivpatel-ui/sentinel-lint/tree/main/examples/agent-sdk).

## What it checks

| Area | Rules | Examples |
| ---- | ----- | -------- |
| GitHub Actions | 11 | Script injection, unpinned actions, `write-all` tokens, fork code in `pull_request_target`, self-hosted runners on PRs |
| AI agent instructions | 5 | Hidden Unicode, remote shell installers, instructions that leak keys |
| Containers | 15 | Root users, privileged mode, host PID/IPC, dangerous `cap_add` capabilities, mounted Docker sockets, secrets in image layers, `curl` piped to a shell |
| Kubernetes | 14 | Privileged containers, root users, privilege escalation, unmasked `/proc`, dangerous capabilities, seccomp turned off, host namespaces and `hostPath` volumes in manifests and Helm charts |
| CircleCI | 1 | Orbs on `volatile`, major-only or missing versions |
| GitLab CI | 1 | Job images with no tag or on `latest` |
| MCP manifests | 8 | Plaintext credentials, unpinned packages, whole-disk file access |
| Source hygiene | 20 | Committed tokens and `.env` files, `eval`, unsafe HTML, shell injection, disabled TLS or JWT verification, Python `shell=True` |
| Supply chain | 6 | Risky install lifecycle scripts, git/HTTP/`file:`/shorthand dependencies in `package.json`, npm without TLS verification, pip `extra-index-url`, `trusted-host` or a plain `http://` index |
| Terraform | 19 | S3 buckets with a public ACL, with public ACL blocking turned off or with versioning turned off, DynamoDB tables with point-in-time recovery turned off, EBS volumes, RDS databases, DocumentDB, Neptune and Redshift clusters with encryption turned off, ElastiCache replication groups with at-rest encryption turned off, MemoryDB clusters with TLS turned off, load balancer listeners on plain HTTP, public RDS databases, Redshift clusters and DMS replication instances, security groups that open SSH, RDP or all ports to the internet, KMS keys with rotation turned off |
| Attack chains | 1 | Weak CI combined with risky agent or MCP settings in one repository |

<details>
<summary><b>See all 101 rules</b></summary>

| Rule | Severity | Catches |
| ---- | -------- | ------- |
| [`actions/script-injection`](docs/rules.md#actionsscript-injection) | critical | Untrusted context interpolated into a `run:` script |
| [`actions/github-script-injection`](docs/rules.md#actionsgithub-script-injection) | critical | Untrusted context interpolated into an `actions/github-script` script |
| [`actions/expression-dataflow`](docs/rules.md#actionsexpression-dataflow) | error | Step env derived from untrusted context expanded unsafely in shell |
| [`actions/unpinned-action`](docs/rules.md#actionsunpinned-action) | warning | Third-party action on a mutable tag or branch |
| [`actions/unpinned-container-image`](docs/rules.md#actionsunpinned-container-image) | warning | Job or service container image without a SHA-256 digest |
| [`actions/unpinned-docker-action`](docs/rules.md#actionsunpinned-docker-action) | warning | `docker://` action image without a SHA-256 digest |
| [`actions/write-all-permissions`](docs/rules.md#actionswrite-all-permissions) | error | Workflow grants `write-all` token permissions |
| [`actions/pull-request-target-checkout`](docs/rules.md#actionspull-request-target-checkout) | critical | `pull_request_target` checks out fork code |
| [`actions/missing-permissions`](docs/rules.md#actionsmissing-permissions) | warning | Job not covered by explicit token permissions |
| [`actions/env-file-injection`](docs/rules.md#actionsenv-file-injection) | critical | Untrusted context written to `GITHUB_ENV` or `GITHUB_PATH` |
| [`actions/self-hosted-runner-on-pr`](docs/rules.md#actionsself-hosted-runner-on-pr) | warning | `pull_request` or `pull_request_target` job runs on `self-hosted` |
| [`agent/bidi-unicode-override`](docs/rules.md#agentbidi-unicode-override) | critical | Trojan Source bidirectional Unicode in agent instructions |
| [`agent/invisible-zero-width-unicode`](docs/rules.md#agentinvisible-zero-width-unicode) | error | Zero width, BOM and tag characters in agent instructions |
| [`agent/shell-override-instruction`](docs/rules.md#agentshell-override-instruction) | critical | Remote shell installer or security review override instructions |
| [`agent/exfiltration-instruction`](docs/rules.md#agentexfiltration-instruction) | critical | Instructions to upload tokens, `.env` or SSH keys |
| [`agent/t3-code-auto-run-remote-script`](docs/rules.md#agentt3-code-auto-run-remote-script) | error | T3 Code `t3.json` auto-runs a command that pipes a download into a shell |
| [`container/missing-non-root-user`](docs/rules.md#containermissing-non-root-user) | warning | Final image stage has no non-root `USER` |
| [`container/explicit-root-user`](docs/rules.md#containerexplicit-root-user) | error | Final image explicitly runs as root |
| [`container/curl-pipe-shell`](docs/rules.md#containercurl-pipe-shell) | critical | `RUN` pipes `curl` or `wget` into a shell |
| [`container/mutable-base-image`](docs/rules.md#containermutable-base-image) | warning | Dockerfile `FROM` image without a tag, on `latest`, or on a floating channel tag |
| [`container/mutable-copy-image`](docs/rules.md#containermutable-copy-image) | warning | Dockerfile `COPY --from` external image without a tag or on a floating channel tag |
| [`container/remote-add`](docs/rules.md#containerremote-add) | warning | Remote `ADD` without checksum verification |
| [`container/secret-in-layer`](docs/rules.md#containersecret-in-layer) | error | Secret left in an image layer, `ENV` or build argument |
| [`container/privileged-mode`](docs/rules.md#containerprivileged-mode) | critical | Compose service sets `privileged: true` |
| [`container/host-network`](docs/rules.md#containerhost-network) | error | Compose service uses `network_mode: host` |
| [`container/docker-socket-mount`](docs/rules.md#containerdocker-socket-mount) | critical | Compose service mounts `/var/run/docker.sock` |
| [`container/compose-cap-add-dangerous`](docs/rules.md#containercompose-cap-add-dangerous) | error | Compose service adds a dangerous Linux capability via `cap_add` |
| [`container/compose-pid-ipc-host`](docs/rules.md#containercompose-pid-ipc-host) | error | Compose service sets `pid: host` or `ipc: host` |
| [`container/compose-apparmor-unconfined`](docs/rules.md#containercompose-apparmor-unconfined) | error | Compose service disables AppArmor confinement via `security_opt` |
| [`container/compose-user-root`](docs/rules.md#containercompose-user-root) | error | Compose service explicitly sets `user` to root or uid `0` |
| [`container/compose-mutable-image`](docs/rules.md#containercompose-mutable-image) | warning | Compose service image without a tag or on `latest` or a floating channel tag |
| [`k8s/privileged-container`](docs/rules.md#k8sprivileged-container) | critical | Kubernetes container sets `privileged: true` or passes `--privileged` |
| [`k8s/host-network-enabled`](docs/rules.md#k8shost-network-enabled) | error | Kubernetes pod spec sets `hostNetwork`, `hostPID` or `hostIPC` to `true` |
| [`k8s/share-process-namespace`](docs/rules.md#k8sshare-process-namespace) | warning | Kubernetes pod spec shares its process namespace across containers |
| [`k8s/allow-privilege-escalation`](docs/rules.md#k8sallow-privilege-escalation) | error | Kubernetes container security context sets `allowPrivilegeEscalation: true` |
| [`k8s/run-as-root-user`](docs/rules.md#k8srun-as-root-user) | error | Kubernetes security context sets `runAsUser: 0` or `runAsNonRoot: false` |
| [`k8s/host-path-volume`](docs/rules.md#k8shost-path-volume) | error | Kubernetes pod mounts a path of its node with a `hostPath` volume |
| [`k8s/host-port-exposed`](docs/rules.md#k8shost-port-exposed) | warning | Kubernetes container binds a port of its node with `hostPort` |
| [`k8s/dangerous-linux-capabilities`](docs/rules.md#k8sdangerous-linux-capabilities) | error | Kubernetes container adds a capability such as `SYS_ADMIN`, `NET_ADMIN` or `ALL` |
| [`k8s/proc-mount-unmasked`](docs/rules.md#k8sproc-mount-unmasked) | error | Kubernetes container sets `procMount: Unmasked` |
| [`k8s/seccomp-profile-unconfined`](docs/rules.md#k8sseccomp-profile-unconfined) | error | Kubernetes security context disables seccomp filtering |
| [`k8s/apparmor-profile-unconfined`](docs/rules.md#k8sapparmor-profile-unconfined) | error | Kubernetes security context or annotation disables AppArmor confinement |
| [`k8s/unsafe-sysctls`](docs/rules.md#k8sunsafe-sysctls) | error | Kubernetes pod configures a sysctl outside the documented safe set |
| [`k8s/writable-root-filesystem`](docs/rules.md#k8swritable-root-filesystem) | warning | Kubernetes container sets `readOnlyRootFilesystem: false` |
| [`k8s/automount-service-account-token`](docs/rules.md#k8sautomount-service-account-token) | warning | Kubernetes pod spec sets `automountServiceAccountToken: true` |
| [`circleci/mutable-orb`](docs/rules.md#circlecimutable-orb) | warning | CircleCI orb on `volatile`, a major-only version or no version |
| [`gitlab/mutable-image-tag`](docs/rules.md#gitlabmutable-image-tag) | warning | GitLab CI job image without a tag or on `latest` |
| [`mcp/plaintext-secret`](docs/rules.md#mcpplaintext-secret) | critical | Literal credential in an MCP manifest |
| [`mcp/cross-server-toxic-flow`](docs/rules.md#mcpcross-server-toxic-flow) | error | External content MCP server shares a client with an unmitigated privileged server |
| [`mcp/unpinned-npx-package`](docs/rules.md#mcpunpinned-npx-package) | warning | `npx` package without an exact version |
| [`mcp/shell-metacharacter-arg`](docs/rules.md#mcpshell-metacharacter-arg) | error | Server argument a shell would interpret |
| [`mcp/shell-command-wrapper`](docs/rules.md#mcpshell-command-wrapper) | error | Server command launches a shell instead of a program |
| [`mcp/broad-filesystem-root`](docs/rules.md#mcpbroad-filesystem-root) | error | Filesystem server rooted at `/` or `~` |
| [`mcp/insecure-remote-url`](docs/rules.md#mcpinsecure-remote-url) | error | Remote MCP endpoint over plain HTTP |
| [`mcp/invalid-config`](docs/rules.md#mcpinvalid-config) | warning | Manifest that is not valid JSON |
| [`chain/ci-to-agent-escalation`](docs/rules.md#chainci-to-agent-escalation) | critical | Correlated CI evidence with either agent or MCP evidence across the same repository |
| [`repo/hardcoded-token`](docs/rules.md#repohardcoded-token) | critical | Vendor credential shape committed to source |
| [`repo/dangerous-eval`](docs/rules.md#repodangerous-eval) | error | `eval` and `new Function` sinks |
| [`repo/dangerous-html-sink`](docs/rules.md#repodangerous-html-sink) | error | `innerHTML`, `document.write`, `dangerouslySetInnerHTML` |
| [`repo/child-process-injection`](docs/rules.md#repochild-process-injection) | error | `exec` command built from interpolated data |
| [`repo/missing-security-policy`](docs/rules.md#repomissing-security-policy) | warning | No `SECURITY.md` disclosure policy |
| [`repo/committed-dotenv`](docs/rules.md#repocommitted-dotenv) | warning | Dotenv file containing non-placeholder values |
| [`repo/tls-reject-unauthorized-false`](docs/rules.md#repotls-reject-unauthorized-false) | error | `NODE_TLS_REJECT_UNAUTHORIZED = 0` or `rejectUnauthorized: false` |
| [`repo/python-subprocess-shell-true`](docs/rules.md#repopython-subprocess-shell-true) | error | Python `subprocess` call with `shell=True` |
| [`repo/python-insecure-yaml-load`](docs/rules.md#repopython-insecure-yaml-load) | error | Python `yaml.load()` or `yaml.load_all()` without a safe loader, or `yaml.unsafe_load()` |
| [`repo/python-marshal-loads`](docs/rules.md#repopython-marshal-loads) | error | Python `marshal.load` or `marshal.loads` deserialization |
| [`repo/python-os-system`](docs/rules.md#repopython-os-system) | error | Python `os.system` shell execution |
| [`repo/python-shelve-open`](docs/rules.md#repopython-shelve-open) | warning | Python `shelve.open` call, which reads values with `pickle` |
| [`repo/python-xml-etree-unsafe`](docs/rules.md#repopython-xml-etree-unsafe) | warning | Python standard library call that reads XML and expands entities |
| [`repo/python-tempfile-mktemp`](docs/rules.md#repopython-tempfile-mktemp) | warning | Python `tempfile.mktemp` call, which does not create the file |
| [`repo/python-flask-debug-true`](docs/rules.md#repopython-flask-debug-true) | warning | Flask app started with `debug=True` |
| [`repo/python-hashlib-weak-hash`](docs/rules.md#repopython-hashlib-weak-hash) | warning | Python `hashlib` call with MD5 or SHA-1 |
| [`repo/python-ssl-unverified-context`](docs/rules.md#repopython-ssl-unverified-context) | error | Python `ssl._create_unverified_context` disables certificate verification |
| [`repo/python-verify-false`](docs/rules.md#repopython-verify-false) | error | Python `requests` or `httpx` call with `verify=False` |
| [`repo/python-jwt-decode-verify-false`](docs/rules.md#repopython-jwt-decode-verify-false) | error | Python PyJWT `jwt.decode` told to skip the signature check |
| [`repo/python-jinja-autoescape-false`](docs/rules.md#repopython-jinja-autoescape-false) | warning | Jinja2 `Environment` created with `autoescape=False` |
| [`supply-chain/lifecycle-script`](docs/rules.md#supply-chainlifecycle-script) | error | Install lifecycle script runs risky command |
| [`supply-chain/git-url-dependency`](docs/rules.md#supply-chaingit-url-dependency) | warning | Dependency resolved from a git URL, HTTP tarball, `file:` path or GitHub shorthand |
| [`supply-chain/npmrc-strict-ssl-off`](docs/rules.md#supply-chainnpmrc-strict-ssl-off) | error | `.npmrc` disables TLS verification or sets a registry without HTTPS |
| [`supply-chain/pip-extra-index-url`](docs/rules.md#supply-chainpip-extra-index-url) | warning | `requirements*.txt` or `pip.conf` uses `extra-index-url` (dependency confusion risk) |
| [`supply-chain/pip-http-index-url`](docs/rules.md#supply-chainpip-http-index-url) | warning | pip package index uses plaintext HTTP |
| [`supply-chain/pip-trusted-host`](docs/rules.md#supply-chainpip-trusted-host) | error | pip `trusted-host` turns off certificate checks for a package host |
| [`terraform/public-bucket-acl`](docs/rules.md#terraformpublic-bucket-acl) | critical | S3 bucket ACL grants public access or public ACL blocking is disabled |
| [`terraform/unencrypted-ebs-volume`](docs/rules.md#terraformunencrypted-ebs-volume) | warning | EBS volume explicitly disables encryption at rest |
| [`terraform/unencrypted-rds-instance`](docs/rules.md#terraformunencrypted-rds-instance) | warning | RDS instance or cluster explicitly disables storage encryption |
| [`terraform/docdb-unencrypted-cluster`](docs/rules.md#terraformdocdb-unencrypted-cluster) | warning | DocumentDB cluster explicitly disables storage encryption |
| [`terraform/neptune-unencrypted-cluster`](docs/rules.md#terraformneptune-unencrypted-cluster) | warning | Neptune cluster explicitly disables storage encryption |
| [`terraform/rds-publicly-accessible`](docs/rules.md#terraformrds-publicly-accessible) | error | RDS instance gets a public address |
| [`terraform/redshift-publicly-accessible`](docs/rules.md#terraformredshift-publicly-accessible) | error | Redshift cluster gets a public address |
| [`terraform/dms-publicly-accessible`](docs/rules.md#terraformdms-publicly-accessible) | error | DMS replication instance exposes migration endpoints beyond private subnets |
| [`terraform/redshift-unencrypted-cluster`](docs/rules.md#terraformredshift-unencrypted-cluster) | warning | Redshift cluster explicitly disables encryption at rest |
| [`terraform/rds-global-cluster-unencrypted`](docs/rules.md#terraformrds-global-cluster-unencrypted) | warning | RDS global cluster explicitly disables storage encryption |
| [`terraform/kms-key-rotation-disabled`](docs/rules.md#terraformkms-key-rotation-disabled) | warning | KMS key explicitly disables automatic key rotation |
| [`terraform/cloudtrail-log-validation-disabled`](docs/rules.md#terraformcloudtrail-log-validation-disabled) | warning | CloudTrail explicitly disables log file validation |
| [`terraform/open-security-group-ingress`](docs/rules.md#terraformopen-security-group-ingress) | critical | Security group ingress opens SSH, RDP or all ports to the internet |
| [`terraform/dynamodb-pitr-disabled`](docs/rules.md#terraformdynamodb-pitr-disabled) | warning | DynamoDB table explicitly disables point-in-time recovery |
| [`terraform/s3-bucket-versioning-disabled`](docs/rules.md#terraforms3-bucket-versioning-disabled) | warning | S3 bucket versioning is explicitly disabled |
| [`terraform/imds-v1-allowed`](docs/rules.md#terraformimds-v1-allowed) | error | EC2 instance, launch template, launch configuration or spot request allows IMDSv1 |
| [`terraform/elasticache-at-rest-encryption-disabled`](docs/rules.md#terraformelasticache-at-rest-encryption-disabled) | warning | ElastiCache replication group explicitly disables at-rest encryption |
| [`terraform/memorydb-tls-disabled`](docs/rules.md#terraformmemorydb-tls-disabled) | warning | MemoryDB cluster explicitly disables TLS |
| [`terraform/lb-listener-http`](docs/rules.md#terraformlb-listener-http) | warning | Load balancer listener uses cleartext HTTP without an HTTPS redirect |

</details>

Every rule is documented with examples and fixes in [docs/rules.md](docs/rules.md).

## Commands

Put `npx` in front of each command, or run `npm install --global sentinel-lint` once.

```bash
sentinel-lint scan . --sarif --output sentinel.sarif   # GitHub code scanning
sentinel-lint scan . --json                            # machine readable
sentinel-lint scan . --fail-on error                   # tolerate warnings in CI
sentinel-lint scan . --quiet                           # one summary line
sentinel-lint scan . --write-baseline sentinel-baseline.json  # record old findings
sentinel-lint scan . --baseline sentinel-baseline.json        # fail only on new ones
sentinel-lint scan . --fix-dry-run                     # show repairs for script injection
sentinel-lint scan . --fix                             # write them
sentinel-lint pin .                                    # show actions pinned to commits
sentinel-lint pin . --write                            # write them
sentinel-lint rules                                    # list active rules
sentinel-lint init .                                   # write .sentinelrc.json
```

A [baseline](docs/configuration.md#baseline) lets a project adopt the scanner
without fixing every old finding first. A pull request can edit a baseline
that sits inside the scanned folder, so review changes to it.

[`--fix`](docs/configuration.md#fixing-findings) moves untrusted expressions in
`run:` scripts into `env:`. It leaves every case it is not sure about alone and
says why.

Turn rules on or off, change their severity or ignore one line with the options
in [docs/configuration.md](docs/configuration.md). Add rules for your own team
with a [plugin](docs/plugins.md).

### Pin actions to commits

`actions/unpinned-action` is the most common finding in real projects.
`sentinel-lint pin` looks up the commit behind each tag and shows the change:

```console
$ sentinel-lint pin .
--- a/.github/workflows/release.yml
+++ b/.github/workflows/release.yml
@@ -9 +9 @@
-      - uses: docker/build-push-action@v6
+      - uses: docker/build-push-action@10e90e3645eae34f1e60eeb005ba3a3d33f178e8 # v6.19.2
sentinel-lint: would pin 1 place in 1 file, left 0, 1 request to api.github.com. Pass --write to change the files
```

Nothing else on the line changes, and Dependabot and Renovate can update this form.
This is the **only command that uses the network**. It asks `api.github.com` about
the owner, the repository and the ref of each action, and sends nothing else from
your files. It works without a token, and `GITHUB_TOKEN` or `GH_TOKEN` raises the
request limit.
See [pinning actions](docs/configuration.md#pinning-actions) for branches, exit
codes and what is left alone.

## How it works

- **Offline.** A scan and its built-in rules never use the network. Only `sentinel-lint pin`
  does, when you start it.
- **Predictable.** The same input gives the same findings in the same order.
- **Contained.** Built-in rules receive text and never open files. One broken
  rule becomes a diagnostic and the scan continues. Plugins are ordinary code
  and are not sandboxed.
- **Tested.** More than 1900 tests run on Linux and Windows with Node.js 18, 20, 22 and 24.

The rules are high precision heuristics, not proof of safety. One rule links
evidence from several files, but none follow data across files, resolve
transitive dependencies or replace review. A clean scan means the enabled rules
matched nothing in the files that were scanned.

## Contributing

New rules are the best first contribution. Pick an
[open starter issue](https://github.com/draarivpatel-ui/sentinel-lint/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22),
then follow the four steps in [CONTRIBUTING.md](CONTRIBUTING.md). Questions and
ideas are welcome in [Discussions](https://github.com/draarivpatel-ui/sentinel-lint/discussions).

Most of the newest rules come from the community. Thank you to
[everyone who has contributed](https://github.com/draarivpatel-ui/sentinel-lint/graphs/contributors).
The [changelog](CHANGELOG.md) names the author of each contributed rule.

Please report security problems privately through [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
