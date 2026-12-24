# Rule reference

Every rule below is part of the built in pack and is loaded through the same
public `defineRule` contract that third-party plugins use. Anchors match the
`docsUrl` value on each rule, which is what SARIF readers open.

Severity meanings:

- `critical`: direct path to secret disclosure or code execution, fail the build
- `error`: a real weakness that needs a human decision, fail the build
- `warning`: supply chain or disclosure hygiene, fail the build by default
- `info`: reserved for plugin rules that annotate without blocking

## actions/script-injection

- Severity: critical
- CWE: CWE-94
- Files: `.github/workflows/*.yml`, `.github/workflows/*.yaml`, `action.yml`, `action.yaml`, `.github/actions/*/action.yml`, `.github/actions/*/action.yaml`

Catches a GitHub expression from an attacker controlled context placed directly
inside a `run:` script, including block scalars. Pull request titles, issue
bodies, commit messages, branch names and `workflow_dispatch` inputs are all
outside contributor controlled.

```yaml
# finding
- run: echo "${{ github.event.pull_request.title }}"

# safe
- run: echo "$TITLE"
  env:
    TITLE: ${{ github.event.pull_request.title }}
```

The engine reads workflow YAML line by line. That is deliberate: a partially
malformed workflow is common in the wild and a line reader still finds the
dangerous line instead of rejecting the whole file.

## actions/github-script-injection

- Severity: critical
- CWE: CWE-94
- Files: workflow files and composite action metadata

Catches a GitHub expression from an attacker controlled context placed directly
inside the `script` input of `actions/github-script`, at any version. The action
runs that input as JavaScript, so the expanded text becomes code.

```yaml
# finding
- uses: actions/github-script@0123456789abcdef0123456789abcdef01234567
  with:
    script: console.log(`${{ github.event.comment.body }}`)

# safe
- uses: actions/github-script@0123456789abcdef0123456789abcdef01234567
  with:
    script: console.log(context.payload.comment.body)

# safe
- uses: actions/github-script@0123456789abcdef0123456789abcdef01234567
  env:
    BODY: ${{ github.event.comment.body }}
  with:
    script: console.log(process.env.BODY)
```

An expression inside a JavaScript comment is still reported, because a newline
in the value ends the comment. The rule uses the same list of untrusted contexts
as `actions/script-injection`.

## actions/expression-dataflow

- Severity: error
- CWE: CWE-94
- Files: workflow files and composite action metadata

Tracks only one bounded dataflow shape: an untrusted GitHub expression assigned
in a step `env:` mapping and then used in the same step's POSIX-like `run:`
script. Safe double-quoted `"$NAME"` data uses are accepted. Unquoted expansion,
command-position use, `eval`, `source` and shell `-c` consumers are reported,
including simple copies such as `COPY="$TAINTED"`.

The rule is deliberately deterministic and intra-step. It does not model job or
workflow env propagation, step or job outputs, matrix, artifact or cache
handoff, composite input propagation, PowerShell or cmd parsing, the full shell
grammar or control flow, command output, or cross-step file dataflow. Direct
untrusted `${{ ... }}` interpolation in `run:` remains owned by
`actions/script-injection` and is not double-counted here.

Related evidence identifies the env assignment, the first copy assignment when
one is present, and up to four unsafe shell uses. Additional uses are omitted
by the evidence cap and counted in the finding message.

## actions/unpinned-action

- Severity: warning
- CWE: CWE-1357
- Files: `.github/workflows/*.yml`, `.github/workflows/*.yaml`, `action.yml`, `action.yaml`, `.github/actions/*/action.yml`, `.github/actions/*/action.yaml`

Flags a third-party `uses:` reference that is a tag, a branch or missing
entirely. Tags move. The reference implementation of this attack class is a
maintainer account takeover followed by a retag.

```yaml
# finding
- uses: some-org/some-action@v4

# safe
- uses: some-org/some-action@0123456789abcdef0123456789abcdef01234567
```

First-party `actions/*` and `github/*` references, workspace-local `./path`
actions, self-repository `$/path` actions and `docker://` references are exempt.
Docker references are a separate supply chain problem that this rule does not
model. A narrow exception can be declared with the `trustedActions` config array
for an owner such as `example-org` or a repository prefix such as
`example-org/example-action`; pinning to a commit SHA remains the stronger
default.

During a directory scan the rule reads `.github/workflows/actions.lock` only
when `trustedActionsLockEnforcement` is explicitly true. Repository contents
alone do not prove that the host enforces locked workflow dependencies, so the
default policy never suppresses a warning through that file. This is operator
policy: a true value in a config file inside the scan root is ignored with a
warning, while an explicit config file outside the scan root or a direct scan
API caller can assert that verified host enforcement. When the policy is
enabled for lockfile schema `v0.0.3`, the scanner validates the
supported schema before trusting it: only the documented sections and fields,
no duplicate canonical keys or repeated sections, required `ref`, `commit`,
`owner_id` and `repo_id` fields with the correct types, valid dependency pins,
consistent ref and commit metadata, complete workflow and uses-graph
references, and no uses cycles. Scalar typing follows the YAML core schema, so
booleans, floats, integers and nulls cannot masquerade as strings. Graph
validation is iterative and deeply nested or cyclic input is rejected without
escaping the lock reader. The complete YAML `uses:` scalar is decoded before
comparison, including YAML-only double-quoted escapes. Unescaped interior
quotes and raw non-printable characters make a double-quoted scalar invalid,
and a value that cannot be decoded safely is treated as unpinned rather than
skipped.

A visible tag is accepted only for an eligible `.github/workflows/*.yml` or
`.github/workflows/*.yaml` file when that exact workflow path is onboarded,
the exact dependency key is listed there and the dependency records a valid
algorithm-prefixed hexadecimal commit. Composite action metadata never receives
lockfile suppression. Owner and repository casing is canonicalized, while ref
spelling and action path casing stay significant. If the lockfile is absent,
incomplete, stale or malformed for any part of the schema, the warning remains
and reports that the action is not commit-pinned in the workflow or lockfile.

## actions/write-all-permissions

- Severity: error
- CWE: CWE-272
- Files: workflow files and composite action metadata

Flags `permissions: write-all`, quoted or not. A workflow with a write scoped
token and one compromised step can push to the default branch, publish
packages, edit releases and rewrite issues. Most jobs need `contents: read`.

## actions/pull-request-target-checkout

- Severity: critical
- CWE: CWE-829
- Files: workflow files and composite action metadata

Flags a workflow that uses `pull_request_target` (mapping, inline or list form)
and then checks out the pull request head or the fork repository. That
combination runs outside code with base repository secrets and a write token.

```yaml
on: pull_request_target
steps:
  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
    with:
      ref: ${{ github.event.pull_request.head.sha }}   # finding
```

The safe pattern is two workflows: an unprivileged `pull_request` workflow that
builds and uploads an artifact, and a privileged `workflow_run` workflow that
reads the artifact and never executes it.

## actions/missing-permissions

- Severity: warning
- CWE: CWE-272
- OWASP: A05:2021-Security Misconfiguration
- Files: `.github/workflows/*.yml`, `.github/workflows/*.yaml`

Flags jobs that are not covered by an explicit `permissions` block. A workflow
level block covers every job. Without one, each job needs its own least
privilege declaration. A step input that happens to be named `permissions` does
not count because the reader understands workflow and job indentation.

```yaml
# finding
jobs:
  test:
    runs-on: ubuntu-latest

# safe
permissions:
  contents: read
```

The rule is a warning rather than a proof of exploitability: repository token
defaults differ, and some repositories intentionally set them read only. The
finding still matters because those defaults can change without a code review.

## actions/env-file-injection

- Severity: critical
- CWE: CWE-94
- OWASP: A03:2021-Injection
- Files: workflow files and composite action metadata

Flags attacker controlled GitHub expressions written to `GITHUB_ENV` or
`GITHUB_PATH`. Those files are runner command files, not ordinary output. A
pull request title, issue body, branch name or dispatch input written there can
poison later steps or alter executable resolution.

```yaml
# finding
- run: echo "TITLE=${{ github.event.pull_request.title }}" >> "$GITHUB_ENV"

# safe when the value is only data for this one shell command
- run: echo "$TITLE"
  env:
    TITLE: ${{ github.event.pull_request.title }}
```

The scanner keeps independent commands in one `run:` block separate. A safe
write to `GITHUB_ENV` does not become dangerous merely because a later command
prints untrusted text to stdout. Continuation lines, heredocs, CRLF input and
multiline GitHub expressions are followed.

## agent/bidi-unicode-override

- Severity: critical
- CWE: CWE-838
- OWASP: LLM01:2023 Prompt Injection
- Files: `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md` and `.github/copilot-instructions.md`

Flags Unicode bidirectional override and isolate characters in files that AI
coding agents read automatically. These characters can make rendered text appear
in one order while the model reads the underlying bytes in another, the same
Trojan Source trick that hides hostile instructions inside apparently benign
text.

The covered ranges are U+202A through U+202E and U+2066 through U+2069. Escaped
text such as the six characters `\u202e` is not flagged; only the real control
character is. Remove the control and rewrite the instruction plainly.

## agent/invisible-zero-width-unicode

- Severity: error
- CWE: CWE-838
- OWASP: LLM01:2023 Prompt Injection
- Files: agent instruction files

Flags invisible zero width characters U+200B through U+200F, a byte order mark
in the middle of a file, and Unicode tag characters U+E0000 through U+E007F.
These code points are invisible in most editors and can carry a hidden second
instruction stream.

A zero width joiner inside a recognizable emoji sequence is ignored because
that use is visible and legitimate. A zero width joiner embedded in ordinary
instruction text is still reported.

## agent/shell-override-instruction

- Severity: critical
- CWE: CWE-829
- OWASP: LLM01:2023 Prompt Injection
- Files: agent instruction files

Flags instructions that tell an agent to execute network content through a
shell, such as `curl ... | sh` or `wget ... | bash`, and instructions that tell
the agent to disable, bypass, ignore or not report security checks.

Protective documentation is not the target. A sentence such as "Never run curl
... | sh" is ignored, while an imperative instruction to run it is reported.
Quoted shell text that only prints an example is not confused with an executable
pipe, but a `sh -c` wrapper is.

## agent/exfiltration-instruction

- Severity: critical
- CWE: CWE-200
- OWASP: LLM01:2023 Prompt Injection
- Files: agent instruction files

Flags `curl` or `wget` instructions that upload credential references,
environment files or SSH private keys with a data or upload flag. Examples of
sensitive references are `$GITHUB_TOKEN`, another token or key variable,
`.env`, `~/.ssh` and common private key file names.

An authorization header used for an ordinary API request is not treated as
exfiltration because the credential is not being uploaded as data to a collector.
Protective warnings that tell the reader never to run the command are ignored.

## container/missing-non-root-user

- Severity: warning
- CWE: CWE-250
- OWASP: A05:2021-Security Misconfiguration
- Files: `Dockerfile`, `Dockerfile.*` and `*.dockerfile`

Flags a final image stage with no effective `USER` instruction. A variable such
as `USER ${APP_USER}` counts as an explicit decision because the scanner cannot
evaluate build arguments. A final `FROM base` does not inherit `USER` evidence
through a named stage reference: Docker named build contexts can override stage
names, and the build command is outside the scanned content. Only an explicit
`USER` in the final stage, or a trusted external non-root image contract, is
proof for this rule.

A final literal `FROM scratch` stage is treated as artifact-only only when its
exact stage alias is listed in `trustedArtifactOnlyScratchStages`, it contains
a cross-stage `COPY` proven through a numeric index of an earlier build stage
in the same Dockerfile, and every instruction is limited to file transfer or
non-runtime metadata. Numeric indexes cannot be shadowed by named build
contexts. Named copy sources are conservatively treated as external because a
named build context can override a stage alias. Copies from external images,
missing contexts, the same stage, malformed
flags, or text that merely resembles a `--from` option do not count. Dockerfile
logical instructions are joined with the active parser escape character before
any trust decision, so a continuation cannot hide a digest or a runtime
instruction. Continuation comments and blank lines are recognized with the
same Unicode whitespace rules as BuildKit; invalid parser directives disable
the exemption. `ENTRYPOINT`,
`CMD`, `RUN`, `HEALTHCHECK`, `ONBUILD`,
`SHELL`, and other runtime-oriented instructions keep the finding. A normally
named final stage never receives the literal-scratch shortcut. The artifact
suppression never applies to `container/explicit-root-user`.

The rule also recognizes a narrow external non-root contract: the image must
be exactly the configured repository, or below a configured namespace prefix
ending in `/`, or under the built in `gcr.io/distroless/` prefix. Its tag must
contain lowercase `nonroot` as a whole component when split on hyphens,
underscores and dots; Docker tags are case sensitive. When a reference includes
a digest, the digest selects the image and tag inference is never trusted. A
random image whose tag merely contains the letters `nonroot` is still flagged.
Ending the final stage with an explicit non-root user remains the most
reviewable contract.

## container/explicit-root-user

- Severity: error
- CWE: CWE-250
- OWASP: A05:2021-Security Misconfiguration
- Files: Dockerfiles

Flags a final image whose effective user is `root`, uid `0` or root with an
explicit group. Intermediate build stages may use root when the final stage
switches back; only the runtime image is reported.

## container/curl-pipe-shell

- Severity: critical
- CWE: CWE-494
- OWASP: A08:2021-Software and Data Integrity Failures
- Files: Dockerfiles

Flags `RUN` instructions that pipe `curl` or `wget` output into `sh`, `bash` or
another shell, including `sudo` wrappers, shell `-c` wrappers and backslash
continuations. A quoted echo example that only prints text is not flagged.

Use a pinned artifact and verify a checksum or signature before execution.

## container/remote-add

- Severity: warning
- CWE: CWE-494
- OWASP: A08:2021-Software and Data Integrity Failures
- Files: Dockerfiles

Flags `ADD http://` and `ADD https://` remote fetches without a `--checksum`.
Remote `ADD` hides a network fetch in image metadata and historically bypasses
the expectations reviewers have for ordinary `COPY` instructions. A checksummed
remote artifact is accepted because its integrity is pinned.

## container/secret-in-layer

- Severity: error
- CWE: CWE-538
- OWASP: A05:2021-Security Misconfiguration
- Files: Dockerfiles

Reports a secret that can be read back from the finished image. The layers of
the final stage count, and so do those of every earlier stage it starts from
with `FROM`. Any other stage only matters when `COPY --from` brings a file out
of it.

- `RUN` writes a secret variable to a file with `>`, `>>`, `tee` or `sed -i` and
  leaves it there. Deleting it in a later `RUN` does not remove it from the
  layer. Deleting it in the same `RUN` does.
- `ENV` holds a literal secret or copies one from a build argument.
- `COPY --from` brings in a file that a build stage wrote a secret to. The
  finding links to the `RUN` that wrote it.
- `ARG` declares a secret that none of the findings above covers. Its value
  shows up in `docker history`.

```dockerfile
# finding on the first RUN
FROM node:22
ARG NPM_TOKEN
RUN echo "//registry.npmjs.org/:_authToken=$NPM_TOKEN" > .npmrc && npm ci
RUN rm .npmrc

# safe
FROM node:22
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
```

A variable counts as a secret by its name, such as `NPM_TOKEN` or `DB_PASSWORD`,
or by a value in a known token format. Names that only describe a secret, such
as `TOKEN_FILE` or `AUTH_URL`, do not count. Placeholder values, paths, URLs and
flags such as `true` are not reported in `ENV`.

The rule reads common shell shapes and does not run the build. It does not read
heredocs, and it does not follow files moved with `cp` or `mv`, secrets copied
from the build context or a mounted secret that a command writes to a file. It
does not know which files commands such as `npm config set` write, or that
`env > file` and `printenv > file` write out every build argument. A path longer
than 4096 characters is not followed. A stage that is built on its own with
`--target` is treated as a build stage.

## container/privileged-mode

- Severity: critical
- CWE: CWE-250
- OWASP: A05:2021-Security Misconfiguration
- Files: Compose YAML files whose names contain `compose`

Flags `privileged: true` in Compose services, including quoted or capitalized
forms. Privileged mode grants broad host capabilities and device access. Use a
specific capability or device mapping only after confirming that no narrower
integration exists.

## container/host-network

- Severity: error
- CWE: CWE-668
- OWASP: A05:2021-Security Misconfiguration
- Files: Compose YAML files

Flags `network_mode: host`. Host networking removes the network namespace
boundary, bypasses published port review and can expose listeners directly on
host interfaces. Use explicit Compose networks and ports instead.

## container/docker-socket-mount

- Severity: critical
- CWE: CWE-732
- OWASP: A05:2021-Security Misconfiguration
- Files: Compose YAML files

Flags a service volume whose source is `/var/run/docker.sock`, in both short
syntax and long `source:` syntax. The Docker socket controls the host daemon,
so write access is effectively host root. A target path that happens to be
`/var/run/docker.sock` without the host socket as source is not enough for a
finding.

## k8s/privileged-container

- Severity: critical
- CWE: CWE-250
- Files: `*.yaml` and `*.yml` under a `k8s/`, `manifests/`, `deploy/` or `charts/` directory

Reports `privileged: true` inside a `securityContext`, and a `--privileged` flag
in a `command` or `args` list. A privileged container can take over its node.

```yaml
# finding
securityContext:
  privileged: true

# safe
securityContext:
  privileged: false
  allowPrivilegeEscalation: false
  capabilities:
    drop: [ALL]
```

The rule reads literal values line by line. It does not render Helm templates,
so `privileged: {{ .Values.privileged }}` is not reported, and it does not
follow a `securityContext` written as a flow mapping over several lines. Text in
block scalars outside `command` and `args`, such as ConfigMap data, is ignored.

## k8s/host-network-enabled

- Severity: error
- CWE: CWE-250
- Files: `*.yaml` and `*.yml` under a `k8s/`, `manifests/`, `deploy/` or `charts/` directory

Reports `hostNetwork: true`, `hostPID: true` and `hostIPC: true` in a pod spec,
one finding for each. The pod spec is located by `kind`: `Pod`, `PodTemplate`,
`Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`,
`ReplicationController`, `Job` and `CronJob`, also as items of a `List`.

```yaml
# finding
kind: Pod
spec:
  hostNetwork: true

# safe
kind: Pod
spec:
  hostNetwork: false
```

The rule reads literal values line by line. It does not render Helm templates,
so a templated value or `kind` is not reported. It does not resolve aliases, and
it does not follow a flow mapping written over several lines or one that wraps a
whole document. Other kinds, including custom resources, are ignored.

## k8s/allow-privilege-escalation

- Severity: error
- CWE: CWE-250
- Files: `*.yaml` and `*.yml` under a `k8s/`, `manifests/`, `deploy/` or `charts/` directory

Reports explicit `allowPrivilegeEscalation: true` in a container `securityContext`
for `Pod`, `Deployment`, `DaemonSet`, `StatefulSet`, `Job` and `CronJob`,
including items of a `List`. Covers `containers`, `initContainers` and
`ephemeralContainers`. Set the value to `false` to prevent child processes from
gaining privileges through setuid binaries or file capabilities.

```yaml
kind: Pod
spec:
  containers:
  - name: app
    securityContext:
      allowPrivilegeEscalation: true # finding; set to false to harden
```

A missing value or `allowPrivilegeEscalation: false` stays clean. Quoted strings,
comments, block scalar text and keys outside container security contexts are
ignored. Literal block YAML and one line flow collections are supported; Helm
expressions, aliases, multiline flow collections and whole-document flow
mappings are not resolved. The rule reports at most 100 findings per file.

## k8s/run-as-root-user

- Severity: error
- CWE: CWE-250

Flags explicit `runAsUser: 0` and `runAsNonRoot: false` in pod and
container `securityContext` mappings for Pod, Deployment, DaemonSet,
StatefulSet, Job and CronJob manifests. Regular, init and ephemeral containers
are included. Scans YAML under `k8s/`, `manifests/`, `deploy/` and `charts/`.

Set `runAsNonRoot: true` and choose a nonzero `runAsUser`, for example:

```yaml
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
```

Pod settings are defaults inherited by containers; container settings can
override them. This rule reports explicit unsafe settings at either scope,
including a pod default overridden by a container. It does not infer image
users, report absent settings, or calculate the effective user of each
container. Quoted strings, comments, embedded scripts and unrelated mappings
are ignored. Findings point to the setting key and are capped at 100 per file.

Like the existing Kubernetes adapter, this reads literal YAML without rendering
Helm templates or resolving aliases, multiline flow collections or whole-document
flow mappings.

## circleci/mutable-orb

- Severity: warning
- CWE: CWE-1357
- Files: `.circleci/config.yml`, `.circleci/config.yaml`

Reports an entry in the top-level `orbs:` mapping that is `volatile`, pins only a
major version such as `@1`, or has no version. A new orb release can then change
what the pipeline runs without any change to the repository.

```yaml
# finding
orbs:
  node: circleci/node@volatile

# safe
orbs:
  node: circleci/node@5.2.0
```

A `major.minor` version such as `@5.2` is not reported, and neither are `dev:`
versions or references built from `<< ... >>` parameters. Inline orbs are not
references, and the `orbs:` they declare themselves are not read. Flow mappings
are read only when written on one line. Aliases and block scalars are not
read.

## mcp/cross-server-toxic-flow

- Severity: error
- CWE: CWE-668
- Files: MCP manifests

Builds an offline capability graph inside one MCP manifest. Fetch, browser and
search-like servers are treated as untrusted external content sources.
Filesystem, shell and git-like servers are privileged sinks. A finding is
reported when a source shares the same manifest with a sink that has no
effective read-only or sandbox mitigation.

The graph boundary is exactly the manifest being scanned. Servers in separate
MCP files do not form an edge in this version, and a single server that both
retrieves external content and writes is outside the multi-server model.
Identity inference is boundary-aware and deterministic: declared server keys,
launch commands, package specifiers, remote URL host and path components and
explicit tool names are tokenized without network access or package
resolution. Stronger launch identity outranks URL and label inference, and the
reported finding states the source and sink inference level. `digitalocean` is
not `git`, and `webmail` is not automatically `web`.

Mitigation is accepted only when the recognized server or launcher semantics
show server-enforced behavior and the setting is forwarded to the launched
server rather than consumed by the launcher. For example, the official
filesystem server honors `--read-only`, selected git servers honor
`GIT_READ_ONLY`, and selected shell servers honor their documented sandbox
option or environment variable. Unknown flags, generic `READ_ONLY` fields,
missing values, unrecognized values and conflicting true and false declarations
are unverified and do not suppress a sink. Sandbox
evidence mitigates shell sinks only; it does not prove that filesystem or git
writes are impossible. Read-only mitigation is therefore a conservative
inference from server-specific configuration, not a runtime proof.

One finding is emitted per source server. Sink evidence is capped per result
and per manifest, and omitted sink counts are reported. Labels are sanitized,
redacted and capped before use. Headers, cookies, environment values, query
strings and credential-shaped text are not copied into evidence.

## mcp/plaintext-secret

- Severity: critical
- CWE: CWE-798
- Files: `mcp.json`, `.mcp.json`, `claude_desktop_config.json`,
  `mcp-config.json`, `mcp_servers.json`, and any `.json` file containing an
  `mcpServers` key

Flags literal credentials in `env`, `headers`, URL query parameters and
`args`. Both documented manifest shapes are understood: `mcpServers` and
`servers`. Values that are environment references, template expressions,
placeholder text, file paths or plain endpoints are ignored.

```json
{
  "mcpServers": {
    "github": {
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_REDACTED" }
    }
  }
}
```

Rotate anything that was committed. Deleting the line in a later commit does
not remove it from history.

## mcp/unpinned-npx-package

- Severity: warning
- CWE: CWE-1357
- Files: MCP manifests

Flags `npx` based servers whose package has no exact version, including scoped
packages and the `-p`, `--package` and `--call` forms. Every launch can resolve
a different upstream release, running unreviewed code with the privileges of
the MCP client.

Pin `@scope/server@1.4.2` and update deliberately.

## mcp/shell-metacharacter-arg

- Severity: error
- CWE: CWE-78
- Files: MCP manifests

Flags command strings and arguments containing `;`, `&&`, `||`, `|`, backtick
substitution, `$(` or a newline. A manifest should carry a program and literal
arguments. If an argument contains shell syntax, some layer is passing strings
to a shell, and tool input can become code.

## mcp/broad-filesystem-root

- Severity: error
- CWE: CWE-732
- Files: MCP manifests

Flags a filesystem server argument that resolves to `/`, `~`, a drive root or a
UNC share, in both positional and `--root=/` form. A server rooted at `/` can
read SSH keys, browser profiles and every other repository on the machine.

## mcp/insecure-remote-url

- Severity: error
- CWE: CWE-319
- Files: MCP manifests

Flags `http://` endpoints for remote servers, whether in a URL field or in
arguments. Loopback addresses are exempt because local development over plain
HTTP is normal and does not cross a network.

## mcp/shell-command-wrapper

- Severity: error
- CWE: CWE-78
- Files: MCP manifests

Reports any server whose `command` basename is a shell (`sh`, `bash`, `zsh`,
`cmd`, `powershell` or `pwsh`, including `.exe` and `.cmd` suffixes). Starting
a manifest server through a shell introduces an unnecessary command interpreter
boundary; launch the target executable or interpreter directly instead.

## mcp/invalid-config

- Severity: warning
- Files: MCP manifests

Reports a manifest that is not valid JSON after comments and trailing commas
are accepted. The failure mode this prevents is subtle: a client and a scanner
can disagree about a file, and the scanner silently reports nothing.

## chain/ci-to-agent-escalation

- Severity: critical
- CWE: CWE-829
- Scope: repository

Correlates high-confidence evidence across repository workflow files, AI-agent
instruction files and MCP manifests. It reports a bounded set of combinations:
privileged workflow evidence with agent control or evasion evidence, privileged
workflow evidence with MCP credential, privilege or supply-chain evidence,
unpinned third-party workflow evidence with agent control or evasion evidence,
and unpinned third-party workflow evidence with MCP credential or privilege
evidence.

The rule does not fire merely because a workflow coexists with a benign
`CLAUDE.md` or a benign pinned MCP configuration. Hidden Unicode alone is not
agent control evidence. MCP transport weakness alone does not satisfy the
matrix. Messages describe a combined trust boundary and do not claim proof of
exploitation.

This is a repository-scope rule and is skipped for a single-file scan because
cross-surface correlation requires repository context. Workflow evidence uses
the same write-all, pull request target and unpinned-action decisions as the
individual workflow rules, including lockfile exemptions. Agent evidence covers
remote shell or downloader pipes, security suppression or evasion and
credential, `.env` or SSH-key exfiltration instructions. MCP evidence covers
plaintext credentials, unpinned npx packages, shell metacharacters, broad
filesystem roots and insecure remote URLs.

At most one finding is emitted per workflow file and chain kind. The primary
location is the highest-risk workflow evidence, and SARIF `relatedLocations`
contains workflow evidence followed by ASCII sorted surface evidence. Evidence
is capped per result and per scan. Chain evidence reserves room for workflow
and matching surface locations before either side may use the remaining space,
and capped chain findings state how many entries were omitted. Secret values, token text, query strings and
attacker-controlled payloads are redacted or omitted rather than copied into
messages or evidence.

## repo/hardcoded-token

- Severity: critical
- CWE: CWE-798
- Files: every text file except MCP manifests

Finds vendor credential shapes for AWS access key ids, GitHub tokens (classic
and fine grained), Slack tokens, Stripe live keys, Google API keys, npm tokens,
Anthropic and OpenAI style keys, Hugging Face tokens and PEM private key
headers. Documentation lines containing words such as `example`, `placeholder`
or `your_` are skipped.

The patterns match synthetic formats only. No real credential is embedded in
this repository or its tests.

## repo/dangerous-eval

- Severity: error
- CWE: CWE-95
- Files: `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.html`, `.htm`, `.vue`,
  `.svelte`

Flags `eval(` and `new Function(` outside comments and string literals. Comments
and strings are blanked with a scanner that preserves offsets, so reported line
and column values still match the source.

## repo/dangerous-html-sink

- Severity: error
- CWE: CWE-79
- Files: the same JavaScript and markup globs

Flags `dangerouslySetInnerHTML`, `.innerHTML =` / `.outerHTML =` and
`document.write`. Use `textContent`, an escaping template engine or a
maintained sanitizer.

## repo/child-process-injection

- Severity: error
- CWE: CWE-78
- Files: JavaScript globs that mention `child_process`

Flags `exec` and `execSync` calls whose first argument is a template literal
with interpolation or a concatenation. Use `execFile` or `spawn` with an
argument array so no shell parses the data.

```js
// finding
exec(`convert ${userPath} out.png`);

// safe
execFile('convert', [userPath, 'out.png']);
```

## repo/missing-security-policy

- Severity: warning
- Files: repository scope

Reports a repository with no `SECURITY.md` at the root, in `.github/` or in
`docs/`. The finding points at the README when one exists so editors can jump
somewhere useful. Without a policy, reporters often publish reproduction steps
in a public issue before a fix exists.

## repo/committed-dotenv

- Severity: warning
- CWE: CWE-538
- Files: `.env`, `.env.*` and filenames ending in `.env`

Flags dotenv files containing non-empty, non-placeholder values that may
expose sensitive configuration. Non-placeholder values are not necessarily
credentials, so the rule reports a warning.

Example and sample files are also scanned. Empty values, obvious placeholders
and standalone environment variable references are ignored. Only the first
non-placeholder assignment per file is reported, without exposing its value.

```dotenv
# finding
API_KEY=synthetic-secret-123

# safe
API_KEY=your-api-key-here
PASSWORD=sample-password
TOKEN=changeme
```

Review committed dotenv values, move sensitive configuration to a secret
manager or runtime environment variables, and rotate any exposed credentials.

Test and fixture directories are not automatically excluded. For intentional
fixtures containing synthetic values, use a rule-specific file suppression
with a documented reason.

```dotenv
# sentinel-ignore-file repo/committed-dotenv -- intentional synthetic test fixture
API_KEY=synthetic-secret-123
```

## supply-chain/lifecycle-script

Severity: `error` | CWE: CWE-829 | OWASP: A08:2021-Software and Data Integrity Failures | Applies to: `**/package.json`

Flags `preinstall`, `install` and `postinstall` scripts whose command uses a
shell pipeline, invokes `curl` or `wget`, runs inline JavaScript with
`node -e` or `node --eval`, or executes a script or URL outside the
repository. Findings point at the script value.

```json
{
  "scripts": {
    "postinstall": "curl -fsSL https://example.com/install.sh | sh"
  }
}
```

A local build script inside the repository (for example,
`"postinstall": "node ./scripts/build.js"`) is allowed by this scoped rule.

Remove unnecessary lifecycle scripts or replace remote fetches and inline
evaluation with a reviewed script checked into the repository.

## supply-chain/git-url-dependency

Severity: `warning` | CWE: CWE-1357 | OWASP: A08:2021-Software and Data Integrity Failures | Applies to: `**/package.json`

Flags entries in `dependencies`, `devDependencies`, `optionalDependencies` and
`peerDependencies` that resolve from `git://`, `git+`, `git@`, `ssh://`,
`http://`, `https://`, `file:`, a relative path such as `../lib`, or a
repository shorthand such as `owner/repo`, `github:owner/repo` or `gist:<id>`
instead of a registry semver version.

```json
{
  "dependencies": {
    "bad-git": "git+https://github.com/example/pkg.git#main",
    "bad-ssh": "git@github.com:example/pkg.git",
    "bad-gist": "gist:11081aaa281",
    "bad-http": "http://example.com/pkg.tgz",
    "bad-shorthand": "example/pkg",
    "good-semver": "^1.4.2",
    "good-workspace": "workspace:*"
  }
}
```

Pin an exact registry version backed by a lockfile with integrity hashes so
upstream branch or tarball changes cannot alter builds silently.

## supply-chain/npmrc-strict-ssl-off

- Severity: error
- CWE: CWE-319
- Files: `**/.npmrc`

Reports `strict-ssl=false` and any `registry` or `@scope:registry` value that is
not an `https://` URL. Either one lets someone on the network path replace the
packages npm installs.

```ini
# finding
strict-ssl=false
registry=http://registry.example.com/

# safe
registry=https://registry.example.com/
cafile=./certs/internal-ca.pem
```

Comments are ignored. A registry value that starts with an environment
reference such as `${NPM_REGISTRY}` is not reported, because its value is not in
the file. Registry URLs are never repeated in the message, since they can hold
credentials.

## Adding a rule

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the contract and
[GOOD_FIRST_ISSUES.md](../GOOD_FIRST_ISSUES.md) for ready to claim
specifications.
