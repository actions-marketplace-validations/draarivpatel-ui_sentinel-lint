/**
 * Adapter: MCP client and Claude Desktop manifests.
 *
 * The rules understand both documented shapes:
 *   { "mcpServers": { "name": { "command": ..., "args": [...], "env": {...} } } }
 *   { "servers":    { "name": { "command": ..., "args": [...], "env": {...} } } }
 */

import path from 'node:path';
import { defineRule } from '../rule-api.mjs';
import {
  arrayStrings,
  getMcpServers,
  isMcpConfigFile,
  safeEvidenceLabel,
  tryParseJson,
} from './helpers.mjs';
import { getMember, stringValue } from '../json-pos.mjs';
import { collectMcpCredentials } from './mcp-credentials.mjs';
import { buildMcpToxicGraph, canonicalRegistryPackageSpec, filesystemServerArgumentScope, packageNameOf } from './mcp-graph.mjs';

const DOCS = 'docs/rules.md#';

function serverName(server) {
  return safeEvidenceLabel(server.name, 48);
}


function isIPv4Address(value) {
  const parts = value.split('.');
  return parts.length === 4 && parts.every((part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

export function isLoopback(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host === '::1') return true;
  if (isIPv4Address(host)) return host.startsWith('127.') || host === '0.0.0.0';
  const mappedDot = /^::ffff:(\d+(?:\.\d+){3})$/.exec(host);
  if (mappedDot !== null) return isIPv4Address(mappedDot[1]) && mappedDot[1].startsWith('127.');
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):[0-9a-f]{1,4}$/.exec(host);
  if (mappedHex === null) return false;
  const upper = Number.parseInt(mappedHex[1], 16);
  return upper >= 0x7f00 && upper <= 0x7fff;
}

export function collectInsecureUrls(text) {
  const urls = [];
  const regex = /\bhttps?:\/\/[^\s"'`<>\\]+/gi;
  let match = regex.exec(text);
  while (match !== null) {
    urls.push(match[0]);
    match = regex.exec(text);
  }
  return urls;
}

// npm reads 07.07.03, v=1.2.3, 1.2.3-01 and 1.2.3beta as one version. It takes a longer text or a bigger number for a tag, which can move.
const REGISTRY_VERSION = /^[=v]*(\d+)\.(\d+)\.(\d+)(?:-?[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

function isExactRegistryVersion(version) {
  if (version.length > 256) return false;
  const match = REGISTRY_VERSION.exec(version);
  return match !== null && match.slice(1, 4).every((part) => Number.isSafeInteger(Number(part)));
}

// `${env:VERSION}`, `${input:version}`, `${VERSION:-latest}` and `$env:VERSION`: the colon is part of the variable, not
// of a URL or an alias.
// The default of a variable can hold another one, as in `${V:-${D}}`. Read once from left to right, however deep it is.
// An unclosed `${` runs to the end of the text: a shell or the MCP client leaves it unresolved, so it is not a fixed version.
function withoutVariables(text) {
  const out = [];
  const open = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '$' && text[i + 1] === '{') {
      open.push(out.length);
      out.push('${');
      i += 1;
    } else if (text[i] === '}' && open.length > 0) {
      out.length = open.pop();
      out.push('$VARIABLE');
    } else {
      out.push(text[i]);
    }
  }
  if (open.length > 0) {
    out.length = open[0];
    out.push('$VARIABLE');
  }
  return out.join('').replace(/\$env:\w+/gi, () => '$VARIABLE');
}

// npm reads owner/repo and github:owner/repo as git. The part after # names a commit, a branch or a tag,
// and can hold more parts behind ::, such as path:packages/server or semver:^1.
const GIT_PART = String.raw`[^\s#@:$/]+`;
const HOSTED_GIT_SHORTHAND_RE = new RegExp(
  String.raw`^(?<name>(?:github|gitlab|bitbucket|sourcehut):${GIT_PART}(?:/${GIT_PART})+|gist:(?:${GIT_PART}/)?${GIT_PART}|(?![.~])${GIT_PART}/${GIT_PART})(?:#(?<ref>\S*))?$`,
);
const FULL_COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

function hostedGitShorthand(spec) {
  const match = HOSTED_GIT_SHORTHAND_RE.exec(spec);
  if (match === null) return null;
  // npm decodes the part after # first, and refuses a second commit or path.
  let ref = match.groups.ref ?? '';
  try {
    ref = decodeURIComponent(ref);
  } catch {
    ref = '';
  }
  const parts = ref.split('::');
  const refs = parts.filter((part) => !part.includes(':') || part.startsWith('semver:'));
  const paths = parts.filter((part) => part.startsWith('path:'));
  return {
    pinned: refs.length === 1 && FULL_COMMIT_RE.test(refs[0]) && paths.length < 2,
    pin: `${match.groups.name}#<full-commit-hash>${paths.length === 1 ? `::${paths[0]}` : ''}`,
  };
}

// True when a variable decides which package npx runs, and not only the version of a fixed package.
function variablePicksPackage(spec) {
  const trimmed = withoutVariables(String(spec).trim());
  const registry = canonicalRegistryPackageSpec(trimmed);
  if (registry !== null) return registry.name.includes('$VARIABLE');
  // A spec that is not a registry package: the name is the text before the version.
  let name = trimmed;
  const at = trimmed.startsWith('@') ? trimmed.indexOf('@', 1) : trimmed.indexOf('@');
  if (at !== -1) name = trimmed.slice(0, at);
  return name.includes('$VARIABLE') || /\$(?:\{|env:)/i.test(name);
}

export function isPinnedPackageSpec(spec) {
  const trimmed = withoutVariables(String(spec).trim());
  if (trimmed.length === 0) return true;
  const hosted = hostedGitShorthand(trimmed);
  if (hosted !== null) return hosted.pinned;
  if (/^(?:https?:|git\+|file:|\.{1,2}\/|\/)/i.test(trimmed)) return true;

  const registry = canonicalRegistryPackageSpec(trimmed);
  if (registry !== null) {
    // The exact version of a package that a variable names does not say which package comes.
    if (registry.version === null || registry.name.includes('$VARIABLE')) return false;
    return isExactRegistryVersion(registry.version);
  }

  let version;
  if (trimmed.startsWith('@')) {
    const at = trimmed.indexOf('@', 1);
    if (at === -1) return false;
    version = trimmed.slice(at + 1);
  } else {
    const at = trimmed.indexOf('@');
    if (at === -1) return false;
    version = trimmed.slice(at + 1);
  }

  if (version.length === 0) return false;
  return !/^(?:latest|next|beta|canary|nightly|\*)$/i.test(version);
}

/** The long options of npm that take no value, with their other names. npx takes the word behind any other one as its value. */
const NPX_BOOLEAN_OPTIONS = new Set([
  'all', 'allow-same-version', 'allow-scripts-pending', 'allow-scripts-pin', 'allow-unused-patches',
  'always-spawn', 'audit', 'bin-links', 'browser', 'bypass-2fa', 'color', 'commit-hooks',
  'dangerously-allow-all-scripts', 'desc', 'description', 'dev', 'diff-ignore-all-space', 'diff-name-only',
  'diff-no-prefix', 'diff-text', 'dry-run', 'engine-strict', 'expect-results', 'force', 'foreground-scripts',
  'format-package-lock', 'fund', 'git-tag-version', 'global', 'global-style', 'help', 'if-present',
  'ignore-existing', 'ignore-extension', 'ignore-patch-failures', 'ignore-scripts', 'include-attestations',
  'include-staged', 'include-workspace-root', 'init-private', 'install-links', 'iwr', 'json', 'keep-edit-dir',
  'legacy-bundling', 'legacy-peer-deps', 'link', 'local', 'long', 'no', 'offline',
  'omit-lockfile-registry-resolved', 'optional', 'package-lock', 'package-lock-only', 'packages-all',
  'parseable', 'porcelain', 'prefer-dedupe', 'prefer-offline', 'prefer-online', 'production', 'progress',
  'provenance', 'quiet', 'read-only', 'readonly', 'rebuild-bundle', 'save', 'save-bundle', 'save-dev',
  'save-exact', 'save-optional', 'save-peer', 'save-prod', 'shell-auto-fallback', 'sign-git-commit',
  'sign-git-tag', 'silent', 'strict-allow-scripts', 'strict-npmrc', 'strict-peer-deps', 'strict-ssl', 'timing',
  'unicode', 'update-notifier', 'usage', 'verbose', 'version', 'versions', 'workspaces', 'workspaces-update',
  'ws', 'yes',
]);

function npxOptionTakesValue(option) {
  if (!option.startsWith('--')) return /^-[wC]$/.test(option);
  return !option.startsWith('--no-') && !NPX_BOOLEAN_OPTIONS.has(option.slice(2));
}

export function findNpxPackage(args) {
  const found = (arg) => (arg === undefined || arg.value === null ? null : arg);
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg.value === null) continue;
    const value = arg.value;
    if (value === '--') return found(args[index + 1]);
    if (value === '-p' || value === '--package') return found(args[index + 1]);
    if (value.startsWith('--package=')) return { ...arg, value: value.slice('--package='.length) };
    if (value === '-c' || value === '--call' || value.startsWith('--call=')) return null;
    if (value.startsWith('-')) {
      if (!value.includes('=') && npxOptionTakesValue(value)) index += 1;
      continue;
    }
    return found(arg);
  }
  return null;
}

function credentialMessage({ place, name, tokenKind, field }) {
  const label = safeEvidenceLabel(name, 64);
  switch (place) {
    case 'env':
      return `sets env.${label} to a literal value${tokenKind === null ? '' : ` that matches a ${tokenKind} pattern`}. Use a secret reference instead.`;
    case 'header':
      return `sends header "${label}" with a literal credential. Load it from the environment at runtime.`;
    case 'query':
      return `embeds a credential in query parameter "${label}" of its ${field}. Query strings end up in logs and shell history.`;
    case 'userinfo':
      return `embeds a credential in its ${field}. URLs end up in logs and shell history.`;
    case 'command':
      return `has a ${tokenKind} shaped value in its command. Move it to an environment variable.`;
    default:
      return tokenKind === null
        ? `passes a literal credential in argument ${name}. Move it to an environment variable.`
        : `passes a ${tokenKind} shaped value in argument ${name}. Move it to an environment variable.`;
  }
}

const plaintextSecret = defineRule({
  id: 'mcp/plaintext-secret',
  title: 'MCP configuration stores a credential as a literal value',
  category: 'mcp',
  severity: 'critical',
  cwe: 'CWE-798',
  docsUrl: DOCS + 'mcpplaintext-secret',
  rationale:
    'MCP manifests are commonly committed and shared. Literal API keys, tokens and passwords in env, headers or URLs leak to everyone with repository read access and to anyone who copies the config.',
  fix: 'Replace the literal with an environment variable reference or a secret manager lookup, and rotate any credential that was committed.',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const findings = [];
    for (const server of getMcpServers(parsed.root)) {
      for (const credential of collectMcpCredentials(server)) {
        findings.push({
          line: credential.node.line,
          column: credential.node.column,
          message: `MCP server "${serverName(server)}" ${credentialMessage(credential)}`,
        });
      }
    }

    return dedupe(findings);
  },
});

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((finding) => {
    const key = `${finding.line}|${finding.column}|${finding.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

const unpinnedNpx = defineRule({
  id: 'mcp/unpinned-npx-package',
  title: 'MCP server launches an unpinned npx package',
  category: 'mcp',
  severity: 'warning',
  cwe: 'CWE-1357',
  docsUrl: DOCS + 'mcpunpinned-npx-package',
  rationale:
    'npx without an exact registry version or full commit resolves a moving release or git ref on every launch. Compromised or hijacked upstream code executes with the privileges of the MCP client and can read every tool input.',
  fix: 'Pin an exact registry version, for example "server-package@1.4.2", or a full commit hash after # for hosted git shorthand, and update it deliberately.',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const findings = [];
    for (const server of getMcpServers(parsed.root)) {
      const commandEntry = getMember(server.node, 'command');
      const command = commandEntry === null ? null : stringValue(commandEntry.value);
      if (command === null) continue;
      const base = path.basename(command.replace(/\\/g, '/')).toLowerCase();
      if (base !== 'npx' && base !== 'npx.cmd') continue;

      const argsEntry = getMember(server.node, 'args');
      const args = arrayStrings(argsEntry === null ? null : argsEntry.value);
      const pkg = findNpxPackage(args);
      if (pkg === null || isPinnedPackageSpec(pkg.value)) continue;
      // An npm alias such as "alias@npm:real@^1" installs the real package, so
      // the advice names it rather than the alias. Variables are blanked first
      // so that a default holding / or @ cannot hide the alias target.
      const spec = withoutVariables(String(pkg.value).trim());
      const registry = canonicalRegistryPackageSpec(spec);
      const hosted = hostedGitShorthand(spec);
      const pinName = registry === null ? packageNameOf(pkg.value) : registry.name;

      findings.push({
        line: pkg.node.line,
        column: pkg.node.column,
        message: variablePicksPackage(pkg.value)
          ? `MCP server "${serverName(server)}" runs npx with "${pkg.value}", where a variable picks the package. Its value can bring in unreviewed code; write the package name and an exact version.`
          : hosted !== null
            ? `MCP server "${serverName(server)}" runs npx with "${pkg.value}" and no full commit hash. A branch, a tag or a version range can lead to another commit later, and that code runs unreviewed; pin "${hosted.pin}".`
            : `MCP server "${serverName(server)}" runs npx with "${pkg.value}" and no exact version. A new upstream release can execute unreviewed code; pin "${pinName}@<version>".`,
      });
    }
    return findings;
  },
});

const shellMetacharacters = defineRule({
  id: 'mcp/shell-metacharacter-arg',
  title: 'MCP server argument contains shell metacharacters',
  category: 'mcp',
  severity: 'error',
  cwe: 'CWE-78',
  docsUrl: DOCS + 'mcpshell-metacharacter-arg',
  rationale:
    'An MCP server that forwards manifest arguments into a shell can be turned into command execution. Arguments containing separators, pipes, substitutions or newlines are a strong signal that a shell will interpret data as code.',
  fix: 'Pass literal arguments as an array without shell interpretation, or reject arguments that contain shell metacharacters.',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const findings = [];
    for (const server of getMcpServers(parsed.root)) {
      const commandEntry = getMember(server.node, 'command');
      const command = commandEntry === null ? null : stringValue(commandEntry.value);
      if (command !== null) {
        const labels = metacharacterLabels(command);
        if (labels.length > 0) {
          findings.push({
            line: commandEntry.value.line,
            column: commandEntry.value.column,
            message: `MCP server "${serverName(server)}" command contains ${labels.join(', ')}; command strings must not be assembled from manifest data.`,
          });
        }
      }

      const argsEntry = getMember(server.node, 'args');
      for (const arg of arrayStrings(argsEntry === null ? null : argsEntry.value)) {
        if (arg.value === null) continue;
        const labels = metacharacterLabels(arg.value);
        if (labels.length === 0) continue;
        findings.push({
          line: arg.node.line,
          column: arg.node.column,
          message: `MCP server "${serverName(server)}" argument ${arg.index + 1} contains ${labels.join(', ')}. A shell would interpret that data as syntax.`,
        });
      }
    }
    return findings;
  },
});

export function metacharacterLabels(value) {
  const labels = [];
  if (/;/.test(value)) labels.push('";"');
  if (/&&/.test(value)) labels.push('"&&"');
  if (/\|\|/.test(value)) labels.push('"||"');
  if (/\|/.test(value) && !/\|\|/.test(value)) labels.push('"|"');
  if (/`/.test(value)) labels.push('backtick substitution');
  if (/\$\(/.test(value)) labels.push('"$(" substitution');
  if (/[\r\n]/.test(value)) labels.push('a newline');
  return labels;
}

const broadFilesystemRoot = defineRule({
  id: 'mcp/broad-filesystem-root',
  title: 'MCP filesystem server is scoped to an entire filesystem root',
  category: 'mcp',
  severity: 'error',
  cwe: 'CWE-732',
  docsUrl: DOCS + 'mcpbroad-filesystem-root',
  rationale:
    'A filesystem MCP server rooted at / or ~ can read and often write every file the client user can reach, including SSH keys, browser profiles and other repositories.',
  fix: 'Scope the server to one project directory, for example "./workspace" or "~/code/my-app".',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const findings = [];
    for (const server of getMcpServers(parsed.root)) {
      const scope = filesystemServerArgumentScope(server, { positionalFallback: true });
      if (scope === null) continue;
      for (const arg of scope.args) {
        if (arg.value === null || !isBroadRootArgument(arg.value)) continue;
        findings.push({
          line: arg.node.line,
          column: arg.node.column,
          message: `MCP server "${serverName(server)}" is given the broad root "${safeEvidenceLabel(arg.value, 24)}". Restrict it to a project subdirectory.`,
        });
      }
    }
    return findings;
  },
});

const BROAD_ROOT = /^(?:\/|\/\*{1,2}|~[\\/]?\*{0,2}|[A-Za-z]:[\\/]?\*?|[\\/]{2,})$/;

export function isBroadRootArgument(value) {
  const trimmed = value.trim();
  if (BROAD_ROOT.test(trimmed)) return true;
  const equals = trimmed.indexOf('=');
  if (equals > 0) return BROAD_ROOT.test(trimmed.slice(equals + 1).trim());
  return false;
}

const insecureRemoteUrl = defineRule({
  id: 'mcp/insecure-remote-url',
  title: 'MCP server connects over plaintext HTTP',
  category: 'mcp',
  severity: 'error',
  cwe: 'CWE-319',
  docsUrl: DOCS + 'mcpinsecure-remote-url',
  rationale:
    'Plain HTTP exposes MCP tool calls, tool results and authorization headers to any network observer. Remote MCP endpoints should use TLS.',
  fix: 'Use an https:// endpoint, or a local stdio server or Unix socket for local development.',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const findings = [];
    for (const server of getMcpServers(parsed.root)) {
      const candidates = [];
      for (const field of ['url', 'httpUrl', 'serverUrl']) {
        const entry = getMember(server.node, field);
        const value = entry === null ? null : stringValue(entry.value);
        if (value !== null && /^http:\/\//i.test(value)) {
          candidates.push({ line: entry.value.line, column: entry.value.column, value });
        }
      }

      const argsEntry = getMember(server.node, 'args');
      for (const arg of arrayStrings(argsEntry === null ? null : argsEntry.value)) {
        if (arg.value === null) continue;
        for (const url of collectInsecureUrls(arg.value)) {
          // The collector also returns https URLs so the same argument can
          // be reported once; only plaintext HTTP is unsafe here.
          if (!/^http:\/\//i.test(url)) continue;
          candidates.push({ line: arg.node.line, column: arg.node.column, value: url });
        }
      }

      const seen = new Set();
      for (const candidate of candidates) {
        let parsedUrl;
        try {
          parsedUrl = new URL(candidate.value);
        } catch {
          continue;
        }
        if (isLoopback(parsedUrl.hostname)) continue;
        const key = `${candidate.line}:${candidate.column}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          line: candidate.line,
          column: candidate.column,
          message: `MCP server "${serverName(server)}" uses a non-TLS endpoint (${parsedUrl.protocol}//${parsedUrl.host}). Traffic and credentials can be read or modified in transit.`,
        });
      }
    }
    return findings;
  },
});

const crossServerToxicFlow = defineRule({
  id: 'mcp/cross-server-toxic-flow',
  title: 'External content MCP server shares a client with an unmitigated privileged server',
  category: 'mcp',
  severity: 'error',
  cwe: 'CWE-668',
  owasp: ['LLM01:2023 Prompt Injection', 'A05:2021-Security Misconfiguration'],
  docsUrl: DOCS + 'mcpcross-server-toxic-flow',
  rationale:
    'A fetch, browser or search server can ingest attacker controlled text. When the same MCP client also exposes write-capable filesystem, shell or git tools without read-only or sandbox mitigation, prompt content can cross from untrusted input into a privileged tool boundary.',
  fix: 'Isolate external content servers from privileged servers, or make privileged filesystem and git servers read-only and shell servers sandboxed before using them together.',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];
    const graph = buildMcpToxicGraph(parsed.root);
    for (const diagnostic of graph.diagnostics ?? []) ctx.diagnostic?.(diagnostic.code, diagnostic.message);
    return graph.groups.map((group) => {
      const sinkNames = group.sinks.map((sink) => `"${serverName(sink.server)}"`).join(', ');
      const sinkConfidence = [...new Set(group.sinks.map((sink) => sink.confidence ?? sink.evidence.confidence ?? 'label'))].join(', ');
      const related = [
        {
          file: ctx.path,
          line: group.sourceEvidence.line,
          column: group.sourceEvidence.column,
          message: `external content source server "${serverName(group.source)}" evidence (${group.sourceConfidence} confidence inference)`,
          kind: 'mcp/external-source',
        },
      ];
      for (const sink of group.sinks) {
        related.push({
          file: ctx.path,
          line: sink.evidence.line,
          column: sink.evidence.column,
          message: `unmitigated privileged server "${serverName(sink.server)}" evidence (${sink.confidence ?? sink.evidence.confidence ?? 'label'} confidence inference)`,
          kind: 'mcp/privileged-sink',
        });
      }
      return {
        line: group.source.line,
        column: group.source.column,
        message: `MCP server "${serverName(group.source)}" can ingest untrusted external content and shares this client configuration with privileged server(s) ${sinkNames} that have no verified server-enforced mitigation (source inference ${group.sourceConfidence}; sink inference ${sinkConfidence})${group.omittedSinks > 0 ? `; ${group.omittedSinks} additional sink evidence entries omitted after caps` : ''}. Isolate the privileged tools or verify enforced read-only or sandbox settings before using them with external content.`,
        related,
      };
    });
  },
});

const SHELL_WRAPPERS = new Set([
  'sh',
  'bash',
  'zsh',
  'cmd',
  'cmd.exe',
  'cmd.cmd',
  'powershell',
  'powershell.exe',
  'pwsh',
  'pwsh.exe',
]);

const shellCommandWrapper = defineRule({
  id: 'mcp/shell-command-wrapper',
  title: 'MCP server launches a shell instead of a direct program',
  category: 'mcp',
  severity: 'error',
  cwe: 'CWE-78',
  docsUrl: DOCS + 'mcpshell-command-wrapper',
  rationale:
    'Launching an MCP server through a shell (such as sh, bash, zsh, cmd, powershell or pwsh) forces the shell to interpret arguments and environment values. A direct program invocation avoids an unnecessary command interpreter boundary.',
  fix: 'Set "command" to the actual executable or interpreter (for example "node" or "python3") and pass its script and flags in "args".',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const findings = [];
    for (const server of getMcpServers(parsed.root)) {
      const commandEntry = getMember(server.node, 'command');
      const command = commandEntry === null ? null : stringValue(commandEntry.value);
      if (command === null) continue;
      const base = path.basename(command.replace(/\\/g, '/')).toLowerCase();
      if (!SHELL_WRAPPERS.has(base)) continue;

      findings.push({
        line: commandEntry.value.line,
        column: commandEntry.value.column,
        message: `MCP server "${serverName(server)}" launches shell "${safeEvidenceLabel(command, 48)}". Start the target program directly instead of wrapping it in a shell.`,
      });
    }
    return findings;
  },
});

const invalidConfig = defineRule({
  id: 'mcp/invalid-config',
  title: 'MCP configuration is not valid JSON',
  category: 'mcp',
  severity: 'warning',
  docsUrl: DOCS + 'mcpinvalid-config',
  rationale:
    'A manifest that cannot be parsed may be silently ignored by the MCP client, or parsed differently by the client and the scanner, which hides every other finding for that file.',
  fix: 'Fix the reported syntax error and re-run the scanner. JSONC comments and trailing commas are accepted.',
  match: isMcpConfigFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (parsed.ok) return [];
    if (parsed.error.limit === true) {
      ctx.diagnostic?.('json-depth-limit', `${ctx.path}: ${parsed.error.message}; the MCP rules did not check this file`);
      // The reader stopped at its nesting limit, which is not a syntax error.
      return [
        {
          line: parsed.error.line ?? 1,
          column: parsed.error.column ?? 1,
          message: `MCP configuration is nested too deep to check: ${parsed.error.message}.`,
        },
      ];
    }
    return [
      {
        line: parsed.error.line ?? 1,
        column: parsed.error.column ?? 1,
        message: `MCP configuration is not valid JSON: ${parsed.error.message}.`,
      },
    ];
  },
});

export const mcpRules = Object.freeze([
  plaintextSecret,
  unpinnedNpx,
  shellMetacharacters,
  shellCommandWrapper,
  broadFilesystemRoot,
  insecureRemoteUrl,
  crossServerToxicFlow,
  invalidConfig,
]);
