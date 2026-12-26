/**
 * Same-manifest MCP capability graph. Pure offline analysis only: server
 * identity comes from declared names, launchers, package specifiers, remote
 * URL paths and explicit tool names, never from executing or resolving them.
 */

import path from 'node:path';
import { getEntries, getMember, stringValue } from '../json-pos.mjs';
import { arrayStrings, getMcpServers } from './helpers.mjs';

export const SOURCE_TOKENS = Object.freeze(new Set([
  'fetch', 'browser', 'playwright', 'puppeteer', 'selenium', 'search', 'websearch', 'brave', 'tavily', 'exa',
  'crawl', 'crawler', 'scrape', 'scraper', 'firecrawl', 'browserbase', 'internet', 'web',
]));
export const FILESYSTEM_TOKENS = Object.freeze(new Set(['filesystem', 'files', 'file', 'fs']));
export const SHELL_TOKENS = Object.freeze(new Set([
  'shell', 'terminal', 'exec', 'execute', 'command', 'process', 'bash', 'zsh', 'powershell', 'pwsh', 'cmd',
]));
export const GIT_TOKENS = Object.freeze(new Set(['git', 'github', 'gitlab']));

export const MAX_TOXIC_SINKS_PER_RESULT = 8;
export const MAX_TOXIC_SINK_EVIDENCE_PER_MANIFEST = 64;

const GENERIC_RUNTIMES = new Set(['node', 'python', 'python3', 'uv', 'uvx', 'npx', 'npx.cmd', 'npm', 'pipx', 'docker', 'podman']);
const TRUTHY = new Set(['true', '1', 'yes', 'on']);
const FALSY = new Set(['false', '0', 'no', 'off']);
const KNOWN_FILESYSTEM_PACKAGES = new Set([
  '@modelcontextprotocol/server-filesystem',
  'server-filesystem',
  'mcp-server-filesystem',
]);
const KNOWN_GIT_READ_ONLY_PACKAGES = new Set(['git-mcp-server']);
const KNOWN_SANDBOX_SHELL_PACKAGES = new Set(['@edorosh/shell-mcp']);
const KNOWN_SANDBOX_ENV_PACKAGES = new Set(['shell-mcp']);
const KNOWN_IMAGE_FILESYSTEM = new Set(['mcp-server-filesystem']);
const KNOWN_IMAGE_GIT_READ_ONLY = new Set(['git-mcp-server']);
const VERIFIED_PACKAGE_EXECUTABLES = new Map([
  ['@modelcontextprotocol/server-filesystem', new Set(['mcp-server-filesystem'])],
  ['server-filesystem', new Set(['server-filesystem'])],
  ['mcp-server-filesystem', new Set(['mcp-server-filesystem'])],
  ['git-mcp-server', new Set(['git-mcp-server'])],
  ['shell-mcp', new Set(['shell-mcp'])],
  ['@edorosh/shell-mcp', new Set(['shell-mcp'])],
]);
const VERIFIED_IMAGE_EXECUTABLES = new Map([
  ['modelcontextprotocol/server-filesystem', new Set(['mcp-server-filesystem'])],
  ['mcp-server-filesystem', new Set(['mcp-server-filesystem'])],
  ['git-mcp-server', new Set(['git-mcp-server'])],
]);

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function packageNameOf(spec) {
  const value = String(spec ?? '');
  if (value.startsWith('@')) {
    const slash = value.indexOf('/');
    const at = value.indexOf('@', 1);
    if (at === -1) return value;
    return at > slash ? value.slice(0, at) : value;
  }
  const at = value.indexOf('@');
  return at === -1 ? value : value.slice(0, at);
}

function validRegistryPackageName(name) {
  if (typeof name !== 'string' || name.length === 0 || /\s/.test(name)) return false;
  if (name.startsWith('@')) return /^@[^/@\s]+\/[^/@\s]+$/.test(name);
  return !name.includes('/') && !name.includes('@');
}

function packageSpecParts(spec) {
  const value = String(spec ?? '');
  if (value.startsWith('@')) {
    const slash = value.indexOf('/');
    if (slash === -1) return null;
    const at = value.indexOf('@', slash + 1);
    return {
      name: at === -1 ? value : value.slice(0, at),
      version: at === -1 ? null : value.slice(at + 1),
    };
  }
  const at = value.indexOf('@');
  return {
    name: at === -1 ? value : value.slice(0, at),
    version: at === -1 ? null : value.slice(at + 1),
  };
}

function npmAliasTarget(spec) {
  const value = String(spec ?? '');
  const marker = value.toLowerCase().indexOf('@npm:');
  if (marker <= 0) return null;
  const alias = value.slice(0, marker);
  const target = value.slice(marker + '@npm:'.length);
  const aliasParts = packageSpecParts(alias);
  if (target.length === 0 || aliasParts === null || aliasParts.version !== null || !validRegistryPackageName(aliasParts.name)) return null;
  return { alias: aliasParts.name, target };
}

function canonicalRegistryPackageSpec(spec, depth = 0) {
  const value = String(spec ?? '').trim();
  if (value.length === 0 || depth > 2) return null;
  const alias = npmAliasTarget(value);
  if (alias !== null) return canonicalRegistryPackageSpec(alias.target, depth + 1);
  if (/^(?:[A-Za-z][A-Za-z0-9+.-]*:|[./~])/.test(value) || value.includes('://')) return null;
  const parts = packageSpecParts(value);
  if (parts === null || !validRegistryPackageName(parts.name)) return null;
  if (parts.version !== null && (parts.version.length === 0 || /[:/\\]/.test(parts.version))) return null;
  return parts;
}

function mitigationPackageName(spec) {
  const canonical = canonicalRegistryPackageSpec(spec);
  return canonical === null ? null : canonical.name.toLowerCase();
}

function argValue(arg) {
  return arg !== undefined && arg !== null && typeof arg.value === 'string' ? arg.value : null;
}

function stripUvxPackage(spec) {
  let value = String(spec);
  const extras = value.indexOf('[');
  if (extras !== -1) value = value.slice(0, extras);
  const equals = value.indexOf('==');
  if (equals !== -1) return value.slice(0, equals);
  return packageNameOf(value);
}

function positionalArgs(args) {
  return args.filter((arg) => arg.value !== null && !arg.value.startsWith('-'));
}

const DOCKER_VALUE_OPTIONS = new Set([
  '--add-host', '--annotation', '--attach', '-a', '--blkio-weight', '--blkio-weight-device', '--cap-add', '--cap-drop',
  '--cgroup-parent', '--cgroupns', '--cidfile', '--cpu-count', '--cpu-percent', '--cpu-period', '--cpu-quota',
  '--cpu-rt-period', '--cpu-rt-runtime', '--cpu-shares', '-c', '--cpus', '--cpuset-cpus', '--cpuset-mems',
  '--detach-keys', '--device', '--device-cgroup-rule', '--device-read-bps', '--device-read-iops', '--device-write-bps',
  '--device-write-iops', '--dns', '--dns-option', '--dns-search', '--domainname', '--entrypoint', '--env', '-e',
  '--env-file', '--expose', '--gpus', '--group-add', '--health-cmd', '--health-interval', '--health-retries',
  '--health-start-interval', '--health-start-period', '--health-timeout', '--hostname', '-h', '--io-maxbandwidth',
  '--io-maxiops', '--ip', '--ip6', '--ipc', '--isolation', '--kernel-memory', '--label', '-l', '--label-file', '--link',
  '--link-local-ip', '--log-driver', '--log-opt', '--mac-address', '--memory', '-m', '--memory-reservation',
  '--memory-swap', '--memory-swappiness', '--mount', '--name', '--network', '--network-alias', '--oom-score-adj',
  '--pid', '--pids-limit', '--platform', '--publish', '-p', '--pull', '--restart', '--runtime', '--security-opt',
  '--shm-size', '--stop-signal', '--stop-timeout', '--storage-opt', '--sysctl', '--tmpfs', '--ulimit', '--umask',
  '--user', '-u', '--userns', '--uts', '--volume', '-v', '--volume-driver', '--volumes-from', '--workdir', '-w',
]);
const DOCKER_BOOLEAN_OPTIONS = new Set([
  '--detach', '-d', '--help', '--init', '--interactive', '-i', '--no-healthcheck', '--oom-kill-disable', '--privileged',
  '--publish-all', '-P', '--quiet', '-q', '--read-only', '--rm', '--sig-proxy', '--tty', '-t', '--use-api-socket',
]);
const DOCKER_SHORT_VALUE_OPTIONS = new Set(['a', 'c', 'e', 'h', 'l', 'm', 'p', 'u', 'v', 'w']);
const DOCKER_SHORT_BOOLEAN_OPTIONS = new Set(['d', 'i', 'P', 'q', 't']);
const MAX_DOCKER_PARSE_STATES = 32;
const MAX_DOCKER_TRANSITIONS = 4096;

function executableBasename(value) {
  return path.basename(String(value ?? '').replace(/\\/g, '/')).toLowerCase();
}

function executableIdentity(value) {
  return String(value ?? '').replace(/\\/g, '/');
}

function verifiedExecutable(executables, value) {
  return executables?.has(executableIdentity(value)) === true;
}

function dockerRepositoryName(value) {
  let name = String(value ?? '').split('@')[0];
  const lastSlash = name.lastIndexOf('/');
  const tag = name.indexOf(':', lastSlash + 1);
  if (tag !== -1) name = name.slice(0, tag);
  return name.toLowerCase();
}

function decodeDockerShortCluster(value) {
  const initial = { position: 1, consumesNext: false, envRecords: [], envNextUnverified: null, closed: false };
  let outcomes = [initial];
  let active = true;
  while (active) {
    active = false;
    const nextOutcomes = [];
    for (const outcome of outcomes) {
      if (outcome.closed) {
        nextOutcomes.push(outcome);
        continue;
      }
      if (outcome.position >= value.length) {
        nextOutcomes.push({ ...outcome, closed: true });
        continue;
      }
      active = true;
      const char = value[outcome.position];
      const restWithEquals = value.slice(outcome.position + 1);
      if (DOCKER_SHORT_BOOLEAN_OPTIONS.has(char)) {
        if (restWithEquals.startsWith('=')) nextOutcomes.push({ ...outcome, closed: true });
        else nextOutcomes.push({ ...outcome, position: outcome.position + 1 });
        continue;
      }
      if (DOCKER_SHORT_VALUE_OPTIONS.has(char)) {
        const equals = restWithEquals.startsWith('=');
        const rest = equals ? restWithEquals.slice(1) : restWithEquals;
        const unverified = outcome.position !== 1 || equals;
        if (rest.length > 0) {
          const envRecords = char === 'e' ? [...outcome.envRecords, { value: rest, unverified }] : outcome.envRecords;
          nextOutcomes.push({ ...outcome, envRecords, closed: true });
        } else {
          nextOutcomes.push({
            ...outcome,
            consumesNext: true,
            envNextUnverified: char === 'e' ? unverified : null,
            closed: true,
          });
        }
        continue;
      }
      if (outcomes.length * 2 > 16) {
        nextOutcomes.push({ ...outcome, closed: true, uncertain: true, incomplete: true });
        continue;
      }
      const rest = restWithEquals.startsWith('=') ? restWithEquals.slice(1) : restWithEquals;
      nextOutcomes.push({
        ...outcome,
        consumesNext: rest.length === 0,
        closed: true,
      });
      nextOutcomes.push({ ...outcome, position: outcome.position + 1 });
    }
    const droppedOutcomes = nextOutcomes.length > 16;
    outcomes = nextOutcomes.slice(0, 16);
    if (droppedOutcomes) {
      outcomes = outcomes.map((outcome) => ({ ...outcome, incomplete: true }));
    }
  }
  return outcomes;
}

function dockerLongOptionAction(value) {
  const equals = value.indexOf('=');
  const name = equals === -1 ? value : value.slice(0, equals);
  if (name === '--entrypoint') return { kind: 'entrypoint', attached: equals !== -1 };
  if (DOCKER_VALUE_OPTIONS.has(name)) return { kind: 'value', attached: equals !== -1, name };
  if (DOCKER_BOOLEAN_OPTIONS.has(name)) return { kind: 'boolean', attached: equals !== -1 };
  return { kind: 'unknown', attached: equals !== -1 };
}

function recordDockerEnvForwarding(forwarded, value, node, unverified = false) {
  const match = /^([A-Za-z_][A-Za-z0-9_]*)(?:=([\s\S]*))?$/.exec(value ?? '');
  if (match === null) return forwarded;
  return { key: match[1], value: match[2] ?? null, node, unverified, next: forwarded };
}

function dockerEnvListToMap(list) {
  const forwarded = new Map();
  for (let current = list; current !== null && current !== undefined; current = current.next) {
    if (forwarded.has(current.key)) continue;
    forwarded.set(current.key, { value: current.value, node: current.node, unverified: current.unverified === true });
  }
  return forwarded;
}

function dockerEnvSignature(forwarded) {
  return [...(forwarded ?? new Map()).entries()]
    .map(([key, entry]) => JSON.stringify([key, entry.value, entry.unverified === true]))
    .sort(compareText)
    .join('\u0001');
}

function parseDockerRunStates(args) {
  const states = [];
  const queue = [{ index: 1, entrypoint: null, env: null, envIncomplete: false, ambiguous: false }];
  const envIds = new Map([[null, 0]]);
  let nextEnvId = 1;
  let transitions = 0;
  let truncated = false;
  const seen = new Set();

  function envId(list) {
    if (!envIds.has(list)) envIds.set(list, nextEnvId++);
    return envIds.get(list);
  }

  function finishState(state, imageIndex, invalid = false) {
    if (states.length >= MAX_DOCKER_PARSE_STATES) {
      truncated = true;
      return;
    }
    states.push({ imageIndex, entrypoint: state.entrypoint, env: state.env, envIncomplete: state.envIncomplete, ambiguous: state.ambiguous, invalid });
  }

  function pushState(state) {
    if (queue.length + states.length >= MAX_DOCKER_PARSE_STATES) {
      truncated = true;
      return;
    }
    const key = [state.index, state.entrypoint?.value ?? '', envId(state.env), state.envIncomplete, state.ambiguous].join('\u0000');
    if (seen.has(key)) return;
    seen.add(key);
    queue.push(state);
  }

  while (queue.length > 0) {
    if (transitions >= MAX_DOCKER_TRANSITIONS) {
      truncated = true;
      break;
    }
    transitions += 1;
    const state = queue.shift();
    const index = state.index;
    if (index >= args.length) {
      finishState(state, -1, true);
      continue;
    }
    const value = argValue(args[index]);
    if (value === null) {
      pushState({ ...state, index: index + 1 });
      continue;
    }
    if (value === '--') {
      finishState(state, index + 1);
      continue;
    }
    if (value === '-' || !value.startsWith('-')) {
      finishState(state, index);
      continue;
    }

    if (value.startsWith('--')) {
      const action = dockerLongOptionAction(value);
      const branch = (consumesNext, mutate = null) => {
        if (consumesNext && index + 1 >= args.length) {
          finishState({ ...state, ambiguous: true }, -1, true);
          return;
        }
        const next = {
          ...state,
          index: index + (consumesNext ? 2 : 1),
          ambiguous: state.ambiguous || action.kind === 'unknown',
        };
        if (mutate !== null) mutate(next);
        pushState(next);
      };
      if (action.kind === 'entrypoint') {
        if (action.attached) {
          pushState({ ...state, index: index + 1, entrypoint: { value: value.slice('--entrypoint='.length), node: args[index].node ?? args[index] } });
        } else if (index + 1 >= args.length) finishState({ ...state, ambiguous: true }, -1, true);
        else pushState({ ...state, index: index + 2, entrypoint: { value: argValue(args[index + 1]), node: args[index + 1].node ?? args[index + 1] } });
        continue;
      }
      if (action.kind === 'value') {
        const attachedValue = action.attached ? value.slice(value.indexOf('=') + 1) : null;
        branch(!action.attached, (next) => {
          if (action.name === '--env') {
            const payload = action.attached ? attachedValue : argValue(args[index + 1]);
            const node = action.attached ? (args[index].node ?? args[index]) : (args[index + 1].node ?? args[index + 1]);
            next.env = recordDockerEnvForwarding(next.env, payload, node);
          } else if (action.name === '--env-file') next.envIncomplete = true;
        });
        continue;
      }
      if (action.kind === 'boolean') {
        pushState({ ...state, index: index + 1 });
        continue;
      }
      if (action.attached) {
        pushState({ ...state, index: index + 1, ambiguous: true });
        continue;
      }
      pushState({ ...state, index: index + 2, ambiguous: true });
      pushState({ ...state, index: index + 1, ambiguous: true });
      continue;
    }

    for (const outcome of decodeDockerShortCluster(value)) {
      if (outcome.incomplete === true) truncated = true;
      if (outcome.consumesNext && index + 1 >= args.length) {
        finishState({ ...state, ambiguous: true }, -1, true);
        continue;
      }
      const next = {
        ...state,
        index: index + (outcome.consumesNext ? 2 : 1),
        ambiguous: state.ambiguous || outcome.uncertain === true,
      };
      for (const record of outcome.envRecords) next.env = recordDockerEnvForwarding(next.env, record.value, args[index].node ?? args[index], record.unverified);
      if (outcome.envNextUnverified !== null) {
        next.env = recordDockerEnvForwarding(next.env, argValue(args[index + 1]), args[index + 1].node ?? args[index + 1], outcome.envNextUnverified);
      }
      pushState(next);
    }
  }
  if (queue.length > 0) truncated = true;
  return { states, truncated, transitions };
}

function finalizeDockerRunState(state, args) {
  if (state.invalid === true || state.imageIndex < 0 || state.imageIndex >= args.length) return null;
  const imageValue = argValue(args[state.imageIndex]);
  if (imageValue === null) return null;
  const imageNode = args[state.imageIndex].node ?? args[state.imageIndex];
  const imageName = dockerRepositoryName(imageValue);
  const envForwardings = dockerEnvListToMap(state.env);
  const image = {
    name: imageName,
    node: imageNode,
    index: state.imageIndex,
    imageName,
    imageIndex: state.imageIndex,
    ambiguous: state.ambiguous,
    envForwardings,
    envIncomplete: state.envIncomplete === true,
  };
  if (state.entrypoint === null) {
    return {
      ...image,
      packageSpec: imageName,
      packageSpecNode: imageNode,
      packageExecutableVerified: VERIFIED_IMAGE_EXECUTABLES.has(imageName),
      serverArgsIndex: state.imageIndex + 1,
      serverArgs: args.slice(state.imageIndex + 1),
    };
  }

  let program = state.entrypoint.value;
  let programNode = state.entrypoint.node;
  let serverArgsIndex = state.imageIndex + 1;
  if (state.entrypoint.value === '') {
    const postImage = args[state.imageIndex + 1];
    if (postImage !== undefined && argValue(postImage) !== null) {
      program = argValue(postImage);
      programNode = postImage.node ?? postImage;
      serverArgsIndex = state.imageIndex + 2;
    }
  }
  const executable = executableBasename(program);
  const verified = verifiedExecutable(VERIFIED_IMAGE_EXECUTABLES.get(imageName), program);
  return {
    ...image,
    name: executable,
    node: programNode,
    packageSpec: imageName,
    packageSpecNode: imageNode,
    packageExecutableVerified: verified,
    entrypoint: state.entrypoint.value,
    serverArgsIndex,
    serverArgs: args.slice(serverArgsIndex),
  };
}

function dockerStateSignature(details) {
  return [
    details.imageName,
    details.imageIndex,
    details.entrypoint ?? '<default>',
    details.name,
    details.serverArgsIndex,
    dockerEnvSignature(details.envForwardings),
  ].join('\u0000');
}

function dockerTruncatedIdentityCandidates(args) {
  const candidates = [];
  for (let index = 1; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value === null || value.startsWith('-')) continue;
    const node = args[index].node ?? args[index];
    const imageName = dockerRepositoryName(value);
    candidates.push({
      name: value,
      node,
      index,
      imageName,
      imageIndex: index,
      ambiguous: true,
      envForwardings: new Map(),
      envIncomplete: true,
      packageSpec: imageName,
      packageSpecNode: node,
      packageExecutableVerified: false,
      serverArgsIndex: index + 1,
      incompleteIdentity: true,
    });
  }
  return candidates;
}

function mergeTruncatedIdentityCandidates(details, args) {
  const merged = [...details];
  const seen = new Set(details.map((detail) => `${detail.imageIndex}\u0000${detail.name}`));
  for (const candidate of dockerTruncatedIdentityCandidates(args)) {
    const key = `${candidate.imageIndex}\u0000${candidate.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(candidate);
  }
  return merged;
}

function dockerImageDetails(args) {
  if (argValue(args[0]) !== 'run') return null;
  const parsed = parseDockerRunStates(args);
  const details = [];
  const seen = new Set();
  for (const state of parsed.states) {
    const finalized = finalizeDockerRunState(state, args);
    if (finalized === null) continue;
    const signature = dockerStateSignature(finalized);
    if (seen.has(signature)) continue;
    seen.add(signature);
    details.push(finalized);
  }
  if (details.length === 0) {
    if (!parsed.truncated) return null;
    const fallback = dockerTruncatedIdentityCandidates(args);
    if (fallback.length === 0) return null;
    const first = fallback[0];
    return {
      ...first,
      packageExecutableVerified: false,
      ambiguous: true,
      complete: false,
      identityCandidates: fallback,
      serverArgsIndex: first.serverArgsIndex,
      serverArgs: args.slice(first.serverArgsIndex),
      envForwardings: new Map(),
      dockerTransitions: parsed.transitions,
    };
  }

  const primary = details[0];
  const complete = !parsed.truncated;
  const ambiguous = parsed.truncated || details.length > 1 || details.some((detail) => detail.ambiguous);
  const primaryEnvSignature = dockerEnvSignature(primary.envForwardings);
  const stableEnvForwardings = complete && details.every((detail) => dockerEnvSignature(detail.envForwardings) === primaryEnvSignature);
  const serverArgsIndex = Math.min(...details.map((detail) => detail.serverArgsIndex));
  return {
    ...primary,
    packageExecutableVerified: complete && details.every((detail) => detail.packageExecutableVerified === true),
    ambiguous,
    complete,
    identityCandidates: parsed.truncated ? mergeTruncatedIdentityCandidates(details, args) : details,
    serverArgsIndex,
    serverArgs: args.slice(serverArgsIndex),
    envForwardings: stableEnvForwardings ? new Map(primary.envForwardings) : new Map(),
    dockerTransitions: parsed.transitions,
  };
}

function positionalIndex(args, startIndex = 0) {
  for (let index = startIndex; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value !== null && !value.startsWith('-')) return index;
  }
  return -1;
}

function parseNpxLaunch(args) {
  let installedPackage = null;
  const registryOverride = args.some((arg) => {
    const value = argValue(arg);
    return value === '--registry' || (value !== null && value.startsWith('--registry='));
  });
  for (let index = 0; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value === null) continue;
    if (value === '--registry') {
      index += 1;
      continue;
    }
    if (value.startsWith('--registry=')) {
      continue;
    }
    if (value === '-p' || value === '--package') {
      const next = args[index + 1];
      if (next === undefined || argValue(next) === null) return null;
      installedPackage = { value: argValue(next), node: next.node ?? next };
      index += 1;
      continue;
    }
    if (value.startsWith('--package=')) {
      installedPackage = { value: value.slice('--package='.length), node: args[index].node ?? args[index] };
      continue;
    }
    if (value === '-c' || value === '--call') return null;
    if (value === '--') {
      const nextIndex = index + 1;
      if (nextIndex >= args.length || argValue(args[nextIndex]) === null) return null;
      const executable = argValue(args[nextIndex]);
      const verifiedPackage = installedPackage === null ? null : mitigationPackageName(installedPackage.value);
      return {
        name: packageNameOf(executable),
        node: args[nextIndex].node ?? args[nextIndex],
        serverArgs: args.slice(nextIndex + 1),
        packageSpec: installedPackage?.value ?? null,
        packageSpecNode: installedPackage?.node ?? null,
        packageExecutableVerified: installedPackage !== null && verifiedPackage !== null &&
          verifiedExecutable(VERIFIED_PACKAGE_EXECUTABLES.get(verifiedPackage), executable),
        registryOverride,
      };
    }
    if (value.startsWith('-')) continue;

    const positionalPackage = installedPackage === null;
    const packageSpec = positionalPackage ? value : installedPackage.value;
    const verifiedPackage = mitigationPackageName(packageSpec);
    return {
      name: packageNameOf(value),
      node: args[index].node ?? args[index],
      serverArgs: args.slice(index + 1),
      packageSpec,
      packageSpecNode: positionalPackage ? (args[index].node ?? args[index]) : installedPackage.node,
      packageExecutableVerified: verifiedPackage !== null &&
        (positionalPackage || verifiedExecutable(VERIFIED_PACKAGE_EXECUTABLES.get(verifiedPackage), value)),
      registryOverride,
    };
  }
  return null;
}

function uvxLaunch(args) {
  let spec = null;
  let specNode = null;
  let executableIndex = -1;
  for (let index = 0; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value === null) continue;
    if (value === '--from') {
      const next = args[index + 1];
      if (next === undefined || next.value === null) return null;
      spec = next.value;
      specNode = next.node ?? next;
      index += 1;
      continue;
    }
    if (value.startsWith('--from=')) {
      spec = value.slice('--from='.length);
      specNode = args[index].node ?? args[index];
      continue;
    }
    if (value.startsWith('-')) continue;
    executableIndex = index;
    if (spec === null) {
      spec = value;
      specNode = args[index].node ?? args[index];
    }
    break;
  }
  if (spec === null || executableIndex === -1) return null;
  return {
    name: stripUvxPackage(spec),
    node: specNode,
    index: executableIndex,
    packageSpec: spec,
    packageSpecNode: specNode,
    packageExecutableVerified: false,
  };
}

function pipxLaunch(args) {
  let spec = null;
  let specNode = null;
  for (let index = 0; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value === '--spec') {
      const next = args[index + 1];
      if (next === undefined || next.value === null) return null;
      spec = next.value;
      specNode = next.node ?? next;
      index += 1;
      continue;
    }
    if (value !== null && value.startsWith('--spec=')) {
      spec = value.slice('--spec='.length);
      specNode = args[index].node ?? args[index];
    }
  }
  const first = positionalIndex(args);
  if (first === -1) return null;
  const executableIndex = argValue(args[first]) === 'run' ? positionalIndex(args, first + 1) : first;
  if (executableIndex === -1) return null;
  if (spec === null) {
    spec = argValue(args[executableIndex]);
    specNode = args[executableIndex].node ?? args[executableIndex];
  }
  if (spec === null) return null;
  return {
    name: packageNameOf(spec),
    node: specNode,
    index: executableIndex,
    packageSpec: spec,
    packageSpecNode: specNode,
    packageExecutableVerified: false,
  };
}

const NODE_VALUE_OPTIONS = new Set([
  '-r', '--require', '--loader', '--experimental-loader', '--import', '--watch-path', '--inspect-port', '--debug-port',
  '--test-reporter', '--test-reporter-destination', '--cpu-prof-name', '--cpu-prof-dir', '--heap-prof-name',
  '--heap-prof-dir', '--diagnostic-dir', '--policy', '--input-type', '-C', '--conditions', '--env-file',
  '--env-file-if-exists', '--allow-fs-read', '--allow-fs-write', '--build-sea', '--build-snapshot-config',
  '--cpu-prof-interval', '--disable-proto', '--disable-warning', '--dns-result-order',
  '--experimental-package-map', '--experimental-sea-config', '--experimental-test-tag-filter',
  '--experimental-policy', '--policy-integrity', '--heap-prof-interval', '--heapsnapshot-near-heap-limit',
  '--heapsnapshot-signal', '--icu-data-dir', '--inspect-publish-uid', '--localstorage-file', '--max-http-header-size',
  '--max-old-space-size-percentage', '--network-family-autoselection-attempt-timeout', '--openssl-config',
  '--redirect-warnings', '--report-directory', '--report-dir', '--report-filename', '--report-signal', '--run',
  '--secure-heap', '--secure-heap-min', '--snapshot-blob', '--test-concurrency', '--test-coverage-branches',
  '--test-coverage-exclude', '--test-coverage-functions', '--test-coverage-include', '--test-coverage-lines',
  '--test-global-setup', '--test-isolation', '--experimental-test-isolation', '--test-name-pattern',
  '--test-random-seed', '--test-rerun-failures', '--test-shard', '--test-skip-pattern', '--test-timeout', '--title',
  '--tls-cipher-list', '--tls-keylog', '--trace-event-categories', '--trace-event-file-pattern', '--trace-require-module',
  '--unhandled-rejections', '--use-largepages', '--v8-pool-size', '--watch-kill-signal',
]);
const PYTHON_VALUE_OPTIONS = new Set(['-W', '-X', '--check-hash-based-pycs']);
const UV_RUN_VALUE_OPTIONS = new Set([
  '--python', '--with', '--with-requirements', '--index-url', '--extra-index-url', '--find-links', '--python-platform',
  '--python-preference', '--resolution', '--prerelease', '--config-file',
]);

function optionTakesValue(value, options) {
  if (options.has(value)) return true;
  if (!value.includes('=')) return false;
  return options.has(value.slice(0, value.indexOf('=')));
}

function nodeServerIndex(args) {
  for (let index = 0; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value === null) continue;
    if (value === '--') return index + 1 < args.length ? index + 1 : -1;
    if (value === '-e' || value === '--eval' || value === '-p' || value === '--print') return -1;
    if (value.startsWith('-')) {
      if (optionTakesValue(value, NODE_VALUE_OPTIONS) && !value.includes('=')) index += 1;
      continue;
    }
    return index;
  }
  return -1;
}

function pythonServerIndex(args) {
  for (let index = 0; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value === null) continue;
    if (value === '--') return index + 1 < args.length ? index + 1 : -1;
    if (value === '-c') return -1;
    if (value === '-m') return index + 1 < args.length ? index + 1 : -1;
    if (value.startsWith('-')) {
      if (optionTakesValue(value, PYTHON_VALUE_OPTIONS) && !value.includes('=')) index += 1;
      continue;
    }
    return index;
  }
  return -1;
}

function uvServerIndex(args) {
  let index = 0;
  while (index < args.length) {
    const value = argValue(args[index]);
    if (value === null) {
      index += 1;
      continue;
    }
    if (value === 'run') break;
    if (!value.startsWith('-')) return -1;
    index += 1;
  }
  if (argValue(args[index]) !== 'run') return -1;
  for (index += 1; index < args.length; index += 1) {
    const value = argValue(args[index]);
    if (value === null) continue;
    if (value === '--') return index + 1 < args.length ? index + 1 : -1;
    if (value.startsWith('-')) {
      if (optionTakesValue(value, UV_RUN_VALUE_OPTIONS) && !value.includes('=')) index += 1;
      continue;
    }
    return index;
  }
  return -1;
}

function runtimeServerIndex(args, runtime) {
  if (runtime === 'node') return nodeServerIndex(args);
  if (runtime === 'python' || runtime === 'python3') return pythonServerIndex(args);
  return uvServerIndex(args);
}

function launchDetails(command, args) {
  const base = path.basename(String(command ?? '').replace(/\\/g, '/')).toLowerCase();
  if (base === 'npx' || base === 'npx.cmd') {
    const launch = parseNpxLaunch(args);
    if (launch === null) return null;
    const provenance = launch.registryOverride === true ? { kind: 'unresolved-registry' } : { kind: 'npm-registry' };
    return { ...launch, runtime: base, provenance, complete: true };
  }
  if (base === 'uvx') {
    const launch = uvxLaunch(args);
    if (launch === null) return null;
    return { ...launch, serverArgs: args.slice(launch.index + 1), runtime: base, provenance: { kind: 'pypi' }, complete: true };
  }
  if (base === 'pipx') {
    const launch = pipxLaunch(args);
    if (launch === null) return null;
    return { ...launch, serverArgs: args.slice(launch.index + 1), runtime: base, provenance: { kind: 'pypi' }, complete: true };
  }
  if (base === 'docker' || base === 'podman') {
    const image = dockerImageDetails(args);
    if (image === null) return null;
    return {
      ...image,
      serverArgs: args.slice(image.serverArgsIndex),
      runtime: base,
      envForwardings: image.envForwardings ?? new Map(),
      provenance: { kind: 'container-image' },
      complete: image.complete === true,
    };
  }
  if (base === 'node' || base === 'python' || base === 'python3' || base === 'uv') {
    const index = runtimeServerIndex(args, base);
    if (index === -1) return null;
    const value = argValue(args[index]);
    return {
      name: base === 'python' || base === 'python3' || base === 'uv' ? packageNameOf(value) : value,
      node: args[index].node ?? args[index],
      serverArgs: args.slice(index + 1),
      runtime: base,
      provenance: { kind: base === 'node' ? 'runtime-script' : 'pypi' },
      complete: true,
    };
  }
  if (base.length === 0) return null;
  if (GENERIC_RUNTIMES.has(base)) {
    return { name: '', node: null, serverArgs: args, runtime: base, provenance: { kind: 'unsupported' }, complete: false };
  }
  return { name: base, node: null, serverArgs: args, runtime: 'direct', provenance: { kind: 'direct' }, complete: true };
}

export function packageIdentity(command, args) {
  const base = path.basename(String(command ?? '').replace(/\\/g, '/')).toLowerCase();
  if (!GENERIC_RUNTIMES.has(base)) return null;
  const details = launchDetails(command, args);
  return details === null || details.complete !== true || details.name.length === 0 ? null : { name: details.name, node: details.node };
}

function tokenize(text) {
  return String(text).toLowerCase().split(/[^a-z0-9]+/).filter((part) => part.length > 0);
}

function valueNodePosition(server) {
  return { line: server.line, column: server.column };
}

function identityPieces(server) {
  const pieces = [{ text: server.name, line: server.line, column: server.column, confidence: 'label', origin: 'server label' }];
  const commandEntry = getMember(server.node, 'command');
  const command = commandEntry === null ? null : stringValue(commandEntry.value);
  const argsEntry = getMember(server.node, 'args');
  const args = arrayStrings(argsEntry === null ? null : argsEntry.value);
  if (command !== null) {
    const base = path.basename(command.replace(/\\/g, '/')).toLowerCase();
    if (!GENERIC_RUNTIMES.has(base)) {
      pieces.push({ text: base, line: commandEntry.value.line, column: commandEntry.value.column, confidence: 'high', origin: 'executable' });
    }
    const pkg = packageIdentity(command, args);
    if (pkg !== null && pkg.name.length > 0) {
      const pkgNode = pkg.node ?? commandEntry.value;
      pieces.push({ text: pkg.name, line: pkgNode.line, column: pkgNode.column, confidence: 'high', origin: 'package identity' });
    }
    const launch = launchDetails(command, args);
    const containerOverride = (launch?.runtime === 'docker' || launch?.runtime === 'podman') && launch.entrypoint !== undefined && launch.packageExecutableVerified !== true;
    const incompleteContainerIdentity = (launch?.runtime === 'docker' || launch?.runtime === 'podman') && launch.complete !== true;
    if (launch?.packageSpec && !containerOverride && !incompleteContainerIdentity) {
      const packageName = packageNameOf(launch.packageSpec);
      const node = launch.packageSpecNode ?? pkg?.node ?? commandEntry.value;
      if (packageName.length > 0 && packageName !== pkg?.name) {
        pieces.push({ text: packageName, line: node.line, column: node.column, confidence: 'high', origin: 'package identity' });
      }
    }
    if (launch !== null) {
      const seen = new Set(pieces.filter((piece) => piece.confidence === 'high').map((piece) => `${piece.text}|${piece.line}|${piece.column}`));
      const candidates = Array.isArray(launch.identityCandidates) ? launch.identityCandidates : [];
      for (const candidate of candidates) {
        if (candidate === null || typeof candidate.name !== 'string' || candidate.name.length === 0) continue;
        const node = candidate.node ?? commandEntry.value;
        const key = `${candidate.name}|${node?.line}|${node?.column}`;
        if (seen.has(key)) continue;
        seen.add(key);
        pieces.push({
          text: candidate.name,
          line: node?.line,
          column: node?.column,
          confidence: incompleteContainerIdentity ? 'label' : 'high',
          origin: incompleteContainerIdentity ? 'truncated launcher positional candidate' : 'package identity',
        });
      }
      if (launch.provenance?.kind === 'unsupported') {
        for (const arg of positionalArgs(args)) {
          const node = arg.node ?? commandEntry.value;
          pieces.push({ text: arg.value, line: node.line, column: node.column, confidence: 'label', origin: 'unsupported launcher argument' });
        }
      }
    }
  }

  for (const field of ['url', 'httpUrl', 'serverUrl']) {
    const entry = getMember(server.node, field);
    const value = entry === null ? null : stringValue(entry.value);
    if (value === null) continue;
    try {
      const parsed = new URL(value);
      pieces.push({ text: `${parsed.hostname}${parsed.pathname}`, line: entry.value.line, column: entry.value.column, confidence: 'url', origin: 'remote URL' });
    } catch {
      // Invalid remote identity contributes no capability tokens.
    }
  }

  const toolsEntry = getMember(server.node, 'tools');
  for (const tool of arrayStrings(toolsEntry === null ? null : toolsEntry.value)) {
    if (tool.value !== null) {
      pieces.push({ text: tool.value, line: tool.node.line, column: tool.node.column, confidence: 'label', origin: 'explicit tool name' });
    }
  }
  return pieces;
}


function capabilityIdentityPieces(server) {
  const pieces = identityPieces(server);
  const launch = launchIdentity(server);
  const incompleteContainerIdentity = (launch?.runtime === 'docker' || launch?.runtime === 'podman') && launch.complete !== true;
  if (incompleteContainerIdentity) return pieces;
  const strong = pieces.filter((piece) => piece.confidence === 'high' || piece.confidence === 'url');
  const toolLabels = pieces.filter((piece) => piece.origin === 'explicit tool name');
  if (strong.length > 0) return [...strong, ...toolLabels];
  return pieces.filter((piece) => piece.confidence === 'label');
}

function launchDetailNames(launch) {
  const candidates = Array.isArray(launch.identityCandidates) && launch.identityCandidates.length > 0
    ? launch.identityCandidates
    : [launch];
  const names = [];
  const seen = new Set();
  for (const candidate of candidates) {
    if (candidate === null || typeof candidate.name !== 'string') continue;
    for (const name of [candidate.name, packageNameOf(candidate.name)]) {
      if (typeof name !== 'string' || name.length === 0) continue;
      const normalized = name.toLowerCase();
      if (seen.has(normalized)) continue;
      seen.add(normalized);
      names.push(normalized);
    }
  }
  return names;
}

function launchIdentity(server) {
  const commandEntry = getMember(server.node, 'command');
  const command = commandEntry === null ? null : stringValue(commandEntry.value);
  const argsEntry = getMember(server.node, 'args');
  const args = arrayStrings(argsEntry === null ? null : argsEntry.value);
  if (command === null) return null;
  return launchDetails(command, args);
}

function launchInterpretations(server) {
  const launch = launchIdentity(server);
  if (launch === null || launch.provenance?.kind === 'unsupported') return { interpretations: [], complete: false };
  if (launch.runtime === 'docker' || launch.runtime === 'podman') {
    const candidates = Array.isArray(launch.identityCandidates) ? launch.identityCandidates : [];
    const interpretations = candidates.map((candidate) => ({
      ...candidate,
      runtime: launch.runtime,
      provenance: { kind: 'container-image' },
      serverArgs: candidate.serverArgs ?? [],
    }));
    return { interpretations, complete: launch.complete === true && interpretations.length > 0 };
  }
  const registryEnvironmentOverride = launch.provenance?.kind === 'npm-registry' && npmRegistryEnvironmentOverride(server);
  const interpretation = registryEnvironmentOverride ? { ...launch, provenance: { kind: 'unresolved-registry' } } : launch;
  return { interpretations: [interpretation], complete: launch.complete !== false };
}

function npmRegistryEnvironmentOverride(server) {
  for (const key of manifestEnvironment(server).keys()) {
    if (typeof key === 'string' && key.toLowerCase() === 'npm_config_registry') return true;
  }
  return false;
}

function trustedKey(interpretation, capabilityKind) {
  if (interpretation?.packageExecutableVerified !== true) return null;
  if (interpretation.provenance?.kind === 'npm-registry') {
    const name = mitigationPackageName(interpretation.packageSpec);
    if (name === null) return null;
    if (capabilityKind === 'filesystem' && KNOWN_FILESYSTEM_PACKAGES.has(name)) return name;
    if (capabilityKind === 'git' && KNOWN_GIT_READ_ONLY_PACKAGES.has(name)) return name;
    if (capabilityKind === 'shell' && (KNOWN_SANDBOX_SHELL_PACKAGES.has(name) || KNOWN_SANDBOX_ENV_PACKAGES.has(name))) return name;
    return null;
  }
  if (interpretation.provenance?.kind === 'container-image') {
    const name = String(interpretation.imageName ?? interpretation.packageSpec ?? '').toLowerCase();
    if (capabilityKind === 'filesystem' && KNOWN_IMAGE_FILESYSTEM.has(name)) return name;
    if (capabilityKind === 'git' && KNOWN_IMAGE_GIT_READ_ONLY.has(name)) return name;
  }
  return null;
}

function truthState(value) {
  if (value === true) return true;
  if (value === false) return false;
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toLowerCase();
  if (TRUTHY.has(normalized)) return true;
  if (FALSY.has(normalized)) return false;
  return null;
}

function booleanEvidence() {
  return { positive: 0, negative: 0 };
}

function applyBooleanEvidence(target, value, unverified = false) {
  if (unverified) {
    target.negative += 1;
    return;
  }
  const state = truthState(value);
  if (state === true) target.positive += 1;
  else if (state === false) target.negative += 1;
  else if (value !== null && value !== undefined) target.negative += 1;
}

function evidenceAccepted(target) {
  return target.positive > 0 && target.negative === 0;
}

function manifestEnvironment(server) {
  const envEntry = getMember(server.node, 'env');
  const manifestEnv = new Map();
  for (const entry of getEntries(envEntry === null ? null : envEntry.value)) {
    const value = entry.value.type === 'literal' ? entry.value.value : stringValue(entry.value);
    manifestEnv.set(entry.key, value);
  }
  return manifestEnv;
}

function evidenceForInterpretation(interpretation, manifestEnv) {
  const filesystemReadOnly = booleanEvidence();
  const gitReadOnly = booleanEvidence();
  const shellFlags = booleanEvidence();
  const shellEnv = booleanEvidence();
  if (trustedKey(interpretation, 'filesystem') !== null) {
    for (const arg of interpretation.serverArgs ?? []) {
      if (arg.value === null) continue;
      const value = arg.value.trim();
      if (value === '--read-only') filesystemReadOnly.positive += 1;
      else if (value === '--no-read-only' || value === '--write' || value === '--write=true') filesystemReadOnly.negative += 1;
      else if (value.startsWith('--read-only=')) {
        const state = truthState(value.slice('--read-only='.length));
        if (state === true) filesystemReadOnly.positive += 1;
        else filesystemReadOnly.negative += 1;
      }
    }
  }
  if (trustedKey(interpretation, 'shell') !== null) {
    for (let index = 0; index < (interpretation.serverArgs ?? []).length; index += 1) {
      const args = interpretation.serverArgs;
      const value = argValue(args[index]);
      if (value === '--sandbox') {
        const next = argValue(args[index + 1]);
        if (next !== null && !next.startsWith('-')) shellFlags.positive += 1;
        else shellFlags.negative += 1;
      } else if (value === '--no-sandbox') shellFlags.negative += 1;
      else if (typeof value === 'string' && value.startsWith('--sandbox=')) {
        const state = truthState(value.slice('--sandbox='.length));
        if (state === true) shellFlags.positive += 1;
        else shellFlags.negative += 1;
      }
    }
  }

  let effectiveEnv = manifestEnv;
  if (interpretation.runtime === 'docker' || interpretation.runtime === 'podman') {
    effectiveEnv = new Map();
    for (const [key, forwarding] of interpretation.envForwardings ?? new Map()) {
      effectiveEnv.set(key, {
        value: forwarding.value ?? manifestEnv.get(key) ?? null,
        unverified: forwarding.unverified === true,
      });
    }
    if (interpretation.envIncomplete === true) {
      gitReadOnly.negative += 1;
      shellEnv.negative += 1;
    }
  }
  for (const [key, entry] of effectiveEnv.entries()) {
    const containerEntry = entry !== null && typeof entry === 'object' && Object.hasOwn(entry, 'value');
    const value = containerEntry ? entry.value : entry;
    const unverified = containerEntry && entry.unverified === true;
    if (trustedKey(interpretation, 'git') !== null && key === 'GIT_READ_ONLY') applyBooleanEvidence(gitReadOnly, value, unverified);
    if (trustedKey(interpretation, 'shell') !== null && key === 'SANDBOX_MODE') applyBooleanEvidence(shellEnv, value, unverified);
  }
  return { filesystemReadOnly, gitReadOnly, shellFlags, shellEnv };
}

export function mitigationFor(server) {
  const manifestEnv = manifestEnvironment(server);
  const { interpretations, complete } = launchInterpretations(server);
  const totals = {
    filesystemReadOnly: booleanEvidence(),
    gitReadOnly: booleanEvidence(),
    shellSandbox: booleanEvidence(),
  };
  const granted = { filesystem: false, git: false, shell: false };

  for (const kind of ['filesystem', 'git', 'shell']) {
    const key = kind === 'filesystem' ? 'filesystemReadOnly' : kind === 'git' ? 'gitReadOnly' : 'shellSandbox';
    const positives = [];
    const negatives = [];
    const every = [];
    for (const interpretation of interpretations) {
      const evidence = evidenceForInterpretation(interpretation, manifestEnv);
      const combined = kind === 'shell'
        ? { positive: evidence.shellFlags.positive + evidence.shellEnv.positive, negative: evidence.shellFlags.negative + evidence.shellEnv.negative }
        : evidence[key];
      positives.push(combined.positive);
      negatives.push(combined.negative);
      every.push(trustedKey(interpretation, kind) !== null && evidenceAccepted(combined));
    }
    totals[key].positive = positives.length === 0 ? 0 : Math.min(...positives);
    totals[key].negative = negatives.length === 0 ? 0 : Math.max(...negatives);
    granted[kind] = complete && interpretations.length > 0 && every.every((entry) => entry === true);
  }

  const filesystemAccepted = granted.filesystem;
  const gitAccepted = granted.git;
  const sandboxAccepted = granted.shell;
  return {
    filesystemReadOnly: filesystemAccepted,
    gitReadOnly: gitAccepted,
    shellSandbox: sandboxAccepted,
    readOnly: filesystemAccepted || gitAccepted,
    sandbox: sandboxAccepted,
    filesystemReadOnlyState: { ...totals.filesystemReadOnly },
    gitReadOnlyState: { ...totals.gitReadOnly },
    shellSandboxState: { ...totals.shellSandbox },
  };
}


const WRAPPER_BOOLEAN_OPTIONS = new Set([
  '--verbose', '--debug', '--quiet', '--silent', '--help', '--version', '--daemon', '--daemonize', '--foreground',
  '--background', '--detach', '--interactive', '--tty', '--stdio', '--watch', '--force', '--yes', '--dry-run',
  '--read-only', '--no-color', '--color', '--progress', '--no-progress', '--json',
]);
const WRAPPER_VALUE_OPTIONS = new Set([
  '--config', '--config-file', '--file', '--input', '--output', '--mode', '--transport', '--host', '--port', '--root',
  '--workspace', '--directory', '--dir', '--path', '--socket', '--pidfile', '--log', '--log-file', '--log-level',
  '--env', '--env-file', '--cwd', '--chdir', '--user', '--group', '--timeout', '--retries', '--format', '--profile',
  '--name', '--command', '--shell', '--proxy', '--url', '--listen', '--address', '--cert', '--key', '--ca',
]);
const WRAPPER_BOOLEAN_SHORTS = new Set(['v', 'q', 'h', 'V', 'y', 'i', 't']);

function wrapperOptionKind(value) {
  if (value.includes('=')) return 'attached';
  if (WRAPPER_BOOLEAN_OPTIONS.has(value)) return 'boolean';
  if (/^--(?:no|enable|disable|with|without)-[A-Za-z0-9]/.test(value)) return 'boolean';
  if (WRAPPER_VALUE_OPTIONS.has(value)) return 'value';
  if (/^-[A-Za-z]+$/.test(value) && [...value.slice(1)].every((char) => WRAPPER_BOOLEAN_SHORTS.has(char))) return 'boolean';
  return 'unknown';
}

function isFilesystemExecutableCandidate(value) {
  const basename = executableBasename(value);
  const executableName = basename.replace(/\.(?:exe|cmd|bat)$/i, '');
  if (executableName === 'fs' || executableName === 'filesystem') return true;
  const tokens = tokenize(basename);
  return tokens.some((token) => FILESYSTEM_TOKENS.has(token)) &&
    (tokens.includes('server') || tokens.includes('mcp'));
}

export function filesystemServerArgumentScope(server, options = {}) {
  const commandEntry = getMember(server.node, 'command');
  const command = commandEntry === null ? null : stringValue(commandEntry.value);
  const argsEntry = getMember(server.node, 'args');
  const args = arrayStrings(argsEntry === null ? null : argsEntry.value);
  if (command === null) return null;
  const launch = launchDetails(command, args);
  if (launch === null) return null;
  const names = launchDetailNames(launch);
  const highConfidenceFilesystem = names.some((name) => tokenize(name).some((token) => FILESYSTEM_TOKENS.has(token)));
  if (highConfidenceFilesystem) {
    return { args: launch.serverArgs, highConfidence: true };
  }
  if (options.positionalFallback !== true || launch.runtime !== 'direct') return null;
  const scanWithUnknownOptions = (unknownConsumesOperand) => {
    let skipOptionOperand = false;
    let optionsDone = false;
    for (let index = 0; index < args.length; index += 1) {
      const candidate = argValue(args[index]);
      if (candidate === null) continue;
      if (!optionsDone && candidate === '--') {
        optionsDone = true;
        skipOptionOperand = false;
        continue;
      }
      if (skipOptionOperand) {
        skipOptionOperand = false;
        if (!candidate.startsWith('-') || optionsDone) continue;
      }
      if (!optionsDone && candidate.startsWith('-')) {
        const kind = wrapperOptionKind(candidate);
        skipOptionOperand = kind === 'value' || (kind === 'unknown' && unknownConsumesOperand);
        continue;
      }
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(candidate)) continue;
      if (!isFilesystemExecutableCandidate(candidate)) continue;
      return { args: args.slice(index + 1), highConfidence: false };
    }
    return null;
  };
  return scanWithUnknownOptions(false);
}

export function analyzeMcpServer(server) {
  const capabilities = { source: [], filesystem: [], shell: [], git: [] };
  for (const piece of capabilityIdentityPieces(server)) {
    const tokens = new Set(tokenize(piece.text));
    const add = (kind, token) => {
      capabilities[kind].push({
        token,
        line: piece.line,
        column: piece.column,
        confidence: piece.confidence,
        origin: piece.origin,
      });
    };
    for (const token of tokens) {
      if (SOURCE_TOKENS.has(token)) add('source', token);
      if (FILESYSTEM_TOKENS.has(token)) add('filesystem', token);
      if (SHELL_TOKENS.has(token)) add('shell', token);
      if (GIT_TOKENS.has(token)) add('git', token);
    }
  }
  for (const kind of Object.keys(capabilities)) {
    const seen = new Set();
    capabilities[kind] = capabilities[kind].filter((entry) => {
      const key = `${entry.token}|${entry.line}|${entry.column}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }
  return {
    ...server,
    keyPosition: valueNodePosition(server),
    capabilities,
    mitigation: mitigationFor(server),
  };
}

function firstEvidence(server, kind) {
  return server.capabilities[kind][0] ?? server.keyPosition;
}

function sinkKinds(server) {
  const kinds = [];
  if (server.capabilities.filesystem.length > 0) kinds.push('filesystem');
  if (server.capabilities.shell.length > 0) kinds.push('shell');
  if (server.capabilities.git.length > 0) kinds.push('git');
  return kinds;
}

function sinkMitigated(server, kind) {
  if (kind === 'shell') return server.mitigation.shellSandbox;
  if (kind === 'git') return server.mitigation.gitReadOnly;
  return server.mitigation.filesystemReadOnly;
}

function confidenceSummary(entries) {
  if (entries.some((entry) => entry.confidence === 'high')) return 'high';
  if (entries.some((entry) => entry.confidence === 'url')) return 'url';
  return 'label';
}

function labelOnlyCapabilities(server) {
  const capabilities = { source: [], filesystem: [], shell: [], git: [] };
  for (const token of new Set(tokenize(server.name))) {
    const entry = {
      token,
      line: server.line,
      column: server.column,
      confidence: 'label',
      origin: 'server label',
    };
    if (SOURCE_TOKENS.has(token)) capabilities.source.push(entry);
    if (FILESYSTEM_TOKENS.has(token)) capabilities.filesystem.push(entry);
    if (SHELL_TOKENS.has(token)) capabilities.shell.push(entry);
    if (GIT_TOKENS.has(token)) capabilities.git.push(entry);
  }
  return capabilities;
}

/**
 * Build grouped source-to-sink toxic flows for one parsed MCP manifest root.
 * Sink capability and mitigation are computed once, then emitted evidence is
 * capped per result and per manifest so adversarial manifests cannot amplify
 * a small input into quadratic output.
 */
export function buildMcpToxicGraph(rootNode) {
  const diagnostics = [];
  const servers = [];
  for (const server of getMcpServers(rootNode)) {
    try {
      servers.push(analyzeMcpServer(server));
    } catch {
      diagnostics.push({ code: 'mcp-server-analysis-error', message: `MCP server "${server.name}" was not analyzed; other servers were still scanned` });
      let capabilities = { source: [], filesystem: [], shell: [], git: [] };
      try {
        capabilities = labelOnlyCapabilities(server);
      } catch {
        capabilities = { source: [], filesystem: [], shell: [], git: [] };
      }
      servers.push({
        ...server,
        keyPosition: valueNodePosition(server),
        capabilities,
        mitigation: {
          filesystemReadOnly: false,
          gitReadOnly: false,
          shellSandbox: false,
          readOnly: false,
          sandbox: false,
        },
      });
    }
  }
  const sinkSummaries = [];
  for (const server of servers) {
    const unmitigated = sinkKinds(server).filter((kind) => !sinkMitigated(server, kind));
    if (unmitigated.length === 0) continue;
    const confidence = confidenceSummary(unmitigated.flatMap((kind) => server.capabilities[kind]));
    sinkSummaries.push({ server, kinds: unmitigated, evidence: firstEvidence(server, unmitigated[0]), confidence });
  }
  const sinkServers = new Set(sinkSummaries.map((entry) => entry.server));

  const groups = [];
  let remainingScanEvidence = MAX_TOXIC_SINK_EVIDENCE_PER_MANIFEST;
  for (const source of servers) {
    if (source.capabilities.source.length === 0) continue;
    const selfIsSink = sinkServers.has(source);
    const totalSinks = sinkSummaries.length - (selfIsSink ? 1 : 0);
    if (totalSinks === 0) continue;

    const candidates = [];
    for (const sink of sinkSummaries) {
      if (sink.server === source) continue;
      candidates.push(sink);
      if (candidates.length >= MAX_TOXIC_SINKS_PER_RESULT) break;
    }
    const shownCount = Math.max(0, Math.min(candidates.length, remainingScanEvidence));
    const sinks = candidates.slice(0, shownCount);
    remainingScanEvidence -= shownCount;
    const omittedSinks = totalSinks - sinks.length;
    groups.push({
      source,
      sourceEvidence: firstEvidence(source, 'source'),
      sourceConfidence: confidenceSummary(source.capabilities.source),
      sinks,
      omittedSinks,
    });
  }
  return { servers, groups, diagnostics };
}

export const internals = Object.freeze({
  launchDetails,
});
