/**
 * Adapter: Kubernetes manifests and Helm charts.
 *
 * Manifests go through the shared YAML reader, so block, flow, JSON, quoted and
 * aliased forms are the same setting. A Helm template is read with its
 * {{ actions }} blanked out, because it is not valid YAML before rendering.
 */

import { defineRule } from '../rule-api.mjs';
import { reportFindingLimit } from './helpers.mjs';
import { YAML_FALSE_WORDS, YAML_TRUE_WORDS, readYamlFile } from './yaml-file.mjs';
import { lowerWord, readYaml, resolveNode, scalarNode, scalarOffset, visitEntries } from './yaml-reader.mjs';

const DOCS = 'docs/rules.md#';
const KUBERNETES_GLOBS = ['k8s', 'manifests', 'deploy', 'charts'].flatMap((directory) => [
  `**/${directory}/**/*.yaml`,
  `**/${directory}/**/*.yml`,
]);
const MAX_FINDINGS_PER_FILE = 100;

// Every container can merge the same long chain of mappings.
const MAX_MERGE_STEPS = 1_000_000;
const BOOLEAN_TAGS = new Set(['!!bool', '!<tag:yaml.org,2002:bool>']);
const STRING_TAGS = new Set(['!', '!!str', '!<tag:yaml.org,2002:str>']);
const PRIVILEGED_FLAG_RE = /(?:^|[\s"',[])(--privileged)(?:=(?:true|t|1))?(?=$|[\s"',\]])/gi;

/** Offset after the }} of the action that opens at `open`, or -1. */
function helmActionEnd(text, open) {
  let quote = null;
  let comment = false;
  for (let index = open + 2; index < text.length;) {
    const char = text[index];
    if (comment) {
      if (char === '*' && text[index + 1] === '/') {
        comment = false;
        index += 2;
      } else {
        index += 1;
      }
    } else if (quote === '"' || quote === "'") {
      if (char === '\\') index += 2;
      else {
        if (char === quote) quote = null;
        index += 1;
      }
    } else if (quote === '`') {
      if (char === '`') quote = null;
      index += 1;
    } else if (char === '/' && text[index + 1] === '*') {
      comment = true;
      index += 2;
    } else if (char === '"' || char === "'" || char === '`') {
      quote = char;
      index += 1;
    } else if (char === '}' && text[index + 1] === '}') {
      return index + 2;
    } else {
      index += 1;
    }
  }
  return -1;
}

const LINE_START = 0;
const IN_KEY = 1;
const AFTER_COLON = 2;
const IN_VALUE = 3;

/**
 * Follows a line up to an action, to tell whether the action supplies the value
 * of a key. It takes the next piece only, so a long line is read once.
 */
function keyState(state, piece) {
  for (const char of piece) {
    if (state === IN_VALUE) break;
    const blank = char === ' ' || char === '\t';
    if (state === IN_KEY) {
      if (char === ':') state = AFTER_COLON;
    } else if (!blank) {
      state = state === LINE_START ? IN_KEY : IN_VALUE;
    }
  }
  return state;
}

/** True when only whitespace or a comment is left. */
function blankHelmLine(text) {
  let hash = -1;
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === '#' && (index === 0 || text[index - 1] === ' ' || text[index - 1] === '\t')) {
      hash = index;
      break;
    }
  }
  const structural = hash === -1 ? text : text.slice(0, hash);
  return /^[ \t]*$/.test(structural);
}

/**
 * Replace every {{ action }} and keep all offsets. A line made only of actions
 * becomes blank. Inside other text an action becomes plain text.
 */
function maskHelmActions(text) {
  const actions = [];
  let open = text.indexOf('{{');
  while (open !== -1) {
    const end = helmActionEnd(text, open);
    if (end === -1) break;
    actions.push({ start: open, end });
    open = text.indexOf('{{', end);
  }
  if (actions.length === 0) return text;

  const chars = text.split('');
  let first = 0;
  for (let lineStart = 0; lineStart < text.length;) {
    const newline = text.indexOf('\n', lineStart);
    const lineEnd = newline === -1 ? text.length : newline + 1;
    let contentEnd = lineEnd;
    if (contentEnd > lineStart && text[contentEnd - 1] === '\n') contentEnd -= 1;
    if (contentEnd > lineStart && text[contentEnd - 1] === '\r') contentEnd -= 1;

    while (first < actions.length && actions[first].end <= lineStart) first += 1;
    const overlaps = [];
    for (let index = first; index < actions.length && actions[index].start < contentEnd; index += 1) {
      const action = actions[index];
      if (action.end <= lineStart) continue;
      overlaps.push({
        start: Math.max(action.start, lineStart),
        end: Math.min(action.end, contentEnd),
      });
    }
    if (overlaps.length > 0) {
      const pieces = [];
      let state = LINE_START;
      let copied = lineStart;
      for (const overlap of overlaps) {
        const piece = text.slice(copied, overlap.start);
        pieces.push(piece);
        state = keyState(state, piece);
        overlap.isValue = state === AFTER_COLON;
        copied = overlap.end;
      }
      pieces.push(text.slice(copied, contentEnd));
      const blankLine = blankHelmLine(pieces.join(''));
      for (const overlap of overlaps) {
        const replacement = blankLine || overlap.isValue ? ' ' : 'x';
        for (let at = overlap.start; at < overlap.end; at += 1) {
          if (chars[at] !== '\n' && chars[at] !== '\r') chars[at] = replacement;
        }
      }
    }
    lineStart = lineEnd;
  }
  return chars.join('');
}

/**
 * Looks up settings by name. The own entry of a mapping replaces those that
 * come in through `<<` merge keys. What is known about a mapping is kept, so a
 * large one is read once. `steps` counts the work, `limited` says that it ended.
 */
function settingReader(names) {
  const index = new Map();
  const reader = { steps: 0, limited: false, find };

  function fieldsOf(map) {
    let fields = index.get(map);
    if (fields === undefined) {
      fields = new Map();
      for (const entry of map.entries) {
        const name = scalarNode(entry.key)?.value;
        if (name !== '<<' && !names.has(name)) continue;
        if (fields.has(name)) fields.get(name).push(entry);
        else fields.set(name, [entry]);
      }
      index.set(map, fields);
    }
    return fields;
  }

  function find(node, name) {
    const found = [];
    const visited = new Set();
    const queue = [node];
    for (let next = 0; next < queue.length; next += 1) {
      if (reader.steps > MAX_MERGE_STEPS) {
        reader.limited = true;
        return found;
      }
      reader.steps += 1;
      const map = resolveNode(queue[next]);
      if (map === null || visited.has(map)) continue;
      visited.add(map);
      if (map.kind === 'seq' && next > 0) for (const item of map.items) queue.push(item);
      if (map.kind !== 'map') continue;
      const fields = fieldsOf(map);
      for (const entry of fields.get(name) ?? []) found.push(entry);
      if (next === 0 && found.length > 0) break;
      for (const entry of fields.get('<<') ?? []) queue.push(entry.value);
    }
    reader.steps += found.length;
    return found;
  }
  return reader;
}

const manifests = new WeakMap();

/**
 * The YAML trees of a manifest. Comments can hold braces too, so a file that is
 * valid as it stands is also read without treating them as template actions.
 */
function readManifest(ctx) {
  const manifest = readYamlFile(ctx);
  let readings = manifests.get(ctx.file);
  if (readings === undefined) {
    const helm = ctx.text.includes('{{');
    readings = manifest.errors.length === 0 || !helm ? [manifest] : [];
    if (helm) {
      const masked = readYaml(maskHelmActions(ctx.text));
      readings.push(masked);
      if (masked.errors.length > 0) {
        const [error] = masked.errors;
        ctx.diagnostic?.('yaml-syntax', `${ctx.path}: not valid YAML after Helm actions were masked at line ${error.line}, column ${error.column}: ${error.message}; the rest was still read`);
      }
    }
    manifests.set(ctx.file, readings);
  }
  if (readings.some((yaml) => yaml.truncated)) {
    ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: YAML reader limit reached; later content was not analyzed`);
  }
  return readings;
}

/** Kubernetes rejects a quoted "true", unless a tag makes it a boolean. */
function isBoolean(value, words) {
  return value !== null && (value.style === 'plain' ? !STRING_TAGS.has(value.tag) : BOOLEAN_TAGS.has(value.tag)) && words.has(lowerWord(value));
}
const isTrue = (value) => isBoolean(value, YAML_TRUE_WORDS);
const isFalse = (value) => isBoolean(value, YAML_FALSE_WORDS);

/** The number zero in any YAML spelling. */
function isZero(value) {
  return value !== null && value.style === 'plain' && !STRING_TAGS.has(value.tag) && /^[-+]?0(?:[0_]*(?:\.0+)?|[xob][0_]*0)$/.test(value.value);
}

/** Collects one finding for each place in the file, up to the limit. */
function findingList(ctx) {
  const findings = [];
  const seen = new Set();
  const add = (yaml, offset, message) => {
    if (seen.has(offset)) return;
    seen.add(offset);
    if (findings.length < MAX_FINDINGS_PER_FILE) findings.push({ ...yaml.position(offset), message });
    else reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
  };
  return { findings, add };
}

/** Every string of a command, each one once however often an alias names it. */
function scalarsOf(node, visited) {
  const found = [];
  const queue = [node];
  for (let index = 0; index < queue.length; index += 1) {
    const value = resolveNode(queue[index]);
    if (value === null || visited.has(value)) continue;
    visited.add(value);
    if (value.kind === 'scalar') found.push(value);
    else if (value.kind === 'seq') for (const item of value.items) queue.push(item);
  }
  return found;
}

/** Offsets of the --privileged flags in one argument, without shell comments. */
function privilegedFlags(node) {
  const offsets = [];
  let start = 0;
  for (const line of node.value.split('\n')) {
    for (const flag of line.matchAll(PRIVILEGED_FLAG_RE)) {
      const index = flag.index + flag[0].indexOf('--');
      if (/(?:^|\s)#/.test(line.slice(0, index))) break;
      offsets.push(scalarOffset(node, start + index));
      break;
    }
    start += line.length + 1;
  }
  return offsets;
}

export const privilegedContainerRule = defineRule({
  id: 'k8s/privileged-container',
  title: 'Kubernetes container runs in privileged mode',
  category: 'k8s',
  severity: 'critical',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8sprivileged-container`,
  rationale:
    'A privileged container has nearly all capabilities of the node, including access to its devices. A compromised workload can leave the container and take over the node and the other pods on it.',
  fix: 'Remove privileged: true or the --privileged flag. Set allowPrivilegeEscalation: false, drop all capabilities and add back only the ones the workload needs.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    const { findings, add } = findingList(ctx);
    const settings = settingReader(new Set(['privileged']));
    for (const yaml of readManifest(ctx)) {
      const contexts = new Set();
      const commands = new Set();
      visitEntries(yaml, (entry) => {
        const name = scalarNode(entry.key)?.value;
        if (name === 'securityContext') {
          const context = resolveNode(entry.value);
          if (contexts.has(context)) return;
          contexts.add(context);
          for (const setting of settings.find(context, 'privileged')) {
            if (!isTrue(scalarNode(setting.value))) continue;
            add(yaml, scalarOffset(scalarNode(setting.key), 0), 'This securityContext sets privileged: true. Remove it and grant only the capabilities the workload needs.');
          }
        } else if (name === 'command' || name === 'args') {
          for (const node of scalarsOf(entry.value, commands)) {
            for (const offset of privilegedFlags(node)) {
              add(yaml, offset, 'This container command passes --privileged. Remove the flag and grant only the capabilities the workload needs.');
            }
          }
        }
      });
    }
    if (settings.limited) {
      ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: too many merged settings; later containers were not checked`);
    }
    return findings;
  },
});

const HOST_NAMESPACE_KEYS = ['hostNetwork', 'hostPID', 'hostIPC'];
// Where the pod spec sits in each kind that carries one.
const POD_SPEC_PATHS = new Map([
  ['Pod', ['spec']],
  ['PodTemplate', ['template', 'spec']],
  ['Deployment', ['spec', 'template', 'spec']],
  ['StatefulSet', ['spec', 'template', 'spec']],
  ['DaemonSet', ['spec', 'template', 'spec']],
  ['ReplicaSet', ['spec', 'template', 'spec']],
  ['ReplicationController', ['spec', 'template', 'spec']],
  ['Job', ['spec', 'template', 'spec']],
  ['CronJob', ['spec', 'jobTemplate', 'spec', 'template', 'spec']],
]);

/** Every different value below the names of a path. */
function follow(settings, object, path) {
  let nodes = new Set([resolveNode(object)]);
  for (const name of path) {
    const next = new Set();
    for (const node of nodes) for (const entry of settings.find(node, name)) next.add(resolveNode(entry.value));
    nodes = next;
  }
  return nodes;
}

/**
 * Calls `check` once for each pod spec of the given kinds, also in the items of
 * a List. `names` are the settings that it looks up.
 */
function checkPodSpecs(ctx, supported, names, check) {
  const { findings, add } = findingList(ctx);
  const settings = settingReader(new Set(['kind', 'items', ...names, ...[...POD_SPEC_PATHS.values()].flat()]));
  const kindsOf = (object) => settings.find(object, 'kind').map((entry) => scalarNode(entry.value)?.value);

  for (const yaml of readManifest(ctx)) {
    const addAt = (node, message) => add(yaml, scalarNode(node).start, message);
    const addSetting = (setting, message) => addAt(setting.key, message);
    const checked = new Set();
    const checkObject = (object, kinds) => {
      for (const kind of new Set(kinds)) {
        if (!supported.includes(kind)) continue;
        for (const spec of follow(settings, object, POD_SPEC_PATHS.get(kind))) {
          if (checked.has(spec)) continue;
          checked.add(spec);
          check(spec, settings, addSetting, addAt);
        }
      }
    };
    // The rest of a document after a syntax error is still the same object.
    let parts = [];
    const endDocument = () => {
      // Each kind once: a broken file can have very many parts.
      const kinds = [...new Set(parts.flatMap(kindsOf))];
      for (const part of parts) {
        checkObject(part, kinds);
        if (!kinds.includes('List')) continue;
        for (const list of follow(settings, part, ['items'])) {
          if (list?.kind !== 'seq') continue;
          for (const item of new Set(list.items.map(resolveNode))) checkObject(item, kindsOf(item));
        }
      }
      parts = [];
    };
    for (const document of yaml.documents) {
      if (document.continued !== true) endDocument();
      parts.push(document);
    }
    endDocument();
  }
  if (settings.limited) {
    ctx.diagnostic?.('yaml-work-limit', `${ctx.path}: too many repeated settings; later pods were not checked`);
  }
  return findings;
}

const WORKLOAD_KINDS = ['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob'];
const CONTAINER_KEYS = ['containers', 'initContainers', 'ephemeralContainers'];

/** The different security contexts of the containers in a pod spec. */
function containerContexts(settings, spec) {
  const contexts = new Set();
  const containers = new Set();
  for (const key of CONTAINER_KEYS) {
    for (const list of follow(settings, spec, [key])) {
      if (list?.kind !== 'seq') continue;
      for (const item of new Set(list.items.map(resolveNode))) {
        if (containers.has(item)) continue;
        containers.add(item);
        for (const context of follow(settings, item, ['securityContext'])) contexts.add(context);
      }
    }
  }
  return contexts;
}

export const hostNetworkEnabledRule = defineRule({
  id: 'k8s/host-network-enabled',
  title: 'Kubernetes pod shares a host namespace',
  category: 'k8s',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8shost-network-enabled`,
  rationale:
    'A pod that shares the network, PID or IPC namespace of its node can reach services bound to the node, or see and interact with processes outside the pod. A compromised workload gets a much wider path to the node and its other pods.',
  fix: 'Remove hostNetwork, hostPID and hostIPC or set them to false. Expose ports through a Service and keep node level access to workloads that need it.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    return checkPodSpecs(ctx, [...POD_SPEC_PATHS.keys()], HOST_NAMESPACE_KEYS, (spec, settings, add) => {
      for (const key of HOST_NAMESPACE_KEYS) {
        for (const setting of settings.find(spec, key)) {
          if (isTrue(scalarNode(setting.value))) add(setting, `This pod spec sets ${key}: true and shares that namespace with the node. Remove it or set it to false.`);
        }
      }
    });
  },
});

export const allowPrivilegeEscalationRule = defineRule({
  id: 'k8s/allow-privilege-escalation',
  title: 'Kubernetes container allows privilege escalation',
  category: 'k8s',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8sallow-privilege-escalation`,
  rationale:
    'Allowing privilege escalation lets a process gain privileges through setuid binaries or file capabilities. A compromised container can acquire more privileges than its initial process had.',
  fix: 'Set allowPrivilegeEscalation: false in each container securityContext to prevent child processes from gaining additional privileges.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    return checkPodSpecs(ctx, WORKLOAD_KINDS, [...CONTAINER_KEYS, 'securityContext', 'allowPrivilegeEscalation'], (spec, settings, add) => {
      for (const context of containerContexts(settings, spec)) {
        for (const setting of settings.find(context, 'allowPrivilegeEscalation')) {
          if (isTrue(scalarNode(setting.value))) add(setting, 'This container sets allowPrivilegeEscalation: true. Set allowPrivilegeEscalation: false in its securityContext.');
        }
      }
    });
  },
});

export const runAsRootUserRule = defineRule({
  id: 'k8s/run-as-root-user',
  title: 'Kubernetes security context allows root execution',
  category: 'k8s',
  severity: 'error',
  cwe: 'CWE-250',
  docsUrl: `${DOCS}k8srun-as-root-user`,
  rationale: 'Running workloads as root gives a compromised process unnecessary privileges and increases the impact of a container escape.',
  fix: 'Set runAsNonRoot: true and choose a nonzero runAsUser in the pod or container securityContext.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    return checkPodSpecs(ctx, WORKLOAD_KINDS, [...CONTAINER_KEYS, 'securityContext', 'runAsUser', 'runAsNonRoot'], (spec, settings, add) => {
      for (const context of new Set([...follow(settings, spec, ['securityContext']), ...containerContexts(settings, spec)])) {
        for (const [key, isUnsafe, value] of [['runAsUser', isZero, '0'], ['runAsNonRoot', isFalse, 'false']]) {
          for (const setting of settings.find(context, key)) {
            if (isUnsafe(scalarNode(setting.value))) add(setting, `This securityContext sets ${key}: ${value}, allowing root execution. Set runAsNonRoot: true and use a nonzero runAsUser.`);
          }
        }
      }
    });
  },
});

/** True for a value that is left out or null. A Helm action can supply one. */
function isMissing(ctx, setting) {
  const value = resolveNode(setting.value);
  if (value !== null && value.kind !== 'scalar') return false;
  if (value !== null && value.value !== '' && !(value.style === 'plain' && /^(?:~|null|Null|NULL)$/.test(value.value))) return false;
  // The action can stand on the line below the key.
  const { start } = scalarNode(setting.key);
  return !/^[^\n]{0,200}?:\s*\{\{/.test(ctx.text.slice(start, start + 512));
}

export const hostPathVolumeRule = defineRule({
  id: 'k8s/host-path-volume',
  title: 'Kubernetes pod mounts a path of its node',
  category: 'k8s',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8shost-path-volume`,
  rationale:
    'A hostPath volume gives a pod access to files of its node. A compromised workload can read credentials of the node or of other pods, and with a writable mount or the container runtime socket it can take over the node.',
  fix: 'Use an emptyDir, configMap, secret or persistentVolumeClaim volume. If a node agent really needs a hostPath, mount the narrowest path with readOnly: true and ignore this finding with a reason.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    return checkPodSpecs(ctx, WORKLOAD_KINDS, ['volumes', 'hostPath', 'path'], (spec, settings, add) => {
      for (const volumes of follow(settings, spec, ['volumes'])) {
        if (volumes?.kind !== 'seq') continue;
        for (const volume of new Set(volumes.items.map(resolveNode))) {
          for (const hostPath of follow(settings, volume, ['hostPath'])) {
            for (const setting of settings.find(hostPath, 'path')) {
              if (!isMissing(ctx, setting)) add(setting, 'This volume uses hostPath to mount a path of the node. Use an emptyDir, configMap, secret or persistentVolumeClaim volume instead.');
            }
          }
        }
      }
    });
  },
});

export const DANGEROUS_CAPABILITIES = new Set([
  'ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_OVERRIDE',
]);

/** The capability a list item names, without the optional CAP_ prefix. */
function capabilityName(node) {
  return (scalarNode(node)?.value ?? '').toUpperCase().replace(/^CAP_/, '');
}

export const dangerousLinuxCapabilitiesRule = defineRule({
  id: 'k8s/dangerous-linux-capabilities',
  title: 'Kubernetes container adds a dangerous Linux capability',
  category: 'k8s',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8sdangerous-linux-capabilities`,
  rationale:
    'Capabilities such as SYS_ADMIN or SYS_MODULE give a container much of the power of root on its node. A compromised workload can use them to change the kernel or network of the node, read the memory of other processes or leave the container.',
  fix: 'Remove the capability from capabilities.add. Set drop: [ALL] and add back only narrow capabilities the workload needs, such as NET_BIND_SERVICE.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    // Many containers can share one list through an alias. It is read once.
    const lists = new Set();
    return checkPodSpecs(ctx, WORKLOAD_KINDS, [...CONTAINER_KEYS, 'securityContext', 'capabilities', 'add'], (spec, settings, _add, addAt) => {
      for (const context of containerContexts(settings, spec)) {
        for (const list of follow(settings, context, ['capabilities', 'add'])) {
          if (list?.kind !== 'seq' || lists.has(list)) continue;
          lists.add(list);
          for (const item of list.items) {
            const name = capabilityName(item);
            if (DANGEROUS_CAPABILITIES.has(name)) addAt(item, `This container adds the ${name} capability. Remove it and add only the narrow capabilities the workload needs.`);
          }
        }
      }
    });
  },
});

function isUnmaskedProcMount(node) {
  return node !== null && node.style !== 'empty' && node.value.trim().toLowerCase() === 'unmasked';
}

export const procMountUnmaskedRule = defineRule({
  id: 'k8s/proc-mount-unmasked',
  title: 'Kubernetes container sets procMount to Unmasked',
  category: 'k8s',
  severity: 'error',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: `${DOCS}k8sproc-mount-unmasked`,
  rationale:
    'procMount: Unmasked disables container runtime defaults that mask sensitive /proc paths and make parts of procfs read-only. A process in the container can read or alter host procfs entries.',
  fix: 'Set procMount: Default or omit procMount so the container runtime preserves default /proc masking.',
  appliesTo: KUBERNETES_GLOBS,
  check(ctx) {
    return checkPodSpecs(ctx, WORKLOAD_KINDS, [...CONTAINER_KEYS, 'securityContext', 'procMount'], (spec, settings, add) => {
      for (const context of containerContexts(settings, spec)) {
        for (const setting of settings.find(context, 'procMount')) {
          if (isUnmaskedProcMount(scalarNode(setting.value))) {
            add(setting, 'This container sets procMount: Unmasked, which disables default /proc masking. Set procMount: Default or omit it.');
          }
        }
      }
    });
  },
});

export const kubernetesRules = Object.freeze([
  privilegedContainerRule, hostNetworkEnabledRule, allowPrivilegeEscalationRule, runAsRootUserRule,
  hostPathVolumeRule, dangerousLinuxCapabilitiesRule, procMountUnmaskedRule,
]);
