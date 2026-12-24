/**
 * Adapter: Kubernetes manifests and Helm charts.
 *
 * Manifests are read line by line with indentation, like the Actions adapter,
 * so Helm templates that are not valid YAML can still be scanned.
 */

import { defineRule } from '../rule-api.mjs';
import {
  findYamlScalarBlockEnd,
  scanYamlNodeLine,
  stripYamlComment,
  workflowLines,
  yamlScalar,
} from './workflow-steps.mjs';

const DOCS = 'docs/rules.md#';
const KUBERNETES_GLOBS = ['k8s', 'manifests', 'deploy', 'charts'].flatMap((directory) => [
  `**/${directory}/**/*.yaml`,
  `**/${directory}/**/*.yml`,
]);
const MAX_FINDINGS_PER_FILE = 100;

const FLOW_PRIVILEGED_RE = /[{,][ \t]*(["']?)privileged\1[ \t]*:[ \t]*true[ \t]*[,}]/i;
const PRIVILEGED_FLAG_RE = /(?:^|[\s"',[])(--privileged)(?:=true)?(?=$|[\s"',\]])/;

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
    const findings = [];
    const lines = workflowLines(ctx.text);
    // The securityContext, command or args mapping that is currently open.
    let block = null;

    for (let index = 0; index < lines.length; index += 1) {
      if (findings.length >= MAX_FINDINGS_PER_FILE) break;
      const line = stripYamlComment(lines[index]);
      // Helm control lines may sit at any indentation without ending a block.
      if (line.trim() === '' || /^\s*\{\{/.test(line)) continue;

      const indent = line.length - line.trimStart().length;
      if (block !== null) {
        const listItem = block.kind === 'command' && indent === block.indent && /^\s*-\s/.test(line);
        if (indent <= block.indent && !listItem) block = null;
      }

      if (block === null || block.kind === 'securityContext') {
        const node = scanYamlNodeLine(line);
        if (node === null) continue;
        if (/^[|>][-+0-9]*$/.test(node.value.trim())) {
          // Text such as a script or an embedded file is not part of the spec.
          index = findYamlScalarBlockEnd(lines, index, node.scalarBaseIndent);
          continue;
        }
        if (block !== null) {
          if (node.key === 'privileged' && /^true$/i.test(node.value.trim())) {
            findings.push({
              line: index + 1,
              column: node.keyIndent + 1,
              message: 'This securityContext sets privileged: true. Remove it and grant only the capabilities the workload needs.',
            });
          }
          continue;
        }
        if (node.key === 'securityContext') {
          block = { kind: 'securityContext', indent: node.keyIndent };
          const flow = FLOW_PRIVILEGED_RE.exec(node.value);
          if (flow !== null) {
            findings.push({
              line: index + 1,
              column: node.valueStart + flow.index + flow[0].indexOf('privileged') + 1,
              message: 'This securityContext sets privileged: true. Remove it and grant only the capabilities the workload needs.',
            });
          }
          continue;
        }
        if (node.key !== 'command' && node.key !== 'args') continue;
        block = { kind: 'command', indent: node.keyIndent };
      }

      const flag = PRIVILEGED_FLAG_RE.exec(line);
      if (flag !== null) {
        findings.push({
          line: index + 1,
          column: flag.index + flag[0].indexOf('--privileged') + 1,
          message: 'This container command passes --privileged. Remove the flag and grant only the capabilities the workload needs.',
        });
      }
    }
    return findings;
  },
});

const HOST_NAMESPACE_KEYS = new Set(['hostNetwork', 'hostPID', 'hostIPC']);
// Where the pod spec sits in each kind that carries one.
const POD_SPEC_PATHS = new Map([
  ['Pod', 'spec'],
  ['PodTemplate', 'template.spec'],
  ['Deployment', 'spec.template.spec'],
  ['StatefulSet', 'spec.template.spec'],
  ['DaemonSet', 'spec.template.spec'],
  ['ReplicaSet', 'spec.template.spec'],
  ['ReplicationController', 'spec.template.spec'],
  ['Job', 'spec.template.spec'],
  ['CronJob', 'spec.jobTemplate.spec.template.spec'],
]);
// Quoted scalars, flow punctuation, key separators and plain scalars.
const FLOW_TOKEN_RE =
  /"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[{}[\],]|(?<=["']):|:(?=$|[\s{}[\],])|[^{}[\],:"'\s](?:[^{}[\],:]|:(?!$|[\s{}[\],]))*/g;

// An anchor or a boolean tag in front of a value does not change the value.
const BOOLEAN_PROPERTIES_RE = /^(?:(?:&\S+|!!bool)\s+)+/;

/** The items of a one line flow sequence, with the offset of each in the value. */
function flowSequenceItems(value) {
  const items = [];
  let depth = 0;
  let start = 1;
  for (const match of value.matchAll(FLOW_TOKEN_RE)) {
    const token = match[0];
    if (token === '{' || token === '[') depth += 1;
    else if (token === '}' || token === ']') depth -= 1;
    if (depth === 0 || (token === ',' && depth === 1)) {
      items.push({ text: value.slice(start, match.index), offset: start });
      start = match.index + 1;
    }
    if (depth === 0) break;
  }
  return items;
}

/** Keys and scalar values of a one line flow mapping, with their parent keys. */
function flowEntries(value) {
  const entries = [];
  const open = [];
  let scalar = null;
  let key = null;
  for (const match of value.matchAll(FLOW_TOKEN_RE)) {
    const token = match[0];
    if (token === ':') {
      key = scalar;
    } else if (token === '{' || token === '[') {
      const name = key === null ? null : yamlScalar(key[0]);
      // Anonymous sequence items are transparent; an unnamed nested mapping is not.
      const sequenceItem = open.at(-1)?.endsWith('[]');
      open.push(token === '[' ? (name === null ? '[]' : `${name}.[]`) : (name ?? (sequenceItem ? null : '?')));
      key = null;
    } else if (token === '}' || token === ']') {
      open.pop();
      key = null;
    } else if (token === ',') {
      key = null;
    } else if (key !== null) {
      entries.push({
        parents: open.slice(1).filter((parent) => parent !== null),
        key: yamlScalar(key[0]), value: token.trim(), offset: key.index,
      });
      key = null;
    } else {
      scalar = match;
    }
  }
  return entries;
}

const CONTAINER_KEYS = new Set(['containers', 'initContainers', 'ephemeralContainers']);

// Share document, workload and scalar handling across pod-spec boolean rules.
function scanPodSpecBooleans(ctx, accepts, message) {
  const findings = [];
  const lines = workflowLines(ctx.text);
  // The open keys, and what the current YAML document has shown so far.
  let stack = [];
  let kinds = new Map();
  let enabled = [];
  let item = 0;

  const record = (parents, key, raw, line, column) => {
    const path = parents.join('.');
    const value = raw.replace(BOOLEAN_PROPERTIES_RE, '');
    if (key === 'kind' && (path === '' || path === 'items')) {
      kinds.set(path === '' ? 0 : item, yamlScalar(value));
    } else if (accepts.value ? accepts.value(key, raw) : accepts.key(key) && /^true$/i.test(value)) {
      enabled.push({ path, key, line, column, item });
    }
  };
  // The kind may follow the spec, so paths are judged when a document ends.
  const endDocument = () => {
    for (const { path, key, line, column, item: owner } of enabled) {
      if (findings.length >= MAX_FINDINGS_PER_FILE) break;
      const inList = kinds.get(0) === 'List' && path.startsWith('items.');
      const spec = POD_SPEC_PATHS.get(kinds.get(inList ? owner : 0));
      const relativePath = inList ? path.slice('items.'.length) : path;
      if (!accepts.path(spec, relativePath, kinds.get(inList ? owner : 0))) continue;
      findings.push({
        line,
        column,
        message: message(key),
      });
    }
    stack = [];
    kinds = new Map();
    enabled = [];
  };
  const closeTo = (indent) => {
    while (stack.length > 0 && stack[stack.length - 1].indent >= indent) stack.pop();
  };

  for (let index = 0; index < lines.length; index += 1) {
    const line = stripYamlComment(lines[index]);
    if (line.trim() === '' || /^\s*\{\{/.test(line)) continue;
    if (/^(?:---|\.\.\.)(?:\s|$)/.test(line)) {
      endDocument();
      continue;
    }

    const indent = line.length - line.trimStart().length;
    const node = scanYamlNodeLine(line);
    if (/^\s*-(?:\s|$)/.test(line)) {
      closeTo(indent + 1);
      if (stack.length === 1 && stack[0].key === 'items') item += 1;
      const parent = stack[stack.length - 1];
      if (parent && CONTAINER_KEYS.has(parent.key)) parent.sequence = true;
      if (node === null) continue;
    }
    closeTo(node === null ? indent : node.keyIndent);
    if (node === null) {
      // A key this reader cannot name still owns the lines nested under it.
      stack.push({ indent, key: '?' });
      continue;
    }

    const parents = stack.flatMap((entry) => entry.sequence ? [entry.key, '[]'] : [entry.key]);
    if (node.key !== null) {
      record(parents, node.key, node.value.trim(), index + 1, node.keyIndent + 1);
      stack.push({ indent: node.keyIndent, key: node.key });
      parents.push(node.key);
    }
    if (/^[|>][-+0-9]*$/.test(node.value.trim())) {
      index = findYamlScalarBlockEnd(lines, index, node.scalarBaseIndent);
      continue;
    }
    // Each item of a one line list has its own kind, like the items of a block list.
    const isItems = parents.length === 1 && node.key === 'items' && node.value.startsWith('[');
    const parts = isItems ? flowSequenceItems(node.value) : [{ text: node.value, offset: 0 }];
    for (const part of parts) {
      if (isItems) item += 1;
      const containerSequence = CONTAINER_KEYS.has(node.key) && part.text.trimStart().startsWith('[');
      if (!containerSequence && !part.text.trimStart().startsWith('{')) continue;
      const flowParents = containerSequence ? [...parents, '[]'] : parents;
      for (const entry of flowEntries(part.text)) {
        const column = node.valueStart + part.offset + entry.offset + 1;
        record([...flowParents, ...entry.parents], entry.key, entry.value, index + 1, column);
      }
    }
  }
  endDocument();
  return findings;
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
    return scanPodSpecBooleans(ctx, {
      key: (key) => HOST_NAMESPACE_KEYS.has(key),
      path: (spec, path) => spec === path,
    }, (key) => `This pod spec sets ${key}: true and shares that namespace with the node. Remove it or set it to false.`);
  },
});

const ESCALATION_KINDS = new Set(['Pod', 'Deployment', 'DaemonSet', 'StatefulSet', 'Job', 'CronJob']);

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
    return scanPodSpecBooleans(ctx, {
      key: (key) => key === 'allowPrivilegeEscalation',
      path: (spec, path, kind) => ESCALATION_KINDS.has(kind) && [...CONTAINER_KEYS].some(
        (container) => path === `${spec}.${container}.[].securityContext`,
      ),
    }, () => 'This container sets allowPrivilegeEscalation: true. Set allowPrivilegeEscalation: false in its securityContext.');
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
    return scanPodSpecBooleans(ctx, {
      value: (key, raw) => {
        const value = raw.replace(/^(?:(?:&\S+|!!bool|!!int)\s+)+/, '');
        return (key === 'runAsUser' && /^[-+]?0(?:[0_]*(?:\.0+)?|[xob][0_]*0)$/.test(value))
          || (key === 'runAsNonRoot' && /^false$/i.test(value));
      },
      path: (spec, path, kind) => ESCALATION_KINDS.has(kind) && (
        path === `${spec}.securityContext` || [...CONTAINER_KEYS].some(
          (container) => path === `${spec}.${container}.[].securityContext`,
        )
      ),
    }, (key) => `This securityContext sets ${key}: ${key === 'runAsUser' ? '0' : 'false'}, allowing root execution. Set runAsNonRoot: true and use a nonzero runAsUser.`);
  },
});

export const kubernetesRules = Object.freeze([
  privilegedContainerRule, hostNetworkEnabledRule, allowPrivilegeEscalationRule, runAsRootUserRule,
]);
