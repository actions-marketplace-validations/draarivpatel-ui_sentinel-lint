/**
 * Adapter: CircleCI configuration.
 *
 * The config is read line by line with indentation, like the other YAML
 * adapters. Only the top-level orbs mapping holds the orb references.
 */

import { defineRule } from '../rule-api.mjs';
import { scanYamlNodeLine, stripYamlComment, workflowLines, yamlScalar } from './workflow-steps.mjs';

const DOCS = 'docs/rules.md#';
const CIRCLECI_GLOBS = ['**/.circleci/config.yml', '**/.circleci/config.yaml'];
const MAX_FINDINGS_PER_FILE = 100;

const NODE_PROPERTIES_RE = /^(?:[&!]\S*(?:\s+|$))+/;
const FLOW_MAPPING_RE = /^\{([^{}[\]]*)\}$/;

/** The reason a reference can change over time, or null when it is not reported. */
function mutableReason(raw) {
  // Parameter expressions, aliases, block scalars and collections are not references.
  if (raw.includes('<<') || /^[*|>{[]/.test(raw)) return null;
  const reference = yamlScalar(raw);
  if (reference === null) return null;
  const at = reference.lastIndexOf('@');
  const version = at === -1 ? '' : reference.slice(at + 1);
  if (version === '') return 'has no version';
  if (version === 'volatile') return 'uses volatile, which always resolves to the newest release';
  if (/^\d+$/.test(version)) return `pins only major version ${version}, which moves with each new release`;
  return null;
}

function orbFinding(name, raw, line, column) {
  const reason = mutableReason(raw.replace(NODE_PROPERTIES_RE, ''));
  if (reason === null) return null;
  return { line, column, message: `Orb "${name}" ${reason}. Pin a full version such as circleci/node@5.2.0.` };
}

/** Entries of a single line flow mapping such as {node: circleci/node@5.2.0}. */
function flowFindings(node, line) {
  const flow = FLOW_MAPPING_RE.exec(node.value.replace(NODE_PROPERTIES_RE, ''));
  if (flow === null) return [];
  const findings = [];
  let offset = node.valueColumn - 1 + node.value.indexOf('{') + 1;
  for (const part of flow[1].split(',')) {
    const entry = scanYamlNodeLine(part);
    if (entry !== null && entry.key !== null) {
      findings.push(orbFinding(entry.key, entry.value, line, offset + entry.keyIndent + 1));
    }
    offset += part.length + 1;
  }
  return findings.filter((finding) => finding !== null).slice(0, MAX_FINDINGS_PER_FILE);
}

export const mutableOrbRule = defineRule({
  id: 'circleci/mutable-orb',
  title: 'CircleCI orb version is mutable',
  category: 'circleci',
  severity: 'warning',
  cwe: 'CWE-1357',
  owasp: ['A08:2021-Software and Data Integrity Failures'],
  docsUrl: `${DOCS}circlecimutable-orb`,
  rationale:
    'An orb runs inside the pipeline with access to its environment. A volatile, major-only or missing version lets a new release change what the pipeline runs without any change to the repository.',
  fix: 'Pin every orb to a full version such as circleci/node@5.2.0 and update it through reviewed changes.',
  appliesTo: CIRCLECI_GLOBS,
  check(ctx) {
    const findings = [];
    const lines = workflowLines(ctx.text).map((line) => stripYamlComment(line).trimEnd());
    let inOrbs = false;
    let entryIndent = null;

    for (let index = 0; index < lines.length; index += 1) {
      if (findings.length >= MAX_FINDINGS_PER_FILE) break;
      const line = lines[index];
      if (line === '') continue;
      const indent = line.length - line.trimStart().length;

      if (indent === 0) {
        const node = scanYamlNodeLine(line);
        inOrbs = false;
        entryIndent = null;
        if (node === null || node.sequence || node.key !== 'orbs') continue;
        if (node.value.replace(NODE_PROPERTIES_RE, '') === '') inOrbs = true;
        else findings.push(...flowFindings(node, index + 1));
        continue;
      }
      if (!inOrbs) continue;

      entryIndent ??= indent;
      // Deeper lines belong to an inline orb or to the value read below.
      if (indent !== entryIndent) continue;
      const node = scanYamlNodeLine(line);
      if (node === null || node.sequence) continue;

      let value = node.value.replace(NODE_PROPERTIES_RE, '');
      if (value === '') {
        // The reference may sit on the next line; a nested mapping is an inline orb.
        let next = index + 1;
        while (next < lines.length && lines[next] === '') next += 1;
        const child = next < lines.length ? lines[next] : '';
        if (child.length - child.trimStart().length > entryIndent) {
          const nested = scanYamlNodeLine(child);
          if (nested !== null) continue;
          value = child.trim();
        }
      }
      const finding = orbFinding(node.key, value, index + 1, node.keyIndent + 1);
      if (finding !== null) findings.push(finding);
    }
    return findings.slice(0, MAX_FINDINGS_PER_FILE);
  },
});

export const circleciRules = Object.freeze([mutableOrbRule]);
