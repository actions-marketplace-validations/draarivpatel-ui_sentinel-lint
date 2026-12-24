/**
 * Adapter: CircleCI configuration.
 *
 * The config goes through the shared YAML reader, so every way to write an orb
 * reference is the same reference. Only the top-level orbs mapping holds them.
 */

import { defineRule } from '../rule-api.mjs';
import { reportFindingLimit } from './helpers.mjs';
import { readYamlFile } from './yaml-file.mjs';
import { resolveNode, scalarNode } from './yaml-reader.mjs';

const DOCS = 'docs/rules.md#';
const CIRCLECI_GLOBS = ['**/.circleci/config.yml', '**/.circleci/config.yaml'];
const MAX_FINDINGS_PER_FILE = 100;
const MAX_NAME_LENGTH = 200;

/** The reason a reference can change over time, or null when it is not reported. */
function mutableReason(reference) {
  // A parameter expression is only known when the pipeline runs.
  if (reference.includes('<<')) return null;
  const at = reference.lastIndexOf('@');
  const version = at === -1 ? '' : reference.slice(at + 1).trim();
  if (version === '') return 'has no version';
  if (version === 'volatile') return 'uses volatile, which always resolves to the newest release';
  if (/^\d{1,50}$/.test(version)) return `pins only major version ${version}, which moves with each new release`;
  return null;
}

/** The value of an entry, or null when it is an alias that names nothing. */
function referenceNode(node) {
  return node.kind === 'alias' && resolveNode(node) === null ? null : scalarNode(node);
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
    const yaml = readYamlFile(ctx);
    const findings = [];
    // Mappings of orbs, also those that come in through "<<" merge keys.
    const queue = [];
    for (const root of yaml.documents.map(resolveNode)) {
      if (root?.kind !== 'map') continue;
      for (const entry of root.entries) if (scalarNode(entry.key)?.value === 'orbs') queue.push(entry.value);
    }
    const visited = new Set();
    // Many orbs can share one value, so what it means is worked out once.
    const reasons = new Map([[null, null]]);
    for (let index = 0; index < queue.length; index += 1) {
      const orbs = resolveNode(queue[index]);
      if (orbs === null || visited.has(orbs)) continue;
      visited.add(orbs);
      if (orbs.kind === 'seq') for (const item of orbs.items) queue.push(item);
      if (orbs.kind !== 'map') continue;
      for (const entry of orbs.entries) {
        const key = scalarNode(entry.key);
        if (key?.value === '<<') queue.push(entry.value);
        const value = key === null || key.value === '<<' ? null : referenceNode(entry.value);
        if (!reasons.has(value)) reasons.set(value, mutableReason(value.value));
        const reason = reasons.get(value);
        if (reason === null) continue;
        if (findings.length >= MAX_FINDINGS_PER_FILE) {
          reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
          return findings;
        }
        findings.push({
          ...yaml.position(entry.key.start),
          message: `Orb "${key.value.slice(0, MAX_NAME_LENGTH)}" ${reason}. Pin a full version such as circleci/node@5.2.0.`,
        });
      }
    }
    return findings;
  },
});

export const circleciRules = Object.freeze([mutableOrbRule]);
