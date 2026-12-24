/**
 * Adapter: GitLab CI configuration.
 *
 * The config goes through the shared YAML reader. GitLab reads an image in
 * three places only: at the top level, under `default:`, and directly under a
 * job. An `image` key under `variables:`, `include:`, `spec:`, `workflow:` or
 * deeper inside a job is not a job image and is not read.
 */

import { defineRule } from '../rule-api.mjs';
import { parseImageReference } from '../image-ref.mjs';
import { reportFindingLimit } from './helpers.mjs';
import { readYamlFile } from './yaml-file.mjs';
import { resolveNode, scalarNode } from './yaml-reader.mjs';

const DOCS = 'docs/rules.md#';
const GITLAB_GLOBS = ['.gitlab-ci.yml', '**/.gitlab-ci.yml', '**/.gitlab/ci/*.yml'];
const MAX_FINDINGS_PER_FILE = 100;
const MAX_REFERENCE_LENGTH = 200;

// Top-level GitLab CI keywords that never hold a job's own image. The top-level
// `image` key and the `default` mapping are handled on their own.
const NON_JOB_TOP_LEVEL = new Set([
  'after_script',
  'before_script',
  'cache',
  'include',
  'services',
  'spec',
  'stages',
  'types',
  'variables',
  'workflow',
]);

/** The reason a literal image reference is mutable, or null when it is pinned or not a literal. */
function imageProblem(reference) {
  const trimmed = reference.trim();
  // Variables, templates, unresolved aliases and YAML null are not literal image references.
  if (trimmed === '' || /^(?:null|~)$/i.test(trimmed) || trimmed.startsWith('*')) return null;
  if (/\s/.test(trimmed) || /[$]|<<|\{\{/.test(trimmed)) return null;
  const parsed = parseImageReference(trimmed);
  if (!parsed.valid || parsed.digest !== null) return null;
  if (parsed.tag === null) return { reference: trimmed, reason: 'has no tag' };
  if (parsed.tag.toLowerCase() === 'latest') return { reference: trimmed, reason: 'uses the latest tag' };
  return null;
}

/**
 * Entries of a mapping with the given key name. Aliases and `<<` merge keys
 * are followed: a direct key wins, and earlier maps in a merge list win.
 * `known` keeps the answer for each map, because many jobs can share one.
 */
function entriesNamed(node, name, known) {
  const map = resolveNode(node);
  if (map === null || map.kind !== 'map') return [];
  if (!known.has(map)) {
    // A map that merges itself finds nothing there.
    known.set(map, []);
    known.set(map, findEntries(map, name, known));
  }
  return known.get(map);
}

function findEntries(map, name, known) {
  const direct = [];
  const merges = [];
  for (const entry of map.entries) {
    const key = scalarNode(entry.key)?.value;
    if (key === name) direct.push(entry);
    else if (key === '<<') merges.push(entry);
  }
  if (direct.length > 0) return direct;
  for (const merge of merges) {
    const value = resolveNode(merge.value);
    if (value === null) continue;
    const sources = value.kind === 'seq' ? value.items : [value];
    for (const source of sources) {
      const found = entriesNamed(source, name, known);
      if (found.length > 0) return found;
    }
  }
  return [];
}

/** A finding for an `image:` entry (a reference or a mapping with `name`), or null. */
function imageEntryFinding(entry, knownNames) {
  const value = resolveNode(entry.value);
  if (value === null) return null;
  let target = value;
  let offset = entry.key.start;
  if (value.kind === 'map') {
    const [name] = entriesNamed(value, 'name', knownNames);
    if (name === undefined) return null;
    target = resolveNode(name.value);
    if (target === null) return null;
    offset = name.key.start;
  }
  if (target.kind !== 'scalar') return null;
  const problem = imageProblem(target.value);
  if (problem === null) return null;
  const reference =
    problem.reference.length > MAX_REFERENCE_LENGTH
      ? `${problem.reference.slice(0, MAX_REFERENCE_LENGTH)}...`
      : problem.reference;
  return {
    offset,
    message: `Image "${reference}" ${problem.reason}. Pin a full version tag such as node:20.11.1 or an @sha256 digest.`,
  };
}

export const mutableImageTagRule = defineRule({
  id: 'gitlab/mutable-image-tag',
  title: 'GitLab CI job image is not pinned to an immutable version',
  category: 'gitlab',
  severity: 'warning',
  cwe: 'CWE-1357',
  owasp: ['A08:2021-Software and Data Integrity Failures'],
  docsUrl: `${DOCS}gitlabmutable-image-tag`,
  rationale:
    'A GitLab CI job image without a tag or on latest changes whenever the image owner pushes a new build. A new release then runs inside the pipeline with access to its variables, tokens and source code without any change to the repository.',
  fix: 'Pin every GitLab CI image to a full version tag such as node:20.11.1 or, better, an immutable @sha256 digest, and update it through reviewed changes.',
  appliesTo: GITLAB_GLOBS,
  check(ctx) {
    const yaml = readYamlFile(ctx);
    const findings = [];
    const seenOffsets = new Set();
    const [knownImages, knownNames] = [new Map(), new Map()];
    for (const document of yaml.documents) {
      const root = resolveNode(document);
      if (root === null || root.kind !== 'map') continue;
      for (const entry of root.entries) {
        const key = scalarNode(entry.key);
        if (key === null) continue;
        let images;
        if (key.value === 'image') images = [entry];
        else if (key.value === 'default') images = entriesNamed(entry.value, 'image', knownImages);
        else if (NON_JOB_TOP_LEVEL.has(key.value)) continue;
        else images = entriesNamed(entry.value, 'image', knownImages);
        for (const imageEntry of images) {
          const finding = imageEntryFinding(imageEntry, knownNames);
          if (finding === null || seenOffsets.has(finding.offset)) continue;
          seenOffsets.add(finding.offset);
          if (findings.length >= MAX_FINDINGS_PER_FILE) {
            reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
            return findings;
          }
          findings.push({ ...yaml.position(finding.offset), message: finding.message });
        }
      }
    }
    return findings;
  },
});

export const gitlabRules = Object.freeze([mutableImageTagRule]);
