/**
 * pin: replace the tag of a third-party action with its commit.
 *
 * The rule actions/unpinned-action decides what is found, so ignore comments,
 * excluded files and trustedActions count here too. Planning turns its
 * findings into edits at known offsets and writes nothing. The writing, the
 * diff and the check of the edited file are those of --fix. The lookup is a
 * parameter: this module never opens a connection.
 */

import { COPY_LEFT, copyKey, heldCopies, knownLeftNotice, withCopies } from './baseline.mjs';
import { DEFAULT_CONFIG } from './config.mjs';
import { scan } from './engine.mjs';
import { applyEdits, byPosition, passesCheck, REASONS } from './fix.mjs';
import { BUILTIN_RULES } from './rules/index.mjs';
import { readWorkflow } from './rules/workflow-steps.mjs';
import { lowerText, scalarNode, scalarOffset, visitEntries } from './rules/yaml-reader.mjs';
import { compareText, escapeJsonLog, plural, singleLine } from './text.mjs';
import { VERSION } from './version.mjs';

const RULE = 'actions/unpinned-action';
export const PIN_REPORT_VERSION = 1;

const OWNER = /^[A-Za-z0-9_][A-Za-z0-9_-]*$/;
const REPOSITORY = /^(?!\.+$)[A-Za-z0-9._-]+$/;
// No part starts with a dot and there is no "..", so a ref cannot change the address of a request.
const REF = /^(?!.*\.\.)(?!.*\/\/)[A-Za-z0-9_+@-][A-Za-z0-9._+@-]*(?:\/[A-Za-z0-9_+@-][A-Za-z0-9._+@-]*)*$/;
// Its workflows look at the tag that they are called with, and fail without one.
const NEEDS_TAG = /^slsa-framework\/slsa-github-generator\//i;

const LEFT = Object.freeze({
  'no-ref': 'it names no tag, so there is nothing to look up',
  'not-literal': 'it is not written as owner/repo@ref',
  'needs-tag': 'this workflow only runs when it is called by its version tag',
  branch: 'this is a branch, which moves with every push. Use a release tag, or pass --branches to pin the commit it has now',
});
const NOT_EDITABLE = Object.freeze({
  anchor: 'the value comes from a YAML anchor that is also used elsewhere',
  form: 'the line is written in a YAML form that has no place for the version comment',
});

/** Results that a later run can change without a change to the files. */
const UNFINISHED = new Set(['lookup-failed', 'not-looked-up']);

/** Scan with only the rule about unpinned actions. Plugins are never loaded. */
export function scanUnpinned(root, config) {
  const own = Object.hasOwn(config.rules, RULE) ? { [RULE]: config.rules[RULE] } : {};
  return scan({ root, config: { ...config, rules: own }, rules: BUILTIN_RULES.filter((rule) => rule.id === RULE) });
}

/** Split owner/repo/path@ref, or tell why it cannot be looked up. */
function readSpec(spec) {
  const at = spec.lastIndexOf('@');
  if (at === -1) return { code: 'no-ref' };
  const ref = spec.slice(at + 1);
  const [owner, name, ...folders] = spec.slice(0, at).split('/');
  if (!OWNER.test(owner) || !REPOSITORY.test(name ?? '') || !REF.test(ref) || /[\s@]/.test(folders.join('/'))) return { code: 'not-literal' };
  if (NEEDS_TAG.test(spec)) return { code: 'needs-tag' };
  return { repository: `${owner}/${name}`, ref };
}

/** Where the comment with the version goes: the edit for a label, or null. */
function commentEdit(text, node, ref) {
  const rest = /^[^\r\n]*/.exec(text.slice(node.end))[0];
  if (rest.trim() === '') return (label) => ({ start: node.end, end: node.end, text: ` # ${label}` });
  const comment = /^[ \t]+#(.*)$/.exec(rest);
  if (comment === null) return null;
  const start = node.end + rest.length - comment[1].length;
  // "# v4" or "# tag=v4" behind the old ref is replaced. Other text stays, behind the version.
  const [, before, word, after] = /^([ \t]*(?:tag[ \t]*=[ \t]*)?)(\S*)(.*)$/.exec(comment[1]);
  if (word === ref || (/^v?\d+(?:\.\d+)*$/.test(word) && after.trim() === '')) {
    const from = start + before.length;
    return (label) => ({ start: from, end: from + word.length, text: label });
  }
  return (label) => ({ start: start - 1, end: start - 1, text: `# ${label} ` });
}

/** The uses values of a file by "line:column", the place that the rule reports. */
function usesByPlace(yaml) {
  const nodes = new Map();
  const aliases = new Map();
  visitEntries(yaml, ({ key, value }) => {
    if (lowerText(scalarNode(key)) !== 'uses') return;
    if (value.kind === 'alias') aliases.set(value.target, (aliases.get(value.target) ?? 0) + 1);
    if (value.kind !== 'scalar') return;
    const { line, column } = yaml.position(scalarOffset(value, 0));
    nodes.set(`${line}:${column}`, value);
  });
  return { nodes, aliases };
}

/** Every finding in a file, with what to look up and how to edit, or a reason. */
function readPlaces(source, findings) {
  const { text } = source;
  const { yaml, uses, limited } = readWorkflow(text);
  const specs = new Map(uses.map(({ line, column, spec }) => [`${line}:${column}`, spec]));
  const { nodes, aliases } = usesByPlace(yaml);
  const stars = new Map();
  for (const [, name] of text.matchAll(/\*([^\s,[\]{}]+)/g)) stars.set(name, (stars.get(name) ?? 0) + 1);
  let wholeFile = null;
  if (source.linkTarget !== undefined) wholeFile = 'the file is a symbolic link';
  else if (source.nonUtf8) wholeFile = 'the file is not valid UTF-8';
  // Editors and other YAML readers do not agree on these.
  else if (/\r(?!\n)|[\u0085\u2028\u2029]/.test(text)) wholeFile = REASONS.lineBreaks;
  else if (yaml.errors.length > 0 || limited) wholeFile = 'the YAML of the file could not be read';

  const items = findings.map(({ file, line, column }) => {
    const key = `${line}:${column}`;
    const spec = specs.get(key) ?? null;
    const place = { file, line, column, uses: spec };
    if (wholeFile !== null) return { place, code: 'not-editable', reason: wholeFile };
    const parts = spec === null ? { code: 'not-literal' } : readSpec(spec);
    if (parts.code !== undefined) return { place, code: parts.code, reason: LEFT[parts.code] };

    const node = nodes.get(key);
    const isShared = node === undefined || (node.anchor !== undefined && (aliases.get(node) ?? 0) !== (stars.get(node.anchor) ?? 0));
    if (isShared) return { place, code: 'not-editable', reason: NOT_EDITABLE.anchor };
    // The characters in the file must be the ones that the rule read.
    const quote = { plain: '', single: "'", double: '"' }[node.style];
    const comment = commentEdit(text, node, parts.ref);
    if (quote === undefined || comment === null || text.slice(node.start, node.end) !== `${quote}${spec}${quote}`) {
      return { place, code: 'not-editable', reason: NOT_EDITABLE.form };
    }
    const end = node.end - quote.length;
    const edits = ({ commit, version }) => [{ start: end - parts.ref.length, end, text: commit }, comment(version)];
    return { place, ...parts, edits };
  });
  const left = new Set(findings.filter((_, index) => items[index].code !== undefined));
  const keys = heldCopies(findings, (finding) => left.has(finding));
  return items.map((item, index) => (item.code === undefined && keys.has(copyKey(findings[index])) ? { place: item.place, code: 'not-editable', reason: COPY_LEFT } : item));
}

/** True when only the wanted refs changed and the rule is quiet about them. */
function isGoodEdit(source, after, pinned) {
  const read = (text) => {
    const { uses, yaml } = readWorkflow(text);
    return { specs: uses, errors: yaml.errors.length };
  };
  const wanted = new Map(pinned.map(({ line, column, uses, commit }) => [`${line}:${column}`, uses.slice(0, uses.lastIndexOf('@') + 1) + commit]));
  const expected = read(source.text).specs.map(({ line, column, spec }) => wanted.get(`${line}:${column}`) ?? spec);
  const actual = read(after);
  return actual.errors === 0
    && actual.specs.length === expected.length
    && actual.specs.every(({ spec }, index) => spec === expected[index])
    && passesCheck(source.path, source.text, after, pinned.length, RULE);
}

function planFile(source, items, maxFileSize) {
  const pinned = items.map(({ place, found }) => ({ ...place, kind: found.kind, commit: found.commit, version: found.version }));
  const edits = items.flatMap(({ edits: build, found }) => build(found)).sort((left, right) => left.start - right.start || left.end - right.end);
  const after = applyEdits(source.text, edits);
  let reason = null;
  // Three bytes for a byte order mark. A larger file would not be scanned.
  if (Buffer.byteLength(after) + 3 > maxFileSize) reason = REASONS.size;
  else if (!isGoodEdit(source, after, pinned)) reason = REASONS.verify;
  if (reason !== null) return { left: items.map(({ place }) => ({ ...place, code: 'not-editable', reason })) };
  return { file: { path: source.path, absolutePath: source.absolutePath, before: source.text, after, edits, fixed: pinned } };
}

/**
 * Plan the edits for a result of scanUnpinned. Nothing is written. Findings that
 * a baseline knows are left alone and not looked up, except equal copies of a
 * new one.
 *
 * @param {object} result
 * @param {{lookUp: Function}} lookup From createLookup().
 * @param {{branches?: boolean, maxFileSize?: number}} [options]
 * @returns {Promise<{files: object[], fixed: object[], skipped: object[]}>} The form that applyFixes() takes.
 */
export async function planPins(result, lookup, { branches = false, maxFileSize = DEFAULT_CONFIG.maxFileSize } = {}) {
  const byFile = new Map();
  for (const finding of withCopies(result)) {
    if (!byFile.has(finding.file)) byFile.set(finding.file, []);
    byFile.get(finding.file).push(finding);
  }
  const sources = result.files.filter(({ path }) => byFile.has(path)).map((source) => ({ source, items: readPlaces(source, byFile.get(source.path)) }));

  // Each repository and ref once. In this order the tags of v4 also answer v4.1.0.
  const wanted = new Map();
  for (const item of sources.flatMap(({ items }) => items)) {
    if (item.code !== undefined) continue;
    const key = `${item.repository.toLowerCase()}@${item.ref}`;
    if (!wanted.has(key)) wanted.set(key, []);
    wanted.get(key).push(item);
  }
  for (const [, items] of [...wanted].sort(([left], [right]) => compareText(left, right))) {
    const found = await lookup.lookUp(items[0].repository, items[0].ref);
    for (const item of items) {
      if (found.failed !== undefined) Object.assign(item, { code: found.notAsked ? 'not-looked-up' : 'lookup-failed', reason: found.failed });
      else if (found.missing !== undefined) Object.assign(item, { code: 'not-found', reason: found.missing });
      else if (found.kind === 'branch' && !branches) Object.assign(item, { code: 'branch', reason: LEFT.branch });
      else item.found = found;
    }
  }

  const files = [];
  const skipped = [];
  for (const { source, items } of sources) {
    skipped.push(...items.filter(({ code }) => code !== undefined).map(({ place, code, reason }) => ({ ...place, code, reason })));
    const found = items.filter((item) => item.found !== undefined);
    if (found.length === 0) continue;
    const { file, left = [] } = planFile(source, found, maxFileSize);
    if (file !== undefined) files.push(file);
    skipped.push(...left);
  }
  return { files, fixed: files.flatMap((file) => file.fixed).sort(byPosition), skipped: skipped.sort(byPosition) };
}

/** True when every place could be looked up and every file was read. */
export function isPinComplete(plan, result) {
  return result.complete !== false && !plan.skipped.some(({ code }) => UNFINISHED.has(code));
}

/** What was pinned and what was left, for stderr. */
export function formatPinSummary(plan, result, { write, quiet, host, stats }) {
  const out = [];
  const place = (entry) => `${singleLine(entry.file)}:${entry.line}:${entry.column}${entry.uses === null ? '' : ` ${singleLine(entry.uses)}`}`;
  const line = (text) => out.push(`sentinel-lint: ${text}\n`);
  const notAsked = plan.skipped.filter(({ code }) => code === 'not-looked-up').length;
  if (!quiet) {
    // Without --write the diff on stdout shows the same.
    if (write) for (const entry of plan.fixed) line(`pinned ${place(entry)} to ${entry.commit} (${entry.version})`);
    for (const entry of plan.skipped) if (entry.code !== 'not-looked-up') line(`left ${place(entry)}: ${entry.reason}`);
  }
  if (stats.stopped !== null) line(`stopped, ${notAsked} ${plural(notAsked, 'place')} not looked up: ${stats.stopped}`);
  const count = plan.fixed.length;
  const omitted = result.summary.omittedUnchanged;
  line(
    `${write ? 'pinned' : 'would pin'} ${count} ${plural(count, 'place')} in ${plan.files.length} ${plural(plan.files.length, 'file')}, left ${plan.skipped.length}, ${omitted === undefined ? '' : `${omitted} in unchanged files, `}`
      + `${stats.requests} ${plural(stats.requests, 'request')} to ${host}${write || count === 0 ? '' : '. Pass --write to change the files'}`,
  );
  return out.join('') + knownLeftNotice(result, withCopies(result), RULE, 'pin').text;
}

/** The same for programs. `reportVersion` changes when a field changes its meaning. */
export function formatPinJson(plan, result, { write, host, stats }) {
  const common = ({ file, line, column, uses }) => ({ file, line, column, uses });
  const report = {
    tool: { name: 'sentinel-lint', version: VERSION },
    reportVersion: PIN_REPORT_VERSION,
    summary: {
      written: write,
      complete: isPinComplete(plan, result),
      pinned: plan.fixed.length,
      left: plan.skipped.length,
      ...(result.baseline === undefined ? {} : { known: knownLeftNotice(result, withCopies(result), RULE, 'pin').count }),
      ...(result.summary.omittedUnchanged === undefined ? {} : { omittedUnchanged: result.summary.omittedUnchanged }),
      files: plan.files.length,
      host,
      requests: stats.requests,
    },
    pinned: plan.fixed.map((entry) => ({ ...common(entry), kind: entry.kind, commit: entry.commit, version: entry.version })),
    // applyFixes() adds the files that it could not write, without a code.
    left: plan.skipped.map((entry) => ({ ...common(entry), code: entry.code ?? 'not-written', reason: singleLine(entry.reason) })),
    incomplete: result.incomplete.map((reason) => ({ ...reason })),
  };
  return `${escapeJsonLog(JSON.stringify(report, null, 2))}\n`;
}
