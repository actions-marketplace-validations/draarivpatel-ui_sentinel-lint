/**
 * The findings of a long text report, one entry for the same finding in many
 * places. Every place is named, so nothing is hidden. Pure module.
 */

import { severityRank } from '../rule-api.mjs';
import { lineStart, plural, singleLine } from '../text.mjs';
import { ownerTest, placeOf, worstFirst } from './overview.mjs';

// What these rules name comes from elsewhere and is used in many files, so the
// name is the entry. For the others it is the file.
const BY_NAME = new Set(['actions/unpinned-action', 'circleci/mutable-orb', 'container/mutable-base-image', 'gitlab/mutable-image-tag', 'mcp/unpinned-npx-package']);
const QUOTED = /"[^"]*"/g;
const WIDEST = 120;
const OWN = 'These actions belong to the owner of this repository. A tag or branch of them can move too.';

function groupBy(items, keyOf) {
  const groups = new Map();
  for (const item of items) {
    const key = keyOf(item);
    const group = groups.get(key);
    if (group === undefined) groups.set(key, [item]);
    else group.push(item);
  }
  return [...groups.values()];
}

/** The names that a shown one says too: itself, "NAME" and "$NAME" for each other, and the ref of "owner/repo@v1". */
function saidBy(name) {
  return [name, `$${name}`, name.replace(/^\$/, ''), name.slice(name.indexOf('@') + 1), name.slice(name.lastIndexOf('@') + 1)];
}

/**
 * The quoted names of each finding of a group, without those that all of its
 * messages share. `all` keeps them, for a group whose message is not shown.
 */
function namesIn(findings, all = false) {
  const quoted = findings.map(({ message }) => singleLine(message).match(QUOTED) ?? []);
  const differs = quoted[0].map((name, index) => all || quoted.some((names) => names[index] !== name));
  return quoted.map((names) => {
    const shown = [];
    const said = new Set();
    names.forEach((name, index) => {
      if (!differs[index] || said.has(name.slice(1, -1))) return;
      shown.push(name);
      for (const other of saidBy(name.slice(1, -1))) said.add(other);
    });
    return shown.join(' ');
  });
}

/** What two findings must share to be one entry. Only quoted names may differ. */
function kindOf(finding) {
  return JSON.stringify([finding.ruleId, finding.severity, finding.baselineState === 'unchanged', finding.message.replace(QUOTED, '""'), finding.note ?? '', finding.fix]);
}

const positionOf = (finding) => `${finding.line}:${finding.column}`;

/** Items with a comma between them, on more lines when they are long. */
function wrapItems(items, indent, width) {
  const lines = [];
  let line = '';
  items.forEach((text) => {
    if (line !== '' && indent.length + line.length + 2 + text.length > width) {
      lines.push(`${indent}${line},`);
      line = `  ${text}`;
    } else {
      line += line === '' ? text : `, ${text}`;
    }
  });
  return [...lines, `${indent}${line}`];
}

function placeLines(findings, names, indent, width) {
  const items = findings.map((finding, index) => `${index === 0 ? placeOf(finding) : positionOf(finding)}${names[index] === '' ? '' : ` ${names[index]}`}`);
  return wrapItems(items, indent, width);
}

/**
 * The findings of one file, equal ones as one entry: the first finding, and the
 * lines that name the places of the others.
 * @param {object[]} findings
 * @param {{indent: string, width?: number}} options
 * @returns {{finding: object, others: string[]}[]}
 */
export function foldFile(findings, { indent, width = WIDEST }) {
  return groupBy(findings, kindOf).map((kind) => {
    const names = namesIn(kind);
    const items = kind.map((finding, index) => (names[index] === '' ? positionOf(finding) : `${positionOf(finding)} ${names[index]}`)).slice(1);
    if (items.length === 0) return { finding: kind[0], others: [] };
    items[0] = `${items.length} more in this file: ${items[0]}`;
    return { finding: kind[0], others: wrapItems(items, indent, Math.min(width, WIDEST)) };
  });
}

/**
 * One part for each rule, the worst and the largest first.
 * @param {object[]} findings
 * @param {{style: object, width?: number, repository?: string}} options
 * @returns {string[]}
 */
export function groupedLines(findings, { style, width = WIDEST, repository }) {
  const out = [];
  const room = Math.min(width, WIDEST);
  const isOwn = ownerTest(repository);
  const rules = groupBy(worstFirst(findings), ({ ruleId, severity }) => `${severity} ${ruleId}`)
    .sort((left, right) => severityRank(right[0].severity) - severityRank(left[0].severity) || right.length - left.length);
  for (const found of rules) {
    const { ruleId, severity, fix } = found[0];
    if (out.length > 0) out.push('');
    out.push(`${style.severity(severity, severity.toUpperCase())}  ${style.title(singleLine(ruleId))}  ${found.length} ${plural(found.length, 'finding')}`);
    // One rule can report several kinds of findings, each with its own text.
    const kinds = groupBy(found, (finding) => `${isOwn(finding)} ${kindOf(finding)}`);
    if (fix !== null) out.push(`  ${style.dim(`fix: ${singleLine(fix)}`)}`);
    for (const kind of kinds) {
      const [first] = kind;
      const known = first.baselineState === 'unchanged' ? `${style.dim('[known]')} ` : '';
      out.push(`  ${known}${isOwn(first) ? OWN : lineStart(first.message)}`);
      if (first.note !== undefined) out.push(`  ${style.dim(`note: ${singleLine(first.note)}`)}`);
      if (first.fix !== fix && first.fix !== null) out.push(`  ${style.dim(`fix: ${singleLine(first.fix)}`)}`);
      const names = namesIn(kind, isOwn(first));
      const items = kind.map((finding, index) => ({ finding, name: names[index] }));
      const byName = BY_NAME.has(ruleId) && names.some((name) => name !== '');
      const parts = byName ? groupBy(items, ({ name }) => name).sort((left, right) => right.length - left.length) : [items];
      for (const part of parts) {
        if (byName) out.push(`    ${part[0].name}, ${part.length} ${plural(part.length, 'place')}`);
        for (const places of groupBy(part, ({ finding }) => finding.file)) {
          const shown = places.map(({ name }) => (byName ? '' : name));
          for (const line of placeLines(places.map(({ finding }) => finding), shown, byName ? '      ' : '    ', room)) out.push(line);
        }
      }
    }
  }
  return out;
}
