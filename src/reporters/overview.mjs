/**
 * What to do first in a long report: the worst findings, one line per rule and
 * one next command. The terminal report and the step summary of the Action
 * share the order. Pure module.
 */

import { severityRank } from '../rule-api.mjs';
import { BUILTIN_RULES } from '../rules/index.mjs';
import { plural, singleLine } from '../text.mjs';
import { scanCommand } from './agent.mjs';

const UNPINNED_ACTION = 'actions/unpinned-action';
export const BASELINE_NAME = 'sentinel-baseline.json';

const isUrgent = (finding) => severityRank(finding.severity) >= severityRank('error');

/** Findings that a baseline does not know. Known ones are nothing to do first. */
export function openFindings(result) {
  return result.findings.filter((finding) => finding.baselineState !== 'unchanged');
}

/** The worst findings first. Those of one severity keep the order of the report. */
export function worstFirst(findings) {
  return [...findings].sort((left, right) => severityRank(right.severity) - severityRank(left.severity));
}

function countBy(items, keyOf) {
  const counts = new Map();
  for (const item of items) {
    const key = keyOf(item);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

/** Every action that is not pinned, with the number of places that use it. */
function countActions(findings, repository) {
  const names = findings.map((finding) => /^Third-party action "([^"]+)"/.exec(finding.message)?.[1]).filter((name) => name !== undefined);
  const own = repository?.toLowerCase();
  const isOwn = (name) => own !== undefined && [`${own}/`, `${own}@`].some((start) => name.toLowerCase().startsWith(start));
  const others = names.filter((name) => !isOwn(name));
  return {
    // Equal counts keep the order of the report, because a sort is stable.
    actions: [...countBy(others, (name) => name)].map(([name, places]) => ({ name, places })).sort((left, right) => right.places - left.places),
    ownPlaces: names.length - others.length,
  };
}

/**
 * One entry per rule, the most severe rule first and then the one with the
 * most findings.
 * @param {object[]} findings
 * @param {string} [repository] owner/name of the scanned repository on github.com, when it is known.
 */
export function countRules(findings, repository) {
  const byRule = new Map();
  for (const finding of worstFirst(findings)) {
    if (!byRule.has(finding.ruleId)) byRule.set(finding.ruleId, []);
    byRule.get(finding.ruleId).push(finding);
  }
  return [...byRule]
    .map(([ruleId, found]) => {
      const [[severity, count], ...lower] = countBy(found, (finding) => finding.severity);
      return {
        ruleId,
        severity,
        count,
        lower: lower.map(([name, number]) => ({ severity: name, count: number })),
        total: found.length,
        ...(ruleId === UNPINNED_ACTION ? countActions(found, repository) : { actions: [], ownPlaces: 0 }),
      };
    })
    .sort((left, right) => severityRank(right.severity) - severityRank(left.severity) || right.count - left.count);
}

/** What comes first: the critical and error findings, or all when there are none. */
export function firstFindings(result) {
  const open = openFindings(result);
  const urgent = open.filter(isUrgent);
  return urgent.length > 0 ? urgent : open;
}

/** Critical and error findings, those of one rule in one file as one entry. */
function urgentPlaces(findings) {
  const places = new Map();
  for (const finding of worstFirst(findings.filter(isUrgent))) {
    const key = JSON.stringify([finding.severity, finding.ruleId, finding.file]);
    const known = places.get(key);
    if (known === undefined) places.set(key, { finding, count: 1 });
    else known.count += 1;
  }
  return [...places.values()];
}

/** True when the settings lowered a rule that is critical or error on its own. */
function hidesUrgent(result, rules) {
  const urgent = new Set(rules.filter(isUrgent).map((rule) => rule.id));
  return result.findings.some((finding) => finding.lesser !== true && !isUrgent(finding) && urgent.has(finding.ruleId));
}

/**
 * The one command that helps most, as a sentence and the command. A baseline
 * records everything that the scan found, so it is only a good advice when the
 * reader has seen all of it and nothing in it is critical.
 * @param {object} result
 * @param {object} [context]
 * @param {object} [context.scan] Normalized scan options, see scanCommand.
 * @param {number} [context.fixable] How many of the first findings --fix can repair.
 * @param {string | null} [context.recorded] Baseline file that this scan writes.
 * @param {boolean} [context.isPartial] The report leaves findings out, or there is a baseline file already.
 * @param {object[]} [context.rules] The rules of the scan with their own severity.
 * @returns {{text: string, command: string} | null}
 */
export function nextStep(result, { scan, fixable = 0, recorded = null, isPartial = false, rules = BUILTIN_RULES } = {}) {
  const hasUrgent = firstFindings(result).some(isUrgent);
  if (scan !== undefined) {
    if (recorded !== null && !isPartial) return { text: 'report only findings that are not in the baseline', command: scanCommand({ ...scan, baseline: recorded }, []) };
    if (fixable > 0) {
      const what = `${fixable} ${hasUrgent ? 'critical or error ' : ''}${plural(fixable, 'finding')}`;
      return { text: `see how --fix would repair ${what}`, command: scanCommand(scan, ['--fix-dry-run']) };
    }
    // Old warnings can wait in a baseline. A critical finding should not end there unread.
    if (!hasUrgent && !isPartial && recorded === null && result.baseline === undefined && !hidesUrgent(result, rules)) {
      return { text: 'record these findings, so that --baseline reports only new ones', command: scanCommand(scan, ['--write-baseline', BASELINE_NAME]) };
    }
  }
  const rule = countRules(openFindings(result)).find(({ ruleId }) => BUILTIN_RULES.some((known) => known.id === ruleId));
  return rule === undefined ? null : { text: 'read what the first rule means and how to fix it', command: `sentinel-lint explain ${rule.ruleId}` };
}

// How much of each list is shown: places, rules and actions. A small screen
// gets the first line that fits.
const SIZES = [[5, 12, 5], [5, 12, 3], [5, 10, 2], [3, 10, 1], [3, 8, 1], [3, 5, 0], [2, 4, 0], [1, 3, 0]];

/**
 * The lines of the overview. `style` paints a part, `fits` tells whether the
 * lines are short enough for the screen, and `width` is its width when known.
 */
export function overviewLines(findings, { style, fits = () => true, width = Infinity, next = null, repository }) {
  const places = urgentPlaces(findings);
  const rules = countRules(findings, repository);
  let lines = [];
  for (const size of SIZES) {
    lines = drawLines(places, rules, { size, style, width, next });
    if (fits(lines)) break;
  }
  return lines;
}

function drawLines(places, rules, { size: [maxPlaces, maxRules, maxActions], style, width, next }) {
  const out = [];
  const severityCell = (severity) => [severity.toUpperCase().padEnd(8), severity];

  if (places.length > 0) {
    out.push(style.title('Fix these first:'));
    for (const { finding, count } of places.slice(0, maxPlaces)) {
      const [cell, severity] = severityCell(finding.severity);
      const place = finding.file === null ? '(repository)' : `${singleLine(finding.file)}:${finding.line}:${finding.column}`;
      const rule = singleLine(finding.ruleId) + (count > 1 ? `, ${count - 1} more in this file` : '');
      // A path is never cut, so that it can be copied.
      const isLong = 2 + cell.length + 2 + place.length + 2 + rule.length > width;
      out.push(`  ${style.severity(severity, cell)}  ${place}${isLong ? '' : `  ${style.dim(rule)}`}`);
      if (isLong) out.push(`  ${' '.repeat(cell.length)}  ${style.dim(rule)}`);
    }
    const rest = places.slice(maxPlaces).reduce((sum, place) => sum + place.count, 0);
    if (rest > 0) out.push(style.dim(`  ${rest} more critical or error ${plural(rest, 'finding')}`));
    out.push('');
  }

  out.push(style.title('Findings by rule:'));
  const digits = Math.max(...rules.map((rule) => String(rule.count).length));
  const indent = ' '.repeat(2 + 8 + 2 + digits + 2);
  for (const rule of rules.slice(0, maxRules)) {
    const [cell, severity] = severityCell(rule.severity);
    const lower = rule.lower.map((entry) => `, ${entry.count} more as ${entry.severity}`).join('');
    const hasList = maxActions > 0 && rule.actions.length + (rule.ownPlaces > 0 ? 1 : 0) > 1;
    let actions = '';
    if (hasList) actions = ', by action:';
    else if (rule.actions.length > 1) actions = `, ${rule.actions.length} actions`;
    out.push(`  ${style.severity(severity, cell)}  ${String(rule.count).padStart(digits)}  ${singleLine(rule.ruleId)}${lower}${actions}`);
    if (!hasList) continue;
    const shown = rule.actions.slice(0, maxActions);
    const room = String(Math.max(rule.ownPlaces, ...shown.map((action) => action.places))).length;
    for (const { name, places: used } of shown) {
      out.push(style.dim(`${indent}${String(used).padStart(room)} ${plural(used, 'place').padEnd(6)}  ${singleLine(name)}`));
    }
    const more = rule.actions.length - shown.length;
    if (more > 0) out.push(style.dim(`${indent}${more} more ${plural(more, 'action')}`));
    if (rule.ownPlaces > 0) out.push(style.dim(`${indent}${String(rule.ownPlaces).padStart(room)} ${plural(rule.ownPlaces, 'place')} with actions of this repository itself`));
  }
  const hidden = rules.length - maxRules;
  if (hidden > 0) out.push(style.dim(`  ${hidden} more ${plural(hidden, 'rule')}`));

  if (next !== null) {
    out.push('', `${style.title('Next,')} ${next.text}:`, `  ${singleLine(next.command)}`);
  }
  return out;
}
