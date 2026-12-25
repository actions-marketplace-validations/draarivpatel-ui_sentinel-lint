/**
 * Plain text explanation of one rule, read from the rule reference that ships
 * with the package. The CLI prints what this returns verbatim, so the text
 * must carry no Markdown markup: a model or a user reads it as it is.
 */

import { readFile } from 'node:fs/promises';
import { loadBuiltinRules } from './rules/index.mjs';

const RULES_URL = new URL('../docs/rules.md', import.meta.url);

/** Longest rule id accepted for comparison; longer input is a usage error. */
const MAX_ID_LENGTH = 200;

export class ExplainError extends Error {
  constructor(message, suggestions = []) {
    super(message);
    this.name = 'ExplainError';
    this.suggestions = suggestions;
  }
}

/**
 * Render one Markdown section as plain text. Code examples keep their lines
 * but lose the fences, links keep their text, and inline markup is removed.
 * @param {string} body
 * @returns {string}
 */
function plainText(body) {
  const lines = body.split('\n');
  const out = [];
  for (const line of lines) {
    if (/^\s*```/.test(line)) continue;
    let text = line;
    // [text](target) keeps only the text, inline code loses the backticks.
    text = text.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1');
    text = text.replace(/\*\*([^*]*)\*\*/g, '$1');
    text = text.replace(/`([^`]*)`/g, '$1');
    out.push(text);
  }
  return out.join('\n').replace(/\n{3,}/g, '\n\n').trim();
}

/**
 * Levenshtein distance with a hard bound so a hostile id cannot cost memory.
 * Inputs longer than the bound were rejected before this is called.
 * @param {string} left
 * @param {string} right
 * @returns {number}
 */
function editDistance(left, right) {
  if (left === right) return 0;
  const width = right.length + 1;
  let row = new Array(width);
  for (let column = 0; column < width; column += 1) row[column] = column;
  for (let i = 1; i <= left.length; i += 1) {
    const next = [i];
    for (let j = 1; j < width; j += 1) {
      const cost = left[i - 1] === right[j - 1] ? 0 : 1;
      next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + cost);
    }
    row = next;
  }
  return row[right.length];
}

/**
 * The closest known rule ids, nearest first; ties break alphabetically so the
 * same input always prints the same list.
 * @param {string} id
 * @param {string[]} known
 * @param {number} count
 * @returns {string[]}
 */
export function closestRuleIds(id, known, count = 3) {
  return known
    .map((candidate) => ({ candidate, distance: editDistance(id, candidate) }))
    .sort((a, b) => a.distance - b.distance || (a.candidate < b.candidate ? -1 : a.candidate > b.candidate ? 1 : 0))
    .slice(0, count)
    .map((entry) => entry.candidate);
}

/**
 * Explain one built in rule as plain text: its section of docs/rules.md, the
 * default severity and the comment that ignores one line.
 * @param {string} id Rule id, for example "actions/script-injection".
 * @returns {Promise<string>}
 * @throws {ExplainError} When the id is unknown or malformed.
 */
export async function explainRule(id) {
  if (typeof id !== 'string' || id.length === 0) {
    throw new ExplainError('explain needs a rule id, for example "sentinel-lint explain actions/script-injection"');
  }
  const rules = loadBuiltinRules();
  const known = rules.map((rule) => rule.id).sort();
  if (id.length > MAX_ID_LENGTH) {
    throw new ExplainError(`unknown rule id "${id.slice(0, 80)}..." (longer than ${MAX_ID_LENGTH} characters)`, closestRuleIds(id.slice(0, MAX_ID_LENGTH), known));
  }
  const rule = rules.find((entry) => entry.id === id);
  if (rule === undefined) {
    throw new ExplainError(`unknown rule id "${id}"`, closestRuleIds(id, known));
  }

  let document;
  try {
    document = await readFile(RULES_URL, 'utf8');
  } catch (error) {
    throw new ExplainError(`could not read the rule reference: ${error.code ?? error.message}`);
  }

  const sections = document.split(/^## /m);
  // sections[0] is the preamble. A section heading line must match exactly,
  // so "repo/foo-bar" never explains "repo/foo-bar-extra".
  let body = null;
  for (const section of sections.slice(1)) {
    const newline = section.indexOf('\n');
    const heading = newline === -1 ? section : section.slice(0, newline);
    if (heading.trimEnd() === id) {
      body = newline === -1 ? '' : section.slice(newline + 1);
      break;
    }
  }
  if (body === null) {
    throw new ExplainError(`the rule reference has no section for "${id}"; the documentation may be out of date`);
  }

  const lines = [
    `${id}`,
    `severity: ${rule.severity} (default)`,
    '',
    plainText(body),
    '',
    'ignore one line:',
    `# sentinel-ignore-next-line ${id} -- reason`,
    '',
  ];
  return `${lines.join('\n')}\n`;
}
