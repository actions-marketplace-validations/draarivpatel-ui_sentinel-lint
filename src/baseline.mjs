/**
 * Baseline files: record the findings a project already has, so that only new
 * findings fail a scan.
 *
 * An entry is a finding fingerprint plus the number of findings that share it.
 * The fingerprint ignores line numbers, so findings still match after lines
 * move, and the count makes an extra copy of a recorded mistake new. The file
 * holds no messages or source text.
 */

import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { fingerprintFor } from './reporters/sarif.mjs';
import { RULE_ID_PATTERN } from './rule-api.mjs';
import { compareText as compareStrings, plural } from './text.mjs';

const BASELINE_VERSION = 1;
// Far above any real baseline: 100,000 entries take about 20 MB.
export const MAX_BASELINE_BYTES = 50 * 1024 * 1024;

const FINGERPRINT_PATTERN = /^[0-9a-f]{32}$/;
// Longer names are not from a scan, and they would fill the reports.
const MAX_RULE_ID_LENGTH = 200;
const MAX_FILE_LENGTH = 4096;
const ENTRY_KEYS = Object.freeze(['fingerprint', 'ruleId', 'file', 'count']);

export class BaselineError extends Error {
  constructor(message) {
    super(message);
    this.name = 'BaselineError';
  }
}

function compareEntries(left, right) {
  return (
    compareStrings(left.file ?? '', right.file ?? '') ||
    compareStrings(left.ruleId, right.ruleId) ||
    compareStrings(left.fingerprint, right.fingerprint)
  );
}

/**
 * The finding fingerprint, with a mark when the finding has the lower severity
 * of its rule, because who accepted that has not accepted the higher one.
 * Invalid MCP messages are normalized here as well as in fingerprintFor, so
 * baseline entries written by older versions keep the same hash.
 */
function baselineFingerprint(finding, isLesser = finding.lesser === true) {
  if (isLesser) return createHash('sha256').update(`${baselineFingerprint(finding, false)} lesser`).digest('hex').slice(0, 32);
  if (finding.ruleId !== 'mcp/invalid-config') return fingerprintFor(finding);
  return fingerprintFor({ ...finding, message: finding.message.replace(/ at line \d+, column \d+\.$/, '.') });
}

/**
 * Serialize findings as baseline file text. The same findings always give the
 * same bytes.
 * @param {object[]} findings
 * @returns {string}
 */
export function formatBaseline(findings) {
  const entries = new Map();
  for (const finding of findings) {
    const fingerprint = baselineFingerprint(finding);
    const entry = entries.get(fingerprint);
    if (entry === undefined) {
      entries.set(fingerprint, { fingerprint, ruleId: finding.ruleId, file: finding.file, count: 1 });
    } else {
      entry.count += 1;
    }
  }
  const sorted = [...entries.values()].sort(compareEntries);
  return `${JSON.stringify({ version: BASELINE_VERSION, entries: sorted }, null, 2)}\n`;
}

function hasExactKeys(value, keys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  return Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

/**
 * Parse and validate baseline file text. Error messages never repeat the file
 * content.
 * @param {string} text
 * @param {string} name File name used in error messages.
 * @returns {Map<string, object>} Entries keyed by fingerprint.
 */
function parseBaseline(text, name) {
  const fail = (reason) => {
    throw new BaselineError(`invalid baseline file ${name}: ${reason}`);
  };

  let document;
  try {
    document = JSON.parse(text);
  } catch {
    fail('not valid JSON');
  }
  if (!hasExactKeys(document, ['version', 'entries'])) fail('expected an object with only "version" and "entries"');
  if (document.version !== BASELINE_VERSION) fail(`"version" must be ${BASELINE_VERSION}`);
  if (!Array.isArray(document.entries)) fail('"entries" must be an array');

  const entries = new Map();
  for (const [index, entry] of document.entries.entries()) {
    const at = `entry ${index + 1}`;
    if (!hasExactKeys(entry, ENTRY_KEYS)) fail(`${at} must be an object with only ${ENTRY_KEYS.join(', ')}`);
    if (typeof entry.fingerprint !== 'string' || !FINGERPRINT_PATTERN.test(entry.fingerprint)) {
      fail(`${at}: "fingerprint" must be 32 lowercase hex characters`);
    }
    if (typeof entry.ruleId !== 'string' || entry.ruleId.length > MAX_RULE_ID_LENGTH || !RULE_ID_PATTERN.test(entry.ruleId)) {
      fail(`${at}: "ruleId" must be a rule id`);
    }
    if (entry.file !== null && (typeof entry.file !== 'string' || entry.file === '' || entry.file.length > MAX_FILE_LENGTH || entry.file.startsWith('/'))) {
      fail(`${at}: "file" must be a relative path or null`);
    }
    if (!Number.isSafeInteger(entry.count) || entry.count < 1) fail(`${at}: "count" must be a positive integer`);
    if (entries.has(entry.fingerprint)) fail(`${at} repeats the fingerprint of an earlier entry`);
    entries.set(entry.fingerprint, entry);
  }
  return entries;
}

/**
 * Read a baseline file. Anything wrong with it is an error: a scan never falls
 * back to an empty baseline.
 * @param {string} filePath
 * @param {string} [name] File name used in error messages.
 * @returns {Promise<Map<string, object>>}
 */
export async function loadBaseline(filePath, name = filePath) {
  let text;
  try {
    const stat = await fs.stat(filePath);
    if (!stat.isFile()) throw new BaselineError(`baseline is not a file: ${name}`);
    if (stat.size > MAX_BASELINE_BYTES) throw new BaselineError(`baseline file is larger than 50 MB: ${name}`);
    text = await fs.readFile(filePath, 'utf8');
  } catch (error) {
    if (error instanceof BaselineError) throw error;
    if (error.code === 'ENOENT') throw new BaselineError(`baseline file not found: ${name}`);
    throw new BaselineError(`could not read baseline file ${name}: ${error.code ?? error.message}`);
  }
  return parseBaseline(text, name);
}

/**
 * Compare a scan result with a baseline. The input is not changed: the returned
 * copy marks every finding "unchanged" (known) or "new" and lists the entries
 * that matched fewer findings than recorded. When more findings share a
 * fingerprint than the baseline records, the first ones in engine order are the
 * known ones. An entry for the higher severity of a rule also covers a finding
 * with the lower one, after those with the higher one took their places.
 * @param {object} result Result returned by scan().
 * @param {Map<string, object>} entries Entries from loadBaseline().
 * @returns {object}
 */
export function applyBaseline(result, entries) {
  const matched = new Map();
  const covered = new Set();
  function cover(finding, fingerprint) {
    const entry = entries.get(fingerprint);
    const used = matched.get(fingerprint) ?? 0;
    // Rule and file must agree too, so an edited entry cannot show one file to
    // a reviewer while it hides a finding in another.
    if (entry === undefined || entry.ruleId !== finding.ruleId || entry.file !== finding.file || used >= entry.count) return;
    matched.set(fingerprint, used + 1);
    covered.add(finding);
  }
  for (const finding of result.findings) cover(finding, baselineFingerprint(finding));
  for (const finding of result.findings) if (finding.lesser === true && !covered.has(finding)) cover(finding, baselineFingerprint(finding, false));
  const known = covered.size;
  const findings = result.findings.map((finding) => ({ ...finding, baselineState: covered.has(finding) ? 'unchanged' : 'new' }));

  const stale = [...entries.values()]
    .filter((entry) => (matched.get(entry.fingerprint) ?? 0) < entry.count)
    .sort(compareEntries)
    .map(({ fingerprint, ruleId, file, count }) => ({
      fingerprint,
      ruleId,
      file,
      count,
      matched: matched.get(fingerprint) ?? 0,
    }));

  return { ...result, findings, baseline: { known, new: findings.length - known, stale } };
}

/** Equal findings in one file have the same key and the same baseline entry. */
export const copyKey = (finding) => JSON.stringify([finding.ruleId, finding.file, finding.message]);

export const COPY_LEFT = 'an equal finding in this file was left, and the baseline cannot tell which of them is new';

/**
 * What a repair works on: new findings and their equal copies. The first copies
 * count as known, but any of them can be the new one. So all are repaired, or
 * none when one of them cannot be: with fewer copies left, the baseline would
 * cover the new one and the next scan would pass.
 * @param {object} result
 * @param {object[]} [fresh] The findings to repair, by default all that a baseline does not know.
 * @returns {object[]}
 */
export function withCopies(result, fresh = result.findings.filter((finding) => finding.baselineState !== 'unchanged')) {
  const keys = new Set(fresh.map(copyKey));
  return result.findings.filter((finding) => keys.has(copyKey(finding)));
}

/** Keys of the copies that have to stay, because `isLeft` says so for one of them. */
export function heldCopies(findings, isLeft) {
  const known = new Set(findings.filter((finding) => finding.baselineState === 'unchanged').map(copyKey));
  return new Set(findings.filter(isLeft).map(copyKey).filter((key) => known.has(key)));
}

/** The line about known findings of one rule that a repair did not touch. */
export function knownLeftNotice(result, wanted, ruleId, verb) {
  const worked = new Set(wanted);
  const count = result.findings.filter((finding) => finding.ruleId === ruleId && finding.baselineState === 'unchanged' && !worked.has(finding)).length;
  return { count, text: count === 0 ? '' : `sentinel-lint: left ${count} known ${plural(count, 'finding')} of ${ruleId}, run without --baseline to ${verb} ${count === 1 ? 'it' : 'them'}\n` };
}
