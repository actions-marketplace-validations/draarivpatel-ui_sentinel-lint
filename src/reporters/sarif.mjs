/**
 * SARIF 2.1.0 reporter.
 *
 * The output is a single run whose driver is sentinel-lint itself. Every rule
 * that ran appears in driver.rules, and every finding points at a rule index,
 * a repository relative artifact URI and a 1-based region. GitHub code
 * scanning consumes this document directly.
 *
 * Result ordering follows the engine, which sorts by file, line, column and
 * rule id, so two scans of the same tree produce byte identical output.
 */

import { createHash } from 'node:crypto';
import { escapeJsonLog, singleLine } from '../text.mjs';
import { VERSION } from '../version.mjs';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
const INFORMATION_URI = 'https://github.com/draarivpatel-ui/sentinel-lint';

const LEVEL_BY_SEVERITY = Object.freeze({
  info: 'note',
  warning: 'warning',
  error: 'error',
  critical: 'error',
});

const SECURITY_SEVERITY = Object.freeze({
  info: '0.0',
  warning: '4.0',
  error: '7.0',
  critical: '9.0',
});

// SARIF needs a file, also for a finding about the whole repository.
const REPOSITORY_URI = '.sentinelrc.json';

/**
 * Encode a repository relative path as an artifact URI.
 * Spaces become %20 and backslashes become forward slashes.
 *
 * The result is always relative: a drive letter, a leading slash and any
 * parent directory segments are removed, so a malformed or hostile finding
 * cannot publish an absolute host path into a SARIF log that gets attached
 * to a code scanning alert. It is never empty: a finding about the repository
 * itself gets the address of the configuration file.
 * @param {string} filePath
 * @returns {string}
 */
export function artifactUri(filePath) {
  const normalized = String(filePath)
    .replace(/\\/g, '/')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const uri = normalized
    .split('/')
    .filter((segment) => segment !== '' && segment !== '.' && segment !== '..')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
  return uri === '' ? REPOSITORY_URI : uri;
}

/**
 * Stable fingerprint for a finding. It must not depend on the line number, so
 * a finding that moves down the file is still recognized as the same issue by
 * code scanning alert tracking.
 * @param {object} finding
 * @returns {string}
 */
export function fingerprintFor(finding) {
  const message = finding.ruleId === 'mcp/invalid-config'
    ? finding.message.replace(/ at line \d+, column \d+\.$/, '.')
    : finding.message;
  const material = [finding.ruleId, finding.file ?? '', message].join('\u0000');
  return createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 32);
}

function taxonomyTag(value) {
  return String(value)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function sarifHelpUri(docsUrl) {
  if (docsUrl === null) return null;
  try {
    return new URL(docsUrl).href;
  } catch {
    return `${INFORMATION_URI}/blob/main/${docsUrl}`;
  }
}

function sarifRule(rule) {
  const tags = new Set(['security', rule.category]);
  if (rule.cwe !== null) tags.add(`cwe-${rule.cwe.slice(4).toLowerCase()}`);
  for (const entry of rule.owasp ?? []) {
    const tag = taxonomyTag(entry);
    if (tag.length > 0) tags.add(`owasp-${tag}`);
  }

  const descriptor = {
    id: rule.id,
    name: rule.id.replace(/[^A-Za-z0-9]+/g, '_'),
    shortDescription: { text: rule.title },
    defaultConfiguration: { level: LEVEL_BY_SEVERITY[rule.severity] ?? 'warning' },
    properties: {
      tags: [...tags],
      precision: 'high',
      'security-severity': SECURITY_SEVERITY[rule.severity] ?? '4.0',
    },
  };

  if (rule.rationale.length > 0) {
    descriptor.fullDescription = { text: rule.rationale };
    descriptor.help = { text: rule.fix === null ? rule.rationale : `${rule.rationale}\n\nRemediation: ${rule.fix}` };
  } else if (rule.fix !== null) {
    descriptor.help = { text: `Remediation: ${rule.fix}` };
  }

  if (rule.docsUrl !== null) descriptor.helpUri = sarifHelpUri(rule.docsUrl);
  if (rule.cwe !== null) descriptor.properties.cwe = rule.cwe;
  if ((rule.owasp ?? []).length > 0) descriptor.properties.owasp = [...rule.owasp];

  return descriptor;
}

/** Viewers turn "[text](target)" and "<https://...>" in a message into a link. */
function messageText(text) {
  return singleLine(text).replace(/\]\(/g, '] (').replace(/<(?=[a-z][a-z0-9+.-]*:)/gi, '< ');
}

function sarifLocation(file, line, column, endLine, endColumn) {
  return {
    physicalLocation: {
      artifactLocation: { uri: artifactUri(file ?? '.') },
      region: {
        startLine: line,
        startColumn: column,
        ...(endLine === undefined ? {} : { endLine }),
        ...(endColumn === undefined ? {} : { endColumn }),
      },
    },
  };
}

function sarifResult(finding, ruleIndex) {
  const location = sarifLocation(finding.file, finding.line, finding.column, finding.endLine, finding.endColumn);
  const relatedLocations = (finding.related ?? []).map((entry, index) => ({
    id: index + 1,
    ...sarifLocation(entry.file, entry.line, entry.column, entry.endLine, entry.endColumn),
    message: { text: messageText(entry.message) },
    ...(entry.kind === undefined ? {} : { properties: { kind: entry.kind } }),
  }));

  return {
    ruleId: finding.ruleId,
    ...(ruleIndex === undefined ? {} : { ruleIndex }),
    level: LEVEL_BY_SEVERITY[finding.severity] ?? 'warning',
    message: { text: messageText(finding.note === undefined ? finding.message : `${finding.message} ${finding.note}`) },
    ...(finding.baselineState === undefined ? {} : { baselineState: finding.baselineState }),
    locations: [location],
    ...(relatedLocations.length === 0 ? {} : { relatedLocations }),
    partialFingerprints: {
      'sentinelLintFindingHash/v1': fingerprintFor(finding),
    },
    properties: {
      severity: finding.severity,
      category: finding.category,
      ...(finding.cwe === null ? {} : { cwe: finding.cwe }),
    },
  };
}

/**
 * Convert a scan result into a SARIF 2.1.0 log.
 *
 * @param {object} result Result returned by scan().
 * @param {object} [options]
 * @param {string} [options.version] Driver version string.
 * @param {string} [options.informationUri] Driver information URI.
 * @returns {object}
 */
export function toSarif(result, options = {}) {
  const rules = [...result.rules].sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  const indexById = new Map(rules.map((rule, index) => [rule.id, index]));

  const incomplete = result.incomplete ?? [];
  // The engine caps ordinary diagnostics and incomplete reasons separately.
  // Keep the reason for a failed invocation even after the first cap is full.
  const key = (entry) => JSON.stringify([entry.code, entry.ruleId, entry.message]);
  const missing = new Set(incomplete.map(key));
  const reported = new Set(result.diagnostics.map(key));
  const diagnostics = [...result.diagnostics, ...incomplete.filter((entry) => !reported.has(key(entry)))];
  const notifications = diagnostics.map((diagnostic) => ({
    level: missing.has(key(diagnostic)) ? 'error' : 'warning',
    message: { text: messageText(diagnostic.message) },
    descriptor: { id: diagnostic.code },
    properties: { ...(diagnostic.ruleId === undefined ? {} : { ruleId: diagnostic.ruleId }) },
  }));

  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: 'sentinel-lint',
            version: options.version ?? VERSION,
            informationUri: options.informationUri ?? INFORMATION_URI,
            rules: rules.map(sarifRule),
          },
        },
        invocations: [
          {
            executionSuccessful: result.stats.ruleErrors === 0 && incomplete.length === 0,
            endTimeUtc: new Date(0).toISOString(),
            toolExecutionNotifications: notifications,
            properties: {
              filesScanned: result.summary.filesScanned,
              complete: incomplete.length === 0,
              suppressed: result.summary.suppressed,
            },
          },
        ],
        results: result.findings.map((finding) => sarifResult(finding, indexById.get(finding.ruleId))),
        properties: {
          severityCounts: { ...result.summary.bySeverity },
          suppressed: result.summary.suppressed,
          ...(result.summary.omittedUnchanged === undefined ? {} : { omittedUnchanged: result.summary.omittedUnchanged }),
          ...(result.summary.omittedRepository === undefined ? {} : { omittedRepository: result.summary.omittedRepository }),
          ...(result.baseline === undefined
            ? {}
            : {
                baseline: {
                  known: result.baseline.known,
                  new: result.baseline.new,
                  stale: result.baseline.stale.map((entry) => ({ ...entry })),
                },
              }),
        },
      },
    ],
  };
}

/**
 * Serialize a scan result as SARIF text with a trailing newline.
 * @param {object} result
 * @param {object} [options]
 * @returns {string}
 */
export function formatSarif(result, options = {}) {
  return `${escapeJsonLog(JSON.stringify(toSarif(result, options), null, 2))}\n`;
}
