/**
 * Machine readable JSON reporter.
 *
 * The shape is versioned separately from the package version so downstream
 * consumers can pin to it. Fields are ordered deliberately: a diff between two
 * runs shows the numbers first and the findings second.
 */

import { escapeJsonLog, singleLine } from '../text.mjs';
import { VERSION } from '../version.mjs';

export const JSON_REPORT_VERSION = 1;

/**
 * Convert a scan result into a plain serializable object.
 * @param {object} result
 * @param {object} [options]
 * @param {string} [options.version] Tool version string.
 * @returns {object}
 */
export function toJson(result, options = {}) {
  return {
    tool: { name: 'sentinel-lint', version: options.version ?? VERSION },
    reportVersion: JSON_REPORT_VERSION,
    summary: {
      filesScanned: result.summary.filesScanned,
      findings: result.summary.findings,
      suppressed: result.summary.suppressed,
      ruleErrors: result.summary.ruleErrors,
      diagnostics: result.summary.diagnostics,
      complete: (result.incomplete ?? []).length === 0,
      bySeverity: { ...result.summary.bySeverity },
      ...(result.summary.omittedUnchanged === undefined ? {} : { omittedUnchanged: result.summary.omittedUnchanged }),
      ...(result.summary.omittedRepository === undefined ? {} : { omittedRepository: result.summary.omittedRepository }),
    },
    ...(result.baseline === undefined
      ? {}
      : {
          baseline: {
            known: result.baseline.known,
            new: result.baseline.new,
            stale: result.baseline.stale.map((entry) => ({ ...entry })),
          },
        }),
    findings: result.findings.map((finding) => ({
      ruleId: finding.ruleId,
      severity: finding.severity,
      category: finding.category,
      cwe: finding.cwe,
      file: finding.file,
      line: finding.line,
      column: finding.column,
      message: finding.message,
      ...(finding.note === undefined ? {} : { note: singleLine(finding.note) }),
      ...(finding.baselineState === undefined ? {} : { baselineState: finding.baselineState }),
      related: (finding.related ?? []).map((entry) => ({ ...entry })),
      fix: finding.fix,
      docsUrl: finding.docsUrl,
    })),
    diagnostics: result.diagnostics.map((diagnostic) => ({
      code: diagnostic.code,
      ...(diagnostic.ruleId === undefined ? {} : { ruleId: diagnostic.ruleId }),
      message: diagnostic.message,
    })),
    incomplete: (result.incomplete ?? []).map((reason) => ({ ...reason })),
    rules: result.rules.map((rule) => ({
      id: rule.id,
      severity: rule.severity,
      category: rule.category,
      cwe: rule.cwe,
      owasp: [...(rule.owasp ?? [])],
      title: rule.title,
    })),
  };
}

/**
 * Serialize a scan result as JSON text with a trailing newline.
 * @param {object} result
 * @param {object} [options]
 * @returns {string}
 */
export function formatJson(result, options = {}) {
  return `${escapeJsonLog(JSON.stringify(toJson(result, options), null, 2))}\n`;
}
