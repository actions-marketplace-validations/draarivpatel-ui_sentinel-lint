/**
 * The scan engine: load files, run rules, normalize findings, apply
 * suppressions and produce a deterministic result set.
 *
 * Rules are isolated from each other. A rule that throws, returns junk or
 * points outside the repository produces a diagnostic and the scan continues.
 */

import { getHeapStatistics } from 'node:v8';
import { DEFAULT_CONFIG, isPlainObject } from './config.mjs';
import { matchesAnyGlob } from './globs.mjs';
import { buildIgnoreMap, hasIgnoreMarkers } from './ignore.mjs';
import { withLimits } from './limits.mjs';
import { loadBuiltinRules } from './rules/index.mjs';
import { endWorkflowScan, startWorkflowScan } from './rules/workflow-steps.mjs';
import { dropTrees } from './rules/yaml-file.mjs';
import { compareText as compareStrings, singleLine } from './text.mjs';
import { findUnscannedStarts } from './unscanned-starts.mjs';
import { walkRepository } from './walk.mjs';

const MAX_DIAGNOSTICS = 100;
const MAX_INCOMPLETE_REASONS = 100;
// Diagnostics after which a finding may be missing. Every one of them keeps
// the scan from counting as a pass.
const INCOMPLETE_CODES = new Set([
  'rule-error',
  'rule-match-error',
  'invalid-finding',
  'workflow-parser-work-limit',
  'shell-parser-work-limit',
  'shell-parser-depth-limit',
  'shell-parser-unread',
  'shell-parser-ambiguous',
  'mcp-server-analysis-error',
  'json-depth-limit',
  'yaml-work-limit',
  'call-scan-work-limit',
  'container-secret-work-limit',
  'finding-limit',
]);
const MAX_RELATED_EVIDENCE_PER_FINDING = 64;
const MAX_RELATED_EVIDENCE_PER_SCAN = 512;
// All findings stay in memory until the report is written, and the report is one string,
// which V8 ends at 512 MB. More than these would end the scan without a report.
const MAX_FINDINGS = 300_000;
const FINDING_HEAP_SHARE = 0.4;
const FINDING_BYTES = 2500;
// Lines of files that were split, in characters of text.
const LINES_CACHE_CHARACTERS = 32_000_000;
const RELATED_KIND_PATTERN = /^[a-z0-9/-]+$/;

function normalizeRepoRelative(filePath) {
  if (typeof filePath !== 'string' || filePath.length === 0) return null;
  let normalized = filePath.replace(/\\/g, '/');
  if (normalized.startsWith('./')) normalized = normalized.slice(2);
  if (normalized.startsWith('/')) return null;
  if (/^[a-zA-Z]:/.test(normalized)) return null;
  const segments = normalized.split('/');
  if (segments.includes('..') || segments.includes('')) return null;
  return normalized;
}

/**
 * Apply config severity overrides and turn rules off.
 * @param {object[]} rules
 * @param {object} config
 * @returns {{rules: object[], diagnostics: object[]}}
 */
export function resolveRules(rules, config = {}) {
  const overrides = isPlainObject(config.rules) ? config.rules : {};
  const diagnostics = [];
  const resolved = [];

  for (const rule of rules) {
    const override = Object.hasOwn(overrides, rule.id) ? overrides[rule.id] : undefined;
    if (override === 'off') continue;
    resolved.push(
      typeof override === 'string' && (override !== rule.severity || rule.lesserSeverity !== undefined)
        ? Object.freeze({ ...rule, severity: override, lesserSeverity: undefined })
        : rule,
    );
  }

  const known = new Set(rules.map((rule) => rule.id));
  for (const ruleId of Object.keys(overrides)) {
    if (!known.has(ruleId)) {
      diagnostics.push({
        code: 'unknown-rule',
        message: `configuration references unknown rule "${ruleId}"`,
      });
    }
  }

  resolved.sort((left, right) => compareStrings(left.id, right.id));
  return { rules: resolved, diagnostics };
}

function coerceReport(args) {
  if (args.length === 1 && isPlainObject(args[0])) return args[0];
  const [line, column, message, extra] = args;
  return {
    line,
    column,
    message,
    ...(isPlainObject(extra) ? extra : {}),
  };
}

/** A plugin may assign its own value to a property that is computed on demand. */
function replace(target, name, value) {
  Object.defineProperty(target, name, { value, writable: true, enumerable: true, configurable: true });
}

/**
 * Run a scan.
 *
 * @param {object} [options]
 * @param {string} [options.root] Directory to scan, default process.cwd().
 * @param {object} [options.config] Validated config object.
 * @param {object[]} [options.rules] Rule list, defaults to the built in pack.
 * @param {boolean} [options.pinned] The root is a checked real path; refuse it when a link leads elsewhere by now.
 * @param {number} [options.findingLimit] Most findings of a scan, default 300000 and less when Node.js has little memory.
 * @returns {Promise<object>}
 */
export async function scan(options = {}) {
  const startedAt = Date.now();
  const config = { ...DEFAULT_CONFIG, ...(options.config ?? {}) };
  const rootInput = options.root ?? process.cwd();
  const inputRules = options.rules ?? loadBuiltinRules();

  const walked = await walkRepository(rootInput, {
    include: Array.isArray(config.include) ? config.include : [],
    exclude: Array.isArray(config.exclude) ? config.exclude : [],
    maxFileSize: config.maxFileSize ?? DEFAULT_CONFIG.maxFileSize,
    maxFiles: config.maxFiles ?? DEFAULT_CONFIG.maxFiles,
    pinned: options.pinned === true,
  });

  const { rules: enabledRules, diagnostics: ruleDiagnostics } = resolveRules(inputRules, config);
  const diagnostics = [...walked.diagnostics.map(({ incomplete: _missing, ...entry }) => entry), ...ruleDiagnostics].slice(0, MAX_DIAGNOSTICS);
  const diagnosticKeys = new Set(diagnostics.map((entry) => `${entry.code}|${entry.ruleId ?? ''}|${entry.message}`));
  let truncatedDiagnostics = walked.diagnostics.length + ruleDiagnostics.length - diagnostics.length;
  const incomplete = [];
  for (const entry of walked.diagnostics) noteIncomplete(entry);

  function noteIncomplete({ incomplete: missing, ...entry }) {
    if (missing !== true && !INCOMPLETE_CODES.has(entry.code)) return;
    if (incomplete.length < MAX_INCOMPLETE_REASONS) incomplete.push(entry);
  }

  function pushDiagnostic(entry) {
    const key = `${entry.code}|${entry.ruleId ?? ''}|${entry.message}`;
    if (diagnosticKeys.has(key)) return;
    diagnosticKeys.add(key);
    noteIncomplete(entry);
    if (diagnostics.length >= MAX_DIAGNOSTICS) {
      truncatedDiagnostics += 1;
      return;
    }
    diagnostics.push(entry);
  }

  const filesByPath = new Map(walked.files.map((file) => [file.path, file]));
  const repositoryPaths = walked.files.map((file) => file.path);
  const readRepositoryFile = (filePath) => {
    const normalized = normalizeRepoRelative(filePath);
    if (normalized === null) return null;
    const file = filesByPath.get(normalized);
    return file === undefined ? null : file.text;
  };
  const linesCache = new Map();
  let linesCharacters = 0;
  const ignoreCache = new Map();
  const findingLimit = options.findingLimit ?? Math.min(MAX_FINDINGS, Math.floor((getHeapStatistics().heap_size_limit * FINDING_HEAP_SHARE) / FINDING_BYTES));
  const listed = [];
  // Places in the list by severity, the lowest first.
  const places = { info: [], warning: [], error: [], critical: [] };
  let findingsLeftOut = 0;
  const findingKeys = new Set();
  const stats = { suppressed: 0, ruleErrors: 0 };
  let scanRelatedEvidenceCount = 0;
  // Limits that a shared reader reached, for the case that no rule reports them.
  const readerLimits = new Map();

  function linesFor(file) {
    let lines = linesCache.get(file.path);
    if (lines === undefined) {
      lines = file.text.split('\n');
      linesCharacters += file.text.length;
      if (linesCharacters > LINES_CACHE_CHARACTERS) {
        linesCache.clear();
        linesCharacters = file.text.length;
      }
      linesCache.set(file.path, lines);
    }
    return lines;
  }

  function ignoreFor(filePath) {
    if (ignoreCache.has(filePath)) return ignoreCache.get(filePath);
    const file = filesByPath.get(filePath);
    let ignoreMap = null;
    if (file !== undefined && hasIgnoreMarkers(file.text)) {
      ignoreMap = buildIgnoreMap(file.text);
      if (ignoreMap.unreadLines.length > 0) {
        pushDiagnostic({
          code: 'ignore-without-rule',
          message: `${filePath}:${ignoreMap.unreadLines[0]}: this ignore comment names no rule id such as repo/dangerous-eval, so it suppresses nothing. Put a reason behind "--".`,
        });
      }
    }
    ignoreCache.set(filePath, ignoreMap);
    return ignoreMap;
  }

  function normalizeRelated(rule, partial) {
    if (partial.related === undefined) return [];
    if (!Array.isArray(partial.related)) {
      pushDiagnostic({
        code: 'invalid-related-location',
        ruleId: rule.id,
        message: `rule "${rule.id}" provided related evidence that is not an array`,
      });
      return [];
    }

    const entries = [];
    const seen = new Set();
    let findingCapReported = false;

    for (let index = 0; index < partial.related.length; index += 1) {
      if (entries.length >= MAX_RELATED_EVIDENCE_PER_FINDING) {
        if (!findingCapReported) {
          findingCapReported = true;
          pushDiagnostic({
            code: 'related-evidence-limit',
            ruleId: rule.id,
            message: `rule "${rule.id}" related evidence was capped at ${MAX_RELATED_EVIDENCE_PER_FINDING} entries for one finding`,
          });
        }
        break;
      }
      const candidate = partial.related[index];
      const invalid = (reason) => {
        pushDiagnostic({
          code: 'invalid-related-location',
          ruleId: rule.id,
          message: `rule "${rule.id}" provided invalid related evidence at index ${index}: ${reason}`,
        });
      };

      if (!isPlainObject(candidate)) {
        invalid('entry is not an object');
        continue;
      }
      const filePath = normalizeRepoRelative(candidate.file);
      if (filePath === null || !filesByPath.has(filePath)) {
        invalid('file is not a scanned repository file');
        continue;
      }
      if (!Number.isInteger(candidate.line) || candidate.line <= 0) {
        invalid('line is not a positive integer');
        continue;
      }
      if (!Number.isInteger(candidate.column) || candidate.column <= 0) {
        invalid('column is not a positive integer');
        continue;
      }
      if (typeof candidate.message !== 'string' || candidate.message.trim().length === 0) {
        invalid('message is empty');
        continue;
      }
      if (
        candidate.kind !== undefined &&
        (typeof candidate.kind !== 'string' ||
          candidate.kind.length > 80 ||
          !RELATED_KIND_PATTERN.test(candidate.kind))
      ) {
        invalid('kind contains unsupported characters');
        continue;
      }

      const relatedFile = filesByPath.get(filePath);
      const relatedLines = linesFor(relatedFile);
      const maxLine = Math.max(1, relatedLines.length);
      if (candidate.line > maxLine) {
        invalid(`line ${candidate.line} is beyond the end of ${filePath}`);
        continue;
      }

      const lineText = relatedLines[candidate.line - 1] ?? '';
      const column = Math.min(candidate.column, lineText.length + 1);
      const entry = {
        file: filePath,
        line: candidate.line,
        column,
        message: candidate.message.trim(),
      };

      if (candidate.endLine !== undefined) {
        if (Number.isInteger(candidate.endLine) && candidate.endLine >= entry.line && candidate.endLine <= maxLine) {
          entry.endLine = candidate.endLine;
        }
      }
      if (candidate.endColumn !== undefined) {
        const endLine = entry.endLine ?? entry.line;
        const endLineText = relatedLines[endLine - 1] ?? '';
        if (
          Number.isInteger(candidate.endColumn) &&
          candidate.endColumn > 0 &&
          candidate.endColumn <= endLineText.length + 1 &&
          (endLine > entry.line || candidate.endColumn >= entry.column)
        ) {
          entry.endColumn = candidate.endColumn;
        }
      }
      if (candidate.kind !== undefined) entry.kind = candidate.kind;

      const key = JSON.stringify([
        entry.file,
        entry.line,
        entry.column,
        entry.endLine ?? null,
        entry.endColumn ?? null,
        entry.message,
        entry.kind ?? null,
      ]);
      if (seen.has(key)) continue;
      seen.add(key);
      entries.push(entry);
    }

    return entries;
  }

  function chargeScanEvidence(rule, entries) {
    if (scanRelatedEvidenceCount + entries.length <= MAX_RELATED_EVIDENCE_PER_SCAN) {
      scanRelatedEvidenceCount += entries.length;
      return entries;
    }
    const allowed = Math.max(0, MAX_RELATED_EVIDENCE_PER_SCAN - scanRelatedEvidenceCount);
    scanRelatedEvidenceCount += allowed;
    pushDiagnostic({
      code: 'related-evidence-scan-limit',
      ruleId: rule.id,
      message: `scan related evidence was capped at ${MAX_RELATED_EVIDENCE_PER_SCAN} entries`,
    });
    const firstSurfaceIndex = entries.findIndex((entry) => typeof entry.kind === 'string' && !entry.kind.startsWith('workflow/'));
    if (firstSurfaceIndex > 0 && allowed <= firstSurfaceIndex && allowed > 0) {
      return [...entries.slice(0, allowed - 1), entries[firstSurfaceIndex]];
    }
    return entries.slice(0, allowed);
  }

  /** In a full list a finding takes the place of the last one with the lowest severity below its own. */
  function list(finding, key) {
    if (listed.length - findingsLeftOut >= findingLimit) {
      findingsLeftOut += 1;
      const lowest = Object.keys(places).find((severity) => severity === finding.severity || places[severity].length > 0);
      if (lowest === finding.severity) {
        findingKeys.delete(key);
        listed.push(null);
        return;
      }
      listed[places[lowest].pop()] = null;
    }
    places[finding.severity].push(listed.length);
    listed.push(finding);
  }

  function record(rule, partial, file, lineCount) {
    if (!isPlainObject(partial)) {
      stats.ruleErrors += 1;
      pushDiagnostic({
        code: 'invalid-finding',
        ruleId: rule.id,
        message: `rule "${rule.id}" produced a finding that is not an object`,
      });
      return;
    }

    const message =
      typeof partial.message === 'string' && partial.message.trim().length > 0
        ? partial.message.trim()
        : rule.title;

    let line = Number.isInteger(partial.line) && partial.line > 0 ? partial.line : 1;
    let column = Number.isInteger(partial.column) && partial.column > 0 ? partial.column : 1;

    if (file !== null) {
      const maxLine = Math.max(1, lineCount ?? 1);
      if (line > maxLine) {
        stats.ruleErrors += 1;
        pushDiagnostic({
          code: 'invalid-finding',
          ruleId: rule.id,
          message: `rule "${rule.id}" reported line ${line} in ${file.path}, which only has ${maxLine} lines`,
        });
        return;
      }
      const lineText = (linesFor(file)[line - 1] ?? '');
      if (column > lineText.length + 1) column = lineText.length + 1;
    }

    let findingFile = file === null ? normalizeRepoRelative(partial.file) : file.path;
    if (file === null && partial.file !== undefined && partial.file !== null && findingFile === null) {
      pushDiagnostic({
        code: 'invalid-finding-file',
        ruleId: rule.id,
        message: `rule "${rule.id}" reported an unsafe or absolute file path`,
      });
    }

    // Count unique findings the same way whether they are shown or suppressed.
    const stableRelated = normalizeRelated(rule, partial);
    const relatedKey = stableRelated.length === 0 ? '' : JSON.stringify(stableRelated);
    const key = `${rule.id}|${findingFile ?? ''}|${line}|${column}|${message}|${relatedKey}`;
    if (findingKeys.has(key)) return;
    findingKeys.add(key);

    const ignoreMap = findingFile === null ? null : ignoreFor(findingFile);
    if (ignoreMap !== null && ignoreMap.isSuppressed(line, rule.id)) {
      stats.suppressed += 1;
      return;
    }
    const related = chargeScanEvidence(rule, stableRelated);

    const finding = {
      ruleId: rule.id,
      title: rule.title,
      severity: (partial.lesser === true ? rule.lesserSeverity : undefined) ?? rule.severity,
      category: rule.category,
      cwe: rule.cwe,
      docsUrl: rule.docsUrl,
      fix: rule.fix,
      file: findingFile,
      line,
      column,
      message,
    };

    if (typeof partial.note === 'string' && partial.note.trim() !== '') finding.note = singleLine(partial.note).trim();
    // Kept off every report. A baseline has to tell the two severities apart.
    if (partial.lesser === true && rule.lesserSeverity !== undefined) finding.lesser = true;
    if (related.length > 0) {
      finding.related = related;
    }

    if (Number.isInteger(partial.endLine) && partial.endLine >= line) {
      finding.endLine = partial.endLine;
    }
    if (Number.isInteger(partial.endColumn) && partial.endColumn > 0) {
      finding.endColumn = partial.endColumn;
    }

    list(finding, key);
  }

  function runRuleCheck(rule, ctx, targetFile) {
    const collected = [];
    ctx.report = (...args) => {
      collected.push(coerceReport(args));
    };
    ctx.diagnostic = (code, message) => {
      if (typeof code !== 'string' || code.trim() === '' || typeof message !== 'string' || message.trim() === '') return;
      pushDiagnostic({ code: code.trim(), ruleId: rule.id, message: message.trim() });
    };

    let returned;
    try {
      const note = (code, message) => readerLimits.set(`${code}|${ctx.path}`, { code, path: ctx.path, message });
      returned = withLimits(note, () => rule.check(ctx));
    } catch (error) {
      stats.ruleErrors += 1;
      pushDiagnostic({
        code: 'rule-error',
        ruleId: rule.id,
        message: `rule "${rule.id}" threw: ${error && error.message ? error.message : String(error)}`,
      });
      return;
    }

    if (Array.isArray(returned)) {
      for (const finding of returned) collected.push(finding);
    } else if (returned !== undefined && returned !== null) {
      stats.ruleErrors += 1;
      pushDiagnostic({
        code: 'invalid-finding',
        ruleId: rule.id,
        message: `rule "${rule.id}" returned a non-array value from check()`,
      });
    }

    for (const partial of collected) {
      record(rule, partial, targetFile, targetFile === null ? undefined : linesFor(targetFile).length);
    }
  }

  // Only an input of a workflow that is started by hand can come from such a script.
  const isStartable = walked.workflowsRead && walked.files.some((file) => /^\.github\/workflows\//i.test(file.path) && file.text.includes('workflow_dispatch'));
  const unscanned = isStartable ? await findUnscannedStarts(walked.unscanned, { pinned: options.pinned === true }) : undefined;

  startWorkflowScan();
  for (const rule of enabledRules) {
    if (rule.scope === 'repo') {
      if (walked.rootType === 'file') continue;
      const ctx = {
        path: null,
        file: null,
        text: '',
        lines: [],
        lineCount: 0,
        root: walked.root,
        config,
        files: walked.files,
        workflowsRead: walked.workflowsRead,
        unscanned,
        paths: repositoryPaths,
        read: readRepositoryFile,
        report: () => {},
      };
      runRuleCheck(rule, ctx, null);
      continue;
    }

    for (const file of walked.files) {
      const hasGlobs = rule.appliesTo.length > 0;
      if (hasGlobs && !matchesAnyGlob(file.path, rule.appliesTo)) continue;

      if (rule.match !== null) {
        let matched = false;
        try {
          matched = Boolean(rule.match(file));
        } catch (error) {
          stats.ruleErrors += 1;
          pushDiagnostic({
            code: 'rule-match-error',
            ruleId: rule.id,
            message: `rule "${rule.id}" match() threw on ${file.path}: ${error && error.message ? error.message : String(error)}`,
          });
          continue;
        }
        if (!matched) continue;
      }

      const ctx = {
        path: file.path,
        file,
        text: file.text,
        // Split on demand, because no built in rule needs them and those of all files
        // take much memory.
        get lines() { return linesFor(file); },
        set lines(value) { replace(this, 'lines', value); },
        get lineCount() { return linesFor(file).length; },
        set lineCount(value) { replace(this, 'lineCount', value); },
        root: walked.root,
        config,
        files: walked.files,
        workflowsRead: walked.workflowsRead,
        unscanned,
        paths: repositoryPaths,
        read: readRepositoryFile,
        report: () => {},
      };
      runRuleCheck(rule, ctx, file);
    }
  }

  endWorkflowScan();
  dropTrees(walked.files);

  for (const { code, path: file, message } of readerLimits.values()) {
    const known = incomplete.some((entry) => entry.code === code && (file === null || entry.message.startsWith(`${file}: `)));
    if (!known) pushDiagnostic({ code, message: file === null ? message : `${file}: ${message}` });
  }

  if (findingsLeftOut > 0) {
    // First, because the list of reasons can be full.
    const reason = {
      code: 'finding-scan-limit',
      message: `the report holds ${findingLimit} findings; ${findingsLeftOut} more were left out, those with the lowest severity first. Exclude folders that need no check, or turn off rules that find too much`,
    };
    diagnostics.unshift(reason);
    incomplete.unshift(reason);
    if (incomplete.length > MAX_INCOMPLETE_REASONS) incomplete.pop();
    if (diagnostics.length > MAX_DIAGNOSTICS) {
      diagnostics.pop();
      truncatedDiagnostics += 1;
    }
  }

  const findings = listed.filter((finding) => finding !== null);
  findings.sort((left, right) => {
    const byFile = compareStrings(left.file ?? '', right.file ?? '');
    if (byFile !== 0) return byFile;
    if (left.line !== right.line) return left.line - right.line;
    if (left.column !== right.column) return left.column - right.column;
    const byRule = compareStrings(left.ruleId, right.ruleId);
    if (byRule !== 0) return byRule;
    return compareStrings(left.message, right.message);
  });

  const bySeverity = { info: 0, warning: 0, error: 0, critical: 0 };
  for (const finding of findings) bySeverity[finding.severity] += 1;

  return {
    root: walked.root,
    files: walked.files,
    findings,
    diagnostics,
    diagnosticsTruncated: truncatedDiagnostics,
    complete: incomplete.length === 0,
    incomplete,
    stats: { ...walked.stats, ...stats },
    summary: {
      filesScanned: walked.stats.filesScanned,
      findings: findings.length,
      suppressed: stats.suppressed,
      ruleErrors: stats.ruleErrors,
      diagnostics: diagnostics.length,
      complete: incomplete.length === 0,
      bySeverity,
      durationMs: Date.now() - startedAt,
    },
    rules: enabledRules,
  };
}
