/**
 * Human readable terminal reporter.
 *
 * Output is grouped by file and ordered the same way as the JSON report. The
 * reporter never truncates findings unless a limit is passed, and it writes to
 * a string so the CLI owns the stream and the tests can assert on the text.
 */

import { plural, singleLine } from '../text.mjs';
import { VERSION } from '../version.mjs';
import { foldFile, groupedLines } from './groups.mjs';
import { isUrgent, nextStep, openFindings, overviewLines } from './overview.mjs';

const ANSI = Object.freeze({
  reset: '\u001b[0m',
  bold: '\u001b[1m',
  dim: '\u001b[2m',
  red: '\u001b[31m',
  yellow: '\u001b[33m',
  cyan: '\u001b[36m',
  magenta: '\u001b[35m',
  gray: '\u001b[90m',
});

const SEVERITY_COLOR = Object.freeze({
  info: ANSI.cyan,
  warning: ANSI.yellow,
  error: ANSI.red,
  critical: ANSI.magenta,
});

function paint(enabled, code, text) {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

/**
 * Neutralize control characters in text that came from a scanned repository.
 * A file name or manifest key can carry ANSI escapes, carriage returns or
 * other terminal control sequences, and the reporter must not execute them.
 */
const clean = singleLine;

const MAX_STALE_SHOWN = 100;

// A log or a file has no height. This many lines are about one page of a log.
const PAGE_ROWS = 50;
const SMALLEST_SCREEN = 24;
const ANSI_CODE = /\u001b\[\d+m/g;

/** Rows that these lines take on a screen of this width. */
function rowsOf(lines, width) {
  return lines.reduce((sum, line) => sum + Math.max(1, Math.ceil(line.replace(ANSI_CODE, '').length / width)), 0);
}

// Below the severity of a finding.
const DETAIL = ' '.repeat(12);

/** Lines of one finding below the name of its file. */
function findingLines(finding, color, { others = [], hasFix = true } = {}) {
  const position = `${finding.line}:${finding.column}`.padEnd(9);
  const severity = finding.severity.toUpperCase().padEnd(8);
  const head = [
    paint(color, ANSI.gray, position),
    paint(color, SEVERITY_COLOR[finding.severity] ?? ANSI.yellow, severity),
    paint(color, ANSI.dim, finding.ruleId),
  ].join(' ');
  const known = finding.baselineState === 'unchanged' ? `${paint(color, ANSI.gray, '[known]')} ` : '';
  const lines = [`  ${head}  ${known}${clean(finding.message)}`, ...others];
  if (finding.note !== undefined) lines.push(`${DETAIL}${paint(color, ANSI.gray, `note: ${clean(finding.note)}`)}`);
  if (hasFix && finding.fix !== null) lines.push(`${DETAIL}${paint(color, ANSI.gray, `fix: ${clean(finding.fix)}`)}`);
  return lines;
}

/** The findings of each file. They are sorted, so those of one file stand together. */
function byFile(findings) {
  const files = [];
  for (const finding of findings) {
    if (files.length > 0 && files.at(-1)[0].file === finding.file) files.at(-1).push(finding);
    else files.push([finding]);
  }
  return files;
}

const hasCritical = (findings) => Number(findings.some((finding) => finding.severity === 'critical'));

/** True when these findings fill more than one screen. */
function isLongList(findings, screen = {}) {
  const limit = screen.rows > 0 ? Math.max(screen.rows, SMALLEST_SCREEN) : PAGE_ROWS;
  const width = screen.columns > 0 ? screen.columns : Infinity;
  let rows = 0;
  let file;
  for (const finding of findings) {
    if (finding.file !== file) rows += file === undefined ? 1 : 2;
    file = finding.file;
    rows += rowsOf(findingLines(finding, false), width);
    if (rows > limit) return true;
  }
  return false;
}

/**
 * True when the findings that a baseline does not know fill more than one
 * screen, so that the report ends with an overview.
 * @param {object} result
 * @param {{rows?: number, columns?: number}} [screen] Unknown for a file or a log.
 */
export function needsOverview(result, screen) {
  return isLongList(openFindings(result), screen);
}

/** A path at the start of a line must not read as a "::command::" of a runner. */
function cleanPath(filePath) {
  const text = clean(filePath);
  return text.trimStart().startsWith('::') ? `./${text}` : text;
}

export function formatOmissions({ omittedUnchanged, omittedRepository = 0 }) {
  if (omittedRepository === 0) return `${omittedUnchanged} in unchanged or ignored files not shown`;
  return `${omittedUnchanged} not shown (${omittedUnchanged - omittedRepository} in unchanged or ignored files, ${omittedRepository} repository-wide)`;
}

/**
 * True when the stream looks like an interactive color terminal and NO_COLOR
 * is not set.
 * @param {{isTTY?: boolean}} [stream]
 * @param {object} [env]
 * @returns {boolean}
 */
export function supportsColor(stream = process.stdout, env = process.env) {
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.FORCE_COLOR === '1') return true;
  return Boolean(stream && stream.isTTY);
}

/**
 * Render a scan result as a terminal report.
 *
 * @param {object} result
 * @param {object} [options]
 * @param {boolean} [options.color] Force color on or off.
 * @param {string} [options.version] Tool version string.
 * @param {number} [options.maxFindings] Cap the number of printed findings.
 * @param {boolean} [options.quiet] Print only the summary line.
 * @param {string} [options.configPath] The config file that was used, printed below the scan root.
 * @param {{rows?: number, columns?: number}} [options.screen] Size of the terminal, when the report goes to one.
 * @param {{text: string, command: string} | null} [options.next] The command to name below a long report.
 * @param {string} [options.repository] owner/name of the scanned repository on github.com, when it is known.
 * @returns {string}
 */
export function formatTerminal(result, options = {}) {
  const color = options.color === undefined ? false : Boolean(options.color);
  const quiet = options.quiet === true;
  const maxFindings = Number.isInteger(options.maxFindings) && options.maxFindings > 0 ? options.maxFindings : Infinity;
  const version = options.version ?? VERSION;
  const out = [];

  if (!quiet) {
    out.push(paint(color, ANSI.bold, `sentinel-lint ${version}`));
    out.push(paint(color, ANSI.gray, `scan root ${clean(result.root)}`));
    if (typeof options.configPath === 'string' && options.configPath.length > 0) {
      out.push(paint(color, ANSI.gray, `config ${clean(options.configPath)}`));
    }
    out.push('');
  }

  // New findings take the capped places first, so known ones cannot push them
  // out of the report. The printed order stays the same.
  const chosen = new Set(
    [
      ...result.findings.filter((finding) => finding.baselineState !== 'unchanged'),
      ...result.findings.filter((finding) => finding.baselineState === 'unchanged'),
    ].slice(0, maxFindings === Infinity ? undefined : maxFindings),
  );
  const visible = quiet ? [] : result.findings.filter((finding) => chosen.has(finding));
  const printed = visible.length;

  const { rows, columns } = options.screen ?? {};
  const style = {
    title: (text) => paint(color, ANSI.bold, text),
    dim: (text) => paint(color, ANSI.gray, text),
    severity: (severity, text) => paint(color, SEVERITY_COLOR[severity] ?? ANSI.yellow, text),
  };
  // In a long report the critical and error findings stand first, the files with a
  // critical one before the others and equal findings of a file as one entry. The
  // rest is one part for each rule.
  const isLong = isLongList(visible, options.screen);
  const width = columns > 0 ? columns : Infinity;
  const alone = isLong ? visible.filter(isUrgent) : visible;
  const grouped = isLong ? visible.filter((finding) => !isUrgent(finding)) : [];
  const explained = new Set();

  const files = byFile(alone);
  // The sort is stable, so the files keep their order otherwise.
  if (isLong) files.sort((left, right) => hasCritical(right) - hasCritical(left));

  for (const findings of files) {
    if (out.at(-1) !== '') out.push('');
    out.push(paint(color, ANSI.bold, cleanPath(findings[0].file ?? '(repository)')));
    const entries = isLong ? foldFile(findings, { indent: DETAIL, width }) : findings.map((finding) => ({ finding, others: [] }));
    for (const { finding, others } of entries) {
      // Most findings of a rule have the same fix, so a long report says each one once.
      const step = JSON.stringify([finding.ruleId, finding.fix]);
      const hasFix = !explained.has(step);
      if (isLong) explained.add(step);
      // One at a time: a call with 100,000 values and more can fail.
      for (const line of findingLines(finding, color, { others, hasFix })) out.push(line);
    }
  }
  if (grouped.length > 0) {
    if (alone.length > 0) out.push('');
    for (const line of groupedLines(grouped, { style, width, repository: options.repository })) out.push(line);
  }

  if (!quiet && result.findings.length > printed) {
    out.push('');
    out.push(
      paint(color, ANSI.gray, `${result.findings.length - printed} more ${plural(
        result.findings.length - printed,
        'finding',
      )} not shown (raise --max-findings to see them)`),
    );
  }

  const stale = result.baseline?.stale ?? [];
  if (!quiet && stale.length > 0) {
    out.push('');
    // A part that was not checked can still hold the finding.
    const partial = (result.incomplete ?? []).length > 0;
    out.push(
      partial
        ? 'Baseline entries that were not found, maybe because the scan is incomplete:'
        : 'Stale baseline entries (remove them or write the baseline again):',
    );
    for (const entry of stale.slice(0, MAX_STALE_SHOWN)) {
      out.push(
        `  ${cleanPath(entry.file ?? '(repository)')}  ${clean(entry.ruleId)}  ${entry.fingerprint}  ${entry.count} recorded, ${entry.matched} found`,
      );
    }
    if (stale.length > MAX_STALE_SHOWN) out.push(`  ... ${stale.length - MAX_STALE_SHOWN} more`);
  }

  if (out.length > 0) out.push('');
  const end = out.length;

  const { bySeverity } = result.summary;
  const parts = [];
  for (const severity of ['critical', 'error', 'warning', 'info']) {
    if (bySeverity[severity] > 0) parts.push(`${bySeverity[severity]} ${severity}`);
  }

  const findingCount = result.summary.findings;
  const summaryParts = [
    `${result.summary.filesScanned} ${plural(result.summary.filesScanned, 'file')} scanned`,
    findingCount === 0
      ? paint(color, ANSI.cyan, 'no findings')
      : `${findingCount} ${plural(findingCount, 'finding')} (${parts.join(', ')})`,
  ];
  if (result.baseline !== undefined) {
    summaryParts.push(`${result.baseline.known} known`, `${result.baseline.new} new`);
    if (stale.length > 0) {
      summaryParts.push(`${stale.length} ${result.complete === false ? 'unmatched' : 'stale'} baseline ${plural(stale.length, 'entry', 'entries')}`);
    }
  }
  if (result.summary.suppressed > 0) {
    summaryParts.push(`${result.summary.suppressed} suppressed`);
  }
  if (result.summary.omittedUnchanged !== undefined) {
    summaryParts.push(formatOmissions(result.summary));
  }
  out.push(summaryParts.join(', '));

  const incomplete = result.incomplete ?? [];
  if (incomplete.length > 0) {
    out.push(paint(color, ANSI.red, `INCOMPLETE SCAN: ${incomplete.length} ${plural(incomplete.length, 'part')} of this repository could not be checked`));
    for (const reason of incomplete.slice(0, quiet ? 3 : 10)) {
      out.push(`  ${clean(reason.code)}: ${clean(reason.message)}`);
    }
    if (incomplete.length > (quiet ? 3 : 10)) out.push(`  ... ${incomplete.length - (quiet ? 3 : 10)} more`);
  }

  const listed = new Set(incomplete.map((reason) => `${reason.code}|${reason.message}`));
  const diagnostics = result.diagnostics.filter((diagnostic) => !listed.has(`${diagnostic.code}|${diagnostic.message}`));
  if (diagnostics.length > 0) {
    out.push(paint(color, ANSI.gray, `${diagnostics.length} ${plural(diagnostics.length, 'diagnostic')}`));
    if (!quiet) {
      for (const diagnostic of diagnostics.slice(0, 10)) {
        out.push(
          paint(
            color,
            ANSI.gray,
            `  ${clean(diagnostic.code)}: ${clean(diagnostic.message)}`,
          ),
        );
      }
      if (diagnostics.length > 10) {
        out.push(paint(color, ANSI.gray, `  ... ${diagnostics.length - 10} more`));
      }
    }
  }

  // A terminal stops at the end of a long report, so the overview stands there.
  if (!quiet && needsOverview(result, options.screen)) {
    // One row stays free for the prompt, and one line is between the parts.
    const room = rows > 0 ? Math.max(rows, SMALLEST_SCREEN) - rowsOf(out.slice(end), width) - 2 : Infinity;
    const lines = overviewLines(openFindings(result), {
      style,
      fits: (drawn) => rowsOf(drawn, width) <= room,
      width,
      next: options.next === undefined ? nextStep(result) : options.next,
      repository: options.repository,
    });
    out.splice(end, 0, ...lines, '');
  }

  return `${out.join('\n')}\n`;
}
