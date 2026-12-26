/**
 * Human readable terminal reporter.
 *
 * Output is grouped by file and ordered the same way as the JSON report. The
 * reporter never truncates findings unless a limit is passed, and it writes to
 * a string so the CLI owns the stream and the tests can assert on the text.
 */

import { singleLine } from '../text.mjs';
import { VERSION } from '../version.mjs';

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

/** A path at the start of a line must not read as a "::command::" of a runner. */
function cleanPath(filePath) {
  const text = clean(filePath);
  return text.trimStart().startsWith('::') ? `./${text}` : text;
}

function plural(count, singular, pluralForm) {
  return count === 1 ? singular : pluralForm ?? `${singular}s`;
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
  let currentFile = null;
  let printed = 0;

  for (const finding of visible) {
    if (finding.file !== currentFile) {
      if (currentFile !== null) out.push('');
      currentFile = finding.file;
      out.push(paint(color, ANSI.bold, cleanPath(currentFile ?? '(repository)')));
    }
    const position = `${finding.line}:${finding.column}`.padEnd(9);
    const severity = finding.severity.toUpperCase().padEnd(8);
    const head = [
      paint(color, ANSI.gray, position),
      paint(color, SEVERITY_COLOR[finding.severity] ?? ANSI.yellow, severity),
      paint(color, ANSI.dim, finding.ruleId),
    ].join(' ');
    const known = finding.baselineState === 'unchanged' ? `${paint(color, ANSI.gray, '[known]')} ` : '';
    out.push(`  ${head}  ${known}${clean(finding.message)}`);
    if (finding.fix !== null) {
      out.push(`  ${' '.repeat(9)} ${paint(color, ANSI.gray, `fix: ${clean(finding.fix)}`)}`);
    }
    printed += 1;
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

  return `${out.join('\n')}\n`;
}
