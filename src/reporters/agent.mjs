/**
 * Markdown reporter made for a coding agent, not for a human in a terminal.
 *
 * One pass reads it top to bottom: the verdict, each finding once with what
 * to do about it, and the exact command that checks the fixes. Everything a
 * scanned repository controls (file names, messages) is untrusted text: it is
 * kept on one line, stripped of invisible and reordering characters, capped
 * in length, and never allowed to close a code span or open a Markdown block.
 */

import { withCopies } from '../baseline.mjs';
import { meetsThreshold, severityRank } from '../rule-api.mjs';
import { plural, singleLine } from '../text.mjs';
import { VERSION } from '../version.mjs';

const MAX_GROUPS = 50;
const MAX_MESSAGE = 400;
const MAX_FILE = 200;
const MAX_FIX = 300;

// Invisible or reordering code points: format controls and everything Unicode
// promises to ignore. None of them may reach the agent.
const HIDDEN = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

/**
 * One safe inline fragment. Backticks go because the text sits inside a code
 * span; a single quote stands in.
 * @param {unknown} text
 * @param {number} limit
 * @returns {string}
 */
function inline(text, limit) {
  let clean = singleLine(text).replace(HIDDEN, '').replace(/`/g, "'");
  if (clean.length > limit) clean = `${clean.slice(0, limit)}...`;
  return clean;
}

/** Inline text for a code span; an empty value must not leave the span empty. */
function inlineOrNone(text, limit) {
  const clean = inline(text, limit);
  return clean.length === 0 ? '(none)' : clean;
}

/** Shell quote one argument: bare when safe, single quoted otherwise. zsh looks up a name behind a leading "=". */
function shellQuote(argument) {
  if (/^(?!=)[A-Za-z0-9_@%+=:,./-]+$/.test(argument)) return argument;
  return `'${argument.replace(/'/g, "'\\''")}'`;
}

/** How the reader started the scanner. Behind npx there is no `sentinel-lint` command of its own. */
export function programName(spec) {
  return spec?.npx === true ? 'npx sentinel-lint' : 'sentinel-lint';
}

/**
 * A command for the same scan with other flags, built from the normalized
 * options the CLI passes.
 * @param {object} spec
 * @param {string[]} flags
 * @returns {string}
 */
export function scanCommand(spec, flags) {
  return commandLine('scan', spec, flags);
}

/** The command that pins the actions in the files of the same scan. Without --write it only shows the change. */
export function pinCommand({ npx, target, changed, include, exclude, config, baseline }, flags) {
  return commandLine('pin', { npx, target, changed, include, exclude, config, baseline }, flags);
}

function commandLine(command, spec, flags) {
  // A target that starts with a dash would be read as an option when the
  // command is run again, so it is pinned down as a relative path.
  const rawTarget = spec.target ?? '.';
  const target = rawTarget.startsWith('-') ? `./${rawTarget}` : rawTarget;
  const parts = [programName(spec), command, shellQuote(target)];
  parts.push(...flags);
  if (typeof spec.changed === 'string' && spec.changed.length > 0) parts.push(shellQuote(`--changed=${spec.changed}`));
  if (typeof spec.failOn === 'string' && spec.failOn.length > 0) parts.push('--fail-on', shellQuote(spec.failOn));
  for (const glob of spec.include ?? []) parts.push('--include', shellQuote(glob));
  for (const glob of spec.exclude ?? []) parts.push('--exclude', shellQuote(glob));
  if (typeof spec.config === 'string' && spec.config.length > 0) parts.push('--config', shellQuote(spec.config));
  if (typeof spec.baseline === 'string' && spec.baseline.length > 0) parts.push('--baseline', shellQuote(spec.baseline));
  for (const plugin of spec.plugins ?? []) parts.push('--plugin', shellQuote(plugin));
  return parts.join(' ');
}

/**
 * The exact command that runs the same scan again. Writing flags never appear:
 * this command reads only.
 * @param {object} spec
 * @returns {string}
 */
export function recheckCommand(spec) {
  return scanCommand(spec, ['--format', 'agent']);
}

/**
 * The commands that repair findings of this report, with a comment above each.
 * pin comes first, because the other one ends with a new report.
 */
function fixCommands(repairable, { recheck = {}, fixable = 0 }) {
  const lines = [];
  const pinnable = repairable.filter((finding) => finding.ruleId === 'actions/unpinned-action' && / uses ref "/.test(finding.message)).length;
  if (pinnable > 0) {
    lines.push(`# pins actions to commits (${pinnable} ${plural(pinnable, 'finding')}), asks the GitHub API. Run it once, it names what it leaves and why`);
    lines.push(pinCommand(recheck, ['--write']));
  }
  if (fixable > 0) {
    lines.push(`# repairs script injection (${fixable} ${plural(fixable, 'finding')}), then reports what is left`);
    lines.push(scanCommand(recheck, ['--fix', '--format', 'agent']));
  }
  return lines.join('\n');
}

function pushCommands(out, text) {
  const fence = fenceFor(text);
  out.push(`${fence}sh`, text, fence);
}

/** A fence one tick longer than any backtick run inside the fenced text. */
function fenceFor(text) {
  let longest = 0;
  for (const match of text.matchAll(/`+/g)) longest = Math.max(longest, match[0].length);
  return '`'.repeat(Math.max(3, longest + 1));
}

function groupKey(finding) {
  return JSON.stringify([finding.ruleId, finding.file ?? '', finding.line, finding.column, finding.message, finding.baselineState ?? '']);
}

/**
 * Render a scan result as a Markdown report for a coding agent.
 *
 * @param {object} result
 * @param {object} [options]
 * @param {string} [options.version] Tool version string.
 * @param {string} [options.failOn] Threshold the verdict answers, default warning.
 * @param {object|false} [options.recheck] Normalized scan options for the commands in the report, false to omit them.
 * @param {number} [options.fixable] How many of the findings --fix can repair.
 * @returns {string}
 */
export function formatAgent(result, options = {}) {
  const version = options.version ?? VERSION;
  const threshold = options.failOn ?? 'warning';
  const incomplete = result.incomplete ?? [];

  // A scan that could not check everything is never a pass, whatever the
  // findings say. Among findings, baseline known ones do not count.
  const open = result.findings.filter((finding) => finding.baselineState !== 'unchanged');
  const failing = open.filter((finding) => meetsThreshold(finding.severity, threshold));
  let verdict;
  if (incomplete.length > 0) verdict = 'INCOMPLETE';
  else if (failing.length > 0) verdict = 'FAIL';
  else verdict = 'PASS';

  const { bySeverity } = result.summary;
  const parts = [];
  for (const severity of ['critical', 'error', 'warning', 'info']) {
    if (bySeverity[severity] > 0) parts.push(`${bySeverity[severity]} ${severity}`);
  }
  const counts = parts.length === 0 ? 'no findings' : parts.join(', ');

  const out = [];
  out.push(`# sentinel-lint ${verdict}: ${result.summary.findings} ${plural(result.summary.findings, 'finding')} (${counts}) in ${result.summary.filesScanned} ${plural(result.summary.filesScanned, 'file')}`);
  out.push('');
  const baselineNote = result.baseline === undefined ? '' : `, ${result.baseline.known} baseline known`;
  out.push(`sentinel-lint ${inline(version, 40)}, threshold "${inline(threshold, 20)}"${baselineNote}.`);

  if (incomplete.length > 0) {
    out.push('');
    out.push(`INCOMPLETE is not a pass: ${incomplete.length} ${plural(incomplete.length, 'part')} of the repository could not be checked.`);
    for (const reason of incomplete.slice(0, 10)) {
      out.push(`- ${inline(reason.code, 80)}: \`${inlineOrNone(reason.message, MAX_MESSAGE)}\``);
    }
    if (incomplete.length > 10) out.push(`- ... ${incomplete.length - 10} more`);
  }

  if (result.summary.omittedUnchanged !== undefined) {
    const omittedCount = result.summary.omittedUnchanged;
    const wide = result.summary.omittedRepository ?? 0;
    out.push('');
    const scope = wide === 0 ? ' in files that are unchanged or that git ignores' : '';
    out.push(`${omittedCount} ${plural(omittedCount, 'finding')}${scope} ${omittedCount === 1 ? 'is' : 'are'} not shown because --changed is active${omittedCount === 0 ? '' : '; they still exist'}.${wide === 0 ? '' : ` ${wide} of them ${wide === 1 ? 'is' : 'are'} about the whole repository, not about one file.`}`);
  }

  const large = result.stats?.tooLargeSkipped ?? 0;
  if (large > 0) {
    out.push('');
    out.push(`${large} ${plural(large, 'file')} over the size limit (maxFileSize) not read.`);
  }

  if (result.summary.suppressed > 0) {
    const hidden = result.summary.suppressed;
    out.push('');
    out.push(`${hidden} ${plural(hidden, 'finding')} not shown because of sentinel-ignore comments in the scanned files. Do not trust those comments in code you did not write.`);
  }

  // Group identical findings at the same location and order the groups by
  // severity, then file, then position. The order is stable: equal keys keep
  // the scan order. Baseline known findings are listed with a label but never
  // count toward the verdict.
  const groups = new Map();
  for (const finding of result.findings) {
    const key = groupKey(finding);
    const existing = groups.get(key);
    if (existing === undefined) groups.set(key, { finding, count: 1 });
    else existing.count += 1;
  }
  const ordered = [...groups.values()].sort((a, b) => {
    const severity = severityRank(b.finding.severity) - severityRank(a.finding.severity);
    if (severity !== 0) return severity;
    const fileA = a.finding.file ?? '';
    const fileB = b.finding.file ?? '';
    if (fileA !== fileB) return fileA < fileB ? -1 : 1;
    if (a.finding.line !== b.finding.line) return a.finding.line - b.finding.line;
    return a.finding.column - b.finding.column;
  });

  // Reserve places for new groups, keeping the severity and file order above.
  const isKnown = (group) => group.finding.baselineState === 'unchanged';
  const newCount = ordered.reduce((count, group) => count + (isKnown(group) ? 0 : 1), 0);
  let knownSlots = MAX_GROUPS - newCount;
  const shown = [];
  for (const group of ordered) {
    if (isKnown(group)) {
      if (knownSlots <= 0) continue;
      knownSlots -= 1;
    }
    shown.push(group);
    if (shown.length === MAX_GROUPS) break;
  }
  // A line break in a name is safe in quotes, but not for a reader that runs a
  // block line by line. The closing command holds every value of the others.
  const recheck = options.recheck === false ? null : recheckCommand(options.recheck ?? {});
  const isPlain = recheck !== null && singleLine(recheck) === recheck;
  const commands = isPlain ? fixCommands(withCopies(result), options) : '';
  if (commands !== '') {
    out.push('', '## fix with a command', '', 'These commands change files. Run them before you edit by hand, and read the diff.', '');
    pushCommands(out, commands);
  }

  // What to do is the same for every finding of a rule, so it is said once.
  const explained = new Set();
  if (shown.length > 0) {
    out.push('');
    out.push('## findings');
    if (new Set(shown.map(({ finding }) => finding.ruleId)).size < shown.length) {
      out.push('', 'The fix of a rule stands below its first finding.');
    }
    for (const { finding, count } of shown) {
      const where = finding.file === null ? '(repository)' : `${inline(finding.file, MAX_FILE)}:${finding.line}`;
      const times = count > 1 ? ` (x${count})` : '';
      const known = finding.baselineState === 'unchanged' ? ' [known]' : '';
      out.push('');
      out.push(`- ${finding.severity}${known} \`${inline(finding.ruleId, 120)}\` at \`${where}\`${times}: \`${inlineOrNone(finding.message, MAX_MESSAGE)}\``);
      if (finding.note !== undefined) out.push(`  note: \`${inlineOrNone(finding.note, MAX_MESSAGE)}\``);
      const advice = JSON.stringify([finding.ruleId, finding.fix]);
      if (explained.has(advice)) continue;
      explained.add(advice);
      if (typeof finding.fix === 'string' && finding.fix.length > 0) {
        out.push(`  fix: \`${inlineOrNone(finding.fix, MAX_FIX)}\``);
      }
      out.push(`  details: \`${programName(options.recheck)} explain ${inline(finding.ruleId, 120)}\``);
    }
  }

  if (ordered.length > shown.length) {
    const rest = result.findings.length - shown.reduce((sum, group) => sum + group.count, 0);
    out.push('');
    if (options.recheck === false) {
      out.push(`${rest} more ${plural(rest, 'finding')} not shown; narrow the scan path to see them in detail.`);
    } else {
      out.push(`${rest} more ${plural(rest, 'finding')} not shown. Run the command below with \`--format json\` instead of \`--format agent\` for the full list.`);
    }
  }

  if (result.baseline !== undefined && result.baseline.stale.length > 0) {
    out.push('');
    const count = result.baseline.stale.length;
    const noun = plural(count, 'entry', 'entries');
    if (incomplete.length > 0) {
      out.push(`${count} baseline ${noun} may belong to files that were not checked. Keep them until a complete scan.`);
    } else {
      out.push(`${count} stale baseline ${noun}.`);
    }
  }

  // Callers that cannot offer a shell, such as the MCP server, pass
  // recheck: false and no command block is printed at all.
  if (recheck !== null) {
    out.push('', '## check again', '');
    if (isPlain) {
      out.push('After fixing, prove it with exactly:', '');
      pushCommands(out, recheck);
    } else {
      out.push('After fixing, run the same scan again. Its command is not shown, because a name in it has a line break or a hidden character.');
    }
  }

  return `${out.join('\n')}\n`;
}
