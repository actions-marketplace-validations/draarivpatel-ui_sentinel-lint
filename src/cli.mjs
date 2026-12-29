/**
 * Command line front end.
 *
 * Exit codes are part of the contract and are asserted by the tests:
 *   0  scan completed and no finding reached the fail threshold
 *   1  at least one finding reached the fail threshold
 *   2  usage error, missing path or invalid configuration
 *   3  unexpected internal error
 *   4  no finding reached the threshold, but part of the repository could not
 *      be checked, so the scan is not a pass
 */

import { promises as fs, realpathSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { applyBaseline, BaselineError, COPY_LEFT, copyKey, formatBaseline, heldCopies, knownLeftNotice, loadBaseline, withCopies } from './baseline.mjs';
import { ChangedError, changedSince, filterChanged } from './changed.mjs';
import { explainRule, ExplainError } from './explain.mjs';
import { serveMcp } from './mcp.mjs';
import { ConfigError, CONFIG_FILE, DEFAULT_CONFIG, loadConfig } from './config.mjs';
import { resolveRules, scan } from './engine.mjs';
import { assertValidGlob } from './globs.mjs';
import { formatReport, REPORTER_NAMES } from './reporters/index.mjs';
import { BASELINE_NAME, firstFindings, nextStep } from './reporters/overview.mjs';
import { formatOmissions, needsOverview } from './reporters/terminal.mjs';
import { readRepositoryName } from './repository-name.mjs';
import { applyFixes, byPosition, FIXABLE_RULE, formatFixDiff, formatFixSummary, planFixes } from './fix.mjs';
import { ApiSettingsError, createLookup, readApiSettings } from './github-refs.mjs';
import { formatPinJson, formatPinSummary, isPinComplete, planPins, scanUnpinned } from './pin.mjs';
import { PluginError, loadPluginRules } from './plugins.mjs';
import { loadBuiltinRules, RULE_COUNT } from './rules/index.mjs';
import { meetsThreshold, SEVERITIES } from './rule-api.mjs';
import { singleLine } from './text.mjs';
import { VERSION } from './version.mjs';
import { isSameFile, writeTarget, writeWithoutLinks } from './write-target.mjs';

export const EXIT_CODES = Object.freeze({ ok: 0, findings: 1, usage: 2, internal: 3, incomplete: 4 });

const COMMANDS = new Set(['scan', 'pin', 'rules', 'explain', 'init', 'mcp', 'help', 'version']);

const HELP = `sentinel-lint ${VERSION}

Usage: sentinel-lint <command> [path] [options]

Commands:
  scan [path]      Scan a repository or file (default command)
  pin [path]       Show how to pin third-party actions to commits. The only command
                   that uses the network: it asks api.github.com for the commits
  rules            List the security rules that are active
  explain <id>     Explain one rule as plain text, with its ignore comment
  mcp [path]       Serve read only scan tools over stdio (Model Context Protocol)
  init [path]      Write a starter ${CONFIG_FILE}
  help             Show this text
  version          Print the version

Scan options:
  --format <name>        terminal, json, sarif or agent (default: terminal)
  --json                 Shorthand for --format json
  --sarif                Shorthand for --format sarif
  -o, --output <file>    Write the report to a file, "-" means stdout
  -c, --config <file>    Use an explicit configuration file
  --fail-on <severity>   info, warning, error, critical, off (default: warning)
  --include <glob>       Only scan paths matching this glob, repeatable
  --exclude <glob>       Skip paths matching this glob, repeatable
  --plugin <file>        Load an extra rule module, repeatable
  --max-findings <n>     Cap the findings printed by the terminal reporter
  -q, --quiet            Print only the summary line
  --baseline <file>      Fail only on findings that are not in this baseline, and
                         let --fix and pin leave the known ones alone
  --changed[=ref]        Report and fail only on findings in files changed
                         against ref (default HEAD), plus staged and untracked
                         files. Use the = form when a path follows the flag
  --write-baseline <file>
                         Record the current findings as a baseline and exit 0
  --fix                  Move untrusted expressions in run: scripts into env:, then
                         report what is left; unclear cases are skipped and listed
  --fix-dry-run          Print the changes --fix would make and write nothing
  --color / --no-color   Force ANSI colors on or off

Pin options (also --baseline, --changed, --include, --exclude, --config, --quiet
and --format json):
  --write                Change the files instead of printing a diff
  --branches             Pin branches such as main too, not only tags
                         GITHUB_TOKEN or GH_TOKEN raises the request limit.
                         GITHUB_API_URL names a GitHub Enterprise server

Init options:
  --force                Overwrite an existing ${CONFIG_FILE}

General:
  -h, --help             Show this text
  -v, --version          Print the version

Exit codes: 0 clean, 1 findings at or above the threshold, 2 usage, config or baseline error, 3 internal error,
4 scan incomplete: a file or rule could not be checked, so the result is not a pass.
--fail-on off always exits 0 after a scan.
pin: 0 nothing left to pin, 1 references that are not pinned, 4 some could not be looked up.
`;

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

const VALUE_FLAGS = new Set([
  'format',
  'output',
  'config',
  'fail-on',
  'max-findings',
  'include',
  'exclude',
  'plugin',
  'baseline',
  'write-baseline',
]);

const BOOLEAN_FLAGS = new Set([
  'json',
  'sarif',
  'terminal',
  'quiet',
  'color',
  'no-color',
  'force',
  'fix',
  'fix-dry-run',
  'write',
  'branches',
  'help',
  'version',
]);

const SHORT_FLAGS = Object.freeze({
  o: 'output',
  c: 'config',
  q: 'quiet',
  h: 'help',
  v: 'version',
});

function toCamel(flag) {
  return flag.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
}

/**
 * Parse a raw argv slice into a normalized option object.
 * @param {string[]} argv Arguments after the executable, without node flags.
 * @returns {object}
 */
export function parseArgv(argv) {
  const options = {
    command: null,
    target: null,
    format: null,
    output: null,
    config: null,
    failOn: null,
    quiet: false,
    color: null,
    maxFindings: null,
    include: [],
    exclude: [],
    plugins: [],
    baseline: null,
    writeBaseline: null,
    changed: null,
    force: false,
    fix: false,
    fixDryRun: false,
    write: false,
    branches: false,
    help: false,
    version: false,
  };

  const positionals = [];
  let index = 0;
  let endOfFlags = false;

  while (index < argv.length) {
    const token = argv[index];
    index += 1;

    if (endOfFlags || token === '-' || !token.startsWith('-')) {
      positionals.push(token);
      continue;
    }

    if (token === '--') {
      endOfFlags = true;
      continue;
    }

    let name;
    let inlineValue = null;
    if (token.startsWith('--')) {
      const body = token.slice(2);
      const equals = body.indexOf('=');
      if (equals === -1) {
        name = body;
      } else {
        name = body.slice(0, equals);
        inlineValue = body.slice(equals + 1);
      }
    } else {
      const short = token.slice(1);
      if (short.length !== 1 || !Object.hasOwn(SHORT_FLAGS, short)) {
        throw new UsageError(`unknown option "${token}"`);
      }
      name = SHORT_FLAGS[short];
    }

    if (name === 'changed') {
      if (inlineValue !== null) {
        if (inlineValue === '') throw new UsageError('option "--changed" needs a revision, for example --changed=HEAD');
        options.changed = inlineValue;
      } else if (index < argv.length && !argv[index].startsWith('-') && argv[index] !== '-') {
        // A bare token after --changed is the revision. When the scan path
        // follows the flag instead, use the unambiguous --changed=ref form.
        options.changed = argv[index];
        index += 1;
      } else {
        options.changed = 'HEAD';
      }
      if (options.changed.startsWith('-')) {
        throw new UsageError(`refusing revision "${options.changed}": a revision must not start with "-"`);
      }
      continue;
    }

    if (BOOLEAN_FLAGS.has(name)) {
      if (inlineValue !== null) throw new UsageError(`option "--${name}" does not take a value`);
      const key = toCamel(name);
      options[key] = true;
      if (name === 'json' || name === 'sarif' || name === 'terminal') options.format = name;
      if (name === 'no-color') options.color = false;
      if (name === 'color') options.color = true;
      continue;
    }

    if (!VALUE_FLAGS.has(name)) {
      throw new UsageError(`unknown option "--${name}"`);
    }

    let value = inlineValue;
    if (value === null) {
      value = argv[index];
      index += 1;
    }
    if (value === undefined) throw new UsageError(`option "--${name}" needs a value`);

    if (name === 'format') {
      if (!REPORTER_NAMES.includes(value)) {
        throw new UsageError(`unknown format "${value}"; expected one of ${REPORTER_NAMES.join(', ')}`);
      }
      options.format = value;
    } else if (name === 'output') {
      options.output = value;
    } else if (name === 'config') {
      options.config = value;
    } else if (name === 'fail-on') {
      if (value !== 'off' && value !== 'none' && !SEVERITIES.includes(value)) {
        throw new UsageError(`--fail-on must be one of ${SEVERITIES.join(', ')}, off or none`);
      }
      options.failOn = value;
    } else if (name === 'max-findings') {
      const parsed = Number(value);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        throw new UsageError('--max-findings must be a positive integer');
      }
      options.maxFindings = parsed;
    } else if (name === 'include' || name === 'exclude') {
      try {
        assertValidGlob(value);
      } catch (error) {
        throw new UsageError(`--${name} contains an invalid glob: ${singleLine(error.message)}`);
      }
      options[name].push(value);
    } else if (name === 'plugin') {
      options.plugins.push(value);
    } else if (name === 'baseline' || name === 'write-baseline') {
      if (value === '' || value === '-') throw new UsageError(`option "--${name}" needs a file path`);
      options[toCamel(name)] = value;
    }
  }

  if (positionals.length > 0 && COMMANDS.has(positionals[0])) {
    options.command = positionals.shift();
  }
  if (positionals.length > 1) {
    const reason = options.command === null ? `: "${positionals[0]}" is not a command, so it was read as the path` : '';
    throw new UsageError(`unexpected extra argument "${positionals[1]}"${reason}`);
  }
  options.target = positionals.length === 1 ? positionals[0] : null;
  options.command = options.command ?? 'scan';

  const readsFiles = options.command === 'scan' || options.command === 'pin';
  if (!readsFiles && (options.include.length > 0 || options.exclude.length > 0)) {
    throw new UsageError('--include and --exclude are only valid for scan and pin');
  }
  if (options.command !== 'scan' && options.plugins.length > 0) {
    throw new UsageError('--plugin is only valid for scan');
  }
  if (!readsFiles && options.baseline !== null) {
    throw new UsageError('--baseline is only valid for scan and pin');
  }
  if (options.command !== 'scan' && options.writeBaseline !== null) {
    throw new UsageError('--write-baseline is only valid for scan');
  }
  if (!readsFiles && options.changed !== null) {
    throw new UsageError('--changed is only valid for scan and pin');
  }
  if (options.baseline !== null && options.writeBaseline !== null) {
    throw new UsageError('--baseline and --write-baseline cannot be used together');
  }
  if (options.command !== 'scan' && (options.fix || options.fixDryRun)) {
    throw new UsageError('--fix and --fix-dry-run are only valid for scan');
  }
  if (options.fix && options.fixDryRun) {
    throw new UsageError('--fix and --fix-dry-run cannot be used together');
  }
  if (options.fixDryRun && (options.output !== null || options.writeBaseline !== null)) {
    throw new UsageError('--fix-dry-run writes no files, so it cannot be used with --output or --write-baseline');
  }
  if (options.fixDryRun && options.format !== null && options.format !== 'terminal') {
    throw new UsageError('--fix-dry-run prints a diff, so it cannot be used with another format');
  }
  if (options.command !== 'pin' && (options.write || options.branches)) {
    throw new UsageError('--write and --branches are only valid for pin');
  }
  if (options.command === 'pin') {
    if (options.output !== null || options.failOn !== null || options.maxFindings !== null) {
      throw new UsageError('--output, --fail-on and --max-findings are not valid for pin');
    }
    if (options.format !== null && options.format !== 'terminal' && options.format !== 'json') {
      throw new UsageError('pin prints a diff or, with --format json, a list. It has no other format');
    }
  }
  if (options.command !== 'init' && options.force) {
    throw new UsageError('--force is only valid for init');
  }

  return options;
}

function write(stream, text) {
  stream.write(text);
}

function summarize(result) {
  const { summary } = result;
  const line = `sentinel-lint: ${summary.findings} ${summary.findings === 1 ? 'finding' : 'findings'} in ${
    summary.filesScanned
  } ${summary.filesScanned === 1 ? 'file' : 'files'}`;
  if (result.baseline === undefined) return line;
  const stale = result.baseline.stale.length;
  return `${line} (${result.baseline.known} known, ${result.baseline.new} new, ${stale} ${result.complete === false ? 'unmatched' : 'stale'} baseline ${
    stale === 1 ? 'entry' : 'entries'
  })`;
}

/**
 * The scanned folder can hold links that somebody else made. One of them must
 * not send a report or a baseline to a file outside of that folder.
 * @returns {Promise<string | null>} Where the write ends up, or null for a file outside of all folders.
 */
async function assertWritesInside(file, name, folders) {
  if (file === null) return null;
  const target = await writeTarget(file);
  let guarded = false;
  for (const folder of folders) {
    const real = await writeTarget(folder);
    const inside = (root, item) => !/^\.\.(?:[\\/]|$)/.test(path.relative(root, item)) && !path.isAbsolute(path.relative(root, item));
    if (!inside(folder, file)) continue;
    guarded = true;
    if (target === null || real === null || !inside(real, target)) {
      throw new UsageError(`${name} goes through a link that leaves ${folder}. Give the path of the real file instead`);
    }
  }
  return guarded ? target : null;
}

/** Write a file. In the given folders, no link is followed that was not checked just before. */
async function writeInside(file, name, folders, text) {
  const target = await assertWritesInside(file, name, folders);
  if (target === null) await fs.writeFile(file, text, 'utf8');
  else if (!(await writeWithoutLinks(target, text))) throw new UsageError(`${name} was replaced by a link while it was written`);
}

/**
 * Findings come first, except those that a baseline knows. Without one, a scan
 * that could not check everything is not a pass, unless the caller asked never
 * to fail.
 */
export function exitCodeFor(result, threshold) {
  if (result.findings.some((finding) => finding.baselineState !== 'unchanged' && meetsThreshold(finding.severity, threshold))) return EXIT_CODES.findings;
  if (result.complete === false && threshold !== 'off' && threshold !== 'none') return EXIT_CODES.incomplete;
  return EXIT_CODES.ok;
}

/** Text for stderr that names what a scan could not check. */
export function incompleteNotice(result, limit = 10) {
  const lines = [`sentinel-lint: scan incomplete, ${result.incomplete.length} ${result.incomplete.length === 1 ? 'part' : 'parts'} could not be checked:`];
  for (const reason of result.incomplete.slice(0, limit)) {
    lines.push(`sentinel-lint:   ${singleLine(reason.code)}: ${singleLine(reason.message)}`);
  }
  if (result.incomplete.length > limit) lines.push(`sentinel-lint:   ... ${result.incomplete.length - limit} more`);
  return `${lines.join('\n')}\n`;
}

/**
 * Plan the edits for some findings of a scan. Equal copies that a baseline
 * cannot tell apart are all repaired or all left. A single file named through a
 * link stays as it is.
 */
async function planScanFixes(target, scanned, wanted, config) {
  let findings = wanted.filter((finding) => finding.ruleId === FIXABLE_RULE);
  const held = [];
  let plan;
  for (;;) {
    plan = planFixes({ ...scanned, findings }, { maxFileSize: config.maxFileSize });
    const place = (entry) => `${entry.file}:${entry.line}:${entry.column}`;
    const reasons = new Map(plan.skipped.map((entry) => [place(entry), entry.reason]));
    const keys = heldCopies(findings, (finding) => reasons.has(place(finding)));
    if (keys.size === 0) break;
    // Without them the plan for the rest can differ, so it is made again.
    for (const finding of findings) {
      const { file, line, column } = finding;
      if (keys.has(copyKey(finding))) held.push({ file, line, column, reason: reasons.get(place(finding)) ?? COPY_LEFT });
    }
    findings = findings.filter((finding) => !keys.has(copyKey(finding)));
  }
  plan.skipped = [...plan.skipped, ...held].sort(byPosition);
  const stat = await fs.lstat(target);
  if (!stat.isSymbolicLink() || (await fs.stat(target)).isDirectory()) return plan;
  const refused = plan.fixed.map(({ file, line, column }) => ({ file, line, column, reason: 'the scan path is a link to a file' }));
  return { files: [], fixed: [], skipped: [...plan.skipped, ...refused] };
}

export async function loadRulesForScan(configResult, cliPlugins) {
  const builtin = loadBuiltinRules();
  const configured = Array.isArray(configResult.config.plugins) ? configResult.config.plugins : [];
  const pluginRules = [];
  if (configured.length > 0) {
    // Config sourced paths are untrusted when the config came from a
    // scanned repository, so they must stay inside the config directory.
    pluginRules.push(...(await loadPluginRules(configured, configResult.configDir)));
  }
  if (cliPlugins.length > 0) {
    // The operator named these paths on the command line, so absolute
    // paths and parent directories are allowed.
    pluginRules.push(
      ...(await loadPluginRules(cliPlugins, configResult.configDir, { allowOutsideConfigDir: true })),
    );
  }
  return [...builtin, ...pluginRules];
}

/** What a command for the same scan has to repeat. */
function scanOptions(options, io) {
  return {
    ...(io.env.npm_command === 'exec' ? { npx: true } : {}),
    target: options.target ?? '.',
    ...(options.changed === null ? {} : { changed: options.changed }),
    include: options.include,
    exclude: options.exclude,
    ...(options.config === null ? {} : { config: options.config }),
    ...(options.baseline === null ? {} : { baseline: options.baseline }),
    plugins: options.plugins,
  };
}

function writeWarnings(io, warnings) {
  for (const warning of warnings) {
    write(io.stderr, `sentinel-lint: warning: ${singleLine(warning)}\n`);
  }
}

async function isFile(file) {
  try {
    await fs.lstat(file);
    return true;
  } catch {
    return false;
  }
}

/** The path to read, and the configuration that belongs to it. */
async function openTarget(options, io) {
  const target = path.resolve(io.cwd, options.target ?? '.');
  let stat;
  try {
    stat = await fs.stat(target);
  } catch {
    throw new UsageError(`${options.command} path not found: ${options.target ?? '.'}`);
  }
  if (!stat.isDirectory() && !stat.isFile()) {
    throw new UsageError(`${options.command} path is not a file or directory: ${options.target ?? '.'}`);
  }

  const configResult = await loadConfig({
    root: stat.isDirectory() ? target : path.dirname(target),
    cwd: io.cwd,
    ...(options.config === null ? {} : { configPath: options.config }),
  });
  writeWarnings(io, configResult.warnings);
  const config = {
    ...configResult.config,
    include: [...configResult.config.include, ...options.include],
    exclude: [...configResult.config.exclude, ...options.exclude],
    failOn: options.failOn ?? configResult.config.failOn,
  };
  return { target, stat, configResult, config };
}

async function commandScan(options, io) {
  const { target, stat, configResult, config } = await openTarget(options, io);

  const resolvePath = (value) => (value === null ? null : path.resolve(io.cwd, value));
  const baselinePath = resolvePath(options.baseline);
  const writeBaselinePath = resolvePath(options.writeBaseline);
  const reportPath = options.output === '-' ? null : resolvePath(options.output);
  const baselineFile = baselinePath ?? writeBaselinePath;
  if (reportPath !== null && baselineFile !== null && (await isSameFile(reportPath, baselineFile))) {
    throw new UsageError('--output and the baseline must be different files');
  }
  const scanFolder = stat.isDirectory() ? target : path.dirname(target);
  const guardedFolders = [scanFolder, io.cwd];
  await assertWritesInside(writeBaselinePath, options.writeBaseline, guardedFolders);
  await assertWritesInside(reportPath, options.output, guardedFolders);
  // Read the baseline before scanning so that a broken one fails fast.
  const baseline = baselinePath === null ? null : await loadBaseline(baselinePath, options.baseline);

  // Resolve the changed file list before any plugin module is loaded: a
  // failure here must not run code the repository or its config named.
  let changedPaths = null;
  let changedCommit = null;
  if (options.changed !== null) {
    ({ commit: changedCommit, files: changedPaths } = await changedSince(target, options.changed));
  }

  const rules = await loadRulesForScan(configResult, options.plugins);
  let scanned = await scan({ root: target, config, rules });
  let fixDiff = null;
  // The baseline runs on the full result so known findings stay known even
  // when --changed later hides them; the filter is the last step.
  const compare = (found) => (baseline === null ? found : applyBaseline(found, baseline));
  const limit = (found) => (changedPaths === null ? found : filterChanged(found, changedPaths));
  if (options.fix || options.fixDryRun) {
    const before = limit(compare(scanned));
    const wanted = withCopies(before);
    let plan = await planScanFixes(target, before, wanted, config);
    if (options.fixDryRun) {
      fixDiff = formatFixDiff(plan.files);
    } else {
      for (const file of plan.files) {
        for (const other of [reportPath, writeBaselinePath]) {
          if (other !== null && (await isSameFile(file.absolutePath, other))) {
            throw new UsageError('the report or baseline would replace a file that --fix changes');
          }
        }
      }
      plan = await applyFixes(await fs.realpath(scanFolder), plan);
      // Report what is on disk now, not what the first scan saw.
      if (plan.files.length > 0) scanned = await scan({ root: target, config, rules });
    }
    write(io.stderr, formatFixSummary(plan, { dryRun: options.fixDryRun, quiet: options.quiet }));
    write(io.stderr, knownLeftNotice(before, wanted, FIXABLE_RULE, 'fix').text);
  }
  const fullResult = compare(scanned);
  const result = limit(fullResult);

  const threshold = config.failOn ?? DEFAULT_CONFIG.failOn;
  const format = options.format ?? 'terminal';
  const { isTTY, rows, columns } = io.stdout;
  const screen = isTTY === true && (options.output === null || options.output === '-') ? { rows, columns } : {};
  let overview = {};
  if (format === 'terminal' && fixDiff === null && !options.quiet && needsOverview(result, screen)) {
    const plan = await planScanFixes(target, result, withCopies(result, firstFindings(result)), config);
    overview = {
      next: nextStep(result, {
        scan: { ...scanOptions(options, io), ...(options.failOn === null ? {} : { failOn: options.failOn }) },
        fixable: plan.fixed.length,
        recorded: options.writeBaseline,
        isPartial: options.changed !== null || options.maxFindings !== null || (options.writeBaseline === null && (await isFile(path.resolve(io.cwd, BASELINE_NAME)))),
        rules,
      }),
      repository: (stat.isDirectory() ? await readRepositoryName(target) : null) ?? undefined,
    };
  }
  const fixable = format === 'agent' && fixDiff === null ? (await planScanFixes(target, result, withCopies(result), config)).fixed.length : 0;
  const report = fixDiff ?? formatReport(format, result, {
    screen,
    ...overview,
    fixable,
    version: VERSION,
    quiet: options.quiet,
    color: options.color ?? undefined,
    failOn: threshold,
    recheck: {
      ...scanOptions(options, io),
      // The commit id, because HEAD moves when the work is committed.
      ...(changedCommit === null ? {} : { changed: changedCommit }),
      failOn: threshold,
    },
    ...(options.maxFindings === null ? {} : { maxFindings: options.maxFindings }),
    ...(configResult.path === null ? {} : { configPath: configResult.path }),
  });

  if (options.output !== null) {
    if (options.output === '-') {
      write(io.stdout, report);
    } else {
      const outputPath = path.resolve(io.cwd, options.output);
      try {
        await writeInside(outputPath, options.output, guardedFolders, report);
      } catch (error) {
        if (error instanceof UsageError) throw error;
        throw new UsageError(`could not write report file ${options.output}: ${error.code ?? error.message}`);
      }
      if (!options.quiet) {
        write(io.stderr, `sentinel-lint: wrote ${format} report to ${path.relative(io.cwd, outputPath) || outputPath}\n`);
      }
    }
  } else {
    write(io.stdout, report);
    if (format !== 'terminal' && !options.quiet) {
      write(io.stderr, `${summarize(result)}\n`);
    }
  }

  if (!result.complete && (fixDiff !== null || format !== 'terminal' || (options.output !== null && options.output !== '-'))) {
    write(io.stderr, incompleteNotice(result));
  }

  if (fixDiff !== null && result.summary.omittedUnchanged !== undefined) {
    write(io.stderr, `sentinel-lint: ${formatOmissions(result.summary)} because --changed is active\n`);
  }

  if (writeBaselinePath !== null) {
    try {
      await writeInside(writeBaselinePath, options.writeBaseline, guardedFolders, formatBaseline(fullResult.findings));
    } catch (error) {
      if (error instanceof UsageError) throw error;
      throw new BaselineError(`could not write baseline file ${options.writeBaseline}: ${error.code ?? error.message}`);
    }
    if (!options.quiet) {
      const count = fullResult.findings.length;
      write(
        io.stderr,
        `sentinel-lint: wrote baseline with ${count} ${count === 1 ? 'finding' : 'findings'} to ${options.writeBaseline}\n`,
      );
    }
    // Every finding is recorded, so only the parts that were not checked are left.
    if (!result.complete) {
      write(io.stderr, 'sentinel-lint: this baseline comes from an incomplete scan, so findings in the parts that could not be checked are not in it\n');
    }
    return exitCodeFor({ ...result, findings: [] }, threshold);
  }

  return exitCodeFor(result, threshold);
}

/**
 * Pin actions. A lookup that failed comes before findings in the exit code,
 * unlike in a scan: the same command can do more when it runs again.
 */
async function commandPin(options, io) {
  const { target, stat, config } = await openTarget(options, io);
  if (!stat.isDirectory() && (await fs.lstat(target)).isSymbolicLink()) {
    throw new UsageError('the pin path is a link to a file. Give the path of the real file instead');
  }
  const lookup = createLookup(readApiSettings(io.env), io.fetch);
  const baseline = options.baseline === null ? null : await loadBaseline(path.resolve(io.cwd, options.baseline), options.baseline);
  const changed = options.changed === null ? null : await changedSince(target, options.changed);
  let result = await scanUnpinned(target, config);
  if (baseline !== null) result = applyBaseline(result, baseline);
  if (changed !== null) result = filterChanged(result, changed.files);
  if (result.rules.length === 0) writeWarnings(io, ['actions/unpinned-action is off in the configuration, so there is nothing to pin']);
  let plan = await planPins(result, lookup, { branches: options.branches, maxFileSize: config.maxFileSize });
  if (options.write) plan = await applyFixes(await fs.realpath(stat.isDirectory() ? target : path.dirname(target)), plan);

  const show = { write: options.write, quiet: options.quiet, host: lookup.host, stats: lookup.stats };
  if (options.format === 'json') write(io.stdout, formatPinJson(plan, result, show));
  else if (!options.write) write(io.stdout, formatFixDiff(plan.files));
  write(io.stderr, formatPinSummary(plan, result, show));
  if (!result.complete) write(io.stderr, incompleteNotice(result));

  if (!isPinComplete(plan, result)) return EXIT_CODES.incomplete;
  const isLeft = plan.skipped.length > 0 || (!options.write && plan.fixed.length > 0);
  return isLeft ? EXIT_CODES.findings : EXIT_CODES.ok;
}

async function commandRules(options, io) {
  const { configResult } = await openTarget(options, io);

  const rules = await loadRulesForScan(configResult, options.plugins);
  const { rules: active, diagnostics } = resolveRules(rules, configResult.config);
  writeWarnings(io, diagnostics.map((entry) => entry.message));

  if (options.format === 'json') {
    write(
      io.stdout,
      `${JSON.stringify(
        active.map((rule) => ({
          id: rule.id,
          title: rule.title,
          severity: rule.severity,
          category: rule.category,
          cwe: rule.cwe,
          owasp: [...(rule.owasp ?? [])],
          scope: rule.scope,
          docsUrl: rule.docsUrl,
        })),
        null,
        2,
      )}\n`,
    );
    return EXIT_CODES.ok;
  }

  const lines = [];
  let currentCategory = null;
  for (const rule of active) {
    if (rule.category !== currentCategory) {
      if (currentCategory !== null) lines.push('');
      currentCategory = rule.category;
      lines.push(`${currentCategory}:`);
    }
    lines.push(`  ${rule.severity.padEnd(8)} ${rule.id.padEnd(40)} ${rule.title}`);
  }
  lines.push('');
  lines.push(`${active.length} active rules (${RULE_COUNT} built in)`);
  write(io.stdout, `${lines.join('\n')}\n`);
  return EXIT_CODES.ok;
}

async function commandMcp(options, io) {
  const target = path.resolve(io.cwd, options.target ?? '.');
  let stat;
  try {
    stat = await fs.stat(target);
  } catch {
    throw new UsageError(`mcp root not found: ${options.target ?? '.'}`);
  }
  if (!stat.isDirectory()) throw new UsageError(`mcp root is not a directory: ${options.target ?? '.'}`);
  await serveMcp({
    root: await fs.realpath(target),
    input: io.stdin ?? process.stdin,
    output: io.stdout,
  });
  return EXIT_CODES.ok;
}

async function commandExplain(options, io) {
  if (options.target === null) {
    write(io.stderr, 'sentinel-lint: explain needs a rule id, for example "sentinel-lint explain actions/script-injection"\n');
    return EXIT_CODES.usage;
  }
  try {
    write(io.stdout, await explainRule(options.target));
    return EXIT_CODES.ok;
  } catch (error) {
    if (error instanceof ExplainError) {
      write(io.stderr, `sentinel-lint: ${singleLine(error.message)}\n`);
      if (error.suggestions.length > 0) {
        write(io.stderr, 'sentinel-lint: closest known ids:\n');
        for (const suggestion of error.suggestions) write(io.stderr, `sentinel-lint:   ${suggestion}\n`);
      }
      return EXIT_CODES.usage;
    }
    throw error;
  }
}

const STARTER_CONFIG = {
  $schema: 'https://raw.githubusercontent.com/draarivpatel-ui/sentinel-lint/main/schemas/sentinelrc.schema.json',
  failOn: 'warning',
  include: [],
  exclude: [],
  rules: {},
  plugins: [],
  trustedActions: [],
  trustedNonRootImages: [],
  trustedArtifactOnlyScratchStages: [],
  trustedActionsLockEnforcement: false,
  lowerTestFindings: true,
};

async function commandInit(options, io) {
  const target = path.resolve(io.cwd, options.target ?? '.');
  let stat;
  try {
    stat = await fs.stat(target);
  } catch {
    throw new UsageError(`init path not found: ${options.target ?? '.'}`);
  }
  if (!stat.isDirectory()) throw new UsageError(`init path is not a directory: ${options.target ?? '.'}`);

  const configPath = path.join(target, CONFIG_FILE);
  if (!options.force) {
    try {
      await fs.stat(configPath);
      throw new UsageError(`${CONFIG_FILE} already exists; pass --force to overwrite it`);
    } catch (error) {
      if (error instanceof UsageError) throw error;
    }
  }

  try {
    await writeInside(configPath, CONFIG_FILE, [target], `${JSON.stringify(STARTER_CONFIG, null, 2)}\n`);
  } catch (error) {
    if (error instanceof UsageError || !error.code) throw error;
    throw new UsageError(`could not write ${CONFIG_FILE}: ${error.code}`);
  }
  write(io.stdout, `sentinel-lint: wrote ${path.relative(io.cwd, configPath) || configPath}\n`);
  return EXIT_CODES.ok;
}

/**
 * Run the CLI.
 *
 * @param {string[]} argv Arguments after the executable.
 * @param {object} [io]
 * @param {NodeJS.WritableStream} [io.stdout]
 * @param {NodeJS.WritableStream} [io.stderr]
 * @param {string} [io.cwd]
 * @param {Record<string, string | undefined>} [io.env] pin reads the address and the token, scan whether npx started it.
 * @param {typeof fetch} [io.fetch] Only pin calls it.
 * @returns {Promise<number>} Exit code.
 */
export async function run(argv, io = {}) {
  const streams = {
    stdout: io.stdout ?? process.stdout,
    stderr: io.stderr ?? process.stderr,
    stdin: io.stdin,
    cwd: io.cwd ?? process.cwd(),
    env: io.env ?? process.env,
    fetch: io.fetch ?? globalThis.fetch,
  };

  let options;
  try {
    options = parseArgv(argv);
  } catch (error) {
    if (error instanceof UsageError) {
      write(streams.stderr, `sentinel-lint: ${error.message}\n\n${HELP}`);
      return EXIT_CODES.usage;
    }
    throw error;
  }

  if (options.version || options.command === 'version') {
    write(streams.stdout, `${VERSION}\n`);
    return EXIT_CODES.ok;
  }
  if (options.help || options.command === 'help') {
    write(streams.stdout, HELP);
    return EXIT_CODES.ok;
  }

  try {
    if (options.command === 'scan') return await commandScan(options, streams);
    if (options.command === 'pin') return await commandPin(options, streams);
    if (options.command === 'rules') return await commandRules(options, streams);
    if (options.command === 'explain') return await commandExplain(options, streams);
    if (options.command === 'mcp') return await commandMcp(options, streams);
    if (options.command === 'init') return await commandInit(options, streams);
    throw new UsageError(`unknown command "${options.command}"`);
  } catch (error) {
    if (
      error instanceof UsageError ||
      error instanceof ConfigError ||
      error instanceof PluginError ||
      error instanceof BaselineError ||
      error instanceof ExplainError ||
      error instanceof ChangedError ||
      error instanceof ApiSettingsError
    ) {
      write(streams.stderr, `sentinel-lint: ${singleLine(error.message)}\n`);
      return EXIT_CODES.usage;
    }
    write(
      streams.stderr,
      `sentinel-lint: internal error: ${singleLine(error && error.stack ? error.stack : error)}\n`,
    );
    return EXIT_CODES.internal;
  }
}

/**
 * Entry point used by bin/sentinel-lint.mjs.
 * @returns {Promise<void>}
 */
export async function main() {
  const code = await run(process.argv.slice(2));
  process.exitCode = code;
}

export { HELP };

/**
 * True when this module was executed directly rather than imported.
 * @param {string} moduleUrl
 * @param {string | undefined} entry
 * @returns {boolean}
 */
export function isDirectInvocation(moduleUrl, entry) {
  if (entry === undefined || entry === null) return false;
  try {
    // Node resolves symbolic links for the module but not for the argument. A
    // plain comparison would skip the whole scan, and the step would pass.
    return realpathSync(fileURLToPath(moduleUrl)) === realpathSync(path.resolve(entry));
  } catch {
    return false;
  }
}
