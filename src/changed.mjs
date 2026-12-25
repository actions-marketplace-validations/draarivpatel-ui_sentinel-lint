/**
 * Files changed against a git revision, and filtering of scan results.
 *
 * The repository being scanned is hostile input: its .git/config can point at
 * commands that git would execute, so every call pins the dangerous knobs off,
 * never uses a shell, and never lets repository output become an option.
 */

import { execFile } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const GIT_TIMEOUT_MS = 30000;
const MAX_OUTPUT_BYTES = 64 * 1024 * 1024;
const HEX_OID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/** Arguments pinned before every git command, so a hostile config cannot win. */
const GIT_PINNED = Object.freeze([
  '-c',
  'core.fsmonitor=false',
  '-c',
  `core.hooksPath=${os.devNull}`,
  '-c',
  'core.untrackedCache=false',
]);

export class ChangedError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ChangedError';
  }
}

function gitFailure(error, ref) {
  if (error.code === 'ENOENT') {
    return new ChangedError('--changed needs git, but no git executable was found');
  }
  if (error.killed === true || error.signal === 'SIGTERM') {
    return new ChangedError(`git did not answer within ${GIT_TIMEOUT_MS / 1000} seconds`);
  }
  const stderr = typeof error.stderr === 'string' ? error.stderr.trim().split('\n')[0] : '';
  const detail = stderr.length > 0 && stderr.length < 200 ? `: ${stderr}` : '';
  return new ChangedError(`could not resolve changed files against "${ref}"${detail}`);
}

/**
 * Run git without a shell. Output is bounded and the process has a timeout.
 * @returns {Promise<string>} stdout, or null when git exits with code 1 and
 *   `allowExitOne` is set (the config query uses 1 for "no match").
 */
async function git(cwd, args, { allowExitOne = false } = {}) {
  // Windows looks for a program in the working directory before PATH, so git is
  // never started inside the scanned repository, which could hold a git.exe.
  try {
    const { stdout } = await execFileAsync('git', ['-C', path.resolve(cwd), ...GIT_PINNED, ...args], {
      cwd: path.dirname(process.execPath),
      shell: false,
      timeout: GIT_TIMEOUT_MS,
      maxBuffer: MAX_OUTPUT_BYTES,
      encoding: 'utf8',
      env: {
        ...process.env,
        GIT_NO_LAZY_FETCH: '1',
        // Neither the user's nor the system wide git config may change what
        // these commands do: a system Git LFS install otherwise rewrites the
        // diff or runs commands of its own.
        GIT_CONFIG_GLOBAL: os.devNull,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_OPTIONAL_LOCKS: '0',
        GIT_ALLOW_PROTOCOL: '',
      },
    });
    return stdout;
  } catch (error) {
    if (allowExitOne && error.code === 1) return null;
    throw error;
  }
}

function parseNullSeparated(output) {
  const files = [];
  for (const entry of output.split('\0')) {
    if (entry.length > 0) files.push(entry);
  }
  return files;
}

/**
 * Files changed against `ref`, plus staged and untracked files, as a Set of
 * POSIX style paths relative to `cwd`.
 *
 * @param {string} cwd Directory inside the working tree git runs in.
 * @param {string} [ref] Revision to compare with, default HEAD.
 * @returns {Promise<Set<string>>}
 * @throws {ChangedError} When the ref is invalid, git is missing, this is not
 *   a repository, or the repository configures a filter command that running
 *   the diff could execute.
 */
export async function changedFiles(cwd, ref = 'HEAD') {
  if (typeof ref !== 'string' || ref.length === 0) {
    throw new ChangedError('--changed needs a non-empty revision, for example --changed=HEAD or --changed=main');
  }
  if (ref.startsWith('-')) {
    throw new ChangedError(`refusing revision "${ref}": a revision must not start with "-"`);
  }

  let oid;
  try {
    oid = (await git(cwd, ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`])).trim();
  } catch (error) {
    if (error instanceof ChangedError) throw error;
    if (error.code === 'ENOENT') throw new ChangedError('--changed needs git, but no git executable was found');
    const stderr = typeof error.stderr === 'string' ? error.stderr : '';
    if (/not a git repository/i.test(stderr)) {
      throw new ChangedError('--changed needs a git repository, and this path is not inside one');
    }
    throw new ChangedError(`revision "${ref}" does not name a commit`);
  }
  if (!HEX_OID.test(oid)) {
    throw new ChangedError(`revision "${ref}" did not resolve to a commit id`);
  }

  // A clean or process filter is a command from the repository config that git
  // runs on file contents. The scan only reads files, so no scan may ever
  // execute one; refuse instead of hoping no code path reaches it.
  let filterConfig;
  try {
    filterConfig = await git(cwd, ['config', '--name-only', '--get-regexp', '^filter[.]'], { allowExitOne: true });
  } catch (error) {
    throw gitFailure(error, ref);
  }
  const hostileFilters = (filterConfig ?? '')
    .split('\n')
    .map((line) => line.trim().toLowerCase())
    .filter((line) => /^filter\..+\.(clean|process)$/.test(line));
  if (hostileFilters.length > 0) {
    throw new ChangedError(
      `refusing to diff in this repository: its git config sets a filter command (${hostileFilters[0]}), which running git would execute`,
    );
  }

  const common = ['--relative', '--no-ext-diff', '--no-textconv', '--no-renames', '--ignore-submodules=all'];
  let unstaged;
  let staged;
  let untracked;
  try {
    unstaged = await git(cwd, ['diff', ...common, '--name-only', '-z', oid, '--', '.']);
    staged = await git(cwd, ['diff', '--cached', ...common, '--name-only', '-z', oid, '--', '.']);
    untracked = await git(cwd, ['ls-files', '--others', '--exclude-standard', '-z', '--', '.']);
  } catch (error) {
    throw gitFailure(error, ref);
  }

  const files = new Set();
  for (const output of [unstaged, staged, untracked]) {
    for (const file of parseNullSeparated(output)) files.add(file);
  }
  return files;
}

/**
 * Copy a scan result keeping only findings in `paths`, or with a related
 * location in `paths`. The summary is recounted and carries
 * `omittedUnchanged`; baseline counts are recounted when a baseline ran.
 *
 * @param {object} result Result returned by scan() or applyBaseline().
 * @param {Set<string>} paths Changed POSIX style paths.
 * @returns {object}
 */
export function filterChanged(result, paths) {
  const hits = (file) => typeof file === 'string' && paths.has(file);
  const kept = [];
  let omitted = 0;
  for (const finding of result.findings) {
    const inChanged = hits(finding.file) || (finding.related ?? []).some((entry) => hits(entry.file));
    if (inChanged) kept.push(finding);
    else omitted += 1;
  }

  const bySeverity = {};
  for (const key of Object.keys(result.summary.bySeverity)) bySeverity[key] = 0;
  for (const finding of kept) bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;

  const clone = {
    ...result,
    findings: kept,
    summary: {
      ...result.summary,
      findings: kept.length,
      bySeverity,
      omittedUnchanged: omitted,
    },
  };

  if (result.baseline !== undefined) {
    const known = kept.filter((finding) => finding.baselineState === 'unchanged').length;
    clone.baseline = {
      ...result.baseline,
      known,
      new: kept.length - known,
    };
  }
  return clone;
}
