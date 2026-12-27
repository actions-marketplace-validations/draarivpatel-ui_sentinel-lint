/**
 * Files changed against a git revision, and filtering of scan results.
 *
 * The repository being scanned is hostile input: its .git/config can point at
 * commands that git would execute, so every call pins the dangerous knobs off,
 * never uses a shell, and never lets repository output become an option.
 */

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, readlink } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { reportFolder } from './walk.mjs';

const execFileAsync = promisify(execFile);

const GIT_TIMEOUT_MS = 30000;
const MAX_OUTPUT_BYTES = 64 * 1024 * 1024;
const MAX_BUFFERED_BYTES = 16 * 1024 * 1024;
const PARALLEL_READS = 16;
// Git for Windows reads this name as its null device, but fails on the device
// path that os.devNull gives there.
const NO_FILE = '/dev/null';
// The one rule about a file that is missing. It is reported at the README, so
// the changed list is searched for the places the file could have been.
const MISSING_FILE_RULE = 'repo/missing-security-policy';
const MISSING_FILE_PATHS = ['security.md', '.github/security.md', 'docs/security.md'];
const HEX_OID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/** Arguments pinned before every git command, so a hostile config cannot win. */
const GIT_PINNED = Object.freeze([
  '-c',
  'core.fsmonitor=false',
  '-c',
  `core.hooksPath=${NO_FILE}`,
  '-c',
  'core.untrackedCache=false',
  '-c',
  'core.checkStat=default',
  '-c',
  'core.trustctime=true',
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
async function git(cwd, args, { allowExitOne = false, userConfig = false } = {}) {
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
        // A hook of a linked worktree sets GIT_DIR, and git then takes the
        // folder it starts in for the top one. GIT_INDEX_FILE stays, because
        // "git commit -a" has an index of its own.
        GIT_DIR: undefined,
        GIT_WORK_TREE: undefined,
        GIT_NO_LAZY_FETCH: '1',
        // A replace ref in the repository can put other content behind a commit id.
        GIT_NO_REPLACE_OBJECTS: '1',
        // Neither the user's nor the system wide git config may change what
        // these commands do: a system Git LFS install otherwise rewrites the
        // diff or runs commands of its own.
        ...(userConfig ? {} : { GIT_CONFIG_GLOBAL: NO_FILE, GIT_CONFIG_NOSYSTEM: '1' }),
        GIT_OPTIONAL_LOCKS: '0',
        // The messages below are matched in English.
        LC_ALL: 'C',
        GIT_ALLOW_PROTOCOL: '',
      },
    });
    return stdout;
  } catch (error) {
    if (allowExitOne && error.code === 1) return null;
    throw error;
  }
}

/**
 * The folders of other owners that the user told git to trust. Git reads this
 * setting only from the user's and the system's config, never from the
 * repository, and those two are not read otherwise.
 */
async function trustedFolders() {
  const pinned = [];
  for (const scope of ['--system', '--global']) {
    let output;
    try {
      output = await git(path.dirname(process.execPath), ['config', scope, '-z', '--get-all', 'safe.directory'], { allowExitOne: true, userConfig: true });
    } catch {
      continue;
    }
    // An empty value resets the list, so the order is kept and empty ones stay.
    for (const value of (output ?? '').split('\0').slice(0, -1)) pinned.push('-c', `safe.directory=${value}`);
  }
  return pinned;
}

/** The id that git gives to a file with this content. */
function blobId(algorithm, bytes) {
  return createHash(algorithm).update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
}

/**
 * True when a file has the content of the blob `id`. Line endings that git
 * converted when the file was written, as it does on Windows, do not matter.
 */
async function isCommitted(file, id) {
  const algorithm = id.length === 64 ? 'sha256' : 'sha1';
  try {
    const stat = await lstat(file);
    if (stat.isSymbolicLink()) return blobId(algorithm, Buffer.from(await readlink(file))) === id;
    if (!stat.isFile()) return false;
    if (stat.size > MAX_BUFFERED_BYTES) {
      const hash = createHash(algorithm).update(`blob ${stat.size}\0`);
      for await (const chunk of createReadStream(file)) hash.update(chunk);
      return hash.digest('hex') === id;
    }
    const bytes = await readFile(file);
    if (blobId(algorithm, bytes) === id) return true;
    if (bytes.includes('\r\n')) {
      return blobId(algorithm, Buffer.from(bytes.toString('latin1').replaceAll('\r\n', '\n'), 'latin1')) === id;
    }
    // An editor may have converted a file committed with CRLF to LF.
    if (!bytes.includes('\n')) return false;
    const crlf = Buffer.alloc(bytes.length * 2);
    let used = 0;
    for (const byte of bytes) {
      if (byte === 0x0a) crlf[used++] = 0x0d;
      crlf[used++] = byte;
    }
    return blobId(algorithm, crlf.subarray(0, used)) === id;
  } catch {
    // Deleted, or not readable. Either way it is not what was committed.
    return false;
  }
}

/** The nearest folder at or above `cwd` that holds a .git entry, or null. */
async function repositoryFolder(cwd) {
  for (let folder = path.resolve(cwd); ; folder = path.dirname(folder)) {
    try {
      await lstat(path.join(folder, '.git'));
      return folder;
    } catch {
      if (path.dirname(folder) === folder) return null;
    }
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
 * paths in the form scan() reports them for the same target. A folder that is
 * a repository of its own is one entry that ends with a slash.
 *
 * @param {string} target Folder or file that is scanned.
 * @param {string} [ref] Revision to compare with, default HEAD.
 * @returns {Promise<Set<string>>}
 * @throws {ChangedError} See changedSince().
 */
export async function changedFiles(target, ref = 'HEAD') {
  return (await changedSince(target, ref)).files;
}

/**
 * The same files together with the id of the commit `ref` stood for, so a
 * later scan can compare with that commit after HEAD has moved.
 *
 * @param {string} target
 * @param {string} [ref]
 * @returns {Promise<{commit: string, files: Set<string>}>}
 * @throws {ChangedError} When the ref is invalid, git is missing, this is not
 *   a repository, or the repository configures a filter command that running
 *   the diff could execute.
 */
export async function changedSince(target, ref = 'HEAD') {
  if (typeof ref !== 'string' || ref.length === 0) {
    throw new ChangedError('--changed needs a non-empty revision, for example --changed=HEAD or --changed=main');
  }
  if (ref.startsWith('-')) {
    throw new ChangedError(`refusing revision "${ref}": a revision must not start with "-"`);
  }

  const cwd = await reportFolder(target);
  const resolve = ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`];
  let pinned = [];
  let oid;
  try {
    try {
      oid = (await git(cwd, resolve)).trim();
    } catch (error) {
      if (!/dubious ownership/i.test(error.stderr ?? '')) throw error;
      pinned = await trustedFolders();
      if (pinned.length === 0) throw error;
      oid = (await git(cwd, [...pinned, ...resolve])).trim();
    }
  } catch (error) {
    if (error.code === 'ENOENT') throw new ChangedError('--changed needs git, but no git executable was found');
    const stderr = typeof error.stderr === 'string' ? error.stderr : '';
    if (/not a git repository/i.test(stderr)) {
      throw new ChangedError('--changed needs a git repository, and this path is not inside one');
    }
    if (/needed a single revision|expected commit type|unknown revision|bad revision/i.test(stderr)) {
      throw new ChangedError(`revision "${ref}" does not name a commit`);
    }
    throw gitFailure(error, ref);
  }
  if (!HEX_OID.test(oid)) {
    throw new ChangedError(`revision "${ref}" did not resolve to a commit id`);
  }

  // A clean or process filter is a command from the repository config that git
  // runs on file contents. The scan only reads files, so no scan may ever
  // execute one; refuse instead of hoping no code path reaches it.
  let filterConfig;
  try {
    filterConfig = await git(cwd, [...pinned, 'config', '--name-only', '--get-regexp', '^filter[.]'], { allowExitOne: true });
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

  let staged;
  let untracked;
  let index;
  let tree;
  try {
    const insideTree = (await git(cwd, [...pinned, 'rev-parse', '--is-inside-work-tree'])).trim();
    // core.worktree and core.bare in the repository config can point git at
    // other files than the ones that are scanned.
    const up = (await git(cwd, [...pinned, 'rev-parse', '--show-cdup'])).trim();
    const holder = await repositoryFolder(cwd);
    if (insideTree !== 'true' || (holder !== null && path.resolve(cwd, up) !== holder)) {
      throw new ChangedError('refusing to diff in this repository: its git config names another working tree than the folder that holds .git');
    }
    const cached = ['diff', '--cached', '--relative', '--no-ext-diff', '--no-textconv', '--no-renames', '--ignore-submodules=all'];
    staged = await git(cwd, [...pinned, ...cached, '--name-only', '-z', oid, '--', '.']);
    untracked = await git(cwd, [...pinned, 'ls-files', '--others', '--exclude-standard', '-z', '--', '.']);
    index = await git(cwd, [...pinned, 'ls-files', '-s', '-z', '--', '.']);
    tree = await git(cwd, [...pinned, 'ls-tree', '-r', '-z', oid]);
  } catch (error) {
    if (error instanceof ChangedError) throw error;
    throw gitFailure(error, ref);
  }

  const files = new Set([...parseNullSeparated(staged), ...parseNullSeparated(untracked)]);
  const committed = new Map();
  for (const entry of parseNullSeparated(tree)) {
    const [mode, , id] = entry.split(/[ \t]/, 3);
    committed.set(entry.slice(entry.indexOf('\t') + 1), { mode, id });
  }
  for (const entry of parseNullSeparated(index)) {
    const file = entry.slice(entry.indexOf('\t') + 1);
    // Git would have to run with the config of a submodule to compare it, so
    // the whole folder counts as changed.
    if (entry.startsWith('160000 ')) files.add(`${file}/`);
    else if (!committed.has(file)) files.add(file);
  }
  // Git's own answer can be steered from inside the repository: by flags and
  // copied file times in the index, or by attributes. So the files themselves
  // are compared with the commit.
  const queue = [...committed].filter(([file]) => !files.has(file));
  const worker = async () => {
    for (let next = queue.pop(); next !== undefined; next = queue.pop()) {
      const [file, { mode, id }] = next;
      if (mode === '160000') files.add(`${file}/`);
      else if (file.split('/').includes('..') || !(await isCommitted(path.join(cwd, file), id))) files.add(file);
    }
  };
  await Promise.all(Array.from({ length: PARALLEL_READS }, worker));
  return { commit: oid, files };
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
  // Git and the file system can disagree on the case of a name, and macOS also
  // on how an accent is stored. A name that was scanned as git writes it needs
  // no such guess, so --fix and pin do not touch ci.yml for a changed CI.yml.
  const plain = (name) => name.normalize('NFC').toLowerCase();
  const scanned = new Set((result.files ?? []).map((file) => file.path));
  const names = new Set([...paths].filter((name) => !scanned.has(name)).map(plain));
  const folders = [...names].filter((entry) => entry.endsWith('/'));
  // The slash is added so that a file in the place of a submodule matches too.
  const hits = (file) => typeof file === 'string' && (paths.has(file) || names.has(plain(file)) || folders.some((folder) => `${plain(file)}/`.startsWith(folder)));
  const removed = MISSING_FILE_PATHS.some((file) => names.has(file));
  const kept = [];
  let omitted = 0;
  let omittedRepository = 0;
  for (const finding of result.findings) {
    const wide = finding.ruleId === MISSING_FILE_RULE;
    const inChanged = wide ? removed : hits(finding.file) || (finding.related ?? []).some((entry) => hits(entry.file));
    if (inChanged) kept.push(finding);
    else {
      omitted += 1;
      if (wide || typeof finding.file !== 'string') omittedRepository += 1;
    }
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
      omittedRepository,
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
