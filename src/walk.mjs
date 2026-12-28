/**
 * Deterministic, symlink-safe repository walker.
 *
 * Safety properties:
 *   - symbolic links are never followed, so a link to /etc or a browser
 *     profile cannot pull content into a scan. A link with the name of an
 *     instruction file gets the text of its target only when the walk already
 *     read that target inside the scan root;
 *   - every resolved path must stay inside the scan root;
 *   - workflows, Dockerfiles, agent and MCP files are read before anything
 *     else, so a file limit cannot hide them;
 *   - binary files and oversized files are skipped by default;
 *   - whatever leaves the scan incomplete is a diagnostic with incomplete set;
 *   - traversal order and the final file list are sorted, which keeps rule
 *     output and golden tests stable.
 */

import { isUtf8 } from 'node:buffer';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { getHeapStatistics } from 'node:v8';
import { DEFAULT_CONFIG } from './config.mjs';
import { matchesAnyGlob } from './globs.mjs';
import { isTooManyOpen, retryOpen } from './open-files.mjs';
import { isDockerfile, securitySurface } from './surfaces.mjs';
import { compareText as compareStrings } from './text.mjs';

export const DEFAULT_SKIP_DIRS = Object.freeze([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'bower_components',
  '.venv',
  'venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  '.ruff_cache',
  '.cache',
  'coverage',
  '.nyc_output',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'dist',
  'build',
  'out',
  'target',
  'vendor',
  '.terraform',
  '.turbo',
  '.parcel-cache',
]);

const SKIP_FILES = new Set(['.DS_Store', 'Thumbs.db']);

// Names such as build or dist are ordinary folders below .github/actions.
// A workflow, or a folder with all of them.
const WORKFLOW_PATH = /^\.github(?:\/workflows(?:\/[^/]+\.ya?ml)?)?$/i;
const GITHUB_SKIP_DIRS = new Set(['.git', 'node_modules']);
// A build folder is often source that holds Dockerfiles, and often output. Only
// its Dockerfiles are read, so bundles and copied manifests stay out. Folders in
// it that are too deep or cannot be listed are left out without a diagnostic, or
// ordinary output would make a scan incomplete. Too many open files are no fault of
// the folder, so that is reported.
const DOCKERFILE_ONLY_DIR = 'build';
// Read early as well, or a file limit would report a policy that exists as missing.
const POLICY_FILE = /^(?:\.github\/|docs\/)?security\.md$/i;
const MAX_ENTRIES = 1_000_000;
// The texts of all files stay in memory, so they have a limit too: 1 GB, and more
// only when maxFiles is raised above its default. Trees, findings and the report
// need the rest of the memory that Node.js has, so with little of it the limit is lower.
const TEXT_BYTES_PER_FILE = 10_000;
const TEXT_HEAP_SHARE = 0.4;
const SAMPLE_BYTES = 8192;
// Most of the time to read a small file or a folder is waiting for the disk, so many are
// read at the same time. A larger file waits for its turn, so 8 MB at most are read and
// not yet used. What fails is read again in its turn, with no other read of this scan beside
// it. When too many files are open, that read waits for other programs and scans, and this
// scan reads one file or folder after the other from then on.
const READ_AHEAD_FILES = 32;
const READ_AHEAD_FOLDERS = 16;
const READ_AHEAD_BYTES = 256 * 1024;

function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** What a text takes in memory: one sign outside Latin-1 makes every sign take two bytes. */
function memorySize(text) {
  return /[^\x00-\xff]/.test(text) ? text.length * 2 : text.length;
}

function decodeUtf16(buffer, bigEndian) {
  const even = buffer.subarray(0, buffer.length - (buffer.length % 2));
  return { text: stripBom((bigEndian ? Buffer.from(even).swap16() : even).toString('utf16le')), nonUtf8: true };
}

/**
 * Text of a file, or null for binary content. One NUL byte does not make a
 * file binary: runners, shells and models still read the rest of it.
 */
function decodeText(buffer, isSurface) {
  if (buffer.length >= 2) {
    if (buffer[0] === 0xff && buffer[1] === 0xfe) return decodeUtf16(buffer, false);
    if (buffer[0] === 0xfe && buffer[1] === 0xff) return decodeUtf16(buffer, true);
  }
  const limit = Math.min(buffer.length, SAMPLE_BYTES);
  const nuls = [0, 0];
  if (buffer.subarray(0, limit).includes(0)) {
    for (let index = 0; index < limit; index += 1) {
      if (buffer[index] === 0) nuls[index % 2] += 1;
    }
  }
  const total = nuls[0] + nuls[1];
  if (total > 0) {
    // UTF-16 without a mark: every second byte of plain text is NUL.
    if (nuls[1] > limit * 0.35 && nuls[0] < limit * 0.05) return decodeUtf16(buffer, false);
    if (nuls[0] > limit * 0.35 && nuls[1] < limit * 0.05) return decodeUtf16(buffer, true);
    if (!isSurface && (total > limit * 0.1 || !isUtf8(buffer))) return null;
  }
  // The mark is outside Latin-1, so it is cut off before it doubles the size of the text.
  const marked = buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf;
  const text = (marked ? buffer.subarray(3) : buffer).toString('utf8');
  // An actual replacement character is valid UTF-8. Only mark decoding loss.
  return text.includes('\ufffd') && !isUtf8(buffer) ? { text, nonUtf8: true } : { text };
}

function toPosix(relative) {
  return relative.split(path.sep).join('/');
}

function inside(root, candidate) {
  return candidate === root || candidate.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
}

async function exists(candidate) {
  try {
    await fs.lstat(candidate);
    return true;
  } catch {
    return false;
  }
}

/**
 * The directory that paths are relative to. When the target is the .github
 * folder or something below it, that is the folder around .github: the rules
 * know workflows by their path in the repository. A repository that is itself
 * named .github keeps its own root.
 */
async function reportRoot(location, isDirectory) {
  const own = isDirectory ? location : path.dirname(location);
  const segments = own.split(path.sep);
  const index = segments.lastIndexOf('.github');
  if (index <= 0) return own;
  const github = segments.slice(0, index + 1).join(path.sep);
  if ((await exists(path.join(github, '.git'))) || (await exists(path.join(github, '.github')))) return own;
  return segments.slice(0, index).join(path.sep) || path.sep;
}

/** The folder that the paths in a report on this target are relative to. */
export async function reportFolder(target) {
  const location = await fs.realpath(path.resolve(target));
  return reportRoot(location, (await fs.stat(location)).isDirectory());
}

/**
 * Walk a repository and return readable text files.
 *
 * @param {string} root Absolute or relative scan root, either a directory or one file.
 * @param {object} [options]
 * @param {number} [options.maxFileSize] Bytes, default 1048576.
 * @param {number} [options.maxFiles] Default 100000.
 * @param {number} [options.maxText] Bytes that the texts take in memory, default 1 GB or 10 KB for each of maxFiles, and less when Node.js has little memory.
 * @param {number} [options.maxDepth] Default 32.
 * @param {string[]} [options.include] Whitelist globs, empty means everything.
 * @param {string[]} [options.exclude] Extra ignore globs.
 * @param {string[]} [options.skipDirs] Extra directory names to skip.
 * @param {boolean} [options.pinned] Refuse the root and every file that a link leads elsewhere.
 * @returns {Promise<{root: string, files: object[], diagnostics: object[], stats: object, workflowsRead: boolean, unscanned: {relative: string, absolute: string, isDirectory: boolean}[]}>}
 */
export async function walkRepository(root, options = {}) {
  const requested = path.resolve(root);
  const resolvedTarget = await fs.realpath(requested);
  // The caller has checked where this path leads, so it may not lead elsewhere now.
  const pinned = options.pinned === true;
  if (pinned && resolvedTarget !== requested) throw new Error('the scan path changed while it was checked');
  const targetStat = await fs.stat(resolvedTarget);
  if (!targetStat.isDirectory() && !targetStat.isFile()) {
    throw new Error(`scan root is not a file or directory: ${root}`);
  }

  const maxFileSize = options.maxFileSize ?? 1024 * 1024;
  const maxFiles = options.maxFiles ?? DEFAULT_CONFIG.maxFiles;
  const mostText = Math.max(maxFiles, DEFAULT_CONFIG.maxFiles) * TEXT_BYTES_PER_FILE;
  const maxText = options.maxText ?? Math.min(mostText, Math.floor(getHeapStatistics().heap_size_limit * TEXT_HEAP_SHARE));
  const maxDepth = options.maxDepth ?? 32;
  const include = options.include ?? [];
  const exclude = options.exclude ?? [];
  const extraSkipDirs = new Set(options.skipDirs ?? []);
  const skipDirs = new Set([...DEFAULT_SKIP_DIRS, ...extraSkipDirs]);

  const files = [];
  const diagnostics = [];
  const stats = {
    directoriesVisited: 0,
    filesVisited: 0,
    filesScanned: 0,
    binarySkipped: 0,
    unreadableSkipped: 0,
    tooLargeSkipped: 0,
    symlinkSkipped: 0,
    ignoredSkipped: 0,
    limitReached: false,
  };

  function notRead(code, message) {
    diagnostics.push({ code, message, incomplete: true });
  }

  // False when a workflow of the repository can be missing from the files.
  let workflowsRead = true;
  // Everything that was left out, for the search of scripts that start one.
  const unscanned = [];
  function leftOut(relative, absolute, isDirectory = false) {
    if (WORKFLOW_PATH.test(relative)) workflowsRead = false;
    unscanned.push({ relative, absolute, isDirectory });
  }

  /**
   * True for a path that was deleted after it was listed. It hides nothing. A
   * name that is not valid UTF-8 cannot be opened either, and that file exists.
   */
  function vanished(error, relative) {
    if (error.code !== 'ENOENT' || targetStat.isFile() || relative.includes('\ufffd')) return false;
    diagnostics.push({ code: 'file-vanished', message: `${relative} was deleted during the scan` });
    return true;
  }

  // Below .github a path has two spellings: from the repository root and from
  // the directory that was asked for. A glob may use either of them.
  let targetPrefix = '';
  function matches(relative, globs) {
    if (matchesAnyGlob(relative, globs)) return true;
    return targetPrefix !== '' && relative.startsWith(targetPrefix) && matchesAnyGlob(relative.slice(targetPrefix.length), globs);
  }
  // Only a pattern for everything below a folder can leave the folder out unread.
  const excludeBelow = exclude.filter((glob) => /(?:^|\/)\*\*(?:\/\*)?$/.test(glob));
  const isIncluded = (relative) => !matches(relative, exclude) && (include.length === 0 || matches(relative, include));

  const patiently = retryOpen();
  const settle = (reading) => reading.catch((error) => ({ error }));
  let isShort = false;

  /** Size and bytes of a file. Without bytes when it is too large, or larger than `most`. */
  async function readBytes(contentPath, most = maxFileSize) {
    const { size } = await fs.stat(contentPath);
    if (size > maxFileSize || size > most) return { size };
    const bytes = await fs.readFile(contentPath);
    return { size, bytes, moved: pinned && (await fs.realpath(contentPath)) !== contentPath };
  }

  /** Read one file into the result. Returns false when nothing was added. */
  async function load(relative, absolute, contentPath = absolute, early = {}) {
    const surface = securitySurface(relative);
    try {
      const isRead = early.bytes !== undefined || early.size > maxFileSize;
      const { size, bytes, moved } = isRead ? early : await patiently(() => readBytes(contentPath));
      if (size > maxFileSize) {
        stats.tooLargeSkipped += 1;
        if (surface !== null) {
          notRead('security-file-too-large', `${relative} was not read: ${size} bytes is more than maxFileSize (${maxFileSize})`);
        }
        return false;
      }
      if (moved) {
        notRead('path-outside-root', `refused ${relative}: it became a link during the scan`);
        return false;
      }
      const decoded = decodeText(bytes, surface !== null);
      if (decoded === null) {
        stats.binarySkipped += 1;
        return false;
      }
      const name = path.basename(absolute);
      files.push({ path: relative, absolutePath: absolute, name, ext: path.extname(name).toLowerCase(), size, ...decoded });
      return true;
    } catch (error) {
      if (vanished(error, relative)) return false;
      stats.unreadableSkipped += 1;
      notRead('unreadable-file', `could not read ${relative}: ${error.code ?? error.message}`);
      return false;
    }
  }

  if (targetStat.isFile()) {
    // Rules go by the name. Keep the one that was asked for, unless only the
    // name behind a symbolic link is one that the rules know.
    const asked = path.join(await fs.realpath(path.dirname(requested)), path.basename(requested));
    const location = securitySurface(asked) === null && securitySurface(resolvedTarget) !== null ? resolvedTarget : asked;
    const resolvedRoot = await reportRoot(location, false);
    const relative = toPosix(path.relative(resolvedRoot, location));
    if (relative.includes('/')) targetPrefix = relative.slice(0, relative.lastIndexOf('/') + 1);
    stats.filesVisited = 1;
    if (isIncluded(relative)) await load(relative, location, resolvedTarget);
    else stats.ignoredSkipped = 1;
    stats.filesScanned = files.length;
    return { root: resolvedRoot, rootType: 'file', files, diagnostics, stats, workflowsRead: false, unscanned: [] };
  }

  const resolvedRoot = await reportRoot(resolvedTarget, true);
  if (resolvedRoot !== resolvedTarget) workflowsRead = false;
  if (resolvedRoot !== resolvedTarget) targetPrefix = `${toPosix(path.relative(resolvedRoot, resolvedTarget))}/`;
  const candidates = [];
  const links = [];
  const stack = [{ directory: resolvedTarget, depth: 0, dockerfilesOnly: false }];
  let entryCount = 0;
  const list = async (directory) => ({ entries: await fs.readdir(directory, { withFileTypes: true }) });
  // The listings that have started and are not done. Waiting for the whole stack instead
  // would take minutes when very many folders cannot be listed.
  const reading = new Set();
  function startList(directory) {
    const listing = settle(list(directory));
    reading.add(listing);
    listing.then(() => reading.delete(listing));
    return listing;
  }

  while (stack.length > 0) {
    // The next folders are listed already while this one is looked at, in the same order as before.
    for (const next of stack.slice(isShort ? -1 : -READ_AHEAD_FOLDERS)) if (next.depth <= maxDepth) next.listing ??= startList(next.directory);
    const { directory, depth, dockerfilesOnly, listing } = stack.pop();
    const relativeDirectory = toPosix(path.relative(resolvedRoot, directory));
    if (depth > maxDepth) {
      if (dockerfilesOnly) {
        stats.ignoredSkipped += 1;
        continue;
      }
      workflowsRead = false;
      notRead('depth-limit', `skipped deep directory ${relativeDirectory}`);
      continue;
    }

    stats.directoriesVisited += 1;

    let { entries, error } = await listing;
    if (error !== undefined) {
      isShort ||= isTooManyOpen(error);
      await Promise.all(reading);
      ({ entries, error } = await settle(patiently(() => list(directory))));
    }
    if (error !== undefined) {
      if (dockerfilesOnly && !isTooManyOpen(error)) {
        stats.ignoredSkipped += 1;
        continue;
      }
      if (depth > 0 && vanished(error, relativeDirectory)) continue;
      workflowsRead = false;
      notRead('unreadable-directory', `could not read directory ${relativeDirectory || '.'}: ${error.code ?? error.message}`);
      continue;
    }

    entries.sort((left, right) => compareStrings(left.name, right.name));
    entryCount += entries.length;
    if (entryCount > MAX_ENTRIES) {
      if (dockerfilesOnly) {
        // Only build folders are left, because they come last.
        stats.ignoredSkipped += 1 + stack.length;
        break;
      }
      stats.limitReached = true;
      workflowsRead = false;
      notRead('entry-limit', `stopped listing after ${MAX_ENTRIES} directory entries`);
      break;
    }

    const belowGithub = /(?:^|\/)\.github$/.test(relativeDirectory) || /(?:^|\/)\.github\//.test(relativeDirectory);
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relative = relativeDirectory === '' ? entry.name : `${relativeDirectory}/${entry.name}`;

      if (!inside(resolvedRoot, path.resolve(absolute))) {
        notRead('path-outside-root', `refused to scan ${relative}`);
        continue;
      }

      if (dockerfilesOnly && !entry.isDirectory() && !isDockerfile(entry)) {
        stats.ignoredSkipped += 1;
        continue;
      }

      if (entry.isSymbolicLink()) {
        stats.symlinkSkipped += 1;
        if (WORKFLOW_PATH.test(relative)) workflowsRead = false;
        if (securitySurface(relative) !== null && isIncluded(relative)) links.push({ relative, absolute });
        continue;
      }

      if (entry.isDirectory()) {
        const limited = !belowGithub && entry.name === DOCKERFILE_ONLY_DIR && !extraSkipDirs.has(entry.name);
        const skipped = belowGithub ? GITHUB_SKIP_DIRS.has(entry.name) || extraSkipDirs.has(entry.name) : skipDirs.has(entry.name) && !limited;
        if (skipped || matches(relative, exclude) || matches(`${relative}/__probe__`, excludeBelow)) {
          stats.ignoredSkipped += 1;
          if (!dockerfilesOnly) leftOut(relative, absolute, true);
          continue;
        }
        if (limited && !dockerfilesOnly) leftOut(relative, absolute, true);
        const next = { directory: absolute, depth: depth + 1, dockerfilesOnly: dockerfilesOnly || limited };
        // Build folders come last, so large output cannot use up the entry limit first.
        if (limited && !dockerfilesOnly) stack.unshift(next);
        else stack.push(next);
        continue;
      }

      if (!entry.isFile()) continue;
      if (SKIP_FILES.has(entry.name)) continue;

      stats.filesVisited += 1;
      if (!isIncluded(relative)) {
        stats.ignoredSkipped += 1;
        if (!dockerfilesOnly) leftOut(relative, absolute);
        continue;
      }
      candidates.push({ relative, absolute, first: securitySurface(relative) !== null || POLICY_FILE.test(relative) });
    }
  }

  // After the entry limit some are left.
  await Promise.all(reading);

  candidates.sort((left, right) => Number(right.first) - Number(left.first) || compareStrings(left.relative, right.relative));
  let textBytes = 0;
  // Reads that have started, for the files from `index` on. They are used in the order of the
  // list, so the result does not depend on which one is done first.
  const started = [];
  for (let index = 0; index < candidates.length; index += 1) {
    const { relative, absolute } = candidates[index];
    const end = Math.min(candidates.length, index + (isShort ? 1 : READ_AHEAD_FILES), index + maxFiles - files.length);
    for (let next = index + started.length; next < end; next += 1) started.push(settle(readBytes(candidates[next].absolute, READ_AHEAD_BYTES)));
    const early = await started.shift();
    isShort ||= isTooManyOpen(early?.error);
    if (early !== undefined && early.bytes === undefined) await Promise.all(started);
    let reason = null;
    if (files.length >= maxFiles) {
      reason = ['file-limit', `stopped after ${maxFiles} files`];
    } else if (await load(relative, absolute, absolute, early)) {
      const size = memorySize(files.at(-1).text);
      if (textBytes + size > maxText) {
        files.pop();
        reason = ['text-limit', `stopped after ${Math.floor(textBytes / 1e6)} MB of text in ${files.length} files`];
      }
      textBytes += size;
    } else {
      leftOut(relative, absolute);
    }
    if (reason === null) continue;
    stats.limitReached = true;
    workflowsRead = false;
    const more = maxText < mostText
      ? `give Node.js more memory, as in NODE_OPTIONS=--max-old-space-size=${Math.ceil(mostText / TEXT_HEAP_SHARE / 2 ** 30) * 1024}`
      : 'raise maxFiles';
    const help = reason[0] === 'text-limit' ? `. Exclude folders that need no check, or ${more}` : '';
    notRead(reason[0], `${reason[1]}; ${candidates.length - index} files were not read${help}`);
    break;
  }
  await Promise.all(started);

  if (links.length > 0) {
    const read = new Map(files.map((file) => [file.absolutePath, file]));
    for (const { relative, absolute } of links.sort((left, right) => compareStrings(left.relative, right.relative))) {
      let target;
      try {
        target = await fs.realpath(absolute);
      } catch {
        // No program can read a dangling link, so nothing is missing.
        diagnostics.push({ code: 'dangling-link', message: `${relative} is a symbolic link to a missing file` });
        continue;
      }
      const file = read.get(target);
      if (file !== undefined) {
        if (securitySurface(file.path) === securitySurface(relative)) continue;
        const name = path.basename(absolute);
        files.push({ ...file, path: relative, absolutePath: absolute, name, ext: path.extname(name).toLowerCase(), linkTarget: file.path });
        continue;
      }
      if (inside(resolvedRoot, target) && !isIncluded(toPosix(path.relative(resolvedRoot, target)))) continue;
      notRead('security-file-link', `${relative} is a symbolic link to a file that this scan did not read`);
    }
  }

  files.sort((left, right) => compareStrings(left.path, right.path));
  stats.filesScanned = files.length;

  return { root: resolvedRoot, rootType: 'directory', files, diagnostics, stats, workflowsRead, unscanned };
}
