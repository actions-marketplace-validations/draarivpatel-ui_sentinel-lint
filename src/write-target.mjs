/**
 * Where a write to a path ends up.
 *
 * A scanned folder can hold links that somebody else made. The system follows
 * a link before it applies the ".." after it, so a path can only be checked by
 * following it one name at a time. Shared by the CLI and the GitHub Action.
 */

import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

// What Linux allows for one path.
const MAX_LINKS = 40;

/**
 * Follow every link of an absolute path, also one to a file that does not
 * exist yet.
 * @param {string} file
 * @returns {Promise<string | null>} The real path, or null for a loop of links.
 */
export async function writeTarget(file) {
  let current = path.parse(file).root;
  const names = splitPath(file.slice(current.length)).reverse();
  let links = 0;
  while (names.length > 0) {
    const name = names.pop();
    if (name === '' || name === '.') continue;
    if (name === '..') {
      current = path.dirname(current);
      continue;
    }
    const located = path.join(current, name);
    const target = await fs.readlink(located).catch(() => null);
    if (target === null) {
      current = located;
      continue;
    }
    links += 1;
    if (links > MAX_LINKS) return null;
    const { root } = path.parse(target);
    if (path.isAbsolute(target)) current = root;
    names.push(...splitPath(path.isAbsolute(target) ? target.slice(root.length) : target).reverse());
  }
  return current;
}

/**
 * Whether two paths name one file, also through a link or, where the system
 * ignores case, in another spelling. Either may not exist yet.
 * @param {string} left
 * @param {string} right
 */
export async function isSameFile(left, right) {
  const targets = await Promise.all([writeTarget(left), writeTarget(right)]);
  if (left === right || targets[0] === targets[1]) return true;
  const [first, second] = await Promise.all([left, right].map((file) => fs.stat(file, { bigint: true }).catch(() => null)));
  if (first !== null && second !== null) return first.dev === second.dev && first.ino === second.ino;
  // Two new files cannot be compared, so names that differ only in case count as one.
  const fold = (file) => file?.normalize('NFC').toLowerCase();
  return first === second && fold(targets[0]) === fold(targets[1]);
}

/**
 * Write to a path from `writeTarget`, unless there is a link in it by now.
 * @param {string} target
 * @param {string} text
 * @returns {Promise<boolean>} False when a link was found and nothing was written to its target.
 */
export async function writeWithoutLinks(target, text) {
  // Windows has no O_NOFOLLOW. The comparison below finds the link there.
  const { O_WRONLY, O_CREAT, O_NOFOLLOW = 0 } = constants;
  let handle;
  try {
    handle = await fs.open(target, O_WRONLY | O_CREAT | O_NOFOLLOW, 0o666);
  } catch (error) {
    if (error.code === 'ELOOP') return false;
    throw error;
  }
  try {
    const opened = await handle.stat({ bigint: true });
    const named = await fs.lstat(target, { bigint: true });
    if (opened.ino !== named.ino || (await writeTarget(target)) !== target) return false;
    if (opened.isFile()) await handle.truncate(0);
    await handle.writeFile(text, 'utf8');
    return true;
  } finally {
    await handle.close();
  }
}

function splitPath(text) {
  return text.split(path.sep === '\\' ? /[\\/]/ : '/');
}
