/**
 * The name of the scanned repository on github.com, read from its git config.
 *
 * The folder can be hostile. The file is only read as text: git is not
 * started, no link and no include is followed, and anything unusual means that
 * the name is not known. It only sorts lines of the text report.
 */

import { constants, promises as fs } from 'node:fs';
import path from 'node:path';

const MAX_CONFIG_BYTES = 256 * 1024;
const GITHUB_URL = /^(?:https:\/\/(?:[^@/\s]+@)?github\.com\/|ssh:\/\/git@github\.com\/|git@github\.com:)([A-Za-z0-9-]+\/[A-Za-z0-9._-]+?)(?:\.git)?\/?$/i;

/** owner/name of the one address of the remote "origin", or null. */
export function originFromConfig(text) {
  const urls = [];
  let inOrigin = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) inOrigin = /^\s*\[remote "origin"\]\s*$/.test(line);
    else if (inOrigin && /^\s*url\s*=/i.test(line)) urls.push(line.slice(line.indexOf('=') + 1).trim());
  }
  return urls.length === 1 ? GITHUB_URL.exec(urls[0])?.[1] ?? null : null;
}

/**
 * @param {string} folder The scanned folder.
 * @returns {Promise<string | null>}
 */
export async function readRepositoryName(folder) {
  const gitFolder = path.join(folder, '.git');
  let handle;
  try {
    // In a linked worktree .git is a file that points elsewhere. It is left alone.
    if (!(await fs.lstat(gitFolder)).isDirectory()) return null;
    const file = path.join(gitFolder, 'config');
    if (!(await fs.lstat(file)).isFile()) return null;
    handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_CONFIG_BYTES) return null;
    const buffer = Buffer.alloc(stat.size);
    const { bytesRead } = await handle.read(buffer, 0, stat.size, 0);
    return originFromConfig(buffer.toString('utf8', 0, bytesRead));
  } catch {
    return null;
  } finally {
    await handle?.close();
  }
}
