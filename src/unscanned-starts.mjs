/**
 * Scripts that start a workflow, in the places that a scan leaves out.
 *
 * Folders such as build and dist, excluded paths and very large files get no
 * findings. A script in one of them can still hand text from outside to a
 * workflow of this repository, so they are searched for that alone. Symbolic
 * links are not followed.
 */

import { promises as fs } from 'node:fs';
import path from 'node:path';
import { retryOpen } from './open-files.mjs';
import { mayStartWorkflow } from './rules/workflow-starts.mjs';

const MAX_ENTRIES = 50_000;
const MAX_BYTES = 64 * 1024 * 1024;
const SAMPLE_BYTES = 4096;
// Copies of dependencies and caches of tools, which are not part of a repository.
const TOOL_DIRS = new Set([
  '.git', '.hg', '.svn', 'node_modules', 'bower_components', '.venv', 'venv', '__pycache__', '.mypy_cache', '.pytest_cache', '.ruff_cache',
  '.cache', '.nyc_output', '.next', '.nuxt', '.svelte-kit', '.terraform', '.turbo', '.parcel-cache',
]);

/** Text of a file, null when it is no text, or undefined when it has more than `room` bytes. */
async function readScript(absolute, size, room) {
  const handle = await fs.open(absolute, 'r');
  try {
    const sample = Buffer.alloc(Math.min(size, SAMPLE_BYTES));
    await handle.read(sample, 0, sample.length, 0);
    // A script in UTF-16 has a mark, or a zero byte in every second place.
    const isWide = (sample[0] === 0xff && sample[1] === 0xfe) || (sample.length > 3 && sample[0] !== 0 && sample[1] === 0 && sample[2] !== 0 && sample[3] === 0);
    if (!isWide && sample.includes(0)) return null;
    if (size > room) return undefined;
    return (await handle.readFile()).toString(isWide ? 'utf16le' : 'utf8');
  } finally {
    await handle.close();
  }
}

/**
 * @param {{relative: string, absolute: string, isDirectory: boolean}[]} places What the walk left out.
 * @param {{pinned?: boolean, maxBytes?: number}} [options] `pinned` refuses a file that a link leads elsewhere by now.
 * @returns {Promise<{files: {path: string, text: string}[], complete: boolean}>} Files that can start a
 * workflow. `complete` is false when a place could not be searched to its end.
 */
export async function findUnscannedStarts(places, { pinned = false, maxBytes = MAX_BYTES } = {}) {
  const files = [];
  const queue = [...places];
  const patiently = retryOpen();
  let entries = 0;
  let bytes = 0;
  let complete = true;
  for (let index = 0; index < queue.length; index += 1) {
    const { relative, absolute, isDirectory } = queue[index];
    if (TOOL_DIRS.has(path.basename(absolute))) continue;
    try {
      if (pinned && (await fs.realpath(absolute)) !== absolute) throw new Error('a link');
      if (isDirectory) {
        const listed = await patiently(() => fs.readdir(absolute, { withFileTypes: true }));
        entries += listed.length;
        if (entries > MAX_ENTRIES) return { files, complete: false };
        for (const entry of listed) {
          if (!entry.isDirectory() && !entry.isFile()) continue;
          queue.push({ relative: `${relative}/${entry.name}`, absolute: path.join(absolute, entry.name), isDirectory: entry.isDirectory() });
        }
        continue;
      }
      const { size } = await fs.stat(absolute);
      const text = await patiently(() => readScript(absolute, size, maxBytes - bytes));
      if (text === null) continue;
      if (text === undefined) return { files, complete: false };
      bytes += size;
      if (mayStartWorkflow({ path: relative, text })) files.push({ path: relative, text });
    } catch (error) {
      if (error.code !== 'ENOENT') complete = false;
    }
  }
  return { files, complete };
}
