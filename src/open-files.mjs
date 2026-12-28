/**
 * Patience when the process, or the machine, has too many open files.
 *
 * That says nothing about the file that fails. Something else, such as another scan in the
 * same process, has files open and will close them.
 */

import timers from 'node:timers/promises';

const FIRST_WAIT_MS = 1;
const LONGEST_WAIT_MS = 1000;
// For everything that one function from retryOpen runs, so that a scan always ends.
const MOST_WAIT_MS = 30_000;

/** True for the error of an open that failed because too many files are open. */
export function isTooManyOpen(error) {
  return error?.code === 'EMFILE' || error?.code === 'ENFILE';
}

/**
 * A function that runs something and, while too many files are open, waits and runs it again.
 * All waits together take 30 seconds at most. After that, and for any other error, it throws.
 * @returns {<T>(run: () => Promise<T>) => Promise<T>}
 */
export function retryOpen() {
  let left = MOST_WAIT_MS;
  return async (run) => {
    for (let wait = FIRST_WAIT_MS; ; wait = Math.min(wait * 2, LONGEST_WAIT_MS)) {
      try {
        return await run();
      } catch (error) {
        if (!isTooManyOpen(error) || left <= 0) throw error;
      }
      const delay = Math.min(wait, left);
      left -= delay;
      await timers.setTimeout(delay);
    }
  };
}
