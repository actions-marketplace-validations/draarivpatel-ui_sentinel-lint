/**
 * Lets a shared reader say that it stopped early.
 *
 * Several rules use the result of one reader. Any of them can be turned off,
 * so the engine listens here instead of relying on a rule to pass it on.
 */

let listener = null;

/** Run something and call `report(code, message)` for every limit reached in it. */
export function withLimits(report, run) {
  const outer = listener;
  listener = report;
  try {
    return run();
  } finally {
    listener = outer;
  }
}

export function noteLimit(code, message) {
  listener?.(code, message);
}
