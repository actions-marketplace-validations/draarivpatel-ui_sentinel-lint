/** Safe output of text that a scanned repository controls. Pure module. */

// Controls, line separators and the marks that reorder what a reader sees.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g;

/**
 * One harmless line. A CI runner reads "##[command]" anywhere in a log line as
 * a command, so that marker is broken up as well.
 */
export function singleLine(text) {
  return String(text ?? '').replace(UNSAFE, ' ').replace(/##\[/g, '## [');
}

/** Same protection for a whole report. JSON reads the escape as "[" again. */
export function escapeJsonLog(json) {
  return json.replace(/##\[/g, '##\\u005b');
}
