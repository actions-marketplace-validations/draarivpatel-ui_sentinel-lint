/**
 * Line structure of a decoded `run:` script.
 *
 * Works on script text after YAML decoding, so it never sees indentation,
 * quotes or escapes that belong to the workflow file. Pure module.
 */

import { expressionEnds } from './yaml-reader.mjs';

/**
 * Split a script into lines and mark the lines that start inside a quoted
 * string or a here-document. A "#" at the start of such a line is text, not a
 * shell comment. GitHub expressions are opaque: their quotes are not shell quotes.
 */
export function scriptLines(text) {
  const lines = [];
  const expressionEnd = expressionEnds(text);
  let start = 0;
  let quote = null;
  // Delimiters in the order they were opened, and how many were closed.
  const heredocs = [];
  let closed = 0;
  let inside = false;
  while (start <= text.length) {
    let index = start;
    const line = { start, end: 0, inside: quote !== null || inside, comment: false };
    const newline = text.indexOf('\n', start);
    const end = newline === -1 ? text.length : newline;
    const raw = text.slice(start, end);
    if (inside) {
      const body = raw.trim();
      if (body === heredocs[closed]) {
        closed += 1;
        inside = heredocs.length > closed;
      }
      line.end = end;
    } else {
      line.comment = quote === null && /^\s*#/.test(raw);
      let stop = end;
      let word = false;
      while (index < stop) {
        const char = text[index];
        if (text.startsWith('${{', index)) {
          const close = expressionEnd(index);
          if (close !== -1) {
            index = close;
            if (index > stop) {
              const next = text.indexOf('\n', index);
              stop = next === -1 ? text.length : next;
            }
            word = true;
            continue;
          }
        }
        if (quote !== null) {
          if (char === '\\' && quote === '"') index += 1;
          else if (char === quote) quote = null;
        } else if (char === '\\') index += 1;
        else if (char === '"' || char === "'") quote = char;
        else if (char === '#' && !word) break;
        else if (char === '<' && text[index + 1] === '<') {
          if (text[index + 2] === '<') index += 2;
          else {
            const match = /^<<-?[ \t]*(['"\\]?)([A-Za-z_][A-Za-z0-9_-]*)/.exec(text.slice(index, Math.min(stop, index + 200)));
            if (match !== null) {
              heredocs.push(match[2]);
              index += match[0].length + (match[1] === '"' || match[1] === "'" ? 1 : 0);
              word = true;
              continue;
            }
          }
        }
        word = !/[\s;&|()]/.test(char);
        index += 1;
      }
      line.end = stop;
      inside = heredocs.length > closed && quote === null;
    }
    lines.push(line);
    start = line.end + 1;
  }
  return lines;
}

const OPENING = /^\s*(?:(\{|\()(?:\s|$)|(for|while|until|select|if|case)\s)/;
const CLOSING = /^\s*(?:(\}|\))|(done|fi|esac)\b)/;
const CLOSED_BY = new Map([
  ['{', '}'], ['(', ')'], ['for', 'done'], ['while', 'done'], ['until', 'done'], ['select', 'done'], ['if', 'fi'], ['case', 'esac'],
]);

function continues(text) {
  let index = text.length;
  while (index > 0 && (text[index - 1] === ' ' || text[index - 1] === '\t')) index -= 1;
  return text[index - 1] === '\\';
}

/**
 * Commands of a script with everything that feeds them: continuation lines,
 * here-document bodies and, when `isTarget` accepts the text after a closing
 * brace or keyword, the whole group that is redirected there.
 * @param {string} text
 * @param {(text: string) => boolean} [isTarget]
 * @returns {{start: number, end: number, text: string}[]}
 */
export function collectShellUnits(text, isTarget = () => false) {
  const lines = scriptLines(text);
  const units = [];
  const open = [];
  for (let index = 0; index < lines.length; index += 1) {
    const first = lines[index];
    if (first.comment || text.slice(first.start, first.end).trim() === '') continue;
    let last = first;
    while (index + 1 < lines.length && (continues(text.slice(last.start, last.end)) || lines[index + 1].inside)) {
      index += 1;
      last = lines[index];
    }
    const unit = { start: first.start, end: last.end, text: text.slice(first.start, last.end) };
    const closing = CLOSING.exec(unit.text);
    if (closing !== null) {
      const token = closing[1] ?? closing[2];
      while (open.length > 0 && open[open.length - 1].close !== token) open.pop();
      const opener = open.pop();
      if (opener !== undefined && isTarget(unit.text)) {
        const start = units[opener.unit].start;
        units.length = opener.unit;
        units.push({ start, end: unit.end, text: text.slice(start, unit.end) });
        continue;
      }
    }
    const opening = OPENING.exec(unit.text);
    if (opening !== null) {
      const close = CLOSED_BY.get(opening[1] ?? opening[2]);
      const rest = unit.text.slice(opening[0].length);
      const closedHere = close === '}' || close === ')' ? rest.includes(close) : new RegExp(`(?:^|[\\s;])${close}(?:[\\s;]|$)`).test(rest);
      if (!closedHere) open.push({ close, unit: units.length });
    }
    units.push(unit);
  }
  return units;
}
