/**
 * Detection of downloaded content that is handed straight to a shell.
 *
 * Shared by the Dockerfile rule and the agent instruction rules, so both see
 * the same shapes: a pipe into any spelling of a shell, process substitution,
 * and command substitution given to `-c` or `eval`. Every scan is linear.
 * Pure module.
 */

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'fish', 'ksh', 'ash']);
const WRAPPERS = new Set([
  'sudo', 'doas', 'su', 'env', 'command', 'exec', 'nohup', 'time', 'nice', 'ionice', 'busybox', 'xargs', 'timeout', 'stdbuf', 'setsid',
]);
// "timeout 60", "xargs -P 4" and "xargs -I {}" stand between a wrapper and its program.
const WRAPPER_VALUE = /^(?:\d+(?:\.\d+)?[smhd]?|\{\})$/;
const VALUE_FLAGS = new Set(['-u', '-g', '-C', '-n', '--user', '--group', '--unset']);
const DOWNLOADER = /\b(?:curl|wget)\b/gi;
const DOWNLOAD_SUBSTITUTION = /^["'\s]*(?:\$\(|`)\s*(?:sudo\s+)?(?:curl|wget)\b/i;
const SHELL_OPTIONS = new Set(['pipefail', 'errexit', 'nounset', 'xtrace', 'verbose', 'noglob', 'nocasematch']);
const MAX_WORDS = 12;
const MAX_NESTED_SHELLS = 8;

/** Blank quoted text and keep every offset. */
export function maskShellQuotes(text) {
  const chars = String(text).split('');
  let quote = null;
  let escaped = false;
  for (let index = 0; index < chars.length; index += 1) {
    const char = chars[index];
    if (quote !== null) {
      if (escaped) {
        chars[index] = ' ';
        escaped = false;
        continue;
      }
      if (char === '\\' && quote === '"') {
        chars[index] = ' ';
        escaped = true;
        continue;
      }
      if (char === quote) {
        quote = null;
        continue;
      }
      chars[index] = ' ';
      continue;
    }
    if (char === "'" || char === '"') quote = char;
  }
  return chars.join('');
}

/**
 * Blank quoted text inside prose. An apostrophe in a word such as "Let's" is
 * not a quote, and a quote that never closes hides nothing.
 */
export function maskProseQuotes(text) {
  const out = [];
  let copied = 0;
  const missing = new Set();
  for (let index = 0; index < text.length; index += 1) {
    const quote = text[index];
    if ((quote !== "'" && quote !== '"') || missing.has(quote)) continue;
    if (quote === "'" && index > 0 && /[\p{L}\p{N}]/u.test(text[index - 1])) continue;
    let end = index + 1;
    while (end < text.length) {
      if (text[end] === '\\' && quote === '"') end += 1;
      else if (text[end] === quote && !(quote === "'" && /[\p{L}\p{N}]/u.test(text[end + 1] ?? ''))) break;
      end += 1;
    }
    if (end >= text.length) {
      missing.add(quote);
      continue;
    }
    out.push(text.slice(copied, index + 1), ' '.repeat(end - index - 1));
    copied = end;
    index = end;
  }
  return copied === 0 ? text : out.join('') + text.slice(copied);
}

function wordAt(text, from) {
  let start = from;
  while (start < text.length && /\s/.test(text[start])) start += 1;
  let end = start;
  while (end < text.length && !/[\s|;&<>()]/.test(text[end])) end += 1;
  return { start, end, text: text.slice(start, end) };
}

/** True when the program is a shell, by name or as "$SHELL" and "${SHELL:-sh}". */
function isShell(name) {
  return SHELLS.has(name) || /^\$\{?shell\b/.test(name);
}

function programName(word) {
  return word.replace(/^["'`\\\u201c\u201d\u2018\u2019]+|["'`\\\u201c\u201d\u2018\u2019.,:;!?*]+$/g, '').replace(/\\/g, '/').split('/').pop().toLowerCase();
}

/**
 * Skip sudo, env, assignments, their flags and an opening "{" or "(". Returns
 * the program that runs. Quotes around it change nothing, and `text` still has
 * what `masked` hides between them.
 */
function programAt(text, masked, from) {
  let cursor = from;
  let wrapped = false;
  for (let count = 0; count < MAX_WORDS; count += 1) {
    const word = wordAt(masked, cursor);
    if (word.text === '' && masked[word.end] === '(') {
      cursor = word.end + 1;
      continue;
    }
    if (word.text === '') return null;
    if (word.text === '{' || word.text === '!') {
      cursor = word.end;
      continue;
    }
    if (word.text[0] === '"' || word.text[0] === "'") {
      const quoted = /^(["'])([^\s"']{1,60})\1/.exec(text.slice(word.start, word.start + 64));
      if (quoted !== null) return { name: programName(quoted[2]), start: word.start, end: word.start + quoted[0].length };
    }
    cursor = word.end;
    const name = programName(word.text);
    if (WRAPPERS.has(name)) {
      wrapped = true;
    } else if (wrapped && WRAPPER_VALUE.test(word.text)) {
      continue;
    } else if (wrapped && word.text.startsWith('-')) {
      if (VALUE_FLAGS.has(word.text)) cursor = wordAt(masked, cursor).end;
    } else if (!/^[A-Za-z_][A-Za-z0-9_]*=/.test(word.text)) {
      return { name, start: word.start, end: word.end };
    }
  }
  return null;
}

/** Position after `-c` in the arguments of a shell, or -1. */
function commandFlagEnd(text, from) {
  let cursor = from;
  for (let count = 0; count < MAX_WORDS; count += 1) {
    const word = wordAt(text, cursor);
    if (word.text === '') return -1;
    cursor = word.end;
    if (/^-[A-Za-z]*c$/.test(word.text)) return cursor;
    if (!word.text.startsWith('-') && !SHELL_OPTIONS.has(word.text)) return -1;
  }
  return -1;
}

/**
 * The script that follows `-c`, as the shell receives it, or null when no part
 * of it is quoted. Adjacent pieces make one word, as in 'a '"$B"' c'. Options
 * that stand between `-c` and the script are skipped. A quote that never closes
 * goes on to the end of the text.
 */
function quotedArgument(text, from) {
  let start = from;
  for (let count = 0; count < MAX_WORDS; count += 1) {
    while (start < text.length && /\s/.test(text[start])) start += 1;
    const option = wordAt(text, start);
    if (!/^(?:--|[-+][A-Za-z]+)$/.test(option.text) && !SHELL_OPTIONS.has(option.text)) break;
    start = option.end;
  }
  let script = '';
  let quoted = false;
  let closed = true;
  let end = start;
  while (end < text.length && !/[\s;&|<>()]/.test(text[end])) {
    const dollar = text[end] === '$' && (text[end + 1] === "'" || text[end + 1] === '"');
    const open = dollar ? end + 1 : end;
    const quote = text[open];
    if (quote !== '"' && quote !== "'") {
      if (text[end] === '\\') end += 1;
      script += text[end] ?? '';
      end += 1;
      continue;
    }
    const escapes = quote === '"' || dollar;
    let close = open + 1;
    while (close < text.length && text[close] !== quote) close += escapes && text[close] === '\\' ? 2 : 1;
    let piece = text.slice(open + 1, close);
    if (quote === '"') piece = piece.replace(/\\(["\\$`])/g, '$1');
    else if (dollar) piece = piece.replace(/\\n/g, '\n').replace(/\\(['\\])/g, '$1');
    script += piece;
    quoted = true;
    closed = close < text.length;
    end = close + 1;
  }
  return quoted ? { script, end, closed } : null;
}

/** True when the output of the command before `from` goes into a shell. */
function pipesIntoShell(text, masked, from) {
  let cursor = from;
  // Follow the pipeline: "| sed s/a/b/ | sh" still ends in a shell.
  for (let count = 0; count < MAX_WORDS; count += 1) {
    const found = /^[^|;\n]*?\|(?!\|)&?/.exec(masked.slice(cursor, cursor + 200));
    if (found === null || found[0].includes('&&')) return false;
    const program = programAt(text, masked, cursor + found[0].length);
    if (program === null) return false;
    if (isShell(program.name)) return true;
    cursor = program.end;
  }
  return false;
}

/**
 * Every place where downloaded content reaches a shell.
 * @param {string} text One command or one line of instructions.
 * @param {string} masked The same text with quoted parts blanked.
 * @returns {{index: number, kind: 'pipe' | 'shell-c' | 'substitution'}[]}
 */
export function remoteShellMatches(text, masked, depth = 0) {
  const matches = [];
  DOWNLOADER.lastIndex = 0;
  if (!DOWNLOADER.test(text)) return matches;

  let download = -1;
  let next = 0;
  const advance = (limit) => {
    while (next !== -1) {
      DOWNLOADER.lastIndex = next;
      const found = DOWNLOADER.exec(masked);
      if (found === null) next = -1;
      else if (found.index < limit) {
        download = found.index;
        next = found.index + found[0].length;
      } else {
        next = found.index;
        return;
      }
    }
  };
  let reported = -1;
  for (let pipe = masked.indexOf('|'); pipe !== -1; pipe = masked.indexOf('|', pipe + 1)) {
    if (masked[pipe + 1] === '|' || masked[pipe - 1] === '|') continue;
    advance(pipe);
    if (download === -1 || download === reported) continue;
    const program = programAt(text, masked, masked[pipe + 1] === '&' ? pipe + 2 : pipe + 1);
    if (program === null || !isShell(program.name)) continue;
    reported = download;
    matches.push({ index: download, kind: 'pipe' });
  }

  const starters = /(?:^|[\s;&|(`"'/])(sh|bash|zsh|dash|fish|ksh|ash|su|source|eval|\.)(?=\s)/gi;
  let unclosed = false;
  for (let found = starters.exec(masked); found !== null; found = starters.exec(masked)) {
    const index = found.index + found[0].length - found[1].length;
    const after = index + found[1].length;
    starters.lastIndex = after;
    const name = found[1].toLowerCase();
    if (name === 'eval') {
      if (DOWNLOAD_SUBSTITUTION.test(text.slice(after, after + 200))) matches.push({ index, kind: 'substitution' });
      continue;
    }
    if (name !== '.' && name !== 'source') {
      const command = commandFlagEnd(masked, after);
      if (command !== -1) {
        const argument = unclosed ? null : quotedArgument(text, command);
        if (argument === null) {
          // Without quotes a pipe ends the command, and the loop above saw it.
          if (DOWNLOAD_SUBSTITUTION.test(text.slice(command, command + 200))) matches.push({ index, kind: 'shell-c' });
          continue;
        }
        unclosed = !argument.closed;
        if (runsDownload(argument.script, depth) || (downloads(argument.script) && pipesIntoShell(text, masked, argument.end))) {
          matches.push({ index, kind: 'shell-c' });
        }
        continue;
      }
    }
    if (/^(?:\s+-\S+){0,4}\s+<\(\s*(?:sudo\s+)?(?:curl|wget)\b/i.test(masked.slice(after, after + 200))) {
      matches.push({ index, kind: 'substitution' });
    }
  }
  return matches.sort((left, right) => left.index - right.index);
}

function downloads(text) {
  DOWNLOADER.lastIndex = 0;
  return DOWNLOADER.test(text);
}

/** True when a script given to `-c` runs what it downloads. */
function runsDownload(script, depth) {
  if (!downloads(script)) return false;
  if (DOWNLOAD_SUBSTITUTION.test(script.slice(0, 200))) return true;
  // Nobody nests shells this deep, so the rest is not taken apart.
  if (depth >= MAX_NESTED_SHELLS) return script.includes('|');
  return remoteShellMatches(script, maskShellQuotes(script), depth + 1).length > 0;
}
