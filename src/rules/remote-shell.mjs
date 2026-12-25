/**
 * Detection of downloaded content that is handed straight to a shell.
 *
 * Shared by the Dockerfile rule and the agent instruction rules, so both see
 * the same shapes: a pipe into any spelling of a shell, process substitution,
 * and command substitution given to `-c`, `eval` or a here-string, also by way
 * of a variable. Every scan is linear.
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
// Downloads that masked text does not show, and the variables that hold one.
const ANY_DOWNLOAD_SUBSTITUTION = /(?:\$\(|`)\s*(?:sudo\s+)?(?:curl|wget)\b/gi;
const DOWNLOAD_ASSIGNMENT = /(?<![^\s;&|(){}])([A-Za-z_]\w*)=("?)(?:\$\(|`)\s*(?:sudo\s+)?(?:curl|wget)\b/gi;
// A fixed value that a command of its own gives to a variable. Behind "x=1 make"
// the old value is back, and "x=1 | cat" and "x=1 &" set it only for a moment.
const FIXED_ASSIGNMENT = /(?<=^|[;\n])[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)=(?:"[^"]*"|'[^']*'|[^\s"'$`\\;&|<>()]*)[ \t]*(?=;|\n|&&|\|\||$)/g;
// Inside of these an assignment may not run, or not last.
const BLOCK = /(?:^|[\s;&|(])(?:if|case|for|while|until|select|function)\s|\{|\(\)/;
const VARIABLE = /\$\{?([A-Za-z_]\w*)/g;
const LEADING_VARIABLE = /^["\s]*\$\{?([A-Za-z_]\w*)/;
const STANDARD_INPUT = /^(["']?)\/(?:dev\/stdin|dev\/fd\/0|proc\/self\/fd\/0)\1(?=[\s;&|<>)]|$)/;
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

/** True when what a pipe gives to this program is run: a shell, or "source /dev/stdin". */
function runsItsInput(text, masked, program) {
  if (isShell(program.name)) return true;
  if (program.name !== 'source' && text.slice(program.start, program.end) !== '.') return false;
  const { start } = wordAt(masked, program.end);
  return STANDARD_INPUT.test(text.slice(start, start + 24));
}

/**
 * Position after `<<<` when a shell reads its script from there, or -1. A file
 * operand in front of it is the script, and the here-string is only data then.
 */
function hereStringEnd(text, masked, from, sources) {
  let cursor = from;
  let standardInput = !sources;
  let operands = false;
  for (let count = 0; count < MAX_WORDS; count += 1) {
    const word = wordAt(masked, cursor);
    if (word.text === '') return standardInput && masked.startsWith('<<<', word.end) ? word.end + 3 : -1;
    cursor = word.end;
    if (operands || SHELL_OPTIONS.has(word.text)) continue;
    const input = STANDARD_INPUT.exec(text.slice(word.start, word.start + 24));
    if (input !== null) {
      standardInput = operands = true;
      cursor = word.start + input[0].length;
    } else if (sources || !/^[-+]/.test(word.text)) return -1;
    else if (/^-[A-Za-z]*s[A-Za-z]*$/.test(word.text)) operands = true;
  }
  return -1;
}

/**
 * The variables that get a download, each with its assignments in order. Only a
 * fixed value that is always set, and not in a subshell, replaces a download.
 * When that is not certain, as in `[ -n "$x" ] || x=default`, the download stays.
 */
function downloadVariables(text, masked) {
  const variables = new Map();
  for (const found of text.matchAll(DOWNLOAD_ASSIGNMENT)) {
    if (masked[found.index] !== found[1][0]) continue;
    const assignment = { index: found.index, download: true, quoted: found[2] !== '' };
    if (variables.has(found[1])) variables.get(found[1]).push(assignment);
    else variables.set(found[1], [assignment]);
  }
  if (variables.size === 0 || BLOCK.test(masked)) return variables;
  let depth = 0;
  let backticks = 0;
  let cursor = 0;
  for (const found of masked.matchAll(FIXED_ASSIGNMENT)) {
    for (; cursor < found.index; cursor += 1) {
      if (masked[cursor] === '(') depth += 1;
      else if (masked[cursor] === ')') depth -= 1;
      else if (masked[cursor] === '`') backticks += 1;
    }
    if (!variables.has(found[1]) || depth !== 0 || backticks % 2 !== 0) continue;
    // A line that ends with "&&", "||" or a backslash goes on.
    let before = found.index - 1;
    while (before >= 0 && /\s/.test(masked[before])) before -= 1;
    if (before >= 0 && /[&|\\]/.test(masked[before])) continue;
    const end = found.index + found[0].length;
    if (/[$`]/.test(text.slice(found.index, end))) continue;
    variables.get(found[1]).push({ index: end, download: false, quoted: false });
  }
  for (const assignments of variables.values()) assignments.sort((left, right) => left.index - right.index);
  return variables;
}

/** The download that a variable holds at a place in the text, or null. */
function downloadHeldAt(variables, name, index) {
  const assignments = variables.get(name) ?? [];
  let low = 0;
  let high = assignments.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (assignments[middle].index < index) low = middle + 1;
    else high = middle;
  }
  return low > 0 && assignments[low - 1].download ? assignments[low - 1] : null;
}

/**
 * Downloads that reach a pipe inside double quotes, as in `echo "$(curl u)" | sh`
 * or `x="$(curl u)"; echo "$x" | sh`. Single quotes expand nothing.
 */
function quotedPipes(text, masked, variables) {
  const candidates = Array.from(text.matchAll(ANY_DOWNLOAD_SUBSTITUTION), (found) => found.index).filter((index) => masked[index] !== text[index]);
  if (variables.size > 0) {
    for (const found of text.matchAll(VARIABLE)) {
      if (downloadHeldAt(variables, found[1], found.index)?.quoted) candidates.push(found.index);
    }
    candidates.sort((left, right) => left - right);
  }
  const matches = [];
  let quote = -1;
  let cursor = 0;
  let done = -1;
  for (const index of candidates) {
    for (; cursor <= index; cursor += 1) if (masked[cursor] === '"' || masked[cursor] === "'") quote = cursor;
    if (index < done || text[index - 1] === '\\') continue;
    let from = index;
    if (masked[index] !== text[index]) {
      if (quote === -1 || masked[quote] !== '"') continue;
      from = masked.indexOf('"', index) + 1;
      if (from === 0) break;
    }
    // One string is one source, however many downloads it holds.
    done = from;
    if (pipesIntoShell(text, masked, from)) matches.push({ index, kind: 'pipe' });
  }
  return matches;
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
    if (runsItsInput(text, masked, program)) return true;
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
    if (program === null || !runsItsInput(text, masked, program)) continue;
    reported = download;
    matches.push({ index: download, kind: 'pipe' });
  }

  const variables = downloadVariables(text, masked);
  matches.push(...quotedPipes(text, masked, variables));
  // A word that starts with a download, or with a variable that holds one.
  const startsWithDownload = (from) => {
    const start = text.slice(from, from + 200);
    if (DOWNLOAD_SUBSTITUTION.test(start)) return true;
    return downloadHeldAt(variables, LEADING_VARIABLE.exec(start)?.[1], from) !== null;
  };

  const starters = /(?:^|[\s;&|(`"'/])(sh|bash|zsh|dash|fish|ksh|ash|su|source|eval|\.)(?=\s|<<<)/gi;
  let unclosed = false;
  for (let found = starters.exec(masked); found !== null; found = starters.exec(masked)) {
    const index = found.index + found[0].length - found[1].length;
    const after = index + found[1].length;
    starters.lastIndex = after;
    const name = found[1].toLowerCase();
    if (name === 'eval') {
      if (startsWithDownload(after)) matches.push({ index, kind: 'substitution' });
      continue;
    }
    if (name !== '.' && name !== 'source') {
      const command = commandFlagEnd(masked, after);
      if (command !== -1) {
        const argument = unclosed ? null : quotedArgument(text, command);
        if (argument === null) {
          // Without quotes a pipe ends the command, and the loop above saw it.
          if (startsWithDownload(command)) matches.push({ index, kind: 'shell-c' });
          continue;
        }
        unclosed = !argument.closed;
        if (runsDownload(argument.script, depth) || startsWithDownload(command) || (downloads(argument.script) && pipesIntoShell(text, masked, argument.end))) {
          matches.push({ index, kind: 'shell-c' });
        }
        continue;
      }
    }
    if (/^(?:\s+-\S+){0,4}\s+<\(\s*(?:sudo\s+)?(?:curl|wget)\b/i.test(masked.slice(after, after + 200))) {
      matches.push({ index, kind: 'substitution' });
      continue;
    }
    const hereString = hereStringEnd(text, masked, after, name === '.' || name === 'source');
    if (hereString !== -1 && startsWithDownload(hereString)) matches.push({ index, kind: 'substitution' });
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
