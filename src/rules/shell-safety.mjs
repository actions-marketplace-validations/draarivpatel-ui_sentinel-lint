/**
 * Second opinion on a command in which the remote shell reader found nothing.
 *
 * Any `sh -c` near a download and a pipe is suspicious, and so is a pipe in
 * front of a shell name. That is a finding unless the whole command is plain
 * enough to be read here in full, and no part of it hands anything to a shell.
 * Whatever this reader does not know, such as a variable, a backslash or two
 * quotes in one word, keeps the finding. Pure module, every scan is linear.
 */

import { maskShellQuotes } from './remote-shell.mjs';

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'fish', 'ksh', 'ash']);
const SHELL_OPTION_NAMES = new Set(['pipefail', 'errexit', 'nounset', 'xtrace']);
const DOWNLOADER = /\b(?:curl|wget)\b/i;
const PIPE_INTO_NAME = /\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|fish|ksh)\b/i;
const SHELL_COMMAND = /\b(?:sh|bash|zsh|dash|fish|ksh)\s+-c\b/i;
const MAX_DEPTH = 4;

// Programs that only read, change or store what a pipe gives them.
const FILTERS = new Set([
  'tar', 'bsdtar', 'cpio', 'gzip', 'gunzip', 'zcat', 'xz', 'unxz', 'xzcat', 'bzip2', 'bunzip2', 'bzcat', 'zstd', 'unzstd', 'unzip', 'funzip',
  'cat', 'tee', 'cut', 'head', 'tail', 'sort', 'uniq', 'wc', 'tr', 'grep', 'egrep', 'fgrep', 'jq', 'base64', 'gpg', 'apt-key',
  'sha1sum', 'sha256sum', 'sha512sum', 'shasum', 'md5sum',
]);
// Programs and keywords that run something else, so the rest of the line can be a command.
const RUNNERS = new Set([
  '.', 'source', 'eval', 'exec', 'trap', 'alias', 'function', 'coproc', 'if', 'then', 'else', 'elif', 'fi', 'for', 'while', 'until', 'do', 'done',
  'case', 'esac', 'select', 'su', 'sudo', 'doas', 'env', 'command', 'nohup', 'time', 'nice', 'ionice', 'busybox', 'xargs', 'parallel', 'timeout',
  'stdbuf', 'setsid', 'chroot', 'script', 'watch', 'at', 'batch', 'mkfifo', 'export', 'enable', 'builtin',
]);

// Commands that only print or handle their arguments, so a variable there starts nothing.
// Not `cd`: the folder decides which file a later `./go` starts.
const INERT = new Set(['echo', 'printf', 'mkdir', 'rm', 'chmod', 'chown', 'test']);
// These may repeat too. They are not INERT, as a variable can name a downloaded package.
const PACKAGE_MANAGERS = new Set(['apt-get', 'apt', 'apk', 'yum', 'dnf']);
// A path, pattern, package file, config file or setting can hand them a download.
const OWN_INPUT = /[/*?[\]~]|\.(?:deb|rpm|apk)$|^-(?:[A-Za-z]*[co]|-(?:con|opt|repo|setopt))/;

const BLANKS = /[ \t]+/y;
const OPERATOR = /\|\||&&|\|&?|;|\n|&(?![&>])/y;
const REDIRECTION = /\d*(?:>>?|<)(?:&\d)?(?![&<>|(])/y;
// A word is one plain piece, or one pair of quotes. Double quotes may hold variables, but no substitution.
const WORD = /(?:'([^']*)'|"((?:[^"$`\\]|\$[A-Za-z_]\w*(?!\w)|\$\{[A-Za-z_]\w*\})*)"|([\w./:=@%,+~^?*[\]-]+))(?=[\s|&;<>]|$)/y;
const NAMES_A_SHELL = /(?:^|[^\w.-])(?:sh|bash|zsh|dash|fish|ksh|ash|su)(?:$|[^\w.-])/i;

function take(pattern, text, index) {
  pattern.lastIndex = index;
  return pattern.exec(text);
}

function baseName(word) {
  return word.slice(Math.max(word.lastIndexOf('/'), word.lastIndexOf('=')) + 1).toLowerCase();
}

/** Position of a shape that needs an explanation, or -1. */
function suspiciousIndex(text) {
  if (!text.includes('|') || !DOWNLOADER.test(text)) return -1;
  const masked = maskShellQuotes(text);
  const download = masked.search(DOWNLOADER);
  if (download !== -1 && PIPE_INTO_NAME.test(masked.slice(download))) return download;
  return masked.search(SHELL_COMMAND);
}

/** True when one command of a pipeline is known and gives nothing to a shell. */
function isPlainCommand(words, piped, state, depth) {
  if (words.length === 0) return !piped;
  const [program, ...args] = words;
  if (program.quoted || !/^[\w.+/-]+$/.test(program.text)) return false;
  if (!INERT.has(program.text) && words.some((word) => word.expands)) return false;
  const name = baseName(program.text);
  const script = SHELLS.has(name) ? args[args.length - 1] : undefined;
  for (const word of words) {
    // The script of "-c" is counted when it is read.
    if (word === script && word.quoted) continue;
    for (const part of word.text.split(/\s+/)) state.names.set(baseName(part), (state.names.get(baseName(part)) ?? 0) + 1);
  }

  if (SHELLS.has(name)) {
    if (piped) return false;
    let index = 0;
    for (; index < args.length && /^-[eluxo]*c?$/.test(args[index].text) && !args[index].quoted; index += 1) {
      const flag = args[index].text;
      if (flag.includes('o') && !SHELL_OPTION_NAMES.has(args[(index += 1)]?.text)) return false;
      if (!flag.endsWith('c')) continue;
      return index + 2 === args.length && script.quoted && isPlainScript(script.text, state, depth + 1);
    }
    // It runs a file. Without a plain name that can be the download, and
    // without a file the shell reads what it is given.
    if (!/^[\w./]/.test(args[index]?.text ?? '') || /[*?[\]~]/.test(args[index].text)) return false;
    state.started.push(baseName(args[index].text));
    state.runsFile = true;
    return true;
  }

  // An argument can name a shell, or be a command for something else.
  if (args.some((word) => NAMES_A_SHELL.test(word.text) || (word.text.includes('|') && DOWNLOADER.test(word.text)))) return false;
  if (name === 'command' && args.length === 2 && args[0].text === '-v') return true;
  if (RUNNERS.has(name)) return false;
  if (FILTERS.has(name)) return true;
  if (piped) return false;
  const repeatable = INERT.has(program.text) || (PACKAGE_MANAGERS.has(program.text) && !args.some((word) => OWN_INPUT.test(word.text)));
  if (repeatable) state.repeatable.set(name, (state.repeatable.get(name) ?? 0) + 1);
  else if (name !== 'curl' && name !== 'wget') state.started.push(name);
  return true;
}

function isPlainScript(text, state, depth) {
  if (depth > MAX_DEPTH) return false;
  let words = [];
  let piped = false;
  let index = 0;
  while (index < text.length) {
    const blanks = take(BLANKS, text, index);
    if (blanks !== null) {
      index += blanks[0].length;
      continue;
    }
    const redirection = words.length === 0 ? null : take(REDIRECTION, text, index);
    if (redirection !== null) {
      index += redirection[0].length;
      continue;
    }
    const operator = take(OPERATOR, text, index);
    if (operator !== null) {
      if (!isPlainCommand(words, piped, state, depth)) return false;
      words = [];
      piped = operator[0] === '|' || operator[0] === '|&';
      index += operator[0].length;
      continue;
    }
    const word = take(WORD, text, index);
    if (word === null) return false;
    words.push({ text: word[1] ?? word[2] ?? word[3], quoted: word[3] === undefined, expands: word[2]?.includes('$') === true });
    index += word[0].length;
  }
  return isPlainCommand(words, piped, state, depth);
}

/** True when the whole command is understood and no shell gets a download. */
function isPlain(text) {
  const state = { names: new Map(), started: [], repeatable: new Map(), runsFile: false };
  // A file that is named twice can be a download that is started afterwards.
  if (!isPlainScript(text, state, 0) || state.started.some((name) => state.names.get(name) !== 1)) return false;
  // Such a command may repeat, but a download saved under its name is still noticed.
  if ([...state.repeatable].some(([name, uses]) => state.names.get(name) !== uses)) return false;
  // Wget picks the name of the file itself.
  return !(state.runsFile && state.names.has('wget'));
}

/**
 * Position of a possible remote shell that cannot be ruled out, or -1.
 * @param {string} written The command as it stands in the file.
 * @param {string} [command] The same command in shell form.
 */
export function unclearRemoteShell(written, command = written) {
  const index = suspiciousIndex(written);
  return index === -1 || isPlain(command) ? -1 : index;
}
