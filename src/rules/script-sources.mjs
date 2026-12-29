/**
 * Where the text in the script of a step can come from.
 *
 * This is a list of what is known, not a search for what is dangerous. A script
 * passes only when every expression, every variable and every command whose
 * output it reads is on the list. Whatever this module does not understand is
 * the answer to "what is not known here".
 *
 * Pure module: no file system, process or network access.
 */

import { describeExpression, findExpressions } from './expressions.mjs';

// One character stands for an expression, and one for the output of a harmless command.
const EXPRESSION = '\uE000';
const OUTPUT = '\uE001';

// Variables that the runner, the system or the shell fills with text that no outsider
// chooses. GITHUB_HEAD_REF has the name of a branch, and GITHUB_EVENT_PATH the whole event.
const FIXED_VARIABLES = new Set([
  'CI', 'GITHUB_ACTION', 'GITHUB_ACTIONS', 'GITHUB_ACTION_PATH', 'GITHUB_ACTION_REPOSITORY', 'GITHUB_ACTOR', 'GITHUB_ACTOR_ID', 'GITHUB_API_URL', 'GITHUB_BASE_REF',
  'GITHUB_ENV', 'GITHUB_EVENT_NAME', 'GITHUB_GRAPHQL_URL', 'GITHUB_JOB', 'GITHUB_OUTPUT', 'GITHUB_PATH', 'GITHUB_REF', 'GITHUB_REF_NAME', 'GITHUB_REF_PROTECTED',
  'GITHUB_REF_TYPE', 'GITHUB_REPOSITORY', 'GITHUB_REPOSITORY_ID', 'GITHUB_REPOSITORY_OWNER', 'GITHUB_REPOSITORY_OWNER_ID', 'GITHUB_RETENTION_DAYS',
  'GITHUB_RUN_ATTEMPT', 'GITHUB_RUN_ID', 'GITHUB_RUN_NUMBER', 'GITHUB_SERVER_URL', 'GITHUB_SHA', 'GITHUB_STATE', 'GITHUB_STEP_SUMMARY', 'GITHUB_TRIGGERING_ACTOR',
  'GITHUB_WORKFLOW', 'GITHUB_WORKFLOW_REF', 'GITHUB_WORKFLOW_SHA', 'GITHUB_WORKSPACE',
  'RUNNER_ARCH', 'RUNNER_DEBUG', 'RUNNER_ENVIRONMENT', 'RUNNER_NAME', 'RUNNER_OS', 'RUNNER_TEMP', 'RUNNER_TOOL_CACHE',
  'HOME', 'HOSTNAME', 'LANG', 'LOGNAME', 'OLDPWD', 'PATH', 'PWD', 'SHELL', 'TEMP', 'TERM', 'TMP', 'TMPDIR', 'USER',
]);
// Names the runner sets again for every step, plus NODE_OPTIONS, which it refuses.
// FIXED_VARIABLES intentionally leaves out attacker influenced defaults such as
// GITHUB_HEAD_REF; they still belong here because the write does not survive.
const RUNNER_RESET_VARIABLES = new Set([
  ...[...FIXED_VARIABLES].filter((name) => name === 'CI' || name.startsWith('GITHUB_') || name.startsWith('RUNNER_')),
  'GITHUB_EVENT_PATH', 'GITHUB_HEAD_REF', 'NODE_OPTIONS',
]);

export function isRunnerResetVariable(name) {
  const upper = name.toUpperCase();
  return upper.startsWith('RUNNER_') || RUNNER_RESET_VARIABLES.has(upper);
}

const SHELL_VARIABLES = new Set(['BASHPID', 'BASH_LINENO', 'BASH_SOURCE', 'BASH_VERSION', 'BASH_VERSINFO', 'EPOCHREALTIME', 'EPOCHSECONDS', 'EUID', 'FUNCNAME', 'HOSTTYPE', 'IFS', 'LINENO', 'MACHTYPE', 'OSTYPE', 'PIPESTATUS', 'PPID', 'RANDOM', 'SECONDS', 'SHLVL', 'UID']);
const POWERSHELL_VARIABLES = new Set(['args', 'error', 'false', 'home', 'iscoreclr', 'islinux', 'ismacos', 'iswindows', 'lastexitcode', 'null', 'pid', 'pscommandpath', 'pshome', 'psscriptroot', 'psversiontable', 'pwd', 'true']);
const CMD_VARIABLES = new Set(['CD', 'CMDCMDLINE', 'COMSPEC', 'DATE', 'ERRORLEVEL', 'OS', 'PROCESSOR_ARCHITECTURE', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'SYSTEMDRIVE', 'SYSTEMROOT', 'TIME', 'USERPROFILE', 'WINDIR']);

// Ways to reach the environment, or text from elsewhere, without a name behind a dollar sign.
const OTHER_TEXT_RE = new RegExp([
  /\b(?:environ|ENVIRON|getenv|getline)\b|\bprocess\.env\b|\bENV[[{]|%ENV\b/,
  /(?<![\w.$-])(?:env|printenv|envsubst)(?![\w-])/,
  /(?<![\w./$-])(?:source|read|mapfile|readarray|select|getopts|compgen|coproc|let)(?![\w./=:-])/,
  /(?:^|[;|&({`!]|\b(?:then|do|else|if|elif|while|until|time|command|builtin)[ \t])[ \t]*["'\\]?\.["']?[ \t]/,
  /\b(?:declare|local|typeset|export|readonly)[ \t]+-\w*[inp]/,
].map(({ source }) => source).join('|'), 'm');
// A program that runs what an earlier one prints, and another shell with its own way to read a variable.
const RUNS_OUTPUT_RE = /\|[^|\n]*(?<![\w.-])(?:bash|sh|zsh|dash|ksh|python[\d.]*|node|perl|ruby|xargs|parallel|cmd|powershell|pwsh|iex|Invoke-Expression)(?![\w-])|\bcmd(?:\.exe)?[ \t]+\/\/?c\b/i;
const COMMENT_LINE_RE = /^[ \t]*#.*$/gm;

const NAME = '[A-Za-z_]\\w*';

/** The words of a command, or null for one with an open quote. */
function splitWords(text) {
  const words = [];
  const word = /\s*((?:'[^']*'|"(?:[^"\\]|\\[^])*"|\\[^]|[^\s'"\\])+)/y;
  while (word.lastIndex < text.length) {
    const from = word.lastIndex;
    const match = word.exec(text);
    if (match === null) return text.slice(from).trim() === '' ? words : null;
    words.push(match[1]);
  }
  return words;
}

const PRINTS_RE = /^(?:arch|basename|date|dirname|echo|expr|mktemp|nproc|printf|pwd|seq|uname|whoami)$/;
const COMMIT_RE = /^git rev-parse (?:--short(?:=\d+)? |--verify )?(?:"?\$\{?GITHUB_SHA\}?"?|HEAD)$/;
// The most operands of a filter that are not the name of a file.
const FILTER_OPERANDS = new Map([['awk', 1], ['bc', 0], ['cut', 0], ['grep', 1], ['head', 0], ['rev', 0], ['sed', 1], ['sort', 0], ['tail', 0], ['tr', 2], ['uniq', 0], ['wc', 0]]);
const AWK_PROGRAM_RE = /^'\{ ?print (?:\$(?:\d+|NF)[ ,]*)+\}'$/;
const SED_PROGRAM_RE = /^(["']?)(?:s([^\w\s\\])(?:\\.|(?!\2)[^\\])*\2(?:\\.|(?!\2)[^\\])*\2[gIip\d]*|\/(?:\\.|[^/\\])*\/[dp]|[\d$,]+[dpq])\1$/;

/** True for a pipe whose output has only its own arguments in it, as in `echo "$X" | tr a-z A-Z`. */
function isHarmlessOutput(command) {
  if (COMMIT_RE.test(command.trim())) return true;
  if (/[<>;&\n`]|\|\|/.test(command) || OTHER_TEXT_RE.test(command)) return false;
  const words = splitWords(command.replace(/\|/g, ' | '));
  if (words === null || words.length === 0 || words.some((word) => /[*?[]/.test(word.replace(/'[^']*'|"[^"]*"/g, '')))) return false;
  // A quoted star is one again when the output stands somewhere without quotes.
  if (/[*?[]/.test(command.split('|', 1)[0])) return false;
  let start = 0;
  for (let index = 0; index <= words.length; index += 1) {
    if (index < words.length && words[index] !== '|') continue;
    const [name, ...rest] = words.slice(start, index);
    if (start === 0) {
      if (!PRINTS_RE.test(name) || (name === 'date' && rest.some((word) => /^-\w*[fr]|^--(?:file|reference)/.test(word)))) return false;
    } else {
      const most = FILTER_OPERANDS.get(name);
      if (most === undefined || rest.some((word) => /^--/.test(word) || (name === 'awk' ? /^-[^F]/.test(word) : name !== 'cut' && /^-\w*[fr]/i.test(word)) || (name === 'grep' && /^-\w*e/.test(word)))) return false;
      const operands = rest.filter((word, at) => {
        const option = /^-[A-Za-z]*([A-Za-z])$/.exec(rest[at - 1] ?? '')?.[1];
        return !word.startsWith('-') && !(/[cfkn]/.test(option) && /^\d[\d,-]*$/.test(word)) && !(option === { awk: 'F', cut: 'd', sort: 't' }[name] && option !== undefined);
      });
      if (operands.length > most || (name === 'sed' && !operands.every((word) => SED_PROGRAM_RE.test(word))) || (name === 'awk' && !operands.every((word) => AWK_PROGRAM_RE.test(word)))) return false;
    }
    start = index + 1;
  }
  return true;
}

/** One character for a piece of the script, and the variables in it. */
const shortened = (piece, pattern = new RegExp(`\\$\\{?#?(${NAME})`, 'g')) => OUTPUT + [...piece.matchAll(pattern)].map((match) => ['$', '{', match[1], '}'].join('')).join('');
const ANY_NAME_RE = () => /(?<![\w])([A-Za-z_]\w*)/g;

/** The script without its comments. The text of a heredoc has none, so nothing goes from a script with one. */
function withoutComments(text) {
  if (text.includes('<<')) return text;
  return text.replace(/\$'(?:[^'\\]|\\[^])*'|'[^']*'|"(?:[^"\\]|\\[^])*"|\\[^]|\$\{[^}\n]{0,200}\}|(?<![^\s;&|()])#[^\n]*/g, (part) => (part.startsWith('#') ? '' : part));
}

/** True when a loop, a list or a variable takes the names of files, now or where it is used without quotes. */
function namesFiles(text) {
  const inList = text.split('=(').slice(1).some((list) => /[*?]/.test(list.split(')', 1)[0]));
  return inList || text.split(/[\n;]/).some((command) => {
    const plain = command.replace(/\$\{\w{1,200}[%#/][^}]{0,200}\}|\$[?*]/g, '');
    const value = /(?:^|[\s&|({])(?:\w{1,200}\+?=|set[ \t])/.exec(plain);
    if (value !== null && /[*?]/.test(plain.slice(value.index))) return true;
    const loop = /\bfor[ \t]+\w+[ \t]+in[ \t]/.exec(command);
    return loop !== null && /[*?[]/.test(command.slice(loop.index).replace(/\$\{[^}]{0,200}\}/g, ''));
  });
}

/** The script without messages for the log, whose words are not commands: `echo "Released from source"`. */
const withoutMessages = (text) => text.replace(/^([ \t]*echo[ \t]+)(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*')(?=[ \t]*(?:;|$))/gm, '$1');

const RUNNER_FILE_RE = /GITHUB_(?:ENV|PATH)\b|>[ \t]*["']?\uE000/;
// One command that prints text, on a line of its own.
const PRINT_LINE_RE = /^[ \t]*(?:(?:if|then|else|do|\[[^\]]*\][ \t]*&&)[ \t]+)*(?:echo|printf|cat[ \t]*(?:>>?[ \t]*\S+[ \t]*)?<<-?)[^|;&]*(?:\|[ \t]*tee\b[^|;&]*)?$/;

/** False when a line does more than print text to the files that set variables for later steps. */
function writesOnlyText(text) {
  return text.replace(/\\\n/g, ' ').split('\n').every((line) => !RUNNER_FILE_RE.test(line) || PRINT_LINE_RE.test(line));
}

/**
 * The text without the parts that are easier to read on their own: each `$(...)`
 * that only prints its own arguments, arithmetic, `[[ ]]` and the head of a function.
 */
function simplified(given) {
  const text = given
    .replace(/\$?\(\(([^()`\n]{0,500})\)\)/g, (all, sum) => shortened(sum, ANY_NAME_RE()))
    .replace(/\[\[[ \t]([^\n]{0,1000}?)[ \t]\]\]/g, (all, condition) => (/\$\(|`/.test(condition) ? all : `[ ${shortened(condition)}${shortened([...condition.matchAll(/(?<![\w$])([A-Za-z_]\w*)[ \t]+-(?:eq|ne|lt|le|gt|ge)\b|-(?:eq|ne|lt|le|gt|ge)[ \t]+([A-Za-z_]\w*)/g)].map((match) => match[1] ?? match[2]).join(' '), ANY_NAME_RE())} ]`))
    .replace(/^([ \t]*)(?:function[ \t]+)?[A-Za-z_][\w-]*[ \t]*\([ \t]*\)[ \t]*\n?[ \t]*\{(?=\s)/gm, (all, indent) => `${indent}${FUNCTION}`);
  return withoutHarmlessCommands(text);
}

function withoutHarmlessCommands(text) {
  let before;
  let now = text;
  // The innermost ones first. More than a few inside each other are not followed.
  for (let round = 0; round < 4 && now !== before; round += 1) {
    before = now;
    now = now.replace(/\$\((?!\()([^()]{0,1000})\)/g, (all, command) => (isHarmlessOutput(command) ? shortened(command) : all));
  }
  return now;
}

const FUNCTION = 'function{';
const OPENS = new Map([['if', 'if'], [FUNCTION, '{'], ['while', 'loop'], ['until', 'loop'], ['for', 'loop'], ['case', 'case'], ['{', '{']]);
const MAX_BLOCKS = 100;
const CLOSES = new Map([['fi', 'if'], ['done', 'loop'], ['esac', 'case'], ['}', '{']]);

/** The end of the line that has only this word, or -1. */
function endOfHeredoc(text, from, mark, tabs) {
  for (let start = from; start < text.length;) {
    const next = text.indexOf('\n', start);
    const end = next === -1 ? text.length : next;
    const line = text.slice(start, end);
    if ((tabs ? line.replace(/^\t+/, '') : line) === mark) return end;
    start = end + 1;
  }
  return -1;
}

/**
 * Where a POSIX script surely gave a variable a value before a place: the ranges
 * `[from, to)` for each name. Reading stops at whatever is not plain, so what
 * comes behind it has no such range.
 */
function shellAssignments(text) {
  const ranges = new Map();
  const add = (names, from, to) => {
    for (const name of names) {
      if (!ranges.has(name)) ranges.set(name, []);
      ranges.get(name).push([from, to]);
    }
  };
  // Every block has the names that are set in it, and where.
  const stack = [{ type: 'script', set: new Map(), branches: [], hasElse: false }];
  const endBranch = (block, at) => {
    for (const [name, from] of block.set) add([name], from, at);
    block.branches.push({ names: new Set(block.set.keys()), leaves: block.leaves === true });
    block.set = new Map();
    block.leaves = false;
  };
  const open = (first, joined) => stack.push({ type: OPENS.get(first), set: new Map(), branches: [], hasElse: false, isFunction: first === FUNCTION, isPlain: first !== FUNCTION && /^[\n;]$/.test(joined), isFresh: first === 'case' });
  const close = (type, at, operator) => {
    const block = stack.at(-1);
    if (block.type !== type || stack.length === 1) return false;
    // Nothing stands behind the last `;;`.
    if (type !== 'case' || block.isFresh !== true) endBranch(block, at);
    stack.pop();
    // In a pipe or in the background the block has its own variables, and behind && it may not run.
    if (block.isPlain !== true || !/^[\n;]$/.test(operator)) return true;
    const branches = block.branches.filter(({ leaves }) => !leaves);
    // A name that every way through the block sets has a value behind it as well.
    if (block.hasElse && branches.length > 0) for (const name of branches[0].names) if (branches.every(({ names }) => names.has(name)) && !stack.at(-1).set.has(name)) stack.at(-1).set.set(name, at);
    if (type === '{') for (const name of block.branches[0].names) if (!stack.at(-1).set.has(name)) stack.at(-1).set.set(name, at);
    return true;
  };
  // Nobody knows where the open blocks end when the reading stops. What is set outside of them stays set.
  const finish = () => {
    for (const block of stack) endBranch(block, block.type === 'script' ? text.length : commandStart);
    return ranges;
  };

  const heredocs = [];
  const piece = /\$'(?:[^'\\]|\\[^])*'|\$"(?:[^"\\]|\\[^])*"|'[^']*'|"(?:[^"\\]|\\[^])*"|\\[^]|<<<|<<-?[ \t]*(["']?)([\w.]+)\1|\n|;;|&&|\|\||[;&|()]|[ \t]+|(?<![^\s;&|()])#[^\n]*|(?:\$(?!['"])|[^\s'"\\;&|()#<$])+|[#<]/y;
  let command = [];
  let commandStart = 0;
  let word = '';
  let before = '\n';
  const endWord = () => {
    if (word !== '') command.push(word);
    word = '';
  };
  const endCommand = (at, operator) => {
    endWord();
    let words = command;
    command = [];
    const joined = before;
    before = operator;
    for (let round = 0; words.length > 0; round += 1) {
      // Nobody writes so many blocks inside each other.
      if (round > MAX_BLOCKS || stack.length > MAX_BLOCKS) return false;
      const [first] = words;
      const block = stack.at(-1);
      if (OPENS.has(first)) {
        open(first, joined);
        if (first === 'case') return true;
        if (first === 'for') {
          const list = words.slice(3);
          if (words[2] === 'in' && !list.some((item) => /[*?[]/.test(item.replace(/'[^']*'|"[^"]*"/g, '')))) stack.at(-1).loop = words[1];
          return true;
        }
        words = words.slice(1);
      } else if (first === 'then' || first === 'do') {
        // The condition always ran, and what it set counts in the block.
        if (block.type === 'loop' && block.loop !== undefined) block.set.set(block.loop, commandStart);
        words = words.slice(1);
      } else if (first === 'elif' || first === 'else') {
        if (block.type !== 'if') return false;
        endBranch(block, commandStart);
        if (first === 'else') block.hasElse = true;
        words = words.slice(1);
      } else if (CLOSES.has(first)) {
        if (!close(CLOSES.get(first), at, operator)) return false;
        return words.length === 1 || !/=/.test(words[1]);
      } else break;
    }
    if (words.length === 0) return true;
    stack.at(-1).isFresh = false;
    if (words[0] === 'exit') stack.at(-1).leaves ||= /^[\n;]$/.test(joined) && /^[\n;]$/.test(operator);
    const isDeclaration = /^(?:export|readonly|local|declare|typeset)$/.test(words[0]);
    const values = isDeclaration ? words.slice(1) : words;
    // With an option it can fail or make the name read-only, and `local` fails outside a function.
    if (isDeclaration && (values.some((item) => item.startsWith('-')) || (words[0] === 'readonly' && values.some((item) => !item.includes('='))) || (words[0] === 'local' && !stack.some(({ isFunction }) => isFunction)))) return false;
    const names = values.map((item) => new RegExp(`^(${NAME})=`).exec(item)?.[1]);
    // `NAME=value program` sets it for the program only. Behind && it may not run, and in a pipe it is lost.
    if (names.includes(undefined) || /^(?:&&|\|\||\|)$/.test(joined) || operator === '|' || operator === '&') return true;
    for (const name of names) if (!stack.at(-1).set.has(name)) stack.at(-1).set.set(name, at);
    return true;
  };

  while (piece.lastIndex < text.length) {
    const at = piece.lastIndex;
    const match = piece.exec(text);
    if (match === null) return finish();
    const [part, , end] = match;
    if (command.length === 0 && word === '') commandStart = at;
    if (end !== undefined) heredocs.push({ end, tabs: part.startsWith('<<-') });
    else if (/^[ \t]/.test(part)) endWord();
    else if (part === '(') {
      // A list for an array. Any other bracket starts commands that are not read here.
      const list = new RegExp(`^${NAME}\\+?=$`).test(word) ? /\((?:'[^']*'|"(?:[^"\\]|\\[^])*"|[^()'"])*\)/y : null;
      if (list === null) return finish();
      list.lastIndex = at;
      if (list.exec(text) === null) return finish();
      word += '()';
      piece.lastIndex = list.lastIndex;
    } else if (part === ')') {
      // The end of a pattern in `case`.
      endWord();
      if (command[0] === 'case' && command[2] === 'in') {
        open('case', before);
        command = command.slice(3);
      }
      const block = stack.at(-1);
      if (block.type !== 'case' || block.isFresh !== true || command.includes('case')) return finish();
      if (command.at(-1) === '*') block.hasElse = true;
      command = [];
      before = '\n';
    } else if (part === ';;') {
      if (!endCommand(at, ';') || stack.at(-1).type !== 'case') return finish();
      endBranch(stack.at(-1), at);
      stack.at(-1).isFresh = true;
    } else if (/^(?:\n|&&|\|\||[;&|])$/.test(part)) {
      if (!endCommand(at, part)) return finish();
      if (part === '\n') {
        for (const { end: mark, tabs } of heredocs.splice(0)) {
          const last = endOfHeredoc(text, piece.lastIndex, mark, tabs);
          if (last === -1) return finish();
          piece.lastIndex = Math.min(last + 1, text.length);
        }
      }
    } else if (!part.startsWith('#') || word !== '') word += part;
  }
  endCommand(text.length, '\n');
  return finish();
}

/** Variables that a POSIX script reads, or a word for what is not understood. */
function readShell(given) {
  const text = simplified(withoutComments(given));
  if (/\$\(|`|[<>]\(/.test(text) || RUNS_OUTPUT_RE.test(text)) return { other: 'the output of a command' };
  // A group such as `{ echo A=1; } >> "$GITHUB_ENV"` is one that is not read.
  if (!writesOnlyText(text)) return { other: 'a value that is not followed' };
  if (OTHER_TEXT_RE.test(withoutMessages(text)) || namesFiles(text) || new RegExp(`\\$\\{?[!#]?${EXPRESSION}|\\$\\{!|\\$\\{(?![\\w#@*?!$-])`).test(text)) return { other: 'text that is not followed' };
  const reads = [];
  for (const match of text.matchAll(new RegExp(`\\$\\{?#?(${NAME})`, 'g'))) reads.push({ name: match[1], at: match.index });
  for (const match of text.matchAll(/(?<![\w$])([A-Za-z_]\w*)["']?[ \t]+-(?:eq|ne|lt|le|gt|ge)\b|-(?:eq|ne|lt|le|gt|ge)[ \t]+["']?([A-Za-z_]\w*)/g)) reads.push({ name: match[1] ?? match[2], at: match.index });
  // The place in a text or a list is a sum as well.
  for (const match of text.matchAll(/\$\{#?\w+(?:\[|:[ \t]*)([A-Za-z_]\w*)/g)) reads.push({ name: match[1], at: match.index });
  return { reads, assigned: shellAssignments(text), isFixed: (name) => FIXED_VARIABLES.has(name) || SHELL_VARIABLES.has(name) };
}

/** True for text that has only strings, numbers, variables and what joins them. One pass, without going back. */
function isPlainValue(text) {
  const piece = /"(?:[^"`]|`[^])*"|'[^']*'|\$(?:env:)?\w+|\$\{(?:env:)?\w+\}|-(?:f|join|replace)\b|@\(|[\s\d.+,)\uE000]/y;
  while (piece.lastIndex < text.length) if (!piece.test(text)) return false;
  return true;
}

/** The same for PowerShell. Its own variables count when plain text is all that they get. */
function readPowerShell(text) {
  const code = /@["']/.test(text) ? text : text.replace(COMMENT_LINE_RE, '');
  if (RUNS_OUTPUT_RE.test(code) || /\$\(|\]::|(?<!`)&\s*\{|[=(|;{]\s*(?:Get-|Read-|Receive-|Import-|Invoke-|ConvertFrom-)|\(\s*[A-Za-z][\w.\\/-]*(?:\s|\))/i.test(code)) return { other: 'the output of a command' };
  if (/\benv:(?!\w)|\benv:\w*\*|GetEnvironmentVariable|\benvironment\b|(?<![\w$:])env:|<#|\$\w+\s+in\b|Variable\b|\s-[oepwi]v\b|\bsv\s|\bImport-Module\b|(?:^|[\n;{}(|=&])[ \t]*\.\s|\$\uE000|\$\{\uE000/i.test(code.replace(/\$\{?env:/gi, '$ '))) return { other: 'text that is not followed' };
  // Whatever a variable gets has to be plain text, also one from the env: of the step.
  for (const line of text.split(/[\n;]/)) {
    const found = /\$\{?[\w:]+\}?(?:\[[^\]]{0,200}\]|\.\w+)*\s*[-+*/%?]*=(?!=)/.exec(line);
    const value = found === null ? null : line.slice(found.index + found[0].length);
    if (value !== null && (value.trim() === '' || !isPlainValue(value))) return { other: 'a value that is not followed' };
  }
  if (text.split(/[\n;]/).some((line) => RUNNER_FILE_RE.test(line) && !/^\s*(?:["'$]|(?:echo|Write-Output|Add-Content|Out-File)\b)/i.test(line))) return { other: 'the output of a command' };
  const reads = [];
  for (const match of text.matchAll(/\$\{?env:(\w+)/gi)) reads.push({ name: match[1], at: match.index });
  const assigned = new Map();
  for (const match of text.matchAll(/\$\{?(?!env:)([A-Za-z_]\w*)(?!\w*:\w)\}?/gi)) {
    const name = match[1].toLowerCase();
    if (POWERSHELL_VARIABLES.has(name)) continue;
    if (!assigned.has(name)) {
      const lineStart = text.lastIndexOf('\n', match.index) + 1;
      const [value] = /^[^\n;]*/.exec(text.slice(match.index + match[0].length));
      const isPlain = text.slice(lineStart, match.index).trim() === '' && !/[{}]/.test(text.slice(0, match.index).replace(/\$\{\w+\}/g, '')) && /^\s*=/.test(value) && isPlainValue(value.replace(/^\s*=/, '')) && !new RegExp(`\\$\\{?${name}\\b`, 'i').test(value);
      if (!isPlain) return { other: `the variable "${match[1]}"` };
      assigned.set(name, true);
    }
  }
  // A script file runs in the same process, so it can change every variable for the lines behind it.
  const file = /\.ps1\b[^\n;]*/i.exec(code);
  return { reads, changedFrom: file === null ? Infinity : text.indexOf(file[0]) + file[0].length, assigned: new Map(), ignoresCase: true, isFixed: (name) => FIXED_VARIABLES.has(name.toUpperCase()) };
}

/** The same for cmd. */
function readCmd(text) {
  if (RUNS_OUTPUT_RE.test(text) || /%%[A-Za-z~]|%\uE000|!\uE000|\bset\s*"?\/p\b|\bcall\s+(?!:)|\bfor\s+\/f\b/i.test(text)) return { other: 'text that is not followed' };
  if (text.split(/[\n&]/).some((line) => RUNNER_FILE_RE.test(line) && !/^[\s@(]*(?:>>?\s*\S+\s*)?echo\b/i.test(line))) return { other: 'the output of a command' };
  const reads = [];
  for (const match of text.matchAll(/%([^%\n:]+)(?::[^%\n]*)?%|!([^!\n:]+)(?::[^!\n]*)?!/g)) reads.push({ name: match[1] ?? match[2], at: match.index });
  const assigned = new Map();
  if (!/\bgoto\b|\bcall\b|\bendlocal\b|\^\s*\n/i.test(text)) {
    let depth = 0;
    let at = 0;
    for (const line of text.split('\n')) {
      const [, name] = /^\s*@?set\s+"?([A-Za-z_]\w*)=[^&|<>()]*$/i.exec(line) ?? [];
      if (depth === 0 && name !== undefined) assigned.set(name.toUpperCase(), [[at + line.length, text.length]]);
      depth += (line.match(/\(/g) ?? []).length - (line.match(/\)/g) ?? []).length;
      if (depth < 0) break;
      at += line.length + 1;
    }
  }
  return { reads, assigned, ignoresCase: true, isFixed: (name) => FIXED_VARIABLES.has(name.toUpperCase()) || CMD_VARIABLES.has(name.toUpperCase()) };
}

const READERS = { posix: readShell, powershell: readPowerShell, cmd: readCmd };
const scripts = new WeakMap();

/** The script of a node, read once for each kind of shell. */
function readScript(node, script, reader) {
  if (!scripts.has(node)) scripts.set(node, new Map());
  const cache = scripts.get(node);
  if (!cache.has(reader)) {
    const expressions = findExpressions(script);
    let text = '';
    let from = 0;
    for (const { start, end } of expressions) {
      text += script.slice(from, start) + EXPRESSION;
      from = end;
    }
    text += script.slice(from);
    const read = READERS[reader];
    const found = read === undefined ? { other: reader === 'javascript' ? 'JavaScript, which is not followed' : 'a language that is not followed' } : text.includes('${{') ? { other: 'an expression that does not close' } : read(text);
    cache.set(reader, { expressions, words: [...new Set(text.toLowerCase().match(/[a-z_]\w*/g))], ...found });
  }
  return cache.get(reader);
}

/**
 * What the script of a step uses that is not surely written by the project, in
 * words for a note, or null when everything in it is known.
 *
 * @param {{node: object, script: string, scope: object, reader: string|null}} step
 * @param {(source: object) => boolean} isKnown Judges the source of an expression or an `env:` value.
 */
export function unknownSource({ node, script, scope, reader }, isKnown) {
  const { expressions, words, other, reads = [], changedFrom = Infinity, assigned, ignoresCase = false, isFixed } = readScript(node, script, reader);
  for (const { text } of expressions) if (!isKnown(describeExpression(text, scope))) return { expression: text };
  // By any other way to read a variable, its name stands somewhere in the script.
  const named = new Set(reads.map(({ name }) => name.toLowerCase()));
  for (const word of words) {
    const value = named.has(word) ? undefined : scope.get(word);
    if (value !== undefined && !isKnown(value)) return `the variable "${value.spellings[0]}"`;
  }
  if (other !== undefined) return other;
  for (const { name, at } of reads) {
    if (assigned.get(ignoresCase ? name.toUpperCase() : name)?.some(([start, end]) => at >= start && at < end)) continue;
    const declared = scope.get(name.toLowerCase());
    const isDeclared = declared !== undefined && (ignoresCase || declared.spellings.includes(name));
    const isSure = declared === undefined
      // An earlier step can have set PATH or HOME. Runner default names are set again for each step.
      ? isFixed(name) && (scope.runnerRewritten !== true || /^(?:GITHUB|RUNNER)_/i.test(name))
      : isDeclared && isKnown(declared) && !scope.isReplaceable(name.toLowerCase());
    if (isSure && at < changedFrom) continue;
    return `the variable "${name}"`;
  }
  return null;
}
