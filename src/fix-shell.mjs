/**
 * Shell reading for --fix: decide how a "${{ ... }}" expression inside a run
 * script can be replaced by a variable, or why it must stay as it is.
 *
 * The runner expands expressions before the shell starts, so an expression is
 * opaque text here: its own quotes and operators are not shell syntax. The
 * reader is strict on purpose. Anything it does not understand is a reason to
 * leave the line alone. It only reads text and never runs anything.
 */

const MAX_DEPTH = 32;
const HOLE = '\u0000';

export const REASONS = Object.freeze({
  unreadable: 'the shell quoting of the script could not be read',
  comment: 'it is in a shell comment, so remove it by hand',
  ansi: "it is inside a $'...' string",
  arithmetic: 'it is used in shell arithmetic, which can run code',
  parameter: 'it is inside a ${...} expansion',
  backtick: 'it is inside backticks',
  array: 'it is inside a shell array',
  escaped: 'a backslash or dollar sign stands right before it',
  heredocQuoted: 'it is in a heredoc with a quoted delimiter, where variables are not expanded',
  heredocCode: 'it is in a command substitution inside a heredoc',
  command: 'it chooses the command that runs',
  dynamicCommand: 'the command that receives it is not a fixed name',
  code: 'the command that receives it can run its input as code',
  laterCode: 'the script later uses the value as code',
  redirect: 'it chooses a file to read or write',
  runnerFile: 'the value reaches GITHUB_ENV or GITHUB_PATH',
  scriptFile: 'the value is written to a script file',
  specialVariable: 'it is assigned to a variable that changes how programs run',
  pattern: 'it is used as a pattern',
  list: 'it has no quotes and could hold several arguments, so quoting could change the command',
  builtText: 'the expression builds shell text from its own string literals',
  function: 'it is passed to a function of the script',
  functionOutput: 'the script uses the output of one of its functions, which may hold the value',
  variableName: 'it chooses the name of a shell variable',
  powershell: 'only a double quoted string that is printed or assigned is changed in PowerShell',
  powershellUse: 'the value may be used as more than printed text',
  fileUse: 'the value is written to a file, and the script also runs or reads files',
  alias: 'the script uses an alias, so a command may not be what it looks like',
  coproc: 'the script uses coproc',
  lastArgument: 'the script uses $_, which can hold the value of the command before it',
  outputProcess: 'the script uses >(...), which hands output to a command',
  numberedInput: 'the script moves input through a numbered file descriptor',
  dynamicRead: 'read receives a variable name or option chosen by a variable',
  freeText: 'it has no quotes and is free text, so quoting would change how the shell reads it',
});

const PREFIX_WORDS = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', '{']);
const CLOSER_WORDS = new Set(['}', 'done', 'fi', 'esac']);
const PRINTERS = new Set(['echo', 'printf', 'true', ':']);
const DECLARERS = new Set(['export', 'declare', 'typeset', 'local', 'readonly']);
const READERS = new Set(['read', 'mapfile', 'readarray']);
const WRAPPERS = new Set([
  'sudo', 'doas', 'env', 'command', 'builtin', 'exec', 'nohup', 'nice', 'ionice', 'timeout', 'stdbuf', 'setsid',
  'chroot', 'xvfb-run', 'npx', 'bunx', 'uvx', 'pnpx',
]);
// Programs that run a script file, or code from an option or from stdin.
const INTERPRETERS =
  /^(?:sh|bash|dash|zsh|ksh|ash|fish|busybox|python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|tsx|ts-node|ruby|perl|php|lua|rscript|pwsh|powershell|tclsh|groovy|osascript|julia)(?:\.exe)?$/;
// Programs whose arguments are, or can hold, a program of some kind.
const CODE_COMMANDS = new Set([
  'eval', 'ssh', 'su', 'sed', 'gsed', 'awk', 'gawk', 'mawk', 'nawk', 'jq', 'yq', 'xargs', 'parallel', 'psql', 'mysql',
  'mariadb', 'sqlite3', 'sqlcmd', 'mongo', 'mongosh', 'redis-cli', 'cmd', 'cmd.exe', 'expect', 'm4', 'gdb',
]);
// The same, but common as ordinary argument words, so only as the command.
const CODE_COMMANDS_AT_START = new Set([
  '.', 'source', 'set', 'trap', 'alias', 'let', 'make', 'gmake', 'find', 'watch', 'script', 'at', 'batch', 'bc', 'dc', 'ed',
  'ex', 'vi', 'vim', 'unset', 'read', 'mapfile', 'readarray', 'getopts', 'enable', 'bind', 'complete', 'flock', 'history', 'fc', 'hash',
]);
// Programs that treat stdin as commands. sed, awk and jq read data from it.
const STDIN_CODE = new Set([
  'eval', 'ssh', 'su', 'xargs', 'parallel', 'psql', 'mysql', 'mariadb', 'sqlite3', 'sqlcmd', 'mongo', 'mongosh',
  'redis-cli', 'cmd', 'cmd.exe', 'expect', 'm4', 'gdb',
]);
const STDIN_CODE_AT_START = new Set(['.', 'source', 'make', 'gmake', 'at', 'batch', 'bc', 'dc', 'ed', 'ex', 'vi', 'vim']);
const AWK = /^[gmn]?awk$/;
const SED = /^g?sed$/;
// An awk program that runs a command, and a sed script with "e", also as a flag.
const AWK_RUNS = /system|\||getline|^-f|^--file|^@/;
const SED_RUNS = /(?:^|[;{}\s0-9$/])e(?:\s|$|[;}])|[^A-Za-z0-9\s][a-df-zA-Z0-9]*e[a-zA-Z0-9]*(?:$|[;}\s])/;
const SED_FILE = /^-[a-zA-Z]*f|^--file|^(?:-[a-zA-Z]*e|--expression=).+/;
// The same for writing a file.
const SED_WRITES = /(?:^|[;{}\s$/|#,])[gipIM0-9]*[wW]\s*\S|[wW]\s+\S|^-[a-zA-Z]*i|^--in-place/;
const LAST_ARGUMENT = /\$(?:_|\{[!#]?_)(?![A-Za-z0-9_])/;
// The index in ${a[index]} and the offset and length in ${a:offset:length}.
const PARAMETER_ARITHMETIC = /\$\{[!#]?[A-Za-z0-9_@*]{1,100}(?:\[([^\]]{0,1000})\]?)?(?::(?![-=?+])([^}]{0,1000}))?/g;
// "${!name}" reads its value as a parameter, and an index in that can run code.
const INDIRECT = /\$\{!([A-Za-z_][A-Za-z0-9_]*)/g;
// With this option the words after the image go to another program.
const ENTRYPOINT = /^--entrypoint(?:=|$)/;
const CODE_OPTIONS = /^(?:-c|-exec|-execdir|--exec|--eval|--execute|--command|--jq|--template)(?:=|$)/;
const ARITHMETIC_TESTS = new Set(['-eq', '-ne', '-lt', '-le', '-gt', '-ge']);
const PATTERN_OPERATORS = new Set(['=', '==', '!=', '=~']);
const SPECIAL_VARIABLE =
  /^(?:PATH|IFS|ENV|SHELL|SHELLOPTS|BASHOPTS|BASH_ENV|BASH_FUNC.*|PS[0-4]|PROMPT_COMMAND|EDITOR|VISUAL|PAGER|LD_.*|DYLD_.*|GIT_.*|NODE_OPTIONS|NODE_PATH|PYTHONPATH|PYTHONSTARTUP|PYTHONHOME|PERL5?OPT|PERL5?LIB|RUBYOPT|RUBYLIB|JAVA_TOOL_OPTIONS|MAKEFLAGS)$/;
const SCRIPT_FILE = /\.(?:sh|bash|zsh|ksh|py|js|mjs|cjs|ts|rb|pl|php|lua|ps1|psm1|cmd|bat)$/i;
const RUNNER_FILE = /GITHUB_(?:ENV|PATH)(?![A-Za-z0-9_])/;
// Targets that may be written without a look at what the script reads.
const SAFE_TARGET = /^("?)(?:\$(\{?)(GITHUB_(?:OUTPUT|ENV|STEP_SUMMARY))(\}?)|\/dev\/(?:null|stdout|stderr))\1$/;
const OUTPUT_OPERATORS = new Set(['>', '>>', '>|', '&>', '&>>', '<>', '>&']);
// Commands that never run or read a file that they are given.
const NO_FILE_USE = new Set([
  'echo', 'printf', 'true', 'false', ':', 'exit', 'return', 'break', 'continue', 'cd', 'pushd', 'popd', 'mkdir', 'pwd',
  'sleep', 'date', 'test', '[', '[[', 'export', 'local', 'declare', 'typeset', 'readonly', 'unset', 'shift', 'set',
  'tee', 'tr', 'read', 'for', 'select', 'case', 'in', 'esac', 'done', 'fi', 'then', 'do', 'else', 'function', '}',
]);
// Words that hide what a name runs, looked for where the reader does not go.
const HIDDEN_ALIAS = /(?:^|[^A-Za-z0-9_-])alias(?![A-Za-z0-9_-])/;
const HIDDEN_COPROC = /(?:^|[^A-Za-z0-9_-])coproc(?![A-Za-z0-9_-])/;
const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]\u0000]*\])?\+?=/;
const OPERATOR = /<<<|<<-|<<|<&|<>|<\(|>>|>&|>\||>\(|&>>|&>|&&|\|\||\|&|;;&|;;|;&|[<>;|&]/y;

class Unreadable extends Error {}

/** Reads one script into commands, words and the expressions they contain. */
class ScriptReader {
  constructor(text, expressions) {
    this.text = text;
    this.expressions = expressions;
    this.expressionAt = new Map(expressions.map((expression) => [expression.start, expression]));
    this.pos = 0;
    this.depth = 0;
    this.context = null;
    this.openHeredocs = 0;
    this.sites = [];
    this.commands = [];
    this.arithmetic = [];
    this.functions = new Set();
    // Why nothing in the whole script can be changed.
    this.scriptReason = null;
    this.hasBacktick = false;
  }

  read() {
    this.readList(null, null);
    return this;
  }

  fail() {
    throw new Unreadable();
  }

  /** Look at text that is run but not read, or is read elsewhere. */
  checkHidden(source) {
    if (source.includes('>(')) this.scriptReason ??= REASONS.outputProcess;
    if (HIDDEN_ALIAS.test(source)) this.scriptReason ??= REASONS.alias;
    if (HIDDEN_COPROC.test(source)) this.scriptReason ??= REASONS.coproc;
  }

  newCommand(parent) {
    return { words: [], redirects: [], heredocs: [], parent, next: null, compound: false, start: this.pos, end: this.pos };
  }

  addSite(expression, context, command, word, extra = {}) {
    this.sites.push({ expression, context: this.context ?? context, command, word, ...extra });
  }

  /** Run a reader with every expression inside it marked with one context. */
  within(context, read) {
    const previous = this.context;
    this.context = previous ?? context;
    read();
    this.context = previous;
  }

  nested(read) {
    this.depth += 1;
    if (this.depth > MAX_DEPTH) this.fail();
    read();
    this.depth -= 1;
  }

  /** Take an expression at the current position, or return false. */
  takeExpression(context, command, word, extra) {
    const expression = this.expressionAt.get(this.pos);
    if (expression === undefined) return false;
    this.addSite(expression, context, command, word, extra);
    if (word !== null) word.text += HOLE;
    this.pos = expression.end;
    return true;
  }

  /** Take a backslash and what it escapes. */
  takeEscape(command, word) {
    this.pos += 1;
    if (this.pos >= this.text.length) this.fail();
    let taken = false;
    this.within('escaped', () => {
      taken = this.takeExpression('escaped', command, word);
    });
    if (taken) return;
    if (this.text[this.pos] === '\n') {
      if (this.openHeredocs > 0) this.fail();
    } else if (word !== null) {
      word.quotedAt ??= word.text.length;
      word.text += this.text[this.pos];
    }
    this.pos += 1;
  }

  readSingle(command, word, context = 'single') {
    const open = this.pos;
    this.pos += 1;
    for (;;) {
      if (this.pos >= this.text.length) this.fail();
      if (this.takeExpression(context, command, word, { quoteOpen: open })) continue;
      const char = this.text[this.pos];
      if (char === '\\' && context === 'ansi') {
        this.pos += 1;
        if (this.expressionAt.has(this.pos)) continue;
        this.pos += 1;
        continue;
      }
      if (char === '\n' && this.openHeredocs > 0) this.fail();
      this.pos += 1;
      if (char === "'") return;
      word.text += char;
    }
  }

  readDouble(command, word) {
    this.pos += 1;
    for (;;) {
      if (this.pos >= this.text.length) this.fail();
      if (this.takeExpression('double', command, word)) continue;
      const char = this.text[this.pos];
      if (char === '"') {
        this.pos += 1;
        return;
      }
      if (char === '\n' && this.openHeredocs > 0) this.fail();
      if (char === '\\') this.takeEscape(command, word);
      else if (char === '$') this.readDollar(command, word, true);
      else if (char === '`') this.readBacktick(command, word);
      else {
        word.text += char;
        this.pos += 1;
      }
    }
  }

  readBacktick(command, word) {
    this.pos += 1;
    this.hasBacktick = true;
    const open = this.pos;
    this.within('backtick', () => {
      for (;;) {
        if (this.pos >= this.text.length) this.fail();
        if (this.takeExpression('backtick', command, null)) continue;
        const char = this.text[this.pos];
        this.pos += 1;
        if (char === '`') break;
        if (char === '\n' && this.openHeredocs > 0) this.fail();
        if (char === '\\' && !this.expressionAt.has(this.pos)) this.pos += 1;
      }
    });
    this.checkHidden(this.text.slice(open, this.pos - 1));
    if (word !== null) word.text += HOLE;
  }

  /** Read "((...))" or "$((...))" from its first parenthesis. */
  readArithmetic(command) {
    const start = this.pos;
    let open = 0;
    this.within('arithmetic', () => {
      for (;;) {
        if (this.pos >= this.text.length) this.fail();
        if (this.takeExpression('arithmetic', command, null)) continue;
        const char = this.text[this.pos];
        if (char === '\n' && this.openHeredocs > 0) this.fail();
        this.pos += 1;
        if (char === '(') open += 1;
        if (char === ')') {
          open -= 1;
          if (open === 0) break;
        }
      }
    });
    // "((" can also open two subshells, which need not end in "))".
    if (this.text[this.pos - 2] !== ')') this.fail();
    this.arithmetic.push([start, this.pos]);
  }

  readParameter(command, inDouble) {
    this.pos += 2;
    this.within('parameter', () => {
      const word = { text: '', quotedAt: null };
      for (;;) {
        if (this.pos >= this.text.length) this.fail();
        if (this.takeExpression('parameter', command, word)) continue;
        const char = this.text[this.pos];
        if (char === '}') break;
        if (char === '>' && this.text[this.pos + 1] === '(') this.scriptReason ??= REASONS.outputProcess;
        if (char === '\n' && this.openHeredocs > 0) this.fail();
        if (char === '\\') this.takeEscape(command, word);
        else if (char === '"') this.nested(() => this.readDouble(command, word));
        else if (char === "'" && !inDouble) this.readSingle(command, word);
        else if (char === '`') this.readBacktick(command, word);
        else if (char === '$') this.readDollar(command, word, inDouble);
        else this.pos += 1;
      }
    });
    this.pos += 1;
  }

  readSubstitution(command, word) {
    this.nested(() => this.readList(')', { command, word }));
  }

  readDollar(command, word, inDouble) {
    const start = this.pos;
    if (this.expressionAt.has(start + 1)) {
      this.pos += 1;
      this.within('escaped', () => this.takeExpression('escaped', command, word));
      return;
    }
    const next = this.text[start + 1];
    if (next === '(') {
      if (this.text[start + 2] === '(') {
        this.pos += 1;
        this.readArithmetic(command);
      } else {
        this.pos += 2;
        this.readSubstitution(command, word);
      }
    } else if (next === '{') {
      this.nested(() => this.readParameter(command, inDouble));
    } else if (next === '[') {
      this.fail();
    } else if (next === "'" && !inDouble) {
      this.pos += 1;
      word.quotedAt ??= word.text.length;
      this.readSingle(command, word, 'ansi');
      return;
    } else if (next !== undefined && /[A-Za-z_]/.test(next)) {
      this.pos += 2;
      while (/[A-Za-z0-9_]/.test(this.text[this.pos] ?? '')) this.pos += 1;
    } else if (next !== undefined && /[0-9?@*#$!-]/.test(next)) {
      this.pos += 2;
    } else {
      this.pos += 1;
      if (word !== null) word.text += '$';
      return;
    }
    if (word !== null) word.text += HOLE;
  }

  readArray(command, word) {
    this.pos += 1;
    this.within('array', () => {
      for (;;) {
        if (this.pos >= this.text.length) this.fail();
        if (this.takeExpression('array', command, word)) continue;
        const char = this.text[this.pos];
        if (char === ')') break;
        if (char === '\n' && this.openHeredocs > 0) this.fail();
        if (char === '#' && /\s/.test(this.text[this.pos - 1])) this.readComment(command);
        else if (char === '\\') this.takeEscape(command, word);
        else if (char === '"') this.readDouble(command, word);
        else if (char === "'") this.readSingle(command, word);
        else if (char === '`') this.readBacktick(command, word);
        else if (char === '$') this.readDollar(command, word, false);
        else if (char === '(' || char === '<' || char === '>') this.fail();
        else this.pos += 1;
      }
    });
    this.pos += 1;
    word.text += HOLE;
  }

  readComment(command) {
    while (this.pos < this.text.length && this.text[this.pos] !== '\n') {
      if (this.takeExpression('comment', command, null)) this.sites[this.sites.length - 1].context = 'comment';
      else this.pos += 1;
    }
  }

  /** Read the bodies that follow a line with heredoc operators. */
  readHeredocs(pending) {
    this.pos += 1;
    for (const heredoc of pending) {
      const delimiter = heredoc.word.text;
      if (delimiter === '' || delimiter.includes(HOLE)) this.fail();
      const start = this.pos;
      let end = -1;
      let cursor = start;
      while (cursor <= this.text.length) {
        let lineEnd = this.text.indexOf('\n', cursor);
        if (lineEnd === -1) lineEnd = this.text.length;
        let lineStart = cursor;
        if (heredoc.stripTabs) while (this.text[lineStart] === '\t') lineStart += 1;
        if (lineEnd - lineStart === delimiter.length && this.text.startsWith(delimiter, lineStart)) {
          end = cursor;
          cursor = lineEnd;
          break;
        }
        cursor = lineEnd + 1;
      }
      if (end === -1) this.fail();
      heredoc.command.heredocs.push([start, end]);
      const site = { heredoc: true };
      while (this.pos < end) {
        if (heredoc.word.quotedAt !== null) {
          if (!this.takeExpression('heredocQuoted', heredoc.command, null, site)) this.pos += 1;
          continue;
        }
        if (this.takeExpression('heredoc', heredoc.command, null, site)) continue;
        const char = this.text[this.pos];
        if (char === '\\') this.takeEscape(heredoc.command, null);
        else if (char === '$') this.within('heredocCode', () => this.readDollar(heredoc.command, null, true));
        else if (char === '`') this.readBacktick(heredoc.command, null);
        else this.pos += 1;
      }
      if (this.pos !== end) this.fail();
      this.pos = Math.min(cursor + 1, this.text.length);
    }
  }

  readList(closer, parent) {
    const { text } = this;
    let command = this.newCommand(parent);
    let word = null;
    let redirect = null;
    let cases = 0;
    let pending = [];

    const isPrefix = () => command.words.every((entry) => entry.quotedAt === null && PREFIX_WORDS.has(entry.text));
    const isEmpty = () => command.words.length === 0 && command.redirects.length === 0 && !command.compound;

    const finishWord = () => {
      if (word === null) return;
      const done = word;
      word = null;
      done.end = this.pos;
      if (redirect !== null) {
        command.redirects.push({ operator: redirect, word: done });
        if (redirect === '<<' || redirect === '<<-') {
          pending.push({ word: done, stripTabs: redirect === '<<-', command });
          this.openHeredocs += 1;
        }
        redirect = null;
        return;
      }
      const atStart = isPrefix();
      command.words.push(done);
      if (done.quotedAt !== null) return;
      if (atStart && done.text === 'case') cases += 1;
      if (atStart && done.text === 'esac') cases = Math.max(0, cases - 1);
      if (atStart && done.text === '[[') command.test = true;
      if (command.test && done.text === ']]') command.test = false;
      if (command.words.length === 2 && command.words[0].text === 'function') {
        this.functions.add(done.text);
        command = this.newCommand(parent);
        return;
      }
      // The first pattern of a case follows "in" on the same line.
      if (done.text === 'in' && command.words[command.words.length - 3]?.text === 'case') finishCommand(null);
    };

    const finishCommand = (operator) => {
      finishWord();
      if (redirect !== null) this.fail();
      if (isEmpty()) return;
      const done = command;
      done.end = this.pos;
      this.commands.push(done);
      command = this.newCommand(parent);
      if (operator === '|' || operator === '|&') done.next = command;
    };

    const ensureWord = () => {
      word ??= { text: '', start: this.pos, end: this.pos, quotedAt: null };
      return word;
    };

    for (;;) {
      if (isEmpty() && word === null) command.start = this.pos;
      if (this.pos >= text.length) {
        if (closer !== null || pending.length > 0) this.fail();
        break;
      }
      if (this.expressionAt.has(this.pos)) {
        this.takeExpression('unquoted', command, ensureWord());
        continue;
      }
      const char = text[this.pos];

      if (char === '\\') {
        if (text[this.pos + 1] === '\n' && !this.expressionAt.has(this.pos + 1)) this.pos += 2;
        else this.takeEscape(command, ensureWord());
        continue;
      }
      if (char === "'") {
        ensureWord().quotedAt ??= word.text.length;
        this.readSingle(command, word);
        continue;
      }
      if (char === '"') {
        ensureWord().quotedAt ??= word.text.length;
        this.readDouble(command, word);
        continue;
      }
      if (char === '$') {
        this.readDollar(command, ensureWord(), false);
        continue;
      }
      if (char === '`') {
        this.readBacktick(command, ensureWord());
        continue;
      }
      if (char === ' ' || char === '\t') {
        finishWord();
        this.pos += 1;
        continue;
      }
      if (char === '#' && word === null) {
        this.readComment(command);
        continue;
      }
      if (char === '\n') {
        // A newline inside a substitution would start the body of a heredoc
        // that was opened outside it.
        if (command.test) finishWord();
        else finishCommand(null);
        if (this.openHeredocs > pending.length) this.fail();
        if (pending.length > 0) {
          const bodies = pending;
          pending = [];
          this.openHeredocs = 0;
          this.readHeredocs(bodies);
        } else {
          this.pos += 1;
        }
        continue;
      }
      if (command.test && '()<>&|'.includes(char)) {
        finishWord();
        const length = text[this.pos + 1] === char && (char === '&' || char === '|') ? 2 : 1;
        command.words.push({ text: text.slice(this.pos, this.pos + length), start: this.pos, end: this.pos + length, quotedAt: null });
        this.pos += length;
        continue;
      }
      if (char === '(') {
        let after = this.pos + 1;
        while (text[after] === ' ' || text[after] === '\t') after += 1;
        // "name ()" or "function name()". After "function name" the command is
        // already empty again.
        const name = word ?? command.words[0];
        const before = command.words.length - (word === null ? 1 : 0);
        const isFunction = before === 0 || (before === 1 && word !== null && command.words[0].text === 'function');
        if (text[after] === ')' && (isFunction || (word === null && isEmpty()))) {
          if (name !== undefined) this.functions.add(name.text);
          this.pos = after + 1;
          word = null;
          command = this.newCommand(parent);
          continue;
        }
        if (word !== null) {
          if (word.quotedAt !== null || !/^[A-Za-z_][A-Za-z0-9_]*\+?=$/.test(word.text)) this.fail();
          this.readArray(command, word);
          continue;
        }
        const isFor = command.words.length === 1 && command.words[0].text === 'for';
        if (command.compound || (!isPrefix() && !isFor)) this.fail();
        command.compound = true;
        if (text[this.pos + 1] === '(') {
          this.readArithmetic(command);
        } else {
          this.pos += 1;
          this.readSubstitution(command, null);
        }
        continue;
      }
      if (char === ')') {
        if (cases > 0) {
          finishCommand(null);
          this.pos += 1;
          continue;
        }
        if (closer === null || pending.length > 0) this.fail();
        finishCommand(null);
        this.pos += 1;
        return;
      }

      OPERATOR.lastIndex = this.pos;
      const operator = OPERATOR.exec(text)?.[0];
      if (operator === undefined) {
        ensureWord().text += char;
        this.pos += 1;
        continue;
      }
      if (operator === '<(' || operator === '>(') {
        if (operator === '>(') this.scriptReason ??= REASONS.outputProcess;
        ensureWord();
        this.pos += 2;
        this.readSubstitution(command, word);
        word.text += HOLE;
        continue;
      }
      if (/[<>]/.test(operator)) {
        if (word !== null && word.quotedAt === null && /^[0-9]+$/.test(word.text)) word = null;
        finishWord();
        if (redirect !== null) this.fail();
        redirect = operator;
        this.pos += operator.length;
        continue;
      }
      finishCommand(operator);
      this.pos += operator.length;
    }
    finishCommand(null);
  }
}

function baseName(text) {
  return text.slice(text.lastIndexOf('/') + 1).toLowerCase();
}

function assignedName(word) {
  const match = ASSIGNMENT.exec(word.text);
  if (match === null || (word.quotedAt !== null && word.quotedAt < match[0].length)) return null;
  return match[1];
}

/**
 * Find the program a command runs. With a wrapper such as "sudo -u bob x" the
 * option may take a value, so every word up to "sure" may be the program.
 */
function describeCommand(command) {
  const { words } = command;
  let index = 0;
  while (index < words.length && words[index].quotedAt === null && PREFIX_WORDS.has(words[index].text)) index += 1;
  while (index < words.length && assignedName(words[index]) !== null) index += 1;
  let sure = index;
  while (index < words.length && WRAPPERS.has(baseName(words[index].text))) {
    const wrapper = baseName(words[index].text);
    let options = 0;
    index += 1;
    while (index < words.length && (words[index].text.startsWith('-') || assignedName(words[index]) !== null)) {
      if (words[index].text.startsWith('-')) options += 1;
      index += 1;
    }
    if (wrapper === 'timeout' && /^[0-9.]+[smhd]?$/.test(words[index]?.text ?? '')) index += 1;
    sure = Math.max(sure, index + (options > 0 ? 1 : 0));
    if (options > 0) break;
  }
  const name = index < words.length ? baseName(words[index].text) : null;
  // A pattern such as /bin/s? can name any program.
  const isPattern = name !== null && name !== '[' && name !== '[[' && /[*?[]/.test(name);
  return { index, sure, name, fixed: name !== null && name !== '' && !name.includes(HOLE) && !isPattern };
}

/** Whether an interpreter gets a fixed script file, so later words are data. */
function runsScriptFile(words, index, target) {
  const script = words[index + 1];
  if (script === undefined || script.text === '' || script.text.includes(HOLE) || script.text.startsWith('-')) return false;
  return target === null || target > index + 1;
}

/** Whether a program such as awk is in the command with an argument like this. */
function filterMatches(words, program, argument) {
  const at = words.findIndex((word) => program.test(baseName(word.text)));
  return at !== -1 && words.slice(at + 1).some((word) => argument.test(word.text) || word.text.includes(HOLE));
}

/** Why a command may run one of its words, or its stdin, as code. */
function codeReason(command, target, stdin) {
  const info = describeCommand(command);
  const { words } = command;
  if (stdin) {
    // Any command inside a block can read what the block gets.
    const opensBlock = words.length > 0 && words[0].quotedAt === null && PREFIX_WORDS.has(words[0].text);
    const closesBlock = CLOSER_WORDS.has(words[0]?.text) && words[0].text !== 'done';
    if (command.compound || closesBlock || (opensBlock && !READERS.has(info.name))) return REASONS.dynamicCommand;
  }
  if (info.name === null) return null;
  if (!info.fixed) return REASONS.dynamicCommand;
  if (PRINTERS.has(info.name)) {
    return info.name === 'printf' && words[info.index + 1]?.text.startsWith('-v') ? REASONS.variableName : null;
  }
  if (info.name === '[[' && words.some((word) => word.quotedAt === null && ARITHMETIC_TESTS.has(word.text))) {
    return REASONS.arithmetic;
  }
  if (['[[', '[', 'test'].includes(info.name)) {
    return words.some((word) => word.text === '-v' || word.text === '-R') ? REASONS.variableName : null;
  }
  if (stdin && READERS.has(info.name)) return null;
  if ((stdin ? STDIN_CODE_AT_START : CODE_COMMANDS_AT_START).has(info.name)) return REASONS.code;
  if (stdin && filterMatches(words, AWK, AWK_RUNS)) return REASONS.code;
  if (stdin && filterMatches(words, SED, SED_FILE)) return REASONS.code;
  if (stdin && filterMatches(words.filter((word) => !word.text.startsWith('-')), SED, SED_RUNS)) return REASONS.code;
  // Git runs some of its settings, such as an alias that starts with "!".
  if (!stdin && info.name === 'git' && /^(?:config|-c)$/.test(words[info.index + 1]?.text ?? '')) return REASONS.code;
  if (words.slice(info.index + 1).some((word) => ENTRYPOINT.test(word.text))) return REASONS.code;
  const anywhere = stdin ? STDIN_CODE : CODE_COMMANDS;
  for (let index = info.index; index < words.length; index += 1) {
    const name = baseName(words[index].text);
    if (anywhere.has(name)) {
      const isJqValue = name === 'jq' && target !== null && isJqArgument(words, target);
      if (!isJqValue) return REASONS.code;
    }
    if (INTERPRETERS.test(name) && !runsScriptFile(words, index, target)) return REASONS.code;
    if (!stdin && index > info.index && CODE_OPTIONS.test(words[index].text)) return REASONS.code;
    if (!stdin && info.name === 'gh' && words[index].text === '-q') return REASONS.code;
  }
  if (!stdin && ['kubectl', 'oc'].includes(info.name) && words[target - 1]?.text === '--') return REASONS.command;
  return null;
}

function isJqArgument(words, index) {
  return index >= 2 && (words[index - 2].text === '--arg' || words[index - 2].text === '--argjson');
}

/** Why a command may run what it gets on stdin, including through the script. */
function stdinReason(command, reader) {
  const info = describeCommand(command);
  if (reader.functions.has(command.words[info.index]?.text)) return REASONS.function;
  if (['for', 'select', 'case'].includes(info.name)) return REASONS.dynamicCommand;
  // After "{ read x" or "if read x" the next command gets the rest of stdin.
  if (READERS.has(info.name) && command.words.slice(0, info.index).some((word) => word.text === '{' || word.text === 'if')) {
    return REASONS.dynamicCommand;
  }
  return codeReason(command, null, true) ?? command.loopReason ?? null;
}

/**
 * Every command in a loop can read what the loop gets. Mark the first and the
 * last command of a loop with a reason when one of them may run it.
 */
function markLoops(reader) {
  const open = [];
  for (const [position, command] of reader.commands.entries()) {
    const info = describeCommand(command);
    const leading = command.words.slice(0, info.index + 1).map((word) => word.text);
    if (leading.some((text) => text === 'while' || text === 'until' || text === 'for' || text === 'select')) {
      open.push({ command, position, reason: null });
    }
    const loop = open[open.length - 1];
    if (loop === undefined) continue;
    if (reader.functions.has(command.words[info.index]?.text)) loop.reason ??= REASONS.function;
    else if (info.name !== null && !info.fixed) loop.reason ??= REASONS.dynamicCommand;
    else if (STDIN_CODE.has(info.name) || STDIN_CODE_AT_START.has(info.name)) loop.reason ??= REASONS.code;
    else if (info.name !== null && INTERPRETERS.test(info.name) && !runsScriptFile(command.words, info.index, null)) {
      loop.reason ??= REASONS.code;
    }
    if (command.words[0]?.text !== 'done') continue;
    open.pop();
    loop.command.loopReason = loop.reason;
    loop.command.loop = [loop.position, position];
    command.loopReason = loop.reason;
    const outer = open[open.length - 1];
    if (outer !== undefined) outer.reason ??= loop.reason;
  }
}

/** Why no expression of the script can be changed, or null. */
/** Input moved through numbered descriptors, which this conservative fixer does not follow. */
function hasNumberedInputFlow(script) {
  return /<\s*&\s*(?:\d|\$)/.test(script) ||
    /\/(?:dev\/fd|proc\/self\/fd)\/[1-9]\d*\b/.test(script) ||
    /(?:^|[\s;&|])(?:[1-9]\d*|\{[A-Za-z_]\w*\})(?:<<<|<<|<)/.test(script) ||
    /\b(?:read|mapfile|readarray)\b[^\n;&|]*(?:-u\s*\d|<\s*&\s*(?:\d|\$))/.test(script);
}

/** A read target or option chosen through a variable, which the fixer cannot name. */
function hasDynamicReadShape(script) {
  for (const match of script.matchAll(/(?:^|[;&|\n]\s*)read\s+([^;&|\n]*)/g)) {
    const beforeInput = match[1].split(/<<<|<<|</)[0];
    if (/\$(?:[A-Za-z_]\w*|\{[^}]+\})/.test(beforeInput)) return true;
  }
  return false;
}

function wholeScriptReason(reader) {
  if (hasNumberedInputFlow(reader.text)) return REASONS.numberedInput;
  if (hasDynamicReadShape(reader.text)) return REASONS.dynamicRead;
  if (LAST_ARGUMENT.test(reader.text)) return REASONS.lastArgument;
  for (const command of reader.commands) {
    const { words } = command;
    const info = describeCommand(command);
    let index = 0;
    while (index < words.length) {
      const { text } = words[index];
      const leads = PREFIX_WORDS.has(text) || WRAPPERS.has(baseName(text)) || text.startsWith('-') || assignedName(words[index]) !== null;
      if (!leads) break;
      index += 1;
    }
    const name = words[index]?.text;
    if (name === 'alias') return REASONS.alias;
    if (name === 'coproc') return REASONS.coproc;
    if (words.some((word) => word.text === 'expand_aliases' || word.text.startsWith('BASH_ALIASES'))) return REASONS.alias;
    // Bash evaluates everything that is assigned to an integer variable.
    if (DECLARERS.has(info.name) && words.some((word) => /^-[a-zA-Z]*i/.test(word.text))) return REASONS.arithmetic;
    // The value of a name reference is read like the name in "${!name}".
    if (DECLARERS.has(info.name) && words.some((word) => /^-[a-zA-Z]*n/.test(word.text))) return REASONS.variableName;
    const runsText = info.name === 'eval' || info.name === 'trap'
      || (info.name !== null && INTERPRETERS.test(info.name) && words.some((word) => /^-[a-z]*c$/.test(word.text)));
    if (runsText) reader.checkHidden(reader.text.slice(command.start, command.end));
  }
  return reader.scriptReason;
}

/** Whether something in the script runs or reads a file. */
function usesFiles(reader) {
  if (reader.hasBacktick) return true;
  return reader.commands.some((command) => {
    const fromFile = command.redirects.some(({ operator, word }) => {
      if (operator !== '<' && operator !== '<>') return false;
      const target = reader.text.slice(word.start, word.end);
      return !target.startsWith('<(') && target !== '/dev/null';
    });
    if (fromFile) return true;
    const info = describeCommand(command);
    const program = command.words[info.index]?.text;
    if (program === undefined || reader.functions.has(program)) return false;
    if (program === 'date') return command.words.some((word) => /^(?:-[a-zA-Z]*[fr]|--file|--reference)/.test(word.text));
    if (program === 'cat') return command.words.slice(info.index + 1).some((word) => !word.text.startsWith('-'));
    return !NO_FILE_USE.has(program);
  });
}

/** The GITHUB_ files that the script also uses in another way than writing. */
function reusedTargets(reader) {
  const reused = new Set();
  for (const command of reader.commands) {
    const info = describeCommand(command);
    if (info.name === 'tee') continue;
    for (const word of command.words) {
      const source = reader.text.slice(word.start, word.end);
      for (const [name] of source.matchAll(/GITHUB_(?:OUTPUT|ENV|STEP_SUMMARY)/g)) reused.add(name);
    }
  }
  return reused;
}

/** Whether a command itself puts something into a file. */
function writesFile(command, reader, reused) {
  const isUnsafe = (word) => {
    const match = SAFE_TARGET.exec(reader.text.slice(word.start, word.end));
    if (match === null) return true;
    return match[3] !== undefined && ((match[2] === '') !== (match[4] === '') || reused.has(match[3]));
  };
  const redirected = command.redirects.some(({ operator, word }) => {
    if (!OUTPUT_OPERATORS.has(operator)) return false;
    if (operator === '>&' && /^(?:[0-9]+-?|-)$/.test(word.text)) return false;
    return isUnsafe(word);
  });
  if (redirected) return true;
  const { words } = command;
  const info = describeCommand(command);
  if (info.name === null || PRINTERS.has(info.name)) return false;
  if (['split', 'csplit'].includes(info.name)) return true;
  if (filterMatches(words, AWK, />|^-i/) || filterMatches(words, SED, SED_WRITES)) return true;
  // The last program name seen that writes to one of its own arguments.
  let writer = null;
  return words.slice(info.index).some((word) => {
    const { text } = word;
    if (/^\/(?:dev\/(?:stdin|fd\/0)|proc\/self\/fd\/0)$/.test(text) || text.startsWith('--output=')) return true;
    if (writer === 'tee' && !text.startsWith('-') && isUnsafe(word)) return true;
    if (writer === 'dd' && text.startsWith('of=')) return true;
    if (writer === 'sort' && /^(?:-[a-zA-Z]*o|--output)/.test(text)) return true;
    const name = baseName(text);
    if (name === 'tee' || name === 'dd' || name === 'sort') writer = name;
    return name === 'sponge';
  });
}

function dumpsVariables(command) {
  const info = describeCommand(command);
  const operands = command.words.slice(info.index + 1).filter((word) => !word.text.startsWith('-'));
  if (info.name === null) return command.words.some((word) => word.text === 'env');
  if (info.name === 'printenv') return true;
  return ['set', 'export', 'declare', 'typeset'].includes(info.name)
    && (operands.length === 0 || command.words.some((word) => word.text === '-p'));
}

/**
 * Where the script writes files: per command, for everything before the end of
 * a block, or everywhere after "exec". Also the names that reach a written file.
 */
function collectFileWrites(reader) {
  const reused = reusedTargets(reader);
  const own = new Map(reader.commands.map((command) => [command, writesFile(command, reader, reused)]));
  for (const command of reader.commands) command.writes = own.get(command);
  // What is piped into a loop can be written by any command inside it.
  const before = [0];
  for (const command of reader.commands) before.push(before[before.length - 1] + (own.get(command) ? 1 : 0));
  for (const command of reader.commands) {
    if (command.loop !== undefined && before[command.loop[1] + 1] > before[command.loop[0]]) command.writes = true;
  }
  // Later stages of a pipeline come later in the list.
  for (let index = reader.commands.length - 1; index >= 0; index -= 1) {
    const command = reader.commands[index];
    command.writes ||= command.next?.writes === true;
  }
  let blockEnd = -1;
  let isEverywhere = false;
  let any = false;
  for (const command of reader.commands) {
    if (!command.writes) continue;
    any = true;
    const info = describeCommand(command);
    if (info.name === 'exec' || (command.words[info.index - 1]?.text === 'exec' && info.name === null)) isEverywhere = true;
    if (command.words.length === 1 && command.words[0].text === 'exec') isEverywhere = true;
    // A function can be called above the place that defines it.
    if (reader.functions.has(command.words[info.index]?.text)) isEverywhere = true;
    else if (CLOSER_WORDS.has(command.words[0]?.text)) blockEnd = Math.max(blockEnd, command.start);
  }
  const writes = (command) => isEverywhere || command.writes || command.start < blockEnd;
  // "env > file" writes every variable, the new one too.
  const dumps = reader.commands.some((command) => writes(command) && dumpsVariables(command));
  return { writes, dumps, names: any ? collectWrittenNames(reader, writes) : new Set() };
}

/** Why the output of a command must not carry the value. */
function outputReason(command, text) {
  const targets = command.redirects.filter(({ operator }) => operator.includes('>')).map(({ word }) => word);
  if (command.words.some((word) => baseName(word.text) === 'tee')) targets.push(...command.words);
  for (const word of targets) {
    if (RUNNER_FILE.test(text.slice(word.start, word.end))) return REASONS.runnerFile;
    if (SCRIPT_FILE.test(word.text)) return REASONS.scriptFile;
  }
  return null;
}

/** Follow a pipeline: a reason in what the command writes to. Kept per command. */
function downstreamReason(command, reader) {
  const stages = [];
  let stage = command;
  while (stage !== null && stage.downstream === undefined) {
    stages.push(stage);
    stage = stage.next;
  }
  while (stages.length > 0) {
    stage = stages.pop();
    const { next } = stage;
    stage.downstream = outputReason(stage, reader.text) ?? (next === null ? null : stdinReason(next, reader) ?? next.downstream);
  }
  return command.downstream;
}

function identifiers(text) {
  return text.match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? [];
}

// A space cannot be part of a name, so this stands for "what read gets".
const FED = ' read';

function sourceOf(command, text) {
  return [[command.start, command.end], ...command.heredocs].map(([start, end]) => text.slice(start, end)).join('\n');
}

/** The variables that "read" and its relatives fill. */
function readTargets(command) {
  const info = describeCommand(command);
  if (!READERS.has(info.name)) return [];
  const words = command.words.slice(info.index + 1).map((word) => word.text);
  return [...words, info.name === 'read' ? 'REPLY' : 'MAPFILE'];
}

/**
 * For each variable, the names it can get its value from: by assignment, "for",
 * "printf -v", or "read" fed by anything the script pipes or redirects.
 */
function collectSources(reader) {
  const { text } = reader;
  const sources = new Map();
  const link = (name, from) => {
    if (!sources.has(name)) sources.set(name, new Set());
    for (const source of from) sources.get(name).add(source);
  };
  let pipedBlockEnd = -1;
  for (const command of reader.commands) {
    const info = describeCommand(command);
    for (const word of command.words) {
      const name = assignedName(word);
      if (name !== null) link(name, identifiers(text.slice(word.start, word.end)));
    }
    if (info.name === 'for' || info.name === 'select') link(command.words[info.index + 1]?.text ?? FED, identifiers(sourceOf(command, text)));
    if (info.name === 'printf' && command.words[info.index + 1]?.text === '-v') {
      link(command.words[info.index + 2]?.text ?? FED, identifiers(sourceOf(command, text)));
    }
    for (const name of readTargets(command)) link(name, [FED]);
    const feeds = command.next !== null || command.heredocs.length > 0
      || command.redirects.some(({ operator }) => operator === '<<<' || operator === '<');
    if (!feeds) continue;
    link(FED, identifiers(sourceOf(command, text)));
    if (CLOSER_WORDS.has(command.words[0]?.text)) pipedBlockEnd = Math.max(pipedBlockEnd, command.start);
  }
  if (pipedBlockEnd > 0) link(FED, identifiers(text.slice(0, pipedBlockEnd)));
  return sources;
}

/** Add every name that the given names get their value from. */
function withSources(names, sources) {
  const queue = [...names];
  while (queue.length > 0) {
    for (const source of sources.get(queue.pop()) ?? []) {
      if (names.has(source)) continue;
      names.add(source);
      queue.push(source);
    }
  }
  return names;
}

/** Variables whose value can end up in a written file, directly or by copies. */
function collectWrittenNames(reader, writes) {
  const names = new Set();
  for (const command of reader.commands) {
    if (!writes(command) && !reader.functions.has(command.words[describeCommand(command).index]?.text)) continue;
    for (const name of identifiers(sourceOf(command, reader.text))) names.add(name);
  }
  return withSources(names, collectSources(reader));
}

/**
 * Names that some command uses as code, together with the names copied into
 * them. Only names matter, so this may say yes too often and never too rarely.
 */
function collectCodeNames(reader) {
  const { text } = reader;
  const names = new Set();
  const addAll = (slice) => {
    for (const name of identifiers(slice)) names.add(name);
  };
  for (const [start, end] of reader.arithmetic) addAll(text.slice(start, end));
  for (const [, index = '', offset = ''] of text.matchAll(PARAMETER_ARITHMETIC)) addAll(`${index} ${offset}`);
  for (const [, name] of text.matchAll(INDIRECT)) names.add(name);
  // A function that reads "$1" can run it, so then what it is given counts too.
  const calls = [];
  let runsSomething = false;
  for (const command of reader.commands) {
    if (reader.functions.has(command.words[describeCommand(command).index]?.text)) calls.push(command);
    const reason = codeReason(command, null, false);
    const isCode = reason !== null;
    if (isCode) {
      command.words.forEach((word, index) => {
        if (!isJqArgument(command.words, index)) addAll(text.slice(word.start, word.end));
      });
    }
    const info = describeCommand(command);
    const input = stdinReason(command, reader);
    const runsInput = input !== null && (input !== REASONS.dynamicCommand || (info.name !== null && !info.fixed));
    if (runsInput) {
      for (const [start, end] of command.heredocs) addAll(text.slice(start, end));
      for (const { operator, word } of command.redirects) {
        if (operator === '<<<') addAll(text.slice(word.start, word.end));
      }
    }
    runsSomething ||= isCode || runsInput;
    if (isCode || downstreamReason(command, reader) !== null) {
      addAll(text.slice(command.start, command.end));
      for (const [start, end] of command.heredocs) addAll(text.slice(start, end));
    }
  }
  if (runsSomething && /\$\{?[0-9@*]/.test(text)) {
    for (const call of calls) addAll(text.slice(call.start, call.end));
  }
  const sources = collectSources(reader);
  // The shell reads or runs these by itself.
  for (const name of sources.keys()) if (SPECIAL_VARIABLE.test(name)) names.add(name);
  return withSources(names, sources);
}

/** Variables that "read" and its relatives fill, whatever feeds them. */
function collectReadNames(reader) {
  const names = [];
  for (const command of reader.commands) names.push(...readTargets(command));
  return names;
}

const PLAIN_REFERENCE = /^github\.(?:head_ref|ref_name|ref|sha|event\.[A-Za-z0-9_.[\]-]+)$/;

/** True for branch names and free text, which nobody uses as an argument list. */
function isOneValue(expression) {
  const parts = expression.split('||').map((part) => part.trim());
  return parts.every((part) => PLAIN_REFERENCE.test(part) && !/^github\.event\.(?:inputs|client_payload)\b/.test(part));
}

// Git allows no spaces, "*", "?", "[" or backslash in these.
const BRANCH_NAME = /^(?:github\.(?:head_ref|base_ref|ref|ref_name)|github\.event\.(?:ref|(?:pull_request|merge_group)\.(?:head|base)\.ref|merge_group\.(?:head|base)_ref|workflow_run\.head_branch|repository\.default_branch|pull_request\.(?:head|base)\.repo\.default_branch))$/i;

/** True when every value the expression can have is a git branch name. */
function isBranchName(expression) {
  const parts = expression.split('||').map((part) => part.trim());
  return parts.every((part) => BRANCH_NAME.test(part) || /^'[A-Za-z0-9._/-]+'$/.test(part));
}

/** The content of every string literal in an expression. */
function literals(expression) {
  return [...expression.matchAll(/'((?:[^']|'')*)'/g)].map((match) => match[1]).join('');
}

/** Why an unquoted expression cannot simply be put in double quotes. */
function unquotedReason(site, info, index) {
  const { command, word, expression } = site;
  if (/[\s*?[\]{}~]/.test(literals(expression.text))) return REASONS.builtText;
  if (index === -1 || assignedName(word) !== null) return null;
  if (info.name === '[[') {
    return PATTERN_OPERATORS.has(command.words[index - 1]?.text) ? REASONS.pattern : null;
  }
  if (info.name === 'for' || info.name === 'select') return REASONS.list;
  if (word.text !== HOLE || ['[', 'test', 'case'].includes(info.name) || PRINTERS.has(info.name)) return null;
  return isOneValue(expression.text) ? null : REASONS.list;
}

const CONTEXT_REASONS = Object.freeze({
  comment: REASONS.comment,
  ansi: REASONS.ansi,
  arithmetic: REASONS.arithmetic,
  parameter: REASONS.parameter,
  backtick: REASONS.backtick,
  array: REASONS.array,
  escaped: REASONS.escaped,
  heredocQuoted: REASONS.heredocQuoted,
  heredocCode: REASONS.heredocCode,
});

/** Check one expression. Returns a reason, or null when it can be replaced. */
function siteReason(site, reader, codeNames, readNames, files) {
  if (Object.hasOwn(CONTEXT_REASONS, site.context)) return CONTEXT_REASONS[site.context];
  if (/[$`\\"'\n]/.test(literals(site.expression.text))) return REASONS.builtText;

  const copies = [];
  let { command, word } = site;
  let stdin = site.heredoc === true;
  let direct = true;
  let toFile = false;
  // Whether the value can reach whatever "read" fills.
  let isRead = false;
  while (command !== null && command !== undefined) {
    const info = describeCommand(command);
    let index = -1;
    if (word !== null) {
      index = command.words.indexOf(word);
      if (index === -1) {
        const redirect = command.redirects.find((entry) => entry.word === word);
        if (redirect?.operator !== '<<<') return REASONS.redirect;
        stdin = true;
      }
    }
    if (index !== -1) {
      const name = assignedName(word);
      const isDeclared = DECLARERS.has(info.name) && index > info.index;
      if (name !== null && (index < info.index || isDeclared)) {
        if (SPECIAL_VARIABLE.test(name)) return REASONS.specialVariable;
        if (isDeclared && command.words.slice(info.index + 1, index).some((entry) => /^[-+](?![xrg]+$)/.test(entry.text))) {
          return REASONS.variableName;
        }
        copies.push(name);
      } else if (index >= info.index && index <= info.sure) {
        return REASONS.command;
      } else if (isDeclared) {
        return REASONS.variableName;
      } else if (reader.functions.has(command.words[info.index]?.text)) {
        return REASONS.function;
      } else if (info.name === 'for' || info.name === 'select') {
        copies.push(command.words[info.index + 1].text);
      }
    }
    if (index > info.index || stdin) {
      const reason = codeReason(command, index === -1 ? null : index, stdin)
        ?? (stdin ? stdinReason(command, reader) : null);
      if (reason !== null) return reason;
    }
    const reason = downstreamReason(command, reader);
    if (reason !== null) return reason;
    isRead ||= stdin || command.next !== null;
    if (direct && site.context === 'unquoted') {
      const unquoted = unquotedReason(site, info, index)
        ?? (isBranchName(site.expression.text) ? null : REASONS.freeText);
      if (unquoted !== null) return unquoted;
    }
    if (files() !== null && files().writes(command)) toFile = true;
    direct = false;
    stdin = false;
    word = command.parent?.word ?? null;
    command = command.parent?.command ?? null;
  }
  if (copies.some((name) => codeNames().has(name)) || (isRead && readNames(codeNames()))) return REASONS.laterCode;
  const isFiled = files() !== null
    && (toFile || files().dumps || copies.some((name) => files().names.has(name)) || (isRead && readNames(files().names)));
  return isFiled ? REASONS.fileUse : null;
}

/** How the variable is written in the place the expression was in. */
function replacementFor(site, text) {
  const { start, end } = site.expression;
  if (site.context === 'unquoted') return { start, end, render: (name) => `"$${name}"` };
  if (site.context === 'single') {
    const opens = site.quoteOpen === start - 1;
    const closes = text[end] === "'";
    return {
      start: opens ? start - 1 : start,
      end: closes ? end + 1 : end,
      render: (name) => `${opens ? '' : "'"}"$${name}"${closes ? '' : "'"}`,
    };
  }
  const isPlain = end === text.length || /[\s"/.,)]/.test(text[end]);
  return { start, end, render: (name) => (isPlain ? `$${name}` : `\${${name}}`) };
}

/**
 * Decide what to do with each wanted expression of a POSIX shell script.
 *
 * @param {string} text Decoded script.
 * @param {{start: number, end: number, text: string}[]} expressions Every expression in the script, in order.
 * @param {Set<number>} wanted Start offsets of the expressions to replace.
 * @returns {Map<number, {reason: string} | {start: number, end: number, render: (name: string) => string}>}
 */
export function planPosixScript(text, expressions, wanted) {
  const plan = new Map([...wanted].map((start) => [start, { reason: REASONS.unreadable }]));
  const reader = new ScriptReader(text, expressions);
  try {
    reader.read();
  } catch (error) {
    if (error instanceof Unreadable) return plan;
    throw error;
  }
  markLoops(reader);
  const scriptReason = wholeScriptReason(reader);
  if (scriptReason !== null) {
    for (const start of wanted) plan.set(start, { reason: scriptReason });
    return plan;
  }

  let names = null;
  const codeNames = () => (names ??= collectCodeNames(reader));
  // Whether "read" fills one of the names. Looked up once for each set of names.
  let read = null;
  const answers = new Map();
  const readNames = (names) => {
    read ??= collectReadNames(reader);
    if (!answers.has(names)) answers.set(names, read.some((name) => names.has(name)));
    return answers.get(names);
  };
  // Null when nothing runs or reads a file, so writing one does not matter.
  let written;
  const files = () => (written === undefined ? (written = usesFiles(reader) ? collectFileWrites(reader) : null) : written);

  // A block or a function can send everything printed inside it to a shell.
  let blockReason = null;
  let blockEnd = -1;
  for (const command of reader.commands) {
    const info = describeCommand(command);
    const isCall = reader.functions.has(command.words[info.index]?.text);
    const isBlock = CLOSER_WORDS.has(command.words[0]?.text) || isCall;
    if (!isBlock || command.start <= blockEnd) continue;
    // What $(fn) or <(fn) prints can go anywhere.
    const reason = downstreamReason(command, reader) ?? (isCall && command.parent !== null ? REASONS.functionOutput : null);
    if (reason === null) continue;
    blockReason = reason;
    // A function can be called above the place that defines it.
    blockEnd = isCall ? text.length : command.start;
  }

  for (const site of reader.sites) {
    const { start } = site.expression;
    if (!wanted.has(start)) continue;
    const reason = start < blockEnd ? blockReason : siteReason(site, reader, codeNames, readNames, files);
    plan.set(start, reason === null ? replacementFor(site, text) : { reason });
  }
  return plan;
}

// Smart quotes are string quotes to PowerShell. Here-strings and block
// comments change how the rest of the script is read.
const POWERSHELL_UNREADABLE = /[\u2018-\u201f]|@["']|<#|#>/;
const POWERSHELL_CODE =
  /(?:^|[^A-Za-z0-9_-])(?:iex|icm|saps|invoke-expression|invoke-command|start-process|start-job|add-type|scriptblock|cmd|bash|sh|wsl|pwsh|powershell|python[0-9.]*|node|ruby|perl|php|foreach-object|out-file|set-content|add-content|tee-object)(?![A-Za-z0-9_])|\s-(?:c|command|encodedcommand|e|eval)\s|&\s*["'$({A-Za-z]|(?:^|[\n;|{(])\s*\.\s|GITHUB_(?:ENV|PATH)/i;
const PRINT_COMMAND = String.raw`(?:Write-(?:Host|Output|Warning|Error|Verbose|Debug|Information)|echo)`;
const PRINTED_STRING = new RegExp(String.raw`^\s*${PRINT_COMMAND}\s+S\s*$`, 'i');
const ASSIGNED_STRING = /^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*S\s*$/;
// A print of strings and plain variables, without a pipe or a redirect.
const PLAIN_PRINT = new RegExp(
  String.raw`^\s*${PRINT_COMMAND}(?:\s+(?:S|\$\{?[A-Za-z_][A-Za-z0-9_:]*\}?|-NoNewline|-(?:Foreground|Background)Color\s+[A-Za-z]+))+\s*$`,
  'i',
);
// What these print can be taken by the block around them.
const TO_PIPELINE = /^\s*(?:Write-Output|echo)\s/i;
// Ways to reach a variable without writing "$name".
const HIDDEN_VARIABLE = /(?:^|[^A-Za-z0-9_-])(?:get-variable|gv|psvariable|set-alias|new-alias|sal|nal)(?![A-Za-z0-9_-])|variable:|getvariable|function\s+(?:write-|echo)|\$executioncontext|-(?:out|pipeline|error|warning|information)variable|\$error(?![A-Za-z0-9_])/i;
// Variables that PowerShell reads by itself.
const AUTOMATIC_VARIABLE = /^(?:_|args|input|ofs|env|psdefaultparametervalues|.*preference)$/i;
const MENTION = /[$@]\{?(?:[A-Za-z]+:)?([A-Za-z0-9_]+)/g;

/** Names of variables that are used for more than printing and assigning. */
function usedVariables(lines) {
  const used = new Set();
  for (const line of lines) {
    const assigned = ASSIGNED_STRING.exec(line.shape)?.[1].toLowerCase();
    const isPrint = PLAIN_PRINT.test(line.shape) && !(line.depth > 0 && TO_PIPELINE.test(line.shape));
    const isPlain = line.simple && !line.code.includes('$(');
    for (const [, name] of line.code.matchAll(MENTION)) {
      const lower = name.toLowerCase();
      if (!isPlain || (!isPrint && assigned !== lower)) used.add(lower);
    }
  }
  return used;
}

/**
 * The same for PowerShell, for the two simplest shapes only: a double quoted
 * string that is printed, or assigned to a variable that is only printed.
 * PowerShell hands arguments of other programs over in ways that quoting cannot
 * make safe on Windows.
 */
export function planPowerShellScript(text, expressions, wanted) {
  const plan = new Map([...wanted].map((start) => [start, { reason: REASONS.powershell }]));
  if (POWERSHELL_UNREADABLE.test(text)) return plan;
  if (POWERSHELL_CODE.test(maskExpressions(text, expressions))) {
    for (const start of wanted) plan.set(start, { reason: REASONS.code });
    return plan;
  }
  const expressionAt = new Map(expressions.map((expression) => [expression.start, expression]));
  const lines = [];
  let sites = [];
  let shape = '';
  let code = '';
  let quote = null;
  let simple = true;
  let depth = 0;
  let lineDepth = 0;
  // The line goes on from the one before it.
  let continued = false;
  let previous = '';
  const finishLine = () => {
    lines.push({ shape, code, sites, simple: simple && !continued && quote === null, depth: lineDepth });
    const trimmed = shape.trim();
    if (trimmed !== '') previous = trimmed;
    continued = code.endsWith('`') || /(?:[=|,&]|(?<!\+)\+|(?<!-)-)$/.test(previous);
    sites = [];
    shape = '';
    code = '';
    simple = true;
    lineDepth = depth;
  };
  for (let index = 0; index < text.length; index += 1) {
    const expression = expressionAt.get(index);
    const char = text[index];
    if (expression !== undefined) {
      if (quote !== '"') simple = false;
      if (wanted.has(index)) sites.push(expression);
      code += '0';
      index = expression.end - 1;
    } else if (char === '\n') {
      // A string over several lines would need more than one line of context.
      if (quote !== null) return plan;
      finishLine();
    } else if (char === '`') {
      code += char;
      if (expressionAt.has(index + 1) || text[index + 1] === '\n') simple = false;
      else {
        code += text[index + 1] ?? '';
        index += 1;
      }
    } else if (quote !== null) {
      code += char;
      if (char === '$' && (text[index + 1] === '(' || expressionAt.has(index + 1))) simple = false;
      if (char !== quote) continue;
      if (text[index + 1] === quote) {
        code += quote;
        index += 1;
      } else {
        quote = null;
        shape += 'S';
      }
    } else if (char === '"' || char === "'") {
      code += char;
      quote = char;
    } else if (char === '#' && (index === 0 || /\s/.test(text[index - 1]))) {
      while (index + 1 < text.length && text[index + 1] !== '\n') {
        const inside = expressionAt.get(index + 1);
        if (inside === undefined) index += 1;
        else {
          if (wanted.has(inside.start)) plan.set(inside.start, { reason: REASONS.comment });
          index = inside.end - 1;
        }
      }
    } else {
      code += char;
      shape += char;
      if (char === '{' || char === '(') depth += 1;
      if (char === '}' || char === ')') depth -= 1;
    }
  }
  finishLine();

  // A pipe at the start of a line continues the line above it.
  const isPiped = lines.some((line) => line.shape.trimStart().startsWith('|'));
  const isHidden = HIDDEN_VARIABLE.test(lines.map((line) => line.code).join('\n'));
  const used = usedVariables(lines);
  for (const line of lines) {
    if (!line.simple) continue;
    const name = ASSIGNED_STRING.exec(line.shape)?.[1];
    if (name === undefined && !PRINTED_STRING.test(line.shape)) continue;
    const isUsed = isPiped || (name === undefined
      ? isHidden || (line.depth > 0 && TO_PIPELINE.test(line.shape))
      : isHidden || AUTOMATIC_VARIABLE.test(name) || used.has(name.toLowerCase()));
    for (const { start, end, text: expression } of line.sites) {
      if (isUsed) plan.set(start, { reason: REASONS.powershellUse });
      else if (/[$`"\n\u2018-\u201f]/.test(literals(expression))) plan.set(start, { reason: REASONS.builtText });
      else {
        const isPlain = /[\s"]/.test(text[end] ?? ' ');
        plan.set(start, { start, end, render: (variable) => (isPlain ? `$env:${variable}` : `\${env:${variable}}`) });
      }
    }
  }
  return plan;
}

function maskExpressions(text, expressions) {
  let masked = '';
  let cursor = 0;
  for (const { start, end } of expressions) {
    masked += `${text.slice(cursor, start)}0`;
    cursor = end;
  }
  return masked + text.slice(cursor);
}
