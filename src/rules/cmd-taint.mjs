/** Follow step env values through a batch file. Offsets refer to the original script. */

import { hideExpressions, INLINE_CODE, POSIX_SHELLS, POWERSHELLS } from './powershell-taint.mjs';

const MAX_TEXT = 256 * 1024;
const MAX_DEPTH = 32;
const MAX_EVENTS = 4096;
const MAX_ORIGINS = 16;
const MAX_PREFIXES = 8;
const REF = '\x00';
const DELAYED_OPTION = /\/v(?::on)?(?![:\w])/i;
const SEPARATORS = new Set(['\n', '&', '&&', '|', '||']);

// cmd runs these itself. In a pipe it starts another cmd for them, which reads their text again.
const INTERNAL = /^(?:assoc|break|cd|chdir|cls|color|copy|date|del|dir|echo|erase|exit|ftype|md|mkdir|mklink|move|path|pause|popd|prompt|pushd|rd|ren|rename|rmdir|set|setlocal|endlocal|shift|time|title|type|ver|verify|vol)(?![\w-])/;
// Files of the runner that no shell runs.
const DATA_FILES = /^GITHUB_(?:ENV|OUTPUT|STEP_SUMMARY)$/i;
// These subcommands only take their words as text. `git rebase -x` and `gh alias` run them.
const TEXT_SUBCOMMANDS = { git: /^(?:add|branch|checkout|commit|diff|fetch|log|merge|notes|pull|push|show|switch|tag)$/, gh: /^(?:api|issue|label|pr|release|repo|run|workflow)$/ };
const RUNS_TEXT_OPTION = /^"?-+(?:x|exec|upload-pack|receive-pack|ext-diff)\b/i;
// REM takes its first word alone and then the rest of the line, with a caret at the end. `=` divides words too.
const REMARK_RE = /[ \t@]*rem[ \t,;=]+[^\s,;=&|<>^]+[ \t,;=]/iy;
const LINUX_PREFIXES = /^(?:sudo|env|wsl|nohup)$/;

/**
 * Read the name between two marks. A name in front of `:` that is not set ends
 * at the colon, and the text behind it is read on: `100% done: %NAME%`.
 */
function readName(body) {
  const colon = body.indexOf(':');
  if (colon === -1 || colon === body.length - 1) return { name: body, colon: -1 };
  const name = body.slice(0, colon);
  const modifier = body.slice(colon + 1);
  if (name === '' || /\s/.test(name) || !(modifier[0] === '~' || modifier.indexOf('=') > 0)) return { name: null, colon };
  return { name, colon: -1 };
}

/** Percent expansion precedes quotes and carets. Keep references opaque to the lexer. */
function percent(text, offset, refs, batch = true, endOffset = (i) => offset(i) + 1) {
  const chars = [];
  const offsets = [];
  const ends = [];
  let close = -1;
  const emit = (char, i, end = endOffset(i)) => {
    chars.push(char);
    offsets.push(offset(i));
    ends.push(end);
  };
  for (let i = 0; i < text.length; i += 1) {
    const next = text[i + 1] ?? '';
    if (text[i] !== '%') {
      emit(text[i], i);
    } else if (batch && next === '%') {
      emit('%', i, endOffset(i + 1));
      i += 1;
    } else if (batch && /[0-9*~]/.test(next)) {
      // Batch parameters are outside this env reader.
      if (next === '~') {
        const parameter = /%~[fdpnxsatz]*(?:\$[^:%\r\n]*:)?[0-9]/iy;
        parameter.lastIndex = i;
        i = (parameter.exec(text) ? parameter.lastIndex : i + 2) - 1;
      } else {
        i += 1;
      }
    } else {
      if (close <= i) close = text.indexOf('%', i + 1);
      if (close === -1 || close === i + 1) {
        emit('%', i);
        continue;
      }
      const body = text.slice(i + 1, close);
      const { name, colon } = readName(body);
      // On a command line an unknown name stays, and its second mark can start a reference.
      if (name === null || (!batch && /\s/.test(name))) {
        if (batch) i += colon + 1;
        else emit('%', i);
        continue;
      }
      const start = offset(i);
      const modifier = body.slice(name.length + 1);
      // `%NAME:"=%` has no quote left that ends the quoted text around it.
      const stripsQuotes = /^"=(?:[^"]|"")*$/.test(modifier);
      refs.set(start, { name, start, end: endOffset(close), stripsQuotes, addsQuotes: !stripsQuotes && modifier.includes('"') });
      emit(REF, i, endOffset(close));
      i = close;
    }
  }
  return { text: chars.join(''), offsets, ends };
}

function lex(source, refs) {
  const chars = [];
  const offsets = [];
  const ends = [];
  const lines = /[^\r\n\x1a]*(?:\r\n|[\r\n\x1a]|$)/g;
  for (const match of source.matchAll(lines)) {
    if (match[0] === '') break;
    const line = match[0].replace(/[\r\n\x1a]+$/, '');
    const expanded = percent(line, (i) => match.index + i, refs);
    chars.push(expanded.text);
    for (const offset of expanded.offsets) offsets.push(offset);
    for (const end of expanded.ends) ends.push(end);
    if (line.length < match[0].length) {
      chars.push('\n');
      offsets.push(match.index + line.length);
      ends.push(match.index + match[0].length);
    }
  }
  const text = chars.join('');
  const tokens = [];
  let word = '';
  let positions = [];
  let endPositions = [];
  let quoted = false;
  let remark;
  const startsRemark = (index) => {
    REMARK_RE.lastIndex = index;
    return REMARK_RE.test(text);
  };
  remark = startsRemark(0);
  const flush = () => {
    if (word !== '') tokens.push({ text: word, offsets: positions, ends: endPositions });
    word = '';
    positions = [];
    endPositions = [];
  };
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    const next = text[i + 1];
    if (!quoted && char === '^' && !(remark && next === '\n')) {
      if (next !== '\n' && next !== undefined) {
        word += next;
        positions.push(offsets[i + 1]);
        endPositions.push(ends[i + 1]);
      }
      i += 1;
      continue;
    }
    if (char === '\n' || (!quoted && /[ \t&|()<>]/.test(char))) {
      flush();
      if (char === ' ' || char === '\t') continue;
      let op = char;
      if ((char === '&' || char === '|' || char === '>') && next === char) op += next;
      if ((char === '>' || char === '<') && next === '&') op += next;
      tokens.push({ op, text: op, offsets: offsets.slice(i, i + op.length), ends: ends.slice(i, i + op.length) });
      i += op.length - 1;
      quoted = false;
      if (char === '\n' || (!remark && /[&|(]/.test(char))) remark = startsRemark(i + 1);
      continue;
    }
    if (char === '"') quoted = !quoted;
    if (char === REF && quoted) refs.get(offsets[i]).isQuoted = true;
    word += char;
    positions.push(offsets[i]);
    endPositions.push(ends[i]);
  }
  flush();
  return tokens;
}

const commandWord = (word) => word.replace(/^@+/, '').toLowerCase();
const redirection = (token) => /^[<>]/.test(token?.op ?? '');
const boundary = (token) => token === undefined || SEPARATORS.has(token.op) || token.op === ')';

/** The word with the file that `>` writes to, or null for input, `>&2` and `>nul`. */
const isOutput = ({ op }, word) => (op.startsWith('<') || op.endsWith('&') || /^"?nul"?$/i.test(word.text) ? null : word);

function ifBody(tokens, i) {
  if (/^\/i$/i.test(tokens[i]?.text)) i += 1;
  if (/^not$/i.test(tokens[i]?.text)) i += 1;
  if (/^(?:defined|exist|errorlevel|cmdextversion)$/i.test(tokens[i]?.text)) {
    return !boundary(tokens[i + 1]) ? i + 2 : i;
  }
  const left = tokens[i]?.text ?? '';
  // A quoted operand can contain spaces or equals signs.
  const visible = left.replace(/"[^"]*"/g, '"');
  const equals = visible.indexOf('==');
  if (equals !== -1) return i + (equals + 2 === visible.length ? 2 : 1);
  const operator = tokens[i + 1]?.text ?? '';
  if (operator.startsWith('==')) return i + (operator === '==' ? 3 : 2);
  if (/^(?:equ|neq|lss|leq|gtr|geq)$/i.test(operator)) return i + 3;
  return i;
}

/** Split executable commands, keeping the IF test and the FOR set separate. */
function commands(tokens, note) {
  const result = [];
  let unit = [];
  const blocks = [];
  // Where the commands of each open block start, and whether it stands behind a pipe.
  const blockStarts = [];
  let conditional = false;
  // IF, FOR and ELSE own the rest of their line, also behind `&`.
  let owned = false;
  const outer = [];
  let inlineIf = false;
  let pipe = false;
  let blockRedirect = false;
  const flush = () => {
    if (unit.length) result.push({ commands: unit, pipe, blockRedirect });
    unit = [];
    pipe = false;
    blockRedirect = false;
  };
  const push = (words, name, extra = {}) => unit.push({ words, name, conditional: conditional || owned || (blocks.at(-1) ?? false), isInBlock: blocks.length > 0, ...extra });
  for (let i = 0; i < tokens.length;) {
    const token = tokens[i];
    if (SEPARATORS.has(token.op)) {
      if (token.op === '\n' && blocks.length === 0) flush();
      if (token.op === '|') pipe = true;
      if (token.op === '\n') owned = false;
      inlineIf = false;
      conditional = token.op === '&&' || token.op === '||' || token.op === '|';
      i += 1;
      continue;
    }
    if (token.op === '(') {
      if (blocks.length === MAX_DEPTH) {
        note('depth-limit', 'cmd reader nesting limit reached');
        break;
      }
      blocks.push(conditional || owned || (blocks.at(-1) ?? false));
      blockStarts.push({ from: unit.length, piped: tokens[i - 1]?.op === '|' });
      outer.push(owned);
      owned = false;
      inlineIf = false;
      conditional = false;
      i += 1;
      continue;
    }
    if (token.op === ')') {
      blocks.pop();
      owned = outer.pop() ?? false;
      // Another cmd runs a block of a pipe and reads its text again.
      const block = blockStarts.pop();
      const written = [];
      for (let at = i + 1; redirection(tokens[at]) || (/^\d$/.test(tokens[at]?.text) && redirection(tokens[at + 1])); at += 2) {
        if (!redirection(tokens[at])) at += 1;
        if (!boundary(tokens[at + 1])) written.push(isOutput(tokens[at], tokens[at + 1]));
      }
      // What the block prints goes there as well.
      if (block !== undefined && written.length > 0) for (const command of unit.slice(block.from)) command.around = [...command.around ?? [], ...written.filter((target) => target !== null)];
      if (block !== undefined && (block.piped || tokens[i + 1]?.op === '|')) for (const command of unit.slice(block.from)) command.isReadAgain = true;
      if (redirection(tokens[i + 1])) blockRedirect = true;
      i += 1;
      continue;
    }
    const name = commandWord(token.text);
    if (/^@+$/.test(token.text) || name === 'else') {
      if (name === 'else') {
        conditional = true;
        owned = true;
        inlineIf = false;
      }
      i += 1;
      continue;
    }
    if (name === 'rem' || name.startsWith(':')) {
      if (name.startsWith(':') && !name.startsWith('::')) push([], 'label');
      // REM and labels consume the rest of the physical command line.
      while (i < tokens.length && tokens[i].op !== '\n') i += 1;
      continue;
    }
    if (name === 'if') {
      const body = ifBody(tokens, i + 1);
      if (body > i + 1 && !boundary(tokens[body])) {
        push(tokens.slice(i, body), 'if');
        i = body;
        conditional = true;
        owned = true;
        inlineIf = true;
        continue;
      }
      note('unread', 'a cmd IF could only be read in part');
    }
    if (name === 'for') {
      const start = i;
      let open = i + 1;
      while (!boundary(tokens[open]) && tokens[open].op !== '(') open += 1;
      if (tokens[open]?.op === '(') {
        let depth = 1;
        let close = open + 1;
        for (; close < tokens.length; close += 1) {
          if (tokens[close].op === '(') depth += 1;
          if (tokens[close].op === ')') depth -= 1;
          if (depth === 0) break;
          if (depth > MAX_DEPTH) break;
        }
        if (depth > MAX_DEPTH) note('depth-limit', 'cmd reader nesting limit reached');
        if (depth !== 0) {
          note('unread', 'a cmd FOR set never closes');
          push(tokens.slice(start), 'for');
          break;
        }
        const set = tokens.slice(open + 1, close);
        const usebackq = tokens.slice(start, open).some((word) => /\busebackq\b/i.test(word.text));
        const command = tokens.slice(start, open).some((word) => /^\/f$/i.test(word.text)) &&
          set.find((word) => word.op !== '\n')?.text.startsWith(usebackq ? '`' : "'");
        push(tokens.slice(start, close + 1), 'for', { commandSet: command ? set : null });
        i = close + 1;
        if (/^do$/i.test(tokens[i]?.text)) {
          i += 1;
          conditional = true;
          owned = true;
          continue;
        }
        note('unread', 'a cmd FOR has no readable DO command');
        continue;
      }
      note('unread', 'a cmd FOR has no readable IN set');
    }
    const start = i;
    const words = [];
    const redirects = [];
    const outputs = [];
    // An opening parenthesis in an ordinary argument is literal.
    while (i < tokens.length && !SEPARATORS.has(tokens[i].op) && !(blocks.length && tokens[i].op === ')')) {
      if (inlineIf && /^else$/i.test(tokens[i].text) && i > start) break;
      if (redirection(tokens[i])) {
        i += 1;
        if (!boundary(tokens[i])) {
          const target = isOutput(tokens[i - 1], tokens[i]);
          if (target !== null) outputs.push(target);
          redirects.push(tokens[i++]);
        }
      } else if (/^\d$/.test(tokens[i].text) && redirection(tokens[i + 1]) && tokens[i].ends[0] === tokens[i + 1].offsets[0]) {
        // The number of a handle, as in `2>nul`.
        i += 1;
      } else {
        words.push(tokens[i++]);
      }
    }
    const piped = tokens[start - 1]?.op === '|' || tokens[i]?.op === '|';
    push(words, commandWord(words[0]?.text ?? ''), { redirects, outputs, piped });
  }
  if (blocks.length) note('unread', 'a cmd command block never closes');
  flush();
  return result;
}

/** True for a command that takes all its words as text. A pipe or another cmd reads a copy of them again. */
function takesText(words, name) {
  // `echo.` looks for a program first, so a path can follow it.
  if (/^(?:if|echo|set|title)$/.test(name)) return true;
  const program = name.replace(/\.exe$/, '');
  if (words.some(({ text }) => RUNS_TEXT_OPTION.test(text))) return false;
  return program === 'curl' || (Object.hasOwn(TEXT_SUBCOMMANDS, program) && TEXT_SUBCOMMANDS[program].test(words[1]?.text ?? ''));
}

function joined(words) {
  const text = words.map((word) => word.text).join(' ');
  const offsets = [];
  const ends = [];
  for (const word of words) {
    for (const offset of word.offsets) offsets.push(offset);
    offsets.push(word.offsets.at(-1));
    for (const end of word.ends) ends.push(end);
    ends.push(word.ends.at(-1));
  }
  return { text, offsets, ends };
}

function sliceWord(word, start) {
  return { text: word.text.slice(start), offsets: word.offsets.slice(start), ends: word.ends.slice(start) };
}

function program(word) {
  return commandWord(word).replace(/"/g, '').split(/[\\/]/).at(-1).replace(/\.exe$/, '');
}

const option = (word) => word.text.replace(/"/g, '');

/** Skip `start` and the Linux prefixes: what follows them is the command. */
function withoutPrefix(words) {
  for (let count = 0; count < MAX_PREFIXES; count += 1) {
    const name = program(words[0]?.text ?? '');
    let index = 1;
    if (name === 'start') {
      if (words[index]?.text.startsWith('"')) index += 1;
      while (words[index]?.text.startsWith('/')) index += /^\/(?:d|node|affinity)$/i.test(words[index].text) ? 2 : 1;
    } else if (LINUX_PREFIXES.test(name)) {
      while (index < words.length && /^-|^[^"]*=/.test(words[index].text)) {
        index += name === 'wsl' && /^(?:-[du]|--(?:distribution|user|cd|shell-type))$/.test(words[index].text) ? 2 : 1;
      }
    } else {
      return words;
    }
    words = words.slice(index);
  }
  return words;
}

/** Find inline code and leave arguments following that code out of the result. */
function inlineCode(words, comspec) {
  if (words.length === 0) return null;
  const glued = /^(@*cmd(?:\.exe)?)\//i.exec(words[0].text);
  const name = glued || comspec ? 'cmd' : program(words[0].text);
  const args = glued ? [sliceWord(words[0], glued[1].length), ...words.slice(1)] : words.slice(1);
  if (args.length === 0) return null;
  if (name === 'cmd') {
    const line = joined(args);
    const match = /(?:^|\s|\/[a-z](?::\w+)?)\/[ckr]/i.exec(line.text);
    if (match === null) return null;
    const end = match.index + match[0].length;
    return { consumer: 'cmd', words: [sliceWord(line, end)], childDelayed: DELAYED_OPTION.test(line.text.slice(0, end)) };
  }
  if (POWERSHELLS.test(name)) {
    for (let i = 0; i < args.length; i += 1) {
      const given = /^(?:--?|\/)([a-z]+)$/i.exec(option(args[i]))?.[1].toLowerCase();
      if (given === undefined) return name === 'powershell' && !/^[-/]/.test(option(args[i])) ? { consumer: name, words: args.slice(i) } : null;
      if ('command'.startsWith(given) || given === 'cwa' || 'commandwithargs'.startsWith(given)) return { consumer: name, words: args.slice(i + 1) };
      if ('file'.startsWith(given) || given === 'ec' || 'encodedcommand'.startsWith(given)) return null;
      if (/^(?:ex\w*|ep|wd|wo\w*|wi?|win\w*|o\w*|if|inp\w*|config\w*|cus\w*|set\w*|ps\w*)$/.test(given) || (name === 'powershell' && 'version'.startsWith(given))) i += 1;
    }
    return null;
  }
  const language = POSIX_SHELLS.test(name) ? { code: /^-[A-Za-z]*c/, value: /^[-+][A-Za-z]*[oO]$/ } : INLINE_CODE.find(({ names }) => names.test(name));
  if (language === undefined) return null;
  for (let i = 0; i < args.length; i += 1) {
    const text = option(args[i]);
    if (language.code.test(text)) return { consumer: name, words: args.slice(i, text.includes('=') ? i + 1 : i + 2) };
    if (language.last?.test(text) || !/^[-+]./.test(text)) return null;
    if (language.value?.test(text)) i += 1;
  }
  return null;
}

/** The commands in the text that `cmd /c` gets. */
function innerCommands(words) {
  const line = joined(words);
  const result = [];
  for (const part of line.text.matchAll(/[^&|]+/g)) {
    const inner = [];
    const piped = line.text[part.index - 1] === '|' || line.text[part.index + part[0].length] === '|';
    for (const word of part[0].matchAll(/"[^"\s]*"|[^\s"]+/g)) {
      const start = part.index + word.index;
      const end = start + word[0].length;
      inner.push({ text: line.text.slice(start, end), offsets: line.offsets.slice(start, end), ends: line.ends.slice(start, end) });
    }
    if (inner.length > 0) result.push({ words: inner, piped });
  }
  return result;
}

function delayedRefs({ text, offsets }) {
  const references = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '^') i += 1;
    else if (text[i] === '!') {
      while (text[i + 1] === '!') i += 1;
      const close = text.indexOf('!', i + 1);
      if (close === -1) break;
      const { name, colon } = readName(text.slice(i + 1, close));
      if (name === null) {
        i += colon + 1;
        continue;
      }
      references.push({ name, start: offsets[i], end: offsets[close] + 1 });
      i = close;
    }
  }
  return references;
}

/** True when `shell: cmd /V:ON /C ...` starts the step with delayed expansion. */
export function startsWithDelayedExpansion(shell) {
  return DELAYED_OPTION.test(String(shell ?? '').slice(0, 1024));
}

export function analyzeCmdTaint(script, initialTaint, options = {}) {
  const opensBlock = /\^\r?\n[ \t@]*\(/.test(script);
  const diagnostics = [];
  const codes = new Set();
  const note = (type, message) => {
    const code = `shell-parser-${type}`;
    if (codes.has(code)) return;
    codes.add(code);
    diagnostics.push({ code, message });
  };
  const source = hideExpressions(String(script));
  if (source.length > MAX_TEXT) note('work-limit', 'cmd reader work limit reached; later script text was not analyzed');
  const refs = new Map();
  const units = commands(lex(source.slice(0, MAX_TEXT).replace(/\x00/g, ' '), refs), note);
  // With jumps no assignment is sure to run, and a second pass sees what a loop assigned below.
  const jumps = units.some((unit) => unit.commands.some(({ name, words }) => {
    const target = joined(words).text.toLowerCase();
    return /^@*goto(?![\w-])/.test(target) ? !/^@*goto\s*:eof\b/.test(target) : name.startsWith('call:') || (name === 'call' && words[1]?.text.startsWith(':'));
  }));

  // `call :label > file` writes what the lines behind the label print.
  const callsWithOutput = units.some((unit) => unit.commands.some(({ name, words, outputs, around }) => (name === 'call' || name.startsWith('call:')) && (outputs?.length > 0 || around?.length > 0) && joined(words).text.includes(':')));

  const env = new Map();
  for (const { name, sourceEnv } of initialTaint) env.set(name.toLowerCase(), [{ sourceEnv, copied: false, copyName: null, copyStart: null, copyEnd: null }]);
  const scopes = [];
  let delayed = options.delayed === true;
  let uncertainScope = false;
  let restoredPossibleScopes = false;
  const events = [];
  const seen = new Set();
  for (const unit of jumps ? [...units, ...units] : units) {
    // Percent reads in a compound command see bindings from before it ran.
    const before = new Map();
    const write = (name, value) => {
      if (!before.has(name)) before.set(name, env.get(name));
      const scope = scopes.at(-1);
      if (scope && !scope.undo.has(name)) scope.undo.set(name, env.get(name));
      if (value === undefined) env.delete(name);
      else env.set(name, value);
    };
    const mergeOrigins = (name, values) => {
      const origins = new Map(values.map((value) => [value.sourceEnv, value]));
      for (const previous of env.get(name) ?? []) {
        const known = origins.get(previous.sourceEnv);
        if (known === undefined) origins.set(previous.sourceEnv, previous);
        else if (known.quoteless && !previous.quoteless) origins.set(previous.sourceEnv, { ...known, quoteless: false });
      }
      if (origins.size > MAX_ORIGINS) note('work-limit', 'cmd reader copy origin limit reached');
      write(name, [...origins.values()].slice(0, MAX_ORIGINS));
    };
    const resolve = (reference, early) => {
      const key = reference.name.toLowerCase();
      const values = early && before.has(key) ? before.get(key) : env.get(key);
      return (values ?? []).map((value) => ({ ...reference, value }));
    };
    const percentUses = (words, early) => {
      const found = [];
      for (const word of words) {
        for (let i = 0; i < word.text.length; i += 1) {
          if (word.text[i] !== REF) continue;
          const reference = refs.get(word.offsets[i]);
          if (reference) found.push(...resolve(reference, early));
        }
      }
      return found;
    };
    const delayedUses = (words) => delayedRefs(joined(words)).flatMap((ref) => resolve(ref, false));
    const report = (uses, kind, consumer) => {
      for (const { name, start, end, value } of uses) {
        const key = `${start}:${end}:${value.sourceEnv}`;
        if (seen.has(key)) continue;
        if (events.length >= MAX_EVENTS) {
          note('work-limit', 'cmd reader finding limit reached');
          return;
        }
        seen.add(key);
        events.push({ variableName: name, kind, consumer, start, end, ...value });
      }
    };
    const reparse = (words, batch) => {
      const { text, offsets, ends } = joined(words);
      return percent(text, (i) => offsets[i], refs, batch, (i) => ends[i]);
    };

    const isComspec = (word) => word !== undefined && /^@*"?\x00"?$/i.test(word.text) &&
      refs.get(word.offsets[word.text.indexOf(REF)])?.name.toLowerCase() === 'comspec';

    for (const { words, name, conditional, commandSet, redirects = [], outputs = [], around = [], piped = false, isInBlock = false, isReadAgain = false } of unit.commands) {
      report(percentUses(redirects, true), 'percent-expansion', 'cmd');
      if (words.length === 0) continue;
      const fixedPath = !conditional && !unit.pipe && !unit.blockRedirect && !jumps && !uncertainScope && redirects.length === 0;
      const uses = percentUses(words, true);
      const raw = commandWord(words[0].text);
      // Another shell can run the file, and there quotes do not keep the text apart.
      const isData = !unit.pipe && !callsWithOutput && [...outputs, ...around].every((word) => {
        const reference = /^"?\x00"?$/.test(word.text) ? refs.get(word.offsets[word.text.indexOf(REF)]) : undefined;
        return DATA_FILES.test(reference?.name ?? '');
      });
      // In a block a line break in the value ends the line, also in quotes. Outside it drops the rest of
      // the line, also a caret at its end, so that a `(` on the next line opens a block.
      // `set "%NAME:"=%=x"` can write any variable, also PATH.
      const assignment = raw === 'set' ? joined(words) : null;
      const equals = assignment?.text.indexOf('=') ?? 0;
      const valueFrom = assignment === null ? -1 : equals === -1 ? Infinity : assignment.offsets[equals];
      const isQuoteless = ({ value, ...reference }) => reference.stripsQuotes || (value.quoteless === true && !reference.addsQuotes);
      report(isData && !isInBlock && !opensBlock && takesText(words, raw) ? uses.filter((use) => use.isQuoted !== true || use.start < valueFrom || !isQuoteless(use)) : uses, 'percent-expansion', 'cmd');
      if ((raw === 'call' || raw.startsWith('call:')) && !words.slice(1).some((word) => word.text === '/?')) {
        // CALL repeats percent expansion on its arguments, including another CALL.
        let args = joined(words.slice(1));
        for (let depth = 0; args.text !== ''; depth += 1) {
          if (depth === MAX_DEPTH) {
            note('depth-limit', 'cmd CALL nesting limit reached');
            break;
          }
          const expanded = reparse([args], true);
          // `call echo %%NAME%%` prints the value, but not behind or in front of a pipe. CALL does read the line
          // again, but then `&` and `|` end it without a run and `>` goes nowhere. The answers of a real cmd.exe
          // (Windows Server 2022 and 2025), each time with a command or a file name behind the sign:
          //   value       echo %B%        call echo %%B%%     call echo "%%B%%"   call call echo %%%%B%%%%
          //   x & ...     runs            prints nothing      prints the text     prints nothing
          //   x | ...     runs            prints nothing      prints the text     prints nothing
          //   x > ...     writes a file   prints x            prints the text     prints x
          //   x" & ...    prints          prints the text     prints nothing      prints the text
          //   line break  prints x        prints x            prints "x           prints x
          // The same in a block, behind `if` and in `for`. But `call echo.%%B%%` runs a program for `\..\x.cmd`.
          const prints = isData && /^(?:echo|title)\s/i.test(expanded.text);
          if (!prints) report(percentUses([expanded], false), 'percent-expansion', 'call');
          const next = /^call[ \t]+/i.exec(expanded.text);
          if (!next) break;
          args = sliceWord(expanded, next[0].length);
        }
        // A late value is data for CALL, except as the command, for a label, for a SET copy or in a pipe.
        let target = words.slice(1);
        while (target.length > 1 && commandWord(target[0].text) === 'call') target = target.slice(1);
        const data = raw === 'call' && !piped && !/^(?::|set$)/i.test(target[0]?.text ?? '');
        if (delayed) {
          report(delayedUses(data ? target.slice(0, 1) : target), 'interpreter-code', 'call');
          // The program that CALL starts can still take it as code.
          const code = data ? inlineCode(withoutPrefix(target), isComspec(target[0])) : null;
          if (code !== null) report(delayedUses(code.words), 'interpreter-code', code.consumer);
        }
      }
      const first = words[0];
      if (name !== 'if' && name !== 'for') {
        if (isReadAgain) report(percentUses([reparse(words, false)], false), 'percent-expansion', 'cmd');
        const readCommand = (given, expands, inPipe, comspec) => {
          const internal = INTERNAL.test(commandWord(given[0].text));
          if (inPipe && (internal || /\.(?:bat|cmd)"?$/i.test(given[0].text))) {
            if (expands) report(delayedUses(given), 'interpreter-code', 'cmd');
            report(percentUses([reparse(given, false)], false), 'percent-expansion', 'cmd');
          }
          const run = withoutPrefix(given);
          if (expands && !internal && run.length > 0) report(delayedUses(run.slice(0, 1)), 'command-word', 'cmd');
          const code = inlineCode(run, comspec);
          if (code === null) return;
          if (expands) report(delayedUses(code.words), 'interpreter-code', code.consumer);
          if (code.consumer !== 'cmd') return;
          report(percentUses([reparse(code.words, false)], false), 'percent-expansion', 'cmd');
          // `cmd /v:on /c` expands late in the new cmd, so only what that one starts matters.
          if (!expands && code.childDelayed) for (const inner of innerCommands(code.words)) readCommand(inner.words, true, inner.piped, false);
        };
        readCommand(words, delayed, piped, isComspec(first));
      }
      if (commandSet) {
        if (delayed) report(delayedUses(commandSet), 'interpreter-code', 'for /f');
        report(percentUses([reparse(commandSet, false)], false), 'percent-expansion', 'for /f');
      }

      if (name === 'setlocal' && !unit.pipe) {
        if (scopes.length === MAX_DEPTH) {
          uncertainScope = true;
          note('depth-limit', 'cmd SETLOCAL nesting limit reached');
        } else if (fixedPath) {
          scopes.push({ undo: new Map(), delayed });
        } else {
          uncertainScope = true;
        }
        for (const arg of words.slice(1)) {
          if (/^enabledelayedexpansion$/i.test(arg.text)) delayed = true;
          if (/^disabledelayedexpansion$/i.test(arg.text) && fixedPath) delayed = false;
        }
      } else if (name === 'endlocal' && scopes.length && !unit.pipe) {
        if (fixedPath) {
          const scope = scopes.pop();
          delayed = scope.delayed;
          for (const [key, value] of scope.undo) write(key, value);
        } else if (!restoredPossibleScopes) {
          uncertainScope = true;
          restoredPossibleScopes = true;
          // Keep both the live bindings and bindings a possible ENDLOCAL restores.
          for (const scope of scopes) {
            delayed ||= scope.delayed;
            for (const [key, value] of scope.undo) {
              if (value) mergeOrigins(key, value);
            }
          }
        }
      } else if (name === 'set' && words.length > 1) {
        const assignment = joined(words.slice(1));
        const match = /^"?([^"=]+)=/.exec(assignment.text);
        if (!match || /^\//.test(match[1]) || match[1].includes(REF) || match[1].includes('!')) continue;
        const copyName = match[1];
        const key = copyName.toLowerCase();
        const copied = [];
        for (const use of [...uses, ...(delayed ? delayedUses(words.slice(1)) : [])]) {
          const { value } = use;
          copied.push({
            sourceEnv: value.sourceEnv,
            // With late expansion the text can bring quotes of its own, and `set X="..."` keeps the ones around it.
            quoteless: !delayed && !isInBlock && !opensBlock && /^"[^"]*"$/.test(assignment.text) && use.isQuoted === true && isQuoteless(use),
            copied: true,
            copyName,
            copyStart: words[0].offsets[0],
            copyEnd: words.at(-1).ends.at(-1),
          });
        }
        if (copied.length) {
          if (fixedPath) write(key, undefined);
          mergeOrigins(key, copied);
        } else if (fixedPath && !/[!%]/.test(assignment.text)) {
          write(key, undefined);
        }
      }
    }
  }
  events.sort((left, right) => left.start - right.start || left.end - right.end);
  return { events, diagnostics };
}
