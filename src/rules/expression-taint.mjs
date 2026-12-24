/**
 * POSIX-like shell lexical analysis for step-local expression taint.
 *
 * The module scans text only. It never executes a command, resolves a program,
 * expands a variable or reads a file. It is deliberately small, but it models
 * the shell features that change security meaning: quotes, comments,
 * continuations, command substitutions, assignments, simple pipelines and
 * here-document bodies.
 */

const VARIABLE_START = /[A-Za-z_]/;
const VARIABLE_PART = /[A-Za-z0-9_]/;
const POSIX_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);
const ASSIGNMENT_BUILTINS = new Set(['export', 'readonly', 'declare', 'local']);
const REDIRECTION_OPERATORS = new Set(['<', '>', '>>', '<<', '<<-', '>|', '<>']);
const SEPARATOR_OPERATORS = new Set(['newline', ';', ';;', '&', '&&', '||', '(', ')']);
const RESERVED_COMMAND_PREFIXES = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', '{']);
const COMPOUND_HEREDOC_TERMINATORS = new Set(['}', 'done', 'fi', 'esac']);
const MAX_COMMAND_CANDIDATES = 8;
const MAX_FRAME_STACK = 256;
const WRAPPER_COMMANDS = new Set(['command', 'env', 'nice', 'sudo']);
// The arguments of a script by number, and all of them.
const POSITIONAL_RE = /^[0-9@*]$/;
const POSITIONAL_NAMES = ['@', '*', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

function isVariableStart(char) {
  return char !== undefined && VARIABLE_START.test(char);
}

function isVariablePart(char) {
  return char !== undefined && VARIABLE_PART.test(char);
}

function makeLiteral(text, start, end) {
  return { kind: 'literal', text, start, end };
}

function renderedWord(word) {
  let text = '';
  for (const part of word.parts) {
    if (part.kind === 'literal') text += part.text;
    else text += '\u0000';
  }
  return text;
}

function isLiteralWord(word, value) {
  return word.parts.every((part) => part.kind === 'literal') && renderedWord(word) === value;
}

function staticWordText(word) {
  if (typeof word === 'string') return word;
  if (word === undefined || word === null) return null;
  return word.parts.every((part) => part.kind === 'literal') ? renderedWord(word) : null;
}

function unquotedShellWord(word, values) {
  return word !== undefined &&
    word !== null &&
    word.type === 'word' &&
    word.hadQuote !== true &&
    word.hadEscape !== true &&
    values.has(staticWordText(word));
}

/**
 * Parse a shell assignment word. Quotes have already been removed by the
 * lexer, which is correct because they are not part of the assignment name.
 */
export function assignmentInfo(word) {
  if (typeof word !== 'string' && (!word || word.type !== 'word')) return null;
  const rendered = typeof word === 'string' ? word : renderedWord(word);
  const match = /^([A-Za-z_][A-Za-z0-9_]*)(\+?)=/.exec(rendered);
  if (match === null) return null;
  return { name: match[1], appends: match[2] === '+', word };
}

/** Text nested deeper than this counts as text that was not read. */
const MAX_NESTING = 64;
const RESERVED_WORD_RE = /(?:case|esac|then|do|else|elif|if|while|until|time)(?=[\s;&|()<>]|$)|[!{](?=\s)/y;

/**
 * The functions below find the end of one quoted or nested piece of shell
 * text. They follow the quotes, the nesting, the comments and the case patterns
 * that the shell itself follows, and return -1 when the piece never closes. The
 * reader holds the budget and, while here-documents are looked for, where to
 * put them.
 */
function endOfEscaped(text, index, close, reader) {
  let cursor = index;
  while (cursor < text.length) {
    if (!spendBudget(reader.budget)) return -1;
    if (text[cursor] === close) return cursor + 1;
    cursor += text[cursor] === '\\' ? 2 : 1;
  }
  return -1;
}

function endOfSingleQuotes(text, index, reader) {
  const end = text.indexOf("'", index);
  return end === -1 || !spendBudget(reader.budget, end - index + 1) ? -1 : end + 1;
}

/** The end of the expansion that starts here, or 0 when none does. */
function endOfExpansion(text, index, reader, depth, inDouble) {
  if (text[index] === '`') {
    const end = endOfEscaped(text, index + 1, '`', reader);
    if (end !== -1) reader.documents?.readInside(index + 1, end - 1);
    return end;
  }
  if (text[index] !== '$') return 0;
  if (text[index + 1] === '(') return endOfSubstitution(text, index + 2, reader, depth + 1);
  if (text[index + 1] === '{') return endOfBraces(text, index + 2, reader, depth + 1, inDouble);
  if (text[index + 1] === "'" && !inDouble) return endOfEscaped(text, index + 2, "'", reader);
  return 0;
}

function endOfDoubleQuotes(text, index, reader, depth) {
  let cursor = index;
  while (cursor < text.length) {
    if (!spendBudget(reader.budget)) return -1;
    if (text[cursor] === '"') return cursor + 1;
    if (text[cursor] === '\\') {
      cursor += 2;
      continue;
    }
    const end = endOfExpansion(text, cursor, reader, depth, true);
    if (end === -1) return -1;
    cursor = end === 0 ? cursor + 1 : end;
  }
  return -1;
}

/** The end of a quoted piece or an expansion that starts here, or 0. */
function endOfPiece(text, index, reader, depth) {
  if (text[index] === "'") return endOfSingleQuotes(text, index + 1, reader);
  if (text[index] === '"') return endOfDoubleQuotes(text, index + 1, reader, depth);
  return endOfExpansion(text, index, reader, depth, false);
}

const WORD_OPERATOR_RE = /[!#]?(?:\w+|[@*])(?:\[[@*\w]*\])?:?[-+=?]/y;

/** From behind `${`. In double quotes, a single quote is an ordinary character unless a pattern follows. */
function endOfBraces(text, index, reader, depth, inDouble) {
  if (depth > MAX_NESTING) return -1;
  WORD_OPERATOR_RE.lastIndex = index;
  const literalQuotes = inDouble && WORD_OPERATOR_RE.test(text);
  let cursor = index;
  while (cursor < text.length) {
    if (!spendBudget(reader.budget)) return -1;
    const char = text[cursor];
    if (char === '}') return cursor + 1;
    if (char === '\\') {
      cursor += 2;
      continue;
    }
    const end = char === "'" && literalQuotes ? 0 : endOfPiece(text, cursor, reader, depth);
    if (end === -1) return -1;
    cursor = end === 0 ? cursor + 1 : end;
  }
  return -1;
}

/**
 * From behind `$(`. As in the shell, `$((` without a matching `))` starts a
 * command in parentheses. `reader.arithmetic` tells which of the two it was.
 */
function endOfSubstitution(text, index, reader, depth) {
  if (depth > MAX_NESTING) return -1;
  const known = reader.documents?.found.length;
  const arithmeticEnd = text[index] === '(' ? endOfCommands(text, index, reader, depth, 'arithmetic') : -1;
  reader.arithmetic = arithmeticEnd !== -1;
  if (arithmeticEnd !== -1) return arithmeticEnd;
  if (reader.documents !== null) reader.documents.found.length = known;
  return endOfCommands(text, index, reader, depth, 'substitution');
}

/** `place` is `script` for a whole script, which ends with its text, `substitution` or `arithmetic`. */
function endOfCommands(text, index, reader, depth, place) {
  const arithmetic = place === 'arithmetic';
  const documents = arithmetic ? null : reader.documents;
  // Where the commands of this line start, and the << in them.
  let lineStart = index;
  let operators = [];
  const cases = [];
  let parentheses = 1;
  let cursor = index;
  let wordStart = true;
  let commandStart = true;
  while (cursor < text.length) {
    if (!spendBudget(reader.budget)) return -1;
    const char = text[cursor];
    if (char === '\\') {
      if (text[cursor + 1] !== '\n') wordStart = commandStart = false;
      cursor += 2;
      continue;
    }
    if (char === '#' && wordStart && !arithmetic) {
      const newline = text.indexOf('\n', cursor);
      if (newline === -1 && place !== 'script') return -1;
      const end = newline === -1 ? text.length : newline;
      if (!spendBudget(reader.budget, end - cursor)) return -1;
      cursor = end;
      continue;
    }
    if (documents !== null && char === '<' && text[cursor + 1] === '<') {
      if (text[cursor + 2] !== '<') operators.push(cursor);
      cursor += text[cursor + 2] === '<' ? 3 : 2;
      wordStart = true;
      continue;
    }
    if (documents !== null && char === '\n') {
      if (operators.length > 0) cursor = documents.read(lineStart, cursor, operators, true, place);
      if (text[cursor] === '\n') lineStart = cursor + 1;
      else lineStart = cursor;
      operators = [];
      if (place === 'script' && depth === 0) documents.position = lineStart;
      if (text[cursor] !== '\n') {
        wordStart = commandStart = true;
        continue;
      }
    }
    // (( 1 << n )) is arithmetic and holds no here-document.
    if (documents !== null && commandStart && char === '(' && text[cursor + 1] === '(') {
      const end = endOfCommands(text, cursor + 1, reader, depth + 1, 'arithmetic');
      if (end !== -1) {
        cursor = end;
        wordStart = commandStart = false;
        continue;
      }
    }
    if (/[\s;&|<>()]/.test(char)) {
      wordStart = true;
      if (char !== ' ' && char !== '\t' && char !== '<' && char !== '>') commandStart = true;
      cursor += 1;
      if (char === '(') parentheses += 1;
      // The parenthesis behind a case pattern closes nothing.
      if (char === ')' && cases[cases.length - 1] !== parentheses) parentheses -= 1;
      if (parentheses === 0 && place === 'script') parentheses = 1;
      if (parentheses === 0) {
        if (operators.length > 0) documents.read(lineStart, cursor - 1, operators, false, place);
        return cursor;
      }
      if (arithmetic && parentheses === 1 && text[cursor] !== ')') return -1;
      continue;
    }
    if (wordStart && commandStart && !arithmetic) {
      RESERVED_WORD_RE.lastIndex = cursor;
      const reserved = RESERVED_WORD_RE.exec(text);
      if (reserved !== null) {
        if (reserved[0] === 'case') cases.push(parentheses);
        if (reserved[0] === 'esac') cases.pop();
        commandStart = reserved[0] !== 'case' && reserved[0] !== 'esac';
        cursor += reserved[0].length;
        continue;
      }
    }
    wordStart = commandStart = false;
    const end = endOfPiece(text, cursor, reader, depth);
    if (end === -1) return -1;
    cursor = end === 0 ? cursor + 1 : end;
  }
  if (place !== 'script') return -1;
  if (operators.length > 0) documents?.read(lineStart, text.length, operators, false, place);
  return text.length;
}

/**
 * `${NAME...}` at a dollar sign. `end` is -1 when it never closes. `wordStart`
 * is where the word of `${NAME:-word}`, `${NAME:+word}` and the like starts.
 */
function captureBracedVariable(text, dollarIndex, budget, inDouble) {
  const name = /\$\{(\w+|[@*])/y;
  name.lastIndex = dollarIndex;
  const match = name.exec(text);
  if (match === null || !spendBudget(budget, match[0].length)) return null;
  const nameEnd = name.lastIndex;
  const operator = /^(?::?([-+=])|(\/)\/?)/.exec(text.slice(nameEnd, nameEnd + 2));
  const end = endOfBraces(text, dollarIndex + 2, { budget, documents: null }, 0, inDouble);
  return {
    name: match[1],
    nameEnd,
    end,
    operator: operator?.[1] ?? operator?.[2] ?? null,
    wordStart: operator === null ? null : nameEnd + operator[0].length,
    // ${NAME@P} expands the value like a prompt, which runs its $(command).
    prompt: end !== -1 && /[@[]/.test(text[nameEnd]) && text.startsWith('@P', end - 3),
  };
}

function captureSimpleVariable(text, dollarIndex, budget = null) {
  const nameStart = dollarIndex + 1;
  if (!isVariableStart(text[nameStart]) || !spendBudget(budget)) return null;
  let cursor = nameStart + 1;
  while (isVariablePart(text[cursor])) {
    if (!spendBudget(budget)) return null;
    cursor += 1;
  }
  return { name: text.slice(nameStart, cursor), endIndex: cursor };
}

function pushOperator(tokens, operator, start, end) {
  tokens.push({ type: 'operator', operator, start, end });
}

function spendBudget(budget, amount = 1) {
  if (budget === null || budget === undefined) return true;
  if (budget.remaining < amount) {
    budget.remaining = 0;
    return false;
  }
  budget.remaining -= amount;
  return true;
}

function noteWorkLimit(diagnostics, budget) {
  if (budget !== null && budget !== undefined && budget.truncated === true) return;
  if (budget !== null && budget !== undefined) budget.truncated = true;
  if (!diagnostics.some((entry) => entry.code === 'shell-parser-work-limit')) {
    diagnostics.push({ code: 'shell-parser-work-limit', message: 'shell parser work limit reached; later shell text was not analyzed' });
  }
}

const UNREAD_CODE = 'shell-parser-unread';
const AMBIGUOUS_HEREDOC_CODE = 'shell-parser-ambiguous';

function noteAmbiguousHeredoc(diagnostics) {
  if (diagnostics.some((entry) => entry.code === AMBIGUOUS_HEREDOC_CODE)) return;
  diagnostics.push({ code: AMBIGUOUS_HEREDOC_CODE, message: 'a here-document end before a closing parenthesis is read differently by bash and other shells; the rest of the script may not have been analyzed' });
}

function noteUnread(diagnostics) {
  if (diagnostics.some((entry) => entry.code === UNREAD_CODE)) return;
  diagnostics.push({ code: UNREAD_CODE, message: 'a quote or a command substitution in a run script never closes; the script was only read in part' });
}

function chargeAnalysisWork(context, amount = 1) {
  if (spendBudget(context.budget, amount)) return true;
  noteWorkLimit(context.diagnostics, context.budget);
  return false;
}

/**
 * Lex POSIX-like shell source. Offsets are zero-based positions in the
 * original script passed by the caller; recursive command substitutions use
 * the same coordinate system.
 *
 * `doubleBrackets` says that the shell has `[[`. `line` is for one line of a
 * script, where an expansion can stay open. `word` is for the word in
 * `${NAME:+word}`, `plain` or between `double` quotes: it has no comments and
 * no operators. A substitution that never closes takes the rest of the text
 * and is marked as `unread`.
 */
export function lexShell(input, baseOffset = 0, depth = 0, diagnostics = [], budget = null, options = {}) {
  const { doubleBrackets = true, line = false, word: wordMode = null } = options;
  const text = String(input);
  if (budget === null) budget = { remaining: 50000 };
  const reader = { budget, documents: null };
  const tokens = [];
  let index = 0;
  let quoteStart = 0;
  let unreadFrom = -1;
  let quote = wordMode === 'double' ? '"' : null;
  let current = null;

  function ensureWord() {
    if (current === null) {
      current = { type: 'word', start: baseOffset + index, end: baseOffset + index, parts: [], hadQuote: false, hadEscape: false };
    }
    return current;
  }

  function addLiteral(literal, start, end) {
    if (literal.length === 0) return;
    const word = ensureWord();
    const last = word.parts[word.parts.length - 1];
    if (last !== undefined && last.kind === 'literal' && last.name === undefined) {
      last.text += literal;
      last.end = baseOffset + end;
    } else {
      word.parts.push(makeLiteral(literal, baseOffset + start, baseOffset + end));
    }
    word.end = baseOffset + end;
  }

  function addPart(part) {
    const word = ensureWord();
    word.parts.push(part);
    word.end = part.end;
  }

  function finishWord() {
    if (current === null) return;
    current.text = renderedWord(current);
    tokens.push(current);
    current = null;
  }

  function addSubstitution(start, end, unread, arithmetic = false) {
    if (depth >= 8) {
      diagnostics.push({ code: 'shell-parser-depth-limit', message: 'shell parser recursion limit reached; nested command substitution was not analyzed' });
      return;
    }
    addPart({
      kind: 'substitution',
      start: baseOffset + index,
      end: baseOffset + end,
      quoted: quote === '"' ? 'double' : 'unquoted',
      unread,
      arithmetic,
      tokens: lexShell(text.slice(start, unread ? end : end - 1), baseOffset + start, depth + 1, diagnostics, budget, { doubleBrackets }),
    });
  }

  /** The expansions in the word of `${NAME:-word}`, which can end up in the value. */
  function addWordParts(start, end, replacement) {
    const inner = lexShell(text.slice(start, end), baseOffset + start, depth + 1, diagnostics, budget, { doubleBrackets, word: quote === '"' ? 'double' : 'plain' });
    let inValue = !replacement;
    for (const part of inner.flatMap((token) => token.parts)) {
      // In ${NAME/pattern/text}, only the text does.
      if (part.kind === 'literal' && part.name === undefined) inValue ||= part.text.includes('/');
      else if (inValue) addPart(quote === '"' ? { ...part, quoted: 'double' } : part);
    }
  }

  while (index < text.length) {
    if (!spendBudget(budget)) {
      noteWorkLimit(diagnostics, budget);
      break;
    }
    const char = text[index];

    if (quote === "'" && char !== "'") {
      addLiteral(char, index, index + 1);
      index += 1;
      continue;
    }

    if (char === '\\' && quote !== "'") {
      if (text[index + 1] === '\n') {
        index += 2;
        continue;
      }
      if (index + 1 < text.length) {
        ensureWord().hadEscape = true;
        addLiteral(text[index + 1], index, index + 2);
        index += 2;
        continue;
      }
      addLiteral('\\', index, index + 1);
      index += 1;
      continue;
    }

    if (char === "'" && quote !== '"') {
      const word = ensureWord();
      word.hadQuote = true;
      quote = quote === "'" ? null : "'";
      quoteStart = index;
      index += 1;
      continue;
    }

    if (char === '"' && wordMode === 'double') {
      index += 1;
      continue;
    }

    if (char === '"' && quote !== "'") {
      const word = ensureWord();
      word.hadQuote = true;
      quote = quote === '"' ? null : '"';
      quoteStart = index;
      index += 1;
      continue;
    }

    if (quote === null && (char === ' ' || char === '\t' || char === '\r' || (char === '\n' && wordMode !== null))) {
      finishWord();
      // A masked here-document is one long run of blanks.
      do index += 1; while (text[index] === ' ');
      continue;
    }

    if (quote === null && char === '\n') {
      finishWord();
      pushOperator(tokens, 'newline', baseOffset + index, baseOffset + index + 1);
      index += 1;
      continue;
    }

    if (quote === null && char === '#' && current === null && wordMode === null) {
      while (index < text.length && text[index] !== '\n') index += 1;
      continue;
    }

    if (quote === null && wordMode === null) {
      const two = text.slice(index, index + 2);
      const three = text.slice(index, index + 3);
      if (three === '<<-') {
        finishWord();
        pushOperator(tokens, '<<-', baseOffset + index, baseOffset + index + 3);
        index += 3;
        continue;
      }
      if (two === '&&' || two === '||' || two === '>>' || two === '<<' || two === ';;' || two === '>|' || two === '<>') {
        finishWord();
        pushOperator(tokens, two, baseOffset + index, baseOffset + index + 2);
        index += 2;
        continue;
      }
      if (char === ';' || char === '&' || char === '|' || char === '<' || char === '>' || char === '(' || char === ')') {
        finishWord();
        pushOperator(tokens, char, baseOffset + index, baseOffset + index + 1);
        index += 1;
        continue;
      }
    }

    if (char === '$' && quote !== "'") {
      if (text.startsWith('$(', index)) {
        const end = endOfSubstitution(text, index + 2, reader, 0);
        const isArithmetic = reader.arithmetic;
        if (end !== -1 || !line) {
          if (end === -1) unreadFrom = index + 2;
          addSubstitution(index + 2, end === -1 ? text.length : end, end === -1, end !== -1 && doubleBrackets && isArithmetic);
          index = end === -1 ? text.length : end;
          continue;
        }
      }

      if (quote === null && text[index + 1] === "'") {
        const end = endOfEscaped(text, index + 2, "'", reader);
        if (end !== -1) {
          const word = ensureWord();
          word.hadQuote = true;
          word.hadEscape = true;
          addLiteral(text.slice(index + 2, end - 1), index, end);
          index = end;
          continue;
        }
      }

      const braced = captureBracedVariable(text, index, budget, quote === '"');
      if (braced !== null) {
        const { name, end, operator, wordStart } = braced;
        const position = { start: baseOffset + index, end: baseOffset + (end === -1 ? braced.nameEnd : end) };
        const readsWord = end !== -1 && wordStart !== null && depth < 8;
        // ${NAME:+word} never prints NAME itself, only the word.
        if (readsWord && operator === '+') addPart({ kind: 'alternative', ...position });
        else addPart({ kind: 'var', name, ...position, quoted: quote === '"' ? 'double' : 'unquoted', braced: true, prompt: braced.prompt, assigns: readsWord && operator === '=', whenEmpty: text[braced.nameEnd] === ':' });
        if (readsWord) addWordParts(wordStart, end - 1, operator === '/');
        index = end === -1 ? braced.nameEnd : end;
        continue;
      }

      const simple = captureSimpleVariable(text, index, budget);
      if (simple !== null) {
        addPart({
          kind: 'var',
          name: simple.name,
          start: baseOffset + index,
          end: baseOffset + simple.endIndex,
          quoted: quote === '"' ? 'double' : 'unquoted',
          braced: false,
        });
        index = simple.endIndex;
        continue;
      }

      const next = text[index + 1];
      if (next !== undefined && POSITIONAL_RE.test(next)) {
        // It keeps its text, so a word such as "$1" is still a known one.
        addPart({ ...makeLiteral(`$${next}`, baseOffset + index, baseOffset + index + 2), name: next, quoted: quote === '"' ? 'double' : 'unquoted' });
        index += 2;
        continue;
      }
      if (next === '$' || (next !== undefined && /[0-9?@*#%!-]/.test(next))) {
        addLiteral(`$${next}`, index, index + 2);
        index += 2;
        continue;
      }
    }

    if (char === '`' && quote !== "'") {
      const end = endOfEscaped(text, index + 1, '`', reader);
      if (end !== -1 || !line) {
        if (end === -1) unreadFrom = index + 1;
        addSubstitution(index + 1, end === -1 ? text.length : end, end === -1);
        index = end === -1 ? text.length : end;
        continue;
      }
    }

    addLiteral(char, index, index + 1);
    index += 1;
  }

  finishWord();
  if (budget.remaining === 0) noteWorkLimit(diagnostics, budget);
  // A quote or a substitution that never closes was misread somewhere. The
  // rest is read again line by line, so that no command in it is hidden.
  if (unreadFrom === -1 && quote !== null) unreadFrom = quoteStart + 1;
  if (unreadFrom !== -1 && wordMode === null && !line) {
    noteUnread(diagnostics);
    for (let start = unreadFrom; start < text.length && budget.remaining > 0;) {
      const newline = text.indexOf('\n', start);
      const end = newline === -1 ? text.length : newline;
      pushOperator(tokens, 'newline', baseOffset + start, baseOffset + start);
      tokens.push(...lexShell(text.slice(start, end), baseOffset + start, depth, diagnostics, budget, { doubleBrackets, line: true }));
      start = end + 1;
    }
    return tokens;
  }
  return doubleBrackets && wordMode === null ? markTestRegions(tokens) : tokens;
}

function lineMap(text) {
  const lines = [];
  let start = 0;
  for (let index = 0; index <= text.length; index += 1) {
    if (index === text.length || text[index] === '\n') {
      lines.push({ text: text.slice(start, index), start, end: index });
      start = index + 1;
    }
  }
  return lines;
}

function dropRedirectionFdPrefix(command, operatorToken) {
  const last = command.words[command.words.length - 1];
  if (last === undefined || last.end !== operatorToken.start) return;
  const text = staticWordText(last);
  if (text !== null && /^[0-9]+$/.test(text)) command.words.pop();
}

function compoundHeredocOwner(words) {
  if (words.length === 0) return true;
  const first = words.find((word) => assignmentInfo(word) === null);
  return first !== undefined && unquotedShellWord(first, COMPOUND_HEREDOC_TERMINATORS);
}

function parseHeredocLine(lineText, budget = null, diagnostics = []) {
  const tokens = lexShell(lineText, 0, 0, diagnostics, budget, { doubleBrackets: false, line: true });
  const commands = [];
  let current = { words: [], heredocs: [], pipesToNext: false };
  let pendingRedirection = null;

  function finish(pipesToNext) {
    current.pipesToNext = pipesToNext;
    if (current.words.length > 0 || current.heredocs.length > 0) commands.push(current);
    current = { words: [], heredocs: [], pipesToNext: false };
    pendingRedirection = null;
  }

  for (const token of tokens) {
    if (token.type === 'operator' && REDIRECTION_OPERATORS.has(token.operator)) {
      dropRedirectionFdPrefix(current, token);
      pendingRedirection = token;
      continue;
    }
    if (token.type === 'word') {
      if (pendingRedirection !== null) {
        if (pendingRedirection.operator === '<<' || pendingRedirection.operator === '<<-') {
          const delimiter = staticWordText(token);
          const hereString = lineText.slice(pendingRedirection.start, pendingRedirection.start + 3) === '<<<';
          if (delimiter !== null && delimiter.length > 0 && !hereString) {
            current.heredocs.push({
              operatorIndex: pendingRedirection.start,
              delimiter,
              quoted: token.hadQuote === true || token.hadEscape === true,
              stripTabs: pendingRedirection.operator === '<<-',
            });
          }
        }
        pendingRedirection = null;
        continue;
      }
      current.words.push(token);
      continue;
    }
    if (token.type !== 'operator') continue;
    if (token.operator === '|') {
      finish(true);
      continue;
    }
    if (['newline', ';', ';;', '&', '&&', '||', '(', ')'].includes(token.operator)) {
      finish(false);
    }
  }
  finish(false);

  for (const command of commands) command.classification = classifyCommand(command.words);
  const feeds = new Array(commands.length).fill(false);
  for (let index = commands.length - 1; index >= 0; index -= 1) {
    const classification = commands[index].classification;
    const shellAt = classification.candidateCapHit === true || classification.candidates.some((candidate) => (
      candidate.commandName === null || POSIX_SHELLS.has(candidate.baseName)
    ));
    feeds[index] = shellAt || (commands[index].pipesToNext && index + 1 < commands.length && feeds[index + 1]);
  }

  const parsed = [];
  for (let commandIndex = 0; commandIndex < commands.length; commandIndex += 1) {
    for (const heredoc of commands[commandIndex].heredocs) {
      const shellFed = feeds[commandIndex] || compoundHeredocOwner(commands[commandIndex].words);
      parsed.push({ ...heredoc, shellFed });
    }
  }
  return parsed;
}

function pipelineFeedsPosixShell(commandText) {
  return parseHeredocLine(commandText).some((heredoc) => heredoc.shellFed);
}

/**
 * A search for the first line with some text, from a position on. A line that
 * goes on behind a closing parenthesis is found by its text up to there. Many
 * searches cost one pass.
 */
function lineFinder(lines) {
  const indexes = new Map();
  const add = (byText, key, index) => {
    if (byText.has(key)) byText.get(key).push(index);
    else byText.set(key, [index]);
  };
  return (withoutTabs, wanted, from) => {
    if (!indexes.has(withoutTabs)) {
      const byText = new Map();
      for (const [index, line] of lines.entries()) {
        const key = withoutTabs ? line.text.replace(/^\t+/, '') : line.text;
        add(byText, key, index);
        const closing = key.indexOf(')') + 1;
        if (closing > 1 && closing < key.length) add(byText, key.slice(0, closing), index);
      }
      indexes.set(withoutTabs, byText);
    }
    const found = indexes.get(withoutTabs).get(wanted) ?? [];
    let low = 0;
    let high = found.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (lines[found[middle]].start < from) low = middle + 1;
      else high = middle;
    }
    return found[low] ?? -1;
  };
}

/** The here-documents of a script or of a command in backticks, in the order of their text. */
class HereDocuments {
  constructor(text, budget, diagnostics) {
    this.text = text;
    this.budget = budget;
    this.diagnostics = diagnostics;
    this.lines = lineMap(text);
    this.findLine = lineFinder(this.lines);
    this.found = [];
    // The start of the last line that was read with nothing open.
    this.position = 0;
  }

  collect() {
    const { text } = this;
    if (!text.includes('<<')) return this.found;
    const reader = { budget: this.budget, documents: this };
    if (endOfCommands(text, 0, reader, 0, 'script') !== -1) return this.found;
    // Something never closes. From that line on, every line is read alone.
    this.found = this.found.filter((document) => document.operatorStart < this.position);
    for (let start = this.position; start < text.length;) {
      const newline = text.indexOf('\n', start);
      const end = newline === -1 ? text.length : newline;
      const next = text.slice(start, end).includes('<<') ? this.read(start, end, null, end < text.length, 'script') : end;
      start = Math.max(next, end === next ? end : start) + 1;
    }
    return this.found;
  }

  /**
   * Add the here-documents of the commands from `start` to `end`. `operators`
   * are the places of their <<, or null for all that are found.
   * @returns {number} Where the shell reads on.
   */
  read(start, end, operators, hasBody, place) {
    let commands = this.text.slice(start, end);
    for (const { maskStart, maskEnd } of this.found) {
      if (maskEnd <= start || maskStart >= end) continue;
      commands = commands.slice(0, maskStart - start) + ' '.repeat(maskEnd - maskStart) + commands.slice(maskEnd - start);
    }
    let next = end;
    for (const operator of parseHeredocLine(commands, this.budget, this.diagnostics)) {
      const operatorStart = start + operator.operatorIndex;
      if (operators !== null && !operators.includes(operatorStart)) continue;
      const bodyStart = Math.min(next + 1, this.text.length);
      const close = hasBody ? this.findEnd(operator, bodyStart, place) : null;
      // Text without an end is either no here-document or runs to the end of
      // the script. So it is read both ways.
      if (close === null && !operator.shellFed) continue;
      this.found.push({
        expands: !operator.quoted,
        operatorStart,
        shellFed: operator.shellFed,
        bodyStart,
        contentEnd: close === null ? this.text.length : close.start,
        maskStart: bodyStart,
        maskEnd: close === null ? bodyStart : close.end,
      });
      if (close !== null) next = close.end;
    }
    return next;
  }

  findEnd({ stripTabs, delimiter }, from, place) {
    const line = this.findLine(stripTabs, delimiter, from);
    // bash also ends a here-document at "EOF)" in a substitution.
    const closing = place === 'substitution' ? this.findLine(stripTabs, `${delimiter})`, from) : -1;
    if (line === -1 && closing === -1) return null;
    if (closing !== -1 && line !== -1 && closing < line) noteAmbiguousHeredoc(this.diagnostics);
    if (closing === -1 || (line !== -1 && line < closing)) return this.lines[line];
    const { start, text } = this.lines[closing];
    return { start, end: start + text.indexOf(delimiter) + delimiter.length };
  }

  /** The same for the text of a command in backticks. */
  readInside(start, end) {
    const text = this.text.slice(start, end);
    if (!text.includes('<<')) return;
    for (const inner of new HereDocuments(text, this.budget, this.diagnostics).collect()) {
      for (const key of ['operatorStart', 'bodyStart', 'contentEnd', 'maskStart', 'maskEnd']) inner[key] += start;
      this.found.push(inner);
    }
  }
}

function maskHeredocBodies(script, heredocs) {
  const chars = script.split('');
  for (const heredoc of heredocs) {
    for (let index = heredoc.maskStart; index < heredoc.maskEnd; index += 1) {
      if (chars[index] !== '\n') chars[index] = ' ';
    }
  }
  return chars.join('');
}

/** Names the script defines as functions, which then hide the programs of that name. */
function definedFunctionNames(tokens) {
  const names = new Set();
  for (let index = 0; index < tokens.length; index += 1) {
    const name = staticWordText(tokens[index].type === 'word' ? tokens[index] : null);
    if (name === null) continue;
    if (name === 'function' && tokens[index + 1]?.type === 'word') names.add(staticWordText(tokens[index + 1]));
    if (tokens[index + 1]?.operator === '(' && tokens[index + 2]?.operator === ')') names.add(name);
  }
  return names;
}

function collectFunctionBodyWords(tokens) {
  const marked = new Set();
  const wordText = (token) => (token !== undefined && token.type === 'word' ? staticWordText(token) : null);
  const newline = (token) => token !== undefined && token.type === 'operator' && token.operator === 'newline';
  const unquotedWord = (token, value) => (
    token !== undefined &&
    token.type === 'word' &&
    token.hadQuote !== true &&
    token.hadEscape !== true &&
    staticWordText(token) === value
  );
  for (let index = 0; index < tokens.length; index += 1) {
    if (tokens[index].type !== 'word') continue;
    const name = wordText(tokens[index]);
    let cursor = -1;
    if (name === 'function') {
      cursor = index + 1;
      while (newline(tokens[cursor])) cursor += 1;
      if (wordText(tokens[cursor]) === null) continue;
      cursor += 1;
      if (tokens[cursor]?.operator === '(' && tokens[cursor + 1]?.operator === ')') cursor += 2;
    } else if (
      name !== null &&
      /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) &&
      tokens[index + 1]?.operator === '(' &&
      tokens[index + 2]?.operator === ')'
    ) {
      cursor = index + 3;
    }
    if (cursor === -1) continue;
    while (newline(tokens[cursor])) cursor += 1;
    if (!unquotedWord(tokens[cursor], '{')) continue;

    let depth = 1;
    let end = cursor + 1;
    let atCommandPosition = true;
    let skipRedirectionTarget = false;
    for (; end < tokens.length; end += 1) {
      const token = tokens[end];
      if (token.type === 'operator' && REDIRECTION_OPERATORS.has(token.operator)) {
        skipRedirectionTarget = true;
        continue;
      }
      if (token.type === 'word') {
        const text = staticWordText(token);
        if (skipRedirectionTarget) {
          skipRedirectionTarget = false;
        } else if (atCommandPosition && unquotedWord(token, '{')) {
          depth += 1;
          atCommandPosition = true;
        } else if (atCommandPosition && unquotedWord(token, '}')) {
          depth -= 1;
          atCommandPosition = false;
          if (depth === 0) break;
        } else if (atCommandPosition && ['then', 'do', 'else', 'elif', 'while', 'until', 'if', 'time', '!'].includes(text)) {
          atCommandPosition = true;
        } else {
          atCommandPosition = false;
        }
        if (depth > 0) marked.add(token);
        continue;
      }
      if (token.type === 'operator' && ['newline', ';', ';;', '&', '&&', '||', '|', '(', ')'].includes(token.operator)) {
        atCommandPosition = true;
      }
    }
    index = Math.max(index, end);
  }
  return marked;
}

const TEST_BINARY_OPERATORS = new Set(['==', '!=', '=~', '=', '-eq', '-ne', '-lt', '-le', '-gt', '-ge', '<', '>']);
// The numeric comparisons coerce both operands to arithmetic values, quoted
// or not, and arithmetic evaluation expands array subscripts recursively:
// x[$(cmd)] in the operand is command execution. The string operators only
// ever read their operands as data.
const TEST_ARITHMETIC_OPERATORS = new Set(['-eq', '-ne', '-lt', '-le', '-gt', '-ge']);
const TEST_REGION_SEPARATORS = new Set(['newline', ';', ';;', '&', '&&', '||', '|', '(', ')']);
const TEST_WORD_OPERATORS = new Set(['&&', '||', '(', ')', '|', '<', '>']);
// Shells where [[ is syntax. In sh and dash it is the name of a command.
const DOUBLE_BRACKET_SHELLS = new Set(['bash', 'zsh', 'ksh']);

function operatorAsWord(token) {
  const word = {
    type: 'word',
    start: token.start,
    end: token.end,
    parts: [makeLiteral(token.operator, token.start, token.end)],
    hadQuote: false,
    hadEscape: false,
    testRegion: true,
    testOperator: token.operator,
  };
  word.text = token.operator;
  return word;
}

/**
 * Find the `]]` of the test that opens at a token. Only what the shell itself
 * takes inside a test is passed over: no separators or here-documents, balanced
 * parentheses, and a new line only beside `&&`, `||`, `!` or a parenthesis. So
 * text that is not a test, such as the case pattern `[[)`, hides no commands.
 * @returns {{end: number, closed: boolean}} The `]]`, or where the search ended.
 */
function findTestEnd(tokens, open) {
  let depth = 0;
  let needsOperand = true;
  let afterNewline = false;
  for (let index = open + 1; index < tokens.length; index += 1) {
    const token = tokens[index];
    const operator = token.type === 'operator' ? token.operator : null;
    if (operator === 'newline') {
      afterNewline ||= !needsOperand;
      continue;
    }
    if (operator === null) {
      const text = unquotedStaticWordText(token);
      if (text === ']]') return { end: index, closed: depth === 0 && index > open + 1 };
      if (afterNewline) return { end: index, closed: false };
      needsOperand = text === '!';
      continue;
    }
    if (!TEST_WORD_OPERATORS.has(operator)) return { end: index, closed: false };
    if (afterNewline && operator !== '&&' && operator !== '||' && operator !== ')') return { end: index, closed: false };
    afterNewline = false;
    needsOperand = operator === '&&' || operator === '||' || operator === '(';
    if (operator === '(') depth += 1;
    if (operator === ')') {
      depth -= 1;
      if (depth < 0) return { end: index, closed: false };
    }
  }
  return { end: tokens.length, closed: false };
}

/**
 * The `(( ... ))` commands, as the places of the first and the last parenthesis.
 * As in the shell, `((` without `))` at its end only opens two subshells.
 */
function findArithmeticEnds(tokens) {
  const closing = new Map();
  const open = [];
  for (const [index, token] of tokens.entries()) {
    if (token.operator === '(') open.push(index);
    if (token.operator === ')' && open.length > 0) closing.set(open.pop(), index);
  }
  const besideNext = (index) => tokens[index]?.end === tokens[index + 1]?.start;
  const ends = new Map();
  for (const [start, end] of closing) {
    const attached = tokens[start - 1]?.type === 'word' && besideNext(start - 1);
    if (!attached && closing.get(start + 1) === end - 1 && besideNext(start) && besideNext(end - 1)) ends.set(start, end);
  }
  return ends;
}

/**
 * Join `[[ ... ]]` and `(( ... ))` into single commands. The plain lexer
 * reads `[[` as a command word and `&&` or `||` inside the test as command
 * separators, which moves later operands into command position. Inside a test
 * every operator becomes a plain word, because test syntax has no shell
 * separators. A `[[` that opens no complete test stays an ordinary word.
 */
function markTestRegions(tokens) {
  const out = [];
  const arithmeticEnds = findArithmeticEnds(tokens);
  let atCommandPosition = true;
  // A search that failed also fails for every `[[` it passed.
  let noTestBefore = 0;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    const arithmeticEnd = arithmeticEnds.get(index);
    if (arithmeticEnd !== undefined) {
      for (const inner of tokens.slice(index, arithmeticEnd + 1)) {
        if (inner.operator !== 'newline') out.push({ ...(inner.type === 'word' ? inner : operatorAsWord(inner)), arithmetic: true });
      }
      index = arithmeticEnd;
      // "for ((...)) do" needs no semicolon. The words after it are a new command.
      if (tokens[index + 1]?.type === 'word') pushOperator(out, ';', tokens[index].end, tokens[index].end);
      atCommandPosition = tokens[index + 1]?.type === 'word';
      continue;
    }
    if (token.type === 'operator') {
      if (TEST_REGION_SEPARATORS.has(token.operator)) atCommandPosition = true;
      out.push(token);
      continue;
    }
    const text = unquotedStaticWordText(token);
    if (atCommandPosition && text === '[[' && index >= noTestBefore) {
      const { end, closed } = findTestEnd(tokens, index);
      if (closed) {
        for (const inner of tokens.slice(index, end + 1)) {
          if (inner.type === 'word') {
            inner.testRegion = true;
            out.push(inner);
          } else if (inner.operator !== 'newline') {
            out.push(operatorAsWord(inner));
          }
        }
        index = end;
        // zsh takes "if [[ ... ]] then". The words after a test are a new command.
        if (tokens[end + 1]?.type === 'word') pushOperator(out, ';', tokens[end].end, tokens[end].end);
        continue;
      }
      noTestBefore = end;
    }
    // After an assignment, [[ is no longer syntax.
    atCommandPosition = atCommandPosition && text !== null && RESERVED_COMMAND_PREFIXES.has(text);
    out.push(token);
  }
  return out;
}

/**
 * Operand roles inside one `[[ ... ]]` command, by word index. Everything from
 * a binary operator to the next `&&`, `||` or the end is the right side, also
 * after the parentheses and bars of a regex, and an unquoted expansion there
 * becomes a pattern, a regex or an arithmetic operand. The word after unary
 * `-v` or `-R` is read as a variable name, and array subscripts in it are
 * evaluated even quoted. `$[ ... ]` is arithmetic wherever it stands.
 */
function testCommandRoles(words) {
  const roles = new Map();
  let side = null;
  let inArithmetic = false;
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (word.testOperator === '&&' || word.testOperator === '||') {
      side = null;
      continue;
    }
    const literal = renderedWord(word);
    const opened = literal.lastIndexOf('$[');
    if (inArithmetic || opened !== -1) roles.set(index, 'arith-operand');
    if (opened !== -1) inArithmetic = !literal.includes(']', opened);
    else if (literal.includes(']')) inArithmetic = false;

    const text = staticWordText(word);
    if (text !== null && TEST_ARITHMETIC_OPERATORS.has(text)) {
      if (index > 0) roles.set(index - 1, 'arith-operand');
      side = 'arith-operand';
    } else if (text === '-v' || text === '-R') {
      if (index + 1 < words.length) roles.set(index + 1, 'v-operand');
    } else if (text !== null && side === null && TEST_BINARY_OPERATORS.has(text)) {
      side = 'rhs';
    } else if (side !== null && !roles.has(index)) {
      roles.set(index, side);
    }
  }
  return roles;
}

const NUMBER_PATTERN_RE = /^\^(?:\[(?:\d-\d|\d|\[:digit:\])+\]|\[[-+]{1,2}\]|\{[\d,]+\}|[-+*?()|\d])+\$$/;

/** True for a regex that only a number matches from its start to its end. */
function matchesNumber(words) {
  if (words.length === 0 || words.some((word) => word.hadQuote === true || word.hadEscape === true)) return false;
  const pattern = words.map(renderedWord).join('');
  if (!NUMBER_PATTERN_RE.test(pattern)) return false;
  // In ^[0-9]+|a$ each side has one of the two ends only.
  let depth = 0;
  for (const char of pattern) {
    if (char === '(') depth += 1;
    if (char === ')') depth -= 1;
    if (depth < 0 || (char === '|' && depth === 0)) return false;
  }
  return depth === 0;
}

/** True for $NAME and ${NAME}, not for a piece of the value or an element of an array. */
function isWholeValue(part) {
  return part.name !== undefined && part.end - part.start === part.name.length + (part.braced === true ? 3 : 1);
}

/**
 * The names that a `[[ ]]` with nothing around it but `if`, `elif` and `!`
 * finds to be a number, when it is true and when it is false.
 */
function numberTest(words) {
  const none = { whenTrue: [], whenFalse: [] };
  let index = 0;
  while (['if', 'elif', 'then', 'do', 'else', '{'].includes(unquotedStaticWordText(words[index]))) index += 1;
  const negated = unquotedStaticWordText(words[index]) === '!';
  if (negated) index += 1;
  if (words[index]?.testRegion !== true || unquotedStaticWordText(words[index]) !== '[[' || unquotedStaticWordText(words.at(-1)) !== ']]') return none;
  const terms = [[]];
  const joins = new Set();
  for (const word of words.slice(index + 1, -1)) {
    if (word.testOperator === '&&' || word.testOperator === '||') {
      joins.add(word.testOperator);
      terms.push([]);
    } else {
      terms.at(-1).push(word);
    }
  }
  if (joins.size > 1) return none;
  const found = { whenTrue: [], whenFalse: [] };
  for (const term of terms) {
    const inverted = unquotedStaticWordText(term[0]) === '!';
    const [subject, operator, ...pattern] = inverted ? term.slice(1) : term;
    const part = subject?.parts[0];
    if (subject?.parts.length !== 1 || !isWholeValue(part)) continue;
    if (staticWordText(operator) !== '=~' || !matchesNumber(pattern)) continue;
    // Each part of a && b holds when it is true, and no part of a || b when it is false.
    if (inverted ? !joins.has('&&') : !joins.has('||')) found[inverted === negated ? 'whenTrue' : 'whenFalse'].push(part.name);
  }
  return found;
}

const NAME_WRITERS = new Set(['declare', 'export', 'getopts', 'local', 'mapfile', 'read', 'readarray', 'readonly', 'trap', 'typeset', 'unset', 'wait']);
const CODE_WRITERS = new Set(['.', 'builtin', 'coproc', 'eval', 'source']);

/**
 * True when code that a command keeps for later can write a name that is not
 * in its text, as in `trap 'eval "$CODE"' DEBUG`.
 */
function hidesWrites(code, depth) {
  if (depth >= 4) return true;
  const diagnostics = [];
  const tokens = lexShell(code, 0, 0, diagnostics);
  const { unknown } = collectWrites(splitSimpleCommands(tokens), depth + 1);
  return diagnostics.length > 0 || unknown.count > 0 || unknown.later || unknown.installs;
}

/**
 * Where the commands of a script can write a name. `count` leaves out
 * `${NAME:=word}`, and `later` is set when a function or a trap writes it.
 * `unknown` stands for commands such as `read "$NAME"` that can write any name,
 * and `installs` is set when one of them can define a trap or a function.
 */
function collectWrites(commands, depth = 0) {
  const names = new Map();
  const unknown = { places: [], count: 0, later: false, installs: false };
  for (const [index, command] of commands.entries()) {
    let later = command.inFunctionBody;
    const note = (entry, counted) => {
      entry.places.push(index);
      entry.count += counted;
      entry.later ||= later;
    };
    const add = (name, counted = 1) => {
      if (!names.has(name)) names.set(name, { places: [], count: 0, later: false });
      note(names.get(name), counted);
    };
    const words = command.filter((item) => item.type === 'word').map((item) => item.word);
    for (const item of command) for (const part of item.word?.parts ?? []) if (part.assigns === true) add(part.name, 0);
    const { candidates, prefixEnd, assignmentOnly } = command.classification;
    // The body of this function is not known as one, or an alias changes what commands do.
    const operators = command.operatorsBehind.filter((operator) => operator !== 'newline');
    const defines = (!assignmentOnly && operators.length === 2 && operators[0] === '(' && operators[1] === ')') || unquotedStaticWordText(words[0]) === 'function';
    if ((defines && !command.inFunctionBody && commands[index + 1]?.inFunctionBody !== true) || candidates.some(({ commandName }) => commandName === 'alias' || commandName === 'enable')) {
      unknown.later = true;
    }
    if (/^(?:for|select)$/.test(unquotedStaticWordText(words[prefixEnd - 1]) ?? '')) {
      add(staticWordText(words[prefixEnd]) ?? '');
      add('REPLY');
      continue;
    }
    const first = assignmentOnly ? words.length : Math.min(words.length, ...candidates.map((candidate) => candidate.effectiveIndex));
    for (const word of words.slice(prefixEnd, first)) {
      const assignment = assignmentInfo(word);
      if (assignment !== null) add(assignment.name);
    }
    for (const { effectiveIndex, commandName } of candidates) {
      const operands = words.slice(effectiveIndex + 1);
      // "$DIR/tool" is a program of its own, and that changes no name here.
      if (commandName === null ? !renderedWord(words[effectiveIndex]).includes('/') : CODE_WRITERS.has(commandName)) {
        note(unknown, 1);
        // That code can set a trap or define a function as well. A file can come from the script itself.
        unknown.installs = true;
      }
      const element = /^([A-Za-z_]\w*)\[/.exec(renderedWord(words[effectiveIndex]));
      if (element !== null) add(element[1]);
      if (commandName === 'set' || commandName === 'shift') for (const name of POSITIONAL_NAMES) add(name);
      if (commandName === 'printf') {
        if (operands.length > 0 && operands[0].parts[0]?.kind !== 'literal') note(unknown, 1);
        if (!operands.some((word) => renderedWord(word).startsWith('-v'))) continue;
      } else if (!NAME_WRITERS.has(commandName)) {
        continue;
      }
      if (commandName === 'read') add('REPLY');
      later ||= commandName === 'trap';
      // Code for later: the command of a trap, or the one that mapfile -C calls.
      if (commandName === 'trap' || (/^(?:mapfile|readarray)$/.test(commandName) && operands.some((word) => /^-\w*C/.test(staticWordText(word) ?? '')))) {
        if (operands.some((word) => /[^\w-]/.test(staticWordText(word) ?? '') && hidesWrites(staticWordText(word).replace(/^-\w*C/, ''), depth))) {
          note(unknown, 1);
          unknown.later = true;
        }
      }
      for (const word of operands) {
        const assignment = assignmentInfo(word);
        const text = staticWordText(word) ?? '';
        // Braces can hold an option as well, as in -{n,g}.
        const isDynamic = assignment === null && ((text === '' && word.parts.length > 0) || (commandName !== 'trap' && /[{}]/.test(text)));
        // A name that is put together when it runs, or a second name for another one.
        if (isDynamic || /^[-+][A-Za-z]*n/.test(text)) {
          note(unknown, 1);
          // Each later write to the second name changes the first one.
          if (/^(?:declare|local|typeset)$/.test(commandName)) unknown.installs = true;
        }
        if (assignment !== null) add(assignment.name);
        if (assignment === null || commandName === 'trap') for (const [name] of text.replace(/^-v/, '').matchAll(/(?<![\w$]|\$\{)[A-Za-z_]\w*/g)) add(name);
      }
    }
  }
  // Under set -x, bash reads the text of PS4 again in front of each command, also what $(( )) in it runs.
  // BASH_ALIASES holds what a command name stands for.
  if (names.has('PS4') || names.has('BASH_ALIASES')) unknown.installs = true;
  return { names, unknown };
}

/** True when a name can be written from one command up to another, or at any time. */
function isWritten(entry, from, to) {
  if (entry === undefined) return false;
  if (entry.later) return true;
  let low = 0;
  let high = entry.places.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (entry.places[middle] < from) low = middle + 1;
    else high = middle;
  }
  return low < entry.places.length && entry.places[low] < to;
}

const BRANCH_WORDS = new Set(['then', 'do', 'else', 'elif']);
const BLOCK_ENDS = new Map([['fi', 'if'], ['done', 'loop'], ['esac', 'case'], ['}', '{']]);
const BLOCK_STARTS = new Map([['if', 'if'], ['while', 'loop'], ['until', 'loop'], ['for', 'loop'], ['select', 'loop'], ['case', 'case'], ['{', '{']]);

/**
 * The blocks of a script: a group, a subshell, or one condition or branch of
 * an `if`, a loop or a `case`. Each has its first command, the one behind its
 * last, and the statement it is a part of.
 * @returns {object[]|null} The block of each command, or null when they do not match.
 */
function commandBlocks(commands) {
  const blocks = [];
  const newBlock = (statement, start, word) => {
    const block = { statement, start, word, end: commands.length, place: statement?.parts.length ?? 0 };
    statement?.parts.push(block);
    return block;
  };
  const stack = [newBlock(null, 0, '')];
  const open = (kind, start, word) => stack.push(newBlock({ kind, opened: start, closed: -1, outer: stack.at(-1), parts: [] }, start, word));
  const next = (start, word) => {
    const block = stack.pop();
    block.end = start;
    stack.push(newBlock(block.statement, start, word));
  };
  const close = (kind, index, end) => {
    if (stack.at(-1).statement?.kind !== kind) return false;
    const block = stack.pop();
    block.end = end;
    block.statement.closed = index;
    return true;
  };
  for (const [index, command] of commands.entries()) {
    const words = command.filter((item) => item.type === 'word').slice(0, command.classification.prefixEnd);
    for (const { word } of words) {
      const text = unquotedStaticWordText(word);
      if (BRANCH_WORDS.has(text)) next(index, text);
      else if (BLOCK_STARTS.has(text)) open(BLOCK_STARTS.get(text), index, text);
      else if (BLOCK_ENDS.has(text) && !close(BLOCK_ENDS.get(text), index, index)) return null;
    }
    blocks.push(stack.at(-1));
    for (const [at, operator] of command.operatorsBehind.entries()) {
      if (operator === '(') open('(', index + 1, operator);
      else if (operator === ')' && close('(', index, index + 1)) continue;
      // The next arm of a case.
      else if (operator === ')' || operator === ';;' || (operator === '&' && command.operatorsBehind[at - 1] === ';')) next(index + 1, operator);
    }
  }
  return blocks;
}

/**
 * Where a digit test guards the commands behind it. Only forms count that let
 * nothing else through: the commands behind `test &&`, the branch of an `if`
 * that the test chooses, and what follows `test || exit` or an `if` whose other
 * branch ends in `exit`, up to the end of that block. `NAME=30` with a fixed
 * number does as well as `exit`.
 * @returns {Map<number, object[]>} By command, the names to add or to take away.
 */
function numberGuards(commands, writes) {
  const steps = new Map();
  const isPlain = (command) => command.every((item) => item.type === 'word');
  const wordsOf = (command) => command.filter((item) => item.type === 'word').map((item) => item.word);
  const tests = commands.map((command) => (isPlain(command) ? numberTest(wordsOf(command)) : { whenTrue: [], whenFalse: [] }));
  if (!tests.some((found) => found.whenTrue.length + found.whenFalse.length > 0)) return steps;
  const blocks = commandBlocks(commands);
  if (blocks === null) return steps;

  const addStep = (index, name, change) => {
    if (!steps.has(index)) steps.set(index, []);
    steps.get(index).push({ name, change });
  };
  // The commands since the test can write the name as well.
  const guard = (names, since, from, to) => {
    if (names.length === 0 || from >= to || writes.unknown.installs || isWritten(writes.unknown, since, to)) return;
    for (const name of new Set(names)) {
      if (isWritten(writes.names.get(name), since, to)) continue;
      addStep(from, name, 1);
      addStep(to, name, -1);
    }
  };
  const isJoin = (operator) => operator === '&&' || operator === '||';
  const behind = (index) => commands[index].operatorsBehind;
  const joinBehind = (index) => isJoin(behind(index)[0]) && behind(index).slice(1).every((operator) => operator === 'newline');
  // Nothing in front decides whether the command runs, or that decides on the group around it, and it is no body of a function.
  const startsList = (index) => {
    if (index === 0 || unquotedStaticWordText(wordsOf(commands[index])[0]) === '{') return true;
    const operators = behind(index - 1).filter((operator) => operator !== 'newline');
    const last = operators.at(-1);
    return !isJoin(last) && last !== '|' && !(last === ')' && operators.at(-2) === '(') &&
      !wordsOf(commands[index - 1]).some((word) => unquotedStaticWordText(word) === 'function');
  };
  // The last command of a list that runs in this shell, with >&2 behind it or without.
  const endOfList = (index) => {
    const isEnd = (at) => ['newline', ';', ';;', ')', undefined].includes(behind(at)[0]);
    if (isPlain(commands[index])) return isEnd(index) ? index : -1;
    const [last] = commands[index].slice(-1);
    const target = commands[index + 1];
    const toDescriptor = last.type === 'redirection-operator' && last.token.operator === '>' && isPlain(commands[index].slice(0, -1)) &&
      behind(index).length === 1 && behind(index)[0] === '&' && target?.length === 1 && /^\d$/.test(staticWordText(target[0].word) ?? '');
    return toDescriptor && isEnd(index + 1) ? index + 1 : -1;
  };
  const opens = (index) => commands[index].classification.frameOps.some((operation) => operation.op === 'open');
  const leaves = (index) => {
    if (!isPlain(commands[index])) return false;
    const words = wordsOf(commands[index]);
    while (['{', 'then', 'else'].includes(unquotedStaticWordText(words[0]))) words.shift();
    const name = staticWordText(words[0]);
    if (name !== 'exit' && (name !== 'return' || !commands[index].inFunctionBody)) return false;
    return words.length === 1 || (words.length === 2 && /^\d+$/.test(staticWordText(words[1]) ?? ''));
  };
  // True when a command is the last of its block and always runs, unless one before it leaves.
  const endsBlock = (block) => {
    const last = block.end - 1;
    return last >= block.start && blocks[last] === block && startsList(last) && endOfList(last) === last;
  };
  const blockLeaves = (block) => endsBlock(block) && leaves(block.end - 1);
  // The names out of `names` that this command gives a fixed number, and nothing since the test gave them another value.
  const reset = (names, since, index) => {
    const { classification } = commands[index];
    const word = wordsOf(commands[index])[classification.prefixEnd];
    if (!isPlain(commands[index]) || !classification.assignmentOnly || commands[index].length !== classification.prefixEnd + 1) return [];
    const [, name] = /^(\w+)=\d+$/.exec(staticWordText(word) ?? '') ?? [];
    return names.includes(name) && !isWritten(writes.names.get(name), since, index) && !isWritten(writes.unknown, since, index) ? [name] : [];
  };
  // The place behind an `exit` or a group that ends in one, or -1.
  const behindExit = (index) => {
    if (!opens(index)) return leaves(index) ? endOfList(index) + 1 || -1 : -1;
    const { statement } = blocks[index];
    if (statement?.kind !== '{' || statement.opened !== index || statement.closed === -1 || !blockLeaves(blocks[index])) return -1;
    if (wordsOf(commands[statement.closed]).length !== 1) return -1;
    return endOfList(statement.closed) + 1 || -1;
  };

  // A block at the end of a list starts a list of its own.
  for (let first = 0, last; first < commands.length; first = last > first && opens(last) ? last : last + 1) {
    last = first;
    while (last + 1 < commands.length && joinBehind(last) && (last === first || !opens(last))) last += 1;
    if (!startsList(first)) continue;
    const joins = commands.slice(first, last).map((command) => command.operatorsBehind[0]);
    // How many commands from the first one are joined in the same way.
    const same = joins.findIndex((operator) => operator !== joins[0]);
    const lastAlike = first + (same === -1 ? joins.length : same);
    const group = blocks[lastAlike].statement;
    const behindAlike = group?.kind === '{' && group.opened === lastAlike && group.closed !== -1 ? group.closed : lastAlike + 1;
    for (let index = first; index < lastAlike; index += 1) {
      guard(joins[0] === '&&' ? tests[index].whenTrue : tests[index].whenFalse, index + 1, index + 1, behindAlike);
    }
    const whole = (from, to, value) => {
      const operators = new Set(joins.slice(from - first, to - first));
      if (operators.has(value ? '||' : '&&')) return [];
      return tests.slice(from, to + 1).flatMap((found) => (value ? found.whenTrue : found.whenFalse));
    };
    if (last > first) {
      const names = whole(first, last - 1, joins.at(-1) === '||');
      const after = names.length > 0 ? behindExit(last) : -1;
      // `exit` ends a block, so the first command says which one the list is in.
      if (after !== -1) guard(names, first, after, blocks[first].end);
      else if (endOfList(last) === last) guard(reset(names, first, last), last + 1, last + 1, blocks[first].end);
    }
    const condition = blocks[first];
    const { statement } = condition;
    if (statement?.kind !== 'if' || condition.start !== first || condition.end !== last + 1 || endOfList(last) !== last) continue;
    const chosen = statement.parts[condition.place + 1];
    const other = statement.parts[condition.place + 2];
    if (chosen?.word !== 'then' || statement.closed === -1) continue;
    const whenTrue = whole(first, last, true);
    const whenFalse = whole(first, last, false);
    guard(whenTrue, first, chosen.start, chosen.end);
    guard(whenFalse, first, chosen.end, statement.closed);
    if (condition.place !== 0 || !isPlain(commands[statement.closed]) || endOfList(statement.closed) === -1 || !startsList(statement.opened)) continue;
    const from = statement.closed + 1;
    if (whenFalse.length > 0 && blockLeaves(chosen)) guard(whenFalse, first, from, statement.outer.end);
    else if (whenFalse.length > 0 && endsBlock(chosen)) guard(reset(whenFalse, first, chosen.end - 1), chosen.end, from, statement.outer.end);
    if (whenTrue.length > 0 && other?.word === 'else' && blockLeaves(other)) guard(whenTrue, first, from, statement.outer.end);
  }
  return steps;
}

/** True when a word only holds fixed text and values that were found to be numbers. */
function isNumberWord(word, state) {
  return word.parts.every((part) => {
    if (part.name === undefined) return part.kind === 'literal';
    const provenance = state.get(part.name);
    return part.assigns !== true && (provenance === undefined || (provenance.number === true && isWholeValue(part)));
  });
}

const LOOPS = new Set(['for', 'select', 'until', 'while']);

function splitSimpleCommands(tokens) {
  const commands = [];
  let current = [];
  let pendingRedirection = null;
  let conditional = false;
  let pipeline = false;
  let continuationOperator = null;
  let frameOverflow = false;
  const frames = [];
  let loops = 0;
  const functionBodyWords = collectFunctionBodyWords(tokens);
  const operators = [];
  // The first token of this pipeline, and the | in front of this command.
  let pipelineStart = 0;
  let lastPipe = -1;

  function innermostGroup() {
    for (let index = frames.length - 1; index >= 0; index -= 1) {
      if (frames[index].type === 'G') return frames[index];
    }
    return null;
  }

  function uncertainFramePresent() {
    return frameOverflow || frames.some((frame) => (
      frame.type === 'S' || frame.type === 'C' || (frame.type === 'G' && frame.inherited === true)
    ));
  }

  function pushFrame(frame) {
    if (frames.length >= MAX_FRAME_STACK) {
      frameOverflow = true;
      return;
    }
    if (LOOPS.has(frame.kind)) loops += 1;
    frame.parent = frames[frames.length - 1] ?? null;
    frames.push(frame);
  }

  function closeFrame(kind) {
    const top = frames[frames.length - 1];
    if (kind === 'group') {
      if (top?.type !== 'G') return null;
      frames.pop();
      return top;
    }
    const matching = kind === 'fi' ? ['if'] : kind === 'esac' ? ['case'] : ['while', 'until', 'for', 'select'];
    if (top?.type !== 'C' || !matching.includes(top.kind)) return null;
    frames.pop();
    if (LOOPS.has(top.kind)) loops -= 1;
    return top;
  }

  function finish(options = {}) {
    if (current.some((item) => item.type !== 'redirection-operator')) {
      const words = current.filter((item) => item.type === 'word').map((item) => item.word);
      const classification = classifyCommand(words);
      const inFunctionBody = current.some((item) => item.word !== undefined && functionBodyWords.has(item.word));
      const uncertainContext =
        uncertainFramePresent() ||
        inFunctionBody ||
        conditional ||
        pipeline ||
        options.pipeline === true ||
        options.async === true;
      const opensControl = classification.frameOps.some((operation) => operation.op === 'open' && operation.kind !== 'group');
      current.classification = classification;
      current.executionCertain = !uncertainContext && !opensControl;
      current.groupFrame = innermostGroup();
      current.appliesGroupBuffers = [];
      current.pipesToNext = options.pipeline === true;
      current.inFunctionBody = inFunctionBody;
      current.inLoop = loops > 0 || classification.frameOps.some((operation) => LOOPS.has(operation.kind));
      current.pipedFrom = pipeline ? { start: pipelineStart, end: lastPipe } : null;
      current.readsFrom = options.readsFrom ?? -1;
      current.frame = frames[frames.length - 1] ?? null;
      // Its changes to names are lost: a part of a pipeline, or behind it an &.
      const opens = classification.frameOps.some((operation) => operation.op === 'open');
      current.ownShell = (pipeline && !opens) || options.pipeline === true || options.ownShell === true;
      current.operatorsBehind = [];
      commands.push(current);
      const start = pipelineStart;

      const openedGroups = [];
      for (const operation of classification.frameOps) {
        if (operation.op === 'open') {
          if (operation.kind === 'group') {
            const frame = { type: 'G', inherited: uncertainContext || opensControl, clears: new Set(), apply: false, parentGroup: innermostGroup(), pipelineStart: start, ownShell: pipeline };
            pushFrame(frame);
            openedGroups.push(frame);
          } else {
            pushFrame({ type: 'C', kind: operation.kind, pipelineStart: start, ownShell: pipeline });
          }
          continue;
        }
        const closed = closeFrame(operation.kind);
        if (closed !== null) {
          pipelineStart = closed.pipelineStart;
          closed.closedAt = commands.length;
          closed.ownShell ||= current.ownShell;
        }
        if (closed !== null && closed.type === 'G') {
          closed.apply = frameOverflow !== true && !(options.pipeline === true || options.async === true);
          current.appliesGroupBuffers.push(closed);
        }
      }
      let openGroup;
      for (let index = openedGroups.length - 1; index >= 0; index -= 1) {
        if (frames.includes(openedGroups[index])) {
          openGroup = openedGroups[index];
          break;
        }
      }
      if (openGroup !== undefined) current.groupFrame = openGroup;
      if (opens) current.frame = frames[frames.length - 1] ?? null;
      if (frameOverflow) current.executionCertain = false;
    }
    current = [];
    pendingRedirection = null;
  }

  /** The next command is the first of a pipeline. */
  function endPipeline(index) {
    conditional = false;
    pipeline = false;
    continuationOperator = null;
    pipelineStart = index + 1;
  }

  for (const [index, token] of tokens.entries()) {
    if (token.type === 'word') {
      continuationOperator = null;
      if (pendingRedirection !== null) {
        current.push({ type: 'redirection-target', operator: pendingRedirection, word: token });
        pendingRedirection = null;
      } else {
        current.push({ type: 'word', word: token });
      }
      continue;
    }
    if (REDIRECTION_OPERATORS.has(token.operator)) {
      current.push({ type: 'redirection-operator', token });
      pendingRedirection = token.operator;
      continue;
    }
    if (token.operator !== undefined) operators.push({ operator: token.operator, commands: commands.length + (current.length > 0 ? 1 : 0) });
    if (token.operator === '|') {
      finish({ pipeline: true });
      pipeline = true;
      lastPipe = index;
      continuationOperator = '|';
      continue;
    }
    if (token.operator === '&&' || token.operator === '||') {
      finish();
      endPipeline(index);
      conditional = true;
      continuationOperator = token.operator;
      continue;
    }
    if (token.operator === 'newline' && continuationOperator !== null) {
      continue;
    }
    const before = tokens[index - 1];
    const joined = before?.type === 'operator' && before.end === token.start ? before.operator : null;
    if (token.operator === '(') {
      finish({ readsFrom: joined === '<' && pendingRedirection === '<' ? index : -1 });
      pushFrame({ type: 'S', pipelineStart, ownShell: true });
      endPipeline(index);
      continue;
    }
    if (token.operator === ')') {
      finish();
      endPipeline(index);
      if (frames[frames.length - 1]?.type === 'S') {
        const closed = frames.pop();
        closed.closedAt = commands.length;
        pipelineStart = closed.pipelineStart;
      }
      continue;
    }
    if (token.operator === '&') {
      if (joined === '|') continue;
      const after = tokens[index + 1];
      finish({ async: true, ownShell: joined !== '>' && !(after?.operator === '>' && after.start === token.end) });
      const start = pipelineStart;
      endPipeline(index);
      // The & in 2>&1 ends no pipeline.
      if (joined === '>') pipelineStart = start;
      continue;
    }
    if (SEPARATOR_OPERATORS.has(token.operator)) {
      finish();
      endPipeline(index);
    }
  }
  finish();
  for (const { operator, commands: before } of operators) commands[Math.min(before, commands.length) - 1]?.operatorsBehind.push(operator);
  return commands;
}

/**
 * Tainted names by the value they came from. A nested script starts from what
 * is visible around it and keeps its changes to itself. Nothing is copied, so
 * many names and many commands in one script do not multiply.
 */
class TaintState {
  constructor(outer = null) {
    this.outer = outer;
    this.own = new Map();
    this.forgetsNumbers = false;
  }

  get(name) {
    if (this.own.has(name)) return this.own.get(name);
    const provenance = this.outer?.get(name);
    return this.forgetsNumbers && provenance?.number === true ? { ...provenance, number: false } : provenance;
  }

  set(name, provenance) {
    this.own.set(name, provenance);
  }

  delete(name) {
    if (this.outer === null) this.own.delete(name);
    else this.own.set(name, undefined);
  }
}

/** The state as it was before the current command, while that command changes it. */
class PreCommandState {
  constructor(state) {
    this.state = state;
    this.previous = new Map();
  }

  /** Call before the command changes a name. */
  keep(name) {
    if (!this.previous.has(name)) this.previous.set(name, this.state.get(name));
  }

  get(name) {
    return this.previous.has(name) ? this.previous.get(name) : this.state.get(name);
  }
}

/** Names that are tainted now or were before the current command. */
function stateWithLiveAssignments(preCommandState, state) {
  return { get: (name) => state.get(name) ?? preCommandState.get(name) };
}

/** Text that was found to be a number or that a command quoted for the shell is weaker than the text as it is. */
function useRank(use) {
  if (use === null) return 0;
  if (use.level !== 'full') return 1;
  return use.shellQuoted === true || use.provenance.number === true ? 2 : 3;
}

/** A use of the attacker's own text wins over a use of a plain lookup result. */
function strongerUse(left, right) {
  return useRank(right) > useRank(left) ? right : left;
}

const QUIET_COMMANDS = new Set(['[', '[[', '((', 'test', ':', 'true', 'false', 'exit', 'return']);
const DIGEST_COMMANDS = new Set(['cksum', 'md5sum', 'sha1sum', 'sha256sum', 'sha512sum', 'shasum', 'wc']);
const ARGUMENT_COPIES = new Set(['echo', 'printf']);
const INPUT_COPIES = new Set(['awk', 'cat', 'cut', 'grep', 'head', 'sed', 'sort', 'tac', 'tail', 'tr', 'uniq']);
const GH_LOOKUPS = new Set(['api', 'cache', 'issue', 'label', 'pr', 'release', 'repo', 'run', 'search', 'workflow']);
// GitHub fills these fields with a number, a hash, a date or a word of its own.
const PLAIN_JSON_FIELDS = new Set([
  'additions', 'attempt', 'baseRefOid', 'changedFiles', 'changed_files', 'conclusion', 'count', 'createdAt', 'created_at',
  'databaseId', 'deletions', 'draft', 'fork', 'headRefOid', 'headSha', 'head_sha', 'id', 'isDraft', 'isFork', 'mergeStateStatus',
  'merge_commit_sha', 'mergeable', 'merged', 'mergedAt', 'merged_at', 'node_id', 'number', 'oid', 'private', 'run_attempt',
  'run_id', 'run_number', 'sha', 'size', 'state', 'status', 'total_count', 'updatedAt', 'updated_at',
]);
const PLAIN_JQ_WORDS = new Set([
  'all', 'and', 'any', 'contains', 'empty', 'endswith', 'false', 'first', 'last', 'length', 'map', 'max_by', 'min_by', 'not',
  'null', 'or', 'reverse', 'select', 'sort_by', 'startswith', 'test', 'true', 'unique',
]);
const PLAIN_JQ_RESULT_RE = /^(?:length|\.(?:[A-Za-z_]\w*|\[[0-9-]*\])(?:\.?\[[0-9-]*\]|\.[A-Za-z_]\w*)*)(?:\s*\/\/\s*(?:empty|null|false|true|[0-9]+|""))?$/;
const MAX_JQ_FILTER_LENGTH = 1000;

/**
 * True for a jq filter that can only print a plain field of a GitHub answer or
 * a length. A filter that builds, assigns or decodes anything can put free
 * text under such a name, so every word in it has to be a known one.
 */
function isPlainJqFilter(filter) {
  if (filter === null || filter.length > MAX_JQ_FILTER_LENGTH || /[#{]|\\\(|[^=!<>]=[^=]/.test(filter)) return false;
  const code = filter.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  for (const [word] of code.matchAll(/[.$]?[A-Za-z_]\w*/g)) {
    if (/^[A-Za-z_]/.test(word) && !PLAIN_JQ_WORDS.has(word)) return false;
  }
  const result = code.slice(code.lastIndexOf('|') + 1).trim();
  if (!PLAIN_JQ_RESULT_RE.test(result)) return false;
  const path = result.split('//', 1)[0].trim();
  return path === 'length' || PLAIN_JSON_FIELDS.has(/([A-Za-z_]\w*)[^A-Za-z_]*$/.exec(path)?.[1]);
}

/** `startsTainted` tells whether attacker text comes first in an argument. */
function isPlainGhLookup(args, startsTainted) {
  if (!GH_LOOKUPS.has(args[0])) return false;
  // A whole address or host name would let the attacker's own server answer.
  const isValue = (index) => /^(?:-[fFH]|--(?:field|raw-field|header))$/.test(args[index - 1] ?? '');
  if (args.some((text) => text?.startsWith('--hostname'))) return false;
  if (args[0] === 'api' && args.some((text, index) => startsTainted(index) && !isValue(index))) return false;
  const filters = [];
  for (let index = 1; index < args.length; index += 1) {
    const text = args[index];
    if (text === null) continue;
    if (/^(?:-i|-t|--include|--template|--verbose)(?:=|$)/.test(text)) return false;
    if (text === '-q' || text === '--jq') filters.push(args[index + 1] ?? null);
    else if (text.startsWith('--jq=')) filters.push(text.slice('--jq='.length));
    else if (text.startsWith('-q')) return false;
  }
  return filters.length === 1 && isPlainJqFilter(filters[0]);
}

/** True for a jq command that prints lengths, so numbers and nothing else. */
function isJqCount(args) {
  let filter = null;
  for (let index = 0; index < args.length; index += 1) {
    const text = args[index];
    if (text === '--arg' || text === '--argjson') {
      // The value is data for the filter. The name has to be fixed.
      if ((args[index + 1] ?? null) === null || index + 2 >= args.length) return false;
      index += 2;
    } else if (text === null) {
      return false;
    } else if (text.startsWith('-')) {
      if (!/^(?:-[Mcenrs]+|--(?:compact-output|exit-status|monochrome-output|null-input|raw-output|slurp))$/.test(text)) return false;
    } else {
      filter ??= text;
    }
  }
  return filter !== null && /(?:^|\|)\s*length\s*$/.test(filter) && isPlainJqFilter(filter);
}

function isPlainGitLookup(args) {
  const [command, ...options] = args[0] === '-C' ? args.slice(2) : args;
  if (command === 'merge-base') return true;
  if (command === 'rev-list') return options.includes('--count');
  // Without --verify, git prints an argument it does not know as it is.
  return command === 'rev-parse' && options.includes('--verify') && !options.some((text) => /^--(?:abbrev-ref|symbolic|sq)/.test(text ?? ''));
}

/** Only the time text comes from the attacker, and a fixed format prints it. */
function isPlainDate(args) {
  return args.some((text) => text?.startsWith('+')) &&
    args.every((text, index) => text !== null || args[index - 1] === '-d' || args[index - 1] === '--date');
}

/** True when a tainted name or a substitution stands before all fixed text of a word. */
function startsWithTaint(word, state) {
  const first = word.parts.findIndex((part) => part.kind === 'literal');
  return word.parts.slice(0, first === -1 ? undefined : first).some((part) => part.kind !== 'var' || state.get(part.name) !== undefined);
}

/** What printf makes of its arguments, by the conversions in a fixed format. */
function printfOutputKind([first, second]) {
  const format = first === '--' ? second : first;
  if (typeof format !== 'string' || first.startsWith('-v')) return 'arguments';
  const conversions = format.replaceAll('%%', '').match(/%[-+ 0-9.#]*./gs) ?? [];
  if (conversions.every((text) => /[diouxX]$/.test(text))) return 'plain';
  // Quotes in the format would end the ones that %q writes.
  return conversions.every((text) => /[diouxXq]$/.test(text)) && !/["'`]/.test(format) ? 'quoted' : 'arguments';
}

/**
 * What a command does with attacker text it gets: `plain` prints a number, a
 * hash or a fixed word instead of it, `arguments` and `input` copy it from
 * there, `quoted` prints it quoted for a shell. Any other command can print the
 * text, so it counts as `other`.
 */
function commandOutputKind(command, words, context, uses, state) {
  const { candidates, identityCertain } = command.classification;
  if (candidates.length !== 1 || identityCertain !== true) return 'other';
  const { commandName, baseName, effectiveIndex } = candidates[0];
  if (commandName === null || context.functionNames?.has(commandName)) return 'other';
  // GH_HOST="$NAME" gh ... changes who answers.
  if (words.slice(0, effectiveIndex).some((word) => uses.has(word))) return 'other';
  const args = words.slice(effectiveIndex + 1).map(staticWordText);
  // ${NAME:=word} stores the text for a later command.
  if (words.some((word) => word.parts.some((part) => part.assigns === true))) return 'other';
  if (QUIET_COMMANDS.has(baseName)) return 'plain';
  if (baseName === 'printf') return printfOutputKind(args);
  if (ARGUMENT_COPIES.has(baseName)) return 'arguments';
  if (DIGEST_COMMANDS.has(baseName)) return args.includes(null) ? 'other' : 'plain';
  if (baseName === 'grep' && !args.includes(null) && /^(?:--count|-[EFGPhisvwx]*c[EFGPhisvwx]*)$/.test(args[0] ?? '')) return 'plain';
  if (INPUT_COPIES.has(baseName)) return 'input';
  if (baseName === 'jq' && args.some((text) => text !== null && /@sh\b/.test(text))) return 'quoted';
  const plain =
    (baseName === 'gh' && isPlainGhLookup(args, (index) => startsWithTaint(words[effectiveIndex + 1 + index], state))) ||
    (baseName === 'git' && isPlainGitLookup(args)) ||
    (baseName === 'jq' && isJqCount(args)) ||
    (baseName === 'date' && isPlainDate(args));
  return plain ? 'plain' : 'other';
}

/** True when error text, which can repeat an argument, joins the output. */
function mergesErrorOutput(tokens) {
  return tokens.some((token, index) => {
    const next = tokens[index + 1];
    if (token.type !== 'operator' || next?.type !== 'operator' || next.operator !== '&' || next.start !== token.end) return false;
    return token.operator === '|' || (token.operator === '>' && staticWordText(tokens[index + 2]) !== '2');
  });
}

/** The strongest tainted use in some word parts, with the level it leaves in a copy. */
function strongestUse(parts, state, context, depth) {
  let found = null;
  let incomplete = false;
  for (const part of parts) {
    if (!chargeAnalysisWork(context, 1)) return { found, incomplete: true };
    if (part.name !== undefined) {
      const provenance = state.get(part.name);
      if (provenance !== undefined) found = strongerUse(found, { part, provenance, level: provenance.weak === true ? 'weak' : 'full' });
    } else if (part.kind === 'substitution' && depth < 8) {
      // A name in arithmetic is reported there. What a command prints into it is not.
      const nested = part.arithmetic === true
        ? strongestUse(part.tokens.flatMap((token) => token.parts ?? []).filter((inner) => inner.kind === 'substitution'), state, context, depth + 1)
        : outputTaint(part, state, context, depth + 1);
      found = strongerUse(found, nested.found);
      incomplete ||= nested.incomplete;
    }
    if (useRank(found) === 3) break;
  }
  return { found, incomplete };
}

/** The attacker text of a here-document that a substitution prints, or null. */
function printedHeredocUse(part, state, context) {
  const use = heredocUse(part.tokens, state, context, 0);
  if (use === null) return null;
  const { found, incomplete } = outputTaint(part, state, context, 0);
  return incomplete || found?.level === 'full' ? use : null;
}

/** The attacker text in the here-documents of a substitution, or null. */
function heredocUse(tokens, state, context, depth) {
  if (context.heredocs.length === 0 || depth >= 8) return null;
  for (const token of tokens) {
    if (!chargeAnalysisWork(context, 1)) return null;
    const heredoc = token.type === 'operator' ? context.heredocsByOperator.get(token.start) : undefined;
    if (heredoc !== undefined && !heredoc.shellFed) {
      const { found } = strongestUse(heredoc.parts, state, context, depth);
      if (found !== null) return found;
    }
    for (const part of token.parts ?? []) {
      const nested = part.kind === 'substitution' ? heredocUse(part.tokens, state, context, depth + 1) : null;
      if (nested !== null) return nested;
    }
  }
  return null;
}

// The shell keeps text of an earlier command in these, such as its last argument in $_.
const EARLIER_TEXT_NAMES = new Set(['_', 'BASH_ARGV', 'BASH_COMMAND', 'BASH_REMATCH', 'MATCH', 'match']);
const PLAIN_LIST_OPERATORS = new Set(['newline', ';', '&&', '||', '|', '<', '>', '>>', '>|', '<>']);

/**
 * The commands of a substitution when it is a plain list of pipelines, or null.
 * A group, a loop, a function, a background command or text that was not read
 * to its end can move input around in ways that are not followed here.
 */
function plainCommands(tokens, context) {
  for (const [index, token] of tokens.entries()) {
    if (token.type === 'word') {
      if (token.parts.some((part) => part.kind === 'var' && EARLIER_TEXT_NAMES.has(part.name))) return null;
      continue;
    }
    const beside = (at) => tokens[at]?.type === 'operator' && (at < index ? tokens[at].end === token.start : tokens[at].start === token.end) ? tokens[at].operator : null;
    // In 2>&1, the word is a file descriptor and ends the command.
    if (token.operator === '&' && beside(index - 1) === '>' && tokens[index + 1]?.type === 'word' && tokens[index + 2]?.type !== 'word') continue;
    if (token.operator === '<<' && beside(index + 1) === '<') continue;
    if (context.heredocsByOperator.get(token.start)?.shellFed === false) continue;
    if (!PLAIN_LIST_OPERATORS.has(token.operator)) return null;
  }
  const commands = splitSimpleCommands(tokens);
  return commands.every((command) => command.classification.frameOps.length === 0) ? commands : null;
}

/** A tainted name given to a command without its $, as in `printenv NAME`. */
function namedUse(command, words, state) {
  const [candidate] = command.classification.candidates;
  if (candidate === undefined || QUIET_COMMANDS.has(candidate.baseName) || ARGUMENT_COPIES.has(candidate.baseName)) return null;
  for (const word of words.slice(candidate.effectiveIndex + 1)) {
    const name = staticWordText(word);
    const provenance = name === null ? undefined : state.get(name);
    if (provenance !== undefined) return { part: { name, start: word.start, end: word.end }, provenance, level: 'full' };
  }
  return null;
}

/**
 * True when a substitution is made of `if` and `case` with plain tests, and
 * every branch prints fixed words. Then the text only chose between them.
 */
function printsFixedWords(tokens, context) {
  let inPattern = false;
  let words = [];
  const isFixed = (word) => {
    const text = staticWordText(word);
    return text !== null && !/[$`]/.test(text);
  };
  for (const token of [...tokens, { type: 'operator', operator: 'newline' }]) {
    if (token.type === 'word') {
      if (inPattern && words.length === 0 && unquotedStaticWordText(token) === 'esac') inPattern = false;
      words.push(token);
      if (words.length === 3 && unquotedStaticWordText(words[0]) === 'case' && unquotedStaticWordText(token) === 'in') {
        inPattern = true;
        words = [];
      }
      continue;
    }
    const { operator } = token;
    if (inPattern) {
      if (operator === ')') inPattern = false;
      else if (operator !== '|' && operator !== 'newline') return false;
      if (operator !== 'newline') words = [];
      continue;
    }
    if (!['newline', ';', ';;', '&&', '||'].includes(operator)) return false;
    while (words.length > 0 && ['if', 'then', 'elif', 'else', '!', 'fi', 'esac'].includes(unquotedStaticWordText(words[0]))) words.shift();
    if (words.length > 0) {
      const name = staticWordText(words[0]);
      if (name === null || context.functionNames?.has(name)) return false;
      if (!QUIET_COMMANDS.has(name) && !(ARGUMENT_COPIES.has(name) && words.every(isFixed))) return false;
    }
    words = [];
    inPattern = operator === ';;';
  }
  return true;
}

/**
 * How attacker text reaches the output of one command substitution. It counts
 * as the attacker's own text unless the whole substitution was understood and
 * every command that gets the text prints something of its own.
 */
function outputTaint({ tokens, unread }, state, context, depth) {
  const uses = new Map();
  let strongest = null;
  let incomplete = false;
  for (const token of tokens) {
    const parts = token.type === 'word' ? token.parts : context.heredocsByOperator.get(token.start)?.parts;
    if (parts === undefined) continue;
    const use = strongestUse(parts, state, context, depth);
    incomplete ||= use.incomplete;
    if (use.found === null) continue;
    uses.set(token, use.found);
    strongest = strongerUse(strongest, use.found);
  }
  if (strongest === null) return { found: null, incomplete };
  const commands = unread === true ? null : plainCommands(tokens, context);
  if (commands === null) {
    const fixed = unread !== true && printsFixedWords(tokens, context);
    return { found: { ...strongest, level: fixed ? 'weak' : 'full', derived: true }, incomplete };
  }

  let found = null;
  let piped = null;
  const mixed = mergesErrorOutput(tokens);
  for (const command of commands) {
    let fromArguments = null;
    let fromInput = null;
    for (const [index, item] of command.entries()) {
      const use = uses.get(item.word ?? item.token) ?? null;
      if (use === null) continue;
      const hereString = item.type === 'redirection-operator' || item.type === 'redirection-target' && item.operator === '<' && command[index - 2]?.token?.operator === '<<';
      if (hereString) fromInput = strongerUse(fromInput, use);
      else fromArguments = strongerUse(fromArguments, item.type === 'word' ? use : { ...use, level: 'full' });
    }
    fromInput = strongerUse(fromInput, piped);
    piped = null;
    const words = command.filter((item) => item.type === 'word').map((item) => item.word);
    fromArguments = strongerUse(fromArguments, namedUse(command, words, state));
    const any = strongerUse(fromArguments, fromInput);
    if (any === null) continue;
    const kind = commandOutputKind(command, words, context, uses, state);
    let output = { ...any, level: 'full', shellQuoted: kind === 'quoted', derived: true };
    if (kind === 'plain' && !mixed) output = { ...any, level: 'weak' };
    else if (kind === 'arguments') output = fromArguments;
    else if (kind === 'input' && fromArguments === null) output = { ...fromInput, derived: fromInput.derived === true || command.classification.candidates[0].baseName !== 'cat' };
    if (command.pipesToNext === true) piped = output;
    else found = strongerUse(found, output);
  }
  return { found: strongerUse(found, piped), incomplete };
}

/**
 * How the value of one assignment is tainted: `full` when it can hold the
 * attacker's text, `weak` when that text only chose which number, hash or
 * state was looked up. Weak copies are fine as data, while command words,
 * eval, shell -c, redirections and shell-fed heredocs stay reported.
 */
function assignmentTaint(word, state, context) {
  const { found, incomplete } = strongestUse(word.parts, state, context, 0);
  return { use: found, level: found !== null && incomplete ? 'full' : found?.level ?? null, incomplete };
}

/**
 * What is known about a name after it got a copy of tainted text from a word.
 * `derived` says that a program made the value from that text.
 */
function copyProvenance(name, word, { provenance, derived }, weak) {
  return {
    sourceEnv: provenance.sourceEnv,
    original: false,
    copyName: name,
    copyStart: word.start,
    copyEnd: word.end,
    weak,
    derived: derived === true || provenance.derived === true,
  };
}

function propagateAssignment(word, state, scanState, canClear, mustRun, context, clearName, keep, noteTaintAddition = null) {
  const assignment = assignmentInfo(word);
  if (assignment === null) return false;
  const scan = assignmentTaint(word, scanState, context);
  if (scan.use === null) {
    const hasSubstitution = word.parts.some((part) => part.kind === 'substitution');
    if (canClear && scan.incomplete !== true && !hasSubstitution && !assignment.appends) clearName(assignment.name);
    return true;
  }
  const weak = scan.level === 'weak';
  const current = state.get(assignment.name);
  // The attacker's text stays in the name when this assignment may not run or only adds to it.
  if (weak && (!mustRun || assignment.appends) && current !== undefined && current.weak !== true) return true;
  keep(assignment.name);
  const copy = copyProvenance(assignment.name, word, scan.use, weak);
  if ((!mustRun || assignment.appends) && current !== undefined) copy.derived &&= current.derived === true;
  state.set(assignment.name, copy);
  if (noteTaintAddition !== null) noteTaintAddition(assignment.name);
  return true;
}

function addEvent(events, part, provenance, kind, consumer = null) {
  events.push({
    sourceEnv: provenance.sourceEnv,
    variableName: part.name,
    kind,
    start: part.start,
    end: part.end,
    copied: provenance.original !== true,
    copyName: provenance.copyName ?? null,
    copyStart: provenance.copyStart ?? null,
    copyEnd: provenance.copyEnd ?? null,
    consumer,
  });
}

function commandBaseName(value) {
  return value === null ? '' : value.replace(/\\/g, '/').split('/').pop().toLowerCase();
}

function unquotedStaticWordText(word) {
  if (word === undefined || word === null || word.hadQuote === true || word.hadEscape === true) return null;
  return staticWordText(word);
}

function ambiguousOptionContinuations(index) {
  return [
    { index: index + 1, certain: false },
    { index: index + 2, certain: false },
  ];
}

function envOperandContinuations(words, index) {
  let cursor = index + 1;
  let optionsDone = false;
  while (cursor < words.length) {
    const word = words[cursor];
    if (assignmentInfo(word) !== null) {
      cursor += 1;
      continue;
    }
    const text = staticWordText(word);
    if (text === null) return [{ index: cursor, certain: true }];
    if (!optionsDone && text === '--') {
      optionsDone = true;
      cursor += 1;
      continue;
    }
    if (optionsDone) return [{ index: cursor, certain: true }];
    if (text === '-i' || text === '-0' || text === '--ignore-environment' || text === '--null') {
      cursor += 1;
      continue;
    }
    if (text === '-u' || text === '-C' || text === '-S' || text === '--unset' || text === '--chdir' || text === '--split-string') {
      cursor += 2;
      continue;
    }
    if (text.startsWith('--unset=') || text.startsWith('--chdir=')) {
      cursor += 1;
      continue;
    }
    if (text.startsWith('-')) return ambiguousOptionContinuations(cursor);
    return [{ index: cursor, certain: true }];
  }
  return [{ index: cursor, certain: true }];
}

function niceOperandContinuations(words, index) {
  const cursor = index + 1;
  const text = words[cursor] === undefined ? null : staticWordText(words[cursor]);
  if (text === '-n' || text === '--adjustment') return [{ index: cursor + 2, certain: true }];
  if (text !== null && (text.startsWith('-n') || text.startsWith('--adjustment='))) return [{ index: cursor + 1, certain: true }];
  if (text !== null && text.startsWith('-')) return ambiguousOptionContinuations(cursor);
  return [{ index: cursor, certain: true }];
}

function sudoOperandContinuations(words, index) {
  let cursor = index + 1;
  while (cursor < words.length) {
    const text = staticWordText(words[cursor]);
    if (text === null) return [{ index: cursor, certain: true }];
    if (text === '--') return [{ index: cursor + 1, certain: true }];
    if (!text.startsWith('-')) return [{ index: cursor, certain: true }];
    if (['-u', '-g', '-h', '-p', '-C', '-T', '-R', '-U'].includes(text)) {
      cursor += 2;
      continue;
    }
    return ambiguousOptionContinuations(cursor);
  }
  return [{ index: cursor, certain: true }];
}

function commandOperandContinuations(words, index) {
  let cursor = index + 1;
  while (cursor < words.length) {
    const text = staticWordText(words[cursor]);
    if (text === '-p' || text === '--') {
      cursor += 1;
      continue;
    }
    if (text === '-v' || text === '-V') return [{ index: words.length, certain: true }];
    if (text !== null && text.startsWith('-')) return ambiguousOptionContinuations(cursor);
    return [{ index: cursor, certain: true }];
  }
  return [{ index: cursor, certain: true }];
}

function wrapperContinuations(words, index, baseName) {
  if (baseName === 'env') return envOperandContinuations(words, index);
  if (baseName === 'nice') return niceOperandContinuations(words, index);
  if (baseName === 'sudo') return sudoOperandContinuations(words, index);
  return commandOperandContinuations(words, index);
}

function classifyCommand(words) {
  const frameOps = [];
  let cursor = 0;
  let structuralCommand = false;
  let timeOptionIndex = -1;

  for (;;) {
    if (cursor >= words.length) break;
    const text = unquotedStaticWordText(words[cursor]);
    if (text === null) break;
    if (text === 'then' || text === 'do' || text === 'else' || text === 'elif' || text === '!') {
      cursor += 1;
      continue;
    }
    if (text === '{') {
      frameOps.push({ op: 'open', kind: 'group' });
      cursor += 1;
      continue;
    }
    if (text === '}') {
      frameOps.push({ op: 'close', kind: 'group' });
      cursor += 1;
      continue;
    }
    if (text === 'if' || text === 'while' || text === 'until') {
      frameOps.push({ op: 'open', kind: text });
      cursor += 1;
      continue;
    }
    if (text === 'for' || text === 'select' || text === 'case') {
      frameOps.push({ op: 'open', kind: text });
      cursor += 1;
      structuralCommand = true;
      break;
    }
    if (text === 'fi' || text === 'done' || text === 'esac') {
      frameOps.push({ op: 'close', kind: text });
      cursor += 1;
      continue;
    }
    if (text === 'time') {
      cursor += 1;
      const nextText = cursor < words.length ? unquotedStaticWordText(words[cursor]) : null;
      if (nextText === '-p') cursor += 1;
      else if (nextText !== null && nextText.startsWith('-')) timeOptionIndex = cursor;
      continue;
    }
    break;
  }

  const prefixEnd = cursor;
  if (structuralCommand) {
    return {
      prefixEnd,
      assignmentOnly: false,
      candidates: [],
      identityCertain: true,
      frameOps,
      compoundOwner: compoundHeredocOwner(words),
      candidateCapHit: false,
    };
  }

  while (cursor < words.length && assignmentInfo(words[cursor]) !== null) cursor += 1;
  if (cursor >= words.length) {
    return {
      prefixEnd,
      assignmentOnly: true,
      candidates: [],
      identityCertain: true,
      frameOps,
      compoundOwner: compoundHeredocOwner(words),
      candidateCapHit: false,
    };
  }

  const queue = [{ index: cursor, certain: timeOptionIndex === -1, depth: 0 }];
  if (timeOptionIndex !== -1 && timeOptionIndex === cursor) queue.push({ index: cursor + 1, certain: false, depth: 0 });
  const candidates = [];
  const seenCandidates = new Set();
  const seenContinuations = new Set();
  let certain = timeOptionIndex === -1;
  let candidateCapHit = false;
  let exploredStates = 0;

  while (queue.length > 0) {
    const state = queue.shift();
    exploredStates += 1;
    if (exploredStates > MAX_COMMAND_CANDIDATES * 4) {
      candidateCapHit = true;
      break;
    }
    let index = state.index;
    while (index < words.length && assignmentInfo(words[index]) !== null) index += 1;
    if (index >= words.length) continue;
    if (seenContinuations.has(index)) continue;
    seenContinuations.add(index);

    const word = words[index];
    const commandName = staticWordText(word);
    const baseName = commandBaseName(commandName);
    if (commandName !== null && WRAPPER_COMMANDS.has(baseName)) {
      if (state.depth >= 8) candidateCapHit = true;
      else {
        for (const continuation of wrapperContinuations(words, index, baseName)) {
          queue.push({ index: continuation.index, certain: state.certain && continuation.certain, depth: state.depth + 1 });
        }
        continue;
      }
    }

    const key = `${index}|${commandName ?? ''}`;
    if (!seenCandidates.has(key)) {
      if (candidates.length >= MAX_COMMAND_CANDIDATES) {
        candidateCapHit = true;
        break;
      }
      seenCandidates.add(key);
      candidates.push({ effectiveIndex: index, commandName, baseName });
    }
    if (state.certain !== true || commandName === null) certain = false;
  }
  if (queue.length > 0) candidateCapHit = true;

  if (candidateCapHit) {
    for (let index = cursor; index < words.length; index += 1) {
      const commandName = staticWordText(words[index]);
      const baseName = commandBaseName(commandName);
      if (commandName === null) continue;
      if (!POSIX_SHELLS.has(baseName) && commandName !== 'eval' && commandName !== 'source' && commandName !== '.') continue;
      const key = `${index}|${commandName}`;
      if (seenCandidates.has(key)) continue;
      seenCandidates.add(key);
      candidates.push({ effectiveIndex: index, commandName, baseName });
    }
  }

  return {
    prefixEnd,
    assignmentOnly: false,
    candidates,
    identityCertain: candidateCapHit !== true && certain === true && candidates.length <= 1,
    frameOps,
    compoundOwner: compoundHeredocOwner(words),
    candidateCapHit,
  };
}

function commandResolution(words, classification) {
  let commandIndex = -1;
  for (let index = 0; index < words.length; index += 1) {
    if (assignmentInfo(words[index]) !== null) continue;
    commandIndex = index;
    break;
  }
  const candidate = classification.candidates[0] ?? null;
  const effectiveIndex = candidate === null ? -1 : candidate.effectiveIndex;
  const commandWord = effectiveIndex === -1 ? null : words[effectiveIndex];
  const commandText = candidate === null ? null : candidate.commandName;
  return {
    commandIndex,
    effectiveIndex,
    commandWord,
    commandName: commandText,
    baseName: commandBaseName(commandText),
    classification,
  };
}

function resolveCommand(words) {
  return commandResolution(words, classifyCommand(words));
}

function shellCodeOperand(words, commandIndex) {
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    if (text === null) continue;
    if (text === '--') return -1;
    if (text === '-o' || text === '--option') {
      index += 1;
      continue;
    }
    if (/^-[A-Za-z]*c(?:[A-Za-z]*)?$/.test(text)) return index + 1;
    if (text.startsWith('-')) continue;
    return -1;
  }
  return -1;
}

/** The words that `set` makes the arguments of the script, or null when it only sets options. */
function positionalWords(words, commandIndex) {
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    if (text === '--' || text === '-') return words.slice(index + 1);
    if (text === null || !/^[-+]/.test(text)) return words.slice(index);
    if (/^[-+][A-Za-z]*o$/.test(text)) index += 1;
  }
  return null;
}

/** The tainted arguments by the names they get, such as `2`, `@` and `*`. */
function positionalUses(words, state, context) {
  const uses = new Map();
  // Behind a word that can become several, the numbers are not known.
  let open = false;
  for (const [index, word] of words.entries()) {
    open ||= word.parts.some((part) => part.name === '@' || (part.kind !== 'literal' && part.quoted === 'unquoted'));
    const { use, level } = assignmentTaint(word, state, context);
    if (use === null) continue;
    const names = ['@', '*'];
    for (let number = index + 1; number <= (open ? 9 : Math.min(index + 1, 9)); number += 1) names.push(String(number));
    const number = !open && isNumberWord(word, state);
    for (const name of names) {
      if (uses.get(name)?.weak !== false) uses.set(name, { ...copyProvenance(name, word, use, level === 'weak'), number: number && /\d/.test(name) });
    }
  }
  return uses;
}

/** The names a script given to a shell starts with: its own arguments and the variables set in front of the shell. */
function nestedShellState(words, codeIndex, shellIndex, state, context) {
  const nested = new TaintState(state);
  for (const name of POSITIONAL_NAMES) nested.delete(name);
  for (const [name, provenance] of positionalUses(words.slice(codeIndex + 2), state, context)) nested.set(name, provenance);
  for (const word of words.slice(0, shellIndex)) {
    propagateAssignment(word, nested, state, true, true, context, (name) => nested.delete(name), () => {});
  }
  return nested;
}

/** The operand of `trap` that runs later, or -1. */
function trapOperand(words, commandIndex) {
  const text = staticWordText(words[commandIndex + 1]);
  const index = text === '--' ? commandIndex + 2 : commandIndex + 1;
  if ((index === commandIndex + 1 && text?.startsWith('-')) || index + 1 >= words.length) return -1;
  return index;
}

/** The name and the arguments of `printf -v NAME FORMAT ...`, or null. */
function printfTarget(words, commandIndex) {
  const option = staticWordText(words[commandIndex + 1]);
  if (option === null || !option.startsWith('-v')) return null;
  const separate = option === '-v';
  const name = /^[A-Za-z_]\w*/.exec(separate ? staticWordText(words[commandIndex + 2]) ?? '' : option.slice(2))?.[0];
  return name === undefined ? null : { name, operands: words.slice(commandIndex + (separate ? 3 : 2)) };
}

const INPUT_FILES = new Set(['/dev/stdin', '/dev/fd/0', '/proc/self/fd/0']);

/** True when a shell takes its script from its input. */
function runsInput(words, { commandName, baseName, effectiveIndex }) {
  const isShell = commandName !== null && POSIX_SHELLS.has(baseName);
  if (!isShell && commandName !== 'source' && commandName !== '.') return false;
  for (let index = effectiveIndex + 1; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    if (INPUT_FILES.has(text)) return true;
    if (!isShell || text === null || !/^[-+]/.test(text)) return false;
    if (text === '-' || text === '--') return index + 1 === words.length || INPUT_FILES.has(staticWordText(words[index + 1]));
    if (/^-[A-Za-z]*c/.test(text)) return false;
    if (/^-[A-Za-z]*s/.test(text)) return true;
    if (/^(?:[-+][A-Za-z]*[oO]|--rcfile|--init-file)$/.test(text)) index += 1;
  }
  return isShell;
}

/** The place behind the parenthesis that closes the one at `open`. */
function groupEnd(tokens, open) {
  let depth = 0;
  for (let index = open; index < tokens.length; index += 1) {
    if (tokens[index].operator === '(') depth += 1;
    if (tokens[index].operator === ')' && (depth -= 1) === 0) return index;
  }
  return tokens.length;
}

/**
 * The commands whose output this command runs as a script, as in
 * `echo "$T" | bash` and `bash <(echo "$T")`, or null.
 */
function scriptSource(command, words, tokens, context) {
  const { pipedFrom, readsFrom, classification } = command;
  if (pipedFrom === null && readsFrom === -1) return null;
  const operators = command.filter((item) => item.type === 'redirection-operator').map((item) => item.token.operator);
  const runner = classification.candidates.find((candidate) => (
    // `source <(echo a)` has no other operand.
    (readsFrom !== -1 && operators.length === 1 && words.length === candidate.effectiveIndex + 1 && /^(?:source|\.)$/.test(candidate.commandName ?? '')) ||
    runsInput(words, candidate)
  ));
  if (runner === undefined || (readsFrom === -1 && operators.some((operator) => operator.startsWith('<')))) return null;
  const [start, end] = readsFrom === -1 ? [pipedFrom.start, pipedFrom.end] : [readsFrom + 1, groupEnd(tokens, readsFrom)];
  if (!chargeAnalysisWork(context, Math.max(1, end - start))) return null;
  return { tokens: tokens.slice(start, end), consumer: runner.commandName };
}

/** Report attacker text in the output of commands that a shell runs. */
function reportOutput(source, state, events, context, consumer) {
  const { found } = outputTaint(source, state, context, 0);
  if (useRank(found) === 3) addEvent(events, found.part, found.provenance, 'shell-input', consumer);
}

/**
 * Report attacker text in arithmetic. There bash also reads a bare name as a
 * variable, and it runs a command in a subscript of the value. A bare name is
 * most often a number that a program printed, so only the text itself counts.
 */
function analyzeArithmetic(tokens, state, events, context) {
  if (tokens.length === 0) return;
  const base = tokens[0].start;
  const pieces = [];
  let length = 0;
  const put = (text, start) => {
    pieces.push(' '.repeat(Math.max(0, start - base - length)), text);
    length = Math.max(length, start - base) + text.length;
  };
  const use = (part) => {
    const provenance = state.get(part.name);
    if (provenance === undefined || provenance.weak === true || (provenance.number === true && (part.kind === undefined || isWholeValue(part)))) return;
    if (part.kind !== undefined || provenance.derived !== true) addEvent(events, part, provenance, 'test-expansion', null);
  };
  for (const token of tokens) {
    if (token.type === 'operator') {
      if (token.operator !== 'newline') put(token.operator, token.start);
      continue;
    }
    for (const part of token.parts) {
      if (part.kind === 'substitution') analyzeSubstitution(part, state, events, context);
      if (part.name !== undefined) use(part);
      put(part.kind === 'literal' && part.name === undefined ? part.text : '$', part.start);
    }
  }
  if (!chargeAnalysisWork(context, tokens.length)) return;
  // ${#NAME} is a length, and NAME = 1 does not read the name.
  const code = pieces.join('').replace(/\$\{[#!][^}]*\}?/g, (text) => '$'.repeat(text.length));
  for (const match of code.matchAll(/(?<![\w#$.])[A-Za-z_]\w*(?!\w)(?!\s*=(?!=))/g)) {
    const start = base + match.index;
    use({ name: match[0], start, end: start + match[0].length });
  }
}

function analyzeSubstitution(part, state, events, context) {
  const nested = { ...context, depth: context.depth + 1 };
  if (part.arithmetic === true) analyzeArithmetic(part.tokens, state, events, nested);
  else analyzeTokens(part.tokens, new TaintState(state), events, nested);
}

function analyzeNestedShellCode(word, state, events, context, shell) {
  if (context.depth >= 8) {
    context.diagnostics.push({ code: 'shell-parser-depth-limit', message: 'shell parser recursion limit reached; nested shell code was not analyzed' });
    return;
  }
  const code = staticWordText(word);
  if (code === null || code.trim() === '') return;
  const firstPart = word.parts.find((part) => part.kind === 'literal');
  const baseOffset = firstPart === undefined ? word.start : firstPart.start;
  analyzeShellText(code, state, events, {
    baseOffset,
    depth: context.depth + 1,
    diagnostics: context.diagnostics,
    budget: context.budget,
    heredocBudget: context.heredocBudget,
    lexBudget: context.lexBudget,
    analysisBudget: context.analysisBudget,
    taintClearingEnabled: context.taintClearingEnabled,
    doubleBrackets: shell === null ? context.doubleBrackets : DOUBLE_BRACKET_SHELLS.has(commandBaseName(shell)),
  });
}

function scanOneHeredoc(script, heredoc, state, events, context) {
  if (!heredoc.expands || !heredoc.shellFed) return;
  let index = heredoc.bodyStart;
  while (index < heredoc.contentEnd) {
    if (!spendBudget(context.budget)) {
      noteWorkLimit(context.diagnostics, context.budget);
      break;
    }
    const char = script[index];
    if (char === '\\') {
      if (index + 1 < heredoc.contentEnd && !spendBudget(context.budget)) {
        noteWorkLimit(context.diagnostics, context.budget);
        break;
      }
      index += 2;
      continue;
    }
    if (char === '$') {
      const capture = scanHeredocVariable(script, index, context.budget);
      if (capture !== null) {
        const provenance = state.get(capture.name);
        if (provenance !== undefined) {
          addEvent(
            events,
            { name: capture.name, start: index + heredoc.baseOffset, end: capture.endIndex + heredoc.baseOffset },
            provenance,
            'shell-fed-heredoc',
            'shell',
          );
        }
        index = capture.endIndex;
        continue;
      }
      if (context.budget !== null && context.budget !== undefined && context.budget.remaining === 0) {
        noteWorkLimit(context.diagnostics, context.budget);
        break;
      }
    }
    index += 1;
  }
}

function clearTaintForCommand(command, state, name) {
  const frame = command.groupFrame ?? null;
  if (frame !== null) {
    frame.clears.add(name);
    return;
  }
  state.delete(name);
}

function applyGroupBuffers(command, state) {
  for (const frame of command.appliesGroupBuffers ?? []) {
    if (frame.apply !== true) continue;
    if (frame.parentGroup !== null && frame.parentGroup !== undefined) {
      for (const name of frame.clears) frame.parentGroup.clears.add(name);
      continue;
    }
    for (const name of frame.clears) state.delete(name);
  }
}

function unsetVariableNames(words, commandIndex) {
  const names = [];
  let options = true;
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    if (options && text === '--') {
      options = false;
      continue;
    }
    if (options && text !== null && text.startsWith('-')) {
      if (text === '-v') continue;
      return [];
    }
    options = false;
    if (text !== null && /^[A-Za-z_][A-Za-z0-9_]*$/.test(text)) names.push(text);
  }
  return names;
}

function noteTaintAdditionForCommand(command, name) {
  for (let frame = command.groupFrame ?? null; frame !== null && frame !== undefined; frame = frame.parentGroup ?? null) {
    frame.clears.delete(name);
  }
}

function analyzeTokens(tokens, state, events, outerContext) {
  const commands = splitSimpleCommands(tokens);
  const writes = collectWrites(commands);
  // What the script around this one found to be a number can be written here.
  if (writes.unknown.count > 0) state.forgetsNumbers = true;
  for (const name of writes.names.keys()) if (state.get(name)?.number === true) state.set(name, { ...state.get(name), number: false });
  const functions = definedFunctionNames(tokens);
  const ownExit = ['exit', 'return'].some((name) => functions.has(name) || outerContext.functionNames.has(name));
  const guards = ownExit ? new Map() : numberGuards(commands, writes);
  const guarded = new Map();
  // Names with one fixed value from here on, and whether that is empty.
  const fixed = new Map();
  let current = 0;
  const isSet = (name, whenEmpty) => {
    const written = writes.names.get(name);
    // What a loop or a function runs next can stand behind this command.
    const to = commands[current].inFunctionBody || commands[current].inLoop ? commands.length : current;
    if ((written?.count ?? 0) === 0) return !isWritten(writes.unknown, 0, to) && outerContext.isSet?.(name, whenEmpty) === true;
    if (written.count !== 1 || !fixed.has(name) || (whenEmpty && fixed.get(name) === '')) return false;
    return !isWritten(writes.unknown, 0, to);
  };
  const context = { ...outerContext, isSet };
  // What a subshell changed with a builtin, to be put back behind it.
  const subshells = [];

  for (const [commandIndex, command] of commands.entries()) {
    if (!chargeAnalysisWork(context, Math.max(1, command.length))) return;
    current = commandIndex;
    while (subshells.length > 0 && subshells.at(-1).frame.closedAt <= commandIndex) {
      for (const [name, provenance] of subshells.pop().previous) {
        // An assignment in a subshell counts also behind it.
        if (state.get(name) !== undefined && state.get(name).stored !== true) continue;
        if (provenance === undefined) state.delete(name);
        else state.set(name, provenance);
      }
    }
    for (const { name, change } of guards.get(commandIndex) ?? []) {
      guarded.set(name, (guarded.get(name) ?? 0) + change);
      const provenance = state.get(name);
      if (provenance !== undefined) state.set(name, { ...provenance, number: guarded.get(name) > 0 });
    }
    const words = command.filter((item) => item.type === 'word').map((item) => item.word);
    const wordIndexes = new Map(words.map((word, index) => [word, index]));
    const classification = command.classification ?? classifyCommand(words);
    const resolved = commandResolution(words, classification);
    const isDoubleBracketTest = words.some((word) => word.testRegion === true && unquotedStaticWordText(word) === '[[');
    const testRoles = isDoubleBracketTest ? testCommandRoles(words) : null;
    const shTestRoles = !isDoubleBracketTest && resolved.baseName === '[[' ? testCommandRoles(words) : null;
    const bracketVOperands = new Set();
    if (!isDoubleBracketTest && (resolved.baseName === '[' || resolved.baseName === 'test')) {
      for (let index = 0; index < words.length; index += 1) {
        if (staticWordText(words[index]) === '-v' && index + 1 < words.length) bracketVOperands.add(index + 1);
      }
    }
    const canClearTaint = context.taintClearingEnabled !== false && command.executionCertain !== false && classification.identityCertain === true;
    // A function has arguments of its own.
    const visible = command.inFunctionBody ? { get: (name) => (POSITIONAL_RE.test(name) ? undefined : state.get(name)) } : state;
    const preCommandState = new PreCommandState(visible);
    const keep = (name) => preCommandState.keep(name);
    const candidates = classification.candidates;
    const commandWordIndexes = new Set(candidates.map((candidate) => candidate.effectiveIndex));
    const operandConsumers = new Map();
    for (const candidate of candidates) {
      if (candidate.commandName === null || !POSIX_SHELLS.has(candidate.baseName)) continue;
      const operand = shellCodeOperand(words, candidate.effectiveIndex);
      if (operand !== -1 && !operandConsumers.has(operand)) operandConsumers.set(operand, candidate);
    }
    const trapped = resolved.commandName === 'trap' ? trapOperand(words, resolved.effectiveIndex) : -1;
    const clearName = (name) => {
      keep(name);
      clearTaintForCommand(command, state, name);
    };
    // A builtin gives a name a value, or takes it away. A subshell keeps that to itself.
    const store = (name, provenance) => {
      if (command.ownShell) return;
      let { frame } = command;
      while (frame !== null && frame.ownShell !== true) frame = frame.parent;
      if (frame !== null) {
        if (subshells.at(-1)?.frame !== frame) subshells.push({ frame, previous: new Map() });
        const { previous } = subshells.at(-1);
        if (!previous.has(name)) previous.set(name, state.get(name));
      }
      keep(name);
      if (provenance === undefined) state.delete(name);
      else state.set(name, provenance);
      noteTaintAdditionForCommand(command, name);
    };
    // The text that a name already has stays when this may not replace it.
    const addTaint = (name, provenance, replaces) => {
      const current = state.get(name);
      if (current !== undefined && (provenance.weak || (!replaces && current.weak !== true))) return;
      store(name, { ...provenance, stored: current === undefined || current.stored === true });
    };
    const script = scriptSource(command, words, tokens, context);
    if (script !== null) reportOutput(script, preCommandState, events, context, script.consumer);

    for (const item of command) {
      if (item.type === 'redirection-operator') continue;
      const word = item.word;
      const wordIndex = item.type === 'word' ? wordIndexes.get(word) ?? -1 : -1;

      if (item.type === 'redirection-target') {
        for (const part of word.parts) {
          if (part.kind === 'substitution') {
            analyzeSubstitution(part, stateWithLiveAssignments(preCommandState, visible), events, context);
            const use = printedHeredocUse(part, preCommandState, context);
            if (use !== null) addEvent(events, { ...part, name: use.part.name }, use.provenance, 'redirection-target', item.operator);
            continue;
          }
          if (part.name === undefined || item.operator === '<<' || item.operator === '<<-') continue;
          const provenance = preCommandState.get(part.name);
          if (provenance !== undefined) addEvent(events, part, provenance, 'redirection-target', item.operator);
        }
        continue;
      }

      if (word.arithmetic === true) continue;

      for (const part of word.parts) {
        if (part.kind === 'substitution') analyzeSubstitution(part, stateWithLiveAssignments(preCommandState, visible), events, context);
        if (part.assigns !== true) continue;
        // ${NAME:=word} stores the word in a name that is empty.
        if (isSet(part.name, part.whenEmpty)) continue;
        const { found } = strongestUse(word.parts.filter((inner) => inner !== part && inner.start >= part.start && inner.end <= part.end), preCommandState, context, 0);
        if (found !== null) addTaint(part.name, copyProvenance(part.name, word, found, found.level === 'weak'), false);
      }

      const assignment = assignmentInfo(word);
      const assignmentOnlyCommand = classification.assignmentOnly === true && assignment !== null;
      const builtinAssignment = assignment !== null && candidates.some((candidate) => (
        candidate.commandName !== null && ASSIGNMENT_BUILTINS.has(candidate.commandName) && wordIndex > candidate.effectiveIndex
      ));
      const firstCandidateIndex = candidates.length === 0 ? -1 : Math.min(...candidates.map((candidate) => candidate.effectiveIndex));
      const assignmentContext = assignment !== null && (
        assignmentOnlyCommand || builtinAssignment || (firstCandidateIndex !== -1 && wordIndex < firstCandidateIndex)
      );

      if (assignmentContext && (assignmentOnlyCommand || builtinAssignment)) {
        const assignmentScanState = stateWithLiveAssignments(preCommandState, visible);
        propagateAssignment(
          word,
          state,
          assignmentScanState,
          canClearTaint,
          canClearTaint && (command.groupFrame ?? null) === null,
          context,
          clearName,
          keep,
          (name) => noteTaintAdditionForCommand(command, name),
        );
        const { count } = writes.names.get(assignment.name) ?? {};
        if (count === 1 && !assignment.appends) {
          const copy = state.get(assignment.name);
          if (copy === undefined) {
            if (canClearTaint && staticWordText(word) !== null) fixed.set(assignment.name, staticWordText(word).slice(assignment.name.length + 1));
          } else if (writes.unknown.count === 0 && copy.copyStart === word.start && preCommandState.get(assignment.name) === undefined && isNumberWord(word, assignmentScanState)) {
            state.set(assignment.name, { ...copy, number: true });
          }
        }
      }

      const dangerousEval = candidates.find((candidate) => (
        wordIndex > candidate.effectiveIndex &&
        (candidate.commandName === 'eval' || candidate.commandName === 'source' || candidate.commandName === '.')
      ));
      const consumer = dangerousEval?.commandName ?? operandConsumers.get(wordIndex)?.commandName ?? (wordIndex === trapped ? 'trap' : undefined);

      for (const written of word.parts) {
        // Text from a here-document in a substitution is used like a variable.
        const use = written.kind === 'substitution' && !assignmentContext ? printedHeredocUse(written, preCommandState, context) : null;
        const part = use === null ? written : { ...written, kind: 'var', name: use.part.name };
        if (part.kind === 'substitution' && part.arithmetic !== true && consumer !== undefined && !assignmentContext) {
          reportOutput(part, preCommandState, events, context, consumer);
        }
        if (part.name === undefined) continue;
        const provenance = use === null ? preCommandState.get(part.name) : use.provenance;
        if (provenance !== undefined && part.prompt === true) {
          addEvent(events, part, provenance, 'prompt-expansion');
          continue;
        }
        if (provenance === undefined || assignmentContext) continue;
        if (testRoles !== null) {
          const role = testRoles.get(wordIndex);
          // Quoting does not help an arithmetic operand: it is coerced either
          // way. Weakly tainted copies stay quiet everywhere in a test, since
          // the output of a fetching command is not attacker text.
          if (provenance.weak !== true && (role === 'arith-operand' || role === 'v-operand' || (role === 'rhs' && part.quoted === 'unquoted'))) {
            addEvent(events, part, provenance, 'test-expansion', null);
          }
          continue;
        }
        // Where sh is bash, as on Fedora, [[ is a test after all.
        const shRole = shTestRoles?.get(wordIndex);
        if (provenance.weak !== true && (shRole === 'arith-operand' || shRole === 'v-operand')) {
          addEvent(events, part, provenance, 'test-expansion', null);
          continue;
        }
        if (bracketVOperands.has(wordIndex)) {
          if (provenance.weak !== true) addEvent(events, part, provenance, 'test-expansion', null);
          continue;
        }
        if (consumer !== undefined) {
          addEvent(events, part, provenance, 'dangerous-consumer', consumer);
        } else if (commandWordIndexes.has(wordIndex)) {
          addEvent(events, part, provenance, 'command-word');
        } else if (part.quoted === 'unquoted' && provenance.weak !== true) {
          addEvent(events, part, provenance, 'unquoted');
        }
      }

      const shell = operandConsumers.get(wordIndex);
      if (shell !== undefined) {
        const nested = nestedShellState(words, wordIndex, shell.effectiveIndex, preCommandState, context);
        analyzeNestedShellCode(word, nested, events, context, shell.commandName);
      }
      if (wordIndex === trapped && wordIndex !== -1) {
        // It runs when the names can have other values.
        const nested = new TaintState(preCommandState);
        nested.forgetsNumbers = true;
        analyzeNestedShellCode(word, nested, events, context, null);
      }
    }

    const arithmetic = resolved.commandName === 'let' ? words.slice(resolved.effectiveIndex + 1) : words.filter((word) => word.arithmetic === true);
    analyzeArithmetic(arithmetic, preCommandState, events, context);

    if (resolved.commandName === 'unset' && canClearTaint) {
      for (const name of unsetVariableNames(words, resolved.effectiveIndex)) clearName(name);
    }

    if (resolved.commandName === 'printf') {
      const target = printfTarget(words, resolved.effectiveIndex);
      const kind = target === null ? 'plain' : printfOutputKind(target.operands.map(staticWordText));
      const uses = kind === 'arguments' ? [...positionalUses(target.operands, preCommandState, context).values()] : [];
      if (uses.length > 0) addTaint(target.name, { ...uses[0], copyName: target.name, number: false }, canClearTaint);
      // What an assignment gave the name stays: a later `read` is not followed.
      else if (target !== null && canClearTaint) {
        const current = state.get(target.name);
        if (current !== undefined) store(target.name, current.stored === true ? undefined : { ...current, derived: true });
      }
    }

    // for NAME in WORDS and select NAME in WORDS give the name one of the words, and without `in` an argument of the script.
    const loop = classification.prefixEnd > 0 && /^(?:for|select)$/.test(unquotedStaticWordText(words[classification.prefixEnd - 1]) ?? '');
    const loopName = loop ? staticWordText(words[classification.prefixEnd]) : null;
    if (loopName !== null && /^[A-Za-z_]\w*$/.test(loopName)) {
      const listed = unquotedStaticWordText(words[classification.prefixEnd + 1]) === 'in';
      let use = null;
      for (const word of listed ? words.slice(classification.prefixEnd + 2) : []) use = strongerUse(use, assignmentTaint(word, preCommandState, context).use);
      const provenance = listed ? use?.provenance : preCommandState.get('@');
      if (provenance !== undefined) {
        const weak = listed ? use.level === 'weak' : provenance.weak === true;
        addTaint(loopName, copyProvenance(loopName, words[classification.prefixEnd], { provenance, derived: use?.derived }, weak), false);
      }
    }

    const newArguments = resolved.commandName === 'set' && !command.inFunctionBody ? positionalWords(words, resolved.effectiveIndex) : null;
    if (newArguments !== null) {
      const uses = positionalUses(newArguments, preCommandState, context);
      if (canClearTaint) for (const name of POSITIONAL_NAMES) if (state.get(name) !== undefined) store(name, undefined);
      for (const [name, provenance] of uses) addTaint(name, provenance, canClearTaint);
    }
    if (resolved.commandName === 'shift' && !command.inFunctionBody && state.get('@') !== undefined) {
      const operands = words.slice(resolved.effectiveIndex + 1).map(staticWordText);
      const by = operands.length === 0 ? 1 : operands.length === 1 && /^\d$/.test(operands[0] ?? '') ? Number(operands[0]) : -1;
      // Where it is not known how far they move, nothing is said about them.
      const moves = canClearTaint && by !== -1;
      const uses = POSITIONAL_NAMES.map((name) => [name, state.get(moves && /[1-9]/.test(name) ? String(Number(name) + by) : name)]);
      const left = uses.find(([name, provenance]) => moves && /[1-9]/.test(name) && provenance !== undefined)?.[1];
      for (const [name, provenance] of uses) store(name, /[1-9]/.test(name) ? (moves ? provenance : undefined) : name === '0' ? provenance : left);
    }

    applyGroupBuffers(command, state);

    for (const item of command) {
      if (item.type !== 'redirection-operator' || (item.token.operator !== '<<' && item.token.operator !== '<<-')) continue;
      const heredoc = context.heredocsByOperator.get(item.token.start);
      if (heredoc !== undefined && !context.scannedHeredocs.has(heredoc.operatorStart)) {
        context.scannedHeredocs.add(heredoc.operatorStart);
        scanOneHeredoc(context.script, heredoc, state, events, context);
        for (const part of heredoc.shellFed ? [] : heredoc.parts) {
          if (part.kind === 'substitution') analyzeSubstitution(part, state, events, context);
        }
      }
    }
  }
}

/** A name in a here-document. What follows it in `${NAME:-word}` is read on. */
function scanHeredocVariable(text, dollarIndex, budget = null) {
  return captureSimpleVariable(text, text[dollarIndex + 1] === '{' ? dollarIndex + 1 : dollarIndex, budget);
}

/** The expansions in the body of a here-document. The shell reads it like text between double quotes. */
function heredocParts(text, { expands, bodyStart, contentEnd, maskEnd }, baseOffset, depth, diagnostics, budget, doubleBrackets) {
  if (!expands || maskEnd === bodyStart) return [];
  const body = text.slice(bodyStart, contentEnd);
  if (!/[$`]/.test(body)) return [];
  const words = lexShell(body, baseOffset + bodyStart, depth, diagnostics, budget, { doubleBrackets, line: true, word: 'double' });
  return words.flatMap((word) => word.parts).filter((part) => part.kind !== 'literal' || part.name !== undefined);
}

function analyzeShellText(text, initialState, events, options) {
  const baseOffset = options.baseOffset ?? 0;
  const depth = options.depth ?? 0;
  const diagnostics = options.diagnostics ?? [];
  const heredocBudget = options.heredocBudget ?? { remaining: 50000 };
  const lexBudget = options.lexBudget ?? { remaining: 50000 };
  const analysisBudget = options.analysisBudget ?? options.budget ?? { remaining: 50000 };
  const doubleBrackets = options.doubleBrackets !== false;
  const found = new HereDocuments(text, heredocBudget, diagnostics).collect();
  const tokens = lexShell(maskHeredocBodies(text, found), baseOffset, depth, diagnostics, lexBudget, { doubleBrackets });
  const heredocs = found.map((heredoc) => ({
    ...heredoc,
    baseOffset,
    operatorStart: heredoc.operatorStart + baseOffset,
    parts: heredocParts(text, heredoc, baseOffset, depth, diagnostics, lexBudget, doubleBrackets),
  }));
  analyzeTokens(tokens, initialState, events, {
    functionNames: definedFunctionNames(tokens),
    depth,
    diagnostics,
    budget: analysisBudget,
    heredocBudget,
    lexBudget,
    analysisBudget,
    taintClearingEnabled: options.taintClearingEnabled !== false && heredocBudget.truncated !== true && !diagnostics.some((entry) => entry.code === UNREAD_CODE),
    heredocs,
    heredocsByOperator: new Map(heredocs.map((entry) => [entry.operatorStart, entry])),
    scannedHeredocs: new Set(),
    script: text,
    doubleBrackets,
  });
  return { tokens, heredocs, diagnostics };
}

/**
 * Analyze one POSIX-like run script for uses of initially tainted names.
 *
 * @param {string} script Shell source, already decoded out of workflow YAML.
 * @param {Array<object>} initialTaint Entries with name and sourceEnv.
 * @param {{shell?: string}} [options] Shell that runs the script, bash by default.
 * @returns {{events: object[], tokens: object[], heredocs: object[], diagnostics: object[]}}
 */
export function analyzeShellTaint(script, initialTaint, { shell = 'bash' } = {}) {
  const text = String(script);
  const state = new TaintState();
  for (const entry of initialTaint) {
    if (entry === null || typeof entry !== 'object') continue;
    if (typeof entry.name !== 'string' || typeof entry.sourceEnv !== 'string') continue;
    state.set(entry.name, {
      sourceEnv: entry.sourceEnv,
      original: true,
    });
  }
  const events = [];
  const diagnostics = [];
  const analyzed = analyzeShellText(text, state, events, { baseOffset: 0, depth: 0, diagnostics, doubleBrackets: DOUBLE_BRACKET_SHELLS.has(shell) });
  // Text behind something that never closes is read twice. Each use counts once.
  const inHeredoc = new Set(events.filter((event) => event.kind === 'shell-fed-heredoc').map((event) => event.start));
  const unread = diagnostics.some((entry) => entry.code === UNREAD_CODE);
  // So does a use whose output a shell runs, however it is written.
  const runs = new Set(events.filter((event) => event.kind === 'shell-input').map((event) => event.start));
  const counted = new Set();
  for (let index = events.length - 1; index >= 0; index -= 1) {
    const { kind, start } = events[index];
    const isStronger = kind === 'shell-fed-heredoc' || (kind === 'shell-input' && !inHeredoc.has(start));
    if ((!isStronger && (inHeredoc.has(start) || runs.has(start))) || ((unread || kind === 'shell-input') && counted.has(start))) events.splice(index, 1);
    else counted.add(start);
  }
  events.sort((left, right) => left.start - right.start || left.end - right.end || compareText(left.sourceEnv, right.sourceEnv));
  return { events, tokens: analyzed.tokens, heredocs: analyzed.heredocs, diagnostics };
}

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

export const internals = Object.freeze({
  pipelineFeedsPosixShell,
});
