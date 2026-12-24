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

/** From behind `$(`. As in the shell, `$((` without a matching `))` starts a command in parentheses. */
function endOfSubstitution(text, index, reader, depth) {
  if (depth > MAX_NESTING) return -1;
  const known = reader.documents?.found.length;
  const arithmeticEnd = text[index] === '(' ? endOfCommands(text, index, reader, depth, 'arithmetic') : -1;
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
    if (last !== undefined && last.kind === 'literal') {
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

  function addSubstitution(start, end, unread) {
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
      tokens: lexShell(text.slice(start, unread ? end : end - 1), baseOffset + start, depth + 1, diagnostics, budget, { doubleBrackets }),
    });
  }

  /** The expansions in the word of `${NAME:-word}`, which can end up in the value. */
  function addWordParts(start, end, replacement) {
    const inner = lexShell(text.slice(start, end), baseOffset + start, depth + 1, diagnostics, budget, { doubleBrackets, word: quote === '"' ? 'double' : 'plain' });
    let inValue = !replacement;
    for (const part of inner.flatMap((token) => token.parts)) {
      // In ${NAME/pattern/text}, only the text does.
      if (part.kind === 'literal') inValue ||= part.text.includes('/');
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
        if (end !== -1 || !line) {
          if (end === -1) unreadFrom = index + 2;
          addSubstitution(index + 2, end === -1 ? text.length : end, end === -1);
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
        else addPart({ kind: 'var', name, ...position, quoted: quote === '"' ? 'double' : 'unquoted', braced: true, prompt: braced.prompt });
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
 * Join `[[ ... ]]` test expressions into single commands. The plain lexer
 * reads `[[` as a command word and `&&` or `||` inside the test as command
 * separators, which moves later operands into command position. Inside a test
 * every operator becomes a plain word, because test syntax has no shell
 * separators. A `[[` that opens no complete test stays an ordinary word.
 */
function markTestRegions(tokens) {
  const out = [];
  let atCommandPosition = true;
  // A search that failed also fails for every `[[` it passed.
  let noTestBefore = 0;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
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

function splitSimpleCommands(tokens) {
  const commands = [];
  let current = [];
  let pendingRedirection = null;
  let conditional = false;
  let pipeline = false;
  let continuationOperator = null;
  let frameOverflow = false;
  const frames = [];
  const functionBodyWords = collectFunctionBodyWords(tokens);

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
      commands.push(current);

      const openedGroups = [];
      for (const operation of classification.frameOps) {
        if (operation.op === 'open') {
          if (operation.kind === 'group') {
            const frame = { type: 'G', inherited: uncertainContext || opensControl, clears: new Set(), apply: false, parentGroup: innermostGroup() };
            pushFrame(frame);
            openedGroups.push(frame);
          } else {
            pushFrame({ type: 'C', kind: operation.kind });
          }
          continue;
        }
        const closed = closeFrame(operation.kind);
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
      if (frameOverflow) current.executionCertain = false;
    }
    current = [];
    pendingRedirection = null;
  }

  for (const token of tokens) {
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
    if (token.operator === '|') {
      finish({ pipeline: true });
      pipeline = true;
      continuationOperator = '|';
      continue;
    }
    if (token.operator === '&&' || token.operator === '||') {
      finish();
      conditional = true;
      pipeline = false;
      continuationOperator = token.operator;
      continue;
    }
    if (token.operator === 'newline' && continuationOperator !== null) {
      continue;
    }
    if (token.operator === '(') {
      finish();
      pushFrame({ type: 'S' });
      conditional = false;
      pipeline = false;
      continuationOperator = null;
      continue;
    }
    if (token.operator === ')') {
      finish();
      if (frames[frames.length - 1]?.type === 'S') frames.pop();
      conditional = false;
      pipeline = false;
      continuationOperator = null;
      continue;
    }
    if (token.operator === '&') {
      finish({ async: true });
      conditional = false;
      pipeline = false;
      continuationOperator = null;
      continue;
    }
    if (SEPARATOR_OPERATORS.has(token.operator)) {
      finish();
      conditional = false;
      pipeline = false;
      continuationOperator = null;
    }
  }
  finish();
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
  }

  get(name) {
    return this.own.has(name) ? this.own.get(name) : this.outer?.get(name);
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

/** A use of the attacker's own text wins over a use of a plain lookup result. */
function strongerUse(left, right) {
  if (left === null) return right;
  if (right === null) return left;
  return left.level === 'full' ? left : right.level === 'full' ? right : left;
}

const QUIET_COMMANDS = new Set(['[', '[[', 'test', ':', 'true', 'false', 'exit', 'return']);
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

/**
 * What a command does with attacker text it gets: `plain` prints a number, a
 * hash or a fixed word instead of it, `arguments` and `input` copy it from
 * there. Any other command can print the text, so it counts as `other`.
 */
function commandOutputKind(command, words, context, uses, state) {
  const { candidates, identityCertain } = command.classification;
  if (candidates.length !== 1 || identityCertain !== true) return 'other';
  const { commandName, baseName, effectiveIndex } = candidates[0];
  if (commandName === null || context.functionNames?.has(commandName)) return 'other';
  // GH_HOST="$NAME" gh ... changes who answers.
  if (words.slice(0, effectiveIndex).some((word) => uses.has(word))) return 'other';
  const args = words.slice(effectiveIndex + 1).map(staticWordText);
  if (QUIET_COMMANDS.has(baseName)) return 'plain';
  if (ARGUMENT_COPIES.has(baseName)) return 'arguments';
  if (DIGEST_COMMANDS.has(baseName)) return args.includes(null) ? 'other' : 'plain';
  if (baseName === 'grep' && !args.includes(null) && /^(?:--count|-[EFGPhisvwx]*c[EFGPhisvwx]*)$/.test(args[0] ?? '')) return 'plain';
  if (INPUT_COPIES.has(baseName)) return 'input';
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
    if (part.kind === 'var') {
      const provenance = state.get(part.name);
      if (provenance !== undefined) found = strongerUse(found, { part, provenance, level: provenance.weak === true ? 'weak' : 'full' });
    } else if (part.kind === 'substitution' && depth < 8) {
      const nested = outputTaint(part, state, context, depth + 1);
      found = strongerUse(found, nested.found);
      incomplete ||= nested.incomplete;
    }
    if (found?.level === 'full') break;
  }
  return { found, incomplete };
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
 * A group, a loop, a function, a here-document, a background command or text
 * that was not read to its end can move input around in ways that are not
 * followed here.
 */
function plainCommands(tokens) {
  for (const [index, token] of tokens.entries()) {
    if (token.type === 'word') {
      if (token.parts.some((part) => part.kind === 'var' && EARLIER_TEXT_NAMES.has(part.name))) return null;
      continue;
    }
    const beside = (at) => tokens[at]?.type === 'operator' && (at < index ? tokens[at].end === token.start : tokens[at].start === token.end) ? tokens[at].operator : null;
    // In 2>&1, the word is a file descriptor and ends the command.
    if (token.operator === '&' && beside(index - 1) === '>' && tokens[index + 1]?.type === 'word' && tokens[index + 2]?.type !== 'word') continue;
    if (token.operator === '<<' && beside(index + 1) === '<') continue;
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
  const commands = unread === true ? null : plainCommands(tokens);
  if (commands === null) {
    const fixed = unread !== true && printsFixedWords(tokens, context);
    return { found: { ...strongest, level: fixed ? 'weak' : 'full' }, incomplete };
  }

  let found = null;
  let piped = null;
  const mixed = mergesErrorOutput(tokens);
  for (const command of commands) {
    let fromArguments = null;
    let fromInput = null;
    for (const [index, item] of command.entries()) {
      const use = uses.get(item.word) ?? null;
      if (use === null) continue;
      const hereString = item.type === 'redirection-target' && item.operator === '<' && command[index - 2]?.token?.operator === '<<';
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
    let output = { ...any, level: 'full' };
    if (kind === 'plain' && !mixed) output = { ...any, level: 'weak' };
    else if (kind === 'arguments') output = fromArguments;
    else if (kind === 'input' && fromArguments === null) output = fromInput;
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
  state.set(assignment.name, {
    sourceEnv: scan.use.provenance.sourceEnv,
    original: false,
    copyName: assignment.name,
    copyStart: word.start,
    copyEnd: word.end,
    weak,
  });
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

function analyzeNestedShellCode(word, state, events, context, shell) {
  if (context.depth >= 8) {
    context.diagnostics.push({ code: 'shell-parser-depth-limit', message: 'shell parser recursion limit reached; nested shell code was not analyzed' });
    return;
  }
  const code = staticWordText(word);
  if (code === null || code.trim() === '') return;
  const firstPart = word.parts.find((part) => part.kind === 'literal');
  const baseOffset = firstPart === undefined ? word.start : firstPart.start;
  analyzeShellText(code, new TaintState(state), events, {
    baseOffset,
    depth: context.depth + 1,
    diagnostics: context.diagnostics,
    budget: context.budget,
    heredocBudget: context.heredocBudget,
    lexBudget: context.lexBudget,
    analysisBudget: context.analysisBudget,
    taintClearingEnabled: context.taintClearingEnabled,
    doubleBrackets: DOUBLE_BRACKET_SHELLS.has(commandBaseName(shell)),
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

function analyzeTokens(tokens, state, events, context) {
  const commands = splitSimpleCommands(tokens);

  for (const command of commands) {
    if (!chargeAnalysisWork(context, Math.max(1, command.length))) return;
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
    const preCommandState = new PreCommandState(state);
    const keep = (name) => preCommandState.keep(name);
    const candidates = classification.candidates;
    const commandWordIndexes = new Set(candidates.map((candidate) => candidate.effectiveIndex));
    const operandConsumers = new Map();
    for (const candidate of candidates) {
      if (candidate.commandName === null || !POSIX_SHELLS.has(candidate.baseName)) continue;
      const operand = shellCodeOperand(words, candidate.effectiveIndex);
      if (operand !== -1 && !operandConsumers.has(operand)) operandConsumers.set(operand, candidate.commandName);
    }
    const clearName = (name) => {
      keep(name);
      clearTaintForCommand(command, state, name);
    };

    for (const item of command) {
      if (item.type === 'redirection-operator') continue;
      const word = item.word;
      const wordIndex = item.type === 'word' ? wordIndexes.get(word) ?? -1 : -1;

      if (item.type === 'redirection-target') {
        for (const part of word.parts) {
          if (part.kind === 'substitution') {
            analyzeTokens(part.tokens, new TaintState(stateWithLiveAssignments(preCommandState, state)), events, { ...context, depth: context.depth + 1 });
            const use = heredocUse(part.tokens, preCommandState, context, 0);
            if (use !== null) addEvent(events, { ...part, name: use.part.name }, use.provenance, 'redirection-target', item.operator);
            continue;
          }
          if (part.kind !== 'var' || item.operator === '<<' || item.operator === '<<-') continue;
          const provenance = preCommandState.get(part.name);
          if (provenance !== undefined) addEvent(events, part, provenance, 'redirection-target', item.operator);
        }
        continue;
      }

      for (const part of word.parts) {
        if (part.kind === 'substitution') {
          analyzeTokens(part.tokens, new TaintState(stateWithLiveAssignments(preCommandState, state)), events, { ...context, depth: context.depth + 1 });
        }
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
        const assignmentScanState = stateWithLiveAssignments(preCommandState, state);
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
      }

      for (const written of word.parts) {
        // Text from a here-document in a substitution is used like a variable.
        const use = written.kind === 'substitution' && !assignmentContext ? heredocUse(written.tokens, preCommandState, context, 0) : null;
        const part = use === null ? written : { ...written, kind: 'var', name: use.part.name };
        if (part.kind !== 'var') continue;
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
        const dangerousEval = candidates.find((candidate) => (
          wordIndex > candidate.effectiveIndex &&
          (candidate.commandName === 'eval' || candidate.commandName === 'source' || candidate.commandName === '.')
        ));
        const shellConsumer = operandConsumers.get(wordIndex);
        if (dangerousEval !== undefined || shellConsumer !== undefined) {
          addEvent(events, part, provenance, 'dangerous-consumer', dangerousEval?.commandName ?? shellConsumer);
        } else if (commandWordIndexes.has(wordIndex)) {
          addEvent(events, part, provenance, 'command-word');
        } else if (part.quoted === 'unquoted' && provenance.weak !== true) {
          addEvent(events, part, provenance, 'unquoted');
        }
      }

      if (operandConsumers.has(wordIndex)) analyzeNestedShellCode(word, preCommandState, events, context, operandConsumers.get(wordIndex));
    }

    if (resolved.commandName === 'unset' && canClearTaint) {
      for (const name of unsetVariableNames(words, resolved.effectiveIndex)) clearName(name);
    }

    applyGroupBuffers(command, state);

    for (const item of command) {
      if (item.type !== 'redirection-operator' || (item.token.operator !== '<<' && item.token.operator !== '<<-')) continue;
      const heredoc = context.heredocsByOperator.get(item.token.start);
      if (heredoc !== undefined && !context.scannedHeredocs.has(heredoc.operatorStart)) {
        context.scannedHeredocs.add(heredoc.operatorStart);
        scanOneHeredoc(context.script, heredoc, state, events, context);
        for (const part of heredoc.shellFed ? [] : heredoc.parts) {
          if (part.kind === 'substitution') analyzeTokens(part.tokens, new TaintState(state), events, { ...context, depth: context.depth + 1 });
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
  return words.flatMap((word) => word.parts).filter((part) => part.kind !== 'literal');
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
  const counted = new Set();
  for (let index = events.length - 1; index >= 0; index -= 1) {
    const { kind, start } = events[index];
    if ((kind !== 'shell-fed-heredoc' && inHeredoc.has(start)) || (unread && counted.has(start))) events.splice(index, 1);
    counted.add(start);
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
