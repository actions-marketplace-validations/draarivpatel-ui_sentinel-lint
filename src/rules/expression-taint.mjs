/**
 * POSIX-like shell lexical analysis for step-local expression taint.
 *
 * The module scans text only. It never executes a command, resolves a program,
 * expands a variable or reads a file. It is deliberately small, but it models
 * the shell features that change security meaning: quotes, comments,
 * continuations, command substitutions, assignments, simple pipelines and
 * here-document bodies.
 */

import { compareText } from '../text.mjs';

const VARIABLE_START = /[A-Za-z_]/;
const VARIABLE_PART = /[A-Za-z0-9_]/;
const POSIX_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);
const ASSIGNMENT_BUILTINS = new Set(['export', 'readonly', 'declare', 'local']);
const LOCAL_DECLARATIONS = new Set(['declare', 'local', 'typeset']);
const REDIRECTION_OPERATORS = new Set(['<', '>', '>>', '<<', '<<-', '>|', '<>', '<&', '>&']);
const OUTPUT_FD_DUPLICATION_RE = /^>&[ \t]*(?:\d+-?|-|"\d+"-?|"-"|'\d+'-?|'-')(?=$|[\s;&|<>()])/;
const EXPANDED_OUTPUT_FD_RE = /^>&[ \t]*"?\$/;
const BOTH_OUTPUTS_RE = /^(?:&>>?(?![>(&])|>&(?=[ \t]*(?:"(?!\$)|[^\s\d$;&|<>()"-])))/;
const SEPARATOR_OPERATORS = new Set(['newline', ';', ';;', '&', '&&', '||', '(', ')']);
const RESERVED_COMMAND_PREFIXES = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!', 'time', '{']);
const COMPOUND_HEREDOC_TERMINATORS = new Set(['}', 'done', 'fi', 'esac']);
const MAX_COMMAND_CANDIDATES = 8;
const MAX_FRAME_STACK = 256;
// Programs that only start another one, and their options that take the next word.
const LAUNCHERS = new Map([
  ['nohup', /^$/], ['setsid', /^$/], ['stdbuf', /^(?:-[ioe]|--(?:input|output|error))$/], ['timeout', /^(?:-[ks]|--(?:kill-after|signal))$/], ['gtimeout', /^(?:-[ks]|--(?:kill-after|signal))$/],
]);
const WRAPPER_COMMANDS = new Set(['command', 'builtin', 'env', 'exec', 'nice', 'sudo', ...LAUNCHERS.keys()]);
// The arguments of a script by number, and all of them.
const POSITIONAL_RE = /^[0-9@*]$/;
const OWN_IN_FUNCTION_RE = /^[0-9@*_]$/;
const LAST_WORD_RE = /\$\{?_(?!\w)/;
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

export function staticWordText(word) {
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
  const match = /^([A-Za-z_][A-Za-z0-9_]*)(?:\[([^\]]+)\])?(\+?)=/.exec(rendered);
  if (match === null) return null;
  const subscriptOffset = match[2] === undefined ? null : match[1].length + 1;
  return {
    name: match[1],
    subscript: match[2] ?? null,
    subscriptOffset,
    appends: match[3] === '+',
    matchLength: match[0].length,
    word,
  };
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

/** Find the closing ] of a Bash $[ ... ] expansion, skipping nested keys and quotes. */
function endOfBracketArithmetic(text, index, reader, depth) {
  if (depth > MAX_NESTING) return -1;
  let brackets = 1;
  for (let cursor = index; cursor < text.length;) {
    if (!spendBudget(reader.budget)) return -1;
    if (text[cursor] === '\\') {
      cursor += 2;
      continue;
    }
    if (text[cursor] === '[') brackets += 1;
    if (text[cursor] === ']' && --brackets === 0) return cursor + 1;
    const end = endOfPiece(text, cursor, reader, depth);
    if (end === -1) return -1;
    cursor = end || cursor + 1;
  }
  return -1;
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

const DIGITS_ONLY_RE = /^\/\/\[[!^](?:0-9|\[:digit:\])\]\/?\}$/;
// Letters, digits and signs that mean nothing to a shell, as they stand between [ and ].
const SAFE_SET = String.raw`(?:a-z|A-Z|0-9|a-f|A-F|\[:(?:alnum|alpha|digit|lower|upper|xdigit):\]|[\w.@%+:,/](?!-[^\]'"]))+-?`;
// A backslash is a sign of its own there for sed and grep, but not for tr and the shell.
const ESCAPED_SET = SAFE_SET.replace('(?:', String.raw`(?:\\[-./_]|`);
const SAFE_REPLACEMENT_RE = new RegExp(String.raw`^\/\/\[[!^]${ESCAPED_SET}\](?:\/[\w.-]*)?\}$`);
const SAFE_TR_RE = new RegExp(`^(?:${ESCAPED_SET})$`);
const SAFE_SED_RE = new RegExp(String.raw`(?:^|;)\s*s([/|#,])\[\^${SAFE_SET}\](\*|\\?\+)?\1[\w.-]*\1g\s*(?=;|$)`);
// Replacements that put in nothing but plain text or what they found.
const PLAIN_SED_RE = /^(?:\s*s([/|#,])(?:(?!\1)[^\\]|\\.)*\1(?:[\w./@%+:,-](?<!\1)|&|\\\d)*\1[gIi\d]*\s*(?:;|$))+$/;
const SAFE_GREP_RE = new RegExp(String.raw`^(?:\[${SAFE_SET}\]|\\[dw.]|[\w/@%:,-]|[*^$]|[+?(){}|])+$`);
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
  if (reader.documents !== null && arithmeticEnd === -1) reader.documents.found.length = known;
  const end = arithmeticEnd === -1 ? endOfCommands(text, index, reader, depth, 'substitution') : arithmeticEnd;
  // Set at the end, because each substitution inside sets it as well.
  reader.arithmetic = arithmeticEnd !== -1;
  return end;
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
  let operatorIndex = nameEnd;
  let arraySubscript = null;
  let arraySubscriptStart = null;
  let arraySubscriptEnd = null;
  if (text[operatorIndex] === '[') {
    let depth = 0;
    for (let cursor = operatorIndex; cursor < text.length; cursor += 1) {
      if (!spendBudget(budget)) break;
      if (text[cursor] === '[') depth += 1;
      if (text[cursor] === ']' && (depth -= 1) === 0) {
        arraySubscript = text.slice(operatorIndex + 1, cursor);
        arraySubscriptStart = operatorIndex + 1;
        arraySubscriptEnd = cursor;
        operatorIndex = cursor + 1;
        break;
      }
      if (cursor - operatorIndex > 256) break;
    }
  }
  const operator = /^(?::?([-+=])|(\/)\/?)/.exec(text.slice(operatorIndex, operatorIndex + 2));
  const end = endOfBraces(text, dollarIndex + 2, { budget, documents: null }, 0, inDouble);
  return {
    name: match[1],
    nameEnd,
    operatorIndex,
    arraySubscript,
    arraySubscriptStart,
    arraySubscriptEnd,
    arrayOperation: end !== -1 && operatorIndex < end - 1,
    end,
    operator: operator?.[1] ?? operator?.[2] ?? null,
    wordStart: operator === null ? null : operatorIndex + operator[0].length,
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

const ESCAPES = { n: '\n', r: '\r', t: '\t' };

/** Text with the common escapes of printf, `echo -e` and `$'...'` replaced. */
export function readEscapes(text) {
  return text.replace(/\\([nrt\\'"])/g, (_, char) => ESCAPES[char] ?? char);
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

export function chargeAnalysisWork(context, amount = 1) {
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
      current = { type: 'word', start: baseOffset + index, end: baseOffset + index, parts: [], hadQuote: false, hadEscape: false, canExpand: false };
    }
    return current;
  }

  /** `kept` is the text that a program gets when it has more backslashes than the part, as in "s/a\/b/". */
  function addLiteral(literal, start, end, kept = literal) {
    if (literal.length === 0) return;
    const word = ensureWord();
    const last = word.parts[word.parts.length - 1];
    if (last !== undefined && last.kind === 'literal' && last.name === undefined) {
      if (kept !== literal || last.kept !== undefined) last.kept = (last.kept ?? last.text) + kept;
      last.text += literal;
      last.end = baseOffset + end;
    } else {
      word.parts.push(makeLiteral(literal, baseOffset + start, baseOffset + end));
      if (kept !== literal) word.parts.at(-1).kept = kept;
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

  /**
   * The commands in a pattern or an offset, as in `${NAME#$(cmd)}`. They run,
   * but what they print is no part of the value.
   */
  function commandsInOperation(start, end) {
    if (depth >= 8 || !/\$\(|`/.test(text.slice(start, end))) return undefined;
    const inner = lexShell(text.slice(start, end), baseOffset + start, depth + 1, diagnostics, budget, { doubleBrackets, word: 'plain' });
    return inner.flatMap((token) => token.parts).flatMap((part) => (part.kind === 'substitution' ? [part] : [...(part.commands ?? []), ...(part.subscriptCommands ?? [])]));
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
        addLiteral(text[index + 1], index, index + 2, quote === '"' && !/["$`\\]/.test(text[index + 1]) ? `\\${text[index + 1]}` : undefined);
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
      // `&> file`, `&>> file` and `>& file` write the output and the errors to one file.
      if (two === '>&') {
        const lookahead = text.slice(index, index + 64);
        const expanded = EXPANDED_OUTPUT_FD_RE.test(lookahead);
        if (expanded || OUTPUT_FD_DUPLICATION_RE.test(lookahead)) {
          finishWord();
          pushOperator(tokens, '>&', baseOffset + index, baseOffset + index + 2);
          // An expansion can also name a file.
          if (expanded) tokens.at(-1).unknownTarget = true;
          index += 2;
          continue;
        }
      }
      const both = two === '&>' || two === '>&' ? BOTH_OUTPUTS_RE.exec(text.slice(index, index + 64))?.[0] : undefined;
      if (both !== undefined) {
        finishWord();
        pushOperator(tokens, both === '&>>' ? '>>' : '>', baseOffset + index, baseOffset + index + both.length);
        index += both.length;
        continue;
      }
      if (three === '<<-') {
        finishWord();
        pushOperator(tokens, '<<-', baseOffset + index, baseOffset + index + 3);
        index += 3;
        continue;
      }
      if (two === '&&' || two === '||' || two === '>>' || two === '<<' || two === ';;' || two === '>|' || two === '<>' || two === '<&') {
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
      if (doubleBrackets && text[index + 1] === '[') {
        const end = endOfBracketArithmetic(text, index + 2, reader, 0);
        if (end !== -1) {
          addSubstitution(index + 2, end, false, true);
          index = end;
          continue;
        }
      }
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
          const inner = text.slice(index + 2, end - 1);
          addLiteral(inner, index, end, readEscapes(inner));
          index = end;
          continue;
        }
      }

      const braced = captureBracedVariable(text, index, budget, quote === '"');
      if (braced !== null) {
        const { name, end, operator, wordStart } = braced;
        const position = { start: baseOffset + index, end: baseOffset + (end === -1 ? braced.nameEnd : end) };
        const readsWord = end !== -1 && wordStart !== null && depth < 8;
        const commands = end !== -1 && braced.arrayOperation && (operator === null || operator === '/') ? commandsInOperation(braced.operatorIndex, end - 1) : undefined;
        // ${NAME:+word} never prints NAME itself, only the word.
        if (readsWord && operator === '+') addPart({ kind: 'alternative', ...position });
        else addPart({
          kind: 'var',
          commands,
          subscriptCommands: braced.arraySubscript === null ? undefined : commandsInOperation(braced.arraySubscriptStart, braced.arraySubscriptEnd),
          name,
          ...position,
          quoted: quote === '"' ? 'double' : 'unquoted',
          braced: true,
          prompt: braced.prompt,
          assigns: readsWord && operator === '=',
          whenEmpty: text[braced.operatorIndex] === ':',
          arraySubscript: braced.arraySubscript,
          arraySubscriptStart: braced.arraySubscriptStart === null ? null : baseOffset + braced.arraySubscriptStart,
          arraySubscriptEnd: braced.arraySubscriptEnd === null ? null : baseOffset + braced.arraySubscriptEnd,
          arrayOperation: braced.arrayOperation,
          // ${NAME//[!0-9]/} leaves only the digits.
          safe: end !== -1 && SAFE_REPLACEMENT_RE.test(text.slice(braced.operatorIndex, Math.min(end, braced.operatorIndex + 80))),
          cuts: /^(?:[%#,^]|:\s*\d)/.test(text.slice(braced.operatorIndex, braced.operatorIndex + 8)),
          digits: end !== -1 && DIGITS_ONLY_RE.test(text.slice(braced.operatorIndex, Math.min(end, braced.operatorIndex + 20))),
        });
        if (readsWord) {
          const added = current.parts.length;
          addWordParts(wordStart, end - 1, operator === '/');
          // The text of ${NAME/pattern/text} is in the value, and its commands are read there.
          const seen = new Set(current.parts.slice(added).map((part) => part.start));
          if (commands !== undefined) current.parts[added - 1].commands = commands.filter((part) => !seen.has(part.start));
        }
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
        ensureWord().canExpand = true;
        addPart({ ...makeLiteral(`$${next}`, baseOffset + index, baseOffset + index + 2), name: next, quoted: quote === '"' ? 'double' : 'unquoted' });
        index += 2;
        continue;
      }
      if (next === '$' || (next !== undefined && /[0-9?@*#%!-]/.test(next))) {
        ensureWord().canExpand = true;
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

    // Single quoted and escaped text never gets here, so the shell can still expand this.
    if (char === '$' || char === '`' || (quote === null && /[*?[~]/.test(char))) ensureWord().canExpand = true;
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

export function isHereStringTarget(command, index, item) {
  if (item.type !== 'redirection-target' || item.operator !== '<') return false;
  const first = command[index - 2];
  const second = command[index - 1];
  return first?.type === 'redirection-operator' && first.token.operator === '<<' &&
    second?.type === 'redirection-operator' && second.token.operator === '<' &&
    first.token.end === second.token.start;
}

/** The name of a file as it is written, so that `"$FILE"` is the same file each time. */
export function fileKey(word) {
  return staticWordText(word) ?? word.parts.map((part) => {
    if (part.kind === 'literal' && part.name === undefined) return part.text;
    if (part.kind === 'substitution' && part.tokens.length === 1 && part.tokens[0].type === 'word' && staticWordText(part.tokens[0]) === 'pwd') return '\u0000PWD\u0000';
    // "${PWD%/*}" is another folder, and "${FILE%.txt}" is not the value of FILE.
    const changed = /^(?:PWD|HOME)$/.test(part.name) ? part.arrayOperation === true && part.whenEmpty !== true : part.arrayOperation === true || (part.arraySubscript ?? null) !== null;
    return `\u0000${part.name ?? part.start}${changed ? '%' : ''}\u0000`;
  }).join('');
}

/** A name from `fileKey` that is the same for `"$FILE"` and `"${FILE%.txt}"`, as most of these are one file. */
function looseName(name) {
  return name.replace(/\u0000(?!(?:PWD|HOME)%)([A-Za-z_]\w*)%\u0000/g, '\u0000$1\u0000');
}

/** A name from `fileKey` with the value of each variable that surely has one fixed text. */
function knownName(name, fixedValue) {
  let room = MAX_PATH_LENGTH - name.length;
  if (room < 0 || !name.includes('\u0000')) return name;
  return name.replace(/\u0000(?!(?:PWD|HOME)\u0000)([A-Za-z_]\w*)\u0000/g, (key, variable) => {
    // `${NAME:=word}` can still fill an empty one.
    const value = fixedValue?.(variable) || key;
    room -= value.length;
    return room < 0 ? key : value;
  });
}

/** A name from `fileKey` for a message, or null when it has more than plain characters. */
function shownFile(name) {
  // `${d}_run.sh` would read as `$d_run.sh`, another variable.
  if (/\u0000[A-Za-z_]\w*\u0000\w/.test(name)) return null;
  const text = name.replace(/\u0000([A-Za-z_]\w*)\u0000/g, (_, variable) => `$${variable}`);
  return /^[\w$~@%+:,./-]{1,100}$/.test(text) ? text : null;
}

// Linux opens no longer path. It also keeps the work for one path small.
const MAX_PATH_LENGTH = 4096;

/**
 * The path that a name from `fileKey` stands for in a folder, without `.`,
 * `//` and `dir/..`. Paths are relative to the folder where the script starts.
 * A variable in front counts as an absolute path, unless its value is known.
 */
function filePath(folder, name, fixedValue) {
  if (name.length > MAX_PATH_LENGTH) return name;
  const variable = /^\u0000([A-Za-z_]\w*)\u0000/.exec(name)?.[1];
  let path = name.replace(/^\u0000PWD\u0000(?=\/|$)/, '.').replace(/^\u0000HOME\u0000(?=\/|$)/, '~');
  const start = path === name && variable !== undefined ? fixedValue?.(variable) ?? '/' : path;
  if (folder !== '' && !/^[/~\u0000]/.test(start)) path = `${folder}/${path}`;
  const isAbsolute = path.startsWith('/');
  const kept = [];
  for (const piece of path.split('/')) {
    if (piece === '' || piece === '.') continue;
    const last = kept.at(-1);
    if (piece !== '..') kept.push(piece);
    // What is above a folder that only a variable names is not known.
    else if (last !== undefined && last !== '..' && !/^~|\u0000/.test(last)) kept.pop();
    else if (last !== undefined || !isAbsolute) kept.push(piece);
  }
  return (isAbsolute ? '/' : '') + kept.join('/');
}

const FOLDER_COMMANDS = new Set(['cd', 'pushd', 'popd']);
const START_FOLDER = Object.freeze({ path: '', previous: null, stack: null, unsure: false });

/** A folder that nothing is known about. No other place in the script has the same one. */
function unknownFolder(folder, start) {
  return { ...folder, path: `\u0000cd ${start}\u0000`, previous: folder.path };
}

/** The folder behind a `cd`, `pushd` or `popd`, and whether the command may not have run or may have failed. */
function folderBehind(command, words, commandIndex, folder, fixedValue) {
  const next = folderAfter(words, commandIndex, folder, fixedValue);
  const isCertain = command.executionCertain === true && !command.operatorsBehind.includes('||');
  return { ...next, unsure: !isCertain || (folder.unsure === true && !next.path.startsWith('/')), exported: folder.exported };
}

function folderAfter(words, commandIndex, folder, fixedValue) {
  const name = staticWordText(words[commandIndex]);
  const unknown = unknownFolder(folder, words[commandIndex].start);
  const stack = name === 'pushd' ? { path: folder.path, next: folder.stack } : folder.stack;
  const operands = words.slice(commandIndex + 1).filter((word) => !/^-(?:[LPe@]+|-)$/.test(staticWordText(word) ?? ''));
  if (name === 'popd') return operands.length === 0 && stack !== null ? { path: stack.path, previous: folder.path, stack: stack.next } : { ...unknown, stack: null };
  if (operands.length === 0 && name === 'cd') return { path: '~', previous: folder.path, stack };
  if (operands.length !== 1) return { ...unknown, stack: null };
  const target = fileKey(operands[0]);
  if (target === '-' && name === 'cd') return folder.previous === null ? unknown : { path: folder.previous, previous: folder.path, stack };
  const isKnown = !/^[-+]|(?<!^)\u0000(?!\/|$)|^\u0000(?!PWD\u0000|HOME\u0000)/.test(target) && (operands[0].canExpand !== true || !/[$`*?[]/.test(target));
  const path = isKnown ? filePath(folder.path, target, fixedValue) : unknown.path;
  return { path: path.length > MAX_PATH_LENGTH / 4 ? unknown.path : path, previous: folder.path, stack };
}

/** The descriptor in front of a redirection operator, or the default standard input. */
export function redirectionFdBefore(command, operatorIndex, defaultFd = 0) {
  const before = command[operatorIndex - 1];
  if ((before?.type !== 'word' && before?.type !== 'redirection-fd') || before.word.end !== command[operatorIndex]?.token.start) return defaultFd;
  const text = unquotedStaticWordText(before.word);
  if (text !== null && /^\d+$/.test(text)) return Number(text);
  const dynamic = text === null ? null : /^\{[A-Za-z_]\w*\}$/.test(text);
  return dynamic === true ? text : defaultFd;
}

/** One input redirection target, with the descriptor it uses and whether it is a here-string. */
function inputRedirection(command, index, item) {
  if (item.type !== 'redirection-target' || (item.operator !== '<' && item.operator !== '<>')) return null;
  const hereString = isHereStringTarget(command, index, item);
  const operatorIndex = index - (hereString ? 2 : 1);
  const operator = command[operatorIndex];
  if (operator?.type !== 'redirection-operator') return null;
  return { item, fd: redirectionFdBefore(command, operatorIndex), hereString, start: operator.token.start };
}

/** A `<&N` duplication, with the descriptor it copies and the descriptor it fills. */
function fdDuplicationRedirection(command, index, item) {
  if (item.type !== 'redirection-target' || item.operator !== '<&') return null;
  const operator = command[index - 1];
  if (operator?.type !== 'redirection-operator') return null;
  const sourceText = staticWordText(item.word);
  return {
    item,
    sourceFd: sourceText !== null && /^\d+$/.test(sourceText) ? Number(sourceText) : null,
    targetFd: redirectionFdBefore(command, index - 1),
    start: operator.token.start,
  };
}

function fdDuplications(command) {
  const found = [];
  for (const [index, item] of command.entries()) {
    const duplication = fdDuplicationRedirection(command, index, item);
    if (duplication !== null) found.push(duplication);
  }
  return found;
}

/** The strongest attacker text in the words of input redirections. */
function inputUseFromItems(items, state, context) {
  let found = null;
  let incomplete = false;
  for (const item of items) {
    const use = strongestUse(item.word.parts, state, context, 0);
    found = strongerUse(found, use.found);
    incomplete ||= use.incomplete;
  }
  return { found, incomplete };
}

/** Input redirections by descriptor, both here-strings and files already followed through cat. */
function inputUsesForRedirections(inputs, state, context) {
  const uses = new Map();
  for (const redirection of inputs) {
    if (redirection.hereString) {
      const { found } = inputUseFromItems([redirection.item], state, context);
      uses.set(redirection.fd, found === null ? null : { ...found, hereString: redirection.item });
      continue;
    }
    uses.set(redirection.fd, state.getFile?.(fileKey(redirection.item.word)) ?? null);
  }
  return uses;
}

function inputRedirectionUses(command, state, context) {
  const uses = new Map();
  for (const [index, item] of command.entries()) {
    const redirection = inputRedirection(command, index, item);
    if (redirection !== null) mergeInputUses(uses, inputUsesForRedirections([redirection], state, context));
    const heredoc = item.type === 'redirection-operator' ? context.heredocsByOperator.get(item.token.start) : undefined;
    // The body of one that a shell runs is reported on its own.
    if (heredoc !== undefined && !heredoc.shellFed) uses.set(redirectionFdBefore(command, index), strongestUse(heredoc.parts, state, context, 0).found);
  }
  return uses;
}

/** True when the last redirection of the standard input is a here-document that no shell runs. */
function readsHeredoc(command, context) {
  let found = false;
  for (const [index, item] of command.entries()) {
    if (inputRedirection(command, index, item)?.fd === 0) found = false;
    if (item.type !== 'redirection-operator' || redirectionFdBefore(command, index) !== 0) continue;
    if (context.heredocsByOperator.get(item.token.start)?.shellFed === false) found = true;
  }
  return found;
}

function mergeInputUses(target, source) {
  for (const [fd, use] of source ?? []) target.set(fd, use);
  return target;
}

/** The use behind one descriptor number. The numbers that {NAME}< picks start at 10. */
function fdUse(uses, fd) {
  let found = uses.get(fd) ?? null;
  if (fd >= 10) for (const [key, use] of uses) if (typeof key === 'string') found = strongerUse(found, use);
  return found;
}

function strongestFdUse(uses) {
  let found = null;
  for (const use of uses.values()) found = strongerUse(found, use);
  return found;
}

/** The descriptor-copy input a command receives inside a substitution. */
function fdInputUseForCommand(command, context) {
  if (!(context.fdInputs instanceof Map)) return null;
  let stdinFd = 0;
  let unknown = false;
  for (const duplication of fdDuplications(command)) {
    if (duplication.targetFd !== 0) continue;
    if (duplication.sourceFd === null) unknown = true;
    else stdinFd = duplication.sourceFd;
  }
  if (unknown) return strongestFdUse(context.fdInputs);
  // A pipe takes the place of the standard input from outside.
  return stdinFd === 0 && command.pipedFrom !== null ? null : fdUse(context.fdInputs, stdinFd);
}

/** Attach the input behind `done`, `}`, `fi`, `esac` or `)` to the frame that the commands inside share, and note where its output goes. */
function attachFrameRedirections(commands) {
  for (const command of commands) {
    if (command.frame !== null && command.classification.frameOps.some(({ op }) => op === 'close')) command.frame.outputStays = command.pipesToNext !== true && writesPlainly(command);
    const inputs = [];
    for (const [index, item] of command.entries()) {
      const redirection = inputRedirection(command, index, item);
      if (redirection !== null) inputs.push(redirection);
    }
    const closes = command.classification.frameOps.some((operation) => operation.op === 'close');
    const frame = command.closedSubshell ?? (closes ? command.frame : null);
    if (frame === null || frame === undefined) continue;
    frame.pipes = command.pipesToNext === true;
    if (inputs.length > 0) frame.inputs = [...(frame.inputs ?? []), ...inputs];
    if (command.readsFrom !== -1) frame.readsFrom = command.readsFrom;
    frame.outputs = outputRedirections(command);
    if (command.pipesToNext === true && !frame.outputs.has(1)) frame.outputs.set(1, null);
  }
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
        stripTabs: operator.stripTabs,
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

/** The places of `function` where it starts a command. As an argument, as in `echo function main {`, it is a plain word. */
function functionKeywords(tokens) {
  const places = new Set();
  let startsCommand = true;
  for (const [index, token] of tokens.entries()) {
    if (token.type === 'operator') {
      startsCommand = !REDIRECTION_OPERATORS.has(token.operator);
      continue;
    }
    const text = unquotedStaticWordText(token);
    if (startsCommand && text === 'function') places.add(index);
    startsCommand &&= RESERVED_COMMAND_PREFIXES.has(text);
  }
  return places;
}

/** Names the script defines as functions, which then hide the programs of that name. */
function definedFunctionNames(tokens) {
  const names = new Set();
  const keywords = functionKeywords(tokens);
  for (let index = 0; index < tokens.length; index += 1) {
    const name = staticWordText(tokens[index].type === 'word' ? tokens[index] : null);
    if (name === null) continue;
    if (keywords.has(index) && tokens[index + 1]?.type === 'word') names.add(staticWordText(tokens[index + 1]));
    if (tokens[index + 1]?.operator === '(' && tokens[index + 2]?.operator === ')') names.add(name);
  }
  return names;
}

// Bash takes almost any word as the name of a function, such as my-func, ns::f or a/b.
const FUNCTION_NAME_RE = /^[^\s"'`\\$=*?![\]{}<>|&;()]+$/;

function collectFunctionBodyWords(tokens, functionBraces) {
  const marked = new Map();
  const keywords = functionKeywords(tokens);
  let bodyName = null;
  const wordText = (token) => (token !== undefined && token.type === 'word' ? staticWordText(token) : null);
  const newline = (token) => token !== undefined && token.type === 'operator' && token.operator === 'newline';
  const unquotedWord = (token, value) => (
    token !== undefined &&
    token.type === 'word' &&
    token.hadQuote !== true &&
    token.hadEscape !== true &&
    staticWordText(token) === value
  );
  function functionBrace(index) {
    let name = wordText(tokens[index]);
    let cursor = -1;
    if (keywords.has(index)) {
      cursor = index + 1;
      while (newline(tokens[cursor])) cursor += 1;
      name = wordText(tokens[cursor]);
      if (name === null) return -1;
      cursor += 1;
      if (tokens[cursor]?.operator === '(' && tokens[cursor + 1]?.operator === ')') cursor += 2;
    } else if (
      name !== null &&
      FUNCTION_NAME_RE.test(name) &&
      tokens[index + 1]?.operator === '(' &&
      tokens[index + 2]?.operator === ')'
    ) {
      cursor = index + 3;
    }
    if (cursor === -1) return -1;
    while (newline(tokens[cursor])) cursor += 1;
    if (!unquotedWord(tokens[cursor], '{')) return -1;
    functionBraces?.add(tokens[cursor]);
    bodyName = name;
    return cursor;
  }

  for (let index = 0; index < tokens.length; index += 1) {
    const cursor = functionBrace(index);
    if (cursor === -1) continue;
    const bodies = [{ name: bodyName }];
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
        const nested = functionBraces && atCommandPosition && !skipRedirectionTarget ? functionBrace(end) : -1;
        if (skipRedirectionTarget) {
          skipRedirectionTarget = false;
        } else if (nested !== -1) {
          // A nested function's locals stop at its own closing brace.
          end = nested;
          bodies.push({ name: bodyName });
          continue;
        } else if (atCommandPosition && unquotedWord(token, '{')) {
          bodies.push(bodies.at(-1));
          atCommandPosition = true;
        } else if (atCommandPosition && unquotedWord(token, '}')) {
          bodies.pop();
          atCommandPosition = false;
          if (bodies.length === 0) break;
        } else if (atCommandPosition && ['then', 'do', 'else', 'elif', 'while', 'until', 'if', 'time', '!'].includes(text)) {
          atCommandPosition = true;
        } else {
          atCommandPosition = false;
        }
        marked.set(token, bodies.at(-1));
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
  return NUMBER_PATTERN_RE.test(pattern) && isAnchored(pattern);
}

/** True when both ends of a regex with ^ and $ belong to all of it. */
function isAnchored(pattern) {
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
 * finds to be a number, when it is true and when it is false. `matches` can be another check of the pattern.
 */
function numberTest(words, matches) {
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
    if (staticWordText(operator) !== '=~' || !matches(pattern)) continue;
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
    // {NAME}< opens a free descriptor and stores its number in NAME.
    for (const [place, item] of command.entries()) {
      const fd = item.type === 'redirection-operator' ? redirectionFdBefore(command, place) : null;
      if (typeof fd === 'string') add(fd.slice(1, -1));
    }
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
export function commandBlocks(commands) {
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
function numberGuards(commands, writes, blocks, matchesAt = () => matchesNumber) {
  const steps = new Map();
  const isPlain = (command) => command.every((item) => item.type === 'word');
  const wordsOf = (command) => command.filter((item) => item.type === 'word').map((item) => item.word);
  const tests = commands.map((command, index) => (isPlain(command) ? numberTest(wordsOf(command), matchesAt(index)) : { whenTrue: [], whenFalse: [] }));
  if (!tests.some((found) => found.whenTrue.length + found.whenFalse.length > 0)) return steps;
  if (blocks === undefined) blocks = commandBlocks(commands);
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
    const [operator, target] = commands[index].slice(-2);
    const toDescriptor = operator?.token?.operator === '>&' && /^\d$/.test(staticWordText(target?.word) ?? '') && isPlain(commands[index].slice(0, -2));
    return toDescriptor && isEnd(index) ? index : -1;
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

// A regex for [[ ]] that only lets letters, digits and signs through that mean nothing to a shell.
// In bash, ^ and $ are the ends of the whole text there, also when it has line breaks.
const PLAIN_PATTERN_RE = new RegExp(String.raw`^\^(?:\[${SAFE_SET}\]|\\[-./+@:,%_]|[\w/@%:,-]|[+*?()|]|\{[\d,]+\})+\$$`);

/**
 * Like numberGuards, for tests such as `[[ "$V" =~ ^[0-9.]+$ ]]` that only let plain text through.
 * The pattern can be in a name that has one fixed value.
 */
function plainGuards(commands, writes, blocks, script) {
  if (blocks === null || blocks === undefined) return new Map();
  const fixedPattern = (name, test) => {
    const entry = writes.names.get(name);
    const [place] = entry?.places ?? [];
    if (entry?.count !== 1 || !(place < test) || writes.unknown.installs || isWritten(writes.unknown, 0, test) || isWritten(entry, place + 1, test)) return '';
    const command = commands[place];
    if (!command.classification.assignmentOnly || command.conditional || command.ownShell || command.inFunctionBody) return '';
    let around = blocks[test];
    while (around !== blocks[place] && (around?.statement ?? null) !== null) around = around.statement.outer;
    const word = command.map((item) => item.word).find((given) => given !== undefined && assignmentInfo(given)?.name === name);
    return around === blocks[place] && assignmentInfo(word).appends !== true ? staticWordText(word)?.slice(name.length + 1) ?? '' : '';
  };
  return numberGuards(commands, writes, blocks, (index) => (words) => {
    if (words.length === 0) return false;
    const [part] = words[0].parts;
    const isName = words.length === 1 && words[0].parts.length === 1 && isWholeValue(part) && part.quoted === 'unquoted';
    const pattern = isName ? fixedPattern(part.name, index) : script.slice(words[0].start, words.at(-1).end);
    return PLAIN_PATTERN_RE.test(pattern) && isAnchored(pattern);
  });
}

/** True when a word only holds fixed text and values that were found to be numbers. */
function isNumberWord(word, state) {
  return word.parts.every((part) => {
    // These characters stand for an expression when the outputs of a script are read.
    if (part.name === undefined) return part.kind === 'literal' && !/[\ue000-\uf8ff]/.test(part.text);
    const provenance = state.get(part.name);
    return part.assigns !== true && (provenance === undefined || (provenance.number === true && isWholeValue(part)));
  });
}

const LOOPS = new Set(['for', 'select', 'until', 'while']);

function joinArrayAssignments(tokens) {
  const joined = [];
  let changed = false;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    const open = tokens[index + 1];
    if (token.type !== 'word' || assignmentInfo(token) === null || open?.type !== 'operator' || open.operator !== '(' || token.end !== open.start) {
      joined.push(token);
      continue;
    }
    const words = [];
    let close = -1;
    for (let cursor = index + 2; cursor < tokens.length; cursor += 1) {
      const inner = tokens[cursor];
      if (inner.type === 'operator' && inner.operator === ')') {
        close = cursor;
        break;
      }
      if (inner.type === 'operator' && inner.operator === 'newline') continue;
      if (inner.type !== 'word') break;
      words.push(inner);
    }
    if (close === -1) {
      joined.push(token);
      continue;
    }
    const closeToken = tokens[close];
    const trailing = tokens[close + 1];
    if (trailing?.type === 'word' && trailing.start === closeToken.end) {
      const pieces = [open, ...words, closeToken, trailing];
      const parts = [...token.parts];
      let cursor = token.end;
      for (const piece of pieces) {
        if (piece.start > cursor) {
          parts.push(makeLiteral(' '.repeat(piece.start - cursor), cursor, piece.start));
        }
        if (piece.type === 'operator') parts.push(makeLiteral(piece.operator, piece.start, piece.end));
        else parts.push(...piece.parts);
        cursor = piece.end;
      }
      const scalar = {
        ...token,
        end: trailing.end,
        parts,
        hadQuote: token.hadQuote || words.some((word) => word.hadQuote) || trailing.hadQuote,
        hadEscape: token.hadEscape || words.some((word) => word.hadEscape) || trailing.hadEscape,
      };
      scalar.text = renderedWord(scalar);
      joined.push(scalar);
      changed = true;
      index = close + 1;
      continue;
    }
    joined.push({
      ...token,
      end: closeToken.end,
      parts: [...token.parts, ...words.flatMap((word) => word.parts)],
      arrayAssignment: true,
      arrayElements: words,
    });
    changed = true;
    index = close;
  }
  return changed ? joined : tokens;
}

/**
 * Read the pattern lists of `case` statements before simple commands are cut.
 * In shell grammar the bar joins alternative patterns there; it is not a pipe,
 * and the parenthesis ends the pattern list instead of a subshell. Pattern
 * words stay in the token stream so command substitutions in them are still
 * analyzed, but they are marked because parameter expansion in a pattern does
 * not split words and never supplies a command name.
 */
function operatorAsCasePatternWord(token) {
  const word = {
    type: 'word',
    start: token.start,
    end: token.end,
    parts: [makeLiteral(token.operator, token.start, token.end)],
    hadQuote: false,
    hadEscape: false,
    casePattern: true,
  };
  word.text = token.operator;
  return word;
}

function markCasePatterns(tokens) {
  tokens = tokens.slice();
  const stack = [];
  let atCommandPosition = true;
  let skipRedirectionTarget = false;
  const top = () => stack[stack.length - 1];
  const wordText = (token) => (token.type === 'word' ? unquotedStaticWordText(token) : null);

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    let state = top();

    if (state?.mode === 'header') {
      if (token.type === 'operator' && token.operator === 'newline') continue;
      if (token.type === 'word') {
        if (!state.sawSubject) {
          state.sawSubject = true;
          token.caseSubject = true;
          continue;
        }
        if (wordText(token) === 'in') {
          state.mode = 'pattern-start';
          continue;
        }
      }
      // Not a case statement the shell would accept. Read the rest normally.
      stack.pop();
      atCommandPosition = false;
      continue;
    }

    if (state?.mode === 'pattern-start') {
      if (token.type === 'operator' && token.operator === 'newline') continue;
      if (token.type === 'word' && wordText(token) === 'esac') {
        stack.pop();
        atCommandPosition = false;
        continue;
      }
      if (token.type === 'operator' && token.operator === '(') {
        tokens[index] = operatorAsCasePatternWord(token);
        state.mode = 'pattern';
        state.patternDepth = 0;
        continue;
      }
      if (token.type === 'word') {
        state.mode = 'pattern';
        state.patternDepth = 0;
      } else {
        stack.pop();
      }
    }

    state = top();
    if (state?.mode === 'pattern') {
      if (token.type === 'word') {
        token.casePattern = true;
        continue;
      }
      if (token.type === 'operator' && token.operator === '|') {
        tokens[index] = operatorAsCasePatternWord(token);
        continue;
      }
      if (token.type === 'operator' && token.operator === '(') {
        state.patternDepth += 1;
        tokens[index] = operatorAsCasePatternWord(token);
        continue;
      }
      if (token.type === 'operator' && token.operator === ')') {
        if (state.patternDepth > 0) {
          state.patternDepth -= 1;
          tokens[index] = operatorAsCasePatternWord(token);
        } else {
          tokens[index] = { ...token, operator: ';' };
          state.mode = 'body';
          atCommandPosition = true;
        }
        continue;
      }
      // A malformed pattern. Leave the rest of the script as plain commands.
      stack.pop();
      atCommandPosition = true;
      continue;
    }

    if (token.type === 'word') {
      const text = wordText(token);
      if (atCommandPosition && text === 'case') {
        stack.push({ mode: 'header', sawSubject: false });
        atCommandPosition = false;
        continue;
      }
      if (atCommandPosition && text === 'esac' && state !== undefined) {
        stack.pop();
        atCommandPosition = false;
        continue;
      }
      if (skipRedirectionTarget) {
        skipRedirectionTarget = false;
        continue;
      }
      if (atCommandPosition && assignmentInfo(token) === null && !RESERVED_COMMAND_PREFIXES.has(text) && text !== 'case') {
        atCommandPosition = false;
      }
      continue;
    }

    if (token.type !== 'operator') continue;
    if (REDIRECTION_OPERATORS.has(token.operator)) {
      skipRedirectionTarget = true;
      continue;
    }
    if ((token.operator === ';;' || token.operator === ';') && state?.mode === 'body') {
      const joined = token.operator === ';;' || tokens[index + 1]?.operator === '&' && tokens[index + 1].start === token.end;
      if (joined) {
        state.mode = 'pattern-start';
        if (tokens[index + 1]?.operator === '&' && tokens[index + 1].start === token.end) {
          tokens[index + 1] = { ...tokens[index + 1], operator: ';' };
        }
      }
    }
    if (SEPARATOR_OPERATORS.has(token.operator) || token.operator === '|' || token.operator === '&&' || token.operator === '||') {
      atCommandPosition = true;
    }
  }
  return tokens;
}

function splitSimpleCommands(tokens, bashArrays = false) {
  tokens = markCasePatterns(joinArrayAssignments(tokens));
  const hasArrays = bashArrays && tokens.some((token) => token.arrayAssignment);
  const commands = [];
  let current = [];
  let pendingRedirection = null;
  let conditional = false;
  let pipeline = false;
  let continuationOperator = null;
  let frameOverflow = false;
  // The ( ) that ended right in front of this command. Only redirections can belong to it.
  let closedSubshell = null;
  const frames = [];
  let loops = 0;
  const functionBraces = hasArrays ? new Set() : null;
  const functionBodyWords = collectFunctionBodyWords(tokens, functionBraces);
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
      let functionBody = null;
      for (const item of current) {
        const found = item.word === undefined ? undefined : functionBodyWords.get(item.word);
        if (found !== undefined) {
          functionBody = found;
          break;
        }
      }
      const inFunctionBody = functionBody !== null;
      const uncertainContext =
        uncertainFramePresent() ||
        inFunctionBody ||
        conditional ||
        pipeline ||
        options.pipeline === true ||
        options.async === true;
      const opensControl = classification.frameOps.some((operation) => operation.op === 'open' && operation.kind !== 'group');
      current.classification = classification;
      current.conditional = conditional;
      current.executionCertain = !uncertainContext && !opensControl;
      current.groupFrame = innermostGroup();
      current.appliesGroupBuffers = [];
      current.pipesToNext = options.pipeline === true;
      current.inFunctionBody = inFunctionBody;
      current.functionBody = functionBody;
      current.inLoop = loops > 0 || classification.frameOps.some((operation) => LOOPS.has(operation.kind));
      current.pipedFrom = pipeline ? { start: pipelineStart, end: lastPipe } : null;
      current.readsFrom = options.readsFrom ?? -1;
      current.startsProcessSubstitution = options.processSubstitution === true;
      current.frame = frames[frames.length - 1] ?? null;
      current.closedSubshell = words.length === 0 ? closedSubshell : null;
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
            const frame = { type: 'G', inherited: uncertainContext || opensControl, clears: new Set(), apply: false, openedAt: commands.length - 1, parentGroup: innermostGroup(), pipelineStart: start, ownShell: pipeline };
            pushFrame(frame);
            openedGroups.push(frame);
          } else {
            pushFrame({ type: 'C', kind: operation.kind, openedAt: commands.length - 1, pipelineStart: start, ownShell: pipeline });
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
    closedSubshell = null;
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
      // In `function f { local files=(...)`, no () separates the header
      // from the declaration. Give the body the same boundary as f() { ... }.
      if (functionBraces?.has(token) && unquotedStaticWordText(current.at(-2)?.word) === 'function') finish();
      if (pendingRedirection !== null) {
        current.push({ type: 'redirection-target', operator: pendingRedirection, word: token });
        pendingRedirection = null;
      } else {
        current.push({ type: 'word', word: token });
      }
      continue;
    }
    if (REDIRECTION_OPERATORS.has(token.operator)) {
      // A descriptor next to the operator belongs to the redirection.
      const before = current[current.length - 1];
      if (before?.type === 'word' && before.word.end === token.start && /^(?:\d+|\{[A-Za-z_]\w*\})$/.test(unquotedStaticWordText(before.word) ?? '')) before.type = 'redirection-fd';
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
      finish({
        readsFrom: joined === '<' && pendingRedirection === '<' ? index : -1,
        processSubstitution: joined === '<' || joined === '>',
      });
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
        closedSubshell = closed;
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

// Copies have a limit of their own. Behind it they are not followed, and the rest of the script is still read.
const MAX_COPIED_FILES = 500;
const MAX_COPY_WORK = 100000;

/** What is left of that limit for the whole script. */
function copyBudget(context) {
  if (!context.budget) return { remaining: MAX_COPY_WORK, files: MAX_COPIED_FILES };
  return (context.budget.copies ??= { remaining: MAX_COPY_WORK, files: MAX_COPIED_FILES });
}

/** The fixed texts of a piece of a path with `*`, `?` or `[a-z]` between them. */
const globTexts = (piece) => piece.split(/\*|\?|\[[^\]]{0,100}\]/);

/** True when such a piece can stand for a name. `?` and `[a-z]` count like `*`. */
function fitsName(texts, name) {
  if (texts.length === 1) return texts[0] === name;
  const last = texts.at(-1);
  if (!name.startsWith(texts[0])) return false;
  let from = 0;
  for (const text of texts.slice(0, -1)) {
    const at = name.indexOf(text, from);
    if (at === -1) return false;
    from = at + text.length;
  }
  return name.length - last.length >= from && name.endsWith(last);
}

/**
 * What the script wrote into files. A write counts for the path of the file,
 * and also for its name as it is written: behind a `cd` the same name can
 * still be the same file. A nested script starts from the files around it.
 */
class WrittenFiles {
  constructor(outer = null) {
    this.outer = outer;
    // The names that a new shell gets. Like the folder, a subshell keeps its changes to itself.
    // `unsure` has those of functions whose call is not followed. No `export -n` takes them back.
    this.exported = { names: new Set(), unsure: new Set(), outer: outer?.folder.exported ?? null };
    this.folder = { ...(outer?.folder ?? START_FOLDER), exported: this.exported };
    this.fixedValue = outer?.fixedValue;
    this.byName = new Map();
    this.byPath = new Map();
    this.textByPath = new Map();
  }

  isExported(name) {
    for (let scope = this.folder.exported; scope !== null; scope = scope.outer) if (scope.names.has(name) || scope.unsure?.has(name)) return true;
    return false;
  }

  /** The fixed text of a file, as pieces that point to the one before. */
  text(name) {
    for (const path of new Set([this.path(name), this.unresolved(name)])) {
      let files = this;
      while (files !== null && !files.textByPath.has(path)) files = files.outer;
      if (files !== null) return files.textByPath.get(path);
    }
    return null;
  }

  /**
   * The files that a name with `*` in it, or a folder, brings along: what they
   * hold, and their names behind the last piece of it. `target` is the new place.
   */
  below(name, target, isRecursive, limit) {
    const path = this.path(name);
    // cp does not copy a folder into itself.
    const ownFolder = `${this.path(target)}/`;
    const pattern = path === '' ? [] : path.split('/').map(globTexts);
    const hasGlob = pattern.some((texts) => texts.length > 1);
    const found = new Map();
    for (let files = this; files !== null; files = files.outer) {
      for (const known of [files.byPath, files.textByPath]) {
        if (!spendBudget(limit, known.size)) return [];
        for (const key of known.keys()) {
          if (limit.files === 0) return [...found.values()];
          const pieces = key.split('/');
          const isFile = pieces.length === pattern.length;
          if (found.has(key) || key.startsWith(ownFolder) || (isFile ? !hasGlob : pieces.length < pattern.length || !isRecursive || (pattern.length === 0 && /^(?:$|~|\.\.|\u0000)/.test(pieces[0]))) || !pattern.every((texts, index) => fitsName(texts, pieces[index]))) continue;
          let holder = this;
          while (holder !== null && !holder.textByPath.has(key)) holder = holder.outer;
          limit.files -= 1;
          found.set(key, { use: this.at(key), text: holder?.textByPath.get(key) ?? null, named: pieces.slice(Math.max(0, pattern.length - 1)), inside: pieces.slice(pattern.length) });
        }
      }
    }
    return [...found.values()];
  }

  /** True when a write that surely ran left a file with fixed text there. */
  isFixed(name) {
    const entry = this.entry(this.path(name));
    return entry !== undefined && entry.use === undefined && entry.doubt === '' && this.doubt(name) === '';
  }

  setText(name, piece) {
    this.textByPath.set(this.unresolved(name), piece);
    this.textByPath.set(this.path(name), piece);
  }

  named(name) {
    return this.byName.has(name) ? this.byName.get(name) : this.outer?.named(name);
  }

  entry(path) {
    return this.byPath.has(path) ? this.byPath.get(path) : this.outer?.entry(path);
  }

  at(path) {
    return this.entry(path)?.use;
  }

  path(name) {
    return filePath(this.folder.path, looseName(knownName(name, this.fixedValue)), this.fixedValue);
  }

  /**
   * The path with the variables as they are written. A write counts for this
   * one as well, as the value is not known in each place that uses the file.
   */
  unresolved(name) {
    return filePath(this.folder.path, looseName(name), this.fixedValue);
  }

  /**
   * Empty when the path of a name surely says which file it is. `link/../f.sh`
   * can be another file, and so can a name behind a `cd` that may not have
   * run. Then an overwrite does not count for the other names of the file.
   */
  doubt(written) {
    const name = knownName(written, this.fixedValue);
    return /(?:^|\/)\.\.(?:\/|$)/.test(name) || (this.folder.unsure && !name.startsWith('/')) ? name : '';
  }

  /** The text of the file that a program run by its path starts. */
  run(name) {
    const path = this.path(name);
    const written = this.entry(this.unresolved(name));
    // What was written to the same path is known there, also when it is gone again.
    return written === undefined || written.path === path ? this.at(path) : strongerUse(this.at(path), written.use);
  }

  get(name) {
    const path = this.path(name);
    const written = this.named(looseName(name));
    const kept = this.entry(path)?.kept;
    const use = this.run(name);
    return written === undefined || (written.path === path && kept !== true) ? use : strongerUse(use, written.use);
  }

  set(name, use) {
    const path = this.path(name);
    this.byName.set(looseName(name), { path, use });
    const doubt = this.doubt(name);
    if (this.unresolved(name) !== path) this.setPath(this.unresolved(name), path, use, doubt);
    this.setPath(path, path, use, doubt);
  }

  setPath(key, path, use, doubt) {
    const old = this.entry(key);
    const replaces = old?.use === undefined || old.doubt === doubt;
    // If this may be another file, the names from before keep their text.
    const kept = (!replaces && use === undefined) || (old?.kept === true && doubt !== '');
    this.byPath.set(key, replaces || use === undefined ? { use, doubt, kept, path } : { use: strongerUse(old.use, use), doubt: null, kept, path });
  }

  /** Files outlive the substitution or the shell that wrote them. Whether that one ran is not known. */
  passOn(context) {
    if (!chargeAnalysisWork(context, this.byPath.size + this.textByPath.size)) return;
    for (const [path, piece] of this.textByPath) if (piece !== null) this.outer?.textByPath.set(path, piece);
    for (const [key, { use, doubt, path }] of this.byPath) {
      const old = this.outer?.entry(key);
      if (use !== undefined) this.outer?.byPath.set(key, { path, use: strongerUse(old?.use, use), doubt: old?.use === undefined || old.doubt === doubt ? doubt : null, kept: old?.kept });
    }
  }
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
    this.ownArrays = new Map();
    this.files = new WrittenFiles(outer?.files);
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

  getArray(name) {
    if (this.ownArrays.has(name)) return this.ownArrays.get(name);
    return this.outer?.getArray?.(name);
  }

  arrayNames() {
    const names = new Set(this.outer?.arrayNames?.() ?? []);
    for (const [name, model] of this.ownArrays) {
      if (model === undefined) names.delete(name);
      else names.add(name);
    }
    return [...names];
  }

  setArray(name, model) {
    this.ownArrays.set(name, model);
  }

  getFile(name) {
    return this.files.get(name);
  }

  setFile(name, use) {
    this.files.set(name, use);
  }

  deleteFile(name) {
    this.files.set(name, undefined);
  }

  delete(name) {
    if (this.outer === null) {
      this.own.delete(name);
      this.ownArrays.delete(name);
    } else {
      this.own.set(name, undefined);
      this.ownArrays.set(name, undefined);
    }
  }
}

/** The state as it was before the current command, while that command changes it. */
class PreCommandState {
  constructor(state) {
    this.state = state;
    this.files = state.files;
    this.previous = new Map();
  }

  /** Call before the command changes a name. */
  keep(name) {
    if (!this.previous.has(name)) this.previous.set(name, this.state.get(name));
  }

  get(name) {
    return this.previous.has(name) ? this.previous.get(name) : this.state.get(name);
  }

  getFile(name) {
    return this.state.getFile?.(name);
  }
}

/** Names that are tainted now or were before the current command. */
function stateWithLiveAssignments(preCommandState, state) {
  return {
    get: (name) => state.get(name) ?? preCommandState.get(name),
    getFile: (name) => state.getFile?.(name) ?? preCommandState.getFile?.(name),
    files: state.files,
  };
}

/** Text that was found to be a number or that a command quoted for the shell is weaker than the text as it is. */
function useRank(use) {
  if (use === null || use === undefined) return 0;
  if (use.level !== 'full') return 1;
  return use.shellQuoted === true || use.provenance.number === true ? 2 : 3;
}

/** A use of the attacker's own text wins over a use of a plain lookup result, and what is known wins over a guess. */
function strongerUse(left, right) {
  const more = useRank(right) - useRank(left);
  if (more !== 0 || right === null || right === undefined) return more > 0 ? right : left;
  if (left?.guessed === true) return right;
  const isMarked = left !== right && right.guessed !== true && (left?.plain === true || left?.oneLine === true);
  return isMarked ? { ...left, plain: left.plain === true && right.plain === true, oneLine: left.oneLine === true && right.oneLine === true } : left;
}

const QUIET_COMMANDS = new Set(['[', '[[', '((', 'test', ':', 'true', 'false', 'exit', 'return']);
const DIGEST_COMMANDS = new Set(['cksum', 'md5sum', 'sha1sum', 'sha256sum', 'sha512sum', 'shasum', 'wc']);
const ARGUMENT_COPIES = new Set(['echo', 'printf']);
// Programs that print the text they get, often shortened or in another form.
const TEXT_PROGRAMS = new Set(['basename', 'dirname', 'fold', 'iconv', 'jq', 'paste', 'perl', 'rev', 'xargs']);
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
  // A star supplies width or precision from an argument. A length modifier
  // such as the l in %ld still leaves the final letter as the conversion.
  const conversions = format.replaceAll('%%', '').match(/%[-+ 0-9.#*]*l?./gs) ?? [];
  if (conversions.every((text) => /[diouxXeEfFgGaA]$/.test(text))) return 'plain';
  // Quotes in the format would end the ones that %q writes.
  return conversions.every((text) => /[diouxXeEfFgGaAq]$/.test(text)) && !/["'`]/.test(format) ? 'quoted' : 'arguments';
}

/**
 * What a command does with attacker text it gets: `plain` prints a number, a
 * hash or a fixed word instead of it, `arguments` and `input` copy it from
 * there, `quoted` prints it quoted for a shell. Any other command can print the
 * text, so it counts as `other`.
 */
export function commandOutputKind(command, words, context, uses, state) {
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

/** True for a program that surely prints the text it gets. Most others print something of their own. */
export function printsItsText(command) {
  return TEXT_PROGRAMS.has(command.classification.candidates[0]?.baseName);
}

/**
 * What a filter does to `plain` text, which has no sign that a shell reads, and to
 * `oneLine` text: true or false when it decides that, undefined when it leaves it.
 */
export function filterEffect(command, words) {
  const { baseName, effectiveIndex } = command.classification.candidates[0] ?? {};
  const args = words.slice(effectiveIndex + 1).map(staticWordText);
  const none = { plain: false, oneLine: false };
  if (args.includes(null)) return none;
  const options = args.filter((text) => /^-[A-Za-z]+$/.test(text)).join('');
  const [first = '', second, ...others] = args.filter((text) => !/^-[A-Za-z]+$/.test(text));
  const isExtended = /[EPr]/.test(options);
  switch (baseName) {
    case undefined: return {};
    case 'cat': case 'sort': case 'tac': case 'uniq': return second === undefined ? {} : { oneLine: false };
    case 'cut': return args.some((text) => text.startsWith('--o')) ? none : {};
    case 'head': case 'tail': return /^(?:-n ?|--lines[= ]|-)1(?: [^- ]+)?$/.test(args.join(' ')) ? { oneLine: true } : {};
    case 'awk': return args.length === 1 && /^\{ *print \$\w+;? *\}$/.test(first) ? {} : none;
    case 'grep': {
      if (!options.includes('o') && !args.some((text) => text.startsWith('--o'))) return {};
      const isPlain = second === undefined && /^[-EPiohwe]*$/.test(options) && SAFE_GREP_RE.test(first) && (isExtended || !/[+?(){}|]/.test(first));
      return { plain: isPlain || undefined, oneLine: false };
    }
    case 'sed': {
      if (second !== undefined || !/^[-Ere]*$/.test(options) || !PLAIN_SED_RE.test(first)) return none;
      const repeated = SAFE_SED_RE.exec(first);
      // Without -E a plus stands for itself, and with it the backslash does that.
      return repeated !== null && (repeated[2] ?? '*') !== (isExtended ? '\\+' : '+') ? { plain: true } : {};
    }
    case 'tr': {
      if (others.length > 0 || !/^[-cCds]*$/.test(options)) return none;
      const isPlain = second === undefined || second === '-' || SAFE_TR_RE.test(second);
      if (/c/i.test(options)) return SAFE_TR_RE.test(first) && isPlain && options.includes('d') === (second === undefined) ? { plain: true, oneLine: true } : none;
      const isJoined = /\\n|\n|\[:space:\]/.test(first) && (options.includes('d') || /^ +$/.test(second) || (second !== undefined && isPlain));
      return isPlain || isJoined ? { oneLine: isJoined || undefined } : none;
    }
    default: return none;
  }
}

/** True when echo or printf adds no line break in front of or between these values. */
function printsOneLine(words, { baseName, effectiveIndex }) {
  return (baseName !== 'printf' || words.length - effectiveIndex <= 3) &&
    words.every((word) => word.parts.every((part) => part.kind !== 'literal' || !/\n|\\n(?!$)/.test(part.kept ?? part.text)));
}

/** True when error text, which can repeat an argument, joins the output. */
function mergesErrorOutput(tokens) {
  return tokens.some((token, index) => {
    const next = tokens[index + 1];
    if (token.operator === '>&') return !/^2-?$/.test(staticWordText(next) ?? '');
    if (token.type !== 'operator' || next?.type !== 'operator' || next.operator !== '&' || next.start !== token.end) return false;
    return token.operator === '|' || (token.operator === '>' && staticWordText(tokens[index + 2]) !== '2');
  });
}

/** The strongest tainted use in some word parts, with the level it leaves in a copy. */
export function strongestUse(parts, state, context, depth) {
  let found = null;
  let incomplete = false;
  for (const part of parts) {
    if (!chargeAnalysisWork(context, 1)) return { found, incomplete: true };
    if (part.name !== undefined) {
      const provenance = state.get(part.name);
      const use = { part, provenance, level: provenance?.weak === true ? 'weak' : 'full' };
      if (context.outputs !== undefined && provenance !== undefined) {
        const isKept = part.arrayOperation !== true || part.cuts === true;
        use.plain = part.safe === true || (provenance.plain === true && isKept);
        use.oneLine = part.safe === true || (provenance.oneLine === true && isKept && (part.arraySubscript ?? null) === null);
      }
      if (provenance !== undefined) found = strongerUse(found, use);
    } else if (part.kind === 'literal') {
      const provenance = context.outputs?.marked(part.text);
      if (provenance !== undefined) found = strongerUse(found, { part, provenance, level: 'full' });
    } else if (part.kind === 'substitution' && depth < 8) {
      // A name in arithmetic is reported there. What a command prints into it is not.
      const nested = part.arithmetic === true
        ? strongestUse(part.tokens.flatMap((token) => token.parts ?? []).filter((inner) => inner.kind === 'substitution'), state, context, depth + 1)
        : outputTaint(part, state, context, depth + 1);
      found = strongerUse(found, nested.found);
      incomplete ||= nested.incomplete;
    }
    if (useRank(found) === 3 && found.guessed !== true && found.plain !== true && found.oneLine !== true) break;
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
const PLAIN_LIST_OPERATORS = new Set(['newline', ';', '&&', '||', '|', '<', '>', '>>', '>|', '<>', '<&', '>&']);

/**
 * The commands of a substitution when it is a plain list of pipelines, or null.
 * A group, a loop, a function, a background command or text that was not read
 * to its end can move input around in ways that are not followed here.
 */
function plainCommands(tokens, context, arithmetic) {
  // In arithmetic we only report a direct copy. A group or if can make one
  // too, unless its output is redirected or a pipeline transforms it.
  const groups = arithmetic && !tokens.some((token) => token.operator === '|');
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
    if (groups && token.operator === '(' && ['<', '>'].includes(beside(index - 1))) return null;
    if (groups && (token.operator === '(' || token.operator === ')')) continue;
    if (!PLAIN_LIST_OPERATORS.has(token.operator)) return null;
  }
  const commands = splitSimpleCommands(tokens);
  for (const command of commands) {
    const { frameOps } = command.classification;
    if (groups && (command.inFunctionBody || command.closedSubshell)) return null;
    for (const { op, kind } of frameOps) {
      if (!groups || !['group', 'if', 'fi'].includes(kind)) return null;
      if (op === 'close' && command.some((item) => item.type === 'redirection-target')) return null;
    }
  }
  return commands;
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

/** Whether the parts of a word hold a command substitution, also inside arithmetic. */
function runsCommand(parts) {
  return parts.some((part) => runsCommand([...(part.commands ?? []), ...(part.subscriptCommands ?? [])]) || (part.kind === 'substitution' &&
    (part.arithmetic !== true || part.tokens.some((token) => runsCommand(token.parts ?? [])))));
}

/**
 * How attacker text reaches the output of one command substitution. It counts
 * as the attacker's own text unless the whole substitution was understood and
 * every command that gets the text prints something of its own.
 */
function outputTaint({ tokens, unread }, outer, context, depth, arithmetic = false) {
  let state = outer;
  let moved = null;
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
  const commands = unread === true ? null : plainCommands(tokens, context, arithmetic);
  if (commands === null) {
    if (strongest === null) return { found: null, incomplete };
    const fixed = unread !== true && printsFixedWords(tokens, context);
    return { found: { ...strongest, level: fixed ? 'weak' : 'full', derived: true, guessed: !fixed && context.outputs !== undefined }, incomplete };
  }

  let found = null;
  let piped = null;
  const mixed = mergesErrorOutput(tokens);
  // Keep a file write when a later command could read it back, as in
  // $(echo "$T" > file; cat file) or echo "$(cat file)". No path resolution is needed here.
  const lastReader = commands.findLastIndex((command) => {
    const { candidates, identityCertain } = command.classification;
    return !identityCertain || candidates.length !== 1 || !ARGUMENT_COPIES.has(candidates[0].baseName) ||
      context.functionNames?.has(candidates[0].commandName) ||
      command.some(({ word }) => word !== undefined && runsCommand(word.parts));
  });
  for (const [commandIndex, command] of commands.entries()) {
    let fromArguments = null;
    let fromInput = null;
    for (const [index, item] of command.entries()) {
      const use = uses.get(item.word ?? item.token) ?? null;
      if (use === null) continue;
      const hereString = item.type === 'redirection-operator' || isHereStringTarget(command, index, item);
      if (hereString) fromInput = strongerUse(fromInput, item.type === 'redirection-operator' && use.oneLine === true ? { ...use, oneLine: false } : use);
      else fromArguments = strongerUse(fromArguments, item.type === 'word' ? use : { ...use, level: 'full' });
    }
    fromInput = strongerUse(fromInput, piped);
    piped = null;
    const words = command.filter((item) => item.type === 'word').map((item) => item.word);
    fromInput = strongerUse(fromInput, fdInputUseForCommand(command, context));
    fromInput = strongerUse(fromInput, fileInputUse(command, words, state, context));
    fromInput = strongerUse(fromInput, mayReadStdin(command, words, context) ? redirectedFileUse(command, state, context) : null);
    fromArguments = strongerUse(fromArguments, namedUse(command, words, state));
    const { commandName, effectiveIndex } = commandResolution(command.classification);
    if (FOLDER_COMMANDS.has(commandName) && !command.ownShell) {
      // The commands behind it read their files in the new folder.
      moved ??= new WrittenFiles(outer.files);
      moved.folder = folderBehind(command, words, effectiveIndex, moved.folder, moved.fixedValue);
      state = { get: (name) => outer.get(name), getFile: (name) => moved.get(name), files: moved };
    }
    const any = strongerUse(fromArguments, fromInput);
    if (any === null) continue;
    // $(<file) has no command and prints the file.
    const kind = words.length === 0 ? 'input' : commandOutputKind(command, words, context, uses, state);
    let output = { ...any, level: 'full', shellQuoted: kind === 'quoted', derived: true };
    if (kind === 'plain' && !mixed) output = { ...any, level: 'weak' };
    else if (kind === 'arguments') output = fromArguments;
    else if (kind === 'input' && fromArguments === null) output = { ...fromInput, derived: fromInput.derived === true || (words.length > 0 && command.classification.candidates[0].baseName !== 'cat') };
    if (context.outputs !== undefined && output !== null) {
      if (kind === 'plain' || (kind === 'other' && !printsItsText(command))) output = { ...output, guessed: true };
      else {
        const effect = kind === 'arguments' ? { oneLine: printsOneLine(words, command.classification.candidates[0]) ? undefined : false } : filterEffect(command, words);
        output = { ...output, plain: effect.plain ?? output.plain, oneLine: effect.oneLine ?? output.oneLine };
      }
    }
    // Only stdout reaches the substitution or the next stage of a pipe.
    if (!mixed && (kind === 'arguments' || kind === 'input')) {
      const target = stdoutFileTarget(command);
      if (target === null) continue;
      if (target && target.text !== '/dev/stdout' && fdFileNumber(target.text) === null &&
          (PLAIN_TARGETS.has(target.text) || (commandIndex >= lastReader && !target.text.includes('\u0000')))) continue;
    }
    if (command.pipesToNext === true) piped = output;
    else found = strongerUse(found, output);
  }
  found = strongerUse(found, piped);
  // Another command can print a line in front of this text.
  if (found?.oneLine === true && commands.filter((command) => command.pipesToNext !== true).length > 1) found = { ...found, oneLine: false };
  return { found, incomplete };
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

/** One element of a bash array assignment, with the text it is known to hold. */
function arrayElementModel(word, state, context) {
  const scan = strongestUse(word.parts, state, context, 0);
  const countCertain = word.parts.every((part) => {
    if (part.arraySubscript === '@' || part.arraySubscript === '*') return false;
    if (part.kind === 'literal' && part.name === undefined) return true;
    return part.quoted === 'double';
  });
  return {
    word,
    use: scan.found,
    incomplete: scan.incomplete,
    staticText: staticWordText(word),
    countCertain,
  };
}

/** The value behind the `=` of an assignment word as a word of its own. */
export function assignmentValueWord(word, assignment) {
  const valueStart = word.start + assignment.matchLength;
  const parts = [];
  for (const part of word.parts) {
    if (part.end <= valueStart) continue;
    if (part.start < valueStart) {
      if (part.kind !== 'literal') continue;
      parts.push({ ...part, text: part.text.slice(valueStart - part.start), kept: part.kept?.slice(valueStart - part.start), start: valueStart });
      continue;
    }
    parts.push(part);
  }
  return { ...word, start: valueStart, parts };
}

/** A fixed field made when an unquoted array expansion is split. */
function staticArrayPiece(text, sourceWord) {
  const part = makeLiteral(text, sourceWord.start, sourceWord.end);
  return {
    word: { ...sourceWord, parts: [part] },
    use: null,
    incomplete: false,
    staticText: text,
    countCertain: true,
  };
}

/**
 * The array elements one word in `NAME=(...)` makes, or null when word
 * splitting or another array makes their number uncertain. A quoted
 * `${OTHER[@]}` copies exactly the elements that are known about OTHER.
 */
function arrayWordPieces(word, state, scanState, context) {
  const direct = arrayElementModel(word, scanState, context);
  const part = word.parts.length === 1 ? word.parts[0] : null;
  if (part?.kind === 'var' && (part.arraySubscript === null || part.arraySubscript === undefined)) {
    const fixed = context.fixedValue?.(part.name) ?? null;
    if (fixed !== null && part.quoted === 'double') return [staticArrayPiece(fixed, word)];
    if (fixed !== null && part.quoted === 'unquoted' && context.fixedValue?.('IFS') === ' \t\n') {
      if (/^[ \t\n]*$/.test(fixed)) return [];
      return fixed.split(/[ \t\n]+/).filter((piece) => piece !== '').map((piece) => staticArrayPiece(piece, word));
    }
  }
  if (part?.kind !== 'var' || part.arraySubscript !== '@') {
    return direct.countCertain && !direct.incomplete ? [direct] : null;
  }
  if (part.arrayOperation === true) return null;
  const nested = state.getArray(part.name);
  if (nested?.exact !== true) return null;
  const elements = nested.elements.filter((element) => element !== null);
  if (part.quoted === 'double') return elements;
  const pieces = [];
  for (const element of elements) {
    if (element.staticText === null) return null;
    if (!/^[ \t\n]*$/.test(element.staticText)) {
      for (const text of element.staticText.split(/[ \t\n]+/).filter((piece) => piece !== '')) pieces.push(staticArrayPiece(text, element.word));
    }
  }
  return pieces;
}

const MAX_TRACKED_ARRAY_INDEX = 4096;

function explicitArrayElementKey(word) {
  const match = /^\[([^\]]*)\]=/.exec(renderedWord(word));
  if (match === null) return null;
  return {
    subscript: match[1],
    matchLength: match[0].length,
    uncertain: match[1].includes('\u0000') || !/^\d+$/.test(match[1]),
  };
}

function unknownArrayModel(associative = false) {
  return { exact: false, elements: [], associative };
}

function weakenArrayModel(state, name, replaces = false) {
  const model = state.getArray(name);
  if (model?.exact === true || (replaces && model?.split)) state.setArray(name, unknownArrayModel());
}

function weakenAllArrayModels(state) {
  for (const name of state.arrayNames?.() ?? []) weakenArrayModel(state, name);
}

function putArrayElement(elements, index, element) {
  const copy = elements.slice();
  while (copy.length <= index) copy.push(null);
  copy[index] = element;
  return copy;
}

/**
 * The array shape after an assignment, or null for a plain scalar assignment.
 * `exact` means every expansion word is known to make one element in a known
 * place. Holes are null because bash arrays can be sparse.
 */
function arrayModelAfterAssignment(word, state, scanState, context, assignment, mustRun, forceUnknown = false) {
  if (word.arrayAssignment === true) {
    // An append changes an existing array rather than replacing it. Even
    // when every new word is known, the scalar value can become element zero,
    // so only a plain replacement keeps an exact model.
    if (!mustRun || forceUnknown || assignment.appends) return unknownArrayModel(forceUnknown === 'associative');
    let elements = [];
    let nextIndex = 0;
    for (const elementWord of word.arrayElements ?? []) {
      const explicit = explicitArrayElementKey(elementWord);
      if (explicit !== null) {
        if (assignment.appends || explicit.uncertain) return unknownArrayModel();
        const index = Number(explicit.subscript);
        if (index > MAX_TRACKED_ARRAY_INDEX) return unknownArrayModel();
        const pieces = arrayWordPieces(assignmentValueWord(elementWord, explicit), state, scanState, context);
        if (pieces === null || pieces.length !== 1) return unknownArrayModel();
        elements = putArrayElement(elements, index, pieces[0]);
        nextIndex = index + 1;
        continue;
      }
      const pieces = arrayWordPieces(elementWord, state, scanState, context);
      if (pieces === null) return unknownArrayModel();
      for (const piece of pieces) {
        if (nextIndex > MAX_TRACKED_ARRAY_INDEX) return unknownArrayModel();
        elements = putArrayElement(elements, nextIndex, piece);
        nextIndex += 1;
      }
    }
    return { exact: true, elements };
  }

  if (assignment.subscript !== null) {
    // Other elements may still hold words split by an earlier assignment.
    const model = unknownArrayModel(forceUnknown === 'associative');
    if (!model.associative) model.split = state.getArray(assignment.name)?.split;
    return model;
  }

  return null;
}

/** True when an exactly known array still has no tainted element. */
function arrayModelIsClean(model) {
  return model?.exact === true && model.elements.every((element) => element === null || element.use === null);
}

/**
 * What is known about a name after it got a copy of tainted text from a word.
 * `derived` says that a program made the value from that text, and `guessed` that
 * nothing is known about what this program prints. For `plain` and `oneLine` see filterEffect.
 */
function copyProvenance(name, word, { provenance, derived, guessed, plain, oneLine }, weak) {
  return {
    sourceEnv: provenance.sourceEnv,
    original: false,
    copyName: name,
    copyStart: word.start,
    copyEnd: word.end,
    weak,
    derived: derived === true || provenance.derived === true,
    guessed: guessed === true || provenance.guessed === true,
    plain,
    oneLine,
  };
}

/** A name can hold this text or another one, so `plain` and `oneLine` only stay when they are true for both. */
function orText(copy, other) {
  if (other === undefined || other.weak === true || (copy.plain !== true && copy.oneLine !== true)) return copy;
  return { ...copy, plain: copy.plain === true && other.plain === true, oneLine: copy.oneLine === true && other.oneLine === true };
}

// A replacement takes effect immediately inside its branch. Save only the
// names that change. At a join the old split may still reach the next use.
// A subshell or a local declaration also has to put back an absent mark.
function arraySplitScopes(commands, blocks, state) {
  const functionEnds = new Map();
  for (const [index, command] of commands.entries()) {
    if (command.inFunctionBody) functionEnds.set(command.functionBody, index + 1);
  }
  const saved = new Map();
  function save(end, name, split, isolated) {
    if (!saved.has(end)) saved.set(end, new Map());
    const previous = saved.get(end);
    const old = previous.get(name);
    if (old && (old.isolated || !isolated)) return false;
    // A final pipeline or background command can end at the branch join.
    // Its private copy cannot erase a split saved before the branch.
    previous.set(name, { split: old?.split ?? split, isolated });
    return true;
  }
  function enter(index) {
    for (const [name, { split, isolated }] of saved.get(index) ?? []) {
      if (!isolated && !split) continue;
      const model = state.getArray(name);
      if (model?.split !== split) state.setArray(name, { ...unknownArrayModel(), split });
    }
    saved.delete(index);
  }
  function write(index, name, local = false) {
    const command = commands[index];
    const split = state.getArray(name)?.split;
    if (command.ownShell) save(index + 1, name, split, true);
    let frame = command.frame;
    while (frame !== null && !frame.ownShell) frame = frame.parent;
    if (frame !== null) save(frame.closedAt, name, split, true);
    if (local && command.inFunctionBody && save(functionEnds.get(command.functionBody), name, split, true)) {
      if (split) state.setArray(name, unknownArrayModel());
    }
    if (command.executionCertain) return;
    // Plain groups and initial conditions run whenever their parent runs.
    // An elif condition can be skipped, but its writes last through its body.
    let block = blocks?.[index];
    for (let depth = 0; block?.statement && depth < MAX_FRAME_STACK; depth += 1) {
      if (!['{', 'if', 'while', 'until'].includes(block.word)) break;
      const first = commands[block.start];
      if (first.conditional || first.frame?.ownShell || (block.word === '{' && block.end === functionEnds.get(command.functionBody))) break;
      block = block.statement.outer;
    }
    if (block?.statement) save(block.word === 'elif' ? block.statement.closed : block.end, name, split, false);
  }
  return { enter, write };
}

// Bash splits an ordinary unquoted element before storing it. Keep the source
// separate from the strongest use, which might be a different, quoted element.
function splitArraySources(word, assignment, state, scanState, context, builtinAssignment) {
  const sources = new Map();
  const splits = context.fixedValue('IFS') !== '';
  for (const element of word.arrayElements) {
    if (!chargeAnalysisWork(context, element.parts.length)) return null;
    if (explicitArrayElementKey(element) !== null) continue;
    for (const part of element.parts) {
      if (part.name === undefined) continue;
      if (part.arraySubscript === '@' && !part.arrayOperation) {
        const previous = state.getArray(part.name)?.split;
        if (previous) {
          if (!chargeAnalysisWork(context, previous.length)) return null;
          for (const source of previous) if (!sources.has(source.sourceEnv)) sources.set(source.sourceEnv, source);
          continue;
        }
      }
      if (!splits || part.quoted !== 'unquoted') continue;
      const source = scanState.get(part.name);
      if (source === undefined) continue;
      const indexed = exactIndexedArrayUse(part, source, state);
      if (indexed?.use === null) continue;
      const provenance = indexed?.provenance ?? source;
      if (provenance.weak || (provenance.number && isWholeValue(part))) continue;
      const split = copyProvenance(assignment.name, word, { provenance }, false);
      split.canUseMapfile = !builtinAssignment && !assignment.appends && word.arrayElements.length === 1 &&
        element.parts.length === 1 && isWholeValue(part) && provenance.original === true;
      if (!sources.has(split.sourceEnv)) sources.set(split.sourceEnv, split);
    }
  }
  return sources.size > 0 ? [...sources.values()] : null;
}

function propagateAssignment(word, state, scanState, canClear, mustRun, context, clearName, keep, noteTaintAddition = null,
  { forceUnknownArray = false, replacesArray = mustRun, builtinAssignment = false } = {}) {
  const assignment = assignmentInfo(word);
  if (assignment === null) return false;
  const scan = assignmentTaint(word, scanState, context);
  const arrayModel = arrayModelAfterAssignment(word, state, scanState, context, assignment, mustRun, forceUnknownArray);
  if (context.bashArrays && word.arrayAssignment && !arrayModel.associative) {
    const previous = assignment.appends || !replacesArray ? state.getArray(assignment.name)?.split : null;
    arrayModel.split = previous ?? splitArraySources(word, assignment, state, scanState, context, builtinAssignment);
  }
  const updateArrayShape = () => {
    if (arrayModel !== null) state.setArray(assignment.name, arrayModel);
    else if (state.getArray(assignment.name) !== undefined) state.setArray(assignment.name, unknownArrayModel());
  };
  if (scan.use === null) {
    const hasSubstitution = word.parts.some((part) => part.kind === 'substitution');
    const replacementClears = canClear && forceUnknownArray !== true && scan.incomplete !== true && !hasSubstitution && !assignment.appends;
    if (replacementClears && (assignment.subscript === null || arrayModelIsClean(arrayModel))) clearName(assignment.name);
    updateArrayShape();
    return true;
  }
  const weak = scan.level === 'weak';
  const current = state.get(assignment.name);
  // The attacker's text stays in the name when this assignment may not run or only adds to it.
  if (weak && (!mustRun || assignment.appends) && current !== undefined && current.weak !== true) {
    updateArrayShape();
    return true;
  }
  keep(assignment.name);
  const copy = copyProvenance(assignment.name, word, scan.use, weak);
  const isAdded = (!mustRun || assignment.appends) && current !== undefined;
  if (isAdded) copy.derived &&= current.derived === true;
  state.set(assignment.name, isAdded || assignment.subscript !== null ? orText(copy, current) : copy);
  updateArrayShape();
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
    ...(provenance.canUseMapfile ? { canUseMapfile: true } : {}),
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

/** The command after `exec`, whose `-a` option takes a name of its own. */
function execOperandContinuations(words, index) {
  let cursor = index + 1;
  while (cursor < words.length) {
    const text = staticWordText(words[cursor]);
    if (text === null) return [{ index: cursor, certain: true }];
    if (text === '--') return [{ index: cursor + 1, certain: true }];
    if (text === '-a') {
      cursor += 2;
      continue;
    }
    if (/^-a./.test(text) || /^-[cl]+$/.test(text) || /^-[cl]*a./.test(text)) {
      cursor += 1;
      continue;
    }
    if (text.startsWith('-')) return ambiguousOptionContinuations(cursor);
    return [{ index: cursor, certain: true }];
  }
  return [{ index: cursor, certain: true }];
}

/** The command behind `timeout 5`, `nohup` and the like. */
function launcherContinuations(words, index, baseName) {
  const takesValue = LAUNCHERS.get(baseName);
  let cursor = index + 1;
  for (; cursor < words.length; cursor += 1) {
    const text = staticWordText(words[cursor]);
    if (text === null || !text.startsWith('-')) break;
    if (text === '--') {
      cursor += 1;
      break;
    }
    if (takesValue.test(text)) cursor += 1;
  }
  return [{ index: /^g?timeout$/.test(baseName) ? cursor + 1 : cursor, certain: true }];
}

function wrapperContinuations(words, index, baseName) {
  if (LAUNCHERS.has(baseName)) return launcherContinuations(words, index, baseName);
  if (baseName === 'env') return envOperandContinuations(words, index);
  if (baseName === 'exec') return execOperandContinuations(words, index);
  if (baseName === 'nice') return niceOperandContinuations(words, index);
  if (baseName === 'sudo') return sudoOperandContinuations(words, index);
  return commandOperandContinuations(words, index);
}

function classifyCommand(words) {
  const hasCasePattern = words.some((word) => word.casePattern === true);
  const casePatternCommand = {
    prefixEnd: words.length,
    assignmentOnly: false,
    candidates: [],
    identityCertain: true,
    frameOps: [],
    candidateCapHit: false,
  };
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
  if (hasCasePattern && !structuralCommand) return casePatternCommand;
  if (structuralCommand) {
    return {
      prefixEnd,
      assignmentOnly: false,
      candidates: [],
      identityCertain: true,
      frameOps,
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
    candidateCapHit,
  };
}

function commandResolution(classification) {
  const candidate = classification.candidates[0] ?? null;
  const effectiveIndex = candidate === null ? -1 : candidate.effectiveIndex;
  const commandText = candidate === null ? null : candidate.commandName;
  return {
    effectiveIndex,
    commandName: commandText,
    baseName: commandBaseName(commandText),
  };
}

// Short options of xargs can be joined, as in `-0rn 1`. The last one can take the next word.
const XARGS_VALUE_RE = /^(?:-[0optrx]*[EILPRSJadns]|--(?:arg-file|delimiter|max-args|max-chars|max-lines|max-procs))$/;

/** The commands that `xargs` or `find -exec` start, as candidates. Their input is not the one of this command. */
function startedCommands(words, { baseName, effectiveIndex }) {
  const starts = [];
  if (baseName === 'xargs') {
    let index = effectiveIndex + 1;
    while (index < words.length && staticWordText(words[index])?.startsWith('-')) index += XARGS_VALUE_RE.test(staticWordText(words[index])) ? 2 : 1;
    starts.push(index);
  } else if (baseName === 'find') {
    for (let index = effectiveIndex + 1; index < words.length; index += 1) if (/^-(?:exec|execdir|ok|okdir)$/.test(staticWordText(words[index]) ?? '')) starts.push(index + 1);
  }
  // Behind another `timeout 5` or `env A=1` as well.
  return starts.filter((index) => index < words.length).slice(0, MAX_COMMAND_CANDIDATES)
    .flatMap((index) => classifyCommand(words.slice(index)).candidates.map((candidate) => ({ ...candidate, effectiveIndex: candidate.effectiveIndex + index })));
}

/** True when a word is nothing but one `${NAME[@]}` expansion. */
function standaloneWholeArrayExpansion(word, part) {
  return word.parts.length === 1 && part.kind === 'var' && part.arraySubscript === '@';
}

/** The use of one exactly known indexed array element, or null when the element is clean or empty. */
function exactIndexedArrayUse(part, arrayProvenance, state) {
  if (part.arraySubscript !== null && part.arraySubscript !== undefined && !/^\d+$/.test(part.arraySubscript)) return undefined;
  const model = state.getArray(part.name);
  if (model?.exact !== true) return undefined;
  const index = part.arraySubscript === null || part.arraySubscript === undefined ? 0 : Number(part.arraySubscript);
  const element = index < model.elements.length ? model.elements[index] : null;
  if (element === null || element.use === null) return { use: null };
  return {
    use: element.use,
    provenance: { ...arrayProvenance, weak: element.use.level === 'weak' },
  };
}

/**
 * Judge the words of an exact `${NAME[@]}` command as the simple command they
 * make. Returns false when their command identity or element order is not
 * certain, so the caller keeps its conservative whole-array report.
 */
function reportExactArrayCommand(part, arrayProvenance, model, events) {
  if (part.quoted !== 'double' || model?.exact !== true) return false;
  const elements = model.elements.filter((element) => element !== null);
  if (elements.length === 0) return true;
  const arrayWords = elements.map((element) => element.word);
  const classification = classifyCommand(arrayWords);
  if (classification.identityCertain !== true || classification.candidates.length !== 1) return false;
  const [candidate] = classification.candidates;
  const shellOperand = candidate.commandName !== null && POSIX_SHELLS.has(candidate.baseName)
    ? shellCodeOperand(arrayWords, candidate.effectiveIndex)
    : -1;
  const codeOperands = candidate.commandName === null ? [] : inlineCodeOperands(arrayWords, candidate.effectiveIndex, candidate.baseName);
  const optionIndexes = optionOperands(arrayWords, candidate.effectiveIndex, codeOperands, candidate.baseName);
  const trapped = candidate.commandName === 'trap' ? trapOperand(arrayWords, candidate.effectiveIndex) : -1;
  const runsOperands = candidate.commandName === 'eval' || candidate.commandName === 'source' || candidate.commandName === '.';
  const reported = new Set();
  for (const [index, element] of elements.entries()) {
    if (element.use === null) continue;
    let kind = null;
    let consumer = null;
    if (runsOperands && index > candidate.effectiveIndex) {
      kind = 'dangerous-consumer';
      consumer = candidate.commandName;
    } else if (index === shellOperand) {
      kind = 'dangerous-consumer';
      consumer = candidate.commandName;
    } else if ((codeOperands.includes(index) || optionIndexes.includes(index)) && element.use.level !== 'weak' && element.use.provenance?.number !== true) {
      kind = codeOperands.includes(index) ? 'interpreter-code' : 'interpreter-option';
      consumer = candidate.baseName;
    } else if (index === trapped && index !== -1) {
      kind = 'dangerous-consumer';
      consumer = 'trap';
    } else if (index === candidate.effectiveIndex) {
      kind = 'command-word';
    }
    if (kind !== null && !reported.has(`${kind}\0${consumer}`)) {
      reported.add(`${kind}\0${consumer}`);
      addEvent(events, part, arrayProvenance, kind, consumer);
    }
  }
  return true;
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

/**
 * How programs other than shells take code on the command line. `code` matches
 * an option whose value is code. With `cluster`, that is the last letter of a
 * group such as `-lane`, and the value can follow in the same word. `value`
 * matches an option that takes the next word, and `last` one that ends the options.
 * No pattern may repeat a group that repeats itself: a long word would then hang the scan.
 */
const INLINE_CODE = [
  { names: /^(?:python|pypy)[\d.]*$/, code: /^-[bBdEhiIOPqRsSuvVx]*c/, cluster: true, value: /^(?:-[bBdEhiIOPqRsSuvVx]*[WX]|--check-hash-based-pycs)$/, last: /^-[bBdEhiIOPqRsSuvVx]*[cm]/ },
  { names: /^perl[\d.]*$/, code: /^-[acfgnpsStTuUwWX0-7l]*[eE]/, cluster: true, value: /^-I$/ },
  { names: /^ruby[\d.]*$/, code: /^-[alnpsSvwWU0-7]*e/, cluster: true, value: /^(?:-[ICErX]|--(?:encoding|external-encoding|internal-encoding))$/ },
  { names: /^(?:node|nodejs|bun)$/, code: /^(?:-e|-p|-pe|--eval|--print)$/, value: /^(?:-[rC]|--(?:require|import|loader|experimental-loader|conditions|env-file|input-type|preload|cwd|config))$/ },
  { names: /^php[\d.]*$/, code: /^-[nqC]*[rBRE]/, cluster: true, value: /^-[cdz]$/, last: /^-[fFS]/ },
  { names: /^rscript$/, code: /^-e$/ },
  { names: /^lua[\d.]*$/, code: /^-e/, cluster: true, value: /^-l$/ },
  { names: /^osascript$/, code: /^-e/, cluster: true, value: /^-[ls]$/ },
];
const AWK_RE = /^(?:[gmn]?awk)$/;

/** The text a word surely starts with. */
function staticPrefix(word) {
  const end = word.parts.findIndex((part) => part.kind !== 'literal');
  return end === -1 ? renderedWord(word) : renderedWord({ ...word, parts: word.parts.slice(0, end) });
}

/** The words that a program other than a shell runs as code, as in `python3 -c "$X"`. */
function inlineCodeOperands(words, commandIndex, baseName) {
  const found = [];
  if (AWK_RE.test(baseName)) {
    // The first operand is the program, unless an option names one.
    let named = false;
    for (let index = commandIndex + 1; index < words.length; index += 1) {
      const text = staticPrefix(words[index]);
      const whole = staticWordText(words[index]) !== null;
      if (text === '--' && whole) {
        if (!named && index + 1 < words.length) found.push(index + 1);
        break;
      }
      if (/^(?:-e|--source$|--source=)/.test(text)) {
        named = true;
        if (/^(?:-e|--source)$/.test(text) && whole) index += 1;
        if (index < words.length) found.push(index);
      } else if (/^(?:-[fE]|--(?:file|exec)(?:=|$))/.test(text)) {
        named = true;
        if (/^(?:-[fE]|--(?:file|exec))$/.test(text) && whole) index += 1;
      } else if (/^(?:-[Fvi]|--(?:field-separator|assign|include))$/.test(text) && whole) {
        index += 1;
      } else if (!text.startsWith('-')) {
        if (!named) found.push(index);
        break;
      }
    }
    return found;
  }
  const form = INLINE_CODE.find(({ names }) => names.test(baseName));
  if (form === undefined && baseName !== 'deno') return found;
  let start = commandIndex + 1;
  if (baseName === 'deno') {
    if (staticWordText(words[start]) !== 'eval') return found;
    for (start += 1; start < words.length; start += 1) {
      if (!staticPrefix(words[start]).startsWith('-')) return [start];
    }
    return found;
  }
  for (let index = start; index < words.length; index += 1) {
    const text = staticPrefix(words[index]);
    const whole = staticWordText(words[index]) !== null;
    const match = form.code.exec(text);
    if (match !== null) {
      if (form.cluster !== true || (whole && match[0] === text)) index += 1;
      if (index < words.length) found.push(index);
    } else if (/^--(?:eval|print)=/.test(text)) {
      found.push(index);
    } else if (whole && form.value?.test(text)) {
      index += 1;
      continue;
    } else if (!text.startsWith('-') || (text === '-' && whole)) {
      // An unquoted variable can hold options. Any other word is a script, and
      // the words behind a script are its arguments.
      const [part] = words[index].parts;
      if (words[index].parts.length === 1 && part.kind === 'var' && part.quoted === 'unquoted') continue;
      break;
    }
    if (text === '--' || form.last?.test(text)) break;
  }
  return found;
}

/**
 * The words behind inline code that the program does not take as plain data. As
 * in `node -e 'code' "$X"`, where a text such as `--eval=...` runs, programs go on
 * reading options there. A `--` or any fixed word in front ends the options.
 * lua runs its first operand as a script, also behind `--`. perl opens its
 * operands with `-n`, `-p`, `-a`, `-F` and `<>`, and a name that ends in `|` is a command.
 * Rscript reads a later `-e`, which takes the word behind it as code.
 */
const READS_OPTIONS_BEHIND_CODE_RE = /^(?:(?:perl|ruby|php|lua)[\d.]*|node|nodejs|bun|osascript|rscript)$/;
const PERL_READS_FILES_RE = /^-[acfgnpsStTuUwWX0-7l]*[npaF]/;
const PERL_DIAMOND_RE = /(?:^|[^<])<(?:ARGV)?>/;

function optionOperands(words, commandIndex, codeOperands, baseName, context = {}) {
  const found = [];
  if (codeOperands.length === 0 || !READS_OPTIONS_BEHIND_CODE_RE.test(baseName)) return found;
  const last = codeOperands.at(-1);
  if (baseName.startsWith('perl') && (
    words.slice(commandIndex + 1, last + 1).some((word) => PERL_READS_FILES_RE.test(staticPrefix(word))) ||
    codeOperands.some((index) => PERL_DIAMOND_RE.test(renderedWord(words[index])))
  )) {
    for (let index = last + 1; index < words.length; index += 1) if (staticWordText(words[index]) === null) found.push(index);
    return found;
  }
  const { value } = INLINE_CODE.find(({ names }) => names.test(baseName));
  const startsUnknown = (word) => word !== undefined && word.parts.length > 0 && word.parts[0].kind !== 'literal';
  for (let index = last + 1; index < words.length; index += 1) {
    const whole = expandedStaticWordText(words[index], context);
    // An unquoted empty variable is no word at all.
    if (whole === '' && words[index].parts.length > 0 && words[index].parts.every((part) => part.kind !== 'literal' && part.quoted === 'unquoted')) continue;
    if (whole === '--') {
      if (baseName.startsWith('lua') && startsUnknown(words[index + 1])) found.push(index + 1);
      break;
    }
    if (whole === null && startsUnknown(words[index])) found.push(index);
    else if (whole !== null && value?.test(whole)) index += 1;
    else if (whole === '-' || !(whole ?? staticPrefix(words[index])).startsWith('-')) break;
  }
  // One value alone can only be an option without code.
  return baseName === 'rscript' && found.length < 2 ? [] : found;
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
      const copy = { ...copyProvenance(name, word, use, level === 'weak'), number: number && /\d/.test(name) };
      const before = uses.get(name);
      if (before?.weak !== false) uses.set(name, copy);
      else if (!copy.weak) uses.set(name, orText(before, copy));
    }
  }
  return uses;
}

/** The names a script given to a shell starts with: its own arguments and the variables set in front of the shell. */
function nestedShellState(words, codeIndex, shellIndex, state, context) {
  const nested = new TaintState(state);
  for (const name of [...POSITIONAL_NAMES, '_']) nested.delete(name);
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

const READ_OPTIONS_WITH_ARGUMENTS = new Set(['-d', '-n', '-N', '-p', '-t', '-u', '-i']);

/** The static text of a word after fixed single-variable substitutions, or null when it stays dynamic. */
function expandedStaticWordText(word, context) {
  const direct = staticWordText(word);
  if (direct !== null) return direct;
  let text = '';
  for (const part of word.parts) {
    if (part.kind === 'literal' && part.name === undefined) {
      text += part.text;
      continue;
    }
    if (part.kind !== 'var' || part.arraySubscript !== null && part.arraySubscript !== undefined || part.arrayOperation === true) return null;
    const fixed = context.fixedValue?.(part.name);
    if (fixed === null || fixed === undefined) return null;
    // An unquoted expansion with white space becomes several shell words.
    if (part.quoted === 'unquoted' && /[ \t\n]/.test(fixed)) return null;
    text += fixed;
  }
  return text;
}

function variableNameText(text, arrayElement = true) {
  const pattern = arrayElement ? /^([A-Za-z_]\w*)(?:\[[^\]]+\])?$/ : /^([A-Za-z_]\w*)$/;
  return pattern.exec(text)?.[1];
}

/**
 * The shell variable names that operands of `read` receive. Fixed variable
 * indirection such as target=x is resolved. Anything still dynamic is marked
 * unknown so the caller reports or invalidates conservatively instead of
 * silently following nothing.
 */
function readTargetInfo(words, commandIndex, resolveWord) {
  const names = [];
  const arrayNames = [];
  let options = true;
  let arrayNext = false;
  let unknown = false;
  let fd = null;
  let fdUnknown = false;
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const text = resolveWord(words[index]);
    if (text === null) {
      unknown = true;
      continue;
    }
    if (arrayNext) {
      const name = variableNameText(text, false);
      if (name === undefined) unknown = true;
      else arrayNames.push(name);
      arrayNext = false;
      continue;
    }
    if (options && text === '--') {
      options = false;
      continue;
    }
    if (options && text.startsWith('-') && text !== '-') {
      if (text === '-a' || /^-[A-Za-z]*a$/.test(text)) {
        arrayNext = true;
        continue;
      }
      const separateInput = /^-[A-Za-z]*u$/.test(text);
      const attachedInput = separateInput ? null : /^-[A-Za-z]*u(\d+)$/.exec(text);
      if (separateInput || attachedInput !== null) {
        if (attachedInput !== null) fd = Number(attachedInput[1]);
        else {
          const input = resolveWord(words[index + 1]);
          if (input !== null && /^\d+$/.test(input)) fd = Number(input);
          else fdUnknown = true;
          index += 1;
        }
        continue;
      }
      if (READ_OPTIONS_WITH_ARGUMENTS.has(text)) {
        index += 1;
        continue;
      }
      continue;
    }
    options = false;
    const name = variableNameText(text);
    if (name === undefined) unknown = true;
    else names.push(name);
  }
  if (arrayNext) unknown = true;
  const all = [...new Set([...names, ...arrayNames])];
  if (all.length === 0 && !unknown) all.push('REPLY');
  return { names: all, arrayNames: [...new Set(arrayNames)], unknown, fd, fdUnknown };
}

const MAPFILE_OPTIONS_WITH_ARGUMENTS = new Set(['-d', '-n', '-O', '-s', '-u', '-C', '-c']);

/** The array and input descriptor of `mapfile` or `readarray`, with dynamic parts marked unknown. */
function mapfileTargetInfo(words, commandIndex, resolveWord) {
  let target = null;
  let unknown = false;
  let fd = null;
  let fdUnknown = false;
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const text = resolveWord(words[index]);
    if (text === null) {
      unknown = true;
      continue;
    }
    if (text.startsWith('-') && text !== '-') {
      const separateInput = /^-[A-Za-z]*u$/.test(text);
      const attachedInput = separateInput ? null : /^-[A-Za-z]*u(\d+)$/.exec(text);
      if (separateInput || attachedInput !== null) {
        if (attachedInput !== null) fd = Number(attachedInput[1]);
        else {
          const input = resolveWord(words[index + 1]);
          if (input !== null && /^\d+$/.test(input)) fd = Number(input);
          else fdUnknown = true;
          index += 1;
        }
        continue;
      }
      if (MAPFILE_OPTIONS_WITH_ARGUMENTS.has(text)) index += 1;
      continue;
    }
    target = /^[A-Za-z_]\w*$/.test(text) ? text : null;
    if (target === null) unknown = true;
    break;
  }
  return { target: target ?? 'MAPFILE', unknown, fd, fdUnknown };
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



function leadingLiteralText(word) {
  let text = '';
  for (const part of word?.parts ?? []) {
    if (part.kind !== 'literal') break;
    text += part.text;
  }
  return text;
}

function positionalDynamicWord(word) {
  return word?.hadQuote === true && leadingLiteralText(word).length > 0 && !leadingLiteralText(word).startsWith('-');
}

function unstableFilterOptionWord(word) {
  return word === undefined || (staticWordText(word) === null && word.hadQuote !== true);
}

function consumeFilterOptionValues(operands, start, count) {
  for (let index = 0; index < count; index += 1) {
    if (unstableFilterOptionWord(operands[start + index])) return false;
  }
  return true;
}

function filterInputFileRole(word) {
  const text = typeof word === 'string' ? word : staticWordText(word);
  if (text === '-' || INPUT_FILES.has(text) || fdFileNumber(text) !== null) return 'input';
  if (typeof word !== 'string' && namesUnknownFd(word)) return 'input';
  return text === null ? 'unknown' : 'fixed';
}

const JQ_LONG_VALUES = new Map([
  ['indent', 1], ['library-path', 1], ['arg', 2], ['argjson', 2], ['slurpfile', 2], ['rawfile', 2],
]);
const JQ_LONG_FLAGS = new Set([
  'null-input', 'raw-input', 'slurp', 'raw-output', 'join-output', 'compact-output', 'ascii-output',
  'sort-keys', 'color-output', 'monochrome-output', 'exit-status', 'binary', 'version', 'help', 'seq',
  'stream', 'stream-errors', 'tab', 'args', 'jsonargs', 'raw-output0', 'unbuffered', 'build-configuration',
  'debug-dump-disasm', 'debug-trace',
]);

const JQ_PROGRAM_SPECS = {
  jq: {
    shortFlags: 'nRsrjcaSCMebhV',
    shortValues: new Map([['L', 1]]),
    longFlags: JQ_LONG_FLAGS,
    longValues: JQ_LONG_VALUES,
    programShort: 'f',
    programLong: 'from-file',
    longEquals: false,
    shortAttached: true,
    testLong: 'run-tests',
  },
  gojq: {
    shortFlags: 'rjcCMnRsehv',
    shortValues: new Map([['L', 1]]),
    longFlags: new Set([
      'raw-output', 'raw-output0', 'join-output', 'compact-output', 'tab', 'yaml-output', 'color-output',
      'monochrome-output', 'null-input', 'raw-input', 'stream', 'yaml-input', 'slurp', 'args', 'jsonargs',
      'exit-status', 'version', 'help',
    ]),
    longValues: new Map([
      ['indent', 1], ['library-path', 1], ['arg', 2], ['argjson', 2], ['slurpfile', 2], ['rawfile', 2],
    ]),
    programShort: 'f',
    programLong: 'from-file',
    longEquals: true,
    shortAttached: true,
  },
  jaq: {
    shortFlags: 'RnsrjciSCMeVh',
    shortValues: new Map([['o', 1], ['L', 1]]),
    longFlags: new Set([
      'null-input', 'raw-input', 'raw-input0', 'slurp', 'compact-output', 'raw-output', 'raw-output0',
      'join-output', 'in-place', 'sort-keys', 'color-output', 'monochrome-output', 'tab', 'args',
      'exit-status', 'version', 'help',
    ]),
    longValues: new Map([
      ['from', 1], ['to', 1], ['output', 1], ['indent', 1], ['library-path', 1],
      ['arg', 2], ['argjson', 2], ['slurpfile', 2], ['rawfile', 2],
    ]),
    programShort: 'f',
    programLong: 'from-file',
    longEquals: false,
    shortAttached: false,
    testLong: 'run-tests',
  },
};

function filterFilesReadInput(words) {
  if (words.length === 0) return true;
  return words.some((word) => filterInputFileRole(word) !== 'fixed');
}

function jqProgramInputIsFilter(operands, spec) {
  let fromFile = false;
  let first = null;
  let options = true;
  for (let index = 0; index < operands.length; index += 1) {
    const word = operands[index];
    const text = staticWordText(word);
    if (options && text === '--') {
      options = false;
      continue;
    }
    if (options && text === null) {
      if (!positionalDynamicWord(word)) return true;
      first ??= word;
      continue;
    }
    if (options && text !== null && text.length > 1 && text.startsWith('-')) {
      if (text.startsWith('--')) {
        const equal = spec.longEquals ? text.indexOf('=') : -1;
        const name = text.slice(2, equal === -1 ? undefined : equal);
        if (name === spec.programLong) {
          if (equal !== -1) return true;
          fromFile = true;
          continue;
        }
        if (name === spec.testLong) {
          if (equal !== -1) return true;
          return filterFilesReadInput(operands.slice(index + 1));
        }
        if (spec.longFlags.has(name)) {
          if (equal !== -1) return true;
          continue;
        }
        const count = spec.longValues.get(name);
        if (count === undefined) return true;
        let needed = count;
        if (equal !== -1) needed -= 1;
        if (!consumeFilterOptionValues(operands, index + 1, needed)) return true;
        index += needed;
        continue;
      }
      const cluster = text.slice(1);
      for (let place = 0; place < cluster.length; place += 1) {
        const short = cluster[place];
        if (short === spec.programShort) {
          fromFile = true;
          continue;
        }
        if (spec.shortFlags.includes(short)) continue;
        const count = spec.shortValues.get(short);
        if (count === undefined) return true;
        const attached = cluster.slice(place + 1).replace(/^=/, '');
        if (attached.length > 0 && spec.shortAttached === true) break;
        if (!consumeFilterOptionValues(operands, index + 1, count)) return true;
        index += count;
        if (spec.shortAttached === true) break;
      }
      continue;
    }
    first ??= word;
  }
  if (first === null) return true;
  if (!fromFile) return false;
  return filterInputFileRole(first) !== 'fixed';
}

const YQ_LONG_OPTIONS = new Map([
  ['from-file', { values: 1, programFile: true }],
  ['split-exp-file', { values: 1, programFile: true }],
  ['expression', { values: 1, inlineProgram: true }],
  ['output-format', { values: 1 }], ['input-format', { values: 1 }], ['xml-attribute-prefix', { values: 1 }],
  ['xml-content-name', { values: 1 }], ['xml-proc-inst-prefix', { values: 1 }], ['xml-directive-name', { values: 1 }],
  ['csv-separator', { values: 1 }], ['lua-prefix', { values: 1 }], ['lua-suffix', { values: 1 }],
  ['ini-key-value-delimiters', { values: 1 }], ['properties-separator', { values: 1 }], ['shell-key-separator', { values: 1 }],
  ['indent', { values: 1 }], ['front-matter', { values: 1 }], ['split-exp', { values: 1 }],
  ['security-allow-load-dir', { values: 1 }], ['max-alias-expansion-nodes', { values: 1 }],
  ['max-expansion-bytes', { values: 1 }], ['max-array-padding-nodes', { values: 1 }],
  ['max-nesting-depth', { values: 1 }], ['max-hcl-loop-iterations', { values: 1 }],
  ['verbose', { flag: true }], ['debug-node-info', { flag: true }], ['tojson', { flag: true }],
  ['xml-strict-mode', { flag: true }], ['xml-keep-namespace', { flag: true }], ['xml-raw-token', { flag: true }],
  ['xml-skip-proc-inst', { flag: true }], ['xml-skip-directives', { flag: true }],
  ['csv-auto-parse', { flag: true }], ['tsv-auto-parse', { flag: true }], ['lua-unquoted', { flag: true }],
  ['lua-globals', { flag: true }], ['security-allow-unsafe-lua-scalars', { flag: true }],
  ['security-allow-unquoted-hcl-expressions', { flag: true }], ['ini-preserve-quotes', { flag: true }],
  ['security-allow-unsafe-ini-encoding', { flag: true }], ['properties-array-brackets', { flag: true }],
  ['security-force-never-escape-shell-output', { flag: true }], ['string-interpolation', { flag: true }],
  ['null-input', { flag: true }], ['no-doc', { flag: true }], ['version', { flag: true }], ['inplace', { flag: true }],
  ['unwrapScalar', { flag: true }], ['nul-output', { flag: true }], ['prettyPrint', { flag: true }],
  ['exit-status', { flag: true }], ['colors', { flag: true }], ['no-colors', { flag: true }],
  ['header-preprocess', { flag: true }], ['yaml-fix-merge-anchor-to-spec', { flag: true }],
  ['yaml-compact-seq-indent', { flag: true }], ['security-disable-env-ops', { flag: true }],
  ['security-disable-file-ops', { flag: true }], ['security-enable-system-operator', { flag: true }],
  ['security-allow-load-any-path', { flag: true }], ['security-allow-write-any-path', { flag: true }],
  ['help', { flag: true }],
]);

const YQ_SHORT_OPTIONS = new Map([
  // The yq of mikefarah takes -f as front matter, "extract" or "process". The Python yq hands -f to jq, which reads its filter there.
  ['f', { values: 1, filterFile: true }], ['I', { values: 1 }], ['o', { values: 1 }], ['p', { values: 1 }], ['s', { values: 1 }],
  ['i', { flag: true }], ['N', { flag: true }], ['n', { flag: true }], ['P', { flag: true }],
  ['C', { flag: true }], ['M', { flag: true }], ['r', { flag: true }], ['j', { flag: true }],
  ['e', { flag: true }], ['v', { flag: true }], ['V', { flag: true }], ['h', { flag: true }],
  ['c', { flag: true }], ['0', { flag: true }],
]);

function readYqOptionValue(operands, index, inline) {
  if (inline !== null) return { next: index, inline };
  const word = operands[index + 1];
  if (unstableFilterOptionWord(word)) return null;
  return { next: index + 1, word };
}

function yqProgramInputIsFilter(operands) {
  const programFiles = [];
  let inlinePrograms = 0;
  let options = true;
  for (let index = 0; index < operands.length; index += 1) {
    const word = operands[index];
    const text = staticWordText(word);
    if (options && text === '--') {
      options = false;
      continue;
    }
    if (!options || text === null || text.length <= 1 || !text.startsWith('-')) {
      if (options && text === null && !positionalDynamicWord(word)) return true;
      continue;
    }
    if (text.startsWith('--')) {
      const equal = text.indexOf('=');
      const name = text.slice(2, equal === -1 ? undefined : equal);
      const option = YQ_LONG_OPTIONS.get(name);
      if (option === undefined) return true;
      if (option.flag === true) continue;
      const inline = equal === -1 ? null : text.slice(equal + 1);
      const value = readYqOptionValue(operands, index, inline);
      if (value === null) return true;
      index = value.next;
      if (option.programFile === true) programFiles.push(value);
      if (option.inlineProgram === true) inlinePrograms += 1;
      continue;
    }
    const cluster = text.slice(1);
    for (let place = 0; place < cluster.length; place += 1) {
      const short = cluster[place];
      const option = YQ_SHORT_OPTIONS.get(short);
      if (option === undefined) return true;
      if (option.flag === true) continue;
      const attached = cluster.slice(place + 1).replace(/^=/, '');
      const value = readYqOptionValue(operands, index, attached.length > 0 ? attached : null);
      if (value === null) return true;
      index = value.next;
      if (option.filterFile === true && !/^(?:extract|process)$/.test(value.inline ?? staticWordText(value.word) ?? '')) programFiles.push(value);
      break;
    }
  }
  if (programFiles.length === 0) return false;
  if (programFiles.length !== 1 || inlinePrograms > 0) return true;
  const [{ word, inline }] = programFiles;
  if (inline !== undefined) return filterInputFileRole(inline) !== 'fixed';
  return filterInputFileRole(word) !== 'fixed';
}

function fdFileNumber(text) {
  const match = text === null ? null : /^\/(?:dev\/fd|proc\/self\/fd)\/(\d+)$/.exec(text);
  return match === null ? null : Number(match[1]);
}

// Programs that read their input as data. Input of any other program is reported.
const DATA_READERS = new Set([
  ':', '[', 'awk', 'base32', 'base64', 'cat', 'cksum', 'cmp', 'column', 'comm', 'cut', 'diff', 'echo', 'egrep', 'expand', 'false', 'fgrep', 'fmt', 'fold',
  'gawk', 'gojq', 'grep', 'gzip', 'head', 'hexdump', 'iconv', 'jaq', 'jq', 'mapfile', 'mawk', 'md5sum', 'nl', 'od', 'paste', 'printf', 'read', 'readarray', 'rev', 'sed',
  'sha1sum', 'sha256sum', 'sha512sum', 'shasum', 'sort', 'tac', 'tail', 'tee', 'test', 'tr', 'true', 'unexpand', 'uniq', 'wc', 'xxd', 'yq',
]);
const INTERPRETER_RE = /^(?:python[\d.]*|pypy[\d.]*|perl|ruby|node|nodejs|php|deno|bun|rscript|lua|osascript|tclsh)$/;
const READS_INPUT = new Set(['read', 'mapfile', 'readarray', 'tee']);
const INPUT_RUNNERS = new Set(['at', 'batch', 'crontab', 'ssh']);
// Programs that can start a shell from the text they read.
const INPUT_PROGRAMS = new Set(['ed', 'ex', 'gdb', 'mariadb', 'mysql', 'mysqlsh', 'psql', 'sqlite3']);
// Shells, consoles and tools that run their input or start a program that does. What they do depends on their options.
const CONSOLES = new Set(['bpython', 'clickhouse-client', 'cqlsh', 'csh', 'duckdb', 'fish', 'ghci', 'iex', 'ipython', 'irb', 'jshell', 'julia', 'mongo', 'mongosh', 'nix-shell', 'nu', 'nvim', 'octave', 'powershell', 'pry', 'ptpython', 'pwsh', 'r', 'rails', 'redis-cli', 'scala', 'sqlcmd', 'sqlplus', 'tcsh', 'ts-node', 'ts-node-cwd', 'ts-node-esm', 'ts-node-transpile-only', 'tsx', 'uv', 'vi', 'vim']);
// Tools that start the program named behind them.
const NAMED_LAUNCHERS = new Set(['bundle', 'bunx', 'conda', 'fly', 'flyctl', 'hatch', 'heroku', 'mamba', 'npm', 'npx', 'pdm', 'pipenv', 'pipx', 'pnpm', 'poetry', 'railway', 'rye', 'uvx', 'yarn']);
const CONSOLE_WORD_RE = /^(?:console|repl|ssh|(?:db)?shell(?:_plus)?)$/;
const SHELL_CARRIERS = new Set(['xargs', 'parallel', 'docker', 'podman', 'kubectl', 'chroot', 'nsenter', 'su']);

/** True when a sed program can write a file or start a command, with `w`, `W` or `e`. */
function sedProgramActs(texts) {
  const programs = [];
  let first = null;
  for (let index = 0; index < texts.length; index += 1) {
    const text = texts[index];
    if (/^-[A-Za-z]*e$|^--expression$/.test(text)) programs.push(texts[index += 1] ?? '');
    else if (/^-[A-Za-z]*e|^--expression=/.test(text)) programs.push(text.replace(/^-[A-Za-z]*?e|^--expression=/, ''));
    else if (/^-[A-Za-z]*l$/.test(text)) index += 1;
    else if (!text.startsWith('-')) first ??= text;
  }
  return (programs.length > 0 ? programs : [first ?? '']).some((program) => {
    // Without the texts of s, y and the addresses, only the commands are left.
    const commands = program
      .replace(/(^|[;{}\s\d$/!,])([sy])([^\w\s\\])(?:\\[^]|(?!\3)[^\\])*\3(?:\\[^]|(?!\3)[^\\])*\3([^;}\n]*)/g, (match, before, name, mark, flags) => `${before};${/[ew]/i.test(flags) ? 'w' : ''};`)
      .replace(/\/(?:\\[^]|[^/\\])*\//g, '1');
    return /(?:^|[;{}\s\d$!,])[eEwW]/.test(commands);
  });
}

const PSQL_SHORT_OPTIONS_WITH_VALUE = /^[A-Za-z]*?([cdfhLoPpUv])(.*)$/;
const MAKE_SHORT_OPTIONS_WITH_VALUE = /^[A-Za-z]*?([CIWoOjlEf])(.*)$/;
const PSQL_LONG_OPTIONS_WITH_VALUE = /^--(?:command|dbname|host|log-file|output|port|pset|set|username|variable)$/;

/** True when a file option selects standard input, including the attached spelling. */
function readsStdinFile(texts, program) {
  const psql = program === 'psql';
  const shortOption = psql ? PSQL_SHORT_OPTIONS_WITH_VALUE : MAKE_SHORT_OPTIONS_WITH_VALUE;
  const isStdin = (text) => text === '-' || INPUT_FILES.has(text);
  for (let index = 0; index < texts.length; index += 1) {
    const text = texts[index];
    if (text === '--') break;
    if (text?.startsWith('--')) {
      const equals = text.indexOf('=');
      const option = equals === -1 ? text : text.slice(0, equals);
      if (option === '--file' || (!psql && option === '--makefile')) {
        if (isStdin(equals === -1 ? texts[++index] : text.slice(equals + 1))) return true;
      } else if (psql && equals === -1 && PSQL_LONG_OPTIONS_WITH_VALUE.test(option)) {
        index += 1;
      }
    } else if (text?.startsWith('-')) {
      const match = shortOption.exec(text.slice(1));
      if (match === null) continue;
      const [, flag, attached] = match;
      // Make also allows -j, -l and -O without a value. Leave the next option alone.
      const valueIsOptional = !psql && /^[jlO]$/.test(flag);
      const next = texts[index + 1];
      const value = attached || (valueIsOptional && next?.startsWith('-') ? undefined : texts[++index]);
      if (flag === 'f' && isStdin(value)) return true;
    }
  }
  return false;
}

function inputProgramRole(name, texts) {
  if (name === 'psql' && readsStdinFile(texts, name)) return 'code';
  if (texts.some((text) => text === null || /^(?:-[A-Za-z]*[cef]|--(?:command|execute|file)\b.*)$/.test(text))) return null;
  return name === 'sqlite3' && texts.filter((text) => !text.startsWith('-')).length > 1 ? null : 'code';
}

/** What ssh does with its input: a remote shell runs it, and a plain remote program reads it. */
function sshInputRole(texts) {
  let index = 0;
  while (index < texts.length && texts[index]?.startsWith('-')) index += /^-[A-Za-z]*[BbcDEeFIiJLlmOopQRSWw]$/.test(texts[index]) ? 2 : 1;
  const remote = texts.slice(index + 1);
  if (remote.length === 0) return 'code';
  if (remote.includes(null)) return null;
  const line = remote.join(' ');
  // Read quoted arguments as words without interpreting them as remote commands.
  if (line.length <= 1024 && /^(?:[\w \t./=:,@%+-]|'[^'\r\n]*'|"[^"$`\\\r\n]*")*$/.test(line)) {
    const [program = null, ...args] = lexShell(line).map(staticWordText);
    const name = commandBaseName(program);
    if (INPUT_PROGRAMS.has(name)) return inputProgramRole(name, args);
    if (/^g?make$/.test(name)) return readsStdinFile(args, name) ? 'code' : null;
    // The arguments to a plain reader are text, even if they name a shell.
    if (DATA_READERS.has(name) && !/^(?:[gm]?awk|sed|sort|tee)$/.test(name)) return 'data';
  }
  const names = line.split(/[\s;&|(){}"'`]+/).map(commandBaseName);
  if (names.some((name) => POSIX_SHELLS.has(name) || INTERPRETER_RE.test(name) || INPUT_RUNNERS.has(name) || /^(?:eval|source|xargs|parallel)$/.test(name))) return 'code';
  return null;
}

/** A data or code reader, an unknown program, or null for an uncertain invocation of a known one. */
function inputRole(words, { commandName, baseName, effectiveIndex }) {
  if (commandName === null) return null;
  // A shell and `source` are followed on their own.
  if (POSIX_SHELLS.has(baseName) || commandName === 'source' || commandName === '.' || commandName === 'eval') return 'data';
  let operands = words.slice(effectiveIndex + 1);
  if (/^(?:deno|bun)$/.test(baseName) && staticWordText(operands[0]) === 'run') operands = operands.slice(1);
  const texts = operands.map(staticWordText);
  // `env -S 'bash -x'` hides the program in one word.
  if (words.slice(0, effectiveIndex + 1).some((word) => /^(?:-[A-Za-z]*S|--split-string)/.test(staticWordText(word) ?? ''))) return null;
  if (INTERPRETER_RE.test(baseName)) {
    for (const [index, text] of texts.entries()) {
      if (text === '-' || INPUT_FILES.has(text) || fdFileNumber(text) !== null || namesUnknownFd(operands[index])) return 'code';
      if (text === null) return null;
      if (/^(?:-[A-Za-z]*[cemprE]|--(?:eval|print|execute))$/.test(text)) {
        // A script on the command line can run what it reads.
        return texts.slice(index + 1).some((code) => code === null || /eval|exec|system|popen|spawn|subprocess|child_process/i.test(code)) ? null : 'data';
      }
      if (!text.startsWith('-')) return 'data';
    }
    return 'code';
  }
  if (baseName === 'ssh') return sshInputRole(texts);
  if (INPUT_RUNNERS.has(baseName)) return 'code';
  if (INPUT_PROGRAMS.has(baseName)) return inputProgramRole(baseName, texts);
  if (/^g?make$/.test(baseName)) return readsStdinFile(texts, baseName) ? 'code' : null;
  if ((baseName === 'docker' || baseName === 'podman') && texts[0] === 'login' && texts.includes('--password-stdin')) return 'data';
  if (baseName === 'helm') return texts[0] === 'registry' && texts[1] === 'login' && texts.includes('--password-stdin') ? 'data' : null;
  if (SHELL_CARRIERS.has(baseName)) return baseName === 'su' || texts.some((text) => POSIX_SHELLS.has(commandBaseName(text)) || INTERPRETER_RE.test(commandBaseName(text) ?? '')) ? 'code' : null;
  if (baseName === 'git') return /^(?:commit|tag|notes|hash-object|interpret-trailers|stripspace|check-ignore)$/.test(texts[0] ?? '') ? 'data' : null;
  if (baseName === 'gh') return /^(?:api|issue|pr|release|gist)$/.test(texts[0] ?? '') ? 'data' : null;
  if (baseName === 'curl') return texts.some((text) => text === null || /^(?:-[A-Za-z]*K|--config)/.test(text)) ? null : 'data';
  if (!DATA_READERS.has(baseName)) return (NAMED_LAUNCHERS.has(baseName) && texts.includes(null)) || [baseName, ...texts.map((text) => commandBaseName(text).replace(/@[^@]*$/, ''))].some((name) => CONSOLES.has(name) || POSIX_SHELLS.has(name) || INTERPRETER_RE.test(name) || CONSOLE_WORD_RE.test(name)) ? null : 'unknown';
  const jqSpec = JQ_PROGRAM_SPECS[baseName];
  if (jqSpec !== undefined && jqProgramInputIsFilter(operands, jqSpec)) return null;
  if (baseName === 'yq' && yqProgramInputIsFilter(operands)) return null;
  // A program for awk or sed can come from the input, and it can start commands.
  if (/^(?:[gm]?awk|sed)$/.test(baseName) && texts.some((text) => text === null || /^(?:-[A-Za-z]*f|--file)/.test(text) || (baseName !== 'sed' && /system|[|]|getline|>\s*"/.test(text)))) return null;
  if (baseName === 'sed' && sedProgramActs(texts)) return null;
  if (baseName === 'sort' && texts.some((text) => text === null || text.startsWith('--comp'))) return null;
  return 'data';
}

// Files of the runner that no shell runs.
const PLAIN_TARGETS = new Set(['/dev/null', '/dev/stderr', '/dev/stdout', '\u0000GITHUB_STEP_SUMMARY\u0000', '\u0000GITHUB_OUTPUT\u0000']);
const LISTED_PROGRAMS = new Set(['git', 'gh', 'curl', 'docker', 'podman', 'helm']);

/** The word that names a script. An option value can look like one, so only the first word counts. */
function namedScript(words, { baseName, effectiveIndex }) {
  const name = /^python[\d.]*$/.test(baseName) ? /^[^-].*\.py$/ : /^node(?:js)?$/.test(baseName) ? /^[^-].*\.[cm]?js$/ : null;
  const first = words[effectiveIndex + 1];
  return name?.test(staticWordText(first) ?? '') ? first : null;
}

/** True for a program written out behind `-c` or `-e` in which nothing names a way to run its input. */
function fixedProgram(words, { baseName, effectiveIndex }) {
  const python = /^python[\d.]*$/.test(baseName);
  if (!python && baseName !== 'node' && baseName !== 'nodejs') return false;
  if (!(python ? /^-c$/ : /^(?:-e|--eval|-p|--print)$/).test(staticWordText(words[effectiveIndex + 1]) ?? '')) return false;
  const code = staticWordText(words[effectiveIndex + 2]);
  return code !== null && !/Function|runIn(?:New|This)?Context|compile|interact|\brepl\b|eval|exec|spawn|system|popen|subprocess|child_process|__import__|runpy|import\s*\(|require\s*\(\s*["'`][./]/i.test(code);
}

/** True for one plain program that reads its input as data and writes no file. */
function onlyReads(command, functions, context) {
  const { candidates, identityCertain, frameOps } = command.classification;
  if (candidates.length !== 1 || identityCertain !== true || frameOps.some(({ op }) => op === 'close')) return false;
  const [candidate] = candidates;
  const { baseName, commandName } = candidate;
  if (functions.has(commandName) || context.functionNames.has(commandName)) return false;
  const words = command.filter((item) => item.type === 'word').map((item) => item.word);
  if (!DATA_READERS.has(baseName) && !LISTED_PROGRAMS.has(baseName)) return false;
  if (inputRole(words, candidate) !== 'data') return false;
  return writesPlainly(command, baseName === 'tee' ? teeTargets(words, candidate.effectiveIndex) : []);
}

/** True when this command writes no file that something could run later. */
function writesPlainly(command, targets = []) {
  if (command.some((item) => item.type === 'redirection-operator' && item.token.unknownTarget === true)) return false;
  const written = command.filter((item) => item.type === 'redirection-target' && /^>/.test(item.operator)).map((item) => fileKey(item.word));
  return [...written, ...targets.map(({ text }) => text)].every((text) => PLAIN_TARGETS.has(text) || /^&?[12-]?$/.test(text));
}

/** True when the output of the blocks around a command goes nowhere else. */
function blocksKeepOutput(command) {
  for (let frame = command.frame ?? null; frame !== null; frame = frame.parent ?? null) if (frame.type === 'S' || frame.outputStays !== true) return false;
  return true;
}

/** True when this command and every one behind it in the pipe only read data. */
function pipeOnlyReads(commands, index, context) {
  // Several commands in the same pipe may each have a here-string.
  let next = index;
  while (commands[next] !== undefined && commands[next].pipeOnlyReads === undefined) {
    const command = commands[next];
    const reads = onlyReads(command, context.functions, context);
    if (!reads || command.pipesToNext !== true) {
      command.pipeOnlyReads = reads;
      break;
    }
    next += 1;
  }
  const result = commands[next]?.pipeOnlyReads ?? false;
  while (next > index) commands[--next].pipeOnlyReads = result;
  return result;
}

/** A single filter in < <(filter) can feed a read whose variables we already follow. */
function feedsRead(commands, index, context) {
  const command = commands[index];
  const previous = commands[index - 1];
  if (previous === undefined || previous.readsFrom === -1 || command.frame?.type !== 'S' ||
      command.frame.closedAt !== index + 1 || command.operatorsBehind.includes('|') ||
      commands[index + 1]?.closedSubshell === command.frame || !blocksKeepOutput(previous)) return false;
  const loop = previous.frame?.kind === 'while' && previous.frame.closedAt === index;
  const reader = loop ? commands[previous.frame.openedAt] : previous;
  const name = reader.classification.candidates[0]?.commandName;
  return /^(?:read|mapfile|readarray)$/.test(name) && onlyReads(reader, context.functions, context);
}

/** Keep an unknown program separate from a known reader whose output could be run later. */
function hereStringRole(commands, index, context, reader) {
  const command = commands[index];
  if (reader?.role === 'code' || /^(?:xargs|parallel)$/.test(commandBaseName(reader?.name ?? null))) return 'code';
  if (command.inFunctionBody || context.functionsRunInput || context.hidesNames || context.streamIsData !== true) return null;
  if (!blocksKeepOutput(command) && !feedsRead(commands, index, context)) return null;
  if (reader?.role === 'unknown' && command.classification.identityCertain && command.pipesToNext !== true && writesPlainly(command)) return 'unknown';
  const closes = command.classification.frameOps.some(({ op, kind }) => op === 'close' && kind === 'done');
  if (closes) return command.pipesToNext !== true && /^(?:while|until)$/.test(command.frame?.kind) ? 'data' : null;
  return pipeOnlyReads(commands, index, context) ? 'data' : null;
}

/** True when a function of this script runs text, so that input of the function can reach it. */
function functionsRunInput(commands, depth = 0) {
  const runs = ({ commandName, baseName }) => commandName === null || /^(?:eval|source|\.)$/.test(commandName) ||
    POSIX_SHELLS.has(baseName) || INTERPRETER_RE.test(baseName) || INPUT_RUNNERS.has(baseName) || SHELL_CARRIERS.has(baseName);
  return commands.some((command) => (depth > 0 || command.inFunctionBody) && (
    command.classification.candidates.some(runs) ||
    (depth < 4 && command.some((item) => item.word?.parts.some((part) => part.kind === 'substitution' && part.arithmetic !== true && functionsRunInput(splitSimpleCommands(part.tokens), depth + 1))))
  ));
}

/** True when a name can stand for another one (`declare -n`), or `mapfile -C` runs a text. */
function hidesNames(commands) {
  return commands.some((command) => command.classification.candidates.some(({ commandName, effectiveIndex }) => {
    const option = /^(?:declare|local|typeset)$/.test(commandName) ? /^-[A-Za-z]*n/ : /^(?:mapfile|readarray)$/.test(commandName) ? /^-[A-Za-z]*C/ : null;
    return option !== null && command.filter((item) => item.type === 'word').slice(effectiveIndex + 1).some((item) => option.test(staticWordText(item.word) ?? ''));
  }));
}

/** The attacker text behind an operand such as /dev/fd/3. */
function operandFdUse(words, inputAtFd) {
  let found = null;
  for (const word of words) {
    const fd = fdFileNumber(staticWordText(word));
    if (fd !== null || namesUnknownFd(word)) found = strongerUse(found, inputAtFd(fd, fd === null));
  }
  return found;
}

/** True for a path such as /dev/fd/$NAME, where the descriptor is not written out. */
function namesUnknownFd(word) {
  const [first] = word?.parts ?? [];
  return first?.kind === 'literal' && first.name === undefined && /^\/(?:dev\/fd|proc\/self\/fd)\/$/.test(first.text) && word.parts.length > 1;
}

/**
 * Where a shell or source command reads its script: `{stdin: true}` for its
 * standard input, a file descriptor number for /dev/fd/N, or
 * `{fdUnknown: true}` for a descriptor kept in a variable. Null means a
 * fixed script file, `-c`, or a shape the reader cannot call input.
 */
function shellInputSource(words, { commandName, baseName, effectiveIndex }) {
  const isShell = commandName !== null && POSIX_SHELLS.has(baseName);
  if (!isShell && commandName !== 'source' && commandName !== '.') return null;
  for (let index = effectiveIndex + 1; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    const fd = fdFileNumber(text);
    if (INPUT_FILES.has(text)) return { fd: 0 };
    if (fd !== null) return { fd };
    if (text === null && namesUnknownFd(words[index])) return { fdUnknown: true };
    if (!isShell || text === null || !/^[-+]/.test(text)) return { file: fileKey(words[index]), index };
    if (text === '-' || text === '--') {
      if (index + 1 >= words.length) return { stdin: true };
      const next = staticWordText(words[index + 1]);
      if (INPUT_FILES.has(next)) return { fd: 0 };
      const nextFd = fdFileNumber(next);
      if (nextFd !== null) return { fd: nextFd };
      if (next === null && namesUnknownFd(words[index + 1])) return { fdUnknown: true };
      return { file: fileKey(words[index + 1]), index: index + 1 };
    }
    if (/^-[A-Za-z]*c/.test(text)) return null;
    if (/^-[A-Za-z]*s/.test(text)) return { stdin: true };
    if (/^(?:[-+][A-Za-z]*[oO]|--rcfile|--init-file)$/.test(text)) index += 1;
  }
  return isShell ? { stdin: true } : null;
}

/** The name of a shell-allocated descriptor referenced by a plain expansion. */
function expandedOutputFd(word) {
  const [part, suffix] = word.parts;
  if (part?.kind !== 'var' || !/^[A-Za-z_]\w*$/.test(part.name)) return null;
  // For a braced expansion only accept the name itself, with no subscript or operator.
  if (part.braced && part.end - part.start !== part.name.length + 3) return null;
  if (word.parts.length === 1) return { source: `{${part.name}}`, moves: false };
  // Bash only moves a descriptor when the trailing dash is unquoted.
  const afterExpansion = part.end + (part.quoted === 'double' ? 1 : 0);
  if (word.parts.length === 2 && suffix.kind === 'literal' && suffix.text === '-' &&
      suffix.start === afterExpansion && suffix.end === suffix.start + 1) {
    return { source: `{${part.name}}`, moves: true };
  }
  return null;
}

/**
 * Where one command sends its output descriptors: a file, null for nothing
 * that is followed, or `{ from }` for a descriptor from outside this command.
 */
function outputRedirections(command) {
  const descriptors = new Map();
  const words = command.filter((item) => item.type === 'word').map((item) => item.word);
  const bareExec = bareExecCommand(words, command.classification);
  for (const [index, item] of command.entries()) {
    if (item.type !== 'redirection-target') continue;
    if (item.operator === '>&') {
      const target = redirectionFdBefore(command, index - 1, 1);
      const value = staticWordText(item.word);
      const expanded = value === null ? expandedOutputFd(item.word) : null;
      const source = expanded?.source ?? (/^\d+-?$/.test(value ?? '') ? Number.parseInt(value, 10) : null);
      // `>&$X` with a name from elsewhere can be stdout itself, so the file from before stays.
      // `exec >&$saved` puts back the output from before the file.
      let file = null;
      if (descriptors.has(source)) file = descriptors.get(source);
      else if (value === null && !bareExec) file = { from: source, otherwise: descriptors.has(target) ? descriptors.get(target) : { from: target } };
      else if (source !== null) file = { from: source };
      descriptors.set(target, file);
      // `1>&3-` moves the descriptor, so the one it came from is closed.
      const moves = expanded?.moves ?? value?.endsWith('-');
      if (source !== null && source !== target && moves) descriptors.set(source, null);
    } else if (['>', '>>', '>|', '<', '<>', '<&', '<<', '<<-'].includes(item.operator)) {
      // `<>` opens a file for both directions and does not empty it.
      const output = item.operator.startsWith('>') || item.operator === '<>';
      const operatorIndex = index - (isHereStringTarget(command, index, item) ? 2 : 1);
      const fd = redirectionFdBefore(command, operatorIndex, item.operator.startsWith('>') ? 1 : 0);
      const text = output ? fileKey(item.word) : '';
      descriptors.set(fd, text === '' ? null : { text, append: item.operator === '>>' || item.operator === '<>', force: item.operator === '>|' });
    }
  }
  return descriptors;
}

/**
 * The last stdout redirection: a file, null for a descriptor, or undefined
 * when it still uses the output from outside this command.
 */
function stdoutFileTarget(command) {
  let target = outputRedirections(command).get(1);
  while (target?.from !== undefined) {
    if (target.from === 1) return undefined;
    if (!('otherwise' in target)) return null;
    target = target.otherwise;
  }
  return target;
}

/**
 * The files behind the redirection of descriptor `fd`, or undefined when it
 * changes nothing. `openFiles` gives the files that are already open on a
 * descriptor. `resolved` keeps the answers for one set of open files, as many
 * descriptors can be copies of the same one.
 */
export function outputTargets(target, fd, openFiles, context, resolved = new Map()) {
  if (target === undefined) return undefined;
  if (target === null) return [];
  if (!resolved.has(target)) {
    const files = new Map();
    const add = (file) => { if (!files.has(file.text)) files.set(file.text, file); };
    // The shell opened these files earlier. The command does not truncate them.
    const addOpen = (texts) => { if (chargeAnalysisWork(context, texts.size)) for (const text of texts) add({ text, append: true }); };
    let unopened = null;
    for (let current = target; current !== null && current !== undefined && chargeAnalysisWork(context, 1); current = current.otherwise) {
      if (current.from === undefined) {
        // A later command can read the same descriptor by its path.
        add(current);
        const source = fdFileNumber(current.text);
        if (source !== null) addOpen(openFiles(source) ?? new Set());
        break;
      }
      const open = openFiles(current.from);
      if (open !== undefined) addOpen(open);
      else if (!('otherwise' in current)) unopened = current.from;
    }
    resolved.set(target, { targets: [...files.values()], unopened });
  }
  const { targets, unopened } = resolved.get(target);
  // A copy of an output that nothing redirected ends what was open here.
  return targets.length === 0 && unopened === fd ? undefined : targets;
}

/** True when this cat command copies its standard input rather than a file argument. */
export function catCopiesStdin(words, commandIndex) {
  for (const word of words.slice(commandIndex + 1)) {
    const text = staticWordText(word);
    if (text === null) return false;
    if (text === '-') continue;
    if (!text.startsWith('-')) return false;
  }
  return true;
}

/** The files that `tee` writes. */
export function teeTargets(words, commandIndex) {
  const operands = words.slice(commandIndex + 1).map(fileKey);
  return operands.filter((text) => !text.startsWith('-')).map((text) => ({ text, append: true }));
}

/** True when the shell passes a word on as it is written, as in `'echo "$HOME"'`. */
function isFixedWord(word) {
  const text = staticWordText(word);
  return text !== null && (word.canExpand === false || !/[$`*?\[~]/.test(text));
}

// Variables with another value each time.
const CHANGING_NAMES = /^(?:S?RANDOM|SECONDS|LINENO|EPOCH\w+|BASH\w*|FUNCNAME|DIRSTACK|_)$/;

/** One unambiguous open of a fixed file. Other redirections may fail first. */
function truncatingRedirection(command, noclobber, writes) {
  const redirections = command.filter((item) => item.type.startsWith('redirection-'));
  const operator = redirections.at(-2);
  const target = redirections.at(-1);
  if (target?.type !== 'redirection-target' || operator?.type !== 'redirection-operator' ||
      (target.operator !== '>|' && (target.operator !== '>' || noclobber))) return null;
  if (redirections.length !== 2 &&
      !(redirections.length === 3 && /^\d$/.test(unquotedStaticWordText(redirections[0].word) ?? ''))) return null;
  const text = fileKey(target.word);
  // A quoted variable with one value names the same file each time.
  const isSteady = target.word.parts.every((part) => part.name === undefined ? part.kind === 'literal'
    : part.kind === 'var' && part.quoted === 'double' && part.arrayOperation !== true && (part.arraySubscript ?? null) === null && !CHANGING_NAMES.test(part.name) && (writes.names.get(part.name)?.count ?? 0) < 2);
  if (isSteady && /^[A-Za-z0-9_./\u0000-]+$/.test(text) && text.includes('\u0000') && !/^\/(?:dev|proc)\//.test(text)) return text;
  // Do not resolve globs, brace expansions or aliases of descriptors.
  return /^(?:\u0000PWD\u0000\/)?[A-Za-z0-9_./-]+$/.test(text) && !/^\/(?:dev|proc)\//.test(text) ? text : null;
}

/** A brace group can replace a file when its entire body prints only fixed text. */
function groupWritesFixedText(commands, closeIndex, frame, context) {
  for (let index = frame.openedAt; index < closeIndex; index += 1) {
    const command = commands[index];
    if (command.frame !== frame || command.executionCertain !== true || command.ownShell ||
        command.some((item) => item.type !== 'word')) return false;
    const words = command.map((item) => item.word);
    if (index === frame.openedAt && unquotedStaticWordText(words.shift()) !== '{') return false;
    if (words.length === 0 && index === frame.openedAt) continue;
    const name = staticWordText(words.shift());
    if (context.functionNames.has(name) || !words.every(isFixedWord)) return false;
    if (name === ':' || name === 'echo') continue;
    if (name !== 'printf' || staticWordText(words[0])?.startsWith('-v')) return false;
  }
  return true;
}

/** True when echo, printf or a cat with a fixed heredoc prints text that no earlier command can have changed. */
function printsFixedText(command, words, context) {
  const { classification } = command;
  if (classification.identityCertain !== true || classification.candidates.length !== 1) return false;
  const [{ commandName, effectiveIndex }] = classification.candidates;
  if (context.functionNames.has(commandName)) return false;
  if (commandName === ':' || commandName === 'echo' || commandName === 'printf') return words.slice(effectiveIndex + 1).every(isFixedWord);
  if (commandName !== 'cat' || !catCopiesStdin(words, effectiveIndex)) return false;
  const inputs = command.filter((item) => item.type === 'redirection-operator' && item.token.operator.startsWith('<'));
  return inputs.length === 1 && context.heredocsByOperator.get(inputs[0].token.start)?.parts.length === 0;
}

// Commands that write no file by themselves.
const WRITES_NO_FILE = new Set([
  ':', '[', '[[', 'cat', 'chmod', 'echo', 'exit', 'export', 'false', 'grep', 'head', 'ls', 'mkdir', 'printf', 'read', 'set', 'sleep', 'tail', 'test', 'true', 'wc',
]);

/**
 * True when a command surely does not bring old text back into an emptied
 * file. The text can be in a variable, a copy, a link, an index or an archive,
 * so any command that is not known to be harmless counts.
 */
function leavesFilesAlone(command, words, isEmptied, writes, outputsOpen, context) {
  const { classification } = command;
  // A later pass of a loop, or a call of a function, comes behind commands that were not read yet.
  if (command.inLoop || command.inFunctionBody) return false;
  for (const item of command) {
    if (runsCommand(item.word?.parts ?? context.heredocsByOperator.get(item.token.start)?.parts ?? [])) return false;
  }
  if (printsFixedText(command, words, context)) return true;
  const { candidates } = classification;
  const [candidate] = candidates;
  // It runs the emptied file, or the fixed text that is in there now.
  const file = candidates.length === 1 ? runFile(words, candidate, writes, context.fixedValue) : null;
  if (file !== null) return isEmptied(file);
  if (candidates.length > 1 || classification.identityCertain !== true) return false;
  if (candidate !== undefined) {
    if (candidate.commandName === null || context.functionNames.has(candidate.commandName)) return false;
    const source = shellInputSource(words, candidate);
    if (source !== null) return source.file !== undefined && isEmptied(source.file);
    if (!WRITES_NO_FILE.has(candidate.commandName)) return false;
  } else if (words.length > 0 && classification.assignmentOnly !== true && classification.frameOps.length === 0) return false;
  // What it prints can be the old text, and the file it goes to can be a link.
  if (outputsOpen && candidate !== undefined) return false;
  return command.every((item, index) => {
    if (item.type !== 'redirection-target') return true;
    const text = staticWordText(item.word);
    if (item.operator === '>&') return /^[12]$/.test(text ?? '');
    return ['<', '<<', '<<-'].includes(item.operator) || isHereStringTarget(command, index, item) || text === '/dev/null';
  });
}

/** Whether an earlier exec or a surrounding block sends output somewhere. */
function outputsMayBeOpen(command, persistentOutputs) {
  if (persistentOutputs.size > 0) return true;
  for (let frame = command.frame ?? null; frame !== null; frame = frame.parent ?? null) if ((frame.outputs?.size ?? 0) > 0) return true;
  return false;
}

/** True when a set command surely turns noclobber off and changes nothing before it does. */
function clearsNoclobber(command, words, frames, context) {
  const { classification } = command;
  if (command.executionCertain !== true || command.inLoop || command.inFunctionBody || command.ownShell || command.operatorsBehind.includes('&') ||
      frames.some((frame) => frame.ownShell === true) || classification.identityCertain !== true || context.functionNames.has('set')) return false;
  const [name, ...options] = words.map(staticWordText);
  return name === 'set' && ((options.length === 1 && options[0] === '+C') ||
    (options.length === 2 && options[0] === '+o' && options[1] === 'noclobber'));
}

// Programs that run nothing from the words they get. What the second kind prints can be a script.
const TAKES_TEXT = new Set([':', '[', 'curl', 'export', 'gh', 'mkdir', 'test', 'wget']);
const PRINTS_TEXT = new Set(['cat', 'echo', 'grep', 'jq', 'printf']);

// A single `&` that is no part of `&&`, `|&` or a redirection.
const BACKGROUND_RE = /(?<![&<>|])&(?![&>])|\bcoproc\b/;

// Files that hold notes or values and not code, and ways to run a file without its name.
const NOTES_RE = /\.(?:csv|log|md|txt)$/i;
const RUNNER_FILE_RE = /^\0(?:GITHUB_OUTPUT|GITHUB_STEP_SUMMARY)\0$/;
const UNNAMED_FILES_RE = /\*|(?<!\$)\?|\[[^\[\]\s\0]+\]|(?<!\$)\{[^{},\s\0]*(?:,[^{},\s\0]*)+\}|\b(?:find|ls|parallel|run-parts|xargs)\b/;
// `"$N.txt"` and `"$N".txt` can be any of these files.
const VARIABLE_NOTES_RE = /\$(?:\{[^{}\s\0]+\}|\w+)["']?\.(?:csv|log|md|txt)\b/i;

function isNotes(name) {
  const file = name.slice(name.lastIndexOf('/') + 1);
  return NOTES_RE.test(file) && !file.includes('\0') && file.toLowerCase() !== 'cmakelists.txt' && /\w/.test(file.slice(0, file.lastIndexOf('.')));
}

function countNames(text, counts) {
  for (const [name] of text.toLowerCase().matchAll(/\w+/g)) counts.set(name, (counts.get(name) ?? 0) + 1);
}

/** Whether the script only ever writes to the file with this `fileKey`, so what is in it cannot run. */
function onlyWritten(name, commands, context) {
  if (!RUNNER_FILE_RE.test(name) && !isNotes(name)) return false;
  if (context.writtenNames === undefined) {
    const everywhere = new Map();
    const written = new Map();
    countNames(context.script, everywhere);
    for (const command of commands) for (const item of command) {
      if (item.type === 'redirection-target' && (item.operator === '>' || item.operator === '>>')) countNames(context.script.slice(item.word.start, item.word.end), written);
    }
    context.writtenNames = { everywhere, written, unnamed: UNNAMED_FILES_RE.test(context.script) || VARIABLE_NOTES_RE.test(context.script) };
  }
  const { everywhere, written, unnamed } = context.writtenNames;
  if (unnamed && !RUNNER_FILE_RE.test(name)) return false;
  // `N=build; bash "$N.txt"` names build.txt too, so the ending does not count.
  const names = name.slice(name.lastIndexOf('/') + 1).replace(/\.\w+$/, '').toLowerCase().match(/\w+/g) ?? [];
  return names.length > 0 && names.every((part) => everywhere.get(part) === written.get(part));
}

/** True when each redirection of a command that prints text sends it to a place that nothing runs. */
function printsToNotes(command, commands, context) {
  return command.every((item) => {
    if (item.type === 'word') return true;
    if (item.type === 'redirection-fd') return /^\d$/.test(unquotedStaticWordText(item.word) ?? '');
    if (item.type === 'redirection-operator') return ['>', '>>', '>&'].includes(item.token.operator) || context.heredocsByOperator.has(item.token.start);
    if (item.operator === '>&') return /^[12]$/.test(staticWordText(item.word) ?? '');
    if (item.operator !== '>' && item.operator !== '>>') return item.operator === '<<' || item.operator === '<<-';
    const name = fileKey(item.word);
    return /^\/dev\/(?:null|stderr|stdout)$/.test(name) || onlyWritten(name, commands, context);
  });
}

/**
 * True when the text of a command can start something in the background. It is
 * read as text, because a substitution, `bash -c '...'` or a here-document
 * can hold the `&`. Then a write from there can come at any later time.
 */
function mayRunInBackground(command, commands, words, plainOutput, context) {
  if (command.length === 0) return false;
  const { start } = command[0].word ?? command[0].token;
  const { end } = command[command.length - 1].word ?? command[command.length - 1].token;
  const heredocs = command.flatMap((item) => (item.type === 'redirection-operator' ? context.heredocsByOperator.get(item.token.start) ?? [] : []));
  if (!BACKGROUND_RE.test(context.script.slice(start, end)) &&
      !heredocs.some((heredoc) => BACKGROUND_RE.test(context.script.slice(heredoc.bodyStart, heredoc.contentEnd)))) return false;
  const onlyPrints = plainOutput && printsToNotes(command, commands, context);
  // `echo 'build & test'` only prints it.
  if (onlyPrints && (heredocs.length === 0 || command.classification.candidates[0]?.commandName === 'cat') && printsFixedText(command, words, context)) return false;
  // Neither does a program that takes the text as data, as in `curl "https://example.com/?a=1&b=2"`.
  const { candidates, identityCertain } = command.classification;
  const program = identityCertain && candidates.length === 1 ? candidates[0].commandName : null;
  const isData = TAKES_TEXT.has(program) || (PRINTS_TEXT.has(program) && onlyPrints);
  return !(isData && !context.functionNames.has(program) &&
    command.every((item) => (item.word === undefined ? !context.heredocsByOperator.has(item.token.start) : !runsCommand(item.word.parts))));
}

/** A umask that can take the write permission from the owner of a new file. */
function mayHideWrites(words, commandIndex) {
  const operands = words.slice(commandIndex + 1).map(staticWordText);
  return !operands.every((text) => text !== null && (/^-[pS]+$/.test(text) || (/^[0-7]{1,4}$/.test(text) && (Number.parseInt(text, 8) & 0o200) === 0)));
}

/** A set command that may turn on noclobber. */
function maySetNoclobber(words, commandIndex) {
  for (let index = commandIndex + 1; index < words.length; index += 1) {
    const word = words[index];
    const text = staticWordText(word);
    if (text === '--') return false;
    if (!isFixedWord(word) || /^-[A-Za-z]*C/.test(text) ||
        (/^-[A-Za-z]*o$/.test(text) && staticWordText(words[index + 1]) === 'noclobber')) return true;
  }
  return false;
}

/** What printf writes for a format such as `'eval "%s"\\n'` and fixed arguments, or null when a conversion is not %s or %b. */
function formattedText([formatWord, ...args]) {
  const format = staticWordText(formatWord);
  const pieces = format.match(/%%|%[sb]|%|[^%]+/g) ?? [];
  // The format is written once more for each round of arguments.
  if (pieces.includes('%') || format.startsWith('-') || args.length > 200 || format.length * (args.length + 1) > 50_000) return null;
  const spots = [];
  let text = '';
  const add = (piece, start, readsEscapes) => {
    spots.push({ at: text.length, start });
    // A blank keeps the places of the text behind an escape.
    text += readsEscapes ? piece.replace(/\\([\\"'n])/g, (all, char) => (char === 'n' ? ' \n' : ` ${char}`)) : piece;
  };
  const startOf = (word) => word.parts[0]?.start ?? word.start;
  // The format counts again for the arguments that are left.
  do {
    let place = startOf(formatWord);
    for (const piece of pieces) {
      const word = /^%[sb]$/.test(piece) ? args.shift() : undefined;
      if (word !== undefined) add(staticWordText(word), startOf(word), piece === '%b');
      else if (!/^%[sb]$/.test(piece)) add(piece === '%%' ? '%' : piece, place, true);
      place += piece.length;
    }
  } while (args.length > 0 && pieces.some((piece) => /^%[sb]$/.test(piece)));
  return text === '' ? null : { text, spots };
}

/**
 * The fixed text that echo, printf, or cat and tee with a quoted here-document
 * write, or null. `spots` say where the text from a place on is in the script.
 */
function fixedOutputText(command, words, { baseName, effectiveIndex }, context) {
  if (!ARGUMENT_COPIES.has(baseName)) {
    if (baseName !== 'cat' && baseName !== 'tee') return null;
    let heredoc = null;
    for (const [index, item] of command.entries()) {
      if (inputRedirection(command, index, item)?.fd === 0) heredoc = null;
      if (item.type === 'redirection-operator' && redirectionFdBefore(command, index) === 0) heredoc = context.heredocsByOperator.get(item.token.start) ?? heredoc;
    }
    if (heredoc === null || heredoc.expands || heredoc.shellFed) return null;
    const start = heredoc.baseOffset + heredoc.bodyStart;
    const body = `${context.script.slice(heredoc.bodyStart, heredoc.contentEnd)}\n`;
    if (!heredoc.stripTabs) return { text: body, spots: [{ at: 0, start }] };
    const spots = [];
    let removed = 0;
    const text = body.replace(/^\t+/gm, (tabs, place) => {
      spots.push({ at: place - removed, start: start + place + tabs.length });
      removed += tabs.length;
      return '';
    });
    return { text, spots: spots[0]?.at === 0 ? spots : [{ at: 0, start }, ...spots] };
  }
  let args = words.slice(effectiveIndex + 1);
  if (!args.every(isFixedWord)) return null;
  // What the command writes behind each argument, and behind the last one.
  let between = ' ';
  let end = '\n';
  let readsEscapes = true;
  if (baseName === 'echo') {
    for (; /^-[neE]+$/.test(staticWordText(args[0]) ?? ''); args = args.slice(1)) if (staticWordText(args[0]).includes('n')) end = '';
  } else {
    const [, line] = /^%[sb](\\n|\n)?$/.exec(staticWordText(args[0]) ?? '') ?? [null, null];
    if (line === null && (args.length !== 1 || /%/.test(staticWordText(args[0])))) return formattedText(args);
    readsEscapes = !/^%s/.test(staticWordText(args[0]));
    if (line !== null) args = args.slice(1);
    between = end = line ? '\n' : '';
  }
  const spots = [];
  let text = '';
  for (const word of args) {
    if (spots.length > 0) text += between;
    spots.push({ at: text.length, start: word.parts[0]?.start ?? word.start });
    // The blank keeps the places of the text behind a line break.
    text += readsEscapes ? staticWordText(word).replace(/\\n/g, ' \n') : staticWordText(word);
  }
  text += end;
  if (text === '') return null;
  // A bare `echo` still ends the line.
  if (spots.length === 0) spots.push({ at: 0, start: words[effectiveIndex].start });
  return { text, spots };
}

/** Reads a sed script piece by piece, and knows whether the next text goes into the output. */
class SedReader {
  constructor() {
    this.state = 'start';
    this.mark = '/';
    this.escaped = false;
  }

  /** In the second half of `s|a|b|`, or in the text of `a`, `i` and `c`. */
  get writes() {
    return this.state === 'replace' || this.state === 'text';
  }

  read(text) {
    for (const char of text) this.step(char);
  }

  step(char) {
    const { state } = this;
    if (this.escaped) {
      this.escaped = false;
      // `\|text|` is an address with another mark.
      if (state === 'start') [this.mark, this.state] = [char, 'address'];
    } else if (char === '\\' && state !== 'mark') this.escaped = true;
    else if (state === 'mark') [this.mark, this.state] = [char, 'find'];
    else if (state === 'address' || state === 'find' || state === 'replace') {
      if (char === this.mark) this.state = { address: 'start', find: 'replace', replace: 'other' }[state];
    } else if (char === '\n') this.state = 'start';
    else if (state === 'other') {
      if (char === ';' || char === '}') this.state = 'start';
    } else if (state === 'start') {
      if (char === '/') [this.mark, this.state] = [char, 'address'];
      else if (char === 's' || char === 'y') this.state = 'mark';
      else if (/[aic]/.test(char)) this.state = 'text';
      else if (/[A-Za-z:=#]/.test(char) && char !== 'I') this.state = 'other';
    }
  }
}

/**
 * The parts of a sed command that go into its output. `files` are the files
 * that `-i` changes, or null, and `programs` those with the script, as in `-f a.sed`.
 */
function sedOutput(words) {
  const scripts = [];
  const programs = [];
  const files = [];
  let inPlace = false;
  for (let index = 0; index < words.length; index += 1) {
    const text = staticWordText(words[index]);
    const first = words[index].parts[0];
    // `-e"s|a|$B|"` in one word.
    const glued = first?.kind === 'literal' ? /^(?:-[nErszu]*e|--expression=)(?=[^])/.exec(first.text)?.[0] : undefined;
    if (/^(?:-[nErszu]*e|--expression)$/.test(text ?? '')) scripts.push(words[index += 1]);
    else if (glued !== undefined) scripts.push({ parts: [{ ...first, text: first.text.slice(glued.length), kept: (first.kept ?? first.text).slice(glued.length) }, ...words[index].parts.slice(1)] });
    else if (/^(?:-[nErszu]*f|--file)$/.test(text ?? '')) programs.push(fileKey(words[index += 1] ?? words[index - 1]));
    else if (/^(?:-f|--file=)[^]/.test(text ?? '')) programs.push(text.replace(/^(?:-f|--file=)/, ''));
    else if (text === '-l') index += 1;
    else if (text !== null && /^(?:-[nErszu]*i|--in-place)/.test(text)) inPlace = true;
    else if (text === null || !text.startsWith('-')) files.push(words[index]);
  }
  // `sed -i '' ...` is the form on macOS.
  while (files.length > 0 && staticWordText(files[0]) === '') files.shift();
  if (scripts.length === 0 && programs.length === 0) scripts.push(files.shift());
  const parts = scripts.flatMap((word) => {
    const reader = new SedReader();
    return (word?.parts ?? []).filter((part) => {
      if (part.kind === 'literal') reader.read(part.kept ?? part.text);
      // A value ends an escape, and it can be the address or the mark.
      else reader.escaped = false;
      return part.kind !== 'literal' && reader.writes;
    });
  });
  return { parts, programs, files: inPlace ? files : null };
}

/** The fixed text of files that a filter such as `cat a b` or `sed s/x/y/ a` prints, from the files or its input. */
function copiedTexts(command, words, state, context) {
  const { candidates, identityCertain } = command.classification;
  const [candidate] = candidates;
  if (context.writtenScripts === null || candidate === undefined || identityCertain !== true || context.functionNames.has(candidate.commandName)) return [];
  if (candidate.baseName !== 'tee' && !INPUT_COPIES.has(candidate.baseName)) return [];
  const pieces = [];
  const add = (word) => {
    const piece = state.files.text(fileKey(word));
    if (piece !== null && !pieces.includes(piece)) pieces.push(piece);
  };
  const operands = candidate.baseName === 'tee' ? [] : words.slice(candidate.effectiveIndex + 1);
  if (!chargeAnalysisWork(context, operands.length + 1)) return [];
  if (candidate.baseName === 'tee' || operands.some((word) => staticWordText(word) === '-') || mayReadStdin(command, words, context)) {
    const isInput = (item, index) => item.type === 'redirection-operator' && item.token.operator.startsWith('<') && redirectionFdBefore(command, index) === 0;
    // `< file` and a here-document take the place of the pipe.
    if (!command.some(isInput)) pieces.push(...context.pipedTexts ?? []);
    for (const [index, item] of command.entries()) if (isInput(item, index) && item.token.operator === '<' && command[index + 1]?.word !== undefined) add(command[index + 1].word);
  }
  for (const word of operands.slice(0, 100)) add(word);
  return pieces;
}

/** The fixed text that `echo` and the like print, as a list with one piece or none. */
function printedText(command, words, context) {
  const { candidates, identityCertain } = command.classification;
  if (context.writtenScripts === null || candidates.length !== 1 || identityCertain !== true || context.functionNames.has(candidates[0].commandName)) return [];
  const printed = fixedOutputText(command, words, candidates[0], context);
  return printed === null ? [] : [{ ...printed, before: null, expands: /[$`]/.test(printed.text) }];
}

/** Text that is made of the text of other files, behind what the file had before. */
function joinedText(sources, before) {
  if (sources.length === 1 && before === null) return sources[0];
  return { text: '', spots: [], sources, before, expands: before?.expands === true || sources.some(({ expands }) => expands) };
}

/** The pieces of a text in order, each one once. */
function textPieces(last, budget) {
  const pieces = [];
  const seen = new Set();
  const open = [[last, false]];
  while (open.length > 0) {
    const [piece, isRead] = open.pop();
    if (piece === null) continue;
    if (isRead) {
      if (piece.text !== '') pieces.push(piece);
      continue;
    }
    if (seen.has(piece) || !spendBudget(budget, 1 + (piece.sources?.length ?? 0))) continue;
    seen.add(piece);
    open.push([piece, true]);
    for (const source of [...piece.sources ?? []].reverse()) open.push([source, false]);
    open.push([piece.before, false]);
  }
  return pieces;
}

/** Remember what a command such as `cat input > file` or `tee file` put into a file. */
function noteFileWrite(command, words, inputUse, stdoutTargets, openFiles, noclobber, preCommandState, state, context, copied) {
  const { candidates, identityCertain } = command.classification;
  // The shell empties the file, whatever the command is. For a block, that was at its start.
  const endsBlock = command.closedSubshell !== null || command.classification.frameOps.some(({ op }) => op === 'close');
  if (!endsBlock) for (const { text, append, force } of stdoutTargets) if (!append && (force || !noclobber) && command.executionCertain === true) state.files.setText(text, null);
  const copy = candidates.find(({ baseName }) => /^(?:cp|mv|ln|install|rsync)$/.test(baseName));
  const limit = copyBudget(context);
  // Behind these a file can be gone, and a copy of it does nothing.
  const { movesFiles } = limit;
  if (candidates.some(({ baseName }) => /^(?:mv|rm|unlink)$/.test(baseName))) limit.movesFiles = true;
  if (copy !== undefined) {
    const operands = words.slice(copy.effectiveIndex + 1).map(fileKey);
    // The word behind `install -m` is a mode and no file.
    const isValue = (index, options) => copy.baseName === 'install' && options.test(operands[index - 1] ?? '');
    const filesWith = (options) => operands.filter((text, index) => !text.startsWith('-') && !isValue(index, options));
    // -S has a value in GNU install and none on macOS.
    const all = filesWith(/^(?:-[A-Za-z]*[gmoS]|--(?:group|mode|owner|suffix))$/);
    const files = all.length === 1 ? filesWith(/^(?:-[A-Za-z]*[gmo]|--(?:group|mode|owner|suffix))$/) : all;
    // `cp -t dir file` has the folder in front.
    const folderAt = copy.baseName === 'rsync' ? -1 : operands.findIndex((text) => /^(?:-[A-Za-z]*t|--target-directory(?:=[^]*)?)$/.test(text));
    if (folderAt !== -1) {
      const folder = operands[folderAt].includes('=') ? operands[folderAt].replace(/^[^=]*=/, '') : operands[folderAt + 1];
      if (files.includes(folder)) files.splice(files.indexOf(folder), 1);
      files.push('', folder ?? '');
    }
    const use = files.length === 2 ? state.getFile(files[0]) : null;
    if (use !== null && use !== undefined) state.setFile(files[1], use);
    // A copy that may not happen leaves the text from before, and so does one into a folder.
    const isFollowed = limit.remaining > 0 && limit.files > 0;
    const isCertain = command.executionCertain === true && isFollowed && copy.baseName !== 'rsync' && !operands.some((text) => /^(?:-[A-Za-z]*[niu]|--(?:interactive|no-clobber|update))/.test(text));
    const addText = (target, text, replaces) => {
      if (text !== null) state.files.setText(target, joinedText([text], replaces ? null : state.files.text(target)));
      else if (replaces) state.files.setText(target, null);
    };
    if (files.length === 2) {
      const text = state.files.text(files[0]);
      // Fixed text in the place of the old file, as with `cp safe.sh f.sh`. Without the first one cp changes nothing.
      if (isCertain && movesFiles !== true && text !== null && !text.expands && !context.functionNames.has(copy.commandName) && state.files.isFixed(files[0]) && identityCertain === true && operands.length === 2 && /^(?:cp|mv)$/.test(copy.baseName)) state.deleteFile(files[1]);
      addText(files[1], text, isCertain);
    }
    // The last word can be a folder. Then every file keeps its name in there.
    if (!chargeAnalysisWork(context, files.length)) return;
    for (const file of files.slice(0, -1)) {
      const name = file.split('/').pop();
      if (/^\.{0,2}$/.test(name)) continue;
      const inFolder = `${files.at(-1)}/${name}`;
      const moved = state.getFile(file);
      if (moved !== null && moved !== undefined) state.setFile(inFolder, moved);
      addText(inFolder, state.files.text(file), false);
    }
    const isRecursive = /^(?:mv|ln)$/.test(copy.baseName) || (copy.baseName !== 'install' && operands.some((text) => /^(?:-[A-Za-z]*[rRa][A-Za-z]*|--(?:recursive|archive))$/.test(text)));
    for (const file of files.slice(0, -1)) {
      const hasGlob = /[*?[]/.test(file);
      if (file === '' || (!isRecursive && !hasGlob)) continue;
      if (!hasGlob && (state.files.text(file) !== null || state.getFile(file))) continue;
      // A folder that is there already gets the copied one inside.
      for (const { use: held, text, named, inside } of state.files.below(file, files.at(-1), isRecursive, limit)) {
        for (const pieces of [named, inside]) {
          if (pieces.length === 0) continue;
          const target = `${files.at(-1)}/${pieces.join('/')}`;
          if (held !== null && held !== undefined) state.setFile(target, held);
          addText(target, text, false);
        }
      }
    }
    return;
  }
  const candidate = candidates.find(({ baseName }) => INPUT_COPIES.has(baseName) || DATA_READERS.has(baseName));
  if (candidate === undefined || QUIET_COMMANDS.has(candidate.baseName) || DIGEST_COMMANDS.has(candidate.baseName)) return;
  const copies = candidate.baseName === 'cat' && catCopiesStdin(words, candidate.effectiveIndex);
  const fromFiles = fileInputUse(command, words, preCommandState, context);
  const joinsFiles = candidate.baseName === 'cat' && !copies;
  if (joinsFiles && fromFiles === null && copied.length === 0) return;
  const edits = candidate.baseName === 'sed' ? sedOutput(words.slice(candidate.effectiveIndex + 1)) : null;
  const targets = edits !== null && edits.files !== null ? edits.files.map((word) => ({ text: fileKey(word), append: true, force: false })) : candidate.baseName === 'tee' ? [...stdoutTargets, ...teeTargets(words, candidate.effectiveIndex).flatMap((target) => outputTargets(target, null, openFiles, context) ?? [])] : stdoutTargets;
  if (targets.length === 0) return;
  // A function with this name can print something else, or run after the real command did.
  const redefined = context.functionNames.has(candidate.commandName);
  const printsArguments = ARGUMENT_COPIES.has(candidate.baseName);
  let outputUse = strongerUse(joinsFiles ? null : inputUse, fromFiles);
  let fixedOutput = false;
  if (edits !== null) {
    outputUse = strongerUse(edits.files === null ? outputUse : null, strongestUse(edits.parts, preCommandState, context, 0).found);
    for (const program of edits.programs) outputUse = strongerUse(outputUse, preCommandState.getFile?.(program) ?? null);
  }
  if (printsArguments) {
    const args = words.slice(candidate.effectiveIndex + 1);
    const texts = args.map(staticWordText);
    const assignsVariable = !redefined && candidate.baseName === 'printf' && texts[0]?.startsWith('-v') === true;
    const format = assignsVariable ? 'plain' : candidate.baseName === 'printf' && !redefined ? printfOutputKind(texts) : 'arguments';
    fixedOutput = assignsVariable || args.every(isFixedWord);
    outputUse = format === 'plain' ? null : strongestUse(args.flatMap((word) => word.parts), preCommandState, context, 0).found;
    if (outputUse !== null && format === 'quoted') outputUse = { ...outputUse, shellQuoted: true };
    if (redefined) outputUse = strongerUse(outputUse, inputUse);
  }
  if (candidate.baseName === 'tee' && !redefined && command.executionCertain === true && !words.some((word) => /^-(?:\w*a|-append)/.test(staticWordText(word) ?? ''))) {
    for (const { text } of teeTargets(words, candidate.effectiveIndex)) if (fdFileNumber(text) === null) state.files.setText(text, null);
  }
  const fixedText = redefined || context.writtenScripts === null ? null : fixedOutputText(command, words, candidate, context);
  // `cat safe.sh > f.sh`, where all that it prints is known and names no variable.
  const joinsFixed = joinsFiles && copied.length > 0 && words.slice(candidate.effectiveIndex + 1).every((word) => state.files.text(fileKey(word))?.expands === false);
  for (const { text, append, force } of targets) {
    const replaces = !redefined && (copies || printsArguments || joinsFixed) && identityCertain === true && command.executionCertain === true && !append && (force || !noclobber);
    // A write that may not happen leaves the text from before, so both count.
    if (copied.length > 0) state.files.setText(text, joinedText(copied, state.files.text(text)));
    else if (fixedText !== null) {
      const before = state.files.text(text);
      state.files.setText(text, { ...fixedText, before, expands: before?.expands === true || /[$`]/.test(fixedText.text) });
    }
    if (outputUse === null || outputUse === undefined) {
      if (replaces && (copies || fixedOutput || joinsFixed)) state.deleteFile(text);
      continue;
    }
    const use = { ...outputUse, derived: true };
    state.setFile(text, replaces ? use : strongerUse(state.getFile(text) ?? null, use));
  }
}

/** Attacker text that cat, sed or another filter prints because it was previously written to one of its file operands. */
export function fileInputUse(command, words, state, context) {
  if (typeof state.getFile !== 'function') return null;
  const [candidate] = command.classification.candidates;
  if (candidate === undefined || !INPUT_COPIES.has(candidate.baseName) || command.classification.identityCertain !== true) return null;
  let found = null;
  for (const word of words.slice(candidate.effectiveIndex + 1)) {
    const text = fileKey(word);
    if (text.startsWith('-')) continue;
    const fd = fdFileNumber(text);
    const stored = namesUnknownFd(word) ? strongestFdUse(context.fdInputs ?? new Map()) : fd !== null ? fdUse(context.fdInputs ?? new Map(), fd) : state.getFile(text);
    if (stored !== null && stored !== undefined) found = strongerUse(found, stored);
  }
  return found;
}

// Filters that read the standard input only without a file, and the operands they take before one.
const OPERANDS_BEFORE_FILES = new Map([
  ['cat', 0], ['cut', 0], ['head', 0], ['sort', 0], ['tac', 0], ['tail', 0], ['uniq', 0], ['awk', 1], ['grep', 1], ['jq', 1], ['sed', 1],
]);

/** False when a filter surely reads only the files it names, as in `sort list.txt < other.txt`. */
function mayReadStdin(command, words, context) {
  const { candidates, identityCertain } = command.classification;
  if (candidates.length !== 1 || identityCertain !== true || context.functionNames?.has(candidates[0].commandName)) return true;
  const { baseName, effectiveIndex } = candidates[0];
  const before = OPERANDS_BEFORE_FILES.get(baseName);
  const operands = words.slice(effectiveIndex + 1).map(staticWordText);
  if (before === undefined || operands.some((text) => text === null || text === '-' || text === '/dev/stdin' || fdFileNumber(text) !== null)) return true;
  const files = operands.filter((text, index) => {
    const previous = operands[index - 1] ?? '';
    // The word behind an option can be its value. No option of cat has one.
    return !text.startsWith('-') && (baseName === 'cat' || previous === '--' || !previous.startsWith('-'));
  });
  return files.length <= before;
}

/** Attacker text in a file that a redirection such as `< file` opens as the standard input. */
function redirectedFileUse(command, state, context) {
  let found = null;
  for (const [index, item] of command.entries()) {
    const redirection = inputRedirection(command, index, item);
    if (redirection === null || redirection.hereString || redirection.fd !== 0) continue;
    const text = fileKey(item.word);
    const fd = fdFileNumber(text);
    found = (fd !== null ? fdUse(context.fdInputs ?? new Map(), fd) : state.getFile?.(text)) ?? null;
  }
  return found;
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

/** The attacker text that a pipe or `< <(...)` brings to the standard input, or null. */
function streamedUse(tokens, start, end, state, context) {
  if (!chargeAnalysisWork(context, Math.max(1, end - start))) return null;
  const { found } = outputTaint({ tokens: tokens.slice(start, end) }, state, context, 0);
  return useRank(found) === 3 ? found : null;
}

/** Report attacker text in the output of commands that a shell runs. */
function reportOutput(source, state, events, context, consumer, kind = 'shell-input') {
  const { found } = outputTaint(source, state, context, 0);
  if (useRank(found) === 3) addEvent(events, found.part, found.provenance, kind, consumer);
}

function analyzeArraySubscript(subscript, start, state, events, context, associative = false) {
  if (subscript === null || subscript === undefined || subscript === '' || subscript === '@' || subscript === '*') return;
  if (!chargeAnalysisWork(context, Math.max(1, subscript.length))) return;
  const tokens = lexShell(subscript, start, context.depth + 1, context.diagnostics, context.lexBudget, { doubleBrackets: context.doubleBrackets, line: true });
  if (associative) {
    // An associative subscript is a string key, not an arithmetic expression.
    // Command substitutions written in the key still run; variables in it are data.
    for (const token of tokens) {
      for (const part of token.parts ?? []) {
        analyzeOperation(part, state, events, { ...context, depth: context.depth + 1 });
        if (part.kind === 'substitution') analyzeSubstitution(part, state, events, { ...context, depth: context.depth + 1 });
      }
    }
    return;
  }
  analyzeArithmetic(tokens, state, events, { ...context, depth: context.depth + 1 });
}

function assignmentSubscriptParts(word, assignment) {
  const start = word.start + assignment.subscriptOffset;
  const parts = [];
  for (const part of word.parts) {
    if (part.end <= start) continue;
    if (part.kind !== 'literal' || part.name !== undefined) {
      parts.push(part);
      continue;
    }
    const offset = Math.max(0, start - part.start);
    const close = part.text.indexOf(']=', offset);
    const before = part.text.slice(offset, close === -1 ? undefined : close);
    if (before !== '') {
      const pieceStart = part.start + offset;
      parts.push({ ...part, text: before, start: pieceStart, end: pieceStart + before.length });
    }
    if (close !== -1) return { start, end: part.start + close, parts };
  }
  return null;
}

function analyzeAssignmentArraySubscript(word, assignment, state, events, context) {
  const subscript = assignmentSubscriptParts(word, assignment);
  if (subscript === null || subscript.parts.length === 0) return;
  analyzeArithmetic([{ type: 'word', start: subscript.start, end: subscript.end, parts: subscript.parts }], state, events, context);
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
      analyzeOperation(part, state, events, context);
      if (part.kind === 'substitution') analyzeSubstitution(part, state, events, context, true);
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

function analyzeSubstitution(part, state, events, context, arithmeticOperand = false) {
  const nested = { ...context, depth: context.depth + 1, outputs: undefined };
  if (part.arithmetic === true) return analyzeArithmetic(part.tokens, state, events, nested);
  const before = events.length;
  const inner = new TaintState(state);
  analyzeTokens(part.tokens, inner, events, nested);
  inner.files.passOn(context);
  if (!arithmeticOperand) return;
  // Count a direct copy once, even when the expansion inside was unquoted.
  const { found } = outputTaint(part, state, context, 0, true);
  if (useRank(found) === 3 && found.derived !== true && found.part.digits !== true &&
      !events.slice(before).some((event) => event.start === found.part.start)) {
    addEvent(events, found.part, found.provenance, 'test-expansion');
  }
}

/** The commands in `${NAME#$(cmd)}` and the like. The caller can read the subscript on its own. */
function analyzeOperation(part, state, events, context, readsSubscript = true) {
  for (const command of [...(readsSubscript ? part.subscriptCommands ?? [] : []), ...(part.commands ?? [])]) analyzeSubstitution(command, state, events, { ...context, streamIsData: false });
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
    fdInputs: context.fdInputs,
    unproven: context.unproven,
    writtenScripts: context.writtenScripts,
    streamIsData: false,
    bashArrays: shell === null ? context.bashArrays : commandBaseName(shell) === 'bash',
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

function associativeArrayDeclaration(words, candidates, wordIndex) {
  return candidates.some((candidate) => {
    if (!LOCAL_DECLARATIONS.has(candidate.commandName)) return false;
    for (let index = candidate.effectiveIndex + 1; index < wordIndex; index += 1) {
      const text = staticWordText(words[index]);
      if (text === '--') break;
      if (text !== null && text.startsWith('-') && text.includes('A')) return true;
    }
    return false;
  });
}

/** The fixed operands of `unset`. With an option other than -v, it does not remove variables. */
function unsetOperands(words, commandIndex) {
  const operands = [];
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
    if (text !== null) operands.push(text);
  }
  return operands;
}

function unsetVariableNames(words, commandIndex) {
  return unsetOperands(words, commandIndex).filter((text) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(text));
}

function unsetArrayElementNames(words, commandIndex) {
  const names = [];
  for (const text of unsetOperands(words, commandIndex)) {
    const match = /^([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]$/.exec(text);
    if (match !== null) names.push({ name: match[1], subscript: match[2] });
  }
  return names;
}

/** True when `exec` only changes redirections and does not start a command. */
function bareExecCommand(words, classification) {
  if (classification.candidates.length !== 0) return false;
  let index = classification.prefixEnd;
  while (index < words.length && assignmentInfo(words[index]) !== null) index += 1;
  let text = staticWordText(words[index]);
  if (text === 'command' || text === 'builtin') {
    index += 1;
    text = staticWordText(words[index]);
  }
  return text === 'exec' && index + 1 === words.length;
}

/**
 * True for a command that leaves its last word in $_, or nothing when it only
 * assigns. A test, a loop header and a function definition keep the old text.
 */
function setsLastWord(command, words) {
  const { prefixEnd, assignmentOnly, candidates } = command.classification;
  if (words.length <= prefixEnd || (!assignmentOnly && candidates.length === 0)) return false;
  if (words[prefixEnd].testRegion === true || words[prefixEnd].arithmetic === true || unquotedStaticWordText(words[prefixEnd]) === 'function') return false;
  return !(command.operatorsBehind[0] === '(' && command.operatorsBehind[1] === ')');
}

function noteTaintAdditionForCommand(command, name) {
  for (let frame = command.groupFrame ?? null; frame !== null && frame !== undefined; frame = frame.parentGroup ?? null) {
    frame.clears.delete(name);
  }
}

// Places in the text of a written script start here, so they differ from places in the script around it.
const WRITTEN_TEXT_OFFSET = 1e9;
const SHEBANG_RE = /^#!\s*(?:\S*\/env\s+(?:-\S+\s+)*)?(\S+)/;

/**
 * Report the uses in a script file that this script wrote as fixed text, as
 * in `echo '$T' > f.sh; bash f.sh`. They are judged like those in
 * `bash -c '...'`, with the names that a new shell gets from this one.
 */
function analyzeWrittenScript(words, commandIndex, file, state, events, context) {
  const { writtenScripts } = context;
  const last = writtenScripts === null ? null : state.files.text(file.name);
  if (last === null || !last.expands) return;
  const { budget, seen } = writtenScripts;
  const pieces = textPieces(last, budget);
  const code = pieces.map(({ text }) => text).join('');
  const program = commandBaseName(staticWordText(words[commandIndex]));
  const shell = file.direct ? commandBaseName(SHEBANG_RE.exec(code)?.[1] ?? 'bash') : POSIX_SHELLS.has(program) ? program : null;
  if (shell !== null && !POSIX_SHELLS.has(shell)) return;
  const before = words.slice(0, commandIndex).map((word) => staticWordText(word) ?? '');
  // sudo and env -i start it without these names.
  if (before.some((text) => commandBaseName(text) === 'sudo') && !before.some((text) => /^(?:-E|--preserve-env)/.test(text))) return;
  if (before.some((text) => /^(?:-|-i|--ignore-environment)$/.test(text))) return;
  let nested = new TaintState(state);
  if (shell !== null) {
    nested = nestedShellState(words, file.index - 1, commandIndex, state, context);
    nested.outer = { get: (name) => (state.files.isExported(name) ? state.get(name) : undefined) };
  }
  const found = [];
  const diagnostics = [];
  analyzeShellText(code, nested, found, {
    baseOffset: WRITTEN_TEXT_OFFSET, depth: context.depth + 1, diagnostics, budget, heredocBudget: budget, lexBudget: budget, analysisBudget: budget,
    fdInputs: context.fdInputs, unproven: [], streamIsData: false, writtenScripts: null,
    bashArrays: shell === null ? context.bashArrays : shell === 'bash', doubleBrackets: shell === null ? context.doubleBrackets : DOUBLE_BRACKET_SHELLS.has(shell),
  });
  if (budget.remaining === 0) noteWorkLimit(context.diagnostics, budget);
  if (found.length === 0) return;
  const spots = [];
  let length = 0;
  for (const piece of pieces) {
    for (const { at, start } of piece.spots) spots.push({ at: length + at, start });
    length += piece.text.length;
  }
  const place = (offset) => {
    if (offset === null || offset < WRITTEN_TEXT_OFFSET) return offset;
    const at = offset - WRITTEN_TEXT_OFFSET;
    let low = 0;
    for (let high = spots.length; high - low > 1;) {
      const middle = (low + high) >> 1;
      if (spots[middle].at <= at) low = middle;
      else high = middle;
    }
    return spots[low].start + at - spots[low].at;
  };
  for (const event of found) {
    const start = place(event.start);
    // Run again with other arguments, the same place can use another value.
    const key = `${start} ${event.sourceEnv}`;
    if (seen.has(key)) continue;
    seen.add(key);
    events.push({ ...event, start, end: place(event.end), copyStart: place(event.copyStart), copyEnd: place(event.copyEnd) });
  }
}

/** The innermost block around a command that has a shell of its own, or null. */
function shellFrame(command) {
  let { frame } = command;
  while (frame !== null && frame.ownShell !== true) frame = frame.parent;
  return frame;
}

/** The names that a function exports, and those of the script when a call of it is not followed. */
function functionExports({ writtenScripts }, name) {
  if (writtenScripts === null) return null;
  if (!writtenScripts.functionExports.has(name)) writtenScripts.functionExports.set(name, { names: new Set(), always: null });
  return writtenScripts.functionExports.get(name);
}

/** True when a function of this script changes the folder of its caller. */
function functionsMove(commands) {
  return commands.some((command) => command.inFunctionBody && !command.ownShell && shellFrame(command) === null &&
    FOLDER_COMMANDS.has(commandResolution(command.classification).commandName));
}

/**
 * The name of the file that a command runs by its path, as in `./f.sh`, or
 * null. A name without a slash is looked up on PATH.
 */
function runFile(words, { effectiveIndex }, writes, fixedValue) {
  const word = words[effectiveIndex];
  if (word === undefined) return null;
  // A name with more than one value can stand for another file here.
  const isPlain = word.parts.every((part) => (part.kind === 'var'
    ? part.arrayOperation !== true && (part.arraySubscript ?? null) === null && (writes.names.get(part.name)?.count ?? 0) < 2
    : part.name === undefined));
  const name = fileKey(word);
  // With another PATH, the value of "$FILE" can be found in this folder.
  if (!isPlain || !/^\u0000|\//.test(writes.names.has('PATH') ? name : knownName(name, fixedValue))) return null;
  // `env -C DIR` starts it in another folder.
  return words.slice(0, effectiveIndex).some((before) => /^(?:-C|--chdir)/.test(staticWordText(before) ?? '')) ? null : name;
}

function analyzeTokens(tokens, state, events, outerContext) {
  const commands = splitSimpleCommands(tokens, outerContext.bashArrays);
  attachFrameRedirections(commands);
  const writes = collectWrites(commands);
  // What the script around this one found to be a number can be written here.
  if (writes.unknown.count > 0) state.forgetsNumbers = true;
  for (const name of writes.names.keys()) if (state.get(name)?.number === true) state.set(name, { ...state.get(name), number: false });
  const functions = definedFunctionNames(tokens);
  const ownExit = ['exit', 'return'].some((name) => functions.has(name) || outerContext.functionNames.has(name));
  const blocks = outerContext.bashArrays ? commandBlocks(commands) : undefined;
  const splitScopes = outerContext.bashArrays ? arraySplitScopes(commands, blocks, state) : null;
  const guards = ownExit ? new Map() : numberGuards(commands, writes, blocks);
  const guarded = new Map();
  const plain = outerContext.outputs === undefined || ownExit || !outerContext.bashArrays ? new Map() : plainGuards(commands, writes, blocks, outerContext.script);
  const plainNow = new Map();
  // Names with one fixed value from here on, and whether that is empty.
  const fixed = new Map();
  // Positional parameters inside one function body. They never become the
  // arguments of the script outside it, so each body has its own small map.
  const functionPositionals = new Map();
  const associativeKeys = new Set();
  let current = 0;
  const isSet = (name, whenEmpty) => {
    const written = writes.names.get(name);
    // What a loop or a function runs next can stand behind this command.
    const to = commands[current].inFunctionBody || commands[current].inLoop ? commands.length : current;
    if ((written?.count ?? 0) === 0) return !isWritten(writes.unknown, 0, to) && outerContext.isSet?.(name, whenEmpty) === true;
    if (written.count !== 1 || !fixed.has(name) || (whenEmpty && fixed.get(name) === '')) return false;
    return !isWritten(writes.unknown, 0, to);
  };
  const fixedValue = (name) => {
    const written = writes.names.get(name);
    const to = commands[current].inFunctionBody || commands[current].inLoop ? commands.length : current;
    if (isWritten(writes.unknown, 0, to)) return null;
    if ((written?.count ?? 0) === 0) return outerContext.fixedValue?.(name) ?? (name === 'IFS' ? ' \t\n' : null);
    if (written.count !== 1 || !fixed.has(name)) return null;
    return fixed.get(name);
  };
  const context = { ...outerContext, isSet, fixedValue, functions, functionsRunInput: outerContext.functionsRunInput === true || functionsRunInput(commands), hidesNames: outerContext.hidesNames === true || hidesNames(commands), functionsMove: outerContext.functionsMove === true || functionsMove(commands) };
  state.files.fixedValue = fixedValue;
  // Where the script is. A subshell and a function body have a place of their own.
  let scriptFolder = state.files.folder;
  const bodyFolders = new Map();
  const exportScopes = new Map();
  // What a subshell changed with a builtin, to be put back behind it.
  const subshells = [];
  // Descriptors that the command around this code already opened, and later the
  // ones that a bare exec opens. Nothing is known about other shell input.
  const persistentFdInputs = new Map(outerContext.fdInputs ?? []);
  // The files that a bare exec opened for the output of later commands, by descriptor.
  const persistentOutputs = new Map();
  // These can change on a path the analysis cannot prove was taken.
  let noclobber = outerContext.noclobber === true;
  // What such a script writes later, or at the same time, is not followed in order.
  let fileStateUncertain = commands.some((command) => command.startsProcessSubstitution);
  // The untrusted text that was in a file before a truncation emptied it, by the path of the file.
  const emptied = new Map();
  const isEmptied = (name) => emptied.get(state.files.path(name))?.doubt === state.files.doubt(name);

  for (const [commandIndex, command] of commands.entries()) {
    if (!chargeAnalysisWork(context, Math.max(1, command.length))) return;
    current = commandIndex;
    let shell = shellFrame(command);
    while (shell !== null && shell.folder === undefined) shell = shellFrame({ frame: shell.parent });
    state.files.folder = shell?.folder ?? bodyFolders.get(command.functionBody) ?? scriptFolder;
    splitScopes?.enter(current);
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
    for (const { name, change } of plain.get(commandIndex) ?? []) plainNow.set(name, (plainNow.get(name) ?? 0) + change);
    const words = command.filter((item) => item.type === 'word').map((item) => item.word);
    const wordIndexes = new Map(words.map((word, index) => [word, index]));
    const classification = command.classification ?? classifyCommand(words);
    const resolved = commandResolution(classification);
    const defines = command.operatorsBehind[0] === '(' && command.operatorsBehind[1] === ')';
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
    // Inside a block, only a conditional command or a separate process
    // can skip a replacement on the path to the next command.
    const startsGroup = command.groupFrame !== null && classification.frameOps.some((op) => op.kind === 'group' && op.op === 'open');
    // Without matching blocks there is nowhere to restore an optional write.
    const replacesArray = context.taintClearingEnabled !== false && classification.identityCertain &&
      (blocks !== null || command.executionCertain) && (!command.conditional || startsGroup) && !command.ownShell;
    if (splitScopes && replacesArray && command.inFunctionBody && LOCAL_DECLARATIONS.has(resolved.commandName)) {
      for (const word of words.slice(resolved.effectiveIndex + 1)) {
        const text = staticWordText(word);
        if (/^-[a-zA-Z]*[gpfF]/.test(text ?? '')) break;
        if (text?.startsWith('-')) continue;
        const name = assignmentInfo(word)?.name ?? text;
        if (/^[A-Za-z_]\w*$/.test(name ?? '')) splitScopes.write(current, name, true);
      }
    }
    // A function has arguments of its own. They start unknown to this
    // analysis, but `set` and `shift` inside the same body are followed.
    let ownPositionals = null;
    if (command.inFunctionBody) {
      const key = command.functionBody ?? 'function';
      if (!functionPositionals.has(key)) functionPositionals.set(key, new Map());
      ownPositionals = functionPositionals.get(key);
    }
    const visible = command.inFunctionBody
      ? { get: (name) => (OWN_IN_FUNCTION_RE.test(name) ? ownPositionals.get(name) : state.get(name)), getFile: (name) => state.getFile(name), files: state.files }
      : state;
    if (emptied.size > 0 && !leavesFilesAlone(command, words, isEmptied, writes, outputsMayBeOpen(command, persistentOutputs), context)) {
      if (!chargeAnalysisWork(context, emptied.size)) return;
      for (const { name, use } of emptied.values()) state.setFile(name, strongerUse(state.getFile(name) ?? null, use));
      emptied.clear();
    }
    const preCommandState = new PreCommandState(visible);
    const keep = (name) => preCommandState.keep(name);
    const opens = classification.frameOps.some((operation) => operation.op === 'open');
    for (let frame = command.frame ?? null; frame !== null; frame = frame.parent ?? null) {
      if (frame.inputUsesByFd !== undefined) break;
      frame.inputUsesByFd = new Map();
      if (opens && command.pipedFrom !== null) frame.inputUsesByFd.set(0, streamedUse(tokens, command.pipedFrom.start, command.pipedFrom.end, preCommandState, context));
      if (frame.readsFrom !== undefined) frame.inputUsesByFd.set(0, streamedUse(tokens, frame.readsFrom + 1, groupEnd(tokens, frame.readsFrom), preCommandState, context));
      if (frame.inputs !== undefined) mergeInputUses(frame.inputUsesByFd, inputUsesForRedirections(frame.inputs, preCommandState, context));
    }
    const candidates = classification.candidates;
    const commandWordIndexes = new Set(candidates.map((candidate) => candidate.effectiveIndex));
    const operandConsumers = new Map();
    const codeConsumers = new Map();
    const optionConsumers = new Map();
    const started = candidates.flatMap((candidate) => startedCommands(words, candidate));
    for (const candidate of [...candidates, ...started]) {
      if (candidate.commandName !== null) {
        const operands = inlineCodeOperands(words, candidate.effectiveIndex, candidate.baseName);
        for (const operand of operands) {
          if (!codeConsumers.has(operand)) codeConsumers.set(operand, candidate.baseName);
        }
        for (const operand of optionOperands(words, candidate.effectiveIndex, operands, candidate.baseName, context)) {
          if (!codeConsumers.has(operand)) optionConsumers.set(operand, candidate.baseName);
        }
      }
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
      if (ownPositionals !== null && OWN_IN_FUNCTION_RE.test(name)) {
        keep(name);
        if (provenance === undefined) ownPositionals.delete(name);
        else ownPositionals.set(name, provenance);
        noteTaintAdditionForCommand(command, name);
        return;
      }
      const frame = shellFrame(command);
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
    // A subshell and a function body keep an export. A call then takes it from the function.
    const exportNames = (names, isLocal = false) => {
      const frame = shellFrame(command);
      const holder = frame ?? command.functionBody;
      if (command.ownShell || !chargeAnalysisWork(context, names.length)) return;
      if (holder !== null && !exportScopes.has(holder)) {
        const { folder } = state.files;
        exportScopes.set(holder, { names: new Set(), outer: folder.exported });
        state.files.folder = { ...folder, exported: exportScopes.get(holder) };
        if (frame !== null) frame.folder = state.files.folder;
        else bodyFolders.set(holder, state.files.folder);
      }
      const exported = exportScopes.get(holder) ?? state.files.exported;
      const kept = frame !== null || holder === null || isLocal ? null : functionExports(context, holder.name);
      for (const name of names) for (const target of [exported.names, kept?.names, kept?.always]) target?.add(name);
    };
    // The text that a name already has stays when this may not replace it.
    const addTaint = (name, provenance, replaces) => {
      const current = ownPositionals !== null && OWN_IN_FUNCTION_RE.test(name) ? ownPositionals.get(name) : state.get(name);
      if (current !== undefined && (provenance.weak || (!replaces && current.weak !== true))) {
        const either = orText(current, provenance);
        if (either !== current) store(name, either);
        return;
      }
      store(name, { ...provenance, stored: current === undefined || current.stored === true });
    };

    // Inputs visible on numbered descriptors here: persistent ones, then the
    // redirection of a surrounding loop, then the command's own redirections.
    const directInputUses = inputRedirectionUses(command, preCommandState, context);
    const fdInputs = new Map(persistentFdInputs);
    const frames = [];
    for (let frame = command.frame ?? null; frame !== null && frame !== undefined; frame = frame.parent ?? null) frames.unshift(frame);
    for (const frame of frames) mergeInputUses(fdInputs, frame.inputUsesByFd);
    // The same for output: the innermost block that redirects a descriptor decides.
    const openOutputs = (fd, depth = frames.length) => {
      for (let index = depth - 1; index >= 0; index -= 1) if (frames[index].openOutputs?.has(fd)) return frames[index].openOutputs.get(fd);
      return persistentOutputs.get(fd);
    };
    for (const [depth, frame] of frames.entries()) {
      if (frame.openOutputs !== undefined) continue;
      const opened = new Map();
      const resolved = new Map();
      for (const [fd, target] of frame.outputs ?? []) {
        const targets = outputTargets(target, fd, (from) => openOutputs(from, depth), context, resolved);
        if (targets === undefined) continue;
        if (!chargeAnalysisWork(context, targets.length)) return;
        opened.set(fd, new Set(targets.map(({ text }) => text)));
        for (const { text, append, force } of targets) if (!append && (force || !noclobber)) {
          if (command.executionCertain === true) state.files.setText(text, null);
          context.outputs?.empty(text, { commands, command, index: commandIndex });
        }
      }
      frame.openOutputs = opened;
    }
    const redirectedOutputs = outputRedirections(command);
    // Behind a pipe, the output from outside is not the one of this command.
    const commandOutputs = (fd) => (fd === 1 && command.pipesToNext === true ? undefined : openOutputs(fd));
    const ownTargets = outputTargets(redirectedOutputs.get(1) ?? (redirectedOutputs.has(1) ? null : { from: 1 }), 1, commandOutputs, context);
    const stdoutTargets = ownTargets ?? [];
    if (!chargeAnalysisWork(context, stdoutTargets.length)) return;
    // A pipe takes the place of the standard input from outside.
    // The commands in front of the pipe still have it.
    context.fdInputs = new Map(fdInputs);
    const script = scriptSource(command, words, tokens, context);
    if (script !== null) reportOutput(script, preCommandState, events, context, script.consumer);
    if (command.pipedFrom !== null || command.readsFrom !== -1) {
      const reads = candidates.some((candidate) => READS_INPUT.has(candidate.commandName) || inputRole(words, candidate) === 'code' || stdoutTargets.length > 0 || context.functionsRunInput);
      const [start, end] = command.readsFrom === -1 ? [command.pipedFrom.start, command.pipedFrom.end] : [command.readsFrom + 1, groupEnd(tokens, command.readsFrom)];
      fdInputs.set(0, reads ? streamedUse(tokens, start, end, preCommandState, context) : null);
    }
    mergeInputUses(fdInputs, directInputUses);
    const bareExec = bareExecCommand(words, classification);
    for (const { commandName, baseName, effectiveIndex } of candidates) {
      if (commandName === 'set' && maySetNoclobber(words, effectiveIndex)) noclobber = true;
      else if (commandName === 'set' && noclobber && clearsNoclobber(command, words, frames, context)) noclobber = false;
      if (commandName === 'shopt' && words.slice(effectiveIndex + 1).some((word) => !isFixedWord(word) || staticWordText(word) === 'noclobber')) noclobber = true;
      // A later open can fail after a permission change. Shell code can
      // also change the directory, options or meaning of a later command.
      if (commandName === null || functions.has(commandName) ||
          /^(?:eval|source|\.|trap|alias|enable)$/.test(commandName) ||
          /^(?:chmod|chown|chgrp|chattr|setfacl)$/.test(baseName) ||
          (baseName === 'umask' && mayHideWrites(words, effectiveIndex)) ||
          (baseName === 'install' || (/^(?:cp|dd|mv|tee)$/.test(baseName) || POSIX_SHELLS.has(baseName)) &&
            words.slice(0, effectiveIndex).some((word) => staticWordText(word) === 'sudo'))) fileStateUncertain = true;
    }
    if (!fileStateUncertain && context.depth === 0 && (command.operatorsBehind.includes('&') ||
        mayRunInBackground(command, commands, words, command.frame === null && command.pipesToNext !== true && persistentOutputs.size === 0, context))) fileStateUncertain = true;
    const canTruncate = !fileStateUncertain && context.depth === 0 && canClearTaint &&
      !command.ownShell && command.closedSubshell === null && frames.every((frame) => frame.ownShell !== true);
    const truncatedFile = canTruncate ? truncatingRedirection(command, noclobber, writes) : null;
    if (bareExec) {
      const ownShell = frames.some((frame) => frame.ownShell === true);
      const changes = [];
      const resolved = new Map();
      for (const [fd, target] of command.ownShell ? [] : redirectedOutputs) {
        const targets = outputTargets(target, fd, openOutputs, context, resolved);
        // A function may never run, so its own output does not become the output of the script.
        if (targets === undefined || (fd === 1 && command.inFunctionBody)) continue;
        const files = new Set(targets.map(({ text }) => text));
        // An exec that may be skipped leaves the files from before.
        if (command.executionCertain !== true) for (const text of openOutputs(fd) ?? []) files.add(text);
        if (!chargeAnalysisWork(context, files.size)) return;
        changes.push([fd, files]);
        if (fd === 1 && !ownShell && command.executionCertain === true) for (const { text, append, force } of targets) if (!append && (force || !noclobber)) {
          state.deleteFile(text);
          state.files.setText(text, null);
          context.outputs?.empty(text, { commands, command, index: commandIndex });
        }
      }
      for (const [fd, files] of changes) {
        // A subshell keeps what it opens to itself.
        const holder = frames.findLast((frame) => frame.ownShell === true || frame.openOutputs.has(fd));
        (holder?.openOutputs ?? persistentOutputs).set(fd, files);
      }
      for (const [fd, use] of directInputUses) {
        persistentFdInputs.set(fd, command.executionCertain === true ? use : strongerUse(persistentFdInputs.get(fd) ?? null, use));
      }
      for (const duplication of fdDuplications(command)) {
        const use = duplication.sourceFd === null ? strongestFdUse(fdInputs) : fdUse(fdInputs, duplication.sourceFd);
        persistentFdInputs.set(duplication.targetFd, command.executionCertain === true ? use : strongerUse(persistentFdInputs.get(duplication.targetFd) ?? null, use));
      }
    }
    let stdinFd = 0;
    let stdinFdUnknown = false;
    for (const duplication of fdDuplications(command)) {
      if (duplication.targetFd !== 0) continue;
      if (duplication.sourceFd === null) stdinFdUnknown = true;
      else stdinFd = duplication.sourceFd;
    }
    const inputAtFd = (fd, unknown = false) => (unknown ? strongestFdUse(fdInputs) : fdUse(fdInputs, fd));
    const stdinInputUse = inputAtFd(stdinFd, stdinFdUnknown);
    // The substitutions of a command have the input of the shell, not the one of the command.
    const shellInputs = context.fdInputs;
    context.fdInputs = fdInputs;
    context.stdinInputUse = stdinInputUse;
    context.outputs?.read({
      commands, command, index: commandIndex, words, context: { ...context, fdInputs: shellInputs }, noclobber,
      // Names that a test found to hold plain text.
      checked: chargeAnalysisWork(context, plainNow.size) ? [...plainNow.keys()].filter((name) => plainNow.get(name) > 0) : [], state: preCommandState, inputUse: stdinInputUse, openFiles: commandOutputs,
      // Undefined when the output goes to where the output of the block or function around it goes.
      targets: ownTargets?.length === 0 && !redirectedOutputs.has(1) ? undefined : ownTargets,
    });
    const copiedText = copiedTexts(command, words, state, context);
    noteFileWrite(command, words, stdinInputUse, stdoutTargets, commandOutputs, noclobber, preCommandState, state, context, copiedText);
    // The next command of the pipe gets this text.
    context.pipedTexts = command.pipesToNext === true ? [...copiedText, ...printedText(command, words, context)] : [];

    // What this command does with the input it gets: a program that is not
    // known to read it as data is reported, as it can run the text.
    const callsFunction = candidates.some(({ commandName }) => functions.has(commandName) || context.functionNames.has(commandName));
    const roleOf = (candidate) => (functions.has(candidate.commandName) || context.functionNames.has(candidate.commandName) ? (context.functionsRunInput ? 'code' : 'data') : inputRole(words, candidate));
    const unnamed = candidates.length === 0 && words.length > 0 && !bareExec && classification.assignmentOnly !== true && classification.frameOps.length === 0;
    const unsafeReader = unnamed ? { role: null, name: null } : candidates.map((candidate) => ({ role: roleOf(candidate), name: candidate.commandName })).sort((left, right) => (left.role === 'code' ? -1 : right.role === 'code' ? 1 : 0)).find(({ role }) => role !== 'data');
    // A here-string is reported with its word below. A here-document is not.
    if (unsafeReader !== undefined && (!directInputUses.has(0) || readsHeredoc(command, context))) {
      const redirected = fdDuplications(command).some(({ targetFd }) => targetFd === 0);
      const use = strongerUse(operandFdUse(words, inputAtFd), callsFunction ? strongestFdUse(fdInputs) : stdinInputUse);
      if (useRank(use) === 3 && (unsafeReader.role === 'code' || redirected)) addEvent(events, use.part, use.provenance, 'shell-input', unsafeReader.name);
    }

    // Output of a substitution is certain to be data where a plain assignment
    // stores it, a [[ ]] compares it as text, or a plain program gets it quoted.
    const outputIsData = (part, wordIndex) => {
      if (context.streamIsData !== true || !blocksKeepOutput(command)) return false;
      if (classification.assignmentOnly === true) return true;
      if (testRoles !== null) {
        const role = testRoles.get(wordIndex);
        return role !== 'arith-operand' && role !== 'v-operand' && (role !== 'rhs' || part.quoted !== 'unquoted');
      }
      return part.quoted !== 'unquoted' && pipeOnlyReads(commands, current, context);
    };

    let hereRole;
    let hereReader;
    let scriptInput;
    for (const [commandIndex, item] of command.entries()) {
      if (item.type === 'redirection-operator') continue;
      const word = item.word;
      const wordIndex = item.type === 'word' ? wordIndexes.get(word) ?? -1 : -1;

      if (item.type === 'redirection-target') {
        const hereString = isHereStringTarget(command, commandIndex, item);
        for (const part of word.parts) {
          analyzeOperation(part, stateWithLiveAssignments(preCommandState, visible), events, context);
          let input = part;
          let provenance;
          if (part.kind === 'substitution') {
            analyzeSubstitution(part, stateWithLiveAssignments(preCommandState, visible), events, { ...context, streamIsData: false });
            if (!hereString) {
              const use = printedHeredocUse(part, preCommandState, context);
              if (use !== null) addEvent(events, { ...part, name: use.part.name }, use.provenance, 'redirection-target', item.operator);
              continue;
            }
            // The input analysis already followed what this substitution prints.
            const use = directInputUses.get(redirectionFdBefore(command, commandIndex - 2));
            if (useRank(use) !== 3 || use.part.start < part.start || use.part.start >= part.end) continue;
            input = use.part;
            provenance = use.provenance;
          } else {
            if (part.name === undefined || item.operator === '<<' || item.operator === '<<-') continue;
            provenance = preCommandState.get(part.name);
            if (provenance === undefined) continue;
          }
          if (!hereString) {
            addEvent(events, part, provenance, 'redirection-target', item.operator);
            continue;
          }
          if (hereRole === undefined) {
            // What a script or an inline program does with its input is not known, unless it has this text itself or opens a console.
            const script = candidates.length === 1 ? namedScript(words, candidates[0]) : null;
            const starts = script !== null && (preCommandState.getFile?.(fileKey(script)) || words.some((word) => CONSOLE_WORD_RE.test(staticWordText(word) ?? '')));
            const inline = script === null && candidates.length === 1 && fixedProgram(words, candidates[0]);
            hereReader = unsafeReader?.role === 'code' || (script === null && !inline) ? unsafeReader : { role: starts ? null : 'unknown', name: candidates[0].commandName };
            hereRole = hereStringRole(commands, current, context, hereReader);
            if (hereRole === 'code') scriptInput = operandFdUse(words, inputAtFd)?.hereString ?? stdinInputUse?.hereString;
          }
          if (item === scriptInput) {
            addEvent(events, input, provenance, 'shell-input', unsafeReader.name);
            events.at(-1).hereString = true;
          } else if (hereRole !== 'data') {
            context.unproven.push({ part: input, provenance, consumer: hereRole === 'unknown' ? hereReader.name : null });
          }
        }
        continue;
      }

      if (word.arithmetic === true) continue;

      for (const part of word.parts) {
        analyzeOperation(part, stateWithLiveAssignments(preCommandState, visible), events, context, false);
        if (part.kind === 'substitution') {
          const arithmetic = (testRoles ?? shTestRoles)?.get(wordIndex) === 'arith-operand';
          analyzeSubstitution(part, stateWithLiveAssignments(preCommandState, visible), events,
            { ...context, streamIsData: outputIsData(part, wordIndex) }, arithmetic);
        }
        if (part.arraySubscriptStart !== null && part.arraySubscriptStart !== undefined) {
          analyzeArraySubscript(
            part.arraySubscript,
            part.arraySubscriptStart,
            stateWithLiveAssignments(preCommandState, visible),
            events,
            context,
            state.getArray(part.name)?.associative === true,
          );
        }
        if (part.assigns !== true) continue;
        // ${NAME:=word} stores the word in a name that is empty.
        if (isSet(part.name, part.whenEmpty)) continue;
        const { found } = strongestUse(word.parts.filter((inner) => inner !== part && inner.start >= part.start && inner.end <= part.end), preCommandState, context, 0);
        if (found !== null) addTaint(part.name, copyProvenance(part.name, word, found, found.level === 'weak'), false);
      }

      const assignment = assignmentInfo(word);
      const assignmentOnlyCommand = classification.assignmentOnly === true && assignment !== null;
      const builtinAssignment = assignment !== null && candidates.some((candidate) => (
        wordIndex > candidate.effectiveIndex && (ASSIGNMENT_BUILTINS.has(candidate.commandName) ||
          (context.bashArrays && word.arrayAssignment && candidate.commandName === 'typeset'))
      ));
      const firstCandidateIndex = candidates.length === 0 ? -1 : Math.min(...candidates.map((candidate) => candidate.effectiveIndex));
      const assignmentContext = assignment !== null && (
        assignmentOnlyCommand || builtinAssignment || (firstCandidateIndex !== -1 && wordIndex < firstCandidateIndex)
      );

      // The loop above already checked commands inside an associative key.
      // Only an indexed array evaluates the resulting text as arithmetic.
      if (assignmentContext && assignment.subscript !== null && !associativeKeys.has(assignment.name)) {
        analyzeAssignmentArraySubscript(
          word,
          assignment,
          stateWithLiveAssignments(preCommandState, visible),
          events,
          context,
        );
      }

      if (assignmentContext && (assignmentOnlyCommand || builtinAssignment)) {
        const assignmentScanState = stateWithLiveAssignments(preCommandState, visible);
        const forceUnknownArray = associativeArrayDeclaration(words, candidates, wordIndex)
          ? 'associative'
          : writes.names.get(assignment.name)?.later === true;
        splitScopes?.write(current, assignment.name);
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
          { forceUnknownArray, replacesArray, builtinAssignment },
        );
        const { count } = writes.names.get(assignment.name) ?? {};
        if (count === 1 && !assignment.appends) {
          const copy = state.get(assignment.name);
          if (copy === undefined) {
            if (canClearTaint && word.arrayAssignment !== true && assignment.subscript === null && staticWordText(word) !== null) fixed.set(assignment.name, staticWordText(word).slice(assignment.matchLength));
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
      const interpreter = codeConsumers.get(wordIndex);
      const optionReader = optionConsumers.get(wordIndex);

      for (const written of word.parts) {
        // Text from a here-document in a substitution is used like a variable.
        const use = written.kind === 'substitution' && !assignmentContext ? printedHeredocUse(written, preCommandState, context) : null;
        const part = use === null ? written : { ...written, kind: 'var', name: use.part.name };
        if (part.kind === 'substitution' && part.arithmetic !== true && (consumer ?? interpreter) !== undefined && !assignmentContext) {
          reportOutput(part, preCommandState, events, context, consumer ?? interpreter);
        } else if (part.kind === 'substitution' && part.arithmetic !== true && optionReader !== undefined && (written === word.parts[0] || optionReader.startsWith('perl'))) {
          reportOutput(part, preCommandState, events, context, optionReader, 'interpreter-option');
        }
        if (part.name === undefined) continue;
        let provenance = use === null ? preCommandState.get(part.name) : use.provenance;
        if (provenance !== undefined && part.prompt === true) {
          addEvent(events, part, provenance, 'prompt-expansion');
          continue;
        }
        if (provenance === undefined || assignmentContext) continue;
        if (use === null && (part.arraySubscript !== null && part.arraySubscript !== undefined || state.getArray(part.name)?.exact === true)) {
          const indexed = exactIndexedArrayUse(part, provenance, state);
          if (indexed !== undefined) {
            if (indexed.use === null) continue;
            provenance = indexed.provenance;
          }
          if (
            consumer === undefined &&
            commandWordIndexes.has(wordIndex) &&
            standaloneWholeArrayExpansion(word, part) &&
            reportExactArrayCommand(part, provenance, state.getArray(part.name), events)
          ) {
            continue;
          }
        }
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
        } else if (interpreter !== undefined && provenance.weak !== true && provenance.number !== true) {
          addEvent(events, part, provenance, 'interpreter-code', interpreter);
        } else if (optionReader !== undefined && (written === word.parts[0] || optionReader.startsWith('perl')) && provenance.weak !== true && provenance.number !== true) {
          addEvent(events, part, provenance, 'interpreter-option', optionReader);
        } else if (commandWordIndexes.has(wordIndex)) {
          addEvent(events, part, provenance, 'command-word');
        } else if (part.quoted === 'unquoted' && provenance.weak !== true && word.casePattern !== true && word.caseSubject !== true) {
          addEvent(events, part, provenance, 'unquoted');
        } else if (part.quoted === 'double' && part.arraySubscript === '@' && !part.arrayOperation && !word.casePattern && !word.caseSubject) {
          const split = state.getArray(part.name)?.split;
          if (split && !chargeAnalysisWork(context, split.length)) return;
          for (const source of split ?? []) addEvent(events, part, source, 'array-splitting');
        }
      }

      const shell = operandConsumers.get(wordIndex);
      if (shell !== undefined) {
        const nested = nestedShellState(words, wordIndex, shell.effectiveIndex, preCommandState, context);
        analyzeNestedShellCode(word, nested, events, context, shell.commandName);
        nested.files.passOn(context);
      }
      if (resolved.commandName === 'eval' && wordIndex === resolved.effectiveIndex + 1 && wordIndex === words.length - 1 && word.parts.every((part) => part.name === undefined)) {
        const nested = new TaintState(preCommandState);
        analyzeNestedShellCode(word, nested, events, context, null);
        nested.files.passOn(context);
        exportNames([...nested.files.exported.names, ...nested.files.exported.unsure]);
      }
      if (wordIndex === trapped && wordIndex !== -1) {
        // It runs when the names can have other values.
        const nested = new TaintState(preCommandState);
        nested.forgetsNumbers = true;
        analyzeNestedShellCode(word, nested, events, context, null);
      }
    }

    // Behind the words, as a substitution in one of them can write the file.
    for (const candidate of [...candidates, ...started]) {
      const source = shellInputSource(words, candidate);
      if (source === null || (source.file === undefined && started.includes(candidate))) continue;
      const use = source.file !== undefined ? preCommandState.getFile?.(source.file) : source.stdin === true ? stdinInputUse : inputAtFd(source.fd, source.fdUnknown);
      if (useRank(use) === 3) {
        addEvent(events, use.part, use.provenance, 'shell-input', candidate.commandName);
        // A later shell may get the same text from a file instead.
        if (use.hereString && command.includes(use.hereString)) events.at(-1).hereString = true;
      }
      if (source.file !== undefined) analyzeWrittenScript(words, candidate.effectiveIndex, { name: source.file, index: source.index, direct: false }, preCommandState, events, context);
    }

    for (const candidate of [resolved, ...started]) {
      const file = runFile(words, candidate, writes, fixedValue);
      if (file === null) continue;
      analyzeWrittenScript(words, candidate.effectiveIndex, { name: file, index: candidate.effectiveIndex, direct: true }, preCommandState, events, context);
      const fileUse = state.files.run(file);
      if (useRank(fileUse) !== 3) continue;
      addEvent(events, fileUse.part, fileUse.provenance, 'shell-input', 'the shell');
      events.at(-1).scriptFile = shownFile(file);
    }

    if (!defines && !command.ownShell && context.writtenScripts !== null) for (const { commandName } of candidates) {
      if (!functions.has(commandName) && !context.writtenScripts.functionExports.has(commandName)) continue;
      const called = functionExports(context, commandName);
      exportNames([...called.names]);
      // Where the function around this call is called is not followed, so it counts for the whole script.
      if (command.inFunctionBody && shellFrame(command) === null) {
        called.always = state.files.exported.unsure;
        for (const name of called.names) called.always.add(name);
      }
    }
    const moves = callsFunction ? context.functionsMove && !defines : FOLDER_COMMANDS.has(resolved.commandName);
    if (moves && !command.ownShell) {
      const { folder } = state.files;
      const next = callsFunction ? unknownFolder(folder, words[0].start) : folderBehind(command, words, resolved.effectiveIndex, folder, fixedValue);
      const holder = shellFrame(command);
      if (holder !== null) holder.folder = next;
      else if (command.inFunctionBody) bodyFolders.set(command.functionBody, next);
      else scriptFolder = next;
    }

    if (resolved.commandName === 'export' || (LOCAL_DECLARATIONS.has(resolved.commandName) && /^-\w*x/.test(staticWordText(words[resolved.effectiveIndex + 1]) ?? ''))) {
      const names = words.slice(resolved.effectiveIndex + 1).map((word) => assignmentInfo(word)?.name ?? staticWordText(word));
      if (!/^-\w*n/.test(names[0])) exportNames(names, resolved.commandName !== 'export' && !/^-\w*g/.test(names[0]));
      else if (command.executionCertain === true) for (const name of names) state.files.exported.names.delete(name);
    }

    if (LOCAL_DECLARATIONS.has(resolved.commandName)) {
      // Only trust a definite first declaration. Bash cannot convert an
      // existing indexed array to an associative array.
      let associative = context.bashArrays && canClearTaint && resolved.commandName !== 'local' &&
        !context.functionNames.has(resolved.commandName) && staticWordText(words[resolved.effectiveIndex + 1]) === '-A';
      for (const word of words.slice(resolved.effectiveIndex + 1)) {
        const text = staticWordText(word);
        if (text === '--') break;
        if (text !== null && text.startsWith('-')) {
          if (text !== '-A') associative = false;
          continue;
        }
        const assignment = assignmentInfo(word);
        const name = assignment?.name ?? (text !== null && /^[A-Za-z_]\w*$/.test(text) ? text : null);
        if (name === null) continue;
        weakenArrayModel(state, name);
        if (associative && writes.names.get(name)?.places[0] === current) associativeKeys.add(name);
        else associativeKeys.delete(name);
      }
    }
    // eval and source run shell text whose assignments this scan does not
    // model. After one, no exact array shape can be trusted any longer.
    if (candidates.some((candidate) => candidate.commandName === 'eval' || candidate.commandName === 'source' || candidate.commandName === '.')) {
      associativeKeys.clear();
      weakenAllArrayModels(state);
    }

    const arithmetic = resolved.commandName === 'let' ? words.slice(resolved.effectiveIndex + 1) : words.filter((word) => word.arithmetic === true);
    analyzeArithmetic(arithmetic, preCommandState, events, context);

    if (resolved.commandName === 'unset') {
      for (const name of unsetVariableNames(words, resolved.effectiveIndex)) {
        if (canClearTaint) clearName(name);
        associativeKeys.delete(name);
        if (replacesArray && state.getArray(name)?.split) {
          splitScopes.write(current, name);
          weakenArrayModel(state, name, true);
        }
      }
      for (const element of unsetArrayElementNames(words, resolved.effectiveIndex)) {
        const whole = replacesArray && (element.subscript === '@' || element.subscript === '*');
        if (whole) splitScopes?.write(current, element.name);
        weakenArrayModel(state, element.name, whole);
      }
    }

    if (resolved.commandName === 'printf') {
      const target = printfTarget(words, resolved.effectiveIndex);
      if (target !== null) weakenArrayModel(state, target.name);
      else if (staticWordText(words[resolved.effectiveIndex + 1]) === '-v') weakenAllArrayModels(state);
      const kind = target === null ? 'plain' : printfOutputKind(target.operands.map(staticWordText));
      const uses = kind === 'arguments' ? [...positionalUses(target.operands, preCommandState, context).values()] : [];
      if (uses.length > 0) addTaint(target.name, { ...uses[0], copyName: target.name, number: false }, canClearTaint);
      // What an assignment gave the name stays: a later `read` is not followed.
      else if (target !== null && canClearTaint) {
        const current = state.get(target.name);
        if (current !== undefined) store(target.name, current.stored === true ? undefined : { ...current, derived: true });
      }
    }

    const resolveOperand = (word) => expandedStaticWordText(word, context);
    if (resolved.commandName === 'read') {
      const read = readTargetInfo(words, resolved.effectiveIndex, resolveOperand);
      if (read.unknown) weakenAllArrayModels(state);
      else {
        const replaced = new Set(read.arrayNames);
        for (const name of read.names) {
          if (replaced.has(name)) splitScopes?.write(current, name);
          weakenArrayModel(state, name, replacesArray && replaced.has(name));
        }
      }
      const use = read.fdUnknown
        ? strongestFdUse(fdInputs)
        : read.fd !== null
          ? inputAtFd(read.fd)
          : stdinInputUse;
      if (use !== null && use !== undefined) {
        if (read.unknown) addEvent(events, use.part, use.provenance, 'shell-input', 'read');
        else {
          for (const name of read.names) {
            const position = { start: use.part.start, end: use.part.end };
            addTaint(name, copyProvenance(name, position, use, use.level === 'weak'), false);
          }
        }
      }
    } else if (resolved.commandName === 'mapfile' || resolved.commandName === 'readarray') {
      const mapfile = mapfileTargetInfo(words, resolved.effectiveIndex, resolveOperand);
      if (mapfile.unknown) weakenAllArrayModels(state);
      else {
        splitScopes?.write(current, mapfile.target);
        weakenArrayModel(state, mapfile.target, replacesArray && !words.some((word) => /^-\w*O/.test(resolveOperand(word) ?? '')));
      }
      const use = mapfile.fdUnknown
        ? strongestFdUse(fdInputs)
        : mapfile.fd !== null
          ? inputAtFd(mapfile.fd)
          : stdinInputUse;
      if (use !== null && use !== undefined) {
        if (mapfile.unknown) addEvent(events, use.part, use.provenance, 'shell-input', resolved.commandName);
        else {
          const position = { start: use.part.start, end: use.part.end };
          addTaint(mapfile.target, copyProvenance(mapfile.target, position, use, use.level === 'weak'), false);
        }
      }
    }

    // for NAME in WORDS and select NAME in WORDS give the name one of the words, and without `in` an argument of the script.
    const loop = classification.prefixEnd > 0 && /^(?:for|select)$/.test(unquotedStaticWordText(words[classification.prefixEnd - 1]) ?? '');
    const loopName = loop ? staticWordText(words[classification.prefixEnd]) : null;
    if (loopName !== null && /^[A-Za-z_]\w*$/.test(loopName)) {
      weakenArrayModel(state, loopName);
      const listed = unquotedStaticWordText(words[classification.prefixEnd + 1]) === 'in';
      let use = null;
      for (const word of listed ? words.slice(classification.prefixEnd + 2) : []) use = strongerUse(use, assignmentTaint(word, preCommandState, context).use);
      const selectInput = unquotedStaticWordText(words[classification.prefixEnd - 1]) === 'select' ? fdInputs.get(0) : null;
      const provenance = selectInput?.provenance ?? (listed ? use?.provenance : preCommandState.get('@'));
      if (provenance !== undefined) {
        const weak = selectInput !== null && selectInput !== undefined ? selectInput.level === 'weak' : listed ? use.level === 'weak' : provenance.weak === true;
        addTaint(loopName, copyProvenance(loopName, words[classification.prefixEnd], selectInput ?? { provenance, derived: use?.derived }, weak), false);
      }
      if (selectInput !== null && selectInput !== undefined) weakenArrayModel(state, loopName);
    }

    const newArguments = resolved.commandName === 'set' ? positionalWords(words, resolved.effectiveIndex) : null;
    if (newArguments !== null) {
      const uses = positionalUses(newArguments, preCommandState, context);
      if (canClearTaint) for (const name of POSITIONAL_NAMES) if (preCommandState.get(name) !== undefined) store(name, undefined);
      for (const [name, provenance] of uses) addTaint(name, provenance, canClearTaint);
    }
    if (resolved.commandName === 'shift' && preCommandState.get('@') !== undefined) {
      const operands = words.slice(resolved.effectiveIndex + 1).map(staticWordText);
      const by = operands.length === 0 ? 1 : operands.length === 1 && /^\d$/.test(operands[0] ?? '') ? Number(operands[0]) : -1;
      // Where it is not known how far they move, nothing is said about them.
      const moves = canClearTaint && by !== -1;
      const uses = POSITIONAL_NAMES.map((name) => [name, preCommandState.get(moves && /[1-9]/.test(name) ? String(Number(name) + by) : name)]);
      const left = uses.find(([name, provenance]) => moves && /[1-9]/.test(name) && provenance !== undefined)?.[1];
      for (const [name, provenance] of uses) store(name, /[1-9]/.test(name) ? (moves ? provenance : undefined) : name === '0' ? provenance : left);
    }

    if (context.readsLastWord && setsLastWord(command, words)) {
      const last = classification.assignmentOnly || words.at(-1).arrayAssignment === true ? null : words.at(-1);
      // Bash keeps the whole N=value of a declaration. A digit filter on
      // one expansion says nothing about the other parts of that value.
      const declaration = ASSIGNMENT_BUILTINS.has(resolved.commandName) && assignmentInfo(last) !== null;
      const parts = declaration ? last.parts.filter((part) => !part.digits) : last?.parts;
      const use = last === null ? null : strongestUse(parts, preCommandState, context, 0).found;
      if (use !== null) store('_', { ...copyProvenance('_', last, use, use.level === 'weak'), number: isNumberWord(last, preCommandState), stored: true });
      // Behind || the command may not have run.
      else if (context.taintClearingEnabled !== false && commands[current - 1]?.operatorsBehind.includes('||') !== true) store('_', undefined);
    }

    if (truncatedFile !== null) {
      const name = staticWordText(words[classification.prefixEnd]);
      // These redirections write no text themselves. For a group, also
      // check its body before dropping the old contents.
      const empty = classification.frameOps.length === 0 &&
        (words.length === 0 || (name === ':' && words.length === classification.prefixEnd + 1 &&
          !context.functionNames.has(name)) || (bareExec && !context.functionNames.has('exec')));
      const fixedGroup = words.length === 1 && unquotedStaticWordText(words[0]) === '}' &&
        command.frame?.type === 'G' && command.frame.closedAt === current + 1 &&
        groupWritesFixedText(commands, current, command.frame, context);
      if (empty || fixedGroup) {
        const old = state.getFile(truncatedFile);
        if (old !== undefined) emptied.set(state.files.path(truncatedFile), { name: truncatedFile, use: old, doubt: state.files.doubt(truncatedFile) });
        state.deleteFile(truncatedFile);
      }
    }

    applyGroupBuffers(command, state);

    for (const item of command) {
      if (item.type !== 'redirection-operator' || (item.token.operator !== '<<' && item.token.operator !== '<<-')) continue;
      const heredoc = context.heredocsByOperator.get(item.token.start);
      if (heredoc !== undefined && !context.scannedHeredocs.has(heredoc.operatorStart)) {
        context.scannedHeredocs.add(heredoc.operatorStart);
        scanOneHeredoc(context.script, heredoc, state, events, context);
        for (const part of heredoc.shellFed ? [] : heredoc.parts) {
          analyzeOperation(part, state, events, context);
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
    fdInputs: options.fdInputs,
    unproven: options.unproven,
    noclobber: options.noclobber,
    writtenScripts: options.writtenScripts,
    outputs: options.outputs,
    streamIsData: options.streamIsData !== false,
    script: text,
    bashArrays: options.bashArrays,
    doubleBrackets,
    // Only bash, zsh and ksh set $_.
    readsLastWord: doubleBrackets && LAST_WORD_RE.test(text),
  });
  return { tokens, heredocs, diagnostics };
}

/**
 * Analyze one POSIX-like run script for uses of initially tainted names.
 *
 * @param {string} script Shell source, already decoded out of workflow YAML.
 * @param {Array<object>} initialTaint Entries with name and sourceEnv.
 * @param {{shell?: string, noclobber?: boolean, outputs?: object}} [options] Shell that runs the script, bash by default, whether it starts with noclobber, and a reader for what it writes to GITHUB_OUTPUT.
 * @returns {{events: object[], tokens: object[], heredocs: object[], diagnostics: object[]}}
 */
export function analyzeShellTaint(script, initialTaint, { shell = 'bash', noclobber = false, outputs } = {}) {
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
  const unproven = [];
  for (const name of state.own.keys()) state.files.exported.names.add(name);
  // The work for the scripts that this one writes, and the uses found in them.
  const writtenScripts = { budget: { remaining: 50000 }, seen: new Set(), functionExports: new Map() };
  const analyzed = analyzeShellText(text, state, events, { baseOffset: 0, depth: 0, diagnostics, unproven, writtenScripts, noclobber, outputs, bashArrays: shell === 'bash', doubleBrackets: DOUBLE_BRACKET_SHELLS.has(shell) });
  // A here-string that is not certain to be data is reported, unless a use of the same text is.
  if (unproven.length > 0) {
    const reported = new Set(events.map((event) => event.sourceEnv));
    const pending = new Map();
    for (const entry of unproven) {
      const name = entry.provenance.sourceEnv;
      // A known risk takes precedence over an unknown reader of the same value.
      if (!reported.has(name) && (!pending.has(name) || (entry.consumer === null && pending.get(name).consumer !== null))) pending.set(name, entry);
    }
    for (const { part, provenance, consumer } of pending.values()) addEvent(events, part, provenance, 'here-string', consumer);
  }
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

export const internals = Object.freeze({
  pipelineFeedsPosixShell,
});
