/**
 * Adapter: repository and application security hygiene.
 *
 * These rules cover credentials committed to source, dangerous dynamic code
 * sinks and a missing vulnerability disclosure policy.
 */

import { defineRule } from '../rule-api.mjs';
import {
  findTokenMatches,
  getMcpServers,
  isMcpConfigFile,
  isObviousNonSecret,
  looksLikePlaceholderLine,
  looksRandomEncoded,
  placeholderContext,
  positionAt,
  reportFindingLimit,
  splitAnyLines,
  tryParseJson,
} from './helpers.mjs';
import { madeUpTokenCheck } from './made-up-tokens.mjs';
import { collectMcpCredentials } from './mcp-credentials.mjs';
import { testCodeCheck } from './test-code.mjs';

const DOCS = 'docs/rules.md#';
const JS_GLOBS = ['**/*.js', '**/*.mjs', '**/*.cjs', '**/*.jsx', '**/*.ts', '**/*.tsx'];
const MARKUP_GLOBS = ['**/*.html', '**/*.htm', '**/*.vue', '**/*.svelte'];

const REGEX_BEFORE = new Set(['(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';', '+', '-', '*', '%', '~', '^']);
const REGEX_KEYWORD = /(?:^|[^\w$.])(?:return|typeof|case|in|of|delete|void|throw|new|else|do|await|yield)$/;

const MAX_REGEX_LENGTH = 2000;

/** True when a "/" at `start` can begin a regular expression literal. */
function mayStartRegex(text, start) {
  let previous = start - 1;
  while (previous >= 0 && (text[previous] === ' ' || text[previous] === '\t')) previous -= 1;
  const lineStart = previous < 0 || text[previous] === '\n';
  if (text[previous] === '>' && text[previous - 1] === '=') return true;
  // "a++ / 2" and "a-- / 2" are divisions.
  if ((text[previous] === '+' || text[previous] === '-') && text[previous - 1] === text[previous]) return false;
  return lineStart || REGEX_BEFORE.has(text[previous]) || REGEX_KEYWORD.test(text.slice(Math.max(0, previous - 11), previous + 1));
}

// Every character that ends a line comment, not only "\n". A break that is not
// known here would hide the code after a comment.
const JS_LINE_END = /[\n\r\u2028\u2029]/g;
const PYTHON_LINE_END = /[\n\r]/g;

function lineEndAfter(text, start, lineEnd) {
  lineEnd.lastIndex = start;
  return lineEnd.exec(text)?.index ?? text.length;
}

// In both JavaScript and Python a backslash continues across the whole CRLF.
function afterStringEscape(text, index) {
  return index + (text.startsWith('\r\n', index + 1) ? 3 : 2);
}

/**
 * Find where the regular expression literals of a text end. The returned
 * function takes the offset of a "/" and gives the offset after the closing
 * one, or -1. Every line is read once from its end, so a line full of slashes
 * that never close stays cheap. Offsets have to be asked for in order.
 */
function regexLiteralEnds(text) {
  let from = 0;
  let lineEnd = -1;
  // For every offset: where a literal closes when it is read from there on,
  // outside and inside of a character class.
  let outside = null;
  let inside = null;

  function readLine(start) {
    from = start;
    lineEnd = lineEndAfter(text, start, JS_LINE_END);
    const length = lineEnd - from;
    outside = new Int32Array(length + 2).fill(-1);
    inside = new Int32Array(length + 2).fill(-1);
    for (let at = length - 1; at >= 0; at -= 1) {
      const char = text[from + at];
      const next = char === '\\' ? at + 2 : at + 1;
      outside[at] = char === '/' ? from + at + 1 : char === '[' ? inside[next] : outside[next];
      inside[at] = char === ']' ? outside[next] : inside[next];
    }
  }

  return (start) => {
    if (!mayStartRegex(text, start)) return -1;
    if (start >= lineEnd) readLine(start);
    const end = outside[start + 1 - from];
    return end - start > MAX_REGEX_LENGTH ? -1 : end;
  };
}

/**
 * Blank out JavaScript comments while preserving every character offset and
 * newline, so reported positions still match the original source. String
 * contents are preserved unless `strings` is true. The code inside
 * a template placeholder is code, and a quote inside a regular expression
 * does not open a string.
 */
export function maskJsSource(text, options = {}) {
  const maskStrings = options.strings === true;
  const regexLiteralEnd = regexLiteralEnds(text);
  const out = [];
  let copied = 0;
  // One entry per open template placeholder: its unclosed "{" count.
  const placeholders = [];
  let index = 0;
  // Where the last line that a quote does not close ends, per quote.
  const openUntil = { '"': 0, "'": 0 };

  function blank(from, to) {
    if (to <= from) return;
    out.push(text.slice(copied, from), text.slice(from, to).replace(/[^\n]/g, ' '));
    copied = to;
  }

  /** Read template text up to the closing backtick or the next placeholder. */
  function readTemplate() {
    const start = index;
    while (index < text.length) {
      const char = text[index];
      if (char === '\\') {
        index += 2;
        continue;
      }
      if (char === '`') break;
      if (char === '$' && text[index + 1] === '{') {
        if (maskStrings) blank(start, index);
        index += 2;
        placeholders.push(0);
        return;
      }
      index += 1;
    }
    index = Math.min(index, text.length);
    if (maskStrings) blank(start, index);
    index += 1;
  }

  while (index < text.length) {
    const char = text[index];

    if (char === '/') {
      const next = text[index + 1];
      if (next === '/') {
        const end = lineEndAfter(text, index, JS_LINE_END);
        blank(index, end);
        index = end;
        continue;
      }
      if (next === '*') {
        const close = text.indexOf('*/', index + 2);
        const end = close === -1 ? text.length : close + 2;
        blank(index, end);
        index = end;
        continue;
      }
      const end = regexLiteralEnd(index);
      if (end !== -1) {
        if (maskStrings) blank(index + 1, end - 1);
        index = end;
        continue;
      }
    } else if ((char === '"' || char === "'") && index >= openUntil[char]) {
      const start = index + 1;
      index = start;
      while (index < text.length && text[index] !== char && text[index] !== '\n' && text[index] !== '\r') {
        index = text[index] === '\\' ? afterStringEscape(text, index) : index + 1;
      }
      if (text[index] !== char) {
        // No string stays open at the end of a line, so this is an apostrophe in JSX text.
        openUntil[char] = index;
        index = start;
        continue;
      }
      if (maskStrings) blank(start, index);
      index += 1;
      continue;
    } else if (char === '`') {
      index += 1;
      readTemplate();
      continue;
    } else if (placeholders.length > 0 && char === '{') {
      placeholders[placeholders.length - 1] += 1;
    } else if (placeholders.length > 0 && char === '}') {
      if (placeholders[placeholders.length - 1] === 0) {
        placeholders.pop();
        index += 1;
        readTemplate();
        continue;
      }
      placeholders[placeholders.length - 1] -= 1;
    }

    index += 1;
  }

  out.push(text.slice(copied));
  return out.join('');
}

/**
 * Blank out HTML comments while preserving offsets.
 */
export function maskHtmlComments(text) {
  const chars = text.split('');
  let index = 0;
  while (index < chars.length) {
    if (chars[index] === '<' && chars[index + 1] === '!' && chars[index + 2] === '-' && chars[index + 3] === '-') {
      while (index < chars.length && !(chars[index] === '-' && chars[index + 1] === '-' && chars[index + 2] === '>')) {
        if (chars[index] !== '\n') chars[index] = ' ';
        index += 1;
      }
      for (let step = 0; step < 3 && index < chars.length; step += 1) {
        chars[index] = ' ';
        index += 1;
      }
      continue;
    }
    index += 1;
  }
  return chars.join('');
}

/**
 * True when the text has all of the words. A mask blanks parts of a text and never adds to it,
 * so a word that a rule looks for in masked text has to be in the file. Most files do not have
 * it, and asking takes a small part of the time that the mask takes.
 * When a rule learns to find something new, its words belong into this check as well.
 */
function hasWords(text, ...words) {
  return words.every((word) => text.includes(word));
}

function isMarkupFile(file) {
  return /\.(?:html?|vue|svelte)$/i.test(file.name ?? '');
}

/** Values that mcp/plaintext-secret already reports. */
function mcpCredentialValues(text) {
  const parsed = tryParseJson(text);
  if (!parsed.ok) return [];
  return [...new Set(getMcpServers(parsed.root).flatMap((server) => collectMcpCredentials(server).map((entry) => entry.value)))];
}

const MAX_TOKENS_PER_FILE = 50;

const hardcodedToken = defineRule({
  id: 'repo/hardcoded-token',
  title: 'Vendor credential pattern is committed to the repository',
  category: 'repo',
  severity: 'critical',
  cwe: 'CWE-798',
  docsUrl: DOCS + 'repohardcoded-token',
  rationale:
    'Credential shaped strings in tracked files are harvested by scanners and bots within minutes of a push. Git history keeps the value even after a later commit deletes it.',
  fix: 'Move the credential to a secret manager or CI secret, remove it from the file, and rotate it. Rewriting history is required if the repository is public.',
  // The text behind a link is reported once, under its own name.
  match: (file) => file.linkTarget === undefined,
  check(ctx) {
    const findings = [];
    const matches = findTokenMatches(ctx.text);
    const reported = matches.length > 0 && isMcpConfigFile(ctx.file) ? mcpCredentialValues(ctx.text) : [];
    const isMadeUp = madeUpTokenCheck(ctx.text);

    for (const match of matches) {
      if (reported.some((value) => value.includes(match.value))) continue;
      if (looksLikePlaceholderLine(placeholderContext(ctx.text, match.index, match.value.length))) continue;
      if (isMadeUp(match)) continue;
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, match.index);
      findings.push({
        line,
        column,
        message: `Hardcoded ${match.kind} detected. Remove the value, rotate the credential, and load it from a secret store at runtime.`,
      });
    }

    return findings;
  },
});

// The two sinks in text that is not masked yet. Only a whole comment, or the inside of a
// string, a template or a regular expression is blanked. So what stands next to a name is
// the same as in masked text, or the start or the end of a comment.
const EVAL_WORD_RE = /(?<![\w.$])eval[\s(/<]/;
const FUNCTION_WORD_RE = /[\s/>]Function[\s(/<]/;

/** False when no mask of the text can leave a call of eval or new Function. */
function mayRunText(text) {
  return (text.includes('eval') && EVAL_WORD_RE.test(text)) || (text.includes('Function') && FUNCTION_WORD_RE.test(text));
}

// "eval(code: string)" names the parameter of a declaration. No call can start like that.
const TYPED_PARAMETER_RE = /^\s*(?:\.\.\.\s*)?[\w$]+\s*\??\s*:/;

/**
 * True when the sink at `start` with the bracket at `open` runs no text: it has no
 * argument, or it declares a function with that name.
 */
function runsNoText(code, start, open, isMarkup) {
  if (/^\(\s*\)/.test(code.slice(open, open + LOOK_AROUND))) return true;
  const before = code.slice(Math.max(0, start - LOOK_AROUND), start);
  // The comments and strings of a page are not blank, so what stands around a call says nothing
  // there: "// Call the function" can be the line before it.
  if (isMarkup) return false;
  if (/\bfunction\s*\*?\s*$/.test(before)) return true;
  // Behind "extends" and "new" stands a call, also with a "{" after it.
  if (/\bextends\s*$/.test(before) || code.startsWith('new', start)) return false;
  if (TYPED_PARAMETER_RE.test(code.slice(open + 1, open + LOOK_AROUND))) return true;
  const end = closingBracket(code, open);
  return end !== -1 && /^[ \t]*\{/.test(code.slice(end, end + LOOK_AROUND));
}

const dangerousEval = defineRule({
  id: 'repo/dangerous-eval',
  title: 'Code uses a dynamic code execution sink',
  category: 'repo',
  severity: 'error',
  lesserSeverity: 'warning',
  cwe: 'CWE-95',
  docsUrl: DOCS + 'repodangerous-eval',
  rationale:
    'eval and new Function execute arbitrary strings. When any part of the input is influenced by a user, a file or a network response, the result is remote code execution.',
  fix: 'Parse data with JSON.parse, a schema validator or a lookup table. If a rule engine truly needs dynamic behavior, expose a fixed set of operations instead of JavaScript source.',
  appliesTo: [...JS_GLOBS, ...MARKUP_GLOBS],
  check(ctx) {
    if (!mayRunText(ctx.text)) return [];
    const component = ctx.file.ext === '.vue' || ctx.file.ext === '.svelte';
    const isPage = !component && isMarkupFile(ctx.file);
    const source = component || isPage ? maskHtmlComments(ctx.text) : ctx.text;
    const masked = isPage ? source : maskJsSource(source, { strings: true });
    const { getText, getCode, inTest } = valueReader(ctx, source, component || isPage ? null : masked);

    const sinks = [
      { name: 'eval()', regex: /(?<![\w.$])eval\s*\(/g },
      { name: 'new Function()', regex: /\bnew\s+Function\s*\(/g },
    ];

    const findings = [];
    const seen = new Set();
    for (const sink of sinks) {
      sink.regex.lastIndex = 0;
      let match = sink.regex.exec(masked);
      while (match !== null) {
        const end = sink.regex.lastIndex;
        if (!seen.has(match.index) && !runsNoText(masked, match.index, end - 1, isPage)) {
          seen.add(match.index);
          const { line, column } = positionAt(masked, match.index);
          findings.push({
            line,
            column,
            message: `${sink.name} executes a string as code. Replace it with a parser or a fixed dispatch table.`,
            ...inTest((isFixedName) => hasFixedArguments(getText(), end, getCode, isFixedName)),
          });
        }
        match = sink.regex.exec(masked);
      }
    }
    return findings;
  },
});

// One fixed string: a quoted string, or a template without interpolation.
const PLAIN_HTML_STRING = /(?:"(?:[^"\\\r\n\u2028\u2029]|\\(?:\r\n|[\s\S]))*"|'(?:[^'\\\r\n\u2028\u2029]|\\(?:\r\n|[\s\S]))*'|`(?:[^`\\$]|\\[\s\S]|\$(?!\{))*`)/y;
const LOOK_AROUND = 100;
const EXPRESSION_CONTINUATION = /(?:[.([`?=!<>+*/%&|^:-]|(?:in|instanceof|as|satisfies)\b)/y;

// Calls that can only give a number, or the text of one.
const NUMBER_FUNCTION_RE = /(?:Math\.(?!constructor)\w+|(?:Number\.)?parse(?:Int|Float)|Number)(?=\()/y;
const NUMBER_METHODS = new Set(['toFixed', 'toPrecision', 'toExponential']);
const CALLED_NAME_RE = /[A-Za-z_$][\w$]*/y;
const MEMBER_RE = /\s{0,128}(?:\?\.|\.)\s{0,128}([A-Za-z_$][\w$]*)/y;
const FIXED_WORD_RE = /(?:undefined|true|false|NaN|Infinity|\d[\w.]*)(?![\w$])/y;
const MAX_MEMBERS = 20;

function endOfMatch(regex, text, index) {
  regex.lastIndex = index;
  return regex.test(text) ? regex.lastIndex : -1;
}

/** The offset after a call at `start` that gives a number, as in "(a / b).toFixed(2)", or -1. */
function numberCallEnd(code, start) {
  let end = endOfMatch(NUMBER_FUNCTION_RE, code, start);
  let isNumber = end !== -1;
  if (isNumber) end = closingBracket(code, end);
  else end = code[start] === '(' ? closingBracket(code, start) : endOfMatch(CALLED_NAME_RE, code, start);
  let method;
  for (let part = 0; part < MAX_MEMBERS && end !== -1; part += 1) {
    MEMBER_RE.lastIndex = end;
    const member = MEMBER_RE.exec(code);
    if (member !== null) {
      [, method] = member;
      isNumber = false;
      end = MEMBER_RE.lastIndex;
    } else if (code[end] === '(' || code[end] === '[') {
      isNumber = code[end] === '(' && NUMBER_METHODS.has(method);
      method = undefined;
      end = closingBracket(code, end);
    } else break;
  }
  return isNumber ? end : -1;
}

/** The offset after a name at `start` that can only hold fixed text, or -1. */
function fixedNameEnd(code, start, isFixedName) {
  const end = endOfMatch(CALLED_NAME_RE, code, start);
  return end !== -1 && isFixedName(code.slice(start, end), start) ? end : -1;
}

/** The offset after a template at `start` with only numbers and fixed names in its placeholders, or -1. */
function numberTemplateEnd(code, start, isFixedName) {
  const skipBlanks = (index) => {
    const from = index;
    while (/\s/.test(code[index] ?? '')) {
      index += 1;
      if (index - from > MAX_REGEXP_CALL_LENGTH) return -1;
    }
    return index;
  };
  let index = skipBlanks(start + 1);
  if (index === -1) return -1;
  while (code.startsWith('${', index)) {
    const from = skipBlanks(index + 2);
    if (from === -1) return -1;
    let end = numberCallEnd(code, from);
    if (end === -1) end = fixedNameEnd(code, from, isFixedName);
    if (end === -1) return -1;
    index = skipBlanks(end);
    if (index === -1 || code[index] !== '}') return -1;
    index = skipBlanks(index + 1);
    if (index === -1) return -1;
  }
  return code[index] === '`' ? index + 1 : -1;
}

/**
 * The offset of what ends a fixed value, or -1 when it is not fixed. Fixed are
 * strings joined with "+", numbers, or a single null, with brackets allowed around
 * the value or around a joined piece. One variable among the pieces, or any
 * other operator, keeps the finding. Null only counts on its own, never as
 * a joined piece. The scan is iterative, so deep brackets cannot overflow
 * the call stack. `isFixedName` tells which names count as fixed text too.
 */
function fixedPartEnd(text, start, getCode, isFixedName) {
  // One frame per open bracket, plus the top level. A frame remembers
  // whether it joined pieces with "+" and whether its whole content so
  // far is null, so "(null) + name" and '"a" + (null)' stay reported.
  const stack = [{ joined: false, nullOnly: false, hasOperand: false }];
  let expectOperand = true;
  let operandNull = false;
  let index = start;

  while (true) {
    let lineBreak = false;
    const blankStart = index;
    while (index < text.length && /\s/.test(text[index])) {
      if (/[\r\n\u2028\u2029]/.test(text[index])) lineBreak = true;
      index += 1;
      // Behind a whole value nothing is read again, so a long comment there is fine.
      if (expectOperand && index - blankStart > MAX_REGEXP_CALL_LENGTH) return -1;
    }
    if (index >= text.length) return !expectOperand && stack.length === 1 ? index : -1;

    const frame = stack[stack.length - 1];
    const char = text[index];

    if (expectOperand) {
      let end = endOfMatch(PLAIN_HTML_STRING, text, index);
      if (end === -1) end = endOfMatch(FIXED_WORD_RE, text, index);
      // Deep brackets are only fixed text, so that every one is read once.
      if (end === -1 && char === '`') end = numberTemplateEnd(getCode(), index, isFixedName);
      else if (end === -1 && stack.length < 4 && /[A-Za-z_$(]/.test(char)) end = numberCallEnd(getCode(), index);
      if (end === -1) end = fixedNameEnd(text, index, isFixedName);
      if (end !== -1) {
        frame.hasOperand = true;
        operandNull = false;
        expectOperand = false;
        index = end;
        continue;
      }
      if (char === '(') {
        stack.push({ joined: false, nullOnly: false, hasOperand: false });
        index += 1;
        continue;
      }
      if (text.startsWith('null', index) && !/[\w$]/.test(text[index + 4] ?? '')) {
        if (frame.joined || frame.hasOperand) return -1;
        frame.hasOperand = true;
        frame.nullOnly = true;
        operandNull = true;
        expectOperand = false;
        index += 4;
        continue;
      }
      return -1;
    }

    if (char === ')') {
      if (stack.length === 1) return index;
      const closed = stack.pop();
      const parent = stack[stack.length - 1];
      if (closed.nullOnly && parent.joined) return -1;
      if (closed.nullOnly && !parent.hasOperand) parent.nullOnly = true;
      parent.hasOperand = true;
      operandNull = closed.nullOnly;
      index += 1;
      continue;
    }
    if (char === '+' && text[index + 1] !== '+' && text[index + 1] !== '=') {
      if (operandNull || frame.nullOnly) return -1;
      frame.joined = true;
      expectOperand = true;
      index += 1;
      continue;
    }
    if (stack.length > 1) return -1;
    if (';,]}:'.includes(char)) return index;
    // A line break can terminate the assignment, unless the next token can
    // extend the value, such as a binary operator or property access.
    if (!lineBreak) return -1;
    EXPRESSION_CONTINUATION.lastIndex = index;
    return EXPRESSION_CONTINUATION.test(text) ? -1 : index;
  }
}

// An assignment in a condition can carry an earlier value into the result. Comparisons do not.
const CONDITION_WRITE_RE = /\byield\b|(?:[-+*/%^&|]=|\*\*=|<<=|>>>=|>>=|&&=|\|\|=|\?\?=)/;

/** The offset after the "?" of "condition ? a : b", or -1. The condition itself is never written. */
function conditionEnd(code, start) {
  const limit = Math.min(code.length, start + MAX_REGEXP_CALL_LENGTH);
  let depth = 0;
  for (let index = start; index < limit; index += 1) {
    const char = code[index];
    if (char === '(' || char === '[' || char === '{') depth += 1;
    else if (char === ')' || char === ']' || char === '}') {
      if (depth === 0) return -1;
      depth -= 1;
    } else if (depth > 0) continue;
    else if (char === '?') {
      // "a?.b" and "a ?? b" are no condition. "yield a ? b : c" gives a value from outside.
      if (code[index + 1] === '.' || code[index + 1] === '?') index += 1;
      else return CONDITION_WRITE_RE.test(code.slice(start, index)) ? -1 : index + 1;
    } else if (';,:'.includes(char)) return -1;
    // The next line can be the next statement.
    else if (/[\r\n\u2028\u2029]/.test(char) && !/^\s*\?(?![.?])/.test(code.slice(index, index + LOOK_AROUND))) return -1;
  }
  return -1;
}

/** The offset of what ends a value that is fixed on both sides of every condition in it, or -1. */
function fixedValueEnd(text, start, getCode, isFixedName) {
  let index = start;
  let waiting = 0;
  for (let part = 0; part < MAX_MEMBERS; part += 1) {
    const end = fixedPartEnd(text, index, getCode, isFixedName);
    if (end === -1) {
      index = conditionEnd(getCode(), index);
      if (index === -1) return -1;
      waiting += 1;
    } else if (waiting === 0) return end;
    else if (text[end] === ':') {
      waiting -= 1;
      index = end + 1;
    } else return -1;
  }
  return -1;
}

/** True when every argument of the call behind the bracket is fixed. */
function hasFixedArguments(text, start, getCode, isFixedName) {
  let index = start;
  for (let part = 0; part < MAX_MEMBERS; part += 1) {
    if (text[index] === ')') return true;
    const end = fixedValueEnd(text, index, getCode, isFixedName);
    if (end === -1 || (text[end] !== ',' && text[end] !== ')')) return false;
    index = text[end] === ',' ? end + 1 : end;
  }
  return false;
}

// An inline array in a test page may hold the whole list of scripts to load. Read the
// original text, so a comment or markup cannot stand in for a missing piece. Require
// a quoted separator and both closing parentheses, with no other argument or operator.
const QUOTED_HTML = `(?=["'])${PLAIN_HTML_STRING.source}`;
const JOINED_HTML_RE = new RegExp(String.raw`^\s*\[\s*${QUOTED_HTML}(?:\s*,\s*${QUOTED_HTML})*\s*\]\.join\(\s*${QUOTED_HTML}\s*\)\s*\)`);
const HTML_RAW_TEXT = new Set(['iframe', 'noembed', 'noframes', 'noscript', 'style', 'textarea', 'title', 'xmp']);
// Malformed comments and foreign content can give a script a different meaning in a browser.
const UNSAFE_HTML_CONTEXT_RE = /<!-->|<!--->|--!>|<(?:svg|math|frameset)(?=[\s/>])/i;
const DOCTYPE_RE = /<!DOCTYPE\s+html\s*>/iy;

/**
 * Ranges inside literal <script> elements. This is deliberately not a complete HTML
 * parser. If a tag or comment cannot be read, it returns no ranges, so the test-only
 * allowance stays an error. Tags inside quoted attributes and raw text elements are
 * skipped rather than mistaken for script elements.
 */
function plainScriptRanges(text) {
  if (UNSAFE_HTML_CONTEXT_RE.test(text)) return [];
  const ranges = [];
  let at = 0;
  let open = null;

  function readTag(start) {
    const head = /^<(\/?)([A-Za-z][^\t\n\f\r />]*)/.exec(text.slice(start, start + 128));
    if (head === null) return null;
    const name = head[2].toLowerCase();
    let quote = '';
    let end = start + head[0].length;
    for (; end < text.length; end += 1) {
      const char = text[end];
      if (quote !== '') {
        if (char === quote) quote = '';
      } else if (char === '"' || char === "'") {
        // A browser takes a quote in any other place for a part of the name or value.
        if (text[skipBlanksBack(text, end - 1)] !== '=') return { valid: false };
        quote = char;
      } else if (char === '<') {
        return { valid: false };
      } else if (char === '>') {
        break;
      }
    }
    if (end >= text.length || quote !== '') return { valid: false };
    return {
      valid: true,
      closing: head[1] === '/',
      name,
      end: end + 1,
      plain: name === 'script' && /^<script>$/i.test(text.slice(start, end + 1)),
    };
  }

  while (at < text.length) {
    if (open !== null) {
      const closeRe = new RegExp(`</${open.name}(?=[\\s/>])`, 'ig');
      closeRe.lastIndex = at;
      const found = closeRe.exec(text);
      if (found === null) return [];
      const tag = readTag(found.index);
      if (tag === null || tag.valid === false || !tag.closing || tag.name !== open.name) return [];
      if (open.plain) {
        // Only the text before the first markup can contain the literal-list exception.
        // Truncating here keeps the ranges disjoint for a binary search later.
        const markup = text.slice(open.from, found.index).search(/[<>]/);
        const to = markup === -1 ? found.index : open.from + markup;
        if (to > open.from) ranges.push({ from: open.from, to });
      }
      at = tag.end;
      open = null;
      continue;
    }

    const start = text.indexOf('<', at);
    if (start === -1) break;
    if (text.startsWith('<!--', start)) {
      const end = text.indexOf('-->', start + 4);
      if (end === -1) return [];
      at = end + 3;
      continue;
    }
    DOCTYPE_RE.lastIndex = start;
    if (DOCTYPE_RE.test(text)) {
      at = DOCTYPE_RE.lastIndex;
      continue;
    }
    const tag = readTag(start);
    if (tag === null) {
      // A less-than sign in text is not a tag. Declarations, processing
      // instructions and malformed end tags are left out conservatively.
      if (text[start + 1] === '!' || text[start + 1] === '?' || text[start + 1] === '/') return [];
      at = start + 1;
      continue;
    }
    if (tag.valid === false) return [];
    at = tag.end;
    if (!tag.closing && (tag.name === 'script' || HTML_RAW_TEXT.has(tag.name))) {
      open = { name: tag.name, from: at, plain: tag.plain };
    }
  }
  return open === null ? ranges : [];
}

/** True when `start` is in one of the disjoint plain-script ranges. */
function inScriptRanges(ranges, start) {
  let low = 0;
  let high = ranges.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const { from, to } = ranges[middle];
    if (start < from) high = middle - 1;
    else if (start >= to) low = middle + 1;
    else return true;
  }
  return false;
}

// "dangerouslySetInnerHTML={{ __html:", the same as a property, and the property alone.
const HTML_PROP_RE = /\s{0,128}(?:=\s{0,128}\{|:)\s{0,128}(?:(\{)\s{0,128}(?:__html|"__html"|'__html')\s{0,128}:)?/y;

/** True when the React property between `start` and `end` is a type, or gets fixed HTML or nothing. */
function isFixedHtmlProp(text, start, end, getCode, isFixedName) {
  // "dangerouslySetInnerHTML?: { __html: string }" can only be a type.
  if (/^\s*\?\s*:/.test(text.slice(end, end + LOOK_AROUND))) return true;
  HTML_PROP_RE.lastIndex = end;
  const prop = HTML_PROP_RE.exec(text);
  if (prop === null) return false;
  // In "a ? dangerouslySetInnerHTML : b" the colon starts no value.
  if (text[end + prop[0].search(/\S/)] === ':' && !'{,'.includes(text[skipBlanksBack(text, start - 1)] ?? ' ')) return false;
  const valueEnd = fixedValueEnd(text, HTML_PROP_RE.lastIndex, getCode, isFixedName);
  if (valueEnd === -1) return false;
  const isAttribute = prop[0].trimStart().startsWith('=');
  // Nothing may follow in the object, which could be a second __html, and nothing may use the
  // object, as in "{ __html: 'a' }.b || html".
  if (prop[1] !== undefined) return (isAttribute ? /^,?\s*\}\s*\}/ : /^,?\s*\}\s*[,}]/).test(text.slice(valueEnd, valueEnd + LOOK_AROUND));
  // In an attribute, "{'a', html}" is html.
  return text[valueEnd] === '}' || (text[valueEnd] === ',' && !isAttribute);
}

/**
 * How a rule reads the values in a file: `getText` gives the text without comments, `getCode`
 * without strings too, and `inTest` is what testCodeCheck gives. `code` is the text without
 * comments and strings, or null for a page or a component, where a name can get its value
 * in the markup.
 */
function valueReader(ctx, source, code) {
  let withStrings;
  const getText = () => (withStrings ??= maskJsSource(source));
  let blank = code;
  const getCode = () => (blank ??= maskJsSource(source, { strings: true }));
  const inTest = testCodeCheck(ctx, () => code, (start, isFixedName) => fixedValueEnd(getText(), start, getCode, isFixedName) !== -1);
  return { getText, getCode, inTest };
}

// The places where "props.dangerouslySetInnerHTML" or its "__html" is surely only
// looked at: "x == ...", "... == x", also with typeof, "if (x)" and "expect(x)".
const HTML_PART = String.raw`^(?:\s*\??\.\s*__html\b)?\s*`;
const COMPARED_BEHIND_RE = new RegExp(HTML_PART + String.raw`[!=]==?(?!=)`);
const VALUE_ENDS_RE = new RegExp(HTML_PART + String.raw`(?:[);,:}\]]|&&(?!=)|\|\|(?!=)|\?(?![.?]))`);
const CONDITION_ENDS_RE = new RegExp(HTML_PART + String.raw`\)`);
const COMPARED_BEFORE_RE = /[!=]==?\s*(?:typeof\s+)?$/;
const CONDITION_STARTS_RE = /(?<![.$\w])if\s*\(\s*!*$/;
// "expect(" and "assert.equal(" in a test. What they get is compared.
const ASSERTION_STARTS_RE = /(?<![.$\w])(?:expect|assert(?:\.\w+)?)\s*\(\s*$/;
const ASSERTION_ENDS_RE = new RegExp(HTML_PART + String.raw`[,)]`);

/**
 * True when the property between `start` and `end` is only compared, is checked in
 * an assertion or is the whole condition of an "if". Every other use can write the
 * HTML or hand it on.
 */
function onlyLooksAtHtml(code, start, end) {
  // Not the name alone and not "...dangerouslySetInnerHTML".
  if (code[start - 1] !== '.' || code[start - 2] === '.') return false;
  const behind = code.slice(end, end + LOOK_AROUND);
  if (COMPARED_BEHIND_RE.test(behind)) return true;
  let at = start - 1;
  // A "?" belongs to the name only in "a?.b", not in "x?a.b:c".
  while (at > 0 && start - at < LOOK_AROUND && (/[\w$.]/.test(code[at - 1]) || (code[at - 1] === '?' && code[at] === '.'))) at -= 1;
  const before = code.slice(Math.max(0, at - LOOK_AROUND), at);
  return (
    (COMPARED_BEFORE_RE.test(before) && VALUE_ENDS_RE.test(behind)) ||
    (CONDITION_STARTS_RE.test(before) && CONDITION_ENDS_RE.test(behind)) ||
    (ASSERTION_STARTS_RE.test(before) && ASSERTION_ENDS_RE.test(behind))
  );
}

const HTML_SINK_WORD_RE = /dangerouslySetInnerHTML|\.(?:inn|out)erHTML|document\.write/;

const dangerousHtmlSink = defineRule({
  id: 'repo/dangerous-html-sink',
  title: 'Code writes untrusted data into an HTML sink',
  category: 'repo',
  severity: 'error',
  lesserSeverity: 'warning',
  cwe: 'CWE-79',
  docsUrl: DOCS + 'repodangerous-html-sink',
  rationale:
    'innerHTML, outerHTML, document.write and dangerouslySetInnerHTML turn strings into DOM. Without a sanitizer, any interpolated user or API value becomes cross site scripting.',
  fix: 'Use textContent, a templating engine that escapes by default, or a maintained sanitizer such as DOMPurify before assigning HTML.',
  appliesTo: [...JS_GLOBS, ...MARKUP_GLOBS],
  check(ctx) {
    if (!HTML_SINK_WORD_RE.test(ctx.text)) return [];
    const source = isMarkupFile(ctx.file) ? maskHtmlComments(ctx.text) : ctx.text;
    let masked;
    if (ctx.file.ext === '.vue' || ctx.file.ext === '.svelte') {
      masked = maskJsSource(source, { strings: true });
    } else if (isMarkupFile(ctx.file)) {
      masked = source;
    } else {
      masked = maskJsSource(source, { strings: true });
    }

    const { getText, getCode, inTest } = valueReader(ctx, source, isMarkupFile(ctx.file) ? null : masked);
    const noNames = () => false;
    let scriptRanges;

    // `isFixed` gets the start and the end of what the expression found.
    const sinks = [
      {
        name: 'dangerouslySetInnerHTML',
        regex: /\bdangerouslySetInnerHTML\b/g,
        isRead: (start, end) => onlyLooksAtHtml(masked, start, end),
        isFixed: (start, end, isFixedName) => isFixedHtmlProp(getText(), start, end, getCode, isFixedName),
      },
      {
        name: 'innerHTML or outerHTML assignment',
        regex: /\.(?:inner|outer)HTML\s*(?:\+|\?\?|\|\||&&)?=(?!=)/g,
        isFixed: (start, end, isFixedName) => fixedValueEnd(getText(), end, getCode, isFixedName) !== -1,
      },
      {
        name: 'document.write()',
        regex: /\bdocument\.write(?:ln)?\s*\(/g,
        isFixed: (start, end, isFixedName) => hasFixedArguments(getText(), end, getCode, isFixedName),
        isTestPageList: (start, end) => {
          if (!/\.html?$/i.test(ctx.file.name) || !ctx.text.startsWith('document.write(', start)) return false;
          if (!JOINED_HTML_RE.test(ctx.text.slice(end, end + MAX_REGEXP_CALL_LENGTH))) return false;
          scriptRanges ??= plainScriptRanges(ctx.text);
          // An event attribute can turn a character reference into a quote. Only a
          // parsed script range, with no markup before the call, can lower this finding.
          return inScriptRanges(scriptRanges, start);
        },
      },
    ];

    const findings = [];
    const seen = new Set();
    for (const sink of sinks) {
      sink.regex.lastIndex = 0;
      let match = sink.regex.exec(masked);
      while (match !== null) {
        const start = match.index;
        const end = sink.regex.lastIndex;
        if (!seen.has(start) && !sink.isRead?.(start, end) && !sink.isFixed(start, end, noNames)) {
          seen.add(start);
          const { line, column } = positionAt(masked, start);
          findings.push({
            line,
            column,
            message: `${sink.name} writes a string into the DOM. Sanitize the value or use a text only API such as textContent.`,
            ...inTest((isFixedName) => sink.isFixed(start, end, isFixedName) || sink.isTestPageList?.(start, end)),
          });
        }
        match = sink.regex.exec(masked);
      }
    }
    return findings;
  },
});

/**
 * Return the text of the first argument of a call, starting at its opening
 * parenthesis. Quotes and nested parentheses are respected.
 */
export function readCallArgument(text, openParenIndex, onRead = () => {}) {
  const start = openParenIndex + 1;
  let depth = 0;
  let quote = null;

  for (let index = openParenIndex; index < text.length; index += 1) {
    const char = text[index];
    if (quote !== null) {
      if (char === '\\') {
        index += 1;
        continue;
      }
      if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      quote = char;
      continue;
    }
    if (char === '(') depth += 1;
    else if (char === ')') {
      depth -= 1;
      if (depth === 0) {
        onRead(index - start);
        return text.slice(start, index);
      }
    }
  }

  onRead(text.length - start);
  return text.slice(start, Math.min(text.length, start + 500));
}

// Calls can be nested, so reading every argument in full is quadratic.
const MAX_ARGUMENT_CHARACTERS = 20_000_000;

// `const NAME = /.../flags` or `const NAME = new RegExp(`. In masked code the contents
// of a regular expression are blank, so two slashes with only spaces between are one.
const REGEX_CONST_RE =
  /\bconst\s+(?<name>[A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,100})?=\s*(?:\/ +\/[a-z]*|(?:new\s+)?RegExp\s*(?<call>\())/g;
const NAME_RE = /[\p{ID_Start}$_][\p{ID_Continue}$\u200c\u200d]*/gu;
const MAX_REGEXP_CALL_LENGTH = 1000;

/** The offset of the last character at or before `at` that is not a blank, or -1. */
function skipBlanksBack(code, at) {
  while (at >= 0 && /\s/.test(code[at])) at -= 1;
  return at;
}

/** True when the statement or this declaration ends at `index`. */
function valueEndsAt(code, index) {
  let lineBreak = false;
  while (index < code.length && /\s/.test(code[index])) {
    if (/[\r\n\u2028\u2029]/.test(code[index])) lineBreak = true;
    index += 1;
  }
  if (index >= code.length || ';,}'.includes(code[index])) return true;
  if (!lineBreak) return false;
  EXPRESSION_CONTINUATION.lastIndex = index;
  return !EXPRESSION_CONTINUATION.test(code);
}

/** The offset after the bracket that closes the one at `open`, or -1. */
function closingBracket(code, open) {
  const limit = Math.min(code.length, open + MAX_REGEXP_CALL_LENGTH);
  let depth = 0;
  for (let index = open; index < limit; index += 1) {
    if ('([{'.includes(code[index])) depth += 1;
    else if (')]}'.includes(code[index])) {
      depth -= 1;
      if (depth === 0) return index + 1;
    }
  }
  return -1;
}

/** True when the name at `start` only reads a value: `NAME.x` or `text.match(NAME)`. */
function onlyReadsName(code, start, end) {
  let next = end;
  while (next < code.length && /\s/.test(code[next])) next += 1;
  if (code[next] === '.' || (code[next] === '?' && code[next + 1] === '.')) return true;
  if (code[next] !== ',' && code[next] !== ')') return false;
  let at = skipBlanksBack(code, start - 1);
  if (code[at] !== '(') return false;
  at = skipBlanksBack(code, at - 1);
  const last = at;
  while (at >= 0 && /[\w$]/.test(code[at])) at -= 1;
  return at < last && code[skipBlanksBack(code, at)] === '.';
}

/**
 * Names that are a regular expression everywhere in the file, read from code with
 * blank strings. The same name can be a parameter, an import or another variable
 * elsewhere, so a name counts only when every other use of it just reads it.
 */
function regexConstantNames(code) {
  const names = new Set();
  const declared = new Set();
  for (const match of code.matchAll(REGEX_CONST_RE)) {
    const { name, call } = match.groups;
    const end = match.index + match[0].length;
    const valueEnd = call === undefined ? end : closingBracket(code, end - 1);
    if (valueEnd === -1 || !valueEndsAt(code, valueEnd)) continue;
    names.add(name);
    declared.add(code.indexOf(name, match.index + 'const'.length));
  }
  if (names.size === 0) return names;

  for (const { 0: name, index } of code.matchAll(NAME_RE)) {
    if (!names.has(name) || declared.has(index) || code[index - 1] === '#') continue;
    const before = skipBlanksBack(code, index - 1);
    // A property such as `tool.NAME`, but not the rest parameter `...NAME`.
    if (code[before] === '.' && code[before - 1] !== '.') continue;
    if (!onlyReadsName(code, index, index + name.length)) names.delete(name);
  }
  return names;
}

/** True when the exec call at `callStart` is a method of a regular expression, not a shell command. */
function isRegexExec(code, regexNames, callStart) {
  let at = skipBlanksBack(code, callStart - 1);
  if (code[at] !== '.') return false;
  at -= 1;
  if (code[at] === '?') at -= 1;
  at = skipBlanksBack(code, at);

  const end = at + 1;
  while (at >= 0 && /[\p{ID_Continue}$]/u.test(code[at])) at -= 1;
  const name = code.slice(at + 1, end);
  if (code[at] === '/' && /^[a-z]*$/.test(name)) {
    // A literal: only blanks up to the other slash.
    let open = at - 1;
    while (code[open] === ' ') open -= 1;
    return open < at - 1 && code[open] === '/';
  }
  if (!regexNames.has(name) || code[at] === '#') return false;
  return code[skipBlanksBack(code, at)] !== '.';
}

// The module name as require and import write it. This is read from the raw text,
// so a load that the comment mask takes for a comment still counts.
const CHILD_PROCESS_SPECIFIER = /(?:["']|\(\s*`)(?:node:)?child_process\b/;

// exec("tool", ["argument"]) is not the exec of child_process, which has no argument list. With
// @actions/exec and the like no shell reads the arguments. But very many tools run code or start
// a command from an argument, as in node -p, awk, find -exec, tar and git -c. So only tools that
// cannot do that count, and only when the options are written in the call and ask for no shell.
const PLAIN_TOOL_RE = /\s*(["'`])(?:7z[arz]?|unzip|gzip|gunzip|cp|mv|mkdir|touch|chmod|cat|echo)(?:\.exe)?\1\s*,\s*(?=\[)/iy;
const PLAIN_OPTIONS_RE = /^\s*,?\s*\)|^\s*,\s*\{\s*(?:(?!shell\b)[a-z]\w*\s*:\s*[\w.]+\s*(?:,\s*|(?=\})))*\}\s*,?\s*\)/i;

/** True when the call with the bracket at `open` hands a list of arguments to a tool that starts no command. */
function hasPlainTool(text, code, open) {
  const list = endOfMatch(PLAIN_TOOL_RE, text, open + 1);
  const end = list === -1 ? -1 : closingBracket(code, list);
  return end !== -1 && PLAIN_OPTIONS_RE.test(text.slice(end, end + LOOK_AROUND));
}

const childProcessInjection = defineRule({
  id: 'repo/child-process-injection',
  title: 'Shell command is built from an interpolated value',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-78',
  docsUrl: DOCS + 'repochild-process-injection',
  rationale:
    'child_process.exec passes its command string to a shell. Interpolating a request parameter, filename or environment value lets that data terminate the command and start another one.',
  fix: 'Use execFile or spawn with an argument array, so each argument stays a literal value and no shell parses it.',
  appliesTo: JS_GLOBS,
  match: (file) => file.text.includes('child_process'),
  check(ctx) {
    const masked = maskJsSource(ctx.text);
    // A comment that only mentions the module does not load it.
    if (!masked.includes('child_process') && !CHILD_PROCESS_SPECIFIER.test(ctx.text)) return [];
    const code = maskJsSource(ctx.text, { strings: true });
    const regexNames = regexConstantNames(code);
    const findings = [];
    const regex = /\b(exec|execSync)\s*\(/g;
    let match = regex.exec(masked);

    let scanned = 0;
    while (match !== null) {
      if (match[1] === 'exec' && isRegexExec(code, regexNames, match.index)) {
        match = regex.exec(masked);
        continue;
      }
      const openParen = regex.lastIndex - 1;
      if (scanned > MAX_ARGUMENT_CHARACTERS) {
        ctx.diagnostic?.('call-scan-work-limit', `${ctx.path}: too many nested exec calls; later calls were not checked`);
        break;
      }
      const argument = readCallArgument(masked, openParen, (length) => {
        scanned += length;
      });
      const hasInterpolatedTemplate = /`[^`]*\$\{/.test(argument);
      const hasConcatenation = /\+\s*[A-Za-z_$(`'"]/.test(argument);
      if ((hasInterpolatedTemplate || hasConcatenation) && !hasPlainTool(masked, code, openParen)) {
        const { line, column } = positionAt(masked, match.index);
        findings.push({
          line,
          column,
          message:
            'child_process.exec receives a command assembled from interpolated data. Use execFile or spawn with an argument array instead.',
        });
      }
      match = regex.exec(masked);
    }

    return findings;
  },
});

const README_NAME_RE = /^readme(?:\.(?:md|markdown|mdown|mkd|rst|txt|adoc|asciidoc))?$/i;

const missingSecurityPolicy = defineRule({
  id: 'repo/missing-security-policy',
  title: 'Repository has no SECURITY.md disclosure policy',
  category: 'repo',
  severity: 'warning',
  docsUrl: DOCS + 'repomissing-security-policy',
  rationale:
    'Without a disclosure policy, reporters often open a public issue with reproduction steps, which is the same as publishing the vulnerability before a fix exists.',
  fix: 'Add SECURITY.md at the repository root or in .github/ with a private reporting channel and an expected response window.',
  scope: 'repo',
  check(ctx) {
    const candidates = new Set(['security.md', '.github/security.md', 'docs/security.md']);
    const present = ctx.paths.some((filePath) => candidates.has(filePath.toLowerCase()));
    if (present) return [];

    const readme = ctx.paths.find((filePath) => README_NAME_RE.test(filePath));
    return [
      {
        file: readme ?? '.',
        line: 1,
        column: 1,
        message:
          'No SECURITY.md was found at the repository root, in .github/ or in docs/. Add a private vulnerability reporting policy.',
      },
    ];
  },
});

/** The value behind the "=" of a dotenv line, without its quotes and a comment. */
function dotenvValue(rawValue) {
  const value = rawValue.trim();
  const quoted = value.match(/^(?:"([^"]*)"|'([^']*)')\s*(?:#.*)?$/);
  if (quoted) return (quoted[1] ?? quoted[2]).trim();
  // As in a shell, a comment starts after a blank. Any other # is in the value.
  return value.startsWith('"') || value.startsWith("'") ? value : value.split(/(?:^|\s)#/, 1)[0].trim();
}

// Identify empty values, common placeholders and environment variable
// references to avoid false positives when scanning dotenv files.
function isDotenvPlaceholder(value) {
  if (value === '') return true;
  if (/^(?:example|sample|placeholder|changeme|change-me|replace-me)$/i.test(value)) return true;
  if (/^your[-_](?:api[-_]key|password|secret|token|access[-_]key|key)(?:[-_]here)?$/i.test(value)) return true;
  if (/^(?:example|sample|dummy|placeholder)[-_](?:api[-_]key|password|secret|token|access[-_]key|key)$/i.test(value)) return true;
  if (/^<[^<>]+>$/.test(value)) return true;
  if (/^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$/.test(value)) {
    return true;
  }
  // A masked value is only asterisks or only the letter x, as in "*****" or "xxxxxxxx".
  if (/^(?:\*+|x+)$/i.test(value)) return true;
  // A known key prefix followed by "..." is an example cut short, as in "sk-..." or "sb_publishable_...".
  if (/^(?:sk-|sb_publishable_)\.\.\.$/.test(value)) return true;
  if (isObviousNonSecret(value)) return true;
  const [token] = findTokenMatches(value);
  if (token?.value === value) return madeUpTokenCheck(value)(token);

  return false;
}

// Names whose value may be a secret, whatever it looks like. Too many names here only keep a finding.
const DOTENV_SECRET_NAME_RE = /token|secret|pass|pw|psw|psk|key|cred|auth|bearer|salt|seed|pepper|mnemonic|phrase|wallet|recovery|words|priv|cert|cookie|session|sign|hash|dsn|hook|ntfy|licen[cs]e|login|jwt|crypt|cipher|senha|contrase|clave|chave|kennwort|parol|wachtwoord|haslo|(?:^|_)(?:pin|otp|totp|pat|mdp|sas|sid|ssn|codes?|access|conn|connection)(?:_|$)/i;
// Words, versions, numbers, paths and addresses, without a login, a query or a sign that they do not have.
const DOTENV_SETTING_RE = /^(?:[a-z][a-z0-9+.-]{0,20}:\/\/)?[\p{L}\p{N}_.,:/ -]{1,120}$/iu;

/** True for a setting such as LOG_LEVEL=debug or PORT=3000, which tells nobody a secret. */
function isHarmlessSetting(name, value) {
  if (DOTENV_SECRET_NAME_RE.test(name)) return false;
  // The default in ${NAME:-default} is written in the file too.
  const plain = value.replace(/\$\{[A-Za-z_]\w*(?::?-([^${}]*))?\}/g, (_, fallback) => fallback ?? '');
  // A US social security number is a secret whatever the name of the setting says.
  if (/^\d{3}-\d{2}-\d{4}$/.test(plain)) return false;
  // SEC is short for seconds or for secret. A plain number is a time only when the rest of the name says so.
  if (/(?:^|_)sec$/i.test(name) && !/^\d+\s*(?:s|sec|secs|seconds?|ms|m|mins?|minutes?|h|hrs?|hours?|d|days?)$/i.test(plain)
    && !(/^\d+(?:\.\d+)?$/.test(plain) && /time|delay|interval|ttl|expir|wait|retr|cache|duration|period|(?:^|_)age|poll|refresh|window|sleep|limit|backoff|grace|keep_?alive/i.test(name))) return false;
  if (plain !== '' && (!DOTENV_SETTING_RE.test(plain) || looksRandomEncoded(plain))) return false;
  // Four words can be a pass phrase. The address of a topic of ntfy.sh is all that its messages need.
  if (/\S\s+\S+\s+\S+\s+\S/.test(plain) || /\bntfy\b/i.test(plain)) return false;
  // "eu", "3000", "v1" and "30s" are settings, "5gzgyn6j" and "Winter24" may be anything.
  return (plain.match(/[\p{L}\p{N}]+/gu) ?? []).every((part) =>
    /^\p{L}{1,20}$|^\p{N}{1,10}$/u.test(part) || (part.length <= 8 && /^(?:\p{L}+\p{N}+|\p{N}+\p{L}+)$/u.test(part) && (part === part.toLowerCase() || part === part.toUpperCase())));
}

const DOTENV_LINE_RE = /^\s*(#[#\s]*)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/;

/**
 * The line of a dotenv file to report, or -1. That is the first value that may be a secret.
 * A file with only placeholders and harmless settings has none, but when a comment holds
 * such a value, or a line cannot be read, the first setting stands for the file.
 */
function dotenvLineToReport(lines) {
  let firstSetting = -1;
  let hasDoubt = false;
  for (let index = 0; index < lines.length; index += 1) {
    const [, comment, name, rawValue] = DOTENV_LINE_RE.exec(lines[index]) ?? [];
    if (name === undefined) {
      hasDoubt ||= /^\s*[^#\s]/.test(lines[index]);
      continue;
    }
    const value = dotenvValue(rawValue);
    if (isDotenvPlaceholder(value)) continue;
    const isHarmless = isHarmlessSetting(name, value);
    if (comment !== undefined) hasDoubt ||= !isHarmless;
    else if (!isHarmless) return index;
    else if (firstSetting === -1) firstSetting = index;
  }
  return hasDoubt ? firstSetting : -1;
}

// Detect dotenv files with a value that may be a secret. Report only one
// line per file without exposing its value in the finding message.
const committedDotenv = defineRule({
  id: 'repo/committed-dotenv',
  title: 'Repository contains a dotenv file with non-placeholder values',
  category: 'repo',
  severity: 'warning',
  cwe: 'CWE-538',
  docsUrl: DOCS + 'repocommitted-dotenv',
  rationale:
    'Dotenv files can contain credentials, API keys and other sensitive configuration. Committing these files can expose secrets through repository history.',
  fix: 'Review committed dotenv values, move sensitive configuration to environment variables or a secret manager, and rotate any exposed credentials. Use placeholder values in templates.',
  scope: 'repo',
  check(ctx) {
    const findings = [];

    for (const filePath of ctx.paths) {
      const fileName = filePath.split('/').pop();

      const isDotenv =
        /^\.env(?:\.[A-Za-z0-9_-]+)*$/.test(fileName) ||
        fileName.endsWith('.env');

      if (!isDotenv) continue;

      const text = ctx.read(filePath);
      if (text === null) continue;

      const { lines, starts } = splitAnyLines(text);

      const index = dotenvLineToReport(lines);
      if (index === -1) continue;

      findings.push({
        file: filePath,
        ...positionAt(text, starts[index]),
        message:
          'Dotenv file contains a non-placeholder value that may expose sensitive configuration. Review the file before committing it.',
      });
    }

    return findings;
  },
});

const TLS_ENV_ROOT_RE = /(?<![\w$])process\s*\.\s*env\b/g;
const TLS_ENV_ASSIGN_RE =
  /\s*(?:\.\s*NODE_TLS_REJECT_UNAUTHORIZED|\[\s*(['"`])NODE_TLS_REJECT_UNAUTHORIZED\1\s*\])\s*=(?!=)\s*(?:'0'|"0"|`0`|0(?![\d.a-zA-Z_$]))/y;
// A comma, a closing brace or a TypeScript cast has to follow, so union types, prose in templates and longer
// expressions stay clean.
const TLS_REJECT_PROP_RE = /(?<![\w.$])rejectUnauthorized\s*:\s*false(?=\s*(?:[,}]|as\s+(?:const|boolean)\b|satisfies\s))/g;
const TLS_REJECT_QUOTED_RE = /(['"])(?: {18}|rejectUnauthorized)\1\s*:\s*false(?=\s*(?:[,}]|as\s+(?:const|boolean)\b|satisfies\s))/g;

function previousNonSpaceChar(text, index) {
  let at = index - 1;
  while (at >= 0 && /\s/.test(text[at])) at -= 1;
  return at >= 0 ? text[at] : '';
}

const tlsRejectUnauthorizedFalse = defineRule({
  id: 'repo/tls-reject-unauthorized-false',
  title: 'TLS certificate verification is disabled',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-295',
  docsUrl: DOCS + 'repotls-reject-unauthorized-false',
  rationale:
    'Setting NODE_TLS_REJECT_UNAUTHORIZED to 0 or rejectUnauthorized to false disables TLS certificate validation, allowing man-in-the-middle attackers to intercept or alter traffic with a forged or expired certificate.',
  fix: 'Remove the override so TLS verification stays enabled. For internal or self-signed certificates, configure the trusted CA certificate via NODE_EXTRA_CA_CERTS or the ca TLS option instead.',
  appliesTo: [...JS_GLOBS, ...MARKUP_GLOBS],
  check(ctx) {
    if (/\.test-d\.tsx?$/.test(ctx.file.name)) return [];
    if (!hasWords(ctx.text, 'rejectUnauthorized') && !hasWords(ctx.text, 'NODE_TLS_REJECT_UNAUTHORIZED')) return [];
    const component = ctx.file.ext === '.vue' || ctx.file.ext === '.svelte';
    const noComments = component
      ? maskJsSource(maskHtmlComments(ctx.text))
      : isMarkupFile(ctx.file)
        ? maskHtmlComments(ctx.text)
        : maskJsSource(ctx.text);
    const noStrings = component || !isMarkupFile(ctx.file)
      ? maskJsSource(noComments, { strings: true })
      : noComments;

    const hits = [];
    const seen = new Set();
    const record = (index, message) => {
      if (seen.has(index)) return;
      seen.add(index);
      hits.push({ index, message });
    };

    const envMessage =
      'NODE_TLS_REJECT_UNAUTHORIZED is set to 0, disabling TLS certificate verification for the whole process. Remove it or pass the trusted CA with NODE_EXTRA_CA_CERTS.';
    TLS_ENV_ROOT_RE.lastIndex = 0;
    let match = TLS_ENV_ROOT_RE.exec(noStrings);
    while (match !== null) {
      TLS_ENV_ASSIGN_RE.lastIndex = match.index + match[0].length;
      if (TLS_ENV_ASSIGN_RE.test(noComments)) record(match.index, envMessage);
      match = TLS_ENV_ROOT_RE.exec(noStrings);
    }

    const propMessage =
      'rejectUnauthorized is set to false, disabling TLS certificate verification. Keep it enabled and configure the trusted CA certificate with the ca option instead.';
    for (const regex of [TLS_REJECT_PROP_RE, TLS_REJECT_QUOTED_RE]) {
      regex.lastIndex = 0;
      match = regex.exec(noStrings);
      while (match !== null) {
        const isQuoted = regex === TLS_REJECT_QUOTED_RE;
        const validKey = !isQuoted || noComments.slice(match.index + 1, match.index + 19) === 'rejectUnauthorized';
        if (validKey && previousNonSpaceChar(noStrings, match.index) !== '?') {
          record(match.index, propMessage);
        }
        match = regex.exec(noStrings);
      }
    }

    hits.sort((a, b) => a.index - b.index);
    const findings = [];
    for (const hit of hits) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(noComments, hit.index);
      findings.push({ line, column, message: hit.message });
    }
    return findings;
  },
});

// One pass over a Python file: its imports of the given modules, every call
// opening, any other bracket, or the argument (such as shell=True). Import
// names are read from the masked text, so an import in a comment or string
// does not count, and a bracketed import may run over several lines. An import
// from another module is consumed whole so its names are never read as a plain
// `import`, and `def run(cmd, shell=True)` declares a function and calls
// nothing. A backslash at the line end continues the line in Python, so the gaps
// of a definition and a call take it like a space.
const PYTHON_GAP = String.raw`(?:\s|\\\r?\n)`;
const pythonCallPartRe = (modules, argument) => new RegExp(
  String.raw`(?<![\w.])(?:from\s+(?<fromModule>${modules.join('|')})\s+import\s+(?:\((?<fromBracket>[^()]*)\)|(?<fromLine>(?:[^\n;\\]|\\(?:\r?\n|.))*))|from\s+(?:[A-Za-z_][\w.]*|\.+[A-Za-z_][\w.]*|\.+)\s+import\s+(?:\([^()]*\)|(?:[^\n;\\]|\\(?:\r?\n|.))*)|import\s+(?<imports>(?:[^\n;\\]|\\(?:\r?\n|.))*)|def${PYTHON_GAP}+[A-Za-z_]\w*${PYTHON_GAP}*\(|(?<lambda>lambda)\b|(?<name>[A-Za-z_]\w*)${PYTHON_GAP}*(?:\.${PYTHON_GAP}*(?<attribute>[A-Za-z_]\w*)${PYTHON_GAP}*)?\()|[()[\]{},]|:(?!=)|(?<![\w.])(?<argument>${argument})\b`, 'g');

const PYTHON_IMPORT_NAME_RE = /^([A-Za-z_]\w*|\*)(?:\s+as\s+([A-Za-z_]\w*))?$/;
const PYTHON_MODULE_NAME_RE = /^([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)(?:\s+as\s+([A-Za-z_]\w*))?$/;

/**
 * Blank out Python comments and string literal contents while preserving
 * character offsets and newlines, so docs, examples and string arguments
 * mentioning `shell=True` do not trigger findings.
 */
function maskPythonSource(text) {
  const out = [];
  let copied = 0;
  let index = 0;

  function blank(from, to) {
    if (to <= from) return;
    out.push(text.slice(copied, from), text.slice(from, to).replace(/[^\n]/g, ' '));
    copied = to;
  }

  while (index < text.length) {
    const char = text[index];
    if (char === '#') {
      const end = lineEndAfter(text, index, PYTHON_LINE_END);
      blank(index, end);
      index = end;
      continue;
    }
    if (char === "'" || char === '"') {
      const triple = text.slice(index, index + 3) === char.repeat(3);
      const quoteLen = triple ? 3 : 1;
      const start = index + quoteLen;
      index = start;
      while (index < text.length) {
        if (text[index] === '\\') {
          index = afterStringEscape(text, index);
          continue;
        }
        if (triple) {
          if (text.slice(index, index + 3) === char.repeat(3)) break;
        } else if (text[index] === char || text[index] === '\n' || text[index] === '\r') {
          break;
        }
        index += 1;
      }
      const end = Math.min(index, text.length);
      blank(start, end);
      index = triple && text.slice(end, end + 3) === char.repeat(3) ? end + 3 : Math.min(end + 1, text.length);
      continue;
    }
    index += 1;
  }

  out.push(text.slice(copied));
  return out.join('');
}

/**
 * Finds calls of module functions that have an argument such as shell=True of
 * their own, not of a call inside them. `functions` maps each module to the
 * names of its functions. The result gives the start of each call in a masked
 * text, with the module and function that it names. `strict` also needs the
 * argument to stand where one can start, which leaves out a parameter default
 * of a lambda. Without it, a bracket left over from a string that the mask
 * cannot read, such as a nested f-string, does not hide the argument.
 */
function pythonCallFinder(functions, argument, strict) {
  const partRe = pythonCallPartRe([...functions.keys()], argument);
  return (masked) => {
    // `subprocess.run(...)` is reported with or without its import, as before.
    const moduleNames = new Map([...functions.keys()].map((module) => [module, module]));
    const functionNames = new Map();
    const candidates = new Map();
    const open = [];
    const argumentSpace = /(?:\s|\\\r?\n)*/y;
    const nextArgument = (offset) => {
      argumentSpace.lastIndex = offset;
      argumentSpace.exec(masked);
      return argumentSpace.lastIndex;
    };
    for (const match of masked.matchAll(partRe)) {
      const { fromModule, fromBracket, fromLine, imports, name, attribute } = match.groups;
      if (fromModule !== undefined) {
        const known = functions.get(fromModule);
        for (const entry of (fromBracket ?? fromLine).replace(/\\\r?\n/g, ' ').split(',')) {
          const imported = PYTHON_IMPORT_NAME_RE.exec(entry.trim());
          if (!imported) continue;
          if (imported[1] === '*') {
            for (const fn of known) functionNames.set(fn, [fromModule, fn]);
          } else if (known.has(imported[1])) {
            functionNames.set(imported[2] ?? imported[1], [fromModule, imported[1]]);
          }
        }
      } else if (imports !== undefined) {
        for (const entry of imports.replace(/\\\r?\n/g, ' ').split(',')) {
          const imported = PYTHON_MODULE_NAME_RE.exec(entry.trim());
          if (!imported) continue;
          const module = imported[1].replace(/\s+/g, '');
          const boundModule = imported[2] === undefined ? module.split('.', 1)[0] : module;
          if (functions.has(boundModule)) moduleNames.set(imported[2] ?? boundModule, boundModule);
        }
      } else if (name !== undefined) {
        open.push({
          index: match.index,
          name,
          attribute,
          argumentStart: nextArgument(match.index + match[0].length),
          lambdaHeaders: 0,
        });
      } else if (match[0].endsWith('(') || (strict && /^[[{]$/.test(match[0]))) {
        open.push(null);
      } else if (match[0] === ')' || (strict && /^[\]}]$/.test(match[0]))) {
        open.pop();
      } else {
        const call = open.at(-1);
        if (!call) continue;
        // Commas in a lambda's parameter list do not start call arguments.
        if (match.groups.lambda !== undefined) {
          call.lambdaHeaders += 1;
        } else if (match[0] === ':' && call.lambdaHeaders > 0) {
          call.lambdaHeaders -= 1;
        } else if (match[0] === ',' && call.lambdaHeaders === 0) {
          call.argumentStart = nextArgument(match.index + 1);
        } else if (match.groups.argument !== undefined && (!strict || match.index === call.argumentStart)) {
          // Resolve the candidate after collecting imports from the whole file.
          candidates.set(call.index, call);
        }
      }
    }
    const calls = [];
    for (const { index, name, attribute } of candidates.values()) {
      if (attribute === undefined) {
        const imported = functionNames.get(name);
        if (imported) calls.push({ index, module: imported[0], fn: imported[1] });
      } else {
        const module = moduleNames.get(name);
        if (functions.get(module)?.has(attribute)) calls.push({ index, module, fn: attribute });
      }
    }
    return calls.sort((left, right) => left.index - right.index);
  };
}

const shellTrueCalls = pythonCallFinder(
  new Map([['subprocess', new Set(['run', 'Popen', 'call', 'check_call', 'check_output'])]]),
  String.raw`shell\s*=\s*True`,
  false,
);

const verifyFalseCalls = pythonCallFinder(
  new Map([
    ['requests', new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'request'])],
    ['httpx', new Set(['get', 'post', 'Client', 'AsyncClient'])],
  ]),
  // Only the whole value False: `verify=False or True` checks certificates.
  String.raw`verify\s*=\s*False\b(?=(?:\s|\\\r?\n)*(?:[,)]|$))`,
  true,
);

// What the names in PyYAML stand for. Every other name, a safe loader too, counts as unknown.
const YAML_NAMES = new Map([
  ...['yaml', 'yaml.loader', 'yaml.cyaml'].map((path) => [path, path]),
  ...['yaml.load', 'yaml.load_all'].map((path) => [path, 'load']),
  ...['yaml.unsafe_load', 'yaml.unsafe_load_all'].map((path) => [path, 'unsafe load']),
  ...[
    'yaml.Loader', 'yaml.CLoader', 'yaml.UnsafeLoader', 'yaml.CUnsafeLoader',
    'yaml.loader.Loader', 'yaml.loader.UnsafeLoader', 'yaml.cyaml.CLoader', 'yaml.cyaml.CUnsafeLoader',
  ].map((path) => [path, 'unsafe loader']),
]);

// Whatever gives a name a value or ends a scope, and calls. The limits on the lengths keep one
// long line from being read again at each of its names.
const PYTHON_NAME_RE = new RegExp([
  String.raw`\n(?<indent>[ \t]*)(?=[\w@])`,
  String.raw`(?<![\w.])(?:${[
    String.raw`from\s+(?<module>[\w.]+)\s+import\s+(?:\((?<bracket>[^()]*)\)|(?<names>[^\n;]*))`,
    String.raw`import\s+(?<modules>[^\n;]*)`,
    String.raw`(?<kind>def|class)\s+(?<defined>\w+)\s*(?:\[[^\n]{0,250}?\])?\s*(?<list>\()?`,
    String.raw`(?<shared>global|nonlocal)\s+(?=(?<sharedNames>[\w, \t]{0,200}))`,
    String.raw`(?:for|lambda)\s+(?=(?<targets>[\w*, \t]{0,200}))`,
    String.raw`as\s+(?<as>\w+)`,
    String.raw`(?<attribute>\w+(?:\s*\.\s*\w+){1,3})(?=\s*(?::[^\n=]{1,80})?=(?!=))`,
    String.raw`(?<walrus>\w+)(?=\s*:=)`,
    String.raw`(?<assigned>\w+(?:\s*,\s*\w+){0,9})(?=\s*(?::[^\n=]{1,80})?=(?!=))`,
    String.raw`(?<call>\w+(?:\s*\.\s*\w+){0,3})\s*\(`,
  ].join('|')})`,
  String.raw`[()[\]{};]`,
].join('|'), 'g');

const PYTHON_CONDITION_END_RE = /\b(?:if|elif|while|and|or|not|in|is)\s+$/;
const YAML_FUNCTION_VALUES = new Set(['load', 'unsafe load']);

function stripPythonOuterParens(expression) {
  let text = expression.trim();
  while (text.startsWith('(')) {
    let depth = 0;
    let close = -1;
    for (let index = 0; index < text.length; index += 1) {
      const char = text[index];
      if ('([{'.includes(char)) depth += 1;
      else if (')]}'.includes(char)) {
        depth -= 1;
        if (depth === 0) {
          close = index;
          break;
        }
      }
    }
    if (close !== text.length - 1) return text;
    text = text.slice(1, -1).trim();
  }
  return text;
}

function splitPythonConditional(expression) {
  let depth = 0;
  let ifAt = -1;
  let elseAt = -1;
  for (let index = 0; index < expression.length; index += 1) {
    const char = expression[index];
    if ('([{'.includes(char)) {
      depth += 1;
      continue;
    }
    if (')]}'.includes(char)) {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0 || !/\s/.test(char)) continue;
    if (ifAt === -1 && expression.startsWith('if', index + 1) && /\s/.test(expression[index + 3] ?? '')) {
      ifAt = index;
      index += 2;
    } else if (ifAt !== -1 && expression.startsWith('else', index + 1) && /\s/.test(expression[index + 5] ?? '')) {
      elseAt = index;
      break;
    }
  }
  if (ifAt === -1 || elseAt === -1) return null;
  return [expression.slice(0, ifAt), expression.slice(elseAt + 5)];
}

function readPythonAssignmentValue(masked, end, walrus = false) {
  const prefix = masked.slice(end, end + 500);
  const startMatch = walrus ? /^\s*:=/.exec(prefix) : /^\s*(?::[^\n=]{1,120})?=(?!=)/.exec(prefix);
  if (startMatch === null) return null;
  const start = end + startMatch[0].length;
  let depth = 0;
  let stop = start;
  for (; stop < Math.min(masked.length, start + 1000); stop += 1) {
    const char = masked[stop];
    if ('([{'.includes(char)) {
      depth += 1;
      continue;
    }
    if (')]}'.includes(char)) {
      if (depth === 0) break;
      depth -= 1;
      continue;
    }
    if (depth === 0 && (char === '\n' || char === ';' || (walrus && (char === ',' || char === ':')))) break;
  }
  return { text: masked.slice(start, stop), start, end: stop };
}

function yamlImportOrSkip(read, original) {
  const expression = original.slice(read.start, read.end).trim();
  return /^(?:pytest\s*\.\s*)?importorskip\s*\(\s*(['"])yaml\1(?:\s*,[^)]*)?\)\s*(?:#.*)?$/s.test(expression) ? 'yaml' : null;
}

/**
 * Reads what the names of a Python file stand for, in masked text, and gives each call to
 * `onCall`. A name has one value in each scope: a name with two different values is unknown, and
 * None or False counts as no value. A call sees what its own scope has set so far and all that the scopes
 * around it set, which only `known`, the result of an earlier reading, can tell.
 */
function readPythonNames(masked, budget, known = [], onCall = () => {}, original = masked) {
  const scopes = [];
  let scope;
  let indent = 0;
  let depth = 0;
  // Assignments of the current statement: its right side still sees the values before it.
  let assignments = [];
  const enter = (kind) => {
    scope = { id: scopes.length, kind, indent, parent: scope, names: new Map(), shared: new Map() };
    scopes.push(scope);
  };
  const bind = (name, value) => {
    const { names } = scope.shared.get(name) ?? scope;
    const before = names.get(name) ?? 'None';
    names.set(name, before === 'None' || before === value ? value : value === 'None' ? before : 'unknown');
  };
  const endStatement = () => {
    for (const [name, value] of assignments) bind(name, value);
    assignments = [];
  };
  const lookup = (name) => {
    for (let at = scope; at !== undefined; at = at.parent) {
      budget.left -= 1;
      // The names of a class are not visible in its methods.
      if (at !== scope && at.kind === 'class') continue;
      const value = (at === scope ? at.names : known[at.id] ?? at.names).get(name);
      if (value !== undefined) return value;
    }
    return 'unknown';
  };
  const exactNames = new Set();
  for (const names of known) {
    for (const name of names.keys()) if (name.includes('.')) exactNames.add(name);
  }
  const lookupExact = (name) => {
    if (!exactNames.has(name)) return undefined;
    for (let at = scope; at !== undefined; at = at.parent) {
      budget.left -= 1;
      if (at !== scope && at.kind === 'class') continue;
      const values = at === scope ? at.names : known[at.id] ?? at.names;
      if (values.has(name)) return values.get(name);
    }
    return undefined;
  };
  const lookupClassMember = (member) => {
    for (let at = scope; at !== undefined; at = at.parent) {
      budget.left -= 1;
      if (at.kind !== 'class') continue;
      const values = at === scope ? at.names : known[at.id] ?? at.names;
      if (values.has(member)) return values.get(member);
    }
    return 'unknown';
  };
  const valueOf = (expression) => {
    const cleaned = stripPythonOuterParens(expression);
    const conditional = splitPythonConditional(cleaned);
    if (conditional !== null) {
      const [left, right] = conditional.map(valueOf);
      if (left === right) return left;
      return left === 'unsafe loader' && right === 'unsafe loader' ? 'unsafe loader' : 'unknown';
    }
    const ownMember = /^(?:self|cls)\s*\.\s*(\w+)$/.exec(cleaned);
    if (ownMember !== null) return lookupClassMember(ownMember[1]);
    const path = /^\s*(\w+(?:\s*\.\s*\w+)*)\s*$/.exec(cleaned)?.[1];
    if (path === undefined) return 'unknown';
    if (path === 'None' || path === 'False') return 'None';
    const exact = lookupExact(path.replace(/\s+/g, ''));
    if (exact !== undefined) return exact;
    const [first, ...members] = path.split(/\s*\.\s*/);
    return members.reduce((value, member) => YAML_NAMES.get(`${value}.${member}`) ?? 'unknown', lookup(first));
  };

  enter('module');
  for (const match of masked.matchAll(PYTHON_NAME_RE)) {
    if (budget.left < 0) break;
    const { module, bracket, names, modules, kind, defined, shared, targets, attribute, walrus, assigned, call } = match.groups;
    const end = match.index + match[0].length;
    if (match.groups.indent !== undefined) {
      // These words never start a line inside brackets, so an open one before them was misread.
      if (depth > 0 && !/^(?:@|(?:async|class|def|import)\b)/.test(masked.slice(end, end + 7))) continue;
      depth = 0;
      endStatement();
      indent = match.groups.indent.length;
      while (scope.parent !== undefined && indent <= scope.indent) scope = scope.parent;
    } else if (module !== undefined || modules !== undefined) {
      for (const entry of (bracket ?? names ?? modules).split(',')) {
        const imported = (module === undefined ? PYTHON_MODULE_NAME_RE : PYTHON_IMPORT_NAME_RE).exec(entry.trim());
        if (!imported) continue;
        const [, original, alias] = imported;
        if (original === '*') {
          if (module === 'yaml') for (const [path, value] of YAML_NAMES) bind(path.slice('yaml.'.length), value);
          continue;
        }
        // `import yaml.loader` gives the name yaml.
        const name = alias ?? (module === undefined ? original.split('.', 1)[0].trim() : original);
        const path = module === undefined ? (alias === undefined ? name : original) : `${module}.${original}`;
        bind(name, YAML_NAMES.get(path) ?? 'unknown');
      }
    } else if (kind !== undefined) {
      bind(defined, 'unknown');
      const parameters = [];
      if (match.groups.list !== undefined) {
        depth += 1;
        if (kind === 'def') {
          const list = readCallArgument(masked, end - 1, (length) => { budget.left -= length; });
          for (const { part } of maskedArguments(list)) {
            const [, name, value] = /^[\s*]*(\w+)[^=]*(?:=([^]*))?$/.exec(part) ?? [];
            if (name !== undefined) parameters.push([name, value === undefined ? 'unknown' : valueOf(value)]);
          }
        }
      }
      enter(kind);
      for (const [name, value] of parameters) bind(name, value);
    } else if (shared !== undefined) {
      const owner = shared === 'global' ? scopes[0] : scope.parent ?? scope;
      for (const name of match.groups.sharedNames.match(/\w+/g) ?? []) scope.shared.set(name, owner);
    } else if (targets !== undefined) {
      for (const name of targets.split(/\bin\b/, 1)[0].match(/\w+/g) ?? []) bind(name, 'unknown');
    } else if (match.groups.as !== undefined) {
      bind(match.groups.as, 'unknown');
    } else if (attribute !== undefined) {
      if (depth > 0) continue;
      const read = readPythonAssignmentValue(masked, end);
      if (read === null) continue;
      const value = valueOf(read.text);
      const name = attribute.replace(/\s+/g, '');
      exactNames.add(name);
      assignments.push([name, YAML_FUNCTION_VALUES.has(value) ? 'unknown' : value]);
    } else if (walrus !== undefined) {
      const read = readPythonAssignmentValue(masked, end, true);
      if (read === null) continue;
      const value = valueOf(read.text);
      bind(walrus, YAML_FUNCTION_VALUES.has(value) ? 'unknown' : value);
    } else if (assigned !== undefined) {
      if (depth > 0) continue;
      // In `if yaml: options = {}` the colon belongs to the condition.
      if (/^\s*:/.test(masked.slice(end, end + 12)) && PYTHON_CONDITION_END_RE.test(masked.slice(Math.max(0, match.index - 12), match.index))) continue;
      const read = readPythonAssignmentValue(masked, end);
      if (read === null) continue;
      let value = valueOf(read.text);
      value = yamlImportOrSkip(read, original) ?? value;
      // A function under another name, as in `load = yaml.load`, is not followed.
      for (const name of assigned.split(',')) assignments.push([name.trim(), YAML_FUNCTION_VALUES.has(value) ? 'unknown' : value]);
    } else if (call !== undefined) {
      depth += 1;
      onCall(match.index, end - 1, valueOf(call), valueOf);
    } else if (match[0] === ';') {
      endStatement();
    } else {
      depth = '([{'.includes(match[0]) ? depth + 1 : Math.max(0, depth - 1);
    }
  }
  endStatement();
  return scopes.map(({ names }) => names);
}

/**
 * Find Python YAML loading calls that do not use a safe loader.
 * Comments, strings and docstrings are masked before analysing arguments.
 */
function pythonInsecureYamlCalls(text, onLimit = () => {}) {
  // A backslash at the end of a line joins it with the next one.
  const masked = maskPythonSource(text).replace(/\\\r?\n/g, (joined) => ' '.repeat(joined.length));
  const findings = [];
  const budget = { left: MAX_ARGUMENT_CHARACTERS };

  const known = readPythonNames(masked, budget, [], () => {}, text);
  readPythonNames(masked, budget, known, (start, openParen, called, valueOf) => {
    // unsafe_load is unsafe regardless of its arguments.
    if (called === 'unsafe load') findings.push(start);
    if (called !== 'load') return;

    let read = -1;
    const args = readCallArgument(masked, openParen, (length) => {
      read = length;
      budget.left -= length;
    });

    const closed =
      read === args.length &&
      masked[openParen + 1 + args.length] === ')';

    if (!closed) {
      findings.push(start);
      return;
    }

    const parts = maskedArguments(args).map(({ part }) => part).filter((part) => part.trim() !== '');
    const loader =
      parts.find((part) => /^\s*Loader\s*=/.test(part)) ??
      (parts[1] !== undefined && !/^\s*(?:\w+\s*=|\*)/.test(parts[1]) ? parts[1] : undefined);

    // Without a loader the call is unsafe, unless *args or **options can hold one.
    // Safe and custom/unknown loaders are intentionally ignored.
    const unsafe = loader === undefined
      ? !parts.some((part) => /^\s*\*/.test(part))
      : valueOf(loader.replace(/^\s*Loader\s*=/, '')) === 'unsafe loader';
    if (unsafe) findings.push(start);
  }, text);

  if (budget.left < 0) onLimit();
  return findings;
}

const pythonInsecureYamlLoad = defineRule({
  id: 'repo/python-insecure-yaml-load',
  title: 'Python YAML loading uses an unsafe loader',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-502',
  docsUrl: DOCS + 'repopython-insecure-yaml-load',
  rationale:
    'yaml.load() without a safe loader and yaml.unsafe_load() can construct arbitrary Python objects from untrusted YAML, potentially resulting in code execution.',
  fix: 'Use yaml.safe_load() or explicitly pass yaml.SafeLoader to yaml.load().',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'yaml', 'load')) return [];
    const findings = [];

    for (const start of pythonInsecureYamlCalls(ctx.text, () => {
      ctx.diagnostic?.(
        'call-scan-work-limit',
        `${ctx.path}: too many YAML calls; later calls were not checked`,
      );
    })) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }

      const { line, column } = positionAt(ctx.text, start);

      findings.push({
        line,
        column,
        message:
          'yaml.load() or yaml.unsafe_load() uses an unsafe YAML loader. Use yaml.safe_load() or explicitly pass yaml.SafeLoader.',
      });
    }

    return findings;
  },
});

const pythonSubprocessShellTrue = defineRule({
  id: 'repo/python-subprocess-shell-true',
  title: 'Python subprocess called with shell=True',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-78',
  docsUrl: DOCS + 'repopython-subprocess-shell-true',
  rationale:
    'Calling subprocess.run, subprocess.Popen, subprocess.call, subprocess.check_call or subprocess.check_output with shell=True invokes a system shell and enables OS command injection when any argument is untrusted.',
  fix: 'Pass the command and arguments as a list with shell=False (the default) instead of shell=True.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'subprocess', 'shell', 'True')) return [];
    const findings = [];
    for (const { index } of shellTrueCalls(maskPythonSource(ctx.text))) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, index);
      findings.push({
        line,
        column,
        message:
          'subprocess call passes shell=True, which invokes a system shell and risks command injection. Pass an argument list without shell=True.',
      });
    }
    return findings;
  },
});

// Import statements, function definitions and calls, read from masked text. A
// definition is consumed so that its name is never read as a call. The gaps of a
// definition and a call also take a backslash at the line end, which continues the
// line in Python.
const PYTHON_IMPORT_OR_CALL_RE =
  /(?<![\w.])(?:from\s+(?<module>[\w.]+)\s+import\s+(?:\((?<bracket>[^()]*)\)|(?<names>(?:[^\n;\\]|\\(?:\r?\n|.))*))|import\s+(?<modules>(?:[^\n;\\]|\\(?:\r?\n|.))*)|def(?:\s|\\\r?\n)+\w+|(?<name>[A-Za-z_]\w*)(?:\s|\\\r?\n)*(?:\.(?:\s|\\\r?\n)*(?<attribute>[A-Za-z_]\w*)(?:\s|\\\r?\n)*)?\()/g;

/** Where tempfile.mktemp is called, through the module or an imported name. */
function mktempCalls(masked) {
  // `tempfile.mktemp(...)` is reported with or without its import.
  const moduleNames = new Set(['tempfile']);
  const functionNames = new Set();
  const calls = [];
  for (const match of masked.matchAll(PYTHON_IMPORT_OR_CALL_RE)) {
    const { module, bracket, names, modules, name, attribute } = match.groups;
    if (name !== undefined) {
      if (attribute === undefined || attribute === 'mktemp') {
        calls.push({ index: match.index, name, attribute });
      }
      continue;
    }
    if (module !== undefined && module !== 'tempfile') continue;
    const entries = (bracket ?? names ?? modules ?? '').replace(/\\\r?\n/g, ' ').split(',');
    for (const entry of entries) {
      const imported = PYTHON_IMPORT_NAME_RE.exec(entry.trim());
      if (!imported) continue;
      const [, original, alias] = imported;
      if (module === undefined) {
        if (original === 'tempfile') moduleNames.add(alias ?? original);
      } else if (original === '*') {
        functionNames.add('mktemp');
      } else if (original === 'mktemp') {
        functionNames.add(alias ?? original);
      }
    }
  }
  return calls
    .filter(({ name, attribute }) =>
      attribute === undefined ? functionNames.has(name) : moduleNames.has(name)
    )
    .map(({ index }) => index);
}

const pythonTempfileMktemp = defineRule({
  id: 'repo/python-tempfile-mktemp',
  title: 'Python tempfile.mktemp race condition',
  category: 'repo',
  severity: 'warning',
  cwe: 'CWE-377',
  docsUrl: DOCS + 'repopython-tempfile-mktemp',
  rationale:
    'tempfile.mktemp returns a file name without creating the file. Before the program opens that name, another local user can create a file or a symbolic link there and redirect the write or read what is written.',
  fix: 'Use tempfile.NamedTemporaryFile or tempfile.mkstemp, which create the file when they choose its name.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'mktemp')) return [];
    const findings = [];
    for (const start of mktempCalls(maskPythonSource(ctx.text))) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, start);
      findings.push({
        line,
        column,
        message:
          'tempfile.mktemp returns a name without creating the file, so another user can claim it first. Use tempfile.NamedTemporaryFile or tempfile.mkstemp.',
      });
    }
    return findings;
  },
});

// Imports, function definitions, calls, every other bracket and debug=True,
// read from masked text. A definition is consumed so that its name is never
// read as a call.
const FLASK_PART_RE =
  /(?<![\w.])(?:from\b\s*(?<module>[\w.]+)\s+import\s+(?:\((?<bracket>[^()]*)\)|(?<names>(?:[^\n;\\]|\\(?:\r?\n|.))*))|import\s+(?<modules>(?:[^\n;\\]|\\(?:\r?\n|.))*)|def\s+\w+|(?<callee>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*){0,9})\s*\()|(?<chainedRun>\.\s*run\s*\()|[()]|(?<![\w.])(?<debug>debug\s*=\s*True)\b/g;
const PYTHON_TARGET_RE = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/;

/** The names that `app = `, `app: Flask = ` or `(app := ` in front of `index` assign to. */
function assignedNames(masked, index) {
  const before = masked.slice(Math.max(0, index - 200), index);
  const start = Math.max(...['\n', ';', '('].map((char) => before.lastIndexOf(char)));
  const parts = before.slice(start + 1).split('=');
  if (parts.length < 2 || parts.pop().trim() !== '') return [];
  // f(app=Flask(...)) names a parameter.
  if (before[start] === '(' && !parts[0].trimEnd().endsWith(':')) return [];
  const names = parts.map((part) => part.replace(/:.*$/, '').trim());
  return names.every((name) => PYTHON_TARGET_RE.test(name)) ? names : [];
}

/** Where run is called with debug=True on a Flask(...) object or a name assigned from one. */
function flaskDebugCalls(masked) {
  const moduleNames = new Set();
  const classNames = new Set();
  const created = [];
  const runs = new Set();
  const open = [];
  let closed = null;
  let closedEnd = 0;
  for (const match of masked.matchAll(FLASK_PART_RE)) {
    const { module, bracket, names, modules, callee, chainedRun, debug } = match.groups;
    if (module !== undefined || modules !== undefined) {
      if (module !== undefined && module !== 'flask') continue;
      for (const entry of (bracket ?? names ?? modules).replace(/\\\r?\n/g, ' ').split(',')) {
        const imported = PYTHON_IMPORT_NAME_RE.exec(entry.trim());
        if (!imported) continue;
        const [, original, alias] = imported;
        if (module === undefined) {
          if (original === 'flask') moduleNames.add(alias ?? original);
        } else if (original === 'Flask' || original === '*') {
          classNames.add(alias ?? 'Flask');
        }
      }
    } else if (callee !== undefined) {
      const path = callee.replace(/\s+/g, '');
      const call = { index: match.index, path };
      if (path.endsWith('.run')) call.receiver = path.slice(0, -'.run'.length);
      else created.push(call);
      open.push(call);
    } else if (chainedRun !== undefined) {
      const isChained = closed !== null && masked.slice(closedEnd, match.index).trim() === '';
      open.push(isChained ? { index: closed.index, chainedTo: closed } : null);
      closed = null; // the text behind it is read once
    } else if (match[0] === '(') {
      open.push(null);
    } else if (match[0] === ')') {
      closed = open.pop() ?? null;
      closedEnd = match.index + 1;
    } else if (debug !== undefined) {
      const call = open.at(-1);
      if (call) runs.add(call);
    }
  }

  // The imports of the whole file are known only now.
  const isFlask = ({ path = '' }) => {
    const dot = path.lastIndexOf('.');
    return dot === -1 ? classNames.has(path) : path.slice(dot) === '.Flask' && moduleNames.has(path.slice(0, dot));
  };
  const appNames = new Set(created.filter(isFlask).flatMap(({ index }) => assignedNames(masked, index)));
  return [...runs]
    .filter(({ receiver, chainedTo }) => (chainedTo ? isFlask(chainedTo) : appNames.has(receiver)))
    .map(({ index }) => index)
    .sort((left, right) => left - right);
}

const pythonFlaskDebugTrue = defineRule({
  id: 'repo/python-flask-debug-true',
  title: 'Flask app started with debug=True',
  category: 'repo',
  severity: 'warning',
  cwe: 'CWE-489',
  docsUrl: DOCS + 'repopython-flask-debug-true',
  rationale:
    'With debug=True, Flask starts the Werkzeug debugger. Its console runs Python code from the browser, protected only by a PIN, so anyone who reaches an exposed server may be able to run code on it.',
  fix: 'Remove debug=True. Use flask run --debug on your own machine, and a production server such as gunicorn for deployments.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'flask', 'debug', 'True')) return [];
    const findings = [];
    for (const start of flaskDebugCalls(maskPythonSource(ctx.text))) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, start);
      findings.push({
        line,
        column,
        message:
          'This Flask app runs with debug=True, which starts a debugger that can run code from the browser. Remove it and use flask run --debug on your own machine.',
      });
    }
    return findings;
  },
});

const HASHLIB_FUNCTIONS = new Set(['md5', 'sha1', 'new']);
const WEAK_HASH_NAME_RE = /^(md5|sha-?1)$/i;

/** The text of a call argument list at its own level, nested brackets blanked. */
function topLevelArguments(args) {
  let depth = 0;
  let out = '';
  for (const char of args) {
    if (char === '(' || char === '[' || char === '{') {
      depth += 1;
      out += ' ';
    } else if (char === ')' || char === ']' || char === '}') {
      depth = Math.max(0, depth - 1);
      out += ' ';
    } else {
      out += depth === 0 ? char : ' ';
    }
  }
  return out;
}

/** Offset and text of each argument of a masked call. */
function maskedArguments(args) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let index = 0; index < args.length; index += 1) {
    const char = args[index];
    if (char === '(' || char === '[' || char === '{') depth += 1;
    else if (char === ')' || char === ']' || char === '}') depth = Math.max(0, depth - 1);
    else if (char === ',' && depth === 0) {
      parts.push({ offset: start, part: args.slice(start, index) });
      start = index + 1;
    }
  }
  parts.push({ offset: start, part: args.slice(start) });
  return parts;
}

// An argument that is one string, in masked text, where its contents are blank.
const MASKED_STRING_ARGUMENT_RE = /^(\s*(?<keyword>name\s*=\s*)?[rRfFuU]?('''|"""|'|"))(?<blank>\s*)\3\s*$/;

/**
 * Where hashlib.md5, hashlib.sha1 or hashlib.new with a weak name is called,
 * through the module or an imported name, without usedforsecurity=False.
 * Calls are read from the masked text, so comments and strings do not fire;
 * the name given to hashlib.new is read back from the original text at the
 * same offsets, because the mask blanks string contents.
 */
function weakHashCalls(masked, text, onLimit) {
  // `hashlib.md5(...)` is reported with or without its import.
  const moduleNames = new Set(['hashlib']);
  const functionNames = new Map();
  const calls = [];
  for (const match of masked.matchAll(PYTHON_IMPORT_OR_CALL_RE)) {
    const { module, bracket, names, modules, name, attribute } = match.groups;
    if (name !== undefined) {
      if (attribute === undefined || HASHLIB_FUNCTIONS.has(attribute)) {
        calls.push({ index: match.index, name, attribute, openParen: match.index + match[0].length - 1 });
      }
      continue;
    }
    if (module !== undefined && module !== 'hashlib') continue;
    const entries = (bracket ?? names ?? modules ?? '').replace(/\\\r?\n/g, ' ').split(',');
    for (const entry of entries) {
      const imported = PYTHON_IMPORT_NAME_RE.exec(entry.trim());
      if (!imported) continue;
      const [, original, alias] = imported;
      if (module === undefined) {
        if (original === 'hashlib') moduleNames.add(alias ?? original);
      } else if (original === '*') {
        for (const fn of HASHLIB_FUNCTIONS) functionNames.set(fn, fn);
      } else if (HASHLIB_FUNCTIONS.has(original)) {
        functionNames.set(alias ?? original, original);
      }
    }
  }

  const findings = [];
  let scanned = 0;
  for (const call of calls) {
    const original = call.attribute === undefined ? functionNames.get(call.name) : call.attribute;
    const known = call.attribute === undefined ? original !== undefined : moduleNames.has(call.name);
    if (!known) continue;
    if (scanned > MAX_ARGUMENT_CHARACTERS) {
      onLimit();
      break;
    }
    const args = readCallArgument(masked, call.openParen, (length) => {
      scanned += length;
    });
    if (/(?<![\w.])usedforsecurity\s*=\s*False\b/.test(topLevelArguments(args))) continue;
    if (original !== 'new') {
      findings.push({ index: call.index, algorithm: original, viaNew: false });
      continue;
    }
    let weak = null;
    for (const [position, { offset, part }] of maskedArguments(args).entries()) {
      const string = MASKED_STRING_ARGUMENT_RE.exec(part);
      if (!string || (position > 0 && string.groups.keyword === undefined)) continue;
      const from = call.openParen + 1 + offset + string[1].length;
      const algorithm = text.slice(from, from + string.groups.blank.length);
      weak = WEAK_HASH_NAME_RE.exec(algorithm);
      break;
    }
    if (weak) findings.push({ index: call.index, algorithm: weak[1].toLowerCase(), viaNew: true });
  }
  return findings;
}

const pythonHashlibWeakHash = defineRule({
  id: 'repo/python-hashlib-weak-hash',
  title: 'Python hashlib called with a weak hash algorithm',
  category: 'repo',
  severity: 'warning',
  cwe: 'CWE-328',
  docsUrl: DOCS + 'repopython-hashlib-weak-hash',
  rationale:
    'MD5 and SHA-1 are cryptographically broken. Practical collision attacks exist for both, so neither is safe for signatures, integrity checks or password hashing.',
  fix: 'Use hashlib.sha256 or a stronger algorithm, and a password hash such as hashlib.scrypt for passwords. If MD5 or SHA-1 is only a checksum with no security purpose, pass usedforsecurity=False to say so.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'hashlib')) return [];
    const masked = maskPythonSource(ctx.text);
    const calls = weakHashCalls(masked, ctx.text, () => {
      ctx.diagnostic?.('call-scan-work-limit', `${ctx.path}: too many nested hashlib calls; later calls were not checked`);
    });
    const findings = [];
    for (const call of calls) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, call.index);
      const called = call.viaNew ? `hashlib.new("${call.algorithm}")` : `hashlib.${call.algorithm}`;
      findings.push({
        line,
        column,
        message: `${called} uses a weak hash algorithm. Use hashlib.sha256 or stronger, or pass usedforsecurity=False if this is only a checksum.`,
      });
    }
    return findings;
  },
});

// Import-gated calls of the named functions, using the same masked import/call tokens as other
// Python rules.
function importedCalls(masked, moduleName, functions) {
  const moduleNames = new Set();
  const functionNames = new Set();
  const calls = [];
  for (const match of masked.matchAll(PYTHON_IMPORT_OR_CALL_RE)) {
    const { module, bracket, names, modules, name, attribute } = match.groups;
    if (name !== undefined) {
      if (attribute === undefined || functions.includes(attribute)) {
        calls.push({ index: match.index, name, attribute });
      }
      continue;
    }
    if (module !== undefined && module !== moduleName) continue;
    const entries = (bracket ?? names ?? modules ?? '').replace(/\\\r?\n/g, ' ').split(',');
    for (const entry of entries) {
      const imported = (module === undefined ? PYTHON_MODULE_NAME_RE : PYTHON_IMPORT_NAME_RE).exec(entry.trim());
      if (!imported) continue;
      const [, original, alias] = imported;
      if (module === undefined) {
        if (original === moduleName) moduleNames.add(alias ?? original);
        else if (alias === undefined && original.split('.', 1)[0].trim() === moduleName) {
          moduleNames.add(moduleName);
        }
      } else {
        moduleNames.add(moduleName);
        if (original === '*') {
          for (const name of functions) functionNames.add(name);
        } else if (functions.includes(original)) {
          functionNames.add(alias ?? original);
        }
      }
    }
  }
  return calls
    .filter(({ name, attribute }) =>
      attribute === undefined ? functionNames.has(name) : moduleNames.has(name)
    )
    .map(({ index }) => index);
}

const MASKED_PYTHON_STRING_RE = /([rRuUbBfF]{0,2})("""|'''|"|')\s*\2/g;

/** Whether an argument holds nothing but string literals, so that no other value can reach it. */
function isFixedPythonString(masked, original) {
  let strings = 0;
  let fields = false;
  const rest = masked.replace(MASKED_PYTHON_STRING_RE, (literal, prefix, _quote, offset) => {
    strings += 1;
    // Only the original text shows whether an f-string has a field. Doubled
    // braces are one escaped brace, not a field, as in f"{{}}".
    if (/f/i.test(prefix) && original.slice(offset, offset + literal.length).replace(/\{\{|\}\}/g, '').includes('{')) fields = true;
    return '';
  });
  return strings > 0 && !fields && /^[\s\\+(),]*$/.test(rest);
}

const pythonMarshalLoads = defineRule({
  id: 'repo/python-marshal-loads',
  title: 'Python marshal deserialization',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-502',
  docsUrl: DOCS + 'repopython-marshal-loads',
  rationale:
    'marshal.load and marshal.loads are unsafe for untrusted or maliciously crafted data and can crash the interpreter.',
  fix: 'Use a data-only format such as JSON for untrusted input; only deserialize marshal data from trusted sources.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'marshal')) return [];
    const findings = [];
    for (const start of importedCalls(maskPythonSource(ctx.text), 'marshal', ['load', 'loads'])) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, start);
      findings.push({
        line,
        column,
        message: 'marshal.load or marshal.loads deserializes data unsafely when input is untrusted. Use a data-only format such as JSON for untrusted input.',
      });
    }
    return findings;
  },
});

const pythonOsSystem = defineRule({
  id: 'repo/python-os-system',
  title: 'Python os.system shell execution',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-78',
  docsUrl: DOCS + 'repopython-os-system',
  rationale:
    'os.system executes a command string through a system shell, risking command injection when the string includes untrusted input.',
  fix: 'Use subprocess.run with a list of arguments and shell=False (the default).',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'os')) return [];
    const findings = [];
    const masked = maskPythonSource(ctx.text);
    for (const start of importedCalls(masked, 'os', ['system'])) {
      const openParen = masked.indexOf('(', start);
      if (openParen !== -1) {
        let read = -1;
        const argument = readCallArgument(masked, openParen, (length) => {
          read = length;
        });
        const original = ctx.text.slice(openParen + 1, openParen + 1 + argument.length);
        // The exception counts only when the call was closed. An unclosed call
        // reads to the end of the file, which can look like fixed text, and past
        // 500 characters the reading stops early, so the length read says
        // whether the closing parenthesis was really found.
        if (read === argument.length && masked[openParen + 1 + argument.length] === ')' && isFixedPythonString(argument, original)) continue;
      }
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, start);
      findings.push({
        line,
        column,
        message: 'os.system invokes a system shell and risks command injection. Use subprocess.run with an argument list instead.',
      });
    }
    return findings;
  },
});

const pythonShelveOpen = defineRule({
  id: 'repo/python-shelve-open',
  title: 'Python shelve deserialization',
  category: 'repo',
  severity: 'warning',
  cwe: 'CWE-502',
  docsUrl: DOCS + 'repopython-shelve-open',
  rationale:
    'shelve stores its values with pickle. Reading a value from a database file that someone else prepared can run arbitrary code.',
  fix: 'Use sqlite3 or a JSON file for data that can come from outside; only open shelve files that the program wrote itself.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'shelve')) return [];
    const findings = [];
    for (const start of importedCalls(maskPythonSource(ctx.text), 'shelve', ['open'])) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, start);
      findings.push({
        line,
        column,
        message: 'shelve.open reads values with pickle, so an untrusted database file can run code. Use sqlite3 or JSON for untrusted data.',
      });
    }
    return findings;
  },
});

// The standard library calls that read XML. True: the first argument is the XML text itself.
const XML_READERS = new Map([
  ...['xml.etree.ElementTree', 'xml.etree.cElementTree'].flatMap((module) => [
    [`${module}.parse`, false],
    [`${module}.iterparse`, false],
    [`${module}.fromstring`, true],
    [`${module}.fromstringlist`, false],
    [`${module}.XML`, true],
    [`${module}.XMLID`, true],
  ]),
  ['xml.dom.minidom.parse', false],
  ['xml.dom.minidom.parseString', true],
  ['xml.dom.pulldom.parse', false],
  ['xml.dom.pulldom.parseString', true],
  ['xml.sax.parse', false],
  ['xml.sax.parseString', true],
  ['xml.sax.make_parser', false],
  ['xml.parsers.expat.ParserCreate', false],
]);
const PYTHON_IMPORT_OR_DOTTED_CALL_RE =
  /(?<![\w.])(?:from\s+(?<module>[\w.]+)\s+import\s+(?:\((?<bracket>[^()]*)\)|(?<names>(?:[^\n;\\]|\\(?:\r?\n|.))*))|import\s+(?<modules>(?:[^\n;\\]|\\(?:\r?\n|.))*)|(?:def|class)\s+\w+|(?<call>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*){0,6})\s*\()/g;
// One whole string without placeholders as the first argument, read from masked source.
const PYTHON_FIXED_ARGUMENT_RE =
  /\s*(?:[rR][bB]?|[bB][rR]?|[uU])?(?:"{3}[^"]*"{3}|'{3}[^']*'{3}|"[^"\n]*"|'[^'\n]*')\s*[,)]/y;

/** The calls of standard library XML readers: where each one starts and its full name. */
function xmlReaderCalls(masked) {
  // What a name of this file stands for, such as ET for xml.etree.ElementTree.
  const imported = new Map();
  const calls = [];
  const bind = (name, target) => {
    // `defusedxml` with the standard library as the fallback is a safe choice.
    if (!imported.get(name)?.startsWith('defusedxml.')) imported.set(name, target);
  };

  for (const match of masked.matchAll(PYTHON_IMPORT_OR_DOTTED_CALL_RE)) {
    const { module, bracket, names, modules, call } = match.groups;
    if (call !== undefined) {
      calls.push({ index: match.index, call: call.replace(/\s+/g, ''), end: match.index + match[0].length });
      continue;
    }
    const entries = (bracket ?? names ?? modules ?? '').replace(/\\\r?\n/g, ' ').split(',');
    for (const entry of entries) {
      if (module === undefined) {
        const found = PYTHON_MODULE_NAME_RE.exec(entry.trim());
        if (!found) continue;
        const target = found[1].replace(/\s+/g, '');
        // `import a.b` makes the name a, and calls are written with the full path.
        const first = target.split('.', 1)[0];
        bind(found[2] ?? first, found[2] === undefined ? first : target);
        continue;
      }
      const found = PYTHON_IMPORT_NAME_RE.exec(entry.trim());
      if (!found) continue;
      if (found[1] !== '*') {
        bind(found[2] ?? found[1], `${module}.${found[1]}`);
        continue;
      }
      for (const reader of XML_READERS.keys()) {
        const dot = reader.lastIndexOf('.');
        if (reader.slice(0, dot) === module) bind(reader.slice(dot + 1), reader);
      }
    }
  }

  const found = [];
  for (const { index, call, end } of calls) {
    const first = call.split('.', 1)[0];
    if (!imported.has(first)) continue;
    const reader = imported.get(first) + call.slice(first.length);
    if (!XML_READERS.has(reader)) continue;
    PYTHON_FIXED_ARGUMENT_RE.lastIndex = end;
    if (XML_READERS.get(reader) && PYTHON_FIXED_ARGUMENT_RE.test(masked)) continue;
    found.push({ index, reader });
  }
  return found;
}

const pythonXmlEtreeUnsafe = defineRule({
  id: 'repo/python-xml-etree-unsafe',
  title: 'Python standard library XML parser',
  category: 'repo',
  severity: 'warning',
  cwe: 'CWE-776',
  docsUrl: DOCS + 'repopython-xml-etree-unsafe',
  rationale:
    'The XML parsers of the Python standard library expand entities. With an older version of the expat library, a small XML file from someone else can grow until it uses up memory or processor time.',
  fix: 'Read XML that can come from outside with defusedxml, which has the same functions, such as defusedxml.ElementTree.parse.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'xml')) return [];
    const masked = maskPythonSource(ctx.text);
    // This call makes the standard library parsers safe for the whole program.
    if (/\bdefuse_stdlib\s*\(/.test(masked)) return [];
    const findings = [];
    for (const { index, reader } of xmlReaderCalls(masked)) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, index);
      findings.push({
        line,
        column,
        message: `${reader} expands entities, so XML from outside can use up memory or processor time. Use defusedxml for untrusted XML.`,
      });
    }
    return findings;
  },
});

// Default HTTPS context assignments whose value is the unverified context helper.
const SSL_UNVERIFIED_ASSIGN_RE =
  /(?<![\w.])(?<module>[A-Za-z_]\w*)\s*\.\s*_create_default_https_context\s*=(?!=)\s*(?:\(\s*)?(?:(?<rhsModule>[A-Za-z_]\w*)\s*\.\s*)?(?<function>[A-Za-z_]\w*)\b(?!\s*\()/g;
// The helper kept under another name, as in `unverified = ssl._create_unverified_context`.
const SSL_UNVERIFIED_NAME_RE =
  /(?<![\w.])(?<name>[A-Za-z_]\w*)\s*=(?!=)\s*(?:\(\s*)?(?<module>[A-Za-z_]\w*)\s*\.\s*_create_unverified_context\b(?!\s*\()/g;

/**
 * Where ssl._create_unverified_context is called, or where the unverified
 * context helper is assigned to ssl._create_default_https_context, through the
 * module or an imported name, read from masked text.
 */
function sslUnverifiedContexts(source) {
  // A backslash at the end of a line joins it with the next one.
  const masked = source.replace(/\\\r?\n/g, (joined) => ' '.repeat(joined.length));
  const moduleNames = new Set();
  const functionNames = new Set();
  const calls = [];
  for (const match of masked.matchAll(PYTHON_IMPORT_OR_CALL_RE)) {
    const { module, bracket, names, modules, name, attribute } = match.groups;
    if (name !== undefined) {
      if (attribute === undefined || attribute === '_create_unverified_context') {
        calls.push({ index: match.index, name, attribute });
      }
      continue;
    }
    if (module !== undefined && module !== 'ssl') continue;
    const entries = (bracket ?? names ?? modules ?? '').replace(/\\\r?\n/g, ' ').split(',');
    for (const entry of entries) {
      const imported = PYTHON_IMPORT_NAME_RE.exec(entry.trim());
      if (!imported) continue;
      const [, original, alias] = imported;
      if (module === undefined) {
        if (original === 'ssl') moduleNames.add(alias ?? original);
      } else {
        moduleNames.add('ssl');
        if (original === '_create_unverified_context') functionNames.add(alias ?? original);
      }
    }
  }

  for (const match of masked.matchAll(SSL_UNVERIFIED_NAME_RE)) {
    if (moduleNames.has(match.groups.module)) functionNames.add(match.groups.name);
  }

  const hits = new Set();
  for (const { index, name, attribute } of calls) {
    if (attribute === undefined ? functionNames.has(name) : moduleNames.has(name)) {
      hits.add(index);
    }
  }
  for (const match of masked.matchAll(SSL_UNVERIFIED_ASSIGN_RE)) {
    const { module, rhsModule, function: rhs } = match.groups;
    if (!moduleNames.has(module)) continue;
    const usesFunction =
      rhsModule === undefined
        ? functionNames.has(rhs)
        : moduleNames.has(rhsModule) && rhs === '_create_unverified_context';
    if (usesFunction) hits.add(match.index);
  }
  return [...hits].sort((left, right) => left - right);
}

const pythonSslUnverifiedContext = defineRule({
  id: 'repo/python-ssl-unverified-context',
  title: 'Python SSL context disables certificate verification',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-295',
  docsUrl: DOCS + 'repopython-ssl-unverified-context',
  rationale:
    'ssl._create_unverified_context and assigning it to ssl._create_default_https_context disable TLS certificate validation, allowing man-in-the-middle attackers to intercept or alter traffic with a forged or expired certificate.',
  fix: 'Use ssl.create_default_context() and configure trusted CA certificates instead of disabling verification.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, '_create_unverified_context')) return [];
    const findings = [];
    for (const start of sslUnverifiedContexts(maskPythonSource(ctx.text))) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, start);
      findings.push({
        line,
        column,
        message:
          'ssl._create_unverified_context disables TLS certificate verification. Use ssl.create_default_context() and configure trusted CA certificates instead.',
      });
    }
    return findings;
  },
});

const pythonVerifyFalse = defineRule({
  id: 'repo/python-verify-false',
  title: 'Python HTTP client called with verify=False',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-295',
  docsUrl: DOCS + 'repopython-verify-false',
  rationale:
    'With verify=False, requests and httpx accept any TLS certificate. Anyone between the client and the server can read and change the traffic, including tokens and passwords.',
  fix: 'Remove verify=False. For a private certificate authority, pass its bundle: a path in verify with requests, an ssl.SSLContext with httpx.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'verify', 'False')) return [];
    const findings = [];
    for (const { index, module, fn } of verifyFalseCalls(maskPythonSource(ctx.text))) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, index);
      findings.push({
        line,
        column,
        message: `${module}.${fn} is called with verify=False, which turns off the check of TLS certificates. Remove it, or pass the certificate authority to trust.`,
      });
    }
    return findings;
  },
});

const JWT_VERIFY_FALSE_ARG_RE =
  /^(?:\s|\\\r?\n)*verify(?:\s|\\\r?\n)*=(?:\s|\\\r?\n)*False(?:\s|\\\r?\n)*$/;
const JWT_OPTIONS_ASSIGN_RE = /^(?:\s|\\\r?\n)*options(?:\s|\\\r?\n)*=(?:\s|\\\r?\n)*\{/;
const JWT_MASKED_DICT_ENTRY_FALSE_RE =
  /^(?:\s|\\\r?\n)*(?:[rRuU])?(?<quote>'''|"""|'|")(?<blank>\s*)\k<quote>(?:\s|\\\r?\n)*:(?:\s|\\\r?\n)*False(?:\s|\\\r?\n)*$/;

/** Whether a masked top-level options={...} argument sets "verify_signature": False. */
function optionsDisablesJwtSignature(maskedArg, text, argStartInFile) {
  const assign = JWT_OPTIONS_ASSIGN_RE.exec(maskedArg);
  if (!assign) return false;
  const openBrace = assign[0].length - 1;
  let depth = 0;
  let closeBrace = -1;
  for (let index = openBrace; index < maskedArg.length; index += 1) {
    const char = maskedArg[index];
    if (char === '{' || char === '(' || char === '[') depth += 1;
    else if (char === '}' || char === ')' || char === ']') {
      depth -= 1;
      if (depth === 0) {
        if (char !== '}') return false;
        closeBrace = index;
        break;
      }
    }
  }
  if (closeBrace === -1) return false;
  if (!/^(?:\s|\\\r?\n)*$/.test(maskedArg.slice(closeBrace + 1))) return false;

  const dictBody = maskedArg.slice(openBrace + 1, closeBrace);
  const dictBodyStart = argStartInFile + openBrace + 1;
  for (const { offset, part } of maskedArguments(dictBody)) {
    const entry = JWT_MASKED_DICT_ENTRY_FALSE_RE.exec(part);
    if (!entry) continue;
    const { quote, blank } = entry.groups;
    const quotePos = part.indexOf(quote);
    const keyStart = dictBodyStart + offset + quotePos + quote.length;
    if (text.slice(keyStart, keyStart + blank.length) === 'verify_signature') return true;
  }
  return false;
}

/**
 * Where imported jwt.decode is called with verify=False or
 * options={"verify_signature": False}. Calls and argument boundaries are read
 * from masked source so comments, strings and nested calls stay quiet; the
 * dictionary key name inside options={...} is read back from original text.
 */
function jwtDecodeVerifyFalseCalls(masked, text, onLimit) {
  const hits = [];
  let scanned = 0;
  for (const start of importedCalls(masked, 'jwt', ['decode'])) {
    if (scanned > MAX_ARGUMENT_CHARACTERS) {
      onLimit();
      break;
    }
    const openParen = masked.indexOf('(', start);
    if (openParen === -1) continue;
    const maskedArgs = readCallArgument(masked, openParen, (length) => {
      scanned += length;
    });
    const argsStart = openParen + 1;
    let problem = null;
    for (const { offset, part } of maskedArguments(maskedArgs)) {
      if (optionsDisablesJwtSignature(part, text, argsStart + offset)) {
        problem =
          'options={"verify_signature": False}, which skips the signature check, so anyone can forge the claims';
        break;
      }
      if (JWT_VERIFY_FALSE_ARG_RE.test(part)) {
        problem = 'verify=False, which skips the signature check in PyJWT 1.x and is ignored by PyJWT 2';
      }
    }
    if (problem) hits.push({ index: start, problem });
  }
  return hits;
}

const pythonJwtDecodeVerifyFalse = defineRule({
  id: 'repo/python-jwt-decode-verify-false',
  title: 'Python PyJWT decode told to skip the signature check',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-347',
  docsUrl: DOCS + 'repopython-jwt-decode-verify-false',
  rationale:
    'With options={"verify_signature": False}, and in PyJWT 1.x also with verify=False, jwt.decode does not check the signature, so an attacker can forge any claim. PyJWT 2 ignores verify=False.',
  fix: 'Remove verify=False and verify_signature: False from jwt.decode, and pass the verification key with an explicit algorithms list such as algorithms=["HS256"].',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'jwt', 'False')) return [];
    const masked = maskPythonSource(ctx.text);
    const calls = jwtDecodeVerifyFalseCalls(masked, ctx.text, () => {
      ctx.diagnostic?.(
        'call-scan-work-limit',
        `${ctx.path}: too many nested jwt.decode calls; later calls were not checked`,
      );
    });
    const findings = [];
    for (const { index, problem } of calls) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, index);
      findings.push({
        line,
        column,
        message: `jwt.decode is called with ${problem}. Pass a verification key and an explicit algorithms list instead.`,
      });
    }
    return findings;
  },
});

const jinjaAutoescapeFalseCalls = pythonCallFinder(
  new Map([['jinja2', new Set(['Environment'])]]),
  String.raw`autoescape\s*=\s*False\b(?=(?:\s|\\\r?\n)*(?:[,)]|$))`,
  true,
);

const pythonJinjaAutoescapeFalse = defineRule({
  id: 'repo/python-jinja-autoescape-false',
  title: 'Jinja2 Environment created with autoescape disabled',
  category: 'repo',
  severity: 'warning',
  cwe: 'CWE-79',
  docsUrl: DOCS + 'repopython-jinja-autoescape-false',
  rationale:
    'A Jinja2 Environment with autoescape=False renders template variables without HTML escaping. In a web page, a value that a user controls can then run as a script. Templates for other text, such as code or mail without HTML, do not need it.',
  fix: 'Pass autoescape=select_autoescape(["html", "xml"]) to the Environment, or set autoescape=True for HTML templates.',
  appliesTo: ['**/*.py'],
  check(ctx) {
    if (!hasWords(ctx.text, 'jinja2', 'autoescape', 'False')) return [];
    const findings = [];
    for (const { index } of jinjaAutoescapeFalseCalls(maskPythonSource(ctx.text))) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, index);
      findings.push({
        line,
        column,
        message:
          'Jinja2 Environment is created with autoescape=False, so template variables are not HTML escaped. Use autoescape=select_autoescape(...) for HTML templates.',
      });
    }
    return findings;
  },
});

export const repoRules = Object.freeze([
  hardcodedToken,
  dangerousEval,
  dangerousHtmlSink,
  childProcessInjection,
  missingSecurityPolicy,
  committedDotenv,
  tlsRejectUnauthorizedFalse,
  pythonInsecureYamlLoad,
  pythonSubprocessShellTrue,
  pythonTempfileMktemp,
  pythonMarshalLoads,
  pythonOsSystem,
  pythonShelveOpen,
  pythonXmlEtreeUnsafe,
  pythonSslUnverifiedContext,
  pythonFlaskDebugTrue,
  pythonHashlibWeakHash,
  pythonVerifyFalse,
  pythonJwtDecodeVerifyFalse,
  pythonJinjaAutoescapeFalse,
]);
