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
  placeholderContext,
  positionAt,
  reportFindingLimit,
  tryParseJson,
} from './helpers.mjs';
import { collectMcpCredentials } from './mcp-credentials.mjs';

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
  // "a++ / 2" and "a-- / 2" are divisions.
  if ((text[previous] === '+' || text[previous] === '-') && text[previous - 1] === text[previous]) return false;
  return lineStart || REGEX_BEFORE.has(text[previous]) || REGEX_KEYWORD.test(text.slice(Math.max(0, previous - 11), previous + 1));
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
    lineEnd = text.indexOf('\n', start);
    if (lineEnd === -1) lineEnd = text.length;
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
        let end = text.indexOf('\n', index);
        if (end === -1) end = text.length;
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
    } else if (char === '"' || char === "'") {
      const start = index + 1;
      index = start;
      while (index < text.length && text[index] !== char && text[index] !== '\n') index += text[index] === '\\' ? 2 : 1;
      index = Math.min(index, text.length);
      if (maskStrings) blank(start, index);
      if (text[index] === char) index += 1;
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

    for (const match of matches) {
      if (reported.some((value) => value.includes(match.value))) continue;
      if (looksLikePlaceholderLine(placeholderContext(ctx.text, match.index, match.value.length))) continue;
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

const dangerousEval = defineRule({
  id: 'repo/dangerous-eval',
  title: 'Code uses a dynamic code execution sink',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-95',
  docsUrl: DOCS + 'repodangerous-eval',
  rationale:
    'eval and new Function execute arbitrary strings. When any part of the input is influenced by a user, a file or a network response, the result is remote code execution.',
  fix: 'Parse data with JSON.parse, a schema validator or a lookup table. If a rule engine truly needs dynamic behavior, expose a fixed set of operations instead of JavaScript source.',
  appliesTo: [...JS_GLOBS, ...MARKUP_GLOBS],
  check(ctx) {
    const component = ctx.file.ext === '.vue' || ctx.file.ext === '.svelte';
    const masked = component
      ? maskJsSource(maskHtmlComments(ctx.text), { strings: true })
      : isMarkupFile(ctx.file)
        ? maskHtmlComments(ctx.text)
        : maskJsSource(ctx.text, { strings: true });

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
        if (!seen.has(match.index)) {
          seen.add(match.index);
          const { line, column } = positionAt(masked, match.index);
          findings.push({
            line,
            column,
            message: `${sink.name} executes a string as code. Replace it with a parser or a fixed dispatch table.`,
          });
        }
        match = sink.regex.exec(masked);
      }
    }
    return findings;
  },
});

const dangerousHtmlSink = defineRule({
  id: 'repo/dangerous-html-sink',
  title: 'Code writes untrusted data into an HTML sink',
  category: 'repo',
  severity: 'error',
  cwe: 'CWE-79',
  docsUrl: DOCS + 'repodangerous-html-sink',
  rationale:
    'innerHTML, outerHTML, document.write and dangerouslySetInnerHTML turn strings into DOM. Without a sanitizer, any interpolated user or API value becomes cross site scripting.',
  fix: 'Use textContent, a templating engine that escapes by default, or a maintained sanitizer such as DOMPurify before assigning HTML.',
  appliesTo: [...JS_GLOBS, ...MARKUP_GLOBS],
  check(ctx) {
    let masked;
    if (ctx.file.ext === '.vue' || ctx.file.ext === '.svelte') {
      masked = maskJsSource(maskHtmlComments(ctx.text), { strings: true });
    } else if (isMarkupFile(ctx.file)) {
      masked = maskHtmlComments(ctx.text);
    } else {
      masked = maskJsSource(ctx.text, { strings: true });
    }

    const sinks = [
      { name: 'dangerouslySetInnerHTML', regex: /\bdangerouslySetInnerHTML\b/g },
      { name: 'innerHTML or outerHTML assignment', regex: /\.(?:inner|outer)HTML\s*=/g },
      { name: 'document.write()', regex: /\bdocument\.write(?:ln)?\s*\(/g },
    ];

    const findings = [];
    const seen = new Set();
    for (const sink of sinks) {
      sink.regex.lastIndex = 0;
      let match = sink.regex.exec(masked);
      while (match !== null) {
        if (!seen.has(match.index)) {
          seen.add(match.index);
          const { line, column } = positionAt(masked, match.index);
          findings.push({
            line,
            column,
            message: `${sink.name} writes a string into the DOM. Sanitize the value or use a text only API such as textContent.`,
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
    const findings = [];
    const regex = /\b(?:exec|execSync)\s*\(/g;
    let match = regex.exec(masked);

    let scanned = 0;
    while (match !== null) {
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
      if (hasInterpolatedTemplate || hasConcatenation) {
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

// Identify empty values, common placeholders and environment variable
// references to avoid false positives when scanning dotenv files.
function isDotenvPlaceholder(rawValue) {
  let value = rawValue.trim();
  const quoted = value.match(/^(?:"([^"]*)"|'([^']*)')\s*(?:#.*)?$/);

  if (quoted) {
    value = (quoted[1] ?? quoted[2]).trim();
  } else if (!value.startsWith('"') && !value.startsWith("'")) {
    // As in a shell, a comment starts after a blank. Any other # is in the value.
    value = value.split(/(?:^|\s)#/, 1)[0].trim();
  }

  if (value === '') return true;
  if (/^(?:example|sample|placeholder|changeme|change-me|replace-me)$/i.test(value)) return true;
  if (/^your[-_](?:api[-_]key|password|secret|token|access[-_]key|key)(?:[-_]here)?$/i.test(value)) return true;
  if (/^(?:example|sample|dummy|placeholder)[-_](?:api[-_]key|password|secret|token|access[-_]key|key)$/i.test(value)) return true;
  if (/^<[^<>]+>$/.test(value)) return true;
  if (/^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$/.test(value)) {
    return true;
  }
  if (isObviousNonSecret(value)) return true;

  return false;
}

// Detect dotenv files containing non-empty, non-placeholder values.
// Report only the first matching assignment per file without exposing
// potentially sensitive values in the finding message.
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

      const lines = text.split(/\r?\n/);

      for (let index = 0; index < lines.length; index += 1) {
        const match = lines[index].match(
          /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=(.*)$/
        );

        if (!match || isDotenvPlaceholder(match[1])) continue;

        findings.push({
          file: filePath,
          line: index + 1,
          column: 1,
          message:
            'Dotenv file contains a non-placeholder value that may expose sensitive configuration. Review the file before committing it.',
        });

        break;
      }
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

// One pass over a Python file: its subprocess imports, every call opening,
// any other bracket, or shell=True. Import names are read from the masked
// text, so an import in a comment or string does not count, and a bracketed
// import may run over several lines. An import from another module is
// consumed whole so its names are never read as a plain `import`, and
// `def run(cmd, shell=True)` declares a function and calls nothing.
const PYTHON_CALL_PART_RE =
  /(?<![\w.])(?:from\s+subprocess\s+import\s+(?:\((?<fromBracket>[^()]*)\)|(?<fromLine>(?:[^\n;\\]|\\(?:\r?\n|.))*))|from\s+(?:[A-Za-z_][\w.]*|\.+[A-Za-z_][\w.]*|\.+)\s+import\s+(?:\([^()]*\)|(?:[^\n;\\]|\\(?:\r?\n|.))*)|import\s+(?<imports>(?:[^\n;\\]|\\(?:\r?\n|.))*)|def\s+[A-Za-z_]\w*\s*\(|(?<name>[A-Za-z_]\w*)\s*(?:\.\s*(?<attribute>[A-Za-z_]\w*)\s*)?\()|[()]|(?<![\w.])shell\s*=\s*True\b/g;

const SUBPROCESS_FUNCTIONS = new Set(['run', 'Popen', 'call', 'check_call', 'check_output']);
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
      let end = text.indexOf('\n', index);
      if (end === -1) end = text.length;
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
          index += 2;
          continue;
        }
        if (triple) {
          if (text.slice(index, index + 3) === char.repeat(3)) break;
        } else if (text[index] === char || text[index] === '\n') {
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

/** Where a subprocess call starts that has shell=True as an argument of its own, not of a call inside it. */
function shellTrueCalls(masked) {
  // `subprocess.run(...)` is reported with or without its import, as before.
  const moduleNames = new Set(['subprocess']);
  const functionNames = new Set();
  const candidates = new Map();
  const open = [];
  for (const match of masked.matchAll(PYTHON_CALL_PART_RE)) {
    const { fromBracket, fromLine, imports, name, attribute } = match.groups;
    if (fromBracket !== undefined || fromLine !== undefined) {
      for (const entry of (fromBracket ?? fromLine).replace(/\\\r?\n/g, ' ').split(',')) {
        const imported = PYTHON_IMPORT_NAME_RE.exec(entry.trim());
        if (!imported) continue;
        if (imported[1] === '*') {
          for (const fn of SUBPROCESS_FUNCTIONS) functionNames.add(fn);
        } else if (SUBPROCESS_FUNCTIONS.has(imported[1])) {
          functionNames.add(imported[2] ?? imported[1]);
        }
      }
    } else if (imports !== undefined) {
      for (const entry of imports.replace(/\\\r?\n/g, ' ').split(',')) {
        const imported = PYTHON_MODULE_NAME_RE.exec(entry.trim());
        if (!imported) continue;
        const module = imported[1].replace(/\s+/g, '');
        if (module === 'subprocess') moduleNames.add(imported[2] ?? 'subprocess');
        else if (!imported[2] && module.startsWith('subprocess.')) moduleNames.add('subprocess');
      }
    } else if (name !== undefined) {
      open.push({ index: match.index, name, attribute });
    } else if (match[0].endsWith('(')) {
      open.push(null);
    } else if (match[0] === ')') {
      open.pop();
    } else if (match[0].startsWith('shell')) {
      // shell=True belongs to the innermost open call, if there is one. The
      // call is only a candidate until the imports of the whole file are
      // known, which they are once this single pass ends.
      const call = open.at(-1);
      if (call) candidates.set(call.index, call);
    }
  }
  return [...candidates.values()]
    .filter(({ name, attribute }) =>
      attribute === undefined
        ? functionNames.has(name)
        : moduleNames.has(name) && SUBPROCESS_FUNCTIONS.has(attribute)
    )
    .map(({ index }) => index)
    .sort((left, right) => left - right);
}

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
    const findings = [];
    for (const start of shellTrueCalls(maskPythonSource(ctx.text))) {
      if (findings.length >= MAX_TOKENS_PER_FILE) {
        reportFindingLimit(ctx, MAX_TOKENS_PER_FILE);
        break;
      }
      const { line, column } = positionAt(ctx.text, start);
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
// definition is consumed so that its name is never read as a call.
const PYTHON_IMPORT_OR_CALL_RE =
  /(?<![\w.])(?:from\s+(?<module>[\w.]+)\s+import\s+(?:\((?<bracket>[^()]*)\)|(?<names>(?:[^\n;\\]|\\(?:\r?\n|.))*))|import\s+(?<modules>(?:[^\n;\\]|\\(?:\r?\n|.))*)|def\s+\w+|(?<name>[A-Za-z_]\w*)\s*(?:\.\s*(?<attribute>[A-Za-z_]\w*)\s*)?\()/g;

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

export const repoRules = Object.freeze([
  hardcodedToken,
  dangerousEval,
  dangerousHtmlSink,
  childProcessInjection,
  missingSecurityPolicy,
  committedDotenv,
  tlsRejectUnauthorizedFalse,
  pythonSubprocessShellTrue,
  pythonTempfileMktemp,
]);
