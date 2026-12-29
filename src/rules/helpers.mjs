/**
 * Shared helpers for the built in rule pack.
 *
 * Nothing in this file performs I/O. Rules receive file text and return
 * findings, which keeps every rule deterministic and easy to unit test.
 */

import { getMembers, parseJsonDocument } from '../json-pos.mjs';
import { noteLimit } from '../limits.mjs';
import { MCP_NAMES } from '../surfaces.mjs';

const MCP_SNIFF_CACHE = new WeakMap();

/**
 * True for files that look like an MCP or Claude Desktop manifest.
 * Extension plus content sniff keeps renamed manifests discoverable without
 * treating every JSON file as an MCP config. An escaped key such as
 * "mcpServers" is decoded before the sniff so it cannot hide a renamed
 * manifest from every MCP rule.
 */
export function isMcpConfigFile(file) {
  if (file === null || typeof file !== 'object') return false;
  const name = (file.name ?? '').toLowerCase();
  if (MCP_NAMES.has(name)) return true;
  if (!name.endsWith('.json')) return false;
  if (MCP_SNIFF_CACHE.has(file)) return MCP_SNIFF_CACHE.get(file);
  const text = String(file.text ?? '');
  let matched = text.includes('"mcpServers"');
  if (!matched && text.includes('\\u')) {
    const decoded = text.replace(/\\u([0-9a-fA-F]{4})/g, (_match, hex) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
    matched = decoded.includes('"mcpServers"');
  }
  MCP_SNIFF_CACHE.set(file, matched);
  return matched;
}

// Every MCP rule asks for the same document, so the last one is kept.
let parsedText = null;
let parsedDocument = null;

/**
 * Parse a document and return a discriminated result instead of throwing.
 */
export function tryParseJson(text) {
  if (text !== parsedText) {
    try {
      parsedDocument = { ok: true, root: parseJsonDocument(text) };
    } catch (error) {
      parsedDocument = { ok: false, error };
    }
    parsedText = text;
  }
  if (parsedDocument.error?.limit === true) noteLimit('json-depth-limit', `${parsedDocument.error.message}; the file was not checked`);
  return parsedDocument;
}

/**
 * Collect server objects from both documented manifest shapes.
 * @returns {{name: string, node: object, line: number, column: number}[]}
 */
export function getMcpServers(rootNode) {
  const servers = [];
  const seen = new Set();
  for (const containerKey of ['mcpServers', 'servers']) {
    for (const container of getMembers(rootNode, containerKey)) {
      if (container.value.type !== 'object') continue;
      for (const entry of container.value.entries) {
        if (entry.value.type !== 'object') continue;
        const key = `${entry.key}|${entry.keyLine}:${entry.keyColumn}`;
        if (seen.has(key)) continue;
        seen.add(key);
        servers.push({ name: entry.key, node: entry.value, line: entry.keyLine, column: entry.keyColumn });
      }
    }
  }
  return servers;
}

// Rules ask for many positions in the same text. The line starts of the last
// text are kept, so a file full of matches does not cost a scan per match.
let indexedText = null;
let lineStarts = [0];

/**
 * 1-based line and column for a character offset.
 */
export function positionAt(text, offset) {
  if (text !== indexedText) {
    lineStarts = [0];
    for (let index = text.indexOf('\n'); index !== -1; index = text.indexOf('\n', index + 1)) lineStarts.push(index + 1);
  }
  // Also when another file has the same text, or every call compares all of it again.
  indexedText = text;
  const target = Math.min(Math.max(offset, 0), text.length);
  let low = 0;
  let high = lineStarts.length - 1;
  while (low < high) {
    const middle = (low + high + 1) >> 1;
    if (lineStarts[middle] <= target) low = middle;
    else high = middle - 1;
  }
  return { line: low + 1, column: target - lineStarts[low] + 1 };
}

/**
 * The lines of a text for a reader that also ends a line at a lone carriage
 * return, as pip and the dotenv libraries do. `starts` has the offset of each
 * line, because an editor and `positionAt` do not count such a line.
 */
export function splitAnyLines(text) {
  const lines = [];
  const starts = [];
  let start = 0;
  for (const found of text.matchAll(/\r\n?|\n/g)) {
    lines.push(text.slice(start, found.index));
    starts.push(start);
    start = found.index + found[0].length;
  }
  lines.push(text.slice(start));
  starts.push(start);
  return { lines, starts };
}

/**
 * String items from an array node paired with their positions.
 */
export function arrayStrings(arrayNode) {
  if (!arrayNode || arrayNode.type !== 'array') return [];
  const result = [];
  for (let index = 0; index < arrayNode.items.length; index += 1) {
    const item = arrayNode.items[index];
    result.push({
      index,
      value: item.type === 'string' ? item.value : null,
      node: item,
      line: item.line,
      column: item.column,
    });
  }
  return result;
}

const AWS_DOCUMENTED_EXAMPLES = new Set(['AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY']);

/**
 * True when a value holds something that reads as a real secret: a long run of
 * lower case, upper case and digits, or at least 12 characters of parts that
 * switch between letters and digits, as in hex, a UUID or an access key.
 */
export function looksRandomEncoded(value) {
  let mixed = 0;
  let switches = 0;
  for (const [part] of value.matchAll(/[A-Za-z0-9]+/g)) {
    if (!/[0-9]/.test(part) || !/[A-Za-z]/.test(part)) continue;
    if (part.length >= 16 && /[a-z]/.test(part) && /[A-Z]/.test(part)) return true;
    mixed += part.length;
    for (let index = 1; index < part.length; index += 1) {
      if (part.charCodeAt(index) <= 57 !== part.charCodeAt(index - 1) <= 57) switches += 1;
    }
  }
  return mixed >= 12 && switches >= 3;
}

/** One repeated character after a known token prefix, as in "sk-xxxx". */
const REPEATED_SAMPLE_RE = /^(?:sk|pk|ghp|gho|ghu|ghs|ghr|xox[baprs]?)[-_]([A-Za-z0-9])\1{2,}$/i;

/** A word that describes itself as a placeholder rather than a value. */
const SELF_DESCRIBING_RE = /^(?:(?:add|insert|put|paste|enter|use)[-_ ])?your[-_ ]|^\[your[-_ ][^\]]*\]$|^(?:replace[-_ ]with|fill[-_ ]in|change[-_ ]me)(?:[-_ ]|$)|(?:^|[-_ ])(?:placeholder|not[-_ ]a[-_ ]real)(?:[-_ ]|$)/i;

function isSelfDescribingPlaceholder(value) {
  // An address with a login in it is no single word.
  return SELF_DESCRIBING_RE.test(value) && !/:\/\/[^\s/]*@/.test(value);
}

const LOCAL_HOST = String.raw`(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1\]|host\.docker\.internal)`;
// With a scheme, a plain user name may stand before the host.
const LOCAL_ADDRESS_RE = new RegExp(`^(?:[a-z][a-z0-9+.-]*://(?:[a-z][a-z_-]{0,31}@)?)?${LOCAL_HOST}(?::\\d+)?(?:/[^\\s?#@]*)?$`, 'i');

/**
 * Values that carry no secret no matter the variable name: self describing
 * placeholders, repeated character samples after a known prefix, the pair AWS
 * prints in its own documentation, plain local addresses and booleans. The
 * shape of a token and anything that looks random come first: next to them, a
 * placeholder word or a local host proves nothing.
 */
export function isObviousNonSecret(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;
  if (/^(?:true|false)$/i.test(trimmed)) return true;
  if (AWS_DOCUMENTED_EXAMPLES.has(trimmed)) return true;
  if (REPEATED_SAMPLE_RE.test(trimmed)) return true;
  if (findTokenMatches(trimmed).length > 0 || looksRandomEncoded(trimmed)) return false;
  return isSelfDescribingPlaceholder(trimmed) || LOCAL_ADDRESS_RE.test(trimmed);
}

/**
 * Values that are clearly not literal secrets: empty strings, environment
 * references, CLI style placeholders and obvious dummy values.
 */
export function isPlaceholderSecret(value) {
  if (typeof value !== 'string') return true;
  const trimmed = value.trim();
  if (trimmed.length === 0) return true;
  if (/^\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?::[^}]*)?\}|[A-Za-z_][A-Za-z0-9_]*)$/.test(trimmed)) return true;
  if (/^\$\{\{.*\}\}$/.test(trimmed)) return true;
  if (/^<[^>]*>$/.test(trimmed)) return true;
  if (/^(?:changeme|change-me|replace[-_ ]?me|your[-_ ].*|example|placeholder|redacted|dummy|none|null|todo|tbd|x{3,}|\*+)$/i.test(trimmed)) {
    return true;
  }
  return isObviousNonSecret(trimmed);
}

/**
 * File paths and plain endpoints are not secrets even when they sit under an
 * API_KEY style variable name.
 */
export function looksLikePathOrEndpoint(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (/^https?:\/\//i.test(trimmed)) return true;
  if (/^(?:\.{0,2}\/|~\/|\/|[A-Za-z]:[\\/]|\\\\)/.test(trimmed)) return true;
  if (!/\s/.test(trimmed) && /\.(?:pem|key|crt|cer|json|ya?ml|txt|env|toml)$/i.test(trimmed)) return true;
  return false;
}

/**
 * Variable names that strongly suggest a credential.
 */
export function isSecretishName(name) {
  return /(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|bearer)/i.test(
    String(name),
  );
}


/**
 * Make a repository controlled label safe to copy into evidence. Control
 * characters are removed, whitespace is flattened, credential-shaped spans are
 * redacted, and the result is capped.
 */
export function safeEvidenceLabel(value, limit = 48, fallback = '(unnamed)') {
  let text = String(value ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\p{Cf}/gu, '');
  const matches = findTokenMatches(text);
  if (matches.length > 0) {
    let redacted = '';
    let cursor = 0;
    for (const match of matches) {
      redacted += text.slice(cursor, match.index);
      redacted += '[redacted]';
      cursor = match.index + match.value.length;
    }
    redacted += text.slice(cursor);
    text = redacted;
  }
  text = text.replace(/\s+/g, ' ').trim();
  if (text.length === 0) text = fallback;
  const chars = Array.from(text);
  return chars.length > limit ? `${chars.slice(0, limit).join('')}...` : text;
}

const PRIVATE_KEY_KIND = 'private key block';

/**
 * Vendor token shapes. These are regexes over synthetic formats only; no real
 * credential is embedded anywhere in this package.
 * `part` matches something that every text with this shape has in it.
 */
const TOKEN_PATTERNS = Object.freeze([
  {
    kind: 'AWS access key id',
    part: 'AKIA',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    kind: 'GitHub token',
    part: 'gh[pousr]_',
    regex: /\bgh[pousr]_[A-Za-z0-9]{36}\b/g,
  },
  {
    kind: 'GitHub fine grained token',
    part: 'github_pat_',
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    kind: 'Slack token',
    part: 'xox[baprs]-',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    kind: 'Stripe live key',
    part: '[sr]k_live_',
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
  },
  {
    kind: 'Google API key',
    part: 'AIza',
    // A key may end in a hyphen, where no word boundary follows.
    regex: /\bAIza[0-9A-Za-z_-]{35}(?:\b|(?![0-9A-Za-z_-]))/g,
  },
  {
    kind: 'npm token',
    part: 'npm_',
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    kind: 'Anthropic API key',
    part: 'sk-',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    kind: 'OpenAI style API key',
    part: 'sk-',
    regex: /\bsk-(?!ant-)[A-Za-z0-9]{32,}\b/g,
  },
  {
    // Such a key holds the marker T3BlbkFJ. Without it, only a long run without
    // hyphens counts, because "sk-proj-" also starts class and file names.
    kind: 'OpenAI API key',
    part: 'sk-',
    regex: /\bsk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{20,100}?T3BlbkFJ[A-Za-z0-9_-]{20,100}|(?=[A-Za-z]{0,100}[0-9])[A-Za-z0-9]{32,100})\b/g,
  },
  {
    kind: 'Hugging Face token',
    part: 'hf_',
    regex: /\bhf_[A-Za-z0-9]{30,}\b/g,
  },
  {
    kind: 'Neon API key',
    part: 'napi_',
    regex: /\bnapi_[A-Za-z0-9]{64}\b/g,
  },
  {
    // Generated passwords have 12 characters in mixed case. Without a digit the
    // text may be a name such as npg_createClient, so it has to stand in a URL.
    kind: 'Neon database password',
    part: 'npg_',
    regex: /\bnpg_(?=[a-z0-9]*[A-Z])(?=[A-Z0-9]*[a-z])(?:(?=[A-Za-z]*[0-9])[A-Za-z0-9]{12}\b|(?<=:npg_)[A-Za-z]{12}(?=@))/g,
  },
  {
    kind: PRIVATE_KEY_KIND,
    part: 'PRIVATE KEY',
    regex: /-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/g,
  },
]);

// One look for all parts, because nearly every text has none of them.
const ANY_TOKEN_RE = new RegExp([...new Set(TOKEN_PATTERNS.map(({ part }) => part))].join('|'));

/**
 * True when a source line is clearly a documentation placeholder rather than
 * a committed credential.
 */
export function looksLikePlaceholderLine(lineText) {
  return /(example|placeholder|redacted|dummy|fake|sample|xxxx|your[-_ ]|insert[-_ ]|token[-_ ]here|key[-_ ]here|test[-_ ]only)/i.test(
    String(lineText),
  );
}

const PLACEHOLDER_WINDOW = 120;

/** The part of a line close enough to a match to say that it is a sample. */
export function placeholderContext(text, index, length) {
  const before = text.slice(Math.max(0, index - PLACEHOLDER_WINDOW), index);
  const after = text.slice(index, index + length + PLACEHOLDER_WINDOW);
  return before.slice(before.lastIndexOf('\n') + 1) + after.split('\n', 1)[0];
}

// Text that can close a string, a template or a regular expression.
const HEADER_CLOSERS = new Set(['"', "'", '`', '/']);
// A run of key characters. Key text is base64, so a plus sign and "=" count too.
const KEY_RUN_RE = /[A-Za-z0-9+/=]+/g;
// Pieces of one key are joined by quotes, backslash escapes or line breaks, as
// in "a" + "b", ["a", "b"] or "a\nb". Spaces alone join nothing, so prose
// stays apart.
const KEY_JOIN_GAP_RE = /^[ \t\r\n"'`,\\]+$/;
const KEY_JOIN_MARK_RE = /["'`\\\n]/;
const KEY_JOIN_MAX_GAP = 40;
const KEY_MIN_LENGTH = 16;
// One run this long can be a key body, also when it stands above the header. The
// shortest private key, Ed25519, has 64 characters. A body that is cut into
// shorter pieces above the header, without an END marker, is not noticed.
const KEY_BODY_LENGTH = 40;

function isJoinGap(gap) {
  return KEY_JOIN_GAP_RE.test(gap) && KEY_JOIN_MARK_RE.test(gap);
}

function isKeyStream(length, keyLike) {
  return keyLike && length >= KEY_MIN_LENGTH;
}

/**
 * Whether a text has an END marker, whether it has a run as long as a key body,
 * and the start offset of its last key-like text, or -1. A stream is the key runs
 * joined across join gaps, and counts when it is at least 16 characters long
 * and holds a digit or a plus sign.
 */
function keyTailOf(text) {
  let hasKeyBody = false;
  let lastKey = -1;
  let start = -1;
  let end = -1;
  let length = 0;
  let keyLike = false;
  for (const match of text.matchAll(KEY_RUN_RE)) {
    const runStart = match.index;
    const run = match[0];
    const joined = start !== -1 && runStart - end <= KEY_JOIN_MAX_GAP && isJoinGap(text.slice(end, runStart));
    if (!joined) {
      if (start !== -1 && isKeyStream(length, keyLike)) lastKey = start;
      start = runStart;
      length = 0;
      keyLike = false;
    }
    length += run.length;
    const runIsKeyLike = /[0-9]/.test(run) || (run.length > 1 && run.includes('+'));
    keyLike ||= runIsKeyLike;
    hasKeyBody ||= runIsKeyLike && run.length >= KEY_BODY_LENGTH;
    end = runStart + run.length;
  }
  if (start !== -1 && isKeyStream(length, keyLike)) lastKey = start;
  return { hasEnd: text.includes('-----END'), hasKeyBody, lastKey };
}

/** The code around a string that a text is only compared with, as in `value.startsWith('...')` or `strings.HasPrefix(value, "...")`. */
const PREFIX_TEST_START = /(?:startswith|starts_with|HasPrefix)\(\s*(?:[$\w.]+\s*,\s*)?["'`]$/i;
const PREFIX_TEST_END = /^["'`]\s*\)/;

/**
 * A private key header that no key can follow. A closing quote, backtick,
 * regular expression slash or ellipsis comes right after it, no key-like text
 * comes after it, and the text has no run as long as a key body anywhere. When
 * the text also has an END marker, a key can be cut into pieces too short to
 * see. Then no key-like text may stand above the header either, and the header
 * has to be the prefix that a call such as `startswith("...")` looks for.
 * Anything else, such as a key joined from strings, stays a finding.
 */
function isBareKeyHeader(text, start, end, tail) {
  const closed = HEADER_CLOSERS.has(text.charAt(end)) || text.startsWith('...', end);
  if (!closed || tail.hasKeyBody) return false;
  if (!tail.hasEnd) return tail.lastKey < end;
  return tail.lastKey === -1 && PREFIX_TEST_START.test(text.slice(Math.max(0, start - 120), start)) && PREFIX_TEST_END.test(text.slice(end, end + 20));
}

/**
 * Find all vendor token matches with positions, dropping overlaps. A private
 * key header that no key can follow is not a match; see isBareKeyHeader.
 * @returns {{kind: string, line: number, column: number, index: number}[]}
 */
export function findTokenMatches(text) {
  const matches = [];
  if (!ANY_TOKEN_RE.test(text)) return matches;
  let tail = null;
  for (const { kind, regex } of TOKEN_PATTERNS) {
    regex.lastIndex = 0;
    let match = regex.exec(text);
    while (match !== null) {
      const end = match.index + match[0].length;
      if (kind !== PRIVATE_KEY_KIND || !isBareKeyHeader(text, match.index, end, (tail ??= keyTailOf(text)))) {
        matches.push({ kind, index: match.index, value: match[0] });
      }
      if (match[0].length === 0) regex.lastIndex += 1;
      match = regex.exec(text);
    }
  }

  matches.sort((left, right) => left.index - right.index || right.value.length - left.value.length);

  const kept = [];
  let coveredUntil = -1;
  for (const match of matches) {
    if (match.index < coveredUntil) continue;
    kept.push(match);
    coveredUntil = match.index + match.value.length;
  }
  return kept;
}

/** A rule that stops at a number of findings says that there are more. */
export function reportFindingLimit(ctx, limit) {
  ctx.diagnostic?.('finding-limit', `${ctx.path}: only the first ${limit} findings of a rule are listed for this file`);
}
