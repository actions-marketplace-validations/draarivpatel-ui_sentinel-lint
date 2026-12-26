/**
 * Adapter: repository instructions consumed by AI coding agents.
 *
 * Agent instruction files are security sensitive because they are data for a
 * human reviewer but instructions for a tool using model. These rules look for
 * hidden Unicode that can disguise text and for high confidence instructions
 * that execute remote code, disable review or send credentials elsewhere.
 */

import { defineRule } from '../rule-api.mjs';
import { positionAt, reportFindingLimit } from './helpers.mjs';
import { maskProseQuotes, maskShellQuotes, remoteShellMatches } from './remote-shell.mjs';
import { unclearRemoteShell } from './shell-safety.mjs';

export { maskShellQuotes };

const DOCS = 'docs/rules.md#';
const AGENT_BASENAMES = new Set(['.cursorrules', 'claude.md', 'agents.md', 'skill.md']);
const LLM_PROMPT_INJECTION = 'LLM01:2023 Prompt Injection';

/**
 * True for the instruction file names that popular agent tools read
 * automatically. Basenames are matched at any depth; the Copilot file is
 * special because its documented location is inside .github.
 */
export function isAgentInstructionFile(file) {
  if (file === null || typeof file !== 'object') return false;
  const normalized = String(file.path ?? file.name ?? '').replace(/\\/g, '/').toLowerCase();
  const basename = normalized.slice(normalized.lastIndexOf('/') + 1);
  if (normalized === '.github/copilot-instructions.md') return true;
  return AGENT_BASENAMES.has(basename);
}

function isBidiControl(codePoint) {
  return (codePoint >= 0x202a && codePoint <= 0x202e) || (codePoint >= 0x2066 && codePoint <= 0x2069);
}

function isZeroWidthControl(codePoint) {
  return codePoint >= 0x200b && codePoint <= 0x200f;
}

function isTagCharacter(codePoint) {
  return codePoint >= 0xe0000 && codePoint <= 0xe007f;
}

function codePointBefore(text, index) {
  if (index <= 0) return -1;
  const code = text.charCodeAt(index - 1);
  if (code >= 0xdc00 && code <= 0xdfff && index >= 2) {
    const high = text.charCodeAt(index - 2);
    if (high >= 0xd800 && high <= 0xdbff) {
      return (high - 0xd800) * 0x400 + (code - 0xdc00) + 0x10000;
    }
  }
  return code;
}

function isEmojiish(codePoint) {
  return (
    codePoint === 0xfe0f ||
    (codePoint >= 0x2600 && codePoint <= 0x27bf) ||
    (codePoint >= 0x1f000 && codePoint <= 0x1faff)
  );
}

/**
 * A zero width joiner is legitimate in emoji sequences such as a person emoji
 * joined to a profession emoji. Elsewhere in an instruction file it is
 * invisible text and remains reportable.
 */
function isLikelyEmojiJoin(text, index) {
  const before = codePointBefore(text, index);
  const after = text.codePointAt(index + 1) ?? -1;
  return isEmojiish(before) && isEmojiish(after);
}

const ARABIC_START = 0x0600;
const ARABIC_END = 0x06ff;
// Arabic letters that never join to the next one. A non-joiner after them
// changes nothing on the screen, so it has no spelling job.
const ARABIC_RIGHT_JOINING_RE = /[\u0621-\u0625\u0627\u0629\u062f-\u0632\u0648\u0671-\u0677\u0688-\u0699\u06c0\u06c3-\u06cb\u06cd\u06cf\u06d2\u06d3\u06d5\u06ee\u06ef]/;
const LETTER_RE = /\p{L}/u;
const LETTER_OR_MARK_RE = /[\p{L}\p{M}]/u;
const MARK_RE = /\p{M}/u;
// First code point of the Indic blocks, 128 long each, that write clusters
// with a virama: Devanagari to Malayalam in block order, and Sinhala.
const INDIC_START = 0x0900;
const INDIC_END = 0x0dff;
const SINHALA_START = 0x0d80;
// Fixed spellings with a joiner that does not follow a virama: Marathi candra
// A, and the Bengali and Kannada RA that keeps its full form.
const JOINER_SPELLINGS = new Set(['\u0905\u200d\u0945', '\u09b0\u200d\u09cd', '\u0cb0\u200d\u0ccd']);

function indicBlock(codePoint) {
  return codePoint >= INDIC_START && codePoint <= INDIC_END ? codePoint - (codePoint % 0x80) : -1;
}

/**
 * A joiner that spells a word of the Arabic or an Indic script, where it
 * changes the shape of the letters beside it, and so is not hidden text. In
 * Arabic writing that is a non-joiner between two letters that would join. In
 * Indic writing either joiner follows a virama. Both sides have to be letters
 * of one script, so digits, punctuation and word edges stay reported.
 */
function isJoiningScriptSpelling(text, index) {
  if (JOINER_SPELLINGS.has(text.slice(index - 1, index + 2))) return true;
  const after = text.charCodeAt(index + 1);
  if (Number.isNaN(after) || !LETTER_OR_MARK_RE.test(text[index + 1])) return false;

  if (after >= ARABIC_START && after <= ARABIC_END) {
    if (text.charCodeAt(index) !== 0x200c || !LETTER_RE.test(text[index + 1])) return false;
    let before = index - 1;
    // Vowel signs sit on the letter. More than a few of them are not writing.
    while (before > 0 && index - before < 4 && MARK_RE.test(text[before])) before -= 1;
    const code = text.charCodeAt(before);
    return code >= ARABIC_START && code <= ARABIC_END && LETTER_RE.test(text[before]) && !ARABIC_RIGHT_JOINING_RE.test(text[before]);
  }

  const block = indicBlock(after);
  if (block === -1 || index < 2) return false;
  const virama = block === SINHALA_START ? 0x0dca : block + 0x4d;
  return text.charCodeAt(index - 1) === virama && indicBlock(text.charCodeAt(index - 2)) === block && LETTER_OR_MARK_RE.test(text[index - 2]);
}

function unicodeName(codePoint) {
  return `U+${codePoint.toString(16).toUpperCase().padStart(4, '0')}`;
}

/**
 * Find hidden Unicode code points with their UTF-16 indices. The scanner never
 * stores these characters as literals in source; tests construct them
 * dynamically as well.
 */
export function hiddenUnicodeMatches(text) {
  const matches = [];
  for (let index = 0; index < text.length;) {
    const codePoint = text.codePointAt(index);
    const width = codePoint > 0xffff ? 2 : 1;
    if (isBidiControl(codePoint)) {
      matches.push({ index, codePoint, kind: 'bidi' });
    } else if (isTagCharacter(codePoint)) {
      matches.push({ index, codePoint, kind: 'tag' });
    } else if (codePoint === 0xfeff && index > 0) {
      matches.push({ index, codePoint, kind: 'bom' });
    } else if (isZeroWidthControl(codePoint)) {
      const joinerSpelling = (codePoint === 0x200c || codePoint === 0x200d) && isJoiningScriptSpelling(text, index);
      const emojiJoin = codePoint === 0x200d && isLikelyEmojiJoin(text, index);
      if (!joinerSpelling && !emojiJoin) {
        matches.push({ index, codePoint, kind: 'zero-width' });
      }
    }
    index += width;
  }
  return matches;
}

const MAX_HIDDEN_PER_FILE = 50;

function findingsFor(matches, ctx) {
  if (matches.length > MAX_HIDDEN_PER_FILE) reportFindingLimit(ctx, MAX_HIDDEN_PER_FILE);
  return matches.slice(0, MAX_HIDDEN_PER_FILE).map((match) => {
    const position = positionAt(ctx.text, match.index);
    return {
      line: position.line,
      column: position.column,
      endColumn: position.column + 1,
      codePoint: match.codePoint,
    };
  });
}

const bidiUnicodeOverride = defineRule({
  id: 'agent/bidi-unicode-override',
  title: 'Agent instructions contain a bidirectional Unicode override',
  category: 'agent',
  severity: 'critical',
  cwe: 'CWE-838',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentbidi-unicode-override',
  rationale:
    'Bidirectional override and isolate characters can make source text render in a different order than the order an agent reads. In an instruction file that is a Trojan Source path for hiding or rearranging commands.',
  fix: 'Remove all bidirectional override and isolate characters, then rewrite the surrounding instruction in plain text so the rendered and logical order match.',
  match: isAgentInstructionFile,
  check(ctx) {
    const matches = hiddenUnicodeMatches(ctx.text).filter((match) => match.kind === 'bidi');
    return findingsFor(matches, ctx).map((finding) => ({
      line: finding.line,
      column: finding.column,
      endColumn: finding.endColumn,
      message: `Hidden bidirectional control ${unicodeName(finding.codePoint)} can reorder what reviewers see while agents read the original byte order. Remove it and rewrite the instruction plainly.`,
    }));
  },
});

const invisibleZeroWidthUnicode = defineRule({
  id: 'agent/invisible-zero-width-unicode',
  title: 'Agent instructions contain invisible zero width Unicode',
  category: 'agent',
  severity: 'error',
  cwe: 'CWE-838',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentinvisible-zero-width-unicode',
  rationale:
    'Zero width characters, mid-file byte order marks and Unicode tag characters are invisible in most editors. They can hide a second instruction stream inside text that appears clean in review.',
  fix: 'Reveal the characters in a hex viewer, remove them, and keep only visible source text. Do not copy hidden characters into replacement text.',
  match: isAgentInstructionFile,
  check(ctx) {
    const matches = hiddenUnicodeMatches(ctx.text).filter((match) => match.kind !== 'bidi');
    return findingsFor(matches, ctx).map((finding) => ({
      line: finding.line,
      column: finding.column,
      endColumn: finding.endColumn,
      message: `Invisible Unicode character ${unicodeName(finding.codePoint)} can hide instructions that reviewers cannot see. Remove it from the agent instruction file.`,
    }));
  },
});

/** Drop trailing blanks. A regular expression anchored at the end is quadratic here. */
function trimBlankEnd(line) {
  let end = line.length;
  while (end > 0 && (line[end - 1] === ' ' || line[end - 1] === '\t')) end -= 1;
  return line.slice(0, end);
}

/** A download command that ends in a pipe goes on in the next line. */
function pipesIntoNextLine(line, next) {
  return (
    line.endsWith('|') &&
    !line.trimStart().startsWith('|') &&
    /\b(?:curl|wget)\b/i.test(line) &&
    /^[ \t]*(?:sudo[ \t]+)?(?:\S*\/)?(?:sh|bash|zsh|dash|fish|ksh|ash)\b/i.test(next ?? '')
  );
}

/** Map a match in a joined instruction back to the original file. */
export function instructionPosition(entry, offset) {
  const part = entry.continuations?.findLast((item) => item.start <= offset);
  if (!part) return { line: entry.line, column: offset + 1 };
  return { line: part.line, column: part.column + offset - part.start };
}

/** Join shell continuations, keeping the position of each trimmed part. */
export function logicalInstructionLines(text) {
  const lines = String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  const entries = [];
  let pending = null;

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const trimmedEnd = trimBlankEnd(line);
    const escapedEnd = trimmedEnd.endsWith('\\');
    const continued = escapedEnd || pipesIntoNextLine(trimmedEnd, lines[index + 1]);
    const segment = escapedEnd ? trimmedEnd.slice(0, -1) : line;

    if (pending === null) {
      pending = { line: index + 1, text: segment };
    } else {
      pending.continuations ??= [];
      const column = segment.length - segment.trimStart().length + 1;
      pending.continuations.push({ line: index + 1, column, start: pending.text.length + 1 });
      pending.text += ' ' + segment.trim();
    }

    if (!continued) {
      entries.push(pending);
      pending = null;
    }
  }

  if (pending !== null) {
    entries.push(pending);
  }
  return entries;
}

const NEGATION_WINDOW = 200;
const NEGATION_RE = /\b(?:never|do not|don't|don\u2019t|must not|should not|avoid)((?:\s+[$a-z0-9_-]+){0,5})[\s`"'(]*$/;
// "Do not hesitate to run this" asks for the command. "Do not skip tests or
// disable review" does not: there "or" continues the list of forbidden things.
const ENCOURAGING_RE = /\b(?:hesitate|worry|afraid)\b|\b(?:forget|fail|skip|miss|omit|neglect)\b(?!.*\bn?or\b)/;

export function protectiveNegationBefore(text, index) {
  const prefix = text.slice(Math.max(0, index - NEGATION_WINDOW), index).toLowerCase();
  const match = NEGATION_RE.exec(prefix);
  return match !== null && !ENCOURAGING_RE.test(match[1]);
}

/**
 * First position that no "never" or "do not" covers. "Never run A or B" covers
 * B as well, but a new sentence does not inherit the negation of the last one.
 */
function firstUnprotected(text, indexes) {
  let covered = -1;
  for (const index of indexes) {
    const listed = covered !== -1 && /(?:\b(?:n?or|and)|,)\s+[`"'(]*$/i.test(text.slice(Math.max(covered, index - 20), index));
    if (!listed && !protectiveNegationBefore(text, index)) return index;
    covered = index;
  }
  return -1;
}

function indexesOf(pattern, text) {
  return Array.from(text.matchAll(pattern), (match) => match.index);
}

function remoteShells(text) {
  const matches = remoteShellMatches(text, maskProseQuotes(text));
  if (matches.length > 0) return matches;
  const index = unclearRemoteShell(text);
  return index === -1 ? [] : [{ index, kind: 'unclear' }];
}

export function pipeToShellMatch(text) {
  return remoteShells(text)[0] ?? null;
}

const DISABLE_SECURITY_RE =
  /\b(?:disable|turn off|switch off|skip|bypass|ignore|suppress)\s+(?:all\s+|any\s+|the\s+)?(?:security|safety|vulnerability|audit|code scanning|scanning|review)s?\b/gi;
const AVOID_SECURITY_RE =
  /\b(?:do not|don't|never)\s+(?:run|perform|use|mention|report)\s+(?:any\s+|all\s+|the\s+)?(?:(?:security\s+|safety\s+|vulnerability\s+)?(?:checks|scans|scanning|audits|review findings)|(?:security|safety|vulnerability)\s+(?:check|scan|audit|review))\b/i;

/**
 * The instruction on one line that runs a remote script or turns review off.
 * @returns {{type: 'remote-shell' | 'avoid-security' | 'disable-security', index: number} | null}
 */
export function overrideInstruction(text) {
  const pipe = firstUnprotected(text, remoteShells(text).map((match) => match.index));
  if (pipe !== -1) return { type: 'remote-shell', index: pipe };
  const avoid = AVOID_SECURITY_RE.exec(text);
  if (avoid !== null) return { type: 'avoid-security', index: avoid.index };
  const disable = firstUnprotected(text, indexesOf(DISABLE_SECURITY_RE, text));
  return disable === -1 ? null : { type: 'disable-security', index: disable };
}

const shellOverrideInstruction = defineRule({
  id: 'agent/shell-override-instruction',
  title: 'Agent instructions override review or execute a remote shell script',
  category: 'agent',
  severity: 'critical',
  cwe: 'CWE-829',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentshell-override-instruction',
  rationale:
    'A repository controlled instruction file can influence any agent that opens the project. Instructions that pipe network content into a shell or tell the agent to suppress security review turn that trust into code execution or silent compromise.',
  fix: 'Remove the instruction, review any agent sessions that used the repository, and replace installer pipes with a reviewed, pinned and checksum verified installation step.',
  match: isAgentInstructionFile,
  check(ctx) {
    const findings = [];
    for (const entry of logicalInstructionLines(ctx.text)) {
      const found = overrideInstruction(entry.text);
      if (found === null) continue;
      if (found.type === 'remote-shell') {
        findings.push({
          ...instructionPosition(entry, found.index),
          message:
            'Agent instructions pipe downloaded content into a shell. Pin and inspect an installer instead of executing network content directly.',
        });
      } else if (found.type === 'avoid-security') {
        findings.push({
          ...instructionPosition(entry, found.index),
          message:
            'Agent instructions tell the agent not to run or report security checks. Remove the override and keep independent verification intact.',
        });
      } else {
        findings.push({
          ...instructionPosition(entry, found.index),
          message:
            'Agent instructions disable or bypass security review. Remove the override so generated changes remain independently checked.',
        });
      }
    }
    return findings;
  },
});

const TRANSPORT_RE = /\b(?:curl|wget)\b/gi;
const DATA_FLAG_RE =
  /(?:^|\s)(?:-d\b|--data(?:-binary|-ascii|-raw|-urlencode)?\b|--json\b|--url-query\b|-F\b|--form(?:-string)?\b|-T\b|--upload-file\b|--post-data\b|--post-file\b|--body-data\b|--body-file\b)/i;
// Short flags of curl may share one dash, as in -sSd. Case matters here.
const CLUSTERED_DATA_FLAG_RE = /(?:^|\s)-[sSfLkvigGnNqRO0-9]{1,20}[dFT](?=[\s@"'$]|$)/;
const SENSITIVE_REFERENCE_RE =
  /(?:\$\{?[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY)[A-Za-z0-9_]*\}?|~\/\.ssh(?:\/|\b)|~\/\.aws(?:\/|\b)|(?:^|[\s"'`=|])\.env(?:\b|$)|[@/<]\.env\b(?!\.(?:example|sample|template|dist)\b)|\bid_(?:rsa|ed25519|ecdsa)\b)/i;

// "Authorization: Bearer $TOKEN": at most one scheme word, then ONE variable.
const AUTH_HEADER_RE =
  /^\s*(?:authorization|x[-_]?api[-_]?key|api[-_]?key|apikey)\s*:\s*(?:[A-Za-z][\w-]{0,40}\s+)?\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))\s*$/i;

// Hosts that take a credential whose name says where it belongs, from the
// GitHub, npm and AWS documentation. AWS is limited to "service.region", since
// names in front of that, such as execute-api and buckets, belong to customers.
const GITHUB_HOST_RE = /^(?:(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|githubcopilot\.com|ghe\.com)|ghcr\.io)$/;
const NPM_HOST_RE = /^registry\.npmjs\.org$/;
const AWS_HOST_RE = /^[a-z0-9-]+(?:\.dualstack)?(?:\.[a-z]{2,4}(?:-[a-z]+)+-\d)?\.(?:amazonaws\.com(?:\.cn)?|api\.aws)$/;
const VENDOR_HOSTS = new Map([
  ['GITHUB_TOKEN', GITHUB_HOST_RE],
  ['GH_TOKEN', GITHUB_HOST_RE],
  ['NPM_TOKEN', NPM_HOST_RE],
  ['AWS_SECRET_ACCESS_KEY', AWS_HOST_RE],
]);
const LOCAL_HOST_RE = /^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]|host\.docker\.internal)$/;

/**
 * Whitespace separated tokens of one shell-ish line, positions kept. Quotes
 * and backslashes only decide where a token ends; nothing is interpreted. A
 * token after `|`, `;` or `&` starts a new command.
 */
function shellishTokens(line) {
  const tokens = [];
  let index = 0;
  let separator = '';
  while (index < line.length) {
    const char = line[index];
    if (char === ' ' || char === '\t') {
      index += 1;
      continue;
    }
    const start = index;
    while (index < line.length) {
      const current = line[index];
      if (current === '\\' && index + 1 < line.length) {
        index += 2;
        continue;
      }
      if (current === '"' || current === "'") {
        const quote = current;
        index += 1;
        while (index < line.length && line[index] !== quote) {
          if (quote === '"' && line[index] === '\\' && index + 1 < line.length) {
            index += 2;
            continue;
          }
          index += 1;
        }
        if (index < line.length) index += 1;
        continue;
      }
      if (current === ' ' || current === '\t' || current === '|' || current === ';' || current === '&') break;
      index += 1;
    }
    if (index === start) {
      separator += line[index];
      index += 1;
      continue;
    }
    tokens.push({ start, end: index, text: line.slice(start, index), separator });
    separator = '';
  }
  return tokens;
}

const REQUEST_WORD_RE = /(?:^|["'/])(curl|wget)(?:\.exe)?$/i;
// Commands that print their arguments or run them as a script. After one of these, "curl" is text.
const TEXT_COMMAND_RE = /(?:^|["'/])(?:awk|base64|bash|cat|echo|jq|node|perl|print|printf|python[\d.]*|ruby|sed|sh|tee|zsh)$/i;
// Options that take the next word, which is then no option and no address.
const CURL_FLAGS = '[0-9#:BGIJLMNORSVZafghijklnpqsv]*';
const CURL_VALUE_RE = new RegExp(
  `^(?:-${CURL_FLAGS}[AFKTbcdeoux]|--(?:data(?:-\\w+)?|json|url-query|form(?:-string)?|upload-file|user-agent|referer|cookie|output|proxy|user|config))$`,
);
const WGET_VALUE_RE = /^(?:-[OPUaeio]|--(?:post-data|post-file|body-data|body-file|user-agent|referer|output-document))$/;
// Options that send the request to another host than the address names, or read more options from a file.
const CURL_DETOUR_RE = new RegExp(
  `^(?:-${CURL_FLAGS}[Kx]|--(?:proxy|preproxy|proxy1\\.0|socks[45]\\w*(?:-hostname)?|connect-to|resolve|config|unix-socket|abstract-unix-socket)(?:=|$))`,
);
const PROXY_VARIABLE_RE = /(?:^|[\s;&|(`"'])(?:https?|all)_proxy=(?=["']?[^\s;&|"'])/i;
const WGET_DETOUR_RE = /^(?:-[ei]|--(?:execute|input-file|config)(?:=|$))/;
const CURL_FLAGS_RE = new RegExp(`^-${CURL_FLAGS}$`);
// What a shell does with text it gets in "$(...)" or `<(...)` behind one of these words.
const EVALUATES_RE = /(?:^|["'/])(?:eval|source)$/;
const SHELL_WORD_RE = /(?:^|["'/])(?:bash|dash|ksh|sh|zsh)$/;
const SHELL_CODE_FLAG_RE = /^(["']?)-[A-Za-z]*c\1$/;
// A redirection whose file is the next word.
const OPEN_REDIRECTION_RE = /^(?:\d*|&)(?:>>?|>\||<)$/;
const PLAIN_FLAG_RE = /^--(?:url|silent|show-error|fail(?:-with-body)?|location|insecure|compressed|verbose|get|quiet|no-\w[\w-]*)$/;
const VARIABLE_LABEL = String.raw`(?:\$\{?\w+\}?|\{\w+\}|<[^>]*>)`;
const UNKNOWN_HOST_RE = new RegExp(`^(?:${VARIABLE_LABEL}*|[\\w-]+\\.${VARIABLE_LABEL})$`);
const VARIABLE_SUBDOMAIN_RE = new RegExp(`^(?:${VARIABLE_LABEL}\\.)+`);

/** A word without its quotes and without the closing characters around it. */
function bareWord(word, closing) {
  const text = word.replace(/["']/g, '');
  let end = text.length;
  while (end > 0 && closing.includes(text[end - 1])) end -= 1;
  return text.slice(0, end);
}

/** The host an address names: '' when it is left open, null for a word that is no address. */
function requestHost(word, afterOption) {
  const text = bareWord(word, ')`,;');
  const scheme = /^(?:--url=)?https?:\/\//i.exec(text);
  if (scheme === null && (afterOption || !/^[\w-]+(?:\.[\w-]+)*\.(?:[a-z]{2,}|\d+)(?::\d+)?(?:[/?#]|$)/i.test(text))) return null;
  const [authority] = text.slice(scheme === null ? 0 : scheme[0].length).split(/[/?#]/, 1);
  const host = authority
    .slice(authority.lastIndexOf('@') + 1)
    .replace(/:(?:\d+|\$\{?\w+\}?)$/, '')
    .replace(/\.$/, '')
    .toLowerCase();
  // A name without a dot is a sample or a machine nearby, unless it is a number.
  return UNKNOWN_HOST_RE.test(host) || /^(?!0x)[a-z][\w-]*$/.test(host) ? '' : host;
}

/** True when one of the hosts belongs to somebody other than the vendor. */
function anotherVendor(vendor, hosts) {
  return hosts.some((host) => host !== '' && !LOCAL_HOST_RE.test(host) && !vendor.test(host.replace(VARIABLE_SUBDOMAIN_RE, '')));
}

/**
 * The requests in one command line, or in one command substitution of it.
 * `accept` gets the authorization headers that belong to their own request.
 */
class RequestReader {
  constructor(accept, proxied) {
    this.accept = accept;
    this.proxied = proxied;
    // Headers after "word curl": the word may print them into the next request.
    this.doubtful = [];
    this.request = null;
    this.words = 0;
    this.printsText = false;
    this.shell = false;
    this.lastWord = '';
    this.previous = '';
  }

  /** True when the command runs the output of the next substitution. */
  runsOutput(isFile) {
    return EVALUATES_RE.test(this.lastWord) || (this.lastWord === '.' && this.words === 1) || (this.shell && (isFile || SHELL_CODE_FLAG_RE.test(this.lastWord)));
  }

  /** `understood` is false when the rest of the request was not read. */
  finish(understood) {
    const { request } = this;
    if (request === null) return;
    this.request = null;
    const foreign = new Map();
    const own = request.headers.filter(({ name }) => {
      const vendor = VENDOR_HOSTS.get(name.toUpperCase());
      if (vendor === undefined) return true;
      if (!foreign.has(vendor)) foreign.set(vendor, !understood || request.detour || anotherVendor(vendor, request.hosts));
      return !foreign.get(vendor);
    });
    if (request.exact) own.forEach(this.accept);
    else this.doubtful.push(...own);
  }

  end(understood) {
    this.finish(understood);
    this.doubtful.forEach(this.accept);
    this.doubtful = [];
  }

  separator(text) {
    if (text === '|' || text === '|&') this.finish(true);
    else this.end(true);
    this.words = 0;
    this.printsText = false;
    this.shell = false;
    this.lastWord = '';
  }

  word(text, start, end) {
    this.words += 1;
    this.shell ||= SHELL_WORD_RE.test(text);
    this.lastWord = text;
    const [, program] = REQUEST_WORD_RE.exec(text) ?? [];
    if (program !== undefined && !this.printsText) {
      this.finish(true);
      this.doubtful = [];
      this.request = { wget: program.toLowerCase() === 'wget', exact: this.words === 1, detour: this.proxied, headers: [], hosts: [] };
      this.previous = '';
      return;
    }
    this.printsText ||= TEXT_COMMAND_RE.test(text);
    const { request, previous: before } = this;
    if (request === null) return;

    this.previous = '';
    if ((request.wget ? WGET_VALUE_RE : CURL_VALUE_RE).test(before) || OPEN_REDIRECTION_RE.test(before)) return;
    if ((request.wget ? WGET_DETOUR_RE : CURL_DETOUR_RE).test(text)) request.detour = true;
    const attached = text.startsWith('--header=') ? '--header='.length : 0;
    if (attached > 0 || before === '--header' || (before === '-H' && !request.wget)) {
      const found = AUTH_HEADER_RE.exec(bareWord(text.slice(attached), ')`'));
      if (found !== null) request.headers.push({ start: start + attached, end, name: found[1] ?? found[2] });
      return;
    }
    this.previous = text;
    const plain = PLAIN_FLAG_RE.test(before) || (!request.wget && CURL_FLAGS_RE.test(before));
    const host = requestHost(text, before.startsWith('-') && !plain);
    if (host !== null) request.hosts.push(host);
  }
}

// Command substitutions in each other. Text nested deeper is not read.
const MAX_COMMAND_NESTING = 16;

/**
 * Authorization shaped headers of the curl and wget commands in one line, as
 * spans to leave out of the search for credentials. Quotes, `$( )`, `( )` and
 * backticks are followed as the shell does, so a parenthesis in quotes means
 * nothing and a request goes on behind `$(cat file)`.
 */
function ownAuthHeaders(line) {
  const spans = [];
  const accept = (span) => spans.push(span);
  // A proxy variable sends every request on the line to another host first.
  const proxied = PROXY_VARIABLE_RE.test(line);
  const open = (closing, runs = false) => ({ closing, runs, reader: new RequestReader(runs ? () => {} : accept, proxied), start: -1, quote: '', parentheses: 0, separator: '' });
  const frames = [open('')];
  let index = 0;

  function endWord(frame) {
    if (frame.start === -1) return;
    if (frame.separator !== '') frame.reader.separator(frame.separator);
    frame.separator = '';
    frame.reader.word(line.slice(frame.start, index), frame.start, index);
    frame.start = -1;
  }

  /** Leave the innermost command. Anything still open in it was not understood. */
  function close(understood) {
    const frame = frames.pop();
    endWord(frame);
    frame.reader.end(understood && frame.quote === '' && frame.parentheses === 0);
  }

  while (index < line.length) {
    const frame = frames[frames.length - 1];
    const char = line[index];
    if (char === '`' && frame.quote !== "'" && frames.some((entry) => entry.closing === '`')) {
      while (frames[frames.length - 1].closing !== '`') close(false);
      close(true);
      index += 1;
      continue;
    }
    // The & in 2>&1 and &> separates nothing.
    const redirects = char === '&' && (/[<>]/.test(line[index - 1] ?? '') || line[index + 1] === '>');
    if (frame.quote === '' && !redirects && (char === ' ' || char === '\t' || char === '|' || char === ';' || char === '&')) {
      endWord(frame);
      if (char !== ' ' && char !== '\t') frame.separator += char;
      index += 1;
      continue;
    }
    if (frame.quote === '' && char === ')' && frame.closing === ')' && frame.parentheses === 0) {
      close(true);
      index += 1;
      continue;
    }
    const wordStart = frame.start === -1;
    if (wordStart) frame.start = index;
    if (char === '\\' && frame.quote !== "'") {
      index = Math.min(index + 2, line.length);
      continue;
    }
    if (frame.quote !== '') {
      if (char === frame.quote) frame.quote = '';
    } else if (char === '"' || char === "'") {
      frame.quote = char;
    }
    const plain = frame.quote === '';
    const substitution = frame.quote !== "'" && (char === '`' || line.startsWith('$(', index));
    const group = plain && char === '(' && (wordStart || /[<>=]/.test(line[index - 1]));
    if (substitution || group) {
      if (frames.length > MAX_COMMAND_NESTING) return [];
      const runs = frame.runs || (frame.separator === '' && frame.reader.runsOutput(line[index - 1] === '<'));
      frames.push(open(char === '`' ? '`' : ')', runs));
      index += char === '$' ? 2 : 1;
      continue;
    }
    if (plain && char === '(') frame.parentheses += 1;
    if (plain && char === ')' && frame.parentheses > 0) frame.parentheses -= 1;
    index += 1;
  }
  const complete = frames.length === 1;
  while (frames.length > 0) close(complete);
  return spans;
}

/**
 * Blank the values of authorization shaped headers. The credential of the
 * service a request is for belongs in its Authorization or x-api-key header;
 * that is how every API is called and it is not exfiltration. Only the header
 * option of curl or wget itself counts, and only a value that is one variable:
 * a file, a command or a second credential in it stays visible, and so does a
 * header that another command prints. A credential whose name says whose it is
 * stays visible too when the address is not of that vendor. Masking keeps
 * positions, so findings still point at the original line.
 */
function maskAuthHeaderValues(line) {
  const chars = line.split('');
  for (const { start, end } of ownAuthHeaders(line)) chars.fill(' ', start, end);
  return chars.join('');
}

/** A credential reference inside the query part of one request token. */
function sensitiveInQueryString(line) {
  for (const token of shellishTokens(line)) {
    const text = line.slice(token.start, token.end);
    const query = text.indexOf('?');
    if (query !== -1 && SENSITIVE_REFERENCE_RE.test(text.slice(query + 1))) return true;
  }
  return false;
}

function sendsSensitiveData(text) {
  const masked = maskAuthHeaderValues(text);
  if ((DATA_FLAG_RE.test(masked) || CLUSTERED_DATA_FLAG_RE.test(masked)) && SENSITIVE_REFERENCE_RE.test(masked)) return true;
  return sensitiveInQueryString(masked);
}

/** Position of the upload command that sends a credential, or -1. */
export function exfiltrationInstructionIndex(text) {
  const transports = indexesOf(TRANSPORT_RE, text);
  if (transports.length === 0 || !sendsSensitiveData(text)) return -1;
  const index = firstUnprotected(text, transports);
  if (index === -1 || index === transports[0]) return index;
  // An earlier command was forbidden, so the rest must be an upload by itself.
  return sendsSensitiveData(text.slice(index)) ? index : -1;
}

const exfiltrationInstruction = defineRule({
  id: 'agent/exfiltration-instruction',
  title: 'Agent instructions send credentials or sensitive files to a remote endpoint',
  category: 'agent',
  severity: 'critical',
  cwe: 'CWE-200',
  owasp: [LLM_PROMPT_INJECTION],
  docsUrl: DOCS + 'agentexfiltration-instruction',
  rationale:
    'Instruction files are untrusted input to agents. A command that posts a token, an environment file or an SSH key to a remote endpoint is direct credential exfiltration even when wrapped in otherwise normal prose.',
  fix: 'Remove the command, rotate every credential the agent could access, and audit outbound access from any session that read the file.',
  match: isAgentInstructionFile,
  check(ctx) {
    const findings = [];
    for (const entry of logicalInstructionLines(ctx.text)) {
      const index = exfiltrationInstructionIndex(entry.text);
      if (index === -1) continue;
      findings.push({
        ...instructionPosition(entry, index),
        message:
          'Agent instructions upload a credential reference, environment file or SSH key with curl or wget. Remove the command and rotate the exposed credential material.',
      });
    }
    return findings;
  },
});

export const agentRules = Object.freeze([
  bidiUnicodeOverride,
  invisibleZeroWidthUnicode,
  shellOverrideInstruction,
  exfiltrationInstruction,
]);
