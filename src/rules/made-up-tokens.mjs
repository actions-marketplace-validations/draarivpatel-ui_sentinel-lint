/**
 * Tokens that nobody can have been given. Only the token itself decides, never the name of
 * a file, a folder or a variable: real keys end up in tests and examples too.
 */

// Printed as examples by the services themselves, so everybody has them.
const PUBLISHED_EXAMPLES = new Set([
  // https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
  ['gho', '16C7e42F292c6912E7710c838347Ae178B4a'].join('_'),
  // https://docs.slack.dev/reference/methods/oauth.v2.access
  ['xoxb', '17653672481', '19874698323', 'pdFZKVeTuE8sk7oOcBrzbqgy'].join('-'),
  // https://cloud.google.com/docs/authentication/api-keys
  ['AIza', 'SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe'].join(''),
  // https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
  ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
  // The Ed25519 key of https://www.rfc-editor.org/rfc/rfc8410#section-10.3
  'MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC',
]);

const TOKEN_PREFIX_RE = /^(?:AKIA|AIza|gh[pousr]_|github_pat_|npm_|hf_|napi_|npg_|xox[baprs]-|[sr]k_live_|sk-(?:ant-)?(?:(?:api|admin|proj|svcacct)\d*-)?)/;
const MIN_BODY = 10;
const MIN_RUN = 4;
const WORDS_RE = /^[a-z]{1,15}(?:[-_][a-z]{1,15})+$/;
// Their real tokens always hold digits, and never are words with a hyphen between them.
const NEVER_WORDS_RE = /^(?:xox[baprs]-|sk-ant-|github_pat_)/;

/** 0 for the same character, 1 for the next one and -1 for the one before, also from 9 to 0. */
function stepBetween(left, right) {
  if (left === right) return 0;
  if (left + right === '90' || left + right === 'za') return 1;
  const step = right.charCodeAt(0) - left.charCodeAt(0);
  return Math.abs(step) === 1 && /^(?:[a-z]{2}|[0-9]{2})$/.test(left + right) ? step : null;
}

/** True for "abcdef123456" and "aaaaaaaa": only runs of four and more, the last one may be cut. */
function isMadeOfRuns(value) {
  const text = value.toLowerCase();
  let start = 0;
  while (start < text.length) {
    let end = start + 1;
    const step = end < text.length ? stepBetween(text[start], text[end]) : null;
    if (step !== null) while (end < text.length && stepBetween(text[end - 1], text[end]) === step) end += 1;
    if (end < text.length && end - start < MIN_RUN) return false;
    start = end;
  }
  return true;
}

const KEY_HEADER_RE = /^-----BEGIN ([A-Z ]+)-----$/;
// No private key is shorter: the number of an Ed25519 or P-256 key alone takes 43 characters.
const SHORTEST_KEY = 40;
const LONGEST_SHORT_KEY = 400;
const KEY_TEXT_RE = /[A-Za-z0-9+/=]/g;
const PEM_BLOCK_EDGE_RE = /-----(BEGIN|END) [A-Z0-9 ]+-----/g;

/**
 * True when a text has a run outside of its PEM blocks that can be the key of a block, as
 * in `"BEGIN...KEY...END".replace("KEY", body)`. A hexadecimal number is no such key.
 */
function hasLooseKey(text) {
  const isKey = (part) => (part.match(/[A-Za-z0-9+/=]{40,}/g) ?? []).some((run) => /[0-9+]/.test(run) && !/^[0-9a-f]+$/i.test(run));
  let outsideFrom = 0;
  for (const edge of text.matchAll(PEM_BLOCK_EDGE_RE)) {
    if (edge[1] === 'BEGIN' && outsideFrom !== -1) {
      if (isKey(text.slice(outsideFrom, edge.index))) return true;
      outsideFrom = -1;
    } else if (edge[1] === 'END') outsideFrom = edge.index + edge[0].length;
  }
  return outsideFrom !== -1 && isKey(text.slice(outsideFrom));
}

/** True when the block that starts with this header is closed and holds no key. */
function isBlockWithoutKey(text, start, header) {
  const from = start + header.length;
  const block = text.slice(from, from + LONGEST_SHORT_KEY);
  const end = block.indexOf(`-----END ${KEY_HEADER_RE.exec(header)[1]}-----`);
  if (end === -1) return false;
  // Line breaks can be written as \n, and a placeholder as <private key>.
  const body = block.slice(0, end).replace(/\\+[nrt]/g, '\n').replace(/<[A-Za-z _-]{1,80}>/g, ' ');
  const letters = (body.match(KEY_TEXT_RE) ?? []).join('');
  if (PUBLISHED_EXAMPLES.has(letters)) return true;
  // Anything else, such as a quote or ${name}, can bring the key in from another place.
  if (/[^A-Za-z0-9+/=\s.\u2026*[\]_-]/.test(body)) return false;
  return letters.length < SHORTEST_KEY || (isMadeOfRuns(letters) && !/\s/.test(body.trim()));
}

/**
 * A check for the token matches of one text. True means that the shape of the match shows
 * that somebody made it up, or that it is a published example.
 * @param {string} text
 * @returns {(match: {value: string, index: number}) => boolean}
 */
export function madeUpTokenCheck(text) {
  let looseKey;
  return ({ value, index }) => {
    if (KEY_HEADER_RE.test(value)) return isBlockWithoutKey(text, index, value) && !(looseKey ??= hasLooseKey(text));
    if (PUBLISHED_EXAMPLES.has(value)) return true;
    const body = value.replace(TOKEN_PREFIX_RE, '');
    if (NEVER_WORDS_RE.test(value) && WORDS_RE.test(body)) return true;
    const letters = body.replace(/[-_]/g, '');
    return letters.length >= MIN_BODY && isMadeOfRuns(letters);
  };
}
