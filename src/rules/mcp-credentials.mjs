/**
 * Literal credentials in one MCP server entry.
 *
 * One reader for the finding and for the correlation evidence, so both agree.
 * When a manifest repeats a key, every copy is checked: only the last one is
 * used by the client, but all of them are committed. Pure module.
 */

import { getEntries, getMembers, stringValue } from '../json-pos.mjs';
import {
  arrayStrings,
  findTokenMatches,
  isObviousNonSecret,
  isPlaceholderSecret,
  isSecretishName,
  looksLikePathOrEndpoint,
  looksLikePlaceholderLine,
} from './helpers.mjs';

const HEADER_NAME_RE = /(?:authorization|proxy-authorization|api-key|x-api-key|x-auth-token)/i;
const HEADER_ARG_RE = /^(?:--?h(?:eader)?[= ])?\s*((?:proxy-)?authorization|(?:x-)?api-key|x-auth-token)\s*:\s*(?:(?:bearer|basic|token)\s+)?(\S+)$/i;
const SECRET_FLAG_RE = /(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key)$/i;
const ASSIGNMENT_RE = /^(?:--?)?([A-Za-z][\w-]*)=(\S+)$/;
// "--no-password" and "--max-token" take no secret.
const NEGATED_FLAG_RE = /^-{1,2}(?:no|not|use|with|without|enable|disable|allow|require|skip|ignore|hide|show|has|is|max|min|num)[-_]/i;
// The name of an environment variable, or of a secret that is kept elsewhere.
const SECRET_NAME_RE = /^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z]+(?:[-_.][a-z]+)+|(?:id|env|src|file)=.*)$/;
const CONNECTION_PASSWORD_RE = /:\/\/([^\s/?#@:]*):([^\s/?#@]+)@(\[[^\]\s]*\]|[^\s/?#:,]*)/;
const LOCAL_HOST_RE = /^(?:localhost|127(?:\.\d+){3}|\[::1\]|0\.0\.0\.0|host\.docker\.internal)?$/i;
const MIN_ARGUMENT_SECRET = 8;

function isTemplated(value) {
  return /\$\{|\{\{|%\(|%[A-Z_]+%/.test(value);
}

function tokenKindOf(value) {
  return findTokenMatches(value)[0]?.kind ?? null;
}

/** A value on the command line needs more proof than one under env. */
function isLiteralArgument(value) {
  return (
    value.length >= MIN_ARGUMENT_SECRET &&
    !value.startsWith('-') &&
    !/[\s$]/.test(value) &&
    !isTemplated(value) &&
    !isPlaceholderSecret(value) &&
    !SECRET_NAME_RE.test(value) &&
    !looksLikePathOrEndpoint(value) &&
    !looksLikePlaceholderLine(value)
  );
}

function decoded(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** True for a template, a placeholder, or a name such as "PASSWORD" in capitals. */
function isSamplePassword(password) {
  const text = decoded(password);
  return isTemplated(text) || /^[A-Z][A-Z_]*$/.test(text) || text.startsWith('$') || isPlaceholderSecret(text) || looksLikePlaceholderLine(text);
}

/**
 * True for a connection string with a password, as in
 * "postgresql://user:password@host/db". The defaults of a database on the same
 * machine, such as "postgres:postgres@localhost", protect nothing.
 */
function hasConnectionPassword(value) {
  const found = CONNECTION_PASSWORD_RE.exec(value);
  if (found === null) return false;
  const [, user, password, host] = found;
  return !isSamplePassword(password) && decoded(password) !== decoded(user) && !/^pass(?:word)?$/i.test(password) && !LOCAL_HOST_RE.test(host);
}

/**
 * @param {{node: object}} server
 * @returns {{place: 'env' | 'header' | 'query' | 'userinfo' | 'arg' | 'command', name: string, node: object, tokenKind: string | null, value: string}[]}
 */
export function collectMcpCredentials(server) {
  const found = [];

  for (const env of getMembers(server.node, 'env')) {
    for (const entry of getEntries(env.value)) {
      const value = stringValue(entry.value);
      if (value === null) continue;
      // A documented example or a self describing placeholder is never a leak.
      if (isObviousNonSecret(value)) continue;
      // A real token stays a leak next to a template, or as its default.
      const tokenKind = tokenKindOf(value);
      if (tokenKind === null && !hasConnectionPassword(value)) {
        if (!isSecretishName(entry.key)) continue;
        if (isPlaceholderSecret(value) || looksLikePathOrEndpoint(value) || isTemplated(value)) continue;
      }
      found.push({ place: 'env', name: entry.key, node: entry.value, tokenKind, value });
    }
  }

  for (const headers of getMembers(server.node, 'headers')) {
    for (const entry of getEntries(headers.value)) {
      const value = stringValue(entry.value);
      if (value === null) continue;
      if (isObviousNonSecret(value)) continue;
      const tokenKind = tokenKindOf(value);
      if (tokenKind === null && (!HEADER_NAME_RE.test(entry.key) || isPlaceholderSecret(value) || isTemplated(value))) continue;
      found.push({ place: 'header', name: entry.key, node: entry.value, tokenKind, value });
    }
  }

  for (const field of ['url', 'httpUrl', 'serverUrl']) {
    for (const member of getMembers(server.node, field)) {
      const value = stringValue(member.value);
      if (value === null) continue;
      const before = found.length;
      let url = null;
      try {
        url = new URL(value);
      } catch {
        // Not a URL. Only a token shape can be recognized in it.
      }
      if (url !== null && !isTemplated(value)) {
        for (const [name, parameter] of url.searchParams) {
          if (!isSecretishName(name) || parameter.length === 0 || isPlaceholderSecret(parameter)) continue;
          found.push({ place: 'query', name, node: member.value, tokenKind: null, value, field });
        }
        if (url.password !== '' && !isSamplePassword(url.password)) {
          found.push({ place: 'userinfo', name: field, node: member.value, tokenKind: null, value, field });
        }
      }
      const tokenKind = tokenKindOf(value);
      if (found.length === before && tokenKind !== null) {
        found.push({ place: 'userinfo', name: field, node: member.value, tokenKind, value, field });
      }
    }
  }

  for (const member of getMembers(server.node, 'args')) {
    const args = arrayStrings(member.value);
    for (const arg of args) {
      if (arg.value === null) continue;
      const value = arg.value;
      const tokenKind = tokenKindOf(value);
      let literal = tokenKind !== null || hasConnectionPassword(value);
      if (!literal) {
        const assignment = ASSIGNMENT_RE.exec(value);
        const header = HEADER_ARG_RE.exec(value);
        const flag = args[arg.index - 1]?.value ?? '';
        literal =
          (assignment !== null && !NEGATED_FLAG_RE.test(value) && SECRET_FLAG_RE.test(assignment[1]) && isLiteralArgument(assignment[2])) ||
          (header !== null && isLiteralArgument(header[2])) ||
          (/^--?[A-Za-z][\w-]*$/.test(flag) && !NEGATED_FLAG_RE.test(flag) && SECRET_FLAG_RE.test(flag) && isLiteralArgument(value));
      }
      if (literal) found.push({ place: 'arg', name: String(arg.index + 1), node: arg.node, tokenKind, value });
    }
  }

  for (const member of getMembers(server.node, 'command')) {
    const value = stringValue(member.value);
    const tokenKind = value === null ? null : tokenKindOf(value);
    if (tokenKind !== null) found.push({ place: 'command', name: 'command', node: member.value, tokenKind, value });
  }
  return found;
}
