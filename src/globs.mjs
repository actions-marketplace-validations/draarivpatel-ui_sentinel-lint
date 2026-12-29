/**
 * Tiny dependency-free glob matcher.
 *
 * Supported syntax:
 *   **        any characters, including slashes
 *   two stars followed by a slash: zero or more leading directories
 *   *         any characters except a slash
 *   ?         exactly one character except a slash
 *   {a,b}     alternation
 *   [abc]     character class
 *
 * A pattern without a slash matches at any depth, exactly like minimatch.
 * All paths are normalized to forward slashes before matching.
 */

const cache = new Map();

function escapeRegExpChar(char) {
  return char.replace(/[.+^${}()|[\]\\]/g, '\\$&');
}

function splitBraceAlternatives(text) {
  const parts = [];
  let start = 0;
  let inClass = false;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === '[' && !inClass) inClass = true;
    else if (char === ']' && inClass) inClass = false;
    else if (char === ',' && !inClass) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function compileGlobBody(source, pattern) {
  let out = '';
  let index = 0;

  while (index < source.length) {
    const char = source[index];

    if (char === '*') {
      if (source[index + 1] === '*') {
        if (source[index + 2] === '/') {
          out += '(?:[^/]+/)*';
          index += 3;
        } else {
          out += '.*';
          index += 2;
        }
      } else {
        out += '[^/]*';
        index += 1;
      }
      continue;
    }

    if (char === '?') {
      out += '[^/]';
      index += 1;
      continue;
    }

    if (char === '{') {
      const end = source.indexOf('}', index + 1);
      if (end === -1) throw new SyntaxError(`unbalanced "{" in glob pattern: ${pattern}`);
      const alternatives = splitBraceAlternatives(source.slice(index + 1, end)).map((part) =>
        compileGlobBody(part, pattern)
      );
      out += '(?:' + alternatives.join('|') + ')';
      index = end + 1;
      continue;
    }

    if (char === '[') {
      const end = source.indexOf(']', index + 1);
      if (end === -1) throw new SyntaxError(`unbalanced "[" in glob pattern: ${pattern}`);
      let body = source.slice(index + 1, end).replace(/\\/g, '\\\\');
      if (body.startsWith('!')) body = '^' + body.slice(1);
      out += '[' + body + ']';
      index = end + 1;
      continue;
    }

    out += escapeRegExpChar(char);
    index += 1;
  }

  return out;
}

/**
 * Convert a glob pattern into an anchored RegExp.
 * @param {string} pattern
 * @returns {RegExp}
 */
export function globToRegExp(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0) {
    throw new TypeError('glob pattern must be a non-empty string');
  }

  let source = pattern.replace(/\\/g, '/');
  if (source.startsWith('./')) source = source.slice(2);
  if (source.startsWith('/')) source = source.slice(1);
  if (!source.includes('/')) source = '**/' + source;

  return new RegExp('^' + compileGlobBody(source, pattern) + '$');
}

function normalizePath(filePath) {
  let normalized = String(filePath);
  if (normalized.includes('\\')) normalized = normalized.replace(/\\/g, '/');
  if (normalized.startsWith('./')) normalized = normalized.slice(2);
  return normalized;
}

/**
 * True when a normalized path matches. Plain text at the end of a pattern, such as
 * ".py", has to end the path as well. Most paths fail there, without the expression.
 */
function matchesNormalized(normalized, pattern) {
  let glob = cache.get(pattern);
  if (glob === undefined) {
    const regexp = globToRegExp(pattern);
    glob = { regexp, ending: pattern.split(/[*?{}[\]/\\]/).at(-1) };
    cache.set(pattern, glob);
  }
  return normalized.endsWith(glob.ending) && glob.regexp.test(normalized);
}

/**
 * Test a repository relative path against a glob pattern.
 * @param {string} filePath
 * @param {string} pattern
 * @returns {boolean}
 */
export function matchesGlob(filePath, pattern) {
  return matchesNormalized(normalizePath(filePath), pattern);
}

/**
 * True when at least one pattern matches.
 * @param {string} filePath
 * @param {Iterable<string>} patterns
 * @returns {boolean}
 */
export function matchesAnyGlob(filePath, patterns) {
  const normalized = normalizePath(filePath);
  for (const pattern of patterns) {
    if (matchesNormalized(normalized, pattern)) return true;
  }
  return false;
}

/**
 * Throw when a pattern cannot be parsed. Used by config validation.
 * @param {string} pattern
 */
export function assertValidGlob(pattern) {
  globToRegExp(pattern);
}
