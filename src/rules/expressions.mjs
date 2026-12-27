/**
 * GitHub expression reader shared by every workflow rule.
 *
 * The same value can be written in many ways: letter case is ignored,
 * `a.b`, `a['b']` and `(a).b` are equal, `fromJSON(toJSON(a)).b` is `a.b`, and
 * `env.NAME` and `matrix.NAME` stand for values available to the step. This module parses
 * the expression once and reduces it to context paths, so rules compare paths
 * and never spellings.
 *
 * Pure module: it evaluates nothing and performs no I/O.
 */

import { expressionEnds } from './yaml-reader.mjs';

const MAX_EXPRESSION_DEPTH = 100;
const ANY = '*';
const INDEX = '#';
const UNKNOWN = '?';

// Event fields that an outside contributor writes.
const TEXT_FIELDS = new Set(['title', 'body', 'message', 'email', 'page_name', 'head_branch', 'display_title']);
const MULTILINE_FIELDS = new Set(['body', 'message']);
// Event objects that contain at least one of those fields.
const EVENT_OBJECTS = new Set([
  'issue', 'comment', 'pull_request', 'review', 'discussion', 'answer', 'commits', 'head_commit', 'pages',
  'workflow_run', 'check_run', 'check_suite', 'release', 'milestone', 'inputs', 'client_payload', 'changes', UNKNOWN, ANY,
]);
const NESTED_OBJECTS = new Set(['head', 'author', 'committer', 'head_commit', 'pull_request', INDEX, ANY]);
// These return a boolean or a hash, never the text they were given.
const DETACHED_FUNCTIONS = new Set([
  'contains', 'startswith', 'endswith', 'success', 'failure', 'always', 'cancelled', 'hashfiles',
]);

const MAX_PATH_SEGMENTS = 64;
// "(a || b || ...).c.d" extends every path by every property. No expression
// that a person writes needs more steps than this for each of its tokens.
const MAX_STEPS_PER_TOKEN = 2;
// Visiting a matrix variant is a small lookup, and an axis can have many values.
const MATRIX_NODES_PER_STEP = 16;
// GitHub refuses a longer expression, so only the names in it are looked at.
const MAX_EXPRESSION_LENGTH = 21_000;

/** Env values visible at one level of a workflow, with the levels around it. */
class EnvScope {
  constructor(parent = null, matrix = parent?.matrix) {
    this.parent = parent;
    this.matrix = matrix;
    this.values = new Map();
    this.untrusted = parent !== null && parent.untrusted;
    this.multiline = parent !== null && parent.multiline;
  }

  get(name) {
    return this.values.get(name) ?? this.parent?.get(name);
  }

  set(name, value) {
    this.values.set(name, value);
    this.untrusted ||= value.untrusted;
    this.multiline ||= value.multiline;
  }
}

/** Scope without any env values, used outside a step. */
export const EMPTY_SCOPE = new EnvScope();

class ExpressionError extends Error {}
class ExpressionLimitError extends ExpressionError {}

function tokenize(text) {
  const tokens = [];
  const pattern = /\s+|'((?:[^']|'')*)'|([A-Za-z_][A-Za-z0-9_-]*)|([-+]?(?:0x[0-9a-fA-F]+|\.?[0-9][0-9A-Za-z.+-]*))|(&&|\|\||[=!<>]=|[()[\].,!<>*])/y;
  while (pattern.lastIndex < text.length) {
    const at = pattern.lastIndex;
    const match = pattern.exec(text);
    if (match === null) throw new ExpressionError(`unexpected character at ${at}`);
    if (match[1] !== undefined) tokens.push({ type: 'string', value: match[1].replace(/''/g, "'") });
    else if (match[2] !== undefined) tokens.push({ type: 'name', value: match[2].toLowerCase() });
    else if (match[3] !== undefined) tokens.push({ type: 'number', value: match[3] });
    else if (match[4] !== undefined) tokens.push({ type: match[4], value: match[4] });
  }
  return tokens;
}

/** True when the path names text that an outside contributor controls. */
export function isUntrustedPath(path) {
  if (path[0] === 'inputs') return path.length >= 2;
  if (path[0] !== 'github') return false;
  if (path[1] === 'head_ref' || path[1] === UNKNOWN) return true;
  // "github.*" lists head_ref too, and "github.*.issue" can only be the event.
  if (path[1] === ANY && path.length === 2) return true;
  if ((path[1] !== 'event' && path[1] !== ANY) || path.length < 3) return false;
  if (path[2] === 'inputs' || path[2] === 'client_payload') return true;
  for (let index = 3; index < path.length; index += 1) {
    if (TEXT_FIELDS.has(path[index])) return true;
    if (path[index - 1] === 'head' && index >= 4 && (path[index] === 'ref' || path[index] === 'label')) return true;
    // The name in a commit, and the default branch of the fork.
    if (path[index] === 'name' && (path[index - 1] === 'author' || path[index - 1] === 'committer')) return true;
    if (path[index] === 'default_branch' && path[index - 2] === 'head') return true;
  }
  const last = path[path.length - 1];
  return path.length >= 4 && (last === UNKNOWN || last === ANY) && isUntrustedObject(path.slice(0, -1));
}

/** True when serializing the object at this path would print untrusted text. */
export function isUntrustedObject(path) {
  if (path[0] === 'inputs') return path.length === 1;
  if (path[0] !== 'github') return false;
  if (path.length === 1) return true;
  if (path[1] !== 'event' && path[1] !== ANY) return false;
  if (path.length === 2) return true;
  return EVENT_OBJECTS.has(path[2]) && path.slice(3).every((segment) => NESTED_OBJECTS.has(segment));
}

function isMultilinePath(path) {
  if (path[0] === 'inputs' || path[2] === 'inputs') return false;
  return path[2] === 'client_payload' || path.some((segment, index) => index >= 3 && (MULTILINE_FIELDS.has(segment) || segment === UNKNOWN || segment === ANY));
}

const NOTHING = Object.freeze({ refs: [], tainted: false, multiline: false });

function union(values) {
  if (values.length === 1) return values[0];
  return {
    refs: values.flatMap((value) => value.refs),
    tainted: values.some((value) => value.tainted),
    multiline: values.some((value) => value.multiline),
  };
}

/** Parse and reduce one expression, without its "${{" and "}}". */
function evaluate(text, scope) {
  if (text.length > MAX_EXPRESSION_LENGTH) throw new ExpressionError('expression is too long');
  const tokens = tokenize(text);
  const mentions = [];
  let index = 0;
  let depth = 0;
  let picks = false;
  let steps = 100 + tokens.length * MAX_STEPS_PER_TOKEN;

  /** Count work on paths, which can grow faster than the text. */
  const spend = (count) => {
    steps -= count;
    if (steps < 0) throw new ExpressionLimitError('expression is too large');
  };
  const peek = (type) => tokens[index]?.type === type;
  const accept = (type) => {
    if (!peek(type)) return false;
    index += 1;
    return true;
  };
  const expect = (type) => {
    if (!accept(type)) throw new ExpressionError(`expected ${type}`);
  };

  /** A value used as text: named env values and serialized objects lose their path. */
  function asText(value) {
    let { tainted, multiline } = value;
    for (const ref of value.refs) {
      const scoped =
        ref.path[0] === 'env' ? envValue(ref.path, ref.json) :
        ref.path[0] === 'matrix' ? matrixValue(ref.path, ref.json) :
        undefined;
      if (scoped?.untrusted === true) tainted = true;
      if (scoped?.multiline === true) multiline = true;
      if (isUntrustedPath(ref.path)) {
        tainted = true;
        multiline ||= isMultilinePath(ref.path);
      }
      if (ref.json && isUntrustedObject(ref.path)) {
        tainted = true;
        multiline = true;
      }
    }
    return { refs: [], tainted, multiline };
  }

  function envValue(path, json) {
    if (path.length === 1) return json ? scope : undefined;
    return path[1] === UNKNOWN || path[1] === ANY ? scope : scope.get(path[1]);
  }

  function matrixValue(path, json) {
    const matrix = scope.matrix;
    if (matrix === undefined) return undefined;
    if (path.length === 1) return json ? matrix : undefined;
    if (path[1] === UNKNOWN || path[1] === ANY) return matrix;
    const root = matrix.keys.get(String(path[1]));
    if (root === undefined) return undefined;

    let values = new Set([root]);
    for (const property of path.slice(2)) {
      if (property === UNKNOWN || property === ANY) break;
      const matching = new Set();
      for (const value of values) {
        // Job combinations can share an aliased object. Walk each variant once per property.
        spend((value.variants?.length ?? 1) / MATRIX_NODES_PER_STEP);
        if (value.variants !== undefined) {
          for (const variant of value.variants) values.add(variant);
          continue;
        }
        // A scalar expression can supply a structure whose fields are unknown.
        let child = value;
        if (value.properties !== undefined) child = value.properties.get(String(property));
        else if (value.items !== undefined) child = typeof property === 'number' ? value.items[property] : undefined;
        if (child != null) matching.add(child);
      }
      if (matching.size === 0) return undefined;
      values = matching;
    }
    return { untrusted: true, multiline: [...values].some((value) => value.multiline) };
  }

  function call(name) {
    const args = [];
    while (!accept(')')) {
      args.push(parseOr());
      if (!peek(')')) expect(',');
    }
    if (DETACHED_FUNCTIONS.has(name)) return NOTHING;
    const value = args.length === 0 ? NOTHING : union(args);
    spend(value.refs.length);
    if (name === 'tojson') {
      // What toJSON already made is a string. fromJSON gives that string back.
      const text = asText({ ...value, refs: value.refs.filter((ref) => ref.json) });
      return { ...text, refs: value.refs.filter((ref) => !ref.json).map((ref) => ({ ...ref, json: true })) };
    }
    if (name === 'fromjson') {
      const text = asText({ ...value, refs: value.refs.filter((ref) => !ref.json) });
      return { ...text, refs: value.refs.filter((ref) => ref.json).map((ref) => ({ ...ref, json: false })) };
    }
    const text = asText(value);
    // "format" and "join" build a string. Any other function can hand back an
    // object it was given, as "case" does, so its properties are still followed.
    return name === 'format' || name === 'join' ? text : { ...text, refs: value.refs };
  }

  function step(value, segment, matrixSegment = segment) {
    spend(value.refs.length);
    return {
      ...value,
      refs: value.refs.filter((ref) => !ref.json).map((ref) =>
        ref.path.length >= MAX_PATH_SEGMENTS ? ref : { path: [...ref.path, ref.path[0] === 'matrix' ? matrixSegment : segment], json: false }),
    };
  }

  function parsePrimary() {
    const token = tokens[index];
    if (token === undefined) throw new ExpressionError('unexpected end');
    index += 1;
    let value;
    let known = false;
    if (token.type === '(') {
      known = true;
      value = parseOr();
      expect(')');
    } else if (token.type === 'string' || token.type === 'number') {
      return NOTHING;
    } else if (token.type === 'name') {
      value = accept('(') ? call(token.value) : { refs: [{ path: [token.value], json: false }], tainted: false, multiline: false };
    } else {
      throw new ExpressionError(`unexpected ${token.type}`);
    }

    for (;; known = false) {
      if (accept('.')) {
        if (accept('*')) value = step(value, ANY);
        else if (peek('name')) value = step(value, tokens[index++].value);
        else throw new ExpressionError('expected a property name');
      } else if (accept('[')) {
        const literal = tokens[index];
        if (tokens[index + 1]?.type === ']' && (literal.type === 'string' || literal.type === 'number' || literal.type === '*')) {
          index += 1;
          const segment = literal.type === 'string' ? literal.value.toLowerCase() : literal.type === '*' ? ANY : INDEX;
          value = step(value, segment, literal.type === 'number' ? Number(literal.value) : segment);
        } else {
          if (asText(parseOr()).tainted) picks = true;
          value = step(value, UNKNOWN);
        }
        expect(']');
      } else {
        break;
      }
    }
    // What stands inside parentheses was already listed there.
    if (!known) for (const ref of value.refs) mentions.push(ref.path);
    return value;
  }

  function parseUnary() {
    let negated = false;
    while (accept('!')) negated = true;
    const value = parsePrimary();
    return negated ? NOTHING : value;
  }

  function parseComparison() {
    let value = parseUnary();
    while (['==', '!=', '<', '<=', '>', '>='].includes(tokens[index]?.type)) {
      index += 1;
      parseUnary();
      value = NOTHING;
    }
    return value;
  }

  function parseAnd() {
    let value = parseComparison();
    // "a && b" is b, or a when a is empty, so only b can carry text.
    while (accept('&&')) value = parseComparison();
    return value;
  }

  function parseOr() {
    depth += 1;
    if (depth > MAX_EXPRESSION_DEPTH) throw new ExpressionError('expression is nested too deeply');
    const values = [parseAnd()];
    while (accept('||')) values.push(parseAnd());
    depth -= 1;
    const value = union(values);
    if (values.length > 1) spend(value.refs.length);
    return value;
  }

  if (tokens.length === 0) return { mentions, tainted: false, multiline: false };
  const value = asText(parseOr());
  if (index < tokens.length) throw new ExpressionError('unexpected text after the expression');
  return { mentions, tainted: value.tainted, multiline: value.multiline, picks };
}

/** Paths named in text that is not a valid expression, so a typo hides nothing. */
function looseMentions(text) {
  const compact = text.toLowerCase().replace(/\s+/g, '');
  return (compact.match(/[a-z_][a-z0-9_-]*(?:\.[a-z0-9_*-]+|\[[^\][]*\])*/g) ?? []).map((name) =>
    name
      .replace(/\[(?:'([^']*)'|(\d+)|\*|[^\]]*)\]/g, (match, key, number) =>
        key !== undefined ? `.${key}` : number !== undefined ? `.${INDEX}` : `.${ANY}`)
      .split('.'),
  );
}

/**
 * Describe what one expression can print.
 *
 * `untrusted` keeps the documented meaning of the rules: the expression reads
 * a field that an outside contributor controls, or it prints such a field
 * through a serialized object or an env value. `prints` is narrower: the text
 * itself can come out, which "contains(github.event.issue.title, 'x')" cannot
 * do. `reaches` adds an index such as "secrets[inputs.name]", where the outsider
 * picks which value comes out. `paths` lists every context path it reads, with env values replaced by
 * the paths behind them.
 */
export function describeExpression(expression, scope = EMPTY_SCOPE) {
  const text = String(expression);
  let result;
  try {
    result = evaluate(text, scope);
  } catch (error) {
    if (!(error instanceof ExpressionError)) throw error;
    // Nobody writes an expression over the limit, so it counts as untrusted.
    const limit = error instanceof ExpressionLimitError;
    result = { mentions: looseMentions(text), tainted: limit, multiline: limit, loose: true };
  }
  const untrusted = result.mentions.filter(isUntrustedPath);
  const prints = result.tainted || (result.loose === true && untrusted.length > 0);
  const paths = [];
  for (const path of result.mentions) {
    paths.push(path);
    const entry = path[0] === 'env' && path.length > 1 ? scope.get(path[1]) : undefined;
    if (entry !== undefined) paths.push(...entry.paths);
  }
  return {
    untrusted: untrusted.length > 0 || result.tainted,
    prints,
    reaches: prints || result.picks === true,
    multiline: untrusted.some(isMultilinePath) || result.multiline,
    paths,
  };
}

/** Every "${{ ... }}" in decoded text, with offsets into that text. */
export function findExpressions(text) {
  const found = [];
  const expressionEnd = expressionEnds(text);
  let index = text.indexOf('${{');
  while (index !== -1) {
    let end = expressionEnd(index);
    if (end === -1) {
      // Quotes that do not pair up. Fall back to the first closing braces.
      const close = text.indexOf('}}', index + 3);
      if (close === -1) break;
      end = close + 2;
    }
    found.push({ text: text.slice(index + 3, end - 2), start: index, end });
    index = text.indexOf('${{', end);
  }
  return found;
}

/** Make tainted matrix keys available only to steps within this job. */
export function withMatrixScope(parent, keys) {
  if (keys.size === 0) return parent;
  const multiline = [...keys.values()].some((value) => value.multiline);
  return new EnvScope(parent, { keys, untrusted: true, multiline });
}

/**
 * Add one env mapping to the scope around it. A level reads the levels outside
 * it but not itself, which is how the runner evaluates them.
 * @param {EnvScope} parent
 * @param {{name: string, value: string}[]} entries
 */
export function nestScope(parent, entries) {
  if (entries.length === 0) return parent;
  const scope = new EnvScope(parent);
  for (const entry of entries) {
    const described = findExpressions(entry.value).map((found) => describeExpression(found.text, parent));
    scope.set(entry.name.toLowerCase(), {
      value: entry.value,
      // An env value that is only true or false carries no text to later steps.
      untrusted: described.some((item) => item.prints),
      multiline: described.some((item) => item.multiline),
      paths: described.flatMap((item) => item.paths).slice(0, MAX_PATH_SEGMENTS),
    });
  }
  return scope;
}
