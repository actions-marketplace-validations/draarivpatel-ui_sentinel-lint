/**
 * Positional YAML reader shared by every rule that looks at YAML.
 *
 * It reads the whole language that GitHub Actions and Compose accept: block
 * and flow collections, explicit keys, every scalar style with its escapes and
 * folding, anchors, aliases, tags and several documents. Each scalar keeps a
 * map from its decoded text back to the source, so a finding inside a folded
 * or escaped value still points at the right line and column.
 *
 * It never throws. Text that is not valid YAML is recorded in `errors` and the
 * reader continues on the next line, so one broken line cannot hide the rest
 * of a file. Input over the size or depth limits sets `truncated`.
 *
 * Pure module: no file system, process or network access.
 */

export const MAX_YAML_DEPTH = 200;
const MAX_ERRORS = 20;

const TAB = 9;
const SPACE = 32;
const HASH = 35;
const DASH = 45;
const COLON = 58;
const QUESTION = 63;

const DOUBLE_QUOTED_ESCAPES = new Map([
  ['0', '\u0000'],
  ['a', '\u0007'],
  ['b', '\b'],
  ['t', '\t'],
  ['\t', '\t'],
  ['n', '\n'],
  ['v', '\v'],
  ['f', '\f'],
  ['r', '\r'],
  ['e', '\u001b'],
  [' ', ' '],
  ['"', '"'],
  ['/', '/'],
  ['\\', '\\'],
  ['N', '\u0085'],
  ['_', '\u00a0'],
  ['L', '\u2028'],
  ['P', '\u2029'],
]);

function isBreakCode(code) {
  // YAML 1.2 keeps the last three as text. The parsers of the GitHub runner (YamlDotNet) and Docker Compose (go-yaml)
  // still end a line there, so what follows is active.
  return code === 10 || code === 13 || code === 0x85 || code === 0x2028 || code === 0x2029;
}

function isBlankCode(code) {
  return code === SPACE || code === TAB;
}

function isFlowIndicator(char) {
  return char === ',' || char === '[' || char === ']' || char === '{' || char === '}';
}

/** Index of the first number in an ascending list that is not below `least`. */
export function firstAtLeast(numbers, least) {
  let low = 0;
  let high = numbers.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (numbers[middle] < least) low = middle + 1;
    else high = middle;
  }
  return low;
}

/**
 * Find where the GitHub expressions of a text end. The returned function takes
 * the offset of a "${{" and gives the offset after its "}}", or -1. A single
 * quoted string may hold "}}", so the quotes decide where it ends. The text is
 * read once, so many expressions that never close stay cheap.
 */
export function expressionEnds(text) {
  let quotes = null;
  let closings = null;
  return (start) => {
    if (quotes === null) {
      quotes = [];
      // "}}" after an even and after an odd number of quotes.
      closings = [[], []];
      for (let index = 0; index < text.length; index += 1) {
        const char = text[index];
        if (char === "'") quotes.push(index);
        else if (char === '}' && text[index + 1] === '}') closings[quotes.length % 2].push(index);
      }
    }
    const from = start + 3;
    const candidates = closings[firstAtLeast(quotes, from) % 2];
    const close = candidates[firstAtLeast(candidates, from)];
    return close === undefined ? -1 : close + 2;
  };
}

/** Offset to 1-based line and column lookup. Lines end at "\n", as in git. */
function createLineIndex(text) {
  const starts = [0];
  for (let index = text.indexOf('\n'); index !== -1; index = text.indexOf('\n', index + 1)) starts.push(index + 1);
  return (offset) => {
    const bounded = Math.max(0, Math.min(offset, text.length));
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if (starts[middle] <= bounded) low = middle;
      else high = middle - 1;
    }
    return { line: low + 1, column: bounded - starts[low] + 1 };
  };
}

/** Collects decoded text together with the source offset of every piece. */
class TextBuilder {
  constructor() {
    this.pieces = [];
    this.length = 0;
    this.runs = [];
  }

  add(value, source, linear = true) {
    if (value.length === 0) return;
    this.pieces.push(value);
    this.runs.push({ start: this.length, end: this.length + value.length, source, linear });
    this.length += value.length;
  }
}

/** Follow an alias to the node it stands for. */
export function resolveNode(node) {
  let current = node;
  for (let hops = 0; current !== null && current !== undefined && current.kind === 'alias'; hops += 1) {
    if (hops > 16) return null;
    current = current.target;
  }
  return current ?? null;
}

/** Decoded text of a scalar or of an alias to one. An alias without an anchor reads as plain text. */
export function scalarNode(node) {
  const resolved = resolveNode(node);
  if (resolved === null) return node?.kind === 'alias' ? node.fallback : null;
  return resolved.kind === 'scalar' ? resolved : null;
}

/**
 * Text of a scalar in lower case. Aliases can name one long scalar thousands
 * of times, so the result stays with the node.
 */
export function lowerText(node) {
  if (node === null) return undefined;
  node.lower ??= node.value.toLowerCase();
  return node.lower;
}

/** The same without blanks around it. */
export function lowerWord(node) {
  if (node === null) return undefined;
  node.word ??= lowerText(node).trim();
  return node.word;
}

/** Source offset of one decoded character. */
export function scalarOffset(node, index) {
  const runs = node.runs;
  if (runs.length === 0) return node.start;
  let low = 0;
  let high = runs.length - 1;
  while (low < high) {
    const middle = (low + high + 1) >> 1;
    if (runs[middle].start <= index) low = middle;
    else high = middle - 1;
  }
  const run = runs[low];
  return run.linear ? run.source + Math.min(index, run.end) - run.start : run.source;
}

/** Entries of a mapping whose key reads as `name`, ignoring letter case. */
export function mapEntries(node, name) {
  const map = resolveNode(node);
  if (map === null || map.kind !== 'map') return [];
  const wanted = name.toLowerCase();
  return map.entries.filter((entry) => lowerText(scalarNode(entry.key)) === wanted);
}

/** Visit every mapping entry in the file once, in source order. Aliases are not followed. */
export function visitEntries(yaml, visit) {
  const stack = [...yaml.strays].reverse().concat([...yaml.documents].reverse());
  while (stack.length > 0) {
    const node = stack.pop();
    if (node.kind === 'map') {
      for (let index = node.entries.length - 1; index >= 0; index -= 1) {
        stack.push(node.entries[index].value, node.entries[index].key);
      }
      for (const entry of node.entries) visit(entry, node);
    } else if (node.kind === 'seq') {
      for (let index = node.items.length - 1; index >= 0; index -= 1) stack.push(node.items[index]);
    }
  }
}

class FlowError extends Error {}

/**
 * Read YAML text.
 *
 * @param {string} input
 * @param {{maxCharacters?: number, maxLines?: number}} [options]
 * @returns {{documents: object[], strays: object[], anchors: object[], errors: object[], truncated: boolean, nodes: number, position: (offset: number) => {line: number, column: number}}}
 */
export function readYaml(input, options = {}) {
  let text = String(input);
  let truncated = false;
  if (options.maxCharacters !== undefined && text.length > options.maxCharacters) {
    text = text.slice(0, options.maxCharacters);
    truncated = true;
  }
  if (options.maxLines !== undefined) {
    let cut = -1;
    for (let line = 0; line < options.maxLines; line += 1) {
      cut = text.indexOf('\n', cut + 1);
      if (cut === -1) break;
    }
    if (cut !== -1 && cut + 1 < text.length) {
      text = text.slice(0, cut);
      truncated = true;
    }
  }

  const documents = [];
  const strays = [];
  const anchors = [];
  const byName = new Map();
  const errors = [];
  const position = createLineIndex(text);
  const expressionEnd = expressionEnds(text);
  const size = text.length;
  // Text that has to be read a second time after a failed quote or flow
  // collection. The budget keeps crafted input linear, and is generous for
  // files of an ordinary size.
  let retryBudget = size + 50000;
  // Scalars with their runs, sequences and mappings that were made: a measure for the memory of the tree.
  let nodes = 0;
  let pos = 0;
  let lineStart = 0;
  let depth = 0;

  function fail(message, offset) {
    if (errors.length < MAX_ERRORS) errors.push({ message, offset, ...position(offset) });
  }

  function atBlankOrEnd(index) {
    if (index >= size) return true;
    const code = text.charCodeAt(index);
    return isBlankCode(code) || isBreakCode(code);
  }

  function takeBreak() {
    pos += text.charCodeAt(pos) === 13 && text.charCodeAt(pos + 1) === 10 ? 2 : 1;
    lineStart = pos;
  }

  function skipBlanks() {
    while (pos < size && isBlankCode(text.charCodeAt(pos))) pos += 1;
  }

  function skipLine() {
    while (pos < size && !isBreakCode(text.charCodeAt(pos))) pos += 1;
  }

  function atComment() {
    return text.charCodeAt(pos) === HASH && (pos === lineStart || isBlankCode(text.charCodeAt(pos - 1)));
  }

  /** Skip blanks, comments and line breaks. True when a line break was crossed. */
  function skipToToken() {
    let crossed = false;
    for (;;) {
      skipBlanks();
      if (pos >= size) return crossed;
      if (atComment()) skipLine();
      if (pos >= size) return crossed;
      if (!isBreakCode(text.charCodeAt(pos))) return crossed;
      takeBreak();
      crossed = true;
    }
  }

  function atMarker() {
    if (pos !== lineStart) return false;
    return (text.startsWith('---', pos) || text.startsWith('...', pos)) && atBlankOrEnd(pos + 3);
  }

  function atIndicator(code) {
    return text.charCodeAt(pos) === code && atBlankOrEnd(pos + 1);
  }

  function firstOnLine() {
    for (let index = lineStart; index < pos; index += 1) {
      if (!isBlankCode(text.charCodeAt(index))) return false;
    }
    return true;
  }

  function emptyNode(offset) {
    nodes += 1;
    return { kind: 'scalar', style: 'empty', value: '', runs: [], start: offset, end: offset };
  }

  function finishScalar(style, builder, start, end) {
    nodes += 1 + builder.runs.length;
    return { kind: 'scalar', style, value: builder.pieces.join(''), runs: builder.runs, start, end };
  }

  function attach(node, properties) {
    if (properties === null) return node;
    if (properties.tag !== null) node.tag = properties.tag;
    if (properties.anchor !== null) {
      node.anchor = properties.anchor;
      const anchor = { name: properties.anchor, node, offset: properties.offset, ...position(properties.offset) };
      anchors.push(anchor);
      // A collection finishes after its children. A later anchor inside it wins.
      if ((byName.get(anchor.name)?.offset ?? -1) < anchor.offset) byName.set(anchor.name, anchor);
    }
    return node;
  }

  function mergeProperties(first, second) {
    if (first === null || second === null) return first ?? second;
    return {
      ...second,
      anchor: second.anchor ?? first.anchor,
      tag: second.tag ?? first.tag,
      offset: second.anchor === null ? first.offset : second.offset,
    };
  }

  /** Read "&anchor" and "!tag" in front of a node. */
  function readProperties(inFlow) {
    let properties = null;
    for (;;) {
      const char = text[pos];
      if (char !== '&' && char !== '!') return properties;
      const start = pos;
      let end = pos + 1;
      while (end < size && !atBlankOrEnd(end) && !((inFlow || char === '&') && isFlowIndicator(text[end]))) end += 1;
      if (char === '&' && end === start + 1) return properties;
      properties ??= { anchor: null, tag: null, offset: start, column: start - lineStart, lineStart };
      if (char === '&') {
        properties.anchor = text.slice(start + 1, end);
        properties.offset = start;
      } else {
        properties.tag = text.slice(start, end);
      }
      pos = end;
      const mark = pos;
      const markLine = lineStart;
      const crossed = skipToToken();
      if (crossed && !inFlow) {
        properties.crossed = true;
        properties.mark = mark;
        properties.markLine = markLine;
        return properties;
      }
    }
  }

  function readAlias() {
    const start = pos;
    let end = pos + 1;
    while (end < size && !atBlankOrEnd(end) && !isFlowIndicator(text[end])) end += 1;
    const name = text.slice(start + 1, end);
    pos = end;
    const builder = new TextBuilder();
    builder.add(text.slice(start, end), start);
    return {
      kind: 'alias',
      name,
      target: byName.get(name)?.node ?? null,
      fallback: finishScalar('plain', builder, start, end),
      start,
      end,
    };
  }

  /** Fold the line break at `pos` inside a quoted or plain flow scalar. */
  function foldBreaks(builder) {
    const first = pos;
    let breaks = 0;
    while (pos < size) {
      if (isBreakCode(text.charCodeAt(pos))) {
        takeBreak();
        breaks += 1;
      } else if (isBlankCode(text.charCodeAt(pos))) {
        pos += 1;
      } else {
        break;
      }
    }
    builder.add(breaks === 1 ? ' ' : '\n'.repeat(breaks - 1), first, false);
  }

  function readQuoted() {
    const quote = text[pos];
    const start = pos;
    const startLine = lineStart;
    const builder = new TextBuilder();
    pos += 1;
    let runStart = pos;
    const flush = (end) => {
      if (end > runStart) builder.add(text.slice(runStart, end), runStart);
    };
    while (pos < size) {
      const char = text[pos];
      if (char === quote) {
        if (quote === "'" && text[pos + 1] === "'") {
          flush(pos + 1);
          pos += 2;
          runStart = pos;
          continue;
        }
        flush(pos);
        pos += 1;
        return finishScalar(quote === '"' ? 'double' : 'single', builder, start, pos);
      }
      if (isBreakCode(text.charCodeAt(pos))) {
        let end = pos;
        while (end > runStart && isBlankCode(text.charCodeAt(end - 1))) end -= 1;
        flush(end);
        foldBreaks(builder);
        runStart = pos;
        continue;
      }
      if (quote === '"' && char === '\\') {
        flush(pos);
        const escapeStart = pos;
        const escape = text[pos + 1];
        if (escape !== undefined && isBreakCode(text.charCodeAt(pos + 1))) {
          pos += 1;
          takeBreak();
          skipBlanks();
        } else {
          const simple = DOUBLE_QUOTED_ESCAPES.get(escape);
          const width = escape === 'x' ? 2 : escape === 'u' ? 4 : escape === 'U' ? 8 : 0;
          const digits = text.slice(pos + 2, pos + 2 + width);
          const codePoint = width > 0 && digits.length === width && /^[0-9a-fA-F]+$/.test(digits) ? Number.parseInt(digits, 16) : -1;
          if (simple !== undefined) {
            builder.add(simple, escapeStart, false);
            pos += 2;
          } else if (codePoint >= 0 && codePoint <= 0x10ffff) {
            builder.add(String.fromCodePoint(codePoint), escapeStart, false);
            pos += 2 + width;
          } else {
            fail('unknown escape in a double quoted value', escapeStart);
            builder.add('\\', escapeStart);
            pos += 1;
          }
        }
        runStart = pos;
        continue;
      }
      pos += 1;
    }
    // No closing quote: read the rest of this line as plain text.
    retryBudget -= size - start;
    fail('quoted value is never closed', start);
    pos = start;
    lineStart = startLine;
    skipLine();
    const raw = new TextBuilder();
    raw.add(text.slice(start, pos), start);
    return finishScalar('plain', raw, start, pos);
  }

  function plainStop(index, inFlow) {
    const code = text.charCodeAt(index);
    if (code === HASH) return index > 0 && isBlankCode(text.charCodeAt(index - 1));
    if (code === COLON) return atBlankOrEnd(index + 1) || (inFlow && isFlowIndicator(text[index + 1]));
    return inFlow && isFlowIndicator(text[index]);
  }

  /** Plain text on one line. `stopAtColon` is false where a mapping cannot start. */
  function plainLineEnd(from, inFlow, stopAtColon) {
    let index = from;
    while (index < size && !isBreakCode(text.charCodeAt(index))) {
      if (inFlow && text.startsWith('${{', index)) {
        // Not valid YAML, but people write it, and the text is one expression.
        const end = expressionEnd(index);
        if (end !== -1 && end - index < 4096) {
          index = end;
          continue;
        }
      }
      if (plainStop(index, inFlow) && (text.charCodeAt(index) !== COLON || stopAtColon)) break;
      index += 1;
    }
    return index;
  }

  function trimmedEnd(from, end) {
    let index = end;
    while (index > from && isBlankCode(text.charCodeAt(index - 1))) index -= 1;
    return index;
  }

  function readPlain(parentIndent, inFlow) {
    const start = pos;
    const builder = new TextBuilder();
    // How far this value was searched for "${{", and whether the last one is open.
    let searched = start;
    let open = false;
    /** True on a line with the "}}" of an expression that opened earlier in this value. */
    const closesExpression = (until) => {
      if (!text.startsWith('}}', pos)) return false;
      const added = text.slice(searched, until);
      searched = until;
      const opening = added.lastIndexOf('${{');
      const closing = added.lastIndexOf('}}');
      if (opening !== closing) open = opening > closing;
      return open;
    };
    let end = plainLineEnd(pos, inFlow, inFlow);
    let textEnd = trimmedEnd(pos, end);
    if (textEnd === start && end < size && !isBreakCode(text.charCodeAt(end))) textEnd = end = start + 1;
    builder.add(text.slice(start, textEnd), start);
    pos = textEnd;
    while (end < size && isBreakCode(text.charCodeAt(end))) {
      const mark = pos;
      const markLine = lineStart;
      pos = end;
      const breakAt = end;
      let breaks = 0;
      while (pos < size && (isBreakCode(text.charCodeAt(pos)) || isBlankCode(text.charCodeAt(pos)))) {
        if (isBreakCode(text.charCodeAt(pos))) {
          takeBreak();
          breaks += 1;
        } else {
          pos += 1;
        }
      }
      const column = pos - lineStart;
      const lineEnd = pos >= size ? pos : plainLineEnd(pos, inFlow, true);
      const ends =
        pos >= size ||
        atMarker() ||
        text.charCodeAt(pos) === HASH ||
        lineEnd === pos ||
        (!inFlow && (column <= parentIndent || text.charCodeAt(lineEnd) === COLON) && !closesExpression(textEnd));
      if (ends) {
        pos = mark;
        lineStart = markLine;
        break;
      }
      builder.add(breaks === 1 ? ' ' : '\n'.repeat(breaks - 1), breakAt, false);
      textEnd = trimmedEnd(pos, lineEnd);
      builder.add(text.slice(pos, textEnd), pos);
      pos = textEnd;
      end = lineEnd;
    }
    return finishScalar('plain', builder, start, pos);
  }

  /** Header of a literal or folded block, or null when this is ordinary text. */
  function blockHeader() {
    const match = /^[|>](?:([+-])([1-9])?|([1-9])([+-])?)?(?=[ \t\r\n\u0085\u2028\u2029]|$)/.exec(text.slice(pos, pos + 4));
    if (match === null) return null;
    let index = pos + match[0].length;
    while (index < size && isBlankCode(text.charCodeAt(index))) index += 1;
    const comment = text.charCodeAt(index) === HASH && index > pos + match[0].length;
    if (index < size && !comment && !isBreakCode(text.charCodeAt(index))) return null;
    return { folded: text[pos] === '>', chomp: match[1] ?? match[4] ?? '', indent: Number(match[2] ?? match[3] ?? 0) };
  }

  function readBlockScalar(parentIndent, header) {
    const start = pos;
    const builder = new TextBuilder();
    skipLine();
    let contentEnd = pos;
    if (pos < size) takeBreak();

    let indent = header.indent > 0 ? Math.max(parentIndent, 0) + header.indent : -1;
    let leading = null;
    let trailing = [];
    let leadingBlank = false;
    while (pos < size) {
      let index = pos;
      while (index < size && text.charCodeAt(index) === SPACE && (indent === -1 || index - pos < indent)) index += 1;
      const spaces = index - pos;
      if (index >= size) break;
      if (atMarker()) break;
      if (isBreakCode(text.charCodeAt(index)) && !(indent !== -1 && spaces > indent)) {
        pos = index;
        trailing.push(pos);
        takeBreak();
        continue;
      }
      if (indent === -1) {
        if (spaces <= parentIndent) break;
        indent = spaces;
      } else if (spaces < indent) {
        // A line between the parent and the block is not valid. Keep it as
        // text so that nothing in a script is lost.
        if (spaces <= parentIndent || text.charCodeAt(index) === HASH) break;
        fail('block text is indented less than its first line', index);
      }
      let end = index;
      while (end < size && !isBreakCode(text.charCodeAt(end))) end += 1;
      const startsBlank = isBlankCode(text.charCodeAt(index));
      if (leading !== null) {
        if (header.folded && !leadingBlank && !startsBlank) {
          if (trailing.length === 0) builder.add(' ', leading, false);
        } else {
          builder.add('\n', leading, false);
        }
      }
      for (const offset of trailing) builder.add('\n', offset, false);
      trailing = [];
      leadingBlank = startsBlank;
      builder.add(text.slice(index, end), index);
      contentEnd = end;
      pos = end;
      leading = null;
      if (pos < size) {
        leading = pos;
        takeBreak();
      }
    }
    // Clip and keep terminate the last content line even at end of input.
    if (header.chomp !== '-' && builder.length > 0) builder.add('\n', leading ?? contentEnd, false);
    if (header.chomp === '+') for (const offset of trailing) builder.add('\n', offset, false);
    return finishScalar(header.folded ? 'folded' : 'literal', builder, start, contentEnd);
  }

  function readFlowNode(level) {
    if (level > MAX_YAML_DEPTH) {
      truncated = true;
      throw new FlowError('collections are nested too deeply');
    }
    skipToToken();
    const properties = readProperties(true);
    const char = text[pos];
    let node;
    if (pos >= size) throw new FlowError('collection is never closed');
    if (char === '[' || char === '{') node = readFlowCollection(level);
    else if (char === '"' || char === "'") node = readQuoted();
    else if (char === '*') node = readAlias();
    else if (char === ',' || char === ']' || char === '}' || (char === ':' && plainStop(pos, true))) node = emptyNode(pos);
    else node = readPlain(-1, true);
    return attach(node, properties);
  }

  function readFlowCollection(level) {
    const isMap = text[pos] === '{';
    const close = isMap ? '}' : ']';
    nodes += 1;
    const node = isMap
      ? { kind: 'map', flow: true, entries: [], start: pos, end: pos }
      : { kind: 'seq', flow: true, items: [], start: pos, end: pos };
    if (level === 0) flowRoot = node;
    pos += 1;
    for (;;) {
      skipToToken();
      if (pos >= size) throw new FlowError('collection is never closed');
      if (text[pos] === close) {
        pos += 1;
        node.end = pos;
        return node;
      }
      if (text[pos] === ',') {
        pos += 1;
        continue;
      }
      const explicit = atIndicator(QUESTION);
      if (explicit) pos += 1;
      const itemStart = pos;
      const key = readFlowNode(level + 1);
      skipToToken();
      let pair = explicit || isMap;
      let value = null;
      if (text[pos] === ':') {
        pair = true;
        pos += 1;
        // The entry is stored before its value is read, so a later syntax
        // error keeps everything that was already understood.
        value = readFlowNode(level + 1);
        skipToToken();
      }
      if (pair) {
        const entry = { key, value: value ?? emptyNode(pos) };
        if (isMap) node.entries.push(entry);
        else {
          nodes += 1;
          node.items.push({ kind: 'map', flow: true, entries: [entry], start: key.start, end: pos });
        }
      } else {
        node.items.push(key);
      }
      if (text[pos] !== ',' && text[pos] !== close) throw new FlowError('expected a comma or the end of the collection');
      if (pos === itemStart) pos += 1;
    }
  }

  let flowRoot = null;

  function readFlow() {
    const start = pos;
    const startLine = lineStart;
    flowRoot = null;
    try {
      return readFlowCollection(0);
    } catch (error) {
      if (!(error instanceof FlowError)) throw error;
      retryBudget -= pos - start;
      fail(error.message, pos);
      if (flowRoot !== null) strays.push(flowRoot);
      pos = start;
      lineStart = startLine;
      skipLine();
      const builder = new TextBuilder();
      const end = trimmedEnd(start, pos);
      builder.add(text.slice(start, end), start);
      return finishScalar('plain', builder, start, end);
    }
  }

  /** Read a one line key and stop on its colon, or return null and stay put. */
  function readImplicitKey() {
    const mark = pos;
    const markLine = lineStart;
    const char = text[pos];
    let node;
    if (char === '"' || char === "'") node = readQuoted();
    else if (char === '*') node = readAlias();
    else if (char === '[' || char === '{') return null;
    else {
      const end = plainLineEnd(pos, false, true);
      if (text.charCodeAt(end) !== COLON) return null;
      const keyEnd = trimmedEnd(pos, end);
      const builder = new TextBuilder();
      builder.add(text.slice(pos, keyEnd), pos);
      node = finishScalar('plain', builder, pos, keyEnd);
      pos = keyEnd;
    }
    skipBlanks();
    if (lineStart === markLine && text.charCodeAt(pos) === COLON && atBlankOrEnd(pos + 1)) return node;
    pos = mark;
    lineStart = markLine;
    return null;
  }

  /**
   * Read the node that belongs to a parent at `parentIndent`.
   * @param {number} parentIndent
   * @param {boolean} compact A collection may start on this same line.
   * @param {boolean} sameColumn A sequence may start at the parent's own column.
   */
  function readBlock(parentIndent, compact, sameColumn) {
    const from = pos;
    const fromLine = lineStart;
    let crossed = skipToToken();
    const missing = () =>
      pos >= size ||
      atMarker() ||
      (crossed &&
        !(
          pos - lineStart > parentIndent ||
          // A block scalar header may stand in the column of its own key.
          (pos - lineStart === parentIndent && ((sameColumn && atIndicator(DASH)) || blockHeader() !== null))
        ));
    if (missing()) {
      pos = from;
      lineStart = fromLine;
      return emptyNode(from);
    }
    if (depth >= MAX_YAML_DEPTH || retryBudget < 0) {
      truncated = true;
      skipLine();
      return emptyNode(from);
    }

    let properties = readProperties(false);
    let outer = null;
    while (properties?.crossed === true) {
      crossed = true;
      if (missing()) {
        pos = properties.mark;
        lineStart = properties.markLine;
        return attach(emptyNode(from), mergeProperties(outer, properties));
      }
      outer = mergeProperties(outer, properties);
      properties = readProperties(false);
    }
    if (pos >= size) return attach(emptyNode(from), mergeProperties(outer, properties));

    depth += 1;
    try {
      const column = properties === null ? pos - lineStart : properties.column;
      if (compact || crossed) {
        if (atIndicator(DASH)) return readSequence(pos - lineStart, mergeProperties(outer, properties));
        if (atIndicator(QUESTION) || atIndicator(COLON)) return readMapping(column, null, mergeProperties(outer, properties));
        const key = readImplicitKey();
        if (key !== null) return readMapping(column, attach(key, properties), outer);
      }
      properties = mergeProperties(outer, properties);
      const char = text[pos];
      if (char === '|' || char === '>') {
        const header = blockHeader();
        if (header !== null) return attach(readBlockScalar(parentIndent, header), properties);
      }
      if (char === '"' || char === "'") return attach(readQuoted(), properties);
      if (char === '*') return attach(readAlias(), properties);
      if (char === '[' || char === '{') return attach(readFlow(), properties);
      return attach(readPlain(parentIndent, false), properties);
    } finally {
      depth -= 1;
    }
  }

  /** Move to the next entry of a collection at `column`. False when it ended. */
  function nextEntry(column) {
    for (;;) {
      skipToToken();
      if (pos >= size || atMarker()) return false;
      if (!firstOnLine()) {
        if (text.charCodeAt(pos) !== HASH) fail('unexpected text after a value', pos);
        skipLine();
        continue;
      }
      const here = pos - lineStart;
      if (here === column) return true;
      if (here < column) return false;
      fail('line is indented more than its collection', pos);
      readStray(column);
    }
  }

  function readStray(parentIndent) {
    const before = pos;
    const node = readBlock(parentIndent, true, false);
    if (node.kind !== 'scalar') strays.push(node);
    if (pos === before) skipLine();
  }

  function readSequence(column, properties) {
    nodes += 1;
    const node = { kind: 'seq', flow: false, items: [], start: pos, end: pos };
    do {
      if (!atIndicator(DASH)) break;
      pos += 1;
      node.items.push(readBlock(column, true, false));
      node.end = pos;
    } while (nextEntry(column));
    return attach(node, properties);
  }

  function readMapping(column, firstKey, properties) {
    nodes += 1;
    const node = { kind: 'map', flow: false, entries: [], start: firstKey?.start ?? pos, end: pos };
    let key = firstKey;
    do {
      if (key === null) {
        if (atIndicator(QUESTION)) {
          pos += 1;
          key = readBlock(column, true, true);
          const more = nextEntry(column);
          if (!more || !atIndicator(COLON)) {
            node.entries.push({ key, value: emptyNode(key.end) });
            node.end = pos;
            key = null;
            if (!more) break;
            continue;
          }
          pos += 1;
          const entry = { key, value: null };
          node.entries.push(entry);
          entry.value = readBlock(column, true, true);
          node.end = pos;
          key = null;
          continue;
        }
        if (atIndicator(COLON)) {
          pos += 1;
          node.entries.push({ key: emptyNode(pos), value: readBlock(column, true, true) });
          node.end = pos;
          continue;
        }
        if (atIndicator(DASH)) {
          fail('sequence entry where a key was expected', pos);
          strays.push(readSequence(column, null));
          continue;
        }
        const keyProperties = readProperties(false);
        if (keyProperties?.crossed === true) continue;
        key = readImplicitKey();
        if (key === null) {
          fail('expected a key and a colon', pos);
          skipLine();
          continue;
        }
        attach(key, keyProperties);
      }
      pos += 1;
      const entry = { key, value: null };
      node.entries.push(entry);
      entry.value = readBlock(column, false, true);
      node.end = pos;
      key = null;
    } while (nextEntry(column));
    return attach(node, properties);
  }

  // Set when a document goes on after a syntax error.
  let continued = false;
  while (pos < size) {
    skipToToken();
    if (pos >= size) break;
    if (pos === lineStart && text.charCodeAt(pos) === 0xfeff) {
      pos += 1;
      lineStart = pos;
      continue;
    }
    if (pos === lineStart && text[pos] === '%') {
      skipLine();
      continue;
    }
    if (atMarker()) {
      byName.clear();
      const opens = text[pos] === '-';
      pos += 3;
      continued = false;
      if (!opens) {
        skipToToken();
        if (pos >= size || firstOnLine()) continue;
        fail('unexpected text after the end of the document', pos);
      }
    }
    const before = pos;
    const root = readBlock(-1, true, false);
    root.continued = continued;
    continued = true;
    documents.push(root);
    skipToToken();
    if (pos < size && !atMarker()) {
      if (firstOnLine() || text.charCodeAt(pos) !== HASH) fail('unexpected text after the document', pos);
      if (!firstOnLine() || pos === before) skipLine();
    }
  }

  return { text, documents, strays, anchors, errors, truncated, nodes, position };
}
