/**
 * Positional, failure tolerant workflow step model.
 *
 * This is not a YAML parser. GitHub workflow files in the wild are often
 * partially malformed, so the model reads indentation, mapping keys, sequence
 * entries and scalar blocks while never throwing. It is intentionally pure:
 * no file system, no process and no network access.
 */

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function workflowLines(text) {
  return String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

function leadingWhitespace(line) {
  const match = /^[ \t]*/.exec(line);
  return match === null ? '' : match[0];
}

function leadingSpaces(line) {
  let count = 0;
  while (line[count] === ' ') count += 1;
  return count;
}

function leadingIndent(line) {
  const whitespace = leadingWhitespace(line);
  if (whitespace.includes('\t')) return null;
  return whitespace.length;
}

function isBlankOrComment(line) {
  return line.trim() === '' || /^\s*#/.test(line);
}

function isYamlBlockEmptyLine(line) {
  return /^ *$/.test(line);
}

/**
 * Remove a YAML comment while respecting single and double quotes.
 */
export function stripYamlComment(text) {
  let quote = null;
  let escaped = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote !== null) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (quote === '"' && char === '\\') {
        escaped = true;
        continue;
      }
      if (char === quote) {
        if (quote === "'" && text[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '#' && (index === 0 || /\s/.test(text[index - 1]))) {
      return text.slice(0, index);
    }
  }
  return text;
}

function stripNodePropertiesDetailed(value, column) {
  const withoutComment = stripYamlComment(String(value));
  let rest = withoutComment.trimStart();
  let offset = withoutComment.length - withoutComment.trimStart().length;
  for (;;) {
    const match = /^(?:&[A-Za-z0-9_-]+|![^\s]+)[ \t]+/.exec(rest);
    if (match === null) {
      return { value: rest.trimEnd(), column: column + offset };
    }
    offset += match[0].length;
    rest = rest.slice(match[0].length);
  }
}

function isBlockIndicator(value) {
  return /^[|>][-+0-9]*[ \t]*$/.test(value);
}

const YAML_DOUBLE_QUOTED_ESCAPES = new Map([
  ['0', '\u0000'],
  ['a', '\u0007'],
  ['b', '\b'],
  ['t', '\t'],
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

function decodeYamlDoubleQuoted(value) {
  if (value.length < 2 || value[0] !== '"' || value[value.length - 1] !== '"') return null;
  let decoded = '';
  for (let index = 1; index < value.length - 1; index += 1) {
    const char = value[index];
    if (char !== '\\') {
      decoded += char;
      continue;
    }
    index += 1;
    if (index >= value.length - 1) return null;
    const escape = value[index];
    const simple = YAML_DOUBLE_QUOTED_ESCAPES.get(escape);
    if (simple !== undefined) {
      decoded += simple;
      continue;
    }
    const width = escape === 'x' ? 2 : escape === 'u' ? 4 : escape === 'U' ? 8 : 0;
    if (width === 0 || index + width >= value.length - 1) return null;
    const digits = value.slice(index + 1, index + 1 + width);
    if (!/^[0-9a-fA-F]+$/.test(digits)) return null;
    const codePoint = Number.parseInt(digits, 16);
    if (codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) return null;
    decoded += String.fromCodePoint(codePoint);
    index += width;
  }
  return decoded;
}

/**
 * Decode the YAML scalar forms needed by workflow step fields.
 */
export function yamlScalar(raw) {
  const value = stripYamlComment(String(raw)).trim();
  if (value.length >= 2 && value[0] === "'" && value[value.length - 1] === "'") {
    return value.slice(1, -1).replace(/''/g, "'");
  }
  if (value.length >= 2 && value[0] === '"' && value[value.length - 1] === '"') {
    return decodeYamlDoubleQuoted(value);
  }
  if (value[0] === "'" || value[0] === '"') return null;
  return value;
}

function parseMappingContent(content, contentColumn) {
  let keyEnd = -1;
  let key = null;
  const first = content[0];
  if (first === '"' || first === "'") {
    let index = 1;
    let decoded = '';
    let closed = false;
    let escaped = false;
    while (index < content.length) {
      const char = content[index];
      if (first === '"' && escaped) {
        decoded += char;
        escaped = false;
        index += 1;
        continue;
      }
      if (first === '"' && char === '\\') {
        decoded += char;
        escaped = true;
        index += 1;
        continue;
      }
      if (char === first) {
        if (first === "'" && content[index + 1] === "'") {
          decoded += "'";
          index += 2;
          continue;
        }
        closed = true;
        keyEnd = index + 1;
        break;
      }
      decoded += char;
      index += 1;
    }
    if (!closed) return null;
    key = first === '"' ? yamlScalar(content.slice(0, keyEnd)) : decoded;
    if (key === null) return null;
  } else {
    const match = /^[A-Za-z0-9_.-]+/.exec(content);
    if (match === null) return null;
    key = match[0];
    keyEnd = match[0].length;
  }

  let cursor = keyEnd;
  while (cursor < content.length && /[ \t]/.test(content[cursor])) cursor += 1;
  if (content[cursor] !== ':') return null;
  cursor += 1;
  while (cursor < content.length && /[ \t]/.test(content[cursor])) cursor += 1;
  return {
    key,
    value: content.slice(cursor).trimEnd(),
    keyColumn: contentColumn,
    valueColumn: contentColumn + cursor,
    endColumn: contentColumn + content.length,
  };
}

function parseMappingLine(line) {
  const indent = leadingIndent(line);
  if (indent === null) return null;
  const withoutComment = stripYamlComment(line).trimEnd();
  if (withoutComment.trim() === '') return null;
  const content = withoutComment.slice(indent);
  const parsed = parseMappingContent(content, indent + 1);
  if (parsed === null) return null;
  return { indent, ...parsed };
}

function parseSequenceLine(line) {
  const indent = leadingIndent(line);
  if (indent === null) return null;
  const withoutComment = stripYamlComment(line).trimEnd();
  if (withoutComment.trim() === '') return null;
  let index = indent;
  if (withoutComment[index] !== '-') return null;
  index += 1;
  if (index < withoutComment.length && !/[ \t]/.test(withoutComment[index])) return null;
  while (index < withoutComment.length && /[ \t]/.test(withoutComment[index])) index += 1;
  return {
    indent,
    content: withoutComment.slice(index),
    contentColumn: index + 1,
    endColumn: withoutComment.length + 1,
  };
}

export function scanYamlNodeLine(line) {
  const withoutComment = stripYamlComment(line).trimEnd();
  if (withoutComment.trim() === '') return null;
  const dashIndent = leadingIndent(withoutComment);
  if (dashIndent === null) return null;
  let cursor = dashIndent;
  let sequence = false;
  let sequenceBaseIndent = dashIndent;
  while (withoutComment[cursor] === '-' && (cursor + 1 === withoutComment.length || /[ \t]/.test(withoutComment[cursor + 1]))) {
    sequence = true;
    sequenceBaseIndent = cursor;
    cursor += 1;
    while (cursor < withoutComment.length && /[ \t]/.test(withoutComment[cursor])) cursor += 1;
  }
  const keyIndent = cursor;
  const mapped = parseMappingContent(withoutComment.slice(cursor), cursor + 1);
  const scalarBaseIndent = mapped === null && sequence ? sequenceBaseIndent : keyIndent;
  if (mapped === null) {
    if (!sequence) return null;
    const value = withoutComment.slice(cursor).trimEnd();
    if (value === '') return null;
    return {
      dashIndent,
      keyIndent,
      scalarBaseIndent,
      key: null,
      valueStart: cursor,
      valueColumn: cursor + 1,
      value,
      sequence,
    };
  }
  return {
    dashIndent,
    keyIndent,
    scalarBaseIndent,
    key: mapped.key,
    valueStart: keyIndent + mapped.valueColumn - (cursor + 1),
    valueColumn: mapped.valueColumn,
    value: mapped.value,
    sequence,
  };
}

function yamlNodeProperties(scan) {
  const properties = [];
  let offset = 0;
  while (offset < scan.value.length && /[ \t]/.test(scan.value[offset])) offset += 1;
  for (let depth = 0; depth < 4; depth += 1) {
    const rest = scan.value.slice(offset);
    if (rest[0] === '&') {
      let end = 1;
      while (end < rest.length && /[A-Za-z0-9_-]/.test(rest[end])) end += 1;
      if (end > 1 && (end === rest.length || /\s/.test(rest[end]))) {
        properties.push({ kind: 'anchor', name: rest.slice(1, end), start: offset, end: offset + end });
        offset += end;
        while (offset < scan.value.length && /[ \t]/.test(scan.value[offset])) offset += 1;
        continue;
      }
    }
    if (rest[0] === '!') {
      let end = 1;
      while (end < rest.length && !/\s/.test(rest[end])) end += 1;
      if (end > 1) {
        properties.push({ kind: 'tag', start: offset, end: offset + end });
        offset += end;
        while (offset < scan.value.length && /[ \t]/.test(scan.value[offset])) offset += 1;
        continue;
      }
    }
    break;
  }
  return { properties, rest: scan.value.slice(offset).trimEnd(), restStart: offset };
}

function yamlQuoteClosed(text, quote, skipFirst = false) {
  let escaped = false;
  const start = skipFirst ? 1 : 0;
  for (let index = start; index < text.length; index += 1) {
    const char = text[index];
    if (quote === '"' && escaped) {
      escaped = false;
      continue;
    }
    if (quote === '"' && char === '\\') {
      escaped = true;
      continue;
    }
    if (char === quote) {
      if (quote === "'" && text[index + 1] === "'") {
        index += 1;
        continue;
      }
      return true;
    }
  }
  return false;
}

export function indexYamlAnchors(lines, options = {}) {
  const maxLines = options.maxLines ?? MAX_WORKFLOW_LINES;
  const maxCharacters = options.maxCharacters ?? MAX_WORKFLOW_CHARACTERS;
  const lineBounded = lines.slice(0, maxLines);
  let characters = 0;
  let cutoff = lineBounded.length;
  let truncated = lines.length > maxLines;
  for (let index = 0; index < lineBounded.length; index += 1) {
    characters += lineBounded[index].length + 1;
    if (characters > maxCharacters) {
      truncated = true;
      cutoff = index;
      break;
    }
  }
  const bounded = lineBounded.slice(0, cutoff);
  const diagnostics = truncated ? [{ code: 'workflow-parser-work-limit', message: 'workflow parser input limit reached; later workflow content was not indexed in the anchor index' }] : [];
  const contentLines = new Set();
  const definitions = [];
  const byName = new Map();

  for (let index = 0; index < bounded.length; index += 1) {
    if (contentLines.has(index) || isBlankOrComment(bounded[index])) continue;
    const scan = scanYamlNodeLine(bounded[index]);
    if (scan === null) continue;
    const properties = yamlNodeProperties(scan);
    const anchor = properties.properties.find((property) => property.kind === 'anchor');
    if (anchor !== undefined) {
      const absoluteStart = scan.valueColumn - 1;
      const record = {
        name: anchor.name,
        lineIndex: index,
        line: index + 1,
        column: absoluteStart + anchor.start + 1,
        afterStart: absoluteStart + anchor.end,
        valueKind: isBlockIndicator(properties.rest) ? 'block' : properties.rest === '' ? 'empty' : 'inline',
        rest: properties.rest,
        scalarBaseIndent: scan.scalarBaseIndent,
        uncertain: false,
      };
      definitions.push(record);
      if (!byName.has(record.name)) byName.set(record.name, []);
      byName.get(record.name).push(record);
    }

    const rest = properties.rest;
    if (isBlockIndicator(rest)) {
      for (let cursor = index + 1; cursor < bounded.length; cursor += 1) {
        const line = bounded[cursor];
        if (isYamlBlockEmptyLine(line)) {
          contentLines.add(cursor);
          continue;
        }
        if (leadingSpaces(line) <= scan.scalarBaseIndent) break;
        contentLines.add(cursor);
      }
      continue;
    }
    if (rest !== '') {
      const quote = rest[0] === '"' || rest[0] === "'" ? rest[0] : null;
      if (quote !== null && !yamlQuoteClosed(rest, quote, true)) {
        for (let cursor = index + 1; cursor < bounded.length; cursor += 1) {
          contentLines.add(cursor);
          if (yamlQuoteClosed(bounded[cursor], quote)) break;
        }
      } else if (quote === null) {
        for (let cursor = index + 1; cursor < bounded.length; cursor += 1) {
          const line = bounded[cursor];
          if (line.trim() === '') break;
          if (leadingSpaces(line) <= scan.scalarBaseIndent) break;
          contentLines.add(cursor);
        }
      }
    }
  }
  return { definitions, byName, contentLines, diagnostics, complete: !truncated };
}

export function lookupYamlAnchor(index, name, lineIndex) {
  const entries = index.byName.get(name);
  if (entries === undefined) return undefined;
  let low = 0;
  let high = entries.length - 1;
  let selected;
  while (low <= high) {
    const middle = (low + high) >> 1;
    if (entries[middle].lineIndex >= lineIndex) high = middle - 1;
    else {
      selected = entries[middle];
      low = middle + 1;
    }
  }
  return selected;
}

function expressionBalance(text) {
  const opens = (text.match(/\$\{\{/g) ?? []).length;
  const closes = (text.match(/\}\}/g) ?? []).length;
  return opens - closes;
}

function makeSource(parts, text = null, segments = null) {
  const normalized = parts.map((part) => ({
    text: part.text,
    line: part.line,
    column: part.column,
  }));
  if (text !== null && segments !== null) {
    return { parts: normalized, text, segments };
  }
  const builtSegments = [];
  let offset = 0;
  const builtText = normalized.map((part) => part.text).join('\n');
  for (let index = 0; index < normalized.length; index += 1) {
    const part = normalized[index];
    if (part.text.length > 0) {
      builtSegments.push({ start: offset, end: offset + part.text.length, line: part.line, column: part.column });
    }
    offset += part.text.length;
    if (index < normalized.length - 1) {
      builtSegments.push({ start: offset, end: offset + 1, line: part.line, column: part.column + part.text.length + 1 });
      offset += 1;
    }
  }
  return {
    parts: normalized,
    text: builtText,
    segments: builtSegments,
  };
}

function positionInText(text, offset) {
  let line = 0;
  let lineStart = 0;
  const bounded = Math.max(0, Math.min(offset, text.length));
  for (let index = 0; index < bounded; index += 1) {
    if (text.charCodeAt(index) === 10) {
      line += 1;
      lineStart = index + 1;
    }
  }
  return { line, column: bounded - lineStart };
}

/**
 * Map an offset in a step scalar source back to its repository position.
 */
export function sourcePositionAt(source, offset) {
  const text = source.text ?? '';
  const bounded = Math.max(0, Math.min(offset, text.length));
  const segments = source.segments ?? [];
  if (segments.length > 0) {
    let low = 0;
    let high = segments.length - 1;
    let found = null;
    while (low <= high) {
      const middle = (low + high) >> 1;
      const segment = segments[middle];
      if (bounded < segment.start) high = middle - 1;
      else if (bounded >= segment.end) low = middle + 1;
      else {
        found = segment;
        break;
      }
    }
    if (found === null && bounded === text.length) found = segments[segments.length - 1];
    if (found !== null) {
      const delta = Math.max(0, Math.min(bounded, found.end) - found.start);
      return { line: found.line, column: found.column + delta };
    }
  }
  const position = positionInText(text, offset);
  const part = (source.parts ?? [])[position.line];
  if (part === undefined) {
    return { line: source.startLine ?? 1, column: (source.column ?? 1) + position.column };
  }
  return { line: part.line, column: part.column + position.column };
}

/**
 * Extract balanced GitHub expressions from scalar source text. Nested opening
 * delimiters and multiline expressions are tolerated, and positions map back
 * through the line metadata created by the workflow step model.
 */
export function extractExpressions(source) {
  const text = typeof source === 'string' ? source : source.text;
  const expressions = [];
  let index = 0;
  while (index < text.length) {
    const start = text.indexOf('${{', index);
    if (start === -1) break;
    let cursor = start + 3;
    let depth = 1;
    let quote = null;
    let escaped = false;
    let end = -1;
    while (cursor < text.length) {
      const char = text[cursor];
      if (quote !== null) {
        if (escaped) {
          escaped = false;
        } else if (char === '\\') {
          escaped = true;
        } else if (char === quote) {
          quote = null;
        }
        cursor += 1;
        continue;
      }
      if (char === "'" || char === '"') {
        quote = char;
        cursor += 1;
        continue;
      }
      if (text.startsWith('${{', cursor)) {
        depth += 1;
        cursor += 3;
        continue;
      }
      if (text.startsWith('}}', cursor)) {
        depth -= 1;
        if (depth === 0) {
          end = cursor;
          break;
        }
        cursor += 2;
        continue;
      }
      cursor += 1;
    }
    if (end === -1) break;
    const position = typeof source === 'string' ? null : sourcePositionAt(source, start);
    expressions.push({
      text: text.slice(start + 3, end),
      start,
      end: end + 2,
      ...(position === null ? {} : { line: position.line, column: position.column }),
    });
    index = end + 2;
  }
  return expressions;
}

function scalarSourceFromRaw(raw, line, column) {
  const stripped = stripNodePropertiesDetailed(raw, column);
  const value = stripped.value;
  if (value.length >= 2 && (value[0] === '"' || value[0] === "'") && value[value.length - 1] === value[0]) {
    const decoded = yamlScalar(value);
    if (decoded !== null) {
      return makeSource([{ text: decoded, line, column: stripped.column + 1 }]);
    }
  }
  return makeSource([{ text: yamlScalar(value) ?? value, line, column: stripped.column }]);
}

function openExpressionInSource(source) {
  return expressionBalance(source.text) > 0;
}

const MAX_CONTINUATION_LINES = 128;
export const MAX_WORKFLOW_LINES = 20000;
export const MAX_WORKFLOW_CHARACTERS = 2000000;

function collectContinuationParts(initialText, lines, startIndex, endIndex) {
  const parts = [];
  let cursor = startIndex;
  let balance = expressionBalance(initialText);
  let truncated = false;
  while (balance > 0 && cursor + 1 <= endIndex) {
    if (parts.length >= MAX_CONTINUATION_LINES) {
      truncated = true;
      break;
    }
    cursor += 1;
    const raw = lines[cursor] ?? '';
    const indent = leadingIndent(raw) ?? leadingSpaces(raw);
    const content = stripYamlComment(raw).trimEnd().slice(indent).trim();
    parts.push({ text: content, line: cursor + 1, column: indent + 1 });
    balance += expressionBalance(content);
  }
  if (balance > 0 && cursor + 1 > endIndex) truncated = true;
  return { parts, endIndex: cursor, truncated };
}

export function findYamlScalarBlockEnd(lines, startIndex, baseIndent, limitIndex = lines.length - 1) {
  let end = startIndex;
  let cursor = startIndex + 1;
  while (cursor <= limitIndex && cursor < lines.length) {
    const line = lines[cursor];
    if (isYamlBlockEmptyLine(line)) {
      // Empty lines are scalar content in YAML block scalars, including a
      // run of several empty lines. The first following non-empty mapping or
      // sequence line at the parent indentation is the real terminator.
      end = cursor;
      cursor += 1;
      continue;
    }
    const indent = leadingSpaces(line);
    if (indent <= baseIndent) break;
    end = cursor;
    cursor += 1;
  }
  return end;
}

function parseBlockIndicator(value) {
  const match = /^([|>])([-+0-9]*)[ \t]*$/.exec(value);
  if (match === null) return null;
  let chomp = 'clip';
  let indentIndicator = null;
  for (const char of match[2]) {
    if (char === '-') chomp = 'strip';
    else if (char === '+') chomp = 'keep';
    else indentIndicator = Number(char);
  }
  return { style: match[1] === '|' ? 'literal' : 'folded', chomp, indentIndicator };
}

function trimDecodedSource(text, segments, length) {
  return {
    text: text.slice(0, length),
    segments: segments
      .filter((segment) => segment.start < length)
      .map((segment) => ({ ...segment, end: Math.min(segment.end, length) })),
  };
}

function blockScalarSource(lines, keyIndex, keyIndent, endIndex, limitIndex, indicatorValue = '|') {
  const parts = [];
  if (endIndex < keyIndex + 1) return makeSource([]);
  const indicator = parseBlockIndicator(indicatorValue) ?? { style: 'literal', chomp: 'clip', indentIndicator: null };
  let blockIndent = null;
  for (let index = keyIndex + 1; index <= endIndex; index += 1) {
    const line = lines[index];
    if (isYamlBlockEmptyLine(line)) continue;
    const indent = leadingSpaces(line);
    if (blockIndent === null || indent < blockIndent) blockIndent = indent;
  }
  if (indicator.indentIndicator !== null) blockIndent = keyIndent + indicator.indentIndicator;
  if (blockIndent === null) blockIndent = keyIndent + 1;

  const entries = [];
  for (let index = keyIndex + 1; index <= endIndex; index += 1) {
    const line = lines[index];
    const content = line.length > blockIndent ? line.slice(blockIndent) : '';
    const blank = content.length === 0;
    entries.push({
      text: content,
      line: index + 1,
      column: blockIndent + 1,
      blank,
      moreIndented: !blank && (content[0] === ' ' || content[0] === '\t'),
    });
    parts.push({ text: content, line: index + 1, column: blockIndent + 1 });
  }

  if (entries.every((entry) => entry.text.length === 0)) {
    return makeSource(parts, '', []);
  }

  let text = '';
  const segments = [];
  const append = (value, line, column) => {
    if (value.length === 0) return;
    const start = text.length;
    text += value;
    segments.push({ start, end: text.length, line, column });
  };

  let previousType = null;
  let previousLine = keyIndex + 1;
  let previousColumn = 1;
  let pendingBlankLines = 0;
  for (const entry of entries) {
    if (entry.blank) {
      if (previousType === null) {
        append('\n', entry.line, 1);
      } else {
        pendingBlankLines += 1;
      }
      continue;
    }

    const type = entry.moreIndented ? 'more' : 'folded';
    if (previousType !== null) {
      let separator;
      if (indicator.style === 'literal') {
        separator = '\n'.repeat(pendingBlankLines + 1);
      } else if (previousType === 'folded' && type === 'folded') {
        separator = pendingBlankLines === 0 ? ' ' : '\n'.repeat(pendingBlankLines);
      } else {
        separator = '\n'.repeat(pendingBlankLines + 1);
      }
      append(separator, previousLine, previousColumn);
    }
    append(entry.text, entry.line, entry.column);
    previousType = type;
    previousLine = entry.line;
    previousColumn = entry.column + entry.text.length + 1;
    pendingBlankLines = 0;
  }
  if (pendingBlankLines > 0) append('\n'.repeat(pendingBlankLines), previousLine, previousColumn);

  if (entries.length > 0) {
    const last = entries[entries.length - 1];
    const finalStart = text.length;
    text += '\n';
    segments.push({ start: finalStart, end: text.length, line: last.line, column: last.column + last.text.length + 1 });
  }

  const trailingNewlines = text.length - text.replace(/\n+$/u, '').length;
  if (indicator.chomp === 'strip' && trailingNewlines > 0) {
    const trimmed = trimDecodedSource(text, segments, text.length - trailingNewlines);
    text = trimmed.text;
    segments.length = 0;
    segments.push(...trimmed.segments);
  } else if (indicator.chomp === 'clip' && trailingNewlines > 1) {
    const trimmed = trimDecodedSource(text, segments, text.length - trailingNewlines + 1);
    text = trimmed.text;
    segments.length = 0;
    segments.push(...trimmed.segments);
  }

  return makeSource(parts, text, segments);
}

function collectAnchoredSources(lines, diagnostics = null) {
  const anchors = new Map();
  const indexed = indexYamlAnchors(lines);
  if (diagnostics !== null) {
    for (const diagnostic of indexed.diagnostics) {
      if (!diagnostics.some((entry) => entry.code === diagnostic.code)) diagnostics.push(diagnostic);
    }
  }
  for (const anchored of indexed.definitions) {
    const index = anchored.lineIndex;
    const line = lines[index];
    const afterStart = anchored.afterStart;
    const after = stripNodePropertiesDetailed(stripYamlComment(line).slice(afterStart), afterStart + 1);
    const baseIndent = anchored.scalarBaseIndent ?? leadingIndent(line) ?? 0;
    let record;
    if (isBlockIndicator(after.value)) {
      const end = findYamlScalarBlockEnd(lines, index, baseIndent, lines.length - 1);
      record = { source: blockScalarSource(lines, index, baseIndent, end, lines.length - 1, after.value), block: true };
    } else if (after.value === '') {
      const end = findYamlScalarBlockEnd(lines, index, baseIndent, lines.length - 1);
      record = { source: blockScalarSource(lines, index, baseIndent, end, lines.length - 1), block: false };
    } else {
      record = { source: scalarSourceFromRaw(after.value, index + 1, after.column), block: false };
    }
    record.lineIndex = index;
    if (!anchors.has(anchored.name)) anchors.set(anchored.name, []);
    anchors.get(anchored.name).push(record);
  }
  return anchors;
}

function anchoredSourceBefore(anchors, name, keyIndex) {
  return lookupYamlAnchor({ byName: anchors }, name, keyIndex);
}

function parseScalarField(lines, keyIndex, keyIndent, rawValue, valueColumn, limitIndex, anchors) {
  const stripped = stripNodePropertiesDetailed(rawValue, valueColumn);
  if (/^\*([A-Za-z0-9_-]+)$/.test(stripped.value)) {
    const name = stripped.value.slice(1);
    const anchored = anchoredSourceBefore(anchors, name, keyIndex);
    if (anchored !== undefined) return { ...anchored, endIndex: keyIndex };
  }
  if (isBlockIndicator(stripped.value)) {
    const end = findYamlScalarBlockEnd(lines, keyIndex, keyIndent, limitIndex);
    return { source: blockScalarSource(lines, keyIndex, keyIndent, end, limitIndex, stripped.value), block: true, endIndex: end };
  }
  if (stripped.value === '') {
    const end = findYamlScalarBlockEnd(lines, keyIndex, keyIndent, limitIndex);
    if (end > keyIndex) {
      return { source: blockScalarSource(lines, keyIndex, keyIndent, end, limitIndex), block: false, endIndex: end };
    }
    return { source: makeSource([]), block: false, endIndex: keyIndex };
  }
  const initial = scalarSourceFromRaw(stripped.value, keyIndex + 1, stripped.column);
  const continuation = collectContinuationParts(initial.text, lines, keyIndex, limitIndex);
  const source = continuation.parts.length === 0 ? initial : makeSource([...initial.parts, ...continuation.parts]);
  return { source, block: false, endIndex: continuation.endIndex, truncated: continuation.truncated };
}

function splitFlowParts(content) {
  const parts = [];
  let start = 0;
  let quote = null;
  let escaped = false;
  let round = 0;
  let square = 0;
  let curly = 0;
  let expression = false;
  for (let index = 0; index < content.length; index += 1) {
    if (!expression && content.startsWith('${{', index)) {
      expression = true;
      index += 2;
      continue;
    }
    if (expression) {
      if (content.startsWith('}}', index)) {
        expression = false;
        index += 1;
      }
      continue;
    }
    const char = content[index];
    if (quote !== null) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\' && quote === '"') {
        escaped = true;
      } else if (char === quote) {
        if (quote === "'" && content[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '(') round += 1;
    else if (char === ')') round = Math.max(0, round - 1);
    else if (char === '[') square += 1;
    else if (char === ']') square = Math.max(0, square - 1);
    else if (char === '{') curly += 1;
    else if (char === '}') curly = Math.max(0, curly - 1);
    else if (char === ',' && round === 0 && square === 0 && curly === 0) {
      parts.push({ text: content.slice(start, index), start, end: index });
      start = index + 1;
    }
  }
  parts.push({ text: content.slice(start), start, end: content.length });
  return parts;
}

function splitFlowKeyValue(part) {
  const text = part.text;
  let quote = null;
  let escaped = false;
  let round = 0;
  let square = 0;
  let curly = 0;
  let expression = false;
  for (let index = 0; index < text.length; index += 1) {
    if (!expression && text.startsWith('${{', index)) {
      expression = true;
      index += 2;
      continue;
    }
    if (expression) {
      if (text.startsWith('}}', index)) {
        expression = false;
        index += 1;
      }
      continue;
    }
    const char = text[index];
    if (quote !== null) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\' && quote === '"') {
        escaped = true;
      } else if (char === quote) {
        if (quote === "'" && text[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '(') round += 1;
    else if (char === ')') round = Math.max(0, round - 1);
    else if (char === '[') square += 1;
    else if (char === ']') square = Math.max(0, square - 1);
    else if (char === '{') curly += 1;
    else if (char === '}') curly = Math.max(0, curly - 1);
    else if (char === ':' && round === 0 && square === 0 && curly === 0) {
      return { keyText: text.slice(0, index), valueText: text.slice(index + 1), colon: index };
    }
  }
  return null;
}

function parseFlowMapping(raw, line, valueColumn) {
  const trimmed = raw.trim();
  const leading = raw.length - raw.trimStart().length;
  if (!trimmed.startsWith('{')) return [];
  let end = trimmed.length - 1;
  while (end > 0 && trimmed[end] !== '}') end -= 1;
  if (end <= 0) return [];
  const inner = trimmed.slice(1, end);
  const innerColumn = valueColumn + leading + 1;
  const entries = [];
  for (const part of splitFlowParts(inner)) {
    const pair = splitFlowKeyValue(part);
    if (pair === null) continue;
    const keyRaw = pair.keyText.trim();
    const keyLeading = pair.keyText.length - pair.keyText.trimStart().length;
    const name = yamlScalar(keyRaw) ?? keyRaw;
    const valueRaw = pair.valueText.trim();
    const valueLeading = pair.valueText.length - pair.valueText.trimStart().length;
    const keyColumn = innerColumn + part.start + keyLeading;
    const entryValueColumn = innerColumn + part.start + pair.colon + 1 + valueLeading;
    entries.push({
      name,
      rawValue: valueRaw,
      line,
      column: keyColumn,
      valueLine: line,
      valueColumn: entryValueColumn,
    });
  }
  return entries;
}

function parseEnvValue(lines, keyIndex, rawValue, valueColumn, limitIndex) {
  const initial = scalarSourceFromRaw(rawValue, keyIndex + 1, valueColumn);
  const continuation = collectContinuationParts(initial.text, lines, keyIndex, limitIndex);
  if (continuation.parts.length === 0) return initial;
  return makeSource([...initial.parts, ...continuation.parts]);
}

function parseEnvEntries(lines, entry, stepEndIndex, anchors) {
  const entries = [];
  const seen = new Set();
  const duplicateNames = new Set();
  const keyIndent = entry.indent;
  const rawValue = entry.value;

  function pushEntry(name, source, line, column, valueLine, valueColumn) {
    if (name.length === 0) return;
    if (seen.has(name)) duplicateNames.add(name);
    seen.add(name);
    entries.push({
      name,
      value: source.text,
      line,
      column,
      valueLine,
      valueColumn,
      mappingLine: entry.line,
      mappingColumn: entry.keyColumn,
      expressions: extractExpressions(source).map((expression) => ({
        text: expression.text,
        line: expression.line ?? valueLine,
        column: expression.column ?? valueColumn,
      })),
    });
  }

  if (rawValue.trimStart().startsWith('{')) {
    for (const flow of parseFlowMapping(rawValue, entry.line, entry.valueColumn)) {
      const source = parseEnvValue(lines, entry.lineIndex, flow.rawValue, flow.valueColumn, stepEndIndex);
      pushEntry(flow.name, source, flow.line, flow.column, flow.valueLine, flow.valueColumn);
    }
    return { entries, duplicateNames };
  }

  if (rawValue.trim() !== '') return { entries, duplicateNames };

  let childIndent = null;
  for (let index = entry.lineIndex + 1; index <= stepEndIndex; index += 1) {
    const line = lines[index];
    if (isBlankOrComment(line)) continue;
    const indent = leadingIndent(line);
    if (indent === null) continue;
    if (indent <= keyIndent) break;
    const parsed = parseMappingLine(line);
    if (parsed === null) continue;
    if (childIndent === null) childIndent = parsed.indent;
    if (parsed.indent !== childIndent) continue;
    let source;
    const assignmentLine = index + 1;
    const assignmentValueColumn = parsed.valueColumn;
    const scalar = stripNodePropertiesDetailed(parsed.value, parsed.valueColumn).value;
    if (isBlockIndicator(scalar) || parsed.value.trim() === '' || /^\*[A-Za-z0-9_-]+$/.test(scalar)) {
      const field = parseScalarField(lines, index, parsed.indent, parsed.value, parsed.valueColumn, stepEndIndex, anchors);
      source = field.source;
      if (field.endIndex > index) index = field.endIndex;
    } else {
      source = parseEnvValue(lines, index, parsed.value, parsed.valueColumn, stepEndIndex);
    }
    pushEntry(parsed.key, source, assignmentLine, parsed.keyColumn, assignmentLine, assignmentValueColumn);
  }
  return { entries, duplicateNames };
}

function directChildEntries(lines, startIndex, endIndex, parentIndent) {
  let childIndent = null;
  const entries = [];
  for (let index = startIndex; index <= endIndex; index += 1) {
    const line = lines[index];
    if (isBlankOrComment(line)) continue;
    const indent = leadingIndent(line);
    if (indent === null) continue;
    if (indent <= parentIndent) break;
    const parsed = parseMappingLine(line);
    if (parsed === null) continue;
    if (childIndent === null) childIndent = parsed.indent;
    if (parsed.indent !== childIndent) continue;
    entries.push({ ...parsed, lineIndex: index, line: index + 1 });
  }
  return entries;
}

function parseShellScalar(value) {
  if (value.trim() === '') return null;
  const scalar = yamlScalar(stripNodePropertiesDetailed(value, 1).value);
  return typeof scalar === 'string' && scalar.length > 0 ? scalar : null;
}

function parseDefaultsShell(lines, defaultsEntry, regionEndIndex) {
  if (defaultsEntry.value.trim() !== '') {
    const flow = defaultsEntry.value;
    const match = /\bshell\s*:\s*([^,}\s]+)/.exec(flow);
    return match === null ? null : yamlScalar(match[1]) ?? match[1];
  }
  const runEntries = directChildEntries(lines, defaultsEntry.lineIndex + 1, regionEndIndex, defaultsEntry.indent);
  const run = runEntries.find((entry) => entry.key.toLowerCase() === 'run');
  if (run === undefined) return null;
  if (run.value.trim() !== '') {
    const match = /\bshell\s*:\s*([^,}\s]+)/.exec(run.value);
    return match === null ? null : yamlScalar(match[1]) ?? match[1];
  }
  const shellEntries = directChildEntries(lines, run.lineIndex + 1, regionEndIndex, run.indent);
  const shell = shellEntries.find((entry) => entry.key.toLowerCase() === 'shell');
  return shell === undefined ? null : parseShellScalar(shell.value);
}

function parseRunsOn(entry, lines, regionEndIndex) {
  const values = [];
  const raw = entry.value.trim();
  if (raw.startsWith('[') && raw.endsWith(']')) {
    for (const part of splitFlowParts(raw.slice(1, -1))) {
      const value = yamlScalar(part.text.trim());
      if (typeof value === 'string' && value.length > 0) values.push(value.toLowerCase());
    }
    return values;
  }
  if (raw !== '') {
    const value = yamlScalar(raw);
    return typeof value === 'string' && value.length > 0 ? [value.toLowerCase()] : [];
  }
  for (let index = entry.lineIndex + 1; index <= regionEndIndex; index += 1) {
    const line = lines[index];
    if (isBlankOrComment(line)) continue;
    const indent = leadingIndent(line);
    if (indent === null || indent <= entry.indent) break;
    const sequence = parseSequenceLine(line);
    if (sequence === null) continue;
    const value = yamlScalar(sequence.content.trim());
    if (typeof value === 'string' && value.length > 0) values.push(value.toLowerCase());
  }
  return values;
}

function parseStep(lines, startIndex, endIndex, anchors, context) {
  const first = parseSequenceLine(lines[startIndex]);
  if (first === null) return null;
  const dashIndent = first.indent;
  const keyEntries = [];
  let childIndent = null;

  if (first.content.trim() !== '') {
    const parsed = parseMappingContent(first.content, first.contentColumn);
    if (parsed !== null) {
      childIndent = first.contentColumn - 1;
      keyEntries.push({ ...parsed, indent: childIndent, lineIndex: startIndex, line: startIndex + 1 });
    }
  }

  for (let index = startIndex + 1; index <= endIndex; index += 1) {
    const line = lines[index];
    if (isBlankOrComment(line)) continue;
    const indent = leadingIndent(line);
    if (indent === null || indent <= dashIndent) continue;
    const sequence = parseSequenceLine(line);
    if (sequence !== null && indent === dashIndent) continue;
    const parsed = parseMappingLine(line);
    if (parsed === null) continue;
    if (childIndent === null) childIndent = parsed.indent;
    if (parsed.indent !== childIndent) continue;
    keyEntries.push({ ...parsed, lineIndex: index, line: index + 1 });
  }

  const envEntries = [];
  const duplicateEnvNames = new Set();
  const envNames = new Set();
  let run = null;
  let runCount = 0;
  let stepShell = null;
  let uses = null;
  let usesLine = null;
  let usesColumn = null;
  let withEntries = [];

  for (const entry of keyEntries) {
    const key = entry.key.toLowerCase();
    if (key === 'env') {
      const parsed = parseEnvEntries(lines, entry, endIndex, anchors);
      for (const envEntry of parsed.entries) {
        if (envNames.has(envEntry.name)) duplicateEnvNames.add(envEntry.name);
        envNames.add(envEntry.name);
        envEntries.push(envEntry);
      }
      for (const name of parsed.duplicateNames) duplicateEnvNames.add(name);
      continue;
    }
    if (key === 'run') {
      runCount += 1;
      if (run === null) {
        const parsed = parseScalarField(
          lines,
          entry.lineIndex,
          entry.indent,
          entry.value,
          entry.valueColumn,
          endIndex,
          anchors,
        );
        const firstPart = parsed.source.parts.find((part) => part.text.length > 0) ?? parsed.source.parts[0];
        run = {
          keyLine: entry.line,
          startLine: firstPart?.line ?? entry.line,
          endLine: (parsed.source.parts[parsed.source.parts.length - 1]?.line ?? entry.line),
          column: firstPart?.column ?? entry.valueColumn,
          keyColumn: entry.keyColumn,
          text: parsed.source.text,
          block: parsed.block === true,
          parts: parsed.source.parts,
          segments: parsed.source.segments,
        };
      }
      continue;
    }
    if (key === 'shell') {
      stepShell = parseShellScalar(entry.value);
      continue;
    }
    if (key === 'uses') {
      const stripped = stripNodePropertiesDetailed(entry.value, entry.valueColumn);
      if (isBlockIndicator(stripped.value) || /^\*([A-Za-z0-9_-]+)$/.test(stripped.value)) {
        const parsed = parseScalarField(lines, entry.lineIndex, entry.indent, entry.value, entry.valueColumn, endIndex, anchors);
        uses = parsed.source.text.trim();
        const firstPart = parsed.source.parts.find((part) => part.text.length > 0);
        usesLine = firstPart?.line ?? entry.line;
        usesColumn = firstPart?.column ?? stripped.column;
      } else {
        uses = yamlScalar(stripped.value);
        usesLine = entry.line;
        usesColumn = stripped.column;
      }
      continue;
    }
    if (key === 'with') {
      withEntries = parseEnvEntries(lines, entry, endIndex, anchors).entries;
    }
  }

  return {
    jobName: context.jobName ?? null,
    startLine: startIndex + 1,
    endLine: endIndex + 1,
    env: envEntries,
    run,
    uses,
    usesLine,
    usesColumn,
    with: withEntries,
    shell: stepShell,
    jobShell: context.jobShell ?? null,
    workflowShell: context.workflowShell ?? null,
    runsOn: context.runsOn ?? [],
    duplicateRun: runCount > 1,
    duplicateEnv: duplicateEnvNames.size > 0,
  };
}

function parseStepsBlock(lines, stepsEntry, regionEndIndex, anchors, context) {
  const steps = [];
  let sequenceIndent = null;
  let firstStepLine = null;
  let blockEndIndex = regionEndIndex;
  for (let index = stepsEntry.lineIndex + 1; index <= regionEndIndex; index += 1) {
    const line = lines[index];
    if (isBlankOrComment(line)) continue;
    const indent = leadingIndent(line);
    const sequenceForBoundary = parseSequenceLine(line);
    if (indent !== null && (indent < stepsEntry.indent || (indent === stepsEntry.indent && sequenceForBoundary === null))) {
      blockEndIndex = index - 1;
      break;
    }
    const sequence = sequenceForBoundary;
    if (sequence === null) continue;
    sequenceIndent = sequence.indent;
    firstStepLine = index;
    break;
  }
  if (sequenceIndent === null || firstStepLine === null) return steps;

  const starts = [];
  for (let index = firstStepLine; index <= regionEndIndex; index += 1) {
    const line = lines[index];
    if (isBlankOrComment(line)) continue;
    const indent = leadingIndent(line);
    const sequence = parseSequenceLine(line);
    if (indent !== null && (indent < stepsEntry.indent || (indent === stepsEntry.indent && sequence === null))) {
      blockEndIndex = index - 1;
      break;
    }
    if (sequence !== null && sequence.indent === sequenceIndent) starts.push(index);
  }

  for (let position = 0; position < starts.length; position += 1) {
    const start = starts[position];
    let end = position + 1 < starts.length ? starts[position + 1] - 1 : blockEndIndex;
    const step = parseStep(lines, start, end, anchors, context);
    if (step !== null) steps.push(step);
  }
  return steps;
}

function topLevelEntries(lines) {
  const entries = [];
  for (let index = 0; index < lines.length; index += 1) {
    if (isBlankOrComment(lines[index])) continue;
    const parsed = parseMappingLine(lines[index]);
    if (parsed !== null && parsed.indent === 0) entries.push({ ...parsed, lineIndex: index, line: index + 1 });
  }
  return entries;
}

function regionEndForTopLevel(lines, entry) {
  for (let index = entry.lineIndex + 1; index < lines.length; index += 1) {
    if (isBlankOrComment(lines[index])) continue;
    const indent = leadingIndent(lines[index]);
    if (indent === 0) return index - 1;
  }
  return lines.length - 1;
}

/**
 * Build positional step records for workflow jobs and composite action steps.
 * Invalid indentation, duplicate keys and malformed YAML produce an empty or
 * partial model, never an exception.
 */
export function indexWorkflowSteps(text) {
  try {
    const inputText = typeof text === 'string' && text.length > MAX_WORKFLOW_CHARACTERS
      ? text.slice(0, MAX_WORKFLOW_CHARACTERS)
      : text;
    const originalLines = workflowLines(inputText);
    const originalCharacters = typeof text === 'string' ? text.length : originalLines.join('\n').length;
    const truncated = originalLines.length > MAX_WORKFLOW_LINES || originalCharacters > MAX_WORKFLOW_CHARACTERS;
    const lines = originalLines.slice(0, MAX_WORKFLOW_LINES);
    const diagnostics = [];
    if (truncated) {
      diagnostics.push({
        code: 'workflow-parser-work-limit',
        message: 'workflow parser input limit reached; later workflow content was not analyzed',
      });
    }
    const anchors = collectAnchoredSources(lines, diagnostics);
    const top = topLevelEntries(lines);
    const byKey = new Map(top.map((entry) => [entry.key.toLowerCase(), entry]));
    const steps = [];

    let workflowShell = null;
    const defaults = byKey.get('defaults');
    if (defaults !== undefined) {
      workflowShell = parseDefaultsShell(lines, defaults, regionEndForTopLevel(lines, defaults));
    }

    const jobs = byKey.get('jobs');
    if (jobs !== undefined) {
      const jobsEnd = regionEndForTopLevel(lines, jobs);
      const jobEntries = directChildEntries(lines, jobs.lineIndex + 1, jobsEnd, jobs.indent);
      for (const job of jobEntries) {
        let jobEnd = jobsEnd;
        for (let index = job.lineIndex + 1; index <= jobsEnd; index += 1) {
          if (isBlankOrComment(lines[index])) continue;
          const parsed = parseMappingLine(lines[index]);
          if (parsed !== null && parsed.indent === job.indent) {
            jobEnd = index - 1;
            break;
          }
        }
        const direct = directChildEntries(lines, job.lineIndex + 1, jobEnd, job.indent);
        const stepsEntry = direct.find((entry) => entry.key.toLowerCase() === 'steps');
        if (stepsEntry === undefined) continue;
        const jobDefaults = direct.find((entry) => entry.key.toLowerCase() === 'defaults');
        const jobShell = jobDefaults === undefined ? null : parseDefaultsShell(lines, jobDefaults, jobEnd);
        const runsOnEntry = direct.find((entry) => entry.key.toLowerCase() === 'runs-on');
        const runsOn = runsOnEntry === undefined ? [] : parseRunsOn(runsOnEntry, lines, jobEnd);
        steps.push(
          ...parseStepsBlock(lines, stepsEntry, jobEnd, anchors, {
            jobName: job.key,
            jobShell,
            workflowShell,
            runsOn,
          }),
        );
      }
    }

    const runs = byKey.get('runs');
    if (runs !== undefined) {
      const runsEnd = regionEndForTopLevel(lines, runs);
      const direct = directChildEntries(lines, runs.lineIndex + 1, runsEnd, runs.indent);
      const stepsEntry = direct.find((entry) => entry.key.toLowerCase() === 'steps');
      if (stepsEntry !== undefined) {
        steps.push(...parseStepsBlock(lines, stepsEntry, runsEnd, anchors, { workflowShell }));
      }
    }

    const rootSteps = byKey.get('steps');
    if (rootSteps !== undefined) {
      steps.push(
        ...parseStepsBlock(lines, rootSteps, regionEndForTopLevel(lines, rootSteps), anchors, { workflowShell }),
      );
    }

    steps.sort((left, right) => left.startLine - right.startLine || compareText(left.jobName ?? '', right.jobName ?? ''));
    if (diagnostics.length > 0) Object.defineProperty(steps, 'diagnostics', { value: diagnostics, enumerable: false });
    return steps;
  } catch {
    return [];
  }
}

function scanFlowCollection(text) {
  if (text.length === 0 || (text[0] !== '[' && text[0] !== '{')) {
    return { complete: false, invalid: true, endIndex: -1 };
  }
  const expected = [];
  let quote = null;
  let escaped = false;
  let expression = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (expression) {
      if (text.startsWith('}}', index)) {
        expression = false;
        index += 1;
      }
      continue;
    }
    if (quote !== null) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\' && quote === '"') {
        escaped = true;
      } else if (char === quote) {
        if (quote === "'" && text[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (text.startsWith('${{', index)) {
      expression = true;
      index += 2;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '#' && (index === 0 || /\s/.test(text[index - 1]))) {
      while (index < text.length && text[index] !== '\n') index += 1;
      continue;
    }
    if (char === '[') expected.push(']');
    else if (char === '{') expected.push('}');
    else if (char === ']' || char === '}') {
      if (expected.length === 0 || expected[expected.length - 1] !== char) {
        return { complete: false, invalid: true, endIndex: -1 };
      }
      expected.pop();
      if (expected.length === 0) return { complete: true, invalid: false, endIndex: index };
    }
  }
  return { complete: false, invalid: false, endIndex: -1 };
}

function maskFlowComments(text) {
  const chars = text.split('');
  let quote = null;
  let escaped = false;
  let expression = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (expression) {
      if (text.startsWith('}}', index)) {
        expression = false;
        index += 1;
      }
      continue;
    }
    if (quote !== null) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\' && quote === '"') {
        escaped = true;
      } else if (char === quote) {
        if (quote === "'" && text[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (text.startsWith('${{', index)) {
      expression = true;
      index += 2;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '#' && (index === 0 || /\s/.test(text[index - 1]))) {
      while (index < text.length && text[index] !== '\n') {
        chars[index] = ' ';
        index += 1;
      }
    }
  }
  return chars.join('');
}

function collectFlowText(lines, startIndex, initialText) {
  let flowText = initialText;
  let scan = scanFlowCollection(flowText);
  let endIndex = startIndex;
  while (!scan.complete && !scan.invalid && endIndex + 1 < lines.length && endIndex - startIndex < 64) {
    endIndex += 1;
    flowText += `\n${lines[endIndex]}`;
    scan = scanFlowCollection(flowText);
  }
  return { text: flowText, endIndex, complete: scan.complete };
}

function flowParts(text, opener) {
  if (text[0] !== opener) return null;
  const scan = scanFlowCollection(text);
  if (!scan.complete) return null;
  const trailing = maskFlowComments(text.slice(scan.endIndex + 1));
  if (trailing.trim() !== '') return null;
  const inner = text.slice(1, scan.endIndex);
  const masked = maskFlowComments(inner);
  return splitFlowParts(masked).map((part) => ({
    text: inner.slice(part.start, part.end),
    maskedText: masked.slice(part.start, part.end),
    start: part.start,
    end: part.end,
    offset: part.start + 1,
  }));
}

function scalarOffsetInPart(part) {
  const leading = part.maskedText.length - part.maskedText.trimStart().length;
  const trimmed = part.maskedText.trim();
  const decoded = yamlScalar(trimmed);
  if (decoded !== 'pull_request_target') return -1;
  const quoteOffset = trimmed[0] === '"' || trimmed[0] === "'" ? 1 : 0;
  return part.offset + leading + quoteOffset;
}

function flowTriggerOffset(text) {
  if (text.length === 0) return -1;
  if (text[0] === '[') {
    const entries = flowParts(text, '[');
    if (entries === null) return -1;
    for (const part of entries) {
      const offset = scalarOffsetInPart(part);
      if (offset !== -1) return offset;
    }
    return -1;
  }
  if (text[0] !== '{') return -1;
  const entries = flowParts(text, '{');
  if (entries === null) return -1;
  for (const part of entries) {
    const pair = splitFlowKeyValue({ ...part, text: part.maskedText });
    if (pair === null) continue;
    const keyText = part.maskedText.slice(0, pair.colon);
    const leading = keyText.length - keyText.trimStart().length;
    const trimmed = keyText.trim();
    if (yamlScalar(trimmed) !== 'pull_request_target') continue;
    const quoteOffset = trimmed[0] === '"' || trimmed[0] === "'" ? 1 : 0;
    return part.offset + leading + quoteOffset;
  }
  return -1;
}

function positionInFlow(text, offset, baseLine, baseColumn) {
  const before = text.slice(0, offset);
  const lineDelta = (before.match(/\n/g) ?? []).length;
  const lastNewline = before.lastIndexOf('\n');
  return {
    line: baseLine + lineDelta,
    column: lineDelta === 0 ? baseColumn + offset : offset - lastNewline,
  };
}

/**
 * Collect valid pull_request_target trigger declarations from the top-level
 * workflow `on` value. Scalar, block sequence, block mapping, quoted keys and
 * flow collections are supported without scanning unrelated job or step text.
 */
export function collectPullRequestTargetTriggers(input) {
  const lines = Array.isArray(input) ? input : workflowLines(input);
  const matches = [];

  for (let index = 0; index < lines.length; index += 1) {
    const parsed = parseMappingLine(lines[index]);
    if (parsed === null || parsed.indent !== 0 || parsed.key.toLowerCase() !== 'on') continue;
    const raw = stripYamlComment(parsed.value).trimEnd();
    const valueStartColumn = parsed.valueColumn;
    const scalar = yamlScalar(raw);
    if (scalar === 'pull_request_target') {
      matches.push({ line: index + 1, column: valueStartColumn + raw.indexOf('pull_request_target') });
      continue;
    }

    if (raw.startsWith('[') || raw.startsWith('{')) {
      const collected = collectFlowText(lines, index, raw);
      const offset = collected.complete ? flowTriggerOffset(collected.text) : -1;
      if (offset !== -1) matches.push(positionInFlow(collected.text, offset, index + 1, valueStartColumn));
      index = Math.max(index, collected.endIndex);
      continue;
    }

    if (raw !== '') continue;
    let sequenceIndent = null;
    let mappingIndent = null;
    for (let child = index + 1; child < lines.length; child += 1) {
      const line = lines[child];
      if (isBlankOrComment(line)) continue;
      const indent = leadingIndent(line);
      if (indent === null) break;
      const sequence = parseSequenceLine(line);
      if (indent === 0 && sequence === null) break;

      if (sequenceIndent === null && mappingIndent === null) {
        const leading = leadingSpaces(line);
        const bareFlow = line.slice(leading).trimEnd();
        if (bareFlow.startsWith('[') || bareFlow.startsWith('{')) {
          const collected = collectFlowText(lines, child, bareFlow);
          const offset = collected.complete ? flowTriggerOffset(collected.text) : -1;
          if (offset !== -1) matches.push(positionInFlow(collected.text, offset, child + 1, leading + 1));
          break;
        }
      }

      if (sequence !== null) {
        if (mappingIndent === null) {
          if (sequenceIndent === null) sequenceIndent = indent;
          if (indent === sequenceIndent) {
            const value = yamlScalar(sequence.content.trim());
            if (value === 'pull_request_target') {
              matches.push({ line: child + 1, column: sequence.contentColumn + sequence.content.indexOf('pull_request_target') });
            }
          }
        }
        continue;
      }

      if (sequenceIndent !== null) {
        if (indent <= sequenceIndent) break;
        continue;
      }
      if (mappingIndent === null) {
        if (indent === 0) break;
        mappingIndent = indent;
      }
      if (indent < mappingIndent) break;
      if (indent > mappingIndent) continue;
      const mapping = parseMappingLine(line);
      if (mapping !== null && mapping.key === 'pull_request_target') {
        matches.push({ line: child + 1, column: mapping.keyColumn + line.indexOf('pull_request_target', mapping.keyColumn - 1) });
      }
    }
  }
  const seen = new Set();
  return matches.filter((entry) => {
    const key = `${entry.line}|${entry.column}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Structurally collect workflow-level and job-level permissions entries. A
 * step input named permissions is not a token permissions declaration.
 */
export function collectPermissionEntries(input) {
  const lines = Array.isArray(input) ? input.map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line)) : workflowLines(input);
  const entries = [];
  let inJobs = false;
  let jobsIndent = -1;
  let jobIndent = null;
  let jobChildIndent = null;
  let currentJob = null;

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (isBlankOrComment(line)) continue;
    const parsed = parseMappingLine(line);
    if (parsed === null) continue;
    const key = parsed.key.toLowerCase();

    if (parsed.indent === 0) {
      inJobs = key === 'jobs';
      jobsIndent = inJobs ? parsed.indent : -1;
      jobIndent = null;
      jobChildIndent = null;
      currentJob = null;
      if (key === 'permissions') {
        entries.push({
          scope: 'workflow',
          jobName: null,
          line: index + 1,
          column: parsed.keyColumn,
          value: yamlScalar(stripNodePropertiesDetailed(parsed.value, parsed.valueColumn).value) ?? '',
          valueColumn: parsed.valueColumn,
        });
      }
      continue;
    }

    if (!inJobs) continue;
    if (parsed.indent <= jobsIndent) {
      inJobs = false;
      jobIndent = null;
      jobChildIndent = null;
      currentJob = null;
      continue;
    }

    if (jobIndent === null || parsed.indent === jobIndent) {
      jobIndent = parsed.indent;
      jobChildIndent = null;
      currentJob = parsed.key;
      continue;
    }

    if (parsed.indent > jobIndent) {
      if (jobChildIndent === null) jobChildIndent = parsed.indent;
      if (parsed.indent === jobChildIndent && key === 'permissions' && currentJob !== null) {
        entries.push({
          scope: 'job',
          jobName: currentJob,
          line: index + 1,
          column: parsed.keyColumn,
          value: yamlScalar(stripNodePropertiesDetailed(parsed.value, parsed.valueColumn).value) ?? '',
          valueColumn: parsed.valueColumn,
        });
      }
    }
  }
  return entries;
}

function firstShellWord(shell) {
  const trimmed = String(shell).trim();
  if (trimmed.length === 0) return '';
  const first = /^[^\s]+/.exec(trimmed)?.[0] ?? '';
  return first.replace(/\\/g, '/').split('/').pop().toLowerCase();
}

/**
 * Resolve the effective shell for a step and report whether POSIX analysis is
 * in scope. Unspecified shells are analyzed unless every static runs-on label
 * is Windows-only.
 */
export function posixShellScope(step) {
  const explicit = step.shell ?? step.jobShell ?? step.workflowShell;
  if (explicit !== null && explicit !== undefined && String(explicit).trim() !== '') {
    const shell = firstShellWord(explicit);
    return {
      shell,
      posix: POSIX_LIKE_SHELLS.has(shell),
      explicit: true,
    };
  }
  const runsOn = Array.isArray(step.runsOn) ? step.runsOn : [];
  const exclusivelyWindows = runsOn.length > 0 && runsOn.every((label) => String(label).toLowerCase().includes('windows'));
  return { shell: null, posix: !exclusivelyWindows, explicit: false };
}

const POSIX_LIKE_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);
