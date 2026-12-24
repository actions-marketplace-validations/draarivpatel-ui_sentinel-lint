/**
 * Adapter: GitHub Actions workflow files.
 *
 * Workflow YAML is intentionally read line by line instead of through a full
 * YAML parser. Every rule here only needs indentation, keys and scalar values,
 * and a line based reader degrades gracefully on the partially malformed
 * workflows that real repositories contain.
 */

import { defineRule } from '../rule-api.mjs';
import { analyzeShellTaint } from './expression-taint.mjs';
import {
  collectPermissionEntries,
  collectPullRequestTargetTriggers,
  findYamlScalarBlockEnd,
  indexWorkflowSteps,
  indexYamlAnchors,
  lookupYamlAnchor,
  posixShellScope,
  sourcePositionAt,
} from './workflow-steps.mjs';

const WORKFLOW_GLOBS = [
  '.github/workflows/*.yml',
  '.github/workflows/*.yaml',
  'action.yml',
  'action.yaml',
  '.github/actions/*/action.yml',
  '.github/actions/*/action.yaml',
];
const REPOSITORY_WORKFLOW_GLOBS = ['.github/workflows/*.yml', '.github/workflows/*.yaml'];
const DOCS = 'docs/rules.md#';

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function leadingIndent(line) {
  const match = /^[ \t]*/.exec(line);
  return match === null ? 0 : match[0].length;
}

function workflowLines(text) {
  return String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

function isCommentLine(line) {
  return /^\s*#/.test(line);
}

// A mapping key spelled run, "run" or 'run', with optional whitespace before
// the colon. YAML permits all of those spellings and GitHub resolves them to
// the same step field.
const RUN_KEY_RE = /^([ \t]*)(?:-[ \t]+)?(?:(['"])run\2|run)[ \t]*:[ \t]*(.*)$/;

/**
 * Drop YAML node decorations such as anchors and tags from a scalar value.
 * @param {string} value
 * @returns {string}
 */
function stripNodeProperties(value) {
  let rest = stripYamlComment(String(value)).trim();
  for (;;) {
    const match = /^(?:&[A-Za-z0-9_-]+|![^\s]+)[ \t]+/.exec(rest);
    if (match === null) return rest;
    rest = rest.slice(match[0].length);
  }
}

/**
 * True when a scalar value starts a literal or folded block scalar.
 * @param {string} rest
 * @returns {boolean}
 */
function isBlockIndicator(rest) {
  return /^[|>][-+0-9]*[ \t]*(?:#.*)?$/.test(rest);
}

/**
 * Last zero-based line index that still belongs to the indented block that
 * starts after `startIndex`.
 */
function findBlockEnd(lines, startIndex, baseIndent) {
  return findYamlScalarBlockEnd(lines, startIndex, baseIndent);
}

function runKeyIndent(line) {
  const prefix = /^[ \t]*(?:-[ \t]+)?/.exec(line);
  return prefix === null ? 0 : prefix[0].length;
}

/**
 * Anchors whose value is expected to be a script. Aliases such as
 * "run: *deploy" are resolved by YAML before the runner sees the workflow,
 * so the anchored text must be scanned as if it appeared inline.
 */
function collectAnchoredBlocks(lines, options = {}) {
  const anchors = new Map();
  const indexed = indexYamlAnchors(lines, options);
  for (const anchored of indexed.definitions) {
    const index = anchored.lineIndex;
    const line = lines[index];
    const after = line.slice(anchored.afterStart);
    const rest = stripNodeProperties(after);
    const baseIndent = anchored.scalarBaseIndent ?? leadingIndent(line);
    let record = null;
    if (isBlockIndicator(rest)) {
      const end = findBlockEnd(lines, index, baseIndent);
      if (end > index) record = { startLine: index + 1, endLine: end + 1 };
    } else if (rest === '' || rest.startsWith('#')) {
      const end = findBlockEnd(lines, index, baseIndent);
      if (end > index) record = { startLine: index + 2, endLine: end + 1 };
    } else {
      record = { startLine: index + 1, endLine: index + 1 };
    }
    if (record === null) continue;
    record.lineIndex = index;
    if (!anchors.has(anchored.name)) anchors.set(anchored.name, []);
    anchors.get(anchored.name).push(record);
  }
  return { byName: anchors, diagnostics: indexed.diagnostics };
}

/**
 * Return the inclusive 1-based line ranges that hold `run:` script content.
 *
 * Quoted keys, whitespace before the colon, plain multiline scalars and
 * aliases are all valid YAML that GitHub executes, so they are collected the
 * same way as the common block scalar form.
 */
export function collectRunBlocks(lines, options = {}) {
  const anchors = collectAnchoredBlocks(lines, options);
  if (Array.isArray(options.diagnostics)) {
    for (const diagnostic of anchors.diagnostics) {
      if (!options.diagnostics.some((entry) => entry.code === diagnostic.code)) options.diagnostics.push(diagnostic);
    }
  }
  const blocks = [];
  for (let index = 0; index < lines.length; index += 1) {
    const match = RUN_KEY_RE.exec(lines[index]);
    if (match === null) continue;
    const baseIndent = runKeyIndent(lines[index]);
    const rest = stripNodeProperties(match[3] ?? '');

    if (isBlockIndicator(rest)) {
      const end = findBlockEnd(lines, index, baseIndent);
      blocks.push({ startLine: index + 1, endLine: end + 1 });
      index = end;
      continue;
    }

    if (rest === '' || rest.startsWith('#')) {
      // A plain multiline scalar: the script begins on the next line.
      const end = findBlockEnd(lines, index, baseIndent);
      if (end > index) {
        blocks.push({ startLine: index + 1, endLine: end + 1 });
        index = end;
      }
      continue;
    }

    const alias = /^\*([A-Za-z0-9_-]+)$/.exec(rest);
    if (alias !== null) {
      const anchored = lookupYamlAnchor(anchors, alias[1], index);
      if (anchored !== undefined) {
        blocks.push({ startLine: anchored.startLine, endLine: anchored.endLine });
        continue;
      }
    }

    blocks.push({ startLine: index + 1, endLine: index + 1 });
  }
  return blocks;
}

/**
 * True when a line is a mapping key plus YAML node decorations whose value
 * is a literal or folded block indicator, for example "run: |" or
 * "x-script: &deploy >-". Such a line is metadata, not executable script.
 */
function isIndicatorLine(line) {
  const key = /^[ \t]*(?:-[ \t]+)?(?:[^:#]+:[ \t]*)?/.exec(line);
  const rest = key === null ? line : line.slice(key[0].length);
  return isBlockIndicator(stripNodeProperties(rest));
}

/**
 * First line inside a block that holds executable script text. An indicator
 * line is skipped so a "${{ ... }}" inside a trailing comment there is not
 * reported as an injection.
 */
function blockContentStart(lines, block) {
  const line = lines[block.startLine - 1] ?? '';
  return isIndicatorLine(line) ? block.startLine + 1 : block.startLine;
}

/**
 * 1-based line and column of a character offset inside a block of text.
 */
function positionIn(text, offset) {
  let line = 1;
  let lineStart = 0;
  for (let index = 0; index < offset; index += 1) {
    if (text.charCodeAt(index) === 10) {
      line += 1;
      lineStart = index + 1;
    }
  }
  return { line, column: offset - lineStart + 1 };
}

/**
 * True when a GitHub expression reads input that an outside contributor can
 * control. These values must never be interpolated into a shell script.
 */
export function isUntrustedExpression(expression) {
  const compact = String(expression).replace(/\s+/g, '');
  if (/\bgithub\.head_ref\b/.test(compact)) return true;
  if (/\bgithub\.event\.inputs\b/.test(compact)) return true;
  if (/\bgithub\.event\.client_payload\b/.test(compact)) return true;
  if (/\bgithub\.event\.[A-Za-z0-9_.\[\]*-]*\.(?:title|body|message|email|page_name|head_branch)\b/.test(compact)) {
    return true;
  }
  if (/\bgithub\.event\.[A-Za-z0-9_.\[\]*-]*\.head\.(?:ref|label)\b/.test(compact)) return true;
  if (/(?:^|[^\w.])inputs\.[A-Za-z0-9_-]+/.test(compact)) return true;
  return false;
}

const scriptInjection = defineRule({
  id: 'actions/script-injection',
  title: 'Untrusted GitHub context is interpolated into a shell script',
  category: 'actions',
  severity: 'critical',
  cwe: 'CWE-94',
  docsUrl: DOCS + 'actionsscript-injection',
  rationale:
    'Pull request titles, issue bodies, commit messages and dispatch inputs are attacker controlled. Interpolating them into run: before the shell runs turns data into commands, a well documented Actions injection class.',
  fix: 'Put the value in an env: variable and reference the shell variable ("$TITLE"), which the shell treats as data. Never place ${{ github.event... }} directly in run:.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const lines = workflowLines(ctx.text);
    const yamlDiagnostics = [];
    const blocks = collectRunBlocks(lines, { diagnostics: yamlDiagnostics });
    for (const diagnostic of yamlDiagnostics) ctx.diagnostic?.(diagnostic.code, diagnostic.message);
    if (blocks.length === 0) return [];

    const findings = [];
    for (const block of blocks) {
      const contentStart = blockContentStart(lines, block);
      if (contentStart > block.endLine) continue;
      const blockLines = lines.slice(contentStart - 1, block.endLine);
      const text = blockLines.join('\n');
      // Joined text lets an expression span lines inside a block scalar,
      // which GitHub accepts and a per line regex would miss.
      const regex = /\$\{\{\s*([\s\S]*?)\s*\}\}/g;
      let match = regex.exec(text);
      while (match !== null) {
        const position = positionIn(text, match.index);
        const lineText = blockLines[position.line - 1] ?? '';
        if (isCommentLine(lineText)) {
          match = regex.exec(text);
          continue;
        }
        const expression = match[1];
        if (isUntrustedExpression(expression)) {
          const snippet =
            expression.length > 70 ? `${expression.slice(0, 70)}...` : expression;
          findings.push({
            line: contentStart + position.line - 1,
            column: position.column,
            message: `Untrusted expression "\${{ ${snippet} }}" is interpolated directly into a shell script. Assign it to env: and use the shell variable instead.`,
          });
        }
        match = regex.exec(text);
      }
    }
    return findings;
  },
});

const GITHUB_SCRIPT_RE = /^actions\/github-script(?:@|$)/i;

const githubScriptInjection = defineRule({
  id: 'actions/github-script-injection',
  title: 'Untrusted GitHub context is interpolated into an actions/github-script script',
  category: 'actions',
  severity: 'critical',
  cwe: 'CWE-94',
  owasp: ['A03:2021-Injection'],
  docsUrl: DOCS + 'actionsgithub-script-injection',
  rationale:
    'actions/github-script runs its script input as JavaScript. GitHub expands expressions before the action starts, so an attacker controlled title, body or branch name becomes part of the program and runs with the token of the job.',
  fix: 'Read the value at runtime from the event payload (context.payload.comment.body), or assign it to env: on the step and read it with process.env.NAME. Never place ${{ github.event... }} directly in script:.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const steps = indexWorkflowSteps(ctx.text);
    for (const diagnostic of steps.diagnostics ?? []) {
      ctx.diagnostic?.(diagnostic.code, diagnostic.message);
    }
    const findings = [];
    for (const step of steps) {
      if (typeof step.uses !== 'string' || !GITHUB_SCRIPT_RE.test(step.uses)) continue;
      for (const input of step.with) {
        // The runner matches action input names without regard to case.
        if (input.name.toLowerCase() !== 'script') continue;
        for (const expression of input.expressions) {
          if (!isUntrustedExpression(expression.text)) continue;
          const text = expression.text.trim();
          const snippet = text.length > 70 ? `${text.slice(0, 70)}...` : text;
          findings.push({
            line: expression.line,
            column: expression.column,
            message: `Untrusted expression "\${{ ${snippet} }}" is interpolated directly into JavaScript run by actions/github-script. Read it from context.payload, or assign it to env: and use process.env instead.`,
          });
        }
      }
    }
    return findings;
  },
});

const expressionDataflow = defineRule({
  id: 'actions/expression-dataflow',
  title: 'Untrusted step env data is expanded unsafely in a shell script',
  category: 'actions',
  severity: 'error',
  cwe: 'CWE-94',
  owasp: ['A03:2021-Injection'],
  docsUrl: DOCS + 'actionsexpression-dataflow',
  rationale:
    'Assigning attacker controlled GitHub context to env is safe only while the shell keeps it as data. Unquoted expansion, command-position use, eval, source and shell -c turn that data back into shell syntax inside the same step.',
  fix: 'Use the env variable only as a double-quoted data argument, or pass it to a non-shell API. Never use it as a command or feed it to eval, source or shell -c.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const steps = indexWorkflowSteps(ctx.text);
    for (const diagnostic of steps.diagnostics ?? []) {
      ctx.diagnostic?.(diagnostic.code, diagnostic.message);
    }
    const findings = [];

    for (const step of steps) {
      if (step.run === null || step.duplicateRun || step.duplicateEnv) continue;
      if (!posixShellScope(step).posix) continue;

      const tainted = [];
      const seenNames = new Set();
      for (const entry of step.env) {
        if (seenNames.has(entry.name)) continue;
        if (!entry.expressions.some((expression) => isUntrustedExpression(expression.text))) continue;
        seenNames.add(entry.name);
        tainted.push(entry);
      }
      if (tainted.length === 0) continue;

      const source = { text: step.run.text, parts: step.run.parts, segments: step.run.segments };
      const analysis = analyzeShellTaint(
        step.run.text,
        tainted.map((entry) => ({ name: entry.name, sourceEnv: entry.name })),
      );
      for (const diagnostic of analysis.diagnostics) {
        ctx.diagnostic?.(diagnostic.code, diagnostic.message);
      }
      if (analysis.events.length === 0) continue;

      const envByName = new Map(tainted.map((entry) => [entry.name, entry]));
      const groups = new Map();
      for (const event of analysis.events) {
        if (!groups.has(event.sourceEnv)) groups.set(event.sourceEnv, []);
        groups.get(event.sourceEnv).push(event);
      }

      const orderedGroups = [...groups.entries()].sort((left, right) => {
        const firstLeft = left[1][0];
        const firstRight = right[1][0];
        return firstLeft.start - firstRight.start || compareText(left[0], right[0]);
      });

      for (const [sourceEnv, events] of orderedGroups) {
        const env = envByName.get(sourceEnv);
        if (env === undefined) continue;
        events.sort((left, right) => left.start - right.start || left.end - right.end);
        const first = events[0];
        const position = sourcePositionAt(source, first.start);
        const endPosition = sourcePositionAt(source, first.end);
        const copiedName = first.copied ? first.copyName ?? first.variableName : null;
        let message;
        if (first.copied) {
          message = `Tainted shell variable "${copiedName}" is derived from step env variable "${sourceEnv}" and is expanded unsafely in this shell script. Quote the original env use as data or remove the copy into shell code.`;
        } else if (first.kind === 'command-word') {
          message = `Tainted step env variable "${sourceEnv}" controls part of the shell command word even though command selection must not be attacker controlled. Replace it with a fixed command and validated arguments.`;
        } else if (first.kind === 'redirection-target') {
          message = `Tainted step env variable "${sourceEnv}" is used as a shell redirection target, so attacker-controlled text can choose or alter an output path. Validate the path or replace it with a fixed location.`;
        } else if (first.kind === 'dangerous-consumer' || first.kind === 'shell-fed-heredoc') {
          message = `Tainted step env variable "${sourceEnv}" is passed to eval, source or a shell -c command. Quoting does not make that safe because the consumer interprets the value as code.`;
        } else {
          message = `Tainted step env variable "${sourceEnv}" assigned from an untrusted GitHub event expression is expanded without double quotes in this shell script. Word splitting and globbing can alter command arguments or paths, so use "$${sourceEnv}" as data or pass it to a non-shell API.`;
        }

        const related = [
          {
            file: ctx.path,
            line: env.line,
            column: env.column,
            message: 'step env assignment evidence',
            kind: 'actions/env-assignment',
          },
        ];
        const copyEvent = events.find((event) => event.copied && event.copyStart !== null);
        if (copyEvent !== undefined) {
          const copyPosition = sourcePositionAt(source, copyEvent.copyStart);
          related.push({
            file: ctx.path,
            line: copyPosition.line,
            column: copyPosition.column,
            message: `copied shell variable "${copyEvent.copyName ?? copyEvent.variableName}" assignment evidence`,
            kind: 'actions/copy-assignment',
          });
        }
        const shownEvents = events.slice(0, 4);
        const omittedUses = events.length - shownEvents.length;
        if (omittedUses > 0) {
          message += ` ${omittedUses} additional unsafe use${omittedUses === 1 ? '' : 's'} omitted from related evidence.`;
        }
        for (const event of shownEvents) {
          const usePosition = sourcePositionAt(source, event.start);
          related.push({
            file: ctx.path,
            line: usePosition.line,
            column: usePosition.column,
            message: `unsafe use of "${event.variableName}" evidence`,
            kind: 'actions/unsafe-use',
          });
        }

        findings.push({
          line: position.line,
          column: position.column,
          endLine: endPosition.line,
          endColumn: endPosition.column,
          message,
          related,
        });
      }
    }

    return findings;
  },
});

export function parseUses(line) {
  // YAML also accepts `uses :` and a quoted key; both resolve to the same
  // step field at runtime, so an unpinned action must not slip past here.
  const match = /^[ \t]*(?:-[ \t]+)?(?:(['"])uses\1|uses)[ \t]*:([ \t]*)(.*)$/.exec(line);
  if (match === null) return null;
  const rawValue = stripNodeProperties(match[3] ?? '');
  const spec = yamlScalar(rawValue);
  const rawScalar = stripYamlComment(match[3]).trimStart();
  const quotedOffset = rawScalar.startsWith('"') || rawScalar.startsWith("'") ? 1 : 0;
  const column = match[0].length - match[3].length + 1 + quotedOffset;
  if (typeof spec !== 'string' || spec.length === 0) {
    return { spec: null, column, invalid: true };
  }
  return { spec, column };
}

export function isPinnedActionRef(ref) {
  return /^[0-9a-fA-F]{40}$/.test(ref);
}

const FIRST_PARTY_ACTION_OWNERS = new Set(['actions', 'github']);

function configuredTrustedActions(config) {
  if (config === null || typeof config !== 'object' || !Array.isArray(config.trustedActions)) return [];
  return config.trustedActions.map((entry) => String(entry).toLowerCase());
}

function isTrustedActionPath(pathPart, trustedActions) {
  const normalized = String(pathPart).toLowerCase();
  for (const trusted of trustedActions) {
    if (normalized === trusted || normalized.startsWith(`${trusted}/`)) return true;
  }
  return false;
}

const ACTIONS_LOCK_PATH = '.github/workflows/actions.lock';
const LOCKFILE_COMMIT_RE = /^(?:sha1-[0-9a-fA-F]{40}|sha256-[0-9a-fA-F]{64})$/;

function stripYamlComment(text) {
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

function isInvalidYamlRawCodePoint(codePoint) {
  if (codePoint === 0x09) return false;
  if (codePoint < 0x20 || codePoint === 0x7f) return true;
  if (codePoint >= 0xd800 && codePoint <= 0xdfff) return true;
  if (codePoint === 0xfffe || codePoint === 0xffff) return true;
  return codePoint >= 0x80 && codePoint <= 0x9f && codePoint !== 0x85;
}

function decodeYamlDoubleQuoted(value) {
  if (value.length < 2 || value[0] !== '"' || value[value.length - 1] !== '"') return null;
  const end = value.length - 1;
  let decoded = '';
  for (let index = 1; index < end;) {
    const rawCodePoint = value.codePointAt(index);
    const rawChar = String.fromCodePoint(rawCodePoint);
    if (rawChar !== '\\') {
      if (rawChar === '"' || isInvalidYamlRawCodePoint(rawCodePoint)) return null;
      decoded += rawChar;
      index += rawCodePoint > 0xffff ? 2 : 1;
      continue;
    }

    index += 1;
    if (index >= end) return null;
    const escape = value[index];
    const simple = YAML_DOUBLE_QUOTED_ESCAPES.get(escape);
    if (simple !== undefined) {
      decoded += simple;
      index += 1;
      continue;
    }

    const width = escape === 'x' ? 2 : escape === 'u' ? 4 : escape === 'U' ? 8 : 0;
    if (width === 0 || index + width >= end) return null;
    const digits = value.slice(index + 1, index + 1 + width);
    if (!/^[0-9a-fA-F]+$/.test(digits)) return null;
    const codePoint = Number.parseInt(digits, 16);
    if (codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) return null;
    decoded += String.fromCodePoint(codePoint);
    index += width + 1;
  }
  return decoded;
}

function decodeYamlSingleQuoted(value) {
  if (value.length < 2 || value[0] !== "'" || value[value.length - 1] !== "'") return null;
  const end = value.length - 1;
  let decoded = '';
  for (let index = 1; index < end;) {
    const rawCodePoint = value.codePointAt(index);
    const rawChar = String.fromCodePoint(rawCodePoint);
    if (rawChar === "'") {
      if (index + 1 >= end || value[index + 1] !== "'") return null;
      decoded += "'";
      index += 2;
      continue;
    }
    if (isInvalidYamlRawCodePoint(rawCodePoint)) return null;
    decoded += rawChar;
    index += rawCodePoint > 0xffff ? 2 : 1;
  }
  return decoded;
}

function yamlScalar(raw) {
  const value = stripYamlComment(String(raw)).trim();
  if (value.length >= 2 && value[0] === "'" && value[value.length - 1] === "'") {
    return decodeYamlSingleQuoted(value);
  }
  if (value.length >= 2 && value[0] === '"' && value[value.length - 1] === '"') {
    return decodeYamlDoubleQuoted(value);
  }
  if (value[0] === "'" || value[0] === '"') return null;
  return value;
}

function typedYamlScalar(raw) {
  const value = stripYamlComment(String(raw)).trim();
  if (value.length === 0) return { kind: 'null', value: null };
  if (value[0] === "'" || value[0] === '"') {
    const decoded = yamlScalar(value);
    return decoded === null ? null : { kind: 'string', value: decoded };
  }
  if (/^(?:null|Null|NULL|~)$/.test(value)) return { kind: 'null', value: null };
  if (/^(?:true|True|TRUE|false|False|FALSE)$/.test(value)) {
    return { kind: 'boolean', value: value.toLowerCase() === 'true' };
  }
  if (/^[-+]?[0-9]+$/.test(value)) return { kind: 'number', value: Number(value) };
  if (/^0o[0-7]+$/.test(value)) return { kind: 'number', value: Number.parseInt(value.slice(2), 8) };
  if (/^0x[0-9a-fA-F]+$/.test(value)) return { kind: 'number', value: Number.parseInt(value.slice(2), 16) };
  if (/^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$/.test(value)) {
    return { kind: 'float', value: Number(value) };
  }
  if (/^[-+]?\.(?:inf|Inf|INF)$/.test(value)) {
    return { kind: 'float', value: value.startsWith('-') ? -Infinity : Infinity };
  }
  if (/^\.(?:nan|NaN|NAN)$/.test(value)) return { kind: 'float', value: NaN };
  return { kind: 'string', value };
}

function splitYamlMappingContent(content) {
  let quote = null;
  let escaped = false;
  for (let index = 0; index < content.length; index += 1) {
    const char = content[index];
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
    if (char === ':' && (index + 1 === content.length || /\s/.test(content[index + 1]))) {
      return { keyRaw: content.slice(0, index), rawValue: content.slice(index + 1) };
    }
  }
  return null;
}

function parseYamlFlowSequence(raw) {
  const value = String(raw).trim();
  if (!value.startsWith('[') || !value.endsWith(']')) return undefined;
  const inner = value.slice(1, -1).trim();
  const items = [];
  if (inner === '') return { type: 'seq', items };
  let start = 0;
  let quote = null;
  let escaped = false;
  for (let index = 0; index <= inner.length; index += 1) {
    const char = inner[index];
    const atEnd = index === inner.length;
    if (!atEnd && quote !== null) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (quote === '"' && char === '\\') {
        escaped = true;
        continue;
      }
      if (char === quote) {
        if (quote === "'" && inner[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (!atEnd && (char === '"' || char === "'")) {
      quote = char;
      continue;
    }
    if (!atEnd && (char === '[' || char === ']' || char === '{' || char === '}')) return undefined;
    if (atEnd || char === ',') {
      const scalar = typedYamlScalar(inner.slice(start, index).trim());
      if (scalar === null) return undefined;
      items.push({ type: 'scalar', ...scalar });
      start = index + 1;
    }
  }
  return { type: 'seq', items };
}

function parseInlineYamlValue(raw) {
  const value = String(raw).trim();
  if (value === '{}') return { type: 'map', entries: new Map() };
  if (value.startsWith('[')) return parseYamlFlowSequence(value);
  if (value.startsWith('{') || value.startsWith('&') || value.startsWith('!') || value.startsWith('*')) return undefined;
  const scalar = typedYamlScalar(value);
  return scalar === null ? undefined : { type: 'scalar', ...scalar };
}

function isSequenceLine(content) {
  return content === '-' || /^-[ \t]+/.test(content);
}

function parseYamlSubset(text) {
  const lines = [];
  for (const rawLine of workflowLines(text)) {
    if (/^[ \t]*\t/.test(rawLine)) return null;
    const withoutComment = stripYamlComment(rawLine).replace(/[ \t]+$/u, '');
    if (withoutComment.trim() === '') continue;
    const indent = leadingIndent(withoutComment);
    if (indent > 256) return null;
    lines.push({ indent, content: withoutComment.slice(indent) });
  }
  if (lines.length === 0) return null;

  let index = 0;

  function parseBlock(indent) {
    if (index >= lines.length || lines[index].indent !== indent) return undefined;
    return isSequenceLine(lines[index].content) ? parseSequence(indent) : parseMapping(indent);
  }

  function parseMapping(indent) {
    const entries = new Map();
    while (index < lines.length) {
      const line = lines[index];
      if (line.indent < indent) break;
      if (line.indent > indent || isSequenceLine(line.content)) return undefined;
      const mapping = splitYamlMappingContent(line.content);
      if (mapping === null) return undefined;
      const key = typedYamlScalar(mapping.keyRaw);
      if (key === null || key.kind !== 'string' || key.value === '' || entries.has(key.value)) return undefined;
      index += 1;
      let value;
      if (mapping.rawValue.trim() !== '') {
        value = parseInlineYamlValue(mapping.rawValue);
      } else if (index < lines.length && lines[index].indent > indent) {
        value = parseBlock(lines[index].indent);
      } else {
        value = { type: 'scalar', kind: 'null', value: null };
      }
      if (value === undefined) return undefined;
      entries.set(key.value, value);
    }
    return { type: 'map', entries };
  }

  function parseSequence(indent) {
    const items = [];
    while (index < lines.length) {
      const line = lines[index];
      if (line.indent < indent) break;
      if (line.indent > indent) return undefined;
      if (!isSequenceLine(line.content)) break;
      const rest = line.content === '-' ? '' : line.content.replace(/^-[ \t]+/, '');
      index += 1;
      let value;
      if (rest.trim() !== '') {
        value = parseInlineYamlValue(rest);
      } else if (index < lines.length && lines[index].indent > indent) {
        value = parseBlock(lines[index].indent);
      } else {
        value = { type: 'scalar', kind: 'null', value: null };
      }
      if (value === undefined) return undefined;
      items.push(value);
    }
    return { type: 'seq', items };
  }

  const root = parseBlock(lines[0].indent);
  if (root === undefined || index !== lines.length) return null;
  return root;
}

function canonicalActionKey(spec) {
  const at = spec.indexOf('@');
  const pathPart = at === -1 ? spec : spec.slice(0, at);
  const ref = at === -1 ? null : spec.slice(at + 1);
  const parts = pathPart.split('/');
  if (parts.length > 0) parts[0] = parts[0].toLowerCase();
  if (parts.length > 1) parts[1] = parts[1].toLowerCase();
  return `${parts.join('/')}${ref === null ? '' : `@${ref}`}`;
}

function parseLockPin(value) {
  if (typeof value !== 'string' || value.length === 0 || /[\s\u0000-\u001f\u007f]/u.test(value)) return null;
  const at = value.indexOf('@');
  if (at <= 0 || at === value.length - 1) return null;
  const repoPath = value.slice(0, at);
  const ref = value.slice(at + 1);
  const parts = repoPath.split('/');
  if (parts.length !== 2 || ref.includes(':')) return null;
  if (!/^[A-Za-z0-9_.-]+$/.test(parts[0]) || !/^[A-Za-z0-9_.-]+$/.test(parts[1])) return null;
  if (parts[0] === '.' || parts[0] === '..' || parts[1] === '.' || parts[1] === '..') return null;
  const owner = parts[0].toLowerCase();
  const repo = parts[1].toLowerCase();
  return { canonical: `${owner}/${repo}@${ref}`, ref };
}

function scalarNode(node, kind) {
  return node !== undefined && node !== null && node.type === 'scalar' && node.kind === kind ? node : null;
}

function stringNode(node) {
  const scalar = scalarNode(node, 'string');
  return scalar === null || scalar.value.length === 0 ? null : scalar.value;
}

function positiveIntegerNode(node) {
  const scalar = scalarNode(node, 'number');
  return scalar !== null && Number.isSafeInteger(scalar.value) && scalar.value > 0 ? scalar.value : null;
}

function isSafeLockWorkflowPath(filePath) {
  if (typeof filePath !== 'string' || filePath.length === 0 || filePath.startsWith('/')) return false;
  if (/[\u0000-\u001f\u007f\\:]/u.test(filePath)) return false;
  return !filePath.split('/').includes('..');
}

function isEligibleLockWorkflowPath(filePath) {
  return /^\.github\/workflows\/[^/]+\.(?:yml|yaml)$/.test(filePath);
}

function validAlgoHexCommit(value) {
  return LOCKFILE_COMMIT_RE.test(value);
}

function canonicalSequencePins(node) {
  if (node === undefined || node.type !== 'seq') return null;
  const pins = [];
  const seen = new Set();
  for (const item of node.items) {
    const value = stringNode(item);
    const pin = value === null ? null : parseLockPin(value);
    if (pin === null || seen.has(pin.canonical)) return null;
    seen.add(pin.canonical);
    pins.push(pin.canonical);
  }
  return pins;
}

function invalidActionsLock() {
  return { version: null, workflows: new Map(), dependencies: new Map(), valid: false };
}

export function parseActionsLock(text) {
  const invalid = invalidActionsLock();
  if (typeof text !== 'string' || text.length > 1024 * 1024) return invalid;
  let root;
  try {
    root = parseYamlSubset(text);
  } catch {
    return invalid;
  }
  if (root === null || root.type !== 'map') return invalid;

  for (const key of root.entries.keys()) {
    if (key !== 'version' && key !== 'workflows' && key !== 'dependencies') return invalid;
  }
  const version = stringNode(root.entries.get('version'));
  if (version !== 'v0.0.3') return invalid;

  const workflows = new Map();
  const workflowsNode = root.entries.get('workflows');
  if (workflowsNode !== undefined) {
    if (workflowsNode.type !== 'map') return invalid;
    for (const [workflowPath, listNode] of workflowsNode.entries) {
      if (!isSafeLockWorkflowPath(workflowPath)) return invalid;
      const pins = canonicalSequencePins(listNode);
      if (pins === null) return invalid;
      workflows.set(workflowPath, pins);
    }
  }

  const dependencies = new Map();
  const dependenciesNode = root.entries.get('dependencies');
  if (dependenciesNode !== undefined) {
    if (dependenciesNode.type !== 'map') return invalid;
    for (const [rawKey, actionNode] of dependenciesNode.entries) {
      const pin = parseLockPin(rawKey);
      if (pin === null || actionNode.type !== 'map' || dependencies.has(pin.canonical)) return invalid;
      const allowed = new Set(['hostname', 'ref', 'commit', 'owner_id', 'repo_id', 'uses']);
      for (const field of actionNode.entries.keys()) {
        if (!allowed.has(field)) return invalid;
      }
      const ref = stringNode(actionNode.entries.get('ref'));
      const commit = stringNode(actionNode.entries.get('commit'));
      const ownerId = positiveIntegerNode(actionNode.entries.get('owner_id'));
      const repoId = positiveIntegerNode(actionNode.entries.get('repo_id'));
      if (ref === null || commit === null || ownerId === null || repoId === null || !validAlgoHexCommit(commit)) return invalid;
      const hostnameNode = actionNode.entries.get('hostname');
      let hostname = null;
      if (hostnameNode !== undefined) {
        hostname = stringNode(hostnameNode);
        if (hostname === null || !/^(github\.com|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ghe\.com)$/.test(hostname)) return invalid;
      }
      const usesNode = actionNode.entries.get('uses');
      let uses = [];
      if (usesNode !== undefined) {
        uses = canonicalSequencePins(usesNode);
        if (uses === null) return invalid;
      }
      const fullSha = /^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(pin.ref);
      if (!fullSha && ref !== pin.ref) return invalid;
      if (fullSha) {
        const digest = commit.slice(commit.indexOf('-') + 1).toLowerCase();
        if (digest !== pin.ref.toLowerCase()) return invalid;
      }
      dependencies.set(pin.canonical, { ref, commit, ownerId, repoId, hostname, uses });
    }
  }

  for (const pins of workflows.values()) {
    for (const pin of pins) {
      if (!dependencies.has(pin)) return invalid;
    }
  }
  for (const action of dependencies.values()) {
    for (const pin of action.uses) {
      if (!dependencies.has(pin)) return invalid;
    }
  }

  const color = new Map();
  for (const start of dependencies.keys()) {
    if (color.get(start) === 2) continue;
    color.set(start, 1);
    const stack = [{ key: start, nextIndex: 0 }];
    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      const action = dependencies.get(frame.key);
      const uses = action === undefined ? [] : action.uses;
      if (frame.nextIndex >= uses.length) {
        color.set(frame.key, 2);
        stack.pop();
        continue;
      }
      const next = uses[frame.nextIndex];
      frame.nextIndex += 1;
      const nextColor = color.get(next);
      if (nextColor === 1) return invalid;
      if (nextColor === 2) continue;
      color.set(next, 1);
      stack.push({ key: next, nextIndex: 0 });
    }
  }

  return { version, workflows, dependencies, valid: true };
}

const actionsLockCache = new WeakMap();

function readActionsLock(ctx) {
  if (typeof ctx.read !== 'function') return null;
  let text = null;
  try {
    text = ctx.read(ACTIONS_LOCK_PATH);
  } catch {
    return null;
  }
  if (typeof text !== 'string') return null;
  const cacheKey = Array.isArray(ctx.files) ? ctx.files : null;
  if (cacheKey !== null) {
    const cached = actionsLockCache.get(cacheKey);
    if (cached !== undefined && cached.text === text) return cached.parsed;
  }
  const parsed = parseActionsLock(text);
  if (cacheKey !== null) actionsLockCache.set(cacheKey, { text, parsed });
  return parsed;
}

function isPinnedByActionsLock(spec, workflowPath, lock) {
  if (lock === null || lock.valid !== true || !isEligibleLockWorkflowPath(workflowPath)) return false;
  const key = canonicalActionKey(spec);
  const workflowEntries = lock.workflows.get(workflowPath);
  if (!Array.isArray(workflowEntries) || !workflowEntries.includes(key)) return false;
  const dependency = lock.dependencies.get(key);
  return dependency !== undefined && LOCKFILE_COMMIT_RE.test(dependency.commit ?? '');
}

export function assessUnpinnedActionReference(spec, workflowPath, config, lock) {
  if (spec.startsWith('./') || spec.startsWith('$/') || spec.startsWith('docker://')) return null;
  const at = spec.lastIndexOf('@');
  const pathPart = at === -1 ? spec : spec.slice(0, at);
  const owner = pathPart.split('/')[0].toLowerCase();
  if (FIRST_PARTY_ACTION_OWNERS.has(owner)) return null;
  if (isTrustedActionPath(pathPart, configuredTrustedActions(config))) return null;
  const ref = at === -1 ? null : spec.slice(at + 1);
  if (ref !== null && isPinnedActionRef(ref)) return null;
  if (isPinnedByActionsLock(spec, workflowPath, lock)) return null;
  return { ref, pathPart };
}

const unpinnedAction = defineRule({
  id: 'actions/unpinned-action',
  title: 'Third-party action is referenced by a mutable tag or branch',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-1357',
  docsUrl: DOCS + 'actionsunpinned-action',
  rationale:
    'A tag such as v4 or a branch such as main can be moved by the action owner, and a compromised release then runs in your workflow with your secrets. A full commit SHA freezes the reviewed code. First party actions, workspace local actions, self-repository actions and references pinned by a workflow lockfile are exempt.',
  fix: 'Pin the action to a full 40 character commit SHA and let a dependency bot update it deliberately.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const findings = [];
    const lines = workflowLines(ctx.text);
    const lock = ctx.config.trustedActionsLockEnforcement === true ? readActionsLock(ctx) : null;
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      if (isCommentLine(line)) continue;
      const parsed = parseUses(line);
      if (parsed === null) continue;
      const { spec, column } = parsed;
      if (spec === null) {
        findings.push({
          line: index + 1,
          column,
          message:
            'This uses value cannot be decoded safely, so it is treated as unpinned; write a literal action reference and pin it to a full 40 character commit SHA.',
        });
        continue;
      }
      const assessment = assessUnpinnedActionReference(spec, ctx.path, ctx.config, lock);
      if (assessment === null) continue;
      findings.push({
        line: index + 1,
        column,
        message:
          assessment.ref === null
            ? `Third-party action "${spec}" has no version reference and is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.`
            : `Third-party action "${spec}" uses ref "${assessment.ref}" but is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.`,
      });
    }
    return findings;
  },
});

const writeAllPermissions = defineRule({
  id: 'actions/write-all-permissions',
  title: 'Workflow grants write-all token permissions',
  category: 'actions',
  severity: 'error',
  cwe: 'CWE-272',
  docsUrl: DOCS + 'actionswrite-all-permissions',
  rationale:
    'GITHUB_TOKEN with write-all lets any compromised step push code, publish packages, modify releases or edit issues. Most jobs only need read access to their own repository.',
  fix: 'Declare least privilege, for example permissions: { contents: read }, and grant write scopes only on the job that needs them.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    return collectPermissionEntries(ctx.text)
      .filter((entry) => entry.value.toLowerCase() === 'write-all')
      .map((entry) => ({
        line: entry.line,
        column: entry.column,
        message:
          'This workflow grants the GITHUB_TOKEN write-all permissions. Declare the smallest read and write scopes each job needs.',
      }));
  },
});

export function hasPullRequestTarget(lines) {
  return collectPullRequestTargetTriggers(lines).length > 0;
}

/**
 * Structurally collect checkout inputs that put pull request code into a
 * pull_request_target workflow. Inputs on any other action are not checkout
 * evidence, even when their names happen to be ref or repository.
 */
export function collectPullRequestTargetCheckoutEvidence(lines, diagnostics = null) {
  if (!hasPullRequestTarget(lines)) return [];
  const steps = indexWorkflowSteps(lines.join('\n'));
  if (diagnostics !== null) diagnostics.push(...(steps.diagnostics ?? []));
  const findings = [];
  for (const step of steps) {
    if (typeof step.uses !== 'string') continue;
    const actionPath = step.uses.split('@')[0].toLowerCase();
    if (actionPath !== 'actions/checkout') continue;
    for (const input of step.with ?? []) {
      const expression = expressionText(input.value ?? '');
      const inputName = input.name.toLowerCase();
      if (inputName === 'ref') {
        const headRef = /github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)/.test(expression);
        const pullNumber = /github\.event\.pull_request\.number/.test(expression);
        const pullRef = /\brefs\/pull\//.test(input.value ?? '') && expression.length > 0;
        if (!headRef && !pullNumber && !pullRef) continue;
        findings.push({
          line: input.valueLine,
          column: input.valueColumn,
          kind: 'head',
          message: 'pull_request_target runs with repository secrets, but this checkout uses the pull request head. Replace the trigger with pull_request, or isolate this checkout in an unprivileged workflow.',
        });
      } else if (inputName === 'repository' && /github\.event\.pull_request\.head\.repo/.test(expression)) {
        findings.push({
          line: input.valueLine,
          column: input.valueColumn,
          kind: 'repository',
          message: 'pull_request_target checks out the fork repository, so outside code can run with base repository secrets and a write scoped token.',
        });
      }
    }
  }
  return findings;
}

const REF_VALUE_RE = /^([ \t]*)(?:-[ \t]+)?(?:(['"])ref\2|ref)[ \t]*:[ \t]*(.*)$/;
const REPOSITORY_VALUE_RE =
  /^([ \t]*)(?:-[ \t]+)?(?:(['"])repository\2|repository)[ \t]*:[ \t]*(.*)$/;

/**
 * Collect `key: value` entries, joining indented continuation lines so a
 * `${{ ... }}` expression that spans lines is still seen as one value.
 * @returns {{line: number, column: number, value: string}[]}
 */
function collectKeyValues(lines, pattern) {
  const results = [];
  for (let index = 0; index < lines.length; index += 1) {
    if (isCommentLine(lines[index])) continue;
    const match = pattern.exec(lines[index]);
    if (match === null) continue;
    let value = match[3] ?? '';
    let cursor = index;
    const opens = () => (value.match(/\$\{\{/g) ?? []).length;
    const closes = () => (value.match(/\}\}/g) ?? []).length;
    while (opens() > closes() && cursor + 1 < lines.length) {
      cursor += 1;
      value += '\n' + lines[cursor];
    }
    results.push({ line: index + 1, column: match[1].length + 1, value });
    index = cursor;
  }
  return results;
}

/**
 * Flatten every GitHub expression in a value into one whitespace free
 * string so a multiline expression still matches the context patterns.
 */
function expressionText(value) {
  const parts = [];
  let index = 0;
  while (index < value.length) {
    const start = value.indexOf('${{', index);
    if (start === -1) break;
    const end = value.indexOf('}}', start + 3);
    if (end === -1) break;
    parts.push(value.slice(start + 3, end).replace(/\s+/g, ''));
    index = end + 2;
  }
  return parts.join(' ');
}

const pullRequestTargetCheckout = defineRule({
  id: 'actions/pull-request-target-checkout',
  title: 'pull_request_target workflow checks out untrusted pull request code',
  category: 'actions',
  severity: 'critical',
  cwe: 'CWE-829',
  docsUrl: DOCS + 'actionspull-request-target-checkout',
  rationale:
    'pull_request_target runs with the base repository secrets and a write scoped token. Checking out the pull request head, or the fork repository, lets outside code run in that privileged context, which is a full compromise path.',
  fix: 'Use the pull_request trigger for code that needs to build the contribution, or split a privileged commenting job from an unprivileged build job that never uses secrets.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const lines = workflowLines(ctx.text);
    const parserDiagnostics = [];
    const evidence = collectPullRequestTargetCheckoutEvidence(lines, parserDiagnostics);
    for (const diagnostic of parserDiagnostics) ctx.diagnostic?.(diagnostic.code, diagnostic.message);
    return evidence.map((entry) => ({
      line: entry.line,
      column: entry.column,
      message: entry.message,
    }));
  },
});

function mappingKey(line) {
  const match = /^([ \t]*)(?:(['"])(.*?)\2|([A-Za-z0-9_.-]+))[ \t]*:(?:[ \t]*(.*))?$/.exec(line);
  if (match === null) return null;
  return {
    indent: match[1].length,
    key: match[3] ?? match[4],
    column: match[1].length + 1,
  };
}

/**
 * Approximate the workflow and job permission blocks that matter for token
 * scope. This is deliberately structural rather than a text search: an input
 * named permissions under a step must not count as a job permissions block.
 */
export function analyzeWorkflowPermissions(inputLines) {
  const lines = inputLines.map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  const jobs = [];
  let topLevelPermissions = false;
  let inJobs = false;
  let jobsIndent = -1;
  let jobIndent = null;
  let jobChildIndent = null;
  let currentJob = null;

  function finishJob() {
    if (currentJob !== null) jobs.push(currentJob);
    currentJob = null;
  }

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line.trim() === '' || isCommentLine(line)) continue;
    const parsed = mappingKey(line);
    if (parsed === null) continue;
    const key = parsed.key.toLowerCase();

    if (parsed.indent === 0) {
      finishJob();
      if (key === 'permissions') topLevelPermissions = true;
      inJobs = key === 'jobs';
      jobsIndent = inJobs ? parsed.indent : -1;
      jobIndent = null;
      jobChildIndent = null;
      continue;
    }

    if (!inJobs) continue;
    if (parsed.indent <= jobsIndent) {
      finishJob();
      inJobs = false;
      jobIndent = null;
      jobChildIndent = null;
      continue;
    }

    if (jobIndent === null || parsed.indent === jobIndent) {
      finishJob();
      jobIndent = parsed.indent;
      jobChildIndent = null;
      currentJob = {
        name: parsed.key,
        line: index + 1,
        column: parsed.column,
        hasPermissions: false,
      };
      continue;
    }

    if (parsed.indent > jobIndent) {
      if (jobChildIndent === null) jobChildIndent = parsed.indent;
      if (parsed.indent === jobChildIndent && key === 'permissions' && currentJob !== null) {
        currentJob.hasPermissions = true;
      }
    }
  }

  finishJob();
  return { topLevelPermissions, jobs };
}

function firstContentLine(lines) {
  for (let index = 0; index < lines.length; index += 1) {
    if (lines[index].trim() === '' || isCommentLine(lines[index])) continue;
    return { line: index + 1, column: (/^[ \t]*/.exec(lines[index]) ?? [''])[0].length + 1 };
  }
  return { line: 1, column: 1 };
}

const missingPermissions = defineRule({
  id: 'actions/missing-permissions',
  title: 'Workflow job has no explicit GITHUB_TOKEN permissions',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-272',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: DOCS + 'actionsmissing-permissions',
  rationale:
    'When neither the workflow nor a job declares permissions, the job inherits repository dependent defaults that may include write scopes. Explicit permissions make the token contract reviewable and prevent silent widening when repository defaults change.',
  fix: 'Add a workflow level permissions block such as contents: read, or give every uncovered job the smallest permissions block it needs.',
  appliesTo: REPOSITORY_WORKFLOW_GLOBS,
  check(ctx) {
    const lines = workflowLines(ctx.text);
    const analysis = analyzeWorkflowPermissions(lines);
    if (analysis.topLevelPermissions) return [];

    if (analysis.jobs.length === 0) {
      const first = firstContentLine(lines);
      return [
        {
          line: first.line,
          column: first.column,
          message:
            'This workflow declares no explicit permissions at workflow or job level. Add a least privilege permissions block instead of inheriting repository defaults.',
        },
      ];
    }

    return analysis.jobs
      .filter((job) => !job.hasPermissions)
      .map((job) => ({
        line: job.line,
        column: job.column,
        message: `Job "${job.name}" has no explicit permissions and no workflow level permissions block covers it. Declare least privilege for this job or the workflow.`,
      }));
  },
});

function continuationEnded(line) {
  return /\\[ \t]*$/.test(line);
}

function hasOpenExpression(text) {
  const opens = (text.match(/\$\{\{/g) ?? []).length;
  const closes = (text.match(/\}\}/g) ?? []).length;
  return opens > closes;
}

function heredocDelimiter(text) {
  const match = /<<-?[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_-]*)\1/.exec(text);
  return match === null ? null : match[2];
}

/**
 * Collect logical shell units inside a run block. Continuation lines and
 * heredoc bodies stay attached to the command that consumes them, which keeps
 * GITHUB_ENV writes precise without treating an entire multi-command run block
 * as one finding.
 */
export function collectShellUnits(lines, block) {
  const contentStart = blockContentStart(lines, block);
  if (contentStart > block.endLine) return [];
  const blockLines = lines.slice(contentStart - 1, block.endLine);
  const units = [];

  let index = 0;
  while (index < blockLines.length) {
    if (blockLines[index].trim() === '' || isCommentLine(blockLines[index])) {
      index += 1;
      continue;
    }

    const start = index;
    let cursor = index;
    const parts = [blockLines[cursor]];
    while (
      (continuationEnded(blockLines[cursor]) || hasOpenExpression(parts.join('\n'))) &&
      cursor + 1 < blockLines.length
    ) {
      cursor += 1;
      parts.push(blockLines[cursor]);
    }

    let text = parts.join('\n');
    const delimiter = heredocDelimiter(text);
    if (delimiter !== null) {
      while (cursor + 1 < blockLines.length) {
        cursor += 1;
        parts.push(blockLines[cursor]);
        if (blockLines[cursor].trim() === delimiter) break;
      }
      text = parts.join('\n');
    }

    units.push({
      startLine: contentStart + start,
      endLine: contentStart + cursor,
      text,
    });
    index = cursor + 1;
  }
  return units;
}

const GITHUB_FILE_TARGET_RE =
  /(?:\$\{GITHUB_ENV\}|\$GITHUB_ENV\b|\$\{GITHUB_PATH\}|\$GITHUB_PATH\b|\$env:GITHUB_ENV\b|\$env:GITHUB_PATH\b)/;

const envFileInjection = defineRule({
  id: 'actions/env-file-injection',
  title: 'Untrusted GitHub context is written to GITHUB_ENV or GITHUB_PATH',
  category: 'actions',
  severity: 'critical',
  cwe: 'CWE-94',
  owasp: ['A03:2021-Injection'],
  docsUrl: DOCS + 'actionsenv-file-injection',
  rationale:
    'GITHUB_ENV and GITHUB_PATH are command files consumed by the runner. Writing pull request or issue controlled text there can poison later steps, alter executable resolution and bypass the shell variable separation that makes direct script interpolation safe.',
  fix: 'Do not write attacker controlled values to runner command files. Validate them against a strict allowlist first, or pass trusted data through ordinary step outputs and env variables.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const lines = workflowLines(ctx.text);
    const yamlDiagnostics = [];
    const blocks = collectRunBlocks(lines, { diagnostics: yamlDiagnostics });
    for (const diagnostic of yamlDiagnostics) ctx.diagnostic?.(diagnostic.code, diagnostic.message);
    const findings = [];

    for (const block of blocks) {
      for (const unit of collectShellUnits(lines, block)) {
        const target = GITHUB_FILE_TARGET_RE.exec(unit.text);
        if (target === null) continue;
        const expressionRegex = /\$\{\{\s*([\s\S]*?)\s*\}\}/g;
        let match = expressionRegex.exec(unit.text);
        while (match !== null) {
          const position = positionIn(unit.text, match.index);
          const unitLines = unit.text.split('\n');
          const lineText = unitLines[position.line - 1] ?? '';
          if (!isCommentLine(lineText) && isUntrustedExpression(match[1])) {
            const targetName = /GITHUB_PATH/.test(target[0]) ? 'GITHUB_PATH' : 'GITHUB_ENV';
            const snippet = match[1].replace(/\s+/g, ' ').trim();
            findings.push({
              line: unit.startLine + position.line - 1,
              column: position.column,
              message: `Untrusted expression "\${{ ${snippet} }}" is written to ${targetName}. Runner command files must never receive pull request or issue controlled text.`,
            });
            break;
          }
          match = expressionRegex.exec(unit.text);
        }
      }
    }
    return findings;
  },
});

export const actionRules = Object.freeze([
  scriptInjection,
  githubScriptInjection,
  expressionDataflow,
  unpinnedAction,
  writeAllPermissions,
  pullRequestTargetCheckout,
  missingPermissions,
  envFileInjection,
]);
