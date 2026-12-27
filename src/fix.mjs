/**
 * --fix: move untrusted expressions out of run scripts and into env.
 *
 * Planning is pure: it turns a scan result into new file text plus a list of
 * findings that were left alone. Every edit is an insertion or a replacement
 * at a known offset, so all other characters stay as they are. A planned file
 * is checked with the rules again before it is offered. Writing is a separate
 * step that refuses links, files outside the root and files that changed.
 */

import { randomBytes } from 'node:crypto';
import { constants, promises as fs } from 'node:fs';
import path from 'node:path';
import { DEFAULT_CONFIG } from './config.mjs';
import { planPosixScript, planPowerShellScript } from './fix-shell.mjs';
import { matchesAnyGlob } from './globs.mjs';
import { buildIgnoreMap } from './ignore.mjs';
import { analyzeShellTaint } from './rules/expression-taint.mjs';
import { describeExpression, findExpressions, isUntrustedPath } from './rules/expressions.mjs';
import { BUILTIN_RULES } from './rules/index.mjs';
import { readWorkflow, startsWithNoclobber } from './rules/workflow-steps.mjs';
import { lowerText, mapEntries, scalarNode, scalarOffset, visitEntries } from './rules/yaml-reader.mjs';
import { compareText, singleLine } from './text.mjs';
import { writeTarget } from './write-target.mjs';

export const FIXABLE_RULE = 'actions/script-injection';

// The dataflow rule stops reading a script at 50,000 characters.
const MAX_SCRIPT = 50000;
const MAX_EXPRESSION = 1000;
const MAX_NAME = 40;

export const REASONS = Object.freeze({
  noStep: 'it is not in the run: of a step that --fix can read',
  shared: 'the step uses a YAML anchor or alias, so the edit could change other steps',
  duplicate: 'the step has a duplicate key',
  form: 'the step is written in a YAML form that --fix does not change',
  yaml: 'the YAML around the script could not be read',
  lineBreaks: 'the file has unusual line breaks',
  longScript: 'the script is too long or too unclear to check',
  expression: 'the expression is too long or spans lines',
  envContext: 'the expression reads env, which can differ inside env:',
  suppression: 'a suppression comment above the step would no longer match',
  shell: 'the shell of the step is not bash, sh or PowerShell',
  cmd: 'cmd expands a variable before it reads the command, so quoting does not help',
  unknownShell: 'the shell is not known, so set shell: on the step',
  dataflow: 'the script would still use the value in an unsafe way',
  verify: 'the edited file did not pass the check that follows the edit',
  size: 'the file would become larger than maxFileSize',
});

export function applyEdits(text, edits) {
  let output = '';
  let cursor = 0;
  for (const edit of edits) {
    output += text.slice(cursor, edit.start) + edit.text;
    cursor = edit.end;
  }
  return output + text.slice(cursor);
}

// The shell of a step

const POSIX_SHELL = /^(?:\/(?:usr\/)?bin\/)?(?:bash|sh|dash)$/;
const POWERSHELL = /^(?:pwsh|powershell)$/;
const POSIX_RUNNER = /ubuntu|linux|macos|debian|alpine/;

/** Which reader fits the step, and the shell name the dataflow rule uses. */
function shellOf(step) {
  const explicit = step.shell ?? step.jobShell ?? step.workflowShell;
  if (explicit !== null && explicit.trim() !== '') {
    if (explicit.length > 200) return { reason: REASONS.shell };
    const [program, ...options] = explicit.trim().split(/\s+/);
    if (/^cmd(?:\.exe)?$/i.test(program)) return { reason: REASONS.cmd };
    if (POWERSHELL.test(program) && options.length === 0) return { kind: 'powershell' };
    const known = options.every((option) => /^(?:-[abd-z]+|--[a-z]+|\{0\}|errexit|nounset|pipefail|xtrace)$/.test(option));
    const isTemplate = options.length === 0 || options[options.length - 1] === '{0}';
    if (POSIX_SHELL.test(program) && known && isTemplate) return { kind: 'posix', name: path.posix.basename(program) };
    return { reason: REASONS.shell };
  }
  // A job container is Linux, and GitHub runs its steps in sh.
  if (step.inContainer) return { kind: 'posix', name: 'sh' };
  if (step.runsOn.some((label) => label.includes('${{'))) return { reason: REASONS.unknownShell };
  const isWindows = step.runsOn.some((label) => label.includes('windows'));
  const isPosix = step.runsOn.some((label) => POSIX_RUNNER.test(label));
  if (isWindows === isPosix) return { reason: REASONS.unknownShell };
  return isWindows ? { kind: 'powershell' } : { kind: 'posix', name: 'bash' };
}

// The YAML around a script

function lineStartOf(text, offset) {
  return text.lastIndexOf('\n', offset - 1) + 1;
}

/** Offset after the line break of the line that holds `offset`, or -1. */
function nextLineOf(text, offset) {
  return text.indexOf('\n', offset) + 1 || -1;
}

/** Text between a key and its value, without a comment. Empty for "key:". */
function afterKey(text, entry) {
  const rest = /^[^\r\n]*/.exec(text.slice(entry.key.end, entry.key.end + 2000))[0];
  return /^\s*:(.*?)(?:\s+#.*)?$/.exec(rest)?.[1].trim() ?? null;
}

/** Where a run key stands: its indentation, and whether a "- " is before it. */
function readLayout(text, map, entry) {
  if (map.flow || entry.key.value !== 'run' || entry.value.tag !== undefined || afterKey(text, entry) === null) return null;
  const lineStart = lineStartOf(text, entry.key.start);
  const before = text.slice(lineStart, entry.key.start);
  if (!/^ *(?:- +)?$/.test(before)) return null;
  return { map, entry, lineStart, indent: before.length, onDash: before.includes('-') };
}

/** The source range and the escaping of new text for a range of the script. */
function rangeInFile(node, start, end) {
  const from = scalarOffset(node, start);
  if (node.style === 'single' || node.style === 'double') {
    return { from, to: end < node.value.length ? scalarOffset(node, end) : node.end - 1 };
  }
  return { from, to: scalarOffset(node, end - 1) + 1 };
}

function encodeFor(node, value) {
  if (node.style === 'double') return value.replace(/["\\]/g, '\\$&');
  return node.style === 'single' ? value.replace(/'/g, "''") : value;
}

/** Decide where new env entries go. Gives a reason, or an edit for a list of entries. */
function readEnv(text, layout, eol) {
  const { map, indent } = layout;
  if (mapEntries(map, '<<').length > 0) return { reason: REASONS.shared };
  const found = mapEntries(map, 'env');
  if (found.length > 1) return { reason: REASONS.duplicate };
  const pad = ' '.repeat(indent);

  if (found.length === 0) {
    if (layout.onDash) {
      const above = text.slice(lineStartOf(text, layout.lineStart - 1), layout.lineStart);
      if (layout.lineStart > 0 && above.includes('sentinel-ignore-next-line')) return { reason: REASONS.suppression };
      const at = layout.entry.key.start;
      return { edit: (entries) => ({ start: at, end: at, text: `env:${eol}${entries.map((entry) => `${pad}  ${entry}${eol}`).join('')}${pad}` }) };
    }
    // The new key goes above the comments that belong to run. Text of a block
    // scalar can look like a comment too, but it is indented further.
    let at = layout.lineStart;
    while (at > map.start) {
      const above = lineStartOf(text, at - 1);
      if (above < map.start || !text.startsWith(`${pad}#`, above)) break;
      at = above;
    }
    return { edit: (entries) => ({ start: at, end: at, text: `${pad}env:${eol}${entries.map((entry) => `${pad}  ${entry}${eol}`).join('')}` }) };
  }

  const [entry] = found;
  const { value } = entry;
  if (value.kind === 'alias') return { reason: REASONS.shared };
  if (entry.key.value !== 'env' || value.tag !== undefined) return { reason: REASONS.form };
  if (value.kind === 'map' && value.flow) {
    if (text[value.start] !== '{') return { reason: REASONS.form };
    let at = value.start + 1;
    while (text[at] === ' ') at += 1;
    const isLast = value.entries.length === 0;
    const endsLine = /[\r\n#]/.test(text[at]);
    if (isLast || endsLine) at = value.start + 1;
    const space = text[value.start + 1] === ' ' || endsLine ? ' ' : '';
    return {
      isFlow: true,
      edit: (entries) => {
        const list = entries.join(', ');
        return { start: at, end: at, text: isLast ? `${space}${list}` : endsLine ? `${space}${list},` : `${list}, ` };
      },
    };
  }

  const isEmpty = value.kind === 'scalar' && value.style === 'empty';
  if ((!isEmpty && value.kind !== 'map') || afterKey(text, entry) !== '') return { reason: REASONS.form };
  let childPad = `${pad}  `;
  if (!isEmpty) {
    const first = value.entries[0].key;
    childPad = text.slice(lineStartOf(text, first.start), first.start);
    if (!/^ +$/.test(childPad)) return { reason: REASONS.form };
  }
  const at = nextLineOf(text, entry.key.end);
  if (at === -1) return { edit: (entries) => ({ start: text.length, end: text.length, text: entries.map((item) => `${eol}${childPad}${item}`).join('') }) };
  return { edit: (entries) => ({ start: at, end: at, text: entries.map((item) => `${childPad}${item}${eol}`).join('') }) };
}

function envValue(expression, isFlow) {
  const value = `\${{ ${expression} }}`;
  if (!isFlow && !/:(?:\s|$)|\s#/.test(value)) return value;
  return /["\\]/.test(value) ? `'${value.replace(/'/g, "''")}'` : `"${value}"`;
}

// Variable names

const ENTITY_NAMES = Object.freeze({ pull_request: 'PR', pull_request_review: 'REVIEW', discussion_comment: 'COMMENT' });

/** A readable name for the first untrusted value in an expression. */
function baseVariableName(expression) {
  let parts = (describeExpression(expression).paths.find(isUntrustedPath) ?? []).filter((part) => /^[a-z0-9_-]+$/.test(part));
  if (parts[0] === 'github') parts = parts.slice(1);
  if (parts[0] === 'event') parts = parts.slice(1);
  if (parts[0] === 'inputs') parts = ['input', ...parts.slice(1)];
  if (Object.hasOwn(ENTITY_NAMES, parts[0] ?? '')) parts = [ENTITY_NAMES[parts[0]], ...parts.slice(1)];
  const name = parts.join('_').replace(/-/g, '_').toUpperCase().slice(0, MAX_NAME).replace(/_+$/, '');
  return /^[A-Z]/.test(name) && !/^(?:GITHUB|RUNNER|ACTIONS)_/.test(name) ? name : 'UNTRUSTED_VALUE';
}

/**
 * Names that the file already mentions anywhere, whatever their case. The
 * property in "github.head_ref" is not a variable, so it does not count.
 */
function usedNames(text) {
  return new Set((text.match(/(?<!\bgithub\.)\b[A-Za-z_][A-Za-z0-9_]*/g) ?? []).map((name) => name.toUpperCase()));
}

/** A name in the env of the step that already holds exactly this expression. */
function existingName(step, expression, script) {
  const entry = step.env.find(({ name, value }) => {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return false;
    const [only, ...others] = findExpressions(value);
    return only !== undefined && others.length === 0 && only.start === 0 && only.end === value.length && only.text.trim() === expression;
  });
  if (entry === undefined) return null;
  // The script must only ever read it: "$NAME" or "${NAME}".
  const all = script.match(new RegExp(`(?<![A-Za-z0-9_])${entry.name}(?![A-Za-z0-9_])`, 'g')) ?? [];
  const reads = script.match(new RegExp(`\\$(?:${entry.name}(?![A-Za-z0-9_])|\\{${entry.name}\\})`, 'g')) ?? [];
  return all.length === reads.length ? entry.name : null;
}

/** Unsafe uses per env name, found the way the dataflow rule finds them. */
function countUnsafeUses(script, step, names, shell) {
  const tainted = new Set(names);
  for (const { name } of step.env) if (step.scope.get(name.toLowerCase())?.untrusted) tainted.add(name);
  const analysis = analyzeShellTaint(script, [...tainted].map((name) => ({ name, sourceEnv: name })), { shell, noclobber: startsWithNoclobber(step) });
  const counts = new Map();
  for (const event of analysis.events) counts.set(event.sourceEnv, (counts.get(event.sourceEnv) ?? 0) + 1);
  return { counts, complete: analysis.diagnostics.length === 0 };
}

/** Plan the edits of one step. Targets are findings with their expression. */
function planStep(file, step, targets) {
  const { text } = file;
  const { node } = step.run;
  const skipped = [];
  const skipAll = (reason, list = targets) => {
    for (const target of list) skipped.push({ target, reason });
    return { edits: [], fixed: [], skipped };
  };

  const owner = file.owners.get(node);
  if (owner === undefined || file.uses.get(node) !== 1) return skipAll(REASONS.shared);
  const { map } = owner;
  if (file.anchors.some((anchor) => anchor.offset < map.end && anchor.node.end > map.start)) return skipAll(REASONS.shared);
  if (step.duplicateRun || step.duplicateEnv) return skipAll(REASONS.duplicate);
  const layout = readLayout(text, map, owner.entry);
  if (layout === null) return skipAll(REASONS.form);
  const env = readEnv(text, layout, file.eol);
  if (env.reason !== undefined) return skipAll(env.reason);
  const shell = shellOf(step);
  if (shell.reason !== undefined) return skipAll(shell.reason);
  const script = node.value;
  if (script.length > MAX_SCRIPT) return skipAll(REASONS.longScript);
  const expressions = findExpressions(script).map((found) => ({ ...found, text: found.text.trim() }));
  // An expression that never closes would be read as shell text.
  if (expressions.length !== script.split('${{').length - 1) return skipAll(REASONS.expression);

  const wanted = new Map();
  for (const target of targets) {
    const expression = expressions.find((found) => found.start === target.start);
    if (expression.text.length > MAX_EXPRESSION || /[\r\n]/.test(expression.text)) skipAll(REASONS.expression, [target]);
    else if (describeExpression(expression.text).paths.some((parts) => parts[0] === 'env')) skipAll(REASONS.envContext, [target]);
    else wanted.set(expression.start, { target, expression });
  }

  const planScript = shell.kind === 'posix' ? planPosixScript : planPowerShellScript;
  const plans = planScript(script, expressions, new Set(wanted.keys()));
  let changes = [];
  const names = new Map();
  const taken = new Set();
  for (const [start, plan] of plans) {
    const { target, expression } = wanted.get(start);
    if (plan.reason !== undefined) {
      skipAll(plan.reason, [target]);
      continue;
    }
    // The characters in the file must be the ones the shell reader saw.
    const { from, to } = rangeInFile(node, plan.start, plan.end);
    const seen = script.slice(plan.start, plan.end);
    if (text.slice(from, to) !== encodeFor(node, seen) && text.slice(from, to) !== seen) {
      skipAll(REASONS.yaml, [target]);
      continue;
    }
    if (!names.has(expression.text)) {
      const existing = existingName(step, expression.text, script);
      let name = existing;
      if (existing === null) {
        const base = baseVariableName(expression.text);
        name = base;
        for (let suffix = 2; file.names.has(name) || taken.has(name); suffix += 1) name = `${base}_${suffix}`;
        taken.add(name);
      }
      names.set(expression.text, { name, isNew: existing === null });
    }
    changes.push({ target, plan, from, to, name: names.get(expression.text).name });
  }

  // A value that reaches an unsafe place through its variable stays reported.
  if (shell.kind === 'posix' && changes.length > 0) {
    const before = countUnsafeUses(script, step, [], shell.name);
    for (let round = 0; changes.length > 0; round += 1) {
      changes.sort((left, right) => left.plan.start - right.plan.start);
      const edited = applyEdits(script, changes.map(({ plan, name }) => ({ start: plan.start, end: plan.end, text: plan.render(name) })));
      const after = countUnsafeUses(edited, step, changes.map(({ name }) => name), shell.name);
      if (!after.complete || !before.complete || round > 8) {
        skipAll(REASONS.longScript, changes.map(({ target }) => target));
        changes = [];
        break;
      }
      const isUnsafe = ({ name }) => (after.counts.get(name) ?? 0) > (before.counts.get(name) ?? 0);
      const unsafe = changes.filter(isUnsafe);
      if (unsafe.length === 0) break;
      skipAll(REASONS.dataflow, unsafe.map(({ target }) => target));
      changes = changes.filter((change) => !isUnsafe(change));
    }
  }
  if (changes.length === 0) return { edits: [], fixed: [], skipped };

  const edits = changes.map(({ plan, from, to, name }) => ({ start: from, end: to, text: encodeFor(node, plan.render(name)) }));
  const used = new Set(changes.map(({ name }) => name));
  const entries = [...names]
    .filter(([, { name, isNew }]) => isNew && used.has(name))
    .map(([expression, { name }]) => `${name}: ${envValue(expression, env.isFlow === true)}`);
  if (entries.length > 0) edits.push(env.edit(entries));
  return { edits, fixed: changes.map(({ target, name }) => ({ target, name })), skipped };
}

// Checking and planning a file

const CHECK_RULES = BUILTIN_RULES.filter((rule) => rule.category === 'actions' && rule.scope === 'file');

/** Unsuppressed findings per actions rule, and the diagnostics of those rules. */
function checkText(filePath, text) {
  const file = { path: filePath, name: path.posix.basename(filePath), ext: path.posix.extname(filePath), size: text.length, text };
  const ignores = buildIgnoreMap(text);
  const counts = new Map();
  for (const rule of CHECK_RULES) {
    if (!matchesAnyGlob(filePath, rule.appliesTo)) continue;
    const seen = new Set();
    const diagnostic = (code) => counts.set(`${rule.id} ${code}`, 1);
    const ctx = {
      path: filePath, file, text, lines: text.split('\n'), lineCount: 0, root: '', config: DEFAULT_CONFIG,
      files: [file], paths: [filePath], read: () => null, report: () => {}, diagnostic,
    };
    for (const finding of rule.check(ctx) ?? []) {
      if (!ignores.isSuppressed(finding.line, rule.id)) seen.add(`${finding.line}:${finding.column}`);
    }
    counts.set(rule.id, seen.size);
  }
  return counts;
}

/** True when the edit took away that many findings of one rule and changed nothing for the others. */
export function passesCheck(filePath, before, after, fixedCount, ruleId = FIXABLE_RULE) {
  const expected = checkText(filePath, before);
  expected.set(ruleId, (expected.get(ruleId) ?? 0) - fixedCount);
  const actual = checkText(filePath, after);
  return expected.size === actual.size && [...expected].every(([key, count]) => actual.get(key) === count);
}

function planFile(source, findings, maxFileSize) {
  const { text } = source;
  const describe = ({ target: { finding }, reason }) => ({ file: source.path, line: finding.line, column: finding.column, reason });
  const targets = findings.map((finding) => ({ finding }));
  const skipAll = (reason) => ({ edits: [], after: text, fixed: [], skipped: targets.map((target) => describe({ target, reason })) });

  if (source.linkTarget !== undefined) return skipAll('the file is a symbolic link');
  if (source.nonUtf8) return skipAll('the file is not valid UTF-8');

  // Editors and other YAML readers do not agree on these.
  if (/\r(?!\n)|[\u0085\u2028\u2029]/.test(text)) return skipAll(REASONS.lineBreaks);
  const model = readWorkflow(text);
  const { yaml } = model;
  if (yaml.errors.length > 0 || model.limited) return skipAll(REASONS.yaml);

  const file = { text, anchors: yaml.anchors, names: usedNames(text), owners: new Map(), uses: new Map(), eol: '\n' };
  const firstBreak = text.indexOf('\n');
  if (firstBreak > 0 && text[firstBreak - 1] === '\r') file.eol = '\r\n';
  visitEntries(yaml, (entry, map) => {
    if (entry.value.kind === 'scalar' && lowerText(scalarNode(entry.key)) === 'run') file.owners.set(entry.value, { entry, map });
  });

  // Findings name a line and a column, so find the expression that is there.
  const byPlace = new Map();
  for (const step of model.steps) {
    if (step.run === null) continue;
    const { node } = step.run;
    file.uses.set(node, (file.uses.get(node) ?? 0) + 1);
    if (file.uses.get(node) > 1) continue;
    for (const { start } of findExpressions(node.value)) {
      const place = yaml.position(scalarOffset(node, start));
      byPlace.set(`${place.line}:${place.column}`, { step, start });
    }
  }
  const byStep = new Map();
  const skipped = [];
  for (const target of targets) {
    const place = byPlace.get(`${target.finding.line}:${target.finding.column}`);
    if (place === undefined) {
      skipped.push({ target, reason: REASONS.noStep });
      continue;
    }
    target.start = place.start;
    if (!byStep.has(place.step)) byStep.set(place.step, []);
    byStep.get(place.step).push(target);
  }

  const edits = [];
  const fixed = [];
  for (const [step, stepTargets] of byStep) {
    const plan = planStep(file, step, stepTargets);
    edits.push(...plan.edits);
    fixed.push(...plan.fixed);
    skipped.push(...plan.skipped);
  }
  if (edits.length === 0) return { edits, after: text, fixed: [], skipped: skipped.map(describe) };

  edits.sort((left, right) => left.start - right.start || left.end - right.end);
  const after = applyEdits(text, edits);
  // Three bytes for a byte order mark. A larger file would not be scanned.
  if (Buffer.byteLength(after) + 3 > maxFileSize) return skipAll(REASONS.size);
  if (!passesCheck(source.path, text, after, fixed.length)) return skipAll(REASONS.verify);
  return {
    edits,
    after,
    fixed: fixed.map(({ target: { finding }, name }) => ({ file: source.path, line: finding.line, column: finding.column, name })),
    skipped: skipped.map(describe),
  };
}

export function byPosition(left, right) {
  return compareText(left.file, right.file) || left.line - right.line || left.column - right.column;
}

/**
 * Plan the edits for a scan result. Nothing is written.
 *
 * Only findings in the result are looked at, so suppressed findings, excluded
 * files and a rule that is off never lead to an edit.
 *
 * @param {object} result Result returned by scan().
 * @param {{maxFileSize?: number}} [options]
 * @returns {{files: object[], fixed: object[], skipped: object[]}}
 */
export function planFixes(result, options = {}) {
  const maxFileSize = options.maxFileSize ?? DEFAULT_CONFIG.maxFileSize;
  const byFile = new Map();
  for (const finding of result.findings) {
    if (finding.ruleId !== FIXABLE_RULE) continue;
    if (!byFile.has(finding.file)) byFile.set(finding.file, []);
    byFile.get(finding.file).push(finding);
  }
  const files = [];
  const fixed = [];
  const skipped = [];
  for (const source of result.files) {
    const findings = byFile.get(source.path);
    if (findings === undefined) continue;
    const plan = planFile(source, findings, maxFileSize);
    skipped.push(...plan.skipped);
    if (plan.fixed.length === 0) continue;
    plan.fixed.sort(byPosition);
    fixed.push(...plan.fixed);
    files.push({
      path: source.path,
      absolutePath: source.absolutePath,
      before: source.text,
      after: plan.after,
      edits: plan.edits,
      fixed: plan.fixed,
    });
  }
  return { files, fixed: fixed.sort(byPosition), skipped: skipped.sort(byPosition) };
}

// Showing a plan

/** Text of a scanned file without what a terminal or a CI log would act on. */
function clean(text) {
  return text.split('\t').map(singleLine).join('\t');
}

/**
 * Render planned edits as a unified diff without context lines, so that it
 * shows nothing of the file except the lines that change.
 * @param {{path: string, before: string, after: string, edits: object[]}[]} files
 * @returns {string}
 */
export function formatFixDiff(files) {
  const out = [];
  for (const { path: filePath, before, edits } of files) {
    const name = singleLine(filePath);
    out.push(`--- a/${name}\n+++ b/${name}\n`);
    let shift = 0;
    let line = 0;
    let position = 0;
    for (let index = 0; index < edits.length;) {
      while (position < edits[index].start) {
        const next = before.indexOf('\n', position);
        if (next === -1 || next >= edits[index].start) break;
        position = next + 1;
        line += 1;
      }
      const group = [];
      let end = position;
      // Edits that share a line, or sit on neighboring lines, form one hunk.
      while (index < edits.length && (group.length === 0 || edits[index].start <= end)) {
        group.push(edits[index]);
        const next = before.indexOf('\n', Math.max(end - 1, edits[index].end));
        end = Math.max(end, next === -1 ? before.length : next + 1);
        index += 1;
      }
      const from = position;
      const oldLines = splitLines(before.slice(from, end));
      const newLines = splitLines(
        applyEdits(before.slice(from, end), group.map((edit) => ({ ...edit, start: edit.start - from, end: edit.end - from }))),
      );
      const count = oldLines.length;
      let head = 0;
      while (head < oldLines.length && head < newLines.length && oldLines[head] === newLines[head]) head += 1;
      while (oldLines.length > head && newLines.length > head && oldLines[oldLines.length - 1] === newLines[newLines.length - 1]) {
        oldLines.pop();
        newLines.pop();
      }
      const removed = oldLines.slice(head);
      const added = newLines.slice(head);
      const start = line + head + 1;
      const range = (first, length) => `${length === 0 ? first - 1 : first}${length === 1 ? '' : `,${length}`}`;
      out.push(`@@ -${range(start, removed.length)} +${range(start + shift, added.length)} @@\n`);
      for (const entry of removed) out.push(diffLine('-', entry));
      for (const entry of added) out.push(diffLine('+', entry));
      shift += added.length - removed.length;
      line += count;
      position = end;
    }
  }
  return out.join('');
}

function splitLines(text) {
  return text.match(/[^\n]*\n|[^\n]+$/g) ?? [];
}

function diffLine(sign, line) {
  const [, content, ending] = /^([^]*?)(\r?\n|)$/.exec(line);
  return `${sign}${clean(content)}${ending === '' ? '\n\\ No newline at end of file\n' : ending}`;
}

/**
 * List what was fixed and what was left alone. File names are the only text
 * taken from the scanned folder, apart from names made of plain letters.
 * @param {{fixed: object[], skipped: object[]}} plan
 * @param {{dryRun?: boolean, quiet?: boolean}} [options]
 * @returns {string}
 */
export function formatFixSummary(plan, options = {}) {
  const out = [];
  const place = (entry) => `${singleLine(entry.file)}:${entry.line}:${entry.column}`;
  const verb = options.dryRun === true ? 'would fix' : 'fixed';
  if (options.quiet !== true) {
    for (const entry of plan.fixed) out.push(`sentinel-lint: ${verb} ${place(entry)} with ${entry.name}\n`);
    for (const entry of plan.skipped) out.push(`sentinel-lint: skipped ${place(entry)}: ${entry.reason}\n`);
  }
  const files = new Set(plan.fixed.map((entry) => entry.file)).size;
  const count = (number, word) => `${number} ${word}${number === 1 ? '' : 's'}`;
  out.push(
    `sentinel-lint: ${verb} ${count(plan.fixed.length, 'finding')} in ${count(files, 'file')}, skipped ${plan.skipped.length}\n`,
  );
  return out.join('');
}

// Writing a plan

const BYTE_ORDER_MARK = Buffer.from([0xef, 0xbb, 0xbf]);

class WriteRefused extends Error {}

function refuse(reason) {
  throw new WriteRefused(reason);
}

/** The file as it is now, or a refusal when it is not a plain file in the root. */
async function inspectFile(root, filePath) {
  const directory = path.dirname(filePath);
  const isInside = (candidate) => candidate === root || candidate.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
  if (!isInside(directory) || (await writeTarget(directory)) !== directory) refuse('its folder is outside the scanned folder or a link');
  const stat = await fs.lstat(filePath, { bigint: true });
  if (!stat.isFile()) refuse('it is not a regular file');
  return stat;
}

async function writeFixedFile(root, file) {
  const stat = await inspectFile(root, file.absolutePath);
  // Replacing a file needs no permission on the file itself, so ask.
  await fs.access(file.absolutePath, constants.W_OK);
  const bytes = await fs.readFile(file.absolutePath);
  const hasMark = bytes.subarray(0, 3).equals(BYTE_ORDER_MARK);
  const mark = hasMark ? BYTE_ORDER_MARK : Buffer.alloc(0);
  if (!bytes.equals(Buffer.concat([mark, Buffer.from(file.before)]))) {
    refuse('it changed after the scan or is not valid UTF-8');
  }

  const temporary = path.join(
    path.dirname(file.absolutePath),
    `.${path.basename(file.absolutePath)}.${randomBytes(6).toString('hex')}.tmp`,
  );
  let handle = null;
  try {
    handle = await fs.open(temporary, 'wx', 0o600);
    await handle.writeFile(Buffer.concat([mark, Buffer.from(file.after)]));
    await handle.chmod(Number(stat.mode & 0o7777n));
    await handle.sync();
    await handle.close();
    const now = await inspectFile(root, file.absolutePath);
    if (now.ino !== stat.ino || now.size !== stat.size || now.mtimeNs !== stat.mtimeNs) refuse('it changed after the scan');
    // A rename replaces the name itself, so it never writes through a link and
    // a reader sees either the old or the new file.
    await fs.rename(temporary, file.absolutePath);
  } catch (error) {
    await handle?.close().catch(() => {});
    if (handle !== null) await fs.rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}

/**
 * Write planned files. A file that cannot be written safely is left as it is
 * and its findings move to the skipped list.
 *
 * @param {string} root Real path of the scanned folder.
 * @param {{files: object[], fixed: object[], skipped: object[]}} plan
 * @returns {Promise<{files: object[], fixed: object[], skipped: object[]}>}
 */
export async function applyFixes(root, plan) {
  const files = [];
  const skipped = [...plan.skipped];
  for (const file of plan.files) {
    try {
      await writeFixedFile(root, file);
      files.push(file);
    } catch (error) {
      const why = error instanceof WriteRefused ? error.message : error.code ?? 'unknown error';
      for (const { name: _name, ...place } of file.fixed) skipped.push({ ...place, reason: `the file was not written: ${why}` });
    }
  }
  return { files, fixed: files.flatMap((file) => file.fixed), skipped: skipped.sort(byPosition) };
}
