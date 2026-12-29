/**
 * Workflow model for GitHub Actions files.
 *
 * Built on the shared YAML reader, so a step reads the same however it is
 * written: block or flow style, quoted, escaped or explicit keys, anchors and
 * aliases. Every part keeps its position in the source file.
 *
 * Pure module: no file system, process or network access.
 */

import { noteLimit } from '../limits.mjs';
import { EMPTY_SCOPE, describeExpression, findExpressions, joinSources, nestScope, readsMore, withEnvWrites, withMatrixScope } from './expressions.mjs';
import { MAX_YAML_DEPTH, lowerText, lowerWord, mapEntries, readYaml, resolveNode, scalarNode, scalarOffset, visitEntries } from './yaml-reader.mjs';

export const MAX_WORKFLOW_LINES = 200000;
export const MAX_WORKFLOW_CHARACTERS = 2000000;
// An alias uses the same script, env, step or job again. The rest can differ,
// so every use is analyzed, up to this many characters in one file.
const MAX_REPEATED_CHARACTERS = 4_000_000;
// The same for all files of one scan together.
const MAX_REPEATED_IN_SCAN = 6_000_000;
// What one entry of a repeated mapping or list counts for.
const REPEATED_ENTRY_COST = 40;
// What a repeated step or job counts for besides its entries.
const REPEATED_BLOCK_COST = 200;
const MODEL_CACHE_SIZE = 32;
// Every rule reads every workflow, so a scan keeps this many characters of them.
const MODEL_CACHE_CHARACTERS = 4_000_000;

const PULL_REQUEST_TARGET = 'pull_request_target';
const UNREADABLE_TEXT = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u0084\u0086-\u009f\ufffe\uffff]/;

export function workflowLines(text) {
  return String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

function inputText(input) {
  return Array.isArray(input) ? input.join('\n') : String(input);
}

/** Text of a scalar node plus segments that map offsets back to the file. */
function scalarSource(yaml, node) {
  if (node === null) return { text: '', segments: [], node: null, yaml };
  return {
    text: node.value,
    node,
    yaml,
    get segments() {
      return node.runs.map((run) => ({ start: run.start, end: run.end, ...yaml.position(run.source) }));
    },
  };
}

/** Map an offset in decoded scalar text back to its repository position. */
export function sourcePositionAt(source, offset) {
  if (source.node === null || source.node === undefined) return { line: 1, column: 1 };
  return source.yaml.position(scalarOffset(source.node, offset));
}

/**
 * Extract GitHub expressions from text or from a scalar source.
 */
export function extractExpressions(source) {
  if (typeof source === 'string') return findExpressions(source);
  return findExpressions(source.text).map((found) => ({ ...found, ...sourcePositionAt(source, found.start) }));
}

function firstText(node) {
  return node.runs.length === 0 ? node.start : scalarOffset(node, 0);
}

function readNamedValues(yaml, node) {
  const map = resolveNode(node);
  if (map === null || map.kind !== 'map') return [];
  const values = [];
  for (const entry of map.entries) {
    const key = scalarNode(entry.key);
    const value = scalarNode(entry.value);
    if (key === null || key.value === '' || value === null) continue;
    const source = scalarSource(yaml, value);
    const keyPosition = yaml.position(entry.key.start);
    const valuePosition = yaml.position(entry.value.start);
    values.push({
      name: key.value,
      value: value.value,
      ...keyPosition,
      valueLine: valuePosition.line,
      valueColumn: valuePosition.column,
      expressions: extractExpressions(source),
      readsMore: readsMore(value.value),
    });
  }
  return values;
}

function lastScalar(entries) {
  return entries.length === 0 ? null : scalarNode(entries[entries.length - 1].value);
}

function scalarText(node) {
  return node === null || node.style === 'empty' ? null : node.value;
}

function readDefaultsShell(node) {
  for (const defaults of mapEntries(node, 'defaults')) {
    for (const run of mapEntries(defaults.value, 'run')) {
      const shell = scalarText(lastScalar(mapEntries(run.value, 'shell')));
      if (shell !== null && shell !== '') return shell;
    }
  }
  return null;
}

/** Labels of one runs-on value. Many jobs can share it, so they stay with the node. */
function runnerLabels(node) {
  if (node.labels !== undefined) return node.labels;
  const labels = new Set();
  // Aliases can name one node any number of times. It adds its labels once.
  const visited = new Set();
  const queue = [node];
  for (let index = 0; index < queue.length; index += 1) {
    const value = resolveNode(queue[index]);
    if (value === null || visited.has(value)) continue;
    visited.add(value);
    if (value.kind === 'scalar' && value.value !== '') labels.add(lowerWord(value));
    else if (value.kind === 'seq') for (const item of value.items) scalarNode(item) !== null && queue.push(item);
    else if (value.kind === 'map') for (const entry of mapEntries(value, 'labels')) queue.push(entry.value);
  }
  node.labels = [...labels];
  return node.labels;
}

function readRunsOn(node) {
  const values = mapEntries(node, 'runs-on').map((entry) => resolveNode(entry.value)).filter((value) => value !== null);
  return values.length === 1 ? runnerLabels(values[0]) : values.flatMap(runnerLabels);
}

function readRun(yaml, entry) {
  const node = scalarNode(entry.value);
  if (node === null) return null;
  const keyPosition = yaml.position(entry.key.start);
  const start = yaml.position(firstText(node));
  const source = scalarSource(yaml, node);
  return {
    keyLine: keyPosition.line,
    keyColumn: keyPosition.column,
    startLine: start.line,
    endLine: yaml.position(node.end).line,
    column: start.column,
    text: node.value,
    block: node.style === 'literal' || node.style === 'folded',
    node,
    source,
    get segments() {
      return source.segments;
    },
  };
}

function hasDuplicates(values) {
  return new Set(values.map((value) => value.name)).size < values.length;
}

function readStep(yaml, item, context) {
  const step = resolveNode(item);
  if (step === null || step.kind !== 'map') return null;
  const runs = mapEntries(step, 'run');
  const env = mapEntries(step, 'env').flatMap((entry) => readNamedValues(yaml, entry.value));
  const usesEntries = mapEntries(step, 'uses');
  const usesNode = lastScalar(usesEntries);
  const uses = scalarText(usesNode);
  const conditions = mapEntries(step, 'if');
  const usesPosition = uses === null ? null : yaml.position(firstText(usesNode));
  return {
    id: lowerWord(lastScalar(mapEntries(step, 'id'))) ?? null,
    jobName: context.jobName ?? null,
    startLine: yaml.position(item.start).line,
    endLine: yaml.position(step.end).line,
    env,
    scope: nestScope(context.scope, env),
    run: runs.length === 0 ? null : readRun(yaml, runs[0]),
    runNodes: runs.map((entry) => scalarNode(entry.value)).filter((node) => node !== null),
    uses: uses === null ? null : uses.trim(),
    usesLine: usesPosition?.line ?? null,
    usesColumn: usesPosition?.column ?? null,
    githubScripts: readGithubScripts(step, uses),
    with: mapEntries(step, 'with').flatMap((entry) => readNamedValues(yaml, entry.value)),
    shell: scalarText(lastScalar(mapEntries(step, 'shell'))),
    jobShell: context.jobShell ?? null,
    workflowShell: context.workflowShell ?? null,
    runsOn: context.runsOn ?? [],
    inContainer: context.inContainer === true,
    duplicateRun: runs.length > 1,
    duplicateEnv: hasDuplicates(env),
    // These conditions never skip a step that would run without one.
    conditional: conditions.length > 0 && !/^\s*(?:\$\{\{\s*)?(?:always\(\)|success\(\)|!\s*cancelled\(\))\s*(?:\}\}\s*)?$/.test(scalarText(lastScalar(conditions)) ?? ''),
  };
}

const GITHUB_SCRIPT_RE = /^actions\/github-script(?:@|$)/i;

/** JavaScript that actions/github-script runs. Input names have no case. */
function readGithubScripts(step, uses) {
  if (uses === null || !GITHUB_SCRIPT_RE.test(uses.trim())) return [];
  return mapEntries(step, 'with')
    .flatMap((inputs) => mapEntries(inputs.value, 'script'))
    .map((entry) => scalarNode(entry.value))
    .filter((node) => node !== null);
}

/** Names of the jobs that a job waits for. */
function readNeeds(job) {
  return mapEntries(job, 'needs').flatMap((entry) => {
    const value = resolveNode(entry.value);
    return (value?.items ?? [value]).map((item) => lowerWord(scalarNode(item))).filter((name) => name !== undefined && name !== '');
  });
}

function permissionEntry(yaml, entry, scope, jobName) {
  return {
    scope,
    jobName,
    ...yaml.position(entry.key.start),
    value: (scalarText(scalarNode(entry.value)) ?? '').trim(),
    valueColumn: yaml.position(entry.value.start).column,
  };
}

function readTriggers(yaml, node) {
  const found = [];
  const check = (candidate) => {
    const scalar = scalarNode(candidate);
    if (lowerWord(scalar) === PULL_REQUEST_TARGET) found.push(yaml.position(firstText(scalar)));
  };
  const value = resolveNode(node);
  if (value === null || value.kind === 'scalar') check(node);
  else if (value.kind === 'seq') value.items.forEach(check);
  else value.entries.forEach((entry) => check(entry.key));
  return found;
}

function mergeInputType(target, name, type) {
  if (!target.has(name)) {
    target.set(name, type);
    return;
  }
  if (target.get(name) !== type) target.set(name, 'conflicting');
}

/** Types declared below one workflow_dispatch or workflow_call trigger. */
function readDeclaredInputTypes(triggerNode) {
  const types = new Map();
  for (const inputsEntry of mapEntries(triggerNode, 'inputs')) {
    const inputs = resolveNode(inputsEntry.value);
    if (inputs === null || inputs.kind !== 'map') continue;
    for (const declaration of inputs.entries) {
      const name = lowerText(scalarNode(declaration.key));
      if (name === undefined || name === '') continue;
      const typeNode = lastScalar(mapEntries(declaration.value, 'type'));
      mergeInputType(types, name, lowerWord(typeNode) ?? 'missing');
    }
  }
  return types;
}

const RUNNER_FILE_RE = /GITHUB_(?:ENV|PATH)\b|\bgithub\.(?:env|path)\b|::(?:set-env|add-path)\b|\b(?:exportVariable|addPath)\b/;
// One line that prints fixed text to such a file, as in `echo "$HOME/.local/bin" >> "$GITHUB_PATH"`.
const FIXED_LINE_RE = /^\s*echo\s+(?:"(?:[^"$`%\\;|&]|\$(?:HOME|GITHUB_WORKSPACE|RUNNER_TEMP)\b)*"|(?:[\w=./:-]|\$(?:HOME|GITHUB_WORKSPACE|RUNNER_TEMP)\b)+)\s*>>\s*(?:"\$GITHUB_(?:ENV|PATH)"|\$(?:env:)?GITHUB_(?:ENV|PATH))\s*$/;
// PowerShell needs no echo. In another shell the text in front of `>>` is a program.
const FIXED_TEXT_RE = /^\s*"[^"$`%\\;|&]*"\s*>>\s*\$env:GITHUB_(?:ENV|PATH)\s*$/;
const rewriting = new WeakMap();

/** True when a step writes more than fixed text to the files that set variables and PATH for later steps. */
function rewritesRunnerNames(step) {
  const texts = step.with.filter(({ name }) => name.toLowerCase() === 'script').map(({ value }) => value);
  if (texts.some((text) => RUNNER_FILE_RE.test(text))) return true;
  return step.runNodes.some((node) => {
    if (!rewriting.has(node)) rewriting.set(node, RUNNER_FILE_RE.test(node.value) && node.value.replace(/[\\`^]\r?\n/g, ' ').split('\n').some((line) => RUNNER_FILE_RE.test(line) && !FIXED_LINE_RE.test(line) && !FIXED_TEXT_RE.test(line)));
    return rewriting.get(node);
  });
}

/**
 * Default values below `inputs`, named after their input. `take` counts a value
 * that an alias repeats and returns false when there are too many.
 */
function readInputDefaults(yaml, parent, take) {
  const defaults = [];
  for (const inputs of mapEntries(parent, 'inputs')) {
    const declared = resolveNode(inputs.value);
    if (declared === null || declared.kind !== 'map') continue;
    for (const input of declared.entries) {
      const name = lowerText(scalarNode(input.key));
      const value = lastScalar(mapEntries(input.value, 'default'));
      if (name === undefined || value === null) continue;
      if (!take(value)) return defaults;
      if (!value.value.includes('${{') && !readsMore(value.value)) continue;
      defaults.push({ name, ...yaml.position(value.start), expressions: findExpressions(value.value), readsMore: readsMore(value.value) });
    }
  }
  return defaults;
}

/** Trigger names and the input types of the manual and reusable workflow triggers. */
function readWorkflowControl(node) {
  const control = {
    triggerNames: new Set(),
    dispatchInputs: new Map(),
    callInputs: new Map(),
  };
  const add = (name, triggerNode) => {
    if (name === undefined || name === '') return;
    control.triggerNames.add(name);
    if (name !== 'workflow_dispatch' && name !== 'workflow_call') return;
    const target = name === 'workflow_dispatch' ? control.dispatchInputs : control.callInputs;
    for (const [input, type] of readDeclaredInputTypes(triggerNode)) mergeInputType(target, input, type);
  };
  const value = resolveNode(node);
  if (value === null || value.kind === 'scalar') add(lowerWord(scalarNode(node)), node);
  else if (value.kind === 'seq') {
    for (const item of value.items) add(lowerWord(scalarNode(item)), item);
  } else if (value.kind === 'map') {
    for (const entry of value.entries) add(lowerWord(scalarNode(entry.key)), entry.value);
  }
  return control;
}

function mergeWorkflowControl(control, part) {
  for (const name of part.triggerNames) control.triggerNames.add(name);
  for (const [name, type] of part.dispatchInputs) mergeInputType(control.dispatchInputs, name, type);
  for (const [name, type] of part.callInputs) mergeInputType(control.callInputs, name, type);
}

/** Read every part of a workflow or composite action once. */
function buildModel(text, allowance = MAX_REPEATED_CHARACTERS) {
  const yaml = readYaml(text, { maxCharacters: MAX_WORKFLOW_CHARACTERS, maxLines: MAX_WORKFLOW_LINES });
  const diagnostics = [];
  let limited = yaml.truncated;
  // Aliases can repeat one step list many times, so expansion is bounded by
  // the size of the file instead of by what it asks for.
  let stepBudget = 1000 + Math.ceil(text.length / 4);
  let repeatBudget = allowance;
  // Everything that was read, with what it costs to read it again.
  const costs = new Map();

  /** Count a node that an alias repeats. The first use is free. */
  function charge(node, measure) {
    if (node === null || node === undefined) return;
    const cost = costs.get(node);
    if (cost === undefined) costs.set(node, measure(node));
    else repeatBudget -= cost;
  }
  const ofText = (node) => node.value.length;
  const ofEntries = (node) => (node.entries ?? node.items ?? []).length * REPEATED_ENTRY_COST;
  const ofBlock = (node) => REPEATED_BLOCK_COST + ofEntries(node);

  // A key named run or uses inside env or with is data. Keep a mapping
  // that is also used as a job or step through a YAML alias.
  const dataMaps = new Set();
  const executableMaps = new Set();

  /** Count the env, with and other mappings called `name` before they are read. */
  function chargeNamedValues(parent, name) {
    for (const entry of mapEntries(parent, name)) {
      if (repeatBudget < 0) return;
      const map = resolveNode(entry.value);
      if (map === null || map.kind !== 'map') continue;
      dataMaps.add(map);
      charge(map, () => {
        let cost = 0;
        for (const item of map.entries) {
          cost += REPEATED_ENTRY_COST;
          for (const node of [scalarNode(item.key), scalarNode(item.value)]) {
            if (node === null) continue;
            charge(node, ofText);
            cost += node.value.length;
          }
        }
        return cost;
      });
    }
  }

  function chargeScalars(parent, name) {
    for (const entry of mapEntries(parent, name)) charge(scalarNode(entry.value), ofText);
  }

  function chargeMaps(parent, name) {
    for (const entry of mapEntries(parent, name)) charge(resolveNode(entry.value), ofEntries);
  }

  function chargeDefaults(parent) {
    chargeMaps(parent, 'defaults');
    if (repeatBudget < 0) return;
    for (const defaults of mapEntries(parent, 'defaults')) chargeMaps(defaults.value, 'run');
  }

  function chargeStep(item) {
    const step = resolveNode(item);
    if (step === null || step.kind !== 'map') return;
    executableMaps.add(step);
    charge(step, ofBlock);
    if (repeatBudget < 0) return;
    chargeNamedValues(step, 'env');
    chargeNamedValues(step, 'with');
    chargeScalars(step, 'uses');
    chargeScalars(step, 'shell');
    chargeScalars(step, 'run');
  }

  function chargeJob(job) {
    charge(job, () => REPEATED_BLOCK_COST);
    charge(scalarNode(job.key), ofText);
    const body = resolveNode(job.value);
    if (body === null || body.kind !== 'map') return;
    charge(body, ofEntries);
    if (repeatBudget < 0) return;
    executableMaps.add(body);
    chargeNamedValues(body, 'env');
    chargeNamedValues(body, 'with');
    chargeNamedValues(body, 'secrets');
    chargeNamedValues(body, 'outputs');
    chargeScalars(body, 'uses');
    chargeScalars(body, 'permissions');
    chargeDefaults(body);
    chargeMaps(body, 'strategy');
    chargeMaps(body, 'needs');
    chargeMaps(body, 'steps');
    const runners = mapEntries(body, 'runs-on');
    // One value keeps its labels. Several are joined for every job.
    if (runners.length > 1) for (const entry of runners) charge(resolveNode(entry.value), (node) => runnerLabels(node).length * REPEATED_ENTRY_COST);
  }

  /** True when the file asks for more repeats than are analyzed. */
  function overBudget() {
    if (repeatBudget >= 0 && stepBudget > 0) return false;
    limited = true;
    return true;
  }

  function takeText(node) {
    charge(node, ofText);
    return !overBudget();
  }

  // Cache the shape of each resolved node so aliases share subtrees.
  const matrixValues = new Map();
  const unknownMatrixValue = { untrusted: true, multiline: true, outsider: true };

  function matrixVariants(values) {
    const variants = [...new Set(values.filter(Boolean))];
    if (variants.length < 2) return variants[0] ?? null;
    return { variants, untrusted: true, multiline: variants.some((value) => value.multiline), ...joinSources(variants) };
  }

  function addMatrixKey(keys, name, taint) {
    if (!name || taint === null) return;
    keys.set(name, matrixVariants([keys.get(name), taint]));
  }

  function matrixValue(node, depth = 0) {
    const value = resolveNode(node);
    if (value === null) return null;
    if (matrixValues.has(value)) return matrixValues.get(value);
    if (depth >= MAX_YAML_DEPTH) {
      limited = true;
      return unknownMatrixValue;
    }
    let taint = null;
    if (value.kind === 'scalar') {
      for (const expression of findExpressions(value.value)) {
        const described = describeExpression(expression.text);
        if (!described.prints) continue;
        const known = taint === null ? [described] : [taint, described];
        taint = { untrusted: true, multiline: known.some((item) => item.multiline), ...joinSources(known) };
        if (taint.multiline && taint.outsider) break;
      }
    } else if (value.kind === 'seq') {
      const items = value.items.map((item) => matrixValue(item, depth + 1));
      const anyItem = matrixVariants(items);
      if (anyItem !== null) taint = { items, anyItem, untrusted: true, multiline: anyItem.multiline, ...joinSources([anyItem]) };
    } else {
      const properties = new Map();
      for (const entry of value.entries) {
        addMatrixKey(properties, lowerText(scalarNode(entry.key)), matrixValue(entry.value, depth + 1));
      }
      if (properties.size > 0) {
        const children = [...properties.values()];
        taint = { properties, untrusted: true, multiline: children.some((child) => child.multiline), ...joinSources(children) };
      }
    }
    matrixValues.set(value, taint);
    return taint;
  }

  // Scalars with text from a step output or another place that is not followed.
  const unknownNodes = new Map();
  function hasUnknownText(node, depth = 0) {
    const value = resolveNode(node);
    if (value === null) return false;
    if (unknownNodes.has(value)) return unknownNodes.get(value);
    let found = depth >= MAX_YAML_DEPTH;
    if (value.kind === 'scalar') found ||= readsMore(value.value) || findExpressions(value.value).some((expression) => describeExpression(expression.text).unknown);
    else if (!found) found = (value.items ?? value.entries.map((entry) => entry.value)).some((child) => hasUnknownText(child, depth + 1));
    unknownNodes.set(value, found);
    return found;
  }

  function readMatrixScope(parent, job) {
    const keys = new Map();
    const unknown = new Set();
    let allUnknown = false;
    const finish = () => withMatrixScope(parent, keys, allUnknown || [...unknown]);
    for (const strategy of mapEntries(job, 'strategy')) {
      if (resolveNode(strategy.value)?.kind !== 'map') allUnknown = true;
      for (const matrix of mapEntries(strategy.value, 'matrix')) {
        const values = resolveNode(matrix.value);
        if (values?.kind !== 'map') {
          // One expression makes the whole matrix.
          allUnknown = true;
          continue;
        }
        charge(values, ofEntries);
        if (overBudget()) return finish();
        for (const entry of values.entries) {
          const name = lowerText(scalarNode(entry.key));
          if (name === 'exclude') continue;
          if (name !== 'include') {
            if (hasUnknownText(entry.value)) unknown.add(name);
            // An axis list contains alternatives, while a list inside an item retains its indices.
            const taint = matrixValue(entry.value);
            addMatrixKey(keys, name, taint?.anyItem ?? taint);
            continue;
          }
          const include = resolveNode(entry.value);
          if (include?.kind !== 'seq') {
            allUnknown = true;
            continue;
          }
          charge(include, ofEntries);
          for (const item of include.items) {
            const extra = resolveNode(item);
            if (extra?.kind !== 'map') {
              allUnknown = true;
              continue;
            }
            charge(extra, ofEntries);
            if (overBudget()) return finish();
            for (const pair of extra.entries) {
              if (hasUnknownText(pair.value)) unknown.add(lowerText(scalarNode(pair.key)));
              addMatrixKey(keys, lowerText(scalarNode(pair.key)), matrixValue(pair.value));
            }
          }
        }
      }
    }
    return finish();
  }

  const steps = [];
  const jobs = [];
  // Every list of steps that runs in one place, with the job around it.
  const flows = [];
  const calls = [];
  const inputDefaults = [];
  const names = [];
  const permissions = [];
  const triggers = [];
  const control = {
    triggerNames: new Set(),
    dispatchInputs: new Map(),
    callInputs: new Map(),
  };
  let topLevelPermissions = false;

  function addSteps(entries, context, job = { name: '', needs: [], outputs: [] }) {
    const first = steps.length;
    readSteps(entries, context);
    if (steps.length > first || job.outputs.length > 0) flows.push({ ...job, scope: context.scope, steps: steps.slice(first) });
  }

  function readSteps(entries, context) {
    for (const entry of entries) {
      const list = resolveNode(entry.value);
      if (list === null || list.kind !== 'seq') continue;
      let scope = context.scope;
      for (const item of list.items) {
        chargeStep(item);
        if (overBudget()) return;
        stepBudget -= 1;
        const step = readStep(yaml, item, { ...context, scope });
        if (step === null) continue;
        steps.push(step);
        // Any step, action or program can set variables for the steps behind it.
        const rewrites = !scope.runnerRewritten && rewritesRunnerNames(step);
        if (scope === context.scope || rewrites) scope = withEnvWrites(context.scope, rewrites || scope.runnerRewritten);
      }
    }
  }

  let fileScope = EMPTY_SCOPE;
  for (const root of [...yaml.documents, ...yaml.strays]) {
    if (root.kind !== 'map') continue;
    chargeScalars(root, 'permissions');
    if (overBudget()) break;
    for (const entry of mapEntries(root, 'permissions')) {
      topLevelPermissions = true;
      permissions.push(permissionEntry(yaml, entry, 'workflow', null));
    }
    const seenTriggers = new Set();
    for (const entry of mapEntries(root, 'on')) {
      const value = resolveNode(entry.value);
      if (value !== null && seenTriggers.has(value)) continue;
      seenTriggers.add(value);
      mergeWorkflowControl(control, readWorkflowControl(entry.value));
      for (const trigger of readTriggers(yaml, entry.value)) triggers.push(trigger);
      for (const call of mapEntries(value, 'workflow_call')) inputDefaults.push(...readInputDefaults(yaml, call.value, takeText));
    }
    // A composite action declares its inputs at the top level.
    inputDefaults.push(...readInputDefaults(yaml, root, takeText));

    chargeNamedValues(root, 'env');
    chargeDefaults(root);
    chargeMaps(root, 'runs');
    if (overBudget()) break;
    const scope = nestScope(EMPTY_SCOPE, mapEntries(root, 'env').flatMap((entry) => readNamedValues(yaml, entry.value)));
    if (fileScope === EMPTY_SCOPE) fileScope = scope;
    const workflowShell = readDefaultsShell(root);
    for (const jobsEntry of mapEntries(root, 'jobs')) {
      const jobsNode = resolveNode(jobsEntry.value);
      if (jobsNode === null || jobsNode.kind !== 'map') continue;
      charge(jobsNode, ofEntries);
      for (const job of jobsNode.entries) {
        chargeJob(job);
        if (overBudget()) break;
        const jobName = scalarNode(job.key)?.value ?? '';
        const own = mapEntries(job.value, 'permissions');
        for (const entry of own) permissions.push(permissionEntry(yaml, entry, 'job', jobName));
        jobs.push({ name: jobName, ...yaml.position(job.key.start), hasPermissions: own.length > 0 });
        const jobScope = readMatrixScope(scope, job.value);
        const called = scalarText(lastScalar(mapEntries(job.value, 'uses')));
        if (called !== null) {
          const { line, column } = yaml.position(job.key.start);
          const named = (key) => mapEntries(job.value, key).flatMap((entry) => readNamedValues(yaml, entry.value));
          calls.push({ uses: called.trim(), with: named('with'), secrets: named('secrets'), scope: jobScope, line, column });
        }
        const envScope = nestScope(jobScope, mapEntries(job.value, 'env').flatMap((entry) => readNamedValues(yaml, entry.value)));
        addSteps(mapEntries(job.value, 'steps'), {
          jobName,
          jobShell: readDefaultsShell(job.value),
          workflowShell,
          runsOn: readRunsOn(job.value),
          inContainer: mapEntries(job.value, 'container').length > 0,
          scope: envScope,
        }, { name: jobName, needs: readNeeds(job.value), outputs: mapEntries(job.value, 'outputs').flatMap((entry) => readNamedValues(yaml, entry.value)) });
      }
    }
    for (const name of mapEntries(root, 'name')) names.push(scalarText(scalarNode(name.value)) ?? '');
    // The variables of the job that uses an action are visible in its steps.
    for (const runs of mapEntries(root, 'runs')) addSteps(mapEntries(runs.value, 'steps'), { workflowShell, scope: withEnvWrites(scope, true) });
    addSteps(mapEntries(root, 'steps'), { workflowShell, scope });
  }

  const runs = [];
  const uses = [];
  const seenUses = new Set();
  visitEntries(yaml, (entry, map) => {
    if (dataMaps.has(map) && !executableMaps.has(map)) return;
    const key = lowerText(scalarNode(entry.key));
    if (key !== 'run' && key !== 'uses') return;
    const node = scalarNode(entry.value);
    if (node === null || (node.style === 'empty' && key === 'run')) return;
    if (key === 'run') runs.push({ entry, node, alias: entry.value.kind === 'alias' && entry.value.target !== null });
    else if (!seenUses.has(node)) {
      seenUses.add(node);
      const start = yaml.position(firstText(node));
      const broken = yaml.errors.some((error) => error.line === start.line);
      uses.push({ ...start, spec: broken || UNREADABLE_TEXT.test(node.value) || node.value.trim() === '' ? null : node.value.trim() });
    }
  });

  if (limited) {
    diagnostics.push({
      code: 'workflow-parser-work-limit',
      message: 'workflow parser input limit reached; later workflow content was not analyzed',
    });
  }
  for (const error of yaml.errors.slice(0, 1)) {
    diagnostics.push({ code: 'yaml-syntax', message: `not valid YAML at line ${error.line}, column ${error.column}: ${error.message}; the rest was still read` });
  }
  for (const step of steps) {
    if (step.uses !== null) calls.push({ uses: step.uses, with: step.with, secrets: [], scope: step.scope, line: step.usesLine, column: step.usesColumn });
  }
  return { yaml, steps, jobs, flows, calls, inputDefaults, names, permissions, topLevelPermissions, triggers, control, runs, uses, scope: fileScope, diagnostics, limited, repeated: Math.min(allowance, allowance - repeatBudget) };
}

const models = new Map();
let latest = { text: null, model: null };
// While a scan runs: what is left for repeats, what each file got of it, and
// how many characters the kept models stand for.
let running = null;

/** Rules run one after the other without a pause, so there is one scan at a time. */
export function startWorkflowScan() {
  endWorkflowScan();
  running = { left: MAX_REPEATED_IN_SCAN, allowances: new Map(), kept: 0 };
}

export function endWorkflowScan() {
  models.clear();
  latest = { text: null, model: null };
  running = null;
}

function modelInScan(text) {
  // A file that is read a second time gets what it got before.
  const allowance = running.allowances.get(text) ?? Math.min(MAX_REPEATED_CHARACTERS, running.left);
  const model = buildModel(text, allowance);
  if (!running.allowances.has(text)) {
    running.allowances.set(text, allowance);
    running.left -= model.repeated;
  }
  if (running.kept + text.length <= MODEL_CACHE_CHARACTERS) {
    running.kept += text.length;
    models.set(text, model);
  }
  return model;
}

/** Workflow model for a file, shared by all rules that look at it. */
export function readWorkflow(input) {
  const text = inputText(input);
  let model = latest.text === text ? latest.model : models.get(text);
  if (model === undefined) {
    if (running !== null) model = modelInScan(text);
    else {
      model = buildModel(text);
      if (models.size >= MODEL_CACHE_SIZE) models.delete(models.keys().next().value);
      models.set(text, model);
    }
  }
  latest = { text, model };
  // A rule that uses the model may be the only one that is on.
  if (model.limited) noteLimit('workflow-parser-work-limit', model.diagnostics[0].message);
  return model;
}

/** Report reader limits and syntax errors through a rule context. */
export function reportWorkflowDiagnostics(ctx, model) {
  for (const diagnostic of model.diagnostics) {
    ctx.diagnostic?.(diagnostic.code, ctx.path === null ? diagnostic.message : `${ctx.path}: ${diagnostic.message}`);
  }
}

/** Positional step records for workflow jobs and composite action steps. */
export function indexWorkflowSteps(input) {
  const model = readWorkflow(input);
  const steps = [...model.steps];
  if (model.diagnostics.length > 0) Object.defineProperty(steps, 'diagnostics', { value: model.diagnostics, enumerable: false });
  return steps;
}

/** Declarations of the pull_request_target trigger in the workflow `on` value. */
export function collectPullRequestTargetTriggers(input) {
  return readWorkflow(input).triggers;
}

/**
 * Workflow level and job level permissions. A step input named permissions is
 * not a token permissions declaration.
 */
export function collectPermissionEntries(input) {
  return readWorkflow(input).permissions;
}

/** Describe every expression in one decoded script, once per distinct meaning. */
export function describeScript(node, scope) {
  node.expressions ??= findExpressions(node.value).map((found) => ({
    ...found,
    // An expression that reads one of these can mean something else in another step.
    readsScope: /env|matrix|steps|needs/i.test(found.text),
    described: null,
  }));
  return node.expressions.map((found) => {
    if (found.readsScope) return { ...found, described: describeExpression(found.text, scope) };
    found.described ??= describeExpression(found.text);
    return found;
  });
}

// No real shell line is longer. The script of one that is counts as POSIX.
const MAX_SHELL_LENGTH = 1000;

function firstShellWord(shell) {
  const words = String(shell).trim().split(/\s+/);
  let index = 0;
  const name = () => (words[index] ?? '').replace(/\\/g, '/').split('/').pop().toLowerCase();
  // "/usr/bin/env bash {0}" and "sudo -E bash {0}" still run the script in bash.
  while (index < words.length - 1 && (name() === 'env' || name() === 'sudo' || (index > 0 && /^-|=/.test(words[index])))) index += 1;
  return name();
}

// Every step of a job shares one list of labels.
const windowsOnly = new WeakMap();
const POWERSHELLS = new Set(['pwsh', 'powershell', 'pwsh.exe', 'powershell.exe']);
const CMD_SHELLS = new Set(['cmd', 'cmd.exe']);
const POSIX_LIKE_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);

/**
 * True when the shell of a step can start with noclobber, so that `>` does not
 * replace a file: `shell: bash -C {0}` or SHELLOPTS in the env. A value that
 * is only known at run time counts.
 */
export function startsWithNoclobber(step) {
  const shell = String(step.shell ?? step.jobShell ?? step.workflowShell ?? '');
  if (shell.length > MAX_SHELL_LENGTH || /(?:^|\s)-[A-Za-z]*C|noclobber|\$\{\{/.test(shell)) return true;
  return /noclobber|\$\{\{/.test(String(step.scope.get('shellopts')?.value ?? ''));
}

/**
 * Resolve the effective shell for a step and which reader fits it: `posix`,
 * `powershell`, `cmd` or none. Without a shell, a step runs in PowerShell when every
 * static runs-on label is Windows-only.
 */
export function shellScope(step) {
  const explicit = step.shell ?? step.jobShell ?? step.workflowShell;
  if (String(explicit ?? '').length > MAX_SHELL_LENGTH) return { shell: null, reader: 'posix', explicit: true };
  if (explicit !== null && explicit !== undefined && String(explicit).trim() !== '') {
    const shell = firstShellWord(explicit);
    let reader = null;
    if (POSIX_LIKE_SHELLS.has(shell)) reader = 'posix';
    else if (POWERSHELLS.has(shell)) reader = 'powershell';
    else if (CMD_SHELLS.has(shell)) reader = 'cmd';
    return { shell, reader, explicit: true };
  }
  const runsOn = Array.isArray(step.runsOn) ? step.runsOn : [];
  let windows = windowsOnly.get(runsOn);
  if (windows === undefined) {
    windows = runsOn.length > 0 && runsOn.every((label) => String(label).toLowerCase().includes('windows'));
    windowsOnly.set(runsOn, windows);
  }
  return { shell: null, reader: windows ? 'powershell' : 'posix', explicit: false };
}
