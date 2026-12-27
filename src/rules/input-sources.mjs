/**
 * Who can write a workflow or action input.
 *
 * A pull request title is written by anyone. An input is set by the person who
 * starts the workflow by hand, which takes write access, or by the workflow
 * that calls it. The callers are looked up in the scanned repository, through
 * as many reusable workflows and local actions as the text passes.
 *
 * Pure module: no file system, process or network access.
 */

import path from 'node:path';
import { withLimits } from '../limits.mjs';
import { ANY_INPUT, EMPTY_SCOPE, EVENT_INPUT, describeExpression, joinSources } from './expressions.mjs';
import { unknownSource } from './script-sources.mjs';
import { findWorkflowStarts } from './workflow-starts.mjs';
import { readWorkflow } from './workflow-steps.mjs';

const WORKFLOW_RE = /^\.github\/workflows\/[^/]+\.ya?ml$/i;
const ACTION_RE = /(?:^|\/)action\.ya?ml$/i;
const MAX_SNIPPET = 70;
// Events that a person without write access starts.
const OUTSIDE_EVENTS = ['pull_request_target', 'issue_comment', 'issues', 'discussion', 'discussion_comment', 'workflow_run', 'pull_request', 'fork', 'gollum'];

const BY_HAND_NOTE = 'Only someone with write access, who can run this workflow by hand, sets this input.';
const CALLED_NOTE = 'No outside contributor can write what the calls in this repository pass to this input.';
const MIXED_NOTE = 'Not known who writes this text: a part of it is a value that is not followed, such as a step output or a variable from GITHUB_ENV.';
const UNSEARCHED_NOTE = 'Not known who writes this input: a script in a folder that is not scanned can start this workflow, and not all of those files could be searched.';
const UNREAD_NOTE = 'Not known who writes this input: not every workflow of this repository was read.';

/**
 * An expression for a note. A report can show it as formatted text, so only
 * plain characters stay, and a string in it must be a plain word.
 */
function shorten(text) {
  const line = text
    .replace(/'(?:[^']|'')*'/g, (string) => (/^'[\w -]*'$/.test(string) ? string : "'...'"))
    .replace(/[^\w\s.,()|&!='-]+/g, ' ')
    .replace(/\bwww\./gi, 'www ')
    .replace(/\s+/g, ' ')
    .trim();
  return line.length > MAX_SNIPPET ? `${line.slice(0, MAX_SNIPPET)}...` : line;
}

const MAX_USES = 1024;

const plainPath = (file) => file.replace(/[^\w./-]+/g, '_');

/**
 * Scanned files that `uses:` can mean. `./x`, `./checkout/x` and
 * `owner/repo/x@ref` all count, but the last can be a file of another repository.
 * The time to resolve a path grows faster than its length. A value that no real
 * path has counts as a local action that was not read, so it lowers no finding.
 */
function localTargets(uses, known) {
  if (uses.length > MAX_USES) return { isLocal: true, targets: [] };
  const at = uses.indexOf('@');
  const plain = path.posix.normalize(at === -1 ? uses : uses.slice(0, at)).replace(/\/+$/, '');
  const isLocal = /^(?:\.|\$\/)/.test(uses);
  const start = plain.lastIndexOf('.github/');
  const inGithub = start === 0 || (start > 0 && plain[start - 1] === '/') ? [plain.slice(start)] : [];
  const paths = isLocal ? [plain.replace(/^\$\//, ''), ...inGithub] : inGithub;
  const targets = paths.flatMap((target) => [target, path.posix.join(target, 'action.yml'), path.posix.join(target, 'action.yaml')]).filter((candidate) => known.has(candidate));
  return { isLocal, targets: [...new Set(targets)] };
}

/**
 * Follow text of outside contributors through every call in the repository.
 * `fed` has the inputs it can reach, with the note about the way in. The note is
 * empty when the callers of the file are not in this repository. `unread` is a
 * note when a caller was not read, so that nothing is known about any input.
 */
function indexInputs(files, unscanned) {
  const known = new Map();
  let unread = null;
  // The rules report the limits of these files where they read them.
  withLimits(null, () => {
    for (const file of files) {
      if (!WORKFLOW_RE.test(file.path) && !ACTION_RE.test(file.path)) continue;
      const model = readWorkflow(file.text);
      if (model.limited || model.yaml.errors.length > 0) unread ??= { note: `Not known who writes this input: ${plainPath(file.path)} could not be read completely.` };
      known.set(file.path, model);
    }
  });

  const called = new Set();
  const fed = new Map();
  const passedOn = new Map();
  const queue = [];
  const outside = [];
  const unclear = [];

  function feed(target, name, evidence) {
    if (!fed.has(target)) fed.set(target, new Map());
    const inputs = fed.get(target);
    if (inputs.has(name)) return;
    inputs.set(name, evidence);
    // For a script that prints all inputs, or one whose name is not fixed.
    if (!inputs.has(ANY_INPUT)) inputs.set(ANY_INPUT, evidence);
    queue.push({ target, name, evidence });
  }

  /** Every input of a file, also those that it passes on. */
  function feedAll(target, evidence) {
    if (fed.get(target)?.has(EVERY_INPUT)) return;
    feed(target, EVERY_INPUT, evidence);
    for (const edges of passedOn.get(target)?.values() ?? []) for (const edge of edges) feed(edge.target, edge.name, evidence);
    drain();
  }

  // Without a scope the same expression always means the same.
  const plain = new Map();
  function describe(text, scope) {
    if (scope !== EMPTY_SCOPE) return describeExpression(text, scope);
    if (!plain.has(text)) plain.set(text, describeExpression(text));
    return plain.get(text);
  }

  function pass(file, target, value, scope, name = value.name.toLowerCase()) {
    if (value.readsMore) {
      const note = `Not known who writes this input: ${plainPath(file)}:${value.line} passes text with a shell variable or command in it.`;
      unclear.push({ target, name, evidence: { note, place: { file, line: value.line, column: value.column }, message: 'text of unknown origin enters an input here' } });
    }
    for (const { text } of value.expressions) {
      const { outsider, inputs, unknown } = describe(text, scope);
      // An input behind a secret would need a name of its own to be followed.
      const isUnclear = unknown || (inputs.includes(EVENT_INPUT) && !isByHand(known, file)) || (name === EVERY_INPUT && inputs.length > 0);
      if (outsider || isUnclear) {
        const place = { file, line: value.line, column: value.column };
        const passes = `${plainPath(file)}:${value.line} passes "\${{ ${shorten(text)} }}".`;
        const evidence = outsider
          ? { note: `Outside contributors can reach this input: ${passes}`, place, message: 'outside text enters an input here' }
          : { note: `Not known who writes this input: ${passes}`, place, message: 'text of unknown origin enters an input here' };
        (outsider ? outside : unclear).push({ target, name, evidence });
      }
      if (inputs.length === 0) continue;
      if (!passedOn.has(file)) passedOn.set(file, new Map());
      const edges = passedOn.get(file);
      for (const input of inputs) {
        if (!edges.has(input)) edges.set(input, []);
        edges.get(input).push({ target, name });
      }
    }
  }

  function drain() {
    for (let next = queue.pop(); next !== undefined; next = queue.pop()) {
      const edges = passedOn.get(next.target);
      for (const input of [next.name, ANY_INPUT]) {
        for (const edge of edges?.get(input) ?? []) feed(edge.target, edge.name, next.evidence);
      }
      // The first input that is reached has already fed what prints any input.
      edges?.delete(ANY_INPUT);
    }
  }

  for (const [file, model] of known) {
    for (const value of model.inputDefaults) pass(file, file, value, EMPTY_SCOPE);
    for (const call of model.calls) {
      const { isLocal, targets } = localTargets(call.uses, known);
      if (isLocal && targets.length === 0) {
        // What is in there can call the actions of this repository.
        const name = call.uses.replace(/[^\w./@$-]+/g, '_').slice(0, MAX_SNIPPET);
        unread ??= { note: `Not known who writes this input: ${plainPath(file)}:${call.line} uses "${name}", which was not read.`, place: { file, line: call.line, column: call.column }, message: 'a local action that was not read' };
      }
      for (const target of targets) {
        if (isLocal) called.add(target);
        for (const value of call.with) pass(file, target, value, call.scope);
        for (const value of call.secrets) pass(file, target, value, call.scope, EVERY_INPUT);
      }
    }
  }
  // Of several ways in, name one that an outside event starts by itself.
  const startsOutside = ({ evidence }) => OUTSIDE_EVENTS.some((name) => known.get(evidence.place.file).control.triggerNames.has(name));
  for (const { target, name, evidence } of [...outside.filter(startsOutside), ...outside.filter((candidate) => !startsOutside(candidate)), ...unclear]) {
    if (name === EVERY_INPUT) feedAll(target, evidence);
    else feed(target, name, evidence);
    drain();
  }

  const startable = new Map([...known].filter(([file, model]) => WORKFLOW_RE.test(file) && model.control.triggerNames.has('workflow_dispatch')));
  for (const [file, { named, ...place }] of findWorkflowStarts(files, startable, known, unscanned.files)) {
    const what = named ? 'this workflow' : 'a workflow whose name is not fixed';
    feedAll(file, { note: `Not known who writes this input: ${plainPath(place.file)}:${place.line} can start ${what} with inputs.`, ...(files.some((scanned) => scanned.path === place.file) ? { place, message: 'a workflow is started with inputs here' } : {}) });
  }

  if (!unscanned.complete) for (const file of startable.keys()) feedAll(file, { note: UNSEARCHED_NOTE });

  // An action outside .github is made for other repositories, and so is
  // anything that nothing here calls.
  for (const [file, model] of known) {
    const callable = WORKFLOW_RE.test(file) ? model.control.triggerNames.has('workflow_call') : true;
    if (callable && !(called.has(file) && file.startsWith('.github/'))) feedAll(file, {});
  }
  return { unread, fed };
}

const EVERY_INPUT = '$every';
const indexes = new WeakMap();

function indexFor({ files, unscanned = { files: [], complete: false } }) {
  if (!indexes.has(files)) indexes.set(files, indexInputs(files, unscanned));
  return indexes.get(files);
}

/** True for a workflow whose event can only be its own: nothing calls it. */
function isByHand(models, file) {
  if (!WORKFLOW_RE.test(file)) return false;
  const { triggerNames } = models.get(file).control;
  return triggerNames.has('workflow_dispatch') && !triggerNames.has('workflow_call');
}

/**
 * Judge untrusted text by who can write it. The result is added to a finding:
 * `lesser` when all of it is an input that no outside contributor can reach, and
 * a note about the way to the input when there is something to say. Whatever is
 * not known keeps the severity of the rule.
 *
 * @param {object} ctx Rule context.
 * @param {{outsider: boolean, inputs: string[], unknown: boolean}} source From describeExpression or an env scope.
 */
export function judgeSource(ctx, source) {
  if (source.outsider !== false || source.inputs.length === 0) return {};
  if (source.unknown !== false) return { note: MIXED_NOTE };
  if (ctx.workflowsRead !== true) return { note: UNREAD_NOTE };
  const isWorkflow = WORKFLOW_RE.test(ctx.path);
  const own = readWorkflow(ctx.text);
  const { triggerNames } = own.control;
  const isCallable = !isWorkflow || triggerNames.has('workflow_call');
  if (!isCallable && !triggerNames.has('workflow_dispatch')) return {};
  // The event of a file that others call is the event of the first caller.
  if (isCallable && source.inputs.includes(EVENT_INPUT)) return {};

  const { unread, fed } = indexFor(ctx);
  const reached = fed.get(ctx.path);
  const found = reached === undefined ? [] : [EVERY_INPUT, ...source.inputs].filter((name) => reached.has(name)).map((name) => reached.get(name));
  const evidence = found.find((entry) => entry.note?.startsWith('Outside')) ?? found.find((entry) => entry.note !== undefined) ?? found[0] ?? unread;
  if (evidence === null) return { lesser: true, note: isCallable ? CALLED_NOTE : BY_HAND_NOTE };
  if (evidence.note === undefined) return {};
  return {
    note: evidence.note,
    ...(evidence.place === undefined ? {} : { related: [{ ...evidence.place, message: evidence.message, kind: 'actions/input-source' }] }),
  };
}

const verdicts = new WeakMap();

/**
 * Judge a finding in the script of a step. It is only lowered when everything in
 * that script is known, wherever it stands and whatever it is used for.
 *
 * @param {object} ctx Rule context.
 * @param {object} source The text that the finding is about, see judgeSource.
 * @param {{node: object, script: string, scope: object, reader: string|null}} step
 */
export function judgeScript(ctx, source, step) {
  const judged = judgeSource(ctx, source);
  if (judged.lesser !== true) return judged;
  if (!verdicts.has(step.node)) verdicts.set(step.node, new WeakMap());
  const known = verdicts.get(step.node);
  if (!known.has(step.scope)) {
    const isKnown = (other) => other.outsider === false && other.unknown !== true && (other.inputs.length === 0 || judgeSource(ctx, other).lesser === true);
    const unknown = unknownSource(step, isKnown);
    known.set(step.scope, unknown?.expression === undefined ? unknown : `"\${{ ${shorten(unknown.expression)} }}"`);
  }
  const unknown = known.get(step.scope);
  return unknown === null ? judged : { note: `Not known who writes all of this script: it uses ${unknown}.` };
}
