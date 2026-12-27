/**
 * Places where the repository starts a workflow of its own and gives it inputs:
 * `gh workflow run`, calls of the REST API and actions made for it. Whoever
 * starts that place then has a say in the inputs, not only a person with write
 * access. Anything that is not read for sure counts for every workflow.
 *
 * Pure module: no file system, process or network access.
 */

import { describeExpression } from './expressions.mjs';
import { MAX_WORKFLOW_CHARACTERS, MAX_WORKFLOW_LINES } from './workflow-steps.mjs';
import { readYaml, scalarNode, scalarOffset } from './yaml-reader.mjs';

// Text for people. Everything else can be a script.
const DOCUMENT_RE = /\.(?:md|mdx|markdown|txt|rst|adoc|html?|css|svg)$/i;
const YAML_RE = /\.ya?ml$/i;
// Between the words of a command: spaces, a line that goes on, and the quotes and commas of a list.
const GAP = /["'\s,\\]{1,20}/.source;
// The option for the repository can stand behind "gh" and behind "workflow".
const REPOSITORY_OPTION = `${/(?:-R|--repo\b)(?:\$\{\{[^}]{0,150}\}\}|\$(?!\{\{)|[^;|&$]){1,200}?/.source}${GAP}`;
const START_RE = new RegExp([
  `\\bgh${GAP}(?:${REPOSITORY_OPTION})?${/workflow\s+(?:(?:-R|--repo\b)[=\s]{0,20}[^\s;|&]{1,200}\s+)?["']?\$/.source}`,
  `(?:\\bgh(?:\\.exe)?\\b${GAP}(?:${REPOSITORY_OPTION})?)?\\bworkflow\\b${GAP}(?:${REPOSITORY_OPTION})?${/run\b(?!-)/.source}`,
  /\/dispatches\b|(?<!\bSymbol\()["'`]dispatches["'`]|create_?workflow_?dispatch\w*|create_?dispatch\s*\(/.source,
  /\bworkflow_?dispatch\s*\(|\bdispatches\s*\(|getWorkflow\([^()]*\)\s*\.dispatch\s*\(/.source,
].join('|'), 'gi');
// Behind "workflow run", an input or a file with a workflow.
const IS_COMMAND_RE = /^(?:[^\n]|\\\n)*?\s["']?-{1,2}(?:[fF]\b|field\b|raw-field\b|json\b)|^['"\s,\\]*[\w.-]+\.ya?ml\b/;
// What a shell or another language puts something else in place of.
const REPLACED_RE = /[$`\\{]|%\w|!\w/;
// Values that are one script, and values that nothing runs.
const SCRIPT_KEYS = new Set(['run', 'script']);
const TEXT_KEYS = new Set(['name', 'description', 'if']);
// An API client lists every address that it knows. That starts nothing.
const API_TABLE_RE = /createWorkflowDispatch["']?\s*:\s*\[\s*["'][^"'\n]*["']\s*,?\s*\]/g;
const DISPATCH_ACTION_RE = /workflow[-_]?dispatch|dispatch[-_](?:\w+[-_])?workflow|trigger[-_](?:\w+[-_])?workflow|workflow[-_]trigger|return-dispatch/i;
const MAYBE_DISPATCH_RE = /dispatch|trigger/i;
const WORKFLOW_KEY_RE = /^workflow(?:[-_]?(?:id|file|name|file[-_]?name))?$/i;
const FIXED_NAME_RE = /^(?!\d+$)[\w. ()&:+-]+$/;
const MAX_CALL = 2000;
// Behind so many, any workflow counts as started.
const MAX_STARTS_PER_FILE = 200;

/** Text without expressions whose value nobody from outside can write. */
function withoutKnown(text) {
  return text.replace(/\$\{\{(.*?)\}\}/gs, (all, expression) => {
    const { untrusted, unknown } = describeExpression(expression);
    return untrusted || unknown ? all : 'x';
  });
}

/**
 * The words of a shell command, up to its end. `isSure` is false when the end or
 * a word is not certain: a quote that stays open, text of another language, or a
 * line that a folded YAML text goes on with. A word is `fixed` when nothing in
 * it can be replaced.
 */
function commandWords(text, start) {
  const words = [];
  const limit = Math.min(text.length, start + MAX_CALL);
  const unsure = () => ({ words, isSure: false });
  let word = null;
  let at = start;
  const add = (part, fixed, isQuoted = false) => {
    word = word === null ? { text: '', fixed: true, isQuoted } : { ...word, isQuoted: false };
    word.text += part;
    word.fixed &&= fixed;
  };
  const finish = () => {
    if (word !== null) words.push(word);
    word = null;
  };
  while (at < limit) {
    const char = text[at];
    if (char === '\n') {
      // An option on the next line belongs to a command that is folded.
      if (!/^\s*-{1,2}\w/.test(text.slice(at, at + 200))) break;
      finish();
      at += 1;
    } else if (/\s/.test(char)) {
      finish();
      at += 1;
    } else if ((char === '\\' || char === '`' || char === '^') && /^\r?\n/.test(text.slice(at + 1, at + 3))) {
      finish();
      at = text.indexOf('\n', at) + 1;
    } else if (/^&?[<>]/.test(text.slice(at, at + 2)) || (word === null && /^\d[<>]/.test(text.slice(at, at + 2)))) {
      // Where the output goes is no argument.
      finish();
      const redirect = /^[&\d]?([<>]+)(?:&\d|&-)?\s*/.exec(text.slice(at, limit));
      if (redirect[1] !== '>' && redirect[1] !== '>>') return unsure();
      at += redirect[0].length;
      if (!/&[\d-]\s*$/.test(redirect[0])) at += /^(?:"[^"\n]*"|'[^'\n]*'|[^\s"';|&])*/.exec(text.slice(at, limit))[0].length;
    } else if (/[;|&)]/.test(char) || (char === '#' && word === null) || (word === null && /^\}(?:[\s;|&)]|$)/.test(text.slice(at, at + 2)))) {
      break;
    } else if (char === "'") {
      const end = text.indexOf("'", at + 1);
      const inside = text.slice(at + 1, end);
      // Two of them in a row can be one quote inside another text.
      if (end === -1 || end >= limit || inside === '' || inside.includes('\n')) return unsure();
      add(inside, !REPLACED_RE.test(inside));
      at = end + 1;
    } else if (char === '"') {
      const end = quoteEnd(text, at, limit);
      const inside = text.slice(at + 1, end);
      if (end === -1 || inside.includes('\n') || text[end + 1] === '"') return unsure();
      add(inside, !REPLACED_RE.test(inside), true);
      at = end + 1;
    } else if (char === '(' || char === '`' || text.startsWith('$(', at)) {
      return unsure();
    } else {
      const plain = /^[^\s"'`\\;|&()<>]+/.exec(text.slice(at, limit))?.[0] ?? text.slice(at, at + 2);
      // A dollar sign in front of a bracket starts a command.
      const cut = plain.endsWith('$') && text[at + plain.length] === '(' ? plain.slice(0, -1) || plain : plain;
      add(cut, !REPLACED_RE.test(cut) && !(word === null && cut.startsWith('@')));
      at += cut.length;
    }
  }
  if (at >= limit && limit < text.length) return unsure();
  finish();
  return { words, isSure: true };
}

/** End of a double quoted text, with the commands in it, or -1. */
function quoteEnd(text, start, limit) {
  let depth = 0;
  for (let at = start + 1; at < limit; at += 1) {
    if (text[at] === '\\') at += 1;
    else if (text.startsWith('$(', at)) {
      depth += 1;
      at += 1;
    } else if (depth > 0) depth += text[at] === '(' ? 1 : text[at] === ')' ? -1 : 0;
    else if (text[at] === '"') return at;
  }
  return -1;
}

const nameOf = (word) => (word.fixed && FIXED_NAME_RE.test(word.text) ? word.text : null);

/**
 * What `workflow run` does here: undefined for a start that surely passes no
 * text from elsewhere. `before` is the text of the line in front of it.
 */
function readGh(text, start, matched, before) {
  // In a list of words or in a quoted text, other code can add to the command.
  const isQuoted = (before.split('"').length + before.split("'").length) % 2 === 1 || /(?:^|[^\\])["'`]$/.test(before);
  if (isQuoted || /['",]/.test(matched)) return { name: /^[\s'",\\]*([\w.-]+\.ya?ml)(?=[\s'"`\\])/.exec(text.slice(start, start + 200))?.[1] ?? null };
  const { words, isSure } = commandWords(text, start);
  let name;
  let hasInputs = !isSure || /\b(?:xargs|parallel)\b/.test(before) || /=\s*\(?\s*$/.test(before);
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (/^(?:-[rR]|--(?:ref|repo))$/.test(word.text)) index += 1;
    else if (/^(?:-[rR]|--(?:ref|repo)=)/.test(word.text)) continue;
    else if (/^(?:-[fF]|--(?:raw-)?field)$/.test(word.text)) {
      index += 1;
      hasInputs ||= !isFixedInput(words[index]);
    } else if (word.text.startsWith('-')) hasInputs ||= word.text.startsWith('--json') || !isFixedInput(word);
    else if (name === undefined) {
      name = nameOf(word);
      // Without quotes, one variable can hold options too.
      hasInputs ||= !word.fixed && !(word.isQuoted && /^\$(?:\w+|\{\w+\}|env:\w+)$/.test(word.text));
    } else hasInputs = true;
  }
  // The name can stand on the next line of a folded text.
  return hasInputs || name === undefined ? { name: name ?? null } : undefined;
}

const isFixedInput = (word) => word !== undefined && word.fixed && !word.text.includes('=@') && !word.text.endsWith('=');

/** The text with one word, such as $github.repository, for every expression in it. */
const withPlainExpressions = (text) => text.replace(/\$\{\{([^{}]*)\}\}/g, (all, expression) => `$${expression.trim().replace(/[^\w.]+/g, '_')}`);

/** True for the address of the repository itself, where a repository_dispatch event is sent. */
function isRepositoryAddress(before) {
  const text = withPlainExpressions(before);
  const [, owner, name] = /\brepos\/([^/\s"'`]+)(?:\/([^/\s"'`]+))?$/.exec(text) ?? [];
  if (owner === undefined) return false;
  const isFixed = (part) => /^[\w.-]+$/.test(part);
  // A placeholder without a name, as in "repos/%s/%s".
  const isPlaceholder = (part) => /^(?:%[sv]|\{\d*\})$/.test(part);
  const isWhole = (part) => /repo(?!.*owner)/i.test(part);
  if (name === undefined) return isWhole(owner) || isPlaceholder(owner);
  return isFixed(name) || isFixed(owner) || (!isWhole(owner) && !/workflow|path|url|endpoint|file|action/i.test(name.replace(/^\$github\.event\./, '')));
}

/** What an API call does here. */
function readCall(text, start, matched) {
  const near = text.slice(start + matched.length, start + matched.length + MAX_CALL);
  // Behind the end of the text with the address.
  let given = argumentsOf(near, /^["'`]/.test(near) ? 1 : 0);
  if (/^["'`]?\/?dispatches/i.test(matched)) {
    const before = lineBefore(text, start, 300);
    // The route of a server that is asked for something. A start is always sent.
    if (/\.(?:get|use|all|route|delete)\s*\(\s*["'`]$/.test(before)) return undefined;
    const named = /\/workflows\/([^/\s]*)$/.exec(withPlainExpressions(before));
    if (named === null) return isRepositoryAddress(before) ? undefined : { name: null };
    if (/^[\w.-]+\.ya?ml$/.test(named[1])) return { name: named[1] };
    const constant = /^\$\{(\w+)\}$/.exec(named[1]);
    if (constant !== null) return { name: constantName(text, constant[1]) };
    if (named[1] !== '{workflow_id}') return { name: null };
  } else {
    // The arguments, when they are written out: without inputs there is nothing to pass.
    // Without a bracket behind it, the function is given to something else.
    const opening = matched.endsWith('(') ? '' : /^["'\]]*\s*\(/.exec(near)?.[0];
    if (opening === undefined) return { name: null };
    given = argumentsOf(near, opening.length);
    if (given === null || !/^\s*\{/.test(given)) return { name: null };
    if (!/\binputs\b|\.\.\.|[[\\]/.test(given)) return undefined;
  }
  if (given === null || given.includes('...')) return { name: null };
  const ids = [...given.matchAll(/\bworkflow_id["']?\s*[:=]\s*(?:(["'`])([^"'`]*)\1)?/g)];
  return { name: ids.length === 1 && ids[0][2] !== undefined && FIXED_NAME_RE.test(ids[0][2]) ? ids[0][2] : null };
}

/** The text up to the bracket that closes, or null when that is not certain. */
function argumentsOf(text, start) {
  let depth = 1;
  for (let at = start; at < text.length; at += 1) {
    const char = text[at];
    if (char === '"' || char === "'" || char === '`') {
      const end = text.indexOf(char, at + 1);
      if (end === -1 || text.slice(at, end).includes('\\')) return null;
      at = end;
    } else if (char === '/' && /[/*]/.test(text[at + 1] ?? '')) return null;
    else if (char === '(') depth += 1;
    else if (char === ')') depth -= 1;
    if (depth === 0) return text.slice(start, at);
  }
  return null;
}

/** Value of a JavaScript constant with the name of a workflow file, or null. */
function constantName(text, name) {
  const found = [...text.matchAll(new RegExp(`\\b${name}\\s*=[^=]`, 'g'))];
  if (found.length !== 1) return null;
  const at = found[0].index;
  return /\bconst\s+$/.test(text.slice(Math.max(0, at - 20), at)) ? /^\w+\s*=\s*(["'])([\w.-]+\.ya?ml)\1/.exec(text.slice(at, at + 300))?.[2] ?? null : null;
}

/** The line up to this place, or the last part of a long one. */
function lineBefore(text, start, max) {
  const near = text.slice(Math.max(0, start - max), start);
  return near.slice(near.lastIndexOf('\n') + 1);
}

/** True when a line is longer than what lineBefore gives. */
const isLongLine = (text, start, max) => start > max && !text.slice(start - max, start).includes('\n');

function isComment(text, start) {
  return !isLongLine(text, start, 2000) && /^\s*(?:- )?(?:#|\/\/)/.test(lineBefore(text, start, 2000));
}

/** Every start in one text, with its offset there. `isWhole` is false for a part of a command. */
function startsIn(given, isWhole = true) {
  if (given.search(START_RE) === -1) return [];
  const text = given.replace(API_TABLE_RE, (table) => table.replace(/[^\n]/g, ' '));
  const starts = [];
  for (const match of text.matchAll(START_RE)) {
    const [matched] = match;
    if (isComment(text, match.index)) continue;
    // No script starts so many.
    if (starts.length === MAX_STARTS_PER_FILE) {
      starts.push({ name: null, offset: match.index });
      break;
    }
    let found;
    if (/^gh\b.*\$$/is.test(matched)) found = { name: null };
    else if (/run$/i.test(matched)) {
      // Far into a line, nothing is known about the quotes in front.
      const before = isLongLine(text, match.index, 300) ? '"' : lineBefore(text, match.index, 300);
      const end = match.index + matched.length;
      const command = matched.replace(/\s(?:-R|--repo\b)[=\s]{0,20}(?:"[^"]*"|'[^']*'|[^\s"',]+)(?=\s)/gi, '');
      // Without "gh" in front, it can be a sentence.
      if (!/^gh\b/i.test(matched) && command === matched && !/['"]/.test(matched) && !IS_COMMAND_RE.test(text.slice(end, end + 500)) && !/(?:[$%]\{?\w+[}%]?["']?\s+|=\s*\(?\s*["']?|\balias\b.*)$/.test(before)) continue;
      found = readGh(withoutKnown(text.slice(end, end + 2 * MAX_CALL)), 0, command, before);
      if (found === undefined && !isWhole) found = { name: null };
    } else found = readCall(text, match.index, matched);
    if (found !== undefined) starts.push({ ...found, offset: match.index });
  }
  return starts;
}

/** Every start in a YAML file, read from its values, so quotes and folded lines are resolved. */
function startsInYaml(yaml) {
  const starts = [];
  const add = (node, text, isWhole, offsetOf) => {
    for (const { offset, ...start } of startsIn(text, isWhole)) starts.push({ ...start, ...yaml.position(offsetOf(offset)) });
  };
  const stack = [...yaml.strays, ...yaml.documents].map((node) => ({ node, key: '', isScript: false }));
  while (stack.length > 0 && starts.length <= MAX_STARTS_PER_FILE) {
    const { node, key, isScript } = stack.pop();
    if (node.kind === 'map') {
      for (const entry of node.entries) {
        const name = scalarNode(entry.key)?.value.toLowerCase() ?? '';
        stack.push({ node: entry.value, key: name, isScript: SCRIPT_KEYS.has(name) && key !== 'env' });
      }
    }
    else if (node.kind === 'seq') {
      for (const item of node.items) stack.push({ node: item, key, isScript });
      // A command as a list of its words.
      if (node.items.length > 1 && node.items.length < 200 && node.items.every((item) => item.kind === 'scalar')) {
        add(node, node.items.map((item) => JSON.stringify(item.value)).join(', '), true, () => node.items[0].start);
      }
    } else if (node.kind === 'scalar' && !TEXT_KEYS.has(key)) add(node, node.value, isScript, (offset) => scalarOffset(node, offset));
  }
  return starts;
}

function startsInFile(file, models) {
  if (!mayStartWorkflow(file)) return [];
  const isYaml = YAML_RE.test(file.path);
  const yaml = isYaml ? (models.get(file.path)?.yaml ?? readYaml(file.text, { maxCharacters: MAX_WORKFLOW_CHARACTERS, maxLines: MAX_WORKFLOW_LINES })) : null;
  if (yaml !== null && yaml.errors.length === 0 && !yaml.truncated) return startsInYaml(yaml).map((start) => ({ ...start, file: file.path }));
  return startsIn(file.text, !isYaml).map(({ offset, ...start }) => ({ ...start, file: file.path, ...positionOf(file.text, offset) }));
}

/** True when a text can hold a start. In YAML, an escape can stand between the words. */
export function mayStartWorkflow({ path, text }) {
  return !DOCUMENT_RE.test(path) && (YAML_RE.test(path) ? /workflow|dispatch/i.test(text) : text.search(START_RE) !== -1);
}

function positionOf(text, offset) {
  const lineStart = text.lastIndexOf('\n', offset - 1) + 1;
  let line = 1;
  for (let at = text.indexOf('\n'); at !== -1 && at < lineStart; at = text.indexOf('\n', at + 1)) line += 1;
  return { line, column: offset - lineStart + 1 };
}

/** An action of others that starts a workflow, by its name. */
function startByAction(call, file) {
  const name = call.uses.split('@')[0];
  // It passes words of the comment that runs it on, without any expression.
  const mode = call.with.find((value) => value.name.toLowerCase() === 'dispatch-type')?.value.trim() ?? 'repository';
  if (/(?:^|\/)slash-command-dispatch$/i.test(name)) return mode === 'repository' ? null : { name: null, file, line: call.line, column: call.column };
  const key = call.with.find((value) => WORKFLOW_KEY_RE.test(value.name));
  const isStart = DISPATCH_ACTION_RE.test(name) || (key !== undefined && MAYBE_DISPATCH_RE.test(name));
  // A reusable workflow of others is not an action, whatever its name is.
  if (!isStart || /^\.|^\$\/|^docker:|\.ya?ml$|repository[-_]?dispatch/i.test(name)) return null;
  const isKnown = call.with.every((value) => value.expressions.every(({ text }) => {
    const { reaches, unknown } = describeExpression(text, call.scope);
    return !reaches && !unknown;
  }));
  if (isKnown) return null;
  return { name: key !== undefined && FIXED_NAME_RE.test(key.value.trim()) ? key.value.trim() : null, file, line: call.line, column: call.column };
}

const RUNS_FILES_RE = /\b(?:python[\d.]{0,8}|node|deno|bun|tsx|ruby|perl|php|(?:ba|z|k)?sh|source|exec|run:?|in|xargs|parallel)\s|(?:^|[;&|])[ \t]*(?:\.\/)?(?:[\w.-]+\/)?$/;

/** True when a program or a loop takes files of a vendor folder by a wildcard, as in `python3 vendor/*.py`, or `find vendor`. */
function runsVendorFiles(text) {
  for (const { index } of text.matchAll(/\bvendor\/[^\s"'`;|&]{0,200}[*?[{]/g)) if (RUNS_FILES_RE.test(lineBefore(text, index, 200))) return true;
  return text.includes('vendor') && text.split('\n').some((line) => /\bfind\s.*\bvendor\b/.test(line));
}

/** A copied library in a vendor folder can offer to start a workflow. Only a file that something names is run. */
function isLibrary({ path, text }, files, byWildcard) {
  if (!/(?:^|\/)vendor\//.test(path) || text.startsWith('#!') || /\.(?:(?:ba|z|k)?sh|ps1|bat|cmd)$/i.test(path)) return false;
  const name = path.slice(path.lastIndexOf('/') + 1);
  return !byWildcard() && !files.some((file) => file.text.includes(name));
}

/**
 * The first place that can start each workflow with inputs.
 * @param {object[]} files Every scanned file.
 * @param {Map<string, object>} workflows Models of the workflows that can be started, by path.
 * @param {Map<string, object>} models Models of all workflows and actions, by path.
 * @param {object[]} [unscanned] Files with a possible start that no rule looks at.
 * @returns {Map<string, {file: string, line: number, column: number, named: boolean}>}
 */
export function findWorkflowStarts(files, workflows, models, unscanned = []) {
  const reached = new Map();
  if (workflows.size === 0) return reached;
  let wildcard = null;
  const byWildcard = () => (wildcard ??= files.some(({ text }) => runsVendorFiles(text)));
  const starts = [...files, ...unscanned.filter((file) => !isLibrary(file, files, byWildcard))].flatMap((file) => startsInFile(file, models));
  for (const [file, model] of models) for (const call of model.calls) starts.push(startByAction(call, file));

  const names = new Map();
  const add = (name, file) => {
    const key = name.trim().toLowerCase();
    if (!names.has(key)) names.set(key, []);
    names.get(key).push(file);
  };
  for (const [file, model] of workflows) {
    const base = file.slice(file.lastIndexOf('/') + 1);
    add(base, file);
    add(base.replace(/\.ya?ml$/i, ''), file);
    for (const name of model.names) add(name, file);
  }
  let toAny = null;
  for (const start of starts) {
    if (start === null) continue;
    const { name, ...place } = start;
    if (name === null) toAny ??= { ...place, named: false };
    // Another name belongs to a workflow of another repository.
    else for (const file of names.get(name.trim().toLowerCase()) ?? []) if (!reached.has(file)) reached.set(file, { ...place, named: true });
  }
  if (toAny !== null) for (const file of workflows.keys()) if (!reached.has(file)) reached.set(file, toAny);
  return reached;
}
