/**
 * Untrusted text that passes from one step or job to another through an output.
 *
 * The shell reader calls OutputReader for every command of a script. It puts
 * together the text that goes to GITHUB_OUTPUT and reads it as the runner does.
 * Quotes, redirections, blocks and the values of names come from the shell reader.
 *
 * Pure module: no file system, process or network access.
 */

import {
  analyzeShellTaint, assignmentInfo, assignmentValueWord, catCopiesStdin, chargeAnalysisWork, commandBlocks, commandOutputKind, fileInputUse, fileKey, filterEffect,
  isHereStringTarget, outputTargets, printsItsText, readEscapes, redirectionFdBefore, staticWordText, strongestUse, teeTargets,
} from './expression-taint.mjs';
import { describeExpression, findExpressions, joinSources, nestScope, withEnvValues, withOutputs } from './expressions.mjs';
import { collectPowerShellEnvWrites } from './powershell-taint.mjs';
import { shellScope, sourcePositionAt } from './workflow-steps.mjs';
import { isRunnerResetVariable } from './script-sources.mjs';

const OUTPUT_FILE = '\u0000GITHUB_OUTPUT\u0000';
const ENV_FILE = '\u0000GITHUB_ENV\u0000';
const OUTPUT_RE = /GITHUB_OUTPUT|\bgithub\s*\.\s*output\b/i;
const ENV_RE = /GITHUB_ENV|\bgithub\s*\.\s*env\b/i;
const RUNNER_FILE_RE = /GITHUB_(?:OUTPUT|ENV)|\bgithub\s*\.\s*(?:output|env)\b/i;
const DECLARATIONS = new Set(['export', 'readonly', 'declare', 'local', 'typeset']);
const NAME_READERS = new Set(['read', 'mapfile', 'readarray', 'getopts', 'unset', 'printf']);
const FILTERS = new Set(['cut', 'grep', 'head', 'sed', 'sort', 'tac', 'tail', 'tr', 'uniq']);
// These print no line break at the end when their input has none there. The other filters add one.
const KEEPS_END = new Set(['head', 'sed', 'tail', 'tr']);
const PRINTF_RE = /%(?:%|[-+ #0]*(\*|\d+)?(?:\.(\*|\d+)?)?(?:hh?|ll?|[jztL])?([A-Za-z]))/g;
const POSITIONAL_RE = /^[0-9@*]$/;
const MAX_PIECES = 200;
// Functions inside functions, and rounds of one that calls itself.
const MAX_CALLS = 50;
const MAX_ROUNDS = 4;
// Ways to read one file that are followed next to each other, and how often a new one can start.
const MAX_READINGS = 8;
const MAX_FORKS = 200;
// Characters of all scripts of one file that are read a second time for their outputs.
const MAX_FOLLOWED_CHARACTERS = 50_000;
// Places on the way of one value that a finding shows.
const MAX_PLACES = 10;

// An expression in a script stands for text that no shell reads. One character for each of
// them, repeated to keep the length, goes through the shell reader like a letter.
const FIRST_MARK = 0xe000;
const LAST_MARK = 0xf8ff;
const MARKS_RE = /[\ue000-\uf8ff]+/g;

/**
 * Text is a list of pieces: a string for fixed text, or an object for text that
 * is not known. `name` tells which value it is, so that the same one is found
 * again, and `from` lists the untrusted values in it. `plain` lists those of which
 * a filter only left plain text. That is harmless behind KEY=, but in a value of
 * several lines it can be a command of its own, unless it surely is `oneLine`.
 */
const unknownText = (from = [], name = null, plain = [], oneLine = false) => ({ name, from, plain, oneLine });
const sourcesIn = (pieces, key = 'from') => [...new Set(pieces.flatMap((piece) => piece[key] ?? []))];
const holdsNothing = (piece) => piece.from?.length === 0 && piece.plain.length === 0;

/** Stands where a line may end or not. */
const MAYBE_BREAK = unknownText();

/** One piece for all of these. */
const merged = (pieces, name = null) => {
  const text = unknownText(sourcesIn(pieces), name, sourcesIn(pieces, 'plain'),
    pieces.every((piece) => (typeof piece === 'string' ? !piece.includes('\n') : piece.oneLine || holdsNothing(piece))));
  const placed = pieces.find((piece) => typeof piece !== 'string' && piece?.start !== undefined);
  return placed === undefined ? text : { ...text, start: placed.start, end: placed.end };
};

/** A piece behind a filter, see filterEffect. */
function filtered(piece, { plain, oneLine = piece.oneLine }) {
  if (typeof piece === 'string' || piece === MAYBE_BREAK) return piece;
  const all = [...piece.from, ...piece.plain];
  if (plain === undefined) return { ...piece, oneLine };
  return unknownText(plain ? [] : all, piece.name, plain ? all : [], oneLine);
}

const endsLine = (pieces) => typeof pieces.at(-1) === 'string' && pieces.at(-1).endsWith('\n');
const withoutEnd = (pieces) => {
  const last = pieces.at(-1);
  if (last !== MAYBE_BREAK && !endsLine(pieces)) return pieces;
  return last === MAYBE_BREAK ? pieces.slice(0, -1) : [...pieces.slice(0, -1), last.slice(0, -1)];
};

function isSameText(left, right) {
  const same = (piece) => (typeof piece === 'object' && piece !== null ? piece.same ?? piece : piece);
  return left.length === right.length && left.every((piece, index) => same(piece) === same(right[index]) || (piece.name !== undefined && piece.name !== null && piece.name === right[index].name));
}

/** Join neighbouring fixed text. Very long text only keeps what is untrusted in it. */
function joined(pieces, name) {
  if (pieces.length > MAX_PIECES) return [merged(pieces, name)];
  const result = [];
  for (const piece of pieces) {
    if (piece === '') continue;
    if (typeof piece === 'string' && typeof result.at(-1) === 'string') result.push(result.pop() + piece);
    else result.push(piece);
  }
  return result.some((piece) => piece.length > MAX_FOLLOWED_CHARACTERS) ? [merged(pieces, name)] : result;
}

/** Text with the untrusted value that surely is in it, if there is one. */
function textOfUse(use, name) {
  if (use === null || use === undefined || use.level === 'weak' || use.guessed === true) return unknownText([], name);
  const { sourceEnv, weak, number, guessed } = use.provenance;
  if (weak === true || number === true || guessed === true) return unknownText([], name);
  const text = unknownText(use.plain === true ? [] : [sourceEnv], name, use.plain === true ? [sourceEnv] : [], use.oneLine === true);
  return use.part?.start === undefined ? text : { ...text, start: use.part.start, end: use.part.end };
}

// The parts of a block that run each time the block does. The others are branches and loop bodies.
const RUNS_WITH_BLOCK = new Set(['{', '(', 'if', 'while', 'until', 'for', 'select']);

const LOOPS = new Set(['for', 'select', 'until', 'while']);

/**
 * True when `later` surely ran if `earlier` did. Each has the branches and lists
 * it stands in. `exits` counts the places before it where the script may have ended.
 */
const covers = (later, earlier) => later.exits === earlier.exits && later.conditions.every((condition) => earlier.conditions.includes(condition));

/** True for two branches of one block, of which only one runs. */
const excludes = (left, right) => left.some(({ statement }, index) => statement !== undefined && right.some((other) => other !== left[index] && other.statement === statement));

const fixedPieces = (pieces) => pieces.length > 0 && pieces.every((piece) => typeof piece === 'string');

/** Collects what one script writes to files, and reads the outputs from it at the end. */
export class OutputReader {
  /** @param {Map<string, {source: string|undefined, text: string}>} marks Expressions by the character that stands for them. */
  constructor(marks) {
    this.marks = marks;
    // Names with known text, and the text that was written to files.
    this.values = new Map();
    this.files = new Map();
    this.functions = new Map();
    this.piped = [];
    this.loops = [];
    this.isAgain = false;
    this.calls = [];
    this.isCut = false;
    this.exits = 0;
    this.hasEnded = false;
  }

  /** Provenance of the first untrusted expression in fixed text of the script. */
  marked(text) {
    for (const [mark] of text.matchAll(MARKS_RE)) {
      const found = this.marks.get(mark[0]);
      if (found?.source !== undefined) return { sourceEnv: found.source, original: true, oneLine: found.oneLine === true };
    }
    return undefined;
  }

  /** The shell empties this file. */
  empty(target, item, call = null) {
    if (item.command.inFunctionBody && call === null) return;
    const name = this.fileName(target);
    const now = { conditions: this.conditionsOf(item, call), exits: this.exits };
    const left = (this.files.get(name) ?? []).filter((segment) => !covers(now, segment));
    if (left.length > 0) left.push({ pieces: [], ...now, start: null, isNew: true });
    this.files.set(name, left);
  }

  /** What has to be true for a command to run, apart from the script getting there. */
  conditionsOf({ commands, command, index }, call) {
    this.blocks ??= commandBlocks(commands) ?? [];
    const conditions = [...(call?.conditions ?? [])];
    if (command.conditional || this.blocks.length === 0) conditions.push(command);
    let place = index;
    for (let block = this.blocks[index]; (block?.statement ?? null) !== null; block = block.statement.outer) {
      const { opened, kind } = block.statement;
      // The first arm of a case is in one block with its head.
      if (!RUNS_WITH_BLOCK.has(block.word) && (block.word !== 'case' || place !== opened)) conditions.push(block);
      place = opened;
      // No command stands for the ( itself, so the operators in front of it tell.
      if (kind === '(' ? /[&|]{2}/.test(commands[opened - 1]?.operatorsBehind.join(' ')) : commands[opened].conditional) conditions.push(commands[opened] ?? block);
    }
    return conditions;
  }

  /** `OUT="$GITHUB_OUTPUT"` makes "$OUT" the same file. */
  fileName(target) {
    const name = /^\0(\w+)\0$/.exec(target)?.[1];
    const known = name === undefined ? undefined : this.values.get(name)?.at(-1).pieces;
    const [piece] = known?.length === 1 ? known : joined(this.pieces(target));
    if (piece === undefined || (known === undefined && typeof piece === 'string')) return target;
    return typeof piece === 'string' ? piece : `\0${piece.name}\0`;
  }

  /** Fixed text of the script with its expressions. */
  pieces(text) {
    const result = [];
    let cursor = 0;
    for (const match of text.matchAll(MARKS_RE)) {
      const mark = this.marks.get(match[0][0]);
      if (mark === undefined) continue;
      const file = /^github\s*\.\s*output$/i.test(mark.text) ? 'GITHUB_OUTPUT' : /^github\s*\.\s*env$/i.test(mark.text) ? 'GITHUB_ENV' : null;
      result.push(text.slice(cursor, match.index), unknownText(mark.source === undefined ? [] : [mark.source], file ?? `expression ${mark.text}`));
      cursor = match.index + match[0].length;
    }
    return [...result, text.slice(cursor)];
  }

  /** The names as this reader knows them. Everything else comes from the shell reader. */
  view(item, call) {
    const { state } = item;
    const get = (name) => {
      const known = this.known(name, item, call);
      if (known === undefined) return state.get(name);
      const { from, plain, oneLine } = merged(known);
      const [sourceEnv] = [...from, ...plain];
      return sourceEnv === undefined ? undefined : { sourceEnv, plain: from.length === 0, oneLine };
    };
    return { get, getFile: (name) => state.getFile?.(name), files: state.files };
  }

  /** The text of a name where this command stands, or undefined when only the shell reader knows it. */
  known(name, item, call) {
    const found = this.value(name, item, call);
    if (!item.checked.includes(name)) return found;
    return [filtered(merged(found ?? [this.taintOf(name, item)], name), { plain: true, oneLine: true })];
  }

  value(name, item, call) {
    if (call !== null && POSITIONAL_RE.test(name)) return call.args.get(name) ?? [];
    const values = this.values.get(name);
    // A test showed that it is a number.
    if (values === undefined || item.state.get(name)?.number === true) return undefined;
    const conditions = this.conditionsOf(item, call);
    const possible = [];
    for (const value of [...values].reverse()) {
      if (excludes(value.conditions, conditions)) continue;
      possible.push(value.pieces);
      if (covers(value, { conditions })) return possible.length === 1 ? value.pieces : [merged(possible.flat(), name)];
    }
    return possible.length === 0 ? undefined : [merged([...possible.flat(), this.taintOf(name, item)], name)];
  }

  /** What the shell reader knows about a name. */
  taintOf(name, { state, context }) {
    return textOfUse(strongestUse([{ name, start: 0, end: 0 }], state, context, 0).found, name);
  }

  /** The text that the parts of a word or here-document stand for. */
  textOf(parts, item, call, isSplit = false) {
    const { context } = item;
    const view = this.view(item, call);
    const result = [];
    for (const part of parts) {
      if (part.kind === 'literal' && part.name === undefined) {
        result.push(...this.pieces(part.kept ?? part.text));
        continue;
      }
      const isWhole = part.name !== undefined && part.arrayOperation !== true && (part.arraySubscript ?? null) === null;
      const known = isWhole ? this.known(part.name, item, call) : undefined;
      if (known === undefined) {
        const { found } = part.digits === true ? { found: null } : strongestUse([part], view, context, 0);
        result.push(textOfUse(found, isWhole ? part.name : null));
      } else if (chargeAnalysisWork(context, known.length)) {
        const atUse = (piece) => (typeof piece === 'string' ? piece : { ...piece, start: part.start, end: part.end, same: piece.same ?? piece });
        // Without quotes a line break becomes a blank.
        result.push(...(isSplit && part.quoted === 'unquoted' ? known.map((piece) => (typeof piece === 'string' ? piece.replaceAll('\n', ' ') : piece)) : known).map(atUse));
      }
    }
    return joined(result);
  }

  /** Read one command. `call` is set for the commands of a function that is called. */
  read(item, call = null) {
    const { command, words, context } = item;
    if (this.hasEnded || call?.hasEnded === true) return;
    if (command.inFunctionBody && call === null) {
      const { name } = command.functionBody;
      if (this.functions.get(name)?.body !== command.functionBody) this.functions.set(name, { body: command.functionBody, items: [] });
      this.functions.get(name).items.push(item);
      return;
    }
    const conditions = this.conditionsOf(item, call);
    if (!chargeAnalysisWork(context, conditions.length + 1)) return;
    if (!this.isAgain) this.repeat(item, call);
    this.readNames(item, call, conditions);
    const { candidates } = command.classification;
    const { commandName, effectiveIndex } = candidates[0] ?? {};
    if (commandName === 'exit' || (commandName === 'return' && call !== null)) {
      if (commandName === 'return') {
        call.hasEnded = conditions.length === call.conditions.length;
        call.conditions = [...call.conditions, command];
      } else if (conditions.length === 0 && this.blocks[item.index].statement === null && !command.ownShell) this.hasEnded = true;
      // The outputs of a step that fails do not reach the next one.
      else if (!/^[1-9]\d*$/.test(staticWordText(words[effectiveIndex + 1]) ?? '')) this.exits += 1;
      return;
    }
    // What a block prints was read command by command.
    const closesBlock = command.closedSubshell !== null || command.classification.frameOps.some(({ op }) => op === 'close');
    if (closesBlock && item.targets !== undefined) return;

    const tee = candidates.find(({ baseName }) => baseName === 'tee');
    const appends = tee !== undefined && words.some((word) => /^-(?:\w*a|-append)/.test(staticWordText(word) ?? ''));
    const teed = tee === undefined ? [] : teeTargets(words, tee.effectiveIndex).flatMap((target) => outputTargets(target, null, item.openFiles, context) ?? []);
    const targets = [...(item.targets ?? []).map((target) => ({ ...target, replaces: !target.append && (target.force || !item.noclobber) })), ...teed.map((target) => ({ ...target, replaces: !appends }))];
    const printed = this.printed(item, call, conditions);
    for (const { text, replaces } of targets) if (replaces) this.empty(text, item, call);
    if (!chargeAnalysisWork(context, printed.length * (targets.length + 1))) return;
    for (const { text } of targets) this.append(this.files, this.fileName(text), printed);
    if (item.targets === undefined) this.passOn(command, printed, call);
  }

  /** A second round of a loop, as a name can get its value behind the command that reads it. */
  repeat(item, call) {
    const { loops } = call ?? this;
    const ops = item.command.classification.frameOps;
    if (ops.some(({ op, kind }) => op === 'open' && LOOPS.has(kind))) loops.push([]);
    loops.at(-1)?.push(item);
    if (loops.length === 0 || !ops.some(({ op, kind }) => op === 'close' && kind === 'done')) return;
    const items = loops.pop();
    this.isAgain = true;
    for (const inner of items.slice(0, -1)) this.read({ ...inner, state: item.state }, call);
    this.isAgain = false;
    loops.at(-1)?.push(...items);
  }

  append(map, key, segments) {
    if (segments.length > 0) map.set(key, [...(map.get(key) ?? []), ...segments]);
  }

  /** Text that no file takes goes to the next command of a pipe, of this command or of a block around it. */
  passOn(command, printed, call) {
    const closed = command.closedSubshell ?? (command.classification.frameOps.some(({ op }) => op === 'close') ? command.frame : null);
    const own = [...(closed?.printed ?? []), ...printed];
    if (closed !== null) closed.printed = [];
    if (command.pipesToNext === true) {
      this.piped = own;
      return;
    }
    for (let frame = command.frame ?? null; frame !== null; frame = frame.parent ?? null) {
      if (frame.pipes === true && frame !== closed) {
        frame.printed = [...(frame.printed ?? []), ...own];
        return;
      }
      if (frame.openOutputs?.has(1)) return;
    }
    call?.printed.push(...own);
  }

  /** Remember the text that this command gives to names. */
  readNames(item, call, conditions) {
    const { command, words, context } = item;
    const { candidates, assignmentOnly, prefixEnd } = command.classification;
    const { commandName, effectiveIndex } = candidates[0] ?? {};
    if (command.ownShell) return;
    if (commandName === 'shift' && call !== null) {
      call.setArguments(call.list.slice(Number(staticWordText(words[effectiveIndex + 1]) ?? 1) || 0));
      return;
    }
    if (assignmentOnly || DECLARATIONS.has(commandName)) {
      for (const word of words.slice(assignmentOnly ? prefixEnd : effectiveIndex + 1)) {
        const assignment = assignmentInfo(word);
        const name = assignment?.name ?? staticWordText(word);
        if (call !== null && commandName === 'local') call.locals.push([name, this.values.get(name)]);
        if (assignment === null) continue;
        if (word.arrayAssignment === true || assignment.subscript !== null) {
          this.values.delete(name);
          continue;
        }
        const before = assignment.appends ? this.known(name, item, call) ?? [this.taintOf(name, item)] : [];
        const value = { pieces: joined([...before, ...this.textOf(assignmentValueWord(word, assignment).parts, item, call)], name), conditions };
        const others = (this.values.get(name) ?? []).filter((earlier) => !covers(value, earlier));
        if (!chargeAnalysisWork(context, others.length + 1)) return;
        this.values.set(name, [...others, value]);
      }
      return;
    }
    // Any other way to change a name is followed by the shell reader alone.
    if (commandName === 'eval' || commandName === 'source' || commandName === '.') this.values.clear();
    const isLoop = /^(?:for|select)$/.test(staticWordText(words[prefixEnd - 1]) ?? '');
    if (isLoop || NAME_READERS.has(commandName)) for (const word of words) this.values.delete(staticWordText(word));
  }

  /** What a command prints, as segments with the conditions for it and the place of the command. */
  printed(item, call, conditions) {
    const { command, words, context, state } = item;
    const { candidates, identityCertain } = command.classification;
    if (candidates.length === 0) return [];
    const [candidate] = candidates;
    const start = words[candidate.effectiveIndex].start;
    const { exits } = this;
    const segment = (pieces) => [{ pieces: joined(pieces), conditions, exits, start }];
    // Text from an earlier command that this one prints.
    const again = (segments, own = conditions) => segments.map((given) => ({ ...given, conditions: [...new Set([...given.conditions, ...own])], exits, start: given.start ?? start }));
    if (candidates.length > 1 || identityCertain !== true) return segment([unknownText(), '\n']);
    const args = words.slice(candidate.effectiveIndex + 1);
    if (context.functionNames.has(candidate.commandName)) return this.called(candidate.commandName, args, item, conditions, call);
    if (candidate.commandName === 'echo') return segment(this.echoed(args, item, call));
    if (candidate.commandName === 'printf') return /^-v/.test(staticWordText(args[0]) ?? '') ? [] : segment(this.formatted(args, item, call));

    const kind = commandOutputKind(command, words, context, new Map(), state);
    if (kind === 'plain') return segment([unknownText(), '\n']);
    if (candidate.baseName === 'tee' || (candidate.baseName === 'cat' && catCopiesStdin(words, candidate.effectiveIndex))) return again(this.input(item, call));
    const fromFiles = kind === 'input' ? args.filter((word) => !(staticWordText(word) ?? '').startsWith('-')).map((word) => this.files.get(this.fileName(fileKey(word)))) : [];
    if (candidate.baseName === 'cat' && fromFiles.length > 0 && fromFiles.every((text) => text !== undefined)) return again(fromFiles.flat());

    const effect = filterEffect(command, words);
    const fromArguments = textOfUse(strongestUse(args.flatMap((word) => word.parts), this.view(item, call), context, 0).found);
    // A filter can leave lines out, but those that stay keep their key.
    const lines = [...this.input(item, call), ...fromFiles.flatMap((text) => text ?? [])];
    const isTr = candidate.baseName === 'tr';
    // How the text ends when the text it is made from ends with these pieces.
    const endOf = (pieces) => {
      const isKept = endsLine(pieces) && !(isTr && effect.oneLine !== undefined) && !args.some((word) => /^-(?:c|-bytes)/.test(staticWordText(word) ?? ''));
      return pieces.length === 0 || isKept || !KEEPS_END.has(candidate.baseName) ? '\n' : MAYBE_BREAK;
    };
    if (FILTERS.has(candidate.baseName) && holdsNothing(fromArguments) && effect.plain !== true && lines.length > 0) {
      const last = lines.pop();
      lines.push({ ...last, pieces: [...withoutEnd(last.pieces), endOf(last.pieces)] });
      const change = (piece) => (isTr && effect.oneLine === true && typeof piece === 'string' ? piece.replaceAll('\n', ' ') : filtered(piece, effect));
      return again(lines, [...conditions, command]).map((given) => ({ ...given, pieces: given.pieces.map(change) }));
    }
    if (kind !== 'input' && !printsItsText(command)) return segment([unknownText(), '\n']);
    const all = joined(lines.flatMap(({ pieces }) => pieces));
    return segment([filtered(merged([fromArguments, textOfUse(fileInputUse(command, words, state, context)), ...withoutEnd(all)]), effect), endOf(all)]);
  }

  /** The text on the standard input of a command. */
  input(item, call) {
    const { command, context, inputUse } = item;
    let found = command.pipedFrom === null ? null : this.piped;
    for (const [index, { type, token, word, operator }] of command.entries()) {
      if (type === 'redirection-operator' && redirectionFdBefore(command, index) === 0) {
        const heredoc = context.heredocsByOperator.get(token.start);
        if (heredoc !== undefined) found = [{ pieces: this.heredocText(heredoc, item, call), conditions: [] }];
      }
      if (type !== 'redirection-target' || operator !== '<') continue;
      if (isHereStringTarget(command, index, command[index])) found = [{ pieces: [...this.textOf(word.parts, item, call), '\n'], conditions: [] }];
      else if (redirectionFdBefore(command, index - 1) === 0) found = this.files.get(this.fileName(fileKey(word))) ?? null;
    }
    return found ?? [{ pieces: [textOfUse(inputUse), '\n'], conditions: [] }];
  }

  heredocText({ bodyStart, contentEnd, parts, expands, stripTabs }, item, call) {
    const { script } = item.context;
    const result = [];
    let cursor = bodyStart;
    const addFixed = (end) => {
      let text = script.slice(cursor, end);
      if (stripTabs) text = text.replace(/(?<=\n)\t+/g, '').replace(/^\t+/, (tabs) => (cursor === bodyStart ? '' : tabs));
      result.push(...this.pieces(expands ? text.replace(/\\(?:\n|([$`\\]))/g, '$1') : text));
    };
    for (const part of parts) {
      // The word in ${NAME:-word} stands inside the part before it.
      if (part.start > cursor) addFixed(part.start);
      result.push(...this.textOf([part], item, call));
      cursor = Math.max(cursor, part.end);
    }
    addFixed(contentEnd);
    return joined(result);
  }

  echoed(args, item, call) {
    let readsEscapes = !item.context.bashArrays;
    let end = '\n';
    let first = 0;
    for (; /^-[neE]+$/.test(staticWordText(args[first]) ?? ''); first += 1) {
      const option = staticWordText(args[first]);
      if (option.includes('n')) end = '';
      if (/[eE]/.test(option)) readsEscapes = option.lastIndexOf('e') > option.lastIndexOf('E');
    }
    const pieces = args.slice(first).flatMap((word, index) => [index > 0 ? ' ' : '', ...this.textOf(word.parts, item, call, true)]);
    return [...(readsEscapes ? pieces.map((piece) => (typeof piece === 'string' ? readEscapes(piece) : piece)) : pieces), end];
  }

  formatted(args, item, call) {
    const [format, ...values] = (staticWordText(args[0]) === '--' ? args.slice(1) : args).map((word) => this.textOf(word.parts, item, call, true));
    const result = [];
    let next = 0;
    let before;
    // The format is used again for the values that are left.
    do {
      before = next;
      for (const piece of format ?? []) {
        if (typeof piece !== 'string') {
          result.push(piece);
          continue;
        }
        let cursor = 0;
        for (const { 0: conversion, 1: width, 2: precision, 3: letter, index } of piece.matchAll(PRINTF_RE)) {
          result.push(readEscapes(piece.slice(cursor, index)));
          cursor = index + conversion.length;
          if (conversion === '%%') {
            result.push('%');
            continue;
          }
          next += (width === '*') + (precision === '*');
          const value = values[next] ?? [];
          next += 1;
          // The other conversions print a number or a single character.
          if (letter === 's' || letter === 'q') result.push(...value);
          else if (letter === 'b') result.push(...value.map((given) => (typeof given === 'string' ? readEscapes(given) : given)));
          else result.push(unknownText());
        }
        result.push(readEscapes(piece.slice(cursor)));
      }
    } while (next > before && next < values.length && chargeAnalysisWork(item.context, format.length) && result.length <= MAX_PIECES);
    return result;
  }

  /** Run a function of the script with these arguments. */
  called(name, args, item, conditions, outer) {
    const items = this.functions.get(name)?.items;
    if (items === undefined || this.calls.filter((active) => active === name).length >= MAX_ROUNDS) return [];
    if (this.calls.length >= MAX_CALLS) this.isCut = true;
    if (this.isCut || !chargeAnalysisWork(item.context, items.length + this.calls.length)) return [];
    const call = {
      conditions, printed: [], locals: [], loops: [], args: new Map(), list: [],
      setArguments(list) {
        const all = list.flatMap((pieces, index) => (index === 0 ? pieces : [' ', ...pieces]));
        this.list = list;
        this.args = new Map([...list.slice(0, 9).map((pieces, index) => [String(index + 1), pieces]), ['@', all], ['*', all]]);
      },
    };
    call.setArguments(args.map((word) => this.textOf(word.parts, item, outer)));
    const { piped } = this;
    this.calls.push(name);
    for (const inner of items) this.read({ ...inner, state: item.state }, call);
    this.calls.pop();
    this.piped = piped;
    for (const [local, value] of call.locals.reverse()) {
      if (value === undefined) this.values.delete(local);
      else this.values.set(local, value);
    }
    return call.printed;
  }

  /**
   * The outputs with untrusted text, read the way the runner reads the file: lines
   * with KEY=VALUE, and KEY<<END with the lines up to END. The last value counts,
   * so a value from before only stays when the later write may not have run.
   * @returns {{name: string, start: number, from: string[], unknown: boolean}[]}
   */
  outputs() {
    return this.entries(OUTPUT_FILE).writes;
  }

  envWrites() {
    return this.entries(ENV_FILE, true);
  }

  entries(file, includeClean = false) {
    // One reading for each way that the file can be read. Each has the entries it found.
    let readings = [{ found: new Map(), block: null, line: [], place: null, isLeft: false, writeCandidates: [] }];
    let forks = 0;
    let blocks = 0;
    const store = (reading, key, value, { conditions, exits, start }, extra = {}) => {
      const { found } = reading;
      const name = key.toLowerCase();
      const oneLine = value.every((piece) => typeof piece === 'string' ? !piece.includes('\n') : piece.oneLine || holdsNothing(piece));
      const valueStart = value.find((piece) => typeof piece !== 'string' && piece.start !== undefined)?.start;
      const write = { name: key, start, conditions, exits, from: sourcesIn(value), unknown: value.some(holdsNothing), oneLine, valueStart, sure: conditions.length === 0 && exits === 0, ...extra };
      found.set(name, [...(found.get(name) ?? []).filter((earlier) => !covers(write, earlier)), write]);
      if (file === ENV_FILE && write.from.length > 0 && write.oneLine !== true) reading.writeCandidates.push(write);
      return write;
    };
    const isFresh = ({ block, line }) => block === null && line.length === 0;
    const unite = (into, { found, writeCandidates = [] }) => {
      for (const [name, writes] of found) {
        const own = into.found.get(name);
        if (own !== writes) into.found.set(name, own === undefined ? writes : [...new Set([...own, ...writes])]);
      }
      into.writeCandidates = [...new Set([...into.writeCandidates, ...writeCandidates])];
    };
    const fork = (reading, changes) => {
      forks += 1;
      if (forks > MAX_FORKS) {
        this.isCut = true;
        return false;
      }
      const { block } = reading;
      readings.push({ ...reading, block: block === null ? null : { ...block, value: [...block.value] }, line: [...reading.line], ...changes, found: new Map(reading.found), writeCandidates: [...reading.writeCandidates] });
      return true;
    };
    // Readings that stand at the same place are one again.
    const tidy = () => {
      const [first, ...others] = readings.filter(isFresh);
      for (const other of others) unite(first, other);
      if (others.length > 0) readings = readings.filter((reading) => !others.includes(reading));
      while (readings.length > MAX_READINGS) {
        this.isCut = true;
        // The value that is open for the longest time goes, as it is the least likely to end.
        const oldest = readings.reduce((left, right) => ((right.block?.since ?? Infinity) < (left.block?.since ?? Infinity) ? right : left));
        readings = readings.filter((reading) => reading !== oldest);
        unite(readings[0], oldest);
      }
    };
    const isWithin = (conditions, others) => conditions.every((condition) => others.includes(condition));
    const endLine = (reading) => {
      const { block, place } = reading;
      const pieces = joined(reading.line);
      const [text] = pieces;
      if (block !== null) {
        if (place !== null) block.place = { ...block.place, conditions: [...new Set([...block.place.conditions, ...place.conditions])] };
        if (isSameText(pieces, block.end)) {
          // Where the branch with the end did not run, the value goes on.
          if (place !== null && !isWithin(place.conditions, block.opened)) fork(reading, { line: [], place: null });
          store(reading, block.key, block.value, block.place, { kind: 'block', delimiterFixed: fixedPieces(block.end) });
          reading.block = null;
        } else {
          // Plain text at the start of a later line could name a program.
          const isStart = (index) => block.lines > 0 && pieces.slice(0, index).every((piece) => typeof piece !== 'string' || piece.trim() === '');
          block.value.push(...pieces.map((piece, index) => (piece.plain?.length > 0 && (!piece.oneLine || isStart(index)) ? filtered(piece, { plain: false }) : piece)));
          block.lines += 1;
        }
      } else if (typeof text === 'string') {
        const sign = /=|<</.exec(text);
        const value = sign === null ? [] : joined([text.slice(sign.index + sign[0].length), ...pieces.slice(1)]);
        const key = text.slice(0, sign?.index ?? 0);
        if (key !== '' && sign[0] === '=') store(reading, key, value, place, { kind: 'simple' });
        else if (key !== '' && value.length > 0) reading.block = { key, end: value, value: [], lines: 0, place, opened: place.conditions, since: blocks += 1 };
      }
      reading.line = [];
      reading.place = null;
      if (reading.block === null) reading.isLeft = false;
    };
    for (const segment of this.files.get(file) ?? []) {
      if (readings.length > 1) tidy();
      // What a branch left open is not there when the branch did not run, or when it starts the file anew.
      for (const reading of [...readings]) {
        const open = reading.block?.opened ?? reading.place?.conditions ?? [];
        if (isFresh(reading) || (!segment.isNew && (reading.isLeft || isWithin(open, segment.conditions)))) continue;
        reading.isLeft = true;
        const fresh = { block: null, line: [], place: null, isLeft: false, writeCandidates: [] };
        if (!fork(reading, fresh)) Object.assign(reading, fresh);
      }
      if (readings.length > 1) tidy();
      for (const reading of [...readings]) {
        for (const piece of segment.pieces) {
          if (piece === MAYBE_BREAK) {
            fork(reading, {});
            endLine(reading);
            continue;
          }
          const lines = typeof piece === 'string' ? piece.split('\n') : [piece];
          for (const [index, text] of lines.entries()) {
            if (index > 0) endLine(reading);
            if (text === '') continue;
            reading.line.push(text);
            reading.place = reading.place === null ? segment : { ...reading.place, conditions: [...new Set([...reading.place.conditions, ...segment.conditions])] };
          }
        }
      }
    }
    for (const reading of [...readings]) if (reading.line.length > 0) endLine(reading);
    const [first, ...others] = readings;
    for (const other of others) unite(first, other);
    const writes = [...first.found.values()].flatMap((writes) => {
      const oneLine = writes.every(({ oneLine: isOne }) => isOne);
      const unknown = writes.some(({ unknown: isUnknown }) => isUnknown);
      const last = writes.findLast(({ from }) => from.length > 0);
      if (last === undefined) {
        const final = writes.at(-1);
        return includeClean && final !== undefined ? [{ ...final, from: [], unknown, oneLine }] : [];
      }
      return [{ ...last, from: [...new Set([...last.from, ...writes.flatMap(({ from }) => from)])], unknown, oneLine }];
    });
    return { writes, writeCandidates: [...new Set(readings.flatMap(({ writeCandidates }) => writeCandidates))] };
  }
}

const shorten = (text) => {
  const line = text.replace(/\s+/g, ' ').trim();
  return line.length > 70 ? `${line.slice(0, 70)}...` : line;
};

const withPlace = (places, place) => (place === null || places.length >= MAX_PLACES ? places : [...places, place]);

/** Jobs behind the ones they need. GitHub runs no workflow with a circle, so its jobs are left out. */
function inOrder(flows) {
  const waiting = new Map(flows.map((flow) => [flow, new Set(flow.needs)]));
  const byName = new Map(flows.map((flow) => [flow.name.toLowerCase(), flow]));
  const next = new Map();
  for (const [flow, needs] of waiting) {
    for (const name of needs) {
      if (!byName.has(name)) needs.delete(name);
      else next.set(name, [...(next.get(name) ?? []), flow]);
    }
  }
  const ready = flows.filter((flow) => waiting.get(flow).size === 0);
  for (const flow of ready) {
    const name = flow.name.toLowerCase();
    for (const later of next.get(name) ?? []) if (waiting.get(later).delete(name) && waiting.get(later).size === 0) ready.push(later);
  }
  return ready;
}

/**
 * Finds the output that a path such as `steps.meta.outputs.title` reads.
 * Only the first `count` steps have run, so the outputs behind them are empty.
 */
function lookup(groups, count, [, id, what, name], isWhole) {
  if (what !== undefined && what !== 'outputs') return undefined;
  if (name === undefined && !isWhole) return undefined;
  // toJSON(steps) and `steps.*.outputs.title` read every one of them.
  const isAny = (text) => text === undefined || text === '*';
  for (const group of isAny(id) ? groups.values() : [groups.get(id)]) {
    if (group === undefined || group.place >= count) return undefined;
    const record = isAny(name) ? group.outputs.values().next().value : group.outputs.get(name);
    if (record !== undefined) return record;
  }
  return undefined;
}

/** True when a part of a PowerShell write holds untrusted text. */
function powerShellTainted(write, start, end) {
  for (let index = start; index < end; index += 1) {
    if (write.expressionAt.has(index) || write.useAt.has(index)) return true;
  }
  return false;
}

/** First place in one part of a PowerShell write where the value is not fixed. */
function powerShellValueStart(write, start, end) {
  for (let index = start; index < end; index += 1) {
    if (write.expressionAt.has(index) || write.useAt.has(index)) return write.at(index);
  }
  return write.at(start);
}

/** Untrusted source keys in one part of a PowerShell write. */
function powerShellSources(write, start, end) {
  const found = new Set();
  for (let index = start; index < end; index += 1) {
    const use = write.useAt.get(index);
    if (use !== undefined) found.add(write.uses[use]?.sourceEnv);
    const expression = write.expressionAt.get(index);
    if (expression !== undefined) found.add(`expression ${expression}`);
  }
  return [...found].filter((source) => source !== undefined);
}

/**
 * Read the strings collected from PowerShell the way the runner reads the env
 * file. Values whose exact text is not known were already left out there.
 */
function powerShellEnvEntries(writes) {
  const entries = [];
  let block = null;
  const store = (name, start, from, extra = {}) => {
    entries.push({ name, start, from, unknown: false, oneLine: from.length === 0, ...extra });
  };
  for (const write of writes) {
    let cursor = 0;
    for (const line of write.text.split('\n')) {
      const start = cursor;
      const end = start + line.length;
      cursor = end + 1;
      const at = write.at(start);
      if (block !== null) {
        if (line === block.delimiter && !powerShellTainted(write, start, end)) {
          store(block.name, block.start, block.from, { kind: 'block', delimiterFixed: true, valueStart: block.valueStart, sure: block.sure });
          block = null;
        } else {
          if (powerShellTainted(write, start, end)) block.valueStart ??= powerShellValueStart(write, start, end);
          block.from.push(...powerShellSources(write, start, end));
        }
        continue;
      }
      const simple = /^([A-Za-z_]\w*)=(.*)$/.exec(line);
      if (simple !== null) {
        const keyEnd = start + simple[1].length;
        if (powerShellTainted(write, start, keyEnd)) continue;
        store(simple[1], at, powerShellSources(write, keyEnd + 1, end), { kind: 'simple', valueStart: powerShellValueStart(write, keyEnd + 1, end), sure: write.sure !== false });
        continue;
      }
      const open = /^([A-Za-z_]\w*)<<(\S+)$/.exec(line);
      if (open !== null && !powerShellTainted(write, start, end)) {
        block = { name: open[1], delimiter: open[2], start: at, from: [], valueStart: undefined, sure: write.sure !== false };
      }
    }
  }
  return entries.map((entry) => ({ ...entry, from: [...new Set(entry.from)] }));
}

/** True when this write can use line breaks to add variables of its own. */
function isEnvInjectionWrite(write, values) {
  if (write.from.some((source) => source.startsWith('expression '))) return false;
  if (!values.some((value) => value.multiline) || write.oneLine === true) return false;
  return write.kind !== 'block' || write.delimiterFixed === true;
}

/** A fixed value written over a variable from an earlier step. */
function cleanEnvValue(unknown, sure) {
  return { value: '', untrusted: false, multiline: false, outsider: false, inputs: [], unknown, paths: [], writeSure: sure };
}

/**
 * Follow untrusted text through the outputs and env writes of a workflow or composite action.
 *
 * @param {object} model From readWorkflow.
 * @param {{isClean: (value: object, scope: object) => boolean, shellOf: (step: object) => object, report: (code: string, message: string) => void}} options
 * @returns {{scopes: Map<object, object>, envInjections: object[]}} Step scopes and multiline env writes.
 */
export function followOutputs(model, { file, isClean, shellOf, report }) {
  const scopes = new Map();
  const envInjections = [];
  const empty = { scopes, envInjections };
  if (!model.steps.some(({ run }) => run !== null && RUNNER_FILE_RE.test(run.text))) return empty;
  const needed = new Map();
  let left = MAX_FOLLOWED_CHARACTERS;
  const followsEnv = model.steps.some(({ run }) => run !== null && ENV_RE.test(run.text));
  const togetherLimit = followsEnv
    ? 'the scripts that write step outputs or env values are too long together; the values of later steps were not followed'
    : 'the scripts that write step outputs are too long together; the outputs of later steps were not followed';
  const branchLimit = followsEnv
    ? 'a script that writes step outputs or env values has too many functions or branches in each other; some of its values were not followed'
    : 'a script that writes step outputs has too many functions or branches in each other; some of its outputs were not followed';

  /** What is known about one untrusted value, with the way it took so far. */
  const sourceOf = (value, text, place, message, kind) => ({
    ...joinSources([value]),
    multiline: value.multiline,
    root: value.origin?.root ?? shorten(text),
    way: value.origin?.way,
    related: withPlace(value.origin?.related ?? [], place === null ? null : { file, ...place, message, kind }),
    paths: value.paths ?? [],
  });

  function outputRecord(step, name, write, values) {
    const place = sourcePositionAt(step.run.source, write.start);
    const record = {
      ...joinSources([...values, { outsider: false, unknown: write.unknown }]),
      untrusted: true,
      multiline: values.some((value) => value.multiline) && write.oneLine !== true,
      label: `steps.${step.id}.outputs.${name}`,
      root: values[0].root,
      way: values[0].way ?? `line ${place.line} writes to GITHUB_OUTPUT`,
      related: withPlace(values[0].related, { file, ...place, message: `step output "${name}" written to GITHUB_OUTPUT`, kind: 'actions/output-write' }),
      paths: values.flatMap(({ paths }) => paths ?? []),
    };
    return { ...record, origin: record };
  }

  function envRecord(step, name, write, values) {
    const place = sourcePositionAt(step.run.source, write.start);
    const record = {
      ...joinSources([...values, { outsider: false, unknown: write.unknown }]),
      untrusted: true,
      multiline: values.some((value) => value.multiline) && write.oneLine !== true,
      label: `env.${name}`,
      root: values[0].root,
      way: values[0].way ?? `line ${place.line} writes to GITHUB_ENV`,
      related: withPlace(values[0].related, { file, ...place, message: `environment variable "${name}" written to GITHUB_ENV`, kind: 'actions/env-write' }),
      paths: values.flatMap(({ paths }) => paths ?? []),
      envWrite: true,
      envName: name,
      writeLine: place.line,
      writeColumn: place.column,
    };
    return { ...record, origin: record };
  }

  function writesOf(step, scope, trackClean = false) {
    const none = { outputs: new Map(), env: new Map(), injections: [] };
    if (step.run === null || step.duplicateRun || step.duplicateEnv) return none;
    const { reader } = shellScope(step);
    const wantsOutput = step.id !== null && OUTPUT_RE.test(step.run.text);
    const wantsEnv = ENV_RE.test(step.run.text);
    if ((!wantsOutput && !wantsEnv) || (reader !== 'posix' && reader !== 'powershell')) return none;

    const sources = new Map();
    const initial = [];
    const declared = new Set(step.env.map((entry) => entry.name.toLowerCase()));
    const addSource = (name, source) => {
      if (isRunnerResetVariable(name)) return;
      if (!sources.has(name)) sources.set(name, source);
      initial.push({ name, sourceEnv: name, oneLine: source.multiline !== true });
    };
    for (const entry of step.env) {
      const value = scope.get(entry.name.toLowerCase());
      if (value?.untrusted !== true || isClean(value, scope)) continue;
      const expression = entry.expressions.find(({ text }) => describeExpression(text, scope).prints);
      addSource(entry.name, sourceOf(value, expression?.text ?? entry.name, { line: entry.line, column: entry.column }, 'step env assignment evidence', 'actions/env-assignment'));
    }
    for (const [name, value] of scope.writtenEnv ?? []) {
      if (declared.has(name) || value.untrusted !== true || isClean(value, scope)) continue;
      for (const spelling of value.spellings ?? [name]) addSource(spelling, sourceOf(value, spelling, null, null, null));
    }

    const { text } = step.run;
    const marks = new Map();
    let masked = '';
    let cursor = 0;
    const plain = (until) => text.slice(cursor, until).replace(MARKS_RE, (others) => '?'.repeat(others.length));
    for (const [index, expression] of findExpressions(text).entries()) {
      if (FIRST_MARK + index > LAST_MARK) break;
      const value = describeExpression(expression.text, scope);
      const mark = String.fromCharCode(FIRST_MARK + index);
      const source = value.prints && !isClean(value, scope) ? `expression ${index}` : undefined;
      if (source !== undefined) {
        const place = value.origin === undefined ? sourcePositionAt(step.run.source, expression.start) : null;
        sources.set(source, sourceOf(value, expression.text, place, 'untrusted expression input evidence', 'actions/untrusted-input'));
      }
      marks.set(mark, { source, text: expression.text.trim(), oneLine: value.multiline !== true });
      masked += plain(expression.start) + mark.repeat(expression.end - expression.start);
      cursor = expression.end;
    }
    masked += plain(undefined);
    if (sources.size === 0 && !(trackClean && wantsEnv)) return none;
    left -= text.length;
    if (left < 0) {
      report('workflow-output-work-limit', togetherLimit);
      return none;
    }

    let outputWrites = [];
    let envWrites = [];
    let envWriteCandidates = [];
    if (reader === 'posix') {
      const readerFile = new OutputReader(marks);
      const { diagnostics } = analyzeShellTaint(masked, initial, { ...shellOf(step), outputs: readerFile });
      for (const { code, message } of diagnostics) report(code, message);
      if (readerFile.isCut) report('workflow-output-work-limit', branchLimit);
      outputWrites = readerFile.outputs();
      const result = readerFile.envWrites();
      envWrites = result.writes;
      envWriteCandidates = result.writeCandidates;
    } else {
      const collected = collectPowerShellEnvWrites(text, initial);
      for (const { code, message } of collected.diagnostics) report(code, message);
      envWrites = powerShellEnvEntries(collected.writes);
      envWriteCandidates = envWrites;
    }

    const outputs = new Map();
    if (wantsOutput) {
      for (const write of outputWrites) {
        const values = write.from.map((source) => sources.get(source));
        if (values.some((value) => value === undefined)) continue;
        outputs.set(write.name.toLowerCase(), outputRecord(step, write.name, write, values));
      }
    }

    const env = new Map();
    const injections = [];
    if (wantsEnv) {
      for (const write of envWrites) {
        if (write.from.length === 0) {
          const key = write.name.toLowerCase();
          if (!isRunnerResetVariable(key) && write.sure === true) env.set(key, cleanEnvValue(write.unknown, true));
          continue;
        }
        const values = write.from.map((source) => sources.get(source));
        if (values.some((value) => value === undefined)) continue;
        const key = write.name.toLowerCase();
        if (isRunnerResetVariable(key)) continue;
        env.set(key, envRecord(step, write.name, write, values));
      }
      for (const write of envWriteCandidates) {
        const values = write.from.map((source) => sources.get(source));
        if (!values.some((value) => value === undefined) && isEnvInjectionWrite(write, values)) injections.push({ write, values });
      }
    }
    return { outputs, env, injections };
  }

  const flows = inOrder(model.flows);
  if (flows.length < model.flows.length) report('workflow-circular-needs', 'jobs that need each other in a circle cannot run on GitHub; the outputs of steps were not followed there');
  for (const flow of flows) {
    const steps = new Map();
    const needs = new Map(flow.needs.filter((name) => needed.has(name)).map((name) => [name, needed.get(name)]));
    const written = new Map();
    const withKnownOutputs = (parent) => {
      if (steps.size === 0 && needs.size === 0) return parent;
      const { size } = steps;
      return withOutputs(parent, (path, isWhole) => (path[0] === 'steps' ? lookup(steps, size, path, isWhole) : lookup(needs, 1, path, isWhole)));
    };
    const withKnownEnv = (parent) => {
      if (written.size === 0) return parent;
      const scope = withEnvValues(parent, written);
      scope.writtenEnv = new Map([...written.keys()].map((name) => [name, scope.values.get(name)]));
      return scope;
    };
    for (const step of flow.steps) {
      const base = step.env.length === 0 ? step.scope : step.scope.parent;
      const outputParent = withKnownOutputs(base);
      const parent = withKnownEnv(outputParent);
      let scope = step.env.length === 0 ? parent : nestScope(parent, step.env);
      if (parent !== base) {
        scopes.set(step, scope);
      } else scope = step.scope;
      const found = writesOf(step, scope, written.size > 0);
      if (found.outputs.size > 0 && !steps.has(step.id)) steps.set(step.id, { outputs: found.outputs, place: steps.size });
      for (const [name, value] of found.env) {
        if (value.untrusted === true || (value.writeSure === true && step.conditional !== true)) written.set(name, value);
      }
      for (const injection of found.injections) {
        const offset = injection.write.valueStart ?? injection.write.start;
        envInjections.push({ ...injection, step, scope, offset, place: sourcePositionAt(step.run.source, offset) });
      }
    }
    const scope = withKnownOutputs(flow.scope);
    const outputs = new Map();
    for (const { name, value, line, column, expressions } of flow.outputs) {
      for (const { text } of value.includes('${{') ? expressions : []) {
        const described = describeExpression(text, scope);
        if (!described.prints || isClean(described, scope)) continue;
        const record = {
          ...sourceOf(described, text, { line, column }, `job output "${flow.name}.${name}" forwarding evidence`, 'actions/job-output'),
          untrusted: true,
          label: `needs.${flow.name}.outputs.${name}`,
        };
        record.way ??= `line ${line} makes an output of the job`;
        outputs.set(name.toLowerCase(), { ...record, origin: record });
        break;
      }
    }
    if (outputs.size > 0) needed.set(flow.name.toLowerCase(), { outputs, place: 0 });
  }
  return { scopes, envInjections };
}
