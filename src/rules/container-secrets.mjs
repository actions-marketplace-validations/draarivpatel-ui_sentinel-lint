/**
 * Adapter: secrets that stay in a container image.
 *
 * Every layer and every build argument of an image can be read back, so a file
 * that a later instruction deletes is still there. The rule follows build
 * stages: the layers of the final stage and of the stages it starts from are
 * published, other stages only through COPY --from.
 */

import { defineRule } from '../rule-api.mjs';
import {
  collectDockerInstructionResult,
  copyFromValue,
  extractDockerBuilderFlags,
  isDockerfile,
  parseFromInstruction,
} from './containers.mjs';
import {
  findTokenMatches,
  isPlaceholderSecret,
  isSecretishName,
  looksLikePathOrEndpoint,
  reportFindingLimit,
  safeEvidenceLabel,
} from './helpers.mjs';

const MAX_FINDINGS_PER_FILE = 100;
const MAX_SHELL_DEPTH = 5;
// Bounds the work on stages that copy from each other and on long paths. Real
// files stay far below it.
const MAX_WORK = 2_000_000;
// Linux accepts no longer path, so a longer one is not followed.
const MAX_PATH_LENGTH = 4096;
// More file writes or removals in one RUN are generated input, not a build a
// person wrote. The scan is marked incomplete when they are not followed.
const MAX_EVENTS_PER_RUN = 1000;
// Secrets tracked for one value. Only the first is named in a message.
const MAX_SOURCES = 100;

/**
 * A map that shares the finished state of a base stage until this stage first
 * changes it. Long chains of empty FROM stages no longer copy the same state.
 */
class CopyOnWriteMap {
  constructor(base, onCopy) {
    this.map = base === null ? new Map() : base.map;
    this.shared = base !== null;
    this.onCopy = onCopy;
  }

  own() {
    if (this.shared) {
      this.map = new Map(this.map);
      this.shared = false;
      this.onCopy(this.map.size);
    }
    return this.map;
  }

  get size() {
    return this.map.size;
  }

  get(key) {
    return this.map.get(key);
  }

  set(key, value) {
    this.own().set(key, value);
  }

  delete(key) {
    return this.own().delete(key);
  }

  keys() {
    return this.map.keys();
  }

  values() {
    return this.map.values();
  }

  entries() {
    return this.map.entries();
  }

  [Symbol.iterator]() {
    return this.map[Symbol.iterator]();
  }
}

// AUTH on its own names a secret only at the end, unlike AUTH_DOMAIN or AUTHOR.
const NOT_A_SECRET_RE = /auth(?!(?:orization)?$)|tokeniz(?:er|ation)|max_?tokens|access_?key_?id/gi;
const DESCRIBES_A_SECRET_RE =
  /(?:^|_)public(?:_|$)|_(?:file|path|dir|url|uri|endpoint|host|port|name|id|user|username|type|mode|method|provider|enabled|disabled|required|ttl|expiry|expires|expiration|lifetime|length|size|algorithm|issuer|audience|scope|realm|version|region|header|min|max)$/i;

function namesSecret(name) {
  return !DESCRIBES_A_SECRET_RE.test(name) && isSecretishName(name.replace(NOT_A_SECRET_RE, ''));
}

/** True for a path, a URL or a flag. */
function isPlainSetting(value) {
  return looksLikePathOrEndpoint(value) || /^(?:true|false|yes|no|on|off|0|1)$/i.test(value.trim());
}

/** False for values that cannot be a credential, such as a flag or a path. */
function mayBeSecretValue(name, value) {
  if (isPlaceholderSecret(value) || isPlainSetting(value)) return false;
  return !/^\d+$/.test(value.trim()) || /pass|secret/i.test(name);
}

// Longest first. Redirections name the file in the next word.
const OPERATOR_RE = /&>>|<<<|<<-|&>|>>|>\||>&|<<|<&|<>|\|\||&&|\|&|[<>;&|()\n]/y;
const VARIABLE_RE = /[A-Za-z_][A-Za-z0-9_]*/y;

function matchAt(regex, text, index) {
  regex.lastIndex = index;
  return regex.exec(text)?.[0] ?? null;
}

/** Offset of the bracket that closes the one before start, or the text end. */
function closingBracket(text, start, open, close) {
  let depth = 1;
  for (let index = start; index < text.length; index += 1) {
    if (text[index] === '\\') index += 1;
    else if (text[index] === open) depth += 1;
    else if (text[index] === close) {
      depth -= 1;
      if (depth === 0) return index;
    }
  }
  return text.length;
}

/**
 * Split text into words and, for shell text, operators. A word keeps its text
 * without quotes, the variables it expands and its command substitutions.
 */
function tokenize(text, shell) {
  const tokens = [];
  let word = null;
  let inDouble = false;
  const current = () => (word ??= { text: '', refs: [], subs: [], quoted: false });
  const flush = () => {
    if (word !== null) tokens.push(word);
    word = null;
  };

  let index = 0;
  while (index < text.length) {
    const char = text[index];
    if (char === '\\') {
      current().text += text[index + 1] ?? '';
      index += 2;
    } else if (char === '"') {
      inDouble = !inDouble;
      current().quoted = true;
      index += 1;
    } else if (char === "'" && !inDouble) {
      const end = text.indexOf("'", index + 1);
      const stop = end === -1 ? text.length : end;
      current().text += text.slice(index + 1, stop);
      word.quoted = true;
      index = stop + 1;
    } else if (char === '$' && shell && text[index + 1] === '(') {
      const stop = closingBracket(text, index + 2, '(', ')');
      current().subs.push(text.slice(index + 2, stop));
      word.text += text.slice(index, stop + 1);
      index = stop + 1;
    } else if (char === '`' && shell) {
      const end = text.indexOf('`', index + 1);
      const stop = end === -1 ? text.length : end;
      current().subs.push(text.slice(index + 1, stop));
      word.text += text.slice(index, stop + 1);
      index = stop + 1;
    } else if (char === '$' && text[index + 1] === '{') {
      const stop = closingBracket(text, index + 2, '{', '}');
      const body = text.slice(index + 2, stop);
      const name = matchAt(VARIABLE_RE, body, 0);
      // ${NAME:+word} expands to the word and not to the variable.
      if (name !== null && !/^:?\+/.test(body.slice(name.length))) current().refs.push(name);
      for (const match of body.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]*)/g)) current().refs.push(match[1]);
      current().text += text.slice(index, stop + 1);
      index = stop + 1;
    } else if (char === '$') {
      const name = matchAt(VARIABLE_RE, text, index + 1);
      if (name !== null) current().refs.push(name);
      current().text += name === null ? '$' : `$${name}`;
      index += 1 + (name?.length ?? 0);
    } else if (inDouble) {
      current().text += char;
      index += 1;
    } else if (shell && char === '#' && word === null) {
      const end = text.indexOf('\n', index);
      index = end === -1 ? text.length : end;
    } else {
      const operator = shell ? matchAt(OPERATOR_RE, text, index) : null;
      if (operator !== null) {
        // The digit in 2> is a file descriptor and not an argument.
        const descriptor = /^[<>]/.test(operator) && word !== null && !word.quoted && /^\d+$/.test(word.text);
        const fd = descriptor ? word.text : null;
        if (descriptor) word = null;
        flush();
        tokens.push({ operator, fd });
        index += operator.length;
      } else if (/\s/.test(char)) {
        flush();
        index += 1;
      } else {
        current().text += char;
        index += 1;
      }
    }
  }
  flush();
  return tokens;
}

/**
 * Absolute form of a path, or null when it is too long or starts from a
 * directory that is not known. A part that is not known keeps its $NAME, and so
 * does a secret, because the path is printed in messages.
 */
function resolvePath(cwd, raw, variables, spend) {
  if (raw.length > MAX_PATH_LENGTH) {
    spend(raw.length);
    return null;
  }
  let length = 0;
  const text = raw
    .replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)([^A-Za-z0-9_${}][^${}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (whole, braced, modifier, plain) => {
      const name = braced ?? plain;
      const known = variables.get(name);
      if (known?.sources.size > 0 || namesSecret(name)) return `$${name}`;
      if (modifier !== undefined) return whole;
      const value = known?.value ?? (name === 'HOME' ? '/root' : `$${name}`);
      length += value.length;
      return length > MAX_PATH_LENGTH ? '' : value;
    })
    .replace(/^~(?=\/|$)/, '/root');
  const absolute = /^[/$]/.test(text);
  if (length > MAX_PATH_LENGTH || (cwd === null && !absolute)) return null;
  // Normalizing no longer concatenates one segment at a time, but the length
  // still counts against the work limit before the path is kept.
  if (!spend(Math.max(1, text.length + (absolute || cwd === null ? 0 : cwd.length)))) return null;
  const parts = [];
  if (!absolute && cwd !== null && cwd !== '/') {
    for (const segment of cwd.split('/')) if (segment !== '') parts.push(segment);
  }
  for (const segment of text.split('/')) {
    if (segment === '..') parts.pop();
    else if (segment !== '' && segment !== '.') parts.push(segment);
  }
  const path = `/${parts.join('/')}`;
  return path.length > MAX_PATH_LENGTH ? null : path;
}

/** Match one path segment against * and ?, without backtracking blowup. */
function segmentMatches(pattern, text) {
  let at = 0;
  let star = -1;
  let resume = 0;
  let index = 0;
  while (index < text.length) {
    if (pattern[at] === '*') {
      star = at;
      at += 1;
      resume = index;
    } else if (at < pattern.length && (pattern[at] === '?' || pattern[at] === text[index])) {
      at += 1;
      index += 1;
    } else if (star !== -1) {
      at = star + 1;
      resume += 1;
      index = resume;
    } else {
      return false;
    }
  }
  while (pattern[at] === '*') at += 1;
  return at === pattern.length;
}

/**
 * The part of path below the file or directory that pattern names: '' for the
 * path itself, null when the pattern does not cover it.
 */
function pathBelow(pattern, path, hiddenNeedsDot) {
  const wanted = pattern.split('/').filter(Boolean);
  const actual = path.split('/').filter(Boolean);
  if (wanted.length > actual.length) return null;
  for (let index = 0; index < wanted.length; index += 1) {
    if (hiddenNeedsDot && actual[index].startsWith('.') && /^[*?]/.test(wanted[index])) return null;
    if (!segmentMatches(wanted[index], actual[index])) return null;
  }
  return actual.slice(wanted.length).join('/');
}

const LEADING_WORDS = new Set(['if', 'then', 'elif', 'else', 'while', 'until', 'do', '!', 'time', 'sudo', 'exec', 'command', 'env']);
const SHELLS = new Set(['sh', 'bash', 'dash', 'ash', 'zsh', 'ksh']);
// Commands that print their arguments, and commands that print their input.
const PRINTERS = new Set(['echo', 'printf', 'sed', 'jq', 'awk']);
const FILTERS = new Set(['cat', 'tee', 'base64', 'tr', 'grep', 'head', 'tail', 'envsubst', ...PRINTERS]);
const NO_SOURCES = new Set();

function union(sets) {
  const filled = sets.filter((set) => set.size > 0);
  if (filled.length < 2) return filled[0] ?? NO_SOURCES;
  const all = new Set();
  for (const set of filled) {
    for (const source of set) {
      if (all.size >= MAX_SOURCES) return all;
      all.add(source);
    }
  }
  return all;
}

/**
 * Read the shell text of one RUN and list, in order, the files a secret is
 * written to and the paths that are removed.
 */
function shellEvents(text, workdir, variables, shadowed, spend) {
  const events = [];
  const atExit = [];
  const locals = new Map([...shadowed].map((name) => [name, NO_SOURCES]));
  let eventCount = 0;
  let capped = false;
  const hasEventRoom = () => {
    if (eventCount < MAX_EVENTS_PER_RUN) return true;
    capped = true;
    return false;
  };
  const addEvent = (sink, event) => {
    if (!hasEventRoom()) return;
    eventCount += 1;
    sink.push(event);
  };

  const evaluate = (script, startDirectory, depth, sink) => {
    if (depth > MAX_SHELL_DEPTH) return NO_SOURCES;
    let cwd = startDirectory;
    let piped = NO_SOURCES;
    let afterOr = false;
    let printed = [];
    const groups = [];
    let command = { words: [], outputs: [], input: NO_SOURCES, group: null };

    const secretsIn = (word) =>
      union([
        ...word.refs.map((name) => locals.get(name) ?? variables.get(name)?.sources ?? NO_SOURCES),
        ...word.subs.map((sub) => evaluate(sub, cwd, depth + 1, [])),
      ]);
    const write = (path, sources) => {
      if (sources.size === 0 || !hasEventRoom()) return;
      const resolved = resolvePath(cwd, path, variables, spend);
      if (resolved !== null) addEvent(sink, { type: 'write', path: resolved, sources });
    };

    const finish = (operator) => {
      const { words, outputs, group } = command;
      const input = union([piped, command.input]);
      let output = group ?? NO_SOURCES;
      while (words.length > 0) {
        const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(words[0].text);
        if (assignment !== null) locals.set(assignment[1], secretsIn(words[0]));
        else if (!LEADING_WORDS.has(words[0].text)) break;
        words.shift();
      }
      const name = words.length === 0 ? '' : words[0].text.split('/').pop();
      const args = words.slice(1);
      const operands = args.filter((word) => !word.text.startsWith('-'));

      if (name === 'export') {
        for (const word of operands) {
          const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(word.text);
          if (assignment !== null) locals.set(assignment[1], secretsIn(word));
        }
      } else if (name === 'cd') {
        if (operands.length > 0) cwd = resolvePath(cwd, operands[0].text, variables, spend);
      } else if (name === 'rm' || name === 'unlink' || name === 'shred') {
        // After || the removal only happens when the build step failed.
        if (!afterOr) {
          for (const word of operands) {
            if (!hasEventRoom()) break;
            const path = resolvePath(cwd, word.text, variables, spend);
            if (path !== null) addEvent(sink, { type: 'remove', path });
          }
        }
      } else if (name === 'trap') {
        if (args.length > 0) evaluate(args[0].text, cwd, depth + 1, atExit);
      } else if (SHELLS.has(name)) {
        const flag = args.findIndex((word) => /^-[a-z]*c$/.test(word.text));
        if (flag !== -1 && args[flag + 1] !== undefined) output = evaluate(args[flag + 1].text, cwd, depth + 1, sink);
      } else if (name === 'sed' && args.some((word) => /^(?:-[a-zA-Z]*i|--in-place)/.test(word.text))) {
        const sources = union(args.map(secretsIn));
        const hasScriptFlag = args.some((word) => /^(?:-[a-zA-Z]*e|--expression)/.test(word.text));
        for (const word of hasScriptFlag ? operands : operands.slice(1)) write(word.text, sources);
      } else if (FILTERS.has(name)) {
        output = PRINTERS.has(name) ? union([input, ...args.map(secretsIn)]) : input;
        if (name === 'tee') for (const word of operands) write(word.text, input);
      }

      for (const path of outputs) write(path, output);
      piped = operator === '|' || operator === '|&' ? output : NO_SOURCES;
      if (piped === NO_SOURCES && outputs.length === 0) printed.push(output);
      if (words.length > 0 || group !== null || operator === '||') afterOr = operator === '||';
      command = { words: [], outputs: [], input: NO_SOURCES, group: null };
    };

    const closeGroup = () => {
      finish(';');
      const opened = groups.pop();
      if (opened === undefined) return;
      const inside = union(printed);
      printed = opened.printed;
      piped = NO_SOURCES;
      if (opened.subshell) cwd = opened.cwd;
      command.group = inside;
    };

    const tokens = tokenize(script, true);
    for (let index = 0; index < tokens.length; index += 1) {
      if (capped || !spend(1)) return NO_SOURCES;
      const token = tokens[index];
      if (token.operator === undefined) {
        const first = command.words.length === 0 && !token.quoted;
        if (first && token.text === '{') groups.push({ printed, cwd, subshell: false }), (printed = []);
        else if (first && token.text === '}') closeGroup();
        else command.words.push(token);
      } else if (/^(?:[<>]|&>)/.test(token.operator)) {
        const target = tokens[index + 1];
        if (target === undefined || target.operator !== undefined) continue;
        index += 1;
        if (token.operator === '<<<') command.input = secretsIn(target);
        if (token.operator.startsWith('<') || (token.fd !== null && token.fd !== '1')) continue;
        if (token.operator === '>&' && /^(?:\d+|-)$/.test(target.text)) continue;
        command.outputs.push(target.text);
      } else if (token.operator === '(') {
        groups.push({ printed, cwd, subshell: true });
        printed = [];
      } else if (token.operator === ')') {
        closeGroup();
      } else {
        finish(token.operator);
      }
    }
    finish(';');
    return union(printed);
  };

  evaluate(text, workdir, 0, events);
  return { events: [...events, ...atExit], capped };
}

function jsonArguments(text) {
  if (!text.startsWith('[')) return null;
  try {
    const value = JSON.parse(text);
    return Array.isArray(value) && value.every((entry) => typeof entry === 'string') ? value : null;
  } catch {
    return null;
  }
}

/** The shell text a RUN executes. An exec form without a shell expands nothing. */
function runScript(rest) {
  const argv = jsonArguments(rest);
  if (argv === null) return rest;
  const flag = argv.findIndex((entry) => /^-[a-z]*c$/.test(entry));
  return SHELLS.has((argv[0] ?? '').split('/').pop()) && flag !== -1 ? argv[flag + 1] ?? '' : '';
}

/** Mount targets, which are not part of the layer, and variables set by a secret mount. */
function readMounts(flags) {
  const targets = ['/dev', '/proc', '/sys', '/run/secrets'];
  const variables = [];
  for (const flag of flags) {
    if (!flag.startsWith('--mount=')) continue;
    for (const option of flag.slice('--mount='.length).split(',')) {
      const [, key, value] = /^([^=]*)=(.*)$/.exec(option) ?? [];
      if (['target', 'dst', 'destination'].includes(key)) targets.push(value);
      if (key === 'env') variables.push(value);
    }
  }
  return { targets, variables };
}

/** NAME=value pairs of ENV and ARG. ENV also has the old form "ENV NAME value". */
function readPairs(instruction) {
  const words = tokenize(instruction.text, false);
  if (instruction.instruction === 'ENV' && words.length > 0 && !words[0].text.includes('=')) {
    const [name, ...rest] = words;
    return [{ name: name.text, value: rest.map((word) => word.text).join(' '), refs: rest.flatMap((word) => word.refs) }];
  }
  return words.map((word) => {
    const equal = word.text.indexOf('=');
    return equal === -1
      ? { name: word.text, value: null, refs: [] }
      : { name: word.text.slice(0, equal), value: word.text.slice(equal + 1), refs: word.refs };
  });
}

/** Text of a FROM image with its build arguments, or '' when it is too long. */
function expandGlobals(text, globals) {
  if (text.length > MAX_PATH_LENGTH) return '';
  let length = 0;
  const expanded = text.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_whole, braced, fallback, plain) => {
    const value = globals.get(braced ?? plain) || (fallback ?? '');
    length += value.length;
    return length > MAX_PATH_LENGTH ? '' : value;
  });
  return length > MAX_PATH_LENGTH ? '' : expanded;
}

/** Split the file into stages and link each one to the earlier stage it starts from. */
function readStages(instructions) {
  const stages = [];
  const named = new Map();
  const globals = new Map();
  for (const instruction of instructions) {
    if (instruction.instruction === 'FROM') {
      const { image, alias } = parseFromInstruction(instruction.text);
      const base = image === null ? undefined : named.get(expandGlobals(image, globals).toLowerCase());
      const stage = { index: stages.length, base: base ?? null, published: false, instructions: [] };
      stages.push(stage);
      if (alias !== null) named.set(alias, stage);
    } else if (stages.length > 0) {
      stages[stages.length - 1].instructions.push(instruction);
    } else if (instruction.instruction === 'ARG') {
      for (const { name, value } of readPairs(instruction)) globals.set(name, value);
    }
  }
  for (let stage = stages[stages.length - 1]; stage; stage = stage.base) stage.published = true;
  return { stages, named, globals };
}

/** An argument without a usable default gets its value from the build command. */
function argumentIsSecret(name, value) {
  if (value === null || (isPlaceholderSecret(value) && !isPlainSetting(value))) return namesSecret(name);
  return (namesSecret(name) && mayBeSecretValue(name, value)) || findTokenMatches(value).length > 0;
}

const REMEDY = 'Use RUN --mount=type=secret instead.';

function findLayerSecrets(ctx) {
  const { instructions, escapeToken } = collectDockerInstructionResult(ctx.text);
  const { stages, named, globals } = readStages(instructions);
  const findings = [];
  const publishedArguments = new Set();
  let work = 0;
  // Every stage can declare the same global argument again, so each is read once.
  const globalSecrets = new Map();
  const globalIsSecret = (name, value) => {
    if (!globalSecrets.has(name)) globalSecrets.set(name, argumentIsSecret(name, value));
    return globalSecrets.get(name);
  };
  let workLimited = false;
  let eventLimited = false;
  const spend = (amount) => {
    if (workLimited) return false;
    work += amount;
    if (work <= MAX_WORK) return true;
    workLimited = true;
    return false;
  };
  const copyState = (size) => {
    spend(size);
  };
  // Long paths and patterns take longer to compare, so they cost more.
  const below = (pattern, path, hiddenNeedsDot) =>
    spend(1 + (((pattern.length + 16) * path.length) >> 8)) ? pathBelow(pattern, path, hiddenNeedsDot) : null;

  for (const stage of stages) {
    if (workLimited || eventLimited) break;
    const base = stage.base;
    // Each variable has its value when known and the secrets it can contain.
    stage.variables = new CopyOnWriteMap(base?.variables ?? null, copyState);
    // Files that hold a secret at this point of the stage, by path.
    stage.files = new CopyOnWriteMap(base?.files ?? null, copyState);
    stage.workdir = base?.workdir ?? '/';
    const { variables, files } = stage;

    // Every secret of the finding is reported, also those past the limit of a union.
    const report = (instruction, message, found, related) => {
      for (const sources of new Set(found)) for (const source of sources) source.reported = true;
      findings.push({
        line: instruction.line,
        column: instruction.column,
        message,
        ...(related === undefined ? {} : { related }),
      });
    };
    const label = (sources) => safeEvidenceLabel([...sources][0].name);
    const secretsOf = (refs) => union(refs.map((name) => variables.get(name)?.sources ?? NO_SOURCES));

    const visit = {
      ARG(instruction) {
        for (const { name, value: ownValue, refs } of readPairs(instruction)) {
          const known = variables.get(name);
          // ENV wins over ARG, and a repeated ARG is the same argument.
          if (known !== undefined && (known.env || known.sources.size > 0)) continue;
          const value = ownValue ?? globals.get(name) ?? null;
          let sources = secretsOf(refs);
          if (sources.size === 0 && (ownValue === null ? globalIsSecret(name, value) : argumentIsSecret(name, value))) {
            const source = { name, instruction, reported: false };
            sources = new Set([source]);
            if (stage.published) publishedArguments.add(source);
          }
          variables.set(name, { value: refs.length > 0 ? null : value, sources, env: false });
        }
      },
      ENV(instruction) {
        const pairs = readPairs(instruction);
        // All values of one ENV are expanded before any of them is set.
        const resolved = pairs.map(({ name, value, refs }) => {
          const inherited = secretsOf(refs);
          const fromArgument = refs.some((ref) => variables.get(ref)?.env === false);
          const literal = refs.length === 0 && mayBeSecretValue(name, value ?? '');
          const secret = (namesSecret(name) && (literal || fromArgument)) || findTokenMatches(value ?? '').length > 0;
          const sources = inherited.size > 0 ? inherited : secret ? new Set([{ name, instruction, reported: false }]) : NO_SOURCES;
          return { name, value: refs.length > 0 ? null : value, sources, copied: inherited.size > 0 };
        });
        for (const { name, value, sources } of resolved) variables.set(name, { value, sources, env: true });
        const found = resolved.find((entry) => entry.sources.size > 0);
        if (found === undefined || !stage.published) return;
        const origin = found.copied && label(found.sources) !== safeEvidenceLabel(found.name) ? ` from "${label(found.sources)}"` : '';
        report(
          instruction,
          `ENV stores the secret "${safeEvidenceLabel(found.name)}"${origin} in the image, where anyone who can pull it can read it. ${REMEDY}`,
          resolved.map((entry) => entry.sources),
        );
      },
      WORKDIR(instruction) {
        const [word] = tokenize(instruction.text, false);
        if (word !== undefined) stage.workdir = resolvePath(stage.workdir, word.text, variables, spend);
      },
      RUN(instruction) {
        const { flags, rest } = extractDockerBuilderFlags(instruction.text, escapeToken);
        const mounts = readMounts(flags);
        const targets = mounts.targets.map((target) => resolvePath(stage.workdir, target, variables, spend)).filter((target) => target !== null);
        const left = new Map();
        const shell = shellEvents(runScript(rest), stage.workdir, variables, mounts.variables, spend);
        eventLimited ||= shell.capped;
        for (const event of shell.events) {
          if (event.type === 'write') {
            const mounted = spend(targets.length) && targets.some((target) => below(target, event.path) !== null);
            if (!mounted) left.set(event.path, event.sources);
            continue;
          }
          for (const known of [left, files]) {
            if (!spend(known.size)) break;
            for (const path of [...known.keys()]) if (below(event.path, path, true) !== null) known.delete(path);
          }
        }
        if (left.size === 0) return;
        for (const [path, sources] of left) files.set(path, { sources, instruction, reported: stage.published });
        if (!stage.published) return;
        const [path, sources] = [...left][0];
        report(
          instruction,
          `RUN writes the secret "${label(sources)}" to ${safeEvidenceLabel(path)} and leaves it in this image layer, even if a later instruction deletes it. ${REMEDY}`,
          left.values(),
        );
      },
      COPY(instruction) {
        const from = copyFromValue(instruction.text, escapeToken).value;
        if (from === null) return;
        const source = /^\d+$/.test(from) ? stages[Number(from)] : named.get(from.toLowerCase());
        if (source === undefined || source.index >= stage.index || source.files.size === 0) return;
        const { flags, rest } = extractDockerBuilderFlags(instruction.text, escapeToken);
        const words = jsonArguments(rest) ?? tokenize(rest, false).map((word) => word.text);
        const target = words.pop();
        if (target === undefined) return;
        const excluded = flags.filter((flag) => flag.startsWith('--exclude=')).map((flag) => flag.split('=')[1].split('/').pop()).filter(Boolean);
        if (!spend(words.length * source.files.size * (excluded.length + 1))) return;
        const directory = resolvePath(stage.workdir, target, variables, spend);
        if (directory === null) return;
        const intoDirectory = words.length > 1 || /(?:^|\/)\.{0,2}$/.test(target) || directory === stage.workdir;

        let found = null;
        for (const word of words) {
          const pattern = resolvePath('/', word, variables, spend);
          if (pattern === null) continue;
          for (const [path, file] of source.files) {
            const remainder = below(pattern, path);
            if (remainder === null) continue;
            const name = path.slice(path.lastIndexOf('/') + 1);
            if (excluded.some((entry) => below(`/${entry}`, `/${name}`) !== null)) continue;
            const inside = remainder !== '' ? `/${remainder}` : intoDirectory ? `/${name}` : '';
            const copied = `${directory === '/' ? '' : directory}${inside}` || '/';
            if (copied.length > MAX_PATH_LENGTH) continue;
            files.set(copied, {
              ...file,
              reported: file.reported || stage.published,
            });
            if (!file.reported) found ??= { path, file };
          }
        }
        if (found === null || !stage.published) return;
        const { path, file } = found;
        report(
          instruction,
          `COPY --from brings ${safeEvidenceLabel(path)} into the image, and a build stage wrote the secret "${label(file.sources)}" to it. Delete the file in the build stage first or copy only what the image needs.`,
          [file.sources],
          [
            {
              file: ctx.path,
              line: file.instruction.line,
              column: file.instruction.column,
              message: 'The secret is written to the file here.',
            },
          ],
        );
      },
    };

    for (const instruction of stage.instructions) {
      if (workLimited || eventLimited) break;
      if (Object.hasOwn(visit, instruction.instruction)) visit[instruction.instruction](instruction);
    }
  }

  for (const { name, instruction, reported } of publishedArguments) {
    if (reported) continue;
    findings.push({
      line: instruction.line,
      column: instruction.column,
      message: `Build argument "${safeEvidenceLabel(name)}" looks like a secret, and docker history shows the values of build arguments. ${REMEDY}`,
    });
  }
  if (eventLimited) {
    ctx.diagnostic?.('container-secret-work-limit', `${ctx.path}: too many file writes or removals in one RUN; later container instructions were not analyzed`);
  }
  if (workLimited) {
    ctx.diagnostic?.('container-secret-work-limit', `${ctx.path}: container secret scan work limit reached; later Dockerfile instructions were not analyzed`);
  }
  const ordered = findings.sort((left, right) => left.line - right.line);
  if (ordered.length > MAX_FINDINGS_PER_FILE) reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
  return ordered.slice(0, MAX_FINDINGS_PER_FILE);
}

const secretInLayer = defineRule({
  id: 'container/secret-in-layer',
  title: 'Secret stays in a container image layer',
  category: 'container',
  severity: 'error',
  cwe: 'CWE-538',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: 'docs/rules.md#containersecret-in-layer',
  rationale:
    'Each instruction adds a layer, and a file deleted by a later instruction is still in the earlier one. ENV values and build arguments are kept in the image metadata. Anyone who can pull the image can read all of them.',
  fix: 'Pass the secret with RUN --mount=type=secret, which is never stored in a layer. If a file is needed, write and delete it in the same RUN of a build stage. Rotate a secret that was already published in an image.',
  match: isDockerfile,
  check: findLayerSecrets,
});

export const containerSecretRules = Object.freeze([secretInLayer]);
