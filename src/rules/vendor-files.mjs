/**
 * Does a file run what lies in a vendor folder?
 *
 * Every line with `find` and the word vendor counts, and so does a wildcard
 * such as `python3 vendor/*.py`. Only what is known to leave the folder alone
 * is taken out first: a `find` that skips it, `grep -v vendor` behind `find`,
 * and commands such as `rm -rf vendor` or `go mod vendor`. A spelling that is
 * not known here stays.
 */

// Text for people. Everything else can be a script.
export const DOCUMENT_RE = /\.(?:md|mdx|markdown|txt|rst|adoc|html?|css|svg)$/i;
const RUNS_FILES_RE = /\b(?:python[\d.]{0,8}|node|deno|bun|tsx|ruby|perl|php|(?:ba|z|k)?sh|source|exec|run:?|in|xargs|parallel)\s|(?:^|[;&|])[ \t]*(?:\.\/)?(?:[\w.-]+\/)?$/;
const FIND_RE = /\bfind[ \t]/g;

// Where a command can start, with the folder it goes to, and the folder of a step.
const FOLDER_COMMAND_RE = /(?:^|[;&|({`"']|\b(?:then|do|else|run:|RUN))[ \t@-]*(?:(?:if|while|!|sudo|time|nice|exec|command|xargs)[ \t]+)*(cd|pushd|ls)[ \t]+([^;&|)`\n]*)|\bworking-directory:[ \t]*([^\n#]*)/gm;
const WORD_RE = /(?:"[^"\n]*"|'[^'\n]*'|[^\s"'])+/g;
const isVendorFolder = (word) => /(?:^|\/)vendor(?:\/|$)/.test(word);

const UNKNOWN = '\0';
const QUIET_OUTPUT_RE = /[12]?>>?[ \t]*(?:\/dev\/null|&[12])(?=[\s;|&)]|$)/y;

/**
 * The words of one shell command from `start` on, and the place behind it.
 * A variable in quotes is the character 0 in its word. `words` is null when a part can
 * become more than one word, or when a quote stays open.
 */
function readWords(line, start) {
  const words = [];
  let word = null;
  let at = start;
  const add = (text, isOpen = false) => {
    word ??= { text: '', start: at, isPlain: true };
    word.text += text;
    if (isOpen) word.isPlain = false;
  };
  const close = () => {
    if (word !== null) words.push({ ...word, end: at });
    word = null;
  };
  while (at < line.length) {
    const char = line[at];
    QUIET_OUTPUT_RE.lastIndex = at;
    const quiet = word === null ? QUIET_OUTPUT_RE.exec(line) : null;
    if (quiet !== null) at += quiet[0].length;
    else if (/[$`<>]/.test(char)) return { words: null, end: at + 1 };
    else if (char === '\\') {
      if (at + 1 >= line.length) return { words: null, end: line.length };
      add(line[at + 1]);
      at += 2;
    } else if (char === '"' || char === "'") {
      const last = line.indexOf(char, at + 1);
      if (last === -1) return { words: null, end: line.length };
      const text = line.slice(at + 1, last);
      if (char === '"' && (/`|\$\(/.test(text) || text.endsWith('\\'))) return { words: null, end: last + 1 };
      add(char === '"' && /[$\\]/.test(text) ? UNKNOWN : text);
      at = last + 1;
    } else if (/[;&|()]/.test(char)) break;
    else if (/\s/.test(char)) {
      close();
      at += 1;
    } else {
      // Outside quotes these are for the shell.
      add(char, /[*?[{~]/.test(char));
      at += 1;
    }
  }
  close();
  return { words, end: at };
}

const OR_RE = /^-or?$/;
const NAME_TEST_RE = /^-i?name$/;
const PATH_TEST_RE = /^-(?:i?path|i?wholename)$/;
// `-quit` and `-prune` are none: with only them `find` still prints what fits.
const ACTION_RE = /^-(?:exec|execdir|ok|okdir|f?print0?)$/;
// With these a test does not see every file, its place in the line does not count, or the output is not a list of paths.
const UNCLEAR_RE = /^(?:,|-mindepth|-files0-from|-[HLP]|-follow|-f?printf|-f?ls)$/;

/**
 * Which vendor folders a path pattern covers, or null: `all` or only the one at
 * the top, and `entry` when it also fits the name of the folder itself.
 */
function coveredByPath({ text, isPlain }, isDot) {
  const [, front, back] = (isPlain && /^(\*{1,2}|\.)\/vendor(\/?\*{1,2})?$/.exec(text)) || [];
  if (front === undefined || (front === '.' && !isDot)) return null;
  return { all: front !== '.', entry: !back?.startsWith('/') };
}

/** The better one of two. */
const wider = (left, right) => (left === null || (right !== null && (right.all && right.entry) > (left.all && left.entry)) ? right : left);

/**
 * Tests such as `-name vendor` or `( -path ./a -o -path ./vendor )`, where each
 * one alone is enough. `at` is the word behind them.
 */
function readTests(words, from, isDot) {
  let at = from;
  let covers = null;
  let open = 0;
  let count = 0;
  // Two names in a row must both fit.
  let hasName = false;
  // `-path './vendor/*' -type d` leaves the files that lie in the folder.
  let isOnlyFolders = false;
  for (; at < words.length; at += 1) {
    const { text } = words[at];
    if (text === '(' && !hasName) open += 1;
    else if (text === ')' && open > 0) open -= 1;
    else if (open > 0 && OR_RE.test(text)) hasName = false;
    else if (text === '-type' && words[at + 1]?.text === 'd') {
      at += 1;
      isOnlyFolders = true;
    } else if ((NAME_TEST_RE.test(text) || PATH_TEST_RE.test(text)) && !hasName && at + 1 < words.length) {
      at += 1;
      count += 1;
      hasName = true;
      const found = PATH_TEST_RE.test(text) ? coveredByPath(words[at], isDot) : words[at].text === 'vendor' ? { all: true, entry: true } : null;
      covers = wider(covers, found);
    } else break;
  }
  if (isOnlyFolders && covers?.entry === false) covers = null;
  return open === 0 && count > 0 ? { at, covers } : null;
}

const startWords = (words) => {
  const first = words.findIndex(({ text }) => /^[-(!]/.test(text));
  return first === -1 ? words : words.slice(0, first);
};
const areFixed = (starts) => starts.every(({ text, isPlain }) => isPlain && /^[\w./-]+$/.test(text));
const areDots = (starts) => starts.every(({ text }) => text === '.' || text === './');

/** True when the tests from `from` on, in front of every action, only let files with an ending or no folder pass. */
function takesNoFolder(words, from) {
  let isSafe = false;
  let depth = 0;
  const isFile = (index) => (words[index].text === '-type' && words[index + 1]?.text === 'f') || (NAME_TEST_RE.test(words[index].text) && /\.\w+$/.test(words[index + 1]?.text));
  for (let index = from; index < words.length; index += 1) {
    const { text } = words[index];
    if (/^(?:!|-not)$/.test(text)) {
      // Behind it stands one test, or a group.
      if (words[index + 1]?.text !== '(') index += 2;
      else for (let open = 0; index + 1 < words.length; ) {
        index += 1;
        open += words[index].text === '(' ? 1 : words[index].text === ')' ? -1 : 0;
        if (open === 0) break;
      }
    } else if (text === '(') {
      // `( -name '*.a' -o -name '*.b' )`
      let next = index + 1;
      while (next < words.length && (OR_RE.test(words[next].text) || isFile(next))) next += OR_RE.test(words[next].text) ? 1 : 2;
      if (words[next]?.text === ')' && next > index + 1) {
        isSafe = true;
        index = next;
      } else depth += 1;
    } else if (text === ')') depth -= 1;
    else if (depth === 0 && OR_RE.test(text)) return false;
    else if (ACTION_RE.test(text)) return isSafe && !words.slice(index).some((word) => OR_RE.test(word.text));
    else if (depth === 0 && isFile(index)) isSafe = true;
  }
  return isSafe;
}

/** The parts of a `find` that keep it out of a vendor folder, and which folders they cover. */
function skippedByFind(words) {
  const starts = startWords(words);
  const skipped = [];
  if (!areFixed(starts) || words.some(({ text }) => UNCLEAR_RE.test(text))) return skipped;
  const isDot = areDots(starts);
  // Then the folder comes behind its files, and nothing is pruned.
  const prunes = !words.some(({ text }) => /^-(?:d|depth|delete)$/.test(text));
  let at = starts.length;
  if (words[at]?.text === '-maxdepth') at += 2;
  // `-name a -prune -o -name vendor -prune -o ... -print`. Without an action the skipped folder is printed.
  const lastAction = words.findLastIndex(({ text }) => ACTION_RE.test(text));
  while (prunes) {
    const tests = readTests(words, at, isDot);
    if (tests === null || words[tests.at]?.text !== '-prune' || !OR_RE.test(words[tests.at + 1]?.text) || lastAction < tests.at + 2) break;
    if (tests.covers !== null) skipped.push({ start: words[at].start, end: words[tests.at].end, covers: tests.covers });
    at = tests.at + 2;
  }
  // `-not -path './vendor/*'` in front of every action, when no other branch goes round it.
  const excluded = [];
  let front = at;
  let depth = 0;
  let hasActed = false;
  let isBranched = false;
  for (let index = at; index < words.length; index += 1) {
    const { text, start } = words[index];
    if (text === '(') depth += 1;
    else if (text === ')') depth -= 1;
    else if (depth === 0 && OR_RE.test(text)) isBranched = true;
    else if (ACTION_RE.test(text) || (text.includes(UNKNOWN) && !NAME_TEST_RE.test(words[index - 1]?.text) && !PATH_TEST_RE.test(words[index - 1]?.text))) hasActed = true;
    else if (depth === 0 && !hasActed && /^(?:!|-not)$/.test(text)) {
      const pattern = words[index + 2];
      if (PATH_TEST_RE.test(words[index + 1]?.text) && pattern?.text.endsWith('*')) {
        excluded.push({ start, end: pattern.end, covers: coveredByPath(pattern, isDot) });
      } else if (prunes && index === front && words[index + 1]?.text === '(') {
        // `-not ( -path ./vendor -prune )`. Behind another test it does not see the folder.
        const inner = readTests(words, index + 2, isDot);
        if (inner !== null && words[inner.at]?.text === '-prune' && words[inner.at + 1]?.text === ')') {
          excluded.push({ start, end: words[inner.at].end, covers: inner.covers });
          front = inner.at + 2;
        }
      }
    }
  }
  if (!isBranched) skipped.push(...excluded.filter(({ covers }) => covers !== null));
  const noFolder = takesNoFolder(words, at);
  return skipped.filter(({ covers }) => covers.entry || noFolder);
}

/** Which vendor folders `grep -v vendor` leaves out, or null for another grep. */
function skippedByGrep([program, ...words], isDot) {
  const isOption = ({ text }) => text.startsWith('-');
  const options = words.filter(isOption).map(({ text }) => text);
  const patterns = words.filter((word) => !isOption(word));
  if (patterns.length !== 1 || !patterns[0].isPlain) return null;
  if (!options.every((text) => /^(?:-[vEFPinz]+|--invert-match)$/.test(text)) || !options.some((text) => /^(?:-\w*v|--invert)/.test(text))) return null;
  const isExtended = program.text === 'egrep' || options.some((text) => /^-\w*[EP]/.test(text));
  const choices = patterns[0].text.split(isExtended ? '|' : '\\|');
  if (choices.some((text) => /^\/?vendor$/.test(text))) return { all: true, entry: true };
  if (choices.some((text) => /^\/?vendor\/$/.test(text))) return { all: true, entry: false };
  const top = isDot ? choices.find((text) => /^\^\\?\.\/vendor\/?$/.test(text)) : undefined;
  return top === undefined ? null : { all: false, entry: !top.endsWith('/') };
}

/** The `grep -v vendor` behind a `find` that only prints names. Programs that hand on whole lines may stand between them. */
function skippedBehind(line, found) {
  const starts = startWords(found.words);
  const spans = [];
  let { end } = found;
  if (!areFixed(starts) || found.words.some(({ text }) => /^-(?:exec|execdir|ok|okdir|f?printf|f?ls|fprint0?|files0-from)$/.test(text))) return { spans, end };
  while (line[end] === '|' && !/[|&]/.test(line[end + 1] ?? '')) {
    const { words, end: next } = readWords(line, end + 1);
    const program = words?.[0]?.text;
    if (!/^(?:sort|uniq|[ef]?grep)$/.test(program)) break;
    if (program.endsWith('grep')) spans.push({ start: words[0].start, end: next, covers: skippedByGrep(words, areDots(starts)) });
    else if (words.slice(1).some(({ text }) => !/^-[ufz]+$/.test(text))) break;
    end = next;
  }
  const noFolder = takesNoFolder(found.words, starts.length);
  return { spans: spans.filter(({ covers }) => covers !== null && (covers.entry || noFolder)), end };
}

/**
 * Take the harmless mentions of the folder out of a line. The length stays.
 * Nothing goes when one `find` of the line can reach the folder.
 */
function withoutHarmless(line, isTop) {
  const spans = [];
  FIND_RE.lastIndex = 0;
  for (let match = FIND_RE.exec(line); match !== null; match = FIND_RE.exec(line)) {
    const found = readWords(line, match.index + 5);
    if (found.words === null) return line;
    const behind = skippedBehind(line, found);
    const skipped = [...skippedByFind(found.words), ...behind.spans].filter(({ covers }) => covers.all || isTop);
    if (skipped.length === 0) return line;
    spans.push(...skipped);
    FIND_RE.lastIndex = Math.max(behind.end, match.index + 5);
  }
  // Another command of the line, when no program gets what it prints.
  const lastTaken = Math.max(line.lastIndexOf(')'), line.lastIndexOf('}'), line.lastIndexOf('done'));
  let from = 0;
  for (const { 0: { length }, index } of line.matchAll(/(?:&&|\|\||(?<!\\);)[ \t]*(?=(?:cat|echo|go|ls|rm)[ \t])/g)) {
    if (index < from) continue;
    const { words, end } = readWords(line, index + length);
    from = end;
    if (words === null) continue;
    const isSilent = words[0].text === 'rm' || (words[0].text === 'go' && /^(?:build|mod|vet)$/.test(words[1]?.text));
    const isPrinted = /^(?:cat|echo|ls)$/.test(words[0].text) && end > lastTaken && (line[end] !== '|' || line[end + 1] === '|');
    if (isSilent || isPrinted) spans.push({ start: words[0].start, end });
  }
  const pieces = [];
  let done = 0;
  for (const { start, end } of spans.sort((left, right) => left.start - right.start)) {
    if (start < done) continue;
    pieces.push(line.slice(done, start), line.slice(start, end).replaceAll('vendor', '      '));
    done = end;
  }
  return pieces.join('') + line.slice(done);
}

/**
 * True when a program or a loop takes files of a vendor folder, as in
 * `python3 vendor/*.py`, `find vendor` or `cd vendor`.
 * @param {{path: string, text: string}} file
 * @param {boolean} isTop Whether the files in question are in the vendor folder at the top.
 */
export function runsVendorFiles({ path, text }, isTop) {
  if (!text.includes('vendor')) return false;
  const isDocument = DOCUMENT_RE.test(path);
  // Continued lines are one, and every place stays the same.
  const joined = text.replace(/\\\r?\n/g, (end) => ' '.repeat(end.length));
  const lines = joined.split('\n').map((line) => (/\bfind[ \t]/.test(line) && line.includes('vendor') ? withoutHarmless(line, isTop) : line));
  const namesFolder = (line) => {
    const at = line.search(/\bfind\s/);
    return at !== -1 && /\bvendor\b/.test(line.slice(at));
  };
  if (!isDocument && lines.some(namesFolder)) return true;
  const cleaned = lines.join('\n');
  for (const { index } of cleaned.matchAll(/\bvendor\/[^\s"'`;|&]{0,200}[*?[{]/g)) {
    const before = text.slice(Math.max(0, index - 200), index);
    if (RUNS_FILES_RE.test(before.slice(before.lastIndexOf('\n') + 1))) return true;
  }
  if (isDocument) return false;
  for (const { 0: match, 1: command, 2: rest, 3: folder, index } of joined.matchAll(FOLDER_COMMAND_RE)) {
    const given = (rest ?? folder).replace(/[12]?>>?[ \t]*(?:\/dev\/null|&[12])/g, '');
    const words = [...given.split('>')[0].matchAll(WORD_RE)].map(([word]) => word.replace(/["'\\]/g, ''));
    if (command !== 'ls') {
      if (isVendorFolder(words.find((word) => !word.startsWith('-')) ?? '')) return true;
      continue;
    }
    // `ls` alone runs nothing. Its list can go to a program.
    const end = index + match.length;
    const isTaken = (joined[end] === '|' && joined[end + 1] !== '|') || /[(`]/.test(match) || given.includes('>');
    if (isTaken && words.some((word) => !word.startsWith('-') && isVendorFolder(word))) return true;
  }
  return false;
}
