/**
 * Scripts for the comparison of the taint reader with a real bash.
 *
 * Every script copies an attacker's title, does something else and then uses
 * the copy. A shell runs it in an empty folder with a harmless title that
 * creates a file, adds an argument or names a file. Where the shell shows that
 * the title was more than data, the reader has to report that part of the
 * script: the use, or what stands before it.
 *
 * bash is the judge. bash 3.2 on macOS looks for the end of `$( )` inside a
 * here-document, so it does not judge scripts with both. They and all others
 * that bash cannot read go to dash when it has everything they use, or to zsh.
 *
 * Left out, because the reader does not follow them: the arguments of a
 * function, `for x in`, `${!name}`, files, `$T` in a quoted here-document that
 * eval runs later, bare names in arithmetic when a program printed the value,
 * and output that goes straight into a word, as in `tar $(echo "$T")`.
 */

import { spawn, spawnSync } from 'node:child_process';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';

const BATCH = 40;

// What the title can be. `$(...)` runs in eval, a subscript runs in arithmetic,
// and a blank or a slash shows in arguments and file names.
const TITLES = ['$(: > "$MARK")', 'a[$(: > "$MARK")]', '1 ARGUMENT', 'MARK'];

/**
 * Commands that print SOURCE, which is a word with the title in it. `$_` gets
 * the title in one piece. Of a split title it would hold the last word alone,
 * which looks like a split where the script then uses it in quotes.
 */
const SOURCES = [
  'echo SOURCE', 'printf %s SOURCE', "printf '%s\\n' SOURCE", 'echo a SOURCE', 'command echo SOURCE', '{ echo SOURCE; }', '(echo SOURCE)',
  'if true; then echo SOURCE; fi', 'for i in SOURCE; do echo "$i"; done', 'case a in a) echo SOURCE;; esac', 'case a in (a) echo SOURCE;; esac',
  'y=SOURCE; echo "$y"', 'cat <<< SOURCE', '! echo SOURCE', 'time echo SOURCE', 'echo $(echo SOURCE)', 'echo "$(echo SOURCE)"', 'echo `echo SOURCE`',
  'y=SOURCE; true "$y"; echo "$_"', 'echo a # it\'s (\necho SOURCE', "printf '%s' '#)'; echo SOURCE", 'echo ""#SOURCE', "echo $'\\''; echo SOURCE",
  'f() { echo SOURCE; }; f', 'basename SOURCE', 'echo SOURCE & wait', 'while true; do echo SOURCE; break; done', 'tar SOURCE', 'gh SOURCE',
];
const WORDS = [
  '"$T"', '$T', '"${T}"', '"${T:+$T}"', '"${T:+x #$T}"', '${T:+"$T"}', '${T:+$T}', '"${T:-x}"', '"${NONE:-$T}"', '${NONE:-"$T"}', '"${T:-a # b}"', '"${T/#zz/#}"',
  '"${T:+${T:+$T}}"', '"${T:+$(echo \'#\' "$T")}"', '"$(printf %s "$T")"', '"`printf %s "$T"`"', '""$T', '"${T//zz/}"', '"${T%zz}"', '"${T:0:99}"', "$'a'\"$T\"", '\\\n"$T"', '"${T:="a"}"', '"${NONE:-"$T"}"', '"a$T"', '"$W$T"', '"$T$W"', "'#'\"$T\"",
];
/** What stands behind a pipe that the text goes into. */
const FILTERS = [
  'cat', '{ cat; }', '{ echo "## Notes"; cat; }', '{ echo -n; cat; }', '(true; cat)', '( :; cat )', 'if true; then cat; fi', 'while true; do cat; break; done',
  'until false; do cat; break; done', 'case a in a) cat;; esac', 'head -n1', 'sed s/zz/y/', 'tr -d q', 'tee /dev/null', 'grep .', 'sort', 'cat | cat', '{ true; { :; cat; }; }',
  '{ gh api x --jq .id; cat; }', 'cat - ; echo z', 'cat && true', 'true | cat', 'wc -c', 'grep -c .', 'cut -c1-99', 'f', 'xargs', "while read -r l; do echo \"$l\"; done",
];
const BEFORE = ['', '', '', 'true; ', ':; ', 'echo a; ', 'gh api x --jq .id; ', '[ -n "$T" ] && ', 'false || ', 'n=$(echo "$T" | wc -c); ', '# it\'s a note\n', 'test a = a; '];
const AFTER = ['', '', '', '; true', '; echo b', ' && :', '; gh api x --jq .id', ' || true', ' 2>&1', ' 2>/dev/null', '\n# (note', '; [ -n "$T" ]'];
/** Assignments in which COPY is a word with the title. */
const ASSIGNMENTS = [
  'x=COPY', 'x=COPY', 'x=COPY', 'export x=COPY', 'readonly x=COPY', 'x=a; x=COPY', 'x=COPY; [ -n "$NONE" ] && x=a', 'x=COPY; if false; then x=a; fi',
  'x=COPY; ( x=a )', 'x=COPY; x=$(gh api x --jq .id)$x', 'x=COPY; { x=a; } | cat', 'y=COPY; x=$y', 'y=COPY; x="${y:-a}"', 'y=COPY; x="${NONE:-$y}"',
  'x=COPY; false && x=$(gh api "x/$T" --jq .id)', 'if true; then x=COPY; fi', 'x=COPY; g() { x=a; }', 'x=COPY; true || x=a', 'declare x=COPY', 'x=a; x+=COPY', 'export y=COPY x=COPY', 'x=COPY y=1', 'if x=COPY; then :; fi', 'x=COPY && true', '[ -z "$NONE" ] && x=COPY', 'x=$NONE; x=COPY', 'x=COPY; unset -f x', "x=COPY; echo '#' > /dev/null",
  'printf -v x %s COPY', 'printf -v x "a %s" COPY', ': "${x:=COPY}"', ': ${x:=COPY}', 'set -- COPY; x=$1', 'set -- a COPY; x="$2"', 'set -- a COPY; shift; x="$1"', 'set -e -- COPY; x="$*"', 'x=COPY; set -- "$x"; x="${1}"',
];
const USES = [
  'eval "$x"', 'eval "echo $x"', 'for i in $x; do tar "$i"; done', 'y=($x); tar "${y[@]}"', 'exec 3> "$x"', '[[ -n $x && $x -eq 1 ]]', 'eval "echo \\"$x\\""', 'bash -c "$x"', 'bash -c "echo \\"$x\\""', 'bash -c "echo \'a\' $x"', '[[ $x -eq 1 ]]', '[[ "$x" -eq 1 ]]', '[[ 1 -lt $x ]]',
  '[[ a && ( $x -gt 1 ) ]]', 'tar $x', 'gh pr view a$x', 'tar ${x:+$x}', 'tar ${x:+--title $x}', 'tar ${NONE:-$x}', 'echo > "$x"', 'echo a >> $x', ': > "${x:+$x}"',
  '$x', '"$x"', 'if [[ $x -gt 0 ]]; then :; fi', 'bash <<EOF\necho $x\nEOF', 'eval "${x:+echo # $x}"', 'eval "echo \\"${x:+PR #1: $x}\\""', '[[ ${x:+ #$x} -eq 1 ]]',
  'eval "$(echo "$x")"', 'eval "$(echo "$x" | cat)"', 'echo "$x" | bash', 'printf %s "$x" | bash -s a', '{ echo a; echo "$x"; } | bash', '(echo "$x") | cat | bash', 'if true; then echo "$x"; fi | bash', 'echo "$x" 2>&1 | bash', 'echo "$x" |\n  bash -',
  'bash <(echo "$x")', 'bash -e < <(echo "$x")', 'bash -c "$(echo "$x")"', 'trap "$x" EXIT', 'y="$x" bash -c \'eval "$y"\'', 'bash -c \'eval "$1"\' _ "$x"', 'bash -c \'tar $1\' _ "$x"', 'set -- "$x"; eval "$1"', 'set -- "$x"; tar $1', '(( $x ))', 'echo $(( $x + 1 ))', 'if (( 1 < $x )); then :; fi',
  // Plain data. bash shows nothing here for most titles, so these keep the comparison honest.
  'echo "$x"', '[[ $x == a ]]', '[ -n "$x" ]', 'tar "$x"', 'echo "$x" | bash -c cat', 'bash -c \'tar "$1"\' _ "$x"', 'set -- "$x"; tar "$1"', 'echo "$x" | wc -c | bash',
];

/** Commands with a here-document. BODY is its text, and END its last line. */
const HERE_DOCUMENTS = [
  'cat <<END\nBODY\nEND\n', 'cat <<END\nBODY\nEND\n', 'cat <<-END\n\tBODY\n\tEND\n', 'cat <<END | sed s/zz/y/\nBODY\nEND\n', 'cat <<END | { cat; }\nBODY\nEND\n', '{ cat <<END\nBODY\nEND\n}',
  'cat <<A; cat <<END\nIt is\nA\nBODY\nEND\n', 'cat <<END; echo b\nBODY\nEND\n', 'echo a; cat <<END\nBODY\nEND\n', 'echo "$(cat <<END\nBODY\nEND\n)"', 'if true; then cat <<END; fi\nBODY\nEND\n', 'cat <<END # note\nBODY\nEND\n', 'sed s/zz/y/ <<END\nBODY\nEND\n',
];
const DELIMITERS = [["'EOF'", 'EOF'], ['"EOF"', 'EOF'], ['\\EOF', 'EOF'], ["'E F'", 'E F']];
// Text that an unquoted here-document prints as it is, and text for a quoted one.
const NOTES = ['a', "It's done", 'a )', 'a "b', "$' a", "# it's", 'case a in', '- [ ] a (b'];
const QUOTED_NOTES = [...NOTES, 'see $( x', '${a', 'a $((', 'use \\'];
const TITLE_LINES = ['$T', '$T', 'a $T', '${T}', '${T:-x}', '"$T"', '$(echo "$T")', '`echo "$T"`', '${NONE:-$T}'];
/** Statements between the copy and the use. NOTE is a here-document with a note. */
const MIDDLE = [
  'echo a', ':', 'n=1; echo "$n"', "echo 'a b'", '# it is a note', 'b="$(NOTE)"', 'b="$(NOTE)"', 'b=$(NOTE)', 'gh pr create --body "$(NOTE)"', 'echo "v=$(NOTE)"', 'b="Title: $(NOTE)"', 'b="${NONE:-$(NOTE)}"',
  'b="$(echo "$(NOTE)")"', 'if true; then b="$(NOTE)"; fi', 'NOTE', 'b="`cat <<\\EOF\nIt\'s\nEOF\n`"', 'b=`cat <<\\EOF\na )\nEOF\n`', 'g() { NOTE\n}', '{ NOTE\n} | cat', '(NOTE)',
  // Digit tests that guard nothing, one that does, and stores that x does not see.
  '[[ $x =~ ^[0-9]+$ ]]', '[[ $x =~ ^[0-9]+$ ]] || true', 'false && [[ $x =~ ^[0-9]+$ ]]', 'if [[ ! $x =~ ^[0-9]+$ ]]; then :; fi', '( [[ $x =~ ^[0-9]+$ ]] || exit 1 )', '[[ $x =~ ^[0-9]+$ ]] || exit 1', '( printf -v x a )', ': "${x:=a}"', 'set -- a b; shift',
];

function randomFrom(seed) {
  let state = seed >>> 0;
  return (list) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return list[(state >>> 8) % list.length];
  };
}

function hereDocument(pick, titled) {
  const [delimiter, end] = titled || pick([true, false, false]) ? ['EOF', 'EOF'] : pick(DELIMITERS);
  const notes = delimiter === end ? NOTES : QUOTED_NOTES;
  const body = [pick(notes), ...(titled ? [pick(TITLE_LINES)] : []), pick(notes)].slice(pick([0, 1])).join('\n');
  return pick(HERE_DOCUMENTS).replace(/(<<-?)END/, (_, operator) => operator + delimiter).replace(/END/, end).replace('BODY', () => body);
}

function copyWord(pick) {
  const kind = pick(['word', 'word', 'here-document', 'command', 'command', 'command']);
  if (kind === 'word') return pick(WORDS);
  let command = pick(SOURCES).replaceAll('SOURCE', () => pick(WORDS));
  for (let pipes = pick([0, 0, 1, 1, 2]); pipes > 0; pipes -= 1) command = `${command} | ${pick(FILTERS)}`;
  const inner = kind === 'command' ? `${pick(BEFORE)}${command}${pick(AFTER)}` : hereDocument(pick, true);
  const close = /\n#[^\n]*$/.test(inner) ? '\n' : '';
  const word = `$(${inner}${close})`;
  return pick([word, `"${word}"`, `"a ${word}"`, `"\${NONE:-${word}}"`, `"\${T:+${word}}"`]);
}

/** Different scripts, each as the part up to the use and the use. */
export function generate(count, seed) {
  const pick = randomFrom(seed);
  const scripts = new Map();
  while (scripts.size < count) {
    const copy = `${pick(ASSIGNMENTS).replace('COPY', () => copyWord(pick))}\n${pick(MIDDLE).replace('NOTE', () => hereDocument(pick, false))}\n`;
    const use = pick(USES);
    scripts.set(copy + use, { copy, use, script: copy + use });
  }
  return [...scripts.values()];
}

// The stubs print their arguments. ARGUMENT stands alone only when the title was
// split. A title given as one whole argument is data. They are functions for
// speed, and files for the shells that a script starts.
const STUBS = {
  tar: 'for a in "$@"; do if [ "$a" = ARGUMENT ]; then : > "$MARK"; fi; done; printf "%s\\n" "$*"',
  gh: 'if [ "$1" = api ]; then echo 7; else tar "$@"; fi',
  f: 'cat',
  MARK: ': > "$MARK"',
};
// The first run has a title without any meaning. What it prints as an error says
// whether this shell can read the script. The copy and the use each have their
// own folder and their own file for a mark. A run prints nothing itself: what
// `trap "$x" EXIT` prints at its end would stand among the answers.
const PRELUDE = `
${Object.entries(STUBS).map(([name, code]) => `${name}() { ${code}; }`).join('\n')}
part() {
  export MARK="$1.mark"
  cd "$1" || exit
  eval "$2" > /dev/null 2>> "$top/$name.error" < /dev/null
  if [ -e MARK ] || [ -e "1 MARK" ]; then : > "$MARK"; fi
}
run() (
  export T="$4" W=5
  top=$PWD name=$1
  part "$top/$1.copy" "$2"
  part "$top/$1.use" "$3"
) > /dev/null 2>&1
`;
const UNREADABLE = 'syntax error near|syntax error: unexpected|unexpected EOF|unexpected end of file|Syntax error|Unterminated|Bad substitution|bad substitution|parse error|unmatched';
// What dash does not have. It would run some of this as something else.
const BASH_ONLY = /\[\[|<<<|<\(|(?<!\$)\(\(|printf -v|\$'|\+=|=\(|\bdeclare\b|\btime\b|\$\{\w+[/:](?![-+=?])/;
export const OLD_BASH = spawnSync('bash', ['-c', '[ "${BASH_VERSINFO[0]}" -lt 4 ]']).status === 0;
const JUDGES = [
  { name: 'bash', command: ['bash', '--noprofile', '--norc'], probe: '[ -n "$BASH_VERSION" ]', reads: (script) => !OLD_BASH || !/[$]\([^]*<<(?!<)/.test(script) },
  { name: 'dash', command: ['dash'], probe: ':', reads: (script) => !BASH_ONLY.test(script) },
  { name: 'zsh', command: ['zsh', '--emulate', 'sh', '-f'], probe: '[ -n "$ZSH_VERSION" ]', reads: () => true },
];
export const judges = process.platform === 'win32' ? [] : JUDGES.filter(({ command: [file, ...args], probe }) => spawnSync(file, [...args, '-c', probe]).status === 0);

const quoted = (text) => `'${text.replaceAll("'", "'\\''")}'`;

async function judgeBatch({ command: [file, ...args] }, batch) {
  const folder = await mkdtemp(path.join(tmpdir(), 'sentinel-shell-'));
  try {
    const bin = path.join(folder, 'bin');
    await mkdir(bin);
    for (const [name, code] of Object.entries(STUBS)) {
      await writeFile(path.join(bin, name), `#!/bin/sh\n${code}\n`);
      await chmod(path.join(bin, name), 0o755);
    }
    const runs = batch.flatMap((_, index) => ['', ...TITLES.keys()].map((at) => `${index}_${at}`));
    const lines = [
      `mkdir ${runs.map((run) => `${run}.copy ${run}.use`).join(' ')}`,
      ...batch.flatMap(({ copy, use }, index) => ['x', ...TITLES].map((title, at) => `run ${runs[index * (TITLES.length + 1) + at]} ${quoted(copy)} ${quoted(use)} ${quoted(title)}`)),
      `grep -lE ${quoted(UNREADABLE)} *_.error | sed 's/_.*/ unread/'`,
      'for m in *_[0-9].*.mark; do [ ! -e "$m" ] || echo "${m%%_*} ${m#*_}"; done',
    ];
    const input = path.join(folder, 'input');
    await writeFile(input, `${PRELUDE}${lines.join('\n')}\n`);
    return await new Promise((resolve, reject) => {
      const child = spawn(file, [...args, input], { cwd: folder, env: { PATH: `${bin}:/usr/bin:/bin`, LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'ignore'] });
      let output = '';
      child.stdout.setEncoding('utf8').on('data', (text) => { output += text; });
      child.on('error', reject);
      child.on('close', () => resolve(output.trim().split('\n').filter(Boolean).map((line) => line.split(' '))));
    });
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

/**
 * What the shells show: for each script the parts, `copy` or `use`, in which
 * the title was more than data, each with that title. `unread` has the scripts
 * that no shell here could read.
 */
export async function judge(scripts) {
  const shown = new Map();
  const judged = {};
  let unread = scripts;
  for (const shell of judges) {
    const batches = [];
    const mine = unread.filter(({ script }) => shell.reads(script));
    for (let start = 0; start < mine.length; start += BATCH) batches.push(mine.slice(start, start + BATCH));
    const left = new Set(unread);
    const work = async () => {
      for (let batch = batches.shift(); batch !== undefined; batch = batches.shift()) {
        const lines = await judgeBatch(shell, batch);
        const failed = new Set(lines.filter(([, what]) => what === 'unread').map(([index]) => index));
        for (const [index, script] of batch.entries()) if (!failed.has(String(index))) left.delete(script);
        for (const [index, what] of lines) {
          if (failed.has(index)) continue;
          const [title, part] = what.split('.');
          const { script } = batch[index];
          if (!shown.has(script)) shown.set(script, {});
          shown.get(script)[part] ??= TITLES[title];
        }
      }
    };
    await Promise.all([work(), work()]);
    judged[shell.name] = unread.length - left.size;
    unread = [...left];
  }
  return { shown, unread, judged };
}
