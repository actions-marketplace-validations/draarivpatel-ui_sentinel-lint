import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeShellTaint } from '../src/rules/expression-taint.mjs';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/a.yml';

function workflow(script, { shell = null, container = null } = {}) {
  return [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    ...(container === null ? [] : [`    container: ${container}`]),
    '    steps:',
    '      - env:',
    '          T: ${{ github.event.pull_request.title }}',
    ...(shell === null ? [] : [`        shell: ${shell}`]),
    '        run: |',
    ...script.split('\n').map((line) => `          ${line}`),
    '',
  ].join('\n');
}

async function count(t, script, options) {
  const result = await scanTree(t, { [WORKFLOW]: workflow(script, options) });
  return byRule(result, 'actions/expression-dataflow').length;
}

async function reports(t, scripts, options) {
  for (const script of scripts) assert.equal(await count(t, script, options), 1, script);
}

async function accepts(t, scripts, options) {
  for (const script of scripts) assert.equal(await count(t, script, options), 0, script);
}

test('actions/expression-dataflow keeps the strongest of several uses in a copy', async (t) => {
  await reports(t, [
    'w=$(gh api "x/$T" --jq .id)\nx="$w$T"\n[[ $x -eq 1 ]]',
    'w=$(gh api "x/$T" --jq .id)\nx="$T$w"\ntar $x',
    'w=$(gh api "x/$T" --jq .id)\nx=$(echo "$w$T")\ntar $x',
    'w=$(gh api "x/$T" --jq .id)\nx=$(echo "$w" "$T")\ntar $x',
    'x="$(gh api "x/$T" --jq .id)"\nx="$x $T"\ntar $x',
  ]);
});

test('actions/expression-dataflow does not lower a copy by an assignment that may not run', async (t) => {
  await reports(t, [
    'x="$T"\nif [ -n "$TOKEN" ]; then x=$(gh api "x/$T" --jq .number); fi\n[[ $x -eq 1 ]]',
    'x="$T"\nfalse && x=$(gh api "x/$T" --jq .number)\ntar $x',
    'x="$T"\n( x=$(gh api "x/$T" --jq .number) )\ntar $x',
    'x="$T"\n{ x=$(gh api "x/$T" --jq .number); } | cat\ntar $x',
    'x="$T"\nf() { x=$(gh api "x/$T" --jq .number); }\ntar $x',
  ]);
  await accepts(t, ['x="$T"\nx=$(gh api "x/$T" --jq .number)\necho $x']);
});

test('actions/expression-dataflow treats the output of an unknown command as the text it got', async (t) => {
  await reports(t, [
    'basename "$T"',
    'command echo "$T"',
    'env printf %s "$T"',
    '{ echo "$T"; }',
    'if true; then echo "$T"; fi',
    'for i in "$T"; do echo "$i"; done',
    'y="$T"; echo "$y"',
    'time echo "$T"',
    '! echo "$T"',
    "jq -rn --arg t \"$T\" '$t'",
    'echo "$T" | jq -r .title',
    'echo "$T" | jq .id',
    'echo "$T" | jq length,.',
    'echo "$T" | jq "$T | length"',
    'echo "$T" | jq -f length',
    'echo "$T" | jq length 2>&1',
    "echo \"$T\" | jq '.title, (.a | length)'",
    "echo \"$T\" | jq '.a | length // .title'",
    "echo \"$T\" | jq '.a |= length'",
    'jq -n --arg "$T" x length',
    'jq length "$T"',
    "bash -c 'echo \"$1\"' _ \"$T\"",
    'cat "$T"',
    'echo "$T" | rev',
    'echo "$(basename "$T")"',
    'git rev-parse "$T"',
    'git rev-parse --verify --abbrev-ref "$T"',
    'git log -1 --format=%s "$T"',
    'date "$T"',
    'wc -l "$T"',
    'echo "$T" | grep -o c',
    'gh api "x/$T"',
    'gh api "x/$T" --jq .title',
    "gh api \"x/$T\" --jq '.id, .title'",
    "gh api \"x/$T\" --jq '{id: .title} | .id'",
    "gh api \"x/$T\" --jq '.id = .title | .id'",
    "gh api \"x/$T\" --jq '.title # | .id'",
    "gh api \"x/$T\" --jq '.body | fromjson | .id'",
    'gh api "x/$T" --include --jq .id',
    'gh api "x/$T" --jq .id 2>&1',
    'gh api "x/$T" --jq .id |& cat',
    'n=$(gh api "x/$T" --jq .number); gh pr view "$n" --json title --jq .title',
  ].map((command) => `x=$(${command})\ntar $x\n[[ $x -eq 1 ]]`));
  await reports(t, ['gh() { echo "$T"; }\nx=$(gh api "x/$T" --jq .id)\ntar $x']);
});

test('actions/expression-dataflow accepts copies of numbers, hashes and states that were looked up', async (t) => {
  await accepts(t, [
    'gh api "x/$T" --jq .status',
    'gh api "x/$T" -q .commit.sha',
    "gh api \"x/$T\" --jq '.[0].number // empty'",
    "gh api \"x/$T\" --jq '.[] | select(.name == \"a|b\") | .id' | head -n1",
    "gh pr list --head \"$T\" --json number --jq 'length'",
    'gh api "x/$T" --jq .id 2>/dev/null',
    'git rev-parse --verify "$T"',
    'git -C repo rev-list --count "$T"',
    'git merge-base "$T" HEAD',
    'echo "$T" | jq length',
    "gh api \"x/$T\" | jq -s --arg m \"$T\" '[.[][] | select(.user.type == \"Bot\" and (.body | startswith($m)))] | length'",
    "jq -rn --argjson t \"$T\" '$t | length'",
    'printf %s "$T" | sha256sum | cut -c1-8',
    'echo "$T" | wc -l',
    'echo "$T" | grep -c x',
    'date -d "$T" +%s',
    '[ "$T" = a ] && echo yes || echo no',
  ].map((command) => `x=$(${command})\necho $x\n[[ $x -gt 1 ]]`));
  await reports(t, ['eval "$x"', '$x', 'echo > "$x"'].map((use) => `x=$(gh api "x/$T" --jq .id)\n${use}`));
});

test('actions/expression-dataflow reads ${NAME:+word} as the word', async (t) => {
  await accepts(t, ['echo ${T:+--title "$T"}', 'echo ${T:+set}', 'echo ${T+set}']);
  await reports(t, ['echo ${T:+$T}', 'eval "${X:+\'$T\'}"', 'echo ${T:-x}', 'echo ${X:+$(echo $T)}', '${X:+$T} a']);
});

test('actions/expression-dataflow reads [[ as a command where the shell has no such syntax', async (t) => {
  const scripts = [
    '[[ "$A" == x || "$T" ]]',
    'if [[ "$KIND" == bug || "$T" ]]; then echo y; fi',
    '[[ a > "$T" ]]',
    '[[ -n x ; eval "$T"',
  ];
  for (const shell of ['sh', 'dash', '/bin/sh -e {0}']) await reports(t, scripts, { shell });
  await reports(t, scripts, { container: 'alpine:3' });
  await reports(t, ['sh -c \'[[ "$A" == x || "$T" ]]\'']);
  await accepts(t, scripts.slice(0, 2), { container: 'alpine:3', shell: 'bash' });
  for (const shell of ['bash', 'zsh', 'ksh', 'bash -euo pipefail {0}']) await accepts(t, scripts.slice(0, 2), { shell });
  await accepts(t, ['bash -c \'[[ "$A" == x || "$T" ]]\'']);
});

test('actions/expression-dataflow does not let a [[ that is no test hide the commands after it', async (t) => {
  await reports(t, [
    'A=1 [[ ; eval "$T"',
    'A=1 [[ a\neval "$T"\n[[ b ]]',
    'A=1 [[ a && eval "$T" && b ]]',
    '> log [[ a && eval "$T" ]]',
    'case x in\n[[) ;;\nesac\neval "$T"',
    'case x in\n[[) ;;\nesac\neval "$T"\n[[ a ]]',
    'case x in\n[[ | b) eval "$T" ;;\nesac\n[[ a ]]',
    'case x in\nb | [[) eval "$T" ;;\nesac\n[[ a ]]',
    'a=( [[ b )\neval "$T"\n[[ a ]]',
    '[[ a\neval "$T"',
    '[[ a\neval "$T"\n]]',
    '[[ a; eval "$T"; ]]',
    '[[ a & eval "$T" ]]',
    '[[ $T == "]]" ]]\neval "$T"',
    '[[ a ]] && eval "$T"',
    '"[[" a || "$T" ]]',
    'if [[ -n a ]] then eval "$T"; fi',
    'if [[ -n a ]] then tar $T; fi',
  ]);
});

test('actions/expression-dataflow reads a test over several lines as one test', async (t) => {
  await accepts(t, [
    'if [[ -n "$T" &&\n  "$T" == a* ||\n  ( "$T" != b\n  || ! "$T" == c ) ]]; then echo y; fi',
    'if [[ "$A" == a\n  || "$T" == b\n]]; then echo y; fi',
    'while ! [[ "$T" == a || "$T" == b ]]; do :; done',
    'if a; then [[ b && "$T" ]]; else [[ c && "$T" ]]; fi',
  ]);
});

test('actions/expression-dataflow follows the right side of a test through parentheses and bars', async (t) => {
  await reports(t, [
    '[[ secret =~ ^(x|$T)$ ]]',
    '[[ a =~ ($T) ]]',
    '[[ a =~ x|$T ]]',
    '[[ a =~ (x)(y)$T && b ]]',
    '[[ a == @(x|$T) ]]',
    '[[ a != !(x|y|$T) ]]',
    '[[ ( a == @(x|$T) ) || b ]]',
  ]);
  await accepts(t, [
    '[[ a =~ ^(x|y)$ && $T == b ]]',
    '[[ a == @(x|y) || -n $T ]]',
    '[[ a =~ ^("$T"|x)$ ]]',
    '[[ $T =~ ^(x|y)$ ]]',
  ]);
});

test('actions/expression-dataflow reports arithmetic and prompt expansion of attacker text', async (t) => {
  await reports(t, [
    '[[ $[ $T ] == 1 ]]',
    '[[ "$[ $T ]" == 1 ]]',
    '[[ $[$T] == 1 ]]',
    '[[ $[ 1 + $T ] == 1 ]]',
    '[[ ${T@P} == x ]]',
    '[[ -n ${T@P} ]]',
    '[[ "${T@P}" == x ]]',
    'echo "${T@P}"',
    'x="${T@P}"',
    'echo "${T[0]@P}"',
    '[[ -R $T ]]',
  ]);
  await accepts(t, ['[[ $[ 1 ] == 1 && $T == a ]]', '[[ "${T#@P}" == x ]]', 'echo "${T@Q}"', '[[ $T == *[0-9] ]]']);
});

test('actions/expression-dataflow keeps text that goes through a group, a loop or a case', async (t) => {
  const filters = [
    '{ echo "## Notes"; cat; }', '{ :; cat; }', '(true; cat)', 'if true; then cat; fi', 'while true; do cat; break; done', 'case a in a) cat;; esac',
    '{ gh api "x" --jq .id; cat; }',
  ];
  await reports(t, filters.flatMap((filter) => [
    `x=$(echo "$T" | ${filter})\neval "echo $x"`,
    `x=$(echo "$T" | ${filter})\n[[ $x -eq 1 ]]`,
    `x="$(echo "$T" | ${filter})"\ntar $x`,
  ]));
});

test('actions/expression-dataflow reads a # and quotes as the shell does', async (t) => {
  await reports(t, [
    'eval "echo \\"${T:+PR #1: $T}\\""',
    'msg="${T:+Fixes #$T}"\neval "echo \\"$msg\\""',
    "gh pr create ${T:+--body 'Closes #'$T}",
    'bash -c "echo \'${T:+PR #1: $T}\'"',
    'tar ${T:+x #$T}',
    'echo hi >> ${T:+out #$T}',
    '[[ ${T:+ #$T} -eq 1 ]]',
    'x="${T:+$(echo \'#\' "$T")}"\ntar $x',
    'x="${T:-it\'s}"\ntar $x',
    'x=$(echo ""#"$T")\ntar $x',
    'x=$(echo a # it\'s (\necho "$T")\ntar $x',
    "x=$(printf $'\\'' ; echo \"$T\")\ntar $x",
    'x=$(case a in a) echo "$T";; esac)\ntar $x',
    'x=$((echo "$T")\n# (note\n)\ntar $x',
    'x=$((echo "$T") | cat)\ntar $x',
    'x=${NONE:-"$T"}\ntar $x',
    'x=${NAME/a/$T}\ntar $x',
  ]);
  await accepts(t, ['gh pr create ${T:+--body "Closes #$T"}', 'x=$(echo a # $T\n)\ntar $x', 'x=${NAME//$T/}\ntar $x', 'echo "${T:-a # b}"']);
});

test('actions/expression-dataflow accepts a lookup only from a server the attacker cannot name', async (t) => {
  await reports(t, [
    'x=$(gh api "$T" --jq .id)\ntar $x',
    'x=$(gh api --hostname "$T" x/y --jq .id)\ntar $x',
    'x=$(GH_HOST="$T" gh api x/y --jq .id)\ntar $x',
    'x=$(true "$T"; echo $_)\ntar $x',
  ]);
  await accepts(t, ['x=$(gh api "$BASE/$T" --jq .id)\ntar $x', 'x=$(gh api x/y -f "$T" --jq .id)\ntar $x']);
});

test('actions/expression-dataflow keeps the arithmetic checks where sh can be bash', async (t) => {
  for (const options of [{ shell: 'sh' }, { container: 'fedora:41' }]) await reports(t, ['[[ "$T" -eq 1 ]]', '[[ -v "$T" ]]', '[[ -n a && "$T" -gt 1 ]]'], options);
});

test('actions/expression-dataflow reads the script behind a << that opens no here-document', async (t) => {
  await reports(t, ['(( y = 1 << n ))\ntar $T', 'bash <<EOF\necho "$T"']);
});

test('actions/expression-dataflow follows an assignment that appends', async (t) => {
  await reports(t, [
    'x=a; x+="$T"\ntar $x',
    'x=a; x+=$(basename "$T")\neval "$x"',
    'x="$T"; x+=a\ntar $x',
    'x="$T"; x+=$(gh api "x/$T" --jq .id)\ntar $x',
  ]);
  await accepts(t, ['x=a; x+="$T"\necho "$x"', 'x=1; x+=$(gh api "x/$T" --jq .id)\ntar $x', 'x="$T"; x=a; x+=b\ntar $x']);
});

// A command with a here-document: its start, the end line and what closes it.
const HERE_DOCUMENTS = [
  ['cat <<EOF', 'EOF', ':'],
  ['body="$(cat <<\'EOF\'', 'EOF', ')"'],
  ['gh pr create --body "$(cat <<\'EOF\'', 'EOF', ')"'],
  ['git commit -m "$(cat <<EOF', 'EOF', ')"'],
  ['b="Title: $(cat <<EOF', 'EOF', ')"'],
  ['b="$(cat <<EOF | sed s/a/b/', 'EOF', ')"'],
  ['echo "v=$(cat <<EOF', 'EOF', ')"'],
  ['b=$(cat <<EOF', 'EOF', ')'],
  ['b="$(cat <<-EOF', '\tEOF', ')"'],
  ['b="$(echo "$(cat <<EOF', 'EOF', ')")"'],
  ['b="${NONE:-$(cat <<\'EOF\'', 'EOF', ')}"'],
  ['b="`cat <<\\EOF', 'EOF', '`"'],
  ['b=`cat <<\\EOF', 'EOF', '`'],
  ['b="$(cat <<A - <<\'EOF\'\nIt\'s\nA', 'EOF', ')"'],
  ['b="$(cat <<\'EOF\'', 'EOF)"', ':'],
];

test('actions/expression-dataflow reads the script behind a here-document in a substitution', () => {
  for (const [start, end, close] of HERE_DOCUMENTS) {
    for (const body of ["It's done", "$' a", 'see $( x', 'a ) b', 'a "b', '${a', "# it's"]) {
      for (const use of ['eval "$T"', 'tar $T', 'x="$T"; tar $x']) {
        const copy = `${start}\n${body}\n${end}\n${close}\n`;
        const { events, diagnostics } = analyzeShellTaint(copy + use, [{ name: 'T', sourceEnv: 'T' }]);
        assert.deepEqual([events.length, events[0]?.start >= copy.length, diagnostics.length], [1, true, 0], copy + use);
      }
    }
  }
});

test('actions/expression-dataflow reads the script behind the pull request of a real workflow', async (t) => {
  const pull = 'gh pr create --title "Sync" --body "$(cat <<\'EOF\'\n## Summary\n\nThis PR updates the model\'s list (see `models.yml`).\n\n- [ ] Reviewed\nEOF\n)"\n';
  await reports(t, [`${pull}tar $T`, `if ! git diff --quiet; then\n${pull}fi\neval "$T"`]);
  await accepts(t, [`${pull}echo "$T"`]);
});

test('actions/expression-dataflow follows a here-document out of a substitution', async (t) => {
  const print = (start, close, body = '$T') => `${start}\n${body}\nEOF\n${close}`;
  await reports(t, [
    print('x=$(cat <<EOF', ')\ntar $x'),
    print('x="`cat <<EOF', '`"\ntar $x'),
    print('tar $(cat <<EOF', ')'),
    print('eval "$(cat <<EOF', ')"', 'echo $T'),
    print('bash -c "$(cat <<EOF', ')"', 'echo $T'),
    print('[[ "$(cat <<EOF', ')" -eq 1 ]]'),
    print('echo > "$(cat <<EOF', ')"'),
    print('cat <<EOF', '', '$(eval "$T")'),
  ]);
  await accepts(t, [
    print('x="$(cat <<\'EOF\'', ')"\ntar $x'),
    print('x="$(cat <<EOF', ')"\necho "$x"', "It's $T :)"),
    print('gh pr create --body "$(cat <<EOF', ')"', "It's $T :)"),
  ]);
});

test('actions/expression-dataflow reads on and is incomplete when something never closes', async (t) => {
  for (const script of ['x="$(echo a\ntar $T', 'x=$(echo a\ntar $T', 'x=`echo a\ntar $T', 'echo "a\ntar $T', "echo 'a\ntar $T", 'x=$(cat <<EOF)\nit\'s\nEOF\ntar $T']) {
    const result = await scanTree(t, { [WORKFLOW]: workflow(script) });
    assert.equal(byRule(result, 'actions/expression-dataflow').length, 1, script);
    assert.deepEqual(result.incomplete.map((entry) => entry.code), ['shell-parser-unread'], script);
  }
});

test('actions/expression-dataflow follows text that a command gets by name', async (t) => {
  await reports(t, ['x=$([[ "$T" =~ (.*) ]]; echo "${BASH_REMATCH[1]}")\ntar $x', 'x=$([ -n "$T" ] && printenv T)\ntar $x']);
});

test('actions/expression-dataflow accepts a choice between fixed words', async (t) => {
  await accepts(t, [
    'x=$(case "$T" in *bug*|fix) echo bug;; *) echo other;; esac)\ntar $x',
    'x=$(if [ "$T" = bug ]; then echo 1; else echo 0; fi)\n[[ $x -eq 1 ]]',
    'x=$(\n  if [[ "$T" == a* && "$T" != b ]]; then\n    printf \'%s\\n\' bug\n  else\n    echo other\n  fi\n)\ntar $x',
  ]);
  await reports(t, [
    'x=$(if [ "$T" = bug ]; then echo 1; else echo 0; fi)\neval "$x"',
    'x=$(case "$T" in *) echo "$T";; esac)\ntar $x',
    'x=$(case "$T" in *) printenv T;; esac)\ntar $x',
    'x=$(if [ -n "$T" ]; then echo a; fi; echo "$T")\ntar $x',
    'echo() { printenv T; }\nx=$(if [ -n "$T" ]; then echo a; fi)\ntar $x',
    'x=$(if [ -n "$T" ]; then echo "$(printenv T)"; fi)\ntar $x',
    'x=$(if [ -n "$T" ]; then echo $_; fi)\ntar $x',
  ]);
});

test('actions/expression-dataflow marks a here-document end EOF close parenthesis ambiguous', async (t) => {
  for (const script of [
    'v=$(cat <<EOF\nEOF) trailing\nEOF\n)\neval "$T"',
  ]) {
    const result = await scanTree(t, { [WORKFLOW]: workflow(script) });
    assert.deepEqual(result.incomplete.map((entry) => entry.code), ['shell-parser-ambiguous'], script);
  }
});

test('actions/expression-dataflow still reads a strict here-document end before EOF close parenthesis', async (t) => {
  const script = 'x=$(cat <<EOF\na)\nEOF\nEOF)\neval "$T"';
  const result = await scanTree(t, { [WORKFLOW]: workflow(script) });
  assert.deepEqual(result.incomplete, []);
  assert.equal(byRule(result, 'actions/expression-dataflow').length, 1);
});
