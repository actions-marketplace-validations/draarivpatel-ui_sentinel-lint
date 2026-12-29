import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeShellTaint } from '../src/rules/expression-taint.mjs';
import { safeArrays, splitArrays } from './array-scripts.mjs';
import { byRule, cpuNow, scanTree } from './helpers.mjs';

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

test('actions/expression-dataflow accepts here-strings used as data', async (t) => {
  await accepts(t, [
    'build_id=$(jaq -er .build_id <<< "$T")',
    'gojq -r .title <<< $T',
    'gojq -c . <<< "$T"',
    'yq -f extract .title <<< "$T"',
    'yq -f filter.jq <<< "$T"',
    'jaq -f filter.jq <<< "$T"',
    'jq -rf filter.jq <<< "$T"',
    'jq -f --arg a b filter.jq <<< "$T"',
    'yq --from-file filter.yq <<< "$T"',
    'yq -f process --from-file filter.yq <<< "$T"',
    'jq -nf --rawfile x /dev/stdin filter.jq <<< "$T"',
    'jq --run-tests tests.jq <<< "$T"',
    'jq -rf filter.jq input.json /dev/stdin <<< "$T"',
    'yq --from-file=filter.yq input.yaml /dev/stdin <<< "$T"',
    'yq --from-file=filter.yq /dev/stdin input.yaml <<< "$T"',
    'jaq --arg name "$NAME" .title <<< "$T"',
    'jaq -r ".[$i].title" <<< "$T"',
    'json=$(gh api "repos/$T"); jaq . <<< "$json"',
    'docker login -u user --password-stdin <<< "$T"',
    'podman login registry.example --password-stdin <<< $T',
    'helm registry login example.org -u user --password-stdin <<< "$T"',
    'while IFS= read -r item; do echo "$item"; done < <(jaq -r .items[] <<< "$T")',
    'readarray -t tags < <(jaq -r .tags[] <<< "$T")',
    'gojq . <<< "$(printf %s "$T")"',
  ]);
  for (const shell of ['bash', 'sh', 'dash', 'zsh']) await accepts(t, ['jaq . <<< $T'], { shell });
});

async function hereFinding(t, script) {
  const result = await scanTree(t, { [WORKFLOW]: workflow(script) });
  const findings = byRule(result, 'actions/expression-dataflow');
  assert.equal(findings.length, 1, script);
  return findings[0];
}

test('actions/expression-dataflow names what runs the here-string or builds arguments from it', async (t) => {
  for (const program of ['bash', 'sh', 'env bash -s', 'python3', 'python3 -', 'node', 'node -', 'parallel', 'xargs', 'xargs -I{} sh -c "{}"']) {
    const finding = await hereFinding(t, program + ' <<< $T');
    assert.equal(finding.severity, 'error', program);
    assert.match(finding.message, /here-string/, program);
    assert.match(finding.message, /code|command arguments/, program);
    assert.doesNotMatch(finding.message, /path|word splitting/i, program);
  }
  const copy = await hereFinding(t, 'x="$T"\nbash <<< "$x"');
  assert.match(copy.message, /bash.*here-string/);
  assert.deepEqual(copy.related.map(({ line }) => line), [8, 10, 11]);
});

test('actions/expression-dataflow warns about unknown here-string readers without guessing what they do', async (t) => {
  for (const script of ['tool <<< "$T"', 'tool <<< $T', 'x="$T"\ntool <<< "$x"', 'python3 check.py <<< "$T"', 'node x.js --strict <<< "$T"',
    "python3 -c 'import sys; print(sys.stdin.read().replace(\"a\", \"b\"))' <<< \"$T\"", 'node -e "console.log(1)" <<< "$T"', 'npx commitlint <<< "$T"']) {
    const finding = await hereFinding(t, script);
    assert.equal(finding.severity, 'warning', script);
    assert.match(finding.message, /(?:tool|python3|node|npx).*here-string/);
    assert.doesNotMatch(finding.message, /path|word splitting|runs as code/i);
  }
});

test('actions/expression-dataflow keeps known risks behind here-strings at error', async (t) => {
  for (const script of [
    'tool <<< "$T"; eval "$T"',
    'tool <<< "$T"; awk -f - <<< "$T"',
    'jaq -r .command <<< "$T" | bash',
    'gojq . <<< "$T" > run.sh\nbash run.sh',
    'while read -r x; do eval "$x"; done < <(jaq . <<< "$T")',
    'readarray -t tags < <(jaq . <<< "$T"); eval "${tags[0]}"',
    'while read -r x; do echo "$x"; done < <(jaq . <<< "$T") | tool',
    'python3 <<< "$(printf %s "$T")"',
    'docker exec -i box bash <<< "$T"',
    'podman run -i image sh <<< "$T"',
    'python3 -c "import sys; eval(sys.stdin.read())" <<< "$T"',
    'node -e "eval(require(\'fs\').readFileSync(0, \'utf8\'))" <<< "$T"',
    'node --require helper <<< "$T"',
    'node /dev/stdin <<< "$T"',
    'python3 /dev/fd/3 3<<< "$T"',
    'python3 -W ignore <<< "$T"',
    'python3 -E <<< "$T"',
    'jaq -f /dev/stdin <<< "$T"',
    'jq -nf /dev/stdin <<< "$T"',
    'jq --run-tests /dev/stdin <<< "$T"',
    'jaq --run-tests /dev/stdin <<< "$T"',
    'jq -f --arg a b /dev/stdin <<< "$T"',
    'jq -f "$FILTER" <<< "$T"',
    'yq --from-file=/dev/stdin <<< "$T"',
    'yq --from-file "$FILTER" <<< "$T"',
    'gojq --from-file=/dev/stdin <<< "$T"',
    'yq -f /dev/stdin <<< "$T"',
    'yq -f - <<< "$T"',
    'jaq() { eval "$(cat)"; }; jaq <<< "$T"',
    'opts="-f /dev/stdin"; jaq $opts <<< "$T"',
    'opts=--from-file=/dev/stdin; gojq $opts <<< "$T"',
    'node -e \'require("repl").start()\' <<< "$T"',
    'node -e \'const fs = require("fs"); fs.writeFileSync("x.js", fs.readFileSync(0)); require("./x.js")\' <<< "$T"',
    'node -e \'require("fs").promises.readFile(0, "utf8").then((s) => import("data:text/javascript," + encodeURIComponent(s)))\' <<< "$T"',
    'python3 -c \'import sys; open("x.py", "w").write(sys.stdin.read()); __import__("runpy").run_path("x.py")\' <<< "$T"',
    'python3 -c \'import subprocess; subprocess.run(input(), shell=True)\' <<< "$T"',
    'npx ts-node-esm <<< "$T"',
    'npx tsx@latest <<< "$T"',
    'pnpm dlx tsx@4 <<< "$T"',
    'uvx python@3.12 <<< "$T"',
    'cmd=python; uvx "$cmd" <<< "$T"',
    'mysqlsh --py <<< "$T"',
    'opts=-f; jaq "$opts" /dev/stdin <<< "$T"',
    'path=/dev/stdin; jaq "-f$path" <<< "$T"',
    'path=/dev/stdin; gojq "--from-file=$path" <<< "$T"',
    'jaq --arg name $NAME .title <<< "$T"',
    'jaq --from-file -n /dev/stdin <<< "$T"',
    'gojq -f -r - <<< "$T"',
    'jaq -f -n --to yaml /dev/stdin <<< "$T"',
    'rest=dev/stdin; jaq -f -n "/$rest" <<< "$T"',
    'mongosh <<< "$T"',
    'cmd=bash; heroku run "$cmd" <<< "$T"',
    // Programs that run their input, and commands that start one.
    'python3 manage.py shell <<< "$T"',
    'python3 manage.py dbshell <<< "$T"',
    'echo "$T" > a.py; python3 a.py <<< "$T"',
    'python3 -c "import code; code.interact()" <<< "$T"',
    'fish <<< "$T"',
    'irb <<< "$T"',
    'pwsh -Command - <<< "$T"',
    'R --no-save <<< "$T"',
    'npx tsx <<< "$T"',
    'uv run - <<< "$T"',
    'poetry run python <<< "$T"',
    'bundle exec rails c <<< "$T"',
    'heroku run bash <<< "$T"',
    'gcloud compute ssh vm <<< "$T"',
    'fly ssh console <<< "$T"',
  ]) {
    const finding = await hereFinding(t, script);
    assert.equal(finding.severity, 'error', script);
    assert.doesNotMatch(finding.message, /redirection target/, script);
  }
});

test('actions/expression-dataflow bounds repeated here-strings and keeps the final reader', () => {
  const started = cpuNow();
  const initial = [{ name: 'T', sourceEnv: 'T' }];
  const pipe = 'jaq . <<< "$T" | '.repeat(500);
  const many = 'tool ' + 'arg '.repeat(2000) + '<<< "' + '$T'.repeat(4000) + '"';
  assert.deepEqual(analyzeShellTaint(pipe + 'cat', initial).events, []);
  assert.ok(analyzeShellTaint(pipe + 'bash', initial).events.some(({ kind }) => kind === 'shell-input'));
  assert.equal(analyzeShellTaint(many, initial).events.length, 1);
  assert.ok(cpuNow() - started < 10_000);
});

test('actions/expression-dataflow preserves messages for files and here-documents', async (t) => {
  for (const op of ['<', '>']) {
    const finding = await hereFinding(t, 'tool ' + op + ' "$T"');
    assert.equal(finding.message, 'Tainted step env variable "T" is used as a shell redirection target, so attacker-controlled text can choose or alter an output path. Validate the path or replace it with a fixed location.');
  }
  const file = await hereFinding(t, 'cat <<< "$T" > file\nbash < file');
  assert.equal(file.message, 'Text from step env variable "T" is in the output of a command that bash runs as code. Quoting does not make that safe. Pass the value to the script as an argument or in its environment.');
  const doc = await hereFinding(t, 'bash <<EOF\n$T\nEOF');
  assert.equal(doc.message, 'Tainted step env variable "T" is passed to eval, source or a shell -c command. Quoting does not make that safe because the consumer interprets the value as code.');
});

test('actions/expression-dataflow accepts constrained boolean and number workflow inputs', async (t) => {
  const typedWorkflow = (trigger, inputType, expression) => [
    'on:',
    `  ${trigger}:`,
    '    inputs:',
    '      mode:',
    `        type: ${inputType}`,
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    `          T: \${{ ${expression} }}`,
    '        run: eval "$T"',
    '',
  ].join('\n');

  for (const [trigger, inputType, expression] of [
    ['workflow_dispatch', 'boolean', 'inputs.mode'],
    ['workflow_call', 'boolean', 'inputs.mode'],
    ['workflow_call', 'number', 'inputs.mode'],
  ]) {
    const result = await scanTree(t, { [WORKFLOW]: typedWorkflow(trigger, inputType, expression) });
    assert.equal(byRule(result, 'actions/expression-dataflow').length, 0, `${trigger} ${inputType}`);
  }

  for (const [trigger, inputType, expression] of [
    ['workflow_dispatch', 'number', 'inputs.mode'],
    ['workflow_dispatch', 'number', 'github.event.inputs.mode'],
    ['workflow_dispatch', 'boolean', 'github.event.inputs.mode'],
    ['workflow_call', 'boolean', 'github.event.inputs.mode'],
    ['workflow_call', 'number', 'github.event.inputs.mode'],
    ['workflow_dispatch', 'string', 'inputs.mode'],
    ['workflow_dispatch', 'choice', 'inputs.mode'],
    ['workflow_call', 'string', 'inputs.mode'],
  ]) {
    const result = await scanTree(t, { [WORKFLOW]: typedWorkflow(trigger, inputType, expression) });
    assert.equal(byRule(result, 'actions/expression-dataflow').length, 1, `${trigger} ${inputType}`);
  }
});

test('actions/expression-dataflow reads serialized event objects as untrusted env text', async (t) => {
  const result = await scanTree(t, {
    [WORKFLOW]: 'on: pull_request\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          X: ${{ toJSON(github.event) }}\n        run: echo $X\n',
  });
  assert.equal(byRule(result, 'actions/expression-dataflow').length > 0, true);
});

test('actions/expression-dataflow does not widen typed input suppression beyond workflows that only run manually or as reusable workflows', async (t) => {
  const mixed = [
    'on:',
    '  push:',
    '  workflow_dispatch:',
    '    inputs:',
    '      mode:',
    '        type: boolean',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          T: ${{ inputs.mode }}',
    '        run: eval "$T"',
    '',
  ].join('\n');
  const result = await scanTree(t, { [WORKFLOW]: mixed });
  assert.equal(byRule(result, 'actions/expression-dataflow').length, 1);
});

test('actions/expression-dataflow points from whole array arguments to the split assignment', async (t) => {
  const script = 'files=($CHANGED_FILES)\ntar "${files[@]}"';
  const result = await scanTree(t, { [WORKFLOW]: workflow(script).replace('T:', 'CHANGED_FILES:') });
  const findings = byRule(result, 'actions/expression-dataflow');
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.line, 11);
  assert.match(finding.message, /files/);
  assert.match(finding.message, /mapfile -t files <<< "\$CHANGED_FILES"/);
  assert.deepEqual(finding.related.map(({ line }) => line), [8, 10, 11]);
});

test('actions/expression-dataflow limits mapfile advice to a single unchanged value', async (t) => {
  for (const assignment of [
    'args=(--label bot $T)', 'args+=($T)', 'args=(prefix$T)', 'x="prefix$T"; args=($x)',
    'readonly args=($T)', 'declare -a args=($T)', 'typeset -a args=($T)', 'local args=($T)',
  ]) {
    const result = await scanTree(t, { [WORKFLOW]: workflow('f() { ' + assignment + '; gh pr edit 1 "${args[@]}"; }; f') });
    const [finding] = byRule(result, 'actions/expression-dataflow');
    assert.match(finding.message, /Quote the value in the assignment/, assignment);
    assert.doesNotMatch(finding.message, /mapfile/, assignment);
  }
});

test('actions/expression-dataflow distinguishes split array arguments from stored data', async (t) => {
  await reports(t, [
    'x="$T"; y=($x); tar "${y[@]}"',
    'files=(fixed "$T" ${T}); tar "${files[@]}"',
    'files+=($T); tar "${files[@]}"',
    'files=($T); files+=(fixed); tar "${files[@]}"',
    'files=($T); args=("${files[@]}"); tar "${args[@]}"',
    'files=($T); mapfile -O 1 files <<< fixed; tar "${files[@]}"',
    'IFS=,; files=($T); tar "${files[@]}"',
  ]);
  await accepts(t, [
    'files=($T)',
    'files=("$T"); tar "${files[@]}"',
    'files=($T); files=(fixed); tar "${files[@]}"',
    'files=($T); files=("$T"); tar "${files[@]}"',
    'files=($T); tar "${files[0]}" "${files[*]}"',
    'files=([0]=$T); tar "${files[@]}"',
    'IFS=""; files=($T); tar "${files[@]}"',
    '[[ $T =~ ^[0-9]+$ ]] || exit 1\nfiles=($T); tar "${files[@]}"',
    'n=$(gh api "x/$T" --jq .id); files=($n); tar "${files[@]}"',
    'read -ra files <<< "$T"; tar "${files[@]}"',
    'files=($T); read -ra files <<< "$T"; tar "${files[@]}"',
    'mapfile -t files <<< "$T"; tar "${files[@]}"',
    'files=($T); mapfile -t files <<< "$T"; tar "${files[@]}"',
  ]);
  await accepts(t, ['files=($T); tar "${files[@]}"'], { shell: 'zsh' });
});

test('actions/expression-dataflow clears split arrays in the block that replaces them', async (t) => {
  await accepts(t, safeArrays);
});

test('actions/expression-dataflow keeps split arrays across optional or isolated replacements', async (t) => {
  await reports(t, splitArrays);
});

test('actions/expression-dataflow keeps scalar typeset handling outside Bash arrays', () => {
  const script = 'f() { typeset x=$T; echo "$x"; }; f';
  const { events } = analyzeShellTaint(script, [{ name: 'T', sourceEnv: 'T' }]);
  assert.deepEqual(events.map(({ kind, start }) => [kind, start]), [['unquoted', script.indexOf('$T')]]);
});

test('actions/expression-dataflow follows the split element rather than a quoted neighbor', () => {
  const script = 'files=("$A" $B); tar "${files[@]}"';
  const { events } = analyzeShellTaint(script, ['A', 'B'].map((name) => ({ name, sourceEnv: name })));
  assert.deepEqual(events.map((event) => event.sourceEnv), ['B']);
});

test('actions/expression-dataflow keeps the array source when only one element changes', () => {
  const script = 'files=($T); files[0]="$U"; tar "${files[@]}"';
  const { events } = analyzeShellTaint(script, ['T', 'U'].map((name) => ({ name, sourceEnv: name })));
  assert.deepEqual(events.map((event) => event.sourceEnv), ['T']);
});

test('actions/expression-dataflow reports each split array source once', async (t) => {
  const script = 'files=($T $U); tar "${files[@]}"';
  const yaml = workflow(script).replace('        run:', '          U: ${{ github.event.pull_request.body }}\n        run:');
  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, 'actions/expression-dataflow');
  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => finding.related[0].line).sort(), [8, 9]);
  for (const finding of findings) assert.doesNotMatch(finding.message, /mapfile/);

  const copied = 'files=("$A" $T $U $T); args=("${files[@]}"); tar "${args[@]}"';
  const { events } = analyzeShellTaint(copied, ['A', 'T', 'U'].map((name) => ({ name, sourceEnv: name })));
  assert.deepEqual(events.map((event) => event.sourceEnv), ['T', 'U']);
});

test('actions/expression-dataflow keeps one report for an already unsafe array use', () => {
  for (const [use, kind] of [
    ['"${files[@]}"', 'command-word'],
    ['tar ${files[@]}', 'unquoted'],
    ['eval "${files[@]}"', 'dangerous-consumer'],
  ]) {
    const { events } = analyzeShellTaint(`files=($T); ${use}`, [{ name: 'T', sourceEnv: 'T' }]);
    assert.deepEqual(events.map((event) => event.kind), [kind], use);
  }
});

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

test('actions/expression-dataflow reads case alternatives as patterns, not commands', async (t) => {
  await accepts(t, [
    'series="$T"\ncase "$GITHUB_REF" in\n  refs/heads/master|"refs/heads/$series") ;;\n  *) exit 1 ;;\nesac',
    'series="$T"\ncase $series in\n  a) echo ok ;;\nesac',
    'series="$T"\ncase x in\n  a) case $series in\n    b|$series) echo ok ;;\n  esac ;;\nesac',
    'series="$T"\ncase "$GITHUB_REF" in\n  refs/heads/master|refs/heads/$series) ;;\n  *) exit 1 ;;\nesac',
    'series="$T"\ncase "$GITHUB_REF" in\n  $series|refs/heads/master) ;;\n  *) exit 1 ;;\nesac',
  ]);
  await reports(t, [
    'series="$T"\ncase "$GITHUB_REF" in\n  refs/heads/master|"refs/heads/$series") eval "$T" ;;\nesac',
    'series="$T"\ncase x in\n  $(eval "$T")) echo ok ;;\nesac',
  ]);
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

test('actions/expression-dataflow follows the output of a command into a shell', async (t) => {
  await reports(t, [
    'echo "$T" | bash',
    'printf %s "$T" | sudo -E bash -s -- a',
    'echo "$T" | tr a b | sh -ex',
    'echo "$T" |\n  bash -o pipefail -',
    'echo "$T" | bash /dev/stdin a',
    'echo "$T" | source /dev/stdin',
    '{ echo a; echo "$T"; } | bash',
    '(echo "$T") | bash',
    'if true; then echo "$T"; fi | bash',
    'x+="$T"\necho "$x" | bash',
    'eval "$(echo "$T")"',
    'eval "$(jq -r .run <<< "$T" 2>/dev/null || true)"',
    'x+="$T"\neval "$(echo "$x")"',
    'bash -c "$(echo "$T")"',
    'bash <(echo "$T")',
    'bash -e <(echo "$T") a',
    'source <(echo "$T")',
    'bash < <(echo "$T")',
    'n=$(echo "$T" | bash)',
  ]);
  await accepts(t, [
    'echo "$T" | bash script.sh',
    'echo "$T" | bash -c \'cat\'',
    'echo "$T" | cat; echo a | bash',
    'echo "$T"\necho a | bash',
    '{ echo "$T"; }; echo a | bash',
    'echo "$T" | wc -l | bash',
    'echo "$T" | bash < script.sh',
    'eval "$(echo "$T" | wc -l)"',
    'eval "$(printf \'echo %q\\n\' "$T")"',
    'printf \'echo %q %q\\n\' a "$T" | bash',
    'eval "$(jq -r \'@sh "A=\\(.a)"\' <<< "{}" "$T")"',
    'bash script.sh <(echo "$T")',
    'cat <(echo "$T")',
    'if [ "$T" = a ]; then echo b; fi | bash',
  ]);
});

test('actions/expression-dataflow counts a use once when its output reaches a shell', () => {
  const taint = [{ name: 'T', sourceEnv: 'T' }];
  for (const script of ['echo $T | bash', 'echo "$T" | bash | bash', 'eval "$(echo "$(echo "$T")")"', 'cat <<EOF | bash\n$T\nEOF', 'bash <(echo $T)']) {
    assert.equal(analyzeShellTaint(script, taint).events.length, 1, script);
  }
});

test('actions/expression-dataflow follows text that a builtin stores under a name', async (t) => {
  await reports(t, [
    'set -- "$T"\neval "$1"',
    'x="$T"\nset -e -- a "$x"\neval "$2"',
    'set a "$T"\neval "$@"',
    'set -- "$T"\neval "${1}"',
    'set -- "$T"\nx="$1"\ntar $x',
    'set -- a "$T"\nshift\neval "$1"',
    'printf -v x \'%s\' "$T"\neval "$x"',
    'printf -vx \'%s\' "$T"\ntar $x',
    ': ${x:="$T"}\neval "$x"',
    ': "${x=$T}"\ntar $x',
    'bash -c \'eval "$1"\' _ "$T"',
    'x=$(printf -v y %s "$T"; echo "$y")\ntar $x',
    'x=$(: "${y:=$T}"; echo "$y")\ntar $x',
  ]);
  await accepts(t, [
    'set -- "$T"\necho "$1"',
    'set -- a "$T"\neval "$1"',
    'set -- "$T"\nset -- a\neval "$1"',
    'set -- "$T"\nset -e\nf() { eval "$1"; }\nf a',
    'set -- "$T"\nbash -c \'eval "$1"\' _ a',
    'bash -c \'echo "$1"\' _ "$T"',
    'printf -v x \'%s\' "$T"\necho "$x"',
    'printf -v x \'%s\' "$T"\nprintf -v x a\ntar $x',
    'x="$T"\nprintf -v x %d "$x"\n(( x > 3 ))',
    ': "${x:=$T}"\necho "$x"',
  ]);
});

test('actions/expression-dataflow follows a value into the name of a loop', async (t) => {
  await reports(t, [
    'for x in "$T"; do eval "$x"; done',
    'for x in a "$T" b; do sh -c "$x"; done',
    'for x in a "${T}" b\ndo\n  y="$x"\n  eval "$y"\ndone',
    'for x in "$(echo "$T")"; do eval "$x"; done',
    'set -- "$T"\nfor x; do eval "$x"; done',
    'set -- "$T"\nfor x in "$@"; do eval "$x"; done',
    'select x in "$T"; do eval "$x"; done',
    'for x in "$T"; do tar $x; done',
    'x="$T"\nif true; then for x in a; do :; done; fi\neval "$x"',
    'x="$T"\nfor x in $LIST; do :; done\neval "$x"',
  ]);
  await accepts(t, [
    'for x in "$T"; do echo "$x"; done',
    'for x in a b; do eval "$x"; done',
    'for x in "$T"; do :; done\nfor y in a; do eval "$y"; done',
    'for x in "$(echo "$T" | sha256sum | cut -c1-8)"; do echo $x; done',
    'for ((i = 0; i < 3; i++)); do eval "echo $i"; done\necho "$T"',
  ]);
});

test('actions/expression-dataflow reports trap and assignments in front of a shell', async (t) => {
  await reports(t, ['trap "$T" EXIT', 'trap -- "rm -rf $T" EXIT INT', 'x="$T" bash -c \'eval "$x"\'', 'env x="$T" bash -c \'tar $x\'']);
  await accepts(t, ['trap \'echo "$T"\' EXIT', 'trap - "$T"', 'x="$T" bash -c \'echo "$x"\'', 'T=a bash -c \'eval "$T"\'', 'trap -p "$T"']);
});

test('actions/expression-dataflow reports attacker text in arithmetic', async (t) => {
  await reports(t, [
    '(( T ))',
    'x="$T"\nif (( x > 3 && a < 2 )); then echo a; fi',
    '(( $T > 3 ))',
    '(( "$T" > 3 ))',
    'for ((i = 0; i < T; i++)) do echo a; done',
    'echo $(( T + 1 ))',
    'n=$((T+1))',
    'echo "$(( (T + 1) * 2 ))"',
    'echo $(( $T + 1 ))',
    'n=$(echo "$(( T ))")',
    'n=$(( $(jq .n <<< "$T") + 1 ))\neval "$n"',
    'x=$(echo "$T" | cut -c1)\necho $(( $x + 1 ))',
    '[[ $T =~ ^[0-9] ]] || exit 1\n(( T ))',
    '[[ $T =~ ^.*[0-9]$ ]] || exit 1\n(( T ))',
    '[[ $T =~ ^[0-9]+$ ]] || exit 1\nT="$T$NAME"\ntar $T',
    'x="$T"\n[[ $T =~ ^[0-9]+$ ]] || exit 1\nx+="$T"\n(( x ))',
    'x="$T"\n[[ $T =~ ^[0-9]+$ ]] && x="$T"\n(( x ))',
  ]);
  await accepts(t, [
    // A number, by a test or because a program printed it.
    'if [[ ! "$T" =~ ^[0-9]{1,8}$ ]]; then exit 1; fi\ndays=$((10#$T))\n(( days < 7 ))',
    '{ ! [[ "$T" =~ ^(0|[1-9][0-9]*)$ ]] || (( T > 40 )); } && exit 1',
    'major=$(echo "$T" | grep -oE "^[0-9]+")\nif (( major < 8 )); then echo a; fi',
    'age=$(python3 -c "print(1)" "$T")\nn=$(( age / 60 ))',
    '(( T = 5 ))',
    '(( ${#T} > 5 ))',
    'n=$(( ${#T} + 1 ))\ntar $n',
    'n=$(( $(echo "$T" | wc -c) + 1 ))\ntar $n',
    'n=$(echo "$T" | wc -c)\necho $(( $n + 1 ))\nif (( $n > 3 )); then echo a; fi',
    '((echo "$T"); (echo a))',
    'echo "(( T ))"',
    '(( n > 3 )) && echo "$T"',
  ]);
});

test('actions/expression-dataflow tells a command substitution with arithmetic in it from arithmetic', async (t) => {
  await accepts(t, [
    'x=$(echo "$T" $((1+1)))\necho "$x"',
    'x=$(echo "$T" | wc -c; echo "$((1+1))")\necho "$x"',
    'x=$((echo "$(echo "$T")"; echo $((1+1))); (echo two))\necho "$x"',
  ]);
  await reports(t, [
    'x=$((echo "$T" $((1+1))); (echo two))\neval "$x"',
    'x=$((echo "$(tar $T)"); (echo $((1+1))))',
    'x=$(( $T + $((1+1)) ))',
  ]);
  const { events } = analyzeShellTaint('x=$(eval "$T"; echo $((1+1)))', [{ name: 'T', sourceEnv: 'T' }]);
  assert.deepEqual(events.map((event) => event.kind), ['dangerous-consumer']);
});

test('actions/expression-dataflow reports text that a command copies into arithmetic', async (t) => {
  await reports(t, [
    'x=$((echo "$(printf %s "$T")"))',
    'x="$((echo "`printf %s "$T"`"))"',
    'x=$(( $(echo "$T") + 1 ))',
    'x=$(( $(echo $T) + 1 ))',
    'x=$(( $(echo "$T" | cat) + 1 ))',
    '(( $(cat <<< "$T") > 3 ))',
  ]);
  await accepts(t, [
    'x=$(( $(echo "$T" | wc -c) + 1 ))',
    'x=$(( $(echo "$T" | grep -oE "^[0-9]+") + 1 ))',
    'x=$(( $(printf %d "$T") + 1 ))',
    'x=$(( $(printf "%.0f" "$T") + 1 ))',
    'x=$(printf %.0f "$T")\ny=$(( x + 1 ))',
    'x=$(( $(date -d "$T" +%s) - 60 ))',
    'x=$(( $(gh pr view "$T" --json number --jq .number) + 1 ))',
    'x=$(( $(echo "${#T}") + 1 ))',
    'x=$(( $(echo "${T//[!0-9]/}") + 1 ))',
    'x=$(( $(echo "${T//[^[:digit:]]/}") + 1 ))',
    'x=$((echo "$(printf %s "$T")") )',
  ]);
});

test('actions/expression-dataflow only counts output that reaches the substitution', async (t) => {
  await accepts(t, [
    'x=$(( $(echo "$T" >&2; echo 1) ))',
    'x=$(( $(echo "$T" >/dev/null; echo 1) ))',
    'x=$(( $(echo "$T" > file; echo 1) ))',
    'x=$(( $(echo "$T" >> "$GITHUB_STEP_SUMMARY"; echo 1) ))',
    'x=$(echo "$T" > file; echo 1); tar $x',
    'x=$(echo "$T" > file; echo "$((N + 1))"); tar $x',
  ]);
  await reports(t, [
    'x=$(( $(echo "$T" 2>/dev/null) ))',
    'x=$(( $(echo "$T" >/dev/stdout) ))',
    'x=$(echo "$T" > file; cat file); tar $x',
    'x=$(echo "$T" > file; echo "$(cat file)"); tar $x',
    'x=$(echo "$T" > file; echo "$(( $(cat file) ))"); tar $x',
    'x=$(echo "$T" > file; printf "%s\\n" "$(< file)"); (( x > 1 ))',
  ]);
});

test('actions/expression-dataflow distinguishes associative keys from arithmetic indexes', async (t) => {
  await accepts(t, [
    'declare -A m; m[$(echo "$T")]=1',
    'declare -A m; m[$T]=1; m[$(echo "$T")]=2',
    'declare -A m=(); m[$(echo "$T")]=1',
  ]);
  await reports(t, [
    'declare -a m; m[$(echo "$T")]=1',
    'declare -A m; m[$(echo $T)]=1',
    'declare -A m; unset m; m[$(echo "$T")]=1',
    'if false; then declare -A m; fi; m[$(echo "$T")]=1',
  ]);
});

test('actions/expression-dataflow follows grouped output and substitutions in Bash arithmetic', async (t) => {
  await reports(t, [
    'x=$(( $( (echo "$T") ) ))',
    'x=$(( $({ echo "$T"; }) ))',
    'x=$(( $(if true; then echo "$T"; fi) ))',
    '[[ $(echo "$T") -gt 0 ]]',
    '[[ 5 -eq "$(echo "$T")" ]]',
    'x=$[ $(echo "$T") + 1 ]',
    'echo "$[ T + 1 ]"',
  ]);
  await accepts(t, [
    'x=$(( $( (echo "$T") | wc -c) ))',
    'x=$(( $({ echo "$T" >/dev/null; echo 1; }) ))',
    'x=$(( $( (echo "$T") >/dev/null; echo 1) ))',
    'x=$(( $( { echo "$T"; } >/dev/null; echo 1) ))',
    'x=$(( $( if true; then echo "$T"; fi >/dev/null; echo 1) ))',
    'echo "$[ $(echo "$T" | wc -c) ]"',
    'x=$(( $(if [[ -n "$T" ]]; then echo 1; fi) ))',
    '[[ $(echo "$T") == "2+3" ]]',
    '[[ $(echo "$T" | wc -c) -gt 0 ]]',
    'x=$[ $(echo 1) + 1 ]',
    'echo \'$[ $(echo "$T") + 1 ]\'',
  ]);
});

test('actions/expression-dataflow recognizes width, precision and length in numeric printf conversions', async (t) => {
  await accepts(t, [
    'x=$(( $(printf %lf "$T") ))',
    'x=$(( $(printf %*f 4 "$T") ))',
    'x=$(( $(printf %.*f 2 "$T") ))',
    'x=$(( $(printf %ld "$T") ))',
    'x=$(printf %ld "$T"); tar $x',
  ]);
  await reports(t, [
    'x=$(( $(printf %*s 4 "$T") ))',
    'x=$(( $(printf %.*s 2 "$T") ))',
    'x=$(( $(printf "%ld %s" 1 "$T") ))',
  ]);
});

test('actions/expression-dataflow accepts a last declaration word filtered to digits', async (t) => {
  await accepts(t, [
    'export N="${T//[!0-9]/}"; tar $_',
    'export N="${T//[^[:digit:]]/}"; tar $_',
  ]);
  await reports(t, [
    'export N="${T/[!0-9]/}"; tar $_',
    'export N="${T//[!0-9]/}$T"; tar $_',
    'export N="$T${T//[!0-9]/}"; tar $_',
    'export N="${T//[!0-9]/}" M="$T"; tar $_',
  ]);
});

test('actions/expression-dataflow follows the last word of a command into $_', async (t) => {
  await reports(t, [
    ': "$T"; eval "$_"',
    ': a "$T"\ntar $_',
    'mkdir -p "$T" && cd $_',
    ': "$T"; x=$_\neval "$x"',
    ': "$T"; x=$(echo "$_")\ntar ${x}',
    ': "$T"; [[ -n a ]]; tar ${_}',
    ': "$T"; if [[ -n a ]]; then tar $_; fi',
    ': "$T"; : a | cat; tar $_',
    ': "$T"; (: a); tar $_',
    ': "$T"; f() { : a; }\ntar $_',
    ': "$T" || : a; tar $_',
    // Bash 5.2 keeps the whole x=... of a declaration.
    'export x="$T"; tar $_',
    'declare x="$T"\neval "$_"',
    'f() { local x="$T"; tar $_; }\nf',
    'f() { : a "$1"; }\nf "$T"\ntar $_',
    'f() { set -- "$T"; : "$1"; tar $_; }\nf',
  ]);
  await accepts(t, [
    'mkdir -p "$T" && cd "$_"',
    ': "$T"; : a; eval "$_"',
    ': "$T" a; tar $_',
    ': "$T"; y=1; tar $_',
    'x="$T"; tar $_',
    ': "$T"; export y=1; tar $_',
    'export x="$T" y; tar $_',
    'declare -a x=("$T"); tar $_',
    'export x="$T"; cd "$_"',
    ': "$T"; true; tar $_',
    ': "$T" | cat; tar $_',
    '(: "$T"); tar $_',
    '(: "$T"; : b); tar $_',
    'x=$(: "$T"); tar $_',
    'f() { : "$T"; }\nf a; tar $_',
    ': "$T"; bash -c \'tar $_\'',
    'x=$(echo "$T" | wc -c); : "$x"; tar $_',
    'read -r x _ <<< "$T"\n: a; tar $_',
    ': "$T"; for i in a b; do : "$i"; tar $_; done',
  ]);
  // dash does not set $_.
  await accepts(t, [': "$T"; tar $_'], { shell: 'dash {0}' });
});

test('actions/expression-dataflow reads the body of a function with any name that Bash takes', async (t) => {
  for (const name of ['my_f', 'my-f', 'ns::f', 'a.b-c', 'a:b', '1x', 'a+b', 'a/b']) {
    await reports(t, [
      `x="$T"\n${name}() { x=a; }\neval "$x"`,
      `x="$T"\n${name} ()\n{\n  x=a\n}\neval "$x"`,
      `x="$T"\nfunction ${name} { x=a; }\neval "$x"`,
      `${name}() { bash; }\necho "$T" | ${name}`,
    ]);
    await accepts(t, [
      `${name}() { tar $1; }\nset -- "$T"\n${name} a`,
      `${name}() { cat; }\necho "$T" | ${name}`,
      `x="$T"\n${name}() { :; }\nx=a\ntar $x`,
    ]);
  }
  // An empty array and a group behind it are no function.
  await accepts(t, ['x="$T"\ny=()\n{ x=a; }\ntar $x']);
});

test('actions/expression-dataflow reads function as a keyword only where a command starts', async (t) => {
  await accepts(t, [
    'x="$T"\necho function main {\nx=a\ntar $x',
    'x="$T"\necho a function main { b\nx=a\ntar $x',
    'x="$T"\n"function" main {\nx=a\ntar $x',
    'x="$T"\necho a > function main {\nx=a\ntar $x',
    'x="$T"\nfiles=(function main {)\nx=a\ntar $x',
    'echo function cat\nx=$(echo "$T" | wc -c)\ntar $x',
    'echo function wc\nx=$(echo "$T" | wc -c)\ntar $x',
  ]);
  await reports(t, [
    'x="$T"\nfunction main {\nx=a\n}\neval "$x"',
    'x="$T"\nif true; then function main { x=a; }; fi\neval "$x"',
    'x="$T"\ntrue && function main { x=a; }\neval "$x"',
    'x="$T"\n{ function main { x=a; }; }\neval "$x"',
    'x="$T"\ncase a in a) function main { x=a; };; esac\neval "$x"',
    'x="$T"\nf() { function main { x=a; }; }\neval "$x"',
    'function wc { cat; }\nx=$(echo "$T" | wc -c)\ntar $x',
    'if true; then function wc { cat; }; fi\nx=$(echo "$T" | wc -c)\ntar $x',
  ]);
});

const NUMBER = '[[ $T =~ ^[0-9]+$ ]]';
const USE = '[[ $(( $T )) -eq 1 ]]';

test('actions/expression-dataflow counts a digit test only where it guards the use', async (t) => {
  await reports(t, [
    `if ${NUMBER}; then echo n; else ${USE}; fi`,
    `if ${NUMBER}; then echo n; fi\n${USE}`,
    `if ${NUMBER}; then echo n; elif ${USE}; then echo a; fi`,
    `if ${NUMBER} || true; then ${USE}; fi`,
    `if [[ ! $T =~ ^[0-9]+$ ]]; then ${USE}; fi`,
    `if ! ${NUMBER}; then ${USE}; fi`,
    `if ! ${NUMBER}; then echo n; fi\n${USE}`,
    `if ! ${NUMBER}; then echo n || exit 1; fi\n${USE}`,
    `if ! ${NUMBER}; then ( exit 1 ); fi\n${USE}`,
    `if ! ${NUMBER}; then exit 1; fi | cat\n${USE}`,
    `if ! ${NUMBER} && [ -n "$A" ]; then exit 1; fi\n${USE}`,
    `false && ${NUMBER}\n${USE}`,
    `true || ${NUMBER} || exit 1\n${USE}`,
    `${NUMBER} || true\n${USE}`,
    `${NUMBER}\n${USE}`,
    `${NUMBER} || echo exit 1\n${USE}`,
    `${NUMBER} || exit 1 &\n${USE}`,
    `${NUMBER} || exit 1 | cat\n${USE}`,
    `${NUMBER} || return\n${USE}`,
    `${NUMBER} || { echo n; }\n${USE}`,
    `${NUMBER} || ( exit 1 )\n${USE}`,
    `${NUMBER} && exit 1\n${USE}`,
    `( ${NUMBER} || exit 1 )\n${USE}`,
    `${NUMBER} || { exit 1; } | cat\n${USE}`,
    `${NUMBER} || { exit 1; } &\n${USE}`,
    `${NUMBER} || { exit 1; } > /none/a\n${USE}`,
    `if ! ${NUMBER}; then { exit 1; } | cat; fi\n${USE}`,
    `[ -n "$A" ] && { ${NUMBER} || exit 1; }\n${USE}`,
    `[ -n "$A" ] || { ! ${NUMBER} && ${USE}; }`,
    `{ ${NUMBER} || exit 1; } | cat\n${USE}`,
    `f() { ${NUMBER} || return 1; }\nf\n${USE}`,
    `if [ -n "$A" ]; then ${NUMBER} || exit 1; fi\n${USE}`,
    `case $A in a) ${NUMBER} || exit 1;; *) ${USE};; esac`,
    `for a in 1 2; do ${NUMBER} || break; done\n${USE}`,
    `exit() { :; }\n${NUMBER} || exit 1\n${USE}`,
    '[[ $T =~ ^[0-9]+|[0-9]+$ ]] || exit 1\n[[ $(( $T )) -eq 1 ]]',
    '[[ $T =~ "^[0-9]+$" ]] || exit 1\n[[ $(( $T )) -eq 1 ]]',
    '[[ ${T%%[*} =~ ^[0-9]+$ ]] || exit 1\n[[ $(( $T )) -eq 1 ]]',
    '[[ $T =~ ^[0-9]+$ || -n $A ]] || exit 1\n[[ $(( $T )) -eq 1 ]]',
    `U="$T"\n${NUMBER.replace('T', 'U')} || exit 1\nread -r U <<< "$T"\n${USE.replace('T', 'U')}`,
    `U="$T"\nf() { U="$T"; }\n${NUMBER.replace('T', 'U')} || exit 1\nf\n${USE.replace('T', 'U')}`,
    `U="$T"\n${NUMBER.replace('T', 'U')} || exit 1\neval 'U=$T'\n${USE.replace('T', 'U')}`,
    `U="$T"\n${NUMBER.replace('T', 'U')} || exit 1\nbash -c 'read -r U <<< "$T"; ${USE.replace('T', 'U')}'`,
  ]);
  await accepts(t, [
    `${NUMBER} || exit\n${USE}`,
    `${NUMBER} || exit 1; ${USE}`,
    `${NUMBER} ||\n  exit 1\n${USE}`,
    `${NUMBER} || { echo "::error::T is no number"; exit 1; }\n${USE}`,
    `${NUMBER} || { echo "no number" >&2; exit 1; } >&2\n${USE}`,
    `f() { ${NUMBER} || return 1; ${USE}; }\nf`,
    `if ${NUMBER}; then ${USE}; else echo n; fi`,
    `if [ -n "$A" ]; then echo a; elif ${NUMBER}; then ${USE}; fi`,
    `if ${NUMBER} && (( T < 40 )); then ${USE}; fi`,
    `if ! ${NUMBER} || (( T > 40 )); then echo n; exit 1; fi\n${USE}`,
    `if ! ${NUMBER}; then exit 1; else ${USE}; fi`,
    `if [[ -z $T || ! $T =~ ^[1-9][0-9]*$ ]]; then\n  echo n\n  exit 1\nfi\n${USE}`,
    `${NUMBER} && ${USE}`,
    `! ${NUMBER} || ${USE}`,
    `if [ -n "$A" ] && { ! ${NUMBER} || (( T > 40 )); }; then exit 1; fi`,
    `${NUMBER} || { exit 1; }\n${USE}`,
    `! ${NUMBER} && exit 1\n${USE}`,
    `${NUMBER} && (( T < 40 )) || exit 1\n${USE}`,
    `if [ -n "$A" ]; then ${NUMBER} || exit 1; ${USE}; fi`,
    `${NUMBER} || exit 1\necho "T=$T" >> "$GITHUB_OUTPUT"\nn=$T\n(( n > 3 ))\nx=$(( T + 1 ))`,
    `${NUMBER} || exit 1\nbash -c '(( $1 > 3 ))' _ "$T"`,
  ]);
});

test('actions/expression-dataflow does not trust a digit test when the name can change', async (t) => {
  const [number, use] = [NUMBER, USE].map((text) => text.replace('T', 'x'));
  await reports(t, [
    `set-x() { x="$T"; }\nx="$T"\n${number} || exit 1\nset-x\n${use}`,
    `f() if true; then x="$T"; fi\nx="$T"\n${number} || exit 1\nf\n${use}`,
    `function f\nif true; then x="$T"; fi\nx="$T"\n${number} || exit 1\nf\n${use}`,
    `x="$T"\ntrap 'a=1; read -r x < f' USR1\n${number} || exit 1\nkill -USR1 $$\n${use}`,
    `shopt -s expand_aliases\nalias exit=:\nx="$T"\n${number} || exit 1\n${use}`,
    `x="$T"\nread -r -a x < f\n${number} || exit 1\n[[ $(( \${x[1]} )) -eq 1 ]]`,
    `x="$T"\nread -r -a x < f\n${number} || exit 1\ny=\${x[1]}\n[[ $(( $y )) -eq 1 ]]`,
    `x="$T"\n${number} && read -r x < f || exit 1\n${use}`,
    `x="$T"\nif ${number} && read -r x < f; then ${use}; fi`,
    `x="$T"\nif ! ${number}; then exit 1; else x="$T"; fi\n${use}`,
    `x="$T"\nif ${number}; then x="$T"; else exit 1; fi\n${use}`,
  ]);
  await accepts(t, [
    `f() { y="$T"; }\nx="$T"\n${number} || exit 1\nf\n${use}`,
    `f() (\n  y="$T"\n)\nx="$T"\n${number} || exit 1\nf\n${use}`,
    `y=()\nx="$T"\n${number} || exit 1\n${use}`,
  ]);
});

test('actions/expression-dataflow does not trust a digit test when code for later hides what it writes', async (t) => {
  const [number, use] = [NUMBER, USE].map((text) => text.replace('T', 'x'));
  const guard = `${number} || exit 1`;
  await reports(t, [
    `x="$T"\n${guard}\nc='x="$T"'\ntrap 'eval "$c"' DEBUG\n${use}`,
    `x="$T"\nc='x="$T"'\ntrap 'eval "$c"' USR1\n${guard}\nkill -USR1 $$\n${use}`,
    `x="$T"\nn=x\ntrap 'printf -v "$n" %s "$T"' USR1\n${guard}\nkill -USR1 $$\n${use}`,
    `x="$T"\nn=x\ntrap -- 'read -r "$n" < f' USR1\n${guard}\nkill -USR1 $$\n${use}`,
    `x="$T"\nc='x="$T"'\ntrap 'trap '\\''e\\val "$c"'\\'' DEBUG' USR1\nkill -USR1 $$\n${guard}\n${use}`,
    `x="$T"\nc='trap "x=\\$T" DEBUG'\neval "$c"\n${guard}\n${use}`,
    `x="$T"\nc='f() { x="$T"; }'\nsource /dev/stdin <<< "$c"\n${guard}\nf\n${use}`,
    `cat > lib.sh <<'EOF'\ntrap 'x="$T"' USR1\nEOF\n. ./lib.sh\nx="$T"\n${guard}\nkill -USR1 $$\n${use}`,
    `x="$T"\nsource ./lib.sh\n${guard}\nf\n${use}`,
    `PS4='$((T))'\nx="$T"\n${guard}\nset -x\n:\n${use}`,
    `x="$T"\n${guard}\nexport PS4='$((T))'\nset -x\n:\n${use}`,
    // A second name for the tested one, and an alias.
    `declare -n r=x\nx="$T"\n${guard}\nr="$T"\n${use}`,
    `typeset -gn r=x\nx="$T"\n${guard}\nr="$T"\n${use}`,
    `declare -{n,g} r=x\nx="$T"\n${guard}\nr="$T"\n${use}`,
    `o=-n\nx="$T"\n${guard}\ndeclare $o r=x\nr="$T"\n${use}`,
    `f() { local -n r=$1; r="$T"; }\nx="$T"\n${guard}\nf x\n${use}`,
    `shopt -s expand_aliases\nBASH_ALIASES[w]='x="$T"'\nx="$T"\n${guard}\nw\n${use}`,
    `x="$T"\nc='x="$T"'\n${guard}\nmapfile -t -c 1 -C 'eval "$c";:' lines < f\n${use}`,
  ]);
  await accepts(t, [
    `x="$T"\ntrap 'rm -rf "$dir"' EXIT\n${guard}\n${use}`,
    `x="$T"\ntrap 'code=$?; if [ "$code" -ne 0 ]; then echo "failed: $code" >&2; fi; exit "$code"' EXIT\n${guard}\n${use}`,
    `x="$T"\ncleanup() { rm -f out; }\ntrap cleanup EXIT INT\n${guard}\n${use}`,
    `x="$T"\nmapfile -t lines < f\n${guard}\n${use}`,
    `set -x\nx="$T"\n${guard}\n${use}`,
  ]);
});

test('actions/expression-dataflow accepts a fixed number where a digit test fails', async (t) => {
  const [number, use] = [NUMBER, USE].map((text) => text.replace('T', 'x'));
  await accepts(t, [
    `x="$T"\nif ! ${number}; then x=30; fi\n${use}\n(( x > 3 ))`,
    `x="$T"\nif [[ -z $x || ! $x =~ ^[0-9]+$ ]]; then\n  echo no\n  x="30"\nfi\n${use}`,
    `x="$T"\n${number} || x=30\n${use}`,
  ]);
  await reports(t, [
    `x="$T"\nif ! ${number}; then y=30; fi\n${use}`,
    `x="$T"\nif ! ${number}; then x=$x; fi\n${use}`,
    `x="$T"\nif ! ${number}; then [ -z "$A" ] || x=30; fi\n${use}`,
    `x="$T"\nif ${number}; then x=30; fi\n${use}`,
    `x="$T"\nif ! ${number}; then x=30; else x="$T"; fi\n${use}`,
    `x="$T"\nif ! ${number}; then x=30 true; fi\n${use}`,
    `x="$T"\nif ! ${number}; then ( x=30 ); fi\n${use}`,
    `x="$T"\nif ! ${number}; then x=30; fi | cat\n${use}`,
    `x="$T"\n${number} || x=30 | cat\n${use}`,
    `x="$T"\n${number} && x=30\n${use}`,
    `x="$T"\n${number} || x=30\nread -r x < f\n${use}`,
    `x="$T"\n${number} && read -r x < f || x=30\n${use}`,
  ]);
});

test('actions/expression-dataflow does not lower a name that ${NAME:=word} leaves as it is', () => {
  const taint = ['T', 'U'].map((name) => ({ name, sourceEnv: name }));
  for (const script of [
    '[[ $U =~ ^[0-9]+$ ]]\n: "${T:=$U}"\n[[ $(( $T )) -eq 1 ]]',
    '[[ $U =~ ^[0-9]+$ ]] || exit 1\n: "${T:=$U}"\n[[ $(( $T )) -eq 1 ]]',
    '[[ $T =~ ^[0-9]*$ ]] || exit 1\n: "${T:=$U}"\n[[ $(( $T )) -eq 1 ]]',
  ]) assert.equal(analyzeShellTaint(script, taint).events.length, 1, script);
});

test('actions/expression-dataflow moves the arguments that shift moves', async (t) => {
  await reports(t, [
    'set -- a "$T"\nshift\neval "$1"',
    'set -- a b "$T"\nshift 2\neval "$1"',
    'set -- a "$T"\nshift\neval "$@"',
    'bash -c \'shift; eval "$1"\' _ a "$T"',
  ]);
  await accepts(t, [
    'set -- "$T" "echo ok"\nshift\neval "$1"',
    'set -- "$T" echo ok\nshift\n"$@"',
    'bash -c \'shift; "$@"\' _ "$T" echo ok',
    'bash -c \'mode=$1; shift; "$@"\' _ "$T" echo ok',
    'bash -c \'shift 2; "$@"\' _ fixed "$T" echo ok',
    'set -- "$T"\nshift\neval "${1:-echo empty}"',
    'bash -c \'shift; eval "${1:-echo empty}"\' _ "$T"',
    'set -- "$T"\nshift\necho $1',
    'bash -c \'if [ -n "$1" ]; then shift; fi; "$@"\' _ "$T" echo ok',
    'bash -c \'{ shift; "$@"; }\' _ "$T" echo ok',
  ]);
});

test('actions/expression-dataflow keeps what a subshell stores inside of it', async (t) => {
  await reports(t, [
    '( set -- "$T"; eval "$1" )',
    '( printf -v x %s "$T"; ( : ); eval "$x" )',
    '{ printf -v x %s "$T"; }\neval "$x"',
    'printf -v x %s "$T"\n( printf -v x %s a )\neval "$x"',
  ]);
  await accepts(t, [
    '( set -- "$T" )\neval "$1"',
    '( printf -v x %s "$T" )\neval "${x:-echo a}"',
    '( : "${x:=$T}" )\neval "${x:-echo a}"',
    'echo a | { printf -v x %s "$T"; }\neval "${x:-echo a}"',
    '{ printf -v x %s "$T"; } | cat\neval "${x:-echo a}"',
    'printf -v x %s "$T" &\neval "${x:-echo a}"',
    'echo a | while read -r y; do printf -v x %s "$T"; done\neval "${x:-echo a}"',
  ]);
});

test('actions/expression-dataflow knows that ${NAME:=word} leaves a set name', async (t) => {
  await reports(t, [
    'x=\n: "${x:=$T}"\neval "$x"',
    'x=a\nunset x\n: "${x:=$T}"\neval "$x"',
    'if [ -n "$A" ]; then x=a; fi\n: "${x:=$T}"\neval "$x"',
    'c="trap x= USR1"\neval "$c"\nx="echo a"\nkill -USR1 $$\n: "${x:=$T}"\neval "$x"',
  ]);
  await accepts(t, [
    'x="echo a"\n: "${x:=$T}"\neval "$x"',
    'x=\n: "${x=$T}"\neval "${x:-echo a}"',
    'x=a\n: "${x:=$T}"\necho $x',
    'x=\n: "${x=$T}"\necho $x',
  ]);
});

test('actions/expression-dataflow does not let printf -v or a subshell clear other text', async (t) => {
  await reports(t, [
    'x="$T"\nprintf -v x %s a\nread -r x < f\neval "$x"',
    'x="$T"\nprintf -v x %s "$T"\nprintf -v x %s a\nread -r x < f\neval "$x"',
    '( printf -v x %s "$T"; x="$T" )\nread -r x < f\neval "$x"',
  ]);
});

test('actions/expression-dataflow reads the script that trap runs later', async (t) => {
  await reports(t, ['trap \'eval "$T"\' EXIT', 'trap -- \'bash -c "$T"\' EXIT', 'trap \'rm -rf $T\' EXIT']);
  await accepts(t, ['trap \'rm -rf "$T"\' EXIT', 'trap - EXIT', 'trap \'eval "$x"\' EXIT']);
});

test('actions/expression-dataflow accepts a here-document that is only counted', async (t) => {
  await accepts(t, [
    'n=$(wc -l <<EOF\n$T\nEOF\n)\ntar $n',
    'tar $(wc -l <<EOF\n$T\nEOF\n)',
    'exit $(cat <<EOF | grep -c a\n$T\nEOF\n)',
    'echo a > "$(sha256sum <<EOF\n$T\nEOF\n)"',
  ]);
  await reports(t, [
    'tar $(cat <<EOF | sort\n$T\nEOF\n)',
    'n=$(wc -l <<EOF; echo "$T"\n$T\nEOF\n)\ntar $n',
    'tar $(wc -l <<EOF; cat <<EOF\n$T\nEOF\n$T\nEOF\n)',
    'n=$(bash <<EOF\n$T\nEOF\n)',
  ]);
});

test('actions/expression-dataflow follows a script file through a variable with one fixed value', async (t) => {
  const known = (rest, value = './f.sh') => `file=${value}\n${rest}`;
  await reports(t, [
    ...['"$file"', '$file', '. "$file"', 'source "$file"', 'bash "$file"', 'chmod +x "$file"\n"$file"', 'cat "$file" | bash'].map((run) => known(`echo "$T" > f.sh\n${run}`)),
    ...['./f.sh', 'bash f.sh', '"$file"', 'bash "${file#./}"'].map((run) => known(`echo "$T" > "$file"\n${run}`)),
    // These two read the file in this folder. A slash in front runs it.
    ...['. "$file"', 'bash "$file"', '"./$file"', './f.sh'].map((run) => known(`echo "$T" > "$file"\n${run}`, 'f.sh')),
    'dir=./x\necho "$T" > x/f.sh\n"$dir/f.sh"',
    'dir=x\nfile=f.sh\necho "$T" > "$dir/$file"\nbash ./x/f.sh',
    known('echo \'eval "$T"\' > f.sh\nbash "$file"'),
    known('x=$(echo "$T" > "$file")\n./f.sh'),
    // The value is known in only one of the two places.
    known('x=$(echo "$T" > "$file")\neval "$CODE"\n"$file"'),
    known('w() { echo "$T" > "$file"; }\nw\n"$file"\neval "$CODE"'),
    known('echo "$T" > "$file"\neval \'bash "$file"\''),
    // The value is not known, so the name stands for itself.
    ...['read -r file', 'for file in *.sh; do :; done', '[ -f f.sh ] && file=f.sh', 'if [ -f f.sh ]; then file=f.sh; fi', '(file=f.sh)', 'file=f.sh | cat', 'g() { file=f.sh; }\ng', 'file=f.sh true', 'eval "$CODE"\nfile=f.sh', 'file=\n: "${file:=./f.sh}"'].map((first) => `${first}\necho "$T" > "$file"\n"$file"`),
    // Another PATH can hold this folder.
    'PATH=.:$PATH\nfile=f.sh\necho "$T" > "$file"\n"$file"',
  ]);
  await accepts(t, [
    // Looked up on PATH.
    known('echo "$T" > "$file"\n"$file"', 'f.sh'),
    known('echo "$T" > "$dir$file"\n"$dir$file"', 'f.sh\ndir=x'),
    known('echo "$T" > f.sh\nbash "$file"', './g.sh'),
    known('echo "$T" > "$file"\necho ok > ./f.sh\n"$file"'),
    known('echo "$T" > f.sh\necho ok > "$file"\n./f.sh'),
    known('echo "$T" > "${file%.sh}"\n./f.sh'),
    known('echo "$T" > "${file%.sh}.txt"\n./f.sh'),
  ]);
});

test('actions/expression-dataflow says how the text reaches the shell', async (t) => {
  for (const [script, message] of [
    ['echo "$T" | bash', /"T" is in the output of a command that bash runs as code/],
    ['echo "$T" > fixture.sh\n./fixture.sh', /"T" is written to "\.\/fixture\.sh", which the shell runs as code/],
    ['value="$T"\necho "$value" > fixture.sh\n./fixture.sh', /"T" is written to "\.\/fixture\.sh", which the shell runs as code/],
    ['echo "$T" > fixture.sh\nsudo "$PWD/fixture.sh"', /"T" is written to "\$PWD\/fixture\.sh", which the shell runs as code/],
    // A name with other characters is left out.
    ['echo "$T" > "./[a](b).sh"\n"./[a](b).sh"', /"T" is written to a script file, which the shell runs as code/],
    ['d=/tmp/a\necho "$T" > "${d}_run.sh"\n"${d}_run.sh"', /"T" is written to a script file, which the shell runs as code/],
    ['file=./f.sh\necho "$T" > f.sh\n"$file"', /"T" is written to "\$file", which the shell runs as code/],
    // A baseline knows a finding by its message, so the one from before stays.
    ['echo "$T" > fixture.sh\nbash fixture.sh', /"T" is in the output of a command that bash runs as code/],
    ['source <(echo "$T")', /"T" is in the output of a command that source runs as code/],
    ['trap "$T" EXIT', /"T" is part of the command that trap runs later/],
    ['(( T ))', /"T" is expanded in a shell test construct or in arithmetic/],
  ]) {
    const [finding] = byRule(await scanTree(t, { [WORKFLOW]: workflow(script) }), 'actions/expression-dataflow');
    assert.match(finding.message, message, script);
  }
});

test('actions/expression-dataflow reports untrusted text in inline code of other programs', async (t) => {
  await reports(t, [
    'python3 -c "$T"',
    'python -c "print(\'$T\')"',
    '/usr/bin/python3.12 -Ic "$T"',
    'python3 -W ignore -X utf8 -c "$T"',
    'python3 -c"$T"',
    'python3 -Wonce -c "$T"',
    'python3 -Ximporttime -c "$T"',
    'python3 $OPTS -c "$T"',
    'sudo env A=b python3 -c "$T"',
    'x="$T"\npython3 -c "$x"',
    'python3 -c "$(echo "$T")"',
    'n=$(python3 -c "$T")',
    'bash -c \'python3 -c "$T"\'',
    'cmd=(python3 -c "$T")\n"${cmd[@]}"',
    'perl -e "$T"',
    'perl -lane "$T" file',
    'perl -i.bak -pe "s/a/$T/" file',
    'perl -e 1 -e "$T"',
    'ruby -e "$T"',
    'ruby -rjson -ne "$T"',
    'node -e "$T"',
    'node --eval "$T"',
    'node --eval="$T"',
    'node -r ./a.js -p "$T"',
    'node --input-type=module -e "$T"',
    'bun -e "$T"',
    'deno eval "$T"',
    'php -r "$T"',
    'php -d a=b -r "$T"',
    'Rscript -e "$T"',
    'lua -e "$T"',
    'osascript -l JavaScript -e "$T"',
    'awk "$T" file',
    'awk -F, "/$T/ { print }" file',
    'awk -v a=b -- "$T" file',
    'gawk -e "$T" file',
  ]);
  await accepts(t, [
    'python3 script.py "$T"',
    'python3 script.py -c "$T"',
    'python3 - -c "$T" < a.py',
    'python3 -mtool -c "$T"',
    'python3 "$DIR/script.py" -c "$T"',
    'python3 -m tool -c "$T"',
    'python3 -c "import sys; print(sys.argv[1])" "$T"',
    'python3 -c \'import os; print(os.environ["T"])\'',
    'python3 -c "print(1)" -c "$T"',
    'perl -e "print 1" -- "$T"',
    'perl script.pl -e "$T"',
    'ruby script.rb -e "$T"',
    'node script.js -e "$T"',
    'node -e "console.log(process.argv[1])" -- "$T"',
    'deno run a.ts "$T"',
    'php script.php -r "$T"',
    'php -r "echo 1;" -- "$T"',
    'awk -v a="$T" "{ print a }" file',
    'awk "{ print }" "$T"',
    'awk -f a.awk "$T"',
    'gawk --file=a.awk "$T"',
    'echo python3 -c "$T"',
    // Only a number is left of the text.
    'n=$(echo "$T" | wc -c)\npython3 -c "print($n)"',
    '[[ $T =~ ^[0-9]+$ ]] || exit 1\npython3 -c "print($T)"',
  ]);
});

test('actions/expression-dataflow reports text that a program can read as an option behind its inline code', async (t) => {
  await reports(t, [
    'node -e "console.log(process.argv[1])" "$T"',
    'node --eval="run()" "$T"',
    'node -p "1" --no-warnings "$T"',
    'node -e "run()" "${T}.txt"',
    'node -e "run()" "$OTHER" "$T"',
    'p=--no-warnings\nnode -e "run()" "$p" "$T"',
    'p=\nnode -e "run()" $p "$T"',
    'bun -e "run()" "$T"',
    'perl -e "print 1" "$T"',
    'perl -pe "s/a/b/" "$T"',
    'perl -e 1 -I lib "$T"',
    'ruby -e "print 1" "$T"',
    'php -r "echo 1;" "$T"',
    'osascript -e "return 1" "$T"',
    'lua -e "print(1)" "$T"',
    'lua -e "print(1)" -- "$T"',
    'cmd=(node -e "run()" "$T")\n"${cmd[@]}"',
    'node -e "run()" "$(echo "$T")"',
    'node -e "run()" $(echo "$T")',
    'perl -ne "print" -- "$T"',
    'perl -i.bak -pe "s/a/b/" first "./$T"',
    'perl -n -e "print" -- "$(echo "$T")"',
    'perl -a -e "print" -- "$T"',
    'perl -F: -e "print" -- "$T"',
    'perl -e "while (<>) { print }" -- "$T"',
    'Rscript -e "f()" "$T" "$OTHER"',
  ]);
  await accepts(t, [
    'node -e "run()" first "$T"',
    'p=package.json\nnode -e "run()" "$p" "$T"',
    'p=--\nnode -e "run()" "$p" "$T"',
    'p=\nnode -e "run()" "$p" "$T"',
    'node -e "run()" "" "$T"',
    'cmd=(node -e "run()" "" "$T")\n"${cmd[@]}"',
    'node -e "run()" "title: $T"',
    'node -e "run()" -- "$T"',
    'ruby -e "print 1" -- "$T"',
    'node -e "run()" -- "$(echo "$T")"',
    'node -e "run()" "title $(echo "$T")"',
    'node -e "run()" "$(echo "$T" | wc -c)"',
    'perl -e "print 1" -- "$T"',
    'perl -e "while (<<>>) { print }" -- "$T"',
    'perl -e "print \\$ENV{T}" -- fixed.txt',
    'osascript -e "return 1" -- "$T"',
    'perl -e "print 1" - "$T"',
    'lua -e "print(1)" script.lua "$T"',
    'lua -e "print(1)" -- script.lua "$T"',
    'python3 -c "print(1)" "$T"',
    'deno eval "run()" "$T"',
    'Rscript -e "1" "$T"',
    'n=$(echo "$T" | wc -c)\nnode -e "run()" "$n"',
    'cmd=(node -e "run()" -- "$T")\n"${cmd[@]}"',
  ]);
  const messages = [];
  for (const script of ['node -e "run()" "$T"', 'lua -e "print(1)" "$T"', 'perl -ne "print" -- "$T"', 'x="$T"\nnode -e "run()" "$x"']) {
    const [finding] = byRule(await scanTree(t, { [WORKFLOW]: workflow(script) }), 'actions/expression-dataflow');
    messages.push(finding.message);
  }
  assert.match(messages[0], /node can read step env variable "T" as one of its own options.*Put -- in front/);
  assert.match(messages[1], /lua runs the first argument.*os\.getenv/);
  assert.match(messages[2], /perl .*as a command.*step env variable "T"\. Read the value with %ENV/);
  assert.match(messages[3], /shell variable "x", a copy of step env variable "T", as one of its own options/);
});

test('actions/expression-dataflow names the program that runs the text', async (t) => {
  const result = await scanTree(t, { [WORKFLOW]: workflow('python3 -c "$T"') });
  const [finding] = byRule(result, 'actions/expression-dataflow');
  assert.match(finding.message, /"T" is part of the code that python3 gets on its command line/);
});

test('actions/expression-dataflow reads a long group of options in a short time', async (t) => {
  const zeros = '0'.repeat(20_000);
  const started = cpuNow();
  await accepts(t, [`perl -${zeros}x a.txt "$T"`, `ruby -${zeros}x a.txt "$T"`, `perl -l${zeros}x a.txt "$T"`]);
  await reports(t, [`perl -${zeros}e "$T"`, `ruby -${zeros}e "$T"`]);
  assert.ok(cpuNow() - started < 10_000);
});

test('actions/expression-dataflow keeps an emptied script file when the shell starts with noclobber', async (t) => {
  const script = 'echo "$T" > f.sh\n: > f.sh || true\nbash f.sh';
  for (const shell of ['bash -C {0}', 'bash -eC {0}', 'bash -o noclobber {0}', 'env SHELLOPTS=noclobber bash {0}']) await reports(t, [script], { shell });
  for (const shell of [null, 'bash', 'bash -e {0}', 'bash --noprofile --norc -eo pipefail {0}']) await accepts(t, [script], { shell });
  const scan = async (text) => byRule(await scanTree(t, { [WORKFLOW]: text }), 'actions/expression-dataflow').length;
  const base = workflow(script);
  const atWorkflow = (value) => base.replace('jobs:', `env:\n  SHELLOPTS: ${value}\njobs:`);
  assert.equal(await scan(base.replace('      - env:', '      - env:\n          SHELLOPTS: noclobber')), 1);
  assert.equal(await scan(base.replace('    steps:', '    env:\n      SHELLOPTS: errexit:noclobber\n    steps:')), 1);
  assert.equal(await scan(atWorkflow('noclobber')), 1);
  assert.equal(await scan(atWorkflow('${{ vars.SHELL_OPTIONS }}')), 1);
  assert.equal(await scan(atWorkflow('pipefail')), 0);
  assert.equal(await scan(base.replace('jobs:', 'defaults:\n  run:\n    shell: bash -C {0}\njobs:')), 1);
});

// Bash 5.2 on Ubuntu 24.04 ran the text in every script of the first lists below, and in none of the second ones.
const heldBy = (script) => analyzeShellTaint(script, [{ name: 'T', sourceEnv: 'T' }], { shell: 'bash' }).events.length;
const runs = (scripts) => { for (const script of scripts) assert.ok(heldBy(script) > 0, script); };
const runsNot = (scripts) => { for (const script of scripts) assert.equal(heldBy(script), 0, script); };

test('text in a file is followed when a program copies the file', () => {
  const file = 'echo "$T" > a.txt; ';
  runs([
    'cat a.txt > f.sh', 'cat a.txt >> f.sh', 'cat -- a.txt > f.sh', "echo 'echo hi' > h.sh; cat h.sh a.txt > f.sh", 'cat a.txt | tee f.sh >/dev/null', "sed 's/zz/y/' a.txt > f.sh", 'sed -n 1p a.txt > f.sh', 'head -n 5 a.txt > f.sh', 'tail -n +1 a.txt > f.sh', 'sort a.txt > f.sh',
    'grep touch a.txt > f.sh', "awk '{print}' a.txt > f.sh", 'cp a.txt f.sh', 'install -m 444 a.txt f.sh', 'mv a.txt f.sh', 'ln -s a.txt f.sh',
  ].map((copy) => `${file}${copy}; bash f.sh`));
  runs(['printf "%s" "$T" | tee f.sh; X=$(sed s/x/y/ f.sh); echo "$X" > f.sh; bash f.sh']);
  runs([`${file}X=$(cat a.txt); eval "$X"`, `${file}eval "$(sed 's/zz/y/' a.txt)"`, `${file}bash <(cat a.txt)`]);
  runs(['cat a.sh > f.sh', 'cp a.sh f.sh'].map((copy) => `echo 'eval "$T"' > a.sh; ${copy}; bash f.sh`));
  // A script with fixed text that names T, in the files of the copy.
  const script = `echo 'eval $T' > a; echo 'echo hi' > h; `;
  runs(['cat h a > f.sh', 'cat a h > f.sh', 'sed "s/zz/y/" a > f.sh', 'head -n 5 a > f.sh', 'grep -v "^#" a > f.sh', 'cat a >> f.sh', 'cat < a > f.sh', 'cat a | tee f.sh', 'cat a | sudo tee f.sh > /dev/null', 'cat h a | grep -v "^#" > f.sh', `echo 'eval "$T"' | tee f.sh`, 'tee f.sh < a'].map((copy) => `${script}${copy}; bash f.sh`));
  runsNot(['cat h > f.sh', 'cat a | wc -l > f.sh', 'cat a; cat h | tee f.sh', 'cat a > g.sh; cat h > f.sh', 'cat h h > f.sh'].map((copy) => `${script}${copy}; bash f.sh`));
  // A copy that may not run or not work leaves the old text.
  const safe = `echo 'eval $T' > f.sh; echo 'ls' > h; `;
  runs(['if [ -f nope ]; then cat h > f.sh; fi', 'test -f f.sh || cat h > f.sh', 'false && cat h > f.sh', 'set -C; cat h > f.sh', 'cat h >> f.sh', 'if x; then cp h f.sh; fi', 'x || cp h f.sh', 'for i in $L; do cat h > f.sh; done', 'cat h | grep x > g.sh'].map((copy) => `${safe}${copy}; bash f.sh`));
  runsNot(['cat h > f.sh', 'cp h f.sh'].map((copy) => `${safe}${copy}; bash f.sh`));
  // These keep a file that is there.
  runs(['rsync -a --ignore-existing h f.sh', 'rsync -au h f.sh', 'rsync -an h f.sh', 'cp -n h f.sh', 'cp -u h f.sh', 'mv -n h f.sh'].map((copy) => `${safe}${copy}; bash f.sh`));
  // Fixed text in the place of a file with the value.
  const tainted = `echo "$T" > f.sh; echo 'ls' > h; `;
  runsNot(['cp h f.sh', 'mv h f.sh', 'cat h > f.sh', 'cat h h > f.sh'].map((copy) => `${tainted}${copy}; bash f.sh`));
  runs(['cat other > f.sh', 'cat h other > f.sh', 'x && cp h f.sh', 'cp -n h f.sh', 'cat h >> f.sh', 'x && echo ls > k; cp k f.sh', '(echo ls > k); mv k f.sh', 'rm -f h; cp h f.sh', 'x && rm h; cp h f.sh', 'mv h k; cp h f.sh', 'cp h f.sh; echo "$T" >> f.sh'].map((copy) => `${tainted}${copy}; bash f.sh`));
  runs(['cp() { :; }; cp h f.sh; bash f.sh', 'if x; then cp() { :; }; fi; cp h f.sh; bash f.sh', `echo 'eval "$T"' > h; cat h > f.sh; bash < f.sh`, `echo 'eval "$T"' > h; cp h f.sh; bash < f.sh`].map((rest) => tainted + rest));
  runsNot([`echo "$T" > f.sh; echo 'ls' > h; mkdir d; cp f.sh d/; cp h d/f.sh; bash d/f.sh`]);
  // A here-document takes the place of the pipe.
  runs(["echo hi | tee f.sh <<'EOF'\neval $T\nEOF\nbash f.sh"]);
  runsNot(["echo 'eval $T' | tee f.sh <<'EOF'\nls\nEOF\nbash f.sh"]);
  runsNot([
    `${file}cat a.txt > f.sh; echo 'echo hi' > f.sh; bash f.sh`, `${file}wc -c a.txt > f.sh; bash f.sh`, `echo "$T" > a.txt; echo 'echo hi' > a.txt; cat a.txt > f.sh; bash f.sh`, `${file}cat other.txt > f.sh; bash f.sh`,
    `${file}cat a.txt > /dev/null; echo 'echo hi' > f.sh; bash f.sh`, `${file}cat a.txt; cat a.txt >> "$GITHUB_STEP_SUMMARY"`, `echo 'echo "$T"' > a.sh; cat a.sh > f.sh; bash f.sh`,
  ]);
});

test('a copy into a folder keeps the name of the file', () => {
  const file = 'mkdir d; echo "echo $T" > f.sh; ';
  runs([
    'cp f.sh d/; bash d/f.sh', 'cp f.sh d; bash d/f.sh', 'mv f.sh d/; bash d/f.sh', "echo 'echo hi' > g.sh; cp f.sh g.sh d/; bash d/f.sh", "echo 'echo hi' > g.sh; cp g.sh f.sh d; bash d/f.sh", 'cp f.sh d/ && cd d && bash f.sh',
    'cp f.sh d/; chmod +x d/f.sh; ./d/f.sh', 'cp f.sh "$PWD/d/"; bash "$PWD/d/f.sh"', 'install -m 755 f.sh d/; ./d/f.sh', 'cp f.sh d/; cd d; cp f.sh ..; cd ..; bash f.sh',
  ].map((rest) => file + rest));
  runsNot(["cp f.sh d/; echo 'echo hi' > d/f.sh; bash d/f.sh", "echo 'echo hi' > d/g.sh; cp f.sh d/; bash d/g.sh", "cp f.sh d/x.sh; echo 'echo hi' > d/f.sh; bash d/f.sh", 'cp f.sh d/; cat d/f.sh'].map((rest) => file + rest));
});

test('a copied folder and a name with a star bring their files along', () => {
  const file = 'mkdir s d; echo "echo $T" > s/f.sh; ';
  runs([
    'cp -r s d; bash d/s/f.sh', 'cp -r s e; bash e/f.sh', 'cp -r s/ d/; bash d/s/f.sh', 'cp -R s/. d; bash d/f.sh', 'cp -r s/* d/; bash d/f.sh', 'cp -a s/. d/; bash d/f.sh', 'cp --recursive ./s ./e; bash e/f.sh', 'cp -r "$PWD/s" "$PWD/e"; bash e/f.sh', 'cp s/*.sh d/; bash d/f.sh', 'cp s/f.* d; bash d/f.sh',
    'cp s/?.sh d/; bash d/f.sh', 'cp s/[a-g].sh d/; bash d/f.sh', 'cp */f.sh d/; bash d/f.sh', 'cp -t d s/f.sh; bash d/f.sh', 'cp --target-directory=d s/f.sh; bash d/f.sh', 'cp -r -t d s; bash d/s/f.sh', 'install -t d s/f.sh; bash d/f.sh', 'mv s e; bash e/f.sh', 'mv s/*.sh d/; bash d/f.sh', 'ln -s "$PWD/s" e; bash e/f.sh', 'rsync -a s/ d/; bash d/f.sh', 'rsync -a s d/; bash d/s/f.sh',
    'cd s; cp -r . ../d; cd ..; bash d/f.sh', 'cd s; cp *.sh ../d/; cd ..; bash d/f.sh', 'mkdir s/u; cp s/f.sh s/u/; cp -r s e; bash e/u/f.sh', 'mkdir s/u; cp s/f.sh s/u/g.sh; cp -r s/* d/; bash d/u/g.sh',
  ].map((rest) => file + rest));
  runs([`mkdir s; echo 'eval "$T"' > s/f.sh; cp -r s e; bash e/f.sh`, `mkdir s d; echo 'eval "$T"' > s/f.sh; cp s/*.sh d/; bash d/f.sh`]);
  runsNot([
    'cp s d; bash d/f.sh', 'cp s/*.txt d/; bash d/f.sh', "cp -r s e; echo 'echo hi' > e/f.sh; bash e/f.sh", "echo 'echo hi' > d/g.sh; cp -r s d; bash d/g.sh", "echo 'echo hi' > s/g.sh; cp -r s e; bash e/g.sh", 'cp -r s e; cat e/f.sh', 'mkdir s/u; cp s/f.sh s/u/g.sh; cp s/* d/; bash d/u/g.sh', 'cp s/f*x.sh d/; bash d/f.sh',
  ].map((rest) => file + rest));
  runsNot([`mkdir s; echo 'echo "$T"' > s/f.sh; cp -r s e; bash e/f.sh`]);
});

test('a long list of copies does not end the reading of a script', () => {
  const files = (count) => Array.from({ length: count }, (_, index) => `echo hi > s/f${index}\n`).join('');
  const lines = (count, line) => Array.from({ length: count }, (_, index) => `${line(index)}\n`).join('');
  for (const script of [
    files(20) + lines(50, (index) => `cp -r s d${index}`), files(40) + lines(35, (index) => `cp -r s d${index}`), files(10) + lines(200, (index) => `cp -r s d${index}`), files(100) + lines(30, (index) => `cp s/*.sh d${index}/`),
    lines(300, () => 'echo hi > f.tmp\nmv f.tmp f'), files(30) + lines(60, (index) => `(cp -r s d${index})`), files(10) + 'cp -r s s/t\n'.repeat(200),
  ]) {
    for (const [end, count] of [['eval "$T"', 1], ['echo "done: $T"', 0], [`echo 'eval $T' > r.sh\ncp -r s x\ncp x/f1 other\nbash r.sh`, 1]]) {
      const { events, diagnostics } = analyzeShellTaint(script + end, [{ name: 'T', sourceEnv: 'T' }], { shell: 'bash' });
      assert.equal(events.length, count, `${script.slice(-40)}${end}`);
      assert.deepEqual(diagnostics, []);
    }
  }
});

test('a program that only starts another one does not hide it', () => {
  const file = 'echo "echo $T" > f.sh; chmod +x f.sh; ';
  runs([
    'timeout 5 ./f.sh', 'timeout 5 bash f.sh', 'timeout -k 5 5 bash f.sh', 'timeout --signal=KILL 5s bash f.sh', 'timeout --foreground 5 sh f.sh', 'nohup ./f.sh', 'nohup bash f.sh > out.log 2>&1 & wait', 'setsid ./f.sh; sleep 1', 'stdbuf -oL -eL bash f.sh', 'echo x | xargs ./f.sh', 'echo x | xargs -n1 bash f.sh', 'echo x | xargs -rn 1 bash f.sh',
    'if timeout 5 ./f.sh; then echo ok; fi',
  ].map((rest) => file + rest));
  runs([
    'timeout 5 bash -c "echo $T"', "timeout 5 bash -c 'eval \"$T\"'", 'timeout -k 1 5 bash -c "echo $T"', 'timeout "$LIMIT" bash -c "echo $T"', 'timeout $((60 * 5)) bash -c "echo $T"', 'nohup sh -c "echo $T" > out.log 2>&1 & wait', 'stdbuf -oL bash -c "echo $T"', 'timeout 5 python3 -c "print(\'$T\')"',
    'echo "$T" | timeout 5 bash', 'timeout 5 bash <<< "$T"', 'timeout 5 $T', 'timeout 5 "$T"', 'env timeout 5 bash -c "echo $T"', 'timeout 5 timeout 4 bash -c "echo $T"', 'timeout 60 bash -c "until echo $T; do sleep 1; done"',
    'echo x | xargs -I{} bash -c "echo {} $T"', 'echo x | xargs -r -n 1 -P 4 sh -c "echo $T"', 'echo x | xargs -0rn 1 bash -c "echo $T"', 'echo x | xargs -rI {} bash -c "echo $T {}"', 'echo x | xargs -rn1 bash -c "echo $T"', "echo x | xargs -d '\\n' bash -c \"echo $T\"", 'echo x | xargs env A=1 bash -c "echo $T"', 'echo x | xargs timeout 5 bash -c "echo $T"', 'find . -maxdepth 0 -exec sh -c "echo $T" \\;',
  ]);
  runsNot([
    'timeout 5 bash -c \'echo "$T"\'', 'timeout 60 bash -c \'until echo "$T"; do sleep 1; done\'', 'timeout 5 echo "$T"', 'timeout "$T" echo hi', 'timeout 5 bash -c \'echo "$1"\' _ "$T"', 'nohup echo "$T" > out.log 2>&1 & wait', `${file}timeout 5 cat f.sh`, `${file}echo f.sh | xargs cat`, 'echo \'echo hi\' > f.sh; timeout 5 bash f.sh "$T"',
    'echo x | xargs bash -c \'echo "$T"\'', 'echo "$T" | xargs echo', 'echo "$T" | xargs -I{} echo {}', 'find . -maxdepth 0 -exec sh -c \'echo "$1"\' _ "$T" \\;', 'find . -name "$T" -exec bash -c \'echo hi\' \\;', 'find . -maxdepth 0 -exec echo "$T" \\;',
  ]);
});

test('printf with a fixed format is read as the text that it writes', () => {
  runs([
    `printf 'eval %s\\n' '$T' > f.sh`, `printf 'eval "%s"\\n' '$T' > f.sh`, `printf '%s %s\\n' eval '$T' > f.sh`, `printf '#!/bin/bash\\n%s\\n' 'eval "$T"' > f.sh`, `printf '%s\\n' '#!/bin/bash' 'set -e' 'eval "$T"' > f.sh`, `printf 'echo 100%%\\neval "$T"\\n' > f.sh`, `printf 'echo %s\\n' "$T" > f.sh`,
  ].map((write) => `${write}; bash f.sh`));
  runsNot([`printf 'echo "%s"\\n' '$T' > f.sh`, `printf '%s\\n' '#!/bin/bash' 'set -e' 'echo "$T"' > f.sh`, `printf 'echo %q\\n' "$T" > f.sh`, `printf 'A="%s"\\n' '$T' > f.sh`].map((write) => `${write}; bash f.sh`));
});

test('a file with a name from a variable is emptied like any other', () => {
  const file = 'file=f.sh; echo "$T" > "$file"; ';
  runsNot([': > "$file"; bash "$file"', ': > "$file"; echo \'echo hi\' >> "$file"; bash "$file"', ': > f.sh; bash f.sh', ': > f.sh; echo "build & test"; grep "a & b" x.txt; bash f.sh'].map((rest) => file + rest));
  runs(['set -o noclobber; : > "$file"; bash "$file"', 'file=g.sh; : > "$file"; file=f.sh; bash "$file"', 'x || : > "$file"; bash "$file"', '(file=g.sh; : > "$file"); bash "$file"', 'f() { local file=g.sh; : > "$file"; }; f; bash "$file"', 'cd x; : > "$file"; cd ..; bash "$file"', ': > "$other"; bash "$file"', `: > "$file"; echo "$T" >> "$file"; bash "$file"`].map((rest) => file + rest));
  runs(['echo "$T" > "$RANDOM"; : > "$RANDOM"; bash "$RANDOM"', `echo "$T" > f.sh; cp f.sh s.sh; echo '(sleep 1; cp s.sh f.sh) &' | bash; : > f.sh; sleep 2; bash f.sh`]);
});

test('a value that sed writes into a script file is followed', () => {
  const file = "echo 'echo x' > f.sh; ";
  runs([
    'sed -i "s|x|$T|" f.sh; bash f.sh', 'sed -i -e "s|x|$T|g" f.sh; bash f.sh', 'sed -i.bak "s|x|$T|" f.sh; bash f.sh', `sed -E -i 's|x|'"$T"'|' f.sh; bash f.sh`, 'sed "s|x|$T|" f.sh > g.sh; bash g.sh', 'sed "s|x|$T|" f.sh | bash', 'sed -i "1i $T" f.sh; bash f.sh', 'sed -i "/x/a $T" f.sh; bash f.sh',
    'sed -n "s|x|$T|p" f.sh > g.sh; bash g.sh', 'sed -i "s|x|$T|; s|y|z|" f.sh; bash f.sh', `sed -i "s|x|$(printf '%s' "$T" | sed 's/[&|]/\\\\&/g')|" f.sh; bash f.sh`,
  ].map((rest) => file + rest));
  runs(['sed -i "s|VERSION|$T|" deploy.sh; chmod +x deploy.sh; ./deploy.sh']);
  // An address stands in front of the command.
  for (const address of ['/^hosts=/', '/images:/', '/a/,/tags/', '1,/paths/', '3', '$', '\\|s/a|', '/x/!', '/a\\/s\\/b/']) {
    runs([`sed -i "${address.replaceAll('$', '\\$')}s/x/$T/" f.sh; bash f.sh`, `sed -i "${address.replaceAll('$', '\\$')}{s|a|b|;s|x|$T|}" f.sh; bash f.sh`]);
    runsNot([`sed -i "${address.replaceAll('$', '\\$')}s/$T/latest/" f.sh; bash f.sh`]);
  }
  // A backslash in front of a mark, also in double quotes.
  runs(['sed -i "s/a\\/b/$T/" f.sh; bash f.sh', 'sed -i "s|a\\|b|$T|" f.sh; bash f.sh', 'sed -i "s/a/b\\/$T/" f.sh; bash f.sh', 'sed -i "s/a\\\\/b/$T/" f.sh; bash f.sh', `sed -i 's/a\\/b/'"$T"'/' f.sh; bash f.sh`]);
  runsNot(['sed -i "s/$T\\/b/c/" f.sh; bash f.sh', 'sed -i "s/a\\/$T/c/" f.sh; bash f.sh']);
  runs(['sed "1,2a $T" a > f.sh; bash f.sh', 'sed "/x/aexport B=$T" a > f.sh; bash f.sh', 'sed -ne "s|x|$T|p" a > f.sh; bash f.sh', 'sed -i -e"s|x|$T|" f.sh; bash f.sh', `printf 's|x|%s|' "$T" > a.sed; sed -i -f a.sed f.sh; bash f.sh`]);
  runsNot(['sed -i "s/a/b/;s/$T/y/" f.sh; bash f.sh', 'sed -i "/$T/s/a/b/" f.sh; bash f.sh', 'sed -i "/$T/d;s/a/b/" f.sh; bash f.sh', "sed -i -f a.sed f.sh; bash f.sh"]);
  runsNot([
    'sed -i "s|$T|x|" f.sh; bash f.sh', 'sed "/$T/d" f.sh > g.sh; bash g.sh', 'sed -i "s|x|$T|" f.sh; cat f.sh', `sed -i 's|x|y|' f.sh; bash f.sh "$T"`, 'sed -i "s|x|$(echo "$T" | wc -c)|" f.sh; bash f.sh', 'sed -i "s|x|$T|" config.yml; bash f.sh',
  ].map((rest) => file + rest));
});
