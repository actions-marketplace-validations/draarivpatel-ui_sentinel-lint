/**
 * An injection finding is only a warning when every source in the script is known.
 * One source that is not known keeps the severity, in any spelling and at any place.
 */
import assert from 'node:assert/strict';
import test from 'node:test';
import { byRule, scanTree } from './helpers.mjs';

const SCRIPT = 'actions/script-injection';
const DATAFLOW = 'actions/expression-dataflow';
const ENV_FILE = 'actions/env-file-injection';
const GITHUB_SCRIPT = 'actions/github-script-injection';
const INJECTIONS = [SCRIPT, DATAFLOW, ENV_FILE, GITHUB_SCRIPT];
const INPUT = '${{ inputs.tag }}';
const TITLE = '${{ github.event.pull_request.title }}';
const OUTPUT = '${{ steps.meta.outputs.title }}';

/**
 * A job for each step. The input is in A, a fixed text in C. The text that is not known is in B, where `where`
 * says. "file" stands for an earlier step that writes B to GITHUB_ENV.
 */
function workflow(steps, { where = 'step', value = OUTPUT, matrix = '["x", "y"]' } = {}) {
  const line = `B: ${value}`;
  const jobs = steps.map(({ script, shell = 'bash', isJavaScript = false }, index) => {
    const code = script.replace(/\n/g, `\n${' '.repeat(12)}`);
    const body = isJavaScript ? `        uses: actions/github-script@v7\n        with:\n          script: |\n            ${code}\n` : `        shell: ${shell}\n        run: |\n            ${code}\n`;
    return `  j${index}:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        os: [linux, mac]\n        list: ${matrix}\n${where === 'job' ? `    env:\n      ${line}\n` : ''}    steps:\n      - id: meta\n        run: ./meta.sh${where === 'file' ? ' >> "$GITHUB_ENV"' : ''}\n      - env:\n          A: ${INPUT}\n          C: fixed\n${where === 'step' ? `          ${line}\n` : ''}${body}`;
  });
  return `on:\n  workflow_dispatch:\n    inputs:\n      tag: {type: string}\n  pull_request_target:\npermissions: {}\n${where === 'workflow' ? `env:\n  ${line}\n` : ''}jobs:\n${jobs.join('')}`;
}

/** The findings about the input in every step: a list for each one. */
async function findings(t, steps, options) {
  const content = workflow(steps, options);
  const lines = content.split('\n');
  const jobs = steps.map(() => []);
  let job = -1;
  const jobOf = lines.map((line) => (job = /^ {2}j\d+:/.test(line) ? job + 1 : job));
  const result = await scanTree(t, { '.github/workflows/a.yml': content });
  for (const ruleId of INJECTIONS) for (const finding of byRule(result, ruleId)) jobs[jobOf[finding.line - 1]].push(finding);
  return jobs;
}
const isLow = (found) => found.length > 0 && found.every(({ severity }) => severity === 'warning');
const isKept = (found) => found.length > 0 && found.every(({ severity }) => severity === 'critical' || severity === 'error');

/** Every script has findings, and all of them have this severity. */
async function all(t, scripts, options, check) {
  const steps = scripts.map((script) => (typeof script === 'string' ? { script } : script));
  const found = await findings(t, steps, options);
  assert.deepEqual(steps.filter((step, index) => !check(found[index])).map(({ script }) => script), []);
  return found.flat();
}

test('another expression in the script keeps the severity in all four rules', async (t) => {
  const others = [OUTPUT, '${{ needs.b.outputs.title }}', '${{ env.TITLE }}', '${{ matrix.list }}', "${{ fromJSON(steps.meta.outputs.json).title }}", "${{ inputs.tag || steps.meta.outputs.title }}", "${{ format('{0}', steps.meta.outputs.title) }}", '${{ github.event.label.name }}', '${{ github.head_ref }}', TITLE];
  const matrix = '${{ fromJSON(needs.b.outputs.list) }}';
  for (const other of others) {
    const scripts = [
      `gh release create ${INPUT} --title "${other}"`, `echo "${other}"\necho hi\n./x ${INPUT}`, `./x ${INPUT} # ${other}`,
      `echo "K=${INPUT}-${other}" >> "$GITHUB_ENV"`, `eval "$A ${other}"`, `eval "$A"\necho '${other}'`,
      { script: `./x $env:A ${INPUT} "${other}"`, shell: 'pwsh' }, { script: `echo %A% ${INPUT} ${other}`, shell: 'cmd' },
      { script: `f("${INPUT}", "${other}")`, isJavaScript: true },
    ];
    for (const { severity } of await all(t, scripts, { matrix, where: 'none' }, (found) => found.length > 0)) assert.notEqual(severity, 'warning', other);
  }
  const [found] = await findings(t, [{ script: `./x ${INPUT} ${OUTPUT}` }], { where: 'none' });
  assert.equal(found[0].note, 'Not known who writes all of this script: it uses "${{ steps.meta.outputs.title }}".');
});

test('expressions that only the project fills do not change a warning', async (t) => {
  const known = ['${{ github.sha }}', '${{ matrix.os }}', '${{ matrix.list }}', '${{ secrets.A }}', '${{ vars.A }}', '${{ runner.temp }}', '${{ steps.meta.outcome }}', "${{ steps.meta.outputs.ok == 'true' && '--yes' || '' }}", INPUT];
  await all(t, known.flatMap((other) => [`./x ${INPUT} "${other}"`, `eval "$A ${other}"`, `echo "K=${INPUT}${other}" >> "$GITHUB_ENV"`, { script: `./x ${INPUT} ${other}`, shell: 'pwsh' }, { script: `./x ${INPUT} ${other}`, shell: 'cmd' }]), { where: 'none' }, isLow);
});

// Each of these reads B, or text that no name in the workflow stands for.
const READS = [
  'docker build --build-arg B=$B -t app:$A .', 'echo "B=$B"\necho $A', 'echo "B=$B" >> "$GITHUB_OUTPUT"\neval "$A"', 'B="$B (rc)"\neval "$A"', 'echo read B; eval "$A $B"', 'echo $A; echo "$B"',
  'if [ -n "$B" ]; then ./x $A; fi', 'X="$B"; eval "$A $X"', 'set -- "$B"\neval "$A $1"', 'f() { eval "$1 $A"; }; f "$B"', 'eval "$A ${B:-x}"', 'eval "$A ${C:-$B}"', 'eval "$A ${#B}"',
  'eval "$A ${B%% *}"', 'eval "$A ${C:B}"', 'read -r X <<< "$B"; eval "$A $X"', 'if [ "$C" = x ]; then B=1; fi\neval "$A $B"', '[ -n "$C" ] && B=1\neval "$A $B"', 'B=1 ./y\neval "$A $B"', '(B=1)\neval "$A $B"',
  'echo x | B=1\neval "$A $B"', '{ B=1; } | cat\neval "$A $B"', 'f() { B=1; }\neval "$A $B"', 'while [ -n "$C" ]; do B=1; done\neval "$A $B"', 'case $C in x) B=1;; esac\neval "$A $B"', "echo '\nB=1\n'\neval \"$A $B\"",
  'if [ -n "$C" ]; then\n  B=1\n  (cd x)\nfi\neval "$A $B"', 'case $C in\n  x)\n    case $C in x) B=1 ;; *) B=2 ;; esac\nesac\neval "$A $B"', 'export -a B=1\neval "$A $B"', 'readonly B\nB=1\neval "$A $B"', 'local B=1\neval "$A $B"', 'declare -a B=1\neval "$A $B"', 'if [ -n "$C" ]; then B=1; else B=2; fi &\neval "$A $B"',
  'cat <<E\nB=1\nE\neval "$A $B"', '# B=1\neval "$A $B"', 'eval "$A $B"\nB=1', 'B=1\nread -r B < x\neval "$A $B"', 'B=1\nif ! read -r B; then :; fi\neval "$A $B"', 'B=1\n. ./vars\neval "$A $B"', 'B=1\nsource vars.sh\neval "$A $B"',
  'cat title.txt >> "$GITHUB_ENV"\neval "$A"', 'echo a; cat title.txt >> "$GITHUB_ENV"\neval "$A"', 'echo a && cat title.txt >> $GITHUB_ENV\neval "$A"', '{\n  echo a\n  if [ -n "$C" ]; then cat title.txt; fi\n} >> "$GITHUB_ENV"\neval "$A"', '{ echo a; } | cat - title.txt >> "$GITHUB_ENV"\neval "$A"',
  // A group is not read, whatever is in it.
  "{\n  echo 'NOTES<<EOF'\n  # Don't trim the description\n  gh pr view 1 --json body -q .body\n  echo 'EOF'\n} >> \"$GITHUB_ENV\"\neval \"$A\"", "{\n  cat <<'E'\n[Docs](url) for what's new\nE\n  gh pr view 1\n  echo 'x'\n} >> \"$GITHUB_ENV\"\neval \"$A\"", '{ echo "K=1"; } >> "$GITHUB_ENV"\neval "$A"', "echo a # don't\ncat title.txt >> \"$GITHUB_ENV\"\neval \"$A\" # '",
  'cat title.txt >> ${{ github.env }}\neval "$A"', "X=$'\\''$B\neval \"$A $X\"", "IFS=$'\\n'; X=\"$B\"\neval \"$A $X\"", "echo \"$C\" | grep -q 'x$'; X=$B # it's\neval \"$A $X\"", 'echo "from env" | sh\neval "$A"', 'echo "x"; env\neval "$A"', "eval \"$A $(echo x | awk -fprog title.txt)\"", 'eval "$A $(echo x | grep -ex title.txt)"', 'eval "$A $(date -uf title.txt)"', 'eval "$A $(/usr/bin/printenv B)"',
  '. ./vars.sh\neval "$A $HOME"', 'read -r PATH < x\neval "$A $PATH"', 'PATH=$B\neval "$A $PATH"', 'PATH="$(cat x):$PATH"\neval "$A $PATH"',
  'if . ./vars; then eval "$A $C"; fi', 'command . ./vars\neval "$A $C"', '"." ./vars\neval "$A $C"', 'X=*.txt\neval "$A $X"', "X='*'\neval \"$A $X\"", 'set -- *\neval "$A $1"', "eval \"$A $(echo '*')\"",
  'B=1\nfor B in *.txt; do eval "$A $B"; done', 'B=1\nmapfile B < x\neval "$A $B"', 'eval "$A $(printenv B)"', 'eval "$A $(env)"', 'env | grep B; eval "$A"', 'X=B; eval "$A ${!X}"', 'eval "$A $(git log -1 --format=%s)"', 'eval "$A `git log -1`"',
  'eval "$A $(cat title.txt)"', 'eval "$A $(< title.txt)"', 'eval "$A $(jq -r .title "$GITHUB_EVENT_PATH")"', 'eval "$A $GITHUB_HEAD_REF"', 'eval "$A $GITHUB_EVENT_PATH"', 'eval "$A $SET_BY_AN_EARLIER_STEP"', 'cat x.txt | sh; eval "$A"',
  "eval \"$A $(echo x | awk '{print ENVIRON[\"B\"]}')\"", 'eval "$A $(echo x | sort -n file)"', 'eval "$A $(echo x | uniq -c file)"', 'eval "$A $(echo *)"', 'eval "$A $(date -r file)"', 'eval "$A $(echo x | grep -r y)"', "python3 -c \"import os; f('$A', os.environ['B'])\"",
  "node -e \"f('$A', process.env.B)\"", "perl -e \"f('$A', \\$ENV{B})\"", 'echo $A\ncmd /c "echo %B%"', '{ echo "K=$A"; cat title.txt; } >> "$GITHUB_ENV"\neval "$A"', 'X=${C%% #*}$B; eval "$A $X"',
];
const READS_POWERSHELL = [
  'iex "$env:A $env:B"', 'iex "$env:A $env:b"', 'iex "$env:A ${env:B}"', '$x = $env:B; iex "$env:A $x"', 'iex $env:A; Write-Host $env:B', 'iex "$env:A $env:github_head_ref"', '$b = $env:B\n$b = "$b x"\niex "$env:A $b"', 'iex "$env:A $(git log -1)"',
  '$e = Get-Content $env:GITHUB_EVENT_PATH | ConvertFrom-Json\niex "$env:A $($e.comment.body)"', '$x = Get-Content title.txt\niex "$env:A $x"', '$x = "a"\n$x = git log -1\niex "$env:A $x"', 'iex ("{0} {1}" -f $env:A, (Get-Item env:B).Value)',
  'iex ($env:A + [Environment]::GetEnvironmentVariable("B"))', 'iex ($env:A + [IO.File]::ReadAllText("title.txt"))', 'if ($env:C) { $x = 1 }\niex "$env:A $x"', 'foreach ($x in dir) { iex "$env:A $x" }', 'iex "$env:A $env:SET_BY_AN_EARLIER_STEP"', 'Get-Content x.txt | iex\niex $env:A',
  'gc title.txt | Out-File -Append $env:GITHUB_ENV\niex $env:A', 'gh pr view >> $env:GITHUB_ENV\niex $env:A', '$script:x = gh pr view\niex "$env:A $script:x"', '$o = "a"\n$o.x = gh pr view\niex "$env:A $($o.x)"', '$x = $a1 + $a2 | Out-String\niex "$env:A $x"',
  './vars.ps1; iex $env:A', './vars.ps1\niex "$env:A $env:PATH"', './vars.ps1\niex "$env:A $env:GITHUB_SHA"', '. ./vars.ps1\niex "$env:A $env:HOME"', '. ./vars.ps1\niex "$env:A $env:C"', '$x = "a"\n. ./vars.ps1\niex "$env:A $x"', './vars.ps1\niex "$env:A $env:C"', '$env:C = git describe\niex "$env:A $env:C"', '$x = "a"\ngc title.txt -ov x\niex "$env:A $x"', '$x = "a"\nImport-Module ./vars.psm1\niex "$env:A $x"',
];
const READS_CMD = [
  'type title.txt>>%GITHUB_ENV%\necho %A%', 'echo a & type title.txt >> "%GITHUB_ENV%"\necho %A%',   'call vars.cmd\necho %A% %C%', 'call vars.cmd\necho %A% %PATH%', 'set PATH=%B%\necho %A% %PATH%', 'set/p C=<title.txt\necho %A% %C%',   'echo %A% %B%', 'echo %A% %b%', 'for %%f in (a b) do echo %A% %B%', 'echo %A% %B:~0,50%', 'echo %A% %b:"=%', 'set C=%B%\necho %A% %C%', 'set B=%B% x\necho %A% %B%', 'if x==y set B=1\necho %A% %B%', 'echo %A% %SET_BY_AN_EARLIER_STEP%', 'echo %A% %GITHUB_HEAD_REF%',
  'for /f %%i in (title.txt) do echo %A% %%i', 'set /p X=<title.txt\necho %A% %X%', 'setlocal EnableDelayedExpansion\ncmd /c x !B! !A!', 'if x==y (\nset B=1\n)\necho %A% %B%', 'goto x\nset B=1\n:x\necho %A% %B%', 'type title.txt | cmd\necho %A%',
];
const inShell = (shell, scripts) => scripts.map((script) => ({ script, shell }));

test('text that is not known keeps the severity wherever the script reads it', async (t) => {
  const steps = [...inShell('bash', READS), ...inShell('pwsh', READS_POWERSHELL), ...inShell('cmd', READS_CMD)];
  for (const [where, value] of [['step', TITLE], ['step', OUTPUT], ['job', OUTPUT], ['workflow', TITLE], ['file'], ['none']]) {
    const found = await all(t, steps, { where, value }, isKept);
    // A finding about the outside text itself needs no note.
    if (value !== TITLE) for (const { note } of found) assert.match(note, /^Not known who writes all of this script: it uses /);
  }
});

test('the same for an expression in the script, also one that goes to GITHUB_ENV', async (t) => {
  const steps = [...inShell('bash', READS), ...inShell('pwsh', READS_POWERSHELL), ...inShell('cmd', READS_CMD)];
  await all(t, steps.map(({ script, shell }) => ({ shell, script: `${script}\n./x ${INPUT}` })), {}, isKept);
  const file = { bash: '"$GITHUB_ENV"', pwsh: '$env:GITHUB_ENV', cmd: '%GITHUB_ENV%' };
  await all(t, steps.map(({ script, shell }) => ({ shell, script: `${script}\necho "K=${INPUT}" >> ${file[shell]}` })), {}, isKept);
});

test('fixed text with a variable or a command in it is not known', async (t) => {
  const inExpression = ["${{ inputs.tag || '$TITLE' }}", "${{ inputs.tag || '$(git log -1)' }}", "${{ format('{0} ${T}', inputs.tag) }}", "${{ inputs.tag || '`git log`' }}"];
  await all(t, inExpression.map((text) => `./x ${text}`), { where: 'none' }, isKept);
  await all(t, [{ script: "echo ${{ inputs.tag || '%TITLE%' }}", shell: 'cmd' }], { where: 'none' }, isKept);
  await all(t, [`./x ${INPUT} \${{ matrix.list }}`], { where: 'none', matrix: '["x", "$TITLE"]' }, isKept);
  await all(t, [`./x ${INPUT} \${{ env.B }}`, 'eval "$A $B"'], { value: "'$TITLE'" }, isKept);
  await all(t, ["./x ${{ inputs.tag || '5 $ and 100 % sure!' }}", `./x ${INPUT} \${{ matrix.list }}`], { where: 'none', matrix: '["a$", "50%"]' }, isLow);

  const action = (more) => `inputs:\n  text:\n    description: x\n${more}runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: \${{ inputs.text }}\n`;
  const called = (text) => `on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/x\n        with: {text: '${text}'}\n`;
  const result = async (text, more = '') => byRule(await scanTree(t, { '.github/actions/x/action.yml': action(more), '.github/workflows/a.yml': called(text) }), SCRIPT)[0];
  assert.equal((await result('make all')).severity, 'warning');
  const found = await result('echo "$TITLE"');
  assert.equal(found.severity, 'critical');
  assert.equal(found.note, 'Not known who writes this input: .github/workflows/a.yml:8 passes text with a shell variable or command in it.');
  assert.equal((await result('make all', '    default: echo $TITLE\n')).severity, 'critical');
});

test('a script in another language, or in a shell that an expression picks, keeps the severity', async (t) => {
  await all(t, [{ script: `print("${INPUT}")`, shell: 'python' }, { script: `./x ${INPUT}`, shell: '${{ matrix.os }}' }, { script: `console.log("${INPUT}")`, isJavaScript: true }], {}, isKept);
});

test('a name such as PATH is known until an earlier step can change it', async (t) => {
  const job = (...before) => `on:\n  workflow_dispatch:\n    inputs:\n      flags: {type: string}\n  issue_comment:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n${before.join('')}      - env:\n          FLAGS: \${{ inputs.flags }}\n        run: eval "./notify.sh $FLAGS $PATH $HOME"\n`;
  const run = (script) => `      - env:\n          BODY: \${{ github.event.comment.body }}\n        run: |\n          ${script.replace(/\n/g, '\n          ')}\n`;
  const last = async (...before) => byRule(await scanTree(t, { '.github/workflows/a.yml': job(...before) }), DATAFLOW).find((finding) => finding.message.includes('FLAGS'));
  const unread = ['echo "PATH=$BODY" >> "$GITHUB_ENV"', 'echo "$BODY" >> $GITHUB_PATH', 'printf "HOME=%s" x >> "$GITHUB_ENV"', '{ echo "A=1"; ./x; } >> "$GITHUB_ENV"', 'python3 set.py "$GITHUB_ENV"', 'echo "A=${{ steps.a.outputs.b }}" >> "$GITHUB_ENV"', 'echo hi >> ${{ github.env }}', 'echo a >> "$GITHUB_ENV"; ./x >> "$GITHUB_ENV"', './x >> "$GITHUB_ENV"', '"./x" >> "$GITHUB_ENV"', './x --all \\\n  echo PATH >> "$GITHUB_ENV"', './x \\\n  "$HOME" >> $GITHUB_PATH'];
  for (const script of unread) {
    const found = await last(run(script), run('echo hi'));
    assert.equal(found.severity, 'error', script);
    assert.equal(found.note, 'Not known who writes all of this script: it uses the variable "PATH".', script);
  }
  assert.equal((await last("      - uses: actions/github-script@v7\n        with:\n          script: core.exportVariable('PATH', context.payload.comment.body)\n")).severity, 'error');
  for (const script of ['echo hi', 'echo "$HOME/.local/bin" >> "$GITHUB_PATH"', 'echo "A=1" >> $GITHUB_ENV', 'echo $HOME/bin >> $GITHUB_PATH']) assert.equal((await last(run(script))).severity, 'warning', script);
  assert.equal((await last()).severity, 'warning');
});

test('a PowerShell script that runs no command gets a true note', async (t) => {
  for (const script of ['$v = "1.0" # comment\niex $env:A', '$h = @{}\niex $env:A']) {
    const [[found]] = await findings(t, [{ script, shell: 'pwsh' }], { where: 'none' });
    assert.equal(found.note, 'Not known who writes all of this script: it uses a value that is not followed.', script);
  }
});

test('a group that writes to GITHUB_ENV gets a true note', async (t) => {
  const [[found]] = await findings(t, [{ script: '{ echo "K=1"; } >> "$GITHUB_ENV"\neval "$A"' }], { where: 'none' });
  assert.equal(found.note, 'Not known who writes all of this script: it uses a value that is not followed.');
});

test('scripts that use only known text are warnings', async (t) => {
  await all(t, [
    'eval "$A"', 'eval "$A $C $GITHUB_SHA $RUNNER_TEMP $HOME"', 'X="v$A"\neval "$X"', 'X=1; X="$X $A"; eval "$X"', 'if [ -n "$C" ]; then X=1; else X="$A"; fi\neval "$X"', 'for f in a b; do ./x $A "$f"; done',
    'case "$C" in\n  a) X=1 ;;\n  *) X="$A" ;;\nesac\neval "$X"', 'eval "$A $(date +%Y%m%d)"', 'eval "$A $(git rev-parse --short HEAD)"', "eval \"$A $(echo \"$C\" | tr a-z A-Z | cut -d ' ' -f 1)\"", 'case $C in x) X=1 ;; *) X=2 ;; esac\neval "$A $X"', "X=\"$A\"\nif ! echo \"$X\" | grep -Eq '^[0-9]+\\.[0-9]+$'; then\n  exit 1\nfi\neval \"tag v$X\"", "set -e\nIFS=$'\\n\\t'\nX=\"$A\"\neval \"$X\"", "X=$'a\\'b'$A\neval \"$X\"", 'X="$A" # it is known\neval "$X"', 'echo "Released $A from source, read the env"\neval "$A"',
    'echo "K=$A" >> "$GITHUB_ENV"\neval "$A"', 'X=$(echo "$C")-$(basename "$A")x\neval "$X"', 'export X=1 Y=2\neval "$A $X $Y"', './x $A # $NOT_SET, as in $(git log)',
    'f() {\n  ./x $A "$1"\n}\nf "$C"', 'args=(--tag $A)\neval "${args[@]}"', 'set -euo pipefail\nif [[ -z "$C" ]]; then exit 1; fi\n./x $A', 'X=$((GITHUB_RUN_NUMBER + 1))\neval "$A $X"', 'cat <<E >> "$GITHUB_ENV"\nK=$A\nE\neval "$A"',
    ...inShell('pwsh', ['iex $env:A', '$x = "tool $env:A"; iex $x', '& $env:a', 'iex $env:A; ./build.ps1 "$env:C"', '$x = "a"\n$y = $env:A\niex "$x $y $env:C $env:GITHUB_SHA"', '"K=$env:A" | Out-File -Append $env:GITHUB_ENV\niex $env:A', '$x = "a"\n$y1 = $x + "b" + 12.5\niex "$env:A $y1"']),
    ...inShell('cmd', ['echo %A%', 'echo %a% %C% %GITHUB_SHA% %CD%', 'set "X=%A%"\necho %X%', 'set X=1\necho %A% %X:~0,1%', 'echo K=%A%>>%GITHUB_ENV%\necho %A%']),
  ], { where: 'none' }, isLow);
});

test('random scripts: a source that is not known is never overlooked', async (t) => {
  let seed = 15;
  const rnd = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
  const pick = (list) => list[Math.floor(rnd() * list.length)];
  const mix = (list) => list.map((item) => [rnd(), item]).sort(([a], [b]) => a - b).map(([, item]) => item);
  const shells = {
    bash: {
      // A name that is known or not: it is spelled in the same way.
      spell: (name) => pick([`$${name}`, `\${${name}}`, `"$${name}"`, `\${${name}:-x}`, `\${${name}:0:9}`, `\${${name}// /-}`, `"\${${name}^^}"`, `\${${name}%%.*}`]),
      unknown: ['$GITHUB_HEAD_REF', '$FROM_BEFORE', '$(git log -1 --format=%s)', '`cat t.txt`', '$(printenv B)', '$(< t.txt)', '${!C}', OUTPUT, "${{ inputs.tag || '$T' }}", '${{ env.B }}', '${{ needs.x.outputs.y }}', '${{ env.FROM_BEFORE }}'],
      known: ["${{ 'x' }}", '$GITHUB_SHA', '$RUNNER_TEMP', '$(date +%s)', '${{ github.sha }}', '${{ matrix.os }}', '1', 'x-y', '$(basename "$C")', '$HOME'],
      uses: [(x) => `./x ${x}`, (x) => `echo ${x}`, (x) => `X=${x}\neval "$X"`, (x) => `if [ ${x} = 1 ]; then echo hi; fi`, (x) => `docker build --build-arg B=${x} .`, (x) => `B=${x} ./y`, (x) => `f() {\n  echo ${x}\n}`, (x) => `cat <<E > out\nB=${x}\nE`, (x) => `for i in ${x}; do echo $i; done`, (x) => `case ${x} in\n  *) echo ;;\nesac`, (x) => `[ -n ${x} ] && B=1`, (x) => `echo ${x} | tr a b`],
      input: ['eval "$A"', './x $A', `./x ${INPUT}`, `echo "K=${INPUT}" >> "$GITHUB_ENV"`],
    },
    pwsh: {
      spell: (name) => pick([`$env:${name}`, `\${env:${name}}`, `"$env:${name.toLowerCase()}"`, `"x $env:${name}"`]),
      unknown: ['$env:GITHUB_HEAD_REF', '$env:FROM_BEFORE', '$(git log -1)', '(Get-Content t.txt)', '(Get-Item env:B)', OUTPUT, '${{ env.B }}'],
      known: ['$env:GITHUB_SHA', '1', '"x"', '${{ github.sha }}', '$true'],
      uses: [(x) => `./x ${x}`, (x) => `Write-Host ${x}`, (x) => `$x = ${x}\niex $x`, (x) => `if (1 -eq 1) { ./x ${x} }`, (x) => `./y --arg B=${x}`],
      input: ['iex $env:A', '& $env:A', `./x ${INPUT}`],
    },
    cmd: {
      spell: (name) => pick([`%${name}%`, `%${name.toLowerCase()}%`, `"%${name}%"`, `%${name}:~0,9%`, `%${name}:x=y%`]),
      unknown: ['%GITHUB_HEAD_REF%', '%FROM_BEFORE%', OUTPUT, '${{ env.B }}'],
      known: ['%GITHUB_SHA%', '%CD%', '1', '${{ github.sha }}', '%HOME%'],
      uses: [(x) => `call x ${x}`, (x) => `set "X=${x}"\necho %X%`, (x) => `if ${x}==1 echo hi`, (x) => `for %%f in (a b) do echo ${x}`, (x) => `docker build --build-arg B=${x} .`],
      input: ['echo %A%', `call x ${INPUT}`, `echo K=${INPUT}>>%GITHUB_ENV%`],
    },
  };
  const steps = [];
  for (const [shell, { spell, unknown, known, uses, input }] of Object.entries(shells)) {
    for (let index = 0; index < (shell === 'bash' ? 400 : 150); index += 1) {
      const hasUnknown = index % 3 !== 0;
      const values = Array.from({ length: Math.floor(rnd() * 3) }, () => (rnd() < 0.5 ? pick(known) : spell('C')));
      if (hasUnknown) values.push(rnd() < 0.6 ? spell('B') : pick(unknown));
      steps.push({ shell, hasUnknown, script: mix([...values.map((value) => pick(uses)(value)), pick(input)]).join('\n') });
    }
  }
  let lowered = 0;
  for (const where of ['step', 'job', 'workflow', 'file']) {
    const value = where === 'job' ? TITLE : OUTPUT;
    const found = await findings(t, steps, { where, value });
    assert.deepEqual(steps.filter(({ hasUnknown }, index) => hasUnknown && !isKept(found[index])).map(({ script }) => script), [], where);
    lowered += steps.filter(({ hasUnknown }, index) => !hasUnknown && isLow(found[index])).length;
  }
  // The rule still lowers something, so the check above is not an empty one.
  assert.ok(lowered > 400, String(lowered));
});
