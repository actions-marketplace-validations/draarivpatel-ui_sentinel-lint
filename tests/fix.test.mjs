import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmod, link, readFile, readdir, rename, stat, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { EXIT_CODES, UsageError, parseArgv, run } from '../src/cli.mjs';
import { scan } from '../src/engine.mjs';
import { applyFixes, formatFixDiff, formatFixSummary, planFixes } from '../src/fix.mjs';
import { readYaml, resolveNode } from '../src/rules/yaml-reader.mjs';
import { byRule, captureStream, makeTempDir, makeTree, startTimer } from './helpers.mjs';

const RULE = 'actions/script-injection';
const FILE = '.github/workflows/ci.yml';
const TITLE = '${{ github.event.pull_request.title }}';
const ISSUE = '${{ github.event.issue.title }}';
const HEAD = 'on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n';

const repo = (text, file = FILE) => ({ 'SECURITY.md': '# Security\n', [file]: text });

async function runCli(argv, cwd) {
  const stdout = captureStream();
  const stderr = captureStream();
  const code = await run(argv, { stdout, stderr, cwd });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

/** Plan one workflow, and check what must hold for every plan. */
async function plan(t, text, file = FILE) {
  const root = await makeTree(t, repo(text, file));
  const before = await scan({ root });
  const planned = planFixes(before);
  assert.equal(planned.fixed.length + planned.skipped.length, byRule(before, RULE).length, 'every finding is fixed or skipped');
  const after = planned.files[0]?.after ?? text;
  if (planned.files.length > 0) {
    await writeFile(path.join(root, ...file.split('/')), after);
    const again = await scan({ root });
    assert.equal(again.findings.length, before.findings.length - planned.fixed.length, 'only the fixed findings are gone');
    assert.deepEqual(readYaml(after).errors, []);
    assert.deepEqual(planFixes(again).files, [], 'a second run changes nothing');
  }
  return { ...planned, after };
}

/** The run value and the added env of a step made from one script. */
async function fixScript(t, script, extra = '') {
  const body = script.split('\n').map((line) => (line === '' ? '' : `          ${line}`)).join('\n');
  const { after, skipped } = await plan(t, `${HEAD}      - name: x\n${extra}        run: |\n${body}\n`);
  const step = readYaml(after).documents[0].entries.find((entry) => entry.key.value === 'jobs').value.entries[0].value
    .entries.find((entry) => entry.key.value === 'steps').value.items[0];
  const value = (name) => step.entries.find((entry) => entry.key.value === name)?.value;
  const env = Object.fromEntries((value('env')?.entries ?? []).map((entry) => [entry.key.value, resolveNode(entry.value).value]));
  return { run: value('run').value.trimEnd(), env, reasons: skipped.map((entry) => entry.reason) };
}

async function makeSymlink(t, target, name, type = null) {
  try {
    await symlink(target, name, type);
    return true;
  } catch (error) {
    if (process.platform === 'win32' && (error.code === 'EPERM' || error.code === 'EACCES')) {
      t.diagnostic('Windows symlink creation is not permitted in this test environment');
      return false;
    }
    throw error;
  }
}

test('a plain one line script gets an env block, as in the issue', async (t) => {
  const { after, fixed } = await plan(t, `${HEAD}      - run: echo "${TITLE}"\n`);
  assert.equal(after, `${HEAD}      - env:\n          PR_TITLE: ${TITLE}\n        run: echo "$PR_TITLE"\n`);
  assert.deepEqual(fixed, [{ file: FILE, line: 7, column: 20, name: 'PR_TITLE' }]);
});

test('quoted, folded and literal scripts keep their own YAML style', async (t) => {
  const cases = [
    [`'echo "it''s ${TITLE}"' # note`, `'echo "it''s $PR_TITLE"' # note`],
    [`'echo ''a ${TITLE} b'''`, `'echo ''a ''"$PR_TITLE"'' b'''`],
    [`"echo \\"${TITLE}\\"\\n"`, `"echo \\"$PR_TITLE\\"\\n"`],
    [`>-\n          echo\n          "${TITLE}"`, '>-\n          echo\n          "$PR_TITLE"'],
    [`|2-\n          echo "${TITLE}"`, '|2-\n          echo "$PR_TITLE"'],
    [`echo\n          "${TITLE}"\n          done`, 'echo\n          "$PR_TITLE"\n          done'],
    [`"echo\n          '${TITLE}'"`, `"echo\n          \\"$PR_TITLE\\""`],
  ];
  for (const [before, expected] of cases) {
    const { after } = await plan(t, `${HEAD}      - name: x\n        run: ${before}\n`);
    assert.equal(after, `${HEAD}      - name: x\n        env:\n          PR_TITLE: ${TITLE}\n        run: ${expected}\n`);
  }
});

test('every byte outside the edit stays, with CRLF, a byte order mark and no final newline', async (t) => {
  const unix = `\ufeff# caf\u00e9 \u2603\n${HEAD}      # above\n      -   name:   "x"   # odd   spacing\n          run: |\n\n            echo "${TITLE}"\t\n            # don't touch   \n\n          id:  'z'`;
  for (const eol of ['\n', '\r\n']) {
    const text = unix.replaceAll('\n', eol);
    const root = await makeTree(t, repo(text));
    assert.equal((await runCli(['scan', '.', '--fix'], root)).code, EXIT_CODES.ok);
    const expected = text
      .replace(`          run: |`, `          env:${eol}            PR_TITLE: ${TITLE}${eol}          run: |`)
      .replace(`echo "${TITLE}"`, 'echo "$PR_TITLE"');
    assert.equal(await readFile(path.join(root, FILE), 'utf8'), expected);
  }
});

test('an existing env block or flow mapping gets the new entry', async (t) => {
  const cases = [
    ['env:\n          # first\n          A: 1\n', `env:\n          PR_TITLE: ${TITLE}\n          # first\n          A: 1\n`],
    ['env:   # note\n            A: 1\n', `env:   # note\n            PR_TITLE: ${TITLE}\n            A: 1\n`],
    ['env:\n', `env:\n          PR_TITLE: ${TITLE}\n`],
    ['env: { A: "1" }\n', `env: { PR_TITLE: "${TITLE}", A: "1" }\n`],
    ['env: {A: "1"}\n', `env: {PR_TITLE: "${TITLE}", A: "1"}\n`],
    ['env: {}\n', `env: {PR_TITLE: "${TITLE}"}\n`],
    ['env: { }\n', `env: { PR_TITLE: "${TITLE}" }\n`],
    ['env: {\n          A: "1" }\n', `env: { PR_TITLE: "${TITLE}",\n          A: "1" }\n`],
  ];
  for (const [env, expected] of cases) {
    for (const order of [(value) => `${value}        run: echo "@"\n`, (value) => `run: echo "@"\n        ${value}`]) {
      const step = (value, use) => `${HEAD}      - name: x\n        ${order(value).replace('@', use)}`;
      assert.equal((await plan(t, step(env, TITLE))).after, step(expected, '$PR_TITLE'));
    }
  }
  const last = `${HEAD}      - run: echo "${TITLE}"\n        env:`;
  assert.ok((await plan(t, last)).after.endsWith(`echo "$PR_TITLE"\n        env:\n          PR_TITLE: ${TITLE}`));
});

test('comments above run stay with it, and text of a block scalar is not taken for one', async (t) => {
  const comment = await plan(t, `${HEAD}      - name: x\n        # why\n        run: echo "${TITLE}"\n`);
  assert.ok(comment.after.includes(`- name: x\n        env:\n          PR_TITLE: ${TITLE}\n        # why\n        run:`));
  const scalar = await plan(t, `${HEAD}      - name: |\n          # text\n        run: echo "${TITLE}"\n`);
  assert.ok(scalar.after.includes(`          # text\n        env:\n`));
});

test('each shell context gets the form it needs', async (t) => {
  const cases = [
    [`echo "a ${ISSUE}b"`, 'echo "a ${ISSUE_TITLE}b"'],
    [`echo '${ISSUE}'`, 'echo "$ISSUE_TITLE"'],
    [`echo 'a ${ISSUE} b'`, `echo 'a '"$ISSUE_TITLE"' b'`],
    [`echo '${ISSUE}${ISSUE}'`, `echo "$ISSUE_TITLE"''"$ISSUE_TITLE"`],
    [`cat <<EOF\n"${ISSUE}" it's\nEOF`, `cat <<EOF\n"$ISSUE_TITLE" it's\nEOF`],
    [`cat <<-EOF | tr a b\n\t${ISSUE}_x\n\tEOF`, 'cat <<-EOF | tr a b\n\t${ISSUE_TITLE}_x\n\tEOF'],
    [`T=$(echo "${ISSUE}" | tr a b)\necho "$T"`, 'T=$(echo "$ISSUE_TITLE" | tr a b)\necho "$T"'],
    [`if [ "${ISSUE}" = x ]; then echo y; fi`, 'if [ "$ISSUE_TITLE" = x ]; then echo y; fi'],
    [`case "${ISSUE}" in\n  a|b) echo y ;;\nesac`, 'case "$ISSUE_TITLE" in\n  a|b) echo y ;;\nesac'],
    [`function f() {\n  echo "${ISSUE}"\n}\nf`, 'function f() {\n  echo "$ISSUE_TITLE"\n}\nf'],
    [`python3 tool.py "${ISSUE}"`, 'python3 tool.py "$ISSUE_TITLE"'],
    [`jq -n --arg t "${ISSUE}" '{t: $t}'`, `jq -n --arg t "$ISSUE_TITLE" '{t: $t}'`],
    [`echo "t=${ISSUE}" >> "$GITHUB_OUTPUT"`, 'echo "t=$ISSUE_TITLE" >> "$GITHUB_OUTPUT"'],
    [`echo a \\\n  "${ISSUE}\\\nb"`, 'echo a \\\n  "${ISSUE_TITLE}\\\nb"'],
  ];
  for (const [before, expected] of cases) {
    const result = await fixScript(t, before);
    assert.deepEqual(result, { run: expected, env: { ISSUE_TITLE: ISSUE }, reasons: [] }, before);
  }
});

test('a place where a quoted variable is not safe or not the same is skipped with a reason', async (t) => {
  const cases = [
    [`${ISSUE} --help`, /chooses the command/],
    [`sudo -u x "${ISSUE}"`, /chooses the command/],
    [`$TOOL "${ISSUE}"`, /not a fixed name/],
    [`eval "echo ${ISSUE}"`, /as code/],
    [`bash -c 'echo ${ISSUE}'`, /as code/],
    [`sudo sh -c "echo ${ISSUE}"`, /as code/],
    [`python3 -c "print('${ISSUE}')"`, /as code/],
    [`python3 - <<EOF\nprint("${ISSUE}")\nEOF`, /as code/],
    [`ssh host "echo ${ISSUE}"`, /as code/],
    [`sed -i "s/a/${ISSUE}/" f`, /as code/],
    [`echo "${ISSUE}" | sh`, /as code/],
    [`{ echo "${ISSUE}"; } | bash`, /as code/],
    [`f() { eval "$1"; }\nf "${ISSUE}"`, /function of the script/],
    [`T="${ISSUE}"\npython3 -c "print('$T')"`, /later uses/],
    [`T="${ISSUE}"\nU="$T"\nsed "s/a/$U/" f`, /later uses/],
    [`read -r T <<< "${ISSUE}"\nbash -c "echo $T"`, /later uses|unsafe way/],
    [`T="${ISSUE}"\necho $T`, /unsafe way/],
    [`T="${ISSUE}"\neval "echo $T"`, /later uses|unsafe way/],
    [`cat <<'EOF'\n${ISSUE}\nEOF`, /quoted delimiter/],
    [`cat <<EOF\n$(echo ${ISSUE})\nEOF`, /inside a heredoc/],
    [`echo "x" > "${ISSUE}"`, /file to read or write/],
    [`echo "${ISSUE}" > run.sh`, /script file/],
    [`echo "T=${ISSUE}" >> "$GITHUB_ENV"`, /GITHUB_ENV/],
    [`echo "${ISSUE}" | tee -a $GITHUB_PATH`, /GITHUB_ENV or GITHUB_PATH/],
    ['echo $((1 + ' + ISSUE + '))', /arithmetic/],
    [`[[ "${ISSUE}" -eq 1 ]] && echo y`, /arithmetic/],
    [`[[ $A == ${ISSUE} ]] && echo y`, /pattern/],
    [`echo "\${A:-${ISSUE}}"`, /expansion/],
    ['echo `echo ' + ISSUE + '`', /backticks/],
    [`echo $'${ISSUE}'`, /string/],
    [`A=("${ISSUE}")`, /array/],
    [`echo "$${ISSUE}"`, /right before/],
    [`echo "\\${ISSUE}"`, /right before/],
    [`PATH="${ISSUE}:$PATH"`, /how programs run/],
    [`export "${ISSUE}"`, /name of a shell variable/],
    [`echo "\${{ github.event.issue.title || '$HOME' }}"`, /string literals/],
    [`echo "open ${ISSUE}`, /could not be read/],
    [`cat <<EOF\n${ISSUE}`, /could not be read/],
  ];
  for (const [script, reason] of cases) {
    const result = await fixScript(t, script);
    assert.equal(result.run, script);
    assert.deepEqual(result.env, {});
    assert.ok(result.reasons.length > 0, `no finding: ${script}`);
    for (const given of result.reasons) assert.match(given, reason, script);
  }
});

test('an unquoted input could be a list of arguments, a branch name is one value', async (t) => {
  const input = await fixScript(t, './deploy ${{ inputs.flags }}');
  assert.match(input.reasons[0], /several arguments/);
  assert.match((await fixScript(t, './deploy ${{ github.event.client_payload.x }}')).reasons[0], /several arguments/);
  assert.equal((await fixScript(t, './deploy "${{ inputs.flags }}"')).run, './deploy "$INPUT_FLAGS"');
  assert.match((await fixScript(t, './deploy --f=${{ inputs.flags }}')).reasons[0], /free text/);
  assert.equal((await fixScript(t, 'git checkout ${{ github.head_ref }}')).run, 'git checkout "$HEAD_REF"');
});

test('expressions that are not flagged stay in the script', async (t) => {
  const script = `echo "\${{ github.sha }}" '\${{ matrix.os == 'a' && 'b c' }}' "${ISSUE}"`;
  const result = await fixScript(t, script);
  assert.deepEqual(result.reasons, []);
  assert.equal(result.run, script.replace(ISSUE, '$ISSUE_TITLE'));
  const odd = await fixScript(t, `echo '\${{ matrix.os && 'b"' }}' "${ISSUE}"`);
  assert.match(odd.reasons[0], /too unclear to check/);
});

test('an expression that can only be fixed text is not touched', async (t) => {
  const quiet = "${{ inputs.beta && '--tag beta' || '' }}";
  const alone = await fixScript(t, `npm publish ${quiet}`);
  assert.deepEqual(alone, { run: `npm publish ${quiet}`, env: {}, reasons: [] });

  const mixed = await fixScript(t, `npm publish ${quiet} "${ISSUE}"`);
  assert.deepEqual(mixed, { run: `npm publish ${quiet} "$ISSUE_TITLE"`, env: { ISSUE_TITLE: ISSUE }, reasons: [] });
});

test('several expressions share variables, and names never collide', async (t) => {
  const twice = await fixScript(t, `echo "${ISSUE}" "\${{github.event.issue.title}}"\necho '${ISSUE}'`);
  assert.deepEqual(twice.env, { ISSUE_TITLE: ISSUE });
  assert.equal(twice.run, 'echo "$ISSUE_TITLE" "$ISSUE_TITLE"\necho "$ISSUE_TITLE"');

  const similar = await fixScript(t, 'echo "${{ inputs.a-b }}" "${{ inputs.a_b }}"');
  assert.deepEqual(similar.env, { INPUT_A_B: '${{ inputs.a-b }}', INPUT_A_B_2: '${{ inputs.a_b }}' });

  assert.equal((await fixScript(t, `issue_title=1\necho "${ISSUE}"`)).run, 'issue_title=1\necho "$ISSUE_TITLE_2"');
  const inherited = `on: issues\npermissions: {}\nenv:\n  ISSUE_TITLE: a\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env: { ISSUE_TITLE_2: b }\n    steps:\n      - run: echo "${ISSUE}"\n`;
  assert.match((await plan(t, inherited)).after, /run: echo "\$ISSUE_TITLE_3"/);
});

test('an env entry with the same expression is used again, unless the script changes it', async (t) => {
  const env = `        env:\n          T: ${ISSUE}\n`;
  assert.deepEqual(await fixScript(t, `echo "$T" "${ISSUE}"`, env), { run: 'echo "$T" "$T"', env: { T: ISSUE }, reasons: [] });
  assert.equal((await fixScript(t, `T=x\necho "${ISSUE}"`, env)).run, 'T=x\necho "$ISSUE_TITLE"');
});

test('several steps in one file are fixed on their own', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n      - run: eval "${TITLE}"\n      - run: echo "${ISSUE}" '${TITLE}'\n`;
  const { after, fixed, skipped } = await plan(t, text);
  assert.deepEqual([fixed.length, skipped.length], [3, 1]);
  assert.ok(after.includes(`      - run: eval "${TITLE}"\n`));
  assert.ok(after.includes(`ISSUE_TITLE: ${ISSUE}\n          PR_TITLE: ${TITLE}\n        run: echo "$ISSUE_TITLE" "$PR_TITLE"\n`));
});

test('an env value is quoted when YAML needs it', async (t) => {
  const { after } = await plan(t, `${HEAD}      - run: |\n          echo "\${{ inputs.a || 'x: y #z' }}"\n`);
  assert.ok(after.includes(`INPUT_A: "\${{ inputs.a || 'x: y #z' }}"\n`));
});

test('the shell decides what is written', async (t) => {
  const job = (lines, step = '') => `on: issues\npermissions: {}\njobs:\n  a:\n${lines}    steps:\n      - name: x\n${step}        run: echo "${ISSUE}"\n`;
  const ubuntu = '    runs-on: ubuntu-latest\n';
  const windows = '    runs-on: windows-latest\n';
  const cases = [
    [job(windows), '$env:ISSUE_TITLE'],
    [job(ubuntu, '        shell: pwsh\n'), '$env:ISSUE_TITLE'],
    [job(windows, '        shell: bash\n'), '$ISSUE_TITLE'],
    [job(`${windows}    defaults: { run: { shell: 'bash -eo pipefail {0}' } }\n`), '$ISSUE_TITLE'],
    [job('    runs-on: ${{ matrix.os }}\n', '        shell: bash\n'), '$ISSUE_TITLE'],
    [job('    runs-on: any\n    container: node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n'), '$ISSUE_TITLE'],
    [job('    runs-on: ${{ matrix.os }}\n'), /shell is not known/],
    [job('    runs-on: self-hosted\n'), /shell is not known/],
    [job('    runs-on: [ubuntu-latest, windows-latest]\n'), /shell is not known/],
    [job(windows, '        shell: cmd\n'), /cmd expands/],
    [job(ubuntu, '        shell: python\n'), /not bash, sh or PowerShell/],
    [job(ubuntu, '        shell: bash -c "{0}"\n'), /not bash, sh or PowerShell/],
    [job(ubuntu, '        shell: ${{ matrix.shell }}\n'), /not bash, sh or PowerShell/],
  ];
  for (const [text, expected] of cases) {
    const { after, skipped } = await plan(t, text);
    if (typeof expected === 'string') assert.ok(after.includes(`run: echo "${expected}"\n`), text);
    else assert.match(skipped[0].reason, expected, text);
  }
});

test('PowerShell changes only a double quoted string that is printed or assigned', async (t) => {
  const shell = '        shell: pwsh\n';
  assert.equal((await fixScript(t, `Write-Host "a ${ISSUE}b"\n$t = "${ISSUE}"`, shell)).run, 'Write-Host "a ${env:ISSUE_TITLE}b"\n$t = "$env:ISSUE_TITLE"');
  for (const script of [
    `Write-Host ${ISSUE}`, `Write-Host '${ISSUE}'`, `npm version "${ISSUE}"`, `Write-Host "$(${ISSUE})"`, 'Write-Host "`' + `${ISSUE}"`,
    `Write-Host "${ISSUE}"; ls`, `$t = "${ISSUE}"\nInvoke-Expression $t`, `$t = "${ISSUE}"\n& "$t"`, `$t = @"\n${ISSUE}\n"@`,
    `Write-Output "T=${ISSUE}" >> $env:GITHUB_ENV`, `$t = "a\n${ISSUE}"`, `Write-Host "\${{ github.event.issue.title || '$HOME' }}"`, `# ${ISSUE}\u201c`,
  ]) {
    assert.equal((await fixScript(t, script, shell)).run, script);
  }
});

test('composite actions are fixed too', async (t) => {
  const text = 'name: a\nruns:\n  using: composite\n  steps:\n    - run: echo "${{ inputs.who-to-greet }}"\n      shell: bash\n';
  const { after } = await plan(t, text, '.github/actions/hi/action.yml');
  assert.ok(after.includes('    - env:\n        INPUT_WHO_TO_GREET: ${{ inputs.who-to-greet }}\n      run: echo "$INPUT_WHO_TO_GREET"\n      shell: bash\n'));
});

test('steps in forms that cannot be edited safely are skipped', async (t) => {
  const cases = [
    [`      - run: &s echo "${TITLE}"\n      - run: *s\n`, /anchor/],
    [`      - &s\n        run: echo "${TITLE}"\n      - *s\n`, /anchor/],
    [`      - env: &e { A: b }\n        run: echo "${TITLE}"\n      - env: *e\n        run: echo a\n`, /anchor/],
    [`      - name: x\n        <<: { id: z }\n        run: echo "${TITLE}"\n`, /anchor/],
    [`      - { run: 'echo "${TITLE}"' }\n`, /form/],
    [`      - {\n        run: 'echo "${TITLE}"' }\n`, /form/],
    [`      - ? run\n        : echo "${TITLE}"\n`, /form/],
    [`      - "run": echo "${TITLE}"\n        env: \${{ fromJSON('{}') }}\n`, /form/],
    [`      - run: echo "${TITLE}"\n        run: echo "${TITLE}"\n`, /duplicate|not in the run/],
    [`      - run: echo "${TITLE}"\n        env: { A: b }\n        env: { B: b }\n`, /duplicate/],
    [`      - run: echo "${TITLE}"\n      - name: "open\n`, /could not be read/],
    [`      # sentinel-ignore-next-line container/curl-pipe-shell\n      - run: echo "${TITLE}"\n`, /suppression/],
    [`      - run: |\n          echo "\${{ github.event.issue.title ||\n          'a' }}"\n`, /spans lines/],
    [`      - run: echo "\${{ env.A || github.head_ref }}"\n`, /reads env/],
  ];
  for (const [steps, reason] of cases) {
    const { files, skipped } = await plan(t, HEAD + steps);
    assert.deepEqual(files, [], steps);
    assert.ok(skipped.length > 0, steps);
    for (const entry of skipped) assert.match(entry.reason, reason, steps);
  }
  const old = await plan(t, `${HEAD}      - run: echo "${TITLE}"\n      - name: a\rb\n`);
  assert.match(old.skipped[0].reason, /line breaks/);
});

test('a script that is shared below another key is not in a step', async (t) => {
  const { files, skipped } = await plan(t, `x:\n  run: echo "${TITLE}"\n${HEAD}      - run: echo a\n`);
  assert.deepEqual(files, []);
  assert.match(skipped[0].reason, /not in the run/);
});

test('--fix writes the files, reports what is left and changes nothing the second time', async (t) => {
  const root = await makeTree(t, repo(`${HEAD}      - run: echo "${TITLE}"\n      - run: eval "${TITLE}"\n`));
  const first = await runCli(['scan', '.', '--fix', '--json'], root);
  assert.equal(first.code, EXIT_CODES.findings);
  assert.equal(JSON.parse(first.stdout).findings.length, 1);
  assert.match(first.stderr, /fixed \.github\/workflows\/ci\.yml:7:20 with PR_TITLE\n/);
  assert.match(first.stderr, /skipped \.github\/workflows\/ci\.yml:8:20: .*as code\n/);
  assert.match(first.stderr, /fixed 1 finding in 1 file, skipped 1\n/);
  const written = await readFile(path.join(root, FILE), 'utf8');
  const second = await runCli(['scan', '.', '--fix', '--quiet'], root);
  assert.match(second.stderr, /^sentinel-lint: fixed 0 findings in 0 files, skipped 1\n$/);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), written);
  assert.deepEqual(await readdir(path.join(root, '.github/workflows')), ['ci.yml'], 'no temporary file is left');
});

test('--fix exits 0 when nothing is left', async (t) => {
  const root = await makeTree(t, repo(`${HEAD}      - run: echo "${TITLE}"\n`));
  assert.equal((await runCli(['scan', '.', '--fix'], root)).code, EXIT_CODES.ok);
  assert.equal((await runCli(['scan', '.'], root)).code, EXIT_CODES.ok);
});

test('--fix-dry-run prints a diff, writes nothing and exits like a scan', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n        id: secret-looking-neighbor\n`;
  const root = await makeTree(t, repo(text));
  const result = await runCli(['scan', '.', '--fix-dry-run'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.equal(
    result.stdout,
    `--- a/${FILE}\n+++ b/${FILE}\n@@ -7 +7,3 @@\n-      - run: echo "${TITLE}"\n+      - env:\n+          PR_TITLE: ${TITLE}\n+        run: echo "$PR_TITLE"\n`,
  );
  assert.match(result.stderr, /would fix 1 finding in 1 file, skipped 0\n/);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);
  assert.equal((await runCli(['scan', '.', '--fix-dry-run', '--fail-on', 'off'], root)).code, EXIT_CODES.ok);
  assert.deepEqual(await readdir(path.join(root, '.github/workflows')), ['ci.yml']);
});

test('git applies the printed diff and gets the same file', async (t) => {
  if (spawnSync('git', ['--version']).status !== 0) {
    t.diagnostic('git is not installed here');
    return;
  }
  const steps = `      - run: echo "${TITLE}"\n      - name: x\n        env:\n          A: 1\n\n        run: |\n          a\n          echo "${ISSUE}"\n          b\n          echo ${ISSUE}`;
  for (const text of [HEAD + steps, (HEAD + steps).replaceAll('\n', '\r\n')]) {
    const root = await makeTree(t, repo(text));
    const { files } = planFixes(await scan({ root }));
    // Git for Windows changes line endings unless told not to.
    const git = spawnSync('git', ['-c', 'core.autocrlf=false', 'apply', '--unidiff-zero', '--whitespace=nowarn', '-'], { cwd: root, input: formatFixDiff(files) });
    assert.equal(git.status, 0, String(git.stderr));
    assert.equal(await readFile(path.join(root, FILE), 'utf8'), files[0].after);
  }
});

test('control characters of a file reach neither the diff nor the list', async (t) => {
  const { files, fixed, skipped } = await plan(t, `${HEAD}      - run: |\n          echo "${TITLE}" ##[error]x \u202e\n          printf '\t'\n`);
  assert.equal(files.length, 1);
  const diff = formatFixDiff(files);
  assert.ok(!diff.includes('\u202e') && !diff.includes('##['));
  const text = formatFixSummary({ fixed: fixed.map((entry) => ({ ...entry, file: 'a\u001b[31m\nb.yml' })), skipped });
  assert.ok(!text.includes('\u001b') && text.split('\n').length === 3);
});

test('messages never repeat the expression or the script', async (t) => {
  const root = await makeTree(t, repo(`${HEAD}      - run: eval "s3cr3t \${{ inputs.marker }}"\n      - run: echo "s3cr3t \${{ inputs.marker }}"\n`));
  const { stderr } = await runCli(['scan', '.', '--fix', '--fail-on', 'off'], root);
  assert.ok(!stderr.includes('s3cr3t') && !stderr.includes('inputs.marker'));
});

test('suppressed findings, excluded files and a rule that is off are left alone', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}" # sentinel-ignore-line actions/script-injection\n`;
  const plain = `${HEAD}      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, {
    ...repo(text),
    '.github/workflows/other.yml': plain,
    '.github/workflows/off.yml': plain,
    'off.json': JSON.stringify({ rules: { [RULE]: 'off' } }),
  });
  await runCli(['scan', '.', '--fix', '--config', 'off.json'], root);
  assert.equal(await readFile(path.join(root, '.github/workflows/off.yml'), 'utf8'), plain);
  await runCli(['scan', '.', '--fix', '--exclude', '**/off.yml'], root);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);
  assert.equal(await readFile(path.join(root, '.github/workflows/off.yml'), 'utf8'), plain);
  assert.notEqual(await readFile(path.join(root, '.github/workflows/other.yml'), 'utf8'), plain);
});

test('findings that a baseline knows are not fixed, and only a missing one is stale', async (t) => {
  const old = `${HEAD}      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, { ...repo(old), 'gone.js': 'eval(x);\n' });
  await runCli(['scan', '.', '--write-baseline', 'baseline.json'], root);
  await writeFile(path.join(root, 'gone.js'), '\n');
  await writeFile(path.join(root, FILE), `${old}      - run: echo "${ISSUE}"\n`);
  const dry = await runCli(['scan', '.', '--fix-dry-run', '--baseline', 'baseline.json'], root);
  assert.match(dry.stderr, /would fix 1 finding in 1 file, skipped 0/);
  const { code, stdout } = await runCli(['scan', '.', '--fix', '--baseline', 'baseline.json', '--json'], root);
  assert.equal(code, EXIT_CODES.ok);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), `${old}      - env:\n          ISSUE_TITLE: ${ISSUE}\n        run: echo "$ISSUE_TITLE"\n`);
  const { baseline } = JSON.parse(stdout);
  assert.deepEqual([baseline.known, baseline.new], [1, 0]);
  assert.deepEqual(baseline.stale.map((entry) => entry.file), ['gone.js']);
});

test('a new copy of a known finding is repaired with it, or both stay and the scan fails', async (t) => {
  const old = `      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, repo(HEAD + old));
  await runCli(['scan', '.', '--write-baseline', 'baseline.json'], root);
  const fix = (...more) => runCli(['scan', '.', '--baseline', 'baseline.json', ...more], root);
  const now = () => readFile(path.join(root, FILE), 'utf8');

  // --fix cannot repair the copy behind eval. With one copy less, the baseline would cover it.
  const other = `      - run: echo "${ISSUE}"\n`;
  for (const lines of [[old, old.replace('echo', 'eval')], [old.replace('echo', 'eval'), old]]) {
    await writeFile(path.join(root, FILE), HEAD + lines.join('') + other);
    const held = await fix('--fix');
    assert.equal(held.code, EXIT_CODES.findings);
    assert.match(held.stderr, /an equal finding in this file was left, and the baseline cannot tell which of them is new/);
    assert.match(held.stderr, /the command that receives it can run its input as code/);
    assert.match(held.stderr, /fixed 1 finding in 1 file, skipped 2/);
    assert.ok((await now()).startsWith(HEAD + lines.join('')));
    assert.equal((await fix()).code, EXIT_CODES.findings, 'the next scan fails too');
  }

  await writeFile(path.join(root, FILE), `${HEAD}      - run: echo "new ${TITLE}"\n${old}`);
  const both = await fix('--fix');
  assert.equal(both.code, EXIT_CODES.ok);
  assert.match(both.stderr, /fixed 2 findings in 1 file, skipped 0/);
  assert.equal((await now()).split('echo ')[1].startsWith('"new $PR_TITLE"'), true);
});

test('--fix says how many known findings it left, whatever the report is', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n      - run: echo "${ISSUE}"\n`;
  const root = await makeTree(t, repo(text));
  await runCli(['scan', '.', '--write-baseline', 'baseline.json'], root);
  const notice = 'sentinel-lint: left 2 known findings of actions/script-injection, run without --baseline to fix them\n';
  for (const more of [['--fix'], ['--fix', '--quiet'], ['--fix-dry-run'], ['--fix', '--json'], ['--fix', '--sarif', '--output', 'out.sarif'], ['--fix', '--format', 'agent']]) {
    const { code, stdout, stderr } = await runCli(['scan', '.', '--baseline', 'baseline.json', ...more], root);
    assert.equal(code, EXIT_CODES.ok);
    assert.ok(stderr.includes(notice), more.join(' '));
    assert.ok(!stdout.includes('run without --baseline'));
  }
  for (const more of [['--baseline', 'baseline.json'], ['--fix-dry-run']]) assert.ok(!(await runCli(['scan', '.', ...more], root)).stderr.includes('known findings of'));
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);
});

test('copies of a finding that differ only in who writes the text are repaired together or both stay', async (t) => {
  const input = '${{ inputs.name }}';
  const head = 'on:\n  workflow_dispatch:\n    inputs:\n      name: {type: string}\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n';
  const own = `      - run: echo "${input}"\n`;
  const root = await makeTree(t, repo(head + own));
  await runCli(['scan', '.', '--write-baseline', 'baseline.json'], root);
  const go = (...more) => runCli(['scan', '.', '--baseline', 'baseline.json', ...more], root);
  const now = () => readFile(path.join(root, FILE), 'utf8');
  assert.equal((await go()).code, EXIT_CODES.ok);

  // The new step also prints the output of a program, so it has the higher severity and another note.
  const mixed = `      - run: echo "${input} $(cat out.txt)"\n`;
  const text = `${head}${own}${mixed}`;
  await writeFile(path.join(root, FILE), text);
  const report = (await go('--format', 'agent')).stdout;
  assert.match(report, /- critical `actions\/script-injection` at `[^`]*:11`/);
  assert.match(report, /- warning \[known\] `actions\/script-injection` at `[^`]*:10`/);
  assert.match(report, /note: `Only someone with write access/);
  assert.match(report, /note: `Not known who writes all of this script: it uses the output of a command/);
  assert.equal(report.match(/^ {2}fix: /gm).length, 1);
  assert.match(report, /# repairs script injection \(2 findings\)/);
  const both = await go('--fix');
  assert.equal(both.code, EXIT_CODES.ok);
  assert.match(both.stderr, /fixed 2 findings in 1 file, skipped 0/);

  for (const order of [[own, mixed.replace('echo', 'eval')], [mixed.replace('echo', 'eval'), own]]) {
    await writeFile(path.join(root, FILE), head + order.join(''));
    const held = await go('--fix');
    assert.equal(held.code, EXIT_CODES.findings);
    assert.match(held.stderr, /skipped 2/);
    assert.equal(await now(), head + order.join(''));
    assert.equal((await go()).code, EXIT_CODES.findings, 'the next scan fails too');
  }
});

test('a new baseline written with --fix holds only what is left', async (t) => {
  const root = await makeTree(t, repo(`${HEAD}      - run: echo "${TITLE}"\n      - run: eval "${ISSUE}"\n`));
  assert.equal((await runCli(['scan', '.', '--fix', '--write-baseline', 'baseline.json'], root)).code, EXIT_CODES.ok);
  assert.equal(JSON.parse(await readFile(path.join(root, 'baseline.json'), 'utf8')).entries.length, 1);
});

test('the flags are checked', async (t) => {
  assert.equal(parseArgv(['scan', '--fix']).fix, true);
  assert.equal(parseArgv(['--fix-dry-run']).fixDryRun, true);
  for (const argv of [
    ['rules', '--fix'], ['init', '--fix-dry-run'], ['scan', '--fix', '--fix-dry-run'], ['scan', '--fix-dry-run', '--json'],
    ['scan', '--fix-dry-run', '--output', 'a'], ['scan', '--fix-dry-run', '--write-baseline', 'a'], ['scan', '--fix=yes'],
  ]) {
    assert.throws(() => parseArgv(argv), UsageError, argv.join(' '));
  }
  const text = `${HEAD}      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, repo(text));
  for (const flag of ['--output', '--write-baseline']) {
    assert.equal((await runCli(['scan', '.', '--fix', flag, FILE], root)).code, EXIT_CODES.usage);
    assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);
  }
});

test('one file or the .github folder can be fixed by path', async (t) => {
  for (const target of [FILE, '.github']) {
    const root = await makeTree(t, repo(`${HEAD}      - run: echo "${TITLE}"\n`));
    await runCli(['scan', target, '--fix'], root);
    assert.match(await readFile(path.join(root, FILE), 'utf8'), /\$PR_TITLE/);
  }
});

test('a preview skips a workflow link just as --fix does', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, { ...repo(text), 'templates/ci.txt': text });
  const alias = '.github/workflows/shared.yml';
  if (!(await makeSymlink(t, path.join(root, 'templates/ci.txt'), path.join(root, alias), 'file'))) return;
  const preview = await runCli(['scan', root, '--fix-dry-run'], root);
  assert.match(preview.stderr, /would fix 1 finding in 1 file, skipped 1/);
  assert.match(preview.stderr, /skipped .*shared\.yml.*link/);
  assert.ok(preview.stdout.includes(FILE));
  assert.ok(!preview.stdout.includes(alias));
  const applied = await runCli(['scan', root, '--fix'], root);
  assert.match(applied.stderr, /fixed 1 finding in 1 file, skipped 1/);
  assert.equal(await readFile(path.join(root, alias), 'utf8'), text);
});

test('a link to a workflow is never written through', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n`;
  const outside = await makeTree(t, { 'ci.yml': text, 'flows/ci.yml': text });
  const root = await makeTree(t, repo('on: push\n'));
  if (!(await makeSymlink(t, path.join(outside, 'ci.yml'), path.join(root, '.github/workflows/link.yml')))) return;
  await runCli(['scan', '.', '--fix'], root);
  const named = await runCli(['scan', '.github/workflows/link.yml', '--fix'], root);
  assert.ok(!named.stderr.includes('with PR_TITLE'));
  assert.equal(await readFile(path.join(outside, 'ci.yml'), 'utf8'), text);
});

test('a file or folder that becomes a link after the scan is not written', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n`;
  const outside = await makeTree(t, { 'ci.yml': text });
  for (const swapFolder of [false, true]) {
    const root = await makeTree(t, repo(text));
    const planned = planFixes(await scan({ root }));
    const folder = path.join(root, '.github', 'workflows');
    const moved = swapFolder ? folder : path.join(folder, 'ci.yml');
    await rename(moved, path.join(root, 'moved'));
    if (!(await makeSymlink(t, swapFolder ? outside : path.join(outside, 'ci.yml'), moved, swapFolder ? 'dir' : 'file'))) return;
    const { files, skipped } = await applyFixes(root, planned);
    assert.deepEqual(files, []);
    assert.match(skipped[0].reason, /not written/);
    assert.equal(await readFile(path.join(outside, 'ci.yml'), 'utf8'), text);
    assert.deepEqual(await readdir(outside), ['ci.yml']);
  }
});

test('a file outside the folder is refused', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, repo(text));
  const other = await makeTempDir(t);
  const { files, skipped } = await applyFixes(other, planFixes(await scan({ root })));
  assert.deepEqual(files, []);
  assert.match(skipped[0].reason, /outside the scanned folder/);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);
});

test('a file that changed after the scan is not written', async (t) => {
  const root = await makeTree(t, repo(`${HEAD}      - run: echo "${TITLE}"\n`));
  const planned = planFixes(await scan({ root }));
  await writeFile(path.join(root, FILE), 'on: push\n');
  const { files, fixed, skipped } = await applyFixes(root, planned);
  assert.deepEqual([files, fixed], [[], []]);
  assert.match(skipped[0].reason, /changed after the scan/);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), 'on: push\n');
});

test('previews skip non-UTF-8 workflows but allow a literal replacement character', async (t) => {
  const text = `# \ufffd\r\n${HEAD}      - run: echo "${TITLE}"`;
  for (const bytes of [
    Buffer.concat([Buffer.from('# '), Buffer.from([0xe9]), Buffer.from(text)]),
    Buffer.from(`\ufeff${text}`, 'utf16le'),
    Buffer.from(text, 'utf16le'),
  ]) {
    const root = await makeTree(t, repo(bytes));
    const preview = await runCli(['scan', root, '--fix-dry-run'], root);
    assert.equal(preview.stdout, '');
    assert.match(preview.stderr, /not valid UTF-8/);
    assert.match(preview.stderr, /would fix 0 findings in 0 files, skipped 1/);
    assert.deepEqual(await readFile(path.join(root, FILE)), bytes);
  }
  const root = await makeTree(t, repo(`\ufeff${text}`));
  assert.match((await runCli(['scan', root, '--fix-dry-run'], root)).stdout, /PR_TITLE/);
});

test('a file that is not valid UTF-8 is not written', async (t) => {
  const bytes = Buffer.concat([Buffer.from('# '), Buffer.from([0xe9]), Buffer.from(`\n${HEAD}      - run: echo "${TITLE}"\n`)]);
  const root = await makeTree(t, repo(bytes));
  const { stderr } = await runCli(['scan', '.', '--fix'], root);
  assert.match(stderr, /not valid UTF-8/);
  assert.deepEqual(await readFile(path.join(root, FILE)), bytes);
});

test('the file mode is kept, and another hard link keeps the old text', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, repo(text));
  const other = path.join(await makeTempDir(t), 'copy.yml');
  await link(path.join(root, FILE), other);
  if (process.platform !== 'win32') await chmod(path.join(root, FILE), 0o640);
  await runCli(['scan', '.', '--fix'], root);
  assert.match(await readFile(path.join(root, FILE), 'utf8'), /\$PR_TITLE/);
  assert.equal(await readFile(other, 'utf8'), text);
  if (process.platform !== 'win32') assert.equal((await stat(path.join(root, FILE))).mode & 0o777, 0o640);
});

test('a file that would grow over the size limit is left alone', async (t) => {
  const text = `${HEAD}      - run: echo "${TITLE}"\n`;
  const root = await makeTree(t, repo(text));
  const { files, skipped } = planFixes(await scan({ root }), { maxFileSize: text.length + 10 });
  assert.deepEqual(files, []);
  assert.match(skipped[0].reason, /maxFileSize/);
});

test('large inputs are planned quickly', async (t) => {
  const line = `echo "${ISSUE}"`;
  const inputs = [
    [HEAD + `      - run: ${line}\n`.repeat(9000), 9000],
    [HEAD + `      - run: |\n` + `          ${line}\n`.repeat(1100), 1100],
    [HEAD + `      - run: ${line} ${'| cat '.repeat(8000)}\n`, 1],
    [HEAD + `      - run: |\n          ${line}\n          ${'$('.repeat(20000)}\n`, 0],
    [HEAD + `      - run: |\n          ${line}\n          ${'${a:-'.repeat(8000)}\n`, 0],
    [HEAD + `      - name: &a x\n        run: ${line}\n`.repeat(6000), 0],
    [HEAD + `      - run: |\n          ${line}\n` + '          # filler\n'.repeat(52000), 0],
  ];
  for (const [text, expected] of inputs) {
    const root = await makeTree(t, repo(text));
    const result = await scan({ root });
    const elapsed = startTimer();
    const { fixed } = planFixes(result);
    const took = elapsed();
    assert.ok(took < 10000, `took ${Math.round(took)} ms`);
    assert.equal(fixed.length, expected);
  }
});

const V = ISSUE;

/** Each script stays as it is, and every reason for it matches. */
async function assertSkipped(t, cases, reason, extra = '') {
  for (const script of cases) {
    const result = await fixScript(t, script, extra);
    assert.equal(result.run, script);
    assert.ok(result.reasons.length > 0, `no finding: ${script}`);
    for (const given of result.reasons) assert.match(given, reason, script);
  }
}

/** Each script is fixed completely. */
async function assertFixed(t, cases, extra = '') {
  for (const script of cases) {
    const result = await fixScript(t, script, extra);
    assert.deepEqual(result.reasons, [], script);
    assert.ok(!result.run.includes('github.event.issue'), script);
  }
}

test('a value that is written to a file is skipped when the script runs or reads files', async (t) => {
  const write = `printf '%s\\n' "${V}"`;
  await assertSkipped(t, [
    `${write} > copy.txt\nsh copy.txt`,
    `${write} > copy.txt\nread -r U < copy.txt\neval "$U"`,
    `${write} >> copy.txt\n. ./copy.txt`,
    `${write} >| copy.txt\nsource copy.txt`,
    `${write} &> copy.txt\nbash < copy.txt`,
    `${write} 1> copy.txt\nU=$(cat copy.txt)`,
    `${write} >& copy.txt\n./copy.txt`,
    `${write} | tee copy.txt\nsh copy.txt`,
    `${write} | tr a b | tee -a "$F"\nsh copy.txt`,
    `${write} | dd of=copy.txt\nsh copy.txt`,
    `${write} | cp /dev/stdin copy.txt\nsh copy.txt`,
    `{ ${write}; } > copy.txt\nsh copy.txt`,
    `( ${write} ) > copy.txt\nsh copy.txt`,
    `if true; then\n  ${write}\nfi > copy.txt\nsh copy.txt`,
    `f() { ${write}; }\nf > copy.txt\nsh copy.txt`,
    `exec > copy.txt\n${write}\nsh copy.txt`,
    `exec 3>copy.txt\n${write} >&3\nsh copy.txt`,
    `cat > copy.txt <<EOF\n${V}\nEOF\nsh copy.txt`,
    `T="${V}"\necho "$T" > copy.txt\nsh copy.txt`,
    `T="${V}"\nU="a $T"\ncat <<EOF > copy.txt\n$U\nEOF\nmake`,
    `echo "${V}" | { read -r T; echo "$T" > copy.txt; }\nsh copy.txt`,
    `for i in 1 2; do\n  [ -f copy.txt ] && sh copy.txt\n  ${write} > copy.txt\ndone`,
    `${write} > copy.txt\nU=\`cat copy.txt\`\necho "$U"`,
    `${write} >> "$GITHUB_OUTPUT"\nsh "$GITHUB_OUTPUT"`,
    `GITHUB_OUTPUT=copy.txt\n${write} >> "$GITHUB_OUTPUT"\nsh copy.txt`,
    `${write} | while read -r; do echo "$REPLY" > copy.txt; done\nsh copy.txt`,
    `${write} | while read -r l; do cat > copy.txt; done\nsh copy.txt`,
    `export T="${V}"\nenv > copy.txt\nsh copy.txt`,
  ], /written to a file|script file|later uses|not a fixed name/);
  await assertSkipped(t, [
    `T="${V}"\nfor U in "$T"; do eval "$U"; done`,
    `T="${V}"\necho "$T" | { read -r U; eval "$U"; }`,
  ], /later uses|unsafe way/);
  await assertFixed(t, [
    `${write} > copy.txt`,
    `${write} > copy.txt\necho done\nexit 0`,
    `mkdir -p out\ncat > out/copy.txt <<EOF\n${V}\nEOF`,
    `${write} >> "$GITHUB_OUTPUT"\nsh build.sh`,
    `${write} >> $GITHUB_STEP_SUMMARY\nnpm test`,
    `${write} | tee -a "\${GITHUB_STEP_SUMMARY}"\nnpm test`,
    `${write} > /dev/null 2>&1\nnpm test`,
    `${write} >&2\nnpm test`,
    `${write}\nnpm test > log.txt\ncat log.txt`,
  ]);
});

test('a value that is piped or fed into a function of the script is skipped', async (t) => {
  const write = `printf '%s\\n' "${V}"`;
  await assertSkipped(t, [
    `fn() { sh; }\n${write} | fn`,
    `function fn { sh; }\n${write} | fn`,
    `function fn() ( sh )\n${write} |\n  fn`,
    `fn() { sh; }\n${write} | tr a b | "fn"`,
    `fn() { sh; }\n${write} | \\\n  \\fn`,
    `${write} | fn\nfn() { sh; }`,
    `fn() { sh; }\n{ ${write}; } | fn`,
    `fn() { sh; }\nfn <<< "${V}"`,
    `fn() { sh; }\nfn <<EOF\n${V}\nEOF`,
    `fn() { sh; }\n${write} | while read -r l; do fn; done`,
    `fn() { sh; }\nwhile read -r l; do fn; done <<< "${V}"`,
    `T="${V}"\nfn() { sh; }\necho "$T" | fn`,
    `T="${V}"\nfn() { eval "$1"; }\nfn "$T"`,
    `T="${V}"\nfn() { local x="$1"; eval "$x"; }\nfn "$T"`,
  ], /function of the script|later uses|unsafe way|not a fixed name/);
  await assertSkipped(t, [
    `${write} | while read -r l; do sh; done`, `${write} | for i in 1; do sh; done`, `${write} | { read -r x\nsh; }`,
    `${write} | if read -r x; then sh; fi`,
  ], /as code|not a fixed name/);
  await assertFixed(t, [`fn() { sh; }\nfn < /dev/null\n${write} | tr a b`, `fn() { echo ok; }\n${write}\nfn`]);
});

test('a script with output process substitution, an alias or coproc is skipped whole', async (t) => {
  const write = `printf '%s\\n' "${V}"`;
  await assertSkipped(t, [
    `${write} > >(sh)`,
    `${write} | tee >(sh)`,
    `exec > >(sh)\necho "${V}"`,
    `echo "${V}"\nls | tee >(wc -l)`,
    `X=$(${write} > >(sh))`,
    `${write} | tee \${F:->(sh)}`,
    `echo "${V}"\necho \`tee >(sh) < x\``,
    `eval 'exec > >(sh)'\necho "${V}"`,
  ], /hands output to a command|as code/);
  await assertSkipped(t, [
    `alias ev='eval'\nev "echo ${V}"`,
    `"alias" ev=eval\nev "echo ${V}"`,
    `\\alias ev=eval\nev "echo ${V}"`,
    `al''ias ev=eval\nev "echo ${V}"`,
    `builtin alias ev=eval\nev "echo ${V}"`,
    `if true; then alias ev=eval; fi\nev "echo ${V}"`,
    `f() { alias ev=eval; }\nf\nev "echo ${V}"`,
    `shopt -s expand_aliases\nBASH_ALIASES[ev]=eval\nev "echo ${V}"`,
    `eval 'alias ev=eval'\nev "echo ${V}"`,
    `echo "${V}"\nalias ll='ls -l'`,
  ], /alias/);
  await assertSkipped(t, [
    `coproc "${V}" runner.sh`,
    `echo "${V}"\ncoproc cat`,
    `coproc NAME { sh; }\necho "${V}" >&"\${NAME[1]}"`,
  ], /coproc/);
  await assertFixed(t, [
    `# alias, coproc and >(sh) are only words here\necho "${V}"`,
    `echo "use alias or coproc, or >(cat)" "${V}"`,
    `vercel alias set a b\necho "${V}"`,
    `diff <(sort a) <(sort b)\necho "${V}"`,
  ]);
});

test('what a function of the script prints is not followed', async (t) => {
  const print = `printf '%s\\n' "${V}"`;
  await assertSkipped(t, [
    `f() { ${print}; }\neval "$(f)"`,
    `f() { ${print}; }\nU=$(f)\neval "$U"`,
    `f() { ${print}; }\n. <(f)`,
    `main() { eval "$(f)"; }\nf() { ${print}; }\nmain`,
    `main() { f | sh; }\nf() { ${print}; }\nmain`,
    `main() { f > a; sh a; }\nf() { ${print}; }\nmain`,
  ], /output of one of its functions|as code|written to a file/);
  await assertFixed(t, [`log() { echo "$1"; }\nlog hi\necho "${V}"`]);
});

test('awk and sed are skipped when they run a command or write a file that is used', async (t) => {
  const print = `printf '%s\\n' "${V}"`;
  await assertSkipped(t, [
    `${print} | awk '{print | "sh"}'`,
    `${print} | awk '{system($0)}'`,
    `${print} | gawk -f run.awk`,
    `${print} | sed 's/a/b/e'`,
    `${print} | sed e`,
    `${print} | sed -f run.sed`,
    `${print} | awk '{print > "a"}'\nsh a`,
    `${print} | sed -n 'w a'\nsh a`,
    `${print} | sed 's/a/b/w a'\nsh a`,
    `${print} | split -l 1 - x\nsh xaa`,
  ], /as code|written to a file/);
  await assertFixed(t, [
    `${print} | awk '{print $1}'\nnpm test`,
    `${print} | sed 's/new/old/'\nnpm test`,
    `${print} | sed -e 's/[^a-z]/-/g' | tr A-Z a-z`,
  ]);
});

test('a value is skipped where bash runs a copy of it in a less visible way', async (t) => {
  const set = `T="${V}"`;
  await assertSkipped(t, [
    `echo "${V}"\neval "$_"`,
    `: "${V}"\n$_`,
    `${set}\necho "$T"\nsh -c "\${_}"`,
    `${set}\ndeclare -i n="$T"`,
    `${set}\ndeclare -i n\nn="$T"`,
    `f() { local -ri n="$1"; }\n${set}\nf "$T"`,
    `${set}\nx=abc\necho "\${x:T}"`,
    `${set}\na=(1)\necho "\${a[T]}"`,
    `${set}\na=(1)\necho "\${a[$T]}"`,
    `${set}\nPS4="$T"\nset -x`,
    `for PS4 in "${V}"; do set -x; :; done`,
    `${set}\ne=eval\n$e "$T"`,
    `${set}\n$(echo sh) -c "$T"`,
    `echo "${V}" | /bin/s?`,
    `git config alias.x "!${V}"`,
  ], /\$_|arithmetic|as code|chooses|not a fixed name|unsafe way/);
  await assertFixed(t, [
    `${set}\necho "\${T:-none}" "\${T#a}"`,
    `${set}\na=(1 2)\necho "\${a[0]}" "\${a[@]:1}"`,
    `git commit -m "${V}"`,
  ]);
});

test('a value is skipped where bash reads it as a parameter, or a container hands it to a shell', async (t) => {
  const set = `T="${V}"`;
  await assertSkipped(t, [
    `${set}\necho "\${!T}"`,
    `${set}\necho "\${!T:-none}"`,
    `${set}\nU="$T"\necho "\${!U}"`,
    `read -r T <<< "${V}"\necho "\${!T}"`,
    `${set}\ndeclare -n r="$T"\necho "$r"`,
    `f() { local -rn r="$1"; echo "$r"; }\n${set}\nf "$T"`,
    `docker run --entrypoint sh img "${V}"`,
    `docker run --rm --entrypoint=bash img "${V}"`,
    `${set}\npodman run --entrypoint sh img "$T"`,
    `echo "${V}" | docker run -i --entrypoint sh img`,
  ], /as code|unsafe way|name of a variable|names a variable|variable/);
  await assertFixed(t, [
    `${set}\na=(1 2)\necho "$T" "\${!a[@]}"`,
    `docker build --label "title=${V}" .`,
  ]);
});

test('PowerShell keeps a variable that is used for more than printing', async (t) => {
  const shell = '        shell: pwsh\n';
  const set = `$t = "${V}"`;
  await assertSkipped(t, [
    `${set}\nInvoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $t }`,
    `${set}\nInvoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList $t`,
    `${set}\nwmic process call create $t`,
    `${set}\nschtasks /create /tn x /tr $t /sc once /st 00:00`,
    `${set}\nFoo \${t}`,
    `${set}\nFoo $T`,
    `${set}\nFoo $script:t`,
    `${set}\nFoo @t`,
    `${set}\nFoo "run $t"`,
    `${set}\nWrite-Host "$($t)"`,
    `${set}\nWrite-Host "$(Foo $t)"`,
    `${set}\nFoo (Get-Variable t).Value`,
    `${set}\nFoo (gv t -ValueOnly)`,
    `${set}\nFoo $variable:t`,
    `${set}\n$u = $t\nFoo $u`,
    `${set}\nWrite-Output $t | Foo`,
    `${set}\nWrite-Output $t\n| Foo`,
    `${set}\nWrite-Host $t > a.txt`,
    `${set}\n$c = $(\n  Write-Output $t\n)\nFoo $c`,
    `function f {\n  Write-Output "${V}"\n}\nFoo (f)`,
    `$c =\n  Write-Output "${V}"\nFoo $c`,
    `Foo $t\n${set}`,
    `$OFS = "${V}"`,
    `Set-Alias echo Foo\necho "${V}"`,
    `${set}\nFoo $ExecutionContext.SessionState.PSVariable.GetValue('t')`,
  ], /more than printed text|double quoted string/, shell);
  await assertFixed(t, [
    `${set}\nWrite-Host $t`,
    `${set}\nWrite-Host "title: $t \${t}" -ForegroundColor Green\necho $T\n# Foo $t`,
    `$t = "default"\n${set}\nWrite-Output "$t"`,
    `${set}\nFoo $title`,
    `if ($true) {\n  Write-Host "${V}"\n}`,
  ], shell);
});

test('without quotes only a branch name is fixed', async (t) => {
  await assertSkipped(t, [
    `printf '%s\\n' ${V}`,
    `echo ${V}`,
    `echo --t=${V}.txt`,
    `[ ${V} = x ]`,
    `case ${V} in a) echo y ;; esac`,
    `T=${V}`,
    `cat <<< ${V}`,
    `echo x$(printf %s ${V})`,
    'echo ${{ github.event.pull_request.body }}',
    'echo ${{ github.head_ref || github.event.pull_request.title }}',
  ], /free text/);
  for (const name of [
    'github.head_ref', 'github.event.pull_request.head.ref', 'github.event.pull_request.base.ref',
    'github.event.workflow_run.head_branch', "github.head_ref || 'main'",
  ]) {
    const result = await fixScript(t, `echo \${{ ${name} }}`);
    assert.deepEqual(result.reasons, [], name);
  }
});

test('large scripts with written files and many variables are planned quickly', async (t) => {
  const many = (line) => Array.from({ length: 900 }, (_, index) => line(index)).join('');
  const inputs = [
    HEAD + `      - run: |\n${many((n) => `          v${n}="${ISSUE}"; echo "$v${n}" > f${n}\n`)}          sh x\n`,
    HEAD + `      - run: |\n${many((n) => `          while read -r a${n}; do\n`)}${many(() => '          done\n')}          echo "${ISSUE}" > f; sh f\n`,
    HEAD + `      - run: |\n          echo "${ISSUE}" | sed '/${'e'.repeat(300000)}-' > f; sh f\n`,
    HEAD + `      - run: |\n          echo "${ISSUE}" "${'\\${a[x'.repeat(40000)}"; make\n`,
    HEAD + `      - run: |\n          echo "${ISSUE}"; echo '${'${a[x'.repeat(60000)}'; make\n`,
    HEAD + `      - shell: pwsh\n        run: |\n${many((n) => `          $v${n} = "${ISSUE}"\n          Write-Host $v${n}\n`)}`,
  ];
  for (const text of inputs) {
    const root = await makeTree(t, repo(text));
    const result = await scan({ root });
    const elapsed = startTimer();
    planFixes(result);
    const took = elapsed();
    assert.ok(took < 10000, `took ${Math.round(took)} ms`);
  }
});

test('a value fed through a dynamic read target or a file descriptor is skipped', async (t) => {
  await assertSkipped(t, [
    `target=x\nread "$target" <<< "${V}"\neval "$x"`,
    `target=x\nread -r "$target" <<< "${V}"\neval "$x"`,
    `arrname=arr\nread -a "$arrname" <<< "${V}"\neval "\${arr[0]}"`,
  ], /later uses|variable|not a fixed name|read receives/);
  await assertSkipped(t, [
    `exec 3<<< "${V}"\nbash -s <&3`,
    `exec 3<<< "${V}"\nsh <&3`,
    `exec 3<<< "${V}"\n. /dev/fd/3`,
    `exec 3<<< "${V}"\nread -u 3 x\neval "$x"`,
    `exec 3<<< "${V}"\nmapfile -u 3 arr\neval "\${arr[0]}"`,
    `exec 3<<< "${V}"\ncat <&3 > out\neval "$(cat out)"`,
    `cat <<< "${V}" > out\nexec 3< out\nbash <&3`,
    `exec {fd}<<< "${V}"\nbash <&$fd`,
  ], /later uses|as code|written to a file|not a fixed name|numbered file descriptor/);
});

test('an env value with padding or a final newline is not the expression alone', async (t) => {
  for (const value of [`" ${TITLE} "`, `|\n            ${TITLE}`]) {
    const result = await fixScript(t, `echo "${TITLE}"`, `        env:\n          LABEL: ${value}\n`);
    assert.equal(result.run, 'echo "$PR_TITLE"');
    assert.equal(result.env.PR_TITLE, TITLE);
  }
});
