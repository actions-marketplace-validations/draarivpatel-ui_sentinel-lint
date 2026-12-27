/**
 * Ways in which text from outside reached an input, a variable or a script that
 * was taken for harmless. A severity is only lowered when every source is known.
 */
import assert from 'node:assert/strict';
import { symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { formatBaseline } from '../src/baseline.mjs';
import { run } from '../src/cli.mjs';
import { scan } from '../src/engine.mjs';
import { formatReport } from '../src/reporters/index.mjs';
import { byRule, captureStream, makeTree, scanTree } from './helpers.mjs';

const SCRIPT = 'actions/script-injection';
const DATAFLOW = 'actions/expression-dataflow';
const ENV_FILE = 'actions/env-file-injection';
const FLOW = '.github/workflows/';
const ACTION = '.github/actions/say/action.yml';
const TITLE = '${{ github.event.pull_request.title }}';

const composite = (...steps) => `inputs:\n  text:\n    description: x\nruns:\n  using: composite\n  steps:\n${steps.join('')}`;
const SAY = composite('    - shell: bash\n      run: echo "${{ inputs.text }}"\n');
const job = (...steps) => `  a:\n    runs-on: ubuntu-latest\n    steps:\n${steps.join('')}`;
const flow = (on, ...steps) => `on:\n${on}\npermissions: {}\njobs:\n${job(...steps)}`;
const uses = (target, value) => `      - uses: ${target}\n        with:\n          text: ${value}\n`;
const echo = (expression) => `      - run: echo "\${{ ${expression} }}"\n`;
const BY_HAND = '  workflow_dispatch:\n    inputs:\n      text:\n        type: string\n      flag:\n        type: boolean';
const TARGET = flow(BY_HAND, echo('inputs.text'));

const severities = async (t, tree, ruleId = SCRIPT, options = {}) => byRule(await scanTree(t, tree, options), ruleId).map((finding) => finding.severity);
async function first(t, tree, file = `${FLOW}target.yml`, options = {}) {
  const found = byRule(await scanTree(t, tree, options), SCRIPT).filter((finding) => finding.file === file);
  assert.equal(found.length, 1, JSON.stringify(found));
  return found[0];
}

test('a boolean input does not hide other text in the same expression', async (t) => {
  for (const expression of ['inputs.flag || steps.m.outputs.t', "format('{0}{1}', inputs.flag, steps.m.outputs.t)", 'steps.m.outputs[inputs.flag]', 'inputs.flag || env.NOT_SET', 'needs[inputs.flag].outputs.t', 'steps[steps.c.outputs.n].outputs[inputs.flag]']) {
    const value = `\${{ ${expression} }}`;
    const tree = { [`${FLOW}a.yml`]: flow(BY_HAND,
      echo(expression),
      `      - run: echo "A=${value}" >> "$GITHUB_ENV"\n`,
      `      - uses: actions/github-script@v7\n        with:\n          script: console.log("${value}")\n`,
      `      - env:\n          T: ${value}\n        run: echo $T\n`) };
    const result = await scanTree(t, tree);
    const rules = [[SCRIPT, 'critical'], [ENV_FILE, 'critical'], ['actions/github-script-injection', 'critical']];
    // An index only picks one of the values. The dataflow rule never looked at that.
    if (!expression.includes('[')) rules.push([DATAFLOW, 'error']);
    for (const [ruleId, severity] of rules) {
      const found = byRule(result, ruleId);
      assert.ok(found.length > 0, `${ruleId} ${expression}`);
      for (const finding of found) assert.equal(finding.severity, severity, `${ruleId} ${expression}`);
    }
  }
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: flow(BY_HAND, echo('inputs.flag'), echo("inputs.flag || 'x'")) }), []);
});

test('a variable of the job is not known when a step can write it again', async (t) => {
  const actions = {
    'a script': composite('    - shell: bash\n      run: echo "REF=$T" >> "$GITHUB_ENV"\n'),
    'JavaScript of github-script': composite("    - uses: actions/github-script@v7\n      with:\n        script: core.exportVariable('REF', 'x')\n"),
    'a script given to another action': composite('    - uses: some/runner@v1\n      with:\n        run: echo "REF=x" >> $GITHUB_ENV\n'),
    'an action behind it': composite('    - uses: ./.github/actions/inner\n'),
    'a program': 'runs:\n  using: node20\n  main: index.js\n',
    // Not a local action, but any step before the call.
    'an action of others': null,
    'a script file': null,
  };
  for (const [name, setup] of Object.entries(actions)) {
    const found = await first(t, {
      [ACTION]: SAY,
      ...(setup === null ? {} : { '.github/actions/setup/action.yml': setup }),
      '.github/actions/inner/action.yml': actions['a script'],
      [`${FLOW}a.yml`]: `on: pull_request_target\npermissions: {}\nenv:\n  REF: main\njobs:\n${job(setup !== null ? '      - uses: ./.github/actions/setup\n' : name === 'a script file' ? '      - run: ./setup.sh\n' : '      - uses: some/setup@v1\n', uses('./.github/actions/say', '${{ env.REF }}'))}`,
    }, ACTION);
    assert.equal(found.severity, 'critical', name);
    assert.match(found.note, /^Not known who writes this input/, name);
  }
});

const START = {
  'gh with a name': '      - run: gh workflow run target.yml -f text="$BODY"\n',
  'gh with flags first': '      - run: gh workflow run --ref main -R o/r target.yml --field text="$BODY"\n',
  'gh on several lines': '      - run: |\n          gh workflow run target.yml \\\n            --ref main \\\n            -f text="$BODY"\n',
  'gh in a folded script': '      - run: >-\n          gh workflow run target.yml\n          --ref main\n          -f text="$BODY"\n',
  'gh with the shown name': '      - run: gh workflow run "The Target" -f text="$BODY"\n',
  'gh without the file ending': '      - run: gh workflow run target -f text="$BODY"\n',
  'gh over the end of a line': '      - run: |\n          gh workflow \\\n            run target.yml -f text="$BODY"\n',
  'gh in a program': "      - run: node -e 'spawn(\"gh\", [\"workflow\", \"run\", \"target.yml\", \"-f\", text])'\n",
  'a function that is handed on': '      - uses: actions/github-script@v7\n        with:\n          script: const start = github.rest.actions.createWorkflowDispatch; await start(options)\n',
  'a function by its name': "      - uses: actions/github-script@v7\n        with:\n          script: github.rest.actions['createWorkflowDispatch']({ workflow_id: 'target.yml', inputs })\n",
  'gh with a list': '      - run: gh workflow run target.yml "${args[@]}"\n',
  'gh with JSON': '      - run: echo "$JSON" | gh workflow run target.yml --json\n',
  'gh with a name that is not fixed': '      - run: gh workflow run "$NAME" -f text="$BODY"\n',
  'gh with a number': '      - run: gh workflow run 123456 -f text="$BODY"\n',
  'gh api': '      - run: gh api repos/o/r/actions/workflows/target.yml/dispatches -f "inputs[text]=$BODY"\n',
  'gh api with a variable': '      - run: gh api "repos/o/r/actions/workflows/$ID/dispatches" --input body.json\n',
  curl: '      - run: curl -d "$DATA" https://api.github.com/repos/o/r/actions/workflows/target.yml/dispatches\n',
  createWorkflowDispatch: "      - uses: actions/github-script@v7\n        with:\n          script: |\n            await github.rest.actions.createWorkflowDispatch({\n              owner: 'o', repo: 'r', ref: 'main',\n              workflow_id: 'target.yml',\n              inputs: { text: context.payload.comment.body },\n            })\n",
  'createWorkflowDispatch without a fixed name': '      - uses: actions/github-script@v7\n        with:\n          script: github.rest.actions.createWorkflowDispatch({ ...target, inputs })\n',
  'a request': "      - uses: actions/github-script@v7\n        with:\n          script: |\n            await github.request('POST /repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches', { workflow_id: 'target.yml', inputs })\n",
  'an action': '      - uses: benc-uk/workflow-dispatch@v1\n        with:\n          workflow: target.yml\n          inputs: \'{"text": "${{ github.event.comment.body }}"}\'\n',
  'an action with a name that is not fixed': "      - uses: the-actions-org/workflow-dispatch@v4\n        with:\n          workflow: ${{ matrix.w }}\n          inputs: '${{ steps.a.outputs.json }}'\n",
  'another action': '      - uses: convictional/trigger-workflow-and-wait@v1\n        with:\n          workflow_file_name: target.yml\n          client_payload: ${{ toJSON(github.event) }}\n',
};

test('a workflow that the repository starts itself is not only started by hand', async (t) => {
  for (const [name, step] of Object.entries(START)) {
    const found = await first(t, { [`${FLOW}chatops.yml`]: flow('  issue_comment:', step), [`${FLOW}target.yml`]: `name: The Target\n${TARGET}` });
    assert.equal(found.severity, 'critical', name);
    assert.match(found.note, /^Not known who writes this input: \.github\/workflows\/chatops\.yml:\d+ can start (?:this workflow|a workflow) .*with inputs/, name);
    assert.equal(found.related[0].file, `${FLOW}chatops.yml`);
  }
  // Scripts and local actions can do it too, and the input can go through a call.
  const script = await first(t, { 'scripts/start.sh': 'gh workflow run target.yml -f text="$1"\n', [`${FLOW}target.yml`]: TARGET });
  assert.match(script.note, /scripts\/start\.sh:1 can start this workflow/);
  const behind = await first(t, { [ACTION]: SAY, [`${FLOW}target.yml`]: flow(BY_HAND, uses('./.github/actions/say', '${{ inputs.text }}')), [`${FLOW}chatops.yml`]: flow('  issue_comment:', START['gh with a name']) }, ACTION);
  assert.equal(behind.severity, 'critical');
  assert.match(behind.note, /chatops\.yml:\d+ can start/);
  const event = await first(t, { [ACTION]: SAY, [`${FLOW}target.yml`]: flow(BY_HAND, uses('./.github/actions/say', '${{ github.event.inputs.text }}')), [`${FLOW}chatops.yml`]: flow('  issue_comment:', START['gh with a name']) }, ACTION);
  assert.equal(event.severity, 'critical');
});

test('a start of another workflow, without inputs or with fixed ones changes nothing', async (t) => {
  for (const step of [
    '      - run: gh workflow run other.yml -f text="$BODY"\n',
    '      - run: gh workflow run target.yml --ref main\n',
    '      - run: gh workflow run target.yml --ref "$REF" --repo "${GITHUB_REPOSITORY}"\n',
    '      - run: gh workflow run target.yml -f text=fixed -f sha=${{ github.sha }}\n',
    '      - run: |\n          # gh workflow run target.yml -f text="$BODY"\n          echo ok\n',
    '      - run: gh api repos/o/r/dispatches -f event_type=x\n',
    '      - uses: peter-evans/repository-dispatch@v3\n        with:\n          event-type: x\n          client-payload: ${{ toJSON(github.event) }}\n',
    "      - uses: actions/github-script@v7\n        with:\n          script: github.rest.actions.createWorkflowDispatch({ owner: 'o', repo: 'r', ref: 'main', workflow_id: 'target.yml' })\n",
    '      - uses: benc-uk/workflow-dispatch@v1\n        with:\n          workflow: target.yml\n          inputs: \'{"text": "fixed"}\'\n',
  ]) {
    const tree = { 'README.md': 'Run `gh workflow run target.yml -f text=...`\n', [`${FLOW}other.yml`]: flow(BY_HAND, '      - run: echo\n'), [`${FLOW}chatops.yml`]: flow('  issue_comment:', step), [`${FLOW}target.yml`]: TARGET };
    assert.equal((await first(t, tree)).severity, 'warning', step);
  }
  // A constant in the same file has the name, and a reusable workflow is no action.
  const program = "const FILE = 'other.yml';\nawait fetch(`${API()}/actions/workflows/${FILE}/dispatches`, body);\n";
  const replay = 'on: pull_request\npermissions: {}\njobs:\n  a:\n    uses: o/r/.github/workflows/dispatch.yml@v1\n    with:\n      x: ${{ github.head_ref }}\n';
  assert.equal((await first(t, { 'start.mjs': program, [`${FLOW}other.yml`]: flow(BY_HAND, '      - run: echo\n'), [`${FLOW}r.yml`]: replay, [`${FLOW}target.yml`]: TARGET })).severity, 'warning');
  assert.equal((await first(t, { 'start.mjs': program.replace('const', 'let'), [`${FLOW}target.yml`]: TARGET })).severity, 'critical');
  // The table of a bundled API client only names the address.
  const table = 'x={createWorkflowDispatch: [\n "POST /repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches"\n ],}\n';
  assert.equal((await first(t, { '.github/actions/x/index.js': table, [`${FLOW}target.yml`]: TARGET })).severity, 'warning');
});

test('fields of an event are only fixed where every event fills them with fixed text', async (t) => {
  const on = `${BY_HAND}\n  repository_dispatch:\n  deployment:`;
  for (const field of ['github.event.action', 'github.event.deployment.payload.sha', 'github.event.deployment.payload.type', 'github.event.anything.id']) {
    assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: flow(on, echo(`format('{0}{1}', inputs.text, ${field})`)) }), ['critical'], field);
  }
});

test('github.event.inputs is only written by hand in a workflow that is started by hand', async (t) => {
  const callable = '  workflow_call:\n    inputs:\n      text:\n        type: string';
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: flow(callable, echo('github.event.inputs.text')) }), ['critical']);
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: flow('  push:', echo('github.event.inputs.text')) }), ['critical']);
  assert.deepEqual(await severities(t, { [ACTION]: SAY.replace('inputs.text', 'github.event.inputs.text'), [`${FLOW}a.yml`]: flow('  push:', uses('./.github/actions/say', 'x')) }), ['critical']);
  assert.deepEqual(await severities(t, { [ACTION]: SAY, [`${FLOW}a.yml`]: flow('  push:', uses('./.github/actions/say', '${{ github.event.inputs.text }}')) }), ['critical']);
  assert.deepEqual(await severities(t, { [ACTION]: SAY, [`${FLOW}a.yml`]: flow(BY_HAND, uses('./.github/actions/say', '${{ github.event.inputs.text }}')) }), ['warning']);
});

test('nothing is lowered when a workflow was not read', async (t) => {
  const tree = {
    'SECURITY.md': 'x',
    [ACTION]: SAY,
    [`${FLOW}safe.yml`]: flow('  push:', uses('./.github/actions/say', 'fixed')),
    [`${FLOW}hand.yml`]: TARGET,
    [`${FLOW}zz.yml`]: flow('  pull_request_target:', '      - run: echo\n'),
  };
  assert.deepEqual(await severities(t, tree), ['warning', 'warning']);
  const configs = {
    'a file': { exclude: ['**/zz.yml'] },
    'a file by its name': { exclude: ['zz.yml', '.github/workflows/zz.yml'] },
    'an include list': { include: ['.github/actions/**', '**/safe.yml', '**/hand.yml'] },
    'a size': { maxFileSize: 400 },
    'a number of files': { maxFiles: 3 },
  };
  for (const [name, config] of Object.entries(configs)) {
    const big = name === 'a size' ? { [`${FLOW}zz.yml`]: `${tree[`${FLOW}zz.yml`]}# ${'x'.repeat(500)}\n` } : {};
    const found = byRule(await scanTree(t, { ...tree, ...big }, { config }), SCRIPT);
    assert.ok(found.length > 0, name);
    for (const finding of found) {
      assert.equal(finding.severity, 'critical', name);
      assert.match(finding.note, /not every workflow of this repository was read/, name);
    }
  }
  // Other files can be left out.
  assert.deepEqual(await severities(t, { ...tree, 'docs/a.md': 'x' }, SCRIPT, { config: { exclude: ['docs/**'] } }), ['warning', 'warning']);
  // One file or a folder of the repository is not all of it.
  const root = await makeTree(t, tree);
  for (const part of [`${FLOW}hand.yml`, FLOW, '.github']) {
    const found = byRule(await scan({ root: path.join(root, part) }), SCRIPT);
    assert.ok(found.length > 0 && found.every((finding) => finding.severity === 'critical'), part);
  }
  if (process.platform === 'win32') return;
  await writeFile(path.join(root, 'elsewhere.yml'), tree[`${FLOW}zz.yml`]);
  await symlink('../../elsewhere.yml', path.join(root, FLOW, 'linked.yml'));
  assert.ok(byRule(await scan({ root }), SCRIPT).every((finding) => finding.severity === 'critical'));
});

test('a caller with errors or a local action that was not read is not known either', async (t) => {
  const safe = { [ACTION]: SAY, [`${FLOW}safe.yml`]: flow('  push:', uses('./.github/actions/say', 'fixed')) };
  const broken = await first(t, { ...safe, [`${FLOW}zz.yml`]: `${flow('  pull_request:', uses('./.github/actions/say', 'fixed'))}  b: [\n` }, ACTION);
  assert.equal(broken.severity, 'critical');
  const unread = await first(t, { ...safe, [`${FLOW}zz.yml`]: flow('  pull_request:', '      - uses: ./tools/setup\n') }, ACTION);
  assert.equal(unread.severity, 'critical');
  assert.match(unread.note, /zz\.yml:\d+ uses "\.\/tools\/setup", which was not read/);
  // The same path in another repository is no proof that all callers are here.
  const other = await first(t, { [ACTION]: SAY, [`${FLOW}zz.yml`]: flow('  push:', uses('other/shared/.github/actions/say@v1', 'fixed')) }, ACTION);
  assert.equal(other.severity, 'critical');
  // A caller can fill a secret with any text.
  const callee = `on:\n  workflow_call:\n    inputs:\n      text:\n        type: string\n    secrets:\n      s:\n        required: true\npermissions: {}\njobs:\n${job(echo("format('{0}{1}', inputs.text, secrets.s)"))}`;
  const caller = (secret) => `on: pull_request_target\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/target.yml\n    with:\n      text: fixed\n    secrets:\n      s: ${secret}\n`;
  assert.equal((await first(t, { [`${FLOW}target.yml`]: callee, [`${FLOW}a.yml`]: caller(TITLE) })).severity, 'critical');
  assert.equal((await first(t, { [`${FLOW}target.yml`]: callee, [`${FLOW}a.yml`]: caller('${{ secrets.S }}') })).severity, 'warning');
});

test('one script with several sources is judged by the worst', async (t) => {
  const on = `${BY_HAND}\n  issue_comment:`;
  const BODY = '${{ github.event.comment.body }}';
  const hand = '${{ inputs.text }}';
  const twoJobs = (one, two) => `on:\n${on}\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      V: ${one}\n    steps:\n      - &s\n        env:\n          X: \${{ env.V }}\n        run: echo $X\n  b:\n    runs-on: ubuntu-latest\n    env:\n      V: ${two}\n    steps:\n      - *s\n`;
  for (const order of [[hand, BODY], [BODY, hand]]) assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: twoJobs(...order) }, DATAFLOW), ['error']);

  const step = (script, second = BODY) => flow(on, `      - env:\n          A: ${hand}\n          B: ${second}\n        run: |\n          ${script}\n`);
  for (const script of ['X="$A $B"; eval "$X"', 'cmd="$A"; cmd="$cmd $B"; eval "$cmd"', 'X="$A${!N}"; eval "$X"', 'X="$A $(printenv B)"; eval "$X"']) {
    const found = byRule(await scanTree(t, { [`${FLOW}a.yml`]: step(script) }), DATAFLOW);
    assert.ok(found.length > 0 && found.every((finding) => finding.severity === 'error'), script);
    assert.match(found[0].note, /^Not known who writes all of this script: it uses /, script);
  }
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: step('X="$A $B"; eval "$X"', '${{ steps.a.outputs.b }}') }, DATAFLOW), ['error']);
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: step('X="$A $B"; eval "$X"', 'fixed') }, DATAFLOW), ['warning']);
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: step('echo $A') }, DATAFLOW), ['warning']);
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: step('echo $A; echo "$B"') }, DATAFLOW), ['error']);
  // A variable of the job, and a value next to an expression in a line for GITHUB_ENV.
  const ofJob = step('X="$A $J"; eval "$X"').replace('    steps:', `    env:\n      J: ${BODY}\n    steps:`);
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: ofJob }, DATAFLOW), ['error']);
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: step(`echo "X=${hand}$B" >> "$GITHUB_ENV"`) }, ENV_FILE), ['critical']);
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: step(`echo "X=${hand}" >> "$GITHUB_ENV"`) }, ENV_FILE), ['warning']);
});

test('variables whose names differ only in case are both looked at', async (t) => {
  const on = `${BY_HAND}\n  issue_comment:`;
  const BODY = '${{ github.event.comment.body }}';
  for (const [a, b] of [['a', 'A'], ['A', 'a']]) {
    const same = flow(on, `      - env:\n          ${a}: ${BODY}\n          ${b}: \${{ inputs.text }}\n        run: |\n          echo $${a}\n          echo "\${{ env.${a} }}"\n`);
    assert.ok((await severities(t, { [`${FLOW}a.yml`]: same }, DATAFLOW)).includes('error'), a);
    assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: same }), ['critical'], a);
    const levels = `on:\n${on}\npermissions: {}\nenv:\n  ${a}: ${BODY}\njobs:\n${job(`      - env:\n          ${b}: \${{ inputs.text }}\n        run: echo "\${{ env.${a} }}"\n`)}`;
    assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: levels }), ['critical'], a);
  }
  const again = `on:\n${on}\npermissions: {}\nenv:\n  A: ${BODY}\njobs:\n${job('      - env:\n          A: ${{ inputs.text }}\n        run: echo "${{ env.A }}"\n')}`;
  assert.deepEqual(await severities(t, { [`${FLOW}a.yml`]: again }), ['warning']);
});

test('a finding that was recorded as a warning is new when outside text reaches it', async (t) => {
  const tree = (value) => ({ 'SECURITY.md': 'x', [ACTION]: SAY, [`${FLOW}a.yml`]: flow('  pull_request:', uses('./.github/actions/say', value)) });
  const root = await makeTree(t, tree('fixed'));
  const exit = (...args) => run(['scan', root, '--fail-on', 'error', ...args], { stdout: captureStream(), stderr: captureStream(), cwd: root });
  const recorded = path.join(root, 'baseline.json');
  await exit('--write-baseline', recorded);
  assert.equal(await exit('--baseline', recorded, '--fail-on', 'info'), 0);
  await writeFile(path.join(root, `${FLOW}a.yml`), tree(TITLE)[`${FLOW}a.yml`]);
  assert.equal(await exit('--baseline', recorded), 1);

  // The other way round it was accepted already, once for each time it was recorded.
  const loud = await scanTree(t, tree(TITLE));
  const old = path.join(root, 'old.json');
  await writeFile(old, formatBaseline(loud.findings));
  assert.equal(await exit('--baseline', old), 0);
  await writeFile(path.join(root, `${FLOW}a.yml`), tree('fixed')[`${FLOW}a.yml`]);
  assert.equal(await exit('--baseline', old, '--fail-on', 'info'), 0);
  await writeFile(path.join(root, ACTION), `${SAY}    - shell: bash\n      run: echo "\${{ inputs.text }}" again\n`);
  assert.equal(await exit('--baseline', old, '--fail-on', 'info'), 1);
});

test('a note has no control characters, links or formatting from the repository', async (t) => {
  const evil = "format('<https://evil.example> \u001b[31m [x](y) **b** `c` www.evil.example {0}', github.event.pull_request.title)";
  // Windows has no names with these two signs.
  const tag = process.platform === 'win32' ? 'b' : '<b>';
  const tree = { [ACTION]: SAY, [`${FLOW}a www.evil.example [x](y) ${tag}.yml`]: flow('  pull_request:', uses('./.github/actions/say', JSON.stringify(`\${{ ${evil} }}`))) };
  const result = await scanTree(t, tree);
  const { note } = byRule(result, SCRIPT)[0];
  assert.match(note, /^Outside contributors can reach this input/);
  assert.match(note, /github\.event\.pull_request\.title/);
  assert.doesNotMatch(note, /[\u0000-\u001f<>[\]*`\\]|:\/\/|\bwww\.| www/);
  const sarif = JSON.parse(formatReport('sarif', result)).runs[0].results.find((entry) => entry.ruleId === SCRIPT);
  assert.ok(sarif.message.text.endsWith(note));

  // A plugin writes its own notes, so every report cleans them again.
  const finding = { ...byRule(result, SCRIPT)[0], note: 'a\u001b[31m\u202eb [x](https://evil.example) <https://evil.example>' };
  for (const format of ['terminal', 'json', 'sarif', 'agent']) {
    const text = formatReport(format, { ...result, findings: [finding] });
    assert.doesNotMatch(text, /\\u001b|\u001b|\u202e/, format);
  }
  const plugin = JSON.parse(formatReport('sarif', { ...result, findings: [finding] })).runs[0].results[0].message.text;
  assert.doesNotMatch(plugin, /\]\(|<https:/);
});

test('an action from the checkout of a pull request is reported by the rule for that checkout', async (t) => {
  const result = await scanTree(t, {
    [ACTION]: SAY,
    [`${FLOW}a.yml`]: flow('  pull_request_target:', '      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n          path: checkout\n', uses('./checkout/.github/actions/say', 'fixed')),
  });
  const found = result.findings.filter((finding) => finding.file === `${FLOW}a.yml` && finding.severity === 'critical');
  assert.ok(found.length > 0, JSON.stringify(result.findings.map(({ ruleId, severity }) => [ruleId, severity])));
});

test('a copy of a variable, the branch and the event count where text is written or run', async (t) => {
  const DISPATCH = `${BY_HAND}\n  issue_comment:`;
  const step = (env, script) => flow(DISPATCH, `      - env:\n${env}        run: |\n          ${script.replace(/\n/g, '\n          ')}\n`);
  const outside = '          T: ${{ github.event.comment.body }}\n';
  const input = '          A: ${{ inputs.text }}\n';
  const env = async (script, more = outside) => (await severities(t, { [`${FLOW}a.yml`]: step(more, script) }, ENV_FILE)).join();
  assert.equal(await env('X="$T"\necho "K=${{ inputs.text }}$X" >> "$GITHUB_ENV"'), 'critical');
  assert.equal(await env('read -r X <<< "$T"\necho "K=${{ inputs.text }}$X" >> "$GITHUB_ENV"'), 'critical');
  assert.equal(await env('echo "$T"\necho "K=${{ inputs.text }}" >> "$GITHUB_ENV"'), 'critical');
  assert.equal(await env('echo "K=${{ inputs.text }}" >> "$GITHUB_ENV"'), 'warning');
  // The name in front of the sign is written, not read. It is also the name of outside text, so it stays.
  assert.equal(await env('echo "T=${{ inputs.text }}" >> "$GITHUB_ENV"'), 'critical');
  const run = async (script) => [...new Set(await severities(t, { [`${FLOW}a.yml`]: step(input, script) }, DATAFLOW))].join();
  assert.equal(await run('eval "$A $GITHUB_HEAD_REF"'), 'error');
  assert.equal(await run('B=$(jq -r .comment.body "$GITHUB_EVENT_PATH"); eval "$A $B"'), 'error');
  assert.equal(await run('eval "$A"'), 'warning');
});

test('PowerShell steps are judged in the same way', async (t) => {
  const step = (script, env = '') => `      - shell: pwsh\n        env:\n          A: \${{ inputs.text }}\n${env}        run: |\n          ${script}\n`;
  const result = async (on, script, env) => byRule(await scanTree(t, { [`${FLOW}a.yml`]: flow(on, step(script, env)) }), DATAFLOW).map(({ severity, note }) => `${severity} ${note}`);
  const byHand = /^warning Only someone with write access/;
  for (const script of ['iex $env:A', '$x = "tool $env:A"; iex $x', '& $env:a']) assert.match((await result(BY_HAND, script)).join(), byHand, script);
  // The same step, called with the title of a pull request.
  const called = flow('  workflow_call:\n    inputs: {text: {type: string}}', step('iex $env:A'));
  const caller = 'on: pull_request_target\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/a.yml\n    with:\n      text: ${{ github.event.pull_request.title }}\n';
  const [found] = byRule(await scanTree(t, { [`${FLOW}a.yml`]: called, [`${FLOW}b.yml`]: caller }), DATAFLOW);
  assert.equal(found.severity, 'error');
  assert.match(found.note, /^Outside contributors can reach this input: \.github\/workflows\/b\.yml:7/);
  // The worst source of a joined text counts, in any spelling of its name.
  const both = `${BY_HAND}\n  issue_comment:`;
  const outside = '          B: ${{ github.event.comment.body }}\n';
  for (const script of ['$x = "$env:A $env:b"; iex $x', '$x = $env:A + $env:B; & $x', 'iex "$env:A $env:github_head_ref"']) {
    for (const line of await result(both, script, outside)) assert.match(line, /^error /, script);
  }
  assert.match((await result(both, '& $env:A; Write-Host $env:B', outside)).join(), /^error /);
  assert.match((await result(both, '& $env:A', outside)).join(), byHand);
});

test('cmd steps are judged in the same way', async (t) => {
  const step = (script, env = '') => `      - shell: cmd\n        env:\n          A: \${{ inputs.text }}\n${env}        run: |\n          ${script.replace(/\n/g, '\n          ')}\n`;
  const lines = async (tree) => byRule(await scanTree(t, tree), DATAFLOW).map(({ severity, note }) => `${severity} ${note}`);
  const result = (on, script, env) => lines({ [`${FLOW}a.yml`]: flow(on, step(script, env)) });
  const byHand = /^warning Only someone with write access/;
  for (const script of ['echo "%A%"', 'echo %a%', 'set "X=%A%"\necho %X%']) assert.match((await result(BY_HAND, script)).join(), byHand, script);
  // The same step, called with the title of a pull request, or started by a script in a folder that is not scanned.
  const called = flow('  workflow_call:\n    inputs: {text: {type: string}}', step('echo "%A%"'));
  const caller = 'on: pull_request_target\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/a.yml\n    with:\n      text: ${{ github.event.pull_request.title }}\n';
  assert.match((await lines({ [`${FLOW}a.yml`]: called, [`${FLOW}b.yml`]: caller })).join(), /^error Outside contributors can reach this input: /);
  const byScript = await lines({ [`${FLOW}a.yml`]: flow(BY_HAND, step('echo "%A%"')), 'build/go.cmd': 'gh workflow run a.yml -f "text=a | %1"\n' });
  assert.match(byScript.join(), /^error Not known who writes this input: build\/go\.cmd:1 can start this workflow/);
  // The worst source of a joined text counts, in any spelling of its name.
  const both = `${BY_HAND}\n  issue_comment:`;
  const outside = '          B: ${{ github.event.comment.body }}\n';
  for (const script of ['set "X=%A% %b%"\necho %X%', 'echo %A% %github_head_ref%', 'echo %A% %B%', 'echo %B% %A%', 'cmd /c "x %A% %B%"', 'setlocal EnableDelayedExpansion\ncmd /c x !B! !A!', 'setlocal EnableDelayedExpansion\necho %A%\ncmd /c echo !B!']) {
    const found = await result(both, script, outside);
    assert.ok(found.length > 0 && found.every((line) => line.startsWith('error ')), script);
  }
  const apart = await result(both, 'echo %A%', outside);
  assert.match(apart.join(), byHand);
});
