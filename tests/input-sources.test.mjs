import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { run } from '../src/cli.mjs';
import { defineRule } from '../src/rule-api.mjs';
import { formatReport } from '../src/reporters/index.mjs';
import { fingerprintFor } from '../src/reporters/sarif.mjs';
import { scan } from '../src/engine.mjs';
import { byRule, captureStream, makeTree, scanTree } from './helpers.mjs';

const SCRIPT = 'actions/script-injection';
const FLOW = '.github/workflows/';
const ACTION = '.github/actions/say/action.yml';
const SAY = 'inputs:\n  text:\n    description: x\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo "${{ inputs.text }}"\n';
const TITLE = '${{ github.event.pull_request.title }}';

/** A workflow whose only job has these steps. */
function flow(on, ...steps) {
  return `on:\n${on}\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n${steps.join('')}`;
}
const uses = (target, value) => `      - uses: ${target}\n        with:\n          text: ${value}\n`;
const echo = (expression) => `      - run: echo "${expression}"\n`;
const callable = (...steps) => flow('  workflow_call:\n    inputs:\n      text:\n        type: string', ...steps);
const callJob = (target, value) => `on: pull_request\npermissions: {}\njobs:\n  a:\n    uses: ${target}\n    with:\n      text: ${value}\n`;

async function only(t, tree, ruleId = SCRIPT) {
  const found = byRule(await scanTree(t, tree), ruleId);
  assert.equal(found.length, 1, JSON.stringify(found));
  return found[0];
}

test('text that only a person with write access can set is a warning, except in JavaScript', async (t) => {
  const steps = (value) => [
    echo(value),
    `      - run: echo "A=${value}" >> "$GITHUB_ENV"\n`,
    `      - uses: actions/github-script@v7\n        with:\n          script: console.log('${value}')\n`,
    `      - env:\n          T: ${value}\n        run: echo $T\n`,
  ];
  const rules = { [SCRIPT]: 'critical', 'actions/env-file-injection': 'critical', 'actions/github-script-injection': 'critical', 'actions/expression-dataflow': 'error' };
  for (const value of ['${{ inputs.text }}', '${{ github.event.inputs.text }}']) {
    const byHand = await scanTree(t, { [`${FLOW}a.yml`]: flow('  workflow_dispatch:\n    inputs:\n      text:\n        type: string', ...steps(value)) });
    for (const ruleId of Object.keys(rules)) {
      const found = byRule(byHand, ruleId);
      assert.ok(found.length > 0, ruleId);
      for (const finding of found) {
        const isJavaScript = ruleId === 'actions/github-script-injection';
        assert.equal(finding.severity, isJavaScript ? 'critical' : 'warning', ruleId);
        assert.match(finding.note, isJavaScript ? /^Not known who writes all of this script: it uses JavaScript, which is not followed\.$/ : /write access/);
      }
    }
  }
  const outside = await scanTree(t, { [`${FLOW}a.yml`]: flow('  pull_request:', ...steps(TITLE)) });
  for (const [ruleId, severity] of Object.entries(rules)) {
    const found = byRule(outside, ruleId);
    assert.ok(found.length > 0, ruleId);
    for (const finding of found) {
      assert.equal(finding.severity, severity);
      assert.equal(finding.note, undefined);
    }
  }
});

test('an expression that can also print outside text keeps its severity', async (t) => {
  const on = '  workflow_dispatch:\n  pull_request:';
  for (const expression of ['inputs.text || github.head_ref', "format('{0}{1}', inputs.text, github.event.pull_request.title)", 'toJSON(github)', 'github[inputs.text]', 'inputs.a == || github.head_ref']) {
    assert.equal((await only(t, { [`${FLOW}a.yml`]: flow(on, echo(`\${{ ${expression} }}`)) })).severity, 'critical', expression);
  }
  for (const expression of ['inputs.text || github.sha', 'toJSON(inputs)', 'inputs[github.job]', 'secrets[inputs.text]', 'inputs.a == || inputs.b']) {
    assert.equal((await only(t, { [`${FLOW}a.yml`]: flow(on, echo(`\${{ ${expression} }}`)) })).severity, 'warning', expression);
  }
});

test('a command that writes several values to GITHUB_ENV is judged by all of them', async (t) => {
  const severity = async (text) => (await only(t, { [`${FLOW}a.yml`]: flow('  workflow_dispatch:\n  pull_request:', `      - run: echo "A=${text}" >> "$GITHUB_ENV"\n`) }, 'actions/env-file-injection')).severity;
  assert.equal(await severity('${{ inputs.a }}${{ inputs.b }}'), 'warning');
  assert.equal(await severity('${{ inputs.a }}${{ github.head_ref }}'), 'critical');
});

test('env and matrix values keep the source of their text', async (t) => {
  const job = (axis) => `on:\n  workflow_dispatch:\n  pull_request:\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        x: [${axis}]\n    env:\n      A: \${{ matrix.x }}\n    steps:\n      - run: echo "\${{ env.A }}"\n`;
  assert.equal((await only(t, { [`${FLOW}a.yml`]: job("'${{ inputs.a }}', '${{ inputs.b }}'") })).severity, 'warning');
  assert.equal((await only(t, { [`${FLOW}a.yml`]: job("'${{ inputs.a }}', '${{ github.head_ref }}'") })).severity, 'critical');
});

test('the calls in the repository decide about the input of an action or a reusable workflow', async (t) => {
  const quiet = await only(t, { [ACTION]: SAY, [`${FLOW}a.yml`]: flow('  pull_request:', uses('./.github/actions/say', 'fixed'), uses('./.github/actions/say', '${{ github.sha }}')) });
  assert.equal(quiet.severity, 'warning');
  assert.match(quiet.note, /^No outside contributor can write/);

  for (const target of ['./.github/actions/say', './checkout/.github/actions/say/', 'owner/repo/.github/actions/say@main']) {
    const loud = await only(t, { [ACTION]: SAY, [`${FLOW}a.yml`]: flow('  pull_request:', uses('./.github/actions/say', 'fixed'), uses(target, TITLE)) });
    assert.equal(loud.severity, 'critical', target);
    assert.equal(loud.file, ACTION);
    assert.equal(loud.note, `Outside contributors can reach this input: ${FLOW}a.yml:13 passes "${TITLE}".`);
    assert.deepEqual(loud.related.map(({ file, line, kind }) => ({ file, line, kind })), [{ file: `${FLOW}a.yml`, line: 13, kind: 'actions/input-source' }]);
  }

  const reusable = { [`${FLOW}say.yml`]: callable(echo('${{ inputs.text }}')) };
  assert.equal((await only(t, { ...reusable, [`${FLOW}a.yml`]: callJob('./.github/workflows/say.yml', 'fixed') })).severity, 'warning');
  assert.equal((await only(t, { ...reusable, [`${FLOW}a.yml`]: callJob('./.github/workflows/say.yml', TITLE) })).severity, 'critical');
});

test('text is followed through several calls, defaults and circles', async (t) => {
  const chain = (value) => ({
    [ACTION]: SAY,
    [`${FLOW}middle.yml`]: callable(uses('./.github/actions/say', '${{ inputs.text }}')),
    [`${FLOW}a.yml`]: callJob('./.github/workflows/middle.yml', value),
  });
  assert.equal((await only(t, chain('fixed'))).severity, 'warning');
  const reached = await only(t, chain(TITLE));
  assert.equal(reached.severity, 'critical');
  assert.match(reached.note, /workflows\/a\.yml:7 /);

  const byDefault = SAY.replace('description: x', 'default: ${{ github.head_ref }}');
  assert.equal((await only(t, { [ACTION]: byDefault, [`${FLOW}a.yml`]: flow('  pull_request:', '      - uses: ./.github/actions/say\n') })).severity, 'critical');

  const round = (own, other) => callable(echo('${{ inputs.text }}')) + `  b:\n    uses: ./.github/workflows/${other}.yml\n    with:\n      text: \${{ inputs.text }}\n`;
  const circle = byRule(await scanTree(t, { [`${FLOW}a.yml`]: round('a', 'b'), [`${FLOW}b.yml`]: round('b', 'a') }), SCRIPT);
  assert.deepEqual(circle.map((finding) => finding.severity), ['warning', 'warning']);
});

test('text that is not followed keeps the severity, and the note names the call', async (t) => {
  // One job that calls the action, with what it needs around the step.
  const job = (value, { on = 'pull_request', env = '', before = '', matrix = '' } = {}) => ({
    [ACTION]: SAY,
    [`${FLOW}a.yml`]: `on: ${on}\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n${matrix}${env}    steps:\n${before}${uses('./.github/actions/say', value)}`,
  });
  const jobEnv = '    env:\n      A: fixed\n';
  const write = '      - run: echo "B=1" >> "$GITHUB_ENV"\n';
  const axis = (value) => `    strategy:\n      matrix:\n        x: ${value}\n        y: [1, 2]\n`;
  const unknown = [
    ['${{ steps.meta.outputs.title }}'],
    ['v-${{ needs.b.outputs.title }}'],
    ['${{ github.sha }}-${{ steps.meta.outputs.title }}'],
    ["${{ github.ref_name || steps.meta.outputs.title }}"],
    ['${{ fromJSON(steps.meta.outputs.json).title }}'],
    ['${{ toJSON(steps) }}'],
    ['${{ secrets[steps.meta.outputs.name] }}'],
    ['${{ github.event.label.name }}'],
    ['${{ github.event.release.name }}'],
    ['${{ env.B }}'],
    ['${{ env.A }}', { env: jobEnv, before: write }],
    ['${{ toJSON(env) }}', { env: jobEnv }],
    ['${{ env.A }}', { env: '    env:\n      A: ${{ needs.b.outputs.title }}\n' }],
    ['${{ matrix.x }}', { matrix: axis('${{ fromJSON(needs.b.outputs.list) }}') }],
    ['${{ matrix.x.name }}', { matrix: axis("[{ name: '${{ needs.b.outputs.title }}' }]") }],
    ['${{ matrix.y }}', { matrix: '    strategy:\n      matrix: ${{ fromJSON(needs.b.outputs.list) }}\n' }],
    ['${{ matrix.y }}', { matrix: `${axis('[1]')}        include: \${{ fromJSON(needs.b.outputs.list) }}\n` }],
  ];
  for (const [value, around] of unknown) {
    const found = await only(t, job(value, around));
    assert.equal(found.severity, 'critical', value);
    assert.match(found.note, /^Not known who writes this input: \.github\/workflows\/a\.yml:\d+ passes "\$\{\{ /, value);
    assert.equal(found.related[0].kind, 'actions/input-source');
  }
  const fixed = [
    ['fixed'], ['${{ github.sha }}'], ['${{ github.run_id }}-${{ github.repository }}'], ['${{ github.ref_name }}'], ['${{ github.actor }}'],
    ['${{ github.event.pull_request.number }}'], ['${{ github.event.pull_request.base.ref }}'], ['${{ github.event.pull_request.head.sha }}'],
    ['${{ secrets.A }}'], ['${{ vars.A }}'], ['${{ runner.temp }}/x'], ['${{ steps.meta.outcome }}'], ['${{ needs.b.result }}'],
    ["${{ steps.meta.outputs.title == 'x' && 'a' || 'b' }}"], ["${{ contains(steps.meta.outputs.title, 'x') }}"], ["${{ hashFiles('a') }}"],
    ['${{ env.A }}', { env: jobEnv }],
    ['${{ matrix.y }}', { matrix: axis('${{ fromJSON(needs.b.outputs.list) }}') }],
    ["${{ matrix.x }}", { matrix: axis('${{ fromJSON(\'["a","b"]\') }}') }],
  ];
  for (const [value, around] of fixed) assert.equal((await only(t, job(value, around))).severity, 'warning', value);
});

test('outside text is named before text that is not followed', async (t) => {
  for (const order of [[TITLE, '${{ steps.a.outputs.b }}'], ['${{ steps.a.outputs.b }}', TITLE]]) {
    const found = await only(t, { [ACTION]: SAY, [`${FLOW}a.yml`]: flow('  pull_request:', ...order.map((value) => uses('./.github/actions/say', value))) });
    assert.equal(found.severity, 'critical');
    assert.match(found.note, /^Outside contributors can reach this input/);
  }
});

test('a script that prints more than its input is only a warning when the rest is known', async (t) => {
  const on = '  workflow_dispatch:';
  const severity = async (expression, before = '') => (await only(t, { [`${FLOW}a.yml`]: flow(on, before, echo(`\${{ ${expression} }}`)) })).severity;
  assert.equal(await severity('inputs.text || github.event.release.tag_name'), 'warning');
  assert.equal(await severity('inputs.text || github.ref_name'), 'warning');
  assert.equal(await severity('inputs.text || steps.a.outputs.b'), 'critical');
  assert.equal(await severity("format('{0}{1}', inputs.text, env.B)"), 'critical');

  // GITHUB_ENV replaces a variable of the job, in that job only. The env of a step comes last.
  const two = (step) => `on:\n  workflow_dispatch:\npermissions: {}\nenv:\n  T: \${{ inputs.text }}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo "T=\$X" >> "$GITHUB_ENV"\n${step}  b:\n    runs-on: x\n    steps:\n      - run: echo "\${{ env.T }}"\n`;
  assert.equal((await only(t, { [`${FLOW}a.yml`]: two('') })).severity, 'warning');
  const both = byRule(await scanTree(t, { [`${FLOW}a.yml`]: two('      - run: echo "${{ env.T }}"\n') }), SCRIPT);
  assert.deepEqual(both.map((finding) => finding.severity), ['critical', 'warning']);
  assert.match(both[0].note, /^Not known who writes this text/);
  const own = await only(t, { [`${FLOW}a.yml`]: two('').replace('  b:\n', '  b:\n    if: false\n').replace('echo "${{ env.T }}"', 'echo ok') + '      - env:\n          T: ${{ inputs.text }}\n        run: echo "${{ env.T }}"\n      - run: echo A=1 >> $GITHUB_ENV\n' });
  assert.equal(own.severity, 'warning');
});

test('an input keeps its severity when the callers are not known', async (t) => {
  const caller = { [`${FLOW}a.yml`]: flow('  pull_request:', uses('./', 'fixed')) };
  // An action for others, a workflow and an action that nothing here calls.
  assert.equal((await only(t, { 'action.yml': SAY, ...caller })).severity, 'critical');
  assert.equal((await only(t, { [`${FLOW}say.yml`]: callable(echo('${{ inputs.text }}')) })).severity, 'critical');
  assert.equal((await only(t, { [ACTION]: SAY })).severity, 'critical');
  // The same behind a workflow for other repositories.
  assert.equal((await only(t, { [ACTION]: SAY, [`${FLOW}middle.yml`]: callable(uses('./.github/actions/say', '${{ inputs.text }}')) })).severity, 'critical');
  // A scan of one file cannot see the callers.
  const root = await makeTree(t, { [ACTION]: SAY, [`${FLOW}a.yml`]: flow('  pull_request:', uses('./.github/actions/say', 'fixed')) });
  assert.equal(byRule(await scan({ root }), SCRIPT)[0].severity, 'warning');
  assert.equal(byRule(await scan({ root: path.join(root, ACTION) }), SCRIPT)[0].severity, 'critical');
});

test('a script that several steps share is judged by its worst use', async (t) => {
  const shared = (first, second) => flow('  workflow_dispatch:\n  pull_request:',
    `      - env:\n          T: ${first}\n        run: &say echo "\${{ env.T }}"\n`, `      - env:\n          T: ${second}\n        run: *say\n`);
  for (const order of [['${{ inputs.text }}', TITLE], [TITLE, '${{ inputs.text }}']]) {
    const found = await only(t, { [`${FLOW}a.yml`]: shared(...order) });
    assert.equal(found.severity, 'critical');
    assert.equal(found.note, undefined);
  }
});

test('an input that can only be true or false is not reported in a script', async (t) => {
  const typed = (trigger, type, expression) => scanTree(t, { [`${FLOW}a.yml`]: flow(`  ${trigger}:\n    inputs:\n      dry:\n        type: ${type}`, echo(`\${{ ${expression} }}`)) });
  assert.equal(byRule(await typed('workflow_dispatch', 'boolean', 'inputs.dry'), SCRIPT).length, 0);
  assert.equal(byRule(await typed('workflow_call', 'number', 'inputs.dry'), SCRIPT).length, 0);
  for (const [type, expression] of [['string', 'inputs.dry'], ['choice', 'inputs.dry'], ['boolean', 'github.event.inputs.dry'], ['boolean', 'inputs.dry || inputs.other'], ['boolean', 'toJSON(inputs)']]) {
    assert.equal(byRule(await typed('workflow_dispatch', type, expression), SCRIPT).length, 1, `${type} ${expression}`);
  }
});

test('a severity in the config counts for every finding of the rule', async (t) => {
  const root = await makeTree(t, { [`${FLOW}a.yml`]: flow('  workflow_dispatch:', echo('${{ inputs.text }}')) });
  for (const severity of ['critical', 'error', 'info']) {
    assert.equal(byRule(await scan({ root, config: { rules: { [SCRIPT]: severity } } }), SCRIPT)[0].severity, severity);
  }
});

test('the exit code follows the lower severity and an old baseline still matches', async (t) => {
  const tree = { 'SECURITY.md': 'x', [`${FLOW}a.yml`]: flow('  workflow_dispatch:', echo('${{ inputs.text }}')) };
  const root = await makeTree(t, tree);
  const exit = async (...args) => {
    return run(['scan', root, ...args], { stdout: captureStream(), stderr: captureStream(), cwd: root });
  };
  assert.equal(await exit('--fail-on', 'error'), 0);
  assert.equal(await exit(), 1);
  // Fingerprint of release 0.14.2 for this finding.
  const message = 'Untrusted expression "${{ inputs.text }}" is interpolated directly into a shell script. Assign it to env: and use the shell variable instead.';
  const file = `${FLOW}a.yml`;
  const baseline = path.join(root, 'baseline.json');
  await writeFile(baseline, JSON.stringify({ version: 1, entries: [{ fingerprint: fingerprintFor({ ruleId: SCRIPT, file, message }), ruleId: SCRIPT, file, count: 1 }] }));
  assert.equal(await exit('--baseline', baseline), 0);
  await writeFile(path.join(root, file), (await readFile(path.join(root, file), 'utf8')).replace('inputs.text', 'github.head_ref'));
  assert.equal(await exit('--fail-on', 'error'), 1);
});

test('every report shows the note', async (t) => {
  const result = await scanTree(t, { [`${FLOW}a.yml`]: flow('  workflow_dispatch:', echo('${{ inputs.text }}')) });
  const { note } = byRule(result, SCRIPT)[0];
  assert.ok(formatReport('terminal', result).includes(`note: ${note}\n`));
  assert.ok(formatReport('agent', result).includes(`  note: \`${note}\`\n`));
  const json = JSON.parse(formatReport('json', result)).findings;
  assert.equal(json.find((finding) => finding.ruleId === SCRIPT).note, note);
  assert.ok(!('note' in json.find((finding) => finding.ruleId !== SCRIPT)));
  const sarif = JSON.parse(formatReport('sarif', result)).runs[0].results.find((entry) => entry.ruleId === SCRIPT);
  assert.equal(sarif.level, 'warning');
  assert.ok(sarif.message.text.endsWith(note));
});

test('the lower severity of a rule is checked when the rule is defined', () => {
  const rule = { id: 'demo/two-levels', title: 'x', severity: 'error', appliesTo: ['*'], check() {} };
  assert.equal(defineRule({ ...rule, lesserSeverity: 'info' }).lesserSeverity, 'info');
  for (const lesserSeverity of ['error', 'critical', 'low', null]) assert.throws(() => defineRule({ ...rule, lesserSeverity }), /lesserSeverity/);
});

test('a default that thousands of inputs share does not take long', async (t) => {
  const long = '${{ github.sha }} '.repeat(20_000);
  const inputs = Array.from({ length: 20_000 }, (_, index) => `  n${index}: *shared\n`).join('');
  const started = process.hrtime.bigint();
  const result = await scanTree(t, { [ACTION]: `inputs:\n  first: &shared\n    default: "${long}"\n${inputs}runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo "\${{ inputs.first }}"\n` });
  assert.equal(result.complete, false);
  assert.ok(Number(process.hrtime.bigint() - started) / 1e9 < 20);
});

test('thousands of calls are followed in a short time', async (t) => {
  const tree = { 'SECURITY.md': 'x' };
  const count = 1500;
  for (let index = 0; index < count; index += 1) {
    const next = index + 1 === count ? '' : `  b:\n    uses: ./.github/workflows/w${index + 1}.yml\n    with:\n      text: \${{ inputs.text }}\n      other: \${{ toJSON(inputs) }}\n`;
    tree[`${FLOW}w${index}.yml`] = callable(echo('${{ inputs.text }}${{ toJSON(inputs) }}')) + next;
  }
  tree[`${FLOW}start.yml`] = callJob('./.github/workflows/w0.yml', TITLE);
  const started = process.hrtime.bigint();
  const found = byRule(await scanTree(t, tree), SCRIPT);
  assert.equal(found.length, count * 2);
  assert.ok(found.every((finding) => finding.severity === 'critical'));
  assert.ok(Number(process.hrtime.bigint() - started) / 1e9 < 20);
});
