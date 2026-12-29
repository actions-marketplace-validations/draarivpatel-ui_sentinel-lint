import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/env-step-writes.yml';
const DATAFLOW = 'actions/expression-dataflow';
const ENV_FILE = 'actions/env-file-injection';

async function scanWorkflow(t, yaml, file = WORKFLOW) {
  const result = await scanTree(t, { [file]: yaml });
  assert.equal(result.diagnostics.some((entry) => entry.code === 'rule-error'), false);
  return result;
}

function posixSteps(steps) {
  return [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    ...steps,
    '',
  ].join('\n');
}

function writeAndUseSteps(middle) {
  return posixSteps([
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "TITLE=$B" >> "$GITHUB_ENV"',
    ...middle,
    '      - run: eval "$TITLE"',
  ]);
}

test('a fixed write in a later step with if does not clear an untrusted value', async (t) => {
  const yaml = writeAndUseSteps([
    '      - if: github.event_name == \'push\'',
    '        run: echo "TITLE=fixed" >> "$GITHUB_ENV"',
  ]);
  const found = byRule(await scanWorkflow(t, yaml), DATAFLOW);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

test('a shell conditional fixed write in a later step does not clear an untrusted value', async (t) => {
  const yaml = writeAndUseSteps([
    '      - run: |',
    '          if [ -n "$TOKEN" ]; then echo "TITLE=fixed" >> "$GITHUB_ENV"; fi',
  ]);
  const found = byRule(await scanWorkflow(t, yaml), DATAFLOW);
  assert.equal(found.length, 1);
});

test('a fixed write that surely runs in a later step clears an untrusted value', async (t) => {
  const yaml = writeAndUseSteps([
    '      - run: echo "TITLE=fixed" >> "$GITHUB_ENV"',
  ]);
  assert.equal(byRule(await scanWorkflow(t, yaml), DATAFLOW).length, 0);
});

test('a fixed write after the script can end does not clear an untrusted value', async (t) => {
  const yaml = writeAndUseSteps([
    '      - run: |',
    '          exit 1',
    '          echo "TITLE=fixed" >> "$GITHUB_ENV"',
    '        continue-on-error: true',
  ]);
  const found = byRule(await scanWorkflow(t, yaml), DATAFLOW);
  assert.equal(found.length, 1);
});

test('a conditional fixed write in a composite action does not clear an untrusted value', async (t) => {
  const yaml = [
    'name: x',
    'runs:',
    '  using: composite',
    '  steps:',
    '    - shell: bash',
    '      env:',
    '        B: ${{ github.event.comment.body }}',
    '      run: echo "TITLE=$B" >> "$GITHUB_ENV"',
    '    - if: github.event_name == \'push\'',
    '      shell: bash',
    '      run: echo "TITLE=fixed" >> "$GITHUB_ENV"',
    '    - shell: bash',
    '      run: eval "$TITLE"',
    '',
  ].join('\n');
  const found = byRule(await scanWorkflow(t, yaml, 'action.yml'), DATAFLOW);
  assert.equal(found.length, 1);
});

function powerShellWorkflow(producer, consumer) {
  return posixSteps([
    '      - shell: pwsh',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    ...producer.split('\n').map((line) => `          ${line}`),
    '      - shell: pwsh',
    '        run: |',
    ...consumer.split('\n').map((line) => `          ${line}`),
  ]);
}

async function powerShellFindings(t, producer, consumer = 'Invoke-Expression "$env:TITLE"') {
  const result = await scanWorkflow(t, powerShellWorkflow(producer, consumer));
  return { dataflow: byRule(result, DATAFLOW), writes: byRule(result, ENV_FILE) };
}

test('a literal zero in a PowerShell key is not taken for a copied variable', async (t) => {
  const { dataflow, writes } = await powerShellFindings(t, '"A0=$env:B" >> $env:GITHUB_ENV', 'Invoke-Expression "$env:A0"');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].line, 11);
  assert.equal(writes[0].column, 15);
  assert.equal(dataflow.length, 1);
  assert.match(dataflow[0].message, /A0/);
});

test('a literal zero in a PowerShell value is not taken for the value position', async (t) => {
  const { writes } = await powerShellFindings(t, '"TITLE=1.0 $env:B" >> $env:GITHUB_ENV');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].line, 11);
  assert.equal(writes[0].column, 22);
});

test('a copied PowerShell variable is kept apart from literal zeroes', async (t) => {
  const { dataflow, writes } = await powerShellFindings(t, '$C=$env:B; "A0=$C" >> $env:GITHUB_ENV', 'Invoke-Expression "$env:A0"');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].column, 26);
  assert.equal(dataflow.length, 1);
});

test('a literal zero in a PowerShell delimiter does not hide the block', async (t) => {
  const { dataflow, writes } = await powerShellFindings(t, '"TITLE<<EOF0`n$env:B`nEOF0" >> $env:GITHUB_ENV');
  assert.equal(writes.length, 1);
  assert.equal(dataflow.length, 1);
});

const powerShellForms = {
  'Add-Content named arguments': 'Add-Content -Path $env:GITHUB_ENV -Value "TITLE=$env:B"',
  'Add-Content positional arguments': 'Add-Content $env:GITHUB_ENV "TITLE=$env:B"',
  'Out-File pipeline': '"TITLE=$env:B" | Out-File -FilePath $env:GITHUB_ENV -Append',
  'Out-File InputObject': 'Out-File -InputObject "TITLE=$env:B" -FilePath $env:GITHUB_ENV -Append',
  'ac alias': 'ac -Path $env:GITHUB_ENV -Value "TITLE=$env:B"',
  'LiteralPath': 'Add-Content -LiteralPath $env:GITHUB_ENV -Value "TITLE=$env:B"',
  'colon path': 'Add-Content -Path:$env:GITHUB_ENV -Value "TITLE=$env:B"',
  'short options in another order': 'Add-Content -Val "TITLE=$env:B" -Enc utf8 -Pa $env:GITHUB_ENV',
  'Set-Content simple': 'Set-Content -Path $env:GITHUB_ENV -Value "TITLE=$env:B"',
};

for (const [name, producer] of Object.entries(powerShellForms)) {
  test(`PowerShell env write form: ${name}`, async (t) => {
    const { dataflow, writes } = await powerShellFindings(t, producer);
    assert.equal(writes.length, 1);
    assert.equal(dataflow.length, 1);
  });
}

test('a PowerShell write to another path is not read as an env write', async (t) => {
  const { dataflow, writes } = await powerShellFindings(t, 'Add-Content -Path other.txt -Value "TITLE=$env:B"');
  assert.equal(writes.length, 0);
  assert.equal(dataflow.length, 0);
});

function powerShellThreeSteps(middle) {
  return posixSteps([
    '      - shell: pwsh',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    '          "TITLE=$env:B" >> $env:GITHUB_ENV',
    '      - shell: pwsh',
    '        run: |',
    ...middle.split('\n').map((line) => `          ${line}`),
    '      - shell: pwsh',
    '        run: Invoke-Expression "$env:TITLE"',
  ]);
}

test('a conditional fixed PowerShell write in the same step does not clear an untrusted value', async (t) => {
  const yaml = powerShellWorkflow('"TITLE=$env:B" >> $env:GITHUB_ENV\nif ($env:TOKEN) { "TITLE=fixed" >> $env:GITHUB_ENV }', 'Invoke-Expression "$env:TITLE"');
  assert.equal(byRule(await scanWorkflow(t, yaml), DATAFLOW).length, 1);
});

test('a fixed PowerShell write inside an uncalled function does not clear an untrusted value', async (t) => {
  const yaml = powerShellWorkflow('"TITLE=$env:B" >> $env:GITHUB_ENV\nfunction stopHere { "TITLE=fixed" >> $env:GITHUB_ENV }', 'Invoke-Expression "$env:TITLE"');
  assert.equal(byRule(await scanWorkflow(t, yaml), DATAFLOW).length, 1);
});

test('a fixed PowerShell write after exit does not clear an untrusted value', async (t) => {
  const yaml = powerShellThreeSteps('exit 1\n"TITLE=fixed" >> $env:GITHUB_ENV');
  assert.equal(byRule(await scanWorkflow(t, yaml), DATAFLOW).length, 1);
});

test('a fixed PowerShell write after a conditional exit does not clear an untrusted value', async (t) => {
  const yaml = powerShellThreeSteps('if ($env:TOKEN) { exit 1 }\n"TITLE=fixed" >> $env:GITHUB_ENV');
  assert.equal(byRule(await scanWorkflow(t, yaml), DATAFLOW).length, 1);
});

test('an uncalled function with exit does not make a later fixed PowerShell write conditional', async (t) => {
  const yaml = powerShellThreeSteps('function stopHere { exit 1 }\n"TITLE=fixed" >> $env:GITHUB_ENV');
  assert.equal(byRule(await scanWorkflow(t, yaml), DATAFLOW).length, 0);
});

test('a conditional fixed PowerShell write in a later step does not clear an untrusted value', async (t) => {
  const yaml = posixSteps([
    '      - shell: pwsh',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    '          "TITLE=$env:B" >> $env:GITHUB_ENV',
    '      - shell: pwsh',
    '        run: |',
    '          if ($env:TOKEN) { "TITLE=fixed" >> $env:GITHUB_ENV }',
    '      - shell: pwsh',
    '        run: Invoke-Expression "$env:TITLE"',
  ]);
  const found = byRule(await scanWorkflow(t, yaml), DATAFLOW);
  assert.equal(found.length, 1);
});

test('a step condition that never skips the step lets its fixed write clear the value', async (t) => {
  const middle = (condition) => ['      - if: ' + condition, '        run: echo "TITLE=fixed" >> "$GITHUB_ENV"'];
  for (const condition of ['always()', '${{ always() }}', 'success()', '"!cancelled()"']) {
    assert.equal(byRule(await scanWorkflow(t, writeAndUseSteps(middle(condition))), DATAFLOW).length, 0, condition);
  }
  for (const condition of ['failure()', "always() && github.event_name == 'push'", '${{ !always() }}']) {
    assert.equal(byRule(await scanWorkflow(t, writeAndUseSteps(middle(condition))), DATAFLOW).length, 1, condition);
  }
});

test('fixed writes in every branch do not clear the value', async (t) => {
  const middle = ['      - run: if [ -n "$X" ]; then echo "TITLE=a" >> "$GITHUB_ENV"; else echo "TITLE=b" >> "$GITHUB_ENV"; fi'];
  assert.equal(byRule(await scanWorkflow(t, writeAndUseSteps(middle)), DATAFLOW).length, 1);
});
