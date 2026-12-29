import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/env-dataflow.yml';
const RULE = 'actions/expression-dataflow';

function posixWorkflow(producer, consumer, { event = 'issue_comment', source = 'github.event.comment.body' } = {}) {
  return [
    `on: ${event}`,
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    `          B: \${{ ${source} }}`,
    '        run: |',
    ...producer.split('\n').map((line) => `          ${line}`),
    '      - run: |',
    ...consumer.split('\n').map((line) => `          ${line}`),
    '',
  ].join('\n');
}

async function findingsFor(t, yaml) {
  return byRule(await scanTree(t, { [WORKFLOW]: yaml }), RULE);
}

test('actions/expression-dataflow follows a POSIX GITHUB_ENV write into a later unsafe shell use', async (t) => {
  const yaml = posixWorkflow('echo "TITLE=$B" >> "$GITHUB_ENV"', 'eval "$TITLE"');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 12);
  assert.match(found[0].message, /TITLE/);
  const kinds = found[0].related.map((entry) => entry.kind);
  assert.ok(kinds.includes('actions/env-assignment'));
  assert.ok(kinds.includes('actions/env-write'));
  assert.ok(kinds.includes('actions/unsafe-use'));
});

test('actions/expression-dataflow accepts a quoted shell use of a variable from GITHUB_ENV', async (t) => {
  const yaml = posixWorkflow('echo "TITLE=$B" >> "$GITHUB_ENV"', 'echo "$TITLE"');
  assert.equal((await findingsFor(t, yaml)).length, 0);
});

test('actions/expression-dataflow reports env interpolation because it happens before the shell runs', async (t) => {
  const yaml = posixWorkflow('echo "TITLE=$B" >> "$GITHUB_ENV"', 'echo "${{ env.TITLE }}"');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /variable "TITLE"/);
  assert.doesNotMatch(found[0].message, /variable "env\.TITLE"/);
  assert.match(found[0].message, /before the shell runs|interpolated directly/);
});

test('actions/expression-dataflow does not use a GITHUB_ENV write in its own step', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    '          echo "TITLE=$B" >> "$GITHUB_ENV"',
    '          echo "${{ env.TITLE }}"',
    '',
  ].join('\n');
  assert.equal((await findingsFor(t, yaml)).length, 0);
});

test('actions/expression-dataflow follows the multiline delimiter form of GITHUB_ENV', async (t) => {
  const yaml = posixWorkflow('printf \'TITLE<<EOF\\n%s\\nEOF\\n\' "$B" >> "$GITHUB_ENV"', 'eval "$TITLE"');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

test('actions/expression-dataflow follows a direct untrusted expression through GITHUB_ENV', async (t) => {
  const yaml = posixWorkflow('echo "TITLE=${{ github.event.comment.body }}" >> "$GITHUB_ENV"', 'eval "$TITLE"');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.ok(found[0].related.some((entry) => entry.kind === 'actions/env-write'));
});

test('actions/expression-dataflow follows a step output through GITHUB_ENV', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: first',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - env:',
    '          C: ${{ steps.first.outputs.body }}',
    '        run: echo "TITLE=$C" >> "$GITHUB_ENV"',
    '      - run: eval "$TITLE"',
    '',
  ].join('\n');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  const kinds = found[0].related.map((entry) => entry.kind);
  assert.ok(kinds.includes('actions/output-write'));
  assert.ok(kinds.includes('actions/env-write'));
});

test('actions/expression-dataflow does not invent another variable from single line env text', async (t) => {
  const yaml = posixWorkflow('echo "TITLE=$B" >> "$GITHUB_ENV"', 'eval "$INJECTED"', {
    event: 'pull_request',
    source: 'github.event.pull_request.title',
  });
  assert.equal((await findingsFor(t, yaml)).length, 0);
});

test('actions/expression-dataflow does not invent another variable after line breaks are removed', async (t) => {
  const yaml = posixWorkflow('SAFE=$(printf \'%s\' "$B" | tr -d \'\\n\')\necho "TITLE=$SAFE" >> "$GITHUB_ENV"', 'eval "$INJECTED"');
  assert.equal((await findingsFor(t, yaml)).length, 0);
});

test('actions/expression-dataflow keeps GITHUB_ENV writes inside their job', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  write:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "TITLE=$B" >> "$GITHUB_ENV"',
    '  read:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: eval "$TITLE"',
    '',
  ].join('\n');
  assert.equal((await findingsFor(t, yaml)).length, 0);
});

test('actions/expression-dataflow lets step env override a variable from GITHUB_ENV', async (t) => {
  const yaml = posixWorkflow('echo "TITLE=$B" >> "$GITHUB_ENV"', 'eval "$TITLE"')
    .replace('      - run: |\n          eval "$TITLE"', '      - env:\n          TITLE: fixed\n        run: |\n          eval "$TITLE"');
  assert.equal((await findingsFor(t, yaml)).length, 0);
});

test('actions/expression-dataflow follows PowerShell redirection to GITHUB_ENV', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: windows-latest',
    '    steps:',
    '      - shell: pwsh',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: \'"TITLE=$env:B" >> $env:GITHUB_ENV\'',
    '      - shell: pwsh',
    '        run: Invoke-Expression $env:TITLE',
    '',
  ].join('\n');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

test('actions/expression-dataflow follows PowerShell Out-File append to GITHUB_ENV', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: windows-latest',
    '    steps:',
    '      - shell: pwsh',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: \'"TITLE=$env:B" | Out-File -FilePath $env:GITHUB_ENV -Append\'',
    '      - shell: pwsh',
    '        run: Invoke-Expression $env:TITLE',
    '',
  ].join('\n');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

test('actions/expression-dataflow follows a PowerShell multiline GITHUB_ENV block', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: windows-latest',
    '    steps:',
    '      - shell: pwsh',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: \'"TITLE<<EOF`n$env:B`nEOF" >> $env:GITHUB_ENV\'',
    '      - shell: pwsh',
    '        run: Invoke-Expression $env:TITLE',
    '',
  ].join('\n');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

test('actions/expression-dataflow lets a later fixed write replace an untrusted one', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    '          echo "TITLE=$B" >> "$GITHUB_ENV"',
    '          echo "TITLE=fixed" >> "$GITHUB_ENV"',
    '      - run: eval "$TITLE"',
    '',
  ].join('\n');
  const { findings, diagnostics } = await scanTree(t, { [WORKFLOW]: yaml });
  const found = findings.filter((finding) => finding.ruleId === 'actions/expression-dataflow');
  assert.equal(found.length, 0);
  assert.equal(diagnostics.some((entry) => entry.code === 'rule-error'), false);
});

test('actions/expression-dataflow follows an untrusted write over an earlier fixed one', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    '          echo "TITLE=fixed" >> "$GITHUB_ENV"',
    '          echo "TITLE=$B" >> "$GITHUB_ENV"',
    '      - run: eval "$TITLE"',
    '',
  ].join('\n');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

test('actions/expression-dataflow keeps an untrusted write behind a conditional fixed one', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    '          echo "TITLE=$B" >> "$GITHUB_ENV"',
    '          if [ -n "$FIXED" ]; then echo "TITLE=fixed" >> "$GITHUB_ENV"; fi',
    '      - run: eval "$TITLE"',
    '',
  ].join('\n');
  const found = await findingsFor(t, yaml);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

test('actions/expression-dataflow does not invent another variable from single-line text', async (t) => {
  const yaml = [
    'on: issues',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          T: ${{ github.event.issue.title }}',
    '        run: echo "TITLE=$T" >> "$GITHUB_ENV"',
    '      - run: eval "$INJECTED"',
    '',
  ].join('\n');
  const { findings, diagnostics } = await scanTree(t, { [WORKFLOW]: yaml });
  const found = findings.filter((finding) => finding.ruleId === 'actions/expression-dataflow');
  assert.equal(found.length, 0);
  assert.equal(diagnostics.some((entry) => entry.code === 'rule-error'), false);
});

test('actions/expression-dataflow does not follow a write inside the same step', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: |',
    '          echo "TITLE=$B" >> "$GITHUB_ENV"',
    '          eval "$TITLE"',
    '',
  ].join('\n');
  const { findings, diagnostics } = await scanTree(t, { [WORKFLOW]: yaml });
  const found = findings.filter((finding) => finding.ruleId === 'actions/expression-dataflow');
  assert.equal(found.length, 0);
  assert.equal(diagnostics.some((entry) => entry.code === 'rule-error'), false);
});

test('actions/expression-dataflow follows GITHUB_ENV inside a composite action', async (t) => {
  const yaml = [
    'name: x',
    'runs:',
    '  using: composite',
    '  steps:',
    '    - shell: bash',
    '      env:',
    '        B: ${{ github.event.comment.body }}',
    '      run: echo "TITLE=$B" >> "$GITHUB_ENV"',
    '    - shell: bash',
    '      run: eval "$TITLE"',
    '',
  ].join('\n');
  const found = byRule(await scanTree(t, { 'action.yml': yaml }), RULE);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /TITLE/);
});

function powerShellWorkflow(producer, consumer, source = 'github.event.comment.body') {
  return [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: windows-latest',
    '    steps:',
    '      - shell: pwsh',
    '        env:',
    `          B: \${{ ${source} }}`,
    '        run: |',
    ...producer.split('\n').map((line) => `          ${line}`),
    '      - shell: pwsh',
    '        run: |',
    ...consumer.split('\n').map((line) => `          ${line}`),
    '',
  ].join('\n');
}

test('actions/expression-dataflow does not invent another PowerShell variable from single-line text', async (t) => {
  const yaml = powerShellWorkflow('"TITLE=$env:B" >> $env:GITHUB_ENV', 'Invoke-Expression $env:INJECTED', 'github.event.issue.title')
    .replace('on: issue_comment', 'on: issues');
  assert.equal((await findingsFor(t, yaml)).length, 0);
});

test('actions/expression-dataflow lets a later fixed PowerShell write replace an untrusted one', async (t) => {
  const yaml = powerShellWorkflow('"TITLE=$env:B" >> $env:GITHUB_ENV\n"TITLE=fixed" >> $env:GITHUB_ENV', 'Invoke-Expression $env:TITLE');
  assert.equal((await findingsFor(t, yaml)).length, 0);
});
