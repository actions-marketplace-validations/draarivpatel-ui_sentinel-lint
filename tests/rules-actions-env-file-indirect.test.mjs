import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/w.yml';
const ENV_FILE = 'actions/env-file-injection';
const DATAFLOW = 'actions/expression-dataflow';
const SCRIPT = 'actions/script-injection';

async function scanWorkflow(t, yaml) {
  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(result.diagnostics.some((entry) => entry.code === 'rule-error'), false);
  return result;
}

function workflow(steps, { event = 'issue_comment', top = [], job = [] } = {}) {
  return [
    `on: ${event}`,
    'permissions: {}',
    ...top,
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    ...job,
    '    steps:',
    ...steps,
    '',
  ].join('\n');
}

function caseA() {
  return [
    'on: issue_comment',
    'permissions: {}',
    'env:',
    '  DIR: build',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: echo "BODY=$BODY" >> "$GITHUB_ENV"',
    '      - run: |',
    '          mkdir -p $DIR',
    '          cp $HOME/a $DIR/$NAME',
    '          for f in *.txt; do echo $f; done',
    '          x=1; echo $x $1 $PATH',
    '      - run: ls $DIR $HOME ${{ env.DIR }}',
    '      - run: echo $OTHER',
    '',
  ].join('\n');
}

test('case a reports the multiline write once and no invented variables at uses', async (t) => {
  const result = await scanWorkflow(t, caseA());
  const writes = byRule(result, ENV_FILE);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].line, 11);
  assert.equal(writes[0].column, 25);
  assert.match(writes[0].message, /as KEY=VALUE/);
  assert.match(writes[0].message, /any other environment variable/);
  assert.match(writes[0].message, /random delimiter or remove the line breaks/);
  assert.equal(byRule(result, DATAFLOW).length, 0);
});

function caseB() {
  return [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "GITHUB_BRANCH_NAME=$REF" >> "$GITHUB_ENV"',
    '        env:',
    '          REF: ${{ github.head_ref }}',
    '      - run: bash -c "deploy $GITHUB_BRANCH_NAME"',
    '      - run: deploy ${{ env.GITHUB_BRANCH_NAME }}',
    '',
  ].join('\n');
}

test('case b follows a custom GITHUB_ name with the spelling of the write', async (t) => {
  const result = await scanWorkflow(t, caseB());
  const found = byRule(result, DATAFLOW);
  assert.equal(found.length, 2);
  assert.ok(found.some((finding) => /shell -c/.test(finding.message)));
  assert.ok(found.some((finding) => finding.message.includes('variable "GITHUB_BRANCH_NAME" is interpolated directly')));
  assert.ok(found.every((finding) => finding.message.includes('environment variable "GITHUB_BRANCH_NAME"')));
});

function caseC() {
  return [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: |',
    '          D=$(openssl rand -hex 8)',
    '          { echo "BODY<<$D"; echo "$BODY"; echo "$D"; } >> "$GITHUB_ENV"',
    '      - run: |',
    '          node x.js "$BODY"',
    '          rm -rf $DIR',
    '',
  ].join('\n');
}

test('case c accepts a random delimiter and does not invent DIR', async (t) => {
  const result = await scanWorkflow(t, caseC());
  assert.equal(byRule(result, ENV_FILE).length, 0);
  assert.equal(byRule(result, DATAFLOW).length, 0);
});

function caseD() {
  return [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "VERSION=${{ github.event.comment.body }}" >> "$GITHUB_ENV"',
    '      - run: make $TARGET $VERSION',
    '',
  ].join('\n');
}

test('case d keeps the direct write and reports VERSION but not TARGET', async (t) => {
  const result = await scanWorkflow(t, caseD());
  const writes = byRule(result, ENV_FILE);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].line, 7);
  assert.equal(writes[0].column, 28);
  assert.match(writes[0].message, /^Untrusted expression "\$\{\{ github\.event\.comment\.body \}\}" is written to GITHUB_ENV\./);
  assert.equal(byRule(result, SCRIPT).length, 1);
  const uses = byRule(result, DATAFLOW);
  assert.equal(uses.length, 1);
  assert.match(uses[0].message, /variable "VERSION"/);
  assert.doesNotMatch(uses[0].message, /TARGET/);
});

test('a fixed delimiter cannot contain multiline text safely', async (t) => {
  const yaml = workflow([
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: |',
    '          { echo "BODY<<EOF"; echo "$BODY"; echo "EOF"; } >> "$GITHUB_ENV"',
  ]);
  const found = byRule(await scanWorkflow(t, yaml), ENV_FILE);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /delimiter is fixed text/);
  assert.match(found[0].message, /random delimiter or remove the line breaks/);
});

test('overwriting the written key does not hide the unsafe write', async (t) => {
  const yaml = workflow([
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: |',
    '          echo "BODY=$BODY" >> "$GITHUB_ENV"',
    '          echo "BODY=fixed" >> "$GITHUB_ENV"',
  ]);
  const found = byRule(await scanWorkflow(t, yaml), ENV_FILE);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /as KEY=VALUE/);
});

test('emptying the env file after the write is quiet', async (t) => {
  const yaml = workflow([
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: |',
    '          echo "BODY=$BODY" >> "$GITHUB_ENV"',
    '          : > "$GITHUB_ENV"',
  ]);
  assert.equal(byRule(await scanWorkflow(t, yaml), ENV_FILE).length, 0);
});

test('a copied variable is reported at its use in the write', async (t) => {
  const yaml = workflow([
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: |',
    '          COPY=$BODY',
    '          echo "BODY=$COPY" >> "$GITHUB_ENV"',
  ]);
  const found = byRule(await scanWorkflow(t, yaml), ENV_FILE);
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 11);
  assert.equal(found[0].column, 22);
});

test('removing line breaks before the write is quiet', async (t) => {
  const yaml = workflow([
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: |',
    '          SAFE=$(printf \'%s\' "$BODY" | tr -d \'\\n\')',
    '          echo "BODY=$SAFE" >> "$GITHUB_ENV"',
  ]);
  assert.equal(byRule(await scanWorkflow(t, yaml), ENV_FILE).length, 0);
});

test('a title is one line by nature and is quiet through a variable', async (t) => {
  const yaml = workflow([
    '      - env:',
    '          TITLE: ${{ github.event.issue.title }}',
    '        run: echo "TITLE=$TITLE" >> "$GITHUB_ENV"',
  ], { event: 'issues' });
  assert.equal(byRule(await scanWorkflow(t, yaml), ENV_FILE).length, 0);
});

test('a fixed job env variable used after an indirect write stays quiet', async (t) => {
  const yaml = workflow([
    '      - env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: echo "BODY=$BODY" >> "$GITHUB_ENV"',
    '      - run: mkdir -p $DIR',
  ], { job: ['    env:', '      DIR: build'] });
  const result = await scanWorkflow(t, yaml);
  assert.equal(byRule(result, ENV_FILE).length, 1);
  assert.equal(byRule(result, DATAFLOW).length, 0);
});

test('PowerShell here-string content is reported at the value', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  j:',
    '    runs-on: windows-latest',
    '    steps:',
    '      - shell: pwsh',
    '        env:',
    '          BODY: ${{ github.event.comment.body }}',
    '        run: |',
    '          @"',
    '          BODY<<EOF',
    '          $env:BODY',
    '          EOF',
    '          "@ >> $env:GITHUB_ENV',
    '',
  ].join('\n');
  const found = byRule(await scanWorkflow(t, yaml), ENV_FILE);
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 13);
  assert.match(found[0].message, /delimiter is fixed text/);
});

test('default runner names are not followed but custom GITHUB names are', async (t) => {
  const yaml = [
    'on: pull_request_target',
    'permissions: {}',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          REF: ${{ github.head_ref }}',
    '        run: |',
    '          echo "GITHUB_REF=$REF" >> "$GITHUB_ENV"',
    '          echo "RUNNER_CUSTOM=$REF" >> "$GITHUB_ENV"',
    '          echo "GITHUB_BRANCH_NAME=$REF" >> "$GITHUB_ENV"',
    '      - run: |',
    '          eval "$GITHUB_REF"',
    '          eval "$RUNNER_CUSTOM"',
    '          eval "$GITHUB_BRANCH_NAME"',
    '',
  ].join('\n');
  const found = byRule(await scanWorkflow(t, yaml), DATAFLOW);
  assert.equal(found.length, 1);
  assert.match(found[0].message, /GITHUB_BRANCH_NAME/);
});
