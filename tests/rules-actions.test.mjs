import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';
import { parseActionsLock } from '../src/rules/actions.mjs';

const WORKFLOW = '.github/workflows/ci.yml';
const PINNED = '0123456789abcdef0123456789abcdef01234567';

function workflow(lines) {
  return { [WORKFLOW]: `${lines.join('\n')}\n` };
}

function actionsLock({
  workflowPath = WORKFLOW,
  key = 'example-org/example-action@v1.0.0',
  ref = 'v1.0.0',
  commit = `sha1-${PINNED}`,
} = {}) {
  return [
    "version: 'v0.0.3'",
    'workflows:',
    `  '${workflowPath}':`,
    `    - '${key}'`,
    'dependencies:',
    `  '${key}':`,
    `    ref: '${ref}'`,
    `    commit: '${commit}'`,
    '    owner_id: 1',
    '    repo_id: 2',
    '',
  ].join('\n');
}

function actionsLockWithDependencyKey(yamlKey, refScalar) {
  return [
    "version: 'v0.0.3'",
    'dependencies:',
    `  ${yamlKey}:`,
    `    ref: ${refScalar}`,
    `    commit: 'sha1-${PINNED}'`,
    '    owner_id: 1',
    '    repo_id: 2',
    '',
  ].join('\n');
}

test('actions/script-injection flags a pull request title in run:', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'name: greet',
      'on: pull_request',
      'jobs:',
      '  greet:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: echo "${{ github.event.pull_request.title }}"',
    ]),
  );
  const findings = byRule(result, 'actions/script-injection');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 7);
  assert.equal(findings[0].column, 20);
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].category, 'actions');
  assert.equal(findings[0].cwe, 'CWE-94');
});

test('actions/script-injection flags github.head_ref', async (t) => {
  const result = await scanTree(t, workflow(['jobs:', '  b:', '    steps:', '      - run: echo ${{ github.head_ref }}']));
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
});

test('actions/script-injection flags a dispatch input', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - run: ./deploy.sh ${{ inputs.target }}']),
  );
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
});

test('actions/script-injection allows trusted context', async (t) => {
  const result = await scanTree(t, workflow(['jobs:', '  b:', '    steps:', '      - run: echo ${{ github.sha }}']));
  assert.equal(byRule(result, 'actions/script-injection').length, 0);
});

test('tracks untrusted matrix axes and include values in both workflow injection rules', async (t) => {
  const result = await scanTree(t, workflow([
    'on: issue_comment',
    'jobs:',
    '  matrix_job:',
    '    strategy:',
    '      matrix:',
    '        label:',
    '          - fixed',
    '          - "${{ github.event.comment.body }}"',
    '        include:',
    '          - extra: "${{ github.event.comment.body }}"',
    '    steps:',
    '      - run: echo "${{ matrix.label }}"',
    '      - run: echo "A=${{ matrix.label }}" >> "$GITHUB_ENV"',
    "      - run: echo \"${{ matrix['extra'] }}\"",
    '      - run: echo "B=${{ matrix.extra }}" >> "$GITHUB_ENV"',
  ]));
  assert.deepEqual(byRule(result, 'actions/script-injection').map((finding) => finding.line), [12, 13, 14, 15]);
  assert.deepEqual(byRule(result, 'actions/env-file-injection').map((finding) => finding.line), [13, 15]);
});

test('keeps fixed and excluded matrix values clean even when another job uses the same key', async (t) => {
  const result = await scanTree(t, workflow([
    'on: issue_comment',
    'jobs:',
    '  fixed_job:',
    '    strategy:',
    '      matrix:',
    '        label: [fixed]',
    '        include:',
    '          - extra: "${{ contains(github.event.comment.body, \'x\') }}"',
    '        exclude:',
    '          - label: "${{ github.event.comment.body }}"',
    '    steps:',
    '      - run: echo "${{ matrix.label }} ${{ matrix.extra }}"',
    '      - run: echo "A=${{ matrix.label }} ${{ matrix.extra }}" >> "$GITHUB_ENV"',
    '  variable_job:',
    '    strategy:',
    '      matrix:',
    '        label: ["${{ github.event.comment.body }}"]',
    '    steps:',
    '      - run: echo "${{ matrix.label }}"',
    '      - run: echo "A=${{ matrix.label }}" >> "$GITHUB_ENV"',
  ]));
  assert.deepEqual(byRule(result, 'actions/script-injection').map((finding) => finding.line), [19, 20]);
  assert.deepEqual(byRule(result, 'actions/env-file-injection').map((finding) => finding.line), [20]);
});

test('checks a shared script under each job matrix, including structured axis values', async (t) => {
  const result = await scanTree(t, workflow([
    'on: issue_comment',
    'jobs:',
    '  fixed_job:',
    '    strategy:',
    '      matrix:',
    '        item: [{label: fixed}]',
    '    steps:',
    '      - run: &write_label echo "A=${{ matrix.item.label }}" >> "$GITHUB_ENV"',
    '  variable_job:',
    '    strategy:',
    '      matrix:',
    '        item: [{label: "${{ github.event.comment.body }}"}]',
    '    steps:',
    '      - run: *write_label',
  ]));
  assert.deepEqual(byRule(result, 'actions/script-injection').map((finding) => finding.line), [8]);
  assert.deepEqual(byRule(result, 'actions/env-file-injection').map((finding) => finding.line), [8]);
});

test('tracks matrix properties without reporting their fixed siblings', async (t) => {
  const header = [
    'on: issue_comment',
    'jobs:',
    '  matrix_job:',
    '    strategy:',
    '      matrix:',
    '        target:',
    '          - {os: linux, ref: "${{ github.head_ref }}", entries: [{name: fixed, note: "${{ github.event.comment.body }}"}, {note: fixed}]}',
    '          - {os: macos, ref: fixed}',
    '        include:',
    '          - extra: {os: linux, ref: "${{ github.head_ref }}"}',
    '    steps:',
  ];
  const expressions = [
    ['matrix.target.os', false],
    ['matrix.target.ref', true],
    ['toJSON(matrix.target)', true],
    ["join(matrix.target.*, ' ')", true],
    ['matrix.target[vars.FIELD]', true],
    ['matrix.target.entries[0].name', false],
    ['matrix.target.entries[0].note', true],
    ['matrix.target.entries[1].note', false],
    ['matrix.extra.os', false],
    ["matrix.extra['ref']", true],
  ];
  const result = await scanTree(t, workflow([
    ...header,
    ...expressions.map(([expression]) => '      - run: echo "A=${{ ' + expression + ' }}" >> "$GITHUB_ENV"'),
  ]));
  const expected = expressions.flatMap(([, untrusted], index) => untrusted ? [header.length + index + 1] : []);
  for (const rule of ['actions/script-injection', 'actions/env-file-injection']) {
    assert.deepEqual(byRule(result, rule).map((finding) => finding.line), expected, rule);
  }
});

test('actions/script-injection ignores commented out scripts', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      # run: echo ${{ github.head_ref }}']),
  );
  assert.equal(byRule(result, 'actions/script-injection').length, 0);
});

test('actions/script-injection scans block scalar bodies', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'jobs:',
      '  b:',
      '    steps:',
      '      - run: |',
      '          echo build',
      '          echo "${{ github.head_ref }}"',
    ]),
  );
  const findings = byRule(result, 'actions/script-injection');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 6);
});

test('actions/script-injection only applies to workflow files', async (t) => {
  const result = await scanTree(t, {
    'ci.yaml': 'jobs:\n  b:\n    steps:\n      - run: echo ${{ github.head_ref }}\n',
  });
  assert.equal(byRule(result, 'actions/script-injection').length, 0);
});

test('actions/script-injection applies to composite action metadata', async (t) => {
  const result = await scanTree(t, {
    'action.yml': 'runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo ${{ inputs.name }}\n',
  });
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
});

test('actions/script-injection handles CRLF workflow line endings', async (t) => {
  const result = await scanTree(t, {
    [WORKFLOW]: 'jobs:\r\n  b:\r\n    steps:\r\n      - run: echo ${{ github.head_ref }}\r\n',
  });
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
});

const FIXED_TEXT = [
  "npm publish ${{ inputs.beta && '--tag beta' || '' }}",
  "cargo ${{ inputs.platform == 'win' && 'xwin build' || 'build' }}",
  "echo ${{ inputs.platform == 'win' }}",
  "echo ${{ !inputs.beta }} ${{ contains(github.event.issue.title, 'x') }}",
  "echo ${{ case(inputs.a == 'x', 'b', 'c') }}",
  "echo # ${{ github.event.issue.body == 'x' }}",
];

const CAN_PRINT_INPUT = [
  "${{ inputs.platform || 'x' }}",
  "${{ inputs.beta || 'x' }}",
  "${{ 'x' && inputs.beta }}",
  "${{ format('{0}', inputs.beta) }}",
  "${{ inputs.a == 'x' && inputs.b || '' }}",
  "${{ (inputs.a || 'x') && inputs.b }}",
  '${{ toJSON(github.event) }}',
  '${{ join(github.event.commits.*.message) }}',
  '${{ fromJSON(inputs.a).b }}',
  '${{ fromJSON(toJSON(toJSON(github.event))) }}',
  '${{ inputs[github.event.x] }}',
  '${{ secrets[inputs.name] }}',
  "${{ vars[format('{0}_URL', inputs.name)] }}",
  '${{ env.TITLE }}',
  "${{ case(inputs.a == 'x', inputs.b, '') }}",
  "${{ case(inputs.a == 'x', github.event.comment, '').body }}",
  '${{ inputs.a == }}',
];

function runStep(script) {
  return workflow([
    'jobs:',
    '  b:',
    '    steps:',
    '      - env:',
    '          TITLE: ${{ github.event.issue.title }}',
    '          FLAG: ${{ github.event.issue.title == \'x\' }}',
    '        run: |',
    `          ${script}`,
  ]);
}

for (const script of [...FIXED_TEXT, 'echo ${{ env.FLAG }}']) {
  test(`actions/script-injection allows fixed text: ${script}`, async (t) => {
    const result = await scanTree(t, runStep(script));
    assert.equal(byRule(result, 'actions/script-injection').length, 0);
  });
}

for (const expression of CAN_PRINT_INPUT) {
  test(`actions/script-injection flags input that can come out: ${expression}`, async (t) => {
    const result = await scanTree(t, runStep(`echo ${expression}`));
    assert.equal(byRule(result, 'actions/script-injection').length, 1);
  });
}

test('actions/unpinned-action flags a ref that is not commit pinned', async (t) => {
  const result = await scanTree(t, workflow(['jobs:', '  b:', '    steps:', '      - uses: tj-actions/changed-files@v40']));
  const findings = byRule(result, 'actions/unpinned-action');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /not commit-pinned in the workflow or lockfile/);
});

test('actions/unpinned-action allows a full commit SHA', async (t) => {
  const result = await scanTree(t, workflow(['jobs:', '  b:', '    steps:', `      - uses: tj-actions/changed-files@${PINNED}`]));
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action exempts first party actions', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - uses: actions/checkout@v4', '      - uses: github/codeql-action/init@v3']),
  );
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action exempts local and docker references', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - uses: ./.github/actions/build', '      - uses: docker://alpine:3.19']),
  );
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action exempts self-repository references', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - uses: $/.github/actions/build']),
  );
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action does not exempt a dollar sign inside a third-party path', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example$action']),
  );
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action flags a missing version reference', async (t) => {
  const result = await scanTree(t, workflow(['jobs:', '  b:', '    steps:', '      - uses: some-org/some-action']));
  const findings = byRule(result, 'actions/unpinned-action');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /has no version reference/);
});

test('actions/unpinned-action accepts a dependency pinned by actions.lock', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock(),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});


test('actions/unpinned-action does not trust actions.lock without an explicit enforcement policy', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock(),
  });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action does not trust actions.lock when enforcement policy is false', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock(),
  }, { config: { trustedActionsLockEnforcement: false } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action canonicalizes owner and repository casing in actions.lock', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: Example-Org/Example-Action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock(),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action preserves ref casing when comparing actions.lock keys', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@V1.0.0']),
    '.github/workflows/actions.lock': actionsLock(),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action still fires when the lockfile omits the dependency', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock({ key: 'example-org/other-action@v1.0.0' }),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action still fires when the lockfile commit is invalid', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock({ commit: 'sha1-not-a-commit' }),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action ignores a missing or unsupported lockfile schema version', async (t) => {
  const unsupported = actionsLock().replace("version: 'v0.0.3'", "version: 'v0.0.4'");
  const missing = actionsLock().split('\n').slice(1).join('\n');
  for (const lockfile of [unsupported, missing]) {
    const result = await scanTree(t, {
      ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
      '.github/workflows/actions.lock': lockfile,
    }, { config: { trustedActionsLockEnforcement: true } });
    assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
  }
});

test('actions/unpinned-action ignores a lockfile entry for another workflow', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock({ workflowPath: '.github/workflows/release.yml' }),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action does not canonicalize action path casing in actions.lock', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/repo/Actions/deploy@v1']),
    '.github/workflows/actions.lock': actionsLock({ key: 'example-org/repo/actions/deploy@v1', ref: 'v1' }),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action reads a flow dependency list in actions.lock', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': [
      "version: 'v0.0.3'",
      'workflows:',
      "  '.github/workflows/ci.yml': ['example-org/example-action@v1.0.0']",
      'dependencies:',
      "  'example-org/example-action@v1.0.0':",
      "    ref: 'v1.0.0'",
      `    commit: 'sha1-${PINNED}'`,
      '    owner_id: 1',
      '    repo_id: 2',
      '',
    ].join('\n'),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action rejects lockfile ref metadata that disagrees with the pin key', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': actionsLock({ ref: 'v1.0.1' }),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action rejects duplicate canonical dependency keys in actions.lock', async (t) => {
  const duplicate = actionsLock().replace(
    '    owner_id: 1\n    repo_id: 2\n',
    `    owner_id: 1\n    repo_id: 2\n  'Example-Org/Example-Action@v1.0.0':\n    ref: 'v1.0.0'\n    commit: 'sha1-${PINNED}'\n    owner_id: 1\n    repo_id: 2\n`,
  );
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': duplicate,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action rejects repeated lockfile sections', async (t) => {
  const repeated = `${actionsLock()}workflows:\n`;
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': repeated,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action rejects unexpected nesting around lockfile commit metadata', async (t) => {
  const nested = actionsLock().replace("    ref: 'v1.0.0'\n    commit:", "    ref: 'v1.0.0'\n      commit:");
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': nested,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action rejects invalid lockfile field types', async (t) => {
  const wrongType = actionsLock().replace('    owner_id: 1', "    owner_id: '1'");
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': wrongType,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action rejects a lockfile uses graph entry missing its dependency record', async (t) => {
  const missingGraphTarget = actionsLock().replace(
    '    repo_id: 2\n',
    "    repo_id: 2\n    uses:\n      - 'example-org/missing@v1'\n",
  );
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': missingGraphTarget,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action matches the fully decoded YAML uses scalar against actions.lock', async (t) => {
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: "example-org/example-action@v1.0.\\u0030"']),
    '.github/workflows/actions.lock': actionsLock(),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action never uses actions.lock to suppress composite action metadata', async (t) => {
  const result = await scanTree(t, {
    'action.yml': 'runs:\n  using: composite\n  steps:\n    - uses: example-org/example-action@v1.0.0\n',
    '.github/workflows/actions.lock': actionsLock({ workflowPath: 'action.yml' }),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action rejects unexpected lockfile sections and dependency fields', async (t) => {
  const unexpectedSection = `${actionsLock()}release:\n`;
  const sectionResult = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': unexpectedSection,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(sectionResult, 'actions/unpinned-action').length, 1);

  const unexpectedField = actionsLock().replace('    owner_id: 1\n', '    owner_id: 1\n    verifier: trusted\n');
  const fieldResult = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': unexpectedField,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(fieldResult, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action keeps a valid full SHA transitive lockfile entry', async (t) => {
  const transitive = actionsLock().replace(
    '    repo_id: 2\n',
    `    repo_id: 2\n    uses:\n      - 'example-org/transitive@${PINNED}'\n  'example-org/transitive@${PINNED}':\n    ref: 'v2.0.0'\n    commit: 'sha1-${PINNED}'\n    owner_id: 3\n    repo_id: 4\n`,
  );
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': transitive,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action rejects a full SHA lockfile key whose commit digest disagrees', async (t) => {
  const mismatched = actionsLock().replace(
    '    repo_id: 2\n',
    `    repo_id: 2\n    uses:\n      - 'example-org/transitive@${PINNED}'\n  'example-org/transitive@${PINNED}':\n    ref: 'v2.0.0'\n    commit: 'sha1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n    owner_id: 3\n    repo_id: 4\n`,
  );
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
    '.github/workflows/actions.lock': mismatched,
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});


test('actions/unpinned-action rejects YAML core boolean and float refs in actions.lock', async (t) => {
  for (const [ref, yamlValue] of [['true', 'true'], ['1.5', '1.5']]) {
    const key = `example-org/example-action@${ref}`;
    const lock = actionsLock({ key, ref })
      .replace(`ref: '${ref}'`, `ref: ${yamlValue}`)
      .replace(/'example-org\/example-action@[^']+'/g, `'${key}'`);
    const result = await scanTree(t, {
      ...workflow(['jobs:', '  b:', '    steps:', `      - uses: ${key}`]),
      '.github/workflows/actions.lock': lock,
    }, { config: { trustedActionsLockEnforcement: true } });
    assert.equal(byRule(result, 'actions/unpinned-action').length, 1, `${yamlValue} must keep its YAML type`);
  }
});

test('actions/unpinned-action rejects floating point lockfile identifiers even when numerically integral', async (t) => {
  for (const value of ['1.0', '1e0', '.inf', '.nan', '9007199254740993']) {
    const wrongType = actionsLock().replace('    owner_id: 1', `    owner_id: ${value}`);
    const result = await scanTree(t, {
      ...workflow(['jobs:', '  b:', '    steps:', '      - uses: example-org/example-action@v1.0.0']),
      '.github/workflows/actions.lock': wrongType,
    }, { config: { trustedActionsLockEnforcement: true } });
    assert.equal(byRule(result, 'actions/unpinned-action').length, 1, value);
  }
});

test('actions/unpinned-action decodes YAML-only double quoted escapes in uses', async (t) => {
  const escaped = '      - uses: "example-org/example-action@v1.0.\\x30"';
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', escaped]),
    '.github/workflows/actions.lock': actionsLock(),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action decodes every YAML double quoted escape class', async (t) => {
  const escaped = '      - uses: "example-org/example-action@v1.0.\\U00000030"';
  const result = await scanTree(t, {
    ...workflow(['jobs:', '  b:', '    steps:', escaped]),
    '.github/workflows/actions.lock': actionsLock(),
  }, { config: { trustedActionsLockEnforcement: true } });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 0);
});

test('actions/unpinned-action warns instead of skipping an undecodable uses scalar', async (t) => {
  for (const value of ['"example-org/example-action@\\q"', '"example-org/example-action', '']) {
    const result = await scanTree(
      t,
      workflow(['jobs:', '  b:', '    steps:', `      - uses: ${value}`]),
    );
    const found = byRule(result, 'actions/unpinned-action');
    assert.equal(found.length, 1, value || 'empty uses');
    assert.match(found[0].message, /cannot be decoded safely/);
  }
});

test('parseActionsLock rejects malformed double quoted lockfile scalars', () => {
  const interiorKey = 'example-org/example-action@v1"oops';
  const interiorQuote = actionsLockWithDependencyKey(`'${interiorKey}'`, '"v1"oops"');
  assert.equal(parseActionsLock(interiorQuote).valid, false);

  const validInteriorQuote = actionsLockWithDependencyKey(`'${interiorKey}'`, '"v1\\"oops"');
  const parsedInterior = parseActionsLock(validInteriorQuote);
  assert.equal(parsedInterior.valid, true);
  assert.equal(parsedInterior.dependencies.get(interiorKey).ref, 'v1"oops');

  const controlChar = String.fromCodePoint(0x81);
  const controlYamlKey = '"example-org/example-action@v1\\u0081"';
  const rawControl = actionsLockWithDependencyKey(controlYamlKey, '"v1\u0081"');
  assert.equal(parseActionsLock(rawControl).valid, false);

  const validControl = actionsLockWithDependencyKey(controlYamlKey, '"v1\\u0081"');
  const parsedControl = parseActionsLock(validControl);
  assert.equal(parsedControl.valid, true);
  assert.equal(parsedControl.dependencies.get(`example-org/example-action@v1${controlChar}`).ref, `v1${controlChar}`);
});

test('parseActionsLock rejects noncharacters in quoted lockfile scalars', () => {
  for (const [codePoint, hex] of [[0xfffe, 'FFFE'], [0xffff, 'FFFF']]) {
    const raw = String.fromCodePoint(codePoint);
    const yamlKey = `"example-org/example-action@v1\\u${hex}"`;
    for (const quote of ["'", '"']) {
      const refScalar = `${quote}v1${raw}${quote}`;
      const lock = actionsLockWithDependencyKey(yamlKey, refScalar);
      assert.equal(parseActionsLock(lock).valid, false, `${hex} in a ${quote} quoted scalar`);
    }

    const escapedControl = actionsLockWithDependencyKey(yamlKey, `"v1\\u${hex}"`);
    const parsed = parseActionsLock(escapedControl);
    assert.equal(parsed.valid, true, `escaped ${hex} control`);
    assert.equal(parsed.dependencies.get(`example-org/example-action@v1${raw}`).ref, `v1${raw}`);
  }
});

test('parseActionsLock rejects lone interior quotes in single quoted lockfile scalars', () => {
  const key = "example-org/example-action@v1'oops";
  const yamlKey = `"${key}"`;
  const malformed = actionsLockWithDependencyKey(yamlKey, "'v1'oops'");
  assert.equal(parseActionsLock(malformed).valid, false);

  const valid = actionsLockWithDependencyKey(yamlKey, "'v1''oops'");
  const parsed = parseActionsLock(valid);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.dependencies.get(key).ref, "v1'oops");
});

test('parseActionsLock still accepts valid double quoted lockfile escapes', () => {
  const key = 'example-org/example-action@v1.00';
  const lock = actionsLock({ key, ref: 'v1.00' }).replace("    ref: 'v1.00'", '    ref: "v1.\\x30\\x30"');
  const parsed = parseActionsLock(lock);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.dependencies.get(key).ref, 'v1.00');
});

test('parseActionsLock validates a deep uses graph iteratively', () => {
  const depth = 7000;
  const parts = ["version: 'v0.0.3'", 'dependencies:'];
  for (let index = 0; index < depth; index += 1) {
    const key = `a/a@${index}`;
    parts.push(`  '${key}':`, `    ref: '${index}'`, `    commit: 'sha1-${PINNED}'`, '    owner_id: 1', '    repo_id: 2');
    if (index + 1 < depth) parts.push(`    uses: ['a/a@${index + 1}']`);
  }
  const parsed = parseActionsLock(`${parts.join('\n')}\n`);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.dependencies.size, depth);
});

test('parseActionsLock rejects deep cycles and nested overlimits without throwing', () => {
  const cycle = [
    "version: 'v0.0.3'",
    'dependencies:',
    "  'example-org/a@v1':",
    "    ref: 'v1'",
    `    commit: 'sha1-${PINNED}'`,
    '    owner_id: 1',
    '    repo_id: 2',
    "    uses: ['example-org/b@v1']",
    "  'example-org/b@v1':",
    "    ref: 'v1'",
    `    commit: 'sha1-${PINNED}'`,
    '    owner_id: 1',
    '    repo_id: 2',
    "    uses: ['example-org/a@v1']",
    '',
  ].join('\n');
  assert.equal(parseActionsLock(cycle).valid, false);

  const nested = `${' '.repeat(300)}key: value\n`;
  assert.equal(parseActionsLock(nested).valid, false);
});

test('actions/write-all-permissions flags write-all', async (t) => {
  const result = await scanTree(t, workflow(['permissions: write-all', 'jobs:', '  b:', '    steps:']));
  const findings = byRule(result, 'actions/write-all-permissions');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});

test('actions/write-all-permissions flags a quoted value', async (t) => {
  const result = await scanTree(t, workflow(['permissions: "write-all"', 'jobs:', '  b:', '    steps:']));
  assert.equal(byRule(result, 'actions/write-all-permissions').length, 1);
});

test('actions/write-all-permissions allows scoped permissions', async (t) => {
  const result = await scanTree(t, workflow(['permissions:', '  contents: read', '  pull-requests: write', 'jobs:', '  b:', '    steps:']));
  assert.equal(byRule(result, 'actions/write-all-permissions').length, 0);
});

test('actions/pull-request-target-checkout flags a head sha checkout', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'name: label',
      'on:',
      '  pull_request_target:',
      '    types: [opened]',
      'jobs:',
      '  label:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
    ]),
  );
  const findings = byRule(result, 'actions/pull-request-target-checkout');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 11);
});

test('actions/pull-request-target-checkout flags a fork repository checkout', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on: pull_request_target',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          repository: ${{ github.event.pull_request.head.repo.full_name }}',
    ]),
  );
  const findings = byRule(result, 'actions/pull-request-target-checkout');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 7);
});

test('actions/pull-request-target-checkout allows the pull_request trigger', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on: pull_request',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
    ]),
  );
  assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 0);
});

test('actions/pull-request-target-checkout detects the list trigger form', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on: [push, pull_request_target]',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
    ]),
  );
  assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 1);
});

test('actions/script-injection sees through whitespace before the run colon', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - run : echo ${{ github.head_ref }}']),
  );
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
});

test('actions/script-injection sees through a quoted run key', async (t) => {
  for (const key of ['"run"', "'run'"]) {
    const result = await scanTree(
      t,
      workflow(['jobs:', '  b:', '    steps:', `      - ${key}: echo \${{ github.head_ref }}`]),
    );
    assert.equal(
      byRule(result, 'actions/script-injection').length,
      1,
      `expected a finding for ${key}`,
    );
  }
});

test('actions/script-injection scans a plain multiline run value', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'jobs:',
      '  b:',
      '    steps:',
      '      - run:',
      '          echo ${{ github.head_ref }}',
    ]),
  );
  const findings = byRule(result, 'actions/script-injection');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 5);
});

test('actions/script-injection resolves a YAML alias to its anchored script', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'x-script: &deploy |',
      '  echo ${{ github.head_ref }}',
      'jobs:',
      '  b:',
      '    steps:',
      '      - run: *deploy',
    ]),
  );
  const findings = byRule(result, 'actions/script-injection');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
});

test('actions/script-injection scans an expression that spans lines', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'jobs:',
      '  b:',
      '    steps:',
      '      - run: |',
      '          echo ${{',
      '            github.event.issue.title',
      '          }}',
    ]),
  );
  const findings = byRule(result, 'actions/script-injection');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 5);
});

test('actions/script-injection ignores an expression in a block indicator comment', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'jobs:',
      '  b:',
      '    steps:',
      '      - run: | # ${{ github.head_ref }}',
      '          echo hi',
    ]),
  );
  assert.equal(byRule(result, 'actions/script-injection').length, 0);
});

test('actions/write-all-permissions is case and decoration insensitive', async (t) => {
  for (const value of [
    'permissions: Write-All',
    'permissions: WRITE-ALL',
    "permissions: 'write-all'",
    'permissions: &permissions write-all',
  ]) {
    const result = await scanTree(t, workflow([value, 'jobs:', '  b:', '    steps:']));
    assert.equal(
      byRule(result, 'actions/write-all-permissions').length,
      1,
      `expected a finding for ${value}`,
    );
  }
});

test('actions/unpinned-action sees through whitespace before the uses colon', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - uses : evil/action@v1']),
  );
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/unpinned-action sees through a quoted uses key', async (t) => {
  const result = await scanTree(
    t,
    workflow(['jobs:', '  b:', '    steps:', '      - "uses": evil/action@v1']),
  );
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
});

test('actions/pull-request-target-checkout reads a flow mapping trigger', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on: {push: {}, pull_request_target: {}}',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
    ]),
  );
  assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 1);
});

test('actions/pull-request-target-checkout reads a commented list trigger', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on:',
      '  - push',
      '  - pull_request_target # risky',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
    ]),
  );
  assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 1);
});

test('actions/pull-request-target-checkout flags a refs/pull checkout', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on: pull_request_target',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: refs/pull/${{ github.event.pull_request.number }}/merge',
    ]),
  );
  assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 1);
});

test('actions/pull-request-target-checkout flags a literal refs/pull checkout', async (t) => {
  for (const ref of ['refs/pull/123/head', 'refs/pull/123/merge']) {
    const result = await scanTree(
      t,
      workflow([
        'on: pull_request_target',
        'jobs:',
        '  b:',
        '    steps:',
        `      - uses: actions/checkout@${PINNED}`,
        '        with:',
        `          ref: ${ref}`,
      ]),
    );
    assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 1, ref);
  }

  const safe = await scanTree(
    t,
    workflow([
      'on: pull_request_target',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: refs/heads/main',
    ]),
  );
  assert.equal(byRule(safe, 'actions/pull-request-target-checkout').length, 0);
});

test('actions/pull-request-target-checkout flags a multiline ref expression', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on: pull_request_target',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: ${{',
      '            github.event.pull_request.head.sha',
      '          }}',
    ]),
  );
  assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 1);
});

test('actions/pull-request-target-checkout allows a trusted ref', async (t) => {
  const result = await scanTree(
    t,
    workflow([
      'on: pull_request_target',
      'jobs:',
      '  b:',
      '    steps:',
      `      - uses: actions/checkout@${PINNED}`,
      '        with:',
      '          ref: ${{ github.sha }}',
    ]),
  );
  assert.equal(byRule(result, 'actions/pull-request-target-checkout').length, 0);
});

test('actions/expression-dataflow still flags tainted data in arithmetic comparison operands', async (t) => {
  for (const script of [
    'if [[ $T -eq 1 ]]; then echo ok; fi',
    'if [[ "${T}" -gt 5 ]]; then echo ok; fi',
    'if [[ 1 -lt "$T" ]]; then echo ok; fi',
  ]) {
    const result = await scanTree(t, {
      '.github/workflows/a.yml': `on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          T: \${{ github.head_ref }}\n        run: ${script}\n`,
    });
    assert.ok(byRule(result, 'actions/expression-dataflow').length >= 1, script);
  }
});

test('actions/expression-dataflow accepts arithmetic on command output copies', async (t) => {
  const result = await scanTree(t, {
    '.github/workflows/a.yml': `on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          T: \${{ github.head_ref }}\n        run: |\n          COUNT=$(gh api repos/example --field q="$T" -q .size)\n          if [[ "$COUNT" -gt 0 ]]; then echo big; fi\n`,
  });
  assert.equal(byRule(result, 'actions/expression-dataflow').length, 0);
});

test('actions/expression-dataflow accepts tainted data in string comparisons inside [[ ]]', async (t) => {
  for (const script of [
    'if [[ "${T}" = "main" ]]; then echo ok; fi',
    'if [[ ${T} == release-* ]]; then echo ok; fi',
    'if [[ -n ${T} && ${T} != "x" ]]; then echo ok; fi',
    'if [[ ${T} =~ ^fix ]]; then echo ok; fi',
  ]) {
    const result = await scanTree(t, {
      '.github/workflows/a.yml': `on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          T: \${{ github.head_ref }}\n        run: ${script}\n`,
    });
    assert.equal(byRule(result, 'actions/expression-dataflow').length, 0, script);
  }
});

test('actions/expression-dataflow flags dangerous sinks fed through non passthrough copies', async (t) => {
  for (const script of [
    'V=$(git log -1 --format=%B "$T")\neval "$V"',
    'V=$(gh api repos/x -q .name --field q="$T")\nsh -c "$V"',
    'V=$(jq -r .x <<< "$T")\n$V --run',
  ]) {
    const result = await scanTree(t, {
      '.github/workflows/a.yml': `on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          T: \${{ github.head_ref }}\n        run: |\n          ${script.split('\n').join('\n          ')}\n`,
    });
    assert.ok(byRule(result, 'actions/expression-dataflow').length >= 1, script);
  }
});

test('actions/expression-dataflow accepts data reads of command output copies', async (t) => {
  const result = await scanTree(t, {
    '.github/workflows/a.yml': `on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          T: \${{ github.head_ref }}\n        run: |\n          V=$(gh api repos/example -q .id --field q="$T")\n          echo "got $V"\n`,
  });
  assert.equal(byRule(result, 'actions/expression-dataflow').length, 0);
});

test('actions/self-hosted-runner-on-pr flags scalar and array self-hosted runners on PR workflows', async (t) => {
  const scalarResult = await scanTree(
    t,
    workflow(['on: pull_request', 'permissions: read-all', 'jobs:', '  build:', '    runs-on: self-hosted', '    steps:']),
  );
  const scalarFindings = byRule(scalarResult, 'actions/self-hosted-runner-on-pr');
  assert.equal(scalarFindings.length, 1);
  assert.equal(scalarFindings[0].line, 5);
  assert.equal(scalarFindings[0].severity, 'warning');
  assert.match(scalarFindings[0].message, /self-hosted/);

  const arrayResult = await scanTree(
    t,
    workflow(['on:', '  pull_request_target:', 'permissions: read-all', 'jobs:', '  test:', '    runs-on: [linux, self-hosted, x64]', '    steps:']),
  );
  assert.equal(byRule(arrayResult, 'actions/self-hosted-runner-on-pr').length, 1);
});

test('actions/self-hosted-runner-on-pr skips jobs guarded on event_name or head repo, but not step-only ifs', async (t) => {
  const byEventName = await scanTree(
    t,
    workflow([
      'on: [push, pull_request]',
      'permissions: read-all',
      'jobs:',
      '  deploy:',
      "    if: github.event_name == 'push'",
      '    runs-on: self-hosted',
      '    steps:',
    ]),
  );
  assert.equal(byRule(byEventName, 'actions/self-hosted-runner-on-pr').length, 0);

  const byHeadRepo = await scanTree(
    t,
    workflow([
      'on: pull_request',
      'permissions: read-all',
      'jobs:',
      '  test:',
      '    if: github.event.pull_request.head.repo.full_name == github.repository',
      '    runs-on: self-hosted',
      '    steps:',
    ]),
  );
  assert.equal(byRule(byHeadRepo, 'actions/self-hosted-runner-on-pr').length, 0);

  const stepIfOnly = await scanTree(
    t,
    workflow([
      'on: pull_request',
      'permissions: read-all',
      'jobs:',
      '  test:',
      '    runs-on: self-hosted',
      '    steps:',
      "      - if: github.event_name == 'push'",
      '        run: echo ok',
    ]),
  );
  assert.equal(byRule(stepIfOnly, 'actions/self-hosted-runner-on-pr').length, 1);
});

test('actions/self-hosted-runner-on-pr flags label object runners and ignores non-PR or hosted near misses', async (t) => {
  const objectResult = await scanTree(
    t,
    workflow(['on: [push, pull_request]', 'permissions: read-all', 'jobs:', '  test:', '    runs-on:', '      group: ci', '      labels: [self-hosted]', '    steps:']),
  );
  assert.equal(byRule(objectResult, 'actions/self-hosted-runner-on-pr').length, 1);

  const pushOnly = await scanTree(
    t,
    workflow(['on: push', 'permissions: read-all', 'jobs:', '  deploy:', '    runs-on: self-hosted', '    steps:']),
  );
  assert.equal(byRule(pushOnly, 'actions/self-hosted-runner-on-pr').length, 0);

  const hostedPr = await scanTree(
    t,
    workflow(['on: pull_request', 'permissions: read-all', 'jobs:', '  test:', '    runs-on: ubuntu-latest', '    # runs-on: self-hosted', '    steps:']),
  );
  assert.equal(byRule(hostedPr, 'actions/self-hosted-runner-on-pr').length, 0);

  const lookalikeLabel = await scanTree(
    t,
    workflow(['on: pull_request', 'permissions: read-all', 'jobs:', '  test:', '    runs-on: [ubuntu-latest, custom-self-hosted]', '    steps:']),
  );
  assert.equal(byRule(lookalikeLabel, 'actions/self-hosted-runner-on-pr').length, 0);
});

test('actions/self-hosted-runner-on-pr reads what a job condition compares', async (t) => {
  const scan = async (condition, events = 'push, pull_request') => {
    const result = await scanTree(
      t,
      workflow([`on: [${events}]`, 'permissions: read-all', 'jobs:', '  test:', `    if: ${condition}`, '    runs-on: self-hosted', '    steps:']),
    );
    return byRule(result, 'actions/self-hosted-runner-on-pr').length;
  };
  for (const condition of [
    "github.event_name != 'pull_request'",
    "github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository",
    "github.event_name == 'workflow_dispatch' || github.event.schedule == '0 18 * * 0'",
    '${{ !github.event.pull_request.head.repo.fork }}',
    'github.event.pull_request.head.repo.fork == false',
  ]) {
    assert.equal(await scan(condition), 0, condition);
  }
  for (const condition of [
    "github.event_name == 'pull_request'",
    "${{ github.event_name == 'pull_request' }}",
    "contains(github.event_name, 'pull')",
    "github.event.schedule == ''",
    "github.event.schedule != '0 18 * * 0'",
    'github.event.pull_request.head.repo.full_name != github.repository',
    "github.event_name == 'push' || github.actor == 'someone'",
    'github.event.pull_request.head.repo.fork',
    '${{ !github.event.pull_request.head.repo.fork == false }}',
  ]) {
    assert.equal(await scan(condition), 1, condition);
  }
  const notPullRequest = "github.event_name != 'pull_request'";
  const both = 'pull_request, pull_request_target';
  assert.equal(await scan(notPullRequest, 'pull_request_target'), 1);
  assert.equal(await scan(notPullRequest, both), 1);
  assert.equal(await scan(`${notPullRequest} && github.event_name != 'pull_request_target'`, both), 0);
});

test('env and with values named run or uses are data, including reusable workflow inputs', async (t) => {
  const result = await scanTree(t, workflow([
    'on: pull_request',
    'permissions: {}',
    'env:',
    '  RUN: ${{ github.head_ref }}',
    'jobs:',
    '  publish:',
    '    uses: acme/ci/.github/workflows/publish.yml@v2',
    '    with:',
    '      run: ${{ github.head_ref }}',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    env: { USES: acme/tool@v1 }',
    '    steps:',
    '      - uses: ./local',
    '        with:',
    '          uses: acme/tool@v1',
    '      - env:',
    '          RUN: ${{ github.head_ref }}',
    '        run: echo "$RUN"',
    '      - run: echo "${{ github.head_ref }}"',
  ]));
  assert.deepEqual(byRule(result, 'actions/script-injection').map((hit) => hit.line), [20]);
  assert.deepEqual(byRule(result, 'actions/unpinned-action').map((hit) => hit.line), [7]);
});

test('an input mapping reused as a step still contains an action reference', async (t) => {
  const result = await scanTree(t, workflow([
    'on: push',
    'permissions: {}',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: ./local',
    '        with: &action { uses: acme/tool@v1 }',
    '      - *action',
  ]));
  assert.deepEqual(byRule(result, 'actions/unpinned-action').map((hit) => hit.line), [8]);
});
