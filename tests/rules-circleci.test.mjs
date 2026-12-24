import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'circleci/mutable-orb';

function config(...lines) {
  return ['version: 2.1', ...lines, ''].join('\n');
}

async function findings(t, text, file = '.circleci/config.yml') {
  const result = await scanTree(t, { [file]: text });
  assert.equal(result.stats.ruleErrors, 0);
  return byRule(result, RULE);
}

async function positions(t, text, file) {
  return (await findings(t, text, file)).map((finding) => [finding.line, finding.column]);
}

test('circleci/mutable-orb flags volatile, major-only and missing versions', async (t) => {
  const found = await findings(
    t,
    config(
      'orbs:',
      '  node: circleci/node@volatile',
      '  slack: circleci/slack@4',
      '  aws: circleci/aws-cli',
      '  gcp: circleci/gcp-cli@',
      '  empty:',
    ),
  );
  assert.deepEqual(found.map((finding) => [finding.line, finding.column]), [[3, 3], [4, 3], [5, 3], [6, 3], [7, 3]]);
  assert.equal(found[0].severity, 'warning');
  assert.equal(found[0].cwe, 'CWE-1357');
  assert.match(found[0].message, /"node" uses volatile/);
  assert.match(found[1].message, /"slack" pins only major version 4/);
  for (const finding of found.slice(2)) assert.match(finding.message, /has no version/);
});

test('circleci/mutable-orb reads quotes, comments, CRLF and any indentation', async (t) => {
  const text = [
    '# pipeline',
    'orbs: # shared',
    '',
    '    # the runtime',
    "    node: 'circleci/node@volatile' # temporary",
    '',
    '# left margin comment',
    '    "slack": "circleci/slack@4"',
    '    anchored: &ref circleci/aws-cli@2',
    '    wrapped:',
    '        circleci/gcp-cli@volatile',
    'jobs: {}',
    '',
  ].join('\r\n');
  assert.deepEqual(await positions(t, text, 'sub/.circleci/config.yaml'), [[5, 5], [8, 5], [9, 5], [10, 5]]);
});

test('circleci/mutable-orb reads a single line flow mapping', async (t) => {
  const line = 'orbs: {node: circleci/node@volatile, ok: circleci/go@1.11.0, slack: "circleci/slack@4"} # flow';
  assert.deepEqual(await positions(t, config(line)), [
    [2, line.indexOf('node') + 1],
    [2, line.indexOf('slack:') + 1],
  ]);
});

test('circleci/mutable-orb accepts pinned, dev and parameter references', async (t) => {
  const text = config(
    'orbs:',
    '  node: circleci/node@5.2.0 # node@volatile was here',
    "  minor: 'circleci/node@5.0'",
    '  dev: acme/tool@dev:first',
    '  param: circleci/node@<< pipeline.parameters.version >>',
    '  alias: *shared',
  );
  assert.deepEqual(await positions(t, text), []);
});

test('circleci/mutable-orb leaves inline orbs alone', async (t) => {
  const text = config(
    'orbs:',
    '  local:',
    '    orbs:',
    '      node: circleci/node@volatile',
    '    commands:',
    '      greet:',
    '        steps:',
    '          - run: |',
    '              node: circleci/node@1',
    '    jobs: {}',
    '  pinned: circleci/node@5.2.0',
  );
  assert.deepEqual(await positions(t, text), []);
});

test('circleci/mutable-orb only reads the top-level orbs mapping', async (t) => {
  const text = config(
    'jobs:',
    '  build:',
    '    orbs:',
    '      node: circleci/node@volatile',
    '    steps:',
    '      - run: |',
    '          orbs:',
    '            node: circleci/node@volatile',
    '# orbs:',
    '#   node: circleci/node@volatile',
    'description: |',
    '  orbs: {node: circleci/node@volatile}',
  );
  assert.deepEqual(await positions(t, text), []);
});

test('circleci/mutable-orb only reads CircleCI config files', async (t) => {
  const text = config('orbs:', '  node: circleci/node@volatile');
  assert.deepEqual(await positions(t, text, 'ci/config.yml'), []);
});
