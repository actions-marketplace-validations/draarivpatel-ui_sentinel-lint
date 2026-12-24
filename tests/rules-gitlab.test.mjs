import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE = 'gitlab/mutable-image-tag';
const DIGEST = `sha256:${'a'.repeat(64)}`;

function config(...lines) {
  return [...lines, ''].join('\n');
}

async function findings(t, text, file = '.gitlab-ci.yml') {
  const result = await scanTree(t, { [file]: text });
  assert.equal(result.stats.ruleErrors, 0);
  return byRule(result, RULE);
}

async function positions(t, text, file) {
  return (await findings(t, text, file)).map((finding) => [finding.line, finding.column]);
}

test('gitlab/mutable-image-tag flags a bare image and the latest tag', async (t) => {
  const found = await findings(
    t,
    config(
      'stages: [test]',
      'test:',
      '  image: ubuntu',
      '  script: [npm test]',
      'build:',
      '  image: node:latest',
      '  script: [npm run build]',
      'release:',
      '  image: "registry.example.com:5000/ns/app:latest" # moving',
      '  script: [echo done]',
    ),
  );
  assert.deepEqual(found.map((finding) => [finding.line, finding.column]), [[3, 3], [6, 3], [9, 3]]);
  assert.equal(found[0].severity, 'warning');
  assert.equal(found[0].cwe, 'CWE-1357');
  assert.match(found[0].message, /Image "ubuntu" has no tag/);
  assert.match(found[1].message, /Image "node:latest" uses the latest tag/);
  assert.match(found[2].message, /Image "registry\.example\.com:5000\/ns\/app:latest" uses the latest tag/);
  for (const finding of found) assert.match(finding.message, /@sha256 digest/);
});

test('gitlab/mutable-image-tag accepts version tags, digests and registry ports', async (t) => {
  const text = config(
    'default:',
    '  image: node:20.11.1',
    'test:',
    '  image: registry.example.com:5000/ns/app:20.11.1',
    'signed:',
    `  image: node@${DIGEST}`,
    'digested latest:',
    `  image: node:latest@${DIGEST}`,
    '# image: node:latest',
  );
  assert.deepEqual(await positions(t, text), []);
});

test('gitlab/mutable-image-tag reads quotes, comments, CRLF and any indentation', async (t) => {
  const text = [
    '# pipeline',
    "    image: 'ubuntu' # floating",
    '',
    'test: # job',
    '    image: "node:latest" # temporary',
    '        image: python:3.12',
    '  # image: alpine',
    'jobs:',
    '  only-comment: # image: debian',
  ].join('\r\n') + '\r\n';
  assert.deepEqual(await positions(t, text), [[2, 5], [5, 5]]);
});

test('gitlab/mutable-image-tag reads the image name mapping and flow mapping', async (t) => {
  const text = config(
    'test:',
    '  image:',
    '    name: node:latest',
    '    entrypoint: [""]',
    'ok:',
    '  image:',
    '    name: node:20.11.1',
    'lint:',
    '  image: {name: node:latest, entrypoint: [""]} # flow',
    'docs:',
    '  image: {entrypoint: [""], name: "ubuntu"}',
    'clean:',
    '  image: {entrypoint: [""], name: node:20.11.1}',
  );
  assert.deepEqual(await positions(t, text), [[3, 5], [9, 11], [11, 29]]);
});

test('gitlab/mutable-image-tag ignores variables, services, pinned aliases, block scalar text and other keys', async (t) => {
  const text = config(
    'variables:',
    '  IMAGE: node:latest',
    'shared: &shared node:20.11.1',
    'test:',
    '  image: $CI_REGISTRY_IMAGE',
    '  image: ${CI_REGISTRY_IMAGE}:latest',
    '  image: *shared',
    '  image: null',
    '  services:',
    '    - name: postgres:latest',
    '  script:',
    '    - |',
    '      image: node:latest',
    '  before_script:',
    '    - echo image: ubuntu',
    '  rules:',
    '    - if: $CI_COMMIT_BRANCH == "main" # image: debian',
  );
  assert.deepEqual(await positions(t, text), []);
});

test('gitlab/mutable-image-tag ignores image keys that are not job images', async (t) => {
  const text = config(
    'variables:',
    '  image: ubuntu',
    'services:',
    '  image: ubuntu',
    'include:',
    '  - component: gitlab.com/a/b@1.0.0',
    '    inputs:',
    '      image: ubuntu',
    'spec:',
    '  image: ubuntu',
    'workflow:',
    '  image: ubuntu',
    'test:',
    '  parallel:',
    '    matrix:',
    '      - image: ubuntu',
    '      - PROVIDER: aws',
    '        image: ubuntu',
  );
  assert.deepEqual(await positions(t, text), []);
});

test('gitlab/mutable-image-tag reads top-level, default and job images only', async (t) => {
  const text = config(
    'image: ubuntu',
    'default:',
    '  image: node:latest',
    'test:',
    '  image: python:3.12',
    '.template:',
    '  image: alpine',
    'pages:',
    '  image: {name: ruby:latest}',
    'lint: {image: alpine}',
  );
  assert.deepEqual(await positions(t, text), [[1, 1], [3, 3], [7, 3], [9, 11], [10, 8]]);
});

test('gitlab/mutable-image-tag follows aliases of image references', async (t) => {
  const text = config('base: &base node:latest', 'test:', '  image: *base', 'other: {image: &other ubuntu}');
  assert.deepEqual(await positions(t, text), [[3, 3], [4, 9]]);
});

test('gitlab/mutable-image-tag follows merge keys in image mappings', async (t) => {
  const text = config(
    '.base: &base',
    '  name: node:latest',
    'other: &other {name: python:3.11}',
    'merged:',
    '  image:',
    '    <<: *base',
    'ordered:',
    '  image:',
    '    <<: [*other, *base]',
    'override:',
    '  image:',
    '    <<: *base',
    '    name: node:20.11.1',
  );
  assert.deepEqual(await positions(t, text), [[2, 3]]);
});

test('gitlab/mutable-image-tag leaves !reference and unresolved aliases alone', async (t) => {
  const text = config('test:', '  image: !reference [.default, image]', '  image: *missing');
  assert.deepEqual(await positions(t, text), []);
});

test('gitlab/mutable-image-tag only reads GitLab CI config files', async (t) => {
  const text = config('image: node:latest');
  assert.deepEqual(await positions(t, text, 'ci/config.yml'), []);
  assert.deepEqual(await positions(t, text, '.gitlab/ci/build.yaml'), []);
  assert.deepEqual(await positions(t, text, '.gitlab-ci.yml'), [[1, 1]]);
  assert.deepEqual(await positions(t, text, 'sub/.gitlab-ci.yml'), [[1, 1]]);
  assert.deepEqual(await positions(t, text, '.gitlab/ci/build.yml'), [[1, 1]]);
});
