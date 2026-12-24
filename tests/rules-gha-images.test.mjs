import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const ID = 'actions/unpinned-container-image';
const FILE = '.github/workflows/images.yml';
const DIGEST = 'a'.repeat(64);

for (const reference of ['node', 'node:latest', 'node:22', 'registry.example:5000/team/app:v1',
  'node@sha256:abc', `node@sha512:${DIGEST}`, `node@sha256:${'g'.repeat(64)}`,
  `node@sha256:${DIGEST}extra`, 'node:${{ matrix.node }}', '${{ matrix.name }}:latest']) {
  test(`job image reports missing or malformed pin: ${reference}`, async (t) => {
    const result = await scanTree(t, { [FILE]: `jobs:\n  build:\n    container: '${reference}'\n` });
    const findings = byRule(result, ID);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].line, 3);
    assert.match(findings[0].message, /full SHA-256 digest/);
  });
}

test('mapping job and service image findings have exact positions', async (t) => {
  const result = await scanTree(t, { [FILE]: 'jobs:\n  build:\n    container:\n      image: "node:22" # mutable\n    services:\n      db:\n        image: postgres:latest\n' });
  assert.deepEqual(byRule(result, ID).map(({ line, column }) => [line, column]), [[4, 15], [7, 16]]);
});

test('full SHA-256 pins are clean with tags, quotes, ports and flow mappings', async (t) => {
  const result = await scanTree(t, { [FILE]: `jobs:\n  build:\n    container: 'registry.example:5000/team/app:v1@sha256:${DIGEST}'\n    services: {db: {image: "postgres@sha256:${DIGEST.toUpperCase()}"}}\n` });
  assert.equal(byRule(result, ID).length, 0);
});

test('escaped keys and shared aliases use decoded structural YAML', async (t) => {
  const result = await scanTree(t, { [FILE]: 'template: &image {image: node:22}\njobs:\n  build:\n    "contain\\u0065r": *image\n    services: {db: *image}\n' });
  assert.equal(byRule(result, ID).length, 1);
});

test('near misses do not treat arbitrary image keys or script text as container configuration', async (t) => {
  const content = `# container: node:latest\ncontainer: node:22\nservices: {db: {image: postgres}}\njobs:\n  build:\n    env: {image: node:22, container: node:22}\n    services: {db: {env: {image: postgres}}}\n    steps:\n      - uses: docker://node:22\n      - run: |\n          container: node:22\n          services: {db: {image: postgres}}\n      - with: {image: node:22}\n`;
  const result = await scanTree(t, { [FILE]: content, 'action.yml': 'jobs: {build: {container: node:22}}\n', 'other.yml': 'jobs: {build: {container: node:22}}\n' });
  assert.equal(byRule(result, ID).length, 0);
});

test('empty images and invalid service scalar syntax are ignored', async (t) => {
  const result = await scanTree(t, { [FILE]: 'jobs: {build: {container: "", services: {db: postgres}}}\n' });
  assert.equal(byRule(result, ID).length, 0);
});

test('many shared container and service maps produce deterministic bounded findings', async (t) => {
  const jobs = Array.from({ length: 200 }, (_, i) => `  build${i}:\n    container: *image\n    services: *services`).join('\n');
  const text = `image: &image {image: node:22}\nservices: &services {db: *image}\njobs:\n${jobs}\n`;
  const first = await scanTree(t, { [FILE]: text });
  const second = await scanTree(t, { [FILE]: text });
  const locations = (result) => byRule(result, ID).map(({ line, column, message }) => ({ line, column, message }));
  assert.equal(locations(first).length, 1);
  assert.deepEqual(locations(first), locations(second));
});

test('an image or digest that comes from an expression is clean', async (t) => {
  for (const reference of ['${{ matrix.image }}', 'node@${{ env.DIGEST }}', 'node:22@sha256:${{ matrix.digest }}', "${{ inputs.image || 'node:22' }}"]) {
    const result = await scanTree(t, { [FILE]: `jobs:\n  build:\n    container: "${reference}"\n` });
    assert.equal(byRule(result, ID).length, 0, reference);
  }
});
