/**
 * A baseline may quiet known findings. It must not turn a scan that could not
 * check everything into a pass, and its text comes from the repository.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { link as fsLink, mkdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { runGitHubAction } from '../bin/github-action.mjs';
import { applyBaseline, formatBaseline } from '../src/baseline.mjs';
import { EXIT_CODES, run } from '../src/cli.mjs';
import { scan } from '../src/engine.mjs';
import { writeTarget, writeWithoutLinks } from '../src/write-target.mjs';
import { captureStream, makeTree } from './helpers.mjs';

const TREE = { 'SECURITY.md': '# Security\n', 'src/app.js': 'eval(input);\n' };
const UNREAD = 'a: 1\n'.repeat(1000);
const LIMIT = '{"maxFileSize": 4500}\n';

async function cli(root, ...args) {
  const stdout = captureStream();
  const stderr = captureStream();
  const code = await run(['scan', '.', ...args], { stdout, stderr, cwd: root });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

async function action(root, inputs) {
  const stdout = captureStream();
  const stderr = captureStream();
  const env = { GITHUB_WORKSPACE: root, GITHUB_OUTPUT: path.join(root, 'out.txt'), GITHUB_STEP_SUMMARY: path.join(root, 'summary.md') };
  for (const [name, value] of Object.entries(inputs)) env[`SENTINEL_INPUT_${name}`] = value;
  const code = await runGitHubAction(env, { stdout, stderr, cwd: root });
  return { code, log: stdout.text() + stderr.text(), summary: await readFile(env.GITHUB_STEP_SUMMARY, 'utf8') };
}

const write = (root, name, text) => writeFile(path.join(root, name), text, 'utf8');

/** Entries that match the current findings of a tree, written while it was complete. */
async function known(t, tree = TREE) {
  const root = await makeTree(t, { ...tree, '.sentinelrc.json': LIMIT });
  assert.equal((await cli(root, '--write-baseline', 'baseline.json')).code, EXIT_CODES.ok);
  assert.equal((await cli(root, '--baseline', 'baseline.json')).code, EXIT_CODES.ok);
  return root;
}

async function link(t, target, name) {
  try {
    await symlink(target, name);
    return true;
  } catch (error) {
    if (error.code !== 'EPERM') throw error;
    t.skip('symbolic links are not permitted here');
    return false;
  }
}

test('a baseline that knows every finding does not hide an incomplete scan', async (t) => {
  const root = await known(t);
  await mkdir(path.join(root, '.github/workflows'), { recursive: true });
  await write(root, '.github/workflows/a.yml', UNREAD);
  const text = await cli(root, '--baseline', 'baseline.json');
  assert.equal(text.code, EXIT_CODES.incomplete);
  assert.match(text.stdout, /1 known, 0 new/);
  assert.match(text.stdout, /INCOMPLETE SCAN/);
  for (const format of ['--json', '--sarif']) {
    const result = await cli(root, '--baseline', 'baseline.json', format);
    assert.equal(result.code, EXIT_CODES.incomplete);
    assert.match(result.stderr, /scan incomplete/);
  }
  const checked = await action(root, { BASELINE: 'baseline.json' });
  assert.equal(checked.code, EXIT_CODES.incomplete);
  assert.match(checked.summary, /This is not a pass/);
});

test('a baseline from an incomplete scan says so and does not exit zero', async (t) => {
  const root = await makeTree(t, { ...TREE, '.sentinelrc.json': LIMIT, '.github/workflows/a.yml': UNREAD });
  for (const extra of [[], ['--quiet'], ['--json']]) {
    const result = await cli(root, '--write-baseline', 'baseline.json', ...extra);
    assert.equal(result.code, EXIT_CODES.incomplete);
    assert.match(result.stderr, /baseline comes from an incomplete scan/);
  }
  assert.equal(JSON.parse(await readFile(path.join(root, 'baseline.json'), 'utf8')).entries.length, 1);
  assert.equal((await cli(root, '--write-baseline', 'baseline.json', '--fail-on', 'off')).code, EXIT_CODES.ok);
});

test('findings over the limit of a rule are not taken as known', async (t) => {
  const pod = 'securityContext: {privileged: true}\n';
  const pods = (count) => Array.from({ length: count }, () => pod).join('---\n');
  const root = await known(t, { ...TREE, 'k8s/a.yaml': pods(100) });
  await write(root, 'k8s/a.yaml', pods(101));
  const result = await cli(root, '--baseline', 'baseline.json');
  assert.equal(result.code, EXIT_CODES.incomplete);
  assert.match(result.stdout, /finding-limit: k8s\/a\.yaml/);
});

test('every rule with a limit on findings reports it', async (t) => {
  const many = (count, line) => Array.from({ length: count }, (_, index) => line(index)).join('');
  const files = {
    'k8s/a.yaml': (count) => many(count, () => '---\nkind: Pod\nspec: {hostPID: true}\n'),
    '.circleci/config.yml': (count) => `orbs:\n${many(count, (index) => `  a${index}: b/c@1\n`)}`,
    'package.json': (count) => `{"dependencies": {${many(count, (index) => `"a${index}": "git://x.test/a", `)}"z": "1.0.0"}}`,
    '.npmrc': (count) => 'strict-ssl=false\n'.repeat(count),
  };
  for (const [name, text] of Object.entries(files)) {
    assert.deepEqual((await scan({ root: await makeTree(t, { [name]: text(100) }) })).incomplete, [], name);
    const over = await scan({ root: await makeTree(t, { [name]: text(101) }) });
    assert.deepEqual(over.incomplete.map((entry) => entry.code), ['finding-limit'], name);
  }
});

test('text in a baseline cannot write a command into a log', async (t) => {
  const root = await makeTree(t, TREE);
  const entry = (file, index) => ({ fingerprint: String(index).padStart(32, '0'), ruleId: 'repo/dangerous-eval', file, count: 1 });
  const files = ['::error::pwned', ' ::error::pwned', '##[error]pwned', 'a\n::error::pwned', '\u001b[2Jx', '[a](https://evil.test)'];
  await write(root, 'baseline.json', JSON.stringify({ version: 1, entries: files.map(entry) }));
  for (const extra of [[], ['--json'], ['--sarif']]) {
    const { stdout, stderr } = await cli(root, '--baseline', 'baseline.json', ...extra);
    for (const line of `${stdout}${stderr}`.split('\n')) assert.equal(/^\s*::|##\[|\u001b/.test(line), false, line);
  }
  const { log, summary } = await action(root, { BASELINE: 'baseline.json', FORMAT: 'text' });
  for (const line of log.split('\n')) assert.equal(/^\s*::|##\[|\u001b/.test(line), false, line);
  assert.equal(/\]\(|https:\/\//.test(summary), false);
});

test('a baseline with thousands of stale entries does not flood the report', async (t) => {
  const root = await makeTree(t, TREE);
  const entries = Array.from({ length: 5000 }, (_, index) => ({ fingerprint: String(index).padStart(32, '0'), ruleId: 'a/b', file: `f${index}`, count: 1 }));
  await write(root, 'baseline.json', JSON.stringify({ version: 1, entries }));
  const { stdout } = await cli(root, '--baseline', 'baseline.json');
  assert.ok(stdout.split('\n').length < 200);
  assert.match(stdout, /4900 more/);
  assert.equal(JSON.parse((await cli(root, '--baseline', 'baseline.json', '--json')).stdout).baseline.stale.length, 5000);
});

test('names that no scan writes are refused', async (t) => {
  const root = await makeTree(t, TREE);
  const base = { fingerprint: '0'.repeat(32), ruleId: 'repo/dangerous-eval', file: 'a', count: 1 };
  for (const change of [{ ruleId: 'not a rule' }, { ruleId: `a/${'b'.repeat(5000)}` }, { file: 'x'.repeat(100_000) }]) {
    await write(root, 'baseline.json', JSON.stringify({ version: 1, entries: [{ ...base, ...change }] }));
    assert.equal((await cli(root, '--baseline', 'baseline.json')).code, EXIT_CODES.usage);
  }
  await write(root, 'baseline.json', '['.repeat(1_000_000));
  const deep = await cli(root, '--baseline', 'baseline.json');
  assert.equal(deep.code, EXIT_CODES.usage);
  assert.match(deep.stderr, /not valid JSON/);
});

test('a link in the repository cannot send a written file out of it', async (t) => {
  const outside = await makeTree(t, { 'keep.txt': 'keep\n' });
  const root = await makeTree(t, TREE);
  if (!(await link(t, path.join(outside, 'keep.txt'), path.join(root, 'file.json')))) return;
  await link(t, path.join(outside, 'new.json'), path.join(root, 'dangling.json'));
  await link(t, outside, path.join(root, 'folder'));
  for (const name of ['file.json', 'dangling.json', 'folder/new.json']) {
    for (const flag of ['--write-baseline', '--output']) {
      const result = await cli(root, flag, name);
      assert.equal(result.code, EXIT_CODES.usage, `${flag} ${name}`);
      assert.match(result.stderr, /link/);
    }
  }
  assert.equal(await readFile(path.join(outside, 'keep.txt'), 'utf8'), 'keep\n');
  await assert.rejects(stat(path.join(outside, 'new.json')));
  // The caller's own paths and links that stay inside are fine.
  await link(t, 'real.json', path.join(root, 'inner.json'));
  assert.equal((await cli(root, '--write-baseline', 'inner.json')).code, EXIT_CODES.ok);
  assert.equal((await cli(root, '--write-baseline', path.join(outside, 'new.json'))).code, EXIT_CODES.ok);
});

test('stale entries of an incomplete scan are not called removable', async (t) => {
  const root = await known(t);
  await write(root, '.sentinelrc.json', '{"maxFiles": 1}\n');
  const { code, stdout } = await cli(root, '--baseline', 'baseline.json');
  assert.equal(code, EXIT_CODES.incomplete);
  assert.match(stdout, /Baseline entries that were not found/);
  assert.equal(stdout.includes('remove them'), false);
});

test('a finding in another file, of another rule or with another message is always new', () => {
  const finding = { ruleId: 'a/b', file: 'x', message: 'm', severity: 'error' };
  const entries = new Map(JSON.parse(formatBaseline([finding])).entries.map((entry) => [entry.fingerprint, entry]));
  for (const change of [{ file: 'y' }, { ruleId: 'a/c' }, { message: 'n' }, { file: 'x\u0000m', message: '' }]) {
    assert.equal(applyBaseline({ findings: [{ ...finding, ...change }] }, entries).findings[0].baselineState, 'new');
  }
});

test('a file with more findings of a rule than are listed is an incomplete scan', async (t) => {
  const token = (index) => `ghp_u8jzPde0IgxLd6GncfBAepfJBd0Kh8oO${String(index).padStart(4, '0')}`;
  const hidden = (codePoint) => `text ${String.fromCodePoint(codePoint)} text\n`;
  for (const [name, line] of [
    ['tokens.js', (index) => `const t${index} = "${token(index)}";\n`],
    ['CLAUDE.md', () => hidden(0x200b)],
    ['AGENTS.md', () => hidden(0x202e)],
  ]) {
    const text = Array.from({ length: 50 }, (_, index) => line(index)).join('');
    const root = await known(t, { 'SECURITY.md': '# Security\n', [name]: text });
    await write(root, name, `${text}${line(50)}`);
    const result = await cli(root, '--baseline', 'baseline.json');
    assert.equal(result.code, EXIT_CODES.incomplete, name);
    assert.match(result.stdout + result.stderr, /only the first 50 findings of a rule are listed/);
    assert.equal((await cli(root, '--baseline', 'baseline.json', '--fail-on', 'off')).code, EXIT_CODES.ok, name);
    // Samples after the limit are no findings, so nothing is missing.
    if (name === 'tokens.js') {
      await write(root, name, `${text}const sample = "${token(50)}"; // example\n`);
      assert.equal((await cli(root, '--baseline', 'baseline.json')).code, EXIT_CODES.ok);
    }
  }
});

test('no chain of planted links makes a report leave the repository', async (t) => {
  const base = await makeTree(t, { 'repo/SECURITY.md': '# Security\n', 'repo/sub/a.txt': 'a\n', 'repo/summary.md': '', 'victim.txt': 'keep\n' });
  const root = path.join(base, 'repo');
  const links = {
    // The system follows "d" before the "..", a text comparison does not.
    d: '.',
    'dots.json': 'd/../victim.txt',
    'new-dots.json': 'd/../new.txt',
    'dangling.json': '../new.txt',
    'deep.json': 'sub/up/victim.txt',
    'sub/up': 'back',
    'sub/back': '../d/..',
    'chain.json': 'dots.json',
    'missing.json': 'sub/none/../../../new.txt',
    'loop.json': 'loop.json',
  };
  for (const [name, target] of Object.entries(links)) if (!(await link(t, target, path.join(root, name)))) return;
  await link(t, base, path.join(root, 'absolute'));

  const names = [...Object.keys(links).filter((name) => name.endsWith('.json')), 'absolute/new.txt', 'sub/up/new.txt'];
  for (const name of names) {
    for (const option of ['--output', '--write-baseline']) {
      const result = await cli(root, option, name);
      assert.equal(result.code, EXIT_CODES.usage, `${option} ${name}`);
      assert.match(result.stderr, /goes through a link that leaves/);
    }
    const { code, log } = await action(root, { FORMAT: 'sarif', SARIF_FILE: name });
    assert.equal(code, EXIT_CODES.usage, `sarif-file ${name}`);
    assert.match(log, /sarif-file must stay inside the GitHub workspace/);
  }
  assert.equal(await readFile(path.join(base, 'victim.txt'), 'utf8'), 'keep\n');
  await assert.rejects(stat(path.join(base, 'new.txt')));
});

test('links that stay in the repository still work for reports', async (t) => {
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', 'sub/a.txt': 'a\n' });
  if (!(await link(t, 'sub', path.join(root, 'folder')))) return;
  await link(t, 'folder/../new.json', path.join(root, 'report.json'));
  assert.equal((await cli(root, '--output', 'report.json')).code, EXIT_CODES.ok);
  await stat(path.join(root, 'new.json'));
  const { code } = await action(root, { FORMAT: 'sarif', SARIF_FILE: 'folder/deeper/a.sarif' });
  assert.equal(code, EXIT_CODES.ok);
  await stat(path.join(root, 'sub/deeper/a.sarif'));
  // A baseline must not overwrite the report, also when a link names one of them.
  assert.equal((await cli(root, '--output', 'new.json', '--write-baseline', 'report.json')).code, EXIT_CODES.usage);
});

test('two spellings of one file are the same file for a report and a baseline', async (t) => {
  const root = await known(t, { ...TREE, 'summary.md': '' });
  const before = await readFile(path.join(root, 'baseline.json'), 'utf8');
  const ignoresCase = await stat(path.join(root, 'BASELINE.json')).then(() => true, () => false);
  if (ignoresCase) {
    assert.equal((await cli(root, '--baseline', 'baseline.json', '--output', 'BASELINE.json')).code, EXIT_CODES.usage);
    assert.equal((await action(root, { FORMAT: 'sarif', BASELINE: 'baseline.json', SARIF_FILE: 'BASELINE.json' })).code, EXIT_CODES.usage);
  }
  await fsLink(path.join(root, 'baseline.json'), path.join(root, 'second.json'));
  assert.equal((await cli(root, '--baseline', 'baseline.json', '--output', 'second.json')).code, EXIT_CODES.usage);
  assert.equal((await cli(root, '--write-baseline', 'new.json', '--output', 'NEW.json')).code, EXIT_CODES.usage);
  assert.equal(await readFile(path.join(root, 'baseline.json'), 'utf8'), before);
});

test('init does not write through a link that leaves the folder', async (t) => {
  const base = await makeTree(t, { 'repo/a.txt': 'a\n', 'victim.txt': 'keep\n' });
  const root = path.join(base, 'repo');
  const init = (...args) => run(['init', '.', ...args], { stdout: captureStream(), stderr: captureStream(), cwd: root });
  if (!(await link(t, '../new.json', path.join(root, '.sentinelrc.json')))) return;
  assert.equal(await init(), EXIT_CODES.usage);
  await assert.rejects(stat(path.join(base, 'new.json')));
  await rm(path.join(root, '.sentinelrc.json'));
  await link(t, '../victim.txt', path.join(root, '.sentinelrc.json'));
  assert.equal(await init('--force'), EXIT_CODES.usage);
  assert.equal(await readFile(path.join(base, 'victim.txt'), 'utf8'), 'keep\n');
});

test('a link that appears during the scan is not followed', async (t) => {
  const base = await makeTree(t, { 'repo/SECURITY.md': '# Security\n', 'repo/summary.md': '', 'victim.txt': 'keep\n' });
  const root = path.join(base, 'repo');
  if (!(await link(t, 'a', path.join(root, 'probe')))) return;
  // The rule stands for another process that writes into the folder.
  await writeFile(path.join(base, 'plugin.mjs'), `
import { symlinkSync } from 'node:fs';
import { defineRule } from ${JSON.stringify(new URL('../src/index.mjs', import.meta.url).href)};
export default defineRule({
  id: 'plugin/link', title: 'a', category: 'plugin', severity: 'info', cwe: 'CWE-1', docsUrl: 'https://example.com', rationale: 'a', fix: 'a', scope: 'repo',
  check() { symlinkSync('../victim.txt', process.env.SENTINEL_TEST_LINK); return []; },
});
`);
  t.after(() => delete process.env.SENTINEL_TEST_LINK);
  for (const option of ['--output', '--write-baseline']) {
    process.env.SENTINEL_TEST_LINK = path.join(root, `${option}.json`);
    const result = await cli(root, `${option}=${option}.json`, '--plugin', '../plugin.mjs');
    assert.equal(result.code, EXIT_CODES.usage, result.stderr);
    assert.match(result.stderr, /goes through a link/);
  }
  assert.equal(await readFile(path.join(base, 'victim.txt'), 'utf8'), 'keep\n');
  // The same one step later, between the last check and the write.
  assert.equal(await writeWithoutLinks(path.join(root, '--output.json'), 'text'), false);
  assert.equal(await readFile(path.join(base, 'victim.txt'), 'utf8'), 'keep\n');
  await write(root, 'long.txt', 'a much longer text');
  assert.equal(await writeWithoutLinks(await writeTarget(path.join(root, 'long.txt')), 'text'), true);
  assert.equal(await readFile(path.join(root, 'long.txt'), 'utf8'), 'text');
});

test('the agent cannot call a baseline entry stale when its file was skipped', async (t) => {
  const file = 'compose.yml';
  const service = 'services:\n  app:\n    image: alpine:3.20\n    privileged: true\n';
  const root = await known(t, { 'SECURITY.md': '# Security\n', [file]: service });
  await write(root, file, service + '#'.repeat(5000));
  const report = await cli(root, '--format', 'agent', '--baseline', 'baseline.json');
  assert.equal(report.code, EXIT_CODES.incomplete);
  assert.match(report.stdout, /INCOMPLETE/);
  assert.doesNotMatch(report.stderr, /stale baseline/);
  const quiet = await cli(root, '--quiet', '--baseline', 'baseline.json');
  assert.doesNotMatch(quiet.stdout, /stale baseline/);
  assert.doesNotMatch(report.stdout, /stale baseline|no longer match/);
  assert.match(report.stdout, /1 baseline entry .*not checked/);
  await write(root, file, service.replace('true', 'false'));
  const complete = await cli(root, '--format', 'agent', '--baseline', 'baseline.json');
  assert.match(complete.stdout, /1 stale baseline entry/);
});
