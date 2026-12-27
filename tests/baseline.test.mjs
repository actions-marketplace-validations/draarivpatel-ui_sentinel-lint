import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, symlink, truncate, writeFile } from 'node:fs/promises';
import path from 'node:path';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import { applyBaseline, formatBaseline, MAX_BASELINE_BYTES } from '../src/baseline.mjs';
import { EXIT_CODES, parseArgv, run, UsageError } from '../src/cli.mjs';
import { fingerprintFor } from '../src/reporters/sarif.mjs';
import { captureStream, makeFinding, makeResult, makeTree } from './helpers.mjs';

const EVAL_ONCE = { 'SECURITY.md': '# Security\n', 'src/app.js': 'eval(input);\n' };

async function runCli(argv, cwd) {
  const stdout = captureStream();
  const stderr = captureStream();
  const code = await run(argv, { stdout, stderr, cwd });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

async function baselined(t, tree = EVAL_ONCE) {
  const root = await makeTree(t, tree);
  const written = await runCli(['scan', '.', '--write-baseline', 'baseline.json'], root);
  assert.equal(written.code, EXIT_CODES.ok);
  return root;
}

function put(root, relative, text) {
  return writeFile(path.join(root, relative), text, 'utf8');
}

function read(root, relative) {
  return readFile(path.join(root, relative), 'utf8');
}

const check = (root, ...extra) => runCli(['scan', '.', '--baseline', 'baseline.json', ...extra], root);
const checkJson = async (root) => {
  const result = await check(root, '--json');
  return { ...result, report: JSON.parse(result.stdout) };
};

test('--write-baseline records every finding whatever its severity and exits zero', async (t) => {
  const root = await makeTree(t, EVAL_ONCE);
  const result = await runCli(
    ['scan', '.', '--write-baseline', 'baseline.json', '--fail-on', 'critical', '--max-findings', '1'],
    root,
  );
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stderr, /wrote baseline with 1 finding to baseline\.json/);
  const document = JSON.parse(await read(root, 'baseline.json'));
  assert.equal(document.version, 1);
  assert.deepEqual(Object.keys(document.entries[0]), ['fingerprint', 'ruleId', 'file', 'count']);
  assert.equal(document.entries[0].file, 'src/app.js');
  assert.equal(document.entries[0].count, 1);
});

test('--max-findings and --quiet do not shorten a written baseline', async (t) => {
  const root = await makeTree(t, { ...EVAL_ONCE, 'src/b.js': 'document.write(x);\neval(y);\n' });
  await runCli(['scan', '.', '--write-baseline', 'baseline.json', '--max-findings', '1', '--quiet'], root);
  const document = JSON.parse(await read(root, 'baseline.json'));
  assert.equal(document.entries.reduce((sum, entry) => sum + entry.count, 0), 3);
  assert.equal((await check(root)).code, EXIT_CODES.ok);
});

test('known findings are shown as known and do not fail the run', async (t) => {
  const root = await baselined(t);
  const result = await check(root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /repo\/dangerous-eval {2}\[known\] eval\(\)/);
  assert.match(result.stdout, /1 finding \(1 error\), 1 known, 0 new/);
  assert.doesNotMatch(result.stdout, /Stale/);
});

test('a known finding still matches after lines move', async (t) => {
  const root = await baselined(t);
  await put(root, 'src/app.js', '// one\n// two\n\n  eval(input);\n');
  const { code, report } = await checkJson(root);
  assert.equal(code, EXIT_CODES.ok);
  assert.equal(report.findings[0].line, 4);
  assert.equal(report.findings[0].baselineState, 'unchanged');
});

test('a second copy of a known mistake is new and fails the run', async (t) => {
  const root = await baselined(t);
  await put(root, 'src/app.js', 'eval(input);\neval(input);\n');
  const { code, report } = await checkJson(root);
  assert.equal(code, EXIT_CODES.findings);
  assert.deepEqual(report.findings.map((finding) => finding.baselineState), ['unchanged', 'new']);
  assert.deepEqual(report.baseline, { known: 1, new: 1, stale: [] });
});

test('a different new finding fails the run', async (t) => {
  const root = await baselined(t);
  await put(root, 'src/other.js', 'eval(input);\n');
  assert.equal((await check(root)).code, EXIT_CODES.findings);
});

test('a new finding below the threshold does not fail the run', async (t) => {
  const root = await baselined(t);
  await put(root, 'src/other.js', 'eval(input);\n');
  assert.equal((await check(root, '--fail-on', 'critical')).code, EXIT_CODES.ok);
});

test('--max-findings shows new findings first and cannot hide them', async (t) => {
  const root = await baselined(t);
  await put(root, 'src/z.js', 'eval(input);\n');
  const result = await check(root, '--max-findings', '1');
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /src\/z\.js/);
  assert.doesNotMatch(result.stdout, /\[known\]/);
  assert.match(result.stdout, /1 more finding not shown/);
  assert.match(result.stdout, /1 known, 1 new/);
});

test('known groups cannot crowd the only new finding out of a capped agent report', async (t) => {
  const root = await makeTree(t, { ...EVAL_ONCE, 'src/app.js': 'eval(input);\r\n'.repeat(50) });
  const base = ['scan', root, '--baseline', 'baseline.json'];
  const write = await runCli(['scan', root, '--write-baseline', 'baseline.json'], root);
  assert.equal(write.code, EXIT_CODES.ok);
  await put(root, 'src/app.js', '\ufeff\n' + 'eval(input);\n'.repeat(50));
  await put(root, 'src/z.js', 'eval(other);');
  const agent = await runCli([...base, '--format', 'agent'], root);
  assert.equal(agent.code, EXIT_CODES.findings);
  assert.match(agent.stdout, /^# sentinel-lint FAIL: 51 findings/);
  assert.match(agent.stdout, /src\/z\.js:1/);
  assert.equal(agent.stdout.match(/\[known\]/g).length, 49);
  assert.match(agent.stdout, /1 more finding not shown/);
  const terminal = await runCli([...base, '--max-findings', '50'], root);
  assert.equal(terminal.code, agent.code);
  assert.match(terminal.stdout, /src\/z\.js/);
  assert.match(terminal.stdout, /50 known, 1 new/);
  const json = await runCli([...base, '--json'], root);
  const sarif = await runCli([...base, '--sarif'], root);
  assert.deepEqual([json.code, sarif.code], [agent.code, agent.code]);
  const report = JSON.parse(json.stdout);
  const [run] = JSON.parse(sarif.stdout).runs;
  assert.deepEqual(report.baseline, { known: 50, new: 1, stale: [] });
  assert.deepEqual(run.properties.baseline, report.baseline);
  assert.deepEqual(run.results.map((r) => r.baselineState), report.findings.map((f) => f.baselineState));
  assert.equal(run.results.at(-1).baselineState, 'new');
});

test('--quiet shows the counts and still fails on a new finding', async (t) => {
  const root = await baselined(t);
  await put(root, 'src/app.js', 'eval(input);\neval(input);\n');
  const result = await check(root, '--quiet');
  assert.equal(result.code, EXIT_CODES.findings);
  assert.equal(result.stdout.trim(), '3 files scanned, 2 findings (2 error), 1 known, 1 new');
});

test('stale entries, including reduced counts, are listed in every format', async (t) => {
  const root = await baselined(t, { ...EVAL_ONCE, 'src/app.js': 'eval(a);\neval(b);\n', 'src/b.js': 'eval(c);\n' });
  await put(root, 'src/app.js', 'eval(a);\n');
  await put(root, 'src/b.js', 'export {};\n');

  const text = await check(root);
  assert.equal(text.code, EXIT_CODES.ok);
  assert.match(text.stdout, /Stale baseline entries/);
  assert.match(text.stdout, /src\/app\.js {2}repo\/dangerous-eval {2}[0-9a-f]{32} {2}2 recorded, 1 found/);
  assert.match(text.stdout, /src\/b\.js {2}repo\/dangerous-eval {2}[0-9a-f]{32} {2}1 recorded, 0 found/);
  assert.match(text.stdout, /2 stale baseline entries/);

  const json = await checkJson(root);
  assert.deepEqual(
    json.report.baseline.stale.map((entry) => [entry.file, entry.count, entry.matched]),
    [['src/app.js', 2, 1], ['src/b.js', 1, 0]],
  );
  assert.match(json.stderr, /1 known, 0 new, 2 stale baseline entries/);

  const sarif = JSON.parse((await check(root, '--sarif')).stdout);
  assert.equal(sarif.runs[0].properties.baseline.stale.length, 2);
});

test('SARIF marks known and new results and matches the schema', async (t) => {
  const root = await baselined(t);
  await put(root, 'src/app.js', 'eval(input);\neval(input);\n');
  const log = JSON.parse((await check(root, '--sarif')).stdout);
  assert.deepEqual(log.runs[0].results.map((entry) => entry.baselineState), ['unchanged', 'new']);
  const schema = JSON.parse(await readFile(new URL('../schemas/sarif-2.1.0.json', import.meta.url), 'utf8'));
  const ajv = new Ajv({ strict: false, allErrors: true });
  addFormats(ajv);
  const validate = ajv.compile(schema);
  assert.equal(validate(log), true, JSON.stringify(validate.errors));
});

test('without --baseline no output mentions a baseline', async (t) => {
  const root = await baselined(t);
  for (const format of ['--terminal', '--json', '--sarif']) {
    const result = await runCli(['scan', '.', format], root);
    assert.doesNotMatch(result.stdout, /baselineState|"baseline"|known/, format);
    assert.doesNotMatch(result.stderr, /known|stale/, format);
  }
});

test('writing, scanning and writing again gives identical bytes', async (t) => {
  const root = await baselined(t, { ...EVAL_ONCE, 'src/b.js': 'document.write(x);\neval(y);\n' });
  const first = await read(root, 'baseline.json');
  const scanned = await checkJson(root);
  assert.equal(scanned.code, EXIT_CODES.ok);
  assert.deepEqual(scanned.report.baseline, { known: 3, new: 0, stale: [] });
  await runCli(['scan', '.', '--write-baseline', 'baseline.json'], root);
  assert.equal(await read(root, 'baseline.json'), first);
});

test('the baseline holds no secret value, message or absolute path', async (t) => {
  // Synthetic token shape, assembled so that this file does not contain it.
  const token = `ghp_${'a1B2'.repeat(9)}`;
  const root = await baselined(t, { 'SECURITY.md': '# Security\n', 'config.js': `const t = '${token}';\n` });
  const text = await read(root, 'baseline.json');
  assert.match(text, /repo\/hardcoded-token/);
  assert.equal(text.includes(token), false);
  assert.equal(text.includes('Hardcoded'), false);
  assert.equal(text.includes(root), false);
});

test('a broken MCP manifest still matches after lines move', async (t) => {
  const root = await baselined(t, { 'SECURITY.md': '# Security\n', '.mcp.json': '{ "mcpServers": nope }\n' });
  await put(root, '.mcp.json', '\n\n{ "mcpServers": nope }\n');
  const { report } = await checkJson(root);
  assert.equal(report.findings[0].ruleId, 'mcp/invalid-config');
  assert.match(report.findings[0].message, /at line 3/);
  assert.equal(report.findings[0].baselineState, 'unchanged');
});

test('applyBaseline leaves the scan result unchanged', () => {
  const scan = makeResult();
  const snapshot = structuredClone(scan.findings);
  const applied = applyBaseline(scan, new Map());
  assert.deepEqual(scan.findings, snapshot);
  assert.equal(scan.baseline, undefined);
  assert.equal(applied.findings[0].baselineState, 'new');
});

test('an entry that names another file or rule than the finding does not match', () => {
  const finding = makeFinding();
  const entry = { fingerprint: fingerprintFor(finding), ruleId: finding.ruleId, file: 'docs/x.md', count: 1 };
  const applied = applyBaseline(makeResult(), new Map([[entry.fingerprint, entry]]));
  assert.equal(applied.baseline.new, 1);
  assert.equal(applied.baseline.stale.length, 1);
});

test('formatBaseline does not depend on finding order', () => {
  const findings = [makeFinding(), makeFinding({ file: 'b.js' }), makeFinding({ file: null }), makeFinding()];
  assert.equal(formatBaseline(findings), formatBaseline([...findings].reverse()));
});

const ENTRY = { fingerprint: '0'.repeat(32), ruleId: 'repo/dangerous-eval', file: 'src/app.js', count: 1 };
const document = (entries) => JSON.stringify({ version: 1, entries });
const BROKEN = {
  'text that is not JSON': ['{ nope', /not valid JSON/],
  'an empty file': ['', /not valid JSON/],
  'a top level array': ['[]', /expected an object/],
  'an extra top level key': ['{"version":1,"entries":[],"x":1}', /expected an object/],
  'another version': ['{"version":2,"entries":[]}', /"version" must be 1/],
  'a version string': ['{"version":"1","entries":[]}', /"version" must be 1/],
  'entries that are not a list': ['{"version":1,"entries":{}}', /"entries" must be an array/],
  'an entry that is not an object': [document([null]), /entry 1 must be an object/],
  'an entry with a missing key': [document([{ fingerprint: ENTRY.fingerprint }]), /entry 1 must be an object/],
  'an entry with an extra key': [document([{ ...ENTRY, x: 1 }]), /entry 1 must be an object/],
  'a short fingerprint': [document([{ ...ENTRY, fingerprint: 'abc' }]), /"fingerprint"/],
  'a numeric rule id': [document([{ ...ENTRY, ruleId: 1 }]), /"ruleId"/],
  'a numeric file': [document([{ ...ENTRY, file: 1 }]), /"file"/],
  'an absolute file': [document([{ ...ENTRY, file: '/etc/x' }]), /"file"/],
  'a zero count': [document([{ ...ENTRY, count: 0 }]), /"count"/],
  'a fractional count': [document([{ ...ENTRY, count: 1.5 }]), /"count"/],
  'a text count': [document([{ ...ENTRY, count: '1' }]), /"count"/],
  'a duplicate entry': [document([ENTRY, ENTRY]), /entry 2 repeats/],
};

for (const [name, [text, message]] of Object.entries(BROKEN)) {
  test(`a baseline with ${name} exits two`, async (t) => {
    const root = await makeTree(t, { ...EVAL_ONCE, 'baseline.json': text });
    const result = await check(root, '--fail-on', 'off');
    assert.equal(result.code, EXIT_CODES.usage);
    assert.match(result.stderr, message);
    assert.equal(result.stdout, '');
  });
}

test('the error for a broken baseline does not repeat its content', async (t) => {
  const root = await makeTree(t, { ...EVAL_ONCE, 'baseline.json': 'synthetic-private-value' });
  const result = await check(root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.equal(result.stderr.includes('synthetic'), false);
});

test('a missing or unreadable baseline exits two', async (t) => {
  const root = await makeTree(t, EVAL_ONCE);
  const absent = await check(root);
  assert.equal(absent.code, EXIT_CODES.usage);
  assert.match(absent.stderr, /baseline file not found: baseline\.json/);
  const directory = await runCli(['scan', '.', '--baseline', 'src'], root);
  assert.equal(directory.code, EXIT_CODES.usage);
  assert.match(directory.stderr, /baseline is not a file: src/);
});

test('a baseline that cannot be written exits two', async (t) => {
  const root = await makeTree(t, EVAL_ONCE);
  const result = await runCli(['scan', '.', '--write-baseline', 'missing/baseline.json'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /could not write baseline file missing\/baseline\.json/);
});

test('--output may not overwrite the baseline through a link', async (t) => {
  const root = await baselined(t);
  const before = await read(root, 'baseline.json');
  try {
    await symlink('baseline.json', path.join(root, 'link.json'));
  } catch (error) {
    if (error.code !== 'EPERM') throw error;
    t.skip('symbolic links are not permitted here');
    return;
  }
  for (const flag of ['--baseline', '--write-baseline']) {
    const result = await runCli(['scan', '.', flag, 'baseline.json', '--output', 'link.json'], root);
    assert.equal(result.code, EXIT_CODES.usage);
    assert.match(result.stderr, /must be different files/);
  }
  assert.equal(await read(root, 'baseline.json'), before);
  assert.equal((await check(root, '--output', 'report.txt')).code, EXIT_CODES.ok);
});

test('a baseline file over the size limit stops the scan', async (t) => {
  const root = await baselined(t);
  await truncate(path.join(root, 'baseline.json'), MAX_BASELINE_BYTES + 1);
  const result = await check(root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /larger than 50 MB: baseline\.json/);
});

test('--output may not overwrite the baseline', async (t) => {
  const root = await baselined(t);
  const result = await check(root, '--output', 'baseline.json');
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /must be different files/);
  assert.equal(JSON.parse(await read(root, 'baseline.json')).version, 1);
});

test('parseArgv reads the baseline flags and rejects misuse', () => {
  assert.equal(parseArgv(['scan', '--baseline', 'a.json']).baseline, 'a.json');
  assert.equal(parseArgv(['scan', '--write-baseline=a.json']).writeBaseline, 'a.json');
  assert.throws(() => parseArgv(['scan', '--baseline', 'a', '--write-baseline', 'b']), UsageError);
  assert.throws(() => parseArgv(['scan', '--baseline=']), UsageError);
  assert.throws(() => parseArgv(['scan', '--write-baseline', '-']), UsageError);
  assert.throws(() => parseArgv(['scan', '--baseline']), UsageError);
  assert.throws(() => parseArgv(['rules', '--baseline', 'a.json']), UsageError);
  assert.throws(() => parseArgv(['init', '--write-baseline', 'a.json']), UsageError);
});
