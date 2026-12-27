import { execFileSync } from 'node:child_process';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { buildStepSummary } from '../bin/github-action.mjs';
import { run } from '../src/cli.mjs';
import { formatTerminal, needsOverview } from '../src/reporters/terminal.mjs';
import { nextStep } from '../src/reporters/overview.mjs';
import { originFromConfig, readRepositoryName } from '../src/repository-name.mjs';
import { captureStream, makeResult, makeTempDir, makeTree } from './helpers.mjs';

const UNPINNED = 'actions/unpinned-action';
const INJECTION = 'actions/script-injection';
const START = /^(?:Fix these first|Findings by rule):$/;

const at = (severity, ruleId, file, line, more = {}) => ({ severity, ruleId, file, line, column: 3, message: `${ruleId} here`, fix: 'Do it.', ...more });
const uses = (spec, line, file = '.github/workflows/a.yml') =>
  at('warning', UNPINNED, file, line, { message: `Third-party action "${spec}" uses ref "v1" but is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.` });
const many = (count, make) => Array.from({ length: count }, (_, index) => make(index));

/** The overview without color, and the lines around it. */
function split(text) {
  const lines = text.replace(/\u001b\[\d+m/g, '').trimEnd().split('\n');
  const start = lines.findIndex((line) => START.test(line));
  if (start === -1) return { overview: null, rest: lines };
  const end = lines.findIndex((line, index) => index > start && / files? scanned, /.test(line));
  return { overview: lines.slice(start, end), rest: [...lines.slice(0, start), ...lines.slice(end)], last: lines.slice(start) };
}

const LONG = [
  ...many(30, (index) => uses('some/tool@v1', index + 1)),
  ...many(3, (index) => uses('Our/App/.github/actions/x@main', index + 40)),
  uses('other/tool@v1', 50),
  at('critical', INJECTION, '.github/workflows/b.yml', 7),
  at('critical', INJECTION, '.github/workflows/b.yml', 9),
  at('warning', INJECTION, '.github/workflows/b.yml', 11),
  at('error', 'container/host-network', 'compose.yml', 4),
];

test('a long report ends with the worst places, the rules and one command', () => {
  const { overview, last } = split(formatTerminal(makeResult({ findings: LONG }), { repository: 'our/app' }));
  assert.deepEqual(overview, [
    'Fix these first:',
    '  CRITICAL  .github/workflows/b.yml:7:3  actions/script-injection, 1 more in this file',
    '  ERROR     compose.yml:4:3  container/host-network',
    '',
    'Findings by rule:',
    '  CRITICAL   2  actions/script-injection, 1 more as warning',
    '  ERROR      1  container/host-network',
    '  WARNING   34  actions/unpinned-action, by action:',
    '                30 places  some/tool@v1',
    '                 1 place   other/tool@v1',
    '                 3 places with actions of this repository itself',
    '',
    'Next, read what the first rule means and how to fix it:',
    '  sentinel-lint explain actions/script-injection',
    '',
  ]);
  assert.match(last.at(-1), /^3 files scanned, 38 findings/);
});

test('an own action is only counted apart when the repository is known', () => {
  const { overview } = split(formatTerminal(makeResult({ findings: LONG })));
  assert.ok(overview.includes('                 3 places  Our/App/.github/actions/x@main'));
  assert.equal(overview.some((line) => line.includes('this repository')), false);
  const similar = split(formatTerminal(makeResult({ findings: LONG }), { repository: 'our/ap' })).overview;
  assert.deepEqual(similar, overview);
});

test('the findings above the overview stay the same, and short reports have none', () => {
  const findings = LONG.slice(0, 12);
  const short = formatTerminal(makeResult({ findings }));
  assert.equal(split(short).overview, null);
  assert.equal(split(formatTerminal(makeResult({ findings: LONG }), { quiet: true })).overview, null);
  const body = split(formatTerminal(makeResult({ findings: LONG }))).rest;
  assert.equal(body.filter((line) => line.includes('Third-party action')).length, 34);
  assert.equal(body.filter((line) => line === '').length, 4);
});

test('the height and the width of the terminal decide what a long report is', () => {
  const result = makeResult({ findings: LONG.slice(0, 12) });
  assert.equal(needsOverview(result), false);
  assert.equal(needsOverview(result, { rows: 24, columns: 200 }), true);
  assert.equal(needsOverview(result, { rows: 40, columns: 200 }), false);
  assert.equal(needsOverview(result, { rows: 40, columns: 80 }), true);
  // Nobody has a screen of one row. Zero means that the size is not known.
  assert.equal(needsOverview(makeResult({ findings: LONG.slice(0, 5) }), { rows: 1, columns: 200 }), false);
  assert.equal(needsOverview(result, { rows: 0, columns: 0 }), false);
});

test('the overview fits on the screen, and no path is cut', () => {
  const folder = '.github/workflows/a-folder-with-a-rather-long-name';
  const findings = [
    ...LONG,
    ...many(9, (index) => at('critical', INJECTION, `${folder}/${index}.yml`, 100)),
    ...many(20, (index) => at('warning', `plugin/rule-${index}`, 'z.yml', index + 1)),
  ];
  for (const [rows, columns] of [[24, 80], [24, 60], [30, 100], [60, 200]]) {
    const { last } = split(formatTerminal(makeResult({ findings }), { color: true, screen: { rows, columns } }));
    const used = last.reduce((sum, line) => sum + Math.max(1, Math.ceil(line.length / columns)), 0);
    assert.ok(used < rows, `${used} rows on ${rows}x${columns}`);
    assert.ok(last.some((line) => line.includes(`${folder}/0.yml:100:3`)));
    assert.match(last.join('\n'), /more critical or error findings?\n[\s\S]*more rules/);
  }
});

test('findings that the baseline knows are not in the overview', () => {
  const known = LONG.map((finding) => ({ ...finding, baselineState: 'unchanged' }));
  const baseline = { known: known.length, new: 0, stale: [] };
  const finish = (findings) => ({ ...makeResult(), findings: findings.map((finding) => ({ fix: null, ...finding })), baseline });
  assert.equal(split(formatTerminal(finish(known))).overview, null);
  const fresh = many(30, (index) => ({ ...at('error', 'container/host-network', 'z.yml', index + 1), baselineState: 'new' }));
  const { overview } = split(formatTerminal(finish([...known, ...fresh])));
  assert.deepEqual(overview.slice(0, 5), ['Fix these first:', '  ERROR     z.yml:1:3  container/host-network, 29 more in this file', '', 'Findings by rule:', '  ERROR     30  container/host-network']);
});

test('text of the repository cannot control the terminal or a CI log', () => {
  const findings = [
    ...many(30, (index) => uses('a/b\u001b[31m@v\u202e1', index + 1)),
    ...many(2, (index) => uses('c/d@v1', index + 40)),
    at('critical', INJECTION, '::error::x\r\n##[error]y.yml', 7),
  ];
  const next = { text: 'try', command: 'sentinel-lint scan \u001b[2J' };
  const text = formatTerminal(makeResult({ findings }), { next });
  assert.doesNotMatch(text, /[\u001b\r\u202e]|##\[/);
  assert.doesNotMatch(text, /^\s*::/m);
});

test('the next command fits the findings', () => {
  const scan = { target: 'my app', include: [], exclude: ['a/**'], plugins: [] };
  const urgent = makeResult({ findings: LONG });
  const warnings = makeResult({ findings: LONG.slice(0, 34) });
  assert.deepEqual(nextStep(urgent, { scan, fixable: 1 }), {
    text: 'see how --fix would repair 1 critical or error finding',
    command: "sentinel-lint scan 'my app' --fix-dry-run --exclude 'a/**'",
  });
  assert.equal(nextStep(urgent, { scan }).command, 'sentinel-lint explain actions/script-injection');
  assert.equal(nextStep(warnings, { scan, fixable: 2 }).text, 'see how --fix would repair 2 findings');
  assert.equal(nextStep(warnings, { scan }).command, "sentinel-lint scan 'my app' --write-baseline sentinel-baseline.json --exclude 'a/**'");
  assert.equal(nextStep(warnings, { scan, recorded: 'b.json' }).command, "sentinel-lint scan 'my app' --exclude 'a/**' --baseline b.json");
  assert.equal(nextStep({ ...warnings, baseline: { known: 0, new: 34, stale: [] } }, { scan }).command, `sentinel-lint explain ${UNPINNED}`);
  // A baseline would record what the report does not show, or what the settings play down.
  const explain = `sentinel-lint explain ${UNPINNED}`;
  assert.equal(nextStep(warnings, { scan, isPartial: true }).command, explain);
  assert.equal(nextStep(warnings, { scan, isPartial: true, recorded: 'b.json' }).command, explain);
  const lowered = makeResult({ findings: [...LONG.slice(0, 34), at('warning', INJECTION, 'a.yml', 9)] });
  assert.equal(nextStep(lowered, { scan }).command, explain);
  lowered.findings.forEach((finding) => finding.ruleId === INJECTION && (finding.lesser = true));
  assert.match(nextStep(lowered, { scan }).command, /--write-baseline/);
  const own = { findings: many(34, (index) => at('warning', 'plugin/x', 'a', index + 1)) };
  assert.match(nextStep(makeResult(own), { scan, rules: [{ id: 'plugin/x', severity: 'warning' }] }).command, /--write-baseline/);
  assert.equal(nextStep(makeResult(own), { scan, rules: [{ id: 'plugin/x', severity: 'critical' }] }), null);
  // "explain" does not know the rules of a plugin.
  assert.equal(nextStep(makeResult({ findings: [at('critical', 'plugin/x', 'a', 1)] }), { scan }), null);
});

const TREE = {
  'SECURITY.md': '# Security\n',
  '.git/config': '[core]\n\tbare = false\n[remote "origin"]\n\turl = https://name:secret@github.com/Our/App.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n',
  '.github/workflows/a.yml': `on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n${'      - uses: some/tool@v1\n'.repeat(30)}      - uses: our/app/x@main\n      - run: echo "\${{ github.event.issue.title }}"\n`,
};

async function cli(argv, cwd, terminal = {}) {
  const stdout = Object.assign(captureStream(), terminal);
  const code = await run(argv, { stdout, stderr: captureStream(), cwd });
  return { code, text: stdout.text() };
}

test('the command line names its own flags, finds a repair and reads the git remote', async (t) => {
  const root = await makeTree(t, TREE);
  const { code, text } = await cli(['scan', '.', '--exclude', 'x/**'], root);
  assert.equal(code, 1);
  const { overview } = split(text);
  assert.ok(overview.includes('                 1 place with actions of this repository itself'));
  assert.deepEqual(overview.slice(-3, -1), ['Next, see how --fix would repair 1 critical or error finding:', "  sentinel-lint scan . --fix-dry-run --exclude 'x/**'"]);
  assert.equal(text.includes('secret'), false);
  const command = overview.at(-2).trim().split(' ').slice(1).map((part) => part.replaceAll("'", ''));
  assert.match((await cli(command, root)).text, /^\+.*ISSUE_TITLE/m);

  // The other formats do not have it, and the size only counts for a terminal.
  for (const format of ['json', 'sarif', 'agent']) assert.doesNotMatch((await cli(['scan', '.', '--format', format], root)).text, /Fix these first|Findings by rule/);
  assert.equal(split((await cli(['scan', '.'], root, { isTTY: true, rows: 90, columns: 400 })).text).overview, null);
  assert.notEqual(split((await cli(['scan', '.'], root, { isTTY: false, rows: 90, columns: 400 })).text).overview, null);
});

test('a baseline is only suggested for a report that shows all that it would record', async (t) => {
  const WARNINGS = `on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n${'      - uses: some/tool@v1\n'.repeat(40)}`;
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', '.github/workflows/old.yml': TREE['.github/workflows/a.yml'], '.gitignore': 'x\n' });
  const git = (...args) => execFileSync('git', ['-c', 'user.name=a', '-c', 'user.email=a@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd: root, stdio: 'ignore' });
  git('init', '-q');
  git('add', '-A');
  git('commit', '-qm', 'a');
  await writeFile(path.join(root, '.github/workflows/new.yml'), WARNINGS);
  git('add', '-A');
  const next = async (...argv) => split((await cli(['scan', '.', ...argv], root)).text).overview.at(-2).trim();
  // The critical finding of old.yml is not in this report, but it would be in the baseline.
  assert.equal(await next('--changed=HEAD'), 'sentinel-lint explain actions/unpinned-action');
  assert.equal(await next('--changed=HEAD', '--write-baseline', 'b.json'), 'sentinel-lint explain actions/unpinned-action');
  await rm(path.join(root, '.github/workflows/old.yml'));
  assert.equal(await next(), 'sentinel-lint scan . --write-baseline sentinel-baseline.json');
  assert.equal(await next('--fail-on', 'critical', '--include', '.github/**'), "sentinel-lint scan . --write-baseline sentinel-baseline.json --fail-on critical --include '.github/**'");
  assert.equal(await next('--max-findings', '60'), 'sentinel-lint explain actions/unpinned-action');
  // A baseline that somebody made before is not replaced.
  await writeFile(path.join(root, 'sentinel-baseline.json'), '{}');
  assert.equal(await next(), 'sentinel-lint explain actions/unpinned-action');
});

test('only a plain address on github.com names the repository', () => {
  const origin = (url) => originFromConfig(`[remote "up"]\n\turl = https://github.com/x/y\n[remote "origin"]\n\t${url}\n[branch "main"]\n\turl = z\n`);
  for (const url of ['https://github.com/a/b.c.git', 'https://github.com/a/b.c', 'git@github.com:a/b.c.git', 'ssh://git@github.com/a/b.c.git']) assert.equal(origin(`url = ${url}`), 'a/b.c', url);
  for (const url of ['https://example.com/a/b', 'https://github.com.example.com/a/b', 'https://example.com/github.com/a/b', 'https://github.com/a', 'https://github.com/a/b/c', '"https://github.com/a/b"', '../github.com/a/b', '']) {
    assert.equal(origin(`url = ${url}`), null, url);
  }
  assert.equal(origin('url = https://github.com/a/b\n\turl = https://github.com/c/d'), null);
  assert.equal(origin('pushurl = https://github.com/a/b'), null);
  assert.equal(originFromConfig(''), null);
});

test('the git config is not read through a link', async (t) => {
  const outside = await makeTempDir(t);
  await mkdir(path.join(outside, 'git'));
  await writeFile(path.join(outside, 'git', 'config'), TREE['.git/config']);
  const root = await makeTree(t, TREE);
  assert.equal(await readRepositoryName(root), 'Our/App');
  await rm(path.join(root, '.git', 'config'));
  assert.equal(await readRepositoryName(root), null);
  if (process.platform === 'win32') return;
  await symlink(path.join(outside, 'git', 'config'), path.join(root, '.git', 'config'));
  assert.equal(await readRepositoryName(root), null);
  await rm(path.join(root, '.git'), { recursive: true });
  await symlink(path.join(outside, 'git'), path.join(root, '.git'));
  assert.equal(await readRepositoryName(root), null);
  await rm(path.join(root, '.git'));
  await writeFile(path.join(root, '.git'), `gitdir: ${path.join(outside, 'git')}\n`);
  assert.equal(await readRepositoryName(root), null);
});

test('the step summary puts the worst findings into a table that has no room for all', () => {
  const rows = (summary) => summary.split('\n').filter((line) => /^\| (?:critical|error|warning) \|/.test(line));
  const long = buildStepSummary(makeResult({ findings: LONG }), { failOn: 'high' }, 1, 'our/app');
  assert.deepEqual(rows(long).slice(0, 4).map((line) => line.split(' | ')[0]), ['| critical', '| critical', '| error', '| warning']);
  assert.match(long, /18 more findings are in the full report\.\n\n\| Severity \| Rule \| Findings \|\n/);
  assert.match(long, /\| warning \| actions.{0,8}unpinned-action \| 34 \|/);
  assert.match(long, /\| Action that is not pinned \| Places \|\n\| --- \| --- \|\n.*some.{0,8}tool.* \| 30 \|\n.*\n\| Actions of this repository itself \| 3 \|/);

  // With room for all, the table is what it was.
  const short = buildStepSummary(makeResult({ findings: [LONG[0], LONG[34]] }), { failOn: 'high' }, 1);
  assert.deepEqual(rows(short).map((line) => line.split(' | ')[0]), ['| warning', '| critical']);
  assert.doesNotMatch(short, /Findings \||not pinned/);
});
