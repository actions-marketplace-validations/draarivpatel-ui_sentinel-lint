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
const START = /^Findings by rule:$/;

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
    'Findings by rule:',
    '  CRITICAL   2  actions/script-injection, 1 more as warning',
    '  ERROR      1  container/host-network',
    '  WARNING   34  actions/unpinned-action, by action:',
    '                30 places  some/tool@v1',
    '                 1 place   other/tool@v1',
    '                 3 places with actions of the owner of this repository',
    '',
    'Fix these first:',
    '  CRITICAL  .github/workflows/b.yml:7:3  actions/script-injection, 1 more in this file',
    '            Do it.',
    '  ERROR     compose.yml:4:3  container/host-network',
    '            Do it.',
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
  // A name that only starts the same belongs to somebody else.
  for (const repository of ['ou/app', 'our-friends/app', 'app/our']) {
    assert.deepEqual(split(formatTerminal(makeResult({ findings: LONG }), { repository })).overview, overview);
  }
});

test('a short report names every finding alone and has no overview', () => {
  const findings = LONG.slice(0, 12);
  const short = formatTerminal(makeResult({ findings }));
  assert.equal(split(short).overview, null);
  assert.equal(split(formatTerminal(makeResult({ findings: LONG }), { quiet: true })).overview, null);
  assert.equal(short.split('\n').filter((line) => line.includes('Third-party action')).length, 12);
  assert.equal(short.split('\n').filter((line) => line.includes('fix: Do it.')).length, 12);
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
    assert.match(last.join('\n'), /more rules\n[\s\S]*more critical or error findings?\n/);
  }
});

test('findings that the baseline knows are not in the overview', () => {
  const known = LONG.map((finding) => ({ ...finding, baselineState: 'unchanged' }));
  const baseline = { known: known.length, new: 0, stale: [] };
  const finish = (findings) => ({ ...makeResult(), findings: findings.map((finding) => ({ fix: null, ...finding })), baseline });
  assert.equal(split(formatTerminal(finish(known))).overview, null);
  const fresh = many(30, (index) => ({ ...at('error', 'container/host-network', 'z.yml', index + 1), baselineState: 'new' }));
  const { overview } = split(formatTerminal(finish([...known, ...fresh])));
  assert.deepEqual(overview.slice(0, 6), ['Findings by rule:', '  ERROR     30  container/host-network', '', 'Fix these first:', '  ERROR     z.yml:1:3  container/host-network, 29 more in this file', '            Do it.']);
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
  // A command that repairs comes before one that only records.
  assert.deepEqual(nextStep(warnings, { scan: { ...scan, plugins: ['p.mjs'], failOn: 'error' } }), {
    text: 'see the commit behind the tag of an action in 31 places, which asks the GitHub API',
    command: "sentinel-lint pin 'my app' --exclude 'a/**'",
  });
  // "pin" leaves branches alone, and this workflow has to be called with its tag.
  const branches = makeResult({ findings: many(34, (index) => uses(index % 2 ? 'some/tool@main' : 'slsa-framework/slsa-github-generator/.github/workflows/x.yml@v2.1.0', index + 1)) });
  assert.equal(nextStep(branches, { scan }).command, "sentinel-lint scan 'my app' --write-baseline sentinel-baseline.json --exclude 'a/**'");
  assert.equal(nextStep(branches, { scan, recorded: 'b.json' }).command, "sentinel-lint scan 'my app' --exclude 'a/**' --baseline b.json");
  assert.equal(nextStep({ ...branches, baseline: { known: 0, new: 34, stale: [] } }, { scan }).command, `sentinel-lint explain ${UNPINNED}`);
  // A baseline would record what the report does not show, or what the settings play down.
  const explain = `sentinel-lint explain ${UNPINNED}`;
  assert.equal(nextStep(branches, { scan, isPartial: true }).command, explain);
  assert.equal(nextStep(branches, { scan, isPartial: true, recorded: 'b.json' }).command, explain);
  const lowered = makeResult({ findings: [...branches.findings, at('warning', INJECTION, 'a.yml', 9)] });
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
  assert.ok(overview.includes('                 1 place with actions of the owner of this repository'));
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
  const WARNINGS = `on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n${'      - uses: some/tool@main\n'.repeat(40)}`;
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
  assert.match(long, /\| Action that is not pinned \| Places \|\n\| --- \| --- \|\n.*some.{0,8}tool.* \| 30 \|\n.*\n\| Actions of the owner of this repository \| 3 \|/);

  // With room for all, the table is what it was.
  const short = buildStepSummary(makeResult({ findings: [LONG[0], LONG[34]] }), { failOn: 'high' }, 1);
  assert.deepEqual(rows(short).map((line) => line.split(' | ')[0]), ['| warning', '| critical']);
  assert.doesNotMatch(short, /Findings \||not pinned/);
});

/** The part of a long report above the overview, without the first lines. */
const bodyOf = (findings, options) => split(formatTerminal(makeResult({ findings }), options)).rest.slice(3, -2);

test('a long report has one entry for the same finding, with every place', () => {
  const job = (name, line, file) => at('warning', 'actions/missing-permissions', file, line, { message: `Job "${name}" has no permissions.` });
  const body = bodyOf([
    at('critical', INJECTION, 'a.yml', 7, { message: 'Untrusted "x" here.' }),
    uses('some/tool@v1', 8, 'a.yml'),
    at('critical', INJECTION, 'a.yml', 9, { message: 'Untrusted "y" here.' }),
    at('critical', INJECTION, 'a.yml', 11, { message: 'Untrusted "x" here.', note: 'Another reason.' }),
    job('build', 12, 'a.yml'),
    job('test', 14, 'a.yml'),
    at('critical', INJECTION, 'b.yml', 7, { message: 'Untrusted "x" here.' }),
    job('build', 12, 'b.yml'),
    uses('other/tool@v1', 13, 'b.yml'),
    ...many(20, (index) => uses('some/tool@v1', index + 20, 'b.yml')),
    uses('OUR/x@v1', 50, 'b.yml'),
    at('info', 'plugin/x', null, 1),
  ], { repository: 'our/app' });
  assert.deepEqual(body, [
    'a.yml',
    '  7:3       CRITICAL actions/script-injection  Untrusted "x" here.',
    '            1 more in this file: 9:3 "y"',
    '            fix: Do it.',
    '  11:3      CRITICAL actions/script-injection  Untrusted "x" here.',
    '            note: Another reason.',
    '',
    'b.yml',
    '  7:3       CRITICAL actions/script-injection  Untrusted "x" here.',
    '',
    'WARNING  actions/unpinned-action  23 findings',
    '  fix: Do it.',
    '  Third-party action "some/tool@v1" uses ref "v1" but is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.',
    '    "some/tool@v1", 21 places',
    '      a.yml:8:3',
    '      b.yml:20:3, 21:3, 22:3, 23:3, 24:3, 25:3, 26:3, 27:3, 28:3, 29:3, 30:3, 31:3, 32:3, 33:3, 34:3, 35:3, 36:3, 37:3,',
    '        38:3, 39:3',
    '    "other/tool@v1", 1 place',
    '      b.yml:13:3',
    '  These actions belong to the owner of this repository. A tag or branch of them can move too.',
    '    "OUR/x@v1", 1 place',
    '      b.yml:50:3',
    '',
    'WARNING  actions/missing-permissions  3 findings',
    '  fix: Do it.',
    '  Job "build" has no permissions.',
    '    a.yml:12:3 "build", 14:3 "test"',
    '    b.yml:12:3 "build"',
    '',
    'INFO  plugin/x  1 finding',
    '  fix: Do it.',
    '  plugin/x here',
    '    (repository)',
  ]);
});

test('a long report names each fix of a rule once', () => {
  const step = (severity, line, fix) => at(severity, severity === 'critical' ? INJECTION : UNPINNED, 'a.yml', line, { fix });
  const findings = ['critical', 'warning'].flatMap((severity) => many(60, (index) => step(severity, index + 1, `Fix ${severity} ${index % 3}.`)));
  const text = formatTerminal(makeResult({ findings }));
  for (const severity of ['critical', 'warning']) {
    for (const index of [0, 1, 2]) assert.equal(split(text).rest.join('\n').split(`fix: Fix ${severity} ${index}.`).length, 2);
  }
  const { overview } = split(formatTerminal(makeResult({ findings: [...many(60, (index) => step('warning', index + 1, 'x')), at('critical', INJECTION, 'a.yml', 1, { fix: 'A.' }), at('critical', INJECTION, 'b.yml', 1, { fix: 'B.' })] })));
  for (const fix of ['A.', 'B.']) assert.ok(overview.includes(`            ${fix}`), fix);
});

test('names stay apart when one is a part of another', () => {
  const flow = (copy, source, line, severity) => at(severity, 'actions/expression-dataflow', 'a.yml', line, { message: `Shell variable "$${copy}" gets "${source}" from outside.` });
  for (const severity of ['critical', 'warning']) {
    const body = bodyOf([
      ...many(20, (index) => at('error', 'container/host-network', 'b.yml', index + 1)),
      flow('B', 'BODY', 11, severity),
      flow('TITLE_COPY', 'TITLE', 16, severity),
      flow('LABEL_2', 'LABEL', 21, severity),
      flow('NAME', 'NAME', 26, severity),
      ...many(30, (index) => flow('B', 'BODY', index + 30, severity)),
    ]).join('\n');
    for (const place of ['16:3 "$TITLE_COPY" "TITLE"', '21:3 "$LABEL_2" "LABEL"', '26:3 "$NAME"']) assert.ok(body.includes(`${place},`), place);
  }
  const refs = bodyOf([uses('a/b@v1', 1), ...many(60, (index) => at('warning', 'circleci/mutable-orb', 'a.yml', index + 2, { message: `Orb "a/x@v${index}" uses "v${index}", not "v".` }))]).join('\n');
  assert.ok(refs.includes('    "a/x@v7", 1 place\n'));
});

test('a report with 200,000 findings that all have names of their own is printed', () => {
  const each = (severity, ruleId) => many(100_000, (index) => at(severity, ruleId, `f${index % 700}.yml`, index + 1, { message: `Text "n${index}" here.` }));
  const text = formatTerminal(makeResult({ findings: [...each('error', 'container/host-network'), ...each('warning', 'circleci/mutable-orb')] }));
  assert.ok(text.includes('"n99999"'));
  const one = formatTerminal(makeResult({ findings: many(200_000, (index) => at('warning', 'actions/missing-permissions', 'a.yml', index + 1, { message: `Job "n${index}" here.` })) }));
  assert.ok(one.includes('200000:3 "n199999"'));
});

test('files with a critical finding stand before the others in a long report', () => {
  const files = (findings, options) => bodyOf(findings, options).filter((line) => /^\w+\.yml$/.test(line));
  const errors = many(30, (index) => at('error', 'container/host-network', `${String.fromCharCode(97 + index % 3)}.yml`, index + 1)).sort((left, right) => (left.file < right.file ? -1 : 1));
  assert.deepEqual(files([...errors, at('error', 'container/host-network', 'd.yml', 1), at('critical', INJECTION, 'd.yml', 2), at('critical', INJECTION, 'e.yml', 2)]), ['d.yml', 'e.yml', 'a.yml', 'b.yml', 'c.yml']);
});

test('no place and no critical finding is lost in a long report', () => {
  const names = ['a', 'b "c"', 'd', '"', ''];
  const rules = [[INJECTION, 'critical'], ['container/host-network', 'error'], [UNPINNED, 'warning'], ['plugin/x', 'info']];
  const findings = many(400, (index) => {
    const [ruleId, severity] = rules[(index * 7) % 4];
    return at(severity, ruleId, `f${Math.floor(index / 20)}.yml`, index + 1, { message: `Text "${names[index % 5]}" and "${index % 3}"`, ...(index % 11 === 0 ? { note: `n${index % 2}` } : {}) });
  });
  for (const columns of [undefined, 60]) {
    const text = formatTerminal(makeResult({ findings }), { screen: { rows: 40, columns } });
    const body = split(text).rest.join('\n');
    for (const { line } of findings) assert.equal(body.match(new RegExp(`(?<![\\d])${line}:3(?!\\d)`, 'g'))?.length, 1, `${line}`);
    const alone = body.match(/^ {2}\S+ +(?:CRITICAL|ERROR)/gm).length;
    const more = [...body.matchAll(/(\d+) more in this file:/g)].reduce((sum, [, count]) => sum + Number(count), 0);
    assert.equal(alone + more, 200);
  }
});

test('one rule with many findings does not hide the others from the first places', () => {
  const findings = [
    ...many(20, (index) => at('critical', 'repo/hardcoded-token', `a/${index}.txt`, 1)),
    at('critical', INJECTION, 'z.yml', 1),
    at('error', 'container/host-network', 'zz.yml', 1, { fix: 'Use version v1.2 of it. Then more.' }),
  ];
  const { overview } = split(formatTerminal(makeResult({ findings })));
  assert.deepEqual(overview.slice(overview.indexOf('Fix these first:') + 1, -3), [
    '  CRITICAL  a/0.txt:1:3  repo/hardcoded-token',
    '            Do it.',
    '  CRITICAL  a/1.txt:1:3  repo/hardcoded-token',
    '  CRITICAL  a/2.txt:1:3  repo/hardcoded-token',
    '  CRITICAL  z.yml:1:3  actions/script-injection',
    '            Do it.',
    '  ERROR     zz.yml:1:3  container/host-network',
    '            Use version v1.2 of it.',
    '  17 more critical or error findings',
    '',
  ]);
});

test('tests, examples and unsure findings are not the first places when there are others', () => {
  const token = (file, more) => at('critical', 'repo/hardcoded-token', file, 1, more);
  const shown = (findings) => {
    const { overview } = split(formatTerminal(makeResult({ findings: [...findings, ...many(30, (index) => uses('some/tool@v1', index + 1))] })));
    return overview.slice(overview.indexOf('Fix these first:')).flatMap((line) => /^ {2}(?:CRITICAL|ERROR) +(\S+):1:3/.exec(line)?.[1] ?? []);
  };
  const aside = ['a/b_test.go', 'a/x.min.js', 'docs/a.txt', 'examples/a.txt', 'pkg/__tests__/a.js', 'pkg/testdata/a.pem', 'README.md', 'tests/a.py'];
  assert.deepEqual(shown([...aside.map((file) => token(file)), token('src/a.js', { note: 'Not known who writes this input: x.' }), token('src/b.js'), token('src/latest/contest.js')]),
    ['src/b.js', 'src/latest/contest.js', 'src/a.js', 'a/b_test.go', 'a/x.min.js']);
  // A folder of a workflow or an action is never a test, and an error never comes before a critical finding.
  assert.deepEqual(shown([token('.github/actions/test/action.yml'), token('docs/a.txt'), at('error', 'container/host-network', 'compose.yml', 1), at('critical', INJECTION, 'examples/a.yml', 1)]),
    ['.github/actions/test/action.yml', 'docs/a.txt', 'examples/a.yml', 'compose.yml']);
});

test('text of the repository cannot start a command in any line of a long report', () => {
  const evil = '::error::x\u001b[2J\r\n::set-output name=a::b ##[error]"y';
  const findings = [
    ...many(3, (index) => at('critical', INJECTION, evil, index + 1, { message: evil, note: evil, fix: evil })),
    ...many(60, (index) => at('warning', UNPINNED, `${evil}${index}`, 1, { message: evil, fix: evil })),
    ...many(3, (index) => at('warning', 'plugin/x', evil, index + 1, { message: `${evil} "${'n'.repeat(5000)}${index}"`, fix: evil })),
  ];
  for (const columns of [undefined, 60]) {
    const text = formatTerminal(makeResult({ findings }), { screen: { columns, rows: columns && 30 }, repository: 'our/app' });
    assert.doesNotMatch(text, /[\u001b\r]|##\[/);
    assert.doesNotMatch(text, /^\s*::/m);
  }
});
