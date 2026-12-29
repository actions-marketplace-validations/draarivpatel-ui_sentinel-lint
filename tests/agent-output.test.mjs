/**
 * Tests for the agent facing surface: the explain command, the agent
 * reporter and scan --changed, including the hostile repository cases.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFile, copyFile, mkdir, readFile, utimes, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { changedFiles, filterChanged } from '../src/changed.mjs';
import { EXIT_CODES, run } from '../src/cli.mjs';
import { closestRuleIds, explainRule, ExplainError } from '../src/explain.mjs';
import { formatAgent, recheckCommand } from '../src/reporters/agent.mjs';
import { formatJson } from '../src/reporters/json.mjs';
import { toSarif } from '../src/reporters/sarif.mjs';
import { formatTerminal } from '../src/reporters/terminal.mjs';
import { CLEAN_TREE, captureStream, makeFinding, makeResult, makeTempDir, makeTree } from './helpers.mjs';

const execFileAsync = promisify(execFile);

async function runCli(argv, cwd, env = {}) {
  const stdout = captureStream();
  const stderr = captureStream();
  const code = await run(argv, { stdout, stderr, cwd, env });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

async function git(cwd, args) {
  return execFileAsync('git', args, { cwd });
}

/**
 * A git repository whose committed files trigger findings: one workflow with
 * script injection and one eval. Returns the root.
 */
async function makeRepo(t, extra = {}) {
  const root = await makeTree(t, {
    ...CLEAN_TREE,
    '.github/workflows/ci.yml': [
      'name: ci',
      'on: push',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    permissions:',
      '      contents: read',
      '    steps:',
      '      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567',
      '      - run: echo "${{ github.event.pull_request.title }}"',
      '',
    ].join('\n'),
    'src/app.js': 'eval(input);\n',
    ...extra,
  });
  await git(root, ['init', '-q', '.']);
  await git(root, ['config', 'user.email', 'test@example.com']);
  await git(root, ['config', 'user.name', 'test']);
  await git(root, ['add', '-A']);
  await git(root, ['commit', '-qm', 'init']);
  return root;
}

// ----- explain -----

test('explain prints the rule section as plain text with severity and the ignore comment', async () => {
  const text = await explainRule('actions/script-injection');
  assert.match(text, /^actions\/script-injection\n/);
  assert.match(text, /severity: critical \(default\)/);
  assert.match(text, /# sentinel-ignore-next-line actions\/script-injection -- reason/);
  // Code examples survive, but the fences and inline markup do not.
  assert.doesNotMatch(text, /```/);
  assert.match(text, /run: echo/);
  assert.doesNotMatch(text, /`run:`/);
});

test('explain of an unknown id throws with the three closest known ids', async () => {
  await assert.rejects(explainRule('actions/script-injectio'), (error) => {
    assert.ok(error instanceof ExplainError);
    assert.equal(error.suggestions.length, 3);
    assert.equal(error.suggestions[0], 'actions/script-injection');
    return true;
  });
});

test('explain suggestions are deterministic for ties', () => {
  const known = ['repo/ab', 'repo/ac', 'repo/ad', 'repo/ae', 'repo/zz'];
  const first = closestRuleIds('repo/aa', known);
  assert.deepEqual(first, closestRuleIds('repo/aa', known));
  assert.deepEqual([...first].sort(), first);
});

test('explain of a wildly long id is a bounded usage error, not a hang', async () => {
  await assert.rejects(explainRule('x'.repeat(5000)), ExplainError);
});

test('the explain command exits 0 for a known rule', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['explain', 'repo/dangerous-eval'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /repo\/dangerous-eval/);
});

test('the explain command exits 2 for a near miss and names the closest ids', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['explain', 'repo/dangerous-evla'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /unknown rule id/);
  assert.match(result.stderr, /repo\/dangerous-eval/);
  // Nothing of the explanation leaks onto stdout.
  assert.equal(result.stdout, '');
});

test('explain without an id is a usage error', async (t) => {
  const root = await makeTempDir(t);
  const result = await runCli(['explain'], root);
  assert.equal(result.code, EXIT_CODES.usage);
});

// ----- agent reporter units -----

test('PASS verdict on a clean result', () => {
  const report = formatAgent(makeResult({ findings: [] }));
  assert.match(report, /^# sentinel-lint PASS/);
});

test('FAIL verdict when a finding meets the threshold', () => {
  const report = formatAgent(makeResult());
  assert.match(report, /^# sentinel-lint FAIL: 1 finding/);
});

test('INCOMPLETE takes precedence over both PASS and FAIL', () => {
  const cleanIncomplete = { ...makeResult({ findings: [] }), incomplete: [{ code: 'file-vanished', message: 'x vanished' }] };
  assert.match(formatAgent(cleanIncomplete), /^# sentinel-lint INCOMPLETE/);
  const failingIncomplete = { ...makeResult(), incomplete: [{ code: 'file-vanished', message: 'x vanished' }] };
  assert.match(formatAgent(failingIncomplete), /^# sentinel-lint INCOMPLETE/);
});

test('baseline known findings do not fail the verdict and are labelled known', () => {
  const result = { ...makeResult(), baseline: { known: 1, new: 0, stale: [] } };
  result.findings = [makeFinding({ baselineState: 'unchanged' })];
  const report = formatAgent(result);
  assert.match(report, /^# sentinel-lint PASS/);
  assert.match(report, /\[known\]/);
  // A new finding at the same place is not merged into the known group.
  const mixed = { ...result, baseline: { known: 1, new: 1, stale: [] } };
  mixed.findings = [makeFinding({ baselineState: 'unchanged' }), makeFinding({ baselineState: 'new' })];
  const mixedReport = formatAgent(mixed);
  assert.equal(mixedReport.match(/^- /gm).length, 2);
});

test('a finding below the threshold does not fail the verdict', () => {
  const report = formatAgent(makeResult({ findings: [makeFinding({ severity: 'warning' })] }), { failOn: 'error' });
  assert.match(report, /^# sentinel-lint PASS/);
});

test('identical findings at one location are grouped with a count', () => {
  const same = makeFinding();
  const report = formatAgent(makeResult({ findings: [same, { ...same }, { ...same }] }));
  assert.match(report, /\(x3\)/);
  // The details line appears once, not three times.
  assert.equal(report.match(/details:/g).length, 1);
});

test('the fix of a rule is said once, at its first finding', () => {
  const findings = [1, 2, 3].map((line) => makeFinding({ line })).concat(makeFinding({ line: 4, ruleId: 'repo/hardcoded-token', fix: 'Rotate it.' }));
  const report = formatAgent(makeResult({ findings }));
  assert.equal(report.match(/^ {2}fix: /gm).length, 2);
  assert.equal(report.match(/^ {2}details: /gm).length, 2);
  assert.match(report, /:1`: .*\n {2}fix: `Replace it with a parser\.`\n/);
  assert.match(report, /The fix of a rule stands below its first finding\./);
  assert.doesNotMatch(formatAgent(makeResult()), /stands below its first finding/);
});

test('the report names the commands that repair findings, only when there are some', () => {
  const unpinned = (more) => makeFinding({ ruleId: 'actions/unpinned-action', message: 'Third-party action "a/b@v1" uses ref "v1" but is not commit-pinned', ...more });
  const recheck = { target: 'my app', changed: 'abc', failOn: 'error', include: ['*.yml'], exclude: ['x/**'], config: 'c.json', baseline: 'b.json', plugins: ['p.mjs'] };
  const result = makeResult({ findings: [unpinned(), unpinned({ line: 9 })] });
  const report = formatAgent(result, { recheck, fixable: 1 });
  assert.match(report, /# pins actions to commits \(2 findings\)/);
  assert.ok(report.includes("\nsentinel-lint pin 'my app' --write --changed=abc --include '*.yml' --exclude 'x/**' --config c.json --baseline b.json\n"));
  assert.ok(report.includes("\nsentinel-lint scan 'my app' --fix --format agent --changed=abc --fail-on error --include '*.yml' --exclude 'x/**' --config c.json --baseline b.json --plugin p.mjs\n"));
  assert.ok(report.indexOf('## fix with a command') < report.indexOf('## findings'));

  const nothing = [
    formatAgent(makeResult()),
    formatAgent(result, { recheck: false, fixable: 1 }),
    formatAgent(makeResult({ findings: [unpinned({ message: 'Third-party action "a/b" has no version reference' })] })),
    formatAgent({ ...result, findings: [unpinned({ baselineState: 'unchanged' })], baseline: { known: 1, new: 0, stale: [] } }),
  ];
  for (const text of nothing) assert.doesNotMatch(text, /fix with a command|--write|--fix/);
});

test('names that a shell or a reader of single lines could misread are quoted or left out', () => {
  assert.equal(recheckCommand({ target: '=ls' }), "sentinel-lint scan '=ls' --format agent");
  const findings = [makeFinding({ ruleId: 'actions/unpinned-action', message: 'Third-party action "a/b@v1" uses ref "v1"' })];
  for (const name of ['a\nrm -rf b', 'a\u001b[2Jb', 'a\u202eb']) {
    for (const recheck of [{ target: name }, { target: '.', exclude: [name] }, { target: '.', baseline: name }]) {
      const report = formatAgent(makeResult({ findings }), { recheck, fixable: 1 });
      assert.doesNotMatch(report, /```|sentinel-lint (?:scan|pin)/);
      assert.match(report, /run the same scan again\. Its command is not shown/);
      assert.ok(!report.includes(name));
    }
  }
});

test('--changed takes the exact name when it was scanned, and else ignores its case', () => {
  const at = (file) => makeFinding({ file });
  const both = { ...makeResult({ findings: [at('CI.yml'), at('ci.yml')] }), files: [{ path: 'CI.yml' }, { path: 'ci.yml' }] };
  assert.deepEqual(filterChanged(both, new Set(['CI.yml'])).findings.map(({ file }) => file), ['CI.yml']);
  const one = { ...makeResult({ findings: [at('ci.yml')] }), files: [{ path: 'ci.yml' }] };
  assert.equal(filterChanged(one, new Set(['CI.yml'])).findings.length, 1);
});

test('ordering is by severity, then file', () => {
  const report = formatAgent(
    makeResult({
      findings: [
        makeFinding({ severity: 'warning', file: 'a.js', ruleId: 'repo/dangerous-eval' }),
        makeFinding({ severity: 'critical', file: 'z.js', ruleId: 'repo/hardcoded-token' }),
        makeFinding({ severity: 'critical', file: 'b.js', ruleId: 'repo/hardcoded-token' }),
      ],
    }),
  );
  const firstCritical = report.indexOf('b.js');
  const secondCritical = report.indexOf('z.js');
  const warning = report.indexOf('a.js');
  assert.ok(firstCritical !== -1 && secondCritical !== -1 && warning !== -1);
  assert.ok(firstCritical < secondCritical, 'critical findings sort by file');
  assert.ok(secondCritical < warning, 'critical sorts before warning');
});

test('the report caps at 50 groups and says how many are left out', () => {
  const findings = [];
  for (let index = 0; index < 60; index += 1) {
    findings.push(makeFinding({ line: index + 1, message: `finding number ${index}` }));
  }
  const report = formatAgent(makeResult({ findings }));
  assert.equal(report.match(/^- /gm).length, 50);
  assert.match(report, /10 more findings not shown/);
  assert.match(report, /--format json/);
});

test('the agent and MCP omission counts include every finding in hidden groups', () => {
  const findings = Array.from({ length: 51 }, (_, i) => makeFinding({ line: i + 1 }));
  findings.push({ ...findings[0] }, { ...findings[50] }, { ...findings[50] });
  for (const recheck of [false, {}]) {
    const report = formatAgent(makeResult({ findings }), { recheck });
    assert.match(report, /54 findings/);
    assert.equal(report.match(/^- /gm).length, 50);
    assert.match(report, /\(x2\)/);
    assert.match(report, /3 more findings not shown/);
  }
});

test('hostile text cannot break out of the markdown', () => {
  const hostile = makeFinding({
    file: 'ev`il`\u200b\u202efile.js',
    message: 'line one\nline two with `backticks` and \u0007bell\u200b zero width ``` fence',
    fix: 'fix with `code` and\na newline',
  });
  const report = formatAgent(makeResult({ findings: [hostile] }));
  // No zero width, bidi or control characters survive.
  assert.doesNotMatch(report, /[\u200b\u202e\u0007]/);
  // The injected newline is folded away: the whole message stays on one line.
  const folded = report.split('\n').find((line) => line.includes('line one'));
  assert.match(folded, /line one line two/);
  assert.ok(!folded.includes('\u0007'));
  // Backticks from the repository became quotes, so no code span can close:
  // the only backticks on the line are the delimiters of the spans themselves.
  const bullet = report.split('\n').find((line) => line.includes('line one'));
  const spans = bullet.match(/`[^`]*`/g) ?? [];
  assert.ok(spans.length >= 3, 'rule, location and message are each a code span');
  assert.equal(bullet.replace(/`[^`]*`/g, '').includes('\u0060'), false);
  // The message text inside its span holds no backtick.
  const messageSpan = spans.find((span) => span.includes('line one'));
  assert.ok(messageSpan !== undefined);
  assert.doesNotMatch(messageSpan.slice(1, -1), /`/);
  const fixLine = report.split('\n').find((line) => line.trimStart().startsWith('fix:'));
  assert.match(fixLine, /^\s*fix: `[^`]+`$/);

});

test('the recheck command quotes shell arguments and picks a safe fence', () => {
  const command = recheckCommand({
    target: 'my dir',
    changed: 'HEAD',
    failOn: 'warning',
    include: ['src/**', '```'],
    exclude: [],
    config: 'cfg.json',
    baseline: 'base line.json',
    plugins: ['plug.mjs'],
  });
  assert.match(command, /scan 'my dir'/);
  assert.match(command, /--changed=HEAD/);
  assert.match(command, /--fail-on warning/);
  assert.match(command, /--include 'src\/\*\*'/);
  assert.match(command, /--config cfg\.json/);
  assert.match(command, /--baseline 'base line\.json'/);
  assert.match(command, /--plugin plug\.mjs/);
  // The fence in the rendered report outruns the backticks inside the command.
  const report = formatAgent(makeResult({ findings: [] }), {
    recheck: { target: '.', include: ['```'] },
  });
  assert.match(report, /````sh\n/);
});

test('the recheck command never carries writing flags', () => {
  const report = formatAgent(makeResult({ findings: [] }), {
    recheck: { target: '.', failOn: 'warning' },
  });
  assert.doesNotMatch(report, /--output/);
  assert.doesNotMatch(report, /--write-baseline/);
  assert.doesNotMatch(report, /--fix/);
});

// ----- scan --format agent through the CLI -----

test('scan --format agent on a dirty tree exits 1 with a FAIL verdict', async (t) => {
  const root = await makeTree(t, {
    'SECURITY.md': '# Security\n',
    'src/app.js': 'eval(input);\n',
  });
  const result = await runCli(['scan', root, '--format', 'agent'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /^# sentinel-lint FAIL/);
  assert.match(result.stdout, /sentinel-lint explain repo\/dangerous-eval/);
  assert.match(result.stdout, /## check again/);
});

test('scan --format agent on a clean tree exits 0 with a PASS verdict', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['scan', root, '--format', 'agent'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /^# sentinel-lint PASS/);
});

test('scan --format agent --fail-on critical passes with only error findings', async (t) => {
  const root = await makeTree(t, {
    'SECURITY.md': '# Security\n',
    'src/app.js': 'eval(input);\n',
  });
  const result = await runCli(['scan', root, '--format', 'agent', '--fail-on', 'critical'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /^# sentinel-lint PASS/);
  assert.match(result.stdout, /--fail-on critical/);
});

test('--format agent includes the scan options in the recheck command', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['scan', root, '--format', 'agent', '--include', 'src/**', '--exclude', 'vendor/**'], root);
  assert.match(result.stdout, /--include 'src\/\*\*'/);
  assert.match(result.stdout, /--exclude 'vendor\/\*\*'/);
});

// ----- scan --changed -----

test('--changed reports only findings in files changed against HEAD', async (t) => {
  const root = await makeRepo(t);
  // src/app.js and the workflow are committed with findings. One more file
  // with a finding is added but not committed.
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const result = await runCli(['scan', root, '--format', 'agent', '--changed'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /src\/other\.js:1/);
  assert.doesNotMatch(result.stdout, /src\/app\.js:1/);
  assert.doesNotMatch(result.stdout, /workflows\/ci\.yml:10/);
  assert.match(result.stdout, /2 findings in files that are unchanged or that git ignores are not shown/);
  // The command to check again names the commit, not HEAD, which moves.
  assert.match(result.stdout, /--changed=[0-9a-f]{40}/);
});

test('--changed counts staged and unstaged modifications', async (t) => {
  const root = await makeRepo(t);
  // Modify the committed eval file without staging it: it is changed.
  await appendFile(path.join(root, 'src', 'app.js'), 'eval(again);\n');
  const unstaged = await runCli(['scan', root, '--format', 'json', '--changed=HEAD'], root);
  const files = JSON.parse(unstaged.stdout).findings.map((finding) => finding.file);
  assert.ok(files.includes('src/app.js'));

  // Revert, then stage a change instead: the cached diff must catch it.
  await git(root, ['checkout', '--', 'src/app.js']);
  await appendFile(path.join(root, 'src', 'app.js'), 'eval(third);\n');
  await git(root, ['add', 'src/app.js']);
  const staged = await runCli(['scan', root, '--format', 'json', '--changed=HEAD'], root);
  const stagedFiles = JSON.parse(staged.stdout).findings.map((finding) => finding.file);
  assert.ok(stagedFiles.includes('src/app.js'));
});

test('--changed against an explicit older revision sees committed changes', async (t) => {
  const root = await makeRepo(t);
  // A second commit changes src/app.js. Against HEAD nothing changed, against
  // HEAD~1 the committed change is part of the diff.
  await writeFile(path.join(root, 'src', 'app.js'), 'eval(other);\n');
  await git(root, ['add', 'src/app.js']);
  await git(root, ['commit', '-qm', 'second']);
  const againstHead = await runCli(['scan', root, '--format', 'json', '--changed=HEAD'], root);
  assert.equal(JSON.parse(againstHead.stdout).summary.findings, 0);
  const againstOlder = await runCli(['scan', root, '--format', 'json', '--changed=HEAD~1'], root);
  const files = JSON.parse(againstOlder.stdout).findings.map((finding) => finding.file);
  assert.ok(files.includes('src/app.js'));
  const { stdout: oidOut } = await execFileAsync('git', ['rev-parse', 'HEAD~1'], { cwd: root });
  const againstOid = await runCli(['scan', root, '--format', 'json', `--changed=${oidOut.trim()}`], root);
  assert.ok(JSON.parse(againstOid.stdout).findings.map((finding) => finding.file).includes('src/app.js'));
});

test('--changed with a revision that starts with a dash is a usage error', async (t) => {
  const root = await makeRepo(t);
  const result = await runCli(['scan', root, '--changed=--help'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /must not start with/);
});

test('--changed with a revision that is not a commit exits 2', async (t) => {
  const root = await makeRepo(t);
  const result = await runCli(['scan', root, '--changed=no-such-ref'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /does not name a commit/);
});

test('--changed outside a git repository exits 2 with a clear line', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const result = await runCli(['scan', root, '--changed'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /not inside one/);
});

test('a hostile core.fsmonitor in .git/config never runs', async (t) => {
  const root = await makeRepo(t);
  const marker = path.join(root, 'fsmonitor-was-here');
  await git(root, ['config', 'core.fsmonitor', `sh -c "touch '${marker}'"`]);
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const result = await runCli(['scan', root, '--format', 'agent', '--changed'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /src\/other\.js/);
  await assert.rejects(readFile(marker), /ENOENT/);
});

test('git is never started inside the scanned repository', { skip: process.platform !== 'win32' }, async (t) => {
  // Windows looks in the working directory before PATH.
  const root = await makeRepo(t);
  await copyFile(process.execPath, path.join(root, 'git.exe'));
  const result = await runCli(['scan', '.', '--changed'], root);
  assert.notEqual(result.code, 2, result.stderr);
});

test('a hostile filter command in .git/config is refused before any diff', async (t) => {
  const root = await makeRepo(t);
  const marker = path.join(root, 'filter-was-here');
  await git(root, ['config', 'filter.evil.clean', `sh -c "touch '${marker}'"`]);
  await git(root, ['config', 'filter.evil.process', `sh -c "touch '${marker}'"`]);
  const result = await runCli(['scan', root, '--changed'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /filter command/);
  await assert.rejects(readFile(marker), /ENOENT/);
});

test('odd file names survive the round trip through git -z output', async (t) => {
  const root = await makeRepo(t);
  const names = ['src/odd name with spaces.js'];
  // Windows cannot create files whose names hold these characters.
  if (process.platform !== 'win32') names.push('src/odd\nnewline`backtick\\back.js');
  for (const odd of names) {
    await mkdir(path.join(root, 'src'), { recursive: true });
    await writeFile(path.join(root, ...odd.split('/')), 'eval(input);\n');
  }
  const files = await changedFiles(root, 'HEAD');
  for (const odd of names) {
    assert.ok(files.has(odd), `expected ${JSON.stringify(odd)} in ${JSON.stringify([...files])}`);
  }
});

test('--changed on the .github folder or a workflow reports changed workflows', async (t) => {
  const root = await makeRepo(t);
  await appendFile(path.join(root, '.github', 'workflows', 'ci.yml'), '      - run: echo "${{ github.event.issue.title }}"\n');
  for (const target of ['.', '.github', '.github/workflows', '.github/workflows/ci.yml']) {
    const result = await runCli(['scan', target, '--format', 'json', '--changed'], root);
    const files = JSON.parse(result.stdout).findings.map((finding) => finding.file);
    assert.equal(files.filter((file) => file === '.github/workflows/ci.yml').length, 2, target);
  }
});

test('the command to check again still fails after the finding was committed', async (t) => {
  const root = await makeRepo(t);
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const first = await runCli(['scan', '.', '--format', 'agent', '--changed'], root);
  const changed = first.stdout.match(/--changed=[0-9a-f]+/)[0];
  await git(root, ['add', '-A']);
  await git(root, ['commit', '-qm', 'not fixed']);
  const again = await runCli(['scan', '.', '--format', 'agent', changed], root);
  assert.equal(again.code, EXIT_CODES.findings);
  assert.match(again.stdout, /src\/other\.js:1/);
});

test('findings behind ignore comments are counted in the agent report', async (t) => {
  const root = await makeTree(t, { ...CLEAN_TREE, 'src/app.js': '// sentinel-ignore-file\neval(input);\n' });
  const result = await runCli(['scan', root, '--format', 'agent'], root);
  assert.equal(result.code, 0);
  assert.match(result.stdout, /1 finding not shown because of sentinel-ignore comments/);
});

test('a repository that points git at another working tree is refused', async (t) => {
  const root = await makeRepo(t);
  const copy = await makeRepo(t);
  await git(root, ['config', 'core.worktree', copy]);
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const result = await runCli(['scan', root, '--changed'], root);
  assert.equal(result.code, EXIT_CODES.usage);
  assert.match(result.stderr, /another working tree/);
  // The folder around it holds the scanned folder, but not its .git.
  await git(root, ['config', 'core.worktree', '../..']);
  assert.match((await runCli(['scan', root, '--changed'], root)).stderr, /another working tree/);
  await git(root, ['config', 'core.worktree', '..']);
  assert.ok((await changedFiles(root)).has('src/other.js'));
});

test('a scan of a subfolder works in a hook of a linked worktree', async (t) => {
  const root = await makeRepo(t);
  const linked = path.join(await makeTree(t, {}), 'linked');
  await git(root, ['worktree', 'add', '-q', linked]);
  await writeFile(path.join(linked, 'src', 'other.js'), 'eval(more);\n');
  const { stdout } = await execFileAsync('git', ['rev-parse', '--absolute-git-dir'], { cwd: linked });
  const saved = process.env.GIT_DIR;
  t.after(() => {
    if (saved === undefined) delete process.env.GIT_DIR;
    else process.env.GIT_DIR = saved;
  });
  process.env.GIT_DIR = stdout.trim();
  assert.deepEqual([...(await changedFiles(path.join(linked, 'src')))], ['other.js']);
});

test('a file in the place of a submodule counts as changed', async (t) => {
  const root = await makeRepo(t);
  const id = (await git(root, ['rev-parse', 'HEAD'])).stdout.trim();
  await git(root, ['update-index', '--add', '--cacheinfo', `160000,${id},sub.js`]);
  await git(root, ['commit', '-qm', 'submodule']);
  await writeFile(path.join(root, 'sub.js'), 'eval(input);\n');
  const result = await runCli(['scan', '.', '--format', 'agent', '--changed'], root);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.match(result.stdout, /sub\.js/);
});

test('a replace ref cannot put other content behind the commit', async (t) => {
  const root = await makeRepo(t, { 'src/app.js': 'eval();\n' });
  const first = (await git(root, ['rev-parse', 'HEAD'])).stdout.trim();
  await writeFile(path.join(root, 'src', 'app.js'), 'eval(input);\n');
  await git(root, ['commit', '-qam', 'second']);
  await git(root, ['replace', first, 'HEAD']);
  assert.deepEqual([...(await changedFiles(root, first))], ['src/app.js']);
});

test('line endings that git converts are not a change', async (t) => {
  const root = await makeRepo(t);
  await writeFile(path.join(root, 'src', 'app.js'), 'eval(input);\r\n');
  assert.deepEqual([...(await changedFiles(root))], []);
  await writeFile(path.join(root, 'src', 'app.js'), 'eval(input );\r\n');
  assert.deepEqual([...(await changedFiles(root))], ['src/app.js']);
});

test('--changed ignores a conversion from committed CRLF to LF', async (t) => {
  const root = await makeRepo(t, {
    '.gitattributes': 'src/app.js -text\n',
    'src/app.js': '// caf\u00e9\r\neval(input);\r\n',
  });
  const file = path.join(root, 'src', 'app.js');
  await writeFile(file, '// caf\u00e9\neval(input);\n');
  const report = await runCli(['scan', root, '--changed', '--json'], root);
  assert.equal(report.code, EXIT_CODES.ok);
  assert.deepEqual(JSON.parse(report.stdout).findings, []);
  await writeFile(file, '// caf\u00e9\neval(input);');
  assert.deepEqual([...(await changedFiles(root))], ['src/app.js']);
  await writeFile(file, '// caf\u00e9\neval(other);\n');
  assert.deepEqual([...(await changedFiles(root))], ['src/app.js']);
});

test('a repository cannot make git hide a changed file', async (t) => {
  const hide = {
    'a flag in the index': (root) => git(root, ['update-index', '--assume-unchanged', 'src/app.js']),
    'another flag': (root) => git(root, ['update-index', '--skip-worktree', 'src/app.js']),
    // The entry gets the times and the size of the new file, but keeps the old content.
    'copied file times': async (root) => {
      const id = (await git(root, ['rev-parse', 'HEAD:src/app.js'])).stdout.trim();
      const file = path.join(root, '.git', 'index');
      const past = new Date(Date.now() - 60000);
      await utimes(path.join(root, 'src', 'app.js'), past, past);
      await git(root, ['add', 'src/app.js']);
      const index = await readFile(file);
      const at = index.indexOf(Buffer.from('src/app.js')) - 22;
      Buffer.from(id, 'hex').copy(index, at);
      createHash('sha1').update(index.subarray(0, -20)).digest().copy(index, index.length - 20);
      await writeFile(file, index);
      assert.equal((await git(root, ['status', '--short'])).stdout, '', 'git itself is fooled');
    },
    'an attribute': async (root) => {
      await writeFile(path.join(root, 'src', 'app.js'), '$Id: eval(input);$\n');
      await writeFile(path.join(root, '.git', 'info', 'attributes'), '* ident\n');
    },
  };
  for (const [name, trick] of Object.entries(hide)) {
    const root = await makeRepo(t, name === 'an attribute' ? { 'src/app.js': '$Id$\n' } : { 'src/app.js': 'eval();\n' });
    await writeFile(path.join(root, 'src', 'app.js'), 'eval(input);\n');
    await trick(root);
    assert.deepEqual([...(await changedFiles(root))], ['src/app.js'], name);
  }
});

test('a folder that is a repository of its own counts as changed', async (t) => {
  const root = await makeRepo(t);
  await mkdir(path.join(root, 'tool', 'src'), { recursive: true });
  await writeFile(path.join(root, 'tool', 'src', 'run.js'), 'eval(more);\n');
  await git(path.join(root, 'tool'), ['init', '-q', '.']);
  const scan = async () => JSON.parse((await runCli(['scan', '.', '--format', 'json', '--changed'], root)).stdout).findings.map((finding) => finding.file);
  assert.deepEqual(await scan(), ['tool/src/run.js']);
  // Still after it was added as a submodule.
  const inner = path.join(root, 'tool');
  await git(inner, ['add', '-A']);
  await git(inner, ['-c', 'user.name=test', '-c', 'user.email=test@example.com', 'commit', '-qm', 'tool']);
  await git(root, ['add', 'tool']);
  assert.deepEqual(await scan(), ['tool/src/run.js']);
  await git(root, ['commit', '-qm', 'add tool']);
  assert.deepEqual(await scan(), ['tool/src/run.js']);
});

test('a repository of another owner is read only when the user trusts it', async (t) => {
  const root = await makeRepo(t);
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const home = await makeTree(t, { gitconfig: '', system: '' });
  const file = path.join(home, 'gitconfig');
  const saved = { ...process.env };
  t.after(() => {
    for (const name of ['GIT_TEST_ASSUME_DIFFERENT_OWNER', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM']) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
  });
  process.env.GIT_CONFIG_GLOBAL = file;
  // The system config of a build machine may trust every folder.
  process.env.GIT_CONFIG_SYSTEM = path.join(home, 'system');
  process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = '1';
  await assert.rejects(changedFiles(root), /dubious ownership/);
  await writeFile(file, '[safe]\n\tdirectory = *\n');
  assert.ok((await changedFiles(root)).has('src/other.js'));
});

test('a new spelling of a file name still counts as changed', async (t) => {
  const root = await makeRepo(t);
  await appendFile(path.join(root, 'src', 'app.js'), 'eval(again);\n');
  const files = await changedFiles(root);
  const finding = (file) => ({ ruleId: file === 'README.md' ? 'repo/missing-security-policy' : 'repo/dangerous-eval', severity: 'error', file, line: 1, column: 1, message: 'x' });
  const result = { findings: ['src/App.js', 'src/caf\u0065\u0301.js', 'src/b.js', 'README.md'].map(finding), summary: { findings: 4, bySeverity: { error: 4 } } };
  const filtered = filterChanged(result, new Set([...files, 'src/caf\u00e9.js']));
  assert.deepEqual(filtered.findings.map((entry) => entry.file), ['src/App.js', 'src/caf\u0065\u0301.js']);
  assert.equal(filtered.summary.omittedUnchanged, 2);
  assert.equal(filtered.summary.omittedRepository, 1);
});

test('a removed security policy is reported, and one that was never there is counted', async (t) => {
  const root = await makeRepo(t);
  await git(root, ['rm', '-q', 'SECURITY.md']);
  const removed = await runCli(['scan', '.', '--format', 'agent', '--changed'], root);
  assert.equal(removed.code, EXIT_CODES.findings);
  assert.match(removed.stdout, /repo\/missing-security-policy/);
  await git(root, ['commit', '-qm', 'no policy']);
  const later = await runCli(['scan', '.', '--format', 'agent', '--changed'], root);
  assert.equal(later.code, 0);
  assert.match(later.stdout, /1 of them is about the whole repository/);
});

// ----- filterChanged -----

test('filterChanged keeps findings whose related location is in a changed file', () => {
  const result = makeResult({
    findings: [
      makeFinding({ file: 'unchanged.js', related: [{ file: 'changed.js', line: 1, column: 1, message: 'here' }] }),
      makeFinding({ file: 'elsewhere.js', line: 9, message: 'different' }),
    ],
  });
  const filtered = filterChanged(result, new Set(['changed.js']));
  assert.equal(filtered.findings.length, 1);
  assert.equal(filtered.findings[0].file, 'unchanged.js');
  assert.equal(filtered.summary.findings, 1);
  assert.equal(filtered.summary.omittedUnchanged, 1);
  // The input is not mutated.
  assert.equal(result.findings.length, 2);
});

test('filterChanged recounts the baseline known and new counts', () => {
  const result = {
    ...makeResult({
      findings: [
        makeFinding({ file: 'changed.js', baselineState: 'unchanged' }),
        makeFinding({ file: 'changed.js', line: 8, baselineState: 'new', message: 'other' }),
        makeFinding({ file: 'same.js', line: 3, message: 'third' }),
      ],
    }),
    baseline: { known: 1, new: 2, stale: [] },
  };
  const filtered = filterChanged(result, new Set(['changed.js']));
  assert.equal(filtered.baseline.known, 1);
  assert.equal(filtered.baseline.new, 1);
});

test('filterChanged recounts bySeverity', () => {
  const result = makeResult({
    findings: [makeFinding({ file: 'changed.js', severity: 'critical' }), makeFinding({ file: 'same.js', line: 4, message: 'x' })],
  });
  const filtered = filterChanged(result, new Set(['changed.js']));
  assert.equal(filtered.summary.bySeverity.critical, 1);
  assert.equal(filtered.summary.bySeverity.error, 0);
});

// ----- omittedUnchanged in every format -----

test('the json report carries omittedUnchanged in the summary', async (t) => {
  const root = await makeRepo(t);
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const result = await runCli(['scan', root, '--format', 'json', '--changed'], root);
  const report = JSON.parse(result.stdout);
  assert.equal(report.summary.omittedUnchanged, 2);
  assert.equal(report.summary.omittedRepository, 0);
  assert.equal(report.summary.findings, 1);
});

test('the sarif report carries omittedUnchanged in the run properties', () => {
  const filtered = filterChanged(makeResult(), new Set());
  const log = toSarif(filtered);
  assert.equal(log.runs[0].properties.omittedUnchanged, 1);
  assert.equal(log.runs[0].properties.omittedRepository, 0);
});

test('--changed distinguishes repository-wide omissions from unchanged files', async (t) => {
  const root = await makeRepo(t);
  await git(root, ['rm', '-q', 'SECURITY.md']);
  await git(root, ['commit', '-qm', 'no policy']);
  const scan = async (...flags) => {
    const result = await runCli(['scan', '.', '--changed', ...flags], root);
    assert.equal(result.code, EXIT_CODES.ok, result.stderr);
    return result;
  };
  const json = JSON.parse((await scan('--json')).stdout);
  const sarif = JSON.parse((await scan('--format', 'sarif')).stdout);
  for (const counts of [json.summary, sarif.runs[0].properties]) {
    assert.equal(counts.omittedUnchanged, 3);
    assert.equal(counts.omittedRepository, 1);
  }
  const terminal = await scan('--quiet');
  assert.match(terminal.stdout, /2 in unchanged or ignored files/);
  assert.match(terminal.stdout, /1 repository-wide/);
  const dryRun = await scan('--fix-dry-run');
  assert.match(dryRun.stderr, /1 repository-wide/);
});

test('the terminal summary names the omitted findings', () => {
  const filtered = filterChanged(makeResult(), new Set());
  const report = formatTerminal(filtered);
  assert.match(report, /1 in unchanged or ignored files not shown/);
});

test('a zero omission count is still shown when --changed is active', async (t) => {
  // A clean committed repository: nothing is omitted and nothing is found,
  // and the zero count is still printed because --changed is active.
  const root = await makeTree(t, CLEAN_TREE);
  await git(root, ['init', '-q', '.']);
  await git(root, ['config', 'user.email', 'test@example.com']);
  await git(root, ['config', 'user.name', 'test']);
  await git(root, ['add', '-A']);
  await git(root, ['commit', '-qm', 'init']);
  const result = await runCli(['scan', root, '--format', 'agent', '--changed'], root);
  assert.equal(result.code, EXIT_CODES.ok);
  assert.match(result.stdout, /0 findings in files that are unchanged or that git ignores are not shown/);
  const terminal = formatTerminal(filterChanged(makeResult({ findings: [] }), new Set()));
  assert.match(terminal, /0 in unchanged or ignored files not shown/);
});

test('an empty message falls back to a visible placeholder', () => {
  const report = formatAgent(makeResult({ findings: [makeFinding({ message: '' })] }));
  assert.match(report, /`\(none\)`/);
});

test('a recheck target that starts with a dash is pinned with ./', () => {
  const command = recheckCommand({ target: '-weird' });
  assert.match(command, /scan \.\/-weird/);
});

test('JSON and SARIF omit both counts without --changed', () => {
  const result = makeResult();
  for (const counts of [JSON.parse(formatJson(result)).summary, toSarif(result).runs[0].properties]) {
    assert.equal('omittedUnchanged' in counts, false);
    assert.equal('omittedRepository' in counts, false);
  }
});

test('--fix-dry-run with --changed notes the omission on stderr', async (t) => {
  const root = await makeRepo(t);
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  // A change the fixer can act on, in a changed file: script injection in the
  // workflow is committed, so modify the workflow to mark it changed.
  await appendFile(path.join(root, '.github', 'workflows', 'ci.yml'), '\n');
  const result = await runCli(['scan', root, '--fix-dry-run', '--changed'], root);
  assert.match(result.stderr, /in unchanged or ignored files not shown because --changed is active/);
});

test('--changed ignores a pre-existing missing policy when only the README changes', async (t) => {
  const root = await makeRepo(t, { 'README.md': '# Project\n' });
  await git(root, ['rm', '-q', 'SECURITY.md']);
  await git(root, ['commit', '-qm', 'no policy']);
  await appendFile(path.join(root, 'README.md'), 'Usage\n');
  const result = await runCli(['scan', '.', '--changed', '--format', 'agent'], root);
  assert.equal(result.code, EXIT_CODES.ok, result.stdout);
  assert.match(result.stdout, /1 of them is about the whole repository/);
});

test('a scan started with npx names commands that start with npx', async (t) => {
  const root = await makeRepo(t);
  const npx = { npm_command: 'exec' };
  const agent = await runCli(['scan', '.', '--format', 'agent'], root, npx);
  assert.match(agent.stdout, /^npx sentinel-lint scan \. --format agent --fail-on warning$/m);
  assert.match(agent.stdout, /^npx sentinel-lint scan \. --fix --format agent/m);
  assert.match(agent.stdout, /details: `npx sentinel-lint explain actions\/script-injection`/);
  assert.doesNotMatch(agent.stdout, /(?:^|`)sentinel-lint (?:scan|explain|pin)/m);
  const list = Array.from({ length: 60 }, (_, index) => `eval(input${index});`).join('\n');
  await writeFile(path.join(root, 'src/app.js'), list);
  const long = await runCli(['scan', 'src'], root, npx);
  assert.match(long.stdout, /^ {2}npx sentinel-lint explain repo\/dangerous-eval$/m);
  // An installed command, also one started by a package.json script, keeps its own name.
  for (const env of [{}, { npm_command: 'run-script' }]) {
    const plain = await runCli(['scan', '.', '--format', 'agent'], root, env);
    assert.match(plain.stdout, /^sentinel-lint scan \. --format agent --fail-on warning$/m);
  }
});
