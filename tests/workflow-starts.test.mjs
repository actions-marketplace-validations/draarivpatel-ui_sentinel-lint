/**
 * Every way to write a start of a workflow, and every place to hide it in. A
 * text from outside must never get lost: the start is found, or nothing is known.
 */
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { byRule, makeTree, scanTree } from './helpers.mjs';
import { findUnscannedStarts } from '../src/unscanned-starts.mjs';
import { findWorkflowStarts } from '../src/rules/workflow-starts.mjs';
import { readWorkflow } from '../src/rules/workflow-steps.mjs';

const TARGET = '.github/workflows/deploy.yml';
const DEPLOY = 'on:\n  workflow_dispatch:\n    inputs:\n      target: {type: string}\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./deploy.sh ${{ inputs.target }}\n';
const OTHER = 'on:\n  workflow_dispatch:\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n';
const indent = (text, width) => text.replace(/^(?=.)/gm, ' '.repeat(width));

/** Files with one script each. Quotes and folded lines are the ones of YAML. */
const PLACES = {
  'a shell script': (script) => ['scripts/go.sh', `${script}\n`],
  'a block': (script) => ['.github/workflows/chat.yml', flow(`run: |\n${indent(script, 10)}\n`)],
  'a double quoted value': (script) => ['.github/workflows/chat.yml', flow(`run: ${JSON.stringify(script)}\n`)],
  'a single quoted value': (script) => ['.github/workflows/chat.yml', flow(`run: '${script.replace(/'/g, "''").replace(/\n/g, '\n\n            ')}'\n`)],
  'a folded block': (script) => (/\n/.test(script) ? null : ['.github/workflows/chat.yml', flow(`run: >-\n${indent(script.replace(/ (?=-|deploy)/g, '\n'), 10)}\n`)]),
  'a file of another CI': (script) => ['.gitlab-ci.yml', `a:\n  script:\n    - ${JSON.stringify(script)}\n`],
  'a Makefile': (script) => (/\n/.test(script) ? null : ['Makefile', `go:\n\t${script}\n`]),
};
const flow = (step) => `on: issue_comment\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - ${step}`;

/** The workflows that a file can start, without a scan. */
function started(file, text) {
  const files = [{ path: TARGET, text: DEPLOY }, { path: '.github/workflows/other.yml', text: OTHER }, { path: file, text }];
  const models = new Map(files.filter(({ path }) => path.startsWith('.github/workflows/')).map(({ path, text: content }) => [path, readWorkflow(content)]));
  return findWorkflowStarts(files, new Map([...models].filter(([path]) => path !== file)), models);
}

const COMMANDS = ['gh workflow run deploy.yml', 'gh workflow run deploy', 'gh -R o/r workflow run deploy.yml', 'gh workflow run --ref main deploy.yml', 'gh workflow run "deploy.yml" -r "$REF"', '"gh" "workflow" "run" deploy.yml', 'gh.exe workflow run deploy.yml', 'ghr workflow run deploy.yml', '"$GH" workflow run deploy.yml', 'gh workflow \\\n  run deploy.yml', 'gh workflow run deploy.yml \\\n ', 'gh workflow -R o/r run deploy.yml', 'gh workflow --repo "$GITHUB_REPOSITORY" run deploy.yml', 'gh workflow --repo=o/r run deploy.yml', 'gh -R "$OWNER/$NAME" workflow run deploy.yml', 'gh workflow -R "$(git config x.y)" run deploy.yml', 'gh workflow run -R "$GITHUB_REPOSITORY" deploy.yml'];
const OPTIONS = ['-f ', '-F ', '--field ', '--raw-field ', '--field=', '-f'];
const VALUES = [
  '"target=$B"', 'target="$B"', 'target=$B', "target='x'$B", 'target="Preview | $B"', 'target="a && $B"', 'target="a; $B"', 'target="a > $B"', 'target="a # $B"', 'target="it\'s | $B"', 'target="a \\"b\\" | $B"', "target='a | '\"$B\"",
  'target=a\\ \\|\\ $B', 'target="$(echo "a | $B")"', 'target=$(echo "a" | cat; echo "$B")', 'target=`echo a | tr a b`$B', 'target="${B:-a | b}"', 'target="a\n$B"', 'target="a) $B"', "target=$'a | '$B", 'target="%B%"', 'target=a -f x="b; $B"', 'target=@body.txt',
];

test('an input is found behind every separator, quote and option', () => {
  let count = 0;
  const missed = [];
  for (const command of COMMANDS) {
    for (const option of OPTIONS) {
      for (const value of VALUES) {
        const script = `${command} ${option}${value}`;
        for (const [place, write] of Object.entries(PLACES)) {
          const written = write(script);
          if (written === null) continue;
          count += 1;
          if (!started(...written).has(TARGET)) missed.push(`${place}: ${script}`);
        }
      }
    }
  }
  assert.deepEqual(missed.slice(0, 20), [], `${missed.length} of ${count}`);
  assert.ok(count > 9000, String(count));
});

test('an input is found where a program, a list or a variable has the command', () => {
  const missed = [
    ['a.py', 'run(f"gh workflow run deploy.yml -f target={body}", shell=True)'],
    ['a.py', 'run("gh workflow run deploy.yml -f target=" + body, shell=True)'],
    ['a.py', 'run("gh workflow run deploy.yml -f target=%s" % body)'],
    ['a.py', 'run("gh workflow run deploy.yml".split() + ["-f", x])'],
    ['a.py', 'run("""\ngh workflow run deploy.yml -f target=""" + body)\nx = """a"""'],
    ['a.py', 'run(["gh", "workflow", "run", "deploy.yml", "-f", x])'],
    ['a.py', 'run([\n  "gh",\n  "workflow",\n  "run",\n  name,\n])'],
    ['a.rb', '`gh workflow run deploy.yml -f target=#{body}`'],
    ['a.js', 'exec(`gh workflow run deploy.yml -f target=${body}`)'],
    ['a.js', "exec('gh workflow run deploy.yml -f target=a | ' + body)"],
    ['a.go', 'exec.Command("gh", "workflow", "run", "deploy.yml", "-f", x)'],
    ['a.sh', 'CMD="gh workflow run deploy.yml"; $CMD -f target="$B"; X="a"'],
    ['a.sh', "CMD='gh workflow run deploy.yml -f target='; eval \"$CMD$B\"; X='a'"],
    ['a.sh', 'args=(workflow run deploy.yml)\nargs+=(-f "target=$B")\ngh "${args[@]}"'],
    ['a.sh', 'args=(workflow run "$WF" -f "target=$B")\ngh "${args[@]}"'],
    ['a.sh', "alias go='gh workflow run deploy.yml'\ngo -f target=$B"],
    ['a.sh', 'echo "-ftarget=$B" | xargs gh workflow run deploy.yml'],
    ['a.sh', 'gh workflow "$SUB" deploy.yml -f target="$B"'],
    ['a.sh', 'gh workflow run $ARGS'],
    ['a.sh', 'gh workflow -R "$REPO" "$SUB" deploy.yml -f target="$B"'],
    ['a.sh', 'gh workflow -Ro/r run deploy.yml -f target="$B"'],
    ['a.sh', 'gh workflow \\\n  --repo "$REPO" \\\n  run deploy.yml -f target="$B"'],
    ['a.js', "exec('gh', ['workflow', '--repo', repo, 'run', 'deploy.yml', '-f', x])"],
    ['a.py', 'run(["gh", "-R", repo, "workflow", "-R", repo, "run", "deploy.yml", "-f", x])'],
    ['a.sh', 'gh workflow run deploy.yml }"$B"'],
    ['a.sh', `echo ${'a '.repeat(150)}"a"; X='gh workflow run deploy.yml -f target='; eval "$X$B"`],
    ['a.sh', `echo ${'a '.repeat(1000)}# ; gh workflow run deploy.yml -f target="$B"`],
    ['a.sh', 'gh workflow run ""$ARGS'],
    ['a.sh', 'gh workflow run deploy.yml --json <<< "$JSON"'],
    ['a.sh', 'gh workflow run deploy.yml < body.json --json'],
    ['a.sh', 'gh workflow run deploy.yml 2>&1 -f target="$B"'],
    ['a.sh', 'gh workflow run deploy.yml > "$LOG" -f target="$B"'],
    ['a.ps1', 'gh workflow run deploy.yml `\n  -f "target=a | $env:B"'],
    ['a.ps1', "gh workflow run deploy.yml -f ('target=' + $env:B)"],
    ['a.ps1', 'gh workflow run deploy.yml @rest'],
    ['a.cmd', 'gh workflow run deploy.yml ^\r\n  -f target=!B!'],
    ['a.sh', 'curl "$API/repos/o/r/actions/workflows/deploy.yml/dispatches" -d "$X"'],
    ['a.sh', 'URL=https://api.github.com/repos/o/r/actions/workflows/deploy.yml\ncurl "$URL/dispatches" -d "$X"'],
    ['a.sh', 'gh api "repos/$REPO/$WORKFLOW_PATH/dispatches" --input x.json'],
    ['a.sh', 'gh api "repos/$TARGET/dispatches" --input x.json'],
    ['a.js', 'post([base, "actions/workflows", id, "dispatches"].join("/"), { inputs })'],
    ['a.js', 'github.rest.actions.createWorkflowDispatch({ owner, repo, ref, /* a ) here */ workflow_id, inputs })'],
    ['a.js', "github.rest.actions.createWorkflowDispatch({ ref: 'a)', workflow_id: 'deploy.yml', inputs })"],
    ['a.js', "actions.createWorkflowDispatch(options);\nlog({ workflow_id: 'other.yml' })"],
    ['a.js', "actions.createWorkflowDispatch({ workflow_id: 'other.yml', ...options })"],
    ['a.js', "actions.createWorkflowDispatch({ owner, repo, ref, workflow_id, ['in' + 'puts']: x })"],
    ['a.rb', "client.workflow_dispatch('o/r', 'deploy.yml', 'main', inputs: x)"],
    ['a.php', "$client->api('repo')->workflows()->dispatches('o', 'r', 'deploy.yml', 'main', $x);"],
    ['a.java', 'repository.getWorkflow("deploy.yml").dispatch("main", inputs);'],
    ['.github/workflows/b.yml', flow('run: gh workflow run\n          deploy.yml -f target="$B"\n')],
    ['.github/workflows/b.yml', flow('run: gh workflow -R ${{ github.repository }} run deploy.yml -f target="$B"\n')],
    ['.github/workflows/b.yml', flow('run: gh workflow -R ${{ inputs.a && inputs.b || github.repository }} run deploy.yml -f target="$B"\n')],
    ['.github/workflows/b.yml', flow('run: curl "$API/repos/o/r/actions/workflows/${{ inputs.file }}/dispatches" -d "$B"\n')],
    ['.github/workflows/b.yml', flow('run: $CMD "target=$B"\n        env:\n          CMD: gh workflow run deploy.yml -f\n')],
    ['.github/workflows/b.yml', flow('run: $CMD -f "target=$B"\n        env:\n          CMD: gh workflow run deploy.yml\n')],
    ['.github/workflows/b.yml', flow('uses: a/retry@v1\n        with:\n          command: gh workflow run deploy.yml -f target="a | $B"\n')],
    ['.github/workflows/b.yml', flow('uses: a/run@v1\n        with:\n          args: workflow run deploy.yml -f target=${{ github.event.comment.body }}\n')],
    ['.github/workflows/b.yml', flow('uses: peter-evans/slash-command-dispatch@v4\n        with:\n          commands: deploy\n          dispatch-type: workflow\n')],
    ['ci/pipeline.yaml', 'command: ["gh", "workflow", "run", "deploy.yml", "-f", "target=$B"]\n'],
    ['ci/pipeline.yaml', 'command:\n  - gh\n  - workflow\n  - run\n  - deploy.yml\n  - -f\n  - target=$B\n'],
  ].filter(([file, text]) => !started(file, text).has(TARGET));
  assert.deepEqual(missed, []);
});

test('a start without inputs, with fixed ones or of something else is not taken for one', () => {
  const taken = [
    ['a.sh', 'gh workflow run deploy.yml'],
    ['a.sh', 'if [ "$A" = "b" ]; then gh workflow run deploy.yml --ref "$REF"; fi'],
    ['a.sh', 'gh workflow run deploy.yml -f target=prod && echo "$B"'],
    ['a.sh', 'gh workflow run deploy.yml -f target="prod eu" | tee "$LOG"'],
    ['a.sh', 'gh workflow run deploy.yml -f target=prod >> "$GITHUB_STEP_SUMMARY" 2>&1'],
    ['a.sh', 'gh workflow run deploy.yml --ref main \\\n  --field target=prod\necho "$B"'],
    ['a.sh', 'gh workflow run other.yml -f target="a | $B"'],
    ['a.sh', 'gh workflow -R "$GITHUB_REPOSITORY" run deploy.yml'],
    ['a.sh', 'gh workflow -R o/r run other.yml -f target="$B"'],
    ['a.sh', 'gh workflow -R "$GITHUB_REPOSITORY" list --json name'],
    ['a.sh', 'gh workflow -R o/r view deploy.yml; ./run "$B"'],
    ['a.sh', 'echo "The workflow run $RUN_ID has ended"'],
    ['a.sh', 'gh run watch "$ID" # of the workflow run'],
    ['a.sh', 'gh api "repos/${GITHUB_REPOSITORY}/dispatches" -f event_type=x'],
    ['a.sh', 'curl -X POST "https://api.github.com/repos/$OWNER/$REPO/dispatches" -d "$X"'],
    ['a.py', 'post("https://api.github.com/repos/%s/dispatches" % repo, json=x)'],
    ['a.js', "app.get('/dispatches', list);"],
    ['a.js', 'const kDispatches = Symbol("dispatches");'],
    ['a.js', 'await github.request("POST /repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches", { workflow_id: "other.yml", inputs: { a } });'],
    ['a.js', 'await planPins(hcl, workflow, run.head_sha, { resolve });'],
    ['a.js', "github.rest.actions.createWorkflowDispatch({ owner, repo, workflow_id: 'deploy.yml', ref: 'main' })"],
    ['.github/workflows/b.yml', flow('run: gh api repos/${{ github.repository }}/dispatches -f event_type=built\n')],
    ['.github/workflows/b.yml', flow('run: gh api "repos/${{github.repository}}/dispatches" -f event_type=${{ github.event.comment.body }}\n')],
    ['.github/workflows/b.yml', flow('run: \'gh workflow run deploy.yml -f target="prod"\'\n')],
    ['.github/workflows/b.yml', flow('run: >-\n          gh workflow run\n          deploy.yml\n          -f target=${{ github.sha }}\n')],
    ['.github/workflows/b.yml', flow('uses: peter-evans/slash-command-dispatch@v4\n        with:\n          commands: deploy\n')],
  ].filter(([file, text]) => started(file, text).has(TARGET));
  assert.deepEqual(taken, []);
});

test('a script in a place that is not scanned can start a workflow too', async (t) => {
  const severity = async (tree, config = {}) => {
    const [found, ...more] = byRule(await scanTree(t, { [TARGET]: DEPLOY, ...tree }, { config }), 'actions/script-injection').filter((finding) => finding.file === TARGET);
    assert.equal(more.length, 0);
    return `${found.severity} ${found.note}`;
  };
  const START = 'gh workflow run deploy.yml -f target="$1"\n';
  for (const file of ['build/go.sh', 'build/ci/go', 'dist/go.js', 'target/go.sh', 'vendor/tools/go.sh', 'coverage/go.py', 'out/go.ps1', 'a/b/dist/c/go.sh']) {
    assert.match(await severity({ [file]: START }), /^critical .*can start this workflow with inputs\.$/, file);
  }
  assert.match(await severity({ 'dist/start.sh': START.replace('deploy.yml', '"$W"') }), /^critical .*whose name is not fixed/);
  // Left out by the settings, or too large for a scan.
  for (const config of [{ exclude: ['scripts/**'] }, { exclude: ['**/go.sh'] }, { include: ['.github/**'] }, { maxFileSize: 1000 }]) {
    assert.match(await severity({ 'scripts/go.sh': `${'# a long comment\n'.repeat(100)}${START}` }, config), /^critical .*scripts\/go\.sh:101 can start/, JSON.stringify(config));
  }
  // A file that only a wildcard names.
  const helper = 'subprocess.run(["gh", "workflow", "run", "deploy.yml", "-f", "target=" + sys.argv[1]])\n';
  const comment = (run) => ({ 'vendor/dispatch.py': helper, '.github/workflows/c.yml': flow(`run: |\n          ${run}`) });
  for (const run of ['python3 vendor/*.py "$BODY"', 'for f in ./vendor/*.py; do "$f" "$BODY"; done', 'vendor/*.py "$BODY"', 'find vendor -name "*.py" -exec python3 {} "$BODY" \\;']) assert.match(await severity(comment(run)), /^critical .*vendor\/dispatch\.py:1 can start/, run);
  assert.match(await severity(comment('echo hi # not vendor/**')), /^warning/);
  // No start, a library that nothing runs, or copies of dependencies.
  const library = 'func (s *ActionsService) CreateWorkflowDispatchEventByID(ctx context.Context) {}\n';
  for (const tree of [{ 'build/go.sh': 'make\n' }, { 'dist/README.md': START }, { 'vendor/github.com/google/go-github/actions_workflows.go': library }, { 'node_modules/x/go.sh': START }, { 'build/a.o': Buffer.concat([Buffer.alloc(9), Buffer.from(START)]) }]) {
    assert.match(await severity(tree), /^warning Only someone/, Object.keys(tree)[0]);
  }
  assert.match(await severity({ 'vendor/tools/go.py': 'run("gh workflow run deploy.yml -f a=" + b)\n', 'Makefile': 'go:\n\tpython vendor/tools/go.py\n' }), /^critical/);
});

test('a file that is too large is not read into memory', async (t) => {
  const start = 'gh workflow run deploy.yml -f target="$1"\n';
  const root = await makeTree(t, { 'build/a.sh': start, 'build/b.log': 'a line of a log\n'.repeat(600), 'build/c.bin': Buffer.alloc(9000) });
  const sizes = [];
  const open = fs.open;
  t.mock.method(fs, 'open', async (...args) => {
    const handle = await open.apply(fs, args);
    const { read, readFile } = handle;
    handle.read = (buffer, ...more) => { sizes.push(buffer.length); return read.call(handle, buffer, ...more); };
    handle.readFile = async (...more) => { const text = await readFile.apply(handle, more); sizes.push(text.length); return text; };
    return handle;
  });
  const search = (maxBytes) => findUnscannedStarts([{ relative: 'build', absolute: path.join(root, 'build'), isDirectory: true }], { maxBytes });
  const small = await search(5000);
  assert.equal(small.complete, false);
  assert.ok(Math.max(...sizes) <= 4096, String(sizes));
  // Zeros are no text, whatever their number is, and do not count.
  const enough = await search(9700);
  assert.deepEqual([enough.complete, enough.files.map((file) => file.path)], [true, ['build/a.sh']]);
});
