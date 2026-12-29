import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/outputs.yml';
const RULE = 'actions/expression-dataflow';

test('actions/expression-dataflow reports untrusted step output interpolated in a later step', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  run:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - run: echo ${{ steps.t.outputs.body }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 11);
  assert.match(findings[0].message, /steps\.t\.outputs\.body/);
  assert.equal(byRule(result, 'actions/script-injection').length, 0);

  const kinds = findings[0].related.map((entry) => entry.kind);
  assert.ok(kinds.includes('actions/env-assignment'));
  assert.ok(kinds.includes('actions/output-write'));
  assert.ok(kinds.includes('actions/unsafe-use'));
  assert.equal(findings[0].related.find((entry) => entry.kind === 'actions/env-assignment').line, 9);
  assert.equal(findings[0].related.find((entry) => entry.kind === 'actions/output-write').line, 10);
});

test('actions/expression-dataflow reports untrusted value forwarded through job outputs and needs', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  prepare:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      body: ${{ steps.t.outputs.body }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '  use:',
    '    needs: prepare',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo ${{ needs.prepare.outputs.body }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 17);
  assert.match(findings[0].message, /needs\.prepare\.outputs\.body/);

  const kinds = findings[0].related.map((entry) => entry.kind);
  assert.ok(kinds.includes('actions/env-assignment'));
  assert.ok(kinds.includes('actions/output-write'));
  assert.ok(kinds.includes('actions/job-output'));
  assert.ok(kinds.includes('actions/unsafe-use'));
  assert.equal(findings[0].related.find((entry) => entry.kind === 'actions/job-output').line, 7);
});

test('actions/expression-dataflow follows output through consumer env and distinguishes quoted vs unquoted', async (t) => {
  const makeYaml = (consumerRun) => [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.t.outputs.title }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '  b:',
    '    needs: [a]',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - env:',
    '          C: ${{ needs.a.outputs.title }}',
    `        run: ${consumerRun}`,
    '',
  ].join('\n');

  const bad = await scanTree(t, { [WORKFLOW]: makeYaml('echo $C') });
  const badFindings = byRule(bad, RULE);
  assert.equal(badFindings.length, 1);
  assert.equal(badFindings[0].line, 19);
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/output-write'));
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/job-output'));
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/env-assignment' && entry.line === 11));
  assert.ok(badFindings[0].related.some((entry) => entry.kind === 'actions/env-assignment' && entry.line === 18));

  const clean = await scanTree(t, { [WORKFLOW]: makeYaml('echo "$C"') });
  assert.equal(byRule(clean, RULE).length, 0);
});

test('actions/expression-dataflow handles printf, local copies, unquoted/braced targets and bracket syntax', async (t) => {
  const scripts = [
    'printf \'body=%s\\n\' "$B" >> "$GITHUB_OUTPUT"',
    'printf \'%s=%s\\n\' body "$B" >> "$GITHUB_OUTPUT"',
    'X="$B"\necho "body=$X" >> "$GITHUB_OUTPUT"',
    'echo "body=$B" >> $GITHUB_OUTPUT',
    'echo "body=$B" > ${GITHUB_OUTPUT}',
  ];

  for (const script of scripts) {
    const yaml = [
      'on: pull_request',
      'permissions: {}',
      'jobs:',
      '  a:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - id: t',
      '        env:',
      '          B: ${{ github.event.pull_request.title }}',
      '        run: |',
      ...script.split('\n').map((line) => `          ${line}`),
      "      - run: echo ${{ steps['T'].outputs['Body'] }}",
      '',
    ].join('\n');

    const result = await scanTree(t, { [WORKFLOW]: yaml });
    assert.equal(byRule(result, RULE).length, 1, script);
  }
});

test('actions/expression-dataflow follows multi-step and multi-job output chains out of order', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  consume:',
    '    needs: middle',
    '    runs-on: ubuntu-latest',
    '    steps:',
    "      - run: echo ${{ needs['Middle'].outputs['Title'] }}",
    '  middle:',
    '    needs: first',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.fwd.outputs.title }}',
    '    steps:',
    '      - id: fwd',
    '        env:',
    '          M: ${{ needs.first.outputs.title }}',
    '        run: echo "title=$M" >> "$GITHUB_OUTPUT"',
    '  first:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      title: ${{ steps.t.outputs.title }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 8);
});

test('actions/expression-dataflow tracks direct untrusted expression written to GITHUB_OUTPUT without double-counting', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        run: echo "title=${{ github.event.pull_request.title }}" >> "$GITHUB_OUTPUT"',
    '      - run: echo ${{ steps.t.outputs.title }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 9);
  assert.ok(findings[0].related.some((entry) => entry.kind === 'actions/untrusted-input'));
  assert.ok(findings[0].related.some((entry) => entry.kind === 'actions/output-write'));
});

test('actions/expression-dataflow keeps constants, SHAs, safe siblings and boolean checks clean', async (t) => {
  const cleanYaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      sha: ${{ steps.s.outputs.sha }}',
    '      const: ${{ steps.s.outputs.const }}',
    '      gitsha: ${{ steps.s.outputs.gitsha }}',
    '    steps:',
    '      - id: s',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          echo "const=hello" >> "$GITHUB_OUTPUT"',
    '          echo "sha=${{ github.sha }}" >> "$GITHUB_OUTPUT"',
    '          echo "gitsha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"',
    '          printf \'pconst=%s\\n\' "fixed" >> "$GITHUB_OUTPUT"',
    '          echo "bad=$B" >> "$GITHUB_OUTPUT"',
    '          echo "other=$B" >> /tmp/not-output',
    "          echo \"quoted=$B\" >> '$GITHUB_OUTPUT'",
    '          # echo "commented=$B" >> "$GITHUB_OUTPUT"',
    '          X="$B"',
    '          X="safe"',
    '          echo "reset=$X" >> "$GITHUB_OUTPUT"',
    '          echo "flag=${{ contains(github.event.pull_request.title, \'x\') }}" >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          echo ${{ steps.s.outputs.const }}',
    '          echo ${{ steps.s.outputs.sha }}',
    '          echo ${{ steps.s.outputs.gitsha }}',
    '          echo ${{ steps.s.outputs.pconst }}',
    '          echo ${{ steps.s.outputs.other }}',
    '          echo ${{ steps.s.outputs.quoted }}',
    '          echo ${{ steps.s.outputs.commented }}',
    '          echo ${{ steps.s.outputs.reset }}',
    '          echo ${{ steps.s.outputs.flag }}',
    "          echo ${{ contains(steps.s.outputs.bad, 'x') }}",
    "          echo ${{ steps.s.outputs.bad == 'ok' }}",
    '  b:',
    '    needs: a',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: |',
    '          echo ${{ needs.a.outputs.sha }}',
    '          echo ${{ needs.a.outputs.const }}',
    '          echo ${{ needs.a.outputs.gitsha }}',
    '  unrelated:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo ${{ needs.a.outputs.bad }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: cleanYaml });
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/expression-dataflow terminates cleanly on circular needs graphs', async (t) => {
  const pureCycle = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    needs: b',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      x: ${{ needs.b.outputs.y }}',
    '    steps:',
    '      - run: echo ${{ needs.b.outputs.y }}',
    '  b:',
    '    needs: a',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      y: ${{ needs.a.outputs.x }}',
    '    steps:',
    '      - run: echo ${{ needs.a.outputs.x }}',
    '',
  ].join('\n');

  const pureResult = await scanTree(t, { [WORKFLOW]: pureCycle });
  assert.equal(byRule(pureResult, RULE).length, 0);

  const taintedCycle = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    needs: b',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      x: ${{ steps.t.outputs.x }}',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: echo "x=$T" >> "$GITHUB_OUTPUT"',
    '      - run: echo ${{ needs.b.outputs.y }}',
    '  b:',
    '    needs: a',
    '    runs-on: ubuntu-latest',
    '    outputs:',
    '      y: ${{ needs.a.outputs.x }}',
    '    steps:',
    '      - run: echo ok',
    '',
  ].join('\n');

  // GitHub does not run a workflow with such a circle, so no job in it gets a finding.
  const useInB = taintedCycle.replace('echo ok', 'echo ${{ needs.a.outputs.x }}');
  assert.equal(byRule(await scanTree(t, { [WORKFLOW]: useInB }), RULE).length, 0);
  const taintedResult = await scanTree(t, { [WORKFLOW]: taintedCycle });
  assert.equal(byRule(taintedResult, RULE).length, 0);
  assert.deepEqual(taintedResult.diagnostics.map((entry) => entry.code), ['workflow-circular-needs']);
});

test('actions/expression-dataflow reads here-documents and groups, and ignores single-line comments', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          T: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          echo "direct=$T" >> "$GITHUB_OUTPUT"',
    '          cat <<EOF >> "$GITHUB_OUTPUT"',
    '          heredoc=$T',
    '          EOF',
    '          { echo "grouped=$T"; } >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          # echo ${{ steps.t.outputs.direct }}',
    '          echo ${{ steps.t.outputs.heredoc }}',
    '          echo ${{ steps.t.outputs.grouped }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.deepEqual(byRule(result, RULE).map((finding) => finding.line), [18, 19]);
});

test('actions/expression-dataflow reports multiline tainted output even inside a comment line', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          # echo ${{ steps.t.outputs.body }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, RULE).length, 1);
});

test('actions/expression-dataflow follows step outputs in composite actions and is deterministic', async (t) => {
  const action = [
    'name: demo',
    'runs:',
    '  using: composite',
    '  steps:',
    '    - id: t',
    '      shell: bash',
    '      env:',
    '        T: ${{ github.event.pull_request.title }}',
    '      run: echo "title=$T" >> "$GITHUB_OUTPUT"',
    '    - shell: bash',
    '      run: echo ${{ steps.t.outputs.title }}',
    '',
  ].join('\n');

  const first = byRule(await scanTree(t, { 'action.yml': action }), RULE);
  const second = byRule(await scanTree(t, { 'action.yml': action }), RULE);
  assert.equal(first.length, 1);
  assert.equal(first[0].line, 11);
  assert.deepEqual(first, second);
});

test('actions/expression-dataflow preserves taint on += appends and inside compound blocks', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          X="$B"',
    '          X+="safe"',
    '          echo "app=$X" >> "$GITHUB_OUTPUT"',
    '          echo "kept=$B" >> "$GITHUB_OUTPUT"',
    '          if false; then',
    '            echo "kept=safe" > "$GITHUB_OUTPUT"',
    '          fi',
    '      - run: |',
    '          echo ${{ steps.t.outputs.app }}',
    '          echo ${{ steps.t.outputs.kept }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, RULE).length, 2);
});

test('actions/expression-dataflow does not double-report combined expressions owned by script-injection', async (t) => {
  const yaml = [
    'on: issue_comment',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.comment.body }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - run: echo "${{ steps.t.outputs.body || github.event.comment.body }}"',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/expression-dataflow masks heredoc bodies and distinguishes stdout from stderr redirections', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: doc',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    "          cat <<'EOF' > example.sh",
    '          echo "body=$B" >> "$GITHUB_OUTPUT"',
    '          EOF',
    '          echo "real=$B" >> "$GITHUB_OUTPUT"',
    "          cat <<'EOF' > other.sh",
    '          echo "real=safe" > "$GITHUB_OUTPUT"',
    '          EOF',
    '          echo "err=$B" 2>> "$GITHUB_OUTPUT"',
    '          echo "out=$B" 1>> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          echo ${{ steps.doc.outputs.body }}',
    '          echo ${{ steps.doc.outputs.err }}',
    '          echo ${{ steps.doc.outputs.real }}',
    '          echo ${{ steps.doc.outputs.out }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 2);
  assert.match(findings[0].message, /steps\.doc\.outputs\.real/);
  assert.match(findings[1].message, /steps\.doc\.outputs\.out/);
});

test('actions/expression-dataflow handles printf width/precision, format reuse and multiline keys', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          printf \'prec=%.*s\\n\' 100 "$B" >> "$GITHUB_OUTPUT"',
    '          printf \'%s\\n\' "safe=1" "reused=$B" >> "$GITHUB_OUTPUT"',
    '          printf \'first=1\\nsecond=%s\\n\' "$B" >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          echo ${{ steps.t.outputs.safe }}',
    '          echo ${{ steps.t.outputs.first }}',
    '          echo ${{ steps.t.outputs.prec }}',
    '          echo ${{ steps.t.outputs.reused }}',
    '          echo ${{ steps.t.outputs.second }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 3);
  assert.match(findings[0].message, /steps\.t\.outputs\.prec/);
  assert.match(findings[1].message, /steps\.t\.outputs\.reused/);
  assert.match(findings[2].message, /steps\.t\.outputs\.second/);
});

test('actions/expression-dataflow terminates on deeply nested and wide expressions', async (t) => {
  const deep = `${'f('.repeat(40)}steps.t.outputs.body${')'.repeat(40)}`;
  const wide3200 = `format(${Array.from({ length: 3200 }, () => "'x'").join(', ')})`;
  const wide800 = `format(${Array.from({ length: 800 }, () => "'x'").join(', ')})`;
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    `      - run: echo \${{ ${deep} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide3200} }}`,
    `      - run: echo \${{ ${wide800} }}`,
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: yaml });
  assert.deepEqual(byRule(result, RULE).map((finding) => finding.line), [11]);
});

test('actions/expression-dataflow propagates across an 8-job chain with large scripts without hitting work limits', async (t) => {
  const lines = ['on: pull_request', 'permissions: {}', 'jobs:'];
  const filler = Array.from({ length: 80 }, (_, index) => `          echo "ok-${index}"`);
  for (let jobIndex = 0; jobIndex < 8; jobIndex += 1) {
    lines.push(`  j${jobIndex}:`);
    if (jobIndex > 0) lines.push(`    needs: j${jobIndex - 1}`);
    lines.push('    runs-on: ubuntu-latest');
    if (jobIndex < 7) {
      lines.push('    outputs:');
      lines.push('      body: ${{ steps.s.outputs.body }}');
    }
    lines.push('    steps:');
    lines.push('      - id: s');
    lines.push('        env:');
    lines.push(
      jobIndex === 0
        ? '          B: ${{ github.event.pull_request.title }}'
        : `          B: \${{ needs.j${jobIndex - 1}.outputs.body }}`,
    );
    if (jobIndex < 7) {
      lines.push('        run: |');
      lines.push(...filler);
      lines.push('          echo "body=$B" >> "$GITHUB_OUTPUT"');
    } else {
      lines.push('        run: echo $B');
    }
  }
  lines.push('');

  const result = await scanTree(t, { [WORKFLOW]: lines.join('\n') });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(result.diagnostics.filter((entry) => entry.code === 'workflow-output-work-limit').length, 0);
  assert.equal(result.diagnostics.filter((entry) => entry.code === 'shell-parser-work-limit').length, 0);
});

test('actions/expression-dataflow follows many outputs and says when the scripts are too long', async (t) => {
  const writes = Array.from({ length: 520 }, (_, index) => `          echo "k${index}=$B" >> "$GITHUB_OUTPUT"`);
  const makeYaml = (filler) => [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    ...writes,
    `          echo ${filler}`,
    '      - run: echo ${{ steps.t.outputs.k519 }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: makeYaml('ok') });
  assert.equal(byRule(result, RULE).length, 1);
  assert.equal(result.diagnostics.length, 0);

  const long = await scanTree(t, { [WORKFLOW]: makeYaml('ok '.repeat(20_000)) });
  assert.equal(byRule(long, RULE).length, 0);
  const limited = long.diagnostics.find((entry) => entry.code === 'workflow-output-work-limit');
  assert.equal(limited?.message, 'the scripts that write step outputs are too long together; the outputs of later steps were not followed');
});

test('actions/expression-dataflow handles arithmetic bitshifts, ANSI-C quoting and nested compound branches', async (t) => {
  const arithYaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.event.pull_request.title }}',
    '        run: |',
    '          n=$((1 << 2))',
    '          (( m = 1 << 3 ))',
    '          if (( 1 << 2 )); then',
    '            echo ok',
    '          fi',
    '          while (( 0 << 1 )); do',
    '            echo never',
    '          done',
    "          msg=$'it\\'s'",
    "          cat <<EOF > doc.txt",
    '          echo "fake=$B" >> "$GITHUB_OUTPUT"',
    '          EOF',
    '          echo "real=$B" >> "$GITHUB_OUTPUT"',
    '          if false; then if true; then',
    '            echo ok',
    '          fi',
    '            echo "real=safe" > "$GITHUB_OUTPUT"',
    '          fi',
    '          echo "kept2=$B" >> "$GITHUB_OUTPUT"',
    '          if true; then',
    '            echo ok',
    '          else if true; then',
    '            echo inner',
    '          fi',
    '            echo "kept2=safe" > "$GITHUB_OUTPUT"',
    '          fi',
    '      - run: |',
    '          echo ${{ steps.t.outputs.fake }}',
    '          echo ${{ steps.t.outputs.real }}',
    '          echo ${{ steps.t.outputs.kept2 }}',
    '',
  ].join('\n');

  const result = await scanTree(t, { [WORKFLOW]: arithYaml });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 2);
  assert.match(findings[0].message, /steps\.t\.outputs\.real/);
  assert.match(findings[1].message, /steps\.t\.outputs\.kept2/);
});

/** The outputs of one script that reach a later script, with `$B` as the untrusted value. */
async function reached(t, script, { value = '${{ github.event.pull_request.title }}', on = 'pull_request', keys = ['k', 'other'], shell = 'bash' } = {}) {
  const yaml = [
    `on: ${on}`,
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    `        shell: ${shell}`,
    '        env:',
    `          B: ${value}`,
    '        run: |',
    ...script.split('\n').map((line) => `          ${line}`),
    ...keys.map((key) => `      - run: 'echo \${{ steps.t.outputs.${key} }}'`),
    '',
  ].join('\n');
  const result = await scanTree(t, { [WORKFLOW]: yaml });
  const messages = byRule(result, RULE).filter((finding) => finding.message.includes('steps.t.outputs')).map((finding) => finding.message);
  return { result, found: keys.filter((key) => messages.some((message) => message.includes(`steps.t.outputs.${key}"`))).join(' ') };
}

/** Each entry has a script and the names of the outputs that hold the untrusted value behind it. */
async function check(t, cases, options) {
  for (const [script, expected] of cases) assert.equal((await reached(t, script, options)).found, expected, script);
}

const OUT = '>> "$GITHUB_OUTPUT"';

test('actions/expression-dataflow reads values of several lines between a delimiter', async (t) => {
  await check(t, [
    [`echo "k<<EOF" ${OUT}\necho "line $B" ${OUT}\necho "EOF" ${OUT}`, 'k'],
    [`{\n  echo 'k<<EOF'\n  echo "$B"\n  echo EOF\n} ${OUT}`, 'k'],
    [`D=$(openssl rand -hex 8)\necho "k<<$D" ${OUT}\necho "$B" ${OUT}\necho "$D" ${OUT}`, 'k'],
    [`D=$(uuidgen)\nprintf '%s\\n' "k<<ghadelimiter_$D" "$B" "ghadelimiter_$D" | tee -a "$GITHUB_OUTPUT"`, 'k'],
    [`cat <<TEXT ${OUT}\nk<<EOF\n$B\nEOF\nother=done\nTEXT`, 'k'],
    // The value stands behind the end of the block, in a block of another key, or nowhere.
    [`echo "k<<EOF" ${OUT}\necho "fixed" ${OUT}\necho "EOF" ${OUT}\necho "other=$B" ${OUT}`, 'other'],
    [`echo "k<<EOF" ${OUT}\necho "other=$B" ${OUT}\necho "EOF" ${OUT}`, 'k'],
    [`echo "k<<EOF" ${OUT}\ngit log -1 --format=%h ${OUT}\necho "EOF" ${OUT}\necho "$B"`, ''],
    // The runner refuses a block without an end.
    [`echo "k<<EOF" ${OUT}\necho "$B" ${OUT}`, ''],
  ]);
});

test('actions/expression-dataflow keeps checksums, counts, numbers and slugs clean', async (t) => {
  await check(t, [
    [`echo "k=$(echo -n "$B" | sha256sum | cut -d' ' -f1)" ${OUT}`, ''],
    [`echo "k=$(echo "$B" | md5sum | awk '{print $1}')" ${OUT}`, ''],
    [`cat <<TEXT ${OUT}\nk=$(echo "$B" | sha256sum | cut -c1-8)\nother=$(echo "$B")\nTEXT`, 'other'],
    [`echo "k=$(echo "$B" | wc -c)" ${OUT}\necho "other=$(echo "$B" | grep -c fix)" ${OUT}`, ''],
    [`echo "k=$(echo "$B" | cut -d' ' -f1)" ${OUT}`, 'k'],
    [`echo "k=$(echo "$B" | grep fix)" ${OUT}`, 'k'],
    [`echo "k=$(echo "$B" | sha256sum; echo "$B")" ${OUT}`, 'k'],
    ...['d', 'i', 'u', 'x', 'o', 'c'].map((letter) => [`printf 'k=%${letter}\\nother=%s\\n' "$B" "$B" ${OUT}`, 'other']),
    [`echo "k=$(echo "$B" | sed 's/[^a-zA-Z0-9]/-/g' | cut -c1-40)" ${OUT}`, ''],
    [`echo "k=$(echo "$B" | tr -cd 'a-z0-9-')" ${OUT}\necho "other=\${B//[^a-zA-Z0-9]/-}" ${OUT}`, ''],
    [`echo "k=$(echo "$B" | grep -oE '[0-9]+' | head -n 1)" ${OUT}`, ''],
    [`echo "k=$(echo "$B" | sed 's/[^a-z0-9;]/-/g')" ${OUT}\necho "other=$(echo "$B" | tr -d ';')" ${OUT}`, 'k other'],
    [`echo "k=$(echo "$B" | sed 's/[^a-z]/-/')" ${OUT}\necho "other=\${B/[^a-z]/-}" ${OUT}`, 'k other'],
    [`echo "k=$(echo "$B" | grep -oE '[0-9]+.*')" ${OUT}`, 'k'],
    // Nothing is known about what this program prints.
    [`echo "k=$(./next-version "$B")" ${OUT}`, ''],
  ]);
});

test('actions/expression-dataflow knows which write to a key counts', async (t) => {
  await check(t, [
    [`echo "k=$B" ${OUT}\necho "k=safe" ${OUT}`, ''],
    [`echo "k=safe" ${OUT}\necho "k=$B" ${OUT}`, 'k'],
    [`echo "k=$B" ${OUT}\nif [ -n "$X" ]; then echo "k=safe" ${OUT}; fi`, 'k'],
    [`echo "k=$B" ${OUT}\n[ -n "$X" ] && echo "k=safe" ${OUT}`, 'k'],
    [`if [ -n "$X" ]; then\n  echo "k=$B" ${OUT}\n  echo "k=safe" ${OUT}\nfi`, ''],
    [`case "$X" in\n  1) echo "k=$B" ${OUT} ;;\n  *) echo "k=safe" ${OUT} ;;\nesac`, 'k'],
    [`echo "k=$B" ${OUT}\nexit 0\necho "k=safe" ${OUT}`, 'k'],
    [`echo "k=$B" ${OUT}\n[ -n "$X" ] && exit 0\necho "k=safe" ${OUT}`, 'k'],
    [`echo "k=$B" ${OUT}\n[ -n "$X" ] && exit 1\necho "k=safe" ${OUT}`, ''],
    // A single > empties what the step wrote before.
    [`echo "k=$B" ${OUT}\necho "other=safe" > "$GITHUB_OUTPUT"`, ''],
    [`echo "k=$B" ${OUT}\necho "other=$B" | tee "$GITHUB_OUTPUT"`, 'other'],
    [`echo "k=$B" ${OUT}\n[ -n "$X" ] && echo "other=safe" > "$GITHUB_OUTPUT"`, 'k'],
    [`echo "k=$B" ${OUT}\necho "other=safe" > other.txt`, 'k'],
  ]);
});

test('actions/expression-dataflow reads redirections, groups, functions and names like the shell', async (t) => {
  await check(t, [
    ['echo "k=$B" 1<> "$GITHUB_OUTPUT"', 'k'],
    ['echo "k=$B" <> "$GITHUB_OUTPUT"', ''],
    [`LINE="k=$B"\necho "$LINE" ${OUT}`, 'k'],
    [`LINE="k=\${{ github.event.pull_request.title }}"\necho "$LINE" ${OUT}`, 'k'],
    [`KEY=k\necho "$KEY=$B" ${OUT}`, 'k'],
    ['OUT="$GITHUB_OUTPUT"\necho "k=$B" >> "$OUT"', 'k'],
    ['exec 3>> "$GITHUB_OUTPUT"\necho "k=$B" >&3\necho "other=$B" >&2', 'k'],
    [`echo "k=$B" > part.txt\necho "other=1" >> part.txt\ncat part.txt ${OUT}`, 'k'],
    [`{ echo "k=$B"; echo "other=1"; } | tee -a "$GITHUB_OUTPUT"`, 'k'],
    [`set_output() { echo "$1=$2" ${OUT}; }\nset_output k "$B"\nset_output other fixed`, 'k'],
    [`set_output() { echo "$1=$2" ${OUT}; }\nset_output other "$B" > /dev/null`, 'other'],
    [`never() { echo "k=$B" ${OUT}; }`, ''],
    [`while read -r line; do echo "k=$line" ${OUT}; done <<< "$B"`, 'k'],
    [`for i in 1 2; do\n  echo "k=$X" ${OUT}\n  echo "other=$Y" ${OUT}\n  X="$B"\n  Y=fixed\ndone`, 'k'],
    [`for i in 1 2; do\n  echo "k=$X" ${OUT}\n  read -r X <<< "$B"\ndone`, 'k'],
    [`X="$B"\nif [ -n "$C" ]; then X=fixed; fi\necho "k=$X" ${OUT}`, 'k'],
    [`if [ "$B" = yes ]; then X=1; else X=2; fi\necho "k=$X" ${OUT}`, ''],
    [`echo "k=$B" >> "$GITHUB_ENV"\necho "other=$B" >> "$GITHUB_STEP_SUMMARY"`, ''],
    ['echo "k=${{ github.event.pull_request.title }}" >> ${{ github.output }}', 'k'],
  ]);
  assert.equal((await reached(t, '"k=$env:B" >> $env:GITHUB_OUTPUT', { shell: 'pwsh' })).found, '');
});

test('actions/expression-dataflow says where the value of an output came from', async (t) => {
  const { result } = await reached(t, `X="$B"\necho "k=$X" ${OUT}`, { keys: ['k'] });
  const [finding] = byRule(result, RULE);
  assert.match(finding.message, /^Untrusted output "steps\.t\.outputs\.k" is interpolated directly into a shell script\. /);
  assert.match(finding.message, /holds "\$\{\{ github\.event\.pull_request\.title \}\}", which line 13 writes to GITHUB_OUTPUT\./);

  const yaml = (use) => [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    '          B: ${{ github.head_ref }}',
    '        run: echo "k=$B" >> "$GITHUB_OUTPUT"',
    '      - env:',
    '          C: ${{ steps.t.outputs.k }}',
    '          D: ${{ github.head_ref }}',
    `        run: ${use}`,
    '',
  ].join('\n');
  const [through] = byRule(await scanTree(t, { [WORKFLOW]: yaml('echo $C') }), RULE);
  assert.match(through.message, /"C" assigned from an untrusted output/);
  assert.match(through.message, /holds "\$\{\{ github\.head_ref \}\}", which line 10 writes to GITHUB_OUTPUT/);
  const [plain] = byRule(await scanTree(t, { [WORKFLOW]: yaml('echo $D') }), RULE);
  assert.match(plain.message, /"D" assigned from an untrusted GitHub event expression/);
  assert.doesNotMatch(plain.message, /output/i);
});

test('actions/expression-dataflow treats an output like the value in it', async (t) => {
  const inputs = '{workflow_dispatch: {inputs: {name: {type: string}, flag: {type: boolean}}}}';
  const script = `echo "k=$B" ${OUT}`;
  const byHand = await reached(t, script, { on: inputs, value: '${{ inputs.name }}' });
  assert.deepEqual(byRule(byHand.result, RULE).map((finding) => finding.severity), ['warning']);
  assert.equal((await reached(t, script, { on: inputs, value: '${{ inputs.flag }}' })).found, '');
  assert.equal((await reached(t, script, { value: '${{ github.event.pull_request.number }}' })).found, '');
  assert.deepEqual(byRule((await reached(t, script)).result, RULE).map((finding) => finding.severity), ['error']);
});

test('actions/expression-dataflow reports a comment line with a multi-line output beside a single-line value', async (t) => {
  const yaml = (field) => [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - id: t',
    '        env:',
    `          B: \${{ github.event.pull_request.${field} }}`,
    '        run: echo "body=$B" >> "$GITHUB_OUTPUT"',
    '      - run: |',
    '          # echo ${{ steps.t.outputs.body }}',
    '          # echo ${{ steps.t.outputs.body || github.event.pull_request.title }}',
    '',
  ].join('\n');
  const lines = async (field) => byRule(await scanTree(t, { [WORKFLOW]: yaml(field) }), RULE).map((finding) => finding.line);
  assert.deepEqual(await lines('body'), [12, 13]);
  assert.deepEqual(await lines('title'), []);
});

test('actions/expression-dataflow does not know an output before the step that writes it', async (t) => {
  const yaml = [
    'on: pull_request',
    'permissions: {}',
    'jobs:',
    '  a:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo ${{ steps.t.outputs.k }}',
    '      - id: t',
    '        env:',
    '          B: ${{ github.head_ref }}',
    '        run: echo "k=$B" >> "$GITHUB_OUTPUT"',
    '      - run: echo ${{ toJSON(steps) }}',
    '',
  ].join('\n');
  assert.deepEqual(byRule(await scanTree(t, { [WORKFLOW]: yaml }), RULE).map((finding) => finding.line), [12]);
});

test('actions/expression-dataflow says when functions are too deep to follow', async (t) => {
  const chain = (depth) => `f0() { echo "k=$B"; }\n${Array.from({ length: depth }, (_, index) => `f${index + 1}() { f${index}; }\n`).join('')}f${depth} ${OUT}`;
  const near = await reached(t, chain(20));
  assert.equal(near.found, 'k');
  assert.equal(near.result.diagnostics.length, 0);
  const deep = await reached(t, chain(60));
  assert.equal(deep.found, '');
  assert.ok(deep.result.diagnostics.some((entry) => entry.code === 'workflow-output-work-limit'));
  // A function that calls itself says nothing new in a later round.
  const itself = await reached(t, `f() { echo "k=$B" ${OUT}; f; }\nf`);
  assert.equal(itself.found, 'k');
  assert.equal(itself.result.diagnostics.length, 0);
});

/** A value of two lines, where the second one is a command that prints a word. */
const TWO_LINES = 'hello\necho came-through';
const LINE_FILTERS = {
  "sed 's/[^a-z0-9 -]/-/g'": null,
  "sed 's/[^a-z0-9]/-/g'": 'echo-came-through',
  "sed -E 's/[^a-z0-9]+/-/g'": 'echo-came-through',
  "grep -oE '[a-z-]+'": 'came-through',
  "grep -o '[a-z]*'": 'through',
};

test('actions/expression-dataflow keeps a value that was cleaned line by line untrusted between delimiters', async (t) => {
  const makeCases = (write) => Object.keys(LINE_FILTERS).map((filter) => `S=$(echo "$B" | ${filter})\n${write}`);
  const blocks = [
    `{\n  echo "k<<EOF"\n  echo "$S"\n  echo "EOF"\n} ${OUT}`,
    `cat <<TEXT ${OUT}\nk<<EOF\n$S\nEOF\nTEXT`,
    `printf 'k<<EOF\\n%s\\nEOF\\n' "$S" ${OUT}`,
  ];
  for (const block of blocks) await check(t, makeCases(block).map((script) => [script, 'k']));
  await check(t, [
    [`echo "k<<EOF" ${OUT}\necho "$B" | sed 's/[^a-z0-9]/-/g' ${OUT}\necho "EOF" ${OUT}`, 'k'],
    // Behind KEY= only the first line counts. The first filter leaves blanks, so it is no slug.
    ...makeCases(`echo "k=$S" ${OUT}`).slice(1).map((script) => [script, '']),
    ...makeCases(`cat <<TEXT ${OUT}\nk=$S\nTEXT`).slice(1).map((script) => [script, '']),
  ]);
});

test('actions/expression-dataflow accepts a cleaned value without line breaks between delimiters', async (t) => {
  const block = (value) => `{\n  echo "k<<EOF"\n  echo "${value}"\n  echo "EOF"\n} ${OUT}`;
  const clean = "sed 's/[^a-z0-9]/-/g'";
  await check(t, [
    [`S=$(echo "$B" | tr -d '\\n' | ${clean})\n${block('$S')}`, ''],
    [`S=$(echo "$B" | ${clean} | tr '\\n' ' ')\n${block('$S')}`, ''],
    [`S=$(echo "$B" | tr -cd 'a-z0-9')\n${block('$S')}`, ''],
    [`S=$(echo "$B" | head -n1 | ${clean})\n${block('$S')}`, ''],
    [`S=$(echo "$B" | grep -oE '[a-z]+' | head -n 1)\n${block('$S')}`, ''],
    [block('${B//[^a-z0-9]/}'), ''],
    [`if [ "$B" = yes ]; then S=yes; else S=no; fi\n${block('$S')}`, ''],
    // These bring the line breaks or the signs back, or take away only one of them.
    [`S=$(echo "$B" | head -n1 | grep -oE '[a-z]+')\n${block('$S')}`, 'k'],
    [`S=$(echo "$B" | tr -cd 'a-z-' | tr '-' '\\n')\n${block('$S')}`, 'k'],
    [`S=$(echo "$B" | tr -cs 'a-z' '-' | sed 's/-/;/g')\necho "k=$S" ${OUT}`, 'k'],
    [`S="\${B//[^a-z0-9]/-}"\necho "k=\${S//-/;}" ${OUT}\necho "other=\${S:0:40}" ${OUT}`, 'k'],
    [`S=$(echo "$B" | head -n1)\n${block('$S')}`, 'k'],
    [`S=$(echo "$B" | ${clean} | head -n 5)\n${block('$S')}`, 'k'],
    // For sed the set also has the backslash itself.
    [`echo "k=$(echo "$B" | sed 's/[^a-z\\-]/-/g')" ${OUT}\necho "other=$(echo "$B" | tr -cd 'a-z\\-')" ${OUT}`, 'k'],
    [`S=$(echo hello; echo "$B" | tr -cd 'a-z')\n${block('$S')}`, 'k'],
    // At the start of a later line one word is enough.
    [`S=$(echo "$B" | tr -cd 'a-z')\n${block('hello\n$S')}`, 'k'],
    [`S=$(echo "$B" | tr -cd 'a-z')\n${block('hello\nname: $S')}`, ''],
  ]);
});

test('real bash runs a line of a value that was cleaned line by line', { skip: process.platform === 'win32' }, () => {
  const run = (script, env) => spawnSync('bash', ['--noprofile', '--norc', '-c', script], { encoding: 'utf8', env: { ...process.env, ...env } }).stdout;
  for (const [filter, name] of Object.entries(LINE_FILTERS)) {
    const value = run(`echo "$B" | ${filter}`, { B: TWO_LINES }).trimEnd();
    // The word is a function here, so that only an invented command can run.
    const start = name === null ? '' : `${name}() { builtin echo came-through; }\n`;
    assert.match(run(`${start}command_not_found_handle() { :; }\nprintf '%s\\n' ${value}`, {}), /came-through/, filter);
  }
  for (const filter of ["tr -cd 'a-z'", "tr -d '\\n' | sed 's/[^a-z]/-/g'", "head -n1 | sed 's/[^a-z]/-/g'", "sed 's/[^a-z]/-/g' | tr '\\n' ' '"]) {
    assert.equal(run(`echo "$B" | ${filter}`, { B: TWO_LINES }).trimEnd().split('\n').length, 1, filter);
  }
  assert.doesNotMatch(run('echo "${B//[^a-z0-9]/}"', { B: TWO_LINES }).trimEnd(), /\n/);
});

const GUARD = (test) => `${test}\necho "k=$B" ${OUT}`;
/** Tests of the whole value that stop the step, so that only plain text is written. */
const SURE_GUARDS = [
  `if [[ "$B" =~ ^[0-9.]+$ ]]; then\n  echo "k=$B" ${OUT}\nelse\n  exit 1\nfi`,
  `re='^[0-9]+\\.[0-9]+\\.[0-9]+(-[a-zA-Z0-9.-]+)?$'\nV="$B"\nif [[ "$V" =~ $re ]]; then\n  echo "k=$V" ${OUT}\nelse\n  echo "bad: $V"\n  exit 1\nfi`,
  `if [[ ! "$B" =~ ^v?[0-9]+\\.[0-9]+$ ]]; then\n  echo "bad"\n  exit 1\nfi\necho "k=\${B#v}" ${OUT}`,
  GUARD('[[ "$B" =~ ^[a-z0-9-]+$ ]] || { echo bad >&2; exit 1; }'),
  `[[ "$B" =~ ^[a-z0-9-]+$ ]] || exit 1\nX="$B"\necho "k=$X" ${OUT}`,
  `[[ "$B" =~ ^[a-z0-9-]+$ ]] || exit 1\nX="$(echo "$B" | cut -c1-20)"\necho "k=$X" ${OUT}`,
  GUARD('if ! [[ $B =~ ^(major|minor|1.2|abc)$ ]]; then exit 1; fi').replace('1.2', '1\\.2'),
  `check() { [[ "$1" =~ ^[a-z]+$ ]] || return 1; echo "k=$1" ${OUT}; }\ncheck "$B"`,
  `[[ "$B" =~ ^[a-z0-9.]+$ ]] || exit 1\n{\n  echo "k<<EOF"\n  echo "$B"\n  echo EOF\n} ${OUT}`,
];
/** Tests that let more through, or that do not surely stop the step. */
const UNSURE_GUARDS = [
  ...['^[0-9.]+', '[0-9.]+$', '^[0-9]+|[a-z]+$', '^[0-9]+.*$', '^[^a-z]+$', '^[a-z\\ ]+$', '^[a-z\\;]+$', '^[a-z]+[^0-9]$', '^(.+)$', '^[+-z]+$'].map((pattern) => `if [[ "$B" =~ ${pattern} ]]; then echo "k=$B" ${OUT}; fi`),
  GUARD('if [[ ! "$B" =~ ^[a-z]+$ ]]; then echo bad; fi'),
  GUARD('[[ "$B" =~ ^[a-z]+$ ]] || ( exit 1 )'),
  GUARD('( [[ "$B" =~ ^[a-z]+$ ]] || exit 1 )'),
  GUARD('X=$([[ "$B" =~ ^[a-z]+$ ]] || exit 1)'),
  GUARD('[[ "$B" =~ ^[a-z]+$ ]] || exit 1 | cat'),
  GUARD('[[ "$B" =~ ^[a-z]+$ ]] || exit 1 &\nwait'),
  GUARD('{ [[ "$B" =~ ^[a-z]+$ ]] || exit 1; } | cat'),
  GUARD('[[ "$B" =~ ^[a-z]+$ ]] || return 1'),
  GUARD('[[ "$B" =~ ^[a-z]+$ ]] || echo bad'),
  GUARD('[[ "$B" =~ ^[a-z]+$ ]]'),
  GUARD('check() { [[ "$1" =~ ^[a-z]+$ ]] || return 1; }\ncheck "$B"'),
  GUARD('if [ -n "$C" ]; then [[ "$B" =~ ^[a-z]+$ ]] || exit 1; fi'),
  `if [[ "$B" =~ ^[a-z]+$ ]]; then echo ok; else echo "k=$B" ${OUT}; fi`,
  `V=a\n[[ "$V" =~ ^[a-z]+$ ]] || exit 1\nV="$B"\necho "k=$V" ${OUT}`,
  // grep looks at each line, and one good line is enough.
  GUARD("echo \"$B\" | grep -Eq '^[a-z]+$' || exit 1").replace('echo "k=$B"', 'printf "k<<EOF\\n%s\\nEOF\\n" "$B"'),
  GUARD('[[ "$B" == [a-z]* ]] || exit 1'),
  GUARD('[[ "$X" =~ ^[a-z]*$ ]] || exit 1'),
  // The pattern is another one, or text and no pattern.
  GUARD("re='^[a-z]+$'\n[ -z \"$C\" ] && re='.*'\n[[ \"$B\" =~ $re ]] || exit 1"),
  GUARD("re='.*'\n[ -n \"$C\" ] && re='^[a-z]+$'\n[[ \"$B\" =~ $re ]] || exit 1"),
  GUARD('re=^[0-9]+.*$\n[[ "$B" =~ $re ]] || exit 1'),
];

test('actions/expression-dataflow accepts a value that a strict pattern let through', async (t) => {
  await check(t, SURE_GUARDS.map((script) => [script, '']));
  await check(t, UNSURE_GUARDS.map((script) => [script, 'k']));
  // The pattern says nothing about another name, and at the start of a later line one word is enough.
  await check(t, [
    [`[[ "$B" =~ ^[a-z]+$ ]] || exit 1\necho "k=$B" ${OUT}\necho "other=\${{ github.head_ref }}" ${OUT}`, 'other'],
    [`[[ "$B" =~ ^[a-z]+$ ]] || exit 1\nprintf 'k<<EOF\\nhello\\n%s\\nEOF\\n' "$B" ${OUT}`, 'k'],
    // Here bash lets nothing else through, but the reader does not try to be sure.
    [GUARD('[[ "$B" =~ ^[a-z\\-]+$ ]] || exit 1'), 'k'],
    [`[[ "$B" =~ ^[a-z]+$ ]] || exit 1\neval "$C"\necho "k=$B" ${OUT}`, 'k'],
    [`[ -n "$C" ] && re='^[a-z]+$'\n[[ "$B" =~ $re ]] || exit 1\necho "k=$B" ${OUT}`, 'k'],
  ]);
  // Only bash is known to read ^ and $ as the ends of the whole text.
  assert.equal((await reached(t, SURE_GUARDS[0], { shell: 'zsh {0}' })).found, 'k');
});

test('real bash agrees on what a strict pattern lets through', { skip: process.platform === 'win32' }, async (t) => {
  const { mkdtemp, readFile, rm, writeFile } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const folder = await mkdtemp(join(tmpdir(), 'sentinel-guards-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const values = ['1.2.3', 'v1.2', 'abc', 'abc;', 'v1.2;', '1.2\n;', 'abc;x', ';x', '1;a', '1 2', 'ab c', 'abc\nx;', 'x;\nabc', 'a\\'];
  // One shell and one file for each script, with a subshell for each value.
  const written = async (script) => {
    const all = values.map((_, index) => `(\nB=$V${index}\n${script}\n)\nprintf '\\n==\\n' ${OUT}`).join('\n');
    const env = Object.fromEntries(values.map((value, index) => [`V${index}`, value]));
    const file = join(folder, 'output');
    await writeFile(file, '');
    spawnSync('bash', ['--noprofile', '--norc', '-c', all], { cwd: folder, env: { PATH: process.env.PATH, GITHUB_OUTPUT: file, ...env } });
    const texts = (await readFile(file, 'utf8')).split('\n==\n').slice(0, -1);
    assert.equal(texts.length, values.length, script);
    return texts.map((text) => text.replace(/^k(?:=|<<EOF\n)/, '').replace(/\n(?:EOF\n)?$/, ''));
  };
  for (const script of SURE_GUARDS) {
    const results = await written(script);
    assert.ok(results.some((text) => text !== ''), script);
    for (const text of results) assert.match(text, /^[\w.-]*$/, script);
  }
  const strict = [];
  for (const script of UNSURE_GUARDS) if (!(await written(script)).some((text) => /[^\w.-]/.test(text))) strict.push(script);
  assert.deepEqual(strict, []);
});

const CLEANED = 'X="${B//[^a-z0-9]/-}"';
/** The value that was cleaned is not the only one that the name can hold. */
const CLEANED_ONCE = [
  `X="$B"\nif [ -n "$C" ]; then\n  X="\${X//[^a-z0-9]/-}"\nfi\nread -r X <<< "$X"\necho "k=$X" ${OUT}`,
  `X="$B"\n[ -n "$C" ] && X="\${X//[^a-z0-9]/-}"\nread -r X <<< "$X"\necho "k=$X" ${OUT}`,
  `${CLEANED}\nread -r X <<< "$B"\necho "k=$X" ${OUT}`,
  `${CLEANED}\nif [ -z "$C" ]; then read -r X <<< "$B"; fi\necho "k=$X" ${OUT}`,
  `${CLEANED}\nfor X in "$B"; do\n  echo "k=$X" ${OUT}\ndone`,
  `${CLEANED}\nprintf -v X '%s' "$B"\necho "k=$X" ${OUT}`,
  `${CLEANED}\nX+=" $B"\nread -r X <<< "$X"\necho "k=$X" ${OUT}`,
  `${CLEANED}\nset -- "$X" "$B"\necho "k=$*" ${OUT}`,
  `A[0]="$B"\nA[1]="\${B//[^a-z0-9]/-}"\necho "k=\${A[0]}" ${OUT}`,
  `${CLEANED}\nwhile read -r X; do\n  echo "k=$X" ${OUT}\ndone <<< "$B"`,
];

test('actions/expression-dataflow keeps a name untrusted that can hold another value than the cleaned one', async (t) => {
  await check(t, CLEANED_ONCE.map((script) => [script, 'k']));
  await check(t, [[`${CLEANED}\nread -r X <<< "$X"\necho "k=$X" ${OUT}`, '']]);
  if (process.platform === 'win32') return;
  for (const script of CLEANED_ONCE) {
    const { stdout } = spawnSync('bash', ['--noprofile', '--norc', '-c', script.replaceAll(OUT, '')], { env: { PATH: process.env.PATH, B: 'a;x' }, encoding: 'utf8' });
    assert.match(stdout, /^k=.*a;x$/m, script);
  }
});

test('actions/expression-dataflow knows which filters end their text with a line break', async (t) => {
  const block = (command) => `{\n  echo "k<<EOF"\n  ${command}\n  echo EOF\n} ${OUT}\nprintf 'k<<EOF\\nfixed\\nEOF\\n' ${OUT}`;
  await check(t, [
    // The first EOF is glued to the text, so the block goes on to the next one.
    [block(`printf '%s' "$B" | sed 's/[^a-z0-9]/-/g'`), 'k'],
    [block(`echo "$B" | sed 's/x/y/' | tr '\\n' ' '`), 'k'],
    [block(`printf '%s\\n' "$B" | sed 's/[^a-z0-9]/-/g'`), ''],
    [block(`printf '%s' "$B" | grep -v zz`), ''],
    ...['sort', 'uniq', 'grep -v zz', 'cut -c1-60'].map((filter) => [`{\n  echo "k<<EOF"\n  printf '%s' "$B" | ${filter}\n  echo EOF\n} ${OUT}`, 'k']),
  ]);
});

test('actions/expression-dataflow follows both ways when a branch leaves a value open', async (t) => {
  const open = `echo "a<<EOF" ${OUT}\n  printf '%s' "$S" ${OUT}\n  echo EOF ${OUT}`;
  await check(t, [
    [`if [ -n "$C" ]; then\n  ${open}\nfi\nprintf 'k<<EOF\\n%s\\nEOF\\n' "$B" ${OUT}`, 'k'],
    [`if [ -n "$C" ]; then\n  ${open}\nfi\necho "k=$B" ${OUT}`, 'k'],
    [`[ -n "$C" ] && printf 'a=1' ${OUT}\necho "k=$B" ${OUT}`, 'k'],
    [`if [ -n "$C" ]; then\n  ${open}\nelse\n  echo "k=$B" ${OUT}\nfi`, 'k'],
    [`${Array.from({ length: 20 }, (_, index) => `if [ -n "$C" ]; then echo "a${index}<<E${index}" ${OUT}; fi`).join('\n')}\necho "k=$B" ${OUT}`, 'k'],
    // Only one way closes the value, so in the other one it takes the next line.
    [`echo "k<<EOF" ${OUT}\nif [ -n "$C" ]; then\n  echo EOF ${OUT}\nfi\necho "$B" ${OUT}\necho EOF ${OUT}`, 'k'],
    // The file starts anew in one branch only.
    [`echo "a<<EOF" ${OUT}\nif [ -n "$C" ]; then\n  echo "k=$B" > "$GITHUB_OUTPUT"\nfi\necho "b=1" ${OUT}`, 'k'],
    // The first value may take all of the second one, or end before it.
    [`{\n  echo "k<<EOF"\n  printf '%s' "$S" | tr '-' '\\n'\n  echo EOF\n  echo "k<<EOF"\n  echo "$B"\n  echo EOF\n} ${OUT}`, 'k'],
    [`{\n  echo "k<<EOF"\n  echo "$B" | tr 'x' '\\n'\n  echo EOF\n} ${OUT}`, 'k'],
    [`{\n  echo "k<<EOF"\n  echo "$B" | head -c 20\n  echo EOF\n} ${OUT}`, 'k'],
    // Without a branch, the open value takes the rest and the step fails.
    [`${open}\necho "k=$B" ${OUT}`, ''],
  ]);
});
