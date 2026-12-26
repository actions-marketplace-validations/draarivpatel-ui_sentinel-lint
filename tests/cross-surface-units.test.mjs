import test from 'node:test';
import assert from 'node:assert/strict';
import { parseJsonDocument } from '../src/json-pos.mjs';
import { analyzeShellTaint, lexShell } from '../src/rules/expression-taint.mjs';
import { buildMcpToxicGraph, mitigationFor, packageIdentity } from '../src/rules/mcp-graph.mjs';
import { getMember } from '../src/json-pos.mjs';
import { getMcpServers } from '../src/rules/helpers.mjs';
import { correlateChainEvidence } from '../src/rules/correlation.mjs';
import { indexWorkflowSteps, posixShellScope } from '../src/rules/workflow-steps.mjs';

function events(script, name = 'TAINTED') {
  return analyzeShellTaint(script, [{ name, sourceEnv: name }]).events;
}

test('workflow step model parses inline run and env positions', () => {
  const [step] = indexWorkflowSteps(`jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - name: print\n        env:\n          PR_TITLE: \${{ github.event.pull_request.title }}\n        run: echo $PR_TITLE\n`);
  assert.equal(step.jobName, 'test');
  assert.equal(step.env.length, 1);
  assert.equal(step.env[0].name, 'PR_TITLE');
  assert.equal(step.env[0].line, 7);
  assert.equal(step.run.text, 'echo $PR_TITLE');
  assert.equal(step.run.startLine, 8);
});

test('workflow step model parses block run and env after run', () => {
  const [step] = indexWorkflowSteps(`jobs:\n  test:\n    steps:\n      - run: |\n          echo one\n          echo two\n        env:\n          TITLE: \${{ github.event.issue.title }}\n`);
  assert.equal(step.run.block, true);
  assert.equal(step.run.text, 'echo one\necho two\n');
  assert.equal(step.env[0].line, 8);
});

test('workflow step model handles quoted keys and flow env mappings', () => {
  const [step] = indexWorkflowSteps(`jobs:\n  test:\n    steps:\n      - "env": {TITLE: "\${{ github.event.issue.title }}", BODY: '\${{ github.event.issue.body }}'}\n        "run": echo $TITLE\n`);
  assert.equal(step.env.length, 2);
  assert.equal(step.run.text, 'echo $TITLE');
});

test('workflow step model marks duplicate run keys ambiguous', () => {
  const [step] = indexWorkflowSteps(`jobs:\n  test:\n    steps:\n      - run: echo one\n        run: echo two\n`);
  assert.equal(step.duplicateRun, true);
});

test('workflow step shell scope skips explicit non POSIX shells', () => {
  const [step] = indexWorkflowSteps(`jobs:\n  test:\n    steps:\n      - shell: pwsh\n        run: echo $env:X\n`);
  assert.equal(posixShellScope(step).posix, false);
});

test('workflow step shell scope analyzes unspecified Linux shells', () => {
  const [step] = indexWorkflowSteps(`jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n`);
  assert.equal(posixShellScope(step).posix, true);
});

test('shell lexer treats single quotes and comments as non uses', () => {
  assert.equal(events(`echo '$TAINTED' # $TAINTED`).length, 0);
});

test('shell lexer treats escaped dollars as literals', () => {
  assert.equal(events('echo \\$TAINTED').length, 0);
});

test('shell lexer reports unquoted braced parameter expansion', () => {
  const found = events('echo ${TAINTED:-safe}');
  assert.equal(found.length, 1);
  assert.equal(found[0].kind, 'unquoted');
});

test('shell lexer does not report safe double quoted expansion', () => {
  assert.equal(events('echo "$TAINTED"').length, 0);
});

test('shell lexer reports eval even when double quoted', () => {
  const found = events('eval "$TAINTED"');
  assert.equal(found.length, 1);
  assert.equal(found[0].kind, 'dangerous-consumer');
});

test('shell lexer reports shell -c command strings', () => {
  const found = events('sh -c "$TAINTED"');
  assert.equal(found.length, 1);
  assert.equal(found[0].kind, 'dangerous-consumer');
});

test('shell lexer reports command-position expansion', () => {
  const found = events('$TAINTED --flag');
  assert.equal(found.length, 1);
  assert.equal(found[0].kind, 'command-word');
});

test('shell lexer propagates copied shell variables', () => {
  const found = events('COPY="$TAINTED"\necho $COPY');
  assert.equal(found.length, 1);
  assert.equal(found[0].copied, true);
  assert.equal(found[0].copyName, 'COPY');
});

test('shell lexer analyzes recursive command substitutions', () => {
  const found = events('echo "$(printf %s $TAINTED)"');
  assert.equal(found.length, 1);
  assert.equal(found[0].kind, 'unquoted');
});

test('shell lexer scans expanding here-docs that feed a shell', () => {
  const found = events('cat <<EOF | sh\necho $TAINTED\nEOF');
  assert.equal(found.length, 1);
  assert.equal(found[0].kind, 'shell-fed-heredoc');
});

test('shell lexer does not scan quoted here-docs as expanding', () => {
  assert.equal(events(`cat <<'EOF' | sh\necho $TAINTED\nEOF`).length, 0);
});

test('shell lexer does not scan here-docs that do not feed a shell', () => {
  assert.equal(events('cat <<EOF\necho $TAINTED\nEOF').length, 0);
});

function manifest(tree) {
  return parseJsonDocument(JSON.stringify({ mcpServers: tree }));
}

function firstServer(root) {
  return getMcpServers(root)[0];
}

test('mcp package identity strips npx versions', () => {
  const root = manifest({ x: { command: 'npx', args: ['-y', '@scope/pkg@1.2.3'] } });
  const server = firstServer(root);
  const args = getMember(server.node, 'args').value.items;
  assert.equal(packageIdentity('npx', args).name, '@scope/pkg');
});

test('mcp graph token matching is boundary aware', () => {
  const graph = buildMcpToxicGraph(manifest({
    fetch: { command: 'npx', args: ['fetch-mcp@1.0.0'] },
    digitalocean: { command: 'npx', args: ['digitalocean-mcp@1.0.0'] },
  }));
  assert.equal(graph.groups.length, 0);
});

test('mcp mitigation false strings are false', () => {
  const root = manifest({ shell: { command: 'npx', args: ['shell-mcp@1.0.0'], env: { SANDBOX: 'false' } } });
  assert.equal(mitigationFor(firstServer(root)).sandbox, false);
});

test('mcp graph excludes self edges', () => {
  const graph = buildMcpToxicGraph(manifest({
    browser: { command: 'npx', args: ['browser-shell-mcp@1.0.0'] },
  }));
  assert.equal(graph.groups.length, 0);
});

test('mcp graph groups one source with two sinks', () => {
  const graph = buildMcpToxicGraph(manifest({
    fetch: { command: 'npx', args: ['fetch-mcp@1.0.0'] },
    files: { command: 'npx', args: ['filesystem-mcp@1.0.0'] },
    terminal: { command: 'npx', args: ['terminal-mcp@1.0.0'] },
  }));
  assert.equal(graph.groups.length, 1);
  assert.equal(graph.groups[0].sinks.length, 2);
});

test('correlation assigns transport-only MCP surface to no chain', () => {
  const workflows = [{ file: { path: '.github/workflows/ci.yml' }, evidence: [{ type: 'workflow/write-all-permissions', class: 'privileged', file: '.github/workflows/ci.yml', line: 3, column: 1, message: 'workflow evidence', kind: 'workflow/write-all-permissions' }] }];
  const surfaces = [{ file: { path: '.mcp.json' }, surfaceType: 'mcp', evidence: [{ type: 'mcp/insecure-remote-url', class: 'transport', file: '.mcp.json', line: 2, column: 1, message: 'transport evidence', kind: 'mcp/insecure-remote-url' }] }];
  assert.equal(correlateChainEvidence(workflows, surfaces).length, 0);
});

test('correlation emits one deterministic finding per workflow and kind', () => {
  const workflows = [{ file: { path: '.github/workflows/ci.yml' }, evidence: [{ type: 'workflow/write-all-permissions', class: 'privileged', file: '.github/workflows/ci.yml', line: 3, column: 1, message: 'workflow evidence', kind: 'workflow/write-all-permissions' }] }];
  const surfaces = [{ file: { path: 'CLAUDE.md' }, surfaceType: 'agent', evidence: [{ type: 'agent/remote-shell', class: 'control', file: 'CLAUDE.md', line: 2, column: 1, message: 'agent evidence', kind: 'agent/remote-shell' }] }];
  const first = correlateChainEvidence(workflows, surfaces);
  const second = correlateChainEvidence(workflows, surfaces);
  assert.equal(first.length, 1);
  assert.deepEqual(first, second);
  assert.equal(first[0].related.length, 2);
});

test('lexShell exposes variable token positions', () => {
  const tokens = lexShell('echo $TAINTED');
  const word = tokens.find((token) => token.type === 'word' && token.parts.some((part) => part.kind === 'var'));
  assert.equal(word.parts[0].start, 5);
  assert.equal(word.parts[0].end, 13);
});
