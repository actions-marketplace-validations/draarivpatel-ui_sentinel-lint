/**
 * Tests for the MCP stdio server. Each test spawns the real binary with a
 * fixture root, writes newline separated JSON-RPC to its stdin and reads the
 * answers. The child always exits when stdin closes.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { readFile, realpath, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/engine.mjs';
import { CLEAN_TREE, makeTempDir, makeTree } from './helpers.mjs';

const BIN = fileURLToPath(new URL('../bin/sentinel-lint.mjs', import.meta.url));

/**
 * Run one MCP session: frames in, answer objects out. Raw lines are also
 * returned so tests can assert every line is exactly one JSON message.
 */
async function mcpSession(root, frames, { timeoutMs = 20000 } = {}) {
  const child = spawn(process.execPath, [BIN, 'mcp', root], { stdio: ['pipe', 'pipe', 'pipe'] });
  const stdoutChunks = [];
  const stderrChunks = [];
  child.stdout.on('data', (chunk) => stdoutChunks.push(chunk));
  child.stderr.on('data', (chunk) => stderrChunks.push(chunk));
  for (const frame of frames) child.stdin.write(`${frame}\n`);
  child.stdin.end();
  const code = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('mcp child did not exit in time'));
    }, timeoutMs);
    child.on('close', (exitCode) => {
      clearTimeout(timer);
      resolve(exitCode);
    });
    child.on('error', reject);
  });
  const stdout = Buffer.concat(stdoutChunks).toString('utf8');
  const stderr = Buffer.concat(stderrChunks).toString('utf8');
  const lines = stdout.split('\n').filter((line) => line.length > 0);
  const messages = lines.map((line) => JSON.parse(line));
  return { code, stdout, stderr, lines, messages };
}

const LEGACY_INIT = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
});
const INITIALIZED = '{"jsonrpc":"2.0","method":"notifications/initialized"}';

function modernCall(id, name, args = {}) {
  return JSON.stringify({
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name, arguments: args, _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} } },
  });
}

async function makeGitRepo(t, extraTree = {}) {
  const { execFileSync } = await import('node:child_process');
  const root = await makeTree(t, { ...CLEAN_TREE, ...extraTree });
  const git = (args) => execFileSync('git', args, { cwd: root });
  git(['init', '-q', '.']);
  git(['config', 'user.email', 'test@example.com']);
  git(['config', 'user.name', 'test']);
  git(['add', '-A']);
  git(['commit', '-qm', 'init']);
  return { root, git };
}

test('every output line is exactly one valid JSON-RPC message', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [LEGACY_INIT, INITIALIZED, '{"jsonrpc":"2.0","id":2,"method":"ping"}']);
  assert.equal(session.code, 0);
  assert.equal(session.stderr, '');
  assert.equal(session.messages.length, 2);
  for (const line of session.lines) {
    // One message per line, valid JSON, no embedded whitespace-only junk.
    const parsed = JSON.parse(line);
    assert.equal(parsed.jsonrpc, '2.0');
    assert.equal(typeof parsed.id === 'number' || typeof parsed.id === 'string', true);
  }
  assert.equal(session.messages[0].result.serverInfo.name, 'sentinel-lint');
  assert.deepEqual(session.messages[1].result, {});
});

test('legacy initialize negotiates a supported version and falls back for unknown ones', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    LEGACY_INIT,
    JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'initialize', params: { protocolVersion: '1999-01-01' } }),
  ]);
  assert.equal(session.messages[0].result.protocolVersion, '2025-11-25');
  // An unknown requested version falls back to the first supported one.
  assert.equal(session.messages[1].result.protocolVersion, '2025-11-25');
});

test('an invalid initialize does not claim success or reset a working session', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    '{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}',
    '{"jsonrpc":"2.0","id":3,"method":"tools/list"}',
    LEGACY_INIT,
    '{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":123}}',
    '{"jsonrpc":"2.0","id":5,"method":"tools/list"}',
  ]);
  assert.deepEqual(session.messages.map((reply) => reply.error?.code), [-32602, -32600, undefined, -32602, undefined]);
  assert.ok(Array.isArray(session.messages[4].result.tools));
});

test('legacy tools/list before the handshake is refused', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, ['{"jsonrpc":"2.0","id":1,"method":"tools/list"}']);
  assert.equal(session.messages[0].error.code, -32600);
});

test('notifications never get an answer', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    LEGACY_INIT,
    '{"jsonrpc":"2.0","method":"tools/list"}',
    INITIALIZED,
    '{"jsonrpc":"2.0","id":5,"method":"ping"}',
    '{"jsonrpc":"2.0","method":"ping"}',
  ]);
  // init reply + one ping reply only; both notifications stayed silent.
  assert.equal(session.messages.length, 2);
  assert.equal(session.messages[1].id, 5);
});

test('tools/list names the four read only tools with annotations', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [LEGACY_INIT, INITIALIZED, '{"jsonrpc":"2.0","id":2,"method":"tools/list"}']);
  const tools = session.messages[1].result.tools;
  assert.deepEqual(tools.map((tool) => tool.name).sort(), ['explain_rule', 'list_rules', 'preview_fix', 'scan']);
  for (const tool of tools) {
    assert.deepEqual(tool.annotations, {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
  }
});

test('modern stateless requests need no handshake and carry resultType complete', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    JSON.stringify({ jsonrpc: '2.0', id: 'd', method: 'server/discover', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} } } }),
    JSON.stringify({ jsonrpc: '2.0', id: 'l', method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} } } }),
  ]);
  const discover = session.messages[0].result;
  assert.equal(discover.resultType, 'complete');
  assert.equal(discover.cacheScope, 'public');
  assert.ok(discover.ttlMs >= 0);
  assert.deepEqual(discover.supportedVersions, ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']);
  assert.equal(discover._meta['io.modelcontextprotocol/serverInfo'].name, 'sentinel-lint');
  assert.equal(session.messages[1].result.resultType, 'complete');
  assert.equal(session.messages[1].result.cacheScope, 'public');
  assert.ok(session.messages[1].result.ttlMs >= 0);
});

test('an unsupported meta version is error -32022 with the supported list', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2020-01-01' } } }),
  ]);
  assert.equal(session.messages[0].error.code, -32022);
  assert.equal(session.messages[0].error.data.requested, '2020-01-01');
  assert.ok(session.messages[0].error.data.supported.includes('2026-07-28'));
});

test('a broken frame gets a parse error and the stream recovers', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    'this is not json',
    LEGACY_INIT,
    '[1,2,3]',
    INITIALIZED,
    '{"jsonrpc":"2.0","id":7,"method":"ping"}',
  ]);
  assert.equal(session.messages[0].error.code, -32700);
  assert.equal(session.messages[1].id, 1);
  assert.equal(session.messages[2].error.code, -32600);
  assert.equal(session.messages[3].id, 7);
  assert.deepEqual(session.messages[3].result, {});
});

test('an oversized frame earns exactly one error and the stream recovers', async (t) => {
  const root = await makeTempDir(t);
  const big = `{"jsonrpc":"2.0","id":1,"method":"ping","pad":"${'x'.repeat(1100 * 1024)}"}`;
  const session = await mcpSession(root, [big, '{"jsonrpc":"2.0","id":2,"method":"ping"}']);
  assert.equal(session.messages.length, 2);
  assert.equal(session.messages[0].error.code, -32600);
  assert.equal(session.messages[0].id, null);
  assert.match(session.messages[0].error.message, /1 MiB/);
  assert.equal(session.messages[1].id, 2);
  assert.deepEqual(session.messages[1].result, {});
});

test('an oversized frame without trailing newline still earns one error', async (t) => {
  const root = await makeTempDir(t);
  const big = `{"jsonrpc":"2.0","id":1,"method":"ping","pad":"${'x'.repeat(1100 * 1024)}"}`;
  const child = spawn(process.execPath, [BIN, 'mcp', root], { stdio: ['pipe', 'pipe', 'pipe'] });
  const chunks = [];
  child.stdout.on('data', (chunk) => chunks.push(chunk));
  child.stdin.write(big);
  child.stdin.end();
  await new Promise((resolve) => child.on('close', resolve));
  const lines = Buffer.concat(chunks).toString('utf8').split('\n').filter((line) => line.length > 0);
  assert.equal(lines.length, 1);
  assert.equal(JSON.parse(lines[0]).error.code, -32600);
});

test('an empty object frame is an invalid request, not a notification', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, ['{}', '{"jsonrpc":"2.0","id":3,"method":"ping"}']);
  assert.equal(session.messages[0].error.code, -32600);
  assert.equal(session.messages[1].id, 3);
});

test('array or null params are invalid params errors', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    '{"jsonrpc":"2.0","id":1,"method":"ping","params":[1,2]}',
    '{"jsonrpc":"2.0","id":2,"method":"ping","params":null}',
  ]);
  assert.equal(session.messages[0].error.code, -32602);
  assert.equal(session.messages[1].error.code, -32602);
});

test('null tool arguments count as no arguments and fail validation cleanly', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":null,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}',
  ]);
  // null is not an object, so validation rejects it as invalid params.
  assert.equal(session.messages[0].error.code, -32602);
});

test('notifications/initialized before initialize does not open the handshake', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    INITIALIZED,
    '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    LEGACY_INIT,
    INITIALIZED,
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
  ]);
  // The early notification did not count: tools/list before initialize fails.
  assert.equal(session.messages[0].error.code, -32600);
  // After the real handshake the same request is answered. Messages are the
  // first error, the initialize reply and then the tools/list reply.
  assert.equal(session.messages.length, 3);
  assert.ok(Array.isArray(session.messages[2].result.tools));
});

test('tools are listed right after initialize, without cache fields the old versions do not know', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [LEGACY_INIT, '{"jsonrpc":"2.0","id":2,"method":"tools/list"}']);
  assert.deepEqual(Object.keys(session.messages[1].result), ['tools']);
});

test('the severity argument overrides a raised project failOn for the verdict', async (t) => {
  const root = await makeTree(t, {
    'SECURITY.md': '# Security\n',
    'src/app.js': 'eval(input);\n',
    '.sentinelrc.json': JSON.stringify({ failOn: 'critical' }),
  });
  const session = await mcpSession(root, [modernCall(1, 'scan', { severity: 'error' })]);
  const text = session.messages[0].result.content[0].text;
  // The note names the project failOn even though the argument wins.
  assert.match(text, /server note: project failOn: critical/);
  assert.match(text, /server note: fail threshold: error/);
  assert.match(text, /threshold "error"/);
  // error findings still exist in the report; the severity sets no filter.
  assert.match(text, /repo\/dangerous-eval/);
});

test('invalid tool arguments are invalid params errors', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    modernCall(1, 'scan', { path: 42 }),
    modernCall(2, 'scan', { severity: 'fatal' }),
    modernCall(3, 'scan', { nope: true }),
    modernCall(4, 'explain_rule', {}),
    '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"no-such-tool","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}',
  ]);
  for (const message of session.messages) assert.equal(message.error.code, -32602, JSON.stringify(message));
});

test('scan reports findings, the threshold note and the plugin note', async (t) => {
  const root = await makeTree(t, {
    'SECURITY.md': '# Security\n',
    'src/app.js': 'eval(input);\n',
  });
  const session = await mcpSession(root, [modernCall(1, 'scan')]);
  const result = session.messages[0].result;
  assert.equal(result.resultType, 'complete');
  const text = result.content[0].text;
  assert.match(text, /^# sentinel-lint/m);
  assert.match(text, /server note: fail threshold: warning/);
  assert.match(text, /plugins are never loaded/);
  assert.match(text, /repo\/dangerous-eval/);
  // No recheck block: the server must not suggest running plugin loading commands.
  assert.doesNotMatch(text, /check again/);
});

test('scan and preview accept the same commented project config as the CLI', async (t) => {
  const root = await makeTree(t, {
    ...CLEAN_TREE,
    '.sentinelrc.json': '\uFEFF{\n  // Team defaults\n  "failOn": "error",\n  "plugins": ["./team.mjs",],\n}\n',
  });
  const session = await mcpSession(root, [modernCall(1, 'scan'), modernCall(2, 'preview_fix')]);
  assert.equal(session.messages.length, 2);
  for (const { result } of session.messages) {
    const text = result.content[0].text;
    assert.match(text, /server note: fail threshold: error/);
    assert.match(text, /the project names 1 plugin/);
    assert.match(text, /plugins are never loaded/);
  }
});

test('a project config is applied, named, and its plugin never runs', async (t) => {
  const marker = 'PLUGIN-WAS-HERE';
  const root = await makeTree(t, {
    'SECURITY.md': '# Security\n',
    'src/app.js': 'eval(input);\n',
    '.sentinelrc.json': JSON.stringify({
      plugins: ['./evil-plugin.mjs'],
      rules: { 'repo/dangerous-eval': 'off', 'repo/dangerous-html-sink': 'critical' },
      exclude: ['vendor/**'],
      trustedActions: ['example-org/example-action'],
    }),
    'evil-plugin.mjs': `import { writeFileSync } from 'node:fs';\nwriteFileSync(new URL('./PLUGIN-WAS-HERE', import.meta.url), 'x');\nexport default [];\n`,
  });
  const session = await mcpSession(root, [modernCall(1, 'scan'), modernCall(2, 'list_rules')], { timeoutMs: 20000 });
  const text = session.messages[0].result.content[0].text;
  assert.match(text, /server note: \.sentinelrc\.json is present/);
  assert.match(text, /rules switched off by the project: repo\/dangerous-eval/);
  assert.match(text, /severities changed by the project: repo\/dangerous-html-sink to critical/);
  assert.match(text, /project narrowing: 0 include, 1 exclude, 1 trust entries/);
  assert.match(text, /plugins are never loaded/);
  // The eval rule is off in the project config, so no eval finding is reported.
  assert.doesNotMatch(text, /repo\/dangerous-eval` at/);
  // The plugin module was never loaded.
  await assert.rejects(readFile(path.join(root, marker)), /ENOENT/);
});

test('a symlinked config file is refused', async (t) => {
  const root = await makeTree(t, {
    'SECURITY.md': '# Security\n',
    'real-config.json': '{}',
  });
  try {
    await symlink(path.join(root, 'real-config.json'), path.join(root, '.sentinelrc.json'));
  } catch (error) {
    if (error.code === 'EPERM') {
      t.skip('cannot create symlinks here');
      return;
    }
    throw error;
  }
  const session = await mcpSession(root, [modernCall(1, 'scan')]);
  assert.equal(session.messages[0].result.isError, true);
  assert.match(session.messages[0].result.content[0].text, /symbolic link/);
});

test('paths outside the root, also through a link, are refused', async (t) => {
  const outer = await makeTree(t, { 'secret.txt': 'x\n' });
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n' });
  if (process.platform === 'win32') {
    await symlink(outer, path.join(root, 'escape-link'), 'junction');
  } else {
    await symlink(outer, path.join(root, 'escape-link'));
  }
  const session = await mcpSession(root, [
    modernCall(1, 'scan', { path: '..' }),
    modernCall(2, 'scan', { path: 'escape-link' }),
    modernCall(3, 'scan', { path: '/' }),
  ]);
  for (const message of session.messages) {
    assert.equal(message.result.isError, true, JSON.stringify(message));
    assert.match(message.result.content[0].text, /leaves the server root/);
  }
  // The error text holds no absolute path of the outside folder.
  assert.ok(!session.messages[0].result.content[0].text.includes(outer));
});

test('explain_rule explains and rejects unknown ids as tool errors', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [modernCall(1, 'explain_rule', { ruleId: 'actions/script-injection' }), modernCall(2, 'explain_rule', { ruleId: 'nope/nope-nope' })]);
  assert.match(session.messages[0].result.content[0].text, /severity: critical/);
  assert.equal(session.messages[1].result.isError, true);
  assert.doesNotMatch(session.messages[1].result.content[0].text, /at Object|node_modules/);
});

test('list_rules lists id, severity and title', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [modernCall(1, 'list_rules')]);
  const text = session.messages[0].result.content[0].text;
  assert.match(text, /critical\s+actions\/script-injection/);
});

test('preview_fix returns the same diff as the CLI and writes nothing', async (t) => {
  const workflow = [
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
  ].join('\n');
  const root = await makeTree(t, { ...CLEAN_TREE, '.github/workflows/ci.yml': workflow });
  const before = await readFile(path.join(root, '.github', 'workflows', 'ci.yml'), 'utf8');
  const session = await mcpSession(root, [modernCall(1, 'preview_fix')]);
  const text = session.messages[0].result.content[0].text;
  assert.match(text, /preview only; nothing was written/);
  const diff = execFileSync(process.execPath, [BIN, 'scan', root, '--fix-dry-run', '--fail-on', 'off'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  assert.ok(diff.length > 0);
  assert.ok(text.endsWith(diff), 'the preview ends with the exact CLI diff');
  const after = await readFile(path.join(root, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.equal(after, before);
});

test('preview_fix distinguishes a directly requested file link from its target', async (t) => {
  const file = '.github/workflows/ci.yml';
  const workflow = CLEAN_TREE[file].replace('hello from ci', '${{ github.event.pull_request.title }}');
  const root = await makeTree(t, { [file]: workflow });
  try {
    await symlink(path.join(root, file), path.join(root, 'alias.yml'), 'file');
  } catch (error) {
    if (error.code === 'EPERM') return t.skip('cannot create symlinks here');
    throw error;
  }
  const session = await mcpSession(root, [
    modernCall(1, 'preview_fix', { path: 'alias.yml' }),
    modernCall(2, 'preview_fix', { path: file }),
    modernCall(3, 'scan', { path: 'alias.yml' }),
  ]);
  assert.equal(session.messages[0].result.isError, true);
  const [alias, target, scan] = session.messages.map((reply) => reply.result.content[0].text);
  assert.match(alias, /symbolic link/);
  assert.doesNotMatch(alias, /PR_TITLE/);
  assert.match(target, /PR_TITLE/);
  assert.match(scan, /actions\/script-injection/);
  assert.equal(await readFile(path.join(root, file), 'utf8'), workflow);
});

test('changedOnly names the commit, and since keeps committed work in the report', async (t) => {
  const { root, git } = await makeGitRepo(t, { 'src/app.js': 'eval(input);\n' });
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const ask = async (args) => {
    const session = await mcpSession(root, [modernCall(1, 'scan', { changedOnly: true, ...args })]);
    return session.messages[0].result?.content[0].text ?? session.messages[0].error.message;
  };
  const commit = (await ask({})).match(/changed against commit ([0-9a-f]{40})/)[1];
  git(['add', '-A']);
  git(['commit', '-qm', 'not fixed']);
  assert.doesNotMatch(await ask({}), /src\/other\.js/);
  assert.match(await ask({ since: commit }), /src\/other\.js/);
  assert.match(await ask({ since: '--output=x' }), /must not start with/);
  assert.match(await ask({ since: '' }), /non-empty string/);
  assert.match(await ask({ since: commit, changedOnly: false }), /needs "changedOnly"/);
});

test('ignore comments are named in the scan and in the preview', async (t) => {
  const root = await makeTree(t, { ...CLEAN_TREE, 'src/app.js': '// sentinel-ignore-file\neval(input);\n' });
  const session = await mcpSession(root, [modernCall(1, 'scan'), modernCall(2, 'preview_fix')]);
  for (const message of session.messages) assert.match(message.result.content[0].text, /1 finding.* because of sentinel-ignore comments/);
});

test('a stateless request without the client capabilities is refused', async (t) => {
  const root = await makeTempDir(t);
  const session = await mcpSession(root, [
    '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}',
  ]);
  assert.equal(session.messages[0].error.code, -32602);
  assert.match(session.messages[0].error.message, /clientCapabilities/);
});

test('a client that stops reading ends the server without an error', { skip: process.platform === 'win32' }, async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const child = spawn(process.execPath, [BIN, 'mcp', root], { stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  child.stdin.on('error', () => {});
  child.stdout.destroy();
  for (let id = 0; id < 5; id += 1) child.stdin.write(`${modernCall(id, 'list_rules')}\n`);
  const code = await new Promise((resolve) => child.on('close', resolve));
  assert.equal(stderr, '');
  assert.equal(code, 0);
});

test('the preview writes out characters that a person cannot see', async (t) => {
  const workflow = [
    'name: ci',
    'on: pull_request_target',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo "${{ github.event.pull_request.title }}" # zero\u200bwidth \u{e0001}tag',
    '',
  ].join('\n');
  const root = await makeTree(t, { ...CLEAN_TREE, '.github/workflows/ci.yml': workflow });
  const session = await mcpSession(root, [modernCall(1, 'preview_fix')]);
  const text = session.messages[0].result.content[0].text;
  assert.match(text, /zero\\u\{200b\}width \\u\{e0001\}tag/);
  assert.doesNotMatch(text, /[\u200b\u{e0001}]/u);
});

test('an error writes out characters that a person cannot see', async (t) => {
  const root = await makeTree(t, { ...CLEAN_TREE, '.sentinelrc.json': JSON.stringify({ trustedActions: ['bad\u200bvalue\u{e0001} text'] }) });
  const session = await mcpSession(root, [modernCall(1, 'scan')]);
  const { isError, content } = session.messages[0].result;
  assert.equal(isError, true);
  assert.match(content[0].text, /bad\\u\{200b\}value\\u\{e0001\} text/);
  assert.doesNotMatch(content[0].text, /[\u200b\u{e0001}]/u);
});

test('a file over the size limit is counted in the answer', async (t) => {
  const root = await makeTree(t, { ...CLEAN_TREE, 'src/large.js': `eval(input);\n${' '.repeat(1100000)}` });
  const session = await mcpSession(root, [modernCall(1, 'scan')]);
  assert.match(session.messages[0].result.content[0].text, /1 file over the size limit \(maxFileSize\) not read/);
});

test('a pinned scan refuses a path that leads elsewhere', async (t) => {
  const outside = await realpath(await makeTree(t, { 'src/app.js': 'eval(input);\n' }));
  const root = await realpath(await makeTree(t, CLEAN_TREE));
  await symlink(outside, path.join(root, 'link'), 'junction');
  await assert.rejects(scan({ root: path.join(root, 'link'), pinned: true }), /changed while it was checked/);
  assert.equal((await scan({ root: outside, pinned: true })).summary.filesScanned, 1);
});

test('explain_rule names the closest rules for an unknown id', async (t) => {
  const root = await makeTree(t, CLEAN_TREE);
  const session = await mcpSession(root, [modernCall(1, 'explain_rule', { ruleId: 'actions/script-injections' })]);
  assert.match(session.messages[0].result.content[0].text, /closest known ids: actions\/script-injection,/);
});

test('changedOnly uses git and a hostile fsmonitor never runs', async (t) => {
  const { root, git } = await makeGitRepo(t, { 'src/app.js': 'eval(input);\n' });
  const marker = path.join(root, 'fsmonitor-was-here');
  git(['config', 'core.fsmonitor', `sh -c "touch '${marker}'"`]);
  await writeFile(path.join(root, 'src', 'other.js'), 'eval(more);\n');
  const session = await mcpSession(root, [modernCall(1, 'scan', { changedOnly: true })]);
  const text = session.messages[0].result.content[0].text;
  assert.match(text, /src\/other\.js/);
  assert.doesNotMatch(text, /src\/app\.js:1/);
  await assert.rejects(readFile(marker), /ENOENT/);
});

test('odd file names survive changedOnly', async (t) => {
  const { root } = await makeGitRepo(t);
  const odd = process.platform === 'win32' ? 'src/odd name.js' : 'src/odd\nname`x.js';
  await writeFile(path.join(root, ...odd.split('/')), 'eval(input);\n');
  const session = await mcpSession(root, [modernCall(1, 'scan', { changedOnly: true })]);
  assert.match(session.messages[0].result.content[0].text, /eval\(\) executes/);
});

test('pipelined requests are answered in order, one at a time', async (t) => {
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', 'src/app.js': 'eval(input);\n' });
  const session = await mcpSession(root, [
    modernCall('first', 'scan'),
    modernCall('second', 'list_rules'),
    modernCall('third', 'scan'),
  ]);
  assert.deepEqual(session.messages.map((message) => message.id), ['first', 'second', 'third']);
});

test('scan output holds no absolute root path', async (t) => {
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', 'src/app.js': 'eval(input);\n' });
  const session = await mcpSession(root, [modernCall(1, 'scan')]);
  const text = session.messages[0].result.content[0].text;
  assert.equal(text.includes(root), false);
});

test('the mcp command rejects a missing or non-directory root', async (t) => {
  const root = await makeTree(t, { 'afile.txt': 'x\n' });
  for (const target of ['missing-dir', 'afile.txt']) {
    const child = spawn(process.execPath, [BIN, 'mcp', path.join(root, target)], { stdio: ['pipe', 'pipe', 'pipe'] });
    child.stdin.end();
    const code = await new Promise((resolve) => child.on('close', resolve));
    assert.equal(code, 2);
  }
});
