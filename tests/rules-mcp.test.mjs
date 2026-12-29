import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const TOKEN = `ghp_u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8d`;

function manifest(serverBody) {
  return {
    'mcp.json': `{
  "mcpServers": {
    "github": {
${serverBody}
    }
  }
}
`,
  };
}

function envServer(name, value, extra = '') {
  return `      "command": "node",
      "args": ["server.js"],
${extra}      "env": {
        "${name}": "${value}"
      }`;
}

test('mcp/plaintext-secret flags a token shaped env value', async (t) => {
  const result = await scanTree(t, manifest(envServer('GITHUB_PERSONAL_ACCESS_TOKEN', TOKEN)));
  const findings = byRule(result, 'mcp/plaintext-secret');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 7);
  assert.equal(findings[0].severity, 'critical');
  assert.match(findings[0].message, /matches a GitHub token pattern/);
});

test('mcp/plaintext-secret flags a secretish env name with a literal value', async (t) => {
  const result = await scanTree(t, manifest(envServer('API_TOKEN', 'abc123def456')));
  assert.equal(byRule(result, 'mcp/plaintext-secret').length, 1);
});

test('mcp/plaintext-secret ignores environment references and placeholders', async (t) => {
  for (const value of ['${GITHUB_TOKEN}', '<your token here>', 'changeme']) {
    const result = await scanTree(t, manifest(envServer('GITHUB_TOKEN', value)));
    assert.equal(byRule(result, 'mcp/plaintext-secret').length, 0, value);
  }
});

test('mcp/plaintext-secret ignores file paths stored under secretish names', async (t) => {
  const result = await scanTree(t, manifest(envServer('API_KEY_PATH', '/etc/keys/api')));
  assert.equal(byRule(result, 'mcp/plaintext-secret').length, 0);
});

test('mcp/plaintext-secret ignores unremarkable env entries', async (t) => {
  const result = await scanTree(t, manifest(envServer('MODEL_NAME', 'gpt-4o-mini')));
  assert.equal(byRule(result, 'mcp/plaintext-secret').length, 0);
});

test('mcp/plaintext-secret flags an authorization header literal', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "headers": {
        "Authorization": "Bearer abcdef123456"
      }`),
  );
  const findings = byRule(result, 'mcp/plaintext-secret');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /sends header "Authorization"/);
});

test('mcp/plaintext-secret ignores a templated authorization header', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "headers": {
        "Authorization": "Bearer \${GITHUB_TOKEN}"
      }`),
  );
  assert.equal(byRule(result, 'mcp/plaintext-secret').length, 0);
});

test('mcp/plaintext-secret flags a credential in a URL query', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "url": "https://mcp.example.com/sse?api_key=abcd1234"`),
  );
  const findings = byRule(result, 'mcp/plaintext-secret');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /query parameter "api_key"/);
});

test('mcp/plaintext-secret flags a token passed as an argument', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "args": ["server.js", "--token", "${TOKEN}"]`),
  );
  const findings = byRule(result, 'mcp/plaintext-secret');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /argument 3/);
});

test('mcp/plaintext-secret reads the servers shape', async (t) => {
  const result = await scanTree(t, {
    'mcp.json': `{
  "servers": {
    "one": {
      "command": "node",
      "env": { "SERVICE_SECRET": "abcdef123456" }
    }
  }
}
`,
  });
  assert.equal(byRule(result, 'mcp/plaintext-secret').length, 1);
});

test('mcp/unpinned-npx-package flags an unversioned package', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "some-server"]`),
  );
  const findings = byRule(result, 'mcp/unpinned-npx-package');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /some-server@<version>/);
});

test('mcp/unpinned-npx-package allows an exact version', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "some-server@1.2.3"]`),
  );
  assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, 0);
});

test('mcp/unpinned-npx-package flags an unversioned scoped package', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "@scope/server"]`),
  );
  assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, 1);
});

test('mcp/unpinned-npx-package allows a versioned scoped package', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "@scope/server@2.0.0"]`),
  );
  assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, 0);
});

test('mcp/unpinned-npx-package flags the latest tag', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "some-server@latest"]`),
  );
  assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, 1);
});

test('mcp/unpinned-npx-package requires an exact registry version', async (t) => {
  const cases = [
    ['some-server@1.2.3', 0],
    ['some-server@v1.2.3', 0],
    ['some-server@=1.2.3', 0],
    ['some-server@v=1.2.3', 0],
    ['some-server@=v1.2.3', 0],
    ['some-server@vv1.2.3', 0],
    ['some-server@07.07.03', 0],
    ['some-server@01.02.03', 0],
    ['some-server@1.2.3-beta.1', 0],
    ['some-server@1.2.3+build.5', 0],
    ['@scope/server@2.0.0', 0],
    ['alias@npm:other@1.2.3', 0],
    ['@scope/alias@npm:@scope/other@1.2.3', 0],
    ['some-server', 1],
    ['some-server@latest', 1],
    ['some-server@stable', 1],
    ['some-server@next', 1],
    ['some-server@^1.2.3', 1],
    ['some-server@~1.2.3', 1],
    ['some-server@1.2', 1],
    ['some-server@1', 1],
    ['some-server@1.2.x', 1],
    ['some-server@1.2.3.4', 1],
    ['some-server@999999999999999999999.2.3', 1],
    ['some-server@1.2.999999999999999999999', 1],
    [`some-server@1.2.3-${'a'.repeat(300)}`, 1],
    ['some-server@1.2.3-01', 0],
    ['some-server@1.2.3beta', 0],
    ['some-server@*', 1],
    ['some-server@1.2.3 || 2.0.0', 1],
    ['@scope/server@beta', 1],
    ['alias@npm:other@^1.2.3', 1],
    ['some-server@${VERSION}', 1],
    ['some-server@${env:VERSION}', 1],
    ['some-server@${input:version}', 1],
    ['some-server@${VERSION:-latest}', 1],
    ['some-server@${V:-${D}}', 1],
    ['some-${NAME}@1.2.3', 1],
    ['${PKG}@1.2.3', 1],
    ['@${SCOPE}/server@1.2.3', 1],
    ['@scope/${PKG}@1.2.3', 1],
    ['some-$env:PKG@1.2.3', 1],
    ['alias@npm:${PKG}@1.2.3', 1],
    ['some-server@${V:-${D:-latest}}', 1],
    ['some-server@${env:${N}}', 1],
    [`some-server@${'${V:-'.repeat(50_000)}1.2.3${'}'.repeat(50_000)}`, 1],
    ['some-server@$env:VERSION', 1],
    ['@scope/server@1.2.${env:PATCH}', 1],
    ['alias@npm:other@${env:VERSION}', 1],
    ['alias@npm:other@${V:-${D}}', 1],
    ['some-server@file:${workspaceFolder}/server', 0],
    ['some-server@https://${env:HOST}/server-1.2.3.tgz', 0],
    // An unclosed variable runs to the end and is not a fixed version, however deep the default nests.
    ['some-server@${V:-${D}', 1],
    ['some-server@${V:-a/b', 1],
    ['some-server@${V:-latest', 1],
    ['some-${V@1.2.3', 1],
    ['@scope/server@${V:-${D}', 1],
    ['some-server@${V:-${D:-a/b}', 1],
  ];
  for (const [spec, expected] of cases) {
    const result = await scanTree(
      t,
      manifest(`      "command": "npx",\n      "args": ["-y", "${spec}"]`),
    );
    assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, expected, spec);
  }
});

test('mcp/unpinned-npx-package reads 200,000 nested characters in milliseconds', async (t) => {
  const deep = `some-server@\${${'${V:-'.repeat(40_000)}1.2.3${'}'.repeat(40_000)}}`;
  const unclosed = `some-server@\${${'${V:-'.repeat(40_000)}1.2.3`;
  for (const spec of [deep, unclosed]) {
    assert.ok(spec.length >= 200_000, spec.length);
    const start = process.cpuUsage();
    const result = await scanTree(t, manifest(`      "command": "npx",\n      "args": ["-y", "${spec}"]`));
    const { user } = process.cpuUsage(start);
    assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, 1, 'nested default is not a fixed version');
    assert.ok(user / 1000 < 5000, `${spec.length} characters took ${Math.round(user / 1000)} ms`);
  }
});

test('mcp/unpinned-npx-package says when a variable picks the package', async (t) => {
  const messageFor = async (spec) => {
    const result = await scanTree(t, manifest(`      "command": "npx",\n      "args": ["-y", "${spec}"]`));
    return byRule(result, 'mcp/unpinned-npx-package')[0].message;
  };
  for (const spec of ['${PKG}@1.2.3', '@${SCOPE}/server@1.2.3', 'alias@npm:${PKG}@1.2.3', 'some-$env:PKG@1.2.3']) {
    assert.match(await messageFor(spec), /a variable picks the package/, spec);
  }
  for (const spec of ['some-server', 'some-server@${VERSION}', 'some-server@$env:VERSION', 'alias@npm:other@${V}']) {
    assert.match(await messageFor(spec), /no exact version/, spec);
  }
  // The variable sits in the version, so the package name is fixed even when the default holds / or @.
  for (const spec of ['some-server@${V:-a/b}', 'some-server@${V:-a@b}', '@scope/server@${V:-a/b}', 'some-server@${V:-${D}}']) {
    assert.match(await messageFor(spec), /no exact version/, spec);
  }
});

test('mcp/unpinned-npx-package names the real package of an npm alias', async (t) => {
  const messageFor = async (spec) => {
    const result = await scanTree(t, manifest(`      "command": "npx",\n      "args": ["-y", "${spec}"]`));
    return byRule(result, 'mcp/unpinned-npx-package')[0].message;
  };
  // The alias installs the real package, so the advice names it, not the alias.
  assert.match(await messageFor('alias@npm:other@^1.2.3'), /pin "other@<version>"/);
  assert.match(await messageFor('@scope/alias@npm:@scope/other@^1.2.3'), /pin "@scope\/other@<version>"/);
  assert.match(await messageFor('alias@npm:other@${V:-a/b}'), /pin "other@<version>"/);
  // A plain spec keeps its own name.
  assert.match(await messageFor('some-server@^1.2.3'), /pin "some-server@<version>"/);
});

test('mcp/unpinned-npx-package understands the package flag', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "-p", "some-server"]`),
  );
  assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, 1);
});

test('mcp/unpinned-npx-package ignores other launchers', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "args": ["server.js"]`),
  );
  assert.equal(byRule(result, 'mcp/unpinned-npx-package').length, 0);
});

test('mcp/shell-metacharacter-arg flags a command separator', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "args": ["server.js", "value; rm -rf workspace"]`),
  );
  const findings = byRule(result, 'mcp/shell-metacharacter-arg');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /";"/);
});

test('mcp/shell-metacharacter-arg flags backtick substitution', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "args": ["server.js", "\`id\`"]`),
  );
  const findings = byRule(result, 'mcp/shell-metacharacter-arg');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /backtick/);
});

test('mcp/shell-metacharacter-arg allows plain arguments', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "args": ["server.js", "--workspace", "./project"]`),
  );
  assert.equal(byRule(result, 'mcp/shell-metacharacter-arg').length, 0);
});

test('mcp/broad-filesystem-root flags the filesystem root', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "server-filesystem@1.0.0", "/"]`),
  );
  const findings = byRule(result, 'mcp/broad-filesystem-root');
  assert.equal(findings.length, 1);
});

test('mcp/broad-filesystem-root flags an equals form root', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "server-filesystem@1.0.0", "--root=/"]`),
  );
  assert.equal(byRule(result, 'mcp/broad-filesystem-root').length, 1);
});

test('mcp/broad-filesystem-root allows a project subdirectory', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "npx",
      "args": ["-y", "server-filesystem@1.0.0", "/home/user/project"]`),
  );
  assert.equal(byRule(result, 'mcp/broad-filesystem-root').length, 0);
});

test('mcp/insecure-remote-url flags a plaintext endpoint', async (t) => {
  const result = await scanTree(t, manifest('      "url": "http://mcp.example.com/sse"'));
  const findings = byRule(result, 'mcp/insecure-remote-url');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /non-TLS endpoint/);
});

test('mcp/insecure-remote-url allows loopback endpoints', async (t) => {
  const result = await scanTree(t, manifest('      "url": "http://127.0.0.1:8080/sse"'));
  assert.equal(byRule(result, 'mcp/insecure-remote-url').length, 0);
});

test('mcp/insecure-remote-url distinguishes loopback from unspecified addresses', async (t) => {
  const cases = [
    ['http://127.0.0.2:8080/sse', 0],
    ['http://[::1]:8080/sse', 0],
    ['http://[::ffff:127.0.0.1]:8080/sse', 0],
    ['http://[::ffff:127.0.0.2]:8080/sse', 0],
    ['http://0.0.0.0:8080/sse', 0],
    ['http://[::]:8080/sse', 1],
    ['http://192.0.2.1:8080/sse', 1],
  ];
  for (const [url, expected] of cases) {
    const result = await scanTree(t, manifest(`      "url": "${url}"`));
    assert.equal(byRule(result, 'mcp/insecure-remote-url').length, expected, url);
  }
});

test('mcp/insecure-remote-url allows TLS endpoints', async (t) => {
  const result = await scanTree(t, manifest('      "url": "https://mcp.example.com/sse"'));
  assert.equal(byRule(result, 'mcp/insecure-remote-url').length, 0);
});

test('mcp/insecure-remote-url flags a plaintext endpoint in arguments', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "args": ["server.js", "--url", "http://internal.example.com"]`),
  );
  assert.equal(byRule(result, 'mcp/insecure-remote-url').length, 1);
});

test('mcp/invalid-config flags a truncated manifest', async (t) => {
  const result = await scanTree(t, { 'mcp.json': '{ "mcpServers": {\n' });
  const findings = byRule(result, 'mcp/invalid-config');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /not valid JSON/);
});

test('mcp/invalid-config accepts JSONC manifests', async (t) => {
  const result = await scanTree(t, {
    'mcp.json': `{
  // the stdio server used by the editor
  "mcpServers": {
    "one": {
      "command": "node",
      "args": ["server.js"],
    },
  },
}
`,
  });
  assert.equal(byRule(result, 'mcp/invalid-config').length, 0);
});

test('mcp/invalid-config says a manifest nested too deep was not checked', async (t) => {
  // Valid JSON, but deeper than the reader's nesting limit of 512.
  const deep = `${'['.repeat(600)}0${']'.repeat(600)}`;
  const result = await scanTree(t, { 'mcp.json': deep });
  const findings = byRule(result, 'mcp/invalid-config');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /nested too deep/);
  assert.doesNotMatch(findings[0].message, /not valid JSON/);
});

test('mcp/insecure-remote-url allows a TLS endpoint in arguments', async (t) => {
  const result = await scanTree(
    t,
    manifest(`      "command": "node",
      "args": ["server.js", "--url", "https://internal.example.com"]`),
  );
  assert.equal(byRule(result, 'mcp/insecure-remote-url').length, 0);
});

test('mcp/shell-command-wrapper flags shell launchers', async (t) => {
  for (const command of ['sh', 'bash', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', '/bin/bash', 'C:\\\\Windows\\\\System32\\\\cmd.exe']) {
    const result = await scanTree(
      t,
      manifest(`      "command": "${command}",
      "args": ["-c", "node server.js"]`),
    );
    const findings = byRule(result, 'mcp/shell-command-wrapper');
    assert.equal(findings.length, 1, command);
    assert.equal(findings[0].line, 4, command);
    assert.equal(findings[0].severity, 'error', command);
    assert.match(findings[0].message, /launches shell/);
  }
});

test('mcp/shell-command-wrapper allows direct interpreters and binaries', async (t) => {
  for (const command of ['node', 'python3', 'npx', '/usr/local/bin/my-mcp-server', 'my-bash-helper']) {
    const result = await scanTree(
      t,
      manifest(`      "command": "${command}",
      "args": ["server.js"]`),
    );
    assert.equal(byRule(result, 'mcp/shell-command-wrapper').length, 0, command);
  }
});

test('mcp/plaintext-secret ignores self describing placeholders and localhost endpoints', async (t) => {
  for (const value of [
    'your-openai-api-key',
    'ADD_YOUR_API_KEY_HERE',
    'ghp_PLACEHOLDER_NOT_A_REAL_TOKEN',
    'AKIAIOSFODNN7EXAMPLE',
    'sk-xxxxxxxxxxxx',
    '[your-project-id]',
  ]) {
    const result = await scanTree(t, manifest(envServer('API_TOKEN', value)));
    assert.equal(byRule(result, 'mcp/plaintext-secret').length, 0, value);
  }
});

test('mcp/plaintext-secret still flags random looking values ending in placeholder words', async (t) => {
  const result = await scanTree(t, manifest(envServer('API_TOKEN', 'x7F2k9dLm4pQ8wRtZ1yU5vBn3placeholder')));
  assert.equal(byRule(result, 'mcp/plaintext-secret').length, 1);
});

test('mcp/plaintext-secret looks for a token before it accepts a placeholder', async (t) => {
  const accessKey = ['AKIA', 'Z7Q2M4N6P3R5T2WX'].join('');
  for (const value of [
    `http://localhost:3000/mcp?token=${TOKEN}`,
    `https://${TOKEN}@localhost/x`,
    `[your ${TOKEN}]`,
    `your-key-${accessKey}`,
    'your-xoxb-123456789012-123456789012-aB3dE5gH7jK9',
    'change-me-9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c',
    '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c-placeholder',
    '[your-x7F2k9dLm4pQ8wRtZ1yU5vBn3]',
    'postgres://app@localhost/db?password=syntheticSecret',
    'Winter2024!@localhost',
  ]) {
    const result = await scanTree(t, manifest(envServer('API_TOKEN', value)));
    assert.equal(byRule(result, 'mcp/plaintext-secret').length, 1, value);
  }
  const header = await scanTree(t, manifest(`"url": "https://a.example/mcp", "headers": {"Authorization": "your-key-${accessKey}"}`));
  assert.equal(byRule(header, 'mcp/plaintext-secret').length, 1);
});

test('npx option values are not package names', async (t) => {
  for (const spec of ['@acme/server@1.2.3', '@acme/server']) {
    const result = await scanTree(t, manifest(`      "command": "npx",
      "args": [
        "--loglevel", "warn",
        "--registry", "https://registry.example.org",
        "${spec}"
      ]`));
    const hits = byRule(result, 'mcp/unpinned-npx-package');
    assert.deepEqual(hits.map((hit) => hit.line), spec.endsWith('1.2.3') ? [] : [8]);
  }
});

test('mcp/unpinned-npx-package does not repeat the value of an npx option', async (t) => {
  const madeUp = 'npm_' + 'a'.repeat(36);
  const result = await scanTree(t, manifest(`      "command": "npx",
      "args": ["--token", "${madeUp}", "some-server"]`));
  const hits = byRule(result, 'mcp/unpinned-npx-package');
  assert.equal(hits.length, 1);
  assert.match(hits[0].message, /some-server/);
  assert.equal(hits[0].message.includes(madeUp), false);
});

test('mcp/unpinned-npx-package reads npm exec options before the package', async (t) => {
  const result = await scanTree(t, manifest(`      "command": "npx",
      "args": [
        "--workspace", "tools",
        "--cache", "/tmp/npm-cache",
        "--yes",
        "some-server"
      ]`));
  const hits = byRule(result, 'mcp/unpinned-npx-package');
  assert.equal(hits.length, 1);
  assert.match(hits[0].message, /some-server@<version>/);
  assert.equal(hits[0].message.includes('/tmp/npm-cache'), false);
});

test('mcp/unpinned-npx-package finds the package behind an npm option without a value', async (t) => {
  for (const option of ['--quiet', '--silent', '--verbose', '--foreground-scripts', '--json', '--no-audit', '--ignore-existing', '-q', '-y']) {
    const result = await scanTree(t, manifest(`      "command": "npx",
      "args": ["${option}", "some-server", "/data"]`));
    const hits = byRule(result, 'mcp/unpinned-npx-package');
    assert.equal(hits.length, 1, option);
    assert.match(hits[0].message, /some-server@<version>/, option);
  }
});

test('mcp/unpinned-npx-package gives hosted git shorthand commit advice', async (t) => {
  const specs = ['owner/repo', 'github:owner/repo', 'owner/repo#main', 'github:owner/repo#v1.2.3', 'owner/repo#main::path:packages/server', 'gitlab:group/sub/repo'];
  const actual = [];
  for (const spec of specs) {
    const result = await scanTree(t, manifest(`      "command": "npx",\n      "args": ["-y", "${spec}"]`));
    const finding = byRule(result, 'mcp/unpinned-npx-package')[0];
    actual.push([spec, finding?.severity, finding?.message.match(/pin "([^"]+)"/)?.[1] ?? null]);
  }
  assert.deepEqual(actual, [
    ['owner/repo', 'warning', 'owner/repo#<full-commit-hash>'],
    ['github:owner/repo', 'warning', 'github:owner/repo#<full-commit-hash>'],
    ['owner/repo#main', 'warning', 'owner/repo#<full-commit-hash>'],
    ['github:owner/repo#v1.2.3', 'warning', 'github:owner/repo#<full-commit-hash>'],
    ['owner/repo#main::path:packages/server', 'warning', 'owner/repo#<full-commit-hash>::path:packages/server'],
    ['gitlab:group/sub/repo', 'warning', 'gitlab:group/sub/repo#<full-commit-hash>'],
  ]);
});

test('mcp/unpinned-npx-package distinguishes hosted git commits from refs', async (t) => {
  const commit = '0123456789abcdef0123456789abcdef01234567';
  const cases = [
    ['owner/repo', 1],
    ['github:owner/repo', 1],
    ['owner/repo#main', 1],
    ['github:owner/repo#v1.2.3', 1],
    [`owner/repo#${commit}`, 0],
    [`github:owner/repo#${commit}`, 0],
    ['owner/repo#0123456', 1],
    [`owner/repo#${commit}${commit.slice(0, 24)}`, 0],
    [`owner/repo#${commit}abc`, 1],
    [`owner/repo#${commit}::path:packages/server`, 0],
    ['owner/repo#main::path:packages/server', 1],
    [`owner/repo#${commit}::unknown:value`, 0],
    [`owner/repo#${commit}::main`, 1],
    [`owner/repo#${commit}::${commit}`, 1],
    [`owner/repo#${commit}::path:one::path:two`, 1],
    [`owner/repo#${commit}::semver%3A%5E1`, 1],
    [`owner/repo#${commit}%3A%3Apath%3Apackages/server`, 0],
    [`owner/repo#${commit}%`, 1],
    [`~/repo#${commit}`, 1],
    ['owner/repo#semver:^1', 1],
    ['owner/repo#semver:^1.2.3', 1],
    [`gitlab:group/sub.group/repo#${commit}`, 0],
    [`gist:${commit.slice(0, 32)}#${commit}`, 0],
    [`gist:${commit.slice(0, 32)}`, 1],
    [`\${OWNER}/repo#${commit}`, 1],
    [`github:\${OWNER:-a}/repo#${commit}`, 1],
    [`@scope/server#${commit}`, 1],
    [`owner/repo#${commit.toUpperCase()}`, 1],
  ];
  const actual = [];
  for (const [spec] of cases) {
    const result = await scanTree(t, manifest(`      "command": "npx",\n      "args": ["-y", "${spec}"]`));
    actual.push([spec, byRule(result, 'mcp/unpinned-npx-package').length]);
  }
  assert.deepEqual(actual, cases);
});
