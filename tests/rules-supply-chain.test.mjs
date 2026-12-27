import test from 'node:test';
import assert from 'node:assert/strict';
import { symlink } from 'node:fs/promises';
import path from 'node:path';
import { scan } from '../src/engine.mjs';
import { byRule, makeTree, scanTree } from './helpers.mjs';

test('supply-chain/lifecycle-script flags curl piped to sh in postinstall', async (t) => {
  const pkg = JSON.stringify({
    name: 'demo',
    scripts: {
      postinstall: 'curl -fsSL https://example.com/install.sh | sh',
    },
  }, null, 2);
  const result = await scanTree(t, { 'package.json': `${pkg}\n` });
  const findings = byRule(result, 'supply-chain/lifecycle-script');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 4);
  assert.equal(findings[0].column, 20);
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-829');
  assert.match(findings[0].message, /postinstall/);
});

test('supply-chain/lifecycle-script flags wget in preinstall', async (t) => {
  const pkg = JSON.stringify({
    name: 'demo',
    scripts: {
      preinstall: 'wget -q https://example.com/setup.sh -O setup.sh',
    },
  }, null, 2);
  const result = await scanTree(t, { 'packages/app/package.json': `${pkg}\n` });
  const findings = byRule(result, 'supply-chain/lifecycle-script');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 4);
  assert.match(findings[0].message, /curl or wget/);
});

test('supply-chain/lifecycle-script flags node -e in install', async (t) => {
  const pkg = JSON.stringify({
    name: 'demo',
    scripts: {
      install: 'node -e "process.exit(0)"',
    },
  }, null, 2);
  const result = await scanTree(t, { 'package.json': `${pkg}\n` });
  const findings = byRule(result, 'supply-chain/lifecycle-script');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 4);
  assert.match(findings[0].message, /inline JavaScript/);
});

test('supply-chain/lifecycle-script flags calls to scripts outside the repository', async (t) => {
  const pkg = JSON.stringify({
    name: 'demo',
    scripts: {
      postinstall: 'node ../shared/bootstrap.js',
    },
  }, null, 2);
  const result = await scanTree(t, { 'package.json': `${pkg}\n` });
  const findings = byRule(result, 'supply-chain/lifecycle-script');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /outside the repository/);
});

test('supply-chain/lifecycle-script allows a local build script in postinstall', async (t) => {
  const pkg = JSON.stringify({
    name: 'demo',
    scripts: {
      postinstall: 'node ./scripts/build.js',
    },
  }, null, 2);
  const result = await scanTree(t, { 'package.json': `${pkg}\n` });
  assert.equal(byRule(result, 'supply-chain/lifecycle-script').length, 0);
});

test('supply-chain/lifecycle-script stays clean when no lifecycle scripts exist', async (t) => {
  const pkg = JSON.stringify({
    name: 'demo',
    scripts: {
      build: 'node -e "console.log(1)"',
      test: 'curl -fsSL https://example.com | sh',
    },
  }, null, 2);
  const result = await scanTree(t, { 'package.json': `${pkg}\n` });
  assert.equal(byRule(result, 'supply-chain/lifecycle-script').length, 0);
});

test('supply-chain/lifecycle-script ignores malformed package.json files', async (t) => {
  const result = await scanTree(t, { 'package.json': '{ not valid json' });
  assert.equal(byRule(result, 'supply-chain/lifecycle-script').length, 0);
});

test('supply-chain/git-url-dependency flags git URLs, HTTP tarballs, file paths, and GitHub shorthands', async (t) => {
  const pkg = [
    '{',
    '  "name": "demo",',
    '  "dependencies": {',
    '    "from-git": "git+https://github.com/example-org/pkg.git#main",',
    '    "from-git-proto": "git://github.com/example-org/other.git",',
    '    "from-http": "http://example.com/pkg-1.0.0.tgz",',
    '    "from-https": "https://example.com/pkg-1.0.0.tgz",',
    '    "from-shorthand": "example-org/example-pkg",',
    '    "from-scp-ssh": "git@github.com:example-org/scp-pkg.git",',
    '    "from-ssh-url": "ssh://git@github.com/example-org/ssh-pkg.git",',
    '    "from-gist": "gist:11081aaa281"',
    '  },',
    '  "devDependencies": {',
    '    "local-lib": "file:../../../local-lib",',
    '    "relative-lib": "../../../relative-lib"',
    '  },',
    '  "optionalDependencies": {',
    '    "opt-shorthand": "example-org/opt-pkg#v1.2.3"',
    '  },',
    '  "peerDependencies": {',
    '    "peer-git": "github:example-org/peer-pkg"',
    '  }',
    '}',
    '',
  ].join('\n');

  const result = await scanTree(t, { 'apps/web/package.json': pkg });
  const findings = byRule(result, 'supply-chain/git-url-dependency');

  assert.equal(findings.length, 12);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-1357');
  assert.equal(findings[0].line, 4);
  assert.equal(findings[0].column, 17);
  assert.match(findings[0].message, /from-git/);
  assert.match(findings[2].message, /from-http/);
  assert.match(findings[4].message, /from-shorthand/);
  assert.match(findings[5].message, /from-scp-ssh.*git URL/);
  assert.match(findings[6].message, /from-ssh-url.*git URL/);
  assert.match(findings[7].message, /from-gist.*repository shorthand/);
  assert.match(findings[8].message, /local-lib/);
  assert.match(findings[9].message, /relative-lib.*local file path/);
  assert.match(findings[10].message, /opt-shorthand/);
  assert.match(findings[11].message, /peer-git/);
});

test('supply-chain/git-url-dependency ignores semver ranges and workspace protocol', async (t) => {
  const pkg = JSON.stringify(
    {
      name: 'clean-app',
      dependencies: {
        express: '^4.21.0',
        '@types/node': '~20.19.0',
        'exact-pkg': '1.2.3',
        'range-pkg': '>=1.0.0 <2.0.0',
        'internal-core': 'workspace:*',
        'internal-ui': 'workspace:^1.0.0',
        'aliased-pkg': 'npm:@scope/pkg@^1.0.0',
      },
      devDependencies: {
        vitest: '^3.0.0',
      },
    },
    null,
    2,
  );

  const result = await scanTree(t, { 'package.json': `${pkg}\n` });
  assert.equal(byRule(result, 'supply-chain/git-url-dependency').length, 0);
});

test('supply-chain/git-url-dependency accepts a full commit and a package of the same repository, and nothing near them', async (t) => {
  const commit = '0123456789abcdef0123456789abcdef01234567';
  const own = Object.fromEntries(['packages/lib', 'apps/web/lib', 'packages/@scope/a b', 'apps/web/node_modules/x', '.git/x', 'dist/lib', 'vendor/lib', 'packages/left-out'].map((folder) => [`${folder}/package.json`, '{}\n']));
  const reported = async (specs, manifest = 'apps/web/package.json') => {
    const dependencies = Object.fromEntries(specs.map((spec, index) => [`d${index}`, spec]));
    const root = await makeTree(t, { ...own, [manifest]: `${JSON.stringify({ dependencies }, null, 2)}\n` });
    const canLink = await symlink(path.join(root, 'packages/lib'), path.join(root, 'linked')).then(() => true, () => false);
    if (process.platform !== 'win32') assert.ok(canLink);
    const result = await scan({ root, config: { exclude: ['packages/left-out/**'] } });
    return byRule(result, 'supply-chain/git-url-dependency').filter(({ file }) => file === manifest).map((finding) => specs[finding.line - 3]);
  };
  assert.deepEqual(await reported([
    `git+https://git.example.com/a/b.git#${commit}`,
    `git+ssh://git@github.com/a/b.git#${commit}`,
    `git@github.com:a/b.git#${commit}`,
    `https://github.com/a/b.git#${commit}`,
    `github:a/b#${commit}`,
    `a/b#${commit}`,
    'file:../../packages/lib',
    'file:lib',
    './lib',
    'file:../../packages/@scope/a b/',
  ]), []);
  // npm reads each of these as a folder that ends in "#...", also outside the project.
  const outside = [`../outside#${commit}`, `./..#${commit}`, `../..#${commit}`, `file:../outside#${commit}`, `./lib#${commit}`];
  assert.deepEqual(await reported(outside), outside);
  assert.deepEqual(await reported(outside, 'package.json'), outside);
  const kept = [
    'a/b#main',
    'a/b#v1.2.3',
    'a/b#semver:^1.0.0',
    `a/b#${commit.slice(0, 7)}`,
    `a/b#${commit}0`,
    `a/b#${commit}#main`,
    `a/b#heads/${commit}`,
    // npm reads these as the name of a branch or tag.
    `a/b#${commit.toUpperCase()}`,
    `git+https://git.example.com/a/b.git#${commit.replace('a', 'A')}`,
    `https://github.com/a/b.git#commit=${commit}`,
    `github:../b#${commit}`,
    // Only the three hosts are git for npm in this form, any other is a folder.
    `git@host:../../../../outside#${commit}`,
    `git@example.com:a/b.git#${commit}`,
    `git@github.com:../b#${commit}`,
    `https://github.com/../b#${commit}`,
    'a/b',
    // Without encryption somebody on the way can answer, and "#" behind an archive is no commit.
    `git://github.com/a/b.git#${commit}`,
    `git+http://github.com/a/b.git#${commit}`,
    `http://github.com/a/b.git#${commit}`,
    `https://example.com/a/b.tgz#${commit}`,
    `https://github.com/a/b/archive/main.tar.gz#${commit}`,
    // Not a folder of this repository, or not surely one.
    'file:../../../lib',
    'file:lib/../../../../lib',
    'file:/opt/lib',
    'file:///opt/lib',
    'file:~/lib',
    'file:%2e%2e/%2e%2e/%2e%2e/lib',
    'file:..\\..\\..\\lib',
    // Folders that this scan does not read.
    'file:node_modules/x',
    'file:../../.git/x',
    '../../dist/lib',
    '../../vendor/lib',
    'file:../../packages/left-out',
    'file:../../linked',
    'file:../../packages/none',
    // Nobody reviews what is in an archive.
    'file:../../vendor/lib-1.0.0.tgz',
    './lib.tar.gz',
  ];
  assert.deepEqual(await reported(kept), kept);
});

test('supply-chain/git-url-dependency handles malformed JSON without throwing', async (t) => {
  const result = await scanTree(t, { 'package.json': '{ "dependencies": \n' });
  assert.equal(byRule(result, 'supply-chain/git-url-dependency').length, 0);
});

test('supply-chain/npmrc-strict-ssl-off flags disabled verification in any spacing', async (t) => {
  for (const line of [
    'strict-ssl=false',
    'strict-ssl = false',
    '  strict-ssl\t=\tfalse  ',
    'strict-ssl="false"',
    'strict-ssl=false ; internal proxy',
  ]) {
    const result = await scanTree(t, { 'apps/web/.npmrc': `save-exact=true\r\n${line}\r\n` });
    const findings = byRule(result, 'supply-chain/npmrc-strict-ssl-off');
    assert.equal(findings.length, 1, line);
    assert.equal(findings[0].severity, 'error');
    assert.equal(findings[0].cwe, 'CWE-319');
    assert.equal(findings[0].line, 2);
    assert.equal(findings[0].column, line.indexOf('strict') + 1);
    assert.match(findings[0].message, /certificate verification/);
  }
});

test('supply-chain/npmrc-strict-ssl-off flags registries without https and hides the URL', async (t) => {
  const result = await scanTree(t, {
    '.npmrc': [
      'registry=http://user:example@registry.example.com/',
      '@example-org:registry = http://npm.example.com/',
      '',
    ].join('\n'),
  });
  const findings = byRule(result, 'supply-chain/npmrc-strict-ssl-off');
  assert.deepEqual(findings.map((finding) => finding.line), [1, 2]);
  assert.match(findings[1].message, /@example-org:registry/);
  for (const finding of findings) assert.doesNotMatch(finding.message, /example\.com/);
});

test('supply-chain/npmrc-strict-ssl-off ignores comments, https and environment references', async (t) => {
  const result = await scanTree(t, {
    '.npmrc': [
      '# strict-ssl=false',
      '  ; registry=http://registry.example.com/',
      'strict-ssl=true',
      'registry=https://registry.example.com/',
      '@example-org:registry="https://npm.example.com/"',
      '@other-org:registry=${NPM_REGISTRY}',
      'noproxy=registry=http',
      '',
    ].join('\n'),
  });
  assert.equal(byRule(result, 'supply-chain/npmrc-strict-ssl-off').length, 0);
});

test('supply-chain/pip-http-index-url flags index options and hides URL credentials', async (t) => {
  const result = await scanTree(t, {
    'python/requirements-dev.txt': [
      '--index-url "http://user:secret@example.test/simple"',
      '  -i http://example.test:8080/simple',
      '--index-url=HTTP://example.test/simple',
      '-ihttp://example.test/simple',
      '-i \\',
      '  http://example.test/simple',
    ].join('\r\n'),
    'python/constraints-test.txt': '--index-url=http://example.test/simple\n',
  });
  const findings = byRule(result, 'supply-chain/pip-http-index-url');
  assert.equal(findings.length, 6);
  assert.deepEqual(findings.map(({ line, column }) => [line, column]), [
    [1, 1], [1, 1], [2, 3], [3, 1], [4, 1], [5, 1],
  ]);
  for (const finding of findings) {
    assert.equal(finding.cwe, 'CWE-319');
    assert.doesNotMatch(finding.message, /secret|example\.test/);
  }
});

test('supply-chain/pip-http-index-url flags pip.conf and pip.ini at the option key', async (t) => {
  const result = await scanTree(t, {
    'pip.conf': '[global]\r\n  INDEX_URL = http://example.test/simple\r\n',
    'pip.ini': '[install]\nindex-url =\n    http://example.test/simple\n',
  });
  const findings = byRule(result, 'supply-chain/pip-http-index-url');
  assert.deepEqual(findings.map(({ line, column }) => [line, column]), [[2, 3], [2, 1]]);
});

test('supply-chain/pip-http-index-url keeps secure, loopback and unrelated values clean', async (t) => {
  const result = await scanTree(t, {
    'requirements.txt': [
      '--index-url https://pypi.org/simple',
      '-i http://localhost:8080/simple',
      '-i http://127.0.0.1:8080/simple',
      '-i http://[::1]/simple',
      '-i http://',
      '--index-url ${PIP_INDEX_URL}',
      '--index-url http://${PIP_HOST}/simple',
      '# --index-url http://example.test/simple',
      '--find-links "--index-url=http://example.test/simple"',
      '--extra-index-url http://example.test/simple',
      'demo @ http://example.test/demo.whl',
      'demo==1.2 --index-url http://example.test/simple',
    ].join('\n'),
    'pip.ini': '[global]\n; index-url = http://example.test/simple\nextra-index-url = http://example.test/simple\nindex-url = http://127.1.2.3/simple\n',
    'notes.txt': '--index-url http://example.test/simple\n',
  });
  assert.deepEqual(byRule(result, 'supply-chain/pip-http-index-url'), []);
});

test('supply-chain/pip-http-index-url checks the real host even if user info resembles loopback', async (t) => {
  const result = await scanTree(t, {
    'requirements.txt': '-i http://localhost@example.test/simple\n-i http://localhost.example.test/simple\n',
  });
  assert.equal(byRule(result, 'supply-chain/pip-http-index-url').length, 2);
});

test('supply-chain/pip-extra-index-url flags requirements forms and hides URLs', async (t) => {
  const result = await scanTree(t, {
    'requirements.txt': [
      '--extra-index-url https://user:secret-pass@private.example.com/simple',
      '--extra-index-url=https://other.example.com/simple',
      '  --extra-index-url "https://quoted.example.com/simple"',
      '--extra-index-url \\',
      '  https://continued.example.com/simple',
      'requests==2.32.3',
      '',
    ].join('\n'),
  });
  const findings = byRule(result, 'supply-chain/pip-extra-index-url');
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [
    [1, 1],
    [2, 1],
    [3, 3],
    [4, 1],
  ]);
  for (const finding of findings) {
    assert.equal(finding.severity, 'warning');
    assert.equal(finding.cwe, 'CWE-427');
    assert.equal(finding.docsUrl, 'docs/rules.md#supply-chainpip-extra-index-url');
    assert.match(finding.message, /--index-url/);
    assert.doesNotMatch(finding.message, /example\.com|secret-pass/);
  }
});

test('supply-chain/pip-extra-index-url flags pip.conf entries including CRLF, underscore and multiline values', async (t) => {
  const result = await scanTree(t, {
    'pip.conf': [
      '[global]',
      'extra-index-url = https://user:secret-pass@private.example.com/simple',
      'extra_index_url: https://alt.example.com/simple',
      '[install]',
      '  --extra-index-url = https://prefixed.example.com/simple',
      '  extra-index-url =',
      '    https://first.example.com/simple',
      '    https://second.example.com/simple',
      '',
    ].join('\r\n'),
  });
  const findings = byRule(result, 'supply-chain/pip-extra-index-url');
  assert.deepEqual(findings.map((finding) => [finding.line, finding.column]), [
    [2, 1],
    [3, 1],
    [5, 3],
    [6, 3],
  ]);
  for (const finding of findings) {
    assert.equal(finding.severity, 'warning');
    assert.equal(finding.cwe, 'CWE-427');
    assert.doesNotMatch(finding.message, /example\.com|secret-pass/);
  }
});

test('supply-chain/pip-extra-index-url handles nested requirements filenames and caps findings', async (t) => {
  const lines = Array.from({ length: 105 }, () => '--extra-index-url https://private.example.com/simple');
  const result = await scanTree(t, {
    'backend/requirements-dev.txt': `${lines.join('\n')}\n`,
  });
  assert.equal(byRule(result, 'supply-chain/pip-extra-index-url').length, 100);
  assert.ok(result.diagnostics.some((entry) => entry.code === 'finding-limit'));
});

test('supply-chain/pip-extra-index-url ignores index-url, comments, option values and unrelated files', async (t) => {
  const result = await scanTree(t, {
    'requirements.txt': [
      '--index-url https://pypi.example.com/simple',
      '# --extra-index-url https://private.example.com/simple',
      'requests==2.32.3 # --extra-index-url https://private.example.com/simple',
      '--extra-index-url',
      '--extra-index-url=',
      '--trusted-host --extra-index-url',
      '',
    ].join('\n'),
    'pip.conf': [
      'extra-index-url = https://outside-section.example.com/simple',
      '[global]',
      '# extra-index-url = https://commented.example.com/simple',
      '; extra_index_url = https://semicolon.example.com/simple',
      'index-url = https://pypi.example.com/simple',
      'extra-index-url =',
      '  # only a comment',
      '',
    ].join('\r\n'),
    'notes.txt': '--extra-index-url https://private.example.com/simple\n',
  });
  assert.equal(byRule(result, 'supply-chain/pip-extra-index-url').length, 0);
});

const PIP_RULE = 'supply-chain/pip-trusted-host';

test('pip trusted hosts report exact option positions and CWE', async (t) => {
  const result = await scanTree(t, {
    'requirements-dev.txt': '# comment\n  --trusted-host packages.example.test\n--trusted-host=other.example.test\n',
    'config/pip.conf': '[global]\n  trusted-host = packages.example.test\n[install]\ntrusted-host: other.example.test\n',
  });
  const findings = byRule(result, PIP_RULE);
  assert.deepEqual(findings.map(({ file, line, column }) => [file, line, column]), [
    ['config/pip.conf', 2, 3], ['config/pip.conf', 4, 1],
    ['requirements-dev.txt', 2, 3], ['requirements-dev.txt', 3, 1],
  ]);
  for (const finding of findings) {
    assert.equal(finding.severity, 'error');
    assert.equal(finding.cwe, 'CWE-295');
    assert.match(finding.message, /certificate verification/);
  }
});

test('pip trusted hosts ignore comments, option values and nearby clean forms', async (t) => {
  const result = await scanTree(t, {
    'requirements.txt': [
      '# --trusted-host packages.example.test',
      '--index-url https://packages.example.test/simple',
      'demo==1.2.3 # --trusted-host ignored.example.test',
      '--find-links "--trusted-host=not-an-option"',
      '--trusted-hostname packages.example.test',
      '--trusted-host=',
      '--trusted-host',
      '',
    ].join('\n'),
    'pip.conf': '[global]\n# trusted-host = packages.example.test\n; trusted-host = other.example.test\ncert = ca.pem\nindex-url = https://packages.example.test/simple\ntrusted-hostname = packages.example.test\ntrusted-host =\n',
    'notes.txt': '--trusted-host packages.example.test\n',
    'setup.cfg': '[global]\ntrusted-host = packages.example.test\n',
  });
  assert.deepEqual(byRule(result, PIP_RULE), []);
});

test('pip options support quoted values, CRLF and line continuations', async (t) => {
  const result = await scanTree(t, {
    'nested/requirements-prod.txt': '--trusted-host \\\r\n  "packages.example.test"\r\n',
    'pip.conf': '[global]\ntrusted-host =\n    packages.example.test\n    other.example.test\n',
  });
  const findings = byRule(result, PIP_RULE);
  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map(({ line, column }) => [line, column]), [[1, 1], [2, 1]]);
});

test('pip configuration requires a section and respects multiline values', async (t) => {
  const result = await scanTree(t, {
    'pip.conf': 'trusted-host = outside.example.test\n[global]\nfind-links =\n    trusted-host = literal.example.test\nTRUSTED-HOST = packages.example.test\n',
  });
  assert.deepEqual(byRule(result, PIP_RULE).map(({ line, column }) => [line, column]), [[5, 1]]);
});

for (const key of ['trusted-host', 'trusted_host', '--trusted-host', 'TRUSTED_HOST', '--TRUSTED_HOST']) {
  test(`pip configuration normalizes ${key}`, async (t) => {
    const result = await scanTree(t, {
      'pip.conf': `[global]\n  ${key} = packages.example.test\n[install]\n${key}:\n    other.example.test\n`,
    });
    assert.deepEqual(byRule(result, PIP_RULE).map(({ line, column }) => [line, column]), [[2, 3], [4, 1]]);
  });
}

test('pip configuration normalization preserves near misses and empty values', async (t) => {
  const result = await scanTree(t, {
    'pip.conf': [
      '[global]',
      'trusted_hostname = packages.example.test',
      '--trusted-hostname = packages.example.test',
      '-trusted-host = packages.example.test',
      '----trusted-host = packages.example.test',
      'trusted__host = packages.example.test',
      '# trusted_host = packages.example.test',
      '; --trusted-host = packages.example.test',
      'trusted_host =',
      '--trusted-host =',
      'cert = ca.pem',
      '    --trusted-host = literal.example.test',
      '',
    ].join('\n'),
    'requirements.txt': '--trusted_host packages.example.test\n--TRUSTED-HOST packages.example.test\n',
  });
  assert.deepEqual(byRule(result, PIP_RULE), []);
});

test('pip trusted hosts cap findings deterministically', async (t) => {
  for (const name of ['requirements.txt', 'pip.conf']) {
    const content = name === 'pip.conf'
      ? '[global]\n' + 'trusted-host = packages.example.test\n'.repeat(120)
      : '--trusted-host packages.example.test\n'.repeat(120);
    const result = await scanTree(t, { [name]: content });
    const findings = byRule(result, PIP_RULE);
    assert.equal(findings.length, 100);
    assert.equal(findings[99].line, name === 'pip.conf' ? 101 : 100);
  }
});

test('pip trusted hosts are found with Windows line endings and in constraints and pip.ini files', async (t) => {
  const result = await scanTree(t, {
    'pip.conf': '[global]\r\ntrusted-host = packages.example.test\r\n',
    'pip.ini': '[global]\r\ntrusted-host = packages.example.test\r\n',
    'constraints.txt': '--trusted-host packages.example.test\r\n',
  });
  assert.deepEqual(byRule(result, PIP_RULE).map(({ file, line }) => [file, line]), [['constraints.txt', 1], ['pip.conf', 2], ['pip.ini', 2]]);
});

test('pip options after a requirement do nothing', async (t) => {
  const result = await scanTree(t, {
    'requirements.txt': 'demo==1.0 --trusted-host packages.example.test\ndemo==1.0 \\\n  --trusted-host packages.example.test\n',
  });
  assert.deepEqual(byRule(result, PIP_RULE), []);
});

test('a comment behind an option hides the lines joined to it, a line that is only a comment does not', async (t) => {
  const options = '--trusted-host a.example.test --extra-index-url https://a.example.test/simple';
  const index = '--index-url http://a.example.test/simple';
  const result = await scanTree(t, {
    'requirements-hidden.txt': `--pre # mirror \\\n${options} \\\n${index}\n`,
    'requirements-ends.txt': `--pre # mirror \\\n# note \\\n${index} ${options}\n`,
    'requirements-note.txt': `  # mirror \\\n${index} ${options}\n`,
  });
  for (const rule of [PIP_RULE, 'supply-chain/pip-extra-index-url', 'supply-chain/pip-http-index-url']) {
    assert.deepEqual(byRule(result, rule).map(({ file, line }) => [file, line]), [['requirements-ends.txt', 3], ['requirements-note.txt', 2]], rule);
  }
});

test('pip options are found behind escapes, several backslashes and a section header with text', async (t) => {
  const result = await scanTree(t, {
    'requirements-escape.txt': '--trusted-host\\=a.example.test\n',
    'requirements-lines.txt': '\\\\\n--trusted-host a.example.test\n',
    'pip.conf': '[global] note\ntrusted-host = a.example.test\n',
  });
  assert.deepEqual(byRule(result, PIP_RULE).map(({ file, line }) => [file, line]), [['pip.conf', 2], ['requirements-escape.txt', 1], ['requirements-lines.txt', 2]]);
});

test('pip rules read lines that end with a lone carriage return', async (t) => {
  const result = await scanTree(t, {
    'requirements.txt': '# comment\r--trusted-host packages.example.test\rflask==3.0.0\n  --index-url http://packages.example.test/simple\n',
    'pip.conf': '[global]\rextra-index-url = https://packages.example.test/simple\r',
  });
  const places = (id) => byRule(result, id).map(({ file, line, column }) => [file, line, column]);
  assert.deepEqual(places('supply-chain/pip-trusted-host'), [['requirements.txt', 1, 11]]);
  assert.deepEqual(places('supply-chain/pip-http-index-url'), [['requirements.txt', 2, 3]]);
  assert.deepEqual(places('supply-chain/pip-extra-index-url'), [['pip.conf', 1, 10]]);
});
