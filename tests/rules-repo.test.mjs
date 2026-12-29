import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, cpuNow, scanTree } from './helpers.mjs';

const TOKEN = `ghp_u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8d`;

test('repo/hardcoded-token flags a vendor token shape', async (t) => {
  const result = await scanTree(t, { 'src/config.js': `export const key = "${TOKEN}";\n` });
  const findings = byRule(result, 'repo/hardcoded-token');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].cwe, 'CWE-798');
});

test('repo/hardcoded-token flags a token in a JSON file', async (t) => {
  const result = await scanTree(t, { 'config.json': `{\n  "token": "${TOKEN}"\n}\n` });
  assert.equal(byRule(result, 'repo/hardcoded-token').length, 1);
});

test('repo/hardcoded-token ignores documentation placeholder lines', async (t) => {
  const result = await scanTree(t, { 'docs/setup.md': `Use a token like ${TOKEN} when testing, for example.\n` });
  assert.equal(byRule(result, 'repo/hardcoded-token').length, 0);
});

test('repo/hardcoded-token flags Neon keys and generated database passwords', async (t) => {
  const key = `napi_${'a1b2c3d4'.repeat(8)}`;
  const password = `npg_${'aB3dE6gH9kLm'}`;
  const result = await scanTree(t, {
    '.env': `NEON_API_KEY=${key}\nDATABASE_URL=postgresql://owner:${password}@ep-quiet-sun-a1b2c3d4.eu-central-1.aws.neon.tech/app?sslmode=require\nDATABASE_URL=postgresql://owner:npg_${'aQcWeRgTiYkP'}@ep-quiet-sun-a1b2c3d4.eu-central-1.aws.neon.tech/app\n`,
  });
  const findings = byRule(result, 'repo/hardcoded-token');
  assert.deepEqual(
    findings.map(({ line, column, message }) => [line, column, /Hardcoded (.*) detected/.exec(message)[1]]),
    [
      [1, 14, 'Neon API key'],
      [2, 33, 'Neon database password'],
      [3, 33, 'Neon database password'],
    ],
  );
  assert.ok(!JSON.stringify(result.findings).includes(password));
});

test('repo/hardcoded-token flags OpenAI project keys and Google keys that end in a hyphen', async (t) => {
  const half = 'aB3dE6-gH9_kLm5'.repeat(4);
  const body = `${half}T3Blbk${'FJ'}${half}`;
  const google = `AIza${'aB3dE6gH9kLm'.repeat(3).slice(0, 34)}`;
  const result = await scanTree(t, {
    'src/keys.js': [
      ...['proj', 'svcacct', 'admin'].map((kind) => `const k = "sk-${kind}-${body}-";`),
      `const k = "sk-proj-${'aB3dE6gH9k'.repeat(4)}";`,
      `const k = "${google}-";`,
      `const k = "${google}Z";`,
    ].join('\n'),
  });
  assert.deepEqual(
    byRule(result, 'repo/hardcoded-token').map(({ line, message }) => [line, /Hardcoded (.*) detected/.exec(message)[1]]),
    [
      [1, 'OpenAI API key'],
      [2, 'OpenAI API key'],
      [3, 'OpenAI API key'],
      [4, 'OpenAI API key'],
      [5, 'Google API key'],
      [6, 'Google API key'],
    ],
  );
});

test('repo/hardcoded-token leaves names and longer texts that only look like these keys clean', async (t) => {
  const result = await scanTree(t, {
    'src/names.css': [
      '.sk-proj-card-header-with-a-very-long-class-name-for-the-page {}',
      '.sk-admin-panel-2-column-layout-with-a-very-long-class-name {}',
      '.sk-proj-myComponent2-class-name-with-a-very-long-description {}',
      'src/sk-proj-userProfile2-settings-page-with-a-very-long-name.js',
      'sk-proj-rotationSchedule2025-is-required-for-production-deployments',
      'sk-svcacct-ConfigurationFileNameWithoutAnyDigitAtAll',
      'sk-proj-aB3dE6gH9k',
      `AIza${'aB3dE6gH9kLm'.repeat(4)}`,
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/hardcoded-token'), []);
});

test('repo/hardcoded-token leaves names that only start like a Neon key clean', async (t) => {
  const result = await scanTree(t, {
    'addon.c': [
      'napi_create_function(env, name);',
      `napi_${'a1b2c3d4'.repeat(7)}`,
      'npg_connectionpool npg_CONNECTIONPOOL npg_12345678901234',
      'npg_aB3dE6 my_npg_aB3dE6gH9kLm',
      'const npg_createClient = npg_httpClient2(npg_connectionPool2);',
      `npg_${'aB3dE6gH9kLm'}aB3dE6gH9kLm`,
      'postgresql://owner:npg_your_password@ep-quiet-sun-a1b2c3d4.eu-central-1.aws.neon.tech/app',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/hardcoded-token'), []);
});

test('repo/hardcoded-token leaves MCP manifests to the mcp rules', async (t) => {
  const result = await scanTree(t, {
    'mcp.json': `{\n  "mcpServers": {\n    "one": {\n      "command": "node",\n      "env": { "SERVICE_TOKEN": "${TOKEN}" }\n    }\n  }\n}\n`,
  });
  assert.equal(byRule(result, 'repo/hardcoded-token').length, 0);
  assert.equal(byRule(result, 'mcp/plaintext-secret').length, 1);
});

// Built from parts so that this file holds no whole header for the self-scan.
const PEM_HEADER = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
const PEM_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1GB4t7NXp98C3SC6';

test('repo/hardcoded-token leaves a private key header that no key can follow clean', async (t) => {
  const result = await scanTree(t, {
    'docs/keys.md': `The file must start with \`${PEM_HEADER}\`.\n`,
    'src/check.js': `export const isPem = (text) => /^${PEM_HEADER}/.test(text);\n`,
    'src/flow.py': `def valid(value):\n    return value.startswith("${PEM_HEADER}") and value.endswith(\n        "-----END PRIVATE KEY-----"\n    )\n`,
  });
  assert.deepEqual(byRule(result, 'repo/hardcoded-token'), []);
});

test('repo/hardcoded-token still reports a private key header that a key can follow', async (t) => {
  const cases = {
    'joined.js': `const key = "${PEM_HEADER}" +\n  "\\n${PEM_BODY}";\n`,
    'template.js': `const key = \`${PEM_HEADER}\` + \`\\n${PEM_BODY}\`;\n`,
    'lines.js': `const lines = [\n  "${PEM_HEADER}",\n  "${PEM_BODY}",\n];\n`,
    'escaped.js': `const key = "${PEM_HEADER}\\n${PEM_BODY}";\n`,
    'single.js': `const key = '${PEM_HEADER}\\n${PEM_BODY}';\n`,
    'block.yaml': `key: |\n  ${PEM_HEADER}\n  ${PEM_BODY}\n`,
    'encrypted.pem': `${['-----BEGIN', 'RSA', 'PRIVATE KEY-----'].join(' ')}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n${PEM_BODY}\n`,
    'pieces.js': `const parts = ["${PEM_HEADER}", "MI", "IE", "vQ", "IB", "AD", "AN", "Bg", "kq", "hk", "iG", "9w", "0B"];\n`,
    'later.js': `const doc = "${PEM_HEADER}";\nconst body = "${PEM_BODY}";\n`,
    'end.js': `const pem = '${PEM_HEADER}';\nconst end = '-----END PRIVATE KEY-----';\n`,
    'short-pieces.js': `const a = '${PEM_BODY.slice(0, 12)}';\nconst b = '${PEM_BODY.slice(12, 24)}';\nconst c = '${PEM_BODY.slice(24, 36)}';\nconst ok = (text) => text.startsWith('-----BEGIN CERTIFICATE-----');\nconst pem = '${PEM_HEADER}' + a + b + c + '-----END PRIVATE KEY-----';\n`,
    'pieces-above.js': `const a = '${PEM_BODY.slice(0, 24)}';\nconst b = '${PEM_BODY.slice(24, 48)}';\nconst pem = '${PEM_HEADER}' + a + b + '-----END PRIVATE KEY-----';\n`,
    'pieces-below.js': `const end = '-----END PRIVATE KEY-----';\nconst pem = '${PEM_HEADER}';\nconst a = '${PEM_BODY.slice(0, 24)}';\n`,
    'above.js': `const end = '-----END PRIVATE KEY-----';\nconst body = '${PEM_BODY}';\nconst pem = '${PEM_HEADER}' + body + end;\n`,
    'above-without-end.js': `const body = '${PEM_BODY.slice(0, 52)}';\nconst pem = '${PEM_HEADER}' + '\\n' + body;\n`,
    'ellipsis.md': `${PEM_HEADER}...${PEM_BODY}\n`,
  };
  for (const [name, text] of Object.entries(cases)) {
    const result = await scanTree(t, { [name]: text });
    const findings = byRule(result, 'repo/hardcoded-token');
    assert.equal(findings.length, 1, name);
    assert.match(findings[0].message, /private key block/, name);
  }
});

test('repo/dangerous-eval flags eval', async (t) => {
  const result = await scanTree(t, { 'src/app.js': 'const value = eval(input);\n' });
  const findings = byRule(result, 'repo/dangerous-eval');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
  assert.equal(findings[0].column, 15);
});

test('repo/dangerous-eval ignores comments', async (t) => {
  const result = await scanTree(t, { 'src/app.js': '// eval(input) was removed for security reasons\n' });
  assert.equal(byRule(result, 'repo/dangerous-eval').length, 0);
});

test('repo/dangerous-eval ignores string contents', async (t) => {
  const result = await scanTree(t, { 'src/app.js': 'const label = "eval(input)";\n' });
  assert.equal(byRule(result, 'repo/dangerous-eval').length, 0);
});

test('repo/dangerous-eval reads on after an apostrophe in JSX text', async (t) => {
  const result = await scanTree(t, { 'src/a.jsx': '<p>it\'s {eval(x)}</p>\n', 'src/b.js': "const a = 'eval(x)';\nconst b = 'a\\\neval(x)';\n", 'src/c.js': `${"\\'".repeat(200000)}\n` });
  assert.deepEqual(byRule(result, 'repo/dangerous-eval').map(({ file, line }) => [file, line]), [['src/a.jsx', 1]]);
});

test('repo/dangerous-eval flags new Function', async (t) => {
  const result = await scanTree(t, { 'src/app.js': 'const fn = new Function("return 1");\n' });
  const findings = byRule(result, 'repo/dangerous-eval');
  assert.equal(findings.length, 1);
  assert.match(findings[0].message, /new Function\(\)/);
});

test('repo/dangerous-html-sink flags innerHTML assignment', async (t) => {
  const result = await scanTree(t, { 'src/app.js': 'document.body.innerHTML = userInput;\n' });
  const findings = byRule(result, 'repo/dangerous-html-sink');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].cwe, 'CWE-79');
});

test('repo/dangerous-html-sink ignores complete string and null HTML assignments', async (t) => {
  const result = await scanTree(t, {
    'src/app.js': [
      'chart.innerHTML = "";',
      'button.innerHTML = "Copied!"',
      'node.outerHTML = null;',
      'node.innerHTML = /* clear */ \'it\\\'s ready\';',
      'if (ready) { node.outerHTML = "Done" }',
      'node.outerHTML = `Done`;',
      'node.innerHTML = "last"',
    ].join('\n'),
    'src/index.html': '<script>node.innerHTML = "Ready";</script>\n',
  });
  assert.deepEqual(byRule(result, 'repo/dangerous-html-sink'), []);
});

test('repo/dangerous-html-sink ignores joined fixed strings and bracketed fixed values', async (t) => {
  const result = await scanTree(t, {
    'src/app.js': [
      'el.innerHTML = "a" + "b";',
      'el.outerHTML = (null);',
      'node.innerHTML = ("<b>Ready</b>");',
      "node.innerHTML = (\"a\" + 'b' + `c`);",
      'node.innerHTML = "a" + ("b");',
      'node.innerHTML = "a" +',
      '  "b";',
      'node.innerHTML = "a"',
      '  + "b";',
      'node.innerHTML = ((null));',
      'node.innerHTML = "a" + "b"',
      'done();',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/dangerous-html-sink'), []);
});

test('repo/dangerous-html-sink still flags a variable among joined fixed strings', async (t) => {
  const result = await scanTree(t, {
    'src/app.js': [
      'node.innerHTML = "<b>" + name + "</b>";',
      'node.innerHTML = "a" + name;',
      'node.innerHTML = (name);',
      'node.innerHTML = ("a" + name);',
      'node.innerHTML = "a" + `hi ${name}`;',
      'node.innerHTML = "a" + "b"',
      '  + name;',
    ].join('\n'),
  });
  const findings = byRule(result, 'repo/dangerous-html-sink');
  assert.deepEqual(findings.map(({ line }) => line), [1, 2, 3, 4, 5, 6]);
});

test('repo/dangerous-html-sink keeps the finding when brackets or pieces are not fixed', async (t) => {
  for (const value of [
    '("a", b)', '"a" + (b)', '("a").concat(b)', '"a" + "b" + f()', '"a" + ("b", c)', '("a") ? b : c',
    '(null) || b', '(null) + b', '"a" +\n  b', '("a"\n  + b)', '"a" + "b".concat(c)', '("a" + "b")[c]', '"a" + (', '"a" +',
  ]) {
    const result = await scanTree(t, { 'src/app.js': `node.innerHTML = ${value};\n` });
    assert.equal(byRule(result, 'repo/dangerous-html-sink').length, 1, value);
  }
  const quiet = 'node.innerHTML += "a" + "b";\nnode.innerHTML = "a" /* one */ + /* two */ "b";\nnode.innerHTML = "a" + // one\n  "b";\n';
  assert.deepEqual(byRule(await scanTree(t, { 'src/app.js': quiet }), 'repo/dangerous-html-sink'), []);
});

test('repo/dangerous-html-sink stays fast on long joined and deeply bracketed values', async (t) => {
  for (const [value, count] of [
    [`"a"${' + "a"'.repeat(150000)}`, 0],
    [`${'('.repeat(300000)}"a"${')'.repeat(300000)}`, 0],
    ['('.repeat(600000), 1],
    [`"a"${' + ("a"'.repeat(80000)}`, 1],
    [`"a";${'n.innerHTML = "a" + ("b") + '.repeat(30000)}c`, 30000],
  ]) {
    const start = cpuNow();
    const result = await scanTree(t, { 'src/app.js': `node.innerHTML = ${value};\n` });
    assert.equal(byRule(result, 'repo/dangerous-html-sink').length > 0, count > 0, value.slice(0, 40));
    assert.ok(cpuNow() - start < 5000, value.slice(0, 40));
  }
});

test('repo/dangerous-html-sink still flags literals within larger expressions', async (t) => {
  const result = await scanTree(t, {
    'src/app.js': [
      'node.innerHTML = "a" + value;',
      'node.outerHTML = "a" /* keep scanning across comments */',
      '  + value;',
      'node.innerHTML = `hello ${value}`;',
      'node.innerHTML = "a"',
      '  .replace("a", value);',
      'node.innerHTML = null',
      '  ?? value;',
      'node.outerHTML = "a" /*',
      '*/ + value;',
      'node.innerHTML = `a',
      '` value',
    ].join('\n'),
  });
  const findings = byRule(result, 'repo/dangerous-html-sink');
  assert.deepEqual(findings.map(({ line }) => line), [1, 2, 4, 5, 7, 9, 11]);
});

test('a line comment ends at every line break of the language', async (t) => {
  const breaks = ['\n', '\r', '\r\n', '\u2028', '\u2029'];
  const files = {};
  breaks.forEach((end, index) => {
    files[`src/html${index}.js`] = `node.innerHTML = "a" // note${end}  + value;`;
    files[`src/eval${index}.js`] = `start(); // note${end}eval(input);`;
    files[`src/text${index}.jsx`] = `const a = <p>don't</p>; // it's${end}eval(input);`;
  });
  breaks.slice(0, 3).forEach((end, index) => {
    files[`src/shell${index}.py`] = `import subprocess\n# it's a note${end}subprocess.run(command, shell=True)${end}`;
  });
  const result = await scanTree(t, files);
  assert.deepEqual(byRule(result, 'repo/dangerous-html-sink').map(({ file }) => file).sort(), breaks.map((_, index) => `src/html${index}.js`));
  assert.equal(byRule(result, 'repo/dangerous-eval').length, breaks.length * 2);
  assert.equal(byRule(result, 'repo/python-subprocess-shell-true').length, 3);
});

test('repo/dangerous-html-sink flags dangerouslySetInnerHTML in JSX', async (t) => {
  const result = await scanTree(t, {
    'src/View.jsx': 'export const View = (props) => <div dangerouslySetInnerHTML={{ __html: props.html }} />;\n',
  });
  assert.equal(byRule(result, 'repo/dangerous-html-sink').length, 1);
});

test('repo/dangerous-html-sink flags document.write', async (t) => {
  const result = await scanTree(t, { 'src/legacy.js': 'document.write(payload);\n' });
  assert.equal(byRule(result, 'repo/dangerous-html-sink').length, 1);
});

test('repo/child-process-injection flags an interpolated exec', async (t) => {
  const result = await scanTree(t, {
    'src/run.js': `import { exec } from 'node:child_process';\nexec(\`ls \${directory}\`);\n`,
  });
  const findings = byRule(result, 'repo/child-process-injection');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].cwe, 'CWE-78');
});

test('repo/child-process-injection flags string concatenation', async (t) => {
  const result = await scanTree(t, {
    'src/run.js': `import { exec } from 'node:child_process';\nexec('ls ' + directory);\n`,
  });
  assert.equal(byRule(result, 'repo/child-process-injection').length, 1);
});

test('repo/child-process-injection allows a constant command', async (t) => {
  const result = await scanTree(t, {
    'src/run.js': `import { exec } from 'node:child_process';\nexec('ls -la');\n`,
  });
  assert.equal(byRule(result, 'repo/child-process-injection').length, 0);
});

test('repo/child-process-injection allows an execFile argument array', async (t) => {
  const result = await scanTree(t, {
    'src/run.js': `import { execFile } from 'node:child_process';\nexecFile('ls', ['-la'], callback);\n`,
  });
  assert.equal(byRule(result, 'repo/child-process-injection').length, 0);
});

test('repo/child-process-injection ignores a file that only mentions child_process in a comment', async (t) => {
  const call = 'db.exec(`DELETE FROM ${TABLE} WHERE id = 1`);\n';
  const result = await scanTree(t, {
    'line.js': `// This runs SQL, not child_process.\n${call}`,
    'block.ts': `/*\n * This runs SQL, not \`child_process\`.\n */\n${call}`,
    'trailing.js': `const TABLE = 'jobs'; // not child_process\n${call}`,
  });
  assert.deepEqual(byRule(result, 'repo/child-process-injection'), []);
});

test('repo/child-process-injection keeps a load next to a comment that mentions child_process', async (t) => {
  const note = '// Uses child_process.\n';
  const files = {
    'require.js': `${note}const cp = require('child_process');\ncp.exec(cmd + x);\n`,
    'node.js': `${note}const cp = require("node:child_process");\ncp.exec(cmd + x);\n`,
    'import.mjs': `${note}import { exec } from 'node:child_process';\nexec(cmd + x);\n`,
    'dynamic.mjs': `${note}const cp = await import('node:child_process');\ncp.exec(cmd + x);\n`,
    'equals.ts': `${note}import cp = require('child_process');\ncp.exec(cmd + x);\n`,
    'placeholder.js': `${note}const s = \`\${require(\`child_process\`).execSync(cmd + x)}\`;\n`,
    'url.js': `const u = 'http://x', g = '/*'; const cp = require('child_process');\ncp.exec(cmd + x);\n`,
    'jsx.jsx': `const a = <p>src/*</p>;\nconst cp = require('child_process');\n/* end */\ncp.exec(cmd + x);\n`,
    'global.js': `child_process.exec(cmd + x); ${note}`,
  };
  const result = await scanTree(t, files);
  const found = new Set(byRule(result, 'repo/child-process-injection').map((finding) => finding.file));
  assert.deepEqual([...found].sort(), Object.keys(files).sort());
});

test('repo/child-process-injection ignores exec on a regex literal', async (t) => {
  const result = await scanTree(t, {
    'src/hash.js': [
      `import { execFile } from 'node:child_process';`,
      `const ok = /^sha/.exec(text + 'x');`,
      `const flagged = /^sha/i.exec(text + 'x');`,
    ].join('\n') + '\n',
  });
  assert.equal(byRule(result, 'repo/child-process-injection').length, 0);
});

test('repo/child-process-injection ignores exec on regex constants', async (t) => {
  const result = await scanTree(t, {
    'src/hash.js': [
      `import { execFile } from 'node:child_process';`,
      'const NAME = /^md5/i;',
      'const match = NAME.exec(text.slice(start, start + length));',
      `const REGEXP_NAME = new RegExp('^md5', 'i');`,
      'const other = REGEXP_NAME.exec(text + suffix);',
    ].join('\n') + '\n',
  });
  assert.equal(byRule(result, 'repo/child-process-injection').length, 0);
});

test('repo/child-process-injection still flags execSync on a regex-named receiver', async (t) => {
  const result = await scanTree(t, {
    'src/hash.js': [
      `import { execSync } from 'node:child_process';`,
      'const NAME = /^md5/i;',
      'NAME.execSync(cmd + x);',
    ].join('\n') + '\n',
  });
  assert.equal(byRule(result, 'repo/child-process-injection').length, 1);
});

test('repo/child-process-injection keeps finding real child_process exec calls', async (t) => {
  const result = await scanTree(t, {
    'src/bare.js': `import { exec } from 'node:child_process';\nexec(cmd + x);\n`,
    'src/receiver.js': `const cp = require('node:child_process');\ncp.exec(cmd + x);\n`,
    'src/module.js': `import child_process from 'node:child_process';\nchild_process.exec(cmd + x);\n`,
    'src/require.js': `require('child_process').exec(cmd + x);\nrequire('node:child_process').exec(cmd + x);\n`,
    'src/unknown.js': `const cp = require('node:child_process');\nconst tool = makeTool();\ntool.exec(cmd + x);\n`,
    'src/alias.js': `import { exec as run } from 'node:child_process';\nrun(cmd + x);\n`,
  });
  const findings = byRule(result, 'repo/child-process-injection');
  assert.deepEqual(
    findings.map((finding) => finding.file).sort(),
    ['src/bare.js', 'src/module.js', 'src/receiver.js', 'src/require.js', 'src/require.js', 'src/unknown.js'],
  );
});

test('repo/child-process-injection keeps exec calls that may not be on a regex', async (t) => {
  const head = `const child = require('child_process');\n`;
  const cases = {
    'parameter.js': 'const cp = /^a/;\nfunction run(cp, x) { cp.exec(cmd + x); }\n',
    'arrow.js': 'const cp = /^a/;\nconst run = (x, cp) => cp.exec(cmd + x);\n',
    'rest.js': 'const cp = /^a/;\nfunction run(...cp) { cp.exec(cmd + x); }\n',
    'catch.js': 'const cp = /^a/;\ntry { a(); } catch (cp) { cp.exec(cmd + x); }\n',
    'destructured.js': 'function a() { const cp = /^a/; }\nconst { cp } = tools;\ncp.exec(cmd + x);\n',
    'other-scope.js': `const cp = require('child_process');\nfunction run(x) { cp.exec(cmd + x); }\nfunction parse(text) { const cp = /^a/; return cp.exec(text); }\n`,
    'imported.js': `import * as cp from 'child_process';\nfunction a() { const cp = /^a/; }\ncp.exec(cmd + x);\n`,
    'let.js': 'let cp = /^a/;\ncp = child;\ncp.exec(cmd + x);\n',
    'after-call.js': `const cp = RegExp('a') && child;\ncp.exec(cmd + x);\n`,
    'after-call-line.js': `const cp = RegExp('a')\n  || child;\ncp.exec(cmd + x);\n`,
    'member-of-call.js': `const cp = new RegExp('a').tool;\ncp.exec(cmd + x);\n`,
    'after-literal.js': 'const cp = /a/ && child;\ncp.exec(cmd + x);\n',
    'private.js': 'const cp = /^a/;\nclass A { #cp = child; run(x) { this.#cp.exec(cmd + x); } }\n',
    'property.js': 'const cp = /^a/;\ntool. cp.exec(cmd + x);\ntool\n  .cp\n  .exec(cmd + x);\n',
    'division.js': 'const b = 1;\nconst r = a / b / cp.exec(cmd + x);\n',
    'letters.js': 'const cp = /^a/;\nécp.exec(cmd + x);\n',
  };
  const result = await scanTree(t, Object.fromEntries(Object.entries(cases).map(([name, text]) => [name, head + text])));
  const found = new Set(byRule(result, 'repo/child-process-injection').map((finding) => finding.file));
  assert.deepEqual([...found].sort(), Object.keys(cases).sort());
  assert.equal(byRule(result, 'repo/child-process-injection').filter((finding) => finding.file === 'property.js').length, 2);
});

test('repo/child-process-injection ignores more ways to use a regex', async (t) => {
  const head = `const child = require('child_process');\n`;
  const result = await scanTree(t, {
    'slashes.js': `${head}const m = /a\\/b[/"]/g.exec(text + x);\n`,
    'optional.js': `${head}const RE = /a/;\nconst m = RE?.exec(text + x);\n`,
    'lines.js': `${head}const RE = /a/\nconst m = RE\n  .exec(text + x);\n`,
    'nested-call.js': `${head}const RE = new RegExp(join('(', list(1)), 'g');\nRE.lastIndex = 0;\nconst m = RE.exec(text + x);\n`,
    'argument.js': `${head}const RE = /a/;\ntext.replace(RE, 'b');\ntext.match(RE);\nconst m = RE.exec(text + x);\n`,
    'twice.js': `${head}function a() { const re = /a/; return re.exec(text + x); }\nfunction b() { const re = /b/; return re.exec(text + x); }\n`,
    'typed.ts': `${head}const RE: RegExp = /a/;\nconst m = RE.exec(text + x);\n`,
  });
  assert.deepEqual(byRule(result, 'repo/child-process-injection'), []);
});

test('repo/missing-security-policy warns when no policy exists', async (t) => {
  const result = await scanTree(t, { 'package.json': '{"name": "demo"}\n' });
  const findings = byRule(result, 'repo/missing-security-policy');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, '.');
  assert.equal(findings[0].severity, 'warning');
  assert.match(findings[0].message, /No SECURITY.md/);
});

test('repo/missing-security-policy points at the README when one exists', async (t) => {
  const result = await scanTree(t, {
    'README.md': '# demo\n',
    'package.json': '{"name": "demo"}\n',
  });
  const findings = byRule(result, 'repo/missing-security-policy');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, 'README.md');
});

test('repo/missing-security-policy is satisfied by a root SECURITY.md', async (t) => {
  const result = await scanTree(t, { 'SECURITY.md': '# Security\n', 'package.json': '{}\n' });
  assert.equal(byRule(result, 'repo/missing-security-policy').length, 0);
});

test('repo/missing-security-policy is satisfied by .github/SECURITY.md', async (t) => {
  const result = await scanTree(t, { '.github/SECURITY.md': '# Security\n', 'package.json': '{}\n' });
  assert.equal(byRule(result, 'repo/missing-security-policy').length, 0);
});

test('repo findings carry remediation metadata', async (t) => {
  const result = await scanTree(t, { 'src/app.js': 'eval(input);\n' });
  const finding = byRule(result, 'repo/dangerous-eval')[0];
  assert.equal(finding.category, 'repo');
  assert.equal(finding.docsUrl, 'docs/rules.md#repodangerous-eval');
  assert.equal(typeof finding.fix, 'string');
  assert.equal(finding.title, 'Code uses a dynamic code execution sink');
});

test('repo/committed-dotenv flags a dotenv file with a non-placeholder value', async (t) => {
  const result = await scanTree(t, {
    '.env': '# Configuration\nAPI_KEY=synthetic-secret-123\n',
  });

  const findings = byRule(result, 'repo/committed-dotenv');

  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, '.env');
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-538');
  assert.match(findings[0].message, /non-placeholder value/);
});

test('repo/committed-dotenv flags supported dotenv filenames', async (t) => {
  const result = await scanTree(t, {
    '.env.local': 'API_KEY=synthetic-key-123\n',
    '.env.production': 'PASSWORD=synthetic-password-123\n',
    '.env.development': 'API_KEY=synthetic-key-123\n',
    '.env.test': 'API_KEY=synthetic-key-123\n',
    '.env.staging': 'API_KEY=synthetic-key-123\n',
    '.env.production.local': 'API_KEY=synthetic-key-123\n',
    'config/production.env': 'SECRET=synthetic-secret-123\n',
  });

  const findings = byRule(result, 'repo/committed-dotenv');

  assert.equal(findings.length, 7);
  assert.deepEqual(
    findings.map((finding) => finding.file).sort(),
    [
      '.env.development',
      '.env.local',
      '.env.production',
      '.env.production.local',
      '.env.staging',
      '.env.test',
      'config/production.env',
    ]
  );
});

test('repo/committed-dotenv ignores placeholders in dotenv templates', async (t) => {
  const result = await scanTree(t, {
    '.env.example': 'API_KEY=your-api-key-here\n',
    '.env.sample': 'PASSWORD=sample-password\n',
    'example.env': 'TOKEN=your-token-here\n',
    'sample.env': 'SECRET=example-secret\n',
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv flags non-placeholder values in dotenv templates', async (t) => {
  const result = await scanTree(t, {
    '.env.example': 'API_KEY=synthetic-key-123\n',
    '.env.sample': 'PASSWORD=synthetic-password-123\n',
    'example.env': 'TOKEN=synthetic-token-123\n',
    'sample.env': 'SECRET=synthetic-secret-123\n',
  });

  const findings = byRule(result, 'repo/committed-dotenv');

  assert.equal(findings.length, 4);
  assert.ok(findings.every((finding) => finding.severity === 'warning'));
});

test('repo/committed-dotenv ignores empty values', async (t) => {
  const result = await scanTree(t, {
    '.env': 'API_KEY=\nPASSWORD=   \nSECRET=""\nTOKEN=\'\'\n',
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv ignores obvious placeholder values', async (t) => {
  const result = await scanTree(t, {
    'template.env': [
      'API_KEY=example',
      'PASSWORD=changeme',
      'TOKEN=<token>',
      'SECRET="changeme"',
      'DATABASE_URL=${DATABASE_URL}',
      'ACCESS_KEY=$ACCESS_KEY',
    ].join('\n'),
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv reports only the first non-placeholder assignment', async (t) => {
  const result = await scanTree(t, {
    '.env': [
      '# Configuration',
      'API_KEY=changeme',
      'PASSWORD=synthetic-password-123',
      'SECRET=synthetic-secret-456',
    ].join('\n'),
  });

  const findings = byRule(result, 'repo/committed-dotenv');

  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
});

test('repo/committed-dotenv ignores commented assignments', async (t) => {
  const result = await scanTree(t, {
    '.env': '# API_KEY=synthetic-secret-123\nAPI_KEY=\n',
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv does not expose values in finding messages', async (t) => {
  const result = await scanTree(t, {
    '.env': 'API_KEY=synthetic-secret-123\n',
  });

  const findings = byRule(result, 'repo/committed-dotenv');

  assert.equal(findings.length, 1);
  assert.ok(!findings[0].message.includes('synthetic-secret-123'));
});

test('repo/committed-dotenv reports the first value that may be a secret, not a setting above it', async (t) => {
  const settings = ['PORT=3000', 'NODE_ENV=production', 'PUBLIC_URL=https://example.com'];
  const result = await scanTree(t, { '.env': settings.join('\n'), 'b.env': [...settings, 'SESSION_KEY=synthetic'].join('\n') });
  assert.deepEqual(byRule(result, 'repo/committed-dotenv').map(({ file, severity, line }) => [file, severity, line]), [['b.env', 'warning', 4]]);
});

test('repo/committed-dotenv ignores placeholders followed by inline comments', async (t) => {
  const result = await scanTree(t, {
    '.env': [
      'API_KEY=changeme # Replace before deployment',
      'PASSWORD="sample-password" # Example password',
      "TOKEN='your-token-here' # Example token",
      'SECRET= # Intentionally empty',
    ].join('\n'),
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv scans test and fixture directories', async (t) => {
  const result = await scanTree(t, {
    'test/.env': 'API_KEY=synthetic-key-123\n',
    'fixtures/.env': 'PASSWORD=synthetic-password-123\n',
  });

  const findings = byRule(result, 'repo/committed-dotenv');

  assert.equal(findings.length, 2);
});

test('repo/committed-dotenv ignores unrelated filenames', async (t) => {
  const result = await scanTree(t, {
    'environment.txt': 'API_KEY=synthetic-key-123\n',
    'env.json': 'PASSWORD=synthetic-password-123\n',
    'config.envrc': 'SECRET=synthetic-secret-123\n',
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv respects rule-specific file suppression', async (t) => {
  const result = await scanTree(t, {
    'fixtures/.env': [
      '# sentinel-ignore-file repo/committed-dotenv -- intentional synthetic fixture',
      'API_KEY=synthetic-key-123',
    ].join('\n'),
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv ignores values that name themselves placeholders', async (t) => {
  const result = await scanTree(t, {
    '.env': [
      'OPENAI_API_KEY=your-openai-api-key',
      'TOKEN_ONE=ADD_YOUR_TOKEN_HERE',
      'TOKEN_TWO=replace-with-your-token',
      'TOKEN_THREE=ghp_PLACEHOLDER_NOT_A_REAL_TOKEN',
      'PROJECT=[your-project-id]',
      'AWS_KEY=AKIAIOSFODNN7EXAMPLE',
      'AWS_SECRET=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      'SAMPLE=sk-xxxxxxxxxxxxxxxxxxxx',
      'LOCAL=http://localhost:8080',
      'DATABASE_URL=postgres://user@localhost/db',
      'FEATURE=true',
    ].join('\n') + '\n',
  });
  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv still flags localhost URLs with a password and random looking values', async (t) => {
  for (const value of [
    'postgres://user:syntheticSecret1@localhost/db',
    'x7F2k9dLm4pQ8wRtZ1yU5vBn3jKplaceholder',
  ]) {
    const result = await scanTree(t, { '.env': `PASSWORD=${value}\n` });
    assert.equal(byRule(result, 'repo/committed-dotenv').length, 1, value);
  }
});

test('repo/missing-security-policy recognizes README extensions beyond markdown', async (t) => {
  for (const name of ['README.rst', 'README.txt', 'README.mdown', 'README.mkd', 'README.markdown', 'README.adoc', 'README']) {
    const result = await scanTree(t, { [name]: 'A project without policy text.\n', 'package.json': '{}\n' });
    const findings = byRule(result, 'repo/missing-security-policy');
    assert.equal(findings.length, 1, name);
    assert.equal(findings[0].file, name, name);
  }
});

test('repo/missing-security-policy still warns when a README speaks of security', async (t) => {
  for (const text of [
    '# demo\n\nSets a strict Content Security Policy header.\n',
    '# demo\n\nThis project has no security policy.\n',
    '# demo\n\n## Security\n\nPasswords are hashed.\n',
    '# demo\n\n## Security groups\n\nOpen port 22.\n',
    '# demo\n\nThis tool reports vulnerabilities in dependencies.\n',
    '# demo\n\nTo report a vulnerability, email the maintainers.\n',
  ]) {
    const result = await scanTree(t, { 'README.md': text, 'package.json': '{}\n' });
    const findings = byRule(result, 'repo/missing-security-policy');
    assert.equal(findings.length, 1, text);
    assert.equal(findings[0].file, 'README.md');
  }
});

const HEX = '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c';
const ACCESS_KEY = ['AKIA', 'Z7Q2M4N6P3R5T2WX'].join('');

test('repo/committed-dotenv reports a real looking value beside a placeholder word or a local host', async (t) => {
  for (const value of [
    `http://localhost:3000/mcp?api_key=${HEX}`,
    'http://localhost:3000/mcp?password=hunter',
    `"http://127.0.0.1/#access_token=${HEX}"`,
    `http://127.0.0.1/#access_token=${HEX}`,
    `true#${HEX}`,
    `http://localhost:3000/hooks/${HEX}`,
    `https://${HEX}@localhost/x`,
    `https://${TOKEN}@localhost/x`,
    `http://localhost:3000/${TOKEN}`,
    'postgres://app@localhost/db?password=syntheticSecret',
    'Winter2024!@localhost',
    'hunter@localhost',
    `your-${HEX}`,
    `change-me-${HEX}`,
    `${HEX}-placeholder`,
    `replace-with-${HEX.slice(0, 32)}`,
    'your-3f2b8c1d-9e4a-4b7c-8d6f-1a2b3c4d5e6f',
    'your-9f8e7d6c5b4a',
    `your-key-${ACCESS_KEY}`,
    `[your-${HEX}]`,
    `[your ${TOKEN}]`,
    'your-xoxb-123456789012-123456789012-aB3dE5gH7jK9',
    'x7F2k9dLm4pQ_8wRtZ1yU5vBn-placeholder',
    'your_db=postgres://admin:hunter@db.prod.example/x',
    'change-meXyzzy',
  ]) {
    const result = await scanTree(t, { '.env': `API_SECRET=${value}\n` });
    assert.equal(byRule(result, 'repo/committed-dotenv').length, 1, value);
  }
});

test('repo/committed-dotenv accepts placeholders with short numbers and plain local addresses', async (t) => {
  const result = await scanTree(t, {
    '.env': [
      'A=your-gpt4o-mini-key',
      'B=replace-with-32-byte-key',
      'C=your_project_id_2024',
      'D=change-me',
      'E=change_me_in_production',
      'F=http://localhost:4200/api/v1/master',
      'G=redis://localhost:6379/0',
      'H=127.0.0.1',
      'I=http://host.docker.internal:8080/',
      'J=postgresql://postgres@127.0.0.1:5432/app',
    ].join('\n') + '\n',
  });
  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv ignores masked values and examples cut short after a key prefix', async (t) => {
  const result = await scanTree(t, {
    '.env.example': [
      'API_KEY=sk-...',
      'PASSWORD=*****',
      'TOKEN=xxxxxxxx',
      'UPPER=XXXXXXXX',
      'PUBLISHABLE_KEY=sb_publishable_...',
      'QUOTED_KEY="sk-..."',
      'MASKED="**********"',
      'COMMENTED=sk-... # example',
    ].join('\n') + '\n',
  });

  assert.equal(byRule(result, 'repo/committed-dotenv').length, 0);
});

test('repo/committed-dotenv still reports near misses of masked and cut short values', async (t) => {
  for (const value of [
    'sk-abc123...',
    'sk-...abc123',
    'sb_publishable_...abcdef1234567890',
    'sb_publishable_Q7mK2vP9xR4tB8nW3zL6aH5c',
    'sb_publishable_xxxxK3m9pQ7rT2wZ8vB5nY1',
    'xxxxxxxx9fK2mQ7rT4wZ8vB5',
    '********mX4kP9qL2',
    'XXXXXXXX9',
    'hunter2...',
  ]) {
    const result = await scanTree(t, { '.env': `API_KEY=${value}\n` });
    assert.equal(byRule(result, 'repo/committed-dotenv').length, 1, value);
  }
});

test('repo/tls-reject-unauthorized-false flags NODE_TLS_REJECT_UNAUTHORIZED set to 0', async (t) => {
  for (const source of [
    "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
    'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
    'process.env.NODE_TLS_REJECT_UNAUTHORIZED = `0`;\n',
    'process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0;\n',
    "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';\n",
    'process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";\n',
    "process.env\n  .NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
    "process.env\n  ['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';\n",
    "process.env /* comment */ .NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
    "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = /* off */ '0';\n",
  ]) {
    const result = await scanTree(t, { 'src/client.js': source });
    const findings = byRule(result, 'repo/tls-reject-unauthorized-false');
    assert.equal(findings.length, 1, source);
    assert.equal(findings[0].line, 1);
    assert.equal(findings[0].column, 1);
    assert.equal(findings[0].severity, 'error');
    assert.equal(findings[0].cwe, 'CWE-295');
    assert.equal(findings[0].docsUrl, 'docs/rules.md#repotls-reject-unauthorized-false');
    assert.match(findings[0].message, /NODE_TLS_REJECT_UNAUTHORIZED/);
  }
});

test('repo/tls-reject-unauthorized-false flags rejectUnauthorized false forms', async (t) => {
  const result = await scanTree(t, {
    'src/agent.ts': [
      'const a = { rejectUnauthorized: false };',
      'const b = {',
      '  rejectUnauthorized:',
      '    false,',
      '};',
      "const c = { 'rejectUnauthorized': false };",
      'const d = { "rejectUnauthorized": false };',
      'const e = { rejectUnauthorized: false as const };',
      'const f = { rejectUnauthorized: false satisfies boolean };',
    ].join('\n') + '\n',
  });
  const findings = byRule(result, 'repo/tls-reject-unauthorized-false');
  assert.equal(findings.length, 6);
  assert.deepEqual(
    findings.map((finding) => finding.line),
    [1, 3, 6, 7, 8, 9],
  );
  assert.ok(findings.every((finding) => /rejectUnauthorized/.test(finding.message)));
});

test('repo/tls-reject-unauthorized-false scans vue, svelte and html files', async (t) => {
  const result = await scanTree(t, {
    'src/App.vue': "<script setup>\nconst opt = { rejectUnauthorized: false };\n</script>\n",
    'src/Widget.svelte': "<script>\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n</script>\n",
    'public/index.html': "<script>\nconst opt = { 'rejectUnauthorized': false };\n</script>\n",
  });
  const findings = byRule(result, 'repo/tls-reject-unauthorized-false');
  assert.equal(findings.length, 3);
  assert.deepEqual(
    findings.map((finding) => finding.file).sort(),
    ['public/index.html', 'src/App.vue', 'src/Widget.svelte'],
  );
});

test('repo/tls-reject-unauthorized-false ignores safe values, comparisons, ternaries, comments and strings', async (t) => {
  const result = await scanTree(t, {
    'src/safe.js': [
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';",
      'process.env.NODE_TLS_REJECT_UNAUTHORIZED = 1;',
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '01';",
      'process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0.5;',
      "if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {}",
      "if (process.env['NODE_TLS_REJECT_UNAUTHORIZED'] == '0') {}",
      'const agent = { rejectUnauthorized: true };',
      'const check = config.rejectUnauthorized === false;',
      'const ternary = ok ? rejectUnauthorized : false;',
      "const quotedTernary = ok ? 'rejectUnauthorized' : false;",
      'const other = { rejectUnauthorized: falsePositive };',
      "myprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
      "// process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'",
      '/* rejectUnauthorized: false */',
      'const msg = "Never set NODE_TLS_REJECT_UNAUTHORIZED = \'0\' or rejectUnauthorized: false";',
      "const bracketMsg = \"process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0'\";",
      "const quotedMsg = \"'rejectUnauthorized': false\";",
    ].join('\n') + '\n',
    'src/App.vue': [
      '<!-- rejectUnauthorized: false -->',
      '<script>',
      "// process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'",
      '</script>',
    ].join('\n') + '\n',
    'public/clean.html': [
      '<!-- rejectUnauthorized: false -->',
      "<!-- process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0' -->",
      '<script>',
      'const agent = { rejectUnauthorized: true };',
      '</script>',
    ].join('\n') + '\n',
  });
  assert.equal(byRule(result, 'repo/tls-reject-unauthorized-false').length, 0);
});

test('repo/tls-reject-unauthorized-false ignores compile-only type tests', async (t) => {
  const result = await scanTree(t, {
    'src/client.test-d.ts': 'expectAssignable<Client>(new Client("", { connect: { rejectUnauthorized: false } }));\n',
    'src/client.ts': 'const agent = { rejectUnauthorized: false };\n',
  });
  const findings = byRule(result, 'repo/tls-reject-unauthorized-false');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, 'src/client.ts');
});

test('repo/tls-reject-unauthorized-false ignores types, prose in templates and longer expressions', async (t) => {
  const result = await scanTree(t, {
    'src/types.ts': [
      'type Options = { rejectUnauthorized: false | true };',
      'interface Agent {',
      '  rejectUnauthorized: false | boolean;',
      '}',
      'const open = { rejectUnauthorized: false || process.env.CI };',
    ].join('\n') + '\n',
    'src/help.jsx': 'const help = <p>Never set rejectUnauthorized: false in production</p>;\n',
    'src/Help.vue': '<template>\n  <code>rejectUnauthorized: false</code>\n</template>\n',
  });
  assert.equal(byRule(result, 'repo/tls-reject-unauthorized-false').length, 0);
});

test('repo/python-subprocess-shell-true flags subprocess calls with shell=True', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'import subprocess',
      'subprocess.run("echo hi", shell=True)',
      'subprocess.Popen(["sh", "-c", cmd], shell=True)',
      'subprocess.call(cmd, shell=True)',
      'subprocess.check_call(cmd, shell=True)',
      'subprocess.check_output(\n  cmd,\n  shell = True\n)',
    ].join('\n') + '\n',
  });
  const findings = byRule(result, 'repo/python-subprocess-shell-true');
  assert.equal(findings.length, 5);
  assert.deepEqual(
    findings.map((f) => f.line),
    [2, 3, 4, 5, 6]
  );
});

test('repo/python-subprocess-shell-true flags calls under an imported name', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'from subprocess import run, Popen as P',
      'import subprocess as sp',
      '',
      'run(cmd, shell=True)',
      'P(cmd, shell=True)',
      'sp.run(cmd, shell=True)',
      'from subprocess import (',
      '    check_output,',
      '    PIPE,',
      ')',
      'check_output(cmd, shell=True)',
      'import os, subprocess as sub',
      'sub.call(cmd, shell=True)',
    ].join('\n') + '\n',
  });
  const findings = byRule(result, 'repo/python-subprocess-shell-true');
  assert.deepEqual(
    findings.map((f) => f.line),
    [4, 5, 6, 11, 13]
  );
});

test('repo/python-subprocess-shell-true ignores a name that was not imported from subprocess', async (t) => {
  const result = await scanTree(t, {
    'bare.py': 'run(cmd, shell=True)\nsp.run(cmd, shell=True)\n',
    'other.py': 'from helpers import run\nrun(cmd, shell=True)\n',
    'other-module.py': 'from helpers import subprocess as sp\nsp.run(cmd, shell=True)\n',
    'commented.py': [
      '# from subprocess import run',
      '# import subprocess as sp',
      'DOC = "from subprocess import Popen as P"',
      'run(cmd, shell=True)',
      'sp.run(cmd, shell=True)',
      'P(cmd, shell=True)',
    ].join('\n') + '\n',
    'not-a-function.py': 'from subprocess import PIPE as run\nrun(cmd, shell=True)\n',
    'plain.py': 'import subprocess\nsp.run(cmd, shell=True)\n',
    'wrapper.py': 'from subprocess import call\n\nclass Tool:\n    def call(self, cmd, shell=True):\n        pass\n',
    'nested.py': 'from subprocess import run\nrun(build(shell=True))\nrun(cmd, shell=False)\n',
  });
  assert.equal(byRule(result, 'repo/python-subprocess-shell-true').length, 0);
});

test('repo/python-subprocess-shell-true ignores comments, strings and near-misses', async (t) => {
  const result = await scanTree(t, {
    'clean.py': [
      'import subprocess',
      '# subprocess.run("echo hi", shell=True)',
      'DOC = """subprocess.run("echo hi", shell=True)"""',
      "MSG = 'Never pass shell=True to subprocess.run'",
      'subprocess.run(["echo", "shell=True"])',
      'subprocess.run(["echo", arg], shell=False)',
      'subprocess.run(["echo", arg])',
    ].join('\n') + '\n',
  });
  assert.equal(byRule(result, 'repo/python-subprocess-shell-true').length, 0);
});

test('repo/python-subprocess-shell-true looks at the arguments of the call itself, also in broken files', async (t) => {
  const result = await scanTree(t, {
    'nested.py': [
      'subprocess.run(build(shell=True))',
      'subprocess.run(build("(", a), shell=True)',
      'subprocess.run(subprocess.run(cmd, shell=True).stdout)',
      'subprocess.run(cmd, shell=True, input=subprocess.check_output(cmd, shell=True))',
    ].join('\n') + '\n',
  });
  const found = byRule(result, 'repo/python-subprocess-shell-true');
  assert.deepEqual(found.map((f) => [f.line, f.column]), [[2, 1], [3, 16], [4, 1], [4, 39]]);

  const start = cpuNow();
  const open = await scanTree(t, { 'open.py': 'subprocess.run('.repeat(60000) });
  assert.equal(byRule(open, 'repo/python-subprocess-shell-true').length, 0);
  assert.ok(cpuNow() - start < 5000);
});

test('repo/python-tempfile-mktemp flags calls through the module and imported names', async (t) => {
  const result = await scanTree(t, {
    'module.py': 'import tempfile\npath = tempfile.mktemp()\nother = tempfile . mktemp(suffix=".log")\n',
    'alias.py': 'import os, tempfile as tf\npath = tf.mktemp()\n',
    'direct.py': 'from tempfile import mktemp\npath = mktemp()\n',
    'renamed.py': 'from tempfile import (\n    mkstemp,\n    mktemp as temp_name,\n)\npath = temp_name()\n',
    'star.py': 'from tempfile import *\npath = mktemp()\n',
    'nested.py': 'import tempfile\nopen(tempfile.mktemp(), "w").write(tempfile.mktemp())\n',
  });
  const findings = byRule(result, 'repo/python-tempfile-mktemp');
  assert.deepEqual(
    findings.map((f) => [f.file, f.line, f.column]),
    [
      ['alias.py', 2, 8],
      ['direct.py', 2, 8],
      ['module.py', 2, 8],
      ['module.py', 3, 9],
      ['nested.py', 2, 6],
      ['nested.py', 2, 36],
      ['renamed.py', 5, 8],
      ['star.py', 2, 8],
    ]
  );
  assert.match(findings[0].message, /mkstemp/);
});

test('repo/python-tempfile-mktemp ignores safe calls, comments, strings and other mktemp names', async (t) => {
  const result = await scanTree(t, {
    'safe.py': [
      'import tempfile',
      'from tempfile import mkstemp, NamedTemporaryFile',
      'fd, path = tempfile.mkstemp()',
      'with tempfile.NamedTemporaryFile() as handle:',
      '    pass',
      'with tempfile.TemporaryDirectory() as folder:',
      '    pass',
      'root = tempfile.mkdtemp()',
      'mkstemp()',
    ].join('\n') + '\n',
    'text.py': [
      '# tempfile.mktemp() is unsafe',
      'DOC = """tempfile.mktemp()"""',
      "MSG = 'from tempfile import mktemp'",
      'mktemp()',
    ].join('\n') + '\n',
    'other.py': 'from helpers import mktemp\nmktemp()\n',
    'method.py': 'import tempfile\nself.tempfile.mktemp()\ntmp_path_factory.mktemp("data")\n',
    'defined.py': 'from tempfile import mktemp\n\nclass Files:\n    def mktemp(self):\n        pass\n',
    'uncalled.py': 'import tempfile\nname = tempfile.mktemp\n',
  });
  assert.equal(byRule(result, 'repo/python-tempfile-mktemp').length, 0);
});

test('repo/python-tempfile-mktemp stays fast on broken files', async (t) => {
  const start = cpuNow();
  const result = await scanTree(t, {
    'open.py': 'mktemp('.repeat(60000),
    'imports.py': 'from tempfile import ('.repeat(20000),
  });
  assert.equal(byRule(result, 'repo/python-tempfile-mktemp').length, 0);
  assert.ok(cpuNow() - start < 5000);
});

const SSL_RULE = 'repo/python-ssl-unverified-context';

test('repo/python-ssl-unverified-context flags calls and default context assignments', async (t) => {
  const result = await scanTree(t, {
    'module.py': [
      'import ssl',
      'ctx = ssl._create_unverified_context()',
      'other = ssl . _create_unverified_context()',
    ].join('\n') + '\n',
    'alias.py': 'import os, ssl as tls\nctx = tls._create_unverified_context()\n',
    'direct.py': 'from ssl import _create_unverified_context\nctx = _create_unverified_context()\n',
    'renamed.py': 'from ssl import (\n    _create_unverified_context as unverified,\n)\nctx = unverified()\n',
    'kept.py': [
      'import ssl',
      'try:',
      '    _create_unverified_https_context = ssl._create_unverified_context',
      'except AttributeError:',
      '    pass',
      'else:',
      '    ssl._create_default_https_context = _create_unverified_https_context',
    ].join('\n') + '\n',
    'joined.py': [
      'import ssl',
      'ctx = ssl.\\',
      '    _create_unverified_context()',
      'ssl._create_default_https_context = \\',
      '    ssl._create_unverified_context',
      'ssl._create_default_https_context = (',
      '    ssl._create_unverified_context)',
      'unverified = (ssl._create_unverified_context)',
      'other = unverified \\',
      '    ()',
    ].join('\r\n') + '\r\n',
    'called.py': 'import ssl\nssl._create_default_https_context = ssl._create_unverified_context()\n',
    'assign.py': 'import ssl\nssl._create_default_https_context = ssl._create_unverified_context\n',
    'assign-direct.py': 'from ssl import _create_unverified_context\nssl._create_default_https_context = _create_unverified_context\n',
    'assign-alias.py': 'import ssl as tls\ntls._create_default_https_context = tls._create_unverified_context\n',
  });
  const findings = byRule(result, SSL_RULE);
  assert.deepEqual(findings.map((f) => [f.file, f.line, f.column]), [
    ['alias.py', 2, 7],
    ['assign-alias.py', 2, 1],
    ['assign-direct.py', 2, 1],
    ['assign.py', 2, 1],
    ['called.py', 2, 37],
    ['direct.py', 2, 7],
    ['joined.py', 2, 7],
    ['joined.py', 4, 1],
    ['joined.py', 6, 1],
    ['joined.py', 9, 9],
    ['kept.py', 7, 5],
    ['module.py', 2, 7],
    ['module.py', 3, 9],
    ['renamed.py', 4, 7],
  ]);
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-295');
  assert.match(findings[0].message, /certificate verification/);
});

test('repo/python-ssl-unverified-context ignores clean inputs and near misses', async (t) => {
  const result = await scanTree(t, {
    'safe.py': [
      'import ssl',
      'context = ssl.create_default_context()',
      'ssl._create_default_https_context = ssl.create_default_context',
      'ssl._create_default_https_context == ssl._create_unverified_context',
      'ssl._create_default_https_context = helper',
      'ssl._create_default_https_context += ssl._create_unverified_context',
    ].join('\n') + '\n',
    'text.py': [
      'import ssl',
      '# ssl._create_unverified_context()',
      'DOC = """from ssl import _create_unverified_context"""',
      "MSG = 'ssl._create_unverified_context()'",
      'ssl._create_default_https_context = None',
    ].join('\n') + '\n',
    'kept.py': 'import ssl\nmake = ssl.create_default_context\nssl._create_default_https_context = make\nmake()\n',
    'other.py': 'import other\nother._create_unverified_context()\n',
    'unimported.py': 'ssl._create_unverified_context()\nssl._create_default_https_context = ssl._create_unverified_context\n',
    'imported-other.py': 'from helpers import _create_unverified_context\n_create_unverified_context()\n',
    'relative.py': 'from .ssl import _create_unverified_context\n_create_unverified_context()\n',
    'wrong-alias.py': 'import ssl as tls\nssl._create_unverified_context()\nssl._create_default_https_context = ssl._create_unverified_context\n',
    'defined.py': 'from ssl import _create_unverified_context\n\nclass Contexts:\n    def _create_unverified_context(self):\n        pass\n',
    'other.txt': 'import ssl\nssl._create_unverified_context()\n',
  });
  assert.deepEqual(byRule(result, SSL_RULE), []);
});

const FLASK_RULE = 'repo/python-flask-debug-true';

test('repo/python-flask-debug-true flags run on an app made with Flask', async (t) => {
  const result = await scanTree(t, {
    'alias.py': 'import os, flask as f\napp = f.Flask(__name__)\napp.run(debug=True)\n',
    'annotated.py': 'from flask import Flask as F\napp: F = F(__name__)\napp . run(debug = True)\n',
    'attribute.py': 'import flask\nclass Server:\n    def start(self):\n        self.app = flask.Flask("a")\n        self.app.run(debug=True)\n',
    'chained.py': 'from flask import *\napplication = app = Flask(__name__)\napplication.run(debug=True); app.run(debug=True)\n',
    'direct.py': 'from flask import Flask\nFlask(name("a")).run(debug=True)\n',
    'late.py': 'def main():\n    app.run(debug=True)\nfrom flask import Flask\napp = Flask(__name__)\n',
    'long.py': 'from flask import (\r\n    Flask,\r\n)\r\napp = Flask(\r\n    __name__,\r\n)\r\napp.run(\r\n    port=port(),\r\n    debug=True,\r\n)\r\n',
    'main.py': 'from flask import Flask\napp = Flask(__name__)\nif __name__ == "__main__":\n    app.run(host="0.0.0.0", debug=True)\n',
    'walrus.py': 'from flask import Flask\nif (app := Flask(__name__)):\n    app.run(debug=True)\n',
  });
  const findings = byRule(result, FLASK_RULE);
  assert.deepEqual(findings.map((f) => [f.file, f.line, f.column]), [
    ['alias.py', 3, 1],
    ['annotated.py', 3, 1],
    ['attribute.py', 5, 9],
    ['chained.py', 3, 1],
    ['chained.py', 3, 30],
    ['direct.py', 2, 1],
    ['late.py', 2, 5],
    ['long.py', 7, 1],
    ['main.py', 4, 5],
    ['walrus.py', 3, 5],
  ]);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-489');
  assert.match(findings[0].message, /debug=True/);
});

test('repo/python-flask-debug-true leaves safe calls, other run functions and text clean', async (t) => {
  const result = await scanTree(t, {
    'safe.py': [
      'import asyncio, os',
      'from flask import Flask, jsonify',
      'app = Flask(__name__)',
      'app.run()',
      'app.run(debug=False)',
      "app.run(host='127.0.0.1', port=5000)",
      "app.run(debug=os.environ.get('DEBUG') == '1')",
      'app.run(debug=TrueValue, use_debug=True)',
      'app.run(port=pick(debug=True))',
      'app.runner(debug=True)',
      'app.cli.run(debug=True)',
      'asyncio.run(main(), debug=True)',
      'tool.run(debug=True)',
      'reply = jsonify(a)',
      'reply.run(debug=True)',
      'make(worker=Flask(__name__))',
      'worker.run(debug=True)',
      'same = other == Flask(__name__)',
      'same.run(debug=True)',
      'Flask(__name__).test_client().run(debug=True)',
      'run(debug=True)',
      '# app.run(debug=True)',
      'DOC = """app.run(debug=True)"""',
      "app.run(host='debug=True')",
      'def run(self, debug=True):',
      '    pass',
    ].join('\n'),
    'other.py': 'from tools import Flask\napp = Flask(__name__)\napp.run(debug=True)\n',
    'similar.py': 'from flask_like import Flask\nimport flaskish\napp = Flask()\napp.run(debug=True)\n',
    'text.py': '# from flask import Flask\nDOC = "import flask"\napp = Flask(__name__)\napp.run(debug=True)\n',
  });
  assert.deepEqual(byRule(result, FLASK_RULE), []);
});

test('repo/python-flask-debug-true caps findings and stays fast on broken files', async (t) => {
  const start = cpuNow();
  const head = 'from flask import Flask\napp = Flask(__name__)\n';
  const result = await scanTree(t, {
    'many.py': `${head}${'app.run(debug=True)\n'.repeat(60)}`,
    'open.py': `${head}${'app.run('.repeat(60000)}`,
    'apps.py': `${head}${'a=Flask('.repeat(60000)}`,
    'name.py': `${head}${'a'.repeat(400000)}`,
    'spaces.py': `${head}${`a${' '.repeat(2000)}`.repeat(200)}`,
    'dots.py': `${head}${'a. '.repeat(100000)}`,
    'chain.py': `${head}Flask()${' '.repeat(200000)}${'.run('.repeat(40000)}`,
  });
  assert.equal(byRule(result, FLASK_RULE).length, 50);
  assert.ok(cpuNow() - start < 5000);
});

const HASHLIB_RULE = 'repo/python-hashlib-weak-hash';

test('repo/python-hashlib-weak-hash flags weak hashes through the module and imported names', async (t) => {
  const result = await scanTree(t, {
    'alias.py': 'import os, hashlib as hl\ndigest = hl.sha1(data)\n',
    'direct.py': [
      'from hashlib import md5, sha1 as weak, new as make_hash',
      'a = md5(data)',
      'b = weak(data)',
      'c = make_hash("md5", data)',
    ].join('\n') + '\n',
    'module.py': [
      'import hashlib',
      'a = hashlib.md5(data)',
      'b = hashlib.sha1(data)',
      'c = hashlib.new("md5", data)',
      "d = hashlib.new('sha1')",
      'e = hashlib.md5(data, usedforsecurity=True)',
      'f = hashlib . md5(data)',
      'g = hashlib.md5(b"usedforsecurity=False")',
      'h = hashlib.md5(build(usedforsecurity=False))',
      'i = hashlib.new(name="sha1", data=data)',
      'j = hashlib.new(data=data, name="MD5")',
      'k = hashlib.new("SHA-1", data)',
      'l = hashlib.new(  # legacy, "sha256"',
      '    "md5",',
      '    data)',
    ].join('\n') + '\n',
    'star.py': 'from hashlib import *\na = md5(data)\nb = new("sha1")\n',
  });
  const findings = byRule(result, HASHLIB_RULE);
  assert.deepEqual(
    findings.map((f) => [f.file, f.line, f.column]),
    [
      ['alias.py', 2, 10],
      ['direct.py', 2, 5],
      ['direct.py', 3, 5],
      ['direct.py', 4, 5],
      ['module.py', 2, 5],
      ['module.py', 3, 5],
      ['module.py', 4, 5],
      ['module.py', 5, 5],
      ['module.py', 6, 5],
      ['module.py', 7, 5],
      ['module.py', 8, 5],
      ['module.py', 9, 5],
      ['module.py', 10, 5],
      ['module.py', 11, 5],
      ['module.py', 12, 5],
      ['module.py', 13, 5],
      ['star.py', 2, 5],
      ['star.py', 3, 5],
    ]
  );
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-328');
  assert.match(findings[0].message, /hashlib\.sha1/);
  assert.match(findings[6].message, /hashlib\.new\("md5"\)/);
});

test('repo/python-hashlib-weak-hash ignores strong hashes, checksums, comments and strings', async (t) => {
  const result = await scanTree(t, {
    'safe.py': [
      'import hashlib',
      'from hashlib import sha256',
      'a = hashlib.sha256(data)',
      'b = hashlib.blake2b(data)',
      'c = hashlib.md5(data, usedforsecurity=False)',
      'd = hashlib.sha1(data, usedforsecurity = False)',
      'e = hashlib.new("sha256", data)',
      'f = hashlib.new("md5", data, usedforsecurity=False)',
      'g = hashlib.new(algorithm, data)',
      'h = sha256(data)',
      'i = hashlib.new("sha512", b"md5")',
      'j = hashlib.md5(',
      '    data,',
      '    usedforsecurity=False,',
      ')',
    ].join('\n') + '\n',
    'text.py': [
      '# hashlib.md5(data) is weak',
      'DOC = """hashlib.sha1(data)"""',
      "MSG = 'from hashlib import md5'",
      'md5(data)',
    ].join('\n') + '\n',
    'other.py': 'from helpers import md5, new\nmd5(data)\nnew("md5")\n',
    'method.py': 'import hashlib\nself.hashlib.md5(data)\ntool.md5(data)\nname = hashlib.md5\n',
    'defined.py': 'from hashlib import md5\n\nclass Hashes:\n    def md5(self):\n        pass\n',
  });
  assert.equal(byRule(result, HASHLIB_RULE).length, 0);
});

test('repo/python-hashlib-weak-hash caps findings and stays fast on broken files', async (t) => {
  const many = await scanTree(t, {
    'many.py': `import hashlib\n${'hashlib.md5(data)\n'.repeat(60)}`,
  });
  assert.equal(byRule(many, HASHLIB_RULE).length, 50);

  const start = cpuNow();
  const broken = await scanTree(t, {
    'open.py': 'hashlib.md5('.repeat(60000),
    'imports.py': 'from hashlib import ('.repeat(20000),
  });
  assert.ok(byRule(broken, HASHLIB_RULE).length <= 50);
  assert.ok(cpuNow() - start < 5000);
});

const MARSHAL_RULE = 'repo/python-marshal-loads';

test('repo/python-marshal-loads flags imported module and direct calls', async (t) => {
  const result = await scanTree(t, {
    'module.py': 'import marshal\nmarshal.loads(raw)\nif True:\n  marshal.load(stream)\n',
    'alias.py': 'import json, marshal as m\nm.loads(raw)\n',
    'direct.py': 'from marshal import (\n  load, loads as decode,\n)\nload(stream)\ndecode(raw)\n',
    'star.py': 'from marshal import *\nloads(raw)\n',
    'gate.py': 'from marshal import dumps\nmarshal.loads(raw)\n',
  });
  const findings = byRule(result, MARSHAL_RULE);
  assert.equal(findings.length, 7);
  const moduleFindings = findings.filter((finding) => finding.file === 'module.py');
  assert.deepEqual(moduleFindings.map(({ line, column }) => [line, column]), [[2, 1], [4, 3]]);
  assert.match(findings[0].message, /untrusted/);
});

test('repo/python-marshal-loads ignores clean inputs and near misses', async (t) => {
  const result = await scanTree(t, {
    'clean.py': [
      'import marshal', 'import json', 'json.loads(data)', 'marshal.dumps(obj)',
      'obj.load(stream)', 'obj.loads(raw)', 'wrapper.marshal.loads(raw)',
      '# marshal.loads(raw)', 'example = "marshal.loads(raw)"',
      'doc = """marshal.load(stream)"""', 'def loads(raw): pass', 'loads(raw)',
    ].join('\n'),
    'unimported.py': 'marshal.loads(raw)\n',
    'text.py': '# import marshal\nexample = "import marshal"\nmarshal.loads(raw)\n',
    'other.py': 'from json import loads\nloads(raw)\n',
    'relative.py': 'from .marshal import loads\nloads(raw)\n',
    'alias.py': 'import marshal as m\nmarshal.loads(raw)\n',
    'other.txt': 'import marshal\nmarshal.loads(raw)\n',
  });
  assert.equal(byRule(result, MARSHAL_RULE).length, 0);
});

const OS_SYSTEM_RULE = 'repo/python-os-system';

test('repo/python-os-system flags imported module and direct calls', async (t) => {
  const result = await scanTree(t, {
    'module.py': 'import os\nos.system(f"echo {user_input}")\nif True:\n  os.system(cmd)\n',
    'alias.py': 'import json, os as operating\noperating.system(cmd)\n',
    'direct.py': 'from os import (\n  system as execute,\n)\nexecute(cmd)\n',
    'star.py': 'from os import *\nsystem(cmd)\n',
    'direct-name.py': 'from os import system\nsystem(cmd)\n',
    'dotted.py': 'import os.path\nos.system(cmd)\n',
    'dotted-list.py': 'import os.path, sys\nos.system(cmd)\n',
  });
  const findings = byRule(result, OS_SYSTEM_RULE);
  assert.equal(findings.length, 8);
  assert.deepEqual(findings.filter(({ file }) => file.startsWith('dotted')).map(({ file, line }) => [file, line]).sort(),
    [['dotted-list.py', 2], ['dotted.py', 2]]);
  assert.deepEqual(findings.filter((finding) => finding.file === 'module.py')
    .map(({ line, column }) => [line, column]), [[2, 1], [4, 3]]);
  assert.match(findings[0].message, /command injection/);
});

test('repo/python-os-system ignores clean inputs and near misses', async (t) => {
  const result = await scanTree(t, {
    'clean.py': [
      'import os', 'import subprocess', 'subprocess.run(["echo", user_input])',
      'os.getcwd()', 'obj.system(cmd)', 'wrapper.os.system(cmd)',
      '# os.system(cmd)', 'example = "os.system(cmd)"', 'doc = """os.system(cmd)"""',
      'fn = os.system', 'def system(cmd): pass', 'system(cmd)',
    ].join('\n'),
    'unimported.py': 'os.system(cmd)\n',
    'text.py': '# import os\nexample = "import os"\nos.system(cmd)\n',
    'other.py': 'from helpers import system\nsystem(cmd)\n',
    'relative.py': 'from .os import system\nsystem(cmd)\n',
    'alias.py': 'import os as operating\nos.system(cmd)\n',
    'dotted-alias.py': 'import os.path as p\nos.system(cmd)\n',
    'other-root.py': 'import other.os\nos.system(cmd)\n',
    'other.txt': 'import os\nos.system(cmd)\n',
  });
  assert.equal(byRule(result, OS_SYSTEM_RULE).length, 0);
});

test('repo/python-os-system ignores only fixed string arguments', async (t) => {
  const result = await scanTree(t, {
    'fixed.py': [
      'import os',
      'os.system("clear")',
      "os.system('cls')",
      'os.system("""clear""")',
      'os.system(r"clear")',
      'os.system(b"clear")',
      'os.system("ls",)',
      String.raw`os.system("say \"hi\"")`,
      String.raw`os.system('say \'hi\'')`,
      'os.system(',
      '    "python -m pip install "  # the command goes on',
      "    '--upgrade pip'",
      ')',
      'os.system(("a " "b"))',
      'os.system("a " + "b")',
      'os.system(f"clear")',
      'os.system("clear" \\\n)',
    ].join('\n'),
    'split.py': [
      'import os',
      'os.system("rm "',
      '          f"{name}")',
      'os.system("rm " + ("-r " + name))',
      'os.system("a"if x else"b")',
      'os.system(F"""rm {name}""")',
      'os.system(rf"rm {names["a"]}")',
      'os.system("rm %s"%f)',
      'os.system()',
    ].join('\n'),
    'dynamic.py': [
      'import os',
      'os.system(cmd)',
      'os.system(f"rm {name}")',
      'os.system("rm " + name)',
      'os.system("rm %s" % name)',
      'os.system("rm {}".format(name))',
      'os.system("a" if x else y)',
      String.raw`os.system("rm \" " + name)`,
    ].join('\n'),
  });
  const findings = byRule(result, OS_SYSTEM_RULE);
  assert.deepEqual(findings.filter(({ file }) => file === 'split.py').map(({ line }) => line), [2, 4, 5, 6, 7, 8, 9]);
  assert.deepEqual(findings.filter(({ file }) => file !== 'split.py').map(({ file, line }) => [file, line]), [
    ['dynamic.py', 2],
    ['dynamic.py', 3],
    ['dynamic.py', 4],
    ['dynamic.py', 5],
    ['dynamic.py', 6],
    ['dynamic.py', 7],
    ['dynamic.py', 8],
  ]);
});

test('repo/python-os-system counts the fixed command exception only for a closed call', async (t) => {
  const result = await scanTree(t, {
    'unclosed.py': 'import os\nos.system("clear"\n',
    'unclosed-joined.py': 'import os\nos.system("a" + "b"\n',
    'closed.py': 'import os\nos.system("clear")\nos.system("a" + "b")\n',
  });
  const findings = byRule(result, OS_SYSTEM_RULE);
  assert.deepEqual(findings.map(({ file, line }) => [file, line]).sort(), [
    ['unclosed-joined.py', 2],
    ['unclosed.py', 2],
  ]);
});

test('repo/python-os-system reads doubled braces in an f-string as one escaped brace', async (t) => {
  const result = await scanTree(t, {
    'quiet.py': 'import os\nos.system(f"{{}}")\nos.system(F"{{ }}")\n',
    'flagged.py': 'import os\nos.system(f"{{{name}}}")\nos.system(f"{name}")\n',
  });
  const findings = byRule(result, OS_SYSTEM_RULE);
  assert.deepEqual(findings.map(({ file, line }) => [file, line]).sort(), [
    ['flagged.py', 2],
    ['flagged.py', 3],
  ]);
});

test('repo/python-os-system caps findings and handles unfinished calls', async (t) => {
  const result = await scanTree(t, {
    'many.py': 'import os\n' + 'os.system(cmd)\n'.repeat(1100),
    'broken.py': 'import os\nos.system(\n',
  });
  const findings = byRule(result, OS_SYSTEM_RULE);
  assert.equal(findings.filter((finding) => finding.file === 'many.py').length, 50);
  assert.equal(findings.filter((finding) => finding.file === 'broken.py').length, 1);
});

test('repo/python-os-system reads a call split with a backslash at the line end', async (t) => {
  const result = await scanTree(t, {
    'split.py': [
      'import os',
      'from os import system',
      'os.system \\',
      '    (cmd)',
      'os.system \\',
      '    ("clear")',
      'system \\',
      '    (cmd)',
    ].join('\n'),
    'quiet.py': [
      'import os',
      '# os.system \\',
      '#     (cmd)',
      'text = "os.system \\',
      '    (cmd)"',
      'fn = os.system',
      'obj.system \\',
      '    (cmd)',
      'wrapper.os.system \\',
      '    (cmd)',
    ].join('\n'),
  });
  const findings = byRule(result, OS_SYSTEM_RULE);
  assert.deepEqual(findings.map(({ file, line }) => [file, line]).sort(), [
    ['split.py', 3],
    ['split.py', 7],
  ]);
});

test('repo/python-os-system does not read a long unclosed call as closed', async (t) => {
  // The nested open parenthesis never closes, so the call is unclosed. The
  // character 500 places after the opening parenthesis is a closing one inside
  // the nested pair, and the first 500 characters look like fixed text.
  const longFixed = 'a'.repeat(496);
  const result = await scanTree(t, {
    'unclosed-long.py': 'import os\nos.system(("' + longFixed + '" )\n',
    'unclosed-long-open.py': 'import os\nos.system(("' + longFixed + '" x\n',
    'closed-long-fixed.py': 'import os\nos.system("' + 'a'.repeat(600) + '")\n',
    'closed-long-dynamic.py': 'import os\nos.system("' + 'a'.repeat(600) + '" + cmd)\n',
  });
  const findings = byRule(result, OS_SYSTEM_RULE);
  assert.deepEqual(findings.map(({ file, line }) => [file, line]).sort(), [
    ['closed-long-dynamic.py', 2],
    ['unclosed-long-open.py', 2],
    ['unclosed-long.py', 2],
  ]);
});

const SHELVE_RULE = 'repo/python-shelve-open';

test('repo/python-shelve-open flags imported module and direct calls', async (t) => {
  const result = await scanTree(t, {
    'module.py': 'import shelve\ndb = shelve.open(path)\nwith shelve.open("cache", flag="r") as cache:\n  pass\n',
    'alias.py': 'import json, shelve as s\ns.open(path)\n',
    'direct.py': 'from shelve import open\nopen(path)\n',
    'renamed.py': 'from shelve import (\n  open as open_shelf,\n)\nopen_shelf(path)\n',
    'star.py': 'from shelve import *\nopen(path)\n',
  });
  const findings = byRule(result, SHELVE_RULE);
  assert.equal(findings.length, 6);
  const moduleFindings = findings.filter((finding) => finding.file === 'module.py');
  assert.deepEqual(moduleFindings.map(({ line, column }) => [line, column]), [[2, 6], [3, 6]]);
  assert.equal(findings[0].severity, 'warning');
  assert.match(findings[0].message, /pickle/);
});

test('repo/python-shelve-open ignores clean inputs and near misses', async (t) => {
  const result = await scanTree(t, {
    'clean.py': [
      'import shelve', 'import gzip', 'open("data.txt")', 'gzip.open(path)', 'path.open()',
      'self.shelve.open(path)', 'shelve.Shelf({})', '# shelve.open(path)',
      'example = "shelve.open(path)"', 'doc = """shelve.open(path)"""',
    ].join('\n'),
    'local.py': 'def open(path): pass\nopen("data.txt")\n',
    'unimported.py': 'shelve.open(path)\n',
    'other.py': 'from gzip import open\nopen(path)\n',
    'relative.py': 'from .shelve import open\nopen(path)\n',
    'alias.py': 'import shelve as s\nshelve.open(path)\n',
    'other.txt': 'import shelve\nshelve.open(path)\n',
  });
  assert.equal(byRule(result, SHELVE_RULE).length, 0);
});

test('repo/python-shelve-open caps findings and handles unfinished calls', async (t) => {
  const result = await scanTree(t, {
    'many.py': 'import shelve\n' + 'shelve.open(path)\n'.repeat(1100),
    'broken.py': 'import shelve\nshelve.open(\n',
  });
  const findings = byRule(result, SHELVE_RULE);
  assert.equal(findings.filter((finding) => finding.file === 'many.py').length, 50);
  assert.equal(findings.filter((finding) => finding.file === 'broken.py').length, 1);
});

test('repo/python-marshal-loads caps findings and handles unfinished calls', async (t) => {
  const result = await scanTree(t, {
    'many.py': 'import marshal\n' + 'marshal.loads(raw)\n'.repeat(1100),
    'broken.py': 'import marshal\nmarshal.load(\n',
  });
  const findings = byRule(result, MARSHAL_RULE);
  assert.equal(findings.filter((finding) => finding.file === 'many.py').length, 50);
  assert.equal(findings.filter((finding) => finding.file === 'broken.py').length, 1);
});

test('repo/dangerous-html-sink reports every form of assignment', async (t) => {
  const lines = [
    'node.innerHTML += value;',
    'node.outerHTML+=value;',
    'node.innerHTML ??= value;',
    'node.innerHTML ||= value;',
    'node.innerHTML &&= value;',
    'node.innerHTML += "<b>" + value;',
    'if (node.innerHTML == other) node.innerHTML += value;',
  ];
  const quiet = ['node.innerHTML += "<br>";', 'node.innerHTML ??= null;', 'const sum = node.innerHTML + value;', 'if (node.innerHTML || value) {}'];
  const markup = '<script>\nnode.innerHTML += value;\n</script>\n';
  const result = await scanTree(t, { 'src/app.js': [...lines, ...quiet].join('\n') + '\n', 'index.html': markup });
  const findings = byRule(result, 'repo/dangerous-html-sink');
  assert.deepEqual(findings.filter((finding) => finding.file === 'src/app.js').map((finding) => finding.line), [1, 2, 3, 4, 5, 6, 7]);
  assert.deepEqual(findings.filter((finding) => finding.file === 'index.html').map((finding) => finding.line), [2]);
});

test('repo/dangerous-html-sink ignores a comparison with innerHTML', async (t) => {
  const result = await scanTree(t, {
    'src/app.js': [
      'if (node.innerHTML == "") {}',
      'if (node.innerHTML === saved) {}',
      'const same = node.outerHTML == other;',
      'if (node.innerHTML != value) {}',
      'node.innerHTML = saved;',
    ].join('\n') + '\n',
  });
  assert.deepEqual(byRule(result, 'repo/dangerous-html-sink').map((finding) => finding.line), [5]);
});

test('repo/hardcoded-token reports encrypted and PGP private key blocks', async (t) => {
  for (const kind of ['ENCRYPTED PRIVATE KEY', 'PGP PRIVATE KEY BLOCK']) {
    const result = await scanTree(t, {
      'key.txt': `-----BEGIN ${kind}-----\n${PEM_BODY}\n-----END ${kind}-----\n`,
      'docs.md': `The file must start with \`-----BEGIN ${kind}-----\`.\n`,
      'public.txt': `-----BEGIN PGP PUBLIC KEY BLOCK-----\n${PEM_BODY}\n-----END PGP PUBLIC KEY BLOCK-----\n`,
    });
    assert.deepEqual(byRule(result, 'repo/hardcoded-token').map((finding) => finding.file), ['key.txt'], kind);
  }
});

test('repo/committed-dotenv reads lines that end with a lone carriage return', async (t) => {
  const result = await scanTree(t, {
    'a/.env': 'DEBUG=true\rAPI_KEY=synthetic-secret-123\r',
    'b/.env': 'DEBUG=true\n\rAPI_KEY=synthetic-secret-123\n',
    'c/.env': 'DEBUG=true\r# API_KEY=synthetic-secret-123\r',
  });
  assert.deepEqual(
    byRule(result, 'repo/committed-dotenv').map(({ file, line, column }) => [file, line, column]),
    [['a/.env', 1, 12], ['b/.env', 2, 2]],
  );
});

const XML_RULE = 'repo/python-xml-etree-unsafe';

test('repo/python-xml-etree-unsafe flags calls that read XML', async (t) => {
  const result = await scanTree(t, {
    'et.py': [
      'import xml.etree.ElementTree',
      'import xml.etree.ElementTree as ET',
      'from xml.etree import ElementTree, ElementTree as tree',
      'from xml.etree.ElementTree import (',
      '    parse,',
      '    fromstring as read,',
      ')',
      'a = xml.etree.ElementTree.parse(path)',
      'b = ET.iterparse(path)',
      'c = ElementTree.XML(body)',
      'd = tree . fromstringlist(parts)',
      'e = parse("upload.xml")',
      'f = read(body)',
      'g = ET.fromstring(f"<a>{name}</a>")',
      'h = ET.fromstring("<a>" + name + "</a>")',
    ].join('\n') + '\n',
    'dom.py': 'from xml.dom import minidom as md, pulldom\nmd.parseString(body)\npulldom.parse(path)\n',
    'sax.py': 'import xml.sax, os\nxml.sax.parse(path, handler)\nreader = xml.sax.make_parser()\n',
    'expat.py': 'from xml.parsers.expat import *\np = ParserCreate()\n',
    'late.py': 'def load(body):\n    from xml import etree\n    return etree.ElementTree.fromstring(body)\n',
  });

  const findings = byRule(result, XML_RULE);
  assert.deepEqual(
    findings.map((f) => [f.file, f.line, f.column]),
    [
      ['dom.py', 2, 1], ['dom.py', 3, 1],
      ['et.py', 8, 5], ['et.py', 9, 5], ['et.py', 10, 5], ['et.py', 11, 5],
      ['et.py', 12, 5], ['et.py', 13, 5], ['et.py', 14, 5], ['et.py', 15, 5],
      ['expat.py', 2, 5],
      ['late.py', 3, 12],
      ['sax.py', 2, 1], ['sax.py', 3, 10],
    ],
  );
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-776');
  assert.match(findings[0].message, /^xml\.dom\.minidom\.parseString .*defusedxml/);
});

test('repo/python-xml-etree-unsafe keeps safe uses of the same modules clean', async (t) => {
  const result = await scanTree(t, {
    'write.py': 'import xml.etree.ElementTree as ET\nroot = ET.Element("a")\nET.tostring(root)\nET.ElementTree(root).write("a.xml")\n',
    'fixed.py': [
      'import xml.etree.ElementTree as ET',
      'ET.fromstring("<a/>")',
      'ET.fromstring(',
      "    b'<a/>',",
      ')',
      'ET.XML(r"" "" "<a>\n</a>" "" "")'.replaceAll('" "', '"'),
    ].join('\n') + '\n',
    'fallback.py': 'try:\n    import defusedxml.ElementTree as ET\nexcept ImportError:\n    import xml.etree.ElementTree as ET\nET.parse(path)\n',
    'defused.py': 'import defusedxml\nimport xml.etree.ElementTree as ET\ndefusedxml.defuse_stdlib()\nET.parse(path)\n',
    'other.py': 'import xml.etree.ElementTree\nfrom lxml import etree as ET\nET.parse(path)\nself.xml.etree.ElementTree.parse(path)\nparse(path)\n',
    'relative.py': 'from .xml.etree import ElementTree\nElementTree.parse(path)\n',
  });
  assert.deepEqual(byRule(result, XML_RULE), []);
});

test('repo/python-xml-etree-unsafe ignores defusedxml and non-code mentions', async (t) => {
  const result = await scanTree(t, {
    'safe.py': [
      'import defusedxml.ElementTree as ET',
      'from defusedxml import minidom',
      'from defusedxml import pulldom',
      'from defusedxml.sax import make_parser',
      'from defusedxml.expatreader import create_parser',
      'import xml.etree.ElementPath',
      'from xml.dom import Node',
      'from xml.parsers import expat_errors',
      'ET.parse(path)',
      'minidom.parseString(body)',
      'pulldom.parse(path)',
      'make_parser()',
    ].join('\n') + '\n',
    'text.py': [
      'import xml.etree.ElementTree as ET',
      '# ET.parse(path)',
      'DOC = """',
      'ET.parse(path)',
      '"""',
      "MSG = 'ET.parse(path)'",
    ].join('\n') + '\n',
    'other.txt': 'from xml.sax import parse\nparse(path)\n',
  });

  assert.equal(byRule(result, XML_RULE).length, 0);
});

const VERIFY_RULE = 'repo/python-verify-false';

test('repo/python-verify-false flags every listed requests and httpx call', async (t) => {
  const calls = [
    ...['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'request'].map((fn) => `requests.${fn}`),
    ...['get', 'post', 'Client', 'AsyncClient'].map((fn) => `httpx.${fn}`),
  ];
  const result = await scanTree(t, {
    'app.py': `import requests, httpx\n${calls.map((call) => `x = ${call}(url, verify=False)\n`).join('')}`,
  });
  const findings = byRule(result, VERIFY_RULE);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), calls.map((_, index) => [index + 2, 5]));
  findings.forEach((finding, index) => assert.ok(finding.message.startsWith(`${calls[index]} `)));
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-295');
});

test('repo/python-verify-false reads imported names, long calls and CRLF', async (t) => {
  const source = [
    'from requests import (', '    get,', '    post as send,', ')',
    'import httpx as h, requests as r',
    'get(url, verify=False)',
    'send(url, json={"a": (1, 2)}, verify = False)',
    'r.put(', '    url,', '    headers=headers(token),', '    verify=False,', ')',
    'with h.Client(verify=False) as client:', '    pass',
    'requests.get(url, verify=False, data=requests.post(url, verify=False))',
  ];
  for (const newline of ['\n', '\r\n']) {
    const found = byRule(await scanTree(t, { 'app.py': source.join(newline) }), VERIFY_RULE);
    assert.deepEqual(found.map((f) => [f.line, f.column]), [[6, 1], [7, 1], [8, 1], [13, 6], [15, 1], [15, 38]]);
    assert.match(found[1].message, /^requests\.post /);
    assert.match(found[3].message, /^httpx\.Client /);
  }
});

test('repo/python-verify-false leaves checked, unrelated and quoted calls clean', async (t) => {
  const result = await scanTree(t, {
    'clean.py': [
      'import requests, httpx',
      'requests.get(url)',
      'requests.get(url, verify=True)',
      "requests.get(url, verify='/etc/ssl/certs/ca.pem')",
      'requests.get(url, params=build(verify=False))',
      'requests.get(url, no_verify=False)',
      'requests.get(url, verify=FalseValue)',
      'requests.get(url, verify=False or True)',
      'requests.get(url, verify=False == enabled)',
      'requests.get(url, verify=False if testing else True)',
      'requests.get(url, hooks={"response": lambda response, verify=False, **kw: response})',
      'requests.get(url, hooks=lambda response, verify=False, **kw: response)',
      'requests.codes(verify=False)',
      'httpx.post(url, json={"verify": False})',
      'jwt.decode(token, verify=False)',
      'self.requests.get(url, verify=False)',
      '# requests.get(url, verify=False)',
      'DOC = """requests.get(url, verify=False)"""',
      "requests.get(url, headers={'x': 'verify=False'})",
      'def get(url, verify=False):',
      '    pass',
    ].join('\n'),
    'other.py': 'from cache import get\nget(url, verify=False)\n',
    'crossed.py': 'from requests import Client\nfrom httpx import put\nClient(verify=False)\nput(url, verify=False)\n',
    'notes.txt': 'requests.get(url, verify=False)\n',
  });
  assert.deepEqual(byRule(result, VERIFY_RULE), []);
});

test('repo/python-verify-false caps findings and stays fast on open calls', async (t) => {
  const start = cpuNow();
  const result = await scanTree(t, {
    'many.py': 'requests.get(url, verify=False)\n'.repeat(60),
    'open.py': 'requests.get('.repeat(60000),
  });
  assert.equal(byRule(result, VERIFY_RULE).length, 50);
  assert.ok(cpuNow() - start < 5000);
});

test('repo/python-verify-false finds a literal keyword beside nested expressions', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'requests.get(url, hooks=lambda response, verify=True: response, verify=False)',
      'requests.get(url, hooks={"response": lambda response, verify=True: response},',
      '             verify = False  # a comment before the closing delimiter',
      ')',
      'requests.get(url, hooks=[requests.get(url, verify=False)])',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, VERIFY_RULE).map(({ line, column }) => [line, column]), [[1, 1], [2, 1], [5, 26]]);
});

test('continued strings in CRLF files keep examples out of executable code', async (t) => {
  const result = await scanTree(t, {
    'docs.js': ['const help = "Avoid \\', 'eval(input)";', 'eval(input);', ''].join('\r\n'),
    'docs.py': ['help_text = "Avoid \\', 'subprocess.run(cmd, shell=True)"', 'subprocess.run(cmd, shell=True)', ''].join('\r\n'),
  });
  const lines = (rule) => byRule(result, rule).map((hit) => hit.line);
  assert.deepEqual({
    js: lines('repo/dangerous-eval'),
    python: lines('repo/python-subprocess-shell-true'),
  }, { js: [3], python: [3] });
});

test('a regex returned by an arrow function is not a call', async (t) => {
  const result = await scanTree(t, {
    'checks.js': [
      'const isEval = word => /^eval(?:uate)?$/i.test(word);',
      'const evaluate = input => eval(input);',
      'const ratio = total / eval(input) / count;',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/dangerous-eval').map((hit) => hit.line), [2, 3]);
});

test('repo/python-subprocess-shell-true reads past a nested f-string', async (t) => {
  const lines = ['f"echo {x.split("[")[0]}"', 'f"echo {x.strip("}")}"', 'f"echo {d["lambda"]}"'].map((command) => `subprocess.run(${command}, shell=True)`);
  const result = await scanTree(t, { 'run.py': ['import subprocess', ...lines].join('\n') });
  assert.deepEqual(byRule(result, 'repo/python-subprocess-shell-true').map((hit) => hit.line), [2, 3, 4]);
});

test('repo/python-subprocess-shell-true still reports a conditional shell=True', async (t) => {
  const result = await scanTree(t, {
    'run.py': [
      'import os, subprocess',
      "subprocess.run(cmd, shell=True if os.name == 'nt' else False)",
      'subprocess.run(cmd, shell=True or fallback)',
      'subprocess.run(cmd, shell=False)',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/python-subprocess-shell-true').map((hit) => hit.line), [2, 3]);
});

test('repo/dangerous-html-sink skips a comparison of dangerouslySetInnerHTML, and nothing that hands it on', async (t) => {
  const reported = async (lines) => {
    const result = await scanTree(t, { 'a.tsx': `${lines.join('\n')}\n// end\n` });
    return byRule(result, 'repo/dangerous-html-sink').map(({ line }) => lines[line - 1]);
  };
  assert.deepEqual(await reported([
    'if (props.dangerouslySetInnerHTML != null) warn();',
    'if (props?.dangerouslySetInnerHTML === saved) warn();',
    'if (rest.dangerouslySetInnerHTML) warn();',
    'if (!rest.dangerouslySetInnerHTML?.__html) warn();',
    "const has = typeof props.dangerouslySetInnerHTML === 'object' && props.dangerouslySetInnerHTML.__html != null;",
    "const has = ('object' === typeof props.dangerouslySetInnerHTML && null !== props.dangerouslySetInnerHTML && null != props.dangerouslySetInnerHTML.__html);",
    'const f = (p) => p.dangerouslySetInnerHTML == null && done();',
    'const n = null==p?.dangerouslySetInnerHTML?.__html?1:2;',
  ]), []);
  const kept = [
    'const a = <div dangerouslySetInnerHTML={{ __html: html }} />;',
    'const a = <div dangerouslySetInnerHTML={props.children} />;',
    "const a = h('div', { dangerouslySetInnerHTML: { __html: html } });",
    "const a = h('div', { dangerouslySetInnerHTML });",
    'const a = <div {...dangerouslySetInnerHTML} />;',
    'const has = {...dangerouslySetInnerHTML == null};',
    'props.dangerouslySetInnerHTML = { __html: html };',
    'props.dangerouslySetInnerHTML ??= { __html: html };',
    'props . dangerouslySetInnerHTML = { __html: html };',
    'props.dangerouslySetInnerHTML.__html = html;',
    "props.dangerouslySetInnerHTML['__html'] += html;",
    'props.dangerouslySetInnerHTML! = value;',
    'props.dangerouslySetInnerHTML!.__html = html;',
    '(props.dangerouslySetInnerHTML as any).__html = html;',
    'Object.assign(props.dangerouslySetInnerHTML, { __html: html });',
    '[props.dangerouslySetInnerHTML.__html] = [html];',
    '({ h: props.dangerouslySetInnerHTML } = JSON.parse(html));',
    "props.dangerouslySetInnerHTML![ 'x' ] = html;",
    'props.dangerouslySetInnerHTML[keys[0]] = html;',
    'for (props.dangerouslySetInnerHTML.__html of list) {}',
    'for (props.dangerouslySetInnerHTML in list) {}',
    '(props.dangerouslySetInnerHTML) = { __html: html };',
    'props.dangerouslySetInnerHTML.__html++;',
    "document.body.insertAdjacentHTML('beforeend', props.dangerouslySetInnerHTML.__html);",
    // Only looked at in part, or kept under another name.
    'const html = props.dangerouslySetInnerHTML.__html;',
    'if (add(props.dangerouslySetInnerHTML)) warn();',
    'if (props.dangerouslySetInnerHTML && add(node)) warn();',
    'if (null != props.dangerouslySetInnerHTML.set(html)) warn();',
    'if (null != props.dangerouslySetInnerHTML?.set(html)) warn();',
    'if (last >= props.dangerouslySetInnerHTML) warn();',
    'const h = x===a?p.dangerouslySetInnerHTML:null;',
    'return null!=p?p.dangerouslySetInnerHTML:null;',
    'const h = x===a?p?.dangerouslySetInnerHTML:null;',
    "document.body.insertAdjacentHTML('beforeend', t===1?p.dangerouslySetInnerHTML.__html:'');",
    "res.send(t!==void_?p.dangerouslySetInnerHTML.__html:'');",
    'render(a==b??p.dangerouslySetInnerHTML);',
    'chain.if(p.dangerouslySetInnerHTML);',
    '$if(p.dangerouslySetInnerHTML);',
  ];
  assert.deepEqual(await reported(kept), kept);
});

test('repo/dangerous-html-sink stays linear on a text with many uses of dangerouslySetInnerHTML', async (t) => {
  const units = ['?.dangerouslySetInnerHTML', 'a?p.dangerouslySetInnerHTML:', `== ${' '.repeat(80)}p.dangerouslySetInnerHTML`, `if(${'!'.repeat(80)}p.dangerouslySetInnerHTML `];
  const start = cpuNow();
  await scanTree(t, Object.fromEntries(units.map((unit, index) => [`${index}.js`, unit.repeat(500_000 / unit.length)])));
  assert.ok(cpuNow() - start < 5000);
});

const JWT_RULE = 'repo/python-jwt-decode-verify-false';

test('repo/python-jwt-decode-verify-false flags verify=False and verify_signature False options', async (t) => {
  const source = [
    'import jwt',
    'a = jwt.decode(token, options={"verify_signature": False})',
    "b = jwt.decode(token, options={'verify_signature': False})",
    'c = jwt.decode(token, verify=False)',
    'd = jwt.decode(token, options={"verify_exp": True, "verify_signature": False,})',
    'e = jwt.decode(token, verify = False, options = {"verify_signature": False})',
  ].join('\n') + '\n';
  const result = await scanTree(t, { 'auth.py': source });
  const findings = byRule(result, JWT_RULE);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[2, 5], [3, 5], [4, 5], [5, 5], [6, 5]]);
  assert.equal(findings[0].severity, 'error');
  assert.equal(findings[0].cwe, 'CWE-347');
  assert.equal(findings[0].docsUrl, 'docs/rules.md#repopython-jwt-decode-verify-false');
  assert.match(findings[0].message, /skips the signature check, so anyone can forge the claims/);
  // PyJWT 2 still checks the signature, so the message must not claim a bypass there.
  assert.match(findings[2].message, /skips the signature check in PyJWT 1\.x and is ignored by PyJWT 2/);
  // With both, the options count in every version.
  assert.match(findings[4].message, /skips the signature check, so anyone can forge the claims/);
});

test('repo/python-jwt-decode-verify-false reads aliases, imported names, multiline calls and CRLF', async (t) => {
  const source = [
    'import jwt as j',
    'from jwt import (',
    '    decode as dec,',
    ')',
    'j.decode(token, options={"verify_signature": False})',
    'dec(',
    '    token,',
    '    options={',
    '        "note": "a}b,c",',
    "        'verify_signature': False  # skip signature check",
    '    },',
    ')',
    'j.decode(j.decode(inner, verify=False), options={"verify_signature": False})',
  ];
  for (const newline of ['\n', '\r\n']) {
    const found = byRule(await scanTree(t, { 'app.py': source.join(newline) }), JWT_RULE);
    assert.deepEqual(found.map((f) => [f.line, f.column]), [[5, 1], [6, 1], [13, 1], [13, 10]]);
  }
});

test('repo/python-jwt-decode-verify-false leaves verified, unrelated, commented and nested calls clean', async (t) => {
  const result = await scanTree(t, {
    'clean.py': [
      'import jwt',
      'jwt.decode(token, secret, algorithms=["HS256"])',
      'jwt.decode(token, secret, algorithms=["HS256"], options={"verify_signature": True})',
      'jwt.decode(token, secret, options={"verify_signature": verify_flag})',
      'jwt.decode(token, secret, options=opts)',
      'jwt.decode(token, secret, verify=True)',
      'jwt.decode(token, secret, verify=verify_flag)',
      'jwt.decode(token, secret, verify=False or True)',
      'jwt.decode(token, secret, options={"verify_signature": False or True})',
      'jwt.decode(load(x, verify=False), key)',
      'jwt.decode(load(x, options={"verify_signature": False}), key)',
      'jwt.decode(token, options=build({"verify_signature": False}))',
      'jwt.decode(token, options={"nested": {"verify_signature": False}})',
      'jwt.decode(token, key=lambda verify=False: secret)',
      'jwt.decode(',
      '    token,',
      '    # verify=False',
      '    # options={"verify_signature": False}',
      '    secret,',
      ')',
      'jwt.decode(',
      '    token,',
      '    options={',
      '        # "verify_signature": False',
      '        "verify_exp": True,',
      '    },',
      ')',
      '# jwt.decode(token, verify=False)',
      'DOC = """jwt.decode(token, options={"verify_signature": False})"""',
      "msg = 'jwt.decode(token, verify=False)'",
      'def decode(token, verify=False):',
      '    return token',
    ].join('\n') + '\n',
    'no_import.py': 'jwt.decode(token, verify=False)\njwt.decode(token, options={"verify_signature": False})\n',
    'other_mod.py': 'from codecs import decode\ndecode(data, verify=False)\n',
    'notes.txt': 'import jwt\njwt.decode(token, verify=False)\n',
  });
  assert.deepEqual(byRule(result, JWT_RULE), []);
});

test('repo/python-jwt-decode-verify-false caps findings and stays fast on open calls', async (t) => {
  const start = cpuNow();
  const result = await scanTree(t, {
    'many.py': `import jwt\n${'jwt.decode(token, verify=False)\n'.repeat(60)}`,
    'open.py': `import jwt\n${'jwt.decode('.repeat(60000)}`,
  });
  assert.equal(byRule(result, JWT_RULE).length, 50);
  assert.ok(cpuNow() - start < 5000);
});

const PYTHON_SPLIT_DEFINITION_CASES = [
  ['repo/python-tempfile-mktemp', 'from tempfile import mktemp', 'mktemp', 'mktemp()'],
  ['repo/python-hashlib-weak-hash', 'from hashlib import md5', 'md5', 'md5(data)'],
  ['repo/python-marshal-loads', 'from marshal import loads', 'loads', 'loads(raw)'],
  ['repo/python-os-system', 'from os import system', 'system', 'system(cmd)'],
  ['repo/python-shelve-open', 'from shelve import open', 'open', 'open(path)'],
  ['repo/python-ssl-unverified-context', 'from ssl import _create_unverified_context', '_create_unverified_context', '_create_unverified_context()'],
  ['repo/python-jwt-decode-verify-false', 'from jwt import decode', 'decode', 'decode(token, verify=False)', 'cmd, verify=False'],
  ['repo/python-subprocess-shell-true', 'from subprocess import run', 'run', 'run(cmd, shell=True)', 'cmd, shell=True'],
  ['repo/python-verify-false', 'from requests import get', 'get', 'get(url, verify=False)', 'url, verify=False'],
];

for (const [rule, importLine, name, call, parameters = 'cmd'] of PYTHON_SPLIT_DEFINITION_CASES) {
  test(`${rule} ignores a definition split with backslashes`, async (t) => {
    const source = [
      importLine,
      'def \\',
      `    ${name} \\`,
      `    (${parameters}):`,
      '        pass',
      call,
    ].join('\n');
    const nameAtBracket = [importLine, 'def \\', `    ${name}(${parameters}):`, '        pass', call].join('\n');
    const result = await scanTree(t, { 'definition.py': source, 'name.py': nameAtBracket });
    assert.deepEqual(byRule(result, rule).map(({ file, line }) => `${file}:${line}`).sort(), ['definition.py:6', 'name.py:5'], rule);
  });
}

// --- repo/python-jinja-autoescape-false ---

test('repo/python-jinja-autoescape-false flags Environment with autoescape=False', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'from jinja2 import Environment',
      'env = Environment(autoescape=False)',
    ].join('\n'),
  });
  const findings = byRule(result, 'repo/python-jinja-autoescape-false');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].severity, 'warning');
  assert.equal(findings[0].cwe, 'CWE-79');
});

test('repo/python-jinja-autoescape-false flags module-qualified and aliased imports', async (t) => {
  const result = await scanTree(t, {
    'a.py': ['import jinja2', 'env = jinja2.Environment(autoescape=False)'].join('\n'),
    'b.py': ['from jinja2 import Environment as Env', 'env = Env(autoescape=False)'].join('\n'),
    'c.py': ['import jinja2 as j2', 'env = j2.Environment(autoescape=False)'].join('\n'),
  });
  assert.equal(byRule(result, 'repo/python-jinja-autoescape-false').length, 3);
});

test('repo/python-jinja-autoescape-false flags autoescape=False among other arguments', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'from jinja2 import Environment, FileSystemLoader',
      'env = Environment(loader=FileSystemLoader("templates"), autoescape=False)',
    ].join('\n'),
  });
  assert.equal(byRule(result, 'repo/python-jinja-autoescape-false').length, 1);
});

test('repo/python-jinja-autoescape-false stays clean for safe autoescape values', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'from jinja2 import Environment, select_autoescape',
      'env1 = Environment(autoescape=True)',
      'env2 = Environment(autoescape=select_autoescape(["html", "xml"]))',
      'env3 = Environment()',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/python-jinja-autoescape-false'), []);
});

test('repo/python-jinja-autoescape-false ignores comments and strings', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'from jinja2 import Environment',
      '# env = Environment(autoescape=False)',
      'DOC = """Environment(autoescape=False)"""',
      "MSG = 'Environment(autoescape=False)'",
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/python-jinja-autoescape-false'), []);
});

test('repo/python-jinja-autoescape-false ignores other modules with autoescape', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'from other import Environment',
      'env = Environment(autoescape=False)',
    ].join('\n'),
  });
  assert.deepEqual(byRule(result, 'repo/python-jinja-autoescape-false'), []);
});

test('repo/python-jinja-autoescape-false caps findings per file', async (t) => {
  const result = await scanTree(t, {
    'many.py': 'from jinja2 import Environment\n' + 'env = Environment(autoescape=False)\n'.repeat(60),
  });
  assert.equal(byRule(result, 'repo/python-jinja-autoescape-false').length, 50);
});

test('repo/python-insecure-yaml-load flags unsafe YAML loading calls', async (t) => {
  const result = await scanTree(t, {
    'app.py': [
      'import yaml',
      'data = yaml.load(content)',
      'data = yaml.load(content, Loader=yaml.Loader)',
      'data = yaml.load(content, Loader=yaml.UnsafeLoader)',
      'data = yaml.unsafe_load(content)',
      'data = yaml.load(content, yaml.Loader)',
      'data = yaml.load(',
      '    content,',
      '    Loader=yaml.Loader,',
      ')',
    ].join('\n') + '\n',
  });

  const findings = byRule(result, 'repo/python-insecure-yaml-load');
  assert.equal(findings.length, 6);
  assert.deepEqual(
    findings.map((finding) => finding.line),
    [2, 3, 4, 5, 6, 7],
  );
});

test('repo/python-insecure-yaml-load accepts safe and FullLoader calls', async (t) => {
  const result = await scanTree(t, {
    'safe.py': [
      'import yaml',
      'data = yaml.safe_load(content)',
      'data = yaml.load(content, Loader=yaml.SafeLoader)',
      'data = yaml.load(content, Loader=yaml.CSafeLoader)',
      'data = yaml.load(content, yaml.SafeLoader)',
      'data = yaml.load(content, Loader=yaml.FullLoader)',
      'data = yaml.load(',
      '    content,',
      '    Loader=yaml.SafeLoader,',
      ')',
    ].join('\n') + '\n',
  });

  assert.equal(
    byRule(result, 'repo/python-insecure-yaml-load').length,
    0,
  );
});

test('repo/python-insecure-yaml-load ignores comments, strings and near-misses', async (t) => {
  const result = await scanTree(t, {
    'clean.py': [
      'import yaml',
      '# yaml.load(content)',
      'DOC = """yaml.unsafe_load(content)"""',
      "MSG = 'Never use yaml.load(content)'",
      'other.yaml.load(content)',
      'notyaml.load(content)',
      'yaml.loadsomething(content)',
      'text = "yaml.load(content)"',
      'yaml.load',
    ].join('\n') + '\n',
  });

  assert.equal(
    byRule(result, 'repo/python-insecure-yaml-load').length,
    0,
  );
});

test('repo/python-insecure-yaml-load ignores ruamel and reassigned yaml', async (t) => {
  const result = await scanTree(t, {
    'ruamel.py': [
      'from ruamel.yaml import YAML',
      'yaml = YAML()',
      'data = yaml.load(content)',
    ].join('\n') + '\n',
    'reassigned.py': [
      'import yaml',
      'yaml = get_custom_yaml()',
      'data = yaml.load(content)',
    ].join('\n') + '\n',
  });

  assert.equal(
    byRule(result, 'repo/python-insecure-yaml-load').length,
    0,
  );
});

test('repo/python-insecure-yaml-load flags only explicitly unsafe loaders', async (t) => {
  const result = await scanTree(t, {
    'loaders.py': [
      'import yaml; from yaml import *',
      'yaml.load(content, Loader)',
      'yaml.load(content, Loader=yaml.Loader)',
      'yaml.load(content, Loader=CLoader)',
      'yaml.load(content, Loader=yaml.CLoader)',
      'yaml.load(content, Loader=UnsafeLoader)',
      'yaml.load(content, Loader=yaml.UnsafeLoader)',
      'yaml.load(content, Loader=CUnsafeLoader)',
      'yaml.load(content, Loader=yaml.CUnsafeLoader)',
      'yaml.load(content, Loader=yaml.SafeLoader)',
      'yaml.load(content, Loader=yaml.CSafeLoader)',
      'yaml.load(content, Loader=yaml.BaseLoader)',
      'yaml.load(content, Loader=yaml.CBaseLoader)',
      'yaml.load(content, Loader=yaml.FullLoader)',
      'yaml.load(content, Loader=ConfigLoader)',
    ].join('\n') + '\n',
  });

  const findings = byRule(result, 'repo/python-insecure-yaml-load');

  assert.equal(findings.length, 8);
  assert.deepEqual(
    findings.map((finding) => finding.line),
    [2, 3, 4, 5, 6, 7, 8, 9],
  );
});

test('repo/python-insecure-yaml-load accepts parenthesized safe loaders and unpacked options', async (t) => {
  const result = await scanTree(t, {
    'options.py': [
      'import yaml',
      'yaml.load(content, Loader=(yaml.SafeLoader))',
      'yaml.load(content, Loader=(yaml.CSafeLoader))',
      'yaml.load(content, **options)',
    ].join('\n') + '\n',
  });

  assert.equal(
    byRule(result, 'repo/python-insecure-yaml-load').length,
    0,
  );
});

test('repo/python-insecure-yaml-load still reads a file with an import fallback', async (t) => {
  const result = await scanTree(t, {
    'fallback.py': [
      'try:',
      '    import yaml',
      'except ImportError:',
      '    yaml = None',
      '',
      'data = yaml.load(content)',
    ].join('\n') + '\n',
  });

  assert.deepEqual(byRule(result, 'repo/python-insecure-yaml-load').map(({ line }) => line), [6]);
});

test('repo/python-insecure-yaml-load knows what the name Loader stands for', async (t) => {
  const result = await scanTree(t, {
    'fast.py': [
      'import yaml',
      'try:',
      '    from yaml import CSafeLoader as Loader',
      'except ImportError:',
      '    from yaml import SafeLoader as Loader',
      'data = yaml.load(content, Loader=Loader)',
    ].join('\n') + '\n',
    'own.py': [
      'import yaml',
      'class Loader(yaml.SafeLoader):',
      '    pass',
      'data = yaml.load(content, Loader)',
    ].join('\n') + '\n',
    'alias.py': [
      'import yaml as y',
      'data = y.load(content, Loader=y.Loader)',
      'data = y.load(content, Loader=y.SafeLoader)',
    ].join('\n') + '\n',
  });

  assert.deepEqual(
    byRule(result, 'repo/python-insecure-yaml-load').map(({ file, line }) => `${file}:${line}`),
    ['alias.py:2'],
  );
});

// Python files in which each line that has to be reported ends in `# unsafe`.
const YAML_NAME_CASES = {
  'a local yaml of ruamel.yaml leaves the other calls alone': `
import yaml
from ruamel.yaml import YAML
before = yaml.load(content)  # unsafe
def load_roundtrip(text):
    yaml = YAML(typ='safe')
    return yaml.load(text)
class Settings:
    yaml = YAML()
    def read(self, text):
        return self.yaml.load(text), yaml.load(text)  # unsafe
after = yaml.load(content)  # unsafe
`,
  'a later yaml of ruamel.yaml counts from there on, and in functions, which run later': `import yaml; first = yaml.load(content)  # unsafe
def load(text):
    return yaml.load(text)
second = yaml.load(content)  # unsafe
yaml = YAML(); third = yaml.load(content)
`,
  'a parameter, a loop or a with statement can hold another yaml': `
import yaml
def given(yaml, text):
    return yaml.load(text)
def opened(text):
    with reader() as yaml:
        return yaml.load(text)
def each(text):
    for yaml in readers:
        yaml.load(text)
def plain(
    text,
):
    return yaml.load(text)  # unsafe
`,
  'an import in a function counts there, or everywhere with global': `
def local(text):
    import yaml
    return yaml.load(text)  # unsafe
def prepare():
    global loader_module
    import yaml as loader_module
def use(text):
    yaml.load(text)
    return loader_module.load(text)  # unsafe
`,
  'other packages under the name yaml': `
try:
    import ruamel.yaml as yaml
except ImportError:
    import yaml
yaml.load(content)
def load(text):
    from ruamel import yaml
    return yaml.load(text)
`,
  'Loader is unsafe in both branches of an import': `
import yaml
try:
    from yaml import CLoader as Loader
except ImportError:
    from yaml import Loader
def load(text):
    return yaml.load(text, Loader=Loader)  # unsafe
`,
  'Loader is safe in one or both branches of an import': `
import yaml
try:
    from yaml import CSafeLoader as Loader, CSafeLoader as Mixed
except ImportError:
    from yaml import SafeLoader as Loader, Loader as Mixed
yaml.load(content, Loader=Loader)
yaml.load(content, Loader=Mixed)
`,
  'a loader in a variable': `
import yaml
loader = yaml.Loader
yaml.load(content, Loader=loader)  # unsafe
yaml.load(content, loader)  # unsafe
typed: type = (yaml.CLoader)
yaml.load(content, Loader=typed)  # unsafe
chosen = None
if fast:
    chosen = yaml.CLoader
yaml.load(content, Loader=chosen)  # unsafe
unknown = yaml.Loader if trusted else yaml.SafeLoader
yaml.load(content, Loader=unknown)
if safe: loader = yaml.SafeLoader
yaml.load(content, Loader=loader)
`,
  'a value that goes on in the next line': `
import yaml
def read(text, trusted=False):
    loader = (yaml.Loader
              if trusted else yaml.SafeLoader)
    return yaml.load(text, Loader=loader)
yaml.load(content)  # unsafe
`,
  'a missing or tested yaml is still PyYAML': `
try:
    import yaml
except ImportError:
    yaml = False
if yaml: options = {}
def read(text):
    return yaml.load(text) if yaml else None  # unsafe
`,
  'a safe loader in a variable called Loader': `
import yaml
try:
    Loader = yaml.CSafeLoader
except AttributeError:
    Loader = yaml.SafeLoader
yaml.load(content, Loader=Loader)
Found = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)
yaml.load(content, Loader=Found)
`,
  'the default of a parameter': `
import yaml
from yaml import Loader
def safe(text, Loader=yaml.SafeLoader):
    return yaml.load(text, Loader=Loader)
def unsafe(text, *, Loader: type = yaml.Loader):
    return yaml.load(text, Loader=Loader)  # unsafe
def asked(text, Loader):
    return yaml.load(text, Loader=Loader)
def optional(text, Loader=None):
    return yaml.load(text, Loader=Loader)
def filled(text, Loader=None):
    if Loader is None:
        Loader = yaml.Loader
    return yaml.load(text, Loader=Loader)  # unsafe
`,
  'a class called Loader is only known in its own scope': `
import yaml
from yaml import Loader
def own(text):
    class Loader(yaml.SafeLoader):
        pass
    return yaml.load(text, Loader)
yaml.load(content, Loader)  # unsafe
`,
  'calls that load all documents': `
import yaml
from yaml import load_all, unsafe_load_all as every
yaml.load_all(stream)  # unsafe
yaml.load_all(stream, Loader=yaml.Loader)  # unsafe
yaml.unsafe_load_all(stream)  # unsafe
load_all(stream)  # unsafe
every(stream)  # unsafe
yaml.load_all(stream, Loader=yaml.SafeLoader)
yaml.load_all(stream, Loader=yaml.FullLoader)
yaml.load_all(stream, Loader=yaml.BaseLoader)
yaml.safe_load_all(stream)
yaml.full_load_all(stream)
`,
  'loaders by the path of their module': `
import yaml.cyaml
from yaml import loader as loaders
from yaml.loader import UnsafeLoader, SafeLoader
yaml.load(content, Loader=yaml.loader.Loader)  # unsafe
yaml.load(content, Loader=yaml.loader.UnsafeLoader)  # unsafe
yaml.load(content, Loader=yaml.cyaml.CLoader)  # unsafe
yaml.load(content, Loader=loaders.Loader)  # unsafe
yaml.load(content, Loader=UnsafeLoader)  # unsafe
yaml.load(content, Loader=yaml.loader.SafeLoader)
yaml.load(content, Loader=yaml.cyaml.CSafeLoader)
yaml.load(content, Loader=loaders.FullLoader)
yaml.load(content, Loader=SafeLoader)
`,
  'an unsafe loader beside unpacked arguments': `
import yaml
yaml.load(content, Loader=yaml.Loader, **options)  # unsafe
yaml.load(content, yaml.Loader, **options)  # unsafe
yaml.load(content, Loader=yaml.SafeLoader, **options)
yaml.load(content, **options)
yaml.load(*arguments)
yaml.load(content, *arguments)
`,
  'commas and joined lines': `
import yaml
yaml.load(  # unsafe
    content,
)
yaml.load(content, \\  # unsafe
    Loader=yaml.Loader)
yaml.load(content, \\
    Loader=yaml.SafeLoader)
`,
  'a loop over the documents and a name for the result': `
import yaml
for document in yaml.load_all(stream, yaml.Loader):  # unsafe
    print(document)
for document in yaml.load_all(stream, yaml.SafeLoader):
    print(document)
yaml = yaml.load(content)  # unsafe
`,
  'a type parameter list and a walrus assignment': `
import yaml
def read[T](text):
    return yaml.load(text)  # unsafe
def safe[T](text, Loader=yaml.SafeLoader):
    return yaml.load(text, Loader=Loader)
def given[T](yaml, text):
    return yaml.load(text)
if loader := yaml.Loader:
    yaml.load(content, Loader=loader)  # unsafe
if other := yaml.CLoader: yaml.load(content, Loader=other)  # unsafe
`,
  'pytest.importorskip still means PyYAML': `
yaml = pytest.importorskip("yaml")  # test dependency
yaml.load(content)  # unsafe
`,
  'an attribute of the yaml module can be set again': `
import yaml
yaml.Loader = yaml.SafeLoader
yaml.load(content, Loader=yaml.Loader)
`,
  'a class loader behind self': `
import yaml
class Reader:
    LOADER = yaml.Loader
    def read(self, text):
        return yaml.load(text, Loader=self.LOADER)  # unsafe
class SafeReader:
    LOADER = yaml.SafeLoader
    def read(self, text):
        return yaml.load(text, Loader=self.LOADER)
`,
  'an unsafe loader on both sides of a conditional': `
import yaml
chosen = yaml.CLoader if fast else yaml.Loader
yaml.load(content, Loader=chosen)  # unsafe
chosen = (yaml.CLoader
          if fast else yaml.loader.UnsafeLoader)
yaml.load(content, Loader=chosen)  # unsafe
mixed = yaml.CLoader if fast else yaml.SafeLoader
yaml.load(content, Loader=mixed)
`,
  'a module-level function called yaml': `
import yaml
before = yaml.load(content)  # unsafe
def yaml():
    return None
yaml.load(content)
`,
};

for (const [name, source] of Object.entries(YAML_NAME_CASES)) {
  test(`repo/python-insecure-yaml-load: ${name}`, async (t) => {
    const lines = source.split('\n');
    const result = await scanTree(t, { 'app.py': lines.map((line) => line.replace(/\s*# unsafe$/, '')).join('\n') });
    assert.deepEqual(
      byRule(result, 'repo/python-insecure-yaml-load').map(({ line }) => line),
      lines.flatMap((line, index) => (line.endsWith('# unsafe') ? [index + 1] : [])),
    );
  });
}
