/**
 * Harmless code that people often see first in a report, and next to each shape the
 * near misses that have to stay.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { applyBaseline, formatBaseline, loadBaseline } from '../src/baseline.mjs';
import { ConfigError, validateConfig } from '../src/config.mjs';
import { run } from '../src/cli.mjs';
import { toSarif } from '../src/reporters/sarif.mjs';
import { formatTerminal } from '../src/reporters/terminal.mjs';
import { isTestFile } from '../src/test-files.mjs';
import { byRule, captureStream, makeTree, scanTree } from './helpers.mjs';

const TOKEN = 'repo/hardcoded-token';
const EVAL = 'repo/dangerous-eval';
const HTML = 'repo/dangerous-html-sink';
const CHILD = 'repo/child-process-injection';
const DOTENV = 'repo/committed-dotenv';

/** The lines with a finding, one file for each line, so that no line helps another one. */
async function reportedLines(t, rule, lines, name = 'src/app.js', options = {}) {
  const at = (index) => name.replace(/([^/]*)$/, `${String(index).padStart(3, '0')}/$1`);
  const result = await scanTree(t, Object.fromEntries(lines.map((line, index) => [at(index), `${line}\n`])), options);
  const found = new Map(byRule(result, rule).map((finding) => [finding.file, finding.severity]));
  return lines.map((line, index) => [line, found.get(at(index))]).filter(([, severity]) => severity !== undefined);
}

const allAs = (lines, severity) => lines.map((line) => [line, severity]);

const LETTERS = 'abcdefghijklmnopqrstuvwxyz';
const RANDOM = 'u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8d';
const begin = (kind = 'PRIVATE KEY') => ['-----BEGIN', `${kind}-----`].join(' ');
const end = (kind = 'PRIVATE KEY') => ['-----END', `${kind}-----`].join(' ');
const block = (body, kind) => `${begin(kind)}${body}${end(kind)}`;
const ED25519_BODY = 'MC4CAQAwBQYDK2VwBCIEIK7Zp1QmT9xWv4RbYc2LhJn8Us5EoGd3AiFk6NrVtXqP';
const RSA_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1GB4t7NXp98C3SC6';

test('repo/hardcoded-token leaves tokens clean that are only counted up, repeated or words', async (t) => {
  assert.deepEqual(await reportedLines(t, TOKEN, [
    `key = "ghp_1234567890${LETTERS}"`,
    `key = "ghp_${LETTERS}0123456789"`,
    `key = "ghp_${'a'.repeat(36)}"`,
    'key = "ghp_abcdefghijabcdefghijABCDEFGHIJ123456"',
    'key = "AKIA1234567890ABCDEF"',
    `key = "sk_live_${LETTERS}"`,
    `key = "sk-ant-api03-${'a'.repeat(24)}"`,
    'key = "xoxb-real-token"',
    'key = "xoxp-not-a-real-token"',
    'key = "sk-ant-test-key-for-the-unit-tests"',
  ]), []);
  const kept = [
    `key = "ghp_${RANDOM}"`,
    // One part that is not counted up is enough.
    `key = "ghp_1234567890${LETTERS.slice(0, 20)}x7Kq2Z"`,
    `key = "ghp_${'a'.repeat(30)}x7Kq2Z"`,
    'key = "AKIA1234567890ZQ7RMX"',
    `key = "sk-ant-api03-${'a'.repeat(12)}Zq7RmXk29TbW"`,
    'key = "xoxb-real-token-7Kq2ZxW9"',
    // Three in a row can be chance.
    'key = "ghp_abc123xyz789def456ghi012jkl345mno678"',
    // The same characters again and again, but not counted up.
    `key = "ghp_${'x7Kq2Z'.repeat(6)}"`,
  ];
  assert.deepEqual(await reportedLines(t, TOKEN, kept), allAs(kept, 'critical'));
});

test('repo/hardcoded-token knows the examples that services print themselves, and only those', async (t) => {
  const examples = [
    ['gho', '16C7e42F292c6912E7710c838347Ae178B4a'].join('_'),
    ['xoxb', '17653672481', '19874698323', 'pdFZKVeTuE8sk7oOcBrzbqgy'].join('-'),
    ['AIza', 'SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe'].join(''),
  ];
  const lines = examples.map((token) => `key = "${token}"`);
  assert.deepEqual(await reportedLines(t, TOKEN, [...lines, block('\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n')]), []);
  const others = lines.map((line) => line.replace(/.(?="$)/, 'Z'));
  assert.deepEqual(await reportedLines(t, TOKEN, others), allAs(others, 'critical'));
});

test('repo/hardcoded-token leaves a closed key block clean that holds no key', async (t) => {
  assert.deepEqual(await reportedLines(t, TOKEN, [
    block('...'),
    block('\n...\n', 'RSA PRIVATE KEY'),
    block(' [ long key omitted ] ', 'RSA PRIVATE KEY'),
    block('\n    <private key>\n    '),
    block('\\n<insert-your-private-key-here>\\n'),
    `"private_key": "${block('\\ntest\\n')}"`,
    `KEY="${block('\\\\nABCDEF\\\\n')}"`,
    block('MIGTAg...jy2Xbna', 'EC PRIVATE KEY'),
    block(`\n${'A'.repeat(64)}\n`),
    `${block(' [ long key omitted ] ')}\ncommit 9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c`,
  ], 'docs/keys.md'), []);
  const kept = [
    block(`\n${ED25519_BODY}\n`),
    block(`\n${RSA_BODY}\n`, 'RSA PRIVATE KEY'),
    block(`\n${RSA_BODY.slice(0, 64)}\n...\n`, 'RSA PRIVATE KEY'),
    // Short lines of a whole key.
    block(`\n${ED25519_BODY.replace(/.{8}/g, '$&\n')}\n`),
    // No end, or the end of something else.
    `${begin()}\ntest\n`,
    `${begin()}\ntest\n${end('CERTIFICATE')}`,
    // The key can come from another place.
    `const key = "${begin()}\\n" + body + "\\n${end()}";`,
    `const key = \`${begin()}\\n\${body}\\n${end()}\`;`,
    `const key = "${block('\\nKEY\\n')}".replace("KEY", "${RSA_BODY}");`,
  ];
  assert.deepEqual(await reportedLines(t, TOKEN, kept, 'docs/keys.md'), allAs(kept, 'critical'));
});

test('repo/hardcoded-token stays critical in every test and under every name', async (t) => {
  const result = await scanTree(t, {
    'test/fixtures/fake_key.pem': block(`\n${RSA_BODY}\n`),
    'tests/api.test.js': `const key = "ghp_${RANDOM}";\n`,
    'benchmarks/invalid-chain-fixture.pem': block(`\n${ED25519_BODY}\n`),
    'docs/setup.md': `Set the token to ghp_${RANDOM}.\n`,
  });
  assert.deepEqual(byRule(result, TOKEN).map(({ severity, note }) => [severity, note]), Array(4).fill(['critical', undefined]));
});

test('repo/dangerous-eval leaves declarations and calls without text clean', async (t) => {
  assert.deepEqual(await reportedLines(t, EVAL, [
    'declare function eval(): void;',
    'function eval(code: string): unknown;',
    'function eval() {}',
    'async function* eval(code) { yield code; }',
    'interface Realm { eval(code: string): unknown }',
    'interface Realm { eval(code?: string, ...rest: unknown[]): unknown }',
    'class Realm { eval(code) { return run(code); } }',
    'const realm = { async eval(code, { strict }) { return run(code, strict); } };',
    'const result = eval();',
    'const nothing = new Function();',
  ], 'src/realm.ts'), []);
  const kept = [
    'eval(code);',
    'const a = ok ? eval(code) : other;',
    'eval(ok ? code : other);',
    'if (eval(code)) { run(); }',
    'const f = (code) => eval(code);',
    'function run(code) { return eval(code); }',
    'eval(code)\n{ run(); }',
    'class Realm extends eval(code) { run() {} }',
    'class Realm extends new Function(code) { run() {} }',
    'eval("");',
    'new Function(code);',
    'new Function("return this")();',
  ];
  assert.deepEqual(await reportedLines(t, EVAL, kept), allAs(kept, 'error'));
  const page = await scanTree(t, { 'index.html': '<script>function eval() {}</script>\n<script>eval(") {") {</script>\n' });
  assert.deepEqual(byRule(page, EVAL).map(({ line }) => line), [2]);
  // The comments of a page are not blank for this rule, so no word before a call can clear it.
  const comments = [
    '<script>\n// Call the helper function\neval(location.hash.slice(1));\n</script>',
    '<script>\n// Call the helper function\nnew Function(location.hash)();\n</script>',
    '<script>\n/* function */ eval(location.hash);\n</script>',
    '<p>What does this function</p><script>const a = "function"\neval(name);</script>',
  ];
  for (const name of ['a.html', 'a.htm', 'a.vue', 'a.svelte']) assert.deepEqual(await reportedLines(t, EVAL, comments, name), allAs(comments, 'error'), name);
});

test('eval and HTML writes of text in a test, a fixture or a benchmark are warnings that say why', async (t) => {
  const code = 'expect(eval("typeof Name")).toBe("undefined");\nconst value = "<b>a</b>";\nel.innerHTML = value;\n';
  const files = ['tests/a.js', 'src/__tests__/a.js', 'pkg/test/fixtures/a.js', 'benches/a.js', 'src/a.test.ts', 'src/a.spec.js', 'src/a_test.js', 'src/a.bench.js'];
  const lowered = await scanTree(t, Object.fromEntries(files.map((file) => [file, code])));
  assert.equal(lowered.findings.filter(({ category, ruleId }) => category === 'repo' && ruleId !== 'repo/missing-security-policy').length, files.length * 2);
  for (const finding of [...byRule(lowered, EVAL), ...byRule(lowered, HTML)]) {
    assert.equal(finding.severity, 'warning', finding.file);
    assert.match(finding.note, /test, a fixture or a benchmark, and the value is written in it/);
  }
  const shipped = ['src/a.js', 'examples/a.js', 'docs/a.js', 'src/latest/a.js', 'src/contest.js', 'src/testing/a.js', '.github/test/a.js', 'vendor-test/a.js'];
  const kept = await scanTree(t, Object.fromEntries(shipped.map((file) => [file, code])));
  assert.deepEqual([...byRule(kept, EVAL), ...byRule(kept, HTML)].map(({ severity, note }) => [severity, note]), Array(shipped.length * 2).fill(['error', undefined]));
});

test('a test page that joins only quoted strings in document.write gets a warning', async (t) => {
  const page = (value) => `<script>document.write(${value});</script>`;
  const fixed = [page(`[
    '<b>one</b>',
    "<b>two</b>"
  ].join('\\n')`)];
  const kept = [
    page("['a', name].join('')"),
    page("['a', ...items].join('')"),
    page("['a', , 'b'].join('')"),
    page("['a', `value: ${name}`].join('')"),
    page("['a', 'b'].join(name)"),
    page("['a', 'b'].join('') + name"),
    page("['a', 'b'].join(''), name"),
    page("parts.join('')"),
    page("['a', 'b'].join('' + name)"),
    page("['a', 'b'].join('' /* separator */)"),
    `<button onclick="document.write(['a&#39; + name + &#39;b'].join(''))">write</button>`,
    `<button data-x="<script>" onclick="document.write(['a&#39; + name + &#39;b'].join(''))">write</button>`,
    `<script type="text/javascript">document.write(['a', 'b'].join(''))</script>`,
    `<!--><button onclick="x--><script>document.write(['a&#39; + name + &#39;b'].join(''))</script>">w</button>`,
    `<!---><script>document.write(['a&#39; + name + &#39;b'].join(''))</script>`,
    `--!><script>document.write(['a&#39; + name + &#39;b'].join(''))</script>`,
    `<svg><script>document.write(['a&#39; + name + &#39;b'].join(''))</script></svg>`,
    `<math><script>document.write(['a&#39; + name + &#39;b'].join(''))</script></math>`,
    `<frameset><script>document.write(['a'].join(''))</script></frameset>`,
    // Here a browser sees a button and no script.
    ...['<style.x>', '<title.a>', '<script_x>', '<p a">', '<p a=x"y>'].map(
      (tag) => `${tag}<button onclick="</style></title></script_x><script>document.write(['a&#39; + name + &#39;b'].join(''))</script>">w</button>`
    ),
    `<script>if (a > 0) b(); document.write(['a', 'b'].join(''))</script>`,
    page("['a', 'b'].map(load).join('')"),
  ];
  for (const file of ['test/index.html', 'test/index.htm']) {
    assert.deepEqual(await reportedLines(t, HTML, fixed, file), allAs(fixed, 'warning'));
    assert.deepEqual(await reportedLines(t, HTML, kept, file), allAs(kept, 'error'));
    assert.deepEqual(await reportedLines(t, HTML, fixed, file, { config: { lowerTestFindings: false } }), allAs(fixed, 'error'));
  }
  assert.deepEqual(await reportedLines(t, HTML, fixed, 'index.html'), allAs(fixed, 'error'));
  const plain = [`<p id="a"></p>${page("['a'].join('')")}`, `<p class = "a" id='b'>c</p><style>a > b {}</style>${page("['a', 'b'].join('')")}`];
  assert.deepEqual(await reportedLines(t, HTML, plain, 'test/index.html'), allAs(plain, 'warning'));
  const ranges = await scanTree(t, { 'test/index.html': '<script>document.write([\'a\'].join(\'\'))</script>\n<script>document.write([\'b\'].join(\'\'))</script>\n' });
  assert.deepEqual(byRule(ranges, HTML).map(({ severity }) => severity), ['warning', 'warning']);
  const script = ["document.write(['a', 'b'].join(''));"];
  assert.deepEqual(await reportedLines(t, HTML, script, 'test/a.js'), allAs(script, 'error'));
});

test('a test that runs or writes text from outside stays an error', async (t) => {
  const kept = [
    'eval(await load());',
    'const response = await fetch(url);\nconst text = await response.text();\neval(text);',
    'fetch(url).then((response) => response.text()).then((text) => eval(text));',
    "const https = require('https');\nhttps.get(url, (r) => r.on('data', (part) => { eval(part); }));",
    "const source = readFileSync(path.join(artifactDir, 'out.js'), 'utf8');\nnew Function(source)();",
    "const source = fs.readFileSync(file);\nconst code = String(source);\neval(code);",
    'let text = "";\nhttps.get(url, (r) => { r.on("data", (part) => { text += part; }); });\nrun(() => eval(text));',
    'eval(process.env.CODE);',
    'eval(location.hash.slice(1));',
    'const code = new URLSearchParams(query).get("code");\neval(code);',
    // Lists and objects can get their text in many ways, so they are never fixed.
    'const scripts = [];\nscripts.push(await res.text());\neval(scripts.join("\\n"));',
    'const chunks = [];\nres.on("data", (c) => chunks.push(c));\nres.on("end", () => eval(chunks.join("")));',
    'const data = {};\ndata.code = await (await fetch(u)).text();\neval(data.code);',
    'fetch(u).then((r) => r.text()).then((t) => { this.src = t; });\nrun(() => eval(this.src));',
    'fetch(u).then((r) => r.text()).then((t) => { window.code = t; });\nrun(() => eval(window.code));',
    'xhr.onload = function () { eval(this.response); };',
    'const parts = ["a"];\nparts[0] = t;\neval(parts[0]);',
    'const cfg = {};\nObject.assign(cfg, j);\neval(cfg.code);',
    'const files = [];\nfiles.push(fs.readFileSync("dist/bundle.js", "utf8"));\neval(files[0]);',
    'let code;\n({ code } = await loadRemote());\neval(code);',
    'let code = "";\n({ code } = await loadRemote());\neval(code);',
    'eval(window.name);',
    'eval(require("../dist/out.json").code);',
    'reader.onload = () => eval(reader.result);',
    'onmessage = ({ data }) => { eval(data); };',
  ];
  assert.deepEqual(await reportedLines(t, EVAL, kept, 'tests/app.test.js'), allAs(kept, 'error'));
  const writes = [
    'fetch(url).then((r) => r.text()).then((html) => { el.innerHTML = html; });',
    '$.get(url, (html) => { document.write(html); });',
    'request("/x", (props) => <p dangerouslySetInnerHTML={{ __html: props.html }} />);',
    'xhr.onload = function () { el.innerHTML = this.response; };',
    'const html = "<p>";\nel.innerHTML = html + await load();',
    'const Page = ({ html }) => <p dangerouslySetInnerHTML={{ __html: html }} />;',
  ];
  assert.deepEqual(await reportedLines(t, HTML, writes, 'tests/app.test.jsx'), allAs(writes, 'error'));
});

test('a variable value stays reported through every assignment form', async (t) => {
  const values = [
    'html',
    'html = other',
    'html += other',
    'html ||= other',
    'html ??= other',
    'html &&= other',
    'html = done ? other : "x"',
    'html += done ? other : "x"',
    'html ||= done ? other : "x"',
    'html ??= done ? other : "x"',
    'html = other = outside',
    'html = other = done ? other2 : "x"',
    '([html] = [other])',
    '([html] = [done ? other : "x"])',
    '({ html } = { html: other })',
    'html += done ? "</ul>" : ""',
    'html ||= done ? "<b>" : ""',
    'html ??= done ? "<b>" : ""',
  ];
  const lines = values.map((value) => `el.innerHTML = ${value};`);
  for (const name of ['src/app.js', 'tests/app.test.js']) {
    assert.deepEqual(await reportedLines(t, HTML, lines, name), allAs(lines, 'error'), name);
  }
  const calls = [
    'document.write(out += debug ? "<pre>" : "");',
    'el.innerHTML = cache[id] ||= ok ? "<b>" : "";',
    'el.innerHTML = saved ??= ok ? "<b>" : "";',
  ];
  assert.deepEqual(await reportedLines(t, HTML, calls), allAs(calls, 'error'));
  const jsx = ['const page = <p dangerouslySetInnerHTML={{ __html: html += ok ? "a" : "b" }} />;'];
  assert.deepEqual(await reportedLines(t, HTML, jsx, 'src/app.jsx'), allAs(jsx, 'error'));
  const evalLines = ['let code = "";\neval(code += debug ? ";debugger" : "");'];
  assert.deepEqual(await reportedLines(t, EVAL, evalLines, 'tests/app.test.js'), allAs(evalLines, 'error'));
});

test('only a name that never holds anything but text from the test lowers a finding', async (t) => {
  const lowered = [
    'await fetch(url);\neval("run()");',
    'new Function("a", "b", "return a + b");',
    'const code = "a";\neval(code);',
    'const part = "a";\nconst code = part + 1;\nrun(() => { eval("(" + code + ")"); });',
    'const name = "a";\neval(`${name} = 1`);',
    'let code = "a";\ncode += "b";\ncode = wide ? "c" : `d`;\neval(code);',
    'let code = "a";\nif (code != "b" && (code) !== "c") code = "d";\neval(code);',
    'run(() => { const code = "a"; eval(code); });\nrun(() => { const code = "b"; eval(code); });',
    'const code = "a";\nlog(code, other.code, { code: 1 });\neval(code);',
    // Handed to a call, the name keeps its text whatever stands behind the call.
    'const code = "a";\ncache[hash(code)] = eval(code);',
    'const code = "a";\nconst { a = make("b", code) } = opts;\neval(code);',
    'const code = "a";\nif (check(code)) from = 1;\neval(code);',
    'const code = "a";\nif (code.length >= 10) run();\nconst long = code >= other;\neval(code);',
    'const code = "a";\nconst has = code.length > 0 && "a" in table;\neval(code);',
  ];
  assert.deepEqual(await reportedLines(t, EVAL, lowered, 'tests/app.test.js'), allAs(lowered, 'warning'));
  const kept = [
    'eval(code);',
    'run((code) => eval(code));',
    "import { source } from './source.js';\neval(source);",
    'const code = build("a");\neval(code);',
    'const code = "a".concat(other);\neval(code);',
    'eval(tag`a`);',
    'eval(...parts);',
    'new Function(name, "return 1");',
    // Another value for the same name anywhere in the file.
    'let code = "a";\ncode = load();\neval(code);',
    'let code = "a";\ncode ||= load();\neval(code);',
    'let code = "a";\n[code] = load();\neval(code);',
    'let code = "a";\n(code) = load();\neval(code);',
    'let code = "a";\n((code)) += load();\neval(code);',
    // Blanks never change what a line does, however many there are.
    ...[' '.repeat(17), '\n'.repeat(17), ' '.repeat(100)].flatMap((gap) => [
      `let code = "a";\n(code)${gap}= load();\neval(code);`,
      `let code = "a";\n((code)${gap})${gap}+= load();\neval(code);`,
    ]),
    'let code = "a";\nfor ((code) of load()) eval(code);',
    'let code = "a";\n[(code)] = load();\neval(code);',
    'let code = "a";\ncode\u00a0= load();\neval(code);',
    'let code = "a";\n({ a: (code) } = load());\neval(code);',
    'let code = "a";\n({ a: { b: [code] } } = load());\neval(code);',
    'let code = "a";\n({ code = "b" } = load());\neval(code);',
    'let code = "a";\nfor (code of list) eval(code);',
    'let code = "a";\n[(code = "b")] = load();\neval(code);',
    'let code = "a";\n({ a: (code = "b") } = load());\neval(code);',
    'let code = "a";\ncode as any = load();\neval(code);',
    'let code = "a";\ncode as any += load();\neval(code);',
    'let code = "a";\ncode satisfies any = load();\neval(code);',
    'let code = "a";\n(code) as any = load();\neval(code);',
    'let code = "a";\n[(code) as any] = load();\neval(code);',
    'let code = "a";\ncode as { a: string;\n b: number }\n= load();\neval(code);',
    'let code = "a";\ncode as Map<string,\nany>= load();\neval(code);',
    'let code = "a";\n[code = "b"] as any = load();\neval(code);',
    'let code = "a";\nif (wide) (code) as any = load();\neval(code);',
    'let code = "a";\nif (wide) (code) = load();\neval(code);',
    'let code = "a";\n[first, (code), last] = load();\neval(code);',
    'let code = "a";\n[code[0], (((code)))] = load();\neval(code);',
    'let code = "a";\n(code as any) ??= load();\neval(code);',
    'let code = "a";\nfor ([(code = "b")] of load()) eval(code);',
    'let code = "a";\nfor (code as any of load()) eval(code);',
    'let code = "a";\n(code as Réponse) = load();\neval(code);',
    'let code = "a";\ncode as 応答型 = load();\neval(code);',
    'let code = "a";\n(code as Array<Prénom>)= load();\neval(code);',
    'let code = "a";\nfunction run() { return (code) = load(); }\neval(code);',
    'let code = "a";\nfor ([, code] of list) eval(code);',
    'const code = "a";\nfunction run(code) { eval(code); }',
    'const code = "a";\nfunction run(a, ...code) { eval(code); }',
    'const code = "a";\nconst run = ({ code }, b) => eval(code);',
    'const code = "a";\nconst run = (code = "b") => eval(code);',
    'const code = "a";\nconst run = async code => eval(code);',
    'const code = "a";\nconst a = { run(b, code) { eval(code); } };',
    'const code = "a";\ntry { run(); } catch (code) { eval(code); }',
    'const code = "a";\n{ const { code } = load(); eval(code); }',
    'const code = "a";\n{ let code; run(() => eval(code)); }',
    'const code = "a";\n{ class code {} eval(code); }',
    'const code = "a";\nrun(function code() { eval(code); });',
    "const code = 'a';\nimport { b as code } from './b.js';\neval(code);",
    // Not in the block of the name, so it is another one.
    'function run() { const code = "a"; }\neval(code);',
    'eval(code);\nconst code = "a";',
    // Everybody can set these.
    'code = "a";\neval(code);',
    'var code = "a";\nwindow[key] = load();\neval(code);',
    'let code = "a";\nc\\u006fde = load();\neval(code);',
    'const code = "a";\nwith (load()) { eval(code); }',
  ];
  assert.deepEqual(await reportedLines(t, EVAL, kept, 'tests/app.test.js'), allAs(kept, 'error'));
  const typed = ['const code = "a";\nconst run = (a: { b: string; c: string }, code: string): void => eval(code);', 'const code = "a";\nfunction run(code?: string) { eval(code); }'];
  assert.deepEqual(await reportedLines(t, EVAL, typed, 'tests/app.test.ts'), allAs(typed, 'error'));
  const wrapped = ['code! = load();', '(code as any) = load();', '(<any>code) = load();', '(code as Record<string, any>) = load();', '(code as{ a: string }) = load();', '((code!) satisfies string) = load();', 'for (code! of load()) run();', 'for await (code as any of load()) run();', `(code${' '.repeat(40)}as${' '.repeat(40)}any) = load();`].map((line) => `let code = "a";\n${line}\neval(code);`);
  assert.deepEqual(await reportedLines(t, EVAL, wrapped, 'tests/app.test.ts'), allAs(wrapped, 'error'));
  const html = ['const html = "<p>";\nconst a = <p dangerouslySetInnerHTML={{ __html: html }} />;', 'const html = "<p>";\ndocument.write(html, "a");'];
  assert.deepEqual(await reportedLines(t, HTML, html, 'tests/app.test.jsx'), allAs(html, 'warning'));
  // In a component and on a page the markup can set a name.
  const component = ['<script>\nexport let html = "a";\nel.innerHTML = html;\n</script>', '<script>\nlet html = "a";\nel.innerHTML = html;\n</script>\n<input bind:value={html}>'];
  for (const name of ['tests/a.svelte', 'tests/a.vue', 'tests/a.html']) assert.deepEqual(await reportedLines(t, HTML, component, name), allAs(component, 'error'), name);
});

test('lowerTestFindings turns the lower severity off, and a severity in the rules comes before it', async (t) => {
  const line = ['eval("code");'];
  const severity = async (config) => (await reportedLines(t, EVAL, line, 'tests/a.js', { config }))[0]?.[1];
  assert.equal(await severity({}), 'warning');
  assert.equal(await severity({ lowerTestFindings: true }), 'warning');
  assert.equal(await severity({ lowerTestFindings: false }), 'error');
  assert.equal(await severity({ rules: { [EVAL]: 'critical' } }), 'critical');
  assert.equal(await severity({ rules: { [EVAL]: 'error' } }), 'error');
  assert.equal(validateConfig({}).config.lowerTestFindings, true);
  assert.equal(validateConfig({ lowerTestFindings: false }).config.lowerTestFindings, false);
  assert.throws(() => validateConfig({ lowerTestFindings: 'no' }), ConfigError);
});

test('--fail-on compares the severity in the report, and the text report shows and counts it', async (t) => {
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', 'tests/a.js': 'eval("code");\n' });
  const cli = async (...argv) => {
    const stdout = captureStream();
    const code = await run(['scan', '.', ...argv], { stdout, stderr: captureStream(), cwd: root });
    return { code, text: stdout.text() };
  };
  const plain = await cli();
  assert.equal(plain.code, 1);
  assert.match(plain.text, /repo\/dangerous-eval/);
  assert.match(plain.text, /note: By its path this file is a test/);
  assert.match(plain.text, /1 finding \(1 warning\)/);
  assert.equal((await cli('--fail-on', 'warning')).code, 1);
  assert.equal((await cli('--fail-on', 'error')).code, 0);
});

test('a baseline and the fingerprints from before still know a finding with a lower severity', async (t) => {
  const tree = { 'tests/a.js': 'eval("code");\nconst value = "<p>";\nel.innerHTML = value;\n' };
  const before = await scanTree(t, tree, { config: { lowerTestFindings: false } });
  const now = await scanTree(t, tree);
  const hashes = (result) => toSarif(result).runs[0].results.map((entry) => [entry.ruleId, entry.partialFingerprints]);
  assert.deepEqual(hashes(now), hashes(before));
  assert.notDeepEqual(now.summary.bySeverity, before.summary.bySeverity);
  const root = await makeTree(t, { 'old.json': formatBaseline(before.findings), 'now.json': formatBaseline(now.findings) });
  assert.deepEqual({ ...applyBaseline(now, await loadBaseline(`${root}/old.json`)).baseline }, { known: 3, new: 0, stale: [] });
  // Who accepted a call in a test has not accepted it with the full severity.
  assert.equal(applyBaseline(before, await loadBaseline(`${root}/now.json`)).baseline.new, 2);
  assert.match(formatTerminal(now), /3 findings \(3 warning\)/);
});

test('isTestFile goes by whole names of folders and by the end of file names', () => {
  for (const file of ['test/a.js', 'Tests/a.js', 'a/__tests__/b.js', 'a/testdata/b.js', 'a/test-data/b', 'spec/a.rb', 'e2e/a.ts', 'e2e-tests/x/a.js', 'integration-tests/a.js', 'a/fixtures/b/c.js', 'bench/a.js', 'benchmarks/a.js', 'a.test.mjs', 'a-spec.ts', 'test_a.py', 'a_test.go']) assert.equal(isTestFile(file), true, file);
  for (const file of ['a.js', 'test', 'latest/a.js', 'attest/a.js', 'contests/a.js', 'testing/a.js', 'test-utils/a.js', 'examples/a.js', 'docs/a.js', 'mocks/a.js', 'spectest.js', 'test.js', 'a.test/b.js', '.github/test/a.js', '.github/scripts/a.test.js']) assert.equal(isTestFile(file), false, file);
});

test('repo/dangerous-html-sink leaves numbers and fixed text on both sides of a condition clean', async (t) => {
  assert.deepEqual(await reportedLines(t, HTML, [
    'label.innerHTML = time.toFixed(2);',
    'label.innerHTML = linkedAnimation.duration().toFixed(2);',
    'label.innerHTML = (a / b).toFixed(1) + "%";',
    'label.innerHTML = `${(done / all * 100).toFixed(0)}%`;',
    'label.innerHTML = Math.round(value) + " px";',
    'label.innerHTML = Number(input.value);',
    'label.innerHTML = parseInt(input.value, 10);',
    'label.innerHTML = 0;',
    'label.innerHTML = undefined;',
    'button.innerHTML = open ? "Close" : "Open";',
    'button.innerHTML = state?.open ?? fallback ? "<b>Close</b>" : null;',
    'button.innerHTML = a ? "x" : b ? "y" : n.toFixed(1);',
    'button.innerHTML = isOpen(node, { deep: true })\n  ? "Close"\n  : "Open";',
  ]), []);
  const kept = [
    'label.innerHTML = time;',
    'label.innerHTML = name + time.toFixed(2);',
    'label.innerHTML = time.toFixed(2) + unit;',
    'label.innerHTML = time.toFixed(2) || name;',
    'label.innerHTML = time.toFixed;',
    'label.innerHTML = time.toFixed(2).replace("0", name);',
    'label.innerHTML = `${time.toFixed(2)} ${unit}`;',
    'label.innerHTML = `${slider.value}s`;',
    'label.innerHTML = items.length;',
    'label.innerHTML = Numbers(value);',
    'label.innerHTML = Number(value).label;',
    'label.innerHTML = my.Number(value);',
    'label.innerHTML = Math.constructor(value);',
    'button.innerHTML = open ? "Close" : name;',
    'button.innerHTML = open ? name : "Open";',
    'button.innerHTML = open ? "Close" : "Open" + name;',
    'button.innerHTML = open ? "Close" : other ? name : "Open";',
    'button.innerHTML = (open ? "Close" : name);',
    'button.innerHTML = value\nopen ? "a" : "b";',
    'function* f() { button.innerHTML = yield open ? "a" : "b"; }',
    'button.innerHTML = name || (open ? "a" : "b");',
    'button.innerHTML = source.innerHTML;',
  ];
  assert.deepEqual(await reportedLines(t, HTML, kept), allAs(kept, 'error'));
});

test('repo/dangerous-html-sink leaves fixed text clean when a long comment follows it', async (t) => {
  const comment = `/** ${'word '.repeat(400)}*/`;
  assert.deepEqual(await reportedLines(t, HTML, [`el.innerHTML = ""\n${comment}\nfunction f() {}`, `el.innerHTML = "" ${comment};`]), []);
  const kept = [`el.innerHTML = "" ${comment} + name;`];
  assert.deepEqual(await reportedLines(t, HTML, kept), allAs(kept, 'error'));
});

test('repo/dangerous-html-sink leaves document.write with fixed text clean', async (t) => {
  assert.deepEqual(await reportedLines(t, HTML, [
    'document.write("");',
    'document.write();',
    "document.write('<script src=\"jquery.js\"><\\/script>');",
    'window.jQuery || document.write("<p>" + "a" + "</p>")',
    'document.writeln("a", `b`);',
    'document.write(wide ? "<table>" : "<ul>");',
  ]), []);
  const kept = [
    'document.write(html);',
    'document.write("<p>", name);',
    'document.write("<script src=\'" + base + "/a.js\'></script>");',
    'document.write("a").concat(b), document.write(`<p>${name}</p>`);',
    'document.write(...parts);',
    'document.write("a"',
  ];
  assert.deepEqual(await reportedLines(t, HTML, kept), allAs(kept, 'error'));
  const page = await scanTree(t, { 'index.html': '<script>document.write("<b>1</b>")</script>\n<script>document.write(name)</script>\n' });
  assert.deepEqual(byRule(page, HTML).map(({ line }) => line), [2]);
});

test('repo/dangerous-html-sink leaves fixed React HTML, types and assertions clean', async (t) => {
  assert.deepEqual(await reportedLines(t, HTML, [
    'const a = <style dangerouslySetInnerHTML={{ __html: "body { margin: 0 }" }} />;',
    'const a = <style dangerouslySetInnerHTML={{\n  __html: `body {\n margin: 0 }`,\n}} />;',
    "const a = h('style', { dangerouslySetInnerHTML: { __html: 'a' + 'b' } });",
    'const a = h("style", {\n' + ' '.repeat(92) + 'dangerouslySetInnerHTML:\n' + ' '.repeat(96) + '{\n' + ' '.repeat(100) + '__html: "body { margin: 0 }",\n' + ' '.repeat(96) + '},\n' + ' '.repeat(88) + '});',
    "const a = h('style', { id: 'x', dangerouslySetInnerHTML: { \"__html\": '' } });",
    'const a = <p dangerouslySetInnerHTML={undefined} />;',
    'const a = h("p", { dangerouslySetInnerHTML: null });',
    'interface Props { dangerouslySetInnerHTML?: { __html: string } }',
    'expect(head.props.dangerouslySetInnerHTML.__html).toContain("a");',
    'expect(head.props.dangerouslySetInnerHTML).toBeUndefined();',
    'assert.equal(head.props.dangerouslySetInnerHTML.__html, "a");',
  ], 'src/a.tsx'), []);
  const kept = [
    'const a = <p dangerouslySetInnerHTML={{ __html: html }} />;',
    'const a = <p dangerouslySetInnerHTML={{ __html: "a" + html }} />;',
    'const a = <p dangerouslySetInnerHTML={{ __html: `<b>${html}</b>` }} />;',
    'const a = <p dangerouslySetInnerHTML={{ __html: "a", ...rest }} />;',
    'const a = <p dangerouslySetInnerHTML={{ __html: "a", __html: html }} />;',
    'const a = <p dangerouslySetInnerHTML={"a", html} />;',
    'const a = <p dangerouslySetInnerHTML={{ __html: "a" }.b || html} />;',
    'const a = h("p", { dangerouslySetInnerHTML: { __html: "a" }.b || html });',
    'const a = <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;',
    'const a = <p dangerouslySetInnerHTML={html ? { __html: html } : undefined} />;',
    'const a = <p dangerouslySetInnerHTML={makeHtml("a")} />;',
    'const a = { dangerouslySetInnerHTML: { __html: css`a` } };',
    'const a = { dangerouslySetInnerHTML };',
    // The colon of a condition starts no value.
    'send(ok ? props.dangerouslySetInnerHTML : "", 1);',
    'send({ html: ok ? dangerouslySetInnerHTML : "" });',
    'expect(render(props.dangerouslySetInnerHTML)).toBe("a");',
    'assert.equal(html, head.props.dangerouslySetInnerHTML.__html);',
    'expected(props.dangerouslySetInnerHTML.__html);',
    'page.expect(props.dangerouslySetInnerHTML.__html);',
  ];
  assert.deepEqual(await reportedLines(t, HTML, kept, 'src/a.tsx'), allAs(kept, 'error'));
});

test('repo/child-process-injection leaves a tool with an argument list clean, and no shell', async (t) => {
  const file = (line) => `const exec = require('@actions/exec'); // or child_process\nconst cp = require('child_process');\n${line}`;
  assert.deepEqual(await reportedLines(t, CHILD, [
    "exec.exec('7z', ['x', download, '-bd', `-o${folder}`], { silent: true });",
    "exec.exec('7z.exe', ['x', `-o${folder}`]);",
    'exec.exec("unzip", ["-d", "a/" + folder], { cwd: root, silent: true, });',
  ].map(file)), []);
  const kept = [
    "exec.exec(`7z ${name}`, ['x', `-o${folder}`]);",
    "exec.exec(tool, ['x', `-o${folder}`]);",
    "exec.exec('bash', ['-c', `ls ${folder}`]);",
    "exec.exec('/bin/sh', [`${script}.sh`]);",
    "exec.exec('powershell.exe', ['-Command', `ls ${folder}`]);",
    "exec.exec('docker', ['run', image, 'sh', '-c', `ls ${folder}`]);",
    "exec.exec('git', ['-c', `core.sshCommand=${command}`]);",
    "exec.exec('7z', [`-o${folder}`], { shell: true });",
    "exec.exec('7z', [`-o${folder}`], { silent: true, 'shell': true });",
    "exec.exec('7z', [`-o${folder}`], { shell });",
    "exec.exec('7z', [`-o${folder}`], { ...options });",
    "exec.exec('7z', [`-o${folder}`], options);",
    "exec.exec('7z', [`-o${folder}`].concat(`${name}`), options);",
    // Tools that run code or a command from an argument.
    'exec.exec("node", ["-p", `require("${name}")`]);',
    'exec.exec("node", [`--eval=run("${name}")`]);',
    'exec.exec("php", ["-r", `echo ${name};`]);',
    'exec.exec("awk", [`{system("rm ${name}")}`, file]);',
    'exec.exec("find", [".", "-exec", `${name}`]);',
    'exec.exec("tar", ["xf", file, `--to-command=${name}`]);',
    'exec.exec("ssh", [host, `ls ${name}`]);',
    'exec.exec("git", ["tag", "v" + version]);',
    'cp.exec(`ls ${folder}`, [], done);',
    'cp.execSync("ls " + folder);',
  ].map(file);
  assert.deepEqual(await reportedLines(t, CHILD, kept), allAs(kept, 'error'));
});

test('repo/committed-dotenv leaves a file with only harmless settings clean', async (t) => {
  assert.deepEqual(await reportedLines(t, DOTENV, [
    'PORT=3000\nNODE_ENV=production\nPUBLIC_URL=https://example.com',
    'N8N_LOG_LEVEL=debug\nTIMEOUT=30s\nWP_VERSION=v5.9.2 # the oldest one',
    'IMAGE_NAME=web\nTAG="${BUILD_TAG:-latest}"\nIMAGE=example:${TAG}',
    'GREETING="Hello World"\nHELLO=\u60a8\u597d\nREGION=eu-central-1',
    'DB_HOST=db.internal\nDB_URL=postgres://db:5432/app\nDATA_DIR=/var/lib/app',
    'PORT=3000\nAPI_KEY=\nAPI_TOKEN=your-token-here\nSECRET=<your secret>',
    'DB_PASSWORD=\n# DB_PASSWORD=Winter24',
    'DB_PASSWORD=\nAPI_TOKEN=',
    `PORT=3000\nGITHUB_TOKEN=ghp_1234567890${LETTERS}`,
    '# The port of the server, see https://example.com/a?b=c\nPORT=3000',
    'TIMEOUT_SEC=30\nDELAY_SEC=3600\nCACHE_SEC=5m\nRETRY_SEC=10s\nINTERVAL_SEC=5',
  ], '.env'), []);
  const kept = [
    'PORT=3000\nDB_PASSWORD=postgres',
    'PORT=3000\nDB_PASS=hunter',
    'DB_PSWD=winter',
    'DBPW=summer',
    'MYSQL_ROOT_PSW=hunter',
    'WIFI_PSK=correct',
    'WALLET=abandon',
    'RECOVERY_WORDS="apple banana"',
    'DB_SENHA=abacaxi',
    'ADMIN_MDP=soleil',
    'DB_CLAVE=verano',
    'ADMIN=Winter24',
    'NOTE=correct horse battery staple',
    'NTFY_URL=https://ntfy.sh/my-private-alerts',
    'ALERTS=https://ntfy.sh/my-private-alerts',
    'NEXTAUTH_SECRET=changed',
    'MINIO_ACCESS_KEY=minioadmin',
    'WALLET_MNEMONIC="word word word word"',
    'DATABASE_URL=postgres://app:hunter@db/app',
    'DATABASE_URL=postgres://postgres@db.example/app',
    'CALLBACK=https://example.com/?code=abc',
    'VALUE=9f8e7d6c5b4a39281706f5e4d3c2b1a0',
    'VALUE=u8jzPde0IgxLd6Gn',
    'VALUE=a1b2-c3d4-e5f6',
    'PROJECT=5gzgyn6j',
    'VALUE=Winter2024!',
    'PROJECT=3f2b8c1d-9e4a-4b7c-8d6f-1a2b3c4d5e6f',
    'ACCOUNT=123456789012',
    'IMAGE=${NAME:-u8jzPde0IgxLd6GncfBAepfJ}',
    `PORT=3000\nVALUE=ghp_${RANDOM}`,
    // The rest of the file has to be readable and harmless too.
    'PORT=3000\n# DB_PASSWORD=hunter',
    'PORT=3000\nmy.api.key=u8jzPde0',
    'PORT=3000\nJSON={"a": "b"}',
    // Names that hold a secret whatever the value looks like.
    'TOTP=JBSWY3DPEHPK3PXP',
    'MY_TOTP=JBSWY3DPEHPK3PXP',
    'OTP_SECRET=JBSWY3DPEHPK3PXP',
    'SSN=123-45-6789',
    'EMPLOYEE_SSN=123-45-6789',
    'API_SEC=hunter',
    'API_SEC=123456',
    'APP_SEC=20240117',
    'API_SEC=JBSWY3DPEHPK3PXP',
    'SECRET_SEC=Winter24',
    // The shape of a US social security number is a secret under any name.
    'ID=123-45-6789',
    'NUMBER=123-45-6789',
    'BIRTHDATE=123-45-6789',
    'ID="123-45-6789"',
  ];
  assert.deepEqual(await reportedLines(t, DOTENV, kept, '.env'), allAs(kept, 'warning'));
  const result = await scanTree(t, { '.env': 'PORT=3000\nNAME=web\nDB_PASSWORD=hunter\n', 'b.env': '# A=1\nPORT=3000\n#DB_PASSWORD=hunter\n' });
  assert.deepEqual(byRule(result, DOTENV).map(({ file, line }) => [file, line]), [['.env', 3], ['b.env', 2]]);
});

test('the checks for harmless code stay fast on hostile files', async (t) => {
  const fill = (unit, size = 400_000) => unit.repeat(Math.ceil(size / unit.length));
  const files = {
    'src/conditions.js': fill('a.innerHTML = b ? "c" : '),
    'src/numbers.js': fill('a.innerHTML = b.c(').concat(fill('a.innerHTML = (((')),
    'src/templates.js': fill('a.innerHTML = `${b.toFixed(1)}'),
    'src/writes.js': fill('document.write("a", '),
    'src/props.js': fill('{ dangerouslySetInnerHTML: { __html: "a" + '),
    'src/declared.js': fill('eval(a, {'),
    'page-comments.html': `<script>/*${fill('document.write(')}*/</script>`,
    'page-properties.html': `<script>/*${fill('dangerouslySetInnerHTML ')}*/</script>`,
    'page-templates.html': '<script>var s="' + fill('e.innerHTML=`${') + '";</script>',
    'test/angles.html': `<script>document.write(['a'].join(''))</script>${fill('<')}`,
    'test/ranges.html': '<script>' + fill("document.write(['a'].join(''));\n") + '</script>',
    'test/scopes.js': fill("{const a='';}eval(a);\n"),
    'tests/words.js': `await 0;\n${Array.from({ length: 200 }, (_, line) => `a=${Array.from({ length: 200 }, (__, word) => `z${line * 200 + word}`).join('+')};\n`).join('')}${'eval(a);'.repeat(8000)}`,
    'tests/blocks.js': `let a = "b";\n${fill('[a,')}${' '.repeat(200_000)}${'eval(a);'.repeat(8000)}`,
    'tests/fixed.js': `${Array.from({ length: 3000 }, (_, index) => `const v${index} = ${index === 0 ? '"a"' : `v${index - 1} + "b"`};`).join('\n')}\n${Array.from({ length: 3000 }, (_, index) => `eval(v${index});`).join('')}`,
    'tests/short.js': `const a = "b";\n${fill('a + a, ')}\n${'eval(a);'.repeat(8000)}`,
    'tests/names.js': `${fill('a = b, b = a, ')}${fill('eval(a + b), ')}`,
    'tests/many.js': fill('c = fetch; a.innerHTML = b + c;\n'),
    'tests/open.js': `fetch(a);\n${fill('a = (b = [eval(a), ')}`,
    'tests/waits.js': `await a;\n${fill('function a(b) { c = d; } eval(c); ')}`,
    'tests/different.js': `fetch(a);\n${Array.from({ length: 20_000 }, (_, index) => `v${index} = v${index + 1}; eval(v${index});`).join('\n')}`,
    'docs/keys.md': fill(`${block('...')} ${begin()} `),
    'docs/open.md': `${fill(`${begin()}\n`)}${fill('ab1+', 100_000)}`,
    '.env': `${fill('A=${B:-')}\n${fill('C=a-')}\n`,
  };
  for (const [name, text] of Object.entries(files)) {
    const start = process.cpuUsage();
    await scanTree(t, { [name]: text });
    const { user } = process.cpuUsage(start);
    assert.ok(user / 1000 < 10_000, `${name}: ${Math.round(user / 1000)} ms`);
  }
});
