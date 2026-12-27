import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { chmod, readFile, readdir, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { EXIT_CODES, parseArgv, run, UsageError } from '../src/cli.mjs';
import { captureStream, makeTree } from './helpers.mjs';

const FILE = '.github/workflows/ci.yml';
const HEAD = 'on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n';
const API = 'https://api.github.com';
const sha = (digit) => String(digit).repeat(40);
const commit = (digit) => ({ type: 'commit', sha: sha(digit) });
const tagObject = (digit) => ({ type: 'tag', sha: sha(digit) });
const steps = (...uses) => HEAD + uses.map((use) => `      - uses: ${use}\n`).join('');

/** Invented repositories. `objects` holds the annotated tags by id. */
const REPOSITORIES = {
  'octo/build': { tags: { v4: commit(1), 'v4.1.0': commit(9), 'v4.2.2': commit(1), 'v4.2.1': commit(1), 'v4.2.2-rc.1': commit(1), v40: commit(7), 'v40.0.0': commit(7) } },
  'octo/annotated': {
    tags: { v2: tagObject('a'), 'v2.0.0': tagObject('b'), 'v2.1.0': tagObject('c'), v3: tagObject('d'), 'v3.0.0': tagObject('d'), nested: tagObject('e'), tree: tagObject('f'), v5: commit(2), 'v5.1.0': tagObject('b'), v6: tagObject('e'), 'v6.4.3': tagObject('a'), 'v6.4.4': tagObject('b') },
    objects: { a: commit(2), b: commit(8), c: commit(2), d: commit(3), e: tagObject('a'), f: { type: 'tree', sha: sha(5) } },
  },
  'octo/both': { tags: { v1: commit(4) }, heads: { v1: commit(5), main: commit(6), 'feature/x': commit(6) } },
};

/** The part of the GitHub API that pin uses, on a local port. */
async function fakeApi(t, answer = () => null) {
  const requests = [];
  const server = createServer((request, response) => {
    const send = (status, body, headers = {}) => response.writeHead(status, { 'content-type': 'application/json', ...headers }).end(typeof body === 'string' ? body : JSON.stringify(body));
    const special = answer(request.url, requests.length, request);
    if (special !== null) return send(...special);
    const [, owner, name, kind, rest] = /^\/repos\/([^/]+)\/([^/]+)\/git\/(matching-refs\/tags|ref\/heads|tags)\/(.+)$/.exec(request.url) ?? [];
    const repository = REPOSITORIES[`${owner}/${name}`.toLowerCase()];
    if (repository === undefined) return send(404, { message: 'Not Found' });
    const ref = decodeURIComponent(rest);
    if (kind === 'matching-refs/tags') return send(200, Object.entries(repository.tags).filter(([tag]) => tag.startsWith(ref)).map(([tag, object]) => ({ ref: `refs/tags/${tag}`, object })));
    const object = kind === 'tags' ? repository.objects?.[ref[0]] : repository.heads?.[ref];
    return object === undefined ? send(404, { message: 'Not Found' }) : send(200, { object });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections();
  }));
  const { port } = server.address();
  const fetchFn = (url, init) => {
    requests.push({ url: String(url), headers: init.headers });
    const { pathname, search } = new URL(url);
    return fetch(`http://127.0.0.1:${port}${pathname}${search}`, init);
  };
  return { fetch: fetchFn, requests, paths: () => requests.map(({ url }) => url.replace(`${API}/repos/`, '')) };
}

async function runPin(argv, cwd, api, env = {}) {
  const stdout = captureStream();
  const stderr = captureStream();
  const code = await run(['pin', ...argv], { stdout, stderr, cwd, env, fetch: api.fetch });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

/** Pin one workflow with --write and give its new text. */
async function pinText(t, text, argv = []) {
  const root = await makeTree(t, { [FILE]: text });
  const api = await fakeApi(t);
  const result = await runPin(['.', '--write', ...argv], root, api);
  return { ...result, api, root, after: await readFile(path.join(root, FILE), 'utf8') };
}

test('without --write pin prints a diff and changes nothing', async (t) => {
  const text = steps('octo/build@v4', 'octo/build/sub/folder@v4', 'Octo/Build@v4');
  const root = await makeTree(t, { [FILE]: text, 'tools/x/action.yml': 'runs:\n  using: composite\n  steps:\n    - uses: octo/build@v4\n' });
  const api = await fakeApi(t);
  const result = await runPin([], root, api);
  assert.equal(result.code, EXIT_CODES.findings);
  assert.ok(result.stdout.startsWith(`--- a/${FILE}\n+++ b/${FILE}\n@@ -7 +7 @@\n-      - uses: octo/build@v4\n+      - uses: octo/build@${sha(1)} # v4.2.2\n`));
  assert.ok(result.stdout.includes(`+      - uses: octo/build/sub/folder@${sha(1)} # v4.2.2\n`));
  assert.ok(result.stdout.includes('+++ b/tools/x/action.yml\n'));
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);
  assert.deepEqual(api.paths(), ['octo/build/git/matching-refs/tags/v4'], 'each repository and ref is asked for once');
  assert.equal(result.stderr, 'sentinel-lint: would pin 4 places in 2 files, left 0, 1 request to api.github.com. Pass --write to change the files\n');
  // The printed diff and --write give the same files.
  spawnSync('git', ['init', '-q'], { cwd: root });
  const applied = spawnSync('git', ['-c', 'core.autocrlf=false', 'apply', '--unidiff-zero', '-'], { cwd: root, input: result.stdout, encoding: 'utf8' });
  assert.equal(applied.status, 0, applied.stderr);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), (await pinText(t, text)).after);
});

test('--write pins, the rule is quiet, and a second run asks nothing', async (t) => {
  const { code, after, stdout, stderr, root, api } = await pinText(t, steps('octo/build@v4'));
  assert.equal(code, EXIT_CODES.ok);
  assert.equal(after, steps(`octo/build@${sha(1)} # v4.2.2`));
  assert.equal(stdout, '');
  assert.ok(stderr.includes(`sentinel-lint: pinned ${FILE}:7:15 octo/build@v4 to ${sha(1)} (v4.2.2)\n`));
  api.requests.length = 0;
  const again = await runPin(['--write'], root, api);
  assert.deepEqual([again.code, api.requests.length], [EXIT_CODES.ok, 0]);
  const scanned = await run(['scan', '.', '--quiet'], { stdout: captureStream(), stderr: captureStream(), cwd: root, fetch: () => assert.fail('a scan never uses the network') });
  assert.equal(scanned, EXIT_CODES.findings, 'only SECURITY.md is missing');
});

test('tags lead to the right commit and to the most exact version with few requests', async (t) => {
  const cases = [
    ['octo/build@v4', sha(1), 'v4.2.2', 1],
    ['octo/build@v4.1.0', sha(9), 'v4.1.0', 1],
    ['octo/build@v4.2', null, null, 2],
    ['octo/annotated@v2', sha(2), 'v2.1.0', 3],
    ['octo/annotated@v2.0.0', sha(8), 'v2.0.0', 2],
    ['octo/annotated@v3', sha(3), 'v3.0.0', 2],
    // The newest version is another commit, so it must not be named.
    ['octo/annotated@v5', sha(2), 'v5', 2],
    // The tag v6 leads to the tag object of v6.4.3, as in gradle/actions.
    ['octo/annotated@v6', sha(2), 'v6.4.3', 3],
    ['octo/annotated@nested', sha(2), 'nested', 3],
    ['octo/both@v1', sha(4), 'v1', 1],
  ];
  for (const [uses, id, version, requests] of cases) {
    const { after, api } = await pinText(t, steps(uses));
    assert.equal(after, steps(id === null ? uses : `${uses.split('@')[0]}@${id} # ${version}`));
    assert.equal(api.requests.length, requests, uses);
  }
  const shared = await pinText(t, steps('octo/build@v4.1.0', 'octo/build@v4'));
  assert.equal(shared.api.requests.length, 1, 'the tags of v4 hold v4.1.0 too');
});

test('a branch is named and only pinned with --branches', async (t) => {
  const text = steps('octo/both@main', 'octo/both/x@feature/x');
  const named = await pinText(t, text);
  assert.deepEqual([named.code, named.after], [EXIT_CODES.findings, text]);
  assert.match(named.stderr, /left .*:7:15 octo\/both@main: this is a branch/);
  const pinned = await pinText(t, text, ['--branches']);
  assert.deepEqual([pinned.code, pinned.after], [EXIT_CODES.ok, steps(`octo/both@${sha(6)} # main`, `octo/both/x@${sha(6)} # feature/x`)]);
});

test('what the rule accepts stays, and is not looked up', async (t) => {
  const text = `${steps('./local', 'docker://alpine:3', 'actions/checkout@v4', `octo/build@${sha(1)}`, 'trusted-org/x@v1', 'octo/build@v4 # sentinel-ignore-line actions/unpinned-action')}      - run: |\n          uses: octo/build@v4\n`;
  const root = await makeTree(t, {
    [FILE]: text,
    '.github/workflows/old.yml': steps('octo/build@v4'),
    '.sentinelrc.json': JSON.stringify({ trustedActions: ['trusted-org'], exclude: ['**/old.yml'], plugins: ['./never-loaded.mjs'] }),
  });
  const api = await fakeApi(t);
  const result = await runPin(['--write'], root, api);
  assert.deepEqual([result.code, api.requests.length], [EXIT_CODES.ok, 0]);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);

  const off = await makeTree(t, { [FILE]: steps('octo/build@v4'), '.sentinelrc.json': '{"rules":{"actions/unpinned-action":"off"}}' });
  const none = await runPin([], off, api);
  assert.deepEqual([none.code, api.requests.length], [EXIT_CODES.ok, 0]);
  assert.match(none.stderr, /is off in the configuration/);
});

test('only the ref and the version comment change', async (t) => {
  const pin = `octo/build@${sha(1)}`;
  const cases = [
    ['octo/build@v4', `${pin} # v4.2.2`],
    ["'octo/build@v4'", `'${pin}' # v4.2.2`],
    ['"octo/build@v4"   ', `"${pin}" # v4.2.2   `],
    ['octo/build@v4 # v4', `${pin} # v4.2.2`],
    ['octo/build@v4   #v4.0', `${pin}   #v4.2.2`],
    ['octo/build@v4 # tag=v4', `${pin} # tag=v4.2.2`],
    ['octo/build@v4 # v4 is enough', `${pin} # v4.2.2 is enough`],
    ['octo/build@v4 # 2 runners', `${pin} # v4.2.2 # 2 runners`],
    ["octo/build@v4\t#  don't  touch ", `${pin}\t# v4.2.2 #  don't  touch `],
    ['octo/build@v4 #', `${pin} # v4.2.2 #`],
    ['&tool octo/build@v4\n      - uses: *tool', `&tool ${pin} # v4.2.2\n      - uses: *tool`],
    ['!!str octo/build@v4', `!!str ${pin} # v4.2.2`],
  ];
  for (const [before, expected] of cases) {
    const { after, code } = await pinText(t, steps(before));
    assert.equal(after, steps(expected));
    assert.equal(code, EXIT_CODES.ok);
  }
  const shape = `\ufeff# caf\u00e9\n${HEAD}\n      -   name:  "x"   # odd   spacing\n          uses:   octo/build@v4\n          with: {uses: octo/build@v4}\n\n  b:\n    uses: octo/build/.github/workflows/x.yml@v4`;
  for (const eol of ['\n', '\r\n']) {
    const text = shape.replaceAll('\n', eol);
    const { after } = await pinText(t, text);
    assert.equal(after, text.replace('uses:   octo/build@v4', `uses:   ${pin} # v4.2.2`).replace('x.yml@v4', `x.yml@${sha(1)} # v4.2.2`));
  }
});

test('a line that cannot be edited safely is named and left', async (t) => {
  const cases = [
    [`${HEAD}      - {uses: octo/build@v4}\n`, /no place for the version comment/],
    [`${HEAD}      - uses: >-\n          octo/build@v4\n`, /no place for the version comment/],
    [steps('"octo/bu\\x69ld@v4"'), /no place for the version comment/],
    [`env:\n  A: &x octo/build@v4\n${steps('*x')}`, /YAML anchor/],
    [`${steps('&x octo/build@v4')}        env: {A: *x}\n`, /YAML anchor/],
    [`${steps('octo/build@v4')}bad: "open\n`, /YAML of the file could not be read/],
    [steps('octo/build@v4').replace('push\n', 'push\r'), /unusual line breaks/],
    [steps('octo/build'), /names no tag/],
    [steps('octo/${{ matrix.x }}@v4'), /not written as owner\/repo@ref/],
    [steps('slsa-framework/slsa-github-generator/.github/workflows/x.yml@v2.0.0'), /called by its version tag/],
  ];
  for (const [text, reason] of cases) {
    const { after, code, stderr, api } = await pinText(t, text);
    assert.equal(after, text);
    assert.equal(code, EXIT_CODES.findings);
    assert.match(stderr, reason);
    assert.equal(api.requests.length, 0);
  }
});

test('a ref or a name cannot change the address of a request', async (t) => {
  const text = steps('octo/build@../../../user', 'octo/..@v1', 'octo/build@a//b', 'octo/build@.x', 'octo/build@v4?x=1', 'octo/build@v4%2f..');
  const { after, api, code } = await pinText(t, text);
  assert.deepEqual([after, api.requests.length, code], [text, 0, EXIT_CODES.findings]);
});

test('a name that is not there is a finding, and its other refs are not asked for', async (t) => {
  const { stderr, api, code } = await pinText(t, steps('octo/gone@v1', 'octo/gone@v2', 'octo/both@v9'));
  assert.equal(code, EXIT_CODES.findings);
  assert.match(stderr, /octo\/gone@v2: octo\/gone was not found on api\.github\.com, or only a token can read it/);
  assert.match(stderr, /octo\/both@v9: octo\/both has no tag or branch with this name/);
  assert.equal(api.requests.length, 3);
});

test('at the rate limit pin stops, keeps what it found and exits with 4', async (t) => {
  const text = steps('octo/annotated@v3', 'octo/build@v4', 'octo/zzz@v1', 'octo/zzz@v2');
  const limit = [403, { message: 'limit' }, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1798376700' }];
  const root = await makeTree(t, { [FILE]: text });
  const api = await fakeApi(t, (url) => (url.includes('zzz') ? limit : null));
  const result = await runPin(['--write'], root, api);
  assert.equal(result.code, EXIT_CODES.incomplete);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), steps(`octo/annotated@${sha(3)} # v3.0.0`, `octo/build@${sha(1)} # v4.2.2`, 'octo/zzz@v1', 'octo/zzz@v2'));
  assert.equal(api.requests.length, 4, 'nothing is asked after the limit');
  assert.match(result.stderr, /stopped, 2 places not looked up: the request limit of api\.github\.com without a token is used up\. Set GITHUB_TOKEN or GH_TOKEN, or run it again after 13:05 UTC/);

  const half = await fakeApi(t, (url) => (url.includes('/git/tags/') ? [429, '', { 'retry-after': '60' }] : null));
  const fresh = await makeTree(t, { [FILE]: text });
  const token = await runPin([], fresh, half, { GH_TOKEN: 'secret-value' });
  assert.equal(token.code, EXIT_CODES.incomplete);
  assert.match(token.stderr, /the request limit of the token is used up, so run it again later/);
});

test('a failed lookup changes nothing and is not a pass', async (t) => {
  const cases = [
    [[500, 'x'], /status 500/],
    [[403, {}], /status 403/],
    [[200, 'no json'], /not JSON/],
    [[200, { a: 1 }], /not a list of tags/],
    [[200, [{ ref: 'refs/tags/v4', object: { type: 'commit', sha: 'v4 # x' } }]], /without a commit id/],
    [[200, [{ ref: 'refs/tags/v4' }, null, 7]], /without a commit id/],
    [[401, {}], /api\.github\.com asks for a token\. Set GITHUB_TOKEN or GH_TOKEN$/m],
    [[200, ' '.repeat(20 * 1024 * 1024 + 1)], /an answer that is too large/],
  ];
  const text = steps('octo/build@v4');
  const root = await makeTree(t, { [FILE]: text });
  for (const [answer, reason] of cases) {
    const result = await runPin(['--write'], root, await fakeApi(t, () => answer));
    assert.equal(result.code, EXIT_CODES.incomplete);
    assert.match(result.stderr, reason);
  }
  const refused = await runPin([], root, await fakeApi(t, () => [401, {}]), { GH_TOKEN: 'secret-value' });
  assert.match(refused.stderr, /refused the token in GH_TOKEN\. Replace it or unset it/);
  const down = await runPin(['--write'], root, { fetch: () => Promise.reject(new TypeError('fetch failed', { cause: { code: 'ENOTFOUND' } })) });
  assert.equal(down.code, EXIT_CODES.incomplete);
  assert.match(down.stderr, /api\.github\.com could not be reached \(ENOTFOUND\)/);
  const tree = await pinText(t, steps('octo/annotated@tree'));
  assert.equal(tree.code, EXIT_CODES.incomplete);
  assert.match(tree.stderr, /does not lead to a commit/);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), text);
});

test('one network failure only ends its own lookup, two in a row end the run', async (t) => {
  const text = steps('octo/a@v1', 'octo/build@v4', 'octo/c@v1', 'octo/d@v1', 'octo/e@v1');
  const root = await makeTree(t, { [FILE]: text });
  const api = await fakeApi(t);
  const flaky = { fetch: async (url, init) => {
    const { requests } = api;
    if (url.pathname.includes('/build/')) return api.fetch(url, init);
    requests.push({ url: String(url) });
    throw new DOMException('timeout', 'TimeoutError');
  } };
  const result = await runPin(['--write', '--json'], root, flaky);
  assert.equal(result.code, EXIT_CODES.incomplete);
  const report = JSON.parse(result.stdout);
  assert.deepEqual(report.pinned.map(({ uses }) => uses), ['octo/build@v4']);
  assert.deepEqual(report.left.map(({ code }) => code), ['lookup-failed', 'lookup-failed', 'not-looked-up', 'not-looked-up']);
  assert.deepEqual([report.summary.requests, report.left[0].reason], [4, 'api.github.com could not be reached (TimeoutError)']);

  // An answer that is refused is an answer, so the failures around it are not in a row.
  const large = await fakeApi(t, () => [200, ' '.repeat(20 * 1024 * 1024 + 1)]);
  const mixed = { fetch: (url, init) => (url.pathname.includes('/c/') ? large.fetch(url, init) : Promise.reject(new TypeError('fetch failed'))) };
  const apart = await makeTree(t, { [FILE]: steps('octo/a@v1', 'octo/c@v1', 'octo/d@v1') });
  assert.doesNotMatch((await runPin([], apart, mixed)).stderr, /stopped/);
});

test('the token goes to the API host only and is never printed', async (t) => {
  const root = await makeTree(t, { [FILE]: steps('octo/old@v4') });
  const env = { GITHUB_TOKEN: ' secret-value\n', GH_TOKEN: 'other' };
  const renamed = await fakeApi(t, (url) => (url.includes('/old/') ? [301, {}, { location: `${API}/repos/octo/build/git/matching-refs/tags/v4` }] : null));
  const followed = await runPin([], root, renamed, env);
  assert.match(followed.stdout, new RegExp(`octo/old@${sha(1)} # v4\\.2\\.2`));
  assert.deepEqual(renamed.requests.map(({ headers }) => headers.authorization), ['Bearer secret-value', 'Bearer secret-value']);

  for (const location of ['https://evil.example/x', 'http://api.github.com/x', '//evil.example/x', 'https://api.github.com:444/x', 'http://[', undefined]) {
    const api = await fakeApi(t, () => [302, {}, location === undefined ? {} : { location }]);
    const result = await runPin([], root, api, env);
    assert.deepEqual([result.code, api.requests.length], [EXIT_CODES.incomplete, 1]);
    assert.match(result.stderr, /redirect that is not followed/);
    assert.ok(!`${result.stdout}${result.stderr}`.includes('secret-value'));
  }
  const loop = await fakeApi(t, (url) => [302, {}, { location: `${API}${url}` }]);
  assert.equal((await runPin([], root, loop, env)).code, EXIT_CODES.incomplete);
  assert.equal(loop.requests.length, 4);

  const broken = await runPin([], root, loop, { GITHUB_TOKEN: 'secret\nvalue' });
  assert.equal(broken.code, EXIT_CODES.usage);
  assert.ok(!broken.stderr.includes('value'));
  const plain = await fakeApi(t);
  await runPin([], root, plain);
  assert.equal(plain.requests[0].headers.authorization, undefined);
});

test('GITHUB_API_URL names another server, only with https', async (t) => {
  const root = await makeTree(t, { [FILE]: steps('octo/build@v4') });
  const api = await fakeApi(t, () => [200, [{ ref: 'refs/tags/v4', object: commit(1) }]]);
  const result = await runPin([], root, api, { GITHUB_API_URL: 'https://github.example/api/v3/' });
  assert.equal(api.requests[0].url, 'https://github.example/api/v3/repos/octo/build/git/matching-refs/tags/v4');
  assert.match(result.stderr, /1 request to github\.example/);
  for (const address of ['http://api.github.com', 'https://user:pass@x.example', 'file:///etc', 'nonsense', 'https://x.example/?a=pass']) {
    const refused = await runPin([], root, api, { GITHUB_API_URL: address });
    assert.equal(refused.code, EXIT_CODES.usage, address);
    assert.ok(!refused.stderr.includes('pass'));
  }
  assert.equal(api.requests.length, 1);
});

test('--format json lists what was pinned and what was left', async (t) => {
  const root = await makeTree(t, { [FILE]: steps('octo/build@v4', 'octo/both@main') });
  const result = await runPin(['--json'], root, await fakeApi(t));
  assert.equal(result.code, EXIT_CODES.findings);
  const report = JSON.parse(result.stdout);
  assert.deepEqual(report.summary, { written: false, complete: true, pinned: 1, left: 1, files: 1, host: 'api.github.com', requests: 3 });
  assert.deepEqual(report.pinned, [{ file: FILE, line: 7, column: 15, uses: 'octo/build@v4', kind: 'tag', commit: sha(1), version: 'v4.2.2' }]);
  assert.deepEqual([report.reportVersion, report.left[0].code, report.left[0].uses, report.incomplete], [1, 'branch', 'octo/both@main', []]);
});

test('files are written like --fix writes them', async (t) => {
  const text = steps('octo/build@v4');
  if (process.platform !== 'win32') {
    const root = await makeTree(t, { [FILE]: text, 'real.yml': text });
    await symlink(path.join(root, 'real.yml'), path.join(root, 'action.yml'));
    const linked = await runPin(['--write'], root, await fakeApi(t));
    assert.match(linked.stderr, /left action\.yml:7:15 octo\/build@v4: the file is a symbolic link/);
    assert.equal(await readFile(path.join(root, 'real.yml'), 'utf8'), text);
    const named = await runPin(['action.yml', '--write'], root, await fakeApi(t));
    assert.equal(named.code, EXIT_CODES.usage);
    if (process.getuid() !== 0) {
      const locked = await makeTree(t, { [FILE]: text });
      await chmod(path.join(locked, FILE), 0o444);
      const result = await runPin(['--write', '--json'], locked, await fakeApi(t));
      assert.deepEqual([result.code, JSON.parse(result.stdout).left[0].code], [EXIT_CODES.findings, 'not-written']);
    }
  }
  // Somebody saves the file while the lookup runs.
  const root = await makeTree(t, { [FILE]: text });
  const api = await fakeApi(t);
  const slow = { fetch: async (...call) => {
    await writeFile(path.join(root, FILE), `${text}# new\n`);
    return api.fetch(...call);
  } };
  const result = await runPin([FILE, '--write'], root, slow);
  assert.match(result.stderr, /the file was not written: it changed after the scan/);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), `${text}# new\n`);
});

test('the commands in the agent report repair what they promise, also with --changed', async (t) => {
  const inject = '      - run: echo "${{ github.event.issue.title }}"\n';
  const old = '.github/workflows/old.yml';
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', [old]: steps('octo/build@v4'), [FILE]: steps() });
  const git = (...args) => assert.equal(spawnSync('git', ['-c', 'core.autocrlf=false', '-c', 'user.name=a', '-c', 'user.email=a@example.invalid', ...args], { cwd: root }).status, 0);
  git('init', '-q');
  git('add', '-A');
  git('commit', '-qm', 'start');
  await writeFile(path.join(root, FILE), steps('octo/build@v4', 'octo/both@main') + inject);

  const api = await fakeApi(t);
  const call = async (argv) => {
    const stdout = captureStream();
    const code = await run(argv, { stdout, stderr: captureStream(), cwd: root, env: {}, fetch: api.fetch });
    return { code, text: stdout.text() };
  };
  const first = await call(['scan', '.', '--format', 'agent', '--changed']);
  assert.match(first.text, /pins actions to commits \(2 findings\)[^]*repairs script injection \(1 finding\)/);
  const commands = [...first.text.split('## findings')[0].matchAll(/^sentinel-lint (.+)$/gm)].filter(([, line]) => /^(?:pin|scan) /.test(line)).map(([, line]) => line.split(' '));
  assert.deepEqual(commands.map(([name]) => name), ['pin', 'scan']);
  await call(commands[0]);
  const last = await call(commands[1]);
  assert.match(last.text, /^# sentinel-lint FAIL: 1 finding /);
  assert.match(last.text, /octo\/both@main/);
  assert.doesNotMatch(last.text, /--fix /);
  assert.ok((await readFile(path.join(root, FILE), 'utf8')).includes(`octo/build@${sha(1)} # v4.2.2`));
  assert.equal(await readFile(path.join(root, old), 'utf8'), steps('octo/build@v4'), 'a file that did not change stays');

  const rest = await runPin(['--changed', '--json'], root, api);
  assert.deepEqual([JSON.parse(rest.stdout).summary.omittedUnchanged, rest.code], [1, EXIT_CODES.findings]);
  assert.match(rest.stderr, /would pin 0 places in 0 files, left 1, 1 in unchanged files, /);

  const skipped = await runPin(['--exclude', '**/old.yml', '--include', '**/old.yml'], root, api);
  assert.match(skipped.stderr, /would pin 0 places/);
});

test('what a baseline knows is not pinned, fixed or looked up', async (t) => {
  const inject = '      - run: echo "${{ github.event.issue.title }}"\n';
  const old = Object.fromEntries(Array.from({ length: 6 }, (_, index) => [`.github/workflows/old${index}.yml`, steps('octo/both@v1', 'octo/build@v4') + inject]));
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', ...old });
  const api = await fakeApi(t);
  const call = async (line) => {
    const stdout = captureStream();
    const stderr = captureStream();
    const code = await run(line.split(' '), { stdout, stderr, cwd: root, env: {}, fetch: api.fetch });
    return { code, stdout: stdout.text(), stderr: stderr.text() };
  };
  await call('scan . --write-baseline known.json');
  await writeFile(path.join(root, FILE), steps('octo/build@v4') + inject);
  // One more of the same in a file with a known one. Nobody can tell which is new, so both are pinned.
  await writeFile(path.join(root, '.github/workflows/old0.yml'), old['.github/workflows/old0.yml'] + steps('octo/build@v4').slice(HEAD.length));

  const report = (await call('scan . --baseline known.json --format agent')).stdout;
  assert.match(report, /pins actions to commits \(3 findings\)[^]*repairs script injection \(1 finding\)/);
  const [pin, fix] = [...report.split('## findings')[0].matchAll(/^sentinel-lint ((?:pin|scan) .+)$/gm)].map(([, line]) => line);
  const json = JSON.parse((await call(pin.replace('--write', '--json'))).stdout);
  assert.deepEqual([json.summary.pinned, json.summary.known, json.summary.files], [3, 11, 2]);
  assert.deepEqual(api.paths(), ['octo/build/git/matching-refs/tags/v4']);
  const pinned = await call(pin);
  assert.equal(pinned.code, EXIT_CODES.ok);
  assert.match(pinned.stderr, /pinned 3 places in 2 files, left 0, 1 request to api\.github\.com\nsentinel-lint: left 11 known findings of actions\/unpinned-action, run without --baseline to pin them\n/);
  const fixed = await call(fix);
  assert.equal(fixed.code, EXIT_CODES.ok);
  assert.match(fixed.stdout, /^# sentinel-lint PASS/);
  assert.match(fixed.stderr, /fixed 1 finding in 1 file/);
  for (const [name, text] of Object.entries(old)) {
    if (!name.endsWith('old0.yml')) assert.equal(await readFile(path.join(root, name), 'utf8'), text);
  }
  assert.equal((await call('pin . --baseline missing.json')).code, EXIT_CODES.usage);
  assert.equal((await call('pin .')).code, EXIT_CODES.findings);
});

test('equal copies are pinned together, or none when one cannot be, so a new one is never hidden', async (t) => {
  const root = await makeTree(t, { 'SECURITY.md': '# Security\n', [FILE]: steps('octo/build@v4') });
  const api = await fakeApi(t);
  const call = (...argv) => run(argv, { stdout: captureStream(), stderr: captureStream(), cwd: root, env: {}, fetch: api.fetch });
  await call('scan', '.', '--write-baseline', 'known.json');
  const flow = `${steps('octo/build@v4')}      - {uses: octo/build@v4}\n`;
  await writeFile(path.join(root, FILE), flow);
  const held = await runPin(['--write', '--baseline', 'known.json'], root, api);
  assert.equal(held.code, EXIT_CODES.findings);
  assert.match(held.stderr, /:7:15 octo\/build@v4: an equal finding in this file was left[^]*:8:\d+ octo\/build@v4: the line is written in a YAML form/);
  assert.equal(await readFile(path.join(root, FILE), 'utf8'), flow);
  assert.equal(await call('scan', '.', '--baseline', 'known.json'), EXIT_CODES.findings);

  await writeFile(path.join(root, FILE), steps('octo/build@v4', './own', 'octo/build@v4'));
  assert.equal((await runPin(['--write', '--baseline', 'known.json'], root, api)).code, EXIT_CODES.ok);
  assert.ok(!(await readFile(path.join(root, FILE), 'utf8')).includes('@v4'));
});

test('pin refuses options that it does not have', () => {
  assert.deepEqual([parseArgv(['pin', 'x', '--write', '--branches']).write, parseArgv(['pin']).write], [true, false]);
  for (const argv of [['scan', '--write'], ['--branches'], ['pin', '--fix'], ['pin', '--output', 'x'], ['pin', '--sarif'], ['pin', '--format', 'agent'], ['pin', '--fail-on', 'off'], ['rules', '--changed'], ['pin', '--write-baseline', 'x'], ['rules', '--include', 'x']]) {
    assert.throws(() => parseArgv(argv), UsageError, argv.join(' '));
  }
});

test('only the lookup module names a way to the network, and only the CLI loads it', async () => {
  const folder = fileURLToPath(new URL('../src/', import.meta.url));
  const names = (await readdir(folder, { recursive: true })).filter((name) => name.endsWith('.mjs'));
  assert.ok(names.length > 40);
  const matching = async (pattern) => {
    const found = [];
    for (const name of names) if (pattern.test(await readFile(path.join(folder, name), 'utf8'))) found.push(name);
    return found.sort();
  };
  assert.deepEqual(await matching(/from '\.\.?\/github-refs\.mjs'/), ['cli.mjs']);
  assert.deepEqual(await matching(/globalThis\.fetch|fetchFn/), ['cli.mjs', 'github-refs.mjs']);
  assert.deepEqual(await matching(/(?:from|import\() ?'(?:node:)?(?:http|https|http2|net|tls|dgram|dns)(?:\/promises)?'/), []);
});
