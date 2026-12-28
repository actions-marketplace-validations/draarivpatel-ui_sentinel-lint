import test from 'node:test';
import assert from 'node:assert/strict';
import fs, { symlink } from 'node:fs/promises';
import path from 'node:path';
import timers from 'node:timers/promises';
import { findUnscannedStarts } from '../src/unscanned-starts.mjs';
import { walkRepository } from '../src/walk.mjs';
import { makeTree } from './helpers.mjs';

test('files are returned in sorted order with relative paths', async (t) => {
  const root = await makeTree(t, {
    'b.txt': 'b\n',
    'a.txt': 'a\n',
    'src/z.txt': 'z\n',
    'src/a.txt': 'a\n',
  });
  const walked = await walkRepository(root);
  assert.deepEqual(
    walked.files.map((file) => file.path),
    ['a.txt', 'b.txt', 'src/a.txt', 'src/z.txt'],
  );
  assert.equal(walked.stats.filesScanned, 4);
});

test('file records carry name, extension, size and text', async (t) => {
  const root = await makeTree(t, { 'src/app.mjs': 'export const a = 1;\n' });
  const walked = await walkRepository(root);
  const file = walked.files[0];
  assert.equal(file.name, 'app.mjs');
  assert.equal(file.ext, '.mjs');
  assert.equal(file.text, 'export const a = 1;\n');
  assert.equal(file.absolutePath, path.join(walked.root, 'src', 'app.mjs'));
});

test('node_modules and other build directories are skipped', async (t) => {
  const root = await makeTree(t, {
    'keep.txt': 'keep\n',
    'node_modules/pkg/index.js': 'module.exports = 1;\n',
    '.git/config': '[core]\n',
    'dist/bundle.js': 'var a = 1;\n',
  });
  const walked = await walkRepository(root);
  assert.deepEqual(
    walked.files.map((file) => file.path),
    ['keep.txt'],
  );
});

test('only Dockerfiles are read in a build folder', async (t) => {
  const root = await makeTree(t, {
    'build/Dockerfile': 'FROM a\n',
    'build/package/api.dockerfile': 'FROM a\n',
    'build/build/Dockerfile.prod': 'FROM a\n',
    'services/api/build/Dockerfile': 'FROM a\n',
    'build/bundle.js': 'var a = 1;\n',
    'build/package.json': '{}\n',
    'build/dockerfile.py': 'a = 1\n',
    'build/node_modules/pkg/Dockerfile': 'FROM a\n',
    'build/dist/Dockerfile': 'FROM a\n',
    'dist/Dockerfile': 'FROM a\n',
    'builder/app.js': 'var a = 1;\n',
  });
  const read = async (options) => (await walkRepository(root, options)).files.map((file) => file.path);
  assert.deepEqual(await read(), [
    'build/Dockerfile',
    'build/build/Dockerfile.prod',
    'build/package/api.dockerfile',
    'builder/app.js',
    'services/api/build/Dockerfile',
  ]);
  assert.deepEqual(await read({ exclude: ['build/**'] }), ['builder/app.js', 'services/api/build/Dockerfile']);
  assert.deepEqual(await read({ skipDirs: ['build'] }), ['builder/app.js']);
});

test('a scan that starts in a build folder reads all of it', async (t) => {
  const root = await makeTree(t, { 'build/Dockerfile': 'FROM a\n', 'build/app.js': 'var a = 1;\n' });
  const walked = await walkRepository(path.join(root, 'build'));
  assert.deepEqual(walked.files.map((file) => file.path), ['Dockerfile', 'app.js']);
});

test('symbolic links are never followed', async (t) => {
  const root = await makeTree(t, { 'real.txt': 'real\n' });
  try {
    await symlink(path.join(root, 'real.txt'), path.join(root, 'link.txt'));
    await symlink(root, path.join(root, 'loop'));
  } catch (error) {
    if (process.platform === 'win32' && (error.code === 'EPERM' || error.code === 'EACCES')) {
      t.diagnostic('Windows symlink creation is not permitted in this test environment');
      return;
    }
    throw error;
  }
  const walked = await walkRepository(root);
  assert.deepEqual(
    walked.files.map((file) => file.path),
    ['real.txt'],
  );
  assert.equal(walked.stats.symlinkSkipped, 2);
});

test('binary files are skipped', async (t) => {
  const root = await makeTree(t, { 'image.bin': Buffer.from([0x89, 0x00, 0x4e, 0x47]) });
  const walked = await walkRepository(root);
  assert.equal(walked.files.length, 0);
  assert.equal(walked.stats.binarySkipped, 1);
});

test('oversized files are skipped', async (t) => {
  const root = await makeTree(t, { 'big.txt': 'x'.repeat(200) });
  const walked = await walkRepository(root, { maxFileSize: 50 });
  assert.equal(walked.files.length, 0);
  assert.equal(walked.stats.tooLargeSkipped, 1);
});

test('a byte order mark is stripped from the text', async (t) => {
  const root = await makeTree(t, { 'bom.txt': '\uFEFFhello\n' });
  const walked = await walkRepository(root);
  assert.equal(walked.files[0].text, 'hello\n');
});

test('include globs restrict the file set', async (t) => {
  const root = await makeTree(t, { 'a.md': '# a\n', 'b.js': 'const b = 1;\n' });
  const walked = await walkRepository(root, { include: ['**/*.md'] });
  assert.deepEqual(
    walked.files.map((file) => file.path),
    ['a.md'],
  );
});

test('exclude globs remove files and directories', async (t) => {
  const root = await makeTree(t, {
    'keep.txt': 'keep\n',
    'skip.txt': 'skip\n',
    'vendor/lib.js': 'const v = 1;\n',
  });
  const walked = await walkRepository(root, { exclude: ['skip.txt', 'vendor/**'] });
  assert.deepEqual(
    walked.files.map((file) => file.path),
    ['keep.txt'],
  );
});

test('an exclude glob leaves out a folder only when it covers all of it', async (t) => {
  const root = await makeTree(t, { 'src/a.js': 'a\n', 'src/__b__/c.js': 'c\n', 'src/d/__e.js': 'e\n', 'gen/x/y.js': 'y\n' });
  const left = async (exclude) => (await walkRepository(root, { exclude })).files.map((file) => file.path).sort();
  assert.deepEqual(await left(['__*__']), ['gen/x/y.js', 'src/a.js', 'src/d/__e.js']);
  assert.deepEqual(await left(['**/__*', 'gen/**']), ['src/a.js']);
  assert.deepEqual(await left(['src/*', 'gen/**/*']), []);
  assert.deepEqual(await left(['**']), []);
});

test('the file limit stops the walk and reports it', async (t) => {
  const root = await makeTree(t, { 'a.txt': 'a\n', 'b.txt': 'b\n', 'c.txt': 'c\n' });
  const walked = await walkRepository(root, { maxFiles: 1 });
  assert.equal(walked.files.length, 1);
  assert.equal(walked.stats.limitReached, true);
  assert.ok(walked.diagnostics.some((entry) => entry.code === 'file-limit'));
});

test('the limit for the text of all files stops the walk, reports it and reads security files first', async (t) => {
  const root = await makeTree(t, { 'a.txt': 'a'.repeat(60), 'b.txt': 'b'.repeat(60), 'c.txt': `${'c'.repeat(59)}\u2192`, 'z/Dockerfile': 'FROM a\n' });
  const read = async (options) => {
    const walked = await walkRepository(root, options);
    return [walked.files.map((file) => file.path).join(' '), walked.stats.limitReached, walked.workflowsRead, walked.diagnostics];
  };
  const stopped = (files, missing) => [{
    code: 'text-limit',
    message: `stopped after 0 MB of text in ${files} files; ${missing} files were not read. Exclude folders that need no check, or give Node.js more memory, as in NODE_OPTIONS=--max-old-space-size=3072`,
    incomplete: true,
  }];
  // The arrow makes each of the 60 signs in c.txt take two bytes.
  assert.deepEqual(await read({ maxText: 247 }), ['a.txt b.txt c.txt z/Dockerfile', false, true, []]);
  assert.deepEqual(await read({ maxText: 246 }), ['a.txt b.txt z/Dockerfile', true, false, stopped(3, 1)]);
  assert.deepEqual(await read({ maxText: 66 }), ['z/Dockerfile', true, false, stopped(1, 3)]);
});

test('a byte order mark does not make a text take two bytes for each sign', async (t) => {
  const root = await makeTree(t, { 'a.txt': '\ufeffplain\n', 'b.txt': Buffer.from('\ufeffplain\n', 'utf16le') });
  const walked = await walkRepository(root, { maxText: 12 });
  assert.deepEqual(walked.files.map((file) => file.text), ['plain\n', 'plain\n']);
});

test('a missing root throws a clear error', async () => {
  await assert.rejects(() => walkRepository('/definitely/not/a/real/path'), /not a directory|ENOENT/);
});

test('stats count directories and visited files', async (t) => {
  const root = await makeTree(t, { 'a.txt': 'a\n', 'src/b.txt': 'b\n' });
  const walked = await walkRepository(root);
  assert.ok(walked.stats.directoriesVisited >= 2);
  assert.equal(walked.stats.filesVisited, 2);
  assert.equal(walked.stats.filesScanned, 2);
});

/** Calls of a file system function that run at the same time, each answered later than the one after it. More than `most` fail. */
function slowDown(t, name, most = Infinity) {
  const original = fs[name];
  const seen = { now: 0, most: 0, calls: 0 };
  t.mock.method(fs, name, async (...args) => {
    seen.calls += 1;
    if (seen.now >= most) throw Object.assign(new Error('too many open files'), { code: 'EMFILE' });
    seen.now += 1;
    seen.most = Math.max(seen.most, seen.now);
    await new Promise((resolve) => { setTimeout(resolve, 40 - (seen.calls % 32)); });
    try {
      return await original(...args);
    } finally {
      seen.now -= 1;
    }
  });
  return seen;
}

test('files and folders are read at the same time and used in order', async (t) => {
  const names = Array.from({ length: 100 }, (_, index) => `d${index % 20}/f${String(index).padStart(3, '0')}.txt`);
  const root = await makeTree(t, { ...Object.fromEntries(names.map((name) => [name, `${name}\n`])), 'd3/large.txt': 'x'.repeat(1_100_000), 'd4/image.bin': Buffer.from([1, 0, 0, 0, 2, 0, 0, 0]) });
  const plain = await walkRepository(root, { maxFileSize: 2_000_000 });
  const reads = slowDown(t, 'readFile');
  const lists = slowDown(t, 'readdir');
  const walked = await walkRepository(root, { maxFileSize: 2_000_000 });
  assert.deepEqual(walked, plain);
  assert.deepEqual(walked.files.map((file) => file.path), [...names, 'd3/large.txt'].sort());
  assert.ok(walked.files.every((file) => file.name === 'large.txt' || file.text === `${file.path}\n`));
  assert.ok(reads.most > 8 && reads.most <= 33, `${reads.most} files at the same time`);
  assert.ok(lists.most > 8 && lists.most <= 32, `${lists.most} folders at the same time`);
  assert.equal(reads.now + lists.now, 0);
});

test('a file limit starts no read that it does not need, and none is left behind', async (t) => {
  const root = await makeTree(t, Object.fromEntries(Array.from({ length: 50 }, (_, index) => [`f${index}.txt`, 'text\n'])));
  const reads = slowDown(t, 'readFile');
  assert.equal((await walkRepository(root, { maxFiles: 3 })).files.length, 3);
  assert.equal(reads.calls, 3);
  const walked = await walkRepository(root, { maxText: 12 });
  assert.equal(walked.files.length, 2);
  assert.equal(walked.diagnostics[0].code, 'text-limit');
  assert.equal(reads.now, 0);
});

for (const name of ['readFile', 'readdir']) {
  const tree = Object.fromEntries(Array.from({ length: 100 }, (_, index) => [`d${index % 40}/f${index}.txt`, index % 20 === 0 ? 'x'.repeat(300_000) : `${index}\n`]));

  test(`a low limit for open files leaves nothing out: ${name}`, async (t) => {
    const root = await makeTree(t, tree);
    const plain = await walkRepository(root);
    const seen = slowDown(t, name, 3);
    assert.deepEqual(await walkRepository(root), plain);
    assert.equal(plain.files.length, 100);
    assert.ok(seen.calls > (name === 'readFile' ? 100 : 41), 'some calls have failed and were made again');
  });

  test(`two walks at the same time under one low limit leave nothing out: ${name}`, async (t) => {
    const root = await makeTree(t, tree);
    const plain = await walkRepository(root);
    const seen = slowDown(t, name, 3);
    const walked = await Promise.all([walkRepository(root), walkRepository(root)]);
    assert.deepEqual(walked.map(({ files, diagnostics }) => [files.length, diagnostics]), [[100, []], [100, []]]);
    assert.deepEqual(walked, [plain, plain]);
    assert.ok(seen.calls > (name === 'readFile' ? 200 : 82), 'some calls have failed and were made again');
  });
}

for (const [name, first, others] of [['readFile', `${path.sep}f00.txt`, /[\\/]f(?:3[2-9]|[45]\d)\.txt$/], ['readdir', `${path.sep}d59`, /[\\/]d(?:[0-3]\d|4[0-3])$/]]) {
  test(`after one call without a free open file, one is read after the other: ${name}`, async (t) => {
    // Files are read from the first to the last, folders from the last to the first. The calls that
    // started before the failure is known are not looked at: 32 files or 16 folders.
    const names = Array.from({ length: 60 }, (_, index) => String(index).padStart(2, '0'));
    const root = await makeTree(t, Object.fromEntries(names.map((id) => [name === 'readFile' ? `f${id}.txt` : `d${id}/a.txt`, 'text\n'])));
    const plain = await walkRepository(root);
    const original = fs[name];
    for (const failures of [0, 1]) {
      const seen = { now: 0, most: 0, late: 0, failed: 0 };
      const mock = t.mock.method(fs, name, async (file, ...args) => {
        if (String(file).endsWith(first) && seen.failed < failures) {
          seen.failed += 1;
          throw Object.assign(new Error('too many open files'), { code: 'EMFILE' });
        }
        seen.now += 1;
        if (others.test(String(file))) {
          seen.late += 1;
          seen.most = Math.max(seen.most, seen.now);
        }
        await timers.setTimeout(2);
        try {
          return await original(file, ...args);
        } finally {
          seen.now -= 1;
        }
      });
      assert.deepEqual(await walkRepository(root), plain);
      mock.mock.restore();
      assert.equal(seen.failed, failures);
      assert.equal(seen.late, name === 'readFile' ? 28 : 44);
      assert.equal(seen.most === 1, failures === 1, `${seen.most} at the same time with ${failures} failures`);
    }
  });
}

/** Every call for a path with this part fails with this code, and no time passes in a wait. */
function failAll(t, name, code, part = 'late') {
  const original = fs[name];
  const seen = { waited: 0, longest: 0 };
  t.mock.method(fs, name, (file, ...args) => (String(file).includes(part) ? Promise.reject(Object.assign(new Error(code), { code })) : original(file, ...args)));
  t.mock.method(timers, 'setTimeout', async (ms) => {
    seen.waited += ms;
    seen.longest = Math.max(seen.longest, ms);
  });
  return seen;
}

for (const code of ['EMFILE', 'ENFILE']) {
  test(`a walk that never gets an open file ends and says what is missing: ${code}`, async (t) => {
    const root = await makeTree(t, { 'a.txt': 'a\n', 'late0.txt': 'x\n', 'late1.txt': 'x\n', 'late2.txt': 'x\n', 'z.txt': 'z\n' });
    const seen = failAll(t, 'readFile', code);
    const walked = await walkRepository(root);
    assert.deepEqual(walked.files.map((file) => file.path), ['a.txt', 'z.txt']);
    assert.deepEqual(walked.diagnostics, [0, 1, 2].map((index) => ({ code: 'unreadable-file', message: `could not read late${index}.txt: ${code}`, incomplete: true })));
    assert.deepEqual(seen, { waited: 30_000, longest: 1000 });
  });
}

test('a folder that never opens is reported after the same wait, another error at once', async (t) => {
  const root = await makeTree(t, { 'a.txt': 'a\n', 'late/b.txt': 'b\n' });
  const seen = failAll(t, 'readdir', 'EMFILE');
  const missing = (code) => [{ code: 'unreadable-directory', message: `could not read directory late: ${code}`, incomplete: true }];
  assert.deepEqual((await walkRepository(root)).diagnostics, missing('EMFILE'));
  assert.equal(seen.waited, 30_000);
  t.mock.restoreAll();
  const denied = failAll(t, 'readdir', 'EACCES');
  assert.deepEqual((await walkRepository(root)).diagnostics, missing('EACCES'));
  assert.equal(denied.waited, 0);
});

test('a build folder is reported when too many files are open, and left out when it is closed', async (t) => {
  const root = await makeTree(t, { 'a.txt': 'a\n', 'build/Dockerfile': 'FROM a\n' });
  const folder = `${path.sep}build`;
  const seen = failAll(t, 'readdir', 'EMFILE', folder);
  const walked = await walkRepository(root);
  assert.deepEqual(walked.diagnostics, [{ code: 'unreadable-directory', message: 'could not read directory build: EMFILE', incomplete: true }]);
  assert.equal(walked.workflowsRead, false);
  assert.equal(seen.waited, 30_000);
  t.mock.restoreAll();
  failAll(t, 'readdir', 'EACCES', folder);
  assert.deepEqual((await walkRepository(root)).diagnostics, []);
});

test('very many folders that cannot be listed do not make a walk slow', async (t) => {
  const root = await makeTree(t, { 'a.txt': 'a\n' });
  const original = fs.readdir;
  const folder = (name) => ({ name, isSymbolicLink: () => false, isDirectory: () => true, isFile: () => false });
  t.mock.method(fs, 'readdir', async (directory, ...args) => {
    if (/late\d+$/.test(String(directory))) throw Object.assign(new Error('closed'), { code: 'EACCES' });
    return [...(await original(directory, ...args)), ...Array.from({ length: 30_000 }, (_, index) => folder(`late${index}`))];
  });
  const start = performance.now();
  const walked = await walkRepository(root);
  const time = performance.now() - start;
  assert.equal(walked.files.length, 1);
  assert.equal(walked.diagnostics.length, 30_000);
  assert.ok(walked.diagnostics.every(({ code }) => code === 'unreadable-directory'));
  // With a time that grows by the square of the number this takes more than half a minute.
  assert.ok(time < 15_000, `took ${Math.round(time)} ms`);
});

test('the search in folders that are left out waits for a free open file as well', async (t) => {
  const root = await makeTree(t, { 'dist/start.sh': 'gh workflow run a.yml -f x="$1"\n' });
  const places = [{ relative: 'dist', absolute: path.join(root, 'dist'), isDirectory: true }];
  const plain = await findUnscannedStarts(places);
  assert.deepEqual([plain.files.length, plain.complete], [1, true]);
  for (const name of ['readdir', 'open']) {
    const original = fs[name];
    let failures = 3;
    t.mock.method(fs, name, (...args) => (failures-- > 0 ? Promise.reject(Object.assign(new Error('full'), { code: 'EMFILE' })) : original(...args)));
  }
  assert.deepEqual(await findUnscannedStarts(places), plain);
});

test('the directory entry limit stops the walk and reports it without a large listing', async (t) => {
  const root = await makeTree(t, { 'a.txt': 'a\n' });
  let calls = 0;
  t.mock.method(fs, 'readdir', async () => {
    calls += 1;
    return { length: 1_000_001, sort() {} };
  });
  const walked = await walkRepository(root);
  assert.equal(calls, 1);
  assert.equal(walked.stats.limitReached, true);
  assert.equal(walked.workflowsRead, false);
  assert.deepEqual(walked.files, []);
  assert.deepEqual(walked.diagnostics, [
    { code: 'entry-limit', message: 'stopped listing after 1000000 directory entries', incomplete: true },
  ]);
});
