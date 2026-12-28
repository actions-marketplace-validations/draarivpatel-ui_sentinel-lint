/**
 * Time of a scan on invented files:
 *
 *   node scripts/benchmark.mjs [files] [folder of another version ...]
 *
 * It writes the files (default 10,000, about 60 MB) into a temporary folder, scans them
 * five times with every version in turn and removes them. Each scan is a new process.
 */

import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROUNDS = 5;
const count = Number(process.argv[2] ?? 10_000);
if (!Number.isInteger(count) || count < 1) throw new Error('the first argument is the number of files');
const here = fileURLToPath(new URL('..', import.meta.url));
const versions = [here, ...process.argv.slice(3)].map((folder) => path.resolve(folder));

const block = (line) => Array.from({ length: 80 }, (_, index) => line(index)).join('\n');
// One kind of file for each group of rules, and more of what repositories have most of.
const KINDS = [
  ['src', 'js', block((i) => `// Part ${i}\nexport const total${i} = (items) => items.map((item) => item.price * ${i}).join(", ");`)],
  ['src', 'ts', block((i) => `/** Part ${i} */\nexport function part${i}(value: string): string { return \`\${value}-${i}\`; }`)],
  ['app', 'py', block((i) => `def part_${i}(value):\n    """Part ${i} of the sum."""\n    return value * ${i}  # one step`)],
  ['app', 'py', block((i) => `class Part${i}:\n    name = 'part ${i}'\n    def size(self):\n        return len(self.name)`)],
  ['lib', 'go', block((i) => `// Part${i} adds one number.\nfunc Part${i}(value int) int {\n\treturn value + ${i}\n}`)],
  ['lib', 'java', block((i) => `  /* Part ${i} */\n  static int part${i}(int value) { return value + ${i}; }`)],
  ['docs', 'md', block((i) => `## Part ${i}\n\nRun \`npm test\` and read the guide for part ${i} first.\n`)],
  ['data', 'json', `[${block((i) => `  { "id": ${i}, "name": "part ${i}", "tags": ["a", "b"] },`)} {}]`],
];
const MANIFEST = 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: web\n      image: example/web:1.2.3\n';

const root = await mkdtemp(path.join(tmpdir(), 'sentinel-benchmark-'));
try {
  for (let index = 0; index < count; index += 1) {
    const [folder, extension, body] = index % 100 === 99 ? ['k8s', 'yaml', MANIFEST] : KINDS[index % KINDS.length];
    const directory = path.join(root, folder, `part${Math.floor(index / 200)}`);
    await mkdir(directory, { recursive: true });
    await writeFile(path.join(directory, `file${index}.${extension}`), body);
  }
  // The first scan also fills the cache of the disk, so it does not count.
  const times = new Map(versions.map((folder) => [folder, []]));
  for (let round = 0; round <= ROUNDS; round += 1) {
    for (const [folder, seconds] of times) {
      const start = performance.now();
      const done = spawnSync(process.execPath, [path.join(folder, 'bin', 'sentinel-lint.mjs'), 'scan', root, '--fail-on', 'off', '--quiet'], { encoding: 'utf8' });
      if (done.status !== 0) throw new Error(done.stderr || `the scan ended with ${done.status}`);
      if (round > 0) seconds.push((performance.now() - start) / 1000);
    }
  }
  for (const [folder, seconds] of times) {
    seconds.sort((left, right) => left - right);
    console.log(`${folder}: ${count} files, median ${seconds[Math.floor(ROUNDS / 2)].toFixed(2)} s, ${seconds[0].toFixed(2)} to ${seconds.at(-1).toFixed(2)} s`);
  }
} finally {
  await rm(root, { recursive: true, force: true });
}
