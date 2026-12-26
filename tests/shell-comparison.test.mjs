/**
 * Every generated script in which a real shell uses the title as more than data
 * has to be reported, at the place where that happens. COMPARISON_SCRIPTS and
 * COMPARISON_SEED run other scripts.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import process from 'node:process';
import { analyzeShellTaint } from '../src/rules/expression-taint.mjs';
import { safeArrays, splitArrays } from './array-scripts.mjs';
import { generate, judge, judges, OLD_BASH } from './shell-scripts.mjs';

const SCRIPTS = Number(process.env.COMPARISON_SCRIPTS ?? 160);
const SEED = Number(process.env.COMPARISON_SEED ?? 1);
const skip = judges[0]?.name === 'bash' ? false : 'needs bash';

test('quoting a whole array does not undo splitting at assignment', { skip }, async () => {
  const copy = 'x="$T"\n';
  const use = 'y=($x); tar "${y[@]}"';
  const script = copy + use;
  const { shown } = await judge([{ copy, use, script }]);
  assert.equal(shown.get(script)?.use, '1 ARGUMENT');
  const { events } = analyzeShellTaint(script, [{ name: 'T', sourceEnv: 'T' }]);
  assert.deepEqual(events.map((event) => event.start), [script.indexOf('${y[@]}')]);
});

test('what a script prints at its exit is not read as an answer', { skip }, async () => {
  const copy = "x='echo 99 1.use'\n";
  const use = 'trap "$x" EXIT';
  const script = copy + use;
  const { shown, unread } = await judge([{ copy, use, script }]);
  assert.equal(shown.size, 0);
  assert.deepEqual(unread, []);
});

test('array replacements agree with the arguments Bash passes', { skip }, async () => {
  const scripts = [...safeArrays, ...splitArrays]
    .filter((script) => !OLD_BASH || !script.includes('mapfile'))
    .map((script) => ({ copy: '', use: script, script }));
  const { shown, judged } = await judge(scripts);
  assert.equal(judged.bash, scripts.length);
  for (const { script } of scripts) {
    const split = splitArrays.includes(script);
    assert.equal(shown.get(script)?.use, split ? '1 ARGUMENT' : undefined, script);
    const { events } = analyzeShellTaint(script, [{ name: 'T', sourceEnv: 'T' }]);
    assert.deepEqual(events.map((event) => event.kind), split ? ['array-splitting'] : [], script);
  }
});

test('every script in which a shell runs, splits or opens the title is reported there', { skip }, async (t) => {
  const scripts = generate(SCRIPTS, SEED);
  const { shown, unread, judged } = await judge(scripts);
  t.diagnostic(`read by ${JSON.stringify(judged)}, by none ${unread.length}`);
  // A comparison that shows little would pass without a check.
  assert.ok(shown.size > SCRIPTS / 4, `the shells showed only ${shown.size} of ${SCRIPTS}`);
  // A shell that gets text with an open quote as its script cannot read it either.
  assert.ok(unread.length <= SCRIPTS / 10, `no shell could read ${unread.length} of ${SCRIPTS}`);
  const missed = [];
  for (const { copy, script } of scripts) {
    const { events } = analyzeShellTaint(script, [{ name: 'T', sourceEnv: 'T' }]);
    const parts = shown.get(script) ?? {};
    if (parts.use !== undefined && !events.some((event) => event.start >= copy.length)) missed.push({ script, use: parts.use });
    if (parts.copy !== undefined && !events.some((event) => event.start < copy.length)) missed.push({ script, copy: parts.copy });
  }
  assert.deepEqual(missed, []);
});
