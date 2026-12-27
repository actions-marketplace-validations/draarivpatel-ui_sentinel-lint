/**
 * Scripts that release 0.15.0 reports, taken from its own tests, with the
 * name and the place of each finding. A change of a reader must not lose one
 * of them by accident. A finding that ends on purpose stands in `ended` with
 * the reason.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyzeShellTaint } from '../src/rules/expression-taint.mjs';
import { analyzeCmdTaint } from '../src/rules/cmd-taint.mjs';
import { analyzePowerShellTaint } from '../src/rules/powershell-taint.mjs';

const READERS = { shell: analyzeShellTaint, cmd: analyzeCmdTaint, powershell: analyzePowerShellTaint };
const { reported, ended } = JSON.parse(readFileSync(new URL('./reported-scripts.json', import.meta.url), 'utf8'));

/** The findings, as in `NAME@12`, that are not there now. */
const lostFindings = ([reader, script, taint, options, findings]) => {
  const now = new Set(READERS[reader](script, taint, options).events.map((event) => `${event.sourceEnv}@${event.start}`));
  return findings.filter((finding) => !now.has(finding));
};

test('a script that 0.15.0 reports is still reported', () => {
  assert.ok(reported.length > 1000);
  const lost = reported.map((entry) => [entry, lostFindings(entry)]).filter(([, findings]) => findings.length > 0).map(([[reader, script], findings]) => `${reader}: ${findings.join()} in ${script}`);
  assert.deepEqual(lost, []);
});

test('the false alarms of 0.15.0 that ended have a reason and stay quiet', () => {
  for (const { entry, reason } of ended) {
    assert.ok(reason.length > 10);
    assert.deepEqual(lostFindings(entry), entry[4], `${entry[0]}: ${entry[1]}`);
  }
});
