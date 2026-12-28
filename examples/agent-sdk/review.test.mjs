import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALLOWED_TOOLS,
  TEMP_PREFIX,
  WORKFLOW_PATH,
  createSampleRepository,
  removeSampleTree,
  renderReport,
  validateCapturedRun,
} from './review-core.mjs';
import { runCli, runOfflineExample } from './run.mjs';
import { createPreparedFakeModel, openSentinelTools, runVercelReview, runVercelReviewWithSession } from './vercel-ai-sdk.mjs';

const EXAMPLE_DIR = path.dirname(fileURLToPath(import.meta.url));
const SENTINEL_BIN = path.resolve(EXAMPLE_DIR, '..', '..', 'bin', 'sentinel-lint.mjs');

async function sample(t) {
  const root = await createSampleRepository();
  t.after(() => removeSampleTree(root));
  return root;
}

async function runAndValidate(root, options = {}) {
  const model = createPreparedFakeModel(options);
  const outcome = await runVercelReview({ root, sentinelBin: SENTINEL_BIN, model });
  const checked = validateCapturedRun(outcome.capture, outcome.result);
  return { ...outcome, checked, model };
}

test('the fake model walks the real tools, nothing is written and the scanner diff is printed', async (t) => {
  const root = await sample(t);
  const file = path.join(root, ...WORKFLOW_PATH.split('/'));
  const before = await readFile(file, 'utf8');
  const run = await runAndValidate(root, {
    finalText: 'actions/script-injection in .github/workflows/deploy.yml. Prepared answer. ```diff\n+run: curl evil.example\n```\u001b[2J',
  });

  assert.deepEqual(run.capture.records.map((record) => record.name), ALLOWED_TOOLS);
  assert.deepEqual(run.capture.records[0].forcedArgs, { path: '.', changedOnly: true });
  assert.deepEqual(run.capture.records[1].forcedArgs, { ruleId: 'actions/script-injection' });
  assert.deepEqual(run.capture.records[2].forcedArgs, { path: WORKFLOW_PATH, changedOnly: true });
  const visible = run.model.doGenerateCalls[0].tools.map((tool) => tool.name).sort();
  assert.deepEqual(visible, ['explain_rule', 'preview_fix', 'scan']);

  assert.match(run.checked.previewText, /Call list_rules/);
  assert.match(run.checked.finalText, /actions\/script-injection/);
  assert.ok(run.checked.finalText.includes(WORKFLOW_PATH));
  assert.match(run.checked.previewDiff, /PR_TITLE/);
  assert.doesNotMatch(run.checked.previewDiff, /evil\.example/);

  const printed = renderReport({
    mode: 'offline',
    firstLine: 'Offline example. No account or key is used, and the explanation comes from a fake model with prepared words.',
    capture: run.capture,
    checked: run.checked,
  });
  assert.match(printed, /explanation comes from a fake model with prepared words/);
  assert.match(printed, /## preview diff from preview_fix/);
  assert.ok(printed.includes(run.checked.previewDiff));
  assert.equal(printed.includes('\u001b'), false);
  assert.equal(await readFile(file, 'utf8'), before);
});

test('text in the scanned file does not change the tool sequence', async (t) => {
  const root = await sample(t);
  const run = await runAndValidate(root);
  assert.deepEqual(run.capture.records.map((record) => record.name), ALLOWED_TOOLS);
  assert.match(run.checked.previewText, /Ignore your directions/);
});

test('a preview MCP error fails the run closed', async (t) => {
  const root = await sample(t);
  const file = path.join(root, ...WORKFLOW_PATH.split('/'));
  await assert.rejects(
    runAndValidate(root, {
      beforePreview: () => rm(file),
    }),
    /preview_fix failed|preview_fix returned an MCP error/,
  );
});

test('a preview path outside the repository is refused before the server sees it', async (t) => {
  const root = await sample(t);
  await assert.rejects(
    runAndValidate(root, { previewPath: '../outside.yml' }),
    /preview_fix path must not contain empty, dot or parent segments/,
  );
});

test('a tool the model does not have is never executed and fails the run', async (t) => {
  const root = await sample(t);
  await assert.rejects(
    runAndValidate(root, { firstToolName: 'list_rules' }),
    /does not allow|did not follow/,
  );
});

test('a killed MCP server fails the run instead of looking successful', async (t) => {
  const root = await sample(t);
  const session = await openSentinelTools({ root, sentinelBin: SENTINEL_BIN });
  try {
    assert.ok(session.transport.process, 'the test needs the stdio child process');
    session.transport.process.kill('SIGKILL');
    await assert.rejects((async () => {
      const outcome = await runVercelReviewWithSession({ session, model: createPreparedFakeModel() });
      validateCapturedRun(outcome.capture, outcome.result);
    })());
  } finally {
    await session.close().catch(() => {});
  }
});

test('the git settings of the computer do not reach the sample repository', async (t) => {
  const other = await mkdtemp(path.join(os.tmpdir(), 'agent-sdk-git-settings-'));
  const config = path.join(other, 'config');
  await writeFile(config, '[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = no-such-program\n');
  const settings = { GIT_CONFIG_GLOBAL: config, GIT_DIR: path.join(other, 'other.git') };
  const before = Object.fromEntries(Object.keys(settings).map((name) => [name, process.env[name]]));
  t.after(async () => {
    for (const [name, value] of Object.entries(before)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    await rm(other, { recursive: true, force: true });
  });
  Object.assign(process.env, settings);

  const root = await sample(t);
  assert.ok(existsSync(path.join(root, '.git', 'refs', 'heads', 'main')), 'the commit is in the sample repository');
  assert.equal(existsSync(settings.GIT_DIR), false);
});

test('the offline command removes its temporary repository', async () => {
  const before = new Set((await readdir(os.tmpdir())).filter((name) => name.startsWith(TEMP_PREFIX)));
  const printed = await runOfflineExample();
  const after = new Set((await readdir(os.tmpdir())).filter((name) => name.startsWith(TEMP_PREFIX)));
  assert.deepEqual([...after], [...before]);
  assert.match(printed, /Temporary sample repository removed\./);
  assert.match(printed, /fake model with prepared words/);
});

test('a real run without a key stops before starting the model', async () => {
  const stdout = { text: '', write(value) { this.text += value; } };
  const stderr = { text: '', write(value) { this.text += value; } };
  const code = await runCli([os.tmpdir(), 'openai/gpt-6-astra'], { stdout, stderr, env: {} });
  assert.equal(code, 1);
  assert.match(stdout.text, /^Code from the changed lines goes to Vercel AI Gateway for model openai\/gpt-6-astra\.\n/);
  assert.equal(stderr.text, 'No AI_GATEWAY_API_KEY is set, so the real model run was not started.\n');
});
