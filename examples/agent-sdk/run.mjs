import { stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createSampleRepository,
  removeSampleTree,
  renderReport,
  validateCapturedRun,
} from './review-core.mjs';
import { createPreparedFakeModel, gatewayModel, runVercelReview } from './vercel-ai-sdk.mjs';

const EXAMPLE_DIR = path.dirname(fileURLToPath(import.meta.url));
const SENTINEL_BIN = path.resolve(EXAMPLE_DIR, '..', '..', 'bin', 'sentinel-lint.mjs');
let activeSampleRoot = null;

export async function reviewRepository({ root, model, mode, firstLine }) {
  const { capture, result } = await runVercelReview({ root, sentinelBin: SENTINEL_BIN, model });
  const checked = validateCapturedRun(capture, result);
  return renderReport({ mode, firstLine, capture, checked });
}

export async function runOfflineExample() {
  const root = await createSampleRepository();
  activeSampleRoot = root;
  let report;
  try {
    report = await reviewRepository({
      root,
      model: createPreparedFakeModel(),
      mode: 'offline',
      firstLine: 'Offline example. No account or key is used, and the explanation comes from a fake model with prepared words.',
    });
  } finally {
    removeSampleTree(root);
    activeSampleRoot = null;
  }
  return `${report}Temporary sample repository removed.\n`;
}

function validModelName(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 160 && !/[\s\x00-\x1f\x7f]/.test(value);
}

export async function runCli(argv, { stdout = process.stdout, stderr = process.stderr, env = process.env } = {}) {
  if (argv.length === 0) {
    stdout.write(await runOfflineExample());
    return 0;
  }
  if (argv.length !== 2) {
    stderr.write('Use npm start for the offline example, or npm start -- <folder> <model> for a real model run.\n');
    return 2;
  }
  const [folder, modelName] = argv;
  if (!validModelName(modelName)) {
    stderr.write('The model name must be one short name without spaces or control characters.\n');
    return 2;
  }
  const root = path.resolve(folder);
  const info = await stat(root).catch(() => null);
  if (info === null || !info.isDirectory()) {
    stderr.write('The folder for the real model run does not exist or is not a directory.\n');
    return 2;
  }
  const firstLine = `Code from the changed lines goes to Vercel AI Gateway for model ${modelName}.`;
  // Said before anything is sent, not in the report afterwards.
  stdout.write(`${firstLine}\n`);
  if (typeof env.AI_GATEWAY_API_KEY !== 'string' || env.AI_GATEWAY_API_KEY.length === 0) {
    stderr.write('No AI_GATEWAY_API_KEY is set, so the real model run was not started.\n');
    return 1;
  }
  stdout.write(await reviewRepository({ root, model: gatewayModel(modelName), mode: 'real' }));
  return 0;
}

const isMain = process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  let interrupted = false;
  process.once('SIGINT', () => {
    interrupted = true;
    if (activeSampleRoot !== null) removeSampleTree(activeSampleRoot);
    process.exit(130);
  });
  runCli(process.argv.slice(2)).then(
    (code) => {
      if (!interrupted) process.exitCode = code;
    },
    (error) => {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    },
  );
}
