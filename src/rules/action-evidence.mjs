/** Workflow risk evidence collectors for cross-surface correlation. Pure module. */

import { assessUnpinnedActionReference, collectPullRequestTargetCheckoutEvidence, parseActionsLock } from './actions.mjs';
import { readWorkflow, reportWorkflowDiagnostics } from './workflow-steps.mjs';

function readActionsLockForEvidence(ctx) {
  if (typeof ctx.read !== 'function' || ctx.config.trustedActionsLockEnforcement !== true) return null;
  try {
    // The lock parser remains owned by actions.mjs through the assessment
    // helper. Passing only validity forward keeps this collector deterministic.
    const text = ctx.read('.github/workflows/actions.lock');
    if (typeof text !== 'string') return null;
    return { text };
  } catch {
    return null;
  }
}

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function add(entries, type, className, file, line, column, message, extra = {}) {
  entries.push({ type, class: className, file: file.path, line, column, message, kind: type, ...extra });
}

/**
 * Collect structural write-all, pull_request_target and unpinned-action
 * evidence from one workflow file.
 */
export function collectWorkflowRiskEvidence(file, ctx) {
  const model = readWorkflow(file.text);
  reportWorkflowDiagnostics({ path: file.path, diagnostic: ctx.diagnostic }, model);
  const entries = [];

  for (const permission of model.permissions) {
    if (permission.value.toLowerCase() !== 'write-all') continue;
    add(entries, 'workflow/write-all-permissions', 'privileged', file, permission.line, permission.column,
      'write-all token permission evidence');
  }

  if (model.triggers.length > 0) {
    const untrustedCheckout = collectPullRequestTargetCheckoutEvidence(file.text).length > 0;
    for (const match of model.triggers) {
      add(entries, 'workflow/pull-request-target', untrustedCheckout ? 'privileged' : 'trigger', file, match.line, match.column,
        untrustedCheckout ? 'pull_request_target with untrusted checkout evidence' : 'pull_request_target trigger evidence',
        { untrustedCheckout });
    }
  }

  // The assessment helper is the same pinning decision used by
  // actions/unpinned-action, including first-party, local, self, Docker,
  // trusted-prefix, full-SHA and lockfile exemptions.
  const lockInput = readActionsLockForEvidence(ctx);
  const lock = lockInput === null ? null : parseActionsLock(lockInput.text);

  for (const { spec, line, column } of model.uses) {
    if (spec === null) continue;
    const assessment = assessUnpinnedActionReference(spec, file.path, ctx.config, lock);
    if (assessment === null) continue;
    add(entries, 'workflow/unpinned-action', 'supply-chain', file, line, column,
      'unpinned third-party action evidence');
  }

  entries.sort((left, right) => left.line - right.line || left.column - right.column || compareText(left.type, right.type));
  return entries;
}
