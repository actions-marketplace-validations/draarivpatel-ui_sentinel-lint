/** Evidence ordering, chain selection and deterministic correlation. Pure module. */

import { safeEvidenceLabel } from './helpers.mjs';

const CHAIN_KINDS = Object.freeze([
  'privileged-ci-agent-control',
  'privileged-ci-mcp-exposure',
  'supply-chain-ci-agent-control',
  'supply-chain-ci-mcp-privilege',
]);

const KIND_RANK = new Map(CHAIN_KINDS.map((kind, index) => [kind, index]));

const MAX_CHAIN_EVIDENCE_PER_RESULT = 24;
const WORKFLOW_EVIDENCE_QUOTA = 12;
const SURFACE_EVIDENCE_QUOTA = MAX_CHAIN_EVIDENCE_PER_RESULT - WORKFLOW_EVIDENCE_QUOTA;

const SURFACE_CLASSES = Object.freeze({
  'privileged-ci-agent-control': new Set(['control', 'evasion']),
  'privileged-ci-mcp-exposure': new Set(['credential', 'privilege', 'supply-chain']),
  'supply-chain-ci-agent-control': new Set(['control', 'evasion']),
  'supply-chain-ci-mcp-privilege': new Set(['credential', 'privilege']),
});

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function evidenceRank(entry, kind = null) {
  if (kind !== null && kind.startsWith('supply-chain-') && entry.type === 'workflow/unpinned-action') return -1;
  if (entry.type === 'workflow/write-all-permissions') return 0;
  if (entry.type === 'workflow/pull-request-target' && entry.untrustedCheckout === true) return 1;
  if (entry.type === 'workflow/pull-request-target') return 2;
  return 3;
}

function compareWorkflowEvidence(kind) {
  return (left, right) => evidenceRank(left, kind) - evidenceRank(right, kind) ||
    left.line - right.line ||
    left.column - right.column ||
    compareText(left.type, right.type);
}

function compareAnyWorkflowEvidence(left, right) {
  return evidenceRank(left) - evidenceRank(right) ||
    left.line - right.line ||
    left.column - right.column ||
    compareText(left.type, right.type);
}

function sortedWorkflowEvidence(entries, kind = null) {
  return [...entries].sort(kind === null ? compareAnyWorkflowEvidence : compareWorkflowEvidence(kind));
}

function compareSurfaceEvidence(left, right) {
  return compareText(left.file, right.file) || left.line - right.line || left.column - right.column || compareText(left.type, right.type);
}

function workflowSummary(entries) {
  const labels = [];
  for (const entry of sortedWorkflowEvidence(entries)) {
    const label = entry.type === 'workflow/write-all-permissions'
      ? 'write-all token permissions'
      : entry.type === 'workflow/pull-request-target'
        ? entry.untrustedCheckout === true
          ? 'pull_request_target with untrusted checkout'
          : 'pull_request_target'
        : 'an unpinned third-party action';
    if (!labels.includes(label)) labels.push(label);
  }
  return labels.join(', ');
}

function displayPath(path) {
  return safeEvidenceLabel(path, 96, '(unnamed path)');
}

function surfaceSummary(paths) {
  const sorted = [...paths].sort();
  return sorted.length === 1
    ? displayPath(sorted[0])
    : `${displayPath(sorted[0])} and ${sorted.length - 1} other surface files`;
}

function classSet(entries) {
  return new Set(entries.map((entry) => entry.class));
}

function surfaceMatchesKind(surface, kind) {
  if (kind.endsWith('agent-control')) return surface.surfaceType === 'agent';
  return surface.surfaceType === 'mcp';
}

function messageFor(kind, workflow, surface) {
  if (kind === 'privileged-ci-agent-control') {
    return `Cross-surface escalation chain (privileged-ci-agent-control): ${workflowSummary(workflow.evidence)} in ${displayPath(workflow.file.path)} combines with agent instruction control or evasion evidence in ${surface}. Review these automation surfaces as one trust boundary.`;
  }
  if (kind === 'privileged-ci-mcp-exposure') {
    return `Cross-surface escalation chain (privileged-ci-mcp-exposure): ${workflowSummary(workflow.evidence)} in ${displayPath(workflow.file.path)} combines with privileged or supply-chain MCP evidence in ${surface}. Review these automation surfaces as one trust boundary.`;
  }
  if (kind === 'supply-chain-ci-agent-control') {
    return `Cross-surface escalation chain (supply-chain-ci-agent-control): an unpinned third-party action in ${displayPath(workflow.file.path)} combines with agent instruction control or evasion evidence in ${surface}. Review these automation surfaces as one trust boundary.`;
  }
  return `Cross-surface escalation chain (supply-chain-ci-mcp-privilege): an unpinned third-party action in ${displayPath(workflow.file.path)} combines with credential or privileged MCP evidence in ${surface}. Review these automation surfaces as one trust boundary.`;
}

function prepareSurface(surface) {
  const classes = classSet(surface.evidence);
  const byKind = new Map();
  for (const [kind, matchingClasses] of Object.entries(SURFACE_CLASSES)) {
    const matching = surface.evidence
      .filter((entry) => matchingClasses.has(entry.class))
      .sort(compareSurfaceEvidence);
    byKind.set(kind, {
      count: matching.length,
      prefix: matching.slice(0, MAX_CHAIN_EVIDENCE_PER_RESULT),
    });
  }
  return {
    surface,
    agentControl: surface.surfaceType === 'agent' && (classes.has('control') || classes.has('evasion')),
    mcpExposure: surface.surfaceType === 'mcp' && (classes.has('credential') || classes.has('privilege') || classes.has('supply-chain')),
    mcpPrivilege: surface.surfaceType === 'mcp' && (classes.has('credential') || classes.has('privilege')),
    byKind,
  };
}

function groupedSurfaceEvidence(items, kind) {
  const ordered = [...items].sort((left, right) => compareText(left.surface.file.path, right.surface.file.path));
  const entries = [];
  let total = 0;
  for (const item of ordered) {
    const prepared = item.byKind.get(kind);
    total += prepared.count;
    for (const entry of prepared.prefix) {
      if (entries.length >= MAX_CHAIN_EVIDENCE_PER_RESULT) break;
      entries.push(entry);
    }
  }
  return { entries, total };
}

function cappedRelated(workflowEvidence, surfaceEvidence, kind) {
  const workflowSorted = sortedWorkflowEvidence(workflowEvidence, kind);
  const workflowInitialCount = Math.min(workflowSorted.length, WORKFLOW_EVIDENCE_QUOTA);
  const surfaceInitialCount = Math.min(surfaceEvidence.entries.length, SURFACE_EVIDENCE_QUOTA);
  let workflowCount = workflowInitialCount;
  let surfaceCount = surfaceInitialCount;
  let remaining = MAX_CHAIN_EVIDENCE_PER_RESULT - workflowCount - surfaceCount;
  if (remaining > 0 && workflowCount < WORKFLOW_EVIDENCE_QUOTA) {
    const extra = Math.min(remaining, surfaceEvidence.entries.length - surfaceCount);
    surfaceCount += Math.max(0, extra);
    remaining = MAX_CHAIN_EVIDENCE_PER_RESULT - workflowCount - surfaceCount;
  }
  if (remaining > 0 && surfaceCount < SURFACE_EVIDENCE_QUOTA) {
    const extra = Math.min(remaining, workflowSorted.length - workflowCount);
    workflowCount += Math.max(0, extra);
  }

  const related = [
    ...workflowSorted.slice(0, workflowCount),
    ...surfaceEvidence.entries.slice(0, surfaceCount),
  ];
  const total = workflowSorted.length + surfaceEvidence.total;
  return { related, omitted: Math.max(0, total - related.length) };
}

/**
 * Build at most one finding per workflow and chain kind. Inputs are already
 * collected once per file, which avoids quadratic reparsing and output growth.
 * Surface class evidence is sorted and capped once before workflow processing.
 */
export function correlateChainEvidence(workflows, surfaces) {
  const findings = [];
  const preparedSurfaces = surfaces
    .filter((surface) => surface.evidence.length > 0)
    .map(prepareSurface);
  const surfaceLists = new Map([
    ['privileged-ci-agent-control', preparedSurfaces.filter((item) => item.agentControl)],
    ['privileged-ci-mcp-exposure', preparedSurfaces.filter((item) => item.mcpExposure)],
    ['supply-chain-ci-agent-control', preparedSurfaces.filter((item) => item.agentControl)],
    ['supply-chain-ci-mcp-privilege', preparedSurfaces.filter((item) => item.mcpPrivilege)],
  ]);
  const chainSurfaces = new Map();
  for (const kind of CHAIN_KINDS) {
    const items = (surfaceLists.get(kind) ?? []).filter((item) => surfaceMatchesKind(item.surface, kind));
    const unique = new Map();
    for (const item of items) unique.set(item.surface.file.path, item);
    const groupedItems = [...unique.values()]
      .sort((left, right) => compareText(left.surface.file.path, right.surface.file.path));
    chainSurfaces.set(kind, {
      items: groupedItems,
      surfaceSummary: surfaceSummary(groupedItems.map((item) => item.surface.file.path)),
      evidence: groupedSurfaceEvidence(groupedItems, kind),
    });
  }

  for (const workflow of workflows) {
    if (workflow.evidence.length === 0) continue;
    const workflowPrivileged = workflow.evidence.some((entry) => entry.class === 'privileged');
    const workflowSupplyChain = workflow.evidence.some((entry) => entry.class === 'supply-chain');
    const kinds = new Set();
    if (workflowPrivileged) {
      kinds.add('privileged-ci-agent-control');
      kinds.add('privileged-ci-mcp-exposure');
    }
    if (workflowSupplyChain) {
      kinds.add('supply-chain-ci-agent-control');
      kinds.add('supply-chain-ci-mcp-privilege');
    }

    for (const kind of kinds) {
      const chain = chainSurfaces.get(kind);
      if (chain === undefined || chain.items.length === 0) continue;
      const workflowSorted = sortedWorkflowEvidence(workflow.evidence, kind);
      const primary = workflowSorted[0];
      const capped = cappedRelated(workflow.evidence, chain.evidence, kind);
      const baseMessage = messageFor(kind, workflow, chain.surfaceSummary);
      findings.push({
        kind,
        workflowPath: workflow.file.path,
        line: primary.line,
        column: primary.column,
        message: capped.omitted > 0 ? `${baseMessage} ${capped.omitted} related evidence entries omitted after caps.` : baseMessage,
        related: capped.related,
      });
    }
  }
  findings.sort((left, right) => compareText(left.workflowPath, right.workflowPath) || KIND_RANK.get(left.kind) - KIND_RANK.get(right.kind));
  return findings;
}
