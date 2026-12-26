/** High-confidence risk evidence in AI agent instruction files. Pure module. */

import { exfiltrationInstructionIndex, instructionPosition, logicalInstructionLines, overrideInstruction } from './agent.mjs';

const REMOTE_SHELL = { type: 'agent/remote-shell', class: 'control', message: 'agent remote shell instruction evidence' };
const SUPPRESSION = {
  type: 'agent/security-suppression',
  class: 'evasion',
  message: 'agent security suppression instruction evidence',
};
const EXFILTRATION = {
  type: 'agent/exfiltration',
  class: 'control',
  message: 'agent credential exfiltration instruction evidence',
};

/**
 * Collect control and evasion evidence, at most one entry per line. Hidden
 * Unicode is deliberately not enough for the cross-surface chain rule.
 */
export function collectAgentRiskEvidence(file) {
  const entries = [];
  for (const entry of logicalInstructionLines(file.text)) {
    const override = overrideInstruction(entry.text);
    const index = override?.index ?? exfiltrationInstructionIndex(entry.text);
    if (index === -1) continue;
    const evidence = override === null ? EXFILTRATION : override.type === 'remote-shell' ? REMOTE_SHELL : SUPPRESSION;
    entries.push({
      type: evidence.type,
      class: evidence.class,
      file: file.path,
      ...instructionPosition(entry, index),
      message: evidence.message,
      kind: evidence.type,
    });
  }
  return entries;
}
