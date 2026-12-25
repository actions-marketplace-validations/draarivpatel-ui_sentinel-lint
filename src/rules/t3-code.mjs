/**
 * Adapter: T3 Code project file (t3.json).
 *
 * A checked-in t3.json can declare project actions (scripts). Once a contributor
 * has imported them, T3 Code runs those with runOnWorktreeCreate or runOnSettle
 * by itself, for each new worktree or each settled thread. A command that pipes
 * downloaded content into a shell then runs whatever the network returns that day.
 */

import { defineRule } from '../rule-api.mjs';
import { getMember, stringValue } from '../json-pos.mjs';
import { safeEvidenceLabel, tryParseJson } from './helpers.mjs';
import { maskShellQuotes, remoteShellMatches } from './remote-shell.mjs';

const DOCS = 'docs/rules.md#';
const OWASP_INTEGRITY = 'A08:2021-Software and Data Integrity Failures';

/**
 * True for a file named t3.json at any depth. The basename is matched case
 * insensitively, as the rest of the surfaces do.
 */
export function isT3CodeProjectFile(file) {
  if (file === null || typeof file !== 'object') return false;
  const name = String(file.name ?? '').toLowerCase();
  return name === 't3.json';
}

/** True when the node is the boolean literal true, not the string "true". */
function isTrueLiteral(node) {
  return node !== null && node !== undefined && node.type === 'literal' && node.value === true;
}

const t3CodeAutoRunRemoteScript = defineRule({
  id: 'agent/t3-code-auto-run-remote-script',
  title: 'T3 Code project file auto-runs a command that pipes downloaded content into a shell',
  category: 'agent',
  severity: 'error',
  cwe: 'CWE-494',
  owasp: [OWASP_INTEGRITY],
  docsUrl: DOCS + 'agentt3-code-auto-run-remote-script',
  rationale:
    'After a contributor imports the scripts of a t3.json into T3 Code, one with runOnWorktreeCreate or runOnSettle set to true runs by itself, for each new worktree or each settled thread. When its command pipes curl or wget output into a shell, it runs whatever the host returns that day, with the privileges of the contributor and without anybody looking at it again.',
  fix: 'Remove the auto-run flag or replace the command with a pinned, checksum-verified local installer that a person starts deliberately. Do not pipe network content into a shell from a checked-in project file.',
  match: isT3CodeProjectFile,
  check(ctx) {
    const parsed = tryParseJson(ctx.text);
    if (!parsed.ok) return [];

    const scriptsEntry = getMember(parsed.root, 'scripts');
    if (scriptsEntry === null || scriptsEntry.value.type !== 'array') return [];

    const findings = [];
    for (const item of scriptsEntry.value.items) {
      if (item.type !== 'object') continue;

      const runOnCreate = getMember(item, 'runOnWorktreeCreate');
      const runOnSettle = getMember(item, 'runOnSettle');
      const autoRuns =
        (runOnCreate !== null && isTrueLiteral(runOnCreate.value)) ||
        (runOnSettle !== null && isTrueLiteral(runOnSettle.value));
      if (!autoRuns) continue;

      const commandEntry = getMember(item, 'command');
      if (commandEntry === null) continue;
      const command = stringValue(commandEntry.value);
      if (command === null) continue;

      const matches = remoteShellMatches(command, maskShellQuotes(command));
      if (matches.length === 0) continue;

      const nameEntry = getMember(item, 'name');
      const name = nameEntry === null ? null : stringValue(nameEntry.value);
      const label = name === null ? 'an unnamed script' : `script "${safeEvidenceLabel(name, 48)}"`;
      const flag = runOnCreate !== null && isTrueLiteral(runOnCreate.value) ? 'runOnWorktreeCreate' : 'runOnSettle';

      findings.push({
        line: commandEntry.value.line,
        column: commandEntry.value.column,
        message: `T3 Code ${label} runs by itself once it is imported (${flag} is true) and pipes downloaded content into a shell. Download a pinned artifact, verify its checksum, and run a reviewed local file instead.`,
      });
    }
    return findings;
  },
});

export const t3CodeRules = Object.freeze([t3CodeAutoRunRemoteScript]);
