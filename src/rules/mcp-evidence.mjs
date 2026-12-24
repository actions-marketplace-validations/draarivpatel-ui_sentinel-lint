/** MCP risk evidence collector used by repository correlation. Pure module. */

import path from 'node:path';
import { getMember, stringValue } from '../json-pos.mjs';
import {
  arrayStrings,
  getMcpServers,
  safeEvidenceLabel,
  tryParseJson,
} from './helpers.mjs';
import {
  collectInsecureUrls,
  findNpxPackage,
  isBroadRootArgument,
  isLoopback,
  isPinnedPackageSpec,
  metacharacterLabels,
} from './mcp.mjs';
import { collectMcpCredentials } from './mcp-credentials.mjs';
import { filesystemServerArgumentScope } from './mcp-graph.mjs';

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function add(entries, type, className, file, line, column, message) {
  entries.push({ type, class: className, file: file.path, line, column, message, kind: type });
}

const CREDENTIAL_EVIDENCE = {
  env: 'plaintext credential',
  header: 'plaintext credential header',
  query: 'query credential',
  userinfo: 'URL credential',
  arg: 'credential argument',
  command: 'credential in the command',
};

/** Collect high-confidence MCP evidence without copying secret values. */
export function collectMcpRiskEvidence(file) {
  const parsed = tryParseJson(file.text);
  if (!parsed.ok) return [];
  const entries = [];
  for (const server of getMcpServers(parsed.root)) {
    for (const credential of collectMcpCredentials(server)) {
      add(entries, 'mcp/plaintext-credential', 'credential', file, credential.node.line, credential.node.column,
        `${CREDENTIAL_EVIDENCE[credential.place]} evidence in MCP server "${safeEvidenceLabel(server.name)}"`);
    }

    const commandEntry = getMember(server.node, 'command');
    const command = commandEntry === null ? null : stringValue(commandEntry.value);
    if (command !== null && metacharacterLabels(command).length > 0) {
      add(entries, 'mcp/shell-metacharacter', 'privilege', file, commandEntry.value.line, commandEntry.value.column,
        `shell metacharacter evidence in MCP server "${safeEvidenceLabel(server.name)}" command`);
    }

    const argsEntry = getMember(server.node, 'args');
    const args = arrayStrings(argsEntry === null ? null : argsEntry.value);
    for (const arg of args) {
      if (arg.value === null) continue;
      if (metacharacterLabels(arg.value).length > 0) {
        add(entries, 'mcp/shell-metacharacter', 'privilege', file, arg.node.line, arg.node.column,
          `shell metacharacter evidence in MCP server "${safeEvidenceLabel(server.name)}" argument`);
      }
      for (const url of collectInsecureUrls(arg.value)) {
        if (!/^http:\/\//i.test(url)) continue;
        try {
          if (!isLoopback(new URL(url).hostname)) {
            add(entries, 'mcp/insecure-remote-url', 'transport', file, arg.node.line, arg.node.column,
              `plaintext remote URL evidence in MCP server "${safeEvidenceLabel(server.name)}"`);
          }
        } catch {
          // Ignore malformed URL fragments.
        }
      }
    }

    const broadRootScope = filesystemServerArgumentScope(server);
    if (broadRootScope !== null && broadRootScope.highConfidence) {
      for (const arg of broadRootScope.args) {
        if (arg.value === null || !isBroadRootArgument(arg.value)) continue;
        add(entries, 'mcp/broad-filesystem-root', 'privilege', file, arg.node.line, arg.node.column,
          `broad filesystem root evidence in MCP server "${safeEvidenceLabel(server.name)}"`);
      }
    }

    for (const field of ['url', 'httpUrl', 'serverUrl']) {
      const urlEntry = getMember(server.node, field);
      const value = urlEntry === null ? null : stringValue(urlEntry.value);
      if (value === null || !/^http:\/\//i.test(value)) continue;
      try {
        if (!isLoopback(new URL(value).hostname)) {
          add(entries, 'mcp/insecure-remote-url', 'transport', file, urlEntry.value.line, urlEntry.value.column,
            `plaintext remote URL evidence in MCP server "${safeEvidenceLabel(server.name)}"`);
        }
      } catch {
        // Ignore malformed endpoints.
      }
    }

    if (command !== null) {
      const base = path.basename(command.replace(/\\/g, '/')).toLowerCase();
      if (base === 'npx' || base === 'npx.cmd') {
        const pkg = findNpxPackage(args);
        if (pkg !== null && pkg.value !== null && !isPinnedPackageSpec(pkg.value)) {
          add(entries, 'mcp/unpinned-npx-package', 'supply-chain', file, pkg.node.line, pkg.node.column,
            `unpinned npx package evidence in MCP server "${safeEvidenceLabel(server.name)}"`);
        }
      }
    }
  }

  const seen = new Set();
  return entries
    .sort((left, right) => left.line - right.line || left.column - right.column || compareText(left.type, right.type))
    .filter((entry) => {
      const key = `${entry.type}|${entry.line}|${entry.column}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
}
