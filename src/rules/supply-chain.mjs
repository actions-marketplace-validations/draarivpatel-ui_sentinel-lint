/**
 * Adapter: package supply-chain configuration.
 *
 * Parses JSON manifests with the position-preserving reader so findings point
 * directly at the offending value.
 */

import { defineRule } from '../rule-api.mjs';
import {
  JsonDocumentError,
  getEntries,
  getMember,
  parseJsonDocument,
  stringValue,
} from '../json-pos.mjs';
import { reportFindingLimit, safeEvidenceLabel } from './helpers.mjs';

const DOCS = 'docs/rules.md#';
const LIFECYCLE_SCRIPTS = new Set(['preinstall', 'install', 'postinstall']);
const OWASP_INTEGRITY = 'A08:2021-Software and Data Integrity Failures';

const SHELL_PIPE_PATTERN = /(?<!\|)\|(?!\|)/;
const FETCH_TOOL_PATTERN = /\b(?:curl|wget)\b/i;
const NODE_EVAL_PATTERN = /\bnode\s+(?:-[A-Za-z0-9-]+\s+)*(?:-e|--eval|-p|--print|-pe)\b/i;
const EXTERNAL_SCRIPT_PATTERN = /(?:^|[\s;&"'`])(?:\.\.\/|\/(?:tmp|var|opt|etc|usr|home|root)\/|~\/|https?:\/\/)/i;

function classifyLifecycleRisk(command) {
  if (FETCH_TOOL_PATTERN.test(command) && SHELL_PIPE_PATTERN.test(command)) {
    return 'fetches remote content and pipes it to another command';
  }
  if (FETCH_TOOL_PATTERN.test(command)) {
    return 'invokes curl or wget during package installation';
  }
  if (NODE_EVAL_PATTERN.test(command)) {
    return 'runs inline JavaScript via node -e or node --eval';
  }
  if (SHELL_PIPE_PATTERN.test(command)) {
    return 'uses a shell pipeline during package installation';
  }
  if (EXTERNAL_SCRIPT_PATTERN.test(command)) {
    return 'invokes a script or URL outside the repository';
  }
  return null;
}

/** The parsed manifest, or null when package managers cannot read it either. */
function parseManifest(ctx) {
  try {
    return parseJsonDocument(ctx.text);
  } catch (error) {
    if (!(error instanceof JsonDocumentError)) throw error;
    if (error.limit) ctx.diagnostic?.('json-depth-limit', `${ctx.path}: ${error.message}; the file was not checked`);
    return null;
  }
}

export const lifecycleScriptRule = defineRule({
  id: 'supply-chain/lifecycle-script',
  title: 'Package install lifecycle script runs a risky command',
  category: 'supply-chain',
  severity: 'error',
  cwe: 'CWE-829',
  owasp: [OWASP_INTEGRITY],
  precision: 'high',
  securitySeverity: '8.0',
  docsUrl: `${DOCS}supply-chainlifecycle-script`,
  rationale:
    'Install lifecycle scripts (preinstall, install and postinstall) execute automatically during dependency installation. Commands that fetch remote content, pipe into a shell, evaluate inline code with node -e or invoke scripts outside the repository are a common supply-chain execution vector.',
  fix:
    'Remove unnecessary install scripts, replace remote fetches or inline eval with a checked-in script under the repository, and review lifecycle hooks before installing with --ignore-scripts when possible.',
  appliesTo: ['**/package.json'],
  check(ctx) {
    const root = parseManifest(ctx);
    if (root === null) return [];

    const scripts = getMember(root, 'scripts');
    if (scripts === null || scripts.value.type !== 'object') return [];

    const findings = [];
    for (const entry of getEntries(scripts.value)) {
      if (!LIFECYCLE_SCRIPTS.has(entry.key)) continue;
      const command = stringValue(entry.value);
      if (command === null) continue;
      const reason = classifyLifecycleRisk(command);
      if (reason === null) continue;
      findings.push({
        line: entry.value.line,
        column: entry.value.column,
        message: `Lifecycle script "${entry.key}" ${reason}.`,
      });
    }
    return findings;
  },
});

const DEPENDENCY_SECTIONS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
];
const GITHUB_SHORTHAND_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#[^\s]+)?$/;
const MAX_FINDINGS_PER_FILE = 100;

function classifyUnpinnedSource(spec) {
  if (typeof spec !== 'string') return null;
  const trimmed = spec.trim();
  if (trimmed.length === 0) return null;

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('git+') ||
    lower.startsWith('git://') ||
    lower.startsWith('git:') ||
    lower.startsWith('git@') ||
    lower.startsWith('ssh://')
  ) {
    return 'git URL';
  }
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    return 'HTTP URL';
  }
  if (lower.startsWith('file:') || trimmed.startsWith('./') || trimmed.startsWith('../')) {
    return 'local file path';
  }
  if (
    lower.startsWith('github:') ||
    lower.startsWith('gitlab:') ||
    lower.startsWith('bitbucket:') ||
    lower.startsWith('gist:')
  ) {
    return 'repository shorthand';
  }
  if (GITHUB_SHORTHAND_RE.test(trimmed)) {
    return 'GitHub shorthand';
  }
  return null;
}

export const gitUrlDependencyRule = defineRule({
  id: 'supply-chain/git-url-dependency',
  title: 'Package dependency uses an unpinned git, HTTP, file, or repository shorthand source',
  category: 'supply-chain',
  severity: 'warning',
  cwe: 'CWE-1357',
  owasp: [OWASP_INTEGRITY],
  precision: 'high',
  securitySeverity: '6.5',
  docsUrl: `${DOCS}supply-chaingit-url-dependency`,
  rationale:
    'Dependencies resolved from git URLs, HTTP tarballs, local file paths, or GitHub shorthands bypass registry version immutability and provenance checks. An upstream force-push, tag move, or compromised host can change the installed code without changing the version specifier.',
  fix: 'Publish the package to a registry and pin an exact semver version backed by a lockfile with integrity hashes.',
  appliesTo: ['**/package.json'],
  check(ctx) {
    const root = parseManifest(ctx);
    if (root === null) return [];

    const findings = [];
    for (const section of DEPENDENCY_SECTIONS) {
      const sectionEntry = getMember(root, section);
      if (sectionEntry === null || sectionEntry.value.type !== 'object') continue;

      for (const entry of getEntries(sectionEntry.value)) {
        const spec = stringValue(entry.value);
        const sourceKind = classifyUnpinnedSource(spec);
        if (sourceKind === null) continue;
        if (findings.length >= MAX_FINDINGS_PER_FILE) {
          reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
          return findings;
        }

        const depName = safeEvidenceLabel(entry.key, 64);
        findings.push({
          line: entry.value.line,
          column: entry.value.column,
          message: `Dependency "${depName}" in ${section} uses a ${sourceKind} instead of a pinned registry version.`,
        });
      }
    }

    return findings;
  },
});

const NPMRC_ENTRY_RE = /^([ \t]*)([^=\s;#]+)[ \t]*=[ \t]*(.*)$/;

/** npm turns these words and every spelling of zero into false. */
function isNpmrcFalse(value) {
  return ['false', 'null', 'undefined'].includes(value.toLowerCase()) || (value !== '' && Number(value) === 0);
}

/**
 * Value of an .npmrc entry without its trailing comment and quotes. npm's ini
 * parser ends an unquoted value at the first ";" or "#".
 */
function npmrcValue(raw) {
  const quoted = /^(["'])(.*?)\1/.exec(raw);
  return (quoted === null ? raw.split(/[;#]/, 1)[0] : quoted[2]).trim();
}

export const npmrcStrictSslOffRule = defineRule({
  id: 'supply-chain/npmrc-strict-ssl-off',
  title: 'npm configuration disables TLS verification or uses a registry without HTTPS',
  category: 'supply-chain',
  severity: 'error',
  cwe: 'CWE-319',
  owasp: [OWASP_INTEGRITY],
  precision: 'high',
  securitySeverity: '7.5',
  docsUrl: `${DOCS}supply-chainnpmrc-strict-ssl-off`,
  rationale:
    'With strict-ssl=false npm accepts any certificate, and a plain HTTP registry has no certificate at all. Anyone on the network path can then replace package contents and read registry credentials.',
  fix: 'Remove strict-ssl=false and use an https:// registry URL. For a registry with a private certificate authority, set cafile to its certificate instead of turning verification off.',
  appliesTo: ['**/.npmrc'],
  check(ctx) {
    const findings = [];
    // npm ends a line at a lone carriage return too. It counts for the entry
    // but not for the line number, which follows the editor.
    const lines = ctx.text.split('\n').flatMap((text, line) => {
      let column = 0;
      return text.split('\r').map((part) => {
        const entry = { text: part, line: line + 1, column };
        column += part.length + 1;
        return entry;
      });
    });
    for (let index = 0; index < lines.length; index += 1) {
      // One over the limit is enough to know that there are more.
      if (findings.length > MAX_FINDINGS_PER_FILE) break;
      const match = NPMRC_ENTRY_RE.exec(lines[index].text);
      if (match === null) continue;
      const key = match[2].replace(/^(["'])(.*)\1$/, '$2');
      const value = npmrcValue(match[3]);
      const position = { line: lines[index].line, column: lines[index].column + match[1].length + 1 };

      if (key === 'strict-ssl' && isNpmrcFalse(value)) {
        findings.push({
          ...position,
          message: 'strict-ssl=false turns off TLS certificate verification for npm. Remove it, or set cafile for a private certificate authority.',
        });
      } else if (key === 'registry' || /^@[^:]+:registry$/.test(key)) {
        // A value such as ${NPM_REGISTRY} is only known at install time.
        if (value === '' || value.startsWith('${') || /^https:\/\//i.test(value)) continue;
        // The URL is left out of the message because it can hold credentials.
        findings.push({
          ...position,
          message: `"${safeEvidenceLabel(key, 64)}" does not use an https:// URL. Use the HTTPS address of the registry.`,
        });
      }
    }
    if (findings.length > MAX_FINDINGS_PER_FILE) reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
    return findings.slice(0, MAX_FINDINGS_PER_FILE);
  },
});

export const supplyChainRules = Object.freeze([
  lifecycleScriptRule,
  gitUrlDependencyRule,
  npmrcStrictSslOffRule,
]);
