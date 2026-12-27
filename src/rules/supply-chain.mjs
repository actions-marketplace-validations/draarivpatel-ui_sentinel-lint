/**
 * Adapter: package supply-chain configuration.
 *
 * Parses JSON manifests with the position-preserving reader so findings point
 * directly at the offending value.
 */

import path from 'node:path';
import { defineRule } from '../rule-api.mjs';
import {
  JsonDocumentError,
  getEntries,
  getMember,
  parseJsonDocument,
  stringValue,
} from '../json-pos.mjs';
import { positionAt, reportFindingLimit, safeEvidenceLabel, splitAnyLines } from './helpers.mjs';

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

// The addresses that npm surely gives to git. Behind any other https address is an
// archive, whose "#..." is no commit, and "git@" with any other host is a folder. The
// name of an owner has no dot, so "../lib" is none.
const GIT_ADDRESSES = [
  /^(?:git\+https|git\+ssh|ssh):\/\/[\w@.:-]+\/[^\s\\]+$/i,
  /^(?:git@(?:github\.com|gitlab\.com|bitbucket\.org):|https:\/\/(?:github\.com|gitlab\.com|bitbucket\.org)\/)[\w-]+\/[\w.-]+$/i,
  /^(?:(?:github|gitlab|bitbucket):)?[\w-]+\/[\w.-]+$/i,
];

/** True when a full commit names the code, so that a branch or tag that moves cannot change it. */
function isPinnedToCommit(spec) {
  // npm reads capital letters and "commit=..." as the name of a branch or tag.
  const [, source] = /^([^#]*)#[0-9a-f]{40}$/.exec(spec) ?? [];
  return source !== undefined && GIT_ADDRESSES.some((address) => address.test(source));
}

/**
 * True for a package folder inside the scanned repository, whose code is reviewed
 * like the rest. This scan has read its package.json, so it is no archive, no
 * folder that is skipped or excluded, and no link to another folder. Other forms
 * of the path are not resolved here.
 */
function isOwnFolder(spec, ctx) {
  const folder = spec.replace(/^file:/i, '');
  // The time to resolve a path grows faster than its length, and no real one is this long.
  if (folder.length > 1024 || !/^(?!\/)[\w@.+ /-]+$/.test(folder)) return false;
  return ctx.read(path.posix.join(path.posix.dirname(ctx.path), folder, 'package.json')) !== null;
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
        if (sourceKind === 'local file path' ? isOwnFolder(spec.trim(), ctx) : isPinnedToCommit(spec.trim())) continue;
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

const PIP_VALUE_OPTIONS = new Set([
  '-i', '--index-url', '--trusted-host', '-f', '--find-links',
  '-r', '--requirement', '-c', '--constraint', '--only-binary',
  '--no-binary', '--use-feature', '--use-deprecated', '--hash',
]);

function requirementTokens(lines) {
  const tokens = [];
  let token = null;
  let quote = null;
  let comment = false;
  for (let row = 0; row < lines.length; row += 1) {
    const line = lines[row];
    // pip joins the lines first. A comment behind some text also hides the lines joined to it, but a line that is
    // only a comment never goes on.
    const continued = line.endsWith('\\') && !/^\s*#/.test(line);
    let end = line.length;
    while (continued && line[end - 1] === '\\') end -= 1;
    for (let column = 0; column < end && !comment; column += 1) {
      let char = line[column];
      if (quote === null && char === '#' && (column === 0 || /\s/.test(line[column - 1]))) {
        comment = true;
        break;
      }
      if (quote === null && /\s/.test(char)) {
        if (token !== null) tokens.push(token);
        token = null;
        continue;
      }
      if (token === null) token = { value: '', line: row + 1, column: column + 1 };
      if (quote === null && char === '\\' && column + 1 < end) {
        // Outside of quotes a backslash only keeps the character after it.
        column += 1;
        char = line[column];
        token.value += char;
      } else if (char === quote) quote = null;
      else if (quote === null && (char === '"' || char === "'")) quote = char;
      else token.value += char;
    }
    if (!continued) {
      if (token !== null) tokens.push(token);
      tokens.push({ value: '\n' });
      token = null;
      quote = null;
      comment = false;
    }
  }
  if (token !== null) tokens.push(token);
  return tokens;
}

function* pipConfigOptions(lines) {
  let inSection = false;
  let pending = null;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (/^\s*[#;]/.test(line) || line.trim() === '') continue;
    // ConfigParser treats deeper indentation as a continuation of a value.
    const indent = line.length - line.trimStart().length;
    if (pending !== null && indent > pending.indent) {
      if (!pending.hasValue) {
        yield { ...pending, value: line.trim() };
        pending.hasValue = true;
      }
      continue;
    }
    pending = null;
    // ConfigParser ignores what stands behind the name of a section.
    if (/^\s*\[[^\]]+\]/.test(line)) {
      inSection = true;
      continue;
    }
    const entry = /^(\s*)([^:=\s]+)\s*[:=]\s*(.*)$/.exec(line);
    if (entry === null || !inSection) continue;
    const value = entry[3].trim();
    pending = {
      indent,
      key: entry[2].toLowerCase().replace(/_/g, '-').replace(/^--/, ''),
      line: index + 1,
      column: indent + 1,
      hasValue: value !== '',
    };
    if (pending.hasValue) yield { ...pending, value };
  }
}

export const pipExtraIndexUrlRule = defineRule({
  id: 'supply-chain/pip-extra-index-url',
  title: 'pip configuration uses extra-index-url, risking dependency confusion',
  category: 'supply-chain',
  severity: 'warning',
  cwe: 'CWE-427',
  owasp: [OWASP_INTEGRITY],
  precision: 'high',
  securitySeverity: '6.5',
  docsUrl: `${DOCS}supply-chainpip-extra-index-url`,
  rationale:
    'Configuring an extra package index makes pip search both the private and public indexes and pick the highest matching version. An attacker who registers the same package name on the public index with a higher version can achieve dependency confusion.',
  fix: 'Replace extra-index-url with a single --index-url (or index-url in pip.conf) that combines or proxies both indexes. If both indexes must stay configured, pin exact versions with hashes.',
  appliesTo: ['**/requirements*.txt', '**/pip.conf'],
  check(ctx) {
    const { lines, starts } = splitAnyLines(ctx.text);
    const findings = [];
    const message =
      'extra-index-url configures a second package index, risking dependency confusion. Use --index-url with a single index that serves both, or pin packages with hashes.';
    const report = (line, column) => {
      if (findings.length >= MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        return false;
      }
      // The URL is left out of the message because it can hold credentials.
      findings.push({ ...positionAt(ctx.text, starts[line - 1] + column - 1), message });
      return true;
    };

    if (ctx.file.name !== 'pip.conf') {
      const tokens = requirementTokens(lines);
      for (let index = 0; index < tokens.length; index += 1) {
        const token = tokens[index];
        if (PIP_VALUE_OPTIONS.has(token.value)) {
          if (tokens[index + 1]?.value !== '\n') index += 1;
          continue;
        }
        if (token.value.startsWith('--extra-index-url=') && token.value.length > '--extra-index-url='.length) {
          if (!report(token.line, token.column)) break;
        } else if (token.value === '--extra-index-url') {
          const value = tokens[index + 1]?.value;
          if (value && value !== '\n' && !value.startsWith('-')) {
            if (!report(token.line, token.column)) break;
            index += 1;
          }
        }
      }
      return findings;
    }

    for (const option of pipConfigOptions(lines)) {
      if (option.key === 'extra-index-url' && !report(option.line, option.column)) break;
    }
    return findings;
  },
});

/** The options with one of these names and their values. pip ignores them in a line that starts with a requirement. */
function* pipRequirementOptions(lines, names) {
  const tokens = requirementTokens(lines);
  let first = true;
  let optionLine = true;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.value === '\n') {
      first = true;
      continue;
    }
    if (first) optionLine = token.value.startsWith('-') && token.value !== '--';
    first = false;
    if (!optionLine) continue;
    // "--name=value", or "-ivalue" for a short name.
    const joined = names.find((name) => token.value.startsWith(name.startsWith('--') ? `${name}=` : name) && token.value !== name);
    if (joined !== undefined) {
      yield { ...token, value: token.value.slice(joined.startsWith('--') ? joined.length + 1 : joined.length) };
    } else if (PIP_VALUE_OPTIONS.has(token.value) || token.value === '--extra-index-url') {
      const next = tokens[index + 1];
      if (next === undefined || next.value === '\n') continue;
      if (names.includes(token.value)) yield { ...token, value: next.value };
      index += 1;
    }
  }
}

function isRemoteHttpIndex(value) {
  if (!/^http:\/\//i.test(value)) return false;
  let hostname;
  try {
    hostname = new URL(value).hostname;
  } catch {
    return false;
  }
  return !hostname.includes('${') && hostname !== 'localhost' && hostname !== 'localhost.' &&
    hostname !== '[::1]' && !/^127\.\d+\.\d+\.\d+$/.test(hostname);
}

export const pipHttpIndexUrlRule = defineRule({
  id: 'supply-chain/pip-http-index-url',
  title: 'pip package index uses plaintext HTTP',
  category: 'supply-chain',
  severity: 'warning',
  cwe: 'CWE-319',
  owasp: [OWASP_INTEGRITY],
  docsUrl: `${DOCS}supply-chainpip-http-index-url`,
  rationale: 'Plaintext HTTP leaves the package index connection open to on-path tampering.',
  fix: 'Use the HTTPS address of the package index.',
  appliesTo: ['**/requirements*.txt', '**/constraints*.txt', '**/pip.conf', '**/pip.ini'],
  check(ctx) {
    const { lines, starts } = splitAnyLines(ctx.text);
    const isConfig = ctx.file.name === 'pip.conf' || ctx.file.name === 'pip.ini';
    const options = isConfig ? pipConfigOptions(lines) : pipRequirementOptions(lines, ['--index-url', '-i']);
    const findings = [];
    for (const { key, value, line, column } of options) {
      if ((isConfig && key !== 'index-url') || !isRemoteHttpIndex(value)) continue;
      if (findings.length >= MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      // The URL can contain credentials.
      findings.push({ ...positionAt(ctx.text, starts[line - 1] + column - 1), message: 'pip index-url uses plaintext HTTP. Use the HTTPS address of the package index.' });
    }
    return findings;
  },
});

export const pipTrustedHostRule = defineRule({
  id: 'supply-chain/pip-trusted-host',
  title: 'pip configuration disables package host certificate verification',
  category: 'supply-chain',
  severity: 'error',
  cwe: 'CWE-295',
  owasp: [OWASP_INTEGRITY],
  precision: 'high',
  docsUrl: `${DOCS}supply-chainpip-trusted-host`,
  rationale:
    'A trusted-host option tells pip to trust a package host even without valid HTTPS, allowing package contents to be replaced on the network path.',
  fix:
    'Remove trusted-host and use HTTPS with a valid certificate. For a private certificate authority, configure pip cert instead.',
  appliesTo: ['**/requirements*.txt', '**/constraints*.txt', '**/pip.conf', '**/pip.ini'],
  check(ctx) {
    const { lines, starts } = splitAnyLines(ctx.text);
    const isConfig = ctx.file.name === 'pip.conf' || ctx.file.name === 'pip.ini';
    const options = isConfig ? pipConfigOptions(lines) : pipRequirementOptions(lines, ['--trusted-host']);
    const findings = [];
    for (const { key, value, line, column } of options) {
      if (value === '' || (isConfig && key !== 'trusted-host')) continue;
      if (findings.length >= MAX_FINDINGS_PER_FILE) {
        reportFindingLimit(ctx, MAX_FINDINGS_PER_FILE);
        break;
      }
      findings.push({
        ...positionAt(ctx.text, starts[line - 1] + column - 1),
        message: 'trusted-host disables certificate verification for a package host. Remove it and configure cert for a private certificate authority.',
      });
    }
    return findings;
  },
});

export const supplyChainRules = Object.freeze([
  lifecycleScriptRule,
  gitUrlDependencyRule,
  npmrcStrictSslOffRule,
  pipExtraIndexUrlRule,
  pipHttpIndexUrlRule,
  pipTrustedHostRule,
]);
