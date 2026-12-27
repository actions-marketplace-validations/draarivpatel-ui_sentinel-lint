/**
 * Read only tools of the MCP server. Everything here is a pure query over the
 * scan engine: nothing is written, no plugin module is ever loaded, and a
 * project configuration can narrow but never silently widen a scan.
 */

import { promises as fs } from 'node:fs';
import path from 'node:path';
import { changedSince, filterChanged } from './changed.mjs';
import { CONFIG_FILE, DEFAULT_CONFIG, isPlainObject, parseConfigText, validateConfig } from './config.mjs';
import { scan } from './engine.mjs';
import { explainRule } from './explain.mjs';
import { formatFixDiff, planFixes } from './fix.mjs';
import { formatAgent } from './reporters/agent.mjs';
import { loadBuiltinRules } from './rules/index.mjs';
import { singleLine } from './text.mjs';
import { VERSION } from './version.mjs';

/** Characters that a person does not see, but an agent reads, written out. */
function showHidden(value) {
  return value.replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, (char) => `\\u{${char.codePointAt(0).toString(16)}}`);
}

/** Longest text one tool answer may carry; larger output is an explicit error. */
const MAX_TOOL_TEXT = 256 * 1024;
const MAX_CONFIG_BYTES = 1024 * 1024;

const ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

const SINCE = Object.freeze({
  type: 'string',
  description: 'With changedOnly: compare with this revision instead of HEAD. Pass the commit id an earlier answer named, so that work committed since then is still reported',
});

export const TOOLS = Object.freeze([
  {
    name: 'scan',
    description:
      'Scan a path inside the server root with sentinel-lint and return the agent format report. Read only: writes nothing and never loads repository plugin code.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Path inside the server root, default the root itself' },
        changedOnly: {
          type: 'boolean',
          description: 'Report only findings in files changed against HEAD, plus staged and untracked files',
        },
        since: SINCE,
        severity: {
          type: 'string',
          enum: ['info', 'warning', 'error', 'critical'],
          description: 'Fail threshold the verdict answers, default warning',
        },
      },
      additionalProperties: false,
    },
    annotations: ANNOTATIONS,
  },
  {
    name: 'explain_rule',
    description: 'Explain one built in sentinel-lint rule as plain text, with its default severity and ignore comment.',
    inputSchema: {
      type: 'object',
      properties: {
        ruleId: { type: 'string', description: 'Rule id, for example actions/script-injection' },
      },
      required: ['ruleId'],
      additionalProperties: false,
    },
    annotations: ANNOTATIONS,
  },
  {
    name: 'list_rules',
    description: 'List the built in sentinel-lint rules with id, severity and title.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: ANNOTATIONS,
  },
  {
    name: 'preview_fix',
    description:
      'Preview the changes sentinel-lint --fix would make to workflow script injection findings, as a diff. Never writes anything.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Path inside the server root, default the root itself' },
        changedOnly: { type: 'boolean', description: 'Restrict the preview to files changed against HEAD' },
        since: SINCE,
      },
      additionalProperties: false,
    },
    annotations: ANNOTATIONS,
  },
]);

export class ToolArgumentsError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ToolArgumentsError';
  }
}

function checkKeys(args, allowed) {
  for (const key of Object.keys(args)) {
    if (!allowed.includes(key)) throw new ToolArgumentsError(`unknown argument "${key}"`);
  }
}

function optionalBoolean(args, key) {
  if (args[key] === undefined) return false;
  if (typeof args[key] !== 'boolean') throw new ToolArgumentsError(`"${key}" must be a boolean`);
  return args[key];
}

function changedArguments(args) {
  const changedOnly = optionalBoolean(args, 'changedOnly');
  if (args.since === undefined) return { changedOnly };
  if (typeof args.since !== 'string' || args.since.length === 0) {
    throw new ToolArgumentsError('"since" must be a non-empty string');
  }
  if (!changedOnly) throw new ToolArgumentsError('"since" needs "changedOnly": true');
  return { changedOnly, since: args.since };
}

function optionalPath(args) {
  if (args.path === undefined) return '.';
  if (typeof args.path !== 'string' || args.path.length === 0) {
    throw new ToolArgumentsError('"path" must be a non-empty string');
  }
  return args.path;
}

/**
 * Validate the arguments of one tool call exactly. Throws ToolArgumentsError
 * for anything that does not match the schema.
 * @returns {object} The normalized arguments.
 */
export function validateToolArguments(name, args) {
  if (!isPlainObject(args)) throw new ToolArgumentsError('tool arguments must be an object');
  if (name === 'scan') {
    checkKeys(args, ['path', 'changedOnly', 'since', 'severity']);
    const severity = args.severity;
    if (severity !== undefined && !['info', 'warning', 'error', 'critical'].includes(severity)) {
      throw new ToolArgumentsError('"severity" must be one of info, warning, error, critical');
    }
    return { path: optionalPath(args), ...changedArguments(args), severity };
  }
  if (name === 'preview_fix') {
    checkKeys(args, ['path', 'changedOnly', 'since']);
    return { path: optionalPath(args), ...changedArguments(args) };
  }
  if (name === 'list_rules') {
    checkKeys(args, []);
    return {};
  }
  if (name === 'explain_rule') {
    checkKeys(args, ['ruleId']);
    if (typeof args.ruleId !== 'string' || args.ruleId.length === 0) {
      throw new ToolArgumentsError('"ruleId" must be a non-empty string');
    }
    return { ruleId: args.ruleId };
  }
  throw new ToolArgumentsError(`unknown tool "${name}"`);
}

/**
 * Resolve a caller path inside the canonical root. First the lexical join is
 * checked, then the real path, so neither `..` nor a link can escape.
 * @returns {Promise<{target: string, folder: string, stat: object}>}
 */
async function resolveInside(root, callerPath) {
  const lexical = path.resolve(root, callerPath);
  const relative = path.relative(root, lexical);
  if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new Error(`path "${callerPath}" leaves the server root`);
  }
  let real;
  try {
    real = await fs.realpath(lexical);
  } catch {
    throw new Error(`path not found inside the server root: ${callerPath}`);
  }
  const realRelative = path.relative(root, real);
  if (realRelative === '..' || realRelative.startsWith(`..${path.sep}`) || (path.isAbsolute(realRelative) && realRelative !== '')) {
    throw new Error(`path "${callerPath}" goes through a link that leaves the server root`);
  }
  const stat = await fs.stat(real);
  if (!stat.isDirectory() && !stat.isFile()) {
    throw new Error(`path "${callerPath}" is not a file or directory`);
  }
  return { target: real, folder: stat.isDirectory() ? real : path.dirname(real), stat };
}

/**
 * Read the scan folder's own configuration file, never following links and
 * never loading plugins. Returns the scan config plus a description of what
 * the project configuration changed, so no silent pass can fool the caller.
 */
async function safeConfig(folder) {
  const notes = [];
  let raw = null;
  const candidate = path.join(folder, CONFIG_FILE);
  let present = false;
  try {
    const stat = await fs.lstat(candidate);
    if (stat.isSymbolicLink()) throw new Error(`${CONFIG_FILE} is a symbolic link, which the server does not read`);
    if (!stat.isFile()) throw new Error(`${CONFIG_FILE} is not a regular file`);
    if (stat.size > MAX_CONFIG_BYTES) throw new Error(`${CONFIG_FILE} is larger than 1 MiB`);
    present = true;
    raw = parseConfigText(await fs.readFile(candidate, 'utf8'));
  } catch (error) {
    if (present || error.message.startsWith(CONFIG_FILE)) throw error;
    if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR') throw error;
  }

  const { config: validated } = validateConfig(raw ?? undefined);
  const config = {
    ...validated,
    plugins: [],
    trustedActionsLockEnforcement: false,
    maxFiles: Math.min(validated.maxFiles, DEFAULT_CONFIG.maxFiles),
    maxFileSize: Math.min(validated.maxFileSize, DEFAULT_CONFIG.maxFileSize),
  };

  if (present) {
    notes.push(`${CONFIG_FILE} is present in the scan folder and was applied`);
    const builtin = new Map(loadBuiltinRules().map((rule) => [rule.id, rule.severity]));
    const disabled = [];
    const changed = [];
    for (const [ruleId, value] of Object.entries(validated.rules)) {
      if (!builtin.has(ruleId)) continue;
      if (value === 'off') disabled.push(ruleId);
      else if (value !== builtin.get(ruleId)) changed.push(`${ruleId} to ${value}`);
    }
    if (disabled.length > 0) notes.push(`rules switched off by the project: ${disabled.sort().join(', ')}`);
    if (changed.length > 0) notes.push(`severities changed by the project: ${changed.sort().join(', ')}`);
    const trusted =
      validated.trustedActions.length + validated.trustedNonRootImages.length + validated.trustedArtifactOnlyScratchStages.length;
    if (validated.include.length > 0 || validated.exclude.length > 0 || trusted > 0) {
      notes.push(
        `project narrowing: ${validated.include.length} include, ${validated.exclude.length} exclude, ${trusted} trust entries`,
      );
    }
    if (Array.isArray(validated.plugins) && validated.plugins.length > 0) {
      notes.push(`the project names ${validated.plugins.length} plugin(s)`);
    }
    notes.push(`project failOn: ${validated.failOn}`);
    if (validated.maxFiles < DEFAULT_CONFIG.maxFiles) notes.push(`project maxFiles lowered to ${validated.maxFiles}`);
    if (validated.maxFileSize < DEFAULT_CONFIG.maxFileSize) {
      notes.push(`project maxFileSize lowered to ${validated.maxFileSize}`);
    }
    if (validated.trustedActionsLockEnforcement === true) {
      notes.push('the project enables trustedActionsLockEnforcement; this server keeps it off');
    }
  }
  notes.push('plugins are never loaded by this server');
  return { config, notes, present };
}

function text(textValue, isError = false) {
  return { content: [{ type: 'text', text: textValue }], ...(isError ? { isError: true } : {}) };
}

function capText(textValue) {
  if (Buffer.byteLength(textValue, 'utf8') <= MAX_TOOL_TEXT) return textValue;
  throw new Error(`the result is larger than ${MAX_TOOL_TEXT / 1024} KiB; narrow the scan path or use changedOnly`);
}

async function scanInside(root, args, { preview = false } = {}) {
  const { target, folder, stat } = await resolveInside(root, args.path);
  // The scan uses the real path, but --fix refuses a file named through a link.
  if (preview && stat.isFile() && (await fs.lstat(path.resolve(root, args.path))).isSymbolicLink()) {
    throw new Error('cannot preview a fix through a symbolic link to a file; name the file directly');
  }
  const { config, notes } = await safeConfig(folder);
  const threshold = args.severity ?? config.failOn ?? DEFAULT_CONFIG.failOn;
  notes.unshift(`fail threshold: ${threshold}`);
  let result = await scan({ root: target, config, rules: loadBuiltinRules(), pinned: true });
  if (args.changedOnly === true) {
    const { commit, files } = await changedSince(target, args.since ?? 'HEAD');
    result = filterChanged(result, files);
    notes.push(`only files changed against commit ${commit} (plus staged and untracked files) are reported; to check again after a commit, pass this id as "since"`);
  }
  return { result, notes, config, threshold };
}

function headerLines(notes) {
  return notes.map((note) => `server note: ${singleLine(note)}`).join('\n');
}

/**
 * Execute one validated tool call.
 * @param {string} root Canonical server root.
 * @param {string} name Tool name.
 * @param {object} args Validated arguments.
 * @returns {Promise<object>} A tools/call result object.
 */
export async function callTool(root, name, args) {
  try {
    if (name === 'list_rules') {
      const lines = loadBuiltinRules().map((rule) => `${rule.severity.padEnd(8)} ${rule.id.padEnd(44)} ${rule.title}`);
      return text(`built in rules:\n${lines.join('\n')}\n`);
    }
    if (name === 'explain_rule') {
      return text(await explainRule(args.ruleId));
    }
    if (name === 'scan') {
      const { result, notes, threshold } = await scanInside(root, args);
      const report = formatAgent(result, { version: VERSION, failOn: threshold, recheck: false });
      return text(capText(`${headerLines(notes)}\n\n${report}`));
    }
    if (name === 'preview_fix') {
      const { result, notes, config } = await scanInside(root, args, { preview: true });
      const plan = planFixes(result, { maxFileSize: config.maxFileSize });
      const diff = formatFixDiff(plan.files);
      const parts = [headerLines(notes)];
      parts.push('this is a preview only; nothing was written');
      if ((result.incomplete ?? []).length > 0) {
        parts.push('the scan is incomplete, so findings and fixes may be missing');
      }
      if (result.summary.suppressed > 0) {
        parts.push(`${result.summary.suppressed} finding(s) left out because of sentinel-ignore comments in the scanned files`);
      }
      if (plan.skipped.length > 0) parts.push(`${plan.skipped.length} finding(s) cannot be fixed automatically`);
      parts.push(diff.length > 0 ? showHidden(diff) : 'no automatically fixable findings');
      return text(capText(parts.join('\n')));
    }
    throw new ToolArgumentsError(`unknown tool "${name}"`);
  } catch (error) {
    if (error instanceof ToolArgumentsError) throw error;
    // Tool execution failures are content, never a stack trace.
    const detail = singleLine(error && error.message ? error.message : error).replaceAll(root, '<server root>');
    const closest = (error?.suggestions ?? []).length > 0 ? `; closest known ids: ${error.suggestions.join(', ')}` : '';
    return text(`error: ${showHidden(detail).slice(0, 500)}${closest}`, true);
  }
}
