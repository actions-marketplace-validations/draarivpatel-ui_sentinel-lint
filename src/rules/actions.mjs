/**
 * Adapter: GitHub Actions workflow files.
 *
 * Every rule here works on the shared workflow model, which reads YAML and
 * GitHub expressions once. A rule compares keys, values and context paths and
 * never the way they were spelled. The reader keeps going after a syntax
 * error, so a partially malformed workflow is still checked.
 */

import { defineRule } from '../rule-api.mjs';
import { analyzeShellTaint } from './expression-taint.mjs';
import { analyzeCmdTaint, startsWithDelayedExpansion } from './cmd-taint.mjs';
import { describeExpression, findExpressions, isFixedPath, joinSources, isUntrustedObject, isUntrustedPath } from './expressions.mjs';
import { reportFindingLimit } from './helpers.mjs';
import { judgeScript } from './input-sources.mjs';
import { analyzePowerShellTaint } from './powershell-taint.mjs';
import { collectShellUnits, scriptLines } from './run-script.mjs';
import { mapEntries, resolveNode, scalarNode as yamlScalarNode, scalarOffset } from './yaml-reader.mjs';
import { followOutputs } from './workflow-outputs.mjs';
import { describeScript, readWorkflow, reportWorkflowDiagnostics, shellScope, sourcePositionAt, startsWithNoclobber } from './workflow-steps.mjs';

const WORKFLOW_GLOBS = [
  '.github/workflows/*.yml',
  '.github/workflows/*.yaml',
  // Without a slash a glob matches in every directory.
  'action.yml',
  'action.yaml',
];
const REPOSITORY_WORKFLOW_GLOBS = ['.github/workflows/*.yml', '.github/workflows/*.yaml'];
const DOCS = 'docs/rules.md#';

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function leadingIndent(line) {
  const match = /^[ \t]*/.exec(line);
  return match === null ? 0 : match[0].length;
}

function workflowLines(text) {
  return String(text).split('\n').map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

function isCommentLine(line) {
  return /^\s*#/.test(line);
}

/**
 * Source line ranges of every `run:` script. An alias reports the lines of the
 * anchored script it stands for.
 */
export function collectRunBlocks(input) {
  const { runs, yaml } = readWorkflow(input);
  return runs.map(({ entry, node, alias }) => ({
    startLine: yaml.position(alias ? node.start : entry.key.start).line,
    endLine: yaml.position(node.end).line,
  }));
}

/**
 * True when a GitHub expression reads input that an outside contributor can
 * control. These values must never be interpolated into a shell script.
 */
export function isUntrustedExpression(expression) {
  return describeExpression(expression).untrusted;
}

/**
 * Every script in the file with the env scope it runs in. A script that is
 * reached through several aliases is listed once per step.
 */
function scriptsOf(model) {
  const scripts = [];
  const owned = new Set();
  for (const step of model.steps) {
    for (const node of step.runNodes) {
      owned.add(node);
      scripts.push({ node, step, scope: step.scope });
    }
  }
  for (const run of model.runs) {
    if (!owned.has(run.node)) scripts.push({ node: run.node, step: null, scope: model.scope });
  }
  return scripts;
}

/**
 * Untrusted expressions of one script, without those in harmless comments.
 * Only those where the outsider has a say in the text that comes out.
 */
function untrustedExpressions(node, scope) {
  const found = describeScript(node, scope).filter((expression) => expression.described.reaches);
  if (found.length === 0) return found;
  node.lines ??= scriptLines(node.value);
  let cursor = 0;
  return found.filter((expression) => {
    while (cursor + 1 < node.lines.length && node.lines[cursor + 1].start <= expression.start) cursor += 1;
    // Text with a line break in it ends the comment and runs what follows.
    return !node.lines[cursor].comment || expression.described.multiline;
  });
}

/**
 * Add a finding, once for each place. A script that several steps share is
 * judged by the use that an outside contributor can reach.
 */
function addInjection(ctx, model, found, seen, offset, message, judge) {
  const known = seen.get(offset);
  if (known !== undefined && known.lesser !== true) return;
  const judged = judge();
  if (known !== undefined) {
    if (judged.lesser !== true) Object.assign(known, { lesser: false, note: undefined }, judged);
    return;
  }
  const finding = { ...model.yaml.position(offset), message, ...judged };
  seen.set(offset, finding);
  found.push(finding);
}

/** True when the text can only be true, false or a number, by the types of the inputs. */
function printsConstrainedInputs({ outsider, inputs, unknown }, constrained) {
  return !outsider && !unknown && inputs.length > 0 && inputs.every((name) => constrained.has(name));
}

const scriptInjection = defineRule({
  id: 'actions/script-injection',
  title: 'Untrusted GitHub context is interpolated into a shell script',
  category: 'actions',
  severity: 'critical',
  lesserSeverity: 'warning',
  cwe: 'CWE-94',
  docsUrl: DOCS + 'actionsscript-injection',
  rationale:
    'Pull request titles, issue bodies and commit messages are attacker controlled, and an input is as safe as the workflow that passes it. Interpolating them into run: before the shell runs turns data into commands, a well documented Actions injection class.',
  fix: 'Put the value in an env: variable and reference the shell variable ("$TITLE"), which the shell treats as data. Never place ${{ github.event... }} directly in run:.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const model = readWorkflow(ctx.text);
    reportWorkflowDiagnostics(ctx, model);
    const findings = [];
    const seen = new Map();
    const constrained = constrainedWorkflowInputs(model, ctx.path);
    for (const { node, step, scope } of scriptsOf(model)) {
      for (const found of untrustedExpressions(node, scope)) {
        if (printsConstrainedInputs(found.described, constrained)) continue;
        const expression = found.text.trim();
        const snippet = expression.length > 70 ? `${expression.slice(0, 70)}...` : expression;
        addInjection(ctx, model, findings, seen, scalarOffset(node, found.start),
          `Untrusted expression "\${{ ${snippet} }}" is interpolated directly into a shell script. Assign it to env: and use the shell variable instead.`,
          () => judgeScript(ctx, found.described, { node, script: node.value, scope, reader: readerOf(step) }));
      }
    }
    return findings;
  },
});

const githubScriptInjection = defineRule({
  id: 'actions/github-script-injection',
  title: 'Untrusted GitHub context is interpolated into an actions/github-script script',
  category: 'actions',
  severity: 'critical',
  cwe: 'CWE-94',
  owasp: ['A03:2021-Injection'],
  docsUrl: DOCS + 'actionsgithub-script-injection',
  rationale:
    'actions/github-script runs its script input as JavaScript. GitHub expands expressions before the action starts, so an attacker controlled title, body or branch name becomes part of the program and runs with the token of the job.',
  fix: 'Read the value at runtime from the event payload (context.payload.comment.body), or assign it to env: on the step and read it with process.env.NAME. Never place ${{ github.event... }} directly in script:.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const model = readWorkflow(ctx.text);
    reportWorkflowDiagnostics(ctx, model);
    const findings = [];
    const seen = new Map();
    const constrained = constrainedWorkflowInputs(model, ctx.path);
    for (const step of model.steps) {
      for (const node of step.githubScripts) {
        for (const found of describeScript(node, step.scope)) {
          if (!found.described.reaches || printsConstrainedInputs(found.described, constrained)) continue;
          const text = found.text.trim();
          const snippet = text.length > 70 ? `${text.slice(0, 70)}...` : text;
          addInjection(ctx, model, findings, seen, scalarOffset(node, found.start),
            `Untrusted expression "\${{ ${snippet} }}" is interpolated directly into JavaScript run by actions/github-script. Read it from context.payload, or assign it to env: and use process.env instead.`,
            () => judgeScript(ctx, found.described, { node, script: node.value, scope: step.scope, reader: 'javascript' }));
        }
      }
    }
    return findings;
  },
});

const MAX_ENV_EVIDENCE_PATHS = 64;

/**
 * Inputs whose declared workflow type cannot carry shell text. This is kept
 * narrow on purpose: booleans in repository workflows whose only triggers are
 * workflow_dispatch or workflow_call, and numbers only in a pure workflow_call
 * workflow. GitHub's "Workflow syntax for GitHub Actions" page says at
 * on.workflow_dispatch.inputs that every non-boolean dispatch input, number
 * included, is a string in the inputs context and that github.event.inputs is
 * all strings. Its on.workflow_call.inputs section says that a caller input's
 * data type must match the type in the called workflow, and the "Contexts
 * reference" page says workflow_call inputs can be strings, numbers or
 * Booleans. Choice is not treated as constrained because the public GitHub
 * documentation does not state that every dispatch path rejects values outside
 * its options.
 */
function constrainedWorkflowInputs(model, path) {
  const safe = new Set();
  if (!/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(path)) return safe;
  const control = model.control;
  const triggers = [...(control?.triggerNames ?? [])];
  if (triggers.length === 0 || triggers.some((name) => name !== 'workflow_dispatch' && name !== 'workflow_call')) return safe;
  const hasDispatch = triggers.includes('workflow_dispatch');
  const names = new Set([...(control.dispatchInputs?.keys() ?? []), ...(control.callInputs?.keys() ?? [])]);
  for (const name of names) {
    let constrained = false;
    let unsafe = false;
    for (const trigger of triggers) {
      const declarations = trigger === 'workflow_dispatch' ? control.dispatchInputs : control.callInputs;
      if (!declarations.has(name)) continue;
      const type = declarations.get(name);
      if (type === 'boolean' || (type === 'number' && trigger === 'workflow_call' && !hasDispatch)) constrained = true;
      else unsafe = true;
    }
    if (constrained && !unsafe) safe.add(name);
  }
  return safe;
}

function constrainedInputPath(path, constrained) {
  // Only the typed `inputs` context is constrained. `github.event` is the
  // triggering event payload. In a dispatch it is all strings, and in a
  // reusable workflow it belongs to the caller, so neither is the typed input.
  return path[0] === 'inputs' && path.length === 2 && constrained.has(path[1]);
}

/** True when every untrusted path behind an env value is one of the constrained inputs. */
function envOnlyReadsConstrainedInputs(entry, constrained, scope) {
  const paths = entry?.paths;
  if (!Array.isArray(paths) || paths.length === 0 || paths.length >= MAX_ENV_EVIDENCE_PATHS) return false;
  return paths.every((path) => {
    if (constrainedInputPath(path, constrained)) return true;
    // The output of a step is no input. A variable has the paths behind it in this list.
    if ((path[0] === 'steps' || path[0] === 'needs' || path[0] === 'github') && !isFixedPath(path)) return false;
    if (path[0] === 'env' && scope.get(path[1]) === undefined) return false;
    // A serialized object such as toJSON(github.event) is untrusted even when
    // the object path itself is too short for isUntrustedPath.
    return !isUntrustedPath(path) && !isUntrustedObject(path);
  });
}

/** True when no value behind this one can hold text that a shell reads as more than a word. */
const isConstrained = (value, constrained, scope) => printsConstrainedInputs(value, constrained) || envOnlyReadsConstrainedInputs(value, constrained, scope);

/** Where the text of an output or env write comes from, for a message. */
const originNote = (origin) => {
  const { label, root, way } = origin;
  if (origin.envWrite === true) return `The environment variable "${label.replace(/^env\./, '')}" can hold "\${{ ${root} }}", which ${way}.`;
  return `The output "${label}" holds "\${{ ${root} }}", which ${way}.`;
};

/** What goes wrong at one use in a PowerShell script. */
function powerShellMessage({ kind, consumer, sourceEnv, copied, copyName }) {
  const value = copied ? `PowerShell variable "${copyName}", a copy of step env variable "${sourceEnv}",` : `step env variable "${sourceEnv}"`;
  if (kind === 'command-word') {
    return copied
      ? `Tainted ${value} controls which command PowerShell runs. Replace it with a fixed command and validated arguments.`
      : `Tainted ${value} controls part of the shell command word even though command selection must not be attacker controlled. Replace it with a fixed command and validated arguments.`;
  }
  if (kind === 'shell-input') {
    return `Text from ${value.replace(/,$/, '')} goes to the standard input of ${consumer}, which runs it as code. Pass the value as an argument or read it from the environment in the code.`;
  }
  if (kind === 'interpreter-code') {
    return `Tainted ${value} is part of the code that ${consumer} gets on its command line. Quoting does not make that safe. Keep the code fixed and read ${sourceEnv} from the environment inside it.`;
  }
  return `Tainted ${value} is part of the text that ${consumer} runs as PowerShell code. Quoting does not make that safe. Keep the code fixed and use $env:${sourceEnv} in it as data.`;
}

/** GitHub runs a step without a shell setting in sh when the job has a container. */
function shellNameOf(step) {
  const { shell, reader, explicit } = shellScope(step);
  return reader !== 'posix' ? reader : shell ?? (explicit || step.inContainer ? 'sh' : 'bash');
}

/** The reader for the script of a step, or null when an expression has a say in the shell. */
const readerOf = (step) => (step === null || String(step.shell ?? step.jobShell ?? step.workflowShell ?? '').includes('${{') ? null : shellScope(step).reader);

/** True when cmd reads !NAME! from the first line on. */
const isDelayed = (step) => shellScope(step).reader === 'cmd' && startsWithDelayedExpansion(step.shell ?? step.jobShell ?? step.workflowShell);

const shellOf = (step) => ({ shell: shellNameOf(step), noclobber: startsWithNoclobber(step) });

/** Unsafe uses of these variables in a script of the step. */
function analyzeStep(step, script, names) {
  const taint = names.map((name) => ({ name, sourceEnv: name }));
  const { reader } = shellScope(step);
  if (reader === 'powershell') return analyzePowerShellTaint(script, taint);
  if (reader === 'cmd') return analyzeCmdTaint(script, taint, { delayed: isDelayed(step) });
  return analyzeShellTaint(script, taint, shellOf(step));
}

function cmdMessage({ kind, consumer, sourceEnv, copied, copyName }) {
  const value = copied ? `cmd variable "${copyName}" (a copy of step env variable "${sourceEnv}")` : `step env variable "${sourceEnv}"`;
  const advice = `Use shell: pwsh or bash and pass "${sourceEnv}" as data in that shell.`;
  if (kind === 'command-word') {
    return `Tainted ${value} chooses the command that cmd runs. Name the command in the script. ${advice}`;
  }
  if (kind === 'interpreter-code') {
    return `Tainted ${value} becomes part of the code that ${consumer} reads. Quoting in cmd cannot protect code passed to another parser. ${advice}`;
  }
  return `Tainted ${value} is expanded before ${consumer} parses the command line. Double quotes do not protect this expansion. ${advice}`;
}

/** Report outputs with untrusted text in the script of a step. What the script-injection rule reports is left out. */
function reportOutputs(ctx, model, step, scope, constrained, findings, seen) {
  for (const node of step.runNodes) {
    const direct = new Set(untrustedExpressions(node, step.scope).map((found) => found.start));
    for (const { start, described } of untrustedExpressions(node, scope)) {
      if (direct.has(start) || described.origin === undefined || isConstrained(described, constrained, scope)) continue;
      const { origin } = described;
      const offset = scalarOffset(node, start);
      const directMessage = origin.envWrite === true
        ? `Untrusted environment variable "${origin.envName ?? origin.label}" is interpolated directly into a shell script. ${originNote(origin)} This substitution happens before the shell runs, so quoting cannot make it safe. Use the quoted shell variable instead.`
        : `Untrusted output "${origin.label}" is interpolated directly into a shell script. ${originNote(origin)} Assign it to env: and use the quoted shell variable instead.`;
      addInjection(ctx, model, findings, seen, offset,
        directMessage,
        () => {
          const judged = judgeScript(ctx, described, { node, script: node.value, scope, reader: readerOf(step) });
          return { ...judged, related: [...origin.related, { file: ctx.path, ...model.yaml.position(offset), message: `unsafe use of "${origin.label}" evidence`, kind: 'actions/unsafe-use' }, ...(judged.related ?? [])] };
        });
    }
  }
}

const expressionDataflow = defineRule({
  id: 'actions/expression-dataflow',
  title: 'Untrusted step env data is expanded unsafely in a shell script',
  category: 'actions',
  severity: 'error',
  lesserSeverity: 'warning',
  cwe: 'CWE-94',
  owasp: ['A03:2021-Injection'],
  docsUrl: DOCS + 'actionsexpression-dataflow',
  rationale:
    'Assigning attacker controlled GitHub context to env is safe only while the shell keeps it as data. Unquoted expansion, command-position use, eval, source, shell -c and inline code such as python3 -c turn that data back into code inside the same step.',
  fix: 'Use the env variable only as a double-quoted data argument, or pass it to a non-shell API. Never use it as a command or feed it to eval, source, shell -c or inline code such as python3 -c.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const model = readWorkflow(ctx.text);
    reportWorkflowDiagnostics(ctx, model);
    const findings = [];
    const analyzed = new Map();
    const constrainedInputs = constrainedWorkflowInputs(model, ctx.path);
    const { scopes: outputScopes } = followOutputs(model, {
      file: ctx.path,
      isClean: (value, scope) => isConstrained(value, constrainedInputs, scope),
      shellOf,
      report: (code, message) => ctx.diagnostic?.(code, message),
    });
    const seenOutputs = new Map();

    for (const step of model.steps) {
      const scope = outputScopes.get(step) ?? step.scope;
      if (scope !== step.scope) reportOutputs(ctx, model, step, scope, constrainedInputs, findings, seenOutputs);
      if (step.run === null || step.duplicateRun || step.duplicateEnv) continue;
      const { reader } = shellScope(step);
      if (reader === null) continue;

      const tainted = [];
      const seenNames = new Set();
      const declared = new Set(step.env.map((entry) => entry.name.toLowerCase()));
      const addTainted = (entry, scoped) => {
        if (seenNames.has(entry.name) || scoped?.untrusted !== true) return;
        if (envOnlyReadsConstrainedInputs(scoped, constrainedInputs, scope)) return;
        seenNames.add(entry.name);
        tainted.push(entry);
      };
      for (const entry of step.env) addTainted(entry, scope.get(entry.name.toLowerCase()));
      for (const [name, value] of scope.writtenEnv ?? []) {
        if (declared.has(name)) continue;
        for (const spelling of value.spellings ?? [value.envName ?? name]) {
          addTainted({
            name: spelling,
            line: value.writeLine ?? step.startLine,
            column: value.writeColumn ?? 1,
            dynamic: true,
          }, value);
        }
      }
      if (tainted.length === 0) continue;
      const shellName = shellNameOf(step);
      // The same anchored script with the same env and shell gives the same answer.
      const noclobber = startsWithNoclobber(step);
      const key = `${step.run.node.start}|${shellName}|${noclobber}|${isDelayed(step)}|${tainted.map((entry) => `${entry.name}@${entry.line}:${entry.column}`).join('|')}`;
      // The output behind a value that is only untrusted because of it.
      const originOf = (sourceEnv) => (step.scope.get(sourceEnv.toLowerCase())?.untrusted ? undefined : scope.get(sourceEnv.toLowerCase())?.origin);
      const judge = (sourceEnv) => {
        const known = originOf(sourceEnv) === undefined ? step.scope : scope;
        const source = known.get(sourceEnv.toLowerCase());
        if (source === undefined) return {};
        return judgeScript(ctx, source, { node: step.run.node, script: step.run.text, scope: known, reader: readerOf(step) });
      };
      if (analyzed.has(key)) {
        // The values can still come from somewhere else in this job.
        for (const { finding, sourceEnv, related } of analyzed.get(key)) {
          if (finding.lesser !== true) continue;
          const judged = judge(sourceEnv);
          if (judged.lesser !== true) Object.assign(finding, { lesser: false, note: undefined }, judged, { related: [...related, ...(judged.related ?? [])] });
        }
        continue;
      }
      const reported = [];
      analyzed.set(key, reported);

      const source = step.run.source;
      const analysis = analyzeStep(step, step.run.text, tainted.map((entry) => entry.name));
      for (const diagnostic of analysis.diagnostics) {
        ctx.diagnostic?.(diagnostic.code, diagnostic.message);
      }
      if (analysis.events.length === 0) continue;

      const envByName = new Map(tainted.map((entry) => [entry.name, entry]));
      const groups = new Map();
      for (const event of analysis.events) {
        if (!groups.has(event.sourceEnv)) groups.set(event.sourceEnv, []);
        groups.get(event.sourceEnv).push(event);
      }

      const orderedGroups = [...groups.entries()].sort((left, right) => {
        const firstLeft = left[1][0];
        const firstRight = right[1][0];
        return firstLeft.start - firstRight.start || compareText(left[0], right[0]);
      });

      for (const [sourceEnv, events] of orderedGroups) {
        const env = envByName.get(sourceEnv);
        if (env === undefined) continue;
        events.sort((left, right) => left.start - right.start || left.end - right.end);
        const first = events[0];
        const position = sourcePositionAt(source, first.start);
        const endPosition = sourcePositionAt(source, first.end);
        const copiedName = first.copied ? first.copyName ?? first.variableName : null;
        const origin = originOf(sourceEnv);
        let message;
        if (reader === 'powershell') message = powerShellMessage(first);
        else if (reader === 'cmd') message = cmdMessage(first);
        else if (first.kind === 'interpreter-option') {
          const text = first.copied ? `shell variable "${copiedName}", a copy of step env variable "${sourceEnv}",` : `step env variable "${sourceEnv}"`;
          if (/^(?:lua|perl|rscript)/.test(first.consumer)) {
            const [does, how] = first.consumer.startsWith('lua')
              ? ['runs the first argument behind its inline code as a script', 'os.getenv']
              : first.consumer.startsWith('perl')
                ? ['reads an argument behind its inline code as an option when it starts with a dash, and can run it as a command when it opens it as a file', '%ENV']
                : ['reads -e behind its inline code too, and then runs the next argument as code', 'Sys.getenv'];
            message = `${first.consumer} ${does}, and here that is ${text.replace(/,$/, '')}. Read the value with ${how} in the code instead.`;
          } else {
            message = `${first.consumer} can read ${text} as one of its own options, so text that starts with a dash can change what runs. Put -- in front of the value, or read it from the environment in the code.`;
          }
        } else if (first.kind === 'array-splitting') {
          message = `Bash can split text from step env variable "${sourceEnv}" into extra arguments and expand filename patterns when building "${copiedName}". Quoting the array here is too late. Quote the value in the assignment for one argument.`;
          if (first.canUseMapfile) message += ` For one argument per line in Bash 4 or later, use mapfile -t ${copiedName} <<< "$${sourceEnv}".`;
        } else if (first.kind === 'here-string') {
          const where = first.consumer === null ? 'the command' : first.consumer;
          message = `Text from step env variable "${sourceEnv}" is supplied to ${where} in a here-string. Check that the command and anything that reads its output treat the text as data.`;
        } else if (first.hereString) {
          message = /(?:^|\/)xargs$/.test(first.consumer)
            ? `xargs builds command arguments from the here-string containing step env variable "${sourceEnv}". Check which arguments the command accepts and keep untrusted text out of code.`
            : `${first.consumer} can run the here-string as code. Keep text from step env variable "${sourceEnv}" out of the script and pass it as an argument or in the environment.`;
        } else if (first.scriptFile !== undefined) {
          message = `Text from step env variable "${sourceEnv}" is written to ${first.scriptFile === null ? 'a script file' : `"${first.scriptFile}"`}, which the shell runs as code. Keep the script fixed and pass the value as an argument or in its environment.`;
        } else if (first.copied) {
          message = `Tainted shell variable "${copiedName}" is derived from step env variable "${sourceEnv}" and is expanded unsafely in this shell script. Quote the original env use as data or remove the copy into shell code.`;
        } else if (first.kind === 'command-word') {
          message = `Tainted step env variable "${sourceEnv}" controls part of the shell command word even though command selection must not be attacker controlled. Replace it with a fixed command and validated arguments.`;
        } else if (first.kind === 'redirection-target') {
          message = `Tainted step env variable "${sourceEnv}" is used as a shell redirection target, so attacker-controlled text can choose or alter an output path. Validate the path or replace it with a fixed location.`;
        } else if (first.kind === 'test-expansion') {
          message = `Tainted step env variable "${sourceEnv}" is expanded in a shell test construct or in arithmetic where attacker controlled text becomes a pattern, a regular expression, an arithmetic operand or a variable name. Validate the format or compare against fixed literals instead.`;
        } else if (first.kind === 'prompt-expansion') {
          message = `Tainted step env variable "${sourceEnv}" is expanded with @P, which runs the commands in the value even inside quotes. Use "$${sourceEnv}" as data instead.`;
        } else if (first.kind === 'shell-input') {
          message = `Text from step env variable "${sourceEnv}" is in the output of a command that ${first.consumer} runs as code. Quoting does not make that safe. Pass the value to the script as an argument or in its environment.`;
        } else if (first.consumer === 'trap') {
          message = `Tainted step env variable "${sourceEnv}" is part of the command that trap runs later. Quoting does not make that safe. Put the trap command in single quotes and "$${sourceEnv}" inside it.`;
        } else if (first.kind === 'interpreter-code') {
          message = `Tainted step env variable "${sourceEnv}" is part of the code that ${first.consumer} gets on its command line. Quoting does not make that safe. Keep the code fixed and read ${sourceEnv} from the environment inside it.`;
        } else if (first.kind === 'dangerous-consumer' || first.kind === 'shell-fed-heredoc') {
          message = `Tainted step env variable "${sourceEnv}" is passed to eval, source or a shell -c command. Quoting does not make that safe because the consumer interprets the value as code.`;
        } else {
          const assignedFrom = origin === undefined ? 'an untrusted GitHub event expression' : origin.envWrite === true ? 'an untrusted GITHUB_ENV write' : 'an untrusted output';
          message = `Tainted step env variable "${sourceEnv}" assigned from ${assignedFrom} is expanded without double quotes in this shell script. Word splitting and globbing can alter command arguments or paths, so use "$${sourceEnv}" as data or pass it to a non-shell API.`;
        }

        if (origin !== undefined) message += ` ${originNote(origin)}`;

        const judged = judge(sourceEnv);
        const related = [...(origin?.related ?? [])];
        if (env.dynamic === true) {
          if (!related.some((entry) => entry.kind === 'actions/env-write')) {
            related.push({
              file: ctx.path,
              line: env.line,
              column: env.column,
              message: `environment variable "${sourceEnv}" written to GITHUB_ENV`,
              kind: 'actions/env-write',
            });
          }
        } else {
          related.push({
            file: ctx.path,
            line: env.line,
            column: env.column,
            message: 'step env assignment evidence',
            kind: 'actions/env-assignment',
          });
        }
        const copyEvent = events.find((event) => event.copied && event.copyStart !== null);
        if (copyEvent !== undefined) {
          const copyPosition = sourcePositionAt(source, copyEvent.copyStart);
          related.push({
            file: ctx.path,
            line: copyPosition.line,
            column: copyPosition.column,
            message: `copied shell variable "${copyEvent.copyName ?? copyEvent.variableName}" assignment evidence`,
            kind: 'actions/copy-assignment',
          });
        }
        const shownEvents = events.slice(0, 4);
        const omittedUses = events.length - shownEvents.length;
        if (omittedUses > 0) {
          message += ` ${omittedUses} additional unsafe use${omittedUses === 1 ? '' : 's'} omitted from related evidence.`;
        }
        for (const event of shownEvents) {
          const usePosition = sourcePositionAt(source, event.start);
          related.push({
            file: ctx.path,
            line: usePosition.line,
            column: usePosition.column,
            message: `unsafe use of "${event.variableName}" evidence`,
            kind: 'actions/unsafe-use',
          });
        }

        const finding = {
          line: position.line,
          column: position.column,
          endLine: endPosition.line,
          endColumn: endPosition.column,
          message,
          ...judged,
          related: [...related, ...(judged.related ?? [])],
        };
        findings.push(finding);
        // Another use of this anchored script cannot tell us what an unknown program does.
        if (first.kind === 'here-string' && first.consumer !== null) finding.lesser = true;
        else reported.push({ finding, sourceEnv, related });
      }
    }

    return findings;
  },
});

/** Read the action reference on one line, for example `- uses: owner/repo@ref`. */
export function parseUses(line) {
  const found = readWorkflow(line).uses[0];
  if (found === undefined) return null;
  return found.spec === null ? { spec: null, column: found.column, invalid: true } : { spec: found.spec, column: found.column };
}

export function isPinnedActionRef(ref) {
  return /^[0-9a-fA-F]{40}$/.test(ref);
}

const FIRST_PARTY_ACTION_OWNERS = new Set(['actions', 'github']);

function configuredTrustedActions(config) {
  if (config === null || typeof config !== 'object' || !Array.isArray(config.trustedActions)) return [];
  return config.trustedActions.map((entry) => String(entry).toLowerCase());
}

function isTrustedActionPath(pathPart, trustedActions) {
  const normalized = String(pathPart).toLowerCase();
  for (const trusted of trustedActions) {
    if (normalized === trusted || normalized.startsWith(`${trusted}/`)) return true;
  }
  return false;
}

const ACTIONS_LOCK_PATH = '.github/workflows/actions.lock';
const LOCKFILE_COMMIT_RE = /^(?:sha1-[0-9a-fA-F]{40}|sha256-[0-9a-fA-F]{64})$/;

function stripYamlComment(text) {
  let quote = null;
  let escaped = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote !== null) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (quote === '"' && char === '\\') {
        escaped = true;
        continue;
      }
      if (char === quote) {
        if (quote === "'" && text[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '#' && (index === 0 || /\s/.test(text[index - 1]))) {
      return text.slice(0, index);
    }
  }
  return text;
}

const YAML_DOUBLE_QUOTED_ESCAPES = new Map([
  ['0', '\u0000'],
  ['a', '\u0007'],
  ['b', '\b'],
  ['t', '\t'],
  ['n', '\n'],
  ['v', '\v'],
  ['f', '\f'],
  ['r', '\r'],
  ['e', '\u001b'],
  [' ', ' '],
  ['"', '"'],
  ['/', '/'],
  ['\\', '\\'],
  ['N', '\u0085'],
  ['_', '\u00a0'],
  ['L', '\u2028'],
  ['P', '\u2029'],
]);

function isInvalidYamlRawCodePoint(codePoint) {
  if (codePoint === 0x09) return false;
  if (codePoint < 0x20 || codePoint === 0x7f) return true;
  if (codePoint >= 0xd800 && codePoint <= 0xdfff) return true;
  if (codePoint === 0xfffe || codePoint === 0xffff) return true;
  return codePoint >= 0x80 && codePoint <= 0x9f && codePoint !== 0x85;
}

function decodeYamlDoubleQuoted(value) {
  if (value.length < 2 || value[0] !== '"' || value[value.length - 1] !== '"') return null;
  const end = value.length - 1;
  let decoded = '';
  for (let index = 1; index < end;) {
    const rawCodePoint = value.codePointAt(index);
    const rawChar = String.fromCodePoint(rawCodePoint);
    if (rawChar !== '\\') {
      if (rawChar === '"' || isInvalidYamlRawCodePoint(rawCodePoint)) return null;
      decoded += rawChar;
      index += rawCodePoint > 0xffff ? 2 : 1;
      continue;
    }

    index += 1;
    if (index >= end) return null;
    const escape = value[index];
    const simple = YAML_DOUBLE_QUOTED_ESCAPES.get(escape);
    if (simple !== undefined) {
      decoded += simple;
      index += 1;
      continue;
    }

    const width = escape === 'x' ? 2 : escape === 'u' ? 4 : escape === 'U' ? 8 : 0;
    if (width === 0 || index + width >= end) return null;
    const digits = value.slice(index + 1, index + 1 + width);
    if (!/^[0-9a-fA-F]+$/.test(digits)) return null;
    const codePoint = Number.parseInt(digits, 16);
    if (codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) return null;
    decoded += String.fromCodePoint(codePoint);
    index += width + 1;
  }
  return decoded;
}

function decodeYamlSingleQuoted(value) {
  if (value.length < 2 || value[0] !== "'" || value[value.length - 1] !== "'") return null;
  const end = value.length - 1;
  let decoded = '';
  for (let index = 1; index < end;) {
    const rawCodePoint = value.codePointAt(index);
    const rawChar = String.fromCodePoint(rawCodePoint);
    if (rawChar === "'") {
      if (index + 1 >= end || value[index + 1] !== "'") return null;
      decoded += "'";
      index += 2;
      continue;
    }
    if (isInvalidYamlRawCodePoint(rawCodePoint)) return null;
    decoded += rawChar;
    index += rawCodePoint > 0xffff ? 2 : 1;
  }
  return decoded;
}

function yamlScalar(raw) {
  const value = stripYamlComment(String(raw)).trim();
  if (value.length >= 2 && value[0] === "'" && value[value.length - 1] === "'") {
    return decodeYamlSingleQuoted(value);
  }
  if (value.length >= 2 && value[0] === '"' && value[value.length - 1] === '"') {
    return decodeYamlDoubleQuoted(value);
  }
  if (value[0] === "'" || value[0] === '"') return null;
  return value;
}

function typedYamlScalar(raw) {
  const value = stripYamlComment(String(raw)).trim();
  if (value.length === 0) return { kind: 'null', value: null };
  if (value[0] === "'" || value[0] === '"') {
    const decoded = yamlScalar(value);
    return decoded === null ? null : { kind: 'string', value: decoded };
  }
  if (/^(?:null|Null|NULL|~)$/.test(value)) return { kind: 'null', value: null };
  if (/^(?:true|True|TRUE|false|False|FALSE)$/.test(value)) {
    return { kind: 'boolean', value: value.toLowerCase() === 'true' };
  }
  if (/^[-+]?[0-9]+$/.test(value)) return { kind: 'number', value: Number(value) };
  if (/^0o[0-7]+$/.test(value)) return { kind: 'number', value: Number.parseInt(value.slice(2), 8) };
  if (/^0x[0-9a-fA-F]+$/.test(value)) return { kind: 'number', value: Number.parseInt(value.slice(2), 16) };
  if (/^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$/.test(value)) {
    return { kind: 'float', value: Number(value) };
  }
  if (/^[-+]?\.(?:inf|Inf|INF)$/.test(value)) {
    return { kind: 'float', value: value.startsWith('-') ? -Infinity : Infinity };
  }
  if (/^\.(?:nan|NaN|NAN)$/.test(value)) return { kind: 'float', value: NaN };
  return { kind: 'string', value };
}

function splitYamlMappingContent(content) {
  let quote = null;
  let escaped = false;
  for (let index = 0; index < content.length; index += 1) {
    const char = content[index];
    if (quote !== null) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (quote === '"' && char === '\\') {
        escaped = true;
        continue;
      }
      if (char === quote) {
        if (quote === "'" && content[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === ':' && (index + 1 === content.length || /\s/.test(content[index + 1]))) {
      return { keyRaw: content.slice(0, index), rawValue: content.slice(index + 1) };
    }
  }
  return null;
}

function parseYamlFlowSequence(raw) {
  const value = String(raw).trim();
  if (!value.startsWith('[') || !value.endsWith(']')) return undefined;
  const inner = value.slice(1, -1).trim();
  const items = [];
  if (inner === '') return { type: 'seq', items };
  let start = 0;
  let quote = null;
  let escaped = false;
  for (let index = 0; index <= inner.length; index += 1) {
    const char = inner[index];
    const atEnd = index === inner.length;
    if (!atEnd && quote !== null) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (quote === '"' && char === '\\') {
        escaped = true;
        continue;
      }
      if (char === quote) {
        if (quote === "'" && inner[index + 1] === "'") {
          index += 1;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (!atEnd && (char === '"' || char === "'")) {
      quote = char;
      continue;
    }
    if (!atEnd && (char === '[' || char === ']' || char === '{' || char === '}')) return undefined;
    if (atEnd || char === ',') {
      const scalar = typedYamlScalar(inner.slice(start, index).trim());
      if (scalar === null) return undefined;
      items.push({ type: 'scalar', ...scalar });
      start = index + 1;
    }
  }
  return { type: 'seq', items };
}

function parseInlineYamlValue(raw) {
  const value = String(raw).trim();
  if (value === '{}') return { type: 'map', entries: new Map() };
  if (value.startsWith('[')) return parseYamlFlowSequence(value);
  if (value.startsWith('{') || value.startsWith('&') || value.startsWith('!') || value.startsWith('*')) return undefined;
  const scalar = typedYamlScalar(value);
  return scalar === null ? undefined : { type: 'scalar', ...scalar };
}

function isSequenceLine(content) {
  return content === '-' || /^-[ \t]+/.test(content);
}

function trimBlankEnd(text) {
  let end = text.length;
  while (end > 0 && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
  return text.slice(0, end);
}

function parseYamlSubset(text) {
  const lines = [];
  for (const rawLine of workflowLines(text)) {
    if (/^[ \t]*\t/.test(rawLine)) return null;
    const withoutComment = trimBlankEnd(stripYamlComment(rawLine));
    if (withoutComment.trim() === '') continue;
    const indent = leadingIndent(withoutComment);
    if (indent > 256) return null;
    lines.push({ indent, content: withoutComment.slice(indent) });
  }
  if (lines.length === 0) return null;

  let index = 0;

  function parseBlock(indent) {
    if (index >= lines.length || lines[index].indent !== indent) return undefined;
    return isSequenceLine(lines[index].content) ? parseSequence(indent) : parseMapping(indent);
  }

  function parseMapping(indent) {
    const entries = new Map();
    while (index < lines.length) {
      const line = lines[index];
      if (line.indent < indent) break;
      if (line.indent > indent || isSequenceLine(line.content)) return undefined;
      const mapping = splitYamlMappingContent(line.content);
      if (mapping === null) return undefined;
      const key = typedYamlScalar(mapping.keyRaw);
      if (key === null || key.kind !== 'string' || key.value === '' || entries.has(key.value)) return undefined;
      index += 1;
      let value;
      if (mapping.rawValue.trim() !== '') {
        value = parseInlineYamlValue(mapping.rawValue);
      } else if (index < lines.length && lines[index].indent > indent) {
        value = parseBlock(lines[index].indent);
      } else {
        value = { type: 'scalar', kind: 'null', value: null };
      }
      if (value === undefined) return undefined;
      entries.set(key.value, value);
    }
    return { type: 'map', entries };
  }

  function parseSequence(indent) {
    const items = [];
    while (index < lines.length) {
      const line = lines[index];
      if (line.indent < indent) break;
      if (line.indent > indent) return undefined;
      if (!isSequenceLine(line.content)) break;
      const rest = line.content === '-' ? '' : line.content.replace(/^-[ \t]+/, '');
      index += 1;
      let value;
      if (rest.trim() !== '') {
        value = parseInlineYamlValue(rest);
      } else if (index < lines.length && lines[index].indent > indent) {
        value = parseBlock(lines[index].indent);
      } else {
        value = { type: 'scalar', kind: 'null', value: null };
      }
      if (value === undefined) return undefined;
      items.push(value);
    }
    return { type: 'seq', items };
  }

  const root = parseBlock(lines[0].indent);
  if (root === undefined || index !== lines.length) return null;
  return root;
}

function canonicalActionKey(spec) {
  const at = spec.indexOf('@');
  const pathPart = at === -1 ? spec : spec.slice(0, at);
  const ref = at === -1 ? null : spec.slice(at + 1);
  const parts = pathPart.split('/');
  if (parts.length > 0) parts[0] = parts[0].toLowerCase();
  if (parts.length > 1) parts[1] = parts[1].toLowerCase();
  return `${parts.join('/')}${ref === null ? '' : `@${ref}`}`;
}

function parseLockPin(value) {
  if (typeof value !== 'string' || value.length === 0 || /[\s\u0000-\u001f\u007f]/u.test(value)) return null;
  const at = value.indexOf('@');
  if (at <= 0 || at === value.length - 1) return null;
  const repoPath = value.slice(0, at);
  const ref = value.slice(at + 1);
  const parts = repoPath.split('/');
  if (parts.length !== 2 || ref.includes(':')) return null;
  if (!/^[A-Za-z0-9_.-]+$/.test(parts[0]) || !/^[A-Za-z0-9_.-]+$/.test(parts[1])) return null;
  if (parts[0] === '.' || parts[0] === '..' || parts[1] === '.' || parts[1] === '..') return null;
  const owner = parts[0].toLowerCase();
  const repo = parts[1].toLowerCase();
  return { canonical: `${owner}/${repo}@${ref}`, ref };
}

function scalarNode(node, kind) {
  return node !== undefined && node !== null && node.type === 'scalar' && node.kind === kind ? node : null;
}

function stringNode(node) {
  const scalar = scalarNode(node, 'string');
  return scalar === null || scalar.value.length === 0 ? null : scalar.value;
}

function positiveIntegerNode(node) {
  const scalar = scalarNode(node, 'number');
  return scalar !== null && Number.isSafeInteger(scalar.value) && scalar.value > 0 ? scalar.value : null;
}

function isSafeLockWorkflowPath(filePath) {
  if (typeof filePath !== 'string' || filePath.length === 0 || filePath.startsWith('/')) return false;
  if (/[\u0000-\u001f\u007f\\:]/u.test(filePath)) return false;
  return !filePath.split('/').includes('..');
}

function isEligibleLockWorkflowPath(filePath) {
  return /^\.github\/workflows\/[^/]+\.(?:yml|yaml)$/.test(filePath);
}

function validAlgoHexCommit(value) {
  return LOCKFILE_COMMIT_RE.test(value);
}

function canonicalSequencePins(node) {
  if (node === undefined || node.type !== 'seq') return null;
  const pins = [];
  const seen = new Set();
  for (const item of node.items) {
    const value = stringNode(item);
    const pin = value === null ? null : parseLockPin(value);
    if (pin === null || seen.has(pin.canonical)) return null;
    seen.add(pin.canonical);
    pins.push(pin.canonical);
  }
  return pins;
}

function invalidActionsLock() {
  return { version: null, workflows: new Map(), dependencies: new Map(), valid: false };
}

export function parseActionsLock(text) {
  const invalid = invalidActionsLock();
  if (typeof text !== 'string' || text.length > 1024 * 1024) return invalid;
  let root;
  try {
    root = parseYamlSubset(text);
  } catch {
    return invalid;
  }
  if (root === null || root.type !== 'map') return invalid;

  for (const key of root.entries.keys()) {
    if (key !== 'version' && key !== 'workflows' && key !== 'dependencies') return invalid;
  }
  const version = stringNode(root.entries.get('version'));
  if (version !== 'v0.0.3') return invalid;

  const workflows = new Map();
  const workflowsNode = root.entries.get('workflows');
  if (workflowsNode !== undefined) {
    if (workflowsNode.type !== 'map') return invalid;
    for (const [workflowPath, listNode] of workflowsNode.entries) {
      if (!isSafeLockWorkflowPath(workflowPath)) return invalid;
      const pins = canonicalSequencePins(listNode);
      if (pins === null) return invalid;
      workflows.set(workflowPath, pins);
    }
  }

  const dependencies = new Map();
  const dependenciesNode = root.entries.get('dependencies');
  if (dependenciesNode !== undefined) {
    if (dependenciesNode.type !== 'map') return invalid;
    for (const [rawKey, actionNode] of dependenciesNode.entries) {
      const pin = parseLockPin(rawKey);
      if (pin === null || actionNode.type !== 'map' || dependencies.has(pin.canonical)) return invalid;
      const allowed = new Set(['hostname', 'ref', 'commit', 'owner_id', 'repo_id', 'uses']);
      for (const field of actionNode.entries.keys()) {
        if (!allowed.has(field)) return invalid;
      }
      const ref = stringNode(actionNode.entries.get('ref'));
      const commit = stringNode(actionNode.entries.get('commit'));
      const ownerId = positiveIntegerNode(actionNode.entries.get('owner_id'));
      const repoId = positiveIntegerNode(actionNode.entries.get('repo_id'));
      if (ref === null || commit === null || ownerId === null || repoId === null || !validAlgoHexCommit(commit)) return invalid;
      const hostnameNode = actionNode.entries.get('hostname');
      let hostname = null;
      if (hostnameNode !== undefined) {
        hostname = stringNode(hostnameNode);
        if (hostname === null || !/^(github\.com|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ghe\.com)$/.test(hostname)) return invalid;
      }
      const usesNode = actionNode.entries.get('uses');
      let uses = [];
      if (usesNode !== undefined) {
        uses = canonicalSequencePins(usesNode);
        if (uses === null) return invalid;
      }
      const fullSha = /^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(pin.ref);
      if (!fullSha && ref !== pin.ref) return invalid;
      if (fullSha) {
        const digest = commit.slice(commit.indexOf('-') + 1).toLowerCase();
        if (digest !== pin.ref.toLowerCase()) return invalid;
      }
      dependencies.set(pin.canonical, { ref, commit, ownerId, repoId, hostname, uses });
    }
  }

  for (const pins of workflows.values()) {
    for (const pin of pins) {
      if (!dependencies.has(pin)) return invalid;
    }
  }
  for (const action of dependencies.values()) {
    for (const pin of action.uses) {
      if (!dependencies.has(pin)) return invalid;
    }
  }

  const color = new Map();
  for (const start of dependencies.keys()) {
    if (color.get(start) === 2) continue;
    color.set(start, 1);
    const stack = [{ key: start, nextIndex: 0 }];
    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      const action = dependencies.get(frame.key);
      const uses = action === undefined ? [] : action.uses;
      if (frame.nextIndex >= uses.length) {
        color.set(frame.key, 2);
        stack.pop();
        continue;
      }
      const next = uses[frame.nextIndex];
      frame.nextIndex += 1;
      const nextColor = color.get(next);
      if (nextColor === 1) return invalid;
      if (nextColor === 2) continue;
      color.set(next, 1);
      stack.push({ key: next, nextIndex: 0 });
    }
  }

  return { version, workflows, dependencies, valid: true };
}

const actionsLockCache = new WeakMap();

function readActionsLock(ctx) {
  if (typeof ctx.read !== 'function') return null;
  let text = null;
  try {
    text = ctx.read(ACTIONS_LOCK_PATH);
  } catch {
    return null;
  }
  if (typeof text !== 'string') return null;
  const cacheKey = Array.isArray(ctx.files) ? ctx.files : null;
  if (cacheKey !== null) {
    const cached = actionsLockCache.get(cacheKey);
    if (cached !== undefined && cached.text === text) return cached.parsed;
  }
  const parsed = parseActionsLock(text);
  if (cacheKey !== null) actionsLockCache.set(cacheKey, { text, parsed });
  return parsed;
}

function isPinnedByActionsLock(spec, workflowPath, lock) {
  if (lock === null || lock.valid !== true || !isEligibleLockWorkflowPath(workflowPath)) return false;
  const key = canonicalActionKey(spec);
  const workflowEntries = lock.workflows.get(workflowPath);
  if (!Array.isArray(workflowEntries) || !workflowEntries.includes(key)) return false;
  const dependency = lock.dependencies.get(key);
  return dependency !== undefined && LOCKFILE_COMMIT_RE.test(dependency.commit ?? '');
}

// These workflows look at the tag that they are called with, and fail without one.
export const NEEDS_TAG = /^slsa-framework\/slsa-github-generator\//i;

export function assessUnpinnedActionReference(spec, workflowPath, config, lock) {
  if (spec.startsWith('./') || spec.startsWith('$/') || spec.startsWith('docker://')) return null;
  const at = spec.lastIndexOf('@');
  const pathPart = at === -1 ? spec : spec.slice(0, at);
  const owner = pathPart.split('/')[0].toLowerCase();
  if (FIRST_PARTY_ACTION_OWNERS.has(owner)) return null;
  if (isTrustedActionPath(pathPart, configuredTrustedActions(config))) return null;
  const ref = at === -1 ? null : spec.slice(at + 1);
  if (ref !== null && isPinnedActionRef(ref)) return null;
  if (isPinnedByActionsLock(spec, workflowPath, lock)) return null;
  return { ref, pathPart };
}

const unpinnedAction = defineRule({
  id: 'actions/unpinned-action',
  title: 'Third-party action is referenced by a mutable tag or branch',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-1357',
  docsUrl: DOCS + 'actionsunpinned-action',
  rationale:
    'A tag such as v4 or a branch such as main can be moved by the action owner, and a compromised release then runs in your workflow with your secrets. A full commit SHA freezes the reviewed code. First party actions, workspace local actions, self-repository actions and references pinned by a workflow lockfile are exempt.',
  fix: 'Pin the action to a full 40 character commit SHA and let a dependency bot update it deliberately.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const findings = [];
    const model = readWorkflow(ctx.text);
    const lock = ctx.config.trustedActionsLockEnforcement === true ? readActionsLock(ctx) : null;
    for (const { spec, line, column } of model.uses) {
      if (spec === null) {
        findings.push({
          line,
          column,
          message:
            'This uses value cannot be decoded safely, so it is treated as unpinned; write a literal action reference and pin it to a full 40 character commit SHA.',
        });
        continue;
      }
      const assessment = assessUnpinnedActionReference(spec, ctx.path, ctx.config, lock);
      if (assessment === null) continue;
      findings.push({
        line,
        column,
        message:
          assessment.ref === null
            ? `Third-party action "${spec}" has no version reference and is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.`
            : `Third-party action "${spec}" uses ref "${assessment.ref}" but is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.`,
      });
    }
    return findings;
  },
});

const writeAllPermissions = defineRule({
  id: 'actions/write-all-permissions',
  title: 'Workflow grants write-all token permissions',
  category: 'actions',
  severity: 'error',
  cwe: 'CWE-272',
  docsUrl: DOCS + 'actionswrite-all-permissions',
  rationale:
    'GITHUB_TOKEN with write-all lets any compromised step push code, publish packages, modify releases or edit issues. Most jobs only need read access to their own repository.',
  fix: 'Declare least privilege, for example permissions: { contents: read }, and grant write scopes only on the job that needs them.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    return readWorkflow(ctx.text)
      .permissions.filter((entry) => entry.value.toLowerCase() === 'write-all')
      .map((entry) => ({
        line: entry.line,
        column: entry.column,
        message:
          'This workflow grants the GITHUB_TOKEN write-all permissions. Declare the smallest read and write scopes each job needs.',
      }));
  },
});

export function hasPullRequestTarget(input) {
  return readWorkflow(input).triggers.length > 0;
}

function startsWithPath(path, prefix) {
  return prefix.every((segment, index) => path[index] === segment);
}

const PULL_REQUEST = ['github', 'event', 'pull_request'];

function isPullRequestHeadPath(path) {
  return (
    startsWithPath(path, ['github', 'head_ref']) ||
    (startsWithPath(path, [...PULL_REQUEST, 'head']) && ['sha', 'ref'].includes(path[4])) ||
    startsWithPath(path, [...PULL_REQUEST, 'merge_commit_sha']) ||
    startsWithPath(path, [...PULL_REQUEST, 'number'])
  );
}

/**
 * Structurally collect checkout inputs that put pull request code into a
 * pull_request_target workflow. Inputs on any other action are not checkout
 * evidence, even when their names happen to be ref or repository.
 */
export function collectPullRequestTargetCheckoutEvidence(input) {
  const model = readWorkflow(input);
  if (model.triggers.length === 0) return [];
  const findings = [];
  for (const step of model.steps) {
    if (step.uses === null || step.uses.split('@')[0].toLowerCase() !== 'actions/checkout') continue;
    for (const input of step.with) {
      const inputName = input.name.toLowerCase();
      if (inputName !== 'ref' && inputName !== 'repository') continue;
      const paths = findExpressions(input.value).flatMap((found) => describeExpression(found.text, step.scope).paths);
      if (inputName === 'ref') {
        if (!paths.some(isPullRequestHeadPath) && !/\brefs\/pull\//.test(input.value)) continue;
        findings.push({
          line: input.valueLine,
          column: input.valueColumn,
          kind: 'head',
          message: 'pull_request_target runs with repository secrets, but this checkout uses the pull request head. Replace the trigger with pull_request, or isolate this checkout in an unprivileged workflow.',
        });
      } else if (paths.some((path) => startsWithPath(path, [...PULL_REQUEST, 'head']) && ['repo', 'user'].includes(path[4]))) {
        findings.push({
          line: input.valueLine,
          column: input.valueColumn,
          kind: 'repository',
          message: 'pull_request_target checks out the fork repository, so outside code can run with base repository secrets and a write scoped token.',
        });
      }
    }
  }
  return findings;
}

const pullRequestTargetCheckout = defineRule({
  id: 'actions/pull-request-target-checkout',
  title: 'pull_request_target workflow checks out untrusted pull request code',
  category: 'actions',
  severity: 'critical',
  cwe: 'CWE-829',
  docsUrl: DOCS + 'actionspull-request-target-checkout',
  rationale:
    'pull_request_target runs with the base repository secrets and a write scoped token. Checking out the pull request head, or the fork repository, lets outside code run in that privileged context, which is a full compromise path.',
  fix: 'Use the pull_request trigger for code that needs to build the contribution, or split a privileged commenting job from an unprivileged build job that never uses secrets.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    reportWorkflowDiagnostics(ctx, readWorkflow(ctx.text));
    return collectPullRequestTargetCheckoutEvidence(ctx.text).map((entry) => ({
      line: entry.line,
      column: entry.column,
      message: entry.message,
    }));
  },
});

/**
 * Workflow and job permission blocks that matter for token scope. An input
 * named permissions under a step does not count as a job permissions block.
 */
export function analyzeWorkflowPermissions(input) {
  const { topLevelPermissions, jobs } = readWorkflow(input);
  return { topLevelPermissions, jobs };
}

function firstContentLine(lines) {
  for (let index = 0; index < lines.length; index += 1) {
    if (lines[index].trim() === '' || isCommentLine(lines[index])) continue;
    return { line: index + 1, column: (/^[ \t]*/.exec(lines[index]) ?? [''])[0].length + 1 };
  }
  return { line: 1, column: 1 };
}

const missingPermissions = defineRule({
  id: 'actions/missing-permissions',
  title: 'Workflow job has no explicit GITHUB_TOKEN permissions',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-272',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: DOCS + 'actionsmissing-permissions',
  rationale:
    'When neither the workflow nor a job declares permissions, the job inherits repository dependent defaults that may include write scopes. Explicit permissions make the token contract reviewable and prevent silent widening when repository defaults change.',
  fix: 'Add a workflow level permissions block such as contents: read, or give every uncovered job the smallest permissions block it needs.',
  appliesTo: REPOSITORY_WORKFLOW_GLOBS,
  check(ctx) {
    const lines = workflowLines(ctx.text);
    const analysis = analyzeWorkflowPermissions(ctx.text);
    if (analysis.topLevelPermissions) return [];

    if (analysis.jobs.length === 0) {
      const first = firstContentLine(lines);
      return [
        {
          line: first.line,
          column: first.column,
          message:
            'This workflow declares no explicit permissions at workflow or job level. Add a least privilege permissions block instead of inheriting repository defaults.',
        },
      ];
    }

    return analysis.jobs
      .filter((job) => !job.hasPermissions)
      .map((job) => ({
        line: job.line,
        column: job.column,
        message: `Job "${job.name}" has no explicit permissions and no workflow level permissions block covers it. Declare least privilege for this job or the workflow.`,
      }));
  },
});

// The runner command files by every name a script can use for them: sh, bash,
// PowerShell, cmd and the github context.
const GITHUB_FILE_TARGET_RE =
  /\$\{?(?:env:)?GITHUB_(ENV|PATH)\b|%GITHUB_(ENV|PATH)%|\$\{\{\s*github\s*(?:\.\s*(env|path)|\[\s*'(env|path)'\s*\])\s*\}\}/i;

const envFileInjection = defineRule({
  id: 'actions/env-file-injection',
  title: 'Untrusted GitHub context is written to GITHUB_ENV or GITHUB_PATH',
  category: 'actions',
  severity: 'critical',
  lesserSeverity: 'warning',
  cwe: 'CWE-94',
  owasp: ['A03:2021-Injection'],
  docsUrl: DOCS + 'actionsenv-file-injection',
  rationale:
    'GITHUB_ENV and GITHUB_PATH are command files consumed by the runner. Writing pull request or issue controlled text there can poison later steps, alter executable resolution and bypass the shell variable separation that makes direct script interpolation safe.',
  fix: 'Do not write attacker controlled values to runner command files. Validate them against a strict allowlist first, or pass trusted data through ordinary step outputs and env variables.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const model = readWorkflow(ctx.text);
    reportWorkflowDiagnostics(ctx, model);
    const findings = [];
    const seen = new Map();
    const constrained = constrainedWorkflowInputs(model, ctx.path);

    for (const { node, step, scope } of scriptsOf(model)) {
      if (!GITHUB_FILE_TARGET_RE.test(node.value)) continue;
      const untrusted = untrustedExpressions(node, scope).filter((found) => !printsConstrainedInputs(found.described, constrained));
      if (untrusted.length === 0) continue;
      node.units ??= collectShellUnits(node.value, (text) => GITHUB_FILE_TARGET_RE.test(text));
      let cursor = 0;
      for (const unit of node.units) {
        while (cursor < untrusted.length && untrusted[cursor].start < unit.start) cursor += 1;
        const found = untrusted[cursor];
        if (found === undefined) break;
        if (found.start >= unit.end) continue;
        const target = GITHUB_FILE_TARGET_RE.exec(unit.text);
        if (target === null) continue;
        const name = target.slice(1).find((group) => group !== undefined).toUpperCase();
        const snippet = found.text.replace(/\s+/g, ' ').trim();
        // One finding stands for every value that this command writes.
        const written = [];
        for (let index = cursor; index < untrusted.length && untrusted[index].start < unit.end; index += 1) written.push(untrusted[index].described);
        addInjection(ctx, model, findings, seen, scalarOffset(node, found.start),
          `Untrusted expression "\${{ ${snippet} }}" is written to GITHUB_${name}. Runner command files must never receive pull request or issue controlled text.`,
          () => judgeScript(ctx, joinSources(written), { node, script: node.value, scope, reader: readerOf(step) }));
      }
    }

    const { envInjections } = followOutputs(model, {
      file: ctx.path,
      isClean: (value, scope) => isConstrained(value, constrained, scope),
      shellOf,
      // expression-dataflow reports the same reader diagnostics when it runs.
      report: () => {},
    });
    for (const { write, values, step, scope, offset } of envInjections) {
      const message = write.kind === 'block'
        ? 'Attacker controlled text that can contain line breaks is written to GITHUB_ENV through a variable in a block whose delimiter is fixed text. A matching line can end the block and add any other environment variable for later steps. Use a random delimiter or remove the line breaks before writing.'
        : 'Attacker controlled text that can contain line breaks is written to GITHUB_ENV through a variable as KEY=VALUE. Each new line can add any other environment variable for later steps. Use a random delimiter or remove the line breaks before writing.';
      addInjection(ctx, model, findings, seen, scalarOffset(step.run.node, offset), message,
        () => judgeScript(ctx, joinSources(values), { node: step.run.node, script: step.run.text, scope, reader: readerOf(step) }));
    }
    return findings;
  },
});

/** True when the whole image or its digest is an expression, so it can be pinned. */
function pinIsExpression(image) {
  const digest = image.lastIndexOf('@');
  return findExpressions(image).some(({ start, end }) => (start === 0 && end === image.length) || (digest !== -1 && end > digest));
}

const unpinnedContainerImage = defineRule({
  id: 'actions/unpinned-container-image',
  title: 'Workflow container image is not pinned to a SHA-256 digest',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-829',
  docsUrl: `${DOCS}actionsunpinned-container-image`,
  rationale: 'Job and service image tags can move to different code without a workflow change. A SHA-256 digest freezes the reviewed image.',
  fix: 'Pin the image to repository@sha256: followed by its full 64 hexadecimal character digest.',
  appliesTo: REPOSITORY_WORKFLOW_GLOBS,
  check(ctx) {
    const model = readWorkflow(ctx.text);
    reportWorkflowDiagnostics(ctx, model);
    const findings = [];
    const seenImages = new Set();
    const seenJobs = new Set();
    const seenJobMaps = new Set();
    const seenServices = new Set();
    const seenImageMaps = new Set();
    function image(node) {
      const scalar = yamlScalarNode(node);
      if (scalar === null || scalar.value.trim() === '' || seenImages.has(scalar)) return;
      seenImages.add(scalar);
      // Require the entire suffix: partial, wrong-algorithm and malformed pins
      // do not provide the immutable SHA-256 reference this rule promises.
      const reference = scalar.value.trim();
      if (/^[^@\s]+@sha256:[a-fA-F0-9]{64}$/.test(reference) || pinIsExpression(reference)) return;
      findings.push({
        ...model.yaml.position(node.kind === 'alias' ? node.start : scalarOffset(scalar, 0)),
        message: 'Container image is not pinned to a full SHA-256 digest. Use image@sha256: followed by 64 hexadecimal characters.',
      });
    }
    function imageMap(node) {
      const map = resolveNode(node);
      if (map?.kind !== 'map' || seenImageMaps.has(map)) return;
      seenImageMaps.add(map);
      for (const entry of mapEntries(map, 'image')) image(entry.value);
    }
    for (const root of model.yaml.documents) {
      for (const jobs of mapEntries(root, 'jobs')) {
        const map = resolveNode(jobs.value);
        if (map?.kind !== 'map' || seenJobMaps.has(map)) continue;
        seenJobMaps.add(map);
        for (const job of map.entries) {
          const body = resolveNode(job.value);
          if (body?.kind !== 'map' || seenJobs.has(body)) continue;
          seenJobs.add(body);
          for (const container of mapEntries(body, 'container')) {
            if (yamlScalarNode(container.value) !== null) image(container.value);
            else imageMap(container.value);
          }
          for (const services of mapEntries(body, 'services')) {
            const serviceMap = resolveNode(services.value);
            if (serviceMap?.kind !== 'map' || seenServices.has(serviceMap)) continue;
            seenServices.add(serviceMap);
            for (const service of serviceMap.entries) {
              imageMap(service.value);
            }
          }
        }
      }
    }
    return findings;
  },
});

const MAX_DOCKER_ACTION_FINDINGS = 100;

const unpinnedDockerAction = defineRule({
  id: 'actions/unpinned-docker-action',
  title: 'Docker action image is not pinned to a SHA-256 digest',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-829',
  owasp: ['A08:2021-Software and Data Integrity Failures'],
  docsUrl: `${DOCS}actionsunpinned-docker-action`,
  rationale: 'GitHub runs a uses: docker:// reference as an action. Image tags can move to different code without a workflow change, so a SHA-256 digest is needed to freeze the reviewed image.',
  fix: 'Pin the Docker action image to repository@sha256: followed by its full 64 hexadecimal character digest.',
  appliesTo: WORKFLOW_GLOBS,
  check(ctx) {
    const model = readWorkflow(ctx.text);
    reportWorkflowDiagnostics(ctx, model);
    const findings = [];
    for (const { spec, line, column } of model.uses) {
      if (spec === null || !spec.startsWith('docker://')) continue;
      const reference = spec.slice('docker://'.length).trim();
      if (/^[^@\s]+@sha256:[a-fA-F0-9]{64}$/.test(reference)) continue;
      if (findings.length >= MAX_DOCKER_ACTION_FINDINGS) {
        reportFindingLimit(ctx, MAX_DOCKER_ACTION_FINDINGS);
        return findings;
      }
      findings.push({
        line,
        column,
        message: 'Docker action image is not pinned to a full SHA-256 digest. Use docker://image@sha256: followed by 64 hexadecimal characters.',
      });
    }
    return findings;
  },
});

const PULL_REQUEST_TRIGGERS = new Set(['pull_request', 'pull_request_target']);

/** The pull request events that start a workflow. */
function pullRequestTriggers(model) {
  const found = new Set();
  const add = (node) => {
    const name = yamlScalarNode(node)?.value.trim().toLowerCase();
    if (PULL_REQUEST_TRIGGERS.has(name)) found.add(name);
  };
  for (const root of [...model.yaml.documents, ...model.yaml.strays]) {
    for (const entry of mapEntries(root, 'on')) {
      const value = resolveNode(entry.value);
      if (value?.kind === 'seq') value.items.forEach(add);
      else if (value?.kind === 'map') value.entries.forEach((trigger) => add(trigger.key));
      else add(entry.value);
    }
  }
  return found;
}

function findSelfHostedRunnerNodes(node) {
  const hits = [];
  const visited = new Set();
  const queue = [node];
  for (let index = 0; index < queue.length; index += 1) {
    const raw = queue[index];
    const value = resolveNode(raw);
    if (value === null || visited.has(value)) continue;
    visited.add(value);
    if (value.kind === 'scalar') {
      if (value.style !== 'empty' && value.value.trim().toLowerCase() === 'self-hosted') {
        hits.push(raw?.kind === 'alias' ? raw : value);
      }
    } else if (value.kind === 'seq') {
      for (const item of value.items) queue.push(item);
    } else if (value.kind === 'map') {
      for (const entry of mapEntries(value, 'labels')) queue.push(entry.value);
    }
  }
  return hits;
}

/** A comparison that keeps pull requests, or at least those from forks, out of a job. */
const STRANGER_GUARD_RE =
  /github\.event_name\s*==\s*'(?!pull_request(?:_target)?')[^']*'|github\.event\.schedule\s*==\s*'[^']+'|(?<!!\s?)github\.event\.pull_request\.head\.repo\.(?:full_name\s*==\s*github\.repository(?![\w.])|fork\s*==\s*false\b)|(?:^|[^=!<>])!\s*github\.event\.pull_request\.head\.repo\.fork\b(?!\s*[=!])|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name\b/i;

/**
 * True when every way through the job's own `if` keeps strangers out for each of the triggers.
 * A form that is not known does not count.
 */
function hasJobStrangerGuard(jobBody, triggers) {
  return mapEntries(jobBody, 'if').some((entry) => {
    const scalar = yamlScalarNode(entry.value);
    if (scalar === null || scalar.style === 'empty') return false;
    const expressions = findExpressions(scalar.value);
    const text = expressions.length === 1 ? expressions[0].text : scalar.value;
    if (/!\s*\(/.test(text)) return false;
    return text.split('||').every((part) => {
      if (STRANGER_GUARD_RE.test(part)) return true;
      const excluded = [...part.matchAll(/github\.event_name\s*!=\s*'([^']*)'/gi)].map((match) => match[1].toLowerCase());
      return [...triggers].every((name) => excluded.includes(name));
    });
  });
}

const selfHostedRunnerOnPr = defineRule({
  id: 'actions/self-hosted-runner-on-pr',
  title: 'Pull request workflow executes on a self-hosted runner',
  category: 'actions',
  severity: 'warning',
  cwe: 'CWE-250',
  owasp: ['A05:2021-Security Misconfiguration'],
  docsUrl: DOCS + 'actionsself-hosted-runner-on-pr',
  rationale:
    'Self-hosted runners can keep persistent filesystem state, cached credentials and access to private networks. Running pull_request or pull_request_target jobs on them lets untrusted fork pull requests execute arbitrary code in that environment unless the job limits execution.',
  fix: 'Use GitHub-hosted ephemeral runners (such as ubuntu-latest) for pull request workflows, guard the job with an if condition checking github.event_name or github.event.pull_request.head.repo, or restrict self-hosted runners to trusted post-merge branches.',
  appliesTo: REPOSITORY_WORKFLOW_GLOBS,
  check(ctx) {
    const model = readWorkflow(ctx.text);
    reportWorkflowDiagnostics(ctx, model);
    const triggers = pullRequestTriggers(model);
    if (triggers.size === 0) return [];
    const findings = [];
    const seenJobMaps = new Set();
    const seenJobs = new Set();
    const seenOffsets = new Set();
    for (const root of [...model.yaml.documents, ...model.yaml.strays]) {
      if (root.kind !== 'map') continue;
      for (const jobsEntry of mapEntries(root, 'jobs')) {
        const jobMap = resolveNode(jobsEntry.value);
        if (jobMap?.kind !== 'map' || seenJobMaps.has(jobMap)) continue;
        seenJobMaps.add(jobMap);
        for (const job of jobMap.entries) {
          const jobName = yamlScalarNode(job.key)?.value ?? '';
          const body = resolveNode(job.value);
          if (body?.kind !== 'map' || seenJobs.has(body)) continue;
          seenJobs.add(body);
          if (hasJobStrangerGuard(body, triggers)) continue;
          for (const runsOn of mapEntries(body, 'runs-on')) {
            for (const hit of findSelfHostedRunnerNodes(runsOn.value)) {
              const offset = hit.kind === 'scalar' ? scalarOffset(hit, 0) : hit.start;
              if (seenOffsets.has(offset)) continue;
              seenOffsets.add(offset);
              findings.push({
                ...model.yaml.position(offset),
                message: `Job "${jobName}" sets runs-on to self-hosted in a pull request workflow. Use an ephemeral GitHub-hosted runner instead of exposing persistent infrastructure to fork code.`,
              });
            }
          }
        }
      }
    }
    return findings;
  },
});

export const actionRules = Object.freeze([
  scriptInjection,
  githubScriptInjection,
  expressionDataflow,
  unpinnedAction,
  unpinnedContainerImage,
  writeAllPermissions,
  pullRequestTargetCheckout,
  missingPermissions,
  envFileInjection,
  selfHostedRunnerOnPr,
  unpinnedDockerAction,
]);
