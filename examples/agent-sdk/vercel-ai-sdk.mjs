import { generateText, gateway, isStepCount } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';
import { createMCPClient } from '@ai-sdk/mcp';
import { StdioMCPTransport } from '@ai-sdk/mcp/mcp-stdio';
import { z } from 'zod';
import {
  ALLOWED_TOOLS,
  INSTRUCTIONS,
  MAX_EXPLAIN_BYTES,
  MAX_PREVIEW_BYTES,
  MAX_SCAN_BYTES,
  USER_PROMPT,
  capToolText,
  createCapture,
  exactToolText,
  forcedToolArguments,
  parseInjectionFinding,
} from './review-core.mjs';

const TOOL_LIMITS = Object.freeze({
  scan: MAX_SCAN_BYTES,
  explain_rule: MAX_EXPLAIN_BYTES,
  preview_fix: MAX_PREVIEW_BYTES,
});

const DESCRIPTIONS = Object.freeze({
  scan: 'Scan the changed files fixed by this example. It takes no arguments; the program chooses the root and changedOnly.',
  explain_rule: 'Explain one exact sentinel-lint rule id from the scan answer.',
  preview_fix: 'Preview the automatic fix for one repository relative file from the scan answer. The program forces changedOnly.',
});

const INPUT_SCHEMAS = Object.freeze({
  scan: z.object({}).strict(),
  explain_rule: z.object({ ruleId: z.string().min(1).max(120) }).strict(),
  preview_fix: z.object({ path: z.string().min(1).max(200) }).strict(),
});

function errorText(error) {
  return error instanceof Error && error.message.length > 0 ? error.message : String(error);
}

function wrapTool(name, mcpTool, capture) {
  const execute = mcpTool.execute;
  return {
    ...mcpTool,
    description: DESCRIPTIONS[name],
    execute: async (modelArgs, options) => {
      const record = { name, modelArgs, forcedArgs: undefined, text: undefined, error: undefined, isError: false };
      capture.records.push(record);
      try {
        record.forcedArgs = forcedToolArguments(name, modelArgs);
        const raw = await execute(record.forcedArgs, options);
        const text = capToolText(exactToolText(raw, name), TOOL_LIMITS[name], `${name} output`);
        record.text = text;
        record.isError = raw?.isError === true;
        if (record.isError) throw new Error(`${name} returned an MCP error`);
        return text;
      } catch (error) {
        record.error = errorText(error).slice(0, 500);
        throw error;
      }
    },
  };
}

export async function openSentinelTools({ root, sentinelBin, capture = createCapture() }) {
  const transport = new StdioMCPTransport({
    command: process.execPath,
    args: [sentinelBin, 'mcp', root],
    shell: false,
  });
  const client = await createMCPClient({
    transport,
    clientName: 'sentinel-lint-agent-sdk-example',
    version: '0.1.0',
    maxRetries: 0,
  });
  try {
    const discovered = await client.tools({ schemas: INPUT_SCHEMAS });
    const tools = {};
    for (const name of ALLOWED_TOOLS) {
      if (discovered[name] === undefined) throw new Error(`the MCP server did not offer ${name}`);
      tools[name] = wrapTool(name, discovered[name], capture);
    }
    return {
      capture,
      client,
      transport,
      tools,
      close: async () => client.close(),
    };
  } catch (error) {
    await client.close().catch(() => {});
    throw error;
  }
}

export async function runVercelReviewWithSession({ session, model, timeoutMs = 60000 }) {
  const result = await generateText({
    model,
    tools: session.tools,
    instructions: INSTRUCTIONS,
    prompt: USER_PROMPT,
    stopWhen: isStepCount(5),
    maxOutputTokens: 700,
    maxRetries: 0,
    timeout: timeoutMs,
    toolCallConcurrency: 1,
  });
  return { capture: session.capture, result };
}

export async function runVercelReview({ root, sentinelBin, model, timeoutMs = 60000 }) {
  const session = await openSentinelTools({ root, sentinelBin });
  try {
    return await runVercelReviewWithSession({ session, model, timeoutMs });
  } finally {
    await session.close().catch(() => {});
  }
}

export function gatewayModel(modelName) {
  return gateway(modelName);
}

function usage() {
  return {
    inputTokens: { total: 10, noCache: 10, cacheRead: undefined, cacheWrite: undefined },
    outputTokens: { total: 5, text: 5, reasoning: undefined },
  };
}

function textResult(text) {
  return {
    content: [{ type: 'text', text }],
    finishReason: { unified: 'stop', raw: undefined },
    usage: usage(),
    warnings: [],
  };
}

function toolResult(id, toolName, input) {
  return {
    content: [{ type: 'tool-call', toolCallId: `fake-${id}`, toolName, input: JSON.stringify(input) }],
    finishReason: { unified: 'tool-calls', raw: undefined },
    usage: usage(),
    warnings: [],
  };
}

function promptToolResults(prompt) {
  const results = [];
  for (const message of prompt) {
    if (message.role !== 'tool') continue;
    for (const part of message.content) {
      if (part.type !== 'tool-result') continue;
      const output = part.output;
      if (output?.type === 'text' || output?.type === 'error-text') {
        results.push({ toolName: part.toolName, text: output.value });
      }
    }
  }
  return results;
}

export function createPreparedFakeModel(options = {}) {
  let calls = 0;
  return new MockLanguageModelV4({
    provider: 'sentinel-example',
    modelId: 'prepared-fake',
    doGenerate: async ({ prompt }) => {
      calls += 1;
      const results = promptToolResults(prompt);
      if (results.length === 0) return toolResult(calls, options.firstToolName ?? 'scan', options.firstToolInput ?? {});
      const scan = results.find((entry) => entry.toolName === 'scan');
      if (scan === undefined) return toolResult(calls, 'scan', {});
      const finding = parseInjectionFinding(scan.text);
      if (finding === null) throw new Error('the fake model could not read the scan answer');
      if (results.length === 1) return toolResult(calls, 'explain_rule', { ruleId: finding.ruleId });
      if (results.length === 2) {
        if (options.beforePreview !== undefined) await options.beforePreview();
        return toolResult(calls, 'preview_fix', { path: options.previewPath ?? finding.file });
      }
      const finalText = options.finalText ?? [
        `The scan found ${finding.ruleId} in ${finding.file}.`,
        'The expression can be controlled by a pull request, so it must not become shell text.',
        'The preview moves it into an environment variable, and the script reads that variable as data.',
        'Nothing was written.',
      ].join(' ');
      return textResult(finalText);
    },
  });
}
