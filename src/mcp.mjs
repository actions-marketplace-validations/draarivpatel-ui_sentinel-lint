/**
 * Model Context Protocol server over stdio, written by hand.
 *
 * Newline separated JSON-RPC 2.0 in UTF-8. Nothing but protocol messages is
 * ever written to the output stream. Requests are answered one at a time, so
 * at most one scan runs at any moment. Two protocol dialects are supported:
 * the legacy handshake versions and the modern stateless version, which a
 * request selects through params._meta.
 */

import { once } from 'node:events';
import { isPlainObject } from './config.mjs';
import { callTool, TOOLS, ToolArgumentsError, validateToolArguments } from './mcp-tools.mjs';
import { VERSION } from './version.mjs';

const MAX_FRAME_BYTES = 1024 * 1024;
const LIST_TTL_MS = 5 * 60 * 1000;

const LEGACY_VERSIONS = Object.freeze(['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']);
const MODERN_VERSION = '2026-07-28';
const META_KEY = 'io.modelcontextprotocol/protocolVersion';
const CAPABILITIES_KEY = 'io.modelcontextprotocol/clientCapabilities';

const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const UNSUPPORTED_VERSION = -32022;

function serverInfo() {
  return { name: 'sentinel-lint', version: VERSION };
}

function capabilities() {
  return { tools: {} };
}

function isValidId(id) {
  return typeof id === 'string' || (typeof id === 'number' && Number.isInteger(id));
}

function errorMessage(id, code, message, data) {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: id === undefined ? null : id,
    error: { code, message, ...(data === undefined ? {} : { data }) },
  });
}

function resultMessage(id, result) {
  return JSON.stringify({ jsonrpc: '2.0', id, result });
}

/**
 * Split a byte stream into frames. A frame longer than the limit is discarded
 * up to the next newline, so one hostile line cannot cost memory and the
 * stream recovers at the next frame.
 */
async function* frames(input) {
  let pending = [];
  let pendingBytes = 0;
  let skipping = false;
  let signalled = false;
  for await (const chunk of input) {
    let buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
    let start = 0;
    while (start < buffer.length) {
      const newline = buffer.indexOf(0x0a, start);
      const end = newline === -1 ? buffer.length : newline;
      if (!skipping) {
        pending.push(buffer.subarray(start, end));
        pendingBytes += end - start;
        if (pendingBytes > MAX_FRAME_BYTES) {
          // Too long: drop everything until the next newline arrives. The
          // null sentinel tells the caller to answer with exactly one error.
          skipping = true;
          signalled = true;
          pending = [];
          pendingBytes = 0;
          yield null;
        }
      }
      if (newline !== -1) {
        if (!skipping) {
          yield Buffer.concat(pending).toString('utf8');
        }
        // An oversized frame is dropped whether it ended here or not; the
        // stream recovers at this newline either way.
        skipping = false;
        signalled = false;
        pending = [];
        pendingBytes = 0;
      }
      start = end + 1;
    }
  }
  // A final frame without a trailing newline still counts when the input ends,
  // and an oversized one still earns its single error.
  if (skipping) {
    if (!signalled) yield null;
  } else if (pendingBytes > 0) yield Buffer.concat(pending).toString('utf8');
}

/** The same frames until the client has gone, when the input is cut off. */
async function* openFrames(input, isClosed) {
  try {
    for await (const frame of frames(input)) {
      if (isClosed()) return;
      yield frame;
    }
  } catch (error) {
    if (!isClosed()) throw error;
  }
}

/**
 * Serve MCP requests until the input stream ends.
 *
 * @param {object} options
 * @param {string} options.root Canonical absolute server root (already realpath'd).
 * @param {NodeJS.ReadableStream} options.input Newline separated JSON-RPC in.
 * @param {NodeJS.WritableStream} options.output Replies out; nothing else may use it.
 * @returns {Promise<void>}
 */
export async function serveMcp({ root, input, output }) {
  let initialized = false;

  // A client that stops reading has gone away. That ends the server, it is no error.
  let closed = false;
  output.on('error', () => {
    closed = true;
    input.destroy?.();
  });

  async function send(text) {
    if (closed || output.write(`${text}\n`)) return;
    try {
      await once(output, 'drain');
    } catch {
      closed = true;
    }
  }

  const supported = [MODERN_VERSION, ...LEGACY_VERSIONS];

  async function handle(message) {
    // A frame without an id is a notification only when it is a well formed
    // JSON-RPC 2.0 notification; anything else is an invalid request, never
    // silently dropped.
    if (!Object.hasOwn(message, 'id')) {
      if (message.jsonrpc === '2.0' && typeof message.method === 'string') {
        return null;
      }
      return errorMessage(null, INVALID_REQUEST, 'frame is not a JSON-RPC request or notification');
    }
    const id = message.id;

    if (!isValidId(id)) {
      return errorMessage(null, INVALID_REQUEST, 'the id must be a string or an integer');
    }
    if (message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
      return errorMessage(id, INVALID_REQUEST, 'expected a JSON-RPC 2.0 request with a method string');
    }
    if (message.params !== undefined && !isPlainObject(message.params)) {
      return errorMessage(id, INVALID_PARAMS, 'params must be an object');
    }

    // The modern stateless dialect is selected per request through _meta. An
    // unsupported version there is an error, never a silent downgrade.
    const params = isPlainObject(message.params) ? message.params : {};
    if (params._meta !== undefined && !isPlainObject(params._meta)) {
      return errorMessage(id, INVALID_PARAMS, 'params._meta must be an object');
    }
    const meta = isPlainObject(params._meta) ? params._meta : {};
    const requestedVersion = meta[META_KEY];
    let modern = false;
    if (requestedVersion !== undefined) {
      if (requestedVersion !== MODERN_VERSION) {
        return errorMessage(id, UNSUPPORTED_VERSION, 'unsupported protocol version', {
          requested: requestedVersion,
          supported,
        });
      }
      if (!isPlainObject(meta[CAPABILITIES_KEY])) {
        return errorMessage(id, INVALID_PARAMS, `params._meta needs "${CAPABILITIES_KEY}"`);
      }
      modern = true;
    }

    const complete = modern ? { resultType: 'complete' } : {};
    // The stateless version requires a cache hint on lists. The answers depend
    // on the installed version only, never on the project or the user.
    const cacheable = modern ? { ...complete, ttlMs: LIST_TTL_MS, cacheScope: 'public' } : {};

    if (modern && message.method === 'server/discover') {
      return resultMessage(id, {
        ...cacheable,
        supportedVersions: supported,
        capabilities: capabilities(),
        _meta: { 'io.modelcontextprotocol/serverInfo': serverInfo() },
      });
    }

    if (message.method === 'ping') {
      return resultMessage(id, modern ? { ...complete } : {});
    }

    if (message.method === 'initialize') {
      if (modern) {
        return errorMessage(id, INVALID_REQUEST, 'the stateless protocol version needs no initialize');
      }
      const requested = params.protocolVersion;
      if (typeof requested !== 'string' || requested.length === 0) {
        return errorMessage(id, INVALID_PARAMS, 'initialize needs a non-empty protocolVersion string');
      }
      const negotiated = LEGACY_VERSIONS.includes(requested) ? requested : LEGACY_VERSIONS[0];
      // Some clients ask for the tools before they send notifications/initialized.
      // Nothing here waits for that message, so the answer to initialize is enough.
      initialized = true;
      return resultMessage(id, {
        protocolVersion: negotiated,
        capabilities: capabilities(),
        serverInfo: serverInfo(),
      });
    }

    if (message.method === 'tools/list' || message.method === 'tools/call') {
      if (!modern && !initialized) {
        return errorMessage(id, INVALID_REQUEST, 'send initialize first');
      }
      if (message.method === 'tools/list') {
        return resultMessage(id, { ...cacheable, tools: TOOLS });
      }
      const name = typeof params.name === 'string' ? params.name : null;
      if (name === null || !TOOLS.some((tool) => tool.name === name)) {
        return errorMessage(id, INVALID_PARAMS, name === null ? 'tools/call needs a "name" string' : `unknown tool "${name}"`);
      }
      let args;
      try {
        args = validateToolArguments(name, params.arguments === undefined ? {} : params.arguments);
      } catch (error) {
        if (error instanceof ToolArgumentsError) return errorMessage(id, INVALID_PARAMS, error.message);
        throw error;
      }
      const result = await callTool(root, name, args);
      return resultMessage(id, { ...complete, ...result });
    }

    return errorMessage(id, METHOD_NOT_FOUND, `unknown method "${message.method}"`);
  }

  for await (const frame of openFrames(input, () => closed)) {
    // The null sentinel marks a dropped oversized frame: exactly one error,
    // then the stream goes on at the next newline.
    if (frame === null) {
      await send(errorMessage(null, INVALID_REQUEST, 'frame exceeds the 1 MiB input limit'));
      continue;
    }
    const trimmed = frame.trim();
    if (trimmed.length === 0) continue;

    let message;
    try {
      message = JSON.parse(trimmed);
    } catch {
      await send(errorMessage(null, PARSE_ERROR, 'frame is not valid JSON'));
      continue;
    }
    if (!isPlainObject(message)) {
      await send(errorMessage(null, INVALID_REQUEST, 'frame is not a JSON-RPC object'));
      continue;
    }

    // One request at a time: this await is the concurrency limit, so at most
    // one scan runs at any moment regardless of how the client pipelines.
    let reply;
    try {
      reply = await handle(message);
    } catch (error) {
      reply = errorMessage(isValidId(message.id) ? message.id : null, INVALID_REQUEST, 'the request could not be handled');
    }
    if (reply !== null) await send(reply);
  }
}
