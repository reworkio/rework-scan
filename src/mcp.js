'use strict';

/**
 * rework-scan as an MCP server, so an AI agent can check a workflow export
 * for secrets before it shares, commits or pastes it.
 *
 *   rework-scan mcp
 *
 * Two tools: scan_file reads a local file, scan_text scans text it is given.
 * Each result is a short summary and the findings as JSON, with every value
 * masked. Nothing leaves the computer: the scan runs in this process.
 *
 * The transport is MCP's stdio transport: newline-delimited JSON-RPC 2.0 on
 * standard input and output. Standard output carries protocol messages and
 * nothing else, so every diagnostic goes to standard error.
 *
 * Two eras of the protocol are spoken:
 *   handshake  the client sends `initialize` first; its revision is echoed
 *              when it is known, otherwise the newest is offered.
 *   stateless  (2026-07-28) no handshake. Every request names its revision
 *              and the client's capabilities in `params._meta`, every result
 *              says `resultType`, and `server/discover` answers what the
 *              handshake used to.
 */

const fs = require('fs');
const path = require('path');
const { scan } = require('./scan');
const M = require('./messages');
const { decode } = require('./decode');

const VERSION = require('../package.json').version;
const MAX_MB = 25;
const MAX_BYTES = MAX_MB * 1024 * 1024;

const SUPPORTED_PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const STATELESS_PROTOCOLS = ['2026-07-28'];
const META_VERSION = 'io.modelcontextprotocol/protocolVersion';
const META_CLIENT_CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities';
const META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo';
const LIST_TTL_MS = 3600000;

const ANNOTATIONS = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

const TOOLS = [
  {
    name: 'scan_file',
    title: M.MCP.tools.scan_file.title,
    description: M.MCP.tools.scan_file.description,
    inputSchema: {
      type: 'object',
      properties: { path: { type: 'string', description: M.MCP.tools.scan_file.path } },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { title: M.MCP.tools.scan_file.title, ...ANNOTATIONS },
  },
  {
    name: 'scan_text',
    title: M.MCP.tools.scan_text.title,
    description: M.MCP.tools.scan_text.description,
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: M.MCP.tools.scan_text.text },
        filename: { type: 'string', description: M.MCP.tools.scan_text.filename },
      },
      required: ['text'],
      additionalProperties: false,
    },
    annotations: { title: M.MCP.tools.scan_text.title, ...ANNOTATIONS },
  },
];
const TOOL_NAMES = new Set(TOOLS.map((t) => t.name));

const log = (...a) => process.stderr.write(`${a.join(' ')}\n`);

/** The answer for one scan: masked findings only (a finding's secret is not enumerable). */
function answer(name, result) {
  const platform = M.PLATFORM_NAMES[result.format] || result.format;
  const data = {
    file: name,
    format: result.format,
    counts: result.counts,
    findings: JSON.parse(JSON.stringify(result.findings)),
    warnings: result.warnings,
  };
  return { summary: M.MCP.summary(name, platform, result.counts.secret, result.counts.review), data };
}

function scanFile(args) {
  const given = typeof (args && args.path) === 'string' ? args.path.trim() : '';
  if (!given) throw new Error(M.MCP.pathRequired);
  const abs = path.resolve(process.cwd(), given);
  let st;
  try {
    st = fs.statSync(abs);
  } catch (err) {
    throw new Error(err.code === 'ENOENT' ? M.MCP.notFound(given) : M.MCP.unreadable(given, err.message));
  }
  if (!st.isFile()) throw new Error(M.MCP.notAFile(given));
  if (st.size > MAX_BYTES) throw new Error(M.MCP.tooLarge(given, MAX_MB));
  let text;
  try {
    ({ text } = decode(fs.readFileSync(abs)));
  } catch (err) {
    throw new Error(M.MCP.unreadable(given, err.message));
  }
  return answer(given, scan(text, { filename: path.basename(abs) }));
}

function scanText(args) {
  const text = args && args.text;
  if (typeof text !== 'string' || text === '') throw new Error(M.MCP.textRequired);
  if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) throw new Error(M.MCP.textTooLarge(MAX_MB));
  const filename = typeof args.filename === 'string' ? args.filename : '';
  return answer(filename || M.MCP.textName, scan(text, { filename }));
}

function callTool(name, args) {
  if (name === 'scan_file') return scanFile(args);
  if (name === 'scan_text') return scanText(args);
  throw new Error(M.MCP.unknownTool(name, [...TOOL_NAMES].sort()));
}

/** The tools/call result: a summary and the findings as JSON, in text and as data. */
function toolResult(name, args, extra) {
  try {
    const out = callTool(name, args || {});
    return {
      ...extra,
      content: [{ type: 'text', text: `${out.summary}\n\n${JSON.stringify(out.data, null, 2)}` }],
      structuredContent: out.data,
      isError: false,
    };
  } catch (err) {
    // A tool that fails is a result, not a transport error: the model needs
    // to see why so it can adapt.
    return { ...extra, content: [{ type: 'text', text: M.MCP.failed(name, err.message) }], isError: true };
  }
}

// ---------------------------------------------------------------------------
// JSON-RPC

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function result(id, value) {
  send({ jsonrpc: '2.0', id, result: value });
}

function failure(id, code, message, data) {
  const error = data === undefined ? { code, message } : { code, message, data };
  send({ jsonrpc: '2.0', id, error });
}

const serverInfo = () => ({ name: 'rework-scan', title: M.MCP.serverTitle, version: VERSION, description: M.MCP.serverDescription });

/** A request of the stateless era: answered whole, with no handshake before it. */
function handleStateless(msg, meta) {
  const { id, method, params } = msg;
  if (id === undefined || id === null) return undefined;
  const requested = meta[META_VERSION];
  if (!STATELESS_PROTOCOLS.includes(requested)) {
    return failure(id, -32022, M.MCP.unsupportedVersion, { supported: [...STATELESS_PROTOCOLS, ...SUPPORTED_PROTOCOLS], requested });
  }
  const caps = meta[META_CLIENT_CAPABILITIES];
  if (!caps || typeof caps !== 'object' || Array.isArray(caps)) {
    return failure(id, -32602, M.MCP.metaCapabilities(META_CLIENT_CAPABILITIES));
  }
  if (method === 'server/discover') {
    return result(id, {
      resultType: 'complete',
      supportedVersions: [...STATELESS_PROTOCOLS, ...SUPPORTED_PROTOCOLS],
      capabilities: { tools: {} },
      instructions: M.MCP.instructions,
      ttlMs: LIST_TTL_MS,
      cacheScope: 'public',
      _meta: { [META_SERVER_INFO]: serverInfo() },
    });
  }
  if (method === 'tools/list') {
    return result(id, { resultType: 'complete', tools: TOOLS, ttlMs: LIST_TTL_MS, cacheScope: 'public' });
  }
  if (method === 'tools/call') {
    const name = params && params.name;
    const args = params && params.arguments;
    const known = typeof name === 'string' && TOOL_NAMES.has(name);
    if (known && args !== undefined && args !== null && (typeof args !== 'object' || Array.isArray(args))) {
      return failure(id, -32602, M.MCP.argumentsObject);
    }
    return result(id, toolResult(name, args, { resultType: 'complete' }));
  }
  return failure(id, -32601, M.MCP.methodNotFound(method));
}

function handle(msg) {
  const { id, method, params } = msg;

  const meta = params && params._meta && typeof params._meta === 'object' ? params._meta : null;
  if (meta && META_VERSION in meta) return handleStateless(msg, meta);

  // A notification has no id and is never answered.
  const isNotification = id === undefined || id === null;

  if (method === 'initialize') {
    const asked = params && params.protocolVersion;
    return result(id, {
      protocolVersion: SUPPORTED_PROTOCOLS.includes(asked) ? asked : SUPPORTED_PROTOCOLS[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo: serverInfo(),
      instructions: M.MCP.instructions,
    });
  }

  if (method === 'notifications/initialized' || method === 'initialized') return undefined;
  if (method === 'ping') return isNotification ? undefined : result(id, {});

  if (method === 'tools/list') return result(id, { tools: TOOLS });

  if (method === 'tools/call') {
    const name = params && params.name;
    return result(id, toolResult(name, params && params.arguments, {}));
  }

  if (isNotification) return undefined;
  return failure(id, -32601, M.MCP.methodNotFound(method));
}

function start() {
  let buffer = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    let nl;
    while ((nl = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch (err) {
        // The parser's message can quote the frame, which may hold a key, so only its size is logged.
        log(M.MCP.droppedFrame(line.length));
        continue;
      }
      try {
        handle(msg);
      } catch (err) {
        log(M.MCP.handlerError(err.stack || err.message));
        if (msg && msg.id !== undefined && msg.id !== null) failure(msg.id, -32603, M.MCP.internalError(err.message));
      }
    }
  });
  // When the client closes its end, leave once every answer has been written.
  process.stdin.on('end', () => {
    if (process.stdout.writableLength > 0) process.stdout.once('drain', () => process.exit(0));
    else process.exit(0);
  });
  log(M.MCP.ready);
}

if (require.main === module) start();

module.exports = { start, handle, callTool, TOOLS, SUPPORTED_PROTOCOLS, STATELESS_PROTOCOLS };
