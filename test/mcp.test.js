'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { random, n8n, httpNode, headers } = require('./helpers');

const CLI = path.join(__dirname, '..', 'src', 'cli');

/** Starts `rework-scan mcp`, sends the frames, closes stdin, returns the answers by id. */
function session(frames, cwd) {
  const input = frames.map((f) => `${typeof f === 'string' ? f : JSON.stringify(f)}\n`).join('');
  const r = spawnSync(process.execPath, [CLI, 'mcp'], { input, cwd, encoding: 'utf8' });
  const lines = r.stdout.split('\n').filter(Boolean);
  const messages = lines.map((l) => JSON.parse(l)); // stdout carries protocol messages only
  const byId = new Map(messages.map((m) => [m.id, m]));
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, messages, byId };
}

function planted() {
  const secrets = [random(40), random(30)];
  const wf = n8n([httpNode('Call Acme', {
    url: `https://api.acme.example.net/v1/items?api_key=${secrets[1]}`,
    ...headers([['Authorization', `Bearer ${secrets[0]}`]]),
  })]);
  return { secrets, text: JSON.stringify(wf, null, 2) };
}

const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } };
const initialized = { jsonrpc: '2.0', method: 'notifications/initialized' };

test('handshake, tools/list and both tools over stdio, with no secret in any answer', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rework-scan-mcp-'));
  const { secrets, text } = planted();
  fs.writeFileSync(path.join(dir, 'flow.json'), text);
  const s = session([
    init,
    initialized,
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'scan_file', arguments: { path: 'flow.json' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'scan_text', arguments: { text, filename: 'x.json' } } },
    { jsonrpc: '2.0', id: 5, method: 'ping' },
  ], dir);
  assert.equal(s.code, 0, s.stderr);
  assert.equal(s.messages.length, 5, 'a notification was answered, or a request was not');

  const hello = s.byId.get(1).result;
  assert.equal(hello.protocolVersion, '2025-06-18');
  assert.equal(hello.serverInfo.name, 'rework-scan');
  assert.equal(hello.serverInfo.version, require('../package.json').version);
  assert.deepEqual(hello.capabilities, { tools: { listChanged: false } });

  const tools = s.byId.get(2).result.tools;
  assert.deepEqual(tools.map((t) => t.name), ['scan_file', 'scan_text']);
  for (const t of tools) {
    assert.ok(t.description && t.title && t.inputSchema.type === 'object');
    assert.equal(t.annotations.readOnlyHint, true);
  }

  for (const id of [3, 4]) {
    const res = s.byId.get(id).result;
    assert.equal(res.isError, false);
    const body = res.content[0].text;
    assert.match(body, /found 2 secrets\. Values are masked\./);
    const json = JSON.parse(body.slice(body.indexOf('\n\n') + 2));
    assert.deepEqual(json.counts, { secret: 2, review: 0 });
    assert.deepEqual(res.structuredContent, json);
    assert.ok(json.findings.every((f) => f.masked && !('secret' in f)));
  }
  assert.deepEqual(s.byId.get(5).result, {});
  for (const v of secrets) assert.ok(!s.stdout.includes(v) && !s.stderr.includes(v), 'a secret reached the client');
  assert.match(s.stderr, /rework-scan MCP server ready/);
});

test('tool failures are results; unknown methods and bad frames are handled', () => {
  const s = session([
    init,
    'this is not json',
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'scan_file', arguments: { path: 'definitely-missing.json' } } },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'scan_text', arguments: {} } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'nope', arguments: {} } },
    { jsonrpc: '2.0', id: 5, method: 'resources/list' },
    { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'scan_file', arguments: { path: os.tmpdir() } } },
  ], os.tmpdir());
  assert.equal(s.code, 0);
  assert.match(s.stderr, /dropping a frame that is not JSON \(16 characters\)/);
  assert.doesNotMatch(s.stderr, /this is not json/); // the frame's text is never logged
  const err = (id) => s.byId.get(id).result;
  assert.equal(err(2).isError, true);
  assert.match(err(2).content[0].text, /definitely-missing\.json does not exist/);
  assert.match(err(3).content[0].text, /Give the text to scan/);
  assert.match(err(4).content[0].text, /There is no tool named nope\. This server has: scan_file, scan_text\./);
  assert.equal(s.byId.get(5).error.code, -32601);
  assert.match(err(6).content[0].text, /is not a file/);
});

test('an unknown protocol revision gets the newest; the stateless era is served too', () => {
  const s = session([
    { ...init, params: { ...init.params, protocolVersion: '1999-01-01' } },
  ]);
  assert.equal(s.byId.get(1).result.protocolVersion, '2025-11-25');

  const meta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} };
  const { secrets, text } = planted();
  const t = session([
    { jsonrpc: '2.0', id: 1, method: 'server/discover', params: { _meta: meta } },
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { _meta: meta, name: 'scan_text', arguments: { text } } },
    { jsonrpc: '2.0', id: 3, method: 'tools/list', params: { _meta: { ...meta, 'io.modelcontextprotocol/protocolVersion': '2020-01-01' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { _meta: meta, name: 'scan_text', arguments: 'text' } },
  ]);
  assert.equal(t.byId.get(1).result.resultType, 'complete');
  assert.equal(t.byId.get(1).result._meta['io.modelcontextprotocol/serverInfo'].name, 'rework-scan');
  assert.equal(t.byId.get(2).result.resultType, 'complete');
  assert.equal(t.byId.get(2).result.structuredContent.counts.secret, 2);
  assert.equal(t.byId.get(3).error.code, -32022);
  assert.equal(t.byId.get(4).error.code, -32602);
  for (const v of secrets) assert.ok(!t.stdout.includes(v));
});
