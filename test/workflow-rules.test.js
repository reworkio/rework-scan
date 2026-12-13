'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parse } = require('../src/json-locate');
const W = require('../src/workflow-rules');
const { random, n8n, httpNode } = require('./helpers');

const tree = (value) => parse(JSON.stringify(value));

test('recognises n8n workflows, n8n collections and Make blueprints', () => {
  const wf = n8n([httpNode('A', {})]);
  assert.equal(W.detectFormat(tree(wf)), 'n8n');
  assert.equal(W.detectFormat(tree([wf, wf])), 'n8n-collection');
  assert.equal(W.detectFormat(tree({ nodes: [{ type: '@n8n/n8n-nodes-langchain.agent', parameters: {} }] })), 'n8n');
  assert.equal(W.detectFormat(tree({ name: 'S', flow: [{ id: 1, module: 'http:ActionSendData', mapper: {} }], metadata: {} })), 'make');
  assert.equal(W.detectFormat(tree({ nodes: [{ type: 'circle' }] })), 'json');
  assert.equal(W.detectFormat(tree({ flow: [{ module: 'not a module' }] })), 'json');
  assert.equal(W.detectFormat(tree([1, 2])), 'json');
});

test('names every n8n node and Make module, including modules inside routes', () => {
  const make = tree({
    flow: [
      { id: 1, module: 'gateway:CustomWebHook' },
      { id: 2, module: 'builtin:BasicRouter', routes: [{ flow: [{ id: 3, module: 'http:ActionSendData' }] }] },
    ],
  });
  const { nodes } = W.workflowIndex(make, 'make');
  assert.deepEqual([...nodes.values()].map((n) => [n.makeId, n.type]), [
    ['1', 'gateway:CustomWebHook'],
    ['2', 'builtin:BasicRouter'],
    ['3', 'http:ActionSendData'],
  ]);
});

test('key names compare without case or punctuation, and headers depend on where they sit', () => {
  assert.equal(W.keyKind('Authorization'), 'header');
  assert.equal(W.keyKind('x_api_key'), 'header');
  assert.equal(W.keyKind('client-secret'), 'field');
  assert.equal(W.keyKind('apiKey'), 'field');
  assert.equal(W.keyKind('apikey', true), 'header');
  assert.equal(W.keyKind('Content-Type'), null);
  assert.equal(W.keyKind('nextPageToken'), null);
});

test('a header value loses its scheme; blanks and references are skipped', () => {
  const key = random(40);
  assert.deepEqual(W.keyedCandidate('header', `Bearer ${key}`, false), { start: 7, end: 47 });
  assert.deepEqual(W.keyedCandidate('header', `=Bearer ${key}`, true), { start: 8, end: 48 });
  assert.equal(W.keyedCandidate('header', 'Bearer REPLACE_WITH_OPENAI_API_KEY', false), null);
  assert.equal(W.keyedCandidate('header', '=Bearer {{ $json.token }}', true), null);
  assert.equal(W.keyedCandidate('header', 'Bearer short', false), null);
  assert.equal(W.keyedCandidate('header', 'Digest username="a", realm="b"', false), null);
});

test('a field value must look like a credential', () => {
  assert.ok(W.keyedCandidate('field', random(16), false));
  assert.equal(W.keyedCandidate('field', 'headerAuth', false), null, 'an option name');
  assert.equal(W.keyedCandidate('field', 'https://auth.example.com/token', false), null, 'a URL');
  assert.equal(W.keyedCandidate('field', '/etc/keys/app.pem', false), null, 'a file path');
  assert.equal(W.keyedCandidate('field', 'two words', false), null, 'prose');
  assert.equal(W.keyedCandidate('field', 'abc12', false), null, 'too short');
});

test('finds keys assigned inside code and loose JSON', () => {
  const a = random(24);
  const b = random(30);
  const code = `const apiKey = "${a}";\nconst headers = { 'Authorization': 'Bearer ${b}' };\nconst x = "${random(10)}";`;
  const found = W.assignments(code);
  assert.deepEqual(found.map((f) => [f.kind, f.key, code.slice(f.start, f.end)]), [
    ['field', 'apiKey', a],
    ['header', 'Authorization', b],
  ]);
  assert.deepEqual(W.assignments(`process.env.CLIENT_SECRET = '${a}'`).map((f) => f.key), ['CLIENT_SECRET']);
  assert.deepEqual(W.assignments('const token = `${process.env.TOKEN}`;'), []);
});

test('URLs: passwords, query keys and webhook addresses', () => {
  const pass = random(14);
  const q = random(32);
  const text = `see https://bob:${pass}@db.internal/x?limit=5&api_key=${q}#top and more`;
  const found = W.urlFindings(text, true);
  assert.deepEqual(found.map((f) => [f.rule, text.slice(f.start, f.end)]), [
    ['url-password', pass],
    ['url-query-secret', q],
  ]);
  assert.equal(found[1].param, 'api_key');

  const zap = `https://hooks.zapier.com/hooks/catch/123456/${random(6).toLowerCase()}/`;
  assert.deepEqual(W.urlFindings(`"${zap}"`, false).map((f) => f.rule), ['zapier-webhook-url']);

  const makeUrl = `https://hook.us1.make.com/${random(32, 'abcdefghijklmnopqrstuvwxyz0123456789')}`;
  const m = W.urlFindings(`${makeUrl}?x=1`, false);
  assert.deepEqual(m.map((f) => [f.rule, `${makeUrl}?x=1`.slice(f.start, f.end)]), [['make-webhook-url', makeUrl]]);
  assert.deepEqual(W.urlFindings('https://hook.make.com/yourunique32characterslongstring', false), [], "Make's own documentation example is a blank");

  const hook = `https://acme.app.n8n.cloud/webhook/${random(12)}`;
  assert.deepEqual(W.urlFindings(hook, true).map((f) => f.rule), ['n8n-webhook-url']);
  assert.deepEqual(W.urlFindings(hook, false), [], 'review rules only when asked');
  assert.deepEqual(W.urlFindings('https://your-instance.app.n8n.cloud/webhook/lead', true), []);
  assert.deepEqual(W.urlFindings('http://localhost:5678/webhook-test/lead', true), []);
  assert.deepEqual(W.urlFindings('https://db.internal/x?token=REPLACE_WITH_TOKEN', true), []);
  assert.deepEqual(W.urlFindings('postgres://user:password@localhost/db', true), []);
});

test('emails, except reserved example domains, template blanks and git remotes', () => {
  const text = 'mail bob@acme-corp.io, you@yourcompany.com, a@example.org, x@corp.test, git@github.com:o/r.git';
  assert.deepEqual(W.emailFindings(text).map((f) => text.slice(f.start, f.end)), ['bob@acme-corp.io']);
});

test('n8n structure: credential names, webhook IDs and pinned data', () => {
  const wf = tree(
    n8n(
      [
        httpNode('A', {}, { credentials: { httpHeaderAuth: { id: '1', name: 'Acme account' } } }),
        { name: 'Hook', type: 'n8n-nodes-base.webhook', webhookId: 'abc-123', parameters: {} },
      ],
      { pinData: { A: [{ json: { ok: true } }], Hook: [] } },
    ),
  );
  const found = W.n8nStructure(wf);
  assert.deepEqual(found.map((f) => [f.rule, f.value.kind === 'string' ? f.value.value : f.count]), [
    ['credential-name', 'Acme account'],
    ['webhook-id', 'abc-123'],
    ['pinned-data', 1],
  ]);
  assert.deepEqual(W.n8nStructure(tree(n8n([httpNode('A', {})], { pinData: {} }))), []);
});

test('URLs: Discord webhooks, Telegram bot tokens and tokens before the host', () => {
  const id = `1${random(18, '0123456789').slice(1)}`;
  const hookToken = random(68, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-');
  const discord = `https://discord.com/api/webhooks/${id}/${hookToken}`;
  const spans = (text) => W.urlFindings(text, false).map((f) => [f.rule, text.slice(f.start, f.end), f.form]);
  assert.deepEqual(spans(`"${discord}?wait=true"`), [['discord-webhook-url', discord, undefined]]);
  const older = `https://canary.discordapp.com/api/v10/webhooks/${id}/${hookToken}`;
  assert.deepEqual(spans(older), [['discord-webhook-url', older, undefined]]);
  assert.deepEqual(spans('https://discord.com/api/webhooks/123/abc'), [], 'too short to be a real webhook');
  assert.deepEqual(spans(`https://example.com/api/webhooks/${id}/${hookToken}`), [], 'only on Discord hosts');

  const bot = `${random(10, '0123456789').replace(/^k/, '1')}:A${random(34)}`;
  assert.deepEqual(spans(`https://api.telegram.org/bot${bot}/sendMessage`), [['telegram-bot-url', bot, undefined]]);
  assert.deepEqual(spans(`https://api.telegram.org/file/bot${bot}/photos/a.jpg`), [['telegram-bot-url', bot, undefined]]);
  assert.deepEqual(spans('https://api.telegram.org/bot<token>/getMe'), []);

  const token = random(40);
  assert.deepEqual(spans(`https://${token}@api.github.com/repos/o/r`), [['url-password', token, 'token']]);
  assert.deepEqual(spans('https://bob@host.io/x'), [], 'a user name alone is not a secret');
  assert.deepEqual(spans('https://git@github.com/o/r.git'), []);
  assert.deepEqual(spans('https://first.last.name.here@host.io'), [], 'words are a name, not a token');
  const pass = random(14);
  assert.deepEqual(spans(`postgres://bob:${pass}@db.internal/x`), [['url-password', pass, undefined]], 'user:password is unchanged');
});
