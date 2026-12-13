'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { scan, entropy } = require('../src/scan');
const { random, rule, rules, NO_RULES, n8n, httpNode, headers, spanOf, LOWER_ALNUM } = require('./helpers');

// A provider rule shaped like gitleaks' own: a prefix, a body and a terminator.
const DEMO = rule('demo-key', String.raw`\b(dk_live_[A-Za-z0-9]{24})(?:[\x60'"\s;]|\\[nr]|$)`, { keywords: ['dk_live_'], entropy: 3 });
const demoKey = () => `dk_live_${random(24)}`;

function planted() {
  const s = {
    bearer: random(40),
    xkey: random(32),
    jsonHeader: random(36),
    query: random(30),
    code: random(28),
    demo: demoKey(),
    pinned: random(30),
    zapier: `https://hooks.zapier.com/hooks/catch/123456/${random(6, LOWER_ALNUM)}/`,
    make: `https://hook.eu1.make.com/${random(32, LOWER_ALNUM)}`,
  };
  const wf = n8n(
    [
      httpNode('Call Acme', {
        url: `https://api.acme.example.net/v1/items?api_key=${s.query}&limit=5`,
        ...headers([
          ['Authorization', `Bearer ${s.bearer}`],
          ['X-API-Key', s.xkey],
          ['Content-Type', 'application/json'],
        ]),
        jsonHeaders: `{"Authorization": "Token ${s.jsonHeader}"}`,
      }, { credentials: { httpHeaderAuth: { id: '12', name: 'Acme (alice@corp.io)' } } }),
      { name: 'Code', type: 'n8n-nodes-base.code', parameters: { jsCode: `const apiKey = "${s.code}";\nconst other = "${s.demo}";\nreturn [];` } },
      { name: 'Hook', type: 'n8n-nodes-base.webhook', parameters: { path: 'lead' }, webhookId: crypto.randomUUID() },
      httpNode('Zap', { url: s.zapier }),
      httpNode('Make', { url: s.make, notes: 'ping bob@acme-corp.io or you@yourcompany.com' }),
      httpNode('Fine', headers([
        ['Authorization', '=Bearer {{ $json.token }}'],
        ['apikey', 'REPLACE_WITH_SUPABASE_SERVICE_KEY'],
      ])),
    ],
    { pinData: { 'Call Acme': [{ json: { email: 'carol@realco.io', token: s.pinned } }] } },
  );
  return { s, wf, text: JSON.stringify(wf, null, 2) };
}

test('finds every planted secret once, at its exact place, with node and field', () => {
  const { s, text } = planted();
  const r = scan(text, { filename: 'demo.json', rules: rules([DEMO]) });
  assert.equal(r.format, 'n8n');
  assert.deepEqual(r.warnings, []);
  const got = r.findings.map((f) => [f.severity, f.rule, f.location.node, f.location.field, f.secret]);
  assert.deepEqual(got, [
    ['secret', 'url-query-secret', 'Call Acme', 'parameters.url', s.query],
    ['secret', 'auth-header', 'Call Acme', 'parameters.headerParameters.parameters[0].value', s.bearer],
    ['secret', 'auth-header', 'Call Acme', 'parameters.headerParameters.parameters[1].value', s.xkey],
    ['secret', 'auth-header', 'Call Acme', 'parameters.jsonHeaders.Authorization', s.jsonHeader],
    ['review', 'credential-name', 'Call Acme', 'credentials.httpHeaderAuth.name', 'Acme (alice@corp.io)'],
    ['secret', 'secret-field', 'Code', 'parameters.jsCode', s.code],
    ['secret', 'demo-key', 'Code', 'parameters.jsCode', s.demo],
    ['review', 'webhook-id', 'Hook', 'webhookId', r.findings[7].secret],
    ['secret', 'zapier-webhook-url', 'Zap', 'parameters.url', s.zapier],
    ['secret', 'make-webhook-url', 'Make', 'parameters.url', s.make],
    ['review', 'email-address', 'Make', 'parameters.notes', 'bob@acme-corp.io'],
    ['review', 'pinned-data', null, 'pinData', undefined],
    ['review', 'email-address', null, 'pinData["Call Acme"][0].json.email', 'carol@realco.io'],
    ['secret', 'secret-field', null, 'pinData["Call Acme"][0].json.token', s.pinned],
  ]);
  assert.deepEqual(r.counts, { secret: 9, review: 5 });
  for (const f of r.findings) {
    if (f.rule === 'pinned-data') continue;
    // The span is the raw JSON text of the value, escapes and all.
    assert.equal(spanOf(text, f), JSON.stringify(f.secret).slice(1, -1), f.rule);
    const lines = text.split('\n');
    assert.equal(lines[f.location.start.line - 1].slice(f.location.start.column - 1).startsWith(spanOf(text, f).split('\n')[0]), true);
  }
});

test('a finding never carries the secret where it can be printed or serialised', () => {
  const { s, text } = planted();
  const r = scan(text, { rules: rules([DEMO]) });
  const out = JSON.stringify(r) + require('util').inspect(r, { depth: 10 });
  for (const v of Object.values(s)) {
    if (v.startsWith('https://')) assert.ok(!out.includes(v.split('/').filter(Boolean).pop()), 'webhook token printed');
    else assert.ok(!out.includes(v), `${v.slice(0, 4)} printed`);
  }
});

test('fingerprints are stable, distinct per place, and not derived from the secret', () => {
  const a = planted();
  const b = planted(); // same layout, different secrets
  const fa = scan(a.text, { rules: rules([DEMO]) }).findings.map((f) => f.fingerprint);
  const fb = scan(b.text, { rules: rules([DEMO]) }).findings.map((f) => f.fingerprint);
  assert.deepEqual(fa, fb);
  assert.equal(new Set(fa).size, fa.length);
});

test('blanks, references and template placeholders are not findings', () => {
  const wf = n8n([
    httpNode('OpenAI', { url: 'https://api.openai.com/v1/chat/completions', ...headers([['Authorization', 'Bearer REPLACE_WITH_OPENAI_API_KEY'], ['Content-Type', 'application/json']]) }),
    httpNode('Supabase', { url: 'REPLACE_WITH_SUPABASE_URL/rest/v1/documents', ...headers([['apikey', 'REPLACE_WITH_SUPABASE_SERVICE_KEY'], ['Authorization', 'Bearer REPLACE_WITH_SUPABASE_SERVICE_KEY']]) }),
    httpNode('Slack', { url: 'REPLACE_WITH_SLACK_WEBHOOK_URL' }),
    httpNode('HubSpot', { url: '=https://api.hubapi.com/crm/v3/objects/contacts/{{ $json.contactId }}', ...headers([['Authorization', '={{ "Bearer " + $env.HUBSPOT }}']]) }),
    { name: 'Lead webhook', type: 'n8n-nodes-base.webhook', parameters: { httpMethod: 'POST', path: 'lead-intake' } },
    { name: 'Email', type: 'n8n-nodes-base.emailSend', parameters: { fromEmail: 'hello@yourcompany.com', toEmail: "={{ $('Map').first().json.email }}" } },
    { name: 'Code', type: 'n8n-nodes-base.code', parameters: { jsCode: "const token = $env.TOKEN;\nconst headers = { Authorization: `Bearer ${token}` };\nreturn items;" } },
  ], { pinData: {} });
  const r = scan(JSON.stringify(wf, null, 2), { rules: rules([DEMO]) });
  assert.deepEqual(r.findings, []);
});

test('provider rules: keyword prefilter, capture groups, entropy', () => {
  const body = random(20);
  const text = `{"note": "AA-${body}-ZZ and lowentropy aaaaaaaaaaaaaaaaaaaaaaaa"}`;
  const kw = rule('needs-keyword', String.raw`AA-([A-Za-z0-9]{20})-ZZ`, { keywords: ['not-there'] });
  assert.deepEqual(scan(text, { rules: rules([kw]) }).findings, []);

  const second = rule('second-group', String.raw`(AA)-([A-Za-z0-9]{20})-ZZ`, { keywords: ['aa-'], secretGroup: 2 });
  assert.equal(scan(text, { rules: rules([second]) }).findings[0].secret, body);

  const first = rule('first-group', String.raw`(?:x(Q))?AA-([A-Za-z0-9]{20})-ZZ`, { keywords: ['aa-'] });
  assert.equal(scan(text, { rules: rules([first]) }).findings[0].secret, body, 'first group that matched');

  const whole = rule('no-groups', String.raw`AA-[A-Za-z0-9]{20}-ZZ`, { keywords: ['aa-'] });
  assert.equal(scan(text, { rules: rules([whole]) }).findings[0].secret, `AA-${body}-ZZ`);

  const low = rule('entropy', String.raw`lowentropy (a{24})`, { keywords: ['lowentropy'], entropy: 1 });
  assert.deepEqual(scan(text, { rules: rules([low]) }).findings, []);
});

test('entropy matches gitleaks: per character, divided by UTF-8 bytes', () => {
  assert.equal(entropy(''), 0);
  assert.equal(entropy('aaaa'), 0);
  assert.equal(entropy('ab'), 1);
  assert.equal(entropy('abcd'), 2);
  // Two characters of two bytes each: counts 1 and 1 over 4 bytes.
  assert.equal(entropy('\u00e9\u00e8'), -2 * 0.25 * Math.log2(0.25));
});

test('provider rules: global and rule allowlists', () => {
  const key = random(20);
  const text = `{"a": "KEY-${key}", "b": "KEY-${key}x"}`;
  const r = (extra, opts = {}) => scan(text, { rules: rules([rule('k', String.raw`KEY-([A-Za-z0-9]{20,21})`, { keywords: ['key-'], ...extra })], opts.global), filename: opts.filename });

  assert.equal(r({}).findings.length, 2);
  assert.equal(r({}, { global: { regexes: [{ source: 'x$', flags: '' }] } }).findings.length, 1, 'global regex on the secret');
  assert.equal(r({}, { global: { stopwords: [key.slice(3, 9).toLowerCase()] } }).findings.length, 0, 'global stopword');
  assert.equal(r({ allowlists: [{ condition: 'OR', regexTarget: 'match', regexes: [{ source: '^KEY-', flags: '' }] }] }).findings.length, 0, 'rule regex on the match');
  assert.equal(r({ allowlists: [{ condition: 'OR', regexTarget: 'line', regexes: [{ source: '"b"', flags: '' }] }] }).findings.length, 1, 'rule regex on the line');

  const and = { allowlists: [{ condition: 'AND', paths: [{ source: String.raw`\.bb$`, flags: '' }], stopwords: [key.slice(0, 6).toLowerCase()] }] };
  assert.equal(r(and, { filename: 'recipe.bb' }).findings.length, 0, 'AND: path and stopword both hold');
  assert.equal(r(and, { filename: 'flow.json' }).findings.length, 2, 'AND: path does not hold');

  const pathOnly = { allowlists: [{ condition: 'OR', paths: [{ source: String.raw`^fixtures/`, flags: '' }] }] };
  assert.equal(r(pathOnly, { filename: 'fixtures/a.json' }).findings.length, 0, 'rule skipped for an allowed path');

  const forPath = { path: { source: String.raw`\.tf$`, flags: '' } };
  assert.equal(r(forPath, { filename: 'main.tf' }).findings.length, 2);
  assert.equal(r(forPath, { filename: 'flow.json' }).findings.length, 0, 'a path rule only applies to its files');
});

test('the most specific rule wins a span; secrets beat review items', () => {
  const k = demoKey();
  const generic = rule('generic-api-key', String.raw`(dk_live_[A-Za-z0-9]{24})`, { keywords: ['dk_live_'] });
  const text = JSON.stringify(n8n([httpNode('A', headers([['Authorization', `Bearer ${k}`]]))]));
  const r = scan(text, { rules: rules([generic, DEMO]) });
  assert.deepEqual(r.findings.map((f) => f.rule), ['demo-key']);
  const onlyGeneric = scan(text, { rules: rules([generic]) });
  assert.deepEqual(onlyGeneric.findings.map((f) => f.rule), ['auth-header'], 'our header rule beats the generic one');

  const pass = random(16);
  const hook = `https://admin:${pass}@n8n.acme.io/webhook/lead`;
  const both = scan(JSON.stringify(n8n([httpNode('B', { url: hook })])), { rules: NO_RULES });
  assert.deepEqual(both.findings.map((f) => [f.rule, f.secret]), [['url-password', pass]]);
});

test('escaped JSON still points at the right characters', () => {
  const k = random(30);
  const value = `line one\n\u00e9\u2028 "quoted" \\ Bearer ${k}`;
  const text = JSON.stringify({ headers: { Authorization: `Bearer ${k}` }, note: value }, null, 1).replace(/\u2028/g, '\\u2028');
  const r = scan(text, { rules: NO_RULES });
  assert.deepEqual(r.findings.map((f) => [f.rule, spanOf(text, f)]), [['auth-header', k]]);
});

test('JSON inside a string is opened, with escapes at both levels', () => {
  const k = random(26);
  const inner = JSON.stringify({ 'X-API-Key': k, path: 'a\\b/"c"' });
  const text = JSON.stringify(n8n([httpNode('A', { sendHeaders: true, specifyHeaders: 'json', jsonHeaders: inner })]), null, 2);
  const [f] = scan(text, { rules: NO_RULES }).findings;
  assert.equal(f.rule, 'auth-header');
  assert.equal(f.location.field, 'parameters.jsonHeaders["X-API-Key"]');
  assert.equal(spanOf(text, f), k);
});

test('Make blueprints: modules are named, and the advice is Make\'s', () => {
  const k = random(32);
  const bp = {
    name: 'Scenario',
    flow: [
      { id: 1, module: 'gateway:CustomWebHook', parameters: { hook: 1 } },
      { id: 2, module: 'http:ActionSendData', mapper: { url: 'https://api.acme.example.net/x', headers: [{ name: 'X-API-Key', value: k }], qs: [] } },
    ],
    metadata: { version: 1 },
  };
  const r = scan(JSON.stringify(bp, null, 2), { rules: NO_RULES });
  assert.equal(r.format, 'make');
  const [f] = r.findings;
  assert.equal(f.location.node, 'module 2 (http:ActionSendData)');
  assert.equal(f.location.nodeType, 'http:ActionSendData');
  assert.equal(f.location.field, 'mapper.headers[0].value');
  assert.match(f.fix, /keychain/);
});

test('n8n collections name the workflow each finding is in', () => {
  const k = random(30);
  const list = [n8n([httpNode('A', {})], { name: 'First' }), n8n([httpNode('A', headers([['Authorization', `Bearer ${k}`]]))], { name: 'Second' })];
  const [f] = scan(JSON.stringify(list), { rules: NO_RULES }).findings;
  assert.equal(f.location.workflow, 'workflow 2 (Second)');
  assert.equal(f.location.node, 'A');
});

test('text that is not JSON is scanned as text, with a warning for .json files', () => {
  const k = demoKey();
  const q = random(24);
  const text = `# settings\nAPI_SECRET="${q}"\nother = '${k}'\nhttps://hooks.zapier.com/hooks/catch/1/${random(6, LOWER_ALNUM)}/\n`;
  const r = scan(text, { filename: 'notes.json', rules: rules([DEMO]) });
  assert.equal(r.format, 'text');
  assert.equal(r.warnings.length, 1);
  assert.deepEqual(r.findings.map((f) => [f.rule, f.location.start.line, spanOf(text, f) === f.secret]), [
    ['secret-field', 2, true],
    ['demo-key', 3, true],
    ['zapier-webhook-url', 4, true],
  ]);
  assert.equal(scan(text, { filename: 'notes.txt', rules: rules([DEMO]) }).warnings.length, 0);
  assert.equal(r.findings[0].location.path, null);
});

test('review items can be switched off', () => {
  const { text } = planted();
  const r = scan(text, { rules: rules([DEMO]), review: false });
  assert.equal(r.counts.review, 0);
  assert.equal(r.counts.secret, 9);
});

test('a large export is scanned in reasonable time', () => {
  const nodes = [];
  for (let i = 0; i < 400; i += 1) nodes.push(httpNode(`N${i}`, { url: `https://api.acme.example.net/${i}`, ...headers([['Content-Type', 'application/json']]), body: 'x'.repeat(200) }));
  const rows = Array.from({ length: 4000 }, (_, i) => ({ json: { id: i, name: `Person ${i}`, note: 'lorem ipsum dolor sit amet '.repeat(4) } }));
  const text = JSON.stringify(n8n(nodes, { pinData: { N0: rows } }), null, 2);
  const started = process.hrtime.bigint();
  const r = scan(text, { rules: rules([DEMO]) });
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  assert.equal(r.counts.secret, 0);
  assert.ok(ms < 10000, `${(text.length / 1e6).toFixed(1)} MB took ${ms.toFixed(0)} ms`);
});

test('Discord, Telegram and token-before-host URLs in a workflow: found, masked, explained and cleaned', () => {
  const { clean } = require('../src/clean');
  const id = `1${random(18, '0123456789').slice(1)}`;
  const hookToken = random(68, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-');
  const discord = `https://discord.com/api/webhooks/${id}/${hookToken}`;
  const bot = `${random(10, '0123456789').replace(/^k/, '1')}:A${random(34)}`;
  const token = random(40);
  const wf = n8n([
    httpNode('Discord', { url: discord }),
    httpNode('Telegram', { url: `https://api.telegram.org/bot${bot}/sendMessage` }),
    httpNode('GitHub', { url: `https://${token}@api.github.com/repos/o/r` }),
  ]);
  const text = JSON.stringify(wf, null, 2);
  const r = scan(text, { filename: 'bots.json', rules: NO_RULES });
  assert.deepEqual(r.findings.map((f) => [f.severity, f.rule, f.location.node, f.secret]), [
    ['secret', 'discord-webhook-url', 'Discord', discord],
    ['secret', 'telegram-bot-url', 'Telegram', bot],
    ['secret', 'url-password', 'GitHub', token],
  ]);
  const [d, t, g] = r.findings;
  assert.equal(d.masked, 'https://discord.com/...', 'a webhook URL shows its host only');
  assert.equal(t.masked.includes(bot.slice(4, -4)), false);
  assert.equal(g.masked.includes(token.slice(4, -4)), false);
  assert.equal(d.message, 'Anyone who has this URL can post messages to the channel, with no other sign-in.');
  assert.equal(t.message, "The URL carries the bot's token. Anyone who has it can control the bot.");
  assert.equal(g.message, 'The URL carries a password or token before its host name.');
  assert.match(d.fix, /delete the webhook in Discord and create a new one/);
  assert.match(t.fix, /@BotFather with \/token\.$/);
  assert.match(g.fix, /If this file has been shared or committed already, replace the token or change the password\.$/);
  const withPassword = scan(`postgres://bob:${random(14)}@db.internal/x`, { rules: NO_RULES }).findings[0];
  assert.equal(withPassword.message, 'The URL carries a user name and password.');
  assert.match(withPassword.fix, /If this file has been shared or committed already, change the password\.$/);

  const out = clean(text, r);
  assert.equal(out.replaced, 3);
  assert.equal(out.remaining, 0);
  for (const s of [hookToken, bot, token]) assert.equal(out.text.includes(s), false);
  assert.match(out.text, /"url": "<REMOVED_WEBHOOK_URL>"/);
  assert.match(out.text, /"url": "https:\/\/api\.telegram\.org\/bot<REMOVED_SECRET>\/sendMessage"/);
  assert.match(out.text, /"url": "https:\/\/<REMOVED_SECRET>@api\.github\.com\/repos\/o\/r"/);
});
