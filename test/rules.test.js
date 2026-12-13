'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const data = require('../src/rules/gitleaks.json');
const { scan } = require('../src/scan');
const { random, n8n, httpNode, headers, spanOf, ALNUM } = require('./helpers');

test('the provider rules are the pinned gitleaks release', () => {
  assert.equal(data.source.name, 'gitleaks');
  assert.equal(data.source.version, 'v8.30.1');
  assert.equal(data.source.commit, '83d9cd684c87d95d656c1458ef04895a7f1cbd8e');
  assert.equal(data.source.sha256, 'e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf');
  assert.equal(data.rules.length + data.excluded.length, 222);
  assert.deepEqual(data.excluded.map((e) => e.id), ['pkcs12-file']);
});

test('the two curl rules are rewritten so they cannot stall, and say so', () => {
  assert.deepEqual(data.rewritten.map((e) => e.id), ['curl-auth-header', 'curl-auth-user']);
  for (const id of ['curl-auth-header', 'curl-auth-user']) {
    assert.match(data.rewritten.find((x) => x.id === id).reason, /exponential time/, id);
    const r = data.rules.find((x) => x.id === id);
    // The line break no longer matches a lone carriage return.
    assert.equal(r.regex.source.includes('[\\r\\n]{1,2}'), false, id);
    assert.equal(new RegExp(r.regex.source, r.regex.flags).test(`curl\r\r-u admin:s3cret `), id === 'curl-auth-user', id);
  }
  // Before the rewrite, this text took longer than 20 seconds.
  const text = `curl ${'\r'.repeat(200)}`;
  const t0 = process.hrtime.bigint();
  scan(text);
  assert.ok(Number(process.hrtime.bigint() - t0) / 1e6 < 2000);
});

test('a password or token in a curl command is still found', () => {
  // Built at run time, so no complete credential is written in this file.
  const pw = `Q${random(15, ALNUM)}7`;
  const tok = random(40, ALNUM);
  const cases = [
    [`curl -u admin:${pw} https://example.com/api`, 'curl-auth-user'],
    [`curl --user admin:${pw} https://example.com/api`, 'curl-auth-user'],
    [`curl -H "Authorization: Bearer ${tok}" https://example.com/api`, 'curl-auth-header'],
    [`curl -X POST \\\r\n  -H "Authorization: Bearer ${tok}" \\\r\n  https://example.com/api`, 'curl-auth-header'],
  ];
  for (const [text, rule] of cases) {
    assert.deepEqual(scan(text).findings.map((f) => f.rule), [rule], text);
  }
});

// Every rule and allowlist pattern, on runs of one character after its own
// keywords. The two curl rules as gitleaks writes them took seconds at this
// length (and grew about 17 times per 20 more characters); every rule here
// takes under 3 ms, so 250 ms leaves room for a slow machine and still fails
// on the next rule of that kind a gitleaks upgrade brings in.
test('no provider pattern backtracks badly on repeated characters', () => {
  const FILLS = ['\r', '\n', '\r\n', ' ', '\t', 'a', 'A', '0', '-', '_', '=', '"', "'", ':', '/', '.', '\\', '+', '@'];
  const slow = [];
  for (const r of data.rules) {
    const patterns = [r.regex];
    for (const a of r.allowlists || []) patterns.push(...(a.regexes || []));
    const heads = ['', ...(r.keywords || []).slice(0, 3).flatMap((k) => [`${k} `, `${k}=`])];
    for (const p of patterns) {
      const re = new RegExp(p.source, `${p.flags}g`);
      for (const head of heads) {
        for (const fill of FILLS) {
          const text = `${head}${fill.repeat(56)}!`;
          const t0 = process.hrtime.bigint();
          re.lastIndex = 0;
          let m;
          while ((m = re.exec(text)) !== null) if (m[0] === '') re.lastIndex++;
          const ms = Number(process.hrtime.bigint() - t0) / 1e6;
          if (ms > 250) slow.push(`${r.id} ${JSON.stringify(head + fill)} ${ms.toFixed(0)} ms`);
        }
      }
    }
  }
  assert.deepEqual(slow, []);
});

test('every rule compiles, with no flag that changes how matching works', () => {
  for (const r of data.rules) {
    assert.match(r.regex.flags, /^[ism]*$/, r.id);
    assert.doesNotThrow(() => new RegExp(r.regex.source, `${r.regex.flags}gd`), r.id);
    for (const k of r.keywords || []) assert.equal(k, k.toLowerCase(), r.id);
  }
});

// Keys are assembled here from a known prefix and random characters, so no
// complete key is ever written in this file.
const anthropicLike = () => `sk-ant-api03-${random(93)}AA`;

test('a provider rule names the provider, even inside a header', () => {
  const key = anthropicLike();
  const text = JSON.stringify(n8n([httpNode('Claude', headers([['x-api-key', key]]))]), null, 2);
  const [f, ...rest] = scan(text).findings;
  assert.deepEqual(rest, []);
  assert.equal(f.rule, 'anthropic-api-key');
  assert.equal(spanOf(text, f), key);
  assert.match(f.message, /Anthropic/);
  assert.match(f.fix, /n8n credential/);
});

test('a Slack webhook URL is found by its provider rule', () => {
  const url = `https://hooks.slack.com/services/${random(44)}`;
  const text = JSON.stringify(n8n([httpNode('Slack', { url })]));
  assert.deepEqual(scan(text).findings.map((f) => f.rule), ['slack-webhook-url']);
});

test("gitleaks' generic rule covers secret-sounding names that ours do not", () => {
  const stop = new Set();
  for (const r of data.rules) for (const a of r.allowlists || []) for (const w of a.stopwords || []) stop.add(w);
  let value;
  do value = random(32, ALNUM); while ([...stop].some((w) => value.toLowerCase().includes(w)));
  const text = JSON.stringify({ settings: { myServiceToken: value } }, null, 2);
  const found = scan(text).findings;
  assert.deepEqual(found.map((f) => [f.rule, spanOf(text, f)]), [['generic-api-key', value]]);
});

test('template-style placeholders give no findings with the full rule set', () => {
  const wf = n8n([
    httpNode('OpenAI', { url: 'https://api.openai.com/v1/chat/completions', ...headers([['Authorization', 'Bearer REPLACE_WITH_OPENAI_API_KEY'], ['Content-Type', 'application/json']]) }),
    httpNode('Airtable', { url: 'https://api.airtable.com/v0/REPLACE_WITH_AIRTABLE_BASE_ID/Drafts', ...headers([['Authorization', 'Bearer REPLACE_WITH_AIRTABLE_TOKEN']]) }),
    httpNode('Mindee', { url: 'https://api.mindee.net/v1/products/mindee/invoices/v4/predict', ...headers([['Authorization', 'Token REPLACE_WITH_MINDEE_API_KEY']]) }),
    httpNode('Supabase', { url: 'REPLACE_WITH_SUPABASE_URL/rest/v1/rpc/match_documents', ...headers([['apikey', 'REPLACE_WITH_SUPABASE_SERVICE_KEY'], ['Authorization', 'Bearer REPLACE_WITH_SUPABASE_SERVICE_KEY']]) }),
    httpNode('Slack', { url: 'REPLACE_WITH_SLACK_WEBHOOK_URL' }),
    { name: 'Email', type: 'n8n-nodes-base.emailSend', parameters: { fromEmail: 'hello@yourcompany.com', toEmail: "={{ $('Map').first().json.email }}", text: '=Hi {{ $json.firstName }},\n\nThanks for reaching out.' } },
    { name: 'Code', type: 'n8n-nodes-base.code', parameters: { jsCode: "const items = $input.all();\nreturn items.map((i) => ({ json: { id: i.json.id, token_count: 0 } }));" } },
  ], { pinData: {}, settings: { executionOrder: 'v1' } });
  assert.deepEqual(scan(JSON.stringify(wf, null, 2)).findings, []);
});
