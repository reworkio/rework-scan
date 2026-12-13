'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isPlaceholder, isReference } = require('../src/placeholders');
const { mask, maskUrl, maskEmail } = require('../src/mask');
const { random } = require('./helpers');

test('blanks, references and masked text are placeholders', () => {
  const blanks = [
    '', '   ', 'REPLACE_WITH_OPENAI_API_KEY', 'replace-me-later', 'YOUR_API_KEY', 'your-token',
    '<api key>', '[token]', 'paste_here', 'API_KEY_HERE', 'example-key', 'dummy123', 'redacted',
    'changeme', 'null', 'true', '...', 'sk-...', 'abc\u2026', 'xxxxxxxx', '********', '\u2022\u2022\u2022\u2022',
    'aaaaaaaa', '{{ $json.token }}', '={{ $env.KEY }}', '${API_KEY}', '$API_KEY', '%API_KEY%', '@TOKEN@',
  ];
  for (const b of blanks) assert.equal(isPlaceholder(b), true, JSON.stringify(b));
});

test('random keys are not placeholders', () => {
  for (let i = 0; i < 200; i += 1) {
    const k = random(20 + (i % 40));
    assert.equal(isPlaceholder(k), false, k);
  }
});

test('references are told apart from values', () => {
  assert.equal(isReference('Bearer {{ $json.token }}'), true);
  assert.equal(isReference('${{ secrets.KEY }}'), true);
  assert.equal(isReference(random(30)), false);
});

test('a mask never shows more than eight characters of a secret', () => {
  for (let n = 1; n <= 80; n += 1) {
    const s = random(n);
    const m = mask(s);
    const shown = m.replace('...', '');
    assert.ok(shown.length <= 8, `${n}: ${m}`);
    assert.ok(shown.length <= Math.floor(n / 3), `${n}: shows a third or more`);
    if (n >= 24) assert.equal(m, `${s.slice(0, 4)}...${s.slice(-4)}`);
  }
});

test('a URL mask keeps the scheme and host only', () => {
  const token = random(32);
  assert.equal(maskUrl(`https://hook.eu1.make.com/${token}`), 'https://hook.eu1.make.com/...');
  assert.equal(maskUrl(`https://hooks.zapier.com/hooks/catch/1/${token}/`), 'https://hooks.zapier.com/...');
  // A host with a port could carry a password in a malformed URL: fall back to the plain mask.
  assert.ok(!maskUrl(`https://user:${token}@host/x`).includes(token));
});

test('an email mask keeps the first letter and the domain', () => {
  assert.equal(maskEmail('alice@corp.example'), 'a...@corp.example');
});

test('platform advice uses the approved wording (Make keychain, n8n export, Zapier delay)', () => {
  const { scan } = require('../src/scan');
  const { n8n, httpNode, headers } = require('./helpers');
  const key = random(32);
  const make = { name: 'x', metadata: {}, flow: [{ id: 1, module: 'http:ActionSendData', mapper: {
    url: `https://api.example.com/v1?api_key=${random(32)}`, headers: [{ name: 'X-Api-Key', value: key }] } }] };
  const makeFixes = scan(JSON.stringify(make, null, 2)).findings.map((f) => f.fix).join('\n');
  assert.match(makeFixes, /set Authentication type to API key, then add a keychain with the key in the Key field and the header name, rather than writing the key in a header or query parameter\./);
  assert.match(makeFixes, /set to go in the query, rather than writing the key in the URL\./);
  assert.equal(makeFixes.includes('Credentials field'), false);

  const wf = JSON.stringify(n8n([httpNode('Call', headers([['X-Api-Key', key]]))]), null, 2);
  const n8nFix = scan(wf).findings.map((f) => f.fix).join('\n');
  assert.match(n8nFix, /An export carries a credential's name and ID, not the key itself\./);
  assert.equal(n8nFix.includes('never its value'), false);

  const zap = JSON.stringify(n8n([httpNode('Zap', { url: `https://hooks.zapier.com/hooks/catch/1234567/${random(7).toLowerCase()}/` })]));
  const zapFix = scan(zap).findings.find((f) => f.rule === 'zapier-webhook-url').fix;
  assert.match(zapFix, /turn the old one off\. The old URL can keep working for a few hours after that\.$/);
});
