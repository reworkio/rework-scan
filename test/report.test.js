'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan } = require('../src/scan');
const { formatText, useColor } = require('../src/report');
const { random, n8n, httpNode, headers } = require('./helpers');

function planted() {
  const s = { bearer: random(40), query: random(30) };
  const wf = n8n(
    [
      httpNode('Call Acme', {
        url: `https://api.acme.example.net/v1/items?api_key=${s.query}`,
        ...headers([['Authorization', `Bearer ${s.bearer}`]]),
      }, { credentials: { httpHeaderAuth: { id: '1', name: 'Acme (alice@corp.io)' } } }),
    ],
  );
  return { s, text: JSON.stringify(wf, null, 2) };
}

test('lists each finding with where it is, the masked value, the message and the fix', () => {
  const { s, text } = planted();
  const result = scan(text, { filename: 'flow.json' });
  const out = formatText([{ file: 'flow.json', result }]);
  assert.match(out, /^flow\.json \(n8n workflow\)$/m);
  assert.match(out, /Secret {2}Key in a request header {2}line \d+, column \d+/);
  assert.match(out, /Where: node "Call Acme", field parameters\.headerParameters\.parameters\[0\]\.value/);
  assert.match(out, /Review {2}Credential name/);
  assert.match(out, /Fix: Keep the key in an n8n credential/);
  for (const f of result.findings) if (f.masked) assert.ok(out.includes(`Value: ${f.masked}`));
  assert.match(out, /Scanned 1 file\. Found 2 secrets and 1 item to review in 1 file\.\n$/);
  for (const v of Object.values(s)) assert.ok(!out.includes(v), 'a secret was printed');
  assert.ok(!out.includes('\u001b['), 'colour without asking');
});

test('colour only when asked, and never for NO_COLOR', () => {
  const { text } = planted();
  const out = formatText([{ file: 'a.json', result: scan(text) }], { color: true });
  assert.ok(out.includes('\u001b[31m'));
  assert.equal(useColor({ isTTY: true }, {}), true);
  assert.equal(useColor({ isTTY: true }, { NO_COLOR: '1' }), false);
  assert.equal(useColor({ isTTY: false }, {}), false);
  assert.equal(useColor(undefined, {}), false);
});

test('clean files are counted but not listed; read errors are listed', () => {
  const clean = scan('{"a": 1}', { filename: 'clean.json' });
  const out = formatText([
    { file: 'clean.json', result: clean },
    { file: 'gone.json', error: 'no such file' },
  ]);
  assert.ok(!out.includes('clean.json'));
  assert.match(out, /gone\.json\n {2}Could not read this file: no such file/);
  assert.match(out, /Scanned 1 file\. Nothing found\. 1 file could not be read\.\n$/);
  assert.equal(formatText([]), 'No files were scanned.\n');
});

test('warnings are shown as notes, and control characters from the file are not printed', () => {
  const text = `{"name": "x\\u001b[2J", "nodes": [{"name": "Bad\\u001b[31m", "type": "n8n-nodes-base.httpRequest", "parameters": {"headerParameters": {"parameters": [{"name": "Authorization", "value": "Bearer ${random(40)}"}]}}}], "connections": {}}`;
  const out = formatText([{ file: 'w.json', result: scan(text) }]);
  assert.ok(!out.includes('\u001b'), 'an escape sequence from the file reached the terminal');
  const broken = formatText([{ file: 'b.json', result: scan('{"a": ', { filename: 'b.json' }) }]);
  assert.match(broken, /Note: Not valid JSON/);
});
