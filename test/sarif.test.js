'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { scan } = require('../src/scan');
const { toSarif } = require('../src/sarif');
const { random, n8n, httpNode, headers } = require('./helpers');

function planted() {
  const s = { bearer: random(40), query: random(30) };
  const wf = n8n([
    httpNode('Call Acme', {
      url: `https://api.acme.example.net/v1/items?api_key=${s.query}`,
      ...headers([['Authorization', `Bearer ${s.bearer}`]]),
    }, { credentials: { httpHeaderAuth: { id: '1', name: 'Acme (alice@corp.io)' } } }),
  ]);
  return { s, text: JSON.stringify(wf, null, 2) };
}

test('a SARIF 2.1.0 log that code scanning accepts', () => {
  const { s, text } = planted();
  const result = scan(text, { filename: 'lead.json' });
  const root = path.resolve('/repo');
  const log = toSarif([{ file: path.join(root, 'flows', 'lead.json'), result }], { version: '1.2.3', root });
  assert.equal(log.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(log.version, '2.1.0');
  assert.equal(log.runs.length, 1);
  const run = log.runs[0];
  assert.equal(run.columnKind, 'utf16CodeUnits');
  assert.equal(run.tool.driver.name, 'rework-scan');
  assert.equal(run.tool.driver.version, '1.2.3');
  assert.equal(run.tool.driver.informationUri, 'https://github.com/reworkio/rework-scan');
  const ids = run.tool.driver.rules.map((r) => r.id);
  assert.deepEqual(ids, [...new Set(result.findings.map((f) => f.rule))]);
  for (const r of run.tool.driver.rules) {
    assert.ok(r.shortDescription.text && r.fullDescription.text && r.help.text, r.id);
    assert.ok(r.shortDescription.text.length <= 1024 && r.fullDescription.text.length <= 1024);
    assert.equal(typeof r.properties['security-severity'], 'string');
    assert.ok(r.properties.tags.includes('security'));
  }
  const header = run.tool.driver.rules.find((r) => r.id === 'auth-header');
  assert.equal(header.properties['security-severity'], '8.0');
  assert.deepEqual(header.properties.tags, ['security', 'secret']);
  const cred = run.tool.driver.rules.find((r) => r.id === 'credential-name');
  assert.ok(Number(cred.properties['security-severity']) < 7);

  assert.equal(run.results.length, result.findings.length);
  run.results.forEach((r, i) => {
    const f = result.findings[i];
    assert.equal(r.ruleId, f.rule);
    assert.equal(run.tool.driver.rules[r.ruleIndex].id, f.rule);
    assert.equal(r.level, f.severity === 'secret' ? 'error' : 'note');
    assert.ok(r.message.text.startsWith(f.title));
    if (f.masked) assert.ok(r.message.text.includes(f.masked));
    assert.ok(r.message.text.includes('node "Call Acme"'));
    const loc = r.locations[0].physicalLocation;
    assert.deepEqual(loc.artifactLocation, { uri: 'flows/lead.json', uriBaseId: '%SRCROOT%' });
    assert.deepEqual(loc.region, {
      startLine: f.location.start.line,
      startColumn: f.location.start.column,
      endLine: f.location.end.line,
      endColumn: f.location.end.column,
    });
    assert.deepEqual(r.partialFingerprints, { 'reworkScan/v1': f.fingerprint });
  });
  const json = JSON.stringify(log);
  for (const v of Object.values(s)) assert.ok(!json.includes(v), 'a secret reached the SARIF log');
});

test('paths: encoded, forward slashes, and a file URL outside the root', () => {
  const result = scan(`{"password": "${random(30)}"}`);
  const root = path.resolve('/repo');
  const inside = toSarif([{ file: path.join(root, 'my flows', 'a#1.json'), result }], { root });
  assert.equal(inside.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'my%20flows/a%231.json');
  const outside = toSarif([{ file: path.resolve('/elsewhere/b.json'), result }], { root });
  const loc = outside.runs[0].results[0].locations[0].physicalLocation.artifactLocation;
  assert.ok(loc.uri.startsWith('file:///'), loc.uri);
  assert.equal(loc.uriBaseId, undefined);
});

test('no findings is still a valid log; read errors become notifications', () => {
  const log = toSarif([{ file: 'a.json', result: scan('{}') }, { file: 'b.json', error: 'denied' }], { root: '/repo' });
  const run = log.runs[0];
  assert.deepEqual(run.results, []);
  assert.deepEqual(run.tool.driver.rules, []);
  assert.equal(run.invocations[0].executionSuccessful, false);
  assert.match(run.invocations[0].toolExecutionNotifications[0].message.text, /b\.json: denied/);
});
