'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { escapeData, escapeProperty, command, outputLine } = require('../src/action');
const { random, n8n, httpNode, headers } = require('./helpers');

const ACTION = path.join(__dirname, '..', 'src', 'action');

function workspace() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rework-scan-action-'));
  const runner = fs.mkdtempSync(path.join(os.tmpdir(), 'rework-scan-runner-'));
  const output = path.join(runner, 'output');
  const summary = path.join(runner, 'summary');
  fs.writeFileSync(output, '');
  fs.writeFileSync(summary, '');
  return { dir, output, summary };
}

// The runner passes inputs as INPUT_<NAME>, upper case, hyphens kept.
function action(ws, inputs = {}) {
  const env = { ...process.env, GITHUB_WORKSPACE: ws.dir, GITHUB_OUTPUT: ws.output, GITHUB_STEP_SUMMARY: ws.summary };
  for (const k of Object.keys(env)) if (k.startsWith('INPUT_')) delete env[k];
  for (const [name, value] of Object.entries(inputs)) env[`INPUT_${name.toUpperCase()}`] = value;
  const r = spawnSync(process.execPath, [ACTION], { cwd: os.tmpdir(), env, encoding: 'utf8' });
  return {
    code: r.status,
    stdout: r.stdout,
    stderr: r.stderr,
    output: fs.readFileSync(ws.output, 'utf8'),
    summary: fs.readFileSync(ws.summary, 'utf8'),
  };
}

function plant(ws) {
  const secrets = [random(40), random(32)];
  const wf = n8n([
    httpNode('Call, Acme: 100%', headers([['Authorization', `Bearer ${secrets[0]}`], ['X-API-Key', secrets[1]]]), {
      credentials: { httpHeaderAuth: { id: '1', name: 'Acme (alice@corp.io)' } },
    }),
  ]);
  const file = path.join(ws.dir, 'flows', 'my flow.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(wf, null, 2));
  return secrets;
}

function assertNoSecret(secrets, ...outputs) {
  for (const out of outputs) for (const s of secrets) assert.ok(!String(out).includes(s), `${s.slice(0, 3)} leaked`);
}

test('workflow command escaping follows the runner', () => {
  assert.equal(escapeData('a%b\r\nc:d,e'), 'a%25b%0D%0Ac:d,e');
  assert.equal(escapeProperty('a%b\r\nc:d,e'), 'a%25b%0D%0Ac%3Ad%2Ce');
  assert.equal(command('error', { file: 'a,b.json', line: 3 }, 'x\ny'), '::error file=a%2Cb.json,line=3::x%0Ay');
  assert.equal(command('notice', {}, 'hi'), '::notice::hi');
  assert.equal(outputLine('secrets', 3), 'secrets=3\n');
  assert.match(outputLine('x', 'a\nb'), /^x<<ghadelimiter_[0-9a-f-]+\na\nb\nghadelimiter_[0-9a-f-]+\n$/);
});

test('annotations, summary, outputs and SARIF, with masked values only', () => {
  const ws = workspace();
  const secrets = plant(ws);
  const r = action(ws, { path: 'flows', 'fail-on': 'secret', 'sarif-file': 'reports/scan.sarif', review: 'true' });
  assert.equal(r.code, 1, r.stdout + r.stderr);

  const annotations = r.stdout.split('\n').filter((l) => l.startsWith('::'));
  assert.equal(annotations.length, 3);
  const errors = annotations.filter((l) => l.startsWith('::error '));
  const notices = annotations.filter((l) => l.startsWith('::notice '));
  assert.equal(errors.length, 2);
  assert.equal(notices.length, 1);
  assert.match(errors[0], /^::error file=flows\/my flow\.json,line=\d+,col=\d+,endLine=\d+,endColumn=\d+,title=Key in a request header::Value: \S+\. The Authorization header/);
  assert.ok(!/[\r\n]/.test(errors[0]));

  assert.match(r.output, /^secrets=2$/m);
  assert.match(r.output, /^review=1$/m);
  assert.match(r.output, /^sarif-file=reports\/scan\.sarif$/m);

  assert.match(r.summary, /^## rework-scan$/m);
  assert.match(r.summary, /Scanned 1 file and found 2 secrets and 1 item to review\./);
  assert.match(r.summary, /\| Severity \| File \| Line \| Finding \| Where \| Value \|/);
  assert.match(r.summary, /node "Call, Acme: 100%"/);

  const sarif = fs.readFileSync(path.join(ws.dir, 'reports', 'scan.sarif'), 'utf8');
  const log = JSON.parse(sarif);
  assert.equal(log.runs[0].results.length, 3);
  assert.equal(log.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'flows/my%20flow.json');

  assertNoSecret(secrets, r.stdout, r.stderr, r.output, r.summary, sarif);
});

test('defaults: path ., fail on secrets, no SARIF', () => {
  const ws = workspace();
  plant(ws);
  const r = action(ws);
  assert.equal(r.code, 1);
  assert.match(r.output, /^sarif-file=$/m);
  assert.ok(!fs.existsSync(path.join(ws.dir, 'reports')));

  assert.equal(action(ws, { 'fail-on': 'never' }).code, 0);
  const noReview = action(ws, { review: 'false', 'fail-on': 'review' });
  assert.equal(noReview.code, 1);
  assert.match(noReview.output, /^review=0$/m);
  assert.equal(noReview.stdout.split('\n').filter((l) => l.startsWith('::notice')).length, 0);
});

test('a clean workspace passes; bad inputs and missing paths fail', () => {
  const ws = workspace();
  fs.writeFileSync(path.join(ws.dir, 'ok.json'), '{"name": "fine"}');
  const ok = action(ws, { 'fail-on': 'review' });
  assert.equal(ok.code, 0, ok.stdout);
  assert.match(ok.summary, /Scanned 1 file\. Nothing found\./);
  assert.match(ok.output, /^secrets=0$/m);

  const bad = action(ws, { 'fail-on': 'sometimes' });
  assert.equal(bad.code, 2);
  assert.match(bad.stdout, /^::error::The input fail-on does not accept "sometimes"/m);

  const missing = action(ws, { path: 'nope' });
  assert.equal(missing.code, 2);
  assert.match(missing.stdout, /^::error::nope does not exist\./m);
});
