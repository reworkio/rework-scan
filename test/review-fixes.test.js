'use strict';

// One test per problem the review of the first build found, so none comes back.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { scan } = require('../src/scan');
const { maskUrl } = require('../src/mask');
const { decode, encode } = require('../src/decode');
const W = require('../src/workflow-rules');
const M = require('../src/messages');
const { random, n8n, httpNode, headers, LOWER_ALNUM } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'src', 'cli');
const ACTION = path.join(ROOT, 'src', 'action');

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'rework-scan-fix-'));
}

function cli(args, cwd) {
  const r = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

function githubKey() {
  return `ghp_${random(36)}`;
}

test('a secret used as an object key is masked in the path, the field and the fingerprint', () => {
  const k = githubKey();
  const text = JSON.stringify({ tokens: { [k]: { owner: 'ci', password: random(20) } }, pairs: [{ name: k, value: random(20) }] });
  const r = scan(text, { filename: 'cfg.json' });
  assert.ok(r.findings.some((f) => f.rule === 'github-pat' && f.location.path.startsWith('$.tokens[')));
  assert.ok(!JSON.stringify(r.findings).includes(k), 'the key appears in full');
  // The value nested under the key is still found, with the key masked in its path.
  const nested = r.findings.find((f) => f.rule === 'secret-field' && f.location.path.endsWith('.password'));
  assert.ok(nested);
  assert.ok(!nested.location.path.includes(k));

  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'cfg.json'), text);
  for (const format of ['text', 'json', 'sarif']) {
    const out = cli(['--format', format, 'cfg.json'], dir);
    assert.equal(out.code, 1);
    assert.ok(!out.stdout.includes(k) && !out.stderr.includes(k), `${format} output shows the key`);
  }
});

test('a masked URL never keeps what comes before an @', () => {
  const token = random(30);
  assert.equal(maskUrl(`https://${token}@n8n.acme-corp.io/webhook/lead`), 'https://n8n.acme-corp.io/...');
  assert.equal(maskUrl(`https://user:${token}@h.acme-corp.io:8443/x`), 'https://h.acme-corp.io:8443/...');
  assert.equal(maskUrl('https://hooks.zapier.com/hooks/catch/1/abc/'), 'https://hooks.zapier.com/...');

  const wf = n8n([httpNode('Lead', { url: `https://${token}@n8n.acme-corp.io/webhook/lead` })]);
  const r = scan(JSON.stringify(wf), { filename: 'w.json' });
  assert.ok(r.findings.length > 0);
  assert.ok(!JSON.stringify(r.findings).includes(token));
});

test('nested JSON inside strings cannot exhaust the stack, and the limit is reported', () => {
  let s = JSON.stringify({ note: 'x' });
  for (let l = 0; l < 5; l += 1) s = `${'['.repeat(450)}${JSON.stringify(s)}${']'.repeat(450)}`;
  const r = scan(s, { filename: 'nest.json' });
  assert.deepEqual(r.warnings, [M.WARNINGS.embeddedTooDeep]);

  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'nest.json'), s);
  fs.writeFileSync(path.join(dir, 'other.json'), JSON.stringify({ password: random(24) }));
  const out = cli(['.'], dir);
  assert.equal(out.code, 1, out.stderr);
  assert.match(out.stdout, /other\.json/);
  assert.doesNotMatch(out.stderr, /RangeError/);

  // JSON wrapped in strings past the limit: the warning says the reading stopped.
  const key = random(30);
  let o = { apiKey: key };
  for (let d = 0; d < 7; d += 1) o = { x: JSON.stringify(o) };
  assert.deepEqual(scan(JSON.stringify(o), { filename: 'a.json' }).warnings, [M.WARNINGS.embeddedTooDeep]);
});

test('many findings on one long line take linear time, not quadratic', () => {
  let code = '';
  for (let i = 0; i < 20000; i += 1) code += `token="${random(30)}";`;
  const wf = n8n([{ name: 'Code', type: 'n8n-nodes-base.code', parameters: { jsCode: code } }]);
  let t0 = Date.now();
  const r = scan(JSON.stringify(wf), { filename: 'w.json' });
  const json = Date.now() - t0;
  assert.ok(r.counts.secret > 19000);

  let broken = '{';
  for (let i = 0; i < 20000; i += 1) broken += `"token":"${random(30)}",`;
  t0 = Date.now();
  scan(broken, { filename: 'b.json' });
  const text = Date.now() - t0;
  // Before the fix these took 106 s and 79 s; after, about 1 s each.
  assert.ok(json < 15000 && text < 15000, `json ${json} ms, text ${text} ms`);
});

test('a workflow with many nodes is placed in linear time', () => {
  const nodes = [];
  for (let i = 0; i < 20000; i += 1) {
    nodes.push({ id: `n${i}`, name: `Hook ${i}`, type: 'n8n-nodes-base.webhook', webhookId: `${random(8, LOWER_ALNUM)}-${i}`, parameters: { path: `p${i}` } });
  }
  const t0 = Date.now();
  const r = scan(JSON.stringify({ nodes, connections: {} }), { filename: 'w.json' });
  const ms = Date.now() - t0;
  assert.equal(r.counts.review, 20000);
  assert.equal(r.findings[19999].location.path, '$.nodes[19999].webhookId');
  // Before the fix this took 10.5 s; after, under 2 s.
  assert.ok(ms < 10000, `${ms} ms`);
});

test('UTF-16 files are decoded, cleaned copies keep their encoding, and other bytes are refused', () => {
  const secret = random(40);
  const text = JSON.stringify(n8n([httpNode('Call', headers([['Authorization', `Bearer ${secret}`]]))]), null, 2);

  for (const encoding of ['utf16le', 'utf16be', 'utf8']) {
    const bytes = encode(text, encoding);
    assert.equal(decode(bytes).text, text);
    assert.equal(decode(bytes).encoding, encoding);
  }
  const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text)]);
  assert.equal(encode(decode(bom).text, 'utf8').compare(bom), 0, 'a UTF-8 byte order mark is kept');

  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'u16.json'), encode(text, 'utf16le'));
  const out = cli(['--clean', 'clean', 'u16.json'], dir);
  assert.equal(out.code, 1, out.stdout + out.stderr);
  assert.match(out.stdout, /Authorization/);
  const cleaned = fs.readFileSync(path.join(dir, 'clean', 'u16.json'));
  assert.equal(cleaned[0], 0xff);
  assert.equal(cleaned[1], 0xfe);
  const back = decode(cleaned).text;
  assert.ok(!back.includes(secret));
  assert.doesNotThrow(() => JSON.parse(back));

  fs.writeFileSync(path.join(dir, 'latin1.json'), Buffer.from('{"name": "Café"}', 'latin1'));
  const bad = cli(['latin1.json'], dir);
  assert.equal(bad.code, 2);
  assert.match(bad.stderr, /not UTF-8 or UTF-16 text/);
});

test('words, labels and identifiers in key fields are not taken for keys', () => {
  const words = ['headerAuth', 'Contraseña', 'Código', 'Schlüssel', 'API-Schlüssel', 'Mot_de_passe', 'Пароль', 'session_token', 'accessToken'];
  for (const w of words) assert.equal(W.keyedCandidate('field', w, false), null, w);
  for (const v of [random(16), random(24), 'correcthorsebatterystaple', 'kQzWbRtYpLmN']) {
    assert.ok(W.keyedCandidate('field', v, false), v);
  }
  const i18n = { es: { password: 'Contraseña', token: 'Código' }, de: { token: 'Schlüssel' }, fr: { password: 'Mot_de_passe' } };
  assert.equal(scan(JSON.stringify(i18n), { filename: 'i18n.json' }).findings.filter((f) => f.rule === 'secret-field').length, 0);
});

test('a header whose name ends like a credential is read as one', () => {
  for (const name of ['X-Secret', 'X-Api-Token', 'X-Custom-Auth']) {
    for (let i = 0; i < 20; i += 1) {
      const wf = n8n([httpNode('Call', headers([[name, random(32, '0123456789abcdef')]]))]);
      const r = scan(JSON.stringify(wf), { filename: 'w.json' });
      assert.ok(r.findings.some((f) => f.rule === 'auth-header' || f.severity === 'secret'), name);
    }
  }
  assert.equal(W.keyKind('Idempotency-Key', true), null);
  assert.equal(W.keyKind('X-Secret', false), null, 'outside a header list the name is not enough');
});

test('image file names are not email addresses', () => {
  const found = W.emailFindings('https://cdn.acme-corp.io/logo@2x.png icon@3x.webp banner@2x.JPG dana@acme-corp.io');
  assert.equal(found.length, 1);
});

test('the release moves the major tag only after staging, and never for a prerelease', () => {
  const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'release.yml'), 'utf8');
  const job = yml.slice(yml.indexOf('  move-major-tag:'));
  assert.match(job, /\n    needs: stage-npm\n/);
  assert.match(job, /\n    if: \$\{\{ !github\.event\.release\.prerelease \}\}\n/);
  const caseBlock = job.slice(job.indexOf('case "$TAG" in'), job.indexOf('esac'));
  assert.ok(caseBlock.indexOf('*-*)') > 0 && caseBlock.indexOf('*-*)') < caseBlock.indexOf('v[0-9]'), 'prereleases are matched first');
});

test('a clean folder that does not exist yet, under a symlink into a scanned folder, is refused', () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, 'flows'));
  fs.writeFileSync(path.join(dir, 'flows', 'a.json'), JSON.stringify({ password: random(24) }));
  fs.symlinkSync('flows', path.join(dir, 'linkout'));
  const out = cli(['--clean', 'linkout/new', 'flows'], dir);
  assert.equal(out.code, 2);
  assert.deepEqual(fs.readdirSync(path.join(dir, 'flows')), ['a.json']);
});

test('read errors reach the JSON and SARIF reports', () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'a.json'), '{"name": "fine"}');
  const sarif = cli(['--format', 'sarif', 'a.json', 'missing.json'], dir);
  assert.equal(sarif.code, 2);
  const run = JSON.parse(sarif.stdout).runs[0];
  assert.equal(run.invocations[0].executionSuccessful, false);
  assert.match(run.invocations[0].toolExecutionNotifications[0].message.text, /missing\.json/);

  const json = cli(['--format', 'json', 'a.json', 'missing.json'], dir);
  assert.equal(json.code, 2);
  const report = JSON.parse(json.stdout);
  assert.equal(report.errors.length, 1);
  assert.equal(report.errors[0].file, 'missing.json');
});

test('file names cannot send terminal escapes through clean notes or errors', () => {
  const dir = tmp();
  const name = '\u001b]0;pwned\u0007\u001b[2Ja.json';
  fs.mkdirSync(path.join(dir, 'in'));
  fs.writeFileSync(path.join(dir, 'in', name), JSON.stringify({ password: random(24) }));
  const out = cli(['--clean', 'out', 'in'], dir);
  assert.equal(out.code, 1);
  assert.ok(!/\u001b|\u0007/.test(out.stdout + out.stderr), 'a control character reached the terminal');
});

test('the job summary does not render Markdown from a file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rework-scan-action-'));
  const runner = fs.mkdtempSync(path.join(os.tmpdir(), 'rework-scan-runner-'));
  const output = path.join(runner, 'output');
  const summary = path.join(runner, 'summary');
  fs.writeFileSync(output, '');
  fs.writeFileSync(summary, '');
  const wf = n8n([httpNode('N [x](https://evil.example) *b* _i_', headers([['Authorization', `Bearer ${random(40)}`]]))]);
  fs.writeFileSync(path.join(dir, 'w.json'), JSON.stringify(wf));
  const env = { ...process.env, GITHUB_WORKSPACE: dir, GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary };
  for (const k of Object.keys(env)) if (k.startsWith('INPUT_')) delete env[k];
  spawnSync(process.execPath, [ACTION], { cwd: os.tmpdir(), env, encoding: 'utf8' });
  const md = fs.readFileSync(summary, 'utf8');
  assert.match(md, /N &#91;x&#93;&#40;https:\/\/evil\.example&#41; &#42;b&#42; &#95;i&#95;/);
  assert.doesNotMatch(md, /\[x\]\(https/);
});
