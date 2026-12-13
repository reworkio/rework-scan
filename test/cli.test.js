'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { random, n8n, httpNode, headers } = require('./helpers');

const CLI = path.join(__dirname, '..', 'src', 'cli');
const VERSION = require('../package.json').version;

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'rework-scan-cli-'));
}

function cli(args, options = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd: options.cwd,
    input: options.input,
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1', ...(options.env || {}) },
  });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

/** A workflow with secrets made up at run time, and the list of them. */
function workflow() {
  const secrets = [random(40), random(32), random(30)];
  const wf = n8n([
    httpNode('Call Acme', {
      url: `https://api.acme.example.net/v1/items?api_key=${secrets[2]}`,
      ...headers([['Authorization', `Bearer ${secrets[0]}`], ['X-API-Key', secrets[1]]]),
    }, { credentials: { httpHeaderAuth: { id: '1', name: 'Acme (alice@corp.io)' } } }),
  ]);
  return { secrets, text: JSON.stringify(wf, null, 2) };
}

function reviewOnly() {
  return JSON.stringify(n8n([{ name: 'Mail', type: 'n8n-nodes-base.emailSend', parameters: { toEmail: 'dana@realco.io' } }]), null, 2);
}

function write(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

function assertNoSecret(secrets, ...outputs) {
  for (const out of outputs) for (const s of secrets) assert.ok(!String(out).includes(s), `${s.slice(0, 3)} leaked`);
}

test('exit codes follow --fail-on', () => {
  const dir = tmp();
  const { secrets, text } = workflow();
  write(path.join(dir, 'secret', 'a.json'), text);
  write(path.join(dir, 'review', 'b.json'), reviewOnly());
  write(path.join(dir, 'none', 'c.json'), '{"name": "fine"}');

  const r = cli(['secret'], { cwd: dir });
  assert.equal(r.code, 1, r.stderr);
  assert.match(r.stdout, /Found 3 secrets and 1 item to review in 1 file/);
  assertNoSecret(secrets, r.stdout, r.stderr);

  assert.equal(cli(['none'], { cwd: dir }).code, 0);
  assert.equal(cli(['review'], { cwd: dir }).code, 0);
  assert.equal(cli(['--fail-on', 'review', 'review'], { cwd: dir }).code, 1);
  assert.equal(cli(['--fail-on=never', 'secret'], { cwd: dir }).code, 0);
  assert.equal(cli(['--fail-on', 'review', '--no-review', 'review'], { cwd: dir }).code, 0);
});

test('usage errors and unreadable paths exit 2 with a message on stderr', () => {
  const dir = tmp();
  for (const args of [[], ['--format', 'xml', '.'], ['--bogus', '.'], ['--fail-on'], ['-', '-'], ['missing.json']]) {
    const r = cli(args, { cwd: dir, input: '' });
    assert.equal(r.code, 2, args.join(' '));
    assert.equal(r.stdout, '');
    assert.ok(r.stderr.trim().length > 0);
  }
  assert.match(cli(['missing.json'], { cwd: dir }).stderr, /missing\.json does not exist/);
  const v = cli(['--version']);
  assert.equal(v.code, 0);
  assert.equal(v.stdout.trim(), VERSION);
  const h = cli(['--help']);
  assert.equal(h.code, 0);
  assert.match(h.stdout, /Usage:/);
  assert.match(h.stdout, /--fail-on/);
});

test('JSON report: shape, masked values only', () => {
  const dir = tmp();
  const { secrets, text } = workflow();
  write(path.join(dir, 'a.json'), text);
  const r = cli(['--format', 'json', 'a.json'], { cwd: dir });
  assert.equal(r.code, 1);
  const report = JSON.parse(r.stdout);
  assert.equal(report.version, VERSION);
  assert.deepEqual(report.counts, { secret: 3, review: 1 });
  assert.equal(report.files.length, 1);
  const [file] = report.files;
  assert.deepEqual(Object.keys(file), ['file', 'format', 'counts', 'findings', 'warnings']);
  assert.equal(file.file, 'a.json');
  assert.equal(file.format, 'n8n');
  assert.ok(file.findings.every((f) => typeof f.masked === 'string' && f.fingerprint && !('secret' in f)));
  assertNoSecret(secrets, r.stdout, r.stderr);

  const nr = JSON.parse(cli(['--format', 'json', '--no-review', 'a.json'], { cwd: dir }).stdout);
  assert.deepEqual(nr.counts, { secret: 3, review: 0 });
  assert.ok(nr.files[0].findings.every((f) => f.severity === 'secret'));
});

test('SARIF written with --output, paths relative to the current folder', () => {
  const dir = tmp();
  const { secrets, text } = workflow();
  write(path.join(dir, 'flows', 'sub dir', 'a.json'), text);
  const r = cli(['--format', 'sarif', '--output', 'out/results.sarif', 'flows'], { cwd: dir });
  assert.equal(r.code, 1, r.stderr);
  assert.equal(r.stdout, '');
  const raw = fs.readFileSync(path.join(dir, 'out', 'results.sarif'), 'utf8');
  const log = JSON.parse(raw);
  assert.equal(log.version, '2.1.0');
  assert.equal(log.runs[0].results.length, 4);
  assert.equal(log.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'flows/sub%20dir/a.json');
  assertNoSecret(secrets, raw, r.stderr);
  // The report never replaces a file being scanned.
  const clash = cli(['--output', 'flows/sub dir/a.json', 'flows'], { cwd: dir });
  assert.equal(clash.code, 2);
  assert.equal(fs.readFileSync(path.join(dir, 'flows', 'sub dir', 'a.json'), 'utf8'), text);
});

test('reads standard input with -', () => {
  const { secrets, text } = workflow();
  const r = cli(['-'], { input: text });
  assert.equal(r.code, 1, r.stderr);
  assert.match(r.stdout, /^stdin \(n8n workflow\)$/m);
  assertNoSecret(secrets, r.stdout, r.stderr);
  const plain = cli(['--format', 'json', '-'], { input: `token = "${secrets[0]}"\n` });
  assert.equal(JSON.parse(plain.stdout).files[0].format, 'text');
});

test('the folder walk: *.json only, skips node_modules, .git, lockfiles, symlinks and huge files', () => {
  const dir = tmp();
  const outside = tmp();
  const { secrets, text } = workflow();
  write(path.join(dir, 'scan', 'keep.JSON'), text);
  write(path.join(dir, 'scan', 'deep', 'keep2.json'), text);
  for (const skipped of ['node_modules/x.json', '.git/y.json', 'package-lock.json', 'deep/npm-shrinkwrap.json', 'notes.txt', 'flow.yaml']) {
    write(path.join(dir, 'scan', skipped), text);
  }
  write(path.join(outside, 'secret.json'), text);
  let linked = true;
  try {
    fs.symlinkSync(outside, path.join(dir, 'scan', 'link-dir'), 'dir');
    fs.symlinkSync(path.join(outside, 'secret.json'), path.join(dir, 'scan', 'link.json'));
  } catch {
    linked = false; // symbolic links need extra rights on some systems
  }
  const huge = path.join(dir, 'scan', 'huge.json');
  fs.writeFileSync(huge, '');
  fs.truncateSync(huge, 25 * 1024 * 1024 + 1);

  const r = cli(['--format', 'json', 'scan'], { cwd: dir });
  assert.equal(r.code, 1, r.stderr);
  const files = JSON.parse(r.stdout).files.map((f) => f.file.split(path.sep).join('/'));
  assert.deepEqual(files, ['scan/keep.JSON', 'scan/deep/keep2.json']);
  assert.match(r.stderr, /Skipped scan[/\\]huge\.json: it is larger than 25 MB\./);
  if (linked) assert.ok(!r.stdout.includes('link'));
  assertNoSecret(secrets, r.stdout, r.stderr);

  // A file named outright is scanned whatever its extension.
  write(path.join(dir, 'scan', 'notes.txt'), `token = "${secrets[0]}"\n`);
  const txt = cli(['--format', 'json', path.join('scan', 'notes.txt')], { cwd: dir });
  assert.equal(JSON.parse(txt.stdout).files[0].format, 'text');
  assert.equal(txt.code, 1);
  // ...but not when it is too large to read.
  assert.equal(cli([path.join('scan', 'huge.json')], { cwd: dir }).code, 2);
});

test('--clean writes valid copies with no secret left and leaves the inputs alone', () => {
  const dir = tmp();
  const { secrets, text } = workflow();
  write(path.join(dir, 'flows', 'a.json'), text);
  write(path.join(dir, 'flows', 'deep', 'b.json'), text);
  write(path.join(dir, 'flows', 'fine.json'), '{"name": "fine"}');
  const r = cli(['--clean', 'shared', 'flows'], { cwd: dir });
  assert.equal(r.code, 1, r.stderr);
  assert.match(r.stdout, /Wrote shared[/\\]flows[/\\]a\.json with 4 values replaced\. No secret remains in it\./);
  for (const rel of [['flows', 'a.json'], ['flows', 'deep', 'b.json']]) {
    const copy = fs.readFileSync(path.join(dir, 'shared', ...rel), 'utf8');
    JSON.parse(copy);
    assertNoSecret(secrets, copy);
    assert.ok(!copy.includes('alice@corp.io'));
    assert.equal(fs.readFileSync(path.join(dir, ...rel), 'utf8'), text);
  }
  assert.ok(!fs.existsSync(path.join(dir, 'shared', 'flows', 'fine.json')), 'a file without findings was copied');
  assertNoSecret(secrets, r.stdout, r.stderr);

  // The cleaned copy scans clean.
  assert.equal(cli(['shared'], { cwd: dir }).code, 0);

  // With a machine format, the notes go to stderr and stdout stays parseable.
  const j = cli(['--format', 'json', '--clean', 'shared2', 'flows'], { cwd: dir });
  JSON.parse(j.stdout);
  assert.match(j.stderr, /Wrote shared2/);
});

test('--clean refuses to write inside a scanned folder or over an input', () => {
  const dir = tmp();
  const { text } = workflow();
  write(path.join(dir, 'flows', 'a.json'), text);
  const inside = cli(['--clean', 'flows/clean', 'flows'], { cwd: dir });
  assert.equal(inside.code, 2);
  assert.match(inside.stderr, /inside flows/);
  assert.ok(!fs.existsSync(path.join(dir, 'flows', 'clean')));

  const over = cli(['--clean', '.', path.join('flows', 'a.json')], { cwd: path.join(dir) });
  // flows/a.json would be cleaned to ./flows/a.json, which is the input.
  assert.equal(over.code, 2);
  assert.match(over.stderr, /would overwrite/);
  assert.equal(fs.readFileSync(path.join(dir, 'flows', 'a.json'), 'utf8'), text);
});
