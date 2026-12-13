#!/usr/bin/env node
'use strict';

/**
 * rework-scan on the command line.
 *
 *   rework-scan workflow.json
 *   rework-scan --format sarif --output results.sarif flows/
 *   cat workflow.json | rework-scan -
 *   rework-scan --clean shared/ flows/
 *   rework-scan mcp
 *
 * Exit codes: 0 when nothing reaches the --fail-on level, 1 when something
 * does, 2 for a usage error or a file that could not be read.
 *
 * The report goes to standard output (or --output), everything else to
 * standard error. Every sentence comes from src/messages.js.
 */

const fs = require('fs');
const path = require('path');
const { scan } = require('./scan');
const { clean } = require('./clean');
const { formatText, useColor, safe } = require('./report');
const { toSarif } = require('./sarif');
const M = require('./messages');
const { decode, encode } = require('./decode');

const VERSION = require('../package.json').version;
const MAX_MB = 25;
const MAX_BYTES = MAX_MB * 1024 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.git']);
const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json']);
const FORMATS = ['text', 'json', 'sarif'];
const FAIL_ON = ['secret', 'review', 'never'];

class UsageError extends Error {}

// ---------------------------------------------------------------------------
// Arguments

function parseArgs(argv) {
  const opts = { format: 'text', output: null, clean: null, failOn: 'secret', review: true, paths: [], help: false, version: false };
  const takesValue = { '--format': 'format', '--output': 'output', '--clean': 'clean', '--fail-on': 'failOn' };
  let rest = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (rest || arg === '-' || !arg.startsWith('-')) {
      opts.paths.push(arg);
      continue;
    }
    if (arg === '--') {
      rest = true;
      continue;
    }
    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    if (takesValue[name]) {
      let value;
      if (eq !== -1) value = arg.slice(eq + 1);
      else if (i + 1 < argv.length) value = argv[(i += 1)];
      if (value === undefined || value === '') throw new UsageError(M.CLI.missingValue(name));
      opts[takesValue[name]] = value;
      continue;
    }
    if (eq !== -1) throw new UsageError(M.CLI.unknownOption(name));
    if (arg === '--no-review') opts.review = false;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
    else throw new UsageError(M.CLI.unknownOption(arg));
  }
  if (!FORMATS.includes(opts.format)) throw new UsageError(M.CLI.badValue('--format', opts.format, FORMATS));
  if (!FAIL_ON.includes(opts.failOn)) throw new UsageError(M.CLI.badValue('--fail-on', opts.failOn, FAIL_ON));
  if (opts.paths.filter((p) => p === '-').length > 1) throw new UsageError(M.CLI.stdinTwice);
  return opts;
}

// ---------------------------------------------------------------------------
// Finding the files

/**
 * The files to scan for a list of paths. Folders are walked for *.json,
 * skipping node_modules, .git, npm lockfiles and symbolic links (so the walk
 * never leaves the folder). A file named outright is scanned whatever its
 * extension.
 *
 * Returns { files, errors, warnings }. Each file is
 * { file (as shown), abs, root (the folder it was found in, or null), rel }.
 */
function collect(paths, options = {}) {
  const cwd = options.cwd || process.cwd();
  const files = [];
  const errors = [];
  const warnings = [];
  for (const given of paths) {
    if (given === '-') {
      files.push({ file: M.CLI.stdinName, abs: null, root: null, rel: M.CLI.stdinName, stdin: true });
      continue;
    }
    const abs = path.resolve(cwd, given);
    let st;
    try {
      st = fs.statSync(abs);
    } catch (err) {
      errors.push({ file: given, error: err.code === 'ENOENT' ? null : err.message, message: err.code === 'ENOENT' ? M.CLI.notFound(given) : M.CLI.unreadable(given, err.message) });
      continue;
    }
    if (st.isFile()) {
      if (st.size > MAX_BYTES) errors.push({ file: given, message: M.CLI.tooLarge(given, MAX_MB), error: M.CLI.tooLarge(given, MAX_MB) });
      else files.push({ file: given, abs, root: null, rel: path.basename(abs) });
    } else if (st.isDirectory()) {
      walk(abs, given, files, errors, warnings);
    } else {
      errors.push({ file: given, message: M.CLI.notAFile(given) });
    }
  }
  return { files, errors, warnings };
}

function walk(rootAbs, rootGiven, files, errors, warnings) {
  const stack = [''];
  while (stack.length) {
    const relDir = stack.pop();
    const dirAbs = path.join(rootAbs, relDir);
    let entries;
    try {
      entries = fs.readdirSync(dirAbs, { withFileTypes: true });
    } catch (err) {
      const shown = path.join(rootGiven, relDir);
      errors.push({ file: shown, message: M.CLI.unreadable(shown, err.message) });
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const subdirs = [];
    for (const e of entries) {
      const rel = path.join(relDir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) subdirs.push(rel);
        continue;
      }
      if (!e.isFile() || !/\.json$/i.test(e.name) || LOCKFILES.has(e.name)) continue;
      const abs = path.join(rootAbs, rel);
      const shown = path.join(rootGiven, rel);
      let size;
      try {
        size = fs.statSync(abs).size;
      } catch (err) {
        errors.push({ file: shown, message: M.CLI.unreadable(shown, err.message) });
        continue;
      }
      if (size > MAX_BYTES) {
        warnings.push(M.CLI.skippedLarge(shown, MAX_MB));
        continue;
      }
      files.push({ file: shown, abs, root: rootAbs, rel });
    }
    // Pushed in reverse so the walk visits folders in name order.
    for (let k = subdirs.length - 1; k >= 0; k -= 1) stack.push(subdirs[k]);
  }
}

// ---------------------------------------------------------------------------
// Scanning

function readStdin() {
  const chunks = [];
  let total = 0;
  const buf = Buffer.alloc(65536);
  for (;;) {
    let n;
    try {
      n = fs.readSync(0, buf, 0, buf.length, null);
    } catch (err) {
      if (err.code === 'EAGAIN') continue;
      if (err.code === 'EOF') break;
      throw err;
    }
    if (n === 0) break;
    total += n;
    if (total > MAX_BYTES) throw new Error(M.CLI.tooLarge(M.CLI.stdinName, MAX_MB));
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(chunks);
}

function withoutReview(result) {
  const findings = result.findings.filter((f) => f.severity === 'secret');
  return { ...result, findings, counts: { secret: findings.length, review: 0 } };
}

/**
 * Scans each collected file. Returns entries of { file, text, result } or,
 * for a file that could not be read, { file, error, message }.
 */
function scanFiles(files, options = {}) {
  const out = [];
  for (const entry of files) {
    let text;
    let encoding;
    try {
      ({ text, encoding } = decode(entry.stdin ? readStdin() : fs.readFileSync(entry.abs)));
    } catch (err) {
      out.push({ ...entry, error: err.message, message: M.CLI.unreadable(entry.file, err.message) });
      continue;
    }
    let result;
    try {
      result = scan(text, { filename: entry.stdin ? '' : entry.rel, review: options.review !== false });
    } catch (err) {
      // One file the scanner cannot handle is reported, not allowed to end the run for the rest.
      out.push({ ...entry, error: err.message, message: M.CLI.unreadable(entry.file, err.message) });
      continue;
    }
    if (options.review === false) result = withoutReview(result);
    out.push({ ...entry, text, encoding, result });
  }
  return out;
}

function totals(scanned) {
  const counts = { secret: 0, review: 0 };
  for (const s of scanned) {
    if (s.result) {
      counts.secret += s.result.counts.secret;
      counts.review += s.result.counts.review;
    }
  }
  return counts;
}

function reaches(counts, failOn) {
  if (failOn === 'never') return false;
  if (failOn === 'review') return counts.secret + counts.review > 0;
  return counts.secret > 0;
}

function toJson(scanned, version, errors = []) {
  return {
    version,
    files: scanned
      .filter((s) => s.result)
      .map((s) => ({ file: s.file, format: s.result.format, counts: s.result.counts, findings: s.result.findings, warnings: s.result.warnings })),
    counts: totals(scanned),
    errors: errors.map((e) => ({ file: e.file || null, message: e.message })),
  };
}

// Errors in the form toSarif takes: each one becomes a notification, and the
// run is marked as not successful.
function sarifErrors(errors) {
  return errors.map((e) => ({ file: e.file || '', error: e.error || e.message, message: e.message }));
}

// ---------------------------------------------------------------------------
// Cleaned copies

function inside(child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function realOrSelf(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return p;
  }
}

/** Refuses a clean folder that sits inside a folder being scanned. */
// The real path of a folder that may not exist yet: its nearest existing
// parent is resolved, so a symlink above it is followed all the same.
function realDeep(p) {
  const rest = [];
  let cur = p;
  for (;;) {
    try {
      return path.join(fs.realpathSync(cur), ...rest.reverse());
    } catch {
      const up = path.dirname(cur);
      if (up === cur) return p;
      rest.push(path.basename(cur));
      cur = up;
    }
  }
}

function checkCleanDir(dirAbs, paths, cwd) {
  const dirReal = realDeep(dirAbs);
  for (const given of paths) {
    if (given === '-') continue;
    const abs = path.resolve(cwd, given);
    let st;
    try {
      st = fs.statSync(abs);
    } catch {
      continue;
    }
    if (st.isDirectory() && (inside(dirAbs, abs) || inside(dirReal, realOrSelf(abs)))) {
      throw new UsageError(M.CLI.cleanInsideInput(dirAbs, given));
    }
  }
}

/** Where a file's cleaned copy goes, relative to the clean folder. */
function cleanTarget(entry, cwd) {
  if (entry.stdin) return entry.result.format === 'text' ? 'stdin.txt' : 'stdin.json';
  if (inside(entry.abs, cwd)) return path.relative(cwd, entry.abs);
  if (entry.root) return path.join(path.basename(entry.root), entry.rel);
  return path.basename(entry.abs);
}

function writeCleaned(scanned, dirAbs, cwd, notes, errors) {
  const inputs = new Set(scanned.filter((s) => s.abs).map((s) => realOrSelf(s.abs)));
  const written = new Set();
  for (const s of scanned) {
    if (!s.result || s.result.findings.length === 0) continue;
    const dest = path.join(dirAbs, cleanTarget(s, cwd));
    const shown = inside(dest, cwd) ? path.relative(cwd, dest) : dest;
    if (inputs.has(realDeep(dest)) || inputs.has(dest)) {
      errors.push({ file: s.file, message: M.CLI.cleanOverwritesInput(shown) });
      continue;
    }
    if (written.has(dest)) {
      errors.push({ file: s.file, message: M.CLI.cleanCollision(shown) });
      continue;
    }
    try {
      const out = clean(s.text, s.result, { filename: s.stdin ? '' : s.rel, review: true });
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      // A symbolic link at the destination is replaced, never written through.
      try {
        if (fs.lstatSync(dest).isSymbolicLink()) fs.unlinkSync(dest);
      } catch {
        // nothing there yet
      }
      fs.writeFileSync(dest, encode(out.text, s.encoding));
      written.add(dest);
      notes.push(M.CLI.cleaned(shown, out.replaced, out.remaining));
    } catch (err) {
      errors.push({ file: s.file, message: M.CLI.cleanFailed(s.file, err.message) });
    }
  }
}

// ---------------------------------------------------------------------------
// Main

function run(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  const env = io.env || process.env;
  const cwd = io.cwd || process.cwd();
  const say = (stream, s) => stream.write(s.endsWith('\n') ? s : `${s}\n`);

  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    if (!(err instanceof UsageError)) throw err;
    say(stderr, `${err.message}\n${M.CLI.usageHint}`);
    return 2;
  }
  if (opts.help) {
    say(stdout, M.CLI.help(VERSION));
    return 0;
  }
  if (opts.version) {
    say(stdout, VERSION);
    return 0;
  }
  if (opts.paths.length === 0) {
    say(stderr, `${M.CLI.noPaths}\n${M.CLI.usageHint}`);
    return 2;
  }

  const outputAbs = opts.output ? path.resolve(cwd, opts.output) : null;
  const cleanAbs = opts.clean ? path.resolve(cwd, opts.clean) : null;
  try {
    if (cleanAbs) checkCleanDir(cleanAbs, opts.paths, cwd);
  } catch (err) {
    if (!(err instanceof UsageError)) throw err;
    say(stderr, err.message);
    return 2;
  }

  const { files, errors, warnings } = collect(opts.paths, { cwd });
  if (outputAbs) {
    const real = realOrSelf(outputAbs);
    const clash = files.find((f) => f.abs && (f.abs === outputAbs || realOrSelf(f.abs) === real));
    if (clash) {
      say(stderr, M.CLI.outputIsInput(clash.file));
      return 2;
    }
  }
  for (const w of warnings) say(stderr, w);

  const scanned = scanFiles(files, { review: opts.review });
  for (const s of scanned) if (s.error) errors.push(s);

  const cleanNotes = [];
  if (cleanAbs) writeCleaned(scanned, cleanAbs, cwd, cleanNotes, errors);

  const ok = scanned.filter((s) => s.result);
  const counts = totals(scanned);
  let report;
  if (opts.format === 'json') {
    report = `${JSON.stringify(toJson(scanned, VERSION, errors), null, 2)}\n`;
  } else if (opts.format === 'sarif') {
    const entries = [...ok.map((s) => ({ file: s.abs || s.file, result: s.result })), ...sarifErrors(errors)];
    report = `${JSON.stringify(toSarif(entries, { version: VERSION, root: cwd }), null, 2)}\n`;
  } else {
    const color = !outputAbs && useColor(stdout, env);
    report = formatText(ok.map((s) => ({ file: s.file, result: s.result })), { color });
    if (cleanNotes.length) report += `\n${cleanNotes.map(safe).join('\n')}\n`;
    else if (!cleanAbs && counts.secret + counts.review > 0) report += `\n${M.CLI.cleanHint}\n`;
  }
  if (opts.format !== 'text') for (const n of cleanNotes) say(stderr, safe(n));

  // Nothing could be scanned: the errors below say why, and an empty text
  // report would only repeat it.
  const quiet = opts.format === 'text' && ok.length === 0 && errors.length > 0;
  if (quiet) {
    // no report
  } else if (outputAbs) {
    try {
      fs.mkdirSync(path.dirname(outputAbs), { recursive: true });
      fs.writeFileSync(outputAbs, report);
    } catch (err) {
      say(stderr, M.CLI.writeFailed(opts.output, err.message));
      return 2;
    }
  } else {
    stdout.write(report);
  }

  for (const e of errors) say(stderr, safe(e.message));
  if (errors.length) return 2;
  return reaches(counts, opts.failOn) ? 1 : 0;
}

function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === 'mcp') {
    require('./mcp').start();
    return;
  }
  const code = run(argv);
  process.exitCode = code;
}

if (require.main === module) main();

module.exports = { run, parseArgs, collect, scanFiles, totals, reaches, toJson, sarifErrors, MAX_MB, MAX_BYTES, VERSION, UsageError };
