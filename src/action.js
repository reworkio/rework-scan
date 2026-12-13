'use strict';

/**
 * rework-scan as a GitHub Action (see action.yml).
 *
 * Inputs arrive as INPUT_* environment variables, named the way the runner
 * names them: upper case, with hyphens kept (INPUT_FAIL-ON). The action
 *   - scans the files and folders in `path`, relative to the workspace,
 *   - writes one annotation per finding (an error for a secret, a notice for
 *     an item to review),
 *   - writes a job summary in Markdown,
 *   - writes a SARIF file when `sarif-file` is set, for
 *     github/codeql-action/upload-sarif to upload,
 *   - sets the outputs secrets, review and sarif-file,
 *   - fails the step when findings reach `fail-on`.
 *
 * Every value shown anywhere is the masked form. Every sentence comes from
 * src/messages.js.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { collect, scanFiles, totals, reaches, sarifErrors, VERSION } = require('./cli');
const { toSarif } = require('./sarif');
const M = require('./messages');

const FAIL_ON = ['secret', 'review', 'never'];
const BOOLEAN = ['true', 'false'];
const MAX_TABLE_ROWS = 500;

function input(env, name) {
  const v = env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`];
  return typeof v === 'string' ? v.trim() : '';
}

/** Escaping for the message part of a workflow command. */
function escapeData(s) {
  return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

/** Escaping for a property value of a workflow command. */
function escapeProperty(s) {
  return escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

function command(name, props, message) {
  const list = Object.entries(props)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${k}=${escapeProperty(v)}`)
    .join(',');
  return `::${name}${list ? ` ${list}` : ''}::${escapeData(message)}`;
}

function annotation(file, f) {
  const { start, end } = f.location;
  const props = { file, line: start.line, endLine: end.line, title: f.title };
  // Columns are meaningful to the runner only within one line.
  if (start.line === end.line) {
    props.col = start.column;
    props.endColumn = end.column;
  }
  const ordered = { file: props.file, line: props.line, col: props.col, endLine: props.endLine, endColumn: props.endColumn, title: props.title };
  return command(f.severity === 'secret' ? 'error' : 'notice', ordered, M.ACTION.annotation(f));
}

/** An output line for GITHUB_OUTPUT; the delimiter form holds any value safely. */
function outputLine(name, value) {
  const v = String(value);
  if (!/[\r\n]/.test(v)) return `${name}=${v}\n`;
  let delimiter;
  do delimiter = `ghadelimiter_${crypto.randomUUID()}`;
  while (v.includes(delimiter));
  return `${name}<<${delimiter}\n${v}\n${delimiter}\n`;
}

// A table cell: no line breaks, no pipes, no HTML.
function cell(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '&#124;')
    .replace(/`/g, '&#96;')
    .replace(/[[\]()*_~\\!#]/g, (c) => `&#${c.charCodeAt(0)};`) // Markdown: no links or emphasis from a file's text
    .replace(/[\r\n]+/g, ' ');
}

function code(s) {
  return s ? `<code>${cell(s)}</code>` : '';
}

function where(loc) {
  return [loc.workflow, loc.node && M.REPORT.node(loc.node), loc.field ? M.REPORT.field(loc.field) : loc.key && M.REPORT.key(loc.key)]
    .filter(Boolean)
    .join(', ');
}

function summary(scanned, relOf, counts, unreadable) {
  const files = scanned.filter((s) => s.result).length;
  const lines = [`## ${M.ACTION.summaryTitle}`, '', M.ACTION.summaryCounts(files, counts.secret, counts.review), ''];
  const rows = [];
  for (const s of scanned) {
    if (!s.result) continue;
    for (const f of s.result.findings) rows.push([M.REPORT.severity[f.severity], code(relOf(s)), f.location.start.line, cell(f.title), cell(where(f.location)), code(f.masked)]);
  }
  if (rows.length) {
    lines.push(`| ${M.ACTION.columns.join(' | ')} |`, `|${M.ACTION.columns.map(() => ' --- ').join('|')}|`);
    for (const r of rows.slice(0, MAX_TABLE_ROWS)) lines.push(`| ${r.join(' | ')} |`);
    lines.push('');
    if (rows.length > MAX_TABLE_ROWS) lines.push(M.ACTION.truncated(MAX_TABLE_ROWS, rows.length), '');
    lines.push(M.ACTION.annotationsNote, '');
  }
  if (unreadable.length) {
    lines.push(`### ${M.ACTION.unreadableHeading}`, '');
    for (const e of unreadable) lines.push(`- ${cell(e.message)}`);
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

function run(io = {}) {
  const env = io.env || process.env;
  const stdout = io.stdout || process.stdout;
  const workspace = path.resolve(env.GITHUB_WORKSPACE || io.cwd || process.cwd());
  const say = (s) => stdout.write(`${s}\n`);

  const failOn = input(env, 'fail-on') || 'secret';
  const reviewInput = (input(env, 'review') || 'true').toLowerCase();
  const sarifInput = input(env, 'sarif-file');
  const paths = (input(env, 'path') || '.').split(/\r?\n/).map((p) => p.trim()).filter(Boolean);

  if (!FAIL_ON.includes(failOn)) {
    say(command('error', {}, M.ACTION.badInput('fail-on', failOn, FAIL_ON)));
    return 2;
  }
  if (!BOOLEAN.includes(reviewInput)) {
    say(command('error', {}, M.ACTION.badInput('review', reviewInput, BOOLEAN)));
    return 2;
  }

  const { files, errors, warnings } = collect(paths, { cwd: workspace });
  for (const w of warnings) say(command('warning', {}, w));
  const scanned = scanFiles(files, { review: reviewInput === 'true' });
  for (const s of scanned) if (s.error) errors.push(s);

  const relOf = (s) => (s.abs ? path.relative(workspace, s.abs).split(path.sep).join('/') : s.file);
  const counts = totals(scanned);

  for (const s of scanned) {
    if (!s.result) continue;
    for (const f of s.result.findings) say(annotation(relOf(s), f));
  }
  for (const e of errors) say(command('error', {}, e.message));

  let sarifPath = '';
  if (sarifInput) {
    const abs = path.resolve(workspace, sarifInput);
    const ok = [...scanned.filter((s) => s.result).map((s) => ({ file: s.abs, result: s.result })), ...sarifErrors(errors)];
    try {
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, `${JSON.stringify(toSarif(ok, { version: VERSION, root: workspace }), null, 2)}\n`);
      sarifPath = path.relative(workspace, abs).split(path.sep).join('/') || abs;
      say(M.ACTION.sarifWritten(sarifPath));
    } catch (err) {
      errors.push({ message: M.ACTION.sarifFailed(sarifInput, err.message) });
      say(command('error', {}, M.ACTION.sarifFailed(sarifInput, err.message)));
    }
  }

  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summary(scanned, relOf, counts, errors));
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, outputLine('secrets', counts.secret) + outputLine('review', counts.review) + outputLine('sarif-file', sarifPath));
  }

  if (errors.length) {
    say(M.ACTION.readFailed);
    return 2;
  }
  if (reaches(counts, failOn)) {
    say(M.ACTION.failed(failOn));
    return 1;
  }
  return 0;
}

if (require.main === module) process.exitCode = run();

module.exports = { run, escapeData, escapeProperty, command, annotation, outputLine };
