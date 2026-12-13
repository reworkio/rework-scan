'use strict';

/**
 * The report a person reads in a terminal. Every sentence comes from
 * src/messages.js; this file only lays them out.
 *
 *   formatText([{ file: 'workflow.json', result: scan(text) }], { color: false })
 *
 * An entry can be { file, error } instead, for a file that could not be read.
 * Only files with findings, warnings or errors are listed; the last line
 * counts everything that was scanned. Values are always the masked form.
 */

const M = require('./messages');

const STYLES = {
  bold: [1, 22],
  dim: [2, 22],
  red: [31, 39],
  yellow: [33, 39],
  cyan: [36, 39],
};

/** Colour only for a terminal, and never when NO_COLOR is set to anything. */
function useColor(stream, env = process.env) {
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  return Boolean(stream && stream.isTTY);
}

function painter(color) {
  const paint = {};
  for (const [name, [on, off]] of Object.entries(STYLES)) {
    paint[name] = color ? (s) => `\u001b[${on}m${s}\u001b[${off}m` : (s) => s;
  }
  return paint;
}

function whereOf(location) {
  const parts = [];
  if (location.workflow) parts.push(location.workflow);
  if (location.node) parts.push(M.REPORT.node(location.node));
  if (location.field) parts.push(M.REPORT.field(location.field));
  else if (location.key) parts.push(M.REPORT.key(location.key));
  return parts;
}

// Text from a file (a node name, a field) is shown as it is, except for
// control characters, which could move the cursor or change colours.
function safe(s) {
  return String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '?');
}

function formatFinding(f, paint) {
  const label = M.REPORT.severity[f.severity] || f.severity;
  const tone = f.severity === 'secret' ? paint.red : paint.yellow;
  const lines = [];
  const at = M.REPORT.position(f.location.start.line, f.location.start.column);
  lines.push(`  ${tone(paint.bold(label))}  ${paint.bold(safe(f.title))}  ${paint.dim(at)}`);
  const where = whereOf(f.location);
  if (where.length) lines.push(`    ${safe(M.REPORT.where(where))}`);
  if (f.masked) lines.push(`    ${M.REPORT.value(paint.cyan(safe(f.masked)))}`);
  lines.push(`    ${safe(f.message)}`);
  lines.push(`    ${safe(M.REPORT.fix(f.fix))}`);
  return lines.join('\n');
}

function formatText(results, options = {}) {
  const paint = painter(Boolean(options.color));
  const blocks = [];
  let files = 0;
  let secrets = 0;
  let review = 0;
  let withFindings = 0;
  let unreadable = 0;
  for (const entry of results) {
    if (entry.error) {
      unreadable += 1;
      blocks.push(`${paint.bold(safe(entry.file))}\n  ${paint.red(safe(M.REPORT.unreadable(entry.error)))}`);
      continue;
    }
    files += 1;
    const r = entry.result;
    secrets += r.counts.secret;
    review += r.counts.review;
    if (r.findings.length) withFindings += 1;
    if (!r.findings.length && !r.warnings.length) continue;
    const platform = M.PLATFORM_NAMES[r.format] || r.format;
    const lines = [paint.bold(safe(M.REPORT.file(entry.file, platform)))];
    for (const w of r.warnings) lines.push(`  ${paint.dim(safe(M.REPORT.note(w)))}`);
    for (const f of r.findings) lines.push('', formatFinding(f, paint));
    blocks.push(lines.join('\n'));
  }
  const summary = M.REPORT.summary({ files, secrets, review, withFindings, unreadable });
  blocks.push(paint.bold(summary));
  return `${blocks.join('\n\n')}\n`;
}

module.exports = { formatText, useColor, safe };
