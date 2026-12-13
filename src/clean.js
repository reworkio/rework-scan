'use strict';

/**
 * A copy of the file that is safe to share: each secret, webhook URL,
 * credential name and email is replaced in place, and n8n pinned data is
 * emptied. Everything else (layout, key order, number spelling) stays as it
 * was, because the edits are made to the text rather than by re-serialising
 * the JSON.
 *
 * Webhook IDs are left alone: n8n needs them to import the workflow, and they
 * are not secrets by themselves.
 */

const { scan } = require('./scan');
const { REPLACEMENTS } = require('./messages');

function replacementFor(finding) {
  switch (finding.rule) {
    case 'pinned-data':
      return '{}';
    case 'webhook-id':
      return null;
    case 'zapier-webhook-url':
    case 'make-webhook-url':
    case 'discord-webhook-url':
    case 'n8n-webhook-url':
      return REPLACEMENTS.webhook;
    case 'credential-name':
      return REPLACEMENTS.credential;
    case 'email-address':
      return REPLACEMENTS.email;
    default:
      return finding.severity === 'secret' ? REPLACEMENTS.secret : null;
  }
}

/**
 * Returns { text, replaced, kept, remaining }:
 *   text      the cleaned copy
 *   replaced  how many findings were replaced
 *   kept      findings left as they are (webhook IDs)
 *   remaining secret findings a fresh scan of the copy still reports (0 when clean)
 *
 * Pass the result of scan() on the same text to avoid scanning twice.
 */
function clean(text, result, options = {}) {
  const scanned = result || scan(text, options);
  const edits = [];
  const kept = [];
  for (const f of scanned.findings) {
    const replacement = replacementFor(f);
    if (replacement === null) kept.push(f);
    else edits.push({ start: f.location.start.offset, end: f.location.end.offset, replacement });
  }

  // Outermost first; an edit inside one already made (a secret inside pinned
  // data, say) disappears with it.
  edits.sort((a, b) => a.start - b.start || b.end - a.end);
  const applied = [];
  for (const e of edits) {
    const last = applied[applied.length - 1];
    if (last && e.start < last.end) continue;
    applied.push(e);
  }

  let out = '';
  let at = 0;
  for (const e of applied) {
    out += text.slice(at, e.start) + e.replacement;
    at = e.end;
  }
  out += text.slice(at);

  if (scanned.format !== 'text') {
    // The replacements are valid inside a JSON string, so this only fails if
    // a span was wrong. Refuse to hand back a broken file.
    JSON.parse(out.replace(/^\ufeff/, ''));
  }
  const again = scan(out, { ...options, format: scanned.format === 'text' ? 'text' : 'auto' });
  return { text: out, replaced: applied.length, kept, remaining: again.counts.secret };
}

module.exports = { clean, replacementFor };
