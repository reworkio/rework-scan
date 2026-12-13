'use strict';

/**
 * How a secret is shown in any output: enough to recognise which key it is
 * (most providers' dashboards show the first or last few characters), never
 * enough to use it. Reports end up in CI logs, pull request annotations and
 * chat transcripts, so the full value never leaves the scanner.
 */

function chars(s) {
  return Array.from(String(s));
}

function mask(secret) {
  const c = chars(secret);
  if (c.length >= 24) return `${c.slice(0, 4).join('')}...${c.slice(-4).join('')}`;
  if (c.length >= 12) return `${c.slice(0, 2).join('')}...${c.slice(-2).join('')}`;
  return '...';
}

/**
 * A URL keeps its scheme, host and port, which say which service it reaches.
 * Anything before an "@" is a user name or a token, and is never kept.
 */
const URL_HEAD = /^([a-z][a-z0-9+.-]*:\/\/)(?:[^/?#\s]*@)?([^/?#@\s:]+(?::[0-9]{1,5})?)(?=[/?#]|$)/i;

function maskUrl(url) {
  const m = URL_HEAD.exec(String(url));
  if (!m) return mask(url);
  return `${m[1]}${m[2]}/...`;
}

/** An email keeps its domain, which says whose it is, and the first letter. */
function maskEmail(email) {
  const at = String(email).lastIndexOf('@');
  if (at < 1) return mask(email);
  return `${chars(email.slice(0, at))[0]}...${email.slice(at)}`;
}

module.exports = { mask, maskUrl, maskEmail };
