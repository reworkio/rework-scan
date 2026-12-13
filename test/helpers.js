'use strict';

// Test values are built from random characters at run time. A well-formed key
// written into a test file would be flagged by secret scanners on every copy
// of this repository, and could be mistaken for a real one.

const crypto = require('crypto');

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const LOWER_ALNUM = 'abcdefghijklmnopqrstuvwxyz0123456789';

function random(n, alphabet = ALNUM) {
  // Rejection sampling keeps every character equally likely.
  const limit = 256 - (256 % alphabet.length);
  let out = '';
  while (out.length < n) {
    for (const b of crypto.randomBytes(n * 2)) {
      if (b < limit && out.length < n) out += alphabet[b % alphabet.length];
    }
  }
  // Make sure it has a digit and a letter, as real keys do.
  return out.replace(/^./, 'k').replace(/.$/, '7');
}

/** A provider rule in the shape src/rules/gitleaks.json uses. */
function rule(id, source, extra = {}) {
  return { id, description: `Found a ${id}.`, regex: { source, flags: extra.flags || '' }, keywords: extra.keywords || [], ...extra };
}

function rules(list, allowlist = {}) {
  return { rules: list, allowlist: { regexes: [], stopwords: [], ...allowlist } };
}

const NO_RULES = rules([]);

function n8n(nodes, extra = {}) {
  return {
    name: 'Test workflow',
    nodes: nodes.map((n, i) => ({
      parameters: {},
      id: `node-${i}`,
      typeVersion: 1,
      position: [i * 200, 0],
      ...n,
    })),
    connections: {},
    ...extra,
  };
}

function httpNode(name, parameters, extra = {}) {
  return { name, type: 'n8n-nodes-base.httpRequest', typeVersion: 4.2, parameters, ...extra };
}

function headers(list) {
  return { sendHeaders: true, headerParameters: { parameters: list.map(([name, value]) => ({ name, value })) } };
}

/** The raw text a finding points at. */
function spanOf(text, finding) {
  return text.slice(finding.location.start.offset, finding.location.end.offset);
}

module.exports = { random, rule, rules, NO_RULES, n8n, httpNode, headers, spanOf, ALNUM, LOWER_ALNUM };
