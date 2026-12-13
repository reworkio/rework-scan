'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { dedupe } = require('../src/scan');

const RULES = ['provider', 'auth-header', 'generic', 'credential-name', 'email-address'];

// The plain definition, checked against every kept finding: slow, obviously right.
function reference(candidates) {
  const prio = { provider: 30, 'auth-header': 20, generic: 10, 'credential-name': 5, 'email-address': 2 };
  const depth = (c) => c.h.path.length;
  const list = candidates.filter((c) => !c.container);
  list.sort((a, b) => prio[b.rule] - prio[a.rule] || a.start - b.start || b.end - b.start - (a.end - a.start) || depth(b) - depth(a));
  const kept = [];
  for (const c of list) if (!kept.some((k) => k.start < c.end && c.start < k.end)) kept.push(c);
  return kept;
}

function randomCandidates(n) {
  const b = crypto.randomBytes(n * 5);
  return Array.from({ length: n }, (_, i) => {
    const start = b[i * 5] % 60;
    return {
      id: i,
      rule: RULES[b[i * 5 + 1] % RULES.length],
      start,
      end: start + 1 + (b[i * 5 + 2] % 12),
      h: { path: new Array(b[i * 5 + 3] % 4).fill('k') },
      container: b[i * 5 + 4] % 17 === 0,
    };
  });
}

test('keeps exactly the findings the plain definition keeps', () => {
  for (let round = 0; round < 2000; round += 1) {
    const cands = randomCandidates(1 + (round % 40));
    const fast = dedupe(cands).filter((c) => !c.container).map((c) => c.id).sort((a, b) => a - b);
    const slow = reference(cands).map((c) => c.id).sort((a, b) => a - b);
    assert.deepEqual(fast, slow, JSON.stringify(cands));
    assert.equal(dedupe(cands).filter((c) => c.container).length, cands.filter((c) => c.container).length);
  }
});
