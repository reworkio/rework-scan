'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { parse, sourceOffset, lineStarts, position } = require('../src/json-locate');

// Rebuild a plain value from the tree, with JSON.parse's rule that the last
// duplicate key wins.
function plain(node) {
  switch (node.kind) {
    case 'object': {
      const out = {};
      for (const m of node.members) Object.defineProperty(out, m.key, { value: plain(m.value), enumerable: true, writable: true, configurable: true });
      return out;
    }
    case 'array':
      return node.items.map(plain);
    default:
      return node.value;
  }
}

function strings(node, out = []) {
  if (node.kind === 'string') out.push(node);
  if (node.kind === 'object') for (const m of node.members) strings(m.value, out);
  if (node.kind === 'array') for (const i of node.items) strings(i, out);
  return out;
}

const SAMPLES = [
  '{}',
  '[]',
  '""',
  '0',
  '-0.5e+10',
  'true',
  'null',
  ' \t\n\r{ "a" : [1, 2.5, -3e2, true, false, null, "x"] }\n',
  '{"a":"\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9\\ud83d\\ude00"}',
  '{"dup":1,"dup":2}',
  '{"__proto__":{"polluted":true}}',
  '"line\\nbreak"',
  '{"emoji":"\u{1F600} and \u00e9","k\\u0065y":"v"}',
];

test('parses what JSON.parse parses, to the same value', () => {
  for (const text of SAMPLES) {
    assert.deepEqual(plain(parse(text)), JSON.parse(text), text);
  }
});

test('a leading byte order mark is accepted', () => {
  assert.deepEqual(plain(parse('\ufeff{"a":1}')), { a: 1 });
});

test('__proto__ stays an ordinary key', () => {
  const v = plain(parse('{"__proto__":{"polluted":true}}'));
  assert.equal({}.polluted, undefined);
  assert.equal(Object.getPrototypeOf(v), Object.prototype);
});

test('rejects what JSON.parse rejects', () => {
  const bad = ['', '{', '{"a"}', '{"a":}', '[1,]', '{"a":1,}', "{'a':1}", '01', '1.', '.5', '+1', 'tru', '"\t"', '"\\x"', '"\\u12"', '[1 2]', '{} {}', 'NaN', '"unterminated'];
  for (const text of bad) {
    assert.throws(() => JSON.parse(text), undefined, `JSON.parse accepted ${JSON.stringify(text)}`);
    assert.throws(() => parse(text), SyntaxError, `parse accepted ${JSON.stringify(text)}`);
  }
});

test('agrees with JSON.parse on randomly mutated documents', () => {
  const base = JSON.stringify({ a: [1, { b: 'c\\"d', e: null }], f: 'g\u00e9', h: -1.5e3 }, null, 1);
  const alphabet = '{}[]",:\\ 0123456789.eE+-tfnulr\u00e9\n';
  for (let i = 0; i < 3000; i += 1) {
    const bytes = crypto.randomBytes(4);
    const at = bytes.readUInt16BE(0) % base.length;
    const ch = alphabet[bytes[2] % alphabet.length];
    const mode = bytes[3] % 3;
    const text = mode === 0 ? base.slice(0, at) + ch + base.slice(at + 1) : mode === 1 ? base.slice(0, at) + ch + base.slice(at) : base.slice(0, at) + base.slice(at + 1);
    let expected;
    try {
      expected = { value: JSON.parse(text) };
    } catch {
      expected = null;
    }
    if (expected) assert.deepEqual(plain(parse(text)), expected.value, text);
    else assert.throws(() => parse(text), SyntaxError, text);
  }
});

test('every string node points at its own source text', () => {
  const text = JSON.stringify({ plain: 'abc', esc: 'a"b\\c\n\u00e9\u2028', nested: [{ k: 'v' }], emoji: '\u{1F600}x' }, null, 2);
  for (const node of strings(parse(text))) {
    assert.equal(JSON.parse(text.slice(node.start, node.end)), node.value);
  }
});

test('sourceOffset maps each character of an escaped value to its escape', () => {
  const value = 'a"b\\c\nd\u00e9\u0001e';
  const text = `{"k":${JSON.stringify(value)}}`;
  const node = parse(text).members[0].value;
  assert.equal(node.escaped, true);
  for (let i = 0; i <= value.length; i += 1) {
    const from = sourceOffset(text, node, 0);
    const to = sourceOffset(text, node, i);
    assert.equal(JSON.parse(`"${text.slice(from, to)}"`), value.slice(0, i), `prefix ${i}`);
  }
  assert.equal(sourceOffset(text, node, value.length), node.end - 1);
});

test('position gives 1-based line and column', () => {
  const text = 'ab\ncd\n\nef';
  const starts = lineStarts(text);
  assert.deepEqual(position(starts, 0), { offset: 0, line: 1, column: 1 });
  assert.deepEqual(position(starts, 4), { offset: 4, line: 2, column: 2 });
  assert.deepEqual(position(starts, 6), { offset: 6, line: 3, column: 1 });
  assert.deepEqual(position(starts, 9), { offset: 9, line: 4, column: 3 });
});

test('deep nesting is refused rather than overflowing the stack', () => {
  assert.throws(() => parse('['.repeat(100000)), /nested too deeply/);
  assert.doesNotThrow(() => parse(`${'['.repeat(500)}${']'.repeat(500)}`));
});
