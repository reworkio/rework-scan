'use strict';

/**
 * A JSON parser that remembers where every value sits in the text.
 *
 * A finding has to say which line and column it is on, and the cleaned copy
 * replaces single values in place so the rest of the file keeps its layout,
 * key order and number spelling. JSON.parse gives neither, so this reads the
 * text itself.
 *
 * Node shapes. Offsets count UTF-16 code units, as JavaScript strings do:
 *   { kind: 'object', start, end, members: [{ key, keyStart, keyEnd, value }] }
 *   { kind: 'array', start, end, items: [node, ...] }
 *   { kind: 'string', start, end, value, escaped }  start and end include the quotes
 *   { kind: 'number' | 'boolean' | 'null', start, end, value }
 *
 * It accepts what JSON.parse accepts, plus a leading byte order mark, and
 * throws a SyntaxError carrying `offset` for anything else.
 */

const MAX_DEPTH = 512;
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const ESCAPES = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

function parse(text, baseDepth = 0) {
  const n = text.length;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;

  function fail(message) {
    const err = new SyntaxError(`${message} at offset ${i}`);
    err.offset = i;
    throw err;
  }

  function space() {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) i += 1;
      else break;
    }
  }

  function string() {
    const start = i;
    i += 1;
    let out = '';
    let from = i;
    let escaped = false;
    for (;;) {
      if (i >= n) fail('unterminated string');
      const c = text.charCodeAt(i);
      if (c === 0x22) break;
      if (c < 0x20) fail('control character in string');
      if (c !== 0x5c) { i += 1; continue; }
      escaped = true;
      out += text.slice(from, i);
      const e = text[i + 1];
      if (e === 'u') {
        const hex = text.slice(i + 2, i + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('bad \\u escape');
        out += String.fromCharCode(parseInt(hex, 16));
        i += 6;
      } else if (e !== undefined && Object.prototype.hasOwnProperty.call(ESCAPES, e)) {
        out += ESCAPES[e];
        i += 2;
      } else {
        fail('bad escape');
      }
      from = i;
    }
    out += text.slice(from, i);
    i += 1;
    return { kind: 'string', start, end: i, value: out, escaped };
  }

  function literal(word, kind, value) {
    if (text.startsWith(word, i)) {
      const start = i;
      i += word.length;
      return { kind, start, end: i, value };
    }
    return fail('unexpected token');
  }

  function number() {
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (!m || m[0].length === 0) fail('bad number');
    const start = i;
    i += m[0].length;
    return { kind: 'number', start, end: i, value: Number(m[0]) };
  }

  function value(depth) {
    if (depth > MAX_DEPTH) fail('nested too deeply');
    space();
    if (i >= n) fail('unexpected end of input');
    const c = text[i];
    if (c === '{') return object(depth);
    if (c === '[') return array(depth);
    if (c === '"') return string();
    if (c === 't') return literal('true', 'boolean', true);
    if (c === 'f') return literal('false', 'boolean', false);
    if (c === 'n') return literal('null', 'null', null);
    if (c === '-' || (c >= '0' && c <= '9')) return number();
    return fail(`unexpected character ${JSON.stringify(c)}`);
  }

  function object(depth) {
    const start = i;
    i += 1;
    const members = [];
    space();
    if (text[i] === '}') {
      i += 1;
      return { kind: 'object', start, end: i, members };
    }
    for (;;) {
      space();
      if (text[i] !== '"') fail('expected a key');
      const key = string();
      space();
      if (text[i] !== ':') fail('expected ":"');
      i += 1;
      const v = value(depth + 1);
      members.push({ key: key.value, keyStart: key.start, keyEnd: key.end, value: v });
      space();
      if (text[i] === ',') { i += 1; continue; }
      if (text[i] === '}') { i += 1; break; }
      fail('expected "," or "}"');
    }
    return { kind: 'object', start, end: i, members };
  }

  function array(depth) {
    const start = i;
    i += 1;
    const items = [];
    space();
    if (text[i] === ']') {
      i += 1;
      return { kind: 'array', start, end: i, items };
    }
    for (;;) {
      items.push(value(depth + 1));
      space();
      if (text[i] === ',') { i += 1; continue; }
      if (text[i] === ']') { i += 1; break; }
      fail('expected "," or "]"');
    }
    return { kind: 'array', start, end: i, items };
  }

  // An embedded document starts at the depth of the string that holds it, so
  // nested documents share one budget instead of getting MAX_DEPTH each.
  const root = value(baseDepth);
  space();
  if (i < n) fail('unexpected text after the JSON value');
  return root;
}

/**
 * Where character `index` of a string node's decoded value sits in the source
 * text. Each escape in the source is one character of the value (a \uXXXX
 * escape is one UTF-16 code unit), so a string without escapes maps directly.
 * `index` may equal the value's length, which gives the closing quote.
 *
 * The map for an escaped string is built once and kept on the node, so many
 * findings in one long string cost one pass, not one pass each.
 */
const OFFSETS = new WeakMap();

function sourceOffset(text, node, index) {
  const first = node.start + 1;
  if (!node.escaped) return first + index;
  let table = OFFSETS.get(node);
  if (!table) {
    table = new Int32Array(node.value.length + 1);
    let raw = first;
    for (let decoded = 0; decoded < node.value.length; decoded += 1) {
      table[decoded] = raw;
      if (text.charCodeAt(raw) === 0x5c) raw += text[raw + 1] === 'u' ? 6 : 2;
      else raw += 1;
    }
    table[node.value.length] = raw;
    OFFSETS.set(node, table);
  }
  return table[Math.max(0, Math.min(index, node.value.length))];
}

/** Offsets at which each line starts, for turning an offset into line and column. */
function lineStarts(text) {
  const starts = [0];
  for (let k = 0; k < text.length; k += 1) {
    if (text.charCodeAt(k) === 0x0a) starts.push(k + 1);
  }
  return starts;
}

/** 1-based line and column (in UTF-16 code units) of an offset. */
function position(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return { offset, line: lo + 1, column: offset - starts[lo] + 1 };
}

module.exports = { parse, sourceOffset, lineStarts, position, MAX_DEPTH };
