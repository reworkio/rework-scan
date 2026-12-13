#!/usr/bin/env node
'use strict';

// import-gitleaks builds src/rules/gitleaks.json from the default rule file of
// gitleaks (https://github.com/gitleaks/gitleaks, MIT licence, Copyright (c)
// 2019 Zachary Rice). The provider rules this scanner runs are that file,
// converted.
//
// Usage:
//
//   node scripts/import-gitleaks.js <gitleaks.toml> --version v8.30.1 --commit <sha> [--out src/rules/gitleaks.json]
//
// <gitleaks.toml> is config/gitleaks.toml from a gitleaks release. --version is
// the release tag and --commit the full commit the tag points to. Both are
// written into the output next to the SHA-256 of the input, so anyone can fetch
// the same file from the gitleaks repository and repeat the conversion. The
// output path defaults to src/rules/gitleaks.json inside this package.
//
// The upstream file cannot be used from Node.js as it is, for two reasons, and
// this script deals with both:
//
//   1. It is TOML, and Node.js has no TOML parser built in. This package has
//      no dependencies, so Part 1 below is a parser for the part of TOML the
//      file uses. Any other TOML syntax is an error naming the line, never a
//      guess, so a future release that uses new syntax stops the import
//      instead of producing a quietly wrong rule file.
//
//   2. The patterns are Go regular expressions. JavaScript regular expressions
//      look the same but differ in a few places that change what a pattern
//      finds. Part 2 reads each pattern the way Go's regexp package does and
//      writes a JavaScript pattern that finds the same matches, with the same
//      capture groups, on ASCII text. A rule that uses a construct the
//      translator cannot reproduce exactly is listed under "excluded" in the
//      output, with the reason, instead of being translated approximately.
//
// Part 3 writes the rule file. Its shape is documented above buildRuleFile.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const UPSTREAM = {
  name: 'gitleaks',
  license: 'MIT',
  copyright: 'Copyright (c) 2019 Zachary Rice',
  url: (version) => `https://raw.githubusercontent.com/gitleaks/gitleaks/${version}/config/gitleaks.toml`,
};

// ---------------------------------------------------------------------------
// Part 1. A strict parser for the TOML that gitleaks.toml uses
// ---------------------------------------------------------------------------
//
// Supported, as TOML 1.0 defines them:
//   - comments and blank lines;
//   - [table] and [[array.of.tables]] headers made of bare keys;
//   - key = value lines with a bare key;
//   - values: basic strings "...", literal strings '...', multi-line literal
//     strings '''...''', decimal integers, decimal floats, true and false, and
//     arrays of those (an array may span lines, hold comments and end with a
//     comma).
// Everything else (inline tables, dotted or quoted keys, multi-line basic
// strings, dates and times, hexadecimal, octal, binary or underscored numbers,
// exponents, inf and nan) is rejected with the line and column. So are the
// things TOML itself forbids within this subset: a key or a table defined
// twice, control characters in strings and comments, and unknown escapes.

class TomlError extends Error {}

function parseToml(input) {
  // TOML allows CRLF line endings; they are read as LF.
  const text = String(input).replace(/\r\n/g, '\n');
  let pos = 0;

  const fail = (message, at = pos) => {
    const before = text.slice(0, at);
    const line = before.split('\n').length;
    const column = at - before.lastIndexOf('\n');
    throw new TomlError(`TOML line ${line}, column ${column}: ${message}`);
  };

  // Tables have no prototype, so a key such as "constructor" or "__proto__"
  // is stored as an ordinary key.
  const newTable = () => Object.create(null);
  const isTable = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
  const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);

  const root = newTable();
  const tableArrays = new WeakSet(); // arrays created by [[header]] lines
  const headerTables = new WeakSet(); // tables created or claimed by a header
  let current = root;

  const checkControl = (c, at) => {
    const code = c.charCodeAt(0);
    if ((code < 0x20 && c !== '\t') || code === 0x7f) {
      fail(`control character U+${code.toString(16).padStart(4, '0').toUpperCase()} is not allowed here`, at);
    }
  };

  const skipWhitespace = () => {
    while (text[pos] === ' ' || text[pos] === '\t') pos++;
  };

  const skipComment = () => {
    // pos is on '#'. A comment runs to the end of the line.
    while (pos < text.length && text[pos] !== '\n') {
      checkControl(text[pos], pos);
      pos++;
    }
  };

  const endOfLine = () => {
    skipWhitespace();
    if (text[pos] === '#') skipComment();
    if (pos < text.length && text[pos] !== '\n') fail('expected the end of the line');
    pos++;
  };

  const parseBareKey = () => {
    if (text[pos] === '"' || text[pos] === "'") fail('quoted keys are not supported');
    const start = pos;
    while (pos < text.length && /[A-Za-z0-9_-]/.test(text[pos])) pos++;
    if (pos === start) fail('expected a key');
    return text.slice(start, pos);
  };

  // Follows one key of a header path. An array of tables stands for its last
  // table, as TOML specifies; a missing key creates a table implicitly.
  const descend = (table, key, at) => {
    const value = own(table, key);
    if (value === undefined) {
      const created = newTable();
      table[key] = created;
      return created;
    }
    if (Array.isArray(value)) {
      if (!tableArrays.has(value)) fail(`${key} is an array of values, not a table`, at);
      return value[value.length - 1];
    }
    if (isTable(value)) return value;
    return fail(`${key} is a value, not a table`, at);
  };

  const parseHeader = () => {
    const start = pos;
    const isArray = text.startsWith('[[', pos);
    pos += isArray ? 2 : 1;
    skipWhitespace();
    const keys = [parseBareKey()];
    skipWhitespace();
    while (text[pos] === '.') {
      pos++;
      skipWhitespace();
      keys.push(parseBareKey());
      skipWhitespace();
    }
    const close = isArray ? ']]' : ']';
    if (!text.startsWith(close, pos)) fail(`expected ${close} to close the header`);
    pos += close.length;

    let table = root;
    for (const key of keys.slice(0, -1)) table = descend(table, key, start);
    const last = keys[keys.length - 1];
    const existing = own(table, last);
    const name = keys.join('.');

    if (isArray) {
      if (existing === undefined) {
        const list = [];
        tableArrays.add(list);
        table[last] = list;
      } else if (!(Array.isArray(existing) && tableArrays.has(existing))) {
        fail(`${name} is already defined and is not an array of tables`, start);
      }
      current = newTable();
      headerTables.add(current);
      table[last].push(current);
      return;
    }
    if (existing === undefined) {
      current = newTable();
      table[last] = current;
    } else if (isTable(existing) && !headerTables.has(existing)) {
      // Created implicitly by an earlier [a.b] header; this header claims it.
      current = existing;
    } else if (isTable(existing)) {
      fail(`table ${name} is defined more than once`, start);
    } else {
      fail(`${name} is already defined and is not a table`, start);
    }
    headerTables.add(current);
  };

  const parseLiteralString = () => {
    pos++; // the opening '
    const start = pos;
    for (;;) {
      const c = text[pos];
      if (c === undefined || c === '\n') fail('unterminated string', start - 1);
      if (c === "'") break;
      checkControl(c, pos);
      pos++;
    }
    const value = text.slice(start, pos);
    pos++; // the closing '
    return value;
  };

  const parseMultilineLiteralString = () => {
    const start = pos;
    pos += 3;
    if (text[pos] === '\n') pos++; // a newline right after ''' is not part of the value
    let value = '';
    for (;;) {
      const c = text[pos];
      if (c === undefined) fail('unterminated multi-line string', start);
      if (c === "'") {
        // Three quotes end the string. One or two more right before them
        // belong to the value; six or more in a row are an error.
        let run = 0;
        while (text[pos + run] === "'") run++;
        if (run >= 3) {
          if (run > 5) fail("too many ' in a row in a multi-line literal string");
          value += "'".repeat(run - 3);
          pos += run;
          return value;
        }
        value += "'".repeat(run);
        pos += run;
        continue;
      }
      if (c !== '\n') checkControl(c, pos);
      value += c;
      pos++;
    }
  };

  const BASIC_ESCAPES = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };

  const parseBasicString = () => {
    const start = pos;
    pos++; // the opening "
    let value = '';
    for (;;) {
      const c = text[pos];
      if (c === undefined || c === '\n') fail('unterminated string', start);
      if (c === '"') {
        pos++;
        return value;
      }
      if (c === '\\') {
        const e = text[pos + 1];
        if (e !== undefined && Object.hasOwn(BASIC_ESCAPES, e)) {
          value += BASIC_ESCAPES[e];
          pos += 2;
          continue;
        }
        if (e === 'u' || e === 'U') {
          const digits = e === 'u' ? 4 : 8;
          const hex = text.slice(pos + 2, pos + 2 + digits);
          if (hex.length !== digits || !/^[0-9A-Fa-f]+$/.test(hex)) fail(`\\${e} needs ${digits} hexadecimal digits`);
          const code = parseInt(hex, 16);
          if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) fail(`\\${e}${hex} is not a Unicode scalar value`);
          value += String.fromCodePoint(code);
          pos += 2 + digits;
          continue;
        }
        fail(`unsupported escape sequence \\${e === undefined ? '' : e}`);
      }
      checkControl(c, pos);
      value += c;
      pos++;
    }
  };

  const parseScalar = () => {
    // A scalar runs to the next delimiter.
    const start = pos;
    while (pos < text.length && !/[\s,\]#]/.test(text[pos])) pos++;
    const token = text.slice(start, pos);
    if (token === '') fail('expected a value');
    if (token === 'true') return true;
    if (token === 'false') return false;
    if (/^[+-]?(?:0|[1-9][0-9]*)$/.test(token)) {
      const n = Number(token);
      if (!Number.isSafeInteger(n)) fail(`integer ${token} is too large for this parser`, start);
      return n;
    }
    if (/^[+-]?(?:0|[1-9][0-9]*)\.[0-9]+$/.test(token)) return Number(token);
    return fail(`unsupported value ${JSON.stringify(token)}`, start);
  };

  // Whitespace, newlines and comments may appear between array elements.
  const skipArrayFiller = () => {
    for (;;) {
      skipWhitespace();
      if (text[pos] === '\n') pos++;
      else if (text[pos] === '#') skipComment();
      else return;
    }
  };

  const parseArray = () => {
    const start = pos;
    pos++; // [
    const values = [];
    for (;;) {
      skipArrayFiller();
      if (pos >= text.length) fail('unterminated array', start);
      if (text[pos] === ']') {
        pos++;
        return values;
      }
      values.push(parseValue());
      skipArrayFiller();
      if (text[pos] === ',') {
        pos++;
        continue;
      }
      if (text[pos] === ']') {
        pos++;
        return values;
      }
      fail('expected , or ] in an array');
    }
  };

  const parseValue = () => {
    if (text.startsWith("'''", pos)) return parseMultilineLiteralString();
    if (text[pos] === "'") return parseLiteralString();
    if (text.startsWith('"""', pos)) return fail('multi-line basic strings ("""...""") are not supported');
    if (text[pos] === '"') return parseBasicString();
    if (text[pos] === '[') return parseArray();
    if (text[pos] === '{') return fail('inline tables are not supported');
    return parseScalar();
  };

  const parseKeyValue = () => {
    const start = pos;
    const key = parseBareKey();
    skipWhitespace();
    if (text[pos] === '.') fail('dotted keys are not supported');
    if (text[pos] !== '=') fail('expected = after the key');
    pos++;
    skipWhitespace();
    const value = parseValue();
    if (Object.hasOwn(current, key)) fail(`key ${key} is defined more than once in the same table`, start);
    current[key] = value;
  };

  while (pos < text.length) {
    skipWhitespace();
    const c = text[pos];
    if (c === undefined) break;
    if (c === '\n') {
      pos++;
      continue;
    }
    if (c === '#') {
      skipComment();
      continue;
    }
    if (c === '[') parseHeader();
    else if (/[A-Za-z0-9_-]/.test(c)) parseKeyValue();
    else fail(`unexpected character ${JSON.stringify(c)}`);
    endOfLine();
  }
  return root;
}

// ---------------------------------------------------------------------------
// Part 2. Go regular expressions to JavaScript regular expressions
// ---------------------------------------------------------------------------
//
// The two dialects share most of their syntax. These are the places in the
// gitleaks rules where a pattern copied as it is would find something
// different, and what the translator writes instead. Each one matters on
// plain ASCII text:
//
//   Go                    JavaScript              Why
//   .                     [^\n]                   Go's dot matches \r; JavaScript's does not.
//   . under (?s)          [\s\S]                  Any character, line breaks included.
//   \s                    [\t\n\f\r ]             JavaScript's \s also matches \v and Unicode spaces.
//   \S                    [^\t\n\f\r ]            The complement of the line above.
//   \z and \A             $ and ^                 JavaScript has neither escape. Without the m flag,
//                                                 $ and ^ mean end and start of the text in both.
//   [[:alnum:]] etc.      explicit ranges         JavaScript has no POSIX classes.
//   (?P<name>...)         (?<name>...)            JavaScript's spelling of a named group.
//   (?i) at the start     the i flag
//   (?i) further in, (?i:...) or (?-i:...)
//                         [aA] for each letter    JavaScript cannot switch case-insensitivity part
//                         of a case-insensitive   way through a pattern (Node.js 20 and 22 reject
//                         part, and both cases    (?i:...)), so those parts are spelled out and the
//                         in its classes          pattern is compiled without the i flag.
//   []...] and [^]...]    [\]...] and [^\]...]    In JavaScript [] is an empty class, [^] matches
//                                                 anything, and the ] would close the class.
//   unescaped { } ]       \{ \} \]                Literal either way; escaped, no JavaScript parser
//                                                 can read them as anything else.
//   \a                    \x07                    JavaScript reads \a as the letter a.
//
// Everything else in the rules means the same in both dialects on ASCII text
// and is copied: literals, classes of ASCII characters, \d \w \b \B, ^ and $
// (the rules never use the m flag), \xHH, \t \n \r \f \v, escaped punctuation,
// alternation, and greedy and lazy quantifiers. One more change is made for
// speed alone and matches exactly the same text: two repeats of one character
// class in a row become a single repeat (see mergeRepeatedClassRuns).
//
// Go's matcher is "leftmost-first": of the matches that start furthest left it
// reports the one a backtracking matcher such as JavaScript's finds first. Two
// places where the engines still disagree are detected, and a pattern that
// reaches either one is not translated:
//   - a repeated part that can match empty text (the engines treat the empty
//     repetition differently, so capture groups can differ);
//   - a capture group that one repetition of its group may skip (JavaScript
//     clears it at the start of every repetition, Go keeps the last value).
//
// Two differences are out of scope because they need non-ASCII text:
//   - Unicode case folding. Go's (?i)k also matches the Kelvin sign (U+212A)
//     and (?i)s the long s (U+017F); JavaScript's i flag without the u flag
//     matches neither.
//   - Positions. Go counts bytes of UTF-8 and JavaScript counts UTF-16 code
//     units, and a quantifier such as .{0,200} counts runes in Go but code
//     units in JavaScript. On ASCII text all of these are the same.
//
// The translator checks its own output: every character class it writes is
// tested against all 128 ASCII characters (and a sample of other characters)
// for exactly the membership Go gives the original class, and every pattern
// it writes must compile in JavaScript with the same number of capture groups.

class UnsupportedRegex extends Error {}

// A set of characters: a table for the 128 ASCII characters and one flag that
// says whether every character above ASCII is in the set. Every class in the
// gitleaks rules is a set of ASCII characters or the complement of one, so
// this is exact (setting aside the two non-ASCII case-folding partners noted
// above).
function emptySet() {
  return { ascii: new Uint8Array(128), high: false };
}
function setOfRanges(ranges) {
  const set = emptySet();
  for (const [lo, hi] of ranges) for (let c = lo; c <= hi; c++) set.ascii[c] = 1;
  return set;
}
function complementSet(set) {
  const out = emptySet();
  for (let c = 0; c < 128; c++) out.ascii[c] = set.ascii[c] ? 0 : 1;
  out.high = !set.high;
  return out;
}
function addInto(target, set) {
  for (let c = 0; c < 128; c++) if (set.ascii[c]) target.ascii[c] = 1;
  if (set.high) target.high = true;
}
const isLower = (c) => c >= 0x61 && c <= 0x7a;
const isUpper = (c) => c >= 0x41 && c <= 0x5a;
const isLetter = (c) => isLower(c) || isUpper(c);
const otherCase = (c) => (isLower(c) ? c - 32 : isUpper(c) ? c + 32 : c);
function foldSet(set) {
  const out = { ascii: Uint8Array.from(set.ascii), high: set.high };
  for (let c = 0; c < 128; c++) if (set.ascii[c]) out.ascii[otherCase(c)] = 1;
  return out;
}
function isFoldClosed(set) {
  for (let c = 0x41; c <= 0x5a; c++) if (set.ascii[c] !== set.ascii[c + 32]) return false;
  return true;
}

// Go's Perl classes and POSIX classes (regexp/syntax/perl_groups.go). All are ASCII.
const PERL_CLASSES = {
  d: [[0x30, 0x39]],
  s: [[0x09, 0x0a], [0x0c, 0x0d], [0x20, 0x20]],
  w: [[0x30, 0x39], [0x41, 0x5a], [0x5f, 0x5f], [0x61, 0x7a]],
};
const POSIX_CLASSES = {
  alnum: [[0x30, 0x39], [0x41, 0x5a], [0x61, 0x7a]],
  alpha: [[0x41, 0x5a], [0x61, 0x7a]],
  ascii: [[0x00, 0x7f]],
  blank: [[0x09, 0x09], [0x20, 0x20]],
  cntrl: [[0x00, 0x1f], [0x7f, 0x7f]],
  digit: [[0x30, 0x39]],
  graph: [[0x21, 0x7e]],
  lower: [[0x61, 0x7a]],
  print: [[0x20, 0x7e]],
  punct: [[0x21, 0x2f], [0x3a, 0x40], [0x5b, 0x60], [0x7b, 0x7e]],
  space: [[0x09, 0x0d], [0x20, 0x20]],
  upper: [[0x41, 0x5a]],
  word: [[0x30, 0x39], [0x41, 0x5a], [0x5f, 0x5f], [0x61, 0x7a]],
  xdigit: [[0x30, 0x39], [0x41, 0x46], [0x61, 0x66]],
};

// Reads a Go pattern into a tree, following the rules of Go's regexp/syntax
// parser with the flags regexp.Compile uses (Perl syntax, ^ and $ anchored to
// the whole text, classes that may match \n). Node types:
//   alternate { branches }      concat { items }
//   literal { code, fold, raw } class { negated, items, fold, set, raw }
//   perl { name, fold }         dot { dotAll }
//   assert { kind }             group { capture, index, name, flagsOnly, body }
//   repeat { min, max, greedy, sub, op }
// "fold" records whether the node is in a case-insensitive part of the pattern.
// "set" is the exact set of characters Go's class matches, folding included.
function parseGoRegex(src) {
  for (let k = 0; k < src.length; k++) {
    const code = src.charCodeAt(k);
    if (code < 0x20 || code > 0x7e) {
      throw new UnsupportedRegex(`the pattern contains the character U+${code.toString(16).padStart(4, '0').toUpperCase()}, and only printable ASCII patterns are handled`);
    }
  }
  let pos = 0;
  let groupCount = 0;
  const names = new Set();
  const constructs = new Set();
  const fail = (message) => {
    throw new UnsupportedRegex(`${message} (at offset ${pos} of the pattern)`);
  };
  const expect = (c) => {
    if (src[pos] !== c) fail(`expected ${c}`);
    pos++;
  };

  // Go's escapes that stand for a single character, inside or outside a class.
  const CONTROL_ESCAPES = { a: 0x07, f: 0x0c, t: 0x09, n: 0x0a, r: 0x0d, v: 0x0b };
  const parseCharEscape = () => {
    const start = pos;
    const e = src[pos + 1];
    if (e === undefined) fail('the pattern ends with a backslash');
    if (e >= '0' && e <= '9') fail(`octal escapes and backreferences such as \\${e} are not handled`);
    if (e === 'x') {
      let code;
      if (src[pos + 2] === '{') {
        const end = src.indexOf('}', pos + 3);
        const hex = end < 0 ? '' : src.slice(pos + 3, end);
        if (!/^[0-9A-Fa-f]+$/.test(hex)) fail('malformed \\x{...} escape');
        code = parseInt(hex, 16);
        pos = end + 1;
        constructs.add('\\x{...} escape');
      } else {
        const hex = src.slice(pos + 2, pos + 4);
        if (!/^[0-9A-Fa-f]{2}$/.test(hex)) fail('malformed \\x escape');
        code = parseInt(hex, 16);
        pos += 4;
        constructs.add('\\xHH escape');
      }
      if (code > 0x7f) fail('escapes for characters above ASCII are not handled');
      return { code, raw: src.slice(start, pos) };
    }
    if (Object.hasOwn(CONTROL_ESCAPES, e)) {
      pos += 2;
      constructs.add(`\\${e} escape`);
      return { code: CONTROL_ESCAPES[e], raw: `\\${e}` };
    }
    if (/^[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]$/.test(e)) {
      // Go reads a backslash before any ASCII punctuation as that character.
      pos += 2;
      constructs.add('escaped punctuation');
      return { code: e.charCodeAt(0), raw: `\\${e}` };
    }
    return fail(`the escape \\${e} is not handled`);
  };

  // Go's parseRepeat: {n}, {n,} or {n,m} with no leading zeros. Anything else
  // starting with { is a literal {.
  const readBraces = (at) => {
    const m = /^\{(0|[1-9][0-9]*)(?:(,)(0|[1-9][0-9]*)?)?\}/.exec(src.slice(at));
    if (!m) return null;
    const min = Number(m[1]);
    const max = m[2] === undefined ? min : m[3] === undefined ? Infinity : Number(m[3]);
    return { min, max, length: m[0].length };
  };

  const readQuantifier = () => {
    const c = src[pos];
    let q = null;
    if (c === '*') q = { min: 0, max: Infinity, length: 1 };
    else if (c === '+') q = { min: 1, max: Infinity, length: 1 };
    else if (c === '?') q = { min: 0, max: 1, length: 1 };
    else if (c === '{') q = readBraces(pos);
    if (!q) return null;
    if (q.min > 1000 || (q.max !== Infinity && (q.max > 1000 || q.max < q.min))) {
      fail('invalid repeat count (Go allows at most 1000, with min <= max)');
    }
    const op = src.slice(pos, pos + q.length);
    pos += q.length;
    q.greedy = true;
    if (src[pos] === '?') {
      q.greedy = false;
      pos++;
    }
    q.op = q.greedy ? op : `${op}?`;
    constructs.add(q.greedy ? `quantifier ${c === '{' ? '{n,m}' : c}` : `lazy quantifier ${c === '{' ? '{n,m}' : c}?`);
    return q;
  };

  const literal = (code, flags, raw) => ({ type: 'literal', code, fold: flags.i, raw });

  const parseClass = (flags) => {
    const start = pos;
    pos++; // [
    let negated = false;
    if (src[pos] === '^') {
      negated = true;
      pos++;
    }
    const items = [];
    let first = true; // a ] right after [ or [^ is a literal ]
    const parseClassChar = () => {
      if (pos >= src.length) fail('missing ] at the end of a character class');
      if (src[pos] === '\\') return parseCharEscape();
      const c = src[pos++];
      return { code: c.charCodeAt(0), raw: c };
    };
    while (pos < src.length && (src[pos] !== ']' || first)) {
      if (first && src[pos] === ']') constructs.add('] as the first character of a class');
      first = false;
      const itemStart = pos;
      if (src.startsWith('[:', pos)) {
        // A POSIX class. Like Go, look for the closing :] anywhere further on.
        const close = src.indexOf(':]', pos + 2);
        if (close >= 0) {
          const name = src.slice(pos, close + 2);
          const m = /^\[:(\^?)([a-z]+):\]$/.exec(name);
          if (!m || !Object.hasOwn(POSIX_CLASSES, m[2])) fail(`unknown POSIX class ${name}`);
          pos = close + 2;
          items.push({ kind: 'posix', name: m[2], negated: m[1] === '^', raw: name });
          constructs.add(`POSIX class ${name}`);
          continue;
        }
      }
      if (src[pos] === '\\') {
        const e = src[pos + 1];
        if (e === 'p' || e === 'P') fail('Unicode classes (\\p, \\P) are not handled');
        if (e !== undefined && 'dDsSwW'.includes(e)) {
          pos += 2;
          items.push({ kind: 'perl', name: e.toLowerCase(), negated: e !== e.toLowerCase(), raw: `\\${e}` });
          constructs.add(`\\${e} in a class`);
          continue;
        }
      }
      const lo = parseClassChar();
      let hi = lo;
      if (src[pos] === '-' && pos + 1 < src.length && src[pos + 1] !== ']') {
        pos++;
        hi = parseClassChar();
        if (hi.code < lo.code) fail('invalid character class range');
      }
      items.push({ kind: 'range', lo: lo.code, hi: hi.code, loRaw: lo.raw, hiRaw: hi.raw, negated: false, raw: src.slice(itemStart, pos) });
    }
    if (pos >= src.length) fail('missing ] at the end of a character class');
    pos++; // ]

    // The set Go matches: each item is case-folded on its own when the class
    // is case-insensitive (a negated item such as \W or [:^alpha:] is folded
    // before it is negated), the items are combined, and [^...] negates last.
    const set = emptySet();
    for (const item of items) {
      let s;
      if (item.kind === 'range') s = setOfRanges([[item.lo, item.hi]]);
      else if (item.kind === 'perl') s = setOfRanges(PERL_CLASSES[item.name]);
      else s = setOfRanges(POSIX_CLASSES[item.name]);
      if (flags.i) s = foldSet(s);
      if (item.negated) s = complementSet(s);
      addInto(set, s);
    }
    if (negated) constructs.add('negated class');
    return { type: 'class', negated, items, fold: flags.i, set: negated ? complementSet(set) : set, raw: src.slice(start, pos) };
  };

  const parseGroup = (flags) => {
    const start = pos;
    if (src.startsWith('(?P<', pos) || (src.startsWith('(?<', pos) && !/^\(\?<[=!]/.test(src.slice(pos)))) {
      const nameStart = pos + (src[pos + 2] === 'P' ? 4 : 3);
      const end = src.indexOf('>', nameStart);
      const name = end < 0 ? '' : src.slice(nameStart, end);
      if (!/^[A-Za-z0-9_]+$/.test(name)) fail('invalid capture group name');
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) fail(`the group name ${name} is valid in Go but not in JavaScript`);
      if (names.has(name)) fail(`duplicate capture group name ${name}`);
      names.add(name);
      constructs.add(src[pos + 2] === 'P' ? 'named group (?P<name>...)' : 'named group (?<name>...)');
      pos = end + 1;
      const index = ++groupCount;
      const body = parseAlternation(flags);
      expect(')');
      return { type: 'group', capture: true, index, name, body };
    }
    if (src.startsWith('(?', pos)) {
      pos += 2;
      if (src[pos] === ':') {
        pos++;
        constructs.add('non-capturing group (?:...)');
        const body = parseAlternation(flags);
        expect(')');
        return { type: 'group', capture: false, body };
      }
      // Flags: (?flags) changes the rest of the enclosing group, (?flags:...)
      // applies to its own body. Only i and s are handled.
      const next = { ...flags };
      let negate = false;
      let sawFlag = false;
      let end;
      for (;;) {
        const c = src[pos++];
        if (c === 'i' || c === 's') {
          next[c] = !negate;
          sawFlag = true;
        } else if (c === 'm' || c === 'U') {
          pos--;
          fail(`the ${c} flag is not handled`);
        } else if (c === '-') {
          if (negate) fail('invalid flag group');
          negate = true;
          sawFlag = false;
        } else if (c === ':' || c === ')') {
          if (!sawFlag) fail('invalid or empty flag group');
          end = c;
          break;
        } else {
          pos--;
          fail('invalid or unsupported group syntax (lookaround and the like do not exist in Go)');
        }
      }
      const spelled = src.slice(start, pos);
      if (end === ')') {
        Object.assign(flags, next);
        constructs.add(start === 0 ? `${spelled} at the start` : `${spelled} later in the pattern`);
        return null;
      }
      constructs.add(`${spelled.slice(0, -1)}:...)`);
      const body = parseAlternation(next);
      expect(')');
      return { type: 'group', capture: false, flagsOnly: true, body };
    }
    pos++;
    const index = ++groupCount;
    constructs.add('capture group (...)');
    const body = parseAlternation(flags);
    expect(')');
    return { type: 'group', capture: true, index, name: null, body };
  };

  const parseAtom = (flags) => {
    const c = src[pos];
    switch (c) {
      case '(':
        return parseGroup(flags);
      case '[':
        return parseClass(flags);
      case '.':
        pos++;
        constructs.add(flags.s ? '. with the s flag' : '.');
        return { type: 'dot', dotAll: flags.s };
      case '^':
        pos++;
        constructs.add('^');
        return { type: 'assert', kind: 'begin' };
      case '$':
        pos++;
        constructs.add('$');
        return { type: 'assert', kind: 'end' };
      case '*':
      case '+':
      case '?':
        return fail('missing argument to repetition operator');
      case '{':
        if (readBraces(pos)) fail('missing argument to repetition operator');
        pos++;
        constructs.add('unescaped literal { } or ]');
        return literal(0x7b, flags, '{');
      case '\\': {
        const e = src[pos + 1];
        const asserts = { A: 'begin', z: 'end', b: 'wordBoundary', B: 'notWordBoundary' };
        if (e !== undefined && Object.hasOwn(asserts, e)) {
          pos += 2;
          constructs.add(`\\${e}`);
          return { type: 'assert', kind: asserts[e] };
        }
        if (e !== undefined && 'dDsSwW'.includes(e)) {
          pos += 2;
          constructs.add(`\\${e}`);
          return { type: 'perl', name: e, fold: flags.i };
        }
        if (e === 'p' || e === 'P') fail('Unicode classes (\\p, \\P) are not handled');
        if (e === 'Q') fail('\\Q...\\E quoting is not handled');
        if (e === 'C') fail('\\C is not handled');
        const ch = parseCharEscape();
        return literal(ch.code, flags, ch.raw);
      }
      default:
        pos++;
        if (c === '}' || c === ']') constructs.add('unescaped literal { } or ]');
        return literal(c.charCodeAt(0), flags, c);
    }
  };

  // Parses up to the ) that closes the current group, or the end of the
  // pattern. A (?i) here changes `flags` for everything after it in this
  // group, later alternatives included, as in Go.
  function parseAlternation(outer) {
    const flags = { ...outer };
    const branches = [];
    let items = [];
    while (pos < src.length && src[pos] !== ')') {
      if (src[pos] === '|') {
        constructs.add('alternation |');
        branches.push(items);
        items = [];
        pos++;
        continue;
      }
      const atom = parseAtom(flags);
      if (atom === null) continue;
      const q = readQuantifier();
      if (!q) {
        items.push(atom);
        continue;
      }
      if (atom.type === 'assert') fail('a repeated assertion has no JavaScript equivalent');
      if (readQuantifier()) fail('stacked repetition operators (Go rejects them)');
      items.push({ type: 'repeat', min: q.min, max: q.max, greedy: q.greedy, op: q.op, sub: atom });
    }
    branches.push(items);
    const seqs = branches.map((b) => ({ type: 'concat', items: b }));
    return seqs.length === 1 ? seqs[0] : { type: 'alternate', branches: seqs };
  }

  const ast = parseAlternation({ i: false, s: false });
  if (pos < src.length) fail('unmatched )');
  return { ast, groupCount, constructs };
}

function minLength(node) {
  switch (node.type) {
    case 'literal':
    case 'class':
    case 'perl':
    case 'dot':
      return 1;
    case 'assert':
      return 0;
    case 'group':
      return minLength(node.body);
    case 'concat':
      return node.items.reduce((n, item) => n + minLength(item), 0);
    case 'alternate':
      return Math.min(...node.branches.map(minLength));
    case 'repeat':
      return node.min * minLength(node.sub);
    default:
      throw new Error(`unknown node ${node.type}`);
  }
}

function captureGroups(node, out = []) {
  if (node.type === 'group' && node.capture) out.push(node);
  for (const child of children(node)) captureGroups(child, out);
  return out;
}

function children(node) {
  if (node.type === 'concat') return node.items;
  if (node.type === 'alternate') return node.branches;
  if (node.type === 'group') return [node.body];
  if (node.type === 'repeat') return [node.sub];
  return [];
}

// True when every match of `node` passes through the capture group `cap`.
function alwaysSets(node, cap) {
  switch (node.type) {
    case 'group':
      return node === cap || alwaysSets(node.body, cap);
    case 'concat':
      return node.items.some((item) => alwaysSets(item, cap));
    case 'alternate':
      return node.branches.every((branch) => alwaysSets(branch, cap));
    case 'repeat':
      return node.min >= 1 && alwaysSets(node.sub, cap);
    default:
      return false;
  }
}

function checkEngineDifferences(node) {
  if (node.type === 'repeat') {
    if (minLength(node.sub) === 0) {
      throw new UnsupportedRegex('a repeated part can match empty text, and Go and JavaScript record that repetition differently');
    }
    if (node.max > 1) {
      for (const cap of captureGroups(node.sub)) {
        if (!alwaysSets(node.sub, cap)) {
          throw new UnsupportedRegex(`capture group ${cap.index} sits in a repeated part that can skip it, and JavaScript clears such a group on each repetition where Go keeps its last value`);
        }
      }
    }
  }
  for (const child of children(node)) checkEngineDifferences(child);
}

// Two repeats of the same one-character class in a row, as in
//
//   [\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:okta|...)...)
//
// match exactly what one repeat with the bounds added up matches,
// [\w.-]{0,100}?, provided both are lazy or both are greedy. A backtracking
// matcher such as JavaScript's tries the length of the combined run in the
// same order either way (shortest first when lazy, longest first when
// greedy), and what follows the run cannot tell where one repeat stopped and
// the next began. Go's matcher takes the same time for both spellings, which
// is why such pairs appear in the rules. JavaScript's does not: it tries every
// way of splitting the run between the two repeats (51 times 51 at each
// starting position above), which on a long run of letters and digits made
// five rules about 25 times slower than with a single repeat. This merges
// such pairs, whether the second repeat follows the first directly or opens a
// group that captures nothing. A repeat with a fixed count, such as {7}, gives
// the matcher no choices to try, so a pair with one is left as written.
// Returns the number of pairs merged.
const isClassRepeat = (node) => node !== undefined && node.type === 'repeat' && node.sub.type === 'class' && node.min < node.max;
const sameSet = (a, b) => a.high === b.high && a.ascii.every((v, c) => v === b.ascii[c]);

function mergeRepeatedClassRuns(node) {
  let merged = 0;
  for (const child of children(node)) merged += mergeRepeatedClassRuns(child);
  if (node.type !== 'concat') return merged;
  const items = node.items;
  for (let k = 0; k + 1 < items.length; k++) {
    const first = items[k];
    if (!isClassRepeat(first)) continue;
    const next = items[k + 1];
    const insideGroup = next.type === 'group' && !next.capture && next.body.type === 'concat';
    const list = insideGroup ? next.body.items : items;
    const at = insideGroup ? 0 : k + 1;
    const second = list[at];
    if (!isClassRepeat(second) || second.greedy !== first.greedy || !sameSet(first.sub.set, second.sub.set)) continue;
    first.min += second.min;
    first.max += second.max;
    first.op = `{${first.min},${first.max === Infinity ? '' : first.max}}${first.greedy ? '' : '?'}`;
    list.splice(at, 1);
    merged++;
    k--; // a third repeat of the same class may follow
  }
  return merged;
}

// Decides whether the pattern can use JavaScript's i flag. That is exact when
// some part of the pattern is case-insensitive and every part that cares about
// case is: each literal letter is in a case-insensitive part, and each class
// matches the same set with or without folding.
function usesIgnoreCaseFlag(ast) {
  let anyFold = false;
  let allFold = true;
  const visit = (node) => {
    if (node.fold) anyFold = true;
    if (node.type === 'literal' && isLetter(node.code) && !node.fold) allFold = false;
    if (node.type === 'class' && !isFoldClosed(node.set)) allFold = false;
    children(node).forEach(visit);
  };
  visit(ast);
  return anyFold && allFold;
}

const hex2 = (code) => code.toString(16).padStart(2, '0').toUpperCase();
const CONTROL_SPELLING = { 0x09: '\\t', 0x0a: '\\n', 0x0b: '\\v', 0x0c: '\\f', 0x0d: '\\r' };

// One character outside a class, escaped where JavaScript would read it as syntax.
function jsChar(code) {
  if (Object.hasOwn(CONTROL_SPELLING, code)) return CONTROL_SPELLING[code];
  if (code < 0x20 || code === 0x7f) return `\\x${hex2(code)}`;
  const c = String.fromCharCode(code);
  return '^$\\.*+?()[]{}|/'.includes(c) ? `\\${c}` : c;
}

// One character inside a class.
function jsClassChar(code) {
  if (Object.hasOwn(CONTROL_SPELLING, code)) return CONTROL_SPELLING[code];
  if (code < 0x20 || code === 0x7f) return `\\x${hex2(code)}`;
  const c = String.fromCharCode(code);
  return '\\]^-['.includes(c) ? `\\${c}` : c;
}

// Escapes that JavaScript reads exactly as Go does: a backslash before ASCII
// punctuation, the control escapes and \xHH.
const PORTABLE_ESCAPE = /^\\(?:[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]|[tnrfv]|x[0-9A-Fa-f]{2})$/;

// The way a literal was written in Go, when JavaScript reads it the same.
function rawLiteralIsSafe(raw) {
  if (raw.length === 1) return !'^$\\.*+?()[]{}|'.includes(raw);
  return PORTABLE_ESCAPE.test(raw);
}

// The same for one endpoint of a class range.
function rawClassCharIsSafe(raw) {
  if (raw.length === 1) return !'\\]^-['.includes(raw);
  return PORTABLE_ESCAPE.test(raw);
}

function rangesOf(codes) {
  const out = [];
  for (const code of codes) {
    const last = out[out.length - 1];
    if (last && last[1] === code - 1) last[1] = code;
    else out.push([code, code]);
  }
  return out;
}

function spellRanges(ranges) {
  return ranges
    .map(([lo, hi]) => {
      if (lo === hi) return jsClassChar(lo);
      if (hi === lo + 1) return jsClassChar(lo) + jsClassChar(hi);
      return `${jsClassChar(lo)}-${jsClassChar(hi)}`;
    })
    .join('');
}

// Characters above ASCII used to check the "everything above ASCII" part of
// a class. The Kelvin sign and the long s are left out on purpose (see above).
const NON_ASCII_PROBES = ['\u0080', '\u00a0', '\u00c9', '\u00e9', '\u0130', '\u0131', '\u1680', '\u2028', '\u2029', '\u3000', '\ufeff', '\uffff'];

function classAgrees(js, ignoreCase, want) {
  let re;
  try {
    re = new RegExp(`^(?:${js})$`, ignoreCase ? 'i' : '');
  } catch {
    return false;
  }
  for (let c = 0; c < 128; c++) {
    if (re.test(String.fromCharCode(c)) !== Boolean(want.ascii[c])) return false;
  }
  return NON_ASCII_PROBES.every((probe) => re.test(probe) === want.high);
}

function emitClass(node, ignoreCase) {
  const want = node.set;
  const candidates = [];
  const open = node.negated ? '[^' : '[';
  // 1. The class as written. This is right whenever nothing in it needs
  //    translating, and also for a pair such as [\s\S], which means "any
  //    character" in both dialects although \s alone does not.
  if (node.items.every((it) => it.kind !== 'posix')) {
    candidates.push(open + node.items.map((it) => it.raw).join('') + ']');
  }
  // 2. Item by item: \s and POSIX classes spelled out, and the other case of
  //    each letter added when the class is case-insensitive but the pattern
  //    cannot use the i flag. Characters keep the spelling they had in Go
  //    where JavaScript reads it the same.
  if (node.items.every((it) => !it.negated)) {
    const spellItem = (ranges, item) => {
      let out = spellRanges(ranges);
      if (item && rawClassCharIsSafe(item.loRaw) && rawClassCharIsSafe(item.hiRaw)) {
        out = item.lo === item.hi ? item.loRaw : `${item.loRaw}-${item.hiRaw}`;
      }
      if (node.fold && !ignoreCase) {
        const extra = [];
        for (const [lo, hi] of ranges) for (let c = lo; c <= hi; c++) if (isLetter(c)) extra.push(otherCase(c));
        const missing = extra.filter((c) => !ranges.some(([lo, hi]) => c >= lo && c <= hi));
        out += spellRanges(rangesOf([...new Set(missing)].sort((a, b) => a - b)));
      }
      return out;
    };
    const body = node.items
      .map((it) => {
        if (it.kind === 'range') return spellItem([[it.lo, it.hi]], it);
        if (it.kind === 'perl') return it.name === 's' ? spellRanges(PERL_CLASSES.s) : `\\${it.name}`;
        return spellItem(POSIX_CLASSES[it.name]);
      })
      .join('');
    candidates.push(open + body + ']');
  }
  // 3. Straight from the set: [chars] or, when it holds everything above
  //    ASCII, [^chars not in it]. A set of every character is written
  //    [\s\S] (JavaScript's [^] means the same but reads as a typo), and the
  //    empty set [^\s\S].
  const outside = [];
  for (let c = 0; c < 128; c++) if (Boolean(want.ascii[c]) !== want.high) outside.push(c);
  if (outside.length === 0) candidates.push(want.high ? '[\\s\\S]' : '[^\\s\\S]');
  else candidates.push((want.high ? '[^' : '[') + spellRanges(rangesOf(outside)) + ']');

  for (const js of candidates) if (classAgrees(js, ignoreCase, want)) return js;
  throw new Error(`internal error: no JavaScript class reproduces ${node.raw}`);
}

function emitPattern(ast, ignoreCase, options) {
  const emit = (node) => {
    switch (node.type) {
      case 'alternate':
        return node.branches.map(emit).join('|');
      case 'concat':
        return emitConcat(node.items);
      case 'literal':
        return emitLiteral(node);
      case 'class':
        return emitClass(node, ignoreCase);
      case 'perl':
        if (node.name === 's') return '[\\t\\n\\f\\r ]';
        if (node.name === 'S') return '[^\\t\\n\\f\\r ]';
        return `\\${node.name}`;
      case 'dot':
        return node.dotAll ? '[\\s\\S]' : '[^\\n]';
      case 'assert':
        return { begin: '^', end: '$', wordBoundary: '\\b', notWordBoundary: '\\B' }[node.kind];
      case 'group': {
        if (node.capture) return `(${node.name ? `?<${node.name}>` : ''}${emit(node.body)})`;
        // A flag group around a single character needs no group of its own.
        const body = node.body.type === 'concat' && node.body.items.length === 1 ? node.body.items[0] : null;
        if (node.flagsOnly && body && ['literal', 'class', 'perl', 'dot'].includes(body.type)) return emit(body);
        return `(?:${emit(node.body)})`;
      }
      case 'repeat':
        return emit(node.sub) + node.op;
      default:
        throw new Error(`unknown node ${node.type}`);
    }
  };

  const emitLiteral = (node, shielded = false) => {
    if (node.fold && !ignoreCase && isLetter(node.code)) {
      return `[${String.fromCharCode(node.code)}${String.fromCharCode(otherCase(node.code))}]`;
    }
    if (shielded) return `[${jsClassChar(node.code)}]`;
    return rawLiteralIsSafe(node.raw) ? node.raw : jsChar(node.code);
  };

  // With options.shield, the first character of every run of eight or more
  // literal characters is written as a one-character class. The pattern
  // matches the same text, but the run no longer appears in the output as
  // one string. See shieldLiteralCredentials for why.
  const emitConcat = (items) => {
    let out = '';
    for (let k = 0; k < items.length; k++) {
      const node = items[k];
      let run = 0;
      while (k + run < items.length && items[k + run].type === 'literal') run++;
      const shield = options.shield && run >= 8 && (k === 0 || items[k - 1].type !== 'literal');
      out += node.type === 'literal' ? emitLiteral(node, shield) : emit(node);
    }
    return out;
  };

  return emit(ast);
}

// Translates one Go pattern. Returns { source, flags, groups, constructs };
// throws UnsupportedRegex when the pattern cannot be reproduced exactly.
function translateRegex(goSource, options = {}) {
  const { ast, groupCount, constructs } = parseGoRegex(goSource);
  checkEngineDifferences(ast);
  if (mergeRepeatedClassRuns(ast) > 0) constructs.add('two repeats of one class in a row');
  const ignoreCase = usesIgnoreCaseFlag(ast);
  const source = emitPattern(ast, ignoreCase, options);
  const flags = ignoreCase ? 'i' : '';
  let groups;
  try {
    groups = new RegExp(`${source}|`, flags).exec('').length - 1;
  } catch (err) {
    throw new Error(`internal error: the translation of ${goSource} does not compile: ${err.message}`);
  }
  if (groups !== groupCount) throw new Error(`internal error: the translation of ${goSource} has ${groups} groups, not ${groupCount}`);
  return { source, flags, groups, canMatchEmpty: minLength(ast) === 0, constructs: [...constructs] };
}

// ---------------------------------------------------------------------------
// Part 3. The rule file
// ---------------------------------------------------------------------------
//
// The output (src/rules/gitleaks.json) has this shape:
//
//   source      where the rules came from: release tag, commit, URL, SHA-256
//               of the input, licence and copyright.
//   allowlist   gitleaks' global allowlist: { regexes, stopwords }. A finding
//               whose secret matches one of the regexes, or contains one of
//               the stopwords, is not reported. The global list of path
//               patterns is not carried over: it lists files gitleaks skips
//               when it walks a repository (images, lock files, vendored
//               code), and this scanner decides which files to read itself.
//   rules       one entry per translated rule:
//                 id, description   as in gitleaks.
//                 regex             { source, flags }: pass both to new RegExp.
//                                   flags is "" or "i".
//                 secretGroup       the capture group that holds the secret.
//                                   0 means gitleaks' default: the first
//                                   capture group that matched non-empty text,
//                                   or the whole match when there is none.
//                 entropy           minimum Shannon entropy of the secret; 0
//                                   means no entropy check.
//                 keywords          lower-case words, at least one of which
//                                   must occur in the lower-cased text for the
//                                   rule to run. An empty list means always.
//                 path              null, or { source, flags }: the rule only
//                                   applies to files whose path matches.
//                 allowlists        { condition, regexTarget, regexes,
//                                   stopwords, paths }: a finding is dropped
//                                   when the list applies. regexTarget says
//                                   what the regexes test: "secret", the whole
//                                   "match", or the "line". condition "OR"
//                                   means any one check is enough, "AND" that
//                                   every check given must pass.
//   excluded    { id, reason } for each gitleaks rule that is not in "rules".
//   rewritten   { id, reason } for each rule whose Go pattern was changed
//               before translation, so that it runs safely in JavaScript
//               (see REWRITES).

function translateOrExplain(pattern, what) {
  try {
    return { ok: translateRegex(pattern) };
  } catch (err) {
    if (err instanceof UnsupportedRegex) return { reason: `Its ${what} cannot be translated exactly: ${err.message}.` };
    throw err;
  }
}

const RULE_KEYS = new Set(['id', 'description', 'regex', 'path', 'secretGroup', 'entropy', 'keywords', 'allowlists']);
const ALLOWLIST_KEYS = new Set(['description', 'condition', 'regexTarget', 'regexes', 'stopwords', 'paths']);
const TOP_KEYS = new Set(['title', 'minVersion', 'allowlist', 'rules']);

// Rules whose Go pattern runs safely in Go but not in JavaScript, and the
// smallest change that makes it safe. Go's engine runs every pattern in linear
// time; JavaScript's backtracks. In these two, a line break is
// [\r\n]{1,2}, repeated up to five times, between runs of `.`, and in Go `.`
// also matches \r. So a lone \r can be read either as a line break or as part
// of a line, and on `curl` followed by lone carriage returns JavaScript tries
// every split: 5.3 seconds at 65 characters, more than 20 at 100 (Node 22).
// The change keeps only the line breaks that contain \n (\r\n, \n, \n\r,
// \n\n), in the same order, and leaves a lone \r to `.`, which already
// matches it. The text each pattern accepts is the same. Which match Go
// prefers can differ when a lone \r sits inside the command: compared with
// Go's own engine on 240,756 generated texts, curl-auth-user agreed on all of
// them and curl-auth-header differed on 226 (0.1%), each with a lone \r
// inside the command. `from` must appear exactly once in the upstream
// pattern, so a gitleaks release that changes it stops the import. Checked by
// test/rules.test.js.
const REWRITES = new Map([
  ['curl-auth-header', { from: '[\\r\\n]{1,2}', to: '(?:\\r\\n|\\n[\\r\\n]?)' }],
  ['curl-auth-user', { from: '[\\r\\n]{1,2}', to: '(?:\\r\\n|\\n[\\r\\n]?)' }],
]);
const REWRITE_REASON = 'A line break in its content pattern is [\\r\\n]{1,2}, which also matches a lone carriage return that the pattern already reads as part of a line, so in a JavaScript regular expression curl followed by lone carriage returns takes exponential time. Here a line break must contain \\n. The text it accepts is the same; when a lone carriage return is inside the command, it can report a different match than gitleaks.';

function rewriteForJs(id, goPattern) {
  const r = REWRITES.get(id);
  if (!r) return goPattern;
  const at = goPattern.indexOf(r.from);
  if (at < 0 || goPattern.indexOf(r.from, at + 1) >= 0) {
    throw new Error(`${id}: the rewrite expects ${r.from} exactly once in the pattern, and gitleaks changed it; check the rule again and update REWRITES`);
  }
  return goPattern.slice(0, at) + r.to + goPattern.slice(at + r.from.length);
}

function checkKeys(table, known, where) {
  for (const key of Object.keys(table)) {
    if (!known.has(key)) {
      throw new Error(`${where}: the key "${key}" is not handled by this converter (handled: ${[...known].join(', ')})`);
    }
  }
}

function stringList(value, where) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) throw new Error(`${where} must be a list of strings`);
  return value;
}

function lowerUnique(words) {
  return [...new Set(words.map((w) => w.toLowerCase()))];
}

const asRegex = (t) => ({ source: t.source, flags: t.flags });

// Converts one [[rules.allowlists]] table, following gitleaks'
// config.parseAllowlist. Returns { allowlist } or { reason }.
function convertAllowlist(table, where) {
  checkKeys(table, ALLOWLIST_KEYS, where);
  const condition = String(table.condition ?? '').toUpperCase();
  let cond;
  if (condition === 'AND' || condition === '&&') cond = 'AND';
  else if (condition === '' || condition === 'OR' || condition === '||') cond = 'OR';
  else throw new Error(`${where}: unknown condition ${JSON.stringify(table.condition)}`);

  const target = table.regexTarget ?? '';
  if (!['', 'secret', 'match', 'line'].includes(target)) throw new Error(`${where}: unknown regexTarget ${JSON.stringify(target)}`);

  const regexes = stringList(table.regexes, `${where}.regexes`);
  const paths = stringList(table.paths, `${where}.paths`);
  const stopwords = stringList(table.stopwords, `${where}.stopwords`);
  if (regexes.length + paths.length + stopwords.length === 0) {
    throw new Error(`${where}: an allowlist needs at least one of regexes, paths or stopwords`);
  }
  const out = { condition: cond, regexTarget: target || 'secret', regexes: [], stopwords: lowerUnique(stopwords), paths: [] };
  for (const [list, key, what] of [[regexes, 'regexes', 'allowlist pattern'], [paths, 'paths', 'allowlist path pattern']]) {
    for (const pattern of list) {
      const t = translateOrExplain(pattern, what);
      if (t.reason) return { reason: t.reason };
      out[key].push(asRegex(t.ok));
    }
  }
  return { allowlist: out };
}

// Some patterns contain text that a secret scanner reports on its own. The
// allowlist of gcp-api-key lists Google API keys that gitleaks knows to be
// public examples, and the content pattern of the short-lived Amazon Bedrock
// rule is nothing but the fixed start of such a key. Written out verbatim,
// they would set off secret scanners, this one and the push protection of
// code hosts among them, every time the rule file is read or pushed. Each
// such pattern is written with the first character of each literal run inside
// a one-character class ([A]IzaSy... instead of AIzaSy...). The pattern
// matches exactly the same text; only the file no longer contains the run as
// a single string.
function shieldLiteralCredentials(rules, globalAllowlist) {
  const detectors = rules.map((r) => ({ id: r.id, re: new RegExp(r.regex.source, r.regex.flags) }));
  const trips = (text) => {
    const quoted = JSON.stringify(text);
    return detectors.filter((d) => d.re.test(quoted)).map((d) => d.id);
  };
  const shielded = [];
  const visit = (entries, goPatterns, where) => {
    entries.forEach((entry, k) => {
      if (trips(entry.source).length === 0) return;
      const again = translateRegex(goPatterns[k], { shield: true });
      const still = trips(again.source);
      if (still.length) throw new Error(`${where}: the pattern ${goPatterns[k]} still trips ${still.join(', ')} after shielding`);
      entries[k] = asRegex(again);
      shielded.push(where);
    });
  };
  for (const rule of rules) {
    const own = [rule.regex];
    visit(own, [rule._goRegex], `${rule.id} content pattern`);
    rule.regex = own[0];
    if (rule.path) {
      const ownPath = [rule.path];
      visit(ownPath, [rule._goPath], `${rule.id} path pattern`);
      rule.path = ownPath[0];
    }
    rule.allowlists.forEach((al, k) => visit(al.regexes, rule._goAllowlists[k], `${rule.id} allowlist ${k + 1}`));
  }
  visit(globalAllowlist.regexes, globalAllowlist._go, 'global allowlist');
  for (const words of [globalAllowlist.stopwords, ...rules.flatMap((r) => r.allowlists.map((a) => a.stopwords))]) {
    for (const word of words) {
      const hit = trips(word);
      if (hit.length) throw new Error(`the stopword ${word} trips ${hit.join(', ')}, and a stopword cannot be shielded`);
    }
  }
  return shielded;
}

function buildRuleFile(config, meta) {
  checkKeys(config, TOP_KEYS, 'gitleaks.toml');
  if (!Array.isArray(config.rules)) throw new Error('gitleaks.toml has no [[rules]]');

  // The global allowlist ([allowlist] in this release).
  const g = config.allowlist ?? {};
  checkKeys(g, new Set(['description', 'paths', 'regexes', 'stopwords']), '[allowlist]');
  const globalPatterns = stringList(g.regexes, '[allowlist].regexes');
  const globalAllowlist = {
    regexes: globalPatterns.map((p) => {
      const t = translateOrExplain(p, 'pattern');
      if (t.reason) throw new Error(`[allowlist]: a global allowlist pattern cannot be translated exactly, and dropping it would report what gitleaks does not: ${p}: ${t.reason}`);
      return asRegex(t.ok);
    }),
    stopwords: lowerUnique(stringList(g.stopwords, '[allowlist].stopwords')),
    _go: globalPatterns,
  };

  const rules = [];
  const excluded = [];
  const rewritten = [];
  const seen = new Set();
  for (const [n, rule] of config.rules.entries()) {
    const where = `rule ${n + 1}${typeof rule.id === 'string' ? ` (${rule.id})` : ''}`;
    checkKeys(rule, RULE_KEYS, where);
    if (typeof rule.id !== 'string' || rule.id.trim() === '') throw new Error(`${where}: missing id`);
    if (seen.has(rule.id)) throw new Error(`${where}: duplicate id`);
    seen.add(rule.id);
    const id = rule.id;
    if (rule.description !== undefined && typeof rule.description !== 'string') throw new Error(`${where}: description must be a string`);
    if (rule.regex !== undefined && typeof rule.regex !== 'string') throw new Error(`${where}: regex must be a string`);
    if (rule.path !== undefined && typeof rule.path !== 'string') throw new Error(`${where}: path must be a string`);
    const secretGroup = rule.secretGroup ?? 0;
    const entropy = rule.entropy ?? 0;
    if (!Number.isInteger(secretGroup) || secretGroup < 0) throw new Error(`${where}: secretGroup must be a whole number`);
    if (typeof entropy !== 'number' || !(entropy >= 0)) throw new Error(`${where}: entropy must be a number of zero or more`);
    if (rule.allowlists !== undefined && !(Array.isArray(rule.allowlists) && rule.allowlists.every((a) => a && typeof a === 'object' && !Array.isArray(a)))) {
      throw new Error(`${where}: allowlists must be [[rules.allowlists]] tables`);
    }

    if (!rule.regex) {
      if (!rule.path) throw new Error(`${where}: a rule needs a regex or a path`);
      excluded.push({ id, reason: 'It matches file names only (a path pattern with no content pattern), and this scanner looks for secrets in content.' });
      continue;
    }

    const goRegex = rewriteForJs(id, rule.regex);
    if (goRegex !== rule.regex) rewritten.push({ id, reason: REWRITE_REASON });
    const regex = translateOrExplain(goRegex, 'content pattern');
    if (regex.reason) {
      excluded.push({ id, reason: regex.reason });
      continue;
    }
    if (regex.ok.canMatchEmpty) {
      excluded.push({ id, reason: 'Its content pattern can match empty text, and Go and JavaScript step past an empty match differently when they list every match.' });
      continue;
    }
    if (secretGroup > regex.ok.groups) throw new Error(`${where}: secretGroup ${secretGroup} but the pattern has ${regex.ok.groups} groups`);

    let pathRegex = null;
    if (rule.path) {
      const p = translateOrExplain(rule.path, 'path pattern');
      if (p.reason) {
        excluded.push({ id, reason: p.reason });
        continue;
      }
      pathRegex = asRegex(p.ok);
    }

    const allowlists = [];
    const goAllowlists = [];
    let reason = null;
    for (const [k, table] of (rule.allowlists ?? []).entries()) {
      const converted = convertAllowlist(table, `${where} allowlist ${k + 1}`);
      if (converted.reason) {
        reason = converted.reason;
        break;
      }
      allowlists.push(converted.allowlist);
      goAllowlists.push(stringList(table.regexes, 'regexes'));
    }
    if (reason) {
      excluded.push({ id, reason });
      continue;
    }

    rules.push({
      id,
      description: rule.description ?? '',
      regex: asRegex(regex.ok),
      secretGroup,
      entropy,
      keywords: stringList(rule.keywords, `${where}.keywords`).map((k) => k.toLowerCase()),
      path: pathRegex,
      allowlists,
      _goRegex: goRegex,
      _goPath: rule.path ?? null,
      _goAllowlists: goAllowlists,
    });
  }
  // A rule renamed or removed upstream would leave a stale entry here; stop
  // rather than let the list go quietly out of date.
  for (const id of REWRITES.keys()) {
    if (!rewritten.some((r) => r.id === id)) throw new Error(`${id} is in REWRITES but is not a rule in this gitleaks config; remove it from REWRITES`);
  }

  const shielded = shieldLiteralCredentials(rules, globalAllowlist);
  for (const rule of rules) {
    delete rule._goRegex;
    delete rule._goPath;
    delete rule._goAllowlists;
  }
  delete globalAllowlist._go;

  const data = {
    source: {
      name: UPSTREAM.name,
      version: meta.version,
      commit: meta.commit,
      url: UPSTREAM.url(meta.version),
      sha256: meta.sha256,
      license: UPSTREAM.license,
      copyright: UPSTREAM.copyright,
    },
    allowlist: globalAllowlist,
    rules,
    excluded,
    rewritten,
  };
  return { data, shielded };
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

const USAGE = 'usage: node scripts/import-gitleaks.js <gitleaks.toml> --version <tag> --commit <sha> [--out <file>]';

function parseArgs(argv) {
  const args = { input: null, version: null, commit: null, out: null };
  for (let k = 0; k < argv.length; k++) {
    const a = argv[k];
    if (a === '--version' || a === '--commit' || a === '--out') {
      const value = argv[++k];
      if (value === undefined) throw new Error(`${a} needs a value\n${USAGE}`);
      args[a.slice(2)] = value;
    } else if (a.startsWith('-')) {
      throw new Error(`unknown option ${a}\n${USAGE}`);
    } else if (args.input === null) {
      args.input = a;
    } else {
      throw new Error(`unexpected argument ${a}\n${USAGE}`);
    }
  }
  if (!args.input || !args.version || !args.commit) throw new Error(USAGE);
  if (!/^v\d+\.\d+\.\d+$/.test(args.version)) throw new Error(`--version must be a release tag such as v8.30.1, not ${args.version}`);
  if (!/^[0-9a-f]{40}$/.test(args.commit)) throw new Error('--commit must be the full 40-character commit hash of the release');
  return args;
}

function main(argv) {
  const args = parseArgs(argv);
  const bytes = fs.readFileSync(args.input);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  // Fails on bytes that are not UTF-8. A byte order mark is kept, so the
  // parser rejects it rather than skipping it silently.
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  const config = parseToml(text);
  const { data, shielded } = buildRuleFile(config, { version: args.version, commit: args.commit, sha256 });
  const out = args.out ? path.resolve(args.out) : path.join(__dirname, '..', 'src', 'rules', 'gitleaks.json');
  const json = `${JSON.stringify(data, null, 2)}\n`;
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, json);
  const lines = [
    `read ${args.input} (sha256 ${sha256})`,
    `wrote ${data.rules.length} rules to ${out} (${json.length} bytes)`,
    `excluded ${data.excluded.length}: ${data.excluded.map((e) => e.id).join(', ') || 'none'}`,
    `rewritten ${data.rewritten.length}: ${data.rewritten.map((e) => e.id).join(', ') || 'none'}`,
  ];
  if (shielded.length) {
    const counts = new Map();
    for (const where of shielded) counts.set(where, (counts.get(where) ?? 0) + 1);
    const list = [...counts].map(([where, n]) => (n > 1 ? `${where} (${n})` : where));
    lines.push(`shielded ${shielded.length} patterns that contain text a secret scanner reports: ${list.join(', ')}`);
  }
  process.stdout.write(`${lines.join('\n')}\n`);
}

module.exports = { parseToml, translateRegex, buildRuleFile, TomlError, UnsupportedRegex };

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`import-gitleaks: ${err.message}\n`);
    process.exit(1);
  }
}
