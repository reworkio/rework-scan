'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { sha256Hex, utf8Length } = require('../src/sha256');

// Random strings across ASCII, two- and three-byte characters, astral
// characters (surrogate pairs) and lone surrogates, at every length around
// the 55, 56 and 64 byte padding boundaries.
function randomText(n) {
  const pools = [
    () => String.fromCharCode(32 + crypto.randomInt(95)),
    () => String.fromCharCode(0x80 + crypto.randomInt(0x780)),
    () => String.fromCharCode(0x800 + crypto.randomInt(0xd000)),
    () => String.fromCodePoint(0x10000 + crypto.randomInt(0xfffff)),
    () => String.fromCharCode(0xd800 + crypto.randomInt(0x800)),
    () => '\n',
  ];
  let s = '';
  while (s.length < n) s += pools[crypto.randomInt(pools.length)]();
  return s;
}

function nodeHash(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

test('sha256Hex gives what Node crypto gives', () => {
  // FIPS 180-4 examples, then every length from 0 to 200 and longer strings.
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(
    sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
  );
  for (let n = 0; n <= 200; n += 1) {
    const ascii = 'a'.repeat(n);
    assert.equal(sha256Hex(ascii), nodeHash(ascii), `${n} ASCII characters`);
    const mixed = randomText(n);
    assert.equal(sha256Hex(mixed), nodeHash(mixed), JSON.stringify(mixed));
  }
  for (const n of [1000, 4096, 65537]) {
    const s = randomText(n);
    assert.equal(sha256Hex(s), nodeHash(s), `${n} mixed characters`);
  }
});

test('utf8Length gives what Buffer.byteLength gives', () => {
  for (const s of ['', 'a', 'é', '€', '\u{1f511}', '\ud800', '\udc00', 'x\ud800y', '\ud800𐀀']) {
    assert.equal(utf8Length(s), Buffer.byteLength(s, 'utf8'), JSON.stringify(s));
  }
  for (let i = 0; i < 2000; i += 1) {
    const s = randomText(crypto.randomInt(80));
    assert.equal(utf8Length(s), Buffer.byteLength(s, 'utf8'), JSON.stringify(s));
  }
});

test('scan and clean load no Node built-in, so they run in a browser', () => {
  // Walk every require() reachable from the two entry points the /scan page
  // on reworkio.com loads. Anything not relative (crypto, fs, Buffer's
  // module) would need a polyfill or break the page.
  const src = path.join(__dirname, '..', 'src');
  const seen = new Set();
  const outside = [];
  const walk = (file) => {
    if (seen.has(file)) return;
    seen.add(file);
    if (file.endsWith('.json')) return;
    const code = fs.readFileSync(file, 'utf8');
    for (const m of code.matchAll(/require\(\s*'([^']+)'\s*\)/g)) {
      if (!m[1].startsWith('.')) outside.push(`${path.basename(file)}: ${m[1]}`);
      else walk(require.resolve(path.resolve(path.dirname(file), m[1])));
    }
    if (/\bBuffer\b|\bprocess\./.test(code.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, ''))) outside.push(`${path.basename(file)}: Buffer or process`);
  };
  walk(path.join(src, 'scan.js'));
  walk(path.join(src, 'clean.js'));
  assert.deepEqual(outside, []);
  assert.ok(seen.has(path.join(src, 'sha256.js')) && seen.has(path.join(src, 'rules', 'gitleaks.json')));
});
