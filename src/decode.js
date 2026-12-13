'use strict';

/**
 * Turns a file's bytes into text, and text back into bytes in the same form.
 *
 * Windows PowerShell 5 writes UTF-16 with a byte order mark when output is
 * redirected, so an export saved that way is UTF-16. Read as UTF-8 it turns to
 * noise and would scan clean while it holds a key, so it is decoded properly.
 * Bytes that are neither are refused rather than guessed at: a guess could
 * hide a key, and a cleaned copy written from it would change every byte the
 * guess got wrong.
 */

const M = require('./messages');

function swap16(buf) {
  const out = Buffer.from(buf);
  for (let i = 0; i + 1 < out.length; i += 2) {
    const t = out[i];
    out[i] = out[i + 1];
    out[i + 1] = t;
  }
  return out;
}

function decode(buf) {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    if (buf.length % 2) throw new Error(M.READ.notText);
    return { text: buf.subarray(2).toString('utf16le'), encoding: 'utf16le' };
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    if (buf.length % 2) throw new Error(M.READ.notText);
    return { text: swap16(buf.subarray(2)).toString('utf16le'), encoding: 'utf16be' };
  }
  try {
    // ignoreBOM keeps a UTF-8 byte order mark in the text, so a cleaned copy keeps it too.
    return { text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf), encoding: 'utf8' };
  } catch {
    throw new Error(M.READ.notText);
  }
}

function encode(text, encoding) {
  if (encoding === 'utf16le') return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
  if (encoding === 'utf16be') return Buffer.concat([Buffer.from([0xfe, 0xff]), swap16(Buffer.from(text, 'utf16le'))]);
  return Buffer.from(text, 'utf8');
}

module.exports = { decode, encode };
