'use strict';

/**
 * Values that stand in for a secret rather than being one: blanks left in a
 * template, references to where the real value is stored, and masked or dummy
 * text. Reporting these would bury the real findings and teach people to
 * ignore the report, so every rule checks a candidate against this first.
 */

// A reference to a value kept somewhere else. n8n expressions and Make and
// Zapier field mappings use double braces; shells and CI systems use ${...}.
const REFERENCE = [
  /\{\{[\s\S]*?\}\}/,
  /\$\{[^{}]*\}/,
  /^\$[A-Za-z_][A-Za-z0-9_]*$/,
  /^%[A-Za-z_][A-Za-z0-9_]*%$/,
  /^@[A-Za-z_][A-Za-z0-9_]*@$/,
];

// A blank someone is meant to fill in.
const BLANK = [
  /^<[^<>]{1,120}>$/,
  /^\[[^[\]]{1,120}\]$/,
  /^(?:REPLACE[ _-]?(?:WITH|ME)|INSERT|PASTE|ENTER|PUT)[ _-]/i,
  /^YOUR[ _-]/i,
  /[ _-](?:HERE|GOES[ _-]HERE)$/i,
  /(?:placeholder|example|dummy|redacted)/i,
];

// Text that is not a value at all: masked, truncated or made of one character.
const NOT_A_VALUE = [
  /\.\.\./,
  /\u2026/,
  /^(.)\1{5,}$/,
  /^(?:x{3,}|\*{3,}|\u2022{3,}|-{3,}|_{3,}|#{3,})$/i,
];

const WORDS = new Set([
  'changeme', 'change_me', 'change-me', 'secret', 'password', 'passwd', 'token',
  'apikey', 'api_key', 'api-key', 'none', 'null', 'undefined', 'n/a', 'todo',
  'tbd', 'test', 'testing', 'sample', 'removed', 'hidden', 'true', 'false',
]);

function isReference(value) {
  const v = String(value).trim();
  return REFERENCE.some((re) => re.test(v));
}

function isPlaceholder(value) {
  const v = String(value).trim();
  if (v === '') return true;
  if (WORDS.has(v.toLowerCase())) return true;
  if (isReference(v)) return true;
  return BLANK.some((re) => re.test(v)) || NOT_A_VALUE.some((re) => re.test(v));
}

module.exports = { isPlaceholder, isReference };
