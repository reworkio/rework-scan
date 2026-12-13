'use strict';

/**
 * rework-scan as a library.
 *
 *   const { scan, clean, formatText, toSarif } = require('@reworkio/rework-scan');
 *   const result = scan(fs.readFileSync('workflow.json', 'utf8'), { filename: 'workflow.json' });
 *   for (const f of result.findings) console.log(f.severity, f.title, f.location.node, f.masked);
 *   console.log(formatText([{ file: 'workflow.json', result }]));
 *   const sarif = toSarif([{ file: 'workflow.json', result }], { version: '1.0.0' });
 *
 * A finding never carries a secret in any enumerable property, so it can be
 * logged or serialised as it is. The cleaned copy comes from clean().
 */

const { scan } = require('./scan');
const { clean } = require('./clean');
const { formatText } = require('./report');
const { toSarif } = require('./sarif');

module.exports = { scan, clean, formatText, toSarif };
