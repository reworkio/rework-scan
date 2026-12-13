#!/usr/bin/env node
'use strict';

/**
 * Runs the test suite and fails when fewer tests ran than this package has.
 *
 * `node --test` passes when it finds no test files at all, so a renamed or
 * deleted test folder would turn the CI gate green while checking nothing. A
 * scanner that stops finding keys fails open: the export it passed gets
 * shared. Raise MIN_TESTS when you add tests; never lower it to make a run pass.
 */

const { spawnSync } = require('child_process');
const path = require('path');

const MIN_TESTS = 89;

const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap'], {
  cwd: path.join(__dirname, '..'),
  encoding: 'utf8',
  maxBuffer: 64 * 1024 * 1024,
});
process.stdout.write(r.stdout || '');
process.stderr.write(r.stderr || '');

const m = /^# tests (\d+)$/m.exec(r.stdout || '');
const ran = m ? Number(m[1]) : 0;
if (r.status !== 0) process.exit(r.status || 1);
if (ran < MIN_TESTS) {
  process.stderr.write(`Only ${ran} tests ran; this package has at least ${MIN_TESTS}. Were test files renamed or removed?\n`);
  process.exit(1);
}
process.stdout.write(`${ran} tests ran (at least ${MIN_TESTS} expected).\n`);
