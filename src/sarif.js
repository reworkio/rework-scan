'use strict';

/**
 * SARIF 2.1.0 for GitHub code scanning and other tools that read it.
 *
 *   toSarif([{ file: 'flows/lead.json', result: scan(text) }], { version: '0.1.0' })
 *
 * Paths are written relative to `root` (the current folder by default) with
 * forward slashes, under the uriBaseId %SRCROOT%, which is how code scanning
 * expects a path from the repository root. Columns count UTF-16 code units,
 * as the scanner does. A result's message carries the masked value only.
 *
 * Code scanning reads at most 25,000 results per run and keeps the 5,000 most
 * severe, so a very large scan is better split by folder.
 */

const path = require('path');
const { pathToFileURL } = require('url');
const M = require('./messages');

const SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const INFORMATION_URI = 'https://github.com/reworkio/rework-scan';
const SECURITY_SEVERITY = { secret: '8.0', review: '3.0' };
const LEVEL = { secret: 'error', review: 'note' };

function encodePath(rel) {
  return rel.split('/').map(encodeURIComponent).join('/');
}

/** The artifact location for a file name as the caller gave it. */
function artifactLocation(file, root) {
  if (file === '-' || file === M.CLI.stdinName) return { uri: M.CLI.stdinName };
  const abs = path.resolve(root, file);
  const rel = path.relative(root, abs);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) return { uri: pathToFileURL(abs).href };
  return { uri: encodePath(rel.split(path.sep).join('/')), uriBaseId: '%SRCROOT%' };
}

function ruleDescriptor(f, index) {
  const ours = M.RULES[f.rule];
  let full;
  let help;
  if (ours) {
    full = M.SARIF.ruleDescriptions[f.rule] || ours.message({});
    help = ours.fix({ format: 'json' });
  } else {
    full = f.message;
    help = M.PROVIDER.fix({ format: 'json', kind: 'field' });
  }
  const tags = f.severity === 'secret' ? ['security', 'secret'] : ['security', 'review'];
  return {
    id: f.rule,
    name: f.rule,
    shortDescription: { text: clip(f.title) },
    fullDescription: { text: clip(full) },
    help: { text: help },
    defaultConfiguration: { level: LEVEL[f.severity] },
    properties: {
      tags,
      precision: f.severity === 'secret' ? 'high' : 'medium',
      'problem.severity': f.severity === 'secret' ? 'error' : 'recommendation',
      'security-severity': SECURITY_SEVERITY[f.severity],
    },
    _index: index,
  };
}

// Code scanning accepts descriptions of up to 1024 characters.
function clip(s) {
  const chars = Array.from(String(s));
  return chars.length <= 1024 ? String(s) : `${chars.slice(0, 1021).join('')}...`;
}

function toSarif(results, options = {}) {
  const root = options.root || process.cwd();
  const rules = new Map();
  const out = [];
  const notifications = [];
  for (const entry of results) {
    if (entry.error) {
      const text = entry.message || M.SARIF.unreadable(entry.file, entry.error);
      notifications.push({ level: 'error', message: { text } });
      continue;
    }
    const artifact = artifactLocation(entry.file, root);
    for (const f of entry.result.findings) {
      if (!rules.has(f.rule)) rules.set(f.rule, ruleDescriptor(f, rules.size));
      const { start, end } = f.location;
      out.push({
        ruleId: f.rule,
        ruleIndex: rules.get(f.rule)._index,
        level: LEVEL[f.severity],
        message: { text: M.SARIF.result(f) },
        locations: [
          {
            physicalLocation: {
              artifactLocation: artifact,
              region: {
                startLine: start.line,
                startColumn: start.column,
                endLine: end.line,
                endColumn: end.column,
              },
            },
          },
        ],
        partialFingerprints: { 'reworkScan/v1': f.fingerprint },
      });
    }
  }
  const driverRules = [...rules.values()].map(({ _index, ...rule }) => rule);
  const run = {
    tool: {
      driver: {
        name: 'rework-scan',
        informationUri: INFORMATION_URI,
        ...(options.version ? { version: options.version, semanticVersion: options.version } : {}),
        rules: driverRules,
      },
    },
    invocations: [
      {
        executionSuccessful: notifications.length === 0,
        ...(notifications.length ? { toolExecutionNotifications: notifications } : {}),
      },
    ],
    columnKind: 'utf16CodeUnits',
    results: out,
  };
  return { $schema: SCHEMA, version: '2.1.0', runs: [run] };
}

module.exports = { toSarif, artifactLocation };
