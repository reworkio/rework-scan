'use strict';

/**
 * Every sentence the scanner shows a person lives in this file, so the
 * wording can be read and changed in one place. Code elsewhere builds
 * findings; it never writes prose of its own.
 *
 * Provider rules imported from gitleaks keep gitleaks' own description as
 * their message (see THIRD-PARTY-NOTICES.md); the advice on what to do next
 * comes from here.
 */

const PLATFORM_NAMES = {
  n8n: 'n8n workflow',
  'n8n-collection': 'n8n workflows',
  make: 'Make scenario blueprint',
  json: 'JSON',
  text: 'text',
};

// Where to keep a key instead of writing it into the workflow, per platform.
const STORE = {
  header: {
    n8n:
      'Keep the key in an n8n credential instead. In the HTTP Request node, set Authentication to ' +
      'Generic Credential Type and choose Header Auth, or pick the service under Predefined ' +
      'Credential Type, then delete the key from the node. An export carries a credential\'s ' +
      'name and ID, not the key itself.',
    make:
      'Keep the key in a keychain instead. In the HTTP module, set Authentication type to API key, ' +
      'then add a keychain with the key in the Key field and the header name, rather than writing ' +
      'the key in a header or query parameter.',
    other:
      'Keep the key in your tool\'s credential store or an environment variable, and refer to ' +
      'it from the workflow instead of writing it in.',
  },
  query: {
    n8n:
      'Keep the key in an n8n credential instead. In the HTTP Request node, set Authentication to ' +
      'Generic Credential Type and choose Query Auth, then remove the key from the URL. An export ' +
      'carries a credential\'s name and ID, not the key itself.',
    make:
      'Keep the key in a keychain instead. In the HTTP module, set Authentication type to API key, ' +
      'then add a keychain with the key in the Key field, set to go in the query, rather than ' +
      'writing the key in the URL.',
    other:
      'Keep the key in your tool\'s credential store or an environment variable, and refer to ' +
      'it instead of writing it into the URL.',
  },
  field: {
    n8n:
      'Keep the key in an n8n credential and select it in the node, instead of typing it into a ' +
      'field. An export carries a credential\'s name and ID, not the key itself.',
    make:
      'Keep the key in a keychain or a connection and select it in the module, instead of typing ' +
      'it into a field.',
    other:
      'Keep the key in your tool\'s credential store or an environment variable, and refer to ' +
      'it instead of writing it in.',
  },
  password: {
    n8n: 'Take the password out of the URL and keep it in an n8n credential instead.',
    make: 'Take the password out of the URL and keep it in a keychain or a connection instead.',
    other: 'Take the password out of the URL and keep it in your tool\'s credential store.',
  },
};

const EXPOSED =
  'If this file has been shared or committed already, treat the key as exposed: revoke it with ' +
  'the provider and create a new one.';

function platformOf(format) {
  if (format === 'n8n' || format === 'n8n-collection') return 'n8n';
  if (format === 'make') return 'make';
  return 'other';
}

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

// Our own rules. `message` and `fix` receive the finding's context:
// { format, key, param, count }.
const RULES = {
  'auth-header': {
    title: 'Key in a request header',
    message: (c) => `The ${c.key} header holds a written-in value, not a reference to a stored credential.`,
    fix: (c) => `${STORE.header[platformOf(c.format)]} ${EXPOSED}`,
  },
  'secret-field': {
    title: 'Secret in a field',
    message: (c) => `The ${c.key} field holds a written-in value, not a reference to a stored credential.`,
    fix: (c) => `${STORE.field[platformOf(c.format)]} ${EXPOSED}`,
  },
  'url-query-secret': {
    title: 'Key in a URL',
    message: (c) => `The URL\'s ${c.param} parameter holds a written-in value, not a reference to a stored credential.`,
    fix: (c) => `${STORE.query[platformOf(c.format)]} ${EXPOSED}`,
  },
  'url-password': {
    title: 'Password in a URL',
    message: (c) =>
      c.kind === 'token'
        ? 'The URL carries a password or token before its host name.'
        : 'The URL carries a user name and password.',
    fix: (c) =>
      `${STORE.password[platformOf(c.format)]} If this file has been shared or committed ` +
      (c.kind === 'token' ? 'already, replace the token or change the password.' : 'already, change the password.'),
  },
  'zapier-webhook-url': {
    title: 'Zapier webhook URL',
    message: () => 'Anyone who has this URL can start the Zap and send it data.',
    fix: () =>
      'Remove the URL before you share the file. If it has been shared already, replace the Zap ' +
      'with a new one, which gets a new URL, and turn the old one off. The old URL can keep ' +
      'working for a few hours after that.',
  },
  'discord-webhook-url': {
    title: 'Discord webhook URL',
    message: () => 'Anyone who has this URL can post messages to the channel, with no other sign-in.',
    fix: () =>
      'Remove the URL before you share the file. If it has been shared already, delete the webhook ' +
      'in Discord and create a new one, which gets a new URL.',
  },
  'telegram-bot-url': {
    title: 'Telegram bot token in a URL',
    message: () => "The URL carries the bot's token. Anyone who has it can control the bot.",
    fix: () =>
      'Keep the token in a credential instead of the URL. If this file has been shared already, get ' +
      'a new token from @BotFather with /token.',
  },
  'make-webhook-url': {
    title: 'Make webhook URL',
    message: () =>
      'Anyone who has this URL can start the scenario and send it data, unless the webhook has ' +
      'API key authentication or IP restrictions turned on.',
    fix: () =>
      'Remove the URL before you share the file. If it has been shared already, add a new ' +
      'webhook to the scenario and delete the old one, or turn on API key authentication for it.',
  },
  'n8n-webhook-url': {
    title: 'n8n webhook URL',
    message: () =>
      'This is the address of an n8n webhook. Anyone who has it can call the workflow unless the ' +
      'webhook requires authentication.',
    fix: () =>
      'Remove the address before you share the file, or set Authentication on the Webhook node so ' +
      'that a call needs a credential.',
  },
  'credential-name': {
    title: 'Credential name',
    message: () =>
      'This node names a saved credential. The secret itself is not in the file, but the name ' +
      'is, and names often include an email address or a client\'s name.',
    fix: () =>
      'Nothing to revoke. If the name says more than you want to share, rename the credential in ' +
      'n8n before you export, or share the cleaned copy.',
  },
  'pinned-data': {
    title: 'Pinned data',
    message: (c) =>
      `Pinned data is saved for ${plural(c.count, 'node', 'nodes')}. It is shared with the file ` +
      'and can hold real records, such as customer details, emails or tokens an API returned.',
    fix: () =>
      'Unpin it before you export: open the node and select Unpin in the banner. The cleaned ' +
      'copy empties it.',
  },
  'webhook-id': {
    title: 'Webhook ID',
    message: () =>
      'This node has a webhook ID. It is not a secret by itself, but it can form part of the URL ' +
      'that starts the workflow.',
    fix: () =>
      'Usually fine to share. If the workflow must not be started by whoever learns that URL, ' +
      'make sure the trigger requires authentication.',
  },
  'email-address': {
    title: 'Email address',
    message: () => 'An email address is written into the workflow.',
    fix: () => 'Check that you mean to share it. The cleaned copy replaces it with a placeholder.',
  },
};

// Provider rules from gitleaks: the rule id is the title and gitleaks'
// description is the message.
const PROVIDER = {
  fix: (c) => {
    const where = c.kind === 'query' ? 'query' : c.kind === 'header' ? 'header' : 'field';
    return `${STORE[where][platformOf(c.format)]} ${EXPOSED}`;
  },
};

// Text that takes a value's place in the cleaned copy. Each is valid inside a
// JSON string without escaping, so the copy stays valid JSON.
const REPLACEMENTS = {
  secret: '<REMOVED_SECRET>',
  webhook: '<REMOVED_WEBHOOK_URL>',
  credential: '<REMOVED_CREDENTIAL_NAME>',
  email: '<REMOVED_EMAIL>',
};

const NODE_LABELS = {
  makeModule: (id, module) => `module ${id} (${module})`,
  workflow: (index, name) => (name ? `workflow ${index + 1} (${name})` : `workflow ${index + 1}`),
};

// How a file's bytes were read (decode.js). Shown after "Could not read <file>: ".
const READ = {
  notText: 'it is not UTF-8 or UTF-16 text',
};

const WARNINGS = {
  notJson: (reason) =>
    `Not valid JSON (${reason}), so it was scanned as plain text and findings have no node or field.`,
  embeddedTooDeep: 'A value holds JSON nested too deeply to read, so it was scanned as plain text.',
};

// ---------------------------------------------------------------------------
// The terminal report (src/report.js).

function counted(secrets, review) {
  const parts = [];
  if (secrets) parts.push(plural(secrets, 'secret', 'secrets'));
  if (review) parts.push(plural(review, 'item to review', 'items to review'));
  return parts.join(' and ');
}

const REPORT = {
  severity: { secret: 'Secret', review: 'Review' },
  file: (file, platform) => `${file} (${platform})`,
  position: (line, column) => `line ${line}, column ${column}`,
  node: (name) => `node "${name}"`,
  field: (path) => `field ${path}`,
  key: (key) => `key ${key}`,
  where: (parts) => `Where: ${parts.join(', ')}`,
  value: (masked) => `Value: ${masked}`,
  fix: (text) => `Fix: ${text}`,
  note: (text) => `Note: ${text}`,
  unreadable: (reason) => `Could not read this file: ${reason}`,
  summary: ({ files, secrets, review, withFindings, unreadable }) => {
    const parts = [];
    if (files === 0 && !unreadable) return 'No files were scanned.';
    parts.push(`Scanned ${plural(files, 'file', 'files')}.`);
    if (secrets || review) parts.push(`Found ${counted(secrets, review)} in ${plural(withFindings, 'file', 'files')}.`);
    else parts.push('Nothing found.');
    if (unreadable) parts.push(`${plural(unreadable, 'file', 'files')} could not be read.`);
    return parts.join(' ');
  },
};

// ---------------------------------------------------------------------------
// SARIF for code scanning (src/sarif.js).

const SARIF = {
  // Rule level descriptions for our rules whose finding message names the
  // header, field or parameter it was found in.
  ruleDescriptions: {
    'auth-header': 'A request header that carries a key holds a written-in value, not a reference to a stored credential.',
    'secret-field': 'A field meant for a key, token or password holds a written-in value, not a reference to a stored credential.',
    'url-query-secret': 'A URL parameter meant for a key or token holds a written-in value, not a reference to a stored credential.',
    'pinned-data': 'Pinned data is saved with the workflow. It is shared with the file and can hold real records.',
  },
  result: (f) => {
    const node = f.location && f.location.node ? ` in node "${f.location.node}"` : '';
    const value = f.masked ? `: ${f.masked}` : '';
    return `${f.title}${value}${node}. ${f.message}`;
  },
  unreadable: (file, reason) => `Could not read ${file}: ${reason}`,
};

// ---------------------------------------------------------------------------
// The command line (src/cli.js).

const CLI = {
  help: (version) =>
    [
      `rework-scan ${version}`,
      '',
      'Find API keys and other secrets in n8n, Make and Zapier workflow exports and any JSON or text.',
      '',
      'Usage:',
      '  rework-scan [options] <path...>',
      '  rework-scan mcp',
      '',
      'A path can be a file or a folder. Folders are searched for .json files.',
      'Use - to read from standard input.',
      '',
      'Options:',
      '  --format <text|json|sarif>       How to write the report. The default is text.',
      '  --output <file>                  Write the report to a file instead of the terminal.',
      '  --clean <folder>                 Write a copy of each file with findings into this folder,',
      '                                   with secrets, webhook URLs and emails replaced.',
      '  --fail-on <secret|review|never>  Exit with 1 when findings reach this level. The default is secret.',
      '  --no-review                      Leave out items to review and report secrets only.',
      '  --version                        Show the version.',
      '  --help                           Show this help.',
      '',
      'Commands:',
      '  mcp                              Start an MCP server on standard input and output.',
      '',
      'Exit codes: 0 nothing found at the fail-on level, 1 findings at or above it,',
      '2 a usage error or a file that could not be read.',
    ].join('\n'),
  stdinName: 'stdin',
  usageHint: 'Run rework-scan --help to see the options.',
  noPaths: 'Name at least one file or folder to scan, or - to read from standard input.',
  unknownOption: (option) => `Unknown option ${option}.`,
  missingValue: (option) => `The option ${option} needs a value.`,
  badValue: (option, value, allowed) => `The option ${option} does not accept "${value}". Use one of: ${allowed.join(', ')}.`,
  stdinTwice: 'Standard input can be read only once. Name - at most one time.',
  notFound: (file) => `${file} does not exist.`,
  unreadable: (file, reason) => `Could not read ${file}: ${reason}`,
  notAFile: (file) => `${file} is not a file or a folder.`,
  tooLarge: (file, mb) => `${file} is larger than ${mb} MB and was not scanned.`,
  skippedLarge: (file, mb) => `Skipped ${file}: it is larger than ${mb} MB.`,
  outputIsInput: (file) => `The report would overwrite ${file}, which is being scanned. Choose another file.`,
  cleanInsideInput: (dir, folder) => `The clean folder ${dir} is inside ${folder}, which is being scanned. Choose a folder outside it.`,
  cleanOverwritesInput: (file) => `The cleaned copy would overwrite ${file}, which is being scanned. Choose another clean folder.`,
  cleanCollision: (file) => `Two scanned files would be written to ${file}. Scan them separately.`,
  cleanFailed: (file, reason) => `Could not write a cleaned copy of ${file}: ${reason}`,
  cleaned: (dest, replaced, remaining) =>
    remaining
      ? `Wrote ${dest} with ${plural(replaced, 'value', 'values')} replaced. ${plural(remaining, 'secret is', 'secrets are')} still in it: check the copy before you share it.`
      : `Wrote ${dest} with ${plural(replaced, 'value', 'values')} replaced. No secret remains in it.`,
  cleanHint: 'To write copies with these values replaced, run the scan again with --clean <folder>.',
  writeFailed: (file, reason) => `Could not write the report to ${file}: ${reason}`,
};

// ---------------------------------------------------------------------------
// The GitHub Action (src/action.js).

const ACTION = {
  summaryTitle: 'rework-scan',
  summaryCounts: (files, secrets, review) =>
    secrets || review
      ? `Scanned ${plural(files, 'file', 'files')} and found ${counted(secrets, review)}.`
      : `Scanned ${plural(files, 'file', 'files')}. Nothing found.`,
  columns: ['Severity', 'File', 'Line', 'Finding', 'Where', 'Value'],
  truncated: (shown, total) =>
    `This table shows the first ${shown} of ${total} findings. Set sarif-file to get every one of them in a SARIF file.`,
  annotationsNote: 'GitHub may show only some of the annotations on a pull request. This summary lists the findings in full.',
  annotation: (f) => `${f.masked ? `Value: ${f.masked}. ` : ''}${f.message} ${f.fix}`,
  unreadableHeading: 'Files that could not be read',
  badInput: (name, value, allowed) => `The input ${name} does not accept "${value}". Use one of: ${allowed.join(', ')}.`,
  sarifWritten: (file) => `Wrote the SARIF report to ${file}.`,
  sarifFailed: (file, reason) => `Could not write the SARIF report to ${file}: ${reason}`,
  failed: (level) =>
    level === 'review'
      ? 'Failing the step: rework-scan found secrets or items to review.'
      : 'Failing the step: rework-scan found secrets.',
  readFailed: 'Failing the step: some files could not be read.',
};

// ---------------------------------------------------------------------------
// The MCP server (src/mcp.js).

const MCP = {
  serverTitle: 'rework-scan',
  serverDescription: 'Find API keys and other secrets in n8n, Make and Zapier workflow exports and any JSON or text.',
  instructions:
    'Use scan_file or scan_text before you share, commit or paste a workflow export. Results show each ' +
    'secret masked, never in full, with where it is and how to fix it. Nothing is sent anywhere: the scan ' +
    'runs on this computer.',
  tools: {
    scan_file: {
      title: 'Scan a file for secrets',
      description:
        'Scan a local file, such as an n8n, Make or Zapier workflow export, for API keys, passwords, ' +
        'webhook URLs and other secrets. Returns each finding with its place in the file, a masked value ' +
        'and how to fix it.',
      path: 'Path to the file. A relative path is read from the folder the server was started in.',
    },
    scan_text: {
      title: 'Scan text for secrets',
      description:
        'Scan pasted text, such as a workflow export or a JSON document, for API keys, passwords, webhook ' +
        'URLs and other secrets. Returns each finding with its line, a masked value and how to fix it.',
      text: 'The text to scan.',
      filename: 'Optional file name. A name ending in .json is read as JSON.',
    },
  },
  summary: (name, platform, secrets, review) =>
    secrets || review
      ? `${name} (${platform}): found ${counted(secrets, review)}. Values are masked.`
      : `${name} (${platform}): nothing found.`,
  textName: 'The text',
  pathRequired: 'Give the path of a file to scan.',
  textRequired: 'Give the text to scan.',
  notFound: (file) => `${file} does not exist.`,
  notAFile: (file) => `${file} is not a file.`,
  tooLarge: (file, mb) => `${file} is larger than ${mb} MB.`,
  textTooLarge: (mb) => `The text is larger than ${mb} MB.`,
  unreadable: (file, reason) => `Could not read ${file}: ${reason}`,
  unknownTool: (name, known) => `There is no tool named ${name}. This server has: ${known.join(', ')}.`,
  failed: (name, reason) => `Tool ${name} failed: ${reason}`,
  argumentsObject: 'Invalid params: arguments must be an object',
  // JSON-RPC errors and the server's log lines on stderr.
  unsupportedVersion: 'Unsupported protocol version',
  metaCapabilities: (name) => `Invalid params: params._meta must carry ${name} (an object, which may be empty)`,
  methodNotFound: (method) => `Method not found: ${method}`,
  internalError: (reason) => `Internal error: ${reason}`,
  droppedFrame: (length) => `dropping a frame that is not JSON (${length} characters)`,
  handlerError: (detail) => `handler error: ${detail}`,
  ready: 'rework-scan MCP server ready',
};

module.exports = {
  READ,
  PLATFORM_NAMES,
  RULES,
  PROVIDER,
  REPLACEMENTS,
  NODE_LABELS,
  WARNINGS,
  EXPOSED,
  REPORT,
  SARIF,
  CLI,
  ACTION,
  MCP,
  platformOf,
  plural,
};
