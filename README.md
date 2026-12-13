# rework-scan

Finds API keys and other secrets in n8n, Make and Zapier workflow exports, and
in any other JSON or text file, before you share or commit them. It tells you
where each one is (workflow, node, field, line and column), shows the value
masked, and says how to fix it. It can also write a cleaned copy of the file
with those values replaced.

It runs on your computer and sends nothing anywhere. It has no dependencies.

## Quick start

You need Node.js 20 or newer.

```bash
npx @reworkio/rework-scan workflow.json
npx @reworkio/rework-scan flows/
```

A path can be a file or a folder. A folder is searched for `.json` files. Use
`-` to read from standard input:

```bash
cat workflow.json | npx @reworkio/rework-scan -
```

To install the `rework-scan` command instead:

```bash
npm install -g @reworkio/rework-scan
rework-scan flows/
```

This is what a scan of an n8n export looks like. The output is shortened here;
each finding has the same five lines.

```text
flows/lead-intake.json (n8n workflow)

  Secret  Key in a request header  line 20, column 32
    Where: node "Call CRM", field parameters.headerParameters.parameters[0].value
    Value: k9nD...yci7
    The Authorization header holds a written-in value, not a reference to a stored credential.
    Fix: Keep the key in an n8n credential instead. In the HTTP Request node, set Authentication to Generic Credential Type and choose Header Auth, or pick the service under Predefined Credential Type, then delete the key from the node. An export carries a credential's name and ID, not the key itself. If this file has been shared or committed already, treat the key as exposed: revoke it with the provider and create a new one.

  Secret  github-pat  line 42, column 25
    Where: node "GitHub", field parameters.headerParameters.parameters[0].value
    Value: ghp_...AGR7
    Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure.
    Fix: Keep the key in an n8n credential instead. ...

  Review  Email address  line 69, column 25
    Where: node "Notify", field parameters.bodyParameters.parameters[0].value
    Value: o...@acme.internal
    An email address is written into the workflow.
    Fix: Check that you mean to share it. The cleaned copy replaces it with a placeholder.

Scanned 1 file. Found 2 secrets and 4 items to review in 1 file.

To write copies with these values replaced, run the scan again with --clean <folder>.
```

## What it finds

There are two levels. A **secret** is a value someone could use: a key, a
token, a password, a webhook URL that starts your workflow. An **item to
review** is not a secret by itself but may say more than you want to share.

A finding means a value looks like a secret. rework-scan never checks a key
with its provider, so it cannot tell you whether a key is live.

### Secrets

| Rule | What it looks for |
|---|---|
| Provider rules, such as `github-pat` or `anthropic-api-key` | Keys with a known shape, from 221 rules taken from [gitleaks](https://github.com/gitleaks/gitleaks) v8.30.1. The rule id is the finding's title and gitleaks' description is its message. |
| `auth-header` | A written-in value in a header that carries a credential: `Authorization`, `X-API-Key`, `X-Auth-Token`, `X-Goog-Api-Key`, `PRIVATE-TOKEN` and others. In a list of headers, a name that ends in key, token, secret, auth or password counts too, except headers that carry an ID, such as `Idempotency-Key`. A scheme such as `Bearer` is left out of the value. |
| `secret-field` | A written-in value in a field named like a secret: `apiKey`, `accessToken`, `clientSecret`, `password`, `privateKey`, `token` and others. Names match however they are spelled, so `api_key`, `api-key` and `apiKey` are the same. |
| `url-query-secret` | A key in a URL parameter such as `api_key`, `access_token`, `token`, `secret` or `password`. |
| `url-password` | A password in a URL, as in `postgres://user:password@host`, or a token in the same place, as in `https://TOKEN@host`. |
| `zapier-webhook-url` | A Zapier webhook URL (`hooks.zapier.com/hooks/catch/...` or `.../hooks/standard/...`). |
| `make-webhook-url` | A Make webhook URL, such as `hook.eu1.make.com/...`. |
| `discord-webhook-url` | A Discord webhook URL (`discord.com/api/webhooks/...`). |
| `telegram-bot-url` | A Telegram bot token in a URL (`api.telegram.org/bot...`). |

Inside a JSON file, each value is read together with the key it belongs to.
In n8n and Make header lists, a value stored as
`{"name": "X-API-Key", "value": "..."}` is judged by its name, and a string
that holds JSON itself (n8n's JSON headers and body) is opened and read the
same way. In plain text and inside code held in a string, an assignment such
as `apiKey: "..."` or `Authorization = "..."` is read the same way too.

Values that stand in for a secret are skipped: n8n expressions and Make or
Zapier mappings in double braces, `${...}` and `$NAME` references, and blanks
such as `<your key>`, `YOUR_API_KEY`, `changeme` or `xxxxxx`.

### Items to review

These are reported only in n8n workflows and Make scenario blueprints.

| Rule | Where | What it means |
|---|---|---|
| `credential-name` | n8n | A node names a saved credential. The secret is not in the file, but names often include an email address or a client's name. |
| `pinned-data` | n8n | Pinned data is saved with the workflow and can hold real records. |
| `webhook-id` | n8n | A node's webhook ID. It can form part of the URL that starts the workflow. |
| `email-address` | n8n, Make | An email address written into the workflow. |
| `n8n-webhook-url` | n8n, Make | The address of an n8n webhook. |

Emails and URLs on hosts kept for examples and tests (`example.com`,
`localhost`, names ending in `.test` or `.example`, and similar) are not
reported. Use `--no-review` to report secrets only.

### How values are shown

A value is never printed in full, in any output. A value of 24 characters or
more shows its first and last 4 characters (`k9nD...yci7`), one of 12 to 23
shows 2 at each end, and a shorter one shows only `...`. A webhook URL keeps
its scheme and host (`https://hook.eu1.make.com/...`), never a user name or
token written before the host, and an email keeps its first letter and its
domain (`o...@acme.internal`). A secret used as a JSON key is masked in the
same way wherever the key appears in a path.

## The cleaned copy

`--clean <folder>` writes a copy of each file that has findings into that
folder:

```bash
rework-scan --clean cleaned flows/
```

```text
Wrote cleaned/flows/lead-intake.json with 6 values replaced. No secret remains in it.
```

In the copy:

| Found | Replaced with |
|---|---|
| A secret | `<REMOVED_SECRET>` |
| A Zapier, Make, Discord or n8n webhook URL | `<REMOVED_WEBHOOK_URL>` |
| An n8n credential name | `<REMOVED_CREDENTIAL_NAME>` |
| An email address | `<REMOVED_EMAIL>` |
| n8n pinned data | `{}` |

Webhook IDs are kept, because n8n needs them to import the workflow.
Everything else stays as it was, including layout and key order, because the
values are replaced in the text rather than by writing the JSON out again. A
copy of a JSON file is checked to still be valid JSON, and the copy is scanned
again: the line above says whether any secret remains in it.

With `--no-review`, only secrets are replaced.

A copy is written only for a file that has findings. A file inside the
current folder keeps its path relative to it. rework-scan refuses a
clean folder inside a folder being scanned, and never writes over a file it is
scanning. The scan still exits with 1 when the original files have secrets.

## Options and output

```text
rework-scan [options] <path...>
rework-scan mcp
```

| Option | What it does |
|---|---|
| `--format <text\|json\|sarif>` | How to write the report. The default is `text`. |
| `--output <file>` | Write the report to a file instead of the terminal. |
| `--clean <folder>` | Write cleaned copies, as above. |
| `--fail-on <secret\|review\|never>` | Exit with 1 when findings reach this level. The default is `secret`. |
| `--no-review` | Leave out items to review and report secrets only. |
| `--version`, `-v` | Show the version. |
| `--help`, `-h` | Show the help. |

A folder is searched for `.json` files, skipping `node_modules`, `.git`,
`package-lock.json`, `npm-shrinkwrap.json` and symbolic links. A file you name
is scanned whatever its extension. A file larger than 25 MB is not scanned.

A file is read as an n8n workflow, a list of n8n workflows, a Make scenario
blueprint, or other JSON. A file that is not valid JSON is scanned as plain
text, with a note saying so; its findings have a line and column but no node
or field.

**text** is for people. It is coloured in a terminal, and plain when written
to a file or when `NO_COLOR` is set.

**json** has every finding with its place in the file. Columns count UTF-16
code units. One finding:

```json
{
  "rule": "auth-header",
  "severity": "secret",
  "title": "Key in a request header",
  "message": "The Authorization header holds a written-in value, not a reference to a stored credential.",
  "fix": "Keep the key in an n8n credential instead. ...",
  "location": {
    "node": "Call CRM",
    "nodeType": "n8n-nodes-base.httpRequest",
    "field": "parameters.headerParameters.parameters[0].value",
    "key": "Authorization",
    "path": "$.nodes[0].parameters.headerParameters.parameters[0].value",
    "start": { "offset": 453, "line": 20, "column": 32 },
    "end": { "offset": 493, "line": 20, "column": 72 }
  },
  "masked": "k9nD...yci7",
  "fingerprint": "ba00648f43494d074bb728dfca97473d0eb49a6d5194ac7c539c32788709aab9"
}
```

The report around the findings is
`{ "version", "files": [{ "file", "format", "counts", "findings", "warnings" }], "counts", "errors": [{ "file", "message" }] }`,
where `errors` lists the files that could not be read.
The fingerprint is a hash of the rule, the place and the order of the finding,
never of the value, so it stays the same from one run to the next.

**sarif** is SARIF 2.1.0, for GitHub code scanning and other tools that read
it. Paths are relative to the current folder.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing found at the `--fail-on` level. |
| 1 | Findings at or above the `--fail-on` level. |
| 2 | A usage error, or a file that could not be read. |

## GitHub Action

The repository is also a GitHub Action. It scans the files you name, adds an
annotation for each finding (an error for a secret, a notice for an item to
review), writes a job summary, and fails the step when findings reach
`fail-on`. To see the findings in the Security tab, write a SARIF file and
upload it:

```yaml
name: Secret scan

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  rework-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          persist-credentials: false

      - uses: reworkio/rework-scan@v0.1.0
        with:
          path: |
            workflows
            blueprints
          sarif-file: rework-scan.sarif

      - uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        if: ${{ !cancelled() }}
        with:
          sarif_file: rework-scan.sarif
```

Pin the action to a release tag, as above, or to that tag's commit. A branch
name such as `main` runs whatever is pushed to it next. The `if` line uploads
the report even when the scan step fails.

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | Files or folders to scan, one per line, relative to the workspace. Folders are searched for `.json` files. |
| `fail-on` | `secret` | Fail the step when findings reach this level: `secret`, `review` or `never`. |
| `sarif-file` | empty | Write a SARIF report to this path. Empty writes none. |
| `review` | `true` | Report items to review as well as secrets: `true` or `false`. |

| Output | What it holds |
|---|---|
| `secrets` | How many secrets were found. |
| `review` | How many items to review were found. |
| `sarif-file` | The path of the SARIF report, or empty. |

Annotations and the summary show masked values only.

## pre-commit

To scan JSON files before each commit with [pre-commit](https://pre-commit.com),
add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/reworkio/rework-scan
    rev: v0.1.0
    hooks:
      - id: rework-scan
```

The hook runs on staged `.json` files and stops the commit when it finds a
secret. Options go in `args`, for example `args: [--fail-on, review]` to stop
on items to review too.

## MCP server

`rework-scan mcp` starts an MCP server on standard input and output, so an AI
client can check a workflow before it shares, commits or pastes it. In a
client that takes a JSON configuration:

```json
{
  "mcpServers": {
    "rework-scan": {
      "command": "npx",
      "args": ["-y", "@reworkio/rework-scan", "mcp"]
    }
  }
}
```

| Tool | What it does |
|---|---|
| `scan_file` | Scans a local file. A relative `path` is read from the folder the server was started in. |
| `scan_text` | Scans text it is given, with an optional `filename`. |

Each result is a one-line summary and the findings as JSON, with masked
values only. Both tools are marked read-only. `scan_file` can read any file
the user running the server can read; it returns findings, never the file.

## Library

```js
const fs = require('fs');
const { scan, clean, formatText, toSarif } = require('@reworkio/rework-scan');

const text = fs.readFileSync('workflow.json', 'utf8');
const result = scan(text, { filename: 'workflow.json' });

console.log(result.format, result.counts);
for (const f of result.findings) {
  console.log(f.severity, f.rule, f.location.node, f.location.start.line, f.masked);
}

const copy = clean(text, result);
fs.writeFileSync('workflow.cleaned.json', copy.text);

console.log(formatText([{ file: 'workflow.json', result }]));
const sarif = toSarif([{ file: 'workflow.json', result }], { version: '0.1.0' });
```

`scan(text, options)` returns `{ format, findings, counts, warnings }`. The
format is `n8n`, `n8n-collection`, `make`, `json` or `text`. Options:

- `filename`: the file's name, used by rules that depend on it and to decide
  whether to warn about invalid JSON.
- `review`: `false` to leave out items to review.
- `format`: `'text'` to scan as plain text, or `'json'` to throw on invalid
  JSON instead of falling back to text.

A finding never holds the secret in an enumerable property, so it is safe to
log or serialise as it is.

`clean(text, result)` returns `{ text, replaced, kept, remaining }`: the
cleaned copy, how many values were replaced, the findings left as they are,
and how many secrets a fresh scan of the copy still finds.

## Limitations

- It reads JSON and text only, in UTF-8, or in UTF-16 with a byte order mark
  (which Windows PowerShell writes). A file in any other encoding is reported
  as one that could not be read, rather than guessed at. It does not unpack
  archives or read spreadsheets or other binary formats.
- It scans files as they are now. It does not search git history; a secret
  that was committed and then removed is still in the history.
- It does not decode base64 or any other encoding. A key that is encoded is
  not found.
- The provider rules are gitleaks' Go regular expressions translated to
  JavaScript, and checked against gitleaks on ASCII text. On text outside
  ASCII a few matches may differ. One gitleaks rule, `pkcs12-file`, is left
  out because it matches file names only. Two, `curl-auth-header` and
  `curl-auth-user`, are changed slightly, because as written they can take
  exponential time in JavaScript and stall a scan. The text they find is the
  same, but when a curl command has a lone carriage return inside it,
  `curl-auth-header` can report a different header than gitleaks does. The
  reasons are in `src/rules/gitleaks.json`.
- A value made only of words, such as `session_token` or `MySecretPassword`,
  is not reported in a key or password field, because labels and identifiers
  look the same. A provider rule still finds a key with a known shape.
- Items to review are heuristics. Expect some that are fine to share, and some
  that are missed.
- A finding is not proof that a key works, and no finding is not proof that a
  file is safe. Read the cleaned copy before you share it.

## Privacy

The scan runs in the Node.js process on your computer. The code under `src`
loads only Node's `fs`, `path`, `crypto` and `url` modules and its own files.
It never loads `http`, `https`, `net`, `tls` or `dns` and never calls `fetch`,
so it makes no network calls. The only web addresses in it are the SARIF
schema and this repository's address, written into SARIF reports as text. You
can check this yourself:

```bash
grep -rnE "require\(|fetch\(" src
```

## License

MIT. See [LICENSE](LICENSE).

The provider rules in `src/rules/gitleaks.json` are derived from gitleaks
v8.30.1, which is MIT licensed, Copyright (c) 2019 Zachary Rice. See
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
