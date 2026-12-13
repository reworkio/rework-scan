# Changelog

Changes to `@reworkio/rework-scan`, newest first. Entries under
**Unreleased** are in this repository and not yet in a version on npm.

## Unreleased

- `scan()` and `clean()` no longer load Node's `crypto` module or use
  `Buffer`, so they also run in a web browser. Findings, fingerprints and
  cleaned copies are unchanged.

## 0.1.0

- First version. Finds API keys and other secrets in n8n, Make and Zapier
  workflow exports, and in any other JSON or text file, before they are
  shared. Its provider rules are derived from gitleaks v8.30.1; see
  [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
