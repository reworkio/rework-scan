'use strict';

/**
 * The scanner. It reads a workflow export (or any JSON or text), runs every
 * rule over it, and returns findings that say where each problem is and what
 * to do about it, without ever repeating a secret in full.
 *
 * JSON is read value by value rather than line by line. Each string is seen
 * together with the key it belongs to, and for n8n and Make header lists the
 * header's name, so a key stored as {"name": "X-API-Key", "value": "..."} is
 * judged as an X-API-Key header even though the name and the value sit on
 * different lines. Strings that hold JSON themselves (n8n's "JSON" header and
 * body fields) are opened and read the same way.
 *
 * Provider rules come from gitleaks (src/rules/gitleaks.json) and are applied
 * with gitleaks' own semantics: keyword prefilter, capture group, entropy
 * threshold and allowlists.
 */

const crypto = require('crypto');
const { parse, sourceOffset, lineStarts, position } = require('./json-locate');
const { isPlaceholder } = require('./placeholders');
const { mask, maskUrl, maskEmail } = require('./mask');
const W = require('./workflow-rules');
const M = require('./messages');

const MAX_EMBEDDED_DEPTH = 4;
const WORKFLOW_FORMATS = new Set(['n8n', 'n8n-collection', 'make']);

// How strongly a rule's claim beats another rule's claim on the same span.
// A provider rule names the provider; ours knows the field; gitleaks' generic
// rule only knows the value looked random. Review items never hide a secret.
const PRIORITY = {
  provider: 30,
  'auth-header': 20,
  'secret-field': 20,
  'url-password': 20,
  'url-query-secret': 20,
  'zapier-webhook-url': 20,
  'make-webhook-url': 20,
  'discord-webhook-url': 20,
  'telegram-bot-url': 20,
  generic: 10,
  'credential-name': 5,
  'n8n-webhook-url': 4,
  'webhook-id': 3,
  'email-address': 2,
  'pinned-data': 1,
};

const SEVERITY = {
  'auth-header': 'secret',
  'secret-field': 'secret',
  'url-password': 'secret',
  'url-query-secret': 'secret',
  'zapier-webhook-url': 'secret',
  'make-webhook-url': 'secret',
  'discord-webhook-url': 'secret',
  'telegram-bot-url': 'secret',
  'credential-name': 'review',
  'n8n-webhook-url': 'review',
  'webhook-id': 'review',
  'email-address': 'review',
  'pinned-data': 'review',
};

// ---------------------------------------------------------------------------
// Provider rules

function compileRegex(spec, extra) {
  return new RegExp(spec.source, `${spec.flags || ''}${extra}`);
}

function compileAllowlist(a) {
  return {
    condition: a.condition === 'AND' ? 'AND' : 'OR',
    target: a.regexTarget || 'secret',
    regexes: (a.regexes || []).map((r) => compileRegex(r, '')),
    stopwords: (a.stopwords || []).map((w) => String(w).toLowerCase()),
    paths: (a.paths || []).map((r) => compileRegex(r, '')),
  };
}

function compileRules(data) {
  const rules = [];
  for (const r of data.rules) {
    if (!r.regex) continue; // a rule that only matches file names has nothing to say about content
    rules.push({
      id: r.id,
      description: r.description,
      re: compileRegex(r.regex, 'g'),
      sub: compileRegex(r.regex, 'd'),
      secretGroup: r.secretGroup || 0,
      entropy: r.entropy || 0,
      keywords: (r.keywords || []).map((k) => String(k).toLowerCase()),
      path: r.path ? compileRegex(r.path, '') : null,
      allowlists: (r.allowlists || []).map(compileAllowlist),
      generic: r.id.toLowerCase().includes('generic'),
    });
  }
  const g = data.allowlist || {};
  const global = compileAllowlist({ condition: 'OR', regexes: g.regexes, stopwords: g.stopwords });
  return { rules, global: [global], source: data.source || null };
}

let defaultRules = null;
function rulesFor(option) {
  if (option) return option.rules && option.global ? option : compileRules(option);
  if (!defaultRules) defaultRules = compileRules(require('./rules/gitleaks.json'));
  return defaultRules;
}

/** Shannon entropy as gitleaks computes it: counts per character, divided by the UTF-8 byte length. */
function entropy(s) {
  if (!s) return 0;
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  const inv = 1 / Buffer.byteLength(s, 'utf8');
  let e = 0;
  for (const c of counts.values()) {
    const f = c * inv;
    e -= f * Math.log2(f);
  }
  return e;
}

function test(re, s) {
  re.lastIndex = 0;
  return re.test(s);
}

function fileAllowed(lists, filename) {
  if (!filename) return false;
  for (const a of lists) {
    const pathAllowed = a.paths.length > 0 && a.paths.some((p) => test(p, filename));
    if (a.condition === 'AND') {
      if (a.regexes.length || a.stopwords.length || !a.paths.length) continue;
      if (pathAllowed) return true;
    } else if (pathAllowed) {
      return true;
    }
  }
  return false;
}

// `lineOf()` gives the line around the match, built only when an allowlist
// reads the line. A line can hold thousands of matches, so a line regex's
// answer is kept per line and the line is copied once.
function findingAllowed(lists, secret, match, lineOf, filename) {
  const lower = secret.toLowerCase();
  const stopword = (a) => secret !== '' && a.stopwords.some((w) => lower.includes(w));
  const regexAllowed = (a) => {
    if (a.target !== 'line') {
      const target = a.target === 'match' ? match : secret;
      return target !== '' && a.regexes.some((r) => test(r, target));
    }
    const line = lineOf();
    if (!line.results.has(a)) line.results.set(a, line.text !== '' && a.regexes.some((r) => test(r, line.text)));
    return line.results.get(a);
  };
  for (const a of lists) {
    if (a.condition === 'AND') {
      // Every check the list has must pass, and a list with none allows nothing.
      // The path is the cheapest check, so it goes first.
      if (!a.paths.length && !a.regexes.length && !a.stopwords.length) continue;
      if (a.paths.length && !(filename && a.paths.some((p) => test(p, filename)))) continue;
      if (a.stopwords.length && !stopword(a)) continue;
      if (a.regexes.length && !regexAllowed(a)) continue;
      return true;
    }
    if ((a.regexes.length && regexAllowed(a)) || stopword(a)) return true;
  }
  return false;
}

function lineAround(text, start, end) {
  const from = text.lastIndexOf('\n', start - 1) + 1;
  let to = text.indexOf('\n', Math.max(end - 1, start));
  if (to === -1) to = text.length;
  return { from, to };
}

/**
 * Every provider-rule match in `fragment`, as gitleaks would report it.
 * Returns { rule, start, end } with the secret's span in the fragment.
 */
function providerMatches(compiled, fragment, filename) {
  const out = [];
  const lower = fragment.toLowerCase();
  let cached = null; // the last line an allowlist read, with its answers
  for (const rule of compiled.rules) {
    if (rule.keywords.length && !rule.keywords.some((k) => lower.includes(k))) continue;
    if (rule.path && !(filename && test(rule.path, filename))) continue;
    if (fileAllowed(rule.allowlists, filename)) continue;
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(fragment)) !== null) {
      if (m[0].length === 0) {
        rule.re.lastIndex += 1;
        continue;
      }
      let ts = m.index;
      let te = m.index + m[0].length;
      while (ts < te && fragment[ts] === '\n') ts += 1;
      while (te > ts && fragment[te - 1] === '\n') te -= 1;
      const match = fragment.slice(ts, te);
      let s = ts;
      let e = te;
      rule.sub.lastIndex = 0;
      const g = rule.sub.exec(match);
      if (g && g.length >= 2) {
        if (rule.secretGroup > 0) {
          if (g.length <= rule.secretGroup) continue;
          const idx = g.indices[rule.secretGroup];
          if (idx) {
            s = ts + idx[0];
            e = ts + idx[1];
          } else {
            s = ts;
            e = ts;
          }
        } else {
          for (let k = 1; k < g.length; k += 1) {
            if (g[k]) {
              s = ts + g.indices[k][0];
              e = ts + g.indices[k][1];
              break;
            }
          }
        }
      }
      const secret = fragment.slice(s, e);
      if (rule.entropy && entropy(secret) <= rule.entropy) continue;
      const lineOf = () => {
        // A match inside the line read last is on that line: no search needed.
        if (cached && ts >= cached.from && Math.max(te - 1, ts) <= cached.to) return cached;
        const { from, to } = lineAround(fragment, ts, te);
        cached = { from, to, text: fragment.slice(from, to), results: new Map() };
        return cached;
      };
      if (findingAllowed(compiled.global, secret, match, lineOf, filename)) continue;
      if (findingAllowed(rule.allowlists, secret, match, lineOf, filename)) continue;
      out.push({ rule, start: s, end: e });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Paths

const IDENT = /^[A-Za-z_$][\w$]*$/;

function formatPath(segments) {
  let out = '';
  for (const seg of segments) {
    if (typeof seg === 'number') out += `[${seg}]`;
    else if (IDENT.test(seg)) out += out ? `.${seg}` : seg;
    else out += `[${JSON.stringify(seg)}]`;
  }
  return out;
}

function jsonPath(segments) {
  const p = formatPath(segments);
  return p === '' ? '$' : p.startsWith('[') ? `$${p}` : `$.${p}`;
}

const HEADER_LISTS = new Set(['headerParameters', 'headers', 'jsonHeaders']);
const QUERY_LISTS = new Set(['queryParameters', 'qs', 'jsonQuery']);

function inHeaders(segments) {
  return segments.some((seg) => HEADER_LISTS.has(seg));
}

function whereOf(segments, key) {
  if (key !== undefined && W.keyKind(key, inHeaders(segments)) === 'header') return 'header';
  for (const seg of segments) {
    if (HEADER_LISTS.has(seg)) return 'header';
    if (QUERY_LISTS.has(seg)) return 'query';
  }
  return 'field';
}

// ---------------------------------------------------------------------------
// The scan

function scan(text, options = {}) {
  if (typeof text !== 'string') throw new TypeError('scan expects the file contents as a string');
  const compiled = rulesFor(options.rules);
  const filename = options.filename || '';
  const reviewWanted = options.review !== false;
  const state = { text, starts: lineStarts(text), candidates: [], warnings: [], compiled, filename };

  let root = null;
  let format = 'text';
  if (options.format !== 'text') {
    try {
      root = parse(text);
    } catch (err) {
      if (options.format === 'json') throw err;
      if (/\.json$/i.test(filename) || /^\ufeff?\s*[{[]/.test(text)) {
        state.warnings.push(M.WARNINGS.notJson(err.message));
      }
    }
  }

  if (root) {
    format = W.detectFormat(root);
    const index = W.workflowIndex(root, format);
    const review = reviewWanted && WORKFLOW_FORMATS.has(format);
    const doc = { text, toSource: (i) => i, format, index, review, depth: 0 };
    visit(state, doc, root, [], { key: undefined, info: null, base: 0 });
    if (review && (format === 'n8n' || format === 'n8n-collection')) structure(state, doc, root);
  } else {
    scanPlainText(state);
  }

  const findings = finish(state, format);
  const counts = { secret: 0, review: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return { format, findings, counts, warnings: state.warnings };
}

function add(state, c) {
  state.candidates.push(c);
}

// A string value, together with everything needed to place a finding in it.
function holder(doc, node, path, ctx) {
  return { doc, node, path: path.slice(), key: ctx.key, info: ctx.info, base: ctx.base };
}

function visit(state, doc, node, path, ctx) {
  if (node.kind === 'object') {
    let { info, base } = ctx;
    const known = doc.index.nodes.get(node);
    if (known) {
      info = known;
      base = path.length;
    }
    // {"name": "X-API-Key", "value": "..."}: the value is judged by the name.
    let pairName;
    const hasValue = node.members.some((m) => m.key === 'value');
    if (hasValue) {
      const n = W.stringMember(node, 'name');
      pairName = n !== undefined ? n : W.stringMember(node, 'key');
    }
    for (const m of node.members) {
      path.push(m.key);
      if (m.key.length >= 8) scanKey(state, doc, m, path, { key: undefined, info, base });
      const key = m.key === 'value' && pairName !== undefined ? pairName : m.key;
      visit(state, doc, m.value, path, { key, info, base });
      path.pop();
    }
  } else if (node.kind === 'array') {
    node.items.forEach((item, i) => {
      path.push(i);
      visit(state, doc, item, path, ctx);
      path.pop();
    });
  } else if (node.kind === 'string') {
    scanString(state, doc, node, path, ctx);
  }
}

function scanKey(state, doc, member, path, ctx) {
  const raw = doc.text.slice(member.keyStart, member.keyEnd);
  const keyNode = { kind: 'string', start: member.keyStart, end: member.keyEnd, value: member.key, escaped: raw.includes('\\') };
  let held = null;
  const h = () => held || (held = holder(doc, keyNode, path, ctx));
  for (const p of providerMatches(state.compiled, member.key, state.filename)) {
    addSpan(state, h, providerRule(p.rule), p.start, p.end, { where: 'field', provider: p.rule });
  }
}

function providerRule(rule) {
  return rule.generic ? 'generic' : 'provider';
}

function scanString(state, doc, node, path, ctx) {
  const value = node.value;
  if (value === '') return;
  // Built on first use: most strings have no findings and need no copy of the path.
  let held = null;
  const h = () => held || (held = holder(doc, node, path, ctx));
  const n8n = doc.format === 'n8n' || doc.format === 'n8n-collection';

  if (ctx.key !== undefined) {
    const kind = W.keyKind(ctx.key, inHeaders(path));
    if (kind) {
      const span = W.keyedCandidate(kind, value, n8n);
      if (span) {
        const rule = kind === 'header' ? 'auth-header' : 'secret-field';
        addSpan(state, h, rule, span.start, span.end, { key: ctx.key, where: kind === 'header' ? 'header' : 'field' });
      }
    }
  }

  // A string that holds JSON is read as JSON below, which knows each key
  // exactly; the looser reading of code and text is for everything else.
  const inner = embeddedJson(state, doc, node, n8n, path.length);
  if (!inner && /[:=]/.test(value)) {
    for (const a of W.assignments(value)) {
      const rule = a.kind === 'header' ? 'auth-header' : 'secret-field';
      addSpan(state, h, rule, a.start, a.end, { key: a.key, where: a.kind === 'header' ? 'header' : 'field' });
    }
  }

  if (value.includes('://')) {
    for (const u of W.urlFindings(value, doc.review)) {
      addSpan(state, h, u.rule, u.start, u.end, urlExtra(u));
    }
  }

  if (doc.review && value.includes('@')) {
    for (const e of W.emailFindings(value)) addSpan(state, h, e.rule, e.start, e.end, {});
  }

  const prefix = ctx.key !== undefined ? `"${ctx.key}": "` : '';
  const fragment = prefix ? `${prefix}${value}"` : value;
  const where = whereOf(path, ctx.key);
  for (const p of providerMatches(state.compiled, fragment, state.filename)) {
    let s = p.start - prefix.length;
    const e = p.end - prefix.length;
    if (e <= 0 || s >= value.length) continue; // the match is in the key, which is scanned on its own
    if (s < 0) s = 0;
    addSpan(state, h, providerRule(p.rule), s, Math.min(e, value.length), { key: ctx.key, where, provider: p.rule });
  }

  if (inner) visit(state, inner.doc, inner.root, path, ctx);
}

// A string that is itself JSON, such as n8n's jsonHeaders and jsonBody:
// returns its tree and a doc that maps its offsets back to the file, or null.
// `depth` is how deep the string sits, counting every document around it:
// embedded documents share one depth budget, so nesting cannot outgrow the stack.
function embeddedJson(state, doc, node, n8n, depth) {
  const value = node.value;
  const skip = n8n && value.startsWith('=') ? 1 : 0;
  if (!/^\s*[{[]/.test(value.slice(skip))) return null;
  if (doc.depth >= MAX_EMBEDDED_DEPTH) {
    tooDeep(state, value.slice(skip));
    return null;
  }
  let root;
  try {
    root = parse(value.slice(skip), depth);
  } catch (err) {
    if (/nested too deeply/.test(err.message)) tooDeep(state, value.slice(skip));
    return null; // not JSON after all (an n8n expression, say); it is scanned as a string
  }
  const outer = doc;
  return {
    root,
    doc: {
      text: value.slice(skip),
      toSource: (i) => outer.toSource(sourceOffset(outer.text, node, skip + i)),
      format: outer.format,
      index: { workflows: [], nodes: new Map() },
      review: outer.review,
      depth: outer.depth + 1,
    },
  };
}

/** n8n credential names, webhook IDs and pinned data. */
// Said once per scan: a value past the limit is read only as plain text, and
// the escaped quotes of JSON inside a string hide keys from that reading.
function tooDeep(state, text) {
  if (state.warnedTooDeep) return;
  try {
    JSON.parse(text);
  } catch {
    return; // not JSON, so nothing was lost by not reading it as JSON
  }
  state.warnedTooDeep = true;
  state.warnings.push(M.WARNINGS.embeddedTooDeep);
}

function structure(state, doc, root) {
  const wfs = doc.index.workflows;
  for (const wf of wfs) {
    for (const item of W.n8nStructure(wf.root)) {
      const info = item.node ? doc.index.nodes.get(item.node) : wf.index !== undefined && doc.format === 'n8n-collection' ? { workflow: wf, name: null, type: null } : null;
      const path = locate(root, item.value);
      const base = item.node ? locate(root, item.node).length : 0;
      const h = holder(doc, item.value, path, { key: undefined, info, base });
      if (item.rule === 'pinned-data') {
        add(state, {
          h,
          rule: 'pinned-data',
          start: item.value.start,
          end: item.value.end,
          secret: undefined,
          extra: { count: item.count },
          container: true,
        });
      } else {
        addSpan(state, () => h, item.rule, 0, item.value.value.length, {});
      }
    }
  }
}

// The path from the root to a node, found by walking down to its offsets.
// Children sit in the text in order and never overlap, so the one holding
// the target is found by binary search: a workflow with many nodes stays fast.
function childHolding(children, valueOf, target) {
  let lo = 0;
  let hi = children.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (valueOf(children[mid]).start <= target.start) {
      found = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (found < 0) return -1;
  const v = valueOf(children[found]);
  return v.start <= target.start && target.end <= v.end ? found : -1;
}

function locate(root, target) {
  const path = [];
  let node = root;
  while (node !== target) {
    let next = null;
    if (node.kind === 'object') {
      const k = childHolding(node.members, (m) => m.value, target);
      if (k >= 0) {
        path.push(node.members[k].key);
        next = node.members[k].value;
      }
    } else if (node.kind === 'array') {
      const k = childHolding(node.items, (item) => item, target);
      if (k >= 0) {
        path.push(k);
        next = node.items[k];
      }
    }
    if (!next) break;
    node = next;
  }
  return path;
}

// What a URL finding's message needs to know: the query parameter's name, or
// that a token sits where a user name goes, with no password after it.
function urlExtra(u) {
  const where = u.rule === 'url-query-secret' ? 'query' : u.form === 'token' ? 'token' : 'field';
  return { param: u.param, where };
}

function addSpan(state, getHolder, rule, start, end, extra) {
  if (end <= start) return;
  const h = getHolder();
  const { doc, node } = h;
  const secret = node.value.slice(start, end);
  if (rule === 'provider' || rule === 'generic') {
    if (isPlaceholder(secret)) return;
  }
  const rawStart = doc.toSource(sourceOffset(doc.text, node, start));
  const rawEnd = doc.toSource(sourceOffset(doc.text, node, end));
  add(state, { h, rule, start: rawStart, end: rawEnd, secret, extra });
}

function scanPlainText(state) {
  const { text } = state;
  const node = { kind: 'string', start: -1, end: text.length + 1, value: text, escaped: false };
  const doc = { text, toSource: (i) => i, format: 'text', index: { workflows: [], nodes: new Map() }, review: false, depth: 0 };
  const held = { doc, node, path: null, key: undefined, info: null, base: 0 };
  const h = () => held;
  for (const a of W.assignments(text)) {
    addSpan(state, h, a.kind === 'header' ? 'auth-header' : 'secret-field', a.start, a.end, { key: a.key, where: a.kind === 'header' ? 'header' : 'field' });
  }
  for (const u of W.urlFindings(text, false)) {
    addSpan(state, h, u.rule, u.start, u.end, urlExtra(u));
  }
  for (const p of providerMatches(state.compiled, text, state.filename)) {
    addSpan(state, h, providerRule(p.rule), p.start, p.end, { where: 'field', provider: p.rule });
  }
}

// ---------------------------------------------------------------------------
// From candidates to findings

function priorityOf(c) {
  return PRIORITY[c.rule];
}

// When findings overlap, the highest priority one is kept: within a priority,
// the earlier, the longer and the more exactly placed. Sorting once and
// checking only neighbours keeps this fast for files with many findings.
function dedupe(candidates) {
  const depth = (c) => (c.h.path ? c.h.path.length : 0);
  const byPriority = new Map();
  for (const c of candidates) {
    if (c.container) continue;
    const p = priorityOf(c);
    if (!byPriority.has(p)) byPriority.set(p, []);
    byPriority.get(p).push(c);
  }
  let kept = []; // sorted by start, never overlapping
  const overlapsKept = (c) => {
    let lo = 0;
    let hi = kept.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (kept[mid].end <= c.start) lo = mid + 1;
      else hi = mid;
    }
    return lo < kept.length && kept[lo].start < c.end;
  };
  for (const p of [...byPriority.keys()].sort((a, b) => b - a)) {
    const level = byPriority.get(p);
    level.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start) || depth(b) - depth(a));
    const accepted = [];
    for (const c of level) {
      const last = accepted[accepted.length - 1];
      if (last && c.start < last.end) continue;
      if (overlapsKept(c)) continue;
      accepted.push(c);
    }
    const merged = [];
    let i = 0;
    let j = 0;
    while (i < kept.length || j < accepted.length) {
      if (j >= accepted.length || (i < kept.length && kept[i].start <= accepted[j].start)) merged.push(kept[i++]);
      else merged.push(accepted[j++]);
    }
    kept = merged;
  }
  return kept.concat(candidates.filter((c) => c.container));
}

function nodeLabel(info) {
  if (!info) return null;
  if (info.name) return info.name;
  if (info.makeId !== undefined) return M.NODE_LABELS.makeModule(info.makeId, info.type);
  return null;
}

function finish(state, format) {
  const kept = dedupe(state.candidates);
  kept.sort((a, b) => a.start - b.start || a.end - b.end || a.rule.localeCompare(b.rule));
  const seen = new Map();
  // A secret can be an object key, or the name in a {name, value} pair, and
  // then it is also a step of the path and the key of what sits under it.
  // Every string that held a finding is masked wherever it is shown that way.
  const sensitive = new Set();
  for (const c of state.candidates) {
    if (c.rule !== 'pinned-data') sensitive.add(c.h.node.value);
  }
  const hide = (seg) => (typeof seg === 'string' && sensitive.has(seg) ? mask(seg) : seg);
  return kept.map((c) => {
    const { h } = c;
    const extra = extra0(c.extra, hide);
    const provider = extra.provider;
    const rule = provider ? provider.id : c.rule;
    const severity = provider ? 'secret' : SEVERITY[c.rule];
    const shown = h.path ? h.path.map(hide) : null;
    const path = shown ? jsonPath(shown) : null;
    const field = shown ? formatPath(shown.slice(h.base)) || null : null;
    const workflow = h.info && h.info.workflow ? M.NODE_LABELS.workflow(h.info.workflow.index, h.info.workflow.name) : undefined;
    const context = { format, key: extra.key, param: extra.param, count: extra.count, kind: extra.where };
    const text = provider
      ? { title: provider.id, message: provider.description, fix: M.PROVIDER.fix(context) }
      : { title: M.RULES[c.rule].title, message: M.RULES[c.rule].message(context), fix: M.RULES[c.rule].fix(context) };
    const start = position(state.starts, c.start);
    const end = position(state.starts, c.end);
    const anchor = path || `line ${start.line}`;
    const n = (seen.get(`${rule}\n${anchor}`) || 0) + 1;
    seen.set(`${rule}\n${anchor}`, n);
    const finding = {
      rule,
      severity,
      title: text.title,
      message: text.message,
      fix: text.fix,
      location: {
        ...(workflow ? { workflow } : {}),
        node: nodeLabel(h.info),
        nodeType: h.info ? h.info.type : null,
        field,
        key: extra.key !== undefined ? extra.key : null,
        path,
        start,
        end,
      },
      masked: maskFor(c),
      fingerprint: crypto.createHash('sha256').update(`${rule}\n${anchor}\n${n}`).digest('hex'),
    };
    Object.defineProperty(finding, 'secret', { value: c.secret, enumerable: false });
    return finding;
  });
}

function extra0(extra, hide) {
  return extra.key === undefined ? extra : { ...extra, key: hide(extra.key) };
}

function maskFor(c) {
  if (c.rule === 'pinned-data') return '';
  if (c.rule === 'email-address') return maskEmail(c.secret);
  if (c.rule.endsWith('-webhook-url')) return maskUrl(c.secret);
  return mask(c.secret);
}

module.exports = { scan, compileRules, entropy, formatPath, jsonPath, dedupe };
