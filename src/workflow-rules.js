'use strict';

/**
 * What a workflow export looks like, and the rules that read its structure:
 * which value sits in which node, which header or field it belongs to, and the
 * parts of an n8n export that are not secrets but are worth a second look
 * before sharing (credential names, pinned data, webhook IDs, emails).
 *
 * Every detector here works on the node tree from json-locate.js and returns
 * spans as indexes into a decoded string value. scan.js turns those into
 * findings with line and column.
 */

const { isPlaceholder, isReference } = require('./placeholders');

// n8n node types: n8n-nodes-base.httpRequest, @n8n/n8n-nodes-langchain.agent,
// and community nodes published as n8n-nodes-<name> or @scope/n8n-nodes-<name>.
const N8N_TYPE = /^(?:@[\w.-]+\/)?n8n-nodes-[\w.-]*\.[\w.-]+$/;
// Make modules are named app:action, such as http:ActionSendData.
const MAKE_MODULE = /^[A-Za-z0-9-]+:[A-Za-z0-9_-]+$/;

function member(obj, key) {
  if (!obj || obj.kind !== 'object') return undefined;
  let found;
  for (const m of obj.members) if (m.key === key) found = m.value; // last one wins, as in JSON.parse
  return found;
}

function stringMember(obj, key) {
  const v = member(obj, key);
  return v && v.kind === 'string' ? v.value : undefined;
}

function isN8nWorkflow(node) {
  const nodes = member(node, 'nodes');
  if (!nodes || nodes.kind !== 'array') return false;
  return nodes.items.some((n) => N8N_TYPE.test(stringMember(n, 'type') || ''));
}

function isMakeModule(node) {
  return MAKE_MODULE.test(stringMember(node, 'module') || '');
}

function isMakeBlueprint(node) {
  const flow = member(node, 'flow');
  return Boolean(flow && flow.kind === 'array' && flow.items.some(isMakeModule));
}

/** 'n8n', 'n8n-collection', 'make' or 'json'. */
function detectFormat(root) {
  if (isN8nWorkflow(root)) return 'n8n';
  if (root.kind === 'array' && root.items.some(isN8nWorkflow)) return 'n8n-collection';
  if (isMakeBlueprint(root)) return 'make';
  return 'json';
}

/**
 * The workflows in a file and the nodes (n8n) or modules (Make) inside each,
 * keyed by their object node so the walk can tell where it is.
 */
function workflowIndex(root, format) {
  const workflows = [];
  const nodes = new Map();
  if (format === 'n8n' || format === 'n8n-collection') {
    const roots = format === 'n8n' ? [root] : root.items.filter(isN8nWorkflow);
    roots.forEach((wf, w) => {
      const info = { root: wf, index: w, name: stringMember(wf, 'name') };
      workflows.push(info);
      const list = member(wf, 'nodes');
      list.items.forEach((n, i) => {
        if (n.kind !== 'object') return;
        nodes.set(n, {
          workflow: format === 'n8n-collection' ? info : null,
          name: stringMember(n, 'name') || `#${i + 1}`,
          type: stringMember(n, 'type') || null,
        });
      });
    });
  } else if (format === 'make') {
    workflows.push({ root, index: 0, name: stringMember(root, 'name') });
    const visit = (flow) => {
      if (!flow || flow.kind !== 'array') return;
      for (const mod of flow.items) {
        if (!isMakeModule(mod)) continue;
        const id = member(mod, 'id');
        nodes.set(mod, {
          workflow: null,
          name: null,
          makeId: id && (id.kind === 'number' || id.kind === 'string') ? String(id.value) : '?',
          type: stringMember(mod, 'module'),
        });
        const routes = member(mod, 'routes');
        if (routes && routes.kind === 'array') for (const r of routes.items) visit(member(r, 'flow'));
      }
    };
    visit(member(root, 'flow'));
  }
  return { workflows, nodes };
}

// ---------------------------------------------------------------------------
// Key names. Compared after lowercasing and dropping everything that is not a
// letter or digit, so X-API-Key, x_api_key and xApiKey are the same name.

function norm(key) {
  return String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
}

const AUTH_HEADERS = new Set(
  [
    'Authorization', 'Proxy-Authorization', 'X-API-Key', 'X-ApiKey',
    'X-Auth-Token', 'X-Access-Token', 'X-N8N-API-KEY', 'X-Goog-Api-Key',
    'Ocp-Apim-Subscription-Key', 'X-Shopify-Access-Token', 'PRIVATE-TOKEN', 'x-make-apikey',
  ].map(norm),
);

const SECRET_FIELDS = new Set(
  [
    'apiKey', 'apiSecret', 'apiToken', 'accessToken', 'accessKey', 'authToken', 'bearerToken',
    'clientSecret', 'consumerSecret', 'password', 'passwd', 'pwd', 'secret', 'secretKey',
    'secretAccessKey', 'privateKey', 'token', 'refreshToken', 'sessionToken', 'webhookSecret',
    'signingSecret', 'appSecret', 'authPass', 'serviceKey', 'serviceRoleKey', 'masterKey',
    'encryptionKey', 'sharedSecret',
  ].map(norm),
);

const QUERY_SECRETS = new Set(
  [
    'api_key', 'apikey', 'api_token', 'token', 'access_token', 'auth_token', 'auth', 'secret',
    'client_secret', 'password', 'passwd', 'pwd', 'sig', 'x-api-key',
  ].map(norm),
);

/**
 * 'header' for a header that carries a credential, 'field' for a field named
 * like a secret, null otherwise. A secret-sounding name in a header list
 * (Supabase's apikey header, say) is a header too.
 */
// In a list of headers, a name that ends like a credential ("X-Secret",
// "X-Api-Token") is one, unless it is a header whose value is an ID.
const HEADER_SUFFIX = /(?:key|token|secret|auth|password)$/;
const NOT_CREDENTIAL_HEADERS = new Set(
  ['Idempotency-Key', 'X-Idempotency-Key', 'Sec-WebSocket-Key', 'X-Cache-Key', 'X-Partition-Key', 'X-Request-Key'].map(norm),
);

function keyKind(key, inHeaders) {
  const k = norm(key);
  if (AUTH_HEADERS.has(k)) return 'header';
  if (SECRET_FIELDS.has(k)) return inHeaders ? 'header' : 'field';
  if (inHeaders && HEADER_SUFFIX.test(k) && !NOT_CREDENTIAL_HEADERS.has(k) && !k.includes('idempotency')) return 'header';
  return null;
}

// Authorization schemes that come before the credential itself.
const SCHEME = /^(?:Bearer|Basic|Token|Bot|ApiKey|Api-Key|Key|SSWS|Splunk|GenieKey|OAuth|JWT)[ \t]+/i;
const LETTERS = /^[\p{L}\p{M}]+(?:[ _-][\p{L}\p{M}]+)*$/u;
const NON_ASCII = /[^\x00-\x7f]/;

/**
 * True for a value made of words, such as an option name ("headerAuth"), a
 * translated label ("Contrase\u00f1a") or an identifier ("session_token"),
 * none of which is a key. A random string of letters splits into many short
 * parts at its case changes, and is not taken for words.
 */
function isWords(value) {
  if (!LETTERS.test(value) || value.length > 40) return false;
  const parts = value
    .replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2')
    .split(/[ _-]+/)
    .filter(Boolean);
  if (parts.length === 1) return value.length < 12 || NON_ASCII.test(value);
  const letters = parts.reduce((n, p) => n + p.length, 0);
  return parts.every((p) => p.length >= 2) && letters / parts.length >= 3;
}
const PATH_LIKE = /^(?:\/|\.\.?\/|~\/|[A-Za-z]:\\)/;
const HAS_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

function trimSpan(value, start, end) {
  let s = start;
  let e = end;
  while (s < e && /\s/.test(value[s])) s += 1;
  while (e > s && /\s/.test(value[e - 1])) e -= 1;
  return [s, e];
}

/**
 * The span of a written-in credential in a value stored under a header or
 * secret-sounding key, or null when the value is a blank, a reference or not
 * credential-like. `expression` is true for n8n, whose expression values
 * start with "=".
 */
function keyedCandidate(kind, value, expression) {
  if (isReference(value)) return null;
  let start = expression && value.startsWith('=') ? 1 : 0;
  let end = value.length;
  [start, end] = trimSpan(value, start, end);
  if (kind === 'header') {
    const m = SCHEME.exec(value.slice(start, end));
    if (m) start += m[0].length;
  }
  const cand = value.slice(start, end);
  if (/\s/.test(cand) || isPlaceholder(cand)) return null;
  if (kind === 'header') {
    if (cand.length < 8) return null;
  } else {
    if (cand.length < 6) return null;
    if (isWords(cand)) return null; // an option name, a label or an identifier
    if (HAS_SCHEME.test(cand) || PATH_LIKE.test(cand)) return null; // a URL or a file path
  }
  return { start, end };
}

// key: "value", key = 'value', "key" => `value` inside code or text. The value
// may not span lines. Bounded so a long line cannot make it slow.
const ASSIGNMENT = /(?<![\w$.-])(["'`]?)([A-Za-z_$][\w$.-]{0,60})\1[ \t]*(?::|=>|=)[ \t]*(["'`])((?:(?!\3)[^\\\r\n]|\\[^\r\n]){1,2000})\3/g;

/** Header and secret-field assignments written inside a string or text. */
function assignments(text) {
  const out = [];
  ASSIGNMENT.lastIndex = 0;
  let m;
  while ((m = ASSIGNMENT.exec(text)) !== null) {
    const fullKey = m[2];
    const key = fullKey.slice(fullKey.lastIndexOf('.') + 1);
    const kind = keyKind(key);
    if (!kind) continue;
    const valueStart = m.index + m[0].length - 1 - m[4].length;
    const span = keyedCandidate(kind, m[4], false);
    if (!span) continue;
    out.push({ kind, key, start: valueStart + span.start, end: valueStart + span.end });
  }
  return out;
}

// ---------------------------------------------------------------------------
// URLs

const URL_RE = /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s"'<>`\\{}|^]+/gi;
const ZAPIER = /^https?:\/\/hooks\.zapier\.com\/hooks\/(?:catch|standard)\/\d+\/[A-Za-z0-9]+\/?/i;
const MAKE_HOST = /^hook\.(?:[a-z0-9-]+\.)?(?:make|integromat)\.com$/i;
const N8N_HOOK_PATH = /^\/(?:webhook|webhook-test)\/[^/?#]+/;
// discord.com/api/webhooks/{id}/{token}, also with an API version and on the
// ptb., canary. and older discordapp.com hosts. The id is a numeric snowflake.
const DISCORD_HOST = /^(?:(?:ptb|canary)\.)?discord(?:app)?\.com$/i;
const DISCORD_HOOK = /^\/api\/(?:v\d+\/)?webhooks\/(\d{17,20})\/([A-Za-z0-9_-]{60,100})(?![A-Za-z0-9_-])/;
// api.telegram.org/bot<token>/<method>, and /file/bot<token>/<path> for files.
// The token shape is the one gitleaks' telegram-bot-api-token rule uses.
const TELEGRAM_HOST = /^api\.telegram\.org$/i;
const TELEGRAM_BOT = /^\/(?:file\/)?bot(\d{5,16}:A[A-Za-z0-9_-]{34})(?![A-Za-z0-9_-])/;
// A token written before the host with no password after it, as in
// https://TOKEN@host. A plain user name (https://bob@host) is not one.
function looksLikeToken(s) {
  return s.length >= 16 && /\d/.test(s) && /[A-Za-z]/.test(s) && !isWords(s);
}

// Reserved for documentation and testing (RFC 2606, RFC 6761), plus local
// hosts and the "your..." names templates use as blanks.
function isExampleHost(host) {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (h === 'localhost' || h === '127.0.0.1' || h === '0.0.0.0' || h === '[::1]') return true;
  if (/(?:^|\.)example\.(?:com|net|org)$/.test(h)) return true;
  if (/\.(?:example|test|invalid|localhost)$/.test(h)) return true;
  if (/^your/.test(h)) return true;
  return false;
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

/**
 * Findings carried by URLs inside a string. Returns
 * { rule, start, end, param?, form? } with spans into `text`. Webhook URLs cover
 * the whole URL; credentials cover only the credential. form is 'token' for a
 * token written before the host with no password after it.
 */
function urlFindings(text, review) {
  const out = [];
  URL_RE.lastIndex = 0;
  let m;
  while ((m = URL_RE.exec(text)) !== null) {
    const url = m[0].replace(/[.,;:)\]]+$/, ''); // trailing punctuation belongs to the sentence
    const at = m.index;
    const auth = /^([a-z][a-z0-9+.-]*:\/\/)([^\s:@/?#]*):([^\s@/?#]+)@/i.exec(url);
    const bare = auth ? null : /^([a-z][a-z0-9+.-]*:\/\/)([^\s:@/?#]+)@/i.exec(url);
    const userinfo = auth || bare;
    const hostStart = userinfo ? userinfo[0].length : url.indexOf('//') + 2;
    const hostMatch = /^[^/?#:]*/.exec(url.slice(hostStart));
    const host = hostMatch ? hostMatch[0] : '';
    const pathStart = url.slice(hostStart).search(/[/?#]/);
    const restStart = pathStart === -1 ? url.length : hostStart + pathStart;
    const rest = url.slice(restStart);

    if (auth) {
      const pass = auth[3];
      if (!isPlaceholder(safeDecode(pass)) && !isReference(pass)) {
        const s = at + auth[1].length + auth[2].length + 1;
        out.push({ rule: 'url-password', start: s, end: s + pass.length });
      }
    }
    if (bare) {
      const token = bare[2];
      const decoded = safeDecode(token);
      if (looksLikeToken(decoded) && !isPlaceholder(decoded) && !isReference(token)) {
        const s = at + bare[1].length;
        out.push({ rule: 'url-password', start: s, end: s + token.length, form: 'token' });
      }
    }

    const zap = ZAPIER.exec(url);
    if (zap) {
      out.push({ rule: 'zapier-webhook-url', start: at, end: at + zap[0].length });
      continue;
    }
    if (MAKE_HOST.test(host)) {
      const token = /^\/([A-Za-z0-9]{20,})/.exec(rest);
      if (token && /\d/.test(token[1]) && !/^your/i.test(token[1])) {
        out.push({ rule: 'make-webhook-url', start: at, end: at + restStart + token[0].length });
        continue;
      }
    }
    if (DISCORD_HOST.test(host)) {
      const hook = DISCORD_HOOK.exec(rest);
      if (hook && !isPlaceholder(hook[2])) {
        out.push({ rule: 'discord-webhook-url', start: at, end: at + restStart + hook[0].length });
        continue;
      }
    }
    if (TELEGRAM_HOST.test(host)) {
      const bot = TELEGRAM_BOT.exec(rest);
      if (bot && !isPlaceholder(bot[1])) {
        const s = at + restStart + bot[0].length - bot[1].length;
        out.push({ rule: 'telegram-bot-url', start: s, end: s + bot[1].length });
      }
    }
    if (review && N8N_HOOK_PATH.test(rest) && !isExampleHost(host) && !isReference(url)) {
      out.push({ rule: 'n8n-webhook-url', start: at, end: at + url.length });
    }

    const q = url.indexOf('?');
    if (q !== -1) {
      const query = url.slice(q + 1).split('#')[0];
      let offset = at + q + 1;
      for (const pair of query.split('&')) {
        const eq = pair.indexOf('=');
        if (eq > 0) {
          const name = safeDecode(pair.slice(0, eq));
          const value = pair.slice(eq + 1);
          if (QUERY_SECRETS.has(norm(name)) && value.length >= 8) {
            const decoded = safeDecode(value);
            if (!isPlaceholder(decoded) && !isReference(value) && !/\s/.test(decoded)) {
              const s = offset + eq + 1;
              out.push({ rule: 'url-query-secret', start: s, end: s + value.length, param: name });
            }
          }
        }
        offset += pair.length + 1;
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Emails

const EMAIL = /(?<![\w.%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![\w-])/g;

const FILE_NAME = /\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|pdf)$/i;

function emailFindings(text) {
  const out = [];
  EMAIL.lastIndex = 0;
  let m;
  while ((m = EMAIL.exec(text)) !== null) {
    const end = m.index + m[0].length;
    if (text[end] === ':') continue; // git@github.com:owner/repo is an address for git, not mail
    if (isExampleHost(m[1]) || /^your/i.test(m[0])) continue;
    if (FILE_NAME.test(m[1])) continue; // logo@2x.png is an image at twice the size, not an address
    out.push({ rule: 'email-address', start: m.index, end });
  }
  return out;
}

// ---------------------------------------------------------------------------
// n8n structure: credential names, webhook IDs and pinned data.

function n8nStructure(wf) {
  const out = [];
  const nodes = member(wf, 'nodes');
  for (const n of nodes.items) {
    const creds = member(n, 'credentials');
    if (creds && creds.kind === 'object') {
      for (const c of creds.members) {
        const name = member(c.value, 'name');
        if (name && name.kind === 'string' && name.value.trim() !== '') {
          out.push({ rule: 'credential-name', node: n, value: name });
        }
      }
    }
    const hook = member(n, 'webhookId');
    if (hook && hook.kind === 'string' && hook.value !== '') {
      out.push({ rule: 'webhook-id', node: n, value: hook });
    }
  }
  const pin = member(wf, 'pinData');
  if (pin && pin.kind === 'object') {
    const count = pin.members.filter(
      (m) => (m.value.kind === 'array' && m.value.items.length > 0) || (m.value.kind === 'object' && m.value.members.length > 0),
    ).length;
    if (count > 0) out.push({ rule: 'pinned-data', node: null, value: pin, count });
  }
  return out;
}

module.exports = {
  isWords,
  member,
  stringMember,
  detectFormat,
  workflowIndex,
  keyKind,
  keyedCandidate,
  assignments,
  urlFindings,
  emailFindings,
  n8nStructure,
  isExampleHost,
  norm,
};
