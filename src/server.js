import { createServer } from 'node:http';
import { createServer as createSecureServer } from 'node:https';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';
import { Store } from './store.js';
import { evaluate, evaluateCorpus } from './evaluate.js';
import { tokenIntrospector } from './identity.js';
import { operatorAuth } from './operator.js';
import { discover, reconcile, matchRoute, routePath } from './discovery.js';
import { createEngine, inspect } from './engine.js';
import { createSampleService } from './service.js';

const location = name => fileURLToPath(new URL('../' + name, import.meta.url));
const DAY = 86_400_000;
function serviceOrigin(input, secure) {
  const url = new URL(input);
  const loopback = url.protocol === 'http:' && url.hostname === '127.0.0.1' && url.port;
  const https = secure && url.protocol === 'https:';
  if ((!loopback && !https) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Use a configured HTTPS upstream origin in production or an HTTP origin on 127.0.0.1 with an explicit port');
  }
  return url.origin;
}

function loadIdentities(file, digest) {
  const identities = new Map();
  if (!file) return identities;
  const entries = JSON.parse(readFileSync(file, 'utf8'));
  if (!Array.isArray(entries)) throw new Error('Identity file must contain an array');
  for (const item of entries) {
    const { tokenDigest, subject, role } = item ?? {};
    if (!/^[a-f0-9]{64}$/.test(tokenDigest ?? '') || typeof subject !== 'string' || !subject ||
        typeof role !== 'string' || !role || identities.has(tokenDigest)) {
      throw new Error('Invalid identity entry');
    }
    identities.set(tokenDigest, { id: digest('subject:' + subject), role });
  }
  return identities;
}
const key = () => randomBytes(32).toString('hex');
const listen = (server, port, host = '127.0.0.1') => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(port, host, () => resolve(server.address().port));
});
function reply(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}
async function readBody(req, capacity = 256 * 1024) {
  if (Number(req.headers['content-length']) > capacity) return null;
  let size = 0;
  const chunks = [];
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > capacity) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
async function readUpstream(response, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body ?? []) {
    size += chunk.length;
    if (size > limit) throw new Error('Upstream body limit exceeded');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}
function parse(buffer, contentType = '') {
  if (!/^application\/(?:json|[a-z0-9!#$&^_.+-]+\+json)(?:;|$)/i.test(contentType)) return null;
  try { return JSON.parse(buffer.toString()); } catch { return null; }
}

export async function start({
  port = 8080, file = location('data/sentinel.sqlite'), estate = location('estate'),
  enforce = true, upstream, identityFile, adapterSecret, production, introspection,
  maxResponseBytes = 4 * 1024 * 1024, projectInfo, apiPrefixes = ['/api']
} = {}) {
  if (introspection && (!upstream || identityFile)) throw new Error('Choose either token introspection or a static identity file for the configured upstream');
  const auth = production ? operatorAuth(production.operatorDigest) : null;
  const publicOrigin = production ? serviceOrigin(production.origin, true) : null;
  if (production && (!upstream || !publicOrigin.startsWith('https://') || !production.key || !production.cert || file === ':memory:')) {
    throw new Error('Production requires an explicit upstream, HTTPS origin, TLS certificate, TLS key, and persistent database');
  }
  if (!Array.isArray(apiPrefixes) || !apiPrefixes.length || apiPrefixes.some(prefix =>
    typeof prefix !== 'string' || !/^\/(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_-]+$/.test(prefix) ||
    ['/console', '/evidence', '/project', '/healthz', '/readyz'].some(reserved => prefix === reserved || prefix.startsWith(reserved + '/')))) {
    throw new Error('Use non-reserved absolute API path prefixes without a trailing slash');
  }
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) throw new Error('Invalid response body limit');
  const externalOrigin = upstream ? serviceOrigin(upstream, Boolean(production)) : null;
  if (externalOrigin && externalOrigin === publicOrigin) throw new Error('Gateway and upstream require different origins');
  if (externalOrigin && port !== 0 && new URL(externalOrigin).hostname === '127.0.0.1' &&
      Number(new URL(externalOrigin).port || 443) === port) throw new Error('Gateway and upstream require separate ports');
  if (file === location('data/sentinel.sqlite')) mkdirSync(location('data'), { recursive: true });
  const store = new Store(file);
  const salt = store.get('app:salt', key());
  store.set('app:salt', salt);
  const digest = value => createHmac('sha256', salt).update(String(value)).digest('hex').slice(0, 24);
  const engine = createEngine(store, { enforce });
  let scan;
  let discoveryErrors = [];
  let inventory;
  function refresh(load = true) {
    if (load || !scan) {
      const next = discover(estate);
      discoveryErrors = next.errors;
      if (!production || !next.errors.length) scan = next;
      else if (!scan) throw new Error('Production estate import failed: ' + next.errors.join(', '));
    }
    inventory = reconcile([...scan.entries, ...store.list('traffic:').map(([, entry]) => entry)]);
    const previous = store.get('inventory:risk', []);
    const active = [];
    for (const route of inventory) {
      const kind = route.labels.includes('zombie') ? 'zombie' : route.labels.includes('shadow') ? 'shadow' : null;
      if (!kind) continue;
      const id = route.key + ':' + kind;
      active.push(id);
      if (!previous.includes(id)) store.log('finding', {
        kind, owasp: 'API9:2023', title: kind === 'zombie' ? 'Retired endpoint is reachable' : 'Undocumented endpoint is reachable',
        score: kind === 'zombie' ? 85 : 67, evidence: [kind === 'zombie' ? 'Retirement metadata and a live upstream response' : 'Live upstream response without a matching OpenAPI operation'],
        at: Date.now(), identity: 'inventory', route: route.key
      });
    }
    if (active.join('|') !== previous.join('|')) store.set('inventory:risk', active);
  }
  try {
    refresh();
  } catch (error) {
    store.db.close();
    throw error;
  }
  const assets = new Map([
    ['/', ['public/project.html', 'text/html']],
    ['/project', ['public/project.html', 'text/html']],
    ['/project.html', ['public/project.html', 'text/html']],
    ['/evidence', ['public/evidence.html', 'text/html']],
    ['/evidence/bundled-evaluation.json', ['evidence/bundled-evaluation.json', 'application/json']],
    ['/console', ['public/index.html', 'text/html']],
    ['/app.js', ['public/app.js', 'text/javascript']],
    ['/styles.css', ['public/styles.css', 'text/css']],
    ['/corpus-format.json', ['public/corpus-format.json', 'application/json']],
    ['/project.css', ['public/project.css', 'text/css']],
    ['/project.js', ['public/project.js', 'text/javascript']]
  ].map(([url, [name, type]]) => [url, { type, content: readFileSync(location(name)) }]));
  const secret = key();
  const consoleSession = key();
  const memberToken = 'Bearer ' + key();
  const identities = new Map([[memberToken, { account: '101', role: 'member', id: digest('demo-member') }]]);
  const sample = externalOrigin ? null : createSampleService(secret, identities);
  let upstreamOrigin = externalOrigin;
  let verified = new Map();
  let validateToken;
  try {
    if (sample) upstreamOrigin = 'http://127.0.0.1:' + await listen(sample, 0);
    else if (introspection) validateToken = tokenIntrospector(introspection, digest);
    else verified = loadIdentities(identityFile, digest);
  } catch (error) {
    store.db.close();
    throw error;
  }
  function identify(authorization) {
    if (validateToken) return validateToken(authorization);
    if (!externalOrigin) return identities.get(authorization);
    if (!authorization?.startsWith('Bearer ')) return undefined;
    return verified.get(createHash('sha256').update(authorization.slice(7)).digest('hex'));
  }
  let base;

  const handle = async (req, res) => {
    if (production) res.setHeader('strict-transport-security', 'max-age=31536000');
    try {
      if (req.headers.host !== new URL(base).host) return reply(res, 421, { error: 'Use the local console address' });
      const url = new URL(req.url, base);
      if (url.origin !== base) return reply(res, 400, { error: 'Invalid request target' });
      if (/%(?:2f|5c|25|00)|%(?![0-9a-f]{2})/i.test(url.pathname)) {
        return reply(res, 400, { error: 'Unsupported request path encoding' });
      }
      const path = url.pathname.replace(/%([0-9a-f]{2})/gi, (escape, hex) => {
        const char = String.fromCharCode(Number.parseInt(hex, 16));
        return /^[a-zA-Z0-9._~-]$/.test(char) ? char : escape;
      });
      if (req.method === 'GET' && path === '/healthz') return reply(res, 200, { status: 'ok' });
      if (req.method === 'GET' && path === '/readyz') {
        store.db.prepare('SELECT 1').get();
        return reply(res, discoveryErrors.length ? 503 : 200, { status: discoveryErrors.length ? 'discovery-degraded' : 'ready' });
      }
      const operator = auth?.current(req);
      if (req.method === 'GET' && path === '/project-info.json') {
        const { author, email, repository } = projectInfo ?? {};
        return reply(res, 200, { author, email, repository });
      }
      const asset = assets.get(path);
      if (req.method === 'GET' && asset) {
        res.writeHead(200, {
          'content-type': asset.type + '; charset=utf-8', 'cache-control': 'no-store',
          'content-security-policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
          'x-content-type-options': 'nosniff',
          ...(!auth && path === '/console' && { 'set-cookie': `sentinel=${consoleSession}; HttpOnly; SameSite=Strict; Path=/` })
        });
        return res.end(asset.content);
      }
      const consoleAuthorized = auth ? Boolean(operator) : req.headers.cookie?.split(/;\s*/).includes('sentinel=' + consoleSession);
      if (path.startsWith('/console/')) {
        if (req.method !== 'GET' && req.headers.origin !== base) return reply(res, 403, { error: 'Invalid console origin' });
        if (auth && req.method === 'POST' && path === '/console/session') {
          const body = await readBody(req);
          if (!body) return reply(res, 413, { error: 'Request too large' }, { connection: 'close' });
          const cookie = auth.signIn(parse(body, req.headers['content-type'])?.key);
          if (!cookie) return reply(res, 401, { error: 'Invalid operator key' });
          store.log('audit', { at: Date.now(), action: 'operator signed in', route: 'Console', identity: 'operator' });
          return reply(res, 200, { signedIn: true }, { 'set-cookie': cookie });
        }
        if (!consoleAuthorized) return reply(res, auth ? 401 : 403, { error: auth ? 'Operator sign-in required' : 'Open the local console' });
        if (auth && req.method === 'POST' && path === '/console/logout') {
          return reply(res, 200, { signedOut: true }, { 'set-cookie': auth.signOut(req) });
        }
        if (req.method === 'GET' && path === '/console/evaluation' && sample) return reply(res, 200, evaluate());
        if (req.method === 'POST' && path === '/console/evaluation') {
          const body = await readBody(req, 2 * 1024 * 1024);
          if (!body) return reply(res, 413, { error: 'Evaluation file exceeds 2 MiB' }, { connection: 'close' });
          const corpus = parse(body, req.headers['content-type']);
          if (!corpus) return reply(res, 400, { error: 'Upload a JSON evaluation corpus' });
          try {
            return reply(res, 200, { scope: 'Operator-supplied labeled corpus', evaluatedAt: new Date().toISOString(), ...evaluateCorpus(corpus, estate) });
          } catch {
            return reply(res, 400, { error: 'Invalid corpus. Check the documented schema, route templates, aliases, and timestamps.' });
          }
        }
        if (req.method === 'GET' && ['/console/state', '/console/evidence'].includes(path)) {
          const decisions = store.recent('decision', 500);
          const sorted = decisions.map(item => item.overheadMs).sort((a, b) => a - b);
          const p95 = sorted[Math.max(0, Math.ceil(sorted.length * .95) - 1)] ?? null;
          const actions = store.list('policy:').map(([, item]) => item).filter(item => item.expires > Date.now());
          const findings = store.recent('finding', 250).sort((a, b) => b.score - a.score || b.id - a.id);
          const routes = inventory.map(({ evidence, ...route }) => ({
            ...route, evidence: evidence.map(item => ({ source: item.source, file: item.file })),
            sensitivity: store.get('sensitivity:' + route.key, { request: [], response: [] })
          }));
          const audit = store.recent('audit', 100);
          const response = {
            scope: sample ? 'Bundled estate' : 'Configured estate',
            generatedAt: new Date().toISOString(), routes, findings,
            decisions: path === '/console/evidence' ? decisions : decisions.slice(0, 100),
            actions: actions.map(({ id, identity, route, release, action, expires }) => ({ id, identity, route, release, action, expires })),
            p95, decisionSample: decisions.length, enforce,
            authenticated: Boolean(auth), demo: Boolean(sample), errors: discoveryErrors, audit
          };
          if (path === '/console/evidence') {
            return reply(res, 200, { schemaVersion: 1, ...response }, {
              'content-disposition': 'attachment; filename="api-sentinel-runtime-evidence.json"',
              'x-content-type-options': 'nosniff'
            });
          }
          return reply(res, 200, response);
        }
        if (req.method === 'POST' && path === '/console/rescan') {
          refresh();
          return reply(res, 200, { total: inventory.length, errors: discoveryErrors });
        }
        if (req.method === 'POST' && path === '/console/demo') {
          if (!sample) return reply(res, 409, { error: 'Sample traffic requires the bundled upstream' });
          const requests = [
            ['/api/v2/catalog', 'GET'], ['/api/v2/accounts/101', 'GET'], ['/api/v1/accounts/101', 'GET'],
            ['/api/v2/export', 'GET'], ['/api/v2/checkout', 'POST']
          ];
          const statuses = [];
          for (const [route, method] of requests) {
            const result = await fetch(base + route, { method, headers: { authorization: memberToken } });
            statuses.push(result.status);
            await result.arrayBuffer();
          }
          return reply(res, 200, { statuses });
        }
        if (req.method === 'POST' && path === '/console/policy') {
          const body = await readBody(req);
          if (!body) return reply(res, 413, { error: 'Request too large' }, { connection: 'close' });
          const item = parse(body, req.headers['content-type']);
          if (item?.action === 'grant') {
            const clearance = engine.grant(item.id);
            return reply(res, clearance ? 200 : 404, clearance ? { clearance } : { error: 'Challenge expired' });
          }
          const changed = item && engine.override(item.id, item.action);
          return reply(res, changed ? 200 : 404, changed ? { changed } : { error: 'Action expired or unavailable' });
        }
        return reply(res, 404, { error: 'Console operation unavailable' });
      }
      const apiPrefix = apiPrefixes.find(prefix => path === prefix || path.startsWith(prefix + '/'));
      if (!apiPrefix) return reply(res, 404, { error: 'Route unavailable' });
      const started = performance.now();
      const route = matchRoute(inventory, req.method, path);
      const safePath = route?.path ?? routePath(path).split('/').map((segment, index) =>
        index < apiPrefix.split('/').length || /^v\d+$/.test(segment) ? segment
          : /^\d+$|^[a-f0-9]{8}-[a-f0-9-]{27}$/i.test(segment) ? '{}' : 'segment-' + digest(segment).slice(0, 12)
      ).join('/');
      const method = req.method;
      const routeKey = route?.key ?? `inbound ${method} ${safePath}`;
      const release = route?.release ?? 'default';
      const source = digest(req.socket.remoteAddress);
      function rejectRequest(status, outcome, message, headers) {
        store.log('decision', {
          at: Date.now(), identity: source, route: routeKey, action: outcome, status, findings: 0,
          overheadMs: Math.round((performance.now() - started) * 100) / 100
        });
        return reply(res, status, { error: message }, headers);
      }
      if (!['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].includes(method)) {
        return rejectRequest(405, 'method-rejected', 'Method unavailable');
      }
      const body = await readBody(req);
      const bodyReadMs = performance.now() - started;
      if (!body) return rejectRequest(413, 'body-rejected', 'Request too large', { connection: 'close' });
      let caller;
      let identityUnavailable = false;
      try {
        caller = await identify(req.headers.authorization);
      } catch {
        identityUnavailable = true;
      }
      const identity = caller?.id ?? source;
      const reqData = parse(body, req.headers['content-type']);
      const requestTags = inspect(reqData).tags;
      const action = enforce ? engine.decide(identity, routeKey, release, req.headers['x-sentinel-clearance']) : 'observe';
      let upstreamMs = 0;
      let findings = [];
      function record(status, responseTags = [], outcome) {
        const previous = store.get('sensitivity:' + routeKey, { request: [], response: [] });
        if (requestTags.some(tag => !previous.request.includes(tag)) || responseTags.some(tag => !previous.response.includes(tag))) {
          store.set('sensitivity:' + routeKey, {
            request: [...new Set([...previous.request, ...requestTags])],
            response: [...new Set([...previous.response, ...responseTags])]
          });
        }
        store.log('decision', {
          at: Date.now(), identity, route: routeKey, action: outcome ?? (action === 'observe' && findings.length ? 'alert' : action),
          status, findings: findings.length, overheadMs: Math.round(Math.max(0, performance.now() - started - upstreamMs - bodyReadMs) * 100) / 100
        });
      }
      if (identityUnavailable) {
        record(503, [], 'identity-unavailable');
        return reply(res, 503, { error: 'Identity verification unavailable' });
      }
      const presentedBearer = /^Bearer\b/i.test(req.headers.authorization ?? '');
      if (!caller && (route?.requireIdentity || (validateToken && presentedBearer))) {
        record(401, [], 'identity-rejected');
        return reply(res, 401, { error: 'Verified bearer identity required' }, { 'www-authenticate': 'Bearer' });
      }
      if (action !== 'observe') {
        const status = action === 'rate-limit' ? 429 : action === 'challenge' ? 401 : 403;
        record(status);
        return reply(res, status, { action }, action === 'rate-limit' ? { 'retry-after': '1' } : {});
      }
      const upstreamStart = performance.now();
      let upstream;
      let data;
      try {
        const credential = externalOrigin ? adapterSecret : secret;
        const headers = credential ? { 'x-sentinel-service': credential } : {};
        if (req.headers.authorization && (externalOrigin || caller)) headers.authorization = req.headers.authorization;
        for (const header of ['accept', 'content-type', 'if-match', 'if-none-match', 'if-modified-since', 'idempotency-key']) {
          if (req.headers[header]) headers[header] = req.headers[header];
        }
        upstream = await fetch(upstreamOrigin + path + url.search, {
          method, headers, body: ['GET', 'HEAD'].includes(method) ? undefined : body, redirect: 'manual', signal: AbortSignal.timeout(3000)
        });
        data = await readUpstream(upstream, maxResponseBytes);
      } catch {
        upstreamMs = performance.now() - upstreamStart;
        record(502);
        return reply(res, 502, { error: 'Upstream unavailable' });
      }
      upstreamMs = performance.now() - upstreamStart;
      const outcome = !externalOrigin || adapterSecret ? upstream.headers.get('x-sentinel-signal') : null;
      const response = inspect(parse(data, upstream.headers.get('content-type') ?? ''), route?.responseFields);
      if (upstream.status < 500 && ![401, 404, 405].includes(upstream.status) && (upstream.status !== 403 || route)) {
        const observationKey = 'traffic:' + routeKey;
        const previous = store.get(observationKey, null);
        const now = Date.now();
        if (!previous?.lastSeen || now - previous.lastSeen >= 30_000) {
          store.set(observationKey, {
            method: route?.method ?? method, path: safePath, source: 'traffic',
            file: 'Inline gateway', auth: caller ? 'Bearer' : previous?.auth,
            firstSeen: previous?.firstSeen ?? now, lastSeen: now
          });
          refresh(false);
        }
      }
      const object = route?.pattern.includes('{}') ? digest(path) : undefined;
      const exposure = response.unexpected.length ? response.unexpected : null;
      findings = engine.learn({
        identity, route: routeKey, release, source, object, success: upstream.ok, flow: route?.flow, watchObjectBreadth: Boolean(caller && route?.watchObjectBreadth),
        objectMismatch: outcome === 'object-mismatch', roleMismatch: caller && route?.roles && !(caller.roles ?? [caller.role]).some(role => route.roles.includes(role)),
        upstreamInvalid: outcome === 'upstream-invalid', exposure, authFailed: outcome === 'auth-failed',
        loginAccount: typeof reqData?.username === 'string' ? digest(reqData.username.trim().toLowerCase()) : undefined
      });
      if (enforce && route?.protectResponse && exposure) {
        record(502, response.tags, 'block-response');
        return reply(res, 502, { error: 'Upstream response failed the data policy' });
      }
      record(upstream.status, response.tags);
      const mediaType = upstream.headers.get('content-type') ?? '';
      const safeMedia = /^(?:application\/(?:json|[a-z0-9!#$&^_.+-]+\+json)|text\/plain)(?:;|$)/i.test(mediaType);
      const headers = {
        'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
        'content-security-policy': "default-src 'none'; sandbox",
        'content-type': safeMedia ? mediaType : 'application/octet-stream'
      };
      if (!safeMedia) headers['content-disposition'] = 'attachment';
      for (const header of ['etag', 'last-modified', 'retry-after', 'www-authenticate', 'allow']) {
        const value = upstream.headers.get(header);
        if (value) headers[header] = value;
      }
      res.writeHead(upstream.status, headers);
      res.end(data);
    } catch (err) {
      console.error('Gateway request failed:', err.name);
      if (!res.headersSent) reply(res, 500, { error: 'Gateway request failed' });
      else res.end();
    }
  };
  const httpOptions = { requestTimeout: 15_000, headersTimeout: 8_000, keepAliveTimeout: 5_000, maxHeaderSize: 16_384 };
  const server = production
    ? createSecureServer({ ...httpOptions, key: production.key, cert: production.cert, minVersion: 'TLSv1.2' }, handle)
    : createServer(httpOptions, handle);
  server.maxConnections = 256;
  try {
    const boundPort = await listen(server, port, production?.bind ?? '127.0.0.1');
    base = publicOrigin ?? 'http://127.0.0.1:' + boundPort;
  } catch (error) {
    sample?.close();
    store.db.close();
    throw error;
  }
  const timer = setInterval(() => {
    try {
      refresh();
    } catch (error) {
      console.error('Scheduled discovery failed:', error.name);
    }
    for (const prefix of ['model:', 'endpoint:', 'session:', 'auth:', 'grant:', 'policy:', 'limit:']) store.trim(prefix, 7 * DAY);
  }, 60_000);
  timer.unref();
  return {
    base,
    port: server.address().port,
    close: async () => {
      clearInterval(timer);
      await Promise.all([server, sample].filter(Boolean).map(item => new Promise(resolve => item.close(resolve))));
      store.db.close();
    }
  };
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const estate = process.env.SENTINEL_ESTATE ?? location('estate');
  if (!existsSync(estate)) throw new Error('Estate directory does not exist');
  const app = await start({
    port: Number(process.env.PORT ?? 8080), estate, enforce: process.env.ENFORCE !== '0',
    upstream: process.env.SENTINEL_UPSTREAM, identityFile: process.env.SENTINEL_IDENTITIES,
    adapterSecret: process.env.SENTINEL_ADAPTER_SECRET,
    ...(process.env.SENTINEL_API_PREFIXES && { apiPrefixes: process.env.SENTINEL_API_PREFIXES.split(',').map(prefix => prefix.trim()) }),
    projectInfo: {
      author: process.env.SENTINEL_PUBLIC_AUTHOR,
      email: process.env.SENTINEL_PUBLIC_EMAIL,
      repository: process.env.SENTINEL_PUBLIC_REPOSITORY
    },
    ...(process.env.SENTINEL_INTROSPECTION_URL && {
      introspection: {
        endpoint: process.env.SENTINEL_INTROSPECTION_URL, clientId: process.env.SENTINEL_INTROSPECTION_ID,
        clientSecret: process.env.SENTINEL_INTROSPECTION_SECRET, audience: process.env.SENTINEL_TOKEN_AUDIENCE,
        issuer: process.env.SENTINEL_TOKEN_ISSUER
      }
    }),
    ...(process.env.SENTINEL_DB && { file: process.env.SENTINEL_DB }),
    ...(process.env.SENTINEL_PRODUCTION === '1' && {
      production: {
        origin: process.env.SENTINEL_ORIGIN, bind: process.env.SENTINEL_BIND,
        key: readFileSync(process.env.SENTINEL_TLS_KEY), cert: readFileSync(process.env.SENTINEL_TLS_CERT),
        operatorDigest: process.env.SENTINEL_OPERATOR_DIGEST
      }
    })
  });
  console.log('API Sentinel is listening at ' + app.base);
  let closing = false;
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, async () => {
    if (closing) return;
    closing = true;
    const deadline = setTimeout(() => process.exit(1), 20_000);
    await app.close();
    clearTimeout(deadline);
  });
}
