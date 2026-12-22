import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHmac } from 'node:crypto';
import { Store } from '../src/store.js';
import { createEngine, inspect } from '../src/engine.js';
import { evaluate } from '../src/evaluate.js';
import { start } from '../src/server.js';

test('bundled evaluation covers discovery, risk categories, and benign signals', () => {
  const result = evaluate();
  assert.deepEqual(result.recall, { discovered: 2, expected: 2, detected: 7, scenarios: 7 });
  assert.deepEqual(result.benign, { flagged: 0, total: 4 });
  assert.deepEqual(inspect({ accountNumber: 'EXAMPLE', nested: { pan: 'SYNTHETIC' } }).tags, ['account-number', 'pan-like']);
});

test('scoped policies support one-time clearance, expiry, escalation, rate limits, and rollback', () => {
  const store = new Store();
  const engine = createEngine(store);
  const at = 1_000_000;
  const identity = 'subject';
  const route = 'inbound GET /synthetic';
  const make = extra => engine.learn({ at, identity, route, ...extra });
  make({ objectMismatch: true });
  const active = () => engine.policy(identity, route, 'default', at);
  const action = (clearance, now = at) => engine.decide(identity, route, 'default', clearance, now);
  assert.equal(action(), 'challenge');
  assert.equal(engine.decide('another-subject', route, 'default', undefined, at), 'observe');
  assert.equal(engine.decide(identity, route, 'new-release', undefined, at), 'observe');
  const pass = engine.grant(active().id, at);
  assert.equal(action(pass), 'observe');
  assert.equal(action(pass), 'challenge');
  make({ exposure: ['pan-like'] });
  assert.equal(action(), 'observe');
  assert.equal(action(), 'rate-limit');
  make({ upstreamInvalid: true });
  assert.equal(action(), 'block');
  assert.equal(engine.override(active().id, 'allow', at), true);
  assert.equal(action(), 'observe');
  assert.equal(engine.override(active().id, 'rollback', at), true);
  assert.equal(action(), 'block');
  assert.equal(action(undefined, at + 120_000), 'observe');
  store.db.close();
});

test('local console and inline gateway reconcile real responses, enforce a policy, and restore access', async t => {
  const root = mkdtempSync(join(tmpdir(), 'sentinel-test-'));
  const file = join(root, 'telemetry.sqlite');
  const app = await start({ port: 0, file });
  t.after(async () => {
    await app.close();
    rmSync(root, { recursive: true, force: true });
  });

  const welcome = await fetch(app.base);
  assert.equal(welcome.headers.get('set-cookie'), null);
  assert.match(await welcome.text(), /href="\/console"/);
  const publicEvidence = await fetch(app.base + '/evidence');
  assert.equal(publicEvidence.status, 200);
  assert.match(await publicEvidence.text(), /Download bundled scorecard/);
  const scorecard = await (await fetch(app.base + '/evidence/bundled-evaluation.json')).json();
  assert.equal(scorecard.scope, 'Synthetic telemetry and bundled estate');
  assert.equal(scorecard.recall.detected, 7);
  const page = await fetch(app.base + '/console');
  assert.equal(page.status, 200);
  assert.match(await page.text(), /API Sentinel/);
  const cookie = page.headers.get('set-cookie').split(';')[0];
  const consoleApi = async (path, body) => {
    const response = await fetch(app.base + '/console/' + path, {
      headers: { cookie, origin: app.base, 'content-type': 'application/json' },
      ...(body && { method: 'POST', body: JSON.stringify(body) })
    });
    assert.equal(response.status, 200);
    return response.json();
  };

  assert.equal((await fetch(app.base + '/console/state')).status, 403);
  assert.equal((await fetch(app.base + '/console/evidence')).status, 403);
  const project = await fetch(app.base + '/project');
  assert.match(await project.text(), /Local validation/);
  assert.deepEqual(await (await fetch(app.base + '/project-info.json')).json(), {});
  const example = await (await fetch(app.base + '/corpus-format.json')).json();
  assert.equal(example.cases.length, 1);
  assert.deepEqual((await consoleApi('rescan', {})).errors, []);
  assert.deepEqual((await consoleApi('demo', {})).statuses, [200, 200, 200, 200, 200]);
  let state = await consoleApi('state');
  assert.ok(state.routes.some(item => item.path === '/api/v2/export' && item.labels.includes('shadow')));
  assert.ok(state.routes.some(item => item.path === '/api/v2/export' && item.firstSeen > 0 && item.lastSeen >= item.firstSeen));
  assert.ok(state.routes.some(item => item.path === '/api/v1/accounts/:id' && item.labels.includes('zombie')));
  assert.ok(state.routes.some(item => item.sources.includes('serverless')));
  assert.ok(state.routes.some(item => item.sources.includes('ingress')));
  assert.ok(state.routes.some(item => item.sources.includes('apk') && item.labels.includes('outbound')));
  assert.ok(state.routes.some(item => item.sensitivity.response.includes('account-number')));
  assert.equal(state.decisions.length, 5);
  assert.deepEqual(state.findings.filter(item => item.owasp === 'API9:2023').map(item => item.kind), ['zombie', 'shadow']);
  assert.ok(state.p95 >= 0);
  const evidence = await fetch(app.base + '/console/evidence', { headers: { cookie } });
  assert.match(evidence.headers.get('content-disposition'), /attachment/);
  const exported = await evidence.json();
  assert.equal(exported.scope, 'Bundled estate');
  assert.equal(exported.schemaVersion, 1);
  assert.equal(exported.decisions.length, 5);
  const corpus = {
    inventory: {
      observations: ['GET /api/v2/export'],
      expected: [{ route: 'GET /api/v2/export', label: 'shadow' }]
    },
    cases: [
      { expected: [], events: [{ at: 1_000, identity: 's-evaluation-subject', route: 'GET /api/v2/export', success: true }] }
    ]
  };
  const result = await consoleApi('evaluation', corpus);
  assert.equal(result.scope, 'Operator-supplied labeled corpus');
  assert.equal(result.inventory.recall, 1);
  assert.equal(result.summary.benignFlagged, 0);
  assert.equal(JSON.stringify(result).includes('s-evaluation-subject'), false);
  assert.equal((await fetch(app.base + '/console/evaluation', {
    method: 'POST', headers: { cookie, origin: app.base, 'content-type': 'application/json' },
    body: JSON.stringify({ cases: [] })
  })).status, 400);

  const writer = new Store(file);
  const identity = createHmac('sha256', writer.get('app:salt')).update('127.0.0.1').digest('hex').slice(0, 24);
  createEngine(writer).learn({ identity, route: 'inbound GET /api/v2/catalog', upstreamInvalid: true });
  writer.db.close();
  assert.equal((await fetch(app.base + '/api/v2/catalog')).status, 403);
  state = await consoleApi('state');
  assert.equal(state.decisions[0].action, 'block');
  assert.equal(state.findings[0].owasp, 'API10:2023');
  await consoleApi('policy', { id: state.actions[0].id, action: 'rollback' });
  assert.equal((await fetch(app.base + '/api/v2/catalog')).status, 200);
  assert.equal((await fetch(app.base + '/api/v2/nonexistent')).status, 404);
  assert.equal((await consoleApi('state')).routes.some(item => item.path.includes('nonexistent')), false);
});

test('labeled evaluation reports missed detections and unexpected findings independently', async () => {
  const { evaluateCorpus } = await import('../src/evaluate.js');
  const event = { at: 1000, identity: 's-client-a', route: 'GET /accounts/{}' };
  const corpus = { cases: [
    { expected: ['object', 'role'], events: [{ ...event, objectMismatch: true }] },
    { expected: [], events: [{ ...event, objectMismatch: true }] },
    { expected: [], events: [{ ...event, success: true }] }
  ] };
  assert.deepEqual(evaluateCorpus(corpus).summary, {
    expected: 2, detected: 1, unexpected: 1, recall: .5, precision: .5, benign: 2, benignFlagged: 1
  });
  assert.throws(() => evaluateCorpus({ cases: [
    { expected: [], events: [{ ...event, authorization: 'sample-value' }] }
  ] }), /Invalid telemetry event/);
});

test('gateway protects a separately started local service and honors observe-only mode', async t => {
  const { createServer } = await import('node:http');
  const { createHash } = await import('node:crypto');
  const { writeFileSync } = await import('node:fs');
  const root = mkdtempSync(join(tmpdir(), 'sentinel-external-'));
  const file = join(root, 'telemetry.sqlite');
  const identityFile = join(root, 'identities.json');
  const token = 'test-fixture-token';
  const upstream = createServer((req, res) => {
    assert.equal(req.headers.authorization, 'Bearer ' + token);
    assert.equal(req.headers['x-sentinel-service'], 'fixture-adapter');
    res.writeHead(200, {
      'content-type': 'application/json',
      'x-sentinel-signal': 'upstream-invalid'
    });
    res.end(JSON.stringify({ items: [] }));
  });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise(resolve => upstream.close(resolve));
    rmSync(root, { recursive: true, force: true });
  });
  await assert.rejects(start({ port: 0, file, upstream: 'http://example.invalid:8081' }), /127.0.0.1/);
  writeFileSync(identityFile, JSON.stringify([
    { tokenDigest: createHash('sha256').update(token).digest('hex'), subject: 'test-client', role: 'member' }
  ]));
  const settings = {
    port: 0, file, upstream: 'http://127.0.0.1:' + upstream.address().port,
    identityFile, adapterSecret: 'fixture-adapter'
  };
  function request(app) {
    return fetch(app.base + '/api/v2/catalog', { headers: { authorization: 'Bearer ' + token } });
  }
  const active = await start(settings);
  try {
    const initial = await request(active);
    assert.equal(initial.status, 200);
    assert.equal(initial.headers.get('x-sentinel-signal'), null);
    assert.equal((await request(active)).status, 403);
  } finally {
    await active.close();
  }
  const observe = await start({ ...settings, enforce: false });
  try {
    assert.equal((await request(observe)).status, 200);
  } finally {
    await observe.close();
  }
});

test('production TLS console requires an operator session and rejects cross-origin changes', async () => {
  const { execFileSync } = await import('node:child_process');
  const { request } = await import('node:https');
  const { readFileSync } = await import('node:fs');
  const { createHash } = await import('node:crypto');
  const root = mkdtempSync(join(tmpdir(), 'sentinel-tls-'));
  try {
    const certPath = join(root, 'cert.pem');
    const keyPath = join(root, 'key.pem');
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=sentinel.test', '-keyout', keyPath, '-out', certPath
    ], { stdio: 'ignore' });
    const cert = readFileSync(certPath);
    const key = readFileSync(keyPath);
    const operatorKey = 'integration-fixture-operator-key';
    const origin = 'https://sentinel.test';
    const app = await start({
      port: 0, file: join(root, 'sentinel.sqlite'), upstream: 'https://upstream.test',
      production: { origin, key, cert, operatorDigest: createHash('sha256').update(operatorKey).digest('hex') }
    });
    try {
      const get = (path, { data, headers = {} } = {}) => new Promise((resolve, reject) => {
        const req = request({
          host: '127.0.0.1', port: app.port, servername: 'sentinel.test', ca: cert,
          path, method: data ? 'POST' : 'GET',
          headers: { host: 'sentinel.test', 'content-type': 'application/json', ...headers }
        }, res => {
          res.resume();
          res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
        });
        req.on('error', reject);
        req.end(data ? JSON.stringify(data) : undefined);
      });
      assert.equal((await get('/healthz')).status, 200);
      assert.equal((await get('/readyz')).status, 200);
      assert.equal((await get('/')).headers['set-cookie'], undefined);
      assert.equal((await get('/console/state')).status, 401);
      assert.equal((await get('/console/session', { data: { key: operatorKey } })).status, 403);
      assert.equal((await get('/console/session', { data: { key: 'incorrect' }, headers: { origin } })).status, 401);
      const session = await get('/console/session', { data: { key: operatorKey }, headers: { origin } });
      assert.equal(session.status, 200);
      assert.match(session.headers['set-cookie'][0], /; HttpOnly; Secure; SameSite=Strict;/);
      const cookie = session.headers['set-cookie'][0].split(';')[0];
      assert.equal((await get('/console/state', { headers: { cookie } })).status, 200);
      assert.equal((await get('/console/logout', { data: {}, headers: { origin, cookie } })).status, 200);
      assert.equal((await get('/console/state', { headers: { cookie } })).status, 401);
    } finally {
      await app.close();
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('OAuth introspection requires active tokens for the configured audience and issuer', async () => {
  const { tokenIntrospector } = await import('../src/identity.js');
  const settings = {
    endpoint: 'https://identity.test/oauth/introspect', clientId: 'gateway',
    clientSecret: 'sample-secret', audience: 'orders-api', issuer: 'https://identity.test'
  };
  let claims = {
    active: true, aud: ['orders-api'], iss: 'https://identity.test', sub: 'account-1',
    exp: Math.floor(Date.now() / 1000) + 300, roles: ['member']
  };
  let calls = 0;
  const identify = tokenIntrospector(settings, value => value, async (url, options) => {
    calls++;
    assert.equal(url.href, settings.endpoint);
    assert.equal(options.method, 'POST');
    assert.equal(options.redirect, 'error');
    assert.equal(options.headers.authorization, 'Basic ' + Buffer.from('gateway:sample-secret').toString('base64'));
    assert.equal(options.body.get('token'), 'sample-access-token');
    return Response.json(claims);
  });
  assert.equal(await identify(undefined), null);
  assert.equal(calls, 0);
  const value = await identify('Bearer sample-access-token');
  assert.deepEqual(value.roles, ['member']);
  const valid = claims;
  for (const change of [{ active: false }, { aud: 'other' }, { iss: 'other' }, { exp: 0 }, { sub: '' }]) {
    claims = { ...valid, ...change };
    assert.equal(await identify('Bearer sample-access-token'), null);
  }
});

test('inventory scoring reconciles templates and reports false positives and misses', async () => {
  const { evaluateInventory } = await import('../src/evaluate.js');
  const estate = new URL('../estate', import.meta.url).pathname;
  const result = evaluateInventory(estate, {
    observations: ['GET /api/v1/accounts/{}', 'GET /api/v2/export'],
    expected: [{ route: 'GET /api/v1/accounts/{}', label: 'zombie' }, { route: 'GET /api/v2/reports', label: 'shadow' }]
  });
  assert.equal(result.recall, .5);
  assert.equal(result.precision, .5);
  assert.deepEqual(result.missing, ['shadow GET /api/v2/reports']);
  assert.deepEqual(result.unexpected, ['shadow GET /api/v2/export']);
  assert.deepEqual(result.unreadableFiles, []);
});

test('inline response policy forwards allowed data, suppresses unexpected sensitive data, and logs evidence', async () => {
  const { createServer } = await import('node:http');
  const { writeFileSync } = await import('node:fs');
  const root = mkdtempSync(join(tmpdir(), 'sentinel-response-policy-'));
  let fixture = { customer: { accountNumber: 'SYNTHETIC' }, extra: 'receipt' };
  const upstream = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(fixture));
  });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  try {
    writeFileSync(join(root, 'gateway.json'), JSON.stringify({
      routes: [{
        method: 'GET', path: '/receipts/current', protectResponse: true,
        responseFields: ['customer.accountNumber']
      }]
    }));
    const app = await start({ port: 0, file: ':memory:', estate: root,
      upstream: 'http://127.0.0.1:' + upstream.address().port, apiPrefixes: ['/receipts']
    });
    try {
      assert.equal((await fetch(app.base + '/receipts/current')).status, 200);
      fixture = { customer: { accountNumber: 'SYNTHETIC', pan: 'FIXTURE-CATEGORY' } };
      const suppressed = await fetch(app.base + '/receipts/current');
      assert.equal(suppressed.status, 502);
      assert.equal((await suppressed.text()).includes('FIXTURE-CATEGORY'), false);
      const session = await fetch(app.base + '/console');
      const cookie = session.headers.get('set-cookie').split(';')[0];
      await session.arrayBuffer();
      const consoleState = await (await fetch(app.base + '/console/state', { headers: { cookie } })).json();
      assert.equal(consoleState.decisions[0].action, 'block-response');
      assert.deepEqual(consoleState.findings[0].evidence.slice(1), ['pan-like']);
      assert.equal(JSON.stringify(consoleState).includes('FIXTURE-CATEGORY'), false);
      const rejected = await fetch(app.base + '/receipts/current', { method: 'POST', body: 'a'.repeat(256 * 1024 + 1) });
      assert.equal(rejected.status, 413);
      const current = await (await fetch(app.base + '/console/state', { headers: { cookie } })).json();
      assert.equal(current.decisions[0].action, 'body-rejected');
    } finally {
      await app.close();
    }
  } finally {
    await new Promise(resolve => upstream.close(resolve));
    rmSync(root, { recursive: true, force: true });
  }
});

test('discovery joins OpenAPI server prefixes and preserves exact ingress and literal routes', async () => {
  const { discover, reconcile, matchRoute } = await import('../src/discovery.js');
  const { writeFileSync } = await import('node:fs');
  const root = mkdtempSync(join(tmpdir(), 'sentinel-routes-'));
  try {
    writeFileSync(join(root, 'openapi.json'), JSON.stringify({
      openapi: '3.1.0', servers: [{ url: '/services/{version}', variables: { version: { default: 'v2' } } }],
      paths: { '/reports/2026': { get: { 'x-owner': 'Reporting' } } }
    }));
    writeFileSync(join(root, 'ingress.json'), JSON.stringify({
      kind: 'Ingress', spec: { rules: [{ http: { paths: [
        { path: '/services/v2', pathType: 'Exact', backend: { service: { name: 'index' } } }
      ] } }] }
    }));
    const { entries, errors } = discover(root);
    assert.deepEqual(errors, []);
    const routes = reconcile(entries);
    const route = matchRoute(routes, 'GET', '/services/v2/reports/2026');
    assert.equal(route.owner, 'Reporting');
    assert.equal(route.dependency, undefined);
    assert.equal(matchRoute(routes, 'GET', '/services/v2/reports/2027'), undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('object breadth is learned per identity and release and remains alert-only', () => {
  const storage = new Store();
  try {
    const engine = createEngine(storage);
    const identity = 's-test-identity';
    const route = 'inbound GET /api/accounts/{}';
    const event = { identity, route, watchObjectBreadth: true, success: true };
    const at = 1_000_000;
    for (let step = 0; step < 8; step++) {
      assert.deepEqual(engine.learn({ ...event, at: at + 90_000 * step, object: 's-known-object' }), []);
    }
    const base = at + 90_000 * 8;
    for (let step = 0; step < 3; step++) {
      assert.deepEqual(engine.learn({ ...event, at: base + step, object: 's-new-' + step }), []);
    }
    const findings = engine.learn({ ...event, at: base + 3, object: 's-new-3' });
    assert.equal(findings[0].kind, 'object-breadth');
    assert.equal(engine.policy(identity, route, 'default', base + 3), null);
    assert.deepEqual(engine.learn({ ...event, at: base + 4, release: 'new', object: 's-new-4' }), []);
  } finally {
    storage.db.close();
  }
});
