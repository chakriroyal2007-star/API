import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createEngine } from './engine.js';
import { Store } from './store.js';
import { canonical, discover, reconcile } from './discovery.js';

export function evaluate() {
  const store = new Store();
  const engine = createEngine(store, { enforce: false });
  const at = Date.UTC(2026, 0, 1);
  const member = 'synthetic-member';
  const route = name => 'inbound GET /api/v2/' + name;
  const scenarios = [
    { expected: 'object', events: [{ route: route('accounts/{}'), object: 'sample-object', objectMismatch: true }] },
    { expected: 'role', events: [{ route: route('admin'), roleMismatch: true }] },
    { expected: 'exposure', events: [{ route: route('profile'), exposure: ['pan-like'], success: true }] },
    { expected: 'upstream', events: [{ route: route('shipping'), upstreamInvalid: true }] },
    { expected: 'credential', events: Array.from({ length: 4 }, (_, i) => ({ route: route('login'), source: 'synthetic-source', authFailed: true, loginAccount: 'sample-' + i })) },
    {
      expected: 'flow', events: Array.from({ length: 8 }, (_, i) => ({ route: route('otp'), at: at + i * 100, flow: true, success: true }))
    },
    {
      expected: 'sequence', events: [
        ...Array.from({ length: 4 }, (_, i) => [
          { route: route('cart'), at: at + i * 90_000, success: true },
          { route: route('checkout'), at: at + i * 90_000 + 1000, flow: true, success: true }
        ]).flat(),
        { route: route('catalog'), at: at + 400_000, success: true },
        { route: route('checkout'), at: at + 401_000, flow: true, success: true }
      ]
    }
  ];
  const benign = [
    { route: route('accounts/{}'), object: 'owned-object', success: true },
    { route: route('catalog'), success: true },
    { route: route('checkout'), success: true, flow: true },
    { route: route('checkout'), success: true, flow: true, at: at + 90_000 }
  ];
  function run(events, identity) {
    return events.flatMap((event, index) => engine.learn({ identity, at: at + index * 1000, ...event }));
  }
  const cases = scenarios.map(({ expected, events }) => {
    const findings = run(events, member + '-' + expected);
    return { expected, detected: findings.some(item => item.kind === expected), findings };
  });
  const benignFlagged = benign.filter((event, index) =>
    engine.learn({ identity: 'synthetic-benign', at: at + index * 1000, ...event }).length > 0
  ).length;
  const { entries: staticEntries } = discover(fileURLToPath(new URL('../estate', import.meta.url)));
  const paths = ['/api/v1/accounts/:id', '/api/v2/export'];
  const routes = reconcile([...staticEntries, ...paths.map(path => ({ method: 'GET', path, source: 'traffic' }))]);
  const discovered = paths.filter(path => routes.some(route => route.path === path && route.labels.includes(path.includes('/v1/') ? 'zombie' : 'shadow'))).length;
  store.db.close();
  return {
    scope: 'Synthetic telemetry and bundled estate',
    recall: { discovered, expected: paths.length, detected: cases.filter(item => item.detected).length, scenarios: cases.length },
    benign: { flagged: benignFlagged, total: benign.length }, cases
  };
}
const categories = new Set(['object', 'object-breadth', 'role', 'exposure', 'upstream', 'credential', 'flow', 'sequence']);
const routeFormat = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\/(?:[a-z][a-z0-9_-]*|\{\})(?:\/(?:[a-z][a-z0-9_-]*|\{\}))*\/?)$/;
const tags = new Set(['aadhaar-like', 'pan-like', 'account-number', 'card-like']);
const eventKeys = new Set([
  'at', 'identity', 'route', 'release', 'source', 'object', 'loginAccount',
  'success', 'flow', 'watchObjectBreadth', 'objectMismatch', 'roleMismatch', 'upstreamInvalid', 'authFailed', 'exposure'
]);
function validate(event, previous) {
  const alias = value => typeof value === 'string' && /^s-[a-z0-9-]{1,60}$/.test(value);
  if (!event || Object.keys(event).some(name => !eventKeys.has(name)) ||
      !Number.isSafeInteger(event.at) || event.at < previous || !alias(event.identity) ||
      typeof event.route !== 'string' || !routeFormat.test(event.route) ||
      event.route.length > 200) throw new Error('Invalid telemetry event');
  for (const name of ['release', 'source', 'object', 'loginAccount']) {
    if (event[name] !== undefined && !alias(event[name])) throw new Error('Expected a synthetic alias');
  }
  for (const name of ['success', 'flow', 'watchObjectBreadth', 'objectMismatch', 'roleMismatch', 'upstreamInvalid', 'authFailed']) {
    if (event[name] !== undefined && typeof event[name] !== 'boolean') throw new Error('Expected a boolean signal');
  }
  if (event.exposure !== undefined &&
      (!Array.isArray(event.exposure) || !event.exposure.length || event.exposure.some(value => !tags.has(value)))) {
    throw new Error('Invalid exposure categories');
  }
}

export function evaluateInventory(estate, inventory) {
  if (!Array.isArray(inventory?.observations) || !Array.isArray(inventory?.expected)) {
    throw new Error('Inventory scoring requires observations and expected arrays');
  }
  function parseRoute(value) {
    const parts = typeof value === 'string' && value.length <= 200 && routeFormat.exec(value);
    if (!parts) throw new Error('Expected a sanitized method and route template');
    return { method: parts[1], path: canonical(parts[2]) };
  }
  const { entries, errors } = discover(estate);
  const observations = inventory.observations.map(value => ({
    ...parseRoute(value), source: 'traffic', file: 'Labeled replay'
  }));
  const routes = reconcile([...entries, ...observations]);
  const targets = new Set(['shadow', 'zombie']);
  const expected = new Set(inventory.expected.map(item => {
    if (!targets.has(item?.label)) throw new Error('Expected a shadow or zombie label');
    const { method, path } = parseRoute(item.route);
    return `${item.label} ${method} ${path}`;
  }));
  const actual = new Set(routes.flatMap(route => route.labels
    .filter(label => targets.has(label))
    .map(label => `${label} ${route.method} ${route.pattern}`)));
  const missing = [...expected].filter(item => !actual.has(item)).sort();
  const unexpected = [...actual].filter(item => !expected.has(item)).sort();
  const found = expected.size - missing.length;
  return {
    expected: expected.size, found, recall: expected.size ? found / expected.size : null,
    precision: actual.size ? found / actual.size : null, missing, unexpected,
    routes: routes.length, unreadableFiles: errors
  };
}

export function evaluateCorpus(corpus, estate) {
  if (!Array.isArray(corpus?.cases) || !corpus.cases.length) throw new Error('Provide a nonempty cases array');
  const cases = corpus.cases.map(({ expected, events }, index) => {
    if (!Array.isArray(expected) || expected.some(kind => !categories.has(kind)) ||
        !Array.isArray(events) || !events.length) throw new Error('Invalid corpus case');
    const store = new Store();
    try {
      const engine = createEngine(store, { enforce: false });
      let previous = 0;
      const findings = events.flatMap(event => {
        validate(event, previous);
        previous = event.at;
        return engine.learn(event).map(({ kind, owasp, score, evidence }) => ({ kind, owasp, score, evidence }));
      });
      const actual = [...new Set(findings.map(item => item.kind))];
      const truth = [...new Set(expected)];
      const missing = truth.filter(kind => !actual.includes(kind));
      const unexpected = actual.filter(kind => !truth.includes(kind));
      return { index, expected: truth, actual, missing, unexpected, findings };
    } finally {
      store.db.close();
    }
  });
  const expected = cases.reduce((total, item) => total + item.expected.length, 0);
  const missing = cases.reduce((total, item) => total + item.missing.length, 0);
  const unexpected = cases.reduce((total, item) => total + item.unexpected.length, 0);
  const benign = cases.filter(item => !item.expected.length);
  return {
    ...(corpus.inventory && { inventory: evaluateInventory(estate ?? fileURLToPath(new URL('../estate', import.meta.url)), corpus.inventory) }),
    cases,
    summary: {
      expected, detected: expected - missing, unexpected,
      recall: expected ? (expected - missing) / expected : null,
      precision: expected - missing + unexpected ? (expected - missing) / (expected - missing + unexpected) : null,
      benign: benign.length, benignFlagged: benign.filter(item => item.actual.length).length
    }
  };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const file = process.argv[2];
    const report = file
      ? evaluateCorpus(JSON.parse(readFileSync(file, 'utf8')), process.argv[3])
      : evaluate();
    console.log(JSON.stringify(report, null, 2));
  } catch (error) {
    console.error(error instanceof SyntaxError ? 'Invalid corpus JSON' : error.message);
    process.exitCode = 1;
  }
}
