import { createHash, randomUUID } from 'node:crypto';

const rules = {
  object: ['API1:2023', 'Object access anomaly', 75],
  'object-breadth': ['API1:2023', 'Unusual object access breadth', 56],
  credential: ['API2:2023', 'Authentication failure across accounts', 78],
  exposure: ['API3:2023', 'Sensitive response outside contract', 82],
  role: ['API5:2023', 'Function outside expected role', 72],
  flow: ['API6:2023', 'Sensitive flow anomaly', 61],
  sequence: ['API6:2023', 'Unexpected flow sequence', 46],
  upstream: ['API10:2023', 'Unsafe upstream response', 91]
};
const levels = ['observe', 'alert', 'challenge', 'rate-limit', 'block'];
const ordinal = action => levels.indexOf(action);
const MINUTE = 60_000;
const clearanceDigest = value => createHash('sha256').update(value).digest('hex');

export function inspect(value, allowedFields) {
  const tags = new Set();
  const unexpected = new Set();
  function walk(item, depth = 0, allowed = false, path = '') {
    if (!item || typeof item !== 'object' || depth > 12) return;
    for (const [key, val] of Object.entries(item)) {
      const array = Array.isArray(item);
      const field = array ? (path || '*') : path ? path + '.' + key : key;
      const inContract = allowed || allowedFields?.includes(field);
      if (typeof val === 'string' || typeof val === 'number') {
        const name = key.toLowerCase().replace(/[^a-z]/g, '');
        const data = String(val);
        const digits = data.replace(/\D/g, '').length;
        const add = tag => {
          tags.add(tag);
          if (allowedFields && !inContract) unexpected.add(tag);
        };
        if (/(aadhaar|uidai)/.test(name) || /^(?:[2-9]\d{3}[ -]?\d{4}[ -]?\d{4})$/.test(data)) add('aadhaar-like');
        if (/(^pan$|pannumber)/.test(name) || /^[A-Z]{5}\d{4}[A-Z]$/.test(data)) add('pan-like');
        if (/account(number|no)|bankaccount/.test(name)) add('account-number');
        if (/card(number|no)|^card$/.test(name) || /^\d[\d -]+\d$/.test(data) && digits >= 13 && digits <= 19) add('card-like');
      } else walk(val, depth + 1, inContract, field === '*' ? '' : field);
    }
  }
  walk(value);
  return { tags: [...tags].sort(), unexpected: [...unexpected].sort() };
}

export function createEngine(store, { enforce = true } = {}) {
  const scopeKey = (identity, route, release = 'default') => `${identity}|${release}|${route}`;
  function policy(identity, route, release, now = Date.now()) {
    const key = 'policy:' + scopeKey(identity, route, release);
    const state = store.get(key, null);
    return state && state.expires > now ? state : null;
  }
  function setPolicy(identity, route, release, action, now, ttl) {
    const key = 'policy:' + scopeKey(identity, route, release);
    const previous = policy(identity, route, release, now);
    const value = { id: randomUUID(), identity, route, release, action, expires: now + ttl, previous };
    store.set(key, value);
    return value;
  }
  function override(id, action, now = Date.now()) {
    const row = store.list('policy:').find(([, item]) => item.id === id && item.expires > now);
    if (!row || !['allow', 'rollback'].includes(action)) return false;
    const [key, item] = row;
    if (action === 'allow') {
      store.set(key, { ...item, id: randomUUID(), action: 'allow', expires: now + 5 * MINUTE, previous: item });
    } else if (item.previous?.expires > now) {
      store.set(key, { ...item.previous, previous: null });
    } else store.remove(key);
    store.log('audit', { at: now, action, identity: item.identity, route: item.route });
    return true;
  }
  function decide(identity, route, release, clearance, now = Date.now()) {
    const active = policy(identity, route, release, now);
    if (!active || active.action === 'allow') return 'observe';
    if (active.action === 'challenge' && clearance) {
      const grant = store.get('grant:' + active.id, null);
      if (typeof clearance === 'string' && grant === clearanceDigest(clearance)) {
        store.remove('grant:' + active.id);
        return 'observe';
      }
    }
    if (active.action === 'rate-limit') {
      const key = 'limit:' + active.id;
      const second = Math.floor(now / 1000);
      if (store.get(key, -1) !== second) {
        store.set(key, second);
        return 'observe';
      }
    }
    return active.action;
  }
  function grant(id, now = Date.now()) {
    const item = store.list('policy:').find(([, state]) => state.id === id && state.expires > now && state.action === 'challenge')?.[1];
    if (!item) return null;
    const pass = randomUUID();
    store.set('grant:' + item.id, clearanceDigest(pass));
    store.log('audit', { at: now, identity: item.identity, route: item.route, action: 'issued clearance' });
    return pass;
  }
  function learn(signal) {
    const { identity, route, release = 'default', at = Date.now(), object, loginAccount, source = identity } = signal;
    const endpointKey = 'model:' + scopeKey(identity, route, release);
    const endpointProfileKey = 'endpoint:' + release + '|' + route;
    const sessionKey = 'session:' + identity + '|' + release;
    const sourceKey = 'auth:' + source + '|' + route;
    const model = store.get(endpointKey, { count: 0, volume: 0, gap: 0, last: 0, objects: [], windows: [] });
    const profile = store.get(endpointProfileKey, { samples: 0, volume: 1 });
    const session = store.get(sessionKey, { last: '', at: 0, transitions: {}, starts: {} });
    const window = model.windows.filter(time => at - time < MINUTE);
    if (!window.length && model.windows.length && !model.windowFlagged) {
      const volume = model.windows.length;
      model.volume = model.volume ? model.volume * .85 + volume * .15 : volume;
      profile.volume = profile.volume * .9 + volume * .1;
      profile.samples++;
      store.set(endpointProfileKey, profile);
    }
    if (!window.length) model.windowFlagged = false;
    const previouslySeen = model.objects.includes(object);
    const recentObjects = (model.recentObjects ?? []).filter(entry => at - entry.at < MINUTE);
    const novelObjects = new Set(recentObjects.filter(entry => entry.novel).map(entry => entry.id));
    if (signal.watchObjectBreadth && object && signal.success) {
      if (!previouslySeen) novelObjects.add(object);
      recentObjects.push({ id: object, at, novel: novelObjects.has(object) });
      model.recentObjects = recentObjects.slice(-60);
    }
    const findings = [];
    function record(kind, evidence, bonus = 0) {
      const [owasp, title, score] = rules[kind];
      findings.push({ kind, owasp, title, score: Math.min(99, score + bonus), evidence, at, identity, route, release });
    }
    if (signal.watchObjectBreadth && signal.success && !signal.objectMismatch &&
        object && model.count >= 8 && novelObjects.size >= Math.max(4, Math.ceil(model.volume * 2))) {
      record('object-breadth', [`${novelObjects.size} distinct objects outside the recent identity baseline in one minute`]);
    }
    if (signal.objectMismatch) record('object', ['Service reported an object ownership mismatch', previouslySeen ? 'Object seen in baseline' : 'Object outside learned history'], window.length > 2 ? 13 : 0);
    if (signal.roleMismatch) record('role', ['Identity role differs from the configured function roles']);
    if (signal.upstreamInvalid) record('upstream', ['Trusted adapter reported a third-party response schema violation']);
    if (signal.exposure) record('exposure', ['Sensitive field outside configured response contract', ...signal.exposure]);
    if (signal.authFailed && loginAccount) {
      const attempts = store.get(sourceKey, []).filter(item => at - item.at < MINUTE);
      attempts.push({ account: loginAccount, at });
      store.set(sourceKey, attempts.slice(-60));
      const unique = new Set(attempts.map(item => item.account)).size;
      if (unique >= 4) record('credential', [`${unique} distinct accounts with failed sign-ins in one minute`], unique >= 7 ? 13 : 0);
    }
    const predecessor = at - session.at < 5 * MINUTE ? session.last : '';
    const transition = predecessor + ' → ' + route;
    if (signal.flow && signal.success) {
      const count = window.length + 1;
      const expected = Math.max(4, Math.ceil((model.volume || (profile.samples >= 3 ? profile.volume : 1)) * 2.5));
      const tight = model.gap > 0 && at - model.last < model.gap / 3;
      if (count > expected && (tight || count >= expected + 2)) {
        record('flow', [`${count} calls in one minute, expected up to ${expected}`, tight ? 'Interarrival time below learned cadence' : 'Sustained elevated volume'], count >= expected + 4 ? 23 : 8);
      }
      if ((session.starts[route] ?? 0) >= 4 && (session.transitions[transition] ?? 0) === 0) {
        record('sequence', ['Preceding route was absent from learned transitions'], findings.length ? 23 : 0);
      }
    }
    for (const finding of findings) store.log('finding', finding);
    if (findings.length && enforce) {
      const actionable = findings.filter(finding => finding.kind !== 'object-breadth');
      const score = Math.max(0, ...actionable.map(finding => finding.score)) + (actionable.length > 1 ? 8 : 0);
      const action = score >= 90 ? 'block' : score >= 80 ? 'rate-limit' : score >= 65 ? 'challenge' : 'alert';
      const active = policy(identity, route, release, at);
      if (active?.action !== 'allow' && (!active || ordinal(action) > ordinal(active.action)) && action !== 'alert') {
        const value = setPolicy(identity, route, release, action, at, action === 'block' ? 2 * MINUTE : MINUTE);
        store.log('audit', { at, action: value.action, identity, route, expires: value.expires });
      }
    }
    model.windows = [...window, at].slice(-60);
    if (findings.length || !signal.success) model.windowFlagged = true;
    if (signal.success && !findings.length) {
      const gap = model.last ? Math.min(10 * MINUTE, at - model.last) : 0;
      model.gap = model.gap && gap ? model.gap * .85 + gap * .15 : gap || model.gap;
      model.last = at;
      model.count++;
      if (object && !previouslySeen) model.objects = [...model.objects.slice(-39), object];
      session.at = at;
      session.last = route;
      session.starts[route] = (session.starts[route] ?? 0) + 1;
      session.transitions[transition] = (session.transitions[transition] ?? 0) + 1;
      if (Object.keys(session.transitions).length > 100) delete session.transitions[Object.keys(session.transitions)[0]];
      if (Object.keys(session.starts).length > 100) delete session.starts[Object.keys(session.starts)[0]];
      store.set(sessionKey, session);
    }
    store.set(endpointKey, model);
    return findings;
  }
  return { policy, override, grant, decide, learn };
}
