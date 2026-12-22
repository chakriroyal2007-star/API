import { readFileSync, readdirSync } from 'node:fs';
import { join, relative, extname } from 'node:path';
import { execFileSync } from 'node:child_process';

const methods = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|ANY)$/i;
export function routePath(path) {
  return ('/' + path.split('?')[0]).replace(/\/+/g, '/').replace(/\/$/, '') || '/';
}
export function canonical(path) {
  return routePath(path).split('/').map(segment => {
    if (/^(?:\{[^}]+\}|:[\w]+|<[^>]+>)$/.test(segment)) return '{}';
    return segment;
  }).join('/');
}
function specificity(path) {
  return path.split('/').filter(segment => segment && segment !== '{}').length;
}
export function discover(root) {
  const entries = [];
  const errors = [];
  function read(path) {
    const file = relative(root, path);
    const ext = extname(path);
    const count = entries.length;
    function add(method, route, source, metadata = {}) {
      if (methods.test(method) && typeof route === 'string' && route.startsWith('/')) {
        entries.push({ method: method.toUpperCase(), path: routePath(route), source, file, ...metadata });
      }
    }
    const addUrl = (method, value, source) => {
      const url = new URL(value);
      add(method, url.pathname, source, { outbound: true, dependency: url.hostname });
    };
    try {
      if (ext === '.apk') {
        const members = execFileSync('unzip', ['-Z1', path], { maxBuffer: 1024 * 1024 }).toString().split('\n');
        for (const member of members.filter(name => /^(classes\d*\.dex|assets\/[\w./-]+\.(json|txt))$/.test(name))) {
          const contents = execFileSync('unzip', ['-p', path, member], { maxBuffer: 8 * 1024 * 1024 }).toString();
          for (const [url] of contents.matchAll(/https?:\/\/[\w.-]+(?::\d+)?\/[\w/{}.-]+/g)) addUrl('ANY', url, 'apk');
        }
      } else if (/^\.(json|ya?ml)$/.test(ext)) {
        const contents = readFileSync(path, 'utf8');
        const doc = ext === '.json' ? JSON.parse(contents) : JSON.parse(execFileSync('ruby', [
          '-ryaml', '-rjson', '-e', 'puts JSON.generate(STDIN.read.split(/^---\\s*$/).reject { |s| s.strip.empty? }.map { |s| YAML.safe_load(s, aliases: false) })'
        ], { input: contents, maxBuffer: 4 * 1024 * 1024 }));
        for (const item of (Array.isArray(doc) ? doc : [doc])) {
          if (!item || typeof item !== 'object') continue;
          if (item.openapi || item.swagger) {
            for (const [route, operations] of Object.entries(item.paths ?? {})) {
              for (const [method, op] of Object.entries(operations)) {
                if (!methods.test(method)) continue;
                const security = op?.security ?? item.security;
                const servers = op?.servers ?? operations?.servers ?? item.servers;
                const prefixes = Array.isArray(servers) && servers.length ? servers.map(server => {
                  const substituted = server.url.replace(/\{([^}]+)\}/g, (_, name) => server.variables?.[name]?.default ?? '');
                  return new URL(substituted, 'https://inventory.invalid').pathname;
                }) : [item.basePath ?? '/'];
                for (const prefix of new Set(prefixes)) add(method, routePath(prefix + '/' + route), 'openapi', {
                  owner: op?.['x-owner'] ?? item.info?.['x-owner'],
                  auth: Array.isArray(security) ? security.map(entry => Object.keys(entry).join('+') || 'None').join(' or ') || 'None' : undefined,
                  deprecated: op?.deprecated,
                  retired: op?.['x-retired'],
                  release: op?.['x-release'],
                  exposure: op?.['x-exposure']
                });
              }
            }
          }
          for (const route of item.routes ?? []) {
            if (route.protectResponse && (!Array.isArray(route.responseFields) || route.responseFields.some(field => typeof field !== 'string' || !field))) {
              throw new Error('A protected response requires a responseFields array');
            }
            for (const method of route.methods ?? [route.method ?? 'ANY']) add(method, route.path, 'gateway', {
              owner: route.owner, auth: route.auth, exposure: route.exposure, retired: route.retired,
              deprecated: route.deprecated, flow: route.flow, watchObjectBreadth: route.watchObjectBreadth, roles: route.roles, responseFields: route.responseFields,
              release: route.release, protectResponse: route.protectResponse, requireIdentity: route.requireIdentity, dependency: route.upstream
            });
          }
          if (item.kind === 'Ingress') {
            for (const rule of item.spec?.rules ?? []) for (const entry of rule.http?.paths ?? []) {
              const annotations = item.metadata?.annotations;
              add('ANY', entry.path, 'ingress', {
                dependency: entry.backend?.service?.name ?? entry.backend?.serviceName,
                exposure: annotations?.['sentinel/exposure'], owner: annotations?.['sentinel/owner'],
                auth: annotations?.['sentinel/auth'], exact: entry.pathType === 'Exact'
              });
            }
          }
          for (const fn of Object.values(item.functions ?? {})) for (const event of fn.events ?? []) {
            const http = event.httpApi ?? event.http;
            if (typeof http === 'string') {
              const [method, route] = http.split(/\s+/);
              add(method, route, 'serverless');
            } else if (http) add(http.method ?? 'ANY', http.path, 'serverless');
          }
          for (const entry of item.outbound ?? []) addUrl(entry.method ?? 'ANY', entry.url, 'outbound');
        }
      } else if (/^\.(js|ts|py|go|mjs)$/.test(ext)) {
        const contents = readFileSync(path, 'utf8');
        for (const match of contents.matchAll(/\b(?:app|router|server)\.(get|post|put|patch|delete|head|options)\s*\(\s*['"`]([^'"`]+)['"`]/gi)) add(match[1], match[2], 'code');
        for (const match of contents.matchAll(/\bHandleFunc\(\s*"([A-Z]+) ([^"]+)"/g)) add(match[1], match[2], 'code');
      }
    } catch {
      entries.length = count;
      errors.push(file);
    }
  }
  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      if (entry.isFile()) read(path);
    }
  }
  walk(root);
  return { entries, errors };
}

export function reconcile(entries) {
  const routes = new Map();
  const ordered = [...entries].sort((a, b) => Number(a.method === 'ANY') - Number(b.method === 'ANY'));
  for (const entry of ordered) {
    const pattern = canonical(entry.path);
    const scope = entry.outbound ? `outbound:${entry.dependency}` : 'inbound';
    const key = `${scope} ${entry.method} ${pattern}`;
    const prefix = entry.source === 'ingress' && !entry.exact;
    const matches = entry.method === 'ANY' ? [...routes.values()].filter(route =>
      route.scope === scope && (route.pattern === pattern || (prefix && (pattern === '/' || route.pattern.startsWith(pattern + '/'))))
    ) : [];
    if (!matches.length) {
      if (!routes.has(key)) routes.set(key, { key, scope, pattern, path: entry.path, method: entry.method, evidence: [] });
      matches.push(routes.get(key));
    }
    for (const route of matches) route.evidence.push(entry);
  }
  return [...routes.values()].map(route => {
    const preferred = [...route.evidence].sort((a, b) => (a.source === 'gateway' ? -1 : 0) - (b.source === 'gateway' ? -1 : 0));
    const get = name => preferred.find(entry => entry[name] !== undefined)?.[name];
    const sources = [...new Set(route.evidence.map(entry => entry.source))];
    const exposure = get('exposure') ?? 'unknown';
    const observations = route.evidence.filter(item => item.source === 'traffic');
    const reachable = observations.length > 0;
    const firstSeen = observations.map(item => item.firstSeen).filter(Number.isFinite);
    const lastSeen = observations.map(item => item.lastSeen).filter(Number.isFinite);
    const labels = [];
    if (sources.includes('openapi')) labels.push('documented');
    else if (reachable && route.scope === 'inbound') labels.push('shadow');
    if (get('retired') && reachable) labels.unshift('zombie');
    if (get('deprecated')) labels.push('deprecated');
    if (['internal', 'partner'].includes(exposure)) labels.push(exposure);
    if (route.scope !== 'inbound') labels.push('outbound');
    return {
      ...route, sources, labels, exposure, reachable,
      firstSeen: firstSeen.length ? Math.min(...firstSeen) : null,
      lastSeen: lastSeen.length ? Math.max(...lastSeen) : null,
      owner: get('owner') ?? 'Unassigned',
      auth: get('auth') ?? 'unknown', release: get('release') ?? 'default', flow: get('flow'), watchObjectBreadth: get('watchObjectBreadth') === true,
      roles: get('roles'), protectResponse: get('protectResponse') === true, requireIdentity: get('requireIdentity') === true, responseFields: get('responseFields'), dependency: get('dependency')
    };
  });
}

export function matchRoute(routes, method, path) {
  const segments = routePath(path).split('/');
  return routes.filter(route => route.scope === 'inbound' && [method, 'ANY'].includes(route.method) &&
    !route.evidence.every(entry => entry.source === 'ingress') &&
    route.pattern.split('/').length === segments.length &&
    route.pattern.split('/').every((segment, i) => segment === '{}' ? Boolean(segments[i]) : segment === segments[i])
  ).sort((a, b) => specificity(b.pattern) - specificity(a.pattern) || Number(a.method === 'ANY') - Number(b.method === 'ANY'))[0];
}
