const byId = id => document.getElementById(id);
const headings = {
  overview: ['Overview', 'API discovery and runtime activity across your estate.'],
  inventory: ['API inventory', 'Reconciled routes, provenance, data categories, and dependencies.'],
  findings: ['Findings', 'Runtime findings ordered by risk, with evidence and OWASP classifications.'],
  policies: ['Enforcement', 'Time-limited gateway actions and operator audit history.'],
  evaluation: ['Evaluation', 'Score inventory recall, detection precision, and benign outcomes against labeled telemetry.']
};
let current = 'overview';
let state;
let evaluation;
let sampleEvaluation;
const percent = value => value == null ? '—' : new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 }).format(value);
const clock = timestamp => new Date(timestamp).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' });
function node(tag, content, className) {
  const elem = document.createElement(tag);
  if (className) elem.className = className;
  for (const child of [content].flat()) if (child != null) elem.append(child);
  return elem;
}
const badge = label => node('span', label, 'tag ' + label);
const badges = labels => labels.length ? node('div', labels.map(badge), 'badges') : '—';
const code = text => node('code', text);
const sub = text => node('div', text, 'sub');
function metric(label, value, detail) {
  return node('div', [node('small', label), node('div', String(value), 'value'), node('small', detail)], 'metric');
}
function panel(title, content, detail) {
  return node('section', [
    node('div', node('div', [node('h2', title), detail ? node('p', detail) : null]), 'panel-head'), content
  ], 'panel');
}
function table(columns, rows, empty) {
  if (!rows.length) return node('p', empty, 'empty');
  const head = node('thead', node('tr', columns.map(label => node('th', label))));
  const body = node('tbody', rows.map(row => node('tr', row.map(cell => node('td', cell)))));
  return node('div', node('table', [head, body]), 'table-wrap');
}
function decisions(list) {
  return table(['Time', 'Route', 'Identity', 'Action', 'HTTP', 'Overhead'], list.map(item => [
    clock(item.at), code(item.route), code(item.identity.slice(0, 10)), badge(item.action),
    String(item.status), item.overheadMs.toFixed(2) + ' ms'
  ]), 'No traffic has been observed through this gateway.');
}
function findings(list) {
  return table(['Risk', 'Finding', 'Route', 'Evidence', 'Identity'], list.map(item => [
    node('span', String(item.score), 'score'), [item.title, sub(item.owasp)], code(item.route),
    node('div', item.evidence.map(text => node('div', text))), code(item.identity.slice(0, 24))
  ]), 'No live findings recorded.');
}
function overview() {
  const labels = label => state.routes.filter(route => route.labels.includes(label)).length;
  const observed = state.routes.filter(route => route.reachable).length;
  const categories = [
    ['Documented', labels('documented')],
    ['Observed', observed],
    ['Attributed owner', state.routes.filter(route => route.owner !== 'Unassigned').length]
  ];
  const bars = categories.map(([label, count]) => {
    const meter = node('meter');
    meter.max = Math.max(state.routes.length, 1);
    meter.value = count;
    meter.setAttribute('aria-label', label);
    return node('div', [node('span', label), meter, node('strong', String(count))], 'coverage-row');
  });
  return [
    node('div', [
      metric('Discovered APIs', state.routes.length, labels('documented') + ' documented'),
      metric('Shadow APIs', labels('shadow'), 'Observed without OpenAPI evidence'),
      metric('Zombie APIs', labels('zombie'), 'Retired and observed'),
      metric('Gateway overhead · p95', state.p95 == null ? '—' : state.p95.toFixed(2) + ' ms', state.decisionSample + ' recent decisions')
    ], 'metrics'),
    node('div', [
      panel('Inventory coverage', node('div', bars, 'coverage')),
      panel('Workspace', node('div', [
        node('div', [node('span', 'Estate'), node('strong', state.scope)], 'workspace-line'),
        node('div', [node('span', 'Discovery status'), badge(state.errors.length ? 'degraded' : 'ready')], 'workspace-line'),
        node('div', [node('span', 'Last refreshed'), node('strong', clock(state.generatedAt))], 'workspace-line')
      ], 'coverage'))
    ], 'overview-grid'),
    panel('Recent decisions', decisions(state.decisions.slice(0, 8))),
    panel('Highest-risk findings', findings(state.findings.slice(0, 5)))
  ];
}
function inventory() {
  const filter = byId('classification').value;
  const routes = state.routes.filter(route =>
    (!filter || route.labels.includes(filter)) &&
    matches([route.method, route.path, route.owner, route.auth, route.exposure, route.dependency, ...route.sources]));
  const dependencies = new Map();
  for (const route of routes.filter(item => item.dependency)) {
    const list = dependencies.get(route.dependency) ?? [];
    list.push(route);
    dependencies.set(route.dependency, list);
  }
  const graph = [...dependencies].map(([dependency, routes]) => node('div', [
    node('div', routes.map(route => node('div', code(route.method + ' ' + route.path), 'node')), 'graph-routes'),
    node('span', '→', 'arrow'), node('div', [dependency, sub(routes.length + ' route' + (routes.length === 1 ? '' : 's'))], 'node')
  ], 'edge'));
  return [
    panel('Routes', table(['Endpoint', 'Classification', 'Owner', 'Auth / exposure', 'Data categories', 'Sources'], routes.map(route => [
      [code(route.method + ' ' + route.path), route.lastSeen ? sub('Last seen ' + clock(route.lastSeen)) : route.reachable ? sub('Observed in traffic') : null],
      badges(route.labels), route.owner, [route.auth, sub(route.exposure)],
      ['Request: ' + (route.sensitivity.request.join(', ') || '—'), sub('Response: ' + (route.sensitivity.response.join(', ') || '—'))],
      node('div', route.evidence.map(item => sub(item.source + ' · ' + item.file)))
    ]), 'No routes match the current filters.'), routes.length + ' of ' + state.routes.length + ' routes' +
      (state.errors.length ? ' · Import errors: ' + state.errors.join(', ') : '')),
    panel('Dependency graph', graph.length ? node('div', graph, 'graph') : node('p', 'No dependencies imported.', 'empty'))
  ];
}
function control(label, item, action) {
  const button = node('button', label);
  button.addEventListener('click', () => run(button, async () => {
    const result = await api('/console/policy', { id: item.id, action });
    return result.clearance ? 'One-time clearance: ' + result.clearance : 'Policy updated.';
  }));
  return button;
}
function policies() {
  const actions = state.actions.map(item => [
    code(item.route), code(item.identity.slice(0, 10)), badge(item.action), clock(item.expires),
    node('div', [
      ...(item.action === 'allow' ? [] : [control('Allow for 5 min', item, 'allow')]),
      control('Rollback', item, 'rollback'),
      ...(item.action === 'challenge' ? [control('Issue clearance', item, 'grant')] : [])
    ], 'actions')
  ]);
  return [
    panel('Active actions', table(['Route', 'Identity', 'Action', 'Expires', 'Controls'], actions, 'No active enforcement actions.')),
    panel('Decision log', decisions(state.decisions)),
    panel('Operator and policy audit', table(['Time', 'Route', 'Identity', 'Action'], state.audit.map(item =>
      [clock(item.at), code(item.route), code(item.identity.slice(0, 10)), item.action]
    ), 'No policy changes recorded.'))
  ];
}
function evaluationView() {
  if (evaluation) {
    const { inventory, summary, cases } = evaluation;
    return [
      node('div', [
        metric('Inventory recall', percent(inventory?.recall), inventory ? inventory.found + ' of ' + inventory.expected + ' targets' : 'No inventory labels supplied'),
        metric('Detection recall', percent(summary.recall), summary.detected + ' of ' + summary.expected + ' expected findings'),
        metric('Detection precision', percent(summary.precision), summary.unexpected + ' unexpected categories'),
        metric('Benign cases flagged', summary.benignFlagged + ' / ' + summary.benign, 'Operator-supplied cases')
      ], 'metrics'),
      ...(inventory ? [panel('Inventory scoring', node('div', [
        node('div', ['Precision', node('strong', percent(inventory.precision))], 'workspace-line'),
        node('div', ['Missing classifications', node('strong', inventory.missing.join(', ') || 'None')], 'workspace-line'),
        node('div', ['Unexpected classifications', node('strong', inventory.unexpected.join(', ') || 'None')], 'workspace-line'),
        node('div', ['Import errors', node('strong', inventory.unreadableFiles.join(', ') || 'None')], 'workspace-line')
      ], 'coverage'))] : []),
      panel('Labeled case results', table(['Case', 'Expected', 'Detected', 'Missing', 'Unexpected', 'Evidence'], cases.map(item => [
        String(item.index + 1), badges(item.expected), badges(item.actual), badges(item.missing), badges(item.unexpected),
        node('div', item.findings.map(finding => sub(finding.owasp + ' · ' + finding.evidence.join(' · '))))
      ]), 'No labeled cases evaluated.'), evaluation.scope + ' · ' + clock(evaluation.evaluatedAt))
    ];
  }
  if (!sampleEvaluation) return [panel('Evaluation results', node('p', 'Upload a labeled JSON corpus to evaluate the configured estate.', 'empty'))];
  const { recall, benign, cases } = sampleEvaluation;
  return [
    node('div', [
      metric('Discovery recall', recall.discovered + ' / ' + recall.expected, 'Shadow and zombie routes'),
      metric('Scenarios detected', recall.detected + ' / ' + recall.scenarios, 'Synthetic scenarios'),
      metric('Benign flagged', benign.flagged + ' / ' + benign.total, 'Synthetic benign events')
    ], 'metrics'),
    panel('Scenario results', table(['Scenario', 'Outcome', 'OWASP', 'Evidence'], cases.map(item => [
      item.expected, badge(item.detected ? 'observe' : 'alert'),
      item.findings.find(finding => finding.kind === item.expected)?.owasp ?? '—',
      item.findings.find(finding => finding.kind === item.expected)?.evidence.join(' · ') ?? '—'
    ]), 'No results.'), sampleEvaluation.scope)
  ];
}
function matches(values) {
  const query = byId('search').value.trim().toLowerCase();
  return !query || values.filter(value => value != null).some(value => String(value).toLowerCase().includes(query));
}
function findingView() {
  const category = byId('classification').value;
  const selected = state.findings.filter(item =>
    (!category || item.owasp === category) && matches([item.title, item.owasp, item.route, ...item.evidence]));
  return [panel('Risk-ranked findings', findings(selected), selected.length + ' of ' + state.findings.length + ' findings')];
}
function filters() {
  const select = byId('classification');
  const values = current === 'inventory'
    ? ['documented', 'shadow', 'zombie', 'deprecated', 'internal', 'partner', 'outbound']
    : [...new Set(state.findings.map(item => item.owasp))].sort();
  const options = ['', ...values];
  if (Array.from(select.options).map(item => item.value).join() === options.join()) return;
  const previous = select.value;
  select.replaceChildren(...options.map(value => {
    const option = node('option', value || 'All categories');
    option.value = value;
    return option;
  }));
  select.value = options.includes(previous) ? previous : '';
}
function display() {
  if (!state) return;
  const renders = { overview, inventory, findings: findingView, policies, evaluation: evaluationView };
  byId('filterbar').hidden = !['inventory', 'findings'].includes(current);
  byId('evaluation-form').hidden = current !== 'evaluation';
  byId('save-evaluation').hidden = !evaluation;
  if (!byId('filterbar').hidden) filters();
  byId('workspace').textContent = state.scope;
  byId('export').hidden = false;
  byId('demo').hidden = !state.demo;
  byId('logout').hidden = !state.authenticated;
  byId('rescan').hidden = false;
  byId('login').hidden = true;
  byId('mode').textContent = state.enforce ? 'Enforcement enabled' : 'Observe only';
  byId('view').replaceChildren(...renders[current]());
}
async function api(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
  });
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error ?? 'Request failed');
    error.status = response.status;
    throw error;
  }
  return result;
}
function status(text) {
  byId('status').hidden = !text;
  byId('status').textContent = text;
}
async function load() {
  try {
    state = await api('/console/state');
    display();
  } catch (error) {
    if (error.status !== 401) throw error;
    state = null;
    evaluation = undefined;
    byId('corpus').value = '';
    byId('corpus-text').value = '';
    byId('view').replaceChildren();
    byId('mode').textContent = 'Sign-in required';
    for (const id of ['demo', 'logout', 'rescan', 'export', 'filterbar', 'evaluation-form']) byId(id).hidden = true;
    byId('login').hidden = false;
  }
}
async function run(button, action) {
  button.disabled = true;
  try {
    status(await action());
    await load();
  } catch (error) {
    status(error.message);
  } finally {
    button.disabled = false;
  }
}
for (const button of document.querySelectorAll('.nav')) {
  button.addEventListener('click', async () => {
    current = button.dataset.view;
    byId('search').value = '';
    byId('classification').value = '';
    for (const entry of document.querySelectorAll('.nav')) {
      entry.classList.toggle('active', entry === button);
      if (entry === button) entry.setAttribute('aria-current', 'page');
      else entry.removeAttribute('aria-current');
    }
    [byId('title').textContent, byId('description').textContent] = headings[current];
    status('');
    display();
    if (current === 'evaluation' && state?.demo && !sampleEvaluation && !evaluation) {
      try {
        sampleEvaluation = await api('/console/evaluation');
        display();
      } catch (error) {
        status(error.message);
      }
    }
  });
}
byId('rescan').addEventListener('click', event => run(event.currentTarget, async () => {
  const result = await api('/console/rescan', {});
  return `Rescan complete. ${result.total} reconciled routes, ${result.errors.length} parsing errors.`;
}));
byId('demo').addEventListener('click', event => run(event.currentTarget, async () => {
  const result = await api('/console/demo', {});
  return 'Sample traffic completed. HTTP statuses: ' + result.statuses.join(', ');
}));
byId('login').addEventListener('submit', event => {
  event.preventDefault();
  const key = byId('operator-key');
  run(event.currentTarget.querySelector('button'), async () => {
    const value = key.value;
    key.value = '';
    await api('/console/session', { key: value });
    return '';
  });
});
byId('logout').addEventListener('click', event => run(event.currentTarget, async () => {
  await api('/console/logout', {});
  evaluation = undefined;
  return '';
}));
byId('search').addEventListener('input', display);
byId('classification').addEventListener('change', display);
byId('evaluation-form').addEventListener('submit', event => {
  event.preventDefault();
  const input = byId('corpus');
  run(event.currentTarget.querySelector('button[type=submit]'), async () => {
    const text = byId('corpus-text');
    const pasted = text.value.trim();
    const file = input.files[0];
    if (!pasted && !file) throw new Error('Choose a JSON file or paste a corpus.');
    if (!pasted && file.size > 2 * 1024 * 1024) throw new Error('Choose a JSON corpus under 2 MiB.');
    const body = pasted || await file.text();
    let corpus;
    try { corpus = JSON.parse(body); } catch { throw new Error('The selected file is not valid JSON.'); }
    evaluation = await api('/console/evaluation', corpus);
    input.value = '';
    text.value = '';
    return 'Evaluation completed. Report available for export.';
  });
});
byId('save-evaluation').addEventListener('click', () => {
  if (!evaluation) return;
  const blob = new Blob([JSON.stringify(evaluation, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = node('a');
  a.href = url;
  a.download = 'api-sentinel-evaluation.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
load().catch(error => status(error.message));
setInterval(() => load().catch(error => status(error.message)), 7000);
