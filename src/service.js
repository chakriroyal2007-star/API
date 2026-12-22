import { createServer } from 'node:http';

export function createSampleService(secret, identities) {
  return createServer(async (req, res) => {
    const send = (status, data, signal = '') => {
      res.writeHead(status, { 'content-type': 'application/json', ...(signal && { 'x-sentinel-signal': signal }) });
      res.end(JSON.stringify(data));
    };
    if (req.headers['x-sentinel-service'] !== secret) return send(403, { error: 'Access denied' });
    const caller = identities.get(req.headers.authorization);
    const path = new URL(req.url, 'http://localhost').pathname;
    const account = path.match(/^\/api\/v[12]\/accounts\/(\d+)$/);
    if (req.method === 'GET' && path === '/api/v2/catalog') return send(200, { items: ['Notebook', 'Desk lamp'] });
    if (req.method === 'POST' && path === '/api/v2/login') return send(401, { error: 'Sign-in unavailable for sample accounts' }, 'auth-failed');
    const known = req.method === 'GET' && (account || ['/api/v2/admin/summary', '/api/v2/partner/status', '/api/v2/export'].includes(path))
      || req.method === 'POST' && ['/api/v2/otp', '/api/v2/checkout'].includes(path);
    if (!known) return send(404, { error: 'Route unavailable' });
    if (!caller) return send(401, { error: 'Sign-in required' });
    if (req.method === 'GET' && account) {
      if (account[1] !== caller.account) return send(403, { error: 'Access denied' }, 'object-mismatch');
      return send(200, { id: caller.account, status: 'active', accountNumber: 'DEMO-ACCOUNT' });
    }
    if (req.method === 'GET' && path === '/api/v2/admin/summary') {
      return caller.role === 'admin' ? send(200, { orders: 18 }) : send(403, { error: 'Access denied' });
    }
    if (req.method === 'GET' && path === '/api/v2/partner/status') {
      return caller.role === 'partner' ? send(200, { status: 'online' }) : send(403, { error: 'Access denied' });
    }
    if (req.method === 'GET' && path === '/api/v2/export') return send(200, { exports: [] });
    if (req.method === 'POST' && path === '/api/v2/otp') return send(202, { queued: true });
    if (req.method === 'POST' && path === '/api/v2/checkout') return send(200, { status: 'ready' });
    return send(404, { error: 'Route unavailable' });
  });
}
