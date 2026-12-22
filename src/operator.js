import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const digest = value => createHash('sha256').update(value).digest();
const TTL = 8 * 60 * 60 * 1000;
const LIMIT = 512;

export function operatorAuth(expected) {
  if (!/^[a-f0-9]{64}$/.test(expected ?? '')) throw new Error('Set the SHA-256 digest of a high-entropy operator key');
  const expectedDigest = Buffer.from(expected, 'hex');
  const sessions = new Map();
  const cookieName = '__Host-sentinel';
  const cookie = (value, maxAge) => `${cookieName}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
  function current(req) {
    const token = req.headers.cookie?.split(/;\s*/).find(item => item.startsWith(cookieName + '='))?.slice(cookieName.length + 1);
    if (!/^[a-f0-9]{64}$/.test(token ?? '')) return null;
    const key = digest(token).toString('hex');
    const expiry = sessions.get(key);
    if (!expiry || expiry <= Date.now()) {
      sessions.delete(key);
      return null;
    }
    return key;
  }
  function signIn(value) {
    if (typeof value !== 'string' || value.length > 256 || !timingSafeEqual(digest(value), expectedDigest)) return null;
    const now = Date.now();
    for (const [key, expires] of sessions) if (expires <= now) sessions.delete(key);
    if (sessions.size >= LIMIT) sessions.delete(sessions.keys().next().value);
    const token = randomBytes(32).toString('hex');
    sessions.set(digest(token).toString('hex'), now + TTL);
    return cookie(token, TTL / 1000);
  }
  function signOut(req) {
    const key = current(req);
    if (key) sessions.delete(key);
    return cookie('', 0);
  }
  return { current, signIn, signOut };
}
