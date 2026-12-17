// Bulutli fayl saqlash xizmati uchun autentifikatsiya va RBAC moduli.
import { scryptSync, randomBytes, timingSafeEqual, createHmac } from 'node:crypto';

export class AuthError extends Error {
  constructor(code, message) { super(message ?? code); this.code = code; }
}

// ---- Parolni saqlash (scrypt, tuz bilan) ----
export const SCRYPT_DEFAULT = { N: 2 ** 17, r: 8, p: 1 };

export function hashPassword(password, params = SCRYPT_DEFAULT, salt = randomBytes(16)) {
  const { N, r, p } = params;
  const key = scryptSync(password, salt, 32, { N, r, p, maxmem: 512 * 1024 * 1024 });
  return `scrypt$${N}$${r}$${p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

export function verifyPassword(password, stored) {
  const [alg, N, r, p, saltB64, keyB64] = stored.split('$');
  if (alg !== 'scrypt') return false;
  const salt = Buffer.from(saltB64, 'base64');
  const expected = Buffer.from(keyB64, 'base64');
  const actual = scryptSync(password, salt, expected.length,
    { N: +N, r: +r, p: +p, maxmem: 512 * 1024 * 1024 });
  return timingSafeEqual(actual, expected);
}

// ---- Imzolangan token (JWT, HS256) ----
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const sign = (data, secret) => createHmac('sha256', secret).update(data).digest();

export function issueToken({ sub, role }, secret, ttlSec, now) {
  const header = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64u(JSON.stringify({ sub, role, iat: now, exp: now + ttlSec }));
  const sig = b64u(sign(`${header}.${body}`, secret));
  return `${header}.${body}.${sig}`;
}

export function verifyToken(token, secret, now) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new AuthError('MALFORMED');
  const [h, b, s] = parts;
  const expected = sign(`${h}.${b}`, secret);
  const given = Buffer.from(s, 'base64url');
  if (given.length !== expected.length || !timingSafeEqual(given, expected))
    throw new AuthError('BAD_SIGNATURE');
  const payload = JSON.parse(Buffer.from(b, 'base64url').toString());
  if (payload.exp <= now) throw new AuthError('EXPIRED');
  return payload;
}

// ---- Rol va ruxsatlar (RBAC) ----
export const POLICY = {
  viewer: ['read'],
  editor: ['read', 'write'],
  admin: ['read', 'write', 'delete', 'manage_users'],
};

export function authorize(role, action) {
  const allowed = POLICY[role];
  if (!allowed) return false;          // noma’lum rol: taqiqlanadi
  return allowed.includes(action);
}

export function checkAccess(token, action, secret, now) {
  const { role, sub } = verifyToken(token, secret, now);
  if (!authorize(role, action)) throw new AuthError('FORBIDDEN', `${sub}: ${action}`);
  return { sub, role, action };
}