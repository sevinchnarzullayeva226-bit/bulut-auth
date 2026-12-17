import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword, issueToken, verifyToken,
         authorize, checkAccess } from './src/auth.mjs';

const SECRET = 'test-secret-key';
const NOW = 1_700_000_000;
const FAST = { N: 2 ** 12, r: 8, p: 1 };   // testda tezlik uchun kichik qiymat

test('T1 to‘g‘ri parol qabul qilinadi va token sub qaytaradi', () => {
  const stored = hashPassword('Kuchli-Parol-2026!', FAST);
  assert.equal(verifyPassword('Kuchli-Parol-2026!', stored), true);
  const t = issueToken({ sub: 'ali', role: 'editor' }, SECRET, 900, NOW);
  assert.equal(verifyToken(t, SECRET, NOW + 10).sub, 'ali');
});

test('T2 noto‘g‘ri parol rad etiladi', () => {
  const stored = hashPassword('Kuchli-Parol-2026!', FAST);
  assert.equal(verifyPassword('boshqa-parol', stored), false);
});

test('T3 muddati o‘tgan token rad etiladi', () => {
  const t = issueToken({ sub: 'ali', role: 'viewer' }, SECRET, 900, NOW);
  assert.throws(() => verifyToken(t, SECRET, NOW + 901), { code: 'EXPIRED' });
});

test('T4 amal qilish muddati chegarasida (now = exp) token rad etiladi', () => {
  const t = issueToken({ sub: 'ali', role: 'viewer' }, SECRET, 900, NOW);
  assert.throws(() => verifyToken(t, SECRET, NOW + 900), { code: 'EXPIRED' });
});

test('T5 payloadi o‘zgartirilgan token rad etiladi', () => {
  const t = issueToken({ sub: 'ali', role: 'viewer' }, SECRET, 900, NOW);
  const [h, , s] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ sub: 'ali', role: 'admin',
    iat: NOW, exp: NOW + 900 })).toString('base64url');
  assert.throws(() => verifyToken(`${h}.${forged}.${s}`, SECRET, NOW + 1),
    { code: 'BAD_SIGNATURE' });
});

test('T6 viewer o‘qiy oladi, o‘chira olmaydi', () => {
  assert.equal(authorize('viewer', 'read'), true);
  assert.equal(authorize('viewer', 'delete'), false);
  const t = issueToken({ sub: 'vali', role: 'viewer' }, SECRET, 900, NOW);
  assert.throws(() => checkAccess(t, 'delete', SECRET, NOW + 1), { code: 'FORBIDDEN' });
});

test('T7 noma’lum rol sukut bo‘yicha taqiqlanadi', () => {
  assert.equal(authorize('guest', 'read'), false);
  assert.equal(authorize(undefined, 'read'), false);
});

test('T8 editor yozadi, foydalanuvchilarni boshqara olmaydi', () => {
  assert.equal(authorize('editor', 'write'), true);
  assert.equal(authorize('editor', 'manage_users'), false);
  assert.equal(authorize('admin', 'manage_users'), true);
});