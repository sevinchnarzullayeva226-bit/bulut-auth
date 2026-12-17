import { hashPassword, verifyPassword, issueToken, verifyToken, checkAccess } from './src/auth.mjs';
const SECRET = 'demo-secret-key', NOW = 1_700_000_000;
const stored = hashPassword('Kuchli-Parol-2026!');
console.log('Saqlangan hesh:', stored.split('$').slice(0, 4).join('$') + '$<tuz>$<kalit>');
console.log('To‘g‘ri parol :', verifyPassword('Kuchli-Parol-2026!', stored));
console.log('Noto‘g‘ri parol:', verifyPassword('123456', stored));
const token = issueToken({ sub: 'vali', role: 'viewer' }, SECRET, 900, NOW);
const [h, b] = token.split('.');
console.log('Payload:', Buffer.from(b, 'base64url').toString());
for (const [action, now] of [['read', NOW + 60], ['delete', NOW + 60], ['read', NOW + 900]]) {
  try { console.log(`${action} (t+${now - NOW}s):`, 'RUXSAT', JSON.stringify(checkAccess(token, action, SECRET, now))); }
  catch (e) { console.log(`${action} (t+${now - NOW}s):`, 'RAD ETILDI', e.code); }
}