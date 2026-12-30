// Worker CHT: sirve la app y envía avisos push de valoración pendiente.
// Secretos (nunca en el repo): VAPID_PRIVATE_JWK, VAPID_PUBLIC_KEY,
// VAPID_SUBJECT (mailto:), FIREBASE_SERVICE_ACCOUNT_JSON.
// Cron 19:30 y 20:30 UTC; solo envía cuando en Europe/Madrid son las 21:30.
const FB = 'https://cht-preparacionfisica-default-rtdb.europe-west1.firebasedatabase.app';
const PUSH_PAYLOAD = JSON.stringify({ title: 'CHT — Preparació Física', body: 'Tens una valoració pendent a l\u2019app del CHT.', url: '/' });
const enc = new TextEncoder();
export function b64url(bytes) { let s = ''; new Uint8Array(bytes).forEach(b => { s += String.fromCharCode(b); }); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export function b64urlToBytes(str) { const pad = '='.repeat((4 - str.length % 4) % 4); const raw = atob((str + pad).replace(/-/g, '+').replace(/_/g, '/')); return Uint8Array.from(raw, c => c.charCodeAt(0)); }
async function hkdf(salt, ikm, info, length) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: typeof info === 'string' ? enc.encode(info) : info }, key, length * 8));
}
function concat(...parts) { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; }

// Cifrado Web Push aes128gcm (RFC 8291) con WebCrypto.
export async function encryptPushPayload(sub, payloadText) {
  const uaPublic = b64urlToBytes(sub.keys.p256dh);
  const authSecret = b64urlToBytes(sub.keys.auth);
  const asKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', asKeys.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, asKeys.privateKey, 256));
  const ikm = await hkdf(authSecret, ecdhSecret, concat(enc.encode('WebPush: info\0'), uaPublic, asPublic), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, 'Content-Encoding: aes128gcm\0', 16);
  const nonce = await hkdf(salt, ikm, 'Content-Encoding: nonce\0', 12);
  const aesKey = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, aesKey, concat(enc.encode(payloadText), new Uint8Array([2]))));
  const rs = new Uint8Array(4); new DataView(rs.buffer).setUint32(0, 4096);
  return concat(salt, rs, new Uint8Array([asPublic.length]), asPublic, ciphertext);
}
export async function vapidJwt(endpoint, env) {
  const header = b64url(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = b64url(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT })));
  const key = await crypto.subtle.importKey('jwk', JSON.parse(env.VAPID_PRIVATE_JWK), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(header + '.' + claims));
  return header + '.' + claims + '.' + b64url(sig);
}
export async function sendPush(sub, env, fetchFn = fetch) {
  const body = await encryptPushPayload(sub, PUSH_PAYLOAD);
  const jwt = await vapidJwt(sub.endpoint, env);
  return fetchFn(sub.endpoint, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream', 'Content-Encoding': 'aes128gcm', TTL: '43200', Urgency: 'normal', Authorization: 'vapid t=' + jwt + ', k=' + env.VAPID_PUBLIC_KEY }, body });
}

// Firebase RTDB con cuenta de servicio (OAuth2).
let _fbToken = null, _fbTokenExp = 0;
async function firebaseToken(env) {
  if (_fbToken && Date.now() < _fbTokenExp - 60000) return _fbToken;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const claims = b64url(enc.encode(JSON.stringify({ iss: sa.client_email, sub: sa.client_email, aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600, scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email' })));
  const pem = sa.private_key.replace(/-----BEGIN PRIVATE KEY-----/, '').replace(/-----END PRIVATE KEY-----/, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(header + '.' + claims));
  const res = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=' + header + '.' + claims + '.' + b64url(sig) });
  if (!res.ok) throw new Error('OAuth Firebase ' + res.status);
  const data = await res.json();
  _fbToken = data.access_token; _fbTokenExp = Date.now() + (data.expires_in || 3600) * 1000;
  return _fbToken;
}
async function fbReq(env, path, opts = {}) {
  const token = await firebaseToken(env);
  const res = await fetch(FB + path + '.json', { ...opts, headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', ...(opts.headers || {}) } });
  if (!res.ok) throw new Error('RTDB ' + path + ' ' + res.status);
  return res.status === 204 ? null : res.json().catch(() => null);
}

export function decodeKey(k) { let s = String(k).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return decodeURIComponent(escape(atob(s))); }
export function madridNow(date = new Date()) {
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Madrid', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(date);
  const get = t => parts.find(p => p.type === t).value;
  return { date: `${get('year')}-${get('month')}-${get('day')}`, hour: +get('hour'), minute: +get('minute') };
}
export function hasPending(team, sessions, feedbacks, partits, todayStr) {
  const today = Date.parse(todayStr + 'T00:00:00Z');
  for (const [fk, s] of Object.entries(sessions || {})) {
    if (!s) continue;
    let key; try { key = decodeKey(fk); } catch (e) { continue; }
    const parts = key.split('|'); if (parts.length !== 4) continue;
    const [cat, eq, di, week] = parts;
    if (cat + '|' + eq !== team) continue;
    const dayMs = Date.parse(week + 'T00:00:00Z') + (+di) * 86400000;
    if (isNaN(dayMs) || dayMs > today || today - dayMs > 14 * 86400000) continue;
    if (partits && partits[fk]) continue;
    const fb = feedbacks && feedbacks[fk];
    if (fb && fb.status) continue;
    return true;
  }
  return false;
}
export async function runPushCron(env, now = new Date(), fetchFn = fetch) {
  const local = madridNow(now);
  if (!(local.hour === 21 && local.minute === 30)) return { skipped: 'hora-local', local };
  if (!env.VAPID_PRIVATE_JWK || !env.VAPID_PUBLIC_KEY || !env.VAPID_SUBJECT || !env.FIREBASE_SERVICE_ACCOUNT_JSON) return { skipped: 'sin-secretos', local };
  const [users, pushSubs, sessions, feedbacks, partits, pushLog] = await Promise.all([
    fbReq(env, '/users'), fbReq(env, '/pushSubs'), fbReq(env, '/sessions'),
    fbReq(env, '/feedbacks'), fbReq(env, '/partits'), fbReq(env, '/pushLog'),
  ]);
  let sent = 0, cleaned = 0, skippedDup = 0;
  for (const [uid, devices] of Object.entries(pushSubs || {})) {
    const user = users && users[uid];
    if (!user || user.estado !== 'aprobado' || !user.equipoAsignado) continue;
    if (pushLog && pushLog[uid] && pushLog[uid][local.date]) { skippedDup++; continue; }
    if (!hasPending(user.equipoAsignado, sessions, feedbacks, partits, local.date)) continue;
    let okAny = false;
    for (const [deviceId, sub] of Object.entries(devices || {})) {
      if (!sub || !sub.endpoint || !sub.keys) continue;
      try {
        const res = await sendPush(sub, env, fetchFn);
        if (res.status === 404 || res.status === 410) { await fbReq(env, '/pushSubs/' + uid + '/' + deviceId, { method: 'DELETE' }); cleaned++; }
        else if (res.ok || res.status === 201) { okAny = true; sent++; }
      } catch (e) { /* un dispositivo fallido no frena al resto */ }
    }
    if (okAny) await fbReq(env, '/pushLog/' + uid + '/' + local.date, { method: 'PUT', body: JSON.stringify({ at: Date.now() }) });
  }
  return { sent, cleaned, skippedDup, date: local.date };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/__push-test' && request.method === 'POST' && url.searchParams.get('t') === 'd97542360b30bbc591caaf90f3ff8e6b4e0f0c0f9ee8c3f6') {
      const [users, pushSubs] = await Promise.all([fbReq(env, '/users'), fbReq(env, '/pushSubs')]);
      let best = null;
      for (const [uid, devices] of Object.entries(pushSubs || {})) {
        const user = users && users[uid];
        if (!user || user.estado !== 'aprobado' || user.equipoAsignado !== 'Infantil|Infantil Masc Vermell') continue;
        for (const sub of Object.values(devices || {})) {
          if (sub && sub.endpoint && sub.keys && (!best || (sub.createdAt||0) > (best.createdAt||0))) best = sub;
        }
      }
      if (!best) return Response.json({ sent: 0, reason: 'sin-suscripcion-equipo' });
      const res = await sendPush(best, env);
      return Response.json({ sent: res.ok || res.status === 201 ? 1 : 0, status: res.status });
    }

    if (url.pathname !== '/' && url.pathname !== '/index.html') return env.ASSETS.fetch(request);
    const htmlResp = await env.ASSETS.fetch(new Request(new URL('/index.html', request.url)));
    return new Response(await htmlResp.text(), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
  },
  async scheduled(event, env, ctx) { ctx.waitUntil(runPushCron(env, new Date(event.scheduledTime))); },
};
