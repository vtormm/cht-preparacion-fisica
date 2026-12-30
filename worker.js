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
export async function sendPush(sub, env, fetchFn = fetch, payload = PUSH_PAYLOAD) {
  const body = await encryptPushPayload(sub, payload);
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

const FIREBASE_API_KEY = 'AIzaSyDNbhRJ5aqKfFzAZ-dlN12sqGWwMbEcl-0';
export async function verifyFirebaseUser(request, fetchFn = fetch) {
  const auth = request.headers.get('Authorization') || '';
  const idToken = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!idToken) return null;
  const res = await fetchFn('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + FIREBASE_API_KEY, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken }),
  });
  if (!res.ok) return null;
  const data = await res.json().catch(() => null);
  const uid = data && data.users && data.users[0] && data.users[0].localId;
  return uid || null;
}
export function feedbackPushPayload(team, sessionName) {
  const clean = s => String(s || '').replace(/[\u0000-\u001f]/g, ' ').slice(0, 80);
  return JSON.stringify({ title: 'CHT — Nou feedback', body: clean(team) + (sessionName ? ' · ' + clean(sessionName) : '') + ': feedback rebut a l\u2019app.', url: '/', tag: 'cht-feedback' });
}
export async function handleFeedbackPush(request, env, fetchFn = fetch) {
  if (!env.VAPID_PRIVATE_JWK || !env.VAPID_PUBLIC_KEY || !env.VAPID_SUBJECT || !env.FIREBASE_SERVICE_ACCOUNT_JSON) return Response.json({ sent: 0, reason: 'sin-secretos' }, { status: 503 });
  const uid = await verifyFirebaseUser(request, fetchFn);
  if (!uid) return Response.json({ error: 'no-autorizado' }, { status: 401 });
  let body; try { body = await request.json(); } catch (e) { return Response.json({ error: 'json' }, { status: 400 }); }
  const key = String((body && body.key) || '');
  if (!/^[A-Za-z0-9_-]{8,300}$/.test(key)) return Response.json({ error: 'clave' }, { status: 400 });
  let decoded; try { decoded = decodeKey(key); } catch (e) { return Response.json({ error: 'clave' }, { status: 400 }); }
  const parts = decoded.split('|'); if (parts.length !== 4) return Response.json({ error: 'clave' }, { status: 400 });
  const team = parts[0] + '|' + parts[1];
  const [sender, session, feedback, users, pushSubs, pushLog] = await Promise.all([
    fbReq(env, '/users/' + uid), fbReq(env, '/sessions/' + key), fbReq(env, '/feedbacks/' + key),
    fbReq(env, '/users'), fbReq(env, '/pushSubs'), fbReq(env, '/pushLog'),
  ]);
  if (!sender || sender.estado !== 'aprobado') return Response.json({ error: 'no-aprobado' }, { status: 403 });
  if (sender.rol !== 'admin' && sender.equipoAsignado !== team) return Response.json({ error: 'equipo' }, { status: 403 });
  if (!session || !feedback || !feedback.status) return Response.json({ sent: 0, reason: 'sin-feedback' });
  const last = pushLog && pushLog.feedback && pushLog.feedback[key] && pushLog.feedback[key].at;
  if (last && Date.now() - last < 6 * 3600 * 1000) return Response.json({ sent: 0, reason: 'duplicado' });
  const prefs = (pushLog && pushLog.adminFeedback) || {};
  const payload = feedbackPushPayload(parts[1], session.tipo || session.nombre || '');
  let sent = 0, cleaned = 0;
  for (const [adminUid, enabled] of Object.entries(prefs)) {
    if (!enabled || adminUid === uid) continue;
    const admin = users && users[adminUid];
    if (!admin || admin.estado !== 'aprobado' || admin.rol !== 'admin') continue;
    for (const [deviceId, sub] of Object.entries((pushSubs && pushSubs[adminUid]) || {})) {
      if (!sub || !sub.endpoint || !sub.keys) continue;
      try {
        const res = await sendPush(sub, env, fetchFn, payload);
        if (res.status === 404 || res.status === 410) { await fbReq(env, '/pushSubs/' + adminUid + '/' + deviceId, { method: 'DELETE' }); cleaned++; }
        else if (res.ok || res.status === 201) sent++;
      } catch (e) {}
    }
  }
  if (sent > 0) await fbReq(env, '/pushLog/feedback/' + key, { method: 'PUT', body: JSON.stringify({ at: Date.now(), team }) });
  return Response.json({ sent, cleaned });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/test-push-victor' && request.method === 'POST') {
      const tok = request.headers.get('x-test-token') || '';
      const digest = b64url(await crypto.subtle.digest('SHA-256', enc.encode(tok)));
      const expected = b64url(Uint8Array.from('295c0a81c8563e1011ac0b1bda6fbb17dc695d295144fd20e560b44c49ccd7bc'.match(/../g).map(h => parseInt(h, 16))));
      if (digest !== expected) return Response.json({ error: 'no' }, { status: 401 });
      const [users, pushSubs] = await Promise.all([fbReq(env, '/users'), fbReq(env, '/pushSubs')]);
      const targets = Object.entries(users || {}).filter(([uid, u]) => u && u.estado === 'aprobado' && u.rol === 'admin' && String(u.equipoAsignado || '').includes('Senior Masc A'));
      let sent = 0, subs = 0, statuses = [];
      for (const [uid] of targets) for (const sub of Object.values((pushSubs && pushSubs[uid]) || {})) {
        if (!sub || !sub.endpoint || !sub.keys) continue; subs++;
        try { const r = await sendPush(sub, env, fetch, JSON.stringify({ title: 'CHT — Prova', body: 'Notificació de prova, Víctor. Ja funciona ✅', url: '/', tag: 'cht-test' })); statuses.push(r.status); if (r.ok || r.status === 201) sent++; } catch (e) { statuses.push('err'); }
      }
      return Response.json({ sent, subs, targets: targets.length, statuses, users: Object.values(users||{}).map(u=>({rol:u&&u.rol,estado:u&&u.estado,equipo:u&&u.equipoAsignado})), subUids:Object.keys(pushSubs||{}).length, subCounts:Object.values(pushSubs||{}).map(d=>Object.keys(d||{}).length) });
    }
    if (url.pathname === '/api/feedback-push' && request.method === 'POST') return handleFeedbackPush(request, env);

    if (url.pathname !== '/' && url.pathname !== '/index.html') return env.ASSETS.fetch(request);
    const htmlResp = await env.ASSETS.fetch(new Request(new URL('/index.html', request.url)));
    return new Response(await htmlResp.text(), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
  },
  async scheduled(event, env, ctx) { ctx.waitUntil(runPushCron(env, new Date(event.scheduledTime))); },
};
