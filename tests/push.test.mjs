import assert from 'node:assert';
import { encryptPushPayload, sendPush, hasPending, madridNow, b64url, b64urlToBytes } from '../worker.js';
const enc = new TextEncoder(), dec = new TextDecoder();
async function hkdf(salt, ikm, info, len){const k=await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info:typeof info==='string'?enc.encode(info):info},k,len*8));}
const cat=(...ps)=>{const o=new Uint8Array(ps.reduce((n,p)=>n+p.length,0));let x=0;for(const p of ps){o.set(p,x);x+=p.length;}return o;};
// Suscripción simulada del navegador
const ua = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
const uaPub = new Uint8Array(await crypto.subtle.exportKey('raw',ua.publicKey));
const auth = crypto.getRandomValues(new Uint8Array(16));
const sub = { endpoint:'https://push.example.test/abc', keys:{ p256dh:b64url(uaPub), auth:b64url(auth) } };
// Cifrar y descifrar como haría el navegador (RFC 8291)
const body = await encryptPushPayload(sub, JSON.stringify({title:'CHT',body:'Tens una valoració pendent'}));
const salt=body.slice(0,16), asPub=body.slice(21,86), ct=body.slice(86);
const asKey=await crypto.subtle.importKey('raw',asPub,{name:'ECDH',namedCurve:'P-256'},false,[]);
const secret=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:asKey},ua.privateKey,256));
const ikm=await hkdf(auth,secret,cat(enc.encode('WebPush: info\0'),uaPub,asPub),32);
const cek=await hkdf(salt,ikm,'Content-Encoding: aes128gcm\0',16);
const nonce=await hkdf(salt,ikm,'Content-Encoding: nonce\0',12);
const aes=await crypto.subtle.importKey('raw',cek,'AES-GCM',false,['decrypt']);
const pt=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:nonce,tagLength:128},aes,ct));
assert.equal(pt[pt.length-1],2);
assert.match(dec.decode(pt.slice(0,-1)),/valoració pendent/);
console.log('cifrado aes128gcm: OK');
// VAPID + envío con fetch simulado
const vapid=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const env={VAPID_PRIVATE_JWK:JSON.stringify(await crypto.subtle.exportKey('jwk',vapid.privateKey)),VAPID_PUBLIC_KEY:b64url(new Uint8Array(await crypto.subtle.exportKey('raw',vapid.publicKey))),VAPID_SUBJECT:'mailto:test@example.test'};
let seen=null;
const res=await sendPush(sub,env,async(url,opts)=>{seen={url,opts};return {ok:true,status:201};});
assert.equal(res.status,201);
assert.match(seen.opts.headers.Authorization,/^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=/);
assert.equal(seen.opts.headers['Content-Encoding'],'aes128gcm');
console.log('envío VAPID: OK');
// Pendientes
const fk=k=>Buffer.from(k,'utf8').toString('base64url');
const sessions={[fk('Cadete|Cad. Masc Negre|1|2026-12-28')]:{tipo:'HIIT 1'}};
assert.equal(hasPending('Cadete|Cad. Masc Negre',sessions,{}, {},'2026-12-30'),true);
assert.equal(hasPending('Cadete|Cad. Masc Negre',sessions,{[fk('Cadete|Cad. Masc Negre|1|2026-12-28')]:{status:'ok'}},{},'2026-12-30'),false);
assert.equal(hasPending('Cadete|Cad. Masc Negre',sessions,{},{[fk('Cadete|Cad. Masc Negre|1|2026-12-28')]:true},'2026-12-30'),true); // partido+sesión: sigue pendiente
assert.equal(hasPending('Juvenil|Juv. Fem',sessions,{},{},'2026-12-30'),false);
console.log('pendientes: OK');
// Hora Madrid: 20:30 UTC invierno = 21:30; 19:30 UTC verano = 21:30
assert.deepEqual([madridNow(new Date('2026-12-30T20:30:00Z')).hour,madridNow(new Date('2026-12-30T20:30:00Z')).minute],[21,30]);
assert.deepEqual([madridNow(new Date('2027-07-01T19:30:00Z')).hour,madridNow(new Date('2027-07-01T19:30:00Z')).minute],[21,30]);
console.log('cron 21:30 Madrid: OK');
console.log('TODAS LAS PRUEBAS PUSH OK');
import { verifyFirebaseUser, feedbackPushPayload, handleFeedbackPush } from '../worker.js';
assert.equal(await verifyFirebaseUser(new Request('https://x.test/',{headers:{Authorization:'Bearer tok'}}), async()=>({ok:true,json:async()=>({users:[{localId:'uid1'}]})})),'uid1');
assert.equal(await verifyFirebaseUser(new Request('https://x.test/')),null);
assert.match(feedbackPushPayload('Infantil Masc Vermell','HIIT 1'),/Nou feedback/);
const noauth=await handleFeedbackPush(new Request('https://x.test/api/feedback-push',{method:'POST',body:'{}'}),{...env,FIREBASE_SERVICE_ACCOUNT_JSON:'{}'});
assert.equal(noauth.status,401);
console.log('feedback admin auth/payload: OK');
