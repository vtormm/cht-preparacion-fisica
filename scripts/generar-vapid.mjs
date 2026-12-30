// Genera el par VAPID al desplegar. La privada va directa a secreto de
// Cloudflare por stdin (nunca se imprime ni se guarda en el repo).
// Uso: node scripts/generar-vapid.mjs | tee /tmp/vapid-publica.txt
// Después: pegar la pública en VAPID_PUBLIC_KEY (index.html) y como secreto.
import { execFileSync } from 'node:child_process';
const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
const pub = Buffer.from(raw).toString('base64url');
execFileSync('npx', ['wrangler', 'secret', 'put', 'VAPID_PRIVATE_JWK'], { input: JSON.stringify(jwk), stdio: ['pipe', 'inherit', 'inherit'] });
execFileSync('npx', ['wrangler', 'secret', 'put', 'VAPID_PUBLIC_KEY'], { input: pub, stdio: ['pipe', 'inherit', 'inherit'] });
console.log('VAPID_PUBLIC_KEY=' + pub);
