// Tanda P1 (auditoría 2026-12-31): regresiones de código + worker.
// La verificación de interfaz vive en la preview local con datos ficticios.
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { hasPending } from '../worker.js';

const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const has = (re, label) => { assert.match(html, re, label); console.log('OK', label); };
const hasnt = (re, label) => { assert.doesNotMatch(html, re, label); console.log('OK', label); };

// 1. Botón Marcar vist en admin
has(/fb-seen-btn[\s\S]*?toggleFbSeen\(/, 'botón Marcar vist llama a toggleFbSeen');
// 2. Días de entreno en Ajustos
has(/id="settings-train-days"/, 'selector de días en Ajustos');
has(/'train-days-selector','settings-train-days'/, 'selectores de días sincronizados');
// 3. Ajustos sin equipo: pestañas fuera de ent-main
assert.ok(html.indexOf('class="ent-tab-row"') < html.indexOf('id="ent-main"'), 'pestañas fuera de ent-main');
console.log('OK pestañas accesibles sin equipo');
has(/t==='setmana'&&!hasTeam/, 'placeholder solo en Setmana sin equipo');
// 4. Sesión oculta sin detalle entrenador
has(/function bibVisibleByName/, 'bibVisibleByName existe');
has(/const lib=bibVisibleByName\(s\.tipo\)/, 'detalle/presentación usan sesión visible');
// 5. Partido+sesión visible/export
has(/scell-stack/, 'planificador apila partido+sesión');
has(/\(sessió\)/, 'export resum incluye sesión con partido');
hasnt(/if\(gP\(key\)\)continue;if\(s\)\{sessions\+\+/, 'export feedback no salta sesión con partido');
// 6. RPE/nota no marcan Feta ni push duplicado
hasnt(/data\.status='ok'/, 'ningún guardado auto-marca Feta');
hasnt(/onpointerup="[^"]*saveFbField/, 'slider RPE guarda una sola vez (onchange)');
has(/_fbPushSent\[fk\(key\)\]===sig/, 'push feedback deduplicado por firma');
has(/fb\?\.status&&fb\?\.rpe/, 'RPE borrador no cuenta en cargas');
// 7. Push admin solo con suscripción real
has(/box\.checked=pref&&!!subsc/, 'checkbox admin exige suscripción en este móvil');
has(/Sense subscripció en aquest mòbil no s/, 'sin suscripción no se activa la preferencia');
// 8. HIIT solo tipo HIIT
has(/if\(e\.tipo!=='HIIT'\)delete e\.hiit/, 'normalizeBibEntry quita hiit en no-HIIT');
has(/s\.tipo==='HIIT'&&s\.hiit/, 'duración tarjeta solo HIIT');
has(/syncBibHiitBox/, 'caja temporizador según tipo');
// 9. Càrregues RPE visible y leyenda coincidente
has(/yAxisID:'y1'/, 'RPE con eje propio');
has(/CARGA_COL=\{baja:\{bg:'#BBF7D0',bd:'#166534'\}/, 'colores carga únicos leyenda/barra/tabla');
has(/B · Baixa/, 'leyenda con abreviaturas B/M/A/MX');
// 10. Contraste auth claro
has(/html\[data-theme="dark"\] \.auth-link\{color:#F08090\}/, 'rosa auth solo en oscuro');
hasnt(/^\.auth-link\{color:#F08090\}/m, 'sin rosa pálido en claro');
// 11. Modales avisan cambios sin guardar
has(/function confirmCloseModal/, 'confirmCloseModal existe');
has(/Tens canvis sense desar/, 'aviso de cambios sin guardar');
has(/markModalClean\('bib-modal-overlay'/, 'modal biblioteca con foto inicial');
has(/markModalClean\('modal-overlay'/, 'modal sesión con foto inicial');
has(/markModalClean\('auth-overlay'/, 'modal auth con foto inicial');
has(/markModalClean\('copy-week-overlay'/, 'modal copiar semana con foto inicial');

// Worker: partido+sesión sigue pendiente; partido solo no; con estado no.
const fk = k => Buffer.from(k, 'utf8').toString('base64url');
const key = fk('Cadete|Cad. Masc Negre|5|2026-12-28');
const sessions = { [key]: { tipo: 'Carrera contínua' } };
assert.equal(hasPending('Cadete|Cad. Masc Negre', sessions, {}, { [key]: true }, '2027-01-02'), true);
assert.equal(hasPending('Cadete|Cad. Masc Negre', {}, {}, { [key]: true }, '2027-01-02'), false);
assert.equal(hasPending('Cadete|Cad. Masc Negre', sessions, { [key]: { status: 'ok' } }, { [key]: true }, '2027-01-02'), false);
assert.equal(hasPending('Cadete|Cad. Masc Negre', sessions, { [key]: { rpe: 10, note: 'borrador' } }, {}, '2027-01-02'), true);
console.log('OK worker: partido+sesión pendiente, borrador RPE/nota pendiente');
console.log('TODAS LAS PRUEBAS P1 OK');
