import assert from 'node:assert';
import { readFileSync } from 'node:fs';
const html=readFileSync(new URL('../public/index.html',import.meta.url),'utf8');
const grab=(re)=>{const m=html.match(re);assert.ok(m,String(re));return m[0];};
const src=[
 grab(/function _normTxt\(x\)\{[^}]+\}/),
 grab(/function fixTypos\(x\)\{[\s\S]*?\n\}/),
 grab(/function hiitTotalMin\(s\)\{[^}]+\}/),
 grab(/function hiitDoseLabel\(s\)\{[^}]+\}/),
 grab(/function normalizeBibEntry\(entry\)\{[\s\S]*?\n\}\nfunction isPlaceholderPdfUrl/).replace(/\nfunction isPlaceholderPdfUrl$/,'')
].join('\n');
const {normalizeBibEntry,hiitDoseLabel}=new Function(src+';return{normalizeBibEntry,hiitDoseLabel};')();
// Entrada contradictòria tipus producció antiga: sub/desc/hiit 9' 2x45/15
const bad=normalizeBibEntry({id:'hiit1',name:'HIIT 1',tipo:'HIIT',sub:"9' · 2×45/15",carga:'Alta',mat:[],desc:"Circuit de 9 minuts, 2 sèries de 45/15.",hiit:{work:45,rest:15,series:2,sRest:60},ex:[{n:'Esquats amb salt',d:'45″'}]});
assert.equal(bad.sub,'Individual · Sense material');
assert.deepEqual(bad.hiit,{work:40,rest:20,series:3,sRest:60});
assert.match(bad.desc,/3 sèries de 40 segons/);assert.match(bad.desc,/28 minuts/);
assert.doesNotMatch(bad.desc,/45|9 minuts/);
assert.equal(bad.ex.length,9);assert.ok(bad.ex.every(x=>x.d==='40″'));
assert.equal(hiitDoseLabel(bad),'3×40″/20″ · 28 min');
// Gym sense exercicis ni material (com Firebase) -> guia
const gym=normalizeBibEntry({id:'gym',name:'Gym divendres',tipo:'Gym',sub:'Força explosiva',carga:'Alta-Màxima',mat:[],desc:'Sessió de gimnàs com marca la guia.',ex:[]});
assert.equal(gym.carga,'Baixa-Mitjana');
assert.deepEqual(gym.ex.map(x=>x.n),['Press banca explosiu','Sentadella jump','Olímpic','Depth jumps','Rotadors / Face pull','Core']);
assert.ok(gym.mat.length>=3);
// Superfícies unificades
assert.match(html,/hiitDoseLabel\(s\)/);assert.match(html,/Dosi/);assert.match(html,/PRES\.session\.dose/);
assert.match(html,/Versió 28/);
console.log('HIIT1/GYM OK');
