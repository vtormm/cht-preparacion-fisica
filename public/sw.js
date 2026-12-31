const V='cht-v25';
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(V).then(c=>c.addAll(['/','/manifest.json','/icon-192.png'])).catch(()=>{}));});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==V).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});
self.addEventListener('fetch',e=>{
  const r=e.request;if(r.method!=='GET')return;const u=new URL(r.url);
  if(/firebasedatabase\.app|googleapis|identitytoolkit/.test(u.hostname))return;
  if(r.mode==='navigate'||u.pathname==='/'||u.pathname.endsWith('/index.html')){
    e.respondWith(fetch(r).then(res=>{if(res.ok){const cp=res.clone();caches.open(V).then(c=>c.put('/',cp));}return res;}).catch(()=>caches.match('/').then(hit=>hit||new Response('Sense connexió i sense còpia guardada. Torna-ho a provar amb cobertura.',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}}))));return;}
  e.respondWith(caches.match(r).then(hit=>{const net=fetch(r).then(res=>{if(res&&(res.ok||res.type==='opaque')){const cp=res.clone();caches.open(V).then(c=>c.put(r,cp));}return res;}).catch(()=>hit);return hit||net;}));
});

self.addEventListener('push',e=>{
  let data={title:'CHT — Preparació Física',body:'Tens una valoració pendent a l\u2019app del CHT.',url:'/'};
  try{if(e.data){const j=e.data.json();data={...data,...j};}}catch(_){try{data.body=e.data.text()||data.body;}catch(__){}}
  e.waitUntil(self.registration.showNotification(data.title,{body:data.body,icon:'/icon-192.png',badge:'/icon-192.png',tag:data.tag||'cht-valoracio-pendent',data:{url:data.url||'/'}}));
});
self.addEventListener('notificationclick',e=>{
  e.notification.close();
  const url=(e.notification.data&&e.notification.data.url)||'/';
  e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(list=>{
    for(const c of list){if('focus' in c){c.navigate(url).catch(()=>{});return c.focus();}}
    return clients.openWindow(url);
  }));
});
