/* Service worker: guarda la app en el celular para que abra rápido y sin señal.
   Al cambiar algún archivo, subir el número de VERSION para que los celulares bajen lo nuevo. */
const VERSION = 'alarma-v1.1';
const ARCHIVOS = ['./', 'index.html', 'app.js', 'jsQR.js', 'manifest.webmanifest', 'icon-192.png', 'icon-512.png'];
self.addEventListener('install', ev => { ev.waitUntil(caches.open(VERSION).then(c => c.addAll(ARCHIVOS)).then(() => self.skipWaiting())); });
self.addEventListener('activate', ev => {
  ev.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
// Primero la red (para tener siempre la última versión); si no hay señal, lo guardado.
self.addEventListener('fetch', ev => {
  if (ev.request.method !== 'GET' || new URL(ev.request.url).origin !== location.origin) return;
  ev.respondWith(
    fetch(ev.request).then(r => { if (r.ok) { const copia = r.clone(); caches.open(VERSION).then(c => c.put(ev.request, copia)); } return r; })
      .catch(() => caches.match(ev.request, { ignoreSearch: true }).then(r => r || caches.match('index.html')))
  );
});

// ---------------------------------------------------------------- avisos push (v1.1)
// El aviso llega cifrado con la llave de este celular para esa alarma: se descifra acá adentro.
function abrirDB() {
  return new Promise((ok, mal) => { const r = indexedDB.open('alarma', 1); r.onupgradeneeded = () => r.result.createObjectStore('llaves'); r.onsuccess = () => ok(r.result); r.onerror = () => mal(r.error); });
}
async function llaveDe(id) {
  const db = await abrirDB();
  return new Promise(ok => { const r = db.transaction('llaves').objectStore('llaves').get(id); r.onsuccess = () => ok(r.result || null); r.onerror = () => ok(null); });
}
function b64d(t) { t = String(t).replace(/-/g, '+').replace(/_/g, '/'); while (t.length % 4) t += '='; const s = atob(t); const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i); return o; }
self.addEventListener('push', ev => {
  ev.waitUntil((async () => {
    let titulo = 'Alarma', cuerpo = 'Hay una novedad en la alarma. Abrí la app para ver.', etiqueta = 'alarma';
    try {
      const p = ev.data.json(); const id = p.u + '/' + p.d; etiqueta = id;
      const ll = await llaveDe(id);
      if (ll) {
        titulo = ll.a || titulo;
        const k = await crypto.subtle.importKey('raw', b64d(ll.k), 'AES-GCM', false, ['decrypt']);
        const txt = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(p.e.i), additionalData: new TextEncoder().encode(p.u + '|' + p.d + '|p'), tagLength: 128 }, k, b64d(p.e.c)));
        const m = JSON.parse(txt); if (m.nm) titulo = m.nm; if (m.m) cuerpo = m.m;
      }
    } catch (e) {}
    await self.registration.showNotification(titulo, { body: cuerpo, icon: 'icon-192.png', badge: 'icon-192.png', tag: etiqueta + '|' + Date.now(), renotify: true, data: { url: './' } });
  })());
});
self.addEventListener('notificationclick', ev => {
  ev.notification.close();
  ev.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(cs => { for (const c of cs) { if ('focus' in c) return c.focus(); } return self.clients.openWindow('./'); }));
});
