/* Service worker: guarda la app en el celular para que abra rápido y sin señal.
   Al cambiar algún archivo, subir el número de VERSION para que los celulares bajen lo nuevo. */
const VERSION = 'alarma-v1.0';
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
