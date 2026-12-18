/* App de la alarma (PWA) v1.1 (avisos push)
   - Se conecta por WebSocket seguro (wss) al broker MQTT de cada alarma.
   - Todo lo que va y viene con la central está cifrado y firmado con AES-256-GCM
     con una llave propia de ESTE celular (la entregó el QR). El broker no puede leer ni falsificar nada.
   - Los datos de cada alarma quedan guardados solo en este celular (localStorage).
*/
'use strict';
const VERSION = '1.1';
const enc = new TextEncoder(), dec = new TextDecoder();
const $ = id => document.getElementById(id);

// ---------------------------------------------------------------- utilidades
function b64e(u8) { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); }
function b64d(s) { const bin = atob(s); return Uint8Array.from(bin, c => c.charCodeAt(0)); }
function b64uDecodeTexto(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
  return dec.decode(b64d(s));
}
async function importarLlave(b64) { return crypto.subtle.importKey('raw', b64d(b64), 'AES-GCM', false, ['encrypt', 'decrypt']); }
async function cifrar(key, aad, txt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad), tagLength: 128 }, key, enc.encode(txt)));
  return { i: b64e(iv), c: b64e(c) };
}
async function descifrar(key, aad, env) {
  const p = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(env.i), additionalData: enc.encode(aad), tagLength: 128 }, key, b64d(env.c));
  return dec.decode(p);
}
function hace(t) {
  if (!t || t < 1700000000) return '';
  const s = Math.max(0, Math.round(Date.now() / 1000 - t));
  if (s < 60) return 'recién';
  if (s < 3600) return 'hace ' + Math.round(s / 60) + ' min';
  if (s < 86400) return 'hace ' + Math.round(s / 3600) + ' h';
  return 'hace ' + Math.round(s / 86400) + ' días';
}
function horaCorta(t) { if (!t || t < 1700000000) return ''; const d = new Date(t * 1000); return d.toLocaleDateString([], { day: '2-digit', month: '2-digit' }) + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }

// ---------------------------------------------------------------- cliente MQTT 3.1.1 mínimo sobre WebSocket
class MiniMqtt {
  constructor(url, clientId, user, pass) {
    Object.assign(this, { url, clientId, user, pass });
    this.buf = new Uint8Array(0); this.pid = 1; this.conectado = false;
    this.onconnect = () => {}; this.onmessage = () => {}; this.onclose = () => {};
  }
  static str(s) { const b = enc.encode(s); return [b.length >> 8, b.length & 255, ...b]; }
  static largo(n) { const o = []; do { let d = n % 128; n = Math.floor(n / 128); if (n > 0) d |= 128; o.push(d); } while (n > 0); return o; }
  paquete(tipo, cuerpo) { return new Uint8Array([tipo, ...MiniMqtt.largo(cuerpo.length), ...cuerpo]); }
  enviar(p) { if (this.ws && this.ws.readyState === 1) this.ws.send(p); }
  connect() {
    try { this.ws = new WebSocket(this.url, ['mqtt']); } catch (e) { setTimeout(() => this.onclose('URL inválida'), 0); return; }
    this.ws.binaryType = 'arraybuffer';
    this.ws.onopen = () => {
      const flags = 0x02 | (this.user ? 0x80 : 0) | (this.pass ? 0x40 : 0);
      const cuerpo = [...MiniMqtt.str('MQTT'), 4, flags, 0, 60, ...MiniMqtt.str(this.clientId)];
      if (this.user) cuerpo.push(...MiniMqtt.str(this.user));
      if (this.pass) cuerpo.push(...MiniMqtt.str(this.pass));
      this.enviar(this.paquete(0x10, cuerpo));
    };
    this.ws.onmessage = ev => this.recibir(new Uint8Array(ev.data));
    this.ws.onclose = () => { const era = this.conectado; this.conectado = false; clearInterval(this.ping); this.onclose(this.motivo || (era ? 'se cortó' : 'no se pudo conectar')); };
    this.ws.onerror = () => {};
  }
  close() { this.motivo = 'cerrado'; try { this.enviar(new Uint8Array([0xE0, 0])); this.ws.close(); } catch (e) {} }
  subscribe(topicos) {
    const id = this.pid++ & 0xFFFF || 1; const cuerpo = [id >> 8, id & 255];
    for (const t of topicos) cuerpo.push(...MiniMqtt.str(t), 0);
    this.enviar(this.paquete(0x82, cuerpo));
  }
  publish(topic, texto, retener) { this.enviar(this.paquete(0x30 | (retener ? 1 : 0), [...MiniMqtt.str(topic), ...enc.encode(texto)])); }
  recibir(datos) {
    const b = new Uint8Array(this.buf.length + datos.length); b.set(this.buf); b.set(datos, this.buf.length); this.buf = b;
    for (;;) {
      if (this.buf.length < 2) return;
      let mult = 1, largo = 0, i = 1, d;
      do { if (i >= this.buf.length) return; d = this.buf[i++]; largo += (d & 127) * mult; mult *= 128; } while (d & 128);
      if (this.buf.length < i + largo) return;
      const tipo = this.buf[0], cuerpo = this.buf.slice(i, i + largo); this.buf = this.buf.slice(i + largo);
      this.procesar(tipo, cuerpo);
    }
  }
  procesar(tipo, c) {
    const t = tipo & 0xF0;
    if (t === 0x20) {   // CONNACK
      if (c[1] === 0) { this.conectado = true; this.ping = setInterval(() => this.enviar(new Uint8Array([0xC0, 0])), 45000); this.onconnect(); }
      else { this.motivo = (c[1] === 4 || c[1] === 5) ? 'usuario o clave del servidor incorrectos' : 'el servidor rechazó la conexión (' + c[1] + ')'; this.ws.close(); }
    } else if (t === 0x30) {   // PUBLISH
      const qos = (tipo >> 1) & 3, retenido = !!(tipo & 1);
      const lt = (c[0] << 8) | c[1]; const topic = dec.decode(c.slice(2, 2 + lt)); let p = 2 + lt;
      if (qos > 0) { const id = [c[p], c[p + 1]]; p += 2; if (qos === 1) this.enviar(new Uint8Array([0x40, 2, ...id])); }
      this.onmessage(topic, dec.decode(c.slice(p)), retenido);
    }
  }
}

// ---------------------------------------------------------------- datos guardados en el celular
let alarmas = [];
try { alarmas = JSON.parse(localStorage.getItem('alarmas') || '[]'); } catch (e) { alarmas = []; }
let sel = localStorage.getItem('sel') || '';
function guardar() { localStorage.setItem('alarmas', JSON.stringify(alarmas)); localStorage.setItem('sel', sel); guardarLlavesSW(); }
const vivo = {};   // por alarma: { mqtt, key, estado, on, pend, reintento }

function validarAlta(a) {
  return a && a.v === 1 && typeof a.h === 'string' && a.h && typeof a.u === 'string' && a.u && typeof a.d === 'string' && a.d
    && typeof a.k === 'string' && b64d(a.k).length === 32 && typeof a.pw === 'string';
}
function importarCodigo(texto) {
  texto = (texto || '').trim();
  const m = texto.match(/alta=([A-Za-z0-9_\-]+)/); const cod = m ? m[1] : texto;
  let a; try { a = JSON.parse(b64uDecodeTexto(cod)); } catch (e) { return 'No reconozco ese código. Pedí que te muestren el QR de nuevo.'; }
  if (!validarAlta(a)) return 'El código está incompleto o dañado.';
  const id = a.u + '/' + a.d;
  const reg = { id, a: String(a.a || 'Alarma').slice(0, 40), h: a.h, wp: a.wp || 8084, pa: a.pa || '/mqtt', u: a.u, pw: a.pw, d: a.d, k: a.k, n: a.n || '', pu: typeof a.pu === 'string' ? a.pu : '' };
  const i = alarmas.findIndex(x => x.id === id || (x.u === a.u && x.h === a.h));
  if (i >= 0) { desconectar(alarmas[i].id); alarmas[i] = reg; } else alarmas.push(reg);
  sel = id; guardar();
  return '';
}

// ---------------------------------------------------------------- conexión con cada alarma
const raiz = al => 'alarma/' + al.u + '/';
async function conectar(al) {
  if (vivo[al.id] && vivo[al.id].mqtt) return;
  const v = vivo[al.id] = vivo[al.id] || { estado: null, on: null, pend: {}, intentos: 0 };
  try { v.key = v.key || await importarLlave(al.k); } catch (e) { v.txtCon = 'El código de esta alarma está dañado: volvé a agregarla.'; pintar(); return; }
  const url = 'wss://' + al.h + ':' + al.wp + al.pa;
  const cid = 'app-' + al.u + '-' + al.d + '-' + Math.random().toString(36).slice(2, 7);
  const m = v.mqtt = new MiniMqtt(url, cid, al.u, al.pw);
  v.txtCon = 'Conectando...'; v.claseCon = ''; pintar();
  m.onconnect = () => {
    v.intentos = 0; v.txtCon = 'Conectada al servidor'; v.claseCon = 'ok';
    m.subscribe([raiz(al) + 'on', raiz(al) + 'e/' + al.d, raiz(al) + 'r/' + al.d]);
    pintar();
    setTimeout(() => { if (!v.estado) ordenar(al, 'estado', '', true); }, 2500);   // si no llegó el estado guardado, pedirlo
  };
  m.onmessage = async (topic, texto) => {
    if (topic === raiz(al) + 'on') { v.on = texto === '1'; pintar(); return; }
    if (!texto) { if (topic.endsWith('/e/' + al.d)) { v.revocado = true; pintar(); } return; }
    const tipo = topic.endsWith('/e/' + al.d) ? 'e' : topic.endsWith('/r/' + al.d) ? 'r' : '';
    if (!tipo) return;
    let datos;
    try { datos = JSON.parse(await descifrar(v.key, al.u + '|' + al.d + '|' + tipo, JSON.parse(texto))); }
    catch (e) { return; }   // no firmado por la central: se ignora
    if (tipo === 'e') {
      v.estado = datos; v.revocado = false;
      if (typeof datos.pu === 'string' && /^https:\/\//.test(datos.pu) && datos.pu !== al.pu) { al.pu = datos.pu; guardar(); if (al.av) anotarAvisos(al); }   // v1.1: la central dice dónde anotarse
      pintar();
    }
    else { const p = v.pend[datos.n]; if (p) { delete v.pend[datos.n]; clearTimeout(p.t); if (!p.silencio) mostrarMsg(datos.m, datos.ok ? 'ok' : 'mal'); } }
  };
  m.onclose = motivo => {
    if (v.mqtt !== m) return;   // conexión vieja (ya reemplazada)
    v.mqtt = null;
    if (motivo === 'cerrado') return;
    v.intentos++; v.claseCon = 'mal';
    v.txtCon = navigator.onLine === false ? 'Este celular no tiene internet' : 'Sin conexión con el servidor (' + motivo + '). Reintentando...';
    pintar();
    clearTimeout(v.reintento);
    if (document.visibilityState === 'visible') v.reintento = setTimeout(() => conectar(al), Math.min(30000, 2000 * v.intentos));
  };
  m.connect();
}
function desconectar(id) { const v = vivo[id]; if (v) { clearTimeout(v.reintento); const m = v.mqtt; v.mqtt = null; v.claseCon = ''; v.txtCon = 'Conectando...'; if (m) m.close(); } }
function conectarTodas() { alarmas.forEach(conectar); }
function desconectarTodas() { Object.keys(vivo).forEach(desconectar); }

async function ordenar(al, accion, pin, silencio) {
  const v = vivo[al.id];
  if (!v || !v.mqtt || !v.mqtt.conectado) { if (!silencio) mostrarMsg('Sin conexión con el servidor. Probá en unos segundos.', 'mal'); return; }
  // número de orden: siempre creciente (la central rechaza repetidos)
  const claveN = 'n_' + al.id; let n = Date.now(); const ult = Number(localStorage.getItem(claveN) || 0);
  if (n <= ult) n = ult + 1; localStorage.setItem(claveN, String(n));
  const cuerpo = { n, a: accion }; if (pin) cuerpo.p = pin;
  const env = await cifrar(v.key, al.u + '|' + al.d + '|c', JSON.stringify(cuerpo));
  v.mqtt.publish(raiz(al) + 'c', JSON.stringify({ d: al.d, i: env.i, c: env.c }), false);
  if (!silencio) mostrarMsg('Enviando...', '');
  v.pend[n] = { silencio, t: setTimeout(() => { delete v.pend[n]; if (!silencio) mostrarMsg(v.on === false ? 'La central está desconectada de internet: la orden no llegó.' : 'La central no respondió. Revisá el estado y probá de nuevo.', 'mal'); }, 12000) };
}

// ---------------------------------------------------------------- pantalla
let tMsg;
function mostrarMsg(t, clase) { const m = $('msg'); m.textContent = t; m.className = 'msg ' + (clase || ''); clearTimeout(tMsg); if (clase) tMsg = setTimeout(() => m.classList.add('oculto'), 8000); }
const COLORES = { DESARMADA: '#28a745', TOTAL: '#dc3545', PARCIAL: '#fd7e14', DISPARADA: '#8b0000' };
const NOMBRES = { DESARMADA: 'DESACTIVADA', TOTAL: 'ACTIVADA TOTAL', PARCIAL: 'ACTIVADA PARCIAL', DISPARADA: '🚨 DISPARADA' };

function linea(info, rotulo, valor) { const d = document.createElement('div'); const b = document.createElement('b'); b.textContent = rotulo + ': '; d.appendChild(b); d.appendChild(document.createTextNode(valor)); info.appendChild(d); }

function pintar() {
  const al = alarmas.find(x => x.id === sel) || alarmas[0];
  if (al) sel = al.id;
  // pestañas
  const tabs = $('tabs'); tabs.innerHTML = '';
  tabs.classList.toggle('oculto', alarmas.length < 2);
  alarmas.forEach(x => { const b = document.createElement('button'); b.textContent = (vivo[x.id] && vivo[x.id].estado ? vivo[x.id].estado.nm : x.a); if (x.id === sel) b.className = 'active'; b.onclick = () => { sel = x.id; guardar(); $('msg').classList.add('oculto'); pintar(); }; tabs.appendChild(b); });
  if (!al || modoAlta) { $('vistaAlarma').classList.add('oculto'); $('vistaAlta').classList.remove('oculto'); $('bVolver').classList.toggle('oculto', !al); $('titulo').textContent = al ? 'Agregar alarma' : 'Alarma'; return; }
  $('vistaAlta').classList.add('oculto'); $('vistaAlarma').classList.remove('oculto');
  const v = vivo[al.id] || {}; const e = v.estado;
  $('titulo').textContent = (e && e.nm) || al.a;
  const con = $('conexion');
  if (v.revocado) { con.textContent = '⛔ Este celular fue dado de baja en esta alarma. Pedí un QR nuevo.'; con.className = 'conexion mal'; }
  else if (v.claseCon === 'ok' && v.on === false) { con.textContent = '⚠️ La central de la alarma está DESCONECTADA de internet (o sin luz y sin batería). Lo de abajo es lo último que se supo.'; con.className = 'conexion mal'; }
  else if (v.claseCon === 'ok' && v.on) { con.textContent = '✅ Central en línea' + (e && e.t ? ' · actualizado ' + hace(e.t) : ''); con.className = 'conexion ok'; }
  else { con.textContent = v.txtCon || 'Conectando...'; con.className = 'conexion ' + (v.claseCon || ''); }
  pintarAvisos(al);
  const ban = $('banner');
  if (e) { ban.textContent = NOMBRES[e.s] || e.s; ban.style.backgroundColor = COLORES[e.s] || '#6c757d'; }
  else { ban.textContent = 'Esperando estado...'; ban.style.backgroundColor = '#6c757d'; }
  const info = $('info'); info.innerHTML = '';
  if (e) {
    if (e.ab) linea(info, '⚠️ Abiertas ahora', e.ab);
    if (e.an) linea(info, '🚫 Anuladas', e.an);
    linea(info, '🔌 Luz', e.ca ? 'OK' : 'CORTE (anda a batería)');
    if (e.b) linea(info, '🔋 Batería', Number(e.b).toFixed(1) + ' V');
    if (e.ev) linea(info, '🕒 Último cambio', e.ev + (e.evt ? ' (' + horaCorta(e.evt) + ')' : ''));
  } else info.textContent = 'Todavía no llegó el estado de la central.';
  const listo = v.claseCon === 'ok' && !v.revocado;
  ['bTotal', 'bParcial', 'bDesarmar', 'bPanico'].forEach(b => $(b).disabled = !listo);
}

// ---------------------------------------------------------------- botones
let modoAlta = false;
const actual = () => alarmas.find(x => x.id === sel);
function armar(accion) {
  const al = actual(); if (!al) return; const e = (vivo[al.id] || {}).estado;
  if (e && e.ab && !confirm('Hay zonas abiertas ahora: ' + e.ab + '.\nSi activás la alarma puede sonar enseguida.\n¿Activar igual?')) return;
  ordenar(al, accion);
}
$('bTotal').onclick = () => armar('total');
$('bParcial').onclick = () => armar('parcial');
$('bPanico').onclick = () => { const al = actual(); if (al && confirm('¿Disparar el PÁNICO?\nSuena la sirena y se avisa a todos.')) ordenar(al, 'panico'); };
$('bDesarmar').onclick = () => { $('pin').value = ''; $('modalPin').classList.remove('oculto'); setTimeout(() => $('pin').focus(), 50); };
$('bPinCancel').onclick = () => $('modalPin').classList.add('oculto');
$('bPinOk').onclick = () => { const p = $('pin').value.trim(); $('modalPin').classList.add('oculto'); const al = actual(); if (al && p) ordenar(al, 'desarmar', p); };
$('pin').onkeydown = ev => { if (ev.key === 'Enter') $('bPinOk').click(); };
$('bAgregar2').onclick = () => { modoAlta = true; pintar(); };
$('bVolver').onclick = () => { modoAlta = false; pararCamara(); pintar(); };
$('bQuitar').onclick = () => {
  const al = actual(); if (!al) return;
  if (!confirm('¿Quitar "' + al.a + '" de este celular?\nPara volver a agregarla vas a necesitar un QR nuevo.')) return;
  if (al.av) borrarAvisos(al);
  desconectar(al.id); delete vivo[al.id]; localStorage.removeItem('n_' + al.id);
  alarmas = alarmas.filter(x => x.id !== al.id); sel = alarmas[0] ? alarmas[0].id : ''; guardar(); pintar();
};
$('bPegarVer').onclick = () => $('pegar').classList.toggle('oculto');
$('bPegarOk').onclick = () => { const err = importarCodigo($('txtCodigo').value); if (err) { alert(err); return; } $('txtCodigo').value = ''; $('pegar').classList.add('oculto'); altaLista(); };

function altaLista() {
  modoAlta = false; pararCamara(); conectarTodas(); pintar();
  const al = actual();
  mostrarMsg('✅ Alarma "' + (al ? al.a : '') + '" agregada' + (al && al.n ? ' para ' + al.n : '') + '.', 'ok');
}

// ---------------------------------------------------------------- cámara + lector de QR (jsQR)
let stream = null, buscando = false;
$('bEscanear').onclick = async () => {
  try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false }); }
  catch (e) { alert('No se pudo abrir la cámara. Dale permiso a la app para usar la cámara, o usá "Pegar código".'); return; }
  const v = $('video'); v.srcObject = stream; await v.play(); $('camara').classList.remove('oculto'); buscando = true;
  const cv = document.createElement('canvas'); const ctx = cv.getContext('2d', { willReadFrequently: true });
  const mirar = () => {
    if (!buscando) return;
    if (v.videoWidth) {
      const esc = Math.min(1, 640 / v.videoWidth); cv.width = v.videoWidth * esc; cv.height = v.videoHeight * esc;
      ctx.drawImage(v, 0, 0, cv.width, cv.height);
      const img = ctx.getImageData(0, 0, cv.width, cv.height);
      const r = window.jsQR ? jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' }) : null;
      if (r && r.data) {
        const err = importarCodigo(r.data);
        if (!err) { altaLista(); return; }
        pararCamara(); alert(err); return;
      }
    }
    requestAnimationFrame(mirar);
  };
  mirar();
};
function pararCamara() { buscando = false; if (stream) { stream.getTracks().forEach(t => t.stop()); stream = null; } $('camara').classList.add('oculto'); }
$('bCancelarCam').onclick = pararCamara;

// ---------------------------------------------------------------- avisos push (v1.1)
// Las llaves quedan también en IndexedDB para que el service worker pueda descifrar los avisos.
function abrirDB() {
  return new Promise((ok, mal) => { const r = indexedDB.open('alarma', 1); r.onupgradeneeded = () => r.result.createObjectStore('llaves'); r.onsuccess = () => ok(r.result); r.onerror = () => mal(r.error); });
}
async function guardarLlavesSW() {
  try {
    const db = await abrirDB(); const tx = db.transaction('llaves', 'readwrite'); const st = tx.objectStore('llaves');
    st.clear(); alarmas.forEach(x => st.put({ k: x.k, a: x.a }, x.u + '/' + x.d));
  } catch (e) {}
}
const pushPosible = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
const esIphone = /iphone|ipad|ipod/i.test(navigator.userAgent);
function tokenAvisos(al) { if (!al.tok) { al.tok = b64e(crypto.getRandomValues(new Uint8Array(18))).replace(/[+/=]/g, 'x'); guardar(); } return al.tok; }
async function suscripcion(pu, pedir) {
  const reg = await navigator.serviceWorker.ready;
  const r = await fetch(pu + 'vapid'); if (!r.ok) throw new Error('el programa de avisos no responde (' + r.status + ')');
  const clave = (await r.json()).k;
  let sub = await reg.pushManager.getSubscription();
  if (sub && sub.options && sub.options.applicationServerKey) {
    const actual = b64e(new Uint8Array(sub.options.applicationServerKey)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    if (actual !== clave) { await sub.unsubscribe(); sub = null; }
  }
  if (!sub && pedir) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64d(clave.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((clave.length + 3) % 4)) });
  return sub;
}
async function anotarAvisos(al, pedir) {
  const sub = await suscripcion(al.pu, pedir); if (!sub) throw new Error('no hay permiso de notificaciones');
  const r = await fetch(al.pu + 'anotar', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ u: al.u, d: al.d, tok: tokenAvisos(al), sub: sub.toJSON() }) });
  if (!r.ok) throw new Error(await r.text());
}
async function borrarAvisos(al) {
  try { await fetch(al.pu + 'borrar', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ u: al.u, d: al.d, tok: tokenAvisos(al) }) }); } catch (e) {}
}
function pintarAvisos(al) {
  const c = $('avisos'); c.innerHTML = '';
  if (!al.pu) { c.classList.add('oculto'); return; }
  c.classList.remove('oculto');
  const linea = t => { const p = document.createElement('div'); p.textContent = t; c.appendChild(p); };
  const boton = (t, clase, fn) => { const b = document.createElement('button'); b.className = 'btn ' + clase; b.textContent = t; b.onclick = fn; c.appendChild(b); };
  if (!pushPosible()) {
    linea(esIphone && !standalone ? '🔔 Para recibir avisos en el iPhone, primero agregá la app a la pantalla de inicio (Compartir → "Agregar a inicio") y abrila desde el ícono.' : '🔕 Este celular o navegador no permite avisos. Probá con Chrome (Android) o Safari (iPhone, app agregada a inicio).');
    return;
  }
  if (al.av && Notification.permission === 'granted') {
    linea('🔔 Avisos activados en este celular.');
    boton('🔕 Desactivar avisos', 'gris', async () => { await borrarAvisos(al); al.av = false; guardar(); pintar(); });
  } else if (Notification.permission === 'denied') {
    linea('🔕 Los avisos están bloqueados para esta app. Activalos en Ajustes del celular → Notificaciones.');
  } else {
    linea('Recibí un aviso cuando se active, se desactive, se dispare o se corte la luz.');
    boton('🔔 Activar avisos', 'verde', async ev => {
      ev.target.disabled = true;
      try {
        if (await Notification.requestPermission() !== 'granted') throw new Error('no diste permiso para las notificaciones');
        await anotarAvisos(al, true); al.av = true; guardar();
        alarmas.filter(x => x !== al && x.pu === al.pu && !x.av).forEach(x => anotarAvisos(x, true).then(() => { x.av = true; guardar(); pintar(); }).catch(() => {}));
        mostrarMsg('✅ Listo: vas a recibir los avisos de esta alarma.', 'ok');
      } catch (e) { mostrarMsg('No se pudieron activar los avisos: ' + e.message, 'mal'); }
      pintar();
    });
  }
}
// Al abrir la app se renueva el anotado (el celular a veces cambia la dirección de los avisos)
function renovarAvisos() { if (!pushPosible() || Notification.permission !== 'granted') return; alarmas.filter(x => x.av && x.pu).forEach(x => anotarAvisos(x, false).catch(() => {})); }

// ---------------------------------------------------------------- instalación
let promptInstalar = null;
const standalone = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone;
window.addEventListener('beforeinstallprompt', ev => {
  ev.preventDefault(); promptInstalar = ev;
  const d = $('instalar'); d.innerHTML = ''; const b = document.createElement('button'); b.className = 'btn'; b.textContent = '📲 Instalar la app en este celular';
  b.onclick = async () => { promptInstalar.prompt(); await promptInstalar.userChoice; d.classList.add('oculto'); }; d.appendChild(b); d.classList.remove('oculto');
});
if (!standalone && /iphone|ipad|ipod/i.test(navigator.userAgent)) {
  const d = $('instalar'); d.textContent = 'Para instalarla en el iPhone: tocá el botón Compartir (cuadrado con flecha) → "Agregar a inicio". Después abrila desde el ícono y agregá la alarma ahí.'; d.classList.remove('oculto');
}

// ---------------------------------------------------------------- arranque
$('version').textContent = 'App de la alarma · v' + VERSION;
if (!window.crypto || !crypto.subtle) {
  document.body.innerHTML = '<div class="card"><h2>Alarma</h2><p>Este navegador no permite el cifrado necesario. Abrí la app desde la dirección https:// con Chrome o Safari actualizados.</p></div>';
} else {
  if (location.hash.indexOf('alta=') >= 0) {
    const err = importarCodigo(location.hash);
    history.replaceState(null, '', location.pathname);   // no dejar la llave en el historial
    if (err) alert(err); else setTimeout(() => mostrarMsg('✅ Alarma agregada.' + (standalone ? '' : ' Ahora instalá la app (ver abajo).'), 'ok'), 300);
  }
  modoAlta = alarmas.length === 0;
  pintar(); conectarTodas();
  setInterval(pintar, 30000);   // refresca el "actualizado hace..."
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') conectarTodas();
    else desconectarTodas();   // en segundo plano no gasta datos ni batería
  });
  window.addEventListener('online', conectarTodas);
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').then(() => { guardarLlavesSW(); renovarAvisos(); }).catch(() => {});
}
