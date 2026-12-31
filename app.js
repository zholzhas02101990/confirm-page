'use strict';
// Ключ создаётся здесь и хранится в IndexedDB этого адреса как неизвлекаемый: его нельзя прочитать даже этой странице.
// Хранилище Telegram (SecureStorage) не подходит: оно привязано к боту, а бот вместе с токеном достаётся
// тому, кто захватил аккаунт, и чужая страница этого же бота прочитала бы ключ.
const $ = id => document.getElementById(id);
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const note = t => { $('note').textContent = t; };
const sleep = ms => new Promise(ok => setTimeout(ok, ms));

// Мост к приложению Telegram: те же события, что шлёт его скрипт telegram-web-app.js (core.telegram.org/api/web-events).
// Сам скрипт не подключаем: telegram.org бывает недоступен, а странице, которая подписывает правки, чужой код не нужен.
const waiting = {};
const receiveEvent = (type, data) => { if (waiting[type]) waiting[type](data || {}); };
window.Telegram = { WebView: { receiveEvent } };  // так отвечает Android
window.TelegramGameProxy = { receiveEvent };      // так отвечают iPhone и программа для компьютера
const inTelegram = () => Boolean(window.TelegramWebviewProxy);
const post = (type, data = '') => window.TelegramWebviewProxy.postEvent(type, JSON.stringify(data));
const ask = (type, data, reply, ms) => Promise.race([new Promise(ok => { waiting[reply] = ok; post(type, data); }), sleep(ms)]);  // приложение может и не ответить
// Telegram дописывает свои параметры в конец адреса, поэтому верим последнему значению: поддельное в кнопке окажется раньше.
function param(name) {
  const m = [...location.hash.matchAll(new RegExp('[?&#]' + name + '=([^&#]*)', 'g'))].pop();
  return m ? decodeURIComponent(m[1].replace(/\+/g, '%20')) : '';
}
function theme() {
  try {
    for (const [k, v] of Object.entries(JSON.parse(param('tgWebAppThemeParams')))) {
      if (/^#[0-9a-f]{6}$/i.test(v)) document.documentElement.style.setProperty('--tg-theme-' + k.replace(/_/g, '-'), v);
    }
  } catch (e) { /* цветов нет: страница покажет свои */ }
}

function store(mode, fn) {
  return new Promise((ok, bad) => {
    const o = indexedDB.open('mp-guard', 1);
    o.onupgradeneeded = () => o.result.createObjectStore('k');
    o.onerror = () => bad(o.error);
    o.onsuccess = () => {
      const t = o.result.transaction('k', mode), r = fn(t.objectStore('k'));
      t.oncomplete = () => { o.result.close(); ok(r.result); };
      t.onerror = t.onabort = () => bad(t.error);
    };
  });
}
const load = () => store('readonly', s => s.get('device'));
const save = d => store('readwrite', s => s.put(d, 'device'));

const EC = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
async function createDevice() {
  const k = await crypto.subtle.generateKey(EC, false, ['sign', 'verify']);
  await save({ key: k.privateKey, pub: hex(await crypto.subtle.exportKey('raw', k.publicKey)), bio: false });
  // Ключ должен пережить закрытие страницы: читаем его обратно и проверяем подпись до привязки, а не при первой правке.
  const d = await load(), probe = enc.encode('mp-guard/probe');
  if (!await crypto.subtle.verify(EC, k.publicKey, await crypto.subtle.sign(EC, d.key, probe), probe)) throw new Error('телефон не сохраняет ключ');
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  return d;
}
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const sha = b => crypto.subtle.digest('SHA-256', b);
const deviceId = async pub => hex(await sha(unhex(pub))).slice(0, 16);
async function fingerprint(pub) {
  const p = enc.encode('mp-guard/fp'), k = unhex(pub), all = new Uint8Array(p.length + k.length);
  all.set(p); all.set(k, p.length);
  const n = String(parseInt(hex(await sha(all)).slice(0, 12), 16) % 1000000).padStart(6, '0');
  return n.slice(0, 3) + '-' + n.slice(3);
}
async function pairMac(code, pub) {
  const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('mp-guard/pair'), iterations: 200000 }, base, 256);
  const k = await crypto.subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(pub)));
}
const inflate = () => new DecompressionStream('deflate-raw');
async function unpack(s) {
  const raw = Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  return JSON.parse(await new Response(new Blob([raw]).stream().pipeThrough(inflate())).text());
}

// Отпечаток или Face ID средствами Telegram (с версии 7.2): дополнительная преграда, если телефон попал в чужие руки.
async function bioInfo() {
  const [a, b = 0] = param('tgWebAppVersion').split('.').map(Number);
  return inTelegram() && (a > 7 || a === 7 && b >= 2) ? await ask('web_app_biometry_get_info', '', 'biometry_info_received', 5000) : null;
}
let settingsShown = false;
async function bioEnable() {
  const info = await bioInfo();
  if (!info || !info.available) return false;
  if (info.access_requested && !info.access_granted && !settingsShown) {  // раньше запретили: второй раз Telegram сам не спросит
    settingsShown = true;
    post('web_app_biometry_open_settings');
    throw new Error('отпечаток или лицо для этого бота выключены. Включите их в открывшихся настройках и нажмите ещё раз. Можно и без них: просто нажмите ещё раз');
  }
  const r = await ask('web_app_biometry_request_access', { reason: 'Подтверждать изменения отпечатком или лицом' }, 'biometry_info_received', 120000);
  return Boolean(r && r.access_granted);
}
async function bioCheck() {
  const info = await bioInfo();
  if (!info) throw new Error('телефон не ответил на запрос отпечатка, откройте страницу ещё раз');
  if (!info.access_granted) {
    post('web_app_biometry_open_settings');
    throw new Error('разрешите этому боту отпечаток или лицо в настройках Telegram и нажмите ещё раз');
  }
  const r = await ask('web_app_biometry_request_auth', { reason: 'Подтвердить изменение' }, 'biometry_auth_requested', 120000);
  if (!r || r.status !== 'authorized') throw new Error('отпечаток или лицо не подтверждены');
}

function send(obj) {
  if (!inTelegram()) throw new Error('страница открыта не кнопкой в чате бота подтверждений');
  post('web_app_data_send', { data: JSON.stringify(obj) });
}

// Строка подписанного текста. Чужой текст (отзыв, описание) приходит с отметкой «│» и рисуется цитатой.
function row(line) {
  const el = document.createElement('div'), at = line.lastIndexOf(' → ');
  el.className = line[0] === '⚠' ? 'warn' : line[0] === '│' ? 'quote' : line.startsWith('Что писали боту: ') ? 'chat' : '';
  if (el.className || at < 0) el.textContent = (el.className === 'quote' ? line.slice(2) : line) || '\u00a0';
  else {  // жирным — только новое значение, пояснение в скобках обычным
    const end = line.indexOf(' (', at + 3), to = end < 0 ? line.length : end;
    el.append(line.slice(0, at + 3), Object.assign(document.createElement('b'), { textContent: line.slice(at + 3, to) }), line.slice(to));
  }
  return el;
}

async function showRequest(packed) {
  const r = await unpack(packed), d = await load(), unlock = r.t === 'Разблокировать бота';
  $('title').textContent = r.t;
  $('text').replaceChildren(...r.x.split('\n').map(row));
  $('ask').hidden = false;
  if (unlock) { $('yes').textContent = '🔓 Разблокировать'; $('no').hidden = $('lock').hidden = true; $('title').classList.add('unlock'); }
  if (!d) { note('Это устройство не привязано, подтвердить с него нельзя. Привязка запускается только на компьютере владельца.'); return; }
  // Часы телефона могут врать, поэтому время только подсказывает, а кнопки не выключает: опоздавший ответ отклонит компьютер.
  const tick = () => {
    const s = Math.floor(r.u - Date.now() / 1000);
    $('left').textContent = s > 86400 ? '' : s >= 60 ? `⏳ осталось ${Math.floor(s / 60)} мин` : s > 0 ? '⏳ осталось меньше минуты' : 'Похоже, время вышло. Если ответ не примут, попросите бота повторить.';
  };
  setInterval(tick, 1000);
  tick();
  const id = await deviceId(d.pub), all = ['yes', 'no', 'lock'].map($);
  const answer = async a => {
    all.forEach(b => { b.disabled = true; });
    note('');
    try {
      if (a === 'approve' && d.bio) await bioCheck();
      send({ a, i: r.i, k: id, s: hex(await crypto.subtle.sign(EC, d.key, enc.encode(['mp-guard/1', a, r.i, r.t, r.x].join('\n')))) });
    } catch (e) {
      note('Не отправлено: ' + e.message + '.');
      all.forEach(b => { b.disabled = false; });
    }
  };
  ['approve', 'reject', 'lock'].forEach((a, n) => { all[n].onclick = () => answer(a); });
  await sleep(1000);  // чтобы случайное второе касание ничего не подтвердило
  all.forEach(b => { b.disabled = false; });
}

async function showPair() {
  inflate();
  const d = await load() || await createDevice();
  $('fp').textContent = await fingerprint(d.pub);
  $('pair').hidden = false;
  const clean = () => $('code').value.toUpperCase().replace(/[^A-Z0-9]/g, '');
  $('code').oninput = () => { $('send').disabled = clean().length !== 12; };
  $('send').onclick = async () => {
    $('send').disabled = true;
    try {
      const m = await pairMac(clean(), d.pub), b = await bioEnable();
      await save({ ...d, bio: b });
      send({ a: 'pair', p: d.pub, m, b });
    } catch (e) {
      note('Не получилось: ' + e.message + '.');
      $('send').disabled = false;
    }
  };
}

(async () => {
  theme();
  if (inTelegram()) { post('web_app_ready'); post('web_app_expand'); }
  // Telegram дописывает к адресу свои параметры, поэтому берём только своё начало.
  const m = /^#(?:(pair)|r\.([A-Za-z0-9_-]+))(?:[?&#/]|$)/.exec(location.hash);
  try {
    // Внутри чужой страницы (рамки) не работаем: иначе поверх кнопки положат картинку, а подпись достанется чужому сайту.
    if (window.top !== window.self) note('Откройте страницу кнопкой в чате бота подтверждений в приложении Telegram на телефоне.');
    else if (!m) note('Здесь подтверждаются изменения в магазине. Откройте страницу кнопкой в чате бота подтверждений.');
    else if (m[1]) await showPair();
    else await showRequest(m[2]);
  } catch (e) {
    note('Страница не работает на этом телефоне (' + e.message + '). Обновите Telegram и систему телефона или подтвердите на компьютере.');
  }
})();
