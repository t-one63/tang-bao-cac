'use strict';
const BOOT = null, GUEST = true;
// Chỉ có trong trang mở app: gọi máy chủ bằng fetch và giữ một bản dữ liệu đã mã hoá để xem khi mất mạng.
window.HOSTED = (() => {
  const URL_RE = /^https:\/\/script\.google\.com\/macros\/s\/[A-Za-z0-9_-]{20,}\/exec$/, UK = 'am3d-link';
  let keepFace = false, offline = false, mode = '', saveT = 0, gen = 0, savedAt = 0, lastUser = '';
  const link = () => localStorage.getItem(UK) || '';
  const netErr = m => Object.assign(new Error(m), { net: true });

  /* ---- gọi máy chủ ---- */
  async function send(a, payload, t) {
    if (mode === 'wait') throw new Error('Đang kết nối, hãy thử lại sau vài giây.');
    if (offline) throw new Error('Đang mất mạng, chỉ xem được. Hãy bấm Kết nối lại.');
    return post(a, payload, t);
  }
  async function post(a, payload, t) {
    if (!URL_RE.test(link())) throw new Error('Chưa có link của app. Hãy dán link vào ô bên dưới.');
    if (!navigator.onLine) throw netErr('Không có mạng.');
    const stop = new AbortController(), timer = setTimeout(() => stop.abort(), a === 'prelogin' ? 30000 : 120000);
    let d;
    try {
      const r = await fetch(link(), { method: 'POST', body: JSON.stringify({ a, p: JSON.stringify(payload || {}), t }), credentials: 'omit', redirect: 'follow', signal: stop.signal, headers: { 'Content-Type': 'text/plain;charset=utf-8' } });
      d = JSON.parse(await r.text());
    } catch (e) { throw netErr('Không kết nối được máy chủ. Hãy kiểm tra mạng và link của app.'); }
    finally { clearTimeout(timer); }
    if (d.e) throw new Error(d.e.replace(/^(Exception|Error): /, ''));
    const out = JSON.parse(d.r);
    if (a === 'saveVault') { await write(payload.next).catch(() => {}); if (!keepFace) await dropFace(); } // bản trên máy đổi theo mật khẩu mới ngay // đổi mật khẩu chính: phải bật lại Face ID
    return out;
  }

  /* ---- kho trên máy ---- */
  const db = () => new Promise((ok, no) => { const q = indexedDB.open('am3d', 1); q.onupgradeneeded = () => q.result.createObjectStore('kho'); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
  async function store(mode, fn) {
    const d = await db();
    try { return await new Promise((ok, no) => { const t = d.transaction('kho', mode), q = fn(t.objectStore('kho')); t.oncomplete = () => ok(q.result); t.onerror = t.onabort = () => no(t.error); }); }
    finally { d.close(); }
  }
  // Bản lưu được mã hoá toàn bộ (cả tên tài khoản) bằng khoá kho; khoá kho được bọc bằng mật khẩu chính.
  function save() {
    clearTimeout(saveT); if (offline || !S.dek) return;
    const g = gen;
    saveT = setTimeout(async () => {
      if (!S.dek || offline || g !== gen) return;
      if (pend.size) return save(); // đợi lưu xong trên máy chủ
      try { await write(S.vault, g); } catch (e) { /* máy không cho lưu: chỉ mất tính năng xem khi mất mạng */ }
    }, 800);
  }
  async function write(vault, g) {
    if (!S.dek) return;
    const at = Date.now(), L = S.login || {};
    const box = await seal('ban-luu-tren-may', { settings: S.settings, email: S.email, login: S.login, pages: S.pages, fields: S.fields, cats: S.cats, recs: S.recs, log: S.log, backups: S.backups }, S.dek);
    if (g !== undefined && g !== gen) return;
    await store('readwrite', s => s.put({ vault, box, at, user: L.user || '', salt: L.salt || '', iter: L.iter || 0 }, 'ban')); savedAt = at;
  }
  // Mở bản trên máy. Trả về false nếu máy chưa có bản nào.
  async function open(pass) {
    const x = await store('readonly', s => s.get('ban')).catch(() => null);
    if (!x) return false;
    const raw = await unwrap(x.vault, pass), dek = await importDek(raw); raw.fill(0);
    return openLocal(x, dek);
  }
  // Vào nhanh: mở ngay bản trên máy, rồi đăng nhập máy chủ ngầm phía sau.
  async function fast(user, pass, code) {
    const x = await store('readonly', s => s.get('ban')).catch(() => null);
    if (!x || !x.salt || x.user !== user) return false;
    const [raw, authKey] = await Promise.all([unwrap(x.vault, pass).catch(() => null), authKeyOf(pass, x.salt, x.iter)]);
    if (!raw) return false; // có thể mật khẩu chính đã đổi ở máy khác: đi đường thường
    const dek = await importDek(raw); raw.fill(0);
    await openLocal(x, dek, true);
    connect({ user, authKey, code }, dek);
    return true;
  }
  async function connect(cred, dek, onBad) {
    const g = gen;
    let d;
    try { d = await post('login', { ...cred, load: 1 }, ''); }
    catch (e) {
      if (g !== gen) return;
      if (e.net) { mode = 'off'; bar(); return; }
      if (onBad && /^Sai tên/.test(e.message)) await onBad();
      lockNow(/^Sai tên/.test(e.message) ? 'Mật khẩu chính hoặc tên đăng nhập đã đổi. Hãy đăng nhập lại.' : e.message); return;
    }
    if (!d.data) try { d.data = await post('load', {}, d.token); } catch (e) { if (g === gen) { mode = 'off'; bar(); } return; }
    if (g !== gen) { post('logout', {}, d.token).catch(() => {}); return; }
    // Chắc chắn đúng khoá kho trước khi cho sửa.
    const one = d.data.recs.find(r => r.secret);
    if (one) try { await unseal(one.id, one.secret, dek); } catch (e) { post('logout', {}, d.token).catch(() => {}); if (onBad) await onBad(); lockNow('Khoá kho đã đổi. Hãy đăng nhập bằng mật khẩu chính.'); return; }
    offline = false; mode = '';
    S.token = d.token; S.vault = d.vault; S.settings = d.settings; S.email = d.email; S.login = d.login; S.ai = d.ai;
    bar(); absorb(d.data); loadImages();
  }
  async function openLocal(x, dek, wait) {
    const d = await unseal('ban-luu-tren-may', x.box, dek);
    offline = true; mode = 'off'; savedAt = x.at;
    S.vault = x.vault; S.settings = d.settings; S.email = d.email; S.login = d.login; S.ai = null; S.dek = dek; S.authUntil = 0; lastActive = Date.now();
    $('mp').value = $('gc').value = ''; $('lock').hidden = true; $('app').hidden = false; openGate();
    if (wait) mode = 'wait';
    absorb(d); bar(); return true;
  }

  /* ---- Face ID / vân tay (passkey + PRF) ----
     Máy sinh ra một khoá bí mật 256-bit chỉ khi nhận đúng người. Khoá đó bọc khoá kho và mã đăng nhập.
     Không lưu mật khẩu chính. */
  let face = null;
  const FACE = 'khoa-face-id';
  const can = () => !!(window.PublicKeyCredential && isSecureContext);
  const loadFace = async () => {
    face = await store('readonly', s => s.get('mat')).catch(() => null) || null;
    const x = await store('readonly', s => s.get('ban')).catch(() => null);
    lastUser = x && x.user || '';
  };
  const dropFace = async () => { face = null; try { await store('readwrite', s => s.delete('mat')); } catch (e) { /* không có kho */ } };
  const cancelled = e => ['NotAllowedError', 'AbortError'].includes(e.name) ? Object.assign(new Error('Chưa nhận được Face ID / vân tay. Hãy thử lại.'), { again: true }) : e;
  async function prf(id, salt) {
    let c;
    try { c = await navigator.credentials.get({ publicKey: { challenge: rnd(32), allowCredentials: [{ type: 'public-key', id, transports: ['internal'] }], userVerification: 'required', timeout: 60000, extensions: { prf: { eval: { first: salt } } } } }); }
    catch (e) { throw cancelled(e); }
    const r = c.getClientExtensionResults().prf, bits = r && r.results && r.results.first;
    if (!bits) throw new Error('Máy này chưa hỗ trợ mở kho bằng Face ID / vân tay (iPhone cần iOS 18 trở lên).');
    const k = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(FACE) }, k, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  function setupFace() {
    const pw = h('input', { type: 'password', autocomplete: 'off' }); let made = null;
    const agree = check('Tôi hiểu: ai biết mật mã màn hình của máy này cũng có thể mở kho.', false);
    const b = btn('Bật', 'check', () => busy(b, async () => {
      if (!agree.input.checked) throw new Error('Hãy đánh dấu ô xác nhận.');
      if (offline || !S.token) throw new Error('Cần có mạng để bật.');
      const raw = await unwrap(S.vault, pw.value);
      try {
        const pass = pw.value;
        if (!made) {
          let c;
          try {
            c = await navigator.credentials.create({ publicKey: { challenge: rnd(32), rp: { name: 'Account Manager 3D' }, user: { id: rnd(16), name: S.login.user, displayName: 'Account Manager 3D' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
              authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' }, timeout: 60000, extensions: { prf: {} } } });
          } catch (e) { throw cancelled(e); }
          const p = c.getClientExtensionResults().prf;
          if (p && p.enabled === false) throw new Error('Máy này chưa hỗ trợ mở kho bằng Face ID / vân tay (iPhone cần iOS 18 trở lên).');
          made = { id: new Uint8Array(c.rawId), salt: rnd(32) };
        }
        let k;
        try { k = await prf(made.id, made.salt); } catch (e) { throw e.again ? new Error('Đã tạo chìa. Hãy bấm Bật lần nữa để hoàn tất.') : e; }
        const box = await seal(FACE, { dek: b64(raw), user: S.login.user, authKey: await authKeyOf(pass, S.login.salt, S.login.iter) }, k);
        const x = { id: made.id, salt: made.salt, box };
        await store('readwrite', s => s.put(x, 'mat')); face = x;
      } finally { raw.fill(0); }
      d.close(); render(); form(); toast('Đã bật Face ID / vân tay');
    }), 'main');
    const d = modal('Bật Face ID / vân tay', [h('p.muted.small', { style: 'margin-bottom:12px' }, 'Máy có thể hỏi khuôn mặt hoặc vân tay hai lần. Mật khẩu chính vẫn dùng được như cũ.'), label('Mật khẩu chính', pw), agree], [btn('Huỷ', null, () => d.close()), b], { sticky: true, onclose: () => { pw.value = ''; } });
  }
  async function openFace() {
    const x0 = face; $('lockErr').textContent = '';
    if (!x0) return;
    try {
      const k = await prf(x0.id, x0.salt);
      let o; try { o = await unseal(FACE, x0.box, k); } catch (e) { await dropFace(); form(); throw new Error('Chìa Face ID không còn dùng được. Hãy vào bằng mật khẩu chính rồi bật lại.'); }
      const raw = unb64(o.dek), dek = await importDek(raw); raw.fill(0); o.dek = '';
      const x = await store('readonly', s => s.get('ban')).catch(() => null);
      if (x) {
        try { await openLocal(x, dek, true); } catch (e) { x.bad = 1; }
        if (!x.bad) { connect({ user: o.user, authKey: o.authKey, code: $('gc').value }, dek, async () => { await dropFace(); form(); }); return; }
      }
      let d;
      try { d = await call('login', { user: o.user, authKey: o.authKey, code: $('gc').value }, ''); }
      catch (e) {
        if (e.net) {
          const x = await store('readonly', s => s.get('ban')).catch(() => null);
          if (!x) throw new Error('Không có mạng và máy chưa có bản lưu.');
          await openLocal(x, dek); return;
        }
        if (/mã 2 lớp/.test(e.message)) throw new Error('Hãy nhập mã 2 lớp rồi bấm lại.');
        if (/^Sai tên/.test(e.message)) { await dropFace(); form(); throw new Error('Mật khẩu chính đã đổi. Hãy vào bằng mật khẩu chính rồi bật lại Face ID.'); }
        throw e;
      }
      S.token = d.token;
      const data = await Q.then(() => call('load'));
      // Chắc chắn đúng khoá kho trước khi cho sửa.
      const one = data.recs.find(r => r.secret);
      if (one) try { await unseal(one.id, one.secret, dek); } catch (e) { S.token = ''; await dropFace(); form(); throw new Error('Khoá kho đã đổi. Hãy vào bằng mật khẩu chính rồi bật lại Face ID.'); }
      S.vault = d.vault; S.settings = d.settings; S.email = d.email; S.login = d.login; S.ai = d.ai; S.dek = dek; S.authUntil = 0; lastActive = Date.now();
      $('mp').value = $('gc').value = ''; $('lock').hidden = true; $('app').hidden = false; openGate();
      absorb(data); loadImages();
    } catch (e) { $('lockErr').textContent = e.message; }
  }
  // Quên mật khẩu chính: dùng Face ID lấy lại khoá kho rồi đặt mật khẩu mới. Không mất dữ liệu.
  function resetMaster() {
    const a = [0, 1].map(() => h('input', { type: 'password', autocomplete: 'new-password' }));
    const b = btn('Đổi', 'check', () => busy(b, async () => {
      if (!face) throw new Error('Máy này chưa bật Face ID.');
      if (offline || !S.token) throw new Error('Cần có mạng. Hãy đợi kết nối xong.');
      if (a[0].value.length < MIN_LEN) throw new Error('Mật khẩu chính cần ít nhất 12 ký tự.');
      if (a[0].value !== a[1].value) throw new Error('Hai lần nhập không khớp.');
      if (score(a[0].value) === 0) throw new Error('Mật khẩu quá dễ đoán. Hãy dùng dài hơn, có chữ hoa, số hoặc ký hiệu.');
      const k = await prf(face.id, face.salt), o = await unseal(FACE, face.box, k), raw = unb64(o.dek); o.dek = '';
      try {
        const pass = a[0].value, next = await wrap(raw, pass), L = S.login;
        const authKey = await authKeyOf(pass, L.salt, L.iter);
        keepFace = true;
        try { await api('saveVault', { expected: S.vault, next, authKey }); } finally { keepFace = false; }
        S.vault = next; S.authUntil = 0;
        const box = await seal(FACE, { dek: b64(raw), user: L.user, authKey }, k), x = { ...face, box };
        await store('readwrite', s => s.put(x, 'mat')); face = x;
      } finally { raw.fill(0); }
      d.close(); render(); toast('Đã đặt mật khẩu chính mới. Hãy ghi ra giấy.');
    }), 'main');
    const d = modal('Đặt mật khẩu chính mới', [h('p.muted.small', { style: 'margin-bottom:12px' }, 'Dùng Face ID / vân tay thay cho mật khẩu cũ. Mật khẩu mới dùng cho mọi nơi: link Google, app này và các máy khác.'), label('Mật khẩu chính mới', a[0]), label('Nhập lại', a[1])],
      [btn('Huỷ', null, () => d.close()), b], { sticky: true, onclose: () => a.forEach(i => { i.value = ''; }) });
  }
  async function wipe() {
    if (!confirm('Xoá bản dữ liệu và link trên máy này? Dữ liệu trong Google Sheet vẫn còn.')) return;
    gen++; clearTimeout(saveT);
    try { await store('readwrite', s => s.clear()); } catch (e) { alert('Chưa xoá được: ' + e); return; }
    localStorage.removeItem(UK); savedAt = 0; face = null; lastUser = '';
    if (S.dek) lockNow('Đã xoá dữ liệu trên máy này.'); else location.reload();
  }
  function close() { clearTimeout(saveT); gen++; offline = false; mode = ''; bar(); setTimeout(form); }

  /* ---- giao diện ---- */
  function bar() {
    const old = $('offBar'); if (old) old.remove();
    if (!offline) return;
    if (mode === 'wait') { document.body.append(h('div.wait', { id: 'offBar', role: 'status' }, h('span', null, 'Đang kết nối… bạn xem được ngay, sửa được sau vài giây'))); return; }
    document.body.append(h('div', { id: 'offBar', role: 'status' }, h('span', null, 'Mất mạng, chỉ xem. Dữ liệu lúc ' + time(new Date(savedAt).toISOString())), h('button', { type: 'button', onclick: () => lockNow('Đăng nhập để kết nối lại.') }, 'Kết nối lại')));
  }
  let box, input;
  function form() {
    if (!box) {
      input = h('input', { id: 'linkIn', type: 'url', autocomplete: 'off', placeholder: 'https://script.google.com/macros/s/…/exec' });
      const ok = btn('Lưu link', 'check', () => {
        const v = input.value.trim(); if (!URL_RE.test(v)) { $('lockErr').textContent = 'Link chưa đúng. Link phải có đuôi /exec.'; return; }
        localStorage.setItem(UK, v); $('lockErr').textContent = ''; showLock(); form();
      }, 'main');
      input.onkeydown = ev => { if (ev.key === 'Enter') { ev.preventDefault(); ok.click(); } };
      box = h('div', { id: 'linkBox' }, label('Link của app (chỉ dán một lần)', input), ok);
      const fb = h('button.btn.wide', { id: 'faceBtn', type: 'button', hidden: true, onclick: () => busy(fb, openFace) }, svg('eye'), 'Mở bằng Face ID / vân tay');
      $('lockFields').append(fb);
      $('lockForm').append(box, h('p', { id: 'lockMore' }, h('button', { type: 'button', onclick: () => { input.value = link(); box.hidden = !box.hidden; } }, 'Đổi link'), h('button', { type: 'button', onclick: wipe }, 'Xoá dữ liệu trên máy này')));
    }
    const have = URL_RE.test(link());
    $('faceBtn').hidden = !face;
    if (lastUser && !$('gu').value) $('gu').value = lastUser;
    box.hidden = have; $('lockFields').hidden = !have; $('lockMore').hidden = !have;
    if (!have) $('lockText').textContent = 'Dán link của app để bắt đầu.';
  }
  const card = () => h('div.card', null, h('h3', null, 'Dữ liệu trên máy này'),
    h('p.muted.small', { style: 'margin-bottom:10px' }, (savedAt ? 'Bản xem khi mất mạng lưu lúc ' + time(new Date(savedAt).toISOString()) + '. ' : 'Chưa có bản xem khi mất mạng. ') + 'Bản này đã mã hoá; mở bằng mật khẩu chính, không cần mã 2 lớp. Không dùng trên máy chung.'),
    btn('Xoá dữ liệu trên máy này', 'trash-2', wipe, 'del'),
    h('h3', { style: 'margin-top:20px' }, 'Face ID / vân tay'),
    h('p.muted.small', { style: 'margin-bottom:10px' }, face ? 'Đang bật trên máy này.' : can() ? 'Đang tắt. Bật để mở kho không cần gõ mật khẩu chính.' : 'Trình duyệt này không hỗ trợ.'),
    face && btn('Quên mật khẩu chính? Đặt lại bằng Face ID', 'key-round', resetMaster, 'main'),
    face ? btn('Tắt Face ID / vân tay', 'x', async () => { await dropFace(); render(); form(); toast('Đã tắt. Có thể xoá thêm passkey trong cài đặt của máy.'); }, 'del') : can() && btn('Bật Face ID / vân tay', 'eye', setupFace));
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  addEventListener('DOMContentLoaded', () => { form(); loadFace().then(form); });
  return { send, save, open, fast, close, card };
})();

'use strict';
const $ = id => document.getElementById(id);
const ITER = 600000, MIN_LEN = 12, IDLE_MS = () => (+S.settings.idle || 5) * 60 * 1000, AUTH_MS = 2 * 60 * 1000, CLIP_MS = 30 * 1000;
const S = { vault: '', dek: null, authUntil: 0, email: '', settings: {}, pages: [], fields: [], cats: [], recs: [], log: [], backups: [],
  view: 'dashboard', q: {}, flt: {}, sort: {}, pg: {}, open: {}, pick: new Set() };
let lastActive = Date.now(), toastT, clipT;
const noteCache = new Map(); // ghi chú đã giải mã, chỉ nằm trong bộ nhớ khi kho đang mở

/* ---------- Gọi máy chủ ---------- */
let calls = 0;
const track = d => { calls += d; $('prog').hidden = !calls; };
const api = (action, payload, token) => { track(1); return call(action, payload, token).finally(() => track(-1)); };
// Các thao tác ghi chạy lần lượt để không chờ nhau trên máy chủ và không lẫn thứ tự.
let Q = Promise.resolve(), waiting = 0;
const queued = fn => { waiting++; const p = Q.then(fn); Q = p.catch(() => {}).then(() => { waiting--; }); return p; };
addEventListener('beforeunload', e => { if (waiting) { e.preventDefault(); e.returnValue = ''; } });
const remote = (action, payload, token) => window.HOSTED ? HOSTED.send(action, payload, token) : new Promise((ok, no) =>
  google.script.run.withSuccessHandler(r => ok(JSON.parse(r)))
    .withFailureHandler(e => no(new Error(String(e && e.message || e).replace(/^(Exception|Error): /, ''))))
    .api(action, JSON.stringify(payload || {}), token));
const call = (action, payload, token) => remote(action, payload, token === undefined ? S.token || '' : token)
  .catch(e => { if (GUEST && S.dek && e.message.startsWith('Phiên đã hết')) lockNow(e.message); throw e; });

/* ---------- Mã hoá: PBKDF2-SHA256 + AES-256-GCM ---------- */
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const newId = () => crypto.randomUUID ? crypto.randomUUID() : [...rnd(16)].map(b => b.toString(16).padStart(2, '0')).join('');

async function kekOf(pass, salt, iter) {
  const m = await crypto.subtle.importKey('raw', enc.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, m,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const importDek = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function wrap(raw, pass) {
  const salt = rnd(16), iv = rnd(12);
  const key = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await kekOf(pass, salt, ITER), raw);
  return JSON.stringify({ v: 1, iter: ITER, salt: b64(salt), iv: b64(iv), key: b64(key) });
}
async function unwrap(text, pass) {
  const o = JSON.parse(text);
  if (!(o.iter >= 100000 && o.iter <= 5000000)) throw new Error('Dữ liệu khoá không hợp lệ.');
  const kek = await kekOf(pass, unb64(o.salt), o.iter);
  try { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.iv) }, kek, unb64(o.key))); }
  catch (e) { throw new Error('Sai mật khẩu chính.'); }
}
// ID gắn vào dữ liệu xác thực: không thể tráo chuỗi mã hoá giữa hai dòng.
async function seal(id, obj, key) {
  const iv = rnd(12);
  const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(id) }, key, enc.encode(JSON.stringify(obj)));
  return 'v1.' + b64(iv) + '.' + b64(c);
}
async function unseal(id, text, key) {
  if (!text) return {};
  const [, iv, c] = text.split('.');
  try {
    return JSON.parse(dec.decode(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(iv), additionalData: enc.encode(id) }, key, unb64(c))));
  } catch (e) { throw new Error('Không giải mã được dữ liệu này.'); }
}
function key() { if (!S.dek) throw new Error('Kho đã khoá.'); return S.dek; }

/* ---------- Dựng giao diện ---------- */
const svg = name => { const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#i-' + ($('i-' + name) ? name : 'folder')); s.append(u); s.setAttribute('aria-hidden', 'true'); return s; };
// h('div.cls', {thuộc tính}, con...): mọi chữ đều là text, không chèn HTML.
function h(tag, props, ...kids) {
  const [t, ...cls] = tag.split('.'), e = document.createElement(t);
  if (cls.length) e.className = cls.join(' ');
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e[k] = v;
    else if (k === 'style') e.style.cssText = v;
    else if (k in e && k !== 'list') e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...kids.flat(Infinity).filter(x => x != null && x !== false));
  return e;
}
const btn = (text, icon, fn, cls) => h('button.btn' + (cls ? '.' + cls : ''), { type: 'button', onclick: fn }, icon && svg(icon), text);
const ico = (label, icon, fn) => h('button.ico', { type: 'button', title: label, 'aria-label': label, onclick: ev => { ev.stopPropagation(); fn(ev); } }, svg(icon));
const label = (text, input) => input.setAttribute('aria-label', text) || h('label.f', null, h('span', null, text), input);
const check = (text, on, fn) => { const i = h('input', { type: 'checkbox', checked: !!on, onchange: fn }); const l = h('label.check', null, i, h('span', null, text)); l.input = i; return l; };
const select = (opts, val, fn) => { const s = h('select', { onchange: fn }, opts.map(([v, t]) => new Option(t, v))); s.value = val == null ? '' : val; if (s.selectedIndex < 0) s.selectedIndex = 0; return s; };

function toast(t, bad, undo) {
  const x = $('toast'), top = [...document.querySelectorAll('dialog[open]')].pop() || document.body;
  top.append(x); x.replaceChildren(h('span', null, t)); if (undo) x.append(h('button', { type: 'button', onclick: () => { x.hidden = true; undo(); } }, undo.label || 'Hoàn tác')); x.className = 'toast' + (bad ? ' bad' : ''); x.hidden = false;
  clearTimeout(toastT); toastT = setTimeout(() => { x.hidden = true; document.body.append(x); }, undo ? (undo.label ? 60000 : 8000) : bad ? 6000 : 3000);
}
const fail = e => toast(e && e.message || String(e), true);

// Khoá nút trong lúc chạy để không bấm hai lần.
async function busy(b, fn) {
  if (b.disabled) return; b.disabled = true;
  try { return await fn(); } catch (e) { fail(e); } finally { b.disabled = false; }
}

// Điện thoại: vuốt phần đầu xuống để đóng.
function swipeClose(d, sticky) {
  const head = d.querySelector('.d-h'); let y0 = null, dy = 0;
  if (sticky) return;
  head.addEventListener('pointerdown', ev => { if (!phone.matches || ev.target.closest('button')) return; y0 = ev.clientY; dy = 0; head.setPointerCapture(ev.pointerId); });
  head.addEventListener('pointermove', ev => { if (y0 === null) return; dy = Math.max(0, ev.clientY - y0); d.style.transform = 'translateY(' + dy + 'px)'; });
  const end = () => { if (y0 === null) return; y0 = null; if (dy > 90) d.close(); else d.style.transform = ''; };
  head.addEventListener('pointerup', end); head.addEventListener('pointercancel', end);
}
function modal(title, body, foot, opt = {}) {
  const b = h('div.d-b', null, body), f = h('div.d-f', null, foot || []);
  const inner = [h('div.d-h', null, h('h2', null, title), ico('Đóng', 'x', () => d.close())), b, foot && foot.length ? f : null].filter(Boolean);
  const d = h('dialog' + (opt.panel ? '.panel' : ''), { 'aria-label': title }, inner);
  d.addEventListener('click', ev => { if (ev.target === d && !opt.sticky) d.close(); });
  d.addEventListener('close', () => {
    if (d.contains($('toast'))) document.body.append($('toast'));
    d.remove(); if (opt.onclose) opt.onclose();
  });
  document.body.append(d); d.showModal(); swipeClose(d, opt.sticky); return d;
}
function confirmBox(title, text, yes, cls = 'del') {
  return new Promise(ok => {
    let r = false;
    const d = modal(title, h('p', null, text), [btn('Huỷ', null, () => d.close()), btn(yes, null, () => { r = true; d.close(); }, cls)], { onclose: () => ok(r) });
  });
}
function askText(title, lab, val = '') {
  return new Promise(ok => {
    let r = null;
    const i = h('input', { value: val, maxLength: 100 });
    const done = () => { if (i.value.trim()) { r = i.value.trim(); d.close(); } else i.focus(); };
    i.onkeydown = ev => { if (ev.key === 'Enter') { ev.preventDefault(); done(); } };
    const d = modal(title, label(lab, i), [btn('Huỷ', null, () => d.close()), btn('Lưu', 'check', done, 'main')], { onclose: () => ok(r) });
    i.focus();
  });
}

/* ---------- Xác thực lại trước khi xem mật khẩu ---------- */
let authing = null;
function auth() {
  if (S.dek && Date.now() < S.authUntil) return Promise.resolve(true);
  if (authing) return authing;
  authing = new Promise(ok => {
    let r = false;
    const i = h('input', { type: 'password', autocomplete: 'off' }), er = h('p.err', { role: 'alert' });
    const go = async () => {
      if (yes.disabled) return; yes.disabled = true; er.textContent = '';
      try { const raw = await unwrap(S.vault, i.value); raw.fill(0); i.value = ''; S.authUntil = Date.now() + AUTH_MS; r = !!S.dek; d.close(); }
      catch (e) { er.textContent = e.message; i.select(); }
      yes.disabled = false;
    };
    i.onkeydown = ev => { if (ev.key === 'Enter') { ev.preventDefault(); go(); } };
    const yes = btn('Xác nhận', 'key-round', go, 'main');
    const d = modal('Xác thực lại', [h('p.muted.small', { style: 'margin-bottom:12px' }, 'Nhập mật khẩu chính. Trong 2 phút tới bạn không phải nhập lại.'), label('Mật khẩu chính', i), er],
      [btn('Huỷ', null, () => d.close()), yes], { onclose: () => { i.value = ''; ok(r); } });
    i.focus();
  }).finally(() => { authing = null; });
  return authing;
}

/* ---------- Sao chép ---------- */
async function copy(text, what, sensitive) {
  // execCommand trước: khung Apps Script thường chặn navigator.clipboard.
  const host = [...document.querySelectorAll('dialog[open]')].pop() || document.body;
  const t = h('textarea', { value: text, style: 'position:fixed;top:0;opacity:0;width:1px;height:1px' });
  host.append(t); t.select(); t.setSelectionRange(0, text.length);
  let ok = false; try { ok = document.execCommand('copy'); } catch (e) { /* thử cách sau */ } t.remove();
  if (!ok) try { await navigator.clipboard.writeText(text); ok = true; } catch (e) { /* báo lỗi bên dưới */ }
  if (!ok) return toast(sensitive ? 'Chưa chép được. Hãy bấm con mắt để hiện rồi chép lại.' : 'Trình duyệt chặn sao chép.', true);
  toast('Đã chép ' + what);
  clearTimeout(clipT);
  if (sensitive) clipT = setTimeout(async () => {
    try { await navigator.clipboard.writeText(''); toast('Đã xoá mật khẩu khỏi bộ nhớ tạm'); }
    catch (e) { toast('Trình duyệt không cho tự xoá bộ nhớ tạm. Hãy chép một chữ khác để ghi đè.'); }
  }, CLIP_MS);
}

/* ---------- Mật khẩu ---------- */
function score(p) {
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(r => r.test(p)).length;
  if (p.length < 10 || kinds < 2 || new Set(p).size < 6) return 0;
  return p.length >= 14 && kinds >= 3 ? 2 : 1;
}
function pick(n) { const lim = 4294967296 - 4294967296 % n, a = new Uint32Array(1); do crypto.getRandomValues(a); while (a[0] >= lim); return a[0] % n; }
function generate(len) {
  const sets = ['abcdefghijkmnpqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%&*-_=+?'];
  const all = sets.join(''), out = sets.map(s => s[pick(s.length)]);
  while (out.length < len) out.push(all[pick(all.length)]);
  for (let k = out.length - 1; k > 0; k--) { const j = pick(k + 1); [out[k], out[j]] = [out[j], out[k]]; }
  return out.join('');
}

/* ---------- Dữ liệu ---------- */
const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[đĐ]/g, 'd').toLowerCase();
const cfg = f => { try { return JSON.parse(f.config || '{}'); } catch (e) { return {}; } };
const isSecret = f => f.type === 'password' || f.type === 'textarea';
const pageOf = id => S.pages.find(p => p.id === id);
const NOTES = 'NOTES', isNote = r => r.page === NOTES;
const livePages = () => S.pages.filter(p => p.rs === 'ACTIVE' && p.id !== NOTES).sort((a, b) => a.order - b.order);
let fcFor = null, fc = {};
const fieldsOf = (id, all) => {
  if (fcFor !== S.fields) { fcFor = S.fields; fc = {}; }
  const k = id + (all ? '*' : '');
  return (fc[k] = fc[k] || S.fields.filter(f => f.page === id && (all || f.rs === 'ACTIVE')).sort((a, b) => a.order - b.order)).slice();
};
const recsOf = id => S.recs.filter(r => r.page === id && r.rs === 'ACTIVE');
const values = cat => S.cats.filter(c => c.parent === cat).sort((a, b) => a.order - b.order);
const groups = () => S.cats.filter(c => c.kind === 'group').sort((a, b) => a.order - b.order);
const catName = id => (S.cats.find(c => c.id === id) || {}).name || '';
const titleOf = r => isNote(r) ? (noteCache.get(r.id) || {}).title || 'Ghi chú' : r.v.name || r.v.username || r.v.email || '(không tên)';
const day = iso => { const d = new Date(iso); return isNaN(d) ? '' : d.toLocaleDateString('vi-VN'); };
const time = iso => { const d = new Date(iso); return isNaN(d) ? '' : d.toLocaleString('vi-VN', { dateStyle: 'short', timeStyle: 'short' }); };
function show(f, r) {
  const v = r.v[f.key] || '';
  if (!v) return '';
  if (f.type === 'select') return catName(v);
  if (f.type === 'link') { const t = S.recs.find(x => x.id === v); return t ? (t.v.email || titleOf(t)) + (t.rs === 'ACTIVE' ? '' : ' (trong Thùng rác)') : '(không còn)'; }
  if (f.type === 'date') return v.split('-').reverse().join('/');
  if (f.type === 'checkbox') return v ? 'Có' : '';
  return v;
}
const ident = r => { const fs = fieldsOf(r.page), f = fs.find(x => x.key === 'username') || fs.find(x => x.type === 'email'); return f ? r.v[f.key] || '' : ''; };
const hay = r => norm(fieldsOf(r.page).filter(f => f.search && !isSecret(f)).map(f => show(f, r)).join(' '));

// pend: bản ghi còn thao tác chưa lưu xong. own: "id|bản cũ" -> bản mới do chính máy này vừa lưu.
const pend = new Map(), own = new Map(), setPend = [];
let opNo = 0;
const put = list => { const ids = new Set(list.map(x => x[0])); S.recs = S.recs.filter(r => !ids.has(r.id)).concat(list.map(x => x[1]).filter(Boolean)); };
const expectOf = (id, e) => { e = e || ''; while (own.has(id + '|' + e)) e = own.get(id + '|' + e); return e; };
function absorb(d, quiet) {
  if (!S.dek) return;
  for (const k of ['vault', 'pages', 'fields', 'cats', 'backups']) if (d[k]) S[k] = d[k];
  if (d.settings) S.settings = Object.assign({}, d.settings, ...setPend);
  if (Array.isArray(d.recs)) {
    const cur = new Map(S.recs.map(r => [r.id, r]));
    if (d.pages) S.recs = d.recs.filter(r => !pend.has(r.id)).concat(S.recs.filter(r => pend.has(r.id)));
    else {
      for (const r of d.recs) { const o = cur.get(r.id); if (o && (o.updated || '') !== r.updated) own.set(r.id + '|' + (o.updated || ''), r.updated); }
      // Còn thao tác mới hơn đang chờ thì giữ nội dung trên màn hình.
      put(d.recs.map(r => pend.has(r.id) ? [r.id, cur.get(r.id) && { ...cur.get(r.id), updated: r.updated }] : [r.id, r]));
    }
  }
  if (d.removed) S.recs = S.recs.filter(x => x.id !== d.removed);
  if (d.cat) S.cats = S.cats.filter(c => c.id !== d.cat.id).concat(d.cat);
  if (Array.isArray(d.log)) S.log = d.log; else if (d.log) S.log.unshift(d.log);
  if (window.HOSTED) HOSTED.save();
  if (quiet) return;
  applySettings(); render();
}
// Gọi máy chủ rồi cập nhật màn hình.
function act(action, payload, msg) {
  const tok = S.token || '';
  return queued(async () => { const d = await api(action, payload, tok); absorb(d); if (msg) toast(msg); return d; });
}
const resync = () => { if (S.dek) act('load', {}).catch(() => {}); };
// Hiện kết quả ngay, lưu ngầm phía sau. Lưu lỗi thì trả lại như cũ và báo cho người dùng.
// list: [[id, bản ghi mới hoặc null]]; payload: hàm trả về dữ liệu gửi đi, chạy lúc gửi.
function optimistic(list, action, payload, onfail) {
  const op = ++opNo, tok = S.token || '', old = list.map(([id]) => [id, S.recs.find(r => r.id === id)]);
  put(list.map(([id, r]) => [id, r && { ...r, _op: op }]));
  list.forEach(([id]) => pend.set(id, (pend.get(id) || 0) + 1));
  render();
  const done = () => list.forEach(([id]) => { const n = pend.get(id) - 1; if (n > 0) pend.set(id, n); else pend.delete(id); });
  return queued(async () => {
    let d;
    try { d = await api(action, payload(), tok); done(); }
    catch (e) {
      done();
      if (!S.dek) { $('lockErr').textContent = 'Thay đổi cuối CHƯA lưu được: ' + e.message; return; }
      put(old.filter(([id, r], i) => { const c = S.recs.find(x => x.id === id); return list[i][1] ? c && c._op === op : !c; }));
      render(); fail(new Error('Chưa lưu được: ' + e.message)); resync(); if (onfail) onfail(e); return;
    }
    absorb(d, true);
    if (S.view === 'dashboard') render();
  });
}
// Đổi cài đặt: áp dụng ngay, lưu ngầm.
function setSettings(patch, msg) {
  S.settings = { ...S.settings, ...patch }; setPend.push(patch); applySettings(); render(); if (msg) toast(msg);
  const tok = S.token || '', end = () => setPend.splice(setPend.indexOf(patch), 1);
  return queued(async () => {
    try { const d = await api('saveSettings', patch, tok); end(); absorb(d, true); } catch (e) { end(); fail(e); resync(); }
  });
}

const sealItem = async it => ({ id: it.id, expected: it.expected || '', v: it.v, secret: Object.values(it.sec).some(Boolean) ? await seal(it.id, it.sec, key()) : '' });
async function saveRecs(page, list) {
  for (let k = 0; k < list.length; k += 200) {
    const items = [];
    for (const it of list.slice(k, k + 200)) items.push(await sealItem(it));
    await act('saveRecords', { page, items });
  }
}

function applySettings() {
  const s = S.settings, hex = s.accent || '#e8c26a', [r, g, b] = [1, 3, 5].map(i => parseInt(hex.substr(i, 2), 16) / 255).map(c => c <= .03928 ? c / 12.92 : ((c + .055) / 1.055) ** 2.4);
  const root = document.documentElement;
  root.dataset.theme = s.theme || 'dark';
  root.style.setProperty('--accent', hex);
  root.style.setProperty('--on', .2126 * r + .7152 * g + .0722 * b > .3 ? '#10142b' : '#fff');
  paint(); if (document.documentElement.dataset.fx !== fxLevel()) startFx();
  $('lockName').textContent = $('brandName').textContent = s.appName || 'Account Manager 3D';
  $('themeBtn').firstElementChild.firstElementChild.setAttribute('href', s.theme === 'light' ? '#i-moon' : '#i-sun');
}

/* ---------- Ảnh nền và ảnh bìa ---------- */
// Mẫu vẽ bằng SVG: [tên, trời trên, trời dưới, mặt trời/trăng, 3 lớp núi]
const SCENES = { tutien: ['Tiên sơn'], night: ['Đêm sao', '#0b1030', '#3b2a7a', '#f5f0ff', ['#2c2563', '#1d1a4b', '#111033']], aurora: ['Cực quang', '#051b2c', '#0f766e', '#a7f3d0', ['#115e67', '#0b3f52', '#06283a']],
  sunset: ['Hoàng hôn', '#4c1d60', '#fb8c5a', '#ffe3a3', ['#8e3b6b', '#5c2a5e', '#331a45']], ocean: ['Biển xanh', '#0c4a8a', '#67c7e8', '#ffffff', ['#1d7fb5', '#12608f', '#0b4168']],
  forest: ['Rừng sương', '#14382f', '#8fbf9a', '#f4ffe0', ['#4f8a6b', '#2d6049', '#173d2f']], sakura: ['Hoa anh đào', '#6d4b8f', '#f7b6cf', '#fff5f8', ['#c77aa5', '#94568a', '#5d3a69']] };
/* Cảnh tu tiên 3D: nhiều lớp SVG tự vẽ, xếp theo chiều sâu. Chỉ chuyển động bằng transform để nhẹ máy. */
const uri = (body, vb, extra) => 'url("data:image/svg+xml;base64,' + btoa('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + vb + '" ' + (extra || '') + '>' + body + '</svg>') + '")';
const rng = seed => () => (seed = seed * 16807 % 2147483647) / 2147483647;
// Dãy núi đá dựng đứng, chân núi tan vào sương.
function peaks(seed, base, amp, top, low) {
  const r = rng(seed); let d = 'M-80 900V' + base, x = -80, lit = '';
  while (x < 1680) {
    const w = 70 + r() * 130, hgt = amp * (.35 + r() * .65), y = base - hgt, c = x + w * (.42 + r() * .16);
    d += 'C' + [x + w * .2, base - hgt * .25, c - w * .24, y + 8, c, y].map(n => n.toFixed(0)).join(' ') + 'C' + [c + w * .2, y + 6, x + w * .84, base - hgt * .35, x + w, base].map(n => n.toFixed(0)).join(' ');
    lit += 'M' + c.toFixed(0) + ' ' + y.toFixed(0) + 'C' + [c + w * .2, y + 6, x + w * .84, base - hgt * .35, x + w, base].map(n => n.toFixed(0)).join(' ') + 'C' + [x + w * .7, base - hgt * .3, c + w * .03, y + hgt * .5, c, y].map(n => n.toFixed(0)).join(' ') + 'Z';
    x += w * (.72 + r() * .5); d += 'L' + x.toFixed(0) + ' ' + base;
  }
  const id = 'p' + seed;
  return '<defs><linearGradient id="' + id + '" x1="0" x2="0" y1="0" y2="1" gradientUnits="objectBoundingBox"><stop stop-color="' + top + '"/><stop offset=".85" stop-color="' + low + '"/></linearGradient></defs><path d="' + d + 'V900Z" fill="url(#' + id + ')"/><path d="' + lit + '" fill="#cffff0" opacity=".1"/>';
}
const cloud = (x, y, k, o) => '<g transform="translate(' + x + ' ' + y + ') scale(' + k + ')" fill="#e9fff8" opacity="' + o + '"><path d="M0 40Q10 14 44 20Q58 -10 100 4Q124 -18 160 6Q200 -4 206 24Q250 20 262 40Q220 52 130 50Q40 54 0 40Z"/><path d="M40 52Q120 60 220 50Q180 66 120 64Q70 64 40 52Z" opacity=".6"/></g>';
const roof = (cx, y, w, hh) => '<path d="M' + (cx - w) + ' ' + y + 'Q' + (cx - w * .5) + ' ' + (y - 2) + ' ' + (cx - w * .34) + ' ' + (y - hh) + 'H' + (cx + w * .34) + 'Q' + (cx + w * .5) + ' ' + (y - 2) + ' ' + (cx + w) + ' ' + y + 'Q' + cx + ' ' + (y + 5) + ' ' + (cx - w) + ' ' + y + 'Z" fill="#1d6f63"/><path d="M' + (cx - w) + ' ' + y + 'Q' + cx + ' ' + (y + 5) + ' ' + (cx + w) + ' ' + y + '" fill="none" stroke="#f3d488" stroke-width="1.6"/>';
const ISLE = '<defs><linearGradient id="r" x1="0" x2="1"><stop stop-color="#16353c"/><stop offset="1" stop-color="#5b8f8c"/></linearGradient><linearGradient id="w" x2="0" y2="1"><stop stop-color="#eafff9"/><stop offset="1" stop-color="#eafff9" stop-opacity="0"/></linearGradient></defs><path d="M18 92Q60 80 120 86Q190 78 224 94Q206 140 164 168Q146 206 122 226Q108 186 84 168Q36 140 18 92Z" fill="url(#r)"/><path d="M120 86L132 130L110 160L122 226Q108 186 84 168Q36 140 18 92Q60 80 120 86Z" fill="#0b2229" opacity=".45"/><path d="M14 92Q50 74 120 80Q196 72 228 94Q190 104 120 102Q48 106 14 92Z" fill="#3fa37f"/><path d="M14 92Q48 106 120 102Q190 104 228 94Q190 112 120 110Q48 112 14 92Z" fill="#1f6b58"/><rect x="176" y="98" width="9" height="96" rx="4" fill="url(#w)"/>' +
  '<path d="M96 88V62H146V88Z" fill="#b8452f"/><path d="M103 60V46H139V60Z" fill="#b8452f"/><path d="M110 44V32H132V44Z" fill="#b8452f"/><path d="M114 88V70H128V88Z" fill="#ffdf8f"/><path d="M116 60V50H126V60Z" fill="#ffdf8f"/><path d="M121 88V62H146V88ZM121 60V46H139V60ZM121 44V32H132V44Z" fill="#fff" opacity=".12"/>' + roof(121, 64, 38, 13) + roof(121, 48, 30, 12) + roof(121, 34, 23, 14) + '<path d="M121 20V6" stroke="#f3d488" stroke-width="2.4"/><circle cx="121" cy="7" r="3" fill="#f3d488"/><path d="M56 90V62" stroke="#3b2a1e" stroke-width="4"/><ellipse cx="56" cy="62" rx="22" ry="7" fill="#1b5c48"/><ellipse cx="50" cy="52" rx="17" ry="6" fill="#257a5f"/><ellipse cx="58" cy="43" rx="12" ry="5" fill="#2f9674"/><path d="M196 92V74" stroke="#3b2a1e" stroke-width="3"/><circle cx="196" cy="68" r="11" fill="#ff9fb2"/><circle cx="205" cy="74" r="8" fill="#ffc0cd"/><circle cx="188" cy="74" r="7" fill="#ff8aa3"/>';
const SWORD = '<defs><linearGradient id="t"><stop stop-color="#7dffe0" stop-opacity="0"/><stop offset="1" stop-color="#d6fff5"/></linearGradient></defs><path d="M0 30L190 24V36Z" fill="url(#t)"/><path d="M190 24L300 26L322 30L300 34L190 36Z" fill="#eafffb"/><path d="M190 30L322 30L300 34L190 36Z" fill="#8fc7c9"/><path d="M182 14Q194 30 182 46L190 46Q198 30 190 14Z" fill="#f3d488"/><rect x="150" y="26" width="36" height="8" rx="3" fill="#8f2f22"/><circle cx="148" cy="30" r="6" fill="#f3d488"/>';
const RING = 'url("data:image/svg+xml;base64,' + btoa('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><g fill="none" stroke="#f3d488"><circle cx="32" cy="32" r="31" stroke-width=".7"/><circle cx="32" cy="32" r="29.300" stroke-width=".3"/><path d="M57.4 42.5L42.5 57.4L21.5 57.4L6.6 42.5L6.6 21.5L21.5 6.6L42.5 6.6L57.4 21.5Z" stroke-width=".5"/><g stroke-width="1.300"><path d="M27 6.0H37M27 8.6H37M27 11.2H37" transform="rotate(0 32 32)"/><path d="M27 6.0H37M27 8.6H37M27 11.2H31M33 11.2H37" transform="rotate(45 32 32)"/><path d="M27 6.0H37M27 8.6H31M33 8.6H37M27 11.2H37" transform="rotate(90 32 32)"/><path d="M27 6.0H37M27 8.6H31M33 8.6H37M27 11.2H31M33 11.2H37" transform="rotate(135 32 32)"/><path d="M27 6.0H31M33 6.0H37M27 8.6H31M33 8.6H37M27 11.2H31M33 11.2H37" transform="rotate(180 32 32)"/><path d="M27 6.0H31M33 6.0H37M27 8.6H31M33 8.6H37M27 11.2H37" transform="rotate(225 32 32)"/><path d="M27 6.0H31M33 6.0H37M27 8.6H37M27 11.2H31M33 11.2H37" transform="rotate(270 32 32)"/><path d="M27 6.0H31M33 6.0H37M27 8.6H37M27 11.2H37" transform="rotate(315 32 32)"/></g><circle cx="32" cy="32" r="18" stroke-width=".6"/><path d="M32 14a9 9 0 0 1 0 18a9 9 0 0 0 0 18a18 18 0 0 0 0-36Z" fill="#f3d488" fill-opacity=".35" stroke-width=".4"/></g></svg>') + '")';
let layers = null;
function realmLayers() {
  return layers = layers || { far: uri(peaks(11, 640, 420, '#4f8f98', '#2c5f6c'), '1600 900', 'preserveAspectRatio="xMidYMax slice"'), mid: uri(peaks(37, 760, 430, '#235a63', '#16424c'), '1600 900', 'preserveAspectRatio="xMidYMax slice"'), near: uri(peaks(83, 900, 330, '#0d2f36', '#071b22'), '1600 900', 'preserveAspectRatio="xMidYMax slice"'),
    c1: uri(cloud(60, 60, 1.5, .5) + cloud(700, 20, 1.9, .42) + cloud(1200, 80, 1.3, .5), '1600 220'), c2: uri(cloud(0, 70, 2.2, .3) + cloud(560, 90, 2.6, .34) + cloud(1120, 60, 2, .3), '1600 260'), isle: uri(ISLE, '242 232'), sword: uri(SWORD, '326 60'), wing: uri('<path d="M0 30Q20 4 60 0Q44 14 40 22Q24 26 0 34Z" fill="#fff"/><path d="M60 0Q44 14 40 22L34 24Q42 8 60 0Z" fill="#20303a"/>', '60 36') };
}
// full: đủ lớp cho màn hình khoá; không thì bản gọn cho trang chủ.
function realm() {
  const L = realmLayers(), one = (cls, z, img) => h('i.' + cls, { style: '--z:' + z + ';background-image:' + img });
  const e = h('div.realm', { 'aria-hidden': 'true' }, h('i.moon', { style: '--z:4' }), one('rl', 8, L.far), one('cl.a', 12, L.c1), one('is.i1', 20, L.isle), one('rl', 16, L.mid), one('is.i2', 32, L.isle), one('cl.b', 26, L.c2), one('is.i3', 14, L.isle), one('sw', 40, L.sword), one('rl.nr', 34, L.near), h('i.beam.b1', { style: '--z:6' }), h('i.beam.b2', { style: '--z:6' }), [0, 1, 2].map(k => h('i.crane.k' + k, { style: '--z:' + (18 + k * 6) }, h('u', { style: 'background-image:' + L.wing }), h('s', { style: 'background-image:' + L.wing }))));
  let raf = 0, x = 0, y = 0;
  const move = ev => { if (!e.isConnected) { removeEventListener('pointermove', move); return; } if (ev.pointerType === 'touch') return; x = ev.clientX / innerWidth - .5; y = ev.clientY / innerHeight - .5; if (!raf) raf = requestAnimationFrame(() => { raf = 0; e.style.setProperty('--px', x.toFixed(3)); e.style.setProperty('--py', y.toFixed(3)); }); };
  if (matchMedia('(hover:hover) and (prefers-reduced-motion:no-preference)').matches) addEventListener('pointermove', move, { passive: true });
  return e;
}
// Kiếm trận: 8 thanh kiếm xếp vòng tròn trong không gian 3D.
const BLADE = uri('<path d="M10 0L16 12V74H4V12Z" fill="#eafffb"/><path d="M10 0L16 12V74H10Z" fill="#8fc7c9"/><path d="M0 72Q10 78 20 72V77Q10 83 0 77Z" fill="#f3d488"/><path d="M8 79h4v15H8Z" fill="#8f2f22"/><circle cx="10" cy="96" r="3.500" fill="#f3d488"/>', '20 100');
const swords3d = () => h('div.swords', null, [...Array(8)].map((_, i) => h('i', { style: 'transform:rotateY(' + i * 45 + 'deg) translateZ(112px) rotateX(-8deg);background-image:' + BLADE })));
const array3d = inner => h('div.array', { 'aria-hidden': 'true' }, swords3d(), h('i.disc', { style: 'background-image:' + RING }), h('i.disc.up', { style: 'background-image:' + RING }), h('i.orb'), inner);
const scenes = {};
function scene(id) {
  if (scenes[id]) return scenes[id];
  if (id === 'tutien') return scenes[id] = uri('<defs><linearGradient id="g" x2="0" y2="1"><stop stop-color="#071a22"/><stop offset=".6" stop-color="#1d5a63"/><stop offset="1" stop-color="#8fcdbd"/></linearGradient></defs><rect width="1600" height="900" fill="url(#g)"/><circle cx="1180" cy="210" r="90" fill="#fff3cf"/><circle cx="1180" cy="210" r="150" fill="#fff3cf" opacity=".14"/>' + peaks(11, 640, 420, '#4f8f98', '#3a7680') + cloud(120, 470, 1.8, .4) + '<g transform="translate(300 170)">' + ISLE + '</g>' + peaks(37, 760, 430, '#235a63', '#1a4b55') + cloud(800, 620, 2.2, .35) + peaks(83, 900, 330, '#0d2f36', '#071b22'), '1600 900', 'preserveAspectRatio="xMidYMid slice"');
  const [, a, b, sun, m] = SCENES[id]; let n = 7; const rand = () => (n = (n * 16807) % 2147483647) / 2147483647;
  let x = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1600 900" preserveAspectRatio="xMidYMid slice"><defs><linearGradient id="g" x2="0" y2="1"><stop stop-color="' + a + '"/><stop offset="1" stop-color="' + b + '"/></linearGradient><radialGradient id="s"><stop stop-color="' + sun + '"/><stop offset=".3" stop-color="' + sun + '" stop-opacity=".5"/><stop offset="1" stop-color="' + sun + '" stop-opacity="0"/></radialGradient></defs><rect width="1600" height="900" fill="url(#g)"/><circle cx="1180" cy="300" r="240" fill="url(#s)" opacity=".55"/><circle cx="1180" cy="300" r="70" fill="' + sun + '" opacity=".95"/>';
  for (let i = 0; i < (id === 'night' || id === 'aurora' ? 130 : 34); i++) x += '<circle cx="' + (rand() * 1600 | 0) + '" cy="' + (rand() * 520 | 0) + '" r="' + (rand() * 1.8 + .5).toFixed(1) + '" fill="#fff" opacity="' + (rand() * .7 + .2).toFixed(2) + '"/>';
  if (id === 'aurora') for (let i = 0; i < 4; i++) x += '<path d="M' + (i * 330 - 100) + ' 620C' + (i * 330 + 80) + ' 380 ' + (i * 330 - 60) + ' 240 ' + (i * 330 + 220) + ' 40L' + (i * 330 + 340) + ' 70C' + (i * 330 + 120) + ' 280 ' + (i * 330 + 300) + ' 420 ' + (i * 330 + 120) + ' 640Z" fill="#5eead4" opacity=".13"/>';
  m.forEach((c, k) => {
    const base = 560 + k * 105; let d = 'M0 900L0 ' + base;
    for (let px = 0; px <= 1600; px += 200) d += 'Q' + (px + 50) + ' ' + (base - 60 - rand() * (170 - k * 35) | 0) + ' ' + (px + 100) + ' ' + (base - rand() * 50 | 0) + 'T' + (px + 200) + ' ' + (base - rand() * 40 | 0);
    x += '<path d="' + d + 'L1800 900Z" fill="' + c + '"/>';
  });
  return scenes[id] = 'url("data:image/svg+xml;base64,' + btoa(x + '</svg>') + '")';
}
function picture(slot) {
  const v = S.settings[slot];
  if (v === 'custom') return S.images && S.images[slot] ? 'url("' + S.images[slot] + '")' : 'none';
  return SCENES[v] ? scene(v) : 'none';
}
function paint() {
  const p = picture('bg'); $('bgImg').style.backgroundImage = p; $('bgImg').hidden = p === 'none';
  $('bgImg').style.setProperty('--dim', (+S.settings.dim || 50) / 100);
  document.querySelectorAll('[data-cover]').forEach(e => { e.style.backgroundImage = picture('cover'); e.toggleAttribute('data-img', picture('cover') !== 'none'); });
}
/* Hiệu ứng: linh khí bay lên, hoa rơi theo chiều sâu, sóng linh lực khi bấm, sơn môn mở khi vào kho. */
const calm = matchMedia('(prefers-reduced-motion:reduce)');
let slow = false; // máy chậm: tự giảm hiệu ứng trong lần mở này
const fxLevel = () => calm.matches ? 'off' : slow && (S.settings.fx || 'full') === 'full' ? 'lite' : S.settings.fx || 'full';
let fxRaf = 0;
function startFx() {
  const c = $('fx'), lv = fxLevel();
  document.documentElement.dataset.fx = lv;
  cancelAnimationFrame(fxRaf); fxRaf = 0; c.hidden = lv === 'off'; if (lv === 'off') return;
  const g = c.getContext('2d'), N = (lv === 'full' ? 46 : 16) * (innerWidth < 1080 ? .6 : 1) | 0;
  let W = 0, H = 0, last = 0, prev = 0, seen = 0, late = 0;
  const size = () => { W = c.width = innerWidth; H = c.height = innerHeight; }; size();
  // Mỗi hạt có toạ độ x, y, z thật rồi chiếu phối cảnh: gần thì to và nhanh.
  const make = first => ({ x: Math.random() * 2 - 1, y: first ? Math.random() * 2 - 1 : 0, z: .35 + Math.random() * 1.3, p: Math.random() < .4, a: Math.random() * 6.3, s: .5 + Math.random() });
  const dots = [...Array(N)].map(() => make(true));
  const draw = t => {
    fxRaf = requestAnimationFrame(draw);
    // Bỏ qua khoảng nghỉ dài (chuyển tab). Hơn nửa số khung hình chậm thì giảm hiệu ứng.
    if (lv === 'full' && S.dek && !document.hidden) { const gap = t - prev; prev = t; if (gap < 400) { seen += gap; if (gap > 25) late += gap; } if (seen > 3000) { if (late > seen * .6) { slow = true; startFx(); return; } seen = late = 0; } }
    if (document.hidden || t - last < 32 || document.querySelector('dialog[open]')) return;
    const dt = Math.min(.1, (t - last) / 1000); last = t;
    if (W !== innerWidth || H !== innerHeight) size();
    g.clearRect(0, 0, W, H);
    for (const d of dots) {
      d.a += dt * d.s * 1.6; d.y += (d.p ? .13 : -.11) * d.s * dt; d.x += Math.sin(d.a) * .03 * dt;
      const k = 1 / d.z, x = W / 2 + d.x * W * .62 * k, y = H / 2 + d.y * H * .62 * k;
      if (d.p ? y > H + 20 : y < -20) { Object.assign(d, make(false)); d.y = (d.p ? -1 : 1) * d.z * .85; continue; }
      g.save(); g.translate(x, y);
      if (d.p) { g.rotate(d.a); g.scale(1, Math.abs(Math.cos(d.a * 1.3)) * .9 + .1); g.globalAlpha = .75; g.fillStyle = '#ffb3c4'; g.beginPath(); g.ellipse(0, 0, 5 * k, 2.8 * k, 0, 0, 7); g.fill(); }
      else { const r = 1.5 * k; g.globalAlpha = .3 + .5 * Math.abs(Math.sin(d.a)); g.fillStyle = '#9bffe2'; g.beginPath(); g.arc(0, 0, r, 0, 7); g.fill(); g.globalAlpha *= .25; g.beginPath(); g.arc(0, 0, r * 3.2, 0, 7); g.fill(); }
      g.restore();
    }
  };
  fxRaf = requestAnimationFrame(draw);
}
addEventListener('pointerdown', ev => {
  if (fxLevel() !== 'full' || !ev.target.closest || !ev.target.closest('button,.vault,.item,tbody tr')) return;
  const top = [...document.querySelectorAll('dialog[open]')].pop() || document.body, e = h('i.qi', { style: 'left:' + ev.clientX + 'px;top:' + ev.clientY + 'px', 'aria-hidden': 'true' }, [...Array(8)].map((_, i) => h('u', { style: '--r:' + i * 45 + 'deg' })));
  if (top !== document.body) { const b = top.getBoundingClientRect(); e.style.left = ev.clientX - b.left + 'px'; e.style.top = ev.clientY - b.top + 'px'; }
  top.append(e); setTimeout(() => e.remove(), 620);
}, { passive: true });
function openGate() {
  if (fxLevel() !== 'full') return;
  const leaf = k => h('div.leaf.' + k, null, h('div.ringk'), [...Array(15)].map(() => h('u'))), e = h('div.gate', { 'aria-hidden': 'true' }, leaf('l'), leaf('r'));
  document.body.append(e);
  // Đợi vẽ xong trang chính rồi mới mở cổng để không mất cảnh.
  requestAnimationFrame(() => setTimeout(() => { e.classList.add('go'); setTimeout(() => e.remove(), 1250); }, 60));
}
function loadImages() {
  if (S.images || ![S.settings.bg, S.settings.cover].includes('custom')) return;
  call('images').then(d => { S.images = d; paint(); }).catch(() => { /* ảnh chỉ để trang trí */ });
}
// Thu nhỏ ảnh ngay trên máy cho đến khi vừa giới hạn lưu.
async function shrink(file, width) {
  const url = URL.createObjectURL(file);
  try {
    const img = await new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = () => no(new Error('Không đọc được ảnh. Hãy chọn ảnh JPG, PNG hoặc WebP.')); i.src = url; });
    for (let w = Math.min(width, img.naturalWidth), q = .82; w > 300; w = w * .85 | 0, q = Math.max(.6, q - .06)) {
      const c = h('canvas', { width: w, height: Math.round(w * img.naturalHeight / img.naturalWidth) });
      c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
      let d = c.toDataURL('image/webp', q); if (!d.startsWith('data:image/webp')) d = c.toDataURL('image/jpeg', q);
      if (d.length <= 330000) return d;
    }
    throw new Error('Ảnh quá lớn, không thu nhỏ được.');
  } finally { URL.revokeObjectURL(url); }
}

/* ---------- Khoá / mở khoá ---------- */
// Tải danh sách (mật khẩu vẫn mã hoá) trong lúc người dùng gõ mật khẩu chính. Bỏ đi sau 60 giây nếu chưa mở khoá.
let pre = null, preT;
function prefetch() {
  if (pre || !S.vault || S.dek || GUEST) return;
  const p = pre = Q.then(() => call('load')); p.catch(() => { if (pre === p) pre = null; });
  clearTimeout(preT); preT = setTimeout(() => { pre = null; }, 60000);
}
$('mp').addEventListener('input', prefetch);
function showLock() {
  const fresh = !S.vault && !GUEST;
  $('guL').hidden = $('gcL').hidden = !GUEST;
  $('lockText').textContent = fresh ? 'Tạo mật khẩu chính (ít nhất 12 ký tự) để mã hoá kho.' : GUEST ? 'Đăng nhập để mở kho.' : 'Nhập mật khẩu chính để mở kho.';
  $('lockFields').hidden = false; $('mp2L').hidden = $('mpOkL').hidden = !fresh; $('retry').hidden = true;
  $('unlock').textContent = fresh ? 'Tạo kho' : GUEST ? 'Đăng nhập' : 'Mở khoá';
  $(GUEST && !$('gu').value ? 'gu' : 'mp').focus();
}
addEventListener('error', e => { if (!S.dek) $('lockErr').textContent = 'Lỗi: ' + e.message; });
let inline = typeof BOOT === 'undefined' ? null : BOOT;
async function boot() {
  if (GUEST) {
    $('lockErr').textContent = window.crypto && crypto.subtle ? '' : 'Trình duyệt không hỗ trợ mã hoá.';
    S.vault = ''; S.token = ''; applySettings(); showLock(); return;
  }
  if (inline && window.crypto && crypto.subtle) {
    S.vault = inline.vault; S.settings = inline.settings; S.email = inline.email; S.login = inline.login; S.ai = inline.ai; inline = null;
    $('lockErr').textContent = ''; applySettings(); showLock(); prefetch(); return;
  }
  const t0 = Date.now(), tick = setInterval(() => {
    const s = Math.round((Date.now() - t0) / 1000);
    $('lockText').textContent = 'Đang kết nối Google… ' + s + ' giây' + (s >= 8 ? '. Lần đầu cần tạo các trang tính, có thể mất đến 1 phút.' : '');
    if (s >= 90) { clearInterval(tick); $('lockErr').textContent = 'Google chưa trả lời. Hãy bấm Thử lại.'; $('retry').hidden = false; }
  }, 1000);
  $('lockText').textContent = 'Đang tải…'; $('lockErr').textContent = ''; $('retry').hidden = true; $('lockFields').hidden = true;
  try {
    if (!window.crypto || !crypto.subtle) throw new Error('Trình duyệt không hỗ trợ mã hoá.');
    const d = await api('boot'); S.vault = d.vault; S.settings = d.settings; S.email = d.email; S.login = d.login; S.ai = d.ai; clearInterval(tick); applySettings(); showLock();
  } catch (e) { $('lockText').textContent = ''; $('lockErr').textContent = e.message; $('retry').hidden = false; }
  clearInterval(tick);
}
$('retry').onclick = boot;
$('lock').prepend(realm());
$('lockForm').onsubmit = async ev => {
  ev.preventDefault();
  const label0 = $('unlock').textContent;
  if ($('lockFields').hidden || $('unlock').disabled) return;
  const pass = $('mp').value; $('lockErr').textContent = ''; $('unlock').disabled = true; $('unlock').textContent = 'Đang mở…';
  prefetch();
  try {
    let raw, loaded = null;
    if (GUEST) {
      const user = $('gu').value.trim().toLowerCase();
      if (!user || !pass) throw new Error('Hãy nhập tên đăng nhập và mật khẩu chính.');
      if (window.HOSTED && await HOSTED.fast(user, pass, $('gc').value)) return;
      let s;
      try { s = await call('prelogin', { user }); } catch (e) { if (!e.net || !window.HOSTED || !await HOSTED.open(pass)) throw e; return; }
      if (!(s.iter >= 600000 && s.iter <= 5000000)) throw new Error('Dữ liệu đăng nhập không hợp lệ.');
      const d = await call('login', { user, authKey: await authKeyOf(pass, s.salt, s.iter), code: $('gc').value, load: 1 });
      $('gc').value = ''; loaded = d.data; S.token = d.token; S.vault = d.vault; S.settings = d.settings; S.email = d.email; S.login = d.login; S.ai = d.ai;
      raw = await unwrap(S.vault, pass);
    } else if (!S.vault) {
      if (pass.length < MIN_LEN) throw new Error('Mật khẩu chính cần ít nhất 12 ký tự.');
      if (pass !== $('mp2').value) throw new Error('Hai lần nhập không khớp.');
      if (!$('mpOk').checked) throw new Error('Hãy ghi mật khẩu chính ra giấy rồi đánh dấu xác nhận.');
      raw = rnd(32);
      const v = await wrap(raw, pass); await api('saveVault', { expected: '', next: v }); S.vault = v;
    } else raw = await unwrap(S.vault, pass);
    const dek = await importDek(raw); raw.fill(0);
    const d = loaded || await (pre || Q.then(() => api('load'))); pre = null; clearTimeout(preT);
    S.dek = dek; S.authUntil = 0; lastActive = Date.now();
    $('mp').value = $('mp2').value = ''; $('lock').hidden = true; $('app').hidden = false; openGate();
    absorb(d); loadImages();
  } catch (e) { $('lockErr').textContent = e.message; }
  finally { $('unlock').disabled = false; $('unlock').textContent = label0; }
};
function lockNow(msg) {
  if (window.HOSTED) HOSTED.close();
  if (GUEST && S.token) { const t = S.token; S.token = ''; Q.then(() => call('logout', {}, t)).catch(() => {}); } // chờ lưu xong rồi mới đăng xuất
  noteCache.clear(); healthCache = null; A.msgs = []; A.map = []; pre = null;
  S.dek = null; S.authUntil = 0; S.recs = []; S.log = []; S.q = {}; S.flt = {}; S.pick = new Set(); $('toast').hidden = true; $('toast').replaceChildren();
  document.querySelectorAll('dialog').forEach(d => { d.querySelectorAll('input,textarea').forEach(i => { i.value = ''; }); if (d.open) d.close(); });
  $('view').replaceChildren(); $('gq').value = '';
  $('app').hidden = true; $('lock').hidden = false;
  boot(); if (typeof msg === 'string') $('lockErr').textContent = msg;
}
['pointerdown', 'keydown', 'wheel', 'touchmove'].forEach(e => addEventListener(e, () => {
  if (Date.now() - lastActive < IDLE_MS()) lastActive = Date.now();
}, { passive: true }));
const idleCheck = () => { if (S.dek && Date.now() - lastActive >= IDLE_MS()) lockNow(); };
setInterval(idleCheck, 5000);
// Rời tab: làm mờ màn hình để không lộ trong ảnh thu nhỏ của điện thoại.
document.addEventListener('visibilitychange', () => { document.documentElement.classList.toggle('away', document.hidden); idleCheck(); });
$('lockBtn').onclick = () => lockNow();
$('reload').onclick = ev => busy(ev.currentTarget, () => act('load', {}, 'Đã tải lại'));
$('themeBtn').onclick = () => { setSettings({ theme: S.settings.theme === 'light' ? 'dark' : 'light' }); };

/* ---------- File ---------- */
function download(name, text, type) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
function pickFile(accept) {
  return new Promise(ok => {
    const i = h('input', { type: 'file', accept, onchange: () => ok(i.files[0] || null) });
    i.hidden = true; document.body.append(i); i.click(); setTimeout(() => i.remove(), 60000);
  });
}
function parseCsv(t) {
  t = t.replace(/^﻿/, '');
  const first = t.split('\n', 1)[0], sep = first.split(';').length > first.split(',').length ? ';' : ',';
  const out = []; let r = [], f = '', inQ = false;
  for (let k = 0; k < t.length; k++) {
    const c = t[k];
    if (inQ) { if (c === '"') { if (t[k + 1] === '"') { f += '"'; k++; } else inQ = false; } else f += c; }
    else if (c === '"') inQ = true;
    else if (c === sep) { r.push(f); f = ''; }
    else if (c === '\n') { r.push(f.replace(/\r$/, '')); out.push(r); r = []; f = ''; }
    else f += c;
  }
  if (f || r.length) { r.push(f.replace(/\r$/, '')); out.push(r); }
  return out.filter(x => x.some(y => y.trim()));
}
// Thêm ' trước ký tự mở đầu công thức để Excel không chạy; khi nhập lại thì bỏ đi.
const csvCell = s => { s = String(s == null ? '' : s); if (/^['=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
const csvRaw = s => /^'['=+\-@\t\r]/.test(s) ? s.slice(1) : s;

'use strict';
/* ---------- Menu ---------- */
function navItems() {
  const all = [{ id: 'dashboard', name: 'Động phủ', icon: 'layout-dashboard' },
    ...livePages().map(p => ({ id: p.id, name: p.name, icon: p.icon, color: p.color })),
    { id: 'notes', name: 'Ghi chú', icon: 'note' }, { id: 'all', name: 'Tất cả', icon: 'scroll' }, { id: 'cats', name: 'Danh mục', icon: 'tags' },
    { id: 'settings', name: 'Cài đặt', icon: 'settings' }];
  let order = []; try { order = JSON.parse(S.settings.menu || '[]'); } catch (e) { /* dùng thứ tự mặc định */ }
  // Trang mới chưa có trong thứ tự đã lưu thì nằm ngay trước "Tài khoản".
  const at = id => { const i = order.indexOf(id); return i >= 0 ? i : Math.max(0, order.indexOf('all')) - .5; };
  return order.length ? all.map((x, i) => [x, at(x.id), i]).sort((a, b) => a[1] - b[1] || a[2] - b[2]).map(x => x[0]) : all;
}
function go(id) {
  S.view = id; S.pick = new Set(); document.body.classList.remove('picking'); $('app').classList.remove('open');
  if (id !== 'all') { $('gq').value = ''; }
  render(); scrollTo(0, 0); $('view').style.animation = 'none'; void $('view').offsetWidth; $('view').style.animation = '';
}
function renderNav() {
  const items = navItems(), types = items.filter(x => x.color), rest = items.filter(x => !x.color), one = x => h('button.nav-i' + (S.view === x.id ? '.on' : ''), { type: 'button', title: x.name, onclick: () => go(x.id), 'aria-current': S.view === x.id ? 'page' : null },
    x.color ? h('span.tint', { style: '--c:' + x.color }, svg(x.icon)) : svg(x.icon), h('span', null, x.name), x.color ? h('em', null, String(recsOf(x.id).length)) : null);
  const head = rest.filter(x => ['dashboard', 'notes', 'all'].includes(x.id)), tail = rest.filter(x => !head.includes(x));
  const top = $('nav').scrollTop;
  $('nav').replaceChildren(...head.map(one), h('div.nav-g', null, 'Loại tài khoản'), ...types.map(one), h('button.nav-i.addp', { type: 'button', title: 'Thêm loại tài khoản', onclick: () => { $('app').classList.remove('open'); pickTemplate(); } }, svg('plus'), h('span', null, 'Thêm loại')), h('div.nav-g', null, 'Quản lý'), ...tail.map(one));
  $('nav').scrollTop = top;
  const tab = (name, icon, on, fn) => h('button' + (on ? '.on' : ''), { type: 'button', onclick: fn, 'aria-current': on ? 'page' : null }, svg(icon), h('span', null, name));
  const fab = tab('Thêm tài khoản', 'plus', false, () => { const p = pageOf(S.view); if (S.view === 'notes') editNote(); else if (p) editRec(p); else pasteBox(); }); fab.className = 'fab'; fab.setAttribute('aria-label', 'Thêm tài khoản');
  $('bottom').replaceChildren(tab('Động phủ', 'layout-dashboard', S.view === 'dashboard', () => go('dashboard')), tab('Ghi chú', 'note', S.view === 'notes', () => go('notes')), fab,
    tab('Loại', 'layers', !['dashboard', 'notes'].includes(S.view), () => $('app').classList.add('open')), tab('Khí linh', 'sparkles', false, () => assistant()));
}
// Gõ tìm kiếm: gộp các lần vẽ lại để không giật.
let drawT; const drawSoon = id => { clearTimeout(drawT); drawT = setTimeout(() => { if (S.dek && S.view === id) drawList(id); }, 60); };
// Phím tắt: / hoặc Ctrl+K để tìm.
addEventListener('keydown', ev => {
  if (!S.dek || document.querySelector('dialog[open]')) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName);
  if ((ev.key === '/' && !typing) || ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k')) { ev.preventDefault(); $('gq').focus(); $('gq').select(); }
});
$('menuBtn').onclick = () => $('app').classList.add('open');
$('scrim').onclick = () => $('app').classList.remove('open');
$('collapse').onclick = () => $('app').classList.toggle('mini');
$('gq').oninput = () => { S.q.all = $('gq').value; S.pg.all = 0; if (S.view !== 'all') { S.view = 'all'; render(); } else { const i = $('lq'); if (i) i.value = S.q.all; drawSoon('all'); } };
const phone = matchMedia('(max-width:1080px)');
phone.addEventListener('change', () => { if (S.dek) render(); });

function render() {
  if (!S.dek) return;
  if (!navItems().some(x => x.id === S.view)) S.view = 'dashboard';
  renderNav();
  const f = document.activeElement && document.activeElement.id === 'lq' ? document.activeElement.selectionStart : -1;
  const v = { dashboard: viewDash, notes: viewNotes, all: () => viewList('all'), cats: viewCats, settings: viewSettings }[S.view] || (() => viewList(S.view));
  $('view').replaceChildren(...[v()].flat(Infinity));
  if (['dashboard', 'cats', 'settings', 'notes'].indexOf(S.view) < 0) drawList(S.view);
  if (S.view === 'notes') drawNotes();
  if (f >= 0 && $('lq')) { $('lq').focus(); $('lq').setSelectionRange(f, f); }
}
// Linh châu: điểm an toàn hiện thành cảnh giới tu luyện.
const REALMS = [[90, 'Hoá Thần'], [75, 'Nguyên Anh'], [60, 'Kim Đan'], [40, 'Trúc Cơ'], [0, 'Luyện Khí']];
const realmName = n => REALMS.find(x => n >= x[0])[1];
function realmOrb() {
  const t = h('b'), e = h('div.orbbox', null, array3d(t), h('span.rk'));
  health().then(x => { t.textContent = x.n ? String(x.score) : '–'; e.lastChild.textContent = x.n ? 'Cảnh giới ' + realmName(x.score) : 'Chưa nhập môn'; }).catch(() => { /* kho vừa khoá */ });
  return e;
}
const cover = () => ({ 'data-cover': '1', 'data-img': picture('cover') !== 'none' ? '1' : null, style: 'background-image:' + picture('cover') });
const empty = (icon, text) => h('div.card.empty', null, svg(icon), h('p', null, text));

/* ---------- Dashboard ---------- */
function bars(rows, total) {
  rows = rows.filter(r => r[1]).sort((a, b) => b[1] - a[1]);
  if (!rows.length) return h('p.muted', null, 'Chưa có dữ liệu.');
  if (rows.length > 8) rows = rows.slice(0, 7).concat([['Khác', rows.slice(7).reduce((s, r) => s + r[1], 0)]]);
  const max = Math.max(...rows.map(r => r[1]));
  return rows.map(([n, c]) => h('div.bar', { title: n + ': ' + c }, h('span', null, n), h('div.track', null, h('i', { style: 'width:' + (c / max * 100) + '%' })),
    h('b', null, total ? c + ' (' + Math.round(c / total * 100) + '%)' : String(c))));
}
function viewDash() {
  const recs = livePages().flatMap(p => recsOf(p.id)), st = id => recs.filter(r => r.v.status === id).length;
  const recent = recs.filter(r => Date.now() - Date.parse(r.created) < 7 * 864e5).length;
  const stat = (n, t) => h('div.stat', null, h('b', null, String(n)), h('span.muted.small', null, t));
  const months = [...Array(phone.matches ? 6 : 12)].map((_, i, a) => { const d = new Date(); d.setDate(1); d.setMonth(d.getMonth() - (a.length - 1 - i)); return { y: d.getFullYear(), m: d.getMonth(), n: 0 }; });
  recs.forEach(r => { const d = new Date(r.created), m = months.find(x => x.y === d.getFullYear() && x.m === d.getMonth()); if (m) m.n++; });
  const top = Math.max(1, ...months.map(m => m.n));
  const hr = new Date().getHours(), miss = recs.filter(r => noPass(r)).length;
  const charts = groups().filter(g => g.id !== 'STATUS').map(g => {
    const m = {}; S.fields.filter(f => f.type === 'select' && cfg(f).cat === g.id && f.rs === 'ACTIVE').forEach(f => recsOf(f.page).forEach(r => { if (r.v[f.key]) m[r.v[f.key]] = (m[r.v[f.key]] || 0) + 1; }));
    return [g, Object.entries(m).map(([k, n]) => [catName(k), n])];
  }).filter(x => x[1].length);
  const lately = [...recs].sort((a, b) => String(b.updated || b.created).localeCompare(String(a.updated || a.created))).slice(0, 5);
  return [h('div.welcome', cover(), S.settings.cover === 'tutien' ? realm() : null, h('div', null, h('h2', null, hr < 11 ? 'Đạo hữu, chào buổi sáng' : hr < 18 ? 'Đạo hữu, chào buổi chiều' : 'Đạo hữu, chào buổi tối'), h('p', null, 'Tàng bảo các đang giữ ' + recs.length + ' tài khoản.' + (miss ? ' Có ' + miss + ' tài khoản chưa có mật khẩu.' : '')),
      phone.matches ? null : h('div.row', null, btn('Thêm nhanh', 'plus', () => pasteBox(), 'main'), btn('Hỏi khí linh', 'sparkles', () => assistant(), 'soft'))), realmOrb()),
    h('div.sec', null, h('h3', null, 'Loại tài khoản')),
    h('div.vaults', null, livePages().map(p => h('button.vault', { type: 'button', style: '--c:' + p.color, onclick: () => go(p.id) }, h('span.logo', null, svg(p.icon)), h('span.grow', null, h('b', null, p.name), h('small', null, recsOf(p.id).length + ' tài khoản')), svg('chevron-right'))),
      h('button.vault.add', { type: 'button', onclick: pickTemplate }, h('span.logo', null, svg('plus')), h('span.grow', null, h('b', null, 'Thêm loại mới'), h('small', null, 'Facebook, TikTok, web…')))),
    h('div.two', null, h('div', null, h('div.sec', null, h('h3', null, 'Mới thêm hoặc sửa')), lately.length ? h('div.card.recent', null, lately.map(r => h('div.line', { onclick: () => detail(r.id) }, avatar(r), h('div.grow', null, h('b', null, titleOf(r)), h('div.muted.small', null, [pageOf(r.page).name, ident(r)].filter(Boolean).join(', '))), btn('Đăng nhập', 'log-in', ev => { ev.stopPropagation(); loginTo(r); })))) : empty('folder', 'Chưa có tài khoản nào.')), h('div', null, h('div.sec', null, h('h3', null, 'An toàn')), healthCard())),
    h('div.stats', null, stat(recs.length, 'Tổng tài khoản', 'users', '#6366f1'), stat(st('ST_ACTIVE'), 'Đang hoạt động', 'shield-check', '#0d9488'), stat(st('ST_LOCKED'), 'Bị khóa', 'lock', '#d97706'),
      stat(recent, 'Mới trong 7 ngày')),
    h('div.grid2', null,
      h('div.card', null, h('h3', null, 'Tỷ lệ theo nền tảng'), bars(livePages().map(p => [p.name, recsOf(p.id).length]), recs.length)),
      h('div.card', null, h('h3', null, 'Theo trạng thái'), bars(values('STATUS').map(c => [c.name, st(c.id)]))),
      charts.map(([g, rows]) => h('div.card', null, h('h3', null, 'Theo ' + g.name), bars(rows))),
      h('div.card', null, h('h3', null, 'Tài khoản thêm theo tháng'), h('div.cols', null, months.map(m => h('div', { title: 'Tháng ' + (m.m + 1) + '/' + m.y + ': ' + m.n }, m.n ? String(m.n) : '', h('i', { style: 'height:' + (m.n / top * 120) + 'px' }), h('small', null, 'T' + (m.m + 1))))))),
    h('div.card', null, h('h3', null, 'Hoạt động gần đây'), S.log.length ? h('ul.log', null, S.log.slice(0, 12).map(l => h('li', null, h('b', null, l.action), [l.page, l.target].filter(Boolean).length ? ': ' + [l.page, l.target].filter(Boolean).join(' – ') : '', h('div.muted.small', null, time(l.created))))) : h('p.muted', null, 'Chưa có hoạt động.'))];
}

/* ---------- Danh sách ---------- */
const chip = (id, text) => h('span.chip' + ({ ST_ACTIVE: '.good', ST_LOCKED: '.bad', ST_UNUSED: '.off' }[id] || ''), null, text);
function cell(f, r) { const t = show(f, r); return f.type === 'select' && t ? chip(r.v[f.key], t) : t; }
// Cột của danh sách. get trả về chữ để sắp xếp; node trả về nội dung hiển thị.
function columns(id) {
  if (id !== 'all') return fieldsOf(id).filter(f => f.table && !isSecret(f)).map(f => ({ key: f.key, label: f.label, get: r => show(f, r), raw: f.type === 'date' || f.type === 'number' ? r => r.v[f.key] || '' : null, num: f.type === 'number', node: r => f.key === 'name' ? who(r) : cell(f, r) }));
  return [{ key: 'name', label: 'Tên', get: titleOf, node: who }, { key: 'page', label: 'Loại', get: r => pageOf(r.page).name, node: r => pageOf(r.page).name },
    { key: 'ident', label: 'Đăng nhập / Email', get: ident, node: ident },
    { key: 'extra', label: 'Thông tin', get: extra, node: extra },
    { key: 'status', label: 'Trạng thái', get: r => catName(r.v.status), node: r => r.v.status ? chip(r.v.status, catName(r.v.status)) : '' },
    { key: 'created', label: 'Ngày thêm', get: r => day(r.created), raw: r => r.created, node: r => day(r.created) }];
}
// Ảnh đại diện: mỗi tài khoản một nhân vật tu tiên, vẽ ngay trên máy từ ID nên không đổi và không gửi gì ra ngoài.
const faces = new Map();
function face(id) {
  if (faces.has(id)) return faces.get(id);
  let n = 2166136261; for (const c of id) n = Math.imul(n ^ c.charCodeAt(0), 16777619) >>> 0;
  n = n % 2147483646 + 1; const rand = k => { n = n * 16807 % 2147483647; return Math.floor(n / 2147483647 * k); }; rand(9); rand(9);
  const of = a => a[rand(a.length)], kind = rand(10), hue = rand(36) * 10, ink = '#1d1a2b';
  const P = (d, f, x) => '<path d="' + d + '" fill="' + f + '"' + (x || '') + '/>', C = (x, y, r, f, o) => '<circle cx="' + x + '" cy="' + y + '" r="' + r + '" fill="' + f + '"' + (o ? ' opacity="' + o + '"' : '') + '/>', L = (d, c, w) => '<path d="' + d + '" fill="none" stroke="' + c + '" stroke-width="' + w + '" stroke-linecap="round" stroke-linejoin="round"/>';
  // 0 kiếm tu, 1 tiên tử, 2 trưởng lão, 3 ma tu, 4 hồ tiên, 5 thiền tăng, 6 đạo đồng, 7 đan sư, 8 băng nữ, 9 long tộc
  const girl = kind === 1 || kind === 4 || kind === 8, skin = kind === 3 ? '#f0dfe6' : of(['#fde3cf', '#f9d8bd', '#f2c9a5']);
  const hair = [of(['#1f1c2e', '#2d2438', '#3a2b2b']), of(['#2a2038', '#4a2c3f']), '#eef1f4', of(['#7a1430', '#d9d6ea']), of(['#f0f0fa', '#ff9a56', '#f7b7c6']), '', '#2b2430', '#4a3524', '#bfe6ff', '#1f4f6b'][kind];
  const robe = ['hsl(' + of([200, 210, 165, 190]) + ' 45% 88%)', 'hsl(' + of([330, 345, 285, 170]) + ' 70% 82%)', '#e8e4d4', '#3a1026', 'hsl(' + of([340, 20, 265]) + ' 65% 80%)', '#e2a23a', 'hsl(' + hue + ' 45% 60%)', '#3f7d63', '#d8f1ff', '#146b7d'][kind], trim = ['#2f6f8f', '#b23a6b', '#7a5a1e', '#e0394f', '#c2415f', '#8a2f1c', '#f2d27a', '#f2d27a', '#4d9fd1', '#f2d27a'][kind];
  let b = C(32, 27, 22, '#fff', .16) + L('M32 3a24 24 0 0 1 0 48a24 24 0 0 1 0-48', 'rgba(255,240,190,.55)', 1);
  if (kind === 0 || kind === 3) b += '<g transform="rotate(' + of([28, -28]) + ' 32 34)">' + P('M30.500 0H33.500L34.200 40H29.800Z', kind ? '#ff6b7f' : '#e9fbff') + P('M32 0H33.500L34.200 40H32Z', kind ? '#a5122c' : '#93c3d1') + P('M25 10Q32 14 39 10V13Q32 17 25 13Z', '#e8c26a') + '</g>';
  if (kind === 8) b += L('M8 12v8M4 16h8M54 8v6M51 11h6M55 30v6M52 33h6', '#e9fbff', 1.4);
  if (kind === 4) b += P('M6 60Q-2 36 14 32Q10 46 20 56ZM58 60Q66 36 50 32Q54 46 44 56Z', hair) + P('M6 47Q4 37 14 32Q11 40 13 47ZM58 47Q60 37 50 32Q53 40 51 47Z', '#fff', ' opacity=".6"');
  // tóc sau
  if (kind !== 5) b += girl || kind === 3 || kind === 9 ? P('M14 30Q12 10 32 10Q52 10 50 30L53 58H42L22 58H11Z', hair) : kind === 2 ? P('M16 30Q14 12 32 12Q50 12 48 30L50 52H14Z', hair) : P('M15 32Q13 11 32 11Q51 11 49 32L47 42H17Z', hair);
  // áo
  b += P('M8 66Q9 51 24 48.500L32 52L40 48.500Q55 51 56 66Z', robe) + P('M24 48.500L32 60L40 48.500L43 50L33.500 66H30.500L21 50Z', trim) + P('M27 46H37V50L32 55L27 50Z', skin);
  if (kind === 5) b += [18, 23, 28, 36, 41, 46].map((x, i) => C(x, [53, 56.5, 59, 59, 56.5, 53][i], 2.4, '#6b2b1a')).join('');
  // mặt
  b += P('M19 29Q18 16 32 16Q46 16 45 29Q45 41 32 46.500Q19 41 19 29Z', skin) + C(18.5, 31, 2.6, skin) + C(45.5, 31, 2.6, skin) + C(24, 36.5, 2.8, '#ff8a8a', .35) + C(40, 36.5, 2.8, '#ff8a8a', .35);
  const iris = kind === 3 ? '#d81e3f' : kind === 8 ? '#3d9be0' : kind === 9 ? '#e0a21b' : of(['#5a3a24', '#2f6f5f', '#3b4fa0', '#6b3fa0']), eye = kind === 5 ? 1 : kind === 2 ? of([1, 0]) : of([0, 0, 0, 2, 1]);
  b += [25.5, 38.5].map((x, i) => { const s = i ? 1 : -1; return eye === 1 ? L('M' + (x - 3) + ' 31.500Q' + x + ' 33.800 ' + (x + 3) + ' 31.500', ink, 1.5) : '<ellipse cx="' + x + '" cy="31.500" rx="3" ry="' + (eye === 2 ? 2.4 : 3.6) + '" fill="#fff"/><ellipse cx="' + x + '" cy="31.800" rx="2.200" ry="' + (eye === 2 ? 2.1 : 3.1) + '" fill="' + iris + '"/>' + C(x, 32.2, 1.1, ink) + C(x + .9, 30.4, .9, '#fff') + L('M' + (x - 3.2) + ' ' + (29.6 + (s < 0 ? .4 : -.6)) + 'Q' + x + ' 27 ' + (x + 3.2) + ' ' + (29.6 + (s > 0 ? .4 : -.6)), ink, girl ? 1.6 : 1.2); }).join('');
  b += kind === 2 ? L('M21.500 27Q25 24.500 29 26.500M42.500 27Q39 24.500 35 26.500', '#eef1f4', 2.2) : L('M22 25.600Q25.500 23.800 28.500 25.200M42 25.600Q38.500 23.800 35.500 25.200', kind === 8 ? '#8fb9d1' : ink, 1.1);
  b += L('M31.700 35.500l.6.600', '#c98f74', 1) + of([L('M29.500 40Q32 42 34.500 40', '#b0485a', 1.3), L('M30 40.500H34', '#b0485a', 1.3), P('M29.500 39.500Q32 43.500 34.500 39.500Z', '#b0485a')]);
  // tóc trước
  const bang = ['M18 30Q17 13 32 13Q47 13 46 30Q44 24 41 21Q38 24 33 19Q29 24 23 21.500Q20 25 18 30Z', 'M18 31Q16 13 32 13Q48 13 46 31Q45 22 32 18Q19 22 18 31Z', 'M18 32Q16 13 32 13Q48 13 46 32Q44 23 38 18Q30 26 21 23Q19 27 18 32Z'];
  if (kind !== 5) b += P(of(bang), hair) + P('M22 17Q27 13.500 33 14.500Q27 16 23 20Z', '#fff', ' opacity=".2"');
  if (girl || kind === 3 || kind === 9) b += P('M17.500 26Q14 40 17 52Q20 46 19.500 30ZM46.500 26Q50 40 47 52Q44 46 44.500 30Z', hair);
  // phụ kiện theo nghề
  b += [() => C(32, 9, 5, hair) + L('M23 10.500L41 7.500', '#e8c26a', 1.8) + P('M27.500 11.500H36.500L35.500 14.500H28.500Z', '#e8c26a'),
    () => C(22, 11, 5, hair) + C(42, 11, 5, hair) + C(32, 8, 5.5, hair) + L('M46 8L53 4M46 10L52 11', '#e8c26a', 1.4) + C(47, 9, 2.2, '#ff7aa8') + C(53, 4, 1.4, '#ff7aa8') + L('M20 14v6M18 14v4', '#e8c26a', .9),
    () => C(32, 9, 5, hair) + L('M24 9H40', '#7a5a1e', 2) + P('M26 41.500Q32 39 38 41.500Q39 53 32 62Q25 53 26 41.500Z', '#f4f6f8') + L('M27 41Q23 42 22 48M37 41Q41 42 42 48', '#f4f6f8', 2),
    () => P('M20 18Q12 14 13 4Q18 9 25 13ZM44 18Q52 14 51 4Q46 9 39 13Z', '#3a0d1c') + L('M32 19v5M30 21l2 4l2-4', '#e0394f', 1.3),
    () => P('M15 22L14 4L27 14ZM49 22L50 4L37 14Z', hair) + P('M17 17L16.500 8.500L23 14ZM47 17L47.500 8.500L41 14Z', '#ff9fb2') + P('M32 20.500l1.600 2.600L32 26l-1.600-2.900Z', '#d8324f'),
    () => [[29, 17], [32, 16.5], [35, 17], [29, 20], [32, 19.5], [35, 20]].map(q => C(q[0], q[1], .8, '#8a5a3c')).join('') + P('M19 28Q18 16 32 16Q46 16 45 28Q44 19 32 18.500Q20 19 19 28Z', '#caa389', ' opacity=".35"'),
    () => C(19, 13, 6, hair) + C(45, 13, 6, hair) + L('M15 16Q19 19 23 16M41 16Q45 19 49 16', '#e0394f', 2) + C(32, 22, 1.5, '#e0394f'),
    () => P('M20 14H44L42 4Q32 0 22 4Z', '#2f5d4b') + P('M18 13H46V16.500H18Z', '#e8c26a') + C(32, 9, 2.4, '#63d8b4') + P('M47 54q5-2 6 3q4 1 3 6h-11q-2-6 2-9Z', '#c9782f') + P('M48.500 52h4v3h-4Z', '#8a2f1c'),
    () => P('M24 13L27 5L32 10L37 5L40 13Z', '#e9fbff') + C(32, 12, 1.8, '#4db8ff') + L('M32 20.500v4.500M30 22l4 2M34 22l-4 2', '#4db8ff', .9),
    () => L('M23 15Q17 9 19 2M19 7L14 5M41 15Q47 9 45 2M45 7L50 5', '#e8c26a', 2.6) + P('M32 19l2 3-2 3.500-2-3.500Z', '#5fe3c4')][kind]();
  const bg = [[195, 215], [325, 280], [42, 160], [345, 265], [25, 330], [38, 15], [hue, hue + 40], [140, 175], [200, 225], [180, 205]][kind];
  const u = 'url("data:image/svg+xml;base64,' + btoa('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><radialGradient id="g" cx=".5" cy=".38" r=".8"><stop stop-color="hsl(' + (bg[0] + rand(14)) + ' 62% 66%)"/><stop offset="1" stop-color="hsl(' + (bg[1] + rand(14)) + ' 58% 24%)"/></radialGradient></defs><rect width="64" height="64" fill="url(#g)"/>' + b + '</svg>') + '")';
  faces.set(id, u); return u;
}
function avatar(r, big) {
  const p = pageOf(r.page), e = h('span.av' + (big ? '.big' : ''), { 'aria-hidden': 'true' }, p && h('i', { style: '--c:' + p.color }, svg(p.icon)));
  e.style.backgroundImage = face(r.id); return e;
}
const noPass = r => !r.secret && fieldsOf(r.page).some(f => f.type === 'password') && h('span.chip.warn', null, 'Thiếu mật khẩu');
const who = r => h('span.who', null, avatar(r), h('span', null, titleOf(r)), noPass(r));
// Mật khẩu ngay trong danh sách: bấm mắt để hiện/ẩn, tự ẩn sau 30 giây.
function passCell(r) {
  const f = fieldsOf(r.page).find(x => x.type === 'password');
  if (!f || !r.secret) return '';
  const t = h('code', null, '••••••••'); let plain = null, timer;
  const hide = () => { plain = null; t.textContent = '••••••••'; clearTimeout(timer); };
  const eye = ico('Hiện hoặc ẩn mật khẩu', 'eye', async () => {
    if (plain !== null) return hide();
    try { plain = (await unseal(r.id, r.secret, key()))[f.key] || ''; t.textContent = plain || '(trống)'; timer = setTimeout(hide, 30000); } catch (e) { fail(e); }
  });
  return h('span.pw', null, t, eye, ico('Chép mật khẩu', 'copy', () => plain ? copy(plain, 'mật khẩu', true) : copyPass(r, f)));
}
// Cột mật khẩu nằm ngay sau cột đăng nhập.
const withPass = (cells, x, cols) => { let i = cols.findIndex(c => c.key === 'ident' || c.key === 'username'); if (i < 0) i = cols.findIndex(c => c.key === 'email'); cells.splice(i < 0 ? Math.min(1, cells.length) : i + 1, 0, x); return cells; };
const byPage = list => [...new Set(list.map(r => r.page))].flatMap(p => { const a = list.filter(r => r.page === p), o = []; for (let i = 0; i < a.length; i += 500) o.push([p, a.slice(i, i + 500)]); return o; });
function setState(list, state) {
  for (const [page, a] of byPage(list)) { const ids = a.map(r => r.id); optimistic(a.map(r => [r.id, { ...r, rs: state }]), 'trashRecords', () => ({ page, ids, state })); }
}
const fresh = list => list.map(r => S.recs.find(x => x.id === r.id)).filter(Boolean);
function untrash(list) { if (!S.dek) return; list = fresh(list).filter(r => r.rs === 'DELETED'); if (list.length) { setState(list, 'ACTIVE'); toast('Đã lấy lại ' + list.length + ' tài khoản'); } }
// Xoá một hoặc nhiều tài khoản vào Thùng rác. Xoá ngay trên màn hình, bấm Hoàn tác để lấy lại.
async function trash(list) {
  list = fresh(list).filter(r => r.rs === 'ACTIVE');
  if (!list.length) { toast('Hãy tích ít nhất một tài khoản.'); return false; }
  const links = S.fields.filter(f => f.type === 'link');
  const used = r => S.recs.filter(x => x.rs === 'ACTIVE' && !list.includes(x) && links.some(f => f.page === x.page && cfg(f).page === r.page && x.v[f.key] === r.id)).length;
  const keep = []; for (let b; (b = list.find(used));) { keep.push(b); list = list.filter(x => x !== b); }
  if (!list.length) { fail(new Error('Chưa xoá: “' + titleOf(keep[0]) + '” còn ' + used(keep[0]) + ' tài khoản liên kết tới.')); return false; }
  if (list.length > 1 && !await confirmBox('Xoá ' + list.length + ' tài khoản?', list.slice(0, 5).map(titleOf).join(', ') + (list.length > 5 ? '…' : '') + ' sẽ vào Thùng rác. Bạn lấy lại được.', 'Xoá')) return false;
  // Trang có liên kết (HH3D…) xoá trước, trang được liên kết (Gmail) xoá sau.
  const from = (a, b) => links.some(f => f.page === a && cfg(f).page === b);
  list.sort((a, b) => from(b.page, a.page) - from(a.page, b.page));
  list.forEach(r => S.pick.delete(r.id)); const gone = list;
  setState(list, 'DELETED');
  toast('Đã xoá ' + list.length + ' tài khoản' + (keep.length ? '. Giữ lại ' + keep.length + ' vì còn liên kết' : ''), false, () => untrash(gone)); return true;
}
/* Ô tích luôn hiện. Giữ Shift rồi bấm để tích cả đoạn. */
let lastPick = null;
function pickBox(r) {
  const i = h('input', { type: 'checkbox', checked: S.pick.has(r.id), 'aria-label': 'Chọn ' + titleOf(r) });
  i.dataset.pick = r.id;
  i.onclick = ev => {
    const ids = rowsFor(S.view).map(x => x.id), a = ids.indexOf(lastPick), b = ids.indexOf(r.id);
    const run = ev.shiftKey && a >= 0 && b >= 0 ? ids.slice(Math.min(a, b), Math.max(a, b) + 1) : [r.id];
    run.forEach(x => i.checked ? S.pick.add(x) : S.pick.delete(x)); lastPick = r.id; syncPick();
  };
  return h('label.pk', { onclick: ev => ev.stopPropagation() }, i);
}
// Chỉ đổi dấu tích, không vẽ lại danh sách.
function syncPick() {
  const boxes = [...document.querySelectorAll('[data-pick]')];
  boxes.forEach(b => { b.checked = S.pick.has(b.dataset.pick); const row = b.closest('tr,.item'); if (row) row.classList.toggle('sel', b.checked); });
  const top = $('pickTop'), on = boxes.filter(b => b.checked).length;
  if (top) { top.checked = on > 0 && on === boxes.length; top.indeterminate = on > 0 && on < boxes.length; }
  pickBar();
}
function pickBar() {
  const b = $('pickBar'); if (!b) return;
  const list = S.pick.size ? rowsFor(S.view) : [], mine = list.filter(r => S.pick.has(r.id));
  b.hidden = !mine.length; document.body.classList.toggle('picking', !b.hidden); if (b.hidden) return;
  const go = (text, icon, fn, cls) => { const x = btn(text, icon, () => busy(x, async () => fn(mine)), cls); return x; };
  b.replaceChildren(h('b.grow', null, 'Đã chọn ' + mine.length + '/' + list.length),
    mine.length < list.length && btn('Chọn hết', 'check', () => { list.forEach(r => S.pick.add(r.id)); syncPick(); }) || '',
    go('Tải TK+MK', 'download', quickTxt, 'main'), go('Chép TK+MK', 'copy', quickCopy), go('Xuất khác', 'sliders-horizontal', m => exportCsv(S.view, m)), go('Xoá', 'trash-2', trash, 'del'),
    ico('Bỏ chọn', 'x', () => { S.pick.clear(); syncPick(); }));
}
// Mỗi dòng: tên đăng nhập, một dấu cách, mật khẩu. Không tiêu đề, không ký tự khác.
async function plainLines(recs) {
  if (!recs.length) throw new Error('Hãy tích ít nhất một tài khoản.');
  if (!await auth()) return null;
  const all = await Promise.all(recs.map(async r => { const o = await unseal(r.id, r.secret, key()), f = fieldsOf(r.page).find(x => x.type === 'password' && o[x.key]), u = ident(r); return f && u ? u + ' ' + o[f.key] : ''; }));
  const lines = all.filter(Boolean);
  if (!lines.length) throw new Error('Các tài khoản đã chọn chưa có đủ tên đăng nhập và mật khẩu.');
  return { text: lines.join('\n'), n: lines.length, skip: recs.length - lines.length };
}
const skipped = x => x.skip ? '. Bỏ qua ' + x.skip + ' tài khoản thiếu thông tin' : '';
async function quickTxt(recs) { const x = await plainLines(recs); if (!x) return; download('tk-mk-' + localDay(new Date()) + '.txt', x.text.replace(/\n/g, '\r\n'), 'text/plain;charset=utf-8'); toast('Đã tải ' + x.n + ' tài khoản' + skipped(x)); }
async function quickCopy(recs) { const x = await plainLines(recs); if (x) await copy(x.text, x.n + ' tài khoản' + skipped(x), true); }
// Nút lọc nhanh theo trường danh mục được dùng nhiều nhất (Nhóm, Tông…).
function quickChips(id) {
  if (id === 'all') return null;
  const list = recsOf(id), n = f => list.filter(r => r.v[f.key]).length;
  const f = fieldsOf(id).filter(x => x.type === 'select' && x.key !== 'status' && n(x)).sort((a, b) => n(b) - n(a))[0] || fieldsOf(id).find(x => x.key === 'status');
  if (!f || !list.length) return null;
  const cur = (S.flt[id] || {})[f.key] || '', one = (v, t, c) => h('button.qc' + (cur === v ? '.on' : ''), { type: 'button', 'aria-pressed': String(cur === v), onclick: () => { S.flt[id] = { ...S.flt[id], [f.key]: v }; S.pg[id] = 0; const x = document.querySelector('.qcs').scrollLeft; render(); document.querySelector('.qcs').scrollLeft = x; } }, t, h('b', null, String(c)));
  return h('div.qcs', { role: 'group', 'aria-label': 'Lọc nhanh: ' + f.label }, one('', 'Tất cả', list.length), values(cfg(f).cat).map(c => [c, list.filter(r => r.v[f.key] === c.id).length]).filter(x => x[1]).map(([c, k]) => one(c.id, c.name, k)));
}
const extra = r => fieldsOf(r.page).filter(f => f.table && !isSecret(f) && !['name', 'username', 'status'].includes(f.key) && f.type !== 'email').map(f => show(f, r)).filter(Boolean).join(' · ');

const VI = new Intl.Collator('vi', { numeric: true });
function rowsFor(id) {
  const q = norm((S.q[id] || '').trim()), fl = S.flt[id] || {};
  let list = id === 'all' ? livePages().flatMap(p => recsOf(p.id)) : recsOf(id);
  if (q) list = list.filter(r => hay(r).includes(q) || (id === 'all' && norm(pageOf(r.page).name).includes(q)));
  for (const [k, v] of Object.entries(fl)) {
    if (!v) continue;
    if (id === 'all') {
      if (k === 'page') list = list.filter(r => r.page === v);
      else if (k === 'status') list = list.filter(r => r.v.status === v);
      else if (k === 'cat') list = list.filter(r => fieldsOf(r.page).some(f => f.type === 'select' && r.v[f.key] === v));
      else if (k === 'from') list = list.filter(r => localDay(r.created) >= v);
      else if (k === 'to') list = list.filter(r => localDay(r.created) <= v);
    } else list = list.filter(r => v === '__none' ? !r.v[k] : norm(r.v[k]) === norm(v));
  }
  const s = S.sort[id] || { key: 'name', dir: 1 }, c = columns(id).find(x => x.key === s.key);
  if (!c) return list;
  const n = v => v === '' ? -Infinity : Number(v.replace(',', '.'));
  return list.map(r => { const x = (c.raw || c.get)(r); return [r, c.num ? n(x) : x]; })
    .sort((a, b) => s.dir * (c.num ? (a[1] === b[1] ? 0 : a[1] - b[1]) : VI.compare(a[1], b[1]))).map(x => x[0]);
}
const localDay = iso => { const d = new Date(iso); return isNaN(d) ? '' : d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); };

function filterBar(id) {
  const fl = S.flt[id] = S.flt[id] || {}, set = (k, el) => { fl[k] = el.value; S.pg[id] = 0; drawList(id); };
  const sel = (k, text, opts) => { const s = select([['', 'Tất cả'], ...opts], fl[k] || '', () => set(k, s)); return label(text, s); };
  const out = [];
  if (id === 'all') {
    out.push(sel('page', 'Loại tài khoản', livePages().map(p => [p.id, p.name])), sel('status', 'Trạng thái', values('STATUS').map(c => [c.id, c.name])),
      sel('cat', 'Danh mục', groups().filter(g => g.id !== 'STATUS').flatMap(g => values(g.id).map(c => [c.id, g.name + ': ' + c.name]))));
    for (const [k, t] of [['from', 'Thêm từ ngày'], ['to', 'Đến ngày']]) { const i = h('input', { type: 'date', value: fl[k] || '', onchange: () => set(k, i) }); out.push(label(t, i)); }
  } else fieldsOf(id).filter(f => f.filter && !isSecret(f)).forEach(f => {
    let opts;
    if (f.type === 'select') opts = values(cfg(f).cat).map(c => [c.id, c.name]);
    else if (f.type === 'link') opts = recsOf(cfg(f).page).map(r => [r.id, r.v.email || titleOf(r)]);
    else if (f.type === 'checkbox') opts = [['1', 'Có']];
    else opts = [...new Set(recsOf(id).map(r => r.v[f.key]).filter(Boolean))].sort().map(v => [v, v]);
    out.push(sel(f.key, f.label, opts.concat([['__none', '(Trống)']])));
  });
  const cols = columns(id), s = S.sort[id] || { key: 'name', dir: 1 };
  const so = select(cols.flatMap(c => [[c.key + '|1', c.label + ' ↑'], [c.key + '|-1', c.label + ' ↓']]), s.key + '|' + s.dir, () => { const [k, d] = so.value.split('|'); S.sort[id] = { key: k, dir: +d }; drawList(id); });
  out.push(label('Sắp xếp', so), h('div', { style: 'align-self:end' }, btn('Xoá lọc', 'x', () => { S.flt[id] = {}; S.q[id] = ''; if (id === 'all') $('gq').value = ''; S.pg[id] = 0; render(); }, 'wide')));
  return h('div.filters', null, out);
}
function viewList(id) {
  const p = pageOf(id), q = h('input', { id: 'lq', type: 'search', value: S.q[id] || '', placeholder: 'Tìm nhanh…', 'aria-label': 'Tìm nhanh', autocomplete: 'off', oninput: () => { S.q[id] = q.value; if (id === 'all') $('gq').value = q.value; S.pg[id] = 0; drawSoon(id); } });
  const fb = filterBar(id); fb.hidden = !S.open[id];
  const acts = h('div.head', null,
      p && ico('Nhập CSV', 'upload', () => importCsv(p)), ico('Xuất dữ liệu', 'download', () => exportCsv(id)),
      p && ico('Tùy chỉnh trang này', 'settings', () => editPage(p)), p && btn('Thêm', 'plus', () => editRec(p), 'main'));
  const total = id === 'all' ? livePages().reduce((n, x) => n + recsOf(x.id).length, 0) : recsOf(id).length;
  return [h('div.banner', cover(), h('span.logo', { style: p ? '--c:' + p.color : '' }, svg(p ? p.icon : 'scroll')), h('div', null, h('b', null, p ? p.name : 'Tất cả tài khoản'), h('div.small', null, total + ' tài khoản')), acts),
    h('div.tools', null, h('label.search', null, svg('search'), q), btn('Lọc', 'sliders-horizontal', () => { S.open[id] = !S.open[id]; fb.hidden = !S.open[id]; })),
    fb, quickChips(id), h('div.card.pickbar', { id: 'pickBar', hidden: true }), h('div', { id: 'listBox' })].filter(Boolean);
}
function drawList(id) {
  const box = $('listBox'); if (!box) return;
  const list = rowsFor(id), size = +S.settings.pageSize || 20, pages = Math.max(1, Math.ceil(list.length / size)), n = S.pg[id] = Math.min(S.pg[id] || 0, pages - 1);
  const part = list.slice(n * size, (n + 1) * size), cols = columns(id).filter(c => list.some(r => c.get(r))), s = S.sort[id] || { key: 'name', dir: 1 };
  if (!list.length) { box.replaceChildren(empty('folder', (id === 'all' ? S.recs.length : recsOf(id).length) ? 'Không có kết quả phù hợp.' : id === 'all' ? 'Chưa có tài khoản nào. Hãy chọn một loại ở menu để thêm.' : 'Chưa có tài khoản nào. Bấm “Thêm” để bắt đầu.')); pickBar(); return; }
  const body = phone.matches
    ? h('div.list', null, part.map(r => {
      const more = [id === 'all' && pageOf(r.page).name, ...cols.filter(c => !['name', 'ident', 'username', 'email', 'page', 'status', 'created', 'extra'].includes(c.key)).map(c => c.get(r)), id === 'all' && extra(r)].filter(Boolean).join(', ');
      return h('div.item', { onclick: () => detail(r.id) }, pickBox(r), avatar(r), h('div.nm', null, h('b', null, titleOf(r)), h('span.id', null, ident(r))),
        btn('Đăng nhập', null, ev => { ev.stopPropagation(); loginTo(r); }),
        (more || (r.v.status && r.v.status !== 'ST_ACTIVE')) && h('div.meta', null, r.v.status && r.v.status !== 'ST_ACTIVE' ? [chip(r.v.status, catName(r.v.status)), ' '] : '', more),
        h('div.sub', null, r.secret ? passCell(r) : h('span.grow', null, noPass(r)), ident(r) && ico('Chép tài khoản', 'users', () => copy(ident(r), 'tài khoản')), ico('Sửa', 'pencil', () => editRec(pageOf(r.page), r)), ico('Xoá', 'trash-2', () => trash([r]))));
    }))
    : h('div.card.tbl', null, h('table', null, h('thead', null, h('tr', null, h('th.sel', null, h('label.pk', null, h('input', { id: 'pickTop', type: 'checkbox', 'aria-label': 'Chọn cả trang', onclick: ev => { part.forEach(r => ev.target.checked ? S.pick.add(r.id) : S.pick.delete(r.id)); syncPick(); } }))), withPass(cols.map(c => h('th', { 'aria-sort': s.key === c.key ? (s.dir > 0 ? 'ascending' : 'descending') : null }, h('button', { type: 'button', onclick: () => { S.sort[id] = { key: c.key, dir: s.key === c.key ? -s.dir : 1 }; render(); } }, c.label + (s.key === c.key ? (s.dir > 0 ? ' ↑' : ' ↓') : '')))), h('th', null, 'Mật khẩu'), cols), h('th.acts', null, ''))),
        h('tbody', null, part.map(r => h('tr', { onclick: () => detail(r.id) }, h('td.sel', { onclick: ev => ev.stopPropagation() }, pickBox(r)), withPass(cols.map(c => { const v = c.node(r); return h('td', { title: typeof v === 'string' ? v : '' }, v); }), h('td.pwc', null, passCell(r)), cols),
          h('td.acts', null, btn('Đăng nhập', 'log-in', ev => { ev.stopPropagation(); loginTo(r); }), ident(r) && ico('Chép tài khoản', 'copy', () => copy(ident(r), 'tài khoản')), ' ', ico('Sửa', 'pencil', () => editRec(pageOf(r.page), r)), ' ', ico('Xoá', 'trash-2', () => trash([r]))))))));
  const turn = d => { S.pg[id] = n + d; drawList(id); scrollTo(0, 0); };
  const prev = ico('Trang trước', 'chevron-left', () => turn(-1)), next = ico('Trang sau', 'chevron-right', () => turn(1)); prev.disabled = !n; next.disabled = n >= pages - 1;
  box.replaceChildren(body, h('div.pager', null, pages > 1 && prev, h('span.muted.small', null, list.length + ' tài khoản' + (pages > 1 ? ' · trang ' + (n + 1) + '/' + pages : '')), pages > 1 && next)); syncPick();
}

/* ---------- Ghi chú bí mật ----------
   Tiêu đề và nội dung đều mã hoá. Bản giải mã chỉ nằm trong bộ nhớ, xoá khi khoá kho. */
const NOTE_MAX = 10000;
async function noteOf(r) {
  const c = noteCache.get(r.id);
  if (c && c.secret === r.secret) return c;
  let o = {}; try { o = await unseal(r.id, r.secret, key()); } catch (e) { o = { title: '(không giải mã được)', body: '' }; }
  const x = { secret: r.secret, title: o.title || '', body: o.body || '', pin: !!o.pin };
  noteCache.set(r.id, x); return x;
}
// Giải mã những ghi chú chưa có trong bộ nhớ. Trả về true nếu vừa giải mã thêm.
async function notesReady(list) { let n = false; for (const r of list) if ((noteCache.get(r.id) || {}).secret !== r.secret) { await noteOf(r); n = true; } return n; }
function viewNotes() {
  const q = h('input', { id: 'nq', type: 'search', value: S.q.notes || '', placeholder: 'Tìm trong ghi chú…', 'aria-label': 'Tìm trong ghi chú', autocomplete: 'off', oninput: () => { S.q.notes = q.value; drawNotes(); } });
  const peek = check('Hiện xem trước', S.settings.notePeek === '1', ev => setSettings({ notePeek: ev.target.checked ? '1' : '' }));
  return [h('div.banner', cover(), h('span.logo', { style: '--c:#c9973b' }, svg('note')), h('div', null, h('b', null, 'Ghi chú'), h('div.small', { id: 'nCount' }, recsOf(NOTES).length + ' ghi chú')), h('div.head', null, btn('Thêm', 'plus', () => editNote(), 'main'))),
    h('div.tools', null, h('label.search', null, svg('search'), q), peek), h('div', { id: 'noteBox' }, h('p.muted', null, 'Đang mở…'))];
}
async function drawNotes() {
  const list = recsOf(NOTES); await notesReady(list);
  const box = $('noteBox'); if (!box || S.view !== 'notes') return;
  const qq = norm((S.q.notes || '').trim()), peek = S.settings.notePeek === '1';
  const rows = list.map(r => [r, noteCache.get(r.id)]).filter(([, n]) => n && (!qq || norm(n.title + ' ' + n.body).includes(qq)))
    .sort((a, b) => b[1].pin - a[1].pin || String(b[0].updated).localeCompare(String(a[0].updated)));
  if (!rows.length) { box.replaceChildren(empty('note', list.length ? 'Không có ghi chú phù hợp.' : 'Chưa có ghi chú nào. Bấm “Thêm” để ghi điều quan trọng: mã dự phòng, câu hỏi bảo mật, số tài khoản…')); return; }
  box.replaceChildren(h('div.notes', null, rows.map(([r, n]) => h('button.note' + (n.pin ? '.pin' : ''), { type: 'button', onclick: () => openNote(r.id) },
    h('b', null, n.pin ? '📌 ' : '', n.title || '(không tiêu đề)'), peek && n.body ? h('span.pv', null, n.body.slice(0, 220)) : null, h('small', null, 'Sửa ' + time(r.updated || r.created))))));
}
async function openNote(id) {
  const r = S.recs.find(x => x.id === id); if (!r) return;
  const n = await noteOf(r);
  const body = h('div.notebody', null, n.body || '(trống)');
  const del = btn('Xoá', 'trash-2', () => busy(del, async () => { if (await trash([r])) d.close(); }), 'del');
  const d = modal(n.title || 'Ghi chú', [h('p.muted.small', { style: 'margin-bottom:10px' }, 'Tạo ' + time(r.created) + ' · sửa ' + time(r.updated)), body],
    [del, btn('Chép', 'copy', () => copy(n.body, 'nội dung', true)), btn('Sửa', 'pencil', () => { d.close(); editNote(r); }, 'main')], { panel: true });
}
async function editNote(r, draft) {
  const n = draft || (r ? await noteOf(r) : { title: '', body: '', pin: false });
  const title = h('input', { value: n.title, maxLength: 120, autocomplete: 'off' }), body = h('textarea.notearea', { value: n.body, maxLength: NOTE_MAX, rows: 12 });
  const pin = check('Ghim lên đầu', n.pin), count = h('span.small.muted'), err = h('p.err', { role: 'alert' });
  const upd = () => { count.textContent = body.value.length + '/' + NOTE_MAX; }; body.oninput = upd; upd();
  const save = btn('Lưu', 'check', () => busy(save, async () => {
    err.textContent = '';
    if (!title.value.trim() && !body.value.trim()) throw new Error('Ghi chú đang trống.');
    if (!pageOf(NOTES)) await act('ensureNotes', {});
    const rid = r ? r.id : newId(), cur = S.recs.find(x => x.id === rid) || r;
    const sec = { title: title.value.trim(), body: body.value, pin: pin.input.checked ? 1 : 0 };
    const it = await sealItem({ id: rid, expected: r && r.updated, v: {}, sec });
    noteCache.set(rid, { secret: it.secret, title: sec.title, body: sec.body, pin: !!sec.pin });
    d.close(); toast('Đã lưu ghi chú');
    optimistic([[rid, { id: rid, page: NOTES, rs: 'ACTIVE', created: cur ? cur.created : new Date().toISOString(), updated: cur ? cur.updated : '', secret: it.secret, v: {} }]],
      'saveRecords', () => ({ page: NOTES, items: [{ ...it, expected: expectOf(rid, it.expected) }] }), () => editNote(r, { ...sec, pin: !!sec.pin }));
  }), 'main');
  const d = modal(r ? 'Sửa ghi chú' : 'Ghi chú mới', [label('Tiêu đề', title), label('Nội dung', body), h('div.row.no', null, h('div.grow', null, pin), count), err,
    h('p.muted.small', null, 'Được mã hoá như mật khẩu. Không ghi mã PIN hay OTP ngân hàng.')], [btn('Huỷ', null, () => d.close()), save], { sticky: true, onclose: () => { title.value = body.value = ''; } });
  (r ? body : title).focus();
}

/* ---------- Đăng nhập bằng link ---------- */
// Tiện ích Chrome/Edge trên PC mới điền hộ được. Không có tiện ích thì chép tài khoản rồi mở link.
const LOGIN_URLS = { gmail: 'https://accounts.google.com/', google: 'https://accounts.google.com/', facebook: 'https://www.facebook.com/login', tiktok: 'https://www.tiktok.com/login', instagram: 'https://www.instagram.com/accounts/login/', zalo: 'https://chat.zalo.me/', discord: 'https://discord.com/login', github: 'https://github.com/login', microsoft: 'https://login.live.com/', steam: 'https://store.steampowered.com/login/' };
const cleanUrl = x => { x = String(x || '').trim(); if (!x) return ''; if (!/^[a-z][a-z0-9+.-]*:/i.test(x)) x = 'https://' + x; let u; try { u = new URL(x); } catch (e) { throw new Error('Link không hợp lệ.'); } if (u.protocol !== 'https:' || u.username || u.password) throw new Error('Link phải bắt đầu bằng https://'); return u.href; };
// Tài khoản có ô Link/Website riêng thì dùng link đó, không thì dùng link của loại.
function loginUrl(r) {
  const p = pageOf(r.page), f = fieldsOf(r.page).find(x => !isSecret(x) && /^(link|url|website|trang web|địa chỉ web)/i.test(x.label) && /^https:/i.test(r.v[x.key] || ''));
  for (const x of [f && r.v[f.key], p.url]) if (x) try { return cleanUrl(x); } catch (e) { /* thử link kế tiếp */ }
  return '';
}
let extOn = false, extAck = '';
addEventListener('message', ev => {
  if (ev.origin !== location.origin || !ev.data) return;
  if (ev.data.am3d === 'pong') extOn = true;
  if (ev.data.am3d === 'ok') extAck = ev.data.id;
});
// Chỉ gửi cho khung cùng nguồn gốc với app.
const toExt = m => { postMessage(m, location.origin); if (parent !== window) parent.postMessage(m, location.origin); };
const pingExt = () => { if (!extOn) toExt({ am3d: 'ping' }); };
pingExt(); setInterval(() => { if (!extOn && !document.hidden) pingExt(); }, 4000);
async function loginTo(r) {
  r = S.recs.find(x => x.id === r.id) || r;
  const p = pageOf(r.page), url = loginUrl(r);
  if (!url) {
    const x = await askText('Link đăng nhập của ' + p.name, 'Dán link trang đăng nhập (https://…)', LOGIN_URLS[norm(p.name)] || '');
    if (!x) return;
    try { await act('savePage', { id: p.id, name: p.name, icon: p.icon, color: p.color, url: cleanUrl(x) }, 'Đã gán link. Bấm Đăng nhập lần nữa để mở'); } catch (e) { fail(e); }
    return;
  }
  const u = ident(r);
  if (!extOn) {
    if (u) copy(u, 'tài khoản');
    window.open(url, '_blank', 'noopener');
    const f = fieldsOf(r.page).find(x => x.type === 'password');
    if (f && r.secret) { const next = () => copyPass(r); next.label = 'Chép mật khẩu'; toast((u ? 'Đã chép tài khoản. ' : '') + 'Dán xong quay lại đây', false, next); }
    return;
  }
  try {
    const o = await unseal(r.id, r.secret, key()), f = fieldsOf(r.page).find(x => x.type === 'password' && o[x.key]), id = newId();
    toExt({ am3d: 'fill', id, url, user: u, pass: f ? o[f.key] : '' });
    toast('Đang mở ' + p.name + '…');
    setTimeout(() => { if (extAck !== id) { extOn = false; toast('Tiện ích không trả lời. Hãy tải lại trang app (F5), hoặc bấm Đăng nhập lần nữa để tự dán.', true); } }, 2500);
  } catch (e) { fail(e); }
}

/* ---------- Chi tiết ---------- */
async function copyPass(r, f) {
  try {
    const o = await unseal(r.id, r.secret, key());
    f = f || fieldsOf(r.page).find(x => x.type === 'password' && o[x.key]);
    if (!f || !o[f.key]) return toast('Tài khoản này chưa có mật khẩu.');
    await copy(o[f.key], f.label.toLowerCase(), true);
  } catch (e) { fail(e); }
}
function detail(id) {
  const r = S.recs.find(x => x.id === id); if (!r) return;
  const p = pageOf(r.page);
  const line = f => {
    if (!isSecret(f)) {
      const t = show(f, r); if (!t) return null;
      const linkTo = f.type === 'link' && S.recs.find(x => x.id === r.v[f.key] && x.rs === 'ACTIVE');
      return h('div', null, h('dt', null, f.label), h('dd', null, h('span', null, cell(f, r)), linkTo && ico('Mở tài khoản liên kết', 'chevron-right', () => { d.close(); detail(linkTo.id); }), ico('Chép ' + f.label, 'copy', () => copy(t, f.label.toLowerCase()))));
    }
    if (!r.secret) return null;
    const s = h('span', null, '••••••••'); let plain = null, timer;
    const hide = () => { plain = null; s.textContent = '••••••••'; clearTimeout(timer); };
    const eye = ico('Hiện hoặc ẩn ' + f.label, 'eye', async () => {
      if (plain !== null) return hide();
      try { const o = await unseal(r.id, r.secret, key()); plain = o[f.key] || ''; s.textContent = plain || '(trống)'; timer = setTimeout(hide, 30000); } catch (e) { fail(e); }
    });
    return h('div', null, h('dt', null, f.label), h('dd', null, s, eye, ico('Chép ' + f.label, 'copy', () => plain ? copy(plain, f.label.toLowerCase(), true) : copyPass(r, f))));
  };
  const back = S.fields.filter(f => f.type === 'link' && cfg(f).page === p.id).flatMap(f => recsOf(f.page).filter(x => x.v[f.key] === r.id));
  const del = btn('Xoá', 'trash-2', () => busy(del, async () => { if (await trash([r])) d.close(); }), 'del');
  const d = modal('Chi tiết', [h('div.hero', cover(), avatar(r, true), h('div.grow', null, h('h2', null, titleOf(r)), h('p.muted.small', null, p.name + ' · thêm ' + day(r.created) + ' · sửa ' + day(r.updated)), noPass(r))), h('dl.kvs', null, fieldsOf(p.id).map(line)),
    back.length ? [h('h3', { style: 'margin:16px 0 6px' }, 'Đang liên kết (' + back.length + ')'), back.map(x => h('div.line', null, h('div.grow', null, titleOf(x), h('div.muted.small', null, pageOf(x.page).name)), ico('Mở', 'chevron-right', () => { d.close(); detail(x.id); })))] : []],
    [del, btn('Sửa', 'pencil', () => { d.close(); editRec(p, r); }), btn('Đăng nhập', 'log-in', () => loginTo(r), 'main')], { panel: true });
}

/* ---------- Thêm / sửa ---------- */
// draft: nội dung đã gõ của lần lưu bị lỗi, để không phải gõ lại.
async function editRec(p, r, draft) {
  let sec = {};
  try { if (draft) sec = draft.sec; else if (r) sec = await unseal(r.id, r.secret, key()); } catch (e) { return fail(e); }
  const defs = fieldsOf(p.id), inputs = {}, err = h('p.err', { role: 'alert' });
  const make = f => {
    const val = isSecret(f) ? sec[f.key] || '' : draft ? draft.v[f.key] || '' : r ? r.v[f.key] || '' : f.key === 'status' ? 'ST_ACTIVE' : '';
    const text = f.label + (f.required ? ' *' : '');
    let i, node;
    if (f.type === 'checkbox') { node = check(text, val === '1'); i = node.input; i.read = () => i.checked ? '1' : ''; }
    else if (f.type === 'textarea') i = h('textarea', { value: val, maxLength: 5000 });
    else if (f.type === 'select') {
      const g = cfg(f).cat, fill = v => { i.replaceChildren(new Option('— Chọn —', ''), ...values(g).map(c => new Option(c.name, c.id)), new Option('＋ Thêm mới…', '__new')); i.value = v; if (i.selectedIndex < 0) i.value = ''; i.old = i.value; };
      i = h('select', { onchange: async () => {
        if (i.value !== '__new') { i.old = i.value; return; }
        i.value = i.old; const name = await askText('Thêm ' + f.label, 'Tên mới'); if (!name) return;
        i.disabled = true;
        try { const x = await api('saveCategory', { parent: g, name }); S.cats = S.cats.filter(c => c.id !== x.cat.id).concat(x.cat); S.log.unshift(x.log); fill(x.cat.id); } catch (e) { fail(e); }
        i.disabled = false;
      } }); fill(val);
    } else if (f.type === 'link') {
      const opts = recsOf(cfg(f).page).sort((a, b) => titleOf(a).localeCompare(titleOf(b), 'vi')).map(x => [x.id, (x.v.email ? x.v.email + ' – ' : '') + titleOf(x)]);
      if (val && !opts.some(o => o[0] === val)) opts.push([val, show(f, r)]);
      i = select([['', '— Không liên kết —'], ...opts], val);
    } else if (f.type === 'password') {
      i = h('input', { type: 'password', value: val, maxLength: 1000, autocomplete: 'new-password' });
      const st = h('span.small.muted'), upd = () => { st.textContent = i.value ? 'Độ mạnh: ' + ['Yếu', 'Khá', 'Mạnh'][score(i.value)] : ''; }; i.oninput = upd; upd();
      node = h('div.f', null, h('span', null, text), h('div.row.no', null, h('div.grow', null, i), ico('Hiện hoặc ẩn', 'eye', () => { i.type = i.type === 'password' ? 'text' : 'password'; }), ico('Tạo ngẫu nhiên', 'refresh-cw', () => { i.value = generate(18); i.type = 'text'; upd(); })), st);
      i.setAttribute('aria-label', f.label);
    } else i = h('input', { type: { number: 'text', date: 'date', email: 'email', phone: 'tel' }[f.type] || 'text', inputMode: f.type === 'number' ? 'decimal' : '', value: val, maxLength: 2000, autocomplete: 'off', autocapitalize: 'none' });
    inputs[f.key] = i; return node || label(text, i);
  };
  const save = btn('Lưu', 'check', async () => {
    if (save.disabled) return; save.disabled = true; err.textContent = '';
    try {
      const v = {}, s = { ...sec };
      for (const f of defs) {
        const i = inputs[f.key], x = i.read ? i.read() : isSecret(f) ? i.value : i.value.trim();
        if (f.required && !x) { i.focus(); throw new Error('Cần nhập “' + f.label + '”.'); }
        if (i.validity && !i.validity.valid) { i.focus(); throw new Error('“' + f.label + '” không hợp lệ.'); }
        if (isSecret(f)) s[f.key] = x; else v[f.key] = x;
      }
      for (const f of defs) if (f.unique && v[f.key] && recsOf(p.id).some(x => x.id !== rid && norm2(x.v[f.key]) === norm2(v[f.key]))) { inputs[f.key].focus(); throw new Error('Trùng “' + f.label + '”: ' + v[f.key]); }
      const it = await sealItem({ id: rid, expected: r && r.updated, v, sec: s }), cur = S.recs.find(x => x.id === rid) || r;
      d.close(); toast('Đã lưu');
      optimistic([[rid, { id: rid, page: p.id, rs: 'ACTIVE', created: cur ? cur.created : new Date().toISOString(), updated: cur ? cur.updated : '', secret: it.secret, v: { ...(cur ? cur.v : {}), ...v } }]],
        'saveRecords', () => ({ page: p.id, items: [{ ...it, expected: expectOf(rid, it.expected) }] }), e => editRec(p, r, { id: rid, v, sec: s, err: e.message }));
    } catch (e) { err.textContent = e.message; err.scrollIntoView({ block: 'nearest' }); }
    save.disabled = false;
  }, 'main');
  const rid = draft ? draft.id : r ? r.id : newId();
  if (draft) err.textContent = 'Chưa lưu được: ' + draft.err;
  const d = modal((r ? 'Sửa: ' : 'Thêm vào ') + (r ? titleOf(r) : p.name), [defs.map(make), err], [btn('Huỷ', null, () => d.close()), save], { sticky: true, onclose: () => { sec = {}; Object.values(inputs).forEach(i => { if (i.type !== 'checkbox') i.value = ''; }); } });
}

/* ---------- Nhập / xuất CSV ---------- */
function exportCsv(id, chosen) {
  const list = chosen || rowsFor(id), pages = id === 'all' ? livePages().filter(p => list.some(r => r.page === p.id)) : [pageOf(id)];
  if (!list.length) return toast('Không có tài khoản nào để xuất.');
  const on = new Set(list.map(r => r.id)), labels = [], cols = new Set(), secrets = new Set();
  pages.forEach(p => fieldsOf(p.id).forEach(f => { if (!labels.includes(f.label)) { labels.push(f.label); if (!isSecret(f)) cols.add(f.label); } if (isSecret(f)) secrets.add(f.label); }));
  if (id === 'all') { labels.unshift('Trang'); cols.add('Trang'); }
  const count = h('b'), box = h('div.picks'), q = h('input', { type: 'search', placeholder: 'Tìm tài khoản…', 'aria-label': 'Tìm tài khoản để xuất', oninput: () => draw() });
  const warn = h('p.small.warnline', null, 'File hoặc ghi chú sẽ chứa mật khẩu KHÔNG mã hoá. App sẽ hỏi mật khẩu chính.');
  const sync = () => { count.textContent = 'Đã chọn ' + on.size + '/' + list.length; warn.hidden = ![...cols].some(c => secrets.has(c)); };
  const shown = () => { const x = norm(q.value.trim()); return list.filter(r => !x || hay(r).includes(x)); };
  const draw = () => {
    box.replaceChildren(...shown().map(r => { const c = check('', on.has(r.id), () => { if (c.input.checked) on.add(r.id); else on.delete(r.id); sync(); }); c.lastChild.append(h('b', null, titleOf(r)), h('div.muted.small', null, [id === 'all' && pageOf(r.page).name, ident(r)].filter(Boolean).join(' · '))); return c; }));
    sync();
  };
  const all = btn('Chọn hết', 'check', () => { shown().forEach(r => on.add(r.id)); draw(); }), none = btn('Bỏ chọn', 'x', () => { shown().forEach(r => on.delete(r.id)); draw(); });
  const fs = h('div.fields', null, labels.map(l => { const c = check(l + (secrets.has(l) ? ' 🔒' : ''), cols.has(l), () => { if (c.input.checked) cols.add(l); else cols.delete(l); sync(); }); return c; }));
  // Trả về [tên cột, các dòng giá trị] theo đúng phần đã tích.
  const collect = async () => {
    const use = labels.filter(l => cols.has(l)), recs = list.filter(r => on.has(r.id));
    if (!recs.length) throw new Error('Hãy tích ít nhất một tài khoản.');
    if (!use.length) throw new Error('Hãy tích ít nhất một thông tin.');
    const sec = use.some(l => secrets.has(l)); if (sec && !await auth()) return null;
    const out = [];
    for (const r of recs) {
      const o = sec ? await unseal(r.id, r.secret, key()) : {}, m = { Trang: pageOf(r.page).name };
      fieldsOf(r.page).forEach(f => { m[f.label] = isSecret(f) ? o[f.key] || '' : show(f, r); });
      out.push(use.map(l => m[l] || ''));
    }
    return [use, out];
  };
  const file = (id === 'all' ? 'tai-khoan' : norm(pages[0].name).replace(/[^a-z0-9]+/g, '-')) + '-' + localDay(new Date());
  const csv = btn('Tải file CSV', 'download', () => busy(csv, async () => {
    const x = await collect(); if (!x) return;
    download(file + '.csv', '\uFEFF' + [x[0], ...x[1]].map(l => l.map(csvCell).join(',')).join('\r\n'), 'text/csv;charset=utf-8'); d.close(); toast('Đã xuất ' + x[1].length + ' tài khoản');
  }), 'main');
  const note = btn('Ghi chú', 'pencil', () => busy(note, async () => {
    const x = await collect(); if (!x) return;
    const text = x[1].map((l, i) => (x[1].length > 1 ? (i + 1) + '.\n' : '') + l.map((v, k) => v && x[0][k] + ': ' + v).filter(Boolean).join('\n')).join('\n\n');
    const area = h('textarea.note', { value: text, readOnly: true, 'aria-label': 'Nội dung ghi chú' });
    modal('Ghi chú (' + x[1].length + ' tài khoản)', area, [btn('Tải file TXT', 'download', () => download(file + '.txt', '\uFEFF' + text.replace(/\n/g, '\r\n'), 'text/plain;charset=utf-8')), btn('Chép tất cả', 'copy', () => copy(text, 'ghi chú', x[0].some(l => secrets.has(l))), 'main')], { onclose: () => { area.value = ''; } });
  }));
  const plain = btn('TK + MK', 'key-round', () => busy(plain, async () => {
    const x = await plainLines(list.filter(r => on.has(r.id))); if (!x) return;
    const { text, skip } = x, area = h('textarea.note', { value: text, readOnly: true, 'aria-label': 'Tên đăng nhập và mật khẩu' });
    modal('Tên đăng nhập + mật khẩu (' + x.n + ')', [skip ? h('p.small.warnline', { style: 'margin-bottom:8px' }, 'Bỏ qua ' + skip + ' tài khoản thiếu tên đăng nhập hoặc mật khẩu.') : [], area], [btn('Tải file TXT', 'download', () => download(file + '-tk-mk.txt', text.replace(/\n/g, '\r\n'), 'text/plain;charset=utf-8')), btn('Chép tất cả', 'copy', () => copy(text, 'danh sách', true), 'main')], { onclose: () => { area.value = ''; } });
  }));
  const d = modal('Xuất dữ liệu', [h('h3', null, '1. Chọn thông tin'), fs, warn, h('h3', { style: 'margin:12px 0 8px' }, '2. Chọn tài khoản'), q, h('div.row', { style: 'margin:10px 0' }, h('span.grow', null, count), all, none), box, h('p.muted.small', { style: 'margin-top:10px' }, 'TK + MK: mỗi dòng chỉ có tên đăng nhập, dấu cách, mật khẩu. Không cần chọn thông tin ở bước 1.')], [plain, note, csv], { sticky: true });
  draw();
}
const ALIAS = { name: ['name', 'title', 'tên nhân vật'], username: ['username', 'login_username', 'tài khoản', 'tài khoản đăng nhập'], gmail: ['email'], email: ['email', 'gmail', 'username', 'login_username'], password: ['password', 'login_password', 'mật khẩu'], note: ['note', 'notes', 'ghi chú'] };
async function importCsv(p) {
  const file = await pickFile('.csv,text/csv'); if (!file) return;
  try {
    const [head, ...body] = parseCsv(await file.text()), hd = (head || []).map(x => csvRaw(x.trim()).toLowerCase());
    // File có cột Nhóm mà trang chưa có trường này: tạo trường dùng danh mục "Nhóm tài khoản".
    if (hd.includes('nhóm') && !fieldsOf(p.id, true).some(f => norm2(f.label) === 'nhóm')) {
      if (!await confirmBox('Thêm trường Nhóm?', 'File có cột “Nhóm” nhưng trang ' + p.name + ' chưa có. Thêm trường này để giữ lại nhóm?', 'Thêm', 'main')) return;
      await act('saveField', { page: p.id, label: 'Nhóm', type: 'select', source: 'GROUP', search: true, filter: true, table: true });
    }
    const defs = fieldsOf(p.id), map = {}, newMail = {};
    defs.forEach(f => { const i = hd.findIndex(x => x === f.label.toLowerCase() || (ALIAS[f.key] || []).includes(x)); if (i >= 0) map[f.key] = i; });
    if (!Object.keys(map).length) throw new Error('Không có cột nào khớp tên trường của trang này.');
    if (body.length > 2000) throw new Error('Mỗi lần nhập tối đa 2000 dòng.');
    const uniq = defs.filter(f => f.unique), seen = {}; uniq.forEach(f => { seen[f.key] = new Set(recsOf(p.id).map(r => norm2(r.v[f.key])).filter(Boolean)); });
    let skip = 0; const warn = new Set(), list = [], newCats = {};
    for (const row of body) {
      const v = {}, sec = {};
      for (const f of defs) {
        let x = map[f.key] == null ? '' : csvRaw(row[map[f.key]] || '');
        if (isSecret(f)) { sec[f.key] = x; continue; }
        x = x.trim();
        if (f.type === 'date' && x) { const m = x.match(/^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{4})$/); if (m) x = m[3] + '-' + m[2].padStart(2, '0') + '-' + m[1].padStart(2, '0'); }
        if (f.type === 'checkbox') x = ['1', 'có', 'true', 'x', 'yes'].includes(x.toLowerCase()) ? '1' : '';
        if (f.type === 'link' && x) { const t = recsOf(cfg(f).page).find(r => [r.v.email, r.v.username, r.v.name].some(y => y && norm2(y) === norm2(x))); if (!t && cfg(f).page === 'GMAIL' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x)) { x = (newMail[norm2(x)] = newMail[norm2(x)] || { id: newId(), v: { name: x, email: x, status: 'ST_ACTIVE' }, sec: {} }).id; v[f.key] = x; continue; } if (!t) warn.add('Không thấy “' + x + '” để liên kết ở ' + f.label); x = t ? t.id : ''; }
        if (f.type === 'select' && x) { const g = cfg(f).cat, c = values(g).find(y => norm2(y.name) === norm2(x)); if (c) x = c.id; else { newCats[g + '|' + norm2(x)] = { parent: g, name: x }; x = '__' + g + '|' + norm2(x); } }
        v[f.key] = x;
      }
      if (!v.status) v.status = 'ST_ACTIVE';
      if (!v.name) v.name = v.username || v.email || '';
      if (uniq.some(f => v[f.key] && seen[f.key].has(norm2(v[f.key])))) { skip++; continue; }
      const miss = defs.find(f => f.required && !(isSecret(f) ? sec : v)[f.key]); if (miss) { skip++; warn.add('Có dòng thiếu “' + miss.label + '”'); continue; }
      uniq.forEach(f => { if (v[f.key]) seen[f.key].add(norm2(v[f.key])); });
      list.push({ id: newId(), v, sec });
    }
    if (!list.length) throw new Error('Không có dòng mới để nhập. ' + [...warn].slice(0, 3).join('. '));
    const nc = Object.values(newCats), nm = Object.values(newMail);
    if (!await confirmBox('Nhập ' + list.length + ' tài khoản?', [skip ? 'Bỏ qua ' + skip + ' dòng trùng hoặc thiếu dữ liệu.' : '', nm.length ? 'Thêm ' + nm.length + ' địa chỉ vào trang Gmail (chưa có mật khẩu).' : '', nc.length ? 'Tạo mới trong danh mục: ' + nc.map(c => c.name).join(', ') + '.' : '', ...[...warn].slice(0, 5).map(w => w + '.')].filter(Boolean).join(' ') || 'Dữ liệu sẽ được mã hoá trước khi gửi.', 'Nhập', 'main')) return;
    const made = {};
    for (const [k, c] of Object.entries(newCats)) { const x = await api('saveCategory', c); made['__' + k] = x.cat.id; absorb(x); }
    list.forEach(it => Object.keys(it.v).forEach(k => { if (made[it.v[k]]) it.v[k] = made[it.v[k]]; }));
    if (nm.length) await saveRecs('GMAIL', nm);
    await saveRecs(p.id, list); toast('Đã nhập. Hãy xoá file CSV gốc vì nó chưa mã hoá');
  } catch (e) { fail(e); }
}
const norm2 = s => String(s || '').trim().toLowerCase();

/* ---------- Danh mục ---------- */
function viewCats() {
  const edit = c => async () => { const n = await askText('Đổi tên', 'Tên mới', c.name); if (n && n !== c.name) await act('saveCategory', { id: c.id, name: n }, 'Đã đổi tên').catch(fail); };
  const add = g => async () => { const n = await askText(g ? 'Thêm vào ' + g.name : 'Tạo danh mục', 'Tên'); if (n) await act('saveCategory', { parent: g ? g.id : '', name: n }, 'Đã thêm').catch(fail); };
  const used = c => S.recs.filter(r => fieldsOf(r.page, true).some(f => f.type === 'select' && r.v[f.key] === c.id)).length;
  const del = c => async () => {
    const n = c.kind === 'value' ? used(c) : 0;
    if (!n) { if (await confirmBox('Xoá danh mục?', 'Xoá “' + c.name + '”?', 'Xoá')) await act('deleteCategory', { id: c.id }, 'Đã xoá').catch(fail); return; }
    const opts = values(c.parent).filter(x => x.id !== c.id); if (!opts.length) return toast(n + ' tài khoản đang dùng. Hãy tạo một giá trị khác để thay thế.', true);
    const s = select(opts.map(x => [x.id, x.name]), opts[0].id);
    const b = btn('Chuyển rồi xoá', 'trash-2', () => busy(b, async () => { await act('deleteCategory', { id: c.id, replaceId: s.value }); d.close(); toast('Đã xoá'); }), 'del');
    const d = modal('Đang được sử dụng', [h('p', { style: 'margin-bottom:12px' }, n + ' tài khoản đang dùng “' + c.name + '”. Chọn giá trị thay thế:'), label('Thay bằng', s)], [btn('Huỷ', null, () => d.close()), b]);
  };
  return [h('div.head', null, h('h2', null, 'Danh mục'), btn('Tạo danh mục', 'plus', add(null), 'main')),
    h('div.grid2', null, groups().map(g => h('div.card', null, h('div.row.no', null, h('h3.grow', { style: 'margin:0' }, g.name), ico('Thêm giá trị', 'plus', add(g)), ico('Đổi tên', 'pencil', edit(g)), !g.system && ico('Xoá', 'trash-2', del(g))),
      values(g.id).map(c => h('div.line', null, h('div.grow', null, c.name, ' ', h('span.muted.small', null, '(' + used(c) + ')')), ico('Đổi tên', 'pencil', edit(c)), !c.system && ico('Xoá', 'trash-2', del(c)))), !values(g.id).length && h('p.muted.small', null, 'Chưa có giá trị.'))))];
}

/* ---------- Trang và trường ---------- */
const PAGE_ICONS = ['folder', 'mail', 'gamepad-2', 'globe', 'server', 'message-circle', 'video', 'landmark', 'credit-card', 'shopping-cart', 'cloud', 'briefcase', 'star', 'phone', 'wallet', 'layers', 'users', 'key-round', 'scroll', 'tags', 'layout-dashboard', 'shield-check'];
const TYPES = [['text', 'Văn bản'], ['number', 'Số'], ['date', 'Ngày tháng'], ['email', 'Email'], ['phone', 'Số điện thoại'], ['password', 'Mật khẩu (mã hoá)'], ['select', 'Danh sách lựa chọn'], ['link', 'Liên kết tới trang khác'], ['checkbox', 'Checkbox'], ['textarea', 'Ghi chú nhiều dòng (mã hoá)']];
function editPage(p) {
  const name = h('input', { value: p ? p.name : '', maxLength: 40 }), color = h('input', { type: 'color', value: p ? p.color : '#0ea5e9' }); let icon = p ? p.icon : 'folder';
  const url = h('input', { type: 'text', inputMode: 'url', value: p ? p.url || '' : '', maxLength: 500, placeholder: p && LOGIN_URLS[norm(p.name)] || 'https://…', autocomplete: 'off', autocapitalize: 'none' });
  const icons = h('div.icons'), draw = () => icons.replaceChildren(...PAGE_ICONS.map(i => { const b = ico(i, i, () => { icon = i; draw(); }); if (i === icon) b.classList.add('on'); return b; })); draw();
  const fbox = h('div'), drawF = () => {
    if (!p) return; const fs = fieldsOf(p.id, true);
    const move = (i, k) => ev => busy(ev.currentTarget, async () => { const ids = fs.map(f => f.id); [ids[i], ids[i + k]] = [ids[i + k], ids[i]]; await act('orderFields', { page: p.id, ids }); drawF(); });
    fbox.replaceChildren(h('div.row.no', { style: 'margin-top:8px' }, h('h3.grow', null, 'Các trường dữ liệu'), btn('Thêm trường', 'plus', () => editField(p, null, drawF))),
      ...fs.map((f, i) => h('div.line', null, h('div.grow', null, f.label + (f.required ? ' *' : ''), h('div.muted.small', null, TYPES.find(t => t[0] === f.type)[1] + (f.rs === 'ACTIVE' ? '' : ' · đang ẩn'))),
        i > 0 && ico('Lên', 'arrow-up', move(i, -1)), i < fs.length - 1 && ico('Xuống', 'arrow-down', move(i, 1)), ico('Sửa trường', 'pencil', () => editField(p, f, drawF)),
        !(f.key === 'name' || f.key === 'status' || f.id === 'GMAIL_email') && ico(f.rs === 'ACTIVE' ? 'Ẩn trường' : 'Hiện trường', f.rs === 'ACTIVE' ? 'eye-off' : 'eye', ev => busy(ev.currentTarget, async () => { await act('setFieldHidden', { id: f.id, hidden: f.rs === 'ACTIVE' }); drawF(); })))));
  }; drawF();
  const save = btn(p ? 'Lưu' : 'Tạo trang', 'check', () => busy(save, async () => { const x = await act('savePage', { id: p && p.id, name: name.value, icon, color: color.value, url: cleanUrl(url.value) }, p ? 'Đã lưu' : 'Đã tạo trang'); d.close(); if (x.newId) { go(x.newId); editPage(pageOf(x.newId)); } }), 'main');
  const foot = [save];
  if (p) {
    const hid = btn(p.rs === 'ACTIVE' ? 'Ẩn trang' : 'Hiện trang', p.rs === 'ACTIVE' ? 'eye-off' : 'eye', () => busy(hid, async () => { await act('setPageHidden', { id: p.id, hidden: p.rs === 'ACTIVE' }); d.close(); }));
    foot.unshift(hid);
    if (!p.system) { const del = btn('Xoá', 'trash-2', () => busy(del, async () => { if (!await confirmBox('Xoá trang?', 'Chỉ xoá được khi trang đã trống.', 'Xoá')) return; await act('deletePage', { id: p.id }, 'Đã xoá trang'); d.close(); }), 'del'); foot.unshift(del); }
  }
  const d = modal(p ? 'Tùy chỉnh: ' + p.name : 'Tạo trang quản lý', [label('Tên trang', name), label('Link đăng nhập', url), label('Màu', color), h('div.f', null, h('span', null, 'Icon'), icons), fbox], foot, { sticky: true });
}
function editField(p, f, done) {
  const name = h('input', { value: f ? f.label : '', maxLength: 60 }), type = select(TYPES, f ? f.type : 'text', () => upd()), src = h('select'), srcL = label('Lấy danh sách từ', src);
  const c = {}; [['required', 'Bắt buộc nhập'], ['search', 'Cho phép tìm kiếm'], ['filter', 'Cho phép lọc'], ['table', 'Hiện trong bảng'], ['unique', 'Không được trùng']].forEach(([k, t]) => { c[k] = check(t, f ? f[k] : k === 'search' || k === 'table'); });
  const upd = () => {
    const t = type.value, sec = t === 'password' || t === 'textarea';
    c.search.hidden = c.filter.hidden = c.table.hidden = sec; c.unique.hidden = sec || ['checkbox', 'select', 'link'].includes(t);
    srcL.hidden = !!f || !['select', 'link'].includes(t);
    src.replaceChildren(...(t === 'link' ? livePages().map(x => new Option(x.name, x.id)) : groups().map(x => new Option(x.name, x.id))));
  }; type.disabled = !!f; upd();
  const b = btn('Lưu', 'check', () => busy(b, async () => {
    await act('saveField', { id: f && f.id, page: p.id, label: name.value, type: type.value, source: src.value, ...Object.fromEntries(Object.keys(c).map(k => [k, c[k].input.checked])) }); d.close(); done(); toast('Đã lưu trường');
  }), 'main');
  const d = modal(f ? 'Sửa trường' : 'Thêm trường', [label('Tên trường', name), label('Loại', type), srcL, Object.values(c), p.name.toLowerCase().includes('ngân hàng') && h('p.muted.small', null, 'Không lưu mã PIN, OTP hoặc mật khẩu ngân hàng.')], [btn('Huỷ', null, () => d.close()), b]);
}

/* ---------- Cài đặt ---------- */
function viewSettings() {
  const s = S.settings, name = h('input', { value: s.appName, maxLength: 40 }), accent = h('input', { type: 'color', value: s.accent }), theme = select([['dark', 'Tối'], ['light', 'Sáng']], s.theme), size = select(['10', '20', '50', '100'].map(x => [x, x + ' dòng']), s.pageSize);
  const save = btn('Lưu giao diện', 'check', () => busy(save, async () => setSettings({ appName: name.value.trim() || S.settings.appName, accent: accent.value, theme: theme.value, pageSize: size.value }, 'Đã lưu')), 'main');
  const nav = navItems(), move = (i, k) => () => { const ids = nav.map(x => x.id); [ids[i], ids[i + k]] = [ids[i + k], ids[i]]; setSettings({ menu: JSON.stringify(ids) }); };
  const trash = S.recs.filter(r => r.rs === 'DELETED'); notesReady(trash.filter(isNote)).then(n => { if (n && S.view === 'settings') render(); });
  const swatch = h('div.sw', { role: 'group', 'aria-label': 'Màu có sẵn' }, ['#e8c26a', '#63d8b4', '#ff8a6b', '#ff9fb2', '#7cc8ff', '#c9b6ff', '#f2efe4'].map(c => h('button' + (c === s.accent ? '.on' : ''), { type: 'button', style: 'background:' + c, 'aria-label': 'Màu ' + c, onclick: () => setSettings({ accent: c }, 'Đã đổi màu') })));
  const jump = ['Giao diện', 'Ảnh nền', 'Đăng nhập không cần Gmail', 'Bảo mật', 'Trang quản lý', 'Sao lưu', 'Thùng rác'].map(t => h('button.qc', { type: 'button', onclick: () => { const c = [...document.querySelectorAll('.setg h3')].find(x => x.textContent.startsWith(t)); if (c) c.closest('.card').scrollIntoView({ behavior: 'smooth', block: 'start' }); } }, t));
  return [h('div.head', null, h('h2', null, 'Cài đặt')), h('div.qcs', null, jump), h('div.setg', null,
    h('div.card', null, h('h3', null, 'Giao diện'), label('Tên ứng dụng', name), swatch, label('Màu khác', accent), label('Nền', theme), label('Hiệu ứng 3D', select([['full', 'Đầy đủ'], ['lite', 'Nhẹ (máy yếu)'], ['off', 'Tắt']], s.fx || 'full', ev => setSettings({ fx: ev.target.value }, 'Đã đổi hiệu ứng'))), label('Số dòng mỗi trang', size), save),
    window.HOSTED && HOSTED.card(), loginCard(), aiCard(),
    pictureCard('bg', 'Ảnh nền'), pictureCard('cover', 'Ảnh bìa'),
    h('div.card', null, h('h3', null, 'Thứ tự menu'), nav.map((x, i) => h('div.line', null, h('div.grow', null, x.name), i > 0 && ico('Lên', 'arrow-up', move(i, -1)), i < nav.length - 1 && ico('Xuống', 'arrow-down', move(i, 1))))),
    h('div.card', null, h('div.row.no', null, h('h3.grow', { style: 'margin:0' }, 'Trang quản lý'), btn('Thêm loại', 'plus', () => pickTemplate())), [...S.pages].filter(p => p.id !== NOTES).sort((a, b) => a.order - b.order).map(p => h('div.line', null, h('i.dot', { style: 'background:' + p.color }), h('div.grow', null, p.name + (p.rs === 'ACTIVE' ? '' : ' (đang ẩn)'), h('div.muted.small', null, recsOf(p.id).length + ' tài khoản · trang tính “' + p.sheet + '”')), ico('Tùy chỉnh', 'settings', () => editPage(p))))),
    h('div.card', null, h('h3', null, 'Bảo mật'), h('p.muted.small', { style: 'margin-bottom:10px' }, 'Đăng nhập: ' + S.email), label('Tự khoá khi không dùng', select([['1', '1 phút'], ['3', '3 phút'], ['5', '5 phút'], ['15', '15 phút']], s.idle, ev => setSettings({ idle: ev.target.value }, 'Đã lưu'))), h('div.row', null, btn('Đổi mật khẩu chính', 'key-round', changeMaster), btn('Kiểm tra mật khẩu yếu', 'shield-check', audit))),
    h('div.card', null, h('h3', null, 'Sao lưu'), h('p.muted.small', { style: 'margin-bottom:10px' }, 'File sao lưu được mã hoá toàn bộ. Muốn mở cần mật khẩu chính tại lúc sao lưu.'), h('div.row', null, btn('Sao lưu', 'download', ev => busy(ev.currentTarget, backup)), btn('Khôi phục', 'upload', restore), btn('Xuất CSV / ghi chú', 'download', () => exportCsv('all'))), S.backups.slice(0, 4).map(b => h('div.line', null, h('div.grow.small', null, b.action + ': ' + b.count + ' bản ghi'), h('span.muted.small', null, time(b.created))))),
    h('div.card', null, h('h3', null, 'Thùng rác (' + trash.length + ')'), trash.length ? trash.map(r => h('div.line', null, h('div.grow', null, titleOf(r), h('div.muted.small', null, isNote(r) ? 'Ghi chú' : pageOf(r.page).name)),
      ico('Lấy lại', 'rotate-ccw', () => untrash([r])),
      ico('Xoá hẳn', 'trash-2', async () => { if (await confirmBox('Xoá hẳn?', '“' + titleOf(r) + '” sẽ bị xoá vĩnh viễn khỏi danh sách.', 'Xoá hẳn')) { optimistic([[r.id, null]], 'purgeRecord', () => ({ page: r.page, id: r.id })); toast('Đã xoá hẳn'); } }))) : h('p.muted.small', null, 'Trống.')))];
}
function pictureCard(slot, title) {
  const cur = S.settings[slot], set = v => setSettings({ [slot]: v }, 'Đã đổi ' + title.toLowerCase());
  const tile = (v, name, img) => h('button.tile' + (cur === v ? '.on' : ''), { type: 'button', 'aria-pressed': String(cur === v), style: img ? 'background-image:' + img : '', onclick: () => set(v) }, h('span', null, name));
  const up = btn('Chọn ảnh từ máy', 'upload', () => busy(up, async () => {
    const file = await pickFile('image/*'); if (!file) return;
    const data = await shrink(file, slot === 'bg' ? 1600 : 1200);
    const d = await api('saveImage', { slot, data }); S.images = { ...(S.images || {}), [slot]: data }; absorb(d); toast('Đã đổi ' + title.toLowerCase());
  }));
  const own = S.images && S.images[slot];
  return h('div.card', null, h('h3', null, title), h('div.tiles', null, tile('none', 'Không dùng'), Object.entries(SCENES).map(([k, v]) => tile(k, v[0], scene(k))), own && tile('custom', 'Ảnh của tôi', 'url("' + own + '")')),
    h('div.row', { style: 'margin-top:12px' }, up, slot === 'bg' && select([['30', 'Nền sáng rõ'], ['50', 'Nền vừa'], ['70', 'Nền dịu']], S.settings.dim, ev => setSettings({ dim: ev.target.value }))));
}
function changeMaster() {
  const a = [0, 1, 2].map(() => h('input', { type: 'password', autocomplete: 'off' }));
  const b = btn('Đổi', 'check', () => busy(b, async () => {
    if (a[1].value.length < MIN_LEN) throw new Error('Mật khẩu chính cần ít nhất 12 ký tự.');
    if (a[1].value !== a[2].value) throw new Error('Hai lần nhập không khớp.');
    const raw = await unwrap(S.vault, a[0].value);
    if (S.login && S.login.on && score(a[1].value) === 0) { raw.fill(0); throw new Error('Đăng nhập riêng đang bật nên mật khẩu chính phải khó đoán hơn.'); }
    const v = await wrap(raw, a[1].value); raw.fill(0);
    const authKey = S.login && S.login.on ? await authKeyOf(a[1].value, S.login.salt, S.login.iter) : '';
    await api('saveVault', { expected: S.vault, next: v, authKey }); S.vault = v; S.authUntil = 0; d.close(); toast('Đã đổi mật khẩu chính');
  }), 'main');
  const d = modal('Đổi mật khẩu chính', [label('Mật khẩu chính hiện tại', a[0]), label('Mật khẩu chính mới', a[1]), label('Nhập lại', a[2])], [btn('Huỷ', null, () => d.close()), b], { sticky: true, onclose: () => a.forEach(i => { i.value = ''; }) });
}
async function audit() {
  try {
    const uses = new Map(), rows = []; let bad = 0;
    for (const r of livePages().flatMap(p => recsOf(p.id))) {
      let o; try { o = await unseal(r.id, r.secret, key()); } catch (e) { bad++; continue; }
      fieldsOf(r.page).filter(f => f.type === 'password' && o[f.key]).forEach(f => { const p = o[f.key]; rows.push({ r, p }); uses.set(p, (uses.get(p) || 0) + 1); });
    }
    const hit = rows.map(x => ({ r: x.r, t: [score(x.p) === 0 && 'Yếu', uses.get(x.p) > 1 && 'Dùng lại'].filter(Boolean).join(', ') })).filter(x => x.t);
    const d = modal('Kiểm tra mật khẩu', [h('p', null, hit.length ? hit.length + '/' + rows.length + ' mật khẩu nên đổi:' : 'Không có mật khẩu yếu hoặc dùng lại (' + rows.length + ' mật khẩu).'), bad ? h('p.err', null, bad + ' tài khoản không giải mã được.') : null,
      hit.map(x => h('div.line', null, h('div.grow', null, titleOf(x.r), h('div.muted.small', null, pageOf(x.r.page).name + ' · ' + x.t)), ico('Mở', 'chevron-right', () => { d.close(); detail(x.r.id); })))].filter(Boolean));
  } catch (e) { fail(e); }
}

/* ---------- Sao lưu ---------- */
async function backup() {
  const d = await Q.then(() => api('load')); if (d.vault !== S.vault) throw new Error('Mật khẩu chính đã đổi ở nơi khác. Hãy khoá rồi mở lại.');
  const data = await seal('backup', { pages: d.pages, fields: d.fields, cats: d.cats, recs: d.recs, settings: d.settings }, key());
  download('account-manager-3d-' + localDay(new Date()) + '.json', JSON.stringify({ app: 'account-manager-3d', v: 1, at: new Date().toISOString(), vault: JSON.parse(d.vault), data }), 'application/json');
  await act('logBackup', { count: d.recs.length }, 'Đã tạo file sao lưu');
}
async function restore() {
  const file = await pickFile('.json,application/json'); if (!file) return;
  let o; try { o = JSON.parse(await file.text()); if (o.app !== 'account-manager-3d' || !o.vault || !o.data) throw 0; } catch (e) { return toast('Đây không phải file sao lưu hợp lệ.', true); }
  const pw = h('input', { type: 'password', autocomplete: 'off' }), over = check('Ghi đè tài khoản và cài đặt đang có bằng bản trong file', false);
  const b = btn('Khôi phục', 'upload', () => busy(b, async () => {
    const raw = await unwrap(JSON.stringify(o.vault), pw.value), old = await importDek(raw); raw.fill(0);
    const x = await unseal('backup', o.data, old);
    for (const r of x.recs) if (r.secret) r.secret = await seal(r.id, await unseal(r.id, r.secret, old), key());
    const d2 = await act('restoreBackup', { ...x, overwrite: over.input.checked }); d.close(); toast('Đã khôi phục ' + d2.restored + ' tài khoản');
  }), 'main');
  const d = modal('Khôi phục', [h('p', { style: 'margin-bottom:12px' }, 'File tạo lúc ' + time(o.at) + '. Mặc định chỉ thêm phần còn thiếu.'), label('Mật khẩu chính tại lúc sao lưu', pw), over], [btn('Huỷ', null, () => d.close()), b], { sticky: true, onclose: () => { pw.value = ''; } });
}

'use strict';
/* ---------- Đánh giá bảo mật (chạy ngay trên máy, không gửi đi đâu) ---------- */
let healthCache = null;
async function health() {
  if (healthCache && healthCache.recs === S.recs) return healthCache;
  const recs = S.recs, weak = new Set(), uses = new Map(), missing = [], old = [], pw = [];
  for (const r of livePages().flatMap(p => recsOf(p.id))) {
    const fs = fieldsOf(r.page).filter(f => f.type === 'password'); if (!fs.length) continue;
    let o; try { o = await unseal(r.id, r.secret, key()); } catch (e) { continue; }
    const has = fs.filter(f => o[f.key]);
    if (!has.length) { missing.push(r); continue; }
    if (Date.now() - Date.parse(r.updated) > 180 * 864e5) old.push(r);
    has.forEach(f => { const p = o[f.key]; pw.push([r, p]); if (score(p) === 0) weak.add(r); if (!uses.has(p)) uses.set(p, new Set()); uses.get(p).add(r); });
  }
  const dup = new Set(); uses.forEach(s => { if (s.size > 1) s.forEach(r => dup.add(r)); });
  const n = new Set(pw.map(x => x[0])).size, bad = new Set([...weak, ...dup]).size;
  return healthCache = { recs, n, weak: [...weak], dup: [...dup], missing, old, score: n ? Math.round(100 * (1 - (weak.size * .5 + dup.size * .35 + old.length * .15) / n)) : 100, bad };
}
function healthCard() {
  const box = h('div.card.health', null, h('p.muted', null, 'Đang chấm điểm…'));
  health().then(x => {
    const tone = x.score >= 80 ? ['#3fc9a5', 'Tốt'] : x.score >= 50 ? ['#e8c26a', 'Cần cải thiện'] : ['#d8523c', 'Nguy hiểm'];
    const part = (t, list, why) => h('button.hp', { type: 'button', disabled: !list.length, onclick: () => listRecs(t, list, why) }, h('b', null, String(list.length)), h('span', null, t));
    box.replaceChildren(h('div.ring', { style: '--p:' + x.score + ';--c:' + tone[0] }, h('b', null, String(x.score))),
      h('div.grow', null, h('h3', null, 'Điểm an toàn: ' + tone[1] + (x.n ? ' (' + realmName(x.score) + ')' : '')), h('p.muted.small', null, x.bad ? x.bad + '/' + x.n + ' tài khoản có mật khẩu yếu hoặc dùng lại. Bấm vào số để xem.' : 'Chưa thấy mật khẩu yếu hoặc dùng lại.')),
      h('div.hps', null, part('Yếu', x.weak, 'Mật khẩu ngắn hoặc dễ đoán.'), part('Dùng lại', x.dup, 'Lộ một nơi là mất các nơi còn lại.'), part('Thiếu', x.missing, 'Chưa lưu mật khẩu.'), part('Lâu chưa sửa', x.old, 'Hơn 180 ngày chưa cập nhật.')));
  }).catch(() => { /* kho vừa khoá */ });
  return box;
}
function listRecs(title, list, why) {
  const d = modal(title + ' (' + list.length + ')', [h('p.muted.small', null, why), list.map(r => h('div.line', null, avatar(r), h('div.grow', null, h('b', null, titleOf(r)), h('div.muted.small', null, pageOf(r.page).name + (ident(r) ? ' · ' + ident(r) : ''))),
    ico('Sửa', 'pencil', () => { d.close(); editRec(pageOf(r.page), r); }), ico('Mở', 'chevron-right', () => { d.close(); detail(r.id); })))]);
}

/* ---------- Dán nhanh: tự tách tài khoản từ chữ bất kỳ (chạy trên máy) ---------- */
const PASTE_KEYS = [['password', /^(mật khẩu|mat khau|mk|pass|password|pwd|pw)$/], ['username', /^(tài khoản|tai khoan|tk|user|username|login|tên đăng nhập|ten dang nhap|id|acc)$/], ['email', /^(email|gmail|mail)$/], ['name', /^(tên|ten|name|tên nhân vật|dịch vụ|trang)$/], ['phone', /^(sđt|sdt|phone|số điện thoại|đt)$/], ['note', /^(ghi chú|note|notes)$/]];
// Từ gợi ý loại tài khoản (so trên chữ không dấu).
const HINTS = [['Facebook', /^(fb|face|facebook)$/], ['TikTok', /^(tiktok|tik tok|tt)$/], ['Instagram', /^(ig|insta|instagram)$/], ['Zalo', /^(zalo|zl)$/], ['HH3D', /^(hh3d|hoat hinh 3d|hoathinh3d)$/], ['Gmail', /^(gmail|google|gm)$/], ['Wi-Fi', /^(wifi|wi-fi)$/],
  ['Mua sắm', /^(shopee|lazada|tiki|sendo|mua sam)$/], ['Hosting', /^(hosting|host|vps|server|may chu)$/], ['Game', /^(game|garena|lien quan|free fire|ff|pubg|roblox|minecraft|steam)$/], ['Website', /^(web|website)$/], ['Công việc', /^(cong viec|cong ty)$/]];
// Trả về tên loại: trang đã có, hoặc mẫu có thể tạo mới.
function kindOf(word) {
  const w = norm(word).trim().replace(/[:\-–.]+$/, '').trim(); if (!w) return '';
  const p = livePages().find(x => norm(x.name) === w); if (p) return p.name;
  const k = HINTS.find(x => x[1].test(w)); if (!k) return '';
  const own = livePages().find(x => norm(x.name) === norm(k[0])); return own ? own.name : k[0];
}
const groupOf = word => S.cats.find(c => c.kind === 'value' && c.parent !== 'STATUS' && norm(c.name) === norm(word).trim().replace(/:$/, '').trim());
const isMail = x => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x || '');
function parsePaste(text) {
  const out = []; let cur = null, kind = '', group = '';
  const push = () => { if (cur && (cur.username || cur.email || cur.password)) out.push({ kind, group, ...cur }); cur = null; };
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.trim().replace(/^\d{1,3}[.)]\s+/, ''); if (!line) { push(); continue; }
    line = line.replace(/^(?:hãy\s+|giúp tôi\s+)?(?:thêm|lưu|them|luu)\s+(?:cho tôi\s+|giúp tôi\s+)?(?:(?:vào|vao)\s+)?/i, '');
    // Dòng tiêu đề: "Facebook:" hoặc tên nhóm
    if (kindOf(line)) { push(); kind = kindOf(line); group = ''; continue; }
    if (groupOf(line)) { push(); group = groupOf(line).id; continue; }
    const kv = line.match(/^([^:=|\t]{1,20}?)\s*[:=]\s*(.+)$/), k = kv && PASTE_KEYS.find(x => x[1].test(kv[1].trim().toLowerCase()));
    const inline = line.match(/(?:^|\s)(?:tài khoản|tai khoan|tk|user|acc|username)\s*[:=]?\s+?(\S+?)[,;]?\s+(?:và\s+)?(?:mật khẩu|mat khau|mk|pass|password)\s*(?:là\s*)?[:=]?\s*(\S+)/i) || line.match(/^(?:tài khoản|tk|user|acc)\s*[:=]\s*(\S+?)[,;]?\s+(?:mật khẩu|mk|pass|password)\s*[:=]\s*(\S+)/i);
    if (inline) {
      push(); const head = line.slice(0, inline.index).trim(), o = { username: inline[1], password: inline[2] };
      if (isMail(o.username)) { o.email = o.username; delete o.username; }
      const own = head.split(/\s+/).map(kindOf).find(Boolean) || kindOf(head); out.push({ kind, group, ...o, ...(own ? { kind: own } : {}) }); continue;
    }
    if (k) {
      const v = kv[2].trim();
      if (k[0] === 'name' && kindOf(v)) { push(); kind = kindOf(v); continue; }
      if (cur && cur[k[0]] && ['username', 'email', 'name'].includes(k[0])) push();
      cur = cur || {}; cur[k[0]] = v; if (k[0] === 'username' && isMail(v)) { delete cur.username; cur.email = v; } continue;
    }
    const sep = ['\t', '|', ';', ',', ':'].find(x => line.split(x).length > 1 && !(x === ':' && /:\/\//.test(line)));
    let parts = (sep ? line.split(sep) : line.split(/\s+/)).map(x => x.trim()).filter(Boolean);
    // "fb user pass": từ đầu dòng là loại; "fb: user pass"
    let own = '';
    if (kindOf(parts[0]) && parts.length > 1) {
      const rest = parts.slice(1).join(' ').trim().split(/\s+/);
      if (parts.length > 2 || rest.length > 1) { own = kindOf(parts[0]); parts = parts.length > 2 ? parts.slice(1) : rest; }
    }
    if (sep === ':' && parts.length > 2 && !own) parts = [parts[0], parts.slice(1).join(':')];
    if (parts.length < 2) { push(); cur = { name: line }; continue; }
    const named = cur && cur.name && !cur.username ? cur.name : ''; if (!named) push();
    const o = named ? { name: named } : {}; cur = null;
    parts.forEach(x => { if (isMail(x) && !o.email) o.email = x; else if (!o.username && !(o.email && !o.password)) o.username = x; else if (!o.password) o.password = x; else o.note = (o.note ? o.note + ' ' : '') + x; });
    if (o.email && o.username && !o.password && parts.length === 2) { o.password = o.username; delete o.username; }
    out.push({ kind: own || kind, group, ...o });
  }
  push(); return out;
}
// Đoán loại khi người dùng không nói rõ.
function guessKind(o) {
  if (o.kind) return o.kind;
  if (o.group) { const c = S.cats.find(x => x.id === o.group), p = livePages().find(x => recsOf(x.id).some(y => Object.values(y.v).includes(o.group))); if (c && p) return p.name; }
  for (const w of [o.name, o.note].filter(Boolean).join(' ').split(/\s+/)) { const k = kindOf(w); if (k) return k; }
  if (/@gmail\.com$/i.test(o.email || '') && !o.username) { const p = pageOf('GMAIL'); if (p && p.rs === 'ACTIVE') return p.name; }
  // Tên giống các tài khoản đã có (mieuhoang12 ~ mieuhoang11) thì cùng loại, cùng nhóm.
  const stem = x => norm(x).replace(/[\d_.-]+$/, ''), u = stem(o.username || '');
  if (u.length > 3) { const t = livePages().flatMap(p => recsOf(p.id)).find(x => stem(x.v.username) === u); if (t) { o.like = t; return pageOf(t.page).name; } }
  return '';
}
function pasteBox(text = '') {
  const pages = livePages(); if (!pages.length) return toast('Chưa có trang quản lý nào.');
  const area = h('textarea', { value: text, placeholder: 'Ví dụ:\nfb user1 matkhau1\ntiktok user2 matkhau2\nabc@gmail.com matkhau3\n\nFacebook:\nuser4|matkhau4', style: 'min-height:150px', oninput: () => { picked = {}; draw(); } });
  let picked = {}, list = [];
  const dflt = select(pages.map(p => [p.name, p.name]), (pageOf(S.view) || pages[0]).name, () => draw()), info = h('div');
  const names = () => [...pages.map(p => p.name), ...TEMPLATES.map(t => t.name).filter(n => !pages.some(p => norm(p.name) === norm(n)))];
  const exists = (name, o) => { const p = livePages().find(x => norm(x.name) === norm(name)); return !!p && recsOf(p.id).some(x => (o.username && norm2(x.v.username) === norm2(o.username)) || (o.email && !o.username && norm2(x.v.email || x.v.username) === norm2(o.email))); };
  const draw = () => {
    list = parsePaste(area.value).map((o, i) => { const g = guessKind(o), kind = picked[i] || g || dflt.value; return { o, kind, sure: !!(picked[i] || g), dup: exists(kind, o) }; });
    const seen = new Set(); list.forEach(x => { const id = norm2(x.kind + '|' + (x.o.username || x.o.email)); if (seen.has(id)) x.dup = true; seen.add(id); });
    const ok = list.filter(x => !x.dup).length;
    info.replaceChildren(h('p.small.muted', { style: 'margin:8px 0' }, list.length ? 'Tìm thấy ' + list.length + ' tài khoản, sẽ thêm ' + ok + '. Sai loại thì đổi ở bên phải.' : 'Dán nội dung để app tự tách và phân loại.'),
      ...list.slice(0, 100).map((x, i) => { const s = select(names().map(n => [n, n + (pages.some(p => p.name === n) ? '' : ' (tạo mới)')]), x.kind, () => { picked[i] = s.value; draw(); }); s.setAttribute('aria-label', 'Loại của ' + (x.o.username || x.o.email || ''));
        return h('div.line', null, h('div.grow', null, h('b', null, x.o.username || x.o.email || x.o.name || '(thiếu tên)'), h('div.muted.small', null, [x.o.password ? 'có mật khẩu' : 'không có mật khẩu', x.dup ? 'ĐÃ CÓ, bỏ qua' : x.sure ? 'đã nhận ra' : 'chưa rõ loại'].join(' · '))), h('div.psel', null, s)); }));
  };
  const toRec = (o, p) => {
    const fs = fieldsOf(p.id), v = {}, sec = {}, like = o.like && o.like.page === p.id ? o.like : null; let note = o.note || '';
    const login = fs.find(f => f.key === 'username'), mail = fs.find(f => f.type === 'email'), link = fs.find(f => f.type === 'link' && cfg(f).page === 'GMAIL');
    if (mail && o.email) v[mail.key] = o.email;
    else if (link && o.email) { const t = recsOf('GMAIL').find(x => norm2(x.v.email) === norm2(o.email)); if (t) v[link.key] = t.id; else note = [note, o.email].filter(Boolean).join(' | '); }
    else if (o.email && o.username) note = [note, o.email].filter(Boolean).join(' | ');
    if (login) v[login.key] = o.username || o.email || '';
    if (mail && mail.required && !v[mail.key] && isMail(o.username)) v[mail.key] = o.username;
    v.name = o.name || o.username || o.email || ''; v.status = 'ST_ACTIVE';
    const g = o.group ? S.cats.find(c => c.id === o.group) : null;
    fs.filter(f => f.type === 'select' && f.key !== 'status').forEach(f => { if (g && cfg(f).cat === g.parent) v[f.key] = g.id; else if (like && like.v[f.key]) v[f.key] = like.v[f.key]; });
    const ph = fs.find(f => f.type === 'phone'); if (ph && o.phone) v[ph.key] = o.phone;
    const pf = fs.find(f => f.type === 'password'), nf = fs.find(f => f.type === 'textarea' && f.key === 'note') || fs.find(f => f.type === 'textarea');
    if (pf) sec[pf.key] = o.password || ''; if (nf) sec[nf.key] = note;
    const miss = fs.find(f => f.required && !isSecret(f) && !v[f.key]); if (miss) throw new Error('“' + (v.name || '?') + '” thiếu ' + miss.label + ' để lưu vào ' + p.name + '. Hãy đổi loại khác.');
    return { id: newId(), v, sec };
  };
  const save = btn('Lưu tất cả', 'check', () => busy(save, async () => {
    const use = list.filter(x => !x.dup); if (!use.length) throw new Error('Không có tài khoản mới để lưu.');
    const kinds = [...new Set(use.map(x => x.kind))], bank = kinds.find(k => (TEMPLATES.find(t => t.name === k) || {}).noPassword);
    if (bank) throw new Error('Không lưu mật khẩu ngân hàng. Hãy đổi loại của dòng đó.');
    const fresh = kinds.filter(k => !livePages().some(p => norm(p.name) === norm(k)));
    if (fresh.length && !await confirmBox('Tạo loại mới?', 'App sẽ tạo trang: ' + fresh.join(', ') + '.', 'Tạo và lưu', 'main')) return;
    for (const k of fresh) { const t = TEMPLATES.find(x => x.name === k); await act('savePage', { name: t.name, icon: t.icon, color: t.color, fields: t.fields }); }
    // Kiểm tra mọi dòng trước, rồi mới lưu.
    const jobs = kinds.map(k => { const p = livePages().find(x => norm(x.name) === norm(k)); return [p, use.filter(x => x.kind === k).map(x => toRec(x.o, p))]; });
    for (const [p, recs] of jobs) { await saveRecs(p.id, recs); use.forEach(x => { if (x.kind === p.name) x.dup = true; }); }
    d.close(); go(jobs.length === 1 ? jobs[0][0].id : 'all'); toast('Đã thêm ' + jobs.map(j => j[1].length + ' vào ' + j[0].name).join(', '));
  }), 'main');
  const d = modal('Thêm nhanh', [h('p.muted.small', { style: 'margin-bottom:10px' }, 'Tự tách và phân loại ngay trên máy bạn, không gửi cho AI.'), label('Dán tài khoản', area), label('Nếu chưa rõ loại thì lưu vào', dflt), info], [btn('Huỷ', null, () => d.close()), save], { sticky: true, onclose: () => { area.value = ''; list = []; } });
  draw(); area.focus();
}

/* ---------- Tạo mật khẩu ---------- */
function generator(len = 18) {
  const out = h('code.gen'), n = h('input', { type: 'range', min: 10, max: 40, value: Math.min(40, Math.max(10, len || 18)), oninput: () => make() }), t = h('span');
  const make = () => { out.textContent = generate(+n.value); t.textContent = n.value + ' ký tự'; };
  const d = modal('Tạo mật khẩu mạnh', [out, h('label.f', { style: 'margin-top:14px' }, t, n)], [btn('Tạo lại', 'refresh-cw', make), btn('Chép', 'copy', () => copy(out.textContent, 'mật khẩu', true), 'main')], { onclose: () => { out.textContent = ''; } });
  make();
}

/* ---------- Trợ lý ---------- */
const A = { msgs: [], map: [] };
const findPage = t => { const x = norm(t).trim(); return x ? livePages().find(p => norm(p.name) === x) || livePages().find(p => x.includes(norm(p.name))) : null; };
// Che email, số điện thoại, tên đăng nhập và mọi bí mật đã lưu trước khi gửi.
async function mask(text) {
  A.map = []; const hide = x => { let i = A.map.indexOf(x); if (i < 0) i = A.map.push(x) - 1; return '[[' + (i + 1) + ']]'; };
  const known = new Set();
  for (const r of S.recs) {
    fieldsOf(r.page, true).forEach(f => { if (['text', 'email', 'phone', 'number'].includes(f.type) && String(r.v[f.key] || '').length > 2) known.add(r.v[f.key]); });
    try { Object.values(await unseal(r.id, r.secret, key())).forEach(x => { if (x && x.length > 2) known.add(x); }); } catch (e) { /* bỏ qua mục lỗi */ }
  }
  // Tên trang và danh mục là cấu trúc, không cần che.
  [...S.pages, ...S.cats].forEach(x => known.delete(x.name));
  for (const k of [...known].sort((a, b) => b.length - a.length)) {
    const at = new RegExp('(^|[^\\p{L}\\p{N}])' + k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?![\\p{L}\\p{N}])', 'giu');
    text = text.replace(at, (m, pre) => pre + hide(k));
  }
  return text.replace(/[^\s@[\]]+@[^\s@[\]]+\.[^\s@[\]]+/g, hide).replace(/\+?\d[\d .-]{7,}\d/g, hide);
}
const unmask = t => String(t || '').replace(/\[\[(\d+)\]\]/g, (m, i) => A.map[i - 1] || m);
async function aiContext() {
  const x = await health();
  return JSON.stringify({ trang: livePages().map(p => ({ ten: p.name, so: recsOf(p.id).length, truong: fieldsOf(p.id).map(f => f.label) })), danhMuc: groups().map(g => ({ ten: g.name, giaTri: values(g.id).slice(0, 60).map(v => v.name) })),
    anToan: { diem: x.score, yeu: x.weak.length, dungLai: x.dup.length, thieu: x.missing.length, lauChuaSua: x.old.length } });
}
// Trợ lý có sẵn: hiểu các lệnh thường dùng, không gửi gì ra ngoài.
async function localAnswer(q) {
  const t = norm(q), p = findPage(q), x = await health(), say = (reply, ...actions) => ({ reply, actions }), a = (type, o) => ({ type, page: '', query: '', length: 0, fields: [], ...o });
  if (/\b(khoa app|khoa ung dung|khoa ngay|khoa lai)\b/.test(t)) return say('Đang khoá.', a('lock'));
  if (/(sang toi|che do toi|che do sang|doi nen)/.test(t)) return say('Đã đổi nền.', a('theme'));
  if (/^(chao|hello|hi|xin chao|alo)\b/.test(t)) return say('Chào bạn! Bạn muốn tìm, thêm hay kiểm tra tài khoản nào?');
  if (/(lam duoc gi|giup gi|huong dan|cach dung|lenh nao|biet lam gi)/.test(t)) return say('Tôi làm được:\n• Thêm nhanh: gõ “fb user1 matkhau1”, tôi tự tách và phân loại.\n• Tìm: gõ tên tài khoản bất kỳ.\n• “mật khẩu của …”: hiện tài khoản để bấm xem.\n• Kiểm tra mật khẩu yếu, dùng lại, thiếu.\n• Tạo trang, tạo mật khẩu, xuất file.');
  if (/(dan nhanh|tach tai khoan|nhap nhanh|them nhanh|phan loai)/.test(t) || (/\b(them|luu|nhap)\b/.test(t) && /\b(tk|mk|tai khoan|mat khau|acc|nhieu)\b/.test(t) && !p)) return say('Được! Dán hoặc gõ tài khoản vào ô vừa mở, ví dụ “fb user1 matkhau1”. Tôi sẽ tự tách và phân loại, bạn xem lại rồi bấm Lưu.', a('paste'));
  if (/quen.*(mat khau|mk)\s*(chinh|kho|app)/.test(t)) return say('Mật khẩu chính không thể lấy lại. Nếu app còn đang mở, hãy xuất dữ liệu… nhưng bước đó cũng hỏi mật khẩu chính, nên hãy xem từng tài khoản bằng nút mắt và chép ra trước khi khoá.');
  if (/(sao luu|backup)/.test(t)) return say('Vào Cài đặt, mục Sao lưu, bấm Sao lưu. File được mã hoá bằng mật khẩu chính.', a('open', { page: 'settings' }));
  if (/(khoi phuc|thung rac|lay lai.*xoa)/.test(t)) return say('Mục đã xoá nằm trong Thùng rác, cuối trang Cài đặt. Khôi phục từ file cũng ở đó.', a('open', { page: 'settings' }));
  if (/doi.*(mat khau|mk) chinh/.test(t)) return say('Vào Cài đặt, mục Bảo mật, bấm Đổi mật khẩu chính.', a('open', { page: 'settings' }));
  if (/(anh nen|anh bia|mau giao dien|doi mau)/.test(t)) return say('Đổi trong Cài đặt: Ảnh nền, Ảnh bìa, Giao diện.', a('open', { page: 'settings' }));
  if (/(2 lop|dang nhap.*gmail|khong can gmail)/.test(t)) return say('Xem mục Đăng nhập không cần Gmail trong Cài đặt.', a('open', { page: 'settings' }));
  if (/\b(xoa)\b/.test(t)) return say('Tôi không tự xoá để tránh mất dữ liệu. Hãy mở tài khoản rồi bấm Xoá; nó sẽ vào Thùng rác và lấy lại được.');
  if (/(csv|excel)/.test(t) && /(nhap|them)/.test(t)) return say('Mở trang cần nhập rồi bấm nút mũi tên lên để chọn file CSV.', p ? a('open', { page: p.name }) : a('open', { page: 'all' }));
  if (/(tao|sinh|goi y).*(mat khau|pass|mk)/.test(t)) return say('Đây là mật khẩu mới.', a('generate', { length: +(t.match(/\d+/) || [18])[0] }));
  if (/(thieu|chua co|khong co).*(mat khau|mk|pass)/.test(t) && !/\bcua\b/.test(t)) return say('Có ' + x.missing.length + ' tài khoản thiếu mật khẩu.', a('missing'));
  if (/(yeu|dung lai|trung|an toan|bao mat|kiem tra|diem)/.test(t)) return say('Điểm an toàn ' + x.score + '/100: ' + x.weak.length + ' mật khẩu yếu, ' + x.dup.length + ' tài khoản dùng lại mật khẩu, ' + x.missing.length + ' tài khoản thiếu mật khẩu.' + (x.dup.length ? ' Nên đổi mật khẩu email trước, vì email dùng để lấy lại các tài khoản khác.' : ''), a('audit'));
  const tp = TEMPLATES.find(k => t.includes(norm(k.name))), mk = t.match(/(?:tao|them)\s+trang\s+(.+)/);
  if (mk) { const raw = q.trim().split(/\s+/).slice(-mk[1].trim().split(/\s+/).length).join(' '); return say('Tôi sẽ tạo trang “' + (tp ? tp.name : raw) + '”.', a('create_page', { page: tp ? tp.name : raw, fields: tp ? tp.fields : [] })); }
  if (/(xuat|tai ve|export)/.test(t)) return say('Chọn phần cần xuất.', a('export', { page: p ? p.name : 'all' }));
  if (/^(them|tao moi|luu)\b/.test(t) && p) return say('Mở form thêm vào ' + p.name + '.', a('add', { page: p.name }));
  if (/(bao nhieu|tong so|may tai khoan|dem)/.test(t)) return say(p ? p.name + ' có ' + recsOf(p.id).length + ' tài khoản.' : 'Bạn có ' + livePages().reduce((n, y) => n + recsOf(y.id).length, 0) + ' tài khoản: ' + livePages().map(y => y.name + ' ' + recsOf(y.id).length).join(', ') + '.');
  const cat = S.cats.filter(c => c.kind === 'value' && norm(c.name).length > 1 && (' ' + t + ' ').includes(' ' + norm(c.name) + ' ')).sort((m, n) => n.name.length - m.name.length)[0];
  if (cat) { const pg = p || livePages().find(y => recsOf(y.id).some(r => Object.values(r.v).includes(cat.id))); if (pg) return say('Các tài khoản “' + cat.name + '” trong ' + pg.name + '.', a('filter', { page: pg.name, query: cat.name })); }
  if (p && /^(mo|vao|xem|den)\b/.test(t)) return say('Đã mở ' + p.name + '.', a('open', { page: p.name }));
  if (/(cai dat|danh muc|dashboard|trang chu)/.test(t) && /^(mo|vao|xem|den)\b/.test(t)) return say('Đã mở.', a('open', { page: /cai dat/.test(t) ? 'settings' : /danh muc/.test(t) ? 'cats' : 'dashboard' }));
  // Tìm theo tên trong câu: "mật khẩu của lavisky", "tìm lavie", "klinh1"
  const bare = t.replace(/[?!.,“”"]/g, ' ').replace(/\b(cho toi|giup toi|toi muon|hay|tim kiem|tim|kiem|search|xem|mo|lay|hien|mat khau|mk|pass|password|tai khoan|tk|acc|cua|la gi|o dau|dau|thong tin|voi|nhe|di|nao|co)\b/g, ' ').replace(/\s+/g, ' ').trim();
  if (bare.length > 1) {
    const all = livePages().flatMap(y => recsOf(y.id)), full = all.filter(r => hay(r).includes(bare));
    const ws = bare.split(' ').filter(w => w.length > 2), hit = full.length ? full : ws.length ? all.filter(r => ws.every(w => hay(r).includes(w) || norm(pageOf(r.page).name).includes(w))) : [];
    const exact = hit.filter(r => norm(r.v.username) === bare || norm(r.v.email) === bare || norm(titleOf(r)) === bare), use = exact.length ? exact : hit;
    if (use.length) return { reply: 'Tìm thấy ' + use.length + ' tài khoản' + (use.length > 5 ? ', đây là 5 tài khoản đầu. Bấm “Xem hết” để mở danh sách.' : '.'), actions: [], found: use, query: bare };
    if (!(S.ai && S.ai.on) && /\b(tim|kiem|mat khau|mk|pass)\b/.test(t)) return say('Không thấy tài khoản nào khớp “' + bare + '”.');
  }
  return null;
}
async function runAction(x) {
  const p = findPage(unmask(x.page)), q = unmask(x.query);
  if (x.type === 'open') { const id = ['dashboard', 'all', 'cats', 'settings'].includes(x.page) ? x.page : p && p.id; if (id) { closeAll(); go(id); } }
  else if (x.type === 'search') { closeAll(); S.q.all = q; S.flt.all = {}; go('all'); $('gq').value = q; }
  else if (x.type === 'filter' && p) {
    for (const f of fieldsOf(p.id).filter(y => y.type === 'select')) { const c = values(cfg(f).cat).find(y => norm(y.name) === norm(q)); if (c) { closeAll(); S.q[p.id] = ''; S.flt[p.id] = { [f.key]: c.id }; go(p.id); return; } }
    closeAll(); S.q[p.id] = q; go(p.id);
  } else if (x.type === 'add' && p) { closeAll(); go(p.id); editRec(p); }
  else if (x.type === 'create_page') { const name = unmask(x.page).trim().slice(0, 40); if (name) newPage({ ...(TEMPLATES.find(t => norm(t.name) === norm(name)) || {}), name, fields: (x.fields || []).slice(0, 12) }); }
  else if (x.type === 'generate') generator(x.length);
  else if (x.type === 'audit') audit();
  else if (x.type === 'missing') { const y = await health(); listRecs('Thiếu mật khẩu', y.missing, 'Chưa lưu mật khẩu.'); }
  else if (x.type === 'export') exportCsv(p ? p.id : 'all');
  else if (x.type === 'paste') pasteBox();
  else if (x.type === 'lock') lockNow();
  else if (x.type === 'theme') $('themeBtn').click();
}
const closeAll = () => document.querySelectorAll('dialog[open]').forEach(d => d.close());
// Câu có chứa tài khoản + mật khẩu hay không. Trả về số tài khoản tách được.
function credentials(q) {
  if (/[?]\s*$/.test(q) || /\b(được không|duoc khong|như thế nào|thế nào|làm sao|của)\b/i.test(q)) return 0;
  const lines = q.split(/\r?\n/).filter(x => x.trim()), list = parsePaste(q).filter(x => (x.username || x.email) && x.password);
  if (!list.length) return 0;
  if (lines.length > 1) return list.length;
  const verb = /^\s*(thêm|lưu|them|luu)\s/i.test(q), body = q.replace(/^\s*(?:hãy\s+)?(thêm|lưu|them|luu)\s+(?:cho tôi\s+|giúp tôi\s+)?(?:(?:vào|vao)\s+)?/i, '').trim(), w = body.split(/\s+/);
  if (/^\S+\s*[|;\t]\s*\S+/.test(body) || (w.length <= 3 && isMail(w[0]) && w.length > 1)) return list.length;
  if (/(tk|tài khoản|user|acc)\s*[:=]?\s*\S+[,;]?\s+(mk|mật khẩu|pass|password)\s*[:=]?\s*\S+/i.test(body) && (/\d/.test(body) || /[:=]/.test(body))) return list.length;
  const pwish = x => /\d|[^\p{L}\p{N}]/u.test(x || '');
  if (w.length === 3 && kindOf(w[0].replace(/:$/, '')) && pwish(w[2])) return list.length;
  return verb && w.length >= 2 && w.length <= 4 && pwish(list[0].password) && !/[À-ỹ]/.test(body) ? list.length : 0;
}
function assistant() {
  const log = h('div.chat', { role: 'log', 'aria-live': 'polite' }), inp = h('textarea', { placeholder: 'Hỏi, hoặc dán tài khoản…', maxLength: 8000, rows: 1, 'aria-label': 'Câu hỏi cho trợ lý', autocomplete: 'off' });
  const add = (who, text) => { const m = h('div.msg.' + who, null, text); log.append(m); m.scrollIntoView({ block: 'nearest' }); return m; };
  const send = async text => {
    const q = (text || inp.value).trim(); if (!q || go1.disabled) return; inp.value = ''; go1.disabled = true; add('me', credentials(q) ? '(tài khoản vừa dán)' : q);
    const wait = add('bot', 'Đang nghĩ…');
    try {
      let r = null;
      const got = credentials(q);
      if (got) { r = { reply: 'Tôi tách được ' + got + ' tài khoản và đã tự phân loại. Bạn xem lại rồi bấm Lưu. (Phần này không gửi cho AI.)', actions: [] }; setTimeout(() => { if (S.dek) pasteBox(q); }, 0); }
      else if (/(mật khẩu|mat khau|password|pass|mk|otp|pin)\s*(là|la|:|=)\s*(?!gì|gi\b)\S+/i.test(q)) r = { reply: 'Câu này có vẻ chứa mật khẩu nên tôi không gửi cho AI. Hãy dán vào ô Thêm nhanh.', actions: [{ type: 'paste', page: '', query: '', length: 0, fields: [] }] };
      else r = await localAnswer(q);
      if (!r && S.ai && S.ai.on) {
        const masked = await mask(q);
        r = await call('askAi', { q: masked, context: await aiContext(), history: A.msgs });
        A.msgs.push({ role: 'user', content: masked }, { role: 'assistant', content: r.reply }); A.msgs = A.msgs.slice(-6);
      }
      if (!r) r = { reply: 'Tôi chưa hiểu câu này. Bạn thử: gõ tên tài khoản để tìm, “thêm nhanh”, “mật khẩu yếu”, “tạo trang Facebook”, “xuất HH3D”. ' + (S.login && S.login.owner ? 'Muốn hỏi tự do, hãy thêm khoá AI trong Cài đặt.' : ''), actions: [] };
      wait.textContent = unmask(r.reply);
      if (r.found) {
        r.found.slice(0, 5).forEach(x => { const m = add('bot', ''); m.classList.add('acc'); m.append(h('div.row.no', null, avatar(x), h('div.grow', null, h('b', null, titleOf(x)), h('div.muted.small', null, pageOf(x.page).name + (ident(x) ? ' · ' + ident(x) : ''))), ico('Mở', 'chevron-right', () => detail(x.id))), passCell(x) || h('span.small.muted', null, 'Chưa có mật khẩu')); });
        if (r.found.length > 5) { const m = add('bot', ''); m.append(btn('Xem hết', 'search', () => runAction({ type: 'search', page: '', query: r.query }))); }
      }
      for (const x of r.actions.slice(0, 3)) if (S.dek) await runAction(x);
    } catch (e) { wait.textContent = e.message; wait.classList.add('bad'); }
    go1.disabled = false;
  };
  const go1 = ico('Gửi', 'arrow-up', () => send());
  inp.onkeydown = ev => { if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); send(); } };
  const tips = ['Kiểm tra an toàn', 'Thiếu mật khẩu', 'Tạo mật khẩu 20', 'Thêm nhanh', 'Bạn làm được gì', 'Có bao nhiêu tài khoản'];
  modal('Trợ lý', [h('p.muted.small', null, S.ai && S.ai.on ? 'AI đang bật. Tài khoản và mật khẩu được che trước khi gửi.' : 'Trợ lý có sẵn, không gửi dữ liệu ra ngoài.'), log, h('div.row', { style: 'margin-top:10px' }, tips.map(t => h('button.qc', { type: 'button', onclick: () => send(t) }, t)))], [inp, go1], { panel: true, onclose: () => { log.replaceChildren(); } }).classList.add('assist');
  add('bot', 'Chào bạn! Gõ tên tài khoản để tìm, hoặc dán “fb user1 matkhau1” để tôi tự thêm và phân loại.'); inp.focus();
}
$('aiBtn').onclick = assistant;

/* ---------- Mẫu trang quản lý ---------- */
const F = (label, type = 'text') => ({ label, type });
const TEMPLATES = [
  { name: 'Facebook', icon: 'users', color: '#1877f2', fields: [F('Email đăng ký', 'email'), F('Số điện thoại', 'phone'), F('Link trang cá nhân'), F('Mã dự phòng 2 lớp', 'textarea')] },
  { name: 'TikTok', icon: 'video', color: '#db2777', fields: [F('Email đăng ký', 'email'), F('Số điện thoại', 'phone'), F('Số người theo dõi', 'number')] },
  { name: 'Instagram', icon: 'star', color: '#c026d3', fields: [F('Email đăng ký', 'email'), F('Số điện thoại', 'phone')] },
  { name: 'Zalo', icon: 'message-circle', color: '#0284c7', fields: [F('Số điện thoại', 'phone')] },
  { name: 'Game', icon: 'gamepad-2', color: '#7c3aed', fields: [F('Tên game'), F('Máy chủ'), F('Email đăng ký', 'email')] },
  { name: 'Website', icon: 'globe', color: '#0d9488', fields: [F('Địa chỉ web'), F('Email đăng ký', 'email')] },
  { name: 'Hosting', icon: 'server', color: '#475569', fields: [F('Địa chỉ máy chủ'), F('Ngày hết hạn', 'date'), F('Khoá API', 'password')] },
  { name: 'Mua sắm', icon: 'shopping-cart', color: '#ea580c', fields: [F('Số điện thoại', 'phone'), F('Email đăng ký', 'email')] },
  { name: 'Wi-Fi', icon: 'cloud', color: '#0891b2', fields: [F('Địa điểm')] },
  { name: 'Công việc', icon: 'briefcase', color: '#4f46e5', fields: [F('Công ty'), F('Địa chỉ web')] },
  { name: 'Ngân hàng', icon: 'landmark', color: '#15803d', fields: [F('Tên ngân hàng'), F('Chủ tài khoản')], noPassword: true }
];
async function newPage(t) {
  if (livePages().some(p => norm(p.name) === norm(t.name))) return toast('Đã có trang ' + t.name + '.');
  const extra = (t.fields || []).map(f => f.label).join(', ');
  if (!await confirmBox('Tạo trang ' + t.name + '?', 'Có sẵn: Tên, Tên đăng nhập' + (t.noPassword ? '' : ', Mật khẩu') + ', Trạng thái, Ghi chú' + (extra ? '. Thêm: ' + extra : '') + '.' + (t.noPassword ? ' Không lưu mật khẩu, PIN hay OTP ngân hàng.' : ''), 'Tạo', 'main')) return;
  try { const x = await act('savePage', { name: t.name, icon: t.icon || 'folder', color: t.color || '#0ea5e9', fields: t.fields || [], noPassword: !!t.noPassword }, 'Đã tạo trang ' + t.name); closeAll(); go(x.newId); } catch (e) { fail(e); }
}
function pickTemplate() {
  const d = modal('Thêm loại tài khoản', [h('div.tpls', null, TEMPLATES.filter(t => !livePages().some(p => norm(p.name) === norm(t.name))).map(t => h('button.tpl', { type: 'button', style: '--c:' + t.color, onclick: () => { d.close(); newPage(t); } }, h('span.logo', null, svg(t.icon)), h('b', null, t.name))),
    h('button.tpl', { type: 'button', style: '--c:#64748b', onclick: () => { d.close(); editPage(); } }, h('span.logo', null, svg('plus')), h('b', null, 'Tự tạo')))]);
}

/* ---------- Cài đặt: đăng nhập riêng và AI ---------- */
async function authKeyOf(pass, salt, iter) {
  const m = await crypto.subtle.importKey('raw', enc.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(salt), iterations: iter }, m, 256));
}
function loginCard() {
  const l = S.login || {};
  const off = btn('Tắt', 'x', () => busy(off, async () => { if (!await confirmBox('Tắt đăng nhập riêng?', 'Mọi máy đang đăng nhập bằng cách này sẽ bị đăng xuất.', 'Tắt')) return; S.login = (await api('disableLogin')).login; render(); toast('Đã tắt'); }), 'del');
  return h('div.card', null, h('h3', null, 'Đăng nhập không cần Gmail'), h('p.muted.small', { style: 'margin-bottom:10px' }, l.on ? 'Đang bật. Tên đăng nhập: ' + l.user + (l.totp ? ' · có mã 2 lớp' : ' · CHƯA có mã 2 lớp') : 'Đang tắt. Bật lên để vào bằng tên + mật khẩu chính.'),
    l.owner ? h('div.row', null, btn(l.on ? 'Đổi' : 'Bật', 'key-round', setupLogin), l.on && off) : h('p.small.muted', null, 'Muốn thay đổi, hãy vào bằng link Google.'));
}
function setupLogin() {
  const user = h('input', { value: (S.login || {}).user || '', maxLength: 40, autocomplete: 'off', autocapitalize: 'none' }), pw = h('input', { type: 'password', autocomplete: 'off' });
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', secret = [...rnd(32)].map(x => abc[x & 31]).join('');
  const use = check('Dùng mã 2 lớp (nên bật)', true, () => { box.hidden = !use.input.checked; }), code = h('input', { inputMode: 'numeric', maxLength: 7, placeholder: '6 số', autocomplete: 'off' });
  const box = h('div', null, h('p.small.muted', null, '1. Mở Google Authenticator → dấu + → Nhập khoá thiết lập. 2. Dán khoá này, chọn “Dựa trên thời gian”. 3. Gõ 6 số hiện ra.'), h('div.row.no', { style: 'margin:8px 0' }, h('code.gen.grow', null, secret.replace(/(.{4})/g, '$1 ').trim()), ico('Chép khoá', 'copy', () => copy(secret, 'khoá', true))), label('Mã 6 số', code));
  const ok = check('Tôi hiểu: ai có link đều thấy trang đăng nhập, nên mật khẩu chính phải mạnh.', false);
  const save = btn('Bật', 'check', () => busy(save, async () => {
    if (!ok.input.checked) throw new Error('Hãy đánh dấu ô xác nhận.');
    if (score(pw.value) === 0) throw new Error('Mật khẩu chính quá dễ đoán để mở ra Internet. Hãy đổi mật khẩu chính trước.');
    (await unwrap(S.vault, pw.value)).fill(0);
    const salt = b64(rnd(16)), authKey = await authKeyOf(pw.value, salt, ITER);
    S.login = (await api('enableLogin', { user: user.value, salt, iter: ITER, authKey, totp: use.input.checked ? secret : '', code: code.value })).login;
    d.close(); render(); toast('Đã bật đăng nhập riêng');
  }), 'main');
  const d = modal('Đăng nhập không cần Gmail', [label('Tên đăng nhập (không dấu)', user), label('Mật khẩu chính', pw), use, box, ok], [btn('Huỷ', null, () => d.close()), save], { sticky: true, onclose: () => { pw.value = code.value = ''; } });
}
function aiCard() {
  const on = S.ai && S.ai.on, owner = (S.login || {}).owner;
  const set = async k => { S.ai = (await api('saveAiKey', { key: k })).ai; render(); toast(k ? 'Đã bật AI' : 'Đã tắt AI'); };
  const add = btn(on ? 'Đổi khoá' : 'Thêm khoá AI', 'key-round', () => {
    const i = h('input', { type: 'password', autocomplete: 'off', placeholder: 'sk-ant-…' });
    const b = btn('Lưu', 'check', () => busy(b, async () => { await set(i.value.trim()); d.close(); }), 'main');
    const d = modal('Khoá Claude API', [h('p.small.muted', { style: 'margin-bottom:10px' }, 'Tạo khoá tại platform.claude.com. Dịch vụ này tính tiền theo lượt dùng. Khoá được giữ trên Google, không trả lại trình duyệt.'), label('Khoá API', i)], [btn('Huỷ', null, () => d.close()), b], { onclose: () => { i.value = ''; } });
  });
  const off = btn('Tắt', 'x', () => busy(off, () => set('')), 'del');
  return h('div.card', null, h('h3', null, 'Trợ lý AI'), h('p.muted.small', { style: 'margin-bottom:10px' }, on ? 'AI đang bật, tối đa 100 lượt mỗi ngày.' : 'Đang dùng trợ lý có sẵn (miễn phí, không gửi dữ liệu). Thêm khoá để hỏi tự do.'), owner && h('div.row', null, add, on && off));
}
boot();
