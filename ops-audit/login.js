(() => {
  const KEYS = /*KEYS*/{}, ROUNDS = /*ROUNDS*/1, IDLE = 10 * 60e3, LONGEST = 8 * 3600e3;
  const $ = (id) => document.getElementById(id), msg = $('m'), btn = $('b');
  if (window.top !== window.self) { $('f').remove(); document.body.textContent = 'الصفحة دي مش بتفتح جوه موقع تاني.'; return; }
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)), enc = new TextEncoder(), dec = new TextDecoder(), S = crypto.subtle;
  const policy = window.trustedTypes ? trustedTypes.createPolicy('ops', {createHTML: (x) => x, createScript: (x) => x}) : {createHTML: (x) => x, createScript: (x) => x};
  let bad = 0;
  const say = (t, err) => { msg.className = err ? 'e' : ''; msg.textContent = t; };
  const open = async (pk, url) => {
    const r = await fetch(url, {cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer'}); if (!r.ok) throw new Error(url);
    const b = new Uint8Array(await r.arrayBuffer()), name = enc.encode(url);
    const k = await S.importKey('raw', await S.decrypt({name: 'RSA-OAEP'}, pk, b.slice(0, 512)), 'AES-GCM', false, ['decrypt']);
    const p = new Uint8Array(await S.decrypt({name: 'AES-GCM', iv: b.slice(512, 524), additionalData: name}, k, b.slice(524)));
    const n = new DataView(p.buffer).getUint32(0);
    return JSON.parse(dec.decode(await new Response(new Blob([p.slice(4, 4 + n)]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()));
  };
  // Data leaves the screen before the reload, which can hang on a slow network. Only the first call counts.
  let shut = false; const lock = () => { if (shut) return; shut = true; delete window.dash; document.body.textContent = 'الصفحة اتقفلت. لحظة…'; location.reload(); };
  const guard = () => {
    // A touch renews the time only if it has not run out already (a laptop that slept runs no timers). No touch renews LONGEST.
    const born = Date.now(); let last = born; const check = () => { const now = Date.now(); if (now - last <= IDLE && now - born <= LONGEST) return true; lock(); return false; }, seen = () => { if (check()) last = Date.now(); };
    ['pointerdown', 'keydown', 'scroll', 'pointermove'].forEach((e) => addEventListener(e, seen, {passive: true, capture: true}));
    setInterval(check, 15e3); document.addEventListener('visibilitychange', check);
    // The button locks every open tab of this page. Running out of time locks one tab only, or a forgotten tab would shut the one in use.
    const tabs = new BroadcastChannel('ops-audit'); tabs.onmessage = lock;
    const b = document.createElement('button'); b.id = 'lock'; b.type = 'button'; b.textContent = 'اقفل'; b.onclick = () => { tabs.postMessage('lock'); lock(); }; return b;
  };
  addEventListener('pageshow', (e) => { if (e.persisted) lock(); });
  $('f').addEventListener('submit', async (e) => {
    e.preventDefault(); btn.disabled = true; say('لحظة…'); let pk;
    try {
      const u = $('u').value.trim().toLowerCase(), pass = $('p').value.toUpperCase().replace(/[^A-Z0-9]/g, ''); $('p').value = '';
      const id = [...new Uint8Array(await S.digest('SHA-256', enc.encode('ops-audit:' + u)))].map((x) => x.toString(16).padStart(2, '0')).join('').slice(0, 16), w = KEYS[id] || Object.values(KEYS)[0];
      const base = await S.importKey('raw', enc.encode(u + ':' + pass), 'PBKDF2', false, ['deriveKey']);
      const k = await S.deriveKey({name: 'PBKDF2', salt: b64(w.s), iterations: ROUNDS, hash: 'SHA-512'}, base, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
      pk = await S.importKey('pkcs8', await S.decrypt({name: 'AES-GCM', iv: b64(w.i)}, k, b64(w.k)), {name: 'RSA-OAEP', hash: 'SHA-256'}, false, ['decrypt']);
    } catch (x) {
      bad += 1; const s = Math.min(300, 2 ** bad); say('اسم المستخدم أو كلمة السر غلط. استنى ' + s + ' ثانية.', 1); setTimeout(() => { btn.disabled = false; say(''); }, s * 1e3); return;
    }
    let shown = false;
    try {
      say('بحمّل البيانات…'); const [app, data] = await Promise.all([open(pk, 'app.enc'), open(pk, 'data.enc')]); pk = null;
      const b = guard(); shown = true;  // the lock runs before any of the data reaches the screen
      document.head.querySelectorAll('style').forEach((x) => x.remove());
      app.css.forEach((c) => { const s = document.createElement('style'); s.textContent = c; document.head.append(s); });
      document.body.className = 'app'; document.body.innerHTML = policy.createHTML('<div id="dash-root">' + app.html + '</div>'); window.DATA = data;
      app.js.forEach((c) => { const s = document.createElement('script'); s.textContent = policy.createScript(c); document.body.append(s); }); document.body.append(b);
    } catch (x) {
      console.error(x); if (shown) { delete window.DATA; delete window.dash; document.body.textContent = 'الدخول صح، بس الصفحة ماكملتش. حدّثها وادخل تاني.'; return; }
      say('الدخول صح، بس البيانات ماتحملتش. جرّب تاني بعد شوية.', 1); btn.disabled = false;
    }
  });
})();
