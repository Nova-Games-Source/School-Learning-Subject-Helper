window.__novaSelf = (document.currentScript && document.currentScript.src) || '';
// ---- Nova volume: site volume slider + mute (cannot change the iPad's own volume) ----
(function () {
  if (window.novaVol) return;
  var KEYV = 'novaVolume', st = { v: 1, m: false };
  try { var o = JSON.parse(localStorage.getItem(KEYV) || 'null'); if (o && typeof o.v === 'number') { st.v = Math.min(1, Math.max(0, o.v)); st.m = !!o.m; } } catch (e) {}
  var masters = [], wins = [];
  function level() { return st.m ? 0 : st.v; }
  function save() { try { localStorage.setItem(KEYV, JSON.stringify(st)); } catch (e) {} }
  function apply() {
    masters.forEach(function (g) { try { g.gain.value = level(); } catch (e) {} });
    wins.forEach(function (w) { try { w.document.querySelectorAll('audio,video').forEach(function (m) { fix(m); }); } catch (e) {} });
  }
  function fix(m) { try { var u = m.__novaUser == null ? m.volume : m.__novaUser; m.__novaUser = u; m.__novaSet = true; m.volume = u * level(); m.__novaSet = false; } catch (e) {} }
  function hook(w) {
    try {
      if (!w || w.__novaHooked) return; w.__novaHooked = true; wins.push(w);
      if (w === window && !window.__novaRawAC) window.__novaRawAC = w.AudioContext || w.webkitAudioContext;
      ['AudioContext', 'webkitAudioContext'].forEach(function (n) {
        var AC = w[n]; if (!AC) return;
        var W = function () {
          var c = new (Function.prototype.bind.apply(AC, [null].concat([].slice.call(arguments))))();
          try { var real = c.destination, g = c.createGain(); g.gain.value = level(); g.connect(real); masters.push(g);
            Object.defineProperty(c, 'destination', { get: function () { return g; }, configurable: true }); } catch (e) {}
          return c;
        };
        W.prototype = AC.prototype; try { w[n] = W; } catch (e) {}
      });
      var HM = w.HTMLMediaElement && w.HTMLMediaElement.prototype;
      if (HM) {
        var d = Object.getOwnPropertyDescriptor(HM, 'volume');
        if (d && d.set) Object.defineProperty(HM, 'volume', {
          configurable: true,
          get: function () { return this.__novaUser == null ? d.get.call(this) : this.__novaUser; },
          set: function (x) { if (this.__novaSet) { d.set.call(this, x); return; } this.__novaUser = x; d.set.call(this, x * level()); }
        });
        var pl = HM.play; HM.play = function () { fix(this); return pl.apply(this, arguments); };
      }
      w.document.addEventListener('play', function (e) { if (e.target && e.target.tagName) fix(e.target); }, true);
    } catch (e) {}
  }
  window.novaVol = { hook: hook, level: level, set: function (v, m) { if (v != null) st.v = v; if (m != null) st.m = m; save(); apply(); }, state: st };
  hook(window);
  function ui() {
    if (document.getElementById('nova-vol')) return;
    var box = document.createElement('div'); box.id = 'nova-vol';
    box.style.cssText = 'position:fixed;top:8px;right:8px;z-index:2147482000;font:14px system-ui,sans-serif;text-align:right';
    var b = document.createElement('button'); b.type = 'button'; b.setAttribute('aria-label', 'Volume');
    b.style.cssText = 'width:38px;height:38px;border-radius:50%;border:1px solid #555;background:rgba(0,0,0,.65);color:#fff;font-size:18px;cursor:pointer;padding:0';
    var p = document.createElement('div'); p.style.cssText = 'display:none;margin-top:6px;padding:12px;border-radius:10px;border:1px solid #555;background:rgba(0,0,0,.88);color:#fff;width:190px;text-align:left';
    var lab = document.createElement('div'); lab.style.cssText = 'margin-bottom:6px';
    var r = document.createElement('input'); r.type = 'range'; r.min = 0; r.max = 100; r.style.cssText = 'width:100%;margin:0 0 10px';
    var row = document.createElement('div'); row.style.cssText = 'display:flex;gap:6px';
    function mk(t) { var x = document.createElement('button'); x.type = 'button'; x.textContent = t; x.style.cssText = 'flex:1;padding:8px 4px;border:0;border-radius:6px;color:#fff;cursor:pointer;font-size:14px'; return x; }
    var mute = mk('Mute'), un = mk('Unmute');
    row.appendChild(mute); row.appendChild(un);
    p.appendChild(lab); p.appendChild(r); p.appendChild(row);
    var note = document.createElement('div'); note.style.cssText = 'margin-top:8px;font-size:11px;color:#aaa;line-height:1.3'; note.textContent = 'This controls the website sound. Your iPad volume buttons still set the overall volume.'; p.appendChild(note);
    function sync() {
      var pc = Math.round(st.v * 100); r.value = pc; lab.textContent = st.m ? 'Volume: muted' : 'Volume: ' + pc + '%';
      b.textContent = st.m || st.v === 0 ? '\uD83D\uDD07' : st.v < 0.5 ? '\uD83D\uDD09' : '\uD83D\uDD0A';
      mute.style.background = st.m ? '#555' : '#c33'; un.style.background = st.m ? '#2a8a4a' : '#555';
    }
    b.onclick = function () { p.style.display = p.style.display === 'none' ? 'block' : 'none'; };
    r.oninput = function () { var v = r.value / 100; window.novaVol.set(v, v > 0 ? false : st.m); sync(); };
    mute.onclick = function () { window.novaVol.set(null, true); sync(); };
    un.onclick = function () { window.novaVol.set(st.v === 0 ? 0.5 : null, false); sync(); };
    box.appendChild(b); box.appendChild(p); document.body.appendChild(box); sync();
  }
  if (document.body) ui(); else document.addEventListener('DOMContentLoaded', ui);
})();
// Sign-in gate: Google (when CLIENT_ID is set) or username + password.
(function () {
  var CLIENT_ID = ''; // <-- paste your Google OAuth Web Client ID here to add the Google button
  var ALLOWED_EMAILS = []; // optional Google restriction
  var ALLOWED_DOMAINS = []; // optional Google restriction
  // Admin account: only this username + password unlocks the admin panel (stored as a salted PBKDF2 hash, not the password).
  var ADMIN_USER = 'gecko', ADMIN_SALT = 'de0b41140e6d2c8e4988b6128ed68462', ADMIN_HASH = 'bd6caf8fe087aac20b3d8b7da3b344aab354ce324ae207fee0c91be23fe8e586';
  // Supabase (free shared database). Paste the Project URL and the anon/publishable key. Empty = accounts live on each device only.
  var SUPABASE_URL = 'https://gnvblyqmjqasdumgtdzb.supabase.co', SUPABASE_KEY = 'sb_publishable_X7C0MaI1NjhlDRt-En-G8A_nTV8sZDV';
  var SESSION = 'novaAuth', USERS = 'novaUsers', DAYS = 7;
  // ---------- Online mode (Supabase): shared accounts, sign-in tracking, delete, lockdown ----------
  function sbMode(API, KEY) {
    var root = document.documentElement;
    var TOK = 'novaTok', MSG = 'novaMsg';
    var MSGS = {
      badname: 'Username: 3-20 letters, numbers or _ only.', badpass: 'Password must be 6-72 characters.',
      locked: 'The site is under lockdown. Only the admin can sign in right now.', taken: 'That username is taken.',
      bad: 'Wrong username or password.', wait: 'Too many wrong tries. Wait 5 minutes and try again.',
      deleted: 'This account was removed by the admin.', badcode: 'Wrong recovery code.', invalid: ''
    };
    var token = null, adminBtn, adminPanel, usersView, usersTimer, locked = false, lockBtn;
    function ready(f) { if (document.body) f(); else document.addEventListener('DOMContentLoaded', f); }
    function el(tag, css, txt) { var e = document.createElement(tag); if (css) e.style.cssText = css; if (txt != null) e.textContent = txt; return e; }
    function ss(k, v) { try { if (v === undefined) return sessionStorage.getItem(k); if (v === null) sessionStorage.removeItem(k); else sessionStorage.setItem(k, v); } catch (e) {} return null; }
    var actx = null, pingBase = null;
    function unlockAudio() {
      try {
        if (!actx) { var AC = window.__novaRawAC || window.AudioContext || window.webkitAudioContext; if (AC) actx = new AC(); }
        if (actx && actx.state === 'suspended') actx.resume();
      } catch (e) {}
    }
    ['pointerdown', 'touchstart', 'keydown', 'click'].forEach(function (ev) { document.addEventListener(ev, unlockAudio, { passive: true }); });
    function playPing() {
      try {
        unlockAudio(); if (!actx) return;
        var t0 = actx.currentTime, i;
        for (i = 0; i < 6; i++) {
          [[988, 0], [1319, 0.14]].forEach(function (n) {
            var o = actx.createOscillator(), g = actx.createGain(), st = t0 + i * 0.5 + n[1];
            o.type = 'square'; o.frequency.value = n[0]; o.connect(g); g.connect(actx.destination);
            g.gain.setValueAtTime(0.0001, st); g.gain.exponentialRampToValueAtTime(1, st + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, st + 0.22);
            o.start(st); o.stop(st + 0.24);
          });
        }
      } catch (e) {}
    }
    function handlePing(r) {
      if (!r || typeof r.ping !== 'number') return;
      if (pingBase === null) { pingBase = r.ping; return; }
      if (r.ping > pingBase) { pingBase = r.ping; playPing(); }
    }
    function rpc(fn, args) {
      var h = { 'Content-Type': 'application/json', apikey: KEY };
      if (KEY.indexOf('eyJ') === 0) h.Authorization = 'Bearer ' + KEY;
      var ctl = window.AbortController ? new AbortController() : null, t = setTimeout(function () { if (ctl) ctl.abort(); }, 12000);
      return fetch(API.replace(/\/$/, '') + '/rest/v1/rpc/' + fn, { method: 'POST', headers: h, body: JSON.stringify(args || {}), signal: ctl ? ctl.signal : undefined })
        .then(function (r) { clearTimeout(t); if (!r.ok) throw new Error('http ' + r.status); return r.json(); });
    }
    function stop(text) {
      ready(function () {
        var o = el('div', 'position:fixed;inset:0;z-index:2147483647;background:#000;color:#fff;display:flex;align-items:center;justify-content:center;font-family:sans-serif;text-align:center;padding:16px;visibility:visible');
        o.appendChild(el('p', 'max-width:320px', text)); document.body.appendChild(o); root.style.visibility = 'visible';
      });
    }

    // ---------- features: banner, hidden games, messages, play counts, admin tools ----------
    var BASE = (window.__novaSelf || location.href).replace(/[?#].*$/, '').replace(/[^\/]*$/, '');
    var gamesP = null;
    function games() {
      if (gamesP) return gamesP;
      gamesP = fetch(BASE + 'select.html').then(function (r) { return r.text(); }).then(function (t) {
        var d = new DOMParser().parseFromString(t, 'text/html'), list = [], titles = {};
        var bs = d.querySelectorAll('#game-buttons > .button');
        Array.prototype.forEach.call(bs, function (b) { titles[b.getAttribute('data-title') || ''] = 1; });
        Array.prototype.forEach.call(bs, function (b) {
          var m = (b.getAttribute('onclick') || '').match(/game-pages\/([^.']+)\.html/); if (!m) return;
          var im = b.querySelector('img'), dt = b.getAttribute('data-title') || m[1], al = im ? (im.getAttribute('alt') || '') : '';
          list.push({ slug: m[1], title: (al && al !== dt && !titles[al]) ? al : dt, img: im ? BASE + im.getAttribute('src') : '', page: BASE + 'pages/game-pages/' + m[1] + '.html' });
        });
        return list;
      }).catch(function () { gamesP = null; return []; });
      return gamesP;
    }
    function slugHere() { var m = location.pathname.match(/\/game-pages\/([^\/.]+)\.html$/); return m ? m[1] : null; }
    var bannerBar = null, msgBase = null, played = false;
    function applyBanner(text) {
      var seenKey = 'novaBannerX';
      if (!text || ss(seenKey) === text) { if (bannerBar) { bannerBar.remove(); bannerBar = null; } return; }
      if (bannerBar && bannerBar.__t === text) return;
      if (bannerBar) bannerBar.remove();
      bannerBar = el('div', 'position:fixed;top:0;left:0;right:0;z-index:2147481500;background:#ffd23f;color:#111;font:15px system-ui,sans-serif;padding:8px 52px 8px 12px;text-align:center;box-shadow:0 2px 8px #0006');
      bannerBar.__t = text; bannerBar.appendChild(el('span', '', text));
      var x = el('button', 'position:absolute;right:8px;top:4px;border:0;background:transparent;font-size:22px;cursor:pointer;color:#111', '×'); x.setAttribute('aria-label', 'Close');
      x.onclick = function () { ss(seenKey, text); bannerBar.remove(); bannerBar = null; };
      bannerBar.appendChild(x); ready(function () { document.body.appendChild(bannerBar); });
    }
    function showMsg(text) {
      ready(function () {
        var o = el('div', 'position:fixed;inset:0;z-index:2147483200;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;padding:16px');
        var b = el('div', 'background:#fff;color:#111;border-radius:14px;padding:18px;width:min(380px,100%);font:16px system-ui,sans-serif');
        b.appendChild(el('div', 'font-weight:700;font-size:18px;margin-bottom:8px', 'Message from the admin'));
        b.appendChild(el('div', 'margin-bottom:14px;word-break:break-word', text));
        var ok = el('button', 'padding:10px 18px;border:0;border-radius:8px;background:#063a5c;color:#fff;font-size:16px;cursor:pointer', 'OK'); ok.onclick = function () { o.remove(); };
        b.appendChild(ok); o.appendChild(b); document.body.appendChild(o);
      });
    }
    function applyState(r, first) {
      if (!r || !r.ok) return;
      applyBanner(r.banner || '');
      var hid = (r.hidden || '').split(',').filter(Boolean);
      if (window.novaAuth) { window.novaAuth.hidden = hid; window.novaAuth.banner = r.banner || ''; }
      try { document.dispatchEvent(new Event('novastate')); } catch (e) {}
      var slug = slugHere();
      if (slug && hid.indexOf(slug) >= 0 && !r.admin) { location.replace(BASE + 'select.html'); return; }
      if (slug && first && !document.getElementById('nova-report')) ready(function () {
        var tb = document.querySelector('.taskbar'); if (!tb) return;
        var rb = document.createElement('button'); rb.id = 'nova-report'; rb.type = 'button'; rb.textContent = 'Report problem';
        rb.onclick = function () {
          if (!confirm('Tell the admin that "' + document.title + '" is broken?')) return;
          rpc('nova_request_game', { p_token: token, p_text: '[Broken game] ' + document.title + ' (' + slug + ')' }).then(function (x) {
            alert(x && x.ok ? 'Thanks! The admin was told.' : x && x.error === 'limit' ? 'You have sent a lot of messages today. Try again tomorrow.' : 'Could not send that.');
          }).catch(function () { alert('Could not reach the server.'); });
        };
        tb.appendChild(rb);
      });
      if (slug && first && !played) { played = true; rpc('nova_play', { p_token: token, p_slug: slug }).catch(function () {}); }
      if (typeof r.msg_at === 'number' && r.msg_at > 0) {
        var seen = 0; try { seen = +localStorage.getItem('novaMsgSeen_' + r.user) || 0; } catch (e) {}
        if (msgBase === null) { msgBase = true; if (!seen) { try { localStorage.setItem('novaMsgSeen_' + r.user, String(r.msg_at)); } catch (e) {} seen = r.msg_at; } }
        if (r.msg_at > seen && r.msg) { try { localStorage.setItem('novaMsgSeen_' + r.user, String(r.msg_at)); } catch (e) {} showMsg(r.msg); }
      }
    }
    function overlay(title, wide) {
      var v = el('div', 'position:fixed;inset:0;z-index:2147483001;background:#000;color:#fff;font:14px sans-serif;overflow:auto;padding:16px');
      var top = el('div', 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px');
      var close = el('button', 'padding:8px 14px;border-radius:6px;border:0;background:#555;color:#fff;cursor:pointer', 'Close');
      close.onclick = function () { v.remove(); };
      top.appendChild(el('h2', 'margin:0', title)); top.appendChild(close);
      var info = el('p', 'color:#aaa;margin:0 0 10px', 'Loading...'), body = el('div');
      v.appendChild(top); v.appendChild(info); v.appendChild(body); document.body.appendChild(v);
      return { info: info, body: body, close: close };
    }
    function btn(t, bg, f) { var b = el('button', 'padding:8px 14px;border-radius:6px;border:0;color:#fff;cursor:pointer;background:' + bg, t); b.onclick = f; return b; }
    function fail() { alert('Could not reach the server.'); }
    function openBanner() {
      var o = overlay('Announcement banner'); o.info.textContent = 'This message shows at the top of every page for everyone until you clear it.';
      var ta = el('textarea', 'width:100%;height:90px;padding:10px;border-radius:8px;border:1px solid #555;background:#111;color:#fff;font:16px sans-serif'); ta.maxLength = 300;
      rpc('nova_check', { p_token: token }).then(function (r) { if (r && r.ok) ta.value = r.banner || ''; });
      var bar = el('div', 'display:flex;gap:8px;margin-top:10px');
      bar.appendChild(btn('Save banner', '#2a9d4a', function () { rpc('nova_admin_set_banner', { p_token: token, p_text: ta.value }).then(function (r) { o.info.textContent = r && r.ok ? 'Saved. People will see it within about 15 seconds.' : 'Could not save.'; }).catch(fail); }));
      bar.appendChild(btn('Clear banner', '#c33', function () { ta.value = ''; rpc('nova_admin_set_banner', { p_token: token, p_text: '' }).then(function (r) { o.info.textContent = r && r.ok ? 'Banner cleared.' : 'Could not clear.'; }).catch(fail); }));
      o.body.appendChild(ta); o.body.appendChild(bar);
    }
    function openHidden() {
      var o = overlay('Hide / show games');
      Promise.all([games(), rpc('nova_check', { p_token: token })]).then(function (a) {
        var list = a[0], hid = ((a[1] && a[1].hidden) || '').split(',').filter(Boolean);
        o.info.textContent = 'Hidden games disappear for everyone except you. ' + hid.length + ' hidden right now.';
        var q = el('input', 'width:100%;padding:10px;margin-bottom:8px;border-radius:8px;border:1px solid #555;background:#111;color:#fff;font-size:16px'); q.placeholder = 'Search games...'; o.body.appendChild(q);
        var box = el('div'); o.body.appendChild(box);
        function draw() {
          box.textContent = ''; var f = q.value.toLowerCase();
          list.filter(function (g) { return g.title.toLowerCase().indexOf(f) >= 0; }).sort(function (x, y) { return x.title.localeCompare(y.title); }).forEach(function (g) {
            var h = hid.indexOf(g.slug) >= 0, row = el('div', 'display:flex;justify-content:space-between;align-items:center;border:1px solid #333;border-radius:8px;padding:8px 10px;margin:6px 0;gap:8px');
            row.appendChild(el('span', h ? 'color:#888;text-decoration:line-through' : '', g.title + (h ? '  (hidden)' : '')));
            row.appendChild(btn(h ? 'Show' : 'Hide', h ? '#2a9d4a' : '#c33', function () {
              rpc('nova_admin_set_hidden', { p_token: token, p_slug: g.slug, p_hidden: !h }).then(function (r) { if (r && r.ok) { hid = r.hidden.split(',').filter(Boolean); if (window.novaAuth) window.novaAuth.hidden = hid; try { document.dispatchEvent(new Event('novastate')); } catch (e) {} draw(); } else alert('Could not change that game.'); }).catch(fail);
            }));
            box.appendChild(row);
          });
        }
        q.oninput = draw; draw();
      }).catch(function () { o.info.textContent = 'Could not load.'; });
    }
    function openHistory() {
      var o = overlay('Sign-in history');
      rpc('nova_admin_history', { p_token: token, p_limit: 200 }).then(function (r) {
        if (!r || !r.ok) { o.info.textContent = 'Could not load.'; return; }
        o.info.textContent = 'Latest ' + r.rows.length + ' sign-ins (kept for 90 days).';
        r.rows.forEach(function (x) { o.body.appendChild(el('div', 'border-bottom:1px solid #222;padding:6px 0', x.username + '   -   ' + (x.kind === 'signup' ? 'created account' : 'signed in') + '   -   ' + fmt(x.at))); });
      }).catch(function () { o.info.textContent = 'Could not reach the server.'; });
      rpc('nova_admin_users', { p_token: token }).then(function (r) {
        if (!r || !r.ok) return; var cut = Date.now() - 14 * 864e5;
        var idle = r.users.filter(function (u) { return !u.admin && !u.deleted && (!u.seen && !u.last || Math.max(u.seen ? +new Date(u.seen) : 0, u.last ? +new Date(u.last) : 0) < cut); });
        if (idle.length) { var b = el('div', 'margin:0 0 12px;padding:10px;border:1px solid #6b5300;border-radius:8px;color:#ffd23f'); b.textContent = 'Inactive for 14+ days: ' + idle.map(function (u) { return u.username; }).join(', '); o.body.insertBefore(b, o.body.firstChild); }
      });
    }
    function openChats() {
      var o = overlay('Chats (admin view)');
      function list() {
        o.body.textContent = ''; o.info.textContent = 'Loading...';
        rpc('nova_admin_chats', { p_token: token }).then(function (r) {
          if (!r || !r.ok) { o.info.textContent = 'Could not load.'; return; }
          o.info.textContent = r.rows.length + ' chats. Tap Read to see messages. Messages are kept for 30 days.';
          r.rows.forEach(function (c) {
            var row = el('div', 'border:1px solid #333;border-radius:8px;padding:10px;margin:8px 0');
            row.appendChild(el('div', 'font-weight:bold', c.name + '   (code ' + c.code + ')'));
            row.appendChild(el('div', 'color:#aaa;margin:4px 0', 'Owner: ' + c.owner + '   Members: ' + (c.members || '') + '   Messages: ' + c.count));
            var bar = el('div', 'display:flex;gap:8px;flex-wrap:wrap');
            bar.appendChild(btn('Read', '#2a6df0', function () { read(c); }));
            bar.appendChild(btn('Delete chat', '#c33', function () {
              if (!confirm('Delete this whole chat for everyone?')) return;
              rpc('nova_admin_chat_delete', { p_token: token, p_code: c.code }).then(function (x) { if (x && x.ok) list(); else alert('Could not delete.'); }).catch(fail);
            }));
            row.appendChild(bar); o.body.appendChild(row);
          });
        }).catch(function () { o.info.textContent = 'Could not reach the server.'; });
      }
      function read(c) {
        o.body.textContent = ''; o.info.textContent = 'Loading messages...';
        o.body.appendChild(btn('Back to chats', '#555', list));
        var box = el('div', 'margin-top:10px'); o.body.appendChild(box);
        rpc('nova_admin_chat_msgs', { p_token: token, p_code: c.code }).then(function (r) {
          if (!r || !r.ok) { o.info.textContent = 'Could not load.'; return; }
          o.info.textContent = c.name + ' - latest ' + r.rows.length + ' messages';
          r.rows.forEach(function (m) {
            var line = el('div', 'border-bottom:1px solid #222;padding:6px 0;display:flex;gap:8px;justify-content:space-between;align-items:flex-start');
            line.appendChild(el('div', 'word-break:break-word', m.username + '  (' + fmt(m.at) + '):  ' + m.body));
            line.appendChild(btn('Delete', '#555', function () { rpc('nova_admin_chat_delete', { p_token: token, p_code: c.code, p_msg: m.id }).then(function () { line.remove(); }).catch(fail); }));
            box.appendChild(line);
          });
        }).catch(function () { o.info.textContent = 'Could not reach the server.'; });
      }
      list();
    }
    function openRequests() {
      var o = overlay('Game requests');
      function load() {
        rpc('nova_admin_requests', { p_token: token }).then(function (r) {
          if (!r || !r.ok) { o.info.textContent = 'Could not load.'; return; }
          o.info.textContent = r.rows.length + ' request' + (r.rows.length === 1 ? '' : 's'); o.body.textContent = '';
          r.rows.forEach(function (x) {
            var row = el('div', 'border:1px solid #333;border-radius:8px;padding:10px;margin:8px 0;display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap');
            var l = el('div', 'min-width:200px;word-break:break-word'); l.appendChild(el('div', 'font-weight:bold', x.text)); l.appendChild(el('div', 'color:#aaa', x.username + ' - ' + fmt(x.at)));
            row.appendChild(l); row.appendChild(btn('Done / remove', '#555', function () { rpc('nova_admin_clear_request', { p_token: token, p_id: x.id }).then(load).catch(fail); }));
            o.body.appendChild(row);
          });
        }).catch(function () { o.info.textContent = 'Could not reach the server.'; });
      }
      load();
    }
    function openPopular() {
      var o = overlay('Popular games');
      Promise.all([games(), rpc('nova_popular', { p_token: token, p_limit: 30 })]).then(function (a) {
        var names = {}; a[0].forEach(function (g) { names[g.slug] = g.title; });
        var r = a[1]; if (!r || !r.ok) { o.info.textContent = 'Could not load.'; return; }
        o.info.textContent = r.rows.length ? 'Each player counts once per game every 10 minutes.' : 'No plays counted yet.';
        r.rows.forEach(function (x, i) { o.body.appendChild(el('div', 'border-bottom:1px solid #222;padding:6px 0', (i + 1) + '.  ' + (names[x.slug] || x.slug) + '   -   ' + x.plays + ' play' + (x.plays === 1 ? '' : 's'))); });
      }).catch(function () { o.info.textContent = 'Could not reach the server.'; });
    }

    function gate(note) {
      ready(function () {
        var mode = 'in';
        var o = el('div', 'position:fixed;inset:0;z-index:2147483647;background:#000;color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;font-family:sans-serif;text-align:center;visibility:visible;padding:16px;overflow:auto');
        var inp = 'display:block;width:260px;max-width:100%;box-sizing:border-box;margin:8px auto;padding:10px;border-radius:6px;border:1px solid #444;background:#111;color:#fff;font-size:16px';
        var title = el('p', 'margin:0 0 16px;color:#aaa', 'Sign in to continue');
        var banner = el('p', 'margin:0 0 12px;color:#ffb347;display:none', MSGS.locked);
        var form = el('form'), user = el('input', inp), pass = el('input', inp), pass2 = el('input', inp + ';display:none'), code = el('input', inp + ';display:none');
        user.placeholder = 'Username'; user.autocomplete = 'username'; user.autocapitalize = 'off'; user.setAttribute('autocorrect', 'off');
        pass.type = 'password'; pass.placeholder = 'Password'; pass.autocomplete = 'current-password';
        pass2.type = 'password'; pass2.placeholder = 'Confirm password'; pass2.autocomplete = 'new-password';
        code.placeholder = 'Recovery code (XXXX-XXXX-XXXX-XXXX)'; code.autocomplete = 'off'; code.autocapitalize = 'characters'; code.setAttribute('autocorrect', 'off');
        var go = el('button', 'margin-top:8px;padding:10px 28px;border-radius:6px;border:0;background:#2d6cff;color:#fff;font-size:16px;cursor:pointer', 'Sign in'); go.type = 'submit';
        [user, pass, pass2, code, go].forEach(function (n) { form.appendChild(n); });
        var swap = el('a', 'color:#7aa7ff;cursor:pointer', 'New here? Create an account'), rec = el('a', 'color:#7aa7ff;cursor:pointer', 'Recover account');
        var msg = el('p', 'color:#f66;margin:12px 0 0;min-height:1.2em;max-width:300px', note || '');
        var p1 = el('p', 'margin:14px 0 0'), p2 = el('p', 'margin:8px 0 0'); p1.appendChild(swap); p2.appendChild(rec);
        [el('h1', 'margin:0 0 6px', 'Nova Games'), title, banner, form, p1, p2, msg].forEach(function (n) { o.appendChild(n); });
        document.body.appendChild(o); root.style.visibility = 'visible';
        function render() {
          var up = mode === 'up', rc = mode === 'rec';
          title.textContent = up ? 'Create your account' : rc ? 'Recover your account' : 'Sign in to continue';
          pass2.style.display = (up || rc) ? 'block' : 'none'; code.style.display = rc ? 'block' : 'none';
          pass.placeholder = rc ? 'New password' : 'Password'; pass.autocomplete = (up || rc) ? 'new-password' : 'current-password';
          go.textContent = up ? 'Create account' : rc ? 'Reset password' : 'Sign in';
          swap.textContent = mode === 'in' ? 'New here? Create an account' : 'Back to sign in'; p2.style.display = mode === 'in' ? '' : 'none';
          msg.textContent = '';
        }
        swap.onclick = function () { mode = mode === 'in' ? 'up' : 'in'; render(); };
        rec.onclick = function () { mode = 'rec'; render(); };
        rpc('nova_status').then(function (s) { if (s && s.locked) banner.style.display = 'block'; }).catch(function () {});
        function done(r) {
          if (!r || !r.ok) { msg.textContent = (r && MSGS[r.error]) || 'Something went wrong. Try again.'; go.disabled = false; return; }
          ss(TOK, r.token);
          if (r.recovery) {
            form.style.display = 'none'; p1.style.display = 'none'; p2.style.display = 'none';
            title.textContent = 'Account created! Save your recovery code:';
            var box = el('div');
            box.appendChild(el('div', 'font-size:24px;letter-spacing:2px;font-family:monospace;background:#111;border:1px solid #444;border-radius:6px;padding:14px;margin:8px 0', r.recovery));
            box.appendChild(el('p', 'color:#aaa;max-width:300px;margin:8px auto', 'Write this down or screenshot it. It is the only way to reset your password if you forget it. It will not be shown again.'));
            var ok = el('button', 'margin-top:8px;padding:10px 28px;border-radius:6px;border:0;background:#2d6cff;color:#fff;font-size:16px;cursor:pointer', 'I saved it, continue');
            ok.onclick = function () { location.reload(); }; box.appendChild(ok); o.insertBefore(box, msg);
          } else location.reload();
        }
        form.onsubmit = function (e) {
          e.preventDefault(); msg.textContent = '';
          var name = user.value.trim().toLowerCase(), pw = pass.value;
          if (name.length < 3) { msg.textContent = MSGS.badname; return; }
          if (pw.length < 6) { msg.textContent = MSGS.badpass; return; }
          if (mode !== 'in' && pass2.value !== pw) { msg.textContent = 'Passwords do not match.'; return; }
          go.disabled = true;
          var call = mode === 'up' ? rpc('nova_signup', { p_user: name, p_pass: pw })
            : mode === 'rec' ? rpc('nova_recover', { p_user: name, p_code: code.value, p_pass: pw })
            : rpc('nova_login', { p_user: name, p_pass: pw });
          call.then(done).catch(function () { msg.textContent = 'Could not reach the server. Check your connection.'; go.disabled = false; });
        };
      });
    }

    function adminUI() {
      var bs = 'display:block;width:100%;margin:6px 0;padding:9px;border-radius:6px;border:0;color:#fff;font-size:14px;cursor:pointer;background:#2d6cff';
      adminBtn = el('button', 'position:fixed;left:12px;bottom:12px;z-index:2147483000;padding:8px 14px;border-radius:8px;border:1px solid #444;background:#111;color:#fff;font:14px sans-serif;cursor:pointer;opacity:.85', 'Admin');
      adminPanel = el('div', 'display:none;position:fixed;left:12px;bottom:56px;z-index:2147483000;width:260px;max-width:calc(100vw - 24px);padding:14px;border-radius:10px;border:1px solid #444;background:#111;color:#fff;font:14px sans-serif');
      var users = el('button', bs, 'Users & sign-ins'), ads = el('button', bs, 'Ad requests'); lockBtn = el('button', bs, ''); var out = el('button', bs + ';background:#555', 'Sign out');
      var ban = el('button', bs, 'Announcement banner'), hid = el('button', bs, 'Hide / show games'), his = el('button', bs, 'Sign-in history'), req = el('button', bs, 'Game requests'), pop = el('button', bs, 'Popular games'), cha = el('button', bs, 'Chats');
      adminPanel.style.maxHeight = 'calc(100vh - 80px)'; adminPanel.style.overflowY = 'auto';
      adminPanel.appendChild(el('div', 'font-weight:bold;margin-bottom:6px', 'Admin panel'));
      [users, his, ads, req, ban, hid, pop, cha, lockBtn, out].forEach(function (b) { adminPanel.appendChild(b); });
      ads.onclick = openAds; ban.onclick = openBanner; hid.onclick = openHidden; his.onclick = openHistory; req.onclick = openRequests; pop.onclick = openPopular; cha.onclick = openChats;
      syncLock();
      adminBtn.onclick = function () { adminPanel.style.display = adminPanel.style.display === 'none' ? 'block' : 'none'; };
      users.onclick = openUsers;
      lockBtn.onclick = function () {
        var on = !locked;
        if (!confirm(on ? 'Lock the whole website for everyone except you?' : 'End the lockdown and let everyone back in?')) return;
        rpc('nova_admin_set_lock', { p_token: token, p_locked: on }).then(function (r) { if (r && r.ok) { locked = on; syncLock(); } else alert('Could not change lockdown.'); })
          .catch(function () { alert('Could not reach the server.'); });
      };
      out.onclick = function () { ss(TOK, null); location.reload(); };
      document.body.appendChild(adminBtn); document.body.appendChild(adminPanel);
    }
    function syncLock() { if (!lockBtn) return; lockBtn.textContent = locked ? 'Lockdown is ON - tap to end' : 'Start lockdown'; lockBtn.style.background = locked ? '#c33' : '#2d6cff'; }
    var adsView;
    function openAds() {
      if (adsView) return;
      adsView = el('div', 'position:fixed;inset:0;z-index:2147483001;background:#000;color:#fff;font:14px sans-serif;overflow:auto;padding:16px');
      var top = el('div', 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px');
      var close = el('button', 'padding:8px 14px;border-radius:6px;border:0;background:#555;color:#fff;cursor:pointer', 'Close');
      close.onclick = function () { adsView.remove(); adsView = null; };
      top.appendChild(el('h2', 'margin:0', 'Ad requests')); top.appendChild(close);
      var info = el('p', 'color:#aaa;margin:0 0 10px', 'Loading...'), list = el('div');
      adsView.appendChild(top); adsView.appendChild(info); adsView.appendChild(list); document.body.appendChild(adsView);
      function setStatus(id, st) {
        rpc('nova_admin_ad_set', { p_token: token, p_id: id, p_status: st }).then(function (r) { if (r && r.ok) load(); else alert('Could not change that ad.'); })
          .catch(function () { alert('Could not reach the server.'); });
      }
      function load() {
        rpc('nova_admin_ads', { p_token: token }).then(function (r) {
          if (!r || !r.ok) { info.textContent = 'Could not load ad requests.'; return; }
          var pend = r.ads.filter(function (x) { return x.status === 'pending'; }).length;
          info.textContent = pend + ' waiting for your decision, ' + r.ads.length + ' total';
          list.textContent = '';
          r.ads.forEach(function (x) {
            var row = el('div', 'border:1px solid #333;border-radius:8px;padding:10px;margin:8px 0');
            var img = el('img', 'max-width:100%;max-height:220px;display:block;border-radius:6px;margin-bottom:8px'); img.src = x.image;
            row.appendChild(img);
            row.appendChild(el('div', 'font-weight:bold;word-break:break-all', x.site + '  (' + x.status + ')'));
            var a = el('a', 'color:#6cf;word-break:break-all', x.link); a.href = x.link; a.target = '_blank'; a.rel = 'noopener noreferrer'; row.appendChild(a);
            row.appendChild(el('div', 'color:#aaa;margin:4px 0 8px', 'Requested by ' + x.user + ' on ' + fmt(x.at)));
            var bar = el('div', 'display:flex;gap:8px;flex-wrap:wrap');
            function b(t, bg, st, ask) { var q = el('button', 'padding:8px 14px;border-radius:6px;border:0;color:#fff;cursor:pointer;background:' + bg, t); q.onclick = function () { if (ask && !confirm(ask)) return; setStatus(x.id, st); }; bar.appendChild(q); }
            if (x.status !== 'approved') b('Accept', '#2a9d4a', 'approved');
            if (x.status === 'approved') b('Take down', '#b8860b', 'rejected');
            if (x.status === 'pending') b('Decline', '#c33', 'rejected');
            b('Delete', '#555', 'deleted', 'Delete this ad request for good?');
            row.appendChild(bar); list.appendChild(row);
          });
        }).catch(function () { info.textContent = 'Could not reach the server.'; });
      }
      load();
    }
    function fmt(t) { try { return t ? new Date(t).toLocaleString() : '-'; } catch (e) { return '-'; } }
    function openUsers() {
      if (usersView) return;
      usersView = el('div', 'position:fixed;inset:0;z-index:2147483001;background:#000;color:#fff;font:14px sans-serif;overflow:auto;padding:16px');
      var top = el('div', 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px');
      var close = el('button', 'padding:8px 14px;border-radius:6px;border:0;background:#555;color:#fff;cursor:pointer', 'Close');
      top.appendChild(el('h2', 'margin:0', 'Users & sign-ins')); top.appendChild(close);
      var info = el('p', 'color:#aaa;margin:0 0 10px', 'Loading...'), list = el('div');
      usersView.appendChild(top); usersView.appendChild(info); usersView.appendChild(list); document.body.appendChild(usersView);
      function load() {
        rpc('nova_admin_users', { p_token: token }).then(function (r) {
          if (!r || !r.ok) { info.textContent = 'Could not load users.'; return; }
          info.textContent = r.users.length + ' account' + (r.users.length === 1 ? '' : 's');
          list.textContent = '';
          r.users.forEach(function (x) {
            var row = el('div', 'border:1px solid #333;border-radius:8px;padding:10px;margin:8px 0;display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap');
            var left = el('div', 'min-width:200px');
            var nm = el('div', 'font-weight:bold;word-break:break-all;display:flex;align-items:center;gap:8px');
            var on = !!x.online && !x.deleted;
            nm.appendChild(el('span', 'display:inline-block;width:12px;height:12px;border-radius:50%;flex:none;background:' + (on ? '#2ee06a' : '#666') + (on ? ';box-shadow:0 0 6px #2ee06a' : '')));
            nm.appendChild(el('span', '', x.username + (x.admin ? '  (admin)' : '') + (x.exempt && !x.deleted ? '  (allowed during lockdown)' : '') + (x.deleted ? '  (deleted)' : '')));
            left.appendChild(nm);
            left.appendChild(el('div', 'color:' + (on ? '#2ee06a' : '#aaa'), on ? 'online now' : (x.seen ? 'last online ' + fmt(x.seen) : 'not seen online yet')));
            left.appendChild(el('div', 'color:#aaa', 'signed in ' + x.count + ' time(s)'));
            left.appendChild(el('div', 'color:#aaa', 'created ' + fmt(x.created)));
            left.appendChild(el('div', 'color:#aaa', 'last sign-in ' + fmt(x.last)));
            row.appendChild(left);
            if (!x.admin) {
              var bw = el('div', 'display:flex;gap:8px;flex-wrap:wrap');
              var bst = 'padding:8px 14px;border-radius:6px;border:0;color:#fff;cursor:pointer;background:';
              var fail = function () { alert('Could not reach the server.'); };
              var b = el('button', bst + (x.deleted ? '#2d6cff' : '#c33'), x.deleted ? 'Restore' : 'Delete');
              b.onclick = function () {
                if (!x.deleted && !confirm('Delete the account "' + x.username + '"? They will be signed out and blocked. You can restore it later.')) return;
                rpc('nova_admin_set_deleted', { p_token: token, p_user: x.username, p_deleted: !x.deleted }).then(load).catch(fail);
              };
              bw.appendChild(b);
              if (!x.deleted) {
                var mg = el('button', bst + '#0f7b8a', 'Message');
                mg.onclick = function () {
                  var t = prompt('Message to ' + x.username + ' (up to 200 letters). It pops up on their screen:'); if (!t || !t.trim()) return;
                  rpc('nova_admin_send', { p_token: token, p_user: x.username, p_text: t }).then(function (r) { mg.textContent = r && r.ok ? 'Sent!' : 'Failed'; setTimeout(function () { mg.textContent = 'Message'; }, 1500); }).catch(fail);
                };
                bw.appendChild(mg);
                var pg = el('button', bst + '#8a4fff', 'Ping');
                pg.onclick = function () {
                  rpc('nova_admin_ping', { p_token: token, p_user: x.username }).then(function (r) {
                    pg.textContent = r && r.ok ? 'Pinged!' : 'Failed'; setTimeout(function () { pg.textContent = 'Ping'; }, 1500);
                  }).catch(fail);
                };
                bw.appendChild(pg);
              }
              if (x.deleted) {
                var pb = el('button', bst + '#7a0f14', 'Delete forever');
                pb.onclick = function () {
                  if (!confirm('PERMANENTLY delete "' + x.username + '"? You will NOT be able to restore this account.')) return;
                  if (!confirm('Last check: delete "' + x.username + '" forever?')) return;
                  rpc('nova_admin_purge', { p_token: token, p_user: x.username }).then(function (r) { if (!r || !r.ok) alert('Could not delete the account.'); load(); }).catch(fail);
                };
                bw.appendChild(pb);
              } else {
                var eb = el('button', bst + (x.exempt ? '#555' : '#2a8a4a'), x.exempt ? 'Remove lockdown pass' : 'Allow during lockdown');
                eb.onclick = function () {
                  rpc('nova_admin_set_exempt', { p_token: token, p_user: x.username, p_exempt: !x.exempt }).then(load).catch(fail);
                };
                bw.appendChild(eb);
              }
              row.appendChild(bw);
            }
            list.appendChild(row);
          });
        }).catch(function () { info.textContent = 'Could not reach the server.'; });
      }
      load(); usersTimer = setInterval(load, 5000);
      close.onclick = function () { clearInterval(usersTimer); usersView.parentNode.removeChild(usersView); usersView = null; };
    }

    function recheck() {
      rpc('nova_check', { p_token: token }).then(function (r) {
        if (!r || !r.ok) { ss(MSG, MSGS[r && r.error] || ''); ss(TOK, null); location.reload(); }
        else { handlePing(r); applyState(r, false); if (r.admin) { locked = !!r.locked; syncLock(); } }
      }).catch(function () {});
    }
    token = ss(TOK);
    if (!token) { root.style.visibility = 'hidden'; gate(ss(MSG) || ''); ss(MSG, null); return; }
    // Signed-in visitors see the page right away; the server check runs in the background (faster game loading).
    rpc('nova_check', { p_token: token }).then(function (r) {
      if (r && r.ok) {
        handlePing(r);
        window.novaAuth = {
          user: r.user, admin: !!r.admin,
          call: function (fn, args) { args = args || {}; args.p_token = token; return rpc(fn, args); },
          signOut: function () { ss(TOK, null); location.reload(); },
          deleteAccount: function () {
            if (r.admin) { alert('The admin account cannot be deleted.'); return; }
            if (!confirm('Delete your account "' + r.user + '"? This cannot be undone.')) return;
            var pw = prompt('Type your password to confirm:'); if (!pw) return;
            rpc('nova_delete_self', { p_token: token, p_pass: pw }).then(function (d) {
              if (d && d.ok) { ss(TOK, null); alert('Your account was deleted.'); location.reload(); }
              else alert(d && d.error === 'bad' ? 'Wrong password.' : d && d.error === 'wait' ? 'Too many wrong tries. Wait 5 minutes.' : 'Could not delete the account.');
            }).catch(function () { alert('Could not reach the server.'); });
          }
        };
        window.novaAuth.games = games; window.novaAuth.hidden = [];
        applyState(r, true);
        root.style.visibility = 'visible';
        if (r.admin) { locked = !!r.locked; ready(adminUI); }
        setInterval(recheck, 15000);
      } else { ss(TOK, null); gate(MSGS[r && r.error] || ''); }
    }).catch(function () { stop('Could not reach the sign-in server. Check your connection and reload.'); });
  }
  if (SUPABASE_URL && SUPABASE_KEY) { sbMode(SUPABASE_URL, SUPABASE_KEY); return; }
  function get(k) { try { return JSON.parse(localStorage.getItem(k) || 'null'); } catch (e) { return null; } }
  function set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } }
  // Sign-in lasts only for this browser tab/session; reopening the site asks again.
  try { localStorage.removeItem(SESSION); } catch (e) {}
  var a = null;
  try { a = JSON.parse(sessionStorage.getItem(SESSION) || 'null'); } catch (e) {}
  if (a && a.exp * 1000 > Date.now()) {
    window.novaAuth = {
      user: a.user, admin: !!a.admin,
      signOut: function () { try { sessionStorage.removeItem(SESSION); } catch (e) {} location.reload(); },
      deleteAccount: function () {
        if (a.admin) { alert('The admin account cannot be deleted.'); return; }
        if (!confirm('Delete your account "' + a.user + '"? This cannot be undone.')) return;
        var pw = prompt('Type your password to confirm:'); if (!pw) return;
        var users = get(USERS) || {}, u = users[a.user];
        if (!u) { alert('Account not found on this device.'); return; }
        hash(u.salt, pw).then(function (h) {
          if (h !== u.hash) { alert('Wrong password.'); return; }
          delete users[a.user]; set(USERS, users);
          try { sessionStorage.removeItem(SESSION); } catch (e) {} alert('Your account was deleted.'); location.reload();
        });
      }
    };
    if (a.admin && a.user === ADMIN_USER) {
      var addBtn = function () { adminUI(); };
      if (document.body) addBtn(); else document.addEventListener('DOMContentLoaded', addBtn);
    }
    return;
  }
  var root = document.documentElement;
  root.style.visibility = 'hidden';

  function adminUI() {
    if (document.getElementById('novaAdminBtn')) return;
    var b = document.createElement('button');
    b.id = 'novaAdminBtn'; b.textContent = 'Admin';
    b.style.cssText = 'position:fixed;left:12px;bottom:12px;z-index:2147483000;padding:8px 14px;border-radius:8px;border:1px solid #444;background:#111;color:#fff;font:14px sans-serif;cursor:pointer;opacity:.85';
    var p = document.createElement('div');
    p.style.cssText = 'display:none;position:fixed;left:12px;bottom:56px;z-index:2147483000;width:280px;max-width:calc(100vw - 24px);padding:14px;border-radius:10px;border:1px solid #444;background:#111;color:#fff;font:14px sans-serif';
    p.innerHTML = '<div style="font-weight:bold;margin-bottom:8px">Admin panel</div><p id="novaAdminBody" style="color:#aaa;margin:0 0 10px">Buttons coming soon.</p><button id="novaAdminOut" style="padding:8px 14px;border-radius:6px;border:0;background:#c33;color:#fff;cursor:pointer">Sign out</button>';
    b.onclick = function () { p.style.display = p.style.display === 'none' ? 'block' : 'none'; };
    document.body.appendChild(b); document.body.appendChild(p);
    document.getElementById('novaAdminOut').onclick = function () { try { sessionStorage.removeItem(SESSION); } catch (e) {} location.reload(); };
  }
  function adminHash(pw) {
    return crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']).then(function (k) {
      return crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode(ADMIN_SALT), iterations: 200000, hash: 'SHA-256' }, k, 256);
    }).then(hex);
  }
  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }
  function hash(salt, pw) {
    return crypto.subtle.digest('SHA-256', new TextEncoder().encode(salt + ':' + pw)).then(hex);
  }
  function newCode() {
    var al = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', r = crypto.getRandomValues(new Uint8Array(16)), c = '';
    for (var i = 0; i < 16; i++) { c += al[r[i] % al.length]; if (i % 4 === 3 && i < 15) c += '-'; }
    return c;
  }
  function normCode(c) { return c.toUpperCase().replace(/[^A-Z0-9]/g, ''); }
  function login(name, admin) {
    try { sessionStorage.setItem(SESSION, JSON.stringify({ user: name, admin: !!admin, exp: Date.now() / 1000 + DAYS * 86400 })); } catch (e) {}
    location.reload();
  }

  function build() {
    var mode = 'in';
    var o = document.createElement('div');
    o.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:#000;color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;font-family:sans-serif;text-align:center;visibility:visible;padding:16px';
    var inp = 'display:block;width:260px;max-width:100%;box-sizing:border-box;margin:8px auto;padding:10px;border-radius:6px;border:1px solid #444;background:#111;color:#fff;font-size:16px';
    o.innerHTML =
      '<h1 style="margin:0 0 6px">Nova Games</h1>' +
      '<p id="nTitle" style="margin:0 0 16px;color:#aaa">Sign in to continue</p>' +
      '<div id="nGoogle"></div>' +
      '<form id="nForm" autocomplete="on">' +
      '<input id="nUser" style="' + inp + '" placeholder="Username" autocomplete="username" autocapitalize="off" autocorrect="off">' +
      '<input id="nPass" type="password" style="' + inp + '" placeholder="Password" autocomplete="current-password">' +
      '<input id="nPass2" type="password" style="' + inp + ';display:none" placeholder="Confirm password" autocomplete="new-password">' +
      '<input id="nCode" style="' + inp + ';display:none" placeholder="Recovery code (XXXX-XXXX-XXXX-XXXX)" autocomplete="off" autocapitalize="characters" autocorrect="off">' +
      '<button id="nGo" type="submit" style="margin-top:8px;padding:10px 28px;border-radius:6px;border:0;background:#2d6cff;color:#fff;font-size:16px;cursor:pointer">Sign in</button>' +
      '</form>' +
      '<p style="margin:14px 0 0"><a id="nSwap" href="#" style="color:#7aa7ff">New here? Create an account</a></p>' +
      '<p style="margin:8px 0 0"><a id="nRec" href="#" style="color:#7aa7ff">Recover account</a></p>' +
      '<p id="nMsg" style="color:#f66;margin:12px 0 0;min-height:1.2em"></p>';
    document.body.appendChild(o);
    root.style.visibility = 'visible';
    function $(id) { return document.getElementById(id); }
    function msg(t) { $('nMsg').textContent = t; }
    function render() {
      var c = mode === 'up', r = mode === 'rec';
      $('nForm').style.display = '';
      $('nTitle').textContent = c ? 'Create your account' : r ? 'Recover your account' : 'Sign in to continue';
      $('nPass2').style.display = (c || r) ? 'block' : 'none';
      $('nCode').style.display = r ? 'block' : 'none';
      $('nPass').placeholder = r ? 'New password' : 'Password';
      $('nPass').autocomplete = (c || r) ? 'new-password' : 'current-password';
      $('nGo').textContent = c ? 'Create account' : r ? 'Reset password' : 'Sign in';
      $('nSwap').textContent = mode === 'in' ? 'New here? Create an account' : 'Back to sign in';
      $('nRec').style.display = mode === 'in' ? '' : 'none';
      msg('');
    }
    $('nSwap').onclick = function (e) { e.preventDefault(); mode = mode === 'in' ? 'up' : 'in'; render(); };
    $('nRec').onclick = function (e) { e.preventDefault(); mode = 'rec'; render(); };
    $('nForm').onsubmit = function (e) {
      e.preventDefault();
      var name = $('nUser').value.trim().toLowerCase(), pw = $('nPass').value;
      if (!window.crypto || !crypto.subtle) { msg('This browser cannot sign in securely. Use HTTPS.'); return; }
      if (name.length < 3) { msg('Username must be at least 3 characters.'); return; }
      if (pw.length < 6) { msg('Password must be at least 6 characters.'); return; }
      var users = get(USERS) || {};
      if (mode === 'up') {
        if ($('nPass2').value !== pw) { msg('Passwords do not match.'); return; }
        if (name === ADMIN_USER || users[name]) { msg('That username is taken. Sign in instead.'); return; }
        var salt = hex(crypto.getRandomValues(new Uint8Array(16)));
        var code = newCode();
        Promise.all([hash(salt, pw), hash(salt, 'rec:' + normCode(code))]).then(function (hs) {
          users[name] = { salt: salt, hash: hs[0], rec: hs[1] };
          if (!set(USERS, users)) { msg('Could not save your account (private mode?).'); return; }
          $('nForm').style.display = 'none'; $('nSwap').parentNode.style.display = 'none'; $('nRec').parentNode.style.display = 'none';
          $('nTitle').textContent = 'Account created! Save your recovery code:';
          var box = document.createElement('div');
          box.innerHTML = '<div style="font-size:24px;letter-spacing:2px;font-family:monospace;background:#111;border:1px solid #444;border-radius:6px;padding:14px;margin:8px 0">' + code + '</div><p style="color:#aaa;max-width:300px;margin:8px auto">Write this down or screenshot it. It is the only way to reset your password if you forget it. It will not be shown again.</p><button id="nDone" style="margin-top:8px;padding:10px 28px;border-radius:6px;border:0;background:#2d6cff;color:#fff;font-size:16px;cursor:pointer">I saved it, continue</button>';
          $('nTitle').parentNode.insertBefore(box, $('nMsg'));
          $('nDone').onclick = function () { login(name); };
        });
      } else if (mode === 'rec') {
        var u2 = users[name];
        if (!u2 || !u2.rec) { msg('No recovery code is set up for that username on this device.'); return; }
        if ($('nPass2').value !== pw) { msg('Passwords do not match.'); return; }
        hash(u2.salt, 'rec:' + normCode($('nCode').value)).then(function (h) {
          if (h !== u2.rec) { msg('Wrong recovery code.'); return; }
          return hash(u2.salt, pw).then(function (ph) { u2.hash = ph; set(USERS, users); login(name); });
        });
      } else {
        if (name === ADMIN_USER) {
          adminHash(pw).then(function (h) { if (h === ADMIN_HASH) login(name, true); else msg('Wrong password.'); });
          return;
        }
        var u = users[name];
        if (!u) { msg('No account with that username on this device. Create one.'); return; }
        hash(u.salt, pw).then(function (h) { if (h === u.hash) login(name); else msg('Wrong password.'); });
      }
    };
    if (CLIENT_ID) {
      var s = document.createElement('script');
      s.src = 'https://accounts.google.com/gsi/client';
      s.onload = function () {
        google.accounts.id.initialize({
          client_id: CLIENT_ID,
          callback: function (r) {
            try {
              var p = JSON.parse(atob(r.credential.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
              var dom = (p.email || '').split('@')[1];
              if ((ALLOWED_EMAILS.length && ALLOWED_EMAILS.indexOf(p.email) < 0) ||
                  (ALLOWED_DOMAINS.length && ALLOWED_DOMAINS.indexOf(dom) < 0)) { msg('That Google account is not allowed.'); return; }
              login(p.email);
            } catch (err) { msg('Google sign-in failed. Try again.'); }
          }
        });
        google.accounts.id.renderButton($('nGoogle'), { theme: 'filled_blue', size: 'large' });
        $('nGoogle').style.marginBottom = '12px';
      };
      document.head.appendChild(s);
    }
  }
  if (document.body) build(); else document.addEventListener('DOMContentLoaded', build);
})();
