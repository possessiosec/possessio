// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
// Possessio Console. Everything a component or a sensor sent is shown as text
// (textContent), never as markup: the CSP has no inline script and this file
// never writes innerHTML.
'use strict';
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var lang = localStorage.getItem('possessio.lang') || (/^pt/i.test(navigator.language) ? 'pt-BR' : 'en');
  // Teto de aplicações por borda (BK-CD92): o servidor manda max_apps na tela de aplicações; 128 até lá.
  var maxAppsSeen = 128;
  var state = { op: null, role: null, screens: [], timer: null, sel: null, enrollToken: null, posture: null, view: null, ptimer: null };

  function t(k, vars) {
    var s = (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k;
    if (vars) Object.keys(vars).forEach(function (v) { s = s.split('{' + v + '}').join(String(vars[v])); });
    return s;
  }
  function el(tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (a) {
      if (a === 'text') e.textContent = attrs[a];
      else if (a === 'on') Object.keys(attrs.on).forEach(function (ev) { e.addEventListener(ev, attrs.on[ev]); });
      else if (attrs[a] !== undefined && attrs[a] !== null && attrs[a] !== false) e.setAttribute(a, attrs[a]);
    });
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined) continue;
      if (Array.isArray(c)) c.forEach(function (x) { if (x) e.appendChild(typeof x === 'string' ? document.createTextNode(x) : x); });
      else e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return e;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function show(node) { var m = clear($('main')); m.appendChild(node); m.focus(); }

  // ---- base64url and the WebAuthn wire ----
  function fromB64(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
    var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u.buffer;
  }
  function toB64(buf) {
    var u = new Uint8Array(buf), s = ''; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function api(path, body) {
    var opt = { credentials: 'same-origin', headers: {} };
    if (body !== undefined) { opt.method = 'POST'; opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    return fetch(path, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { return { status: r.status, body: j }; });
    });
  }
  function passkeysUsable() { return window.isSecureContext && window.PublicKeyCredential && navigator.credentials; }

  // ---- language ----
  function applyLang() {
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-t]').forEach(function (n) { n.textContent = t(n.getAttribute('data-t')); });
    document.querySelectorAll('[data-lang]').forEach(function (b) { b.setAttribute('aria-pressed', b.getAttribute('data-lang') === lang ? 'true' : 'false'); });
  }
  document.querySelectorAll('[data-lang]').forEach(function (b) {
    b.addEventListener('click', function () { lang = b.getAttribute('data-lang'); localStorage.setItem('possessio.lang', lang); applyLang(); applyTheme(); if (state.role) $('whoRole').textContent = t('role.' + state.role); loadPosture(); route(); });
  });

  // ---- sign-in and enrollment ----
  function logoBox() { return document.querySelector('.brand .logo').cloneNode(true); }
  // passkeyAgain repeats the passkey sign-in in place (a recent MFA for sensitive steps, BK-RSUP18).
  function passkeyAgain() {
    if (!passkeysUsable()) return Promise.reject(new Error(t('login.unsupported')));
    return api('/api/login/begin', {}).then(function (r) {
      if (r.status !== 200) throw new Error(t('login.fail'));
      var pk = r.body.publicKey;
      pk.challenge = fromB64(pk.challenge);
      pk.allowCredentials = (pk.allowCredentials || []).map(function (c) { return { type: c.type, id: fromB64(c.id) }; });
      return navigator.credentials.get({ publicKey: pk }).then(function (cred) {
        return api('/api/login/finish', { ceremony: r.body.ceremony, id: toB64(cred.rawId),
          clientDataJSON: toB64(cred.response.clientDataJSON), authenticatorData: toB64(cred.response.authenticatorData),
          signature: toB64(cred.response.signature) });
      });
    }).then(function (f) { if (f.status !== 200) throw new Error(t('login.fail')); });
  }
  function loginView() {
    $('nav').hidden = true; $('who').hidden = true; $('post').hidden = true; $('attack').hidden = true;
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var go = el('button', { type: 'button', 'class': 'btn pri big', text: t('login.passkey') });
    go.addEventListener('click', function () {
      if (!passkeysUsable()) { msg.className = 'msg err'; msg.textContent = t('login.unsupported'); return; }
      go.disabled = true; msg.className = 'msg'; msg.textContent = t('login.wait');
      api('/api/login/begin', {}).then(function (r) {
        if (r.status === 409) throw new Error(t('login.none'));
        if (r.status !== 200) throw new Error(t('login.fail'));
        var pk = r.body.publicKey;
        pk.challenge = fromB64(pk.challenge);
        pk.allowCredentials = (pk.allowCredentials || []).map(function (c) { return { type: c.type, id: fromB64(c.id) }; });
        return navigator.credentials.get({ publicKey: pk }).then(function (cred) {
          return api('/api/login/finish', { ceremony: r.body.ceremony, id: toB64(cred.rawId),
            clientDataJSON: toB64(cred.response.clientDataJSON), authenticatorData: toB64(cred.response.authenticatorData),
            signature: toB64(cred.response.signature) });
        });
      }).then(function (f) {
        if (f.status !== 200) throw new Error(t('login.fail'));
        boot();
      }).catch(function (e) { go.disabled = false; msg.className = 'msg err'; msg.textContent = (e && e.message && e.message.indexOf(' ') > 0) ? e.message : t('login.fail'); });
    });
    var sso = el('button', { type: 'button', 'class': 'btn big', disabled: 'disabled', title: t('login.ssoOff'), text: t('login.sso') + ' · ' + t('login.ssoOff') });
    sso.addEventListener('click', function () { ssoGo('/api/oidc/begin', sso, msg); });
    show(el('div', { 'class': 'login' }, el('div', { 'class': 'lbox' }, logoBox(), el('h2', { text: t('login.title') }),
      el('p', { 'class': 'note', text: t('login.sub') + ' · ' + location.host }), go,
      sso, msg, el('p', { 'class': 'note', text: t('login.note') }))));
    if (state.ssoMsg) { msg.className = 'msg ' + (state.ssoMsg === 'ok' ? 'ok' : 'err'); msg.textContent = t('sso.' + state.ssoMsg); state.ssoMsg = null; }
    api('/api/signin-options').then(function (o) {
      if (o.status !== 200 || !o.body.sso) return;
      sso.disabled = false; sso.removeAttribute('title');
      sso.textContent = o.body.label ? t('login.ssoWith', { name: o.body.label }) : t('login.sso');
    });
  }
  // ssoGo starts company sign-in (or linking) and leaves for the provider's page.
  function ssoGo(path, btn, msg) {
    btn.disabled = true; msg.className = 'msg'; msg.textContent = t('login.wait');
    api(path, {}).then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      if (r.status !== 200 || !/^https?:\/\//.test(r.body.url || '')) throw new Error(r.status === 409 ? t('login.none') : t('sso.unreachable'));
      location.assign(r.body.url);
    }).catch(function (e) { btn.disabled = false; msg.className = 'msg err'; msg.textContent = (e && e.message) || t('sso.unreachable'); });
  }

  function enrollView() {
    $('nav').hidden = true; $('who').hidden = true; $('post').hidden = true; $('attack').hidden = true;
    var name = el('input', { type: 'text', autocomplete: 'username', spellcheck: 'false', maxlength: '64', 'aria-label': t('enroll.name') });
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var go = el('button', { type: 'button', 'class': 'btn pri big', text: t('enroll.go') });
    go.addEventListener('click', function () {
      var n = name.value.trim();
      if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(n)) { msg.className = 'msg err'; msg.textContent = t('enroll.badname'); return; }
      if (!passkeysUsable()) { msg.className = 'msg err'; msg.textContent = t('login.unsupported'); return; }
      go.disabled = true; msg.className = 'msg'; msg.textContent = t('login.wait');
      api('/api/enroll/begin', { token: state.enrollToken, name: n }).then(function (r) {
        if (r.status === 409) throw new Error(t('enroll.taken'));
        if (r.status !== 200) throw new Error(t('enroll.fail'));
        var pk = r.body.publicKey;
        pk.challenge = fromB64(pk.challenge); pk.user.id = fromB64(pk.user.id);
        pk.excludeCredentials = (pk.excludeCredentials || []).map(function (c) { return { type: c.type, id: fromB64(c.id) }; });
        return navigator.credentials.create({ publicKey: pk }).then(function (cred) {
          return api('/api/enroll/finish', { ceremony: r.body.ceremony, id: toB64(cred.rawId),
            clientDataJSON: toB64(cred.response.clientDataJSON), attestationObject: toB64(cred.response.attestationObject) });
        });
      }).then(function (f) {
        if (f.status !== 200) throw new Error(t('enroll.fail'));
        state.enrollToken = null; history.replaceState(null, '', location.pathname); boot(); // sem rota: o assistente abre sozinho para o primeiro admin
      }).catch(function (e) { go.disabled = false; msg.className = 'msg err'; msg.textContent = (e && e.message && e.message.indexOf(' ') > 0) ? e.message : t('enroll.fail'); });
    });
    show(el('div', { 'class': 'login' }, el('div', { 'class': 'lbox' }, logoBox(), el('h2', { text: t('enroll.title') }),
      el('p', { 'class': 'note', text: t('enroll.sub') }), el('label', { 'class': 'fl' }, t('enroll.name'), name), go, msg)));
    name.focus();
  }

  // ---- shell ----
  // Sidebar groups collapse and expand; the choice is kept locally.
  function collapsed() { try { return JSON.parse(localStorage.getItem('possessio.nav.collapsed') || '{}') || {}; } catch (e) { return {}; } }
  function nav() {
    var n = clear($('nav')), groups = {}, order = [], closed = collapsed();
    state.screens.forEach(function (s) { if (s.id === 'login') return; if (!groups[s.group]) { groups[s.group] = []; order.push(s.group); } groups[s.group].push(s); });
    order.forEach(function (g) {
      var on = groups[g].filter(function (s) { return s.available; }).length;
      var btn = el('button', { type: 'button', 'class': 'grp', 'aria-expanded': closed[g] ? 'false' : 'true' },
        el('span', { 'class': 'chev', text: '▾' }), el('span', { text: t('group.' + g) }), el('span', { 'class': 'cnt', text: on + '/' + groups[g].length }));
      var items = el('div', { 'class': 'items', hidden: closed[g] ? 'hidden' : null });
      groups[g].forEach(function (s) {
        items.appendChild(el('a', { href: '#/' + s.id, 'class': s.available ? null : 'off', 'data-id': s.id, title: s.available ? null : t('code.' + s.code) },
          el('span', { 'class': 'dot ' + (s.available ? 'on' : 'c-' + s.code) }), el('span', { text: t('screen.' + s.id) }),
          s.available ? null : el('span', { 'class': 'tag', text: t('tag.off') })));
      });
      btn.addEventListener('click', function () {
        var c = collapsed(), now = btn.getAttribute('aria-expanded') === 'true';
        btn.setAttribute('aria-expanded', now ? 'false' : 'true'); items.hidden = now;
        if (now) c[g] = 1; else delete c[g];
        localStorage.setItem('possessio.nav.collapsed', JSON.stringify(c));
      });
      n.appendChild(btn); n.appendChild(items);
    });
    n.hidden = false;
  }
  function mark(id) { document.querySelectorAll('nav a').forEach(function (a) { a.setAttribute('aria-current', a.getAttribute('data-id') === id ? 'page' : 'false'); }); }

  function route() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    if (state.enrollToken) return enrollView();
    if (!state.op) return loginView();
    var id = (location.hash.match(/^#\/([a-z0-9-]+)/) || [])[1] || 'home';
    state.view = null;
    if (id === 'attack') return attackView();
    var s = state.screens.filter(function (x) { return x.id === id; })[0] || state.screens.filter(function (x) { return x.id === 'sensors'; })[0];
    nav(); mark(s.id);
    if (s.id === 'sensors' && s.available) return sensorsView();
    if (s.id === 'map' && s.available) return mapView();
    if (s.id === 'protections' && s.available) return protectionsView();
    if (s.id === 'posture' && s.available) return postureView();
    if (s.id === 'accounts' && s.available) return accountsView();
    if (s.id === 'setup' && s.available) return setupView();
    if (s.id === 'apps' && s.available) return appsView();
    if (s.id === 'ban' && s.available) return banView();
    if (s.id === 'front' && s.available) return frontView();
    if (s.id === 'deception' && s.available) return deceptionView();
    if (s.id === 'advisor' && s.available) return advisorView();
    if (s.id === 'overview' && s.available) return overviewView();
    if (s.id === 'routes' && s.available) return routesView();
    if (s.id === 'waf' && s.available) return wafView();
    if (s.id === 'csp' && s.available) return cspView();
    if (s.id === 'enroll' && s.available) return agentsView();
    if (s.id === 'fence' && s.available) return fenceView();
    if (s.id === 'audit' && s.available) return auditView();
    if (s.id === 'backup' && s.available) return backupView();
    if (s.id === 'siem' && s.available) return siemView();
    if (s.id === 'operators' && s.available) return operatorsView();
    if (s.id === 'support' && s.available) return supportView();
    if (s.id === 'remote-support' && s.available) return remoteSupportView();
    if (s.id === 'history' && s.available) return historyView();
    if (s.id === 'profile' && s.available) return profileView();
    if (s.id === 'keys' && s.available) return keysView();
    if (s.id === 'home' && s.available) return homeView();
    if (s.id === 'storage' && s.available) return storageView();
    if (s.id === 'updates' && s.available) return updatesView();
    if (s.id === 'l7' && s.available) return l7View();
    if (s.id === 'install' && s.available) return installView();
    if (s.id === 'pki' && s.available) return pkiView();
    if (s.id === 'devices' && s.available) return devicesView();
    if (s.id === 'policy' && s.available) return policyStatusView();
    if (s.id === 'challenge' && s.available) return challengeScreen();
    if (s.id === 'guard' && s.available) return guardScreen();
    if (s.id === 'egress' && s.available) return egressScreen();
    if (s.id === 'parameters' && s.available) return parametersView();
    if (s.id === 'containment' && s.available) return containmentView();
    unavailableView(s);
  }

  function unavailableView(s) {
    show(el('div', null, el('h2', { text: t('screen.' + s.id) }),
      el('div', { 'class': 'box unavail' }, el('h3', { text: t('unavail.title') }), I18N.en['unavail.' + s.id + '.what'] ? [el('p', { text: t('unavail.' + s.id + '.what') }), el('p', { text: t('unavail.' + s.id + '.today') }), el('p', { text: t('unavail.' + s.id + '.on') })] : el('p', { text: t('unavail.body') }),
        el('dl', { 'class': 'kv' }, el('dt', { text: t('unavail.who') }), el('dd', null, el('code', { text: s.component })),
          el('dt', { text: t('unavail.state') }), el('dd', null, el('span', { 'class': 'pill', text: t('code.' + s.code) })),
          s.reason ? el('dt', { text: t('unavail.why') }) : null, s.reason ? el('dd', { text: I18N.en['unavail.' + s.id + '.why'] ? t('unavail.' + s.id + '.why') : s.reason }) : null))));
  }

  // ---- sensors ----
  function ago(iso, now) {
    if (!iso || iso.indexOf('0001-') === 0) return t('never');
    var d = Math.max(0, Math.round((new Date(now) - new Date(iso)) / 1000));
    var v = d < 90 ? d + ' s' : d < 5400 ? Math.round(d / 60) + ' min' : d < 172800 ? Math.round(d / 3600) + ' h' : Math.round(d / 86400) + ' d';
    return t('ago', { n: v });
  }
  function when(iso) {
    if (!iso || iso.indexOf('0001-') === 0) return t('never');
    return new Date(iso).toLocaleString(lang, { dateStyle: 'short', timeStyle: 'medium' });
  }
  function status(h) { return el('span', { 'class': 'st ' + ({ ok: 'ok', alarm: 'bad', silent: 'bad' }[h.status] || 'off'), text: t('st.' + h.status) }); }
  function chain(h) {
    var cls = { verified: 'ok', gap: 'warn', restarted: 'warn' }[h.chain] || 'off';
    return el('span', null, el('span', { 'class': 'st ' + cls, text: t('chain.' + h.chain) }), ' ', el('span', { 'class': 'note', text: t('seq', { n: h.last_seq }) }));
  }
  function evText(e) {
    var parts = [];
    var head = e.alarm ? t('al.' + e.alarm) : e.event ? (I18N.en['evn.' + e.event] ? t('evn.' + e.event) : e.event) : t('ev.' + e.result);
    parts.push(el('b', { text: head }));
    if (e.sensor) parts.push(' · ', el('code', { text: e.sensor }));
    if (e.claimed) parts.push(' ', el('span', { 'class': 'note', text: t('ev.claimed') }));
    if (e.path) parts.push(' · ', el('code', { text: e.path }));
    if (e.indicators && e.indicators.length) parts.push(' · ' + t('indicators') + ': ', el('code', { text: e.indicators.join(', ') }));
    if (e.evaluated_on) parts.push(' · ' + t('evaluated_on') + ' ' + e.evaluated_on);
    if (e.reason) parts.push(' · ', el('code', { text: e.reason }));
    if (e.port) parts.push(' · :' + e.port);
    return el('span', null, parts);
  }
  function events(list) {
    if (!list || !list.length) return el('p', { 'class': 'empty', text: t('no.events') });
    return el('ul', { 'class': 'events' }, list.slice(0, 60).map(function (e) { return el('li', null, el('time', { text: when(e.at) }), evText(e)); }));
  }
  function detail(h) {
    var kv = [
      [t('d.sensor'), (h.version || '?') + ' · ' + (h.arch || '?')], [t('d.tier'), h.tier || '?'], [t('d.analysis'), h.analysis_mode || '?'],
      [t('d.first'), when(h.first_seen)], [t('d.lastseq'), t('seq', { n: h.last_seq }) + ' · ' + when(h.last_seen)],
      [t('d.counters'), t('d.counters.v', { d: h.dropped, r: h.rejected, p: h.pending, u: h.unreadable, e: h.errors })]];
    if (h.gaps) kv.push([t('d.gaps'), t('d.gaps.v', { n: h.gaps, s: h.last_gap_size || '?', t: when(h.last_gap_at) })]);
    if (h.restarts) kv.push([t('d.restarts'), String(h.restarts)]);
    if (h.claimed_refusals) kv.push([t('d.refusals'), h.claimed_refusals + ' · ' + h.last_refusal]);
    if (h.binary_sha256) kv.push([t('d.binary'), h.binary_sha256]);
    var dl = el('dl', { 'class': 'kv' });
    kv.forEach(function (p) { dl.appendChild(el('dt', { text: p[0] })); dl.appendChild(el('dd', { text: String(p[1]) })); });
    return el('div', { 'class': 'box' }, el('h3', null, el('code', { text: h.sensor }), ' ', status(h)), dl,
      h.status === 'silent' ? el('p', { 'class': 'note', text: t('d.silence') }) : null,
      el('h3', { text: t('events.host'), style: null }), events(h.events));
  }
  function sensorsView() {
    var root = el('div', null, el('h2', { text: t('sensors.title') }), el('span', { 'class': 'sub', text: t('sensors.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body);
    show(root);
    function draw(d) {
      clear(body);
      var hosts = d.hosts || [];
      var beating = hosts.filter(function (h) { return h.status !== 'silent'; }).length;
      var alarms = hosts.filter(function (h) { return h.status === 'alarm'; }).length;
      var src = d.source || {};
      body.appendChild(el('div', { 'class': 'kpis' },
        el('div', { 'class': 'kpi' }, el('span', { 'class': 'v', text: String(hosts.length) }), el('span', { 'class': 'l', text: t('k.servers') })),
        el('div', { 'class': 'kpi ' + (beating === hosts.length ? 'good' : 'warn') }, el('span', { 'class': 'v', text: beating + ' / ' + hosts.length }), el('span', { 'class': 'l', text: t('k.beating') })),
        el('div', { 'class': 'kpi ' + (alarms ? 'bad' : 'good') }, el('span', { 'class': 'v', text: String(alarms) }), el('span', { 'class': 'l', text: t('k.alarms') })),
        el('div', { 'class': 'kpi ' + (d.unattributed_refusals ? 'warn' : '') }, el('span', { 'class': 'v', text: String(d.unattributed_refusals || 0) }), el('span', { 'class': 'l', text: t('k.refused') }))));
      body.appendChild(el('p', { 'class': 'note' }, el('span', { 'class': 'st ' + (src.readable ? 'ok' : 'bad'), text: src.readable ? t('src.ok') : t('src.bad') }), ' ',
        el('code', { text: src.path || '' }), ' · ', src.readable ? t('src.lines', { n: d.lines, b: d.bad_lines }) : t('src.' + (src.error || 'unreadable')),
        ' · ' + when(src.last_read)));
      if (!hosts.length) { body.appendChild(el('div', { 'class': 'box' }, el('p', { 'class': 'empty', text: t('no.hosts') }))); }
      else {
        var tb = el('tbody');
        hosts.forEach(function (h) {
          var tr = el('tr', { 'class': 'click' + (state.sel === h.sensor ? ' sel' : ''), tabindex: '0' },
            el('td', null, el('code', { text: h.sensor })), el('td', { text: h.os ? h.os + (h.arch ? ' · ' + h.arch : '') : '?' }),
            el('td', { text: ago(h.last_heartbeat, d.now) }), el('td', null, chain(h)), el('td', null, status(h)),
            el('td', { text: (h.version || '?') + (h.tier ? ' · ' + h.tier : '') }));
          var pick = function () { state.sel = h.sensor; draw(d); };
          tr.addEventListener('click', pick);
          tr.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
          tb.appendChild(tr);
        });
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
          [t('th.server'), t('th.system'), t('th.heartbeat'), t('th.chain'), t('th.status'), t('th.sensor')].map(function (x) { return el('th', { text: x }); }))), tb)));
        var sel = hosts.filter(function (h) { return h.sensor === state.sel; })[0] || hosts[0];
        state.sel = sel.sensor;
        tb.querySelectorAll('tr')[hosts.indexOf(sel)].classList.add('sel');
        body.appendChild(el('div', { 'class': 'grid2' }, detail(sel), el('div', { 'class': 'box' }, el('h3', { text: t('events.recent') }), events(d.events))));
      }
    }
    function load() {
      api('/api/sensors').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        if (r.status === 200) draw(r.body);
      });
    }
    load();
    state.timer = setInterval(load, 5000);
  }

  // ---- fence: state from the fence's own reports; orders are signed by the operator, outside the console ----
  var FSTEPS = ['none', 'planned', 'awaiting_confirm', 'in_force'];
  function fenceState(st) {
    var cls = { in_force: 'ok', awaiting_confirm: 'warn', planned: 'warn', none: 'off' }[st] || 'off';
    return el('span', { 'class': 'st ' + cls, text: t('fs.' + st) });
  }
  function nextAction(fp) {
    return { none: 'simulate', planned: 'apply', awaiting_confirm: 'confirm', in_force: 'remove' }[fp ? fp.state : 'none'];
  }
  function fenceView() {
    var root = el('div', null, el('h2', { text: t('fence.title') }), el('span', { 'class': 'sub', text: t('fence.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body);
    show(root);
    var form = { host: null, port: '', allow: localStorage.getItem('possessio.fence.allow') || '', kid: localStorage.getItem('possessio.fence.kid') || '', key: localStorage.getItem('possessio.fence.key') || '' };
    function draw(d) {
      clear(body);
      var hosts = d.hosts || [], rows = [];
      hosts.forEach(function (h) {
        (h.fence || []).forEach(function (fp) { rows.push([h, fp]); });
      });
      if (!rows.length) body.appendChild(el('div', { 'class': 'box' }, el('p', { 'class': 'empty', text: t('fence.none') })));
      else {
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
          [t('th.server'), t('fence.port'), t('fence.state'), t('fence.last'), t('fence.counts')].map(function (x) { return el('th', { text: x }); }))),
          el('tbody', null, rows.map(function (r) {
            var h = r[0], fp = r[1];
            return el('tr', null, el('td', null, el('code', { text: h.sensor })), el('td', { text: String(fp.port) }), el('td', null, fenceState(fp.state)),
              el('td', { text: (fp.last_action || '?') + ' · ' + (fp.last_result || '') + (fp.last_reason ? ' (' + fp.last_reason + ')' : '') + ' · ' + when(fp.last_at) }),
              el('td', { text: t('fence.counts.v', { r: fp.refusals, b: fp.rollbacks, d: fp.drifts }) }));
          })))));
      }
      if (!hosts.length) return;
      if (!form.host || !hosts.some(function (h) { return h.sensor === form.host; })) form.host = (rows[0] ? rows[0][0] : hosts[0]).sensor;
      var h = hosts.filter(function (x) { return x.sensor === form.host; })[0];
      if (!form.port) form.port = String((h.fence && h.fence[0] && h.fence[0].port) || '');
      var fp = (h.fence || []).filter(function (x) { return String(x.port) === form.port; })[0];
      var act = nextAction(fp);
      var cur = fp ? FSTEPS.indexOf(fp.state) : 0;
      var steps = el('ol', { 'class': 'steps' }, [t('fstep.simulate'), t('fstep.apply'), t('fstep.confirm'), t('fstep.inforce')].map(function (label, i) {
        return el('li', { 'class': i < cur ? 'done' : i === cur ? 'now' : null, text: (i + 1) + '. ' + label });
      }));
      var sel = el('select', { 'aria-label': t('th.server') }, hosts.map(function (x) { var o = el('option', { value: x.sensor, text: x.sensor }); if (x.sensor === form.host) o.selected = true; return o; }));
      sel.addEventListener('change', function () { form.host = sel.value; form.port = ''; draw(d); });
      function input(k, label, ph, re) {
        var i = el('input', { type: 'text', value: form[k], placeholder: ph, spellcheck: 'false', 'aria-label': label });
        i.addEventListener('change', function () { var v = i.value.trim(); if (re && v && !re.test(v)) { i.setAttribute('aria-invalid', 'true'); return; } form[k] = v; if (k !== 'port') localStorage.setItem('possessio.fence.' + k, v); draw(d); });
        return el('label', { 'class': 'fl' }, label, i);
      }
      var seq = (h.last_command_seq || 0) + 1;
      var safeHash = fp && /^[A-Za-z0-9]{1,128}$/.test(fp.plan_hash || '') ? fp.plan_hash : '';
      var cmd = 'possessio-fence sign -key ' + (form.key || '<operator.key>') + ' -key-id ' + (form.kid || '<operator-id>') + ' -host ' + h.sensor +
        ' -seq ' + seq + ' -action ' + act + ' -port ' + (form.port || '<port>');
      if (act !== 'remove') cmd += ' -allow ' + (form.allow || '<gate-cidrs>');
      if (act === 'apply' && safeHash) cmd += ' -plan-hash ' + safeHash;
      if (act === 'apply' && fp && !fp.allowed_source_seen) cmd += ' -accept-unseen-gate';
      cmd += ' > ' + seq + '.json';
      var notes = [];
      if (fp && fp.state === 'planned') {
        notes.push(el('p', null, el('b', { text: t('fence.plan') + ': ' }), (fp.would_block && fp.would_block.length) ? el('code', { text: fp.would_block.join(', ') }) : t('fence.plan.none'),
          ' · ' + t('fence.hash') + ' ', el('code', { text: fp.plan_hash || '?' })));
        if (!fp.allowed_source_seen) notes.push(el('p', { 'class': 'msg err', text: t('fence.unseen') }));
      }
      if (fp && fp.state === 'awaiting_confirm') notes.push(el('p', { 'class': 'msg err', text: t('fence.confirmby') }));
      body.appendChild(el('div', { 'class': 'grid2' },
        el('div', { 'class': 'box' }, el('h3', { text: t('fence.next') }), steps,
          el('div', { 'class': 'form' }, el('label', { 'class': 'fl' }, t('th.server'), sel),
            input('port', t('fence.port'), '8080', /^[0-9]{1,5}$/), input('allow', t('fence.allow'), '10.0.10.21/32,10.0.10.22/32', /^[0-9A-Fa-f.:\/,]+$/),
            input('kid', t('fence.kid'), 'operador', /^[A-Za-z0-9._-]+$/), input('key', t('fence.key'), '~/possessio/operator.key', /^[A-Za-z0-9._\/~-]+$/)),
          notes, el('p', null, t('fence.run')), el('pre', { 'class': 'cmd', text: cmd }),
          el('p', { 'class': 'note', text: t('fence.drop', { host: h.sensor }) })),
        el('div', { 'class': 'box' }, el('h3', { text: t('fence.why') }), el('p', { 'class': 'note', text: t('fence.why.v') }),
          el('h3', { text: t('events.host') }), events((h.events || []).filter(function (e) { return e.port || /fence|rolled|cleared|drift|start/.test(e.event || '') || /fence/.test(e.alarm || ''); })))));
    }
    function load() {
      api('/api/sensors').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        if (r.status === 200 && !document.activeElement.matches('input,select')) draw(r.body);
      });
    }
    load();
    state.timer = setInterval(load, 5000);
  }

  // ---- learned profile (possessio-tracer, sensor-learn.md): the console builds, the administrator applies ----
  function learnedProfileComparison(subject, candidate, digest) {
    var engine = globalThis.PossessioProfileDiff;
    var input = el('input', { type: 'file', accept: '.profile,.apparmor,.txt,text/plain' });
    var notice = el('p', { 'class': 'msg', role: 'status' });
    var output = el('div');
    var panel = el('details', null, el('summary', { text: t('prof.diff.title') }),
      el('p', { 'class': 'note', text: t('prof.diff.note') }),
      el('label', { 'class': 'fl' }, t('prof.diff.file'), input),
      el('p', null, t('prof.diff.candidate'), ' ', el('code', { text: digest })),
      notice, output);
    var revision = 0;
    function showChanges(label, change) {
      output.appendChild(el('h4', { text: t(label, { n: change.total }) }));
      if (change.examples.length) {
        output.appendChild(el('pre', { 'class': 'cmd profile-diff', text: change.examples.join('\n') }));
      }
      if (change.total > change.examples.length) {
        output.appendChild(el('p', { 'class': 'note', text: t('prof.diff.truncated', { n: change.examples.length }) }));
      }
    }
    input.addEventListener('change', async function () {
      var stamp = ++revision;
      clear(output);
      notice.textContent = '';
      var file = input.files && input.files[0];
      if (!file) return;
      if (!engine) { notice.textContent = t('prof.diff.invalid'); return; }
      if (file.size > engine.maxBytes) { notice.textContent = t('prof.diff.large'); return; }
      try {
        var data = await file.arrayBuffer();
        if (stamp !== revision) return;
        if (data.byteLength > engine.maxBytes) { notice.textContent = t('prof.diff.large'); return; }
        var text = new TextDecoder('utf-8', { fatal: true }).decode(data);
        var delta = engine.compare(text, candidate, subject);
        notice.textContent = t(delta.identical ? 'prof.diff.same' : 'prof.diff.changed');
        if (delta.reordered) output.appendChild(el('p', { 'class': 'note', text: t('prof.diff.reordered') }));
        if (!delta.identical) {
          showChanges('prof.diff.added', delta.added);
          showChanges('prof.diff.removed', delta.removed);
        }
      } catch (err) {
        if (stamp !== revision) return;
        var key = ['large', 'profile'].indexOf(err.message) >= 0 ? err.message : 'invalid';
        notice.textContent = t('prof.diff.' + key);
      }
    });
    return panel;
  }
  function profileView() {
    var root = el('div', null, el('h2', { text: t('prof.title') }), el('span', { 'class': 'sub', text: t('prof.sub') }));
    var list = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var body = el('div');
    root.appendChild(list); root.appendChild(body);
    show(root);
    var sel = null, cmdOut = null;
    function stateText(st) { return t('prof.st.' + st) === 'prof.st.' + st ? st : t('prof.st.' + st); }
    function drawList(d) {
      clear(list);
      if (!d.configured) { list.appendChild(el('div', { 'class': 'box' }, el('p', { 'class': 'empty', text: t('prof.off') }))); return; }
      var subs = d.subjects || [];
      if (!subs.length) { list.appendChild(el('div', { 'class': 'box' }, el('p', { 'class': 'empty', text: t('prof.none') }))); return; }
      if (!sel || !subs.some(function (x) { return x.tracer === sel.tracer && x.name === sel.name; })) sel = { tracer: subs[0].tracer, name: subs[0].name };
      list.appendChild(el('p', { 'class': 'note', text: t('prof.policy', { w: d.window_days, q: d.quiet_days }) }));
      list.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('th.server'), t('prof.subject'), t('prof.state'), t('prof.since'), t('prof.items'), t('prof.alerts'), t('prof.ready')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, subs.map(function (x) {
          var b = el('button', { type: 'button', 'class': 'tbtn', text: x.name, 'aria-pressed': x.tracer === sel.tracer && x.name === sel.name ? 'true' : 'false' });
          b.addEventListener('click', function () { sel = { tracer: x.tracer, name: x.name }; cmdOut = null; drawList(d); loadSubject(); });
          return el('tr', null, el('td', null, el('code', { text: x.host || x.tracer })), el('td', null, b, ' ', el('code', { text: x.exe })),
            el('td', { text: stateText(x.state) }), el('td', { text: when(x.learning_since) }), el('td', { text: String(x.items) }),
            el('td', { text: String(x.alerts) + (x.last_alert ? ' \u00B7 ' + x.last_alert : '') }),
            el('td', null, el('span', { 'class': 'st ' + (x.ready ? 'ok' : 'warn'), text: x.ready ? t('prof.ready.y') : t('prof.ready.n') })));
        })))));
    }
    function decideRow(f) {
      var cell = el('td');
      if (f.decision) cell.appendChild(el('span', null, el('b', { text: f.decision.include ? t('prof.include') : t('prof.deny') }), ' \u00B7 ' + f.decision.reason + ' \u00B7 ' + f.decision.by));
      if (state.role !== 'admin') { if (!f.decision) cell.appendChild(el('span', { 'class': 'note', text: t('ag.onlyadmin') })); return cell; }
      var reason = el('input', { type: 'text', placeholder: t('prof.reason'), 'aria-label': t('prof.reason'), maxlength: '256' });
      function decide(include) {
        if (!reason.value.trim()) { reason.setAttribute('aria-invalid', 'true'); return; }
        api('/api/profile/decide', { tracer: sel.tracer, name: sel.name, cat: f.cat, key: f.key, include: include, reason: reason.value.trim() }).then(function (r) {
          if (r.status !== 200) { reason.setAttribute('aria-invalid', 'true'); return; }
          cmdOut = null; loadSubject();
        });
      }
      var inc = el('button', { type: 'button', text: t('prof.include') }), den = el('button', { type: 'button', text: t('prof.deny') });
      inc.addEventListener('click', function () { decide(true); }); den.addEventListener('click', function () { decide(false); });
      cell.appendChild(el('div', { 'class': 'row' }, reason, inc, den));
      return cell;
    }
    function drawSubject(d) {
      clear(body);
      var sub = d.subject, res = d.result || {}, rd = res.readiness || { checks: [] };
      var checks = el('ul', { 'class': 'plain' }, rd.checks.map(function (c) {
        return el('li', null, el('span', { 'class': 'st ' + (c.ok ? 'ok' : 'warn'), text: c.ok ? '\u2713' : '\u2717' }), ' ', el('b', { text: t('prof.chk.' + c.id) }), ' \u00B7 ', el('span', { 'class': 'note', text: c.detail }));
      }));
      var left = el('div', { 'class': 'box' }, el('h3', null, el('code', { text: sub.name }), ' ', el('span', { 'class': 'st ' + (rd.ready ? 'ok' : 'warn'), text: rd.ready ? t('prof.ready.y') : t('prof.ready.n') })),
        el('p', { 'class': 'note', text: t('prof.readiness') }), checks);
      if ((res.unseen_routines || []).length) {
        left.appendChild(el('h3', { text: t('prof.unseen') }));
        left.appendChild(el('ul', null, res.unseen_routines.map(function (r) { return el('li', null, el('code', { text: r.schedule + ' ' + r.command }), ' \u00B7 ' + r.source); })));
      }
      var fl = res.flagged || [];
      left.appendChild(el('h3', { text: t('prof.flagged') }));
      if (!fl.length) left.appendChild(el('p', { 'class': 'empty', text: t('prof.flagged.none') }));
      else left.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('prof.what'), t('prof.why'), t('prof.decision')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, fl.map(function (f) {
          return el('tr', null, el('td', null, el('code', { text: f.cat + ' ' + f.key })), el('td', { text: t('prof.flag.' + f.flag) + (f.count ? ' \u00B7 ' + f.count + '\u00D7' : '') }), decideRow(f));
        })))));
      var alerts = (sub.alerts || []).slice(-20).reverse();
      left.appendChild(el('h3', { text: t('prof.alertlist') }));
      if (!alerts.length) left.appendChild(el('p', { 'class': 'empty', text: t('no.events') }));
      else left.appendChild(el('ul', { 'class': 'events' }, alerts.map(function (a) {
        return el('li', null, el('time', { text: when(a.at) }), el('b', { text: t('prof.flag.' + a.kind) }), ' \u00B7 ', el('code', { text: a.exe || a.path || '?' }),
          a.argv ? el('span', null, ' \u00B7 ', el('code', { text: a.argv })) : null, a.parent ? ' \u00B7 ' + t('prof.parent') + ' ' + a.parent : null, ' \u00B7 ' + a.source);
      })));
      var right = el('div', { 'class': 'box' }, el('h3', { text: t('prof.text') }));
      if (!res.profile) right.appendChild(el('p', { 'class': 'empty', text: t('prof.notext') }));
      else {
        var q = 'tracer=' + encodeURIComponent(sel.tracer) + '&name=' + encodeURIComponent(sel.name) + '&sha256=' + encodeURIComponent(res.sha256);
        right.appendChild(el('p', null, t('prof.rules', { n: res.rules }), ' \u00B7 sha256 ', el('code', { text: res.sha256 })));
        right.appendChild(el('pre', { 'class': 'cmd', text: res.profile }));
        right.appendChild(learnedProfileComparison(sub.name, res.profile, res.sha256));
        right.appendChild(el('p', null, el('a', { href: '/api/profile/file?' + q, download: 'possessio.' + sub.name, text: t('prof.download') })));
        if ((res.excluded || []).length) right.appendChild(el('details', null, el('summary', { text: t('prof.excluded', { n: res.excluded.length }) }),
          el('ul', null, res.excluded.slice(0, 200).map(function (x) { return el('li', null, el('code', { text: x })); }))));
        right.appendChild(el('h3', { text: t('prof.apply') }));
        right.appendChild(el('p', { 'class': 'note', text: t('prof.apply.v') }));
        if (state.role === 'admin') {
          var early = el('input', { type: 'checkbox' }), why = el('input', { type: 'text', placeholder: t('prof.reason'), 'aria-label': t('prof.reason'), maxlength: '256' });
          var gen = el('button', { type: 'button', text: t('prof.gen') }), msg = el('p', { 'class': 'msg' });
          gen.addEventListener('click', function () {
            api('/api/profile/command', { tracer: sel.tracer, name: sel.name, sha256: res.sha256, early: early.checked, reason: why.value.trim() }).then(function (r) {
              if (r.status === 200) { cmdOut = r.body; drawSubject(d); return; }
              msg.className = 'msg err'; msg.textContent = t('prof.err.' + ((r.body && r.body.error) || 'x'));
              if (r.body && r.body.error === 'profile_changed') loadSubject();
            });
          });
          if (!rd.ready) right.appendChild(el('div', { 'class': 'form' }, el('label', { 'class': 'fl' }, early, ' ' + t('prof.early')), el('label', { 'class': 'fl' }, t('prof.reason'), why)));
          right.appendChild(el('div', { 'class': 'row' }, gen)); right.appendChild(msg);
          if (cmdOut && cmdOut.sha256 === res.sha256) {
            if (cmdOut.early) right.appendChild(el('p', { 'class': 'msg err', text: t('prof.early.warn') }));
            right.appendChild(el('pre', { 'class': 'cmd', text: cmdOut.command }));
          }
        } else right.appendChild(el('p', { 'class': 'note', text: t('ag.onlyadmin') }));
      }
      body.appendChild(el('div', { 'class': 'grid2' }, left, right));
    }
    function loadSubject() {
      if (!sel) return;
      api('/api/profile/subject?tracer=' + encodeURIComponent(sel.tracer) + '&name=' + encodeURIComponent(sel.name)).then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        if (r.status === 200) drawSubject(r.body);
      });
    }
    function load() {
      if (document.activeElement && document.activeElement.matches('input,select,textarea')) return;
      api('/api/profile').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        if (r.status === 200) { drawList(r.body); loadSubject(); }
      });
    }
    load();
    state.timer = setInterval(load, 30000);
  }

  // ---- audit trail: chained lines and signed checkpoints, verified on every load ----
  function auditView() {
    var root = el('div', null, el('h2', { text: t('audit.title') }), el('span', { 'class': 'sub', text: t('audit.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var again = el('button', { type: 'button', 'class': 'btn', text: t('audit.verify') });
    root.appendChild(el('div', { 'class': 'row' }, again)); root.appendChild(body);
    show(root);
    function load() {
      again.disabled = true;
      api('/api/audit').then(function (r) {
        again.disabled = false;
        if (r.status === 401) { state.op = null; return route(); }
        clear(body);
        (r.body.trails || []).forEach(function (tr) {
          var box = el('div', { 'class': 'box' });
          box.appendChild(el('h3', null, el('code', { text: tr.id || '?' }), ' ', el('span', { 'class': 'note', text: tr.dir })));
          if (tr.error) { box.appendChild(el('p', { 'class': 'msg err', text: t('audit.err') + ': ' + t('src.' + tr.error) })); body.appendChild(box); return; }
          var chainOk = tr.broken_at === 0;
          var cp = tr.last_checkpoint;
          var cpText = !cp ? t('audit.cp.none') : cp.checked ? (cp.verified ? t('audit.cp.ok', { n: cp.at_seq, k: cp.key }) : t('audit.cp.bad', { n: cp.at_seq })) : t('audit.cp.unchecked', { k: cp.key });
          box.appendChild(el('div', { 'class': 'kpis' },
            el('div', { 'class': 'kpi ' + (chainOk ? 'good' : 'bad') }, el('span', { 'class': 'v', text: chainOk ? t('audit.intact') : t('audit.broken', { n: tr.broken_at }) }),
              el('span', { 'class': 'l', text: t('audit.lines', { n: tr.lines }) })),
            el('div', { 'class': 'kpi ' + (tr.checkpoints_bad ? 'bad' : tr.checkpoints_unchecked ? 'warn' : 'good') }, el('span', { 'class': 'v', text: String(tr.checkpoints) }),
              el('span', { 'class': 'l', text: t('audit.cps', { b: tr.checkpoints_bad, u: tr.checkpoints_unchecked }) }))));
          box.appendChild(el('p', { 'class': 'note', text: cpText + (tr.starts_after_retention ? ' · ' + t('audit.retention') : '') + (tr.truncated ? ' · ' + t('audit.truncated') : '') }));
          var tb = el('tbody', null, (tr.entries || []).map(function (e) {
            var who = e.fields.operator || e.fields.actor || '';
            var rest = Object.keys(e.fields).filter(function (k) { return k !== 'operator' && k !== 'actor' && k !== 'sig'; })
              .map(function (k) { return k + '=' + e.fields[k]; }).join(' · ');
            return el('tr', null, el('td', { 'class': 'mono', text: String(e.seq) }), el('td', { text: when(e.ts) }), el('td', null, el('code', { text: e.type })),
              el('td', { text: who }), el('td', { 'class': 'note', text: rest }));
          }));
          box.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
            ['#', t('audit.when'), t('audit.what'), t('audit.who'), t('audit.details')].map(function (x) { return el('th', { text: x }); }))), tb)));
          body.appendChild(box);
        });
      });
    }
    again.addEventListener('click', load);
    load();
  }

  // ---- support package: the main logs, redacted, in one .zip for support and an AI ----
  function bytes(n) { return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MiB' : n >= 1024 ? Math.round(n / 1024) + ' KiB' : n + ' B'; }
  function supportView() {
    var root = el('div', null, el('h2', { text: t('sup.title') }), el('span', { 'class': 'sub', text: t('sup.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(msg); root.appendChild(body);
    show(root);
    var hours = Number(localStorage.getItem('possessio.support.hours')) || 0;
    function draw(d) {
      clear(body);
      if (!hours || hours < d.min_hours || hours > d.max_hours) hours = d.default_hours;
      var sel = el('select', { 'aria-label': t('sup.period') }, [1, 6, 24, 72, 168].filter(function (h) { return h >= d.min_hours && h <= d.max_hours; }).map(function (h) {
        var o = el('option', { value: String(h), text: t('sup.h' + h) }); if (h === hours) o.selected = true; return o;
      }));
      sel.addEventListener('change', function () { hours = Number(sel.value); localStorage.setItem('possessio.support.hours', String(hours)); });
      var go = el('button', { type: 'button', 'class': 'btn pri', text: t('sup.download') });
      go.addEventListener('click', function () { download(go); });
      body.appendChild(el('div', { 'class': 'box' },
        el('div', { 'class': 'row' }, el('label', null, t('sup.period') + ' ', sel), ' ', go),
        el('p', { 'class': 'note', text: t('sup.name', { name: d.example_name }) }),
        el('p', { 'class': 'note', text: t('sup.redact') }),
        el('p', { 'class': 'note', text: t('sup.limits', { mib: Math.round(d.limits.bytes_per_source / 1048576), total: Math.round(d.limits.bytes_total / 1048576), days: Math.round(d.max_hours / 24) }) }),
        d.version_known ? null : el('p', { 'class': 'msg err', text: t('sup.noversion') }),
        d.last ? el('p', { 'class': 'note', text: t('sup.last', { at: when(d.last.at), who: d.last.operator, name: d.last.name, sha: String(d.last.sha256 || '').slice(0, 16) }) }) : null));
      var tb = el('tbody', null, (d.files || []).map(function (f) {
        var st = !f.configured ? t('sup.notconf') : f.present ? t('sup.present') : t('sup.absent');
        return el('tr', null, el('td', null, el('code', { text: f.name })), el('td', { text: t('sup.role.' + f.role) === 'sup.role.' + f.role ? f.role : t('sup.role.' + f.role) }),
          el('td', null, el('span', { 'class': 'st ' + (!f.configured ? 'off' : f.present ? 'ok' : 'bad'), text: st })),
          el('td', { 'class': 'mono', text: f.bytes ? bytes(f.bytes) : '' }), el('td', { text: f.present ? when(f.modified) : '' }));
      }));
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('sup.what') }), el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('sup.file'), t('sup.role'), t('sup.state'), t('sup.size'), t('sup.modified')].map(function (x) { return el('th', { text: x }); }))), tb))));
    }
    function download(btn) {
      btn.disabled = true; msg.className = 'msg'; msg.textContent = t('sup.building');
      var tz = ''; try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { tz = ''; }
      fetch('/api/support/bundle', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ hours: hours, tz: tz }) })
        .then(function (r) {
          if (r.status === 401) { state.op = null; route(); return null; }
          if (!r.ok) return r.json().catch(function () { return {}; }).then(function (j) { var k = 'sup.err.' + (j.error || 'other'); throw new Error(t(k) === k ? t('sup.err.other') : t(k)); });
          var m = (r.headers.get('Content-Disposition') || '').match(/filename="([A-Za-z0-9._-]+)"/), sha = r.headers.get('X-Possessio-Package-SHA256') || '';
          return r.blob().then(function (b) { return { blob: b, name: m ? m[1] : 'Possessio.zip', sha: sha }; });
        }).then(function (f) {
          if (!f) return;
          var url = URL.createObjectURL(f.blob), a = el('a', { href: url, download: f.name, hidden: 'hidden' });
          document.body.appendChild(a); a.click(); document.body.removeChild(a);
          setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
          msg.className = 'msg ok'; msg.textContent = t('sup.done', { name: f.name, sha: f.sha.slice(0, 16) });
          load();
        }).catch(function (e) { msg.className = 'msg err'; msg.textContent = (e && e.message) || t('sup.err.other'); })
        .then(function () { btn.disabled = false; });
    }
    function load() {
      api('/api/support').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        draw(r.body);
      });
    }
    load();
  }

  // ---- configuration backup (S-0072): situation, encrypted copies, commands; nothing is written from here ----
  function backupView() {
    var root = el('div', null, el('h2', { text: t('screen.backup') }), el('span', { 'class': 'sub', text: t('bkp.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(msg); root.appendChild(body);
    show(root);
    var sh = 'sudo /opt/possessio/current/deploy/container/backup.sh ';
    function cmd(title, note, line) { return el('div', null, el('h4', { text: title }), note ? el('p', { 'class': 'note', text: note }) : null, el('pre', { 'class': 'cmd', text: line })); }
    function draw(d) {
      clear(body);
      if (!d.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('bkp.notconf') }))); return; }
      var st = d.status, set = st.settings || {}, items = st.items || [], copy = st.copy || {}, ok = d.health === 'ok';
      var fix = { never: 'enable', stale: 'enable', failed: 'status', copy: 'status', part: 'status', key_on_server: 'key-saved' }[d.health];
      body.appendChild(el('div', { 'class': 'box' + (ok ? '' : ' warnbox') }, el('h3', { text: t('bkp.state') }),
        el('p', null, el('span', { 'class': 'st ' + (ok ? 'ok' : d.health === 'failed' || d.health === 'never' || d.health === 'stale' ? 'bad' : 'warn'), text: t('bkp.s.' + d.health) }), ' ', t('bkp.h.' + d.health)),
        d.health === 'failed' ? el('p', { text: t('bkp.e.' + st.error) === 'bkp.e.' + st.error ? String(st.error || '') : t('bkp.e.' + st.error) }) : null,
        d.health === 'part' ? el('p', { text: (st.parts || []).filter(function (p) { return p.error; }).map(function (p) { return t('bkp.p.' + p.name) + ': ' + t('bkp.pe.' + p.error); }).join('; ') }) : null,
        d.health === 'copy' ? el('p', { text: t('bkp.c.' + copy.error) }) : null,
        d.health === 'key_on_server' ? el('p', { text: t('bkp.keyhow') }) : null,
        fix ? el('pre', { 'class': 'cmd', text: d.health === 'key_on_server' ? 'sudo cat /root/possessio-recovery.key\n' + sh + fix : sh + fix }) : null));
      if (items.length) {
        body.appendChild(el('div', { 'class': 'box' }, el('dl', { 'class': 'kv' },
          el('dt', { text: t('bkp.last') }), el('dd', { text: when(items[0].created) }),
          el('dt', { text: t('bkp.checked') }), el('dd', { text: when(st.checked) }),
          el('dt', { text: t('bkp.sched') }), el('dd', { text: t('bkp.sched.v', { h: set.every_hours, r: set.recent, d: set.daily, m: set.monthly }) }),
          el('dt', { text: t('bkp.second') }), el('dd', { text: set.copy_dir ? set.copy_dir + ' · ' + (copy.error ? t('bkp.c.' + copy.error) : when(copy.ok)) : t('bkp.second.none') }),
          el('dt', { text: t('bkp.key') }), el('dd', null, el('code', { text: st.key_id || '' })))));
      }
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('bkp.what') }), partsTable(st, set), el('p', { 'class': 'note', text: t('bkp.out') }),
        el('p', { 'class': 'note', text: t('bkp.data.n') }),
        st.skipped && st.skipped.length ? el('p', { 'class': 'note', text: t('bkp.skipped') + ' ' + st.skipped.map(function (k) { return k.path + ' (' + k.reason + ')'; }).join(', ') }) : null));
      var tb = el('tbody', null, items.map(function (i) {
        var b = d.admin ? el('button', { type: 'button', 'class': 'btn', text: t('bkp.download') }) : null;
        if (b) b.addEventListener('click', function () { take(b, i.name); });
        return el('tr', null, el('td', { text: when(i.created) }), el('td', { text: t('bkp.r.' + i.reason) }), el('td', { text: (i.parts || []).filter(function (p) { return p === 'db' || p === 'vault'; }).map(function (p) { return t('bkp.p.' + p); }).join(', ') || t('bkp.p.only') }), el('td', { text: i.version }),
          el('td', { 'class': 'mono', text: bytes(i.bytes) }), el('td', null, el('code', { text: i.name })), el('td', null, el('code', { text: i.key_id })), el('td', null, b));
      }));
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('bkp.copies', { n: items.length }) }), el('p', { 'class': 'note', text: d.admin ? t('bkp.off') : t('bkp.adminonly') }),
        items.length ? el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['bkp.t.when', 'bkp.t.why', 'bkp.t.data', 'bkp.t.version', 'bkp.t.size', 'bkp.t.file', 'bkp.t.key', 'bkp.t.get'].map(function (x) { return el('th', { text: t(x) }); }))), tb)) : el('p', { 'class': 'empty', text: t('bkp.none') })));
      var f = '/srv/possessio/backup/' + (items.length ? items[0].name : 'possessio-config-….pbk');
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('bkp.do') }), el('p', { 'class': 'note', text: t('bkp.do.note') }),
        cmd(t('bkp.do.now'), '', sh + 'run'), cmd(t('bkp.do.second'), t('bkp.do.second.n'), sh + 'settings COPY_DIR=/mnt/backup'),
        cmd(t('bkp.do.verify'), '', sh + 'verify /root/recovery.key ' + f), cmd(t('bkp.do.restore'), t('bkp.do.restore.n'), sh + 'restore /root/recovery.key ' + f),
        cmd(t('bkp.do.data'), t('bkp.do.data.n'), sh + 'restore /root/recovery.key ' + f + ' --with-data'),
        cmd(t('bkp.do.logs'), t('bkp.do.logs.n'), sh + 'logs /root/recovery.key /root/trilha audit'),
        cmd(t('bkp.do.parts'), t('bkp.do.parts.n'), sh + 'settings LOGS=on LOGS_DAYS=30 LOGS_MAX_MB=2048 AUDIT_DAYS=400')));
    }
    function partsTable(st, set) {
      var rows = [el('tr', null, el('td', { text: t('bkp.p.config') }), el('td', { text: t('bkp.in') }), el('td', null, el('span', { 'class': 'st ok', text: t('bkp.ps.on') })), el('td', { text: t('bkp.keep.same') }))];
      (st.parts || []).forEach(function (p) {
        var seg = p.name === 'audit' || p.name === 'logs';
        var s = !p.on ? ['warn', 'bkp.ps.off'] : p.error ? ['bad', 'bkp.ps.err'] : p.absent ? ['ok', 'bkp.ps.absent'] : ['ok', 'bkp.ps.on'];
        rows.push(el('tr', null, el('td', { text: t('bkp.p.' + p.name) }), el('td', { text: t('bkp.pd.' + p.name) }),
          el('td', null, el('span', { 'class': 'st ' + s[0], text: t(s[1]) }), p.error ? ' ' + t('bkp.pe.' + p.error) : ''),
          el('td', { text: !p.on ? '' : seg ? t(p.name === 'logs' ? 'bkp.keep.logs' : 'bkp.keep.audit', { d: p.name === 'logs' ? set.logs_days : set.audit_days, m: set.logs_max_mb, b: bytes(p.bytes || 0) }) : t('bkp.keep.same') })));
      });
      return el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['bkp.t.part', 'bkp.t.holds', 'bkp.state', 'bkp.t.keep'].map(function (x) { return el('th', { text: t(x) }); }))), el('tbody', null, rows)));
    }
    function take(btn, name) {
      btn.disabled = true; msg.className = 'msg'; msg.textContent = '';
      fetch('/api/backup/file', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: name }) }).then(function (r) {
        if (r.status === 401) { state.op = null; route(); return null; }
        if (!r.ok) throw new Error(t('bkp.err'));
        var sha = r.headers.get('X-Possessio-Backup-SHA256') || '';
        return r.blob().then(function (b) {
          var url = URL.createObjectURL(b), a = el('a', { href: url, download: name, hidden: 'hidden' });
          document.body.appendChild(a); a.click(); document.body.removeChild(a);
          setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
          msg.className = 'msg ok'; msg.textContent = t('bkp.done', { name: name, sha: sha.slice(0, 16) });
        });
      }).catch(function () { msg.className = 'msg err'; msg.textContent = t('bkp.err'); }).then(function () { btn.disabled = false; });
    }
    api('/api/backup').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      draw(r.body);
    });
  }

  // ---- remote support (S-0069): the support team over SSH inside HTTPS, for a bounded time, recorded and shown live ----
  var rsKeyRe = /^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[0-9A-Za-z+/]+={0,2}( possessio-[a-z0-9][a-z0-9-]{3,39})?$/;
  function remoteSupportView() {
    var root = el('div', null, el('h2', { text: t('rs.title') }), el('span', { 'class': 'sub', text: t('rs.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(msg); root.appendChild(body);
    show(root);
    var seq = 0, live = null, drawnActive = null, tick = 0;
    function say(ok, text) { msg.className = 'msg ' + (ok ? 'ok' : 'err'); msg.textContent = text; }
    function errText(j) { var k = 'rs.err.' + ((j && j.error) || 'other'); return t(k) === k ? t('rs.err.other') : t(k); }
    function act(path, payload, done, again) {
      api(path, payload).then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        if (r.status === 403 && r.body && r.body.error === 'mfa_stale' && !again) { // confirm with the passkey, then retry once
          say(true, t('rs.mfa'));
          return passkeyAgain().then(function () { act(path, payload, done, true); }, function (e) { say(false, (e && e.message) || t('rs.err.mfa_stale')); });
        }
        if (r.status !== 200) return say(false, errText(r.body));
        if (done) done(r.body);
        load(true);
      });
    }
    function level(l) { return t('rs.level.' + l); }
    function history(d) {
      var h = (d.status && d.status.history) || [];
      if (!h.length) return el('p', { 'class': 'note', text: t('rs.nohist') });
      return el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('rs.h.started'), t('rs.ticket'), t('rs.h.by'), t('rs.h.level'), t('rs.h.reason'), t('rs.h.end'), t('rs.h.cmds'), t('rs.h.rec')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, h.map(function (x) {
          var endk = 'rs.end.' + x.end_reason;
          return el('tr', null, el('td', { text: when(x.started) }), el('td', { text: x.ticket || '—' }), el('td', { text: x.operator }), el('td', { text: level(x.level) }), el('td', { text: x.reason }),
            el('td', { text: (t(endk) === endk ? x.end_reason : t(endk)) + (x.ended_by ? ' (' + x.ended_by + ')' : '') + (x.cleanup === 'ok' ? '' : ' · ' + t('rs.cleanfail')) }),
            el('td', { 'class': 'mono', text: String(x.commands) }), el('td', null, el('code', { text: x.recording }), el('br'), el('span', { 'class': 'mono', text: 'SHA-256 ' + String(x.sha256 || '').slice(0, 16) + '…' })));
        }))));
    }
    function form(d) {
      var key = el('textarea', { rows: '3', spellcheck: 'false', 'class': 'mono', 'aria-label': t('rs.key'), placeholder: 'ssh-ed25519 AAAA… possessio-…' });
      var reason = el('input', { type: 'text', maxlength: '300', 'aria-label': t('rs.reason') });
      var mins = el('select', { 'aria-label': t('rs.duration') }, (d.minutes || []).map(function (m) { var o = el('option', { value: String(m), text: t('rs.m' + m) }); if (m === 60) o.selected = true; return o; }));
      var levels = el('div', { role: 'radiogroup', 'aria-label': t('rs.level') }, (d.levels || []).map(function (l) {
        var r = el('input', { type: 'radio', name: 'rslevel', value: l }); if (l === d.default_level) r.checked = true;
        return el('label', { 'class': 'row' }, r, ' ', el('b', { text: level(l) }), ' — ', el('span', { text: t('rs.level.' + l + '.about') }));
      }));
      var ack = el('input', { type: 'checkbox' });
      var ticket = el('input', { type: 'text', maxlength: '40', 'aria-label': t('rs.ticket'), placeholder: 'CH-4521' });
      var code = el('select', { 'aria-label': t('rs.codewin') }, (d.code_minutes || [15]).map(function (m) { var o = el('option', { value: String(m), text: t('rs.cm', { m: m }) }); if (m === d.default_code_minutes) o.selected = true; return o; }));
      var go = el('button', { type: 'button', 'class': 'btn pri', text: t('rs.start') });
      go.addEventListener('click', function () {
        var k = key.value.trim().replace(/\s+/g, ' ');
        if (!rsKeyRe.test(k)) return say(false, t('rs.err.key'));
        if (!/^[A-Za-z0-9][A-Za-z0-9._\/#-]{0,39}$/.test(ticket.value.trim())) return say(false, t('rs.err.ticket'));
        if (!reason.value.trim()) return say(false, t('rs.err.reason'));
        if (!ack.checked) return say(false, t('rs.err.ai_ack'));
        var lv = (levels.querySelector('input:checked') || {}).value || d.default_level;
        go.disabled = true;
        act('/api/remote-support/start', { public_key: k, reason: reason.value.trim(), minutes: Number(mins.value), level: lv, ai_ack: true, ticket: ticket.value.trim(), code_minutes: Number(code.value) }, function () { say(true, t('rs.started')); });
        setTimeout(function () { go.disabled = false; }, 3000);
      });
      return el('div', { 'class': 'box' }, el('h3', { text: t('rs.open') }),
        el('p', { 'class': 'note', text: t('rs.howkey') }),
        el('label', null, t('rs.key'), el('br'), key),
        el('p', null, el('label', null, t('rs.ticket') + ' ', ticket), ' ', el('label', null, t('rs.codewin') + ' ', code)),
        el('p', { 'class': 'note', text: t('rs.codenote') }),
        el('p', null, el('label', null, t('rs.reason') + ' ', reason)),
        el('p', null, el('label', null, t('rs.duration') + ' ', mins), ' ', el('span', { 'class': 'note', text: t('rs.cap', { h: d.max_minutes / 60, m: d.extend_minutes }) })),
        el('fieldset', null, el('legend', { text: t('rs.level') }), levels),
        el('p', null, el('label', null, ack, ' ', t('rs.ack'))),
        go);
    }
    function activeBox(d, s) {
      var box = el('div', { 'class': 'box' });
      var copy = el('button', { type: 'button', 'class': 'btn', text: t('rs.copy') });
      copy.addEventListener('click', function () { if (navigator.clipboard) navigator.clipboard.writeText(s.access).then(function () { say(true, t('rs.copied')); }); });
      box.appendChild(el('h3', { text: t('rs.on', { level: level(s.level) }) }));
      box.appendChild(el('p', { 'class': 'note', text: t('rs.until', { at: when(s.expires), by: s.operator, reason: s.reason }) }));
      if (s.ticket) box.appendChild(el('p', null, t('rs.ticketon', { ticket: s.ticket }), ' ', el('b', { text: s.connected ? t('rs.connected') : t('rs.codeuntil', { at: when(s.connect_by) }) })));
      box.appendChild(el('p', null, t('rs.send')));
      box.appendChild(el('pre', { 'class': 'cmd', text: s.access }));
      box.appendChild(copy);
      box.appendChild(el('p', { 'class': 'note', text: t('rs.hostkey', { fp: s.host_key, key: s.client_fingerprint }) }));
      box.appendChild(el('p', { 'class': 'note', text: t('rs.conns', { n: s.connections, paths: s.bad_paths, keys: s.bad_keys }) }));
      if (s.elevation) {
        var eb = el('div', { 'class': 'box warnbox' }, el('p', null, s.elevation.until_end ? t('rs.elev.end', { by: s.elevation.by }) : t('rs.elev.until', { at: when(s.elevation.until), by: s.elevation.by })));
        if (d.admin) {
          var rv = el('button', { type: 'button', 'class': 'btn danger', text: t('rs.revoke') });
          rv.addEventListener('click', function () { act('/api/remote-support/revoke', {}, function () { say(true, t('rs.revoked')); }); });
          eb.appendChild(rv);
        }
        box.appendChild(eb);
      }
      if (d.admin) {
        var stop = el('button', { type: 'button', 'class': 'btn danger', text: t('rs.stop') });
        stop.addEventListener('click', function () { if (window.confirm(t('rs.stopconfirm'))) act('/api/remote-support/stop', {}, function () { say(true, t('rs.stopped')); }); });
        var ext = el('button', { type: 'button', 'class': 'btn', text: t('rs.extend', { m: d.extend_minutes }) });
        ext.addEventListener('click', function () { act('/api/remote-support/extend', {}); });
        var row = el('div', { 'class': 'row' }, stop, ' ', ext);
        (d.levels || []).forEach(function (l) {
          if (l === s.level) return;
          var b = el('button', { type: 'button', 'class': 'btn', text: t('rs.setlevel', { level: level(l) }) });
          b.addEventListener('click', function () { act('/api/remote-support/level', { level: l }); });
          row.appendChild(document.createTextNode(' ')); row.appendChild(b);
        });
        box.appendChild(row);
      } else box.appendChild(el('p', { 'class': 'note', text: t('rs.onlyadmin') }));
      if ((s.pending || []).length) {
        box.appendChild(el('h3', { text: t('rs.pending') }));
        s.pending.forEach(function (p) {
          var line = el('div', { 'class': 'box warnbox' }, el('p', null, t(p.kind === 'elevate' ? 'rs.req.elev' : 'rs.req', { id: p.id, at: when(p.at) })),
            p.reason ? el('p', null, t('rs.req.reason') + ' ', el('b', { text: p.reason })) : null,
            p.command ? el('pre', { 'class': 'cmd', text: p.command }) : null);
          if (d.admin) {
            var row2 = el('div', { 'class': 'row' });
            [['once', 'btn pri'], ['elevate_15m', 'btn'], ['elevate_30m', 'btn'], ['elevate_session', 'btn'], ['refuse', 'btn']].forEach(function (o) {
              if (o[0] === 'once' && !p.command) return;
              var bt = el('button', { type: 'button', 'class': o[1], text: t('rs.dec.' + o[0]) });
              bt.addEventListener('click', function () { act('/api/remote-support/decide', { id: p.id, decision: o[0] }); });
              row2.appendChild(bt); row2.appendChild(document.createTextNode(' '));
            });
            line.appendChild(row2);
            line.appendChild(el('p', { 'class': 'note', text: t('rs.req.expires') }));
          }
          box.appendChild(line);
        });
      }
      return box;
    }
    function draw(d) {
      clear(body);
      if (!d.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('rs.notconf') }))); return; }
      if (d.bridge !== 'up') { body.appendChild(el('div', { 'class': 'box warnbox' }, el('p', { text: t((d.installs || []).some(function (i) { return !i.revoked && (d.links || []).some(function (l) { return l.iid === i.iid && l.used_at; }); }) ? 'rs.down' : 'rs.nobridge') }))); body.appendChild(packageBox(d)); return; }
      var s = d.status.active ? d.status.session : null;
      if (s) body.appendChild(activeBox(d, s));
      else if (d.admin) body.appendChild(form(d));
      else body.appendChild(el('p', { 'class': 'note', text: t('rs.onlyadmin') }));
      if (s) {
        if (!live || drawnActive !== s.sid) { live = el('pre', { 'class': 'cmd live', 'aria-live': 'polite' }); seq = 0; }
        drawnActive = s.sid;
        body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('rs.live') }), el('p', { 'class': 'note', text: t('rs.livenote') }), live));
      } else { live = null; drawnActive = null; }
      body.appendChild(packageBox(d));
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('rs.history') }), history(d), el('p', { 'class': 'note', text: t('rs.reckey', { key: d.status.recording_key || '' }) })));
    }
    function packageBox(d) {
      var box = el('div', { 'class': 'box' }, el('h3', { text: t('rs.pkg') }), el('p', { 'class': 'note', text: t('rs.pkgnote') }));
      if (d.package === undefined) { box.appendChild(el('p', { 'class': 'note', text: t('rs.pkgoff') })); return box; }
      if (d.admin) {
        if (!d.package) box.appendChild(el('p', { 'class': 'msg err', text: t('rs.err.no_package') }));
        var lm = el('select', { 'aria-label': t('rs.linkfor') }, (d.link_minutes || [15]).map(function (m) { var o = el('option', { value: String(m), text: t('rs.cm', { m: m }) }); if (m === 15) o.selected = true; return o; }));
        var mk = el('button', { type: 'button', 'class': 'btn pri', text: t('rs.mklink') });
        var out = el('div');
        mk.addEventListener('click', function () {
          act('/api/remote-support/package-link', { minutes: Number(lm.value) }, function (j) {
            say(true, t('rs.linkmade', { at: when(j.expires) }));
            clear(out);
            out.appendChild(el('p', null, t('rs.linkonce')));
            out.appendChild(el('pre', { 'class': 'cmd', text: j.command }));
          });
        });
        box.appendChild(el('p', null, el('label', null, t('rs.linkfor') + ' ', lm), ' ', mk, ' ', el('span', { 'class': 'note', text: d.mfa_fresh ? '' : t('rs.mfa') })));
        box.appendChild(out);
      }
      var inst = d.installs || [], links = d.links || [];
      if (!inst.length) { box.appendChild(el('p', { 'class': 'note', text: t('rs.noinst') })); return box; }
      var cur = d.status && d.status.install ? d.status.install.iid : '';
      box.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('rs.i.iid'), t('rs.i.made'), t('rs.i.download'), t('rs.i.codes'), t('rs.i.state'), ''].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, inst.map(function (i) {
          var l = links.filter(function (x) { return x.iid === i.iid; })[0] || {};
          var dl = l.used_at ? t('rs.i.got', { at: when(l.used_at), ip: l.used_ip || '?', agent: l.used_agent || '?' }) : l.cancelled ? t('rs.i.cancelled') : t('rs.i.until', { at: when(l.expires) });
          var stTxt = i.revoked ? t('rs.i.revoked', { at: when(i.revoked), by: i.revoked_by }) : i.iid === cur ? t('rs.i.here') : '—';
          var cell = null;
          if (d.admin && !i.revoked) {
            cell = el('button', { type: 'button', 'class': 'btn danger', text: t('rs.i.revoke') });
            cell.addEventListener('click', function () { if (window.confirm(t('rs.i.confirm', { iid: i.iid }))) act('/api/remote-support/install/revoke', { iid: i.iid }, function () { say(true, t('rs.i.done')); }); });
          }
          return el('tr', null, el('td', null, el('code', { text: i.iid })), el('td', { text: when(i.created) + ' · ' + i.by }), el('td', { text: dl }),
            el('td', { 'class': 'mono', text: String(i.codes) }), el('td', { text: stTxt }), el('td', null, cell));
        })))));
      return box;
    }
    function events() {
      if (!live) return;
      api('/api/remote-support/events?since=' + seq).then(function (r) {
        if (r.status !== 200 || !live) return;
        (r.body.events || []).forEach(function (e) {
          seq = Math.max(seq, e.seq);
          var prefix = e.kind === 'out' ? '' : e.kind === 'cmd' || e.kind === 'typed' ? '\n$ ' : e.kind === 'cmd-root' ? '\n# ' : '\n[' + e.kind + '] ';
          live.appendChild(document.createTextNode(prefix + e.text));
        });
        if (r.body.events && r.body.events.length) live.scrollTop = live.scrollHeight;
      });
    }
    function load(force) {
      api('/api/remote-support').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        var focus = document.activeElement && body.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
        var act = !!(r.body.status && r.body.status.active);
        if (!force && focus && !act) return; // do not wipe what the admin is typing
        draw(r.body); events();
      });
    }
    load(true);
    state.timer = setInterval(function () { tick++; events(); if (tick % 3 === 0) load(false); }, 1000);
  }

  // ---- operators: console accounts (passkeys) and the operator keys each fence accepts ----
  function operatorsView() {
    var root = el('div', null, el('h2', { text: t('ops.title') }), el('span', { 'class': 'sub', text: t('ops.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    root.appendChild(msg); root.appendChild(body);
    show(root);
    if (state.ssoMsg) { msg.className = 'msg ' + (state.ssoMsg === 'linked' ? 'ok' : 'err'); msg.textContent = t('sso.' + state.ssoMsg); state.ssoMsg = null; }
    function load() {
      api('/api/operators').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        clear(body);
        var d = r.body;
        var rows = [];
        (d.accounts || []).forEach(function (a) {
          (a.passkeys || []).forEach(function (pk) {
            var rm = el('button', { type: 'button', 'class': 'btn', text: t('ops.revoke') });
            rm.addEventListener('click', function () {
              if (!window.confirm(t('ops.confirm', { name: a.name, id: pk.id }))) return;
              api('/api/operators/revoke', { name: a.name, passkey: pk.id }).then(function (x) {
                msg.className = 'msg ' + (x.status === 200 ? 'ok' : 'err');
                msg.textContent = x.status === 200 ? t('ops.revoked', { name: a.name }) : x.status === 409 ? t('ops.last') : t('ops.fail');
                if (x.status === 200 && a.name === d.self && x.body.operator_removed) { state.op = null; return route(); }
                load();
              });
            });
            rows.push(el('tr', null, el('td', null, el('b', { text: a.name }), ' ', el('span', { 'class': 'st off', text: t('role.' + a.role) }), a.name === d.self ? el('span', { 'class': 'note', text: ' ' + t('ops.you') }) : null),
              el('td', null, el('code', { text: pk.id })), el('td', { text: pk.alg === -8 ? 'Ed25519' : 'ES256' }), el('td', { text: when(pk.created) }),
              el('td', { text: when(pk.last_used) }), el('td', null, state.role === 'admin' ? rm : null)));
          });
        });
        body.appendChild(el('h3', { text: t('ops.accounts') }));
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
          [t('ops.name'), t('ops.passkey'), t('ops.alg'), t('ops.created'), t('ops.lastused'), ''].map(function (x) { return el('th', { text: x }); }))), el('tbody', null, rows))));
        body.appendChild(el('p', { 'class': 'note', text: t('ops.invitehint') }));
        body.appendChild(el('h3', { text: t('sso.title') }));
        body.appendChild(el('p', { 'class': 'note', text: t('sso.sub') }));
        var sr = [];
        (d.accounts || []).forEach(function (a) {
          (a.sso || []).forEach(function (l) {
            var un = el('button', { type: 'button', 'class': 'btn', text: t('sso.unlink') });
            un.addEventListener('click', function () {
              if (!window.confirm(t('sso.confirm', { name: a.name }))) return;
              api('/api/operators/unlink-sso', { name: a.name, id: l.id }).then(function (x) {
                msg.className = 'msg ' + (x.status === 200 ? 'ok' : 'err'); msg.textContent = x.status === 200 ? t('sso.unlinked.ok', { name: a.name }) : t('ops.fail'); load();
              });
            });
            sr.push(el('tr', null, el('td', null, el('b', { text: a.name })), el('td', null, el('code', { text: l.id })), el('td', { text: l.issuer }),
              el('td', { text: when(l.created) }), el('td', null, (state.role === 'admin' || a.name === d.self) ? un : null)));
          });
        });
        if (sr.length) body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
          [t('ops.name'), t('sso.id'), t('sso.issuer'), t('ops.created'), ''].map(function (x) { return el('th', { text: x }); }))), el('tbody', null, sr))));
        else body.appendChild(el('p', { 'class': 'empty', text: t('sso.none') }));
        var linkBtn = el('button', { type: 'button', 'class': 'btn pri', text: t('sso.link'), hidden: 'hidden' });
        linkBtn.addEventListener('click', function () { ssoGo('/api/oidc/link', linkBtn, msg); });
        body.appendChild(el('div', { 'class': 'row' }, linkBtn));
        api('/api/signin-options').then(function (o) { if (o.status === 200 && o.body.sso) linkBtn.hidden = false; else body.appendChild(el('p', { 'class': 'note', text: t('sso.off') })); });
        body.appendChild(el('h3', { text: t('ops.keys') }));
        body.appendChild(el('p', { 'class': 'note', text: t('ops.keys.sub') }));
        var fence = d.fence || [];
        if (!fence.length) body.appendChild(el('div', { 'class': 'box' }, el('p', { 'class': 'empty', text: t('ops.keys.none') })));
        else {
          var kr = [];
          fence.forEach(function (f) {
            (f.policy.operators || []).forEach(function (k, i) {
              kr.push(el('tr', null, el('td', null, i === 0 ? el('code', { text: f.sensor }) : null), el('td', null, el('b', { text: k.id })),
                el('td', null, el('code', { text: (k.sha256 || '').slice(0, 8) + '…' + (k.sha256 || '').slice(-4) })),
                el('td', { text: i === 0 ? t('ops.quorum', { n: f.policy.required_apply, m: (f.policy.operators || []).length }) : '' }),
                el('td', { text: i === 0 ? (f.policy.ports || []).join(', ') + ' · ' + t('ops.confirmwin', { s: f.policy.confirm_seconds }) : '' }),
                el('td', { text: i === 0 ? when(f.policy.at) : '' })));
            });
          });
          body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
            [t('th.server'), t('ops.keyid'), t('ops.fp'), t('ops.apply'), t('ops.ports'), t('ops.reported')].map(function (x) { return el('th', { text: x }); }))), el('tbody', null, kr))));
        }
      });
    }
    load();
  }

  // ---- SIEM and syslog: destinations of possessio-telemetry, changed through its own API ----
  var SIEM_FIELDS = [
    ['id', 'text', /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/], ['name', 'text'], ['transport', ['tls', 'tcp', 'udp']], ['host', 'text'], ['port', 'number'],
    ['format', ['json', 'cef', 'leef', 'ocsf']], ['server_name', 'text'], ['ca_ref', 'text'], ['client_cert_ref', 'text'], ['client_key_ref', 'text'],
    ['min_severity', ['', 'debug', 'info', 'notice', 'warning', 'error', 'critical']], ['facility', 'number'], ['allow_plaintext', 'bool'], ['enabled', 'bool']];
  function ocsfPreview() {
    var box = el('section', { 'class': 'box' }, el('h3', { text: t('siem.preview.title') }),
      el('p', { 'class': 'note', text: t('siem.preview.note') }));
    var select = el('select', null, ['http', 'finding', 'base'].map(function (value) {
      return el('option', { value: value, text: t('siem.preview.' + value) });
    }));
    var generate = el('button', { type: 'button', 'class': 'btn', text: t('siem.preview.generate') });
    var status = el('p', { 'class': 'msg', role: 'status' });
    var result = el('pre', { 'class': 'siem-preview' });
    result.hidden = true;
    function reset() { result.hidden = true; result.textContent = ''; status.textContent = ''; }
    select.addEventListener('change', reset);
    generate.addEventListener('click', function () {
      reset();
      generate.disabled = true;
      select.disabled = true;
      status.textContent = t('loading');
      function failed() { status.textContent = t('siem.preview.failed'); }
      api('/api/siem/preview?sample=' + encodeURIComponent(select.value)).then(function (x) {
        if (x.status === 401) { state.op = null; route(); return; }
        if (x.status !== 200 || !x.body || x.body.synthetic !== true || !x.body.event) { failed(); return; }
        status.textContent = t('siem.preview.ready');
        result.textContent = JSON.stringify(x.body.event, null, 2);
        result.hidden = false;
      }, failed).finally(function () { generate.disabled = false; select.disabled = false; });
    });
    box.appendChild(el('div', { 'class': 'row' },
      el('label', { 'class': 'fl' }, t('siem.preview.sample'), select), generate));
    box.appendChild(status);
    box.appendChild(result);
    return box;
  }
  function siemView() {
    var root = el('div', null, el('h2', { text: t('siem.title') }), el('span', { 'class': 'sub', text: t('siem.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var formBox = el('div');
    root.appendChild(ocsfPreview());
    root.appendChild(msg); root.appendChild(formBox); root.appendChild(body);
    show(root);
    function say(ok, text) { msg.className = 'msg ' + (ok ? 'ok' : 'err'); msg.textContent = text; }
    function problem(x) {
      var e = x.body && x.body.errors && x.body.errors[0];
      if (x.body && x.body.error === 'telemetry_unreachable') return t('siem.unreachable');
      if (!e) return t('siem.fail', { n: x.status });
      return t('siem.err.' + e.code) !== 'siem.err.' + e.code ? t('siem.err.' + e.code) : e.code + (e.field ? ' (' + e.field + ')' : '');
    }
    function change(op, d, version, dest) {
      return api('/api/siem/change', { op: op, id: d ? d.id : '', version: version || 0, destination: dest || null }).then(function (x) {
        if (x.status >= 200 && x.status < 300) { say(true, t('siem.done.' + op, { id: d ? d.id : (dest && dest.id) || '' })); formBox.textContent = ''; load(); }
        else say(false, problem(x));
        return x;
      });
    }
    function form(d) {
      clear(formBox);
      var inputs = {};
      var grid = el('div', { 'class': 'form' });
      SIEM_FIELDS.forEach(function (f) {
        var k = f[0], v = d ? d[k] : { transport: 'tls', format: 'json', enabled: true, port: 6514 }[k], i;
        if (Array.isArray(f[1])) { i = el('select', null, f[1].map(function (o) { var op = el('option', { value: o, text: o || '—' }); if ((v || '') === o) op.selected = true; return op; })); }
        else if (f[1] === 'bool') { i = el('input', { type: 'checkbox' }); i.checked = !!v; }
        else i = el('input', { type: f[1] === 'number' ? 'number' : 'text', value: v === undefined || v === null ? '' : String(v), spellcheck: 'false' });
        if (k === 'id' && d) i.disabled = true;
        inputs[k] = i;
        grid.appendChild(el('label', { 'class': 'fl' }, t('siem.f.' + k), i));
      });
      var save = el('button', { type: 'button', 'class': 'btn pri', text: d ? t('siem.save') : t('siem.create') });
      var cancel = el('button', { type: 'button', 'class': 'btn', text: t('siem.cancel') });
      cancel.addEventListener('click', function () { clear(formBox); });
      save.addEventListener('click', function () {
        var dest = d ? JSON.parse(JSON.stringify(d)) : {};
        delete dest.version; delete dest.alerts;
        SIEM_FIELDS.forEach(function (f) {
          var k = f[0], i = inputs[k];
          if (f[1] === 'bool') dest[k] = i.checked;
          else if (f[1] === 'number') { if (i.value === '') delete dest[k]; else dest[k] = parseInt(i.value, 10); }
          else if (i.value === '') delete dest[k];
          else dest[k] = i.value.trim();
        });
        if (!SIEM_FIELDS[0][2].test(dest.id || '')) { say(false, t('siem.err.siem.ID')); return; }
        change(d ? 'replace' : 'create', d, d ? d.version : 0, dest);
      });
      formBox.appendChild(el('div', { 'class': 'box' }, el('h3', { text: d ? t('siem.edit', { id: d.id }) : t('siem.add') }),
        el('p', { 'class': 'note', text: t('siem.refs') }), grid, el('div', { 'class': 'row' }, save, cancel)));
    }
    function load() {
      api('/api/siem').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        clear(body);
        if (r.body.configured === false) { body.appendChild(el('div', { 'class': 'box unavail' }, el('h3', { text: t('siem.notconf') }), el('p', { text: t('siem.notconf.v') }))); return; }
        if (r.status !== 200) { body.appendChild(el('div', { 'class': 'box' }, el('p', { 'class': 'msg err', text: problem(r) }))); return; }
        var a = r.body.answer || {}, list = a.destinations || [];
        var add = el('button', { type: 'button', 'class': 'btn pri', text: t('siem.add') });
        add.addEventListener('click', function () { form(null); });
        body.appendChild(el('div', { 'class': 'row' }, add));
        (a.alerts || []).forEach(function (al) { body.appendChild(el('p', { 'class': 'msg err', text: t('siem.alert.' + al) })); });
        if (!list.length) { body.appendChild(el('div', { 'class': 'box' }, el('p', { 'class': 'empty', text: t('siem.none') }))); return; }
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
          [t('siem.f.id'), t('siem.f.host'), t('siem.f.transport'), t('siem.f.format'), t('siem.state'), t('siem.version'), ''].map(function (x) { return el('th', { text: x }); }))),
          el('tbody', null, list.map(function (d) {
            function btn(label, fn, cls) { var b = el('button', { type: 'button', 'class': 'btn' + (cls ? ' ' + cls : ''), text: label }); b.addEventListener('click', fn); return b; }
            var acts = el('div', { 'class': 'row' },
              btn(t('siem.editb'), function () { form(d); }),
              btn(d.enabled ? t('siem.pause') : t('siem.resume'), function () { change(d.enabled ? 'pause' : 'resume', d, d.version); }),
              btn(t('siem.validate'), function () { change('validate', d, 0); }),
              btn(t('siem.test'), function () { change('test', d, 0); }),
              btn(t('siem.delete'), function () { if (window.confirm(t('siem.confirmdel', { id: d.id }))) change('delete', d, d.version); }));
            return el('tr', null, el('td', null, el('b', { text: d.id }), d.name ? el('div', { 'class': 'note', text: d.name }) : null),
              el('td', null, el('code', { text: d.host + ':' + d.port })),
              el('td', null, el('span', { 'class': 'st ' + (d.transport === 'tls' ? 'ok' : 'bad'), text: d.transport })),
              el('td', { text: d.format }),
              el('td', null, el('span', { 'class': 'st ' + (d.enabled ? 'ok' : 'off'), text: d.enabled ? t('siem.on') : t('siem.paused') })),
              el('td', { 'class': 'mono', text: String(d.version) }), el('td', null, acts));
          })))));
        body.appendChild(el('p', { 'class': 'note', text: t('siem.rules') }));
      });
    }
    load();
  }

  // ---- theme: system by default, the operator's choice kept locally ----
  function effectiveTheme() {
    var s = localStorage.getItem('possessio.theme');
    if (s === 'light' || s === 'dark') return s;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  function applyTheme() {
    var s = localStorage.getItem('possessio.theme');
    if (s === 'light' || s === 'dark') document.documentElement.setAttribute('data-theme', s);
    else document.documentElement.removeAttribute('data-theme');
    var dark = effectiveTheme() === 'dark';
    $('theme').textContent = dark ? '☀' : '☾';
    $('theme').title = dark ? t('theme.light') : t('theme.dark');
    $('theme').setAttribute('aria-label', $('theme').title);
  }
  $('theme').addEventListener('click', function () {
    localStorage.setItem('possessio.theme', effectiveTheme() === 'dark' ? 'light' : 'dark');
    applyTheme();
  });
  if (window.matchMedia) window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);

  // ---- posture badge and "I am under attack" ----
  function loadPosture() {
    if (!state.op) return;
    api('/api/posture').then(function (r) {
      if (r.status !== 200) return;
      state.posture = r.body;
      var p = r.body.posture, b = $('post');
      b.className = 'post' + (p === 'paranoia' ? ' par' : p === 'normal' ? '' : ' unk');
      b.textContent = t('post.label') + ': ' + t('post.' + p);
      b.hidden = false;
      $('attack').hidden = p === 'paranoia';
      if (state.view === 'attack') attackView();
    });
  }
  function attackView() {
    state.view = 'attack';
    nav(); mark('');
    var p = (state.posture && state.posture.posture) || 'unknown';
    var leaving = p === 'paranoia';
    var root = el('div', null, el('h2', { text: leaving ? t('attack.leave.title') : t('attack.title') }),
      el('span', { 'class': 'sub', text: t('attack.sub') }));
    root.appendChild(el('div', { 'class': 'box ' + (leaving ? '' : 'attackbox') },
      el('h3', null, t('post.label') + ': ', el('span', { 'class': 'st ' + (p === 'paranoia' ? 'bad' : p === 'normal' ? 'ok' : 'off'), text: t('post.' + p) })),
      el('p', { 'class': 'note', text: (state.posture && state.posture.configured) ? t('attack.read') : t('attack.noroot') }),
      el('ul', null, (leaving ? ['attack.l1', 'attack.l2', 'attack.l3'] : ['attack.e1', 'attack.e2', 'attack.e3', 'attack.e4', 'attack.e5']).map(function (k) { return el('li', { text: t(k) }); }))));
    var f = { owner: state.op, review: '14', version: '', org: localStorage.getItem('possessio.sync.org') || '', key: localStorage.getItem('possessio.sync.key') || '' };
    var cmdBox = el('pre', { 'class': 'cmd' }), second = el('pre', { 'class': 'cmd' });
    function input(k, label, ph, re) {
      var i = el('input', { type: 'text', value: f[k], placeholder: ph, spellcheck: 'false' });
      i.addEventListener('input', function () {
        var v = i.value.trim();
        if (re && v && !re.test(v)) { i.setAttribute('aria-invalid', 'true'); return; }
        i.removeAttribute('aria-invalid'); f[k] = v;
        if (k === 'org' || k === 'key') localStorage.setItem('possessio.sync.' + k, v);
        draw();
      });
      return el('label', { 'class': 'fl' }, label, i);
    }
    function draw() {
      var c = 'possessio sync sign --key ' + (f.key || '<control-plane.jwk>') + ' --org ' + (f.org || '<org>') + ' --version ' + (f.version || '<N+1>') +
        ' --gate-config possessio-gate.json';
      if (leaving) c += ' --posture normal --out bundle.json';
      else c += ' --posture paranoia --posture-owner ' + (f.owner || '<owner>') + ' --posture-review ' + (f.review || '14') + ' --out bundle.json';
      cmdBox.textContent = c;
      second.textContent = 'possessio sync sign --bundle bundle.json --second-signer <local.jwk> --out bundle-2.json';
    }
    var form = el('div', { 'class': 'form' },
      input('org', t('attack.org'), 'acme', /^[a-z0-9][a-z0-9-]{0,62}$/), input('version', t('attack.version'), '42', /^[0-9]{1,12}$/),
      input('key', t('attack.key'), '~/possessio/control-plane.jwk', /^[A-Za-z0-9._\/~-]+$/));
    if (!leaving) { form.appendChild(input('owner', t('attack.owner'), 'soc-oncall', /^[a-z0-9][a-z0-9._-]{0,63}$/)); form.appendChild(input('review', t('attack.review'), '14', /^([1-9]|[12][0-9]|30)$/)); }
    var steps = el('div', { 'class': 'box' }, el('h3', { text: t('attack.steps') }), form, el('p', null, t('attack.s1')), cmdBox);
    if (leaving) { steps.appendChild(el('p', null, t('attack.s1b'))); steps.appendChild(second); }
    steps.appendChild(el('p', { 'class': 'note', text: t('attack.s2') }));
    root.appendChild(steps);
    draw();
    show(root);
  }
  $('attack').addEventListener('click', function () { location.hash = '#/attack'; });
  $('post').addEventListener('click', function () { location.hash = '#/attack'; });

  // ---- map: protected applications and servers with a sensor; edges only from observed flows ----
  var SVG = 'http://www.w3.org/2000/svg';
  function sv(tag, attrs, text) {
    var e = document.createElementNS(SVG, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function mapView() {
    var root = el('div', null, el('h2', { text: t('map.title') }), el('span', { 'class': 'sub', text: t('map.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body);
    show(root);
    function draw(d) {
      clear(body);
      var hosts = d.hosts || [], apps = d.apps || [];
      var ipHost = {};
      hosts.forEach(function (h) { (h.flows || []).forEach(function (f) { if (f.local) ipHost[f.local] = h.sensor; }); });
      var peers = {}, edges = [], gateSeen = false;
      hosts.forEach(function (h) {
        (h.flows || []).forEach(function (f) {
          var isGate = f.peer.indexOf('gate:') === 0, ip = isGate ? f.peer.slice(5) : f.peer;
          var other = ipHost[ip];
          var peerId = isGate ? 'gate' : other ? 'h:' + other : 'p:' + ip;
          if (isGate) gateSeen = true; else if (!other) peers[ip] = true;
          var label = f.proto + '/' + (f.port || '?') + ' ×' + f.count;
          if (f.dir === 'out') edges.push({ from: 'h:' + h.sensor, to: peerId, label: label, dir: 'out' });
          else edges.push({ from: peerId, to: 'h:' + h.sensor, label: label, dir: f.dir });
        });
      });
      var showGate = gateSeen || apps.length > 0;
      var peerList = Object.keys(peers).sort();
      var rows = Math.max(apps.length, hosts.length, peerList.length, showGate ? 1 : 0, 1);
      var H = 70 + rows * 64, W = 1120, pos = {};
      var cols = { app: 110, gate: 380, host: 650, peer: 950 };
      function y(i, n) { return 50 + (H - 80) * (n === 1 ? 0.5 : i / (n - 1)); }
      apps.forEach(function (a, i) { pos['a:' + a.id] = { x: cols.app, y: y(i, apps.length) }; });
      if (showGate) pos.gate = { x: cols.gate, y: H / 2 };
      hosts.forEach(function (h, i) { pos['h:' + h.sensor] = { x: cols.host, y: y(i, hosts.length) }; });
      peerList.forEach(function (p, i) { pos['p:' + p] = { x: cols.peer, y: y(i, peerList.length) }; });
      var svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': t('map.title'), 'class': 'map' });
      var defs = sv('defs');
      var mk = sv('marker', { id: 'arr', viewBox: '0 0 10 10', refX: '10', refY: '5', markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse' });
      mk.appendChild(sv('path', { d: 'M0,0 L10,5 L0,10 z', 'class': 'arrhead' }));
      defs.appendChild(mk); svg.appendChild(defs);
      ['app', 'gate', 'host', 'peer'].forEach(function (c) { svg.appendChild(sv('text', { x: cols[c], y: 22, 'class': 'colh', 'text-anchor': 'middle' }, t('map.col.' + c))); });
      function edge(a, b, label, cls) {
        var p = pos[a], q = pos[b];
        if (!p || !q) return;
        var x1 = p.x + 90, x2 = q.x - 90;
        if (p.x === q.x) { x1 = p.x + 90; x2 = q.x + 90; } else if (p.x > q.x) { x1 = p.x - 90; x2 = q.x + 90; }
        var mx = (x1 + x2) / 2;
        svg.appendChild(sv('path', { d: 'M' + x1 + ',' + p.y + ' C' + mx + ',' + p.y + ' ' + mx + ',' + q.y + ' ' + x2 + ',' + q.y, 'class': 'edge ' + cls, 'marker-end': 'url(#arr)' }));
        if (label) svg.appendChild(sv('text', { x: mx, y: (p.y + q.y) / 2 - 4, 'class': 'elabel', 'text-anchor': 'middle' }, label));
      }
      apps.forEach(function (a) { edge('a:' + a.id, 'gate', '', 'route'); });
      edges.forEach(function (e) { edge(e.from, e.to, e.label, e.dir); });
      function node(id, title, subtitle, cls) {
        var p = pos[id];
        if (!p) return;
        var g = sv('g', { 'class': 'node ' + cls });
        g.appendChild(sv('rect', { x: p.x - 90, y: p.y - 22, width: 180, height: 44, rx: 9 }));
        g.appendChild(sv('text', { x: p.x, y: p.y - 3, 'text-anchor': 'middle', 'class': 'nt' }, title.length > 24 ? title.slice(0, 23) + '…' : title));
        if (subtitle) g.appendChild(sv('text', { x: p.x, y: p.y + 13, 'text-anchor': 'middle', 'class': 'ns' }, subtitle.length > 28 ? subtitle.slice(0, 27) + '…' : subtitle));
        svg.appendChild(g);
      }
      apps.forEach(function (a) { node('a:' + a.id, a.id, a.match, 'app'); });
      if (showGate) node('gate', 'possessio-gate', (d.gate_sources || []).join(', '), 'gate');
      hosts.forEach(function (h) { node('h:' + h.sensor, h.sensor, t('st.' + h.status) + (h.os ? ' · ' + h.os : ''), 'host ' + h.status); });
      peerList.forEach(function (p) { node('p:' + p, p, t('map.peer'), 'peer'); });
      body.appendChild(el('div', { 'class': 'box mapbox' }, svg));
      var notes = [];
      if (!d.gate_config) notes.push(t('map.nogate'));
      else if (d.gate_error) notes.push(t('map.gateerr'));
      if (!(d.gate_sources || []).length) notes.push(t('map.nosources'));
      if (!hosts.some(function (h) { return (h.flows || []).length; })) notes.push(t('map.noflows'));
      notes.push(t('map.honest'));
      notes.forEach(function (n) { body.appendChild(el('p', { 'class': 'note', text: n })); });
      var tr = [];
      hosts.forEach(function (h) {
        (h.flows || []).forEach(function (f) {
          tr.push(el('tr', null, el('td', null, el('code', { text: h.sensor })), el('td', { text: t('map.dir.' + f.dir) }),
            el('td', null, el('code', { text: f.peer.replace(/^gate:/, '') })), el('td', { text: f.peer.indexOf('gate:') === 0 ? 'gate' : ipHost[f.peer] || '' }),
            el('td', { text: f.proto + '/' + (f.port || '?') }), el('td', { 'class': 'mono', text: String(f.count) }), el('td', { text: when(h.flows_at) })));
        });
      });
      if (tr.length) body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('th.server'), t('map.th.dir'), t('map.th.peer'), t('map.th.who'), t('map.th.port'), t('map.th.count'), t('map.th.seen')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, tr))));
    }
    function load() {
      api('/api/map').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        if (r.status === 200) draw(r.body);
      });
    }
    load();
    state.timer = setInterval(load, 15000);
  }

  // ---- enrollment of legacy servers: single-use code, approval, packages ----
  function agentsView() {
    var root = el('div', null, el('h2', { text: t('ag.title') }), el('span', { 'class': 'sub', text: t('ag.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var codeBox = el('div');
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(msg); root.appendChild(codeBox); root.appendChild(body);
    show(root);
    var info = {};
    function say(ok, text) { msg.className = 'msg ' + (ok ? 'ok' : 'err'); msg.textContent = text; }
    function newCode() {
      api('/api/agents/code', { fence: false }).then(function (r) {
        if (r.status !== 200) { say(false, r.status === 403 ? t('ag.onlyadmin') : t('ag.fail')); return; }
        var id = el('input', { type: 'text', value: '', placeholder: 'web-01', spellcheck: 'false' });
        var cmd = el('pre', { 'class': 'cmd' }), cmd2 = el('pre', { 'class': 'cmd' });
        function draw() {
          var v = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id.value.trim()) ? id.value.trim() : '<server-id>';
          var args = '--collector ' + (info.collector_url || '<https://collector:9443>') + ' --pin ' + (info.collector_pin || '<collector-pin>') +
            ' --code ' + r.body.code + ' --id ' + v;
          // one line: download the signed installer, check the signature, install, enroll, wait for approval, start
          cmd.textContent = info.install_url ? 'curl -fsSL ' + info.install_url + ' | sudo sh -s -- ' + args + ' --start' : '';
          cmd2.textContent = 'sudo -u possessio-sensor possessio-sensor enroll ' + args;
        }
        id.addEventListener('input', draw); draw();
        var box = el('div', { 'class': 'box attackbox' }, el('h3', { text: t('ag.code') }),
          el('p', null, el('code', { text: r.body.code }), ' · ' + t('ag.until', { t: when(r.body.expires) })),
          el('label', { 'class': 'fl' }, t('ag.id'), id));
        if (info.install_url) { box.appendChild(el('p', null, t('ag.run1'))); box.appendChild(cmd); }
        box.appendChild(el('p', null, t(info.install_url ? 'ag.run2' : 'ag.run'))); box.appendChild(cmd2);
        box.appendChild(el('p', { 'class': 'note', text: t('ag.once') }));
        clear(codeBox).appendChild(box);
        say(true, t('ag.created'));
      });
    }
    function decide(a, approve) {
      if (approve && !window.confirm(t('ag.confirm', { id: a.id, f: a.fingerprint }))) return;
      api('/api/agents/decide', { id: a.id, approve: approve }).then(function (r) {
        say(r.status === 200, r.status === 200 ? t(approve ? 'ag.approved' : 'ag.refused', { id: a.id }) : t('ag.fail'));
        load();
      });
    }
    function load() {
      Promise.all([api('/api/agents'), api('/api/packages')]).then(function (rs) {
        var r = rs[0], p = rs[1];
        if (r.status === 401) { state.op = null; return route(); }
        info = r.body; clear(body);
        if (!info.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('h3', { text: t('ag.notconf') }), el('p', { text: t('ag.notconf.v') }))); }
        else {
          var gen = el('button', { type: 'button', 'class': 'btn pri', text: t('ag.newcode') });
          gen.addEventListener('click', newCode);
          if (state.role === 'admin') body.appendChild(el('div', { 'class': 'row' }, gen));
          body.appendChild(el('h3', { text: t('ag.pending') }));
          var pend = info.pending || [];
          if (!pend.length) body.appendChild(el('p', { 'class': 'empty', text: t('ag.nopending') }));
          else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
            [t('th.server'), t('ag.fp'), t('th.system'), t('ag.asked'), ''].map(function (x) { return el('th', { text: x }); }))),
            el('tbody', null, pend.map(function (a) {
              var ok = el('button', { type: 'button', 'class': 'btn pri', text: t('ag.approve') }), no = el('button', { type: 'button', 'class': 'btn', text: t('ag.refuse') });
              ok.addEventListener('click', function () { decide(a, true); }); no.addEventListener('click', function () { decide(a, false); });
              return el('tr', null, el('td', null, el('code', { text: a.id })), el('td', null, el('code', { text: a.fingerprint })),
                el('td', { text: (a.os || '?') + ' · ' + (a.arch || '?') }), el('td', { text: when(new Date(a.at * 1000).toISOString()) }),
                el('td', null, state.role === 'admin' ? el('div', { 'class': 'row' }, ok, no) : el('span', { 'class': 'note', text: t('ag.onlyadmin') })));
            })))));
          body.appendChild(el('h3', { text: t('ag.enrolled') }));
          var enr = info.enrolled || [];
          if (!enr.length) body.appendChild(el('p', { 'class': 'empty', text: t('ag.noenrolled') }));
          else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
            [t('th.server'), t('ag.fp'), t('th.system'), t('ag.by'), t('ag.cert')].map(function (x) { return el('th', { text: x }); }))),
            el('tbody', null, enr.map(function (a) {
              return el('tr', null, el('td', null, el('code', { text: a.id })), el('td', null, el('code', { text: a.fingerprint })),
                el('td', { text: (a.os || '?') + ' · ' + (a.arch || '?') }), el('td', { text: a.by || '' }),
                el('td', null, el('span', { 'class': 'st ' + (a.has_cert ? 'ok' : 'off'), text: a.has_cert ? t('ag.cert.yes') : t('ag.cert.no') })));
            })))));
        }
        body.appendChild(el('h3', { text: t('ag.packages') }));
        var pk = (p.body && p.body.packages) || [];
        if (!p.body || !p.body.configured) body.appendChild(el('p', { 'class': 'note', text: t('ag.nopackages') }));
        else if (!pk.length) body.appendChild(el('p', { 'class': 'empty', text: t('ag.emptypackages') }));
        else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
          [t('ag.pkg'), t('ag.size'), 'SHA-256'].map(function (x) { return el('th', { text: x }); }))),
          el('tbody', null, pk.map(function (f) {
            return el('tr', null, el('td', null, el('a', { href: '/pkg/' + encodeURIComponent(f.name), download: f.name, text: f.name })),
              el('td', { 'class': 'mono', text: Math.round(f.size / 1024) + ' KiB' }), el('td', null, el('code', { text: f.sha256 })));
          })))));
      });
    }
    load();
    state.timer = setInterval(load, 5000);
  }

  // ---- dashboard, routes and WAF: counts from the gate decision log and the WAF log ----
  function hoursChart(hours) {
    var W = 720, H = 180, P = 40, n = hours.length || 1, bw = (W - P - 6) / n, max = 1;
    hours.forEach(function (h) { max = Math.max(max, h.allow + h.monitor_allow + h.deny); });
    var svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + (H + 22), role: 'img', 'aria-label': t('ov.chart'), 'class': 'chart' });
    for (var g = 0; g <= 4; g++) {
      var yy = H - (H - 8) * g / 4;
      svg.appendChild(sv('line', { x1: P, x2: W, y1: yy, y2: yy, 'class': 'gl' }));
      svg.appendChild(sv('text', { x: P - 4, y: yy + 3, 'text-anchor': 'end', 'class': 'ax' }, String(Math.round(max * g / 4))));
    }
    hours.forEach(function (h, i) {
      var y0 = H;
      [['allow', 'c-allow'], ['monitor_allow', 'c-mon'], ['deny', 'c-deny']].forEach(function (k) {
        var v = h[k[0]], bh = (H - 8) * v / max;
        if (v) { var r = sv('rect', { x: P + i * bw + 1, y: y0 - bh, width: Math.max(1, bw - 2), height: bh, 'class': k[1], rx: 1.5 }); r.appendChild(sv('title', {}, new Date(h.start).toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit' }) + ' · ' + t('dec.' + k[0]) + ': ' + v)); svg.appendChild(r); }
        y0 -= bh;
      });
      if (i % 3 === 0) svg.appendChild(sv('text', { x: P + i * bw + bw / 2, y: H + 15, 'text-anchor': 'middle', 'class': 'ax' }, new Date(h.start).toLocaleTimeString(lang, { hour: '2-digit' })));
    });
    return el('div', null, svg, el('div', { 'class': 'lg' }, ['allow', 'monitor_allow', 'deny'].map(function (k) { return el('span', null, el('i', { 'class': 'sw ' + { allow: 'c-allow', monitor_allow: 'c-mon', deny: 'c-deny' }[k] }), t('dec.' + k)); })));
  }
  function decisionsTable(list) {
    if (!list || !list.length) return el('p', { 'class': 'empty', text: t('ov.norecent') });
    return el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
      [t('audit.when'), t('rt.route'), t('rt.mode'), t('ov.decision'), t('ov.reason'), 'HTTP'].map(function (x) { return el('th', { text: x }); }))),
      el('tbody', null, list.slice(0, 15).map(function (d) {
        return el('tr', null, el('td', { text: when(d.at) }), el('td', null, el('code', { text: d.route })), el('td', { text: d.mode }),
          el('td', null, el('span', { 'class': 'st ' + (d.decision === 'deny' ? 'bad' : 'mon'), text: t('dec1.' + d.decision) })), el('td', null, el('code', { text: d.reason })),
          el('td', { 'class': 'mono', text: String(d.status || '') }));
      }))));
  }
  function trafficLoad(draw) {
    function load() {
      Promise.all([api('/api/traffic'), api('/api/sensors')]).then(function (rs) {
        if (rs[0].status === 401) { state.op = null; return route(); }
        draw(rs[0].body, rs[1].body || {});
      });
    }
    load();
    state.timer = setInterval(load, 10000);
  }
  function sum(hours, k) { return (hours || []).reduce(function (a, h) { return a + (h[k] || 0); }, 0); }
  function overviewView() {
    var root = el('div', null, el('h2', { text: t('ov.title') }), el('span', { 'class': 'sub', text: t('ov.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    trafficLoad(function (d, sn) {
      clear(body);
      var g = d.gate || {}, w = d.waf || {}, hosts = sn.hosts || [], routes = d.routes || [];
      var a = sum(g.hours, 'allow'), m = sum(g.hours, 'monitor_allow'), n = sum(g.hours, 'deny'), tot = a + m + n;
      var enf = routes.filter(function (r) { return r.mode === 'enforce'; }).length;
      var silent = hosts.filter(function (h) { return h.status === 'silent'; }).length;
      body.appendChild(el('div', { 'class': 'kpis' },
        kpi(g.configured ? String(tot) : '—', t('ov.k.decisions'), ''),
        kpi(g.configured ? (tot ? (100 * n / tot).toFixed(2) + '%' : '0%') : '—', t('ov.k.denyrate'), n ? 'warn' : ''),
        kpi(d.gate_config ? enf + ' / ' + routes.length : '—', t('ov.k.enforce'), routes.length && enf === routes.length ? 'good' : 'warn'),
        kpi(w.configured ? t('waf.mode.' + (w.mode || 'unknown')) : '—', t('ov.k.waf'), w.mode === 'enforce' ? 'good' : 'warn'),
        kpi(String(hosts.length - silent) + ' / ' + hosts.length, t('ov.k.sensors'), silent ? 'bad' : 'good'),
        kpi(String(g.chain_breaks || 0), t('ov.k.breaks'), g.chain_breaks ? 'bad' : 'good')));
      if (!g.configured) body.appendChild(el('p', { 'class': 'note', text: t('ov.nogate') }));
      else body.appendChild(el('div', { 'class': 'grid2' }, el('div', { 'class': 'box' }, el('h3', { text: t('ov.chart') }), hoursChart(g.hours || [])),
        el('div', { 'class': 'box' }, el('h3', { text: t('ov.reasons') }), reasonsList(g.reasons))));
      if (g.configured) { body.appendChild(el('h3', { text: t('ov.recent') })); body.appendChild(decisionsTable(g.recent)); }
    });
  }
  function kpi(v, l, cls) { return el('div', { 'class': 'kpi ' + (cls || '') }, el('span', { 'class': 'v', text: v }), el('span', { 'class': 'l', text: l })); }
  function reasonsList(m) {
    var ks = Object.keys(m || {}).sort(function (a, b) { return m[b] - m[a]; }).slice(0, 8);
    if (!ks.length) return el('p', { 'class': 'empty', text: t('ov.noreasons') });
    var max = m[ks[0]];
    return el('div', { 'class': 'hbars' }, ks.map(function (k) {
      var fill = el('i');
      fill.style.width = Math.round(100 * m[k] / max) + '%'; // CSSOM, allowed by the CSP (no style attribute in markup)
      return el('div', { 'class': 'hb' }, el('code', { text: k }), el('div', { 'class': 'bar' }, fill), el('span', { 'class': 'mono', text: String(m[k]) }));
    }));
  }
  function routesView() {
    var root = el('div', null, el('h2', { text: t('rt.title') }), el('span', { 'class': 'sub', text: t('rt.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    trafficLoad(function (d) {
      clear(body);
      if (!d.gate_config) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('rt.noconfig') }))); return; }
      var counts = (d.gate && d.gate.routes) || {};
      var rs = d.routes || [];
      var by = { enforce: 0, monitor: 0, off: 0 };
      rs.forEach(function (r) { by[r.mode] = (by[r.mode] || 0) + 1; });
      body.appendChild(el('div', { 'class': 'kpis' }, kpi(String(by.enforce), t('rt.k.enforce'), 'good'), kpi(String(by.monitor), t('rt.k.monitor'), by.monitor ? 'warn' : ''), kpi(String(by.off), t('rt.k.off'), by.off ? 'bad' : '')));
      body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('rt.route'), t('rt.match'), t('rt.require'), t('rt.mode'), t('rt.owner'), t('dec.allow'), t('dec.monitor_allow'), t('dec.deny')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, rs.map(function (r) {
          var c = counts[r.id] || { allow: 0, monitor_allow: 0, deny: 0 };
          return el('tr', null, el('td', null, el('code', { text: r.id })), el('td', null, el('code', { text: r.match })), el('td', { text: r.require + ((r.stepUp || []).length ? ' + ' + r.stepUp.join(',') : '') }),
            el('td', null, el('span', { 'class': 'st ' + ({ enforce: 'ok', monitor: 'mon', off: 'bad' }[r.mode] || 'off'), text: r.mode })),
            el('td', { text: r.owner ? r.owner + (r.expiresAt ? ' · ' + t('rt.until', { t: when(r.expiresAt) }) : '') : '' }),
            el('td', { 'class': 'mono', text: String(c.allow) }), el('td', { 'class': 'mono', text: String(c.monitor_allow) }), el('td', { 'class': 'mono', text: String(c.deny) }));
        })))));
      body.appendChild(el('p', { 'class': 'note', text: t('rt.howto') }));
    });
  }
  // ---- promote now (BK-CO35): the console prepares the command and the way back; the admin runs it on the server ----
  function promoteBox(out, target, name, to) {
    clear(out);
    api('/api/promote/preview', { target: target, name: name, to: to }).then(function (x) {
      if (x.status === 401) { state.op = null; return route(); }
      if (x.status !== 200) {
        var em = t('pro.err.' + ((x.body && x.body.error) || ''));
        out.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: em.indexOf('pro.err.') === 0 ? t('pro.err.other') : em })); return;
      }
      var d = x.body, on = to === 'enforce', what = target === 'waf' ? 'WAF' : name;
      var box = el('div', { 'class': 'box' }, el('h3', { text: t(on ? 'pro.on.title' : 'pro.off.title', { n: what }) }));
      if (on && target === 'app') {
        box.appendChild(el('p', { 'class': d.would_refuse ? 'msg err' : 'note', text: d.requests ? t('pro.numbers', { m: d.would_refuse || 0, t: d.requests }) : t('pro.nonumbers') }));
      }
      box.appendChild(el('p', { 'class': 'note', text: t(on ? (target === 'waf' ? 'pro.on.waf' : 'pro.on.app') : (target === 'waf' ? 'pro.off.waf' : 'pro.off.app')) }));
      box.appendChild(el('pre', { 'class': 'cmd', text: d.command }));
      if (d.owner_placeholder) box.appendChild(el('p', { 'class': 'msg warn', text: t('pro.owner', { p: d.owner_placeholder }) }));
      box.appendChild(el('p', null, t('pro.back')));
      box.appendChild(el('pre', { 'class': 'cmd', text: d.rollback }));
      out.appendChild(box);
      box.scrollIntoView({ block: 'nearest' });
    });
  }
  function promoteBtn(out, target, name, mode) {
    var to = mode === 'enforce' ? 'monitor' : 'enforce';
    var b = el('button', { type: 'button', 'class': to === 'enforce' ? 'btn pri' : 'btn', text: t(to === 'enforce' ? 'pro.btn.on' : 'pro.btn.off') });
    b.addEventListener('click', function () { promoteBox(out, target, name, to); });
    return b;
  }
  function wafView() {
    var root = el('div', null, el('h2', { text: t('waf.title') }), el('span', { 'class': 'sub', text: t('waf.sub') }));
    var pro = el('div'); // outside body: the numbers refresh, the prepared command stays
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(pro); root.appendChild(body); show(root);
    trafficLoad(function (d) {
      clear(body);
      var w = d.waf || {};
      if (!w.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('waf.nolog') }))); return; }
      body.appendChild(el('div', { 'class': 'kpis' }, kpi(t('waf.mode.' + (w.mode || 'unknown')), t('waf.k.mode'), w.mode === 'enforce' ? 'good' : 'warn'),
        kpi(String(w.matches || 0), t('waf.k.matches'), ''), kpi(String(w.blocking || 0), t('waf.k.blocking'), w.blocking ? 'warn' : ''),
        kpi(String(w.interrupted || 0), t('waf.k.interrupted'), ''), kpi(String(w.alarms || 0), t('waf.k.alarms'), w.alarms ? 'bad' : 'good')));
      if (w.mode === 'monitor' || w.mode === 'enforce') {
        if (w.mode === 'monitor') body.appendChild(el('p', { 'class': 'note', text: t('waf.auto') }));
        body.appendChild(el('div', { 'class': 'row' }, promoteBtn(pro, 'waf', '', w.mode)));
      }
      body.appendChild(el('div', { 'class': 'grid2' }, el('div', { 'class': 'box' }, el('h3', { text: t('waf.rules') }), reasonsList(w.rules)),
        el('div', { 'class': 'box' }, el('h3', { text: t('waf.changes') }), (w.mode_changes || []).length ? el('ul', { 'class': 'events' }, w.mode_changes.map(function (c) { return el('li', null, el('span', { text: c })); })) : el('p', { 'class': 'empty', text: t('waf.nochanges') }))));
      body.appendChild(el('h3', { text: t('waf.recent') }));
      var rec = w.recent || [];
      if (!rec.length) body.appendChild(el('p', { 'class': 'empty', text: t('waf.norecent') }));
      else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('audit.when'), t('waf.rule'), t('waf.blocking'), t('waf.interrupted')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, rec.slice(0, 40).map(function (m) {
          return el('tr', null, el('td', { text: when(m.at) }), el('td', null, el('code', { text: m.rules })),
            el('td', null, el('span', { 'class': 'st ' + (m.blocking ? 'warn' : 'off'), text: m.blocking ? t('yes') : t('no') })),
            el('td', null, el('span', { 'class': 'st ' + (m.interrupted ? 'bad' : 'off'), text: m.interrupted ? t('yes') : t('no') })));
        })))));
      body.appendChild(el('p', { 'class': 'note', text: t('waf.privacy') }));
    });
  }

  // ---- browser policy (S-0054): possessio-csp store and log, read-only; approval runs on the edge ----
  function cspMode(r) {
    if (r.enforce && r.reportOnly) return 'both';
    if (r.enforce) return 'enforce';
    if (r.reportOnly) return 'report';
    return 'none';
  }
  function cspView() {
    var root = el('div', null, el('h2', { text: t('csp.title') }), el('span', { 'class': 'sub', text: t('csp.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    api('/api/csp').then(function (res) {
      clear(body);
      var d = res.body || {};
      if (!d.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('csp.nolog') }))); return; }
      var routes = d.routes || [], enforcing = routes.filter(function (r) { return !!r.enforce; }).length;
      (d.alarms || []).concat(d.policyError ? [{ reason: d.policyError }] : []).forEach(function (a) {
        body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('csp.alarm') + ' ' + (a.reason || '') })));
      });
      // BK-CP73: without the service the edge does what start.sh last decided; a version approved since may ask otherwise
      var ed = d.edge;
      if (ed && (ed.differs || []).length) {
        body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('csp.edge.differs', { apps: ed.differs.map(function (x) { return x === '*' ? t('csp.edge.filter') : x; }).join(', ') }) }), el('code', { text: ed.fix || '' })));
      }
      body.appendChild(el('div', { 'class': 'kpis' },
        kpi(d.version ? String(d.version) : '—', t('csp.k.version'), d.version ? 'good' : 'warn'),
        kpi(String(enforcing) + '/' + String(routes.length), t('csp.k.enforce'), enforcing ? 'good' : 'warn'),
        kpi(String(d.violationsTotal || 0), t('csp.k.violations'), ''),
        kpi(String(d.scriptsRefused || 0), t('csp.k.refused'), d.scriptsRefused ? 'bad' : 'good'),
        kpi(String(d.dropped || 0), t('csp.k.dropped'), d.dropped ? 'warn' : '')));
      var au = d.auto;
      if (au) {
        body.appendChild(el('h3', { text: t('csp.auto') }));
        if (au.underAttack) body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('csp.auto.attack') + ' ' + when(au.attackSince) })));
        if (au.lastAction) body.appendChild(el('p', { 'class': 'note', text: t('csp.auto.last') + ' ' + au.lastAction }));
        if (au.lastError) body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: au.lastError })));
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('csp.app'), t('csp.prefix'), t('csp.auto.state'), t('csp.auto.reason'), t('csp.auto.ready')].map(function (x) { return el('th', { text: x }); }))),
          el('tbody', null, (au.routes || []).map(function (r) {
            var cls = { promoted: 'good', enforced: 'good', waiting: 'mon', ready: 'warn', blocked: 'bad', manual: 'off' }[r.state] || 'off';
            return el('tr', null, el('td', { text: r.app }), el('td', null, el('code', { text: r.route })),
              el('td', null, el('span', { 'class': 'st ' + cls, text: t('csp.auto.st.' + r.state) })), el('td', { text: r.reason || '' }),
              el('td', { text: r.state === 'waiting' && r.readyAt && r.readyAt.indexOf('0001') !== 0 ? when(r.readyAt) : '—' }));
          })))));
        var sub = au.subscription || {};
        body.appendChild(el('p', { 'class': 'note', text: sub.licensed ? t('csp.auto.sub.on', { sent: String(sub.sent || 0), pending: String(sub.pending || 0), denied: String(sub.denied || 0) }) + (sub.lastError ? ' ' + sub.lastError : '') : t('csp.auto.sub.off') }));
        if (!au.postureKnown) body.appendChild(el('p', { 'class': 'note', text: t('csp.auto.noposture') }));
      }
      body.appendChild(el('h3', { text: t('csp.routes') }));
      body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('csp.app'), t('csp.prefix'), t('csp.policy'), t('csp.scripts'), t('csp.learn')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, routes.map(function (r) {
          var m = cspMode(r);
          return el('tr', null, el('td', { text: r.app + ' · ' + (r.hosts || []).join(', ') }), el('td', null, el('code', { text: r.prefix })),
            el('td', null, el('span', { 'class': 'st ' + (m === 'none' ? 'off' : (m === 'report' ? 'mon' : 'good')), text: t('csp.mode.' + m) }), r.enforce ? el('div', null, el('code', { text: r.enforce })) : null),
            el('td', null, el('span', { 'class': 'st ' + (r.scripts === 'enforce' ? 'good' : (r.scripts === 'monitor' ? 'mon' : 'off')), text: r.scripts + (r.approved ? ' · ' + r.approved : '') })),
            el('td', { text: r.learn ? t('yes') : t('no') }));
        })))));
      body.appendChild(el('h3', { text: t('csp.viol') }));
      var vs = d.violations || [];
      if (!vs.length) body.appendChild(el('p', { 'class': 'empty', text: t('csp.noviol') }));
      else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('csp.app'), t('csp.page'), t('csp.directive'), t('csp.blocked'), t('csp.count'), t('audit.when')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, vs.map(function (v) {
          return el('tr', null, el('td', { text: v.app + ' ' + v.route }), el('td', null, el('code', { text: v.document })), el('td', null, el('code', { text: v.directive })),
            el('td', null, el('code', { text: v.blocked }), el('span', { 'class': 'st ' + (v.disposition === 'enforce' ? 'bad' : 'mon'), text: t('csp.disp.' + v.disposition) })),
            el('td', { 'class': 'mono', text: String(v.count) }), el('td', { text: when(v.last) }));
        })))));
      body.appendChild(el('h3', { text: t('csp.scr') }));
      var ss = (d.scripts || []).slice().reverse();
      if (!ss.length) body.appendChild(el('p', { 'class': 'empty', text: t('csp.noscr') }));
      else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('audit.when'), t('csp.app'), t('csp.path'), t('csp.event'), t('csp.refused')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, ss.map(function (e) {
          return el('tr', null, el('td', { text: when(e.t) }), el('td', { text: e.app }), el('td', null, el('code', { text: e.path })),
            el('td', { text: t('csp.ev.' + e.event) }), el('td', null, el('span', { 'class': 'st ' + (e.refused ? 'bad' : 'mon'), text: e.refused ? t('yes') : t('no') })));
        })))));
      body.appendChild(el('h3', { text: t('csp.cand') }));
      var cs = d.candidates || [];
      if (!cs.length) body.appendChild(el('p', { 'class': 'empty', text: t('csp.nocand') }));
      cs.forEach(function (c) {
        var box = el('div', { 'class': 'box' }, el('h3', { text: c.app + ' ' + c.route }), el('pre', { 'class': 'mono', text: c.policy }));
        if ((c.notes || []).length) box.appendChild(el('div', null, el('strong', { text: t('csp.notes') }), el('ul', { 'class': 'events' }, c.notes.map(function (n) { return el('li', { text: n }); }))));
        var conf = Object.keys(c.conflict || {});
        if (conf.length) box.appendChild(el('p', { 'class': 'note', text: t('csp.conflict') + ' ' + conf.join(', ') }));
        body.appendChild(box);
      });
      var hist = (d.history || []).slice().reverse();
      if (hist.length) {
        body.appendChild(el('h3', { text: t('csp.hist') }));
        body.appendChild(el('ul', { 'class': 'events' }, hist.map(function (h) {
          var what = h.action === 'rollback' ? t('csp.hist.rollback') + ' v' + h.version : 'v' + h.version + ' ' + t('csp.hist.approve');
          return el('li', null, el('span', { text: when(h.t) + ' · ' + what + ' · ' + h.by + ' · ' + h.reason }));
        })));
      }
      body.appendChild(el('p', { 'class': 'note', text: t('csp.howto') }));
      body.appendChild(el('p', { 'class': 'note', text: t('csp.privacy') }));
    });
  }
  // ---- possessio-ops (S-0047): start page, storage, updates; read-only ----
  function bytes(b) {
    if (b == null) return '—';
    var u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'], i = 0, v = b;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return v.toLocaleString(lang, { maximumFractionDigits: i > 2 ? 1 : 0 }) + ' ' + u[i];
  }
  function ms(ns) { return ns ? Math.round(ns / 1e6).toLocaleString(lang) + ' ms' : '—'; }
  function opsLoad(draw) {
    function load() {
      api('/api/ops').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        draw(r.body || {});
      });
    }
    load();
    state.timer = setInterval(load, 15000);
  }
  function opsGuard(body, d) {
    clear(body);
    if (!d.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('op.noconfig') }))); return null; }
    if (d.error) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('op.err.' + d.error) }))); return null; }
    if (d.stale) body.appendChild(el('div', { 'class': 'box warnbox' }, el('p', { text: t('op.stale', { t: when(d.status.at) }) })));
    return d.status;
  }
  function opsPage(title, sub, fill) {
    var root = el('div', null, el('h2', { text: t(title) }), el('span', { 'class': 'sub', text: t(sub) }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    opsLoad(function (d) { var st = opsGuard(body, d); if (st) fill(body, st); });
  }
  function alarmsList(list) {
    if (!list || !list.length) return el('p', { 'class': 'empty', text: t('op.noalarms') });
    return el('ul', { 'class': 'events' }, list.map(function (a) {
      return el('li', null, el('span', { 'class': 'st ' + (a.severity === 'critical' ? 'bad' : 'warn'), text: a.severity === 'critical' ? '!!' : '!' }), ' ',
        el('b', { text: a.title }), ' · ' + a.detail + ' · ', el('span', { 'class': 'note', text: t('op.since', { t: when(a.since) }) }));
    }));
  }
  function homeView() {
    opsPage('op.home.title', 'op.home.sub', function (body, st) {
      var m = st.machine || {}, l = st.latency || {}, u = st.update, hc = { ok: 'good', warn: 'warn', critical: 'bad' }[st.health] || '';
      var diskPct = m.disk_total_bytes ? 100 * m.disk_free_bytes / m.disk_total_bytes : null;
      var memPct = m.mem_bytes && m.mem_available_bytes ? 100 * m.mem_available_bytes / m.mem_bytes : null;
      body.appendChild(el('div', { 'class': 'kpis' },
        kpi(t('op.health.' + st.health), t('op.health'), hc),
        kpi(ms(l.p99_ns), t('op.k.p99'), l.p99_ns >= 5e8 ? 'warn' : 'good'),
        kpi(ms(l.p50_ns), t('op.k.p50'), ''),
        kpi(l.samples ? (100 * l.error_rate).toFixed(1) + '%' : '—', t('op.k.err'), l.error_rate > 0.05 ? 'bad' : 'good'),
        kpi(u ? u.current.version : st.version || '—', t('op.k.version'), u && u.phase === 'held' ? 'bad' : ''),
        kpi(u && u.candidate ? u.candidate.version + ' · ' + u.percent + '%' : '—', t('op.k.canary'), u && u.candidate ? 'warn' : ''),
        kpi(String((st.alarms || []).length), t('op.k.alarms'), (st.alarms || []).length ? hc : 'good'),
        kpi(diskPct == null ? '—' : diskPct.toFixed(1) + '% · ' + bytes(m.disk_free_bytes), t('op.k.disk'), diskPct != null && diskPct < 15 ? 'warn' : ''),
        kpi(memPct == null ? '—' : memPct.toFixed(0) + '% · ' + bytes(m.mem_available_bytes), t('op.k.mem'), memPct != null && memPct < 10 ? 'warn' : ''),
        kpi(m.load1 >= 0 ? m.load1.toFixed(2) + ' / ' + m.cpus : '— / ' + (m.cpus || '?'), t('op.k.cpu'), m.load1 >= 0.9 * m.cpus ? 'warn' : '')));
      body.appendChild(el('div', { 'class': 'grid2' }, el('div', { 'class': 'box' }, el('h3', { text: t('op.alarms') }), alarmsList(st.alarms)),
        el('div', { 'class': 'box' }, el('h3', { text: t('op.probes') }), probesTable(st.probes))));
      if (st.longevity) body.appendChild(longBox(st.longevity));
      var mail = st.mail || {};
      body.appendChild(el('p', { 'class': 'note', text: t('op.mail') + ': ' + (!mail.configured ? t('op.mail.off') : mail.last_error ? t('op.mail.err', { e: mail.last_error }) : t('op.mail.ok', { m: mail.mode, t: when(mail.last_sent) })) }));
    });
  }
  // ---- long term (S-0055): certificates, OS support, clock, trends, database, automatic restarts ----
  function longBox(lg) {
    var rows = [];
    function row(label, text, cls) { rows.push(el('tr', null, el('td', { text: label }), el('td', null, el('span', { 'class': 'st ' + (cls || 'ok'), text: text })))); }
    var lv = { ok: 'ok', warn: 'warn', critical: 'bad' };
    (lg.watch || []).forEach(function (w) {
      row(t('lg.watch.' + w.kind, { n: w.name }), w.error ? w.error : t('lg.until', { t: when(w.not_after), d: w.days_left }), lv[w.level] || 'bad');
    });
    if (lg.os) row(t('lg.os', { n: lg.os.id + ' ' + lg.os.version }), lg.os.known ? t('lg.until', { t: when(lg.os.eol), d: lg.os.days_left }) : t('lg.os.unknown'), !lg.os.known ? 'warn' : lg.os.days_left <= 30 ? 'bad' : lg.os.days_left <= 180 ? 'warn' : 'ok');
    if (lg.clock_measured) { var sk = Math.round(lg.clock_skew_ns / 1e9); row(t('lg.clock'), t('lg.clock.v', { s: sk }), Math.abs(sk) >= 120 ? 'bad' : Math.abs(sk) >= 30 ? 'warn' : 'ok'); }
    if (lg.inodes) { var ip = 100 * lg.inodes_free / lg.inodes; row(t('lg.inodes'), ip.toFixed(1) + '%', ip < 5 ? 'bad' : ip < 10 ? 'warn' : 'ok'); }
    row(t('lg.version'), t('lg.days', { d: lg.version_age_days }), lg.version_age_days >= 90 ? 'warn' : 'ok');
    var tr = lg.trends || {};
    row(t('lg.trend.disk'), tr.disk_full_days == null ? t('lg.trend.none', { d: tr.days || 0 }) : t('lg.days', { d: Math.round(tr.disk_full_days) }), tr.disk_full_days == null ? 'ok' : tr.disk_full_days < 7 ? 'bad' : tr.disk_full_days < 30 ? 'warn' : 'ok');
    if (tr.mem_drop_pct != null) row(t('lg.trend.mem'), t('lg.points', { v: tr.mem_drop_pct.toFixed(0) }), tr.mem_drop_pct >= 20 ? 'warn' : 'ok');
    if (tr.p99_ratio != null) row(t('lg.trend.p99'), tr.p99_ratio.toFixed(2) + 'x', tr.p99_ratio >= 1.5 ? 'warn' : 'ok');
    if (lg.database) row(t('lg.db'), lg.database.error ? lg.database.error : t('lg.db.v', { s: bytes(lg.database.database_bytes), n: lg.database.removed }), lg.database.error ? 'warn' : 'ok');
    (lg.restarts || []).slice(-3).forEach(function (r) { row(t('lg.restart', { n: r.service }), when(r.at) + (r.ok ? '' : ' · ' + r.error), r.ok ? 'warn' : 'bad'); });
    return el('div', { 'class': 'box' }, el('h3', { text: t('lg.title') }), el('div', { 'class': 'tbl' }, el('table', null, el('tbody', null, rows))));
  }
  function probesTable(ps) {
    if (!ps || !ps.length) return el('p', { 'class': 'empty', text: '—' });
    return el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('op.probe'), t('op.role'), t('op.side'), 'p50', 'p99', t('op.k.err'), t('op.samples')].map(function (x) { return el('th', { text: x }); }))),
      el('tbody', null, ps.map(function (p) {
        var bad = p.consecutive_bad >= 3;
        return el('tr', null, el('td', null, el('code', { text: p.target.name })), el('td', { text: t('op.role.' + p.target.role) }), el('td', { text: t('op.side.' + p.target.side) }),
          el('td', { 'class': 'mono', text: ms(p.p50_ns) }), el('td', { 'class': 'mono', text: ms(p.p99_ns) }),
          el('td', null, el('span', { 'class': 'st ' + (bad ? 'bad' : p.error_rate > 0.05 ? 'warn' : 'ok'), text: bad ? p.consecutive_bad + ' ' + t('op.down') : (100 * p.error_rate).toFixed(1) + '%' })),
          el('td', { 'class': 'mono', text: String(p.samples) }));
      }))));
  }
  function storageView() {
    opsPage('op.st.title', 'op.st.sub', function (body, st) {
      var s = st.storage || {};
      if (s.pcap_paused) body.appendChild(el('div', { 'class': 'box warnbox' }, el('p', { text: t('op.st.paused') })));
      body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('op.st.kind'), t('op.st.used'), t('op.st.oldest'), t('op.st.cover'), t('op.st.rate')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, (s.kinds || []).map(function (k) {
          var fill = el('i'); fill.style.width = Math.min(100, Math.round(100 * k.bytes / Math.max(1, k.quota))) + '%';
          var cover = k.cover_days ? t('op.st.days', { n: Math.round(k.cover_days) }) : t('op.st.unknown');
          var flags = [];
          if (k.min_retention_days) flags.push(t('op.st.min', { n: k.min_retention_days }));
          if (k.low_retention) flags.push(t('op.st.low'));
          if (k.over_quota) flags.push(t('op.st.over'));
          if (k.measure_only) flags.push(t('op.st.measure'));
          return el('tr', null, el('td', null, el('code', { text: k.kind })),
            el('td', null, k.missing ? el('span', { 'class': 'note', text: t('op.st.missing') }) : el('div', { 'class': 'hb' }, el('div', { 'class': 'bar' }, fill), el('span', { 'class': 'mono', text: bytes(k.bytes) + ' / ' + bytes(k.quota) }))),
            el('td', { text: k.files ? when(k.oldest) + (k.oldest_exact ? '' : ' ' + t('op.st.approx')) : '—' }),
            el('td', null, el('span', { 'class': 'st ' + (k.low_retention ? (k.min_retention_days ? 'bad' : 'warn') : 'ok'), text: cover }), flags.length ? ' ' + flags.join(' · ') : ''),
            el('td', { 'class': 'mono', text: k.rate_per_day ? t('op.st.perday', { v: bytes(k.rate_per_day) }) : '—' }));
        })))));
      body.appendChild(el('p', { 'class': 'note', text: t('op.st.reserve', { r: bytes(s.reserve), f: bytes(s.free) }) }));
    });
  }
  // ---- L7 traffic limits (read-only) ----
  // ---- installation (read only) ----
  function cmdLine(note, line) { return el('div', null, el('p', { 'class': 'note', text: note }), el('pre', { 'class': 'cmd', text: line })); }
  function installView() {
    var root = el('div', null, el('h2', { text: t('screen.install') }), el('span', { 'class': 'sub', text: t('ins.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    api('/api/install').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body, bad = d.containers.filter(function (c) { return !c.healthy; }).length;
      body.appendChild(el('dl', { 'class': 'kv' }, el('dt', { text: t('ins.version') }), el('dd', null, d.version ? el('code', { text: d.version }) : t('ins.noversion')),
        el('dt', { text: t('ins.read') }), el('dd', { text: d.read_at ? when(d.read_at) : t('never') })));
      if (d.stale) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('ins.stale') }));
      body.appendChild(el('h3', { text: t('ins.parts') }));
      if (!d.containers.length) body.appendChild(el('p', { 'class': 'empty', text: t('ins.none') }));
      else {
        if (bad) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('ins.bad', { n: bad }) }));
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['ins.c.name', 'ins.c.state', 'ins.c.image'].map(function (k) { return el('th', { text: t(k) }); }))),
          el('tbody', null, d.containers.map(function (c) {
            return el('tr', null, el('td', null, el('code', { text: c.name })), el('td', null, el('span', { 'class': 'st ' + (c.healthy ? 'ok' : 'bad'), text: c.status })), el('td', null, el('code', { text: c.image })));
          })))));
      }
      body.appendChild(cmdLine(t('ins.refresh'), d.refresh_command));
      body.appendChild(el('h3', { text: t('ins.opt') }));
      d.optional.forEach(function (o) {
        body.appendChild(el('div', { 'class': 'box' }, el('h4', { text: t('ins.o.' + o.id) }), el('span', { 'class': 'st ' + (o.on ? 'ok' : 'off'), text: t(!d.read_at ? 'ins.unknown' : o.on ? 'ins.on' : 'ins.off') }),
          el('p', { 'class': 'note', text: t('ins.o.' + o.id + '.d') }), !o.on && o.command ? el('pre', { 'class': 'cmd', text: o.command }) : null));
      });
      body.appendChild(cmdLine(t('ins.check'), d.check_command));
    });
  }

  // ---- PKI (read only) ----
  function pkiView() {
    var root = el('div', null, el('h2', { text: t('screen.pki') }), el('span', { 'class': 'sub', text: t('pki.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    api('/api/pki').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body;
      body.appendChild(el('dl', { 'class': 'kv' }, el('dt', { text: t('ins.read') }), el('dd', { text: d.read_at ? when(d.read_at) : t('never') })));
      if (d.stale) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('ins.stale') }));
      if (!d.certificates.length) { body.appendChild(el('p', { 'class': 'empty', text: t('pki.none') })); body.appendChild(cmdLine(t('ins.refresh'), d.refresh_command)); }
      [['public', 'pki.public'], ['ca', 'pki.ca'], ['service', 'pki.service']].forEach(function (g) {
        var list = d.certificates.filter(function (c) { return c.kind === g[0]; });
        if (!list.length) return;
        body.appendChild(el('h3', { text: t(g[1]) }));
        body.appendChild(el('p', { 'class': 'note', text: t(g[1] + '.d') }));
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['pki.c.name', 'pki.c.end', 'pki.c.state'].map(function (k) { return el('th', { text: t(k) }); }))),
          el('tbody', null, list.map(function (c) {
            var n = I18N.en['pki.n.' + c.name] ? t('pki.n.' + c.name) : c.name;
            return el('tr', null, el('td', { text: n }), el('td', { text: c.not_after ? when(c.not_after) : '-' }),
              el('td', null, el('span', { 'class': 'st ' + ({ ok: 'ok', soon: 'warn' }[c.state] || 'bad'), text: t('pki.s.' + c.state, { n: c.days }) }), c.self_signed ? el('span', { 'class': 'note', text: ' ' + t('pki.self') }) : null));
          })))));
      });
      body.appendChild(el('h3', { text: t('pki.rev') }));
      body.appendChild(el('p', { text: t(d.device_ca ? 'pki.rev.on' : 'pki.rev.off') }));
      if (!d.device_ca && d.read_at) body.appendChild(el('pre', { 'class': 'cmd', text: d.devices_command }));
      body.appendChild(el('h3', { text: t('pki.cmds') }));
      body.appendChild(cmdLine(t('pki.check'), d.check_command));
      body.appendChild(cmdLine(t('pki.renew'), d.renew_command));
      body.appendChild(cmdLine(t('pki.rotate'), d.rotate_command));
    });
  }

  // ---- devices (read only) ----
  function devicesView() {
    var root = el('div', null, el('h2', { text: t('screen.devices') }), el('span', { 'class': 'sub', text: t('dev.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    function name(k, v) { return I18N.en[k + v] ? t(k + v) : v; }
    function usable(id) { return /^[A-Za-z0-9_-]{16,64}$/.test(id); }
    var base = '', out = el('div', { 'aria-live': 'polite' });
    var pick = el('input', { type: 'text', size: '40', maxlength: '64', spellcheck: 'false', autocomplete: 'off', placeholder: t('dev.act.id'), 'aria-label': t('dev.act.id') });
    function commands() {
      clear(out);
      var id = pick.value.trim();
      if (!id) return;
      if (!usable(id)) { out.appendChild(el('p', { 'class': 'msg err', text: t('dev.act.bad') })); return; }
      ['suspend', 'resume', 'revoke'].forEach(function (a) { out.appendChild(cmdLine(t('dev.act.' + a), base + ' ' + a + ' ' + id)); });
    }
    pick.addEventListener('input', commands);
    function actOn(id) {
      var b = el('button', { type: 'button', 'class': 'btn', text: t('dev.act'), 'aria-label': t('dev.act') + ' ' + id });
      b.addEventListener('click', function () { pick.value = id; commands(); pick.scrollIntoView({ block: 'center' }); });
      return b;
    }
    api('/api/devices').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body;
      base = d.device_command;
      body.appendChild(el('dl', { 'class': 'kv' }, el('dt', { text: t('dev.enroll') }), el('dd', null, el('span', { 'class': 'st ' + (d.enrollment === 'on' ? 'ok' : 'off'), text: t('dev.e.' + d.enrollment) }))));
      if (d.enrollment === 'unknown') { body.appendChild(cmdLine(t('ins.refresh'), d.refresh_command)); return; }
      if (d.enrollment === 'off') {
        body.appendChild(el('div', { 'class': 'box' }, el('p', { text: t('dev.off') }), el('ul', null, ['dev.need1', 'dev.need2', 'dev.need3'].map(function (k) { return el('li', { text: t(k) }); })), cmdLine(t('dev.setup'), d.setup_command)));
        return;
      }
      if (!d.read_at) { body.appendChild(el('p', { 'class': 'empty', text: t('dev.noread') })); body.appendChild(cmdLine(t('dev.status'), d.status_command)); return; }
      if (d.stale) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('ins.stale') }));
      if (!d.states.length) body.appendChild(el('p', { 'class': 'empty', text: t('dev.zero') }));
      else body.appendChild(el('div', { 'class': 'kpis' }, d.states.map(function (x) { return kpi(String(x.count), name('dev.s.', x.state) + (x.new_7d ? ' (' + t('dev.new', { n: x.new_7d }) + ')' : ''), x.state === 'active' ? 'good' : x.state === 'suspended' ? 'warn' : ''); })));
      if (d.events.length) {
        body.appendChild(el('h3', { text: t('dev.last') }));
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['dev.c.when', 'dev.c.what', 'dev.c.id'].map(function (k) { return el('th', { text: t(k) }); }))),
          el('tbody', null, d.events.map(function (x) { return el('tr', null, el('td', { text: when(x.at) }), el('td', { text: name('dev.a.', x.action) }), el('td', null, el('code', { text: x.device }), ' ', usable(x.device) ? actOn(x.device) : null)); })))));
      }
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('dev.act.title') }), el('p', { 'class': 'note', text: t('dev.act.how') }), pick, out));
      body.appendChild(el('p', { 'class': 'note', text: t('dev.note', { t: when(d.read_at) }) }));
    });
  }

  // ---- policy and bundles (read only) ----
  function policyStatusView() {
    var root = el('div', null, el('h2', { text: t('screen.policy') }), el('span', { 'class': 'sub', text: t('pst.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    api('/api/policy/status').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body, b = d.bundle, dl = el('dl', { 'class': 'kv' });
      function kv(k, v) { dl.appendChild(el('dt', { text: k })); dl.appendChild(el('dd', null, v)); }
      kv(t('pst.source'), t('pst.src.' + d.source));
      if (b && b.readable) {
        kv(t('pst.version'), el('code', { text: String(b.version) }));
        kv(t('pst.issued'), when(b.issued));
        kv(t('pst.next'), el('span', { 'class': 'st ' + (b.expired ? 'bad' : 'ok'), text: when(b.next_update) + (b.expired ? ' ' + t('pst.expired') : '') }));
        kv(t('pst.revoked'), String(b.revoked));
      }
      body.appendChild(dl);
      if (b && b.readable && b.verified) body.appendChild(el('p', { 'class': 'msg ok', role: 'status', text: t('pst.verified') }));
      if (b && b.readable && !b.verified) {
        var why = b.verify_reason || 'no_trust';
        body.appendChild(el('p', { 'class': why === 'no_trust' ? 'msg warn' : 'msg err', role: 'alert', text: t('pst.unverified') + ' ' + t('pst.why.' + why) }));
      }
      if (b && !b.readable) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('pst.unreadable') }));
      body.appendChild(el('h3', { text: t('pst.routes') }));
      if (!d.routes.length) body.appendChild(el('p', { 'class': 'empty', text: t('pst.none') }));
      else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['pst.c.route', 'pst.c.state', 'pst.c.end', 'pst.c.owner'].map(function (k) { return el('th', { text: t(k) }); }))),
        el('tbody', null, d.routes.map(function (x) {
          return el('tr', null, el('td', null, el('b', { text: x.id }), ' ', el('code', { text: x.match })),
            el('td', null, el('span', { 'class': 'st ' + ({ enforce: 'ok', expired: 'ok', monitor: 'off', ending: 'warn' }[x.state] || 'bad'), text: t('pst.s.' + x.state, { n: x.days }) })),
            el('td', { text: x.expires_at ? when(x.expires_at) : '-' }), el('td', { text: x.owner || '-' }));
        })))));
      if (!d.bundle_configured) body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('pst.bundle') }), el('p', { text: t('pst.nobundle') }), el('p', { 'class': 'note', text: t('pst.howbundle') })));
    });
  }

  // ---- anti-robot challenge (read only) ----
  function challengeScreen() {
    var root = el('div', null, el('h2', { text: t('screen.challenge') }), el('span', { 'class': 'sub', text: t('chs.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    api('/api/challenge').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body, c = d.settings;
      if (!c) { body.appendChild(el('p', { 'class': d.error ? 'msg err' : 'empty', text: t(d.error ? 'chs.bad' : 'chs.nocfg') })); }
      else {
        var dl = el('dl', { 'class': 'kv' });
        var kv = function (k, v) { dl.appendChild(el('dt', { text: k })); dl.appendChild(el('dd', null, v)); };
        kv(t('chs.now'), el('span', { 'class': 'st ' + ({ yes: 'warn', no: 'ok' }[d.acting] || 'off'), text: t('chs.now.' + d.acting) }));
        kv(t('chs.when'), t('chs.when.' + c.when));
        kv(t('chs.provider'), t('chs.p.' + c.provider));
        if (c.hostname) kv(t('chs.host'), el('code', { text: c.hostname }));
        kv(t('chs.pass'), t('chs.pass.v', { a: Math.round(c.pass_seconds / 60), b: Math.round(c.attack_pass_seconds / 60) }));
        kv(t('chs.score'), t('chs.score.' + c.score));
        body.appendChild(dl);
        if (c.hostname_missing) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('chs.nohost') }));
      }
      body.appendChild(el('div', { 'class': 'box' }, el('p', { text: t('chs.what') }), el('p', { 'class': 'note', text: t('chs.exempt') })));
      body.appendChild(el('h3', { text: t('chs.log') }));
      var rs = d.reasons || {}, ks = Object.keys(rs).sort(function (a, b) { return rs[b] - rs[a]; });
      if (!d.log) body.appendChild(el('p', { 'class': 'empty', text: t('chs.nolog') }));
      else if (!ks.length) body.appendChild(el('p', { 'class': 'empty', text: t('chs.zero') }));
      else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['chs.c.why', 'chs.c.n'].map(function (k) { return el('th', { text: t(k) }); }))),
        el('tbody', null, ks.map(function (k) { return el('tr', null, el('td', { text: I18N.en['chs.r.' + k] ? t('chs.r.' + k) : k }), el('td', { 'class': 'mono', text: String(rs[k]) })); })))));
      body.appendChild(el('h3', { text: t('chs.change') }));
      body.appendChild(el('p', null, t('chs.how') + ' ', el('a', { href: '#/setup', text: t('screen.setup') })));
    });
  }

  // ---- contracts per application (BK-CO48): the signed file, what it found, and the commands to run on the server ----
  function guardScreen() {
    var root = el('div', null, el('h2', { text: t('screen.guard') }), el('span', { 'class': 'sub', text: t('ctr.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') })), out = el('div');
    root.appendChild(body); show(root);
    function name(k, v) { return I18N.en[k + v] ? t(k + v) : v; }
    function mode(m) { return el('span', { 'class': 'st ' + ({ enforce: 'ok', monitor: 'warn' }[m] || 'off'), text: t('ctr.m.' + m) }); }
    function prepare(req, file) {
      clear(out);
      api('/api/guard/preview', req).then(function (x) {
        if (x.status === 401) { state.op = null; return route(); }
        if (x.status !== 200) {
          var e = (x.body && x.body.error) || '';
          out.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: I18N.en['ctr.err.' + e] ? t('ctr.err.' + e) : t('ctr.err.other') }));
          if (x.body && x.body.detail) out.appendChild(el('pre', { 'class': 'cmd', text: x.body.detail }));
          return;
        }
        var d = x.body, box = el('div', { 'class': 'box' }, el('h3', { text: t('ctr.do.' + req.action, { n: d.app }) }));
        if (req.action === 'apply') {
          box.appendChild(el('p', { text: t(d.complete ? 'ctr.ok.complete' : 'ctr.ok.partial', { n: d.routes, r: d.release }) }));
          if (d.leaves_enforce) box.appendChild(el('p', { 'class': 'msg warn', text: t('ctr.leaves') }));
          if ((d.wider || []).length) box.appendChild(el('div', null, el('p', { 'class': 'msg warn', text: t('ctr.wider') }), el('ul', null, d.wider.slice(0, 50).map(function (w) { return el('li', null, el('code', { text: w })); }))));
          box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([file], { type: 'application/json' })), download: d.name, text: t('setup.download', { f: d.name }) })));
          box.appendChild(el('p', null, t('ctr.step.apply')));
        } else box.appendChild(el('p', null, t('ctr.step.' + req.action)));
        box.appendChild(el('pre', { 'class': 'cmd', text: d.command }));
        box.appendChild(el('p', null, t('ctr.back')));
        box.appendChild(el('pre', { 'class': 'cmd', text: d.rollback }));
        out.appendChild(box); box.scrollIntoView({ block: 'nearest' });
      });
    }
    function app(a, d) {
      var box = el('div', { 'class': 'box' }, el('h3', null, el('code', { text: a.name }), ' ', a.contract ? mode(a.mode) : el('span', { 'class': 'st off', text: t('ctr.none') })));
      if (!a.contract) return box;
      if (d.apps_readable && !a.in_apps) box.appendChild(el('p', { 'class': 'msg warn', text: t('ctr.orphan') }));
      if (a.mode === 'enforce' && a.gate_mode && a.gate_mode !== 'enforce') box.appendChild(el('p', { 'class': 'msg warn', text: t('ctr.gatemode') }));
      box.appendChild(el('p', { 'class': 'note', text: t(a.complete ? 'ctr.set.complete' : 'ctr.set.partial', { n: a.routes.length, r: a.release }) }));
      if (d.log) box.appendChild(el('p', { text: t('ctr.count', { t: a.requests, w: a.would_refuse, d: a.refused }) }));
      if (a.failed) box.appendChild(el('p', { 'class': 'msg err', text: t('ctr.failed', { n: a.failed }) }));
      if (a.findings.length) box.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['ctr.c.what', 'ctr.c.field', 'ctr.c.n'].map(function (k) { return el('th', { text: t(k) }); }))),
        el('tbody', null, a.findings.map(function (f) { return el('tr', null, el('td', { text: name('ctr.v.', f.type) }), el('td', null, el('code', { text: f.field || '-' })), el('td', { 'class': 'mono', text: String(f.count) })); })))));
      box.appendChild(el('details', null, el('summary', { text: t('ctr.routes') }), el('ul', null, a.routes.map(function (r) { return el('li', null, el('code', { text: r.method + ' ' + r.path }), ' ', mode(r.mode)); }))));
      if (d.admin && d.file === 'ok') {
        var row = el('div', { 'class': 'row' });
        [a.mode === 'enforce' ? 'monitor' : 'enforce', 'remove'].forEach(function (act) {
          var b = el('button', { type: 'button', 'class': act === 'enforce' ? 'btn pri' : 'btn', text: t('ctr.btn.' + act) });
          b.addEventListener('click', function () { prepare({ action: act, app: a.name }); });
          row.appendChild(b);
        });
        box.appendChild(row);
      }
      return box;
    }
    api('/api/guard').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body;
      if (!d.configured) { body.appendChild(el('p', { 'class': 'empty', text: t('ctr.off') })); return; }
      var dl = el('dl', { 'class': 'kv' });
      var kv = function (k, v) { dl.appendChild(el('dt', { text: t(k) })); dl.appendChild(el('dd', null, v)); };
      kv('ctr.sig', el('span', { 'class': 'st ' + ({ ok: 'ok', absent: 'off' }[d.file] || 'bad'), text: t('ctr.f.' + d.file) }));
      if (d.sequence) kv('ctr.version', el('span', null, String(d.sequence) + ' ', el('code', { text: d.digest.slice(0, 16) })));
      if (d.log && d.file !== 'absent') kv('ctr.gate', d.in_force ? el('span', { 'class': 'st ok', text: t('ctr.gate.yes', { t: when(d.loaded.at) }) }) : el('span', { 'class': 'st warn', text: d.loaded ? t('ctr.gate.other', { n: d.loaded.sequence }) : t('ctr.gate.unknown') }));
      body.appendChild(dl);
      if (d.alarm) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('ctr.alarm', { t: when(d.alarm.at), w: name('ctr.f.', d.alarm.reason) }) }));
      body.appendChild(el('div', { 'class': 'box' }, el('p', { text: t('ctr.what') }), el('p', { 'class': 'note', text: t('ctr.key') })));
      d.apps.forEach(function (a) { body.appendChild(app(a, d)); });
      if (d.admin) {
        var ta = el('textarea', { rows: '10', spellcheck: 'false', 'aria-label': t('ctr.paste'), placeholder: '{"format":"possessio-guard/1", ...}' });
        var go = el('button', { type: 'button', 'class': 'btn pri', text: t('ctr.check') });
        go.addEventListener('click', function () { prepare({ action: 'apply', contract: ta.value }, ta.value); });
        body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ctr.new') }), el('p', { text: t('ctr.new.how') }), el('label', { 'class': 'fl' }, t('ctr.paste'), ta), el('div', { 'class': 'row' }, go)));
      }
      body.appendChild(out);
    });
  }

  // ---- egress guard (BK-CO49): what the service saw, and the commands to run on the server ----
  function egressScreen() {
    var root = el('div', null, el('h2', { text: t('screen.egress') }), el('span', { 'class': 'sub', text: t('egr.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    function name(k, v) { return I18N.en[k + v] ? t(k + v) : v; }
    function mode(m) { return el('span', { 'class': 'st ' + ({ enforce: 'ok', monitor: 'warn' }[m] || 'off'), text: t('ctr.m.' + m) }); }
    function cmd(text, c) { return el('div', null, el('p', { text: text }), el('pre', { 'class': 'cmd', text: c })); }
    function table(cols, rows) {
      return el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, cols.map(function (k) { return el('th', { text: t(k) }); }))), el('tbody', null, rows)));
    }
    function setup(d) {
      return el('div', { 'class': 'box' }, el('h3', { text: t('egr.setup') }), el('p', { text: t('egr.setup.how') }),
        cmd(t('egr.step.apply'), d.apply), el('pre', { 'class': 'cmd', text: d.example }),
        el('p', { 'class': 'note', text: t('egr.session') }),
        cmd(t('egr.step.canary'), d.canary), cmd(t('egr.step.owners'), d.owners));
    }
    function app(a, d) {
      var c = a.counts, box = el('div', { 'class': 'box' }, el('h3', null, el('code', { text: a.app }), ' ', mode(a.enforces ? 'enforce' : 'monitor')));
      if (a.alarm) box.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('egr.alarm', { w: a.alarm }) }));
      box.appendChild(el('p', { text: t('egr.count', { n: c.responses, t: when(a.since) }) }));
      var kinds = Object.keys(Object.assign({}, c.would_block, c.blocked)).sort();
      if (kinds.length) box.appendChild(table(['egr.c.what', 'egr.c.would', 'egr.c.blocked'], kinds.map(function (k) {
        return el('tr', null, el('td', { text: name('egr.r.', k) }), el('td', { 'class': 'mono', text: String((c.would_block || {})[k] || 0) }), el('td', { 'class': 'mono', text: String((c.blocked || {})[k] || 0) }));
      })));
      else box.appendChild(el('p', { 'class': 'note', text: t(c.responses ? 'egr.clean' : 'egr.noread') }));
      if (c.unverified) box.appendChild(el('p', { 'class': 'msg warn', text: t('egr.unverified', { n: c.unverified }) }));
      if (c.uninspectable) box.appendChild(el('p', { 'class': 'msg warn', text: t('egr.uninspectable', { n: c.uninspectable }) }));
      if (c.skipped) box.appendChild(el('p', { 'class': 'msg warn', text: t('egr.skipped', { n: c.skipped }) }));
      box.appendChild(el('details', null, el('summary', { text: t('egr.routes', { n: a.routes.length, c: a.canaries }) }),
        el('ul', null, a.routes.map(function (r) { return el('li', null, el('code', { text: r.prefix }), ' ', r.relations.map(function (x) { return name('egr.r.', x); }).join(', '), (r.owner_fields || []).length ? ' (' + r.owner_fields.join(', ') + ')' : ''); })),
        el('p', null, t('egr.m.canary') + ': ', mode(a.canary), ' ' + t('egr.m.owner') + ': ', mode(a.owner_field))));
      if (d.admin) {
        if (a.promote) box.appendChild(cmd(t('egr.promote'), a.promote));
        if (a.demote) box.appendChild(cmd(t('egr.demote'), a.demote));
      }
      return box;
    }
    api('/api/egress').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body;
      body.appendChild(el('div', { 'class': 'box' }, el('p', { text: t('egr.what') }), el('p', { 'class': 'note', text: t('egr.limits') })));
      if (!d.configured) {
        body.appendChild(el('p', { 'class': 'empty', text: t('egr.off') }));
        if (d.admin) { body.appendChild(setup(d)); body.appendChild(el('div', { 'class': 'box' }, cmd(t('egr.step.on'), d.turn_on))); }
        return;
      }
      if (d.state !== 'ok') body.appendChild(el('p', { 'class': 'msg ' + (d.state === 'waiting' ? 'warn' : 'err'), role: 'alert', text: t('egr.s.' + d.state, { t: when(d.at) }) }));
      if (d.alarm) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('egr.alarm', { w: d.alarm }) }));
      d.apps.forEach(function (a) { body.appendChild(app(a, d)); });
      body.appendChild(el('h3', { text: t('egr.events') }));
      if (d.events_unreadable) body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('egr.events.bad') }));
      else if (!d.events.length) body.appendChild(el('p', { 'class': 'empty', text: t('egr.events.none') }));
      else {
        body.appendChild(el('p', { 'class': 'note', text: t('egr.events.how') }));
        body.appendChild(table(['egr.c.when', 'egr.c.app', 'egr.c.route', 'egr.c.what', 'egr.c.outcome', 'egr.c.holder', 'egr.c.owner', 'egr.c.tx'], d.events.map(function (e) {
          return el('tr', null, el('td', { text: when(e.t) }), el('td', { text: e.app }), el('td', null, el('code', { text: e.route })), el('td', { text: name('egr.r.', e.relation) }), el('td', { text: name('egr.o.', e.outcome) }),
            [e.holder, e.owner].map(function (p) { return el('td', null, el('code', { text: p.slice(0, 10) })); }), el('td', null, el('code', { text: e.tx })));
        })));
      }
      if (d.admin) body.appendChild(setup(d));
    });
  }

  // ---- parameters (read only) ----
  function parametersView() {
    var root = el('div', null, el('h2', { text: t('screen.parameters') }), el('span', { 'class': 'sub', text: t('par.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    function value(p) {
      if (p.id === 'body_limit') return Math.round(p.value / 1024) + ' KiB';
      if (p.id === 'proof_age' || p.id === 'proof_skew') return p.value + ' s';
      return I18N.en['par.v.' + p.id + '.' + p.value] ? t('par.v.' + p.id + '.' + p.value) : p.value;
    }
    function table(title, rows) {
      if (!rows.length) return;
      body.appendChild(el('h3', { text: title }));
      body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, ['par.c.what', 'par.c.value', 'par.c.default', 'par.c.where'].map(function (k) { return el('th', { text: t(k) }); }))),
        el('tbody', null, rows.map(function (p) {
          return el('tr', null, el('td', { text: t('par.p.' + p.id) }), el('td', null, el('b', { text: value(p) })), el('td', { text: t(p['default'] ? 'par.default' : 'par.changed') }),
            el('td', null, p.screen ? el('a', { href: '#/' + p.screen, text: t('screen.' + p.screen) }) : t('par.w.' + p.id)));
        })))));
    }
    api('/api/parameters').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body, apps = [];
      d.unreadable.forEach(function (f) { body.appendChild(el('p', { 'class': 'msg err', role: 'alert', text: t('par.bad', { f: f }) })); });
      if (!d.configured) { body.appendChild(el('p', { 'class': 'empty', text: t('par.none') })); return; }
      d.parameters.forEach(function (p) { if (p.app && apps.indexOf(p.app) < 0) apps.push(p.app); });
      table(t('par.all'), d.parameters.filter(function (p) { return !p.app; }));
      apps.forEach(function (a) { table(t('par.app', { a: a }), d.parameters.filter(function (p) { return p.app === a; })); });
      body.appendChild(el('p', { 'class': 'note' }, t('par.limits') + ' ', el('a', { href: '#/l7', text: t('screen.l7') })));
    });
  }

  // ---- containment and healing (read only) ----
  function containmentView() {
    var root = el('div', null, el('h2', { text: t('screen.containment') }), el('span', { 'class': 'sub', text: t('con.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    function name(k, v) { return I18N.en[k + v] ? t(k + v) : v; }
    function table(cols, rows) {
      return el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, cols.map(function (k) { return el('th', { text: t(k) }); }))), el('tbody', null, rows)));
    }
    function draw(d) {
      clear(body);
      var hosts = (d.hosts || []).filter(function (h) { return h.containment; });
      if (!hosts.length) body.appendChild(el('p', { 'class': 'empty', text: t((d.hosts || []).length ? 'con.none' : 'con.nohosts') }));
      hosts.forEach(function (h) {
        var c = h.containment, dl = el('dl', { 'class': 'kv' });
        function kv(k, v) { dl.appendChild(el('dt', { text: t(k) })); dl.appendChild(el('dd', null, v)); }
        body.appendChild(el('h3', null, el('code', { text: h.sensor })));
        if (c.phase) kv('con.learn', t('con.learn.' + (c.phase === 'apply' ? 'apply' : 'collect'), { n: c.dests, t: when(c.learned_at) }));
        if (c.egress) {
          kv('con.egress', el('span', { 'class': 'st ' + ({ in_force: 'ok', awaiting_confirm: 'warn', rolled_back: 'bad' }[c.egress] || 'off'), text: name('con.e.', c.egress) + ' (' + when(c.egress_at) + ')' }));
          kv('con.counts', t('con.counts.v', { r: c.refusals, b: c.rollbacks }) + (c.reason ? ' (' + c.reason + ')' : ''));
        }
        if (c.blocked_total) kv('con.blocked', String(c.blocked_total));
        if (c.heal) {
          kv('con.heal', el('span', { 'class': 'st ' + (c.heal === 'frozen' ? 'warn' : 'ok'), text: t('con.h.' + c.heal) + ' (' + when(c.heal_at) + ')' }));
          kv('con.acted', String(c.acted));
        }
        body.appendChild(dl);
        if (c.blocked.length) body.appendChild(table(['con.c.dst', 'con.c.kind', 'con.c.n', 'con.c.last'], c.blocked.slice(0, 20).map(function (b) {
          return el('tr', null, el('td', null, el('code', { text: b.dst + ':' + b.port + '/' + b.proto })), el('td', { text: name('con.k.', b.kind) }), el('td', { 'class': 'mono', text: String(b.count) }), el('td', { text: when(b.last) }));
        })));
        if (c.files.length) body.appendChild(table(['con.c.file', 'con.c.act', 'con.c.res', 'con.c.last'], c.files.slice(0, 20).map(function (f) {
          return el('tr', null, el('td', null, el('code', { text: f.root + '/' + f.path })), el('td', { text: name('con.a.', f.action) }), el('td', { text: f.simulated ? t('con.sim') : name('con.r.', f.result) }), el('td', { text: when(f.at) }));
        })));
      });
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('con.on') }), el('p', { text: t('con.on.what') }),
        el('ul', null, ['con.on.1', 'con.on.2', 'con.on.3'].map(function (k) { return el('li', { text: t(k) }); })), el('p', { 'class': 'note', text: t('con.on.note') })));
    }
    function load() {
      api('/api/sensors').then(function (r) {
        if (r.status === 401) { state.op = null; return route(); }
        if (r.status === 200) draw(r.body);
      });
    }
    load();
    state.timer = setInterval(load, 15000);
  }

  function l7View() {
    var root = el('div', null, el('h2', { text: t('l7.title') }), el('span', { 'class': 'sub', text: t('l7.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body); show(root);
    api('/api/l7').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body;
      var dl = el('dl', { 'class': 'kv' });
      function kv(k, v) { dl.appendChild(el('dt', { text: k })); dl.appendChild(el('dd', null, v)); }
      kv(t('l7.posture'), d.posture_root ? el('span', { 'class': 'st ' + (d.posture === 'paranoia' ? 'bad' : d.posture === 'normal' ? 'ok' : 'off'), text: t('l7.p.' + d.posture) }) : el('span', { 'class': 'note', text: t('l7.noroot') }));
      var es = !d.edge_config ? t('l7.noedge') : t('l7.e.' + d.edge_status);
      kv(t('l7.edge'), el('span', { 'class': 'st ' + ({ matches: 'ok', differs: 'bad', unreadable: 'warn' }[d.edge_status] || 'off'), text: es }));
      body.appendChild(dl);
      if (d.edge_status === 'matches' && d.buckets_in_edge) {
        var ip = ((d.posture === 'paranoia' ? d.paranoia : d.normal).buckets || []).filter(function (b) { return b.name === 'per_ip'; })[0] || {};
        body.appendChild(el('div', { 'class': 'box' }, el('p', { text: t('l7.always') }), el('p', { text: t('l7.burst', { s: ip.per_second, b: ip.burst }) })));
      }
      body.appendChild(el('h3', { text: t('l7.lim') }));
      var m = d.limited;
      if (!m) body.appendChild(el('p', { 'class': 'empty', text: t('l7.lim.none') }));
      else {
        body.appendChild(el('div', { 'class': 'kpis' }, kpi(String(m.limited), t('l7.lim.k'), m.limited ? 'warn' : 'good'), kpi(String(m.requests), t('l7.lim.req'), ''), kpi(String(m.sources), t('l7.lim.src'), '')));
        if (m.top.length) body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('l7.lim.addr'), t('l7.lim.k')].map(function (x) { return el('th', { text: x }); }))),
          el('tbody', null, m.top.map(function (x) { return el('tr', null, el('td', null, el('code', { text: x.address })), el('td', { 'class': 'mono', text: String(x.count) })); })))));
        else if (m.top_hidden) body.appendChild(el('p', { 'class': 'note', text: t('l7.lim.addr.admin') }));
        body.appendChild(el('p', { 'class': 'note', text: m.requests ? t('l7.lim.win', { a: when(m.from), b: when(m.to) }) + (m.last ? ' ' + t('l7.lim.last', { t: when(m.last) }) : '') : t('l7.lim.empty') }));
      }
      if (d.edge_error) body.appendChild(el('p', { 'class': 'note', text: d.edge_error }));
      if (d.edge_config && d.edge_status === 'matches' && !d.buckets_in_edge) body.appendChild(el('div', { 'class': 'box warnbox' }, el('p', { text: t('l7.nobuckets') })));
      if (d.edge_status === 'differs') body.appendChild(el('div', { 'class': 'box' }, el('p', { text: t('l7.fix') }), el('pre', null, el('code', { text: d.render_command }))));
      if (d.blocks) {
        body.appendChild(el('h3', { text: t('l7.blocks') }));
        body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('l7.block'), t('l7.state')].map(function (x) { return el('th', { text: x }); }))),
          el('tbody', null, d.blocks.map(function (b) {
            return el('tr', null, el('td', null, el('code', { text: b.name })),
              el('td', null, el('span', { 'class': 'st ' + (!b.present ? 'off' : b.matches ? 'ok' : 'bad'), text: t(!b.present ? 'l7.b.absent' : b.matches ? 'l7.b.ok' : 'l7.b.diff') })));
          })))));
      }
      body.appendChild(el('h3', { text: t('l7.limits') }));
      var nb = (d.normal && d.normal.buckets) || [], pb = (d.paranoia && d.paranoia.buckets) || [];
      body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('l7.key'), t('l7.p.normal'), t('l7.p.paranoia')].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, nb.map(function (b, i) {
          var p = pb[i] || {};
          return el('tr', null, el('td', { text: t('l7.k.' + b.name) }), el('td', { 'class': 'mono', text: t('l7.rate', { s: b.per_second, b: b.burst }) }), el('td', { 'class': 'mono', text: t('l7.rate', { s: p.per_second, b: p.burst }) }));
        }).concat(['max_connections', 'max_pending_requests', 'max_requests', 'max_retries'].map(function (k) {
          return el('tr', null, el('td', { text: t('l7.k.' + k) }), el('td', { 'class': 'mono', text: String(d.normal.breakers[k]) }), el('td', { 'class': 'mono', text: String(d.paranoia.breakers[k]) }));
        }))))));
      if (d.applied_breakers && Object.keys(d.applied_breakers).length) body.appendChild(el('p', { 'class': 'note', text: t('l7.applied', { v: Object.keys(d.applied_breakers).sort().map(function (k) { return k + '=' + d.applied_breakers[k]; }).join(', ') }) }));
      body.appendChild(el('p', { 'class': 'note', text: t('l7.read', { t: when(d.read_at) }) }));
    });
  }

  function updatesView() {
    opsPage('op.up.title', 'op.up.sub', function (body, st) {
      var u = st.update;
      if (!u) {
        body.appendChild(el('div', { 'class': 'box' }, el('dl', { 'class': 'kv' }, el('dt', { text: t('op.up.current') }), el('dd', { text: st.version || '—' }))));
        body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('op.up.none') }), el('pre', null, el('code', { text: 'sudo /opt/possessio/current/deploy/container/units.sh auto-update' }))));
        return;
      }
      var phase = u.phase === 'canary' ? t('op.up.phase.canary', { p: u.percent }) : u.phase === 'observing' ? t('op.up.phase.observing', { t: when(u.observe_until) }) : t('op.up.phase.' + u.phase);
      var dl = el('dl', { 'class': 'kv' });
      [[t('op.up.current'), u.current.version + ' · ' + u.current.digest.slice(0, 19) + '…'], [t('op.up.phase'), phase],
        [t('op.up.previous'), (u.previous || []).map(function (p) { return p.version; }).join(', ') || '—'],
        [t('op.up.next'), u.next_canary && !u.next_canary.ok ? u.next_canary.shortfalls.map(function (x) { return x.message; }).join('; ') : t('op.up.next.ok')]].forEach(function (kv) {
        dl.appendChild(el('dt', { text: kv[0] })); dl.appendChild(el('dd', { text: kv[1] }));
      });
      body.appendChild(el('div', { 'class': 'box' }, dl));
      body.appendChild(el('h3', { text: t('op.up.bad') }));
      body.appendChild((u.bad || []).length ? el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null, [t('op.up.ver'), t('audit.when'), t('op.up.reason'), ''].map(function (x) { return el('th', { text: x }); }))),
        el('tbody', null, u.bad.map(function (b) {
          return el('tr', null, el('td', null, el('code', { text: b.version })), el('td', { text: when(b.at) }), el('td', { text: b.reason + (b.evidence ? ' · ' + b.evidence : '') + ' · ' + b.stage }),
            el('td', null, b.reported ? el('span', { 'class': 'st ok', text: t('op.up.reported') }) : ''));
        })))) : el('p', { 'class': 'empty', text: t('op.up.nobad') }));
      body.appendChild(el('h3', { text: t('op.up.events') }));
      var ev = (u.events || []).slice().reverse();
      body.appendChild(ev.length ? el('ul', { 'class': 'events' }, ev.map(function (e) {
        return el('li', null, el('time', { text: when(e.at) }), el('b', { text: e.type }), ' ' + (e.version || '') + (e.to ? ' → ' + e.to : '') + (e.percent ? ' · ' + e.percent + '%' : '') + (e.reason ? ' · ' + e.reason : ''));
      })) : el('p', { 'class': 'empty', text: t('op.up.noevents') }));
    });
  }

  // ---- device history (S-0043): pseudonymized timeline read-only, chain check, freeze asked by admins ----
  function shortP(p) { return p && p.length > 24 ? p.slice(0, 12) + '…' + p.slice(-6) : (p || ''); }
  function historyView() {
    var root = el('div', null, el('h2', { text: t('hi.title') }), el('span', { 'class': 'sub', text: t('hi.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(msg); root.appendChild(body); show(root);
    var subject = state.historySubject || '';
    var verify = el('button', { type: 'button', 'class': 'btn', text: t('hi.verify') });
    verify.addEventListener('click', function () {
      api('/api/history/verify').then(function (v) {
        var b = v.body || {};
        msg.textContent = b.broken_at === 0 ? t('hi.chain.ok', { n: String(b.lines), c: String(b.checkpoints) }) + (b.capacity_drops ? ' ' + historyCapacity(b) : '') : t('hi.chain.bad', { n: String(b.broken_at), e: b.error || '' });
      });
    });
    api('/api/history' + (subject ? '?subject=' + encodeURIComponent(subject) : '')).then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var d = r.body || {};
      if (!d.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('hi.noconfig') }))); return; }
      if (d.error) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('hi.err.' + d.error) }), el('div', { 'class': 'row' }, verify))); return; }
      if (!subject) return historyList(body, d, verify);
      historyTimeline(body, d, verify, msg);
    });
  }
  // Segments removed early by the 32 MiB disk cap (audit.retention cause=capacity), apart from the 24-hour retention.
  function historyCapacity(d) { return t('hi.capacity', { n: String(d.capacity_segments || 0), at: when(d.capacity_last) }); }
  function historyList(body, d, verify) {
    var subs = d.subjects || [], recent = d.recent || [], holds = d.holds || [];
    if (d.capacity_drops) body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: historyCapacity(d) })));
    body.appendChild(el('div', { 'class': 'kpis' }, kpi(String(d.entries || 0), t('hi.k.entries'), ''), kpi(String(subs.length), t('hi.k.alerts'), subs.length ? 'warn' : 'good'),
      kpi(String(holds.length), t('hi.k.holds'), '')));
    body.appendChild(el('div', { 'class': 'row' }, verify));
    body.appendChild(el('h3', { text: t('hi.subjects') }));
    if (!subs.length) body.appendChild(el('p', { 'class': 'empty', text: t('hi.nosubjects') }));
    else body.appendChild(historySubjects(subs));
    body.appendChild(el('h3', { text: t('hi.recent') }));
    if (!recent.length) body.appendChild(el('p', { 'class': 'empty', text: t('hi.norecent') }));
    else body.appendChild(historySubjects(recent));
    body.appendChild(el('h3', { text: t('hi.holds') }));
    if (!holds.length) body.appendChild(el('p', { 'class': 'empty', text: t('hi.noholds') }));
    else body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
      [t('hi.hold'), t('hi.trigger'), t('hi.by'), t('hi.subject'), t('hi.lines'), t('hi.until')].map(function (x) { return el('th', { text: x }); }))),
      el('tbody', null, holds.map(function (h) {
        return el('tr', null, el('td', null, el('code', { text: h.id })), el('td', { text: t('hi.trig.' + h.trigger) }), el('td', { text: h.by }),
          el('td', null, el('code', { title: h.subject, text: shortP(h.subject) })), el('td', { 'class': 'mono', text: String(h.lines) }), el('td', { text: when(h.hold_until) }));
      })))));
    body.appendChild(el('p', { 'class': 'note', text: t('hi.privacy') }));
  }
  function historySubjects(subs) {
    return el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
      [t('hi.subject'), t('hi.last'), t('hi.entries'), t('hi.triggers'), ''].map(function (x) { return el('th', { text: x }); }))),
      el('tbody', null, subs.map(function (s) {
        var open = el('button', { type: 'button', 'class': 'btn', text: t('hi.open') });
        open.addEventListener('click', function () { state.historySubject = s.subject; route(); });
        return el('tr', null, el('td', null, el('code', { title: s.subject, text: shortP(s.subject) })), el('td', { text: when(s.last) }), el('td', { 'class': 'mono', text: String(s.entries) }),
          el('td', null, (s.triggers || []).map(function (k) { return el('span', { 'class': 'st bad', text: t('hi.trig.' + k) }); })), el('td', null, open));
      }))));
  }
  function historyTimeline(body, d, verify, msg) {
    var back = el('button', { type: 'button', 'class': 'btn', text: t('hi.back') });
    back.addEventListener('click', function () { state.historySubject = ''; route(); });
    body.appendChild(el('dl', { 'class': 'kv' }, el('dt', { text: t('hi.subject') }), el('dd', null, el('code', { text: d.subject }))));
    var row = el('div', { 'class': 'row' }, back, verify);
    body.appendChild(row);
    if (state.role === 'admin') {
      var reason = el('input', { type: 'text', maxlength: '256', placeholder: t('hi.reason'), 'aria-label': t('hi.reason') });
      var freeze = el('button', { type: 'button', 'class': 'btn pri', text: t('hi.freeze') });
      freeze.addEventListener('click', function () {
        api('/api/history/freeze', { subject: d.subject, reason: reason.value }).then(function (r) {
          msg.textContent = r.status === 200 ? t('hi.freeze.ok') : t('hi.freeze.fail', { n: String(r.status) });
        });
      });
      body.appendChild(el('div', { 'class': 'row' }, reason, freeze));
    }
    var es = d.entries || [];
    if (!es.length) { body.appendChild(el('p', { 'class': 'empty', text: t('hi.noentries') })); return; }
    body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
      [t('audit.when'), t('hi.request'), 'HTTP', t('ov.decision'), t('hi.flow'), 'WAF', t('hi.divert'), t('hi.latency'), t('hi.sizes')].map(function (x) { return el('th', { text: x }); }))),
      el('tbody', null, es.map(function (e) {
        var dk = 'dec1.' + String(e.decision || '').replace('-', '_'), dec = !e.decision ? '—' : (t(dk) === dk ? e.decision : t(dk));
        return el('tr', null, el('td', { text: when(e.at) }),
          el('td', null, el('code', { text: (e.method || '?') + ' ' + (e.path || e.route || '') })),
          el('td', { 'class': 'mono', text: e.status ? String(e.status) : '' }),
          el('td', null, el('span', { 'class': 'st ' + (e.decision === 'deny' ? 'bad' : (e.decision ? 'ok' : 'off')), text: dec }), e.reason ? el('code', { text: ' ' + e.reason }) : null),
          el('td', null, e.flow_level ? el('span', { 'class': 'st ' + (e.flow_level === 'high' ? 'bad' : 'mon'), text: e.flow_level }) : null, e.flow_reason ? el('code', { text: ' ' + e.flow_reason }) : null),
          el('td', null, e.waf_rules ? el('code', { text: e.waf_rules }) : null, e.waf_block ? el('span', { 'class': 'st ' + (e.waf_mode === 'enforce' ? 'bad' : 'mon'), text: t('hi.waf.' + (e.waf_mode || 'monitor')) }) : null),
          el('td', null, e.divert ? el('span', { 'class': 'st bad', text: t('yes') }) : null),
          el('td', { 'class': 'mono', text: e.latency_ms !== undefined ? e.latency_ms + ' ms' : '' }),
          el('td', { 'class': 'mono', text: (e.req_size || '') + (e.resp_size ? ' / ' + e.resp_size : '') }));
      })))));
    body.appendChild(el('p', { 'class': 'note', text: t('hi.privacy') }));
  }

  // ---- first-run assistant: application, protection in front, anti-robot challenge, OpenAI key of the AI advisor; prepared here, applied on the server ----
  function setupView() {
    var root = el('div', null, el('h2', { text: t('setup.title') }), el('span', { 'class': 'sub', text: t('setup.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(msg); root.appendChild(body);
    show(root);
    api('/api/setup').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured || r.body.error) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: r.body.error ? t('apps.unreadable') : t('apps.noconfig') }))); return; }
      if (r.body.done) body.appendChild(el('p', { 'class': 'msg ok', text: t('setup.wasdone', { by: r.body.by || '', at: when(r.body.at) }) }));
      var apps = (r.body.apps || []).map(function (a) { return { name: a.name, host: a.host, scheme: a.scheme, internal: a.internal, port: a.port, prefix: a.prefix }; });
      var isNew = !apps.length, first = apps[0] || { name: '', host: '', scheme: 'http', internal: '', port: 80, prefix: '/' };
      var fr = r.body.front || {}, ec = fr.edge || {}, ch = r.body.challenge || { provider: 'native', when: 'under-attack' };
      function field(label, input, note) { return el('label', { 'class': 'fl' }, label, input, note ? el('span', { 'class': 'note', text: note }) : null); }
      function inp(v, ph, max) { return el('input', { type: 'text', value: v == null ? '' : String(v), placeholder: ph || '', maxlength: max || '253', spellcheck: 'false' }); }
      function sel(v, opts, prefix) { return el('select', null, opts.map(function (o) { var x = el('option', { value: o, text: t(prefix + o) }); if (o === v) x.selected = true; return x; })); }
      // 1. application
      var aName = inp(first.name, 'portal', '31'), aHost = inp(first.host, 'portal.example.com'), aScheme = sel(first.scheme, ['http', 'https'], 'setup.scheme.');
      var aInt = inp(first.internal, '10.0.0.10'), aPort = el('input', { type: 'number', value: String(first.port || 80), min: '1', max: '65535' }), aPre = inp(first.prefix || '/', '/', '200');
      var aOwner = el('input', { type: 'email', value: '', placeholder: 'seguranca@example.com', spellcheck: 'false' }), aDays = el('input', { type: 'number', value: '14', min: '1', max: '30' });
      if (!isNew) aName.disabled = true;
      aScheme.addEventListener('change', function () { if (aPort.value === '80' || aPort.value === '443') aPort.value = aScheme.value === 'https' ? '443' : '80'; });
      var s1 = el('div', { 'class': 'box' }, el('h3', { text: t('setup.s1') }), el('p', { 'class': 'note', text: t('setup.s1.note') }),
        el('div', { 'class': 'grid2' }, field(t('apps.name'), aName), field(t('setup.fqdn'), aHost, t('setup.fqdn.note')), field(t('apps.scheme'), aScheme),
          field(t('setup.internal'), aInt, t('setup.internal.note')), field(t('apps.port'), aPort), field(t('apps.prefix'), aPre, t('setup.prefix.note')),
          isNew ? field(t('apps.owner'), aOwner) : null, isNew ? field(t('apps.days'), aDays) : null),
        apps.length > 1 ? el('p', { 'class': 'note', text: t('setup.more', { n: apps.length - 1 }) }) : null);
      // 2. protection in front
      var prov = sel(fr.provider || 'none', ['none', 'cloudflare', 'proxies'], 'front.opt.');
      var proof = sel(ec.origin_proof || 'off', ['off', 'log', 'require'], 'front.opt.');
      var zone = inp(r.body.zone || '', '0123456789abcdef0123456789abcdef', '32');
      var prox = inp((ec.cidrs || []).join(', '), '203.0.113.0/24', '2000'), hops = el('input', { type: 'number', value: String(ec.hops || 1), min: '1', max: '3' });
      var cfBox = el('div', { 'class': 'grid2' }, field(t('front.proof'), proof, t('front.proof.note')), field(t('front.zone'), zone, t('front.zone.note')));
      var pxBox = el('div', { 'class': 'grid2' }, field(t('front.prox'), prox, t('front.prox.note')), field(t('front.hops'), hops));
      var cfTok = el('p', { 'class': 'note', text: t('setup.cf.token') });
      function tg2() { cfBox.hidden = cfTok.hidden = prov.value !== 'cloudflare'; pxBox.hidden = prov.value !== 'proxies'; }
      prov.addEventListener('change', tg2); tg2();
      var s2 = el('div', { 'class': 'box' }, el('h3', { text: t('setup.s2') }), el('p', { 'class': 'note', text: t('setup.s2.note') }),
        el('div', { 'class': 'grid2' }, field(t('front.provider'), prov, t('front.provider.note'))), cfBox, cfTok, pxBox);
      // 3. anti-robot challenge
      var cp = sel(ch.provider || 'native', ['native', 'turnstile', 'recaptcha-v3'], 'setup.cp.');
      var cw = sel(ch.when || 'under-attack', ['under-attack', 'always'], 'setup.cw.');
      var key = inp(ch.site_key || '', '0x4AAAAAAA…', '128'), chost = inp(ch.hostname || '', first.host || 'portal.example.com'), act = inp(ch.action || '', 'login', '64');
      var keyBox = el('div', { 'class': 'grid2' }, field(t('setup.sitekey'), key, t('setup.sitekey.note')), field(t('setup.chost'), chost, t('setup.chost.note')));
      var actBox = el('div', { 'class': 'grid2' }, field(t('setup.action'), act, t('setup.action.note')));
      var secNote = el('p', { 'class': 'note', text: t('setup.secret.note') });
      function tg3() { keyBox.hidden = secNote.hidden = cp.value === 'native'; actBox.hidden = cp.value !== 'recaptcha-v3'; }
      cp.addEventListener('change', tg3); tg3();
      // idiomas da base falsa do engano (BK-Z89): múltipla escolha; nenhum marcado = auto
      var langBoxes = (r.body.deceive_langs || []).map(function (c) { return el('input', { type: 'checkbox', value: c, 'aria-label': t('lang.' + c) }); });
      var langs = el('div', { 'class': 'box' }, el('h3', { text: t('setup.langs') }), el('p', { 'class': 'note', text: t('setup.langs.note') }),
        el('div', { 'class': 'langs' }, langBoxes.map(function (b) { return el('label', { 'class': 'chk' }, b, ' ' + t('lang.' + b.value)); })));
      var s3 = el('div', null, el('div', { 'class': 'box' }, el('h3', { text: t('setup.s3') }), el('p', { 'class': 'note', text: t('setup.s3.note') }),
        el('div', { 'class': 'grid2' }, field(t('setup.cprov'), cp), field(t('setup.cwhen'), cw, t('setup.cwhen.note'))), keyBox, actBox, secNote), langs);
      // 4. OpenAI key of the optional AI advisor: asked for here, typed on the server (no field for it on this page)
      var ai = r.body.advisor || null, aiOn = sel('none', ['none', 'openai'], 'setup.ai.');
      var aiNote = el('div', null, el('p', { 'class': 'note', text: t('setup.ai.key.note') }), el('p', { 'class': 'note', text: t('setup.ai.data') }));
      function tg4() { aiNote.hidden = aiOn.value !== 'openai'; }
      aiOn.addEventListener('change', tg4); tg4();
      var aiReady = !!ai && ai.applied && ai.key === 'set';
      var s4 = el('div', { 'class': 'box' }, el('h3', { text: t('setup.ai') }), el('p', { 'class': 'note', text: t('setup.ai.note') }),
        !ai ? el('p', { 'class': 'note', text: t('ai.noconfig') }) : aiReady ? el('p', { 'class': 'msg ok', text: t('setup.ai.ready') })
          : el('div', null, el('div', { 'class': 'grid2' }, field(t('setup.ai.use'), aiOn)), aiNote));
      // 5. steps on the server
      var s5 = el('div');
      var panels = [s1, s2, s3, s4, s5], last = panels.length - 1, step = 0;
      var dots = el('ol', { 'class': 'wsteps' }, [t('setup.s1'), t('setup.s2'), t('setup.s3'), t('setup.ai'), t('setup.s4')].map(function (x) { return el('li', { text: x }); }));
      var back = el('button', { type: 'button', 'class': 'btn', text: t('setup.back') });
      var next = el('button', { type: 'button', 'class': 'btn pri', text: t('setup.next') });
      function paint() {
        panels.forEach(function (p, i) { p.hidden = i !== step; });
        Array.prototype.forEach.call(dots.children, function (li, i) { li.className = i === step ? 'on' : i < step ? 'done' : ''; });
        back.hidden = step === 0; next.hidden = step === last;
        next.textContent = step === last - 1 ? t('setup.prepare') : t('setup.next');
        msg.className = 'msg'; msg.textContent = '';
      }
      function request() {
        var a = { name: aName.value.trim(), host: aHost.value.trim().toLowerCase(), scheme: aScheme.value, internal: aInt.value.trim(), port: parseInt(aPort.value, 10) || 0, prefix: aPre.value.trim() };
        if (isNew) { a.owner = aOwner.value.trim(); a.days = parseInt(aDays.value, 10) || 14; }
        var list = [a].concat(apps.slice(1));
        var front = { provider: prov.value };
        if (prov.value === 'cloudflare') { front.origin_proof = proof.value; if (zone.value.trim()) front.zone = zone.value.trim(); }
        if (prov.value === 'proxies') { front.proxies = prox.value.split(/[\s,]+/).filter(function (x) { return x; }); front.hops = parseInt(hops.value, 10) || 1; }
        var c = { provider: cp.value, when: cw.value };
        if (cp.value !== 'native') { c.site_key = key.value.trim(); if (chost.value.trim()) c.hostname = chost.value.trim(); }
        if (cp.value === 'recaptcha-v3') c.action = act.value.trim();
        return { apps: list, front: front, challenge: c, deceive_langs: langBoxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; }),
          advisor: { provider: ai && !aiReady ? aiOn.value : 'none', language: lang === 'pt-BR' ? 'pt-BR' : 'en' } };
      }
      function check1() {
        if (!/^[a-z][a-z0-9-]{0,30}$/.test(aName.value.trim())) return t('apps.err.name');
        if (!aHost.value.trim()) return t('apps.err.host', { name: aName.value.trim() });
        if (!aInt.value.trim()) return t('apps.err.internal', { name: aName.value.trim() });
        var p = parseInt(aPort.value, 10); if (!(p >= 1 && p <= 65535)) return t('apps.err.port', { name: aName.value.trim() });
        if (isNew && !/^[^ @]+@[^ @]+$/.test(aOwner.value.trim())) return t('apps.err.owner', { name: aName.value.trim() });
        return '';
      }
      function preview() {
        next.disabled = true;
        api('/api/setup/preview', request()).then(function (x) {
          next.disabled = false;
          if (x.status !== 200) {
            var e = (x.body && x.body.error) || '', parts = e.split(' '), f = parts.pop(), who = parts[1] || '';
            var em = e === 'body' ? t('setup.err.body') : who === 'challenge' ? t('setup.err.' + f) : e.indexOf('front:') === 0 ? t('setup.err.front') : t('apps.err.' + f, { name: who, n: maxAppsSeen });
            msg.className = 'msg err'; msg.textContent = /^(apps|setup)\.err\./.test(em) ? t('apps.invalid') : em; return;
          }
          clear(s5);
          s5.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('setup.s4') }), el('p', { 'class': 'note', text: t('setup.s4.note') }),
            el('ol', { 'class': 'srvsteps' }, (x.body.steps || []).map(function (st) {
              var li = el('li', null, el('p', null, el('b', { text: t('setup.step.' + st.id) })), el('p', { 'class': 'note', text: t('setup.step.' + st.id + '.note') }));
              if (st.file) li.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([st.file], { type: 'text/plain' })), download: st.name, text: t('setup.download', { f: st.name }) })));
              if (st.command) li.appendChild(el('pre', { 'class': 'cmd', text: st.command }));
              return li;
            })),
            (x.body.warnings || []).length ? el('div', null, x.body.warnings.map(function (w) { return el('p', { 'class': 'msg warn', text: /^(challenge|advisor)_/.test(w) ? t('setup.warn.' + w) : t('front.warn.' + w) }); })) : null));
          if (r.body.admin) {
            var done = el('button', { type: 'button', 'class': 'btn pri', text: t('setup.done') });
            done.addEventListener('click', function () {
              api('/api/setup/done', {}).then(function (d) {
                msg.className = 'msg ' + (d.status === 200 ? 'ok' : 'err'); msg.textContent = d.status === 200 ? t('setup.done.ok') : t('ops.fail');
                if (d.status === 200) { state.setupPending = false; done.disabled = true; }
              });
            });
            s5.appendChild(el('div', { 'class': 'row' }, done, el('span', { 'class': 'note', text: t('setup.done.note') })));
          }
          step = last; paint();
        });
      }
      back.addEventListener('click', function () { if (step > 0) { step--; paint(); } });
      next.addEventListener('click', function () {
        if (step === 0) { var e = check1(); if (e) { msg.className = 'msg err'; msg.textContent = e; return; } }
        if (step === last - 1) return preview();
        step++; paint();
      });
      body.appendChild(dots);
      panels.forEach(function (p) { body.appendChild(p); });
      body.appendChild(el('div', { 'class': 'row' }, back, next));
      paint();
    });
  }

  // ---- protected applications: list, add, edit, remove; checked here, applied on the server by an admin ----
  function appsView() {
    var root = el('div', null, el('h2', { text: t('apps.title') }), el('span', { 'class': 'sub', text: t('apps.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    api('/api/apps').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured || r.body.error) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: r.body.error ? t('apps.unreadable') : t('apps.noconfig') }))); return; }
      var cur = r.body.apps || [], maxApps = r.body.max_apps || maxAppsSeen; maxAppsSeen = maxApps;
      var known = {}; cur.forEach(function (a) { known[a.name] = a; });
      var list = cur.map(function (a) { return { name: a.name, host: a.host, scheme: a.scheme, internal: a.internal, port: a.port, prefix: a.prefix, platform: a.platform || '', body_limit: a.body_limit || 65536, websocket: !!a.websocket, idle_timeout: a.idle_timeout || 15 }; });
      function kib(b) { var k = b / 1024; return k === Math.floor(k) ? String(k) : k.toFixed(2); }
      var bundle = r.body.policy_source === 'bundle';
      var tbl = el('div');
      var form = el('div');
      body.appendChild(tbl); body.appendChild(form);
      var addBtn = el('button', { type: 'button', 'class': 'btn', text: t('apps.add') });
      var prev = el('button', { type: 'button', 'class': 'btn pri', text: t('apps.prepare') });
      body.appendChild(el('div', { 'class': 'row' }, addBtn, prev));
      function modeBadge(name) {
        var a = known[name];
        if (!a) return el('span', { 'class': 'st mon', text: t('apps.new') });
        if (!a.in_force) return el('span', { 'class': 'st warn', text: t('apps.noroute') });
        return el('span', { 'class': 'st ' + ({ enforce: 'ok', monitor: 'mon', off: 'bad' }[a.in_force] || 'off'), text: t('mode.' + a.in_force) });
      }
      function draw() {
        clear(tbl);
        var rows = list.map(function (a, i) {
          var ed = el('button', { type: 'button', 'class': 'btn', text: t('apps.edit') });
          var rm = el('button', { type: 'button', 'class': 'btn', text: t('apps.remove') });
          ed.addEventListener('click', function () { edit(i); });
          rm.addEventListener('click', function () {
            if (list.length === 1) { msg.className = 'msg err'; msg.textContent = t('apps.lastone'); return; }
            if (!window.confirm(t('apps.confirmrm', { name: a.name }))) return;
            list.splice(i, 1); draw(); clear(out);
          });
          var k = known[a.name];
          return el('tr', null, el('td', null, el('b', { text: a.name })), el('td', null, el('code', { text: 'https://' + a.host })),
            el('td', null, el('code', { text: a.scheme + '://' + a.internal })), el('td', { text: String(a.port) }), el('td', null, el('code', { text: a.prefix })), el('td', { text: a.platform ? t('apps.platform.' + a.platform) : '—' }),
            el('td', { text: kib(a.body_limit || 65536) + ' KiB' }),
            el('td', { text: (a.websocket ? t('apps.websocket.on') + ', ' : '') + (a.idle_timeout || 15) + ' s' }),
            el('td', null, modeBadge(a.name), k && k.mode !== 'enforce' && k.expires ? el('span', { 'class': 'note', text: ' ' + t('apps.until', { d: when(k.expires), o: k.owner || '' }) }) : null),
            el('td', null, ed, ' ', rm, k && k.in_force && !bundle ? [' ', promoteBtn(out, 'app', a.name, k.in_force)] : null));
        });
        tbl.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
          [t('apps.name'), t('apps.host'), t('apps.internal'), t('apps.port'), t('apps.prefix'), t('apps.platform'), t('apps.bodylimit.col'), t('apps.longconn.col'), t('apps.mode'), ''].map(function (x) { return el('th', { text: x }); }))),
          el('tbody', null, rows))));
        tbl.appendChild(el('p', { 'class': 'note', text: t('apps.modenote') }));
      }
      function field(label, input) { return el('label', { 'class': 'fl' }, label, input); }
      function edit(i) {
        clear(form); clear(out);
        var isNew = i < 0, a = isNew ? { name: '', host: '', scheme: 'http', internal: '', port: 80, prefix: '/', platform: '', body_limit: 65536, websocket: false, idle_timeout: 15 } : list[i];
        var name = el('input', { type: 'text', value: a.name, maxlength: '31', spellcheck: 'false' });
        if (!isNew) name.disabled = true;
        var host = el('input', { type: 'text', value: a.host, maxlength: '253', spellcheck: 'false', placeholder: 'app.example.com' });
        var scheme = el('select', null, ['http', 'https'].map(function (s) { var o = el('option', { value: s, text: s }); if (a.scheme === s) o.selected = true; return o; }));
        var internal = el('input', { type: 'text', value: a.internal, maxlength: '253', spellcheck: 'false', placeholder: '10.0.0.10' });
        var port = el('input', { type: 'number', value: String(a.port), min: '1', max: '65535' });
        var prefix = el('input', { type: 'text', value: a.prefix, maxlength: '200', spellcheck: 'false' });
        var platform = el('select', null, ['', 'iis-aspnet', 'php'].map(function (p) { var o = el('option', { value: p, text: p ? t('apps.platform.' + p) : t('apps.platform.none') }); if ((a.platform || '') === p) o.selected = true; return o; }));
        // BK-UL01: the limit in KiB on the screen, in bytes in the file; a value left as it was keeps its exact bytes.
        var limitShown = kib(a.body_limit || 65536);
        var limit = el('input', { type: 'number', value: limitShown, min: '1', max: '1024', step: 'any' });
        // BK-WS06: WebSocket off by default; idle timeout in seconds, 5 to 60, default 15.
        var ws = el('input', { type: 'checkbox' }); ws.checked = !!a.websocket;
        var idle = el('input', { type: 'number', value: String(a.idle_timeout || 15), min: '5', max: '60', step: '1' });
        var owner = el('input', { type: 'email', value: '', spellcheck: 'false', placeholder: 'seguranca@example.com' });
        var days = el('input', { type: 'number', value: '14', min: '1', max: '30' });
        scheme.addEventListener('change', function () { if (port.value === '80' || port.value === '443') port.value = scheme.value === 'https' ? '443' : '80'; });
        var save = el('button', { type: 'button', 'class': 'btn pri', text: isNew ? t('apps.addit') : t('apps.saveit') });
        var cancel = el('button', { type: 'button', 'class': 'btn', text: t('apps.cancel') });
        cancel.addEventListener('click', function () { clear(form); });
        save.addEventListener('click', function () {
          var n = { name: name.value.trim(), host: host.value.trim(), scheme: scheme.value, internal: internal.value.trim(), port: parseInt(port.value, 10) || 0, prefix: prefix.value.trim(), platform: platform.value };
          if (!/^[a-z][a-z0-9-]{0,30}$/.test(n.name)) { msg.className = 'msg err'; msg.textContent = t('apps.err.name'); return; }
          var lk = limit.value.trim();
          n.body_limit = lk === limitShown ? (a.body_limit || 65536) : Math.round(parseFloat(lk) * 1024);
          if (!/^[0-9]+(\.[0-9]+)?$/.test(lk) || !(n.body_limit >= 1024 && n.body_limit <= 1048576)) { msg.className = 'msg err'; msg.textContent = t('apps.err.body_limit', { name: n.name }); return; }
          n.websocket = ws.checked;
          n.idle_timeout = /^[0-9]{1,2}$/.test(idle.value.trim()) ? parseInt(idle.value.trim(), 10) : 0;
          if (!(n.idle_timeout >= 5 && n.idle_timeout <= 60)) { msg.className = 'msg err'; msg.textContent = t('apps.err.idle_timeout', { name: n.name }); return; }
          if (isNew && list.some(function (x) { return x.name === n.name; })) { msg.className = 'msg err'; msg.textContent = t('apps.err.name_repeated'); return; }
          if (isNew) { n.owner = owner.value.trim(); n.days = parseInt(days.value, 10) || 14; list.push(n); } else { list[i] = n; }
          msg.className = 'msg'; msg.textContent = ''; clear(form); draw();
        });
        var box = el('div', { 'class': 'box' }, el('h3', { text: isNew ? t('apps.newapp') : t('apps.editapp', { name: a.name }) }),
          el('div', { 'class': 'grid2' }, field(t('apps.name'), name), field(t('apps.host'), host), field(t('apps.scheme'), scheme),
            field(t('apps.internal'), internal), field(t('apps.port'), port), field(t('apps.prefix'), prefix), field(t('apps.platform'), platform),
            field(t('apps.bodylimit'), limit), field(t('apps.websocket'), ws), field(t('apps.idle'), idle),
            isNew ? field(t('apps.owner'), owner) : null, isNew ? field(t('apps.days'), days) : null),
          el('p', { 'class': 'note', text: t('apps.bodylimit.note') }),
          el('p', { 'class': 'note', text: t('apps.websocket.note') }),
          el('p', { 'class': 'note', text: isNew ? t('apps.newnote') : t('apps.editnote') }), el('div', { 'class': 'row' }, save, cancel));
        form.appendChild(box);
        (isNew ? name : host).focus();
      }
      addBtn.addEventListener('click', function () {
        if (list.length >= maxApps) { msg.className = 'msg err'; msg.textContent = t('apps.max', { n: maxApps }); return; }
        edit(-1);
      });
      prev.addEventListener('click', function () {
        api('/api/apps/preview', { apps: list }).then(function (x) {
          clear(out);
          if (x.status !== 200) {
            var e = (x.body && x.body.error) || '', f = e.split(' ').pop();
            var em = t('apps.err.' + f, { name: e.split(' ')[1] || '', n: maxAppsSeen }); msg.className = 'msg err'; msg.textContent = em.indexOf('apps.err.') === 0 ? t('apps.invalid') : em; return;
          }
          if (!(x.body.changes || []).length) { msg.className = 'msg info'; msg.textContent = t('apps.nochange'); return; }
          msg.className = 'msg ok'; msg.textContent = t('apps.ready');
          var file = new Blob([x.body.file], { type: 'text/plain' });
          out.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('apps.changes') }),
            el('ul', null, x.body.changes.map(function (c) { return el('li', null, el('code', { text: c })); })),
            limitsBox(x.body.limits),
            el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(file), download: 'apps.env', text: t('apps.download') })),
            el('p', null, t('apps.step1')), el('pre', { 'class': 'cmd', text: x.body.command }),
            el('p', { 'class': 'note', text: t('apps.step2') }),
            bundle ? el('p', { 'class': 'note', text: t('apps.bundlenote') }) : null));
        });
      });
      // BK-UL07: what each limit costs, in plain text, before the admin applies the file. The warning that text overruns
      // the WAF shows only for a limit someone set: the default note above says it for everyone.
      function limitsBox(l) {
        if (!l || !l.apps) return null;
        var lines = [];
        l.apps.forEach(function (a) {
          var c = a.cost;
          lines.push(el('li', { text: t('apps.limit.row', { name: a.name, kib: kib(c.limit), text: String(c.waf_text_ms), bin: String(c.waf_binary_ms), gate: String(c.gate_budget) }) }));
          (a.warnings || []).forEach(function (w) {
            if (w === 'text_over_waf' && c.limit === l.default) return;
            lines.push(el('li', { 'class': 'warn', text: t('apps.limit.warn.' + w, { name: a.name, waf: kib(l.waf_text_max) }) }));
          });
        });
        return el('div', null, el('h3', { text: t('apps.limit.title') }), el('ul', null, lines),
          el('p', { 'class': 'note', text: t('apps.limit.edge', { kib: kib(l.largest), streams: String(l.h2_streams) }) }));
      }
      draw();
    });
  }

  // ---- attacker blocking (S-0052): fail2ban, Cloudflare and the client address, prepared here, applied on the server ----
  function banView() {
    var root = el('div', null, el('h2', { text: t('ban.title') }), el('span', { 'class': 'sub', text: t('ban.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    api('/api/ban').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('ban.noconfig') }))); return; }
      if (r.body.error) body.appendChild(el('p', { 'class': 'msg err', text: t('ban.unreadable') }));
      // BK-BAN33: the ban.env in force bans on the whole zone (explicitly, or a file from before the scope existed)
      (r.body.warnings || []).forEach(function (w) { body.appendChild(el('p', { 'class': 'msg warn', text: t('ban.warn.' + w) })); });
      var s = r.body.settings || {}, ec = r.body.edge_client || { mode: 'direct' };
      function field(label, input, note) { return el('label', { 'class': 'fl' }, label, input, note ? el('span', { 'class': 'note', text: note }) : null); }
      function check(v) { var c = el('input', { type: 'checkbox' }); c.checked = !!v; return c; }
      function text(v, ph, max) { return el('input', { type: 'text', value: v || '', placeholder: ph || '', maxlength: String(max || 64), spellcheck: 'false' }); }
      function num(v, min, max) { return el('input', { type: 'number', value: String(v), min: String(min), max: String(max) }); }
      function sel(v, opts) { return el('select', null, opts.map(function (o) { var x = el('option', { value: o, text: t('ban.opt.' + o) }); if (o === v) x.selected = true; return x; })); }
      function list(v) { return text((v || []).join(', '), '', 2000); }
      function split(inp) { return inp.value.split(/[\s,]+/).filter(function (x) { return x; }); }
      var edge = check(s.edge), nginx = check(s.nginx), nlog = text(s.nginx_log, '/var/log/nginx/error.log', 200), jails = list(s.jails);
      var maxretry = num(s.maxretry || 3, 1, 50), findtime = num(Math.round((s.findtime || 600) / 60), 1, 1440), bantime = num(Math.round((s.bantime || 3600) / 60), 1, 43200);
      var local = check(s.local !== false), cf = check(s.cloudflare), appapi = check(s.app_api), zone = text(s.zone, '0123456789abcdef0123456789abcdef', 32), mode = sel(s.mode || 'block', ['block', 'managed_challenge']);
      // BK-BAN33: a ban limited to the host names (default) or on the whole zone; empty names = the applications' names
      var scope = sel(s.cf_scope || 'hosts', ['hosts', 'zone']), cfhosts = list(s.cf_hosts);
      var ignore = list(s.ignore);
      // decoy subdomain (S-0066): the name, how the edge answers it, the edge's public IPv4 and the challenge time
      var trapOn = check(s.trap), trapHost = text(ec.trap_host, 'admin.example.com', 253), trapMode = sel(ec.trap_mode || 'jail', ['jail', 'static']);
      var trapTarget = text('', '203.0.113.10', 15), trapTime = num(Math.round((s.trap_bantime || 900) / 60), 1, 1440);
      var nci = sel(s.nginx_client_ip || 'direct', ['direct', 'cloudflare', 'proxies']), nhdr = sel(s.nginx_header || 'cf-connecting-ip', ['cf-connecting-ip', 'x-forwarded-for']), nprox = list(s.nginx_proxies);
      // BK-TRAP21: names that fit the niche and language of the applications; a click fills the decoy name
      function trapSuggestBox(sg) {
        if (!sg || !sg.hosts || !sg.hosts.length) return el('p', { 'class': 'note', text: t('ban.trap.suggest.none') });
        var row = el('div', { 'class': 'row' });
        sg.hosts.forEach(function (h) {
          var b = el('button', { type: 'button', 'class': 'btn', text: h });
          b.addEventListener('click', function () { trapHost.value = h; });
          row.appendChild(b);
        });
        return el('div', null, el('p', { 'class': 'note', text: t('ban.trap.suggest', { sector: t('ban.sector.' + sg.sector), lang: sg.lang }) }), row,
          el('p', { 'class': 'note', text: t('ban.trap.suggest.server') }), el('pre', { 'class': 'cmd', text: sg.command }));
      }
      var prep = el('button', { type: 'button', 'class': 'btn pri', text: t('ban.prepare') });
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ban.watch') }),
        el('div', { 'class': 'grid2' }, field(t('ban.edge'), edge, t('ban.edge.note')), field(t('ban.nginx'), nginx, t('ban.nginx.note')),
          field(t('ban.nginxlog'), nlog), field(t('ban.jails'), jails, t('ban.jails.note')),
          field(t('ban.maxretry'), maxretry), field(t('ban.findtime'), findtime), field(t('ban.bantime'), bantime))));
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ban.action') }),
        el('div', { 'class': 'grid2' }, field(t('ban.local'), local, t('ban.local.note')), field(t('ban.appapi'), appapi, t('ban.appapi.note')), field(t('ban.cf'), cf, t('ban.cf.note')),
          field(t('ban.zone'), zone, t('ban.zone.note')), field(t('ban.mode'), mode), field(t('ban.scope'), scope, t('ban.scope.note')),
          field(t('ban.cfhosts'), cfhosts, t('ban.cfhosts.note')), field(t('ban.ignore'), ignore, t('ban.ignore.note'))),
        el('p', { 'class': 'note', text: t('ban.token.note') }), el('pre', { 'class': 'cmd', text: r.body.token_command }),
        el('p', { 'class': 'note', text: t('ban.token.scope') })));
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ban.trap') }), el('p', { 'class': 'note', text: t('ban.trap.note') }),
        el('div', { 'class': 'grid2' }, field(t('ban.trap.on'), trapOn, t('ban.trap.on.note')), field(t('ban.trap.host'), trapHost, t('ban.trap.host.note')),
          field(t('ban.trap.mode'), trapMode, t('ban.trap.mode.note')), field(t('ban.trap.target'), trapTarget, t('ban.trap.target.note')),
          field(t('ban.trap.time'), trapTime, t('ban.trap.time.note'))), trapSuggestBox(r.body.trap_suggest)));
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ban.realip') }), el('p', { 'class': 'note', text: t('ban.realip.note') }),
        el('p', null, t('ban.edgenow', { v: t('front.opt.' + (ec.mode === 'direct' ? 'none' : ec.mode)) }), ' ', el('a', { href: '#/front', text: t('ban.edgechange') })),
        el('div', { 'class': 'grid2' }, field(t('ban.nci'), nci), field(t('ban.nhdr'), nhdr), field(t('ban.nprox'), nprox))));
      body.appendChild(el('div', { 'class': 'row' }, prep));
      if (!r.body.apps_configured) body.appendChild(el('p', { 'class': 'note', text: t('ban.noapps') }));
      prep.addEventListener('click', function () {
        var req = { edge: edge.checked, nginx: nginx.checked, nginx_log: nlog.value.trim(), jails: split(jails),
          maxretry: parseInt(maxretry.value, 10) || 0, findtime: (parseInt(findtime.value, 10) || 0) * 60, bantime: (parseInt(bantime.value, 10) || 0) * 60,
          local: local.checked, cloudflare: cf.checked, app_api: appapi.checked, zone: zone.value.trim().toLowerCase(), mode: mode.value, ignore: split(ignore),
          cf_scope: scope.value, cf_hosts: scope.value === 'hosts' ? split(cfhosts).map(function (h) { return h.toLowerCase(); }) : [],
          nginx_client_ip: nci.value, nginx_header: nhdr.value, nginx_proxies: split(nprox),
          // the edge client address is changed in "Protection in front"; here it is sent as it is
          edge_client_ip: ec.mode || 'direct', edge_proxies: ec.mode === 'proxies' ? (ec.cidrs || []) : [], edge_hops: ec.mode === 'proxies' ? (ec.hops || 1) : 0,
          edge_origin_proof: ec.mode === 'cloudflare' ? (ec.origin_proof || 'off') : 'off',
          trap: trapOn.checked, trap_bantime: (parseInt(trapTime.value, 10) || 0) * 60, trap_host: trapHost.value.trim().toLowerCase(), trap_mode: trapMode.value,
          trap_target: trapTarget.value.trim() };
        if (nci.value !== 'proxies') req.nginx_proxies = [];
        api('/api/ban/preview', req).then(function (x) {
          clear(out);
          if (x.status !== 200) {
            var e = (x.body && x.body.error) || '';
            msg.className = 'msg err'; msg.textContent = t('ban.invalid') + (e ? ' (' + e + ')' : ''); return;
          }
          msg.className = 'msg ok'; msg.textContent = t('ban.ready');
          var box = el('div', { 'class': 'box' }, el('h3', { text: t('ban.files') }));
          (x.body.warnings || []).forEach(function (w) { box.appendChild(el('p', { 'class': 'msg warn', text: t('ban.warn.' + w) })); });
          box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.file], { type: 'text/plain' })), download: 'ban.env', text: t('ban.download') })));
          box.appendChild(el('p', null, t('ban.step1'))); box.appendChild(el('pre', { 'class': 'cmd', text: x.body.command }));
          if (x.body.apps_file) {
            box.appendChild(el('p', null, t('ban.step.apps')));
            box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.apps_file], { type: 'text/plain' })), download: 'apps.env', text: t('apps.download') })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.apps_command }));
          }
          if (x.body.cloudflare_file) {
            box.appendChild(el('p', null, t('ban.step.cf')));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.cloudflare_token_command }));
            box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.cloudflare_file], { type: 'text/plain' })), download: 'cloudflare.env', text: t('ban.cfdownload') })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.cloudflare_command }));
          }
          if (x.body.trap_file) {
            box.appendChild(el('p', null, t('ban.step.trap')));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.trap_token_command }));
            box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.trap_file], { type: 'text/plain' })), download: 'cloudflare-trap.env', text: t('ban.trapdownload') })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.trap_command }));
          }
          box.appendChild(el('p', { 'class': 'note', text: t('ban.step2') }));
          (x.body.files || []).forEach(function (f) { box.appendChild(el('details', null, el('summary', null, el('code', { text: f.path })), el('pre', { 'class': 'cmd', text: f.content }))); });
          out.appendChild(box);
        });
      });
    });
  }

  // ---- active deception: what the edge sends to the jail (S-0066, BK-TRAP24), prepared here, applied on the server ----
  function deceptionView() {
    var root = el('div', null, el('h2', { text: t('screen.deception') }), el('span', { 'class': 'sub', text: t('de.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') })), out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    api('/api/deception').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      function field(label, input, note) { return el('label', { 'class': 'fl' }, label, input, el('span', { 'class': 'note', text: note })); }
      var d = r.body;
      if (!d.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('front.noconfig') }))); return; }
      if (d.error) { body.appendChild(el('p', { 'class': 'msg err', text: t('de.unreadable') })); return; }
      function row(name, on, text) {
        return el('tr', null, el('td', { text: name }), el('td', null, el('span', { 'class': 'st ' + (on ? 'ok' : 'off'), text: t(on ? 'de.yes' : 'de.no') })), el('td', { text: text }));
      }
      var host = d.trap_host ? d.trap_host + ' · ' + t('ban.opt.' + (d.trap_mode || 'jail')) : t('de.host.none');
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('de.what') }),
        el('table', null, el('thead', null, el('tr', null, el('th', { text: t('de.col.traffic') }), el('th', { text: t('de.col.jail') }), el('th', { text: t('de.col.how') }))),
          el('tbody', null, row(t('de.host'), !!d.trap_host && d.trap_mode !== 'static', host),
            row(t('de.files'), d.secret_files === 'jail', t('de.files.' + d.secret_files)),
            row(t('de.attacks'), false, t('de.attacks.how')))),
        el('p', { 'class': 'note' }, t('de.host.change'), ' ', el('a', { href: '#/ban', text: t('screen.ban') })),
        d.jail ? el('p', { 'class': 'note', text: t('de.log') }) : null, d.jail ? el('pre', { 'class': 'cmd', text: d.log_command }) : null));
      var pick = el('select', null, ['', 'jail', 'notfound', 'off'].map(function (o) {
        var x = el('option', { value: o, text: t('de.opt.' + (o || 'auto')) }); if (o === (d.secret_files_set || '')) x.selected = true; return x;
      }));
      var prep = el('button', { type: 'button', 'class': 'btn pri', text: t('front.prepare') });
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('de.change') }), field(t('de.files'), pick, t('de.pick.note')), el('div', { 'class': 'row' }, prep)));
      prep.addEventListener('click', function () {
        api('/api/deception/preview', { secret_files: pick.value }).then(function (x) {
          clear(out);
          if (x.status !== 200) { msg.className = 'msg err'; msg.textContent = t(x.body && x.body.error === 'apps_file' ? 'front.noapps' : 'front.invalid'); return; }
          msg.className = 'msg ok'; msg.textContent = t(x.body.unchanged ? 'de.same' : 'front.ready');
          if (x.body.unchanged) return;
          out.appendChild(el('div', { 'class': 'box' }, el('p', { text: t('de.apply') }),
            el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.file], { type: 'text/plain' })), download: 'apps.env', text: t('apps.download') })),
            el('pre', { 'class': 'cmd', text: x.body.command })));
        });
      });
    });
  }

  // ---- protection in front: optional CDN, DDoS and first WAF (Cloudflare first), prepared here, applied on the server ----
  function frontView() {
    var root = el('div', null, el('h2', { text: t('front.title') }), el('span', { 'class': 'sub', text: t('front.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    api('/api/front').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('front.noconfig') }))); return; }
      if (r.body.error) body.appendChild(el('p', { 'class': 'msg err', text: t('front.unreadable') }));
      var ec = r.body.edge || { mode: 'direct' }, cfp = (r.body.providers || [])[0] || {}, lst = cfp.list || {};
      function field(label, input, note) { return el('label', { 'class': 'fl' }, label, input, note ? el('span', { 'class': 'note', text: note }) : null); }
      function sel(v, opts) { return el('select', null, opts.map(function (o) { var x = el('option', { value: o, text: t('front.opt.' + o) }); if (o === v) x.selected = true; return x; })); }
      function split(inp) { return inp.value.split(/[\s,]+/).filter(function (x) { return x; }); }
      var prov = sel(r.body.provider || 'none', ['none', 'cloudflare', 'proxies']);
      var proof = sel(ec.origin_proof || 'off', ['off', 'log', 'require']);
      var zone = el('input', { type: 'text', value: r.body.zone || '', placeholder: '0123456789abcdef0123456789abcdef', maxlength: '32', spellcheck: 'false' });
      var prox = el('input', { type: 'text', value: (ec.cidrs || []).join(', '), maxlength: '2000', spellcheck: 'false' });
      var hops = el('input', { type: 'number', value: String(ec.hops || 1), min: '1', max: '3' });
      var cfBox = el('div', { 'class': 'grid2' }, field(t('front.proof'), proof, t('front.proof.note')), field(t('front.zone'), zone, t('front.zone.note')));
      var pxBox = el('div', { 'class': 'grid2' }, field(t('front.prox'), prox, t('front.prox.note')), field(t('front.hops'), hops));
      var listInfo = el('div', null,
        el('p', null, lst.source === 'updated' ? t('front.list.updated', { n: lst.ranges }) : t('front.list.embedded', { n: lst.ranges })),
        lst.checked ? el('p', { 'class': 'note', text: t('front.list.checked', { d: lst.checked, r: t('front.res.' + (lst.result || 'unchanged')) }) }) : null,
        lst.stale ? el('p', { 'class': 'msg warn', text: t('front.list.stale') }) : null,
        el('p', { 'class': 'note', text: t('front.list.how', { h: cfp.header || 'CF-Connecting-IP' }) }),
        el('pre', { 'class': 'cmd', text: r.body.status_command }));
      function toggle() { cfBox.hidden = listInfo.hidden = prov.value !== 'cloudflare'; pxBox.hidden = prov.value !== 'proxies'; }
      prov.addEventListener('change', toggle); toggle();
      var prep = el('button', { type: 'button', 'class': 'btn pri', text: t('front.prepare') });
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('front.choose') }),
        el('div', { 'class': 'grid2' }, field(t('front.provider'), prov, t('front.provider.note'))), cfBox, pxBox, listInfo));
      body.appendChild(el('div', { 'class': 'row' }, prep));
      prep.addEventListener('click', function () {
        var req = { provider: prov.value };
        if (prov.value === 'cloudflare') { req.origin_proof = proof.value; req.zone = zone.value.trim().toLowerCase(); }
        if (prov.value === 'proxies') { req.proxies = split(prox); req.hops = parseInt(hops.value, 10) || 1; }
        api('/api/front/preview', req).then(function (x) {
          clear(out);
          if (x.status !== 200) {
            var e = (x.body && x.body.error) || '';
            msg.className = 'msg err'; msg.textContent = (e === 'apps_file' ? t('front.noapps') : t('front.invalid')); return;
          }
          msg.className = 'msg ok'; msg.textContent = x.body.unchanged ? t('front.same') : t('front.ready');
          var box = el('div', { 'class': 'box' }, el('h3', { text: t('front.files') }));
          (x.body.warnings || []).forEach(function (w) { box.appendChild(el('p', { 'class': 'msg warn', text: t('front.warn.' + w) })); });
          var n = 1;
          if (x.body.cloudflare_file) {
            box.appendChild(el('p', null, t('front.step.cf', { n: n++ })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.cloudflare_token_command }));
            box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.cloudflare_file], { type: 'text/plain' })), download: 'cloudflare.env', text: t('ban.cfdownload') })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.cloudflare_command }));
          }
          if (x.body.apps_file) {
            box.appendChild(el('p', null, t('front.step.apps', { n: n++ })));
            box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.apps_file], { type: 'text/plain' })), download: 'apps.env', text: t('apps.download') })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.apps_command }));
          }
          if (x.body.update_command) {
            box.appendChild(el('p', null, t('front.step.list', { n: n++ })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.update_command }));
          }
          box.appendChild(el('p', null, t('front.step.nginx', { n: n++ })));
          box.appendChild(el('details', null, el('summary', null, el('code', { text: '/etc/possessio/nginx/realip.conf' })), el('pre', { 'class': 'cmd', text: x.body.realip })));
          out.appendChild(box);
        });
      });
    });
  }

  // ---- AI advisor (optional LLM): drafts protections from the logs; prepared here, applied on the server ----
  // The API key never passes through this page: the admin types it on the server (advisor.sh key, no echo) and the
  // page only shows whether it is set.
  function advisorView() {
    var root = el('div', null, el('h2', { text: t('ai.title') }), el('span', { 'class': 'sub', text: t('ai.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    api('/api/advisor').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: t('ai.noconfig') }))); return; }
      var st = r.body.status || {}, cur = r.body.config || null, feats = r.body.features || [];
      function field(label, input, note) { return el('label', { 'class': 'fl' }, label, input, note ? el('span', { 'class': 'note', text: note }) : null); }
      // state now
      var now = el('div', { 'class': 'box' }, el('h3', { text: t('ai.now') }));
      if (r.body.error) now.appendChild(el('p', { 'class': 'msg err', text: t('ai.err.' + r.body.error) }));
      if (!r.body.applied) now.appendChild(el('p', { text: t('ai.off') }));
      if (cur) {
        var on = Object.keys(cur.features || {}).filter(function (k) { return cur.features[k].enabled; });
        now.appendChild(el('p', null, t('ai.provider.now', { p: t('ai.preset.' + cur.preset), h: cur.host, m: cur.model })));
        var bg = cur.budget || {};
        now.appendChild(el('p', null, t('ai.cap.now', { c: (cur.price || {}).currency || '', d: bg.money_per_day || '—', w: bg.money_per_week || '—', m: bg.money_per_month || '—' })));
        if (cur.reasoning_effort) now.appendChild(el('p', { 'class': 'note', text: t('ai.effort.now', { e: cur.reasoning_effort }) }));
        now.appendChild(el('p', null, on.length ? t('ai.feats.now', { f: on.map(function (k) { return t('ai.f.' + k); }).join(', ') }) : t('ai.feats.none')));
      }
      now.appendChild(el('p', { 'class': st.key === 'set' ? 'msg ok' : 'msg warn', text: t('ai.key.' + (st.key || 'unknown')) }));
      now.appendChild(el('pre', { 'class': 'cmd', text: r.body.key_command }));
      if (st.last_run) now.appendChild(el('p', { 'class': 'note', text: t('ai.lastrun', { d: st.last_run, r: t('ai.res.' + (st.last_result || 'ok')) }) }));
      now.appendChild(el('p', { 'class': 'note', text: t('ai.timer.' + (st.timer || 'unknown')) }));
      var b = r.body.budget, ev = r.body.events;
      if (b && (b.tokens || b.money)) {
        var rows = Object.keys(Object.assign({}, b.tokens || {}, b.money || {})).sort().map(function (k) {
          return el('tr', null, el('td', { text: t('ai.f.' + k) }), el('td', { text: String((b.tokens || {})[k] || 0) }), el('td', { text: String((b.money || {})[k] || 0) }));
        });
        now.appendChild(el('table', null, el('thead', null, el('tr', null, el('th', { text: t('ai.col.feature') }), el('th', { text: t('ai.col.tokens', { d: b.day || '' }) }), el('th', { text: t('ai.col.money', { m: b.month || '' }) }))), el('tbody', null, rows)));
      }
      if (b && b.total) now.appendChild(el('p', null, t('ai.spent', { d: (b.total.day || 0).toFixed(2), w: (b.total.week || 0).toFixed(2), m: (b.total.month || 0).toFixed(2) })));
      if (ev) now.appendChild(el('p', { 'class': 'note', text: t('ai.events', { c: ev.call || 0, f: ev.call_failed || 0, d: ev.draft || 0, x: ev.draft_rejected || 0, b: ev.budget || 0 }) }));
      var drafts = r.body.drafts || [];
      if (drafts.length) {
        now.appendChild(el('h3', { text: t('ai.drafts') }));
        now.appendChild(el('p', { 'class': 'note', text: t('ai.drafts.note') }));
        now.appendChild(el('ul', null, drafts.map(function (d) { return el('li', null, el('code', { text: d.name }), ' ' + d.modified); })));
      }
      now.appendChild(el('p', { 'class': 'note', text: t('ai.status.how') }));
      now.appendChild(el('pre', { 'class': 'cmd', text: r.body.status_command }));
      body.appendChild(now);
      // form
      var preset = el('select', null, ['openai', 'local', 'other'].map(function (o) { var x = el('option', { value: o, text: t('ai.preset.' + o) }); if (cur && cur.preset === o) x.selected = true; return x; }));
      var base = el('input', { type: 'url', value: cur && cur.preset !== 'openai' ? cur.base_url : 'http://127.0.0.1:11434/v1', maxlength: '256', spellcheck: 'false' });
      var model = el('input', { type: 'text', value: cur ? cur.model : 'gpt-6-luna', maxlength: '128', spellcheck: 'false' });
      var useKey = el('input', { type: 'checkbox' }); useKey.checked = !!(cur && cur.uses_key && cur.preset === 'local');
      var pr = (cur && cur.price) || {};
      var cur$ = el('input', { type: 'text', value: pr.currency || 'USD', maxlength: '3' });
      var pin = el('input', { type: 'number', step: 'any', min: '0', value: String(pr.input_per_mtok || 0) });
      var pout = el('input', { type: 'number', step: 'any', min: '0', value: String(pr.output_per_mtok || 0) });
      var effort = el('select', null, [''].concat(r.body.reasoning_efforts || []).map(function (o) { var x = el('option', { value: o, text: o ? t('ai.effort.' + o) : t('ai.effort.default') }); if (((cur && cur.reasoning_effort) || (cur ? '' : 'low')) === o) x.selected = true; return x; }));
      var bgc = (cur && cur.budget) || {};
      var capD = el('input', { type: 'number', step: 'any', min: '0', value: String(bgc.money_per_day || 0) });
      var capW = el('input', { type: 'number', step: 'any', min: '0', value: String(bgc.money_per_week || 0) });
      var capM = el('input', { type: 'number', step: 'any', min: '0', value: String(bgc.money_per_month || 0) });
      var lang = el('select', null, ['pt-BR', 'en', 'es'].map(function (o) { var x = el('option', { value: o, text: o }); if ((cur && cur.language) === o) x.selected = true; return x; }));
      var baseBox = field(t('ai.base'), base, t('ai.base.note'));
      var keyBox = el('label', { 'class': 'fl' }, useKey, ' ', t('ai.usekey'));
      function toggle() { baseBox.hidden = preset.value === 'openai'; keyBox.hidden = preset.value !== 'local'; }
      preset.addEventListener('change', function () { if (preset.value === 'openai' && !model.value) model.value = 'gpt-6-luna'; toggle(); }); toggle();
      var frows = feats.map(function (k) {
        var c = (cur && cur.features && cur.features[k]) || {};
        var en = el('input', { type: 'checkbox' }); en.checked = !!c.enabled;
        var data = el('select', null, ['shape', 'redacted'].map(function (o) { var x = el('option', { value: o, text: t('ai.data.' + o) }); if ((c.data || 'shape') === o) x.selected = true; return x; }));
        if (k === 'vpatch') { data.value = 'redacted'; data.disabled = true; }
        var tok = el('input', { type: 'number', min: '0', step: '1000', value: String(c.tokens_per_day != null ? c.tokens_per_day : 100000) });
        var money = el('input', { type: 'number', min: '0', step: 'any', value: String(c.money_per_month || 0) });
        return { k: k, en: en, data: data, tok: tok, money: money,
          tr: el('tr', null, el('td', null, el('label', null, en, ' ', t('ai.f.' + k))), el('td', { 'class': 'note', text: t('ai.fd.' + k) }), el('td', null, data), el('td', null, tok), el('td', null, money)) };
      });
      var prep = el('button', { type: 'button', 'class': 'btn pri', text: t('ai.prepare') });
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ai.choose') }),
        el('p', { 'class': 'note', text: t('ai.safety') }),
        el('div', { 'class': 'grid2' }, field(t('ai.preset'), preset, t('ai.preset.note')), field(t('ai.model'), model, t('ai.model.note')), baseBox, keyBox),
        el('div', { 'class': 'grid2' }, field(t('ai.effort'), effort, t('ai.effort.note')), field(t('ai.lang'), lang)),
        el('div', { 'class': 'grid2' }, field(t('ai.currency'), cur$), field(t('ai.pin'), pin), field(t('ai.pout'), pout)),
        el('h3', { text: t('ai.caps') }), el('p', { 'class': 'note', text: t('ai.caps.note') }),
        el('div', { 'class': 'grid2' }, field(t('ai.cap.day'), capD), field(t('ai.cap.week'), capW), field(t('ai.cap.month'), capM)),
        el('table', null, el('thead', null, el('tr', null, el('th', { text: t('ai.col.feature') }), el('th', { text: t('ai.col.what') }), el('th', { text: t('ai.col.data') }), el('th', { text: t('ai.col.tday') }), el('th', { text: t('ai.col.mmonth') }))), el('tbody', null, frows.map(function (f) { return f.tr; })))));
      body.appendChild(el('div', { 'class': 'row' }, prep));
      prep.addEventListener('click', function () {
        var req = { preset: preset.value, model: model.value.trim(), language: lang.value, reasoning_effort: effort.value,
          money_per_day: parseFloat(capD.value) || 0, money_per_week: parseFloat(capW.value) || 0, money_per_month: parseFloat(capM.value) || 0, currency: cur$.value.trim(), input_per_mtok: parseFloat(pin.value) || 0, output_per_mtok: parseFloat(pout.value) || 0, features: {} };
        if (preset.value !== 'openai') req.base_url = base.value.trim();
        if (preset.value === 'local') req.uses_key = useKey.checked;
        frows.forEach(function (f) { req.features[f.k] = { enabled: f.en.checked, data: f.data.value, tokens_per_day: parseInt(f.tok.value, 10) || 0, money_per_month: parseFloat(f.money.value) || 0 }; });
        api('/api/advisor/preview', req).then(function (x) {
          clear(out);
          if (x.status !== 200) { msg.className = 'msg err'; msg.textContent = t('ai.invalid'); return; }
          msg.className = 'msg ok'; msg.textContent = t('ai.ready');
          var box = el('div', { 'class': 'box' }, el('h3', { text: t('ai.files') }));
          (x.body.warnings || []).forEach(function (w) { box.appendChild(el('p', { 'class': 'msg warn', text: t('ai.warn.' + w) })); });
          var n = 1;
          if (x.body.key_command) {
            box.appendChild(el('p', null, t('ai.step.key', { n: n++ })));
            box.appendChild(el('pre', { 'class': 'cmd', text: x.body.key_command }));
          }
          box.appendChild(el('p', null, t('ai.step.apply', { n: n++ })));
          box.appendChild(el('div', { 'class': 'row' }, el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([x.body.advisor_file], { type: 'application/json' })), download: 'advisor.json', text: t('ai.download') })));
          box.appendChild(el('pre', { 'class': 'cmd', text: x.body.apply_command }));
          box.appendChild(el('p', null, t('ai.step.run', { n: n++ })));
          box.appendChild(el('pre', { 'class': 'cmd', text: x.body.run_command }));
          box.appendChild(el('details', null, el('summary', null, el('code', { text: 'advisor.json' })), el('pre', { 'class': 'cmd', text: x.body.advisor_file })));
          out.appendChild(box);
        });
      });
    });
  }

  // ---- protections: edit route modes and requirements, preview loosenings, hand over the policy to sign ----
  var REQUIRES = ['dbsc-or-dpop', 'dpop', 'dpop+device', 'dpop+device+mtls', 'dbsc'];
  function protectionsView() {
    var root = el('div', null, el('h2', { text: t('pr.title') }), el('span', { 'class': 'sub', text: t('pr.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    api('/api/policy').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured || r.body.error) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: r.body.error ? t('pr.unreadable') : t('pr.noconfig') }))); return; }
      var pol = JSON.parse(JSON.stringify(r.body.policy || { antiDowngrade: true, routes: [] }));
      var orig = JSON.stringify(pol);
      body.appendChild(el('p', { 'class': 'note', text: r.body.source === 'bundle' ? t('pr.src.bundle', { v: r.body.version }) : t('pr.src.config') }));
      var tb = el('tbody');
      (pol.routes || []).forEach(function (rt) {
        var mode = el('select', null, ['enforce', 'monitor', 'off'].map(function (m) { var o = el('option', { value: m, text: m }); if ((rt.mode || 'enforce') === m) o.selected = true; return o; }));
        var req = el('select', null, REQUIRES.map(function (q) { var o = el('option', { value: q, text: q }); if ((rt.require || 'dpop') === q) o.selected = true; return o; }));
        var owner = el('input', { type: 'text', value: rt.owner || '', placeholder: t('pr.owner'), spellcheck: 'false' });
        var days = el('input', { type: 'number', value: '', min: '1', max: '30', placeholder: '7' });
        function sync() {
          rt.require = req.value;
          if (mode.value === 'enforce') { delete rt.mode; delete rt.owner; delete rt.setAt; delete rt.expiresAt; owner.disabled = days.disabled = true; }
          else {
            owner.disabled = days.disabled = false;
            rt.mode = mode.value; rt.owner = owner.value.trim();
            var d = Math.min(30, Math.max(1, parseInt(days.value || '7', 10)));
            var now = new Date(); now.setUTCMilliseconds(0);
            rt.setAt = rt.setAt || now.toISOString().replace('.000Z', 'Z');
            rt.expiresAt = new Date(Date.parse(rt.setAt) + d * 86400000).toISOString().replace('.000Z', 'Z');
          }
        }
        [mode, req, owner, days].forEach(function (i) { i.addEventListener('change', sync); });
        if ((rt.mode || 'enforce') === 'enforce') owner.disabled = days.disabled = true;
        tb.appendChild(el('tr', null, el('td', null, el('code', { text: rt.id })), el('td', null, el('code', { text: rt.match })), el('td', null, req), el('td', null, mode), el('td', null, owner), el('td', null, days)));
      });
      body.appendChild(el('div', { 'class': 'tbl' }, el('table', null, el('thead', null, el('tr', null,
        [t('rt.route'), t('rt.match'), t('rt.require'), t('rt.mode'), t('pr.owner'), t('pr.days')].map(function (x) { return el('th', { text: x }); }))), tb)));
      var prev = el('button', { type: 'button', 'class': 'btn pri', text: t('pr.preview') });
      body.appendChild(el('div', { 'class': 'row' }, prev));
      prev.addEventListener('click', function () { preparePolicy(pol, orig, msg, out); });
    });
  }
  // preparePolicy checks a policy change with the control plane's rules and hands over the file and the sign commands.
  function preparePolicy(pol, orig, msg, out) {
    if (JSON.stringify(pol) === orig) { msg.className = 'msg info'; msg.textContent = t('pr.nochange'); clear(out); return; }
    api('/api/policy/preview', { policy: pol }).then(function (x) {
      clear(out);
      if (x.status !== 200) { msg.className = 'msg err'; msg.textContent = t('pr.invalid'); return; }
      msg.className = 'msg ' + (x.body.second_signature ? 'err' : 'ok');
      msg.textContent = x.body.second_signature ? t('pr.loosens') : t('pr.tightens');
      var file = new Blob([x.body.policy_text + '\n'], { type: 'application/json' });
      var dl = el('a', { 'class': 'btn', href: URL.createObjectURL(file), download: 'policy.json', text: t('pr.download') });
      var cmd = 'possessio sync sign --key <control-plane.jwk> --org <org> --version <N+1> --policy policy.json --out bundle.json';
      out.appendChild(el('div', { 'class': 'box ' + (x.body.second_signature ? 'attackbox' : '') }, el('h3', { text: t('pr.result') }),
        (x.body.loosened || []).length ? el('ul', null, x.body.loosened.map(function (l) { return el('li', null, el('code', { text: l })); })) : el('p', { text: t('pr.noloosen') }),
        el('div', { 'class': 'row' }, dl), el('p', null, t('attack.s1')), el('pre', { 'class': 'cmd', text: cmd }),
        x.body.second_signature ? el('p', null, t('attack.s1b')) : null,
        x.body.second_signature ? el('pre', { 'class': 'cmd', text: 'possessio sync sign --bundle bundle.json --second-signer <local.jwk> --out bundle-2.json' }) : null,
        el('p', { 'class': 'note', text: (state.posture && state.posture.posture === 'paranoia') ? t('pr.attacknote') : t('attack.s2') })));
    });
  }

  // ---- devices, passkeys and accounts (BK-O59, BK-O67): what the gate's audit trail shows, and time-limited grants ----
  // The list comes from the gate trail in pseudonyms only. A grant is a change of the signed policy
  // (policy.reonboard.grants): adding or widening one loosens and needs the second signature; removing one tightens.
  function accountsView() {
    var root = el('div', null, el('h2', { text: t('screen.accounts') }), el('span', { 'class': 'sub', text: t('ac.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    Promise.all([api('/api/policy'), api('/api/reonboard/devices')]).then(function (rs) {
      var r = rs[0], d = rs[1];
      if (r.status === 401 || d.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured || r.body.error) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: r.body.error ? t('pr.unreadable') : t('pr.noconfig') }))); return; }
      var pol = JSON.parse(JSON.stringify(r.body.policy || { antiDowngrade: true, routes: [] }));
      var orig = JSON.stringify(pol);
      pol.reonboard = pol.reonboard || {};
      var grants = pol.reonboard.grants = (pol.reonboard.grants || []).slice();
      var gbox = el('div', { 'class': 'box' });
      function drawGrants() {
        clear(gbox).appendChild(el('h3', { text: t('ac.grants') }));
        if (!grants.length) { gbox.appendChild(el('p', { 'class': 'note', text: t('ac.nogrants') })); return; }
        gbox.appendChild(el('ul', null, grants.map(function (g, i) {
          var rm = el('button', { type: 'button', 'class': 'btn', text: t('ac.remove') });
          rm.addEventListener('click', function () { grants.splice(i, 1); drawGrants(); });
          return el('li', null, el('code', { text: g.id }), ' ', t(g.role === 'operator' ? 'ac.operator' : 'ac.accounts', { n: g.accounts || 0 }), ' · ',
            g.passkey ? el('code', { text: g.passkey.slice(0, 18) + '…' }) : '', ' ', g.device ? el('code', { text: g.device.slice(0, 18) + '…' }) : '',
            ' · ', t('ac.until', { d: (g.until || '').slice(0, 10) }), ' ', rm);
        })));
      }
      drawGrants();
      body.appendChild(gbox);
      var re = /^[a-z]{1,16}:[A-Za-z0-9_-]{43}$/;
      var fPk = el('input', { type: 'text', spellcheck: 'false', placeholder: 'cred:…' });
      var fDev = el('input', { type: 'text', spellcheck: 'false', placeholder: 'dev:…' });
      var fN = el('input', { type: 'number', min: '1', max: '20', value: '1' });
      var fDays = el('input', { type: 'number', min: '1', max: '90', value: '7' });
      var fOp = el('input', { type: 'checkbox' });
      var add = el('button', { type: 'button', 'class': 'btn', text: t('ac.add') });
      add.addEventListener('click', function () {
        var pk = fPk.value.trim(), dev = fDev.value.trim();
        if ((!pk && !dev) || (pk && !re.test(pk)) || (dev && !re.test(dev))) { msg.className = 'msg err'; msg.textContent = t('ac.badsubject'); return; }
        var days = Math.min(90, Math.max(1, parseInt(fDays.value, 10) || 7));
        var now = new Date(); now.setUTCMilliseconds(0);
        var g = { id: 'g-' + now.getTime().toString(36), createdAt: now.toISOString().replace('.000Z', 'Z'),
          until: new Date(now.getTime() + days * 86400000).toISOString().replace('.000Z', 'Z') };
        if (pk) g.passkey = pk;
        if (dev) g.device = dev;
        if (fOp.checked) g.role = 'operator'; else g.accounts = Math.min(20, Math.max(1, parseInt(fN.value, 10) || 1));
        grants.push(g); drawGrants(); msg.className = 'msg info'; msg.textContent = t('ac.added');
      });
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ac.new') }),
        el('div', { 'class': 'form' }, el('label', { 'class': 'fl' }, t('ac.passkey'), fPk), el('label', { 'class': 'fl' }, t('ac.device'), fDev),
          el('label', { 'class': 'fl' }, t('ac.n'), fN), el('label', { 'class': 'fl' }, t('ac.days'), fDays),
          el('label', { 'class': 'fl' }, fOp, ' ', t('ac.op'))),
        el('ul', null, ['ac.e1', 'ac.e2', 'ac.e3'].map(function (k) { return el('li', { text: t(k) }); })), el('div', { 'class': 'row' }, add)));
      var list = el('div', { 'class': 'box' }, el('h3', { text: t('ac.seen') }));
      if (d.status !== 200 || !d.body.configured) list.appendChild(el('p', { 'class': 'note', text: t('ac.notrail') }));
      else if (!(d.body.passkeys || []).length) list.appendChild(el('p', { 'class': 'note', text: t('ac.none') }));
      else {
        if (d.body.broken) list.appendChild(el('p', { 'class': 'msg err', text: t('ac.broken') }));
        list.appendChild(el('ul', null, d.body.passkeys.map(function (p) {
          var use = el('button', { type: 'button', 'class': 'btn', text: t('ac.grantthis') });
          use.addEventListener('click', function () { fPk.value = p.passkey; fPk.focus(); });
          var accts = Object.keys(p.accounts || {});
          return el('li', null, el('code', { text: p.passkey.slice(0, 22) + '…' }), ' · ', t('ac.devices', { n: p.devices.length }), ' · ',
            t('ac.accts', { n: accts.length }), p.refused ? ' · ' + t('ac.refused', { n: p.refused }) : '', ' ', use,
            el('ul', null, accts.map(function (a) { var how = p.accounts[a]; return el('li', null, el('code', { text: a.slice(0, 22) + '…' }), how ? ' (' + (how === 'code' ? t('ac.bycode') : t('ac.bygrant', { g: how })) + ')' : ''); }).concat(
              p.devices.map(function (x) { return el('li', null, t('ac.dev'), ' ', el('code', { text: x.slice(0, 22) + '…' })); }))));
        })));
      }
      body.appendChild(list);
      var prev = el('button', { type: 'button', 'class': 'btn pri', text: t('pr.preview') });
      body.appendChild(el('div', { 'class': 'row' }, prev));
      prev.addEventListener('click', function () {
        if (!grants.length) delete pol.reonboard.grants;
        if (!Object.keys(pol.reonboard).length) delete pol.reonboard;
        preparePolicy(pol, orig, msg, out);
        pol.reonboard = pol.reonboard || {}; pol.reonboard.grants = grants;
      });
    });
  }

  // ---- posture and re-onboarding: who may use which account from which device (BK-O56..O58, BK-O64) ----
  // The settings travel in the signed bundle (policy.reonboard); the console prepares them like the protections.
  function postureView() {
    var root = el('div', null, el('h2', { text: t('screen.posture') }), el('span', { 'class': 'sub', text: t('ro.sub') }));
    var msg = el('p', { 'class': 'msg', role: 'status' });
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    var out = el('div');
    root.appendChild(msg); root.appendChild(body); root.appendChild(out);
    show(root);
    api('/api/policy').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      if (!r.body.configured || r.body.error) { body.appendChild(el('div', { 'class': 'box unavail' }, el('p', { text: r.body.error ? t('pr.unreadable') : t('pr.noconfig') }))); return; }
      var pol = JSON.parse(JSON.stringify(r.body.policy || { antiDowngrade: true, routes: [] }));
      var orig = JSON.stringify(pol);
      var ro = pol.reonboard || {};
      var p = (state.posture && state.posture.posture) || 'unknown';
      body.appendChild(el('div', { 'class': 'box' }, el('h3', null, t('post.label') + ': ', el('span', { 'class': 'st ' + (p === 'paranoia' ? 'bad' : p === 'normal' ? 'ok' : 'off'), text: t('post.' + p) })),
        el('p', { 'class': 'note', text: r.body.source === 'bundle' ? t('pr.src.bundle', { v: r.body.version }) : t('pr.src.config') }),
        el('p', null, el('a', { href: '#/attack', text: p === 'paranoia' ? t('attack.leave.title') : t('attack.title') }))));
      function select(values, cur, prefix) {
        return el('select', null, values.map(function (v) { var o = el('option', { value: v, text: t(prefix + v) }); if (cur === v) o.selected = true; return o; }));
      }
      var card = select(['one_to_one', 'one_to_many', 'many_to_many'], ro.cardinality || 'one_to_many', 'ro.card.');
      var lock = select(['off', 'under-attack', 'always'], ro.deviceLock || 'off', 'ro.lock.');
      var dbsc = select(['required', 'off'], ro.dbsc || 'required', 'ro.dbsc.');
      var bind = select(['passkey', 'device', 'both'], ro.binding || 'passkey', 'ro.bind.');
      var presume = el('input', { type: 'number', min: '30', max: '180', value: String(ro.presumeDays || ''), placeholder: '30' });
      var ack = el('input', { type: 'checkbox' });
      var mode = select(['enforce', 'monitor', 'off'], ro.mode || 'enforce', 'ro.mode.');
      var maxPk = el('input', { type: 'number', min: '1', max: '20', value: String(ro.maxPasskeysPerAccount || ''), placeholder: '5' });
      var maxAc = el('input', { type: 'number', min: '1', max: '20', value: String(ro.maxAccountsPerPasskey || ''), placeholder: '3' });
      function sync() {
        var next = { cardinality: card.value, deviceLock: lock.value, dbsc: dbsc.value, binding: bind.value, mode: mode.value };
        if (presume.value) next.presumeDays = Math.min(180, Math.max(30, parseInt(presume.value, 10)));
        if (ro.grants) next.grants = ro.grants;
        maxPk.disabled = card.value === 'one_to_one';
        maxAc.disabled = card.value !== 'many_to_many';
        if (!maxPk.disabled && maxPk.value) next.maxPasskeysPerAccount = Math.min(20, Math.max(1, parseInt(maxPk.value, 10)));
        if (!maxAc.disabled && maxAc.value) next.maxAccountsPerPasskey = Math.min(20, Math.max(1, parseInt(maxAc.value, 10)));
        if (next.cardinality === 'one_to_many' && next.deviceLock === 'off' && next.dbsc === 'required' && next.binding === 'passkey' && !next.presumeDays && next.mode === 'enforce' && !next.maxPasskeysPerAccount && !pol.reonboard) return;
        pol.reonboard = next;
      }
      [card, lock, dbsc, bind, presume, mode, maxPk, maxAc].forEach(function (i) { i.addEventListener('change', sync); });
      maxPk.disabled = card.value === 'one_to_one';
      maxAc.disabled = card.value !== 'many_to_many';
      body.appendChild(el('div', { 'class': 'box' }, el('h3', { text: t('ro.title') }),
        el('div', { 'class': 'form' },
          el('label', { 'class': 'fl' }, t('ro.dbsc'), dbsc),
          el('label', { 'class': 'fl' }, t('ro.lock'), lock), el('label', { 'class': 'fl' }, t('ro.bind'), bind),
          el('label', { 'class': 'fl' }, t('ro.presume'), presume), el('label', { 'class': 'fl' }, t('ro.card'), card),
          el('label', { 'class': 'fl' }, t('ro.maxpk'), maxPk), el('label', { 'class': 'fl' }, t('ro.maxac'), maxAc),
          el('label', { 'class': 'fl' }, t('ro.mode'), mode)),
        el('ul', null, ['ro.e0', 'ro.e1', 'ro.e5', 'ro.e2', 'ro.e3', 'ro.e4'].map(function (k) { return el('li', { text: t(k) }); }))));
      // BK-O68: quem liga a regra para valer sob ataque precisa ler e confirmar a presunção dos 30 dias
      var ackBox = el('div', { 'class': 'box attackbox' }, el('h3', { text: t('ro.presume.title') }), el('p', { text: t('ro.presume.text') }),
        el('label', { 'class': 'fl' }, ack, ' ', t('ro.presume.ack')));
      body.appendChild(ackBox);
      var prev = el('button', { type: 'button', 'class': 'btn pri', text: t('pr.preview') });
      function gate() { var on = lock.value !== 'off'; ackBox.hidden = !on; prev.disabled = on && !ack.checked; }
      [lock, ack].forEach(function (i) { i.addEventListener('change', gate); });
      gate();
      body.appendChild(el('div', { 'class': 'row' }, prev));
      prev.addEventListener('click', function () { gate(); if (prev.disabled) return; sync(); preparePolicy(pol, orig, msg, out); });
    });
  }

  // ---- signing keys (S-0045): virtual KMS risk, fixed banner, migration wizard ----
  // The banner stays on every screen while any key lives in software; it comes from /api/session.
  function loadBanner() {
    api('/api/session').then(function (r) {
      var ca = $('caBanner'), days = r.status === 200 ? r.body.internal_ca_days : undefined;
      ca.hidden = days === undefined;
      clear(ca);
      if (!ca.hidden) ca.appendChild(el('span', null, el('b', { text: t('ca.banner', { n: days }) }), ' ', t('ca.banner.body'), ' ',
        el('code', { text: 'sudo /opt/possessio/current/deploy/container/certs.sh rotate-ca --yes' })));
      var b = $('riskBanner'), bb = $('backupBanner'), h = r.status === 200 ? r.body.backup : '';
      bb.hidden = !h || h === 'ok';
      if (!bb.hidden) clear(bb).appendChild(el('span', null, el('b', { text: t('bkp.banner') }), ' ', t('bkp.h.' + h), ' ', el('a', { href: '#/backup', text: t('bkp.banner.link') })));
      if (r.status !== 200 || !r.body.software_keys) { b.hidden = true; return; }
      clear(b).appendChild(el('span', null, el('b', { text: t('keys.banner') }), ' ',
        r.body.software_keys_valid ? t('keys.banner.body') : t('keys.banner.invalid'), ' ',
        el('a', { href: '#/keys', text: t('keys.banner.link') })));
      b.hidden = false;
    });
  }
  function download(name, text) {
    return el('a', { 'class': 'btn', href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: name, text: t('keys.download') });
  }
  function keysView() {
    var root = el('div', null, el('h2', { text: t('screen.keys') }), el('span', { 'class': 'sub', text: t('keys.sub') }));
    var body = el('div', null, el('p', { 'class': 'loading', text: t('loading') }));
    root.appendChild(body);
    show(root);
    api('/api/keys').then(function (r) {
      if (r.status === 401) { state.op = null; return route(); }
      clear(body);
      var st = r.body.state || {};
      // 1. where the keys are now
      var now = el('div', { 'class': 'box ' + (st.software ? 'attackbox' : '') }, el('h3', { text: t('keys.now') }));
      if (!st.configured) now.appendChild(el('p', { 'class': 'note', text: t('keys.noconfig') }));
      else if (!st.software) now.appendChild(el('p', { text: t('keys.none') }));
      else {
        var a = st.acceptance;
        now.appendChild(el('p', null, el('b', { text: t('keys.insoftware') })));
        if (a) now.appendChild(el('dl', { 'class': 'kv' },
          el('dt', { text: t('keys.by') }), el('dd', { text: a.accepted_by }),
          el('dt', { text: t('keys.at') }), el('dd', { text: when(a.accepted_at) }),
          el('dt', { text: t('keys.via') }), el('dd', { text: t('keys.via.' + a.via) }),
          el('dt', { text: t('keys.backend') }), el('dd', { text: t('keys.backend.' + a.backend) }),
          el('dt', { text: t('keys.purposes') }), el('dd', { text: a.purposes.map(function (p) { return t('keys.p.' + p); }).join(', ') })));
        if (st.problem) now.appendChild(el('p', { 'class': 'msg err', text: t('keys.problem.' + st.problem) }));
        (st.keys || []).forEach(function (k) { now.appendChild(el('p', { 'class': 'note' }, t('keys.p.' + k.purpose) + ' · kid ', el('code', { text: k.kid }), ' · ' + when(k.created))); });
      }
      body.appendChild(now);
      // 2. choose the virtual KMS: full risk, agreement, recorded who and when
      var choose = el('div', { 'class': 'box' }, el('h3', { text: t('keys.choose') }));
      var risk = el('div', { 'class': 'risk-box', role: 'alert' }, el('h4', { text: r.body.risk_title }), el('p', { 'class': 'risk-text', text: r.body.risk_text }),
        lang === 'pt-BR' ? null : el('p', { 'class': 'note', text: t('keys.risk.lang') }));
      choose.appendChild(risk);
      var boxes = (r.body.purposes || []).map(function (p) {
        var c = el('input', { type: 'checkbox', value: p });
        return el('label', { 'class': 'chk' }, c, ' ' + t('keys.p.' + p));
      });
      choose.appendChild(el('fieldset', null, el('legend', { text: t('keys.which') }), boxes));
      var backend = el('select', null, ['softkms', 'vault-local'].map(function (b) { return el('option', { value: b, text: t('keys.backend.' + b) }); }));
      choose.appendChild(el('label', null, t('keys.backend') + ' ', backend));
      var agree = el('input', { type: 'checkbox', id: 'riskAgree' });
      choose.appendChild(el('label', { 'class': 'chk agree', 'for': 'riskAgree' }, agree, ' ', el('b', { text: t('keys.agree') })));
      var go = el('button', { type: 'button', 'class': 'btn danger', disabled: 'disabled', text: t('keys.record') });
      var msg = el('p', { 'class': 'msg', role: 'status' });
      var out = el('div');
      agree.addEventListener('change', function () { go.disabled = !agree.checked || state.role !== 'admin'; });
      if (state.role !== 'admin') choose.appendChild(el('p', { 'class': 'note', text: t('keys.adminonly') }));
      go.addEventListener('click', function () {
        var ps = boxes.map(function (l) { return l.firstChild; }).filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
        if (!ps.length) { msg.className = 'msg err'; msg.textContent = t('keys.pick'); return; }
        if (!window.confirm(t('keys.confirm'))) return;
        api('/api/keys/accept', { accepted: agree.checked, risk_sha256: r.body.risk_sha256, purposes: ps, backend: backend.value }).then(function (x) {
          clear(out);
          if (x.status !== 200) { msg.className = 'msg err'; msg.textContent = t('keys.err.' + (x.body.error || 'invalid')); return; }
          msg.className = 'msg ok'; msg.textContent = t('keys.recorded', { who: x.body.accepted_by, at: when(x.body.accepted_at) });
          var script = '#!/bin/sh\n# ' + t('keys.script.head') + '\nset -eu\n' + x.body.commands.join('\n') + '\n';
          out.appendChild(el('div', null, el('p', { text: t('keys.apply') }), el('pre', { 'class': 'cmd', text: x.body.commands.join('\n') }),
            el('div', { 'class': 'row' }, download('possessio-kms-virtual.sh', script))));
          loadBanner();
        });
      });
      choose.appendChild(el('div', { 'class': 'row' }, go)); choose.appendChild(msg); choose.appendChild(out);
      body.appendChild(choose);
      // 3. migration wizard, one per provider
      var mig = el('div', { 'class': 'box' }, el('h3', { text: t('keys.migrate') }), el('p', { 'class': 'note', text: t('keys.honest') }));
      var tabs = el('div', { 'class': 'row tabs', role: 'tablist' });
      var pane = el('div');
      (r.body.providers || []).forEach(function (p, i) {
        var b = el('button', { type: 'button', 'class': 'btn ktab', role: 'tab', text: p.label });
        b.addEventListener('click', function () {
          tabs.querySelectorAll('button').forEach(function (x) { x.setAttribute('aria-selected', x === b ? 'true' : 'false'); });
          wizard(p, clear(pane), r.body.purposes || []);
        });
        tabs.appendChild(b);
        if (i === 0) setTimeout(function () { b.click(); }, 0);
      });
      mig.appendChild(tabs); mig.appendChild(pane);
      body.appendChild(mig);
    });
  }
  function wizard(p, pane, purposes) {
    var tier = el('select', null, p.tiers.map(function (x) { var o = el('option', { value: x, text: t('keys.tier.' + x) }); if (x === 'hsm') o.selected = true; return o; }));
    var purpose = el('select', null, purposes.map(function (x) { return el('option', { value: x, text: t('keys.p.' + x) }); }));
    var inputs = {};
    var form = el('div', { 'class': 'grid2' }, el('label', null, t('keys.tier') + ' ', tier), el('label', null, t('keys.purpose') + ' ', purpose));
    (p.params || []).forEach(function (n) {
      inputs[n] = el('input', { type: 'text', spellcheck: 'false', maxlength: '256', placeholder: n });
      form.appendChild(el('label', null, n + ' ', inputs[n]));
    });
    var go = el('button', { type: 'button', 'class': 'btn pri', text: t('keys.plan') });
    var out = el('div');
    pane.appendChild(form); pane.appendChild(el('div', { 'class': 'row' }, go)); pane.appendChild(out);
    go.addEventListener('click', function () {
      var params = {};
      Object.keys(inputs).forEach(function (k) { if (inputs[k].value.trim()) params[k] = inputs[k].value.trim(); });
      api('/api/keys/plan', { provider: p.id, tier: tier.value, purpose: purpose.value, params: params }).then(function (x) {
        clear(out);
        if (x.status !== 200) { out.appendChild(el('p', { 'class': 'msg err', text: t('keys.err.invalid') })); return; }
        var pl = x.body.plan;
        if (!pl.supported) out.appendChild(el('p', { 'class': 'msg err', text: t('keys.gap') }));
        (pl.limits || []).forEach(function (l) { out.appendChild(el('p', { 'class': 'msg info', text: l })); });
        out.appendChild(el('p', null, t('keys.newref') + ' ', el('code', { text: pl.spec })));
        out.appendChild(el('ol', { 'class': 'steps' }, pl.steps.map(function (s) {
          return el('li', null, el('b', { text: s.title }), ' ', el('span', { 'class': 'pill', text: t('keys.where.' + s.where) }),
            el('p', { text: s.text }), (s.commands || []).length ? el('pre', { 'class': 'cmd', text: s.commands.join('\n') }) : null);
        })));
        out.appendChild(el('div', { 'class': 'row' }, download(x.body.file, '#!/bin/sh\n# ' + t('keys.script.plan') + '\nexit 0 # ' + t('keys.script.stop') + '\n' + x.body.text)));
      });
    });
  }

  // ---- header actions ----
  $('logout').addEventListener('click', function () { api('/api/logout', {}).then(function () { state.op = null; route(); }); });
  $('invite').addEventListener('click', function () {
    var role = window.confirm(t('invite.asadmin')) ? 'admin' : 'approver';
    api('/api/enroll/invite', { role: role }).then(function (r) {
      if (r.status !== 200) return;
      var box = el('div', { 'class': 'box' }, el('p', { text: t('invite.done') + ' (' + t('role.' + r.body.role) + ')' }), el('code', { text: r.body.link }));
      $('main').insertBefore(box, $('main').firstChild);
    });
  });

  function boot() {
    var m = location.hash.match(/^#enroll=([A-Za-z0-9_-]{20,})$/);
    if (m) { state.enrollToken = m[1]; history.replaceState(null, '', location.pathname); } // o token sai da barra de endereço
    var sm = location.hash.match(/^#sso=(ok|linked|taken|unlinked|refused|expired|idp|slow_down)$/);
    if (sm) { state.ssoMsg = sm[1] === 'ok' ? null : sm[1]; history.replaceState(null, '', location.pathname + (/^(linked|taken)$/.test(sm[1]) ? '#/operators' : '')); }
    applyLang(); applyTheme();
    if (state.enrollToken) return route();
    api('/api/session').then(function (r) {
      if (r.status !== 200) { state.op = null; return route(); }
      state.op = r.body.operator; state.role = r.body.role;
      $('whoName').textContent = state.op; $('whoRole').textContent = t('role.' + state.role); $('who').hidden = false;
      $('invite').hidden = state.role !== 'admin';
      loadPosture(); loadBanner(); if (!state.ptimer) state.ptimer = setInterval(function () { loadPosture(); loadBanner(); }, 10000);
      state.setupPending = !!r.body.setup_pending;
      return api('/api/screens').then(function (s) {
        state.screens = s.body || [];
        if (state.setupPending && !/^#\/[a-z]/.test(location.hash)) location.hash = '#/setup'; // primeira entrada do admin: o assistente abre sozinho
        route();
      });
    });
  }
  window.addEventListener('hashchange', function () { if (!/^#(enroll|sso)=/.test(location.hash)) route(); else boot(); });
  boot();
})();
