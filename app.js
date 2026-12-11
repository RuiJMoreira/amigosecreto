'use strict';
/* Amigo Secreto — AGPL-3.0. Sem servidor: GitHub Pages + relays Nostr + cifra no browser. */
const RELAYS = ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net', 'wss://offchain.pub'];
const KIND = 30078, MIN = 3, PIN_LEN = 8, ITER = 600000, MAX_NAME = 60, COOKIE_AGE = 400 * 86400; // 400 dias: o máximo que os browsers aceitam
const RELAY_ERR = 'Não foi possível gravar nos relays. Tenta novamente.';
const enc = new TextEncoder(), dec = new TextDecoder();

/* ---------- utilitários ---------- */
const hex = u => [...u].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g), b => parseInt(b, 16));
const b64 = u => btoa(String.fromCharCode(...u));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const isHex = (s, n) => typeof s === 'string' && s.length === n && /^[0-9a-f]+$/.test(s);
const isB64 = (s, n) => { try { return typeof s === 'string' && unb64(s).length === n; } catch { return false; } };

const slug = s => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\W+/g, '-').toLowerCase() || 'evento';
const fmt = p => p.replace(/(\d{4})(?=\d)/, '$1 ');

/* ---------- cripto ---------- */
function rnd(m) { const u = new Uint32Array(1), lim = 2 ** 32 - (2 ** 32 % m); do crypto.getRandomValues(u); while (u[0] >= lim); return u[0] % m; }
const newPin = () => Array.from({ length: PIN_LEN }, () => rnd(10)).join('');
const seal = (text, toPk, secret) => { const n = nacl.randomBytes(24); return { n: b64(n), c: b64(nacl.box(enc.encode(text), n, toPk, secret)) }; };
const open = (o, fromPk, secret) => { const m = nacl.box.open(unb64(o.c), unb64(o.n), fromPk, secret); return m && dec.decode(m); };

// PIN + salt -> par de chaves X25519. A pública vai para os relays; a privada nunca sai do browser.
async function kpFromPin(pin, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
  const seed = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, k, 256));
  return nacl.box.keyPair.fromSecretKey(seed);
}
// Sattolo: ciclo único, ninguém tira a si próprio. A chave efémera morre no fim desta função,
// por isso depois de publicado nem o admin consegue decifrar o resultado.
function makeDraw(regs) {
  const n = regs.length, p = [...Array(n).keys()], eph = nacl.box.keyPair(), res = {};
  for (let i = n - 1; i > 0; i--) { const j = rnd(i); [p[i], p[j]] = [p[j], p[i]]; }
  regs.forEach((g, i) => { res[g.pk] = seal(regs[p[i]].n, unb64(g.pk), eph.secretKey); });
  return { ek: b64(eph.publicKey), res };
}
async function reveal(D, reg, pin) {
  const kp = await kpFromPin(pin, unb64(reg.s)), r = D.draw.res[reg.pk];
  return b64(kp.publicKey) === reg.pk && r ? open(r, unb64(D.draw.ek), kp.secretKey) : null;
}

/* ---------- relays Nostr (WebSocket direto) ---------- */
// Envia uma mensagem a um relay e processa as respostas até onMsg devolver true (ou expirar).
const talk = (url, frame, onMsg, ms) => new Promise(done => {
  const w = new WebSocket(url), t = setTimeout(() => w.close(), ms);
  w.onopen = () => w.send(JSON.stringify(frame));
  w.onmessage = m => { try { if (onMsg(JSON.parse(m.data))) w.close(); } catch { } };
  w.onclose = w.onerror = () => { clearTimeout(t); done(); };
});
async function publish(ev) {
  let ok = 0;
  await Promise.all(RELAYS.map(url => talk(url, ['EVENT', ev], d => {
    if (d[0] !== 'OK' || d[1] !== ev.id) return false;
    if (d[2]) ok++;
    return true;
  }, 8000)));
  return ok;
}
async function query(filter) {
  const evs = new Map();
  await Promise.all(RELAYS.map(url => talk(url, ['REQ', 'a', filter], d => {
    if (d[0] === 'EVENT' && d[2]?.id) evs.set(d[2].id, d[2]);
    return d[0] === 'EOSE';
  }, 6000)));
  return [...evs.values()];
}

/* ---------- protocolo ---------- */
const tag = id => 'amg:' + id;
const mk = (sk, content, id, d) => NostrTools.finalizeEvent(
  { kind: KIND, created_at: Math.floor(Date.now() / 1000), tags: [['t', tag(id)], ['d', id + ':' + d]], content: JSON.stringify(content) }, sk);
const validReg = c => typeof c.n === 'string' && c.n.length > 0 && c.n.length <= MAX_NAME && isB64(c.pk, 32) && isB64(c.s, 16);
const cmp = (a, b) => a.at - b.at || (a.eid < b.eid ? -1 : 1);
const first = (cur, x) => !cur || cmp(x, cur) < 0 ? x : cur;

// Só valem "meta" e "draw" assinados pelo admin (chave do link de convite); vence sempre o mais antigo.
// Inscrições inválidas ou com chave repetida são ignoradas (não deixam rebentar o sorteio).
function parseEvents(evs, id, pk) {
  const out = { meta: null, draw: null }, regs = new Map();
  for (const e of evs) {
    if (!e.tags?.some(t => t[0] === 't' && t[1] === tag(id)) || !NostrTools.verifyEvent(e)) continue;
    let c; try { c = JSON.parse(e.content) ?? {}; } catch { continue; }
    const x = { ...c, at: e.created_at, eid: e.id }, admin = e.pubkey === pk;
    if (c.k === 'meta' && admin) out.meta = first(out.meta, x);
    else if (c.k === 'draw' && admin) out.draw = first(out.draw, x);
    else if (c.k === 'reg' && validReg(c)) regs.set(c.pk, first(regs.get(c.pk), x));
  }
  out.regs = [...regs.values()].sort(cmp);
  return out;
}
const load = async (id, pk) => parseEvents(await query({ kinds: [KIND], '#t': [tag(id)], limit: 500 }), id, pk);

async function register(id, name) {
  const pin = newPin(), salt = nacl.randomBytes(16), pk = b64((await kpFromPin(pin, salt)).publicKey);
  const ev = mk(NostrTools.generateSecretKey(), { k: 'reg', n: name, pk, s: b64(salt) }, id, 'reg' + hex(nacl.randomBytes(8)));
  return (await publish(ev)) ? { pin, pk, name } : null;
}

/* ---------- cookies (PIN dos participantes e chave de admin, por evento) ---------- */
const jar = () => Object.fromEntries(document.cookie.split('; ').filter(Boolean).map(c => c.split('=')));
const saved = k => { try { return JSON.parse(decodeURIComponent(jar()[k])); } catch { return null; } };
const keep = (k, v, age = COOKIE_AGE) => {
  document.cookie = `${k}=${encodeURIComponent(JSON.stringify(v))};max-age=${age};path=${location.pathname.replace(/[^/]*$/, '')};samesite=strict${location.protocol === 'https:' ? ';secure' : ''}`;
};
const forget = k => keep(k, '', 0);

// Vários perfis por dispositivo (ex.: eu e a avó): cada um com o seu PIN, sem duplicar o mesmo participante.
const addProfile = (store, m) => store.me.some(x => x.pk === m.pk) ? false : (store.me.push(m), true);
function dropProfile(store, id, i) {
  store.me.splice(i, 1);
  store.me.length ? keep('amg_p_' + id, store) : forget('amg_p_' + id);
}

/* ---------- imagem para descarregar ---------- */
function saveImage(file, title, label, big, lines = []) {
  const W = 900, y0 = big ? 460 : 260, c = Object.assign(document.createElement('canvas'), { width: W, height: y0 + lines.length * 42 + 50 }), g = c.getContext('2d');
  g.fillStyle = '#eef2ec'; g.fillRect(0, 0, W, c.height);
  g.fillStyle = '#b3202f'; g.fillRect(0, 0, W, 22);
  g.textAlign = 'center';
  g.fillStyle = '#1f4d3a'; g.font = '600 52px Georgia, serif'; g.fillText(title, W / 2, 120, W - 100);
  g.fillStyle = '#1d2b24'; g.font = '30px system-ui, sans-serif'; g.fillText(label, W / 2, 185, W - 100);
  if (big) { g.setLineDash([14, 10]); g.strokeStyle = '#b3202f'; g.lineWidth = 4; g.strokeRect(80, 230, W - 160, 170); g.fillStyle = '#1f4d3a'; g.font = '600 110px Georgia, serif'; g.fillText(big, W / 2, 350, W - 200); }
  g.fillStyle = '#1d2b24'; g.font = '26px ui-monospace, monospace'; lines.forEach((l, i) => g.fillText(l, W / 2, y0 + i * 42));
  c.toBlob(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = file; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); });
}
const pinImage = (meta, m) => saveImage(`pin-${slug(m.name)}.png`, meta.name, `PIN de ${m.name}`, fmt(m.pin), ['Guarda esta imagem: é o que precisas', 'para revelar o teu amigo secreto.']);
const adminImage = (name, link) => saveImage(`admin-${slug(name)}.png`, name, 'Link de admin — não o partilhes', '', link.match(/.{1,44}/g));

/* ---------- interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const view = (t, h) => { $('app').innerHTML = `<h1>${esc(t)}</h1>${h}`; };
const code = s => `<code>${esc(s)}</code>`;
const fail = m => view('Ups', `<p class="err">${esc(m)}</p>`);
const link = (kind, key, id) => `${location.href.split('#')[0]}#${kind}=${key}&id=${id}`;

// Botões "Esquecer": pedem confirmação, removem o perfil deste dispositivo e redesenham a página.
function bindForget(store, id, redraw) {
  document.querySelectorAll('[data-f]').forEach(b => {
    b.onclick = () => {
      const i = +b.dataset.f;
      if (confirm(`Esquecer ${store.me[i].name} neste dispositivo? O PIN deixa de estar guardado aqui.`)) { dropProfile(store, id, i); redraw(); }
    };
  });
}

function home() {
  const events = Object.keys(jar()).map(k => [k, k.match(/^amg_([ap])_([0-9a-f]{16})$/), saved(k)]).filter(([, m, v]) => m && v);
  const rows = events.map(([, m, v], i) => `<li><a href="${esc(m[1] === 'a' ? link('admin', v.sk, m[2]) : link('join', v.a, m[2]))}">${esc(v.name)}</a> (${m[1] === 'a' ? 'admin' : 'participante'})<button class="alt" data-e="${i}">Esquecer</button></li>`).join('');
  view('Amigo Secreto 🎁', `<form id="f"><input id="name" placeholder="Nome do evento (ex: Natal 2026)" maxlength="${MAX_NAME}" required><button>Criar evento</button></form>${rows ? `<h2>Os teus eventos</h2><ul>${rows}</ul>` : ''}`);
  document.querySelectorAll('[data-e]').forEach(b => {
    b.onclick = () => {
      const [k, , v] = events[b.dataset.e];
      if (confirm(`Esquecer "${v.name}" neste dispositivo? Sem o link ou a imagem guardados, perde-se o acesso.`)) { forget(k); home(); }
    };
  });
  $('f').onsubmit = async e => {
    e.preventDefault();
    const name = $('name').value.trim(), sk = NostrTools.generateSecretKey(), id = hex(nacl.randomBytes(8)), skHex = hex(sk), pk = NostrTools.getPublicKey(sk);
    const n = await publish(mk(sk, { k: 'meta', name }, id, 'meta'));
    if (!n) return fail(RELAY_ERR);
    keep('amg_a_' + id, { sk: skHex, name });
    view('Evento criado', `<p>Envia este link à família:</p>${code(link('join', pk, id))}<p>Link de admin (só para ti; fica guardado neste dispositivo):</p>${code(link('admin', skHex, id))}<button id="dl">Descarregar link de admin (imagem)</button><p><small>Gravado em ${n} relays. Para participares, abre também o link de convite.</small></p>`);
    $('dl').onclick = () => adminImage(name, link('admin', skHex, id));
  };
}

async function admin(skHex, id) {
  const sk = unhex(skHex), pk = NostrTools.getPublicKey(sk), D = await load(id, pk);
  if (!D.meta) return fail('Evento não encontrado nos relays.');
  keep('amg_a_' + id, { sk: skHex, name: D.meta.name });
  view(D.meta.name, `<p>Link de convite:</p>${code(link('join', pk, id))}<p>${D.regs.length} inscritos:</p><ul>${D.regs.map(r => `<li>${esc(r.n)}</li>`).join('')}</ul>` + (D.draw
    ? '<p>✅ Sorteio fechado. Ninguém, nem tu, consegue ver quem tirou quem.</p>'
    : `<button id="go"${D.regs.length < MIN ? ' disabled' : ''}>Fechar sorteio</button><p><small>Mínimo ${MIN} pessoas. Não há volta atrás.</small></p>`)
    + '<button id="dl" class="alt">Descarregar link de admin (imagem)</button>');
  $('dl').onclick = () => adminImage(D.meta.name, link('admin', skHex, id));
  if (!D.draw) $('go').onclick = async e => {
    e.target.disabled = true;
    (await publish(mk(sk, { k: 'draw', ...makeDraw(D.regs) }, id, 'draw'))) ? admin(skHex, id) : fail(RELAY_ERR);
  };
}

function revealView(D, store, id, auto) {
  const list = D.regs.filter(r => D.draw.res[r.pk]), mine = store.me.filter(m => list.some(r => r.pk === m.pk));
  const item = (m, i) => `<li>${esc(m.name)}: <span id="r${i}"><button class="alt" data-r="${i}">Revelar</button></span><button class="alt" data-f="${store.me.indexOf(m)}">Esquecer</button></li>`;
  view(D.meta.name, '<p>O sorteio já foi feito.</p>'
    + (mine.length ? `<h2>Neste dispositivo</h2><ul>${mine.map(item).join('')}</ul>${mine.length > 1 ? '<button id="all">Revelar todos</button>' : ''}` : '')
    + `<h2>${mine.length ? 'Outra pessoa' : 'Revelar'}</h2><form id="f"><select id="who">${list.map((r, i) => `<option value="${i}">${esc(r.n)}</option>`).join('')}</select><input id="pin" inputmode="numeric" placeholder="PIN" required><button>Revelar</button></form><div id="msg"></div>`);
  const show = async i => {
    const el = $('r' + i); el.textContent = 'A verificar…';
    const t = await reveal(D, list.find(r => r.pk === mine[i].pk), mine[i].pin);
    el.innerHTML = t ? `🎄 <b>${esc(t)}</b>` : '<span class="err">PIN incorreto</span>';
  };
  document.querySelectorAll('[data-r]').forEach(b => { b.onclick = () => show(+b.dataset.r); });
  bindForget(store, id, () => revealView(D, store, id));
  if ($('all')) $('all').onclick = e => { e.target.disabled = true; mine.forEach((_, i) => show(i)); };
  $('f').onsubmit = async e => { // PIN certo = esta pessoa passa a fazer parte deste dispositivo
    e.preventDefault(); $('msg').textContent = 'A verificar…';
    const r = list[$('who').value], pin = $('pin').value.replace(/\D/g, '');
    if (!await reveal(D, r, pin)) { $('msg').innerHTML = '<p class="err">PIN incorreto.</p>'; return; }
    addProfile(store, { pin, pk: r.pk, name: r.n }); keep('amg_p_' + id, store);
    revealView(D, store, id, r.pk);
  };
  if (auto) document.querySelector(`[data-r="${mine.findIndex(m => m.pk === auto)}"]`)?.click();
}

function joinView(D, pk, id, store) {
  const more = store.me.length > 0;
  const rows = store.me.map((m, i) => `<li>${esc(m.name)}: <b>${fmt(m.pin)}</b><button class="alt" data-i="${i}">Imagem</button><button class="alt" data-f="${i}">Esquecer</button></li>`).join('');
  view(D.meta.name, `<form id="f"><input id="name" placeholder="${more ? 'Nome de mais alguém (ex.: a avó)' : 'O teu nome'}" maxlength="${MAX_NAME}" required><button>${more ? 'Registar outra pessoa' : 'Entrar no amigo secreto'}</button></form>`
    + (rows ? `<h2>Neste dispositivo</h2><ul>${rows}</ul><p><small>Podes registar aqui várias pessoas (por exemplo quem não tem telemóvel) e revelar os resultados de todas no mesmo sítio.</small></p>` : ''));
  document.querySelectorAll('[data-i]').forEach(b => { b.onclick = () => pinImage(D.meta, store.me[b.dataset.i]); });
  bindForget(store, id, () => joinView(D, pk, id, store));
  $('f').onsubmit = async e => {
    e.preventDefault();
    const b = e.target.querySelector('button'); b.disabled = true; b.textContent = 'A gerar a chave…';
    const me = await register(id, $('name').value.trim());
    if (!me) return fail(RELAY_ERR);
    addProfile(store, me); keep('amg_p_' + id, store);
    view('Registado!', `<p>Olá ${esc(me.name)}! Este é o PIN para revelar o amigo secreto quando o admin fechar o sorteio. Fica guardado neste dispositivo; descarrega a imagem como cópia.</p><span class="pin">${fmt(me.pin)}</span><button id="dl">Descarregar PIN (imagem)</button><button id="more" class="alt">Registar outra pessoa (ex.: a avó)</button>`);
    $('dl').onclick = () => pinImage(D.meta, me);
    $('more').onclick = () => joinView(D, pk, id, store);
  };
}

async function join(pk, id) {
  const D = await load(id, pk);
  if (!D.meta) return fail('Evento não encontrado nos relays.');
  const store = saved('amg_p_' + id) ?? { a: pk, name: D.meta.name, me: [] };
  D.draw ? revealView(D, store, id) : joinView(D, pk, id, store);
}

async function render() {
  const H = new URLSearchParams(location.hash.slice(1)), id = H.get('id');
  const [key, fn] = H.has('admin') ? ['admin', admin] : H.has('join') ? ['join', join] : [];
  if (!fn) return home();
  if (!isHex(id, 16) || !isHex(H.get(key), 64)) return fail('Link inválido.');
  $('app').innerHTML = '<p>A ligar aos relays…</p>';
  try { await fn(H.get(key), id); } catch { fail('Erro de rede ou link inválido.'); }
}

if (typeof module !== 'undefined') module.exports = { kpFromPin, makeDraw, reveal, parseEvents, mk, hex, b64, unb64, keep, saved, forget, addProfile, dropProfile };
else { addEventListener('hashchange', render); render(); }
