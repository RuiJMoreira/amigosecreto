'use strict'; // node test.js  (Node 18+, sem dependências: usa os ficheiros de vendor/)
const fs = require('fs'), path = require('path'), assert = require('assert'), nodeCrypto = require('crypto');
const V = f => path.join(__dirname, 'vendor', f);
for (const l of fs.readFileSync(V('SHA256SUMS'), 'utf8').trim().split('\n')) {
  const [h, f] = l.split(/\s+/);
  assert.strictEqual(nodeCrypto.createHash('sha256').update(fs.readFileSync(V(f))).digest('hex'), h, 'vendor alterado: ' + f);
}
global.nacl = require(V('tweetnacl.min.js'));
global.NostrTools = new Function(fs.readFileSync(V('nostr.bundle.js'), 'utf8') + ';return NostrTools;')();
if (!globalThis.crypto) globalThis.crypto = nodeCrypto.webcrypto;
const A = require('./app.js');

(async () => {
  // 1) Sorteio: tamanhos variados, sem repetições, sem auto-sorteio, ciclo único
  let draws = 0;
  for (const n of [3, 4, 5, 8]) for (let t = 0; t < 50; t++, draws++) {
    const kps = Array.from({ length: n }, () => nacl.box.keyPair());
    const regs = kps.map((k, i) => ({ n: 'P' + i, pk: A.b64(k.publicKey) }));
    const d = A.makeDraw(regs);
    const to = regs.map((r, i) => {
      const o = d.res[r.pk], m = nacl.box.open(A.unb64(o.c), A.unb64(o.n), A.unb64(d.ek), kps[i].secretKey);
      return +new TextDecoder().decode(m).slice(1);
    });
    assert.ok(to.every((j, i) => j !== i), 'auto-sorteio');
    assert.strictEqual(new Set(to).size, n, 'repetido');
    let at = 0, steps = 0; do { at = to[at]; steps++; } while (at !== 0);
    assert.strictEqual(steps, n, 'não é ciclo único');
  }
  // 2) Ponta a ponta com o KDF real: PIN certo revela, PIN errado não
  const names = ['Ana', 'Rui', 'Eva'], pins = ['11111111', '22222222', '33333333'], regs = [];
  for (let i = 0; i < 3; i++) {
    const salt = nacl.randomBytes(16), kp = await A.kpFromPin(pins[i], salt);
    regs.push({ n: names[i], pk: A.b64(kp.publicKey), s: A.b64(salt) });
  }
  const D = { draw: A.makeDraw(regs) }, got = [];
  for (let i = 0; i < 3; i++) got.push(await A.reveal(D, regs[i], pins[i]));
  assert.ok(got.every((g, i) => g && g !== names[i]) && new Set(got).size === 3);
  assert.strictEqual(await A.reveal(D, regs[0], '00000000'), null);
  // 3) Leitura dos relays: só conta o que é válido e do admin
  const ID = '0123456789abcdef', sk = NostrTools.generateSecretKey(), adminPk = NostrTools.getPublicKey(sk), other = NostrTools.generateSecretKey();
  const ev = (key, c, at, id = ID) => NostrTools.finalizeEvent({ kind: 30078, created_at: at, tags: [['t', 'amg:' + id], ['d', String(Math.random())]], content: JSON.stringify(c) }, key);
  const reg = (name, kp) => ({ k: 'reg', n: name, pk: A.b64(kp.publicKey), s: A.b64(nacl.randomBytes(16))});
  const k1 = nacl.box.keyPair(), k2 = nacl.box.keyPair();
  const bad = ev(other, reg('Zé', nacl.box.keyPair()), 9); bad.content = '{"k":"reg"}'; // adulterado
  const P = A.parseEvents([
    ev(sk, { k: 'meta', name: 'Natal'}, 1),
    ev(sk, { k: 'meta', name: 'Outro'}, 1, 'ffffffffffffffff'),        // outro evento
    ev(other, reg('Ana', k1), 10), ev(other, reg('Falsa', k1), 20),               // chave repetida: fica a 1.ª
    ev(other, reg('Rui', k2), 11), ev(other, { ...reg('Mau', k2), pk: 'curta' }, 12), // inválida
    ev(other, { k: 'draw', ek: 'forjado', res: {} }, 1),                          // não é do admin
    ev(sk, { k: 'draw', ek: 'a', res: {} }, 50), ev(sk, { k: 'draw', ek: 'b', res: {} }, 60), bad,
  ], ID, adminPk);
  assert.strictEqual(P.meta.name, 'Natal');
  assert.deepStrictEqual(P.regs.map(r => r.n), ['Ana', 'Rui']);
  assert.strictEqual(P.draw.ek, 'a');
  // 4) Cookies: ida e volta com acentos/símbolos, 400 dias, âmbito da pasta, só HTTPS
  const jarStub = {}, writes = [];
  global.location = { pathname: '/repo/index.html', protocol: 'https:' };
  global.document = { get cookie() { return Object.entries(jarStub).map(([k, v]) => `${k}=${v}`).join('; '); },
    set cookie(s) { writes.push(s); const [kv] = s.split(';'), i = kv.indexOf('='), k = kv.slice(0, i); /max-age=0(;|$)/.test(s) ? delete jarStub[k] : (jarStub[k] = kv.slice(i + 1)); } };
  A.keep('amg_p_x', { name: 'João "Zé" & Cª; =', me: [{ pin: '12345678' }] });
  assert.strictEqual(A.saved('amg_p_x').name, 'João "Zé" & Cª; =');
  assert.ok(/max-age=34560000/.test(writes[0]) && /path=\/repo\//.test(writes[0]) && /secure/.test(writes[0]) && /samesite=strict/.test(writes[0]));
  assert.strictEqual(A.saved('nada'), null);
  // 5) Vários perfis no mesmo dispositivo, sem duplicados
  const st = { me: [] };
  assert.ok(A.addProfile(st, { pk: 'a', name: 'Eu' }) && A.addProfile(st, { pk: 'b', name: 'Avó' }) && !A.addProfile(st, { pk: 'a', name: 'Eu' }));
  assert.strictEqual(st.me.length, 2);
  // 6) Esquecer: remove um perfil; o último apaga o cookie; esquecer um evento apaga-o
  A.keep('amg_p_y', { me: [{ pk: 'a', name: 'Eu' }, { pk: 'b', name: 'Avó' }] });
  A.dropProfile(A.saved('amg_p_y'), 'y', 1);
  assert.deepStrictEqual(A.saved('amg_p_y').me.map(m => m.name), ['Eu']);
  A.dropProfile(A.saved('amg_p_y'), 'y', 0);
  assert.strictEqual(A.saved('amg_p_y'), null);
  A.forget('amg_p_x'); assert.strictEqual(A.saved('amg_p_x'), null);
  console.log(`OK: ${draws} sorteios, KDF ponta a ponta, vendor intacto, leitura dos relays, cookies, perfis, esquecer`);
})().catch(e => { console.error('FALHOU', e); process.exit(1); });
