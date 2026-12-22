// Servidor do Controle de Visita de Cliente (Cloudflare Pages Functions + D1).
// Precisa, nas configurações do projeto na Cloudflare:
//   - um banco D1 ligado com o nome DB;
//   - o segredo CONVITE (código para criar conta);
//   - opcional: o segredo CHAVE_ASSISTENTE (para o assistente gravar visitas).
// Nenhuma senha ou chave fica neste arquivo.

const DIAS_SESSAO = 90;
const MAX_FOTO = 1900000; // bytes

const json = (o, status = 200, extra = {}) =>
  new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra } });
const erro = (msg, status) => json({ erro: msg }, status);

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const aleatorio = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
async function hashSenha(senha, sal) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(senha), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(sal), iterations: 100000 }, k, 256);
  return hex(bits);
}
function iguais(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

let pronto = false;
async function prepara(db) {
  if (pronto) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS usuarios (email TEXT PRIMARY KEY, nome TEXT, sal TEXT, hash TEXT, criado INTEGER)'),
    db.prepare('CREATE TABLE IF NOT EXISTS sessoes (token TEXT PRIMARY KEY, email TEXT, expira INTEGER)'),
    db.prepare('CREATE TABLE IF NOT EXISTS docs (caminho TEXT PRIMARY KEY, dados TEXT, apagado INTEGER DEFAULT 0, atualizado INTEGER, por TEXT)'),
    db.prepare('CREATE INDEX IF NOT EXISTS docs_atualizado ON docs(atualizado)'),
    db.prepare('CREATE TABLE IF NOT EXISTS fotos (id TEXT PRIMARY KEY, tipo TEXT, dados BLOB, criado INTEGER, por TEXT)'),
  ]);
  pronto = true;
}

function cookie(req, nome) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + nome + '=([^;]+)'));
  return m ? m[1] : null;
}
const cookieSessao = (token, maxAge) =>
  `sessao=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

async function quem(req, env) {
  const auth = req.headers.get('authorization') || '';
  if (env.CHAVE_ASSISTENTE && auth.startsWith('Bearer ') && iguais(auth.slice(7).trim(), String(env.CHAVE_ASSISTENTE).trim()))
    return { email: 'assistente', nome: 'Assistente' };
  const t = cookie(req, 'sessao');
  if (!t || !/^[0-9a-f]{64}$/.test(t)) return null;
  const r = await env.DB.prepare('SELECT s.email, s.expira, u.nome FROM sessoes s JOIN usuarios u ON u.email = s.email WHERE s.token = ?')
    .bind(await sha(t)).first();
  if (!r || r.expira < Date.now()) return null;
  return { email: r.email, nome: r.nome };
}

const caminhoOk = p => typeof p === 'string' && p.length <= 200 && /^equipe(\/[\w-]{1,80}){1,4}$/.test(p);

export async function onRequest({ request: req, env, params }) {
  const rota = (params.rota || []).join('/');
  const m = req.method;
  // aceita o banco ligado como DB ou BD
  const db = env.DB || env.BD;
  if (!db) return erro('sem-banco', 503);
  await prepara(db);
  env = { ...env, DB: db };

  // ---- contas ----
  if (rota === 'criar-conta' && m === 'POST') {
    if (!env.CONVITE) return erro('Criação de conta desligada.', 403);
    const b = await req.json().catch(() => ({}));
    const email = String(b.email || '').trim().toLowerCase(), nome = String(b.nome || '').trim().slice(0, 80), senha = String(b.senha || '');
    if (!iguais(String(b.convite || '').trim(), String(env.CONVITE).trim())) return erro('Código de convite errado.', 403);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return erro('E-mail inválido.', 400);
    if (senha.length < 6) return erro('A senha precisa ter pelo menos 6 caracteres.', 400);
    if (await db.prepare('SELECT 1 FROM usuarios WHERE email = ?').bind(email).first()) return erro('Já existe conta com este e-mail.', 409);
    const sal = aleatorio(16);
    await db.prepare('INSERT INTO usuarios (email, nome, sal, hash, criado) VALUES (?, ?, ?, ?, ?)').bind(email, nome || email, sal, await hashSenha(senha, sal), Date.now()).run();
    return entra(db, email, nome || email);
  }
  if (rota === 'entrar' && m === 'POST') {
    const b = await req.json().catch(() => ({}));
    const email = String(b.email || '').trim().toLowerCase(), senha = String(b.senha || '');
    const u = await db.prepare('SELECT * FROM usuarios WHERE email = ?').bind(email).first();
    if (!u || !iguais(await hashSenha(senha, u.sal), u.hash)) return erro('E-mail ou senha errados.', 401);
    return entra(db, email, u.nome);
  }
  if (rota === 'sair' && m === 'POST') {
    const t = cookie(req, 'sessao');
    if (t) await db.prepare('DELETE FROM sessoes WHERE token = ?').bind(await sha(t)).run();
    return json({ ok: true }, 200, { 'set-cookie': cookieSessao('', 0) });
  }

  const eu = await quem(req, env);
  if (!eu) return erro('entrar', 401);

  if (rota === 'eu') return json(eu);

  if (rota === 'trocar-senha' && m === 'POST') {
    if (eu.email === 'assistente') return erro('Não se aplica.', 400);
    const b = await req.json().catch(() => ({}));
    const u = await db.prepare('SELECT * FROM usuarios WHERE email = ?').bind(eu.email).first();
    if (!iguais(await hashSenha(String(b.atual || ''), u.sal), u.hash)) return erro('Senha atual errada.', 403);
    if (String(b.nova || '').length < 6) return erro('A senha precisa ter pelo menos 6 caracteres.', 400);
    const sal = aleatorio(16);
    await db.prepare('UPDATE usuarios SET sal = ?, hash = ? WHERE email = ?').bind(sal, await hashSenha(String(b.nova), sal), eu.email).run();
    return json({ ok: true });
  }

  // ---- visitas e configurações (documentos) ----
  if (rota === 'docs' && m === 'GET') {
    const desde = Number(new URL(req.url).searchParams.get('desde')) || 0;
    const r = await db.prepare('SELECT caminho, dados, apagado, atualizado FROM docs WHERE atualizado > ? ORDER BY atualizado LIMIT 2000').bind(desde).all();
    return json({ agora: Date.now(), docs: r.results.map(x => ({ c: x.caminho, d: x.apagado ? null : JSON.parse(x.dados), t: x.atualizado })) });
  }
  if (rota === 'doc' && (m === 'PUT' || m === 'DELETE')) {
    const c = new URL(req.url).searchParams.get('c');
    if (!caminhoOk(c)) return erro('Caminho inválido.', 400);
    // o relógio do servidor decide a ordem; se dois gravarem quase juntos, vale o último
    const t = Math.max(Date.now(), ((await db.prepare('SELECT MAX(atualizado) AS t FROM docs').first())?.t || 0) + 1);
    if (m === 'DELETE') {
      await db.prepare('INSERT INTO docs (caminho, dados, apagado, atualizado, por) VALUES (?, NULL, 1, ?, ?) ON CONFLICT(caminho) DO UPDATE SET dados = NULL, apagado = 1, atualizado = excluded.atualizado, por = excluded.por')
        .bind(c, t, eu.email).run();
      return json({ ok: true, t });
    }
    const texto = await req.text();
    if (texto.length > 900000) return erro('Documento grande demais.', 413);
    try { JSON.parse(texto) } catch (e) { return erro('JSON inválido.', 400) }
    await db.prepare('INSERT INTO docs (caminho, dados, apagado, atualizado, por) VALUES (?, ?, 0, ?, ?) ON CONFLICT(caminho) DO UPDATE SET dados = excluded.dados, apagado = 0, atualizado = excluded.atualizado, por = excluded.por')
      .bind(c, texto, t, eu.email).run();
    return json({ ok: true, t });
  }

  // ---- fotos ----
  if (rota === 'foto' && m === 'POST') {
    const tipo = (req.headers.get('content-type') || '').split(';')[0];
    if (!/^image\/(jpeg|png|webp)$/.test(tipo)) return erro('Tipo de imagem não aceito.', 415);
    const buf = await req.arrayBuffer();
    if (!buf.byteLength || buf.byteLength > MAX_FOTO) return erro('Foto grande demais.', 413);
    const pedido = new URL(req.url).searchParams.get('id');
    const id = pedido && /^[\w-]{6,64}$/.test(pedido) ? pedido : 'f' + aleatorio(12);
    await db.prepare('INSERT OR IGNORE INTO fotos (id, tipo, dados, criado, por) VALUES (?, ?, ?, ?, ?)').bind(id, tipo, buf, Date.now(), eu.email).run();
    return json({ id });
  }
  if (rota.startsWith('foto/')) {
    const id = rota.slice(5);
    if (!/^[\w-]{6,64}$/.test(id)) return erro('Foto inválida.', 400);
    if (m === 'GET') {
      const r = await db.prepare('SELECT tipo, dados FROM fotos WHERE id = ?').bind(id).first();
      if (!r) return erro('Foto não encontrada.', 404);
      return new Response(new Uint8Array(r.dados), { headers: { 'content-type': r.tipo, 'cache-control': 'private, max-age=31536000, immutable' } });
    }
    if (m === 'DELETE') {
      await db.prepare('DELETE FROM fotos WHERE id = ?').bind(id).run();
      return json({ ok: true });
    }
  }
  return erro('Não encontrado.', 404);
}

async function entra(db, email, nome) {
  const token = aleatorio(32);
  await db.prepare('DELETE FROM sessoes WHERE expira < ?').bind(Date.now()).run();
  await db.prepare('INSERT INTO sessoes (token, email, expira) VALUES (?, ?, ?)').bind(await sha(token), email, Date.now() + DIAS_SESSAO * 864e5).run();
  return json({ email, nome }, 200, { 'set-cookie': cookieSessao(token, DIAS_SESSAO * 86400) });
}
