/**
 * ============================================================
 *  Aprova Baependi — Backend de Autenticação
 *  Stack: Node.js + Express + SQLite (better-sqlite3)
 *  Deploy: Railway (requer Volume em /data para persistência)
 *
 *  Endpoints:
 *    POST /webhook/kiwify      → recebe compras aprovadas da Kiwify
 *    POST /auth/check          → valida e-mail no login do app
 *    GET  /admin/usuarios      → lista usuários (requer ADMIN_KEY)
 *    POST /admin/adicionar     → adiciona e-mail manualmente
 *    POST /admin/remover       → revoga acesso de um e-mail
 *    GET  /health              → health check para Railway
 * ============================================================
 */

const express  = require('express');
const Database = require('better-sqlite3');
const crypto   = require('crypto');
const path     = require('path');
const fs       = require('fs');

// ── Configuração ─────────────────────────────────────────────
const PORT             = process.env.PORT || 3000;
const KIWIFY_SECRET    = process.env.KIWIFY_SECRET || '';
const KIWIFY_PRODUCT_ID = (process.env.KIWIFY_PRODUCT_ID || '').trim();   // opcional — se setado, só libera esse produto
const ADMIN_KEY        = process.env.ADMIN_KEY || '';
const ALLOWED_ORIGINS  = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());
const DB_PATH          = process.env.DB_PATH || path.join(__dirname, 'usuarios.db');
const VERIFY_SIGNATURE = (process.env.VERIFY_SIGNATURE || 'true').toLowerCase() === 'true';

// Garante que o diretório do DB existe (útil quando DB_PATH=/data/usuarios.db no Railway)
const dbDir = path.dirname(DB_PATH);
if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });

const app = express();
const db  = new Database(DB_PATH);
db.pragma('journal_mode = WAL');

// ── Banco de dados (SQLite) ──────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS usuarios (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    status        TEXT    NOT NULL DEFAULT 'ativo',
    origem        TEXT    DEFAULT 'kiwify',
    pedido_id     TEXT,
    produto_id    TEXT,
    nome          TEXT,
    criado_em     TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
    atualizado_em TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS webhook_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    evento     TEXT,
    email      TEXT,
    pedido_id  TEXT,
    status     TEXT,
    payload    TEXT,
    criado_em  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
  );

  CREATE INDEX IF NOT EXISTS idx_usuarios_email  ON usuarios(email);
  CREATE INDEX IF NOT EXISTS idx_usuarios_status ON usuarios(status);
`);

// ── Statements preparados (segurança SQL) ────────────────────
const stmtUpsert = db.prepare(`
  INSERT INTO usuarios (email, status, origem, pedido_id, produto_id, nome)
  VALUES (@email, @status, @origem, @pedido_id, @produto_id, @nome)
  ON CONFLICT(email) DO UPDATE SET
    status        = excluded.status,
    pedido_id     = COALESCE(excluded.pedido_id,  usuarios.pedido_id),
    produto_id    = COALESCE(excluded.produto_id, usuarios.produto_id),
    nome          = COALESCE(excluded.nome,       usuarios.nome),
    atualizado_em = datetime('now','localtime')
`);

const stmtCheck = db.prepare(`
  SELECT status FROM usuarios WHERE email = ? COLLATE NOCASE LIMIT 1
`);

const stmtList = db.prepare(`
  SELECT id, email, status, origem, pedido_id, produto_id, nome, criado_em, atualizado_em
  FROM usuarios ORDER BY id DESC
`);

const stmtRemover = db.prepare(`
  UPDATE usuarios SET status = 'cancelado', atualizado_em = datetime('now','localtime')
  WHERE email = ? COLLATE NOCASE
`);

const stmtLogWebhook = db.prepare(`
  INSERT INTO webhook_log (evento, email, pedido_id, status, payload)
  VALUES (@evento, @email, @pedido_id, @status, @payload)
`);

// ── Middlewares ──────────────────────────────────────────────

// Captura o rawBody para validação HMAC (antes do express.json)
app.use(express.json({
  limit: '1mb',
  verify: (req, _res, buf) => { req.rawBody = buf.toString('utf8'); }
}));

// CORS
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes('*') || ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin || '*');
  }
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Kiwify-Signature');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// Log simples de cada requisição
app.use((req, _res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path}`);
  next();
});

// ── Helpers ──────────────────────────────────────────────────
function normalizeEmail(email) {
  return (email || '').trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

/**
 * Verifica assinatura HMAC do webhook da Kiwify.
 * A Kiwify envia o header:  X-Kiwify-Signature: <hash>
 * Na Kiwify (Painel > Meus produtos > Configurações > Webhooks),
 * o campo "Token" é o KIWIFY_SECRET usado aqui.
 *
 * Compatível com os dois formatos que a Kiwify já enviou:
 *   X-Kiwify-Signature: sha256=HASH
 *   X-Kiwify-Signature: HASH   (sem prefixo)
 */
function verifyKiwifySignature(req) {
  if (!KIWIFY_SECRET) {
    console.warn('[SECURITY] KIWIFY_SECRET não configurado — assinatura NÃO validada.');
    return false;
  }
  const header = (req.headers['x-kiwify-signature'] || '').toString();
  if (!header) return false;

  const receivedHash = header.includes('=') ? header.split('=')[1] : header;
  if (!receivedHash) return false;

  const payload  = req.rawBody || JSON.stringify(req.body);
  const expected = crypto
    .createHmac('sha256', KIWIFY_SECRET)
    .update(payload)
    .digest('hex');

  try {
    return crypto.timingSafeEqual(
      Buffer.from(receivedHash.toLowerCase(), 'hex'),
      Buffer.from(expected,                   'hex')
    );
  } catch {
    return false;
  }
}

function requireAdmin(req, res, next) {
  if (!ADMIN_KEY) {
    return res.status(503).json({ error: 'ADMIN_KEY não configurada no servidor' });
  }
  const provided = req.query.key || req.headers['x-admin-key'];
  if (provided !== ADMIN_KEY) {
    return res.status(401).json({ error: 'Não autorizado' });
  }
  next();
}

// ── Rotas ────────────────────────────────────────────────────

/**
 * POST /webhook/kiwify
 * Recebe notificações da Kiwify (compra aprovada, reembolso, chargeback).
 * Configure em: Kiwify > Seu Produto > Configurações > Webhooks
 *   URL: https://SEU-APP.up.railway.app/webhook/kiwify
 *   Eventos: order_approved, order_refunded, chargeback, subscription_canceled
 */
app.post('/webhook/kiwify', (req, res) => {
  // Validação de assinatura (recomendada em produção)
  if (VERIFY_SIGNATURE && !verifyKiwifySignature(req)) {
    console.warn('[WEBHOOK] Assinatura inválida — requisição bloqueada.');
    return res.status(401).json({ error: 'Assinatura inválida' });
  }

  const body = req.body || {};

  // ── Normaliza dados do payload (Kiwify tem formatos variáveis) ──
  const orderStatus = (
    body?.order_status ||
    body?.data?.order?.status ||
    body?.status ||
    body?.webhook_event_type ||
    ''
  ).toString().toLowerCase();

  const eventoTipo = (
    body?.webhook_event_type ||
    body?.event ||
    body?.event_type ||
    ''
  ).toString().toLowerCase();

  const email = normalizeEmail(
    body?.Customer?.email ||
    body?.data?.customer?.email ||
    body?.customer?.email ||
    body?.customer_email ||
    body?.buyer?.email ||
    ''
  );

  const nome = (
    body?.Customer?.full_name ||
    body?.data?.customer?.name ||
    body?.customer?.name ||
    body?.customer_name ||
    body?.buyer?.name ||
    null
  );

  const pedidoId = (
    body?.order?.id ||
    body?.data?.order?.id ||
    body?.order_id ||
    body?.id ||
    null
  );

  const produtoId = (
    body?.Product?.product_id ||
    body?.data?.product?.id ||
    body?.product?.id ||
    body?.product_id ||
    null
  );

  // Log bruto do webhook (útil para auditoria)
  try {
    stmtLogWebhook.run({
      evento: eventoTipo || orderStatus,
      email: email || null,
      pedido_id: pedidoId ? String(pedidoId) : null,
      status: orderStatus || null,
      payload: JSON.stringify(body).slice(0, 5000)
    });
  } catch (e) {
    console.warn('[WEBHOOK] Falha ao gravar log:', e.message);
  }

  if (!email) {
    console.warn('[WEBHOOK] E-mail ausente — payload ignorado.');
    return res.status(400).json({ error: 'E-mail não encontrado no payload' });
  }

  // Se o KIWIFY_PRODUCT_ID estiver configurado, só aceita webhook desse produto
  if (KIWIFY_PRODUCT_ID && produtoId && String(produtoId) !== KIWIFY_PRODUCT_ID) {
    console.log(`[WEBHOOK] Produto ${produtoId} não corresponde a ${KIWIFY_PRODUCT_ID} — ignorado.`);
    return res.json({ success: true, message: 'Produto fora do escopo' });
  }

  // ── Classifica o evento ──
  const APROVADO  = ['paid', 'approved', 'active', 'complete', 'completed', 'order_approved'];
  const CANCELADO = ['refunded', 'chargedback', 'canceled', 'cancelled', 'subscription_canceled', 'order_refunded', 'chargeback'];

  const aprovado  = APROVADO.includes(orderStatus)  || APROVADO.includes(eventoTipo);
  const cancelado = CANCELADO.includes(orderStatus) || CANCELADO.includes(eventoTipo);

  if (aprovado) {
    stmtUpsert.run({
      email,
      status: 'ativo',
      origem: 'kiwify',
      pedido_id: pedidoId ? String(pedidoId) : null,
      produto_id: produtoId ? String(produtoId) : null,
      nome
    });
    console.log(`[WEBHOOK] ✅ Acesso liberado: ${email} (pedido ${pedidoId})`);
    return res.json({ success: true, message: 'Acesso liberado', email });
  }

  if (cancelado) {
    stmtUpsert.run({
      email,
      status: 'cancelado',
      origem: 'kiwify',
      pedido_id: pedidoId ? String(pedidoId) : null,
      produto_id: produtoId ? String(produtoId) : null,
      nome
    });
    console.log(`[WEBHOOK] ❌ Acesso revogado: ${email}`);
    return res.json({ success: true, message: 'Acesso cancelado', email });
  }

  console.log(`[WEBHOOK] Evento não acionável — status "${orderStatus}" / evento "${eventoTipo}"`);
  res.json({ success: true, message: 'Evento recebido sem ação' });
});

/**
 * POST /auth/check
 * Endpoint chamado pelo frontend ao fazer login.
 * Body:     { "email": "cliente@exemplo.com" }
 * Response: { "authorized": true }  ou  { "authorized": false }
 */
app.post('/auth/check', (req, res) => {
  const email = normalizeEmail(req.body?.email);

  if (!email || !isValidEmail(email)) {
    return res.status(400).json({ authorized: false, error: 'E-mail inválido' });
  }

  const row = stmtCheck.get(email);
  const authorized = row?.status === 'ativo';

  console.log(`[AUTH] ${email} → ${authorized ? 'autorizado' : 'negado'}`);
  res.json({ authorized });
});

/**
 * GET /admin/usuarios?key=ADMIN_KEY
 * Lista todos os usuários cadastrados.
 */
app.get('/admin/usuarios', requireAdmin, (_req, res) => {
  const usuarios = stmtList.all();
  const ativos = usuarios.filter(u => u.status === 'ativo').length;
  res.json({
    total: usuarios.length,
    ativos,
    cancelados: usuarios.length - ativos,
    usuarios
  });
});

/**
 * POST /admin/adicionar?key=ADMIN_KEY
 * Body: { "email": "...", "nome": "..." (opcional) }
 * Libera manualmente um e-mail (cortesias, testes, vendas offline).
 */
app.post('/admin/adicionar', requireAdmin, (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const nome  = (req.body?.nome || '').trim() || null;

  if (!email || !isValidEmail(email)) {
    return res.status(400).json({ error: 'E-mail inválido' });
  }
  stmtUpsert.run({ email, status: 'ativo', origem: 'manual', pedido_id: null, produto_id: null, nome });
  console.log(`[ADMIN] Adicionado manualmente: ${email}`);
  res.json({ success: true, email });
});

/**
 * POST /admin/remover?key=ADMIN_KEY
 * Body: { "email": "..." }
 * Revoga acesso sem deletar o registro (status='cancelado').
 */
app.post('/admin/remover', requireAdmin, (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!email) return res.status(400).json({ error: 'E-mail obrigatório' });

  const info = stmtRemover.run(email);
  if (info.changes === 0) {
    return res.status(404).json({ error: 'E-mail não encontrado' });
  }
  console.log(`[ADMIN] Revogado: ${email}`);
  res.json({ success: true, email });
});

// ── Health check (Railway usa para readiness) ────────────────
app.get('/health', (_req, res) => {
  const total = db.prepare('SELECT COUNT(*) AS n FROM usuarios').get().n;
  res.json({ ok: true, ts: new Date().toISOString(), usuarios: total });
});

app.get('/', (_req, res) => {
  res.json({
    app: 'Aprova Baependi — Auth API',
    version: '1.0.0',
    endpoints: ['/webhook/kiwify', '/auth/check', '/admin/usuarios', '/admin/adicionar', '/admin/remover', '/health']
  });
});

// ── Start ────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n🚀 Aprova Baependi — backend rodando na porta ${PORT}`);
  console.log(`   DB:       ${DB_PATH}`);
  console.log(`   Webhook:  POST /webhook/kiwify   (verifySig=${VERIFY_SIGNATURE})`);
  console.log(`   Auth:     POST /auth/check`);
  console.log(`   Admin:    GET  /admin/usuarios?key=ADMIN_KEY`);
  console.log(`   Health:   GET  /health\n`);
});

// Encerramento limpo
process.on('SIGTERM', () => { db.close(); process.exit(0); });
process.on('SIGINT',  () => { db.close(); process.exit(0); });
