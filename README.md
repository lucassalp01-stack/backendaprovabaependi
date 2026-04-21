# Aprova Baependi — Backend de Autenticação

API em Node.js + Express + SQLite para o app **Aprova Baependi**. Recebe os webhooks da **Kiwify**, libera o acesso automaticamente para o e-mail do comprador e valida o login do usuário no frontend.

## Endpoints

| Método | Rota | Descrição |
|--------|------|-----------|
| POST | `/webhook/kiwify` | Recebe eventos de compra/reembolso da Kiwify (assinatura HMAC obrigatória em produção). |
| POST | `/auth/check` | Valida se o e-mail tem acesso ativo. Consumido pelo frontend no login. |
| GET | `/admin/usuarios?key=ADMIN_KEY` | Lista todos os usuários e estatísticas. |
| POST | `/admin/adicionar?key=ADMIN_KEY` | Adiciona manualmente um e-mail (cortesia, venda offline). |
| POST | `/admin/remover?key=ADMIN_KEY` | Revoga o acesso de um e-mail. |
| GET | `/health` | Health check (usado pelo Railway). |

---

## 1. Deploy no Railway

1. Crie uma conta em [railway.app](https://railway.app) e um **novo projeto**.
2. `New → Deploy from GitHub repo` (ou `Deploy from template → Empty Project` e suba este diretório com `git`).
3. Na aba **Variables**, cole:
   ```
   KIWIFY_SECRET=<token-do-webhook-configurado-na-kiwify>
   ADMIN_KEY=<uma-chave-longa-só-sua>
   ALLOWED_ORIGINS=https://seu-dominio.com,https://www.seu-dominio.com
   DB_PATH=/data/usuarios.db
   VERIFY_SIGNATURE=true
   ```
4. Na aba **Settings → Volumes**, crie um **Volume** e monte em `/data`.
   - Sem isso, o SQLite perde os dados a cada redeploy.
5. Em **Settings → Networking**, gere um domínio público (ex.: `aprovabaependi-api.up.railway.app`).

O Railway detecta o `package.json`, instala as dependências e sobe o servidor via `npm start`. O healthcheck `/health` evita que o app seja marcado como indisponível durante o boot.

---

## 2. Configuração na Kiwify

1. Acesse o painel da Kiwify → **Meus Produtos** → selecione o produto → **Configurações → Webhooks**.
2. Adicione um novo webhook:
   - **URL:** `https://SEU-APP.up.railway.app/webhook/kiwify`
   - **Eventos:** marque `Compra aprovada`, `Reembolso`, `Chargeback`, `Assinatura cancelada` (se aplicável).
3. Copie o **Token** gerado pela Kiwify e cole como `KIWIFY_SECRET` no Railway. Redeploy.

Quando alguém comprar, a Kiwify disparará um POST para `/webhook/kiwify`. O servidor verifica a assinatura HMAC, grava o e-mail com status `ativo` e, a partir de então, esse e-mail passa a ser aceito no login do app.

---

## 3. Integração com o frontend

O HTML `aprova_baependi.html` aponta o `AUTH_API` para a URL pública do backend. Verifique a constante no topo do arquivo:

```js
const AUTH_API = 'https://SEU-APP.up.railway.app';
```

O app faz `POST /auth/check` com `{ email }` e só libera o conteúdo se a resposta for `{ "authorized": true }`.

---

## 4. Teste local

```bash
git clone <este-repo>
cd backend-baependi
npm install
cp .env.example .env
# edite .env e defina ADMIN_KEY, KIWIFY_SECRET etc.
npm run dev
```

O servidor sobe em `http://localhost:3000`.

### Adicionar um e-mail de teste

```bash
curl -X POST 'http://localhost:3000/admin/adicionar?key=troque-para-uma-chave-forte-1234567890' \
     -H 'Content-Type: application/json' \
     -d '{"email":"teste@exemplo.com"}'
```

### Validar

```bash
curl -X POST 'http://localhost:3000/auth/check' \
     -H 'Content-Type: application/json' \
     -d '{"email":"teste@exemplo.com"}'
# → { "authorized": true }
```

### Simular webhook da Kiwify (local)

Para testes locais, mantenha `VERIFY_SIGNATURE=false` no `.env`:

```bash
curl -X POST 'http://localhost:3000/webhook/kiwify' \
     -H 'Content-Type: application/json' \
     -d '{
       "webhook_event_type": "order_approved",
       "order_status": "paid",
       "order_id": "TESTE123",
       "Customer": { "email": "comprador@exemplo.com", "full_name": "Fulano" },
       "Product": { "product_id": "PROD-1" }
     }'
```

Em produção, mantenha `VERIFY_SIGNATURE=true` — sem isso, qualquer um pode liberar acesso no seu backend.

---

## 5. Operação / manutenção

Listar usuários:
```bash
curl 'https://SEU-APP.up.railway.app/admin/usuarios?key=SUA_ADMIN_KEY'
```

Revogar acesso:
```bash
curl -X POST 'https://SEU-APP.up.railway.app/admin/remover?key=SUA_ADMIN_KEY' \
     -H 'Content-Type: application/json' \
     -d '{"email":"alvo@exemplo.com"}'
```

O log de webhook fica na tabela `webhook_log` do SQLite (últimos 5KB de payload por evento) — útil para auditoria.

---

## Estrutura de arquivos

```
backend-baependi/
├── server.js          # servidor Express (rotas + DB + HMAC)
├── package.json       # dependências (express, better-sqlite3)
├── railway.json       # configuração de build/deploy Railway
├── Procfile           # fallback para plataformas estilo Heroku
├── .env.example       # template de variáveis
├── .gitignore
└── README.md
```

---

## Segurança

- **Assinatura HMAC** é validada em todo webhook (`crypto.timingSafeEqual`).
- **SQL injection** prevenido com prepared statements (better-sqlite3).
- **CORS** restringível via `ALLOWED_ORIGINS`.
- **Rotas admin** exigem `ADMIN_KEY` (query `?key=` ou header `X-Admin-Key`).
- **LGPD:** o backend armazena apenas e-mail, nome e ID do pedido — o mínimo necessário para autenticar o acesso à área de membros.
