// Serviço de saque: a única peça que fala com a BassPago (Pix de saída).
// Roda fora da Vercel porque a BassPago só aceita IPs liberados. Só obedece pedidos
// assinados pela API da Roundfy; o certificado e o secret ficam apenas aqui.
import http from 'http';
import https from 'https';
import crypto from 'crypto';
import fs from 'fs';

const {
  SAQUE_SERVICE_SECRET,
  BASSPAGO_BASE = 'https://pagamentos.basspago.com.br/api/v2',
  PORT = 10000,
} = process.env;

const VALOR_MAXIMO = 10000;

if (!SAQUE_SERVICE_SECRET || SAQUE_SERVICE_SECRET.length < 32) throw new Error('SAQUE_SERVICE_SECRET ausente ou curto');

// duas contas na mesma API: BASSPAGO_* é a conta 1 e BASSPAGO2_* é a conta 2
function conta(numero, prefixo) {
  const env = (nome) => process.env[`${prefixo}_${nome}`];
  const pfx = env('PFX_BASE64') ? Buffer.from(env('PFX_BASE64'), 'base64')
    : env('PFX_PATH') ? fs.readFileSync(env('PFX_PATH')) : undefined;
  return { numero, clientId: env('CLIENT_ID'), clientSecret: env('CLIENT_SECRET'), pfx, senha: env('PFX_SENHA'), token: null };
}
const CONTAS = { 1: conta(1, 'BASSPAGO'), 2: conta(2, 'BASSPAGO2') };
const configurada = (c) => Boolean(c?.clientId && c.clientSecret);

function chamar(c, metodo, caminho, { corpo, headers = {} } = {}) {
  const url = new URL(BASSPAGO_BASE + caminho);
  const dados = corpo ? JSON.stringify(corpo) : null;
  const transporte = url.protocol === 'http:' ? http : https; // http só nos testes locais
  return new Promise((resolve, reject) => {
    const req = transporte.request(url, {
      method: metodo,
      ...(url.protocol === 'https:' && { pfx: c.pfx, passphrase: c.senha }),
      headers: { ...headers, ...(dados && { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(dados) }) },
      timeout: 20000,
    }, (res) => {
      let texto = '';
      res.on('data', (c) => { texto += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(texto); } catch { /* resposta sem JSON */ }
        resolve({ status: res.statusCode, json });
      });
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('tempo esgotado')));
    req.on('error', reject);
    req.end(dados);
  });
}

// o token da BassPago dura poucos minutos: vale o prazo que ela informa, com 30 s de folga
async function autorizacao(c) {
  if (c.token && c.token.expira > Date.now()) return c.token.valor;
  const r = await chamar(c, 'POST', '/oauth/token', {
    corpo: { clientId: c.clientId, clientSecret: c.clientSecret, grantType: 'client_credentials' },
  });
  if (!r.json?.accessToken) throw new Error(`login na BassPago falhou (HTTP ${r.status})`);
  const expira = Number(r.json.expiresAt) * 1000 || Date.now() + 4 * 60 * 1000;
  c.token = { valor: `Bearer ${r.json.accessToken}`, expira: expira - 30000 };
  console.log('login ok na conta', c.numero, 'token vale', Math.round((expira - Date.now()) / 1000), 's');
  return c.token.valor;
}

const loginRecusado = (r) => r.status === 401 || /access token/i.test(String(r.json?.detail || r.json?.title || r.json?.message || ''));

// token recusado: faz login de novo e repete uma vez (o pedido recusado não foi processado)
async function comLogin(c, metodo, caminho, { headers = {}, corpo } = {}) {
  const pedir = async () => chamar(c, metodo, caminho, { corpo, headers: { ...headers, Authorization: await autorizacao(c) } });
  const r = await pedir();
  if (!loginRecusado(r)) return r;
  c.token = null;
  return pedir();
}

const chaveIdem = (id) => `roundfysaque${id}`;
const motivo = (r) => String(r.json?.detail || r.json?.title || r.json?.message || `HTTP ${r.status}`).slice(0, 300);

// recusado = com certeza não pagou; tentar_depois = problema nosso de acesso, nada saiu; incerto = só a consulta pode dizer
async function enviarPix(c, { id, valor, chave, tipo }) {
  if (!Number.isSafeInteger(id) || id <= 0 || !(valor > 0 && valor <= VALOR_MAXIMO)
    || Math.abs(valor * 100 - Math.round(valor * 100)) > 1e-6
    || !['CPF', 'CNPJ', 'EMAIL', 'PHONE', 'EVP'].includes(tipo) || typeof chave !== 'string' || !chave || chave.length > 140) {
    return { resultado: 'recusado', erro: 'Pedido inválido' };
  }

  try { await autorizacao(c); } catch (err) { return { resultado: 'tentar_depois', erro: err.message }; }

  try {
    const r = await comLogin(c, 'POST', '/pix/payments/dict', {
      headers: { 'x-idempotency-key': chaveIdem(id) },
      // NORM sem creditorDocument: paga qualquer chave válida, mesmo que não seja do vendedor
      corpo: {
        priority: 'NORM', paymentFlow: 'INSTANT', expiration: 600,
        payment: { currency: 'BRL', amount: valor },
        description: `Saque Roundfy ${id}`, pixKey: chave, pixKeyType: tipo,
      },
    });
    if (r.status >= 200 && r.status < 300) return { resultado: 'aceito', e2e: r.json?.endToEndId || r.json?.data?.endToEndId || null };
    console.log('BassPago respondeu', r.status, motivo(r));
    if (loginRecusado(r) || r.status === 403 || r.status === 429) return { resultado: 'tentar_depois', erro: motivo(r) };
    if ([400, 404, 422].includes(r.status)) return { resultado: 'recusado', erro: motivo(r) };
    return { resultado: 'incerto', erro: motivo(r) };
  } catch (err) {
    return { resultado: 'incerto', erro: err.message };
  }
}

async function consultarPix(c, id) {
  const r = await comLogin(c, 'GET', `/pix/payments/idempotencyKey/${chaveIdem(id)}`);
  if (r.status === 200 && r.json?.data?.status) return { status: r.json.data.status, e2e: r.json.data.endToEndId || null, erro: r.json.data.errorCode || null };
  if (r.json?.type === 'onz-0009') return { status: 'NAO_ENCONTRADO' };
  throw new Error(motivo(r));
}

async function saldo(c) {
  const r = await comLogin(c, 'GET', '/accounts/balances');
  const disponivel = r.json?.data?.[0]?.balanceAmount?.available;
  if (typeof disponivel !== 'number') throw new Error(motivo(r));
  return { disponivel };
}

// Assinatura: HMAC de "instante.MÉTODO.caminho.corpo"; vale por 60 segundos
function assinado(req, corpo) {
  const instante = String(req.headers['x-instante'] || '');
  if (!(Math.abs(Date.now() - Number(instante)) < 60000)) return false;
  const esperado = crypto.createHmac('sha256', SAQUE_SERVICE_SECRET).update(`${instante}.${req.method}.${req.url}.${corpo}`).digest();
  const recebido = Buffer.from(String(req.headers['x-assinatura'] || ''), 'hex');
  return recebido.length === esperado.length && crypto.timingSafeEqual(recebido, esperado);
}

export const servidor = http.createServer((req, res) => {
  const responder = (status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
  let corpo = '';
  req.on('data', (c) => { corpo += c; if (corpo.length > 2000) req.destroy(); });
  req.on('end', async () => {
    try {
      if (req.method === 'GET' && req.url === '/health') return responder(200, { ok: true });
      if (!assinado(req, corpo)) return responder(401, { error: 'Não autorizado' });
      // sem indicação de conta, é a conta 1
      const url = new URL(req.url, 'http://local');
      const pedido = req.method === 'POST' ? JSON.parse(corpo) : null;
      const c = CONTAS[Number(pedido?.conta ?? url.searchParams.get('conta') ?? 1)];
      if (!configurada(c)) return responder(404, { error: 'Conta não configurada' });
      if (req.method === 'POST' && url.pathname === '/pix') {
        const r = await enviarPix(c, pedido);
        console.log('pix', pedido.id, 'conta', c.numero, r.resultado, r.erro || '');
        return responder(200, r);
      }
      const consulta = req.method === 'GET' && url.pathname.match(/^\/pix\/(\d{1,15})$/);
      if (consulta) return responder(200, await consultarPix(c, Number(consulta[1])));
      if (req.method === 'GET' && url.pathname === '/saldo') return responder(200, await saldo(c));
      responder(404, { error: 'Rota não encontrada' });
    } catch (err) {
      console.error('erro:', err.message);
      responder(502, { error: 'Falha ao falar com a BassPago' });
    }
  });
});

servidor.listen(PORT, () => console.log(`serviço de saque na porta ${PORT}`));
