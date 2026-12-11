require('dotenv').config();
const express = require('express');
const sql = require('mssql');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5050;

// ============================================================================
// 1. VALIDAÇÃO ESTRITA DE SEGURANÇA NA INICIALIZAÇÃO
// ============================================================================
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error('[FATAL] JWT_SECRET ausente ou menor que 32 caracteres.');
  process.exit(1);
}

const DEFAULT_DW = process.env.DB_DEFAULT_NAME || process.env.DB_NAME || 'AMP_DW';

const baseDbConfig = {
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  server: process.env.DB_SERVER,
  port: parseInt(process.env.DB_PORT || '1433', 10),
  options: {
    encrypt: process.env.DB_ENCRYPT === 'true',
    trustServerCertificate: process.env.DB_TRUST_CERT === 'true',
    enableArithAbort: true,
    readOnlyIntent: true
  },
  pool: { max: 10, min: 1, idleTimeoutMillis: 30000 }
};

// ============================================================================
// 2. ARMAZENAMENTO LOCAL (USUÁRIOS MULTI-DW, METAS & DE/PARA DRE)
// ============================================================================
const DATA_DIR = process.env.DATA_DIR || (fs.existsSync(path.join(__dirname, 'data')) ? path.join(__dirname, 'data') : __dirname);
const USERS_FILE = path.join(DATA_DIR, 'users-store.json');
const GOALS_FILE = path.join(DATA_DIR, 'goals-store.json');
const DRE_MAP_FILE = path.join(DATA_DIR, 'dre-mapping.json');

function hashPassword(pwd) {
  return crypto.createHash('sha256').update(`${pwd}::dataplace_bi_salt`).digest('hex');
}

function readJsonStore(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (e) {
    return fallback;
  }
}

function writeJsonStore(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

// Garante usuários iniciais se o arquivo ainda não existir
function ensureDefaultUsers() {
  const store = readJsonStore(USERS_FILE, { users: [] });
  if (!Array.isArray(store.users)) store.users = [];
  const defaultPassHash = hashPassword(process.env.DEFAULT_ADMIN_PASS || 'dataplace2026');

  const seedUsers = [
    {
      email: 'cesar.barbosa@gwti.net',
      nome: 'César Barbosa (GWTI / Super Admin)',
      passwordHash: defaultPassHash,
      dwDatabase: 'REGATEC_DW',
      role: 'ADMIN',
      allowedEnterprises: ['ALL'],
      isIndustry: 'AUTO'
    },
    {
      email: 'cesar.barbosa@dataplace.com.br',
      nome: 'César Barbosa (Dataplace)',
      passwordHash: defaultPassHash,
      dwDatabase: DEFAULT_DW,
      role: 'ADMIN',
      allowedEnterprises: ['ALL'],
      isIndustry: 'AUTO'
    },
    {
      email: 'bi@amp.com.br',
      nome: 'Diretoria AMP',
      passwordHash: defaultPassHash,
      dwDatabase: 'AMP_DW',
      role: 'ADMIN',
      allowedEnterprises: ['ALL'],
      isIndustry: 'AUTO'
    },
    {
      email: 'bi@regatec.com.br',
      nome: 'Diretoria Regatec',
      passwordHash: defaultPassHash,
      dwDatabase: 'REGATEC_DW',
      role: 'ADMIN',
      allowedEnterprises: ['ALL'],
      isIndustry: 'AUTO'
    }
  ];

  let changed = false;
  for (const seed of seedUsers) {
    if (!store.users.some(u => u.email.toLowerCase() === seed.email.toLowerCase())) {
      store.users.push(seed);
      changed = true;
    }
  }
  if (changed) {
    writeJsonStore(USERS_FILE, store);
  }
}
ensureDefaultUsers();

// ============================================================================
// 3. POOL MULTI-DW DINÂMICO (AMP_DW, REGATEC_DW, ETC.)
// ============================================================================
const dwPools = new Map();

function sanitizeDbName(name) {
  const clean = String(name || DEFAULT_DW).trim();
  if (!/^[a-zA-Z0-9_]+$/.test(clean)) return DEFAULT_DW;
  return clean;
}

async function getPoolForDw(dwName) {
  const dbName = sanitizeDbName(dwName);
  if (dwPools.has(dbName)) {
    const existing = dwPools.get(dbName);
    if (existing.connected) return existing;
  }
  const pool = new sql.ConnectionPool({ ...baseDbConfig, database: dbName });
  await pool.connect();
  dwPools.set(dbName, pool);
  return pool;
}

// ============================================================================
// 4. MIDDLEWARES DE SEGURANÇA & FRONTEND ESTÁTICO
// ============================================================================
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));

const allowedOrigins = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
      return cb(null, true);
    }
    return cb(new Error('Origem não autorizada pelo CORS'));
  }
}));

app.use('/api', rateLimit({ windowMs: 60 * 1000, max: 180 }));
app.use(express.static(path.join(__dirname, 'public')));

function authenticateJWT(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  if (!token) return res.status(401).json({ sucesso: false, erro: 'Token ausente' });

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    return next();
  } catch (err) {
    return res.status(403).json({ sucesso: false, erro: 'Token inválido ou expirado' });
  }
}

function buildEnterpriseFilter(enterpriseId, allowedEnterprises) {
  const cleanAllowed = Array.isArray(allowedEnterprises) ? allowedEnterprises : ['ALL'];
  if (!enterpriseId || enterpriseId === 'CONSOLIDATED') {
    if (cleanAllowed.includes('ALL')) return '1=1';
    const ids = cleanAllowed.map(id => parseInt(id, 10)).filter(n => !isNaN(n));
    return ids.length > 0 ? `EnterpriseId IN (${ids.join(',')})` : '1=0';
  }
  const entId = parseInt(enterpriseId, 10);
  if (isNaN(entId)) return '1=1';
  if (!cleanAllowed.includes('ALL') && !cleanAllowed.map(String).includes(String(entId))) {
    return '1=0';
  }
  return `EnterpriseId = ${entId}`;
}

function resolveDateRange(query) {
  const isoRegex = /^\d{4}-\d{2}-\d{2}$/;
  if (query.startDate && query.endDate && isoRegex.test(query.startDate) && isoRegex.test(query.endDate)) {
    return { startDate: query.startDate, endDate: query.endDate };
  }
  const now = new Date();
  const ano = parseInt(query.ano || String(now.getFullYear()), 10);
  const mes = parseInt(query.mes || String(now.getMonth() + 1), 10);
  const start = `${ano}-${String(mes).padStart(2, '0')}-01`;
  const lastDay = new Date(ano, mes, 0).getDate();
  const end = `${ano}-${String(mes).padStart(2, '0')}-${String(lastDay).padStart(2, '0')}`;
  return { startDate: start, endDate: end };
}

// ============================================================================
// 5. ROTAS DE AUTENTICAÇÃO E GESTÃO DE USUÁRIOS MULTI-DW
// ============================================================================
app.get(['/health', '/api/health'], (req, res) => {
  res.status(200).json({ status: 'ok', defaultDw: DEFAULT_DW, timestamp: new Date().toISOString() });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ sucesso: false, erro: 'Informe e-mail e senha.' });
  }

  const cleanEmail = String(email).trim().toLowerCase();
  const store = readJsonStore(USERS_FILE, { users: [] });
  const found = (store.users || []).find(u => u.email.toLowerCase() === cleanEmail);

  // Fallback para usuário master de ambiente se configurado
  if (!found && process.env.ADMIN_EMAIL && cleanEmail === process.env.ADMIN_EMAIL.toLowerCase()) {
    if (password === process.env.ADMIN_PASSWORD) {
      const token = jwt.sign(
        { email: cleanEmail, dwDatabase: DEFAULT_DW, role: 'ADMIN', allowedEnterprises: ['ALL'] },
        process.env.JWT_SECRET,
        { expiresIn: '12h' }
      );
      return res.json({ sucesso: true, token, dwDatabase: DEFAULT_DW, role: 'ADMIN' });
    }
  }

  if (!found || found.passwordHash !== hashPassword(password)) {
    return res.status(401).json({ sucesso: false, erro: 'E-mail ou senha inválidos.' });
  }

  const dwDatabase = sanitizeDbName(found.dwDatabase);
  const token = jwt.sign(
    {
      email: found.email,
      nome: found.nome,
      dwDatabase,
      role: found.role || 'ADMIN',
      allowedEnterprises: found.allowedEnterprises || ['ALL'],
      isIndustry: found.isIndustry || 'AUTO'
    },
    process.env.JWT_SECRET,
    { expiresIn: '12h' }
  );

  return res.json({
    sucesso: true,
    token,
    dwDatabase,
    role: found.role || 'ADMIN',
    nome: found.nome || found.email,
    isIndustry: found.isIndustry || 'AUTO'
  });
});

const SUPER_ADMIN_EMAILS = ['cesar.barbosa@gwti.net'];

function isSuperAdmin(user) {
  return Boolean(user && user.email && SUPER_ADMIN_EMAILS.includes(String(user.email).trim().toLowerCase()));
}

app.get('/api/usuarios', authenticateJWT, (req, res) => {
  if (!isSuperAdmin(req.user)) {
    return res.status(403).json({ sucesso: false, erro: 'Acesso restrito ao Super Admin GWTI.' });
  }
  const store = readJsonStore(USERS_FILE, { users: [] });
  const list = (store.users || []).map(u => ({
    email: u.email,
    nome: u.nome,
    dwDatabase: u.dwDatabase,
    role: u.role,
    allowedEnterprises: u.allowedEnterprises || ['ALL'],
    isIndustry: u.isIndustry || 'AUTO',
    source: 'app'
  }));
  res.json({ sucesso: true, usuarios: list });
});

app.post('/api/usuarios', authenticateJWT, (req, res) => {
  if (!isSuperAdmin(req.user)) {
    return res.status(403).json({ sucesso: false, erro: 'Acesso restrito ao Super Admin GWTI.' });
  }
  const { nome, email, password, dwDatabase, role, allowedEnterprises, isIndustry } = req.body || {};
  if (!email || !dwDatabase) {
    return res.status(400).json({ sucesso: false, erro: 'E-mail e Banco DW são obrigatórios.' });
  }

  const cleanEmail = String(email).trim().toLowerCase();
  const store = readJsonStore(USERS_FILE, { users: [] });
  const idx = store.users.findIndex(u => u.email.toLowerCase() === cleanEmail);

  let parsedEnterprises = ['ALL'];
  if (Array.isArray(allowedEnterprises)) {
    parsedEnterprises = allowedEnterprises;
  } else if (typeof allowedEnterprises === 'string' && allowedEnterprises.trim().toUpperCase() !== 'ALL') {
    parsedEnterprises = allowedEnterprises.split(',').map(s => s.trim()).filter(Boolean);
  }

  if (idx >= 0) {
    store.users[idx].nome = nome || store.users[idx].nome;
    store.users[idx].dwDatabase = sanitizeDbName(dwDatabase);
    store.users[idx].role = role || store.users[idx].role;
    store.users[idx].allowedEnterprises = parsedEnterprises;
    if (isIndustry) store.users[idx].isIndustry = isIndustry;
    if (password && password.length >= 4) {
      store.users[idx].passwordHash = hashPassword(password);
    }
  } else {
    if (!password || password.length < 4) {
      return res.status(400).json({ sucesso: false, erro: 'Senha deve ter pelo menos 4 caracteres.' });
    }
    store.users.push({
      nome: nome || cleanEmail,
      email: cleanEmail,
      passwordHash: hashPassword(password),
      dwDatabase: sanitizeDbName(dwDatabase),
      role: role || 'ADMIN',
      allowedEnterprises: parsedEnterprises,
      isIndustry: isIndustry || 'AUTO'
    });
  }

  writeJsonStore(USERS_FILE, store);
  res.json({ sucesso: true });
});

app.delete('/api/usuarios/:email', authenticateJWT, (req, res) => {
  if (!isSuperAdmin(req.user)) {
    return res.status(403).json({ sucesso: false, erro: 'Acesso restrito ao Super Admin GWTI.' });
  }
  const target = decodeURIComponent(req.params.email || '').toLowerCase();
  const store = readJsonStore(USERS_FILE, { users: [] });
  store.users = store.users.filter(u => u.email.toLowerCase() !== target);
  writeJsonStore(USERS_FILE, store);
  res.json({ sucesso: true });
});

// ============================================================================
// 6. EMPRESAS, METAS & DE/PARA DRE
// ============================================================================
app.get('/api/empresas', authenticateJWT, async (req, res) => {
  try {
    const pool = await getPoolForDw(req.user.dwDatabase);
    const result = await pool.request().query(`
      SELECT Id, Name, TradeName, Alias
      FROM DimEnterprise
      ORDER BY Id
    `);
    res.json({ sucesso: true, dwDatabase: req.user.dwDatabase, empresas: result.recordset || [] });
  } catch (err) {
    res.status(500).json({ sucesso: false, erro: err.message });
  }
});

app.get('/api/metas', authenticateJWT, (req, res) => {
  const { enterpriseId = 'CONSOLIDATED', ano = '2026', mes = '12' } = req.query;
  const key = `${req.user.dwDatabase}::${enterpriseId}::${ano}-${String(mes).padStart(2, '0')}`;
  const store = readJsonStore(GOALS_FILE, {});
  res.json({ sucesso: true, metas: store[key] || {} });
});

app.post('/api/metas', authenticateJWT, (req, res) => {
  const { enterpriseId = 'CONSOLIDATED', ano = '2026', mes = '12', metas = {} } = req.body || {};
  const key = `${req.user.dwDatabase}::${enterpriseId}::${ano}-${String(mes).padStart(2, '0')}`;
  const store = readJsonStore(GOALS_FILE, {});
  store[key] = metas;
  writeJsonStore(GOALS_FILE, store);
  res.json({ sucesso: true });
});

app.get('/api/dre/plano-contas', authenticateJWT, async (req, res) => {
  const { enterpriseId = 'CONSOLIDATED' } = req.query;
  const mapKey = `${req.user.dwDatabase}::${enterpriseId}`;
  const mapStore = readJsonStore(DRE_MAP_FILE, {});

  try {
    const pool = await getPoolForDw(req.user.dwDatabase);
    const entFilter = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises);
    const result = await pool.request().query(`
      SELECT TOP 150
        fa.Code AS Codigo,
        fa.Name AS Rubrica,
        fa.AccountType AS TipoConta,
        ISNULL(SUM(ABS(ft.Amount)), 0) AS VolumeTotal
      FROM DimFinancialAccount fa
      LEFT JOIN FactFinancialTitle ft
        ON fa.Id = ft.FinancialAccountId AND ft.${entFilter}
      GROUP BY fa.Code, fa.Name, fa.AccountType
      ORDER BY fa.Code
    `);
    res.json({
      sucesso: true,
      contas: result.recordset || [],
      mapeamento: mapStore[mapKey] || {}
    });
  } catch (err) {
    res.json({ sucesso: true, contas: [], mapeamento: mapStore[mapKey] || {}, aviso: err.message });
  }
});

app.post('/api/dre/de-para', authenticateJWT, (req, res) => {
  const { enterpriseId = 'CONSOLIDATED', mapeamento = {} } = req.body || {};
  const mapKey = `${req.user.dwDatabase}::${enterpriseId}`;
  const mapStore = readJsonStore(DRE_MAP_FILE, {});
  mapStore[mapKey] = mapeamento;
  writeJsonStore(DRE_MAP_FILE, mapStore);
  res.json({ sucesso: true });
});

// ============================================================================
// 7. DASHBOARD EXECUTIVO COMPLETO (VENDAS, CLIENTES, FINANCEIRO, COMPRAS, ESTOQUE)
// ============================================================================
app.get('/api/dashboard', authenticateJWT, async (req, res) => {
  const { enterpriseId = 'CONSOLIDATED' } = req.query;
  const { startDate, endDate } = resolveDateRange(req.query);
  const entFilter = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises);
  const diagnosticoSql = [];

  try {
    const pool = await getPoolForDw(req.user.dwDatabase);

    const runSafeQuery = async (label, rawSql) => {
      try {
        const finalSql = rawSql.replace(/\{\{ENT_FILTER\}\}/g, entFilter);
        const request = pool.request();
        request.input('StartDate', sql.Date, startDate);
        request.input('EndDate', sql.Date, endDate);
        const r = await request.query(finalSql);
        return r.recordset || [];
      } catch (e) {
        diagnosticoSql.push(`${label}: ${e.message}`);
        return [];
      }
    };

    const [
      resPedidos,
      resFaturamentoPeriodo,
      resFaturamentoHist,
      resVendedores,
      resTopClientes,
      resInativos,
      resFinanceiro,
      resDre,
      resEstoque,
      resCompras,
      resTopFornecedores,
      resTopItensComprados,
      resIndustryCheck,
      resUltimoPeriodo,
      resSchemaDebug
    ] = await Promise.all([
      runSafeQuery('Pedidos', `
        SELECT
          COUNT(DISTINCT Id) AS PedidosEmitidosQtd,
          ISNULL(SUM(GrossValue), 0) AS PedidosEmitidosValor,
          COUNT(DISTINCT CASE WHEN ISNULL(Status, 0) IN (0, 1) THEN Id END) AS PedidosAbertoQtd,
          ISNULL(SUM(CASE WHEN ISNULL(Status, 0) IN (0, 1) THEN GrossValue ELSE 0 END), 0) AS PedidosAbertoValor
        FROM FactSalesOrder
        WHERE {{ENT_FILTER}}
          AND CAST(CreationDate AS DATE) BETWEEN @StartDate AND @EndDate
      `),
      runSafeQuery('FaturamentoPeriodo', `
        SELECT
          COUNT(DISTINCT inv.Id) AS QtdNotas,
          ISNULL(SUM(item.GrossValue), 0) AS ValorFaturadoBruto,
          ISNULL(SUM(item.NetValue), 0) AS ReceitaLiquida,
          ISNULL(SUM(ISNULL(item.GrossValue, 0) - ISNULL(item.NetValue, 0)), 0) AS ImpostosVendas,
          ISNULL(SUM(ISNULL(item.CostValue, 0)), 0) AS CmvTotal,
          ISNULL(SUM(ISNULL(item.NetValue, 0) - ISNULL(item.CostValue, 0)), 0) AS MargemNominal
        FROM FactInvoiceOrder inv
        INNER JOIN FactInvoiceOrderItem item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.InvoiceOrderId
        WHERE inv.{{ENT_FILTER}}
          AND CAST(inv.IssueDate AS DATE) BETWEEN @StartDate AND @EndDate
      `),
      runSafeQuery('HistoricoTrimestre', `
        SELECT TOP 5
          YEAR(inv.IssueDate) AS Ano,
          MONTH(inv.IssueDate) AS Mes,
          ISNULL(SUM(item.GrossValue), 0) AS ValorFaturadoBruto
        FROM FactInvoiceOrder inv
        INNER JOIN FactInvoiceOrderItem item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.InvoiceOrderId
        WHERE inv.{{ENT_FILTER}}
          AND inv.IssueDate >= DATEADD(MONTH, -4, DATEFROMPARTS(YEAR(@EndDate), MONTH(@EndDate), 1))
          AND CAST(inv.IssueDate AS DATE) <= @EndDate
        GROUP BY YEAR(inv.IssueDate), MONTH(inv.IssueDate)
        ORDER BY Ano ASC, Mes ASC
      `),
      runSafeQuery('Vendedores', `
        SELECT
          inv.SellerId,
          COALESCE(NULLIF(s.Name, ''), CONCAT('Vendedor ', inv.SellerId)) AS VendedorNome,
          COUNT(DISTINCT inv.Id) AS QtdPedidos,
          ISNULL(SUM(item.GrossValue), 0) AS FaturamentoRealizado,
          ISNULL(SUM(ISNULL(item.NetValue, 0) - ISNULL(item.CostValue, 0)), 0) AS MargemNominal
        FROM FactInvoiceOrder inv
        INNER JOIN FactInvoiceOrderItem item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.InvoiceOrderId
        LEFT JOIN DimSeller s ON inv.SellerId = s.Id
        WHERE inv.{{ENT_FILTER}}
          AND CAST(inv.IssueDate AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY inv.SellerId, COALESCE(NULLIF(s.Name, ''), CONCAT('Vendedor ', inv.SellerId))
        ORDER BY FaturamentoRealizado DESC
      `),
      runSafeQuery('TopClientes', `
        SELECT TOP 10
          inv.CustomerId,
          COALESCE(NULLIF(c.TradeName, ''), c.Name, CONCAT('Cliente ', inv.CustomerId)) AS ClienteNome,
          MAX(COALESCE(NULLIF(s.Name, ''), 'Carteira DW')) AS VendedorNome,
          ISNULL(SUM(item.GrossValue), 0) AS Faturamento,
          ISNULL(SUM(ISNULL(item.NetValue, 0) - ISNULL(item.CostValue, 0)), 0) AS MargemNominal
        FROM FactInvoiceOrder inv
        INNER JOIN FactInvoiceOrderItem item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.InvoiceOrderId
        LEFT JOIN DimCustomer c ON inv.CustomerId = c.Id
        LEFT JOIN DimSeller s ON inv.SellerId = s.Id
        WHERE inv.{{ENT_FILTER}}
          AND CAST(inv.IssueDate AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY inv.CustomerId, COALESCE(NULLIF(c.TradeName, ''), c.Name, CONCAT('Cliente ', inv.CustomerId))
        ORDER BY Faturamento DESC
      `),
      runSafeQuery('ClientesInativos', `
        SELECT TOP 12
          c.Id AS CustomerId,
          COALESCE(NULLIF(c.TradeName, ''), c.Name) AS RazaoSocial,
          c.City AS Cidade,
          c.State AS UF,
          DATEDIFF(DAY, MAX(inv.IssueDate), GETDATE()) AS DiasInativo
        FROM DimCustomer c
        INNER JOIN FactInvoiceOrder inv ON c.Id = inv.CustomerId
        WHERE inv.{{ENT_FILTER}}
        GROUP BY c.Id, COALESCE(NULLIF(c.TradeName, ''), c.Name), c.City, c.State
        HAVING DATEDIFF(DAY, MAX(inv.IssueDate), GETDATE()) >= 90
        ORDER BY DiasInativo DESC
      `),
      runSafeQuery('Financeiro', `
        SELECT
          FinancialType,
          ISNULL(SUM(OpenAmount), 0) AS ValorAberto,
          ISNULL(SUM(CASE WHEN CAST(DueDate AS DATE) < CAST(GETDATE() AS DATE) THEN OpenAmount ELSE 0 END), 0) AS ValorAtraso,
          COUNT(CASE WHEN CAST(DueDate AS DATE) < CAST(GETDATE() AS DATE) THEN 1 END) AS QtdAtraso
        FROM FactFinancialTitle
        WHERE {{ENT_FILTER}}
          AND ISNULL(OpenAmount, 0) > 0
          AND (
            CAST(DueDate AS DATE) BETWEEN @StartDate AND @EndDate
            OR CAST(DueDate AS DATE) < CAST(GETDATE() AS DATE)
          )
        GROUP BY FinancialType
      `),
      runSafeQuery('DreContas', `
        SELECT
          fa.Code AS Codigo,
          fa.Name AS Rubrica,
          fa.AccountType AS TipoConta,
          ISNULL(SUM(ft.Amount), 0) AS Valor
        FROM FactFinancialTitle ft
        INNER JOIN DimFinancialAccount fa ON ft.FinancialAccountId = fa.Id
        WHERE ft.{{ENT_FILTER}}
          AND CAST(ft.DueDate AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY fa.Code, fa.Name, fa.AccountType
      `),
      runSafeQuery('Estoque', `
        SELECT TOP 25
          p.Id AS ProductId,
          p.Name AS ProdutoNome,
          ISNULL(sb.AvailableQuantity, 0) AS EstoqueDisponivel,
          ISNULL(sb.DailyConsumption, 1) AS ConsumoDiario,
          10 AS MenorLeadTimeDias,
          'Fornecedor Padrão' AS FornecedorMaisRapido
        FROM DimProduct p
        LEFT JOIN FactStockBalance sb ON p.Id = sb.ProductId AND sb.{{ENT_FILTER}}
        ORDER BY EstoqueDisponivel ASC
      `),
      runSafeQuery('Compras', `
        SELECT
          ISNULL(SUM(po.GrossValue), 0) AS ComprasPeriodo,
          ISNULL(SUM(CASE WHEN ISNULL(po.Status, 0) IN (0, 1) THEN po.GrossValue ELSE 0 END), 0) AS ComprasAberto
        FROM FactPurchaseOrder po
        WHERE po.{{ENT_FILTER}}
          AND CAST(po.CreationDate AS DATE) BETWEEN @StartDate AND @EndDate
      `),
      runSafeQuery('TopFornecedores', `
        SELECT TOP 10
          sup.Id AS SupplierId,
          COALESCE(NULLIF(sup.TradeName, ''), sup.Name) AS FornecedorNome,
          COUNT(DISTINCT po.Id) AS QtdPedidos,
          ISNULL(SUM(po.GrossValue), 0) AS VolumeComprado
        FROM FactPurchaseOrder po
        INNER JOIN DimSupplier sup ON po.SupplierId = sup.Id
        WHERE po.{{ENT_FILTER}}
          AND CAST(po.CreationDate AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY sup.Id, COALESCE(NULLIF(sup.TradeName, ''), sup.Name)
        ORDER BY VolumeComprado DESC
      `),
      runSafeQuery('TopItensComprados', `
        SELECT TOP 12
          p.Id AS ProductId,
          p.Name AS ProdutoNome,
          SUM(ISNULL(poi.Quantity, 0)) AS QuantidadeComprada,
          SUM(ISNULL(poi.GrossValue, 0)) AS VolumeComprado
        FROM FactPurchaseOrder po
        INNER JOIN FactPurchaseOrderItem poi
          ON po.EnterpriseId = poi.EnterpriseId AND po.Id = poi.PurchaseOrderId
        INNER JOIN DimProduct p ON poi.ProductId = p.Id
        WHERE po.{{ENT_FILTER}}
          AND CAST(po.CreationDate AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY p.Id, p.Name
        ORDER BY VolumeComprado DESC
      `),
      runSafeQuery('IndustryCheck', `
        SELECT
          (SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME IN ('FactProductionOrder', 'DimWorkCenter', 'DimProductStructure')) AS QtdTabelasPcp,
          (SELECT COUNT(*) FROM DimProduct WHERE ProductType IN ('PA', 'SA', 'MP', 'PI')) AS QtdProdutosIndustriais,
          (SELECT COUNT(*) FROM FactSalesOrder) AS TotalPedidosHistorico,
          (SELECT COUNT(*) FROM FactInvoiceOrder) AS TotalNotasHistorico
      `),
      runSafeQuery('UltimoPeriodo', `
        SELECT
          CONVERT(VARCHAR(10), MIN(CAST(IssueDate AS DATE)), 23) AS PrimeiraData,
          CONVERT(VARCHAR(10), MAX(CAST(IssueDate AS DATE)), 23) AS UltimaData
        FROM FactInvoiceOrder
        WHERE {{ENT_FILTER}}
      `),
      runSafeQuery('SchemaDebug', `
        SELECT TABLE_NAME, COLUMN_NAME
        FROM INFORMATION_SCHEMA.COLUMNS
        WHERE TABLE_NAME IN ('FactSalesOrder', 'FactInvoiceOrder', 'FactInvoiceOrderItem', 'FactFinancialTitle', 'FactPurchaseOrder')
      `)
    ]);

    const fat = resFaturamentoPeriodo[0] || {};
    const ped = resPedidos[0] || {};
    const cmp = resCompras[0] || {};
    const indInfo = resIndustryCheck[0] || {};
    const ultPer = resUltimoPeriodo[0] || {};
    const schemaCols = resSchemaDebug || [];

    // Verifica se realmente existem OPs lançadas caso a tabela exista (evita falso positivo em bancos com tabelas vazias)
    let hasPcpRows = false;
    if (Number(indInfo.QtdTabelasPcp || 0) > 0) {
      const checkOpRows = await runSafeQuery('PcpRows', `SELECT COUNT(*) AS QtdOps FROM FactProductionOrder`);
      hasPcpRows = Number(checkOpRows[0]?.QtdOps || 0) > 0;
    }

    // Determina se a empresa é Indústria (configuração manual do cadastro de usuário ou auto-detecção real no DW)
    const userIndPref = (req.user.isIndustry || 'AUTO').toUpperCase();
    let isIndustryDetected = false;
    if (userIndPref === 'YES') {
      isIndustryDetected = true;
    } else if (userIndPref === 'NO') {
      isIndustryDetected = false;
    } else {
      isIndustryDetected = hasPcpRows || Number(indInfo.QtdProdutosIndustriais || 0) > 0;
    }

    return res.json({
      sucesso: true,
      dwDatabase: req.user.dwDatabase,
      isIndustry: isIndustryDetected,
      ultimoPeriodoDisponivel: ultPer.UltimaData ? { inicio: ultPer.PrimeiraData, fim: ultPer.UltimaData } : null,
      periodo: { startDate, endDate },
      diagnosticoSql,
      resumoBanco: {
        totalNotasHistorico: Number(indInfo.TotalNotasHistorico || 0),
        totalPedidosHistorico: Number(indInfo.TotalPedidosHistorico || 0),
        colunasMapeadas: schemaCols.length
      },
      dados: {
        vendas: {
          pedidosEmitidosQtd: ped.PedidosEmitidosQtd || 0,
          pedidosEmitidosValor: ped.PedidosEmitidosValor || 0,
          pedidosAbertoQtd: ped.PedidosAbertoQtd || 0,
          pedidosAbertoValor: ped.PedidosAbertoValor || 0,
          pedidos: fat.QtdNotas || 0,
          mes: fat.ValorFaturadoBruto || 0,
          receitaLiquida: fat.ReceitaLiquida || 0,
          impostosVendas: fat.ImpostosVendas || 0,
          cmv: fat.CmvTotal || 0,
          margemNominal: fat.MargemNominal || 0,
          historicoTrimestre: resFaturamentoHist,
          vendedores: resVendedores,
          topClientes: resTopClientes,
          inativos: resInativos
        },
        financeiro: {
          resumoAberto: resFinanceiro,
          dre: resDre
        },
        estoque: {
          itens: resEstoque
        },
        compras: {
          mes: cmp.ComprasPeriodo || 0,
          aberto: cmp.ComprasAberto || 0,
          fornecedores: resTopFornecedores,
          topItens: resTopItensComprados
        }
      }
    });
  } catch (err) {
    return res.status(500).json({ sucesso: false, erro: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`Dataplace BI API rodando na porta ${PORT} (DW padrão: ${DEFAULT_DW})`);
});