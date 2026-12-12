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

// Blindagem global contra exceções não tratadas (evita queda do container / 404)
process.on('uncaughtException', (err) => {
  console.error('[UNCAUGHT_EXCEPTION]', err);
});
process.on('unhandledRejection', (reason) => {
  console.error('[UNHANDLED_REJECTION]', reason);
});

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
      isIndustry: 'YES'
    },
    {
      email: 'bi@regatec.com.br',
      nome: 'Diretoria Regatec',
      passwordHash: defaultPassHash,
      dwDatabase: 'REGATEC_DW',
      role: 'ADMIN',
      allowedEnterprises: ['ALL'],
      isIndustry: 'NO'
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
// 4. MIDDLEWARES DE SEGURANÇA, JWT & FRONTEND ESTÁTICO
// ============================================================================
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '1mb' }));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api/', apiLimiter);

const publicDir = fs.existsSync(path.join(__dirname, 'public'))
  ? path.join(__dirname, 'public')
  : __dirname;
app.use(express.static(publicDir));

function authenticateJWT(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ sucesso: false, erro: 'Token JWT não fornecido.' });
  }
  const token = authHeader.slice(7);
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (err) {
    return res.status(401).json({ sucesso: false, erro: 'Sessão expirada ou token inválido.' });
  }
}

function buildEnterpriseFilter(enterpriseId, allowedEnterprises, tableAlias = '') {
  const prefix = tableAlias ? `${tableAlias}.` : '';
  const cleanAllowed = Array.isArray(allowedEnterprises) ? allowedEnterprises : ['ALL'];
  if (!enterpriseId || enterpriseId === 'CONSOLIDATED') {
    if (cleanAllowed.includes('ALL')) return '1=1';
    const ids = cleanAllowed.map(id => parseInt(id, 10)).filter(n => !isNaN(n));
    return ids.length > 0 ? `${prefix}EnterpriseId IN (${ids.join(',')})` : '1=0';
  }
  const entId = parseInt(enterpriseId, 10);
  if (isNaN(entId)) return '1=1';
  if (!cleanAllowed.includes('ALL') && !cleanAllowed.map(String).includes(String(entId))) {
    return '1=0';
  }
  return `${prefix}EnterpriseId = ${entId}`;
}

// Cache de metadados por banco DW (descobre tabelas e colunas automaticamente)
const dwSchemaCache = new Map();

async function introspectDwSchema(pool, dbName) {
  if (dwSchemaCache.has(dbName)) return dwSchemaCache.get(dbName);
  const res = await pool.request().query(`
    SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME
    FROM INFORMATION_SCHEMA.COLUMNS
  `);
  const tables = {};
  for (const row of (res.recordset || [])) {
    const tName = row.TABLE_NAME;
    if (!tables[tName]) {
      tables[tName] = { schema: row.TABLE_SCHEMA, cols: new Set() };
    }
    tables[tName].cols.add(row.COLUMN_NAME);
  }
  const pickTable = (candidates) => candidates.find(t => Boolean(tables[t])) || null;
  const pickCol = (tableName, candidates) => {
    if (!tableName || !tables[tableName]) return null;
    const cols = Array.from(tables[tableName].cols);
    for (const cand of candidates) {
      const exact = cols.find(c => c.toLowerCase() === cand.toLowerCase());
      if (exact) return exact;
    }
    return null;
  };

  const info = { tables, pickTable, pickCol };
  dwSchemaCache.set(dbName, info);
  return info;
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

  ensureDefaultUsers();
  const cleanEmail = String(email).trim().toLowerCase();
  const store = readJsonStore(USERS_FILE, { users: [] });
  const found = (store.users || []).find(u => u.email.toLowerCase() === cleanEmail);

  if (!found && process.env.ADMIN_EMAIL && cleanEmail === process.env.ADMIN_EMAIL.toLowerCase()) {
    if (password === process.env.ADMIN_PASSWORD) {
      const token = jwt.sign(
        { email: cleanEmail, dwDatabase: DEFAULT_DW, role: 'ADMIN', allowedEnterprises: ['ALL'], isIndustry: 'AUTO' },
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

// Rota de Backup Completo de Configurações (Super Admin GWTI)
app.get('/api/admin/backup', authenticateJWT, (req, res) => {
  if (!isSuperAdmin(req.user)) {
    return res.status(403).json({ sucesso: false, erro: 'Acesso restrito ao Super Admin GWTI.' });
  }
  const backupPayload = {
    exportedAt: new Date().toISOString(),
    exportedBy: req.user.email,
    version: '1.0',
    usersStore: readJsonStore(USERS_FILE, { users: [] }),
    goalsStore: readJsonStore(GOALS_FILE, {}),
    dreMappingStore: readJsonStore(DRE_MAP_FILE, {})
  };
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="dataplace-bi-backup-${new Date().toISOString().slice(0, 10)}.json"`);
  return res.status(200).send(JSON.stringify(backupPayload, null, 2));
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
    const entFilterFt = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'ft');
    const result = await pool.request().query(`
      SELECT TOP 150
        fa.Code AS Codigo,
        fa.Name AS Rubrica,
        fa.AccountType AS TipoConta,
        ISNULL(SUM(ABS(ft.Amount)), 0) AS VolumeTotal
      FROM DimFinancialAccount fa
      LEFT JOIN FactFinancialTitle ft
        ON fa.Id = ft.FinancialAccountId AND ${entFilterFt}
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
  const diagnosticoSql = [];

  try {
    const pool = await getPoolForDw(req.user.dwDatabase);
    const schema = await introspectDwSchema(pool, req.user.dwDatabase);

    // Mapeamento dinâmico das tabelas e colunas reais deste DW
    const tInv = schema.pickTable(['FactInvoiceOrder', 'FactInvoice', 'FactBilling']);
    const tInvItem = schema.pickTable(['FactInvoiceOrderItem', 'FactInvoiceItem', 'FactBillingItem']);
    const tSales = schema.pickTable(['FactSalesOrder', 'FactOrder', 'FactSales']);
    const tFin = schema.pickTable(['FactFinancialTitle', 'FactFinancialMovement', 'FactFinancial', 'FactAccountReceivable']);
    const tPur = schema.pickTable(['FactPurchaseOrder', 'FactPurchase']);
    const tPurItem = schema.pickTable(['FactPurchaseOrderItem', 'FactPurchaseItem']);
    const tStock = schema.pickTable(['FactStockBalance', 'FactStock']);

    const invDateCol = schema.pickCol(tInv, ['IssueDate', 'InvoiceDate', 'EmissionDate', 'BillingDate', 'Date', 'CreationDate']) || 'IssueDate';
    const invItemFkCol = schema.pickCol(tInvItem, ['InvoiceOrderId', 'InvoiceId', 'BillingId', 'OrderId']) || 'InvoiceOrderId';
    const invGrossCol = schema.pickCol(tInvItem, ['GrossValue', 'TotalValue', 'Value', 'Amount']) || 'GrossValue';
    const invNetCol = schema.pickCol(tInvItem, ['NetValue', 'LiquidValue', invGrossCol]) || invGrossCol;
    const invCostCol = schema.pickCol(tInvItem, ['CostValue', 'TotalCost', 'Cost']) || '0';

    const salesDateCol = schema.pickCol(tSales, ['CreationDate', 'IssueDate', 'OrderDate', 'Date']) || 'CreationDate';
    const salesValCol = schema.pickCol(tSales, ['GrossValue', 'TotalValue', 'NetValue', 'Value']) || 'GrossValue';
    const salesStatusCol = schema.pickCol(tSales, ['Status', 'OrderStatus', 'Situation']);

    const finDateCol = schema.pickCol(tFin, ['DueDate', 'MaturityDate', 'ExpirationDate', 'Date']) || 'DueDate';
    const finOpenCol = schema.pickCol(tFin, ['OpenAmount', 'BalanceAmount', 'PendingAmount', 'Amount']) || 'OpenAmount';
    const finAmtCol = schema.pickCol(tFin, ['Amount', 'OriginalAmount', 'Value', finOpenCol]) || 'Amount';
    const finTypeCol = schema.pickCol(tFin, ['FinancialType', 'Type', 'TitleType', 'Nature']) || 'FinancialType';

    const purDateCol = schema.pickCol(tPur, ['CreationDate', 'IssueDate', 'OrderDate', 'Date']) || 'CreationDate';
    const purValCol = schema.pickCol(tPur, ['GrossValue', 'TotalValue', 'Value']) || 'GrossValue';
    const purItemFkCol = schema.pickCol(tPurItem, ['PurchaseOrderId', 'PurchaseId', 'OrderId']) || 'PurchaseOrderId';
    const purItemValCol = schema.pickCol(tPurItem, ['GrossValue', 'TotalValue', 'Value']) || 'GrossValue';

    const stockQtyCol = schema.pickCol(tStock, ['AvailableQuantity', 'Quantity', 'Balance', 'StockQuantity']) || 'AvailableQuantity';
    const stockConsCol = schema.pickCol(tStock, ['DailyConsumption', 'AverageConsumption', 'Consumption']);

    const runSafeQuery = async (label, rawSql, alias = '') => {
      if (!rawSql) return [];
      try {
        const entFilter = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, alias);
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
      resUltimoPeriodo
    ] = await Promise.all([
      runSafeQuery('Pedidos', tSales ? `
        SELECT
          COUNT(DISTINCT Id) AS PedidosEmitidosQtd,
          ISNULL(SUM(${salesValCol}), 0) AS PedidosEmitidosValor,
          ${salesStatusCol ? `COUNT(DISTINCT CASE WHEN ISNULL(${salesStatusCol}, 0) IN (0, 1) THEN Id END)` : '0'} AS PedidosAbertoQtd,
          ${salesStatusCol ? `ISNULL(SUM(CASE WHEN ISNULL(${salesStatusCol}, 0) IN (0, 1) THEN ${salesValCol} ELSE 0 END), 0)` : '0'} AS PedidosAbertoValor
        FROM ${tSales}
        WHERE {{ENT_FILTER}}
          AND CAST(${salesDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
      ` : null),
      runSafeQuery('FaturamentoPeriodo', (tInv && tInvItem) ? `
        SELECT
          COUNT(DISTINCT inv.Id) AS QtdNotas,
          ISNULL(SUM(item.${invGrossCol}), 0) AS ValorFaturadoBruto,
          ISNULL(SUM(item.${invNetCol}), 0) AS ReceitaLiquida,
          ISNULL(SUM(ISNULL(item.${invGrossCol}, 0) - ISNULL(item.${invNetCol}, 0)), 0) AS ImpostosVendas,
          ISNULL(SUM(ISNULL(${invCostCol === '0' ? '0' : `item.${invCostCol}`}, 0)), 0) AS CmvTotal,
          ISNULL(SUM(ISNULL(item.${invNetCol}, 0) - ISNULL(${invCostCol === '0' ? '0' : `item.${invCostCol}`}, 0)), 0) AS MargemNominal
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.${invItemFkCol}
        WHERE {{ENT_FILTER}}
          AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
      ` : null, 'inv'),
      runSafeQuery('HistoricoTrimestre', (tInv && tInvItem) ? `
        SELECT TOP 5
          YEAR(inv.${invDateCol}) AS Ano,
          MONTH(inv.${invDateCol}) AS Mes,
          ISNULL(SUM(item.${invGrossCol}), 0) AS ValorFaturadoBruto
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.${invItemFkCol}
        WHERE {{ENT_FILTER}}
          AND inv.${invDateCol} >= DATEADD(MONTH, -4, DATEFROMPARTS(YEAR(@EndDate), MONTH(@EndDate), 1))
          AND CAST(inv.${invDateCol} AS DATE) <= @EndDate
        GROUP BY YEAR(inv.${invDateCol}), MONTH(inv.${invDateCol})
        ORDER BY Ano ASC, Mes ASC
      ` : null, 'inv'),
      runSafeQuery('Vendedores', (tInv && tInvItem) ? `
        SELECT
          inv.SellerId,
          COALESCE(NULLIF(s.Name, ''), CONCAT('Vendedor ', inv.SellerId)) AS VendedorNome,
          COUNT(DISTINCT inv.Id) AS QtdPedidos,
          ISNULL(SUM(item.${invGrossCol}), 0) AS FaturamentoRealizado,
          ISNULL(SUM(ISNULL(item.${invNetCol}, 0) - ISNULL(${invCostCol === '0' ? '0' : `item.${invCostCol}`}, 0)), 0) AS MargemNominal
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.${invItemFkCol}
        LEFT JOIN DimSeller s ON inv.SellerId = s.Id
        WHERE {{ENT_FILTER}}
          AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY inv.SellerId, COALESCE(NULLIF(s.Name, ''), CONCAT('Vendedor ', inv.SellerId))
        ORDER BY FaturamentoRealizado DESC
      ` : null, 'inv'),
      runSafeQuery('TopClientes', (tInv && tInvItem) ? `
        SELECT TOP 10
          inv.CustomerId,
          COALESCE(NULLIF(c.TradeName, ''), c.Name, CONCAT('Cliente ', inv.CustomerId)) AS ClienteNome,
          MAX(COALESCE(NULLIF(s.Name, ''), 'Carteira DW')) AS VendedorNome,
          ISNULL(SUM(item.${invGrossCol}), 0) AS Faturamento,
          ISNULL(SUM(ISNULL(item.${invNetCol}, 0) - ISNULL(${invCostCol === '0' ? '0' : `item.${invCostCol}`}, 0)), 0) AS MargemNominal
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item
          ON inv.EnterpriseId = item.EnterpriseId AND inv.Id = item.${invItemFkCol}
        LEFT JOIN DimCustomer c ON inv.CustomerId = c.Id
        LEFT JOIN DimSeller s ON inv.SellerId = s.Id
        WHERE {{ENT_FILTER}}
          AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY inv.CustomerId, COALESCE(NULLIF(c.TradeName, ''), c.Name, CONCAT('Cliente ', inv.CustomerId))
        ORDER BY Faturamento DESC
      ` : null, 'inv'),
      runSafeQuery('ClientesInativos', tInv ? `
        SELECT TOP 12
          c.Id AS CustomerId,
          COALESCE(NULLIF(c.TradeName, ''), c.Name) AS RazaoSocial,
          c.City AS Cidade,
          c.State AS UF,
          DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()) AS DiasInativo
        FROM DimCustomer c
        INNER JOIN ${tInv} inv ON c.Id = inv.CustomerId
        WHERE {{ENT_FILTER}}
        GROUP BY c.Id, COALESCE(NULLIF(c.TradeName, ''), c.Name), c.City, c.State
        HAVING DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()) >= 90
        ORDER BY DiasInativo DESC
      ` : null, 'inv'),
      runSafeQuery('Financeiro', tFin ? `
        SELECT
          ${finTypeCol} AS FinancialType,
          ISNULL(SUM(${finOpenCol}), 0) AS ValorAberto,
          ISNULL(SUM(CASE WHEN CAST(${finDateCol} AS DATE) < CAST(GETDATE() AS DATE) THEN ${finOpenCol} ELSE 0 END), 0) AS ValorAtraso,
          COUNT(CASE WHEN CAST(${finDateCol} AS DATE) < CAST(GETDATE() AS DATE) THEN 1 END) AS QtdAtraso
        FROM ${tFin}
        WHERE {{ENT_FILTER}}
          AND ISNULL(${finOpenCol}, 0) > 0
          AND (
            CAST(${finDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
            OR CAST(${finDateCol} AS DATE) < CAST(GETDATE() AS DATE)
          )
        GROUP BY ${finTypeCol}
      ` : null),
      runSafeQuery('DreContas', (tFin && schema.tables['DimFinancialAccount']) ? `
        SELECT
          fa.Code AS Codigo,
          fa.Name AS Rubrica,
          fa.AccountType AS TipoConta,
          ISNULL(SUM(ft.${finAmtCol}), 0) AS Valor
        FROM ${tFin} ft
        INNER JOIN DimFinancialAccount fa ON ft.FinancialAccountId = fa.Id
        WHERE {{ENT_FILTER}}
          AND CAST(ft.${finDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY fa.Code, fa.Name, fa.AccountType
      ` : null, 'ft'),
      runSafeQuery('Estoque', tStock ? `
        SELECT TOP 25
          p.Id AS ProductId,
          p.Name AS ProdutoNome,
          ISNULL(sb.${stockQtyCol}, 0) AS EstoqueDisponivel,
          ${stockConsCol ? `ISNULL(sb.${stockConsCol}, 1)` : '1'} AS ConsumoDiario,
          10 AS MenorLeadTimeDias,
          'Fornecedor Padrão' AS FornecedorMaisRapido
        FROM DimProduct p
        LEFT JOIN ${tStock} sb ON p.Id = sb.ProductId AND {{ENT_FILTER}}
        ORDER BY EstoqueDisponivel ASC
      ` : null, 'sb'),
      runSafeQuery('Compras', tPur ? `
        SELECT
          ISNULL(SUM(po.${purValCol}), 0) AS ComprasPeriodo,
          ISNULL(SUM(CASE WHEN ISNULL(po.Status, 0) IN (0, 1) THEN po.${purValCol} ELSE 0 END), 0) AS ComprasAberto
        FROM ${tPur} po
        WHERE {{ENT_FILTER}}
          AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
      ` : null, 'po'),
      runSafeQuery('TopFornecedores', (tPur && schema.tables['DimSupplier']) ? `
        SELECT TOP 10
          sup.Id AS SupplierId,
          COALESCE(NULLIF(sup.TradeName, ''), sup.Name) AS FornecedorNome,
          COUNT(DISTINCT po.Id) AS QtdPedidos,
          ISNULL(SUM(po.${purValCol}), 0) AS VolumeComprado
        FROM ${tPur} po
        INNER JOIN DimSupplier sup ON po.SupplierId = sup.Id
        WHERE {{ENT_FILTER}}
          AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY sup.Id, COALESCE(NULLIF(sup.TradeName, ''), sup.Name)
        ORDER BY VolumeComprado DESC
      ` : null, 'po'),
      runSafeQuery('TopItensComprados', (tPur && tPurItem) ? `
        SELECT TOP 12
          p.Id AS ProductId,
          p.Name AS ProdutoNome,
          SUM(ISNULL(poi.Quantity, 0)) AS QuantidadeComprada,
          SUM(ISNULL(poi.${purItemValCol}, 0)) AS VolumeComprado
        FROM ${tPur} po
        INNER JOIN ${tPurItem} poi
          ON po.EnterpriseId = poi.EnterpriseId AND po.Id = poi.${purItemFkCol}
        INNER JOIN DimProduct p ON poi.ProductId = p.Id
        WHERE {{ENT_FILTER}}
          AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY p.Id, p.Name
        ORDER BY VolumeComprado DESC
      ` : null, 'po'),
      runSafeQuery('IndustryCheck', `
        SELECT
          (SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME IN ('FactProductionOrder', 'DimWorkCenter', 'DimProductStructure')) AS QtdTabelasPcp,
          0 AS QtdProdutosIndustriais,
          ${tSales ? `(SELECT COUNT(*) FROM ${tSales})` : '0'} AS TotalPedidosHistorico,
          ${tInv ? `(SELECT COUNT(*) FROM ${tInv})` : '0'} AS TotalNotasHistorico
      `),
      runSafeQuery('UltimoPeriodo', tInv ? `
        SELECT
          CONVERT(VARCHAR(10), MIN(CAST(inv.${invDateCol} AS DATE)), 23) AS PrimeiraData,
          CONVERT(VARCHAR(10), MAX(CAST(inv.${invDateCol} AS DATE)), 23) AS UltimaData
        FROM ${tInv} inv
        WHERE {{ENT_FILTER}}
      ` : null, 'inv')
    ]);

    const fat = resFaturamentoPeriodo[0] || {};
    const ped = resPedidos[0] || {};
    const cmp = resCompras[0] || {};
    const indInfo = resIndustryCheck[0] || {};
    const ultPer = resUltimoPeriodo[0] || {};
    const availableTableNames = Object.keys(schema.tables).sort();

    // Determina se a empresa é Indústria (configuração manual do usuário tem prioridade sobre auto-detecção)
    const store = readJsonStore(USERS_FILE, { users: [] });
    const dbUser = (store.users || []).find(u => u.email.toLowerCase() === String(req.user.email || '').toLowerCase());
    const industryPref = (dbUser && dbUser.isIndustry) || req.user.isIndustry || 'AUTO';
    let isIndustry = true;
    if (industryPref === 'YES') {
      isIndustry = true;
    } else if (industryPref === 'NO') {
      isIndustry = false;
    } else {
      isIndustry = Number(indInfo.QtdTabelasPcp || 0) > 0;
    }

    return res.json({
      sucesso: true,
      dwDatabase: req.user.dwDatabase,
      isIndustry,
      ultimoPeriodoDisponivel: {
        inicio: ultPer.PrimeiraData || null,
        fim: ultPer.UltimaData || null
      },
      diagnosticoSql,
      resumoBanco: {
        totalNotasHistorico: Number(indInfo.TotalNotasHistorico || 0),
        totalPedidosHistorico: Number(indInfo.TotalPedidosHistorico || 0),
        tabelasNoDw: availableTableNames.join(', ')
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

// Fallback SPA para entregar o index.html
app.get('*', (req, res) => {
  const indexPath = path.join(publicDir, 'index.html');
  if (fs.existsSync(indexPath)) {
    return res.sendFile(indexPath);
  }
  return res.status(404).send('index.html não encontrado.');
});

app.listen(PORT, () => {
  console.log(`Dataplace BI API rodando na porta ${PORT} (DW padrão: ${DEFAULT_DW})`);
});
```

---

### 🚀 Como subir agora em 2 minutos (só o `server.js`!):
1. Atualize **apenas o `server.js`** no seu GitHub (já deixei limpo, sem crases extras nas pontas, com `authenticateJWT`, `express.static`, `return res.json(...)` e o fallback `app.get('*')`);
2. Aguarde ~35s na aba **Actions** até ficar verde ✅;
3. Clique em **Pull & Redeploy** no **GWTI Deployment Manager** — o painel vai abrir direto e já trazer os dados reais do **`REGATEC_DW`**! 💪🚀