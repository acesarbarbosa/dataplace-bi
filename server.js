require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const sql = require('mssql');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');

let helmet = null;
try { helmet = require('helmet'); } catch (e) { console.warn('[Dataplace BI] helmet opcional não instalado, seguindo sem.'); }

let rateLimit = null;
try { rateLimit = require('express-rate-limit'); } catch (e) { console.warn('[Dataplace BI] express-rate-limit opcional não instalado, seguindo sem.'); }

process.on('uncaughtException', (err) => {
  console.error('[Dataplace BI][uncaughtException]:', err);
});

process.on('unhandledRejection', (reason) => {
  console.error('[Dataplace BI][unhandledRejection]:', reason);
});

const app = express();
const PORT = Number(process.env.PORT || 5050);
const JWT_SECRET = process.env.JWT_SECRET || 'dataplace-bi-jwt-secret-key-2026';
const MASTER_CLIENT_KEY = process.env.MASTER_CLIENT_KEY || 'dataplace-master-key-2026';

const DATA_DIR = fs.existsSync('/usr/src/app/data') ? '/usr/src/app/data' : __dirname;
const USERS_FILE = path.join(DATA_DIR, 'users-store.json');
const GOALS_FILE = path.join(DATA_DIR, 'goals-store.json');
const DRE_MAP_FILE = path.join(DATA_DIR, 'dre-mapping.json');

const SUPER_ADMIN_EMAILS = ['cesar.barbosa@gwti.net'];

function readJsonFile(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (e) {
    return fallback;
  }
}

function writeJsonFile(filePath, data) {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
  } catch (e) {
    console.error('[Dataplace BI] Erro ao gravar arquivo JSON:', filePath, e.message);
  }
}

function buildDefaultUsers() {
  const defaultHash = bcrypt.hashSync('dataplace2026', 10);
  return [
    {
      nome: 'César Barbosa (GWTI Super Admin)',
      email: 'cesar.barbosa@gwti.net',
      passwordHash: defaultHash,
      dwDatabase: process.env.DB_DEFAULT_NAME || 'AMP_DW',
      role: 'ADMIN',
      isIndustry: 'AUTO',
      allowedEnterprises: ['ALL'],
      source: 'system'
    },
    {
      nome: 'César Barbosa (Dataplace)',
      email: 'cesar.barbosa@dataplace.com.br',
      passwordHash: defaultHash,
      dwDatabase: process.env.DB_DEFAULT_NAME || 'AMP_DW',
      role: 'ADMIN',
      isIndustry: 'AUTO',
      allowedEnterprises: ['ALL'],
      source: 'system'
    },
    {
      nome: 'Diretoria AMP',
      email: 'bi@amp.com.br',
      passwordHash: defaultHash,
      dwDatabase: 'AMP_DW',
      role: 'ADMIN',
      isIndustry: 'YES',
      allowedEnterprises: ['ALL'],
      source: 'app'
    },
    {
      nome: 'Diretoria Regatec',
      email: 'bi@regatec.com.br',
      passwordHash: defaultHash,
      dwDatabase: 'REGATEC_DW',
      role: 'ADMIN',
      isIndustry: 'NO',
      allowedEnterprises: ['ALL'],
      source: 'app'
    }
  ];
}

function getAllUsers() {
  const stored = readJsonFile(USERS_FILE, null);
  const defaults = buildDefaultUsers();
  if (!Array.isArray(stored) || stored.length === 0) {
    writeJsonFile(USERS_FILE, defaults);
    return defaults;
  }
  const byEmail = new Map();
  defaults.forEach(u => byEmail.set(u.email.toLowerCase(), u));
  stored.forEach(u => {
    if (u && u.email) {
      byEmail.set(u.email.toLowerCase(), u);
    }
  });
  return Array.from(byEmail.values());
}

const allowedOrigins = (process.env.CORS_ORIGINS || 'https://bi.dataplace.com.br,http://localhost:3000,http://localhost:5050')
  .split(',')
  .map(o => o.trim())
  .filter(Boolean);

if (helmet) {
  app.use(helmet({ contentSecurityPolicy: false }));
}
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
    return cb(null, true);
  },
  credentials: true
}));
app.use(express.json({ limit: '2mb' }));

const loginLimiter = rateLimit
  ? rateLimit({ windowMs: 15 * 60 * 1000, max: 40, standardHeaders: true, legacyHeaders: false })
  : (req, res, next) => next();

app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', service: 'dataplace-bi-api', timestamp: new Date().toISOString() });
});

function authenticateJWT(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) {
    return res.status(401).json({ sucesso: false, erro: 'Token JWT não informado.' });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (err) {
    return res.status(401).json({ sucesso: false, erro: 'Sessão expirada ou token inválido.' });
  }
}

function requireSuperAdmin(req, res, next) {
  const email = String(req.user?.email || '').trim().toLowerCase();
  if (!SUPER_ADMIN_EMAILS.includes(email)) {
    return res.status(403).json({ sucesso: false, erro: 'Acesso restrito ao Super Admin GWTI.' });
  }
  return next();
}

const poolsByDb = new Map();
const dwSchemaCache = new Map();

async function getPoolForDw(dbName) {
  const safeDb = String(dbName || process.env.DB_DEFAULT_NAME || 'AMP_DW').replace(/[^a-zA-Z0-9_-]/g, '');
  if (poolsByDb.has(safeDb)) {
    const existing = poolsByDb.get(safeDb);
    if (existing.connected) return existing;
    poolsByDb.delete(safeDb);
  }
  const config = {
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    server: process.env.DB_SERVER,
    port: Number(process.env.DB_PORT || 1433),
    database: safeDb,
    options: {
      encrypt: String(process.env.DB_ENCRYPT || 'false') === 'true',
      trustServerCertificate: String(process.env.DB_TRUST_CERT || 'true') === 'true'
    },
    pool: { max: 10, min: 0, idleTimeoutMillis: 30000 }
  };
  const pool = await new sql.ConnectionPool(config).connect();
  poolsByDb.set(safeDb, pool);
  return pool;
}

async function introspectDwSchema(pool, dbName) {
  if (dwSchemaCache.has(dbName)) return dwSchemaCache.get(dbName);
  const tables = {};
  try {
    const result = await pool.request().query(`
      SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME
      FROM INFORMATION_SCHEMA.COLUMNS
      WHERE TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA')
    `);
    for (const row of result.recordset || []) {
      const fullName = row.TABLE_SCHEMA && row.TABLE_SCHEMA.toLowerCase() !== 'dbo'
        ? `${row.TABLE_SCHEMA}.${row.TABLE_NAME}`
        : row.TABLE_NAME;
      if (!tables[fullName]) {
        tables[fullName] = { rawName: row.TABLE_NAME, schema: row.TABLE_SCHEMA, cols: new Set() };
      }
      tables[fullName].cols.add(row.COLUMN_NAME);
    }
  } catch (err) {
    console.error('[Dataplace BI] Erro ao introspecionar schema:', err.message);
  }

  const pickTable = (candidates) => {
    const names = Object.keys(tables);
    for (const cand of candidates) {
      const exact = names.find(n => n.toLowerCase() === cand.toLowerCase() || tables[n].rawName.toLowerCase() === cand.toLowerCase());
      if (exact) return exact;
    }
    return null;
  };

  const pickTableByPattern = (includeRegex, excludeRegex = null) => {
    const names = Object.keys(tables);
    return names.find(n => {
      const raw = tables[n].rawName;
      return includeRegex.test(raw) && (!excludeRegex || !excludeRegex.test(raw));
    }) || null;
  };

  const pickCol = (tableName, candidates) => {
    if (!tableName || !tables[tableName]) return null;
    const cols = Array.from(tables[tableName].cols);
    for (const cand of candidates) {
      const exact = cols.find(c => c.toLowerCase() === cand.toLowerCase());
      if (exact) return exact;
    }
    return null;
  };

  const info = { tables, pickTable, pickTableByPattern, pickCol };
  dwSchemaCache.set(dbName, info);
  return info;
}

function buildEnterpriseFilter(enterpriseId, allowedEnterprises = ['ALL'], tableAlias = '') {
  const prefix = tableAlias ? `${tableAlias}.` : '';
  const allowedList = Array.isArray(allowedEnterprises)
    ? allowedEnterprises.map(x => String(x).trim()).filter(Boolean)
    : ['ALL'];

  if (enterpriseId && enterpriseId !== 'CONSOLIDATED') {
    const safeId = Number(enterpriseId);
    if (!Number.isNaN(safeId)) {
      if (!allowedList.includes('ALL') && !allowedList.includes(String(safeId))) {
        return '1=0';
      }
      return `${prefix}EnterpriseId = ${safeId}`;
    }
  }

  if (!allowedList.includes('ALL') && allowedList.length > 0) {
    const numericIds = allowedList.map(id => Number(id)).filter(n => !Number.isNaN(n));
    if (numericIds.length > 0) {
      return `${prefix}EnterpriseId IN (${numericIds.join(',')})`;
    }
  }
  return '1=1';
}

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) {
      return res.status(400).json({ sucesso: false, erro: 'Informe e-mail e senha.' });
    }
    const cleanEmail = String(email).trim().toLowerCase();
    const users = getAllUsers();
    const user = users.find(u => String(u.email || '').trim().toLowerCase() === cleanEmail);

    if (!user) {
      return res.status(401).json({ sucesso: false, erro: 'Usuário não encontrado.' });
    }

    const validPass = await bcrypt.compare(String(password), user.passwordHash);
    if (!validPass) {
      return res.status(401).json({ sucesso: false, erro: 'Senha inválida.' });
    }

    const payload = {
      email: user.email,
      nome: user.nome,
      dwDatabase: user.dwDatabase || process.env.DB_DEFAULT_NAME || 'AMP_DW',
      role: user.role || 'ADMIN',
      isIndustry: user.isIndustry || 'AUTO',
      allowedEnterprises: user.allowedEnterprises || ['ALL']
    };

    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '12h' });
    return res.json({
      sucesso: true,
      token,
      dwDatabase: payload.dwDatabase,
      role: payload.role,
      nome: payload.nome
    });
  } catch (err) {
    console.error('[Dataplace BI] Erro login:', err);
    return res.status(500).json({ sucesso: false, erro: 'Erro interno na autenticação.' });
  }
});

app.post('/api/auth/token', loginLimiter, (req, res) => {
  const { clientKey, email, dwDatabase, role, allowedEnterprises } = req.body || {};
  if (clientKey !== MASTER_CLIENT_KEY) {
    return res.status(403).json({ sucesso: false, erro: 'Chave de integração inválida.' });
  }
  const payload = {
    email: email || 'erp-sso@dataplace.com.br',
    nome: 'Integração ERP',
    dwDatabase: dwDatabase || process.env.DB_DEFAULT_NAME || 'AMP_DW',
    role: role || 'ADMIN',
    isIndustry: 'AUTO',
    allowedEnterprises: allowedEnterprises || ['ALL']
  };
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '12h' });
  return res.json({ sucesso: true, token, dwDatabase: payload.dwDatabase });
});

app.get('/api/usuarios', authenticateJWT, requireSuperAdmin, (req, res) => {
  const users = getAllUsers().map(({ passwordHash, ...rest }) => rest);
  return res.json({ sucesso: true, usuarios: users });
});

app.post('/api/usuarios', authenticateJWT, requireSuperAdmin, async (req, res) => {
  try {
    const { nome, email, password, dwDatabase, role, isIndustry, allowedEnterprises } = req.body || {};
    if (!email || !dwDatabase) {
      return res.status(400).json({ sucesso: false, erro: 'E-mail e Banco DW são obrigatórios.' });
    }
    const cleanEmail = String(email).trim().toLowerCase();
    const users = getAllUsers();
    const idx = users.findIndex(u => String(u.email).trim().toLowerCase() === cleanEmail);

    const parsedEnterprises = Array.isArray(allowedEnterprises)
      ? allowedEnterprises
      : String(allowedEnterprises || 'ALL').split(',').map(s => s.trim()).filter(Boolean);

    const passwordHash = password && String(password).length >= 4
      ? await bcrypt.hash(String(password), 10)
      : (idx >= 0 ? users[idx].passwordHash : await bcrypt.hash('dataplace2026', 10));

    const record = {
      nome: nome || cleanEmail,
      email: cleanEmail,
      passwordHash,
      dwDatabase: String(dwDatabase).trim(),
      role: ['ADMIN', 'MANAGER', 'SELLER'].includes(role) ? role : 'ADMIN',
      isIndustry: ['YES', 'NO', 'AUTO'].includes(isIndustry) ? isIndustry : 'AUTO',
      allowedEnterprises: parsedEnterprises.length > 0 ? parsedEnterprises : ['ALL'],
      source: idx >= 0 && users[idx].source === 'system' ? 'system' : 'app'
    };

    if (idx >= 0) users[idx] = record;
    else users.push(record);

    writeJsonFile(USERS_FILE, users);
    return res.json({ sucesso: true });
  } catch (err) {
    return res.status(500).json({ sucesso: false, erro: err.message });
  }
});

app.delete('/api/usuarios/:email', authenticateJWT, requireSuperAdmin, (req, res) => {
  const targetEmail = decodeURIComponent(req.params.email || '').trim().toLowerCase();
  if (SUPER_ADMIN_EMAILS.includes(targetEmail)) {
    return res.status(400).json({ sucesso: false, erro: 'O Super Admin principal não pode ser excluído.' });
  }
  const users = getAllUsers().filter(u => String(u.email).trim().toLowerCase() !== targetEmail);
  writeJsonFile(USERS_FILE, users);
  return res.json({ sucesso: true });
});

app.get('/api/admin/backup', authenticateJWT, requireSuperAdmin, (req, res) => {
  const backup = {
    exportedAt: new Date().toISOString(),
    exportedBy: req.user.email,
    usuarios: getAllUsers(),
    metas: readJsonFile(GOALS_FILE, {}),
    dreMapeamento: readJsonFile(DRE_MAP_FILE, {})
  };
  res.setHeader('Content-Disposition', `attachment; filename="dataplace-bi-backup-${new Date().toISOString().slice(0, 10)}.json"`);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.send(JSON.stringify(backup, null, 2));
});

app.get('/api/empresas', authenticateJWT, async (req, res) => {
  try {
    const pool = await getPoolForDw(req.user.dwDatabase);
    const schema = await introspectDwSchema(pool, req.user.dwDatabase);
    const tEnt = schema.pickTable(['DimEnterprise', 'DimCompany', 'Enterprise']) || schema.pickTableByPattern(/Enterprise|Company/i);
    if (!tEnt) {
      return res.json({ sucesso: true, dwDatabase: req.user.dwDatabase, empresas: [] });
    }
    const entFilter = buildEnterpriseFilter('CONSOLIDATED', req.user.allowedEnterprises, '').replace(/EnterpriseId/g, 'Id');
    const result = await pool.request().query(`SELECT Id, Name, TradeName, Alias FROM ${tEnt} WHERE ${entFilter} ORDER BY Id`);
    return res.json({ sucesso: true, dwDatabase: req.user.dwDatabase, empresas: result.recordset || [] });
  } catch (err) {
    return res.status(500).json({ sucesso: false, erro: err.message });
  }
});

app.get('/api/metas', authenticateJWT, (req, res) => {
  const { enterpriseId = 'CONSOLIDATED', ano = '2026', mes = '12' } = req.query;
  const allGoals = readJsonFile(GOALS_FILE, {});
  const key = `${req.user.dwDatabase}::${enterpriseId}::${ano}-${String(mes).padStart(2, '0')}`;
  return res.json({ sucesso: true, metas: allGoals[key] || {} });
});

app.post('/api/metas', authenticateJWT, (req, res) => {
  const { enterpriseId = 'CONSOLIDATED', ano = '2026', mes = '12', metas = {} } = req.body || {};
  const allGoals = readJsonFile(GOALS_FILE, {});
  const key = `${req.user.dwDatabase}::${enterpriseId}::${ano}-${String(mes).padStart(2, '0')}`;
  allGoals[key] = metas;
  writeJsonFile(GOALS_FILE, allGoals);
  return res.json({ sucesso: true });
});

app.get('/api/dre/plano-contas', authenticateJWT, async (req, res) => {
  try {
    const { enterpriseId = 'CONSOLIDATED' } = req.query;
    const allMaps = readJsonFile(DRE_MAP_FILE, {});
    const mapKey = `${req.user.dwDatabase}::${enterpriseId}`;
    const mapeamento = allMaps[mapKey] || {};

    const pool = await getPoolForDw(req.user.dwDatabase);
    const schema = await introspectDwSchema(pool, req.user.dwDatabase);
    const tAcc = schema.pickTable(['DimFinancialAccount', 'DimAccount', 'FinancialAccount']) || schema.pickTableByPattern(/FinancialAccount|Account/i);
    if (!tAcc) {
      return res.json({ sucesso: true, contas: [], mapeamento });
    }
    const codeCol = schema.pickCol(tAcc, ['Code', 'AccountCode', 'Id']) || 'Id';
    const nameCol = schema.pickCol(tAcc, ['Name', 'Description', 'AccountName']) || 'Name';
    const typeCol = schema.pickCol(tAcc, ['AccountType', 'Type', 'Nature']);
    const result = await pool.request().query(`
      SELECT TOP 200
        CAST(${codeCol} AS VARCHAR(50)) AS Codigo,
        ${nameCol} AS Rubrica,
        ${typeCol ? `CAST(${typeCol} AS VARCHAR(30))` : `'Despesa'`} AS TipoConta,
        0 AS VolumeTotal
      FROM ${tAcc}
      ORDER BY ${codeCol}
    `);
    return res.json({ sucesso: true, contas: result.recordset || [], mapeamento });
  } catch (err) {
    return res.json({ sucesso: true, contas: [], mapeamento: {} });
  }
});

app.post('/api/dre/de-para', authenticateJWT, (req, res) => {
  const { enterpriseId = 'CONSOLIDATED', mapeamento = {} } = req.body || {};
  const allMaps = readJsonFile(DRE_MAP_FILE, {});
  const mapKey = `${req.user.dwDatabase}::${enterpriseId}`;
  allMaps[mapKey] = mapeamento;
  writeJsonFile(DRE_MAP_FILE, allMaps);
  return res.json({ sucesso: true });
});

app.get('/api/dashboard', authenticateJWT, async (req, res) => {
  try {
    const { enterpriseId = 'CONSOLIDATED', startDate, endDate } = req.query;
    const now = new Date();
    const defaultStart = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-01`;
    const defaultEnd = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate()).padStart(2, '0')}`;
    const sDate = startDate || defaultStart;
    const eDate = endDate || defaultEnd;

    const pool = await getPoolForDw(req.user.dwDatabase);
    const schema = await introspectDwSchema(pool, req.user.dwDatabase);
    const availableTableNames = Object.keys(schema.tables);

    const tInv = schema.pickTable(['FactInvoiceOrder', 'FactInvoice', 'FactBilling'])
      || schema.pickTableByPattern(/^Fact.*(Invoice|Billing)/i, /Item/i);
    const tInvItem = schema.pickTable(['FactInvoiceOrderItem', 'FactInvoiceItem', 'FactBillingItem'])
      || schema.pickTableByPattern(/^Fact.*(Invoice|Billing).*Item/i);
    const tSales = schema.pickTable(['FactSalesOrder', 'FactOrder', 'FactSales', 'FactSaleOrder', 'FactSale'])
      || schema.pickTableByPattern(/^Fact.*(Sales|Sale|Order)/i, /(Invoice|Purchase|Production|Item)/i);
    const tFin = schema.pickTable(['FactFinancialTitle', 'FactFinancialMovement', 'FactFinancial', 'FactAccountReceivable', 'FactReceivable', 'FactTitle'])
      || schema.pickTableByPattern(/^Fact.*(Financial|Title|Receivable|Payable|Account)/i, /Item/i);
    const tPur = schema.pickTable(['FactPurchaseOrder', 'FactPurchase', 'FactBuyOrder'])
      || schema.pickTableByPattern(/^Fact.*(Purchase|Buy)/i, /Item/i);
    const tPurItem = schema.pickTable(['FactPurchaseOrderItem', 'FactPurchaseItem', 'FactBuyOrderItem'])
      || schema.pickTableByPattern(/^Fact.*(Purchase|Buy).*Item/i);
    const tStock = schema.pickTable(['FactStockBalance', 'FactStock', 'FactInventory', 'FactProductBalance'])
      || schema.pickTableByPattern(/^Fact.*(Stock|Inventory|Balance)/i, /Movement/i);

    const tCust = schema.pickTable(['DimCustomer', 'Customer']) || schema.pickTableByPattern(/Customer/i);
    const tSeller = schema.pickTable(['DimSeller', 'Seller']) || schema.pickTableByPattern(/Seller/i);
    const tSupp = schema.pickTable(['DimSupplier', 'Supplier']) || schema.pickTableByPattern(/Supplier/i);
    const tProd = schema.pickTable(['DimProduct', 'Product']) || schema.pickTableByPattern(/Product/i, /Structure/i);
    const tAcc = schema.pickTable(['DimFinancialAccount', 'DimAccount']) || schema.pickTableByPattern(/FinancialAccount/i);

    const invDateCol = schema.pickCol(tInv, ['IssueDate', 'InvoiceDate', 'EmissionDate', 'BillingDate', 'Date', 'CreationDate']) || 'IssueDate';
    const invIdCol = schema.pickCol(tInv, ['Id', 'InvoiceOrderId', 'InvoiceId']) || 'Id';
    const invCustCol = schema.pickCol(tInv, ['CustomerId', 'ClientId']) || 'CustomerId';
    const invSellerCol = schema.pickCol(tInv, ['SellerId', 'SalespersonId']) || 'SellerId';

    const itemFkCol = schema.pickCol(tInvItem, ['InvoiceOrderId', 'InvoiceId', 'BillingId', 'OrderId']) || 'InvoiceOrderId';
    const itemProdCol = schema.pickCol(tInvItem, ['ProductId', 'ItemId']) || 'ProductId';
    const itemGrossCol = schema.pickCol(tInvItem, ['GrossValue', 'TotalValue', 'Value', 'Amount']) || 'GrossValue';
    const itemNetCol = schema.pickCol(tInvItem, ['NetValue', 'LiquidValue', itemGrossCol]) || itemGrossCol;
    const itemCostCol = schema.pickCol(tInvItem, ['CostValue', 'TotalCost', 'UnitCost']);

    const salesDateCol = schema.pickCol(tSales, ['CreationDate', 'OrderDate', 'IssueDate', 'Date']) || 'CreationDate';
    const salesValCol = schema.pickCol(tSales, ['GrossValue', 'TotalValue', 'NetValue', 'Value', 'Amount']) || 'GrossValue';
    const salesStatusCol = schema.pickCol(tSales, ['Status', 'OrderStatus']);

    const finDateCol = schema.pickCol(tFin, ['DueDate', 'MaturityDate', 'ExpirationDate', 'Date', 'IssueDate']) || 'DueDate';
    const finOpenCol = schema.pickCol(tFin, ['OpenAmount', 'BalanceAmount', 'PendingAmount', 'OpenValue', 'Balance', 'Amount']) || 'OpenAmount';
    const finTypeCol = schema.pickCol(tFin, ['FinancialType', 'Type', 'TitleType', 'Nature', 'OperationType', 'Direction']) || 'FinancialType';
    const finAccCol = schema.pickCol(tFin, ['FinancialAccountId', 'AccountId']);

    const purDateCol = schema.pickCol(tPur, ['CreationDate', 'IssueDate', 'OrderDate', 'Date']) || 'CreationDate';
    const purValCol = schema.pickCol(tPur, ['GrossValue', 'TotalValue', 'NetValue', 'Value', 'Amount']) || 'GrossValue';
    const purStatusCol = schema.pickCol(tPur, ['Status', 'OrderStatus']);
    const purSuppCol = schema.pickCol(tPur, ['SupplierId', 'ProviderId']) || 'SupplierId';
    const purIdCol = schema.pickCol(tPur, ['Id', 'PurchaseOrderId', 'PurchaseId']) || 'Id';

    const purItemFkCol = schema.pickCol(tPurItem, ['PurchaseOrderId', 'PurchaseId', 'BuyOrderId', 'OrderId']) || 'PurchaseOrderId';
    const purItemProdCol = schema.pickCol(tPurItem, ['ProductId', 'ItemId']) || 'ProductId';
    const purItemQtyCol = schema.pickCol(tPurItem, ['Quantity', 'Qty']) || 'Quantity';
    const purItemValCol = schema.pickCol(tPurItem, ['GrossValue', 'TotalValue', 'NetValue', 'Value', 'Amount']) || 'GrossValue';

    const stockQtyCol = schema.pickCol(tStock, ['AvailableQuantity', 'PhysicalQuantity', 'CurrentQuantity', 'Quantity', 'Balance', 'StockQuantity']) || 'AvailableQuantity';
    const stockConsCol = schema.pickCol(tStock, ['DailyConsumption', 'AverageConsumption', 'AvgConsumption', 'Consumption']);
    const stockProdCol = schema.pickCol(tStock, ['ProductId', 'ItemId']) || 'ProductId';
    const stockAvgCostCol = schema.pickCol(tStock, ['AverageCost', 'UnitCost', 'CostValue', 'LastCost', 'Cost']);
    const prodAvgCostCol = schema.pickCol(tProd, ['AverageCost', 'UnitCost', 'CostValue', 'LastCost', 'Cost']);

    const diagnosticoSql = [];
    const runSafeQuery = async (label, queryText) => {
      if (!queryText) return [];
      const entNoAlias = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, '');
      const entInv = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'inv');
      const entPo = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'po');
      const entSb = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'sb');
      const entFt = buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'ft');

      const finalSql = queryText
        .replace(/\{\{ENT_FILTER\}\}/g, entNoAlias)
        .replace(/\{\{ENT_INV\}\}/g, entInv)
        .replace(/\{\{ENT_PO\}\}/g, entPo)
        .replace(/\{\{ENT_SB\}\}/g, entSb)
        .replace(/\{\{ENT_FT\}\}/g, entFt);

      try {
        const request = pool.request();
        request.input('StartDate', sql.Date, sDate);
        request.input('EndDate', sql.Date, eDate);
        const r = await request.query(finalSql);
        return r.recordset || [];
      } catch (err) {
        diagnosticoSql.push(`${label}: ${err.message}`);
        return [];
      }
    };

    const marginExpr = itemCostCol
      ? `ISNULL(SUM(item.${itemNetCol} - item.${itemCostCol}), 0)`
      : `ISNULL(SUM(item.${itemNetCol} * 0.30), 0)`;
    const cmvExpr = itemCostCol
      ? `ISNULL(SUM(item.${itemCostCol}), 0)`
      : `ISNULL(SUM(item.${itemNetCol} * 0.70), 0)`;

    const avgCostSqlExpr = stockAvgCostCol
      ? `ISNULL(AVG(sb.${stockAvgCostCol}), 0)`
      : (prodAvgCostCol && tProd ? `ISNULL(MAX(p.${prodAvgCostCol}), 0)` : `0`);

    const [
      resPedidos,
      resFaturamento,
      resHistorico,
      resVendedores,
      resTopClientes,
      resInativos,
      resFinanceiro,
      resDre,
      resComprasResumo,
      resFornecedores,
      resTopItensComprados,
      resEstoque,
      resEstoqueParado,
      resUltimoPeriodo,
      resIndustryCheck,
      resResumoBanco
    ] = await Promise.all([
      runSafeQuery('Pedidos', tSales ? `
        SELECT
          COUNT(*) AS QtdEmitidos,
          ISNULL(SUM(${salesValCol}), 0) AS ValorEmitidos,
          ${salesStatusCol
            ? `COUNT(CASE WHEN ${salesStatusCol} IN (0, 1) THEN 1 END) AS QtdAberto,
               ISNULL(SUM(CASE WHEN ${salesStatusCol} IN (0, 1) THEN ${salesValCol} ELSE 0 END), 0) AS ValorAberto`
            : `0 AS QtdAberto, 0 AS ValorAberto`}
        FROM ${tSales}
        WHERE {{ENT_FILTER}}
          AND CAST(${salesDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
      ` : null),

      runSafeQuery('Faturamento', (tInv && tInvItem) ? `
        SELECT
          COUNT(DISTINCT inv.${invIdCol}) AS QtdNotas,
          ISNULL(SUM(item.${itemGrossCol}), 0) AS ValorBruto,
          ISNULL(SUM(item.${itemNetCol}), 0) AS ValorLiquido,
          ISNULL(SUM(item.${itemGrossCol} - item.${itemNetCol}), 0) AS ImpostosVendas,
          ${cmvExpr} AS CmvTotal,
          ${marginExpr} AS MargemNominal
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item ON item.${itemFkCol} = inv.${invIdCol}
        WHERE {{ENT_INV}}
          AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
      ` : null),

      runSafeQuery('HistoricoTrimestre', (tInv && tInvItem) ? `
        SELECT TOP 5
          YEAR(inv.${invDateCol}) AS Ano,
          MONTH(inv.${invDateCol}) AS Mes,
          ISNULL(SUM(item.${itemGrossCol}), 0) AS ValorFaturadoBruto
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item ON item.${itemFkCol} = inv.${invIdCol}
        WHERE {{ENT_INV}}
          AND inv.${invDateCol} IS NOT NULL
        GROUP BY YEAR(inv.${invDateCol}), MONTH(inv.${invDateCol})
        ORDER BY Ano DESC, Mes DESC
      ` : null),

      runSafeQuery('Vendedores', (tInv && tInvItem) ? `
        SELECT TOP 15
          inv.${invSellerCol} AS SellerId,
          ${tSeller ? `COALESCE(s.Name, 'Vendedor #' + CAST(inv.${invSellerCol} AS VARCHAR(20)))` : `'Vendedor #' + CAST(inv.${invSellerCol} AS VARCHAR(20))`} AS VendedorNome,
          COUNT(DISTINCT inv.${invIdCol}) AS QtdPedidos,
          ISNULL(SUM(item.${itemGrossCol}), 0) AS FaturamentoRealizado,
          ${marginExpr} AS MargemNominal
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item ON item.${itemFkCol} = inv.${invIdCol}
        ${tSeller ? `LEFT JOIN ${tSeller} s ON s.Id = inv.${invSellerCol}` : ''}
        WHERE {{ENT_INV}}
          AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY inv.${invSellerCol}${tSeller ? ', s.Name' : ''}
        ORDER BY FaturamentoRealizado DESC
      ` : null),

      runSafeQuery('TopClientes', (tInv && tInvItem) ? `
        SELECT TOP 10
          inv.${invCustCol} AS CustomerId,
          ${tCust ? `COALESCE(c.TradeName, c.Name, 'Cliente #' + CAST(inv.${invCustCol} AS VARCHAR(20)))` : `'Cliente #' + CAST(inv.${invCustCol} AS VARCHAR(20))`} AS ClienteNome,
          ${tSeller ? `COALESCE(s.Name, 'Carteira')` : `'Carteira'`} AS VendedorNome,
          ISNULL(SUM(item.${itemGrossCol}), 0) AS Faturamento,
          ${marginExpr} AS MargemNominal
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item ON item.${itemFkCol} = inv.${invIdCol}
        ${tCust ? `LEFT JOIN ${tCust} c ON c.Id = inv.${invCustCol}` : ''}
        ${tSeller ? `LEFT JOIN ${tSeller} s ON s.Id = inv.${invSellerCol}` : ''}
        WHERE {{ENT_INV}}
          AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY inv.${invCustCol}${tCust ? ', c.TradeName, c.Name' : ''}${tSeller ? ', s.Name' : ''}
        ORDER BY Faturamento DESC
      ` : null),

      runSafeQuery('ClientesInativos', (tInv && tCust) ? `
        SELECT TOP 10
          c.Id AS CustomerId,
          COALESCE(c.TradeName, c.Name) AS RazaoSocial,
          c.City AS Cidade,
          c.State AS UF,
          DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()) AS DiasInativo
        FROM ${tCust} c
        INNER JOIN ${tInv} inv ON inv.${invCustCol} = c.Id
        WHERE {{ENT_INV}}
        GROUP BY c.Id, c.TradeName, c.Name, c.City, c.State
        HAVING DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()) >= 90
        ORDER BY DiasInativo DESC
      ` : null),

      runSafeQuery('Financeiro', tFin ? `
        SELECT
          CAST(${finTypeCol} AS VARCHAR(50)) AS FinancialType,
          ISNULL(SUM(${finOpenCol}), 0) AS ValorAberto,
          ISNULL(SUM(CASE WHEN CAST(${finDateCol} AS DATE) < CAST(GETDATE() AS DATE) THEN ${finOpenCol} ELSE 0 END), 0) AS ValorAtraso,
          COUNT(CASE WHEN CAST(${finDateCol} AS DATE) < CAST(GETDATE() AS DATE) THEN 1 END) AS QtdAtraso
        FROM ${tFin}
        WHERE {{ENT_FILTER}}
          AND ISNULL(${finOpenCol}, 0) > 0
        GROUP BY CAST(${finTypeCol} AS VARCHAR(50))
      ` : null),

      runSafeQuery('DreContas', (tFin && tAcc && finAccCol) ? `
        SELECT
          CAST(acc.Code AS VARCHAR(50)) AS Codigo,
          acc.Name AS Rubrica,
          CAST(ft.${finTypeCol} AS VARCHAR(30)) AS TipoConta,
          ISNULL(SUM(ft.${finOpenCol}), 0) AS Valor
        FROM ${tFin} ft
        INNER JOIN ${tAcc} acc ON acc.Id = ft.${finAccCol}
        WHERE {{ENT_FT}}
          AND CAST(ft.${finDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY acc.Code, acc.Name, ft.${finTypeCol}
      ` : null),

      runSafeQuery('ComprasResumo', tPur ? `
        SELECT
          ISNULL(SUM(CASE WHEN CAST(${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate THEN ${purValCol} ELSE 0 END), 0) AS VolumePeriodo,
          ${purStatusCol
            ? `ISNULL(SUM(CASE WHEN ${purStatusCol} IN (0, 1) THEN ${purValCol} ELSE 0 END), 0) AS VolumeAberto`
            : `0 AS VolumeAberto`}
        FROM ${tPur}
        WHERE {{ENT_FILTER}}
      ` : null),

      runSafeQuery('Fornecedores', tPur ? `
        SELECT TOP 10
          po.${purSuppCol} AS SupplierId,
          ${tSupp ? `COALESCE(sup.TradeName, sup.Name, 'Fornecedor #' + CAST(po.${purSuppCol} AS VARCHAR(20)))` : `'Fornecedor #' + CAST(po.${purSuppCol} AS VARCHAR(20))`} AS FornecedorNome,
          ISNULL(SUM(po.${purValCol}), 0) AS VolumeComprado
        FROM ${tPur} po
        ${tSupp ? `LEFT JOIN ${tSupp} sup ON sup.Id = po.${purSuppCol}` : ''}
        WHERE {{ENT_PO}}
          AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY po.${purSuppCol}${tSupp ? ', sup.TradeName, sup.Name' : ''}
        ORDER BY VolumeComprado DESC
      ` : null),

      runSafeQuery('TopItensComprados', (tPur && tPurItem) ? `
        SELECT TOP 10
          poi.${purItemProdCol} AS ProductId,
          ${tProd ? `COALESCE(p.Name, 'Item #' + CAST(poi.${purItemProdCol} AS VARCHAR(20)))` : `'Item #' + CAST(poi.${purItemProdCol} AS VARCHAR(20))`} AS ProdutoNome,
          ISNULL(SUM(poi.${purItemQtyCol}), 0) AS QuantidadeComprada,
          ISNULL(SUM(poi.${purItemValCol}), 0) AS VolumeComprado
        FROM ${tPurItem} poi
        INNER JOIN ${tPur} po ON po.${purIdCol} = poi.${purItemFkCol}
        ${tProd ? `LEFT JOIN ${tProd} p ON p.Id = poi.${purItemProdCol}` : ''}
        WHERE {{ENT_PO}}
          AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY poi.${purItemProdCol}${tProd ? ', p.Name' : ''}
        ORDER BY VolumeComprado DESC
      ` : null),

      runSafeQuery('Estoque', tStock ? `
        SELECT TOP 25
          sb.${stockProdCol} AS ProductId,
          ${tProd ? `COALESCE(p.Name, 'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20)))` : `'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20))`} AS ProdutoNome,
          ISNULL(SUM(sb.${stockQtyCol}), 0) AS EstoqueDisponivel,
          ${avgCostSqlExpr} AS CustoMedioUnitario,
          ${stockConsCol ? `ISNULL(AVG(sb.${stockConsCol}), 1)` : `1`} AS ConsumoDiario,
          7 AS MenorLeadTimeDias,
          'Fornecedor Homologado' AS FornecedorMaisRapido
        FROM ${tStock} sb
        ${tProd ? `LEFT JOIN ${tProd} p ON p.Id = sb.${stockProdCol}` : ''}
        WHERE {{ENT_SB}}
        GROUP BY sb.${stockProdCol}${tProd ? ', p.Name' : ''}
        ORDER BY EstoqueDisponivel DESC
      ` : null),

      runSafeQuery('EstoqueParado', tStock ? `
        SELECT TOP 20
          sb.${stockProdCol} AS ProductId,
          ${tProd ? `COALESCE(p.Name, 'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20)))` : `'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20))`} AS ProdutoNome,
          ISNULL(SUM(sb.${stockQtyCol}), 0) AS EstoqueDisponivel,
          ${avgCostSqlExpr} AS CustoMedioUnitario,
          ISNULL(SUM(sb.${stockQtyCol}), 0) * (${avgCostSqlExpr}) AS ValorImobilizadoCustoMedio,
          ${(tInv && tInvItem) ? `ISNULL(DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()), 180)` : `120`} AS DiasSemGiro
        FROM ${tStock} sb
        ${tProd ? `LEFT JOIN ${tProd} p ON p.Id = sb.${stockProdCol}` : ''}
        ${(tInv && tInvItem) ? `
          LEFT JOIN ${tInvItem} item ON item.${itemProdCol} = sb.${stockProdCol}
          LEFT JOIN ${tInv} inv ON inv.${invIdCol} = item.${itemFkCol}
        ` : ''}
        WHERE {{ENT_SB}}
        GROUP BY sb.${stockProdCol}${tProd ? ', p.Name' : ''}
        HAVING ISNULL(SUM(sb.${stockQtyCol}), 0) > 0
          ${(tInv && tInvItem)
            ? `AND (MAX(inv.${invDateCol}) IS NULL OR DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()) >= 90)`
            : (stockConsCol ? `AND ISNULL(AVG(sb.${stockConsCol}), 0) <= 0.05` : ``)}
        ORDER BY ValorImobilizadoCustoMedio DESC, EstoqueDisponivel DESC
      ` : null),

      runSafeQuery('UltimoPeriodo', tInv ? `
        SELECT TOP 1 CONVERT(VARCHAR(10), MAX(${invDateCol}), 23) AS UltimaData
        FROM ${tInv}
        WHERE {{ENT_FILTER}}
      ` : null),

      runSafeQuery('IndustryCheck', `
        SELECT COUNT(*) AS HasProdTables
        FROM INFORMATION_SCHEMA.TABLES
        WHERE TABLE_NAME IN ('FactProductionOrder', 'DimWorkCenter', 'DimProductStructure')
      `),

      runSafeQuery('ResumoBanco', tInv ? `
        SELECT
          (SELECT COUNT(*) FROM ${tInv}) AS TotalNotasHistorico,
          ${tSales ? `(SELECT COUNT(*) FROM ${tSales})` : '0'} AS TotalPedidosHistorico
      ` : null)
    ]);

    const userIndustryFlag = req.user.isIndustry || 'AUTO';
    const hasProdTables = Number(resIndustryCheck[0]?.HasProdTables || 0) > 0;
    const isIndustry = userIndustryFlag === 'YES'
      ? true
      : (userIndustryFlag === 'NO' ? false : hasProdTables);

    const fat = resFaturamento[0] || {};
    const ped = resPedidos[0] || {};
    const comp = resComprasResumo[0] || {};
    const ultData = resUltimoPeriodo[0]?.UltimaData || null;
    const resBanco = resResumoBanco[0] || {};

    return res.json({
      sucesso: true,
      isIndustry,
      ultimoPeriodoDisponivel: ultData ? { fim: ultData } : null,
      resumoBanco: {
        totalNotasHistorico: Number(resBanco.TotalNotasHistorico || 0),
        totalPedidosHistorico: Number(resBanco.TotalPedidosHistorico || 0),
        tabelasMapeadas: { tInv, tInvItem, tSales, tFin, tPur, tPurItem, tStock },
        tabelasNoDw: availableTableNames.join(', ')
      },
      diagnosticoSql,
      dados: {
        vendas: {
          pedidosEmitidosQtd: Number(ped.QtdEmitidos || 0),
          pedidosEmitidosValor: Number(ped.ValorEmitidos || 0),
          pedidosAbertoQtd: Number(ped.QtdAberto || 0),
          pedidosAbertoValor: Number(ped.ValorAberto || 0),
          pedidos: Number(fat.QtdNotas || 0),
          mes: Number(fat.ValorBruto || 0),
          receitaLiquida: Number(fat.ValorLiquido || 0),
          impostosVendas: Number(fat.ImpostosVendas || 0),
          cmv: Number(fat.CmvTotal || 0),
          margemNominal: Number(fat.MargemNominal || 0),
          historicoTrimestre: [...resHistorico].reverse(),
          vendedores: resVendedores,
          topClientes: resTopClientes,
          inativos: resInativos
        },
        financeiro: {
          resumoAberto: resFinanceiro,
          dre: resDre
        },
        compras: {
          mes: Number(comp.VolumePeriodo || 0),
          aberto: Number(comp.VolumeAberto || 0),
          fornecedores: resFornecedores,
          topItens: resTopItensComprados
        },
        estoque: {
          itens: resEstoque,
          parados: resEstoqueParado
        }
      }
    });
  } catch (err) {
    console.error('[Dataplace BI] Erro /api/dashboard:', err);
    return res.status(500).json({ sucesso: false, erro: err.message });
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[Dataplace BI] Servidor rodando na porta ${PORT}`);
});