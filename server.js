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

const DATA_DIR = fs.existsSync('/usr/src/app/storage')
  ? '/usr/src/app/storage'
  : (fs.existsSync('/usr/src/app/data') ? '/usr/src/app/data' : __dirname);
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
  const initialPass = process.env.INITIAL_ADMIN_PASSWORD || require('crypto').randomBytes(16).toString('hex');
  const defaultHash = bcrypt.hashSync(initialPass, 12);
  const baseList = [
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

  try {
    if (process.env.BI_USERS_JSON) {
      const envUsers = JSON.parse(process.env.BI_USERS_JSON);
      if (Array.isArray(envUsers)) {
        envUsers.forEach(eu => {
          if (!eu || !eu.email) return;
          const clean = String(eu.email).trim().toLowerCase();
          const hash = eu.passwordHash || (eu.password ? bcrypt.hashSync(String(eu.password), 10) : defaultHash);
          const idx = baseList.findIndex(x => x.email === clean);
          const rec = {
            nome: eu.nome || clean,
            email: clean,
            passwordHash: hash,
            dwDatabase: eu.dwDatabase || process.env.DB_DEFAULT_NAME || 'AMP_DW',
            role: eu.role || 'ADMIN',
            isIndustry: eu.isIndustry || 'AUTO',
            allowedEnterprises: eu.allowedEnterprises || ['ALL'],
            source: 'system'
          };
          if (idx >= 0) baseList[idx] = rec;
          else baseList.push(rec);
        });
      }
    }
  } catch (e) {}

  return baseList;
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
  ? rateLimit({
      windowMs: 15 * 60 * 1000,
      max: 5,
      message: { sucesso: false, erro: 'Muitas tentativas de login. Aguarde 15 minutos e tente novamente.' },
      standardHeaders: true,
      legacyHeaders: false
    })
  : (req, res, next) => next();

// Proteção contra ataque distribuído (troca de IP) por e-mail
const EMAIL_FAIL_WINDOW_MS = 15 * 60 * 1000;
const EMAIL_FAIL_MAX_ATTEMPTS = 5;
const failedLoginByEmail = new Map();

function checkEmailLockout(email) {
  const rec = failedLoginByEmail.get(email);
  if (!rec) return { locked: false };
  const now = Date.now();
  if (now - rec.firstAttemptAt > EMAIL_FAIL_WINDOW_MS) {
    failedLoginByEmail.delete(email);
    return { locked: false };
  }
  if (rec.count >= EMAIL_FAIL_MAX_ATTEMPTS) {
    const minutesLeft = Math.max(1, Math.ceil((EMAIL_FAIL_WINDOW_MS - (now - rec.firstAttemptAt)) / 60000));
    return { locked: true, minutesLeft };
  }
  return { locked: false };
}

function registerEmailFailure(email) {
  const now = Date.now();
  const rec = failedLoginByEmail.get(email);
  if (!rec || now - rec.firstAttemptAt > EMAIL_FAIL_WINDOW_MS) {
    failedLoginByEmail.set(email, { count: 1, firstAttemptAt: now });
  } else {
    rec.count += 1;
    failedLoginByEmail.set(email, rec);
  }
}

function clearEmailFailures(email) {
  failedLoginByEmail.delete(email);
}

app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', service: 'dataplace-bi-api', dataDir: DATA_DIR, timestamp: new Date().toISOString() });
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
      SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE
      FROM INFORMATION_SCHEMA.COLUMNS
      WHERE TABLE_SCHEMA NOT IN ('sys', 'INFORMATION_SCHEMA')
    `);
    for (const row of result.recordset || []) {
      const fullName = row.TABLE_SCHEMA && row.TABLE_SCHEMA.toLowerCase() !== 'dbo'
        ? `${row.TABLE_SCHEMA}.${row.TABLE_NAME}`
        : row.TABLE_NAME;
      if (!tables[fullName]) {
        tables[fullName] = { rawName: row.TABLE_NAME, schema: row.TABLE_SCHEMA, cols: new Set(), colTypes: {} };
      }
      tables[fullName].cols.add(row.COLUMN_NAME);
      tables[fullName].colTypes[row.COLUMN_NAME] = String(row.DATA_TYPE || '').toLowerCase();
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

  const pickCol = (tableName, candidates, fallbackRegex = null) => {
    if (!tableName || !tables[tableName]) return null;
    const cols = Array.from(tables[tableName].cols);
    for (const cand of candidates) {
      const exact = cols.find(c => c.toLowerCase() === cand.toLowerCase());
      if (exact) return exact;
    }
    if (fallbackRegex) {
      const byPattern = cols.find(c => fallbackRegex.test(c) && !/id$/i.test(c));
      if (byPattern) return byPattern;
    }
    return null;
  };

  const hasCol = (tableName, colName) => {
    if (!tableName || !colName || !tables[tableName]) return false;
    return Array.from(tables[tableName].cols).some(c => c.toLowerCase() === colName.toLowerCase());
  };

  const getColsList = (tableName) => {
    if (!tableName || !tables[tableName]) return [];
    return Array.from(tables[tableName].cols);
  };

  const info = { tables, pickTable, pickTableByPattern, pickCol, hasCol, getColsList };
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

    const lock = checkEmailLockout(cleanEmail);
    if (lock.locked) {
      return res.status(429).json({
        sucesso: false,
        erro: `Conta temporariamente bloqueada por excesso de tentativas. Tente novamente em ${lock.minutesLeft} min.`
      });
    }

    const users = getAllUsers();
    const user = users.find(u => String(u.email || '').trim().toLowerCase() === cleanEmail);

    if (!user) {
      registerEmailFailure(cleanEmail);
      return res.status(401).json({ sucesso: false, erro: 'Credenciais inválidas.' });
    }

    let validPass = false;
    try {
      validPass = await bcrypt.compare(String(password), user.passwordHash);
    } catch (e) {
      validPass = false;
    }

    if (!validPass) {
      registerEmailFailure(cleanEmail);
      return res.status(401).json({ sucesso: false, erro: 'Credenciais inválidas.' });
    }

    clearEmailFailures(cleanEmail);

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
    const tAcc = schema.pickTable(['FactFinancialClassification', 'DimFinancialAccount', 'DimAccount', 'FinancialAccount'])
      || schema.pickTableByPattern(/FinancialClassification|FinancialAccount|Account/i);
    if (!tAcc) {
      return res.json({ sucesso: true, contas: [], mapeamento });
    }
    const codeCol = schema.pickCol(tAcc, ['Code', 'ClassificationCode', 'AccountCode', 'Id']) || 'Id';
    const nameCol = schema.pickCol(tAcc, ['Name', 'Description', 'ClassificationName', 'AccountName']) || 'Name';
    const typeCol = schema.pickCol(tAcc, ['AccountType', 'Type', 'Nature', 'OperationType']);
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
    const tSales = schema.pickTable(['FactOrder', 'FactSalesOrder', 'FactSales', 'FactSaleOrder', 'FactSale'])
      || schema.pickTableByPattern(/^Fact.*(Order|Sales|Sale)/i, /(Invoice|Purchase|Production|Item|Additional)/i);
    const tSalesItem = schema.pickTable(['FactOrderItem', 'FactSalesOrderItem', 'FactSaleItem'])
      || schema.pickTableByPattern(/^Fact.*(Order|Sales|Sale).*Item/i, /Additional/i);
    const tFin = schema.pickTable(['FactFinancial', 'FactFinancialTitle', 'FactFinancialMovement', 'FactAccountReceivable', 'FactTitle'])
      || schema.pickTableByPattern(/^Fact.*(Financial|Title|Receivable|Payable)/i, /(Classification|Item)/i);
    const tPur = schema.pickTable(['FactPurchaseOrder', 'FactPurchase', 'FactBuyOrder'])
      || schema.pickTableByPattern(/^Fact.*(Purchase|Buy)/i, /Item/i);
    const tPurItem = schema.pickTable(['FactPurchaseOrderItem', 'FactPurchaseItem', 'FactBuyOrderItem'])
      || schema.pickTableByPattern(/^Fact.*(Purchase|Buy).*Item/i);
    const tReceiptItem = schema.pickTable(['FactGoodsReceiptItem', 'FactReceiptItem']);
    const tStock = schema.pickTable(['FactInventory', 'FactStockBalance', 'FactStock', 'FactProductBalance'])
      || schema.pickTableByPattern(/^Fact.*(Inventory|Stock|Balance)/i, /Movement/i);

    const tCust = schema.pickTable(['DimCustomer', 'Customer']) || schema.pickTableByPattern(/Customer/i, /Additional/i);
    const tSeller = schema.pickTable(['DimSeller', 'Seller']) || schema.pickTableByPattern(/Seller/i, /Goal/i);
    const tSupp = schema.pickTable(['DimSupplier', 'Supplier']) || schema.pickTableByPattern(/Supplier/i, /Additional/i);
    const tProd = schema.pickTable(['DimProduct', 'Product']) || schema.pickTableByPattern(/Product/i, /(Structure|Additional|Similar|Supplier|TablePrice)/i);
    const tAcc = schema.pickTable(['FactFinancialClassification', 'DimFinancialAccount', 'DimAccount'])
      || schema.pickTableByPattern(/FinancialClassification|FinancialAccount/i);

    const invDateCol = schema.pickCol(tInv, ['ClosingDate', 'IssueDate', 'InvoiceDate', 'EmissionDate', 'BillingDate', 'CreationDate', 'Date'], /Date$/i);
    const invIdCol = schema.pickCol(tInv, ['Id', 'InvoiceOrderId', 'InvoiceId']) || 'Id';
    const invCustCol = schema.pickCol(tInv, ['CustomerId', 'ClientId']);
    const invSellerCol = schema.pickCol(tInv, ['SellerId', 'SalespersonId']);

    const itemFkCol = schema.pickCol(tInvItem, ['InvoiceOrderId', 'InvoiceId', 'BillingId', 'OrderId']) || 'InvoiceOrderId';
    const itemProdCol = schema.pickCol(tInvItem, ['ProductId', 'ItemId']);
    const itemGrossCol = schema.pickCol(tInvItem, ['GrossValue', 'TotalValue', 'ProductValue', 'SalesValue', 'Value', 'Amount'], /(Gross|Total|Value|Amount)/i);
    const itemNetCol = schema.pickCol(tInvItem, ['NetValue', 'LiquidValue', itemGrossCol], /(Net|Liquid|Value)/i) || itemGrossCol;
    const itemCostCol = schema.pickCol(tInvItem, ['CostValue', 'TotalCost', 'AverageCost', 'UnitCost'], /Cost/i);

    const salesIdCol = schema.pickCol(tSales, ['Id', 'OrderId', 'SalesOrderId']) || 'Id';
    const salesDateCol = schema.pickCol(tSales, ['CreationDate', 'OrderDate', 'IssueDate', 'ClosingDate', 'Date'], /Date$/i);
    const salesHeaderValCol = schema.pickCol(tSales, ['GrossValue', 'TotalValue', 'OrderValue', 'NetValue', 'SalesValue', 'Value', 'Amount'], /(Value|Amount|Total)/i);
    const salesItemFkCol = schema.pickCol(tSalesItem, ['OrderId', 'SalesOrderId', 'SaleOrderId']) || 'OrderId';
    const salesItemValCol = schema.pickCol(tSalesItem, ['GrossValue', 'SalesValue', 'TotalValue', 'NetValue', 'Value', 'Amount'], /(Value|Amount|Total)/i);
    const salesStatusCol = schema.pickCol(tSales, ['Status', 'OrderStatus', 'Situation'], /(Status|Situation)/i);

    const finDateCol = schema.pickCol(tFin, ['DueDate', 'MaturityDate', 'ExpirationDate', 'IssueDate', 'Date'], /Date$/i);
    const finPayDateCol = schema.pickCol(tFin, ['PaymentDate', 'SettlementDate', 'PaidDate']);
    const finDocStatusCol = schema.pickCol(tFin, ['DocumentStatus', 'Status']);
    const finOpenCol = schema.pickCol(tFin, ['OpenAmount', 'OpenValue', 'BalanceAmount', 'PendingAmount', 'RemainingAmount', 'Balance', 'NetAmount', 'TotalAmount', 'OriginalAmount', 'Amount', 'Value'], /(Open|Balance|Remaining|Amount|Value)/i);
    const finTypeCol = schema.pickCol(tFin, ['FinancialType', 'OperationType', 'EntryType', 'Type', 'TitleType', 'Nature', 'Direction'], /(Type|Nature|Direction)/i);
    const finAccCol = schema.pickCol(tFin, ['FinancialClassificationId', 'FinancialAccountId', 'ClassificationId', 'AccountId'], /(Classification|Account)Id$/i);

    const purIdCol = schema.pickCol(tPur, ['PurchaseOrderId', 'Id', 'PurchaseId']) || 'PurchaseOrderId';
    const purDateCol = schema.pickCol(tPur, ['OrderDate', 'CreationDate', 'IssueDate', 'Date'], /Date$/i);
    const purHeaderValCol = schema.pickCol(tPur, ['TotalAmount', 'GrossValue', 'TotalValue', 'OrderValue', 'NetValue', 'Value', 'Amount'], /(Value|Amount|Total)/i);
    const purStatusCol = schema.pickCol(tPur, ['Status', 'OrderStatus', 'Situation'], /(Status|Situation)/i);
    const purSuppCol = schema.pickCol(tPur, ['SupplierId', 'ProviderId']);
    const purItemFkCol = schema.pickCol(tPurItem, ['PurchaseOrderId', 'PurchaseId', 'BuyOrderId', 'OrderId']) || 'PurchaseOrderId';
    const purItemProdCol = schema.pickCol(tPurItem, ['ProductId', 'ItemId']);
    const purItemQtyCol = schema.pickCol(tPurItem, ['QuantityOrdered', 'Quantity', 'Qty'], /Qty|Quantity/i);
    const purItemValCol = schema.pickCol(tPurItem, ['TotalAmount', 'GrossValue', 'TotalValue', 'NetValue', 'Value', 'Amount'], /(Value|Amount|Total)/i);

    const stockQtyCol = schema.pickCol(tStock, ['AvailableStock', 'CurrentStock', 'AvailableQuantity', 'CurrentQuantity', 'PhysicalQuantity', 'StockQuantity', 'Quantity', 'Balance'], /(Quantity|Balance|Stock|OnHand)/i);
    const stockConsCol = schema.pickCol(tStock, ['DailyConsumption', 'AverageConsumption', 'AvgConsumption', 'Consumption'], /Consumption/i);
    const stockProdCol = schema.pickCol(tStock, ['ProductId', 'ItemId']);
    const stockAvgCostCol = schema.pickCol(tStock, ['AverageCost', 'UnitCost', 'CostValue', 'LastCost', 'Cost'], /Cost/i);
    const prodAvgCostCol = schema.pickCol(tProd, ['AverageCost', 'UnitCost', 'CostValue', 'LastCost', 'Cost'], /Cost/i);

    const diagnosticoSql = [];
    const runSafeQuery = async (label, tableName, queryText) => {
      if (!queryText || !tableName) return [];
      const hasEnt = schema.hasCol(tableName, 'EnterpriseId');
      const entNoAlias = hasEnt ? buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, '') : '1=1';
      const entInv = (tInv && schema.hasCol(tInv, 'EnterpriseId')) ? buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'inv') : '1=1';
      const entOrd = (tSales && schema.hasCol(tSales, 'EnterpriseId')) ? buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'ord') : '1=1';
      const entPo = (tPur && schema.hasCol(tPur, 'EnterpriseId')) ? buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'po') : '1=1';
      const entSb = (tStock && schema.hasCol(tStock, 'EnterpriseId')) ? buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'sb') : '1=1';
      const entFt = (tFin && schema.hasCol(tFin, 'EnterpriseId')) ? buildEnterpriseFilter(enterpriseId, req.user.allowedEnterprises, 'ft') : '1=1';

      const finalSql = queryText
        .replace(/\{\{ENT_FILTER\}\}/g, entNoAlias)
        .replace(/\{\{ENT_INV\}\}/g, entInv)
        .replace(/\{\{ENT_ORD\}\}/g, entOrd)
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

    const stockQtyNumExpr = (schema.hasCol(tStock, 'AvailableStock') && schema.hasCol(tStock, 'CurrentStock'))
      ? `COALESCE(
          NULLIF(TRY_CAST(REPLACE(LTRIM(RTRIM(CAST(sb.AvailableStock AS VARCHAR(50)))), ',', '.') AS DECIMAL(18,4)), 0),
          TRY_CAST(REPLACE(LTRIM(RTRIM(CAST(sb.CurrentStock AS VARCHAR(50)))), ',', '.') AS DECIMAL(18,4)),
          0
        )`
      : (stockQtyCol ? `ISNULL(TRY_CAST(REPLACE(LTRIM(RTRIM(CAST(sb.${stockQtyCol} AS VARCHAR(50)))), ',', '.') AS DECIMAL(18,4)), 0)` : `0`);

    const receiptCostCol = schema.pickCol(tReceiptItem, ['UnitCost', 'UnitAmount', 'UnitPrice', 'AverageCost'], /Cost|Amount|Price/i);
    const avgCostSqlExpr = stockAvgCostCol
      ? `ISNULL(AVG(TRY_CAST(REPLACE(CAST(sb.${stockAvgCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4))), 0)`
      : (prodAvgCostCol && tProd
        ? `ISNULL(MAX(TRY_CAST(REPLACE(CAST(p.${prodAvgCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4))), 0)`
        : ((tReceiptItem && receiptCostCol)
          ? `ISNULL((SELECT TOP 1 TRY_CAST(REPLACE(CAST(gri.${receiptCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)) FROM ${tReceiptItem} gri WHERE gri.ProductId = sb.${stockProdCol} AND TRY_CAST(REPLACE(CAST(gri.${receiptCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)) > 0), 0)`
          : `0`));

    const oiQtyCol = schema.pickCol(tSalesItem, ['Quantity', 'Qty', 'OrderedQuantity'], /Qty|Quantity/i);
    const oiPriceCol = schema.pickCol(tSalesItem, ['UnitPrice', 'Price', 'UnitValue', 'NetUnitPrice'], /Price|UnitValue/i);
    const salesItemNumExpr = (schema.hasCol(tSalesItem, 'SalesValue') || schema.hasCol(tSalesItem, 'GrossValue'))
      ? `COALESCE(
          ${schema.hasCol(tSalesItem, 'SalesValue') ? `NULLIF(TRY_CAST(REPLACE(LTRIM(RTRIM(CAST(oi.SalesValue AS VARCHAR(50)))), ',', '.') AS DECIMAL(18,4)), 0),` : ''}
          ${schema.hasCol(tSalesItem, 'GrossValue') ? `NULLIF(TRY_CAST(REPLACE(LTRIM(RTRIM(CAST(oi.GrossValue AS VARCHAR(50)))), ',', '.') AS DECIMAL(18,4)), 0),` : ''}
          ${schema.hasCol(tSalesItem, 'TablesValue') ? `NULLIF(TRY_CAST(REPLACE(LTRIM(RTRIM(CAST(oi.TablesValue AS VARCHAR(50)))), ',', '.') AS DECIMAL(18,4)), 0),` : ''}
          0
        )`
      : (salesItemValCol
        ? `ISNULL(TRY_CAST(REPLACE(LTRIM(RTRIM(CAST(oi.${salesItemValCol} AS VARCHAR(50)))), ',', '.') AS DECIMAL(18,4)), 0)`
        : ((oiQtyCol && oiPriceCol)
          ? `(ISNULL(TRY_CAST(REPLACE(CAST(oi.${oiQtyCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)), 0) * ISNULL(TRY_CAST(REPLACE(CAST(oi.${oiPriceCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)), 0))`
          : `0`));

    let pedidosSql = null;
    if (tSales && salesDateCol) {
      if (tSalesItem) {
        pedidosSql = `
          SELECT
            COUNT(DISTINCT ord.${salesIdCol}) AS QtdEmitidos,
            ISNULL(SUM(${salesItemNumExpr}), 0) AS ValorEmitidos,
            ${salesStatusCol
              ? `COUNT(DISTINCT CASE WHEN TRY_CAST(ord.${salesStatusCol} AS INT) IN (0, 1) OR CAST(ord.${salesStatusCol} AS VARCHAR(30)) IN ('Open', 'Pending', 'Aberto', 'Pendente') THEN ord.${salesIdCol} END) AS QtdAberto,
                 ISNULL(SUM(CASE WHEN TRY_CAST(ord.${salesStatusCol} AS INT) IN (0, 1) OR CAST(ord.${salesStatusCol} AS VARCHAR(30)) IN ('Open', 'Pending', 'Aberto', 'Pendente') THEN ${salesItemNumExpr} ELSE 0 END), 0) AS ValorAberto`
              : `0 AS QtdAberto, 0 AS ValorAberto`}
          FROM ${tSales} ord
          LEFT JOIN ${tSalesItem} oi ON oi.${salesItemFkCol} = ord.${salesIdCol}
          WHERE {{ENT_ORD}}
            AND CAST(ord.${salesDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        `;
      } else if (salesHeaderValCol) {
        pedidosSql = `
          SELECT
            COUNT(*) AS QtdEmitidos,
            ISNULL(SUM(TRY_CAST(REPLACE(CAST(${salesHeaderValCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4))), 0) AS ValorEmitidos,
            ${salesStatusCol
              ? `COUNT(CASE WHEN TRY_CAST(${salesStatusCol} AS INT) IN (0, 1) OR CAST(${salesStatusCol} AS VARCHAR(30)) IN ('Open', 'Pending', 'Aberto', 'Pendente') THEN 1 END) AS QtdAberto,
                 ISNULL(SUM(CASE WHEN TRY_CAST(${salesStatusCol} AS INT) IN (0, 1) OR CAST(${salesStatusCol} AS VARCHAR(30)) IN ('Open', 'Pending', 'Aberto', 'Pendente') THEN TRY_CAST(REPLACE(CAST(${salesHeaderValCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)) ELSE 0 END), 0) AS ValorAberto`
              : `0 AS QtdAberto, 0 AS ValorAberto`}
          FROM ${tSales}
          WHERE {{ENT_FILTER}}
            AND CAST(${salesDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        `;
      }
    }

    const purNotCanceledWhere = purStatusCol
      ? `AND CAST(${purStatusCol} AS VARCHAR(30)) NOT IN ('Canceled', 'Cancelado', 'Excluded', 'Excluido', '9')`
      : '';

    let comprasResumoSql = null;
    if (tPur && purDateCol) {
      if (purHeaderValCol) {
        comprasResumoSql = `
          SELECT
            ISNULL(SUM(CASE WHEN CAST(${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate THEN ${purHeaderValCol} ELSE 0 END), 0) AS VolumePeriodo,
            ${purStatusCol
              ? `ISNULL(SUM(CASE WHEN TRY_CAST(${purStatusCol} AS INT) IN (0, 1) OR CAST(${purStatusCol} AS VARCHAR(30)) IN ('Open', 'Pending', 'Aberto', 'Pendente') THEN ${purHeaderValCol} ELSE 0 END), 0) AS VolumeAberto`
              : `0 AS VolumeAberto`}
          FROM ${tPur}
          WHERE {{ENT_FILTER}}
            ${purNotCanceledWhere}
        `;
      } else if (tPurItem && purItemValCol) {
        comprasResumoSql = `
          SELECT
            ISNULL(SUM(CASE WHEN CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate THEN poi.${purItemValCol} ELSE 0 END), 0) AS VolumePeriodo,
            ${purStatusCol
              ? `ISNULL(SUM(CASE WHEN TRY_CAST(po.${purStatusCol} AS INT) IN (0, 1) OR CAST(po.${purStatusCol} AS VARCHAR(30)) IN ('Open', 'Pending', 'Aberto', 'Pendente') THEN poi.${purItemValCol} ELSE 0 END), 0) AS VolumeAberto`
              : `0 AS VolumeAberto`}
          FROM ${tPur} po
          INNER JOIN ${tPurItem} poi ON poi.${purItemFkCol} = po.${purIdCol}
          WHERE {{ENT_PO}}
            ${purNotCanceledWhere.replace(new RegExp(purStatusCol, 'g'), `po.${purStatusCol}`)}
        `;
      }
    }

    let fornecedoresSql = null;
    if (tPur && purDateCol && purSuppCol) {
      if (purHeaderValCol) {
        fornecedoresSql = `
          SELECT TOP 10
            po.${purSuppCol} AS SupplierId,
            ${tSupp ? `COALESCE(sup.TradeName, sup.Name, 'Fornecedor #' + CAST(po.${purSuppCol} AS VARCHAR(20)))` : `'Fornecedor #' + CAST(po.${purSuppCol} AS VARCHAR(20))`} AS FornecedorNome,
            ISNULL(SUM(po.${purHeaderValCol}), 0) AS VolumeComprado
          FROM ${tPur} po
          ${tSupp ? `LEFT JOIN ${tSupp} sup ON sup.Id = po.${purSuppCol}` : ''}
          WHERE {{ENT_PO}}
            AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
          GROUP BY po.${purSuppCol}${tSupp ? ', sup.TradeName, sup.Name' : ''}
          ORDER BY VolumeComprado DESC
        `;
      } else if (tPurItem && purItemValCol) {
        fornecedoresSql = `
          SELECT TOP 10
            po.${purSuppCol} AS SupplierId,
            ${tSupp ? `COALESCE(sup.TradeName, sup.Name, 'Fornecedor #' + CAST(po.${purSuppCol} AS VARCHAR(20)))` : `'Fornecedor #' + CAST(po.${purSuppCol} AS VARCHAR(20))`} AS FornecedorNome,
            ISNULL(SUM(poi.${purItemValCol}), 0) AS VolumeComprado
          FROM ${tPur} po
          INNER JOIN ${tPurItem} poi ON poi.${purItemFkCol} = po.${purIdCol}
          ${tSupp ? `LEFT JOIN ${tSupp} sup ON sup.Id = po.${purSuppCol}` : ''}
          WHERE {{ENT_PO}}
            AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
          GROUP BY po.${purSuppCol}${tSupp ? ', sup.TradeName, sup.Name' : ''}
          ORDER BY VolumeComprado DESC
        `;
      }
    }

    const finOpenWhere = [
      finPayDateCol ? `AND ${finPayDateCol} IS NULL` : '',
      finDocStatusCol ? `AND CAST(${finDocStatusCol} AS VARCHAR(30)) NOT IN ('Paid', 'Baixado', 'Liquidado', 'Cancelado', 'Canceled', 'Estornado', '2', '9')` : '',
      schema.hasCol(tFin, 'IsProvisional') ? `AND ISNULL(IsProvisional, 0) = 0` : ''
    ].filter(Boolean).join(' ');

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
      resEstoqueTotal,
      resDetalheFaturamento,
      resDetalhePedidos,
      resDetalhePagar,
      resDetalheCompras,
      resUltimoPeriodo,
      resIndustryCheck,
      resResumoBanco
    ] = await Promise.all([
      runSafeQuery('Pedidos', tSales, pedidosSql),

      runSafeQuery('Faturamento', tInv, (tInv && tInvItem && invDateCol && itemGrossCol) ? `
        SELECT
          COUNT(*) AS QtdNotas,
          ISNULL(SUM(ValorBruto), 0) AS ValorBruto,
          ISNULL(SUM(ValorLiquido), 0) AS ValorLiquido,
          ISNULL(SUM(ValorBruto - ValorLiquido), 0) AS ImpostosVendas,
          ISNULL(SUM(CmvTotal), 0) AS CmvTotal,
          ISNULL(SUM(MargemNominal), 0) AS MargemNominal
        FROM (
          SELECT
            CAST(inv.${invIdCol} AS VARCHAR(40)) AS DocId,
            ISNULL(SUM(item.${itemGrossCol}), 0) AS ValorBruto,
            ISNULL(SUM(item.${itemNetCol}), 0) AS ValorLiquido,
            ${cmvExpr} AS CmvTotal,
            ${marginExpr} AS MargemNominal
          FROM ${tInv} inv
          INNER JOIN ${tInvItem} item ON item.${itemFkCol} = inv.${invIdCol}
          WHERE {{ENT_INV}}
            AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
          GROUP BY inv.${invIdCol}
          ${(tSales && tSalesItem && schema.hasCol(tSales, 'ClosingDate') && schema.hasCol(tInv, 'SourceId')) ? `
          UNION ALL
          SELECT
            'PF-' + CAST(ord.${salesIdCol} AS VARCHAR(40)) AS DocId,
            ISNULL(SUM(${salesItemNumExpr}), 0) AS ValorBruto,
            ISNULL(SUM(${salesItemNumExpr}), 0) AS ValorLiquido,
            ISNULL(SUM(${salesItemNumExpr} * 0.70), 0) AS CmvTotal,
            ISNULL(SUM(${salesItemNumExpr} * 0.30), 0) AS MargemNominal
          FROM ${tSales} ord
          INNER JOIN ${tSalesItem} oi ON oi.${salesItemFkCol} = ord.${salesIdCol}
          WHERE {{ENT_ORD}}
            AND ord.ClosingDate IS NOT NULL
            AND CAST(ord.ClosingDate AS DATE) BETWEEN @StartDate AND @EndDate
            AND NOT EXISTS (
              SELECT 1 FROM ${tInv} inv2
              WHERE CAST(inv2.SourceId AS VARCHAR(40)) = CAST(ord.${salesIdCol} AS VARCHAR(40))
            )
          GROUP BY ord.${salesIdCol}
          ` : ''}
        ) AS FatUnificado
      ` : null),

      runSafeQuery('HistoricoTrimestre', tInv, (tInv && tInvItem && invDateCol && itemGrossCol) ? `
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

      runSafeQuery('Vendedores', tInv, (tInv && tInvItem && invDateCol && invSellerCol && itemGrossCol) ? `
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

      runSafeQuery('TopClientes', tInv, (tInv && tInvItem && invDateCol && invCustCol && itemGrossCol) ? `
        SELECT TOP 10
          inv.${invCustCol} AS CustomerId,
          ${tCust ? `COALESCE(c.TradeName, c.Name, 'Cliente #' + CAST(inv.${invCustCol} AS VARCHAR(20)))` : `'Cliente #' + CAST(inv.${invCustCol} AS VARCHAR(20))`} AS ClienteNome,
          ${tSeller && invSellerCol ? `COALESCE(s.Name, 'Carteira')` : `'Carteira'`} AS VendedorNome,
          ISNULL(SUM(item.${itemGrossCol}), 0) AS Faturamento,
          ${marginExpr} AS MargemNominal
        FROM ${tInv} inv
        INNER JOIN ${tInvItem} item ON item.${itemFkCol} = inv.${invIdCol}
        ${tCust ? `LEFT JOIN ${tCust} c ON c.Id = inv.${invCustCol}` : ''}
        ${tSeller && invSellerCol ? `LEFT JOIN ${tSeller} s ON s.Id = inv.${invSellerCol}` : ''}
        WHERE {{ENT_INV}}
          AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY inv.${invCustCol}${tCust ? ', c.TradeName, c.Name' : ''}${tSeller && invSellerCol ? ', s.Name' : ''}
        ORDER BY Faturamento DESC
      ` : null),

      runSafeQuery('ClientesInativos', tInv, (tInv && tCust && invDateCol && invCustCol) ? `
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

      runSafeQuery('Financeiro', tFin, (tFin && finOpenCol) ? `
        SELECT
          ${finTypeCol ? `CAST(${finTypeCol} AS VARCHAR(50))` : `'Receber'`} AS FinancialType,
          ${finDateCol
            ? `ISNULL(SUM(CASE WHEN CAST(${finDateCol} AS DATE) BETWEEN @StartDate AND @EndDate THEN ${finOpenCol} ELSE 0 END), 0) AS ValorAberto,
               ISNULL(SUM(CASE WHEN CAST(${finDateCol} AS DATE) < CAST(GETDATE() AS DATE) THEN ${finOpenCol} ELSE 0 END), 0) AS ValorAtraso,
               COUNT(CASE WHEN CAST(${finDateCol} AS DATE) < CAST(GETDATE() AS DATE) THEN 1 END) AS QtdAtraso`
            : `ISNULL(SUM(${finOpenCol}), 0) AS ValorAberto, 0 AS ValorAtraso, 0 AS QtdAtraso`}
        FROM ${tFin}
        WHERE {{ENT_FILTER}}
          AND ISNULL(${finOpenCol}, 0) > 0
          ${finOpenWhere}
        ${finTypeCol ? `GROUP BY CAST(${finTypeCol} AS VARCHAR(50))` : ''}
      ` : null),

      runSafeQuery('DreContas', tFin, (tFin && tAcc && finAccCol && finOpenCol && finDateCol) ? `
        SELECT
          CAST(acc.${schema.pickCol(tAcc, ['Code', 'ClassificationCode', 'AccountCode', 'Id']) || 'Id'} AS VARCHAR(50)) AS Codigo,
          acc.${schema.pickCol(tAcc, ['Name', 'Description', 'ClassificationName', 'AccountName']) || 'Name'} AS Rubrica,
          ${finTypeCol ? `CAST(ft.${finTypeCol} AS VARCHAR(30))` : `'Despesa'`} AS TipoConta,
          ISNULL(SUM(ft.${finOpenCol}), 0) AS Valor
        FROM ${tFin} ft
        INNER JOIN ${tAcc} acc ON acc.Id = ft.${finAccCol}
        WHERE {{ENT_FT}}
          AND CAST(ft.${finDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY acc.${schema.pickCol(tAcc, ['Code', 'ClassificationCode', 'AccountCode', 'Id']) || 'Id'}, acc.${schema.pickCol(tAcc, ['Name', 'Description', 'ClassificationName', 'AccountName']) || 'Name'}${finTypeCol ? `, ft.${finTypeCol}` : ''}
      ` : null),

      runSafeQuery('ComprasResumo', tPur, comprasResumoSql),

      runSafeQuery('Fornecedores', tPur, fornecedoresSql),

      runSafeQuery('TopItensComprados', tPur, (tPur && tPurItem && purDateCol && purItemProdCol) ? `
        SELECT TOP 10
          poi.${purItemProdCol} AS ProductId,
          ${tProd ? `COALESCE(p.Name, 'Item #' + CAST(poi.${purItemProdCol} AS VARCHAR(20)))` : `'Item #' + CAST(poi.${purItemProdCol} AS VARCHAR(20))`} AS ProdutoNome,
          ${purItemQtyCol ? `ISNULL(SUM(TRY_CAST(REPLACE(CAST(poi.${purItemQtyCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4))), 0)` : `COUNT(*)`} AS QuantidadeComprada,
          ISNULL(SUM(${purItemValCol
            ? `TRY_CAST(REPLACE(CAST(poi.${purItemValCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4))`
            : `(ISNULL(TRY_CAST(REPLACE(CAST(poi.${purItemQtyCol || '1'} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)), 0) * ISNULL(TRY_CAST(REPLACE(CAST(poi.${schema.pickCol(tPurItem, ['UnitPrice', 'Price', 'UnitValue', 'UnitCost'], /Price|Cost|Value/i) || '0'} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)), 0))`}), 0) AS VolumeComprado
        FROM ${tPurItem} poi
        INNER JOIN ${tPur} po ON po.${purIdCol} = poi.${purItemFkCol}
        ${tProd ? `LEFT JOIN ${tProd} p ON p.Id = poi.${purItemProdCol}` : ''}
        WHERE {{ENT_PO}}
          AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY poi.${purItemProdCol}${tProd ? ', p.Name' : ''}
        ORDER BY VolumeComprado DESC
      ` : null),

      runSafeQuery('Estoque', tStock, (tStock && stockProdCol && stockQtyCol) ? `
        SELECT TOP 25
          sb.${stockProdCol} AS ProductId,
          ${tProd ? `COALESCE(p.Name, 'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20)))` : `'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20))`} AS ProdutoNome,
          ISNULL(SUM(${stockQtyNumExpr}), 0) AS EstoqueDisponivel,
          ${avgCostSqlExpr} AS CustoMedioUnitario,
          ${stockConsCol ? `ISNULL(AVG(TRY_CAST(REPLACE(CAST(sb.${stockConsCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4))), 1)` : `1`} AS ConsumoDiario,
          7 AS MenorLeadTimeDias,
          'Fornecedor Homologado' AS FornecedorMaisRapido
        FROM ${tStock} sb
        ${tProd ? `LEFT JOIN ${tProd} p ON p.Id = sb.${stockProdCol}` : ''}
        WHERE {{ENT_SB}}
        GROUP BY sb.${stockProdCol}${tProd ? ', p.Name' : ''}
        ORDER BY EstoqueDisponivel DESC
      ` : null),

      runSafeQuery('EstoqueParado', tStock, (tStock && stockProdCol && stockQtyCol) ? `
        SELECT TOP 20
          sb.${stockProdCol} AS ProductId,
          ${tProd ? `COALESCE(p.Name, 'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20)))` : `'Produto #' + CAST(sb.${stockProdCol} AS VARCHAR(20))`} AS ProdutoNome,
          ISNULL(SUM(${stockQtyNumExpr}), 0) AS EstoqueDisponivel,
          ${avgCostSqlExpr} AS CustoMedioUnitario,
          ISNULL(SUM(${stockQtyNumExpr}), 0) * (${avgCostSqlExpr}) AS ValorImobilizadoCustoMedio,
          ${(tInv && tInvItem && invDateCol && itemProdCol) ? `ISNULL(DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()), 180)` : `120`} AS DiasSemGiro
        FROM ${tStock} sb
        ${tProd ? `LEFT JOIN ${tProd} p ON p.Id = sb.${stockProdCol}` : ''}
        ${(tInv && tInvItem && itemProdCol) ? `
          LEFT JOIN ${tInvItem} item ON item.${itemProdCol} = sb.${stockProdCol}
          LEFT JOIN ${tInv} inv ON inv.${invIdCol} = item.${itemFkCol}
        ` : ''}
        WHERE {{ENT_SB}}
        GROUP BY sb.${stockProdCol}${tProd ? ', p.Name' : ''}
        HAVING ISNULL(SUM(${stockQtyNumExpr}), 0) > 0
          ${(tInv && tInvItem && invDateCol && itemProdCol) ? `AND ISNULL(DATEDIFF(DAY, MAX(inv.${invDateCol}), GETDATE()), 180) >= 90` : ''}
        ORDER BY ValorImobilizadoCustoMedio DESC
      ` : null),

      runSafeQuery('EstoqueTotal', tStock, (tStock && stockProdCol && stockQtyCol) ? `
        SELECT
          COUNT(DISTINCT sb.${stockProdCol}) AS TotalSkus,
          ISNULL(SUM(${stockQtyNumExpr}), 0) AS TotalUnidades,
          ISNULL(SUM(
            CASE WHEN (${stockQtyNumExpr}) > 0
              THEN (${stockQtyNumExpr}) * ISNULL(costInfo.UnitCost, 0)
              ELSE 0
            END
          ), 0) AS ValorTotalEstoque
        FROM ${tStock} sb
        ${tProd ? `LEFT JOIN ${tProd} p ON p.Id = sb.${stockProdCol}` : ''}
        OUTER APPLY (
          ${stockAvgCostCol
            ? `SELECT TRY_CAST(REPLACE(CAST(sb.${stockAvgCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)) AS UnitCost`
            : (prodAvgCostCol && tProd
              ? `SELECT TRY_CAST(REPLACE(CAST(p.${prodAvgCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)) AS UnitCost`
              : ((tReceiptItem && receiptCostCol)
                ? `SELECT TOP 1 TRY_CAST(REPLACE(CAST(gri.${receiptCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)) AS UnitCost
                   FROM ${tReceiptItem} gri
                   WHERE gri.ProductId = sb.${stockProdCol}
                     AND TRY_CAST(REPLACE(CAST(gri.${receiptCostCol} AS VARCHAR(50)), ',', '.') AS DECIMAL(18,4)) > 0`
                : `SELECT CAST(0 AS DECIMAL(18,4)) AS UnitCost`))}
        ) costInfo
        WHERE {{ENT_SB}}
      ` : null),

      runSafeQuery('DetalheFaturamento', tInv, (tInv && tInvItem && invDateCol && itemGrossCol) ? `
        SELECT TOP 2000 * FROM (
          SELECT
            CAST(inv.${invIdCol} AS VARCHAR(40)) AS InvoiceId,
            'NF ' + ${schema.pickCol(tInv, ['InvoiceNumber', 'Number', 'DocumentNumber', 'NotaNumber']) ? `CAST(inv.${schema.pickCol(tInv, ['InvoiceNumber', 'Number', 'DocumentNumber', 'NotaNumber'])} AS VARCHAR(40))` : `CAST(inv.${invIdCol} AS VARCHAR(40))`} AS NumeroNota,
            ${schema.pickCol(tInv, ['SourceId', 'OrderId', 'SalesOrderId', 'OrderNumber']) ? `CAST(inv.${schema.pickCol(tInv, ['SourceId', 'OrderId', 'SalesOrderId', 'OrderNumber'])} AS VARCHAR(40))` : `''`} AS PedidoOrigem,
            CONVERT(VARCHAR(10), inv.${invDateCol}, 23) AS DataEmissao,
            ${tCust && invCustCol ? `COALESCE(c.TradeName, c.Name, 'Cliente #' + CAST(inv.${invCustCol} AS VARCHAR(20)))` : `'Cliente DW'`} AS ClienteNome,
            ${tSeller && invSellerCol ? `COALESCE(s.Name, 'Carteira')` : `'Carteira'`} AS VendedorNome,
            ${schema.pickCol(tInv, ['OperationTypeName', 'Status', 'InvoiceStatus']) ? `CAST(inv.${schema.pickCol(tInv, ['OperationTypeName', 'Status', 'InvoiceStatus'])} AS VARCHAR(50))` : `'Faturado (NF)'`} AS StatusOperacao,
            COUNT(*) AS QtdItens,
            ISNULL(SUM(item.${itemGrossCol}), 0) AS ValorBruto,
            ISNULL(SUM(item.${itemNetCol}), 0) AS ValorLiquido
          FROM ${tInv} inv
          INNER JOIN ${tInvItem} item ON item.${itemFkCol} = inv.${invIdCol}
          ${tCust && invCustCol ? `LEFT JOIN ${tCust} c ON c.Id = inv.${invCustCol}` : ''}
          ${tSeller && invSellerCol ? `LEFT JOIN ${tSeller} s ON s.Id = inv.${invSellerCol}` : ''}
          WHERE {{ENT_INV}}
            AND CAST(inv.${invDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
          GROUP BY inv.${invIdCol}, inv.${invDateCol}
            ${schema.pickCol(tInv, ['InvoiceNumber', 'Number', 'DocumentNumber', 'NotaNumber']) ? `, inv.${schema.pickCol(tInv, ['InvoiceNumber', 'Number', 'DocumentNumber', 'NotaNumber'])}` : ''}
            ${schema.pickCol(tInv, ['SourceId', 'OrderId', 'SalesOrderId', 'OrderNumber']) ? `, inv.${schema.pickCol(tInv, ['SourceId', 'OrderId', 'SalesOrderId', 'OrderNumber'])}` : ''}
            ${tCust && invCustCol ? `, inv.${invCustCol}, c.TradeName, c.Name` : ''}
            ${tSeller && invSellerCol ? `, inv.${invSellerCol}, s.Name` : ''}
            ${schema.pickCol(tInv, ['OperationTypeName', 'Status', 'InvoiceStatus']) ? `, inv.${schema.pickCol(tInv, ['OperationTypeName', 'Status', 'InvoiceStatus'])}` : ''}
          ${(tSales && tSalesItem && schema.hasCol(tSales, 'ClosingDate') && schema.hasCol(tInv, 'SourceId')) ? `
          UNION ALL
          SELECT
            'PF-' + CAST(ord.${salesIdCol} AS VARCHAR(40)) AS InvoiceId,
            'PF: ' + CAST(ord.${salesIdCol} AS VARCHAR(40)) AS NumeroNota,
            CAST(ord.${salesIdCol} AS VARCHAR(40)) AS PedidoOrigem,
            CONVERT(VARCHAR(10), ord.ClosingDate, 23) AS DataEmissao,
            ${tCust && schema.hasCol(tSales, 'CustomerId') ? `COALESCE(c2.TradeName, c2.Name, 'Cliente #' + CAST(ord.CustomerId AS VARCHAR(20)))` : `'Cliente DW'`} AS ClienteNome,
            ${tSeller && schema.hasCol(tSales, 'SellerId') ? `COALESCE(s2.Name, 'Carteira')` : `'Carteira'`} AS VendedorNome,
            'Pedido Faturado (PF)' AS StatusOperacao,
            COUNT(oi.ProductId) AS QtdItens,
            ISNULL(SUM(${salesItemNumExpr}), 0) AS ValorBruto,
            ISNULL(SUM(${salesItemNumExpr}), 0) AS ValorLiquido
          FROM ${tSales} ord
          INNER JOIN ${tSalesItem} oi ON oi.${salesItemFkCol} = ord.${salesIdCol}
          ${tCust && schema.hasCol(tSales, 'CustomerId') ? `LEFT JOIN ${tCust} c2 ON c2.Id = ord.CustomerId` : ''}
          ${tSeller && schema.hasCol(tSales, 'SellerId') ? `LEFT JOIN ${tSeller} s2 ON s2.Id = ord.SellerId` : ''}
          WHERE {{ENT_ORD}}
            AND ord.ClosingDate IS NOT NULL
            AND CAST(ord.ClosingDate AS DATE) BETWEEN @StartDate AND @EndDate
            AND NOT EXISTS (
              SELECT 1 FROM ${tInv} inv2
              WHERE CAST(inv2.SourceId AS VARCHAR(40)) = CAST(ord.${salesIdCol} AS VARCHAR(40))
            )
          GROUP BY ord.${salesIdCol}, ord.ClosingDate
            ${tCust && schema.hasCol(tSales, 'CustomerId') ? `, ord.CustomerId, c2.TradeName, c2.Name` : ''}
            ${tSeller && schema.hasCol(tSales, 'SellerId') ? `, ord.SellerId, s2.Name` : ''}
          ` : ''}
        ) AS Unificado
        ORDER BY ValorBruto DESC
      ` : null),

      runSafeQuery('DetalhePedidos', tSales, (tSales && salesDateCol) ? `
        SELECT TOP 500
          CAST(ord.${salesIdCol} AS VARCHAR(40)) AS DocId,
          CONVERT(VARCHAR(10), ord.${salesDateCol}, 23) AS DataDoc,
          ${tCust && schema.hasCol(tSales, 'CustomerId') ? `COALESCE(c.TradeName, c.Name, 'Cliente #' + CAST(ord.CustomerId AS VARCHAR(20)))` : `'Cliente DW'`} AS Parceiro,
          ${salesStatusCol ? `CAST(ord.${salesStatusCol} AS VARCHAR(40))` : `'N/D'`} AS StatusDoc,
          ${tSalesItem ? `ISNULL(SUM(${salesItemNumExpr}), 0)` : (salesHeaderValCol ? `ISNULL(ord.${salesHeaderValCol}, 0)` : `0`)} AS Valor
        FROM ${tSales} ord
        ${tSalesItem ? `LEFT JOIN ${tSalesItem} oi ON oi.${salesItemFkCol} = ord.${salesIdCol}` : ''}
        ${tCust && schema.hasCol(tSales, 'CustomerId') ? `LEFT JOIN ${tCust} c ON c.Id = ord.CustomerId` : ''}
        WHERE {{ENT_ORD}}
          AND CAST(ord.${salesDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
        GROUP BY ord.${salesIdCol}, ord.${salesDateCol}
          ${tCust && schema.hasCol(tSales, 'CustomerId') ? `, ord.CustomerId, c.TradeName, c.Name` : ''}
          ${salesStatusCol ? `, ord.${salesStatusCol}` : ''}
          ${(!tSalesItem && salesHeaderValCol) ? `, ord.${salesHeaderValCol}` : ''}
        ORDER BY Valor DESC
      ` : null),

      runSafeQuery('DetalhePagar', tFin, (tFin && finOpenCol && finDateCol && finTypeCol) ? `
        SELECT TOP 500
          CAST(${schema.pickCol(tFin, ['Id', 'DocumentNumber', 'TitleNumber']) || 'Id'} AS VARCHAR(40)) AS DocId,
          CONVERT(VARCHAR(10), ${finDateCol}, 23) AS DataDoc,
          ${schema.pickCol(tFin, ['Description', 'SupplierName', 'PartnerName', 'History']) ? `CAST(${schema.pickCol(tFin, ['Description', 'SupplierName', 'PartnerName', 'History'])} AS VARCHAR(120))` : `'Título a Pagar'`} AS Parceiro,
          ${finDocStatusCol ? `CAST(${finDocStatusCol} AS VARCHAR(40))` : `'Aberto'`} AS StatusDoc,
          ISNULL(${finOpenCol}, 0) AS Valor
        FROM ${tFin}
        WHERE {{ENT_FILTER}}
          AND ISNULL(${finOpenCol}, 0) > 0
          ${finOpenWhere}
          AND CAST(${finDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
          AND LOWER(CAST(${finTypeCol} AS VARCHAR(50))) NOT LIKE '%receb%'
          AND LOWER(CAST(${finTypeCol} AS VARCHAR(50))) NOT IN ('r', '1', 'c')
        ORDER BY Valor DESC
      ` : null),

      runSafeQuery('DetalheCompras', tPur, (tPur && purDateCol) ? `
        SELECT TOP 500
          CAST(po.${purIdCol} AS VARCHAR(40)) AS DocId,
          CONVERT(VARCHAR(10), po.${purDateCol}, 23) AS DataDoc,
          ${tSupp && purSuppCol ? `COALESCE(sup.TradeName, sup.Name, 'Fornecedor #' + CAST(po.${purSuppCol} AS VARCHAR(20)))` : `'Fornecedor DW'`} AS Parceiro,
          ${purStatusCol ? `CAST(po.${purStatusCol} AS VARCHAR(40))` : `'N/D'`} AS StatusDoc,
          ${purHeaderValCol ? `ISNULL(po.${purHeaderValCol}, 0)` : ((tPurItem && purItemValCol) ? `ISNULL(SUM(poi.${purItemValCol}), 0)` : `0`)} AS Valor
        FROM ${tPur} po
        ${(!purHeaderValCol && tPurItem && purItemValCol) ? `INNER JOIN ${tPurItem} poi ON poi.${purItemFkCol} = po.${purIdCol}` : ''}
        ${tSupp && purSuppCol ? `LEFT JOIN ${tSupp} sup ON sup.Id = po.${purSuppCol}` : ''}
        WHERE {{ENT_PO}}
          AND CAST(po.${purDateCol} AS DATE) BETWEEN @StartDate AND @EndDate
          ${purNotCanceledWhere.replace(new RegExp(purStatusCol, 'g'), `po.${purStatusCol}`)}
        ${(!purHeaderValCol && tPurItem && purItemValCol) ? `GROUP BY po.${purIdCol}, po.${purDateCol}${tSupp && purSuppCol ? `, po.${purSuppCol}, sup.TradeName, sup.Name` : ''}${purStatusCol ? `, po.${purStatusCol}` : ''}` : ''}
        ORDER BY Valor DESC
      ` : null),

      runSafeQuery('UltimoPeriodo', tInv, (tInv && invDateCol) ? `
        SELECT TOP 1 CONVERT(VARCHAR(10), MAX(${invDateCol}), 23) AS UltimaData
        FROM ${tInv}
        WHERE {{ENT_FILTER}}
      ` : null),

      runSafeQuery('IndustryCheck', 'INFORMATION_SCHEMA.TABLES', `
        SELECT COUNT(*) AS HasProdTables
        FROM INFORMATION_SCHEMA.TABLES
        WHERE TABLE_NAME IN ('FactProductionOrder', 'DimWorkCenter', 'DimProductStructure')
      `),

      runSafeQuery('ResumoBanco', tInv, tInv ? `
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
    const estTot = resEstoqueTotal[0] || {};
    const ultData = resUltimoPeriodo[0]?.UltimaData || null;
    const resBanco = resResumoBanco[0] || {};

    const colsResumo = [
      tInv ? `${tInv}[${schema.getColsList(tInv).join(',')}]` : '',
      tSalesItem ? `${tSalesItem}[${schema.getColsList(tSalesItem).join(',')}]` : '',
      tPurItem ? `${tPurItem}[${schema.getColsList(tPurItem).join(',')}]` : '',
      tStock ? `${tStock}[${schema.getColsList(tStock).join(',')}]` : ''
    ].filter(Boolean).join(' ; ');

    return res.json({
      sucesso: true,
      isIndustry,
      ultimoPeriodoDisponivel: ultData ? { fim: ultData } : null,
      resumoBanco: {
        totalNotasHistorico: Number(resBanco.TotalNotasHistorico || 0),
        totalPedidosHistorico: Number(resBanco.TotalPedidosHistorico || 0),
        tabelasMapeadas: { tInv, tInvItem, tSales, tSalesItem, tFin, tPur, tPurItem, tStock },
        tabelasNoDw: `${availableTableNames.join(', ')} | Colunas: ${colsResumo}`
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
          inativos: resInativos,
          detalheFaturamento: resDetalheFaturamento,
          detalhePedidos: resDetalhePedidos
        },
        financeiro: {
          resumoAberto: resFinanceiro,
          dre: resDre,
          detalhePagar: resDetalhePagar
        },
        compras: {
          mes: Number(comp.VolumePeriodo || 0),
          aberto: Number(comp.VolumeAberto || 0),
          fornecedores: resFornecedores,
          topItens: resTopItensComprados,
          detalheCompras: resDetalheCompras
        },
        estoque: {
          valorTotal: Number(estTot.ValorTotalEstoque || 0),
          totalSkus: Number(estTot.TotalSkus || 0),
          totalUnidades: Number(estTot.TotalUnidades || 0),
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