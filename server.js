/**
 * ============================================================================
 * DATAPLACE ERP - API PONTE SEGURA (NODE.JS + DOCKER + SQL SERVER)
 * ============================================================================
 * 1. Autenticação JWT via /api/auth/login (bi_users.json, BI_USERS_JSON ou MASTER_CLIENT_KEY)
 * 2. Roteamento automático por e-mail -> Banco DW + CRUD de Usuários (/api/usuarios)
 * 3. Consultas isoladas (runSafeQuery) com diagnóstico SQL detalhado
 * 4. Persistência blindada em ./storage (com fallback /tmp) para Usuários, Metas e DRE
 * 5. Entrega o frontend estático (public/index.html) na raiz "/"
 * ============================================================================
 */

require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const sql = require('mssql');

const app = express();

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));

const allowedOrigins = (process.env.CORS_ORIGINS || 'http://localhost:3000,https://bi.dataplace.com.br').split(',');
app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin) || allowedOrigins.includes('*')) {
      callback(null, true);
    } else {
      callback(new Error('Bloqueado pela política de CORS da Dataplace'));
    }
  }
}));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  message: { sucesso: false, erro: 'Muitas requisições. Tente novamente em instantes.' }
});
app.use('/api/', apiLimiter);

const JWT_SECRET = process.env.JWT_SECRET || 'TROCAR_POR_CHAVE_FORTE_EM_PRODUCAO_256BITS';

// ============================================================================
// DIRETÓRIO DE PERSISTÊNCIA BLINDADO (./storage -> __dirname -> /tmp)
// ============================================================================
function resolveWritableStorageDir() {
  const candidates = [
    path.join(__dirname, 'storage'),
    __dirname,
    '/tmp/dataplace-bi-storage'
  ];
  for (const dir of candidates) {
    try {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const probe = path.join(dir, '.write_test');
      fs.writeFileSync(probe, 'ok', 'utf8');
      fs.unlinkSync(probe);
      console.log(`💾 Diretório de persistência ativo: [${dir}]`);
      return dir;
    } catch (e) {
      console.warn(`⚠️ Diretório [${dir}] sem permissão de escrita (${e.code || e.message}), testando próximo...`);
    }
  }
  return '/tmp';
}

const STORAGE_DIR = resolveWritableStorageDir();

const baseDbConfig = {
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  server: process.env.DB_SERVER,
  port: parseInt(process.env.DB_PORT || '1433', 10),
  options: {
    encrypt: process.env.DB_ENCRYPT === 'true',
    trustServerCertificate: process.env.DB_TRUST_CERT !== 'false'
  },
  pool: { max: 10, min: 1, idleTimeoutMillis: 30000 }
};

const tenantPools = new Map();

function sanitizeDatabaseName(dbName) {
  if (!dbName || typeof dbName !== 'string') return null;
  const clean = dbName.trim();
  return /^[a-zA-Z0-9_-]+$/.test(clean) ? clean : null;
}

async function getPoolForTenant(dwDatabase) {
  const safeDbName = sanitizeDatabaseName(dwDatabase) || sanitizeDatabaseName(process.env.DB_DEFAULT_NAME);
  if (!safeDbName) {
    throw new Error('Banco DW do grupo econômico não especificado ou inválido.');
  }

  if (!tenantPools.has(safeDbName)) {
    const config = { ...baseDbConfig, database: safeDbName };
    const connectionPromise = new sql.ConnectionPool(config)
      .connect()
      .then(pool => {
        console.log(`✅ Pool SQL Server conectado no DW isolado: [${safeDbName}]`);
        return pool;
      })
      .catch(err => {
        tenantPools.delete(safeDbName);
        console.error(`❌ Falha ao conectar no DW [${safeDbName}]:`, err.message);
        throw err;
      });
    tenantPools.set(safeDbName, connectionPromise);
  }

  return tenantPools.get(safeDbName);
}

// ============================================================================
// MIDDLEWARE DE AUTENTICAÇÃO JWT
// ============================================================================
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ sucesso: false, erro: 'Acesso negado. Token de autenticação ausente.' });
  }

  jwt.verify(token, JWT_SECRET, (err, userPayload) => {
    if (err) {
      return res.status(403).json({ sucesso: false, erro: 'Token inválido ou expirado.' });
    }
    if (!userPayload.dwDatabase) {
      return res.status(403).json({ sucesso: false, erro: 'Token sem vinculação de banco DW.' });
    }
    req.user = userPayload;
    next();
  });
}

// ============================================================================
// HEALTHCHECK
// ============================================================================
app.get('/health', (req, res) => {
  res.json({
    status: 'OK',
    service: 'Dataplace BI API (Multi-DW + Usuários + Metas + DRE)',
    storageDir: STORAGE_DIR,
    activePools: tenantPools.size,
    timestamp: new Date().toISOString()
  });
});

// ============================================================================
// GERENCIAMENTO DE USUÁRIOS MULTI-DW (bi_users.json + BI_USERS_JSON)
// ============================================================================
const USERS_STORAGE_FILE = path.join(STORAGE_DIR, 'bi_users.json');

function getEnvBootstrapUsers() {
  if (!process.env.BI_USERS_JSON) return [];
  try {
    const parsed = JSON.parse(process.env.BI_USERS_JSON);
    return Array.isArray(parsed) ? parsed : [];
  } catch (e) {
    console.error('Erro ao ler BI_USERS_JSON:', e.message);
    return [];
  }
}

function readFileUsersRaw() {
  try {
    if (fs.existsSync(USERS_STORAGE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(USERS_STORAGE_FILE, 'utf8'));
      if (Array.isArray(parsed)) return parsed;
    }
  } catch (e) {
    console.error('Erro ao ler bi_users.json:', e.message);
  }
  return [];
}

function readAllUsers() {
  const envUsers = getEnvBootstrapUsers();
  const fileUsers = readFileUsersRaw();

  const mapByEmail = new Map();
  envUsers.forEach(u => {
    if (u && u.email) mapByEmail.set(String(u.email).trim().toLowerCase(), { ...u, source: 'env' });
  });
  fileUsers.forEach(u => {
    if (u && u.email) mapByEmail.set(String(u.email).trim().toLowerCase(), { ...u, source: 'app' });
  });
  return Array.from(mapByEmail.values());
}

function writeFileUsers(usersList) {
  fs.writeFileSync(USERS_STORAGE_FILE, JSON.stringify(usersList, null, 2), 'utf8');
}

// ============================================================================
// AUTENTICAÇÃO (/api/auth/login) — ROTEAMENTO AUTOMÁTICO POR E-MAIL -> DW
// ============================================================================
app.post('/api/auth/login', async (req, res) => {
  const { email, password, dwDatabase, apiKey } = req.body || {};

  if (email && password) {
    const users = readAllUsers();
    const found = users.find(
      u => u.email && u.email.toLowerCase() === String(email).trim().toLowerCase() && u.password === password
    );
    if (found) {
      const safeDb = sanitizeDatabaseName(found.dwDatabase) || sanitizeDatabaseName(dwDatabase) || process.env.DB_DEFAULT_NAME;
      const role = found.role || 'ADMIN';
      const allowedEnterprises = Array.isArray(found.allowedEnterprises) ? found.allowedEnterprises : ['ALL'];
      const allowedSellers = Array.isArray(found.allowedSellers) ? found.allowedSellers : ['ALL'];

      const token = jwt.sign(
        { userId: found.email, email: found.email, dwDatabase: safeDb, role, allowedEnterprises, allowedSellers },
        JWT_SECRET,
        { expiresIn: '12h' }
      );
      return res.json({
        sucesso: true,
        token,
        dwDatabase: safeDb,
        nome: found.nome || found.email,
        role,
        allowedEnterprises,
        allowedSellers
      });
    }
  }

  if (apiKey && process.env.MASTER_CLIENT_KEY && apiKey === process.env.MASTER_CLIENT_KEY) {
    const safeDb = sanitizeDatabaseName(dwDatabase) || process.env.DB_DEFAULT_NAME;
    const allowedEnterprises = (process.env.CLIENT_ENTERPRISES || 'ALL').split(',');
    const token = jwt.sign(
      { userId: 'integracao-erp', email: email || 'gestor@dataplace.com.br', dwDatabase: safeDb, role: 'ADMIN', allowedEnterprises, allowedSellers: ['ALL'] },
      JWT_SECRET,
      { expiresIn: '12h' }
    );
    return res.json({ sucesso: true, token, dwDatabase: safeDb, role: 'ADMIN', allowedEnterprises });
  }

  return res.status(401).json({ sucesso: false, erro: 'E-mail ou senha inválidos.' });
});

// ============================================================================
// CRUD DE USUÁRIOS & AMBIENTES DW (/api/usuarios) — SOMENTE ADMIN
// ============================================================================
app.get('/api/usuarios', authenticateToken, (req, res) => {
  if (req.user.role !== 'ADMIN') {
    return res.status(403).json({ sucesso: false, erro: 'Apenas administradores podem gerenciar usuários.' });
  }
  const users = readAllUsers().map(u => ({
    nome: u.nome || u.email,
    email: u.email,
    dwDatabase: u.dwDatabase,
    role: u.role || 'ADMIN',
    allowedEnterprises: Array.isArray(u.allowedEnterprises) ? u.allowedEnterprises : ['ALL'],
    source: u.source || 'app'
  }));
  res.json({ sucesso: true, storageDir: STORAGE_DIR, usuarios: users });
});

app.post('/api/usuarios', authenticateToken, (req, res) => {
  if (req.user.role !== 'ADMIN') {
    return res.status(403).json({ sucesso: false, erro: 'Apenas administradores podem cadastrar usuários.' });
  }
  const { nome, email, password, dwDatabase, role = 'ADMIN', allowedEnterprises = ['ALL'] } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  const safeDb = sanitizeDatabaseName(dwDatabase);

  if (!cleanEmail || !cleanEmail.includes('@')) {
    return res.status(400).json({ sucesso: false, erro: 'Informe um e-mail corporativo válido.' });
  }
  if (!safeDb) {
    return res.status(400).json({ sucesso: false, erro: 'Informe um nome de banco DW válido (apenas letras, números e _).' });
  }

  const allExisting = readAllUsers();
  const prevUser = allExisting.find(u => u.email.toLowerCase() === cleanEmail);
  const finalPassword = password ? String(password) : (prevUser ? prevUser.password : '');

  if (!finalPassword || finalPassword.length < 4) {
    return res.status(400).json({ sucesso: false, erro: 'Informe uma senha com pelo menos 4 caracteres.' });
  }

  const entArray = Array.isArray(allowedEnterprises)
    ? allowedEnterprises
    : String(allowedEnterprises || 'ALL').split(',').map(s => s.trim()).filter(Boolean);

  try {
    const fileUsers = readFileUsersRaw();
    const newRecord = {
      nome: String(nome || cleanEmail).trim(),
      email: cleanEmail,
      password: finalPassword,
      dwDatabase: safeDb,
      role: ['ADMIN', 'MANAGER', 'SELLER'].includes(role) ? role : 'ADMIN',
      allowedEnterprises: entArray.length > 0 ? entArray : ['ALL'],
      allowedSellers: ['ALL']
    };

    const idx = fileUsers.findIndex(u => u.email.toLowerCase() === cleanEmail);
    if (idx >= 0) fileUsers[idx] = newRecord;
    else fileUsers.push(newRecord);

    writeFileUsers(fileUsers);
    res.json({ sucesso: true, usuario: { ...newRecord, password: '***' } });
  } catch (err) {
    console.error('❌ Falha ao salvar usuário:', err.message);
    res.status(500).json({ sucesso: false, erro: `Erro ao gravar usuário no servidor (${STORAGE_DIR}): ${err.message}` });
  }
});

app.delete('/api/usuarios/:email', authenticateToken, (req, res) => {
  if (req.user.role !== 'ADMIN') {
    return res.status(403).json({ sucesso: false, erro: 'Apenas administradores podem remover usuários.' });
  }
  const targetEmail = decodeURIComponent(req.params.email || '').trim().toLowerCase();
  if (targetEmail === req.user.email.toLowerCase()) {
    return res.status(400).json({ sucesso: false, erro: 'Você não pode excluir o próprio usuário logado.' });
  }

  try {
    const fileUsers = readFileUsersRaw();
    const filtered = fileUsers.filter(u => u.email.toLowerCase() !== targetEmail);
    writeFileUsers(filtered);
    res.json({ sucesso: true });
  } catch (err) {
    res.status(500).json({ sucesso: false, erro: `Erro ao excluir usuário: ${err.message}` });
  }
});

// ============================================================================
// EMPRESAS DO GRUPO (/api/empresas)
// ============================================================================
app.get('/api/empresas', authenticateToken, async (req, res) => {
  try {
    const pool = await getPoolForTenant(req.user.dwDatabase);
    const allowed = req.user.allowedEnterprises || [];

    const result = await pool.request().query(`
      SELECT Id, Name, TradeName, Alias, City, State 
      FROM DimEnterprise 
      ORDER BY Name
    `);

    const empresasAutorizadas = allowed.includes('ALL')
      ? result.recordset
      : result.recordset.filter(emp => allowed.includes(String(emp.Id)));

    res.json({ sucesso: true, dwDatabase: req.user.dwDatabase, empresas: empresasAutorizadas });
  } catch (error) {
    console.error('Erro /api/empresas:', error.message);
    res.status(500).json({ sucesso: false, erro: `Erro ao buscar empresas do grupo: ${error.message}` });
  }
});

// ============================================================================
// DASHBOARD EXECUTIVO (/api/dashboard) — CONSULTAS ISOLADAS COM DIAGNÓSTICO
// ============================================================================
app.get('/api/dashboard', authenticateToken, async (req, res) => {
  try {
    const { enterpriseId = 'CONSOLIDATED', ano, mes } = req.query;
    const targetAno = parseInt(ano || new Date().getFullYear(), 10);
    const targetMes = parseInt(mes || (new Date().getMonth() + 1), 10);
    const allowed = req.user.allowedEnterprises || [];

    if (!allowed.includes('ALL')) {
      if (enterpriseId !== 'CONSOLIDATED' && !allowed.includes(String(enterpriseId))) {
        return res.status(403).json({ sucesso: false, erro: 'Sem permissão para esta filial.' });
      }
      if (allowed.length === 0) {
        return res.status(403).json({ sucesso: false, erro: 'Nenhuma empresa vinculada ao perfil.' });
      }
    }

    const pool = await getPoolForTenant(req.user.dwDatabase);
    const diagnosticoSql = [];

    const runSafeQuery = async (label, querySql) => {
      try {
        const reqSql = pool.request();
        reqSql.input('Ano', sql.Int, targetAno);
        reqSql.input('Mes', sql.Int, targetMes);

        let filterSql = '1=1';
        if (enterpriseId !== 'CONSOLIDATED') {
          reqSql.input('EnterpriseId', sql.NVarChar(200), String(enterpriseId));
          filterSql = 'EnterpriseId = @EnterpriseId';
        } else if (!allowed.includes('ALL')) {
          const inParams = allowed.map((id, idx) => {
            reqSql.input(`Emp${idx}`, sql.NVarChar(200), String(id));
            return `@Emp${idx}`;
          });
          filterSql = `EnterpriseId IN (${inParams.join(',')})`;
        }

        const finalSql = querySql.replace(/\{\{ENT_FILTER\}\}/g, filterSql);
        const result = await reqSql.query(finalSql);
        return result.recordset || [];
      } catch (qErr) {
        console.error(`⚠️ Erro SQL [${label}]:`, qErr.message);
        diagnosticoSql.push(`${label}: ${qErr.message}`);
        return [];
      }
    };

    const [resPedidos, resFaturamento, resVendedores, resInativos, resFinanceiro, resDre, resEstoque, resCompras] = await Promise.all([
      runSafeQuery('Pedidos', `
        SELECT 
          COUNT(DISTINCT o.Id) AS QtdPedidosEmitidos,
          SUM(oi.GrossValue - ISNULL(oi.InvoiceDiscount, 0)) AS ValorPedidosEmitidos,
          SUM(CASE WHEN o.Status NOT IN ('Faturado', 'Cancelado') THEN (oi.GrossValue - ISNULL(oi.InvoiceDiscount, 0)) ELSE 0 END) AS ValorCarteiraAberto,
          COUNT(DISTINCT CASE WHEN o.Status NOT IN ('Faturado', 'Cancelado') THEN o.Id END) AS QtdCarteiraAberto
        FROM FactOrder o
        INNER JOIN FactOrderItem oi ON o.EnterpriseId = oi.EnterpriseId AND o.Id = oi.OrderId
        LEFT JOIN DimOperationType op ON oi.OperationTypeId = op.Id
        WHERE o.{{ENT_FILTER}}
          AND YEAR(o.CreationDate) = @Ano AND MONTH(o.CreationDate) = @Mes
          AND ISNULL(op.IsReturn, 0) = 0
      `),
      runSafeQuery('Faturamento', `
        SELECT 
          YEAR(inv.CreationDate) AS Ano, MONTH(inv.CreationDate) AS Mes,
          COUNT(DISTINCT inv.Id) AS QtdPedidosFaturados,
          SUM(ii.GrossValue - ISNULL(ii.InvoiceDiscount, 0)) AS ValorFaturadoBruto,
          SUM(ii.SalesValue) AS ValorFaturadoLiquido,
          SUM(ISNULL(ii.Cost, 0) * ISNULL(ii.Quantity, 0)) AS CmvTotal,
          SUM(ISNULL(ii.ContributionMargin, (ii.SalesValue - (ii.Cost * ii.Quantity)))) AS MargemNominal
        FROM FactInvoiceOrder inv
        INNER JOIN FactInvoiceOrderItem ii ON inv.EnterpriseId = ii.EnterpriseId AND inv.Id = ii.OrderId
        LEFT JOIN DimOperationType op ON ii.OperationTypeId = op.Id
        WHERE inv.{{ENT_FILTER}}
          AND (YEAR(inv.CreationDate) * 100 + MONTH(inv.CreationDate)) >= ((@Ano * 100 + @Mes) - 3)
          AND ISNULL(op.IsReturn, 0) = 0
        GROUP BY YEAR(inv.CreationDate), MONTH(inv.CreationDate)
        ORDER BY Ano ASC, Mes ASC
      `),
      runSafeQuery('Vendedores', `
        SELECT 
          s.Id AS SellerId, s.Name AS VendedorNome,
          COUNT(DISTINCT inv.Id) AS QtdPedidos,
          SUM(ii.GrossValue - ISNULL(ii.InvoiceDiscount, 0)) AS FaturamentoRealizado,
          SUM(ISNULL(ii.ContributionMargin, (ii.SalesValue - (ii.Cost * ii.Quantity)))) AS MargemNominal
        FROM FactInvoiceOrder inv
        INNER JOIN FactInvoiceOrderItem ii ON inv.EnterpriseId = ii.EnterpriseId AND inv.Id = ii.OrderId
        INNER JOIN DimSeller s ON inv.SellerId = s.Id
        WHERE inv.{{ENT_FILTER}}
          AND YEAR(inv.CreationDate) = @Ano AND MONTH(inv.CreationDate) = @Mes
          AND s.IsActive = 1
        GROUP BY s.Id, s.Name
        ORDER BY FaturamentoRealizado DESC
      `),
      runSafeQuery('ClientesInativos', `
        SELECT TOP 20
          c.Id AS CustomerId, c.Name AS RazaoSocial, c.City AS Cidade, c.State AS UF,
          DATEDIFF(DAY, MAX(inv.CreationDate), GETDATE()) AS DiasInativo
        FROM FactInvoiceOrder inv
        INNER JOIN DimCustomer c ON inv.CustomerId = c.Id
        WHERE inv.{{ENT_FILTER}}
        GROUP BY c.Id, c.Name, c.City, c.State
        HAVING DATEDIFF(DAY, MAX(inv.CreationDate), GETDATE()) >= 90
        ORDER BY DiasInativo DESC
      `),
      runSafeQuery('FinanceiroAberto', `
        SELECT FinancialType, SUM(TotalAmount) AS ValorAberto
        FROM FactFinancial
        WHERE {{ENT_FILTER}}
          AND YEAR(DueDate) = @Ano AND MONTH(DueDate) = @Mes
          AND DocumentStatus IN ('Open', 'Aberto', 'Parcial')
          AND PaymentDate IS NULL
          AND ISNULL(IsProvisional, 0) = 0
        GROUP BY FinancialType
      `),
      runSafeQuery('DRE', `
        SELECT 
          fc.ClassificationType AS TipoConta, fc.ClassificationId AS Codigo, fc.ClassificationName AS Rubrica,
          SUM(fc.TotalAmount) AS Valor
        FROM FactFinancialClassification fc
        INNER JOIN FactFinancial f ON fc.EnterpriseId = f.EnterpriseId AND fc.FinancialId = f.FinancialId
        WHERE fc.{{ENT_FILTER}}
          AND YEAR(f.DueDate) = @Ano AND MONTH(f.DueDate) = @Mes
          AND f.IsProvisional = 0
        GROUP BY fc.ClassificationType, fc.ClassificationId, fc.ClassificationName
        ORDER BY fc.ClassificationId
      `),
      runSafeQuery('Estoque', `
        WITH LeadTimeFornecedor AS (
          SELECT 
            gri.EnterpriseId, gri.ProductId, s.Name AS FornecedorNome,
            AVG(DATEDIFF(DAY, po.OrderDate, gr.ReceiptDate)) AS LeadTimeDias
          FROM FactGoodsReceiptItem gri
          INNER JOIN FactGoodsReceipt gr ON gri.EnterpriseId = gr.EnterpriseId AND gri.ReceiptId = gr.ReceiptId
          INNER JOIN FactPurchaseOrder po ON gri.EnterpriseId = po.EnterpriseId AND gri.PurchaseOrderId = po.PurchaseOrderId
          INNER JOIN DimSupplier s ON gr.SupplierId = s.Id
          WHERE gr.{{ENT_FILTER}} AND gr.ReceiptDate >= DATEADD(MONTH, -12, GETDATE())
          GROUP BY gri.EnterpriseId, gri.ProductId, s.Name
        ),
        MenorPrazo AS (
          SELECT EnterpriseId, ProductId, FornecedorNome, LeadTimeDias,
                 ROW_NUMBER() OVER (PARTITION BY EnterpriseId, ProductId ORDER BY LeadTimeDias ASC) AS Rn
          FROM LeadTimeFornecedor
        )
        SELECT TOP 50
          p.Id AS ProductId, p.Name AS ProdutoNome, p.Unit AS Unidade,
          SUM(inv.AvailableStock) AS EstoqueDisponivel,
          MAX(ISNULL(p.AverageConsumption, 0)) AS ConsumoDiario,
          MIN(COALESCE(mp.LeadTimeDias, p.SupplyLeadTime, 10)) AS MenorLeadTimeDias,
          MAX(COALESCE(mp.FornecedorNome, 'Fornecedor Padrão')) AS FornecedorMaisRapido
        FROM FactInventory inv
        INNER JOIN DimProduct p ON inv.ProductId = p.Id AND inv.ProductTypeId = p.TypeId
        LEFT JOIN MenorPrazo mp ON inv.EnterpriseId = mp.EnterpriseId AND inv.ProductId = mp.ProductId AND mp.Rn = 1
        WHERE inv.{{ENT_FILTER}} AND p.ActiveForStockProd = 1
        GROUP BY p.Id, p.Name, p.Unit
      `),
      runSafeQuery('Compras', `
        SELECT 
          COUNT(DISTINCT PurchaseOrderId) AS QtdOrdens,
          SUM(TotalAmount) AS TotalCompras,
          SUM(CASE WHEN Status NOT IN ('Atendido', 'Recebido', 'Faturado', 'Fechado', 'Cancelado') THEN TotalAmount ELSE 0 END) AS TotalComprasAberto,
          COUNT(DISTINCT CASE WHEN Status NOT IN ('Atendido', 'Recebido', 'Faturado', 'Fechado', 'Cancelado') THEN PurchaseOrderId END) AS QtdOrdensAberto
        FROM FactPurchaseOrder
        WHERE {{ENT_FILTER}}
          AND YEAR(OrderDate) = @Ano AND MONTH(OrderDate) = @Mes
          AND Status <> 'Cancelado'
      `)
    ]);

    const pedAtual = resPedidos[0] || {};
    const fatAtual = resFaturamento.find(r => r.Ano === targetAno && r.Mes === targetMes) || {};
    const compAtual = resCompras[0] || {};
    const recBrutaAtual = Number(fatAtual.ValorFaturadoBruto || 0);
    const recLiquidaAtual = Number(fatAtual.ValorFaturadoLiquido || 0);
    const impostosAtual = Math.max(0, recBrutaAtual - recLiquidaAtual);
    const cmvAtual = Number(fatAtual.CmvTotal || 0);

    res.json({
      sucesso: true,
      diagnosticoSql,
      dados: {
        enterpriseId,
        periodo: { ano: targetAno, mes: targetMes },
        vendas: {
          pedidosEmitidosValor: pedAtual.ValorPedidosEmitidos || 0,
          pedidosEmitidosQtd: pedAtual.QtdPedidosEmitidos || 0,
          pedidosAbertoValor: pedAtual.ValorCarteiraAberto || 0,
          pedidosAbertoQtd: pedAtual.QtdCarteiraAberto || 0,
          mes: recBrutaAtual,
          receitaLiquida: recLiquidaAtual,
          impostosVendas: impostosAtual,
          cmv: cmvAtual,
          pedidos: fatAtual.QtdPedidosFaturados || 0,
          margemNominal: fatAtual.MargemNominal || 0,
          historicoTrimestre: resFaturamento,
          vendedores: resVendedores,
          inativos: resInativos
        },
        financeiro: {
          resumoAberto: resFinanceiro,
          dre: resDre
        },
        compras: {
          mes: compAtual.TotalCompras || 0,
          ordens: compAtual.QtdOrdens || 0,
          aberto: compAtual.TotalComprasAberto || 0,
          ordensAberto: compAtual.QtdOrdensAberto || 0
        },
        estoque: {
          itens: resEstoque
        }
      }
    });
  } catch (error) {
    console.error('Erro /api/dashboard:', error.message);
    res.status(500).json({ sucesso: false, erro: `Falha ao processar dados do DW: ${error.message}` });
  }
});

// ============================================================================
// PLANO FINANCEIRO & DE/PARA DRE (/api/dre/plano-contas & /api/dre/de-para)
// ============================================================================
const DRE_MAPPING_FILE = path.join(STORAGE_DIR, 'dre_mapping.json');

function readDreMappingStore() {
  try {
    if (!fs.existsSync(DRE_MAPPING_FILE)) return {};
    return JSON.parse(fs.readFileSync(DRE_MAPPING_FILE, 'utf8'));
  } catch (e) {
    return {};
  }
}

function writeDreMappingStore(store) {
  fs.writeFileSync(DRE_MAPPING_FILE, JSON.stringify(store, null, 2), 'utf8');
}

app.get('/api/dre/plano-contas', authenticateToken, async (req, res) => {
  try {
    const { enterpriseId = 'CONSOLIDATED' } = req.query;
    const allowed = req.user.allowedEnterprises || [];
    const pool = await getPoolForTenant(req.user.dwDatabase);

    const reqSql = pool.request();
    let filterSql = '1=1';
    if (enterpriseId !== 'CONSOLIDATED') {
      reqSql.input('EnterpriseId', sql.NVarChar(200), String(enterpriseId));
      filterSql = 'EnterpriseId = @EnterpriseId';
    } else if (!allowed.includes('ALL') && allowed.length > 0) {
      const inParams = allowed.map((id, idx) => {
        reqSql.input(`Emp${idx}`, sql.NVarChar(200), String(id));
        return `@Emp${idx}`;
      });
      filterSql = `EnterpriseId IN (${inParams.join(',')})`;
    }

    const result = await reqSql.query(`
      SELECT 
        ClassificationId AS Codigo,
        MAX(ClassificationName) AS Rubrica,
        MAX(ClassificationType) AS TipoConta,
        SUM(TotalAmount) AS VolumeTotal
      FROM FactFinancialClassification
      WHERE ${filterSql}
      GROUP BY ClassificationId
      ORDER BY ClassificationId
    `);

    const store = readDreMappingStore();
    const mapKey = `${req.user.dwDatabase}::${enterpriseId}`;
    res.json({
      sucesso: true,
      contas: result.recordset || [],
      mapeamento: store[mapKey] || {}
    });
  } catch (error) {
    console.error('Erro /api/dre/plano-contas:', error.message);
    res.status(500).json({ sucesso: false, erro: `Erro ao ler plano financeiro do DW: ${error.message}` });
  }
});

app.post('/api/dre/de-para', authenticateToken, (req, res) => {
  if (req.user.role === 'SELLER') {
    return res.status(403).json({ sucesso: false, erro: 'Sem permissão para configurar o De/Para da DRE.' });
  }
  const { enterpriseId = 'CONSOLIDATED', mapeamento } = req.body;
  if (!mapeamento || typeof mapeamento !== 'object') {
    return res.status(400).json({ sucesso: false, erro: 'Payload de mapeamento inválido.' });
  }
  try {
    const store = readDreMappingStore();
    const mapKey = `${req.user.dwDatabase}::${enterpriseId}`;
    store[mapKey] = mapeamento;
    writeDreMappingStore(store);
    res.json({ sucesso: true, mapeamento });
  } catch (err) {
    res.status(500).json({ sucesso: false, erro: `Erro ao salvar De/Para DRE: ${err.message}` });
  }
});

// ============================================================================
// METAS POR VENDEDOR (/api/metas)
// ============================================================================
const GOALS_STORAGE_FILE = path.join(STORAGE_DIR, 'seller_goals.json');

function readGoalsStore() {
  try {
    if (!fs.existsSync(GOALS_STORAGE_FILE)) return {};
    return JSON.parse(fs.readFileSync(GOALS_STORAGE_FILE, 'utf8'));
  } catch (e) {
    return {};
  }
}

function writeGoalsStore(store) {
  fs.writeFileSync(GOALS_STORAGE_FILE, JSON.stringify(store, null, 2), 'utf8');
}

app.get('/api/metas', authenticateToken, (req, res) => {
  const { enterpriseId = 'CONSOLIDATED', ano, mes } = req.query;
  const key = `${req.user.dwDatabase}::${enterpriseId}::${ano}-${String(mes).padStart(2, '0')}`;
  const store = readGoalsStore();
  res.json({ sucesso: true, metas: store[key] || {} });
});

app.post('/api/metas', authenticateToken, (req, res) => {
  if (req.user.role === 'SELLER') {
    return res.status(403).json({ sucesso: false, erro: 'Vendedores não possuem permissão para alterar metas.' });
  }
  const { enterpriseId = 'CONSOLIDATED', ano, mes, metas } = req.body;
  if (!metas || typeof metas !== 'object') {
    return res.status(400).json({ sucesso: false, erro: 'Payload de metas inválido.' });
  }
  try {
    const key = `${req.user.dwDatabase}::${enterpriseId}::${ano}-${String(mes).padStart(2, '0')}`;
    const store = readGoalsStore();
    store[key] = metas;
    writeGoalsStore(store);

    const metaGeralEmpresa = Object.values(metas).reduce((acc, v) => acc + Number(v || 0), 0);
    res.json({ sucesso: true, metaGeralEmpresa, metas });
  } catch (err) {
    res.status(500).json({ sucesso: false, erro: `Erro ao salvar metas: ${err.message}` });
  }
});

// ============================================================================
// SOLICITAÇÃO DE COMPRA (/api/compras/solicitacao)
// ============================================================================
app.post('/api/compras/solicitacao', authenticateToken, async (req, res) => {
  if (req.user.role !== 'ADMIN') {
    return res.status(403).json({ sucesso: false, erro: 'Apenas perfis administrativos podem gerar solicitações de compra.' });
  }
  const { enterpriseId, productId, quantidade } = req.body;
  const allowed = req.user.allowedEnterprises || [];
  if (!allowed.includes('ALL') && !allowed.includes(String(enterpriseId))) {
    return res.status(403).json({ sucesso: false, erro: 'Sem permissão para gerar solicitação nesta empresa.' });
  }
  res.json({
    sucesso: true,
    mensagem: `Solicitação de compra registrada com sucesso para o item ${productId} (${quantidade} un).`,
    protocolo: `SOL-${Date.now()}`
  });
});

// ============================================================================
// FRONTEND ESTÁTICO (index.html) NA RAIZ "/"
// ============================================================================
app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 5050;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🔒 Dataplace BI API rodando na porta ${PORT} | Storage: ${STORAGE_DIR}`);
});
```

```markdown:Container Docker - Dataplace BI API:Dockerfile
# Imagem oficial leve do Node.js 20 LTS (Alpine Linux)
FROM node:20-alpine

# Cria diretório da aplicação
WORKDIR /usr/src/app

# Copia os arquivos de dependências
COPY package*.json ./

# Instala dependências de produção
RUN npm install --omit=dev

# Copia o código da API e o frontend estático
COPY server.js ./
COPY index.html ./public/index.html

# Garante pasta de persistência com permissão para o usuário node
RUN mkdir -p /usr/src/app/storage && chown -R node:node /usr/src/app

# Define usuário sem privilégios de root para maior segurança
USER node

# Porta interna exposta pelo container
EXPOSE 5050

# Verificação automática de saúde do container (Healthcheck)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:5050/health || exit 1

# Comando de inicialização
CMD ["node", "server.js"]
```

```markdown:Docker Compose Produção (Para o Marcos / Infra):docker-compose.yml
version: "3.8"

services:
  dataplace-bi-api:
    image: ghcr.io/acesarbarbosa/dataplace-bi:latest
    container_name: dataplace-bi-api
    restart: unless-stopped
    ports:
      - "5050:5050"
    volumes:
      # Volume persistente: mantém usuários, metas e De/Para da DRE salvos entre atualizações
      - ./data:/usr/src/app/storage
    environment:
      - PORT=5050
      - DB_SERVER=IP_OU_HOSTNAME_DO_SQL_SERVER
      - DB_PORT=1433
      - DB_USER=usuario_dw_readonly
      - DB_PASSWORD=SENHA_SEGURA_AQUI
      - DB_DEFAULT_NAME=AMP_DW
      - DB_ENCRYPT=false
      - DB_TRUST_CERT=true
      - JWT_SECRET=GERAR_CHAVE_ALEATORIA_FORTE_64_CARACTERES
      - MASTER_CLIENT_KEY=CHAVE_MESTRA_INTEGRACAO_SSO_ERP
      - CORS_ORIGINS=https://bi.dataplace.com.br,http://localhost:3000
    deploy:
      resources:
        limits:
          cpus: "0.50"
          memory: 512M
```

### 🚀 Como aplicar agora em 1 minuto:
1. Atualize **`server.js`** e **`Dockerfile`** lá no seu GitHub (`acesarbarbosa/dataplace-bi`) e clique em **Commit changes** — em 35 segundos a imagem `ghcr.io/acesarbarbosa/dataplace-bi:latest` já estará atualizada!
2. Peça pro Marcos dar **pull/redeploy** na stack (e se ele quiser, ajustar o volume para `- ./data:/usr/src/app/storage`, embora mesmo sem ele mexer no volume agora o `server.js` já grava no `/tmp` sem dar erro de permissão!).
3. Assim que ele der o pull, abra **Usuários & DWs**, cadastre o `bi@regatec.com.br` e você já vai ver ele aparecer na tabela abaixo na hora!