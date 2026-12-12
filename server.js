// ... existing code ...
  const pickTable = (candidates) => candidates.find(t => Boolean(tables[t])) || null;
  const pickTableByPattern = (includeRegex, excludeRegex = null) => {
    const names = Object.keys(tables);
    return names.find(n => includeRegex.test(n) && (!excludeRegex || !excludeRegex.test(n))) || null;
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
// ... existing code ...
    const pool = await getPoolForDw(req.user.dwDatabase);
    const schema = await introspectDwSchema(pool, req.user.dwDatabase);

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

    const invDateCol = schema.pickCol(tInv, ['IssueDate', 'InvoiceDate', 'EmissionDate', 'BillingDate', 'Date', 'CreationDate']) || 'IssueDate';
// ... existing code ...
    const finDateCol = schema.pickCol(tFin, ['DueDate', 'MaturityDate', 'ExpirationDate', 'Date', 'IssueDate']) || 'DueDate';
    const finOpenCol = schema.pickCol(tFin, ['OpenAmount', 'BalanceAmount', 'PendingAmount', 'OpenValue', 'Balance', 'Amount']) || 'OpenAmount';
    const finAmtCol = schema.pickCol(tFin, ['Amount', 'OriginalAmount', 'TotalValue', 'Value', finOpenCol]) || 'Amount';
    const finTypeCol = schema.pickCol(tFin, ['FinancialType', 'Type', 'TitleType', 'Nature', 'OperationType', 'Direction']) || 'FinancialType';

    const purDateCol = schema.pickCol(tPur, ['CreationDate', 'IssueDate', 'OrderDate', 'Date']) || 'CreationDate';
    const purValCol = schema.pickCol(tPur, ['GrossValue', 'TotalValue', 'NetValue', 'Value', 'Amount']) || 'GrossValue';
    const purItemFkCol = schema.pickCol(tPurItem, ['PurchaseOrderId', 'PurchaseId', 'BuyOrderId', 'OrderId']) || 'PurchaseOrderId';
    const purItemValCol = schema.pickCol(tPurItem, ['GrossValue', 'TotalValue', 'NetValue', 'Value', 'Amount']) || 'GrossValue';

    const stockQtyCol = schema.pickCol(tStock, ['AvailableQuantity', 'PhysicalQuantity', 'CurrentQuantity', 'Quantity', 'Balance', 'StockQuantity']) || 'AvailableQuantity';
    const stockConsCol = schema.pickCol(tStock, ['DailyConsumption', 'AverageConsumption', 'AvgConsumption', 'Consumption']);
// ... existing code ...
      runSafeQuery('Financeiro', tFin ? `
        SELECT
          CAST(${finTypeCol} AS VARCHAR(50)) AS FinancialType,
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
        GROUP BY CAST(${finTypeCol} AS VARCHAR(50))
      ` : null),
// ... existing code ...
      resumoBanco: {
        totalNotasHistorico: Number(indInfo.TotalNotasHistorico || 0),
        totalPedidosHistorico: Number(indInfo.TotalPedidosHistorico || 0),
        tabelasMapeadas: { tInv, tInvItem, tSales, tFin, tPur, tPurItem, tStock },
        tabelasNoDw: availableTableNames.join(', ')
      },
// ... existing code ...