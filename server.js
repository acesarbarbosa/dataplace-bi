// ... existing code ...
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
          AND CAST(inv.CreationDate AS DATE) BETWEEN @StartDate AND @EndDate
          AND s.IsActive = 1
        GROUP BY s.Id, s.Name
        ORDER BY FaturamentoRealizado DESC
      `),
      runSafeQuery('TopClientes', `
        SELECT TOP 15
          c.Id AS CustomerId,
          COALESCE(NULLIF(c.TradeName, ''), c.Name) AS ClienteNome,
          MAX(s.Name) AS VendedorNome,
          COUNT(DISTINCT inv.Id) AS QtdPedidos,
          SUM(ii.GrossValue - ISNULL(ii.InvoiceDiscount, 0)) AS Faturamento,
          SUM(ISNULL(ii.ContributionMargin, (ii.SalesValue - (ii.Cost * ii.Quantity)))) AS MargemNominal
        FROM FactInvoiceOrder inv
        INNER JOIN FactInvoiceOrderItem ii ON inv.EnterpriseId = ii.EnterpriseId AND inv.Id = ii.OrderId
        INNER JOIN DimCustomer c ON inv.CustomerId = c.Id
        LEFT JOIN DimSeller s ON inv.SellerId = s.Id
        LEFT JOIN DimOperationType op ON ii.OperationTypeId = op.Id
        WHERE inv.{{ENT_FILTER}}
          AND CAST(inv.CreationDate AS DATE) BETWEEN @StartDate AND @EndDate
          AND ISNULL(op.IsReturn, 0) = 0
        GROUP BY c.Id, COALESCE(NULLIF(c.TradeName, ''), c.Name)
        ORDER BY Faturamento DESC
      `),
      runSafeQuery('ClientesInativos', `
// ... existing code ...
    const [resPedidos, resFaturamentoPeriodo, resFaturamentoHist, resVendedores, resTopClientes, resInativos, resFinanceiro, resDre, resEstoque, resCompras] = await Promise.all([
      runSafeQuery('Pedidos', `
// ... existing code ...
          historicoTrimestre: resFaturamentoHist,
          vendedores: resVendedores,
          topClientes: resTopClientes,
          inativos: resInativos
        },
// ... existing code ...