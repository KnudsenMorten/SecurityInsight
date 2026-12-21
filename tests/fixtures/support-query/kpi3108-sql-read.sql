-- READ ONLY. SI 3.1.108 KPI SI-1 follow-up at internal: endpoint findings per asset, collection 186 (run A 59ac6026) vs 187 (run B 27a96c96).
-- Assets whose Device_/Endpoint_ findings changed, biggest drop first; Critical = SI's own Severity 'Critical'.
SET NOCOUNT ON;
WITH f AS (
  SELECT CollectionId, ISNULL(AssetKey, N'(none)') AS AssetKey, MAX(AssetName) AS AssetName,
         COUNT(*) AS N, SUM(CASE WHEN Severity = N'Critical' THEN 1 ELSE 0 END) AS Crit
  FROM sidata.Finding
  WHERE CollectionId IN (186, 187) AND (ReportName LIKE N'Device[_]%' OR ReportName LIKE N'Endpoint[_]%')
  GROUP BY CollectionId, ISNULL(AssetKey, N'(none)'))
SELECT TOP (60) COALESCE(a.AssetKey, b.AssetKey) AS AssetKey, COALESCE(a.AssetName, b.AssetName) AS AssetName,
       ISNULL(a.N, 0) AS N_A, ISNULL(b.N, 0) AS N_B, ISNULL(b.N, 0) - ISNULL(a.N, 0) AS N_Diff,
       ISNULL(a.Crit, 0) AS Crit_A, ISNULL(b.Crit, 0) AS Crit_B
FROM (SELECT * FROM f WHERE CollectionId = 186) a
FULL JOIN (SELECT * FROM f WHERE CollectionId = 187) b ON b.AssetKey = a.AssetKey
WHERE ISNULL(a.N, 0) <> ISNULL(b.N, 0) OR ISNULL(a.Crit, 0) <> ISNULL(b.Crit, 0)
ORDER BY N_Diff ASC;
