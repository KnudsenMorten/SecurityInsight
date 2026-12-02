#Requires -Version 7.0
<#
    #1484 ONE STEP of the remediation-task proof in a process of its own, so two versions of the code (the base commit's, read
    from git, and this tree's) never share a session: -Step evidence writes one collection's software evidence
    (Write-SISoftwareEvidence of -EngineRoot's code), -Step build runs the task build (Invoke-SIDataRemediationTasks) and reads the
    evidence back (Get-SISoftwareEvidence). Settings the version does not know are left out. The answer goes to -Out as JSON:
    @{ Ok; Error; Result; Log; Evidence }. Used by SIv3-RemediationTaskCarry.Tests.ps1 only.
#>
param([Parameter(Mandatory)][string]$EngineRoot, [Parameter(Mandatory)][string]$DataModel, [Parameter(Mandatory)][string]$Database,
      [Parameter(Mandatory)][ValidateSet('evidence', 'build')][string]$Step, [string]$In = '', [Parameter(Mandatory)][string]$Out,
      [string]$OneModel = '', [int]$KeepClosedDays = 0, [int]$MinAssets = 0, [switch]$CheckAll,
      # 3.1.66: the finding hashes of every collection made first (as the data sync's view context does), and after the build every
      # working row's hashes compared with the same hashes worked out fresh from the row
      [switch]$FindingHash)
$ErrorActionPreference = 'Stop'
$ans = [ordered]@{ Ok = $false; Error = ''; Result = $null; Log = @(); Evidence = @() }
try {
    $global:SI_Data_OneModel = $null
    if ($MinAssets -gt 0) { $global:SI_Pro_TaskMassMinAssets = $MinAssets }
    . (Join-Path $EngineRoot 'pro-data\_shared\SI-DataRemediationTask.ps1')
    if (-not (Get-Command -Name Write-SISoftwareEvidence -ErrorAction SilentlyContinue)) { . (Join-Path $EngineRoot '_shared\SI-SoftwareEvidence.ps1') }
    $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Database;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
    $cn = [System.Data.SqlClient.SqlConnection]::new($cs); $cn.Open()
    $sql = {
        param([string]$Text, $P, [string]$Mode, $OnRow)
        if ($Mode -eq 'session') {
            $sc = [System.Data.SqlClient.SqlConnection]::new($cs); $sc.Open()
            try {
                $run = { param([string]$StepSql, [string]$StepMode) $k = $sc.CreateCommand(); $k.CommandText = $StepSql; $k.CommandTimeout = 0; if ($StepMode -eq 'scalar') { $k.ExecuteScalar() } else { [void]$k.ExecuteNonQuery() } }.GetNewClosure()
                return (& $OnRow $run)
            } finally { $sc.Dispose() }
        }
        $c = $cn.CreateCommand(); $c.CommandText = $Text; $c.CommandTimeout = 0
        if ($P) { foreach ($k in $P.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) } }
        if ($Mode -eq 'scalar') { return $c.ExecuteScalar() }
        if ($Mode -in 'reader', 'rows') {
            $rd = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
            try { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $rd.GetValue($i) }; $rows.Add($h) } } finally { $rd.Dispose() }
            return , $rows.ToArray()
        }
        [void]$c.ExecuteNonQuery()
    }.GetNewClosure()
    $seam = { param($s, $p, $m, $o) & $sql $s $p $m $o }.GetNewClosure()
    $seam | Add-Member -NotePropertyName SISqlSession -NotePropertyValue $true
    $inp = $null; if ($In) { $inp = Get-Content -LiteralPath $In -Raw | ConvertFrom-Json }
    if ($Step -eq 'evidence') {
        $ct = [datetime]::SpecifyKind([datetime]$inp.CollectionTime, 'Utc')
        $devs = @($inp.Devices | ForEach-Object { @{ DeviceId = [string]$_.DeviceId; State = [string]$_.State; Rows = [int]$_.Rows } })
        $rows = @($inp.Rows | ForEach-Object { $_ })
        $prm = @{ Invoke = $seam; CollectionTime = $ct; Devices = $devs; Rows = $rows; ChunkRows = 7 }
        if ((Get-Command Write-SISoftwareEvidence).Parameters.ContainsKey('OneModel') -and $OneModel) { $prm['OneModel'] = $OneModel }
        $w = Write-SISoftwareEvidence @prm
        if ($w.Error) { throw ('the evidence write failed: ' + $w.Error) }
        $ans.Result = $w
    } else {
        $log = New-Object System.Collections.Generic.List[string]
        $map = (Get-SIDataModelTemplate -Name 'finding-fields' -Root $DataModel).Document
        $vm = (Get-SIDataModelTemplate -Name 'value-maps' -Root $DataModel).Document.maps
        $prm = @{ Invoke = $seam; Map = $map; ValueMaps = $vm; Log = { param($l, $m) $log.Add(('[{0}] {1}' -f $l, $m)) }.GetNewClosure(); Force = $true }
        if ($KeepClosedDays -gt 0) { $prm['KeepClosedDays'] = $KeepClosedDays }
        $cmd = Get-Command Invoke-SIDataRemediationTasks
        if ($cmd.Parameters.ContainsKey('OneModel') -and $OneModel) { $prm['OneModel'] = $OneModel }
        if ($cmd.Parameters.ContainsKey('CheckAll') -and $CheckAll) { $prm['CheckAll'] = $true }
        if ($FindingHash) {
            # (as the data sync's view context does, before the tasks: the finding hashes of each collection that has none)
            foreach ($dep in '_shared\SI-KqlError.ps1', 'pro-data\_shared\SI-DataKql.ps1', '_shared\data-sql\SI-DataModel.ps1', '_shared\data-sql\SI-DataSql.ps1', 'pro-data\_shared\SI-DataViewContext.ps1') { . (Join-Path $EngineRoot $dep) }; . (Join-Path $EngineRoot 'pro-data\_shared\SI-DataChangedSet.ps1')
            $hcols = Get-SIDataFindingHashColumns -Invoke $seam -List (Get-SIViewStoredColumns)
            $hset = Get-SIDataFindingHashSetId -Columns $hcols
            foreach ($hc in @(& $sql 'SELECT c.CollectionId FROM sidata.Collection AS c WHERE NOT EXISTS (SELECT 1 FROM sidata.FindingHashState AS s WHERE s.CollectionId = c.CollectionId)' @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [long]$_['CollectionId'] })) {
                Reset-SIDataChangedSetRunState
                $null = Invoke-SIDataFindingHash -Invoke $seam -CollectionId $hc -Columns $hcols -SetId $hset -Log { param($l, $m) }
            }
        }
        $r = Invoke-SIDataRemediationTasks @prm
        if ($FindingHash -and $r.Built -and $r.FromChanges) {
            # every working row of this build: its kept or made hashes against the same hashes worked out fresh from its row now
            $fields = [string[]]@((Get-SIRemediationTaskRuleFields -Plan (Get-SIFindingFieldPlan -Map $map)).Known)
            $vsql = @"
SET NOCOUNT ON;
DECLARE @c INT = CONVERT(int, @Cid);
DECLARE @bid UNIQUEIDENTIFIER = (SELECT BuildId FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @c);
DECLARE @ct DATETIME2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = @c);
DECLARE @runOk BIT = ISNULL((SELECT CASE WHEN NULLIF(x.RaPartialReason, N'') IS NULL OR x.RaPartialScope = N'reports' THEN 1 ELSE 0 END FROM sidata.Collection AS x WHERE x.CollectionId = @c), 0);
CREATE TABLE #rep (ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
IF @runOk = 1 INSERT #rep (ReportName) SELECT DISTINCT s.ReportName FROM sidata.RaReportStatus AS s WHERE s.CollectionTime = @ct AND s.Grain = N'Detailed' AND s.State = N'Complete';
DECLARE @life BIT = 0;
IF EXISTS (SELECT 1 FROM sidata.KeyFigure AS kf WHERE kf.CollectionId = @c AND kf.Block = N'meta' AND kf.Figure = N'lifecycle_rows') SET @life = 1;
$(Get-SIRemediationTaskEvidenceHashSql)
SELECT COUNT_BIG(*) AS N, ISNULL(SUM(x.M), 0) AS Missing, ISNULL(SUM(x.D), 0) AS Differ,
       (SELECT COUNT_BIG(*) FROM sidata.RemediationTaskRowStage AS z WHERE z.BuildId = @bid) AS Staged
FROM (SELECT CASE WHEN rs.FindingId IS NULL THEN 1 ELSE 0 END AS M,
             CASE WHEN rs.FindingId IS NOT NULL AND (rs.RowHash <> fr.RowHash OR rs.SigHash <> sg.SigHash OR rs.CtxHash <> fr.CtxHash) THEN 1 ELSE 0 END AS D
      FROM sidata.Finding AS f
$(Get-SIRemediationTaskKeyApplySql)
      CROSS APPLY (SELECT CONVERT(binary(32), $(Get-SIRemediationTaskSigExpr -Fields $fields)) AS SigHash) AS sg
      LEFT JOIN #feh AS feh ON feh.CanonicalKey = f.RaFindingKey
      CROSS APPLY (SELECT $(Get-SIRemediationTaskRowHashSql -Fields $fields) AS RowHash, $(Get-SIRemediationTaskCtxHashSql -Fields $fields) AS CtxHash) AS fr
      LEFT JOIN sidata.RemediationTaskRowStage AS rs ON rs.BuildId = @bid AND rs.FindingId = f.FindingId
      WHERE f.CollectionId = @c AND f.RaFindingKey IS NOT NULL AND sp.P > 1) AS x;
"@
            $vr = @(& $sql $vsql @{ Cid = [string]$r.CollectionId } 'reader' | ForEach-Object { $_ })[0]
            $r | Add-Member -NotePropertyName HashCheck -NotePropertyValue ([pscustomobject]@{ N = [long]$vr['N']; Missing = [long]$vr['Missing']; Differ = [long]$vr['Differ']; Staged = [long]$vr['Staged'] }) -Force
        }
        $ans.Result = $r
        $ans.Log = @($log)
        $ids = @(& $sql 'SELECT DeviceId FROM sidata.SoftwareEvidenceDevice' @{} 'reader' | ForEach-Object { $_ } | ForEach-Object { [string]$_['DeviceId'] })
        $ans.Evidence = @(Get-SISoftwareEvidence -Invoke $seam -DeviceIds $ids | ForEach-Object {
            $e = $_; $o = [ordered]@{}; foreach ($k in 'CollectionTime', 'DeviceId', 'Vendor', 'Product', 'Version', 'PathType', 'FullPath', 'Drive', 'InstallKind', 'Application', 'ApplicationVendor', 'ApplicationVersion', 'ApplicationSource', 'LastSeen') {
                $v = Get-SIEvValue $e $k; if ($v -is [datetime]) { $v = $v.ToString('o') }; $o[$k] = $v }
            ($o | ConvertTo-Json -Compress) })
    }
    $ans.Ok = $true
} catch { $ans.Error = ($_.Exception.Message + ' @ ' + $_.InvocationInfo.PositionMessage) }
finally { try { $cn.Dispose() } catch { } }
[IO.File]::WriteAllText($Out, ($ans | ConvertTo-Json -Depth 8))
