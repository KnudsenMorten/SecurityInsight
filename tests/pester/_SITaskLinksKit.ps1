<#
    The kit of SIv3-TaskLinksOnePass.Tests.ps1 and SIv3-TaskLinksOnePassScale.Tests.ps1: the carry check of the remediation tasks' inputs
    (which CIs keep the tasks of the run before) as 3.1.122 ran it, and as this tree runs it, on the same tables. Everything is made up.
    The database: the four tables and their indexes, their text cut from sql\si-data-schema.sql (nothing copied by hand).
#>
$script:TlRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
function Get-TlOldBlock { [IO.File]::ReadAllText((Join-Path $script:TlRoot 'tests/fixtures/task-links/carry-check.3.1.122.sql.txt')).Replace("`r`n", "`n") }
function Get-TlNewBlock {
    $t = (Get-SIRemediationTaskInputSql -Fields @('si_title')).Replace("`r`n", "`n")
    $a = $t.IndexOf("IF @why IS NULL AND @bbid IS NULL SET @why"); if ($a -lt 0) { throw 'the start of the carry check was not found' }
    $a = $t.IndexOf("`n", $a) + 1
    $e = $t.IndexOf("-- #1484 WHETHER THE BASE'S BUILD", $a); if ($e -lt $a) { throw 'the end of the carry check was not found' }
    $t.Substring($a, $e - $a)
}
# the same logical statement word for word, with the joins it may use named: its ANSWER is the old statement's, in minutes, not days
function Get-TlOldBlockHinted { (Get-TlOldBlock).TrimEnd().TrimEnd(';') + "`nOPTION (HASH JOIN, MERGE JOIN, RECOMPILE);`n" }
function Get-TlSchema {
    $s = [IO.File]::ReadAllText((Join-Path $script:TlRoot 'sql/si-data-schema.sql')).Replace("`r`n", "`n")
    $out = New-Object System.Collections.Generic.List[string]; $out.Add('CREATE SCHEMA sidata')
    foreach ($t in 'RemediationTaskFinding', 'RemediationTaskLinkInput', 'RemediationTaskRowStage', 'RemediationTaskCiInput') {
        $m = [regex]::Match($s, "(?ms)^CREATE TABLE sidata\.$t \(.*?^\);"); if (-not $m.Success) { throw "no table $t in the schema" }; $out.Add($m.Value)
    }
    foreach ($i in 'CX_RemediationTaskCiInput', 'IX_RemediationTaskFinding_Finding', 'IX_RemediationTaskLinkInput_Owner', 'IX_RemediationTaskRowStage_Owner') {
        $m = [regex]::Match($s, "CREATE (CLUSTERED )?INDEX $i ON sidata\.\w+ \([^)]*\)( INCLUDE \([^)]*\))?"); if (-not $m.Success) { throw "no index $i in the schema" }; $out.Add($m.Value)
    }
    , $out.ToArray()
}
function Invoke-Tl($Cn, [string]$Sql, [string]$Mode = 'nonquery', [int]$Timeout = 0) {
    $c = $Cn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = $Timeout
    if ($Mode -eq 'scalar') { return $c.ExecuteScalar() }
    if ($Mode -eq 'sets') {
        $sets = New-Object System.Collections.Generic.List[object]; $rd = $c.ExecuteReader()
        try {
            do {
                $rows = New-Object System.Collections.Generic.List[object]; $names = @(for ($i = 0; $i -lt $rd.FieldCount; $i++) { $rd.GetName($i) })
                while ($rd.Read()) { $v = [object[]]::new($rd.FieldCount); [void]$rd.GetValues($v); $rows.Add($v) }
                $sets.Add([pscustomobject]@{ Names = $names; Rows = $rows })
            } while ($rd.NextResult())
        } finally { $rd.Dispose() }
        return , $sets.ToArray()
    }
    [void]$c.ExecuteNonQuery()
}
$script:TlBase = '11111111-1111-1111-1111-111111111111'; $script:TlNew = '22222222-2222-2222-2222-222222222222'; $script:TlOther = '33333333-3333-3333-3333-333333333333'
# one run of a block: #ow made from dbo.TlOwner (OwnerKey, H), the block, then every CI with its answer; -Plan also returns the actual
# plans; the reads and the processor time are this session's own, before and after
function Invoke-TlBlock($Cn, [string]$Block, [switch]$Plan, [int]$Timeout = 0, [string]$Into) {
    $head = @"
SET NOCOUNT ON; SET XACT_ABORT ON;
IF OBJECT_ID('tempdb..#ow') IS NOT NULL DROP TABLE #ow;
CREATE TABLE #ow (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, H BINARY(32) NULL, Ok BIT NOT NULL DEFAULT 0, Smp BIT NOT NULL DEFAULT 0);
INSERT #ow (OwnerKey, H) SELECT OwnerKey, H FROM dbo.TlOwner;
"@
    Invoke-Tl $Cn $head
    $use = "SELECT CONVERT(bigint, cpu_time), CONVERT(bigint, logical_reads) FROM sys.dm_exec_sessions WHERE session_id = @@SPID"
    $u0 = (Invoke-Tl $Cn $use 'sets')[0].Rows[0]; $w = [Diagnostics.Stopwatch]::StartNew()
    if ($Plan) { Invoke-Tl $Cn 'SET STATISTICS XML ON' }
    $decl = "DECLARE @c INT = 2, @b INT = 1, @bid UNIQUEIDENTIFIER = '$($script:TlNew)', @bbid UNIQUEIDENTIFIER = '$($script:TlBase)', @why NVARCHAR(200) = NULL, @ph NVARCHAR(400) = N'', @pt DATETIME2(3) = SYSUTCDATETIME();`n"
    $plans = @(); $sets = @()
    try { $sets = Invoke-Tl $Cn ($decl + $Block) 'sets' $Timeout } finally { $w.Stop(); if ($Plan -and $Cn.State -eq 'Open') { Invoke-Tl $Cn 'SET STATISTICS XML OFF' } }
    if ($Plan) { $plans = @($sets | Where-Object { $_.Names.Count -eq 1 -and $_.Names[0] -like '*XML Showplan*' } | ForEach-Object { [string]$_.Rows[0][0] }) }
    $u1 = (Invoke-Tl $Cn $use 'sets')[0].Rows[0]
    if ($Into) { Invoke-Tl $Cn "IF OBJECT_ID('dbo.$Into') IS NOT NULL DROP TABLE dbo.$Into; SELECT OwnerKey, Ok INTO dbo.$Into FROM #ow;"; $ans = $null }
    else { $ans = [string[]]@((Invoke-Tl $Cn 'SELECT CONCAT(OwnerKey, N''|'', Ok) FROM #ow' 'sets')[0].Rows | ForEach-Object { [string]$_[0] }); [Array]::Sort($ans, [StringComparer]::Ordinal) }
    [pscustomobject]@{ Seconds = $w.Elapsed.TotalSeconds; CpuMs = [long]$u1[0] - [long]$u0[0]; Reads = [long]$u1[1] - [long]$u0[1]; Answer = $ans; Plans = $plans }
}
# what must never be in a plan of these tables: a read of one of them (or of the kept working rows) once per row of another
function Get-TlRepeatedReads([string[]]$Plans) {
    foreach ($p in $Plans) {
        $x = [xml]$p; $ns = New-Object System.Xml.XmlNamespaceManager $x.NameTable; $ns.AddNamespace('p', 'http://schemas.microsoft.com/sqlserver/2004/07/showplan')
        foreach ($r in $x.SelectNodes('//p:RelOp', $ns)) {
            $isRead = $r.PhysicalOp -match 'Scan|Seek|Lookup|Spool'; if (-not $isRead) { continue }
            $o = $r.SelectSingleNode('./*/p:Object', $ns); $tab = $(if ($o) { [string]$o.Table } else { '' })
            if ($r.PhysicalOp -notmatch 'Spool' -and $tab -notmatch 'RemediationTask|#rk|#rn') { continue }
            $max = 0L; foreach ($t in $r.SelectNodes('./p:RunTimeInformation/p:RunTimeCountersPerThread', $ns)) { $n = [long]$t.ActualExecutions; if ($n -gt $max) { $max = $n } }
            if ($max -gt 1) { '{0} {1}: read {2} times' -f $r.PhysicalOp, $tab, $max }
        }
    }
}
