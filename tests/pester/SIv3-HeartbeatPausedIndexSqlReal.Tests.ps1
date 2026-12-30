#Requires -Version 7.0
<#
    #1720: THE HEARTBEAT'S READ OF PAUSED INDEX BUILDS RUNS ON A REAL SQL SERVER. It failed at every install, every time (SQL error 156: a
    column named Over, a reserved word, not bracketed); the only test compared its text. Here the shipped statement is run.
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:HasSql = [bool]($env:SI_TEST_LOCALSQL) }
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/_shared/SI-HeartbeatFields.ps1')
}
Describe 'REAL SQL: the read of paused index builds (#1720)' -Tag 'database' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Cn = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
        $script:Cn.Open()
    }
    AfterAll { if ($script:Cn) { $script:Cn.Dispose() } }
    It 'runs without an error, and gives its seven columns under the names the heartbeat reads' {
        $c = $script:Cn.CreateCommand(); $c.CommandText = Get-SIHeartbeatPausedIndexSql; $c.CommandTimeout = 60
        $rd = $c.ExecuteReader()
        try { $n = @(for ($i = 0; $i -lt $rd.FieldCount; $i++) { $rd.GetName($i) }); $rows = 0; while ($rd.Read()) { $rows++ } } finally { $rd.Dispose() }
        $n | Should -Be @('T', 'I', 'S', 'P', 'SinceUtc', 'Over', 'Own'); $rows | Should -Be 0   # #1777 Own: the partition move's own rebuild
    }
}