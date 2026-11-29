#Requires -Version 7.0
<#
    #1469 / #1470 / #1471 THE SCALE CASES' SQL SERVER MEMORY (dot-sourced by the Scale suites -- never a suite of its own).
    SI_SCALE_SQL_MEMORY_MB set (and > 0): the runner's SQL Server is held to that many MB of memory ('max server memory') for
    the suite and set back afterwards -- the largest installs' database tier holds far less memory than their data, so a
    statement that reads a table in an order other than its own reads pages from disk again; the runner's default memory
    (unset or 0) holds the whole data set. Both are run (coordinator 2026-11-28): the same statements, the same results; only
    the times differ. Measurement only.
#>

function script:Get-SIScaleSqlConnectionString([string]$Database = 'master') {
    "Server=$($env:SI_TEST_LOCALSQL);Database=$Database;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Connection Timeout=60"
}

function script:Invoke-SIScaleSqlScalar([string]$Sql, [string]$Database = 'master') {
    $cn = New-Object System.Data.SqlClient.SqlConnection (Get-SIScaleSqlConnectionString $Database); $cn.Open()
    try { $c = $cn.CreateCommand(); $c.CommandTimeout = 0; $c.CommandText = $Sql; $v = $c.ExecuteScalar(); if ($v -is [DBNull]) { $null } else { $v } } finally { $cn.Dispose() }
}

function script:Set-SIScaleSqlMemory {
    <# Holds the SQL Server to SI_SCALE_SQL_MEMORY_MB; answers @{ Mb (in use now); Was (to set back, $null = nothing changed) }. #>
    $mb = 0; if ($env:SI_SCALE_SQL_MEMORY_MB) { $mb = [int]$env:SI_SCALE_SQL_MEMORY_MB }
    $now = [int](Invoke-SIScaleSqlScalar "SELECT CONVERT(int, value_in_use) FROM sys.configurations WHERE name = N'max server memory (MB)'")
    $phys = [long](Invoke-SIScaleSqlScalar 'SELECT physical_memory_kb / 1024 FROM sys.dm_os_sys_info')
    if ($mb -le 0) { Write-Host ("SCALE memory: the runner's default (max server memory {0} MB, the machine {1} MB)" -f $now, $phys); return @{ Mb = $now; Was = $null; Machine = $phys } }
    $null = Invoke-SIScaleSqlScalar "EXEC sp_configure 'show advanced options', 1; RECONFIGURE; EXEC sp_configure 'max server memory (MB)', $mb; RECONFIGURE; SELECT 1;"
    $in = [int](Invoke-SIScaleSqlScalar "SELECT CONVERT(int, value_in_use) FROM sys.configurations WHERE name = N'max server memory (MB)'")
    Write-Host ("SCALE memory: held to {0} MB (was {1} MB, the machine {2} MB)" -f $in, $now, $phys)
    @{ Mb = $in; Was = $now; Machine = $phys }
}

function script:Restore-SIScaleSqlMemory($State) {
    if ($null -eq $State -or $null -eq $State.Was) { return }
    try { $null = Invoke-SIScaleSqlScalar ("EXEC sp_configure 'max server memory (MB)', {0}; RECONFIGURE; SELECT 1;" -f [int]$State.Was) } catch { }
}

function script:Clear-SIScaleSqlCache([string]$Database) {
    <# The buffer pool emptied before a measured step (both sides start cold, as a step that runs after hours of other work). #>
    $null = Invoke-SIScaleSqlScalar 'CHECKPOINT; DBCC DROPCLEANBUFFERS WITH NO_INFOMSGS; SELECT 1;' $Database
}

function script:Write-SIScaleDbSpace([string]$Database, [string]$When) {
    $q = "SELECT CONVERT(varchar(20), SUM(CASE WHEN type = 0 THEN size ELSE 0 END) * 8 / 1024) + ' MB data, ' + CONVERT(varchar(20), SUM(CASE WHEN type = 1 THEN size ELSE 0 END) * 8 / 1024) + ' MB log' FROM sys.master_files WHERE database_id = DB_ID(N'$Database')"
    try { Write-Host ("SCALE space {0} {1}: {2}" -f $Database, $When, (Invoke-SIScaleSqlScalar $q)) } catch { }
}
