#Requires -Version 7.0
<#
    Framework SQL-STATS point 3 (SI conformance 3.1.107): a scale measurement never refreshes the database's statistics BY HAND
    (UPDATE STATISTICS / sp_updatestats) before it measures -- it calls the PRODUCT'S OWN refresh, the one every run calls after
    its data moved (engine\_shared\data-sql\SI-DataStatistics.ps1 Invoke-SIDataStatisticsRefresh -> sidata.StatisticsRefresh, its
    stale-only rule), so what is measured is what an install sees. Used by the six tests\scale\Measure-SI*.ps1 that refreshed by
    hand before. THROWS when the refresh did not run (the procedure is not in the database) or a table failed: a measurement
    is never taken over statistics the product would not have.
#>

function New-SIScaleStatisticsInvoke {
    <# The data database seam the product's refresh takes (sql, params, mode 'rows' -> rows as hashtables), on its own connection. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $cs = $ConnectionString
    {
        param([string]$Sql, $Params, [string]$Mode)
        $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
        try {
            $c = $cn.CreateCommand(); $c.CommandTimeout = 0; $c.CommandText = $Sql
            if ($Params) { foreach ($k in @($Params.Keys)) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [DBNull]::Value } else { $Params[$k] })) } }
            if ($Mode -eq 'scalar') { return $c.ExecuteScalar() }
            if ($Mode -eq 'nonquery') { return $c.ExecuteNonQuery() }
            $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
            try { do { while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) } } while ($r.NextResult()) } finally { $r.Close() }
            , $rows.ToArray()
        } finally { $cn.Close() }
    }.GetNewClosure()
}

function Invoke-SIScaleStatisticsRefresh {
    <#
        THE PRODUCT'S refresh of the data database's statistics, before a measurement. -ConnectionString: the measured database;
        -SIRoot: the tree whose engine is used (the product's own function, never a copy); -Invoke: a seam (tests).
        Returns the product's result (@{ Ready; Tables; Refreshed; Failed; ... }); THROWS when not Ready or a table failed.
    #>
    param([string]$ConnectionString, [Parameter(Mandatory)][string]$SIRoot, [scriptblock]$Invoke, [scriptblock]$Log = { param($l, $m) Write-Host ('  statistics: {0}' -f $m) })
    if (-not (Get-Command -Name Invoke-SIDataStatisticsRefresh -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($SIRoot, 'engine', '_shared', 'data-sql', 'SI-DataStatistics.ps1')) }
    if (-not $Invoke) {
        if (-not "$ConnectionString".Trim()) { throw 'Invoke-SIScaleStatisticsRefresh: -ConnectionString or -Invoke is needed' }
        $Invoke = New-SIScaleStatisticsInvoke -ConnectionString $ConnectionString
    }
    $r = Invoke-SIDataStatisticsRefresh -Invoke $Invoke -When 'before the measurement' -Log $Log
    if (-not $r.Ready) { throw ('the product''s statistics refresh did not run (its procedure is not in the measured database{0}) -- nothing is measured over statistics the product would not have' -f $(if ($r.Error) { ': ' + $r.Error } else { '' })) }
    if ($r.Stopped) { throw ('the product''s statistics refresh stopped part-way ({0}) -- nothing is measured' -f $r.Error) }
    if ([int]$r.Failed -gt 0) { throw ('the product''s statistics refresh failed on {0} table(s) ({1}) -- nothing is measured' -f $r.Failed, $r.FailedError) }
    $r
}
