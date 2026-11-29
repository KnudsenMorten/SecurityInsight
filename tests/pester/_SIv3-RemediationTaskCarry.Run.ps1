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
      [string]$OneModel = '', [int]$KeepClosedDays = 0, [int]$MinAssets = 0, [switch]$CheckAll)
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
        $r = Invoke-SIDataRemediationTasks @prm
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
