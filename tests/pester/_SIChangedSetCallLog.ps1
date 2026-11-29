#Requires -Version 7.0
<#
    #1479 test helper (run in its OWN process): the statements the two changed-set phases send to the database, with their
    parameters, for fixed answers -- with -ChangedSetFile the base's copy (tests\fixtures\changed-set\before\SI-DataChangedSet.ps1)
    or this tree's, and -OneModel 'none' (the base: no such switch), 'off' or 'on'. Prints them as JSON (one line). The test
    compares the base's calls with this tree's with the one model off: the old path, byte for byte.
#>
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$ChangedSetFile, [ValidateSet('none', 'off', 'on')][string]$OneModel = 'none')
# (not Stop: a file that writes a harmless error while it loads must not end the log -- the test compares what is sent)
trap { Write-Output ('ERROR ' + $_.Exception.Message + ' | ' + ($_.ScriptStackTrace -replace "`r?`n", ' <- ') + ' | ' + ($_.InvocationInfo.PositionMessage -replace "`r?`n", ' ')); exit 1 }
. (Join-Path $Root 'engine\_shared\SI-KqlError.ps1')
. (Join-Path $Root 'engine\pro-data\_shared\SI-DataKql.ps1')
. (Join-Path $Root 'engine\_shared\data-sql\SI-DataModel.ps1')
. (Join-Path $Root 'engine\_shared\data-sql\SI-DataSql.ps1')
. (Join-Path $Root 'engine\pro-data\_shared\SI-DataSync.ps1')
. (Join-Path $Root 'engine\pro-data\_shared\SI-DataCi.ps1')
. (Join-Path $Root 'engine\pro-data\_shared\SI-DataViewContext.ps1')
. $ChangedSetFile
$list = Get-SIViewStoredColumns
$calls = New-Object System.Collections.Generic.List[object]
$answers = [ordered]@{
    'FROM sys\.columns AS c WHERE c\.object_id = OBJECT_ID\(N''sidata\.Finding''\)' = { , @(@{ N = 'AssetKey' }, @{ N = 'Title' }, @{ N = 'Severity' }) }
    'FROM sys\.columns AS c WHERE c\.object_id = OBJECT_ID\(N''sidata\.Collection''\)' = { , @(@{ N = 'DerivedAt' }) }
    'COL_LENGTH\(''sidata\.Collection'', ''RetiredAt''\)' = '1'
    'COL_LENGTH\(''sidata\.ChangedSetRun'', ''RollingSlot''\)' = '1'
    'OBJECT_ID\(''sidata\.ChangedSetReportPrint''\)' = '1'
    'INSERT sidata\.ChangedSetReportPrint' = '3'
    'cfg\.Template' = 'TEMPLATES'
    'AS BaseId' = { , @(@{ BaseId = 1; BasePartial = 0; BaseTime = [datetime]'2026-11-01'; BaseStatus = 'Complete'; BaseKind = 'Detailed'; BaseRetired = 0; NewTime = [datetime]'2026-11-02'
                           BaseSet = $script:HashSet; BaseBuilt = [datetime]'2026-11-01T05:00:00'; BaseRows = 10; BaseN = 10; BaseH = 10; BaseStamp = $null; BaseSame = 1; NewSet = $script:HashSet
                           BaseRun = 5; LastFull = [datetime]::UtcNow.AddDays(-1); LastSlot = 2; NoRoll = 0; BaseParts = 'm=0;y=0;t=0;s=0'; BasePrints = 3; NowUtc = [datetime]::UtcNow }) }
    'INSERT sidata\.ChangedSetRun' = '42'
}
$invoke = {
    param($sql, $p, $mode)
    $s = [string]$sql
    if ($s -notmatch 'sys\.dm_') {
        $pp = [ordered]@{}; if ($p) { foreach ($k in @($p.Keys | Sort-Object)) { $pp[[string]$k] = [string]$p[$k] } }
        # the sample's seed is drawn at random when none is given; the test gives one, so every value here is fixed
        $calls.Add([ordered]@{ Sql = $s; Mode = [string]$mode; P = $pp })
    }
    foreach ($k in $answers.Keys) { if ($s -match $k) { $a = $answers[$k]; if ($a -is [scriptblock]) { return (& $a) }; return $a } }
    if ($mode -eq 'reader') { return @() }
    return 0
}
$cols = Get-SIDataFindingHashColumns -Invoke $invoke -List $list
$script:HashSet = Get-SIDataFindingHashSetId -Columns $cols
$calls.Clear()
if (Get-Command -Name Reset-SIDataChangedSetRunState -ErrorAction SilentlyContinue) { Reset-SIDataChangedSetRunState }
$bp = [pscustomobject]@{ Print = ('B' * 64); Parts = 'm=1111111111111111;y=2222222222222222;t=3333333333333333;s=4444444444444444' }
$setId = Get-SIViewFindingSetId -List $list
$fill = Get-SIDataFindingContextSql -List $list
$vcArgs = @{ Invoke = $invoke; CollectionId = 2; List = $list; SetId = $setId; Fill = $fill; Mode = 'on'; Lo = 1; Hi = 10; Seed = 7; SamplePercent = 10; BuildPrint = $bp }
$wArgs = @{ Invoke = $invoke; CollectionId = 2; Lo = 1; Hi = 10; Mode = 'on'; FillText = (Get-SIDataCiDbWorkFillSql); Seed = 7; SamplePercent = 10; BuildPrint = $bp }
if ($OneModel -ne 'none') { $vcArgs['OneModel'] = ($OneModel -eq 'on'); $wArgs['OneModel'] = ($OneModel -eq 'on') }
try {
    $vc = Start-SIDataViewContextChangedSet @vcArgs
    $w = Start-SIDataCiWorkChangedSet @wArgs
    $list2 = New-Object System.Collections.Generic.List[object]
    foreach ($c in $calls) { $list2.Add([pscustomobject]@{ Sql = [string]$c['Sql']; Mode = [string]$c['Mode']; P = [pscustomobject]$c['P'] }) }
    $out = [pscustomobject]@{
        Calls = $list2.ToArray()
        ViewContext = [pscustomobject]@{ Build = [string]$vc.Build; Why = [string]$vc.Why; Fill = [string]$vc.Fill }
        Work = [pscustomobject]@{ Build = [string]$w.Build; Why = [string]$w.Why }
        Pairs = [string](Get-SIDataChangedSetPairsSql); PairsWork = [string](Get-SIDataChangedSetPairsSql -Work)
    }
    $out | ConvertTo-Json -Depth 6 -Compress
} catch {
    # the test prints this: where it failed
    Write-Output ('ERROR ' + $_.Exception.Message + ' | ' + ($_.ScriptStackTrace -replace "`r?`n", ' <- '))
}
