#Requires -Version 5.1
<#
    SecurityInsight DATA OUT -- P5 of the v3 data model (V3-DATA-MODEL part 2, 2.12; REQUIREMENTS #466 / #467).

    Every output reads ONE thing -- the CI with its linked objects, its findings (with their lifecycle) or its records --
    and its OUTPUT MAP (data-model/outputs/<id>.locked.json + the customer's per-column changes) decides which columns it
    receives and under which names. Pro reads the maps from the settings database (cfg.Template kind 'datamodel' + the
    customer's cfg.ItemOverride rows), materialised for the run ($global:SI_DataModelRoot); Community reads the locked
    files plus its *.custom.json. The mapper only shapes columns: it never decides what is opened or closed.

    EVERY WRITER IS A LISTED CONNECTOR (config/data-out.locked.json; operator 2026-10-07: "we cannot have hidden connectors
    doing changes without telling customers about it or be able to see the results"). Each run of each output records:
      * its run row (cfg.ConnectorRun, under the connector name of the catalog): written / changed / no longer sent /
        unchanged counts, the outcome and the plain why;
      * each item it wrote for the first time, changed (every changed column, value BEFORE and NOW) or stopped sending
        (cfg.ConnectorChange) -- an unchanged item is counted, never logged;
      * the item state it compares against next time (cfg.DataOutItem: output, item key, row hash, the row as sent).
    Without a settings database the run line is logged and every item counts as written (there is nothing to compare to).

    DESTINATIONS
      excel                 one sheet of an .xlsx in the output folder (SI's own writer, no module); the whole output.
      servicenow-importset  the rows to a ServiceNow Import Set staging table -- only the items written or changed since
                            the last run (the row hash is the delta), never a configuration item directly.
      fixed                 written by another registered connector (writtenBy); never written here.

    PURE except Invoke-SIDataOutWriter / Invoke-SIDataOut (they write through the seams they are given).
    PowerShell 7; also parses on 5.1 (no ?. / ??, no ternary). No PowerShell modules.
#>

if (-not (Get-Command -Name Invoke-SIOutputMap -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-OutputMapper.ps1')) }
if (-not (Get-Command -Name Get-SIDataModel -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-DataModelTemplates.ps1')) }
# the connector run row and the item change log (Write-SIConnectorRun / Write-SIConnectorChanges) -- one model for every
# connector. Loaded only after Test-Path finds the connector helper (the Community copy records its run line in the log;
# its runs reach the database through the same helper once it is there).
# PUB-6: every Pro part data out uses is found through the ONE seam (engine/_shared/SI-ProParts.ps1)
if (-not (Get-Command -Name Join-SIProPartPath -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-ProParts.ps1')) }
$script:SIDataOutConnectorHelper = Join-SIProPartPath -Root (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) -Name 'cmdb.connector'
if (-not (Get-Command -Name New-SIConnectorJobRunRecord -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $script:SIDataOutConnectorHelper)) { . $script:SIDataOutConnectorHelper }
# each output's time to cfg.StepPhaseTime (measurement only; a copy without the helper only logs it)
$script:SIDataOutStepPhase = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-StepPhase.ps1')
if (-not (Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $script:SIDataOutStepPhase)) { . $script:SIDataOutStepPhase }
# the ServiceNow helpers, loaded HERE -- at this file's scope, where every data-out function lives -- not inside
# Open-SIDataOutSnowSession: a file dot-sourced inside a function defines its functions in THAT function's scope only, so
# Send-SIDataOutSnowPage could not see Compare-SISnowSendColumns and every ServiceNow push stopped ("not recognized",
# live 2026-11-01). Each is loaded only when the function it brings is not there yet (a test's own seams stay); Pro only.
foreach ($__siSnow in @(@('snow.client', 'New-SISnowConnection'), @('snow.importset', 'Invoke-SISnowImportSetPush'), @('snow.verify', 'Compare-SISnowSendColumns'))) {
    $__siSnowPath = Join-SIProPartPath -Root (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) -Name $__siSnow[0]
    if (-not (Get-Command -Name $__siSnow[1] -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__siSnowPath)) { . $__siSnowPath }
}
Remove-Variable -Name __siSnow, __siSnowPath -ErrorAction SilentlyContinue

# disabled accounts and devices -- SI_DisabledAssets_Connectors (data out is a connector: off leaves them out, frozen)
if (-not (Get-Command -Name Test-SIDisabledIncluded -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-DisabledAssets.ps1')) }
# #914 THE DATA-OUT CONTRACT (the action table, the envelope, the clear marker, the requests) and the output scope (#274)
if (-not (Get-Command -Name Get-SIDataOutContractAction -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-DataOutContract.ps1')) }
# #1043 THE PROGRESS OF EACH OUTPUT (phases, rows, the batch row's progress columns -- written batched, never in the way of the send)
if (-not (Get-Command -Name New-SIVulnReleaseStore -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'close-loop', '_shared', 'SI-VulnRelease.ps1')) }   # the held sendings a SuperAdmin can let go
if (-not (Get-Command -Name New-SIDataOutProgress -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-DataOutProgress.ps1')) }
# #961 ALWAYS dot-sourced, never "only when Get-SIOutputScope is missing": the container's entry loads the Pro settings layer
# (and with it SI-OutputScope.ps1) and then starts this engine with '&' -- the engine SEES Get-SIOutputScope but not the
# tables it keeps in its file's scope ($script:SIOutputScopeDestinations ...), so the ServiceNow hand-off failed with "You
# cannot call a method on a null-valued expression" and sent no rows (live 2026-10-30). The same trap as the verification
# job's data health check (Invoke-SIVerification.ps1, 2026-10-15).
. ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'SI-OutputScope.ps1'))
$script:SIDataOutKinds = @('excel', 'servicenow-importset', 'fixed')
$script:SIDataOutGrains = @('ci', 'ci_finding', 'finding_summary', 'record', 'remediation_task', 'remediation_task_finding')
$script:SIDataOutVolatile = @('$row_hash', '$run_time', '$run_id', '$changed_at', '$action', '$batch_id', '$cleared', '$reason', '$replaces',
    # the remediation task outputs read their row hash and source run from the task row (the same SQL the hand-off views use:
    # Get-SIDataOutTaskHashSql / Get-SIDataOutTaskSourceRunSql) -- the run's values, never part of what is compared
    'record.row_hash', 'record.source_run')

# =====================================================================================================================
#  THE CATALOG
# =====================================================================================================================

function Get-SIDataOutCatalog {
    <# The listed data-out connectors (config/data-out.locked.json). #>
    param([string]$Path)
    if (-not $Path) { $Path = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'config', 'data-out.locked.json') }
    $doc = [IO.File]::ReadAllText($Path).TrimStart([char]0xFEFF) | ConvertFrom-Json
    return , @($doc.outputs)
}

function Test-SIDataOutCatalog {
    <#
    .SYNOPSIS  PURE. The problems of the catalog against the output maps (empty = fine): every map listed exactly once,
               every entry names a map, a known kind, a connector name, an Excel file + sheet, a ServiceNow table setting,
               and a fixed output the connector that writes it.
    #>
    param([Parameter(Mandatory)][object[]]$Catalog, [Parameter(Mandatory)][string[]]$OutputIds)
    $p = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($e in $Catalog) {
        $id = [string]$e.output
        if (-not $id) { $p.Add('an entry names no output'); continue }
        if ($seen.ContainsKey($id)) { $p.Add("output '$id' is listed twice") }
        $seen[$id] = 1
        if ($OutputIds -notcontains $id) { $p.Add("output '$id' has no output map") }
        if ($script:SIDataOutKinds -notcontains [string]$e.kind) { $p.Add("output '$id': kind '$($e.kind)'") }
        if ([string]::IsNullOrWhiteSpace([string]$e.connector) -or ([string]$e.connector).Length -gt 64) { $p.Add("output '$id' names no connector (at most 64 characters)") }
        if ([string]::IsNullOrWhiteSpace([string]$e.label)) { $p.Add("output '$id' has no label") }
        $st = [string](Get-SIItemValue $e 'step'); if ($st -and @('ci-build', 'data-out') -notcontains $st) { $p.Add("output '$id': step '$st' (ci-build, or none for the data-out step)") }
        foreach ($ed in @($e.editions)) { if (@('community', 'pro') -notcontains [string]$ed) { $p.Add("output '$id': edition '$ed'") } }
        switch ([string]$e.kind) {
            'excel' { if (-not [string]$e.file -or -not [string]$e.sheet) { $p.Add("output '$id': an Excel output needs a file and a sheet") } }
            'servicenow-importset' { if (-not [string]$e.tableSetting) { $p.Add("output '$id': a ServiceNow output needs the setting that names its table") } }
            'fixed' { if (-not [string]$e.writtenBy) { $p.Add("output '$id': a fixed output names the connector that writes it") } }
        }
    }
    foreach ($o in $OutputIds) { if (-not $seen.ContainsKey($o)) { $p.Add("output map '$o' is not a listed connector (config/data-out.locked.json)") } }
    # one problem per output item: @(Test-SIDataOutCatalog ...) sees each problem, never one array
    return $p.ToArray()
}

function Get-SIDataOutEnabled {
    <#
    .SYNOPSIS  PURE. Which outputs this run writes: the setting's list (SI_DataOut_Outputs: ids, comma / semicolon
               separated, or an array) when given, else the catalog's defaults -- only writers of this edition, never a
               'fixed' output. Unknown ids are returned in Unknown (the caller warns), never written.
    #>
    param([Parameter(Mandatory)][object[]]$Catalog, $Setting, [ValidateSet('community', 'pro')][string]$Edition = 'pro', [string]$Step = 'data-out')
    $chosen = @()
    if ($null -ne $Setting) {
        $chosen = @(@($Setting) | ForEach-Object { ([string]$_) -split '[,;]' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
    }
    $byId = @{}; foreach ($e in $Catalog) { $byId[[string]$e.output] = $e }
    $unknown = @($chosen | Where-Object { -not $byId.ContainsKey($_) })
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in $Catalog) {
        if ([string]$e.kind -eq 'fixed') { continue }
        if (@($e.editions) -notcontains $Edition) { continue }
        # written by another step (the CI workbook: the CI build, in both editions) -- never twice in one run
        $st = [string](Get-SIItemValue $e 'step'); if (-not $st) { $st = 'data-out' }
        if ($st -ne $Step) { continue }
        # not chosen: its default -- 'default', or this edition in 'defaultEditions' (every Excel output is off by default in
        # Pro; the Community edition keeps its CI workbook)
        $on = [bool]$e.default -or (@(Get-SIItemValue $e 'defaultEditions') -contains $Edition)
        if ($chosen.Count) { $on = $chosen -contains [string]$e.output }
        if ($on) { $out.Add($e) }
    }
    return [pscustomobject]@{ Outputs = $out.ToArray(); Unknown = $unknown }
}

function ConvertTo-SIDataOutTruthy { <# PURE. $true for a JSON true / "true". #> param($Value) ($Value -eq $true -or [string]$Value -ieq 'true') }
function Test-SIDataOutSwitchedOn {
    <#
        Whether ONE output is switched on for this install: the setting SI_DataOut_Outputs when it names any output, else the
        output's default for the edition (Get-SIDataOutEnabled's rule). -Edition '' = this install's (Get-SIEdition when the
        licence code is loaded; otherwise the Community edition, whose defaults are the ones that were in force before).
    #>
    param([Parameter(Mandatory)]$Entry, [string]$Edition = '', $Setting)
    if (-not $Edition) {
        $Edition = 'community'
        try { if (Get-Command -Name Get-SIEdition -ErrorAction SilentlyContinue) { $Edition = ([string](Get-SIEdition 3>$null)).ToLowerInvariant() } } catch { $Edition = 'community' }
        if ($Edition -notin 'community', 'pro') { $Edition = 'community' }
    }
    if ($null -eq $Setting) { $Setting = Get-Variable -Name SI_DataOut_Outputs -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
    $st = [string](Get-SIItemValue $Entry 'step'); if (-not $st) { $st = 'data-out' }
    $en = Get-SIDataOutEnabled -Catalog @($Entry) -Setting $Setting -Edition $Edition -Step $st
    # a setting that names only OTHER outputs still chooses: this one is then off (the same rule as the step's)
    @($en.Outputs | Where-Object { [string]$_.output -eq [string]$Entry.output }).Count -gt 0
}

# =====================================================================================================================
#  THE ITEMS (from the database: the CI with its linked objects, its findings with their lifecycle, its records)
# =====================================================================================================================

function Get-SIDataOutItemKey {
    <# PURE. The key of one output item: what its before / now is compared on (at most 380 characters, cfg.DataOutItem). #>
    param([Parameter(Mandatory)][string]$Grain, $Item)
    $k = Get-SIDataOutItemKeyFull -Grain $Grain -Item $Item
    if ($k.Length -le 380) { return $k }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($k)) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16) } finally { $sha.Dispose() }
    return ('{0}~{1}' -f $k.Substring(0, 363), $h)
}

function Get-SIDataOutItemKeyFull {
    param([Parameter(Mandatory)][string]$Grain, $Item)
    switch ($Grain) {
        'ci' { return [string](Get-SIItemValue $Item 'si_ci_id') }
        'ci_finding' {
            $owner = [string](Get-SIItemValue $Item 'si_ci_id')
            if (-not $owner) { $owner = 'asset:' + [string](Get-SIItemValue $Item 'si_asset_id') }
            return ('{0}|{1}' -f $owner, [string](Get-SIItemValue $Item 'si_finding_key'))
        }
        'finding_summary' {
            return (@('si_report_name', 'si_finding_key', 'si_tier', 'si_severity', 'si_cmdb_id') | ForEach-Object { [string](Get-SIItemValue $Item $_) }) -join '|'
        }
        'record' { return [string](Get-SIItemValue $Item 'si_record_key') }
        # #1277 the remediation tasks per CI and their links to the findings (sidata.RemediationTask / RemediationTaskFinding)
        'remediation_task' { return [string](Get-SIItemValue $Item 'task_id') }
        'remediation_task_finding' { return ('{0}|{1}' -f [string](Get-SIItemValue $Item 'task_id'), [string](Get-SIItemValue $Item 'si_finding_key')) }
        default { throw "unknown output grain '$Grain'" }
    }
}

function Get-SIDataOutCiSql {
    <# The CIs, a page at a time by key: the CI document plus the totals the data sync keeps on the row. FORCESEEK: every page
       starts at @After on the key (a plan that filtered by the id read the table from its first row on every page). #>
    @'
SELECT TOP (CONVERT(int, @Take)) c.CiId, c.Lifecycle, c.Tier, c.RiskScore, c.WeightedRiskScore, c.OpenFindings, c.LinkCount, c.DocJson
FROM sidata.Ci AS c WITH (FORCESEEK)
WHERE c.CiId > @After AND c.DocJson IS NOT NULL
ORDER BY c.CiId;
'@
}

function Get-SIDataOutFindingPageSql {
    <#
        #639 THE FINDINGS GRAIN IN KEY PAGES (it was read whole, then held in about six copies across the outputs): the same
        rows the whole read returned (the open findings with their lifecycle, then the closed ones the newest collection no longer has -- sent once with their state), a page at a time --
          -Part open    the findings of the newest collection, @Take after @After (sidata.CiFinding's own id), with the CI's
                        values and their lifecycle (when the table is there);
          -Part closed  the closed lifecycle rows the newest collection no longer has (sent once with their state), @Take
                        after (@AfterOwner, @AfterKey) -- the lifecycle table's own key.
    #>
    param([Parameter(Mandatory)][ValidateSet('open', 'closed')][string]$Part, [bool]$WithState = $true, [switch]$StateKeysOnly)
    # #1047 -Part closed -StateKeysOnly: only the closed rows whose item key is in the key set @KeyStage
    # (sidata.DataOutKeyStage: the output's state keys, Read-SIDataOutClosedKeys) -- or whose key is longer than 380 (the
    # item key is then hashed in PowerShell; such a row is always read). The item key as Get-SIDataOutItemKeyFull makes it
    # for a closed row: '<CiId, or asset:<asset> when there is no CiId>|<finding key>'.
    if ($Part -eq 'closed' -and $StateKeysOnly) {
        return @'
SELECT TOP (CONVERT(int, @Take)) CAST(NULL AS bigint) AS CiFindingId, s.CiId, CASE WHEN s.OwnerKey LIKE N'asset:%' THEN SUBSTRING(s.OwnerKey, 7, 400) END AS AssetId, s.FindingKey,
       CAST(NULL AS float) AS RiskScore, CAST(NULL AS float) AS WeightedRiskScore, CAST(NULL AS tinyint) AS Tier, CAST(NULL AS nvarchar(max)) AS DocJson,
       c.Name AS CiName, c.Class AS CiClass, c.AssetType AS CiAssetType, c.Tier AS CiTier, JSON_VALUE(c.DocJson, '$.si_os_family') AS CiOsFamily, c.CmdbId, c.CmdbName, c.CmdbCriticality, JSON_VALUE(c.DocJson, '$.si_cmdb_data_sensitivity') AS CmdbDataSensitivity,
       s.State, s.FirstDetected, s.LastSeen, s.ClosedAt, CASE WHEN s.CloseReason LIKE N'left out by%' THEN ISNULL(s.LeftOutBy, s.CloseReason) ELSE s.CloseReason END AS CloseReason, s.AbsentRuns, s.OwnerKey AS PageOwner
FROM sidata.CiFindingState AS s
LEFT JOIN sidata.Ci AS c ON c.CiId = s.CiId
CROSS APPLY (SELECT CONVERT(nvarchar(max), CASE WHEN s.CiId IS NOT NULL AND DATALENGTH(s.CiId) > 0 THEN s.CiId
                                               ELSE N'asset:' + ISNULL(CASE WHEN s.OwnerKey LIKE N'asset:%' THEN SUBSTRING(s.OwnerKey, 7, 400) END, N'') END)
                    + N'|' + s.FindingKey AS ItemKey) AS ik
WHERE s.State = N'closed'
  AND (s.OwnerKey > @AfterOwner OR (s.OwnerKey = @AfterOwner AND s.FindingKey > @AfterKey))
  AND NOT EXISTS (SELECT 1 FROM sidata.CiFinding AS f WHERE f.FindingKey = s.FindingKey AND COALESCE(f.CiId, N'asset:' + f.AssetId) = s.OwnerKey)
  AND (DATALENGTH(ik.ItemKey) / 2 > 380
       OR EXISTS (SELECT 1 FROM sidata.DataOutKeyStage AS k WHERE k.StageId = CONVERT(uniqueidentifier, @KeyStage) AND k.ItemKey = CONVERT(nvarchar(380), ik.ItemKey) COLLATE Latin1_General_100_BIN2))
ORDER BY s.OwnerKey, s.FindingKey;
'@
    }
    if ($Part -eq 'open') {
        if (-not $WithState) {
            return @'
SELECT TOP (CONVERT(int, @Take)) f.CiFindingId, f.CiId, f.AssetId, f.FindingKey, f.RiskScore, f.WeightedRiskScore, f.Tier, f.DocJson, CONVERT(nvarchar(30), f.CollectionTime, 127) AS SiCollectionTimeText,
       c.Name AS CiName, c.Class AS CiClass, c.AssetType AS CiAssetType, c.Tier AS CiTier, JSON_VALUE(c.DocJson, '$.si_os_family') AS CiOsFamily, c.CmdbId, c.CmdbName, c.CmdbCriticality,
       JSON_VALUE(c.DocJson, '$.si_cmdb_data_sensitivity') AS CmdbDataSensitivity,
       CAST(NULL AS nvarchar(16)) AS State, CAST(NULL AS datetime2(3)) AS FirstDetected, CAST(NULL AS datetime2(3)) AS LastSeen,
       CAST(NULL AS datetime2(3)) AS ClosedAt, CAST(NULL AS nvarchar(32)) AS CloseReason, CAST(NULL AS int) AS AbsentRuns
FROM sidata.CiFinding AS f
LEFT JOIN sidata.Ci AS c ON c.CiId = f.CiId
WHERE f.CiFindingId > CONVERT(bigint, @After)
ORDER BY f.CiFindingId;
'@
        }
        return @'
SELECT TOP (CONVERT(int, @Take)) f.CiFindingId, f.CiId, f.AssetId, f.FindingKey, f.RiskScore, f.WeightedRiskScore, f.Tier, f.DocJson, CONVERT(nvarchar(30), f.CollectionTime, 127) AS SiCollectionTimeText,
       c.Name AS CiName, c.Class AS CiClass, c.AssetType AS CiAssetType, c.Tier AS CiTier, JSON_VALUE(c.DocJson, '$.si_os_family') AS CiOsFamily, c.CmdbId, c.CmdbName, c.CmdbCriticality,
       JSON_VALUE(c.DocJson, '$.si_cmdb_data_sensitivity') AS CmdbDataSensitivity,
       s.State, s.FirstDetected, s.LastSeen, s.ClosedAt, CASE WHEN s.CloseReason LIKE N'left out by%' THEN ISNULL(s.LeftOutBy, s.CloseReason) ELSE s.CloseReason END AS CloseReason, s.AbsentRuns
FROM sidata.CiFinding AS f
LEFT JOIN sidata.Ci AS c ON c.CiId = f.CiId
LEFT JOIN sidata.CiFindingState AS s ON s.OwnerKey = CASE WHEN f.AssetId > N'' THEN N'asset:' + f.AssetId ELSE f.CiId END AND s.FindingKey = f.FindingKey
WHERE f.CiFindingId > CONVERT(bigint, @After)
ORDER BY f.CiFindingId;
'@
    }
    @'
SELECT TOP (CONVERT(int, @Take)) CAST(NULL AS bigint) AS CiFindingId, s.CiId, CASE WHEN s.OwnerKey LIKE N'asset:%' THEN SUBSTRING(s.OwnerKey, 7, 400) END AS AssetId, s.FindingKey,
       CAST(NULL AS float) AS RiskScore, CAST(NULL AS float) AS WeightedRiskScore, CAST(NULL AS tinyint) AS Tier, CAST(NULL AS nvarchar(max)) AS DocJson,
       c.Name AS CiName, c.Class AS CiClass, c.AssetType AS CiAssetType, c.Tier AS CiTier, JSON_VALUE(c.DocJson, '$.si_os_family') AS CiOsFamily, c.CmdbId, c.CmdbName, c.CmdbCriticality, JSON_VALUE(c.DocJson, '$.si_cmdb_data_sensitivity') AS CmdbDataSensitivity,
       s.State, s.FirstDetected, s.LastSeen, s.ClosedAt, CASE WHEN s.CloseReason LIKE N'left out by%' THEN ISNULL(s.LeftOutBy, s.CloseReason) ELSE s.CloseReason END AS CloseReason, s.AbsentRuns, s.OwnerKey AS PageOwner
FROM sidata.CiFindingState AS s
LEFT JOIN sidata.Ci AS c ON c.CiId = s.CiId
WHERE s.State = N'closed'
  AND (s.OwnerKey > @AfterOwner OR (s.OwnerKey = @AfterOwner AND s.FindingKey > @AfterKey))
  AND NOT EXISTS (SELECT 1 FROM sidata.CiFinding AS f WHERE f.FindingKey = s.FindingKey AND COALESCE(f.CiId, N'asset:' + f.AssetId) = s.OwnerKey)
ORDER BY s.OwnerKey, s.FindingKey;
'@
}

function Get-SIDataOutCarrySourceSql {
    <#
        #899 THE LAST COMPLETE RESULT OF EACH REPORT THE NEWEST RUN COULD NOT COMPLETE (@frozenReports, a JSON array): the
        collection the data sync's per-report carry took it from (sidata.CollectionReportCarry.FromCollectionId of the newest
        Detailed collection -- that carry never takes a collection in which the report was NotComplete). One row per report:
        ReportName, FromCollectionId (NULL = no complete earlier result). A database without the carry table answers none.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionReportCarry') IS NULL OR OBJECT_ID('sidata.Collection') IS NULL
BEGIN SELECT CAST(NULL AS NVARCHAR(256)) AS ReportName, CAST(NULL AS INT) AS FromCollectionId WHERE 1 = 0; RETURN; END
DECLARE @newest INT = (SELECT TOP (1) CollectionId FROM sidata.Collection WHERE Kind = N'Detailed' AND Status = N'Complete' ORDER BY CollectionTime DESC);
SELECT r.k AS ReportName, (SELECT MAX(c.FromCollectionId) FROM sidata.CollectionReportCarry c WHERE c.CollectionId = @newest AND c.ReportName = r.k) AS FromCollectionId
FROM (SELECT DISTINCT LTRIM(RTRIM(k)) AS k FROM OPENJSON(ISNULL(@frozenReports, N'[]')) WITH (k NVARCHAR(256) '$') WHERE NULLIF(LTRIM(RTRIM(k)), N'') IS NOT NULL) r
ORDER BY r.k;
'@
}

function Get-SIDataOutUnverifiedSourceSql {
    <#
        #1786 A REPORT THAT CAN'T BE VERIFIED (@frozenReports, a JSON array): it has rows of its own in the newest collection, so
        the data sync carried nothing for it -- and what is missing from it is not known to be gone. Per such report -- not
        verified in the newest Detailed collection, or in the collection its carried result was taken from -- Since: the
        collection time of its last VERIFIED result before that one (none: its first unverified one). What was seen in that
        result or later is kept as last sent (Get-SIDataOutUnverifiedKeysSql). Rows: ReportName, Since (ISO). No row = not such
        a report; a database without the columns answers none.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.RaReportStatus') IS NULL OR OBJECT_ID('sidata.Collection') IS NULL OR OBJECT_ID('sidata.CollectionReportCarry') IS NULL OR COL_LENGTH('sidata.RaReportStatus', 'HoldKind') IS NULL
BEGIN SELECT CAST(NULL AS NVARCHAR(256)) AS ReportName, CAST(NULL AS NVARCHAR(30)) AS Since WHERE 1 = 0; RETURN; END
DECLARE @newest INT, @nt DATETIME2(3);
SELECT TOP (1) @newest = CollectionId, @nt = CollectionTime FROM sidata.Collection WHERE Kind = N'Detailed' AND Status = N'Complete' ORDER BY CollectionTime DESC;
EXEC sp_executesql N'
SELECT r.k AS ReportName, CONVERT(nvarchar(30), COALESCE(g.T, u.T), 126) AS Since
FROM (SELECT DISTINCT LTRIM(RTRIM(k)) AS k FROM OPENJSON(ISNULL(@f, N''[]'')) WITH (k NVARCHAR(256) ''$'') WHERE NULLIF(LTRIM(RTRIM(k)), N'''') IS NOT NULL) r
OUTER APPLY (SELECT MAX(c.FromCollectionId) AS F, COUNT(*) AS N FROM sidata.CollectionReportCarry c WHERE c.CollectionId = @newest AND c.ReportName = r.k) c
CROSS APPLY (SELECT CASE WHEN c.N = 0 THEN @nt ELSE (SELECT x.CollectionTime FROM sidata.Collection x WHERE x.CollectionId = c.F) END AS T) a
JOIN sidata.RaReportStatus v ON v.CollectionTime = a.T AND v.Grain = N''Detailed'' AND v.ReportName = r.k AND v.State = N''Unverified'' AND v.HoldKind = N''cut-unverified''
OUTER APPLY (SELECT MAX(s.CollectionTime) AS T FROM sidata.RaReportStatus s JOIN sidata.Collection p ON p.CollectionTime = s.CollectionTime AND p.Kind = N''Detailed'' AND p.Status = N''Complete''
             WHERE s.Grain = N''Detailed'' AND s.ReportName = r.k AND s.State = N''Complete'' AND s.CollectionTime < a.T) g
OUTER APPLY (SELECT MIN(s.CollectionTime) AS T FROM sidata.RaReportStatus s WHERE s.Grain = N''Detailed'' AND s.ReportName = r.k AND s.State = N''Unverified'' AND s.HoldKind = N''cut-unverified'') u
ORDER BY r.k;', N'@f nvarchar(max), @newest int, @nt datetime2(3)', @f = @frozenReports, @newest = @newest, @nt = @nt;
'@
}

function Get-SIDataOutUnverifiedKeysSql {
    <#
        #1786 The OPEN findings (sidata.CiFindingState) a report of @src ([{ ReportName, Since }], Get-SIDataOutUnverifiedSourceSql)
        found, that the newest collection does not have and that were LAST SEEN in the report's last verified result or later --
        never an open state alone (#899): one last seen before that result was already missing from a verified one. A page at a
        time by the lifecycle row's key (@Take after @AfterOwner / @AfterKey), each row once.
    #>
    @'
SET NOCOUNT ON;
DECLARE @s TABLE (ReportName NVARCHAR(256) NOT NULL PRIMARY KEY, Since DATETIME2(3) NOT NULL);
INSERT @s SELECT ReportName, MIN(TRY_CONVERT(datetime2(3), Since, 126)) FROM OPENJSON(ISNULL(@src, N'[]')) WITH (ReportName NVARCHAR(256), Since NVARCHAR(30)) WHERE ReportName IS NOT NULL AND TRY_CONVERT(datetime2(3), Since, 126) IS NOT NULL GROUP BY ReportName;
SELECT TOP (CONVERT(int, @Take)) st.CiId, CASE WHEN st.OwnerKey LIKE N'asset:%' THEN SUBSTRING(st.OwnerKey, 7, 400) END AS AssetId, st.FindingKey, m.ReportName, st.OwnerKey AS PageOwner
FROM sidata.CiFindingState AS st
CROSS APPLY (SELECT TOP (1) x.ReportName FROM @s AS x
             WHERE st.LastSeen >= DATEADD(second, -5, x.Since) AND CHARINDEX(N';' + REPLACE(x.ReportName, N' ', N'') + N';', N';' + REPLACE(st.DetectedBy, N' ', N'') + N';') > 0 ORDER BY x.ReportName) AS m
WHERE (st.OwnerKey > @AfterOwner OR (st.OwnerKey = @AfterOwner AND st.FindingKey > @AfterKey)) AND st.State <> N'closed'
  AND NOT EXISTS (SELECT 1 FROM sidata.CiFinding AS cf WHERE cf.FindingKey = st.FindingKey AND COALESCE(cf.CiId, N'asset:' + cf.AssetId) = st.OwnerKey)
ORDER BY st.OwnerKey, st.FindingKey;
'@
}

function Get-SIDataOutCarryKeysSql {
    <#
        Per report the newest run could not complete: the OPEN findings (sidata.CiFindingState) the newest collection does not
        have -- ONLY those IN THAT REPORT'S LAST COMPLETE RESULT (@src: [{ ReportName, FromId }] from Get-SIDataOutCarrySourceSql;
        the finding's row there, sidata.Finding.RaFindingKey = '<owner>|<finding key>'). Their keys are kept as last sent by
        the findings outputs. #899: a lifecycle state alone is NEVER enough -- a state left open after its report row is gone
        (a key change, an old owner key) is not re-sent as a finding. A database without the lifecycle table or the finding
        key column answers none. #639: a page at a time (@Take after @AfterId, the last complete result's own row id), each
        row with the report it came from.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL OR OBJECT_ID('sidata.CiFinding') IS NULL OR COL_LENGTH('sidata.Finding', 'RaFindingKey') IS NULL
BEGIN SELECT CAST(NULL AS NVARCHAR(64)) AS CiId, CAST(NULL AS NVARCHAR(400)) AS AssetId, CAST(NULL AS NVARCHAR(256)) AS FindingKey, CAST(NULL AS NVARCHAR(256)) AS ReportName, CAST(NULL AS INT) AS FromCollectionId, CAST(NULL AS BIGINT) AS PageId WHERE 1 = 0; RETURN; END
DECLARE @s TABLE (ReportName NVARCHAR(256) NOT NULL PRIMARY KEY, FromId INT NOT NULL);
INSERT @s SELECT ReportName, MAX(FromId) FROM OPENJSON(ISNULL(@src, N'[]')) WITH (ReportName NVARCHAR(256), FromId INT) WHERE ReportName IS NOT NULL AND FromId IS NOT NULL GROUP BY ReportName;
SELECT TOP (CONVERT(int, @Take)) st.CiId, CASE WHEN st.OwnerKey LIKE N'asset:%' THEN SUBSTRING(st.OwnerKey, 7, 400) END AS AssetId, st.FindingKey,
       f.ReportName, f.CollectionId AS FromCollectionId, f.FindingId AS PageId
FROM sidata.Finding AS f
JOIN @s AS x ON x.FromId = f.CollectionId AND x.ReportName = f.ReportName
CROSS APPLY (SELECT CHARINDEX(N'|', f.RaFindingKey) AS P) AS sp
JOIN sidata.CiFindingState AS st ON sp.P > 1 AND st.OwnerKey = LEFT(f.RaFindingKey, CASE WHEN sp.P > 1 THEN sp.P - 1 ELSE 0 END) AND st.FindingKey = SUBSTRING(f.RaFindingKey, sp.P + 1, 400)
WHERE f.CollectionId IN (SELECT FromId FROM @s) AND f.FindingId > CONVERT(bigint, @AfterId) AND f.RaFindingKey IS NOT NULL
  AND st.State <> N'closed'
  AND NOT EXISTS (SELECT 1 FROM sidata.CiFinding AS cf WHERE cf.FindingKey = st.FindingKey AND COALESCE(cf.CiId, N'asset:' + cf.AssetId) = st.OwnerKey)
ORDER BY f.FindingId;
'@
}

function New-SIDataOutItemCursor {
    <#
        #639 ONE GRAIN, A PAGE AT A TIME, PULLED: the reader of one grain as a cursor -- Get-SIDataOutNextPage hands the next
        page (@{ Items; Frozen }) or $null at the end; nothing but the page in hand is held. The data-out writer pulls a page
        when its destination is ready for it (the streamed workbook asks for its next page), so the grain is never held whole
        and never kept for another output.
          -Invoke   the data database (mode 'reader' | 'scalar' | 'nonquery'), the grain read in key pages
          -Items    an item list already in hand (tests; the CI build) -- handed out in pages of -PageSize
          -Disabled SI_DisabledAssets_Connectors: @{ Cis; Include; Set (the CIs as a set, built once: New-SIDataOutDisabled) }, $null = keep all -- a disabled account's items are left
                    out of the page, their keys handed on as Frozen (what was sent for them stays as it was)
          -Stage    the summary grain: the data database's staging of the summary (Test-SIDataOutStageReady), so only one page
                    of findings and one page of groups is held; $null = the groups are built in memory (a database without
                    the staging tables, the offline tests)
          -Source   a reader of its own pages (the CI build's workbook: the CIs of that build, read back from sidata.Ci) --
                    { param($State) } called with -SourceState for each next page -> @{ Items; Frozen; Rows (read) }, or
                    $null at the end. It pages and leaves out the disabled itself; the cursor hands its pages on as they are.
        The summary grain is built from the findings pages as they are read and handed out a page of groups at a time.
    #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][string]$Grain, $Disabled, [int]$PageSize = 5000,
          [AllowEmptyCollection()][object[]]$Items, [switch]$FromItems, [scriptblock]$Stage,
          # the scale measurement (tests\scale): items made a page at a time -- { param([long]$At, [int]$Take) } -> items, -Total in all
          [scriptblock]$Generator, [long]$Total = 0,
          [scriptblock]$Source, [hashtable]$SourceState)
    if ($PageSize -lt 1) { $PageSize = 5000 }
    $c = @{ Grain = $Grain; Invoke = $Invoke; Disabled = $Disabled; PageSize = $PageSize; Phase = 'start'; Rows = 0L; Stage = $Stage
            ByList = 0L; ByFlag = 0L   # #1729 the items left out as disabled: because a source record of their CI says so, or the item itself
            After = ''; AfterId = 0L; AfterOwner = ''; AfterKey = ''; HasState = $null; Items = $null; At = 0; Inner = $null; Groups = $null; StageId = ''; Seq = 0L; AfterSeq = 0L
            Generator = $Generator; Total = $Total; Source = $Source; SourceState = $SourceState }
    if ($Generator) { $c.Phase = 'gen' }
    elseif ($Source) { $c.Phase = 'source' }
    elseif ($FromItems) { $c.Phase = 'items'; $c.Items = @($Items) }
    elseif (-not $Invoke) { throw 'New-SIDataOutItemCursor: -Invoke (the data database) or -Items is needed' }
    $c
}

function Select-SIDataOutCursorPage {
    <# One page of items through the SI_DisabledAssets_Connectors decision: @{ Items; Frozen } (the summary is never filtered here). #>
    param([Parameter(Mandatory)][hashtable]$Cursor, [AllowEmptyCollection()][object[]]$Items = @(), [string]$Grain)
    if (-not $Grain) { $Grain = $Cursor.Grain }
    if ($null -ne $Cursor.Disabled -and $Grain -ne 'finding_summary') {
        $dset = $null; if ($Cursor.Disabled.PSObject.Properties['Set']) { $dset = $Cursor.Disabled.Set }
        $sel = Select-SIDataOutEnabledItems -Grain $Grain -Items @($Items) -DisabledCis $(if ($null -eq $dset) { [string[]]@($Cursor.Disabled.Cis) } else { [string[]]@() }) -DisabledSet $dset -Include ([bool]$Cursor.Disabled.Include)
        $Cursor.ByList += [long]@($sel.ListKeys).Count; $Cursor.ByFlag += [long]($sel.Count - @($sel.ListKeys).Count)
        return @{ Items = @($sel.Kept); Frozen = [string[]]@($sel.FrozenKeys); FrozenByList = [string[]]@($sel.ListKeys) }
    }
    @{ Items = @($Items); Frozen = [string[]]@() }
}

$script:SIDataOutOnlyCisPart = 40   # so many machines a read of Cursor.OnlyCis names at once: each page reads the findings of its part again, so a part is about one page (5,000)

function Select-SIDataOutOnlyCis {
    <#
        PURE. A findings page (Get-SIDataOutFindingPageSql) for the machines of Cursor.OnlyCis (their ids) alone; without it the
        page as it is. A part of the machines at a time (Cursor.OnlyAt), as an indexed table @o that the read starts from: each
        machine is one seek on CiId, so the cost follows the machines asked for and not all findings. A finding whose machine
        stands only in its document is read once, after the parts (Cursor.OnlyLoose), by a seek on the rows without a CiId.
        The open page takes its @Take findings first and looks up the machine and the lifecycle of those alone; every join is
        a seek for each row (LOOP JOIN), so that the plan never reads the ledger or the machines whole for one part.
        Returns @{ Sql; Params }.
    #>
    param([Parameter(Mandatory)][hashtable]$Cursor, [Parameter(Mandatory)][string]$Sql, [Parameter(Mandatory)][hashtable]$Params)
    if (-not $Cursor['OnlyCis']) { return @{ Sql = $Sql; Params = $Params } }
    $ids = [string[]]@($Cursor.OnlyCis); $at = [int]$Cursor['OnlyAt']
    if (-not $Cursor['OnlyLoose']) { $ids = [string[]]@($ids[$at..([Math]::Min($at + $script:SIDataOutOnlyCisPart, $ids.Count) - 1)]) }
    $Params['OnlyCis'] = ConvertTo-Json -InputObject $ids -Compress
    $from = 'FROM sidata.CiFinding AS f'; $order = 'ORDER BY f.CiFindingId;'; $seek = 'WITH (FORCESEEK (CX_CiFinding (CiId)))'
    if ($Sql.Contains('AS PageOwner')) {
        $Sql = $Sql.Replace('FROM sidata.CiFindingState AS s', 'FROM @o AS o INNER LOOP JOIN sidata.CiFindingState AS s ON s.CiId = o.k')
        # the same question in two halves, each one seek
        $not = 'NOT EXISTS (SELECT 1 FROM sidata.CiFinding AS f WHERE f.FindingKey = s.FindingKey AND {0})'
        $Sql = $Sql.Replace(($not -f 'COALESCE(f.CiId, N''asset:'' + f.AssetId) = s.OwnerKey'), (($not -f 'f.CiId = s.OwnerKey') + ' AND ' + ($not -f 'f.CiId IS NULL AND N''asset:'' + f.AssetId = s.OwnerKey')))
    }
    elseif ($Cursor['OnlyLoose']) { $Sql = $Sql.Replace($from, "$from $seek").Replace($order, "  AND (f.CiId IS NULL OR f.CiId = N'') AND JSON_VALUE(f.DocJson, '`$.si_ci_id') IN (SELECT k FROM @o)`n" + $order) }
    else {
        $Sql = $Sql.Replace($from, ("FROM (SELECT TOP (CONVERT(int, @Take)) f.* FROM @o AS o INNER LOOP JOIN sidata.CiFinding AS f $seek ON f.CiId = o.k`n" +
                                    '      WHERE f.CiFindingId > CONVERT(bigint, @After) ORDER BY f.CiFindingId) AS f'))
    }
    $Sql = $Sql.TrimEnd().TrimEnd(';') + "`nOPTION (LOOP JOIN);"
    $o = "SET NOCOUNT ON;`nDECLARE @o TABLE (k nvarchar(64) NOT NULL PRIMARY KEY WITH (IGNORE_DUP_KEY = ON));`nINSERT @o (k) SELECT k FROM OPENJSON(@OnlyCis) WITH (k nvarchar(64) '`$') WHERE k > N'';`n"
    @{ Sql = $o + $Sql; Params = $Params }
}

function Step-SIDataOutOnlyCis {
    <# The part of Cursor.OnlyCis in hand is read: on to the next one ($true), or there is none (-Part closed has no read of its own for findings without a CiId). $false without OnlyCis. #>
    param([Parameter(Mandatory)][hashtable]$Cursor, [Parameter(Mandatory)][ValidateSet('open', 'closed')][string]$Part)
    $c = $Cursor
    if (-not $c['OnlyCis']) { return $false }
    $more = $false
    if (-not $c['OnlyLoose']) {
        $c['OnlyAt'] = [int]$c['OnlyAt'] + $script:SIDataOutOnlyCisPart
        if ($c.OnlyAt -lt @($c.OnlyCis).Count) { $more = $true } elseif ($Part -eq 'open') { $c['OnlyLoose'] = $true; $more = $true }
    }
    $c.AfterId = 0L; $c.AfterOwner = ''; $c.AfterKey = ''
    if (-not $more) { $c['OnlyAt'] = 0; $c['OnlyLoose'] = $false }
    $more
}

function Get-SIDataOutNextPage {
    <#
        The next page of the cursor (New-SIDataOutItemCursor): @{ Items; Frozen }, or $null when the grain is read. A page may
        hold no items (all of it left out as disabled) -- the caller asks for the next one. Cursor.Rows counts the rows read.
    #>
    param([Parameter(Mandatory)][hashtable]$Cursor)
    $c = $Cursor
    $take = [int]$c.PageSize
    while ($true) {
        switch ($c.Phase) {
            'items' {
                if ($c.At -ge $c.Items.Count) { $c.Phase = 'done'; $c.Items = $null; continue }
                $n = [Math]::Min($take, $c.Items.Count - $c.At)
                $page = @($c.Items[$c.At..($c.At + $n - 1)])
                $c.At += $n; $c.Rows += $n
                return (Select-SIDataOutCursorPage -Cursor $c -Items $page)
            }
            'gen' {
                if ($c.Rows -ge $c.Total) { $c.Phase = 'done'; continue }
                $n = [int][Math]::Min([long]$take, $c.Total - $c.Rows)
                $page = @(& $c.Generator $c.Rows $n)
                $c.Rows += $n
                return (Select-SIDataOutCursorPage -Cursor $c -Items $page)
            }
            'source' {
                $pg = & $c.Source $c.SourceState
                if ($null -eq $pg) { $c.Phase = 'done'; continue }
                $c.Rows += [long]$pg.Rows
                return @{ Items = @($pg.Items); Frozen = [string[]]@($pg.Frozen) }
            }
            'start' {
                switch ($c.Grain) {
                    { $_ -in 'ci', 'record' } { $c.Phase = 'keyed' }
                    'ci_finding' {
                        $c.HasState = [int](& $c.Invoke "SELECT CASE WHEN OBJECT_ID(N'sidata.CiFindingState') IS NULL THEN 0 ELSE 1 END" @{} 'scalar') -eq 1
                        $c.Phase = 'open'
                    }
                    'finding_summary' { $c.Phase = 'summary-build' }
                    { $_ -in 'remediation_task', 'remediation_task_finding' } {
                        $c.Phase = 'task'; $c['TaskCollection'] = ''
                        # #1367 the task's context columns are read once the database has them (asked once per output)
                        $cx = $null; try { $cx = & $c.Invoke "SELECT CASE WHEN COL_LENGTH('sidata.RemediationTask', 'ContextHash') IS NULL THEN 0 ELSE 1 END" @{} 'scalar' } catch { $cx = $null }
                        $cxi = 0; [void][int]::TryParse([string]$cx, [ref]$cxi)
                        $c['TaskContext'] = ($cxi -eq 1)
                    }
                    default { throw "unknown output grain '$($c.Grain)'" }
                }
                continue
            }
            'keyed' {
                $sql = if ($c.Grain -eq 'ci') { Get-SIDataOutCiSql } else { Get-SIDataOutRecordSql }
                $keyCol = if ($c.Grain -eq 'ci') { 'CiId' } else { 'RecordKey' }
                $a = & $c.Invoke $sql @{ Take = $take; After = [string]$c.After } 'reader'; $rows = @(@($a) | Where-Object { $_ }); $a = $null
                if ($rows.Count -eq 0) { $c.Phase = 'done'; continue }
                $items = @(foreach ($r in $rows) { if ($c.Grain -eq 'ci') { ConvertFrom-SIDataOutCiRow $r } else { ConvertFrom-SIDataOutRecordRow $r } })
                $c.Rows += $rows.Count
                $c.After = [string]$rows[$rows.Count - 1][$keyCol]
                if ($rows.Count -lt $take) { $c.Phase = 'done' }
                $rows = $null
                return (Select-SIDataOutCursorPage -Cursor $c -Items $items)
            }
            'task' {
                # #1277 the remediation tasks (or their links) of the newest collection whose tasks are built -- the collection
                # chosen on the first page and kept for every later one (a build that lands meanwhile is the next run's)
                $links = ($c.Grain -eq 'remediation_task_finding')
                $a = & $c.Invoke (Get-SIDataOutTaskPageSql -Links:$links -Context:([bool]($c.ContainsKey('TaskContext') -and $c.TaskContext))) @{ Take = $take; CollectionId = [string]$c.TaskCollection; AfterId = [string]$c.After; AfterKey = [string]$c.AfterKey } 'reader'
                $rows = @(@($a) | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }); $a = $null
                if ($rows.Count -eq 0) { $c.Phase = 'done'; continue }
                $items = @(foreach ($r in $rows) { ConvertFrom-SIDataOutTaskRow -Row $r -Links:$links })
                $c.Rows += $rows.Count
                $last = $rows[$rows.Count - 1]
                $c.TaskCollection = [string]$last['CollectionId']; $c.After = [string]$last['TaskHex']
                # the vulnerable-item output's scope (Invoke-SIDataOut sets TaskScope): a task of findings it does not send is not sent
                if ($c.ContainsKey('TaskScope') -and $null -ne $c.TaskScope) {
                    $sel = Select-SIDataOutTaskScoped -Invoke $c.Invoke -CollectionId ([string]$c.TaskCollection) -Items $items -Links:$links -Scope $c.TaskScope.Scope -CiScope $c.TaskScope.CiScope -Record:([bool]($c.TaskScope.ContainsKey('Record') -and $c.TaskScope.Record))
                    $items = @($sel.Kept); $c.TaskScope.LeftOut = [long]$c.TaskScope.LeftOut + [long]$sel.LeftOut
                }
                if ($links) { $c.AfterKey = [string]$last['FindingKey'] }
                if ($rows.Count -lt $take) { $c.Phase = 'done' }
                $rows = $null
                return (Select-SIDataOutCursorPage -Cursor $c -Items $items)
            }
            'open' {
                $q = Select-SIDataOutOnlyCis -Cursor $c -Sql (Get-SIDataOutFindingPageSql -Part open -WithState ([bool]$c.HasState)) -Params @{ Take = $take; After = [string]$c.AfterId }
                $a = & $c.Invoke $q.Sql $q.Params 'reader'; $rows = @(@($a) | Where-Object { $_ }); $a = $null
                if ($rows.Count -eq 0) { if (-not (Step-SIDataOutOnlyCis -Cursor $c -Part open)) { $c.Phase = $(if ($c.HasState) { 'closed' } else { 'done' }) }; continue }
                $items = @(foreach ($r in $rows) { ConvertFrom-SIDataOutFindingRow $r })
                $c.Rows += $rows.Count
                $c.AfterId = [long]$rows[$rows.Count - 1]['CiFindingId']
                if ($rows.Count -lt $take -and -not (Step-SIDataOutOnlyCis -Cursor $c -Part open)) { $c.Phase = $(if ($c.HasState) { 'closed' } else { 'done' }) }
                $rows = $null
                return (Select-SIDataOutCursorPage -Cursor $c -Items $items)
            }
            'closed' {
                # #1047 only the closed findings the output has a state row for (Enable-SIDataOutClosedKeys): staged once, on
                # the first closed page
                $ck = $(if ($c.ContainsKey('ClosedKeys')) { $c.ClosedKeys } else { $null })
                if ($ck -and -not $ck.Set) { $ck.Set = Read-SIDataOutClosedKeys -Cursor $c }
                $p = @{ Take = $take; AfterOwner = [string]$c.AfterOwner; AfterKey = [string]$c.AfterKey }; if ($ck) { $p['KeyStage'] = [string]$ck.Set.Id }
                $q = Select-SIDataOutOnlyCis -Cursor $c -Sql (Get-SIDataOutFindingPageSql -Part closed -StateKeysOnly:([bool]$ck)) -Params $p
                $a = & $c.Invoke $q.Sql $q.Params 'reader'
                $rows = @(@($a) | Where-Object { $_ }); $a = $null
                if ($rows.Count -eq 0) { if (Step-SIDataOutOnlyCis -Cursor $c -Part closed) { continue }; $c.Phase = 'done'; if ($ck) { Clear-SIDataOutKeySet -Set $ck.Set }; continue }
                $items = @(foreach ($r in $rows) { ConvertFrom-SIDataOutFindingRow $r })
                $c.Rows += $rows.Count
                $c.AfterOwner = [string]$rows[$rows.Count - 1]['PageOwner']; $c.AfterKey = [string]$rows[$rows.Count - 1]['FindingKey']
                if ($rows.Count -lt $take -and -not (Step-SIDataOutOnlyCis -Cursor $c -Part closed)) { $c.Phase = 'done'; if ($ck) { Clear-SIDataOutKeySet -Set $ck.Set } }
                $rows = $null
                return (Select-SIDataOutCursorPage -Cursor $c -Items $items)
            }
            'summary-build' {
                # the summary of the findings that are SENT: built from the findings pages after the disabled ones are left
                # out -- in the data database's staging (one page of findings and one page of groups held), else in memory
                $inner = New-SIDataOutItemCursor -Invoke $c.Invoke -Grain 'ci_finding' -Disabled $c.Disabled -PageSize $take
                if ($c.Stage) { $c.StageId = [guid]::NewGuid().ToString() } else { $c.Groups = [ordered]@{} }
                try {
                    while ($null -ne ($pg = Get-SIDataOutNextPage -Cursor $inner)) {
                        if ($c.Stage) { Add-SIDataOutSummaryStage -Cursor $c -Items @($pg.Items) }
                        else { Add-SIDataOutSummaryItems -Groups $c.Groups -Items @($pg.Items) }
                        $pg = $null
                    }
                    $c.Rows = $inner.Rows; $c.ByList = $inner.ByList; $c.ByFlag = $inner.ByFlag
                    if ($c.Stage) { [void](& $c.Stage (Get-SIDataOutSummaryGroupSql) @{ StageId = $c.StageId } 'nonquery') }
                } catch {
                    if ($c.Stage) { Clear-SIDataOutSummaryStage -Cursor $c }
                    throw
                }
                $c.Phase = 'summary-emit'
                continue
            }
            'summary-emit' {
                if (-not $c.Stage) {
                    $sum = ConvertFrom-SIDataOutSummaryGroups -Groups $c.Groups   # one list (return , ...): assigned, never @(<call>)
                    $c.Groups = $null; $c.Phase = 'done'
                    return @{ Items = @($sum); Frozen = [string[]]@() }
                }
                $a = & $c.Stage (Get-SIDataOutSummaryPageSql) @{ StageId = $c.StageId; Take = $take; After = [string]$c.AfterSeq } 'reader'; $rows = @(@($a) | Where-Object { $_ }); $a = $null
                if ($rows.Count -eq 0) { Clear-SIDataOutSummaryStage -Cursor $c; $c.Phase = 'done'; continue }
                $items = @(foreach ($r in $rows) { ConvertFrom-SIDataOutSummaryRow $r })
                $c.AfterSeq = [long]$rows[$rows.Count - 1]['FirstSeq']
                if ($rows.Count -lt $take) { Clear-SIDataOutSummaryStage -Cursor $c; $c.Phase = 'done' }
                $rows = $null
                return @{ Items = $items; Frozen = [string[]]@() }
            }
            default { return $null }
        }
    }
}

function Read-SIDataOutClosedKeys {
    <#
        #1047 The output's state keys (cfg.DataOutItem, the settings database, a page at a time by key) staged into a key set
        of the data database (sidata.DataOutKeyStage) -- the closed pass reads only the closed findings whose key is there
        (Get-SIDataOutFindingPageSql -Part closed -StateKeysOnly). Returns the key set.
    #>
    param([Parameter(Mandatory)][hashtable]$Cursor)
    $ck = $Cursor.ClosedKeys
    $set = New-SIDataOutKeySet -Stage $Cursor.Stage
    $after = ''
    while ($true) {
        $a = & $ck.Store.Invoke (Get-SIDataOutStatePageSql) @{ OutputId = [string]$ck.OutputId; Take = 5000; After = $after } 'reader'
        $rs = @(@($a) | Where-Object { $_ -is [System.Collections.IDictionary] }); $a = $null
        if ($rs.Count -eq 0) { break }
        $null = Add-SIDataOutKeys -Set $set -Keys ([string[]]@(foreach ($r in $rs) { [string]$r['ItemKey'] }))
        $after = [string]$rs[$rs.Count - 1]['ItemKey']
        if ($rs.Count -lt 5000) { break }
    }
    $set
}

function Test-SIDataOutScopeLeavesClosedOut {
    <#
        PURE. #1047 Does the scope leave out EVERY closed finding the newest collection no longer has? Such a finding is read
        from the lifecycle alone -- it has no document -- so a scope filter on a field of the finding's document (not one the
        row's columns fill) never passes for it: out of scope. Without a state row (never sent) it gets no row from the
        action table (out_of_scope over none); only the closed findings the output has a state row for can get one.
    #>
    param($Scope)
    if ($null -eq $Scope -or -not $Scope.PSObject.Properties['Filters']) { return $false }
    foreach ($f in @($Scope.Filters)) {
        if ($null -eq $f -or -not $f.Field) { continue }
        if ($script:SIDataOutRowFields -notcontains ([string]$f.Field).ToLowerInvariant()) { return $true }
    }
    $false
}

# the fields ConvertFrom-SIDataOutFindingRow fills from the row's own columns (a closed finding read from the lifecycle has these)
$script:SIDataOutRowFields = @('si_ci_id', 'si_asset_id', 'si_finding_key', 'si_risk_score', 'si_weighted_risk_score', 'si_tier', 'si_asset_name', 'si_class',
    'si_asset_type', 'si_cmdb_id', 'si_cmdb_name', 'si_cmdb_criticality', 'si_cmdb_data_sensitivity', 'si_finding_state', 'si_first_detected',
    'si_last_detected', 'si_close_reason', 'closed_at', 'absent_runs', 'record_id', 'item_key')

function Read-SIDataOutItemPages {
    <#
        #639 ONE GRAIN, A PAGE AT A TIME (pushed): each page of the cursor (New-SIDataOutItemCursor) is handed to -OnPage
        { param($Items, $FrozenKeys) } before the next page is read -- the grain is never held whole. Returns the rows read.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Grain, [Parameter(Mandatory)][scriptblock]$OnPage, $Disabled, [int]$PageSize = 5000, [scriptblock]$Stage)
    $cur = New-SIDataOutItemCursor -Invoke $Invoke -Grain $Grain -Disabled $Disabled -PageSize $PageSize -Stage $Stage
    while ($null -ne ($pg = Get-SIDataOutNextPage -Cursor $cur)) { & $OnPage @($pg.Items) ([string[]]@($pg.Frozen)); $pg = $null }
    $cur.Rows
}

# =====================================================================================================================
#  #639 THE DATA DATABASE'S STAGING (additive tables, sql/si-data-schema.sql; created here too when a database set up
#  earlier does not have them yet): the keys an output has seen this run, the keys it keeps, and the summary of the
#  findings -- so what is held is one page, never a set the size of the grain.
# =====================================================================================================================

function Get-SIDataOutStageTablesSql {
    <# The staging tables (the same text as sql/si-data-schema.sql), then a marker row: a database that answers it has them. #>
    @'
IF OBJECT_ID(N'sidata.DataOutKeyStage') IS NULL
BEGIN
    CREATE TABLE sidata.DataOutKeyStage (
        StageId   UNIQUEIDENTIFIER NOT NULL,
        ItemKey   NVARCHAR(380) COLLATE Latin1_General_100_BIN2 NOT NULL,
        StagedAt  DATETIME2(3)     NOT NULL CONSTRAINT DF_DataOutKeyStage_StagedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_DataOutKeyStage PRIMARY KEY (StageId, ItemKey)
    );
END;
IF OBJECT_ID(N'sidata.DataOutSummaryStage') IS NULL
BEGIN
    CREATE TABLE sidata.DataOutSummaryStage (
        StageId   UNIQUEIDENTIFIER NOT NULL,
        Seq       BIGINT           NOT NULL,
        GroupKey  NVARCHAR(380) COLLATE Latin1_General_100_BIN2 NOT NULL,
        CiKey     NVARCHAR(380) COLLATE Latin1_General_100_BIN2 NOT NULL,
        Name      NVARCHAR(400)    NULL,
        Score     FLOAT            NULL,
        WScore    FLOAT            NULL,
        AttrJson  NVARCHAR(MAX)    NULL,
        StagedAt  DATETIME2(3)     NOT NULL CONSTRAINT DF_DataOutSummaryStage_StagedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_DataOutSummaryStage PRIMARY KEY (StageId, Seq)
    );
END;
IF OBJECT_ID(N'sidata.DataOutSummaryGroupStage') IS NULL
BEGIN
    CREATE TABLE sidata.DataOutSummaryGroupStage (
        StageId   UNIQUEIDENTIFIER NOT NULL,
        FirstSeq  BIGINT           NOT NULL,
        GroupKey  NVARCHAR(380) COLLATE Latin1_General_100_BIN2 NOT NULL,
        CiCount   INT              NOT NULL,
        NamesJson NVARCHAR(MAX)    NULL,
        MaxScore  FLOAT            NULL,
        MaxWScore FLOAT            NULL,
        AttrJson  NVARCHAR(MAX)    NULL,
        StagedAt  DATETIME2(3)     NOT NULL CONSTRAINT DF_DataOutSummaryGroupStage_StagedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_DataOutSummaryGroupStage PRIMARY KEY (StageId, FirstSeq)
    );
END;
SELECT N'si-dataout-stage' AS Ready;
'@
}

function Get-SIDataOutStaleStageSql {
    <# One chunk of what a run that stopped left in the staging tables (older than a day). Answers the rows removed. #>
    @'
DECLARE @n int = 0;
IF OBJECT_ID(N'sidata.DataOutKeyStage') IS NOT NULL BEGIN DELETE TOP (CONVERT(int, @Take)) FROM sidata.DataOutKeyStage WHERE StagedAt < DATEADD(day, -1, SYSUTCDATETIME()); SET @n += @@ROWCOUNT; END;
IF OBJECT_ID(N'sidata.DataOutSummaryStage') IS NOT NULL BEGIN DELETE TOP (CONVERT(int, @Take)) FROM sidata.DataOutSummaryStage WHERE StagedAt < DATEADD(day, -1, SYSUTCDATETIME()); SET @n += @@ROWCOUNT; END;
IF OBJECT_ID(N'sidata.DataOutSummaryGroupStage') IS NOT NULL BEGIN DELETE TOP (CONVERT(int, @Take)) FROM sidata.DataOutSummaryGroupStage WHERE StagedAt < DATEADD(day, -1, SYSUTCDATETIME()); SET @n += @@ROWCOUNT; END;
SELECT @n;
'@
}

function Test-SIDataOutStageReady {
    <#
        The data database's staging tables, created when missing; $true only when the database ANSWERS that they are there
        (a seam that cannot say so -- a fake, an older database the engine may not change -- is $false, and the caller holds
        its keys in memory as before). Leftovers of a run that stopped are removed in chunks. Never throws.
    #>
    param([scriptblock]$Invoke, [scriptblock]$Log)
    if (-not $Invoke) { return $false }
    try {
        $a = & $Invoke (Get-SIDataOutStageTablesSql) @{} 'reader'
        $ok = @(@($a) | Where-Object { $_ -is [System.Collections.IDictionary] -and [string]$_['Ready'] -eq 'si-dataout-stage' }).Count -gt 0
        if (-not $ok) { return $false }
        while ([long](& $Invoke (Get-SIDataOutStaleStageSql) @{ Take = 50000 } 'scalar') -gt 0) { }
        return $true
    } catch {
        if ($Log) { & $Log 'WARN' ("data out  : the staging tables could not be prepared ({0}) -- the keys of this run are held in memory" -f $_.Exception.Message) }
        return $false
    }
}

function New-SIDataOutKeySet {
    <#
        A SET OF ITEM KEYS (ordinal, like the keys themselves): in the data database's staging (-Stage, Test-SIDataOutStageReady)
        so only the page in hand is held, or in memory (no staging: tests, a database without the table). One set per use
        (the keys an output has seen this run, the keys left out as disabled, the keys kept for an incomplete report).
    #>
    param([scriptblock]$Stage)
    if ($Stage) { return @{ Stage = $Stage; Id = [guid]::NewGuid().ToString(); Mem = $null; Count = 0L } }
    @{ Stage = $null; Id = ''; Mem = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)); Count = 0L }
}

function Get-SIDataOutKeyAddSql {
    @'
DECLARE @t TABLE (k NVARCHAR(380) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY);
INSERT @t (k) SELECT DISTINCT j.k COLLATE Latin1_General_100_BIN2 FROM OPENJSON(@klist) WITH (k NVARCHAR(380) '$') AS j WHERE j.k IS NOT NULL;
INSERT sidata.DataOutKeyStage (StageId, ItemKey)
OUTPUT inserted.ItemKey AS ItemKey
SELECT CONVERT(uniqueidentifier, @StageId), t.k FROM @t AS t
WHERE NOT EXISTS (SELECT 1 FROM sidata.DataOutKeyStage AS s WHERE s.StageId = CONVERT(uniqueidentifier, @StageId) AND s.ItemKey = t.k);
'@
}

function Get-SIDataOutKeyFindSql {
    @'
SELECT DISTINCT j.k COLLATE Latin1_General_100_BIN2 AS ItemKey FROM OPENJSON(@klist) WITH (k NVARCHAR(380) '$') AS j
WHERE EXISTS (SELECT 1 FROM sidata.DataOutKeyStage AS s WHERE s.StageId = CONVERT(uniqueidentifier, @StageId) AND s.ItemKey = j.k COLLATE Latin1_General_100_BIN2);
'@
}

function Add-SIDataOutKeys {
    <# Adds keys to the set; returns a HashSet of the keys that were NOT in it before (the ones added now). #>
    param([Parameter(Mandatory)][hashtable]$Set, [AllowEmptyCollection()][string[]]$Keys = @())
    $new = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $ks = @($Keys | Where-Object { $_ })
    if ($ks.Count -eq 0) { return , $new }
    if ($null -ne $Set.Mem) { foreach ($k in $ks) { if ($Set.Mem.Add([string]$k)) { [void]$new.Add([string]$k) } } }
    else {
        for ($i = 0; $i -lt $ks.Count; $i += 2000) {
            $part = @($ks[$i..([Math]::Min($i + 2000, $ks.Count) - 1)])
            $a = & $Set.Stage (Get-SIDataOutKeyAddSql) @{ StageId = $Set.Id; klist = (ConvertTo-Json -InputObject ([string[]]$part) -Compress) } 'reader'
            foreach ($r in @($a)) { if ($r) { [void]$new.Add([string]$r['ItemKey']) } }
        }
    }
    $Set.Count += $new.Count
    , $new
}

function Find-SIDataOutKeys {
    <# The keys of -Keys that are in the set (a HashSet). #>
    param([Parameter(Mandatory)][hashtable]$Set, [AllowEmptyCollection()][string[]]$Keys = @())
    $hit = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $ks = @($Keys | Where-Object { $_ })
    if ($ks.Count -eq 0 -or $Set.Count -eq 0) { return , $hit }
    if ($null -ne $Set.Mem) { foreach ($k in $ks) { if ($Set.Mem.Contains([string]$k)) { [void]$hit.Add([string]$k) } } }
    else {
        for ($i = 0; $i -lt $ks.Count; $i += 2000) {
            $part = @($ks[$i..([Math]::Min($i + 2000, $ks.Count) - 1)])
            $a = & $Set.Stage (Get-SIDataOutKeyFindSql) @{ StageId = $Set.Id; klist = (ConvertTo-Json -InputObject ([string[]]$part) -Compress) } 'reader'
            foreach ($r in @($a)) { if ($r) { [void]$hit.Add([string]$r['ItemKey']) } }
        }
    }
    , $hit
}

function Clear-SIDataOutKeySet {
    <# Lets the set go (the staging rows in chunks). Never throws. #>
    param([hashtable]$Set)
    if (-not $Set) { return }
    try {
        if ($null -ne $Set.Mem) { $Set.Mem.Clear() }
        elseif ($Set.Stage -and $Set.Count -gt 0) {
            while ([long](& $Set.Stage 'DELETE TOP (CONVERT(int, @Take)) FROM sidata.DataOutKeyStage WHERE StageId = CONVERT(uniqueidentifier, @StageId); SELECT @@ROWCOUNT;' @{ StageId = $Set.Id; Take = 50000 } 'scalar') -gt 0) { }
        }
        $Set.Count = 0L
    } catch { }
}

# ---- the summary grain in the staging tables ---------------------------------------------------------------------

function Get-SIDataOutSummaryAddSql {
    @'
INSERT sidata.DataOutSummaryStage (StageId, Seq, GroupKey, CiKey, Name, Score, WScore, AttrJson)
SELECT CONVERT(uniqueidentifier, @StageId), j.q, j.g, j.c, NULLIF(j.n, N''), j.s, j.w, j.a
FROM OPENJSON(@rows) WITH (q bigint, g nvarchar(380), c nvarchar(380), n nvarchar(400), s float, w float, a nvarchar(max) AS JSON) AS j;
'@
}

function Get-SIDataOutSummaryGroupSql {
    <# The groups of the staged summary, set-based: the CIs counted once, their names once each in order, the highest scores,
       the values of the group's first finding; ordered as the findings came (FirstSeq). #>
    @'
INSERT sidata.DataOutSummaryGroupStage (StageId, FirstSeq, GroupKey, CiCount, NamesJson, MaxScore, MaxWScore, AttrJson)
SELECT g.StageId, g.FirstSeq, g.GroupKey, g.CiCount,
       (SELECT N'[' + STRING_AGG(CONVERT(nvarchar(max), N'"' + STRING_ESCAPE(n.Name, 'json') + N'"'), N',') WITHIN GROUP (ORDER BY n.Name) + N']'
        FROM (SELECT DISTINCT s2.Name FROM sidata.DataOutSummaryStage AS s2 WHERE s2.StageId = g.StageId AND s2.GroupKey = g.GroupKey AND s2.Name IS NOT NULL) AS n),
       g.MaxScore, g.MaxWScore,
       (SELECT TOP (1) s3.AttrJson FROM sidata.DataOutSummaryStage AS s3 WHERE s3.StageId = g.StageId AND s3.GroupKey = g.GroupKey AND s3.AttrJson IS NOT NULL ORDER BY s3.Seq)
FROM (SELECT s.StageId, s.GroupKey, MIN(s.Seq) AS FirstSeq, COUNT(DISTINCT s.CiKey) AS CiCount, MAX(s.Score) AS MaxScore, MAX(s.WScore) AS MaxWScore
      FROM sidata.DataOutSummaryStage AS s WHERE s.StageId = CONVERT(uniqueidentifier, @StageId) GROUP BY s.StageId, s.GroupKey) AS g;
'@
}

function Get-SIDataOutSummaryPageSql {
    @'
SELECT TOP (CONVERT(int, @Take)) FirstSeq, GroupKey, CiCount, NamesJson, MaxScore, MaxWScore, AttrJson
FROM sidata.DataOutSummaryGroupStage
WHERE StageId = CONVERT(uniqueidentifier, @StageId) AND FirstSeq > CONVERT(bigint, @After)
ORDER BY FirstSeq;
'@
}

function Add-SIDataOutSummaryStage {
    <# One page of CI-and-finding items into the summary staging (the open findings only), in chunks. #>
    param([Parameter(Mandatory)][hashtable]$Cursor, [AllowEmptyCollection()][object[]]$Items = @())
    $c = $Cursor
    $rows = New-Object System.Collections.Generic.List[object]
    $firstInPage = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    # #1336 the bulk load (SI-DataBulkLoad.ps1): the page's rows in measured batches, each counted and hashed back; else the
    # chunks of 1,000 as before
    $bulk = (Get-Command -Name Write-SIDataLoadRows -ErrorAction SilentlyContinue) -and (Test-SIDataBulkSeam $c.Stage) -and (Get-SIDataBulkLoadMode) -ne 'off'
    $flush = {
        if ($rows.Count -eq 0) { return }
        $arr = $rows.ToArray()
        $chunked = { [void](& $c.Stage (Get-SIDataOutSummaryAddSql) @{ StageId = $c.StageId; rows = (ConvertTo-Json -InputObject $arr -Compress -Depth 6) } 'nonquery') }
        if ($bulk) {
            $txt = [string[]]@(foreach ($x in $arr) { ConvertTo-Json -InputObject $x -Compress -Depth 6 })
            $null = Write-SIDataLoadRows -Invoke $c.Stage -Sql ((Get-SIDataOutSummaryAddSql) + "SELECT @@ROWCOUNT;`n") -Items $txt -Params @{ StageId = $c.StageId } -JsonParam 'rows' -What 'the summary staged for data out' -Log $c['Log'] -Fallback { & $chunked; 0L }
        } else { & $chunked }
        $rows.Clear()
    }
    foreach ($it in $Items) {
        if ($null -eq $it) { continue }
        if ([string](Get-SIItemValue $it 'si_finding_state') -eq 'closed') { continue }
        $k = Get-SIDataOutItemKey -Grain 'finding_summary' -Item $it
        $attr = $null
        if ($firstInPage.Add($k)) {
            $attr = [ordered]@{}
            foreach ($f in 'si_security_domain', 'si_report_name', 'si_finding_key', 'si_title', 'si_tier', 'si_severity', 'si_cmdb_id', 'si_cmdb_name', 'si_risk_rating') { $attr[$f] = Get-SIItemValue $it $f }
        }
        $c.Seq++
        $rows.Add([ordered]@{ q = $c.Seq; g = $k; c = (Get-SIDataOutItemKey -Grain 'ci_finding' -Item $it); n = [string](Get-SIItemValue $it 'si_asset_name')
                              s = (ConvertTo-SINumberOrNull (Get-SIItemValue $it 'si_risk_score')); w = (ConvertTo-SINumberOrNull (Get-SIItemValue $it 'si_weighted_risk_score')); a = $attr })
        if (-not $bulk -and $rows.Count -ge 1000) { & $flush }
    }
    & $flush
}

function ConvertFrom-SIDataOutSummaryRow {
    <# PURE. One staged summary group -> the summary item (ConvertFrom-SIDataOutSummaryGroups' shape). #>
    param([Parameter(Mandatory)]$Row)
    $o = [ordered]@{}
    $attr = $null
    $aj = $Row['AttrJson']; if ($aj -isnot [System.DBNull] -and [string]$aj) { try { $attr = [string]$aj | ConvertFrom-Json } catch { $attr = $null } }
    foreach ($f in 'si_security_domain', 'si_report_name', 'si_finding_key', 'si_title', 'si_tier', 'si_severity', 'si_cmdb_id', 'si_cmdb_name', 'si_risk_rating') {
        $v = $null; if ($attr -and $attr.PSObject.Properties[$f]) { $v = $attr.$f }; $o[$f] = $v
    }
    $o['ci_count'] = [int]$Row['CiCount']
    # the names as the in-memory summary orders them (a SortedSet, ordinal ignoring case)
    $names = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $nj = $Row['NamesJson']
    if ($nj -isnot [System.DBNull] -and [string]$nj) { try { foreach ($n in @([string]$nj | ConvertFrom-Json)) { if ($n) { [void]$names.Add([string]$n) } } } catch { } }
    $o['ci_names'] = @($names)
    $o['max_risk_score'] = $(if ($Row['MaxScore'] -is [System.DBNull]) { $null } else { [double]$Row['MaxScore'] })
    $o['max_weighted_risk_score'] = $(if ($Row['MaxWScore'] -is [System.DBNull]) { $null } else { [double]$Row['MaxWScore'] })
    [pscustomobject]$o
}

function Clear-SIDataOutSummaryStage {
    param([hashtable]$Cursor)
    if (-not $Cursor -or -not $Cursor.Stage -or -not $Cursor.StageId) { return }
    try {
        foreach ($t in 'sidata.DataOutSummaryStage', 'sidata.DataOutSummaryGroupStage') {
            while ([long](& $Cursor.Stage ("DELETE TOP (CONVERT(int, @Take)) FROM {0} WHERE StageId = CONVERT(uniqueidentifier, @StageId); SELECT @@ROWCOUNT;" -f $t) @{ StageId = $Cursor.StageId; Take = 50000 } 'scalar') -gt 0) { }
        }
    } catch { }
}

function Get-SIDataOutRecordSql {
    @'
SELECT TOP (CONVERT(int, @Take)) r.RecordKey, r.CiId, r.Provider, r.RecordType, r.Class, r.Name, r.SourceLastSeen, r.CollectionTime, r.DocJson
FROM sidata.CiRecord AS r
WHERE r.RecordKey > @After
ORDER BY r.RecordKey;
'@
}

function Get-SIDataOutTaskPageSql {
    <#
        #1277 One page of the remediation tasks (-Links: of their links to the findings) of ONE collection: @CollectionId, or
        ('') the newest collection whose tasks are built (sidata.Collection.RemediationTasksAt); @Take after @AfterId (the task
        id as hex) [and @AfterKey, the finding key]. Every row says its CollectionId and TaskHex (the cursor's place). A
        database without the task tables answers none.
    #>
    # -Context (#1367, the database has the task's context columns -- the cursor asks once): the task's context for a ticket and
    # the "More info" link (Get-SIDataOutTaskWebBaseSql, read once per page) -- the SQL hand-off views' own values
    param([switch]$Links, [switch]$Context)
    $head = @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.RemediationTask') IS NULL OR OBJECT_ID('sidata.RemediationTaskFinding') IS NULL OR COL_LENGTH('sidata.Collection', 'RemediationTasksAt') IS NULL
BEGIN SELECT CAST(NULL AS INT) AS CollectionId, CAST(NULL AS VARCHAR(64)) AS TaskHex WHERE 1 = 0; RETURN; END
DECLARE @c INT = TRY_CONVERT(int, NULLIF(@CollectionId, N''));
IF @c IS NULL SET @c = (SELECT TOP (1) x.CollectionId FROM sidata.Collection AS x WHERE x.RemediationTasksAt IS NOT NULL ORDER BY x.CollectionTime DESC);
DECLARE @a BINARY(32) = CASE WHEN NULLIF(@AfterId, N'') IS NULL THEN NULL ELSE CONVERT(binary(32), @AfterId, 2) END;
'@
    # the source run of the rows (u_source_run): the collection they were built from, the SAME text the hand-off views give
    $head += ('DECLARE @run NVARCHAR(32) = (SELECT {0} FROM sidata.Collection AS c WHERE c.CollectionId = @c);' -f (Get-SIDataOutTaskSourceRunSql)) + "`n"
    if ($Context) {
        $head += ("DECLARE @web NVARCHAR(4000) = NULL;`nIF OBJECT_ID('cfg.Setting') IS NOT NULL SET @web = {0};" -f (Get-SIDataOutTaskWebBaseSql)) + "`n"
        if (-not $Links) {
            return $head + @'
SELECT TOP (CONVERT(int, @Take)) t.CollectionId, CONVERT(varchar(64), t.TaskId, 2) AS TaskHex, t.OwnerKey, t.CiId, {CORR} AS CorrelationId, t.AssetKey, t.AssetName, t.CmdbId, t.Tier,
       t.TaskName, t.Kind, t.Product, t.Vendor, t.Version, t.Application, t.ApplicationPaths, t.Findings, t.Cves, t.HighestSeverity, t.MaxRiskScore,
       t.CiOwner, t.CiDepartment, t.State, COALESCE(t.LeftOutBy, t.ClosedWhy) AS ClosedWhy, t.ClosedAt, t.FirstSeen, t.LastSeen, t.ChangedAt, t.InThisCollection,
       CONVERT(varchar(64), {HASH}, 2) AS RowHashHex, @run AS SourceRun,
       t.WhatToDo, t.ApplicationVersion, t.DetectedPaths, t.RecommendedUpdate, t.RemediationSteps, t.CveList, t.HighestRiskRating, t.MaxWeightedRisk, t.SecurityDomain,
       t.Channel, t.ExploitAvailable, t.EndOfSupport, t.EndOfSupportDate, t.DueDate, t.FirstDetected, t.WithinAcceptedLifecycle, t.AssetType, t.AssetOs, t.AssetIp,
       t.AssetEnvironment, t.InternetExposed, t.AlsoReportedBy, LOWER(CONVERT(varchar(64), t.ContextHash, 2)) AS ContextHashHex, {MOREINFO} AS MoreInfo, t.SoftwareListsComplete
FROM sidata.RemediationTask AS t
CROSS APPLY (SELECT @web AS Web) AS wb
WHERE t.CollectionId = @c AND (@a IS NULL OR t.TaskId > @a)
ORDER BY t.TaskId;
'@.Replace('{CORR}', (Get-SIDataOutTaskCorrelationSql)).Replace('{HASH}', (Get-SIDataOutTaskHashSql)).Replace('{MOREINFO}', (Get-SIDataOutTaskMoreInfoSql))
        }
        return $head + @'
SELECT TOP (CONVERT(int, @Take)) l.CollectionId, CONVERT(varchar(64), l.TaskId, 2) AS TaskHex, l.FindingKey, l.OwnerKey, t.CiId, {CORR} AS CorrelationId, t.AssetName, l.Cve, l.Title,
       l.Severity, l.Version, l.InThisCollection, t.ChangedAt, CONVERT(varchar(64), {HASH}, 2) AS RowHashHex, @run AS SourceRun,
       lf.Cvss, l.RiskScore, l.RiskRating, l.WeightedRisk, lf.HasExploit, lf.SourceFirstDetected, COALESCE(lf.FixDueDate, dst.DueAt) AS FixDueDate, {MOREINFO} AS MoreInfo
FROM sidata.RemediationTaskFinding AS l
JOIN sidata.RemediationTask AS t ON t.CollectionId = l.CollectionId AND t.TaskId = l.TaskId
LEFT JOIN sidata.Finding AS lf ON lf.CollectionId = l.CollectionId AND lf.FindingId = l.FindingId
-- #1388 the due date: the provider's own where it is set ("Provider's date wins if set"), the finding model's for the rest
LEFT JOIN sidata.CiFindingState AS dst ON dst.OwnerKey = l.OwnerKey AND dst.FindingKey = l.FindingKey
CROSS APPLY (SELECT @web AS Web) AS wb
WHERE l.CollectionId = @c AND (@a IS NULL OR l.TaskId > @a OR (l.TaskId = @a AND l.FindingKey > @AfterKey))
ORDER BY l.TaskId, l.FindingKey;
'@.Replace('{CORR}', (Get-SIDataOutTaskCorrelationSql)).Replace('{HASH}', (Get-SIDataOutTaskHashSql -Links)).Replace('{MOREINFO}', (Get-SIDataOutTaskMoreInfoSql -Alias 'l'))
    }
    if (-not $Links) {
        return $head + @'
SELECT TOP (CONVERT(int, @Take)) t.CollectionId, CONVERT(varchar(64), t.TaskId, 2) AS TaskHex, t.OwnerKey, t.CiId, {CORR} AS CorrelationId, t.AssetKey, t.AssetName, t.CmdbId, t.Tier,
       t.TaskName, t.Kind, t.Product, t.Vendor, t.Version, t.Application, t.ApplicationPaths, t.Findings, t.Cves, t.HighestSeverity, t.MaxRiskScore,
       t.CiOwner, t.CiDepartment, t.State, COALESCE(t.LeftOutBy, t.ClosedWhy) AS ClosedWhy, t.ClosedAt, t.FirstSeen, t.LastSeen, t.ChangedAt, t.InThisCollection,
       CONVERT(varchar(64), {HASH}, 2) AS RowHashHex, @run AS SourceRun
FROM sidata.RemediationTask AS t
WHERE t.CollectionId = @c AND (@a IS NULL OR t.TaskId > @a)
ORDER BY t.TaskId;
'@.Replace('{CORR}', (Get-SIDataOutTaskCorrelationSql)).Replace('{HASH}', (Get-SIDataOutTaskHashSql))
    }
    $head + @'
SELECT TOP (CONVERT(int, @Take)) l.CollectionId, CONVERT(varchar(64), l.TaskId, 2) AS TaskHex, l.FindingKey, l.OwnerKey, t.CiId, {CORR} AS CorrelationId, t.AssetName, l.Cve, l.Title,
       l.Severity, l.Version, l.InThisCollection, t.ChangedAt, CONVERT(varchar(64), {HASH}, 2) AS RowHashHex, @run AS SourceRun
FROM sidata.RemediationTaskFinding AS l
JOIN sidata.RemediationTask AS t ON t.CollectionId = l.CollectionId AND t.TaskId = l.TaskId
WHERE l.CollectionId = @c AND (@a IS NULL OR l.TaskId > @a OR (l.TaskId = @a AND l.FindingKey > @AfterKey))
ORDER BY l.TaskId, l.FindingKey;
'@.Replace('{CORR}', (Get-SIDataOutTaskCorrelationSql)).Replace('{HASH}', (Get-SIDataOutTaskHashSql -Links))
}

# =====================================================================================================================
#  THE REMEDIATION TASK OUTPUTS: ONE ROW HASH, ONE SOURCE RUN, ONE DATE FORMAT, ONE CLEAR MARKER FOR THE PUSH AND THE
#  SQL HAND-OFF VIEWS (review 3.1.30). The SQL texts below are the hand-off views' own (sql\si-data-schema.sql states them
#  with the quotes doubled; SIv3-RemediationTasks holds the two to the same text and the same values on a real SQL Server).
# =====================================================================================================================

function Get-SIDataOutTaskHashSql {
    <#
        PURE. The SQL of a task's (-Links: a link's) row hash, binary(32) -- u_row_hash is its lower-case hex. A TASK: the build's
        content hash (sidata.RemediationTask.RowHash: name, kind, product, vendor, version, application and paths, counts,
        severity, risk, tier, owner, department, CMDB CI, state, close reason and time, first seen, reopen count) with the asset's
        name folded in (the build's hash leaves it out; ServiceNow gets it). Not in it, on purpose: the last seen time (it moves
        every run without the task changing) and the run's own values. A task the vulnerable items' scope left is CLOSED "out of
        scope" -- its hash is then SHA-256 over this hash + 0x01 (Get-SIDataOutTaskOutOfScopeHash). A LINK: SHA-256 of its
        task, finding, owner, CVE, title, severity, version and whether it is in the newest collection.
    #>
    param([switch]$Links)
    if ($Links) { return "HASHBYTES('SHA2_256', CONCAT(CONVERT(nvarchar(64), l.TaskId, 2), NCHAR(31), l.FindingKey, NCHAR(31), l.OwnerKey, NCHAR(31), l.Cve, NCHAR(31), l.Title, NCHAR(31), l.Severity, NCHAR(31), l.Version, NCHAR(31), l.InThisCollection))" }
    "HASHBYTES('SHA2_256', t.RowHash + CONVERT(varbinary(max), ISNULL(t.AssetName, N'')))"
}

function Get-SIDataOutTaskCorrelationSql {
    <#
        PURE. 3.1.79 The SQL of u_si_correlation_id on the two remediation task outputs (alias t = sidata.RemediationTask): the
        task's CI id; a task owned by an asset that is not a CI (no CiId -- its OwnerKey is 'asset:<id>') sends that owner key, as
        stored, so every row carries a stable, non-blank id (LIVE 2026-12-03: such rows went with a blank id). A CI-owned row is
        unchanged. The SQL hand-off views state the same text (sql\si-data-schema.sql, vImportRemediationTask / -Finding).
    #>
    "COALESCE(NULLIF(t.CiId, N''), t.OwnerKey)"
}

function Get-SIDataOutTaskSourceRunSql {
    <#
        PURE. The SQL of u_source_run on the two remediation task outputs (alias c = sidata.Collection): the collection the task
        rows were built from, as 'si-<CollectionId>-<yyyyMMddHHmmss>' (the collection's time, UTC) -- one format on the push and
        on the SQL hand-off views, at most 28 characters (si- + up to 10 digits + - + 14 digits), never a value of one push only.
    #>
    "CONCAT(N'si-', c.CollectionId, N'-', CONVERT(nchar(8), c.CollectionTime, 112), REPLACE(CONVERT(nchar(8), c.CollectionTime, 108), N':', N''))"
}

function Get-SIDataOutTaskWebBaseSql {
    <#
        PURE. #1367 The SQL of the install's web address (a scalar subquery over cfg.Setting): SIWeb_PublicBaseUrl, the web app's
        setting every mail's links use (scope engine:management-web), as text without a trailing '/', and only when it is an
        https address -- else NULL (no link). The SQL hand-off views state the same text (sql\si-data-schema.sql @SIRemWeb).
    #>
    "(SELECT TOP (1) CASE WHEN wu.U LIKE N'https://_%' THEN wu.U END FROM cfg.Setting AS ws CROSS APPLY (SELECT LTRIM(RTRIM(CASE WHEN ISJSON(N'[' + ws.ValueJson + N']') = 1 THEN JSON_VALUE(N'[' + ws.ValueJson + N']', '`$[0]') ELSE ws.ValueJson END)) AS U0) AS w0 CROSS APPLY (SELECT CASE WHEN RIGHT(w0.U0, 1) = N'/' THEN LEFT(w0.U0, LEN(w0.U0) - 1) ELSE w0.U0 END AS U) AS wu WHERE ws.Name = N'SIWeb_PublicBaseUrl' AND ws.Scope = N'engine:management-web')"
}

function Get-SIDataOutTaskMoreInfoSql {
    <#
        PURE. #1367 "More info" (owner 2026-11-25: "maybe a more info link, which takes the person directly to si task page for
        the task, where he can find more context"): the task's own page, <web address>/Remediations/Task?id=<task id> (wb.Web:
        the web address; -Alias: the row holding TaskId). No collection in the link: the page shows the newest collection whose
        tasks are built, and a task's id is the same in every collection -- an old ticket's link keeps opening the task while
        SecurityInsight keeps it (closed tasks: SI_Pro_FindingStateRetentionDays). It opens the web app's own sign-in; the
        person needs reader access there. The SQL hand-off views state the same text.
    #>
    param([string]$Alias = 't')
    "CASE WHEN wb.Web IS NOT NULL THEN CONCAT(wb.Web, N'/Remediations/Task?id=', LOWER(CONVERT(nvarchar(64), $Alias.TaskId, 2))) END"
}

function Get-SIDataOutTaskOutOfScopeHash {
    <# PURE. The row hash of a task shown CLOSED "out of scope": SHA-256 over its row hash's 32 bytes + 0x01 (the view's
       HASHBYTES('SHA2_256', <hash> + 0x01)), lower-case hex. Not a 64-character hex hash = returned as it is. #>
    param([AllowEmptyString()][string]$Hash)
    if ($Hash -notmatch '^[0-9a-fA-F]{64}$') { return $Hash }
    $b = New-Object byte[] 33
    for ($i = 0; $i -lt 32; $i++) { $b[$i] = [Convert]::ToByte($Hash.Substring($i * 2, 2), 16) }
    $b[32] = 1
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($b)) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function Get-SIDataOutTaskAction {
    <#
        PURE. u_action of a task row on the push (the vulnerable items' words, Get-SIDataOutContractAction): out_of_scope (closed
        because the scope left it), close (closed), new (open, never sent), reopen (open, sent last as closed), update (open, sent
        last as open). A LINK: new (never sent) or update. -Before: the row as last sent ($null = never sent).
    #>
    param([switch]$Links, $Row, [System.Collections.IDictionary]$Before)
    if ($Links) { if ($null -eq $Before) { return 'new' }; return 'update' }
    $st = ([string](Get-SIItemValue $Row 'u_state')).Trim().ToLowerInvariant()
    if ($st -eq 'closed') {
        if (([string](Get-SIItemValue $Row 'u_close_reason')).Trim() -ieq 'out of scope') { return 'out_of_scope' }
        return 'close'
    }
    if ($null -eq $Before) { return 'new' }
    $was = ''; if ($Before.Contains('u_state')) { $was = ([string]$Before['u_state']).Trim().ToLowerInvariant() }
    if ($was -eq 'closed') { return 'reopen' }
    'update'
}

function Set-SIDataOutTaskWire {
    <#
        (into -Row) ONE remediation task / link row as it goes out (review 3.1.30): every date in the vulnerable items' format
        (ConvertTo-SIDataOutWireValue: UTC 'yyyy-MM-dd HH:mm:ss'), and the vulnerable items' envelope -- u_action
        (Get-SIDataOutTaskAction), u_si_batch_id (the push's batch) and the clear marker u_si_cleared (the clearable columns of
        the output that are empty: a reopened task clears its close reason and close time in ServiceNow). A column the map does
        not carry (a customer removed it) is not added. Returns the row.
    #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)][string]$Output, [switch]$Links, [System.Collections.IDictionary]$Before, [string]$BatchId = '')
    $props = $Row.PSObject.Properties
    foreach ($p in @($props)) { if ($null -ne $p.Value) { $p.Value = ConvertTo-SIDataOutWireValue $p.Value } }
    if ($props['u_action']) { $props['u_action'].Value = (Get-SIDataOutTaskAction -Links:$Links -Row $Row -Before $Before) }
    if ($props['u_si_batch_id']) { $props['u_si_batch_id'].Value = $BatchId }
    if ($props['u_si_cleared']) {
        $cells = [ordered]@{}; foreach ($p in @($props)) { $cells[$p.Name] = $p.Value }
        $props['u_si_cleared'].Value = (Get-SIDataOutClearedList -Output $Output -Cells $cells)
    }
    $Row
}

function Get-SIDataOutTaskScopeSql {
    <#
        #1277 The findings of a page of tasks (@tasks: their ids as hex, JSON) in ONE collection (@CollectionId), each as the
        vulnerable-item output reads it: the newest stored finding of its CI (sidata.CiFinding: its document and its CI's
        values) -- or, when that finding is not stored any more (a closed task's), the values the link and its task kept.
    #>
    @'
SET NOCOUNT ON;
DECLARE @t TABLE (TaskId BINARY(32) NOT NULL PRIMARY KEY);
INSERT @t (TaskId) SELECT DISTINCT CONVERT(binary(32), j.[value], 2) FROM OPENJSON(ISNULL(@tasks, N'[]')) AS j WHERE j.[value] IS NOT NULL;
SELECT CONVERT(varchar(64), l.TaskId, 2) AS TaskHex, l.FindingKey AS LinkKey, l.OwnerKey AS LinkOwner, l.Severity AS LinkSeverity, t.Tier AS TaskTier, t.SecurityDomain AS TaskDomain,
       t.State AS TaskState, t.SentInScope AS TaskSent, l.SentInScope AS LinkSent,
       cf.CiFindingId, COALESCE(cf.CiId, t.CiId) AS CiId, cf.AssetId, COALESCE(cf.FindingKey, l.FindingKey) AS FindingKey, cf.RiskScore, cf.WeightedRiskScore, cf.Tier, cf.DocJson,
       c.Name AS CiName, c.Class AS CiClass, c.AssetType AS CiAssetType, c.Tier AS CiTier, JSON_VALUE(c.DocJson, '$.si_os_family') AS CiOsFamily, c.CmdbId, c.CmdbName,
       c.CmdbCriticality, JSON_VALUE(c.DocJson, '$.si_cmdb_data_sensitivity') AS CmdbDataSensitivity,
       CAST(NULL AS nvarchar(16)) AS State, CAST(NULL AS datetime2(3)) AS FirstDetected, CAST(NULL AS datetime2(3)) AS LastSeen,
       CAST(NULL AS datetime2(3)) AS ClosedAt, CAST(NULL AS nvarchar(32)) AS CloseReason, CAST(NULL AS int) AS AbsentRuns
FROM sidata.RemediationTaskFinding AS l
JOIN @t AS x ON x.TaskId = l.TaskId
JOIN sidata.RemediationTask AS t ON t.CollectionId = l.CollectionId AND t.TaskId = l.TaskId
OUTER APPLY (SELECT TOP (1) a.CiFindingId, a.CiId, a.AssetId, a.FindingKey, a.RiskScore, a.WeightedRiskScore, a.Tier, a.DocJson FROM sidata.CiFinding AS a
             WHERE a.CiId = l.OwnerKey AND a.FindingKey = l.FindingKey ORDER BY a.CiFindingId DESC) AS c1
OUTER APPLY (SELECT TOP (1) b.CiFindingId, b.CiId, b.AssetId, b.FindingKey, b.RiskScore, b.WeightedRiskScore, b.Tier, b.DocJson FROM sidata.CiFinding AS b
             WHERE c1.CiFindingId IS NULL AND l.OwnerKey LIKE N'asset:%' AND b.AssetId = SUBSTRING(l.OwnerKey, 7, 400) AND b.FindingKey = l.FindingKey ORDER BY b.CiFindingId DESC) AS c2
CROSS APPLY (SELECT COALESCE(c1.CiFindingId, c2.CiFindingId) AS CiFindingId, COALESCE(c1.CiId, c2.CiId) AS CiId, COALESCE(c1.AssetId, c2.AssetId) AS AssetId,
                    COALESCE(c1.FindingKey, c2.FindingKey) AS FindingKey, COALESCE(c1.RiskScore, c2.RiskScore) AS RiskScore,
                    COALESCE(c1.WeightedRiskScore, c2.WeightedRiskScore) AS WeightedRiskScore, COALESCE(c1.Tier, c2.Tier) AS Tier, COALESCE(c1.DocJson, c2.DocJson) AS DocJson) AS cf
LEFT JOIN sidata.Ci AS c ON c.CiId = COALESCE(cf.CiId, t.CiId)
WHERE l.CollectionId = CONVERT(int, @CollectionId);
'@
}

function Get-SIDataOutTaskOutAtSql {
    <#
        When each task of @tasks (hex ids, JSON) in @CollectionId LEFT the scope: the newest time a vulnerable item of one of its
        findings was closed as out of scope (vuln.VulnerabilityItem) -- the same time the SQL hand-off view gives it. No table
        or no such item = no row.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('vuln.VulnerabilityItem') IS NULL BEGIN SELECT CAST(NULL AS varchar(64)) AS TaskHex, CAST(NULL AS datetime2(3)) AS OutAt WHERE 1 = 0; RETURN; END
DECLARE @t TABLE (TaskId BINARY(32) NOT NULL PRIMARY KEY);
INSERT @t (TaskId) SELECT DISTINCT CONVERT(binary(32), j.[value], 2) FROM OPENJSON(ISNULL(@tasks, N'[]')) AS j WHERE j.[value] IS NOT NULL;
SELECT CONVERT(varchar(64), l.TaskId, 2) AS TaskHex, MAX(v.ClosedAt) AS OutAt
FROM sidata.RemediationTaskFinding AS l
JOIN @t AS x ON x.TaskId = l.TaskId
JOIN sidata.RemediationTask AS t ON t.CollectionId = l.CollectionId AND t.TaskId = l.TaskId
CROSS APPLY (SELECT CASE WHEN UPPER(l.FindingKey) LIKE N'CVE-%' AND LEN(l.FindingKey) <= 100 THEN UPPER(l.FindingKey) WHEN LEN(l.FindingKey) <= 100 THEN l.FindingKey
                    ELSE LEFT(l.FindingKey, 59) + N'~' + LOWER(CONVERT(varchar(40), HASHBYTES('SHA1', CONVERT(varchar(8000), UPPER(l.FindingKey))), 2)) END AS Vk) AS k
JOIN vuln.VulnerabilityItem AS v ON v.CorrelationId = t.CiId AND v.Cve = k.Vk AND v.State = N'Closed' AND v.CloseReason = N'Out of scope'
WHERE l.CollectionId = CONVERT(int, @CollectionId)
GROUP BY l.TaskId;
'@
}

function Select-SIDataOutTaskScoped {
    <#
        #1277 THE VULNERABLE-ITEM OUTPUT'S SCOPE ON THE TASK OUTPUTS (owner 2026-11-17: ServiceNow never gets a task for
        findings it does not get). A finding of a task counts when the vulnerable-item output would send it: it passes that
        output's scope ('vuln-servicenow', Test-SIDataOutInScope -- the same rule), it has a CI, and -- while the CI output is
        on -- its CI passes the CI output's scope. A TASK is kept when at least one of its findings counts; a LINK when its
        own finding counts. -Scope / -CiScope: the two scopes ($null = everything passes). Returns @{ Kept; LeftOut }.
        A TASK ONCE SENT (sidata.RemediationTask / RemediationTaskFinding .SentInScope) is always sent again in its final state,
        whatever its findings are now: a CLOSED one as it closed, an OPEN one that left the scope as CLOSED 'out of scope' (as a
        vulnerable item that leaves the scope) -- ServiceNow never sees a task just vanish. -Record (a run that sends): each
        task / link sent is marked sent (never unmarked).
        A task OWNED BY 'asset:' (no CI holds its findings) is never sent: the vulnerable-item output sends no finding without a
        CI (ServiceNow's vulnerable item needs its CI), so it never gets the task for them either.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$CollectionId, [AllowEmptyCollection()][object[]]$Items = @(), [switch]$Links, $Scope, $CiScope,
          [switch]$Record)
    $items = @($Items | Where-Object { $null -ne $_ })
    if ($items.Count -eq 0) { return [pscustomobject]@{ Kept = $items; LeftOut = 0 } }
    if ($null -eq $Scope -and $null -eq $CiScope) {
        # nothing scoped: every task with a CI (an 'asset:' task has none -- never sent, as its findings are not)
        $withCi = @($items | Where-Object { [string](Get-SIItemValue $_ 'si_ci_id') })
        if ($Record) { Write-SIDataOutTaskSentScope -Invoke $Invoke -CollectionId $CollectionId -Items $items -Kept $withCi -Links:$Links }
        return [pscustomobject]@{ Kept = $withCi; LeftOut = ($items.Count - $withCi.Count) }
    }
    $ids = @($items | ForEach-Object { ([string]$_.task_id).ToUpperInvariant() } | Select-Object -Unique)
    $rows = @(@(& $Invoke (Get-SIDataOutTaskScopeSql) @{ CollectionId = $CollectionId; tasks = (ConvertTo-Json -InputObject @($ids) -Compress) } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] })
    $taskIn = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $linkIn = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $wasSent = @{}; $linkSent = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $sv = { param($r, $n) if (-not $r.Contains($n)) { return $null }; $x = $r[$n]; if ($x -is [System.DBNull]) { $null } else { $x } }
    foreach ($r in $rows) {
        $hex = ([string]$r['TaskHex']).ToLowerInvariant()
        # what was SENT before (SentInScope): never just dropped (below)
        $ts = & $sv $r 'TaskSent'; $ls = & $sv $r 'LinkSent'
        if ($null -ne $ts -and [bool]$ts) { $wasSent[$hex] = [string](& $sv $r 'TaskState') }
        if ($null -ne $ls -and [bool]$ls) { [void]$linkSent.Add($hex + '|' + [string]$r['LinkKey']) }
        $it = ConvertFrom-SIDataOutFindingRow $r
        # a finding no longer stored: what its link and its task kept (a closed task's)
        Set-SIDataOutValue $it 'si_severity' $r['LinkSeverity'] -IfMissing
        Set-SIDataOutValue $it 'si_tier' $r['TaskTier'] -IfMissing
        Set-SIDataOutValue $it 'si_security_domain' $r['TaskDomain'] -IfMissing
        $ok = [bool]([string](Get-SIItemValue $it 'si_ci_id')) -and (Test-SIDataOutInScope -Grain 'ci_finding' -Item $it -Scope $Scope)
        if ($ok -and $null -ne $CiScope) { $ok = Test-SIDataOutCiOfItemInScope -Item $it -CiScope $CiScope }
        if (-not $ok) { continue }
        [void]$taskIn.Add($hex); [void]$linkIn.Add($hex + '|' + [string]$r['LinkKey'])
    }
    # A TASK ONCE SENT NEVER JUST VANISHES: one that is out of scope now is still sent -- a closed one as it closed, an OPEN one
    # as CLOSED, "out of scope" (as a vulnerable item that leaves the scope); a link once sent stays with it
    $outOfScope = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($h in @($wasSent.Keys)) {
        if ($taskIn.Contains($h)) { continue }
        [void]$taskIn.Add($h)
        if ($wasSent[$h] -ne 'closed') { [void]$outOfScope.Add($h) }
    }
    foreach ($k in $linkSent) { [void]$linkIn.Add($k) }
    # when each of them left the scope: the time its vulnerable item was closed as out of scope (the SQL hand-off view's time)
    $outAt = @{}
    if ($outOfScope.Count -and -not $Links) {
        foreach ($x in @(@(& $Invoke (Get-SIDataOutTaskOutAtSql) @{ CollectionId = $CollectionId; tasks = (ConvertTo-Json -InputObject @(@($outOfScope) | ForEach-Object { $_.ToUpperInvariant() }) -Compress) } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] })) {
            $v = $x['OutAt']; if ($null -ne $v -and -not ($v -is [System.DBNull])) { if ($v -is [datetime]) { $v = [datetime]::SpecifyKind($v, [DateTimeKind]::Utc) }; $outAt[([string]$x['TaskHex']).ToLowerInvariant()] = $v }
        }
    }
    $kept = @(foreach ($it in $items) {
        $hex = ([string]$it.task_id).ToLowerInvariant()
        if ($Links) { if ($linkIn.Contains($hex + '|' + [string]$it.si_finding_key)) { $it } }
        elseif ($taskIn.Contains($hex)) {
            if ($outOfScope.Contains($hex)) {
                $it = $it.PSObject.Copy()
                $it.state = 'closed'; $it.closed_why = 'out of scope'
                # closed when it left the scope (as the SQL hand-off view says); changed then too, so ServiceNow's delta moves
                $it.closed_at = $(if ($outAt.ContainsKey($hex)) { $outAt[$hex] } else { $it.last_seen })
                if ($null -ne $it.closed_at -and ($null -eq $it.changed_at -or [datetime]$it.closed_at -gt [datetime]$it.changed_at)) { $it.changed_at = $it.closed_at }
                # its row hash moves as the view's does (SHA-256 over the hash + 0x01): ServiceNow sees the changed state
                if ($it.PSObject.Properties['row_hash'] -and $it.row_hash) { $it.row_hash = Get-SIDataOutTaskOutOfScopeHash -Hash ([string]$it.row_hash) }
            }
            $it
        }
    })
    if ($Record) { Write-SIDataOutTaskSentScope -Invoke $Invoke -CollectionId $CollectionId -Items $items -Kept $kept -Links:$Links }
    [pscustomobject]@{ Kept = $kept; LeftOut = ($items.Count - $kept.Count) }
}

function Write-SIDataOutTaskSentScope {
    <#
        The scope decision of a page of task items (or -Links: link items) stored on them: SentInScope = 1 for each one sent
        (-Kept). Never taken away: a task or link once sent stays marked sent (it is then sent in its final state -- closed,
        or closed "out of scope" -- never dropped). Only rows whose value changes are written. A failed write throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$CollectionId, [AllowEmptyCollection()][object[]]$Items = @(),
          [AllowEmptyCollection()][object[]]$Kept = @(), [switch]$Links)
    $rows = @(foreach ($it in @($Kept)) {
        if ($null -eq $it) { continue }
        $o = [ordered]@{ h = ([string]$it.task_id).ToUpperInvariant() }
        if ($Links) { $o['f'] = [string]$it.si_finding_key }
        $o
    })
    if ($rows.Count -eq 0) { return }
    $json = ConvertTo-Json -InputObject @($rows) -Compress -Depth 3
    if ($Links) {
        $sql = @'
SET NOCOUNT ON;
UPDATE l SET SentInScope = 1
FROM sidata.RemediationTaskFinding AS l
JOIN OPENJSON(@rows) WITH (h varchar(64) '$.h', f nvarchar(256) '$.f') AS j ON l.TaskId = CONVERT(binary(32), j.h, 2) AND l.FindingKey = j.f
WHERE l.CollectionId = CONVERT(int, @CollectionId) AND (l.SentInScope IS NULL OR l.SentInScope = 0);
'@
    } else {
        $sql = @'
SET NOCOUNT ON;
UPDATE t SET SentInScope = 1
FROM sidata.RemediationTask AS t
JOIN OPENJSON(@rows) WITH (h varchar(64) '$.h') AS j ON t.TaskId = CONVERT(binary(32), j.h, 2)
WHERE t.CollectionId = CONVERT(int, @CollectionId) AND (t.SentInScope IS NULL OR t.SentInScope = 0);
'@
    }
    $null = & $Invoke $sql @{ CollectionId = $CollectionId; rows = $json } 'nonquery'
}

function ConvertFrom-SIDataOutTaskRow {
    <#
        PURE. #1277 One task row (or -Links: one link row) -> its item: the CI's fields as every output reads them (si_ci_id,
        si_asset_name, si_cmdb_id, si_tier; a link: si_finding_key, si_title) and the task's own values, read by its output map
        as record.<name>. task_id = the task's id as lower-case hex (the SQL hand-off's u_si_task_id).
    #>
    param([Parameter(Mandatory)]$Row, [switch]$Links)
    # every stored time is UTC (datetime2 without a zone): marked so, so its one wire format never depends on the host's zone
    $g = { param($n) if (-not $Row.Contains($n)) { return $null }; $x = $Row[$n]; if ($x -is [System.DBNull]) { $null } elseif ($x -is [datetime]) { [datetime]::SpecifyKind($x, [DateTimeKind]::Utc) } else { $x } }
    $h = [ordered]@{ task_id = ([string](& $g 'TaskHex')).ToLowerInvariant(); si_ci_id = (& $g 'CiId'); si_asset_name = (& $g 'AssetName'); owner_key = (& $g 'OwnerKey') }
    # 3.1.79: u_si_correlation_id -- the CI id, or the asset's owner key when no CI holds the task (Get-SIDataOutTaskCorrelationSql);
    # a row read without the column (an older caller) keeps the CI id. si_ci_id stays the CI's: the scope reads it.
    $h['correlation_id'] = $(if ($Row.Contains('CorrelationId')) { & $g 'CorrelationId' } else { & $g 'CiId' })
    # the row hash and the source run: the SQL the hand-off views use (Get-SIDataOutTaskHashSql / Get-SIDataOutTaskSourceRunSql)
    $rh = & $g 'RowHashHex'; $h['row_hash'] = $(if ($null -ne $rh) { ([string]$rh).ToLowerInvariant() } else { $null }); $h['source_run'] = (& $g 'SourceRun')
    if ($Links) {
        $fk = [string](& $g 'FindingKey')
        $h['si_finding_key'] = $fk; $h['item_key'] = ('{0}|{1}' -f [string](& $g 'OwnerKey'), $fk); $h['cve'] = (& $g 'Cve'); $h['si_title'] = (& $g 'Title')
        $h['severity'] = (& $g 'Severity'); $h['version'] = (& $g 'Version'); $h['in_collection'] = [bool](& $g 'InThisCollection')
        # when its task last changed (the link view's u_changed_at)
        $h['changed_at'] = (& $g 'ChangedAt')
        # #1367 the finding's own context (a row read with -Context): its CVSS, risk, exploit, dates, and the task's page
        if ($Row.Contains('MoreInfo')) {
            foreach ($p in @(@('cvss', 'Cvss'), @('risk_score', 'RiskScore'), @('risk_rating', 'RiskRating'), @('weighted_risk', 'WeightedRisk'), @('first_detected', 'SourceFirstDetected'),
                             @('due_date', 'FixDueDate'), @('more_info', 'MoreInfo'))) { $h[$p[0]] = (& $g $p[1]) }
            $h['exploit_available'] = (ConvertTo-SIDataOutYesNo (& $g 'HasExploit'))
        }
        return [pscustomobject]$h
    }
    foreach ($p in @(@('si_cmdb_id', 'CmdbId'), @('si_tier', 'Tier'), @('asset_key', 'AssetKey'), @('task_name', 'TaskName'), @('task_kind', 'Kind'), @('product', 'Product'),
                     @('vendor', 'Vendor'), @('version', 'Version'), @('application', 'Application'), @('application_paths', 'ApplicationPaths'), @('findings', 'Findings'),
                     @('cves', 'Cves'), @('highest_severity', 'HighestSeverity'), @('max_risk_score', 'MaxRiskScore'), @('ci_owner', 'CiOwner'), @('ci_department', 'CiDepartment'),
                     @('state', 'State'), @('closed_why', 'ClosedWhy'), @('closed_at', 'ClosedAt'), @('first_seen', 'FirstSeen'), @('last_seen', 'LastSeen'),
                     @('changed_at', 'ChangedAt'))) { $h[$p[0]] = (& $g $p[1]) }
    $h['in_collection'] = [bool](& $g 'InThisCollection')
    # #1367 the task's context for a ticket (a row read with -Context): the columns the task build prepared, as the views give them
    if ($Row.Contains('MoreInfo')) {
        foreach ($p in @(@('what_to_do', 'WhatToDo'), @('application_version', 'ApplicationVersion'), @('detected_paths', 'DetectedPaths'), @('recommended_update', 'RecommendedUpdate'),
                         @('remediation', 'RemediationSteps'), @('cve_ids', 'CveList'), @('risk_rating', 'HighestRiskRating'), @('weighted_risk', 'MaxWeightedRisk'),
                         @('security_domain', 'SecurityDomain'), @('tool', 'Channel'), @('end_of_support', 'EndOfSupport'), @('end_of_support_date', 'EndOfSupportDate'),
                         @('due_date', 'DueDate'), @('first_detected', 'FirstDetected'), @('within_accepted_lifecycle', 'WithinAcceptedLifecycle'), @('asset_type', 'AssetType'),
                         @('os', 'AssetOs'), @('ip_address', 'AssetIp'), @('environment', 'AssetEnvironment'), @('also_reported_by', 'AlsoReportedBy'), @('more_info', 'MoreInfo'),
                         @('context_hash', 'ContextHashHex'))) { $h[$p[0]] = (& $g $p[1]) }
        # #1403 yes = the task's findings named every affected software item (no = a list reached the limit: the task is held, never closed on it)
        if ($Row.Contains('SoftwareListsComplete')) { $h['software_lists_complete'] = (& $g 'SoftwareListsComplete') }
        $h['exploit_available'] = (ConvertTo-SIDataOutYesNo (& $g 'ExploitAvailable'))
        $h['internet_exposed'] = (ConvertTo-SIDataOutYesNo (& $g 'InternetExposed'))
    }
    [pscustomobject]$h
}

function ConvertTo-SIDataOutYesNo {
    <# PURE. A stored yes / no (BIT) as the outputs say it: 'yes', 'no', or $null when not known (the views' CASE ... WHEN 1 / 0). #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ([bool]$Value) { return 'yes' }
    'no'
}

function ConvertFrom-SIDataOutJson {
    <# A DocJson text -> an object whose properties can be set ($null / bad JSON -> an empty one). #>
    param($Text)
    if ($null -eq $Text -or $Text -is [System.DBNull] -or [string]::IsNullOrWhiteSpace([string]$Text)) { return [pscustomobject]@{} }
    try { $o = [string]$Text | ConvertFrom-Json; if ($o -is [System.Management.Automation.PSCustomObject]) { return $o } } catch { }
    return [pscustomobject]@{}
}

function Add-SIDataOutFindingRunTime {
    <#
        PURE. #1116 (owner 2026-11-05, "Remove it"): the run's time is no longer stored INSIDE a finding's source record
        (sidata.CiFinding.DocJson, the database path) -- an unchanged finding's record is then never rewritten. What goes OUT
        stays byte for byte as before: a database-path record ('"si_finding_source":"database"') without the field gets
        "si_collection_time" back from the row's CollectionTime column (-Time: CONVERT(nvarchar(30), CollectionTime, 127) --
        the same conversion the record carried), in the SAME place: right after "si_finding_rows" (always there: a count).
        A record that still carries the field (written before this release, until its next run) and every other record (the
        Log Analytics path, a closed finding without one) are returned as they are.
    #>
    param($Text, $Time)
    if ($null -eq $Text -or $Text -is [System.DBNull]) { return $Text }
    $s = [string]$Text
    if ($null -eq $Time -or $Time -is [System.DBNull] -or -not [string]$Time) { return $s }
    if ($s.IndexOf('"si_collection_time"', [StringComparison]::Ordinal) -ge 0) { return $s }
    if ($s.IndexOf('"si_finding_source":"database"', [StringComparison]::Ordinal) -lt 0) { return $s }
    $pair = '"si_collection_time":"' + [string]$Time + '"'
    $m = [regex]::Match($s, '"si_finding_rows":-?\d+')
    if ($m.Success) { return $s.Insert($m.Index + $m.Length, ',' + $pair) }
    $end = $s.LastIndexOf('}')
    if ($end -lt 0) { return $s }
    $sep = if ($s.Substring(0, $end).Trim().EndsWith('{')) { '' } else { ',' }
    return $s.Insert($end, $sep + $pair)
}

function Set-SIDataOutValue {
    <# Sets one property of an item (only when -IfMissing is off or the item has no value there). DBNull is $null. #>
    param($Item, [string]$Name, $Value, [switch]$IfMissing)
    if ($Value -is [System.DBNull]) { $Value = $null }
    $p = $Item.PSObject.Properties[$Name]
    if ($p) {
        if ($IfMissing -and -not (Test-SIValueEmpty $p.Value)) { return }
        $p.Value = $Value
    } else { $Item.PSObject.Properties.Add([System.Management.Automation.PSNoteProperty]::new($Name, $Value)) }   # #1047: not Add-Member (a cmdlet per value)
}

function ConvertFrom-SIDataOutCiRow {
    <# PURE. One sidata.Ci row -> the CI item: its document, with the totals the data sync keeps on the row. #>
    param([Parameter(Mandatory)]$Row)
    $it = ConvertFrom-SIDataOutJson $Row['DocJson']
    Set-SIDataOutValue $it 'si_ci_id' $Row['CiId'] -IfMissing
    Set-SIDataOutValue $it 'si_lifecycle' $Row['Lifecycle'] -IfMissing
    Set-SIDataOutValue $it 'si_tier' $Row['Tier'] -IfMissing
    # the CI's risk score = the sum of its findings' scores (the data sync's totals, Get-SIDataCiTotalsSql)
    Set-SIDataOutValue $it 'si_ci_risk_score' $Row['RiskScore']
    Set-SIDataOutValue $it 'si_ci_weighted_risk_score' $Row['WeightedRiskScore']
    Set-SIDataOutValue $it 'si_open_findings' $Row['OpenFindings']
    Set-SIDataOutValue $it 'si_link_count' $Row['LinkCount'] -IfMissing
    return $it
}

# #1047 what ConvertFrom-SIDataOutFindingRow sets, in its order: the item's field, the row's column ('' = the value is made
# here), only when the document has no value there
$script:SIDataOutFindingRowSet = @(
    @('si_ci_id', 'CiId', $true), @('si_asset_id', 'AssetId', $true), @('si_finding_key', 'FindingKey', $true), @('si_risk_score', 'RiskScore', $true),
    @('si_weighted_risk_score', 'WeightedRiskScore', $true), @('si_tier', 'Tier', $true), @('si_asset_name', 'CiName', $true), @('si_class', 'CiClass', $true),
    @('si_asset_type', 'CiAssetType', $true), @('si_cmdb_id', 'CmdbId', $true), @('si_cmdb_name', 'CmdbName', $true), @('si_cmdb_criticality', 'CmdbCriticality', $true),
    @('si_cmdb_data_sensitivity', 'CmdbDataSensitivity', $true), @('si_finding_state', '', $false), @('si_first_detected', 'FirstDetected', $true),
    @('si_last_detected', 'LastSeen', $false), @('si_close_reason', 'CloseReason', $false), @('closed_at', 'ClosedAt', $false), @('absent_runs', 'AbsentRuns', $false),
    @('record_id', 'CiFindingId', $false))

function ConvertFrom-SIDataOutFindingRow {
    <#
        PURE. One finding row -> the CI-and-finding item: the finding's document, the CI's values, its lifecycle.
        #1047: each value set in one pass (the same fields, values, types and order as one Set-SIDataOutValue per field --
        a cmdlet per value was ~20 Add-Member calls per finding: most of the 7.7 s a 5,000-row page took to read).
    #>
    param([Parameter(Mandatory)]$Row)
    $rt = if ($Row -is [System.Collections.IDictionary] -and -not $Row.Contains('SiCollectionTimeText')) { $null } else { $Row['SiCollectionTimeText'] }
    $it = ConvertFrom-SIDataOutJson (Add-SIDataOutFindingRunTime -Text $Row['DocJson'] -Time $rt)
    $props = $it.PSObject.Properties
    foreach ($f in $script:SIDataOutFindingRowSet) {
        $name = $f[0]
        if ($f[1]) { $v = $Row[$f[1]] }
        else {
            # the lifecycle in the core (sidata.CiFindingState); a finding the lifecycle has not seen yet is open
            $v = $Row['State']; if ($v -is [System.DBNull] -or -not [string]$v) { $v = 'open' }
            $v = [string]$v
        }
        if ($v -is [System.DBNull]) { $v = $null }
        $p = $props[$name]
        if ($p) {
            if ($f[2]) {
                # Test-SIValueEmpty, its common cases inline
                $pv = $p.Value
                if ($null -eq $pv) { }
                elseif ($pv -is [string]) { if (-not [string]::IsNullOrWhiteSpace($pv)) { continue } }
                elseif ($pv -is [System.ValueType]) { continue }
                elseif (-not (Test-SIValueEmpty $pv)) { continue }
            }
            $p.Value = $v
        } else { $props.Add([System.Management.Automation.PSNoteProperty]::new($name, $v)) }
    }
    # #1055 the CI's OWN values (sidata.Ci), for the CI output's scope applied to the vulnerable items: always the CI's,
    # never the finding document's (a closed finding read from the lifecycle has no document). Only when the page read them.
    if ($Row -is [System.Collections.IDictionary] -and $Row.Contains('CiOsFamily')) {
        foreach ($cf in @(@('ci_class', 'CiClass'), @('ci_asset_type', 'CiAssetType'), @('ci_os_family', 'CiOsFamily'), @('ci_tier', 'CiTier'))) {
            $cv = $Row[$cf[1]]; if ($cv -is [System.DBNull]) { $cv = $null }
            $cp = $props[$cf[0]]
            if ($cp) { $cp.Value = $cv } else { $props.Add([System.Management.Automation.PSNoteProperty]::new($cf[0], $cv)) }
        }
    }
    # #914 the STABLE record id (u_source_record_id): '<CI key>|<finding key>' -- the row id above changes when the findings
    # are rebuilt, so it is never sent as a record id
    $ik = Get-SIDataOutItemKeyFull -Grain 'ci_finding' -Item $it
    $p = $props['item_key']
    if ($p) { $p.Value = $ik } else { $props.Add([System.Management.Automation.PSNoteProperty]::new('item_key', $ik)) }
    return $it
}

function ConvertFrom-SIDataOutRecordRow {
    <# PURE. One sidata.CiRecord row -> the record item. #>
    param([Parameter(Mandatory)]$Row)
    $it = ConvertFrom-SIDataOutJson $Row['DocJson']
    Set-SIDataOutValue $it 'si_record_key' $Row['RecordKey']
    Set-SIDataOutValue $it 'si_ci_id' $Row['CiId'] -IfMissing
    Set-SIDataOutValue $it 'si_provider' $Row['Provider'] -IfMissing
    Set-SIDataOutValue $it 'si_record_type' $Row['RecordType'] -IfMissing
    Set-SIDataOutValue $it 'si_class' $Row['Class'] -IfMissing
    Set-SIDataOutValue $it 'si_asset_name' $Row['Name'] -IfMissing
    Set-SIDataOutValue $it 'si_source_last_seen' $Row['SourceLastSeen'] -IfMissing
    Set-SIDataOutValue $it 'si_collection_time' $Row['CollectionTime'] -IfMissing
    return $it
}

function ConvertTo-SIDataOutSummaryItems {
    <#
    .SYNOPSIS  PURE. The CI-and-finding items -> one summary item per finding x tier x severity x CMDB group (the open
               findings only): how many CIs, their names, the highest scores.
    #>
    param([AllowEmptyCollection()][object[]]$Items = @())
    $groups = [ordered]@{}
    Add-SIDataOutSummaryItems -Groups $groups -Items $Items
    return , (ConvertFrom-SIDataOutSummaryGroups -Groups $groups)
}

function Add-SIDataOutSummaryItems {
    <# PURE (into -Groups). Adds one page of CI-and-finding items to the summary groups -- the summary is built page by page
       (#639), never from the whole findings grain held at once. #>
    param([Parameter(Mandatory)][System.Collections.Specialized.OrderedDictionary]$Groups, [AllowEmptyCollection()][object[]]$Items = @())
    $groups = $Groups
    foreach ($it in $Items) {
        if ($null -eq $it) { continue }
        if ([string](Get-SIItemValue $it 'si_finding_state') -eq 'closed') { continue }
        $k = Get-SIDataOutItemKey -Grain 'finding_summary' -Item $it
        if (-not $groups.Contains($k)) {
            $groups[$k] = [ordered]@{
                si_security_domain = Get-SIItemValue $it 'si_security_domain'; si_report_name = Get-SIItemValue $it 'si_report_name'
                si_finding_key = Get-SIItemValue $it 'si_finding_key'; si_title = Get-SIItemValue $it 'si_title'; si_tier = Get-SIItemValue $it 'si_tier'
                si_severity = Get-SIItemValue $it 'si_severity'; si_cmdb_id = Get-SIItemValue $it 'si_cmdb_id'; si_cmdb_name = Get-SIItemValue $it 'si_cmdb_name'
                si_risk_rating = Get-SIItemValue $it 'si_risk_rating'
                Names = (New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)); Cis = @{}; Max = $null; MaxW = $null
            }
        }
        $g = $groups[$k]
        $ci = Get-SIDataOutItemKey -Grain 'ci_finding' -Item $it
        $g.Cis[$ci] = 1
        $n = [string](Get-SIItemValue $it 'si_asset_name'); if ($n) { [void]$g.Names.Add($n) }
        $s = ConvertTo-SINumberOrNull (Get-SIItemValue $it 'si_risk_score'); if ($null -ne $s -and ($null -eq $g.Max -or $s -gt $g.Max)) { $g.Max = $s }
        $w = ConvertTo-SINumberOrNull (Get-SIItemValue $it 'si_weighted_risk_score'); if ($null -ne $w -and ($null -eq $g.MaxW -or $w -gt $g.MaxW)) { $g.MaxW = $w }
    }
}

function ConvertFrom-SIDataOutSummaryGroups {
    <# PURE. The summary groups (Add-SIDataOutSummaryItems) -> one summary item per group. #>
    param([Parameter(Mandatory)][System.Collections.Specialized.OrderedDictionary]$Groups)
    $groups = $Groups
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($g in $groups.Values) {
        $o = [ordered]@{}
        foreach ($f in 'si_security_domain', 'si_report_name', 'si_finding_key', 'si_title', 'si_tier', 'si_severity', 'si_cmdb_id', 'si_cmdb_name', 'si_risk_rating') { $o[$f] = $g[$f] }
        $o['ci_count'] = $g.Cis.Count
        $o['ci_names'] = @($g.Names)
        $o['max_risk_score'] = $g.Max
        $o['max_weighted_risk_score'] = $g.MaxW
        $out.Add([pscustomobject]$o)
    }
    return , $out.ToArray()
}

function Get-SIDataOutDisabledCiSql {
    <#
        The CIs whose account a provider record says is disabled in its own directory, and Itself = 1 when the CI's own document
        says so too. Only records the CI build still counts as current (collected within @LookbackDays, the build's own
        look-back): a record a source stopped giving -- a deleted duplicate that was disabled -- never keeps a CI left out.
    #>
    @'
IF OBJECT_ID('sidata.CiRecord') IS NULL OR OBJECT_ID('sidata.Ci') IS NULL SELECT CAST(NULL AS NVARCHAR(64)) AS CiId, CAST(NULL AS INT) AS Itself WHERE 1 = 0;
ELSE SELECT d.CiId, CASE WHEN LOWER(JSON_VALUE(c.DocJson, '$.si_account_enabled')) = N'false' THEN 1 ELSE 0 END AS Itself
FROM (SELECT DISTINCT r.CiId FROM sidata.CiRecord AS r
      WHERE r.CiId IS NOT NULL AND r.Provider IN (N'entra', N'ad', N'eg', N'mdi') AND r.CollectionTime >= DATEADD(day, -CONVERT(int, @LookbackDays), SYSUTCDATETIME())
        AND LOWER(JSON_VALUE(r.DocJson, '$.si_account_enabled')) = N'false') AS d
LEFT JOIN sidata.Ci AS c ON c.CiId = d.CiId;
'@
}

function Read-SIDataOutDisabledCis {
    <#
        Get-SIDataOutDisabledCiSql through the data database's seam: @{ Cis (string[]); Itself (how many of them say so in their own
        document) }. The look-back is the CI build's (SI_ActiveStaleDays, default 30). THROWS when it cannot be read: the caller
        decides -- never "nobody is disabled".
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $days = 30; $x = 0; if ([int]::TryParse([string](Get-Variable -Name SI_ActiveStaleDays -Scope Global -ValueOnly -ErrorAction SilentlyContinue), [ref]$x) -and $x -gt 0) { $days = $x }
    # the seam answers its rows as ONE array object: unrolled first (#1729 -- until 3.1.105 this list was always empty)
    $rows = @(& $Invoke (Get-SIDataOutDisabledCiSql) @{ LookbackDays = [string]$days } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $cis = New-Object System.Collections.Generic.List[string]; $self = 0
    foreach ($r in $rows) {
        $id = [string](Get-SIItemValue $r 'CiId'); if (-not $id) { continue }
        $cis.Add($id); if ([string](Get-SIItemValue $r 'Itself') -eq '1') { $self++ }
    }
    [pscustomobject]@{ Cis = [string[]]$cis.ToArray(); Itself = $self }
}

function New-SIDataOutDisabled {
    <# PURE. The SI_DisabledAssets_Connectors decision the cursors carry: the CIs, and the same as a set -- built once, not per page. #>
    param([AllowEmptyCollection()][string[]]$Cis = @())
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($c in @($Cis)) { if ($c) { [void]$set.Add([string]$c) } }
    [pscustomobject]@{ Cis = [string[]]@($Cis); Include = $false; Set = $set }
}

function Select-SIDataOutEnabledItems {
    <#
    .SYNOPSIS  PURE. SI_DisabledAssets_Connectors for data out: an item of a disabled account or device (its CI is in
               -DisabledCis, or the item itself says si_account_enabled = false) is left out of what is sent, and its key
               is returned in FrozenKeys -- the writer keeps what it sent before for it (never "no longer sent").
               -Include (the setting on, or collection off) keeps everything. A summary is made from kept findings only.
               -DisabledSet: the CIs as a set (New-SIDataOutDisabled), instead of -DisabledCis.
    .OUTPUTS   @{ Kept; FrozenKeys (string[]); Count; ListKeys (those left out only because of their CI, not by what they say themselves) }
    #>
    param([Parameter(Mandatory)][string]$Grain, [AllowEmptyCollection()][object[]]$Items = @(), [AllowEmptyCollection()][string[]]$DisabledCis = @(), [bool]$Include = $false, $DisabledSet)
    if ($Include -or $Grain -eq 'finding_summary') { return [pscustomobject]@{ Kept = @($Items); FrozenKeys = [string[]]@(); Count = 0; ListKeys = [string[]]@() } }
    $set = $DisabledSet; if ($null -eq $set) { $set = (New-SIDataOutDisabled -Cis $DisabledCis).Set }
    $kept = New-Object System.Collections.Generic.List[object]; $frozen = New-Object System.Collections.Generic.List[string]
    $listed = New-Object System.Collections.Generic.List[string]
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $ci = [string](Get-SIItemValue $it 'si_ci_id')
        $byCi = ($ci -and $set.Contains($ci)); $itself = (Test-SIAssetDisabled -Asset $it)
        if (-not $byCi -and -not $itself) { $kept.Add($it); continue }
        $fk = Get-SIDataOutItemKey -Grain $Grain -Item $it
        $frozen.Add($fk); if (-not $itself) { $listed.Add($fk) }
    }
    [pscustomobject]@{ Kept = $kept.ToArray(); FrozenKeys = $frozen.ToArray(); Count = $frozen.Count; ListKeys = $listed.ToArray() }
}

function Format-SIDataOutByListLine {
    <# PURE. The line of one output about the rows left out only because a source record of their CI says the account or device is
       disabled (the rows do not say so themselves); '' when there is none. #>
    param([long]$ByList, [long]$NewlyHeld, [long]$KeptBefore, [switch]$Contract)
    if ($ByList -le 0) { return '' }
    $t = 'disabled accounts: {0} row(s) read are left out only because a source record of their CI says the account or device is disabled (the rows do not say so themselves)' -f $ByList
    if ($Contract) { $t += '; {0} of them are in ServiceNow and held for the first time in this run' -f $NewlyHeld } elseif ($KeptBefore -gt 0) { $t += '; {0} row(s) of disabled accounts sent before get no more changes' -f $KeptBefore }
    $t + ' -- what was sent before stays as it is: nothing is closed, resolved or deleted because of this'
}

function Format-SIDataOutDisabledCiLine {
    <#
        PURE. The step's line about the disabled CIs: @{ Level; Text }, $null when there is none. A WARN when the CIs only a source
        record names are more than those that say so themselves (and at least 20): a stale or duplicate directory record may
        then keep devices in use out of what is sent -- someone should look.
    #>
    param([int]$Total, [int]$Itself)
    if ($Total -le 0) { return $null }
    $only = [Math]::Max(0, $Total - $Itself)
    $t = 'data out  : {0} CI(s) are disabled in a directory: {1} say so themselves, {2} only through one of their source records' -f $Total, $Itself, $only
    if ($only -ge 20 -and $only -gt $Itself) { return [pscustomobject]@{ Level = 'WARN'; Text = ($t + ' -- that is many: a duplicate or old directory record that is disabled also leaves a device in use out. Check some of them; nothing is closed, resolved or deleted because of this, the records are kept as they are') } }
    [pscustomobject]@{ Level = 'INFO'; Text = $t }
}

function Read-SIDataOutItems {

    <#
        The items of one grain from the database, WHOLE (-Invoke: the data database, mode 'reader' | 'scalar') -- the pages
        of Read-SIDataOutItemPages collected, for a caller that needs the set at once. The data-out step never does: it hands
        each output the grain a page at a time and keeps no grain for another output (#639). -Cache '__disabled' (the
        SI_DisabledAssets_Connectors decision): disabled accounts' items are left out, their keys kept as '__frozen:<grain>'.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Grain, [hashtable]$Cache = @{})
    $d = $null; if ($Cache.ContainsKey('__disabled')) { $d = $Cache['__disabled'] }
    $all = New-Object System.Collections.Generic.List[object]
    $fz = New-Object System.Collections.Generic.List[string]
    $null = Read-SIDataOutItemPages -Invoke $Invoke -Grain $Grain -Disabled $d -OnPage { param($items, $frozen) foreach ($x in @($items)) { $all.Add($x) }; foreach ($k in @($frozen)) { if ($k) { $fz.Add([string]$k) } } }
    if ($null -ne $d) { $Cache['__frozen:' + $Grain] = [string[]]$fz.ToArray() }
    return , $all.ToArray()
}

# =====================================================================================================================
#  BEFORE / NOW
# =====================================================================================================================

function Get-SIDataOutRowText {
    <# PURE. One cell as text: what is compared, stored and shown as before / now. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return '' }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [ValueType]) { return [Convert]::ToString($Value, [Globalization.CultureInfo]::InvariantCulture) }
    return ($Value | ConvertTo-Json -Compress -Depth 6)
}

function ConvertTo-SIDataOutState {
    <#
    .SYNOPSIS  PURE. Mapped rows -> per item: its key, its content as text (column -> text, the run's own columns left
               out: run id, run time, change time, row hash) and the SHA-256 of that content.
    .PARAMETER Volatile  the output's column names whose value is the run's, not the item's
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [AllowEmptyCollection()][string[]]$Keys = @(), [AllowEmptyCollection()][string[]]$Volatile = @())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $out = [ordered]@{}
    try {
        for ($i = 0; $i -lt $Rows.Count; $i++) {
            $r = $Rows[$i]; $k = [string]$Keys[$i]
            if (-not $k) { continue }
            $cells = [ordered]@{}
            foreach ($p in $r.PSObject.Properties) { if ($Volatile -notcontains $p.Name) { $cells[$p.Name] = Get-SIDataOutRowText $p.Value } }
            $json = ConvertTo-Json -InputObject $cells -Compress
            $h = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($json))) -replace '-', '').ToLowerInvariant()
            $out[$k] = [pscustomobject]@{ Key = $k; Hash = $h; Cells = $cells; Json = $json; Index = $i }
        }
    } finally { $sha.Dispose() }
    return $out
}

function Compare-SIDataOutState {
    <#
    .SYNOPSIS  PURE. The items of this run against what was sent last time.
    .PARAMETER Previous  key -> @{ Hash; Json } (cfg.DataOutItem); empty = the first run (every item is written)
    .OUTPUTS   @{ Written (keys); Updated (@{ Key; Fields = column -> @(before, now) }); Removed (keys); Unchanged (count) }
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Current, [System.Collections.IDictionary]$Previous = @{})
    $written = New-Object System.Collections.Generic.List[string]
    $updated = New-Object System.Collections.Generic.List[object]
    $removed = New-Object System.Collections.Generic.List[string]
    $unchanged = 0
    foreach ($k in $Current.Keys) {
        $c = $Current[$k]
        if (-not $Previous.Contains($k)) { $written.Add($k); continue }
        $prev = $Previous[$k]
        if ([string]$prev.Hash -eq [string]$c.Hash) { $unchanged++; continue }
        $before = @{}
        if ($prev.Json) { try { $b = [string]$prev.Json | ConvertFrom-Json; foreach ($p in $b.PSObject.Properties) { $before[$p.Name] = [string]$p.Value } } catch { } }
        $fields = [ordered]@{}
        foreach ($n in $c.Cells.Keys) {
            $old = ''; if ($before.ContainsKey($n)) { $old = $before[$n] }
            if ($old -cne [string]$c.Cells[$n]) { $fields[$n] = @($old, [string]$c.Cells[$n]) }
        }
        foreach ($n in $before.Keys) { if (-not $c.Cells.Contains($n)) { $fields[$n] = @($before[$n], '') } }
        $updated.Add([pscustomobject]@{ Key = $k; Fields = $fields })
    }
    foreach ($k in $Previous.Keys) { if (-not $Current.Contains($k)) { $removed.Add([string]$k) } }
    return [pscustomobject]@{ Written = $written.ToArray(); Updated = $updated.ToArray(); Removed = $removed.ToArray(); Unchanged = $unchanged }
}

function ConvertTo-SIDataOutChanges {
    <#
    .SYNOPSIS  PURE. The comparison -> the item change log entries (ConvertTo-SIConnectorChangeRows' input): written (a
               new item), updated (each changed column, before and now), removed (no longer sent).
    #>
    param([Parameter(Mandatory)]$Compare, [Parameter(Mandatory)][System.Collections.IDictionary]$Current, [System.Collections.IDictionary]$Previous = @{},
          [string]$NameColumn, [datetime]$At = ([datetime]::UtcNow), [string]$Reason = '')
    $name = {
        param($cells)
        if ($NameColumn -and $cells -and $cells.Contains($NameColumn)) { return [string]$cells[$NameColumn] }
        return ''
    }
    $prevCells = {
        param([string]$k)
        $h = [ordered]@{}
        if ($Previous.Contains($k) -and $Previous[$k].Json) { try { $b = [string]$Previous[$k].Json | ConvertFrom-Json; foreach ($p in $b.PSObject.Properties) { $h[$p.Name] = [string]$p.Value } } catch { } }
        $h
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($k in $Compare.Written) { $out.Add([pscustomobject]@{ At = $At; Action = 'written'; ObjectName = (& $name $Current[$k].Cells); ObjectKey = $k; Finding = ''; TargetKey = $k; Fields = $null; Reason = $Reason; Error = '' }) }
    foreach ($u in $Compare.Updated) { $out.Add([pscustomobject]@{ At = $At; Action = 'updated'; ObjectName = (& $name $Current[$u.Key].Cells); ObjectKey = $u.Key; Finding = ''; TargetKey = $u.Key; Fields = $u.Fields; Reason = $Reason; Error = '' }) }
    foreach ($k in $Compare.Removed) { $out.Add([pscustomobject]@{ At = $At; Action = 'removed'; ObjectName = (& $name (& $prevCells $k)); ObjectKey = $k; Finding = ''; TargetKey = $k; Fields = $null; Reason = 'no longer in this output'; Error = '' }) }
    return , $out.ToArray()
}

function Get-SIDataOutStateReadSql {
    <# #639: what was sent for ONE PAGE of items (@klist: [{ k; h }]): the hash, and the row as sent only where the hash
       differs (the before of a change) -- never the state of the whole output. #>
    @'
IF OBJECT_ID('cfg.DataOutItem') IS NOT NULL
SELECT ItemKey, RowHash, RowJson FROM (
    SELECT d.ItemKey, d.RowHash, CASE WHEN d.RowHash = p.h THEN NULL ELSE d.RowJson END AS RowJson
    FROM OPENJSON(@klist) WITH (k nvarchar(380) '$.k', h char(64) '$.h') AS p
    JOIN cfg.DataOutItem AS d ON d.OutputId = @OutputId AND d.ItemKey = p.k) AS x;
'@
}

function Get-SIDataOutStatePageSql {
    <# #639: what an output sent before, a page at a time by its key (what is no longer sent, what is kept as last sent). #>
    @'
IF OBJECT_ID('cfg.DataOutItem') IS NOT NULL
SELECT ItemKey, RowHash, RowJson FROM (
    SELECT TOP (CONVERT(int, @Take)) ItemKey, RowHash, RowJson FROM cfg.DataOutItem WHERE OutputId = @OutputId AND ItemKey > @After ORDER BY ItemKey) AS x
ORDER BY ItemKey;
'@
}

function Get-SIDataOutRunStateResetSql {
    <# #912: the item state this run recorded for one output, marked to go again (the hash cleared to a value no row has). #>
    @'
IF OBJECT_ID('cfg.DataOutItem') IS NULL BEGIN SELECT 0 AS N; RETURN; END;
UPDATE cfg.DataOutItem SET RowHash = REPLICATE('0', 64) WHERE OutputId = @OutputId AND RunId = @RunId;
SELECT @@ROWCOUNT AS N;
'@
}

function Get-SIDataOutOrphanStateResetSql {
    <#
        #912: rows an EARLIER run recorded as sent (the last 7 days) whose run never recorded its end (cfg.ConnectorRun has no row
        for that run: the job stopped mid-push, so its batch stayed 'writing' and ServiceNow never imports it) -- marked to go again.
    #>
    @'
IF OBJECT_ID('cfg.DataOutItem') IS NULL OR OBJECT_ID('cfg.ConnectorRun') IS NULL BEGIN SELECT 0 AS N; RETURN; END;
UPDATE d SET RowHash = REPLICATE('0', 64)
FROM cfg.DataOutItem AS d
WHERE d.OutputId = @OutputId AND d.RunId <> @RunId AND d.RowHash <> REPLICATE('0', 64) AND d.SentAt > DATEADD(day, -7, SYSUTCDATETIME())
  AND NOT EXISTS (SELECT 1 FROM cfg.ConnectorRun AS r WHERE r.ConnectorName = @Connector AND r.RunId = d.RunId);
SELECT @@ROWCOUNT AS N;
'@
}

function Reset-SIDataOutOrphanState {
    <# #912: Get-SIDataOutOrphanStateResetSql through the store; how many rows go again. Throws on a store failure (the output fails, said). #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$OutputId, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)][string]$Connector)
    $a = & $Store.Invoke (Get-SIDataOutOrphanStateResetSql) ([ordered]@{ OutputId = $OutputId; RunId = $RunId; Connector = $Connector }) 'reader'
    $n = 0L
    foreach ($r in @($a)) { if ($r -is [System.Collections.IDictionary] -and $r.Contains('N')) { $n = [long]$r['N'] } elseif ($r -and $r.PSObject.Properties['N']) { $n = [long]$r.N } }
    $n
}

function Reset-SIDataOutRunState {
    <#
        #912: a batch that did not end complete is never imported by ServiceNow -- every row this run recorded as sent for
        -OutputId is marked to go again, so the next complete batch carries it. Returns how many rows. THROWS when it cannot be
        done: the writer's catch then records the output's run as failed (said), never a quiet success over rows ServiceNow
        will not import.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$OutputId, [Parameter(Mandatory)][string]$RunId)
    $a = & $Store.Invoke (Get-SIDataOutRunStateResetSql) ([ordered]@{ OutputId = $OutputId; RunId = $RunId }) 'reader'
    $n = 0L
    foreach ($r in @($a)) { if ($r -is [System.Collections.IDictionary] -and $r.Contains('N')) { $n = [long]$r['N'] } elseif ($r -and $r.PSObject.Properties['N']) { $n = [long]$r.N } }
    $n
}

function Get-SIDataOutStateWriteSql {
    <# One chunk of the item state: the written / changed items upserted, the removed ones deleted (set-based). #>
    @'
IF OBJECT_ID('cfg.DataOutItem') IS NULL RETURN;
DELETE d FROM cfg.DataOutItem AS d JOIN OPENJSON(@gone) WITH (k nvarchar(380) '$') AS g ON g.k = d.ItemKey WHERE d.OutputId = @OutputId;
MERGE cfg.DataOutItem AS t
USING (SELECT j.k, j.h, j.r FROM OPENJSON(@rows) WITH (k nvarchar(380), h char(64), r nvarchar(max)) AS j) AS s
   ON t.OutputId = @OutputId AND t.ItemKey = s.k
WHEN MATCHED THEN UPDATE SET RowHash = s.h, RowJson = s.r, SentAt = SYSUTCDATETIME(), RunId = @RunId
WHEN NOT MATCHED THEN INSERT (OutputId, ItemKey, RowHash, RowJson, SentAt, RunId) VALUES (@OutputId, s.k, s.h, s.r, SYSUTCDATETIME(), @RunId);
'@
}

# =====================================================================================================================
#  ONE WRITER -- #639: A PAGE AT A TIME, END TO END
#  A page of items is filtered, mapped, keyed and hashed, compared with what was sent for THOSE keys (cfg.DataOutItem,
#  read by key), handed to the destination (the sheet streamed into the workbook / the ServiceNow Import Set), and what it
#  changed is recorded (the item state, the change log) -- before the next page is read. What an output holds is one page
#  and a bounded buffer of state rows and change entries; the keys it has seen are staged in the data database
#  (New-SIDataOutKeySet), never a set the size of the output. The items no longer sent are found by paging what was
#  sent before (by key) against the keys seen.
# =====================================================================================================================
$script:SIDataOutSheetRows = 1048575     # Excel's data rows per sheet; a larger output continues on '<sheet> (2)', ...
$script:SIDataOutStateChunk = 1000       # state rows / removed keys per statement
$script:SIDataOutChangeChunk = 20000     # change log entries buffered before they are written

function Invoke-SIDataOutWriterPage {
    <#
        ONE PAGE of the writer (Invoke-SIDataOutWriter's context -W): the map's filter, the mapped rows, their keys and
        hashes, the compare with what was sent for those keys. Counts into W.Res. Returns @{ Mapped; DeltaState (key ->
        @{ Hash; Json }); DeltaRows (the written + changed rows, mapped -- a hand-off only); Changes } or $null when the
        page keeps no item.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [AllowEmptyCollection()][object[]]$Items = @(), [AllowEmptyCollection()][string[]]$Frozen = @())
    if (@($Frozen | Where-Object { $_ }).Count) { $null = Add-SIDataOutKeys -Set $W.FrozenSet -Keys ([string[]]@($Frozen)) }
    # the map's filter first, so every mapped row lines up with the item it came from (its key)
    $kept = @(@($Items) | Where-Object { $null -ne $_ -and (Test-SIOutputFilter -Item $_ -Filter $W.Map.filter) })
    if ($kept.Count -eq 0) { return $null }
    $mapped = @(Invoke-SIOutputMap -Map $W.Map -Items $kept -ValueMaps $W.ValueMaps -Context $W.Ctx)
    $keys = @(foreach ($it in $kept) { Get-SIDataOutItemKey -Grain $W.Grain -Item $it })
    $kept = $null
    if ($keys.Count -ne $mapped.Count) { throw 'the mapped rows do not line up with the items' }
    $W.Res.Rows += $mapped.Count
    $cur = ConvertTo-SIDataOutState -Rows $mapped -Keys $keys -Volatile $W.Volatile
    # an item already seen on an earlier page keeps that page's state (its row is in the output either way)
    $added = Add-SIDataOutKeys -Set $W.Seen -Keys ([string[]]@($cur.Keys))
    $new = [ordered]@{}
    foreach ($k in @($cur.Keys)) { if ($added.Contains([string]$k)) { $new[$k] = $cur[$k] } }
    $cur = $null
    # what was sent for THESE keys (by key, the row as sent only where it changed)
    $prev = [ordered]@{}
    if ($W.Store -and $new.Count) {
        $req = @(foreach ($k in $new.Keys) { [ordered]@{ k = [string]$k; h = [string]$new[$k].Hash } })
        for ($i = 0; $i -lt $req.Count; $i += 2000) {
            $part = @($req[$i..([Math]::Min($i + 2000, $req.Count) - 1)])
            $a = & $W.Store.Invoke (Get-SIDataOutStateReadSql) @{ OutputId = $W.OutputId; klist = (ConvertTo-Json -InputObject $part -Compress) } 'reader'
            foreach ($p in @($a)) {
                if (-not $p) { continue }
                $pk = [string]$p['ItemKey']
                if (-not $new.Contains($pk) -or $prev.Contains($pk)) { continue }
                $prev[$pk] = [pscustomobject]@{ Hash = [string]$p['RowHash']; Json = $(if ($null -eq $p['RowJson'] -or $p['RowJson'] -is [System.DBNull]) { '' } else { [string]$p['RowJson'] }) }
            }
            $a = $null
        }
    }
    $cmp = Compare-SIDataOutState -Current $new -Previous $prev
    $nW = @($cmp.Written).Count; $nU = @($cmp.Updated).Count
    $W.Res.Written += $nW; $W.Res.Updated += $nU; $W.Res.Unchanged += [int]$cmp.Unchanged
    $ds = [ordered]@{}
    $dr = New-Object System.Collections.Generic.List[object]
    # the remediation task outputs (review 3.1.30): each row sent goes out as the vulnerable items' do -- one date format, the
    # envelope (u_action from what was sent last, u_si_batch_id, the clear marker). After the compare: what is compared and
    # stored (the state) stays the item's own values.
    $taskWire = ($W.KeepDelta -and $W.Grain -in 'remediation_task', 'remediation_task_finding')
    $isNew = @{}; if ($taskWire) { foreach ($k in @($cmp.Written)) { if ($k) { $isNew[[string]$k] = $true } } }
    foreach ($k in @($cmp.Written) + @($cmp.Updated | ForEach-Object { $_.Key })) {
        if (-not $k) { continue }
        $ds[$k] = [pscustomobject]@{ Hash = $new[$k].Hash; Json = $new[$k].Json }
        if ($W.KeepDelta) {
            $m = $mapped[$new[$k].Index]
            if ($taskWire) {
                $before = $null
                if (-not $isNew.ContainsKey([string]$k)) {
                    # sent before: the row as last sent (its cells, read with the compare), or -- not readable -- a row that was open
                    $before = [ordered]@{}
                    if ($prev.Contains($k) -and $prev[$k].Json) { try { $bo = [string]$prev[$k].Json | ConvertFrom-Json; foreach ($bp in $bo.PSObject.Properties) { $before[$bp.Name] = [string]$bp.Value } } catch { } }
                }
                $bid = ''; if ($W.ContainsKey('BatchId') -and $W.BatchId) { $bid = [string]$W.BatchId }
                $null = Set-SIDataOutTaskWire -Row $m -Output ([string]$W.OutputId) -Links:($W.Grain -eq 'remediation_task_finding') -Before $before -BatchId $bid
            }
            $dr.Add($m)
        }
    }
    # one list (return , ...): assigned, then enumerated -- @(<the call>) would be ONE item, the list
    $chs = ConvertTo-SIDataOutChanges -Compare $cmp -Current $new -Previous $prev -NameColumn $W.NameCol -Reason $W.Label
    @{ Mapped = $mapped; DeltaState = $ds; DeltaRows = $dr.ToArray(); Changes = @($chs); Written = $nW; Updated = $nU }
}

function Add-SIDataOutCommit {
    <#
        What a page that LANDED leaves behind (never on a what-if, never without the settings database): its change log
        entries (written / changed / no longer sent) and -- -State, when the destination took every row of it -- its item
        state (written / changed upserted, -Gone deleted). Buffered and written in chunks (Write-SIDataOutCommits).
    #>
    param([Parameter(Mandatory)][hashtable]$W, $Page, [bool]$State = $true, [AllowEmptyCollection()][object[]]$Changes = @(), [AllowEmptyCollection()][string[]]$Gone = @())
    if (-not $W.Store -or $W.WhatIf) { return }
    $chs = @(); if ($Page) { $chs = @($Page.Changes) }
    foreach ($ch in @($chs) + @($Changes)) { if ($ch) { $W.ChangeBuf.Add($ch) } }
    if ($State) {
        if ($Page) { foreach ($k in $Page.DeltaState.Keys) { $W.StateBuf.Add([ordered]@{ k = $k; h = $Page.DeltaState[$k].Hash; r = $Page.DeltaState[$k].Json }) } }
        foreach ($g in @($Gone)) { if ($g) { $W.GoneBuf.Add([string]$g) } }
    }
    if ($W.StateBuf.Count -ge $script:SIDataOutStateChunk -or $W.GoneBuf.Count -ge $script:SIDataOutStateChunk) { Write-SIDataOutCommits -W $W -State }
    if ($W.ChangeBuf.Count -ge $script:SIDataOutChangeChunk) { Write-SIDataOutCommits -W $W -Changes }
}

function Write-SIDataOutCommits {
    <# Writes the buffered state (chunks of SIDataOutStateChunk, set-based) and / or the change log entries. A state write
       that fails throws (the output's failure); a change log that cannot be written is said once. #>
    param([Parameter(Mandatory)][hashtable]$W, [switch]$State, [switch]$Changes)
    if (-not $W.Store) { return }
    if ($State) {
        $chunk = $script:SIDataOutStateChunk
        while ($W.StateBuf.Count -gt 0 -or $W.GoneBuf.Count -gt 0) {
            $nr = [Math]::Min($chunk, $W.StateBuf.Count); $ng = [Math]::Min($chunk, $W.GoneBuf.Count)
            $pr = @(); if ($nr) { $pr = $W.StateBuf.GetRange(0, $nr).ToArray() }
            $pg = @(); if ($ng) { $pg = $W.GoneBuf.GetRange(0, $ng).ToArray() }
            [void](& $W.Store.Invoke (Get-SIDataOutStateWriteSql) ([ordered]@{ OutputId = $W.OutputId; RunId = $W.RunId; rows = (ConvertTo-Json -InputObject @($pr) -Compress -Depth 4); gone = (ConvertTo-Json -InputObject ([string[]]@($pg)) -Compress) }) 'nonquery')
            if ($nr) { $W.StateBuf.RemoveRange(0, $nr) }
            if ($ng) { $W.GoneBuf.RemoveRange(0, $ng) }
        }
    }
    if ($Changes -and $W.ChangeBuf.Count -gt 0) {
        $rows = $W.ChangeBuf.ToArray(); $W.ChangeBuf.Clear()
        if (-not (Get-Command -Name Write-SIConnectorChanges -ErrorAction SilentlyContinue)) { return }
        try {
            $Store = $W.Store
            $siChgLog = $W.Log
            $e2 = Write-SIConnectorChanges -Store $Store -Rows (ConvertTo-SIConnectorChangeRows -Changes $rows -ConnectorName ([string]$W.Entry.connector) -RunId $W.RunId -TargetTable $W.Target) -Log { param($l, $m) & $siChgLog $l $m }
            if ($e2 -and -not $W.ChangeWarned) { $W.ChangeWarned = $true; & $W.Log 'WARN' ('{0}: the item change log could not be recorded -- {1}' -f $W.Label, $e2) }
        } catch { if (-not $W.ChangeWarned) { $W.ChangeWarned = $true; & $W.Log 'WARN' ('{0}: the item change log could not be recorded -- {1}' -f $W.Label, $_.Exception.Message) } }
    }
}

function Get-SIDataOutPreviousPage {
    <#
        #639 WHAT WAS SENT BEFORE AND IS NOT IN THIS RUN, a page at a time (cfg.DataOutItem by key, against the keys this run
        saw): @{ Carried (cells of the rows kept as last sent: an item of a report the newest run could not complete);
        Gone (@{ Key; Json } -- no longer sent); Frozen (left out as disabled: what was sent stays) } or $null at the end.
        W.PrevAfter is the cursor (set to '' to start over).
    #>
    param([Parameter(Mandatory)][hashtable]$W, [switch]$Cells)
    if (-not $W.Store -or $W.PrevDone) { return $null }
    $take = [int]$W.PageSize
    $a = & $W.Store.Invoke (Get-SIDataOutStatePageSql) @{ OutputId = $W.OutputId; Take = $take; After = [string]$W.PrevAfter } 'reader'
    $rows = @(@($a) | Where-Object { $_ }); $a = $null
    if ($rows.Count -eq 0) { $W.PrevDone = $true; return $null }
    $W.PrevAfter = [string]$rows[$rows.Count - 1]['ItemKey']
    if ($rows.Count -lt $take) { $W.PrevDone = $true }
    $keys = [string[]]@($rows | ForEach-Object { [string]$_['ItemKey'] })
    $seen = Find-SIDataOutKeys -Set $W.Seen -Keys $keys
    $frz = Find-SIDataOutKeys -Set $W.FrozenSet -Keys $keys
    $car = Find-SIDataOutKeys -Set $W.CarrySet -Keys $keys
    $out = @{ Carried = (New-Object 'System.Collections.Generic.List[object[]]'); Gone = (New-Object System.Collections.Generic.List[object]); Frozen = 0 }
    foreach ($r in $rows) {
        $k = [string]$r['ItemKey']
        if ($seen.Contains($k)) { continue }
        if ($frz.Contains($k)) { $out.Frozen++; continue }
        $pj = $(if ($null -eq $r['RowJson'] -or $r['RowJson'] -is [System.DBNull]) { '' } else { [string]$r['RowJson'] })
        $isCarry = $car.Contains($k)
        if (-not $isCarry) { foreach ($cp in $W.CarryPrefixes) { if ($k.StartsWith([string]$cp, [StringComparison]::Ordinal)) { $isCarry = $true; break } } }
        if ($isCarry) {
            # its last row stays in the output (a file is written whole every run); nothing is sent for it
            $cellRow = $null
            if ($Cells -and $pj) { try { $pc = ConvertFrom-Json -InputObject $pj; $cellRow = [object[]]@(foreach ($h in $W.Header) { if ($pc.PSObject.Properties[$h]) { [string]$pc.$h } else { '' } }) } catch { $cellRow = $null } }
            $out.Carried.Add($cellRow)
            continue
        }
        $out.Gone.Add([pscustomobject]@{ Key = $k; Json = $pj })
    }
    $out
}

function Invoke-SIDataOutGonePass {
    <#
        The items no longer sent, page by page (Get-SIDataOutPreviousPage): counted always; with -Apply (the destination
        took the run) each is logged as no longer sent, and with -ApplyState its state row is deleted. Sets W.Res.Removed /
        Carried and W.FrozenGone.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [switch]$Apply, [switch]$ApplyState)
    $W.PrevAfter = ''; $W.PrevDone = $false
    $removed = 0L; $carried = 0L; $frozen = 0L
    while ($null -ne ($pp = Get-SIDataOutPreviousPage -W $W)) {
        $carried += $pp.Carried.Count; $frozen += $pp.Frozen
        $removed += $pp.Gone.Count
        if ($Apply -and $pp.Gone.Count) {
            $prev = [ordered]@{}; foreach ($g in $pp.Gone) { $prev[$g.Key] = [pscustomobject]@{ Hash = ''; Json = $g.Json } }
            $rmCmp = [pscustomobject]@{ Written = @(); Updated = @(); Removed = [string[]]@($pp.Gone | ForEach-Object { $_.Key }); Unchanged = 0 }
            $rmChs = ConvertTo-SIDataOutChanges -Compare $rmCmp -Current ([ordered]@{}) -Previous $prev -NameColumn $W.NameCol -Reason $W.Label
            Add-SIDataOutCommit -W $W -State ([bool]$ApplyState) -Changes @($rmChs) -Gone ([string[]]@($pp.Gone | ForEach-Object { $_.Key }))
        }
        $pp = $null
    }
    $W.Res.Removed = [int]$removed
    $W.Res['Carried'] = [int]$carried
    $W.FrozenGone = $frozen
}

function Get-SIDataOutSheetColumns {
    <# The sheet's column names as the streamed writer makes them (cleaned, non-empty, unique ignoring case) -- each row is
       handed to it by these names. #>
    param([Parameter(Mandatory)][string[]]$Header)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $out = New-Object 'string[]' $Header.Count
    for ($i = 0; $i -lt $Header.Count; $i++) {
        $h = (_SIXlsx-CleanName $Header[$i]).Trim(); if ($h.Length -eq 0) { $h = 'Column' + ($i + 1) }; if ($h.Length -gt 255) { $h = $h.Substring(0, 255) }
        $c = $h; $k = 2; while (-not $seen.Add($c)) { $c = $h + $k; $k++ }; $out[$i] = $c
    }
    , $out
}

function ConvertTo-SIDataOutSheetRows {
    <# PURE. Rows of cells (header order) -> one object per row under the sheet's column names (Get-SIDataOutSheetColumns). #>
    param([Parameter(Mandatory)][string[]]$Columns, [AllowEmptyCollection()][object[]]$CellRows = @())
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($cr in $CellRows) {
        if ($null -eq $cr) { continue }
        $o = [ordered]@{}
        for ($i = 0; $i -lt $Columns.Count; $i++) { $o[$Columns[$i]] = $(if ($i -lt $cr.Count) { $cr[$i] } else { $null }) }
        $out.Add([pscustomobject]$o)
    }
    , $out.ToArray()
}

function Get-SIDataOutSheetPage {
    <#
        The streamed workbook's next page (Write-RAXlsxStreamed -NextPage): the next page of items through the writer (its
        rows' cells; what it changed is recorded as it goes), then the rows kept as last sent; $null at the end.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    while ($true) {
        switch ($W.Phase) {
            'items' {
                # #1043 the workbook's progress: read, build, and "send" = the page handed to the workbook
                $prog = $(if ($W.ContainsKey('Progress')) { $W.Progress } else { $null })
                Step-SIDataOutProgress -Progress $prog -Phase read
                $pg = Get-SIDataOutNextPage -Cursor $W.Cursor
                if ($null -eq $pg) { $W.Phase = 'carry'; $W.PrevAfter = ''; $W.PrevDone = (-not $W.HasCarry); continue }
                Step-SIDataOutProgress -Progress $prog -Phase build -RowsRead (@($pg.Items).Count)
                $r = Invoke-SIDataOutWriterPage -W $W -Items @($pg.Items) -Frozen ([string[]]@($pg.Frozen))
                $pg = $null
                if ($null -eq $r) { continue }
                Add-SIDataOutCommit -W $W -Page $r
                $cells = @(foreach ($m in $r.Mapped) { , [object[]](ConvertTo-SIDataOutCells -Row $m -Header $W.Header) })
                $r = $null
                if ($prog) { Step-SIDataOutProgress -Progress $prog -ItemsBuilt $cells.Count -PagesSent 1 -RowsSent $cells.Count -Phase send }
                return , (ConvertTo-SIDataOutSheetRows -Columns $W.SheetColumns -CellRows $cells)
            }
            'carry' {
                $pp = Get-SIDataOutPreviousPage -W $W -Cells
                if ($null -eq $pp) { $W.Phase = 'end'; return $null }
                $cells = @($pp.Carried | Where-Object { $null -ne $_ })
                if ($cells.Count -eq 0) { continue }
                return , (ConvertTo-SIDataOutSheetRows -Columns $W.SheetColumns -CellRows $cells)
            }
            default { return $null }
        }
    }
}

function Join-SIDataOutWorkbook {
    <#
        Puts the sheet(s) of a streamed workbook (-Part, Write-RAXlsxStreamed's: one output, split over '<sheet> (2)', ...
        when larger than a sheet) into the output's workbook (-Path): every other sheet already there stays as it is (its
        XML copied as a stream, its table kept), the sheets of this output written before (same name, or '<name> (n)') are
        replaced. Built beside the target and moved over it only when complete; without a workbook there yet, the part
        becomes it. Returns the sheet names of the part.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Part, [Parameter(Mandatory)][string[]]$PartSheets)
    if (-not [IO.File]::Exists($Path)) { [IO.File]::Move($Part, $Path); return }
    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $nsMain = $script:SIXlsxNsMain; $nsRel = $script:SIXlsxNsRel; $nsPkg = $script:SIXlsxNsPkg; $nsCt = $script:SIXlsxNsCt
    $tmp = $Path + '.si-join.tmp'
    $zin = $null; $zp = $null; $fs = $null; $zout = $null
    try {
        try { $zin = [System.IO.Compression.ZipFile]::OpenRead($Path) } catch { $zin = $null }
        if ($null -eq $zin -or $null -eq $zin.GetEntry('xl/workbook.xml') -or $null -eq $zin.GetEntry('[Content_Types].xml')) {
            # not a workbook this writer can add to (unreadable): the part replaces it
            if ($null -ne $zin) { $zin.Dispose(); $zin = $null }
            [IO.File]::Delete($Path); [IO.File]::Move($Part, $Path); return
        }
        $read = { param($z, [string]$n) $e = $z.GetEntry($n); if ($null -eq $e) { return $null }; $s = $e.Open(); try { $ms = New-Object System.IO.MemoryStream; $s.CopyTo($ms); , $ms.ToArray() } finally { $s.Dispose() } }
        $wbDoc = _SIXlsx-LoadXml (& $read $zin 'xl/workbook.xml')
        $relsBytes = & $read $zin 'xl/_rels/workbook.xml.rels'
        $wbRels = _SIXlsx-LoadXml $relsBytes
        $ctDoc = _SIXlsx-LoadXml (& $read $zin '[Content_Types].xml')
        $nsm = New-Object System.Xml.XmlNamespaceManager($wbDoc.NameTable); $nsm.AddNamespace('m', $nsMain)
        $sheetsEl = $wbDoc.DocumentElement.SelectSingleNode('m:sheets', $nsm)
        $relById = @{}; foreach ($rel in @($wbRels.DocumentElement.ChildNodes)) { if ($rel.NodeType -eq 'Element') { $relById[$rel.GetAttribute('Id')] = $rel } }
        # the sheets of this output written before: its own names, and '<first name> (n)'
        $family = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($n in $PartSheets) { [void]$family.Add($n) }
        $base = [regex]::Escape([string]$PartSheets[0])
        $drop = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $nodes = @($sheetsEl.SelectNodes('m:sheet', $nsm))
        for ($si = $nodes.Count - 1; $si -ge 0; $si--) {
            $sn = $nodes[$si]; $nm = $sn.GetAttribute('name')
            if (-not ($family.Contains($nm) -or $nm -match ('^(?i)' + $base + ' \(\d+\)$'))) { continue }
            $rid = $sn.GetAttribute('id', $nsRel)
            if ($relById.ContainsKey($rid)) {
                $sp = _SIXlsx-ResolveTarget 'xl' $relById[$rid].GetAttribute('Target')
                [void]$drop.Add($sp)
                $spRels = _SIXlsx-RelsPathFor $sp
                $rb = & $read $zin $spRels
                if ($null -ne $rb) {
                    [void]$drop.Add($spRels)
                    foreach ($r2 in (_SIXlsx-LoadXml $rb).DocumentElement.ChildNodes) {
                        if ($r2.NodeType -ne 'Element' -or $r2.GetAttribute('TargetMode') -eq 'External') { continue }
                        $tp = _SIXlsx-ResolveTarget (_SIXlsx-DirOf $sp) $r2.GetAttribute('Target'); [void]$drop.Add($tp); [void]$drop.Add((_SIXlsx-RelsPathFor $tp))
                    }
                }
                [void]$relById[$rid].ParentNode.RemoveChild($relById[$rid]); $relById.Remove($rid)
            }
            [void]$sheetsEl.RemoveChild($sn)
            foreach ($dn in @($wbDoc.DocumentElement.SelectNodes('m:definedNames/m:definedName', $nsm))) {
                if (-not $dn.HasAttribute('localSheetId')) { continue }
                $l = [int]$dn.GetAttribute('localSheetId')
                if ($l -eq $si) { [void]$dn.ParentNode.RemoveChild($dn) } elseif ($l -gt $si) { $dn.SetAttribute('localSheetId', [string]($l - 1)) }
            }
        }
        foreach ($wv in @($wbDoc.DocumentElement.SelectNodes('m:bookViews/m:workbookView', $nsm))) { foreach ($at in 'activeTab', 'firstSheet') { if ($wv.HasAttribute($at)) { $wv.SetAttribute($at, '0') } } }
        foreach ($rel in @($relById.Values)) { if ($rel.GetAttribute('Type') -like '*/calcChain') { [void]$drop.Add((_SIXlsx-ResolveTarget 'xl' $rel.GetAttribute('Target'))); [void]$rel.ParentNode.RemoveChild($rel); $relById.Remove($rel.GetAttribute('Id')) } }
        $live = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $zin.Entries) { if (-not $drop.Contains($e.FullName)) { [void]$live.Add($e.FullName) } }
        $tblIdMax = 0; $tblNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($n in $live) {
            if ($n -notlike '*/tables/*.xml') { continue }
            try { $td = _SIXlsx-LoadXml (& $read $zin $n); $v = [int]$td.DocumentElement.GetAttribute('id'); if ($v -gt $tblIdMax) { $tblIdMax = $v }; [void]$tblNames.Add($td.DocumentElement.GetAttribute('name')); [void]$tblNames.Add($td.DocumentElement.GetAttribute('displayName')) } catch { }
        }
        $sheetIdMax = 0; foreach ($sn in $sheetsEl.SelectNodes('m:sheet', $nsm)) { $v = [int]$sheetsEl.OwnerDocument.ImportNode($sn, $true).GetAttribute('sheetId'); if ($v -gt $sheetIdMax) { $sheetIdMax = $v } }
        foreach ($ov in @($ctDoc.DocumentElement.ChildNodes)) { if ($ov.NodeType -eq 'Element' -and $ov.LocalName -eq 'Override' -and $drop.Contains(([string]$ov.GetAttribute('PartName')).TrimStart('/'))) { [void]$ctDoc.DocumentElement.RemoveChild($ov) } }

        $zp = [System.IO.Compression.ZipFile]::OpenRead($Part)
        $fs = [System.IO.File]::Open($tmp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite)
        $zout = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
        $level = [System.IO.Compression.CompressionLevel]::Optimal
        $copy = { param($from, [string]$fromName, [string]$toName) $e = $from.GetEntry($fromName); $s = $e.Open(); try { $d = $zout.CreateEntry($toName, $level).Open(); try { $s.CopyTo($d) } finally { $d.Dispose() } } finally { $s.Dispose() } }
        $put = { param([string]$name, [byte[]]$bytes) $d = $zout.CreateEntry($name, $level).Open(); try { $d.Write($bytes, 0, $bytes.Length) } finally { $d.Dispose() } }
        $special = @('xl/workbook.xml', 'xl/_rels/workbook.xml.rels', '[Content_Types].xml')
        foreach ($e in $zin.Entries) { if ($live.Contains($e.FullName) -and $special -notcontains $e.FullName) { & $copy $zin $e.FullName $e.FullName } }
        # the part's sheets: new part names, rel ids, sheet ids and table ids / names
        for ($i = 0; $i -lt $PartSheets.Count; $i++) {
            $no = $i + 1
            $k = 1; while ($live.Contains("xl/worksheets/sheet$k.xml")) { $k++ }; $sp = "xl/worksheets/sheet$k.xml"; [void]$live.Add($sp)
            $k = 1; while ($live.Contains("xl/tables/table$k.xml")) { $k++ }; $tp = "xl/tables/table$k.xml"; [void]$live.Add($tp)
            $k = 1; while ($relById.ContainsKey("rId$k")) { $k++ }; $rid = "rId$k"
            & $copy $zp "xl/worksheets/sheet$no.xml" $sp
            $td = _SIXlsx-LoadXml (& $read $zp "xl/tables/table$no.xml")
            $tblIdMax++; $td.DocumentElement.SetAttribute('id', [string]$tblIdMax)
            $tn = $td.DocumentElement.GetAttribute('name'); $cand = $tn; $j = 2; while ($tblNames.Contains($cand)) { $cand = $tn + '_' + $j; $j++ }
            [void]$tblNames.Add($cand); $td.DocumentElement.SetAttribute('name', $cand); $td.DocumentElement.SetAttribute('displayName', $cand)
            & $put $tp (_SIXlsx-XmlBytes $td)
            & $put (_SIXlsx-RelsPathFor $sp) ($utf8.GetBytes('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="' + $nsPkg + '"><Relationship Id="rId1" Type="' + $script:SIXlsxRelTbl + '" Target="../tables/' + [IO.Path]::GetFileName($tp) + '"/></Relationships>'))
            $sheetIdMax++
            $ns = $wbDoc.CreateElement('sheet', $nsMain); $ns.SetAttribute('name', $PartSheets[$i]); $ns.SetAttribute('sheetId', [string]$sheetIdMax); [void]$ns.SetAttribute('id', $nsRel, $rid); [void]$sheetsEl.AppendChild($ns)
            $nr = $wbRels.CreateElement('Relationship', $nsPkg); $nr.SetAttribute('Id', $rid); $nr.SetAttribute('Type', $script:SIXlsxRelWs); $nr.SetAttribute('Target', 'worksheets/' + [IO.Path]::GetFileName($sp)); [void]$wbRels.DocumentElement.AppendChild($nr); $relById[$rid] = $nr
            foreach ($pair in @(@($sp, $script:SIXlsxCtWs), @($tp, $script:SIXlsxCtTbl))) { $ov = $ctDoc.CreateElement('Override', $nsCt); $ov.SetAttribute('PartName', '/' + $pair[0]); $ov.SetAttribute('ContentType', $pair[1]); [void]$ctDoc.DocumentElement.AppendChild($ov) }
        }
        & $put 'xl/workbook.xml' (_SIXlsx-XmlBytes $wbDoc)
        & $put 'xl/_rels/workbook.xml.rels' (_SIXlsx-XmlBytes $wbRels)
        & $put '[Content_Types].xml' (_SIXlsx-XmlBytes $ctDoc)
        $zout.Dispose(); $zout = $null; $fs.Close(); $fs = $null
        $zp.Dispose(); $zp = $null; $zin.Dispose(); $zin = $null
        [IO.File]::Delete($Path); [IO.File]::Move($tmp, $Path); [IO.File]::Delete($Part)
    } catch {
        foreach ($d in @($zout, $fs, $zp, $zin)) { if ($null -ne $d) { try { $d.Dispose() } catch { } } }
        if ([IO.File]::Exists($tmp)) { try { [IO.File]::Delete($tmp) } catch { } }
        if ([IO.File]::Exists($Part)) { try { [IO.File]::Delete($Part) } catch { } }
        throw
    }
}

function Import-SIDataOutXlsx {
    <# Loads the workbook writers (SI's own, no module) into the CALLER's scope: dot-source the lines this returns. #>
    $rs = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'risk-analysis', '_shared')
    @([IO.Path]::Combine($rs, 'RA-XlsxWriter.ps1'), [IO.Path]::Combine($rs, 'RA-ExcelColumnTypes.ps1'), [IO.Path]::Combine($rs, 'RA-WorkbookExport.ps1'))
}

function Write-SIDataOutSheet {
    <#
        THE EXCEL DESTINATION: one sheet of the output's workbook, streamed (Write-RAXlsxStreamed): -NextPage hands the
        rows a page at a time (only one page is held), a sheet holds Excel's 1,048,575 data rows (-SheetRows) and the
        output continues on '<sheet> (2)', ... -- never a cut. Written to its own part beside the workbook, then joined in
        (Join-SIDataOutWorkbook): another output's sheet in the same file stays. Returns @{ Rows; Sheets; Path }.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$SheetName, [Parameter(Mandatory)][string[]]$Header,
          [Parameter(Mandatory)][scriptblock]$NextPage, [int]$SheetRows = 0)
    if ($SheetRows -le 0) { $SheetRows = $script:SIDataOutSheetRows }
    $dir = [IO.Path]::GetDirectoryName($Path)
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $part = '{0}.{1}.si-sheet.xlsx' -f $Path, (([string]$SheetName) -replace '[^A-Za-z0-9]', '')
    if ([IO.File]::Exists($part)) { [IO.File]::Delete($part) }
    $xr = Write-RAXlsxStreamed -Path $part -SheetName $SheetName -Columns $Header -NextPage $NextPage -SheetRows $SheetRows
    Join-SIDataOutWorkbook -Path $Path -Part $part -PartSheets ([string[]]@($xr.Sheets))
    [pscustomobject]@{ Rows = [long]$xr.Rows; Sheets = @($xr.Sheets); Path = $Path }
}

# ---- the ServiceNow Import Set, a page at a time --------------------------------------------------------------------

function Open-SIDataOutSnowSession {
    <#
        THE CHECK BEFORE EVERY RUN, once per run (Invoke-SISnowOutputCheck: the connection, the table, its columns and its
        column mapping against the columns this output sends -- recorded for the web app, the data health page, the heartbeat
        and the daily mail); the pages are then sent through it (Send-SIDataOutSnowPage). Returns the session:
        @{ Table; Connection; Check; Held; Reason; Unavailable (Pro is not installed); Failed (no table); Sent; Errors; Store; Connector }.
    #>
    param([Parameter(Mandatory)]$Entry, [string[]]$Header, $Store, [scriptblock]$SnowConnect, [string]$Here, [string]$RunId = ([guid]::NewGuid().ToString()),
          # #914: the batch's mode (live | resync | test) and the request it carries out; -NoBatch = the check only (the caller
          # opens the batch); -Prelude { param($Session) } runs after the check and before the writing row (the stale batches
          # are ended and the last batch's import result is read back there)
          [ValidateSet('live', 'resync', 'test')][string]$Mode = 'live', [string]$RequestToken = '', [switch]$NoBatch, [scriptblock]$Prelude,
          # the columns ON BY DEFAULT (Get-SIOutputSoftColumns): one the table does not have is left out of the send, said -- never a hold
          [AllowEmptyCollection()][string[]]$Soft = @())
    if (-not $Here) { $Here = $PSScriptRoot }
    $s = @{ Entry = $Entry; Header = @($Header); Table = ''; Connection = $null; Check = $null; Held = $false; Reason = ''; Unavailable = $false; Failed = ''
            Sent = 0L; Errors = (New-Object System.Collections.Generic.List[string]); Store = $Store; Connector = ''; PushReason = ''; Delta = 0L
            RunId = $RunId; StatusTable = ''; BatchId = ''; BatchState = ''; StatusWarning = ''; StatusProblem = ''
            Mode = $Mode; RequestToken = $RequestToken; Counts = (New-SIDataOutActionCounts); StatusOk = $false; EndReason = ''
            Soft = [string[]]@($Soft); SoftMissing = [string[]]@() }
    $s.Table = [string](Get-Variable -Name ([string]$Entry.tableSetting) -Scope Global -ValueOnly -ErrorAction SilentlyContinue)
    if ([string]::IsNullOrWhiteSpace($s.Table)) { $s.Failed = ('no Import Set table is set ({0})' -f $Entry.tableSetting); return $s }
    # PUB-6: the Pro ServiceNow helpers through the ONE seam (engine/_shared/SI-ProParts.ps1), under the solution -Here is in
    $snowRoot = Split-Path -Parent (Split-Path -Parent $Here)
    if (-not (Test-Path -LiteralPath (Join-SIProPartPath -Root $snowRoot -Name 'snow.importset'))) { $s.Unavailable = $true; return $s }
    foreach ($k in 'snow.client', 'snow.importset', 'snow.verify') {
        $fn = switch ($k) { 'snow.client' { 'New-SISnowConnection' } 'snow.importset' { 'Invoke-SISnowImportSetPush' } default { 'Invoke-SISnowOutputCheck' } }
        if (-not (Get-Command -Name $fn -ErrorAction SilentlyContinue)) { . (Join-SIProPartPath -Root $snowRoot -Name $k) }
    }
    # THE ONE WAY a ServiceNow output gets its connection (SI-SnowVerify.ps1, #903): the ONE switched-on ServiceNow data-out
    # connector, which feeds both ServiceNow outputs (its instance and its API key or user + password, by their Key Vault
    # names). None switched on, two switched on, or a registry that cannot be read: NO connection -- the check fails, the push
    # is held and nothing is sent (said). Never the install's own secrets, a switched-off connector or the close-loop's. The
    # data-out connector reaches only the Import Set API: it never writes records directly.
    $sel = [pscustomobject]@{ Entry = $null; Problem = 'the connector registry is not available here -- nothing is sent to ServiceNow'; On = @() }
    # 3.1.77 review round 2: a list that could not be read is a real failure (never "the install's choice")
    $listFailed = $false
    if ($Store -and (Get-Command -Name Read-SIConnectorRows -ErrorAction SilentlyContinue)) {
        try { $sel = Select-SISnowDataOutConnector -Rows @(Read-SIConnectorRows -Store $Store) }
        catch { $listFailed = $true; $sel = [pscustomobject]@{ Entry = $null; Problem = ('the connectors could not be read ({0}) -- nothing is sent to ServiceNow' -f $_.Exception.Message); On = @() } }
    }
    $snowEntry = $sel.Entry
    $s.Connector = $(if ($snowEntry) { [string]$snowEntry.Name } else { '' })
    $cn = if ($SnowConnect) { & $SnowConnect $snowEntry } else { Resolve-SISnowOutputConnection -Entry $snowEntry -NoEntryProblem ([string]$sel.Problem) }
    $s.Connection = $cn.Connection; $s.ConnProblem = [string]$cn.Problem; $s.Source = [string]$cn.Source
    # no data-out connector: never a connection, whatever a seam answers
    if (-not $snowEntry) { $s.Connection = $null; if (-not $s.ConnProblem) { $s.ConnProblem = [string]$sel.Problem } }
    # the columns, the table and the mapping (a missing column or a mapping by label HOLDS: nothing is sent and nothing is
    # marked as sent, so every row goes on the next run once the table is right -- absence is never remediation)
    # #912 THE STAGING STATUS TABLE (Get-SISnowStagingStatusTable): set = this output's push is ONE batch -- a writing row before
    # the first data row, u_si_batch_id on every data row, an end row (complete | failed | held) after the last; checked with the
    # output's table (a missing table or column holds). Empty = sent as before, with a warning here and in the check.
    $s.StatusTable = Get-SISnowStagingStatusTable
    $s.BatchId = Get-SISnowBatchId -RunId $RunId -Output ([string]$Entry.output)
    $s.BatchState = ''; $s.BatchStarted = [datetime]::UtcNow; $s.ImportSets = (New-Object System.Collections.Generic.List[string]); $s.Planned = 0L; $s.NotAccepted = 0L
    $s.StatusWarning = ''; $s.StatusProblem = ''
    # #914: every data row carries u_si_batch_id from the output map (the contract's envelope), with or without the table
    if (-not $s.StatusTable) { $s.StatusWarning = Get-SISnowNoStatusTableWarning -Output ([string]$Entry.output) }
    $ckp = @{ Output = ([string]$Entry.output); Table = $s.Table; Connection = $s.Connection; ConnectionProblem = $s.ConnProblem; Source = $s.Source; Header = @($s.Header); Rows = @()
              CheckStatusTable = $true; StatusTable = $s.StatusTable; Soft = [string[]]@($s.Soft) }
    if ($cn.PSObject.Properties['Warning'] -and $cn.Warning) { $ckp['CredentialWarning'] = [string]$cn.Warning }
    $chk = Invoke-SISnowOutputCheck @ckp
    $s.Check = $chk
    # the columns on by default that the table does not have: left out of every row this run (the check said which)
    if ($chk.Compare) { $s.SoftMissing = [string[]]@(@($chk.Compare.Warnings) | Where-Object { $_.Kind -eq 'soft-missing' } | ForEach-Object { [string]$_.Column }) }
    # recorded (cfg.ServiceNowCheck -> Data health, the heartbeat, the daily mail) when there is a connector to check, or two
    # are switched on (a real failure: nothing is sent). No data-out connector switched on is the install's choice: the run
    # holds and says so, and no failed check is recorded (owner: no unnecessary alerts)
    # the same rule decides the hold alert (Get-SIDataOutSnowHoldAlert): ONLY "the list was read and none is switched on" is the
    # install's choice (no record, no alert). One switched on that is not valid (Entry $null, On 1), two or more, or a list that
    # could not be read are real failures: recorded and alerted (3.1.77 review round 2 -- one invalid connector held silently)
    $s.ConnectorChosen = [bool]($snowEntry -or @($sel.On).Count -ge 1 -or $listFailed)
    if ($Store -and $s.ConnectorChosen) { $null = Write-SISnowCheck -Store $Store -Result $chk -Trigger run -Connector $s.Connector }
    if ($chk.Hold) { $s.Held = $true; $s.Reason = ('held, nothing was sent -- {0} The rows go on the next run once this is fixed.' -f $chk.Summary) }
    # the writing row: before any data row. It cannot be written -> nothing is sent (data trust: never rows without the marker).
    # Held by the check: writing, then held at the close -- when the status table itself is fine (else nothing can be written).
    $statusOk = $s.StatusTable -and $s.Connection -and -not ($chk.PSObject.Properties['StatusTable'] -and $chk.StatusTable -and ($chk.StatusTable.Exists -eq $false -or @($chk.StatusTable.Missing).Count))
    $s.StatusOk = [bool]($statusOk -and -not ($chk.Hold -and $chk.Connection -and -not $chk.Connection.Ok))
    if ($Prelude -and $s.Connection -and -not $s.Failed) { try { & $Prelude $s } catch { $s.StatusProblem = ('before the batch: {0}' -f $_.Exception.Message) } }
    if ($s.StatusOk -and -not $NoBatch) { $null = Open-SIDataOutSnowBatch -Session $s }
    $s
}

function Open-SIDataOutSnowBatch {
    <# #912: the session's writing row (u_planned_rows is not known yet: data out compares page by page; the end row has it).
       Not written -> the session FAILS (nothing is sent), the reason names the staging status table. #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $s = $Session
    $row = New-SISnowStagingStatusRow -BatchId $s.BatchId -Output ([string]$s.Entry.output) -State writing -Connector $s.Connector -TargetTable $s.Table -SourceRun $s.RunId -Started $s.BatchStarted -SiVersion (Get-SISnowSiVersion) `
            -ContractVersion (Get-SIDataOutContractVersion) -Mode ([string]$s.Mode)
    $w = Write-SISnowStagingStatusRow -Connection $s.Connection -Table $s.StatusTable -Row $row
    if ($w.Ok) { $s.BatchState = 'writing'; Write-SIDataOutBatchRecord -Session $s -State writing; return $true }
    $s.StatusProblem = $w.Error
    if ($s.Held) { return $false }   # held already: nothing is sent either way, the hold stays the reason
    $s.Failed = ('the staging status table could not be written -- {0}. Nothing was sent: no row reaches ServiceNow without its batch marker.' -f $w.Error)
    $false
}

function Close-SIDataOutSnowBatch {
    <#
        #912: the session's end row -- complete (every row of the run's pages accepted), failed (rows not accepted, or a page
        refused) or held (the check held the push, before or while sending). Sets Session.BatchState to what ServiceNow now
        reads ('writing' when the end row could not be written: never imported). No writing row -> nothing.
    #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $s = $Session
    if ($s.BatchState -ne 'writing') { return }
    $nErr = $s.Errors.Count
    $state = if ($s.Held) { 'held' } elseif ($s.Failed -or $nErr -gt 0 -or $s.NotAccepted -gt 0) { 'failed' } else { 'complete' }
    $notSent = [long]([Math]::Max(0, $s.Delta - $s.Sent))
    $reason = switch ($state) {
        'complete' { ('{0} row(s) accepted by {1}' -f $s.Sent, $s.Table) + $(if (Test-SIDataOutSnowNotChecked -Session $s) { '; not checked whether they arrived' } else { '' }) + $(if ($s.ContainsKey('HeldRows') -and [long]$s.HeldRows -gt 0) { ('; {0} row(s) not in this batch -- a value is longer than its column in {1}; they go once the column is wider' -f $s.HeldRows, $s.Table) } else { '' }) }
        'held'     { [string]$s.Reason }
        default    { ('{0} of {1} row(s) accepted by {2}; {3} not accepted -- {4}' -f $s.Sent, $s.Delta, $s.Table, $notSent, $(if ($s.Failed) { $s.Failed } else { (@($s.Errors) | Select-Object -First 3) -join ' | ' })) }
    }
    $row = New-SISnowStagingStatusRow -BatchId $s.BatchId -Output ([string]$s.Entry.output) -State $state -Connector $s.Connector -TargetTable $s.Table -SourceRun $s.RunId -Started $s.BatchStarted `
            -Finished ([datetime]::UtcNow) -Planned ([long]$s.Delta) -Sent ([long]$s.Sent) -Failed $notSent -ImportSets @($s.ImportSets) -Reason $reason -SiVersion (Get-SISnowSiVersion) `
            -ContractVersion (Get-SIDataOutContractVersion) -Mode ([string]$s.Mode) -Counts (Get-SIDataOutWireCounts $s.Counts)   # #1188 the wire: kept open is u_action held
    $w = Write-SISnowStagingStatusRow -Connection $s.Connection -Table $s.StatusTable -Row $row
    $s.EndReason = $reason
    if ($w.Ok) { $s.BatchState = $state; Write-SIDataOutBatchRecord -Session $s -State $state -Reason $reason -Failed $notSent }
    else {
        $s.StatusProblem = ('the end row ({0}) could not be written: {1} -- ServiceNow sees the batch as writing and never imports it' -f $state, $w.Error)
        $s.Errors.Add($s.StatusProblem)
    }
}

function ConvertTo-SIDataOutSnowRows {
    <# PURE. Rows as the Import Set API gets them: an empty value is left out, and so is a column the table does not have (Session.SoftMissing). #>
    param([Parameter(Mandatory)][hashtable]$Session, [AllowEmptyCollection()][object[]]$Rows = @())
    $s = $Session
    # an empty value is left out (the Import Set API cannot tell empty from not sent): the clear marker u_si_cleared says
    # which columns SecurityInsight knows are empty (#914 a)
    $rows = @(foreach ($r in $Rows) {
            $h = [ordered]@{}
            if ($r -is [System.Collections.IDictionary]) { foreach ($k in @($r.Keys)) { if (-not (Test-SIValueEmpty $r[$k])) { $h[[string]$k] = $r[$k] } } }
            else { foreach ($p in $r.PSObject.Properties) { if (-not (Test-SIValueEmpty $p.Value)) { $h[$p.Name] = $p.Value } } }
            $h })
    # a column on by default that the table does not have is not sent (never its value into a column that is not there)
    if ($s.ContainsKey('SoftMissing') -and @($s.SoftMissing).Count) { foreach ($h in $rows) { foreach ($k in @($s.SoftMissing)) { foreach ($hk in @($h.Keys)) { if ([string]$hk -ieq $k) { $h.Remove($hk) } } } } }
    $rows
}

function Compare-SIDataOutSnowRows {
    <#
        PURE. Rows (ConvertTo-SIDataOutSnowRows) against the columns of the session's table: @{ Cmp (Compare-SISnowSendColumns);
        CutOnly = every problem is a value longer than its column }, or $null when the columns were not read.
    #>
    param([Parameter(Mandatory)][hashtable]$Session, [AllowEmptyCollection()][object[]]$Rows = @())
    $s = $Session
    $cols = $null; if ($s.Check -and $s.Check.Columns) { $cols = $s.Check.Columns }
    if (-not $cols -or -not $cols.Read) { return $null }
    $mapState = 'unknown'; if ($s.Check.Mapping) { $mapState = [string]$s.Check.Mapping.State }
    $cmp = Compare-SISnowSendColumns -Header $s.Header -Rows $Rows -Columns @($cols.Columns) -Mapping $mapState -Table $s.Table -Soft $(if ($s.ContainsKey('Soft')) { [string[]]@($s.Soft) } else { [string[]]@() })
    $cut = [bool]($cmp.Hold -and $cmp.PSObject.Properties['Cut'] -and @($cmp.Cut).Count -gt 0 -and
                  @($cmp.Problems).Count -gt 0 -and @(@($cmp.Problems) | Where-Object { [string]$_.Kind -ne 'cut' }).Count -eq 0)
    @{ Cmp = $cmp; CutOnly = $cut }
}

function Get-SIDataOutCutIndex {
    <# PURE. Which of -Rows (indexes) the sending would hold because a value is longer than its column: the same check it makes itself. #>
    param([Parameter(Mandatory)][hashtable]$Session, [AllowEmptyCollection()][object[]]$Rows = @())
    if (-not @($Rows).Count) { return }
    $c = Compare-SIDataOutSnowRows -Session $Session -Rows @(ConvertTo-SIDataOutSnowRows -Session $Session -Rows $Rows)
    if ($c -and $c.CutOnly) { @($c.Cmp.Cut) | ForEach-Object { [int]$_.Index } | Sort-Object -Unique }
}

function Set-SIDataOutRowsHeld {
    <#
        Rows of a page that do not go because a value is longer than its column (-Held: indexes into Page.Rows), in what the run
        knows (W): never told as gone, a new entry that did not go lets its old key wait, and a closing row that did not go
        waits itself. Returns Select-SIDataOutSentPage's answer (the page without them).
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Page, [Parameter(Mandatory)][int[]]$Held)
    $sel = Select-SIDataOutSentPage -Page $Page -Held $Held -NameCol $W.NameCol
    # a held row is never told to the target as gone, and a re-keyed record whose new row is held keeps its old key
    # (its state row stays; the old key gets no gone row while the new row waits)
    foreach ($hk in @($sel.HeldKeys) + @($sel.Replaces)) { if ($hk) { [void]$W.CutHeldKeys.Add([string]$hk) } }
    foreach ($rk in @($sel.Replaces)) { if ($rk) { [void]$W.Replaced.Remove([string]$rk) } }
    # a new entry that did not go: its old key waits. A closing row that did not go: it waits, and goes on the next run
    foreach ($hk in @($sel.HeldKeys)) { if ($hk -and ($W.NewSent.Remove([string]$hk) -or $W.NewClosed.Remove([string]$hk))) { [void]$W.NewWaits.Add([string]$hk) } }
    if ($Page.ContainsKey('MovedClosed')) { $W.MovedWaits = [long]$W.MovedWaits + @($Page.MovedClosed).Count - @($sel.Page.MovedClosed).Count }
    $sel
}

function Send-SIDataOutSnowPage {
    <#
        ONE PAGE of new and changed rows to the Import Set table (the session's): checked against the table's columns first
        (a value that would be cut HOLDS the push from here on -- that check is recorded -- and nothing more is sent); then
        sent. Returns @{ Ok; Held; Reason; Errors; HeldIndex } for the page.
        -HoldCutRows (the data-out writers, owner 2026-11-01): when EVERY problem of the check is a value longer than its
        column, ONLY the rows with such a value are held -- not sent, never cut, never sent with the value left out -- and
        the rest of the page is sent; later pages go on. HeldIndex names the held rows (indexes into -Rows): the caller
        must not record them as sent, so they go again on the next run. The session counts them (HeldRows, CutHeld per
        column) for the run's reason and the check record (Close-SIDataOutSnowSession). A missing column or a mapping by
        label still holds the whole push.
    #>
    param([Parameter(Mandatory)][hashtable]$Session, [AllowEmptyCollection()][object[]]$Rows = @(), [switch]$HoldCutRows)
    $s = $Session
    $rows = @(ConvertTo-SIDataOutSnowRows -Session $s -Rows $Rows)
    $s.Delta += $rows.Count
    if ($rows.Count -eq 0) { return [pscustomobject]@{ Ok = $true; Held = $false; Reason = ''; Errors = @(); HeldIndex = @() } }
    if ($s.Held) { return [pscustomobject]@{ Ok = $false; Held = $true; Reason = $s.Reason; Errors = @(); HeldIndex = @() } }
    $heldIx = @()
    $chkd = Compare-SIDataOutSnowRows -Session $s -Rows $rows
    if ($chkd) {
        $cmp = $chkd.Cmp
        if ($HoldCutRows -and $chkd.CutOnly) {
            # hold ONLY the rows with a value that would be cut; the rest of the page goes on (never cut, never left out)
            if (-not $s.ContainsKey('CutHeld') -or $null -eq $s.CutHeld) { $s.CutHeld = [ordered]@{} }
            if (-not $s.ContainsKey('HeldRows')) { $s.HeldRows = 0L }
            $set = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($c in @($cmp.Cut)) {
                [void]$set.Add([int]$c.Index)
                $col = [string]$c.Column
                if (-not $s.CutHeld.Contains($col)) { $s.CutHeld[$col] = @{ Values = 0L; Longest = 0; Max = [int]$c.Max } }
                $a = $s.CutHeld[$col]; $a.Values++; if ([int]$c.Length -gt $a.Longest) { $a.Longest = [int]$c.Length }; $a.Max = [int]$c.Max
            }
            $heldIx = @($set | Sort-Object)
            $s.HeldRows += [long]$heldIx.Count
            # the held rows are not part of this batch: never planned, never counted as not accepted
            $s.Delta -= [long]$heldIx.Count
            $rows = @(for ($i = 0; $i -lt $rows.Count; $i++) { if (-not $set.Contains($i)) { $rows[$i] } })
            if ($rows.Count -eq 0) { return [pscustomobject]@{ Ok = $true; Held = $false; Reason = ''; Errors = @(); HeldIndex = $heldIx } }
        }
        elseif ($cmp.Hold) {
            # recorded as the run's check (the values that would be cut), as the check before the run would have said it
            $chk = Invoke-SISnowOutputCheck -Output ([string]$s.Entry.output) -Table $s.Table -Connection $s.Connection -ConnectionProblem $s.ConnProblem -Source $s.Source -Header $s.Header -Rows $rows -Soft ([string[]]@($s.Soft))
            if ($s.Store) { $null = Write-SISnowCheck -Store $s.Store -Result $chk -Trigger run -Connector $s.Connector }
            $s.Held = $true
            # the hold alert names this check's problems (Invoke-SIDataOutSnowHoldGuard)
            $s.HoldCheck = $(if ($chk.Hold) { $chk } else { [pscustomobject]@{ Summary = ''; Compare = $cmp } })
            $what =$(if ($s.Sent -gt 0) { 'nothing more was sent ({0} row(s) were sent before)' -f $s.Sent } else { 'nothing was sent' })
            $s.Reason = ('held, {0} -- {1} The rows go on the next run once this is fixed.' -f $what, $(if ($chk.Hold) { $chk.Summary } else { ('{0}: {1}' -f $s.Table, ((@($cmp.Problems) | Select-Object -First 3 | ForEach-Object { $_.Text }) -join '; ')) }))
            return [pscustomobject]@{ Ok = $false; Held = $true; Reason = $s.Reason; Errors = @(); HeldIndex = @() }
        }
    }
    $push = Invoke-SISnowImportSetPush -Connection $s.Connection -Table $s.Table -Rows $rows -NoneShownBefore:([bool]($s.ContainsKey('ReadBackNoneShown') -and $s.ReadBackNoneShown))
    if ($push.Refused) { $s.Failed = [string]$push.Reason; return [pscustomobject]@{ Ok = $false; Held = $false; Reason = [string]$push.Reason; Errors = @(); HeldIndex = $heldIx } }
    $s.Sent += [long]$push.Sent
    if ($s.ContainsKey('ImportSets')) { foreach ($x in @($push.ImportSets)) { if ($x) { $s.ImportSets.Add([string]$x) } } }
    if ($s.ContainsKey('NotAccepted')) { $s.NotAccepted += [long]([Math]::Max(0, $rows.Count - [int]$push.Sent)) }
    foreach ($e in @($push.Errors)) { if ($e) { $s.Errors.Add([string]$e) } }
    if ([string]$push.Reason) { $s.PushReason = [string]$push.Reason }
    # 3.1.78 (a customer, 2026-12-03): the first batch's read-back found the rows EMPTY (the instance maps insertMultiple by
    # column LABEL) -- the push stops and its batch ends failed; it stays stopped until someone changes the table's mapping in
    # ServiceNow, so the session names the stop for the push alert (Get-SIDataOutSnowHoldAlert). The page's earlier rows count.
    if ($push.PSObject.Properties['LandedEmpty'] -and $push.LandedEmpty -and -not ($s.ContainsKey('LandedEmpty') -and $s.LandedEmpty)) {
        $s.LandedEmpty = [pscustomobject]@{ Column = [string]$push.LandedEmpty.Column; ImportSet = [string]$push.LandedEmpty.ImportSet; SentBefore = [long]$s.Sent }
    }
    # accepted and not looked at (no right to read the table): said once per run, unless another page of it could be read back
    if ($push.PSObject.Properties['LandedChecked'] -and $push.LandedChecked) { $s.ReadBackDone = $true }
    elseif ($push.PSObject.Properties['ReadBackUnknown'] -and $push.ReadBackUnknown) { $s.ReadBackUnknown = [string]$push.ReadBackUnknown }
    # a page of which no row showed stays not checked, also when another page could be read back
    if ($push.PSObject.Properties['ReadBackNoneShown'] -and $push.ReadBackNoneShown) { $s.ReadBackNoneShown = [string]$push.ReadBackUnknown }
    # 3.1.79 review: the read-back did not find the row we sent by its key while the batch's other rows landed -- the push stops
    # the same way, and the next run resumes at the same page and reads back the same row: whatever hides it (a business rule or
    # data policy on the import set table, a trimmed key) stops the push EVERY run. Named for the same push alert.
    if ($push.PSObject.Properties['ReadBackNotFound'] -and $push.ReadBackNotFound -and -not ($s.ContainsKey('ReadBackNotFound') -and $s.ReadBackNotFound)) {
        $s.ReadBackNotFound = [pscustomobject]@{ Key = [string]$push.ReadBackNotFound.Key; ImportSet = [string]$push.ReadBackNotFound.ImportSet; SentBefore = [long]$s.Sent
            NoneShown = [bool]($push.ReadBackNotFound.PSObject.Properties['NoneShown'] -and $push.ReadBackNotFound.NoneShown)
            Sees = $(if ($push.ReadBackNotFound.PSObject.Properties['Sees']) { [string]$push.ReadBackNotFound.Sees } else { '' }) }
    }
    [pscustomobject]@{ Ok = $true; Held = $false; Reason = [string]$push.Reason; Errors = @($push.Errors | Where-Object { $_ }); HeldIndex = $heldIx }
}

function Get-SIDataOutCutHeldText {
    <#
        PURE. The reason for rows held because a value is longer than its column (Send-SIDataOutSnowPage -HoldCutRows):
        '<n> row(s) held -- <column> is longer than the column in <table> (up to <x> characters, the column holds <y>);
        widen the column, they go on the next run. <sent> row(s) sent.' -Examples: up to 5 names, said after it.
    #>
    param([long]$Held, [System.Collections.IDictionary]$CutHeld, [string]$Table, [long]$Sent, [AllowEmptyCollection()][string[]]$Examples = @())
    $parts = @(foreach ($k in @($CutHeld.Keys)) { $a = $CutHeld[$k]; '{0} is longer than the column in {1} (up to {2} characters, the column holds {3})' -f $k, $Table, $a.Longest, $a.Max })
    $t = ('{0} row(s) held -- {1}; widen the column, they go on the next run. {2} row(s) sent.' -f $Held, ($parts -join '; '), $Sent)
    $ex = @($Examples | Where-Object { $_ })
    if ($ex.Count) { $t += (' Held: {0}{1}.' -f ((@($ex) | Select-Object -First 5) -join ', '), $(if ($Held -gt 5) { (' (and {0} more)' -f ($Held - [Math]::Min(5, $ex.Count))) } else { '' })) }
    $t
}

function Select-SIDataOutSentPage {
    <#
        PURE. A contract page (Invoke-SIDataOutContractPage / Invoke-SIDataOutContractGonePage) without the rows that were
        held (-Held: indexes into Page.Rows): Rows, State and Changes of the held rows left out, the counts per action
        recounted from what was sent. Page.Gone is kept, without the key of a held row: that row did not go, so its state row stays. Returns @{ Page; HeldKeys;
        HeldNames; Replaces (the u_si_replaces of held rows) }. -NameCol: the column that names a row.
    #>
    param([Parameter(Mandatory)][hashtable]$Page, [AllowEmptyCollection()][int[]]$Held = @(), [string]$NameCol)
    $set = New-Object 'System.Collections.Generic.HashSet[int]'; foreach ($i in @($Held)) { [void]$set.Add([int]$i) }
    $rows = @($Page.Rows); $state = @($Page.State)
    $parallel = ($state.Count -eq $rows.Count)
    $keepRows = New-Object System.Collections.Generic.List[object]; $keepState = New-Object System.Collections.Generic.List[object]
    $hk = New-Object System.Collections.Generic.List[string]; $hn = New-Object System.Collections.Generic.List[string]; $rp = New-Object System.Collections.Generic.List[string]
    $counts = New-SIDataOutActionCounts
    $droppedHeld = 0L
    # #1188 the count of each row as the page counted it (held / kept_open / ...); a page without it: its u_action
    $pk = @(); if ($Page.ContainsKey('RowKinds') -and $null -ne $Page.RowKinds) { $pk = @($Page.RowKinds) }
    $byKind = ($pk.Count -eq $rows.Count)
    $keepKinds = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $r = $rows[$i]
        $kind = $(if ($byKind) { [string]$pk[$i] } elseif ($r.Contains('u_action')) { [string]$r['u_action'] } else { '' })
        if ($set.Contains($i)) {
            if ($kind -eq 'held') { $droppedHeld++ }
            $k = $(if ($parallel -and $state[$i]) { [string]$state[$i]['k'] } else { '' })
            if ($k) { $hk.Add($k) }
            $nm = $(if ($NameCol -and $r.Contains($NameCol)) { [string]$r[$NameCol] } else { '' })
            $hn.Add($(if ($nm -and $k -and $nm -ne $k) { '{0} ({1})' -f $nm, $k } elseif ($nm) { $nm } else { $k }))
            if ($r.Contains('u_si_replaces') -and [string]$r['u_si_replaces']) { $rp.Add([string]$r['u_si_replaces']) }
            continue
        }
        $keepRows.Add($r); if ($parallel) { $keepState.Add($state[$i]) }
        $keepKinds.Add($kind)
        if ($kind) { Add-SIDataOutActionCount -Counts $counts -Action $kind }
    }
    # 'held' also counts the records the contract itself held without a row (a CI not delivered yet): kept as the page said
    if ($Page.Counts -and $Page.Counts.Contains('held')) { $counts['held'] = [long]$Page.Counts['held'] - $droppedHeld }
    $hkSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal); foreach ($k in $hk) { [void]$hkSet.Add($k) }
    $p2 = @{}; foreach ($k in @($Page.Keys)) { $p2[$k] = $Page[$k] }
    $p2.Rows = $keepRows.ToArray()
    $p2.RowKinds = $keepKinds.ToArray()
    $p2.State = $(if ($parallel) { $keepState.ToArray() } else { @($state | Where-Object { $_ -and -not $hkSet.Contains([string]$_['k']) }) })
    $p2.Changes = @(@($Page.Changes) | Where-Object { $_ -and -not $hkSet.Contains([string]$_.ObjectKey) })
    $p2.Counts = $counts
    foreach ($gn in 'Gone', 'MovedClosed', 'MovedEnds') { if ($p2.ContainsKey($gn)) { $p2[$gn] = @(@($p2[$gn]) | Where-Object { $_ -and -not $hkSet.Contains([string]$_) }) } }
    @{ Page = $p2; HeldKeys = $hk.ToArray(); HeldNames = $hn.ToArray(); Replaces = $rp.ToArray() }
}

function Test-SIDataOutSnowNotChecked {
    <#
        PURE. ServiceNow accepted the rows of this session, and nobody could look whether they arrived (the account may not read
        the table, or sees nothing there). The rows stand, but the sending is no proof: nothing that was sent before is
        forgotten on it (its state rows stay) and it ends no alarm of the push.
    #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $s = $Session
    if ($s.ContainsKey('ReadBackNoneShown') -and $s.ReadBackNoneShown) { return $true }
    [bool]($s.ContainsKey('ReadBackUnknown') -and $s.ReadBackUnknown -and -not ($s.ContainsKey('ReadBackDone') -and $s.ReadBackDone))
}

function Test-SIDataOutSnowStopped {
    <#
        #1043 PURE. Is the session's push over for this run? Failed (a page refused, or the batch could not start), held (by
        the check, before or while sending), or a page whose rows were not accepted (its batch ends failed and is never
        imported). Then no further page is read, built or sent -- live 2026-11-01 a refused push read and built every one of
        715,093 findings while nothing more could be sent. Unavailable (no Pro) is not stopped: its rows are only counted.
    #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $s = $Session
    if ($s.Unavailable) { return $false }
    [bool]($s.Failed -or $s.Held -or ($null -ne $s.Errors -and $s.Errors.Count -gt 0) -or ($s.ContainsKey('NotAccepted') -and [long]$s.NotAccepted -gt 0))
}

function Write-SIDataOutSnowStop {
    <# #1043 The stop, said ONCE and AT ONCE with its reason (not only at the close). Returns $true when the push is stopped. #>
    param([Parameter(Mandatory)][hashtable]$Session, [scriptblock]$Log, [string]$Label = '', [long]$Pages = 0)
    $s = $Session
    if (-not (Test-SIDataOutSnowStopped -Session $s)) { return $false }
    if ($s.ContainsKey('StopSaid') -and $s.StopSaid) { return $true }
    $s.StopSaid = $true
    $why = $(if ($s.Held) { [string]$s.Reason } elseif ($s.Failed) { [string]$s.Failed } else { 'rows not accepted: ' + ((@($s.Errors) | Select-Object -First 3) -join ' | ') })
    $end = $(if ($s.Held) { 'held' } else { 'failed' })
    $before = $(if ([long]$s.Sent -gt 0) { '{0} row(s) were sent before' -f $s.Sent } else { 'nothing was sent' })
    if ($Log) { & $Log 'WARN' ('{0}: the push STOPPED after {1} page(s) -- {2} No further page is read or sent this run ({3}); the batch ends {4}, nothing more is recorded as sent, and the rows go on the next run.' -f $Label, $Pages, ($why.TrimEnd('.') + '.'), $before, $end) }
    $true
}

function Close-SIDataOutSnowSession {
    <# The destination's answer for the whole run (Invoke-SIDataOutDestination's shape): @{ Ok; Held; Reason; Errors; Target }. #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $s = $Session
    # #912 the end row first: what ServiceNow reads for this batch (complete | failed | held)
    Close-SIDataOutSnowBatch -Session $s
    # rows held because a value is longer than its column (Send-SIDataOutSnowPage -HoldCutRows): the rest was sent; the
    # held rows are counted and named, and the check is recorded once for the run (the status page, data health, the mail)
    $heldRows = $(if ($s.ContainsKey('HeldRows')) { [long]$s.HeldRows } else { 0L })
    $cutText = ''
    if ($heldRows -gt 0) {
        $cutText = Get-SIDataOutCutHeldText -Held $heldRows -CutHeld $s.CutHeld -Table ([string]$s.Table) -Sent ([long]$s.Sent) -Examples ([string[]]@($(if ($s.ContainsKey('CutHeldNames') -and $s.CutHeldNames) { $s.CutHeldNames.ToArray() })))
        if ($s.Store -and -not $s.Held) {
            $probs = @(foreach ($k in @($s.CutHeld.Keys)) { $a = $s.CutHeld[$k]; [pscustomobject]@{ Column = [string]$k; Kind = 'cut'; Text = ('{0} value(s) of {1} are longer than the column (up to {2} characters, the column holds {3}): their rows are held, the rest is sent' -f $a.Values, $k, $a.Longest, $a.Max) } })
            $c0 = $s.Check
            $chk = [pscustomobject]@{ Output = [string]$s.Entry.output; Table = [string]$s.Table; Source = [string]$s.Source; Outcome = 'failed'; Hold = $true; Summary = ('{0}: {1}' -f $s.Table, $cutText)
                Connection = $(if ($c0) { $c0.Connection }); Columns = $(if ($c0) { $c0.Columns }); Mapping = $(if ($c0) { $c0.Mapping })
                Compare = [pscustomobject]@{ Hold = $true; Problems = $probs; Warnings = @() }; StatusTable = $(if ($c0 -and $c0.PSObject.Properties['StatusTable']) { $c0.StatusTable }) }
            $null = Write-SISnowCheck -Store $s.Store -Result $chk -Trigger run -Connector $s.Connector
        }
    }
    if ($s.Failed -and -not $s.Unavailable) { return [pscustomobject]@{ Ok = $false; Reason = $s.Failed; Errors = $s.Errors.ToArray(); Target = $s.Table; HeldRows = $heldRows; HeldReason = $cutText } }
    if ($s.Unavailable) {
        if ($s.Delta -eq 0) { return [pscustomobject]@{ Ok = $true; Reason = 'nothing new or changed to send'; Errors = @(); Target = $s.Table } }
        return [pscustomobject]@{ Ok = $false; Reason = 'the ServiceNow hand-off is part of SecurityInsight Pro'; Errors = @(); Target = $s.Table }
    }
    # #1043 a push stopped at once (held before its first page) read no rows: it is HELD, never "nothing to send";
    # #1042 a push whose every row was held for a value too long for its column is held in part, never "nothing to send"
    if ($s.Delta -eq 0 -and $heldRows -eq 0 -and -not ($s.ContainsKey('StopSaid') -and $s.StopSaid)) {
        $why = 'nothing new or changed to send'; if ($s.Check -and $s.Check.Outcome -ne 'ok') { $why += ('; the ServiceNow check says: {0}' -f $s.Check.Summary) }
        return [pscustomobject]@{ Ok = $true; Reason = $why; Errors = @(); Target = $s.Table }
    }
    if ($s.Held) { return [pscustomobject]@{ Ok = $false; Held = $true; Reason = $s.Reason; Errors = $s.Errors.ToArray(); Target = $s.Table; HeldRows = $heldRows; HeldReason = $cutText } }
    [pscustomobject]@{ Ok = $true; Reason = $s.PushReason; Errors = $s.Errors.ToArray(); Target = $s.Table; HeldRows = $heldRows; HeldReason = $cutText }
}

# =====================================================================================================================
#  #914 THE CONTRACT WRITER: every run sends the FULL current scoped state of a ServiceNow output, every row with its
#  u_action, as ONE batch (docs/DESIGN.md "One trusted contract for every data-out target")
# =====================================================================================================================

function Write-SIDataOutBatchRecord {
    <# The SecurityInsight-side record of the session's batch (cfg.DataOutBatch). Never throws: a failure is said on the session. #>
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)][ValidateSet('writing', 'complete', 'failed', 'held')][string]$State, [string]$Reason = '', [long]$Failed = 0)
    $s = $Session
    if (-not $s.Store -or -not $s.Store.Invoke) { return }
    try {
        $p = New-SIDataOutBatchParams -BatchId ([string]$s.BatchId) -OutputId ([string]$s.Entry.output) -RunId ([string]$s.RunId) -State $State -Mode ([string]$s.Mode) -Connector ([string]$s.Connector) `
            -TargetTable ([string]$s.Table) -RequestToken ([string]$s.RequestToken) -Counts $s.Counts -Planned ([long]$s.Delta) -Sent ([long]$s.Sent) -Failed $Failed -ImportSets @($s.ImportSets) -Reason $Reason
        [void](& $s.Store.Invoke (Get-SIDataOutBatchWriteSql) $p 'nonquery')
    } catch { $s.StatusProblem = ('the batch record (cfg.DataOutBatch) could not be written: {0}' -f $_.Exception.Message) }
}

function Get-SIDataOutContractStateSql {
    <# #914: what an output last sent for ONE PAGE of keys (@KeyList, a JSON array -- never a parameter named 'keys': a hashtable's .Keys would then return that value): the hash AND the row with its meta, always. #>
    @'
IF OBJECT_ID('cfg.DataOutItem') IS NOT NULL
SELECT d.ItemKey, d.RowHash, d.RowJson
FROM OPENJSON(@KeyList) WITH (k nvarchar(380) '$') AS p
JOIN cfg.DataOutItem AS d ON d.OutputId = @OutputId AND d.ItemKey = p.k;
'@
}

function Read-SIDataOutContractState {
    <# The state rows of -Keys for -OutputId (key -> @{ Hash; Json }); in chunks of 2,000. No store = none. #>
    param($Store, [Parameter(Mandatory)][string]$OutputId, [AllowEmptyCollection()][string[]]$Keys = @())
    $out = @{}
    if (-not $Store -or -not $Store.Invoke) { return $out }
    # #1047 one pass with a set (Select-Object -Unique compares every key with every key kept so far: 0.75 s a page);
    # the first of each key, in order, as before
    $seenK = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $ks = @(foreach ($k0 in @($Keys)) { if ($k0 -and $seenK.Add([string]$k0)) { [string]$k0 } })
    for ($i = 0; $i -lt $ks.Count; $i += 2000) {
        $part = @($ks[$i..([Math]::Min($i + 2000, $ks.Count) - 1)])
        $a = & $Store.Invoke (Get-SIDataOutContractStateSql) @{ OutputId = $OutputId; KeyList = (ConvertTo-Json -InputObject @($part) -Compress) } 'reader'
        foreach ($r in @($a)) {
            if (-not ($r -is [System.Collections.IDictionary])) { continue }
            $out[[string]$r['ItemKey']] = [pscustomobject]@{ Hash = [string]$r['RowHash']; Json = $(if ($null -eq $r['RowJson'] -or $r['RowJson'] -is [System.DBNull]) { '' } else { [string]$r['RowJson'] }) }
        }
    }
    $out
}

function Stop-SIDataOutStaleBatches {
    <#
        #914 (c) A BATCH THAT NEVER ENDS: at the start of a sync, every batch of the same output that is still 'writing'
        (cfg.DataOutBatch) is ended 'failed' with the reason -- a failed row in the staging status table, the record ended,
        and the rows its run recorded as sent marked to go again. Never two open batches per output. Returns how many.
    #>
    param([Parameter(Mandatory)][hashtable]$Session, [scriptblock]$Log)
    $s = $Session
    if (-not $s.Store -or -not $s.Store.Invoke) { return 0 }
    $open = @(@(& $s.Store.Invoke (Get-SIDataOutOpenBatchSql) @{ OutputId = [string]$s.Entry.output; BatchId = [string]$s.BatchId } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] })   # (one list: unrolled first, #1729)
    $n = 0
    foreach ($b in $open) {
        $why = ('a later sync ({0}) started while this batch was still writing -- it never ended, so it is ended as failed and its rows go again' -f $s.RunId)
        if ($s.StatusTable -and $s.Connection) {
            $mode = [string]$b['Mode']; if ($mode -notin (Get-SIDataOutContractModes)) { $mode = 'live' }
            $row = New-SISnowStagingStatusRow -BatchId ([string]$b['BatchId']) -Output ([string]$s.Entry.output) -State failed -Connector $s.Connector -TargetTable ([string]$b['TargetTable']) `
                -SourceRun ([string]$b['RunId']) -Started $b['StartedAt'] -Finished ([datetime]::UtcNow) -Reason $why -SiVersion (Get-SISnowSiVersion) -ContractVersion (Get-SIDataOutContractVersion) -Mode $mode
            $w = Write-SISnowStagingStatusRow -Connection $s.Connection -Table $s.StatusTable -Row $row
            if (-not $w.Ok -and $Log) { & $Log 'WARN' ('{0}: the failed row of the stale batch {1} could not be written -- {2}' -f $s.Entry.label, $b['BatchId'], $w.Error) }
        }
        [void](& $s.Store.Invoke (Get-SIDataOutEndStaleBatchSql) @{ BatchId = [string]$b['BatchId']; Reason = $why } 'nonquery')
        $null = Reset-SIDataOutRunState -Store $s.Store -OutputId ([string]$s.Entry.output) -RunId ([string]$b['RunId'])
        if ($Log) { & $Log 'WARN' ('{0}: the batch {1} never ended -- ended as failed; its rows go again in this batch' -f $s.Entry.label, $b['BatchId']) }
        $n++
    }
    $n
}

function Read-SIDataOutBatchFeedback {
    <#
        #914 (b) THE IMPORT RESULT, READ BACK: the newest complete batch of the output whose result is not read yet (or was
        pending) -- ServiceNow's own counts per import state for the batch's import sets (Read-SISnowImportFeedback), recorded
        in cfg.DataOutBatch and as a 'feedback' row in the staging status table. Returns @{ BatchId; Counts; Errors; Note }
        or $null. Errors > 0 become the output's issue (Get-SIDataOutIssues -> the run's failure path).
    #>
    param([Parameter(Mandatory)][hashtable]$Session, [scriptblock]$Log)
    $s = $Session
    if (-not $s.Store -or -not $s.Store.Invoke -or -not $s.Connection) { return $null }
    # the store answers its rows as ONE list (#1729): unrolled first, else no batch is ever due and what ServiceNow refused is never told
    $due = @(@(& $s.Store.Invoke (Get-SIDataOutFeedbackDueSql) @{ OutputId = [string]$s.Entry.output; BatchId = [string]$s.BatchId } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }) | Select-Object -First 1
    if (-not $due) { return $null }
    $bid = [string]$due['BatchId']
    $ids = [string[]]@(([string]$due['ImportSetIds']) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^\(\+' })
    $fb = Read-SISnowImportFeedback -Connection $s.Connection -ImportSets $ids
    if (-not $fb.Ok) {
        if ($Log) { & $Log 'WARN' ('{0}: the import result of batch {1} could not be read back -- {2}' -f $s.Entry.label, $bid, $fb.Note) }
        return [pscustomobject]@{ BatchId = $bid; Counts = $null; Errors = 0; Note = [string]$fb.Note }
    }
    $c = $fb.Counts
    [void](& $s.Store.Invoke (Get-SIDataOutFeedbackWriteSql) @{ BatchId = $bid; Inserted = $c.Inserted; Updated = $c.Updated; Ignored = $c.Ignored; Skipped = $c.Skipped; Errors = $c.Errors; Pending = $c.Pending; Note = '' } 'nonquery')
    if ($s.StatusTable) {
        $row = New-SISnowStagingStatusRow -BatchId $bid -Output ([string]$s.Entry.output) -State feedback -Connector $s.Connector -TargetTable $s.Table -SourceRun $s.RunId -Started ([datetime]::UtcNow) `
            -SiVersion (Get-SISnowSiVersion) -ContractVersion (Get-SIDataOutContractVersion) -Feedback $c `
            -Reason ('your import of batch {0}: {1} inserted, {2} updated, {3} ignored, {4} skipped, {5} error(s), {6} pending' -f $bid, $c.Inserted, $c.Updated, $c.Ignored, $c.Skipped, $c.Errors, $c.Pending)
        $w = Write-SISnowStagingStatusRow -Connection $s.Connection -Table $s.StatusTable -Row $row
        if (-not $w.Ok -and $Log) { & $Log 'WARN' ('{0}: the feedback row of batch {1} could not be written -- {2}' -f $s.Entry.label, $bid, $w.Error) }
    }
    if ($Log) { & $Log $(if ($c.Errors -gt 0) { 'WARN' } else { 'INFO' }) ('{0}: your import of batch {1} -- {2} inserted, {3} updated, {4} ignored, {5} skipped, {6} error(s), {7} pending' -f $s.Entry.label, $bid, $c.Inserted, $c.Updated, $c.Ignored, $c.Skipped, $c.Errors, $c.Pending) }
    [pscustomobject]@{ BatchId = $bid; Counts = $c; Errors = [long]$c.Errors; Note = '' }
}

function ConvertTo-SIDataOutOrderedRow {
    <# PURE. A mapped row (object or dictionary) -> an ordered dictionary, column order kept. #>
    param($Row)
    $h = [ordered]@{}
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in @($Row.Keys)) { $h[[string]$k] = $Row[$k] } }
    elseif ($null -ne $Row) { foreach ($p in $Row.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    $h
}

function ConvertTo-SIDataOutContractRow {
    <#
        PURE. ONE ITEM AS THE CONTRACT SENDS IT, for a reader that shows the push without sending (the ServiceNow test pack):
        the output map (Invoke-SIOutputMap), one date format, and the envelope for -Action. The writer's own pages go through
        Invoke-SIDataOutContractPage; this is the same mapping and envelope for one item.
    #>
    param([Parameter(Mandatory)][string]$Output, [Parameter(Mandatory)]$Map, [Parameter(Mandatory)]$Item, $ValueMaps, [hashtable]$Context = @{},
          [Parameter(Mandatory)][string]$Action, [string]$BatchId = '', [string]$Reason = '')
    $row = ConvertTo-SIDataOutOrderedRow @(Invoke-SIOutputMap -Map $Map -Items @($Item) -ValueMaps $ValueMaps -Context $Context)[0]
    foreach ($dk in @($row.Keys)) { $row[$dk] = ConvertTo-SIDataOutWireValue $row[$dk] }
    # a CI row that is not active says its state in words, as the push does (Invoke-SIDataOutContractPage)
    $lifeReason = ''
    if (-not $Reason -and $Output -eq 'servicenow-ci' -and $Action -ne 'held' -and $Action -ne 'out_of_scope') { $lifeReason = Get-SIDataOutCiStateReason -Item $Item; $Reason = $lifeReason }
    $null = Set-SIDataOutEnvelope -Row $row -Output $Output -Action $Action -BatchId $BatchId -Reason $Reason
    if ($lifeReason -and $row.Contains('u_row_hash')) { $row['u_row_hash'] = Add-SIDataOutReasonToHash -Hash ([string]$row['u_row_hash']) -Reason $lifeReason }
    $row
}
function Get-SIDataOutContractCiDelivered {
    <#
        #914 (g) Which of -CiKeys the CI output (servicenow-ci) delivered in a complete batch -- this one or an earlier one:
        a state row that is delivered, or that keeps a delivered base. Returns a set (case as stored).
    #>
    param($Store, [AllowEmptyCollection()][string[]]$CiKeys = @())
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $st = Read-SIDataOutContractState -Store $Store -OutputId 'servicenow-ci' -Keys $CiKeys
    foreach ($k in $st.Keys) { $m = Get-SIDataOutStateMeta -Prev $st[$k] -Grain 'ci'; if ($m.Delivered -or $m.Base -ne 'none') { [void]$set.Add([string]$k) } }
    , $set
}

function Invoke-SIDataOutContractPage {
    <#
        #914 ONE PAGE of a contract output: every item of the page (the map's filter first) gets its row and its u_action
        (Get-SIDataOutContractAction against what the target last received in a complete batch), the scope applied (an item
        out of scope gets one out_of_scope row), a vulnerable item whose CI is not delivered held, the re-key named.
        Returns @{ Rows (ordered dictionaries, in page order); State ([{ k; h; r }]); Changes; Counts; Unchanged } or $null.
        -NoState: a test batch -- nothing recorded.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [AllowEmptyCollection()][object[]]$Items = @(), [AllowEmptyCollection()][string[]]$Frozen = @(), [switch]$NoState)
    # #1043 the time of each part of the build (in memory; a handful of watches per page, never per row)
    $pp = $(if ($W.ContainsKey('Progress')) { $W.Progress } else { $null }); $pw = [Diagnostics.Stopwatch]::StartNew()
    if (-not $NoState -and @($Frozen | Where-Object { $_ }).Count) { $null = Add-SIDataOutKeys -Set $W.FrozenSet -Keys ([string[]]@($Frozen)) }
    $out = [string]$W.OutputId
    $grain = [string]$W.Grain
    $kept = @(@($Items) | Where-Object { $null -ne $_ -and (Test-SIOutputFilter -Item $_ -Filter $W.Map.filter) })
    if ($kept.Count -eq 0) { return $null }
    if ($grain -eq 'ci_finding') { foreach ($it in $kept) { if (-not [string](Get-SIItemValue $it 'item_key')) { Set-SIDataOutValue $it 'item_key' (Get-SIDataOutItemKeyFull -Grain 'ci_finding' -Item $it) } } }
    # A closed finding of a replaced CI that is still open under another id on the way is not solved: it is no item of its own,
    # the pass over what was sent before (Invoke-SIDataOutContractGonePage) decides on it like on one that is not in the run.
    # Closed everywhere: it goes as an ordinary closed one, with its own reason. A finding that is open in this run under
    # another id on the way is open, whatever our own record of it says
    if ($grain -eq 'ci_finding' -and -not $NoState -and $W['Moved']) {
        foreach ($it in $kept) { $c1 = [string](Get-SIItemValue $it 'si_ci_id'); if ($c1 -and $W.MovedTo.Contains($c1) -and [string](Get-SIItemValue $it 'si_finding_state') -ne 'closed') { [void]$W.NewOpen.Add($c1 + '|' + [string](Get-SIItemValue $it 'si_finding_key')) } }
        $old = @(for ($i = 0; $i -lt $kept.Count; $i++) {
            $c0 = [string](Get-SIItemValue $kept[$i] 'si_ci_id')
            if ($c0 -and $W.Moved.ContainsKey($c0) -and [string](Get-SIItemValue $kept[$i] 'si_finding_state') -eq 'closed') { @{ Nr = $i; Old = $c0; Finding = [string](Get-SIItemValue $kept[$i] 'si_finding_key') } }
        })
        if ($old.Count) {
            $la = Read-SIDataOutReplacedLedger -W $W -Ask $old
            $later = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($o in $old) { if (-not $la.Read -or $la.Open[[int]$o['Nr']] -or @($W.MovedPath[[string]$o['Old']] | Where-Object { $_ -and $_ -ne $o['Old'] -and $W.NewOpen.Contains([string]$_ + '|' + [string]$o['Finding']) }).Count) { [void]$later.Add([int]$o['Nr']) } }
            if ($later.Count) { $kept = @(for ($i = 0; $i -lt $kept.Count; $i++) { if (-not $later.Contains($i)) { $kept[$i] } }) }
            if ($kept.Count -eq 0) { return $null }
        }
    }
    $keys = @(foreach ($it in $kept) { Get-SIDataOutItemKey -Grain $grain -Item $it })
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'key' -Watch $pw }
    # an item already seen on an earlier page keeps that page's row
    $take = @(0..($kept.Count - 1))
    if (-not $NoState) {
        $added = Add-SIDataOutKeys -Set $W.Seen -Keys ([string[]]$keys)
        $take = @(foreach ($t0 in $take) { if ($added.Contains([string]$keys[$t0])) { $t0 } })
    }
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'seen' -Watch $pw }
    if ($take.Count -eq 0) { return $null }
    $items2 = @(foreach ($i in $take) { $kept[$i] }); $keys2 = [string[]]@(foreach ($i in $take) { $keys[$i] })
    $prev = Read-SIDataOutContractState -Store $W.Store -OutputId $out -Keys $keys2
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'state' -Watch $pw }
    # (f) re-keying: the previous key of each CI on the page (sidata.AssetIdHistory, the data database)
    $ciOf = @(foreach ($it in $items2) { [string](Get-SIItemValue $it 'si_ci_id') })
    $repl = @{}
    if ($W.DataInvoke) {
        try {
            $ck = @($ciOf | Where-Object { $_ } | Select-Object -Unique)
            if ($ck.Count) { $repl = ConvertTo-SIDataOutReplacesMap -Rows @(@(& $W.DataInvoke (Get-SIDataOutReplacesSql) @{ KeyList = (ConvertTo-Json -InputObject @($ck) -Compress) } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }) }
        } catch { if (-not $W.ReplacesWarned) { $W.ReplacesWarned = $true; & $W.Log 'WARN' ('{0}: the re-keyed CIs could not be read ({1}) -- no u_si_replaces this run' -f $W.Label, $_.Exception.Message) } }
    }
    $oldKeys = @{}
    for ($i = 0; $i -lt $items2.Count; $i++) {
        $c = $ciOf[$i]; if (-not $c -or -not $repl.ContainsKey($c)) { continue }
        $ok = $(if ($grain -eq 'ci') { [string]$repl[$c] } else { Get-SIDataOutItemKey -Grain 'ci_finding' -Item ([pscustomobject]@{ si_ci_id = [string]$repl[$c]; si_finding_key = [string](Get-SIItemValue $items2[$i] 'si_finding_key') }) })
        $oldKeys[$keys2[$i]] = $ok
    }
    $oldState = @{}; if ($oldKeys.Count) { $oldState = Read-SIDataOutContractState -Store $W.Store -OutputId $out -Keys ([string[]]@($oldKeys.Values)) }
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'rekey' -Watch $pw }
    # (g) the CIs of the vulnerable items, delivered in a complete batch (only when the CI output is switched on)
    $ciOk = $null
    if ($grain -eq 'ci_finding' -and $W.CiCheck) { $ciOk = Get-SIDataOutContractCiDelivered -Store $W.Store -CiKeys ([string[]]@($ciOf | Where-Object { $_ } | Select-Object -Unique)) }
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'ci-check' -Watch $pw }
    $rows = New-Object System.Collections.Generic.List[object]
    $kinds = New-Object System.Collections.Generic.List[string]   # #1188 the count of each row (parallel to $rows)
    $state = New-Object System.Collections.Generic.List[object]
    $chs = New-Object System.Collections.Generic.List[object]
    $counts = New-SIDataOutActionCounts
    $unchanged = 0
    $at = [datetime]::UtcNow
    # #1047 WHAT EACH ITEM IS first (its scope, its CI, its class, its action), THEN the map -- only for the items that get a
    # mapped row. Measured on one page of the pilot's shape (5,000 findings, 2.8 KB documents, ~9 % in scope): mapping EVERY
    # item was 11.3 of the page's 21.5 s; an item out of scope that the target never had gets no row, so it is not mapped.
    # The rows, their order and their values are unchanged (the map is per item: Invoke-SIOutputMap keeps nothing between
    # items). An item sent before and now out of scope still gets its out_of_scope row: the decision reads its state row
    # first, exactly as before; the gone pass is untouched (every item still counts as seen).
    $dm = New-Object 'object[]' $items2.Count; $needMap = New-Object System.Collections.Generic.List[int]
    for ($i = 0; $i -lt $items2.Count; $i++) {
        $it = $items2[$i]; $k = $keys2[$i]
        $meta = Get-SIDataOutStateMeta -Prev $prev[$k] -Grain $grain
        $reason = ''
        $now = ''
        if (-not (Test-SIDataOutInScope -Grain $grain -Item $it -Scope $W.Scope)) { $now = 'out_of_scope' }
        # #1055 a vulnerable item whose CI the CI output's scope leaves out is out of scope too -- one out_of_scope row over
        # a sent record (closed as 'Out of scope', never as fixed), never held "CI not delivered" for a CI that is never sent
        elseif ($grain -eq 'ci_finding' -and $ciOf[$i] -and $W.ContainsKey('CiScope') -and $null -ne $W.CiScope -and -not (Test-SIDataOutCiOfItemInScope -Item $it -CiScope $W.CiScope)) {
            $now = 'out_of_scope'; $reason = ('its CI ({0}) is outside the CI output''s scope ({1}) -- closed as out of scope, not as fixed' -f $ciOf[$i], (Get-SIOutputScopeText $W.CiScope))
        }
        elseif ($grain -eq 'ci_finding' -and -not $ciOf[$i]) { $now = 'held'; $reason = 'the finding has no CI key -- it is held, never sent without its CI'; if (-not $NoState) { $W['NoAsset'] = 1L + [long]$W['NoAsset'] } }
        elseif ($null -ne $ciOk -and -not $ciOk.Contains($ciOf[$i])) { $now = 'held'; $reason = ('its CI ({0}) is not delivered in a complete batch yet -- the item is held, never sent without its CI' -f $ciOf[$i]) }
        else { $now = Get-SIDataOutRecordClass -Grain $grain -Item $it }
        # which CIs were replaced is not known in this run: a closed finding can be open under another id, so it is not closed on it.
        # Held, and it goes on the next run that can read it (one the target has closed already, with its own reason, goes as always)
        $isDone = ($grain -eq 'ci_finding' -and -not $NoState -and $meta.Arrived -and (Get-SIDataOutRecordClass -Grain $grain -Item $it) -eq 'closed')
        if ($isDone) { $now = 'closed'; $reason = '' }
        if (-not $isDone -and $now -eq 'closed' -and $grain -eq 'ci_finding' -and -not $NoState -and $W['ReplacedUnread'] -and ($meta.Base -ne 'closed' -or [string]$meta.Cells['u_close_reason'] -eq $script:SIDataOutReplacedCloseReason)) {
            $now = 'held'; $reason = 'it could not be read which entries were replaced by another -- the target keeps what it has, and it is closed on the next run that can read it'
            $W.UnreadWaits = [long]$W['UnreadWaits'] + 1
        }
        $dec = Get-SIDataOutContractAction -Now $now -Base $meta.Base -Resync:([bool]$W.Resync)
        # closed there because another entry replaced it, and it arrived: that is its last word. Solved under the new id, only that
        # one is told -- else the target counts one fix twice
        if ($isDone) { $dec = [pscustomobject]@{ Action = ''; Send = $false; Class = 'closed' } }
        $dm[$i] = @{ Meta = $meta; Now = $now; Reason = $reason; Dec = $dec }
        if ($dec.Send -and -not ($now -eq 'held' -and $meta.Cells.Count)) { $needMap.Add($i) }
    }
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'decide' -Watch $pw }
    $mapped = New-Object 'object[]' $items2.Count
    if ($needMap.Count) {
        $mm = @(Invoke-SIOutputMap -Map $W.Map -Items @(foreach ($i in $needMap) { $items2[$i] }) -ValueMaps $W.ValueMaps -Context $W.Ctx)
        if ($mm.Count -ne $needMap.Count) { throw 'the mapped rows do not line up with the items' }
        for ($j = 0; $j -lt $needMap.Count; $j++) { $mapped[$needMap[$j]] = $mm[$j] }
    }
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'map' -Watch $pw }
    # a CI with a finding of its own in this run that is not closed is in use, whatever the id history says; known for the
    # pages read so far and this one, before a row of it names an old key as replaced
    $oldSeen = $null
    if ($W['MovedTo'] -and -not $NoState) {
        for ($i = 0; $i -lt $items2.Count; $i++) { if ($W.Moved.ContainsKey($ciOf[$i]) -and [string](Get-SIItemValue $items2[$i] 'si_finding_state') -ne 'closed') { [void]$W.OldInUse.Add($ciOf[$i]) } }
        if ($oldKeys.Count) { $oldSeen = Find-SIDataOutKeys -Set $W.Seen -Keys ([string[]]@($oldKeys.Values)) }
    }
    for ($i = 0; $i -lt $items2.Count; $i++) {
        $it = $items2[$i]; $k = $keys2[$i]
        $meta = $dm[$i].Meta; $now = $dm[$i].Now; $reason = $dm[$i].Reason; $dec = $dm[$i].Dec
        # what this run does with an entry that takes the place of another one: its old key follows it (the gone pass)
        if ($W['MovedTo'] -and $W.MovedTo.Contains($ciOf[$i])) {
            if ($now -eq 'out_of_scope') { [void]$W.NewOut.Add($k) }
            elseif (-not $dec.Send) { [void]$W.NewWaits.Add($k) }
            elseif ($dec.Action -eq 'close') { [void]$W.NewClosed.Add($k) }
            elseif ($dec.Action -ne 'held') { [void]$W.NewSent.Add($k) }
        }
        if (-not $dec.Send) {
            if ($now -eq 'held') { Add-SIDataOutActionCount -Counts $counts -Action held }
            continue
        }
        $row = $(if ($now -eq 'held' -and $meta.Cells.Count) { ConvertTo-SIDataOutOrderedRow $meta.Cells } else { ConvertTo-SIDataOutOrderedRow $mapped[$i] })
        # one date format for every column (UTC yyyy-MM-dd HH:mm:ss)
        foreach ($dk in @($row.Keys)) { $row[$dk] = ConvertTo-SIDataOutWireValue $row[$dk] }
        if ($dec.Action -eq 'held' -and $now -eq 'counting') {
            $ar = [string](Get-SIItemValue $it 'absent_runs')
            $reason = ('absent {0} complete run(s) -- SecurityInsight closes a finding only after enough complete runs without it' -f $ar)
        }
        # A CI ROW SAYS ITS STATE IN WORDS (owner 2026-11-05): every CI row that is not active carries its lifecycle reason
        # (merged into <id> (<name>) / not seen since <date> / deleted in <source> / every linked object gone / ...) in
        # u_si_reason, and the reason is part of the row's hash -- a retired CI first sent without one goes once more
        $lifeReason = ''
        if ($grain -eq 'ci' -and -not $reason -and $now -in 'live', 'closed') { $lifeReason = Get-SIDataOutCiStateReason -Item $it; $reason = $lifeReason }
        $rp = ''
        if ($oldKeys.ContainsKey($k)) {
            $om = Get-SIDataOutStateMeta -Prev $oldState[$oldKeys[$k]] -Grain $grain
            # a finding: the run-wide id history decides (W.Moved), the same one that closes the old key -- so a row never names
            # as replaced what is in use again, was split, or went to another CI. Not readable: nothing is named, the old key waits
            $named = $true
            if ($grain -eq 'ci_finding' -and -not $NoState -and $W.ContainsKey('Moved')) {
                $named = [bool]($W['Moved'] -and $W.Moved.ContainsKey([string]$repl[$ciOf[$i]]) -and $W.Moved[[string]$repl[$ciOf[$i]]] -ieq $ciOf[$i] -and
                               -not $W.OldInUse.Contains([string]$repl[$ciOf[$i]]) -and -not ($null -ne $oldSeen -and $oldSeen.Contains([string]$oldKeys[$k])))
                if (-not $named -and $W['ReplacedUnread']) { [void]$W.Replaced.Add([string]$oldKeys[$k]) }
            }
            if ($named -and $om.Present -and $om.Class -ne 'gone' -and -not ($grain -eq 'ci_finding' -and $om.Arrived)) {
                $rp = [string]$oldKeys[$k]; [void]$W.Replaced.Add($rp)
                if ($W.ContainsKey('ReplacedBy') -and $null -ne $W.ReplacedBy) { $W.ReplacedBy[$rp] = [string]$k }
            }
        }
        $null = Set-SIDataOutEnvelope -Row $row -Output $out -Action $dec.Action -BatchId ([string]$W.BatchId) -Reason $reason -Replaces $rp
        if (-not [string]$row['u_row_hash']) { $row['u_row_hash'] = Get-SIDataOutRowHashText -Row $row }
        if ($lifeReason) { $row['u_row_hash'] = Add-SIDataOutReasonToHash -Hash ([string]$row['u_row_hash']) -Reason $lifeReason }
        $rows.Add($row)
        # #1188 a row sent 'held' because the finding is not in this run (absence counted) counts as kept open, not held
        $kind = Get-SIDataOutCountKind -Now $now -Action $dec.Action
        $kinds.Add($kind)
        Add-SIDataOutActionCount -Counts $counts -Action $kind
        $hash = [string]$row['u_row_hash']
        $prevHash = $(if ($meta.Cells.Contains('u_row_hash')) { [string]$meta.Cells['u_row_hash'] } else { '' })
        if ($dec.Action -eq 'update' -and $prevHash -eq $hash) { $unchanged++ }
        if (-not $NoState) {
            $cells = [ordered]@{}; foreach ($ck2 in $row.Keys) { $cells[$ck2] = Get-SIDataOutRowText $row[$ck2] }
            $state.Add([ordered]@{ k = $k; h = $(if ($hash) { $hash } else { Get-SIDataOutRowHashText -Row $row }); r = (ConvertTo-SIDataOutStateJson -Cells $cells -Class $dec.Class -Base $meta.Base -Action $dec.Action) })
            $name = $(if ($W.NameCol -and $row.Contains($W.NameCol)) { [string]$row[$W.NameCol] } else { '' })
            $act = switch ($dec.Action) { 'new' { 'written' } 'reopen' { 'reopened' } 'close' { if ($meta.Class -eq 'closed' -and $meta.Delivered) { '' } else { 'closed' } } 'out_of_scope' { 'out of scope' } 'update' { if ($prevHash -and $prevHash -ne $hash) { 'updated' } else { '' } } default { '' } }
            if ($act) {
                $fields = $null
                if ($act -eq 'updated') { $fields = [ordered]@{}; foreach ($n in $cells.Keys) { $o2 = $(if ($meta.Cells.Contains($n)) { [string]$meta.Cells[$n] } else { '' }); if ($n -notin 'u_action', 'u_si_batch_id', 'u_row_hash', 'u_source_run', 'u_run_time', 'u_changed_at' -and $o2 -cne [string]$cells[$n]) { $fields[$n] = @($o2, [string]$cells[$n]) } } }
                $chs.Add([pscustomobject]@{ At = $at; Action = $act; ObjectName = $name; ObjectKey = $k; Finding = ''; TargetKey = $k; Fields = $fields; Reason = $(if ($reason) { $reason } else { $W.Label }); Error = '' })
            }
        }
    }
    if ($pp) { Add-SIDataOutProgressPart -Progress $pp -Part 'rows' -Watch $pw }
    @{ Rows = $rows.ToArray(); RowKinds = $kinds.ToArray(); State = $state.ToArray(); Changes = $chs.ToArray(); Counts = $counts; Unchanged = $unchanged }
}

function Get-SIDataOutListShort {
    <#
        IS THIS RUN'S LIST OF MACHINES WHOLE ENOUGH TO CALL A MACHINE GONE? (the CI output, before what is missing is sent as
        retired). '' = yes. A list that is empty, or that holds at least 30 % fewer than ServiceNow has as active
        (from 20 on -- the measure of a source that drops, Get-SIRecordFeedDropVerdict), proves nothing about a machine: the text says so and
        nothing is retired this run. A person says that a short list is right by asking for a full resync of the output; an
        empty list never is. One count; the exact one only when the first shows fewer.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    if ([string]$W.Grain -ne 'ci' -or -not $W.Store) { return '' }
    $now = [long]$W.Seen.Count + [long]$W.FrozenSet.Count
    $sql = "IF OBJECT_ID('cfg.DataOutItem') IS NULL SELECT CONVERT(bigint, 0) ELSE SELECT COUNT_BIG(*) FROM cfg.DataOutItem WHERE OutputId = @OutputId"
    try {
        $before = [long](& $W.Store.Invoke $sql @{ OutputId = $W.OutputId } 'scalar')
        if ($now -gt 0 -and ($before -lt 20 -or $now -gt 0.7 * $before)) { return '' }
        # those told as retired already are not missed
        $before = [long](& $W.Store.Invoke ($sql + ' AND (RowJson IS NULL OR RowJson NOT LIKE N''%"[_][_]a":"close"%'')') @{ OutputId = $W.OutputId } 'scalar')
    } catch { return ('how many machines were sent before could not be read ({0}), so it is not known whether the list of machines is whole -- no machine was sent as retired' -f $_.Exception.Message) }
    if ($now -eq 0) { return $(if ($before -gt 0) { 'the list of machines is empty, and {0:N0} were sent before -- no machine was sent as retired; they stay as they are in ServiceNow until the list is back' -f $before } else { '' }) }
    if ($before -lt 20 -or $now -gt 0.7 * $before -or $W.Resync) { return '' }
    'the list of machines is not whole: {0:N0} now, far fewer than the {1:N0} sent before -- no machine was sent as retired; the missing ones stay as they are in ServiceNow until the list is back. If the short list is right, ask for a full resync of this output' -f $now, $before
}

function Get-SIDataOutMissingRunsSql {
    <# READ-ONLY. For a page of finding keys (@KeyList, a JSON array of '<owner>|<finding>'): the findings that are still open and
       that the newest run(s) no longer had -- ItemKey, AbsentRuns (in how many runs in a row it was missing). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CiFindingState') IS NULL SELECT CAST(NULL AS nvarchar(800)) AS ItemKey, CAST(NULL AS int) AS AbsentRuns WHERE 1 = 0;
ELSE SELECT p.k AS ItemKey, s.AbsentRuns FROM OPENJSON(@KeyList) WITH (k nvarchar(800) '$') AS p
     CROSS APPLY (SELECT CHARINDEX(N'|', p.k) AS Bar) AS b
     JOIN sidata.CiFindingState AS s ON s.OwnerKey = CONVERT(nvarchar(450), LEFT(p.k, ISNULL(NULLIF(b.Bar, 0), 1) - 1)) AND s.FindingKey = CONVERT(nvarchar(256), SUBSTRING(p.k, b.Bar + 1, 800))
     WHERE b.Bar > 1 AND s.State IN (N'open', N'reopened') AND s.AbsentRuns > 0;
'@
}

function Read-SIDataOutReplacedFindings {
    <#
        #914 (f) A FINDING WHOSE CI WAS REPLACED IS CLOSED UNDER ITS OLD KEY. Read once per run, before the first row:
        W.Moved (every replaced CI id -> the CI it is now), W.MovedPath (every id on the way) and W.MovedNamed (every id the
        history names as replaced, also one that is in use again) for Invoke-SIDataOutContractGonePage, W.Earlier (what was sent
        earlier and has no state row any more: Read-SIDataOutEarlierReplaced), and how many findings the target has open on a
        replaced CI (W.ReplacedOpen, -1 = could not be counted) -- said in the log before anything is sent.
        W.ReplacedUnread: the history could not be read -- no finding is closed on it this run (W.UnreadWaits), nothing is forgotten,
        and W.ReplacedOpen is 0. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Session)
    if ([string]$W.Grain -ne 'ci_finding' -or -not $W.DataInvoke -or -not $W.Store) { return }
    try {
        $hist = @(Read-SIDataOutRowList $W.DataInvoke (Get-SIDataOutReplacedCiSql) @{})
        $paths = @{}; $map = ConvertTo-SIDataOutReplacedMap -Rows $hist -Paths $paths
        foreach ($h0 in $hist) { if ($h0['PreviousId'] -is [string]) { [void]$W.MovedNamed.Add([string]$h0['PreviousId']) } }
        if ($map.Count -eq 0) { return }
        $list = ConvertTo-Json -InputObject ([string[]]@($map.Keys)) -Compress
        $W.MovedTo = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($v in $map.Values) { [void]$W.MovedTo.Add($v) }
        $W.Moved = $map; $W.MovedPath = $paths
    } catch {
        $W.Moved = $null; $W.MovedTo = $null; $W.ReplacedUnread = $true
        & $W.Log 'WARN' ('{0}: which entries were replaced by another could not be read ({1}) -- no finding is closed this run that the target may still have open, and none is forgotten; the next run asks again' -f $W.Label, $_.Exception.Message)
        return
    }
    # nothing goes in this run: nothing is announced either
    if ($W.WhatIf -or $Session.Failed -or $Session.Held -or $Session.Unavailable) { return }
    try { Read-SIDataOutEarlierReplaced -W $W -KeyList $list }
    catch { $W.Earlier = @(); $W.EarlierMark = ''; & $W.Log 'WARN' ('{0}: the record of what was sent earlier for replaced entries could not be used ({1}) -- the next run asks again' -f $W.Label, $_.Exception.Message) }
    # the record not read to its end (said above): its findings do not go in this run, so they are not in the number either
    $W.ReplacedOpen = -1L
    $n = [long]@($W.Earlier).Count
    try { foreach ($r in (Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutReplacedOpenSql) ([ordered]@{ OutputId = $W.OutputId; KeyList = $list }))) { $n += [long]$r['N'] } }
    catch { & $W.Log 'WARN' ('{0}: how many findings are open at the target for an entry that another one replaced could not be counted ({1}) -- nothing is sent before that is known' -f $W.Label, $_.Exception.Message); return }
    $W.ReplacedOpen = $n
    if ($n -gt 0) { & $W.Log 'INFO' ('{0}: {1:N0} finding(s) are open at the target for an entry that another one replaced -- up to that many rows close them under their old id in this batch, each naming its new entry' -f $W.Label, $n) }
}

# =====================================================================================================================
#  THE STOP BEFORE A LARGE CHANGE: how much of a findings output will change is known before its first row is sent, and
#  above the limit the whole sending waits until a person let it go (docs/DESIGN.md, "A large change waits for a person")
# =====================================================================================================================

# Closing for a replaced entry: 10 %, as for our own closing. New or opened again has no limit: one patch round or one new attack
# path can open a million findings in a night, and that must not wait for a person. CountSeconds: how long that number may be
# counted, as it is only told
$script:SIDataOutLargeChange = @{ GuardId = 'dataout.servicenow.large-change'; Kind = 'data-out'; Percent = 10; Floor = 200; HalfFrom = 20; CountSeconds = 120 }

function Get-SIDataOutLargeChangeLimit {
    <#
        PURE. How many findings may be closed for a replaced entry in one sending when -Open are open at the target: 10 %, never
        under 200 (a small target reaches 10 % with a few new machines, and 200 records can still be looked at and put right by
        hand).
    #>
    param([long]$Open)
    $g = $script:SIDataOutLargeChange
    [long][Math]::Max([long]$g.Floor, [long][Math]::Floor($Open * $g.Percent / 100))
}

function Test-SIDataOutHalfCloses {
    <# PURE. Would more than half of what is open at the target be closed for replaced entries? From 20 such findings up. #>
    param([long]$Closes, [long]$Open)
    $Closes -ge [long]$script:SIDataOutLargeChange.HalfFrom -and 2 * $Closes -gt $Open
}

function Read-SIDataOutOpenKeys {
    <#
        The findings the target has open, a page at a time. Returns how many; into the key set -Set (a set of its own) go those
        that were last told as open. One told as no longer in the data stays open there, and is opened again when it comes back.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Set)
    $after = ''; $take = 5000; $n = 0L
    while ($true) {
        $rs = @(Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutOpenKeysSql) @{ OutputId = [string]$W.OutputId; Take = $take; After = $after })
        if ($rs.Count -eq 0) { break }
        $last = [string]$rs[$rs.Count - 1]['ItemKey']
        if ($last -ceq $after) { throw 'the list of what is open at the target does not come to its end' }
        $n += $rs.Count
        $null = Add-SIDataOutKeys -Set $Set -Keys ([string[]]@(foreach ($r in $rs) { if ([string]$r['Has'] -eq 'live') { [string]$r['ItemKey'] } }))
        $after = $last
        if ($rs.Count -lt $take) { break }
    }
    $n
}

function New-SIDataOutCountCursor {
    <# A second reader of this run's findings, at their start: the output's own cursor stays where it is. #>
    param([Parameter(Mandatory)][hashtable]$W)
    $cur = $W.Cursor; $a = @{ Grain = 'ci_finding'; Disabled = $cur.Disabled; PageSize = [int]$cur.PageSize; Stage = $cur.Stage }
    if ($null -ne $cur.Items) { $a['Items'] = @($cur.Items); $a['FromItems'] = $true }
    elseif ($cur.Generator) { $a['Generator'] = $cur.Generator; $a['Total'] = [long]$cur.Total }
    elseif ($cur.Invoke -and -not $cur.Source) { $a['Invoke'] = $cur.Invoke }
    else { throw 'the findings of this run can not be read twice' }
    $c = New-SIDataOutItemCursor @a
    if ($cur['ClosedKeys']) { $c.ClosedKeys = @{ Store = $cur.ClosedKeys.Store; OutputId = $cur.ClosedKeys.OutputId; Set = $null } }
    $c
}

function Read-SIDataOutReplacedCloses {
    <#
        How many findings this run would close because another entry replaced theirs: the functions of the sending itself
        (Invoke-SIDataOutContractPage, then Invoke-SIDataOutContractGonePage) over the findings of those machines alone, on a
        copy of what the run knows. Nothing is sent or stored. What waits (its new entry is not open there, the old id is in use
        again, ...) is not in the number; one the target has closed with another reason, and that is told as replaced now, is, and
        so is one whose new entry is outside the scope (the target closes it as out of scope). One that a complete batch closed
        already and that goes again because nobody could check it is not: it changes nothing there.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    $ic = [StringComparer]::OrdinalIgnoreCase
    $cis = New-Object 'System.Collections.Generic.HashSet[string]' $ic
    foreach ($r in (Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutReplacedWaitingSql) ([ordered]@{ OutputId = $W.OutputId; KeyList = (ConvertTo-Json -InputObject ([string[]]@($W.Moved.Keys)) -Compress) }))) { [void]$cis.Add([string]$r['CiId']) }
    $early = @($W.Earlier | Where-Object { $_ }); foreach ($e in $early) { [void]$cis.Add($e.Key.Substring(0, $e.Key.IndexOf('|'))) }
    if ($cis.Count -eq 0) { return 0L }
    # every machine on the way from the old id to the one it is now has a say in it
    $need = New-Object 'System.Collections.Generic.HashSet[string]' $ic
    foreach ($c0 in $cis) { [void]$need.Add($c0); foreach ($c1 in @($W.MovedPath[$c0]) + @($W.Moved[$c0])) { if ($c1) { [void]$need.Add([string]$c1) } } }
    $d = $W.Clone()
    $d.Log = { param($l, $m) }; $d.Progress = $null; $d.PrevDone = $false; $d['CanCheck'] = $false
    foreach ($n0 in 'MovedWaits', 'MovedUnchecked', 'MovedUnknown', 'NewlyHeld', 'NoAsset', 'UnreadWaits') { $d[$n0] = 0L }
    foreach ($n0 in 'NewOpen', 'NewWaits', 'NewSent', 'NewClosed', 'NewOut', 'OldInUse') { $d[$n0] = New-Object 'System.Collections.Generic.HashSet[string]' $ic }
    foreach ($n0 in 'CutHeldKeys', 'Replaced') { $d[$n0] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
    $d.ReplacedBy = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    $d.Seen = New-SIDataOutKeySet -Stage $W.Seen.Stage
    $n = 0L
    $count = {
        param($Rows)
        $g = Invoke-SIDataOutContractGonePage -W $d -Given $Rows
        if ($null -eq $g) { return 0L }
        $ix = @(Get-SIDataOutCutIndex -Session $W.Snow -Rows $g.Rows)
        if ($ix.Count) { $g = (Set-SIDataOutRowsHeld -W $d -Page $g -Held ([int[]]$ix)).Page }
        [long]@($g.MovedEnds).Count
    }
    try {
        $c = New-SIDataOutCountCursor -W $W; $c.OnlyCis = [string[]]@($need)
        while ($null -ne ($pg = Get-SIDataOutNextPage -Cursor $c)) {
            $its = @(foreach ($it in @($pg.Items)) { if ($null -ne $it -and $need.Contains([string](Get-SIItemValue $it 'si_ci_id'))) { $it } })
            $r = Invoke-SIDataOutContractPage -W $d -Items $its -Frozen ([string[]]@($pg.Frozen))
            if ($null -eq $r) { continue }
            $ix = @(Get-SIDataOutCutIndex -Session $W.Snow -Rows $r.Rows)
            if ($ix.Count) { $null = Set-SIDataOutRowsHeld -W $d -Page $r -Held ([int[]]$ix) }
        }
        $ids = [string[]]@($cis)
        for ($i = 0; $i -lt $ids.Count; $i += 20) {
            $part = [string[]]@($ids[$i..([Math]::Min($i + 20, $ids.Count) - 1)])
            $rs = @(Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutReplacedRowsSql) ([ordered]@{ OutputId = $W.OutputId; KeyList = (ConvertTo-Json -InputObject $part -Compress) }))
            for ($j = 0; $j -lt $rs.Count; $j += 5000) { $n += (& $count @($rs[$j..([Math]::Min($j + 5000, $rs.Count) - 1)])) }
        }
        for ($i = 0; $i -lt $early.Count; $i += $script:SIDataOutStateChunk) {
            $st = @(ConvertTo-SIDataOutEarlierState -W $d -Part @($early[$i..([Math]::Min($i + $script:SIDataOutStateChunk, $early.Count) - 1)]))
            if ($st.Count) { $n += (& $count @(foreach ($s in $st) { @{ ItemKey = $s['k']; RowHash = $s['h']; RowJson = $s['r'] } })) }
        }
    } finally { Clear-SIDataOutKeySet -Set $d.Seen }
    # our own record of the findings could not be read for the number: the sending does not use it either, and those wait
    if ($d['LedgerWarned'] -and -not $W['LedgerWarned']) { $W['LedgerOff'] = [string]$d['LedgerWarned'] }
    $n
}

function Read-SIDataOutOpenings {
    <#
        How many findings of this run would go to the target as new or be opened again: open here, in scope, on a machine that
        was delivered, and not one of -Set (what was last told as open). With a reader of its own; nothing is sent or
        stored; the keys that are counted are added to -Set, so each counts once.
        From the data database only the findings that may be one of them are read with their document (what is certainly out of
        scope, or open at the target, is left out by the query).
        The number is only told and holds nothing, so it may not cost much either: after CountSeconds the count stops, and a
        failure ends it as well. Never throws. Returns @{ N; Rows (read with their document); Why (the count is not whole, N is the least; '' = whole) }.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Set)
    $n = 0L; $rows = 0L; $why = ''; $most = [int]$script:SIDataOutLargeChange.CountSeconds; $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        $c = New-SIDataOutCountCursor -W $W
        $sql = ''; $p = @{}
        if ($c.Phase -eq 'start') {
            $state = [int](& $c.Invoke "SELECT CASE WHEN OBJECT_ID(N'sidata.CiFindingState') IS NULL THEN 0 ELSE 1 END" @{} 'scalar') -eq 1
            $out = Get-SIDataOutScopeOutSql -Scope $W.Scope -CiScope $W['CiScope']
            $p = $out.Params; $more = @(foreach ($o in $out.Out) { "  AND CASE WHEN $o THEN 1 ELSE 0 END = 0" })
            if ($Set.Stage) {
                # the item key as Get-SIDataOutItemKeyFull makes it; one longer than 380 is stored as a shortened key: always read
                $k = "CONVERT(nvarchar(max), CASE WHEN f.CiId > N'' THEN f.CiId ELSE N'asset:' + ISNULL(f.AssetId, N'') END) + N'|' + f.FindingKey"
                $p['KeyStage'] = [string]$Set.Id
                $more += "  AND (DATALENGTH($k) / 2 > 380 OR NOT EXISTS (SELECT 1 FROM sidata.DataOutKeyStage AS k WHERE k.StageId = CONVERT(uniqueidentifier, @KeyStage) AND k.ItemKey = CONVERT(nvarchar(380), $k) COLLATE Latin1_General_100_BIN2))"
            }
            $end = 'ORDER BY f.CiFindingId;'
            $sql = (Get-SIDataOutFindingPageSql -Part open -WithState $state).Replace($end, (($more -join "`n") + "`n" + $end))
        }
        $after = 0L; $last = $false
        while (-not $last) {
            $left = $most - $clock.Elapsed.TotalSeconds
            if ($left -le 0) { $why = 'it took longer than {0} seconds' -f $most; break }
            if ($sql) {
                $p['Take'] = [int]$c.PageSize; $p['After'] = [string]$after; $p['SICommandTimeoutSec'] = [int][Math]::Ceiling($left)
                $rs = @(Read-SIDataOutRowList $c.Invoke $sql $p); $last = ($rs.Count -lt [int]$c.PageSize)
                if ($rs.Count -eq 0) { break }
                $to = [long]$rs[$rs.Count - 1]['CiFindingId']; if ($to -le $after) { throw 'the list of findings does not come to its end' }
                $after = $to; $rows += $rs.Count
                $pg = Select-SIDataOutCursorPage -Cursor $c -Items @(foreach ($r in $rs) { ConvertFrom-SIDataOutFindingRow $r })
            } else { $pg = Get-SIDataOutNextPage -Cursor $c; if ($null -eq $pg) { break }; $rows += @($pg.Items).Count }
            $may = @(foreach ($it in @($pg.Items)) {
                if ($null -eq $it -or -not (Test-SIOutputFilter -Item $it -Filter $W.Map.filter)) { continue }
                $ci = [string](Get-SIItemValue $it 'si_ci_id')
                if (-not $ci -or (Get-SIDataOutRecordClass -Grain 'ci_finding' -Item $it) -eq 'closed' -or -not (Test-SIDataOutInScope -Grain 'ci_finding' -Item $it -Scope $W.Scope)) { continue }
                if ($null -ne $W['CiScope'] -and -not (Test-SIDataOutCiOfItemInScope -Item $it -CiScope $W.CiScope)) { continue }
                @{ Key = (Get-SIDataOutItemKey -Grain 'ci_finding' -Item $it); Ci = $ci; Item = $it }
            })
            if ($W['CiCheck'] -and $may.Count) {
                $there = Get-SIDataOutContractCiDelivered -Store $W.Store -CiKeys ([string[]]@($may | ForEach-Object { $_.Ci } | Select-Object -Unique))
                $may = @(foreach ($m in $may) { if ($there.Contains($m.Ci)) { $m } })
            }
            if (-not $may.Count) { continue }
            $n += (Add-SIDataOutKeys -Set $Set -Keys ([string[]]@(foreach ($m in $may) { $m.Key }))).Count
        }
    } catch { $why = (([string]$_.Exception.Message -split "`n")[0]).Trim() }
    @{ N = $n; Rows = $rows; Why = $why }
}

function Test-SIDataOutReplacedSentBefore {
    <#
        Did a complete sending of this output close findings for a replaced entry before (Get-SIDataOutReplacedEverSql: the
        installation's own record)? Then the first time is behind it, and that is kept (W.LargeChange.FirstMark), so the change
        log is asked only until it says yes. No record, or one that can not be read within a minute: $false. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    try { $found = @(Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutReplacedEverSql) @{ OutputId = [string]$W.OutputId; Connector = [string]$W.Entry.connector; SICommandTimeoutSec = 60 })[0] }
    catch { & $W.Log 'WARN' ('{0}: whether findings were closed for replaced entries before could not be read ({1}) -- this sending counts as the first time' -f $W.Label, (([string]$_.Exception.Message -split "`n")[0]).Trim()); return $false }
    if (-not $found) { return $false }
    & $W.Log 'INFO' ('{0}: the complete sending of run {1} closed findings for replaced entries already, so this is not the first time' -f $W.Label, $found['RunId'])
    try { [void](& $W.Store.Invoke (Get-SIDataOutHoldMarkSetSql) @{ Mark = $W.LargeChange.FirstMark; Value = [string]$found['RunId'] } 'nonquery') }
    catch { & $W.Log 'INFO' ('{0}: that the first time is behind this output could not be kept ({1}); the next run reads it again' -f $W.Label, $_.Exception.Message) }
    $true
}

function Get-SIDataOutReleaseStore {
    <# The held sendings a SuperAdmin can let go (cfg.GuardRelease). Throws when the database has no place for them. #>
    param([Parameter(Mandatory)][hashtable]$W)
    $s = New-SIVulnReleaseStore -Invoke $W.Store.Invoke
    if (-not $s.Ready()) { throw 'the settings database has no place for held sendings yet' }
    $s
}

function Test-SIDataOutLargeChangeReported {
    <# Does a held sending reach Invardia? Not with this check switched off (then no event is made; the sending is held all the same) or with telemetry off: then nobody there knows of it. #>
    if ((Get-Command -Name Test-SIGuardOn -ErrorAction Ignore) -and -not (Test-SIGuardOn -GuardId $script:SIDataOutLargeChange.GuardId -Quiet)) { return $false }
    [bool]((Get-Command -Name Test-SITelemetryEnabled -ErrorAction Ignore) -and (Test-SITelemetryEnabled))
}

function Test-SIDataOutLargeChange {
    <#
        Before the first row of a findings output: may this sending go? One number decides: the findings that close because
        another entry replaced theirs (Read-SIDataOutReplacedCloses), against its limit (Get-SIDataOutLargeChangeLimit) and
        against half of what is open there (Test-SIDataOutHalfCloses). Those that go as new or are opened again
        (Read-SIDataOutOpenings) are counted to be told, and hold nothing.
        Held: a number above that; the first time that our history names replaced entries for this output, whatever the numbers,
        until one such sending went (W.LargeChange.FirstMark: let go by a person, or on record from before,
        Test-SIDataOutReplacedSentBefore); a number that can not be read. Not held: nothing is open at the target, a full resync
        a person asked for (not on that first time), or a person let it go: then up to the number of closings that person saw and
        10 % of what is open on top, which would go by itself anyway. The first time, and more than half, only when that person was told so.
        Fills W.LargeChange (the numbers, Why, First, Since, Release). Returns $true (go) or $false (held). A fault throws.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    $c = $W.LargeChange; $g = $script:SIDataOutLargeChange
    $markOf = { param($Name) @(Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutHoldMarkSql) @{ Mark = [string]$Name }) | Select-Object -First 1 | ForEach-Object { [string]$_['Value'] } }
    $held = & $markOf $c.Mark
    if ($held) { $c.Kept = ConvertFrom-Json -InputObject $held; $c.Since = [string]$c.Kept.Since }
    if ([long]$W.ReplacedOpen -lt 0) { $c.Why = 'how many findings would be closed in ServiceNow under their old entry could not be read'; return $false }
    $replaced = [bool]($W['Moved'] -and $W.Moved.Count)
    $first = $replaced -and -not (& $markOf $c.FirstMark) -and -not (Test-SIDataOutReplacedSentBefore -W $W)
    if ($W.Resync -and -not $first) { return $true }
    $clock = [Diagnostics.Stopwatch]::StartNew(); $read = 0L
    $set = New-SIDataOutKeySet -Stage $W.Seen.Stage
    try {
        # what was sent earlier and has no state row any more is open there as well
        $c.Open = [long](Read-SIDataOutOpenKeys -W $W -Set $set) + @($W.Earlier | Where-Object { $_ }).Count
        if ($c.Open -eq 0) { return $true }
        $c.First = $first
        if ($replaced) { $c.Closes = [long](Read-SIDataOutReplacedCloses -W $W) }
        $c.Limit = Get-SIDataOutLargeChangeLimit -Open $c.Open
        $c.Half = Test-SIDataOutHalfCloses -Closes $c.Closes -Open $c.Open
        $b = Read-SIDataOutOpenings -W $W -Set $set; $c.Opens = [long]$b.N; $c.About = [bool]$b.Why; $read = [long]$b.Rows
        if ($c.About) { & $W.Log 'INFO' ('{0}: how many findings go as new or are opened again was not counted to the end ({1}); that number holds nothing' -f $W.Label, $b.Why) }
    } finally { Clear-SIDataOutKeySet -Set $set }
    & $W.Log 'INFO' ('{0}: before the first row: {1:N0} finding(s) to close under their old entry, {2} to send as new or open again; {3:N0} are open at the target, the limit for closing is {4:N0} (counted in {5:N1} s, {6:N0} finding(s) read)' -f $W.Label, $c.Closes, (Get-SIDataOutOpensText -Change $c), $c.Open, $c.Limit, $clock.Elapsed.TotalSeconds, $read)
    # on top of what a person sees: 10 % of what is open, without the floor (at a small target that would be more than all)
    $c.ClosesUpTo = $c.Closes + [long][Math]::Floor($c.Open * $g.Percent / 100)
    # ... and never more than half of what is open, when that is not what the person was told (Test-SIDataOutHalfCloses)
    if (-not $c.Half) { $c.ClosesUpTo = [Math]::Min([long]$c.ClosesUpTo, [Math]::Max([long]$g.HalfFrom - 1, [long][Math]::Floor($c.Open / 2))) }
    if (-not $c.First -and -not $c.Half -and $c.Closes -le $c.Limit) { return $true }
    # let go by a person: this one sending. A yes covers the first time, and more than half, only when that person was told so
    $store = Get-SIDataOutReleaseStore -W $W
    foreach ($r in @($store.Open([string]$c.Connector) | ForEach-Object { $_ } | Where-Object { $_ -and [string]$_.State -eq 'released' -and [string]$_.GuardId -eq $g.GuardId })) {
        $saw = ConvertFrom-Json -InputObject ([string]$r.ItemsJson)
        if ($c.Closes -le [long]$saw.ClosesUpTo -and (-not $c.First -or [int]$saw.First -eq 1) -and (-not $c.Half -or [int]$saw.Half -eq 1)) {
            $c.Release = $r
            & $W.Log 'INFO' ('{0}: this sending was let go by {1}, for up to {2:N0} to close' -f $W.Label, $r.ReleasedBy, [long]$saw.ClosesUpTo)
            return $true
        }
        $store.Finish($r, 'expired', [string]$W.RunId, ('it is more than what was let go: {0} to close' -f $c.Closes))
        & $W.Log 'WARN' ('{0}: what {1} let go was for up to {2:N0} to close; this is more, so it waits again' -f $W.Label, $r.ReleasedBy, [long]$saw.ClosesUpTo)
    }
    $false
}

function Invoke-SIDataOutLargeChangeStop {
    <#
        THE STOP (Test-SIDataOutLargeChange), called before the first row. Held: the session is held as by its own check (no row
        goes, the batch ends held, nothing is recorded as sent, the next run asks again), the numbers are kept as one held
        sending a SuperAdmin can let go once, and Session.LargeChange tells the alert (Invoke-SIDataOutSnowHoldGuard).
        A check that fails holds too, and gives nothing to let go. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Session)
    $W['LargeChange'] = $null
    if ([string]$W.Grain -ne 'ci_finding' -or -not $W.Store -or $W.WhatIf -or $Session.Failed -or $Session.Held -or $Session.Unavailable) { return }
    $c = @{ Closes = 0L; Opens = 0L; Open = 0L; Limit = 0L; ClosesUpTo = 0L; First = $false; Half = $false; About = $false; Why = ''; Since = ''; Kept = $null; Release = $null; Week = $null
            Connector = 'data-out/' + [string]$W.OutputId; Mark = 'DataOutHeld.' + [string]$W.OutputId; FirstMark = 'DataOutFirstClose.' + [string]$W.OutputId }
    $W['LargeChange'] = $c
    try { if (Test-SIDataOutLargeChange -W $W) { $Session['LargeChangeOk'] = $true; return } }
    catch { $c.Why = ('the check of how much would change in ServiceNow failed ({0})' -f (([string]$_.Exception.Message -split "`n")[0]).Trim()) }
    $Session.Held = $true
    if (-not $c.Since) { $c.Since = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) }
    $c.Reported = Test-SIDataOutLargeChangeReported
    $c.Reason = Get-SIDataOutLargeChangeText -Change $c -Why $c.Why
    $Session.Reason = $c.Reason
    # told to Invardia until one report went out, and again when a number is more than double what was told
    $c.Tell = -not ($c.Kept -and [int]$c.Kept.Told -eq 1) -or $c.Closes -gt 2 * [long]$c.Kept.Closes -or $c.Opens -gt 2 * [long]$c.Kept.Opens
    $Session['LargeChange'] = $c
    # what the report says about the days before: many small sendings under the limit are seen here
    try { $c.Week = [long](& $W.Store.Invoke (Get-SIDataOutReplacedWeekSql) @{ OutputId = [string]$W.OutputId; Connector = [string]$W.Entry.connector } 'scalar') }
    catch { & $W.Log 'INFO' ('{0}: how many findings were closed for replaced entries in the last 7 days could not be read ({1})' -f $W.Label, $_.Exception.Message) }
    if (-not $c.Why) {
        try {
            $facts = ConvertTo-Json -Compress -InputObject ([ordered]@{ Closes = $c.Closes; Opens = $c.Opens; OpensAbout = [int]$c.About; Open = $c.Open; Limit = $c.Limit; ClosesUpTo = $c.ClosesUpTo
                First = [int]$c.First; Half = [int]$c.Half; Reported = [int]$c.Reported; Since = $c.Since })
            $store = Get-SIDataOutReleaseStore -W $W; $gid = $script:SIDataOutLargeChange.GuardId
            $no = $store.Save([pscustomobject]@{ GuardId = $gid; Connector = $c.Connector; ConnectorKind = $script:SIDataOutLargeChange.Kind; RunId = [string]$W.RunId
                HeldCount = [int][Math]::Min([long][int]::MaxValue, $c.Closes + $c.Opens); SummaryJson = $facts; ItemsJson = $facts })
            if ($no) { throw $no }
            $null = $store.Supersede($c.Connector, $gid, [string]$W.RunId, $false, 'a newer run counted again', 'data out')
        } catch { & $W.Log 'WARN' ('{0}: the held sending could not be put on the Guards page ({1}) -- it can not be let go yet; the next run tries again' -f $W.Label, $_.Exception.Message) }
    }
    if (-not $c.Kept) { Save-SIDataOutHeldMark -W $W }
}

function Save-SIDataOutHeldMark {
    <# Keeps since when this output is held; -Told: and the numbers of the report that went out just now. Never throws. #>
    param([Parameter(Mandatory)][hashtable]$W, [switch]$Told)
    $c = $W.LargeChange
    $v = [ordered]@{ Since = $c.Since; Told = [int][bool]$Told; Closes = $(if ($Told) { $c.Closes } else { 0L }); Opens = $(if ($Told) { $c.Opens } else { 0L }) }
    try { [void](& $W.Store.Invoke (Get-SIDataOutHoldMarkSetSql) @{ Mark = $c.Mark; Value = (ConvertTo-Json -Compress -InputObject $v) } 'nonquery') }
    catch { & $W.Log 'WARN' ('{0}: that this output is held could not be recorded ({1})' -f $W.Label, $_.Exception.Message) }
}

function Complete-SIDataOutLargeChange {
    <#
        After a complete batch: what a person let go is used up, no held sending of this output is left to let go, and it is not
        held any more. When it was let go as the first time of replaced entries, that time is behind this output (FirstMark). Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    $c = $W['LargeChange']
    if (-not $c -or -not ($c.Release -or $c.Kept)) { return }
    try {
        if ($c.Release -and $c.First) { [void](& $W.Store.Invoke (Get-SIDataOutHoldMarkSetSql) @{ Mark = $c.FirstMark; Value = [string]$W.RunId } 'nonquery') }
        $store = Get-SIDataOutReleaseStore -W $W
        foreach ($r in @($store.Open([string]$c.Connector) | ForEach-Object { $_ } | Where-Object { $_ -and [string]$_.State -eq 'released' })) {
            # let go while this run was sending already: this run did not use it, and what it was for has gone
            if (-not $c.Release -or [string]$r.ReleaseId -ne [string]$c.Release.ReleaseId) { $store.Finish($r, 'expired', [string]$W.RunId, 'a later sending went through without it'); continue }
            $store.Finish($r, 'applied', [string]$W.RunId, ('handed to ServiceNow: {0} to close under their old entry, {1} new or opened again' -f $c.Closes, $c.Opens))
            if (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) {
                [void](Write-SIAuditEvent -Invoke $W.Store.Invoke -Action 'guard.release.apply' -Actor (Get-SIAuditActor -Job 'data out') -ActorSource 'job' -Target ('release/' + [string]$r.RunId) `
                    -Reason ('released by {0}' -f [string]$r.ReleasedBy) -Log $W.Log -After ([ordered]@{ closes = $c.Closes; opens = $c.Opens; open = $c.Open }))
            }
        }
        $null = $store.Supersede($c.Connector, $script:SIDataOutLargeChange.GuardId, [string]$W.RunId, $false, 'a later sending went through', 'data out')
        if ($c.Kept) { [void](& $W.Store.Invoke (Get-SIDataOutHoldMarkSetSql) @{ Mark = $c.Mark; Value = '' } 'nonquery') }
    } catch { & $W.Log 'WARN' ('{0}: that the held sending is done could not be recorded ({1})' -f $W.Label, $_.Exception.Message) }
}

function Save-SIDataOutReplacedWeek {
    <#
        At the end of a run of a findings output, its changes stored: how many findings were closed for a replaced entry in the last 7 days
        (Get-SIDataOutReplacedWeekSql), kept as one number in cfg.InstallState. The heartbeat reads that number: it runs every 15 minutes and must
        not read the change log for it. Without a staging status table the batches are not on record, so the number is not known and nothing is
        kept. A count that takes more than a minute is given up. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    if ([string]$W.Grain -ne 'ci_finding' -or -not $W.Store -or $W.WhatIf -or -not $W['Snow'] -or -not $W.Snow.StatusTable) { return }
    try {
        $n = & $W.Store.Invoke (Get-SIDataOutReplacedWeekSql) @{ OutputId = [string]$W.OutputId; Connector = [string]$W.Entry.connector; SICommandTimeoutSec = 60 } 'scalar'
        if ($null -eq $n -or $n -is [System.DBNull]) { return }
        [void](& $W.Store.Invoke (Get-SIDataOutHoldMarkSetSql) @{ Mark = ('DataOutClosedWeek.' + [string]$W.OutputId); Value = ([long]$n).ToString([Globalization.CultureInfo]::InvariantCulture) } 'nonquery')
    } catch { & $W.Log 'INFO' ('{0}: how many findings were closed for replaced entries in the last 7 days could not be kept ({1})' -f $W.Label, $_.Exception.Message) }
}

function Get-SIDataOutLinkWait {
    <#
        Must the links between tasks and findings (-Entry) wait in this run? '' = no, else why. A link counts as sent as soon as
        the import table took it and goes again only when it changes, so it goes only when the finding it names went before it.
        The findings of this run did not go as a whole (-Results: the batch did not end complete, or nothing of them was sent): the
        links wait, whatever the reason. Without a staging status table a run in which single rows were refused does not hold them.
        While the stop holds the findings (-Results: this run's; else its mark in the settings database, which stays through a
        run in which the findings were not sent, and through a release whose batch did not end complete) nothing of the links goes and
        nothing is recorded as sent, so all that waited goes by itself after the next complete batch of the findings. It ends as
        well when the findings output (not one of -Outputs) is off or has no table. A mark that can not be read: they wait this run.
    #>
    param([Parameter(Mandatory)]$Entry, $Store, [AllowEmptyCollection()][object[]]$Outputs = @(), [AllowEmptyCollection()][object[]]$Results = @(), [scriptblock]$Log)
    $table = { param($Of) [string](Get-Variable -Name ([string]$Of.tableSetting) -Scope Global -ValueOnly -ErrorAction SilentlyContinue) }
    $f = @($Outputs | Where-Object { [string]$_.output -eq 'servicenow-vulnerable-item' }) | Select-Object -First 1
    # the links not set up: nothing goes, and nothing waits either
    if (-not $f -or [string]::IsNullOrWhiteSpace((& $table $f)) -or [string]::IsNullOrWhiteSpace((& $table $Entry))) { return '' }
    $wait = 'the links between tasks and findings wait{0}: the findings they name are held back before a large change. The links go by themselves after the next complete sending of the findings; nothing is lost'
    $notWhole = ''
    $r = @($Results | Where-Object { $_ -and [string]$_.Output -eq [string]$f.output }) | Select-Object -Last 1
    if ($r) {
        $state = [string](Get-SIItemValue $r 'StagingStatus')
        # they went whole in this run: that counts, also when the mark could not be emptied
        if ($state -eq 'complete' -or (-not $state -and [string]$r.Outcome -eq 'success')) { return '' }
        if (Get-SIItemValue $r 'HeldByStop') { return ($wait -f '') }
        if ($state -or ([string]$r.Outcome -in 'failed', 'held', 'source-empty' -and -not (Get-SIItemValue $r 'HeldInPart'))) { $notWhole = 'the links between tasks and findings wait: the findings they name did not go as a whole in this run. The links go by themselves after the next complete sending of the findings; nothing is lost' }
    }
    if (-not $Store) { return $notWhole }
    try { $mark = @(Read-SIDataOutRowList $Store.Invoke (Get-SIDataOutHoldMarkSql) @{ Mark = 'DataOutHeld.' + [string]$f.output }) | Select-Object -First 1 }
    catch {
        # the database's own words stand in the log alone: in the run they would read as a fault of ServiceNow
        if ($Log) { & $Log 'WARN' ('data out  : whether the findings are held could not be read ({0})' -f (([string]$_.Exception.Message -split "`n")[0]).Trim()) }
        return 'the links between tasks and findings wait: whether the findings they name are held could not be read. The next run asks again; nothing is lost'
    }
    if (-not $mark -or -not [string]$mark['Value']) { return $notWhole }
    $since = ''; try { $since = [string](ConvertFrom-Json -InputObject ([string]$mark['Value'])).Since } catch { $since = '' }
    $wait -f $(if ($since) { ' (the findings are held since {0} UTC)' -f $since } else { '' })
}

function Read-SIDataOutReplacedLedger {
    <#
        What our own ledger says about findings of replaced CIs (-Ask: @{ Nr; Old; Finding }): @{ Read; Open }, Open[Nr] = $true
        when any id on the way from the old CI to the one it is now has it open or reopened, $false when it is known and open
        under none, no entry when no id knows it. A way that is not known counts as open. Read = $false: it could not be read
        (said once per run). W.LedgerOff: the count before the first row could not read it, so this run does not use it either --
        nothing goes that was not in the number.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][object[]]$Ask)
    $open = @{}
    $list = @(foreach ($m in $Ask) { foreach ($id in @($W.MovedPath[[string]$m['Old']])) { if ($id) { @{ i = [int]$m['Nr']; c = [string]$id; k = [string]$m['Finding'] } } } })
    try { if ($W['LedgerOff']) { throw [string]$W['LedgerOff'] }; if ($list.Count) { foreach ($l in (Read-SIDataOutRowList $W.DataInvoke (Get-SIDataOutReplacedLedgerSql) @{ KeyList = (ConvertTo-Json -InputObject $list -Compress) })) { $open[[int]$l['Nr']] = ([int]$l['IsOpen'] -eq 1) } } }
    catch {
        if (-not $W['LedgerWarned']) { $W['LedgerWarned'] = [string]$_.Exception.Message; & $W.Log 'WARN' ('{0}: whether findings of replaced entries are still open could not be read ({1}) -- one whose new entry the target does not have is not closed this run; the next run asks again' -f $W.Label, $_.Exception.Message) }
        return @{ Read = $false; Open = @{} }
    }
    foreach ($m in $Ask) { if (@($W.MovedPath[[string]$m['Old']]).Count -lt 2) { $open[[int]$m['Nr']] = $true } }
    @{ Read = $true; Open = $open }
}

function Read-SIDataOutRowList {
    <# The rows (dictionaries) of one read through a store's or the data's Invoke. #>
    param([Parameter(Mandatory)]$Invoke, [Parameter(Mandatory)][string]$Sql, $Params)
    @(& $Invoke $Sql $Params 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }
}

function Read-SIDataOutEarlierReplaced {
    <#
        ONCE PER OUTPUT (cfg.InstallState, set after a complete batch): the findings of replaced CIs that were sent earlier and
        have no state row any more. Only the item change log together with the batches is proof: a row of it went, to the
        table the output writes to today, in a batch that ended complete, and no close and no out-of-scope row came after it.
        W.Earlier = the proven ones ({ Key; Name }). What is not proven is counted in the log, with the reason, and not sent.
        The change log is read one day at a time by the index on its time, and the log says how long that took. A day that can
        not be read is read by the hour; when that fails too, the place and what was found so far are kept in the same mark, and
        the next run goes on from there.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][string]$KeyList)
    $W.Earlier = @(); $W.EarlierMark = ''
    $mark = 'DataOutReplaced.' + [string]$W.OutputId
    $s0 = @(Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutEarlierStartSql) @{ Mark = $mark }) | Select-Object -First 1
    if ($null -eq $s0) { throw 'the settings database gave no answer' }
    if ([int]$s0['Done'] -eq 1) { $W.EarlierDone = $true; return }
    $clock = [Diagnostics.Stopwatch]::StartNew(); $days = 0; $all = @{}
    $from = $s0['FirstAt']; $end = [datetime]::UtcNow.AddMinutes(1); $since = ''; $byHourTo = [datetime]::MinValue
    if ($from -is [datetime]) {
        $since = $from.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $kept = $(if ($s0['Progress'] -is [string]) { ConvertFrom-SIDataOutEarlierProgress -Text ([string]$s0['Progress']) -Target ([string]$W.Target) -Connector ([string]$W.Entry.connector) } else { $null })
        if ($kept) { $all = $kept.Found; $since = [string]$kept.Since; if ($kept.Next -gt $from) { $from = $kept.Next } }
        while ($from -lt $end) {
            $to = $(if ($from -lt $byHourTo) { $from.AddHours(1) } else { $from.AddDays(1) })
            $p = [ordered]@{ OutputId = $W.OutputId; Connector = [string]$W.Entry.connector; Target = [string]$W.Target; KeyList = $KeyList
                From = $from.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture); To = $to.ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) }
            try { $got = @(Read-SIDataOutRowList $W.Store.Invoke (Get-SIDataOutEarlierPageSql) $p) }
            catch {
                if ($from -ge $byHourTo) { $byHourTo = $from.AddDays(1); continue }
                [void](& $W.Store.Invoke (Get-SIDataOutEarlierMarkSql) @{ Mark = $mark; Value = (ConvertTo-SIDataOutEarlierProgress -Next $from -Since $since -Target ([string]$W.Target) -Connector ([string]$W.Entry.connector) -Found $all) } 'nonquery')
                & $W.Log 'WARN' ('{0}: the record of what was sent earlier for replaced entries was read up to {1} UTC, and not further ({2}) -- the next run goes on from there' -f $W.Label, $from.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture), $_.Exception.Message)
                return
            }
            foreach ($r in $got) {
                $k = [string]$r['ItemKey']
                if (-not $all.ContainsKey($k)) { $all[$k] = @{ Name = ''; Sent = 0L; OnRecord = 0L; Arrived = 0L; Ended = 0L } }
                $e = $all[$k]; if ($r['Name'] -is [string]) { $e.Name = [string]$r['Name'] }
                foreach ($f in 'Sent', 'OnRecord', 'Arrived', 'Ended') { if ([long]$r[$f] -gt $e[$f]) { $e[$f] = [long]$r[$f] } }
            }
            $days += ($to - $from).TotalDays; $from = $to
        }
    }
    $clock.Stop()
    # closed after it was last sent, or a state row of its own (the pass over what was sent before has it): not one of these
    $open = [string[]]@(foreach ($k in $all.Keys) { if ($all[$k].Sent -gt $all[$k].Ended) { $k } })
    $own = Read-SIDataOutContractState -Store $W.Store -OutputId ([string]$W.OutputId) -Keys $open
    $yes = New-Object System.Collections.Generic.List[object]; $noBatch = 0; $notWhole = 0; $other = 0
    foreach ($k in $open) {
        if ($own.ContainsKey($k)) { continue }
        $e = $all[$k]
        if ($e.OnRecord -le $e.Ended) { $noBatch++ }
        elseif ($e.Arrived -le $e.Ended) { $notWhole++ }
        elseif ($k.Length -ge 380) { $other++ }          # a shortened key: the finding it names can not be read from it
        else { $yes.Add([pscustomobject]@{ Key = $k; Name = $e.Name }) }
    }
    $cis = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $all.Keys) { [void]$cis.Add($k.Substring(0, $k.IndexOf('|'))) }
    $W.Earlier = $yes.ToArray(); $W.EarlierMark = $mark
    & $W.Log 'INFO' ('{0}: the record of what was sent earlier for {1:N0} replaced entries was read ({2:N0} day(s), {3:N1} s): {4:N0} finding(s) arrived and were never closed. Not sent, because it can not be shown that they arrived: {5:N0} (no batch on record {6:N0}, the batch did not end complete or went to another table {7:N0}, the key is shortened {8:N0}); {9:N0} of the entries have nothing in the record{10}' -f
        $W.Label, $W.Moved.Count, $days, $clock.Elapsed.TotalSeconds, $yes.Count, ($noBatch + $notWhole + $other), $noBatch, $notWhole, $other, [Math]::Max(0, $W.Moved.Count - $cis.Count), $(if ($since) { ', which goes back to ' + $since } else { '' }))
}

function ConvertTo-SIDataOutEarlierState {
    <#
        W.Earlier's findings of -Part that this run has not read as an item (W.Seen), each as the state row that says what the
        target has: { k; h; r }.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][object[]]$Part)
    $here = Find-SIDataOutKeys -Set $W.Seen -Keys ([string[]]@($Part | ForEach-Object { $_.Key }))
    $its = @(foreach ($y in $Part) {
        if ($here.Contains($y.Key)) { continue }
        $bar = $y.Key.IndexOf('|')
        [pscustomobject]@{ si_ci_id = $y.Key.Substring(0, $bar); si_finding_key = $y.Key.Substring($bar + 1); si_asset_name = $y.Name; item_key = $y.Key }
    })
    if (-not $its.Count) { return }
    $mm = @(Invoke-SIOutputMap -Map $W.Map -Items $its -ValueMaps $W.ValueMaps -Context $W.Ctx)
    if ($mm.Count -ne $its.Count) { throw 'the mapped rows do not line up with the items' }
    for ($j = 0; $j -lt $its.Count; $j++) {
        # a value that is not known is left out, so the target is never told to empty it
        $row = ConvertTo-SIDataOutOrderedRow $mm[$j]; $cells = [ordered]@{}
        foreach ($c in $row.Keys) { $v = Get-SIDataOutRowText (ConvertTo-SIDataOutWireValue $row[$c]); if ($v -and $W.Volatile -notcontains $c) { $cells[$c] = $v } }
        [ordered]@{ k = $its[$j].item_key; h = (Get-SIDataOutRowHashText -Row $cells); r = (ConvertTo-SIDataOutStateJson -Cells $cells -Class live -Base live) }
    }
}

function Add-SIDataOutEarlierReplaced {
    <#
        After every item of the run is read: W.Earlier's findings that are not one of them get a state row that says what the
        target has (open; only the values that are known), so Invoke-SIDataOutContractGonePage closes them like every other
        one: in the same pages, again after a batch that did not end complete, and out of the state after one that did.
    #>
    param([Parameter(Mandatory)][hashtable]$W)
    $all = @($W.Earlier); if (-not $all.Count) { return }
    for ($i = 0; $i -lt $all.Count; $i += $script:SIDataOutStateChunk) {
        $st = @(ConvertTo-SIDataOutEarlierState -W $W -Part @($all[$i..([Math]::Min($i + $script:SIDataOutStateChunk, $all.Count) - 1)]))
        if (-not $st.Count) { continue }
        [void](& $W.Store.Invoke (Get-SIDataOutStateWriteSql) ([ordered]@{ OutputId = $W.OutputId; RunId = $W.RunId; rows = (ConvertTo-Json -InputObject @($st) -Compress -Depth 4); gone = '[]' }) 'nonquery')
    }
}

function Invoke-SIDataOutContractGonePage {
    <#
        #914 WHAT WAS SENT BEFORE AND IS NOT IN THIS RUN'S ITEMS, a page at a time (cfg.DataOutItem by key): a disabled
        account's record or one of a report the newest run could not complete is HELD with its last values (never "no
        longer sent"); a record that is no longer in SecurityInsight's data gets ONE held row and then none; an out-of-scope
        record stays as it is. A CI (owner 2026-11-05, "never delete or stop sending") is never dropped: one the target has
        that is no longer in the data, or whose key another CI replaced, is sent RETIRED (u_si_state retired, u_action close,
        u_si_reason) on every run and its state row stays; only a CI row that was never delivered leaves the state.
        A finding the target has open whose CI another one replaced (W.Moved) is CLOSED under its old key, naming the new
        entry; after a complete batch its state row stays, marked as arrived, and gives no row again. Only when the new entry is open there (sent in this run, or
        before), or when the ledger was read and has the finding open under no id on the way (known there, or the new entry is
        closed); a new entry that is out of the output's scope takes the old one out of scope with it.
        Else it is held (W.MovedWaits, said at the end of the run).
        Returns @{ Rows; State; Gone (keys whose state row goes); Changes; Counts } or $null at the end.
        -Given: these state rows (ItemKey, RowHash, RowJson) instead of the next page (Read-SIDataOutReplacedCloses).
    #>
    param([Parameter(Mandatory)][hashtable]$W, [object[]]$Given)
    if ($PSBoundParameters.ContainsKey('Given')) { $rs = @($Given); if ($rs.Count -eq 0) { return $null } }
    else {
        if (-not $W.Store -or $W.PrevDone) { return $null }
        $take = [int]$W.PageSize
        $a = & $W.Store.Invoke (Get-SIDataOutStatePageSql) @{ OutputId = $W.OutputId; Take = $take; After = [string]$W.PrevAfter } 'reader'
        $rs = @(@($a) | Where-Object { $_ -is [System.Collections.IDictionary] }); $a = $null
        if ($rs.Count -eq 0) { $W.PrevDone = $true; return $null }
        $W.PrevAfter = [string]$rs[$rs.Count - 1]['ItemKey']
        if ($rs.Count -lt $take) { $W.PrevDone = $true }
    }
    $keys = [string[]]@($rs | ForEach-Object { [string]$_['ItemKey'] })
    $seen = Find-SIDataOutKeys -Set $W.Seen -Keys $keys
    $frz = Find-SIDataOutKeys -Set $W.FrozenSet -Keys $keys
    $frzL = $null; if ($W.ContainsKey('FrozenByList') -and $W.FrozenByList.Count) { $frzL = Find-SIDataOutKeys -Set $W.FrozenByList -Keys $keys }
    $car = Find-SIDataOutKeys -Set $W.CarrySet -Keys $keys
    $rows = New-Object System.Collections.Generic.List[object]; $state = New-Object System.Collections.Generic.List[object]; $gone = New-Object System.Collections.Generic.List[string]
    $chs = New-Object System.Collections.Generic.List[object]; $counts = New-SIDataOutActionCounts
    $mvKeys = New-Object System.Collections.Generic.List[string]   # the old keys this page closes
    $mvEnds = New-Object System.Collections.Generic.List[string]   # the old keys that end at the target with this page, each the first time
    $kinds = New-Object System.Collections.Generic.List[string]   # #1188 the count of each row (parallel to $rows)
    # a finding that is still open here and was missing in the last run(s): the target reads in how many (not readable = the general reason)
    $missing = @{}
    if ([string]$W.Grain -eq 'ci_finding' -and $W['DataInvoke']) {
        $ask = @($keys | Where-Object { -not $seen.Contains($_) })
        if ($ask.Count) {
            try { foreach ($m in @(& $W.DataInvoke (Get-SIDataOutMissingRunsSql) @{ KeyList = (ConvertTo-Json -InputObject $ask -Compress) } 'reader' | ForEach-Object { $_ })) { if ($m -is [System.Collections.IDictionary]) { $missing[[string]$m['ItemKey']] = [int]$m['AbsentRuns'] } } }
            catch { if (-not $W['MissingWarned']) { $W['MissingWarned'] = $true; & $W.Log 'WARN' ('{0}: it could not be read in how many runs a finding was missing ({1}) -- the target reads only that it is not in the data any more' -f $W.Label, $_.Exception.Message) } }
        }
    }
    # the findings whose CI another one replaced: the key each has there now, what the target has under it, what our ledger says
    $moved = @{}; $ledger = @{}; $ledgerRead = $true
    if ([string]$W.Grain -eq 'ci_finding' -and $W['Moved']) {
        foreach ($r in $rs) {
            $k = [string]$r['ItemKey']; $bar = $k.IndexOf('|')
            if ($bar -lt 1 -or $seen.Contains($k) -or -not $W.Moved.ContainsKey($k.Substring(0, $bar))) { continue }
            # a shortened key does not hold the whole finding: the row as sent does
            $full = $k
            if ($k.Length -ge 380) { try { $f0 = [string](ConvertFrom-Json -InputObject ([string]$r['RowJson'])).u_source_record_id; if ($f0.StartsWith($k.Substring(0, $bar + 1), [StringComparison]::Ordinal)) { $full = $f0 } } catch { } }
            $to = [string]$W.Moved[$k.Substring(0, $bar)]
            $moved[$k] = @{ Nr = $moved.Count; Old = $k.Substring(0, $bar); Finding = $full.Substring($bar + 1); Ci = $to; Key = (Get-SIDataOutItemKey -Grain 'ci_finding' -Item ([pscustomobject]@{ si_ci_id = $to; si_finding_key = $full.Substring($bar + 1) })) }
        }
        if ($moved.Count) {
            $nk = [string[]]@($moved.Values | ForEach-Object { $_['Key'] })
            $newState = Read-SIDataOutContractState -Store $W.Store -OutputId ([string]$W.OutputId) -Keys $nk
            $la = Read-SIDataOutReplacedLedger -W $W -Ask @($moved.Values); $ledger = $la.Open; $ledgerRead = $la.Read
            $newFrz = Find-SIDataOutKeys -Set $W.FrozenSet -Keys $nk; $newCar = Find-SIDataOutKeys -Set $W.CarrySet -Keys $nk
        }
    }
    foreach ($r in $rs) {
        $k = [string]$r['ItemKey']
        if ($seen.Contains($k)) { continue }
        # held this run because a value is longer than its column (or the old key of such a re-keyed record): never gone --
        # its state row stays as it is, and it goes on the next run once the column is wider
        if ($W.ContainsKey('CutHeldKeys') -and $W.CutHeldKeys -and $W.CutHeldKeys.Contains($k)) { if ($moved.ContainsKey($k)) { $W.MovedWaits = [long]$W.MovedWaits + 1 }; continue }
        $meta = Get-SIDataOutStateMeta -Prev ([pscustomobject]@{ Hash = [string]$r['RowHash']; Json = $(if ($r['RowJson'] -is [System.DBNull]) { '' } else { [string]$r['RowJson'] }) }) -Grain $W.Grain
        $isCi = ([string]$W.Grain -eq 'ci')
        # re-keyed: the new key's row carries u_si_replaces, and the old key gets its own row, closed, naming the entry that
        # replaces it -- below. A CI's old key NEVER leaves (owner 2026-11-05: "never delete or stop sending"); a vulnerable
        # item's leaves once that row arrived in a complete batch.
        $mv = $moved[$k]
        # told as replaced, and it arrived: no row any more. Its state row says so for as long as our own record of it can still
        # end (that would bring a second close), then it leaves
        if (-not $isCi -and $meta.Arrived) {
            $b1 = $k.IndexOf('|'); $named1 = ($b1 -gt 0 -and $W.ContainsKey('MovedNamed') -and $W.MovedNamed.Contains($k.Substring(0, $b1)))
            if (-not $W['ReplacedUnread'] -and $(if ($mv) { $ledgerRead -and -not $ledger.ContainsKey([int]$mv['Nr']) } else { -not $named1 })) { $gone.Add($k) }
            continue
        }
        $mvWait = ''; $mvClose = $false; $mvOut = $false; $tries = 0
        if ($W['ReplacedUnread'] -and -not $isCi -and $W.Replaced.Contains($k)) { $W.MovedWaits = [long]$W.MovedWaits + 1; continue }
        if ($mv) {
            # closed as replaced by an earlier run and still here = nobody could look whether it arrived: it goes again
            $again = ($meta.Base -eq 'closed' -and [string]$meta.Cells['u_close_reason'] -eq $script:SIDataOutReplacedCloseReason)
            # closed there with a reason of its own (solved, retired) -- not right any more when the finding is open under the new id
            $stale = ($meta.Base -eq 'closed' -and -not $again)
            # the target never got it, or has it out of scope: there is nothing to close
            if ($meta.Base -notin 'live', 'gone', 'closed') { $gone.Add($k); continue }
            $nk1 = [string]$mv['Key']; $newBase = (Get-SIDataOutStateMeta -Prev $newState[$nk1] -Grain 'ci_finding').Base
            # the target has the new entry OPEN: it went in this run, or an earlier complete batch brought it -- that is enough.
            # A new entry that is closed (or out of scope) says nothing about a weakness the ledger still has open
            $newClosed = $W.NewClosed.Contains($nk1) -or ($newBase -eq 'closed' -and -not $W.NewSent.Contains($nk1))
            $newOpen = -not $newClosed -and ($W.NewSent.Contains($nk1) -or $newBase -eq 'live'); $newHere = $newOpen -or $newClosed
            if ($stale) {
                $openHere = $W.NewSent.Contains($nk1) -or ($ledgerRead -and $ledger[[int]$mv['Nr']])
                if ($ledgerRead -and -not $openHere) { $gone.Add($k); continue }
                # open here: told as replaced once the target has the new entry open; until then its state row waits
                if (-not $openHere -or -not $newOpen -or $W.NewOut.Contains($nk1) -or $W.OldInUse.Contains([string]$mv['Old'])) { continue }
            }
            # the ledger knows the finding, and no id on the way has it open
            $over = $ledgerRead -and $ledger.ContainsKey([int]$mv['Nr']) -and -not $ledger[[int]$mv['Nr']]
            $newCarry = $newCar.Contains($nk1)
            if (-not $newCarry) { foreach ($cp in $W.CarryPrefixes) { if ($nk1.StartsWith([string]$cp, [StringComparison]::Ordinal)) { $newCarry = $true; break } } }
            if ($W.OldInUse.Contains([string]$mv['Old'])) { $mvWait = 'the entry has a new id, and the old id is still in use -- the target keeps what it has' }
            elseif ($again) {
                # it went before and nobody could check it: a limited number of times, then it is only said. Its state row stays:
                # in a run that can look at the table it goes once more, and leaves when it was seen to arrive
                if ($meta.Delivered -and $meta.Tries -ge $script:SIDataOutReplacedTries -and -not $W['CanCheck']) { $W.MovedUnchecked = [long]$W.MovedUnchecked + 1; continue }
                $tries = $(if ($meta.Delivered) { $meta.Tries + 1 } else { [Math]::Max(1, $meta.Tries) })
            }
            elseif ($W.NewWaits.Contains($nk1)) { $mvWait = 'the entry has a new id, and the new one ({0}) is not sent yet -- the target keeps what it has' -f $nk1 }
            elseif ($W.NewOut.Contains($nk1)) { $mvOut = $true }
            elseif ($newOpen) { }
            elseif (-not $newClosed -and -not $over -and $newFrz.Contains($nk1)) { $mvWait = 'the entry has a new id, and that one is disabled and left out by a setting -- the target keeps what it has' }
            elseif (-not $newClosed -and -not $over -and $newCarry) { $mvWait = 'the report that found it could not complete in the newest run -- the target keeps what it has' }
            elseif (-not $ledgerRead) { $mvWait = 'the entry has a new id, and it could not be read whether the finding is still open -- the target keeps what it has' }
            elseif ($ledger[[int]$mv['Nr']]) { $mvWait = 'the entry has a new id, and the finding is still open in SecurityInsight; the new one ({0}) is not open at the target -- the target keeps what it has' -f $nk1 }
            elseif ($newClosed) { }
            elseif ($newBase -eq 'out_of_scope') { $mvOut = $true }
            elseif (-not $ledger.ContainsKey([int]$mv['Nr'])) {
                # no record of it under either key says that it is over, and none may ever come: held a limited number of times,
                # then told as one that is no longer in the data -- never closed on it
                if ($meta.Base -eq 'gone' -or ($meta.Delivered -and $meta.Tries -ge $script:SIDataOutReplacedTries)) { $W.MovedUnknown = [long]$W.MovedUnknown + 1; $mv = $null }
                else {
                    $tries = $(if ($meta.Delivered) { $meta.Tries + 1 } else { [Math]::Max(1, $meta.Tries) })
                    $mvWait = 'the entry has a new id, and SecurityInsight has no record of the finding under any of its ids -- the target keeps what it has'
                }
            }
        }
        # the list of machines is not whole: a machine that is not in it is not known to be gone (the replaced ones are known)
        if ($isCi -and [string]$W['ListShort'] -and -not $W.Replaced.Contains($k)) { continue }
        $isCarry = $car.Contains($k)
        if (-not $isCarry) { foreach ($cp in $W.CarryPrefixes) { if ($k.StartsWith([string]$cp, [StringComparison]::Ordinal)) { $isCarry = $true; break } } }
        $now = 'gone'; $reason = 'not in SecurityInsight''s data any more -- the target keeps the record as it is; SecurityInsight sends no more rows for it'
        if ($missing.ContainsKey($k)) { $reason = 'not found in the last {0} run(s), and not closed in SecurityInsight yet -- the target keeps the record as it is' -f $missing[$k] }
        # the history names its CI as replaced, and that id is in use again: its state row stays, so that it can still be closed
        # when the id is given up
        $bar0 = $k.IndexOf('|'); $namedInUse = (-not $isCi -and $bar0 -gt 0 -and $W.ContainsKey('MovedNamed') -and $W.MovedNamed.Contains($k.Substring(0, $bar0)) -and -not ($W['Moved'] -and $W.Moved.ContainsKey($k.Substring(0, $bar0))))
        if ($namedInUse -and -not $missing.ContainsKey($k)) { $reason = 'another entry took over this one, and the old id is still in use; the finding is not in this run -- the target keeps the record as it is' }
        $ciRetire = ''
        if ($frz.Contains($k)) { $now = 'held'; $reason = 'the account or device is disabled and left out by a setting -- the target keeps what it has' }
        elseif ($isCarry) { $now = 'held'; $reason = 'the report that found it could not complete in the newest run -- the target keeps what it has' }
        elseif ($mvWait) { $now = 'held'; $reason = $mvWait }
        elseif ($mvOut) { $now = 'out_of_scope'; $reason = 'the entry has a new id, and the new one ({0}) is outside the output''s scope -- closed as out of scope' -f [string]$mv['Key'] }
        elseif ($mv) {
            $now = 'closed'; $mvClose = $true; if ($tries -lt 1) { $tries = 1 }
            $reason = 'replaced by {0} -- the entry has a new id; this one is closed because that one takes its place' -f $(if ($newHere) { [string]$mv['Key'] } else { [string]$mv['Ci'] })
        }
        elseif ($isCi -and $meta.Base -in 'live', 'closed', 'gone') {
            # A CI THE TARGET HAS IS NEVER LEFT AT ITS LAST 'active' ROW (owner 2026-11-05: "otherwise they dont know the
            # state"): a CI that is no longer in SecurityInsight's data -- or whose key another CI replaced -- is sent as
            # RETIRED with action close and the reason, on every run, and its state row stays. (A CI that is still in
            # sidata.Ci is an item of the run and never reaches here: it goes with its real state.)
            $now = 'closed'
            $by = ''; if ($W.Replaced.Contains($k) -and $W.ContainsKey('ReplacedBy') -and $null -ne $W.ReplacedBy -and $W.ReplacedBy.ContainsKey($k)) { $by = [string]$W.ReplacedBy[$k] }
            $ciRetire = $(if ($by) { 'replaced by {0} -- the same machine; use that CI' -f $by } elseif ($W.Replaced.Contains($k)) { 'replaced by another CI -- the same machine; use the CI that names this one in u_si_replaces' } else { $script:SIDataOutCiGoneReason })
            $reason = $ciRetire
        }
        if ($mv -and $now -eq 'held') { $W.MovedWaits = [long]$W.MovedWaits + 1 }
        # (a finding told as no longer in the data is still open at the target: it can go out of scope)
        $dec = Get-SIDataOutContractAction -Now $now -Base $(if ($now -eq 'out_of_scope' -and $meta.Base -eq 'gone') { 'live' } else { $meta.Base })
        if (-not $dec.Send) {
            # NEVER DELIVERED (base none): SecurityInsight never sent it, so its state row goes -- the one delete that is
            # left for a CI. A vulnerable item told already (a delivered gone row) leaves too; an out-of-scope record keeps its row.
            # (one whose CI was replaced, or when that could not be read, stays: it still has to be closed)
            if (($meta.Base -eq 'none' -and $now -eq 'gone') -or (-not $isCi -and $meta.Class -eq 'gone' -and $meta.Delivered -and -not $mv -and -not $namedInUse -and -not $W['ReplacedUnread'])) { $gone.Add($k) }
            continue
        }
        # held now, and not by the last complete batch: said once, in the output's line
        if ($now -eq 'held' -and $null -ne $frzL -and $frzL.Contains($k) -and -not ($meta.Delivered -and [string]$r['RowJson'] -match '"__a":"held"')) { $W.NewlyHeld = [long]$W.NewlyHeld + 1 }
        $row = ConvertTo-SIDataOutOrderedRow $meta.Cells
        if ($ciRetire) { if ($row.Contains($script:SIDataOutCiStateColumn)) { $row[$script:SIDataOutCiStateColumn] = 'retired' } }
        if ($mvClose) {
            $wasAt = $(if ([string]$row['u_state'] -eq $script:SIDataOutReplacedState) { [string]$row['u_closed_at'] } else { '' })
            $set = [ordered]@{ u_state = $script:SIDataOutReplacedState; u_close_reason = $script:SIDataOutReplacedCloseReason; u_closed_at = $(if ($wasAt) { $wasAt } else { ConvertTo-SIDataOutWireValue ([datetime]$W.Ctx.RunTime) }) }
            foreach ($c in $set.Keys) { if (@($W.Header) -contains $c) { $row[$c] = $set[$c] } }
        }
        $null = Set-SIDataOutEnvelope -Row $row -Output $W.OutputId -Action $dec.Action -BatchId ([string]$W.BatchId) -Reason $reason
        if ($ciRetire -or $mvClose) { $row['u_row_hash'] = Add-SIDataOutReasonToHash -Hash (Get-SIDataOutRowHashText -Row $row) -Reason $reason }
        # with the complete batch that carries this row (Invoke-SIDataOutSnowContract) its state row leaves (out of scope), or is
        # marked as arrived (closed as replaced)
        if ($mvOut -and $now -eq 'out_of_scope') { $gone.Add($k) }
        if ($mvClose) { $mvKeys.Add($k) }
        if (($mvClose -and -not $again) -or ($mvOut -and $now -eq 'out_of_scope')) { $mvEnds.Add($k) }
        # #1188 one 'held' row of a record no longer in SecurityInsight's data: kept open (the target keeps it), not held
        $kind = Get-SIDataOutCountKind -Now $now -Action $dec.Action
        $rows.Add($row); $kinds.Add($kind); Add-SIDataOutActionCount -Counts $counts -Action $kind
        $cells = [ordered]@{}; foreach ($ck2 in $row.Keys) { $cells[$ck2] = Get-SIDataOutRowText $row[$ck2] }
        $h = [string]$row['u_row_hash']; if (-not $h) { $h = Get-SIDataOutRowHashText -Row $row }
        $state.Add([ordered]@{ k = $k; h = $h; r = (ConvertTo-SIDataOutStateJson -Cells $cells -Class $dec.Class -Base $meta.Base -Action $dec.Action -Tries $(if ($mvClose -or ($mvWait -and $now -eq 'held')) { $tries } else { 0 })) })
        if (($ciRetire -or $mvClose) -and $meta.Class -ne 'closed') { $chs.Add([pscustomobject]@{ At = [datetime]::UtcNow; Action = 'closed'; ObjectName = $(if ($W.NameCol -and $cells.Contains($W.NameCol)) { [string]$cells[$W.NameCol] } else { '' }); ObjectKey = $k; Finding = ''; TargetKey = $k; Fields = $null; Reason = $reason; Error = '' }) }
        if ($now -in 'gone', 'out_of_scope') { $chs.Add([pscustomobject]@{ At = [datetime]::UtcNow; Action = $(if ($now -eq 'gone') { 'removed' } else { 'out of scope' }); ObjectName = $(if ($W.NameCol -and $cells.Contains($W.NameCol)) { [string]$cells[$W.NameCol] } else { '' }); ObjectKey = $k; Finding = ''; TargetKey = $k; Fields = $null; Reason = $reason; Error = '' }) }
    }
    @{ Rows = $rows.ToArray(); RowKinds = $kinds.ToArray(); State = $state.ToArray(); Gone = $gone.ToArray(); MovedClosed = $mvKeys.ToArray(); MovedEnds = $mvEnds.ToArray(); Changes = $chs.ToArray(); Counts = $counts }
}

function Add-SIDataOutContractCommit {
    <# What a page that LANDED leaves behind: its state rows (upserted), the state rows that go, its change log entries. #>
    param([Parameter(Mandatory)][hashtable]$W, $Page)
    if (-not $W.Store -or $W.WhatIf -or $null -eq $Page) { return }
    foreach ($s2 in @($Page.State)) { if ($s2) { $W.StateBuf.Add($s2) } }
    # the state rows that go are dropped only once the batch is COMPLETE (Invoke-SIDataOutSnowContract): a re-keyed record's
    # old key must stay until the row that names it in u_si_replaces is delivered
    if ($Page.ContainsKey('Gone')) { foreach ($g in @($Page.Gone)) { if ($g) { $W.ContractGone.Add([string]$g) } } }
    if ($Page.ContainsKey('MovedClosed')) { $W.MovedClosed = [long]$W.MovedClosed + @($Page.MovedClosed).Count; foreach ($d0 in @($Page.MovedClosed)) { if ($d0) { $W.ContractDone.Add([string]$d0) } } }
    foreach ($c in @($Page.Changes)) { if ($c) { $W.ChangeBuf.Add($c) } }
    if ($W.StateBuf.Count -ge $script:SIDataOutStateChunk -or $W.GoneBuf.Count -ge $script:SIDataOutStateChunk) { Write-SIDataOutCommits -W $W -State }
    if ($W.ChangeBuf.Count -ge $script:SIDataOutChangeChunk) { Write-SIDataOutCommits -W $W -Changes }
}

function Add-SIDataOutContractCounts {
    <# The page's counts into the session and the writer's result. #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Session, $Page)
    if ($null -eq $Page) { return }
    foreach ($a in @($Page.Counts.Keys)) { Add-SIDataOutActionCount -Counts $Session.Counts -Action $a -By ([long]$Page.Counts[$a]) }
    $c = $Page.Counts
    $W.Res.Rows += @($Page.Rows).Count
    $W.Res.Written += [int]$c['new']
    $W.Res.Updated += [int]$c['update'] + [int]$c['reopen'] - $(if ($Page.ContainsKey('Unchanged')) { [int]$Page.Unchanged } else { 0 })
    $W.Res.Unchanged += $(if ($Page.ContainsKey('Unchanged')) { [int]$Page.Unchanged } else { 0 })
    $W.Res.Removed += [int]$c['out_of_scope']
    # #1188 for the end line: the real holds of the contract (u_action held: no CI key, CI not delivered yet, a disabled or
    # not-completed source's record) and the rows kept open because they are not in this run -- two counts, two words
    if ($c.Contains('held') -and [long]$c['held'] -ne 0) { $W.Res['HeldItems'] = $(if ($W.Res.Contains('HeldItems')) { [long]$W.Res['HeldItems'] } else { 0L }) + [long]$c['held'] }
    if ($c.Contains('kept_open') -and [long]$c['kept_open'] -ne 0) { $W.Res['KeptOpen'] = $(if ($W.Res.Contains('KeptOpen')) { [long]$W.Res['KeptOpen'] } else { 0L }) + [long]$c['kept_open'] }
}

function Send-SIDataOutContractTestBatch {
    <#
        #914 (j) THE TEST BATCH: at most -Max rows of the first page, as their own batch '<run>:<output>:test' with
        u_si_mode = test (the importer never imports it) -- writing, the rows, the end row. Nothing is recorded as sent.
        Returns the test batch's state (complete | failed | held | '').
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Session, [AllowEmptyCollection()][object[]]$Items = @(), [int]$Max = 5)
    $s = $Session
    $t = @{}; foreach ($k in $s.Keys) { $t[$k] = $s[$k] }
    $t.BatchId = ('{0}:test' -f $s.BatchId); $t.Mode = 'test'; $t.BatchState = ''; $t.Counts = (New-SIDataOutActionCounts); $t.Sent = 0L; $t.Delta = 0L
    $t.Errors = (New-Object System.Collections.Generic.List[string]); $t.ImportSets = (New-Object System.Collections.Generic.List[string]); $t.NotAccepted = 0L; $t.Failed = ''; $t.BatchStarted = [datetime]::UtcNow
    if (-not (Open-SIDataOutSnowBatch -Session $t)) { & $W.Log 'WARN' ('{0}: the test batch could not start -- {1}' -f $W.Label, $t.StatusProblem); return '' }
    $saveBid = $W.BatchId; $W.BatchId = $t.BatchId
    try { $pg = Invoke-SIDataOutContractPage -W $W -Items @($Items) -NoState } finally { $W.BatchId = $saveBid }
    $rows = @(); if ($pg) { $rows = @($pg.Rows | Select-Object -First $Max) }
    # #1188 each row's count as the page counted it (kept open apart from held); the end row still says u_action held for both
    $tk = @(); if ($pg -and $pg.ContainsKey('RowKinds')) { $tk = @($pg.RowKinds) }
    for ($ti = 0; $ti -lt $rows.Count; $ti++) { Add-SIDataOutActionCount -Counts $t.Counts -Action $(if ($ti -lt $tk.Count -and $tk[$ti]) { [string]$tk[$ti] } else { [string]$rows[$ti]['u_action'] }) }
    $null = Send-SIDataOutSnowPage -Session $t -Rows $rows
    Close-SIDataOutSnowBatch -Session $t
    & $W.Log 'INFO' ('{0}: test batch {1} -- {2} row(s), {3} (u_si_mode = test: your importer never imports it)' -f $W.Label, $t.BatchId, $rows.Count, $t.BatchState)
    [string]$t.BatchState
}

function New-SIDataOutLengthNote {
    <#
        THE LONGEST VALUE PER COLUMN, NOTED WHILE THE SEND BUILDS ITS ROWS. The contract writer builds every row of the output on
        every run, so the daily ServiceNow check need not build them all again to know whether a value is longer than its column.
        One entry per column, no row kept; the same measure the check makes itself (Add-SISnowLengthMeasure), over the item pages.
        $null = not noted here (no settings database, or the ServiceNow helpers are not installed). Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Session)
    try {
        if (-not $W.Store -or $W.WhatIf -or $Session.Unavailable) { return $null }
        foreach ($f in 'New-SISnowLengthMeasure', 'Add-SISnowLengthMeasure', 'Write-SISnowLengthFigures') { if (-not (Get-Command -Name $f -ErrorAction SilentlyContinue)) { return $null } }
        $lim = @{}
        if ($Session.Check -and $Session.Check.Columns -and $Session.Check.Columns.Read) { $lim = Get-SISnowColumnLimits -Columns $Session.Check.Columns.Columns }
        @{ Measure = (New-SISnowLengthMeasure); Limits = $lim; Watch = (New-Object System.Diagnostics.Stopwatch); Failed = $false }
    } catch { $null }
}

function Add-SIDataOutLengthNote {
    <# One built page into the note (New-SIDataOutLengthNote), before it is sent. A failure ends the noting, said once; the send
       goes on exactly the same. Never throws. #>
    param([AllowNull()]$Note, [AllowNull()]$Page, [Parameter(Mandatory)][hashtable]$W)
    if ($null -eq $Note -or $Note.Failed -or $null -eq $Page) { return }
    try {
        $Note.Watch.Start()
        Add-SISnowLengthMeasure -Measure $Note.Measure -Rows @($Page.Rows) -NameCol ([string]$W.NameCol) -Limits $Note.Limits
        $Note.Watch.Stop()
    } catch {
        $Note.Failed = $true
        try { & $W.Log 'WARN' ('{0}: the longest value of each column is not noted this run ({1}) -- the send is not affected; the daily ServiceNow check uses the figures of an earlier send' -f $W.Label, $_.Exception.Message) } catch { }
    }
}

function Save-SIDataOutLengthNote {
    <# The note, recorded for the daily check (Write-SISnowLengthFigures). -Complete: every row was read. A send that stopped
       before its first page leaves nothing. Never throws, never changes the send. #>
    param([AllowNull()]$Note, [Parameter(Mandatory)][hashtable]$W, [Parameter(Mandatory)][hashtable]$Session, [bool]$Complete)
    if ($null -eq $Note -or $Note.Failed) { return }
    try {
        if (-not $Complete -and [long]$Note.Measure.Rows -eq 0) { return }
        $why = $(if ($Complete) { '' } else { 'the send stopped before every row was read' })
        $e = Write-SISnowLengthFigures -Store $W.Store -Output ([string]$W.OutputId) -Table ([string]$Session.Table) -Connector ([string]$Session.Connector) -Measure $Note.Measure -Complete:$Complete -Why $why `
                -DataRun (Get-SIDataOutDataRun -Store $W.Store) -Version (Get-SISnowSiVersion) -Seconds $Note.Watch.Elapsed.TotalSeconds
        if ($e) { & $W.Log 'WARN' ('{0}: the longest value of each column could not be recorded ({1}) -- the send is not affected; the daily ServiceNow check uses the figures of an earlier send' -f $W.Label, $e); return }
        & $W.Log 'INFO' ('{0}: the longest value of {1} column(s) noted over {2:N0} row(s) in {3:N1} s{4}' -f $W.Label, $Note.Measure.Columns.Count, [long]$Note.Measure.Rows, $Note.Watch.Elapsed.TotalSeconds,
            $(if ($Complete) { ' -- the daily ServiceNow check compares them with the columns' } else { (' -- {0}, so the daily ServiceNow check does not use them' -f $why) }))
    } catch { try { & $W.Log 'WARN' ('{0}: the longest value of each column could not be recorded ({1}) -- the send is not affected' -f $W.Label, $_.Exception.Message) } catch { } }
}

function Invoke-SIDataOutSnowContract {
    <#
        #914 ONE CONTRACT OUTPUT, ONE RUN (Invoke-SIDataOutWriter's ServiceNow branch): the request (a resync or a test
        batch), the scope, the session (the check; then the stale batches ended and the last batch's import result read
        back; then the writing row), every page of items with its rows, what was sent before and is not in this run's items,
        the end row. Returns the destination's answer (@{ Ok; Held; Reason; Errors; Target }).
    #>
    param([Parameter(Mandatory)][hashtable]$W, [scriptblock]$SnowConnect,
          # #1044 (2) THE FULL-DATA PRE-FLIGHT: with -MeasureInto (New-SISnowLengthMeasure) every page is built exactly as the push
          # builds it (the scope, the action, the map, the envelope) and MEASURED -- no session, no batch, no row sent, no state
          # read for sending and none written. -MeasureLimits: the column lengths (column, lower case -> max) for the counts.
          # -MeasureUntil (UTC): a time limit -- past it no further page is built and the answer is Ok = $false, TimedOut = $true.
          $MeasureInto, [System.Collections.IDictionary]$MeasureLimits, [datetime]$MeasureUntil = [datetime]::MaxValue)
    $e = $W.Entry; $out = [string]$e.output
    if (-not $W.ContainsKey('CutHeldKeys') -or $null -eq $W.CutHeldKeys) { $W.CutHeldKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
    if (-not $W.ContainsKey('Replaced') -or $null -eq $W.Replaced) { $W.Replaced = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
    # a re-keyed CI's old key -> the key that replaces it (its own retired row names it)
    if (-not $W.ContainsKey('ReplacedBy') -or $null -eq $W.ReplacedBy) { $W.ReplacedBy = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal) }
    # the CIs that another one replaced (Read-SIDataOutReplacedFindings), and what the run does with the new entries
    $W.Moved = $null; $W.MovedTo = $null; $W.MovedPath = @{}; $W.ReplacedUnread = $false; $W.UnreadWaits = 0L; $W.ContractDone = (New-Object System.Collections.Generic.List[string]); $W.MovedClosed = 0L; $W.MovedWaits = 0L; $W.Earlier = @(); $W.EarlierMark = ''; $W.EarlierDone = $false; $W.ReplacedOpen = 0L
    $W.MovedUnchecked = 0L; $W.MovedUnknown = 0L; $W.NewOpen = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase))
    foreach ($sn0 in 'NewWaits', 'NewSent', 'NewClosed', 'NewOut', 'OldInUse', 'MovedNamed') { $W[$sn0] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    $spec = Get-SIDataOutContractSpec -Output $out
    # the contract's columns are always sent, whatever a customer's change to the map removed (they are checked against the
    # staging table like every other column: one that is missing there HOLDS the push)
    # Get-SIDataOutContractColumns answers ONE list (return , ...): assigned first, then enumerated
    $cc = Get-SIDataOutContractColumns -Output $out
    $W.Header = [string[]]@(@($W.Header) + @($cc | Where-Object { @($W.Header) -notcontains $_ }))
    # the request: SI_DataOut_ServiceNowRequest = '<resync|test>:<token>' -- carried out once (a complete batch records it)
    $req = ConvertFrom-SIDataOutRequest -Value ([string](Get-Variable -Name SI_DataOut_ServiceNowRequest -Scope Global -ValueOnly -ErrorAction SilentlyContinue))
    if ($req.Problem) { & $W.Log 'WARN' ('{0}: {1}' -f $W.Label, $req.Problem) }
    $reqDone = $false
    if ($req.Kind -and $W.Store) {
        # #1729: the store answers its rows as ONE array object -- unrolled first (until 3.1.105 the answer was never seen, and a
        # finished request was carried out at every run). Not readable = not carried out THIS run: never everything again on a guess.
        try {
            $ra = @(& $W.Store.Invoke (Get-SIDataOutRequestDoneSql) @{ OutputId = $out; Token = $req.Token } 'reader' | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }) | Select-Object -First 1
            if ($null -eq $ra) { throw 'the settings database gave no answer' }
            $reqDone = ([int]$ra['Done'] -eq 1)
        } catch {
            $reqDone = $true
            & $W.Log 'WARN' ('{0}: whether the request {1} ({2}) was carried out already could not be read ({3}) -- it is not carried out this run; the next run asks again' -f $W.Label, $req.Kind, $req.Token, $_.Exception.Message)
        }
    } elseif ($req.Kind) { & $W.Log 'WARN' ('{0}: the request {1} needs the settings database -- not carried out' -f $W.Label, $req.Kind); $reqDone = $true }
    $W.Resync = ($req.Kind -eq 'resync' -and -not $reqDone)
    $wantTest = ($req.Kind -eq 'test' -and -not $reqDone)
    # the scope this output receives (#274) -- a scope that cannot be read FAILS the output: a scope set by an Admin never
    # silently becomes "everything"
    $W.Scope = Get-SIOutputScope -Destination ([string]$spec.Scope)
    & $W.Log 'INFO' ('{0}: scope {1} ({2})' -f $W.Label, (Get-SIOutputScopeText $W.Scope), $spec.Scope)
    # #1047 the closed pass reads only the closed findings this output has a state row for, when the scope leaves every
    # other one out anyway (the pilot, 2026-11-01: 778,211 closed lifecycle rows read in 5,000-row pages, ~4 h, for no row)
    $cur = $W.Cursor
    if ($spec.Grain -eq 'ci_finding' -and $cur -and $cur.Invoke -and $cur.Stage -and [string]$cur.Phase -eq 'start' -and [string]$cur.Grain -eq 'ci_finding' -and $W.Store -and $W.Store.Invoke -and
        -not ($cur.ContainsKey('NoClosedKeys') -and $cur.NoClosedKeys) -and (Test-SIDataOutScopeLeavesClosedOut -Scope $W.Scope)) {
        $cur.ClosedKeys = @{ Store = $W.Store; OutputId = $out; Set = $null }
        & $W.Log 'INFO' ('{0}: the scope leaves out every closed finding read without its document -- the closed pass reads only those sent before' -f $W.Label)
    }
    # (g) the CI reference check: on when the CI output is switched on in this install
    $W.CiCheck = $false; $W.CiScope = $null
    if ($spec.Grain -eq 'ci_finding' -and $W.Store) {
        # Get-SIDataOutCatalog answers ONE list (return , ...): assigned first, then enumerated
        $ciEntry = $null; try { $cat = Get-SIDataOutCatalog; $ciEntry = @($cat | Where-Object { [string]$_.output -eq 'servicenow-ci' }) | Select-Object -First 1 } catch { $ciEntry = $null }
        if ($ciEntry -and (Test-SIDataOutSwitchedOn -Entry $ciEntry -Edition 'pro')) {
            $W.CiCheck = $true
            # #1055 the CI output's scope: a vulnerable item whose CI it leaves out is out of scope too (a scope that cannot
            # be read FAILS the output, as the output's own scope)
            $W.CiScope = Get-SIOutputScope -Destination 'cmdb-servicenow'
            if ($null -ne $W.CiScope) { & $W.Log 'INFO' ('{0}: the CI output''s scope applies to the vulnerable items'' CIs: {1}' -f $W.Label, (Get-SIOutputScopeText $W.CiScope)) }
        }
        else { & $W.Log 'INFO' ('{0}: the CI output is switched off -- the vulnerable items are sent without the check that their CI was delivered first' -f $W.Label) }
    }
    if ($null -ne $MeasureInto) {
        # the batch id a push carries (its length counts like every other value); nothing is opened or written
        if (Get-Command -Name Get-SISnowBatchId -ErrorAction SilentlyContinue) { try { $W.BatchId = [string](Get-SISnowBatchId -RunId $W.RunId -Output $out) } catch { } }
        $mp = 0L
        while ($null -ne ($mpg = Get-SIDataOutNextPage -Cursor $W.Cursor)) {
            if ([datetime]::UtcNow -ge $MeasureUntil) { return [pscustomobject]@{ Ok = $false; Why = 'the time limit was reached before every row was read'; Pages = $mp; Rows = [long]$MeasureInto.Rows; Measured = $false; TimedOut = $true } }
            $mr = Invoke-SIDataOutContractPage -W $W -Items @($mpg.Items) -NoState; $mpg = $null
            if ($null -ne $mr) { $mp++; Add-SISnowLengthMeasure -Measure $MeasureInto -Rows @($mr.Rows) -NameCol ([string]$W.NameCol) -Limits $MeasureLimits }
            $mr = $null
        }
        & $W.Log 'INFO' ('{0}: measured {1:N0} row(s) in {2:N0} page(s) against the column lengths -- nothing sent' -f $W.Label, [long]$MeasureInto.Rows, $mp)
        return [pscustomobject]@{ Ok = $true; Why = ''; Pages = $mp; Rows = [long]$MeasureInto.Rows; Measured = $true }
    }
    # the prelude runs inside Open-SIDataOutSnowSession (dynamic scope): its variables carry names no caller uses
    $__siContractLog = $W.Log; $__siContractRes = $W.Res; $__siContractProg = $(if ($W.ContainsKey('Progress')) { $W.Progress } else { $null })
    $prelude = {
        param($sess)
        $null = Stop-SIDataOutStaleBatches -Session $sess -Log $__siContractLog
        # #1043 the last batch's import result, read back: its own phase
        Step-SIDataOutProgress -Progress $__siContractProg -Phase readback
        $fb = Read-SIDataOutBatchFeedback -Session $sess -Log $__siContractLog
        Step-SIDataOutProgress -Progress $__siContractProg -Phase read
        if ($fb -and $fb.Errors -gt 0) { $__siContractRes['ImportErrors'] = [long]$fb.Errors; $__siContractRes['ImportErrorBatch'] = [string]$fb.BatchId }
        elseif ($fb -and $null -eq $fb.Counts) { $__siContractRes['ImportUnread'] = ('what your ServiceNow import did with batch {0} could not be read: {1}' -f [string]$fb.BatchId, [string]$fb.Note) }
    }
    $mode = $(if ($W.Resync) { 'resync' } else { 'live' })
    $sn = Open-SIDataOutSnowSession -Entry $e -Header $W.Header -Soft ([string[]]@(Get-SIOutputSoftColumns -Map $W.Map)) -Store $W.Store -SnowConnect $SnowConnect -Here $PSScriptRoot -RunId $W.RunId -Mode $mode `
            -RequestToken $(if ($W.Resync) { $req.Token } else { '' }) -Prelude $prelude -NoBatch:$wantTest
    $W.Target = [string]$sn.Table; $W.Snow = $sn; $W.BatchId = [string]$sn.BatchId
    # #1367 a column on by default that the task tables do not have yet is not sent -- so it is not compared either: a task whose
    # only change is a value ServiceNow cannot receive is not sent again (no update of every task because this release added
    # columns); once the ServiceNow team adds the column, each task goes once with it
    if ($W.Grain -in 'remediation_task', 'remediation_task_finding' -and $sn -and $sn.ContainsKey('SoftMissing') -and @($sn.SoftMissing).Count) {
        $W.Volatile = [string[]]@(@($W.Volatile) + @($sn.SoftMissing) | Select-Object -Unique)
    }
    if ($W.Resync) { & $W.Log 'INFO' ('{0}: a full resync was asked for ({1}) -- every record in scope is sent as new' -f $W.Label, $req.Token) }
    $first = $null
    if ($wantTest -and -not $sn.StatusOk) { & $W.Log 'WARN' ('{0}: a test batch was asked for, but it needs the staging status table -- not sent' -f $W.Label) }
    if ($wantTest) {
        $first = Get-SIDataOutNextPage -Cursor $W.Cursor
        if ($sn.StatusOk -and -not $sn.Failed -and -not $sn.Held) {
            $tsave = $sn.RequestToken; $sn.RequestToken = $req.Token
            $null = Send-SIDataOutContractTestBatch -W $W -Session $sn -Items @(if ($first) { $first.Items })
            $sn.RequestToken = $tsave
        }
        if ($sn.StatusOk) { $null = Open-SIDataOutSnowBatch -Session $sn }
    }
    # #912: a run that stopped mid-push never wrote its end row -- what it recorded as sent goes again in THIS batch
    if ($sn.BatchState -eq 'writing' -and $W.Store) {
        $no = Reset-SIDataOutOrphanState -Store $W.Store -OutputId $out -RunId $W.RunId -Connector ([string]$e.connector)
        if ($no -gt 0) { & $W.Log 'WARN' ('{0}: {1} row(s) of an earlier run that stopped before its batch was complete go again in this batch' -f $e.label, $no) }
    }
    Read-SIDataOutReplacedFindings -W $W -Session $sn
    # how much would change at the target, before the first row: above the limit nothing goes until a person let it go
    Invoke-SIDataOutLargeChangeStop -W $W -Session $sn
    # #1043 the batch has its row: the progress is recorded there from here (batched), and once now
    $prog = $__siContractProg
    if ($prog -and $sn.BatchState -eq 'writing' -and -not $W.WhatIf) { Set-SIDataOutProgressBatch -Progress $prog -Store $W.Store -BatchId ([string]$sn.BatchId); Write-SIDataOutProgress -Progress $prog }
    $send = {
        param($pg)
        if ($null -eq $pg) { return }
        if ($sn.Failed -or $sn.Unavailable) { $sn.Delta += @($pg.Rows).Count; return }
        Step-SIDataOutProgress -Progress $prog -Phase send
        $sent0 = [long]$sn.Sent
        $pr = Send-SIDataOutSnowPage -Session $sn -Rows @($pg.Rows) -HoldCutRows
        # rows held because a value is longer than its column: left out of the page -- never counted as sent, never
        # recorded (no state row: they go again, as new or changed, on the next run), named in the run's reason
        if ($pr.PSObject.Properties['HeldIndex'] -and @($pr.HeldIndex).Count) {
            $sel = Set-SIDataOutRowsHeld -W $W -Page $pg -Held ([int[]]@($pr.HeldIndex))
            $pg = $sel.Page
            if (-not $sn.ContainsKey('CutHeldNames') -or $null -eq $sn.CutHeldNames) { $sn.CutHeldNames = New-Object System.Collections.Generic.List[string] }
            foreach ($nm in @($sel.HeldNames)) { if ($nm -and $sn.CutHeldNames.Count -lt 5) { $sn.CutHeldNames.Add([string]$nm) } }
        }
        Add-SIDataOutContractCounts -W $W -Session $sn -Page $pg
        # #1043 counted in memory: the rows the target took, the rows this page holds (u_action held, the push held, or --
        # #1042 -- a row held for a value too long for its column)
        $cutN = $(if ($pr.PSObject.Properties['HeldIndex']) { @($pr.HeldIndex).Count } else { 0 })
        # #1188 a row sent 'held' because its finding is not in this run is KEPT OPEN (sent), never counted held -- unless the
        # push held the page (then nothing of it was sent)
        if ($prog) { Step-SIDataOutProgress -Progress $prog -PagesSent 1 -RowsSent ([long]$sn.Sent - $sent0) -RowsHeld ([long]$pg.Counts['held'] + $cutN + $(if ($pr.Held) { @($pg.Rows).Count } else { 0 })) -RowsKeptOpen $(if ($pr.Held -or -not $pg.Counts.Contains('kept_open')) { 0L } else { [long]$pg.Counts['kept_open'] }) }
        # a page that LANDED WHOLE is recorded; a held page, or one with rows not accepted, is not (the batch ends failed or
        # held and its rows go again)
        if ($pr.Ok -and @($pr.Errors).Count -eq 0) {
            Add-SIDataOutContractCommit -W $W -Page $pg
            # what LANDED, for the run record of a batch a later page held
            $W.SentWritten += [int]$pg.Counts['new']; $W.SentUpdated += [int]$pg.Counts['update'] + [int]$pg.Counts['reopen']
        }
    }
    $pgIn = $first
    # the longest value per column, noted from the rows as they are built (the daily ServiceNow check reads it)
    $lenNote = New-SIDataOutLengthNote -W $W -Session $sn; $allRead = $false
    # #1043 a push that is over (failed / held / rows not accepted) is said AT ONCE and reads no further page
    $nPages = 0L
    while ($true) {
        if (Write-SIDataOutSnowStop -Session $sn -Log $W.Log -Label $W.Label -Pages $nPages) { break }
        if ($null -eq $pgIn) {
            Step-SIDataOutProgress -Progress $prog -Phase read
            $pgIn = Get-SIDataOutNextPage -Cursor $W.Cursor
            if ($null -eq $pgIn) { $allRead = $true; break }
        }
        Step-SIDataOutProgress -Progress $prog -Phase build -RowsRead (@($pgIn.Items).Count)
        if ($pgIn.ContainsKey('FrozenByList') -and @($pgIn.FrozenByList).Count -and $W.ContainsKey('FrozenByList')) { $null = Add-SIDataOutKeys -Set $W.FrozenByList -Keys ([string[]]@($pgIn.FrozenByList)) }
        $r = Invoke-SIDataOutContractPage -W $W -Items @($pgIn.Items) -Frozen ([string[]]@($pgIn.Frozen)); $pgIn = $null
        if ($prog -and $null -ne $r) { Step-SIDataOutProgress -Progress $prog -ItemsBuilt (@($r.Rows).Count) }
        if ($null -ne $r) { $nPages++ }
        Add-SIDataOutLengthNote -Note $lenNote -Page $r -W $W
        & $send $r
        $r = $null
    }
    Write-SIDataOutProgress -Progress $prog
    Save-SIDataOutLengthNote -Note $lenNote -W $W -Session $sn -Complete $allRead
    # what was sent before and is not in this run's items
    $W.PrevAfter = ''; $W.PrevDone = $false
    $W['ListShort'] = $(if ($allRead) { Get-SIDataOutListShort -W $W } else { '' })
    if ($W['ListShort']) { $W.Res['ListShort'] = [string]$W['ListShort'] }
    if ($allRead) { Add-SIDataOutEarlierReplaced -W $W }
    while (-not (Write-SIDataOutSnowStop -Session $sn -Log $W.Log -Label $W.Label -Pages $nPages)) {
        Step-SIDataOutProgress -Progress $prog -Phase build
        # did this run see its own rows arrive? (a close that could not be checked before is worth sending again then)
        $W['CanCheck'] = [bool]($sn.ContainsKey('ReadBackDone') -and $sn.ReadBackDone -and -not (Test-SIDataOutSnowNotChecked -Session $sn))
        if ($null -eq ($g = Invoke-SIDataOutContractGonePage -W $W)) { break }
        if ($prog) { Step-SIDataOutProgress -Progress $prog -ItemsBuilt (@($g.Rows).Count) }
        $nPages++
        & $send $g; $g = $null
    }
    # #1043 stopped: what was built and not accepted is NOT SENT (counted on the run record; never recorded as sent)
    if ($sn.ContainsKey('StopSaid') -and $sn.StopSaid) { $W.Res['NotSent'] = [long][Math]::Max(0, [long]$sn.Delta - [long]$sn.Sent); $W.Res['StoppedAfterPages'] = $nPages }
    Step-SIDataOutProgress -Progress $prog -Phase close
    $dw = Close-SIDataOutSnowSession -Session $sn
    # the state rows that go (told already / re-keyed): only after a COMPLETE batch (or, without a staging status table,
    # a run in which every row landed)
    $whole = ($sn.BatchState -eq 'complete') -or (-not $sn.StatusTable -and -not $sn.Failed -and -not $sn.Held -and $sn.Errors.Count -eq 0 -and $sn.NotAccepted -eq 0)
    # and only when somebody could look whether the rows arrived: else they stay, and are looked at again on the next run
    if ($whole -and -not (Test-SIDataOutSnowNotChecked -Session $sn) -and $W.Store -and -not $W.WhatIf) {
        # a key that got its last row in this batch: that row is stored first, then taken out (one write would put it back)
        if ($W.ContractGone.Count -gt 0 -or $W.ContractDone.Count -gt 0) { Write-SIDataOutCommits -W $W -State -Changes }
        try {
            for ($d1 = 0; $d1 -lt $W.ContractDone.Count; $d1 += $script:SIDataOutStateChunk) {
                $part = $W.ContractDone.GetRange($d1, [Math]::Min($script:SIDataOutStateChunk, $W.ContractDone.Count - $d1)).ToArray()
                [void](& $W.Store.Invoke (Get-SIDataOutReplacedDoneSql) ([ordered]@{ OutputId = $W.OutputId; KeyList = (ConvertTo-Json -InputObject ([string[]]$part) -Compress) }) 'nonquery')
            }
        } catch { & $W.Log 'WARN' ('{0}: that findings closed under their old id arrived could not be recorded ({1}) -- the next run sends those once more' -f $W.Label, $_.Exception.Message) }
        foreach ($g2 in $W.ContractGone) { $W.GoneBuf.Add($g2) }
    }
    # what was sent earlier is taken in once: done with this complete batch. When nobody could look whether the rows arrived,
    # it is done on the next run, which finds each of them with a state row of its own
    if ($whole -and $W.EarlierMark -and $W.Store -and -not $W.WhatIf -and (-not @($W.Earlier).Count -or -not (Test-SIDataOutSnowNotChecked -Session $sn))) {
        try { [void](& $W.Store.Invoke (Get-SIDataOutEarlierMarkSql) @{ Mark = [string]$W.EarlierMark; Value = 'done' } 'nonquery') }
        catch { & $W.Log 'WARN' ('{0}: that the findings sent earlier for replaced entries are done could not be recorded ({1}) -- the next run looks again, and sends none of them twice' -f $W.Label, $_.Exception.Message) }
    }
    if ($whole -and -not $W.WhatIf) { Complete-SIDataOutLargeChange -W $W }
    if ($whole -and [long]$W.MovedClosed -gt 0) { & $W.Log 'INFO' ('{0}: {1:N0} finding(s) closed at the target under their old id: another entry replaced theirs' -f $W.Label, [long]$W.MovedClosed) }
    # #1729 a full resync that went through WITHOUT a staging status table has no batch row: the request is recorded as carried out
    # all the same (the batch id, the mode and the token -- no counts, no end time: nothing reads it as a batch of rows), else
    # every later run would send everything as new again
    if ($whole -and $W.Resync -and -not $sn.StatusTable -and -not $sn.Unavailable -and $W.Store -and -not $W.WhatIf) { Write-SIDataOutBatchRecord -Session $sn -State complete }
    # #928: the CI push is THE route into the ServiceNow CMDB -- its result feeds the ServiceNow CMDB guard (instance not
    # reachable = halted, rows not accepted = held); a complete batch clears them
    if ($out -eq 'servicenow-ci' -and -not $W.WhatIf) { $null = Invoke-SIDataOutSnowGuards -Session $sn -Complete ([bool]$whole) -Log $W.Log }
    # owner 2026-12-03: a push held as a whole is told at once (guard event + mail); a push that went through clears it
    if (-not $W.WhatIf) {
        if ($sn.Held -and [long]$sn.Delta -eq 0) { $sn['Waiting'] = Get-SIDataOutWaitingRows -Cursor $W.Cursor }
        $said = @(Invoke-SIDataOutSnowHoldGuard -Session $sn -Log $W.Log)
        # told = the report went out; until then every run tells it again
        if ($sn['LargeChange'] -and $sn.LargeChange.Tell -and @($said | Where-Object { $_ -and $_.PSObject.Properties['Telemetry'] -and [string]$_.Telemetry.State -eq 'sent' }).Count) { Save-SIDataOutHeldMark -W $W -Told }
    }
    $dw
}

function Invoke-SIDataOutSnowGuards {
    <#
        #928: the ServiceNow CMDB guard on the one ServiceNow route. The CI output's push result
        (ConvertTo-SIGuardServiceNowPushResult) -> Get-SIGuardCallsForServiceNowCmdb -Result -> Invoke-SIGuardCalls. When
        the push reached ServiceNow, both checks count as checked: a complete batch (-Complete) clears an open episode.
        -Common: the guard calls' shared arguments (tests); default the data-out engine and the Pro settings database.
        Nothing when the guards are not loaded (a Community run). Never throws. Returns the trips' results.
    #>
    param([Parameter(Mandatory)][hashtable]$Session, [bool]$Complete = $false, [scriptblock]$Log, [hashtable]$Common)
    if (-not (Get-Command -Name Invoke-SIGuardCalls -ErrorAction SilentlyContinue) -or -not (Get-Command -Name ConvertTo-SIGuardServiceNowPushResult -ErrorAction SilentlyContinue)) { Write-Warning 'Safety checks: the program part that records them (engine/_shared/SI-Guard.ps1) is not loaded, so the Guards page does not show what was checked here.'; return @() }
    try {
        $res = ConvertTo-SIGuardServiceNowPushResult -Session $Session
        $calls = @(Get-SIGuardCallsForServiceNowCmdb -Result $res)
        if (-not $Common) { $Common = @{ Engine = 'data-out'; Invoke = (Get-SIGuardProInvoke) } }
        if ($res.Reached) {
            $checked = @(@{ GuardId = 'cmdb.servicenow.unreachable'; Detail = 'ServiceNow was reached and the batch was sent.' },
                         @{ GuardId = 'cmdb.servicenow.create-gate'; Detail = 'ServiceNow accepted every row of the batch.' })
            return @(Invoke-SIGuardCalls -Calls $calls -Common $Common -Checked $checked -Complete $Complete)
        }
        @(Invoke-SIGuardCalls -Calls $calls -Common $Common)
    } catch {
        if ($Log) { & $Log 'WARN' ('the ServiceNow CMDB guard could not be told the push result ({0}) -- the push itself is not affected' -f $_.Exception.Message) }
        @()
    }
}

function Get-SIDataOutWaitingRows {
    <#
        How many rows wait behind a push that was held BEFORE its first page (#1043: then no page is read, so nothing was
        counted): the items in hand, else the row count of the output's table from the catalogue (no read of the rows, an
        estimate: About). Rows -1 = not known. All rows of the output, new, changed or not: none of them was compared yet.
        Never throws.
    #>
    param([hashtable]$Cursor)
    try {
        if ($Cursor) {
            if ($null -ne $Cursor.Items) { return [pscustomobject]@{ Rows = [long]@($Cursor.Items).Count; About = $false } }
            if ($Cursor.Phase -eq 'gen') { return [pscustomobject]@{ Rows = [long]$Cursor.Total; About = $false } }
            $sql = Get-SIDataOutGrainCountSql -Grain ([string]$Cursor.Grain)
            if ($sql -and $Cursor.Invoke) {
                $n = & $Cursor.Invoke $sql @{} 'scalar'
                if ($null -ne $n -and -not ($n -is [System.DBNull]) -and [long]$n -ge 0) { return [pscustomobject]@{ Rows = [long]$n; About = $true } }
            }
        }
    } catch { }
    [pscustomobject]@{ Rows = -1L; About = $false }
}

function Get-SIDataOutSnowHoldAlert {
    <#
        PURE. (owner 2026-12-03: a customer's remediation-task pushes were held on every run for a week and nobody was told.)
        A ServiceNow session after its close -> what the hold alert says: @{ Held (the WHOLE push was held -- by the check
        before the run or a page check that held the rest of the push; rows held only for a value too long for its column are
        NOT a whole-push hold: the rest was sent, the run and the check record say so; and NOT when no data-out connector is
        switched on -- the install's choice, the same rule as the check's record in Open-SIDataOutSnowSession, ConnectorChosen;
        3.1.78: also a push that STOPPED because the read-back found the rows EMPTY -- a mapping by label, Session.LandedEmpty;
        3.1.79: or because the row it sent is not in the import set by its key -- Session.ReadBackNotFound);
        Ok (the push went through: not held, not failed, Pro installed -- an open alert can clear); Subject (the output's label
        ONLY -- the episode is the output's, so pointing the setting at another table and pushing there clears it); Detail
        (plain words: the table, what holds it, nothing was sent, the rows go on the next run); HeldCount (rows built and not
        sent, when known; 0 = not known -- the guard's 'held' is the whole push either way) }.
    #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $s = $Session
    $label = [string]$s.Entry.label
    if (-not $label) { $label = [string]$s.Entry.output }
    $table = [string]$s.Table
    $notChosen = $s.ContainsKey('ConnectorChosen') -and -not $s.ConnectorChosen
    $held = [bool]$s.Held -and -not $s.Unavailable -and -not $notChosen
    # 3.1.78: a push that STOPPED at push time because ServiceNow needs a change -- the read-back found the rows EMPTY (a mapping
    # by column LABEL the check before the run did not see). Its batch ends failed, not held, but nothing more is sent until
    # someone changes the table in ServiceNow: the same alert. A transient failure (a timeout, a 5xx) is NOT named here: the
    # next run retries it without anyone acting.
    $stop = $(if ($s.ContainsKey('LandedEmpty') -and $s.LandedEmpty -and -not $s.Unavailable -and -not $notChosen) { $s.LandedEmpty } else { $null })
    # 3.1.79 review: a push that STOPPED because the row we sent is not in the import set by its key (Session.ReadBackNotFound)
    # -- the next run stops at the same row, so it is the same alert; never a mapping claim.
    $lost = $(if ($s.ContainsKey('ReadBackNotFound') -and $s.ReadBackNotFound -and -not $s.Unavailable -and -not $notChosen) { $s.ReadBackNotFound } else { $null })
    # 3.1.77 review round 2 (reviewer R): 'went through' = nothing held, failed or not accepted -- rows ServiceNow refused, an error
    # of the push or a batch that ended failed never clears an open alert
    $notAcc = $(if ($s.ContainsKey('NotAccepted')) { [long]$s.NotAccepted } else { 0L })
    $errN = $(if ($s.ContainsKey('Errors') -and $null -ne $s.Errors) { @($s.Errors).Count } else { 0 })
    $ok = (-not $s.Held) -and (-not $s.Failed) -and (-not $s.Unavailable) -and $notAcc -eq 0 -and $errN -eq 0 -and ([string]$s.BatchState -ne 'failed')
    # accepted and not checked is no proof that the push is right again: it raises no alarm and ends none
    if (Test-SIDataOutSnowNotChecked -Session $s) { $ok = $false }
    $detail = ''
    if ($held) {
        $hc = $(if ($s.ContainsKey('HoldCheck') -and $s.HoldCheck) { $s.HoldCheck } else { $s.Check })
        $probs = @()
        if ($hc -and $hc.PSObject.Properties['Compare'] -and $hc.Compare) {
            $probs = @(@($hc.Compare.Problems) | Where-Object { $_ -and [string]$_.Text } | ForEach-Object { [string]$_.Text })
        }
        if ($probs.Count) {
            $cause = (@($probs) | Select-Object -First 10) -join '; '
            if ($probs.Count -gt 10) { $cause += (' (and {0} more)' -f ($probs.Count - 10)) }
        }
        elseif ($hc -and [string]$hc.Summary) { $cause = [string]$hc.Summary }
        else { $cause = [string]$s.Reason }
        $cause = $cause.Trim().TrimEnd('.')
        $sentBefore = [long]$s.Sent
        $what = $(if ($sentBefore -gt 0) { 'Nothing more was sent from this output after the first {0} row(s)' -f $sentBefore } else { 'Nothing was sent from this output' })
        # held before the first page: no row was built, so the number comes from what waits (Get-SIDataOutWaitingRows)
        if ($sentBefore -eq 0 -and [long]$s.Delta -eq 0 -and $s.ContainsKey('Waiting') -and $s.Waiting) {
            $what += $(if ([long]$s.Waiting.Rows -ge 0) { [string]::Format([Globalization.CultureInfo]::InvariantCulture, ': {0}{1:N0} row(s) wait, none of them compared or sent', $(if ($s.Waiting.About) { 'about ' } else { '' }), [long]$s.Waiting.Rows) } else { ' (how many rows wait could not be counted)' })
        }
        $detail = ('{0}: the push to the ServiceNow Import Set table {1} was held -- {2}. {3}; the rows go on the next run once this is fixed.' -f $label, $(if ($table) { $table } else { '(not set)' }), $cause, $what)
    }
    elseif ($stop) {
        $held = $true
        $tbl = $(if ($table) { $table } else { '(not set)' })
        $detail = ('{0}: the push to the ServiceNow Import Set table {1} STOPPED -- the rows reached {1} EMPTY ({2} is blank in import set {3}): ServiceNow matches the rows to the table''s columns by LABEL. In ServiceNow, set REST Insert Multiple (sys_rest_insert_multiple) for {1} to Column mappings = Column name. {4} row(s) were accepted before the stop; nothing more was sent, and the rest goes on the next run once this is fixed.' -f
                   $label, $tbl, [string]$stop.Column, [string]$stop.ImportSet, [long]$stop.SentBefore)
    }
    elseif ($lost -and $lost.PSObject.Properties['NoneShown'] -and $lost.NoneShown) {
        $held = $true
        $tbl = $(if ($table) { $table } else { '(not set)' })
        $detail = ('{0}: the push to the ServiceNow Import Set table {1} STOPPED -- ServiceNow accepted the rows, but they could not be found there, also not when asked again. {2} {3} row(s) were accepted before the stop; nothing more was sent, and the rest goes on the next run once this is fixed.' -f
                   $label, $tbl, (Get-SISnowNoneShownText -Table $tbl -ImportSet ([string]$lost.ImportSet) -Sees ([string]$lost.Sees)), [long]$lost.SentBefore)
    }
    elseif ($lost) {
        $held = $true
        $tbl = $(if ($table) { $table } else { '(not set)' })
        $detail = ('{0}: the push to the ServiceNow Import Set table {1} STOPPED -- the row SecurityInsight sent ({2}) is not in import set {3}, although the batch''s other rows landed with their values. This is not a column mapping problem. In ServiceNow, check the business rules and data policies on {1} (one that rejects or changes that row) and the length of the key column (a value cut or trimmed no longer matches). {4} row(s) were accepted before the stop; nothing more was sent, and the rest goes on the next run once this is fixed.' -f
                   $label, $tbl, [string]$lost.Key, [string]$lost.ImportSet, [long]$lost.SentBefore)
    }
    $notSent = [long][Math]::Max(0, [long]$s.Delta - [long]$s.Sent)
    [pscustomobject]@{ Held = $held; Ok = $ok; Subject = $label; Detail = $detail; HeldCount = $(if ($held) { $notSent } else { 0L }) }
}

function Invoke-SIDataOutSnowHoldGuard {
    <#
        THE HOLD ALERT of every ServiceNow output (guard dataout.servicenow.push-held), called after the session is closed on
        every path that pushes (the contract writer and the plain Import Set writer). A WHOLE push held -> one guard event
        (Outcome held, Engine data-out, Subject = the output's label, the table and the cause in Detail): run health, the Guards
        page, the report to Invardia and ONE mail per episode (Send-SIGuardEvent's de-duplication: a held push that stays held
        is not mailed on every run) to the guard recipients AND SI_ServiceNowHoldMail_To; the report to Invardia says 'held'
        even when no row count is known (Get-SIGuardWholeStepHolds). No alert when no data-out connector is switched on (the
        install's choice; two switched on is a real failure and alerts). A push that went through clears an
        open episode (Invoke-SIGuardCalls -Checked -Complete -> Send-SIGuardClear, How passed); with no open episode nothing is
        written but the guard's version marker. -Common: the guard calls' shared arguments (tests); default the data-out engine
        and the Pro settings database. Nothing when the guards are not loaded (a run without them). NEVER throws and never
        changes the push's result: it is told the result after the push is over.
    #>
    param([Parameter(Mandatory)][hashtable]$Session, [scriptblock]$Log, [hashtable]$Common)
    try {
        if (-not (Get-Command -Name Invoke-SIGuardCalls -ErrorAction Ignore) -or -not (Get-Command -Name Send-SIGuardEvent -ErrorAction Ignore)) { Write-Warning 'Safety checks: the program part that records them (engine/_shared/SI-Guard.ps1) is not loaded, so the Guards page does not show what was checked here.'; return @() }
        $a = Get-SIDataOutSnowHoldAlert -Session $Session
        if (-not $a.Held -and -not $a.Ok) { return @() }   # failed / not installed: not a hold, and not a push that went through
        if (-not $Common) { $Common = @{ Engine = 'data-out'; Invoke = (Get-SIGuardProInvoke) } }
        if (-not $Common.ContainsKey('RunId') -and [string]$Session.RunId) { $Common['RunId'] = [string]$Session.RunId }
        if ($Log -and -not $Common.ContainsKey('Log')) { $Common['Log'] = $Log }
        # held because of how much would change (Invoke-SIDataOutLargeChangeStop): a check of its own, with its own words
        if ($Session['LargeChange']) {
            $lc = $Session['LargeChange']
            # (the job on the report is the catalog's si-datasync, as for the push that is held: its list of jobs is closed and has no name for the sending)
            $vals = @(@{ Name = 'closes'; Label = 'To close under their old entry'; Measured = [long]$lc.Closes }, @{ Name = 'opens'; Label = 'To send as new or open again'; Measured = [long]$lc.Opens }, @{ Name = 'openThere'; Label = 'Open in ServiceNow'; Measured = [long]$lc.Open })
            if ($null -ne $lc.Week) { $vals += @{ Name = 'closedLast7Days'; Label = 'Closed under their old entry in the last 7 days'; Measured = [long]$lc.Week } }
            $call = @{ GuardId = 'dataout.servicenow.large-change'; Outcome = 'held'; Subject = $a.Subject; Detail = ('{0}: {1}' -f $a.Subject, $lc.Reason); HeldCount = [long]$lc.Closes + [long]$lc.Opens; Values = $vals }
            if (-not $lc.Tell) { $call['NoTelemetry'] = $true }
            return @(Invoke-SIGuardCalls -Calls @($call) -Common $Common)
        }
        $gid = 'dataout.servicenow.push-held'
        if ($a.Held) {
            $call = @{ GuardId = $gid; Outcome = 'held'; Subject = $a.Subject; Detail = $a.Detail; HeldCount = [long]$a.HeldCount }
            return @(Invoke-SIGuardCalls -Calls @($call) -Common $Common)
        }
        $checked = @(@{ GuardId = $gid; Subject = $a.Subject; Detail = 'The push to ServiceNow went through again.' })
        if ($Session['LargeChangeOk']) { $checked += @{ GuardId = 'dataout.servicenow.large-change'; Subject = $a.Subject; Detail = 'It was handed to ServiceNow.' } }
        @(Invoke-SIGuardCalls -Calls @() -Common $Common -Checked $checked -Complete $true)
    } catch {
        try { if ($Log) { & $Log 'WARN' ('the ServiceNow hold alert could not be raised ({0}) -- the push itself is not affected' -f $_.Exception.Message) } } catch { }
        @()
    }
}

function Invoke-SIDataOutWriter {
    <#
    .SYNOPSIS  ONE listed data-out connector, one run: map the items, compare them with what was sent last time, write
               the destination, record the run and every item written / changed / no longer sent, keep the state.
               Never throws: a failure is the run's outcome, with the reason.
               #639 A PAGE AT A TIME, END TO END: each page is mapped, compared (by its keys, in SQL), written to the
               destination and recorded before the next page is read; nothing the size of the output is held.
    .PARAMETER Entry   the catalog entry (config/data-out.locked.json)
    .PARAMETER Map     the output map in force (the shipped map with the customer's changes)
    .PARAMETER Items   the items in hand (the CI build's) -- handed through in pages; or -Cursor
    .PARAMETER Cursor  the items a PAGE AT A TIME (New-SIDataOutItemCursor) -- pulled when the destination is ready
    .PARAMETER Stage   the data database, for the keys this run has seen (Test-SIDataOutStageReady); $null = in memory
    .PARAMETER Store   the settings database seam (.Invoke sql params mode) -- $null: nothing recorded, no state
    .PARAMETER Write   a test seam, scriptblock (Entry, Header, Rows (every row as its cells, in header order), Delta (the
                       written + changed rows, mapped)) -> @{ Ok; Reason; Errors; Target } -- it gets the whole output at the
                       end (tests only). Default: the entry's kind, page by page (excel / servicenow-importset).
    .OUTPUTS   @{ Output; Connector; Outcome; Rows; Written; Updated; Removed; Unchanged; Errors; Why; Target }
    #>
    param(
        [Parameter(Mandatory)]$Entry,
        [Parameter(Mandatory)]$Map,
        [AllowEmptyCollection()][object[]]$Items = @(),
        [hashtable]$Cursor,
        $ValueMaps,
        $Store,
        [scriptblock]$Write,
        [string]$RunId = ([guid]::NewGuid().ToString()),
        [string]$OutputDir,
        [switch]$WhatIf,
        [scriptblock]$Log,
        # the keys of items left out as disabled (SI_DisabledAssets_Connectors, Select-SIDataOutEnabledItems): what was sent
        # for them stays as it was -- never "no longer sent"
        [AllowEmptyCollection()][string[]]$FrozenKeys = @(),
        # ONE INCOMPLETE REPORT DOES NOT HOLD A WHOLE RUN (owner 2026-10-14): the items of a report the newest run could not
        # complete that are not in this run -- by key (-CarryKeys, or -CarrySet: a key set staged by the step) or by key
        # prefix (-CarryPrefixes, '<report>|' for the summary) -- are never "no longer sent": what was sent for them stays,
        # and a file output keeps their last row.
        [AllowEmptyCollection()][string[]]$CarryKeys = @(),
        [hashtable]$CarrySet,
        [AllowEmptyCollection()][string[]]$CarryPrefixes = @(),
        [scriptblock]$Stage,
        [int]$PageSize = 5000,
        # tests: Excel's rows per sheet (the split), the ServiceNow connection
        [int]$SheetRows = 0,
        [scriptblock]$SnowConnect,
        # the step already chose this output (Invoke-SIDataOut). Not given -- the CI build hands its workbook straight here --
        # the output is written only when it is switched on (SI_DataOut_Outputs, else its default for the edition:
        # Test-SIDataOutSwitchedOn); off = nothing written, nothing recorded, outcome 'off'
        [switch]$Selected,
        [ValidateSet('', 'community', 'pro')][string]$Edition = '',
        # #914: the data database for the contract's look-ups (the re-keyed CIs) when the items do not come from it (tests,
        # the CI build); default: the cursor's own
        [scriptblock]$DataInvoke,
        # #1043 the progress of the output (SI-DataOutProgress.ps1) -- on by default; -NoProgress turns it off (tests: the
        # send's time with and without it); -ProgressClock { [datetime] UTC } is the tests' clock
        [switch]$NoProgress,
        [scriptblock]$ProgressClock,
        # #1044 (2) the full-data pre-flight of a ServiceNow contract output: the pages built as the push builds them and measured
        # into -MeasureInto (New-SISnowLengthMeasure) -- nothing sent, no batch, no state, no run recorded. Returns
        # @{ Ok; Why; Pages; Rows; Measured } instead of a run result. -MeasureUntil (UTC): its time limit.
        $MeasureInto, [System.Collections.IDictionary]$MeasureLimits, [datetime]$MeasureUntil = [datetime]::MaxValue
    )
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $id = [string]$Entry.output
    if ($null -ne $MeasureInto -and -not ($Entry.kind -eq 'servicenow-importset' -and (Test-SIDataOutContractOutput -Output $id))) {
        return [pscustomobject]@{ Ok = $false; Why = ('{0} is not a ServiceNow contract output -- not measured' -f $id); Pages = 0L; Rows = 0L; Measured = $false }
    }
    if (-not $Selected -and [string](Get-SIItemValue $Entry 'step') -eq 'ci-build' -and -not (Test-SIDataOutSwitchedOn -Entry $Entry -Edition $Edition)) {
        & $Log 'INFO' ('{0}: switched off (SI_DataOut_Outputs) -- not written; every row is in the database and the web app' -f $Entry.label)
        # an output that ran before records that it is off now (never a silent output)
        if ($Store -and -not $WhatIf -and @(Get-SIDataOutConnectorsThatRan -Store $Store -Names ([string[]]@([string]$Entry.connector))).Count) {
            Write-SIDataOutStateRun -Store $Store -Entry $Entry -RunId $RunId -Outcome off -Why 'switched off (SI_DataOut_Outputs)' -Log $Log
        }
        return [pscustomobject]@{ Output = $id; Connector = [string]$Entry.connector; Outcome = 'off'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = 'switched off'; Target = ''; Carried = 0 }
    }
    # AN OUTPUT ON BY DEFAULT THAT IS NOT SET UP (the catalog's "notSetUpIsQuiet": its Import Set table setting is empty): not
    # written, said once as INFO -- never a failure and never a warning (the remediation task outputs are on by default at every
    # ServiceNow install; an install that has not made their tables yet simply sends nothing to them)
    if ([string]$Entry.kind -eq 'servicenow-importset' -and (ConvertTo-SIDataOutTruthy (Get-SIItemValue $Entry 'notSetUpIsQuiet')) -and $null -eq $MeasureInto) {
        $tbl = [string](Get-Variable -Name ([string]$Entry.tableSetting) -Scope Global -ValueOnly -ErrorAction SilentlyContinue)
        if ([string]::IsNullOrWhiteSpace($tbl)) {
            & $Log 'INFO' ('{0}: not set up (no Import Set table is set: {1}) -- nothing is sent to it; every row is in the database and the web app' -f $Entry.label, $Entry.tableSetting)
            return [pscustomobject]@{ Output = $id; Connector = [string]$Entry.connector; Outcome = 'off'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = 'not set up'; Target = ''; Carried = 0 }
        }
    }
    $started = [datetime]::UtcNow
    $res = [ordered]@{ Output = $id; Connector = [string]$Entry.connector; Outcome = 'success'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = ''; Target = '' }
    $kind = 'file'; if ([string]$Entry.kind -eq 'servicenow-importset') { $kind = 'servicenow' }
    $W = $null
    $sent = @{ Written = 0; Updated = 0 }
    try {
        if ([string]$Entry.kind -eq 'fixed') { throw ("the output '{0}' is written by the {1} connector, not here" -f $id, $Entry.writtenBy) }
        $header = @($Map.columns | ForEach-Object { Get-SIOutputColumnName $_ })
        $nameCol = ''
        foreach ($c in @($Map.columns)) { if ([string]$c.from -in 'si_asset_name', 'si_title', 'si_record_key') { $nameCol = Get-SIOutputColumnName $c; break } }
        $cur = $Cursor
        if (-not $cur) { $cur = New-SIDataOutItemCursor -Grain ([string]$Map.grain) -Items @($Items) -FromItems -PageSize $PageSize }
        $W = @{ Entry = $Entry; Map = $Map; ValueMaps = $ValueMaps; Ctx = @{ RunId = $RunId; RunTime = $started; ChangedAt = $started }; Header = [string[]]$header
                Volatile = @($Map.columns | Where-Object { $script:SIDataOutVolatile -contains [string]$_.from } | ForEach-Object { Get-SIOutputColumnName $_ })
                NameCol = $nameCol; Grain = [string]$Map.grain; Store = $Store; OutputId = $id; RunId = $RunId; WhatIf = [bool]$WhatIf; Log = $Log; Label = [string]$Entry.label
                Res = $res; KeepDelta = ([string]$Entry.kind -ne 'excel'); Cursor = $cur; PageSize = $PageSize
                Seen = (New-SIDataOutKeySet -Stage $Stage); FrozenSet = (New-SIDataOutKeySet -Stage $Stage); FrozenByList = (New-SIDataOutKeySet -Stage $Stage); NewlyHeld = 0L; CarrySet = $CarrySet; OwnCarry = $false
                CarryPrefixes = @($CarryPrefixes | Where-Object { $_ }); StateBuf = (New-Object System.Collections.Generic.List[object]); GoneBuf = (New-Object System.Collections.Generic.List[string])
                ChangeBuf = (New-Object System.Collections.Generic.List[object]); ChangeWarned = $false; Target = ''; Phase = 'items'; PrevAfter = ''; PrevDone = $false; FrozenGone = 0L; HasCarry = $false; SheetColumns = $null }
        if ($null -eq $W.CarrySet) {
            $W.CarrySet = New-SIDataOutKeySet -Stage $Stage; $W.OwnCarry = $true
            $null = Add-SIDataOutKeys -Set $W.CarrySet -Keys ([string[]]@($CarryKeys))
        }
        $W.HasCarry = ($W.CarrySet.Count -gt 0 -or $W.CarryPrefixes.Count -gt 0)
        if (@($FrozenKeys | Where-Object { $_ }).Count) { $null = Add-SIDataOutKeys -Set $W.FrozenSet -Keys ([string[]]@($FrozenKeys)) }
        # #1043 the output's progress, in memory (written batched: Step-SIDataOutProgress); the plan read ONCE, before the first page
        $W.Progress = $null
        if (-not $NoProgress) {
            $plSrc = Get-SIDataOutPlannedSource -OutputId $id -Grain ([string]$Map.grain) -Store $Store -Cursor $cur
            $pa = @{ Output = $id; Label = [string]$Entry.label; Log = $Log; Planned = [long]$plSrc.Rows; PlannedKind = [string]$plSrc.Kind }
            if ($ProgressClock) { $pa['Clock'] = $ProgressClock }
            $W.Progress = New-SIDataOutProgress @pa
        }

        $dw = $null
        if ($WhatIf) {
            while ($null -ne ($pg = Get-SIDataOutNextPage -Cursor $cur)) { $null = Invoke-SIDataOutWriterPage -W $W -Items @($pg.Items) -Frozen ([string[]]@($pg.Frozen)); $pg = $null }
            $dw = [pscustomobject]@{ Ok = $true; Reason = 'what-if: nothing written'; Errors = @(); Target = '' }; $res.Outcome = 'whatif'
        }
        elseif ($Write) {
            # a test seam: the whole output at the end (the cells, the delta), what landed recorded after it answered
            $cells = New-Object 'System.Collections.Generic.List[object[]]'
            $deltaRows = New-Object System.Collections.Generic.List[object]
            $pages = New-Object System.Collections.Generic.List[object]
            while ($null -ne ($pg = Get-SIDataOutNextPage -Cursor $cur)) {
                $r = Invoke-SIDataOutWriterPage -W $W -Items @($pg.Items) -Frozen ([string[]]@($pg.Frozen)); $pg = $null
                if ($null -eq $r) { continue }
                foreach ($m in $r.Mapped) { $cells.Add([object[]](ConvertTo-SIDataOutCells -Row $m -Header $header)) }
                foreach ($d in $r.DeltaRows) { $deltaRows.Add($d) }
                $r.Mapped = $null; $pages.Add($r)
            }
            if ($W.HasCarry) { while ($null -ne ($pp = Get-SIDataOutPreviousPage -W $W -Cells)) { foreach ($cr in $pp.Carried) { if ($null -ne $cr) { $cells.Add($cr) } } } }
            $dw = & $Write $Entry $header $cells $deltaRows.ToArray()
            $cells = $null
            if ($dw.Ok) {
                $nErr = @($dw.Errors | Where-Object { $_ }).Count
                foreach ($r in $pages) { Add-SIDataOutCommit -W $W -Page $r -State ($nErr -eq 0) }
            }
            $pages = $null
        }
        elseif ([string]$Entry.kind -eq 'excel') {
            $dir = $OutputDir
            if (-not $dir) { $dir = [string]$global:SI_RiskAnalysis_OutputDir }
            if (-not $dir) { $dir = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'output') }
            $path = [IO.Path]::Combine($dir, [string]$Entry.file)
            $W.Target = ('{0} ({1})' -f [IO.Path]::GetFileName($path), $Entry.sheet)
            if (-not (Get-Command -Name Write-RAXlsxStreamed -ErrorAction SilentlyContinue)) { foreach ($f in (Import-SIDataOutXlsx)) { . $f } }
            $W.SheetColumns = Get-SIDataOutSheetColumns -Header $header
            try {
                $__siDataOutW = $W
                $xr = Write-SIDataOutSheet -Path $path -SheetName ([string]$Entry.sheet) -Header $header -SheetRows $SheetRows -NextPage { Get-SIDataOutSheetPage -W $__siDataOutW }
                $tg = $W.Target; if (@($xr.Sheets).Count -gt 1) { $tg = ('{0} ({1}, {2} sheets)' -f [IO.Path]::GetFileName($path), $Entry.sheet, @($xr.Sheets).Count) }
                $dw = [pscustomobject]@{ Ok = $true; Reason = ''; Errors = @(); Target = $tg }
            } catch {
                # the workbook is replaced only when complete: the last one stays; the run is a failed output
                $dw = [pscustomobject]@{ Ok = $false; Reason = ('the workbook could not be written -- {0}' -f $_.Exception.Message); Errors = @(); Target = $W.Target }
            }
        }
        elseif ([string]$Entry.kind -eq 'servicenow-importset' -and (Test-SIDataOutContractOutput -Output $id)) {
            # #914 THE CONTRACT: the full current scoped state, every row with its u_action, one batch
            $W.DataInvoke = $(if ($DataInvoke) { $DataInvoke } elseif ($cur -and $cur.ContainsKey('Invoke')) { $cur.Invoke } else { $null })
            $W.Replaced = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)); $W.ReplacesWarned = $false; $W['NoAsset'] = 0L
            $W.BatchId = ''; $W.Resync = $false; $W.Scope = $null; $W.CiCheck = $false; $W.CiScope = $null; $W.Contract = $true; $W.ContractGone = (New-Object System.Collections.Generic.List[string]); $W.SentWritten = 0; $W.SentUpdated = 0
            $W.CutHeldKeys = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal))
            # #1044 (2) measured only: returned before anything is recorded (the finally clears the key sets)
            if ($null -ne $MeasureInto) { return (Invoke-SIDataOutSnowContract -W $W -MeasureInto $MeasureInto -MeasureLimits $MeasureLimits -MeasureUntil $MeasureUntil) }
            $dw = Invoke-SIDataOutSnowContract -W $W -SnowConnect $SnowConnect
            $sent.Written = [int]$W.SentWritten; $sent.Updated = [int]$W.SentUpdated
        }
        elseif ([string]$Entry.kind -eq 'servicenow-importset') {
            # 3.1.76 (a customer's remediation task pushes held since 27-11): the remediation task outputs come HERE, not through
            # the contract path -- they get the columns on by default too (-Soft): one the task table does not have is left out
            # with a warning, never a hold of the whole push (a65990dc7 had passed them only on the contract path)
            $sn = Open-SIDataOutSnowSession -Entry $Entry -Header $header -Store $Store -SnowConnect $SnowConnect -Here $PSScriptRoot -RunId $RunId -Soft ([string[]]@(Get-SIOutputSoftColumns -Map $Map))
            $W.Target = [string]$sn.Table
            $W.Snow = $sn
            # #1367 as on the contract path: a column the task table does not have yet is not compared either -- a task whose only
            # change is a value ServiceNow cannot receive is not sent again; once the column is added, each task goes once with it
            if ($W.Grain -in 'remediation_task', 'remediation_task_finding' -and $sn -and $sn.ContainsKey('SoftMissing') -and @($sn.SoftMissing).Count) {
                $W.Volatile = [string[]]@(@($W.Volatile) + @($sn.SoftMissing) | Select-Object -Unique)
            }
            # the batch every data row names (u_si_batch_id, the remediation task outputs: Set-SIDataOutTaskWire)
            $W.BatchId = [string]$sn.BatchId
            # #912: a run that stopped mid-push never wrote its end row -- what it recorded as sent goes again in THIS batch
            if ($sn.BatchState -eq 'writing' -and $Store) {
                $no = Reset-SIDataOutOrphanState -Store $Store -OutputId $id -RunId $RunId -Connector ([string]$Entry.connector)
                if ($no -gt 0) { & $Log 'WARN' ('{0}: {1} row(s) of an earlier run that stopped before its batch was complete go again in this batch' -f $Entry.label, $no) }
            }
            # #1043 the progress: recorded on the batch row from here (batched), and once now
            $prog = $W.Progress
            if ($prog -and $sn.BatchState -eq 'writing') { Set-SIDataOutProgressBatch -Progress $prog -Store $Store -BatchId ([string]$sn.BatchId); Write-SIDataOutProgress -Progress $prog }
            $nPages = 0L
            while ($true) {
                # #1043 a push that is over (failed / held / rows not accepted) is said AT ONCE and reads no further page
                if (Write-SIDataOutSnowStop -Session $sn -Log $Log -Label ([string]$Entry.label) -Pages $nPages) { $res['NotSent'] = [long][Math]::Max(0, [long]$sn.Delta - [long]$sn.Sent); $res['StoppedAfterPages'] = $nPages; break }
                Step-SIDataOutProgress -Progress $prog -Phase read
                if ($null -eq ($pg = Get-SIDataOutNextPage -Cursor $cur)) { break }
                $nPages++
                Step-SIDataOutProgress -Progress $prog -Phase build -RowsRead (@($pg.Items).Count)
                $r = Invoke-SIDataOutWriterPage -W $W -Items @($pg.Items) -Frozen ([string[]]@($pg.Frozen)); $pg = $null
                if ($null -eq $r) { continue }
                if ($prog) { Step-SIDataOutProgress -Progress $prog -ItemsBuilt (@($r.DeltaRows).Count) }
                if ($sn.Failed -or $sn.Unavailable) { $sn.Delta += @($r.DeltaRows).Count; continue }
                Step-SIDataOutProgress -Progress $prog -Phase send
                $sent0 = [long]$sn.Sent
                $pr = Send-SIDataOutSnowPage -Session $sn -Rows @($r.DeltaRows) -HoldCutRows
                $cutN = $(if ($pr.PSObject.Properties['HeldIndex']) { @($pr.HeldIndex).Count } else { 0 })
                if ($prog) { Step-SIDataOutProgress -Progress $prog -PagesSent 1 -RowsSent ([long]$sn.Sent - $sent0) -RowsHeld ($cutN + $(if ($pr.Held) { @($r.DeltaRows).Count } else { 0 })) }
                # rows held because a value is longer than its column: their state and change entries are left out (they go
                # again on the next run), the rest of the page is recorded as sent
                if ($pr.PSObject.Properties['HeldIndex'] -and @($pr.HeldIndex).Count) {
                    $dk = @($r.DeltaState.Keys)
                    $hs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
                    if (-not $sn.ContainsKey('CutHeldNames') -or $null -eq $sn.CutHeldNames) { $sn.CutHeldNames = New-Object System.Collections.Generic.List[string] }
                    foreach ($hi in @($pr.HeldIndex)) {
                        if ([int]$hi -ge $dk.Count) { continue }
                        $hk = [string]$dk[[int]$hi]; [void]$hs.Add($hk)
                        $hr = @($r.DeltaRows)[[int]$hi]
                        $nm = $(if ($nameCol -and $hr) { [string](Get-SIItemValue $hr $nameCol) } else { '' })
                        if ($sn.CutHeldNames.Count -lt 5) { $sn.CutHeldNames.Add($(if ($nm -and $nm -ne $hk) { '{0} ({1})' -f $nm, $hk } else { $hk })) }
                    }
                    $ds2 = [ordered]@{}; foreach ($k2 in $dk) { if (-not $hs.Contains([string]$k2)) { $ds2[$k2] = $r.DeltaState[$k2] } }
                    $hW = @(@($r.Changes) | Where-Object { $_ -and $hs.Contains([string]$_.ObjectKey) -and $_.Action -eq 'written' }).Count
                    $hU = @(@($r.Changes) | Where-Object { $_ -and $hs.Contains([string]$_.ObjectKey) -and $_.Action -eq 'updated' }).Count
                    $r.DeltaState = $ds2
                    $r.Changes = @(@($r.Changes) | Where-Object { $_ -and -not $hs.Contains([string]$_.ObjectKey) })
                    $r.Written = [int]$r.Written - $hW; $r.Updated = [int]$r.Updated - $hU
                    $res.Written -= $hW; $res.Updated -= $hU
                }
                # a page that LANDED is recorded (its state only when every row of it landed); a held page is not -- it is
                # sent again on the next run
                if ($pr.Ok) {
                    Add-SIDataOutCommit -W $W -Page $r -State (@($pr.Errors).Count -eq 0)
                    $sent.Written += [int]$r.Written; $sent.Updated += [int]$r.Updated
                }
                $r = $null
            }
            Step-SIDataOutProgress -Progress $prog -Phase close
            $dw = Close-SIDataOutSnowSession -Session $sn
            # owner 2026-12-03 (the remediation task outputs come here): a push held as a whole is told at once (guard event +
            # mail); a push that went through clears it
            if ($sn.Held -and [long]$sn.Delta -eq 0) { $sn['Waiting'] = Get-SIDataOutWaitingRows -Cursor $cur }
            $null = Invoke-SIDataOutSnowHoldGuard -Session $sn -Log $Log
        }
        else { $dw = [pscustomobject]@{ Ok = $false; Reason = ("the output kind '{0}' is not written here" -f $Entry.kind); Errors = @(); Target = '' } }

        $res.Target = [string]$dw.Target
        $res.Errors = @($dw.Errors | Where-Object { $_ }).Count
        # held by the ServiceNow check (a missing column, a value that would be cut, a mapping by label): what was not sent is
        # not marked as sent, so those rows go on the next run; reported as a failed output of this run
        if (-not $dw.Ok -and $dw.PSObject.Properties['Held'] -and $dw.Held) { $res.Outcome = 'held'; $res.Why = [string]$dw.Reason; $res['HeldByCheck'] = $true; $res['SentSome'] = ($sent.Written + $sent.Updated) -gt 0
            # held by the stop before a large change: the links to these findings wait too (Get-SIDataOutLinkWait)
            if ($W.ContainsKey('Snow') -and $W.Snow -and $W.Snow['LargeChange']) { $res['HeldByStop'] = $true } }
        elseif (-not $dw.Ok) { $res.Outcome = 'failed'; $res.Why = [string]$dw.Reason }
        elseif ($res.Errors -gt 0) { $res.Outcome = 'partial'; $res.Why = [string]$dw.Reason }
        elseif ($dw.Reason -and $res.Outcome -ne 'whatif') { $res.Why = [string]$dw.Reason }
        # owner 2026-11-01: rows held because a value is longer than its column -- the rest WAS sent. Never 'success' while
        # rows are held: the output is 'held' by the check (a run issue, the daily mail, the web app's run list; not tried
        # again by the data-out job -- another try sends the same rows and holds the same ones), the reason counts and names
        # them. With rows not accepted as well, 'partial' stays (that one is tried again) and the reason says both.
        $rowsHeld = $(if ($dw.PSObject.Properties['HeldRows']) { [long]$dw.HeldRows } else { 0L })
        if ($rowsHeld -gt 0) {
            $res['HeldRows'] = $rowsHeld
            if ($res.Outcome -eq 'success') { $res.Outcome = 'held'; $res['HeldByCheck'] = $true; $res['HeldInPart'] = $true; $res.Why = ('held in part: {0}' -f [string]$dw.HeldReason) }
            elseif ($res.Outcome -ne 'held') { $res.Why = (@($res.Why, ('held in part: {0}' -f [string]$dw.HeldReason)) | Where-Object { $_ }) -join ' | ' }
        }
        # the list of machines was not whole: the rest was sent, and the run says that nothing was retired and why
        if ($res.Contains('ListShort')) {
            if ($res.Outcome -eq 'success') { $res.Outcome = 'held'; $res['HeldByCheck'] = $true; $res['HeldInPart'] = $true; $res.Why = ('held in part: {0}' -f $res.ListShort) }
            else { $res.Why = (@($res.Why, [string]$res.ListShort) | Where-Object { $_ }) -join ' | ' }
        }
        # no longer in this output: sent before, not seen now -- never an item left out as disabled (what was sent for it
        # stays) nor one of a report the newest run could not complete. Logged and its state removed only when the
        # destination took the whole run.
        $apply = ($dw.Ok -and -not $WhatIf)
        # ServiceNow accepted the rows and nobody could look whether they arrived: nothing is told or stored as no longer sent
        if ($W.ContainsKey('Snow') -and $W.Snow -and (Test-SIDataOutSnowNotChecked -Session $W.Snow)) { $apply = $false }
        # the contract writer did its own pass over what was sent before (held / gone rows are part of its batch)
        if (-not ($W.ContainsKey('Contract') -and $W.Contract)) { Invoke-SIDataOutGonePass -W $W -Apply:$apply -ApplyState:($apply -and $res.Errors -eq 0) }
        if ($res.Carried) { & $Log 'INFO' ('{0}: {1} item(s) of report(s) the newest run could not complete are kept as last sent (not "no longer sent")' -f $Entry.label, $res.Carried) }
        if ($W.FrozenSet.Count) { & $Log 'INFO' ('{0}: {1}' -f $Entry.label, (Format-SIDisabledStageLine -Stage Connectors -Count ([int]$W.FrozenSet.Count) -Where 'data out')) }
        # #1729 of those, the ones only their CI's source records name -- so a first run can be judged from its log
        $lo = Format-SIDataOutByListLine -ByList ([long]$cur.ByList) -NewlyHeld ([long]$W.NewlyHeld) -KeptBefore ([long]$W.FrozenGone) -Contract:([bool]($W.ContainsKey('Contract') -and $W.Contract))
        if ($lo) { & $Log 'INFO' ('{0}: {1}' -f $Entry.label, $lo) }
        # a finding SecurityInsight can not tie to an asset does not go to ServiceNow: said on the run, never left for somebody to miss
        if ([long]$W['NoAsset'] -gt 0) {
            $na = ('{0} finding(s) were not sent: they have no known asset, and a vulnerable item without one can not be placed in ServiceNow. You see them in the web app and in the reports; they go by themselves once their asset is known' -f [long]$W['NoAsset'])
            & $Log 'WARN' ('{0}: {1}' -f $Entry.label, $na)
            $res.Why = (@($res.Why, $na) | Where-Object { $_ }) -join ' | '
        }
        # which entries were replaced could not be read: said on every such run; with closed findings that wait for it the output is
        # held in part (as with a list of machines that is not whole), never a success
        if ($W['ReplacedUnread']) {
            $ur = 'which entries were replaced by another could not be read in this run: {0:N0} closed finding(s) wait for it. They stay as they are at the target, and are closed on the next run that can read it' -f [long]$W['UnreadWaits']
            & $Log 'WARN' ('{0}: {1}' -f $Entry.label, $ur)
            if ([long]$W['UnreadWaits'] -gt 0 -and $res.Outcome -eq 'success') { $res.Outcome = 'held'; $res['HeldByCheck'] = $true; $res['HeldInPart'] = $true }
            if ($res['HeldInPart']) { $ur = 'held in part: ' + $ur }   # it stands first, so it opens the sentence
            $both = $(if ($res['HeldInPart']) { @($ur, $res.Why) } else { @($res.Why, $ur) })
            $res.Why = @($both | Where-Object { $_ }) -join ' | '
        }
        # a finding that waits under its old key is said on every run, never left to wait unseen
        if ([long]$W['MovedWaits'] -gt 0) {
            $mw = ('{0:N0} finding(s) of an entry that another one replaced wait under their old id: the new entry did not go yet, the finding is still open in SecurityInsight, the old id is still in use, or one of the two is held (a disabled account for as long as it is disabled). The reason is in u_si_reason of each row, and every run looks at them again' -f [long]$W['MovedWaits'])
            & $Log 'INFO' ('{0}: {1}' -f $Entry.label, $mw)
            $res.Why = (@($res.Why, $mw) | Where-Object { $_ }) -join ' | '
        }
        foreach ($mx in @(
            if ([long]$W['MovedUnchecked'] -gt 0) { '{0:N0} finding(s) were sent as closed under their old id in {1} runs, and it could never be checked whether that arrived: they are sent again only in a run that can check it. Give the account SecurityInsight signs in with read access to the import table' -f [long]$W['MovedUnchecked'], $script:SIDataOutReplacedTries }
            if ([long]$W['MovedUnknown'] -gt 0) { '{0:N0} finding(s) of an entry that another one replaced are not known here under any of its ids any more: the target is told once, and keeps them as they are' -f [long]$W['MovedUnknown'] })) {
            & $Log 'WARN' ('{0}: {1}' -f $Entry.label, $mx); $res.Why = (@($res.Why, $mx) | Where-Object { $_ }) -join ' | '
        }
        Write-SIDataOutCommits -W $W -State -Changes
        # #912 A BATCH THAT DID NOT END COMPLETE IS SENT AGAIN WHOLE: ServiceNow's importer never imports it, so every row this
        # run recorded as sent for this output is marked to go again (its hash cleared) -- the next complete batch carries it.
        if ($W.ContainsKey('Snow') -and $W.Snow) {
            $sn2 = $W.Snow
            $res['StagingStatus'] = [string]$sn2.BatchState
            $res['BatchId'] = $(if ($sn2.BatchState) { [string]$sn2.BatchId } else { '' })
            if ($sn2.StatusWarning) { & $Log 'WARN' ('{0}: {1}' -f $Entry.label, $sn2.StatusWarning) }
            if ($sn2.StatusProblem) { & $Log 'WARN' ('{0}: staging status -- {1}' -f $Entry.label, $sn2.StatusProblem) }
            if ($sn2.BatchState) { & $Log 'INFO' ('{0}: staging status {1} -- batch {2} in {3}' -f $Entry.label, $sn2.BatchState, $sn2.BatchId, $sn2.StatusTable) }
            if ($sn2.BatchState -and $sn2.BatchState -ne 'complete' -and $Store -and -not $WhatIf) {
                $n = Reset-SIDataOutRunState -Store $Store -OutputId $id -RunId $RunId
                if ($n -gt 0) { & $Log 'WARN' ('{0}: the batch ended {1}, so ServiceNow does not import it -- its {2} row(s) go again on the next run' -f $Entry.label, $sn2.BatchState, $n) }
                $res.Why = (@($res.Why, ('staging status: {0} (batch {1}) -- its rows go again on the next run' -f $sn2.BatchState, $sn2.BatchId)) | Where-Object { $_ }) -join ' | '
            }
            elseif ($sn2.StatusWarning -and $res.Outcome -eq 'success') { $res.Why = (@($res.Why, ('WARNING: ' + $sn2.StatusWarning)) | Where-Object { $_ }) -join ' | ' }
            # sent is not the same as arrived: what could not be looked at is said on the run, never left to read as done
            $nc = @(
                if ($sn2.ContainsKey('ReadBackNoneShown') -and $sn2.ReadBackNoneShown) {
                    'ServiceNow accepted the rows, but it was not checked whether they arrived: they could not be found in {0}. {1}' -f $sn2.Table, ([string]$sn2.ReadBackNoneShown).TrimEnd('.')
                }
                elseif (Test-SIDataOutSnowNotChecked -Session $sn2) {
                    'ServiceNow accepted the rows, but it was not checked whether their values arrived: {0} could not be read back ({1}). Give the account SecurityInsight signs in with read access to that table' -f $sn2.Table, ([string]$sn2.ReadBackUnknown).TrimEnd('.')
                }
                if ($res.Contains('ImportUnread')) { [string]$res.ImportUnread })
            foreach ($t in $nc) { & $Log 'WARN' ('{0}: {1}' -f $Entry.label, $t); $res.Why = (@($res.Why, $t) | Where-Object { $_ }) -join ' | ' }
        }
        # the last thing of the run: nothing waits for it
        Save-SIDataOutReplacedWeek -W $W
    } catch {
        $res.Outcome = 'failed'; $res.Why = $_.Exception.Message
    } finally {
        if ($W) {
            Clear-SIDataOutKeySet -Set $W.Seen; Clear-SIDataOutKeySet -Set $W.FrozenSet; Clear-SIDataOutKeySet -Set $W.FrozenByList
            if ($W.OwnCarry) { Clear-SIDataOutKeySet -Set $W.CarrySet }
        }
    }
    # a measure that failed is no run of the output: nothing was to be sent, so no failed run is said or recorded
    if ($null -ne $MeasureInto) { return [pscustomobject]@{ Ok = $false; Why = $(if ($res.Why) { [string]$res.Why } else { 'the output could not be built' }); Pages = 0L; Rows = [long]$MeasureInto.Rows; Measured = $false } }
    # #1043 the end of the output's progress: the time of every phase (the final line, the batch row's last progress) and
    # the stalls as a note on the run record. Never fails the output.
    if ($W -and $W.ContainsKey('Progress') -and $W.Progress) {
        try {
            $plan = $(if ($W.ContainsKey('Snow') -and $W.Snow) { [long]$W.Snow.Delta } else { [long]$res.Rows })
            Complete-SIDataOutProgress -Progress $W.Progress -Planned $plan
            $pn = Get-SIDataOutProgressNotes -Progress $W.Progress
            if ($pn) { $res['Stalls'] = [int]$W.Progress.Stalls; $res.Why = (@($res.Why, $pn) | Where-Object { $_ }) -join ' | ' }
        } catch { }
    }
    if (-not $res.Contains('Carried')) { $res['Carried'] = 0 }
    if ($res.Contains('StoppedAfterPages')) { $res.Why = (@($res.Why, ('the push stopped after {0} page(s); no further page was read -- {1} row(s) built were not sent' -f $res.StoppedAfterPages, $res.NotSent)) | Where-Object { $_ }) -join ' | ' }
    # #1188 the held items (real holds) and the rows kept open because not seen this run: said apart, each only when there is one
    $hk = ''
    if ($res.Contains('HeldItems') -and [long]$res.HeldItems -gt 0) { $hk += (', {0} held' -f $res.HeldItems) }
    if ($res.Contains('KeptOpen') -and [long]$res.KeptOpen -gt 0) { $hk += (', {0} {1}' -f $res.KeptOpen, (Get-SIDataOutKeptOpenText)) }
    $line = '{0}: {1} row(s); {2} new, {3} changed, {4} no longer sent, {5} unchanged{7}{6}' -f $Entry.label, $res.Rows, $res.Written, $res.Updated, $res.Removed, $res.Unchanged, $(if ($res.Target) { ' -> ' + $res.Target } else { '' }), $hk
    $heldInPart = ($res.Contains('HeldInPart') -and $res.HeldInPart)
    $heldByCheck = ($res.Outcome -eq 'held') -and -not $heldInPart
    if ($res.Outcome -eq 'failed') { & $Log 'WARN' ('{0}: not written -- {1}' -f $Entry.label, $res.Why) }
    elseif ($heldInPart) { & $Log 'WARN' ('{0} -- {1}' -f $line, $res.Why) }
    elseif ($heldByCheck) { & $Log 'WARN' ('{0}: {1} new and {2} changed row(s) {3}' -f $Entry.label, $res.Written, $res.Updated, $res.Why) }
    elseif ($res.Outcome -eq 'partial') { & $Log 'WARN' ('{0} -- {1}' -f $line, $res.Why) }
    else { & $Log 'OK' $line }
    # the run row: every data-out writer is a listed connector (never fails the run)
    if ($Store -and -not (Get-Command -Name Write-SIConnectorRun -ErrorAction SilentlyContinue)) { & $Log 'WARN' ('{0}: the run is not recorded -- the connector helper is not installed' -f $Entry.label) }
    elseif ($Store) {
        try {
            # held: what was not sent is counted as held, never as written (rows sent before a hold are counted as sent)
            $rec = New-SIConnectorJobRunRecord -Name ([string]$Entry.connector) -Kind $kind -RunId $RunId -StartedAt $started -WhatIf:([bool]$WhatIf) -Outcome $res.Outcome `
                -Opened $(if ($heldByCheck) { $sent.Written } else { $res.Written }) -Updated $(if ($heldByCheck) { $sent.Updated } else { $res.Updated }) -Closed $(if ($heldByCheck) { 0 } else { $res.Removed }) `
                -Errors $res.Errors -Why $res.Why -ErrorText $(if ($res.Outcome -eq 'failed') { $res.Why } else { '' })
            if ($heldByCheck) { $rec['Held'] = [int](($res.Written + $res.Updated) - ($sent.Written + $sent.Updated)) }
            elseif ($res.Contains('HeldRows') -and [long]$res.HeldRows -gt 0) { $rec['Held'] = [int]$res.HeldRows }
            $rec['Unchanged'] = $res.Unchanged
            # #1043 a push that stopped: the rows built and not accepted are counted NOT SENT (never as sent)
            if ($res.Contains('NotSent')) { $rec['NotSent'] = [int]$res.NotSent }
            $e1 = Write-SIConnectorRun -Store $Store -Record $rec
            if ($e1) { & $Log 'WARN' ('{0}: the run could not be recorded -- {1}' -f $Entry.label, $e1) }
        } catch { & $Log 'WARN' ('{0}: the run could not be recorded -- {1}' -f $Entry.label, $_.Exception.Message) }
    }
    return [pscustomobject]$res
}

function ConvertTo-SIDataOutCells {
    <# PURE. One mapped row -> its cells in header order, arrays / objects flattened to text (as the workbook shows them).
       A tag entry ({ name, value }, an inherited one with its scope) is 'name = value' / 'name = value (resource group)'
       (ConvertTo-SITagEntryText) -- the words the CI page and the ServiceNow column carry; any other object stays JSON. #>
    param($Row, [string[]]$Header)
    , @(foreach ($h in $Header) {
            $v = $Row.$h
            if ($v -is [string] -and $v.StartsWith('[')) { $tg = ConvertTo-SIDataOutTagText $v; if ($null -ne $tg) { $tg } else { $v } }   # a tag list kept as JSON text
            elseif ($null -eq $v -or $v -is [string] -or $v -is [ValueType]) { $v }
            elseif ($v -is [System.Collections.IEnumerable] -and -not ($v -is [System.Collections.IDictionary])) {
                (@($v | ForEach-Object {
                            if ($_ -is [string] -or $_ -is [ValueType]) { [string]$_ }
                            else { $tg = ConvertTo-SITagEntryText $_; if ($null -ne $tg) { $tg } else { $_ | ConvertTo-Json -Compress -Depth 4 } }
                        }) -join '; ')
            }
            else { $tg = ConvertTo-SITagEntryText $v; if ($null -ne $tg) { $tg } else { $v | ConvertTo-Json -Compress -Depth 4 } }   # one tag (a list of one, unrolled)
        })
}

function Invoke-SIDataOutDestination {
    <#
    .SYNOPSIS  The destination of one output for rows already in hand, by its kind: excel (one sheet of a workbook in the
               output folder, streamed, split past Excel's sheet size) or servicenow-importset (the written + changed rows
               to the Import Set table the entry's setting names, after the check). Returns @{ Ok; Reason; Errors; Target }.
               The data-out writer goes page by page through the same functions (Write-SIDataOutSheet,
               Open-SIDataOutSnowSession / Send-SIDataOutSnowPage / Close-SIDataOutSnowSession).
    #>
    param([Parameter(Mandatory)]$Entry, [string[]]$Header, [AllowEmptyCollection()][object[]]$Rows = @(), [AllowEmptyCollection()][object[]]$Delta = @(), [string]$OutputDir,
          [System.Collections.Generic.List[object[]]]$CellRows,
          # the settings database (the output's ServiceNow connector, the check's record); $null = the install's secrets, not recorded
          $Store,
          # tests: { param($connector) } -> a Resolve-SISnowOutputConnection result (default: the real one)
          [scriptblock]$SnowConnect,
          [int]$SheetRows = 0,
          # the columns ON BY DEFAULT (Get-SIOutputSoftColumns): one the table does not have is left out, said -- never a hold
          [AllowEmptyCollection()][string[]]$Soft = @())
    switch ([string]$Entry.kind) {
        'excel' {
            $dir = $OutputDir
            if (-not $dir) { $dir = [string]$global:SI_RiskAnalysis_OutputDir }
            if (-not $dir) { $dir = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'output') }
            $path = [IO.Path]::Combine($dir, [string]$Entry.file)
            if (-not (Get-Command -Name Write-RAXlsxStreamed -ErrorAction SilentlyContinue)) { foreach ($f in (Import-SIDataOutXlsx)) { . $f } }
            $cols = Get-SIDataOutSheetColumns -Header $Header
            $list = $CellRows
            if ($null -eq $list) { $list = New-Object 'System.Collections.Generic.List[object[]]'; foreach ($r in $Rows) { $list.Add([object[]](ConvertTo-SIDataOutCells -Row $r -Header $Header)) } }
            $__siDestPages = @{ List = $list; At = 0; Cols = $cols; Take = 5000 }
            $next = {
                $q = $__siDestPages
                if ($q.At -ge $q.List.Count) { return $null }
                $n = [Math]::Min($q.Take, $q.List.Count - $q.At); $part = $q.List.GetRange($q.At, $n).ToArray(); $q.At += $n
                return , (ConvertTo-SIDataOutSheetRows -Columns $q.Cols -CellRows $part)
            }
            $xr = Write-SIDataOutSheet -Path $path -SheetName ([string]$Entry.sheet) -Header $Header -SheetRows $SheetRows -NextPage $next
            $tg = ('{0} ({1})' -f [IO.Path]::GetFileName($path), $Entry.sheet); if (@($xr.Sheets).Count -gt 1) { $tg = ('{0} ({1}, {2} sheets)' -f [IO.Path]::GetFileName($path), $Entry.sheet, @($xr.Sheets).Count) }
            return [pscustomobject]@{ Ok = $true; Reason = ''; Errors = @(); Target = $tg }
        }
        'servicenow-importset' {
            $sn = Open-SIDataOutSnowSession -Entry $Entry -Header $Header -Store $Store -SnowConnect $SnowConnect -Here $PSScriptRoot -Soft $Soft
            if (-not $sn.Failed -and -not $sn.Unavailable) { $null = Send-SIDataOutSnowPage -Session $sn -Rows @($Delta) } else { $sn.Delta += @($Delta).Count }
            return (Close-SIDataOutSnowSession -Session $sn)
        }
        default { return [pscustomobject]@{ Ok = $false; Reason = ("the output kind '{0}' is not written here" -f $Entry.kind); Errors = @(); Target = '' } }
    }
}

# =====================================================================================================================
#  AN OUTPUT THAT WROTE NOTHING SAYS SO: held, switched off, or its findings not stored yet -- a cfg.ConnectorRun row
#  each, so the heartbeat and the web app show a stopped output as stopped (never silent)
# =====================================================================================================================

function Get-SIDataOutConnectorRanSql {
    <# The connector names of @names (a JSON array) that have a run row already (cfg.ConnectorRun). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.ConnectorRun') IS NULL SELECT CAST(NULL AS NVARCHAR(64)) AS ConnectorName WHERE 1 = 0;
ELSE SELECT DISTINCT r.ConnectorName FROM cfg.ConnectorRun r
     WHERE r.ConnectorName IN (SELECT LEFT(z.k, 64) FROM OPENJSON(ISNULL(@names, N'[]')) WITH (k NVARCHAR(256) '$') z WHERE z.k IS NOT NULL);
'@
}

function Get-SIDataOutConnectorsThatRan {
    <# The connectors of -Names that have an earlier run row. A store that cannot be read answers none (nothing is written). #>
    param($Store, [AllowEmptyCollection()][string[]]$Names = @())
    $ns = @($Names | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $Store -or -not $Store.Invoke -or -not $ns.Count) { return @() }
    try {
        $a = & $Store.Invoke (Get-SIDataOutConnectorRanSql) @{ names = (ConvertTo-Json -InputObject @($ns) -Compress) } 'reader'
        @(@($a) | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] } | ForEach-Object { [string]$_['ConnectorName'] } | Where-Object { $_ })
    } catch { @() }
}

function Write-SIDataOutStateRun {
    <#
        One cfg.ConnectorRun row for an output that wrote nothing this run: -Outcome held (why: the hold's reason), off
        (switched off), source-empty (its findings are not stored yet) or failed (what it needs could not be read). Never throws; a failure to record is logged.
    #>
    param($Store, [Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)][ValidateSet('held', 'off', 'source-empty', 'failed')][string]$Outcome,
          [string]$Why = '', [scriptblock]$Log)
    if (-not $Store) { return }
    if (-not (Get-Command -Name Write-SIConnectorRun -ErrorAction SilentlyContinue)) { if ($Log) { & $Log 'WARN' ('{0}: the run is not recorded -- the connector helper is not installed' -f $Entry.label) }; return }
    try {
        $kind = 'file'; if ([string]$Entry.kind -eq 'servicenow-importset') { $kind = 'servicenow' }
        $rec = New-SIConnectorJobRunRecord -Name ([string]$Entry.connector) -Kind $kind -RunId $RunId -StartedAt ([datetime]::UtcNow) -Outcome $Outcome -Why $Why
        $e1 = Write-SIConnectorRun -Store $Store -Record $rec
        if ($e1 -and $Log) { & $Log 'WARN' ('{0}: the run could not be recorded -- {1}' -f $Entry.label, $e1) }
    } catch { if ($Log) { & $Log 'WARN' ('{0}: the run could not be recorded -- {1}' -f $Entry.label, $_.Exception.Message) } }
}

function Get-SIDataOutSourceEmptySql {
    <#
        Is the published Detailed collection holding findings while the findings per CI (sidata.CiFinding) are empty? One row:
        PublishedRows (the published collection's rows; NULL = not known), PublishedHas (1 = it has findings), CiHas (1 = a
        finding per CI is stored). A database without the tables answers PublishedHas 0 (nothing is judged).
    #>
    @'
SET NOCOUNT ON;
DECLARE @id INT = NULL, @rows BIGINT = NULL, @pub INT = 0, @ci INT = 0;
IF OBJECT_ID('sidata.vPublishedCollection') IS NOT NULL
    SELECT TOP (1) @id = v.CollectionId, @rows = CONVERT(bigint, v.[Rows]) FROM sidata.vPublishedCollection v WHERE v.Kind = N'Detailed' ORDER BY v.CollectionTime DESC;
IF @id IS NOT NULL AND (ISNULL(@rows, 0) > 0 OR (OBJECT_ID('sidata.Finding') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.Finding f WHERE f.CollectionId = @id))) SET @pub = 1;
IF OBJECT_ID('sidata.CiFinding') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.CiFinding) SET @ci = 1;
SELECT @rows AS PublishedRows, @pub AS PublishedHas, @ci AS CiHas;
'@
}

# =====================================================================================================================
#  #1044 (2) THE FULL-DATA LENGTH PRE-FLIGHT (owner 2026-11-01: "we need to find answers and improve")
#  The pilot's first push found a too-long value only INSIDE the push, one page at a time. The check at connector set-up
#  (Verify), the daily check and the check after an update now measure EVERY row the push would send -- built by the
#  push's own path (Invoke-SIDataOutWriter -> Invoke-SIDataOutSnowContract -MeasureInto), nothing sent -- against the
#  table's column lengths, before the push day. Since 2026-12-28 only Verify does that every time: the send notes the longest
#  value per column itself (New-SIDataOutLengthNote), and the daily check compares that with the columns.
# =====================================================================================================================

function Get-SIDataOutDataRunSql {
    <# PURE. The newest pipeline run that has ENDED (cfg.FlowRun): new data reaches the outputs only through a run, so a daily
       measure is repeated only when this changed. One row: FlowRunId, EndedUtc (none = no run, or no table). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowRun') IS NOT NULL
    SELECT TOP (1) FlowRunId, EndedUtc FROM cfg.FlowRun WHERE EndedUtc IS NOT NULL ORDER BY EndedUtc DESC;
'@
}

function Get-SIDataOutDataRun {
    <# The newest ended pipeline run's id ('' = not known: the measure runs). -Store: the settings database. Never throws. #>
    param($Store)
    try {
        if (-not $Store -or -not $Store.Invoke) { return '' }
        $row = @(@(& $Store.Invoke (Get-SIDataOutDataRunSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }) | Select-Object -First 1
        if (-not $row) { return '' }
        $e = $row['EndedUtc']; $es = ''
        if ($e -is [datetime]) { $es = $e.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } elseif ($e -isnot [System.DBNull]) { $es = [string]$e }
        ('{0}@{1}' -f [string]$row['FlowRunId'], $es)
    } catch { '' }
}

function Measure-SIDataOutSnowLengths {
    <#
        ONE ServiceNow contract output, measured on the FULL data: every page read from the data database (-Invoke), built by
        the push's own path and measured (Add-SISnowLengthMeasure) -- per column the longest value, its record and, with
        -Limits (column, lower case -> max length), how many are longer. Nothing is sent, no batch is opened, no state and no
        run is recorded. Returns @{ Ok; Why; Measure (New-SISnowLengthMeasure); Pages; DataRun; TimedOut }. Never throws.
        -TimeLimitSec: 0 = no limit (Verify). Else no page is built past it, and every read of the data database gets the time
        that is left as its own limit; a measure that is not finished then is Ok = $false with TimedOut = $true.
        -Store: the settings database (the scope, the state each action is decided from); -Model / -Catalog / -Disabled*: tests.
    #>
    param([Parameter(Mandatory)][string]$Output, [Parameter(Mandatory)][scriptblock]$Invoke, $Store, [System.Collections.IDictionary]$Limits,
          $Model, [object[]]$Catalog, [scriptblock]$Log, $DisabledPolicy, [string[]]$DisabledCis, [int]$PageSize = 5000, [double]$TimeLimitSec = 0)
    if (-not $Log) { $Log = { param($l, $m) } }
    $acc = New-SISnowLengthMeasure
    $until = [datetime]::MaxValue
    if ($TimeLimitSec -gt 0) {
        $until = [datetime]::UtcNow.AddSeconds($TimeLimitSec)
        # SICommandTimeoutSec: the data database's own limit for one call (New-SIDataSqlInvoke; never sent as a parameter)
        $inner = $Invoke
        $Invoke = {
            param($sql, $p, $mode)
            $q = @{}; if ($p) { foreach ($k in @($p.Keys)) { $q[$k] = $p[$k] } }
            $q['SICommandTimeoutSec'] = [int][Math]::Max(1, [Math]::Ceiling(($until - [datetime]::UtcNow).TotalSeconds))
            & $inner $sql $q $mode
        }.GetNewClosure()
    }
    $late = { param($built) 'the time limit of {0:0.#} minutes was reached after {1:N0} row(s)' -f ($TimeLimitSec / 60), [long]$built }
    try {
        if (-not (Test-SIDataOutContractOutput -Output $Output)) { return [pscustomobject]@{ Ok = $false; Why = ('{0} is not a ServiceNow output' -f $Output); Measure = $null; Pages = 0L; DataRun = '' } }
        if (-not $Catalog) { $Catalog = Get-SIDataOutCatalog }
        $e = @($Catalog | Where-Object { $_ -and [string]$_.output -eq $Output }) | Select-Object -First 1
        if (-not $e) { return [pscustomobject]@{ Ok = $false; Why = ('{0} is not in the data-out catalog' -f $Output); Measure = $null; Pages = 0L; DataRun = '' } }
        if (-not $Model) { $Model = Get-SIDataModel }
        $map = $Model.Outputs[$Output]
        if ($null -eq $map) { return [pscustomobject]@{ Ok = $false; Why = ('the output map {0} is not in the data model' -f $Output); Measure = $null; Pages = 0L; DataRun = '' } }
        $vm = $null; if ($Model['value-maps']) { $vm = $Model['value-maps'].maps }
        # the disabled accounts are left out exactly as the push leaves them out (SI_DisabledAssets_Connectors)
        $doDisabled = $null
        if (-not (Test-SIDisabledIncluded -Stage Connectors -Policy $DisabledPolicy)) {
            $dcis = @()
            if ($null -ne $DisabledCis) { $dcis = @($DisabledCis) }
            else { try { $dcis = @((Read-SIDataOutDisabledCis -Invoke $Invoke).Cis) } catch { & $Log 'WARN' ('data out  : the disabled accounts could not be read ({0}) -- their rows are measured too' -f $_.Exception.Message) } }
            $doDisabled = New-SIDataOutDisabled -Cis ([string[]]@($dcis))
        }
        $dataRun = Get-SIDataOutDataRun -Store $Store
        $cur = New-SIDataOutItemCursor -Invoke $Invoke -Grain ([string]$map.grain) -Disabled $doDisabled -PageSize $PageSize
        $r = Invoke-SIDataOutWriter -Entry $e -Map $map -Cursor $cur -ValueMaps $vm -Store $Store -Log $Log -Selected -NoProgress -PageSize $PageSize -MeasureInto $acc -MeasureLimits $Limits -MeasureUntil $until
        if (-not $r -or -not $r.PSObject.Properties['Measured'] -or -not $r.Ok) {
            $why = if ($r -and $r.PSObject.Properties['Why'] -and $r.Why) { [string]$r.Why } else { 'the output could not be built' }
            $timedOut = ($TimeLimitSec -gt 0 -and [datetime]::UtcNow -ge $until)
            if ($timedOut) { $why = & $late $acc.Rows }
            return [pscustomobject]@{ Ok = $false; Why = $why; Measure = $null; Pages = 0L; DataRun = $dataRun; TimedOut = $timedOut }
        }
        [pscustomobject]@{ Ok = $true; Why = ''; Measure = $acc; Pages = [long]$r.Pages; DataRun = $dataRun }
    } catch {
        $timedOut = ($TimeLimitSec -gt 0 -and [datetime]::UtcNow -ge $until)
        [pscustomobject]@{ Ok = $false; Why = $(if ($timedOut) { & $late $acc.Rows } else { [string]$_.Exception.Message }); Measure = $null; Pages = 0L; DataRun = ''; TimedOut = $timedOut }
    }
}

function Get-SIDataOutSnowMeasureContext {
    <#
        What the ServiceNow checks measure with (Invoke-SISnowChecks): @{ Invoke; Store; Log } -- the install's
        data database (SI_ProSqlServer / SI_ProSqlDatabase, or SI_Pro_DataSqlServer / SI_Pro_DataSqlDatabase, as the data-out
        job) and its settings database. $null when no data database is configured here (the checks then say "not measured").
    #>
    param($Store, [scriptblock]$Log)
    try {
        if (-not (Get-Command -Name Resolve-SIDataSettings -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'data-sql', 'SI-DataModel.ps1')) }
        if (-not (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), '_shared', 'data-sql', 'SI-DataSql.ps1')) }
        $g = @{}
        foreach ($n in 'SI_ProSqlServer', 'SI_ProSqlDatabase', 'SI_Pro_DataSqlServer', 'SI_Pro_DataSqlDatabase', 'SI_Pro_DataRetentionDays', 'SI_Pro_DataLookbackDays', 'SI_AssetProperties', 'SI_AssetProperties_RetentionDays') {
            $g[$n] = Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        }
        $settings = Resolve-SIDataSettings -Globals $g
        if (@($settings.Problems).Count) { return $null }
        $inv = New-SIDataSqlInvoke -Server $settings.Server -Database $settings.Database -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint -CommandTimeoutSec 0
        # data, not a closure: a GetNewClosure() block cannot see the functions its caller dot-sourced
        [pscustomobject]@{ Invoke = $inv; Store = $Store; Log = $Log }
    } catch { $null }
}

# =====================================================================================================================
#  THE STEP
# =====================================================================================================================

function Invoke-SIDataOut {
    <#
    .SYNOPSIS  P5: every enabled data-out connector of this edition, from the database, through its output map in force.
               Never throws; returns one result per output.
    .PARAMETER Invoke  the data database (sidata.*), mode 'reader' | 'scalar'
    .PARAMETER Store   the settings database (cfg.ConnectorRun / ConnectorChange / DataOutItem); $null = not recorded
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$Invoke,
        $Store,
        [ValidateSet('community', 'pro')][string]$Edition = 'pro',
        $Setting,
        [string]$RunId = ([guid]::NewGuid().ToString()),
        [string]$OutputDir,
        [scriptblock]$Write,
        [object[]]$Catalog,
        $Model,
        [switch]$WhatIf,
        [scriptblock]$Log,
        # SI_DisabledAssets_* (Get-SIDisabledAssetPolicy; tests) -- default: the live settings
        $DisabledPolicy,
        # the CIs of disabled accounts (tests) -- default: read from the database (Get-SIDataOutDisabledCiSql)
        [string[]]$DisabledCis,
        # ONE INCOMPLETE REPORT DOES NOT HOLD A WHOLE RUN: the reports the newest run could not complete (the data sync's
        # verdict) -- what they found and this run does not have is kept as last sent (Get-SIDataOutCarryKeysSql)
        [AllowEmptyCollection()][string[]]$FrozenReports = @(),
        # CR2 (#656): { param([string]$Connector) } -> a Resolve-SIDataHealthHold result. An output whose connector is HELD
        # (SecurityInsight's data Unhealthy, no SuperAdmin let it through) writes nothing this run: its result is 'held' and
        # what it last sent stays as it was. Not given = nothing is held (as before).
        [scriptblock]$HoldCheck
    )
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    $results = New-Object System.Collections.Generic.List[object]
    try {
        if (-not $Catalog) { $Catalog = Get-SIDataOutCatalog }
        if ($null -eq $Setting) { $Setting = Get-Variable -Name SI_DataOut_Outputs -Scope Global -ValueOnly -ErrorAction SilentlyContinue }
        $en = Get-SIDataOutEnabled -Catalog $Catalog -Setting $Setting -Edition $Edition
        foreach ($u in $en.Unknown) { & $Log 'WARN' ("data out  : '{0}' in SI_DataOut_Outputs is no output -- left out" -f $u) }
        # SWITCHED OFF: an output of this step and edition that is not switched on, but ran before, gets an 'off' run row --
        # a stopped output shows as off, never as silent (one that never ran gets none)
        if ($Store -and -not $WhatIf) {
            $onIds = @($en.Outputs | ForEach-Object { [string]$_.output })
            $offs = @($Catalog | Where-Object { $_ -and [string]$_.kind -ne 'fixed' -and @($_.editions) -contains $Edition -and
                                                -not [string](Get-SIItemValue $_ 'step') -and $onIds -notcontains [string]$_.output })
            if ($offs.Count) {
                $ran = @(Get-SIDataOutConnectorsThatRan -Store $Store -Names ([string[]]@($offs | ForEach-Object { [string]$_.connector })))
                foreach ($oe in $offs) {
                    if ($ran -notcontains [string]$oe.connector) { continue }
                    & $Log 'INFO' ("data out  : {0} is switched off (SI_DataOut_Outputs) -- not written; recorded as off" -f [string]$oe.output)
                    $results.Add([pscustomobject]@{ Output = [string]$oe.output; Connector = [string]$oe.connector; Outcome = 'off'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = 'switched off'; Target = '' })
                    Write-SIDataOutStateRun -Store $Store -Entry $oe -RunId $RunId -Outcome off -Why 'switched off (SI_DataOut_Outputs)' -Log $Log
                }
            }
        }
        if (-not @($en.Outputs).Count) { & $Log 'INFO' 'data out  : no output is switched on'; return $results.ToArray() }
        if (-not $Model) { $Model = Get-SIDataModel }
        $vm = $null; if ($Model['value-maps']) { $vm = $Model['value-maps'].maps }
        # SI_DisabledAssets_Connectors: off (the default) leaves disabled accounts and devices out of every output, frozen
        # A LIST THAT CANNOT BE READ IS NOT AN EMPTY LIST (#1729): the ServiceNow outputs are not sent this run -- sending would
        # create records for accounts the setting leaves out. A file output goes on with what the rows say themselves.
        $doDisabled = $null; $disabledWhy = ''
        if (-not (Test-SIDisabledIncluded -Stage Connectors -Policy $DisabledPolicy)) {
            $dcis = @()
            if ($null -ne $DisabledCis) { $dcis = @($DisabledCis) }
            else {
                try {
                    $rd = Read-SIDataOutDisabledCis -Invoke $Invoke; $dcis = @($rd.Cis)
                    $dl = Format-SIDataOutDisabledCiLine -Total @($rd.Cis).Count -Itself ([int]$rd.Itself)
                    if ($dl) { & $Log $dl.Level $dl.Text }
                }
                catch {
                    $disabledWhy = ('which accounts and devices are disabled could not be read ({0}) -- nothing is sent to ServiceNow without it (SI_DisabledAssets_Connectors is off); the next run sends it' -f $_.Exception.Message)
                    & $Log 'WARN' ("data out  : the disabled accounts could not be read ({0}) -- the ServiceNow outputs are not sent this run; in a file output only items that say so themselves are left out" -f $_.Exception.Message)
                }
            }
            $doDisabled = New-SIDataOutDisabled -Cis ([string[]]@($dcis))
        }
        # per report: the findings of reports the newest run could not complete that this run does not have (their open
        # lifecycle rows) -- kept as last sent in every findings output; the summary keeps those reports' groups
        # #639: the data database's staging -- the keys each output has seen this run (and the carried ones) are staged there,
        # a page at a time, never held whole; a database that cannot say it has the tables keeps them in memory as before
        $stage = $null
        if (Test-SIDataOutStageReady -Invoke $Invoke -Log $Log) { $stage = $Invoke }
        $carryKeys = New-SIDataOutKeySet -Stage $stage; $carryPre = @()
        $frz = @($FrozenReports | Where-Object { "$_".Trim() })
        if ($frz.Count) {
            $carryPre = @($frz | ForEach-Object { ([string]$_).Trim() + '|' })
            try {
                # #899: ONLY the findings in each report's LAST COMPLETE result (the collection the data sync's carry took it
                # from) are kept as last sent -- a lifecycle state alone is never enough to re-send a row
                $srcRows = @(@(& $Invoke (Get-SIDataOutCarrySourceSql) @{ frozenReports = (ConvertTo-Json -InputObject @($frz) -Compress) } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] })
                $perRep = [ordered]@{}
                foreach ($sr in $srcRows) {
                    $fid = $sr['FromCollectionId']; if ($fid -is [System.DBNull]) { $fid = $null }
                    $perRep[[string]$sr['ReportName']] = @{ From = $fid; N = 0L }
                }
                $srcJson = ConvertTo-Json -Compress -InputObject @(foreach ($k in $perRep.Keys) { if ($null -ne $perRep[$k].From) { [ordered]@{ ReportName = [string]$k; FromId = [int]$perRep[$k].From } } })
                # a page at a time by the last complete result's own row id, each page's keys staged
                $aid = 0L
                while (@($perRep.Values | Where-Object { $null -ne $_.From }).Count -gt 0) {
                    $a = & $Invoke (Get-SIDataOutCarryKeysSql) @{ src = $srcJson; Take = 5000; AfterId = [string]$aid } 'reader'
                    $rows = @(@($a) | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }); $a = $null
                    if ($rows.Count -eq 0) { break }
                    $repOf = @{}
                    $pageKeys = [string[]]@(foreach ($cr in $rows) {
                        $ik = Get-SIDataOutItemKey -Grain 'ci_finding' -Item ([pscustomobject]@{ si_ci_id = $(if ($cr['CiId'] -is [System.DBNull]) { '' } else { [string]$cr['CiId'] }); si_asset_id = $(if ($cr['AssetId'] -is [System.DBNull]) { '' } else { [string]$cr['AssetId'] }); si_finding_key = [string]$cr['FindingKey'] })
                        if (-not $repOf.ContainsKey($ik)) { $repOf[$ik] = [string]$cr['ReportName'] }
                        $ik })
                    $new = Add-SIDataOutKeys -Set $carryKeys -Keys $pageKeys
                    foreach ($nk in $new) { $rn = $repOf[[string]$nk]; if ($rn -and $perRep.Contains($rn)) { $perRep[$rn].N++ } }
                    $aid = [long]$rows[$rows.Count - 1]['PageId']
                    if ($rows.Count -lt 5000) { break }
                    $rows = $null
                }
                # #1786: the reports that can't be verified in this run -- what was seen in their last verified result or since,
                # and is missing now, is kept as last sent too
                $unvRep = [ordered]@{}
                foreach ($sr in @(@(& $Invoke (Get-SIDataOutUnverifiedSourceSql) @{ frozenReports = (ConvertTo-Json -InputObject @($frz) -Compress) } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] })) {
                    if ([string]$sr['ReportName'] -and $null -ne $sr['Since'] -and -not ($sr['Since'] -is [System.DBNull])) { $unvRep[[string]$sr['ReportName']] = @{ Since = [string]$sr['Since']; N = 0L } }
                }
                if ($unvRep.Count) {
                    $uJson = ConvertTo-Json -Compress -InputObject @(foreach ($k in $unvRep.Keys) { [ordered]@{ ReportName = [string]$k; Since = [string]$unvRep[$k].Since } })
                    $ao = ''; $ak = ''
                    while ($true) {
                        $a = & $Invoke (Get-SIDataOutUnverifiedKeysSql) @{ src = $uJson; Take = 5000; AfterOwner = $ao; AfterKey = $ak } 'reader'
                        $rows = @(@($a) | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }); $a = $null
                        if ($rows.Count -eq 0) { break }
                        $repOf = @{}
                        $pageKeys = [string[]]@(foreach ($cr in $rows) {
                            $ik = Get-SIDataOutItemKey -Grain 'ci_finding' -Item ([pscustomobject]@{ si_ci_id = $(if ($cr['CiId'] -is [System.DBNull]) { '' } else { [string]$cr['CiId'] }); si_asset_id = $(if ($cr['AssetId'] -is [System.DBNull]) { '' } else { [string]$cr['AssetId'] }); si_finding_key = [string]$cr['FindingKey'] })
                            if (-not $repOf.ContainsKey($ik)) { $repOf[$ik] = [string]$cr['ReportName'] }
                            $ik })
                        $new = Add-SIDataOutKeys -Set $carryKeys -Keys $pageKeys
                        foreach ($nk in $new) { $rn = $repOf[[string]$nk]; if ($rn -and $unvRep.Contains($rn)) { $unvRep[$rn].N++ } }
                        $ao = [string]$rows[$rows.Count - 1]['PageOwner']; $ak = [string]$rows[$rows.Count - 1]['FindingKey']
                        if ($rows.Count -lt 5000) { break }
                    }
                    foreach ($k in $unvRep.Keys) { & $Log 'INFO' ("data out  : report {0} can't be verified in this run: {1} finding(s) that are missing from it are kept as last sent (seen since {2})" -f $k, $unvRep[$k].N, $unvRep[$k].Since) }
                }
                foreach ($k in $perRep.Keys) {
                    if ($null -eq $perRep[$k].From -and $unvRep.Contains([string]$k)) { continue }
                    if ($null -eq $perRep[$k].From) { & $Log 'INFO' ("data out  : report {0} not complete: it has no complete earlier result -- nothing of it is re-sent" -f $k) }
                    else { & $Log 'INFO' ("data out  : report {0} not complete: {1} rows of its last complete result re-sent (collection {2})" -f $k, $perRep[$k].N, $perRep[$k].From) }
                }
            } catch { & $Log 'WARN' ("data out  : the findings of the report(s) the newest run could not complete could not be read ({0}) -- they may show as no longer sent this run; nothing is closed on it" -f $_.Exception.Message) }
            & $Log 'INFO' ("data out  : {0} could not be completed or verified in the newest run -- {1} finding(s) of their earlier result that this run does not have are kept as last sent" -f ($frz -join ', '), $carryKeys.Count)
        }
        $srcEmpty = $null
        # #639: every output reads ITS grain from the database a page at a time (Read-SIDataOutItemPages) -- no grain is
        # read whole, and none is kept for the next output (the findings were held in about six copies across the outputs).
        # A read that fails is that output's failure (its result says why), never an output silently left out.
        foreach ($e in $en.Outputs) {
            $map = $Model.Outputs[[string]$e.output]
            if ($null -eq $map) {
                & $Log 'WARN' ("data out  : the output map '{0}' is not in the data model -- left out" -f $e.output)
                $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'failed'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = 'its output map is not in the data model'; Target = '' })
                continue
            }
            if ($HoldCheck -and -not $WhatIf) {
                $hold = $null
                try { $hold = & $HoldCheck ([string]$e.connector) } catch { $hold = [pscustomobject]@{ Held = $true; Reason = ('it could not be checked whether this output may send ({0}); nothing is sent until it can be' -f $_.Exception.Message) } }
                if ($hold -and $hold.Held) {
                    & $Log 'WARN' ("data out  : {0} HELD -- {1}" -f [string]$e.output, [string]$hold.Reason)
                    $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'held'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = [string]$hold.Reason; Target = '' })
                    # the hold is recorded as this output's run (held, and why) -- never a silent output
                    Write-SIDataOutStateRun -Store $Store -Entry $e -RunId $RunId -Outcome held -Why ('held -- {0}' -f [string]$hold.Reason) -Log $Log
                    continue
                }
            }
            if ($disabledWhy -and [string]$e.kind -eq 'servicenow-importset') {
                $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'failed'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = $disabledWhy; Target = '' })
                if (-not $WhatIf) { Write-SIDataOutStateRun -Store $Store -Entry $e -RunId $RunId -Outcome failed -Why $disabledWhy -Log $Log }
                continue
            }
            $doGrain = [string]$map.grain
            # THE LINKS WAIT WITH THE FINDINGS THEY NAME. The catalog's order puts the findings before the links in every run
            if ($doGrain -eq 'remediation_task_finding' -and -not $WhatIf) {
                $why = Get-SIDataOutLinkWait -Entry $e -Store $Store -Outputs @($en.Outputs) -Results $results.ToArray() -Log $Log
                if ($why) {
                    & $Log 'INFO' ("data out  : {0} waits -- {1}" -f [string]$e.output, $why)
                    # no HeldByCheck: it is no fault of this output, so no issue of the run
                    $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'held'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = $why; Target = '' })
                    Write-SIDataOutStateRun -Store $Store -Entry $e -RunId $RunId -Outcome held -Why ('held -- {0}' -f $why) -Log $Log
                    continue
                }
            }
            # THE FINDINGS ARE NOT STORED YET: the published collection has findings, the findings per CI hold none -- this
            # output would write an empty table. It is NOT a success: the last file is kept, nothing is marked "no longer
            # sent" (the last known good data stands) and the run says why -- a warning, the run goes on
            if ($doGrain -in 'ci_finding', 'finding_summary') {
                if ($null -eq $srcEmpty) {
                    $srcEmpty = [pscustomobject]@{ Empty = $false; Rows = $null }
                    try {
                        $se = @(@(& $Invoke (Get-SIDataOutSourceEmptySql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] }) | Select-Object -First 1
                        if ($se -and [int]$se['PublishedHas'] -eq 1 -and [int]$se['CiHas'] -eq 0) {
                            $srcEmpty = [pscustomobject]@{ Empty = $true; Rows = $(if ($se['PublishedRows'] -is [System.DBNull]) { $null } else { [long]$se['PublishedRows'] }) }
                        }
                    } catch {
                        # not known counts as not stored: a list nobody can vouch for would tell what is missing as gone
                        $srcEmpty = [pscustomobject]@{ Empty = $false; Rows = $null; Unread = ('whether the findings are stored could not be read ({0}) -- nothing is written or marked no longer sent, the last sent stands; the next run sends it' -f $_.Exception.Message) }
                    }
                }
                if ($srcEmpty.PSObject.Properties['Unread']) {
                    & $Log 'WARN' ("data out  : {0} not written -- {1}" -f [string]$e.output, $srcEmpty.Unread)
                    $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'failed'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = $srcEmpty.Unread; Target = '' })
                    if (-not $WhatIf) { Write-SIDataOutStateRun -Store $Store -Entry $e -RunId $RunId -Outcome failed -Why $srcEmpty.Unread -Log $Log }
                    continue
                }
                if ($srcEmpty.Empty) {
                    $why = ('the published collection has {0} findings, but the findings per CI are not stored yet -- the last file is kept and nothing is marked no longer sent' -f $(if ($null -ne $srcEmpty.Rows) { '{0:N0}' -f $srcEmpty.Rows } else { 'its' }))
                    & $Log 'WARN' ("data out  : {0} not written -- {1}" -f [string]$e.output, $why)
                    $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'source-empty'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = $why; Target = '' })
                    if (-not $WhatIf) { Write-SIDataOutStateRun -Store $Store -Entry $e -RunId $RunId -Outcome source-empty -Why $why -Log $Log }
                    continue
                }
            }
            # AN EMPTY LIST OF MACHINES where machines were sent before is not a list: the last sent stands, in ServiceNow and in a file
            if ($doGrain -eq 'ci' -and $Store) {
                $why = ''
                try {
                    if ([int](& $Invoke "SELECT CASE WHEN OBJECT_ID('sidata.Ci') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.Ci) THEN 1 ELSE 0 END" @{} 'scalar') -eq 0 -and
                        [int](& $Store.Invoke "SELECT CASE WHEN OBJECT_ID('cfg.DataOutItem') IS NOT NULL AND EXISTS (SELECT 1 FROM cfg.DataOutItem WHERE OutputId = @OutputId) THEN 1 ELSE 0 END" @{ OutputId = [string]$e.output } 'scalar') -eq 1) {
                        $why = 'the list of machines is empty, although machines were sent before -- nothing is sent and no machine is told as retired; the last sent stands until the list is back'
                    }
                } catch { $why = ('whether the list of machines is stored could not be read ({0}) -- nothing is sent, the last sent stands; the next run sends it' -f $_.Exception.Message) }
                if ($why) {
                    & $Log 'WARN' ("data out  : {0} not written -- {1}" -f [string]$e.output, $why)
                    $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'source-empty'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = $why; Target = '' })
                    if (-not $WhatIf) { Write-SIDataOutStateRun -Store $Store -Entry $e -RunId $RunId -Outcome source-empty -Why $why -Log $Log }
                    continue
                }
            }
            # the grain is PULLED a page at a time by the writer, when its destination is ready for the next page
            $doCursor = New-SIDataOutItemCursor -Invoke $Invoke -Grain $doGrain -Disabled $doDisabled -Stage $stage
            # #1277 the remediation task outputs get the vulnerable-item output's scope (and, while the CI output is on, the CI
            # output's): a task of findings ServiceNow does not get is not sent. A scope that cannot be read FAILS this output.
            if ($doGrain -in 'remediation_task', 'remediation_task_finding') {
                try {
                    $ts = @{ Scope = (Get-SIOutputScope -Destination 'vuln-servicenow'); CiScope = $null; LeftOut = 0L; Record = (-not $WhatIf) }
                    $ciE = @($Catalog | Where-Object { [string]$_.output -eq 'servicenow-ci' }) | Select-Object -First 1
                    if ($ciE -and (Test-SIDataOutSwitchedOn -Entry $ciE -Edition $Edition -Setting $Setting)) { $ts.CiScope = Get-SIOutputScope -Destination 'cmdb-servicenow' }
                    $doCursor['TaskScope'] = $ts
                    & $Log 'INFO' ("data out  : {0} -- the vulnerable items' scope applies: {1}" -f [string]$e.output, $(if ($null -eq $ts.Scope) { 'everything' } else { Get-SIOutputScopeText $ts.Scope }))
                } catch {
                    $why = ('its scope could not be read -- {0}' -f $_.Exception.Message)
                    & $Log 'WARN' ("data out  : {0} not written -- {1}" -f [string]$e.output, $why)
                    $results.Add([pscustomobject]@{ Output = [string]$e.output; Connector = [string]$e.connector; Outcome = 'failed'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = $why; Target = '' })
                    continue
                }
            }
            $ck = @(); $cp = @()
            if ($doGrain -eq 'ci_finding') { $ck = $carryKeys } elseif ($doGrain -eq 'finding_summary') { $cp = $carryPre }
            $owClock = [Diagnostics.Stopwatch]::StartNew()
            $owRes = Invoke-SIDataOutWriter -Entry $e -Map $map -Cursor $doCursor -ValueMaps $vm -Store $Store -Write $Write -RunId $RunId -OutputDir $OutputDir -WhatIf:$WhatIf -Log $Log `
                -CarrySet $(if ($ck -is [hashtable]) { $ck } else { $null }) -CarryPrefixes $cp -Stage $stage -Selected
            $results.Add($owRes)
            if ($doCursor.ContainsKey('TaskScope') -and $doCursor.TaskScope -and [long]$doCursor.TaskScope.LeftOut -gt 0) {
                & $Log 'INFO' ("data out  : {0} -- {1} row(s) left out: their findings are outside the vulnerable items' scope" -f [string]$e.output, $doCursor.TaskScope.LeftOut)
            }
            # 2026-10-25 each output's time and rows: the log line and cfg.StepPhaseTime (the settings database; never fails the output)
            $owSec = $owClock.Elapsed.TotalSeconds
            $owRows = -1L; try { if ($owRes -and $owRes.PSObject.Properties['Rows']) { $owRows = [long]$owRes.Rows } } catch { $owRows = -1L }
            & $Log 'INFO' ("timing      : data out {0} -- {1:N1} s, {2:N0} row(s)" -f [string]$e.output, $owSec, $owRows)
            if (-not $WhatIf -and $Store -and $Store.Invoke -and (Get-Command -Name Write-SIStepPhase -ErrorAction SilentlyContinue)) { $null = Write-SIStepPhase -Invoke $Store.Invoke -Job 'asset-datasync' -Phase ('data out ' + [string]$e.output) -Seconds $owSec -Rows $owRows }
        }
        Clear-SIDataOutKeySet -Set $carryKeys
    } catch {
        & $Log 'WARN' ("data out  : not run this time -- {0}" -f $_.Exception.Message)
        $results.Add([pscustomobject]@{ Output = '(every output)'; Connector = ''; Outcome = 'failed'; Rows = 0; Written = 0; Updated = 0; Removed = 0; Unchanged = 0; Errors = 0; Why = $_.Exception.Message; Target = '' })
    }
    # one result per output, as items: @(Invoke-SIDataOut ...) counts the outputs
    return $results.ToArray()
}

function Get-SIDataOutIssues {
    <#
        PURE. #639 (working rule 4): the outputs of a data-out step that did not deliver, as run issues -- FAILED, because the
        customer's file or hand-off is missing ('failed') or not whole ('partial': some rows did not land; they are sent again
        next time). One plain line each. -Results: Invoke-SIDataOut's results.
    #>
    param([AllowEmptyCollection()][object[]]$Results = @())
    foreach ($r in @($Results)) {
        if ($null -eq $r) { continue }
        $o = [string]$r.Outcome
        $name = [string]$r.Output; if ($r.PSObject.Properties['Connector'] -and [string]$r.Connector) { $name = '{0} ({1})' -f [string]$r.Output, [string]$r.Connector }
        if ($o -eq 'failed') { [pscustomobject]@{ Level = 'FAILED'; Text = ('the output {0} was not written -- {1}' -f $name, [string]$r.Why) } }
        # held by the ServiceNow check (not by the data health hold, which says so on its own page): the hand-off did not go
        elseif ($o -eq 'held' -and $r.PSObject.Properties['HeldByCheck'] -and $r.HeldByCheck) { [pscustomobject]@{ Level = 'FAILED'; Text = ('the output {0} was {1}' -f $name, [string]$r.Why) } }
        elseif ($o -eq 'partial') { [pscustomobject]@{ Level = 'FAILED'; Text = ('the output {0} is not whole -- {1} row(s) did not land ({2}); they are sent again on the next run' -f $name, [int]$r.Errors, [string]$r.Why) } }
        # #914 (b) the target's own import reported errors for SecurityInsight's batch (read back): an issue of the run, uplinked
        if ($r.PSObject.Properties['ImportErrors'] -and [long]$r.ImportErrors -gt 0) {
            [pscustomobject]@{ Level = 'FAILED'; Text = ('the output {0}: your ServiceNow import reported {1} error row(s) for batch {2} -- check the import set rows of that batch (sys_import_set_row, state error)' -f $name, [long]$r.ImportErrors, [string]$r.ImportErrorBatch) }
        }
        # the findings per CI are not stored yet: not written, the last file kept -- a warning, never a success
        elseif ($o -eq 'source-empty') { [pscustomobject]@{ Level = 'WARNING'; Text = ('the output {0} was not written -- {1}' -f $name, [string]$r.Why) } }
    }
}
