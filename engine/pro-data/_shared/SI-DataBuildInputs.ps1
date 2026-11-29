#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE BUILD INPUTS PRINT: ONE function (#1480 / #1483, coordinator 2026-11-28) for "were this
    collection's rows made with the inputs in force now?". A SHA-256 (hex, 64) over newline-joined parts, in this order:
      (the caller's own -Prefix parts first: #1483 adds its rule tag, column classes and context-column list)
      build=     Get-SIDataChangedSetBuildFingerprint (#1331 / #1479: data-model files, typing statement, templates, build settings)
      release=   the VERSION file above the solution root ('(dev)' without one)
      <file>=    the SHA-256 of the bytes of every writer file (SI-DataSql, RA-SqlStream, and in pro-data\_shared the data sync,
                 the fold, the asset merge, the repairs, the departments, the view context, what changed, remediations, pivots)
      view=      the SHA-256 of view-stored-columns.json
      db=        the departments' inputs: cfg.ResponsibilityOverride, cfg.Department, cfg.ResponsibilityRule (every row, key
                 order) and the cfg.Setting rows SI_Pro_Responsibility_%  ('-' for a table that is not there)
      cmdb=      #1480 the CMDB's services and their CIs (cfg.CmdbService, cfg.CmdbServiceAsset)
      exempt=    #1480 the exemptions (cfg.Exemption, cfg.ExemptionRequestItem)
      tags=      #1480 the CIs' platform tags the departments may read (sidata.AssetTag without its SeenAt)
      lifecycle= #1480 the CIs' lifecycle and CMDB columns and the settings that steer them (sidata.Ci when there; cfg.Setting
                 SI_Data_% / SI_Ci_%)
    Deterministic; THROWS when a part cannot be read (a caller then fails closed); callable at the data sync's start and at any
    later step. -Parts: the parts as 'name=hash' lines (so a log can say WHICH input changed) beside the print. No PowerShell
    module. PS 5.1 + 7.
#>

$script:SIDataBuildInputsRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$script:SIDataBuildInputsWriters = @('engine/_shared/data-sql/SI-DataSql.ps1', 'engine/risk-analysis/_shared/RA-SqlStream.ps1', 'engine/pro-data/_shared/SI-DataSync.ps1',
    'engine/pro-data/_shared/SI-DataFindingFold.ps1', 'engine/pro-data/_shared/SI-DataAssetMerge.ps1', 'engine/pro-data/_shared/SI-DataRepair.ps1',
    'engine/pro-data/_shared/SI-DataResponsibility.ps1', 'engine/pro-data/_shared/SI-DataViewContext.ps1', 'engine/pro-data/_shared/SI-DataChangedSet.ps1',
    'engine/pro-data/_shared/SI-DataRemediation.ps1', 'engine/pro-data/_shared/SI-DataPivots.ps1')
$script:SIDataBuildInputsViewList = @('pro-management', 'src', 'SI.Management.Core', 'ProData', 'DataModel', 'view-stored-columns.json')

function Get-SIDataBuildInputsRelease {
    <# The release this code is (the first VERSION / VERSION.txt above the solution), '(dev)' without one. #>
    param([string]$Root = $script:SIDataBuildInputsRoot)
    $cur = $Root
    while ($cur) {
        foreach ($n in 'VERSION', 'VERSION.txt') {
            $f = Join-Path $cur $n
            if (Test-Path -LiteralPath $f) { try { $v = ([IO.File]::ReadAllText($f)).Trim(); if ($v) { return $v } } catch { } }
        }
        $up = Split-Path -Parent $cur; if (-not $up -or $up -eq $cur) { break }; $cur = $up
    }
    '(dev)'
}

function Get-SIDataBuildInputsSql {
    <# PURE. The inputs in the database, ONE row: Db (the departments' inputs: '<override>|<department>|<rule>|<settings>' as
       #1483 wrote it), Cmdb, Exempt, Tags, Lifecycle -- each a SHA-256 hex, '-' for a table that is not there. #>
    param([AllowNull()][string[]]$TagNames = $null)
    $t = { param($n, $sel = '*', $order = '1', $where = '') "CASE WHEN OBJECT_ID(N'$n') IS NULL THEN N'-' ELSE CONVERT(nvarchar(64), HASHBYTES('SHA2_256', ISNULL((SELECT $sel FROM $n$where ORDER BY $order FOR JSON PATH, INCLUDE_NULL_VALUES), N'[]')), 2) END" }
    # the tags: every tag (-TagNames not given), or only the tag names the departments read (none = an empty list)
    $tagWhere = ''
    if ($null -ne $TagNames) { $tagWhere = $(if (@($TagNames).Count) { ' WHERE TagName IN (' + ((@($TagNames) | ForEach-Object { "N'" + ([string]$_).Replace("'", "''") + "'" }) -join ', ') + ')' } else { ' WHERE 1 = 0' }) }
    $setting = { param($like) "CASE WHEN OBJECT_ID(N'cfg.Setting') IS NULL THEN N'-' ELSE CONVERT(nvarchar(64), HASHBYTES('SHA2_256', ISNULL((SELECT s.Name, s.Scope, s.ValueJson FROM cfg.Setting AS s WHERE $like ORDER BY s.Name, s.Scope FOR JSON PATH, INCLUDE_NULL_VALUES), N'[]')), 2) END" }
    $lc = "CASE WHEN OBJECT_ID(N'sidata.Ci') IS NULL OR COL_LENGTH(N'sidata.Ci', N'Lifecycle') IS NULL THEN N'-' ELSE CONVERT(nvarchar(64), HASHBYTES('SHA2_256', ISNULL((SELECT ci.CiId, ci.Lifecycle, ci.CmdbId, ci.CmdbName, ci.CmdbCriticality FROM sidata.Ci AS ci ORDER BY ci.CiId FOR JSON PATH, INCLUDE_NULL_VALUES), N'[]')), 2) END"
    @"
SET NOCOUNT ON;
SELECT CONCAT($(& $t 'cfg.ResponsibilityOverride'), N'|', $(& $t 'cfg.Department'), N'|', $(& $t 'cfg.ResponsibilityRule'), N'|', $(& $setting "s.Name LIKE N'SI[_]Pro[_]Responsibility[_]%'")) AS Db,
       CONCAT($(& $t 'cfg.CmdbService'), N'|', $(& $t 'cfg.CmdbServiceAsset')) AS Cmdb,
       CONCAT($(& $t 'cfg.Exemption'), N'|', $(& $t 'cfg.ExemptionRequestItem')) AS Exempt,
       $(& $t 'sidata.AssetTag' 'AssetKey, Source, TagName, TagValue' 'AssetKey, Source, TagName, TagValue' $tagWhere) AS Tags,
       CONCAT($lc, N'|', $(& $setting "s.Name LIKE N'SI[_]Data[_]%' OR s.Name LIKE N'SI[_]Ci[_]%'")) AS Lifecycle;
"@
}

function Get-SIDataBuildInputsPrint {
    <#
        THE BUILD INPUTS PRINT (see the file header). -Prefix: the caller's own parts, first. -Parts: answers @{ Print; Parts
        (the 'name=hash' lines, in order) } instead of the print alone. THROWS when a part cannot be read.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$Root = $script:SIDataBuildInputsRoot, [string[]]$Prefix = @(), [switch]$Parts,
          # #1480 the tag names the departments read (not given = every tag, as a caller that does not know the policy must),
          # and the departments' policy as the job gives it (its text: sources, tag names, default department) -- '' = none
          [AllowNull()][string[]]$TagNames = $null, [string]$Policy = '')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hex = { param([byte[]]$b) ([System.BitConverter]::ToString($sha.ComputeHash($b))).Replace('-', '') }
        $fileHash = { param($p) if (-not (Test-Path -LiteralPath $p)) { throw "the build input file is not there: $p" }; & $hex ([IO.File]::ReadAllBytes($p)) }
        $list = New-Object System.Collections.Generic.List[string]
        foreach ($x in @($Prefix)) { $list.Add([string]$x) }
        if (-not (Get-Command -Name Get-SIDataChangedSetBuildFingerprint -ErrorAction SilentlyContinue)) { throw 'the build fingerprint (SI-DataChangedSet.ps1) is not loaded' }
        $list.Add('build=' + [string](Get-SIDataChangedSetBuildFingerprint -Invoke $Invoke -Root $Root).Print)
        $list.Add('release=' + (Get-SIDataBuildInputsRelease -Root $Root))
        foreach ($w in $script:SIDataBuildInputsWriters) { $list.Add($w + '=' + (& $fileHash ([IO.Path]::Combine($Root, $w)))) }
        $list.Add('view=' + (& $fileHash ([IO.Path]::Combine([string[]](@($Root) + @($script:SIDataBuildInputsViewList))))))
        $row = @(@(& $Invoke (Get-SIDataBuildInputsSql -TagNames $TagNames) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($null -eq $row) { throw 'the build inputs in the database could not be read' }
        $get = { param($n) $v = $(if ($row -is [System.Collections.IDictionary]) { $row[$n] } else { $row.$n }); if ($null -eq $v -or $v -is [System.DBNull] -or [string]$v -eq '') { throw "the build input '$n' could not be read" }; [string]$v }
        $list.Add('db=' + (& $get 'Db'))
        $list.Add('cmdb=' + (& $get 'Cmdb'))
        $list.Add('exempt=' + (& $get 'Exempt'))
        $list.Add('tags=' + (& $get 'Tags'))
        $list.Add('lifecycle=' + (& $get 'Lifecycle'))
        if ($Policy) { $list.Add('policy=' + (& $hex ([Text.Encoding]::UTF8.GetBytes($Policy)))) }
        $print = & $hex ([Text.Encoding]::UTF8.GetBytes(($list.ToArray() -join "`n")))
        if ($Parts) { return [pscustomobject]@{ Print = $print; Parts = $list.ToArray() } }
        $print
    } finally { $sha.Dispose() }
}

function Compare-SIDataBuildInputsParts {
    <# PURE. The names of the parts that differ between two 'name=hash' lists (a part only in one of them counts). #>
    param([AllowEmptyCollection()][string[]]$Then = @(), [AllowEmptyCollection()][string[]]$Now = @())
    $a = @{}; foreach ($l in @($Then)) { $i = $l.IndexOf('='); if ($i -gt 0) { $a[$l.Substring(0, $i)] = $l.Substring($i + 1) } }
    $b = @{}; foreach ($l in @($Now)) { $i = $l.IndexOf('='); if ($i -gt 0) { $b[$l.Substring(0, $i)] = $l.Substring($i + 1) } }
    @(@($a.Keys) + @($b.Keys) | Sort-Object -Unique | Where-Object { [string]$a[$_] -cne [string]$b[$_] })
}
