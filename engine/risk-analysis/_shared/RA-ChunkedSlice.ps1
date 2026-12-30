#Requires -Version 7.0
<#
    Risk Analysis -- ONE QUERY SLICE OF A DETAILED REPORT, PROCESSED A PART AT A TIME (#1321, SCALE-2 #1314).

    Before: a slice's rows went through the whole path at once -- the rows, the rows with their context, the scored rows,
    the shaped rows and their stored form were all in memory together, and a slice too large for that was given up and
    asked again in smaller slices (the largest install: split again and again, depth 9 on one report). Now:

      PASS 1, a part at a time (the slice's rows in their own order): the SAME filters, context, scoring and shaping as
      before (Invoke-RAReportRows), the duplicates found with ONE key set over the whole slice (Calculate-RiskScore
      -SharedSeenKeys: the first row with a key is kept, exactly as one pass over the slice keeps it), and each row turned
      into TEXT only (ConvertTo-RAChunkRecords: its stored values, its JSON fields one by one) -- the part's objects are let
      go before the next part.
      PASS 2, once per slice: what needs the whole slice is worked out over all of it, as before -- the order (the same
      Sort-Object over the same values in the same order: the same order, ties included), the report's columns (the union
      in that order), the trace names (two assets sharing a name get their id), whether the report is a Detailed shape --
      and the rows are written IN THAT ORDER, so every stored value, the write order (RaSeq) and the database's own row id
      (FindingId) are those of the one pass.

    The text of a slice stays in memory while it fits in a share of the worker's measured memory; beyond it, the parts
    are staged in the install's storage (blob, the run's storage account; a folder of the worker when the install has
    none), each with its row count and SHA-256 checked when it is read back, and written in the final order from there.
    The stage is removed when the slice is in, when it is asked again and when it fails; what a worker that was stopped
    left is removed at the end of its run and, at the latest, when the next run begins.

    SI_RA_ChunkRows            the rows of one part (default 10,000) -- it paces what is held at once; every row is kept
    SI_RA_ChunkMemoryBudgetMB  the text a slice keeps in memory before it is staged (default: a quarter of the memory the
                               worker has, measured)
#>

$script:RAChunkInv = [System.Globalization.CultureInfo]::InvariantCulture
$script:RAChunkStagePrefix = 'ra-slice-stage/'
# the record of one row (string[]): its fixed fields, then its JSON fields as name, text, name, text, ...
$script:RAChunkRecFixed = 9
$script:RAChunkStoreOverride = $null
# the largest text of one staged item (16 M characters, ~32 MB): what is written, read back and checked at once stays small;
# the read-back groups are as many as the parts, so each group is of the same size
$script:RAChunkStagePartChars = 16000000L
$script:RAChunkContainerReady = @{}

function Get-RAChunkRows {
    <# PURE over the setting. The rows of one part: SI_RA_ChunkRows (a whole number >= 1), else 10,000. #>
    param($Setting = $global:SI_RA_ChunkRows)
    $n = 0
    if ($null -ne $Setting -and [int]::TryParse(([string]$Setting).Trim(), [System.Globalization.NumberStyles]::Integer, $script:RAChunkInv, [ref]$n) -and $n -ge 1) { return $n }
    10000
}

function Get-RAChunkBudgetChars {
    <# The text (characters) a slice keeps in memory before it is staged: SI_RA_ChunkMemoryBudgetMB (0 = stage every part),
       else a quarter of the memory this process may use (GC.GetGCMemoryInfo -- in a container job, its limit). #>
    param($Setting = $global:SI_RA_ChunkMemoryBudgetMB)
    $mb = 0.0
    if ($null -ne $Setting -and ([string]$Setting).Trim() -ne '' -and [double]::TryParse(([string]$Setting).Trim(), [System.Globalization.NumberStyles]::Float, $script:RAChunkInv, [ref]$mb) -and $mb -ge 0) {
        return [long]($mb * 1MB / 2)
    }
    $avail = 0L
    try { $avail = [long][System.GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes } catch { $avail = 0L }
    if ($avail -le 0) { $avail = 8GB }
    # a character of a .NET string is two bytes
    [long]($avail / 4 / 2)
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE REPORT'S COLUMNS (moved here from Invoke-RAReportRows, unchanged: the one pass and the parts use the same code)
# ---------------------------------------------------------------------------------------------------------------------

function Get-RAReportDesiredColumns {
    <#
        PURE. A report's columns from its declared order, the engine's columns and the union of its rows' columns
        (first-seen order over the rows in their final order) -- exactly the list Invoke-RAReportRows built inline.
        Returns @{ Columns; Rescued } (Rescued: columns the union added that the first row does not carry).
    #>
    param([string[]]$OutputPropertyOrder, [string[]]$ComputedCols, [string[]]$TraceCols, [string[]]$UnionProps, [string[]]$FirstRowProps)
    $DesiredColumns = @()
    if ($OutputPropertyOrder) { $DesiredColumns += ($OutputPropertyOrder | Where-Object { $_ -notin $TraceCols }) }
    $__dcList = New-Object 'System.Collections.Generic.List[object]'; foreach ($x in $DesiredColumns) { $__dcList.Add($x) }
    foreach ($c in $ComputedCols) { if ($__dcList -notcontains $c -and $c -notin $TraceCols) { $__dcList.Add($c) } }
    $DesiredColumns = $__dcList.ToArray()
    $systemArrayProps = @('Count','IsFixedSize','IsReadOnly','IsSynchronized','Length','LongLength','Rank','SyncRoot')
    $firstRowProps = @($FirstRowProps)
    $rescued = New-Object 'System.Collections.Generic.List[string]'
    $__dcList = New-Object 'System.Collections.Generic.List[object]'; foreach ($x in $DesiredColumns) { $__dcList.Add($x) }
    foreach ($p in @($UnionProps)) {
      if ($__dcList -notcontains $p -and $p -notin $TraceCols -and $p -notin $systemArrayProps) {
        $__dcList.Add($p)
        if ($p -notin $firstRowProps) { [void]$rescued.Add($p) }
      }
    }
    $DesiredColumns = $__dcList.ToArray()
    $weightCols = @('RiskScore_Weight_Factor','RiskScore_Weight_Detailed','RiskScoreTotal_Weighted')
    if (($DesiredColumns -contains 'RiskScoreTotal') -and (@($weightCols | Where-Object { $DesiredColumns -contains $_ }).Count -gt 0)) {
        $rebuilt = New-Object System.Collections.Generic.List[string]
        foreach ($c in $DesiredColumns) {
            if ($weightCols -contains $c) { continue }
            [void]$rebuilt.Add($c)
            if ($c -eq 'RiskScoreTotal') {
                foreach ($wc in $weightCols) {
                    if ($DesiredColumns -contains $wc) { [void]$rebuilt.Add($wc) }
                }
            }
        }
        $DesiredColumns = $rebuilt.ToArray()
    }
    $DesiredColumns = @($DesiredColumns) + @($TraceCols)
    $DesiredColumns = Get-RAUniqueColumns -Columns $DesiredColumns
    @{ Columns = $DesiredColumns; Rescued = $rescued.ToArray() }
}

function Update-RAFinalDesiredColumns {
    <# The run's column list across reports (the workbook's 'Details' sheet): -OutCols added, case-insensitive, first
       spelling wins, the trace columns re-pinned last -- exactly the block Invoke-RAReportRows ran inline (AUDIT #26). #>
    param([AllowEmptyCollection()][string[]]$OutCols, [string[]]$TraceCols)

    if (-not $global:FinalDesiredColumns) {
        # (an empty list stays falsy, so the next report seeds it -- as the one pass did; deliberate)
        $global:FinalDesiredColumns = [string[]]@($OutCols)
        return
    }
    $mergedCols = New-Object 'System.Collections.Generic.List[string]'
    $seenCols   = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $global:FinalDesiredColumns) { if ($seenCols.Add($c)) { [void]$mergedCols.Add($c) } }
    foreach ($c in $OutCols)                    { if ($seenCols.Add($c)) { [void]$mergedCols.Add($c) } }
    foreach ($t in $TraceCols) {
        for ($i = $mergedCols.Count - 1; $i -ge 0; $i--) {
            if ([string]::Equals($mergedCols[$i], $t, [System.StringComparison]::OrdinalIgnoreCase)) { $mergedCols.RemoveAt($i) }
        }
    }
    foreach ($t in $TraceCols) { [void]$mergedCols.Add($t) }
    $global:FinalDesiredColumns = $mergedCols.ToArray()
}

# ---------------------------------------------------------------------------------------------------------------------
#  PASS 1 -- A PART'S ROWS AS TEXT
# ---------------------------------------------------------------------------------------------------------------------

function Get-RAChunkInner {
    <# PURE. The fields of ConvertTo-SIDataJsonObject's object without its braces (joined by ',' they make the object). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Values)
    $o = ConvertTo-SIDataJsonObject -Values $Values
    $o.Substring(1, $o.Length - 2)
}

function Get-RAChunkFragments {
    <#
        PURE except -DateCols. ConvertTo-RAStreamJson's loop, each field kept on its own: a List of name, text, name, text
        (the text exactly as ConvertTo-RAStreamJson writes the value). The trace name and id are left out (pass 2 names
        them over the whole slice); a column name that cannot be stored is left out as there.
    #>
    param([Parameter(Mandatory)]$Row, [System.Collections.Generic.HashSet[string]]$DateCols)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $Row.PSObject.Properties) {
        if (-not $script:RAStreamLegalName.IsMatch($p.Name)) { continue }
        if ($p.Name -eq 'TraceName' -or $p.Name -eq 'TraceID') { continue }
        $v = $p.Value
        if ($null -eq $v) { continue }
        if ($v -is [System.Management.Automation.PSObject] -and $v -isnot [System.Management.Automation.PSCustomObject]) { $v = $v.PSObject.BaseObject }
        if ($v -is [string]) {
            if ($v -eq '') { continue }
            $j = $v
        } elseif ($v -is [bool] -or $v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal] -or $v -is [single] -or $v -is [int16] -or $v -is [byte]) {
            $j = $v
        } else {
            if (Test-RAStreamEmpty $v) { continue }
            $j = ConvertTo-RAStreamJsonValue -Value $v -DateCols $DateCols -Name $p.Name
            if (Test-RAStreamEmpty $j) { continue }
        }
        $txt = if ($j -is [System.Management.Automation.PSCustomObject] -and $j.PSObject.Properties['__SIRawJson']) { [string]$j.__SIRawJson }
               elseif ($j -is [string]) { [Newtonsoft.Json.JsonConvert]::ToString([string]$j) }
               elseif ($j -is [bool]) { $(if ($j) { 'true' } else { 'false' }) }
               elseif ($j -is [System.Array]) {
                   '[' + ((@(foreach ($e in $j) { if ($null -eq $e) { 'null' } elseif ($e -is [string]) { [Newtonsoft.Json.JsonConvert]::ToString([string]$e) } elseif ($e -is [bool]) { $(if ($e) { 'true' } else { 'false' }) } else { [Newtonsoft.Json.JsonConvert]::ToString($e) } })) -join ',') + ']'
               }
               elseif ($j -is [int] -or $j -is [long] -or $j -is [double] -or $j -is [decimal] -or $j -is [single] -or $j -is [int16] -or $j -is [byte]) { [Newtonsoft.Json.JsonConvert]::ToString($j) }
               else { [string]$j }
        $out.Add([string]$p.Name); $out.Add($txt)
    }
    , $out
}

function ConvertTo-RAChunkRecords {
    <#
        PURE except -DateCols. A part's SHAPED rows (Detailed) -> one record (string[]) per row: what ConvertTo-RAStreamRowItems
        writes for it, without what only the whole slice decides (its write order, its trace name, the report's column
        order). -InView: per row, whether the view shows it. -Context: ConfigurationIdInputName, SortColumn,
        FallbackSortColumn, Dedup, Equivalence. The record:
          [0] the finding's JSON up to its DetailJson value   [1] RaDedup, RaSort, RaInView   [2] RaFindingKey, RaAssetId, RaAssetTier
          [3..5] the trace parts of the shaped row as a report of another shape (hash, asset key, base name)
          [6..8] the same as a Detailed shape                 [9..] the row's JSON fields: name, text, ...
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows, [bool[]]$InView, [Parameter(Mandatory)][hashtable]$Context,
          [System.Collections.Generic.HashSet[string]]$DateCols)
    $out = New-Object 'object[]' ($Rows.Count)
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $row = $Rows[$i]
        $fr = Get-RAChunkFragments -Row $row -DateCols $DateCols
        $sortP = $row.PSObject.Properties[$Context.SortColumn]; if (-not $sortP) { $sortP = $row.PSObject.Properties[$Context.FallbackSortColumn] }
        $sort = ConvertTo-RADouble -Value $(if ($sortP) { $sortP.Value } else { $null }) -Default 0.0
        $dk = ''; if ($Context.Dedup) { $dk = Get-RARowDedupKey -Row $row -ConfigurationIdInputName $Context.ConfigurationIdInputName }
        $b0 = Get-RATraceBase -Row $row -IsDetailed $false
        $b1 = Get-RATraceBase -Row $row -IsDetailed $true
        # the data sync's projection of a Log Analytics row, as ConvertTo-RAStreamRowItems makes it
        $rp = $row.PSObject.Properties
        $nv = @{}
        foreach ($n in $script:RAStreamNarrowCols) { $q = $rp[$n]; $nv[$n] = $(if ($q -and $null -ne $q.Value) { [string]$q.Value } else { '' }) }
        $aid = $nv['SI_AssetId']; if (-not $aid) { $aid = $nv['AssetId'] }
        $cfg = $nv['ConfigurationId']
        $rn = $nv['AssetDetectedInReportName']; if (-not $rn) { $rn = $nv['ReportName'] }
        $cat = $nv['Category']
        $rnStored = $rn
        if (-not ([string]$rn).Trim()) {
            # the report then comes from the row's own detail (ConvertTo-SIDataFindingJson): the same fields in any order
            # give the same answer (one field per name), so it is read here from the row's own fields
            $sb = New-Object System.Text.StringBuilder; [void]$sb.Append('{')
            for ($k = 0; $k -lt $fr.Count; $k += 2) { if ($k -gt 0) { [void]$sb.Append(',') }; [void]$sb.Append([Newtonsoft.Json.JsonConvert]::ToString($fr[$k])).Append(':').Append($fr[$k + 1]) }
            [void]$sb.Append('}')
            $rnStored = Get-SIDataReportNameFromDetail -DetailJson $sb.ToString()
        }
        $narrow = [pscustomobject]@{ SI_AssetId = $aid; AssetName = $nv['AssetName']; ReportName = $rnStored; SecurityDomain = $nv['SecurityDomain']
            ConfigurationId = $cfg; Cve = $(if ($cfg.StartsWith('CVE-')) { $cfg.ToUpperInvariant() } else { '' }); Title = $nv['ConfigurationName']; Severity = $nv['SecuritySeverity']
            Tier = $nv['CriticalityTier']; SourceTier = $nv['SourceCriticalityTier']; IsPath = ($rn.StartsWith('Attack_Paths') -or $cat.StartsWith('AttackPath') -or $cat -eq 'Attack Paths')
            RiskScore = $nv['RiskScoreTotal']; ExemptionId = $nv['SI_ExemptionId']; ExemptedUntil = $nv['SI_ExemptedUntil']; ExemptionRequestId = $nv['SI_ExemptionRequestId']; DetailJson = '' }
        $tiers = Get-SIDataRowTiers -Row $narrow
        if ($tiers.IsPath) { $narrow.Tier = $tiers.FindingTier }
        $fj = ConvertTo-SIDataFindingJson -Row $narrow -KeyOf @{}
        if (-not $fj.EndsWith('"DetailJson":""}')) { throw 'ConvertTo-RAChunkRecords: the finding''s JSON does not end with its DetailJson' }
        $rec = New-Object 'string[]' ($script:RAChunkRecFixed + $fr.Count)
        $rec[0] = $fj.Substring(0, $fj.Length - 3)
        $rec[1] = Get-RAChunkInner -Values ([ordered]@{ RaDedup = $(if ($dk) { Get-RAStreamHash16 -Text $dk } else { '' }); RaSort = $sort; RaInView = $(if ($null -ne $InView) { [bool]$InView[$i] } else { $true }) })
        $rec[2] = Get-RAChunkInner -Values ([ordered]@{ RaFindingKey = [string](Get-SIFindingGroupKey -Row $row -Equivalence $Context.Equivalence); RaAssetId = $aid; RaAssetTier = $tiers.AssetTier })
        $rec[3] = Get-RAStreamHash16 -Text $b0.Lower; $rec[4] = $(if ($b0.AssetKey) { $b0.AssetKey.ToLowerInvariant() } else { '' }); $rec[5] = (@($b0.Parts) + 'SI') -join '-'
        $rec[6] = Get-RAStreamHash16 -Text $b1.Lower; $rec[7] = $(if ($b1.AssetKey) { $b1.AssetKey.ToLowerInvariant() } else { '' }); $rec[8] = (@($b1.Parts) + 'SI') -join '-'
        for ($k = 0; $k -lt $fr.Count; $k++) { $rec[$script:RAChunkRecFixed + $k] = $fr[$k] }
        $out[$i] = $rec
    }
    , $out
}

function Get-RAChunkPre {
    <#
        PURE. What pass 2 needs of each SCORED row of a part (before the asset fill-in, where the one pass read it): a small
        object to order it by (Get-RAScoreSortProxy: its sort values and its tie key), whether it carries an AssetName,
        and its trace parts (ConfigurationName / SecuritySeverity / cmdbName, AssetName, the asset key) as
        Set-RATraceIdentity reads them. -SortBy: the report's sort columns.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows, [object[]]$SortBy, [string]$ConfigurationIdInputName = 'ConfigurationId', [bool]$IsSummary)
    $assetKeyCols = @('SI_AssetId', 'AssetId', 'PrimaryEntityId', 'AzureResourceId', 'EntraAccountObjectId', 'MdeDeviceId', 'DeviceId')
    # the objects the rows are ordered by: the SAME batch function as the whole slice's sort (RA-RiskScore.ps1)
    $pxs = Get-RAScoreSortProxies -Rows $Rows -SortBy $SortBy -ConfigurationIdInputName $ConfigurationIdInputName -IsSummary $IsSummary
    $out = New-Object 'object[]' ($Rows.Count)
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $row = $Rows[$i]
        $props = $row.PSObject.Properties
        # the object the row is ordered by -- the SAME function as the whole slice's sort (RA-RiskScore.ps1 Get-RAScoreSortProxy)
        $px = $pxs[$i]
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($n in 'ConfigurationName', 'SecuritySeverity', 'cmdbName') {
            $p = $props[$n]
            if ($p -and $null -ne $p.Value) { $v = [string]$p.Value; if (-not [string]::IsNullOrWhiteSpace($v)) { $parts.Add($v) } }
        }
        $an = ''
        $p = $props['AssetName']
        if ($p -and $null -ne $p.Value) { $v = [string]$p.Value; if (-not [string]::IsNullOrWhiteSpace($v)) { $an = $v } }
        $ak = ''
        foreach ($n in $assetKeyCols) {
            $p = $props[$n]
            if ($p -and $null -ne $p.Value) { $v = ([string]$p.Value).Trim(); if ($v) { $ak = $v; break } }
        }
        $out[$i] = @{ Proxy = $px; HasAN = ($null -ne $props['AssetName']); P3 = ($parts -join '-'); AN = $an; AK = $ak }
    }
    , $out
}

function New-RAChunkSlice {
    <# One slice's state across its parts (Invoke-RAChunkedSlice). Nothing of its rows but text and small values. #>
    param([Parameter(Mandatory)]$Stream, [string]$Bucket, [object[]]$SortBy, [hashtable]$Context, $ExcelScope = $null, $Store = $null)
    $r = $Stream.Current
    $tag = ('c{0}/r{1}-{2}-{3}' -f [int]$Stream.CollectionId, [int]$r.Ordinal, (([string]$Bucket) -replace '[^A-Za-z0-9]+', '_'), [guid]::NewGuid().ToString('N').Substring(0, 12))
    @{
        Stream = $Stream; Bucket = $Bucket; SortBy = @($SortBy); Context = $Context; ExcelScope = $ExcelScope
        SeenKeys = [System.Collections.Generic.HashSet[string]]::new()
        Proxies = [System.Collections.Generic.List[object]]::new(); HasAN = [System.Collections.Generic.List[bool]]::new()
        TB = [System.Collections.Generic.List[object]]::new(); Shape = [System.Collections.Generic.List[int]]::new()
        Shapes = [System.Collections.Generic.List[object]]::new(); ShapeIx = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
        Recs = [System.Collections.Generic.List[object]]::new(); RecsFrom = 0; Chars = 0L; Budget = (Get-RAChunkBudgetChars)
        Parts = [System.Collections.Generic.List[object]]::new(); Store = $Store; Prefix = ($script:RAChunkStagePrefix + $tag + '/'); Staged = [System.Collections.Generic.List[string]]::new()
        Account = @{ In = 0L; Scope = 0L; Excluded = 0L; Duplicate = 0L }; RowCount = 0L; ColumnFill = $null; Exempted = 0L
        N = 0; Report = $null; Shape0 = $null
    }
}

function Add-RAChunkPart {
    <#
        One part of the slice, scored and shaped by Invoke-RAReportRows (-Shaped, and -Scored the same rows before shaping,
        -Pre Get-RAChunkPre of them): which rows the view shows (as Write-RAStreamBucketRows decides it), each row's record
        (ConvertTo-RAChunkRecords, on several cores when the part is large), its columns. Staged when the slice's text
        passes its memory share. The part's objects are not kept.
    #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Shaped, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Scored,
          [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Pre)
    if ($Shaped.Count -ne $Scored.Count -or $Shaped.Count -ne $Pre.Count) { throw ('Add-RAChunkPart: {0} shaped row(s), {1} scored, {2} read' -f $Shaped.Count, $Scored.Count, $Pre.Count) }
    if ($Shaped.Count -eq 0) { return }
    $view = Select-RAReportRows -Rows @($Shaped) -IncludeExempted:([bool]$global:SI_Exempted_CountInManagement)
    $Chunk.Exempted += [long]$view.Exempted
    $vr = @($view.Rows)
    if ($null -ne $Chunk.ExcelScope) { $vr = @((Select-SIOutputScopeRows -Rows $vr -Scope $Chunk.ExcelScope).Rows) }
    $set = New-Object 'System.Collections.Generic.HashSet[object]' ([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    foreach ($v in $vr) { if ($null -ne $v) { [void]$set.Add($v) } }
    $inv = New-Object 'bool[]' ($Shaped.Count)
    for ($i = 0; $i -lt $Shaped.Count; $i++) { $inv[$i] = $set.Contains($Shaped[$i]) }
    $set = $null; $vr = $null; $view = $null
    $r = $Chunk.Stream.Current
    $itemsSw = [System.Diagnostics.Stopwatch]::StartNew()
    $recs = $null
    if (Get-Command -Name Invoke-RAParallelChunkRecords -ErrorAction SilentlyContinue) { $recs = Invoke-RAParallelChunkRecords -Rows $Shaped -InView $inv -Context $Chunk.Context -DateCols $r.DateCols }
    if ($null -eq $recs) { $recs = ConvertTo-RAChunkRecords -Rows $Shaped -InView $inv -Context $Chunk.Context -DateCols $r.DateCols }
    Add-RAStreamTime -Stream $Chunk.Stream -Phase 'items' -Seconds $itemsSw.Elapsed.TotalSeconds
    $noteType = [System.Management.Automation.PSMemberTypes]::NoteProperty
    for ($i = 0; $i -lt $Shaped.Count; $i++) {
        $names = [System.Collections.Generic.List[string]]::new()
        foreach ($p in $Scored[$i].PSObject.Properties) { if ($p.MemberType -eq $noteType) { $names.Add($p.Name) } }
        $key = $names -join [char]0
        $sid = 0
        if (-not $Chunk.ShapeIx.TryGetValue($key, [ref]$sid)) { $sid = $Chunk.Shapes.Count; $Chunk.Shapes.Add($names.ToArray()); $Chunk.ShapeIx[$key] = $sid }
        $Chunk.Shape.Add($sid)
        $Chunk.Proxies.Add($Pre[$i].Proxy); $Chunk.HasAN.Add([bool]$Pre[$i].HasAN)
        $Chunk.TB.Add([string[]]@([string]$Pre[$i].P3, [string]$Pre[$i].AN, [string]$Pre[$i].AK))
        $rec = [string[]]$recs[$i]
        $Chunk.Recs.Add($rec)
        foreach ($t in $rec) { if ($null -ne $t) { $Chunk.Chars += $t.Length } }
        $Chunk.N++
    }
    if ($Chunk.Chars -gt $Chunk.Budget) { Save-RAChunkStagePart -Chunk $Chunk }
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE STAGE (the install's storage; a folder of the worker when the install has no storage account)
# ---------------------------------------------------------------------------------------------------------------------

function Get-RAChunkStore {
    <# Where a slice is staged: the run's storage account (SI_StorageAccount, container SI_RA_StageContainer else
       'sistaging'), else a folder in the worker's temp folder. #>
    if ($null -ne $script:RAChunkStoreOverride) { return $script:RAChunkStoreOverride }
    $acct = [string]$global:SI_StorageAccount
    if ($acct.Trim()) {
        $ct = if ($global:SI_RA_StageContainer) { [string]$global:SI_RA_StageContainer } else { 'sistaging' }
        return @{ Kind = 'blob'; Account = $acct.Trim(); Container = $ct }
    }
    New-RAChunkDirStore
}

function New-RAChunkDirStore {
    param([string]$Root = ([System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'si-ra-stage')))
    @{ Kind = 'dir'; Root = $Root }
}

function Get-RAChunkSha {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { [System.Convert]::ToHexString($sha.ComputeHash($Bytes)) } finally { $sha.Dispose() }
}

function Write-RAChunkStoreItem {
    <# One staged item (text, UTF-8). Returns its SHA-256. #>
    param([Parameter(Mandatory)][hashtable]$Store, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Text)
    $sha = Get-RAChunkSha -Bytes $bytes
    switch ($Store.Kind) {
        'blob' {
            $k = $Store.Account + '/' + $Store.Container
            if (-not $script:RAChunkContainerReady.ContainsKey($k)) { $null = New-SIBlobContainer -Account $Store.Account -Container $Store.Container; $script:RAChunkContainerReady[$k] = $true }
            $null = Set-SIBlobContent -Account $Store.Account -Container $Store.Container -Blob $Name -Bytes $bytes -ContentType 'application/x-ndjson'
        }
        'dir' {
            $path = [System.IO.Path]::Combine($Store.Root, ($Name -replace '/', [System.IO.Path]::DirectorySeparatorChar))
            $null = [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($path))
            [System.IO.File]::WriteAllBytes($path, $bytes)
        }
        'memory' { $Store.Items[$Name] = $bytes }
        default { throw ('the stage kind {0} is not known' -f $Store.Kind) }
    }
    $sha
}

function Read-RAChunkStoreItem {
    <# One staged item back, its SHA-256 checked (-Sha): a missing or changed item throws -- never read as fewer rows. #>
    param([Parameter(Mandatory)][hashtable]$Store, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Sha)
    $bytes = $null
    switch ($Store.Kind) {
        'blob' { $bytes = Get-SIBlobContent -Account $Store.Account -Container $Store.Container -Blob $Name }
        'dir' { $bytes = [System.IO.File]::ReadAllBytes([System.IO.Path]::Combine($Store.Root, ($Name -replace '/', [System.IO.Path]::DirectorySeparatorChar))) }
        'memory' { if ($Store.Items.ContainsKey($Name)) { $bytes = [byte[]]$Store.Items[$Name] } }
    }
    if ($null -eq $bytes) { throw ('the staged part {0} is missing' -f $Name) }
    $got = Get-RAChunkSha -Bytes $bytes
    if ($got -ne $Sha) { throw ('the staged part {0} is not what was written (SHA-256 {1}, expected {2})' -f $Name, $got, $Sha) }
    [System.Text.UTF8Encoding]::new($false).GetString($bytes)
}

function Get-RAChunkStoreNames {
    param([Parameter(Mandatory)][hashtable]$Store, [string]$Prefix = $script:RAChunkStagePrefix)
    switch ($Store.Kind) {
        'blob' { return @(Get-SIBlobList -Account $Store.Account -Container $Store.Container -Prefix $Prefix | ForEach-Object { [string]$_.Name }) }
        'dir' {
            if (-not [System.IO.Directory]::Exists($Store.Root)) { return @() }
            $root = $Store.Root.TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
            return @([System.IO.Directory]::GetFiles($Store.Root, '*', [System.IO.SearchOption]::AllDirectories) | ForEach-Object { $_.Substring($root.Length) -replace '\\', '/' } | Where-Object { $_.StartsWith($Prefix) })
        }
        'memory' { return @($Store.Items.Keys | Where-Object { ([string]$_).StartsWith($Prefix) }) }
    }
    @()
}

function Remove-RAChunkStoreItem {
    param([Parameter(Mandatory)][hashtable]$Store, [Parameter(Mandatory)][string]$Name)
    switch ($Store.Kind) {
        'blob' { Remove-SIBlob -Account $Store.Account -Container $Store.Container -Blob $Name }
        'dir' { $path = [System.IO.Path]::Combine($Store.Root, ($Name -replace '/', [System.IO.Path]::DirectorySeparatorChar)); if ([System.IO.File]::Exists($path)) { [System.IO.File]::Delete($path) } }
        'memory' { [void]$Store.Items.Remove($Name) }
    }
}

function Write-RAChunkStageText {
    <# One staged item of the slice: in its stage; the install's storage refusing it, the worker's folder instead (said). #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [Parameter(Mandatory)][string]$Leaf, [Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    if ($null -eq $Chunk.Store) { $Chunk.Store = Get-RAChunkStore }
    $name = $Chunk.Prefix + $Leaf
    $err = $null; $sha = $null
    try { $sha = Write-RAChunkStoreItem -Store $Chunk.Store -Name $name -Text $Text } catch { $err = $_.Exception.Message }
    if ($null -ne $err -and $Chunk.Store.Kind -eq 'blob' -and $Chunk.Staged.Count -eq 0) {
        # nothing of the slice is in the storage yet: the worker's own folder takes the whole stage
        & $Chunk.Stream.Log 'WARN' ("a large query slice could not be staged in the install's storage ({0}) -- it is staged in the worker's own folder instead" -f $err)
        $Chunk.Store = New-RAChunkDirStore
        $err = $null
        try { $sha = Write-RAChunkStoreItem -Store $Chunk.Store -Name $name -Text $Text } catch { $err = $_.Exception.Message }
    }
    if ($null -ne $err) { throw (New-RAChunkStageError -Why ("a part of it could not be staged: {0}" -f $err) -Chunk $Chunk) }
    $Chunk.Staged.Add($name)
    @{ Name = $name; Sha = $sha }
}

function New-RAChunkStageError {
    <# A slice that can neither be held in memory nor staged (or whose stage cannot be read back as written): the error
       the memory guard treats as "too large for this worker" (Test-RAOutOfMemoryError) -- what it stored is removed and
       the same rows are asked again in smaller slices. Never fewer rows. Said in plain words first. #>
    param([Parameter(Mandatory)][string]$Why, $Chunk)
    $msg = 'a large query slice is asked again in smaller slices -- {0}' -f $Why
    if ($null -ne $Chunk) { try { & $Chunk.Stream.Log 'WARN' $msg } catch { } }
    $e = [System.Exception]::new($msg)
    $e.Data['SIRAOutOfMemory'] = $true
    $e
}

function ConvertTo-RAChunkLine {
    param([Parameter(Mandatory)][AllowEmptyString()][string[]]$Values)
    [Newtonsoft.Json.JsonConvert]::SerializeObject($Values)
}

function ConvertFrom-RAChunkLine {
    param([Parameter(Mandatory)][string]$Line)
    [string[]][Newtonsoft.Json.JsonConvert]::DeserializeObject($Line, [string[]])
}

function Save-RAChunkStagePart {
    <#
        The slice's records still in memory, staged and let go -- in parts of at most -PartChars characters each (its rows,
        its first row, its SHA-256): never one text of everything the memory share held (live in the measurement, 100,000
        wide rows: that one text ran the process out of memory). Each record is let go as it is put in its part.
    #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [long]$PartChars = $script:RAChunkStagePartChars)
    $n = $Chunk.Recs.Count
    if ($n -eq 0) { return }
    $sb = New-Object System.Text.StringBuilder
    $from = [int]$Chunk.RecsFrom; $cnt = 0
    for ($i = 0; $i -lt $n; $i++) {
        $line = ConvertTo-RAChunkLine -Values ([string[]]$Chunk.Recs[$i])
        $Chunk.Recs[$i] = $null
        if ($cnt -gt 0 -and ($sb.Length + 1 + $line.Length) -gt $PartChars) {
            $w = Write-RAChunkStageText -Chunk $Chunk -Leaf ('part-{0:D5}.ndjson' -f $Chunk.Parts.Count) -Text $sb.ToString()
            $Chunk.Parts.Add(@{ Name = $w.Name; Sha = $w.Sha; From = $from; Count = $cnt })
            $from += $cnt; $cnt = 0; [void]$sb.Clear()
        }
        if ($cnt -gt 0) { [void]$sb.Append("`n") }
        [void]$sb.Append($line); $cnt++
    }
    if ($cnt -gt 0) {
        $w = Write-RAChunkStageText -Chunk $Chunk -Leaf ('part-{0:D5}.ndjson' -f $Chunk.Parts.Count) -Text $sb.ToString()
        $Chunk.Parts.Add(@{ Name = $w.Name; Sha = $w.Sha; From = $from; Count = $cnt })
        $from += $cnt
    }
    $sb = $null
    $Chunk.RecsFrom = $from
    $Chunk.Recs.Clear(); $Chunk.Recs.TrimExcess()
    $Chunk.Chars = 0L
}

function Read-RAChunkStageLines {
    <# A staged item's lines, its row count checked (-Count). #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [Parameter(Mandatory)][hashtable]$Item)
    $text = $null
    try { $text = Read-RAChunkStoreItem -Store $Chunk.Store -Name $Item.Name -Sha $Item.Sha }
    catch { throw (New-RAChunkStageError -Why ("its stage could not be read back as written: {0}" -f $_.Exception.Message) -Chunk $Chunk) }
    # (plain statements: an `if` used as a value would turn one line into a bare string)
    [string[]]$lines = [string[]]@()
    if ($text.Length -gt 0) { $lines = $text.Split("`n") }
    if ($lines.Count -ne [int]$Item.Count) { throw (New-RAChunkStageError -Why ('the staged part {0} holds {1} row(s), {2} were written' -f $Item.Name, $lines.Count, $Item.Count) -Chunk $Chunk) }
    , $lines
}

function Clear-RAChunkSliceStage {
    <# Everything this slice staged is removed (the slice is in, is asked again, or failed). Never throws; says what it could not remove. #>
    param([Parameter(Mandatory)][hashtable]$Chunk)
    if ($null -eq $Chunk.Store -or $Chunk.Staged.Count -eq 0) { return }
    $left = 0
    foreach ($n in @($Chunk.Staged)) { try { Remove-RAChunkStoreItem -Store $Chunk.Store -Name $n } catch { $left++ } }
    $Chunk.Staged.Clear()
    if ($left -gt 0) { try { & $Chunk.Stream.Log 'WARN' ("{0} staged part(s) of a query slice could not be removed now -- they are removed at the end of the run or when the next run begins" -f $left) } catch { } }
}

function Clear-RAChunkStageLeftovers {
    <#
        What a stopped worker left in the stage: -Own = every item of this run's collection (the run's end); else every item
        of an EARLIER collection (a new run begins: those runs are over). Returns the items removed. Never throws.
    #>
    param([hashtable]$Store, [Parameter(Mandatory)][int]$CollectionId, [switch]$Own, [scriptblock]$Log)
    if ($CollectionId -le 0) { return 0 }
    try {
        if ($null -eq $Store) { $Store = Get-RAChunkStore }
        # no stage container yet = nothing was ever staged
        if ($Store.Kind -eq 'blob' -and $null -eq (Test-SIBlobContainer -Account $Store.Account -Container $Store.Container)) { return 0 }
        $gone = 0
        foreach ($n in @(Get-RAChunkStoreNames -Store $Store -Prefix $script:RAChunkStagePrefix)) {
            $m = [regex]::Match([string]$n, '^ra-slice-stage/c(\d+)/')
            if (-not $m.Success) { continue }
            $c = [int]$m.Groups[1].Value
            if (($Own -and $c -eq $CollectionId) -or (-not $Own -and $c -lt $CollectionId)) { Remove-RAChunkStoreItem -Store $Store -Name $n; $gone++ }
        }
        if ($gone -gt 0 -and $Log) { & $Log 'INFO' ("{0} staged part(s) of query slices a stopped worker left were removed" -f $gone) }
        $gone
    } catch {
        if ($Log) { try { & $Log 'WARN' ("the staged parts of query slices could not be checked for leftovers: {0}" -f $_.Exception.Message) } catch { } }
        0
    }
}

# ---------------------------------------------------------------------------------------------------------------------
#  PASS 2 -- THE WHOLE SLICE: ORDER, COLUMNS, TRACE NAMES; THE ROWS WRITTEN IN THE FINAL ORDER
# ---------------------------------------------------------------------------------------------------------------------

function Get-RAChunkOrder {
    <# The slice's final order: the input positions in the order Calculate-RiskScore's one Sort-Object put the rows in. #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [switch]$Descending)
    $n = $Chunk.N
    $order = New-Object 'int[]' $n
    $sortBy = @($Chunk.SortBy)
    if (-not ($sortBy -and $sortBy.Count -gt 0)) { for ($i = 0; $i -lt $n; $i++) { $order[$i] = $i }; return , $order }
    # the SAME order as the whole slice's (RA-RiskScore.ps1 Get-RAScoreOrder: the sort columns, the finding's key, the position)
    $order = Get-RAScoreOrder -Proxies $Chunk.Proxies.ToArray() -SortBy $sortBy -Descending:$Descending
    if ($order.Length -ne $n) { throw ('the slice''s order holds {0} row(s) for {1}' -f $order.Length, $n) }
    , $order
}

function Get-RAChunkTraceNames {
    <# Set-RATraceIdentity over the whole slice: each row's TraceName (two assets sharing a name get their id). #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [bool]$IsDetailed)
    $n = $Chunk.N
    $joined = New-Object 'string[]' $n; $lower = New-Object 'string[]' $n; $keys = New-Object 'string[]' $n
    $keysByName = @{}
    for ($i = 0; $i -lt $n; $i++) {
        $tb = [string[]]$Chunk.TB[$i]
        $parts = $tb[0]
        if ($IsDetailed -and $tb[1]) { $parts = $(if ($parts) { $parts + '-' + $tb[1] } else { $tb[1] }) }
        $j = if ($parts) { $parts + '-SI' } else { 'SI' }
        $l = $j.ToLowerInvariant()
        $ak = $(if ($IsDetailed) { $tb[2] } else { '' })
        if ($ak) {
            if (-not $keysByName.ContainsKey($l)) { $keysByName[$l] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
            [void]$keysByName[$l].Add($ak)
        }
        $joined[$i] = $j; $lower[$i] = $l; $keys[$i] = $ak
    }
    $out = New-Object 'string[]' $n
    for ($i = 0; $i -lt $n; $i++) {
        $t = $joined[$i]
        if ($keys[$i] -and $keysByName.ContainsKey($lower[$i]) -and $keysByName[$lower[$i]].Count -gt 1) { $t = $t.Substring(0, $t.Length - 2) + $keys[$i] + '-SI' }
        $out[$i] = $t
    }
    , $out
}

function Join-RAChunkItem {
    <#
        PURE. One row's stored form (the item Write-RAStreamRows wrote for it) from its record, the report's columns, its
        trace name and its place in the write order -- byte for byte what ConvertTo-RAStreamRowItems made.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string[]]$Rec, [Parameter(Mandatory)][string[]]$Columns, [Parameter(Mandatory)][string]$TraceName, [bool]$IsDetailed,
          [long]$Seq, [Parameter(Mandatory)]$Ordinal, [Parameter(Mandatory)][string]$Bucket)
    $fix = $script:RAChunkRecFixed
    $fr = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    for ($k = $fix; $k -lt $Rec.Length; $k += 2) { $fr[$Rec[$k]] = $Rec[$k + 1] }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $traceId = [System.Convert]::ToHexString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($TraceName.ToLowerInvariant()))).Substring(0, 16).ToLowerInvariant() } finally { $sha.Dispose() }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('{')
    $first = $true
    $txt = $null
    foreach ($c in $Columns) {
        if (-not $script:RAStreamLegalName.IsMatch($c)) { continue }
        if ($c -eq 'TraceName') { $txt = [Newtonsoft.Json.JsonConvert]::ToString($TraceName) }
        elseif ($c -eq 'TraceID') { $txt = [Newtonsoft.Json.JsonConvert]::ToString($traceId) }
        elseif (-not $fr.TryGetValue($c, [ref]$txt)) { continue }
        if (-not $first) { [void]$sb.Append(',') }
        $first = $false
        [void]$sb.Append([Newtonsoft.Json.JsonConvert]::ToString([string]$c)).Append(':').Append($txt)
    }
    [void]$sb.Append('}')
    $detail = $sb.ToString()
    $dv = ConvertTo-SIDataJsonObject -Values ([ordered]@{ D = $detail })
    $finding = $Rec[0] + $dv.Substring(5, $dv.Length - 6) + '}'
    if ($IsDetailed) { $h = $Rec[6]; $key = $Rec[7]; $base = $Rec[8] } else { $h = $Rec[3]; $key = $Rec[4]; $base = $Rec[5] }
    $mid = Get-RAChunkInner -Values ([ordered]@{ RaTraceHash = $h; RaTraceKey = $key; RaTraceSuffixed = [bool]($TraceName -ne $base); RaSeq = $Seq })
    $head = Get-RAChunkInner -Values ([ordered]@{ RaReport = $Ordinal; RaBucket = $Bucket })
    $finding.Substring(0, $finding.Length - 1) + ',' + $head + ',' + $Rec[1] + ',' + $mid + ',' + $Rec[2] + '}'
}

function Complete-RAChunkSlice {
    <#
        Pass 2 of one slice (every part is in): the order, the columns, the trace names over the whole slice, the rows
        written in the final order (Write-RAStreamRows' statements: the slice's earlier rows removed, then inserted),
        and what the slice did said and counted as the one pass did. -Report: the report's values (ReportName,
        OutputPropertyOrder, ComputedCols, TraceCols, RiskScoreOutputName). Returns the rows written.
    #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [Parameter(Mandatory)][hashtable]$Report)
    $Stream = $Chunk.Stream
    $r = $Stream.Current
    $label = $(if ($Chunk.Bucket) { $Chunk.Bucket } else { 'whole' })
    $acLbl = $(if ($Chunk.Bucket) { $Chunk.Bucket } else { 'whole' })
    $n = [int]$Chunk.N
    $written = 0L
    if ($n -gt 0) {
        $order = Get-RAChunkOrder -Chunk $Chunk -Descending
        $first = $order[0]
        $isDet = [bool]$Chunk.HasAN[$first]
        # the report's columns: the union of the rows' columns in the final order
        $seenShape = New-Object 'bool[]' ($Chunk.Shapes.Count)
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        $union = [System.Collections.Generic.List[string]]::new()
        foreach ($i in $order) {
            $s = $Chunk.Shape[$i]
            if ($seenShape[$s]) { continue }
            $seenShape[$s] = $true
            foreach ($nm in [string[]]$Chunk.Shapes[$s]) { if ($seen.Add($nm)) { $union.Add($nm) } }
        }
        $dc = Get-RAReportDesiredColumns -OutputPropertyOrder $Report.OutputPropertyOrder -ComputedCols $Report.ComputedCols -TraceCols $Report.TraceCols -UnionProps $union.ToArray() -FirstRowProps ([string[]]$Chunk.Shapes[$Chunk.Shape[$first]])
        $DesiredColumns = [string[]]$dc.Columns
        if (@($dc.Rescued).Count -gt 0 -and (Get-Command -Name Write-Info -ErrorAction SilentlyContinue)) {
            Write-Info ("[columns] '{0}': {1} column(s) recovered that are absent from row 1 -- {2}" -f $Report.ReportName, @($dc.Rescued).Count, ((@($dc.Rescued) | Sort-Object) -join ', '))
        }
        $__outCols = [string[]](Get-RAOutputColumns -Columns @($DesiredColumns))
        Update-RAFinalDesiredColumns -OutCols $__outCols -TraceCols $Report.TraceCols
        $traces = Get-RAChunkTraceNames -Chunk $Chunk -IsDetailed $isDet
        $illegal = $false
        foreach ($c in $DesiredColumns) { if (-not $script:RAStreamLegalName.IsMatch($c)) { $illegal = $true } }
        # Write-RAStreamBucketRows + Write-RAStreamRows, the same statements in the same order
        # (#1501 the list itself -- see Write-RAStreamBucketRows)
        Add-RAStreamColumns -Stream $Stream -Columns (Get-RAOutputColumns -Columns @($DesiredColumns))
        $p = @{ CollectionTime = $Stream.TimeText; CollectionId = [string]$Stream.CollectionId; Report = [string]$r.Ordinal; Bucket = $label; RunKey = $Stream.RunKey }
        $delSw = [System.Diagnostics.Stopwatch]::StartNew()
        if ($r.Account) { $r.Account.Remove('toolong:' + $label) }   # written anew: counted anew (Write-RAStreamRows)
        $removed = Invoke-RAStreamSql -Stream $Stream -Sql (Get-RAStreamDeleteBucketSql -Grain $Stream.Grain) -Params $p
        Add-RAStreamTime -Stream $Stream -Phase 'delete' -Seconds $delSw.Elapsed.TotalSeconds
        if ($delSw.Elapsed.TotalSeconds -ge 5) {
            $found = 0L; try { $found = [long](@($removed)[-1]) } catch { $found = 0L }
            & $Stream.Log 'INFO' ("the database checked for rows this query slice stored before (found {0}) in {1:N0} s" -f $found, $delSw.Elapsed.TotalSeconds)
        }
        $firstSeq = $Stream.Seq + 1
        $Stream.Seq += $n
        if ($illegal) { $Stream.Illegal += [long]$n }
        $sql = Get-RAStreamInsertFindingSql -Typed $Stream.Typed
        $what = 'Risk Analysis rows of {0} (bucket {1})' -f $r.Name, $label
        $insSw = [System.Diagnostics.Stopwatch]::StartNew()
        if ($Chunk.Parts.Count -eq 0) {
            # in memory: every row's item in the final order, ONE write (as the one pass wrote them)
            $items = New-Object 'string[]' $n
            for ($k = 0; $k -lt $n; $k++) {
                $i = $order[$k]
                $items[$k] = Join-RAChunkItem -Rec ([string[]]$Chunk.Recs[$i]) -Columns $DesiredColumns -TraceName $traces[$i] -IsDetailed $isDet -Seq ($firstSeq + $k) -Ordinal $r.Ordinal -Bucket $label
                $Chunk.Recs[$i] = $null
            }
            $chunkRef = [ref]$Stream.Chunk
            $written = [long](Write-RAStreamLoadRows -Stream $Stream -Sql $sql -Items $items -Params @{ CollectionId = [string]$Stream.CollectionId } -ChunkChars $chunkRef -What $what -Bucket $label)
            $Stream.Chunk = $chunkRef.Value
            $items = $null
        } else {
            $written = Write-RAChunkStagedRows -Chunk $Chunk -Order $order -Traces $traces -Columns $DesiredColumns -IsDetailed $isDet -FirstSeq $firstSeq -Sql $sql -What $what -Label $label
        }
        Add-RAStreamTime -Stream $Stream -Phase 'insert' -Seconds $insSw.Elapsed.TotalSeconds -Rows ([long]$written)
        if (Get-Command -Name Write-Ok -ErrorAction SilentlyContinue) { Write-Ok ("{0} row(s) written to the database (slice {1})" -f $written, $label) }
    }
    # what the slice did, counted as the one pass counted it
    if ($Chunk.Account.In -gt 0) {
        Set-RAStreamAccount -Stream $Stream -Bucket $acLbl -Values @{ In = $Chunk.Account.In; Scope = $Chunk.Account.Scope; Excluded = $Chunk.Account.Excluded; Duplicate = $Chunk.Account.Duplicate; Written = $written }
    }
    if ($null -ne $global:RA_RowCountsThisRun -and $Chunk.Account.In -gt 0) {
        $global:RA_RowCountsThisRun[[string]$Report.ReportName] = [int]$global:RA_RowCountsThisRun[[string]$Report.ReportName] + [int]$Chunk.RowCount
    }
    if ($null -ne $global:RA_ColumnFillThisRun -and $null -ne $Chunk.ColumnFill) {
        $global:RA_ColumnFillThisRun[[string]$Report.ReportName] = Merge-RAColumnFillSnapshot -Into $global:RA_ColumnFillThisRun[[string]$Report.ReportName] -Add $Chunk.ColumnFill
    }
    $script:RAStreamExemptedNotCounted += [long]$Chunk.Exempted
    Clear-RAChunkSliceStage -Chunk $Chunk
    $written
}

function Write-RAChunkStagedRows {
    <#
        The rows of a staged slice written in the final order: each staged part read once (checked) and its rows put in
        the group of their place in the order (staged again, checked); then group by group, in order, the rows of one
        group sorted by their place, made into items and written. The write order -- and so every row id -- is the one
        pass's.
    #>
    param([Parameter(Mandatory)][hashtable]$Chunk, [Parameter(Mandatory)][int[]]$Order, [Parameter(Mandatory)][string[]]$Traces, [Parameter(Mandatory)][string[]]$Columns,
          [bool]$IsDetailed, [long]$FirstSeq, [Parameter(Mandatory)][string]$Sql, [string]$What, [Parameter(Mandatory)][string]$Label)
    $Stream = $Chunk.Stream
    $r = $Stream.Current
    if ($Chunk.Recs.Count -gt 0) { Save-RAChunkStagePart -Chunk $Chunk }
    $n = [int]$Chunk.N
    $pos = New-Object 'int[]' $n
    for ($k = 0; $k -lt $n; $k++) { $pos[$Order[$k]] = $k }
    $g = [Math]::Max(1, $Chunk.Parts.Count)
    $size = [int][Math]::Ceiling($n / [double]$g)
    $pieces = @{}; for ($x = 0; $x -lt $g; $x++) { $pieces[$x] = [System.Collections.Generic.List[object]]::new() }
    $pi = 0
    foreach ($part in @($Chunk.Parts)) {
        $lines = Read-RAChunkStageLines -Chunk $Chunk -Item $part
        $buf = @{}
        for ($j = 0; $j -lt $lines.Count; $j++) {
            $i = [int]$part.From + $j
            $at = $pos[$i]; $grp = [int][Math]::Floor($at / $size)
            if (-not $buf.ContainsKey($grp)) { $buf[$grp] = [System.Collections.Generic.List[string]]::new() }
            $buf[$grp].Add(([string]$at + "`t" + $lines[$j]))
        }
        $lines = $null
        foreach ($grp in @($buf.Keys | Sort-Object)) {
            $w = Write-RAChunkStageText -Chunk $Chunk -Leaf ('group-{0:D5}-from-{1:D5}.ndjson' -f $grp, $pi) -Text ($buf[$grp] -join "`n")
            $pieces[$grp].Add(@{ Name = $w.Name; Sha = $w.Sha; Count = $buf[$grp].Count })
        }
        $buf = $null
        Remove-RAChunkStoreItem -Store $Chunk.Store -Name $part.Name
        $pi++
    }
    $written = 0L
    for ($grp = 0; $grp -lt $g; $grp++) {
        # the group's places are [grp * size, grp * size + want): every place filled exactly once, or the slice is asked again
        $base = $grp * $size
        $want = [Math]::Max(0, [Math]::Min($size, $n - $base))
        $slot = New-Object 'string[]' $want
        $got = 0
        foreach ($pc in $pieces[$grp]) {
            foreach ($ln in (Read-RAChunkStageLines -Chunk $Chunk -Item $pc)) {
                $t = $ln.IndexOf("`t")
                $at = [int]$ln.Substring(0, $t) - $base
                if ($at -lt 0 -or $at -ge $want -or $null -ne $slot[$at]) { throw (New-RAChunkStageError -Why ('a staged row is not in its place ({0})' -f ($at + $base)) -Chunk $Chunk) }
                $slot[$at] = $ln.Substring($t + 1); $got++
            }
        }
        if ($got -ne $want) { throw (New-RAChunkStageError -Why ('the staged rows of the slice''s place {0} hold {1} row(s), {2} were staged' -f $grp, $got, $want) -Chunk $Chunk) }
        $items = New-Object 'string[]' $want
        for ($k = 0; $k -lt $want; $k++) {
            $at = $base + $k
            $i = $Order[$at]
            $items[$k] = Join-RAChunkItem -Rec (ConvertFrom-RAChunkLine -Line $slot[$k]) -Columns $Columns -TraceName $Traces[$i] -IsDetailed $IsDetailed -Seq ($FirstSeq + $at) -Ordinal $r.Ordinal -Bucket $Label
            $slot[$k] = $null
        }
        $slot = $null
        if ($items.Count -gt 0) {
            $chunkRef = [ref]$Stream.Chunk
            $written += [long](Write-RAStreamLoadRows -Stream $Stream -Sql $Sql -Items $items -Params @{ CollectionId = [string]$Stream.CollectionId } -ChunkChars $chunkRef -What $What -Bucket $Label)
            $Stream.Chunk = $chunkRef.Value
        }
        $items = $null
        foreach ($pc in $pieces[$grp]) { Remove-RAChunkStoreItem -Store $Chunk.Store -Name $pc.Name }
    }
    $written
}
