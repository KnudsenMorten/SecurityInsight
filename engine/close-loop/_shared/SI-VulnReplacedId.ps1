#Requires -Version 5.1
<#
    The vulnerability close-loop follows an asset whose CI id was REPLACED (merged into another id by the identity ledger).

    The correlation joins two CIs into one and writes "old id -> the id that stays" in the ledger (si.ObjectIdentitySuperseded).
    The records of the findings still stand under the old id. Nothing else tells the close-loop: the record of the old id is
    gone from the newest correlation map, and the CI build, which moves the old CI's own rows, runs after this step.
    What comes out here is one more source of the alias map the loop has (Merge-SIVulnKeyAlias): the re-key, the paging, the
    scope and the set-based compare read it as they read the others. PS 5.1 safe. No module.
#>

function Get-SIVulnKeptApartSql {
    <# The pairs of CIs a person said are NOT the same machine (sidata.CiSuspectDecision, in force): OldId, NewId. Read only. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.CiSuspectDecision') IS NOT NULL AND OBJECT_ID(N'sidata.CiSuspectDecisionRecord') IS NOT NULL
    SELECT DISTINCT a.CiId AS OldId, b.CiId AS NewId
    FROM sidata.CiSuspectDecision AS d
    JOIN sidata.CiSuspectDecisionRecord AS a ON a.DecisionId = d.DecisionId
    JOIN sidata.CiSuspectDecisionRecord AS b ON b.DecisionId = d.DecisionId AND b.CiId > a.CiId
    WHERE d.Verdict <> N'same' AND d.Removed = 0;
'@
}

function ConvertTo-SIVulnReplacedAlias {
    <#
        PURE. The replaced ids -> the id each stands for now: @{ Alias = @{ '<old id lower>' = '<id now>' }; Apart; Loops; Back }.
          -Rows    { OldId; NewId; At } (ledger and data database; the newest event of an old id wins, ConvertTo-SISupersededMap)
          -Apart   ids a person split off or keeps apart (never-merge). A way that touches one is not followed: whose finding
                   it is cannot be told from the ledger, so the record stays where it is.
          -Pairs   { OldId; NewId } a person said are two machines: a way that holds both is not followed.
          -KeyMap  the correlation map of this run. An id that is an asset's key NOW is never an old id, and a way ends at the
                   first one it meets.
          -History the ids the assets carried over the days before { Key; Seen }. An id that was an asset's key AFTER it was
                   replaced came back into use: today's map alone does not show it when its asset is missing for one night. A way
                   that leaves such an id is not followed (Back). Without it no id is known to have come back.
        a -> b -> c gives c. A circle has no end, so none of its ids is followed.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [AllowEmptyCollection()][string[]]$Apart = @(), [AllowEmptyCollection()][object[]]$Pairs = @(), [hashtable]$KeyMap = @{}, [AllowEmptyCollection()][object[]]$History = @())
    $res = [pscustomobject]@{ Alias = @{}; Apart = 0; Loops = 0; Back = 0 }
    # without the map it is not known which ids are in use
    if ($null -eq $KeyMap -or $KeyMap.Count -eq 0) { return $res }
    $map = ConvertTo-SISupersededMap -Rows $Rows
    $now = New-Object 'System.Collections.Hashtable' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @($KeyMap.Keys)) { $k = ([string]$KeyMap[$a].Key).Trim(); if ($k) { $now[$k] = $k } }
    $utc = {
        param($t)
        if ($t -is [datetime]) { if ($t.Kind -eq [DateTimeKind]::Local) { return $t.ToUniversalTime() }; return [datetime]::SpecifyKind($t, [DateTimeKind]::Utc) }
        $p = [datetime]::MinValue
        if ([datetime]::TryParse([string]$t, [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$p)) { return $p }
        [datetime]::MinValue
    }
    # when each id was last a key, and when it was replaced by the id the map has for it (the newest word on that step)
    $seenAt = New-Object 'System.Collections.Hashtable' ([StringComparer]::OrdinalIgnoreCase); $stepAt = New-Object 'System.Collections.Hashtable' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($h in @($History)) { if ($null -eq $h) { continue }; $k = ([string](Get-SISupersededRowValue $h 'Key')).Trim(); if ($k -and $map.ContainsKey($k)) { $t = & $utc (Get-SISupersededRowValue $h 'Seen'); if (-not $seenAt.ContainsKey($k) -or $t -gt $seenAt[$k]) { $seenAt[$k] = $t } } }
    if ($seenAt.Count) { foreach ($r in @($Rows)) { if ($null -eq $r) { continue }; $o = ([string](Get-SISupersededRowValue $r 'OldId')).Trim(); if ($o -and $seenAt.ContainsKey($o) -and ([string](Get-SISupersededRowValue $r 'NewId')).Trim() -ieq [string]$map[$o]) { $t = & $utc (Get-SISupersededRowValue $r 'At'); if (-not $stepAt.ContainsKey($o) -or $t -gt $stepAt[$o]) { $stepAt[$o] = $t } } } }
    $apartSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($i in @($Apart)) { if ($i) { [void]$apartSet.Add($i.Trim()) } }
    $other = New-Object 'System.Collections.Hashtable' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($Pairs)) {
        if ($null -eq $p) { continue }
        $x = ([string](Get-SISupersededRowValue $p 'OldId')).Trim(); $y = ([string](Get-SISupersededRowValue $p 'NewId')).Trim()
        if (-not $x -or -not $y) { continue }
        foreach ($two in @(, @($x, $y)) + @(, @($y, $x))) {
            if (-not $other.ContainsKey($two[0])) { $other[$two[0]] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
            [void]$other[$two[0]].Add($two[1])
        }
    }
    foreach ($old in @($map.Keys)) {
        if ($now.ContainsKey($old)) { continue }
        $way = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        [void]$way.Add([string]$old); $cur = [string]$old; $loop = $false; $back = $false
        while ($map.ContainsKey($cur)) {
            if ($seenAt.ContainsKey($cur) -and $seenAt[$cur] -gt $stepAt[$cur]) { $back = $true; break }
            $cur = [string]$map[$cur]
            if (-not $way.Add($cur)) { $loop = $true; break }
            if ($now.ContainsKey($cur)) { $cur = [string]$now[$cur]; break }
        }
        if ($loop) { $res.Loops++; continue }
        if ($back) { $res.Back++; continue }
        $keep = $false
        foreach ($i in $way) { if ($apartSet.Contains($i) -or ($other.ContainsKey($i) -and $way.Overlaps($other[$i]))) { $keep = $true; break } }
        if ($keep) { $res.Apart++; continue }
        $res.Alias[([string]$old).ToLowerInvariant()] = $cur
    }
    $res
}

function Join-SIVulnReplacedAlias {
    <#
        PURE. The run's alias map (-AssetAlias) with the replaced ids in it, as a NEW map. -Replaced: ConvertTo-SIVulnReplacedAlias.
        -InUse: the replaced ids that still hold an open record at this target; only those become an old id of their own ($null =
        not known: all of them). A closed record under an old id then keeps no CI off the set-based compare for good.
        An old id both know keeps the answer the run had; every answer that is itself a replaced id is followed on.
    #>
    param([hashtable]$AssetAlias = @{}, [hashtable]$Replaced = @{}, [AllowNull()][string[]]$InUse)
    if ($null -eq $AssetAlias) { $AssetAlias = @{} }
    if ($null -eq $Replaced -or $Replaced.Count -eq 0) { return $AssetAlias }
    $out = @{}
    $from = New-Object System.Collections.Generic.List[string]
    foreach ($k in @($AssetAlias.Keys)) { $from.Add([string]$k) }
    foreach ($k in $(if ($null -eq $InUse) { @($Replaced.Keys) } else { @($InUse) })) { $l = ([string]$k).Trim().ToLowerInvariant(); if ($Replaced.ContainsKey($l) -and -not $AssetAlias.ContainsKey($l)) { $from.Add($l) } }
    foreach ($k in $from) {
        $cur = $k; $loop = $false
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); [void]$seen.Add($k)
        while ($true) {
            $l = $cur.Trim().ToLowerInvariant()
            $next = if ($AssetAlias.ContainsKey($l)) { [string]$AssetAlias[$l] } elseif ($Replaced.ContainsKey($l)) { [string]$Replaced[$l] } else { '' }
            if (-not $next) { break }
            if (-not $seen.Add($next.Trim())) { $loop = $true; break }
            $cur = $next
        }
        # the two sources contradict each other: what the run had stays, nothing new is made of it
        if (-not $loop) { $out[$k] = $cur } elseif ($AssetAlias.ContainsKey($k)) { $out[$k] = [string]$AssetAlias[$k] }
    }
    $out
}

function Read-SIVulnReplacedIds {
    <#
        Reads the replaced ids and what people decided about them: @{ Alias; Total; Apart; Loops; Back; Unknown }. Every question is
        one set-based read, whatever the size of the install. -DataInvoke: the data database ($null = none). The ledger is the
        one the correlation writes (SQL, else the blob; neither = the data database alone).
        -History: the ids the assets carried before (Get-SIVulnCiKeyHistoryKql); $null = they could not be read.
        Unknown (text): the never-merge decisions or that history could not be read, so no id is followed. The ledger or the data database not
        read THROWS: the caller then goes on without and closes nothing.
    #>
    param([scriptblock]$DataInvoke, [Parameter(Mandatory)][string]$SiRoot, [hashtable]$KeyMap = @{}, [AllowNull()][AllowEmptyCollection()][object[]]$History = @())
    foreach ($f in 'SI-Conditions.ps1', 'SI-CiBuildSql.ps1', 'identity\SI-ObjectIdentity.ps1') { . (Join-Path (Join-Path $SiRoot 'engine\data-model') $f) }
    $flat = { param($Rows) , @(@($Rows) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
    $data = @(); $pairs = @(); $ledger = @(); $ledgerSql = $null; $blob = $null
    if ($DataInvoke) {
        # a data database without a CI list knows no merge: the ledger alone
        $data = & $flat (& $DataInvoke ("IF OBJECT_ID(N'sidata.Ci') IS NULL RETURN;`n" + (Get-SICiSupersededSql)) @{} 'rows')
        $pairs = & $flat (& $DataInvoke (Get-SIVulnKeptApartSql) @{} 'rows')
    }
    if (([string]$global:SI_LedgerSqlServer).Trim() -and ([string]$global:SI_LedgerDatabase).Trim()) {
        if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $SiRoot 'engine\data-model\SI-RecordSql.ps1') }
        $ledgerSql = New-SIRecordSqlInvoke -Server ([string]$global:SI_LedgerSqlServer).Trim() -Database ([string]$global:SI_LedgerDatabase).Trim()
        $ledger = & $flat (& $ledgerSql 'SET NOCOUNT ON; IF OBJECT_ID(N''si.ObjectIdentitySuperseded'') IS NOT NULL SELECT OldId, NewId, SupersededAt FROM si.ObjectIdentitySuperseded;' @{} 'rows')
    } elseif (([string]$global:SI_StorageAccount).Trim()) {
        # the parts of the blob ledger, in the order the correlation loads them (Invoke-SICorrelation.ps1)
        . (Join-Path $SiRoot 'engine\data-model\identity\SI-ObjectLedgerStore.ps1')
        . (Join-Path $SiRoot 'engine\data-model\identity\SI-ObjectLedgerBlob.ps1')
        . (Join-Path $SiRoot 'engine\data-model\identity\SI-ObjectLedgerProvider.ps1')
        . (Join-Path $SiRoot 'engine\asset-profiling\storage\StorageContext.ps1')
        $prov = Get-SIObjectLedgerProvider
        if ($prov) { $blob = (Read-SIObjectLedger -Provider $prov).Ledger; if ($prov.Store.PSObject.Properties['Superseded']) { $ledger = @($prov.Store.Superseded) } }
    }
    $rows = @(@($data | Where-Object { [string](Get-SIItemValue $_ 'Kind') -ne 'split' } | ForEach-Object { [pscustomobject]@{ OldId = Get-SIItemValue $_ 'OldId'; NewId = Get-SIItemValue $_ 'NewId'; At = Get-SIItemValue $_ 'At' } }) +
              @($ledger | ForEach-Object { [pscustomobject]@{ OldId = Get-SIItemValue $_ 'OldId'; NewId = Get-SIItemValue $_ 'NewId'; At = Get-SIItemValue $_ 'SupersededAt' } }))
    $res = [pscustomobject]@{ Alias = @{}; Total = $rows.Count; Apart = 0; Loops = 0; Back = 0; Unknown = '' }
    if ($rows.Count -eq 0) { return $res }
    if ($null -eq $History) { $res.Unknown = 'the ids the assets carried before could not be read, so it is not known whether a replaced id came back into use'; return $res }
    $apart = New-Object System.Collections.Generic.List[string]
    foreach ($s in @($data | Where-Object { [string](Get-SIItemValue $_ 'Kind') -eq 'split' })) { foreach ($n in 'OldId', 'NewId') { $apart.Add([string](Get-SIItemValue $s $n)) } }
    # the never-merge decisions name identifiers; the ledger says which ids those have
    try {
        # a type may be written under another of its names: folded as the correlation folds it, else the decision is missed
        if (-not (Get-Command -Name Get-SICanonicalIdType -ErrorAction SilentlyContinue)) { . (Join-Path $SiRoot 'engine\_shared\SI-AssetIdentity.ps1') }
        if (-not (Get-Command -Name Import-SICorrelationDecisions -ErrorAction SilentlyContinue)) { . (Join-Path $SiRoot 'engine\asset-correlation\_shared\SI-CorrelationDecisions.ps1') }
        $dec = Import-SICorrelationDecisions -SolutionRoot $SiRoot
        $bad = @(@($dec.ParseFailed) + @($dec.Missing) | Where-Object { $_ })
        if ($bad.Count) { $res.Unknown = ('the correlation decisions could not be read ({0}), so which ids a person keeps apart is not known' -f (@($bad | ForEach-Object { [string]$_.Path }) -join ', ')); return $res }
        $anchors = @((Get-SICorrelationDecisionPlan -Decisions @($dec.Decisions)).Forbid.Keys)
    } catch { $res.Unknown = ('the correlation decisions could not be read ({0}), so which ids a person keeps apart is not known' -f $_.Exception.Message); return $res }
    if ($anchors.Count -and $blob) { foreach ($a in $anchors) { if ($blob.ContainsKey([string]$a)) { $apart.Add([string]$blob[[string]$a].CorrelationId) } } }
    elseif ($anchors.Count -and $ledgerSql) {
        $ask = @($anchors | ForEach-Object { $t, $v = ([string]$_) -split '\|', 2; @{ t = $t; v = (ConvertTo-SILedgerStoredValue -Value ([string]$v)) } })
        $ids = & $flat (& $ledgerSql 'SET NOCOUNT ON; IF OBJECT_ID(N''si.ObjectIdentity'') IS NOT NULL SELECT DISTINCT o.SI_CorrelationId AS Id FROM OPENJSON(@Anchors) WITH (t nvarchar(64), v nvarchar(256)) AS j JOIN si.ObjectIdentity AS o ON o.IdentifierType = j.t AND o.IdentifierValue = j.v;' @{ Anchors = (ConvertTo-Json -InputObject $ask -Compress) } 'rows')
        foreach ($i in $ids) { $apart.Add([string](Get-SIItemValue $i 'Id')) }
    }
    $one = ConvertTo-SIVulnReplacedAlias -Rows $rows -Apart $apart.ToArray() -Pairs $pairs -KeyMap $KeyMap -History $History
    $res.Alias = $one.Alias; $res.Apart = $one.Apart; $res.Loops = $one.Loops; $res.Back = $one.Back
    $res
}

function Read-SIVulnReplacedInUse {
    <#
        Which of these ids still hold an OPEN record at the target: @{ Ids; Records }. Asked 5,000 ids at a time.
        $null = the target cannot say (it has no OpenKeys): the caller then takes all of them.
    #>
    param([Parameter(Mandatory)][AllowNull()]$Target, [AllowEmptyCollection()][string[]]$Ids = @())
    if ($null -eq $Target -or -not $Target.PSObject.Methods['OpenKeys']) { return $null }
    $res = [pscustomobject]@{ Ids = (New-Object System.Collections.Generic.List[string]); Records = 0L }
    for ($i = 0; $i -lt $Ids.Count; $i += 5000) {
        foreach ($r in @($Target.OpenKeys([string[]]@($Ids[$i..([Math]::Min($i + 4999, $Ids.Count - 1))])))) { if ($r) { $res.Ids.Add([string]$r.Key); $res.Records += [long]$r.Open } }
    }
    $res
}
