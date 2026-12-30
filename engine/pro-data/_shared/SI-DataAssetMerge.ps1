#Requires -Version 5.1
<#
    SecurityInsight Pro -- ONE ASSET PER DEVICE in the Pro database (#297, #298): the data sync merges the duplicate and
    phantom assets earlier loads stored into the asset that carries their id. Found 2026-10-05 on ring 1:
      #297  attack-path rows keyed on the Entra device id became phantom assets beside the real one (dc-a -> 367e007c,
            dc-b -> a85ab003, host1 -> fa6a7a3b): the same path counted twice;
      #298  two assets for one Defender device (SonosZP keyed on its MDE device id beside the ledger asset that carries it;
            an asset keyed on an SI_AssetId stored before the ledger gave it its durable id).
    New loads resolve such ids at load (SI-DataModel.ps1, Resolve-SIDataFindingAssetId); this repairs what is stored.
    GUARDED (Select-SIDataAssetMerges: unambiguous only, never an asset a setting names, never a ledger asset, re-checked in
    the transaction), IDEMPOTENT (a merged asset is gone), dry-run aware, and returned for the audit trail
    (datasync.asset.merge, written by Invoke-SIDataSync.ps1). PS 5.1 safe.
#>
# ---------------------------------------------------------------------------------------------------------------------
#  REPAIR: duplicate and phantom assets (#297, #298)
# ---------------------------------------------------------------------------------------------------------------------

function Get-SIDataDuplicateAssetsSql {
    <#
        Asset pairs (From -> To): From is NOT a ledger asset and its key is an IDENTIFIER of another asset To (an Entra
        device id, a Defender device id, an SI_AssetId the ledger later gave a durable id). Owners = how many other assets
        carry that value (more than one: ambiguous, never merged). Refs = settings rows (exemptions, overrides, tasks,
        comments, service links) that name From: a merge would orphan them, so it is left for a person. -1 when the
        settings tables are not in this database (cannot be checked: not merged).
    #>
    # -NewestOnly (3.1.68 part 2, RUN-WEIGHT-1; a run in the newest-only mode): only the assets of the NEWEST complete Detailed
    # collection are looked at as a duplicate (an asset that is not in it cannot become a new duplicate in this run) -- read from that
    # collection's own findings, never a walk of every asset; the merge of their rows in older collections stays as it is
    param([switch]$NewestOnly)
    $refTables = @('cfg.Exemption', 'cfg.ResponsibilityOverride', 'cfg.CmdbServiceAsset', 'cfg.ExemptionRequestItem', 'cfg.GovernanceEntry', 'cfg.GovernanceState', 'cfg.FindingComment', 'cfg.FindingTask')
    $refs = ($refTables | ForEach-Object { "CASE WHEN OBJECT_ID('$_') IS NULL THEN 0 ELSE 1 END" }) -join ' + '
    $count = ($refTables | ForEach-Object { "(SELECT COUNT_BIG(*) FROM $_ AS r WHERE r.AssetKey = d.FromKey)" }) -join ' + '
    $newest = ''
    if ($NewestOnly) { $newest = "`r`n      AND p.AssetKey IN (SELECT DISTINCT fn.AssetKey FROM sidata.Finding AS fn WHERE fn.CollectionId = (SELECT TOP (1) nc.CollectionId FROM sidata.Collection AS nc WHERE nc.Kind = N'Detailed' AND nc.Status = N'Complete' ORDER BY nc.CollectionTime DESC, nc.CollectionId DESC) AND fn.AssetKey IS NOT NULL)" }
    @"
WITH d AS (
    SELECT p.AssetKey AS FromKey, MAX(p.AssetName) AS FromName, t.AssetKey AS ToKey, MAX(t.AssetName) AS ToName, MAX(t.KeySource) AS ToSource,
           MIN(i.IdentifierType) AS Via,
           (SELECT COUNT(DISTINCT i2.AssetKey) FROM sidata.AssetIdentifier AS i2 WHERE i2.IdentifierValue = LOWER(p.AssetKey) AND i2.AssetKey <> p.AssetKey) AS Owners,
           (SELECT COUNT_BIG(*) FROM sidata.Finding AS f WHERE f.AssetKey = p.AssetKey) AS Findings
    FROM sidata.Asset AS p
    JOIN sidata.AssetIdentifier AS i ON i.IdentifierValue = LOWER(p.AssetKey) AND i.AssetKey <> p.AssetKey
    JOIN sidata.Asset AS t ON t.AssetKey = i.AssetKey
    WHERE p.KeySource <> N'ledger'$newest
    GROUP BY p.AssetKey, t.AssetKey
)
SELECT d.FromKey, d.FromName, d.ToKey, d.ToName, d.ToSource, d.Via, d.Owners, d.Findings, CAST(-1 AS bigint) AS Refs
FROM d WHERE ($refs) < $($refTables.Count)
UNION ALL
SELECT d.FromKey, d.FromName, d.ToKey, d.ToName, d.ToSource, d.Via, d.Owners, d.Findings, CAST(0 AS bigint) AS Refs
FROM d WHERE ($refs) = $($refTables.Count)
ORDER BY 1, 3;
"@
}

function Get-SIDataDuplicateRefsSql {
    <# The settings rows that name one asset key (run only when every settings table exists in this database). #>
    $refTables = @('cfg.Exemption', 'cfg.ResponsibilityOverride', 'cfg.CmdbServiceAsset', 'cfg.ExemptionRequestItem', 'cfg.GovernanceEntry', 'cfg.GovernanceState', 'cfg.FindingComment', 'cfg.FindingTask')
    'SELECT ' + (($refTables | ForEach-Object { "(SELECT COUNT_BIG(*) FROM $_ AS r WHERE r.AssetKey = @AssetKey)" }) -join ' + ') + ' AS Refs;'
}

function Select-SIDataAssetMerges {
    <#
        PURE. The candidate rows -> what is merged and what is not, and why. A From is merged only when exactly ONE other
        asset carries its key (Owners = 1), no settings row names it (Refs = 0), and its target is not itself merged away
        in this run. Returns @{ Merge = @(@{ From; FromName; To; ToName; Via; Findings }); Skip = @(@{ From; FromName; Reason }) }.
    #>
    param([AllowEmptyCollection()][object[]]$Candidates = @())
    $g = @{}
    foreach ($c in @($Candidates)) { if ($null -eq $c) { continue }; $k = ([string]$c.FromKey); if (-not $g.ContainsKey($k)) { $g[$k] = New-Object System.Collections.Generic.List[object] }; $g[$k].Add($c) }
    $froms = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $g.Keys) { [void]$froms.Add($k) }
    $merge = New-Object System.Collections.Generic.List[object]; $skip = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($g.Keys | Sort-Object)) {
        $rows = $g[$k].ToArray(); $c = $rows[0]
        $item = @{ From = $k; FromName = [string]$c.FromName }
        if ($rows.Count -gt 1 -or [long]$c.Owners -gt 1) { $skip.Add([pscustomobject]($item + @{ Reason = ('its id is carried by {0} other assets -- ambiguous, left as it is' -f [Math]::Max($rows.Count, [long]$c.Owners)) })); continue }
        if ([long]$c.Refs -lt 0) { $skip.Add([pscustomobject]($item + @{ Reason = 'the settings tables are not in this database, so it cannot be checked that no exemption, task or override names it -- left as it is' })); continue }
        if ([long]$c.Refs -gt 0) { $skip.Add([pscustomobject]($item + @{ Reason = ('{0} setting(s) (exemption, task, comment, override or service link) name it -- left for a person to move' -f [long]$c.Refs) })); continue }
        if ($froms.Contains([string]$c.ToKey)) { $skip.Add([pscustomobject]($item + @{ Reason = ('its match {0} is itself a duplicate -- merged on a later run' -f [string]$c.ToKey) })); continue }
        $merge.Add([pscustomobject]@{ From = $k; FromName = [string]$c.FromName; To = [string]$c.ToKey; ToName = [string]$c.ToName; Via = [string]$c.Via; Findings = [long]$c.Findings })
    }
    [pscustomobject]@{ Merge = $merge.ToArray(); Skip = $skip.ToArray() }
}

function Get-SIDataMergeAssetSql {
    <#
        ONE merge, one transaction: the From asset's findings, recommendations and identifiers move to To, its tags go
        (they are stored again for To on the next load), the asset row goes, and every collection that held its findings is
        derived again. Re-checked INSIDE the transaction: To exists, From exists and is not a ledger asset -- else nothing
        is changed. Returns one row per day touched (Day, Findings) -- none when nothing moved.
        A finding that has no tier takes the one of the asset it moves to: the load filled it from the asset it was on then
        (Get-SIDataFindingTierFromAssetSql), and that one had none. A tier it has is kept; an asset without a tier gives none.
        #1480 -KeyMap (SI_Data_OneModel on; the caller checked the database carries the map): the SAME statement, and before
        its COMMIT the merge is recorded in sidata.AssetKeyMap (@Via) and the final mapping rebuilt with the cycle check
        (SI-DataAssetKeyMap.ps1 Get-SIDataAssetKeyMapWriteSql); each row then also answers KeyMapCycle (1 = the map write was
        rolled back to its save point, the merge stands). Without -KeyMap: the statement of before, word for word.
    #>
    param([switch]$KeyMap, [switch]$Scoped)
    if ($Scoped) {
        # #1480 (owner 2026-11-28 "Rebuild only what moved"; SI_Data_OneModel on, sidata.MergeScope there): the -KeyMap
        # statement, but a collection that was ALREADY BUILT keeps its three marks -- its moved findings are recorded in
        # sidata.MergeScope instead (a finding moved again in this run keeps its first From), and the data sync rebuilds what
        # moved (SI-DataScopedRederive.ps1). A collection not built yet has its marks cleared as before. The rows move the same.
        $s = Get-SIDataMergeAssetSql -KeyMap
        $anchor = 'INSERT #t (CollectionId) SELECT DISTINCT CollectionId FROM sidata.Finding WHERE AssetKey = @From;'
        if ($s.IndexOf($anchor) -lt 0) { throw 'the merge statement could not be built with its scope' }
        $scopeSql = @'

CREATE TABLE #u (CollectionId int PRIMARY KEY);
-- (a built collection in which a finding gets its tier by this merge is derived again in full too: more than its asset key changes)
INSERT #u (CollectionId) SELECT t.CollectionId FROM #t AS t JOIN sidata.Collection AS c ON c.CollectionId = t.CollectionId WHERE c.DerivedAt IS NULL
    OR (EXISTS (SELECT 1 FROM sidata.Asset AS a WHERE a.AssetKey = @To AND a.Tier IS NOT NULL)
        AND EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = t.CollectionId AND f.AssetKey = @From AND f.Tier IS NULL));
UPDATE s SET ToKey = @To FROM sidata.MergeScope AS s WHERE s.ToKey = @From;
-- #1538 a merge may only re-point scope rows (ToKey above) and leave a scope's newest mark and row count as they were: the
-- scoped steps' done marks of every collection this merge touches go in its own transaction, so their deltas run again
IF OBJECT_ID('sidata.MergeScopeStepDone') IS NOT NULL
    DELETE FROM sidata.MergeScopeStepDone WHERE CollectionId IN (SELECT t.CollectionId FROM #t AS t UNION SELECT s.CollectionId FROM sidata.MergeScope AS s WHERE s.ToKey = @To);
INSERT sidata.MergeScope (CollectionId, FindingId, FromKey, ToKey, RowHash, OldTier, OldSeverity, OldDomain, OldReport, OldLc, OldExempt, OldAssetName, OldCategory)
SELECT f.CollectionId, f.FindingId, @From, @To, {ROWHASH}, f.Tier, f.Severity, f.SecurityDomain, f.ReportName, f.CiLifecycle, f.ExemptionId, f.AssetName, f.RaCategory FROM sidata.Finding AS f
WHERE f.AssetKey = @From AND NOT EXISTS (SELECT 1 FROM #u AS u WHERE u.CollectionId = f.CollectionId)
  AND NOT EXISTS (SELECT 1 FROM sidata.MergeScope AS x WHERE x.CollectionId = f.CollectionId AND x.FindingId = f.FindingId);
'@
        $s = $s.Replace($anchor, $anchor + $scopeSql.TrimEnd().Replace('{ROWHASH}', (Get-SIDataMergeScopeRowHashExpr -Alias 'f')))
        $clear = 'JOIN #t AS t ON t.CollectionId = c.CollectionId'
        if (([regex]::Matches($s, [regex]::Escape($clear))).Count -ne 3) { throw 'the merge statement could not be built with its scope' }
        $s = $s.Replace($clear, 'JOIN #u AS t ON t.CollectionId = c.CollectionId')
        if ($s.IndexOf('INSERT sidata.MergeScope') -gt $s.IndexOf('UPDATE sidata.Finding SET AssetKey = @To')) { throw 'the merge statement could not be built with its scope' }
        return $s
    }
    if ($KeyMap) {
        $base = Get-SIDataMergeAssetSql
        $m = [regex]::Match($base, '(?s)^(.*?\r?\n)(COMMIT;\r?\nSELECT DISTINCT CONVERT\(nvarchar\(10\), CAST\(c\.CollectionTime AS date\), 23\) AS \[Day\], @n AS Findings)(.*)$')
        if (-not $m.Success) { throw 'the merge statement could not be built with its key map' }
        $s = $m.Groups[1].Value + (Get-SIDataAssetKeyMapWriteSql) + "`r`n" + $m.Groups[2].Value + ', @kmCycle AS KeyMapCycle' + $m.Groups[3].Value
        if ($s -notmatch 'INSERT sidata\.AssetKeyMap' -or $s -notmatch 'AS KeyMapCycle' -or $s.IndexOf('SAVE TRANSACTION kmap;') -gt $s.IndexOf('COMMIT;')) { throw 'the merge statement could not be built with its key map' }
        return $s
    }
    @'
SET XACT_ABORT ON;
BEGIN TRAN;
IF NOT EXISTS (SELECT 1 FROM sidata.Asset WHERE AssetKey = @To) OR NOT EXISTS (SELECT 1 FROM sidata.Asset WHERE AssetKey = @From AND KeySource <> N'ledger')
BEGIN ROLLBACK; SELECT CAST(NULL AS nvarchar(10)) AS [Day], CAST(-1 AS int) AS Findings WHERE 1 = 0; RETURN; END;
CREATE TABLE #t (CollectionId int PRIMARY KEY);
INSERT #t (CollectionId) SELECT DISTINCT CollectionId FROM sidata.Finding WHERE AssetKey = @From;
UPDATE sidata.Finding SET AssetKey = @To, Tier = COALESCE(Tier, (SELECT a.Tier FROM sidata.Asset AS a WHERE a.AssetKey = @To)) WHERE AssetKey = @From;
DECLARE @n int = @@ROWCOUNT;
UPDATE sidata.Recommendation SET AssetKey = @To WHERE AssetKey = @From;
INSERT sidata.AssetIdentifier (AssetKey, IdentifierType, IdentifierValue, FirstSeen, LastSeen)
SELECT @To, i.IdentifierType, i.IdentifierValue, i.FirstSeen, i.LastSeen FROM sidata.AssetIdentifier AS i
WHERE i.AssetKey = @From AND NOT EXISTS (SELECT 1 FROM sidata.AssetIdentifier AS x WHERE x.AssetKey = @To AND x.IdentifierType = i.IdentifierType AND x.IdentifierValue = i.IdentifierValue);
DELETE FROM sidata.AssetIdentifier WHERE AssetKey = @From;
IF OBJECT_ID('sidata.AssetTag') IS NOT NULL EXEC sp_executesql N'DELETE FROM sidata.AssetTag WHERE AssetKey = @k', N'@k nvarchar(400)', @k = @From;
UPDATE a SET LastSeen = CASE WHEN f.LastSeen > a.LastSeen THEN f.LastSeen ELSE a.LastSeen END
FROM sidata.Asset AS a CROSS JOIN (SELECT LastSeen FROM sidata.Asset WHERE AssetKey = @From) AS f WHERE a.AssetKey = @To;
DELETE FROM sidata.Asset WHERE AssetKey = @From;
UPDATE c SET DerivedAt = NULL FROM sidata.Collection AS c JOIN #t AS t ON t.CollectionId = c.CollectionId;
IF COL_LENGTH('sidata.Collection', 'ServicesDerivedAt') IS NOT NULL
    EXEC (N'UPDATE c SET ServicesDerivedAt = NULL FROM sidata.Collection AS c JOIN #t AS t ON t.CollectionId = c.CollectionId');
IF COL_LENGTH('sidata.Collection', 'ResolvedVersion') IS NOT NULL
    EXEC (N'UPDATE c SET ResolvedVersion = NULL FROM sidata.Collection AS c JOIN #t AS t ON t.CollectionId = c.CollectionId');
COMMIT;
SELECT DISTINCT CONVERT(nvarchar(10), CAST(c.CollectionTime AS date), 23) AS [Day], @n AS Findings
FROM #t AS t JOIN sidata.Collection AS c ON c.CollectionId = t.CollectionId;
'@
}

function Invoke-SIDataDuplicateAssetMerge {
    <#
        #297/#298: merges every unambiguous duplicate / phantom asset into the asset that carries its id (see
        Get-SIDataDuplicateAssetsSql and Select-SIDataAssetMerges for the guards). -DryRun reports only. Idempotent: a
        merged asset is gone, so a second run finds nothing. Returns @{ Merged; Skipped; Findings; Days }.
        #1480 -KeyMap (SI_Data_OneModel on): every merge is also recorded in the key map, in its own transaction
        (Get-SIDataMergeAssetSql -KeyMap); a database without the map merges as before. Without it: as before, word for word.
        #1472 -OnlyMapped (with -KeyMap; Invoke-SIDataAssetKeyMapAtLoad): the same candidates and the same guards over ALL of
        them (so "its match is itself a duplicate" is decided exactly as by the repair), then only the keys the map already
        knows are merged; the others are left for the repair, which says them.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, [switch]$KeyMap, [switch]$OnlyMapped, [switch]$Scoped)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $mapped = $null
    if ($KeyMap) {
        $KeyMap = [bool]([int](& $Invoke (Get-SIDataAssetKeyMapReadySql) @{} 'scalar') -eq 1)
        # #1480 -Scoped (switch on): an already built collection keeps its marks, its moved findings are recorded in
        # sidata.MergeScope (Get-SIDataMergeAssetSql -Scoped); a database without the table merges with the key map as before
        if ($Scoped) { $Scoped = $KeyMap -and [bool]([int](& $Invoke (Get-SIDataMergeScopeReadySql) @{} 'scalar') -eq 1) }
        if ($OnlyMapped -and -not $KeyMap) { return [pscustomobject]@{ Merged = @(); Skipped = @(); Findings = 0L; Days = @() } }
        if ($OnlyMapped) {
            $mapped = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $mk = & $Invoke (Get-SIDataAssetKeyMapKeysSql) @{} 'reader'
            foreach ($r in @(@($mk) | Where-Object { $_ })) { [void]$mapped.Add([string]$r['FromKey']) }
        }
    } else { $Scoped = $false }
    # 3.1.68 part 2 (RUN-WEIGHT-1): in a run (build scope 'newest') only the newest collection's assets are looked at
    $dupNewest = [bool]((Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) -and (Get-SIDataBuildScope) -eq 'newest')
    $raw = & $Invoke (Get-SIDataDuplicateAssetsSql -NewestOnly:$dupNewest) @{} 'reader'
    $cands = @(@($raw) | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ FromKey = [string]$_['FromKey']; FromName = [string]$_['FromName']; ToKey = [string]$_['ToKey']; ToName = [string]$_['ToName']; Via = [string]$_['Via']
                           Owners = [long]$_['Owners']; Findings = [long]$_['Findings']; Refs = [long]$_['Refs'] } })
    # the settings references, counted per candidate (the candidate list says only whether the tables exist)
    foreach ($c in $cands) { if ($c.Refs -eq 0 -and ($null -eq $mapped -or $mapped.Contains($c.FromKey))) { $c.Refs = [long](& $Invoke (Get-SIDataDuplicateRefsSql) @{ AssetKey = $c.FromKey } 'scalar') } }
    $sel = Select-SIDataAssetMerges -Candidates $cands
    if ($null -ne $mapped) {
        # #1472 only the mapped keys; a skipped one is said by the repair after the load (never twice)
        $sel = [pscustomobject]@{ Merge = @($sel.Merge | Where-Object { $mapped.Contains([string]$_.From) }); Skip = @() }
    }
    foreach ($s in $sel.Skip) { & $Log 'WARN' ("assets      : '{0}' ({1}) looks like a duplicate but is NOT merged: {2}." -f $s.FromName, $s.From, $s.Reason) }
    $res = [pscustomobject]@{ Merged = @(); Skipped = @($sel.Skip); Findings = 0L; Days = @() }
    if (-not @($sel.Merge).Count) { return $res }
    if ($DryRun) {
        foreach ($m in $sel.Merge) { & $Log 'INFO' ("assets      : '{0}' ({1}) would be merged into '{2}' ({3}), which carries its id as {4}; {5} finding(s) would move. Nothing is written." -f $m.FromName, $m.From, $m.ToName, $m.To, $m.Via, $m.Findings) }
        $res.Merged = @($sel.Merge); $res.Findings = [long](($sel.Merge | Measure-Object -Property Findings -Sum).Sum)
        return $res
    }
    $days = New-Object System.Collections.Generic.List[string]
    $done = New-Object System.Collections.Generic.List[object]
    $mergeSql = if ($Scoped) { Get-SIDataMergeAssetSql -Scoped } elseif ($KeyMap) { Get-SIDataMergeAssetSql -KeyMap } else { Get-SIDataMergeAssetSql }
    foreach ($m in $sel.Merge) {
        # a reader answer is ONE array object: assigned first, then enumerated (as everywhere in the data sync)
        $mp = @{ From = $m.From; To = $m.To }; if ($KeyMap) { $mp.Via = [string]$m.Via }
        $mergeRaw = & $Invoke $mergeSql $mp 'reader'
        $rows = @(@($mergeRaw) | Where-Object { $_ })
        if ($KeyMap -and @($rows | Where-Object { [string]$_['KeyMapCycle'] -eq '1' }).Count) {
            & $Log 'WARN' ("assets      : '{0}' ({1}) is merged into '{2}' ({3}), but recording it in the key map would have made a loop -- the key map is left as it was for this merge." -f $m.FromName, $m.From, $m.ToName, $m.To)
        }
        $moved = if ($rows.Count) { [long]$rows[0]['Findings'] } else { 0L }
        foreach ($r in $rows) { $d = [string]$r['Day']; if ($d -and -not $days.Contains($d)) { $days.Add($d) } }
        $done.Add([pscustomobject]@{ From = $m.From; FromName = $m.FromName; To = $m.To; ToName = $m.ToName; Via = $m.Via; Findings = $moved })
        $res.Findings += $moved
        & $Log 'OK' ("assets      : '{0}' ({1}) merged into '{2}' ({3}), which carries its id as {4}; {5} finding(s) moved" -f $m.FromName, $m.From, $m.ToName, $m.To, $m.Via, $moved)
    }
    $res.Merged = $done.ToArray(); $res.Days = $days.ToArray()
    $res
}

function Invoke-SIDataAssetKeyMapAtLoad {
    <#
        #1472 (SI_Data_OneModel on) THE LOAD RESOLVES WHAT THE MAP KNOWS: at the end of the data sync's load step (after the
        collections and the CIs' tags are written, before the repairs), a key the map already knows that the load wrote again
        as an asset is merged into its asset there -- the merge's own candidates, guards and statement (Invoke-SIDataDuplicateAssetMerge
        -KeyMap -OnlyMapped), so the rows end exactly as the repair would leave them; the repair after it then finds nothing
        for that key. First, a mapped key that is a LEDGER asset again loses its row (its findings are its own).
        Why not before the rows are written: the load fills a finding's missing tier from its asset and stamps its CI's
        lifecycle -- both read the asset the row names, so resolving the key earlier would store different values than load +
        repair. Returns @{ Merged; Skipped; Findings; Days; Pruned }. Never fails the run: a failure is said and the repair after
        the load merges as before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $none = [pscustomobject]@{ Merged = @(); Skipped = @(); Findings = 0L; Days = @(); Pruned = @() }
    try {
        if ([int](& $Invoke (Get-SIDataAssetKeyMapReadySql) @{} 'scalar') -ne 1) { return $none }
        $prunedRaw = & $Invoke (Get-SIDataAssetKeyMapPruneSql) @{} 'reader'
        $pruned = @(@($prunedRaw) | Where-Object { $_ } | ForEach-Object { [string]$_['FromKey'] })
        foreach ($p in $pruned) { & $Log 'INFO' ("assets      : '{0}' is a ledger asset again -- the key map no longer moves its findings." -f $p) }
        if ([long](& $Invoke (Get-SIDataAssetKeyMapPendingSql) @{} 'scalar') -le 0) { $none.Pruned = $pruned; return $none }
        $r = Invoke-SIDataDuplicateAssetMerge -Invoke $Invoke -Log $Log -KeyMap -OnlyMapped
        $r | Add-Member -NotePropertyName Pruned -NotePropertyValue $pruned -Force
        if (@($r.Merged).Count) { & $Log 'OK' ("assets      : {0} asset id(s) the key map knows were resolved at load ({1} finding(s) on their asset)" -f @($r.Merged).Count, $r.Findings) }
        $r
    } catch {
        & $Log 'WARN' ("assets      : the key map could not be applied at load ({0}) -- the repair after the load merges as before." -f $_.Exception.Message)
        $none
    }
}
