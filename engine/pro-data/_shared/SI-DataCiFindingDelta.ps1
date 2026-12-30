#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE FINDINGS PER CI ON CHANGED CIs ONLY (owner 2026-12-01: "we need all out today" / "all phases":
    every data-sync phase works on changed rows only).

    WHAT IT CHANGES: HOW sidata.CiFinding is replaced from the database path (Invoke-SIDataCiFindingFromDbRanged + the swap),
    never WHAT it holds. Before, every run staged EVERY finding of the collection (each one's document made again), hashed
    every staged document and matched the whole stored set (about an hour at 1.12 M findings). Now:

      1. THE KEY INPUTS (sidata.CiFindingKeyInput): for every finding key of the collection ONE SHA-256 over EVERYTHING its
         staged row is made from -- each of its work rows (sidata.CiFindingDbWork, every column but its own ids) in the order
         the staging reads them (RaSeq, FindingId, with the ties of RaSeq), the evidence folded onto it (sidata.FindingEvidence)
         and the CI its row lands on (the staging's own look-ups of sidata.Ci / sidata.CiLink) -- plus its PART: the CI it lands
         on ('c' + CiId) or, without one, its asset ('a' + AssetId), worked out exactly as the staged row's CiId / AssetId.
         Two slots (0 / 1): the slot the stored rows were built from, and this run's.
      2. A PART IS TOUCHED when any key in it is new, gone, or has another input or part than in the stored slot, or a stored
         row of it has no content hash. Every key of a touched part is staged -- the WHOLE CI is built again, by the same
         statement as the full build. An untouched part keeps its stored rows (only their CollectionTime moves to the
         collection's, set-based, as the full swap would write it).
      3. The swap matches the staged rows against the stored rows OF THE TOUCHED PARTS only; the lifecycle's input takes the
         staged rows plus the kept stored rows (the same columns the staged rows would carry).

    A FULL BUILD is the same code with every part touched (the staging without its filter, the swap over every row) when:
    the database has no key-input tables yet; nothing is recorded for the stored rows (the first run, a run that stopped
    part-way, a swap of another path, a person who removed the mark: ON DEMAND); the build's FINGERPRINT moved (the
    staging statement, the key-input statement, the rating bands, this file's rule -- an update that changes what the
    staging writes); the stored rows are not exactly the recorded keys; or the setting SI_Data_ChangedSet is not on.
    The mark (sidata.CiBuildState 'CiFindingKeyState' = '<slot>;<collection>;<fingerprint>;<keys>') is taken away BEFORE
    any swap writes and set only after a swap that ended whole -- a stopped run is followed by a full one.
    PowerShell 5.1 and 7. No module: every statement through the data sync's seam.
#>

$script:SIDataCiDeltaMark = 'CiFindingKeyState'
$script:SIDataCiDeltaRule = 'cfd1'

function Get-SIDataCiDeltaSchemaCheckSql {
    <# 1 when the database has the key-input tables (the updater adds them) and what they read, else 0 (the full build). #>
    "SELECT CASE WHEN OBJECT_ID('sidata.CiFindingKeyInput') IS NOT NULL AND OBJECT_ID('sidata.CiFindingTouched') IS NOT NULL AND OBJECT_ID('sidata.CiBuildState') IS NOT NULL AND OBJECT_ID('sidata.FindingEvidence') IS NOT NULL AND OBJECT_ID('sidata.ViewState') IS NOT NULL AND COL_LENGTH('sidata.CiFinding', 'ContentHash') IS NOT NULL THEN 1 ELSE 0 END;"
}

function Get-SIDataCiPartSql {
    <# PURE. A stored or staged findings-per-CI row's part (alias -Alias): its CI, else its asset -- the key inputs' Part. #>
    param([Parameter(Mandatory)][string]$Alias)
    "CASE WHEN {0}.CiId IS NOT NULL THEN N'c' + {0}.CiId ELSE N'a' + ISNULL({0}.AssetId, N'') END" -f $Alias
}

function Get-SIDataCiTouchedPredSql {
    <# PURE. ' EXISTS (...)': the row (alias -Alias) is in a touched part (sidata.CiFindingTouched). #>
    param([Parameter(Mandatory)][string]$Alias)
    'EXISTS (SELECT 1 FROM sidata.CiFindingTouched AS tpx WHERE tpx.Part = {0})' -f (Get-SIDataCiPartSql -Alias $Alias)
}

function Get-SIDataCiKeyInputFillSql {
    <#
        PURE. ONE KEY RANGE of the work table (@After < KeyHash <= @Upper -- every row of a key in one range, as the staging cuts
        them): one row per finding key into sidata.CiFindingKeyInput (@Slot, @CollectionId) with its input hash and its part.
        The CI look-ups are the staging's own (Get-SIDataCiFindingFromDbSql: ci, ck, lk -- text for text). Answers the keys.
    #>
    $s = { param($e) "ISNULL(N'+' + CONVERT(nvarchar(max), $e), N'-')" }
    $i = { param($e) "ISNULL(N'+' + CONVERT(nvarchar(40), $e), N'-')" }
    $f = { param($e) "ISNULL(N'+' + CONVERT(nvarchar(20), CONVERT(varbinary(8), $e), 2), N'-')" }
    $parts = @(
        (& $s 'w.RaFindingKey'), (& $s 'w.AssetKey'), (& $s 'w.RaAssetId'), (& $s 'w.ConfigurationId'), (& $s 'w.Title'), (& $s 'w.AssetName'),
        (& $s 'w.SecurityDomain'), (& $s 'w.ReportName'), (& $i 'w.Tier'), (& $f 'w.RiskScore'), (& $i 'w.ExemptionId'), (& $f 'w.Weighted'),
        (& $s 'w.Component'), (& $s 'w.Factors'), (& $i 'w.SevRank'), (& $s 'w.SubCi'), (& $s 'w.PatchCycle'), (& $s 'w.CvePublished'),
        (& $s 'w.Cat'), (& $s 'w.SubCat'))
    $row = "HASHBYTES('SHA2_256', CONCAT(N'', " + ($parts -join ', NCHAR(31), ') + '))'
    $ev = "HASHBYTES('SHA2_256', CONCAT(N'', " + ((@((& $s 'e.ReportName'), (& $s 'e.ConfigurationId'), (& $s 'e.Title'), (& $s 'e.Severity'))) -join ', NCHAR(31), ') + '))'
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @cid INT = CONVERT(int, @CollectionId), @kslot TINYINT = CONVERT(tinyint, @Slot);
IF OBJECT_ID('tempdb..#kw') IS NOT NULL DROP TABLE #kw;
IF OBJECT_ID('tempdb..#evh') IS NOT NULL DROP TABLE #evh;
IF OBJECT_ID('tempdb..#ki') IS NOT NULL DROP TABLE #ki;
SELECT w.KeyHash, w.RaFindingKey, w.AssetKey,
       ROW_NUMBER() OVER (PARTITION BY w.RaFindingKey ORDER BY w.RaSeq, w.FindingId) AS Rn,
       DENSE_RANK() OVER (PARTITION BY w.RaFindingKey ORDER BY w.RaSeq) AS Dr,
       CONVERT(varchar(64), $row, 2) AS RH
INTO #kw
FROM sidata.CiFindingDbWork AS w
WHERE w.KeyHash > CONVERT(bigint, @After) AND w.KeyHash <= CONVERT(bigint, @Upper);
CREATE CLUSTERED INDEX CX_kw ON #kw (KeyHash, Rn);
SELECT x.CanonicalKey, CHECKSUM(x.CanonicalKey) AS KH, HASHBYTES('SHA2_256', STRING_AGG(CONVERT(varchar(max), x.T), ',') WITHIN GROUP (ORDER BY x.T)) AS H
INTO #evh
FROM (SELECT DISTINCT e.CanonicalKey, CONVERT(varchar(64), $ev, 2) AS T
      FROM sidata.FindingEvidence AS e
      WHERE e.CollectionId = @cid AND CHECKSUM(e.CanonicalKey) > CONVERT(bigint, @After) AND CHECKSUM(e.CanonicalKey) <= CONVERT(bigint, @Upper)) AS x
GROUP BY x.CanonicalKey;
SELECT g.KeyHash, g.RaFindingKey, p.Part,
       HASHBYTES('SHA2_256', CONCAT(CONVERT(nvarchar(max), g.Agg), N'|', ISNULL(CONVERT(nvarchar(64), ev.H, 2), N'-'), N'|', ISNULL(N'+' + rc.CiId, N'-'), N'|', p.Part)) AS H
INTO #ki
FROM (SELECT KeyHash, RaFindingKey, STRING_AGG(CONVERT(varchar(max), CONCAT(Rn, ':', Dr, ':', RH)), ',') WITHIN GROUP (ORDER BY Rn) AS Agg FROM #kw GROUP BY KeyHash, RaFindingKey) AS g
JOIN #kw AS f1 ON f1.KeyHash = g.KeyHash AND f1.RaFindingKey = g.RaFindingKey AND f1.Rn = 1
CROSS APPLY (SELECT LEFT(g.RaFindingKey, IIF(CHARINDEX(N'|', g.RaFindingKey) > 1, CHARINDEX(N'|', g.RaFindingKey) - 1, 0)) AS Owner) o
CROSS APPLY (SELECT CASE WHEN o.Owner LIKE N'asset:%' THEN NULL ELSE NULLIF(LEFT(o.Owner, 64), N'') END AS OwnerCi,
                    CASE WHEN o.Owner LIKE N'asset:%' THEN SUBSTRING(o.Owner, 7, 450) END AS AssetIdK) k
OUTER APPLY (SELECT TOP (1) c.CiId FROM sidata.Ci c WHERE k.OwnerCi IS NULL AND LEN(k.AssetIdK) BETWEEN 1 AND 64 AND c.CiId = k.AssetIdK) ci
OUTER APPLY (SELECT TOP (1) c.CiId FROM sidata.Ci c WHERE k.OwnerCi IS NULL AND ci.CiId IS NULL AND LEN(f1.AssetKey) BETWEEN 1 AND 64 AND c.CiId = f1.AssetKey) ck
OUTER APPLY (SELECT TOP (1) l.CiId FROM sidata.CiLink l
             WHERE k.OwnerCi IS NULL AND ci.CiId IS NULL AND ck.CiId IS NULL AND k.AssetIdK <> N'' AND l.NativeId = CASE WHEN LEN(SUBSTRING(o.Owner, 7, 900)) > 450 THEN N'sha256:' + LOWER(CONVERT(NVARCHAR(64), HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(SUBSTRING(o.Owner, 7, 900)))) AS NVARCHAR(4000))), 2)) ELSE LOWER(SUBSTRING(o.Owner, 7, 900)) END
             ORDER BY l.IsPrimary DESC, CASE WHEN l.State IN (N'active', N'frozen') THEN 0 ELSE 1 END, l.LastSeen DESC) lk
CROSS APPLY (SELECT COALESCE(k.OwnerCi, ci.CiId, ck.CiId, lk.CiId) AS CiId) rc
CROSS APPLY (SELECT CASE WHEN rc.CiId IS NOT NULL THEN N'c' + rc.CiId ELSE N'a' + LEFT(ISNULL(k.AssetIdK, N''), 400) END AS Part) p
LEFT JOIN #evh AS ev ON ev.KH = g.KeyHash AND ev.CanonicalKey = g.RaFindingKey;
INSERT sidata.CiFindingKeyInput (Slot, CollectionId, KeyHash, RaFindingKey, Part, H)
SELECT @kslot, @cid, KeyHash, RaFindingKey, Part, H FROM #ki;
DECLARE @n INT = @@ROWCOUNT;
DROP TABLE #kw; DROP TABLE #evh; DROP TABLE #ki;
SELECT @n;
"@
}

function Get-SIDataCiDeltaDecideSql {
    <#
        PURE. The touched parts (sidata.CiFindingTouched) of this run's slot @Slot against the stored slot @Old, every key of
        a touched part flagged in both slots, and the counts that must agree for the kept parts (answers one row: Keys,
        TouchedKeys, NewKeep, OldKeep, StoredKeep, Stored, Parts).
    #>
    $pf = Get-SIDataCiPartSql -Alias 'f'
    $tp = Get-SIDataCiTouchedPredSql -Alias 'f'
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @n TINYINT = CONVERT(tinyint, @Slot), @o TINYINT = CONVERT(tinyint, @Old);
DELETE FROM sidata.CiFindingTouched /* one-statement-ok: the run's own small list of touched parts */;
UPDATE sidata.CiFindingKeyInput SET Touched = 0 WHERE Slot = @o AND Touched = 1 /* one-statement-ok: the flags of the stored slot's last run (the touched keys only) */;
INSERT sidata.CiFindingTouched (Part)
SELECT DISTINCT x.Part FROM (
    SELECT n.Part FROM sidata.CiFindingKeyInput AS n WHERE n.Slot = @n
       AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingKeyInput AS o WHERE o.Slot = @o AND o.KeyHash = n.KeyHash AND o.RaFindingKey = n.RaFindingKey AND o.H = n.H AND o.Part = n.Part)
    UNION ALL
    SELECT o.Part FROM sidata.CiFindingKeyInput AS o WHERE o.Slot = @o
       AND NOT EXISTS (SELECT 1 FROM sidata.CiFindingKeyInput AS n WHERE n.Slot = @n AND n.KeyHash = o.KeyHash AND n.RaFindingKey = o.RaFindingKey AND n.H = o.H AND n.Part = o.Part)
    UNION ALL
    SELECT $pf FROM sidata.CiFinding AS f WHERE f.ContentHash IS NULL
) AS x /* one-statement-ok: a read of the two slots' keys (seeks by key) and the stored rows' parts; writes only the touched parts */;
UPDATE ki SET Touched = 1 FROM sidata.CiFindingKeyInput AS ki
WHERE ki.Slot IN (@n, @o) AND ki.Touched = 0 AND EXISTS (SELECT 1 FROM sidata.CiFindingTouched AS t WHERE t.Part = ki.Part) /* one-statement-ok: only the keys of the touched parts */;
SELECT (SELECT COUNT_BIG(*) FROM sidata.CiFindingKeyInput WHERE Slot = @n) AS Keys,
       (SELECT COUNT_BIG(*) FROM sidata.CiFindingKeyInput WHERE Slot = @n AND Touched = 1) AS TouchedKeys,
       (SELECT COUNT_BIG(*) FROM sidata.CiFindingKeyInput WHERE Slot = @n AND Touched = 0) AS NewKeep,
       (SELECT COUNT_BIG(*) FROM sidata.CiFindingKeyInput WHERE Slot = @o AND Touched = 0) AS OldKeep,
       (SELECT COUNT_BIG(*) FROM sidata.CiFinding AS f WHERE NOT $tp) AS StoredKeep,
       (SELECT COUNT_BIG(*) FROM sidata.CiFinding) AS Stored,
       (SELECT COUNT_BIG(*) FROM sidata.CiFindingTouched) AS Parts /* one-statement-ok: counts only */;
"@
}

function ConvertFrom-SIDataCiDeltaMark {
    <# PURE. '<slot>;<collection>;<fingerprint>;<keys>' -> @{ Slot; CollectionId; Fingerprint; Keys }, $null when not that shape. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    $m = [regex]::Match([string]$Value, '^\s*([01]);(\d+);([0-9A-F]{64});(\d+)\s*$')
    if (-not $m.Success) { return $null }
    [pscustomobject]@{ Slot = [int]$m.Groups[1].Value; CollectionId = [long]$m.Groups[2].Value; Fingerprint = $m.Groups[3].Value; Keys = [long]$m.Groups[4].Value }
}

function Get-SIDataCiDeltaFingerprint {
    <# PURE. SHA-256 (hex) of what makes a staged row from its key's inputs: the staging statement, the key-input statement,
       the rating bands and this file's rule. Another value = the stored rows were made otherwise: a full build. #>
    param([Parameter(Mandatory)][string]$StageSql, [hashtable]$Params = @{})
    $bands = '{0};{1};{2}' -f [string]$Params['B0'], [string]$Params['B1'], [string]$Params['B2']
    $text = ($script:SIDataCiDeltaRule, $StageSql, (Get-SIDataCiKeyInputFillSql), $bands) -join "`n--`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-', '') } finally { $sha.Dispose() }
}

function Clear-SIDataCiDeltaMark {
    <# The stored rows are about to be written by a swap: nothing is recorded for them until it ends whole. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try { $null = & $Invoke "IF OBJECT_ID('sidata.CiBuildState') IS NOT NULL DELETE FROM sidata.CiBuildState WHERE Name = @Name;" @{ Name = $script:SIDataCiDeltaMark } 'nonquery' } catch { }
}

function Complete-SIDataCiDelta {
    <# After a swap that ended whole: the stored rows are this run's slot. Never throws (a mark not set = a full build next). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $State, [scriptblock]$Log = { param($l, $m) })
    if ($null -eq $State -or -not $State.Filled) { return }
    $v = '{0};{1};{2};{3}' -f [int]$State.Slot, [long]$State.CollectionId, [string]$State.Fingerprint, [long]$State.Keys
    try { $null = & $Invoke "MERGE sidata.CiBuildState AS b USING (SELECT @Name AS Name, @Value AS Value) AS v ON b.Name = v.Name WHEN MATCHED THEN UPDATE SET Value = v.Value, UpdatedAt = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (v.Name, v.Value);" @{ Name = $script:SIDataCiDeltaMark; Value = $v } 'nonquery' }
    catch { & $Log 'INFO' ('v3 model    : the findings per CI -- what the stored rows were built from was not recorded ({0}); the next run builds them in full' -f $_.Exception.Message) }
}

function Start-SIDataCiFindingDelta {
    <#
        After the work table holds the collection (-CollectionId), before the staging: the key inputs into this run's slot and
        the decision. Returns @{ Delta; Filled; Why; Slot; Old; CollectionId; Fingerprint; Keys; TouchedKeys; Parts; Keep;
        CollectionTime; Damaged } -- Damaged = the stored rows are not what was
        recorded: their stored content hash is not trusted either (the swap works it out again); Delta = stage only the touched keys (-DeltaSlot) and swap only the touched parts; Filled = the
        key inputs are whole (the mark may be set after the swap). Never throws: anything that goes wrong = a full build.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][string]$StageSql,
          [hashtable]$Params = @{}, [string]$ChangedSet = 'off', [int]$RangeTake = 100000, $ConnectionInfo = $null, [int]$Workers = 1,
          [scriptblock]$Log = { param($l, $m) })
    $st = [ordered]@{ Delta = $false; Filled = $false; Why = ''; Slot = 0; Old = -1; CollectionId = $CollectionId; Fingerprint = ''; Keys = 0L; TouchedKeys = 0L; Parts = 0L; Keep = 0L; CollectionTime = $null; FillSec = 0.0; DecideSec = 0.0; Damaged = $false }
    if ($ChangedSet -ne 'on') { $st.Why = 'the setting SI_Data_ChangedSet is not on'; return [pscustomobject]$st }
    try {
        $ok = $false; try { $ok = ([string](& $Invoke (Get-SIDataCiDeltaSchemaCheckSql) @{} 'scalar') -eq '1') } catch { $ok = $false }
        if (-not $ok) { $st.Why = 'the database does not have the key-input tables yet (the update adds them)'; return [pscustomobject]$st }
        $st.Fingerprint = Get-SIDataCiDeltaFingerprint -StageSql $StageSql -Params $Params
        $mk = $null; try { $mk = ConvertFrom-SIDataCiDeltaMark (& $Invoke 'SELECT Value FROM sidata.CiBuildState WHERE Name = @Name;' @{ Name = $script:SIDataCiDeltaMark } 'scalar') } catch { $mk = $null }
        if ($mk) { $st.Old = $mk.Slot; $st.Slot = 1 - $mk.Slot }
        # this run's slot, emptied (a range at a time) and filled a key range of the work table at a time
        while ([long](& $Invoke 'SET NOCOUNT ON; DELETE TOP (50000) FROM sidata.CiFindingKeyInput WHERE Slot = CONVERT(tinyint, @Slot); SELECT @@ROWCOUNT;' @{ Slot = [string]$st.Slot } 'scalar') -gt 0) { }
        $fill = Get-SIDataCiKeyInputFillSql
        $swF = [Diagnostics.Stopwatch]::StartNew()
        $keys = 0L; $hAfter = [long][int]::MinValue - 1; $end = $false
        while (-not $end) {
            $wave = New-Object System.Collections.Generic.List[object]
            $prev = $hAfter
            for ($k = 0; $k -lt [Math]::Max(1, $Workers); $k++) {
                $u = & $Invoke (Get-SIDataCiDbWorkRangeSql) @{ After = [string]$prev; Take = $RangeTake } 'scalar'
                if ($null -eq $u -or $u -is [System.DBNull]) { $end = $true; break }
                $wave.Add(@($prev, [long]$u)); $prev = [long]$u
            }
            if ($wave.Count -eq 0) { break }
            $p = @{ Slot = [string]$st.Slot }
            if ($wave.Count -gt 1 -and $ConnectionInfo) {
                foreach ($r in (Invoke-SIDataParallelRanges -ConnectionInfo $ConnectionInfo -Sql $fill -CollectionId $CollectionId -Ranges $wave.ToArray() -Params $p -UpperName 'Upper' -Log $Log)) { $keys += [long]$r.N }
            } else {
                foreach ($w in $wave) { $p['CollectionId'] = [string]$CollectionId; $p['After'] = [string]$w[0]; $p['Upper'] = [string]$w[1]; $keys += [long](& $Invoke $fill $p 'scalar') }
            }
            $hAfter = $prev
        }
        # one key = one staged row: the slot must hold exactly the work table's keys
        $want = [long](& $Invoke 'SELECT COUNT_BIG(*) FROM (SELECT DISTINCT RaFindingKey FROM sidata.CiFindingDbWork) AS x /* one-statement-ok: a count */;' @{} 'scalar')
        $have = [long](& $Invoke 'SELECT COUNT_BIG(*) FROM sidata.CiFindingKeyInput WHERE Slot = CONVERT(tinyint, @Slot);' @{ Slot = [string]$st.Slot } 'scalar')
        if ($have -ne $want -or $keys -ne $want) { throw ('the key inputs came out {0:N0} ({1:N0} written) for {2:N0} finding keys' -f $have, $keys, $want) }
        $st.Keys = $have; $st.Filled = $true; $st.FillSec = [Math]::Round($swF.Elapsed.TotalSeconds, 1)
        $ct = & $Invoke 'SELECT CONVERT(nvarchar(40), CollectionTime, 126) FROM sidata.Collection WHERE CollectionId = CONVERT(int, @c);' @{ c = [string]$CollectionId } 'scalar'
        if ($null -ne $ct -and -not ($ct -is [System.DBNull])) { $st.CollectionTime = [string]$ct }
        # the decision: everything recorded for the stored rows must hold, else the full build
        $open = [string](& $Invoke "SELECT ISNULL((SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = N'cifinding-swap'), N'');" @{} 'scalar')
        $why = ''
        if (-not $mk) { $why = 'nothing is recorded for the stored findings per CI (the first run, a run that stopped part-way, or asked for)' }
        elseif ($mk.Fingerprint -ne $st.Fingerprint) { $why = 'what the staging makes of a finding changed (an update, the rating bands)' }
        elseif (-not $ConnectionInfo) { $why = 'this database connection does not replace in steps' }
        elseif ($open) { $why = 'a replace of the findings per CI did not end' }
        elseif (-not $st.CollectionTime) { $why = 'the collection has no time' }
        else {
            $oldKeys = [long](& $Invoke 'SELECT COUNT_BIG(*) FROM sidata.CiFindingKeyInput WHERE Slot = CONVERT(tinyint, @Slot);' @{ Slot = [string]$st.Old } 'scalar')
            $stored = [long](& $Invoke 'SELECT COUNT_BIG(*) FROM sidata.CiFinding;' @{} 'scalar')
            if ($oldKeys -ne $mk.Keys -or $stored -ne $mk.Keys) { $st.Damaged = $true; $why = ('the stored findings per CI are not the recorded keys ({0:N0} stored, {1:N0} keys, {2:N0} recorded)' -f $stored, $oldKeys, $mk.Keys) }
        }
        if ($why) { $st.Why = $why; & $Log 'INFO' ('v3 model    : the findings per CI -- built in full: {0}' -f $why); return [pscustomobject]$st }
        $swD = [Diagnostics.Stopwatch]::StartNew()
        $d = @(@(& $Invoke (Get-SIDataCiDeltaDecideSql) @{ Slot = [string]$st.Slot; Old = [string]$st.Old } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $st.DecideSec = [Math]::Round($swD.Elapsed.TotalSeconds, 1)
        $g = { param($n) if ($d -is [System.Collections.IDictionary]) { $d[$n] } else { $d.$n } }
        $nk = [long](& $g 'NewKeep'); $ok2 = [long](& $g 'OldKeep'); $sk = [long](& $g 'StoredKeep')
        if ($nk -ne $ok2 -or $sk -ne $nk) {
            $st.Damaged = $true
            $st.Why = ('the kept CIs do not hold the recorded rows ({0:N0} keys now, {1:N0} recorded, {2:N0} stored)' -f $nk, $ok2, $sk)
            & $Log 'INFO' ('v3 model    : the findings per CI -- built in full: {0}' -f $st.Why)
            return [pscustomobject]$st
        }
        $st.TouchedKeys = [long](& $g 'TouchedKeys'); $st.Parts = [long](& $g 'Parts'); $st.Keep = $sk; $st.Delta = $true
        & $Log 'INFO' ('v3 model    : the findings per CI -- from changes: {0:N0} CI(s) / asset(s) built again ({1:N0} finding(s) staged), {2:N0} stored finding(s) kept as they are (the key inputs {3:N1} s, the decision {4:N1} s)' -f $st.Parts, $st.TouchedKeys, $st.Keep, $st.FillSec, $st.DecideSec)
    } catch {
        $st.Delta = $false; $st.Filled = $false; $st.Why = ('what changed could not be worked out: {0}' -f $_.Exception.Message)
        & $Log 'WARN' ('v3 model    : the findings per CI -- {0}; they are built in full' -f $st.Why)
    }
    [pscustomobject]$st
}

function Get-SIDataCiDeltaKeptTimeSql {
    <# PURE. ONE CiFindingId range of the KEPT stored rows (not in a touched part): their CollectionTime set to the collection's
       (-CollectionTime, ISO text; a session batch has no parameters) -- exactly what the full swap writes on a kept row. Run
       after the swap: every row of a CI built again already holds the collection's time (added from the stage, or kept with
       the stage's time), so the rows not at that time are exactly the kept CIs' rows -- no look-up of the parts per row. #>
    param([Parameter(Mandatory)][string]$CollectionTime, [Parameter(Mandatory)][long]$After, [Parameter(Mandatory)][long]$Upto)
    if ($CollectionTime -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$') { throw 'the collection time is not an ISO time' }
    ("SET NOCOUNT ON; UPDATE f SET CollectionTime = CONVERT(datetime2(3), N'{0}', 126) FROM sidata.CiFinding AS f WHERE f.CiFindingId > {1} AND f.CiFindingId <= {2} AND f.CollectionTime <> CONVERT(datetime2(3), N'{0}', 126); SELECT @@ROWCOUNT;" -f $CollectionTime, $After, $Upto)
}

function Get-SIDataCiDeltaLifecycleKeptSql {
    <# PURE. ONE CiFindingId range (@After < CiFindingId <= @Upto) of the KEPT stored rows into the lifecycle's input -- the
       same projection as the staged rows (Get-SIDataCiLifecycleFromStageRangeSql): a kept row holds the staged row's columns.
       Its CI without reading its document: the staged document's si_ci_id is the finding key's owner CI, and the staged row's
       CiId is that CI exactly when its AssetId is empty (an asset's key always writes its asset id) -- proven row for row
       against the full build's input in SIv3-CiFindingDelta. #>
    @"
SET NOCOUNT ON;
INSERT sidata.CiFindingLifecycleStage (Kind, OwnerKey, FindingKey, CiId, Severity, DetectedBy, ExemptionId)
SELECT N'f', LEFT(COALESCE(o.Ci, N'asset:' + LOWER(NULLIF(s.AssetId, N''))), 450), LEFT(s.FindingKey, 256), LEFT(o.Ci, 64), LEFT(s.Severity, 16), LEFT(s.DetectedBy, 2000), LEFT(s.ExemptionId, 64)
FROM sidata.CiFinding s
CROSS APPLY (SELECT CASE WHEN s.AssetId = N'' THEN NULLIF(s.CiId, N'') END AS Ci) o
WHERE s.CiFindingId > CONVERT(bigint, @After) AND s.CiFindingId <= CONVERT(bigint, @Upto)
  AND s.FindingKey IS NOT NULL AND COALESCE(o.Ci, NULLIF(s.AssetId, N'')) IS NOT NULL AND NOT $(Get-SIDataCiTouchedPredSql -Alias 's');
SELECT @@ROWCOUNT;
"@
}

function Get-SIDataCiDeltaLifecycleKeptCountSql {
    <# PURE. The kept stored rows the lifecycle's input takes (the count its ranges must come out at). #>
    "SELECT COUNT_BIG(*) FROM sidata.CiFinding s CROSS APPLY (SELECT CASE WHEN s.AssetId = N'' THEN NULLIF(s.CiId, N'') END AS Ci) o WHERE s.FindingKey IS NOT NULL AND COALESCE(o.Ci, NULLIF(s.AssetId, N'')) IS NOT NULL AND NOT $(Get-SIDataCiTouchedPredSql -Alias 's') /* one-statement-ok: a count */;"
}
