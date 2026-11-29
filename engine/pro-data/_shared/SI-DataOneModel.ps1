<#
    SecurityInsight -- THE ONE DATA MODEL, AND A BACKUP FOR EACH PART THAT MOVED TO IT (owner 2026-11-28: "can we turn it off
    in the code so we have a backup. if we prove it works in one run, then i am happy").

    THE ONE SWITCH, SI_Data_OneModel. Every part of the data sync that moves to the one data model reads THIS switch --
    never a switch of its own:
      on  (the default)  the part's new way only; its earlier way is never run beside it.
      off                the part works as in the release before it moved -- the backup for support.
    Off is NOT a full build of every collection: it changes only the parts listed below.
    THE PARTS THAT READ IT (each row that moves a part adds its line here and in the setting's text):
      - which parts of a collection are worked out again in full after an update (the changed-set phases' fingerprint, per
        phase and per report, SI-DataChangedSet.ps1): on = only the phases and reports the update changes; off = as in
        3.1.56 (the one build fingerprint: every phase after an update that changes the data model, the typing, the
        templates or the output settings).
      - the remediation tasks (#1484, SI-DataRemediationTask.ps1 Invoke-SIDataRemediationTasks): on = the tasks of a CI whose
        inputs did not change are carried from the previous build, only the changed CIs are built (checked every run); off =
        as in 3.1.56, every CI's tasks built in full.
      - the endpoints' software evidence (#1484, the endpoint collection, SI-SoftwareEvidence.ps1): on = only the rows that
        changed are written; off = as in 3.1.56, every device's rows deleted and written again.
      - the finding history's check (#1481, SI-DataHistory.ps1 Resolve-SIDataHistoryOneModel, read by the data sync and handed
        to Invoke-SIDataHistory and Invoke-SIDataHistoryServe): on = each collection's history is compared on its rotating
        seventh of the CIs and a 10 % sample (every CI in full within 7 collections; a difference = that collection written
        again and compared in full) and its readers on the same sample; off = as in 3.1.56, every finding and every reader
        compared in full.
      - the asset merges (#1480 / #1472, SI-DataScopedRederive.ps1 Resolve-SIDataMergeOneModel, read by the data sync and handed
        to the key map at load, the merge, the merge day's totals and the rebuild of only what moved): on = a merge is recorded
        as a key mapping (the load resolves the keys it knows), and an older, already built collection a merge moves findings
        into rebuilds only what moved, as built with the merge applied (an input changed since its build, or a step that cannot,
        = that collection derived again in full, said in the log); off = as in 3.1.56, every collection a merge touched derived
        again in full (a merge left half-rebuilt by an earlier run is derived in full).
      - the readers (#1485: the web app, the MCP server, data out, the close-loop, the governance mail, the department report,
        the data health check -- SI-FindingSource.ps1 / FindingSource.cs, sql\si-data-schema.sql sidata.OneModelOn): on = each
        collection is read from its history once the history serves it, the newest and the published one from their own
        rows; off = as in 3.1.56. The readers follow the value THE DATA SYNC RAN WITH (Save-SIDataOneModelEffective records
        it in cfg.InstallState every run, the job's own value included), so a custom-file value turns them off too; OFF WINS AT
        ONCE: the setting switched off turns them off at their next read of the lists (at most 15 s), not at the next run; before
        the first data sync of this release they follow the solution setting. WHEN THE READERS CANNOT READ IT (#1486): lists
        that cannot be read, or a switch that comes back empty or as neither on nor off, = the stored rows (kept and complete:
        the same data, only slower; off exactly as 3.1.56) with ONE warning per incident (si-set-0401), never a failed page; only
        a read that needs a collection kept only in its history (history members, no stored rows: any collection or baseline it
        names, or any at all for a read that names none) stops with si-set-0401 -- never fewer rows; an empty collection reads 0.
        THE SAME CHECK OUTSIDE THE FALLBACK (review B on 81459a1df): switched off, or on while a collection is not served, every
        read that takes a NAMED collection from its stored rows carries it -- a collection kept only in its history stops with
        si-set-0401, never 0 findings -- checked AT READ TIME through the served views and in the history route's ELSE (the 15 s
        cache never decides it), for every collection parameter including lists (CollectionIds, data out's src); the pickers
        mark it "kept in history, switch it on to read" (off) or "readable once its history is ready" (FindingSource.cs
        HistoryOnlyUnreadableSql).
        (SI-FindingSource.ps1 Get-SIFindingSourceStoredGuardSql, FindingSource.cs GuardStored); a database before the switch's
        column reads off.
    WHAT IT NEVER CHANGES (#1486): the finding rows of the kept collections in sidata.Finding. Either way they are stored and
    removed exactly as in 3.1.56 (the retention, SI_Data_KeepCollections) -- no part removes or stops writing a stored row
    because the switch is on, so switching it off needs no rebuild: the off path finds every row it reads. Trimming
    sidata.Finding to the working set is a later, separate step (REQUIREMENTS #1499), not this switch.
    THE GUARD (tests\pester\SIv3-OneModelGuard.Tests.ps1, manifest tests\fixtures\one-model\parts.json): every part above is
    listed there with its base copy (pinned by its git blob id); off sends the base's statements byte for byte, on only the
    part's new ones; nothing else reads the switch -- the guard scans engine\, container\, sql\ (comments aside) and the web app /
    MCP sources for any read outside the listed parts, their listed consumers and the named readers (parts.json sqlReaders / csReaders).
    A part that reads the switch says which way it took in the run's log. Turning it off or on again is safe at the next
    run: a part whose results depend on the way builds in full once after the switch moved.

    Read once per run (the part that reads it remembers it until Reset-SIDataChangedSetRunState). Never throws. PowerShell 5.1 and 7 (no ?. / ??, no ternary).
    No PowerShell module: the setting is read through the data sync's own SQL seam.
#>

$script:SIDataOneModel = [ordered]@{
    Setting = 'SI_Data_OneModel'
}

function Get-SIDataOneModelContract { $script:SIDataOneModel }

function ConvertTo-SIDataOneModelMode {
    <# PURE. A stored value -> 'on' | 'off'. ON BY DEFAULT: only the exact words off / false / 0 switch it off; anything else --
       empty, not set, a typo -- is the default, on. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return 'on' }
    $v = ("$Value".Trim() -replace '^"|"$', '').Trim().ToLowerInvariant()
    if ($v -in 'off', 'false', '0', '$false') { return 'off' }
    'on'
}

function Read-SIDataOneModelMode {
    <# The install's switch: the job's own value when it is set (-Value, $global:SI_Data_OneModel: the custom file), else the
       solution setting (cfg.Setting), else the default, ON. Returns @{ Mode ('on' | 'off'); On (bool); Source }. Never throws:
       a setting that cannot be read is the default, on, and the source says so. #>
    param([scriptblock]$Invoke, $Value = $global:SI_Data_OneModel)
    if ($null -ne $Value -and "$Value".Trim() -ne '') {
        $m = ConvertTo-SIDataOneModelMode $Value
        return [pscustomobject]@{ Mode = $m; On = ($m -eq 'on'); Source = 'job' }
    }
    if ($null -eq $Invoke) { return [pscustomobject]@{ Mode = 'on'; On = $true; Source = 'the default' } }
    try {
        $rows = @(@(& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT ValueJson FROM cfg.Setting WHERE Name = @N AND Scope = N'solution';" @{ N = $script:SIDataOneModel.Setting } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $v = $null
        if ($rows.Count) {
            $r = $rows[0]
            if ($r -is [System.Collections.IDictionary]) { $v = $r['ValueJson'] } elseif ($r.PSObject.Properties['ValueJson']) { $v = $r.ValueJson }
        }
        if ($v -is [System.DBNull]) { $v = $null }
        $m = ConvertTo-SIDataOneModelMode $v
        return [pscustomobject]@{ Mode = $m; On = ($m -eq 'on'); Source = $(if ($null -eq $v) { 'the default' } else { 'setting' }) }
    } catch {
        return [pscustomobject]@{ Mode = 'on'; On = $true; Source = 'the default (the setting was not readable)' }
    }
}

function Save-SIDataOneModelEffective {
    <# #1485 the switch the data sync runs with (-Mode: Read-SIDataOneModelMode's answer), recorded for the readers in
       cfg.InstallState 'SI_Data_OneModel.Effective' (on | off) -- the readers' sidata.OneModelOn reads it, so ONE value decides
       for every part, the custom file's included. Read back; never throws. Returns the value stored, or '' when not written. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$Mode, [string]$By = 'data sync')
    $v = if ([string]$Mode.Mode -eq 'off') { 'off' } else { 'on' }
    try {
        $sql = @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT CAST(N'' AS nvarchar(8)) AS V; RETURN; END;
BEGIN TRANSACTION;
IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'SI_Data_OneModel.Effective')
    UPDATE cfg.InstallState SET Value = @V, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'SI_Data_OneModel.Effective' AND Value <> @V;
ELSE
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'SI_Data_OneModel.Effective', @V, NULL, LEFT(@By, 256));
COMMIT TRANSACTION;
SELECT CONVERT(nvarchar(8), Value) AS V FROM cfg.InstallState WHERE Name = N'SI_Data_OneModel.Effective';
'@
        $r = @(@(& $Invoke $sql @{ V = $v; By = $By } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $r.Count) { return '' }
        $x = $r[0]; $val = if ($x -is [System.Collections.IDictionary]) { $x['V'] } else { $x.V }
        [string]$val
    } catch { '' }
}

function Get-SIDataOneModelText {
    <# PURE. The switch in a few words for the run's log (-Mode: Read-SIDataOneModelMode's answer). #>
    param($Mode)
    if ($null -eq $Mode) { return 'one model: on (the default)' }
    if ([string]$Mode.Mode -eq 'off') { return ('one model: off ({0}) -- the parts that read it work as in the release before they moved' -f [string]$Mode.Source) }
    ('one model: on ({0})' -f [string]$Mode.Source)
}
