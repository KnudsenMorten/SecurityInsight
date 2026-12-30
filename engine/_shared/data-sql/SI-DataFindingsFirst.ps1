#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE FINDINGS ARE SHOWN BEFORE THE TASKS ARE BUILT (SI_Data_ShowFindingsFirst, on by default).

    In a run of the whole pipeline the web app moves to the run's findings once the findings per CI, their lifecycle and the
    CI findings summary are stored -- not when the data sync step ends. The data sync (engine\pro-data\Invoke-SIDataSync.ps1):
      1. right after the CI findings summary: loads the Risk Analysis Summary, writes the executive views with their score,
         refreshes the statistics of what it rewrote, and writes THE MARK 'findings-ready' (sidata.ViewState: this run and the
         collection);
      2. waits, never longer than Get-SIDataFindingsFirstWaitSeconds, for the pipeline runner to publish the run: the runner
         looks for the mark at each of its polls and calls the same publisher with all its checks
         (Get-SIDataPublishEarlyEligibility -FindingsReady). A publish that is refused is answered in the mark, so nobody waits;
      3. brings the copies the CI and asset pages read up to date, then builds the tasks and everything after them.
    A mark that is never answered costs the wait and nothing else: the step's end and the run's end publish as before.

    THE FINDINGS PER CI (sidata.CiFinding and its copy sidata.CiFindingPub) are switched, not mixed: at the publish the stored
    set is whole and nothing changes it until the next run replaces it. The mark 'cifinding-shown' (the collection it holds)
    lets the web app read the stored set while its copy is being written, and the copy again when it is done. The mark does
    nothing until the published run IS that collection, so writing it early is safe. It is taken away before a replace.

    A RESTART in the same run: every part that ended well has its own mark for (run, collection) and is not done again
    ('sync-part:<part>'); the findings per CI keep their result in cfg.InstallState ('DataSyncFindings'), because the data out
    needs it (the reports this run could not complete -- without them their findings would look gone).

    ONLY a step of a RUNNING run of the whole pipeline. A re-run from a step, one job on its own, jobs on their own schedules
    and a dry run keep the order of before. Off = the order of before everywhere; nothing here is written.
    No right, table or column is added. Nothing here throws: what cannot be read or written leaves the order of before.
#>

Set-StrictMode -Off

function ConvertTo-SIDataFindingsFirstMode {
    <# PURE. A stored value -> 'on' | 'off'. On by default: only off / false / 0 / no switch it off. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return 'on' }
    $v = ("$Value".Trim() -replace '^"|"$', '').Trim().ToLowerInvariant()
    if ($v -in 'off', 'false', '0', 'no', '$false') { return 'off' }
    'on'
}

function Get-SIDataFindingsFirstRows {
    <# The rows of one read as one list, however the seam hands them back. #>
    param($Raw)
    foreach ($x in @($Raw)) { foreach ($y in @($x)) { if ($null -ne $y) { $y } } }
}

function Get-SIDataFindingsFirstField {
    <# PURE. One column of a row (a dictionary or an object); $null for NULL and for a column that is not there. #>
    param($Row, [string]$Name)
    $v = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { $v = $Row[$Name] } }
    elseif ($null -ne $Row -and $Row.PSObject.Properties[$Name]) { $v = $Row.$Name }
    if ($v -is [System.DBNull]) { return $null }
    $v
}

function Read-SIDataFindingsFirstMode {
    <# The one setting: the job's own value ($global:SI_Data_ShowFindingsFirst, the custom file) when set, else the solution
       setting (cfg.Setting through -Invoke, the settings database), else on. A setting that cannot be read is OFF for this
       run: the old order is always right. Returns @{ On; Source }. Never throws. #>
    param([scriptblock]$Invoke, $Value = $global:SI_Data_ShowFindingsFirst)
    if ($null -ne $Value -and "$Value".Trim() -ne '') { return [pscustomobject]@{ On = ((ConvertTo-SIDataFindingsFirstMode $Value) -eq 'on'); Source = 'job' } }
    if (-not $Invoke) { return [pscustomobject]@{ On = $true; Source = 'the default' } }
    try {
        $raw = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT ValueJson FROM cfg.Setting WHERE Name = @N AND Scope = N'solution';" @{ N = 'SI_Data_ShowFindingsFirst' } 'reader'
        $row = Get-SIDataFindingsFirstRows $raw | Select-Object -First 1
        $v = Get-SIDataFindingsFirstField $row 'ValueJson'
        [pscustomobject]@{ On = ((ConvertTo-SIDataFindingsFirstMode $v) -eq 'on'); Source = $(if ($null -eq $v) { 'the default' } else { 'setting' }) }
    } catch { [pscustomobject]@{ On = $false; Source = 'the setting could not be read' } }
}

function Get-SIDataFindingsFirstRunSql {
    <# READS ONLY (the settings database). The run this execution is a step of -- only a RUNNING run of the whole pipeline that
       was not started from a step. No row = none. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowStepRun') IS NULL OR OBJECT_ID(N'cfg.FlowRun') IS NULL
    SELECT CAST(NULL AS nvarchar(64)) AS FlowRunId WHERE 1 = 0;
ELSE
    SELECT TOP (1) r.FlowRunId
    FROM cfg.FlowStepRun AS me
    JOIN cfg.FlowRun AS r ON r.FlowRunId = me.FlowRunId
    WHERE me.Job IN (@Job, N'si-' + @Job, N'caj-si-' + @Job) AND me.Execution = @Execution
      AND r.State = N'Running' AND ISNULL(r.FromStep, N'') = N'' AND (r.Scope IS NULL OR r.Scope = N'pipeline')
    ORDER BY r.StartedUtc DESC;
'@
}

function Get-SIDataFindingsFirstRun {
    <# The FlowRunId of the run this execution is a step of (see the statement), '' = none. Never throws. #>
    param([scriptblock]$Invoke, [string]$Job = 'asset-datasync', [string]$Execution = [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME)
    if (-not $Invoke -or -not "$Execution".Trim()) { return '' }
    try {
        $raw = & $Invoke (Get-SIDataFindingsFirstRunSql) @{ Job = $Job; Execution = $Execution } 'reader'
        [string](Get-SIDataFindingsFirstField (Get-SIDataFindingsFirstRows $raw | Select-Object -First 1) 'FlowRunId')
    } catch { '' }
}

# ---- the marks (sidata.ViewState) ------------------------------------------------------------------------------------

function Set-SIDataFindingsFirstMark {
    <# One row of sidata.ViewState (Name, Value: 64 characters each at most). $true = stored. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Value)
    if ($Name.Length -gt 64 -or $Value.Length -gt 64) { return $false }
    try {
        $sql = @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.ViewState') IS NULL SELECT 0;
ELSE
BEGIN
    UPDATE sidata.ViewState SET Value = @Value, UpdatedAt = SYSUTCDATETIME() WHERE Name = @Name;
    IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (@Name, @Value);
    SELECT 1;
END
'@
        ([string](& $Invoke $sql @{ Name = $Name; Value = $Value } 'scalar')) -eq '1'
    } catch { $false }
}

function Get-SIDataFindingsFirstMark {
    <# The value of one row of sidata.ViewState, '' = none. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Name)
    try { [string](& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NULL SELECT N''; ELSE SELECT ISNULL((SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = @Name), N'');" @{ Name = $Name } 'scalar') } catch { '' }
}

function Clear-SIDataFindingsFirstMark {
    <# Takes one row of sidata.ViewState away; $true = it is not there any more. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Name)
    try { $null = & $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.ViewState') IS NOT NULL DELETE FROM sidata.ViewState WHERE Name = @Name; SELECT 1;" @{ Name = $Name } 'scalar'; $true } catch { $false }
}

function Test-SIDataSyncPartDone {
    <# Did -Part end well already in THIS run for THIS collection? -First: @{ Run; CollectionId } ($null = the old order: never). #>
    param([scriptblock]$Invoke, $First, [Parameter(Mandatory)][string]$Part)
    if (-not $First -or -not [string]$First.Run -or -not [string]$First.CollectionId) { return $false }
    (Get-SIDataFindingsFirstMark -Invoke $Invoke -Name ('sync-part:' + $Part)) -eq ('{0}|{1}' -f $First.Run, $First.CollectionId)
}

function Set-SIDataSyncPartDone {
    <# -Part ended well in this run for this collection. Does nothing in the old order. #>
    param([scriptblock]$Invoke, $First, [Parameter(Mandatory)][string]$Part)
    if (-not $First -or -not [string]$First.Run -or -not [string]$First.CollectionId) { return }
    $null = Set-SIDataFindingsFirstMark -Invoke $Invoke -Name ('sync-part:' + $Part) -Value ('{0}|{1}' -f $First.Run, $First.CollectionId)
}

# ---- the findings per CI of this run -----------------------------------------------------------------------------------

function Get-SIDataFindingsStoredSql {
    <# READS ONLY. The newest complete Detailed collection, and whether sidata.CiFinding holds exactly that collection now
       (no replace open). No row = no collection. #>
    @'
SET NOCOUNT ON;
SELECT TOP (1) c.CollectionId,
       CASE WHEN (SELECT TOP (1) f.CollectionTime FROM sidata.CiFinding AS f ORDER BY f.CollectionTime DESC) = c.CollectionTime
             AND (SELECT TOP (1) f.CollectionTime FROM sidata.CiFinding AS f ORDER BY f.CollectionTime ASC) = c.CollectionTime
             AND NOT EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name = N'cifinding-swap' AND Value LIKE N'open%') THEN 1 ELSE 0 END AS Stored
FROM sidata.Collection AS c
WHERE c.Kind = N'Detailed' AND c.Status = N'Complete' AND c.RetiredAt IS NULL
ORDER BY c.CollectionTime DESC, c.CollectionId DESC;
'@
}

function Get-SIDataFindingsStored {
    <# The CollectionId whose findings per CI are stored whole, '' = not (or not known). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $raw = & $Invoke (Get-SIDataFindingsStoredSql) @{} 'reader'
        $row = Get-SIDataFindingsFirstRows $raw | Select-Object -First 1
        if ([string](Get-SIDataFindingsFirstField $row 'Stored') -ne '1') { return '' }
        [string](Get-SIDataFindingsFirstField $row 'CollectionId')
    } catch { '' }
}

function Save-SIDataFindingsBuilt {
    <# The result of this run's findings per CI, for a restart of the same run (cfg.InstallState 'DataSyncFindings', the settings
       database). Only what the rest of the data sync and the data out need of it. $true = stored. Never throws. #>
    param([scriptblock]$SettingsInvoke, [Parameter(Mandatory)][string]$Run, [Parameter(Mandatory)][string]$CollectionId, [Parameter(Mandatory)]$DataModel)
    if (-not $SettingsInvoke) { return $false }
    try {
        $f = { param($n) if ($DataModel.PSObject.Properties[$n]) { $DataModel.$n } else { $null } }
        $o = [ordered]@{ run = $Run; collectionId = $CollectionId; collectionTime = [string](& $f 'CollectionTime'); findings = [long](& $f 'Findings')
                         runComplete = [bool](& $f 'RunComplete'); frozenReports = [string[]]@(@(& $f 'FrozenReports') | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
        $sql = @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL SELECT 0;
ELSE
BEGIN
    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'data sync' WHERE Name = N'DataSyncFindings';
    IF @@ROWCOUNT = 0 INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'DataSyncFindings', @Value, NULL, N'data sync');
    SELECT 1;
END
'@
        ([string](& $SettingsInvoke $sql @{ Value = (ConvertTo-Json -InputObject $o -Depth 4 -Compress) } 'scalar')) -eq '1'
    } catch { $false }
}

function Read-SIDataFindingsBuilt {
    <# The result this SAME run stored for the collection sidata.CiFinding holds now, in the shape Invoke-SIDataCiSync answers;
       $null = build them (another run, another collection, a replace that is open, or anything that cannot be read). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$SettingsInvoke, [Parameter(Mandatory)][string]$Run)
    if (-not $SettingsInvoke) { return $null }
    try {
        $j = [string](& $SettingsInvoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NULL SELECT N''; ELSE SELECT ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'DataSyncFindings'), N'');" @{} 'scalar')
        # (the run's id is looked for in the text first: ConvertFrom-Json of an unknown text is not needed to say no)
        if (-not $j -or $j.IndexOf($Run, [StringComparison]::Ordinal) -lt 0) { return $null }
        $o = $j | ConvertFrom-Json
        if ([string]$o.run -ne $Run) { return $null }
        # the time as it was written, never as this process would write a date (ConvertFrom-Json makes a date of an ISO text)
        $tm = [regex]::Match($j, '"collectionTime":"((?:[^"\\]|\\.)*)"').Groups[1].Value
        $cid = Get-SIDataFindingsStored -Invoke $Invoke
        if (-not $cid -or $cid -ne [string]$o.collectionId) { return $null }
        [pscustomobject]@{ Findings = [int]$o.findings; DryRun = $false; Status = 'ok'; Issues = @(); FrozenReports = [string[]]@(@($o.frozenReports) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                           RunComplete = [bool]$o.runComplete; CollectionTime = $tm; ChangedSet = $null; CollectionId = $cid; Kept = $true }
    } catch { $null }
}

function Clear-SIDataFindingsShownBeforeReplace {
    <#
        Before the findings per CI are replaced. Normally the copies were written long ago and this only takes the mark
        'cifinding-shown' away. When the copies never caught up, the pages still read the stored set: the mark goes and the web
        app's memory of it (30 s) is waited out, so no page reads the set while it is being replaced -- it reads the copy, as in
        every release before. No mark = nothing is done. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Log = { param($l, $m) })
    try {
        $m = Get-SIDataFindingsFirstMark -Invoke $Invoke -Name 'cifinding-shown'
        if (-not $m) { return }
        $behind = [string](& $Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'sidata.PublishedRun') IS NULL SELECT 0; ELSE SELECT COUNT(*) FROM sidata.PublishedRun WHERE Name = N'current' AND CopiedAt IS NOT NULL AND CopiedAt < PublishedAt AND CONVERT(nvarchar(64), DetailedCollectionId) = @Cid;" @{ Cid = $m } 'scalar')
        $null = Clear-SIDataFindingsFirstMark -Invoke $Invoke -Name 'cifinding-shown'
        if ($behind -eq '1') {
            & $Log 'INFO' 'v3 model    : the copy of the findings per CI was never brought up to date with the run shown -- the CI pages show that copy again while the findings per CI are replaced'
            & $Sleep (Get-SIDataFindingsFirstWebSeconds)
        }
    } catch { }
}

# ---- the publish between the findings and the tasks --------------------------------------------------------------------

function Get-SIDataFindingsFirstWaitSeconds {
    <# How long the data sync waits for the runner's answer to its mark. The runner polls every 30 s and the publish is one short
       transaction; a runner that was replaced is back within its next wake-up. #>
    600
}

function Get-SIDataFindingsFirstWebSeconds {
    <# How long the web app may still read the old set after a mark changed (PublishedCopyExecutor.Ttl, 30 s) and a little more. #>
    40
}

function Wait-SIDataFindingsShown {
    <#
        Writes the mark 'findings-ready' and waits for the runner to publish -Run. Answers @{ Shown; Outcome; Seconds }:
        Outcome 'shown', 'refused' (the publisher said no -- its reason is in the runner's log), 'no-answer' (the time is up)
        or 'no-mark' (it could not be written). -Beat: the step's progress while it waits. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Run, [Parameter(Mandatory)][string]$CollectionId,
          [int]$WaitSeconds = (Get-SIDataFindingsFirstWaitSeconds), [int]$PollSeconds = 10, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Beat, [scriptblock]$Clock)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $el = { if ($Clock) { [double](& $Clock) } else { $sw.Elapsed.TotalSeconds } }
    $out = [pscustomobject]@{ Shown = $false; Outcome = ''; Seconds = 0.0 }
    if (Test-SIDataPublishShowsRun -Invoke $Invoke -FlowRunId $Run) { $out.Shown = $true; $out.Outcome = 'shown'; return $out }
    if (-not (Set-SIDataFindingsFirstMark -Invoke $Invoke -Name 'findings-ready' -Value ('{0}|{1}' -f $Run, $CollectionId))) { $out.Outcome = 'no-mark'; return $out }
    while ($true) {
        if (Test-SIDataPublishShowsRun -Invoke $Invoke -FlowRunId $Run) { $out.Shown = $true; $out.Outcome = 'shown'; break }
        if ((Get-SIDataFindingsFirstMark -Invoke $Invoke -Name 'findings-ready') -eq ('refused|' + $Run)) { $out.Outcome = 'refused'; break }
        if ((& $el) -ge $WaitSeconds) { $out.Outcome = 'no-answer'; break }
        if ($Beat) { try { $null = & $Beat } catch { } }
        & $Sleep $PollSeconds
    }
    # the mark has been answered (or nobody will): it is taken away, so a later restart never leans on an old one
    if (-not $out.Shown) { $null = Clear-SIDataFindingsFirstMark -Invoke $Invoke -Name 'findings-ready' }
    $out.Seconds = & $el
    $out
}

function Invoke-SIDataFindingsReadyPublish {
    <#
        THE RUNNER'S SIDE, asked at every poll while a run goes: publishes the run when its data sync says its findings are ready.
        One cheap test on the run record first (the data sync step runs); then one read of the mark. -Done: the caller's own
        memory (run id -> 'shown' | 'refused'; a refused run is asked once -- a data sync started again is answered at once).
        -Publish: { param($State) } -> Invoke-SIDataPublishRun's answer. Answers 'none' (nothing to
        do), 'wait' (a step before the data sync still runs), 'shown' or 'refused'. A refusal is answered in the mark, and the
        step's end asks again as before. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, $State, $Map, [Parameter(Mandatory)][hashtable]$Done, [Parameter(Mandatory)][scriptblock]$Publish)
    try {
        $run = [string]$State.FlowRunId
        if (-not $run.Trim() -or [string]$Done[$run] -eq 'shown') { return 'none' }
        $ds = @(@($State.Steps) | Where-Object { $_ -and (Get-SIJobFlowKey ([string]$_.Job)) -eq 'asset-datasync' }) | Select-Object -First 1
        if (-not $ds -or [string]$ds.State -ne 'Running') { return 'none' }
        $mark = Get-SIDataFindingsFirstMark -Invoke $Invoke -Name 'findings-ready'
        if (-not $mark.StartsWith($run + '|', [StringComparison]::Ordinal)) { return 'none' }
        if (Test-SIDataPublishShowsRun -Invoke $Invoke -FlowRunId $run) { $Done[$run] = 'shown'; return 'shown' }
        $pub = $null
        if (-not $Done.Contains($run)) {
            $el = Get-SIDataPublishEarlyEligibility -State $State -Map $Map -FindingsReady
            if (-not $el.Eligible -and $el.Later) { return 'wait' }
            $Done[$run] = 'refused'
            if ($el.Eligible) { $pub = & $Publish $State }
        }
        if ($pub -and $pub.Published) { $Done[$run] = 'shown'; return 'shown' }
        $null = Set-SIDataFindingsFirstMark -Invoke $Invoke -Name 'findings-ready' -Value ('refused|' + $run)
        'refused'
    } catch { 'none' }
}

# ---- the proof: what is shown does not change after it is shown ----------------------------------------------------------

function Get-SIDataShownChecksumSql {
    <# READS ONLY. One text for the collection run @Run shows: the number of findings and a checksum over what they say, and the
       same for the findings per CI ('' = the run is not the one shown). One pass over one narrow index each. #>
    @'
SET NOCOUNT ON;
DECLARE @cid int, @n bigint, @c int, @fn bigint, @fc int, @s nvarchar(max);
SELECT @cid = DetailedCollectionId FROM sidata.PublishedRun WHERE Name = N'current' AND FlowRunId = @Run;
IF @cid IS NULL BEGIN SELECT N'' AS V; RETURN; END
SELECT @n = COUNT_BIG(*), @c = ISNULL(CHECKSUM_AGG(CHECKSUM(AssetKey, Cve, Severity, Tier, RiskScore)), 0) FROM sidata.Finding WHERE CollectionId = @cid OPTION (MAXDOP 2);
SET @s = N'SELECT @fn = COUNT_BIG(*), @fc = ISNULL(CHECKSUM_AGG(CHECKSUM(CiId, ' + CASE WHEN COL_LENGTH(N'sidata.CiFinding', N'ContentHash') IS NOT NULL THEN N'ContentHash' ELSE N'FindingKey' END + N')), 0) FROM sidata.CiFinding OPTION (MAXDOP 2);';
EXEC sp_executesql @s, N'@fn bigint OUTPUT, @fc int OUTPUT', @fn = @fn OUTPUT, @fc = @fc OUTPUT;
SELECT CONCAT(@n, N'/', @c, N'/', @fn, N'/', @fc) AS V;
'@
}

function Write-SIDataShownChecksum {
    <#
        THE PROOF, one log line and nothing else. -When 'shown': the checksum right after the run is shown, kept as the mark
        'findings-checksum'. -When 'end': taken again at the run's end and compared with it. Never throws, never fails a run.
        Answers 'kept' | 'same' | 'differs' | '' (nothing to compare or not read).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Run, [Parameter(Mandatory)][ValidateSet('shown', 'end')][string]$When, [scriptblock]$Log = { param($l, $m) })
    try {
        $key = 'findings-checksum'; $of = 'findings-checksum-run'
        $was = if ((Get-SIDataFindingsFirstMark -Invoke $Invoke -Name $of) -eq $Run) { Get-SIDataFindingsFirstMark -Invoke $Invoke -Name $key } else { '' }
        # a restart keeps the first one: it is what was shown
        if ($When -eq 'shown' -and $was) { return 'kept' }
        if ($When -eq 'end' -and -not $was) { return '' }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $now = [string](& $Invoke (Get-SIDataShownChecksumSql) @{ Run = $Run } 'scalar')
        if (-not $now) { return '' }
        $sec = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:N1}', $sw.Elapsed.TotalSeconds)
        if ($When -eq 'shown') {
            $null = Set-SIDataFindingsFirstMark -Invoke $Invoke -Name $key -Value $now
            $null = Set-SIDataFindingsFirstMark -Invoke $Invoke -Name $of -Value $Run
            & $Log 'INFO' ('shown data  : checksum of the findings when they were shown {0} ({1} s)' -f $now, $sec)
            return 'kept'
        }
        if ($now -eq $was) { & $Log 'INFO' ('shown data  : the findings are the same at the end of the run as when they were shown ({0}, {1} s)' -f $now, $sec); return 'same' }
        & $Log 'WARN' ('shown data  : the findings changed after they were shown -- then {0}, now {1} ({2} s); the run is not affected' -f $was, $now, $sec)
        'differs'
    } catch { '' }
}
