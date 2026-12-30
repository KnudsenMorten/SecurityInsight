#Requires -Version 5.1
<#
    SI -- THE OUTCOME OF A RUN: what it published, not only whether it threw.

    A run that could not publish to Log Analytics used to end 'success' with exit code 0 (measured in the 2.2 -> 3.0
    upgrade test: "[DONE] n rows -> 1/2 sink(s) OK [LA=FAIL]", then "Engine completed successfully"). Everything that
    reads run health -- a monitor, the telemetry run report, the vulnerability close-loop -- then took a lost publish
    for a whole one. Absence is not remediation: a run that published less than it collected says so.

    The ExitReason vocabulary is the existing one (Send-SIRunHealthRow, SI-Telemetry):
      success          -- everything the run produced reached every output it was asked to write
      success-partial  -- the run finished, but an output failed or holds less than it should (exit code stays 0, as
                          for a Risk Analysis run that lost query buckets -- the 2.2 contract)
      error            -- nothing reached any output (the run throws, so the exit code is non-zero, as in 2.2)

    THE DATABASE IS AN OUTPUT OF ITS OWN. A collection reports 'SQL' (its records -> the database) next to 'LA' (its
    profile rows -> Log Analytics), and neither waits for the other (stages\Invoke-Output.ps1). The rule above reads
    them like any two outputs:
      LA failed, SQL written   -- success-partial. The records are in the database and their collection is complete, so
                                  the CI build has this run; the run-health record names Log Analytics as not written, and
                                  what reads the profile tables there (Risk Analysis, the data sync, correlation) is on
                                  the previous snapshot -- Risk Analysis says "built on incomplete profile data".
      SQL failed               -- ERROR, whatever else was written (Log Analytics, JSON / Excel files): the records did not
                                  reach the database, so the collection is not complete there. The run throws, the step
                                  fails, and the pipeline runs the source on its last good collection (a dropout) -- in
                                  one process exactly as in a run collected in parts.

    PURE functions except Get-SIRunOutcome, which also reads the ingest notes SI-LogIngest.ps1 records during the run.
    PS 5.1 safe. Shipped in both editions.
#>

function Merge-SIExitReason {
    <# PURE. The worse of two ExitReasons: error / settings-error > throttled (#532) > success-partial > success. A real
       failure next to a throttled one is a real failure. #>
    param([AllowEmptyString()][string]$Current = 'success', [AllowEmptyString()][string]$Next = 'success')
    $rank = @{ '' = 0; 'success' = 0; 'success-partial' = 1; 'throttled' = 2; 'error' = 3; 'settings-error' = 3 }
    $a = if ($rank.ContainsKey([string]$Current)) { $rank[[string]$Current] } else { 3 }
    $b = if ($rank.ContainsKey([string]$Next))    { $rank[[string]$Next] }    else { 3 }
    if ($b -gt $a) { return $Next }
    if ([string]::IsNullOrWhiteSpace($Current)) { return 'success' }
    return $Current
}

# =====================================================================================================================
#  A CAUGHT FAILURE NEVER ENDS GREEN (#639, working rule 4). A step that catches a failure and goes on records it here, as
#    WARNING  the data is still delivered WHOLE elsewhere (the stored set stays the last whole one, the source still holds
#             it, or only a convenience was not done) -- the run ends 'success-partial';
#    FAILED   data is SHORT or MISSING where it should be (an output not written, a set not stored) -- the run ends 'error'.
#  One plain line per issue names what is missing. Nothing downstream closes or resolves anything on a short result.
# =====================================================================================================================
function Add-SIRunIssue {
    <# Adds one caught failure (Level WARNING | FAILED, a plain line naming what is missing) to -Issues. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Issues,
          [Parameter(Mandatory)][ValidateSet('WARNING', 'FAILED')][string]$Level,
          [Parameter(Mandatory)][string]$Text)
    $Issues.Add([pscustomobject]@{ Level = $Level; Text = $Text })
}

function Get-SIRunIssueOutcome {
    <#
        PURE. The run's issues -> @{ ExitReason; Message; Failed; Warnings }: no issue = 'success'; only warnings =
        'success-partial'; any FAILED = 'error'. Message: one 'FAILED: ...' / 'WARNING: ...' part per issue, failures first.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Issues = @())
    $f = @(@($Issues) | Where-Object { $_ -and [string]$_.Level -eq 'FAILED' })
    $w = @(@($Issues) | Where-Object { $_ -and [string]$_.Level -eq 'WARNING' })
    $parts = @(@($f | ForEach-Object { 'FAILED: ' + [string]$_.Text }) + @($w | ForEach-Object { 'WARNING: ' + [string]$_.Text }))
    $exit = 'success'
    if ($f.Count) { $exit = 'error' } elseif ($w.Count) { $exit = 'success-partial' }
    [pscustomobject]@{ ExitReason = $exit; Message = ($parts -join ' | '); Failed = ($f.Count -gt 0); Warnings = $w.Count }
}

function Get-SISinkOutcome {
    <#
        PURE. One output stage's SinkResults (sink -> result text) as an outcome:
          'FAILED:*'            -> the sink failed
          'PARTIAL:*'           -> the sink holds less than the run produced
          'SKIPPED*' (capital)  -> the sink was asked for but could not be written (e.g. no sign-in configured)
          anything else         -> written ('skipped (no records to write)' is a correct, empty publish)
        Every sink failed or skipped and none written -> 'error'; some written -> 'success-partial'.
    #>
    param([AllowNull()]$SinkResults)
    $ok = 0; $bad = New-Object System.Collections.Generic.List[string]; $partial = New-Object System.Collections.Generic.List[string]
    if ($null -eq $SinkResults) { return [pscustomobject]@{ ExitReason = 'success'; Message = '' } }
    $keys = if ($SinkResults -is [System.Collections.IDictionary]) { @($SinkResults.Keys) } else { @($SinkResults.PSObject.Properties | ForEach-Object { $_.Name }) }
    foreach ($k in ($keys | Sort-Object)) {
        $v = if ($SinkResults -is [System.Collections.IDictionary]) { [string]$SinkResults[$k] } else { [string]$SinkResults.$k }
        if ($v -clike 'FAILED*' -or $v -clike 'SKIPPED*') {
            $why = ($v -replace '^(FAILED|SKIPPED)\s*[:\-]*\s*', '').Trim()
            [void]$bad.Add(('{0} was not written ({1})' -f $k, $why))
        } elseif ($v -clike 'PARTIAL*') {
            [void]$partial.Add(('{0}: {1}' -f $k, ($v -replace '^PARTIAL\s*[:\-]*\s*', '').Trim()))
            $ok++
        } else { $ok++ }
    }
    $msgs = @($bad) + @($partial)
    # THE DATABASE WINS (owner 2026-10-12: "Yes, fail the step"). A collection whose records did not reach the database --
    # a batch could not be written, the collection could not be closed, the rows could not be used -- is a FAILED
    # collection, whatever else was written: Log Analytics having the rows, or JSON / Excel files in a container, do not
    # make it a success. The run ends in error, the step fails, and the pipeline runs the source on its last good collection.
    $dbKey = @($keys | Where-Object { [string]$_ -ieq 'SQL' }) | Select-Object -First 1
    if ($dbKey) {
        $dbText = if ($SinkResults -is [System.Collections.IDictionary]) { [string]$SinkResults[$dbKey] } else { [string]$SinkResults.$dbKey }
        if ($dbText -clike 'FAILED*') { return [pscustomobject]@{ ExitReason = 'error'; Message = ($msgs -join ' | '); DatabaseFailed = $true } }
    }
    if ($bad.Count -gt 0 -and $ok -eq 0) { return [pscustomobject]@{ ExitReason = 'error'; Message = ($msgs -join ' | ') } }
    if ($msgs.Count -gt 0)               { return [pscustomobject]@{ ExitReason = 'success-partial'; Message = ($msgs -join ' | ') } }
    [pscustomobject]@{ ExitReason = 'success'; Message = '' }
}

function Get-SIRunOutcome {
    <#
        A profiling run's outcome from its stage results (every stage that reports SinkResults; a stage whose summary
        says INCOMPLETE published nothing on purpose and is a partial run) and from the ingest notes recorded during
        the run (new columns not yet stored, Get-SILogIngestNotes). Returns ExitReason + Message.
    #>
    param([AllowNull()]$StageResults, [AllowNull()][object[]]$IngestNotes)
    $reason = 'success'; $msgs = New-Object System.Collections.Generic.List[string]
    $dbFailed = $false   # the records did not reach the database: the run is an error whatever else was written
    if ($StageResults) {
        $names = if ($StageResults -is [System.Collections.IDictionary]) { @($StageResults.Keys) } else { @($StageResults.PSObject.Properties | ForEach-Object { $_.Name }) }
        foreach ($n in $names) {
            $r = if ($StageResults -is [System.Collections.IDictionary]) { $StageResults[$n] } else { $StageResults.$n }
            if ($null -eq $r) { continue }
            if ($r.PSObject.Properties['SinkResults']) {
                $o = Get-SISinkOutcome -SinkResults $r.SinkResults
                $reason = Merge-SIExitReason $reason $o.ExitReason
                if ($o.Message) { [void]$msgs.Add($o.Message) }
                if ($o.PSObject.Properties['DatabaseFailed'] -and $o.DatabaseFailed) { $dbFailed = $true }
            }
            if ($r.PSObject.Properties['Summary'] -and [string]$r.Summary -clike 'INCOMPLETE*') {
                $reason = Merge-SIExitReason $reason 'success-partial'
                [void]$msgs.Add(('{0}: {1}' -f $n, [string]$r.Summary))
            }
            # evidence one rule could not read (a refused right, a query too big): SAID on the END record, the run stays
            # whole -- held for one rule, the install would stay on old data for as long as the cause stands (review 3.1.124)
            if ($r.PSObject.Properties['NotRead'] -and @($r.NotRead).Count) { [void]$msgs.Add(('not-read: {0}' -f ((@($r.NotRead) -join ' / ') -replace '\s+\|\s+', ' / '))) }
        }
    }
    foreach ($note in @($IngestNotes)) {
        if ($null -eq $note) { continue }
        # COLUMN-LAG (owner 2026-12-07 "ok, this is bad"): a release that adds a column changes the table's rule in the run,
        # and inside Azure's propagation window values of some NON-KEY columns are not stored. Every row arrived and every
        # key column holds its value, so the collection is complete: the run is NOT partial for it (it used to be, and the
        # data sync then held the whole collection -- customers stayed on the previous one). The columns are said on the
        # END record ('column-lag: ...') so a reader knows their values are not known for this run. A KEY column not
        # stored, rows not queryable, or a check that could not run stay 'incomplete' (Get-SILogIngestNoteKind).
        $kp = $note.PSObject.Properties['Kind']
        if ($kp -and [string]$kp.Value -eq 'column-lag') {
            # 'column-lag: <table>_CL [<col>, ...]: <message>' -- Get-SIUpstreamOutcome reads the table + columns back (LagColumns)
            $mp = $note.PSObject.Properties['Missing']
            $miss = @(if ($mp -and @($mp.Value).Count) { @($mp.Value) } else { @($note.Columns) }) | Where-Object { $_ } | ForEach-Object { ([string]$_) -replace '[^A-Za-z0-9_]', '' }
            $tbl = (([string]$note.Table) -replace '_CL$', '') -replace '[^A-Za-z0-9_]', ''
            [void]$msgs.Add(('column-lag: {0}_CL [{1}]: {2}' -f $tbl, (@($miss) -join ', '), ([string]$note.Message -replace '^column-lag:\s*', '' -replace '\s+\|\s+', ' / ')))
            continue
        }
        # said on the END record, the run stays whole (Add-SIRunSaidNote)
        if ($kp -and [string]$kp.Value -eq 'said') { [void]$msgs.Add([string]$note.Message); continue }
        # A RIGHT THAT WAS NEVER GIVEN is said once a week, with its name. The nights between carry a mark only, and end well; Risk
        # Analysis reads the mark (Get-SIUpstreamOutcome): the reports on roles close nothing in those nights either.
        $np = $note.PSObject.Properties['Notice']
        $how, $right = @(if ($np -and [string]$np.Value) { ([string]$np.Value) -split '\|', 2 } else { '', '' })
        if ($how -eq 'quiet' -and $right) {
            [void]$msgs.Add(('entra-roles-known: the right {0} is still missing, as said earlier this week -- the reports on roles close nothing' -f $right))
            continue
        }
        $reason = Merge-SIExitReason $reason 'success-partial'
        [void]$msgs.Add([string]$note.Message + $(if ($right) { ' -- the reason: SecurityInsight does not have the Microsoft Graph right {0}. Give its identity that right to end this; until then it is said once a week' -f $right } else { '' }))
    }
    [pscustomobject]@{ ExitReason = $reason; Message = (@($msgs) -join ' | '); DatabaseFailed = $dbFailed }
}

function Get-SIUpstreamRunHealthKql {
    <#
        How the newest run of each profiling engine within -LookbackHours ended (one row per engine), for Risk Analysis and the
        data sync to check what they are built on. Only END rows: a missing End (a crash) is detected elsewhere.
        A RUN COLLECTED IN PARTS ENDS ONCE PER PART, and the part that ends last knows nothing of the others: the run is as whole
        as its worst part. One part 'success-partial', or one part that failed (and did not end well when it was run again)
        while others wrote their rows -> 'success-partial', with what those parts said (also what they said about roles and about
        columns that were not stored). A part without an END record is not known, so it counts as not whole too, by its number (1 =
        the first, as in the log); how many parts there are is on their START records too, for the night in which no part has an END yet. The step before the parts writes an END of its own (ShardCount 1): it never stands for part 1. Every part failed:
        nothing was published, the newest record stands as it is. Parts of one run may carry a collection time up to a minute apart
        (each takes its own clock), as in Test-SICmdbSqlSnapshotComplete. A run in parts writes one more END when a source is held
        for a drop ('asset-drop-held:'): that one is said too, and never hides what the parts themselves said.
        WHICH RUN: the newest one that wrote something. A later start that did not run, was only tried, failed or was slowed down by
        Microsoft wrote nothing: what the run before it wrote is still what is there. EndedAt is the newest END of any kind.
        ONE PART: its record looks like the one of the step before it (0 of 1), so that step says itself that parts follow and how
        many (part -1, Get-SIRunHealthPart), and then every part has to say how it ended. Without that mark (written by 3.1.131 and
        before) a collection of one part is judged as it was. When the hand-over to the parts failed, no part follows.
    #>
    param([string[]]$Engines = @('endpoint', 'identity', 'azure', 'publicip'), [int]$LookbackHours = 26)
    $list = (@($Engines) | ForEach-Object { '"{0}"' -f ($_ -replace '[^a-z0-9\-]', '') }) -join ', '
    @"
let lines = SI_RunHealth_CL
| where TimeGenerated > ago($($LookbackHours)h)
| where Phase in ("Start", "End") and Engine in ($list)
| extend _run = coalesce(column_ifexists("CollectionTime", datetime(null)), TimeGenerated), _id = tostring(RunId), _why = tostring(ErrorMessage)
| extend _count = tolong(column_ifexists("ShardCount", 1)), _part = tolong(column_ifexists("ShardIndex", 0)), _how = tostring(ExitReason)
| extend _well = _how in ("success", "success-partial"), _drop = _why startswith "asset-drop-held:" and _why !contains " | "
| extend _rank = iff(_drop, TimeGenerated - 30d, TimeGenerated);
let ends = lines | where Phase == "End";
let begun = lines | where Phase == "Start" and isnotempty(_id) | summarize _begun = max(_count) by Engine, _id;
let chosen = ends
| summarize _newest = max(TimeGenerated), arg_max(_rank, _run), _follow = maxif(_count, _part < 0 and _well), _wrote = countif(_well and _part >= 0), _badOne = countif(not(_well) and _part >= 0 and _count <= 1), _badParts = array_length(make_set_if(_part, not(_well) and _count > 1)) by Engine, _id
| join kind=leftouter begun on Engine, _id
| extend _handed = iff(isnull(_follow) or (_follow > 1 and _badOne > 0), long(0), _follow)
| extend _parts = max_of(_handed, iff(coalesce(_begun, long(1)) > 1, _begun, long(0)))
| extend _ok = _wrote > 0 or (_parts == 1 and _badOne == 0) or (_parts > 1 and _badParts < _parts)
| extend _order = iff(_ok, _newest, _newest - 60d)
| summarize arg_max(_order, _run, _id, _parts, _handed, _ok) by Engine
| project Engine, _last = _run, _lastId = _id, _parts, _handed, _ok;
ends
| join kind=inner chosen on Engine
| where _run between ((_last - 60s) .. (_last + 60s)) or (isnotempty(_id) and _id == _lastId)
| where not(_ok) or _how !in ("skipped", "dry-run")
| extend _step = _part < 0 or (_count <= 1 and (_handed != 1 or _drop))
| extend _said = iff(_how != "success" and isempty(_why), "no reason was recorded", _why)
| summarize arg_max(_rank, _how, _why), _partial = countif(_how == "success-partial"), _said = make_set_if(_said, _how == "success-partial" or _said contains "entra-roles-" or _said contains "column-lag" or _said contains "app-permissions-"), _count = max(iff(_part < 0, long(1), _count)), _parts = take_any(_parts), _handed = take_any(_handed) by Engine, _part, _step
| extend _bad = _how !in ("success", "success-partial")
| extend _text = iff(_bad, strcat(iff(_step, "", strcat("part ", tostring(_part + 1), " failed: ")), iff(isempty(_why), "no reason was recorded", _why)), strcat_array(_said, " | "))
| summarize arg_max(_rank, _how, _why), _partial = sum(_partial), _failed = countif(_bad), _good = countif(not(_bad) and _part >= 0), _goodParts = countif(not(_bad) and not(_step)), _texts = make_set_if(_text, isnotempty(_text)), _heard = make_set_if(_part + 1, not(_step)), _count = max(_count), _parts = take_any(_parts), _handed = take_any(_handed) by Engine
| join kind=inner (ends | summarize _ended = max(TimeGenerated) by Engine) on Engine
| extend _count = max_of(_count, _parts)
| extend _inParts = _count > 1 or _handed == 1
| extend _quiet = iff(_inParts, set_difference(range(1, _count, 1), _heard), dynamic([]))
| extend _silent = array_length(_quiet)
| extend _wrote = iff(_inParts, _goodParts, _good) > 0 or _silent > 0
| extend _texts = iff(_silent > 0, array_concat(_texts, pack_array(strcat(iff(_silent == 1, "part ", "parts "), strcat_array(array_slice(_quiet, 0, 19), ", "), iff(_silent > 20, strcat(" and ", tostring(_silent - 20), " more"), ""), " of ", tostring(_count), " did not say how ", iff(_silent == 1, "it", "they"), " ended"))), _texts)
| project Engine, ExitReason = iff(_wrote and (_partial > 0 or _failed > 0 or _silent > 0), "success-partial", _how), ErrorMessage = iff(_wrote and array_length(_texts) > 0, strcat_array(_texts, " | "), _why), EndedAt = _ended, Quiet = strcat_array(_quiet, ",")
"@
}

function Get-SIUpstreamStepSql {
    <# One guarded read of the settings database: the step of the pipeline that collected each source last (the last 26 hours, as the records above). No row: no pipeline collected it. #>
    @'
SET NOCOUNT ON; SET LOCK_TIMEOUT 15000;
IF OBJECT_ID(N'cfg.FlowStepRun') IS NULL SELECT CAST(NULL AS nvarchar(64)) AS Engine, CAST(NULL AS nvarchar(16)) AS State, CAST(NULL AS datetime2(0)) AS StartedUtc WHERE 1 = 0;
ELSE SELECT x.Engine, x.State, x.StartedUtc
     FROM (SELECT e.Engine, s.State, s.StartedUtc, ROW_NUMBER() OVER (PARTITION BY e.Engine ORDER BY s.StartedUtc DESC, s.FlowRunId DESC) AS n
           FROM cfg.FlowStepRun AS s JOIN (VALUES (N'endpoint'), (N'identity'), (N'azure'), (N'publicip')) AS e (Engine) ON s.Job IN (e.Engine, N'caj-si-' + e.Engine)
           WHERE s.StartedUtc > DATEADD(hour, -26, SYSUTCDATETIME())) AS x
     WHERE x.n = 1;
'@
}

function Get-SIUpstreamRuns {
    <#
        THE ONE READ of how the newest collections ended, for Risk Analysis and for the data sync: the rows Get-SIUpstreamOutcome
        judges. -Query: the caller's Log Analytics seam { param($kql) rows }.
        THE LAST LINE OF A PART CAN BE MINUTES LATE, and only that line says whether the part was read whole: the pipeline's step
        is 'Success' for a part that was read partly as well. So:
          a part, or a whole collection the pipeline ran, has no last line  -> asked for again every minute, at most 15 times;
                                                                               still missing = not whole, and said
          the pipeline knows that this step failed                          -> not whole at once, no waiting. A step that failed
                                                                               before anything started read nothing: the records of
                                                                               the night before stand, as before
        Every line there = one question, no waiting. The next night is judged by its own lines: nothing stays held.
        An installation that has recorded no collection for 14 days has nothing to wait for, as before. An error of the first
        question is the caller's; a later one is one lost try.
    #>
    param([Parameter(Mandatory)][scriptblock]$Query)
    $utc = { param($v) if ($v -isnot [datetime]) { $v = [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') }
        if ($v.Kind -eq 'Local') { $v.ToUniversalTime() } else { [datetime]::SpecifyKind($v, 'Utc') } }
    $rows = @(); $said = @{}; $records = $null
    for ($try = 0; ; $try++) {
        try { $r = & $Query (Get-SIUpstreamRunHealthKql); $rows = @($r | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) } catch { if ($try -eq 0) { throw } }
        $steps = @{}
        try {
            if ($global:SI_ProSettingsStore -and $global:SI_ProSettingsStore.Invoke) {
                $r = & $global:SI_ProSettingsStore.Invoke (Get-SIUpstreamStepSql) @{} 'reader'   # assigned first, then unwrapped
                foreach ($s in @($r | ForEach-Object { $_ })) { if ($null -ne $s -and "$($s.Engine)") { $steps["$($s.Engine)"] = @{ State = "$($s.State)"; At = (& $utc $s.StartedUtc) } } }
            }
        } catch { if (-not $said['steps']) { $said['steps'] = $true; Write-Warning ('Which collections the pipeline ran could not be read ({0}): a collection of which no line has arrived yet can not be noticed' -f $_.Exception.Message) } }
        $heard = @{}; foreach ($row in $rows) { $heard["$($row.Engine)"] = if ($row.PSObject.Properties['EndedAt'] -and $row.EndedAt) { & $utc $row.EndedAt } else { [datetime]::MaxValue } }
        # a collection that ended and of which nothing was heard: what is there is of the night before
        $unheard = @($steps.Keys | Where-Object { ($steps[$_].State -eq 'Success' -or $script:SIFlowStepFailures -contains $steps[$_].State) -and (-not $heard.ContainsKey($_) -or $heard[$_] -lt $steps[$_].At) } | Sort-Object)
        if ($unheard.Count -and -not $rows.Count) {
            if ($null -eq $records) { try { $r = & $Query 'SI_RunHealth_CL | where TimeGenerated > ago(14d) | where Phase == "End" and Engine in ("endpoint", "identity", "azure", "publicip") | take 1 | project Engine'; $records = @($r | ForEach-Object { $_ } | Where-Object { $null -ne $_ }).Count -gt 0 } catch { $records = $true } }
            if (-not $records) { $unheard = @() }
        }
        $failed = @($unheard | Where-Object { $steps[$_].State -ne 'Success' })
        if ($failed.Count) {
            $began = @{}
            try { $r = & $Query 'SI_RunHealth_CL | where TimeGenerated > ago(26h) | where Phase == "Start" | summarize BeganAt = max(TimeGenerated) by Engine'
                foreach ($s in @($r | ForEach-Object { $_ })) { if ($null -ne $s -and $s.PSObject.Properties['BeganAt'] -and $s.BeganAt) { $began["$($s.Engine)"] = & $utc $s.BeganAt } } } catch { foreach ($e in $failed) { $began[$e] = [datetime]::MaxValue } }
            $unheard = @($unheard | Where-Object { $failed -notcontains $_ -or ($began.ContainsKey($_) -and $began[$_] -ge $steps[$_].At) })
        }
        $wait = [System.Collections.Generic.List[string]]::new()
        $judged = @(
            foreach ($row in $rows) {
                $e = "$($row.Engine)"
                if ($unheard -contains $e) { continue }
                $quiet = if ($row.PSObject.Properties['Quiet']) { [string]$row.Quiet } else { '' }
                if ($quiet -and -not ($steps[$e] -and $script:SIFlowStepFailures -contains $steps[$e].State)) { $wait.Add(('part {0} of the {1} collection' -f ($quiet -replace ',', ', '), $e)) }
                $row
            }
            foreach ($e in $unheard) {
                if ($steps[$e].State -eq 'Success') { $wait.Add(('the {0} collection' -f $e)) }
                [pscustomobject]@{ Engine = $e; ExitReason = 'success-partial'; ErrorMessage = 'no part of it said how it ended'; EndedAt = $null }
            })
        if ($wait.Count -eq 0 -or $try -ge 15) { return $judged }
        foreach ($w in $wait) { if (-not $said[$w]) { $said[$w] = $true; Write-Host ('[INFO] The last line of {0} is not in Log Analytics yet -- it is asked for again for up to 15 minutes' -f $w) } }
        Start-Sleep -Seconds 60
    }
}

function Get-SIUpstreamOutcome {
    <#
        PURE. Risk Analysis built on a profile whose newest run ended 'success-partial' is itself partial: that run's
        snapshot may lack rows or column values (a post that failed half-way, new columns not stored yet), so a finding
        that is missing tonight is UNKNOWN, not fixed. A profile run that ended 'error' published nothing, so the
        previous, whole snapshot is still the newest -- older, not incomplete -- and does not count here (a run in parts of which
        only some failed did publish: Get-SIUpstreamRunHealthKql says 'success-partial' for it).
        Rows are the result of Get-SIUpstreamRunHealthKql. No rows (no record yet, or it could not be read) changes nothing.
    #>
    param([AllowNull()][object[]]$Rows)
    # COLUMN-LAG (owner 2026-12-07): columns whose values a profile run could not store this time (Azure had not applied a
    # rule change yet) -- not a partial run, but their values are NOT KNOWN for it: Risk Analysis keeps what the reports
    # that read them found and closes nothing of them (Resolve-RAColumnLagUpstream). LagColumns = 'Engine|Table|Column'.
    $lag = @(Get-SIColumnLagColumns -Rows $Rows)
    # a run that is partial ONLY because a source brought far fewer assets than last time is whole for everything else: what that
    # source no longer lists is held for itself (its assets and their findings), for as long as nobody accepts the new number --
    # it must not stop every report, and everything that is sent out, for that long (owner 2026-12-29)
    $bad = @(@($Rows) | Where-Object { $_ -and [string]$_.ExitReason -eq 'success-partial' -and -not (Test-SIDropOnlyPartialMessage -Message $(if ($_.PSObject.Properties['ErrorMessage']) { [string]$_.ErrorMessage } else { '' })) })
    # a run that ended well but carries the mark of a right that is missing: partial for the roles, in every night
    $bad += @(@($Rows) | Where-Object { $_ -and [string]$_.ExitReason -eq 'success' -and [string]$_.Engine -eq 'identity' -and $_.PSObject.Properties['ErrorMessage'] -and [string]$_.ErrorMessage -match '(^|\|\s)entra-roles-known:' })
    # the permissions of many apps were not read in the newest identity run: the reports that need them keep what they had
    $noPermissions = @(foreach ($r in @($Rows)) { if ($r -and [string]$r.Engine -eq 'identity' -and $r.PSObject.Properties['ErrorMessage'] -and [string]$r.ErrorMessage -match '(?:^|\|\s)app-permissions-held: (.+?)(?=\s\|\s|$)') { $Matches[1] } }) -join '; '
    if ($bad.Count -eq 0) { return [pscustomobject]@{ ExitReason = 'success'; Message = ''; RolesOnly = $false; LagColumns = $lag; PermissionsHeld = $noPermissions } }
    $parts = @($bad | Sort-Object { [string]$_.Engine } | ForEach-Object { if ([string]$_.ExitReason -eq 'success') { 'the newest {0} profile run has no right to read all roles' -f [string]$_.Engine } else {
            # which parts failed or said nothing, in our own words only (what a part itself wrote stays on its record)
            $said = @(if ($_.PSObject.Properties['ErrorMessage']) { ([string]$_.ErrorMessage) -split '\s\|\s' | ForEach-Object { if ($_ -match '^part \d+ failed(?=:)|^parts? [\d, ]+(and \d+ more )?of \d+ did not say how (it|they) ended$|^no part of it said how it ended$') { $Matches[0] } } })
            "the newest {0} profile run ended '{1}'{2}" -f [string]$_.Engine, [string]$_.ExitReason, $(if ($said.Count) { ' ({0}: read its log, then start the {1} collection again)' -f ($said -join '; '), [string]$_.Engine } else { '' }) } })
    # #899 RolesOnly: the ONLY reason is that the identity run's Entra role read was not complete (its roles were kept from
    # the stored records) -- Risk Analysis then holds just the reports that read role lists, not the whole run
    $rolesOnly = $true
    foreach ($b in $bad) {
        if ([string]$b.ExitReason -eq 'success') { continue }      # only the mark
        $em = ''; $p = $b.PSObject.Properties['ErrorMessage']; if ($p) { $em = [string]$p.Value }
        if ([string]$b.Engine -ne 'identity' -or -not (Test-SIRolesOnlyPartialMessage -Message $em)) { $rolesOnly = $false; break }
    }
    [pscustomobject]@{
        ExitReason = 'success-partial'
        Message    = ('built on incomplete profile data: {0} -- findings missing from this run are unknown, not resolved' -f ($parts -join ', '))
        RolesOnly  = $rolesOnly
        LagColumns = $lag
        PermissionsHeld = $noPermissions
    }
}

function Get-SIColumnLagColumns {
    <# PURE. From END records (Engine + ErrorMessage), every 'column-lag: <table>_CL [<col>, ...]' part (Get-SIRunOutcome)
       as 'Engine|Table|Column' (Table without _CL), sorted, once each. A record without such a part gives none. #>
    param([AllowNull()][object[]]$Rows)
    $out = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $p = $r.PSObject.Properties['ErrorMessage']; if (-not $p) { continue }
        foreach ($m in [regex]::Matches([string]$p.Value, 'column-lag: ([A-Za-z0-9_]+?)(?:_CL)? \[([^\]]*)\]')) {
            foreach ($c in ($m.Groups[2].Value -split ',')) {
                $c = $c.Trim(); if ($c) { [void]$out.Add(('{0}|{1}|{2}' -f [string]$r.Engine, $m.Groups[1].Value, $c)) }
            }
        }
    }
    [string[]]@($out)
}

# =====================================================================================================================
#  #1235 (owner 2026-11-12, #1226: "trusted = the run finished every step"): THIS RUN'S OWN STEPS. The source runs' newest
#  records cannot say it: a source STEP that failed this run (its container never started -- live at internal 2026-11-13
#  00:47Z) leaves its older success as the newest record. The pipeline's own record of this run (cfg.FlowStepRun) can.
# =====================================================================================================================
$script:SIFlowStepFailures = @('Failed', 'TimedOut', 'Interrupted')   # the pipeline's own failure states (SI-JobFlow.ps1 Failures)

function Get-SIFlowStepOutcomeSql {
    <#
        One guarded read of the settings database: the pipeline run that is running -@Job now (its step Starting / Running,
        the run Running), -@Job's own step (Mine = 1) and every step of the GROUPS BEFORE its own -- what it reads. Not the
        steps of its own group: they run beside it and it does not read them (Risk Analysis Summary runs beside Detailed;
        a failed Summary must never hold Detailed's collection -- review 2026-11-13). The runner starts a step only after
        every step of the groups above it has ended, so each of those is in its end state. A lock wait ends after 15 s (the
        settings store has no command time limit): the caller then says so and falls back. A database without the
        pipeline's tables, or a job that runs outside a pipeline run, answers no rows.
    #>
    @'
SET NOCOUNT ON; SET LOCK_TIMEOUT 15000;
IF OBJECT_ID(N'cfg.FlowRun') IS NULL OR OBJECT_ID(N'cfg.FlowStepRun') IS NULL
BEGIN SELECT CAST(NULL AS nvarchar(64)) AS FlowRunId, CAST(NULL AS int) AS StepOrder, CAST(NULL AS int) AS GroupNo, CAST(NULL AS nvarchar(64)) AS Job, CAST(NULL AS nvarchar(16)) AS State, CAST(NULL AS nvarchar(64)) AS ErrorClass, CAST(NULL AS nvarchar(1000)) AS Error, CAST(0 AS int) AS Mine, CAST(NULL AS nvarchar(16)) AS PrevState, CAST(NULL AS nvarchar(64)) AS PrevRunId WHERE 1 = 0; RETURN; END
DECLARE @fr nvarchar(64), @o int, @g int, @fid nvarchar(32), @st datetime2(0);
SELECT TOP (1) @fr = s.FlowRunId, @o = s.StepOrder, @g = s.GroupNo, @fid = r.FlowId, @st = r.StartedUtc FROM cfg.FlowStepRun AS s JOIN cfg.FlowRun AS r ON r.FlowRunId = s.FlowRunId
WHERE (s.Job = @Job OR s.Job = N'caj-si-' + @Job) AND s.State IN (N'Starting', N'Running') AND r.State = N'Running'
ORDER BY r.StartedUtc DESC, r.FlowRunId DESC;
IF @fr IS NULL
BEGIN SELECT CAST(NULL AS nvarchar(64)) AS FlowRunId, CAST(NULL AS int) AS StepOrder, CAST(NULL AS int) AS GroupNo, CAST(NULL AS nvarchar(64)) AS Job, CAST(NULL AS nvarchar(16)) AS State, CAST(NULL AS nvarchar(64)) AS ErrorClass, CAST(NULL AS nvarchar(1000)) AS Error, CAST(0 AS int) AS Mine, CAST(NULL AS nvarchar(16)) AS PrevState, CAST(NULL AS nvarchar(64)) AS PrevRunId WHERE 1 = 0; RETURN; END
-- a step this run did not run because it is a RE-RUN from a later step ('before-rerun'): its outcome in the newest earlier
-- run of the same pipeline in which that step actually RAN (it started: never a row of a run in which it was skipped,
-- cancelled, switched off or still waiting -- review 2026-11-13) -- the run its stored data comes from (NULL = none found)
SELECT s.FlowRunId, s.StepOrder, s.GroupNo, s.Job, s.State, s.ErrorClass, s.Error, CASE WHEN s.StepOrder = @o THEN 1 ELSE 0 END AS Mine,
       p.PrevState, p.PrevRunId
FROM cfg.FlowStepRun AS s
OUTER APPLY (SELECT TOP (1) ps.State AS PrevState, ps.FlowRunId AS PrevRunId
             FROM cfg.FlowStepRun AS ps JOIN cfg.FlowRun AS pr ON pr.FlowRunId = ps.FlowRunId
             WHERE s.ErrorClass = N'before-rerun' AND ps.Job = s.Job AND pr.FlowId = @fid AND pr.StartedUtc < @st
               AND ISNULL(ps.ErrorClass, N'') <> N'before-rerun' AND ps.StartedUtc IS NOT NULL
             ORDER BY pr.StartedUtc DESC, pr.FlowRunId DESC) AS p
WHERE s.FlowRunId = @fr AND (s.GroupNo < @g OR s.StepOrder = @o) ORDER BY s.StepOrder;
'@
}

function Get-SIFlowStepVerdict {
    <#
        PURE. Did THIS run finish every step it reads (the groups before -Rows' own step, Mine = 1)? From
        Get-SIFlowStepOutcomeSql's rows:
          a step that ended Failed / TimedOut / Interrupted   -> NOT trusted; Why names each such step plainly
          Disabled / Skipped (switched off, or not covered by this run -- framework TRUST-1 point 7: absent by design;
          a step skipped because one it needs failed is covered by that failed step)
                                                              -> not counted
        A RE-RUN from a step (Invardia 2026-11-13: the strict reading): a step this run did not run ('before-rerun') is
        judged by its outcome in the run the re-run continues (PrevState: the newest earlier run of the pipeline in which it
        ran) -- a failure there, or a step that never finished there, is NOT trusted; when that run cannot be found nobody knows
        how it ended, and that is NOT trusted either (owner 2026-12-29: never on not known data).
        @{ Known; Trusted; Why; FlowRunId }. Known $false -- the caller then decides from the source runs' records alone,
        as before -- when: no rows / no own step (a run outside the pipeline, an older database); no earlier step at all
        (a run of one step or one stage).
    #>
    param([AllowNull()][object[]]$Rows)
    $val = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $r[$n] } else { $null } } elseif ($r -and $r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    $unknown = { param($why) [pscustomobject]@{ Known = $false; Trusted = $true; Why = $why; FlowRunId = '' } }
    $rs = @(@($Rows) | Where-Object { $null -ne $_ })
    $mine = @($rs | Where-Object { [int](& $val $_ 'Mine') -eq 1 })
    if ($rs.Count -eq 0 -or $mine.Count -eq 0) { return (& $unknown 'this run''s steps could not be read (not a pipeline run, or no record of it)') }
    $earlier = @($rs | Where-Object { [int](& $val $_ 'Mine') -ne 1 })
    if ($earlier.Count -eq 0) { return (& $unknown 'a run of one step or one stage: the steps it reads are not part of this run') }
    $fine = @('Success', 'Disabled', 'Skipped')
    $failures = @('Failed', 'TimedOut', 'Interrupted')   # the pipeline's own failure states (SI-JobFlow.ps1 Failures)
    # the step in plain words (the reason is shown to the customer): never the job's internal key
    $names = @{ 'ptc' = 'privilege tier catalog'; 'identity' = 'identity collection'; 'endpoint' = 'device collection'; 'azure' = 'Azure collection'
                'publicip' = 'public IP collection'; 'asset-correlation' = 'correlation' }
    $judged = New-Object System.Collections.Generic.List[object]
    $notFound = New-Object System.Collections.Generic.List[string]
    foreach ($r in $earlier) {
        $k = ([string](& $val $r 'Job')) -replace '^caj-si-', ''
        $j = if ($names.ContainsKey($k)) { $names[$k] } else { $k -replace '-', ' ' }
        if ([string](& $val $r 'ErrorClass') -eq 'before-rerun') {
            $ps = [string](& $val $r 'PrevState')
            # a run that cannot be found for ONE step never hides a failure found for another (review 2026-11-13)
            if (-not $ps.Trim()) { $notFound.Add($j); continue }
            if ($fine -notcontains $ps) { $judged.Add(('the {0} step {1} in the run this re-run continues' -f $j, $(switch ($ps) { 'TimedOut' { 'timed out' } 'Interrupted' { 'was interrupted' } 'Failed' { 'failed' } default { 'did not finish' } }))) }
        } elseif ($failures -contains [string](& $val $r 'State')) {
            $judged.Add(('the {0} step of this run {1}' -f $j, $(switch ([string](& $val $r 'State')) { 'TimedOut' { 'timed out' } 'Interrupted' { 'was interrupted' } default { 'failed' } })))
        }
    }
    $fr = [string](& $val $mine[0] 'FlowRunId')
    if ($judged.Count -eq 0 -and $notFound.Count) {
        return [pscustomobject]@{ Known = $true; Trusted = $false; FlowRunId = $fr
                                  Why = ('built on a run that was started again from a later step, and it is not known how the {0} step ended -- the next run that collects everything sets it right' -f ($notFound.ToArray() -join ' step and the ')) }
    }
    if ($judged.Count -eq 0) { return [pscustomobject]@{ Known = $true; Trusted = $true; Why = ''; FlowRunId = $fr } }
    $parts = $judged.ToArray()
    [pscustomobject]@{ Known = $true; Trusted = $false; FlowRunId = $fr
                       Why = ('built on a run that did not finish every step: {0}' -f ($parts -join '; ')) }
}

# =====================================================================================================================
#  #899 A ROLE READ THAT WAS NOT COMPLETE. The identity collection kept every identity's stored roles (IdentityRoleFetcher
#  Resolve-SIEntraRoleReadIncomplete) and says so as ONE note of its own kind: the run ends 'success-partial', and its
#  END record's message is made of this note only -- which Risk Analysis reads as "the role facts are partial" (RolesOnly).
# =====================================================================================================================
function Add-SIEntraRolesPartialNote {
    <# The run's note that the Entra role facts are partial this run -- one note per process; a second reason joins it. #>
    param([Parameter(Mandatory)][string]$Message)
    if (-not ($global:SI_LogIngestNotes -is [System.Collections.Generic.List[object]])) { $global:SI_LogIngestNotes = [System.Collections.Generic.List[object]]::new() }
    $code = 'entra-roles-partial'
    $body = ($Message.Trim() -replace ('^' + $code + ':\s*'), '') -replace '\s+\|\s+', ' / '   # the END record joins notes with ' | '
    foreach ($n in $global:SI_LogIngestNotes) {
        if ($n -and $n.PSObject.Properties['Kind'] -and [string]$n.Kind -eq $code) {
            if (-not ([string]$n.Message).Contains($body)) { $n.Message = [string]$n.Message + ' / ' + $body; $n.Notice = '' }   # something new is said
            return
        }
    }
    [void]$global:SI_LogIngestNotes.Add([pscustomobject]@{ Table = 'entra-roles'; Columns = @(); Message = ($code + ': ' + $body); Kind = $code; Notice = '' })
}

# the parts of an END message that never make a run partial
$script:SIRunSaidOnly = '^(not-read|column-lag|app-permissions-held|app-permissions-shown|shodan-not-asked):'

function Add-SIRunSaidNote {
    <# Something the run must say while it stays whole: one note per -Code (one of $script:SIRunSaidOnly), the newest text. #>
    param([Parameter(Mandatory)][string]$Code, [Parameter(Mandatory)][string]$Message)
    if (-not ($global:SI_LogIngestNotes -is [System.Collections.Generic.List[object]])) { $global:SI_LogIngestNotes = [System.Collections.Generic.List[object]]::new() }
    $text = $Code + ': ' + ($Message -replace '\s+\|\s+', ' / ' -replace '\s+', ' ').Trim()
    foreach ($n in $global:SI_LogIngestNotes) { if ($n -and [string]$n.Kind -eq 'said' -and ([string]$n.Message).StartsWith($Code + ':')) { $n.Message = $text; return } }
    [void]$global:SI_LogIngestNotes.Add([pscustomobject]@{ Table = ''; Columns = @(); Message = $text; Kind = 'said'; Notice = '' })
}

function Set-SIEntraRolesNoteRight {
    <# Why the roles are not whole: a right that was never given (-Notice from Get-SIEntraRoleRightNotice). No note = nothing to say. #>
    param([AllowEmptyString()][string]$Notice)
    foreach ($n in @($global:SI_LogIngestNotes)) { if ($n -and [string]$n.Kind -eq 'entra-roles-partial' -and $n.PSObject.Properties['Notice']) { $n.Notice = $Notice } }
}

function Test-SIRolesOnlyPartialMessage {
    <# PURE. Is a run partial ONLY for its role read: every ' | ' part of its END message an 'entra-roles-partial:' note (parts that
       never make a run partial, 'not-read:', and a source held for a drop, 'asset-drop-held:', do not count)? '' = no. #>
    param([AllowNull()][AllowEmptyString()][string]$Message)
    $parts = @(([string]$Message) -split '\s\|\s' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch $script:SIRunSaidOnly -and $_ -notmatch '^asset-drop-held:' })
    if ($parts.Count -eq 0) { return $false }
    foreach ($p in $parts) { if ($p -notmatch '^entra-roles-(partial|known):') { return $false } }
    $true
}

function Test-SIDropOnlyPartialMessage {
    <# PURE. Is a run partial ONLY because a source is held for bringing far fewer assets (Add-SIRecordDropNote)? Parts that never
       make a run partial ('not-read:', 'column-lag:') do not count; any other part, or no text at all = no. #>
    param([AllowNull()][AllowEmptyString()][string]$Message)
    $parts = @(([string]$Message) -split '\s\|\s' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch $script:SIRunSaidOnly })
    if ($parts.Count -eq 0) { return $false }
    foreach ($p in $parts) { if ($p -notmatch '^asset-drop-held:') { return $false } }
    $true
}
