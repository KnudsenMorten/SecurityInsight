#Requires -Version 5.1
<#
    SecurityInsight -- A SOURCE THAT WENT SILENT HOLDS THE REPORTS THAT READ IT (owner 2026-10-25: "Build the rule for the
    next release" -- a finding must never close because a source went silent; REQUIREMENTS #900).

    Live 2026-10-25 (internal): the Defender table DeviceTvmBrowserExtensions returned 0 rows in one collection although it
    had rows in every run before; Device_BrowserExtensions_Detailed was recorded Complete with ExpectedRows 0 / StoredRows 0,
    so its 3 findings would have closed as "remediated" -- a close on silence, not on a fix. The report-level row-drop
    guard (ra.output.row-drop) would have seen it, but that guard is off by default; and the source state
    (sidata.SourceState) knows collection steps, not the Defender tables a report reads.

    THE RULE (always on: a damage brake, no setting):
      * every source table the reports of the run read (a Defender / Sentinel table at a table position of the report's
        query -- Get-RASourceTables) is counted ONCE per run, ONE `summarize count()` query per route (advanced hunting,
        Log Analytics), timed, with a phase row (cfg.StepPhaseTime);
      * a table that counts 0 now and HAD rows before (its last non-zero count, kept in sidata.RaSourceCount -- or, for a
        table never counted before, a report reading it that had rows at its previous complete run) is SILENT, and stays silent
        until it has rows again (two silent runs in a row hold twice);
      * every report that reads a silent table -- also as a lookup only -- is NOT COMPLETE: it keeps its last complete
        result and nothing of it closes (the per-report freeze: sidata.RaReportStatus NotComplete, scope 'reports',
        Resolve-SIReportScopedComplete). A WARNING every run says which table, its last non-zero count and date, which
        reports are held, and what an Admin can do when the feature was really retired (switch the reports off);
      * the report evidence of a table without a counted row (#958): judged only on the table's first count, or while a
        silence stored on such evidence lasts; and only from a report that has no rows NOW (a report that still has rows
        while the table counts 0 took them from another source -- it is no evidence the table went silent). A table counted
        before that never had a row and is not silent is always empty;
      * a table that was always empty is never silent (a feature the customer does not use); a report that goes to 0
        while its tables still have rows closes as usual (everything fixed);
      * the count of a route cannot be had (it failed, it timed out): the FALLBACK holds a report reading a table of that
        route only when its own source count (ExpectedRows) went from > 0 at its last complete run to 0 now.
    Never a block: it warns and holds those reports only, the run goes on and is partial at worst. Never throws.
    PowerShell 5.1: no ?. / ??, no ternary.
#>

# #902: the one list of hold kinds (data-model/hold-kinds.locked.json) -- the kind a deliberate hold may carry
if (-not (Get-Command -Name Test-SIHoldKind -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-HoldKinds.ps1')) }

# the tables a report reads that a source fills -- exact names (a column such as DeviceKey, or a let such as
# DeviceInfoLatest, is not a table). SI's own *_CL tables are not here: their completeness is the profile runs' and the
# source state's (sidata.SourceState).
$script:RASilentHuntingTables = '(?:DeviceInfo|DeviceNetworkInfo|DeviceLogonEvents|DeviceProcessEvents|DeviceNetworkEvents|DeviceFileEvents|DeviceRegistryEvents|DeviceEvents|DeviceImageLoadEvents|DeviceFileCertificateInfo|DeviceTvm[A-Za-z]+|DeviceBaselineCompliance[A-Za-z]+|IdentityInfo|IdentityLogonEvents|IdentityQueryEvents|IdentityDirectoryEvents|IdentityAccountInfo|ExposureGraphNodes|ExposureGraphEdges|AlertInfo|AlertEvidence|CloudAppEvents|BehaviorInfo|BehaviorEntities|EmailEvents|EmailUrlInfo|EmailAttachmentInfo|EmailPostDeliveryEvents|UrlClickEvents|EntraIdSignInEvents|EntraIdSpnSignInEvents|AADSignInEventsBeta|AADSpnSignInEventsBeta)'
$script:RASilentLogTables = '(?:SigninLogs|AuditLogs|AADNonInteractiveUserSignInLogs|AADServicePrincipalSignInLogs|AADManagedIdentitySignInLogs|AADProvisioningLogs|IntuneAuditLogs|MicrosoftGraphActivityLogs)'

function Get-RASourceTables {
    <# PURE. The source tables -Query reads at a TABLE position (start of a statement, after a pipe, '(', ',', '=', union
       [isfuzzy=...], join [kind=...]), comments and string literals left out: @(@{ Table; Route }) sorted by table, Route
       'hunting' (Defender, advanced hunting) or 'loganalytics' (Sentinel tables). #>
    param([AllowEmptyString()][AllowNull()][string]$Query)
    if ([string]::IsNullOrWhiteSpace($Query)) { return @() }
    $s = [regex]::Replace($Query, '//[^\r\n]*', '')
    $s = [regex]::Replace($s, '@?"(?:[^"\\\r\n]|\\.)*"', '""')
    $s = [regex]::Replace($s, "@?'(?:[^'\\\r\n]|\\.)*'", "''")
    $anchor = '(?m)(?:^|\||\(|,|=|\bunion\b(?:\s+(?:isfuzzy|withsource|kind)\s*=\s*\w+)*|\bjoin\b(?:\s+(?:kind|hint\.\w+)\s*=\s*\w+)*)\s*'
    $out = @{}
    foreach ($m in [regex]::Matches($s, ($anchor + '(' + $script:RASilentHuntingTables + ')\b(?!\s*\()'))) { $out[$m.Groups[1].Value] = 'hunting' }
    foreach ($m in [regex]::Matches($s, ($anchor + '(' + $script:RASilentLogTables + ')\b(?!\s*\()'))) { $out[$m.Groups[1].Value] = 'loganalytics' }
    @($out.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ Table = [string]$_; Route = [string]$out[$_] } })
}

# How many days each report looks back in each source table (report -> table -> days, only the ones under 30), set by
# Get-RASourceTableMap for the count and for the judgement at the end of the same run: a table with rows of three weeks ago is
# empty for a report that looks at eight days.
$script:RASourceDays = @{}

function Get-RATableDays {
    <# PURE. The days -Query looks back in -Table: the ago(<n>d/h/m) of the '| where Timestamp / TimeGenerated > ago(...)' that filters
       the table itself (a part of the same query over another table says nothing about this one). 30 (the most advanced hunting has)
       when it has none, more than 30, or one that is not a plain number or a 'let' of one. Read more than once: the longest. #>
    param([AllowEmptyString()][AllowNull()][string]$Query, [Parameter(Mandatory)][string]$Table)
    $s = [regex]::Replace([string]$Query, '//[^\r\n]*', '')
    $s = [regex]::Replace($s, '@?"(?:[^"\\\r\n]|\\.)*"', '""')
    $s = [regex]::Replace($s, "@?'(?:[^'\\\r\n]|\\.)*'", "''")
    $span = { param($Text)
        $x = ([string]$Text).Trim()
        if ($x -match '^[A-Za-z_]\w*$') { $l = [regex]::Match($s, ('\blet\s+' + $x + '\s*=\s*(\d+\s*[dhm])\s*;')); if ($l.Success) { $x = $l.Groups[1].Value } }
        if ($x -notmatch '^(\d+)\s*([dhm])$') { return 30.0 }
        $v = [double]$Matches[1]; if ($Matches[2] -eq 'h') { $v / 24 } elseif ($Matches[2] -eq 'm') { $v / 1440 } else { $v }
    }
    $longest = 0.0
    foreach ($m in [regex]::Matches($s, ('(?m)(?:^|\||\(|,|=|\bunion\b[^|;(,]*?|\bjoin\b[^|;(,]*?)\s*' + [regex]::Escape($Table) + '\b(?!\s*\()'))) {
        # the operators that follow this table: a filter of its own, or of the union it stands in
        $days = 30.0; $i = $m.Index + $m.Length; $depth = 0; $n = $s.Length
        while ($i -lt $n) {
            $c = $s[$i]
            if ($c -eq ';' -and $depth -le 0) { break }
            if ($c -eq '(') { $depth++; $i++; continue }
            if ($c -eq ')') { if ($depth -gt 0) { $depth-- }; $i++; continue }
            if ($c -ne '|' -or $depth -gt 0) { $i++; continue }
            $op = [regex]::Match($s.Substring($i, [Math]::Min(40, $n - $i)), '^\|\s*([A-Za-z-]+)').Groups[1].Value
            if ($op -notmatch '^(where|extend|project|project-\w+)$') { break }
            # this operator's own text: to the next pipe, the end of the statement or the bracket it stands in
            $from = $i + 1; $d = 0; $i++
            while ($i -lt $n) { $c = $s[$i]; if ($c -eq '(') { $d++ } elseif ($c -eq ')') { if ($d -eq 0) { break }; $d-- } elseif ($d -eq 0 -and ($c -eq '|' -or $c -eq ';')) { break }; $i++ }
            if ($op -ne 'where') { continue }
            foreach ($f in [regex]::Matches($s.Substring($from, $i - $from), '\b(?:Timestamp|TimeGenerated)\s*(?:>=?|between\s*\()\s*ago\s*\(([^()]*)\)')) { $v = & $span $f.Groups[1].Value; if ($v -lt $days) { $days = $v } }
            if ($days -lt 30) { break }
        }
        if ($days -gt $longest) { $longest = $days }
    }
    if ($longest -le 0) { return 30 }
    [int][Math]::Min(30, [Math]::Max(1, [Math]::Ceiling($longest)))
}

function Get-RASourceTableMap {
    <# PURE. The report -> source table map for the reports of the run: -Reports the catalog entries (ReportName,
       ReportQuery), -Names the reports of the run (none = every entry). @{ Reports = @{ report -> [string[]] tables };
       Routes = @{ table -> route } }. A report that reads no source table is not in Reports. #>
    param([AllowEmptyCollection()][object[]]$Reports = @(), [AllowEmptyCollection()][string[]]$Names = @())
    $want = $null
    if (@($Names | Where-Object { $_ }).Count) { $want = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($n in $Names) { if ($n) { [void]$want.Add([string]$n) } } }
    $map = @{}; $routes = @{}; $days = @{}
    foreach ($r in @($Reports)) {
        if ($null -eq $r) { continue }
        $name = ''; $q = ''
        if ($r -is [System.Collections.IDictionary]) { $name = [string]$r['ReportName']; $q = (@($r['ReportQuery']) -join "`n") }
        else { if ($r.PSObject.Properties['ReportName']) { $name = [string]$r.ReportName }; if ($r.PSObject.Properties['ReportQuery']) { $q = (@($r.ReportQuery) -join "`n") } }
        if (-not $name) { continue }
        if ($null -ne $want -and -not $want.Contains($name)) { continue }
        $t = @(Get-RASourceTables -Query $q)
        if (-not $t.Count) { continue }
        $map[$name] = [string[]]@($t | ForEach-Object { $_.Table })
        foreach ($x in $t) { $routes[$x.Table] = $x.Route }
        $own = @{}
        foreach ($x in $t) { $d = Get-RATableDays -Query $q -Table $x.Table; if ($d -lt 30) { $own[$x.Table] = $d } }
        if ($own.Count) { $days[$name] = $own }
    }
    $script:RASourceDays = $days
    [pscustomobject]@{ Reports = $map; Routes = $routes }
}

function Get-RASourceTableDays {
    <# The days each table is counted over: the shortest of the reports that read it (only tables under 30 days, and only tables whose
       rows have a time -- Defender's vulnerability tables and the exposure graph are a list of now). #>
    $out = @{}
    foreach ($rep in @($script:RASourceDays.Keys)) {
        foreach ($t in @($script:RASourceDays[$rep].Keys)) {
            if (-not $t -or $t -match '^(DeviceTvm|DeviceBaselineCompliance|ExposureGraph)') { continue }
            $d = [int]$script:RASourceDays[$rep][$t]
            if (-not $out.ContainsKey($t) -or $d -lt [int]$out[$t]) { $out[$t] = $d }
        }
    }
    $out
}

function Get-RASourceCountKql {
    <# PURE. ONE count query for the tables of one route: each table's rows (a table that does not exist answers nothing,
       isfuzzy -- read as 0). Log Analytics: the 30 days advanced hunting answers by itself. #>
    # -Days: table -> the days its reports look at (Get-RASourceTableDays); such a table answers its rows in those days and its newest row
    # The empty first leg of the Log Analytics counts: a union where no leg is there is an error, not an empty answer.
    param([Parameter(Mandatory)][string[]]$Tables, [ValidateSet('hunting', 'loganalytics')][string]$Route = 'hunting', [hashtable]$Days = @{})
    if (@($Tables | Where-Object { $_ -and $Days.ContainsKey($_) }).Count) {
        $time = if ($Route -eq 'loganalytics') { 'TimeGenerated' } else { "column_ifexists('Timestamp', now())" }
        $parts = @(foreach ($t in @($Tables | Where-Object { $_ } | Sort-Object -Unique)) {
            if ($Days.ContainsKey($t)) { "({0} | where {1} > now(-30d) | summarize SIRows = countif({1} > ago({2}d)), SILast = max({1}) | extend SISourceTable = '{0}')" -f $t, $time, [int]$Days[$t] }
            elseif ($Route -eq 'loganalytics') { "({0} | where TimeGenerated > now(-30d) | summarize SIRows = count() | extend SISourceTable = '{0}')" -f $t }
            else { "({0} | summarize SIRows = count() | extend SISourceTable = '{0}')" -f $t }
        })
        if ($Route -eq 'loganalytics') { $parts = @('(datatable(SIRows:long, SISourceTable:string)[])') + $parts }
        return ("union isfuzzy=true `n  " + ($parts -join ",`n  "))
    }
    $list = (@($Tables | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
    $win = ''
    if ($Route -eq 'loganalytics') { $win = "`n| where TimeGenerated > ago(30d)"; $list = '(datatable(TimeGenerated:datetime)[]), ' + $list }
    ("union withsource=SISourceTable isfuzzy=true {0}{1}`n| summarize SIRows = count() by SISourceTable" -f $list, $win)
}

function Get-RASourceRouteLabel {
    <# PURE. The route as a person reads it. #>
    param([string]$Route)
    if ($Route -eq 'loganalytics') { 'Log Analytics' } else { 'advanced hunting' }
}

function Invoke-RASourceCounts {
    <#
        The run's source counts: ONE query per route (-RunQuery { param($Route, $Kql) rows }, rows with SISourceTable and
        SIRows), each timed (-Phase { param($Name, $Seconds, $Rows) } -- the log line and the phase row). A table the answer
        does not name is 0 (isfuzzy: it does not exist). A route whose query fails is FAILED (its tables are not counted:
        the fallback judges their reports). Never throws.
        @{ Counts = @{ table -> long }; Failed = @{ route -> why }; Seconds = @{ route -> s }; Routes = @{ table -> route };
           Queries = n; At = UTC }
    #>
    param([hashtable]$Routes = @{}, [Parameter(Mandatory)][scriptblock]$RunQuery, [scriptblock]$Phase, [scriptblock]$Log, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [pscustomobject]@{ Counts = @{}; Failed = @{}; Seconds = @{}; Routes = $Routes; Queries = 0; At = $NowUtc.ToUniversalTime(); Last = @{} }
    $tableDays = Get-RASourceTableDays
    foreach ($route in @('hunting', 'loganalytics')) {
        $tables = @(@($Routes.Keys) | Where-Object { [string]$Routes[$_] -eq $route } | Sort-Object)
        if (-not $tables.Count) { continue }
        $out.Queries++
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $rows = @(& $RunQuery $route (Get-RASourceCountKql -Tables $tables -Route $route -Days $tableDays) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            $got = @{}
            foreach ($r in $rows) {
                $t = $null; $n = $null
                if ($r -is [System.Collections.IDictionary]) { $t = $r['SISourceTable']; $n = $r['SIRows'] }
                else { if ($r.PSObject.Properties['SISourceTable']) { $t = $r.SISourceTable }; if ($r.PSObject.Properties['SIRows']) { $n = $r.SIRows } }
                if (-not $t) { continue }
                # a table in another workspace answers as 'workspace(...).T' or '<db>.T' -- the table is the last part
                $tn = (([string]$t) -split '\.')[-1].Trim()
                $v = 0L; if ($null -ne $n -and -not ($n -is [System.DBNull])) { $v = [long]$n }
                $got[$tn] = [long]$got[$tn] + $v
                # the newest row: a table that is empty for a report of eight days may have rows for one of thirty
                $l = $null
                if ($r -is [System.Collections.IDictionary]) { $l = $r['SILast'] } elseif ($r.PSObject.Properties['SILast']) { $l = $r.SILast }
                $l = ConvertTo-RASourceTimeText $l -FromDb; if ($null -ne $l) { $out.Last[$tn] = $l }
            }
            foreach ($t in $tables) { $out.Counts[$t] = $(if ($got.ContainsKey($t)) { [long]$got[$t] } else { 0L }) }
            $sw.Stop(); $out.Seconds[$route] = $sw.Elapsed.TotalSeconds
            if ($Phase) { try { & $Phase ('source count: {0}' -f (Get-RASourceRouteLabel $route)) $sw.Elapsed.TotalSeconds ([long]$tables.Count) } catch { } }
        } catch {
            $sw.Stop(); $out.Seconds[$route] = $sw.Elapsed.TotalSeconds
            $why = ([string]$_.Exception.Message -split "`n")[0]
            if ($why.Length -gt 300) { $why = $why.Substring(0, 300) }
            $out.Failed[$route] = $why
            if ($Phase) { try { & $Phase ('source count: {0} (failed)' -f (Get-RASourceRouteLabel $route)) $sw.Elapsed.TotalSeconds ([long]-1) } catch { } }
            if ($Log) { & $Log 'WARN' ('source count: the {0} tables could not be counted this run ({1}) -- {2} table(s): the reports reading them are held only when their own source count went from rows to none' -f (Get-RASourceRouteLabel $route), $why, $tables.Count) }
        }
    }
    $out
}

# #1742 (live 2026-12-19, an install without Defender vulnerability management data): the reports whose rows come ONLY from
# Defender vulnerability management. When every Defender vulnerability table such a report reads (DeviceTvm*) and DeviceInfo
# counted 0 rows this run, Defender's advanced hunting answers its query with HTTP 500 (not with an empty result): the
# slices were lost as a platform failure and the report was held as 'unreadable-slices' run after run (si-ra-0917). Such a
# report has no data source here -- it finishes as "no data source" and its query is not sent.
$script:RAVulnOnlyReports = @('Device_Missing_CVEs_Detailed', 'Device_Missing_CVEs_Summary')

function Get-RAGraphVulnCountKql {
    <# PURE. The second source of those reports: Defender's Exposure Graph. It has rows in every tenant (identities, cloud
       resources), so its table count says nothing; the reports take from it only a vulnerability ON a device. One row: the
       devices and the vulnerabilities in the graph. One of them 0 = the graph has nothing for these reports. #>
    @'
ExposureGraphNodes
| summarize SIDevices = countif(tostring(coalesce(NodeProperties.rawData.deviceCategory, NodeProperties.raw.deviceCategory, NodeProperties.deviceCategory)) == "Endpoint"),
            SIVulnerabilities = countif(NodeLabel startswith "cve")
'@
}

function Get-RANoVulnSourceWhy {
    <#
        PURE. #1742: why -Report finishes as "no data source" without sending its query, or '' (send it as usual).
          -Map        report -> tables (Get-RASourceTableMap .Reports)
          -Counts     this run's source counts (Invoke-RASourceCounts: Counts, Failed, Routes)
          -GraphVuln  the graph's own count (Get-RAGraphVulnCountKql): the smaller of its devices and its vulnerabilities;
                      -1 = not counted. Needed only when the report reads the graph and the graph has rows.
        Only a report of $script:RAVulnOnlyReports; only when it reads at least one DeviceTvm* table and EVERY DeviceTvm*
        table and DeviceInfo it reads was COUNTED this run (its route did not fail) with 0 rows, and the graph has nothing
        for it. Anything not known = '' (3.1.122: a table it needs that has rows is never passed over -- the query is sent,
        and an error it gets stays the report's error).
        That empty tables are why advanced hunting answers HTTP 500 is the LIKELY cause, not proven.
        A table that had rows before and counts 0 now is still judged silent at the end of the run (Invoke-RASilentSourceCheck)
        and holds the report there -- this only keeps a query that cannot answer from being sent.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Report, [hashtable]$Map = @{}, $Counts, [long]$GraphVuln = -1)
    if (-not $Report -or $script:RAVulnOnlyReports -notcontains $Report) { return '' }
    if ($null -eq $Counts -or $null -eq $Map -or -not $Map.ContainsKey($Report)) { return '' }
    $vuln = @(@($Map[$Report]) | Where-Object { [string]$_ -match '^DeviceTvm' -or [string]$_ -eq 'DeviceInfo' } | Sort-Object -Unique)
    if (-not @($vuln | Where-Object { [string]$_ -match '^DeviceTvm' }).Count) { return '' }
    $cnt = $Counts.Counts; $failed = $Counts.Failed; $routes = $Counts.Routes
    if ($null -eq $cnt) { return '' }
    foreach ($t in $vuln) {
        if ($null -ne $failed -and $null -ne $routes -and $failed.ContainsKey([string]$routes[$t])) { return '' }
        if (-not $cnt.ContainsKey($t)) { return '' }
        if ([long]$cnt[$t] -ne 0) { return '' }
    }
    if (@($Map[$Report]) -contains 'ExposureGraphNodes') {
        if ($null -ne $failed -and $null -ne $routes -and $failed.ContainsKey([string]$routes['ExposureGraphNodes'])) { return '' }
        if (-not $cnt.ContainsKey('ExposureGraphNodes')) { return '' }
        if ([long]$cnt['ExposureGraphNodes'] -ne 0 -and $GraphVuln -ne 0) { return '' }
    }
    ('no data source yet: Defender vulnerability management has no data in this tenant -- {0} have no rows this run, so the query was not sent; it is looked at again at every run' -f ($vuln -join ', '))
}

# The reports whose rows come ONLY from Entra's sign-in logs in Log Analytics (SigninLogs, AADNonInteractiveUserSignInLogs), and
# the days they look back. Those logs are there only when the customer sends them (Entra's diagnostic settings). Without that
# Log Analytics knows the names and answers "no rows" without an error (seen live 2026-12-29), so an empty answer says nothing.
$script:RASignInOnlyReports = @('Identity_ServiceAccount_InteractiveSignIn_Detailed', 'Identity_ServiceAccount_InteractiveSignIn_Summary',
                                'Identity_ServiceAccount_SignIn_NonTrustedLocation_Detailed', 'Identity_ServiceAccount_SignIn_NonTrustedLocation_Summary')
$script:RASignInReportDays = 90
$script:RALogAdvice = 'to send them: Microsoft Entra admin center, Monitoring & health, Diagnostic settings, choose the logs and the Log Analytics workspace of Microsoft Sentinel'

function Get-RAEmptyLogs {
    <# PURE. The Log Analytics tables of -Tables when EVERY one of them was counted this run and has no row; nothing otherwise
       (one has rows, one was not counted, or the count of the route failed). #>
    param([AllowEmptyCollection()][AllowNull()][string[]]$Tables = @(), $Counts)
    if ($null -eq $Counts -or $null -eq $Counts.Counts -or $null -eq $Counts.Routes) { return }
    if ($null -ne $Counts.Failed -and $Counts.Failed.ContainsKey('loganalytics')) { return }
    $mine = @(@($Tables) | Where-Object { $_ -and [string]$Counts.Routes[$_] -eq 'loganalytics' } | Sort-Object -Unique)
    foreach ($t in $mine) { if (-not $Counts.Counts.ContainsKey($t) -or [long]$Counts.Counts[$t] -ne 0) { return } }
    $mine
}

function Get-RALogPeriodKql {
    <# PURE. The rows of ANY account in each sign-in log, over all the days those reports look back. The run's own count looks at 30. #>
    param([Parameter(Mandatory)][string[]]$Tables)
    "union isfuzzy=true `n  " + ((@('(datatable(SIRows:long, SISourceTable:string)[])') + @($Tables | Sort-Object -Unique | ForEach-Object {
        "({0} | where TimeGenerated > ago({1}d) | summarize SIRows = count() | extend SISourceTable = '{0}')" -f $_, $script:RASignInReportDays })) -join ",`n  ")
}

function Get-RAMissingLogLines {
    <# PURE. One line per Log Analytics table without a row this run: which reports go on without it, and how to send it. #>
    param([hashtable]$Map = @{}, $Counts)
    if ($null -eq $Counts -or $null -eq $Counts.Counts -or $null -eq $Counts.Routes) { return }
    foreach ($t in @($Counts.Counts.Keys | Where-Object { [string]$Counts.Routes[$_] -eq 'loganalytics' -and [long]$Counts.Counts[$_] -eq 0 } | Sort-Object)) {
        $reps = @($Map.Keys | Where-Object { @($Map[$_]) -contains $t } | Sort-Object)
        if ($reps.Count) { '{0} has no rows in Log Analytics: what only that log shows is not in {1} ({2})' -f $t, ($reps -join ', '), $script:RALogAdvice }
    }
}

function Get-RANoLogHolds {
    <#
        PURE. The findings of a report of $script:RASignInOnlyReports when none of its logs has EVER had a counted row: it finds nothing
        and had findings before, so nothing of it may close. Held like a silent source, but STEADY: a log the customer does not send
        is no fault, so the hold never becomes "too long". It ends when a log has rows, or an Admin accepts the logs as empty.
        A log that had rows before is a silent source (Get-RASilentSourceHolds, -Holds), never this.
    #>
    param([hashtable]$Map = @{}, $Counts, [hashtable]$Status = @{}, [hashtable]$Accepted = @{}, [AllowEmptyCollection()][object[]]$Holds = @())
    $val = { param($r, $n) if ($null -eq $r) { $null } elseif ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    if ($null -eq $Accepted) { $Accepted = @{} }
    $held = @($Holds | Where-Object { $_ } | ForEach-Object { [string]$_.Report })
    foreach ($rep in @($Map.Keys | Where-Object { $script:RASignInOnlyReports -contains $_ -and $held -notcontains $_ } | Sort-Object)) {
        $logs = @(Get-RAEmptyLogs -Tables @($Map[$rep]) -Counts $Counts)
        $open = @($logs | Where-Object { @($Accepted[$rep] | ForEach-Object { [string]$_ }) -notcontains $_ })
        if (-not $open.Count) { continue }
        $now = & $val $Status[$rep] 'NowRows'; $bef = & $val $Status[$rep] 'BeforeRows'
        if ($null -eq $now -or $now -is [System.DBNull] -or [long]$now -ne 0 -or $null -eq $bef -or $bef -is [System.DBNull] -or [long]$bef -le 0) { continue }
        [pscustomobject]@{ Report = [string]$rep; Tables = [string[]]$open; Fallback = $false; Steady = $true
            Why = ('no data source: {0} had no rows in this or any earlier run, so nobody looked at a sign-in -- the report kept its last result, nothing of it closed ({1}, or accept the log as empty)' -f ($open -join ', '), $script:RALogAdvice) }
    }
}

function Resolve-RANoDataSourceReports {
    <#
        3.1.122: the reports of this run that have NO DATA SOURCE YET -- @{ report -> why }, decided ONCE, by the job that
        counted the source tables, before any report runs. A queue worker has no counts of its own: until 3.1.121 it sent the
        query all the same and got HTTP 500, run after run. The answer travels to the workers in the run's manifest.
          -CountGraph    { rows of Get-RAGraphVulnCountKql }: asked at most once, only when a report's own tables are all empty
          -CountLogs     { param($Kql) rows of Get-RALogPeriodKql }: asked at most once, only when a report of
                         $script:RASignInOnlyReports finds every log it reads empty. One row of ANY account in the period = the log
                         comes in, and a report without rows is a true zero; no row at all = no data source.
          -ReadLastGood  { param($Names) report -> @{ Rows } }: the last complete result (Read-RAStreamLastGood)
        Only a report WITHOUT findings at its last complete result (or without one) is in the answer: absence is not
        remediation, one that had findings is sent and held as before. A count or a read that fails puts nothing in it.
        Never throws.
    #>
    param([AllowEmptyCollection()][string[]]$Names = @(), $Map, $Counts, [scriptblock]$CountGraph, [scriptblock]$ReadLastGood, [scriptblock]$Log, [scriptblock]$CountLogs)
    $out = @{}
    try {
        if ($null -eq $Map -or $null -eq $Counts -or $null -eq $ReadLastGood) { return $out }
        if ($Log) { foreach ($line in @(Get-RAMissingLogLines -Map $Map -Counts $Counts)) { & $Log 'INFO' $line } }
        $cand = @(@($Names) | Where-Object { $_ -and (Get-RANoVulnSourceWhy -Report $_ -Map $Map -Counts $Counts -GraphVuln 0) } | Select-Object -Unique)
        $logsOf = @{}
        if ($CountLogs) {
            foreach ($n in @(@($Names) | Where-Object { $_ -and $script:RASignInOnlyReports -contains $_ -and $Map.ContainsKey($_) } | Select-Object -Unique)) {
                $e = @(Get-RAEmptyLogs -Tables @($Map[$n]) -Counts $Counts); if ($e.Count) { $logsOf[[string]$n] = $e }
            }
        }
        if (-not $cand.Count -and -not $logsOf.Count) { return $out }
        $why = @{}
        if ($logsOf.Count) {
            try {
                $filled = @(& $CountLogs (Get-RALogPeriodKql -Tables @($logsOf.Values | ForEach-Object { $_ })) | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and [long]$_.SIRows -gt 0 } | ForEach-Object { [string]$_.SISourceTable })
                foreach ($n in @($logsOf.Keys)) {
                    if (@($logsOf[$n] | Where-Object { $filled -contains $_ }).Count) { continue }
                    $why[$n] = 'no data source yet: {0} has no sign-in of anybody in the last {1} days, so it does not come in ({2}); it is looked at again at every run' -f ($logsOf[$n] -join ', '), $script:RASignInReportDays, $script:RALogAdvice
                }
            } catch { if ($Log) { & $Log 'WARN' ('source count: the sign-in logs could not be counted over {0} days ({1}) -- the reports are sent as usual' -f $script:RASignInReportDays, $_.Exception.Message) } }
        }
        $graph = -1L
        if ($cand.Count -and $CountGraph -and $Counts.Counts.ContainsKey('ExposureGraphNodes') -and [long]$Counts.Counts['ExposureGraphNodes'] -ne 0) {
            try {
                $row = @(& $CountGraph | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                if ($row.Count -eq 1) {
                    $d = -1L; $v = -1L
                    if ([long]::TryParse([string]$row[0].SIDevices, [ref]$d) -and [long]::TryParse([string]$row[0].SIVulnerabilities, [ref]$v)) { $graph = [Math]::Min($d, $v) }
                }
            } catch { if ($Log) { & $Log 'WARN' ('source count: the vulnerabilities in the Exposure Graph could not be counted ({0}) -- the reports are sent as usual' -f $_.Exception.Message) } }
        }
        foreach ($n in $cand) { $w = [string](Get-RANoVulnSourceWhy -Report $n -Map $Map -Counts $Counts -GraphVuln $graph); if ($w) { $why[$n] = $w } }
        if (-not $why.Count) { return $out }
        $last = & $ReadLastGood ([string[]]@($why.Keys))
        if ($null -eq $last) { $last = @{} }
        foreach ($n in @($why.Keys | Sort-Object)) {
            if ($last.Contains($n)) {
                $rows = 0L
                if (-not [long]::TryParse(([string]$last[$n].Rows).Trim(), [ref]$rows) -or $rows -ne 0) {
                    if ($Log) { & $Log 'INFO' ("report '{0}': its source tables have no rows this run, and it had findings before (or that is not known) -- it is sent as usual, nothing of it is closed for this" -f $n) }
                    continue
                }
            }
            $out[$n] = $why[$n]
        }
    } catch {
        if ($Log) { & $Log 'WARN' ('source count: whether a report has no data source yet could not be decided this run ({0}) -- every report is sent as usual' -f $_.Exception.Message) }
        return @{}
    }
    $out
}

function Format-RASourceCountLine {
    <# PURE. The run's one line about the counts: queries, tables, seconds per route, the silent tables. #>
    param($Counts)
    if ($null -eq $Counts) { return 'source count: not run' }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($route in @('hunting', 'loganalytics')) {
        $n = @(@($Counts.Routes.Keys) | Where-Object { [string]$Counts.Routes[$_] -eq $route }).Count
        if (-not $n) { continue }
        $s = 0.0; if ($Counts.Seconds.ContainsKey($route)) { $s = [double]$Counts.Seconds[$route] }
        $st = if ($Counts.Failed.ContainsKey($route)) { 'FAILED' } else { 'counted' }
        $parts.Add(('{0}: {1} table(s) {2} in {3} s' -f (Get-RASourceRouteLabel $route), $n, $st, $s.ToString('0.0', $inv)))
    }
    $zero = @(@($Counts.Counts.Keys) | Where-Object { [long]$Counts.Counts[$_] -eq 0 } | Sort-Object)
    $z = ''; if ($zero.Count) { $z = (' -- no rows now: {0}' -f ($zero -join ', ')) }
    ('source count: {0} source table(s) in {1} quer(ies) ({2}){3}' -f @($Counts.Routes.Keys).Count, [int]$Counts.Queries, ($parts -join '; '), $z)
}

function Get-RASourceCountSql {
    <# The T-SQL of the source counts (one place; the real-SQL test runs it against sql\si-data-schema.sql). Every value
       is text (the seam's rule). 'Read': the stored state of the tables named (@tables, JSON). 'Write': this run's state of
       each table counted (@states, JSON) in ONE statement. 'Reports': per report named (@names, JSON) its source count now
       (this collection, @t / @g) and at its newest earlier COMPLETE run of the same grain (its previous complete run), or a
       newer one that found rows and could not be counted (Unverified).
       A database without sidata.RaSourceCount answers nothing and changes nothing. #>
    param([Parameter(Mandatory)][ValidateSet('Read', 'Write', 'Reports')][string]$Name)
    switch ($Name) {
        'Read' { @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.RaSourceCount') IS NULL
BEGIN
    SELECT CAST(NULL AS NVARCHAR(128)) AS SourceTable, CAST(NULL AS BIGINT) AS LastRows, CAST(NULL AS DATETIME2(3)) AS LastCountedAt, CAST(NULL AS BIGINT) AS LastNonZeroRows,
           CAST(NULL AS DATETIME2(3)) AS LastNonZeroAt, CAST(NULL AS DATETIME2(3)) AS SilentSince, CAST(NULL AS NVARCHAR(400)) AS SilentNote WHERE 1 = 0;
    RETURN;
END
SELECT s.SourceTable, s.LastRows, s.LastCountedAt, s.LastNonZeroRows, s.LastNonZeroAt, s.SilentSince, s.SilentNote
FROM sidata.RaSourceCount s WHERE s.SourceTable IN (SELECT [value] FROM OPENJSON(@tables));
'@ }
        'Write' { @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.RaSourceCount') IS NULL BEGIN SELECT 0 AS Written; RETURN; END
MERGE sidata.RaSourceCount AS t
USING (SELECT j.SourceTable, TRY_CONVERT(BIGINT, j.LastRows) AS LastRows, TRY_CONVERT(DATETIME2(3), NULLIF(j.LastCountedAt, N''), 127) AS LastCountedAt,
              TRY_CONVERT(BIGINT, NULLIF(j.LastNonZeroRows, N'')) AS LastNonZeroRows, TRY_CONVERT(DATETIME2(3), NULLIF(j.LastNonZeroAt, N''), 127) AS LastNonZeroAt,
              TRY_CONVERT(DATETIME2(3), NULLIF(j.SilentSince, N''), 127) AS SilentSince, NULLIF(j.SilentNote, N'') AS SilentNote
       FROM OPENJSON(@states) WITH (SourceTable NVARCHAR(128) '$.T', LastRows NVARCHAR(30) '$.R', LastCountedAt NVARCHAR(40) '$.At', LastNonZeroRows NVARCHAR(30) '$.NzR',
                                    LastNonZeroAt NVARCHAR(40) '$.NzAt', SilentSince NVARCHAR(40) '$.Ss', SilentNote NVARCHAR(400) '$.Sn') j
       WHERE NULLIF(j.SourceTable, N'') IS NOT NULL) AS s ON t.SourceTable = s.SourceTable
WHEN MATCHED THEN UPDATE SET LastRows = s.LastRows, LastCountedAt = s.LastCountedAt, LastNonZeroRows = s.LastNonZeroRows, LastNonZeroAt = s.LastNonZeroAt,
     SilentSince = s.SilentSince, SilentNote = s.SilentNote, UpdatedAt = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (SourceTable, LastRows, LastCountedAt, LastNonZeroRows, LastNonZeroAt, SilentSince, SilentNote)
     VALUES (s.SourceTable, s.LastRows, s.LastCountedAt, s.LastNonZeroRows, s.LastNonZeroAt, s.SilentSince, s.SilentNote);
SELECT @@ROWCOUNT AS Written;
'@ }
        'Reports' { @'
SET NOCOUNT ON;
DECLARE @tt DATETIME2(3) = CONVERT(DATETIME2(3), @t, 126);
IF OBJECT_ID('sidata.RaReportStatus') IS NULL
BEGIN
    SELECT CAST(NULL AS NVARCHAR(256)) AS ReportName, CAST(NULL AS BIGINT) AS NowRows, CAST(NULL AS BIGINT) AS BeforeRows, CAST(NULL AS DATETIME2(3)) AS BeforeAt WHERE 1 = 0;
    RETURN;
END
SELECT n.[value] AS ReportName,
       (SELECT TOP (1) COALESCE(s.ExpectedRows, s.RetrievedRows) FROM sidata.RaReportStatus s
        WHERE s.CollectionTime = @tt AND s.Grain = @g AND s.ReportName = n.[value]) AS NowRows,
       b.R AS BeforeRows, b.T AS BeforeAt
FROM OPENJSON(@names) n
OUTER APPLY (SELECT TOP (1) COALESCE(s.ExpectedRows, s.RetrievedRows) AS R, s.CollectionTime AS T FROM sidata.RaReportStatus s
             WHERE s.Grain = @g AND s.ReportName = n.[value] AND (s.State = N'Complete' OR (s.State = N'Unverified' AND s.RetrievedRows > 0)) AND s.CollectionTime < @tt
             ORDER BY s.CollectionTime DESC) b;
'@ }
    }
}

function ConvertTo-RASourceTimeText {
    <# PURE. A time as the ISO text the statements take ('' for none); a database value back as UTC [datetime] or $null. #>
    param($Value, [switch]$FromDb)
    if ($null -eq $Value -or $Value -is [System.DBNull] -or "$Value" -eq '') { if ($FromDb) { return $null } else { return '' } }
    if ($FromDb) {
        if ($Value -is [datetime]) { return [datetime]::SpecifyKind([datetime]$Value, 'Utc') }
        try { return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { return $null }
    }
    ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
}

function Format-RASourceWhen {
    <# PURE. "2026-10-25 06:22 UTC". #>
    param($Utc)
    if ($null -eq $Utc) { return 'an earlier run' }
    ([datetime]$Utc).ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC'
}

function Resolve-RASilentSources {
    <#
        PURE. Each counted table's state after this run, and whether it is SILENT. -Counts @{ table -> long } (only the
        tables counted this run), -Prior @{ table -> stored row (Read) }, -Evidence @{ table -> @{ Report; Rows; At } } (a
        report reading it that had rows at its previous complete run -- used ONLY for a table with no counted non-zero value).
          rows now               -> not silent; its last non-zero count is now; a silence ends (Back)
          0, had rows before     -> SILENT (its last non-zero count and date said), until it has rows again
          0, no counted row ever, a report reading it had rows at its previous complete run -> SILENT (that report's rows
                                    said) -- judged again EVERY run while such a silence is stored (coordinator 2026-10-26);
                                    which tables get -Evidence, and from which reports, is Invoke-RASilentSourceCheck's (#958)
          0, otherwise           -> not silent (it never had rows: a feature not in use); a stored silence ends (Back)
        @{ table -> @{ Table; Silent; Back; Note; Rows; State = @{ T; R; At; NzR; NzAt; Ss; Sn } } }
    #>
    param([hashtable]$Counts = @{}, [hashtable]$Prior = @{}, [hashtable]$Evidence = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime()
    $val = { param($r, $n) if ($null -eq $r) { $null } elseif ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    $out = @{}
    foreach ($t in @($Counts.Keys | Sort-Object)) {
        $c = [long]$Counts[$t]
        $p = $Prior[$t]
        $nzR = & $val $p 'LastNonZeroRows'; if ($nzR -is [System.DBNull]) { $nzR = $null }
        $nzAt = ConvertTo-RASourceTimeText (& $val $p 'LastNonZeroAt') -FromDb
        $ss = ConvertTo-RASourceTimeText (& $val $p 'SilentSince') -FromDb
        $sn = & $val $p 'SilentNote'; if ($sn -is [System.DBNull]) { $sn = $null }
        $silent = $false; $back = $false; $note = ''; $released = $false
        if ($c -gt 0) {
            $back = ($null -ne $ss)
            $nzR = $c; $nzAt = $now; $ss = $null; $sn = $null
        } elseif ($null -ne $nzAt -and $null -ne $nzR -and [long]$nzR -gt 0) {
            $silent = $true
            $note = ('it had {0} row(s) on {1}' -f [long]$nzR, (Format-RASourceWhen $nzAt))
            if ($null -eq $ss) { $ss = $now }
            $sn = $note
        } elseif ($Evidence.ContainsKey($t) -and $null -ne $Evidence[$t]) {
            # no counted non-zero value ever (a first count, or a silence stored without one): judged EVERY run by the
            # reports -- one of them had rows at its previous complete run (a held run is NotComplete, so it keeps pointing
            # at the run that had them)
            $e = $Evidence[$t]
            $silent = $true
            $note = ('report {0} had {1} row(s) at its previous run ({2})' -f [string]$e.Report, [long]$e.Rows, (Format-RASourceWhen $e.At))
            if ($null -eq $ss) { $ss = $now }
            $sn = $note
        } else {
            # never had a counted row and no report had rows at its previous run: not silent -- a silence stored without
            # one (the first-count rule before 2026-10-26) is released here
            $back = ($null -ne $ss); $released = $back
            $ss = $null; $sn = $null
        }
        # Released: a stored silence ended WITHOUT rows (no evidence holds it any more) -- said as such, never as "rows again"
        $out[$t] = [pscustomobject]@{ Table = $t; Silent = $silent; Back = $back; Released = $released; Note = $note; Rows = $c
            State = [ordered]@{ T = $t; R = [string]$c; At = (ConvertTo-RASourceTimeText $now); NzR = $(if ($null -ne $nzR) { [string][long]$nzR } else { '' })
                                NzAt = (ConvertTo-RASourceTimeText $nzAt); Ss = (ConvertTo-RASourceTimeText $ss); Sn = $(if ($sn) { [string]$sn } else { '' }) } }
    }
    $out
}

function Get-RASilentSourceHolds {
    <#
        PURE. The reports to hold this run: @(@{ Report; Why; Tables; Fallback }) in report order.
          -Map      report -> tables (Get-RASourceTableMap .Reports)
          -Tables   table -> resolved state (Resolve-RASilentSources)
          -Unknown  the tables whose route could not be counted this run (table -> why)
          -Status   report -> @{ NowRows; BeforeRows; BeforeAt } (Get-RASourceCountSql 'Reports')
          -Accepted report -> the tables an Admin accepted as empty for good for THAT report (#902 (5), cfg.RaSourceAccept)
        A report reading a SILENT table is held -- unless EVERY silent table it reads is accepted for it (then it runs as
        usual: empty and complete). A report that reads no silent table but a table that could not be counted is held only
        when its source count went from > 0 at its last complete run to 0 now (the fallback; an acceptance never covers it).
    #>
    param([hashtable]$Map = @{}, [hashtable]$Tables = @{}, [hashtable]$Unknown = @{}, [hashtable]$Status = @{}, [hashtable]$Accepted = @{},
          [hashtable]$Last = @{}, [datetime]$NowUtc = [datetime]::UtcNow)   # -Last: table -> its newest row, when it is empty only in the days a report looks at
    if ($null -eq $Accepted) { $Accepted = @{} }
    $val = { param($r, $n) if ($null -eq $r) { $null } elseif ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    foreach ($rep in @($Map.Keys | Sort-Object)) {
        $ts = @($Map[$rep])
        $look = if ($script:RASourceDays.ContainsKey($rep)) { $script:RASourceDays[$rep] } else { @{} }
        $silent = @($ts | Where-Object { $Tables.ContainsKey($_) -and $Tables[$_].Silent -and -not ($Last.ContainsKey($_) -and ($NowUtc.ToUniversalTime() - [datetime]$Last[$_]).TotalDays -lt $(if ($look.ContainsKey($_)) { [int]$look[$_] } else { 30 })) } | Sort-Object)
        if ($silent.Count) {
            $acc = @($Accepted[$rep] | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $open = @($silent | Where-Object { $acc -notcontains $_ })
            # every silent table of it accepted as empty for this report: not held for them (the fallback below still judges it)
            $silent = $open
        }
        if ($silent.Count) {
            $what = (@($silent | ForEach-Object { '{0} returned no rows ({1})' -f $_, [string]$Tables[$_].Note }) -join '; ')
            [pscustomobject]@{ Report = [string]$rep; Tables = [string[]]$silent; Fallback = $false
                Why = ('a source went silent: {0} -- the report kept its last result, nothing of it closed' -f $what) }
            continue
        }
        $unk = @($ts | Where-Object { $Unknown.ContainsKey($_) } | Sort-Object)
        if (-not $unk.Count) { continue }
        $s = $Status[$rep]
        $now = & $val $s 'NowRows'; $bef = & $val $s 'BeforeRows'
        if ($null -eq $now -or $now -is [System.DBNull] -or $null -eq $bef -or $bef -is [System.DBNull]) { continue }
        if ([long]$now -ne 0 -or [long]$bef -le 0) { continue }
        $at = ConvertTo-RASourceTimeText (& $val $s 'BeforeAt') -FromDb
        [pscustomobject]@{ Report = [string]$rep; Tables = [string[]]$unk; Fallback = $true
            Why = ('its source tables could not be counted this run ({0}: {1}) and the report''s source count went from {2} at its last complete run ({3}) to 0 -- held as a source that went silent: the report kept its last result, nothing of it closed' -f ($unk -join ', '), [string]$Unknown[$unk[0]], [long]$bef, (Format-RASourceWhen $at)) }
    }
}

function Get-RASilentSourceWarnings {
    <# PURE. The WARNING lines of the run, one per silent table (its last non-zero count and date, the reports held, what an
       Admin can do), and one for the reports the fallback held. -Accepted (#902 (5)): report -> the tables accepted as empty
       for it -- those reports are named as accepted, not as held. #>
    param([hashtable]$Map = @{}, [hashtable]$Tables = @{}, [AllowEmptyCollection()][object[]]$Holds = @(), [hashtable]$Accepted = @{})
    if ($null -eq $Accepted) { $Accepted = @{} }
    foreach ($t in @($Tables.Keys | Where-Object { $Tables[$_].Silent } | Sort-Object)) {
        $all = @($Map.Keys | Where-Object { @($Map[$_]) -contains $t } | Sort-Object)
        $acc = @($all | Where-Object { @($Accepted[$_] | ForEach-Object { [string]$_ }) -contains $t })
        $reps = @($all | Where-Object { $acc -notcontains $_ })
        # a report that looks further back than the table is empty is not held: not named
        if ($script:RASourceDays.Count) { $reps = @($reps | Where-Object { $rn = $_; @($Holds | Where-Object { $_ -and [string]$_.Report -eq [string]$rn }).Count }) }
        if ($acc.Count) { ('source {0} returned no rows this run; {1} -- an Admin accepted it as empty for report(s) {2}: they show empty and complete. Accepted until {0} has rows again.' -f $t, [string]$Tables[$t].Note, ($acc -join ', ')) }
        if (-not $reps.Count) { continue }
        ('source {0} returned no rows this run; {1} -- report(s) {2} kept their last result and nothing of them closed. They are held every run until {0} has rows again. If this source was really retired for this install, an Admin can switch those reports off (Reports > the report > Report it), or accept the empty source for a report (Run health > Risk Analysis reports > Accept as empty).' -f $t, [string]$Tables[$t].Note, ($reps -join ', '))
    }
    $fb = @($Holds | Where-Object { $_ -and $_.Fallback })
    if ($fb.Count) {
        ('the source tables could not be counted this run, and {0} report(s) went from rows at their last complete run to none: {1} -- they kept their last result and nothing of them closed' -f $fb.Count, (@($fb | ForEach-Object { $_.Report }) -join ', '))
    }
}

function Get-RAUncheckedSourceHolds {
    <#
        The check for silent sources failed: nobody knows whether a zero is true. Holds the reports that went from rows at their last
        complete run to none now; when that can't be read either, the reports with a table that counts 0 or was not counted. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$TimeText, [string]$Grain, [hashtable]$Map = @{}, $Counts, [hashtable]$Accepted = @{}, [string]$Why = '')
    if ($null -eq $Accepted) { $Accepted = @{} }
    $val = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($r.PSObject.Properties[$n]) { $r.$n } else { $null } }
    $status = $null
    try {
        $status = @{}
        foreach ($r in @(& $Invoke (Get-RASourceCountSql 'Reports') @{ t = $TimeText; g = $Grain; names = (ConvertTo-Json -InputObject @($Map.Keys | Sort-Object) -Compress) } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
            $k = [string](& $val $r 'ReportName'); if ($k) { $status[$k] = $r }
        }
    } catch { $status = $null }
    foreach ($rep in @($Map.Keys | Sort-Object)) {
        $bad = @(@($Map[$rep]) | Where-Object { $_ -and @($Accepted[$rep] | ForEach-Object { [string]$_ }) -notcontains $_ -and (-not $Counts.Counts.ContainsKey($_) -or [long]$Counts.Counts[$_] -eq 0) } | Sort-Object)
        if (-not $bad.Count) { continue }
        if ($null -ne $status) {
            $s = $status[$rep]; if ($null -eq $s) { continue }
            $now = & $val $s 'NowRows'; $bef = & $val $s 'BeforeRows'
            if ($now -is [System.DBNull]) { $now = $null }
            if ($null -eq $bef -or $bef -is [System.DBNull] -or [long]$bef -le 0 -or ($null -ne $now -and [long]$now -gt 0)) { continue }
        }
        [pscustomobject]@{ Report = [string]$rep; Tables = [string[]]$bad; Fallback = $true
            Why = ('whether its sources went silent could not be checked this run ({0}), and {1} gave no rows -- the report kept its last result, nothing of it closed' -f $Why, ($bad -join ', ')) }
    }
}

function Invoke-RASilentSourceCheck {
    <#
        The end of the run (the producer, the result in the database): judges this run's source counts (-Counts,
        Invoke-RASourceCounts) against what is stored, writes each counted table's state, and answers the reports to hold
        (Get-RASilentSourceHolds) with the warning lines. -Invoke the database seam; -TimeText / -Grain this collection.
        Never throws: when it cannot be made, the reports that found nothing are held (Get-RAUncheckedSourceHolds) and it is said.
        @{ Holds; Warnings; Tables; Back; Released; Error } -- Released: the tables of Back whose silence ended without rows
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$TimeText, [Parameter(Mandatory)][string]$Grain, [hashtable]$Map = @{}, $Counts,
          [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Log, [hashtable]$Accepted = @{})
    # -Accepted (#902 (5)): report -> the tables an Admin accepted as empty for it (the active acceptances of this run)
    $out = [pscustomobject]@{ Holds = @(); Warnings = @(); Tables = @{}; Back = @(); Released = @(); Error = '' }
    try {
        if ($null -eq $Counts -or -not @($Map.Keys).Count) { return $out }
        $rows = { param($sql, $p) @(& $Invoke $sql $p 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
        $val = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($r.PSObject.Properties[$n]) { $r.$n } else { $null } }
        $counted = @($Counts.Counts.Keys)
        $prior = @{}
        if ($counted.Count) {
            foreach ($r in (& $rows (Get-RASourceCountSql 'Read') @{ tables = (ConvertTo-Json -InputObject @($counted) -Compress) })) { $k = [string](& $val $r 'SourceTable'); if ($k) { $prior[$k] = $r } }
        }
        # what each report said: now, and at its previous complete run of this grain (one statement)
        $status = @{}
        foreach ($r in (& $rows (Get-RASourceCountSql 'Reports') @{ t = $TimeText; g = $Grain; names = (ConvertTo-Json -InputObject @($Map.Keys | Sort-Object) -Compress) })) {
            $k = [string](& $val $r 'ReportName'); if ($k) { $status[$k] = $r }
        }
        # the evidence for a table never counted before: a report reading it had rows at its PREVIOUS complete run of this
        # grain (live 2026-10-26: "had rows 11 days ago" held a sign-in report whose table was never exported -- rows long
        # ago are no evidence the table just went silent)
        # #958 (live 2026-10-30: a break-glass report held for good): evidence is judged ONLY for a table on its FIRST count
        # (nothing stored) or one whose stored silence rests on evidence (SilentSince set, no counted non-zero value). A table
        # that was counted before, never had a row and is not silent is ALWAYS EMPTY -- never silent until it has rows. And a
        # report is evidence only when it has NO rows now: a report that still has rows while the table counts 0 took them
        # from another source (the break-glass report: the account's own last sign-in in the CI, the sign-in tables empty).
        $evidence = @{}
        $judgeByEvidence = {
            param($t)
            if (-not $prior.ContainsKey($t)) { return $true }
            $n = & $val $prior[$t] 'LastNonZeroRows'
            if (-not ($null -eq $n -or $n -is [System.DBNull] -or [long]$n -le 0)) { return $false }
            $ssPrior = & $val $prior[$t] 'SilentSince'
            ($null -ne $ssPrior -and -not ($ssPrior -is [System.DBNull]) -and "$ssPrior" -ne '')
        }
        foreach ($t in @($counted | Where-Object { [long]$Counts.Counts[$_] -eq 0 -and (& $judgeByEvidence $_) })) {
            $best = $null
            # a report whose rows come only from the sign-in logs is no evidence for them: earlier versions made its findings without
            # looking at a sign-in. Its findings are kept by Get-RANoLogHolds
            foreach ($rep in @($Map.Keys | Where-Object { @($Map[$_]) -contains $t -and $script:RASignInOnlyReports -notcontains $_ } | Sort-Object)) {
                $s = $status[$rep]; if ($null -eq $s) { continue }
                $nr = & $val $s 'NowRows'; if ($null -ne $nr -and -not ($nr -is [System.DBNull]) -and [long]$nr -gt 0) { continue }
                $er = & $val $s 'BeforeRows'; if ($null -eq $er -or $er -is [System.DBNull] -or [long]$er -le 0) { continue }
                $ea = ConvertTo-RASourceTimeText (& $val $s 'BeforeAt') -FromDb
                if ($null -eq $best -or ($null -ne $ea -and $ea -gt $best.At)) { $best = [pscustomobject]@{ Report = $rep; Rows = [long]$er; At = $ea } }
            }
            if ($best) { $evidence[$t] = $best }
        }
        $resolved = Resolve-RASilentSources -Counts $Counts.Counts -Prior $prior -Evidence $evidence -NowUtc $NowUtc
        $out.Tables = $resolved
        if (@($resolved.Keys).Count) {
            $null = & $Invoke (Get-RASourceCountSql 'Write') @{ states = (ConvertTo-Json -InputObject @($resolved.Keys | Sort-Object | ForEach-Object { $resolved[$_].State }) -Compress -Depth 3) } 'scalar'
        }
        $unknown = @{}
        foreach ($t in @($Counts.Routes.Keys)) { $rt = [string]$Counts.Routes[$t]; if ($Counts.Failed.ContainsKey($rt)) { $unknown[$t] = [string]$Counts.Failed[$rt] } }
        $out.Holds = @(Get-RASilentSourceHolds -Map $Map -Tables $resolved -Unknown $unknown -Status $status -Accepted $Accepted -Last $(if ($Counts.PSObject.Properties['Last'] -and $Counts.Last) { $Counts.Last } else { @{} }) -NowUtc $NowUtc)
        $out.Warnings = @(Get-RASilentSourceWarnings -Map $Map -Tables $resolved -Holds $out.Holds -Accepted $Accepted)
        $noLog = @(Get-RANoLogHolds -Map $Map -Counts $Counts -Status $status -Accepted $Accepted -Holds $out.Holds)
        if ($noLog.Count) { $out.Holds = @($out.Holds) + $noLog; $out.Warnings = @($out.Warnings) + @($noLog | ForEach-Object { 'report {0}: {1}' -f $_.Report, $_.Why }) }
        $out.Back = @($resolved.Keys | Where-Object { $resolved[$_].Back } | Sort-Object)
        $out.Released = @($resolved.Keys | Where-Object { $resolved[$_].Back -and $resolved[$_].Released } | Sort-Object)
    } catch {
        $out.Error = [string]$_.Exception.Message
        $out.Holds = @(Get-RAUncheckedSourceHolds -Invoke $Invoke -TimeText $TimeText -Grain $Grain -Map $Map -Counts $Counts -Accepted $Accepted -Why $out.Error); $out.Warnings = @()
        if ($Log) { & $Log 'WARN' ('source count: the silent-source check could not be made this run ({0}) -- {1}' -f $out.Error, $(if ($out.Holds.Count) { 'nobody knows whether a zero is true: {0} report(s) that found nothing keep their last result and nothing of them is closed: {1}' -f $out.Holds.Count, (@($out.Holds | ForEach-Object { $_.Report }) -join ', ') } else { 'no report went from rows to none, so none is held for it' })) }
    }
    $out
}

# =====================================================================================================================
#  #901 A DELIBERATE HOLD PUBLISHES (owner: "a report fails alone, the job completes ... we use last known good data")
# =====================================================================================================================
function Add-RADeliberateHold {
    <# A report SI holds ON PURPOSE at its last complete result, with the exact reason it was given (Add-RAReportFailure):
       -Kind: a kind of THE list (#902, data-model/hold-kinds.locked.json -- 'silent-source' #900, 'role-read' #899, 'unreadable-slices' #1323); a kind
       that is not in it is NOT kept, so the report stays a real failure (the safe direction). -Names: what the hold is about
       (the silent tables), kept for the stored HoldNames, the uplink item's MissingName and the Admin's acceptance.
       -Steady: the hold is no fault however long it lasts (Get-RANoLogHolds): it counts as its first run every run, so it never
       becomes "held too long" and never makes the run partial.
       Kept in -Store (report -> @{ Kind; Whys; Names }). Returns nothing. #>
    param([Parameter(Mandatory)][hashtable]$Store, [Parameter(Mandatory)][string]$Report, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Why,
          [AllowEmptyCollection()][string[]]$Names = @(), [switch]$Steady)
    if (-not (Test-SIHoldKind -Kind $Kind)) { Write-Verbose ("not a hold kind of the list: '{0}' -- {1} stays a real failure" -f $Kind, $Report); return }
    if (-not $Store.ContainsKey($Report)) { $Store[$Report] = @{ Kind = $Kind; Whys = (New-Object System.Collections.Generic.List[string]); Names = (New-Object System.Collections.Generic.List[string]) } }
    if ($Steady) { $Store[$Report]['Steady'] = $true }
    if (-not $Store[$Report].ContainsKey('Names')) { $Store[$Report].Names = (New-Object System.Collections.Generic.List[string]) }
    if (-not $Store[$Report].Whys.Contains($Why)) { $Store[$Report].Whys.Add($Why) }
    foreach ($n in @($Names | Where-Object { "$_".Trim() })) { if (-not $Store[$Report].Names.Contains([string]$n)) { $Store[$Report].Names.Add([string]$n) } }
}

function Get-RADeliberateHoldKind {
    <#
        PURE. The HoldKind a NotComplete report is stored with ('' = none: the run stays partial for it, as before). A kind
        ONLY when the report was held on purpose (-Holds, Add-RADeliberateHold) AND nothing else is wrong with it: every
        failure the run recorded for it (-Failures @{ Report; Why }) is one of those holds, the row-count guard did not flag
        it (-Flagged), no query slice of it was lost (-BucketLoss, 'report :: ...'), and it was not held back (#877, -HeldBack).
        #1323: a report held for 'unreadable-slices' (Add-RAUnreadableSliceHolds) is held BECAUSE slices of it were lost --
        for that kind alone the lost slices are the hold, not something else wrong with it.
    #>
    param([Parameter(Mandatory)][string]$Report, [hashtable]$Holds = @{}, [AllowEmptyCollection()][object[]]$Failures = @(),
          [AllowEmptyCollection()][string[]]$Flagged = @(), [AllowEmptyCollection()][string[]]$BucketLoss = @(), [AllowEmptyCollection()][string[]]$HeldBack = @())
    if (-not $Holds.ContainsKey($Report)) { return '' }
    if (@($Flagged) -contains $Report -or @($HeldBack) -contains $Report) { return '' }
    if ([string]$Holds[$Report].Kind -ne 'unreadable-slices' -and @($BucketLoss | Where-Object { $_ -and ((([string]$_) -split ' :: ', 2)[0]) -eq $Report }).Count) { return '' }
    $mine = @($Failures | Where-Object { $_ -and [string]$_.Report -eq $Report } | ForEach-Object { [string]$_.Why })
    if (-not $mine.Count) { return '' }
    foreach ($w in $mine) { if (-not $Holds[$Report].Whys.Contains($w)) { return '' } }
    [string]$Holds[$Report].Kind
}

# #1323: the lead of the verdict a report gets when query slices of it could not be read (Get-RALostSliceVerdict, recorded
# by Add-RAReportFailure as 'not complete: <reason>'). PURE. A test holds the two together.
function Test-RALostSliceWhy {
    param([AllowNull()][AllowEmptyString()][string]$Why)
    [bool]("$Why" -match '^not complete: \d+ query slice\(s\) of the report could not be read \(')
}

function Test-RALostSlicePlatform {
    <#
        PURE. #1323 review (owner rule: a query defect fails on attempt 1 and says the query must be fixed -- it is never held
        quietly). Is ONE lost-slice reason (Add-RABucketLoss, the text after 'report :: ') a PLATFORM failure -- the source
        did not answer in time or in size (a timeout, a 5xx, a 429 / throttling, a slice too large or too slow at the finest
        split, the worker's memory, the recovery budget spent)? A query defect (a 400 / BadRequest, "Fix syntax" / "Fix
        semantic", a syntax / semantic error, "Failed to resolve ..."), a result SI could not convert, a short answer, or
        anything not recognised: NO (the safe direction -- the report stays a real failure). A number in a slice name ('bucket
        500/512') or a time ('timed out after 400 s') is never read as a status code: a 400 counts only in an HTTP shape
        ('(400)', '400 Bad Request', 'StatusCode: 400', 'status code 400', 'BadRequest').
    #>
    param([AllowNull()][AllowEmptyString()][string]$Reason)
    $t = "$Reason"
    if (-not $t.Trim()) { return $false }
    if ($t -match '(?i)Fix syntax errors|Fix semantic errors|SyntaxError|SemanticError|\bSEM\d{4}\b|\bSYN\d{4}\b|Failed to resolve|return types are not compatible|\(400\)|\b400 \(?Bad Request|StatusCode"?\s*[:=]\s*"?400\b|status code (?:does not indicate success: )?400\b|HTTP(?:/[\d.]+)? 400\b|BadRequest|Bad Request|conversion threw|returned \d+ of the \d+ row') { return $false }
    [bool]($t -match '(?i)not split further|still too large or too slow|too large for this worker''s memory|recovery time budget of this report|escalation cap \d+ reached|skipped as futile|timed? ?out|timeout|(?<![/\d])\b429\b(?!/)|throttl|(?<![/\d])\b5\d\d\b(?!/)|ServiceUnavailable|Service Unavailable|Bad Gateway|Gateway Time-?out|InternalServerError|Internal Server Error|OutOfMemory|out of memory')
}

function Add-RAUnreadableSliceHolds {
    <#
        #1323 (owner: "a report fails alone, the job completes ... we use last known good data"). A report that is NOT
        COMPLETE only because query slices of it could not be read is held ON PURPOSE at its last complete result, kind
        'unreadable-slices' (THE list, data-model/hold-kinds.locked.json) -- exactly like a silent source (#900) or a short
        role read (#899): the run may publish (sidata.CollectionHeldOnly), the report shows its last complete result and
        nothing of it closes. Only when:
          * it lost a slice this run (-BucketLoss 'report :: ...') and EVERY lost reason of it is a platform failure
            (Test-RALostSlicePlatform: timeout / 5xx / 429 / the finest split exhausted) -- a query defect never is;
          * EVERY failure the run recorded for it (-Failures @{ Report; Why }) is that lost-slice verdict
            (Test-RALostSliceWhy) -- any other failure keeps it a real failure;
          * it is not held for another reason already (-Store; that hold's own rule decides), not flagged by the row-count
            guard (-Flagged), not held back (#877, -HeldBack).
        Whether it HAS a last complete result is not known here: the database decides it right after (Remove-RAHoldWithoutResult
        takes the hold of a report without one out again; CollectionHeldOnly requires the data sync's carry FROM one). Adds to -Store
        (Add-RADeliberateHold); outputs the reports it held.
    #>
    param([Parameter(Mandatory)][hashtable]$Store, [AllowEmptyCollection()][object[]]$Failures = @(), [AllowEmptyCollection()][string[]]$BucketLoss = @(),
          [AllowEmptyCollection()][string[]]$Flagged = @(), [AllowEmptyCollection()][string[]]$HeldBack = @())
    $held = New-Object System.Collections.Generic.List[string]
    $lost = @(@($BucketLoss) | Where-Object { $_ } | ForEach-Object { ((([string]$_) -split ' :: ', 2)[0]).Trim() } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($r in $lost) {
        if ($Store.ContainsKey($r) -or @($Flagged) -contains $r -or @($HeldBack) -contains $r) { continue }
        $whys = @(@($Failures) | Where-Object { $_ -and [string]$_.Report -eq $r } | ForEach-Object { [string]$_.Why } | Select-Object -Unique)
        if (-not $whys.Count) { continue }
        $why = @(@($BucketLoss) | Where-Object { $_ -and ((([string]$_) -split ' :: ', 2)[0]).Trim() -eq $r } | ForEach-Object { (([string]$_) -split ' :: ', 2)[1] })
        if (@($why | Where-Object { -not (Test-RALostSlicePlatform $_) }).Count) { continue }
        if (@($whys | Where-Object { -not (Test-RALostSliceWhy $_) }).Count) { continue }
        foreach ($w in $whys) { Add-RADeliberateHold -Store $Store -Report $r -Kind 'unreadable-slices' -Why $w }
        if ($Store.ContainsKey($r)) { $held.Add($r) }
    }
    $held.ToArray()   # pipeline output: none = nothing (callers wrap it in @())
}

function Remove-RAHoldWithoutResult {
    <#
        3.1.122. A report is held AT its last complete result -- one that has no earlier result has nothing to be held at. The
        database says so (-Streak, Read-RAStreamHoldStreak: read, and no kept result): its hold is taken out of -Store, so it is
        a report that is NOT COMPLETE everywhere -- the counts, the run record, its stored verdict, the mail and Run health.
        A kept result that could not be READ changes nothing (never by guess). Outputs the reports it took out.
        A steady hold (Add-RADeliberateHold -Steady) counts as its first run in -Streak, for every reader of it.
    #>
    param([Parameter(Mandatory)][hashtable]$Store, [hashtable]$Streak = @{})
    if ($null -eq $Streak) { return }
    foreach ($r in @($Store.Keys | Sort-Object)) {
        $s = $Streak[[string]$r]
        if ($null -ne $s -and $Store[$r]['Steady']) { $s.HeldRuns = 1 }
        if ($null -eq $s -or -not $s.PSObject.Properties['KeptRead'] -or -not $s.KeptRead -or $s.KeptResultAt) { continue }
        $Store.Remove($r)
        [string]$r
    }
}

function Get-RARunNotCompleteNames {
    <#
        PURE. The reports of this run that are not complete: @{ All; Counted; Held }. All = every report with the verdict
        NotComplete (-Done, report -> state) or named in the run's own list (-Incomplete, @{ Report; Why } -- a silent source or a
        short role read gets its verdict only when the run is marked in). Held = those held on purpose at their last complete
        result (-HeldNow, Split-RAReportFailures .Held) and not escalated; Counted = All without Held.
    #>
    param([hashtable]$Done = @{}, [AllowEmptyCollection()][object[]]$Incomplete = @(), [AllowEmptyCollection()][object[]]$HeldNow = @())
    $all = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($Done.Keys)) { if ([string]$Done[$k] -eq 'NotComplete') { [void]$all.Add([string]$k) } }
    foreach ($i in @($Incomplete | Where-Object { $_ })) { if ([string]$i.Report) { [void]$all.Add([string]$i.Report) } }
    $h = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @($HeldNow | Where-Object { $_ })) { if ([string]$x.Report -and -not $x.Escalated) { [void]$h.Add([string]$x.Report) } }
    [pscustomobject]@{ All = [string[]]@($all); Counted = [string[]]@($all | Where-Object { -not $h.Contains($_) }); Held = [string[]]@($all | Where-Object { $h.Contains($_) }) }
}

function Split-RAReportFailures {
    <#
        PURE. SUP-2026-00322: the run's report failures split by THE rule of a deliberate hold (Get-RADeliberateHoldKind --
        the one the stored HoldKind uses, never a second rule). Returns @{ Real; Held }:
          Real  the failures (as given, @{ Report; Why }) of every report whose kind is '' -- a report that really did not
                complete: the mail says Failed for it, the run record names it as incomplete;
          Held  one entry per report held ON PURPOSE, @{ Report; Kind; Why } (Why without the 'not complete: ' lead) -- its
                last complete result is shown and nothing of it closes: said as information, never as a failure.
        -Failures @{ Report; Why } (Add-RAReportFailure); -Holds / -Flagged / -BucketLoss / -HeldBack as
        Get-RADeliberateHoldKind takes them. Report order is kept.
        #902: each Held entry also carries Names (what the hold is about, Add-RADeliberateHold -Names), HeldRuns and
        KeptResultAt (-Streak: report -> @{ HeldRuns; KeptResultAt }, Read-RAStreamHoldStreak; none = 1 run, not known) and
        Escalated (Test-SIHoldEscalated with -Grain: a Detailed hold of escalateAfterDetailedRuns runs or more -- a real
        problem to tell; the report still keeps its last complete result). Whether a report is held does NOT change.
    #>
    param([AllowEmptyCollection()][object[]]$Failures = @(), [hashtable]$Holds = @{}, [AllowEmptyCollection()][string[]]$Flagged = @(),
          [AllowEmptyCollection()][string[]]$BucketLoss = @(), [AllowEmptyCollection()][string[]]$HeldBack = @(),
          [hashtable]$Streak = @{}, [AllowEmptyString()][string]$Grain = '')
    if ($null -eq $Holds) { $Holds = @{} }
    if ($null -eq $Streak) { $Streak = @{} }
    $all = @($Failures | Where-Object { $null -ne $_ })
    $kinds = @{}
    $real = New-Object System.Collections.Generic.List[object]
    $held = New-Object System.Collections.Generic.List[object]
    foreach ($f in $all) {
        $r = [string]$f.Report
        if (-not $kinds.ContainsKey($r)) {
            $k = ''
            if ($r) { $k = [string](Get-RADeliberateHoldKind -Report $r -Holds $Holds -Failures $all -Flagged @($Flagged) -BucketLoss @($BucketLoss) -HeldBack @($HeldBack)) }
            $kinds[$r] = $k
            if ($k) {
                $whys = @($all | Where-Object { [string]$_.Report -eq $r } | ForEach-Object { ([string]$_.Why) -replace '^\s*not complete:\s*', '' } | Where-Object { "$_".Trim() } | Select-Object -Unique)
                $names = @(); if ($Holds[$r] -and $Holds[$r].ContainsKey('Names') -and $Holds[$r].Names) { $names = @($Holds[$r].Names.ToArray()) }
                $hr = 1; $kept = $null
                $sk = $Streak[$r]
                if ($sk) { if ($sk.HeldRuns) { $hr = [int]$sk.HeldRuns }; if ($sk.KeptResultAt) { $kept = $sk.KeptResultAt } }
                $held.Add([pscustomobject]@{ Report = $r; Kind = $k; Why = ($whys -join '; '); Names = [string[]]$names; HeldRuns = $hr; KeptResultAt = $kept
                                             Escalated = [bool](Test-SIHoldEscalated -HeldRuns $hr -Grain $Grain) })
            }
        }
        if (-not $kinds[$r]) { $real.Add($f) }
    }
    [pscustomobject]@{ Real = $real.ToArray(); Held = $held.ToArray() }
}

# =====================================================================================================================
#  #902 (5) A SOURCE THAT IS EMPTY FOR GOOD: an Admin accepts it PER REPORT (cfg.RaSourceAccept, written by the web app)
# =====================================================================================================================
function Get-RASourceAcceptSql {
    <# The T-SQL of the acceptances (one place; the real-SQL test runs it). 'Active': every acceptance not cleared. 'Clear':
       the acceptances named (@clears, JSON [{ Id; How }]) cleared by this run (@runId), each with its cfg.ChangeLog row, in
       ONE transaction. A database without the table answers nothing and changes nothing. #>
    param([Parameter(Mandatory)][ValidateSet('Active', 'Clear')][string]$Name)
    switch ($Name) {
        'Active' { @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.RaSourceAccept') IS NULL
BEGIN
    SELECT CAST(NULL AS BIGINT) AS AcceptId, CAST(NULL AS NVARCHAR(256)) AS ReportName, CAST(NULL AS NVARCHAR(128)) AS SourceTable,
           CAST(NULL AS NVARCHAR(256)) AS AcceptedBy, CAST(NULL AS DATETIME2(0)) AS AcceptedUtc WHERE 1 = 0;
    RETURN;
END
SELECT AcceptId, ReportName, SourceTable, AcceptedBy, AcceptedUtc FROM cfg.RaSourceAccept WHERE ClearedUtc IS NULL ORDER BY ReportName, SourceTable;
'@ }
        'Clear' { @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF OBJECT_ID('cfg.RaSourceAccept') IS NULL BEGIN SELECT 0 AS Cleared; RETURN; END
DECLARE @c TABLE (AcceptId BIGINT NOT NULL, How NVARCHAR(16) NOT NULL);
INSERT @c (AcceptId, How) SELECT j.Id, j.How FROM OPENJSON(@clears) WITH (Id BIGINT '$.Id', How NVARCHAR(16) '$.How') j WHERE j.How IN (N'rows-back', N'not-read');
DECLARE @done TABLE (AcceptId BIGINT, ReportName NVARCHAR(256), SourceTable NVARCHAR(128), How NVARCHAR(16));
BEGIN TRAN;
UPDATE a SET ClearedUtc = SYSUTCDATETIME(), ClearedHow = c.How, ClearedBy = N'SecurityInsight', ClearedRunId = NULLIF(@runId, N'')
OUTPUT inserted.AcceptId, inserted.ReportName, inserted.SourceTable, inserted.ClearedHow INTO @done
FROM cfg.RaSourceAccept a JOIN @c c ON c.AcceptId = a.AcceptId WHERE a.ClearedUtc IS NULL;
IF OBJECT_ID('cfg.ChangeLog') IS NOT NULL
    INSERT cfg.ChangeLog (Name, Scope, Kind, Action, OldValue, NewValue, ChangedBy, Reason)
    SELECT LEFT(N'source-accept/' + d.ReportName + N'/' + d.SourceTable, 128), N'riskanalysis', N'sourceaccept', N'Reset', N'accepted', NULL, N'SecurityInsight',
           CASE d.How WHEN N'rows-back' THEN N'the source has rows again' ELSE N'the report no longer reads the source' END
    FROM @done d;
COMMIT;
SELECT COUNT(*) AS Cleared FROM @done;
'@ }
    }
}

function ConvertTo-RASourceAcceptMap {
    <# PURE. The active acceptances (rows of 'Active') as report -> [string[]] tables (what Get-RASilentSourceHolds and the
       report fingerprint take). #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $out = @{}
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $rep = ''; $tab = ''
        if ($r -is [System.Collections.IDictionary]) { $rep = [string]$r['ReportName']; $tab = [string]$r['SourceTable'] } else { $rep = [string]$r.ReportName; $tab = [string]$r.SourceTable }
        if (-not $rep -or -not $tab) { continue }
        if (-not $out.ContainsKey($rep)) { $out[$rep] = @() }
        if (@($out[$rep]) -notcontains $tab) { $out[$rep] = [string[]](@($out[$rep]) + @($tab) | Sort-Object) }
    }
    $out
}

function Get-RASourceAcceptClears {
    <#
        PURE. The acceptances this run clears: @(@{ Id; Report; Table; How }).
          rows-back  the table was COUNTED this run (-Counts: table -> rows, counted only) with rows -- the source is back;
          not-read   the report is in this run (-RunReports) and no longer reads the table (-Map: report -> tables).
        A table whose count failed this run (not in -Counts) is neither cleared nor anything else: the next counted run decides.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [hashtable]$Counts = @{}, [hashtable]$Map = @{}, [AllowEmptyCollection()][string[]]$RunReports = @())
    if ($null -eq $Counts) { $Counts = @{} }
    if ($null -eq $Map) { $Map = @{} }
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $id = $null; $rep = ''; $tab = ''
        if ($r -is [System.Collections.IDictionary]) { $id = $r['AcceptId']; $rep = [string]$r['ReportName']; $tab = [string]$r['SourceTable'] } else { $id = $r.AcceptId; $rep = [string]$r.ReportName; $tab = [string]$r.SourceTable }
        if ($null -eq $id -or -not $rep -or -not $tab) { continue }
        if ($Counts.ContainsKey($tab) -and [long]$Counts[$tab] -gt 0) { [pscustomobject]@{ Id = [long]$id; Report = $rep; Table = $tab; How = 'rows-back' }; continue }
        if (@($RunReports) -contains $rep -and @($Map[$rep]) -notcontains $tab) { [pscustomobject]@{ Id = [long]$id; Report = $rep; Table = $tab; How = 'not-read' } }
    }
}

function Get-RASourceAcceptLines {
    <# PURE. The run's lines about the acceptances: one per acceptance that applies, one per acceptance cleared. #>
    param([hashtable]$Accepted = @{}, [AllowEmptyCollection()][object[]]$Clears = @())
    foreach ($rep in @($Accepted.Keys | Sort-Object)) {
        ('source accepted as empty: report {0} reads {1}, accepted as empty for good by an Admin -- it is not held for it, it shows empty and complete, and its findings close as ''Report changed''' -f $rep, (@($Accepted[$rep]) -join ', '))
    }
    foreach ($c in @($Clears | Where-Object { $_ })) {
        $why = if ($c.How -eq 'rows-back') { ('{0} has rows again' -f $c.Table) } else { ('the report no longer reads {0}' -f $c.Table) }
        ('source acceptance cleared: report {0}, source {1} -- {2}; the report is judged as usual from now on' -f $c.Report, $c.Table, $why)
    }
}
