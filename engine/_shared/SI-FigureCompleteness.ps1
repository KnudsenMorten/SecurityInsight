#Requires -Version 5.1
<#
    IS A FIGURE COMPLETE -- the engine's twin of the web app's one place (pro-management\src\SI.Management.Core\ProData\
    FigureCompleteness.cs), for the mails the engine sends itself: the Risk Analysis mail, the department report, the governance
    digest, the technical review, the close-loop mail and the data-quality mail (3.1.122).

    A report that never gave a result leaves its findings out of every score, count and average, and out of every sentence that
    says nothing was found. Every mail that shows one of these asks HERE and shows what comes back; no mail has words of its own:
        score (0-100)                 "at most 87"  (only when more findings can never raise it, else "not known"); no band
        count                         "at least 12"; 0 is "not known"
        average, share                "not known"
        a sentence "nothing found"    "Not known, without: [report]."
        a change since an earlier run only between two complete runs; "now includes [report]" when the report is new
        once per mail                 "1 report has no result yet: [report]. The scores and counts are therefore not complete: ..."
    A count of one security domain asks for that domain only (Select-SIFigureDomain): another domain's report does not touch it.
    A report with an earlier result keeps its figures. The words are held equal to the web app's by a test over one shared list
    (tests\fixtures\figure-completeness\words.json). PURE but for Read-SIFigureMarks. PS 5.1 and 7; no module.
#>

# NO Set-StrictMode here -- it leaks into the caller's scope.
$script:SIFigureScope = $null

function Get-SIFigureNotKnownText { <# PURE. The words for a figure nobody can know. A function, not a variable: a script started by another one has the functions, never the variables. #> 'not known' }

function New-SIFigureCompleteness {
    <# PURE. What the figures are made without. -Missing: report names (template ids); each is named once, as a person reads it.
       -OfThisRun: the figures count the rows of one run only, so a report can be missing here and still have an earlier result. #>
    param([AllowEmptyCollection()][AllowNull()][string[]]$Missing = @(), [bool]$Known = $true, [bool]$Partial = $false, [switch]$OfThisRun)
    $seen = @{}; $m = @()
    foreach ($r in @($Missing | Where-Object { "$_".Trim() })) {
        $n = Get-SIReportDisplayName $r
        if ($seen.ContainsKey($n)) { continue }
        $seen[$n] = $true; $m += [pscustomobject]@{ Report = $r.Trim(); Name = $n }
    }
    [pscustomobject]@{ Known = $Known; Partial = $Partial; Missing = $m; Complete = ($Known -and -not $Partial -and $m.Count -eq 0); OfThisRun = [bool]$OfThisRun }
}

function Get-SIReportDisplayName {
    <# PURE. A report as a person reads it, from its template id (the twin of ReportNames.Display in CollectionMarks.cs):
       "Identity_Admin_LogonTo_LowTierDevice_Detailed" -> "Admin sign-ins to lower-tier devices". #>
    param([string]$ReportName)
    if (-not "$ReportName".Trim()) { return '' }
    $phrases = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    foreach ($p in @(@('LogonTo', 'sign-ins to'), @('LowTierDevice', 'lower-tier devices'), @('InternetExposedDevice', 'internet-exposed devices'), @('VulnerableDevice', 'vulnerable devices'),
                     @('ExploitableDevice', 'exploitable devices'), @('NoMFA', 'no MFA'), @('CVEs', 'CVEs'), @('PublicIP', 'public IP'))) { $phrases[$p[0]] = $p[1] }
    $tokens = @($ReportName.Trim().Split('_') | Where-Object { $_ -ne '' -and $_ -cnotin @('Detailed', 'Summary') })
    if ($tokens.Count -gt 1 -and $tokens[0] -cin @('Identity', 'Endpoint')) { $tokens = @($tokens | Select-Object -Skip 1) }
    $words = @()
    foreach ($t in $tokens) {
        if ($phrases.ContainsKey($t)) { $words += $phrases[$t]; continue }
        if ($t -cmatch '^[A-Z0-9]{2,}s?$') { $words += $t; continue }
        foreach ($w in [regex]::Split($t, '(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')) {
            if ($w.Length -gt 0) { $words += $(if ($w -cmatch '^[A-Z0-9]{2,}s?$') { $w } else { $w.ToLowerInvariant() }) }
        }
    }
    if ($words.Count -eq 0) { return $ReportName.Trim() }
    $s = $words -join ' '
    $s.Substring(0, 1).ToUpperInvariant() + $s.Substring(1)
}

function Get-SIFigureReportSubjects {
    <# The subjects of a shipped report (data-model\report-scope.locked.json); $null = not a shipped report, or not readable. #>
    param([string]$ReportName)
    if ($null -eq $script:SIFigureScope) {
        $map = @{}
        try {
            $f = [System.IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'data-model', 'report-scope.locked.json')
            foreach ($r in @((ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($f))).reports)) { if ("$($r.id)") { $map[[string]$r.id] = @($r.subjects) } }
        } catch { $map = @{} }
        $script:SIFigureScope = $map
    }
    if ("$ReportName".Trim() -and $script:SIFigureScope.ContainsKey("$ReportName".Trim())) { return , @($script:SIFigureScope["$ReportName".Trim()]) }
    $null
}

function Select-SIFigureSubject {
    <# PURE. The figures made of the findings about one subject only ('vulnerability'): a report about something else does not
       count; a report the scope does not know (a customer's own) always counts. #>
    param($Of, [Parameter(Mandatory)][string]$Subject)
    if ($null -eq $Of -or @($Of.Missing).Count -eq 0) { return $Of }
    $keep = @($Of.Missing | Where-Object { $s = Get-SIFigureReportSubjects $_.Report; ($null -eq $s) -or ($s -contains $Subject) } | ForEach-Object { $_.Report })
    New-SIFigureCompleteness -Missing $keep -Known $Of.Known -Partial $Of.Partial
}

function Get-SIFigureReportDomain {
    <# The security domain the findings of a shipped report count in (each report writes one: its SecurityDomain in
       risk-analysis-detection\RiskAnalysis_Queries_Locked.yaml, held to that file by a test); '' = not a shipped report. The twin of
       ReportDomains.Of in FigureCompleteness.cs. #>
    param([string]$ReportName)
    if ($null -eq (Get-SIFigureReportSubjects $ReportName)) { return '' }
    $n = $ReportName.Trim().ToLowerInvariant()
    if ($n -match '^publicip_') { return 'PublicIP' }
    if ($n -match '^identity_') { return 'Identity' }
    if ($n -match '^azure_') { return 'Azure' }
    if ($n -match '^(device|endpoint)_' -or $n -match 'device_with_high_severity_vulnerabilities') { return 'Endpoint' }
    if ($n -match 'serviceprincipal_impersonates_users|signin_entitlement_to_tier0_servers|owner_to_privileged_service_principal') { return 'Identity' }
    if ($n -match '^attack_paths_') { return 'Azure' }
    ''
}

function Select-SIFigureDomain {
    <# PURE. The figures of one security domain only (Endpoint, Identity, Azure, PublicIP): a report whose findings count in another
       domain does not touch them; a report whose domain is not known (a customer's own) always counts. #>
    param($Of, [Parameter(Mandatory)][string]$Domain)
    if ($null -eq $Of -or @($Of.Missing).Count -eq 0) { return $Of }
    $keep = @($Of.Missing | Where-Object { (Get-SIFigureReportDomain $_.Report) -in @('', $Domain) } | ForEach-Object { $_.Report })
    New-SIFigureCompleteness -Missing $keep -Known $Of.Known -Partial $Of.Partial -OfThisRun:([bool]$Of.OfThisRun)
}

function Join-SIFigureCompleteness {
    <# PURE. Several runs as one: complete when all of them are. #>
    param([AllowEmptyCollection()][AllowNull()][object[]]$Parts = @())
    $p = @($Parts | Where-Object { $null -ne $_ })
    New-SIFigureCompleteness -Missing @($p | ForEach-Object { $_.Missing } | Where-Object { $_ } | ForEach-Object { $_.Report }) -Known (@($p | Where-Object { -not $_.Known }).Count -eq 0) -Partial (@($p | Where-Object { $_.Partial }).Count -gt 0)
}

# ----- what the runs were made without (the data sync's marks) --------------------------------------------------------

function Get-SIFigureMarksSql {
    <# One row per marked collection and report without a result (ReportName NULL: a mark without such a report). Reads only. #>
    @'
IF OBJECT_ID(N'sidata.CollectionPartial') IS NULL OR OBJECT_ID(N'sidata.Collection') IS NULL
    SELECT TOP (0) CAST(N'' AS nvarchar(32)) AS MarkedCollection, CAST(NULL AS datetime2(3)) AS RunUtc, CAST(0 AS int) AS PerReport, CAST(0 AS int) AS IsNewest, CAST(0 AS int) AS Listed, CAST(NULL AS nvarchar(256)) AS ReportName;
ELSE IF OBJECT_ID(N'sidata.CollectionReportCarry') IS NULL
    SELECT CONVERT(nvarchar(32), p.CollectionId) AS MarkedCollection, COALESCE(c.CollectionTime, p.ReleasedUtc) AS RunUtc, CASE WHEN p.ReleasedBy = N'per report' THEN 1 ELSE 0 END AS PerReport,
           CASE WHEN p.CollectionId = (SELECT TOP (1) x.CollectionId FROM sidata.Collection AS x WHERE x.Status = N'Complete' AND x.Kind = N'Detailed' ORDER BY x.CollectionTime DESC) THEN 1 ELSE 0 END AS IsNewest,
           0 AS Listed, CAST(NULL AS nvarchar(256)) AS ReportName
    FROM sidata.CollectionPartial AS p
    LEFT JOIN sidata.Collection AS c ON c.CollectionId = p.CollectionId
    ORDER BY p.CollectionId;
ELSE
    SELECT CONVERT(nvarchar(32), p.CollectionId) AS MarkedCollection, COALESCE(c.CollectionTime, p.ReleasedUtc) AS RunUtc, CASE WHEN p.ReleasedBy = N'per report' THEN 1 ELSE 0 END AS PerReport,
           CASE WHEN p.CollectionId = (SELECT TOP (1) x.CollectionId FROM sidata.Collection AS x WHERE x.Status = N'Complete' AND x.Kind = N'Detailed' ORDER BY x.CollectionTime DESC) THEN 1 ELSE 0 END AS IsNewest,
           (SELECT COUNT(*) FROM sidata.CollectionReportCarry AS n WHERE n.CollectionId = p.CollectionId) AS Listed, r.ReportName
    FROM sidata.CollectionPartial AS p
    LEFT JOIN sidata.Collection AS c ON c.CollectionId = p.CollectionId
    LEFT JOIN sidata.CollectionReportCarry AS r ON r.CollectionId = p.CollectionId AND r.FromTime IS NULL
    ORDER BY p.CollectionId, r.ReportName;
'@
}

function ConvertTo-SIFigureMarks {
    <# PURE. The rows of Get-SIFigureMarksSql: @{ Known; Runs = @(@{ CollectionId; RunUtc; IsNewest; Of }) }. A per-report mark
       whose reports are not listed is not known. #>
    param([AllowEmptyCollection()][AllowNull()][object[]]$Rows = @())
    $v = { param($r, $n) $x = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $x = $r[$n] } } elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $x = $r.$n }; if ($x -is [System.DBNull]) { $null } else { $x } }
    $runs = @()
    foreach ($g in @($Rows | Where-Object { $null -ne $_ -and "$(& $v $_ 'MarkedCollection')" -ne '' } | Group-Object { [string](& $v $_ 'MarkedCollection') })) {
        $f = $g.Group[0]; $per = [int](& $v $f 'PerReport') -eq 1
        $of = New-SIFigureCompleteness -Missing @($g.Group | ForEach-Object { [string](& $v $_ 'ReportName') }) -Known ((-not $per) -or [int](& $v $f 'Listed') -gt 0) -Partial (-not $per)
        $runs += [pscustomobject]@{ CollectionId = [string]$g.Name; RunUtc = (& $v $f 'RunUtc'); IsNewest = ([int](& $v $f 'IsNewest') -eq 1); Of = $of }
    }
    [pscustomobject]@{ Known = $true; Runs = $runs }
}

function Read-SIFigureMarks {
    <# The marks of every run, through a mail's own -Invoke seam. NEVER throws: a failed read is Known = $false, and then every
       figure says that it could not be read whether a report is missing. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log)
    try {
        $x = & $Invoke (Get-SIFigureMarksSql) @{} 'reader'
        $rows = @(foreach ($r in @($x)) { if ($null -ne $r) { if ($r -isnot [System.Collections.IDictionary] -and $r -is [System.Collections.IEnumerable] -and $r -isnot [string]) { foreach ($q in $r) { $q } } else { $r } } })
        return (ConvertTo-SIFigureMarks -Rows $rows)
    } catch {
        if ($Log) { & $Log 'WARN' ('whether a report is missing from the figures could not be read ({0}) -- the mail says so' -f $_.Exception.Message) }
        [pscustomobject]@{ Known = $false; Runs = @() }
    }
}

function Get-SIFigureCompleteness {
    <# PURE. Of one run's figures. -CollectionId '' = the newest run. -Marks $null = the caller has none: complete. #>
    param($Marks, [string]$CollectionId)
    if ($null -eq $Marks) { return (New-SIFigureCompleteness) }
    if (-not $Marks.Known) { return (New-SIFigureCompleteness -Known $false) }
    $m = @($Marks.Runs | Where-Object { if ($CollectionId) { $_.CollectionId -eq $CollectionId } else { $_.IsNewest } }) | Select-Object -First 1
    if ($m) { $m.Of } else { New-SIFigureCompleteness }
}

function Get-SIFigureCompletenessDuring {
    <# PURE. Of a figure made of every run in [FromUtc, ToUtc). A mark whose run is not known counts: never left out on a guess. #>
    param($Marks, [Parameter(Mandatory)][datetime]$FromUtc, [Parameter(Mandatory)][datetime]$ToUtc)
    if ($null -eq $Marks) { return (New-SIFigureCompleteness) }
    if (-not $Marks.Known) { return (New-SIFigureCompleteness -Known $false) }
    Join-SIFigureCompleteness -Parts @($Marks.Runs | Where-Object { $null -eq $_.RunUtc -or "$($_.RunUtc)" -eq '' -or (([datetime]$_.RunUtc) -ge $FromUtc -and ([datetime]$_.RunUtc) -lt $ToUtc) } | ForEach-Object { $_.Of })
}

# ----- the words -------------------------------------------------------------------------------------------------------

function Test-SIFigureComplete { param($Of) ($null -eq $Of) -or [bool]$Of.Complete }

function Get-SIFigureTail {
    <# PURE. "without: No MFA, Device recommendations" ('' when complete). #>
    param($Of)
    if (Test-SIFigureComplete $Of) { return '' }
    if (-not $Of.Known) { return 'whether a report is missing could not be read' }
    if (@($Of.Missing).Count) { return 'without: ' + (@($Of.Missing | ForEach-Object { $_.Name }) -join ', ') }
    'without what its run did not finish'
}

function Get-SIFigureBecause { param($Of) $(if ($Of.Known) { ', ' } else { ': ' }) + (Get-SIFigureTail $Of) }

function Format-SIFigureScore {
    <# PURE. A 0-100 score. -OnlyFalls: more findings can never raise it (Test-SIFigureOnlyFalls). #>
    param($Of, [string]$Shown, [bool]$OnlyFalls = $true)
    if (Test-SIFigureComplete $Of) { return $Shown }
    if ($OnlyFalls) { 'at most ' + $Shown } else { (Get-SIFigureNotKnownText) }
}

function Test-SIFigureOnlyFalls {
    <# PURE. The points in force let a finding only lower the Protection Score: a higher severity never counts less than a lower
       one. Points that are not known prove nothing. #>
    param($Points)
    if ($null -eq $Points) { return $false }
    $get = { param($k) if ($Points -is [System.Collections.IDictionary]) { if ($Points.Contains($k)) { return [int]$Points[$k] } } elseif ($Points.PSObject.Properties[$k]) { return [int]$Points.$k }; -1 }
    $n = @('Very High', 'High', 'Medium', 'Low' | ForEach-Object { & $get $_ })
    ($n -notcontains -1) -and $n[0] -ge $n[1] -and $n[1] -ge $n[2] -and $n[2] -ge $n[3]
}

function Format-SIFigureCount {
    <# PURE. A count of findings, or of what has one; also a sum of scores or a highest score. -Shown: the number as the mail prints it. #>
    param($Of, $Value, [string]$Shown)
    if ($null -eq $Value -or (Test-SIFigureComplete $Of)) { return $Shown }
    if ([double]$Value -eq 0) { (Get-SIFigureNotKnownText) } else { 'at least ' + $Shown }
}

function Format-SIFigureCell {
    <# PURE. A count in a list whose mail says the line once: only a 0 changes. #>
    param($Of, $Value, [string]$Shown)
    if ($null -ne $Value -and -not (Test-SIFigureComplete $Of) -and [double]$Value -eq 0) { (Get-SIFigureNotKnownText) } else { $Shown }
}

function Format-SIFigureCounted {
    <# PURE. The count with its noun: "12 findings", "at least 12 findings", "findings: not known". #>
    param($Of, [long]$Value, [string]$Shown, [string]$One, [string]$Many)
    if ($Value -eq 0 -and -not (Test-SIFigureComplete $Of)) { return $Many + ': ' + (Get-SIFigureNotKnownText) }
    (Format-SIFigureCount -Of $Of -Value $Value -Shown $Shown) + ' ' + $(if ($Value -eq 1) { $One } else { $Many })
}

function Format-SIFigureOther { <# PURE. An average or a share. #> param($Of, [string]$Shown) if (Test-SIFigureComplete $Of) { $Shown } else { (Get-SIFigureNotKnownText) } }

function Format-SIFigureNothing {
    <# PURE. A sentence that says nothing was found, or that all is well. #>
    param($Of, [string]$Sentence)
    if (Test-SIFigureComplete $Of) { $Sentence } else { 'Not known' + (Get-SIFigureBecause $Of) + '.' }
}

function Get-SIFigureLine {
    <# PURE. The line a mail says once above its figures ('' when complete). #>
    param($Of)
    if (Test-SIFigureComplete $Of) { return '' }
    $n = @($Of.Missing).Count
    if (-not $Of.Known -or $n -eq 0) { return ('The figures shown are not complete' + (Get-SIFigureBecause $Of) + '. Every count is at least what is shown.') }
    '{0} {1} no result {2}: {3}. The scores and counts are therefore not complete: every count is at least what is shown.' -f $n, $(if ($n -eq 1) { 'report has' } else { 'reports have' }),
        $(if ($Of.OfThisRun) { 'in this run' } else { 'yet' }), (@($Of.Missing | ForEach-Object { $_.Name }) -join ', ')
}

function Get-SIFigureInsteadOfChange {
    <# PURE. What stands in the place of "up" / "down" ('' = both runs are complete and can be compared). The report that is
       missing now is not named here: the mail's line names it once. #>
    param($Of, $Before)
    if ((Test-SIFigureComplete $Of) -and (Test-SIFigureComplete $Before)) { return '' }
    if ($null -eq $Of) { $Of = New-SIFigureCompleteness }; if ($null -eq $Before) { $Before = New-SIFigureCompleteness }
    $have = @($Of.Missing | ForEach-Object { $_.Name })
    $added = @(); if ($Of.Known -and $Before.Known) { $added = @($Before.Missing | Where-Object { $have -cnotcontains $_.Name } | ForEach-Object { $_.Name }) }
    $(if ($added.Count) { 'now includes ' + ($added -join ', ') + '; ' } else { '' }) + 'not compared with the earlier run' +
        $(if ($Of.Complete -and -not $added.Count) { ', ' + (Get-SIFigureTail $Before) } else { '' })
}
