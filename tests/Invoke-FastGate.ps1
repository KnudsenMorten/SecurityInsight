#Requires -Version 5.1
<#
.SYNOPSIS
    THE QUICK GATE of every release (owner 2026-10-13: "yes, build it the pim way"; "default release is quick"; "we even
    agreed on hard limit of max 10 min"). A fixed CORE SET + the few suites the change needs, each in its own PowerShell 7
    process, all in parallel; the web app's tests only when a web file changed, and then only the matching classes.
    TEST-FAST (owner 2026-11-02: "the 20/30/40 min gates have been a misunderstanding ... choose the fastest method and not
    do a full run ... remove these limits"): NO TIME LIMIT ENDS A RUN -- only a suite that prints NOTHING for 5 minutes
    (-HangSeconds) is ended, red, by name; 10 minutes is a TARGET, said with what to split next, never a stop.
    -Full = every suite, the SAME way (the same runner, the same hang rule), ONLY on the owner's own words (below).
    v3 gates PowerShell 7 ONLY (operator 2026-10-09: "yes drop ps 5.1 for v3. i told that yesterday"; owner 2026-11-08: no
    test spends time on Windows PowerShell 5.1 -- the 5.1 opt-in is gone). It runs on the Windows test VM and on Invardia's
    Linux test runner alike (framework 12.1 HARNESS CONTRACT): pwsh, child processes ended through .NET, SQL from
    tests\pester\_SITestSql.ps1 (the runner's TEST_SQL_* login). v2.2 on main keeps its own 5.1 gate.

.DESCRIPTION
    Before (measured 2026-10-13): naming 5 suites ran 88 of 466, because the selector added every suite covering a changed
    path, and every run built the web app (~9 min) and ran its whole test project (~22 min): 28-36 min a gate.
    Built as PIM's gate is (PIM docs\TESTS.md 1c-iia / 1c-iib, tests\Get-PimAffectedSuites.ps1, tests\_shared\Invoke-PimGate.ps1);
    SI's own rules and numbers in docs\TESTS.md "The quick gate".

      1. WHAT CHANGED: `git diff --name-only <Base>..HEAD` plus the working tree's own changes (SecurityInsight only), or
         -Paths. -Base: the commit released last (setup\Release-SI.ps1 passes it); default = where HEAD left origin/si-v3.
      2. WHICH SUITES (Get-SIQuickGateSelection; the data in tests\pester\fast-gate.map.json core / quick / hubs / explicit):
           - the CORE SET (12 suites) on every run with a code or test change;
           - a changed suite runs itself;
           - a NARROW file (seen by at most 3 suites: they name it, or -- when none does -- they name a script that loads
             it) -> those suites;
           - a BROAD file (seen by more than 3) -> at most 3 suites: named after the file first, then the ones that name
             it most often -- never "every suite covering the path";
           - a HUB (loads 20+ other SI files; the measured list is in the map) -> the core set + at most 3 suites named
             after it (owner 2026-10-13);
           - an UNMAPPED file (nothing sees it) -> the core set (never everything), named in the result;
           - a suite that READS a changed file's TEXT (Get-Content / ReadAllText / Select-String / the parser on it) ->
             that suite too, hub or not, when the change reaches what it reads: one of its 12+-character string literals
             is in a changed line, or the change is inside a function it names (owner 2026-10-25; no cap; -Paths without
             a diff = every reader);
           - THE READ SET (3.1.122; tests\_SIGateReadSet.ps1, worked out from each suite's own code every time, never from a
             list of names): a suite runs when a changed file is in what it reads -- 1 a json / yaml / csv file it names; 2 a
             folder walk that takes the file in; 3 code it reads as text, when a changed line holds a text it looks for (its
             regexes' fixed parts too) or the change is in a function it names; 4 code it loads, when the change is in a
             function it names, or outside every function (not for a hub); 5 a suite of 10 s or less, or never measured: every
             read and load; 7 a walk that cannot be worked out: it runs, named. Each added suite is one line with its rule.
             The suites that load a changed hub and are not run are counted on the last lines and named in the result
             (HubLoadersNotRun). Documents and release-bump files keep their own guards only;
           - documents (any .md) -> only their doc guards; release-bump files (VERSION, RELEASENOTES.md) -> only the
             suites that name them -- no core set when only those changed;
           - -Suites 'A;B' alone = exactly those + the core set, nothing added (what changed is not read).
         A selection that comes to EVERY suite is a full run: refused without the owner's words (below) -- a STOP and a
         question to him, never a start.
      3. THE WEB APP only when a web app file changed (the explicit map: pro-management\..., config\*.locked.json): the
         touched test project is BUILT (the project, not the solution) and only the test classes that match the changed
         pages / files run (dotnet test --filter; Get-SIFastGateDotnetFilter -NoWhole): at most 15 classes + the always-on
         ones, never the whole project in a quick gate -- a shared piece (Program.cs, the layout) runs the classes that
         name it. Not counted in the 15 (rule 8): the classes that name a changed script / stylesheet / data file, and the
         ones that expect a tag or data- attribute of a changed page, script or tag helper line.
      4. HOW IT RUNS (Invoke-SIQuickGateRun): every suite in its own pwsh 7 process (tests\pester\_Invoke-GateShard.ps1),
         the web app's build + tests in one more (tests\pester\_Invoke-GateDotnet.ps1), up to 12 at once, each with an empty
         standard input. A line the moment each finishes; at least every 30 s what still runs (TEST-PROGRESS-1).
      5. A HANG IS NOT TIME (TEST-FAST, owner 2026-11-02): no clock ends a suite or the gate. A suite (or the web app's
         part) whose output has not grown for -HangSeconds (fast-gate.map.json quick.hangSeconds, 300 = 5 minutes) is
         ENDED -- its whole process tree, by process id (Stop-SIGateProcessTree), never by name -- and reported red BY
         NAME "HUNG -- printed nothing for 5 min"; the others carry on and their results stand. Every suite prints a line
         per test (_Invoke-GateShard.ps1, Pester Detailed) and the web app's part streams its build and test lines, so
         silence means stuck, not slow.
         10 MINUTES IS A TARGET (quick.targetSeconds, 600): over it the gate still finishes, and says its time and the
         slowest suites to split next (Get-SIFastGateBudget). -Only: a test-VM lane's share of the selection
         (tests\Invoke-GateOnTestVm.ps1 splits a large selection over SI's 4 lanes and merges the results).
      4b. SQL FIRST (owner 2026-10-25): when a selected suite has real-SQL tests, SQL Server Express is started if stopped
         and SELECT 1 is asked until it answers (up to 180 s); SI_TEST_LOCALSQL is then set for every suite. SQL that never
         answers = NOT TESTED at once.
      6. RESULT: PASS / FAIL / NOT TESTED, every suite by name with its seconds (SuiteResults), every failure, every suite
         that failed to LOAD (0 tests ran from it -- never a pass). A SKIPPED test is NOT a pass: a suite with one is NOT
         GREEN and the gate FAILS, naming each skipped test and its reason (owner 2026-10-25). A HUNG suite is red by name.
         The tests tagged Scale are
         left out (on demand only) and said as "not run (Scale, on demand)" -- never counted as passed. Exit 0 = pass, 1 = fail or not tested, 2 = could not
         run, 6 = REFUSED (a full run without the owner's words -- nothing ran). -ResultFile writes it as JSON.

    -Hotfix is kept for callers (setup\Release-SI.ps1 passes it): it is the same quick gate. -Precise -ListOnly prints the
    older COVERING selection (every suite that covers each path, one hop, the folder) as a diagnostic; it never runs.
    Tests tagged Scale (the 100,000-record benchmarks) never run in any gate; a selected suite runs whole otherwise.

    ONLY THE OWNER STARTS A FULL RUN (owner 2026-10-13: "full suite is not night either. it can only be triggered when i
    say so. no boddy can trigger full test, newer ! only me can start that"; "default release is quick"; "we even agreed
    on hard limit of max 10 min"). -Full runs EVERYTHING the same way as the quick gate (one process per suite, the same
    hang rule, no clock) -- and REFUSES to start (exit 6, nothing
    run) unless -OwnerWords carries the owner's own sentence for THIS run. The words have no default and are never read
    from a file, an environment variable or a configuration: the caller types them, and they are printed in the log and
    written to the result file (OwnerWords). No session, builder, release command, schedule or night job passes them on
    its own; a full run is never a gate, never a diagnostic, never "to be safe" after a large merge, never part of a
    release. A selection that comes to EVERY suite by another road (-Suites / -Paths naming them all) is the same run
    and is refused the same way. Every release -- fix or feature, whatever its size -- runs the suites that cover the
    change + the core set (-Hotfix); setup\Release-SI.ps1 never passes -Full.
    RELEASE-FLOW-2 (owner 2026-11-30): the suites of fast-gate.map.json notInGate (SIv3-ScopedRederive, ~1 h 50 min) are never
    in a quick gate, whatever selects them -- each said by name with its reason (Remove-SIFastGateNotInGate). They run in
    the nightly full run Invardia starts from tests\nightly.json, and on demand (Invoke-Pester -Path tests\pester\<suite>).
    -ListOnly prints the selection with the reason for each suite and runs nothing.

.EXAMPLE
    .\tests\Invoke-FastGate.ps1                          # what this branch changed since it left origin/si-v3
    .\tests\Invoke-FastGate.ps1 -Base 0dc9062ef          # since the last release
    .\tests\Invoke-FastGate.ps1 -Full -OwnerWords '<the owner''s own sentence for this run>'   # ONLY on his words; refused without
    .\tests\Invoke-FastGate.ps1 -Suites 'SIv3-FastRoll;SIv3-Updater' -Runtime pwsh   # exactly those + the core set
#>
[CmdletBinding()]
param(
    [string]$Base,
    # what changed, given instead of read from git (';'-separated paths relative to SOLUTIONS\SecurityInsight): 'what would a
    # change to X run' -- the hotfix estimate
    [string]$Paths = '',
    [switch]$Full,
    # ONLY THE OWNER STARTS A FULL RUN (owner 2026-10-13): his own sentence for THIS run. No default -- and never read from
    # a file, an environment variable or a configuration. -Full (or any selection of every suite) refuses without it.
    [string]$OwnerWords,
    # #416 THE HOTFIX GATE (operator 2026-10-09: "a simple fix in si and pim must take max 15 min before it is released"):
    # only the suites that cover the changed files, ranked and measured against -HotfixBudgetSeconds (a warning, never a cut), plus the
    # fixed smoke set (fast-gate.map.json smoke) instead of the safety list; the dotnet build + the covering test classes
    [switch]$Hotfix,
    [double]$HotfixBudgetSeconds = 300,
    [double]$HotfixSuiteMaxSeconds = 120,
    # extra suites by file name, ';'-separated (a string, never an array: `-File` passes arrays as one value)
    [string]$Suites = '',
    # PowerShell 7 ONLY, on the Windows VM and the Linux runner alike (owner 2026-11-08, framework 12.1 rule 2: no test spends
    # time on Windows PowerShell 5.1); kept as a parameter so callers that pass -Runtime pwsh keep working
    [ValidateSet('pwsh')][string]$Runtime = 'pwsh',
    [int]$Workers = 0,
    [switch]$NoDotnet,
    [switch]$NoSafety,
    # 2026-10-29 THE SCALE MEASUREMENTS, ON DEMAND ONLY (owner 2026-10-11: "dont run that 100000 test"): the tests tagged Scale of
    # the suites named with -Suites (nothing else is selected for it) -- a deliberate measurement the owner asks for by name,
    # never a release gate; no clock ends it either (TEST-FAST), only the hang rule
    [switch]$Scale,
    # TEST-FAST: a test-VM LANE's share of the selection (';'-separated suite names): of the suites selected, only these run
    # here -- tests\Invoke-GateOnTestVm.ps1 splits a large selection over SI's 4 lanes and merges the results into one
    [string]$Only = '',
    # SPEED (framework 12.1 rule 10): the web app's run of a runner gate -- its build + tests only, no Pester suite here (the
    # suites run in the gate's other runs)
    [switch]$NoPester,
    [switch]$ListOnly,
    # the selection as JSON (Full, Base, Changed, Suites, Dotnet, Unmapped, OverBudget, AllSuites, MeasuredSeconds,
    # LongestSeconds) -- setup\Release-SI.ps1 reads it (-ListOnly)
    [string]$SelectionFile,
    # SELECT ONCE (owner 2026-11-03: "cut the overhead too"): a selection this gate already made for this commit and -Base
    # (-ListOnly -SelectionFile: setup\Release-SI.ps1 step 1a, or tests\Invoke-GateOnTestVm.ps1's lane split) -- used as it
    # is, nothing is selected again (no suite's text read, no changed line diffed). Ignored, said, when it is not for this
    # base or for a quick selection (Test-SIFastGateSelectionIn).
    [string]$SelectionIn,
    [switch]$UpdateDurations,
    [string]$ResultFile,
    # TEST-FAST (owner 2026-11-02: "remove these limits"): DEPRECATED and INERT -- no clock ends a run any more. Kept so an
    # older caller does not break; said in the log when given.
    [Parameter(DontShow)][int]$TimeoutMinutes = 0,
    [Parameter(DontShow)][int]$SuiteLimitSeconds = 0,
    [Parameter(DontShow)][int]$GateLimitSeconds = 0,
    # A HANG IS NOT TIME: a suite whose output has not grown for this long is ended, red, by name; 0 = fast-gate.map.json
    # quick.hangSeconds (300 = 5 minutes). A shorter one is for the gate's own tests.
    [ValidateRange(0, 3600)][int]$HangSeconds = 0,
    # TEST-PROGRESS-1 (framework): a progress line at least every 30 s -- never a longer gap
    [ValidateRange(1, 30)][int]$ProgressSeconds = 30,
    # the older COVERING selection (every suite that covers each changed path), as a diagnostic: -ListOnly only
    [switch]$Precise,
    # tests: define the functions only
    [Parameter(DontShow)][switch]$DefineOnly
)
$ErrorActionPreference = 'Stop'
# #918: a test run never reports to Invardia -- this process and every engine child process it starts (SI_TEST_GATE: the gate's marker; in a Pester session the suites test the sender with their own stub)
$env:SI_TELEMETRY_ENABLED = 'false'; $env:SI_TEST_GATE = '1'
$started = Get-Date
$siRoot = Split-Path -Parent $PSScriptRoot
. ([IO.Path]::Combine($siRoot, 'setup', '_shared', 'SI-GitText.ps1'))   # #917: git text as UTF-8 whatever the console
. (Join-Path $PSScriptRoot '_SIGateReadSet.ps1')                         # 3.1.122: what a suite reads (Get-SIGateReadSet)
$pesterDir = Join-Path $PSScriptRoot 'pester'
$durationsFile = Join-Path $pesterDir 'suite-durations.json'
$mapFile = Join-Path $pesterDir 'fast-gate.map.json'

function Get-SIFastGateMap {
    <#
        The gate's data, tests\pester\fast-gate.map.json: the SAFETY suites (always on, never removed -- docs\TESTS.md), the
        EXPLICIT map (paths no suite names by file name) and where the dotnet solution and tests are. Data, not code, so a
        Community copy carries the same file and simply lacks some of the suites and projects it names.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $j = [IO.File]::ReadAllText($Path) | ConvertFrom-Json
    [pscustomobject]@{
        Safety   = @($j.safety | ForEach-Object { [string]$_.suite })
        # the HOTFIX gate's fixed smoke set (#416, 2026-10-09) -- instead of the safety list
        Smoke    = @($j.smoke | Where-Object { $_ } | ForEach-Object { [string]$_.suite })
        Explicit = @($j.explicit | ForEach-Object { [pscustomobject]@{ Pattern = [string]$_.pattern; Suites = @($_.suites | ForEach-Object { [string]$_ }); Dotnet = @($_.dotnet | ForEach-Object { [string]$_ }); Exclusive = [bool]$_.exclusive; Kind = $(if ($_.PSObject.Properties['kind']) { [string]$_.kind } else { '' }) } })
        # THE QUICK GATE (owner 2026-10-13: "yes, build it the pim way"): the core set, its rules and the measured hubs
        Core     = @($j.core | Where-Object { $_ } | ForEach-Object { [string]$_.suite })
        # the grant checks (Invardia 2026-11-07): every quick gate with a code change, whatever changed (Get-SIFastGateGrantChecks)
        GrantChecks = $(if ($j.PSObject.Properties['grantChecks'] -and $j.grantChecks) { [pscustomobject]@{
            Suites = @($j.grantChecks.suites | Where-Object { $_ } | ForEach-Object { [string]$_ })
            Dotnet = @($j.grantChecks.dotnet | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Project = [string]$_.project; Classes = @($_.classes | ForEach-Object { [string]$_ }) } }) } } else { $null })
        Hubs     = @($j.hubs | Where-Object { $_ } | ForEach-Object { [string]$_.path })
        # #1762: the scan guards -- a tree walker with an allow-list runs when a changed file is in what it scans (Get-SIQuickGateScanGuards)
        ScanGuards = @($(if ($j.PSObject.Properties['scanGuards']) { $j.scanGuards }) | Where-Object { $_ -and "$($_.suite)".Trim() } | ForEach-Object { [pscustomobject]@{ Suite = [string]$_.suite; Scans = [string]$_.scans; When = $(if ($_.PSObject.Properties['when']) { [string]$_.when } else { '' }); Why = [string]$_.why } })
        # RELEASE-FLOW-2: the suites never in a quick gate, each with its reason (Remove-SIFastGateNotInGate)
        NotInGate = @($(if ($j.PSObject.Properties['notInGate']) { $j.notInGate }) | Where-Object { $_ -and "$($_.suite)".Trim() } | ForEach-Object { [pscustomobject]@{ Suite = [string]$_.suite; Why = [string]$_.why } })
        # framework SCRIPT-PARSE-1: the tracked scripts the parse step leaves out, each with its reason (tests\_SIGateScriptParse.ps1)
        ParseExclude = @($(if ($j.PSObject.Properties['scriptParse'] -and $j.scriptParse -and $j.scriptParse.PSObject.Properties['exclude']) { $j.scriptParse.exclude }) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ path = [string]$_.path; why = [string]$_.why } })
        Quick    = [pscustomobject]@{
            BroadOver = $(if ($j.quick -and $j.quick.broadOver) { [int]$j.quick.broadOver } else { 3 })
            NamedMax  = $(if ($j.quick -and $j.quick.namedMax) { [int]$j.quick.namedMax } else { 3 })
            HubLoads  = $(if ($j.quick -and $j.quick.hubLoads) { [int]$j.quick.hubLoads } else { 20 })
            Throttle  = $(if ($j.quick -and $j.quick.throttle) { [int]$j.quick.throttle } else { 12 })
            # TEST-FAST (owner 2026-11-02): no time limit -- a suite silent this long is HUNG (5 min); the gate's TARGET (10 min)
            HangSeconds       = $(if ($j.quick -and $j.quick.PSObject.Properties['hangSeconds'] -and [int]$j.quick.hangSeconds -gt 0) { [int]$j.quick.hangSeconds } else { 300 })
            TargetSeconds     = $(if ($j.quick -and $j.quick.PSObject.Properties['targetSeconds'] -and [int]$j.quick.targetSeconds -gt 0) { [int]$j.quick.targetSeconds } else { 600 })
            DotnetMaxClasses  = $(if ($j.quick -and $j.quick.dotnetMaxClasses) { [int]$j.quick.dotnetMaxClasses } else { 15 })
        }
        Solution = [string]$j.dotnet.solution
        Tests    = [string]$j.dotnet.tests
        DotnetFilter = @($j.dotnetFilter | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Project = [string]$_.project; Source = [string]$_.source; Tests = [string]$_.tests; Always = @($_.always | ForEach-Object { [string]$_ })
                                                                                                    Related = @($_.related | ForEach-Object { [string]$_ }); Shared = @($_.shared | ForEach-Object { [string]$_ }) } })
    }
}
function Remove-SIFastGateComments {
    # PURE. PowerShell text without its block comments and its whole-line comments.
    param([AllowEmptyString()][string]$Text)
    $t = [regex]::Replace([string]$Text, '(?s)<' + '#.*?#' + '>', '')
    (@($t -split "`r?`n" | Where-Object { -not $_.TrimStart().StartsWith('#') })) -join "`n"
}

function Get-SIFastGateKeys {
    <#
        PURE. What a suite would write to name a file: its file name, whatever its length, and its name without the extension
        (8+ characters). A file name under 6 characters counts only as a whole name (Get-SIFastGateKeyPattern): 'ui.js' is
        not in 'gui.js' -- until 3.1.122 such a name was left out, and nothing was ever selected for that file.
    #>
    param([Parameter(Mandatory)][string]$RelativePath)
    $leaf = ($RelativePath -split '/')[-1]
    $keys = New-Object System.Collections.Generic.List[string]
    if ($leaf) { $keys.Add($leaf) }
    $stem = [IO.Path]::GetFileNameWithoutExtension($leaf)
    if ($stem.Length -ge 8 -and $stem -ne $leaf) { $keys.Add($stem) }
    $keys.ToArray()
}

function Get-SIFastGateKeyPattern {
    <# PURE. The regex that finds a key of Get-SIFastGateKeys in a text (use it ignoring case): under 6 characters only as a whole file name. #>
    param([Parameter(Mandatory)][string]$Key)
    if ($Key.Length -lt 6) { '(?<![\w.-])' + [regex]::Escape($Key) + '(?![\w-])' } else { [regex]::Escape($Key) }
}

function Test-SIFastGateNames {
    <# PURE. Does -Text name one of -Keys (Get-SIFastGateKeys)? #>
    param([AllowEmptyString()][string]$Text, [string[]]$Keys = @())
    foreach ($k in $Keys) {
        if ($Text.IndexOf($k, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        if ($k.Length -ge 6 -or [regex]::IsMatch($Text, (Get-SIFastGateKeyPattern -Key $k), 'IgnoreCase')) { return $true }
    }
    $false
}

function Get-SIFastGateSelection {
    <#
        PURE (given the texts). -Changed: relative paths ('/'). -SuiteText: suite name -> text. -CodeText: relative path ->
        text of every PowerShell file (the one-hop index). Returns @{ Suites (name -> reason); Dotnet (project -> reason);
        Unmapped (paths nothing covered); OverBudget (name -> reason: covering suites a -Hotfix runs although they pass
        its budget); Dropped (always empty: no covering suite is ever left out -- kept for older readers) }.

        -Hotfix (#416, operator 2026-10-09: "a simple fix in si and pim must take max 15 min before it is released"): only
        the suites that COVER the changed files -- a changed suite, the explicit map, a suite that names the file; one hop /
        the folder only for a path nothing names -- plus the fixed SMOKE set (map.smoke) instead of the safety list. A hub
        file is named by dozens of suites (Invoke-RiskAnalysis.ps1: 70), so the covering suites are RANKED -- a changed
        suite, a suite named after the file (SI-FastRoll.ps1 -> SIv3-FastRoll.Tests.ps1), the explicit map, then by how
        often the suite names the file -- and counted against -BudgetSeconds of measured seconds (-Seconds); a suite over
        -SuiteMaxSeconds counts as over the budget unless it is the file's own. EVERY covering suite runs (owner
        2026-10-09: no nightly run any more, so a suite left out would never run): what does not fit the budget is
        selected all the same and named in OverBudget, so the gate can say why it took longer.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Changed, [Parameter(Mandatory)][hashtable]$SuiteText,
          [Parameter(Mandatory)]$Map, [hashtable]$CodeText = @{}, [switch]$NoSafety,
          [switch]$Hotfix, [hashtable]$Seconds = @{}, [double]$BudgetSeconds = 300, [double]$SuiteMaxSeconds = 120)
    if ($Hotfix) { return (Get-SIFastGateHotfixSelection -Changed $Changed -SuiteText $SuiteText -Map $Map -CodeText $CodeText -NoSafety:$NoSafety -Seconds $Seconds -BudgetSeconds $BudgetSeconds -SuiteMaxSeconds $SuiteMaxSeconds) }
    $suites = [ordered]@{}; $dotnet = [ordered]@{}; $unmapped = New-Object System.Collections.Generic.List[string]
    $add = { param($name, $why) if ($SuiteText.ContainsKey($name) -and -not $suites.Contains($name)) { $suites[$name] = $why } }
    $byKey = {
        param([string[]]$keys)
        $hit = New-Object System.Collections.Generic.List[string]
        foreach ($s in $SuiteText.Keys) { if (Test-SIFastGateNames -Text $SuiteText[$s] -Keys $keys) { $hit.Add($s) } }
        $hit.ToArray()
    }
    foreach ($p in $Changed) {
        $rel = ($p -replace '\\', '/').TrimStart('/')
        $leaf = ($rel -split '/')[-1]
        $covered = $false
        if ($rel -match '^tests/pester/[^/]+\.Tests\.ps1$') { & $add $leaf 'changed suite'; $covered = $true }
        foreach ($m in @($Map.Explicit)) {
            $mm = [regex]::Match($rel, $m.Pattern)
            if (-not $mm.Success) { continue }
            foreach ($s in $m.Suites) { & $add $s ("explicit map: $rel") }
            foreach ($d in $m.Dotnet) { $dn = $d; if ($dn -eq '${p}') { $dn = $mm.Groups['p'].Value }; if (-not $dotnet.Contains($dn)) { $dotnet[$dn] = "explicit map: $rel" } }
            $covered = $true
        }
        if ($rel -match '^tests/pester/[^/]+\.Tests\.ps1$') { continue }
        # an EXCLUSIVE explicit entry decides alone (a document is named by dozens of suites that test something else)
        if (@(@($Map.Explicit) | Where-Object { $_.PSObject.Properties['Exclusive'] -and $_.Exclusive -and $rel -match $_.Pattern }).Count) { continue }
        $keys = @(Get-SIFastGateKeys -RelativePath $rel)
        $direct = if ($keys.Count) { @(& $byKey $keys) } else { @() }
        foreach ($s in $direct) { & $add $s ("names {0}" -f $leaf) }
        if ($direct.Count) { $covered = $true }
        # one hop: a PowerShell file that loads the changed file -> the suites that name THAT file
        if ($keys.Count -and $rel -match '\.(ps1|psm1|psd1|yaml|yml|json|csv|sql)$') {
            foreach ($c in $CodeText.Keys) {
                if ($c -eq $rel) { continue }
                if (-not (Test-SIFastGateNames -Text $CodeText[$c] -Keys $keys)) { continue }
                $hop = @(Get-SIFastGateKeys -RelativePath $c)
                if (-not $hop.Count) { continue }
                foreach ($s in @(& $byKey $hop)) { & $add $s ("names {0}, which loads {1}" -f ($c -split '/')[-1], $leaf); $covered = $true }
            }
        }
        if ($covered) { continue }
        # nothing names it: the suites of its folder (a suite naming a file next to it), then the parent folder
        $dir = if ($rel.Contains('/')) { $rel.Substring(0, $rel.LastIndexOf('/')) } else { '' }
        while (-not $covered) {
            $siblings = @($CodeText.Keys | Where-Object { $_ -ne $rel -and $_.StartsWith($(if ($dir) { $dir + '/' } else { '' })) -and $(if ($dir) { $true } else { -not $_.Contains('/') }) })
            foreach ($sib in $siblings) {
                $sk = @(Get-SIFastGateKeys -RelativePath $sib)
                if (-not $sk.Count) { continue }
                foreach ($s in @(& $byKey $sk)) { & $add $s ("folder of {0} (names {1})" -f $leaf, ($sib -split '/')[-1]); $covered = $true }
            }
            if ($covered -or -not $dir) { break }
            $dir = if ($dir.Contains('/')) { $dir.Substring(0, $dir.LastIndexOf('/')) } else { '' }
        }
        if (-not $covered) { $unmapped.Add($rel) }
    }
    if (-not $NoSafety) {
        foreach ($s in @($Map.Safety)) { & $add $s 'safety (always on)' }
        # the FULL cycle carries the hotfix smoke set too (it is a subset of the safety list today; kept explicit)
        foreach ($s in @(if ($Map.PSObject.Properties['Smoke']) { $Map.Smoke })) { & $add $s 'smoke (always on)' }
    }
    [pscustomobject]@{ Suites = $suites; Dotnet = $dotnet; Unmapped = $unmapped.ToArray(); OverBudget = [ordered]@{}; Dropped = [ordered]@{} }
}

function Get-SIFastGateOwnSuite {
    <# PURE. Is -Suite named after the changed file (SI-FastRoll.ps1 -> SIv3-FastRoll.Tests.ps1)? The SI-/SIv3-/verb prefixes are dropped; 6+ characters. #>
    param([Parameter(Mandatory)][string]$Suite, [Parameter(Mandatory)][string]$RelativePath)
    $norm = { param([string]$x) ($x -replace '\.Tests\.ps1$', '' -replace '\.[A-Za-z0-9]+$', '' -replace '^(SIv3-|SI-)', '' -replace '^(Invoke|Get|Set|New|Start|Test|Update|Publish|Build)-', '' -replace '[^A-Za-z0-9]', '').ToLowerInvariant() }
    $f = & $norm (($RelativePath -split '/')[-1]); $s = & $norm $Suite
    if ($f.Length -lt 6 -or $s.Length -lt 6) { return $false }
    $s.StartsWith($f) -or $f.StartsWith($s)
}

function Get-SIFastGateHotfixSelection {
    <# PURE. The -Hotfix selection (Get-SIFastGateSelection -Hotfix explains it). #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Changed, [Parameter(Mandatory)][hashtable]$SuiteText,
          [Parameter(Mandatory)]$Map, [hashtable]$CodeText = @{}, [switch]$NoSafety, [hashtable]$Seconds = @{}, [double]$BudgetSeconds = 300, [double]$SuiteMaxSeconds = 120)
    $rxKey = @{}
    $dotnet = [ordered]@{}; $unmapped = New-Object System.Collections.Generic.List[string]
    # candidate -> rank (0 changed suite, 1 named after the file, 2 explicit map, 3 names the file, 4 one hop / folder), score, why, paths
    $cand = @{}
    $note = {
        param([string]$name, [int]$rank, [int]$score, [string]$why, [string]$path)
        if (-not $SuiteText.ContainsKey($name)) { return }
        if (-not $cand.ContainsKey($name)) { $cand[$name] = [pscustomobject]@{ Name = $name; Rank = $rank; Score = $score; Why = $why; Paths = (New-Object System.Collections.Generic.List[string]) } }
        $c = $cand[$name]
        if ($rank -lt $c.Rank -or ($rank -eq $c.Rank -and $score -gt $c.Score)) { $c.Rank = $rank; $c.Score = $score; $c.Why = $why }
        if (-not $c.Paths.Contains($path)) { $c.Paths.Add($path) }
    }
    $count = { param([string]$text, [string[]]$keys) $n = 0; foreach ($k in $keys) { if (-not $rxKey.ContainsKey($k)) { $rxKey[$k] = Get-SIFastGateKeyPattern -Key $k }; $n += [regex]::Matches($text, $rxKey[$k], 'IgnoreCase').Count }; $n }
    $sec = { param($x) if ($Seconds.ContainsKey($x) -and $Seconds[$x] -gt 0) { [double]$Seconds[$x] } else { 20.0 } }
    foreach ($p in $Changed) {
        $rel = ($p -replace '\\', '/').TrimStart('/')
        $leaf = ($rel -split '/')[-1]
        $found = $false
        if ($rel -match '^tests/pester/[^/]+\.Tests\.ps1$') { & $note $leaf 0 0 'changed suite' $rel; $found = $true }
        foreach ($m in @($Map.Explicit)) {
            $mm = [regex]::Match($rel, $m.Pattern)
            if (-not $mm.Success) { continue }
            foreach ($s in $m.Suites) { & $note $s 2 0 ("explicit map: $rel") $rel }
            foreach ($d in $m.Dotnet) { $dn = $d; if ($dn -eq '${p}') { $dn = $mm.Groups['p'].Value }; if (-not $dotnet.Contains($dn)) { $dotnet[$dn] = "explicit map: $rel" } }
            $found = $true
        }
        if ($rel -match '^tests/pester/[^/]+\.Tests\.ps1$') { continue }
        if (@(@($Map.Explicit) | Where-Object { $_.PSObject.Properties['Exclusive'] -and $_.Exclusive -and $rel -match $_.Pattern }).Count) { continue }
        $keys = @(Get-SIFastGateKeys -RelativePath $rel)
        if ($keys.Count) {
            foreach ($s in $SuiteText.Keys) {
                $n = & $count $SuiteText[$s] $keys
                if (-not $n) { continue }
                $own = Get-SIFastGateOwnSuite -Suite $s -RelativePath $rel
                & $note $s $(if ($own) { 1 } else { 3 }) $n $(if ($own) { "named after $leaf" } else { "names $leaf ($n x)" }) $rel
                $found = $true
            }
        }
        if ($found) { continue }
        # nothing names it: one hop (a script that loads it), then the folder -- as the full cycle does
        $one = Get-SIFastGateSelection -Changed @($rel) -SuiteText $SuiteText -Map ([pscustomobject]@{ Safety = @(); Explicit = @() }) -CodeText $CodeText -NoSafety
        foreach ($k in $one.Suites.Keys) { & $note $k 4 0 $one.Suites[$k] $rel; $found = $true }
        if (-not $found) { $unmapped.Add($rel) }
    }
    # rank, then count against the budget: what fits first, then EVERY other covering suite too (no nightly run any more --
    # a suite left out here would never run), each named in OverBudget with its measured seconds
    $order = @($cand.Values | Sort-Object -Property @{ Expression = { $_.Rank } }, @{ Expression = { $_.Score }; Descending = $true }, @{ Expression = { & $sec $_.Name } }, @{ Expression = { $_.Name } })
    $suites = [ordered]@{}; $over = [ordered]@{}; $used = 0.0
    foreach ($c in $order) {
        $x = & $sec $c.Name
        $fits = ($c.Rank -eq 0) -or (($used + $x -le $BudgetSeconds) -and ($x -le $SuiteMaxSeconds -or $c.Rank -le 1))
        if ($fits) { $suites[$c.Name] = $c.Why; $used += $x }
    }
    foreach ($c in $order) {
        if ($suites.Contains($c.Name)) { continue }
        $x = & $sec $c.Name
        $suites[$c.Name] = $c.Why + ' (over the hotfix budget -- it covers the change, so it runs)'
        $over[$c.Name] = ("{0} s measured; {1}" -f [Math]::Round($x, 1), $c.Why)
        $used += $x
    }
    if (-not $NoSafety) { foreach ($s in @(if ($Map.PSObject.Properties['Smoke']) { $Map.Smoke })) { if ($SuiteText.ContainsKey($s) -and -not $suites.Contains($s)) { $suites[$s] = 'smoke (always on)' } } }
    [pscustomobject]@{ Suites = $suites; Dotnet = $dotnet; Unmapped = $unmapped.ToArray(); OverBudget = $over; Dropped = [ordered]@{} }
}

function Get-SIQuickGateLoads {
    <# PURE. How many OTHER SI code files does -RelativePath's own code name (by file name / stem)? A hub loads 20+. #>
    param([Parameter(Mandatory)][string]$RelativePath, [hashtable]$CodeText = @{})
    if (-not $CodeText.ContainsKey($RelativePath)) { return 0 }
    $t = [string]$CodeText[$RelativePath]; $n = 0
    foreach ($c in $CodeText.Keys) {
        if ($c -eq $RelativePath) { continue }
        if (Test-SIFastGateNames -Text $t -Keys @(Get-SIFastGateKeys -RelativePath $c)) { $n++ }
    }
    $n
}

function Test-SIQuickGateTextReader {
    <#
        PURE. Does a suite READ -RelativePath's TEXT (owner 2026-10-25: three suites asserted on lines of the hub
        Invoke-RiskAnalysis.ps1 through IndexOf, the hub rule did not select them, and a reshaped line went unseen for a
        release)? Yes when a code line (not a comment) names the file (its path or file name) together with a read --
        Get-Content, [IO.File]::ReadAllText / ReadAllLines / ReadAllBytes, Select-String, the parser's ParseFile /
        ParseInput, Get-FileHash -- or assigns a variable that such a read takes later. Dot-sourcing it is a LOAD, not a read.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$RelativePath)
    $leaf = ($RelativePath -split '/')[-1]
    if ($Text.IndexOf($leaf, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
    $read = '(Get-Content|ReadAllText|ReadAllLines|ReadAllBytes|Select-String|ParseFile|ParseInput|Get-FileHash)'
    $esc = [regex]::Escape($leaf); $vars = New-Object System.Collections.Generic.List[string]
    foreach ($l in ($Text -split "`r?`n")) {
        if ($l.TrimStart().StartsWith('#') -or $l -notmatch $esc) { continue }
        if ($l -match $read) { return $true }
        $m = [regex]::Match($l, '^\s*\$(?:script:|global:)?(\w+)\s*=')
        if ($m.Success) { $vars.Add($m.Groups[1].Value) }
    }
    foreach ($v in $vars) { if ([regex]::IsMatch($Text, $read + '[^\r\n]*\$(?:script:|global:)?' + [regex]::Escape($v) + '\b')) { return $true } }
    $false
}

function Get-SIQuickGateNeedles {
    <#
        PURE. The texts a suite LOOKS FOR: its string literals (the PowerShell tokenizer's own, so an apostrophe in a comment
        never shifts them), -MinLength characters or more, without $( ) inside, and never the file's own name or path.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [string]$Leaf = '', [int]$MinLength = 12, [hashtable]$Ignore = @{})
    $n = New-Object System.Collections.Generic.List[string]; $seen = New-Object System.Collections.Generic.HashSet[string]
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tok, [ref]$err)
    foreach ($k in @($tok)) {
        if ($k -isnot [System.Management.Automation.Language.StringToken]) { continue }
        if ($k -is [System.Management.Automation.Language.StringExpandableToken] -and @($k.NestedTokens).Count) { continue }
        $s = [string]$k.Value
        if ($s.Length -lt $MinLength) { continue }
        if ($Leaf -and ($s -eq $Leaf -or $s.EndsWith($Leaf, [StringComparison]::OrdinalIgnoreCase) -or $s.EndsWith(($Leaf -replace '\.[^.]+$', ''), [StringComparison]::OrdinalIgnoreCase))) { continue }
        # a PowerShell word every script has (ForEach-Object, SilentlyContinue) says nothing about what the suite reads
        if ($Ignore.ContainsKey($s)) { continue }
        # and a bare .NET type name (System.Collections.Generic.List[string]) neither
        if ($s -match '^\[?System\.[\w.]+(\[[\w.,\s\[\]]*\])?\]?$') { continue }
        if ($seen.Add($s)) { $n.Add($s) }
    }
    $n.ToArray()
}

function Get-SIQuickGateCommonWords {
    <#
        The PowerShell words that say nothing about what a suite reads: every cmdlet name of this session (ForEach-Object,
        Where-Object, Select-Object ...) and the common enum values. A needle that is one of them is not used (measured:
        'ForEach-Object' / 'Where-Object' selected suites that read nothing the change touched). Case-insensitive keys.
    #>
    $h = @{}
    foreach ($c in @(Get-Command -CommandType Cmdlet -ErrorAction SilentlyContinue)) { $h[[string]$c.Name] = $true }
    foreach ($w in 'SilentlyContinue', 'OrdinalIgnoreCase', 'InvariantCulture', 'CurrentCulture', 'IgnoreCase', 'Multiline', 'Singleline', 'IgnorePatternWhitespace', 'ExplicitCapture', 'CultureInvariant', 'ExpandString', 'NoNewWindow') { $h[$w] = $true }
    $h
}

function Get-SIQuickGateTouchedFunctions {
    <# PURE. The functions (innermost) whose body holds a changed line: -OldLines in -OldText, -NewLines in -NewText. #>
    param([AllowEmptyString()][string]$OldText = '', [AllowEmptyString()][string]$NewText = '', [int[]]$OldLines = @(), [int[]]$NewLines = @())
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($pair in @(@{ T = $OldText; L = $OldLines }, @{ T = $NewText; L = $NewLines })) {
        if (-not $pair.T -or -not @($pair.L).Count) { continue }
        $ast = [System.Management.Automation.Language.Parser]::ParseInput([string]$pair.T, [ref]$null, [ref]$null)
        $fs = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
        foreach ($ln in @($pair.L)) {
            $best = $null
            foreach ($f in $fs) { if ($f.Extent.StartLineNumber -le $ln -and $f.Extent.EndLineNumber -ge $ln -and (-not $best -or ($f.Extent.EndLineNumber - $f.Extent.StartLineNumber) -lt ($best.Extent.EndLineNumber - $best.Extent.StartLineNumber))) { $best = $f } }
            if ($best -and -not $names.Contains($best.Name)) { $names.Add($best.Name) }
        }
    }
    $names.ToArray()
}

function Get-SIQuickGateTextReaders {
    <#
        PURE. THE TEXT-READER RULE (owner 2026-10-25, approved bound): a suite that READS a changed file's text
        (Test-SIQuickGateTextReader) is selected for that file -- hub, broad or narrow alike -- when the change can reach
        what it reads:
          * one of its own string literals (Get-SIQuickGateNeedles: 12+ characters, found at most -MaxInFile (10) times in
            the file, old or new; never a cmdlet name, a common enum word or a bare .NET type name) is in a CHANGED line,
            old or new side; or
          * it names a function whose body the change touches (Get-SIQuickGateTouchedFunctions).
        No cap: every such reader runs, each named with what matched. -Change $null = no diff is known (-Paths): EVERY reader
        is selected (the honest worst case). -Change: @{ Old (removed lines); New (added lines); OldLines; NewLines (their
        numbers); OldText; NewText (the file before / after) }. Returns an ordered name -> reason.
    #>
    param([Parameter(Mandatory)][string]$RelativePath, [Parameter(Mandatory)][hashtable]$SuiteText, $Change = $null,
          [int]$MinLength = 12, [int]$MaxInFile = 10, [hashtable]$NeedleCache = @{})
    $leaf = ($RelativePath -split '/')[-1]
    $out = [ordered]@{}
    $readers = @(@($SuiteText.Keys | Sort-Object) | Where-Object { Test-SIQuickGateTextReader -Text ([string]$SuiteText[$_]) -RelativePath $RelativePath })
    if (-not $readers.Count) { return $out }
    if ($null -eq $Change) {
        foreach ($s in $readers) { $out[$s] = ("reads {0}'s text (no diff known: every reader runs)" -f $leaf) }
        return $out
    }
    $changedText = (@(@($Change.Old) + @($Change.New) | ForEach-Object { [string]$_ })) -join "`n"
    $funcs = @(Get-SIQuickGateTouchedFunctions -OldText ([string]$Change.OldText) -NewText ([string]$Change.NewText) -OldLines @($Change.OldLines) -NewLines @($Change.NewLines))
    $short = { param([string]$x) $y = ($x -replace '\s+', ' ').Trim(); if ($y.Length -gt 70) { $y.Substring(0, 67) + '...' } else { $y } }
    foreach ($s in $readers) {
        $t = [string]$SuiteText[$s]
        if (-not $NeedleCache.ContainsKey('__common')) { $NeedleCache['__common'] = Get-SIQuickGateCommonWords }
        $ck = "$s|$leaf"
        if (-not $NeedleCache.ContainsKey($ck)) { $NeedleCache[$ck] = @(Get-SIQuickGateNeedles -Text $t -Leaf $leaf -MinLength $MinLength -Ignore $NeedleCache['__common']) }
        $why = ''
        if ($changedText) {
            foreach ($n in @($NeedleCache[$ck])) {
                if ($changedText.IndexOf($n, [StringComparison]::Ordinal) -lt 0) { continue }
                $inFile = [Math]::Max(([regex]::Matches([string]$Change.OldText, [regex]::Escape($n))).Count, ([regex]::Matches([string]$Change.NewText, [regex]::Escape($n))).Count)
                if ($inFile -gt $MaxInFile) { continue }
                $why = ("reads {0}'s text; the change touches '{1}'" -f $leaf, (& $short $n)); break
            }
        }
        if (-not $why) { foreach ($f in $funcs) { if ($t.IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $why = ("reads {0}'s text; the change is inside {1}, which it names" -f $leaf, $f); break } } }
        if ($why) { $out[$s] = $why }
    }
    $out
}

function Get-SIFastGateChangedLines {
    <#
        What changed INSIDE -RelativePath (relative to SOLUTIONS\SecurityInsight, '/') between -Base and the working tree
        (`git diff -U0 <Base> -- <path>`: the commits since Base and the uncommitted edits together): @{ Old; New; OldLines;
        NewLines; OldText; NewText } for Get-SIQuickGateTextReaders. A file new since Base: every line is new.
    #>
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$Base, [Parameter(Mandatory)][string]$RelativePath, [Parameter(Mandatory)][string]$SIRoot)
    $gp = 'SOLUTIONS/SecurityInsight/' + $RelativePath
    $disk = Join-Path $SIRoot ($RelativePath -replace '/', [IO.Path]::DirectorySeparatorChar)
    $newText = if (Test-Path -LiteralPath $disk -PathType Leaf) { [IO.File]::ReadAllText($disk) } else { '' }
    $oldText = (@(Invoke-SIGitText -RepoRoot $RepoRoot -Arguments @('show', ("{0}:{1}" -f $Base, $gp))) -join "`n"); if ($LASTEXITCODE) { $oldText = '' }
    $old = New-Object System.Collections.Generic.List[string]; $new = New-Object System.Collections.Generic.List[string]
    $oldLn = New-Object System.Collections.Generic.List[int]; $newLn = New-Object System.Collections.Generic.List[int]
    if (-not $oldText -and $newText) {
        $i = 0; foreach ($l in ($newText -split "`r?`n")) { $i++; $new.Add($l); $newLn.Add($i) }
    } else {
        foreach ($l in @(& git -C $RepoRoot -c core.quotepath=false diff -U0 --no-color --no-ext-diff $Base -- $gp 2>$null)) {
            $h = [regex]::Match($l, '^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')
            if ($h.Success) {
                $o = [int]$h.Groups[1].Value; $oc = if ($h.Groups[2].Success) { [int]$h.Groups[2].Value } else { 1 }
                $nw = [int]$h.Groups[3].Value; $nc = if ($h.Groups[4].Success) { [int]$h.Groups[4].Value } else { 1 }
                for ($k = 0; $k -lt $oc; $k++) { $oldLn.Add($o + $k) }; for ($k = 0; $k -lt $nc; $k++) { $newLn.Add($nw + $k) }
                continue
            }
            if ($l.StartsWith('---') -or $l.StartsWith('+++') -or $l.StartsWith('diff ') -or $l.StartsWith('index ')) { continue }
            if ($l.StartsWith('-')) { $old.Add($l.Substring(1)) } elseif ($l.StartsWith('+')) { $new.Add($l.Substring(1)) }
        }
    }
    $global:LASTEXITCODE = 0
    [pscustomobject]@{ Old = $old.ToArray(); New = $new.ToArray(); OldLines = $oldLn.ToArray(); NewLines = $newLn.ToArray(); OldText = $oldText; NewText = $newText }
}

function Get-SIQuickGateScanGuards {
    <#
        PURE. #1762 (2026-12-21; #1746 / #1750 / #1760 went red only in the nightly: no rule saw the two guards that walk the
        tree for a statement SHAPE and name no file): the scan guards (Map.ScanGuards, fast-gate.map.json scanGuards) a changed
        path selects -- its relative path ('/') matches the guard's Scans, and, when the guard gives When, a changed line that
        is not a comment (old or new side) matches When. -Change $null (no diff known) = every guard whose Scans matches (the
        honest worst case, as the text-reader rule). Returns an ordered suite -> reason.
    #>
    param([Parameter(Mandatory)][string]$RelativePath, [AllowEmptyCollection()][object[]]$Guards = @(), $Change = $null)
    $out = [ordered]@{}
    $ext = [IO.Path]::GetExtension($RelativePath).ToLowerInvariant()
    $cmt = switch ($ext) { { $_ -in '.ps1', '.psm1', '.psd1', '.yml', '.yaml' } { '^\s*#' } '.sql' { '^\s*--' } { $_ -in '.cs', '.js', '.ts', '.cshtml' } { '^\s*//' } default { '' } }
    $lines = $null
    if ($null -ne $Change) { $lines = @(@(@($Change.Old) + @($Change.New)) | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() -and -not ($cmt -and $_ -match $cmt) }) }
    $short = { param([string]$x) $y = ($x -replace '\s+', ' ').Trim(); if ($y.Length -gt 70) { $y.Substring(0, 67) + '...' } else { $y } }
    foreach ($g in @($Guards)) {
        if (-not $g -or -not $g.Suite -or -not $g.Scans -or -not [regex]::IsMatch($RelativePath, $g.Scans)) { continue }
        if (-not $g.When) { $out[$g.Suite] = ('scan guard: {0} is in what it scans' -f $RelativePath); continue }
        if ($null -eq $lines) { $out[$g.Suite] = ('scan guard: {0} is in what it scans (no diff known: every guard runs)' -f $RelativePath); continue }
        $hit = @($lines | Where-Object { [regex]::IsMatch($_, $g.When) } | Select-Object -First 1)
        if ($hit.Count) { $out[$g.Suite] = ('scan guard: {0} is in what it scans; the change touches "{1}"' -f $RelativePath, (& $short $hit[0])) }
    }
    $out
}

function Get-SIQuickGateSelection {
    <#
        PURE (given the texts). THE QUICK GATE's selection (owner 2026-10-13: "yes, build it the pim way"; PIM
        docs\TESTS.md 1c-iib; SI docs\TESTS.md "The quick gate"). Never "every suite that covers the path":

          - a CHANGED SUITE runs itself;
          - the EXPLICIT map (fast-gate.map.json): its suites / dotnet projects; an exclusive entry decides alone. kind doc
            (a document) -> its doc guards only; kind bump (VERSION, RELEASENOTES.md) -> only the suites that name it;
          - every other path: the suites that SEE it -- the suites that name it (file name / stem), or, when none does, the
            suites that name a script whose code names it (one hop):
              * a HUB (Map.Hubs, or its code names Map.Quick.HubLoads+ other SI code files) -> the core set + at most NamedMax
                suites NAMED AFTER it (owner 2026-10-13);
              * seen by at most Map.Quick.BroadOver (3) suites -> a NARROW file: those suites;
              * seen by more -> a BROAD file: at most Map.Quick.NamedMax (3) -- the suites NAMED AFTER the file first
                (Get-SIFastGateOwnSuite), then the ones that name it most often;
              * seen by none -> UNMAPPED: the core set (never everything) -- and named in Unmapped.
              * in EVERY case above: a suite that READS the file's text runs when the change reaches what it reads
                (Get-SIQuickGateTextReaders, owner 2026-10-25; -ChangedLines $null = every reader) -- TextReaders names them.
              * and in EVERY case a suite runs when the changed file is in what it reads (Get-SIGateReadSet, rules 1-5 and 7:
                tests\_SIGateReadSet.ps1) -- a document / release-bump file keeps its own guards alone.
          - THE CORE SET (Map.Core) whenever a path is not a document / release-bump file (or nothing changed at all).
        -Suites given by name (-Named) = exactly those + the core set, and -Changed is ignored.
        Returns @{ Suites (name -> reason); Dotnet (project -> reason); Unmapped; Broad (path -> suites that see it);
        Hubs (paths); Narrow (paths); Notes; Core (bool: the core set was added); HubLoaders (the suites that load a changed
        hub, selected or not); ReadSeconds (what working out the read set took) }.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Changed, [Parameter(Mandatory)][hashtable]$SuiteText,
          [Parameter(Mandatory)]$Map, [hashtable]$CodeText = @{}, [AllowEmptyCollection()][string[]]$Named = @(),
          # what changed inside each path (Get-SIFastGateChangedLines), for the text-reader rule; $null = no diff known
          # (-Paths): every suite that reads a changed file's text is selected
          [hashtable]$ChangedLines = $null,
          # the measured seconds of every suite (Get-SIGateMeasuredSeconds), for rule 5; $null = rule 5 is off
          [hashtable]$Seconds = $null,
          # tests: the read-set rules left out (the proof that each one is needed)
          [int[]]$WithoutRules = @(),
          # the test data the suites work from (Get-SIGateDataText)
          [hashtable]$DataText = @{})
    $rxKey = @{}; $readPaths = New-Object System.Collections.Generic.List[string]
    $needleCache = @{}; $textReaders = [ordered]@{}
    $q = if ($Map.PSObject.Properties['Quick'] -and $Map.Quick) { $Map.Quick } else { [pscustomobject]@{ BroadOver = 3; NamedMax = 3; HubLoads = 20 } }
    $hubList = @(if ($Map.PSObject.Properties['Hubs']) { $Map.Hubs })
    $suites = [ordered]@{}; $dotnet = [ordered]@{}; $unmapped = New-Object System.Collections.Generic.List[string]
    $broad = [ordered]@{}; $hubs = New-Object System.Collections.Generic.List[string]; $narrow = New-Object System.Collections.Generic.List[string]
    $notes = New-Object System.Collections.Generic.List[string]
    $add = { param($name, $why) if ($SuiteText.ContainsKey($name) -and -not $suites.Contains($name)) { $suites[$name] = $why } }
    $named = @($Named | Where-Object { $_ } | ForEach-Object { $n = "$_".Trim(); if ($n -like '*.Tests.ps1') { $n } else { "$n.Tests.ps1" } })
    $needCore = $true
    if ($named.Count) {
        foreach ($n in $named) { if ($SuiteText.ContainsKey($n)) { & $add $n '-Suites (named)' } else { $notes.Add("no suite named $n here") } }
        $Changed = @()
    } elseif ($Changed.Count) { $needCore = $false }
    $count = { param([string]$text, [string[]]$keys) $n = 0; foreach ($k in $keys) { if (-not $rxKey.ContainsKey($k)) { $rxKey[$k] = Get-SIFastGateKeyPattern -Key $k }; $n += [regex]::Matches($text, $rxKey[$k], 'IgnoreCase').Count }; $n }
    foreach ($p in $Changed) {
        $rel = ($p -replace '\\', '/').TrimStart('/')
        $leaf = ($rel -split '/')[-1]
        # #1762 THE SCAN GUARDS: a tree walker with an allow-list runs when the path is in what it scans (and the change
        # reaches its shape, where it names one) -- for EVERY changed path, a changed suite or a document included
        $sgChange = if ($null -ne $ChangedLines -and $ChangedLines.ContainsKey($rel)) { $ChangedLines[$rel] } else { $null }
        $sg = Get-SIQuickGateScanGuards -RelativePath $rel -Guards @(if ($Map.PSObject.Properties['ScanGuards']) { $Map.ScanGuards }) -Change $sgChange
        foreach ($s in $sg.Keys) { & $add $s $sg[$s] }
        if ($rel -match '^tests/pester/[^/]+\.Tests\.ps1$') { & $add $leaf 'changed suite'; $needCore = $true; $readPaths.Add($rel); continue }
        $hits = @(@($Map.Explicit) | Where-Object { [regex]::IsMatch($rel, $_.Pattern) })
        foreach ($m in $hits) {
            $mm = [regex]::Match($rel, $m.Pattern)
            foreach ($s in $m.Suites) { & $add $s ("explicit map: $rel") }
            foreach ($d in $m.Dotnet) { $dn = $d; if ($dn -eq '${p}') { $dn = $mm.Groups['p'].Value }; if (-not $dotnet.Contains($dn)) { $dotnet[$dn] = "explicit map: $rel" } }
        }
        $kinds = @($hits | ForEach-Object { if ($_.PSObject.Properties['Kind']) { "$($_.Kind)" } else { '' } })
        $isDocOrBump = $hits.Count -and -not @($kinds | Where-Object { $_ -notin 'doc', 'bump' }).Count
        if (-not $isDocOrBump) { $needCore = $true; $readPaths.Add($rel) }
        if (@($hits | Where-Object { $_.Exclusive }).Count) { continue }
        # the suites that SEE it: they name it; when none does, they name a script whose code names it (one hop)
        $keys = @(Get-SIFastGateKeys -RelativePath $rel)
        $direct = [ordered]@{}
        if ($keys.Count) { foreach ($s in @($SuiteText.Keys | Sort-Object)) { $n = & $count $SuiteText[$s] $keys; if ($n) { $direct[$s] = $n } } }
        $seen = [ordered]@{}; $via = 'names'
        foreach ($s in $direct.Keys) { $seen[$s] = ("names {0}" -f $leaf) }
        if (-not $seen.Count -and $keys.Count -and $rel -match '\.(ps1|psm1|psd1|yaml|yml|json|csv|sql)$') {
            $via = 'hop'
            foreach ($c in @($CodeText.Keys | Sort-Object)) {
                if ($c -eq $rel) { continue }
                if (-not (Test-SIFastGateNames -Text $CodeText[$c] -Keys $keys)) { continue }
                $hop = @(Get-SIFastGateKeys -RelativePath $c)
                if (-not $hop.Count) { continue }
                foreach ($s in @($SuiteText.Keys | Sort-Object)) {
                    if ($seen.Contains($s)) { continue }
                    if (Test-SIFastGateNames -Text $SuiteText[$s] -Keys $hop) { $seen[$s] = ("names {0}, which loads {1}" -f ($c -split '/')[-1], $leaf) }
                }
            }
        }
        # THE TEXT-READER RULE (owner 2026-10-25): a suite that READS this file's text runs when the change reaches what it
        # reads -- hub, broad or narrow alike (Get-SIQuickGateTextReaders; no diff known = every reader)
        $chg = if ($null -ne $ChangedLines -and $ChangedLines.ContainsKey($rel)) { $ChangedLines[$rel] } else { $null }
        $readers = Get-SIQuickGateTextReaders -RelativePath $rel -SuiteText $SuiteText -Change $chg -NeedleCache $needleCache
        foreach ($s in $readers.Keys) { & $add $s $readers[$s] }
        if ($readers.Count) {
            if (-not $textReaders.Contains($rel)) { $textReaders[$rel] = @($readers.Keys) }
            $notes.Add(("{0}: {1} suite(s) read its text and the change reaches what they read ({2})" -f $rel, $readers.Count, $(if ($null -eq $chg) { 'no diff known: every reader' } else { 'a changed line holds their text, or a touched function is one they name' })))
        }
        $isHub = ($hubList -contains $rel) -or ($rel -notmatch '^tests/' -and $CodeText.ContainsKey($rel) -and (Get-SIQuickGateLoads -RelativePath $rel -CodeText $CodeText) -ge $q.HubLoads)
        if ($isHub) {
            $hubs.Add($rel)
            # owner 2026-10-13: a hub ALSO runs the suites NAMED AFTER it -- at most NamedMax (3)
            $own = @(@($SuiteText.Keys | Sort-Object) | Where-Object { Get-SIFastGateOwnSuite -Suite $_ -RelativePath $rel } | Select-Object -First $q.NamedMax)
            foreach ($s in $own) { & $add $s ("named after {0} (a hub: {1} suites see it)" -f $leaf, $seen.Count) }
            $notes.Add(("{0} is a HUB (it loads {1}+ SI files; seen by {2} suites) -- the core set + the {3} suite(s) named after it" -f $rel, $q.HubLoads, $seen.Count, $own.Count))
            continue
        }
        if (-not $seen.Count) {
            if (-not $hits.Count) { $unmapped.Add($rel); $notes.Add(("no suite sees {0} -- the core set checks it" -f $rel)) }
            continue
        }
        if ($seen.Count -le $q.BroadOver) {
            $narrow.Add($rel)
            foreach ($s in $seen.Keys) { & $add $s $seen[$s] }
            continue
        }
        # BROAD: at most NamedMax -- named after the file first, then the ones that name it most often
        $broad[$rel] = $seen.Count
        $pick = New-Object System.Collections.Generic.List[string]
        foreach ($s in @($SuiteText.Keys | Sort-Object)) { if ($pick.Count -lt $q.NamedMax -and (Get-SIFastGateOwnSuite -Suite $s -RelativePath $rel)) { $pick.Add($s) } }
        foreach ($s in @($direct.Keys | Sort-Object -Property @{ Expression = { $direct[$_] }; Descending = $true }, @{ Expression = { $_ } })) {
            if ($pick.Count -ge $q.NamedMax) { break }
            if (-not $pick.Contains($s)) { $pick.Add($s) }
        }
        foreach ($s in $pick) { & $add $s $(if (Get-SIFastGateOwnSuite -Suite $s -RelativePath $rel) { "named after $leaf (a broad file: $($seen.Count) suites see it)" } else { "names $leaf $($direct[$s]) x (a broad file: $($seen.Count) suites see it)" }) }
        $notes.Add(("{0} is BROAD: {1} suites see it ({2}) -- the core set + {3} of them" -f $rel, $seen.Count, $(if ($via -eq 'hop') { 'through a script that loads it' } else { 'they name it' }), $pick.Count))
    }
    # THE READ SET (3.1.122): a suite runs when a changed file is in what it reads (tests\_SIGateReadSet.ps1)
    $rs = Get-SIGateReadSet -Changed $readPaths.ToArray() -SuiteText $SuiteText -CodeText $CodeText -DataText $DataText -ChangedLines $ChangedLines -Seconds $Seconds -Hubs @(@($hubs.ToArray()) + $hubList | Select-Object -Unique) -Without $WithoutRules
    foreach ($s in $rs.Suites.Keys) { & $add $s $rs.Suites[$s] }
    if ($rs.Unknown.Count) { $notes.Add(('{0} suite(s) have a folder walk that could not be worked out, so they run: {1}' -f $rs.Unknown.Count, (@($rs.Unknown.Keys) -join ', '))) }
    if ($needCore) { foreach ($s in @(if ($Map.PSObject.Properties['Core']) { $Map.Core })) { & $add $s 'core set (every quick gate)' } }
    [pscustomobject]@{ Suites = $suites; Dotnet = $dotnet; Unmapped = $unmapped.ToArray(); Broad = $broad; Hubs = $hubs.ToArray(); Narrow = $narrow.ToArray(); Notes = $notes.ToArray(); Core = [bool]$needCore; TextReaders = $textReaders
                       HubLoaders = @($rs.HubLoaders.Keys); ReadSeconds = $rs.Seconds }
}

function Get-SIFastGateExcludeTags {
    <#
        PURE. The Pester tags a run leaves out, comma-separated ('' = none). A public copy: PrivateRepo. The dev FAST gate:
        Nightly (slow by nature). EVERY gate -- dev, -Hotfix and -Full -- leaves out the scale benchmarks (tag Scale: the
        100,000-record measurements of SIv3-CiBuildSql; owner 2026-10-11: "dont run that 100000 test" -- they took two hours of
        a full run). They run only when asked for by name: -Scale (a deliberate measurement, never part of a release gate).
    #>
    param([string]$Scope = '', [switch]$Full, [switch]$Hotfix, [switch]$Scale)
    $t = @()
    if ($Scope -eq 'PublicCopy') { $t += 'PrivateRepo' }
    if (-not $Full -and -not $Hotfix) { $t += 'Nightly' }
    if (-not $Scale) { $t += 'Scale' }
    # Live: a test that reads the output of a real run on its host (never present on the test VM) -- left out of every gate
    # and named as not run, never counted as a pass or a skip
    $t += 'Live'
    # CertStore: a test that needs the Windows certificate store, which the test VM refuses over its remote session (#447)
    # and every gate runs there -- left out by tag and named as not run (owner 2026-11-03: "Leave out by tag"), never a skip
    $t += 'CertStore'
    $t -join ','
}
function Get-SIFastGateMarkup {
    <#
        PURE. What a test would write to expect the markup of the changed lines (-Change: Get-SIFastGateChangedLines) of a page
        (.cshtml), a script (.js) or a tag helper (...TagHelper.cs): every data- attribute (a script's dataset.rowKey is
        data-row-key), every tag of our own (<si-grid) and every tag with its first attribute (<tr data-key). A plain tag, and
        one with only class / id / style / type / href / src / name / value, says nothing: every page has it.
    #>
    param([Parameter(Mandatory)][string]$RelativePath, $Change)
    if ($null -eq $Change -or $RelativePath -notmatch '(\.cshtml|\.js|TagHelper\.cs)$') { return }
    $seen = New-Object System.Collections.Generic.HashSet[string]
    foreach ($l in @(@($Change.Old) + @($Change.New))) {
        foreach ($m in [regex]::Matches("$l", '(?<![\w-])data-[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?![\w-])')) { if ($seen.Add($m.Value)) { $m.Value } }
        foreach ($m in [regex]::Matches("$l", '\.dataset\.([a-z]\w*)')) { $v = 'data-' + ([regex]::Replace($m.Groups[1].Value, '[A-Z]', '-$0')).ToLowerInvariant(); if ($seen.Add($v)) { $v } }
        foreach ($m in [regex]::Matches("$l", '<([a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?:\s+([a-z][\w-]*))?(?=[\s=>/]|$)')) {
            $tag = $m.Groups[1].Value; $at = $m.Groups[2].Value
            $v = if ($at -and $at -notin 'class', 'id', 'style', 'type', 'href', 'src', 'name', 'value') { "<$tag $at" } elseif ($tag.Contains('-')) { "<$tag" } else { '' }
            if ($v -and $seen.Add($v)) { $v }
        }
    }
}

function Get-SIFastGateDotnetFilter {
    <#
        PURE. Which test classes of ONE test project cover the change (#416, 2026-10-09: the whole web suite -- ~4,000
        tests, 148 s on a loaded VM -- ran for every change, and one unrelated web test failed a release). Returns
        @{ Whole; Filter; Classes; Notes }: Whole = run the whole project (Filter ''); else Filter = the dotnet test
        --filter of Classes (the covering classes + -Always, the role matrix and the audit action list).

        For each changed path under -Related (other paths are not this project's):
          - a SHARED piece (-Shared regexes: Program.cs, the layout and shared partials, navigation, authorization, the
            project files) -> the WHOLE project;
          - a file of THIS test project: a *Tests class runs itself; a fake / fixture / anything else -> the WHOLE project;
            another test project's file -> nothing here;
          - a .cs / .cshtml source: the classes NAMED after it (its name without .cshtml / .cs and a trailing Service /
            Store / Model / Page / Repository / Controller, under -SourcePrefix), and the classes whose CODE names its class
            (-TestText) or, for a page, its route ("/Admin/Guards");
          - any other file (a config file, a stylesheet, a script): the classes whose code names the file.
        RULE 8 (3.1.122), never counted in -MaxClasses: a class that names a changed file that is no .cs / .cshtml (ui.js),
        and a class whose text holds a tag or attribute of a changed page, script or tag helper line (-ChangedLines;
        Get-SIFastGateMarkup).
        A change nothing names runs -Always only (the build still compiles it) and says so in Notes. More than
        -WholeOverShare of the classes picked -> the whole project (one run is as fast).
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Changed, [Parameter(Mandatory)][string]$SourcePrefix, [Parameter(Mandatory)][string]$TestPrefix,
          [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$TestClasses, [string[]]$Always = @(),
          [hashtable]$TestText = @{}, [string[]]$Related = @(), [string[]]$Shared = @(), [double]$WholeOverShare = 0.5,
          # a test FILE -> the test classes it declares (one file often holds several: GetStartedTests.cs holds GetStartedPageTests)
          [hashtable]$FileClasses = @{},
          # THE QUICK GATE (owner 2026-10-13: "never all 2,433 for a one-file change"): never the whole project -- a shared
          # piece or a fixture runs the classes that name it -- and at most -MaxClasses classes (+ -Always), in the order
          # found: a changed test class, a class named after the file, then a class whose code names it
          [switch]$NoWhole, [int]$MaxClasses = 0,
          # path -> what changed inside it (Get-SIFastGateChangedLines), for the expected markup of rule 8
          [hashtable]$ChangedLines = $null)
    $free = New-Object System.Collections.Generic.List[string]      # rule 8: these run whatever the cap
    $whole = { param($why) [pscustomobject]@{ Whole = $true; Filter = ''; Classes = @(); Notes = @($why) } }
    $pick = New-Object System.Collections.Generic.List[string]
    $pickAdd = { param([string]$c) if (-not @($pick | Where-Object { $_ -ieq $c }).Count) { $pick.Add($c) } }
    $notes = New-Object System.Collections.Generic.List[string]
    $named = {
        param([string[]]$keys, [switch]$Word)
        $hit = @()
        foreach ($cls in $TestClasses) {
            if ($cls -notmatch 'Tests$' -or -not $TestText.ContainsKey($cls)) { continue }
            foreach ($k in $keys) {
                if (-not $k) { continue }
                $rx = if ($Word) { '(?<![A-Za-z0-9_])' + [regex]::Escape($k) + '(?![A-Za-z0-9_])' } else { Get-SIFastGateKeyPattern -Key $k }
                if ([regex]::IsMatch([string]$TestText[$cls], $rx, 'IgnoreCase')) { $hit += $cls; break }
            }
        }
        $hit
    }
    $mine = @($Changed | ForEach-Object { ($_ -replace '\\', '/').TrimStart('/') } | Where-Object { $c = $_; @($Related | Where-Object { $c -like "$_*" }).Count -or $c -like "$SourcePrefix*" -or $c -like "$TestPrefix*" })
    foreach ($c in $mine) {
        $isShared = $false
        foreach ($rx in $Shared) { if ($c -match $rx) { $isShared = $true; break } }
        if ($isShared -and -not $NoWhole) { return (& $whole "a shared piece changed ($c) -- the whole project runs") }
        if ($isShared) { $notes.Add("a shared piece changed ($c) -- the quick gate runs the classes that name it + the always-on classes (the whole project only in a full run, on the owner's words)") }
        $leaf = ($c -split '/')[-1]
        if ($c -notlike "$TestPrefix*" -and $null -ne $ChangedLines -and $ChangedLines.ContainsKey($c)) {
            $mk = @(Get-SIFastGateMarkup -RelativePath $c -Change $ChangedLines[$c])
            if ($mk.Count) {
                $mrx = '(?i)(?<![\w-])(?:' + (@($mk | ForEach-Object { [regex]::Escape($_) -replace '\\ ', '\s+' }) -join '|') + ')(?![\w-])'
                $mh = @($TestClasses | Where-Object { $_ -match 'Tests$' -and $TestText.ContainsKey($_) -and [regex]::IsMatch([string]$TestText[$_], $mrx) })
                foreach ($h in $mh) { if (-not $free.Contains($h)) { $free.Add($h) } }
                if ($mh.Count) { $notes.Add(('rule 8: {0} class(es) expect markup a changed line of {1} holds ({2}): {3}' -f $mh.Count, $leaf, ((@($mk) | Select-Object -First 6) -join ', '), ($mh -join ', '))) }
            }
        }
        if ($c -like "$TestPrefix*") {
            $stem = $leaf -replace '\.cs$', ''
            if ($leaf -notmatch '\.cs$' -or $TestClasses -notcontains $stem -or $stem -notmatch 'Tests$') {
                if (-not $NoWhole) { return (& $whole "a shared test file changed ($leaf) -- the whole project runs") }
                $th = @(& $named @(Get-SIFastGateKeys -RelativePath $c) | Select-Object -Unique)
                if (-not $th.Count) { $th = @(& $named @($leaf -replace '\.cs$', '') -Word | Select-Object -Unique) }
                $notes.Add(("a shared test file changed ({0}) -- the quick gate runs the {1} class(es) that name it" -f $leaf, $th.Count))
                foreach ($h in $th) { & $pickAdd $h }
                continue
            }
            & $pickAdd $stem
            if ($FileClasses.ContainsKey($stem)) { foreach ($k in @($FileClasses[$stem])) { & $pickAdd $k } }
            continue
        }
        # another test project (a sibling of -TestPrefix): not this project's
        $testsRoot = ($TestPrefix.TrimEnd('/') -replace '/[^/]+$', '') + '/'
        if ($testsRoot.Length -gt 1 -and $c -like "$testsRoot*") { continue }
        $hits = @()
        if ($leaf -match '\.(cs|cshtml)$') {
            $full = $leaf -replace '\.cshtml\.cs$', '' -replace '\.(cs|cshtml)$', ''
            $stem = $full -replace '(Service|Store|Model|Page|Repository|Controller)$', ''
            if ($c -like "$SourcePrefix*" -and $stem.Length -ge 4) { $hits += @($TestClasses | Where-Object { $_.StartsWith($stem, [StringComparison]::OrdinalIgnoreCase) -and $_ -match 'Tests$' }) }
            # a page's class is <Name>Model; a generic page name (Index, Edit: every folder has one) is found by its route alone
            $generic = $full -in 'Index', 'Edit', 'Create', 'Delete', 'Details', 'Document', 'Documents', 'List' -or $full.Length -lt 5
            if (-not $generic) { $hits += @(& $named @($full, $(if ($leaf -like '*.cshtml*') { $full + 'Model' })) -Word) }
            if ($c -like "$($SourcePrefix)Pages/*") {
                $isIndex = $c -match '/Index\.cshtml(\.cs)?$'
                $route = '/' + ($c.Substring(($SourcePrefix + 'Pages/').Length) -replace '\.cshtml(\.cs)?$', '' -replace '/?Index$', '')
                if ($route.Length -gt 3) { $hits += @(& $named @(('"{0}"' -f $route), ('"{0}?' -f $route), $(if (-not $isIndex) { '"{0}/' -f $route }))) }
            }
        } else {
            $hits += @(& $named @(Get-SIFastGateKeys -RelativePath $c))
            foreach ($h in $hits) { if (-not $free.Contains($h)) { $free.Add($h) } }
            if ($hits.Count) { $notes.Add(('rule 8: {0} class(es) name {1}: {2}' -f $hits.Count, $leaf, ($hits -join ', '))) }
        }
        if (-not $hits.Count) { $notes.Add("no test class names $leaf -- the build and the always-on classes check it") }
        foreach ($h in $hits) { & $pickAdd $h }
    }
    if (-not $mine.Count -and -not $NoWhole) { return (& $whole 'no change of its own -- the whole project runs') }
    $total = @($TestClasses | Where-Object { $_ -match 'Tests$' }).Count
    if (-not $NoWhole -and $total -and ($pick.Count / $total) -gt $WholeOverShare) { return (& $whole ("{0} of {1} classes cover the change -- the whole project runs" -f $pick.Count, $total)) }
    if ($MaxClasses -gt 0 -and $pick.Count -gt $MaxClasses) {
        $notes.Add(("{0} classes cover the change -- the quick gate runs the first {1} (a changed test class, then the classes named after the file, then the ones whose code names it)" -f $pick.Count, $MaxClasses))
        $pick.RemoveRange($MaxClasses, $pick.Count - $MaxClasses)
    }
    foreach ($h in $free) { & $pickAdd $h }
    foreach ($a in $Always) { if ($TestClasses -contains $a) { & $pickAdd $a } }
    $list = $pick.ToArray(); [Array]::Sort($list, [StringComparer]::Ordinal)
    [pscustomobject]@{ Whole = $false; Filter = (@($list | ForEach-Object { 'FullyQualifiedName~' + $_ }) -join '|'); Classes = $list; Notes = $notes.ToArray() }
}
function Get-SIFastGateGrantChecks {
    <#
        PURE. THE GRANT CHECKS (Invardia 2026-11-07): what runs in EVERY quick gate that has a code change (-CodeChange: the
        quick selection's core rule -- a code or test change, not a document or a release bump alone), whatever changed --
        fast-gate.map.json grantChecks: the grant-list suites and, per web test project, the classes that compare the web
        app's writes with its grants. Returns @{ Suites (names); Dotnet (project -> class names) } -- both empty without a
        code change or without the map entry.
    #>
    param([Parameter(Mandatory)]$Map, [switch]$CodeChange)
    $out = [pscustomobject]@{ Suites = @(); Dotnet = [ordered]@{} }
    if (-not $CodeChange -or -not $Map.PSObject.Properties['GrantChecks'] -or -not $Map.GrantChecks) { return $out }
    $out.Suites = @($Map.GrantChecks.Suites | Where-Object { $_ })
    foreach ($d in @($Map.GrantChecks.Dotnet | Where-Object { $_ -and $_.Project })) { $out.Dotnet[[string]$d.Project] = @($d.Classes | Where-Object { $_ }) }
    $out
}

function Add-SIFastGateGrantClasses {
    <# PURE. The grant-check classes added to a project's dotnet plan (-Plan: Get-SIFastGateDotnetFilter's answer): -Only (the
       project runs for the grant checks alone) = exactly those classes; else added to the classes that run (a whole run
       already has them). #>
    param([Parameter(Mandatory)]$Plan, [string[]]$Classes = @(), [switch]$Only)
    $cls = @($Classes | Where-Object { $_ })
    if (-not $cls.Count) { return $Plan }
    if ($Only) { $list = @($cls | Sort-Object -Unique) }
    elseif ($Plan.Whole) { return $Plan }
    else { $list = @(@($Plan.Classes) + $cls | Where-Object { $_ } | Sort-Object -Unique) }
    $notes = @(@($Plan.Notes) + @('the grant checks run in every quick gate with a code change: ' + ($cls -join ', ')))
    [pscustomobject]@{ Whole = $false; Filter = (@($list | ForEach-Object { 'FullyQualifiedName~' + $_ }) -join '|'); Classes = $list; Notes = $notes }
}

function Get-SIFastGateBudget {
    <#
        PURE. THE 10-MINUTE TARGET of every release gate (TEST-FAST, owner 2026-11-02: "the purpose was to move things
        through as fast as possible and not to hard limit a process"): -TargetSeconds (600) for the quick / HOTFIX gate
        (the gate of every release, fix or feature) and the FAST (dev) gate alike; a full run (only the owner starts one)
        has none. A TARGET, NOT A LIMIT: over it the gate has still run to its end -- said PLAINLY ("OVER THE 10-MINUTE
        TARGET -- the run finished"), with WHAT TO SPLIT NEXT (-Slowest: the slowest items, 'name (seconds)'), and never a
        reason to stop or to leave a suite out: -OverBudget names the covering suites that made the gate longer.
    #>
    param([Parameter(Mandatory)][string]$Mode, [Parameter(Mandatory)][double]$Seconds, [AllowEmptyCollection()][string[]]$OverBudget = @(),
          [AllowEmptyCollection()][string[]]$Slowest = @(), [int]$TargetSeconds = 600)
    $b = if ($Mode -in 'quick', 'hotfix', 'fast') { [Math]::Max(1, $TargetSeconds) } else { 0 }
    if (-not $b) { return $null }
    $met = $Seconds -le $b
    $why = @($OverBudget | Where-Object { $_ })
    $next = @($Slowest | Where-Object { $_ } | Select-Object -First 3)
    $mins = [Math]::Round($b / 60.0, 1)
    $text = '{0} gate: {1:N0} s -- the target is {2} minutes: {3}' -f $Mode, $Seconds, $mins, $(if ($met) { 'met' } else { ('OVER THE {0}-MINUTE TARGET -- the run finished (a target, not a limit)' -f $mins) })
    if (-not $met -and $why.Count) { $text += (' (it took longer because {0} cover{1} the change)' -f ($why -join ', '), $(if ($why.Count -eq 1) { 's' } else { '' })) }
    if (-not $met -and $next.Count) { $text += ('; split next: {0}' -f ($next -join ', ')) }
    [pscustomobject]@{ Target = $b; Seconds = [int]$Seconds; Met = $met; SplitNext = $next; Text = $text }
}

function Stop-SIGateProcessTree {
    <#
        Ends a process the gate started AND every process it started (dotnet, MSBuild, a test host, a child pwsh) -- by the
        root's process id, never by name: the .NET runtime's own tree kill, Process.Kill($true), the same on Windows and on
        the Linux runner (framework 12.1 rule 3: child processes through .NET, never CIM / taskkill). Returns the process that
        was ended ("name (pid)"). Never throws.
    #>
    param([Parameter(Mandatory)][System.Diagnostics.Process]$Process)
    $name = ''; try { $name = [string]$Process.ProcessName } catch { }
    try { if (-not $Process.HasExited) { $Process.Kill($true) } } catch { }
    try { [void]$Process.WaitForExit(10000) } catch { }
    $global:LASTEXITCODE = 0
    @('{0} ({1})' -f $(if ($name) { $name } else { 'process' }), $Process.Id)
}

function Invoke-SIQuickGateRun {
    <#
        THE QUICK GATE's runner (owner 2026-10-13: "yes, build it the pim way"; PIM tests\_shared\Invoke-PimGate.ps1).
        -Items: @{ Name; Exe; Args (string[]); Kind } -- each runs in ITS OWN process (a Pester suite in its own pwsh, the
        web app's build + tests in one more), all at once up to -Throttle, every one with an EMPTY standard input (a
        prompt fails at once instead of waiting for a key over SSH).

        NO CLOCK ENDS AN ITEM (TEST-FAST, owner 2026-11-02: "not to hard limit a process where suddenly we cannot
        complete"). A HANG IS NOT TIME: an item whose output (its standard output and error files, and -- for the web
        app's part -- the files named in its Watch list) has not grown for -HangSeconds (300) is ENDED -- its whole process
        tree, by process id (Stop-SIGateProcessTree) -- and is State 'Hung' ("HUNG -- printed nothing for N min", by
        name); every other item carries on and its result stands. Every queued item starts; there is no whole-gate limit.
        One line the moment an item finishes (-OnFinish turns the finished item into its status text and colour), and
        every -ProgressSeconds (30, at most 30: TEST-PROGRESS-1) the clock time and what still runs. Returns one result per item: @{ Name; Kind; State
        (Done | Hung | StartFailed); Seconds; ExitCode; Note; Ended; Out; Err; Item }.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items, [Parameter(Mandatory)][string]$Work, [int]$Throttle = 12,
          [double]$HangSeconds = 300, [double]$ProgressSeconds = 30, [scriptblock]$OnFinish, [hashtable]$HangOverride = @{})
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $min = { param([double]$s) $m = [Math]::Max(0.1, [Math]::Round($s / 60, 1, [MidpointRounding]::AwayFromZero)); if ($m -eq [Math]::Floor($m)) { ([int]$m).ToString($inv) } else { $m.ToString('0.0', $inv) } }
    $clockText = { (Get-Date).ToString('HH:mm:ss', $inv) }
    $quote = { param([string]$v) if ($v -match '[\s"]') { '"' + ($v -replace '"', '\"') + '"' } else { $v } }
    New-Item -ItemType Directory -Force -Path $Work | Out-Null
    $noInput = Join-Path $Work 'no-input.txt'; [IO.File]::WriteAllText($noInput, '')
    $queue = New-Object System.Collections.Generic.Queue[object]; foreach ($i in $Items) { $queue.Enqueue($i) }
    $running = New-Object System.Collections.Generic.List[object]; $results = New-Object System.Collections.Generic.List[object]
    # TEST-PROGRESS-1: never more than 30 s between two progress lines (a larger or a non-positive value is 30)
    if ($ProgressSeconds -le 0 -or $ProgressSeconds -gt 30) { $ProgressSeconds = 30 }
    $clock = [Diagnostics.Stopwatch]::StartNew(); $nextProgress = $ProgressSeconds; $n = 0
    $finish = {
        param($r)
        $results.Add($r)
        $text = ''; $color = 'Gray'
        if ($OnFinish) { try { $f = & $OnFinish $r; if ($f) { $text = [string]$f.Text; if ($f.Color) { $color = [string]$f.Color } } } catch { $text = "(its result could not be read: $($_.Exception.Message))"; $color = 'Red' } }
        if ($r.State -ne 'Done') { $color = 'Red'; $text = $r.Note }
        Write-Host ("  [{0}] {1,7}s  {2}  {3}" -f (& $clockText), $r.Seconds.ToString('0.0', $inv), $r.Name, $text) -ForegroundColor $color
    }
    # how much the item has printed so far: its output + error files and any file it names in Watch (the web app's log)
    $printed = {
        param($r)
        $n = [long]0
        foreach ($f in @(@($r.Out, $r.Err) + @(if ($r.Item.PSObject.Properties['Watch']) { $r.Item.Watch }))) {
            if (-not $f) { continue }
            try { $fi = New-Object IO.FileInfo ([string]$f); if ($fi.Exists) { $n += $fi.Length } } catch { }
        }
        $n
    }
    while ($queue.Count -or $running.Count) {
        while ($queue.Count -and $running.Count -lt [Math]::Max(1, $Throttle)) {
            $it = $queue.Dequeue(); $n++
            $safe = ('{0:D3}-{1}' -f $n, ($it.Name -replace '[^A-Za-z0-9_.-]', '_'))
            $out = Join-Path $Work "$safe.out.log"; $err = Join-Path $Work "$safe.err.log"
            # an item's own environment (a Windows PowerShell 5.1 child must not inherit PowerShell 7's module path), restored at once
            $keepEnv = @{}
            if ($it.PSObject.Properties['Env'] -and $it.Env) { foreach ($k in @($it.Env.Keys)) { $keepEnv[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, [string]$it.Env[$k]) } }
            try {
                $p = Start-Process -FilePath $it.Exe -ArgumentList (@($it.Args | ForEach-Object { & $quote ([string]$_) }) -join ' ') -RedirectStandardInput $noInput -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -PassThru
                $null = $p.Handle   # keeps the exit code readable and the process id ours
                $running.Add([pscustomobject]@{ Item = $it; Process = $p; Watch = [Diagnostics.Stopwatch]::StartNew(); Out = $out; Err = $err; Printed = [long]0; Silent = [Diagnostics.Stopwatch]::StartNew() })
            } catch {
                & $finish ([pscustomobject]@{ Name = $it.Name; Kind = $it.Kind; State = 'StartFailed'; Seconds = 0.0; ExitCode = 1; Note = "could not be started: $($_.Exception.Message)"; Ended = @(); Out = $out; Err = $err; Item = $it })
            } finally { foreach ($k in @($keepEnv.Keys)) { [Environment]::SetEnvironmentVariable($k, $keepEnv[$k]) } }
        }
        foreach ($r in $running.ToArray()) {   # .ToArray(): @( ) around a List[object] throws "Argument types do not match"
            $sec = $r.Watch.Elapsed.TotalSeconds
            if ($r.Process.HasExited) {
                $r.Process.WaitForExit()
                [void]$running.Remove($r)
                & $finish ([pscustomobject]@{ Name = $r.Item.Name; Kind = $r.Item.Kind; State = 'Done'; Seconds = [Math]::Round($sec, 1); ExitCode = [int]$r.Process.ExitCode; Note = ''; Ended = @(); Out = $r.Out; Err = $r.Err; Item = $r.Item })
                continue
            }
            # A HANG IS NOT TIME: only an item that has printed NOTHING for -HangSeconds is ended -- however long it has run
            $now = & $printed $r
            if ($now -ne $r.Printed) { $r.Printed = $now; $r.Silent.Restart(); continue }
            # a named suite whose single long test waits on SQL Server may stay silent longer (fast-gate.map.json quick.hangSecondsBySuite)
            $lim = if ($HangOverride.ContainsKey([string]$r.Item.Name)) { [double]$HangOverride[[string]$r.Item.Name] } else { $HangSeconds }
            if ($lim -le 0 -or $r.Silent.Elapsed.TotalSeconds -lt $lim) { continue }
            $note = "HUNG -- printed nothing for $(& $min $lim) min (after $(& $min $sec) min of running)"
            $ended = @(Stop-SIGateProcessTree -Process $r.Process)
            [void]$running.Remove($r)
            & $finish ([pscustomobject]@{ Name = $r.Item.Name; Kind = $r.Item.Kind; State = 'Hung'; Seconds = [Math]::Round($sec, 1); ExitCode = 124; Note = "$note -- its process tree was ended ($($ended.Count) process(es))"; Ended = $ended; Out = $r.Out; Err = $r.Err; Item = $r.Item })
        }
        if ($running.Count -and $clock.Elapsed.TotalSeconds -ge $nextProgress) {
            $nextProgress = $clock.Elapsed.TotalSeconds + $ProgressSeconds
            $names = @($running | ForEach-Object { '{0} ({1}s)' -f $_.Item.Name, [int]$_.Watch.Elapsed.TotalSeconds })
            Write-Host ("  [{0}] still running ({1}): {2}{3}" -f (& $clockText), $running.Count, ($names -join ', '), $(if ($queue.Count) { "; waiting to start: $($queue.Count)" } else { '' })) -ForegroundColor DarkGray
        }
        if ($queue.Count -or $running.Count) { Start-Sleep -Milliseconds 200 }
    }
    $results.ToArray()
}

function Get-SIQuickGateSqlSuites {
    <#
        PURE. Which of the -Names suites run tests on a REAL local SQL Server (they read SI_TEST_LOCALSQL, probe the
        MSSQL$SQLEXPRESS service, or connect to .\SQLEXPRESS)? Their real-SQL tests SKIP without one -- and a skip is not a
        pass (owner 2026-10-25), so the gate waits for SQL before it starts them.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Names, [Parameter(Mandatory)][hashtable]$SuiteText)
    @($Names | Where-Object { $SuiteText.ContainsKey($_) -and [regex]::IsMatch([string]$SuiteText[$_], 'SI_TEST_LOCALSQL|MSSQL\$SQLEXPRESS|\.\\SQLEXPRESS') })
}

function Wait-SIQuickGateSql {
    <#
        THE GATE WAITS FOR SQL (owner 2026-10-25: "the gate waits for SQL Express (start it, probe SELECT 1), sets
        SI_TEST_LOCALSQL for every suite"). The test VM carries SQL Server Express (.\SQLEXPRESS, Windows auth, the runner
        sysadmin -- Invardia's Initialize-InvardiaTestVm.ps1), but a suite that checks the service while Pester loads it
        skips its real-SQL tests when the service is not up yet. So: the service is started when it is stopped, and
        SELECT 1 is asked every -EverySeconds until it answers or -TimeoutSeconds pass. Never answered = Ready $false, and the
        gate is NOT TESTED at once (said plainly, nothing green). The service, start, probe and sleep are injectable
        (-GetStatus / -Start / -Probe / -Sleep) for the gate's own tests. Returns @{ Ready; Server; Tries; Started; Text }.
    #>
    param([string]$Server = '.\SQLEXPRESS', [string]$ServiceName = 'MSSQL$SQLEXPRESS', [int]$TimeoutSeconds = 180, [int]$EverySeconds = 5,
          [scriptblock]$GetStatus, [scriptblock]$Start, [scriptblock]$Probe, [scriptblock]$Sleep,
          # the sign-in part of the connection: the runner's SQL login (tests\pester\_SITestSql.ps1) -- no Windows sign-in
          [string]$Auth = "$env:SI_TEST_SQL_AUTH".Trim())
    # the service is only looked at for a LOCAL SQL Express on Windows (the Linux runner's SQL is a sidecar: probed only)
    if (-not $GetStatus) { $GetStatus = { $s = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue; if ($s) { [string]$s.Status } else { '' } } }
    if (-not $Start) { $Start = { Start-Service -Name $ServiceName -ErrorAction Stop } }
    if (-not $Probe) {
        $Probe = {
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server=$Server;Database=master;$Auth;Connection Timeout=10;Pooling=false")
            try { $cn.Open(); $cmd = $cn.CreateCommand(); $cmd.CommandText = 'SELECT 1'; [int]$cmd.ExecuteScalar() -eq 1 } finally { $cn.Dispose() }
        }
    }
    if (-not $Sleep) { $Sleep = { Start-Sleep -Seconds $EverySeconds } }
    $local = $Server -match '^(\.|\(local\)|localhost|' + [regex]::Escape("$env:COMPUTERNAME") + ')\\SQLEXPRESS$'
    $started = $false; $startError = ''; $last = ''
    if ($local) {
        $st = "$(& $GetStatus)"
        if (-not $st) { return [pscustomobject]@{ Ready = $false; Server = $Server; Tries = 0; Started = $false; Text = ("SQL Server Express is not installed here (no service {0}) -- the real-SQL tests cannot run; the gate is NOT TESTED" -f $ServiceName) } }
        if ($st -ne 'Running') { try { & $Start; $started = $true } catch { $startError = $_.Exception.Message } }
    }
    $tries = [Math]::Max(1, [int][Math]::Ceiling($TimeoutSeconds / [double][Math]::Max(1, $EverySeconds)))
    for ($i = 1; $i -le $tries; $i++) {
        try { if (& $Probe) { return [pscustomobject]@{ Ready = $true; Server = $Server; Tries = $i; Started = $started; Text = ("SQL Server {0} answers SELECT 1 (try {1}{2})" -f $Server, $i, $(if ($started) { '; the service was started by the gate' } else { '' })) } } ; $last = 'SELECT 1 did not return 1' }
        catch { $last = (("$($_.Exception.Message)" -split "`r?`n")[0]).Trim() }
        if ($i -lt $tries) { & $Sleep }
    }
    [pscustomobject]@{ Ready = $false; Server = $Server; Tries = $tries; Started = $started
                       Text = ("SQL Server {0} did not answer SELECT 1 within {1} s ({2} tries; last: {3}{4}) -- the real-SQL tests cannot run; the gate is NOT TESTED" -f $Server, $TimeoutSeconds, $tries, $last, $(if ($startError) { "; starting $ServiceName failed: $startError" } else { '' })) }
}

function Get-SIQuickGateStatus {
    <#
        PURE. The gate's verdict from its items' outcomes (-Outcomes: @{ Name; State; Ok }). No clock stops a run any more
        (TEST-FAST, owner 2026-11-02), so there is no 'NOT TESTED' from time: an item that HUNG (printed nothing for 5
        minutes, State 'Hung') is RED BY NAME (Hung, and Stopped names it); any other item not Ok = 'FAIL' -- a suite with a
        SKIPPED test included (Skipped names it: a skip is not a pass, owner 2026-10-25); else 'PASS'. The Scale tests left
        out are said (ScaleTests, ScaleOnly), never counted green. TimedOut / NotRun stay as empty lists for older readers.
        Text is the log line.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Outcomes)
    $flag = { param($o, [string]$p) [bool]($o.PSObject.Properties[$p] -and $o.$p) }
    $hung = @($Outcomes | Where-Object { $_.State -eq 'Hung' } | ForEach-Object { $_.Name })
    # a SKIPPED test is not a pass (owner 2026-10-25): a suite with skips is named apart from the failed ones, and is red
    $skipped = @($Outcomes | Where-Object { $_.State -ne 'Hung' -and -not $_.Ok -and (& $flag $_ 'NotGreen') } | ForEach-Object { '{0} ({1} skipped)' -f $_.Name, $_.SkipCount })
    $red = @($Outcomes | Where-Object { $_.State -ne 'Hung' -and -not $_.Ok -and -not (& $flag $_ 'NotGreen') } | ForEach-Object { $_.Name })
    # the Scale benchmarks run on demand only (owner rule): said, never counted as green
    $scale = @($Outcomes | Where-Object { & $flag $_ 'ScaleOnly' } | ForEach-Object { $_.Name })
    $scaleTests = 0; foreach ($o in $Outcomes) { if ($o.PSObject.Properties['ScaleNotRun']) { $scaleTests += [int]$o.ScaleNotRun } }
    $status = if ($hung.Count -or $red.Count -or $skipped.Count) { 'FAIL' } else { 'PASS' }
    $parts = @()
    if ($hung.Count) { $parts += ('HUNG (printed nothing, ended): ' + ($hung -join ', ')) }
    if ($red.Count) { $parts += ('RED: ' + ($red -join ', ')) }
    if ($skipped.Count) { $parts += ('SKIPPED (a skip is not a pass): ' + ($skipped -join ', ')) }
    $scaleText = if ($scaleTests) { '; {0} test(s) not run (Scale, on demand){1}' -f $scaleTests, $(if ($scale.Count) { ' -- ' + ($scale -join ', ') + ' not run at all' } else { '' }) } else { '' }
    $text = switch ($status) {
        'FAIL' { 'FAIL -- ' + ($parts -join '; ') + $scaleText }
        default { 'PASS -- {0} of {0} green{1}' -f (@($Outcomes).Count - $scale.Count), $scaleText }
    }
    [pscustomobject]@{ Status = $status; Stopped = $hung; Hung = $hung; TimedOut = @(); NotRun = @(); Red = $red; Skipped = $skipped; ScaleOnly = $scale; ScaleTests = $scaleTests; Text = $text }
}

function Get-SIQuickGateItemOutcome {
    <#
        One finished item of Invoke-SIQuickGateRun, read from its result file: a Pester suite (tests\pester\_Invoke-GateShard.ps1
        JSON: Passed / Failed / LoadFailures / Error / Containers) or the web app's part (tests\pester\_Invoke-GateDotnet.ps1
        JSON: Build / Projects). Ok only when it ran to its end and every count is green: a suite that wrote no result, failed
        to LOAD (0 tests ran) or failed a test is red; a stopped item is red by its State. A suite with a SKIPPED test is
        NOT GREEN (NotGreen; owner 2026-10-25: a skip is not a pass); the tests an excluded tag left out are counted per tag
        (NotRunByTag, ScaleNotRun) and a suite of only Scale tests is ScaleOnly ("NOT RUN (Scale, on demand)"). Returns
        @{ Name; Kind; State; Ok; Seconds; Passed; Failed; Skipped; Total; Failures; LoadFailures; Broken; Containers; Dotnet;
        Skips; NotRunUnexplained; NotRunByTag; ScaleNotRun; SkipCount; NotGreen; ScaleOnly; Text; Color }.
    #>
    param([Parameter(Mandatory)]$Result)
    $o = [ordered]@{ Name = $Result.Name; Kind = $Result.Kind; State = $Result.State; Ok = $false; Seconds = [double]$Result.Seconds
                     Passed = 0; Failed = 0; Skipped = 0; Total = 0; Failures = @(); LoadFailures = @(); Broken = @(); Containers = @(); Dotnet = @(); Text = ''; Color = 'Red'
                     Skips = @(); NotRunUnexplained = @(); NotRunByTag = [ordered]@{}; ScaleNotRun = 0; SkipCount = 0; NotGreen = $false; ScaleOnly = $false }
    $rf = if ($Result.Item -and $Result.Item.PSObject.Properties['ResultFile']) { [string]$Result.Item.ResultFile } else { '' }
    $j = $null
    if ($rf -and (Test-Path -LiteralPath $rf)) { try { $j = [IO.File]::ReadAllText($rf) | ConvertFrom-Json } catch { $j = $null } }
    if ($Result.Kind -eq 'dotnet') {
        if ($j) {
            foreach ($b in @($j.Build)) { if ($b) { $o.Dotnet += [pscustomobject]@{ Project = 'build ' + $b.Project; Ok = [bool]$b.Ok; Summary = [string]$b.Summary; Seconds = [int]$b.Seconds } } }
            foreach ($p in @($j.Projects)) { if ($p) { $o.Dotnet += [pscustomobject]@{ Project = [string]$p.Project; Ok = [bool]$p.Ok; Summary = [string]$p.Summary; Seconds = [int]$p.Seconds } } }
            if ("$($j.Error)") { $o.Broken += ('dotnet: ' + $j.Error) }
        }
        $planned = @($Result.Item.Projects).Count
        $tested = @($o.Dotnet | Where-Object { $_.Project -notlike 'build *' }).Count
        $o.Ok = ($Result.State -eq 'Done') -and $j -and -not @($o.Dotnet | Where-Object { -not $_.Ok }).Count -and -not "$($j.Error)" -and $tested -ge $planned
        if ($Result.State -eq 'Done' -and -not $o.Ok -and -not @($o.Dotnet | Where-Object { -not $_.Ok }).Count) { $o.Broken += ('dotnet ended without every result ({0} of {1} project(s) tested)' -f $tested, $planned) }
        $o.Text = (@($o.Dotnet | ForEach-Object { '{0}: {1}' -f $_.Project, $(if ($_.Ok) { 'ok' } else { 'FAIL' }) }) -join '; ')
    } else {
        if ($j) {
            $o.Passed = [int]$j.Passed; $o.Failed = [int]$j.Failed; $o.Skipped = [int]$j.Skipped; $o.Total = [int]$j.Total
            $o.Failures = @($j.Failures | Where-Object { $_ }); $o.LoadFailures = @($j.LoadFailures | Where-Object { $_ }); $o.Containers = @($j.Containers | Where-Object { $_ })
            if ($j.PSObject.Properties['Skips']) { $o.Skips = @($j.Skips | Where-Object { $_ }) }
            if ($j.PSObject.Properties['NotRunUnexplained']) { $o.NotRunUnexplained = @($j.NotRunUnexplained | Where-Object { $_ }) }
            if ($j.PSObject.Properties['NotRunByTag'] -and $j.NotRunByTag) { foreach ($p in $j.NotRunByTag.PSObject.Properties) { $o.NotRunByTag[$p.Name] = [int]$p.Value } }
            if ($o.NotRunByTag.Contains('Scale')) { $o.ScaleNotRun = [int]$o.NotRunByTag['Scale'] }
            if ("$($j.Error)") { $o.Broken += ('{0}: {1}' -f $Result.Name, $j.Error) }
        } elseif ($Result.State -eq 'Done') {
            $e = if ($Result.Err -and (Test-Path -LiteralPath $Result.Err)) { ((Get-Content -Raw -LiteralPath $Result.Err -ErrorAction SilentlyContinue) -replace '\s+', ' ').Trim() } else { '' }
            $o.Broken += ('{0} wrote no result{1}' -f $Result.Name, $(if ($e) { ": $e" } else { '' }))
        }
        # A SKIPPED test is NOT a pass (owner 2026-10-25): a suite with a skipped / inconclusive test, or a test that did not
        # run for no excluded tag, is NOT GREEN. The tests an excluded tag left out (Scale: on demand only) are said, never
        # counted as passed; a suite whose every test is Scale is 'NOT RUN (Scale, on demand)', not a pass.
        $byTag = 0; foreach ($k in @($o.NotRunByTag.Keys)) { $byTag += [int]$o.NotRunByTag[$k] }
        $ran = [Math]::Max(0, $o.Total - $byTag)
        $o.SkipCount = @($o.Skips).Count + @($o.NotRunUnexplained).Count
        $clean = ($Result.State -eq 'Done') -and $j -and -not $o.Failed -and -not @($o.LoadFailures).Count -and -not "$($j.Error)"
        $o.Ok = $clean -and -not $o.SkipCount
        $o.NotGreen = $clean -and [bool]$o.SkipCount
        $o.ScaleOnly = $o.Ok -and $o.ScaleNotRun -gt 0 -and $ran -eq 0
        $tagText = (@($o.NotRunByTag.Keys | ForEach-Object { '{0} not run ({1}{2})' -f $o.NotRunByTag[$_], $_, $(if ($_ -eq 'Scale') { ', on demand' } elseif ($_ -eq 'Windows') { ', Windows only: the Windows VM' } elseif ($_ -eq 'Live') { ', needs a real run on its host' } elseif ($_ -eq 'CertStore') { ', needs the Windows certificate store' } else { '' }) })) -join '; '
        $skipText = if ($o.SkipCount) {
            $why = @(@($o.Skips | ForEach-Object { [string]$_.Because }) + @($o.NotRunUnexplained | ForEach-Object { 'did not run (no excluded tag)' }) | Group-Object | Sort-Object Count -Descending | ForEach-Object { if ($_.Count -gt 1) { '{0} x {1}' -f $_.Count, $_.Name } else { $_.Name } })
            ' ({0} skipped -- a skip is not a pass: {1})' -f $o.SkipCount, (($why | Select-Object -First 3) -join '; ')
        } else { '' }
        $o.Text = if (-not $j) { 'FAIL  no result' }
                  elseif ($o.ScaleOnly) { 'NOT RUN (Scale, on demand)  {0} test(s) left out' -f $o.ScaleNotRun }
                  else { '{0}  {1}/{2}{3}{4}' -f $(if ($o.Ok) { 'PASS' } elseif ($o.NotGreen) { 'NOT GREEN' } else { 'FAIL' }), $o.Passed, $ran, $(if (@($o.LoadFailures).Count) { ' (FAILED TO LOAD: 0 tests ran)' } elseif ($o.Failed) { " ($($o.Failed) failed)" } else { '' }), $skipText + $(if ($tagText) { " ($tagText)" } else { '' }) }
    }
    if ($Result.State -in 'Hung', 'StartFailed') { $o.Broken += ('{0} {1}' -f $Result.Name, $Result.Note) }
    if ($o.Ok) { $o.Color = $(if ($o.ScaleOnly) { 'DarkYellow' } else { 'Green' }) }
    [pscustomobject]$o
}

function Get-SIQuickGateItemLabel {
    <# PURE. One item's word in the gate's lists: PASS | FAIL | NOT GREEN (skipped) | NOT RUN (Scale, on demand) | HUNG. #>
    param([Parameter(Mandatory)]$Outcome)
    if ($Outcome.State -eq 'Hung') { return 'HUNG' }
    if ($Outcome.PSObject.Properties['ScaleOnly'] -and $Outcome.ScaleOnly) { return 'NOT RUN (Scale, on demand)' }
    if ($Outcome.Ok) { return 'PASS' }
    if ($Outcome.PSObject.Properties['NotGreen'] -and $Outcome.NotGreen) { return 'NOT GREEN (skipped)' }
    'FAIL'
}
function Remove-SIFastGateNotInGate {
    <#
        PURE (changes -Reasons). RELEASE-FLOW-2 (owner 2026-11-30; Invardia: SIv3-ScopedRederive leaves the release gate now,
        nightly only): every suite of -NotInGate (fast-gate.map.json notInGate: @{ Suite; Why }) is taken out of -Reasons (the
        selection: suite -> why it runs), whatever selected it. -Full (the owner's own full run) keeps them. Returns the ordered
        suite -> 'not in the release gate: <why>' of every suite taken out (an empty one when none was selected), so the gate
        says each by name -- never a silent drop.
    #>
    param([Parameter(Mandatory)][System.Collections.Specialized.IOrderedDictionary]$Reasons, [object[]]$NotInGate = @(), [switch]$Full)
    $out = [ordered]@{}
    if ($Full) { return $out }
    foreach ($n in @($NotInGate)) {
        if (-not $n) { continue }
        $s = "$($n.Suite)".Trim(); if ($s -and $s -notlike '*.Tests.ps1') { $s = "$s.Tests.ps1" }
        if (-not $s -or -not $Reasons.Contains($s)) { continue }
        $was = "$($Reasons[$s])"
        $Reasons.Remove($s)
        $out[$s] = ('not in the release gate: {0} (selected for: {1})' -f $(if ("$($n.Why)".Trim()) { "$($n.Why)".Trim() } else { 'listed in fast-gate.map.json notInGate' }), $was)
    }
    $out
}

function Test-SIFastGateFullRun {
    <#
        PURE. ONLY THE OWNER STARTS A FULL RUN (owner 2026-10-13: "no boddy can trigger full test, newer ! only me can start
        that"). Is this run a FULL run, and may it start? A full run = -Full, or a selection that comes to every suite by
        another road (-Selected >= -Total, -Total > 0: -Suites / -Paths naming them all). It may start ONLY with the
        owner's own sentence for this run in -OwnerWords (not empty, not only white space). This function reads nothing:
        no file, no environment variable, no configuration -- the words come from the caller's command line or not at all.
        Returns @{ FullRun; Allowed; Words; Text }: Text is the line for the log -- the words when it may start, the plain
        refusal when it may not. A run that is not full is always allowed and carries no words.
    #>
    param([switch]$Full, [AllowNull()][AllowEmptyString()][string]$OwnerWords, [int]$Selected = 0, [int]$Total = 0)
    $everything = [bool]$Full -or ($Total -gt 0 -and $Selected -ge $Total)
    if (-not $everything) { return [pscustomobject]@{ FullRun = $false; Allowed = $true; Words = ''; Text = '' } }
    $words = "$OwnerWords".Trim()
    $what = if ($Full) { '-Full' } else { "a selection of every suite ($Selected of $Total)" }
    if ($words) { return [pscustomobject]@{ FullRun = $true; Allowed = $true; Words = $words; Text = ('a FULL run ({0}), started on the owner''s own words for this run: "{1}"' -f $what, $words) } }
    [pscustomobject]@{ FullRun = $true; Allowed = $false; Words = ''
                       Text = ('REFUSED: only the owner starts a full run ({0}). Nothing was run. Run the affected suites instead: -Base <the commit released last> -Hotfix (the suites that cover the change + the core set), or -Suites ''<name>;<name>''. A full run needs -OwnerWords with the owner''s own sentence for THIS run -- never a default, never from a file, an environment variable or a configuration, and never passed by a session, a release command or a schedule on its own.' -f $what) }
}
function Write-SIFastGateDurations {
    <# -UpdateDurations: the measured seconds per suite (this run's, else the ones kept) into suite-durations.json. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][hashtable]$New, [Parameter(Mandatory)][hashtable]$Old)
    $doc = [ordered]@{ _comment = 'Measured seconds per Pester suite and runtime (tests\Invoke-FastGate.ps1 -UpdateDurations). The gate orders and balances its suites by these; an unknown suite counts 20 s. v3 gates PowerShell 7 only (2026-10-09): pwsh is the timing in use.'
                       measured = (Get-Date).ToString('yyyy-MM-dd'); pwsh = [ordered]@{} }
    # v3 keeps only the PowerShell 7 timings in use; a 5.1 section is written only when THIS run measured 5.1 (the opt-in)
    if ($New['ps51'].Count) { $doc['ps51'] = [ordered]@{} }
    foreach ($rt in @($doc.Keys | Where-Object { $_ -in 'pwsh', 'ps51' })) {
        # a quick gate measures only some suites: the rest keep their earlier seconds
        $src = @{}; foreach ($k in @($Old[$rt].Keys)) { $src[$k] = $Old[$rt][$k] }; foreach ($k in @($New[$rt].Keys)) { $src[$k] = $New[$rt][$k] }
        foreach ($k in @($src.Keys | Sort-Object)) { $doc[$rt][$k] = [Math]::Round([double]$src[$k], 1) }
    }
    [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $doc -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  suite durations written: $Path"
}

function Get-SIFastGateChangedPaths {
    <# The SecurityInsight paths (relative, '/') changed between -Base and HEAD, plus the working tree's own changes. #>
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$Base)
    $prefix = 'SOLUTIONS/SecurityInsight/'
    $all = @()
    $all += @(& git -C $RepoRoot diff --name-only ("{0}..HEAD" -f $Base) -- 'SOLUTIONS/SecurityInsight' 2>$null)
    if ($LASTEXITCODE) { throw "git diff $Base..HEAD failed -- is '$Base' a commit in this clone?" }
    $all += @(& git -C $RepoRoot diff --name-only HEAD -- 'SOLUTIONS/SecurityInsight' 2>$null)
    $all += @(& git -C $RepoRoot ls-files --others --exclude-standard -- 'SOLUTIONS/SecurityInsight' 2>$null)
    $global:LASTEXITCODE = 0
    @($all | Where-Object { $_ -and $_.StartsWith($prefix) } | ForEach-Object { $_.Substring($prefix.Length) } | Sort-Object -Unique)
}

function Test-SIFastGateSelectionIn {
    <#
        PURE. SELECT ONCE: may this gate use -Doc (a -SelectionFile written by this gate's -ListOnly) instead of selecting
        again? Only a QUICK selection (Mode quick, not Full) that carries every suite's reason (Reasons), made for the same
        base commit (-DocBaseSha / -BaseSha: both resolved to full commit ids), and only for a quick gate (not -Full,
        -Precise or -Scale: those select differently). -Paths (files named without a diff) select differently as well.
        Returns @{ Use; Why }.
    #>
    param($Doc, [string]$DocBaseSha = '', [string]$BaseSha = '', [switch]$Full, [switch]$Precise, [switch]$Scale, [string]$Paths = '')
    $no = { param($w) [pscustomobject]@{ Use = $false; Why = $w } }
    if (-not $Doc) { return (& $no 'the selection file could not be read') }
    if ($Full -or $Precise -or $Scale) { return (& $no 'a full run, -Precise or -Scale selects for itself') }
    if ("$Paths".Trim()) { return (& $no '-Paths selects for itself') }
    $p = { param([string]$n) [bool]$Doc.PSObject.Properties[$n] }
    if ((& $p 'Full') -and $Doc.Full) { return (& $no 'it is a full selection') }
    if (-not (& $p 'Mode') -or "$($Doc.Mode)" -ne 'quick') { return (& $no 'it is not a quick selection') }
    if (-not (& $p 'Reasons') -or -not $Doc.Reasons) { return (& $no 'it carries no reasons (an older gate wrote it)') }
    if (-not $BaseSha -or -not $DocBaseSha -or $BaseSha.ToLowerInvariant() -ne $DocBaseSha.ToLowerInvariant()) { return (& $no ('it was made for another base ({0})' -f "$($Doc.Base)")) }
    [pscustomobject]@{ Use = $true; Why = '' }
}

if ($DefineOnly) { return }   # tests: the functions only

# ---- ONLY THE OWNER STARTS A FULL RUN (owner 2026-10-13) -- before anything else; -ListOnly runs nothing and may list ----
function Stop-SIFastGateRefused {
    # the refusal: said in the log, written to -ResultFile (Status REFUSED), exit 6 -- nothing ran
    param([Parameter(Mandatory)]$Decision)
    Write-Host ('  ' + $Decision.Text) -ForegroundColor Red
    if ($ResultFile) {
        $rd = Split-Path -Parent $ResultFile; if ($rd -and -not (Test-Path -LiteralPath $rd)) { New-Item -ItemType Directory -Force -Path $rd | Out-Null }
        $doc = [ordered]@{ Mode = 'full'; Status = 'REFUSED'; Refused = $Decision.Text; OwnerWords = ''; Started = $started.ToString('o'); Seconds = 0; Suites = 0 }
        [IO.File]::WriteAllText($ResultFile, (ConvertTo-Json -InputObject $doc -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    }
    exit 6
}
$fullRun = Test-SIFastGateFullRun -Full:$Full -OwnerWords $OwnerWords
if (-not $ListOnly -and -not $fullRun.Allowed) { Stop-SIFastGateRefused -Decision $fullRun }

# ---- 0. where we are --------------------------------------------------------------------------------------------------
. (Join-Path $pesterDir '_SITestScope.ps1')
$scope = Get-SITestScope -SIRoot $siRoot
if ($scope -eq 'Ambiguous') { Write-Host 'FATAL: cannot tell the private repository from a public copy (see tests\pester\_SITestScope.ps1)' -ForegroundColor Red; exit 2 }
$repoRoot = Split-Path -Parent (Split-Path -Parent $siRoot)
$allSuites = @(Get-ChildItem -LiteralPath $pesterDir -Filter '*.Tests.ps1' -File | Sort-Object Name)
if ($scope -eq 'PublicCopy') { $allSuites = @($allSuites | Where-Object { -not (Test-SITestFilePrivateRepoOnly -Path $_.FullName) }) }
$map = Get-SIFastGateMap -Path $mapFile
$dotnetAll = @()
$sln = Join-Path $siRoot $map.Solution
$dotnetTests = Join-Path $siRoot $map.Tests
if ($map.Solution -and (Test-Path -LiteralPath $sln) -and (Test-Path -LiteralPath $dotnetTests)) { $dotnetAll = @(Get-ChildItem -LiteralPath $dotnetTests -Filter '*.csproj' -Recurse -File | ForEach-Object { $_.BaseName }) }

# the measured seconds per suite: the shards are balanced by them, and the hotfix budget counts them
$durations = @{ pwsh = @{}; ps51 = @{} }
if (Test-Path -LiteralPath $durationsFile) {
    try {
        $dj = [IO.File]::ReadAllText($durationsFile) | ConvertFrom-Json
        foreach ($rt in 'pwsh', 'ps51') { if ($dj.$rt) { foreach ($p in $dj.$rt.PSObject.Properties) { $durations[$rt][$p.Name] = [double]$p.Value } } }
    } catch { Write-Host "  NOTE suite-durations.json is unreadable -- shards balanced by count" -ForegroundColor Yellow }
}
# ---- 1-3. what to run -------------------------------------------------------------------------------------------------
$reasons = [ordered]@{}; $dotnetPick = [ordered]@{}; $unmapped = @(); $changed = @(); $overBudget = [ordered]@{}; $quickSel = $null
$phase = [ordered]@{}; $selectSw = [Diagnostics.Stopwatch]::StartNew()
if ($Precise -and -not $ListOnly) { Write-Host '  -Precise (the older covering selection) is a diagnostic: -ListOnly only -- the gate is the quick gate' -ForegroundColor Red; exit 2 }
# every suite's text: the selection reads it, and the run asks which suites need SQL (a full run too)
$suiteText = @{}
# SELECT ONCE: a selection already made for this commit and base (-SelectionIn) is used as it is -- nothing selected again
$pre = $null
if ("$SelectionIn".Trim()) {
    $pdoc = $null; try { $pdoc = [IO.File]::ReadAllText($SelectionIn) | ConvertFrom-Json } catch { $pdoc = $null }
    $rb = { param([string]$c) if (-not "$c".Trim()) { return '' }; $x = "$(& git -C $repoRoot rev-parse --verify --quiet ($c.Trim() + '^{commit}') 2>$null)".Trim(); $global:LASTEXITCODE = 0; $x }
    $useBase = if ($Base) { $Base } else { "$(& git -C $repoRoot merge-base HEAD origin/si-v3 2>$null)".Trim() }; $global:LASTEXITCODE = 0
    $pk = Test-SIFastGateSelectionIn -Doc $pdoc -DocBaseSha $(if ($pdoc -and $pdoc.PSObject.Properties['Base']) { & $rb "$($pdoc.Base)" } else { '' }) -BaseSha (& $rb $useBase) -Full:$Full -Precise:$Precise -Scale:$Scale -Paths $Paths
    if ($pk.Use) { $pre = $pdoc; if (-not $Base) { $Base = $useBase } }
    else { Write-Host ('  NOTE the selection handed in (-SelectionIn) is not used: {0} -- the gate selects itself' -f $pk.Why) -ForegroundColor DarkYellow }
}
if (-not $pre) { foreach ($s in $allSuites) { $suiteText[$s.Name] = [IO.File]::ReadAllText($s.FullName) } }
if ($pre) {
    # the selection as it was made: the changed paths, every suite with its reason, the web app projects, the notes
    $changed = @($pre.Changed | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $known = @{}; foreach ($s in $allSuites) { $known[$s.Name] = $true }
    foreach ($pp in $pre.Reasons.PSObject.Properties) { if ($known.ContainsKey($pp.Name)) { $reasons[$pp.Name] = [string]$pp.Value } }
    foreach ($d in @($pre.Dotnet | Where-Object { $_ })) { if ($dotnetAll -contains [string]$d) { $dotnetPick[[string]$d] = 'selected' } }
    $unmapped = @($pre.Unmapped | Where-Object { $_ })
    $pv = { param([string]$n) if ($pre.PSObject.Properties[$n]) { $pre.$n } else { $null } }
    $quickSel = [pscustomobject]@{ Core = [bool](& $pv 'CoreSet'); Broad = $(if (& $pv 'Broad') { & $pv 'Broad' } else { [ordered]@{} }); Hubs = @(& $pv 'Hubs' | Where-Object { $_ }); Narrow = @(& $pv 'Narrow' | Where-Object { $_ })
                                   Notes = @(& $pv 'Notes' | Where-Object { $_ }); TextReaders = (& $pv 'TextReaders')
                                   HubLoaders = @(& $pv 'HubLoadersNotRun' | Where-Object { $_ }); ReadSeconds = 0.0 }
    if ($NoSafety) { foreach ($k in @($reasons.Keys)) { if ("$($reasons[$k])" -like 'core set*') { $reasons.Remove($k) } } }
    Write-Host ('  the selection handed in is used (made once for this commit and base: {0} suite(s)) -- nothing is selected again' -f $reasons.Count) -ForegroundColor DarkGray
} elseif ($Full) {
    foreach ($s in $allSuites) { $reasons[$s.Name] = 'full' }
    foreach ($d in $dotnetAll) { $dotnetPick[$d] = 'full' }
} else {
    if (-not $Base) {
        $Base = "$(& git -C $repoRoot merge-base HEAD origin/si-v3 2>$null)".Trim()
        $head = "$(& git -C $repoRoot rev-parse HEAD 2>$null)".Trim()
        if (-not $Base -or $Base -eq $head) { $Base = "$(& git -C $repoRoot rev-parse HEAD~1 2>$null)".Trim() }
        $global:LASTEXITCODE = 0
    }
    # @( ) around the whole if: NO change must be an empty list, not $null (a gate at its own base failed to bind -Changed)
    # -Suites alone (the quick gate): exactly those + the core set -- what changed is not read at all
    $changed = @(if ($Paths) { @($Paths -split ';' | ForEach-Object { ($_.Trim() -replace '\\', '/').TrimStart('/') } | Where-Object { $_ }) } elseif ("$Suites".Trim() -and -not $Precise) { @() } else { @(Get-SIFastGateChangedPaths -RepoRoot $repoRoot -Base $Base) })
    $codeText = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $siRoot -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1' -ErrorAction SilentlyContinue)) {
        $rel = $f.FullName.Substring($siRoot.Length).TrimStart('\', '/') -replace '\\', '/'
        if ($rel -match '^(tests/pester/[^/]+\.Tests\.ps1|logs/|output/|staging/)' -or $rel -match '/(bin|obj)/') { continue }
        # code only: a file that merely MENTIONS another in a comment does not load it (the one-hop index)
        $codeText[$rel] = Remove-SIFastGateComments -Text ([IO.File]::ReadAllText($f.FullName))
    }
    $namedList = @($Suites -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($Precise) {
        # the older COVERING selection (every suite that covers the path) -- a diagnostic, -ListOnly only
        $sel = Get-SIFastGateSelection -Changed $changed -SuiteText $suiteText -Map $map -CodeText $codeText -NoSafety:$NoSafety -Hotfix -Seconds $durations[$(if ($Runtime -eq 'ps51') { 'ps51' } else { 'pwsh' })] -BudgetSeconds $HotfixBudgetSeconds -SuiteMaxSeconds $HotfixSuiteMaxSeconds
        if ($sel.PSObject.Properties['OverBudget'] -and $sel.OverBudget) { $overBudget = $sel.OverBudget }
    } else {
        # THE QUICK GATE (owner 2026-10-13: "yes, build it the pim way"): -Suites alone = exactly those + the core set
        # the text-reader rule (owner 2026-10-25) needs WHAT changed inside each file: from git, since -Base (the working tree
        # included); -Paths names files without a diff -> $null = every suite that reads a changed file's text
        $changedLines = $null
        if (-not "$Paths".Trim() -and $changed.Count) {
            $changedLines = @{}
            # #1762: a changed suite's lines too -- a scan guard may scan the tests (SIv3-ScaleStatsRefresh)
            foreach ($cp in $changed) { $changedLines[$cp] = Get-SIFastGateChangedLines -RepoRoot $repoRoot -Base $Base -RelativePath $cp -SIRoot $siRoot }
        }
        $sel = if ($namedList.Count -and -not "$Paths".Trim()) { Get-SIQuickGateSelection -Changed @() -Named $namedList -SuiteText $suiteText -Map $map -CodeText $codeText }
               else { Get-SIQuickGateSelection -Changed $changed -SuiteText $suiteText -Map $map -CodeText $codeText -ChangedLines $changedLines -Seconds (Get-SIGateMeasuredSeconds -Folder $pesterDir) -DataText (Get-SIGateDataText -SIRoot $siRoot) }
        $phase['select: read set'] = $sel.ReadSeconds
        $quickSel = $sel
        if ($NoSafety) { foreach ($k in @($sel.Suites.Keys)) { if ("$($sel.Suites[$k])" -like 'core set*') { $sel.Suites.Remove($k) } } }
    }
    foreach ($k in $sel.Suites.Keys) { $reasons[$k] = $sel.Suites[$k] }
    foreach ($k in $sel.Dotnet.Keys) { if ($dotnetAll -contains $k) { $dotnetPick[$k] = $sel.Dotnet[$k] } }
    $unmapped = @($sel.Unmapped)
}
foreach ($s in @($Suites -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    $n = if ($s -like '*.Tests.ps1') { $s } else { "$s.Tests.ps1" }
    if (@($allSuites | Where-Object Name -eq $n).Count -and -not $reasons.Contains($n)) { $reasons[$n] = '-Suites (named)' }
}
# THE GRANT CHECKS (Invardia 2026-11-07: a web write shipped without its grant because no gate ran the check): the web
# app's write-grant class and the grant-list suites run in EVERY quick gate with a code change -- the class alone, not the
# whole web test project (fast-gate.map.json grantChecks; Get-SIFastGateGrantChecks)
$grantDotnet = @{}
if (-not $Full) {
    # a code change: something changed, and the quick selection's core rule says it is code (not a document / a bump alone)
    $gcSel = Get-SIFastGateGrantChecks -Map $map -CodeChange:([bool]($changed.Count -and $quickSel -and $quickSel.Core))
    # SELECT ONCE: a project that ran for the grant checks alone stays so when the selection is handed back in
    $preGrantOnly = @(if ($pre -and $pre.PSObject.Properties['DotnetGrantOnly']) { @($pre.DotnetGrantOnly | Where-Object { $_ }) })
    foreach ($s in @($gcSel.Suites)) { if (@($allSuites | Where-Object Name -eq $s).Count -and -not $reasons.Contains($s)) { $reasons[$s] = 'grant checks (every quick gate with a code change)' } }
    foreach ($d in @($gcSel.Dotnet.Keys)) {
        if ($dotnetAll -notcontains $d) { continue }
        $grantDotnet[$d] = @($gcSel.Dotnet[$d])
        if (-not $dotnetPick.Contains($d)) { $dotnetPick[$d] = 'grant checks'; $grantDotnet["only:$d"] = $true }
        elseif ($preGrantOnly -contains $d) { $grantDotnet["only:$d"] = $true }
    }
}
if ($NoDotnet) { $dotnetPick = [ordered]@{} }
# every suite by another road (-Suites / -Paths naming them all) is the same full run: refused without the owner's words
if (-not $Full) {
    $fullRun = Test-SIFastGateFullRun -OwnerWords $OwnerWords -Selected $reasons.Count -Total $allSuites.Count
    if (-not $ListOnly -and -not $fullRun.Allowed) { Stop-SIFastGateRefused -Decision $fullRun }
}
# the suites that LOAD a changed hub and are not in the whole selection (before a lane's share is taken): counted on the last
# lines, named in the selection file and the result -- a reviewer sees what was not run
$hubNotRun = @(if ($quickSel -and -not $Full) { @($quickSel.HubLoaders | Where-Object { $_ -and (-not $reasons.Contains([string]$_) -or @($map.NotInGate | ForEach-Object { $_.Suite }) -contains [string]$_) } | Sort-Object) })
$hubLine = '{0} suites that load a changed hub weren''t run' -f $hubNotRun.Count
# TEST-FAST: a test-VM LANE's share (-Only) -- of the selection, only these suites run here; the lane split and the merge
# are tests\Invoke-GateOnTestVm.ps1's (after the full-run check above: a share never hides a selection of every suite)
$onlyList = @($Only -split ';' | ForEach-Object { $n = $_.Trim(); if ($n) { if ($n -like '*.Tests.ps1') { $n } else { "$n.Tests.ps1" } } })
if ($onlyList.Count) {
    foreach ($k in @($reasons.Keys)) { if ($onlyList -notcontains $k) { $reasons.Remove($k) } }
    foreach ($n in $onlyList) { if (-not $reasons.Contains($n) -and @($allSuites | Where-Object Name -eq $n).Count) { $reasons[$n] = 'this lane''s share (-Only)' } }
}
# RELEASE-FLOW-2: the suites never in a quick gate (fast-gate.map.json notInGate) -- after every road that selects (what
# changed, -Suites, a lane's share, a selection handed in) and after the full-run check, so the count it checks is unchanged;
# each said by name with its reason (log, selection file, result), never dropped silently
$notInGate = Remove-SIFastGateNotInGate -Reasons $reasons -NotInGate @($map.NotInGate) -Full:$Full
foreach ($k in $notInGate.Keys) { Write-Host ('  NOT IN THE GATE {0} -- {1}' -f $k, $notInGate[$k]) -ForegroundColor DarkYellow }
if ($NoPester) { foreach ($k in @($reasons.Keys)) { $reasons.Remove($k) } }
# a selection handed in read no suite's text: the suites that run here are read now (the run asks which of them need SQL)
foreach ($k in @($reasons.Keys)) { if (-not $suiteText.ContainsKey($k)) { $sp = Join-Path $pesterDir $k; if (Test-Path -LiteralPath $sp) { $suiteText[$k] = [IO.File]::ReadAllText($sp) } } }
# the web app's test classes that cover the change (fast-gate.map.json dotnetFilter) -- decided here, so -ListOnly shows it
$dotnetPlan = @()
# rule 8 reads the changed lines of the web files -- a selection handed in carries none, so they are read here
$webLines = @{}
if ($dotnetPick.Count -and $Base -and -not $Full -and -not "$Paths".Trim()) {
    foreach ($cp in @($changed | Where-Object { $_ -match '(\.cshtml|\.js|TagHelper\.cs)$' })) { $webLines[$cp] = Get-SIFastGateChangedLines -RepoRoot $repoRoot -Base $Base -RelativePath $cp -SIRoot $siRoot }
}
if ($dotnetPick.Count) {
    $dotnetPlan = @(foreach ($d in $dotnetPick.Keys) {
        $proj = Get-ChildItem -LiteralPath $dotnetTests -Filter "$d.csproj" -Recurse -File | Select-Object -First 1
        $df = [pscustomobject]@{ Whole = $true; Filter = ''; Classes = @(); Notes = @() }
        $nf = @($map.DotnetFilter | Where-Object { $_.Project -eq $d }) | Select-Object -First 1
        if (-not $Full -and $nf -and $changed.Count) {
            $tf = @(Get-ChildItem -LiteralPath $proj.DirectoryName -Filter '*.cs' -File)
            # every test CLASS, by its file name and by what the file declares (a file often holds several classes)
            $tt = @{}; $fc = @{}; $cls = New-Object System.Collections.Generic.List[string]
            foreach ($x in $tf) {
                $tx = [IO.File]::ReadAllText($x.FullName); $tt[$x.BaseName] = $tx; if (-not $cls.Contains($x.BaseName)) { $cls.Add($x.BaseName) }
                $decl = @([regex]::Matches($tx, '\bclass\s+([A-Za-z0-9_]+Tests)\b') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
                $fc[$x.BaseName] = $decl
                foreach ($k in $decl) { if (-not $tt.ContainsKey($k)) { $tt[$k] = $tx }; if (-not $cls.Contains($k)) { $cls.Add($k) } }
            }
            # the quick gate: never the whole project, at most dotnetMaxClasses classes (+ the always-on ones)
            $df = Get-SIFastGateDotnetFilter -Changed $changed -SourcePrefix $nf.Source -TestPrefix $nf.Tests -TestClasses $cls.ToArray() -Always $nf.Always -TestText $tt -Related $nf.Related -Shared $nf.Shared -FileClasses $fc -NoWhole:(-not $Precise) -MaxClasses $(if ($Precise) { 0 } else { $map.Quick.DotnetMaxClasses }) -ChangedLines $webLines
        }
        # the grant checks: the class alone when nothing else of this project runs, else added to what runs
        if ($grantDotnet.ContainsKey($d)) { $df = Add-SIFastGateGrantClasses -Plan $df -Classes @($grantDotnet[$d]) -Only:([bool]$grantDotnet["only:$d"]) }
        [pscustomobject]@{ Name = $d; Path = $proj.FullName; Filter = $df.Filter; Whole = [bool]$df.Whole; Classes = @($df.Classes); Notes = @($df.Notes) }
    })
}
$selectSw.Stop(); $phase['select'] = [Math]::Round($selectSw.Elapsed.TotalSeconds, 1)

$line = '-' * 78
$modeName = if ($Full) { 'FULL (one process per suite)' } elseif ($Precise) { 'PRECISE (covering) selection' } else { 'QUICK' }
Write-Host $line -ForegroundColor Cyan
Write-Host ('  SecurityInsight -- {0} gate   ({1})' -f $modeName, $(if ($Full) { 'every suite' } else { "changes since $($Base.Substring(0, [Math]::Min(12, $Base.Length)))" })) -ForegroundColor Cyan
Write-Host $line -ForegroundColor Cyan
if ($fullRun.FullRun -and $fullRun.Allowed) { Write-Host ('  ' + $fullRun.Text) -ForegroundColor Yellow }
if (-not $Full) {
    Write-Host ('  {0} changed path(s); {1} of {2} suites; dotnet: {3}' -f $changed.Count, $reasons.Count, $allSuites.Count, $(if ($dotnetPlan.Count) { 'build + ' + (@($dotnetPlan | ForEach-Object { if ($_.Whole) { "$($_.Name) (whole)" } else { "$($_.Name) ($(@($_.Classes).Count) classes)" } }) -join ', ') } else { 'none (no web app file changed)' }))
    if ($quickSel) { foreach ($nq in @($quickSel.Notes)) { Write-Host ('  ' + $nq) -ForegroundColor DarkYellow } }
    elseif ($Precise) { foreach ($u in $unmapped) { Write-Host ("  NOTE no suite covers {0}" -f $u) -ForegroundColor Yellow } }
    # a covering suite over the hotfix budget RUNS (no nightly run any more); said plainly, one line each
    foreach ($k in $overBudget.Keys) { Write-Host ("  NOTE the hotfix gate takes longer: {0} covers the change ({1}) and runs although it is over the hotfix budget ({2:N0} s)" -f $k, $overBudget[$k], $HotfixBudgetSeconds) -ForegroundColor Yellow }
    foreach ($pj in $dotnetPlan) { foreach ($n in @($pj.Notes)) { Write-Host ("  dotnet {0}: {1}" -f $pj.Name, $n) -ForegroundColor DarkGray } }
    if ($ListOnly -or $VerbosePreference -ne 'SilentlyContinue') {
        foreach ($k in $reasons.Keys) { Write-Host ('    {0,-52} {1}' -f $k, $reasons[$k]) -ForegroundColor DarkGray }
    } else {
        # every suite the read set added: one line with its rule and the file
        foreach ($k in $reasons.Keys) { if ("$($reasons[$k])" -match '^rule \d: ') { Write-Host ('    + {0,-50} {1}' -f $k, $reasons[$k]) -ForegroundColor DarkGray } }
    }
    if ($quickSel -and $quickSel.ReadSeconds) { Write-Host ('  what every suite reads was worked out in {0:N1} s; {1} suite(s) run by it' -f $quickSel.ReadSeconds, @($reasons.Keys | Where-Object { "$($reasons[$_])" -match '^rule \d: ' }).Count) -ForegroundColor DarkGray }
    if ($ListOnly -and $quickSel) { Write-Host ('  ' + $hubLine) -ForegroundColor DarkYellow }
}
if ($SelectionFile) {
    $sd = Split-Path -Parent $SelectionFile; if ($sd -and -not (Test-Path -LiteralPath $sd)) { New-Item -ItemType Directory -Force -Path $sd | Out-Null }
    # Reasons: every suite with why it runs -- what a gate handed this file (-SelectionIn) runs as it is (select once)
    $selDoc = [ordered]@{ Full = [bool]$Full; Hotfix = [bool]$Hotfix; Base = "$Base"; Changed = @($changed); Suites = @($reasons.Keys); Reasons = $reasons; Dotnet = @($dotnetPick.Keys); Unmapped = @($unmapped)
                          OverBudget = @($overBudget.Keys); Dropped = @(); DotnetClasses = [ordered]@{}
                          DotnetGrantOnly = @($dotnetPick.Keys | Where-Object { $grantDotnet.ContainsKey("only:$_") })
                          NotInGate = $notInGate }
    foreach ($pj in $dotnetPlan) { $selDoc.DotnetClasses[$pj.Name] = $(if ($pj.Whole) { @('*') } else { @($pj.Classes) }) }
    # for the release command's STOP (setup\Release-SI.ps1: a selection of every suite, or one that cannot fit the
    # 10-minute target, is said): how many suites there are, and the selection's measured seconds
    $selSec = $durations[$(if ($Runtime -eq 'ps51') { 'ps51' } else { 'pwsh' })]; $selTotal = 0.0; $selLongest = 0.0; $selLongestName = ''
    foreach ($k in $reasons.Keys) { $x = if ($selSec.ContainsKey($k) -and $selSec[$k] -gt 0) { [double]$selSec[$k] } else { 20.0 }; $selTotal += $x; if ($x -gt $selLongest) { $selLongest = $x; $selLongestName = $k } }
    $selDoc.AllSuites = $allSuites.Count; $selDoc.MeasuredSeconds = [Math]::Round($selTotal, 1); $selDoc.LongestSeconds = [Math]::Round($selLongest, 1); $selDoc.LongestSuite = $selLongestName
    # the quick gate's own account: the core set, the broad files and hubs it met, its notes
    $selDoc.Mode = $(if ($Full) { 'full' } elseif ($Precise) { 'precise' } else { 'quick' })
    if ($quickSel) { $selDoc.CoreSet = [bool]$quickSel.Core; $selDoc.Broad = $quickSel.Broad; $selDoc.Hubs = @($quickSel.Hubs); $selDoc.Narrow = @($quickSel.Narrow); $selDoc.Notes = @($quickSel.Notes); $selDoc.TextReaders = $quickSel.TextReaders; $selDoc.HubLoadersNotRun = @($hubNotRun); $selDoc.ReadSetSeconds = $quickSel.ReadSeconds }
    [IO.File]::WriteAllText($SelectionFile, (ConvertTo-Json -InputObject $selDoc -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
}
if ($ListOnly) { exit 0 }

# ---- 3b. framework SCRIPT-PARSE-1: EVERY gate run parses EVERY *.ps1 tracked in git (whatever was selected, a lane's share and
# -NoPester included) -- "parsed N scripts, 0 errors", red on any error or when N is not the tracked count minus the listed,
# reasoned exclusions (fast-gate.map.json scriptParse.exclude). In parallel: seconds, not minutes.
. (Join-Path $PSScriptRoot '_SIGateScriptParse.ps1')
$parseSw = [Diagnostics.Stopwatch]::StartNew()
$scriptParse = Invoke-SIGateScriptParse -SIRoot $siRoot -Exclude @($map.ParseExclude) -Throttle ([Math]::Max(2, [Environment]::ProcessorCount))
$parseSw.Stop(); $phase['script parse'] = [Math]::Round($parseSw.Elapsed.TotalSeconds, 1)
Write-Host ('  ' + $scriptParse.Line) -ForegroundColor $(if ($scriptParse.Ok) { 'DarkGray' } else { 'Red' })
foreach ($pp in @($scriptParse.Problems)) { Write-Host ('    PARSE ' + $pp) -ForegroundColor Red }

# ---- 4. THE RUN: every selected suite in its own process, in parallel -- the quick gate AND a full run, the same way ------
# TEST-FAST (owner 2026-11-02: "redesign the tests so all do it the same way and we remove these limits"): no clock ends a
# suite or the gate; a suite that prints NOTHING for -HangSeconds (5 min) is ended, red, by name; the others carry on
$qRuntimes = @('pwsh')
# 'pwsh' resolves to pwsh.exe on Windows and pwsh on Linux (framework 12.1 rule 2)
$qExe = @{ pwsh = 'pwsh' }
foreach ($rt in $qRuntimes) { if (-not (Get-Command $qExe[$rt] -ErrorAction SilentlyContinue)) { Write-Host "  FATAL: $($qExe[$rt]) not found" -ForegroundColor Red; exit 2 } }
# the old time limits are inert (deprecated): said, never applied
if ($TimeoutMinutes -gt 0 -or $SuiteLimitSeconds -gt 0 -or $GateLimitSeconds -gt 0) { Write-Host '  NOTE -TimeoutMinutes / -SuiteLimitSeconds / -GateLimitSeconds are deprecated and do nothing: no time limit ends a run (TEST-FAST, owner 2026-11-02); only a suite silent for 5 minutes is ended' -ForegroundColor DarkYellow }
$qHang = if ($HangSeconds -gt 0) { $HangSeconds } else { $map.Quick.HangSeconds }
if ($Scale) {
    # a scale measurement runs only the suites named by -Suites (on demand only); no clock, the hang rule only
    if (-not "$Suites".Trim()) { Write-Host '  FATAL: -Scale runs only the suites named with -Suites (a measurement asked for by name)' -ForegroundColor Red; exit 2 }
    Write-Host ("  SCALE: the tests tagged Scale of {0} run -- on demand only" -f $Suites) -ForegroundColor Yellow
}
$qThrottle = if ($Workers -gt 0) { $Workers } else { [Math]::Max(1, [Math]::Min($map.Quick.Throttle, [Environment]::ProcessorCount)) }
$work = Join-Path ([IO.Path]::GetTempPath()) ('si-gate-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$shardScript = Join-Path $pesterDir '_Invoke-GateShard.ps1'
# a public copy leaves the private-repository checks out; EVERY gate leaves out the scale benchmarks (tag Scale); a
# selected suite runs whole otherwise (its Nightly-tagged tests too: there is no nightly run) -- a full run the same
if ($Scale) { $env:SI_TEST_SCALE = '1' }   # the measurements are registered only when asked for
$exclude = Get-SIFastGateExcludeTags -Scope $scope -Full:$Full -Hotfix:(-not $Full) -Scale:$Scale
# framework 12.1 rule 6: a test tagged Windows (the certificate store / Authenticode, the registry, DPAPI, a Windows service,
# an NTFS junction) runs only on the Windows VM -- on the Linux runner it is left out by tag and said "not run (Windows)"
if (-not $IsWindows) { $exclude = (@(@($exclude -split ',' | Where-Object { $_ }) + 'Windows') | Select-Object -Unique) -join ',' }
# THE GATE WAITS FOR SQL (owner 2026-10-25): a selected suite with real-SQL tests skips them without a local SQL
# Server, and a skip is not a pass -- so SQL Express is started and probed first, and SI_TEST_LOCALSQL is set for
# every suite. SQL that never answers = NOT TESTED, at once.
$sqlEnv = $null
# the Linux test runner is itself a Container Apps Job: its CONTAINER_APP_* variables are the runner's, never a test's -- left
# set, SI's code believes it runs as one of SI's own job executions (step progress written, a job's run limit read)
foreach ($v in @([Environment]::GetEnvironmentVariables().Keys | Where-Object { "$_" -like 'CONTAINER_APP_*' })) { [Environment]::SetEnvironmentVariable([string]$v, $null) }
# framework 12.1 rule 1: a SQL login from the Linux runner's TEST_SQL_* ONLY -- one code path, no Windows sign-in fallback
# (tests\pester\_SITestSql.ps1); set in THIS process for every item it starts (the web app's tests read the same variables).
# TEST_SQL_* not set while SQL suites or the web app's tests are selected = NOT TESTED at once, never a quiet skip.
. (Join-Path $pesterDir '_SITestSql.ps1')
$sqlSettings = Initialize-SITestSqlEnv
$sqlSuites = @(Get-SIQuickGateSqlSuites -Names @($reasons.Keys) -SuiteText $suiteText)
$needsSql = $sqlSuites.Count -or (-not $NoDotnet -and @($dotnetPlan).Count)
if ($needsSql) {
    $sqlSw = [Diagnostics.Stopwatch]::StartNew()
    $sqlServer = $sqlSettings.Server
    if ($sqlSettings.Source -ne 'TEST_SQL') {
        $sqlWait = [pscustomobject]@{ Ready = $false; Server = ''; Tries = 0; Started = $false; Text = 'TEST_SQL_* not set -- the SQL suites and the web app''s tests run on the Linux test runner (TEST_SQL_SERVER / _PORT / _USER / _PASSWORD, or TEST_SQL_CONNECTION_STRING); the gate is NOT TESTED' }
    } else {
        Write-Host ('  SQL: {0} selected suite(s) run tests on a real SQL Server -- waiting for {1} (SELECT 1, up to 180 s)' -f $sqlSuites.Count, $sqlServer) -ForegroundColor DarkGray
        $sqlWait = Wait-SIQuickGateSql -Server $sqlServer -Auth $sqlSettings.Auth
    }
    $phase['sql'] = [Math]::Round($sqlSw.Elapsed.TotalSeconds, 1)
    if (-not $sqlWait.Ready) {
        Write-Host ('  ' + $sqlWait.Text) -ForegroundColor Red
        Write-Host ('  GATE: NOT TESTED   (SQL)') -BackgroundColor DarkRed -ForegroundColor White
        if ($ResultFile) {
            $dir = Split-Path -Parent $ResultFile; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
            $nt = [ordered]@{ Mode = 'quick'; Base = "$Base"; Commit = "$(& git -C $repoRoot rev-parse HEAD 2>$null)".Trim(); Started = $started.ToString('o'); Seconds = [int]((Get-Date) - $started).TotalSeconds
                              Status = 'NOT TESTED'; StatusText = $sqlWait.Text; Sql = $sqlWait; SqlSuites = $sqlSuites; Suites = $reasons.Count; Changed = $changed.Count; Phases = $phase; SuiteResults = @(); OwnerWords = '' }
            [IO.File]::WriteAllText($ResultFile, (ConvertTo-Json -InputObject $nt -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
        }
        $global:LASTEXITCODE = 0
        exit 1
    }
    Write-Host ('  SQL: ' + $sqlWait.Text + ' -- SI_TEST_LOCALSQL=' + $sqlServer + ' for every suite') -ForegroundColor DarkGray
    if (-not (Get-Command sqlcmd -ErrorAction SilentlyContinue)) { Write-Host '  SQL NOTE: sqlcmd is not on this machine -- a suite that calls it skips, and a skip is not a pass' -ForegroundColor Yellow }
    $sqlEnv = @{ SI_TEST_LOCALSQL = $sqlServer; SI_TEST_SQL_AUTH = $sqlSettings.Auth }
}
$items = New-Object System.Collections.Generic.List[object]
# the web app first (its build is the longest item): only when a web app file changed (dotnetPlan), never the whole project
if (-not $NoDotnet -and $dotnetPlan.Count -and (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    $planFile = Join-Path $work 'dotnet-plan.json'
    [IO.File]::WriteAllText($planFile, (ConvertTo-Json -InputObject @($dotnetPlan | ForEach-Object { [ordered]@{ Name = $_.Name; Path = $_.Path; Filter = $_.Filter } }) -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    foreach ($pj in $dotnetPlan) { Write-Host ("  dotnet {0}: {1}" -f $pj.Name, $(if ($pj.Whole) { 'the whole project' } else { 'only ' + (@($pj.Classes) -join ', ') })) -ForegroundColor DarkGray }
    $dres = Join-Path $work 'dotnet.json'
    # Watch: its log counts as printing too (the hang rule reads every file the part writes to)
    $items.Add([pscustomobject]@{ Name = 'dotnet (' + (@($dotnetPlan | ForEach-Object { $_.Name }) -join ', ') + ')'; Kind = 'dotnet'; Exe = $qExe['pwsh']; ResultFile = $dres; Projects = @($dotnetPlan | ForEach-Object { $_.Name }); Watch = @((Join-Path $work 'dotnet.log'), $dres)
                                  Args = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $pesterDir '_Invoke-GateDotnet.ps1'), '-PlanFile', $planFile, '-ResultFile', $dres, '-LogFile', (Join-Path $work 'dotnet.log')); Env = $null })
}
foreach ($rt in $qRuntimes) {
    $sec = $durations[$rt]
    foreach ($s in @($reasons.Keys | Sort-Object -Property @{ Expression = { if ($sec.ContainsKey($_)) { [double]$sec[$_] } else { 20.0 } }; Descending = $true }, @{ Expression = { $_ } })) {
        $k = $items.Count + 1
        $list = Join-Path $work ('{0:D3}-{1}.txt' -f $k, $rt); $res = Join-Path $work ('{0:D3}-{1}.json' -f $k, $rt)
        [IO.File]::WriteAllLines($list, [string[]]@(Join-Path $pesterDir $s))
        $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $shardScript, '-ListFile', $list, '-ResultFile', $res)
        if ($exclude) { $a += @('-ExcludeTag', $exclude) }
        $envFor = $null
        # SI_TEST_LOCALSQL + SI_TEST_SQL_AUTH for EVERY suite (owner 2026-10-25), in the item's own environment -- set and restored around its start
        if ($sqlEnv) { if (-not $envFor) { $envFor = @{} }; foreach ($ek in $sqlEnv.Keys) { $envFor[$ek] = $sqlEnv[$ek] } }
        $items.Add([pscustomobject]@{ Name = $(if ($qRuntimes.Count -gt 1) { "$s [$rt]" } else { $s }); Suite = $s; Runtime = $rt; Kind = 'pester'; Exe = $qExe[$rt]; Args = $a; ResultFile = $res; Env = $envFor })
    }
}
$gateName = if ($Full) { 'FULL RUN' } else { 'QUICK GATE' }
Write-Host ('  {0}: {1} suite(s){2}, each in its own process, {3} at once; no time limit -- a suite that prints nothing for {4:N0} min is ended (HUNG, red); the target is {5:N0} min{6}' -f $gateName, @($items | Where-Object Kind -eq 'pester').Count, $(if (@($items | Where-Object Kind -eq 'dotnet').Count) { ' + the web app (build + its selected test classes)' } else { '' }), $qThrottle, ($qHang / 60.0), ($map.Quick.TargetSeconds / 60.0), $(if ($onlyList.Count) { " (this lane's share: $($onlyList.Count) suite(s))" } else { '' })) -ForegroundColor Cyan
$describe = { param($r) $x = Get-SIQuickGateItemOutcome -Result $r; [pscustomobject]@{ Text = $x.Text; Color = $x.Color } }
$runSw = [Diagnostics.Stopwatch]::StartNew()
$qHangBy = @{}
try { $mj = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'pester\fast-gate.map.json') | ConvertFrom-Json; if ($mj.quick -and $mj.quick.PSObject.Properties['hangSecondsBySuite']) { foreach ($pp in $mj.quick.hangSecondsBySuite.PSObject.Properties) { if ($pp.Name -notmatch '^_') { $qHangBy[$pp.Name] = [double]$pp.Value } } } } catch { }
$runRes = @(Invoke-SIQuickGateRun -Items $items.ToArray() -Work $work -Throttle $qThrottle -HangSeconds $qHang -ProgressSeconds $ProgressSeconds -OnFinish $describe -HangOverride $qHangBy)
$runSw.Stop()
$outs = @($runRes | ForEach-Object { Get-SIQuickGateItemOutcome -Result $_ })
$verdict = Get-SIQuickGateStatus -Outcomes $outs
# SCRIPT-PARSE-1: a script that does not parse (or a count that differs) makes the gate red, whatever the suites say
if (-not $scriptParse.Ok) { $verdict.Status = 'FAIL'; $verdict.Text = ('FAIL -- {0}; the suites: {1}' -f $scriptParse.Line, $verdict.Text) }
$summary = [ordered]@{ Mode = $(if ($Full) { 'full' } else { 'quick' }); Base = "$Base"; Commit = "$(& git -C $repoRoot rev-parse HEAD 2>$null)".Trim(); Started = $started.ToString('o'); Seconds = 0; Status = $verdict.Status
                       Changed = $changed.Count; Suites = $reasons.Count; Runtimes = [ordered]@{}; Dotnet = @(); Unmapped = $unmapped; OverBudget = @($overBudget.Keys); Phases = $phase; Budget = $null
                       Stopped = @($verdict.Stopped); Hung = @($verdict.Hung); TimedOut = @(); NotRun = @(); StatusText = $verdict.Text
                       Limits = [ordered]@{ HangSeconds = $qHang; TargetSeconds = $map.Quick.TargetSeconds; Throttle = $qThrottle }
                       Only = @($onlyList)
                       CoreSet = $(if ($quickSel) { [bool]$quickSel.Core } else { $false }); Broad = $(if ($quickSel) { $quickSel.Broad } else { [ordered]@{} }); Hubs = $(if ($quickSel) { @($quickSel.Hubs) } else { @() })
                       SuiteResults = @(); OwnerWords = [string]$fullRun.Words; NotInGate = $notInGate; HubLoadersNotRun = @($hubNotRun)
                       ScriptParse = [ordered]@{ Ok = [bool]$scriptParse.Ok; Parsed = $scriptParse.Parsed; Errors = $scriptParse.Errors; Tracked = $scriptParse.Tracked; Excluded = $scriptParse.Excluded; Line = $scriptParse.Line; Problems = @($scriptParse.Problems) } }
$global:LASTEXITCODE = 0
$newDurations = @{ pwsh = @{}; ps51 = @{} }
foreach ($rt in $qRuntimes) {
    $agg = [ordered]@{ Passed = 0; Failed = 0; Skipped = 0; Total = 0; Shards = 0; Retried = 0; LongestShardSeconds = 0; WallSeconds = [int]$runSw.Elapsed.TotalSeconds; Failures = @(); LoadFailures = @(); Broken = @(); SlowTests = @() }
    foreach ($o in @($outs | Where-Object { $_.Kind -eq 'pester' })) {
        $it = @($runRes | Where-Object { $_.Name -eq $o.Name })[0].Item
        if ($it.Runtime -ne $rt) { continue }
        $agg.Shards++; $agg.Passed += $o.Passed; $agg.Failed += $o.Failed; $agg.Skipped += $o.Skipped; $agg.Total += $o.Total
        if ($o.Seconds -gt $agg.LongestShardSeconds) { $agg.LongestShardSeconds = $o.Seconds }
        foreach ($f in @($o.Failures)) { $agg.Failures += $f }
        foreach ($f in @($o.LoadFailures)) { $agg.LoadFailures += $f }
        foreach ($b in @($o.Broken)) { $agg.Broken += $b }
        foreach ($c in @($o.Containers)) { if ($c -and $c.File) { $newDurations[$rt][[string]$c.File] = [double]$c.Seconds } }
    }
    $summary.Runtimes[$rt] = $agg
}
foreach ($o in @($outs | Where-Object { $_.Kind -eq 'dotnet' })) {
    foreach ($d in @($o.Dotnet)) { $summary.Dotnet += $d }
    if ($o.State -ne 'Done' -or @($o.Broken).Count) { $summary.Dotnet += [pscustomobject]@{ Project = 'dotnet'; Ok = $false; Summary = (@($o.Broken) -join ' | '); Seconds = [int]$o.Seconds } }
}
# EVERY selected suite by name, with its seconds and its verdict -- the proof of what was counted
$summary.SuiteResults = @(foreach ($o in $outs) {
    [ordered]@{ Suite = $o.Name; Kind = $o.Kind; Status = (Get-SIQuickGateItemLabel -Outcome $o)
                Seconds = $o.Seconds; Passed = $o.Passed; Failed = $o.Failed; Skipped = $o.SkipCount; ScaleNotRun = $o.ScaleNotRun; Total = $o.Total
                SkipReasons = @($o.Skips | ForEach-Object { '{0}: {1}' -f $_.Test, $_.Because } | Select-Object -First 20)
                Reason = $(if ($reasons.Contains([string]$o.Name)) { [string]$reasons[[string]$o.Name] } else { '' })
                # framework CONFORMANCE-SELF-CHECK-1: WHICH tests failed (names, at most 50) -- a self-check is failed only when ITS
                # test is among them (release\SI-ConformanceSelfCheck.ps1 Get-SIConformanceResults)
                Failures = @($o.Failures | ForEach-Object { [string]$_.Test } | Where-Object { $_ } | Select-Object -First 50) }
})
$summary.Skipped = @($verdict.Skipped); $summary.ScaleNotRun = [ordered]@{ Tests = $verdict.ScaleTests; Suites = @($verdict.ScaleOnly); Text = 'not run (Scale, on demand)' }
$summary.Seconds = [int]((Get-Date) - $started).TotalSeconds
$phase['suites (wall)'] = [int]$runSw.Elapsed.TotalSeconds
$dB = @($summary.Dotnet | Where-Object { "$($_.Project)" -like 'build *' }); $dT = @($summary.Dotnet | Where-Object { "$($_.Project)" -notlike 'build *' -and $_.Project -ne 'dotnet' })
if ($dB.Count) { $phase['dotnet build'] = [int](($dB | Measure-Object -Property Seconds -Sum).Sum) }
if ($dT.Count) { $phase['dotnet tests'] = [int](($dT | Measure-Object -Property Seconds -Sum).Sum) }
$phase['total'] = $summary.Seconds
# THE 10-MINUTE TARGET (a target, not a limit): over it, the slowest items are what to split next
$slowest = @($outs | Sort-Object -Property Seconds -Descending | Select-Object -First 3 | ForEach-Object { '{0} ({1:N0} s)' -f $_.Name, $_.Seconds })
$summary.Budget = Get-SIFastGateBudget -Mode $summary.Mode -Seconds $summary.Seconds -OverBudget @($overBudget.Keys) -Slowest $slowest -TargetSeconds $map.Quick.TargetSeconds

Write-Host ''
Write-Host ('  {0} TIMES (wall {1:N0} s; the slowest item sets it):' -f $gateName, $runSw.Elapsed.TotalSeconds) -ForegroundColor Cyan
foreach ($o in @($outs | Sort-Object -Property Seconds -Descending)) {
    Write-Host ('    {0,7:N1}s  {1,-10} {2}' -f $o.Seconds, (Get-SIQuickGateItemLabel -Outcome $o), $o.Name) -ForegroundColor $(if ($o.ScaleOnly) { 'DarkYellow' } elseif ($o.Ok) { 'Green' } else { 'Red' })
    foreach ($f in @($o.Failures | Select-Object -First 10)) { Write-Host ('        FAIL {0}' -f $f.Test) -ForegroundColor Red; if ($f.Message) { Write-Host ('             -> ' + $f.Message) -ForegroundColor DarkGray } }
    foreach ($f in @($o.Skips | Select-Object -First 10)) { Write-Host ('        SKIPPED (not a pass) {0} -- {1}' -f $f.Test, $f.Because) -ForegroundColor Red }
    foreach ($f in @($o.NotRunUnexplained | Select-Object -First 5)) { Write-Host ('        DID NOT RUN (no excluded tag) {0}' -f $f.Test) -ForegroundColor Red }
    if ($o.ScaleNotRun) { Write-Host ('        {0} test(s) not run (Scale, on demand)' -f $o.ScaleNotRun) -ForegroundColor DarkYellow }
    foreach ($f in @($o.LoadFailures)) { Write-Host ('        LOAD FAILED (0 tests ran): {0}' -f $f.Message) -ForegroundColor Red }
    foreach ($d in @($o.Dotnet)) { Write-Host ('        dotnet {0,-28} {1}  {2} ({3}s)' -f $d.Project, $(if ($d.Ok) { 'ok  ' } else { 'FAIL' }), $d.Summary, $d.Seconds) -ForegroundColor $(if ($d.Ok) { 'DarkGray' } else { 'Red' }) }
    foreach ($b in @($o.Broken)) { Write-Host ('        ' + $b) -ForegroundColor Red }
}
Write-Host ''
Write-Host '  timing (seconds):' -ForegroundColor Cyan
foreach ($k in $phase.Keys) { Write-Host ('    {0,-24} {1,6}' -f $k, $phase[$k]) }
if ($summary.Budget) { Write-Host ('    {0}' -f $summary.Budget.Text) -ForegroundColor $(if ($summary.Budget.Met) { 'Green' } else { 'Yellow' }) }
foreach ($n in @($verdict.Hung)) { $tn = @($runRes | Where-Object { $_.Name -eq $n })[0]; Write-Host ('  {0} HUNG: {1} -- printed nothing for {2:N0} min (after {3:N1} min), ended; red' -f $gateName, $n, ($qHang / 60.0), ($tn.Seconds / 60.0)) -ForegroundColor Red }
foreach ($n in @($verdict.Skipped)) { Write-Host ('  {0} NOT GREEN (skipped tests are not passes): {1}' -f $gateName, $n) -ForegroundColor Red }
Write-Host ('  {0} RESULT: {1} of {2} green -- {3}' -f $gateName, @($outs | Where-Object { $_.Ok -and -not $_.ScaleOnly }).Count, ($outs.Count - @($verdict.ScaleOnly).Count), $verdict.Text)
Write-Host ('  ' + $scriptParse.Line) -ForegroundColor $(if ($scriptParse.Ok) { 'Green' } else { 'Red' })
if ($quickSel) { Write-Host ('  ' + $hubLine) -ForegroundColor DarkYellow }
$bad = $verdict.Status -ne 'PASS'
Write-Host ('  GATE: {0}   in {1} min' -f $summary.Status, [int][Math]::Ceiling(((Get-Date) - $started).TotalMinutes)) -BackgroundColor $(if ($bad) { 'DarkRed' } else { 'DarkGreen' }) -ForegroundColor White
Write-Host ''
if ($UpdateDurations) { Write-SIFastGateDurations -Path $durationsFile -New $newDurations -Old $durations }
if ($ResultFile) {
    $dir = Split-Path -Parent $ResultFile; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $summary.Durations = $newDurations
    [IO.File]::WriteAllText($ResultFile, (ConvertTo-Json -InputObject $summary -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
}
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
if ($bad) { exit 1 }
exit 0
