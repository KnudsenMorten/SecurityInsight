#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight -- the users' sign-in methods in full, read in the background (owner 2026-11-05: "same with caching as sep
    job").
.DESCRIPTION
    Runs as its OWN small container job (caj-si-signin-methods) on its own timer -- every 15 minutes ("3,18,33,48 * * * *",
    config\job-flow.locked.json) -- never a step of the pipeline, never the pipeline's or the updater's lock: it touches only
    Microsoft Graph and its own tables (sidata.UserSignInMethods / UserSignInMethodsDetail) and its claim row
    (cfg.InstallState 'SignInMethodsFill'), so it never holds up a collection or an update.
    Each run reads users per user -- every property of every sign-in method and the device of a Windows Hello /
    Microsoft Authenticator method -- for at most SI_Identity_SignInMethodsFillMinutes (default 8), privileged users first,
    then users whose methods changed, then users never read, then the oldest; it stops at its slice and the next run carries
    on (engine\asset-profiling\shared\SI-SignInMethodsChoice.ps1, Invoke-SISignInMethodsFill). One run at a time: the
    container's execution guard ends a run whose previous execution still runs, and the claim row does the same.
    SI_Identity_SignInMethodsPerUser 'off' = the run ends at once, reading nobody. The identity collection takes what was
    saved at its next run. It signs in as the engine (collection) identity, which holds UserAuthenticationMethod.Read.All.
    It never fails: anything that goes wrong is said once and the job ends well (exit 0).
    It also answers the web app's people picker: an Admin's "Search the tenant" request (sidata.DirectorySearchRequest) is
    looked up in Microsoft Graph as the engine identity (reads only) and the names found are stored in
    sidata.DirectoryName (engine\asset-profiling\shared\SI-DirectoryNames.ps1).
    And (PEOPLE-SEARCH-1 2(a), 3.1.82) once per run the scoped read the web app answers from first (its own Graph lookup is only a fallback where it is on today, until 3.1.83): the
    members of the groups SecurityInsight names and the sign-in application's role holders and web addresses
    (engine\asset-profiling\shared\SI-DirectoryScoped.ps1).
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
try { Set-StrictMode -Off } catch { }
$siRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$say = { param([string]$Level, [string]$Message) Write-Host ('[{0}] {1}' -f $Level, $Message) -ForegroundColor $(if ($Level -eq 'WARN') { 'Yellow' } else { 'Gray' }) }

& $say 'STEP' 'SecurityInsight -- the users'' sign-in methods, read in the background'
try {
    . (Join-Path $siRoot 'engine/asset-profiling/shared/SI-AuthMethodsRead.ps1')
    . (Join-Path $siRoot 'engine/asset-profiling/shared/SI-SignInMethodsChoice.ps1')
} catch {
    & $say 'WARN' ('the background read could not be loaded ({0}) -- nothing is read this run' -f $_.Exception.Message)
    exit 0
}

# the Pro database (the claim row and the stored choice) and the data database (the saved detail) -- as the heartbeat opens them
$proInvoke = $null; $dataInvoke = $null
if ([string]$global:SI_ProSqlServer -and [string]$global:SI_ProSqlDatabase) {
    try {
        if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine/data-model/SI-RecordSql.ps1') }
        # the database through the record seam (both editions ship it; never a Pro-only file), its rows
        if (Get-Command -Name Invoke-SIRecordSqlDb -ErrorAction SilentlyContinue) {
            $q = { param($s) "'" + ([string]$s).Replace("'", "''") + "'" }
            $proInvoke = [scriptblock]::Create(('param($Sql, $Params, $Mode) Invoke-SIRecordSqlDb -Server {0} -Database {1} -Sql $Sql -Params $Params -Mode rows' -f (& $q $global:SI_ProSqlServer), (& $q $global:SI_ProSqlDatabase)))
        }
        $dSrv = if ([string]$global:SI_Pro_DataSqlServer) { [string]$global:SI_Pro_DataSqlServer } else { [string]$global:SI_ProSqlServer }
        $dDb = if ([string]$global:SI_Pro_DataSqlDatabase) { [string]$global:SI_Pro_DataSqlDatabase } else { [string]$global:SI_ProSqlDatabase }
        $dataInvoke = New-SIRecordSqlInvoke -Server $dSrv -Database $dDb
    } catch { $dataInvoke = $null }
}

# THE PEOPLE PICKER'S "SEARCH THE TENANT" (owner 2026-11-16; framework GRAPH-PICKER under SECURE-WEB-1): an Admin's request
# waiting in sidata.DirectorySearchRequest is looked up here, as the engine identity (User.Read.All / Group.Read.All, held
# already; reads only), and what it finds is stored as names the web app's picker reads from SQL -- at the start of the run
# and before every batch of the background read, so a request never waits behind a long slice. Never fails the run.
$searchTick = $null
try {
    . (Join-Path $siRoot 'engine/asset-profiling/shared/SI-DirectoryNames.ps1')
    if ($dataInvoke) {
        if (-not (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'auth/Get-SIGraphToken.ps1') }
        $searchTick = {
            $s = Invoke-SIDirectorySearchRequests -Invoke $dataInvoke -TokenProvider { Get-SIGraphToken -Resource Graph }
            foreach ($l in @($s.Lines)) { & $say 'INFO' $l }
        }
        & $searchTick
        # review round 2: the tenant searches' rows older than 30 days go (bounded, once per run)
        $retLine = Invoke-SIDirectorySearchRetention -Invoke $dataInvoke
        if ($retLine) { & $say 'INFO' $retLine }
    }
} catch { & $say 'INFO' ('the people picker''s tenant searches were not looked at this run ({0})' -f $_.Exception.Message); $searchTick = $null }

# #1510 THE FOLDED TICK: run as the tick's sign-in methods part (engine\heartbeat\Invoke-SIHeartbeat.ps1), the slice is cut to the
# minutes the tick has left ($global:SI_TickSignInBudgetMinutes) -- the tick ends before its run limit, so a slow part never keeps
# the next tick (and its heartbeat) from starting. On its own (an install still on caj-si-signin-methods): its own slice.
$budget = 0; try { $budget = [int]$global:SI_TickSignInBudgetMinutes } catch { $budget = 0 }

# PEOPLE-SEARCH-1 2(a) (3.1.82): what the web app read from Microsoft Graph until 3.1.82 -- the members of the groups
# SecurityInsight's rows name (the sign-in group overage) and the sign-in application's role holders and web addresses --
# read here as the engine identity (Group.Read.All / Application.Read.All, held already; reads only), SCOPED to what
# SecurityInsight names, once per run. INSIDE the tick's budget (3.1.82 review): it runs AFTER the budget is known, takes at
# most a third of it (never more than its own 180 s), and the background slice below gets what is left. Never fails the run.
$scopedStart = [datetime]::UtcNow
try {
    if ($proInvoke -and $dataInvoke) {
        . (Join-Path $siRoot 'engine/asset-profiling/shared/SI-DirectoryScoped.ps1')
        if (-not (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'auth/Get-SIGraphToken.ps1') }
        $scBudget = Get-SIDirectoryScopedBudgetSeconds -TickBudgetMinutes $budget
        if ($scBudget -gt 0) {
            $sc = Invoke-SIDirectoryScopedRead -ProInvoke $proInvoke -DataInvoke $dataInvoke -TokenProvider { Get-SIGraphToken -Resource Graph } -BudgetSeconds $scBudget -StrictBudget:($budget -gt 0)
            foreach ($l in @($sc.Lines)) { & $say 'INFO' $l }
        } else { & $say 'INFO' 'the scoped directory read for the web app waits for the next tick (no time left in this one)' }
    }
} catch { & $say 'INFO' ('the scoped directory read for the web app was not done this run ({0})' -f $_.Exception.Message) }
if ($budget -gt 0) { $budget = [Math]::Max(1, $budget - [int][Math]::Ceiling(([datetime]::UtcNow - $scopedStart).TotalMinutes)) }

$r = Invoke-SISignInMethodsFillTick -DataInvoke $dataInvoke -ProInvoke $proInvoke -SIRoot $siRoot -Between $searchTick -BudgetMinutes $budget
if ($r -and "$($r.Line)".Trim()) { & $say $(if ($r.Status -eq 'error') { 'WARN' } else { 'INFO' }) $r.Line }
# never a failed execution: what was not read is read by a later run
exit 0
