#Requires -Version 5.1
<#
    AZURE LISTS READ PER SUBSCRIPTION, SEVERAL SUBSCRIPTIONS AT A TIME (SI_AzureReadLanes).

    Defender for Cloud's assessments API has no tenant-wide list: every subscription is read on its own, page by page. One
    after the other that is most of the Azure discovery at an install with many subscriptions, and nearly all of it is waiting
    for Azure's answer. So four subscriptions are read at a time.

    AS FAST AS AZURE LETS US, NEVER FASTER. Every page is asked for through ONE gate:
      * Azure asks to slow down (HTTP 429, or 503 = busy): from then on ONE request at a time, and none before the time Azure
        named (Retry-After) has passed. The page itself is asked again by the REST client, as always;
      * ten pages answered in a row without that: one more at a time, up to the setting again.

    THE ANSWER IS THE ONE OF READING THEM ONE AFTER THE OTHER: the caller takes the results in the order of its subscriptions.
    A subscription whose read fails is a failed read of that subscription, named with its error (the pull is then not
    complete -- absence is not remediation). A subscription no lane finished is not in the answer at all, and the caller
    reads it itself.

    The time-out per subscription counts its own reading, not its waiting at the gate. A lane signs in by itself, with the
    run's own identity, and renews its token itself (SI-WorkLanes.ps1).

    ONE at a time, the loop as it was: SI_AzureReadLanes = 1 (or off), fewer than four subscriptions, Windows PowerShell 5.1,
    an Invardia support session (its recording wrapper belongs to the main run), a host that hands out the tokens itself.
#>

if (-not (Get-Command -Name New-SILane -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, '..', '..', '_shared', 'SI-WorkLanes.ps1')) }

function Get-SIAzureReadLanes {
    <# PURE over the setting. How many subscriptions are read at a time: SI_AzureReadLanes -- 1 / off = one after the other; a
       number = that many; not set = four. Never more than there are to read. #>
    param([int]$Items = 0, $Setting = $global:SI_AzureReadLanes, [int]$MinItems = 4, [int]$PsMajor = $PSVersionTable.PSVersion.Major)
    if (($PsMajor -lt 7) -or ($Items -lt [Math]::Max(2, $MinItems))) { return 1 }
    $n = Get-SILaneSetting -Setting $Setting
    if ($n -eq 0) { $n = 4 }
    [Math]::Max(1, [Math]::Min($n, $Items))
}

function Test-SIAzureReadLanesAllowed {
    <# Can a lane sign in as this run does? Not when the tokens come from a block of the main run ($global:SI_TokenProvider,
       $global:SI_InstallTokenProvider), and not in an Invardia support session (every call goes through its recorder). #>
    foreach ($n in 'SI_TokenProvider', 'SI_InstallTokenProvider') { if ((Get-Variable -Scope Global -Name $n -ValueOnly -ErrorAction Ignore) -is [scriptblock]) { return $false } }
    try { if (Test-SISupportRequestRoute -Audience Arm) { return $false } } catch { return $false }
    $true
}

# ---- the gate (shared by the lanes; every function takes the gate's lock) ----
function New-SIAzureReadGate {
    param([int]$Max = 4, [int]$CleanPages = 10)
    [hashtable]::Synchronized(@{ Max = [Math]::Max(1, $Max); Allowed = [Math]::Max(1, $Max); InFlight = 0; Clean = 0; CleanPages = [Math]::Max(1, $CleanPages); HoldUntil = [long]0; Slowed = 0; Peak = 0 })
}

function Enter-SIAzureReadGate {
    <# Waits until one more request may be sent; answers the seconds waited. Throws when -Cancel is set while it waits. #>
    param([Parameter(Mandatory)]$Gate, $Cancel)
    $w = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        if ($Cancel -and $Cancel.IsCancellationRequested) { throw 'the read was stopped' }
        [System.Threading.Monitor]::Enter($Gate.SyncRoot)
        try {
            if (([int]$Gate.InFlight -lt [int]$Gate.Allowed) -and ([datetime]::UtcNow.Ticks -ge [long]$Gate.HoldUntil)) {
                $Gate.InFlight = [int]$Gate.InFlight + 1
                if ([int]$Gate.InFlight -gt [int]$Gate.Peak) { $Gate.Peak = [int]$Gate.InFlight }
                return $w.Elapsed.TotalSeconds
            }
        } finally { [System.Threading.Monitor]::Exit($Gate.SyncRoot) }
        Start-Sleep -Milliseconds 50
    }
}

function Exit-SIAzureReadGate {
    <# The request ended. -Clean: Azure answered it without asking to slow down. #>
    param([Parameter(Mandatory)]$Gate, [bool]$Clean = $false)
    [System.Threading.Monitor]::Enter($Gate.SyncRoot)
    try {
        $Gate.InFlight = [Math]::Max(0, [int]$Gate.InFlight - 1)
        if ($Clean -and ([int]$Gate.Allowed -lt [int]$Gate.Max)) {
            $Gate.Clean = [int]$Gate.Clean + 1
            if ([int]$Gate.Clean -ge [int]$Gate.CleanPages) { $Gate.Allowed = [int]$Gate.Allowed + 1; $Gate.Clean = 0 }
        }
    } finally { [System.Threading.Monitor]::Exit($Gate.SyncRoot) }
}

function Set-SIAzureReadGateSlow {
    <# Azure asked to slow down: one request at a time, none before -WaitSeconds have passed. #>
    param([Parameter(Mandatory)]$Gate, [double]$WaitSeconds = 0)
    [System.Threading.Monitor]::Enter($Gate.SyncRoot)
    try {
        $Gate.Allowed = 1; $Gate.Clean = 0; $Gate.Slowed = [int]$Gate.Slowed + 1
        $until = [datetime]::UtcNow.AddSeconds([Math]::Max(0, $WaitSeconds)).Ticks
        if ($until -gt [long]$Gate.HoldUntil) { $Gate.HoldUntil = $until }
    } finally { [System.Threading.Monitor]::Exit($Gate.SyncRoot) }
}

function Test-SIAzureSlowDown {
    <# PURE. Is this HTTP status Azure's "too many requests" / "busy"? #>
    param([int]$Code)
    ($Code -in 429, 503)
}

function Get-SIAzureReadLaneText {
    # what one lane runs: subscription after subscription
    @'
param($SIAzLane, $LaneNo)
$ErrorActionPreference = $SIAzLane.ErrorAction
$SIAzKey = ''
try {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $SIAzLane.Culture
    [System.Threading.Thread]::CurrentThread.CurrentUICulture = $SIAzLane.UICulture
    # its own sign-in state: the run's identity, its own caches
    $SIAzOwn = @{ Connection = $null; SubscriptionId = $null; TenantId = $null; Cache = @{} }
    if ($SIAzLane.SignIn) { foreach ($k in 'Connection', 'SubscriptionId', 'TenantId') { $SIAzOwn[$k] = $SIAzLane.SignIn[$k] } }
    if ($SIAzOwn.Connection -is [hashtable]) { $SIAzOwn.Connection = $SIAzOwn.Connection.Clone() }
    $global:SI_AzRestState = $SIAzOwn
    foreach ($SIAzFile in $SIAzLane.Files) { . $SIAzFile }
    # what the lane says is said by the run
    function global:Write-SIReadProgress { param([string]$Text) $SIAzLane.Lines.Enqueue($Text) }
    $SIAzFetch = $null
    if ($SIAzLane.Fetch) { $SIAzFetch = [scriptblock]::Create([string]$SIAzLane.Fetch) }
    else {
        $SIAzFetch = {
            param([string]$Uri, [scriptblock]$OnRetry)
            $r = Invoke-SIAzRestRequest -Method GET -Uri $Uri -What 'Defender for Cloud assessments API' -TimeoutSec (Get-SIAzureReadTimeoutSec) -MaxAttempts 4 -OnRetry $OnRetry
            if (($null -eq $r) -or -not [string]$r.Content) { $null } else { $r.Content | ConvertFrom-Json }
        }
    }
    $SIAzNow = @{ Paused = 0.0; Slow = $false; Uri = '' }
    $SIAzRetry = {
        param($Code, $Wait, $Attempt, $Max, $What)
        if (Test-SIAzureSlowDown -Code ([int]$Code)) { $SIAzNow.Slow = $true; Set-SIAzureReadGateSlow -Gate $SIAzLane.Gate -WaitSeconds ([double]$Wait) }
        Write-SIReadProgress ('{0}: no answer (HTTP {1}) on {2} -- retry {3}/{4} in {5}s' -f $What, $Code, (([string]$SIAzNow.Uri) -replace '\?.*$', ''), $Attempt, ([int]$Max - 1), $Wait)
    }
    $SIAzGet = {
        param([string]$Uri)
        $SIAzNow.Paused += [double](Enter-SIAzureReadGate -Gate $SIAzLane.Gate -Cancel $SIAzLane.Cancel)
        $SIAzNow.Slow = $false; $SIAzNow.Uri = $Uri; $ok = $false
        try { $page = & $SIAzFetch $Uri $SIAzRetry; $ok = $true; return $page }
        catch {
            # the last answer after every retry was still "slow down"
            if ([string]$_.Exception.Message -match 'HTTP Status:\s*(\d{3})') { if (Test-SIAzureSlowDown -Code ([int]$Matches[1])) { $SIAzNow.Slow = $true; Set-SIAzureReadGateSlow -Gate $SIAzLane.Gate } }
            throw
        } finally { Exit-SIAzureReadGate -Gate $SIAzLane.Gate -Clean ($ok -and -not $SIAzNow.Slow) }
    }
    while (-not $SIAzLane.Cancel.IsCancellationRequested) {
        $it = $null
        if (-not $SIAzLane.Queue.TryDequeue([ref]$it)) { break }
        $SIAzKey = [string]$it.Key
        $SIAzNow.Paused = 0.0
        $w = [System.Diagnostics.Stopwatch]::StartNew()
        $res = $null
        try {
            $r = Read-SIMdcArmPages -Uri ([string]$it.Uri) -Get $SIAzGet -TimeoutMinutes ([double]$SIAzLane.TimeoutMinutes) -PausedSeconds { [double]$SIAzNow.Paused }
            # made small here, a subscription at a time: the API's own objects are never all held
            $rows = New-Object System.Collections.Generic.List[object]
            foreach ($x in @($r.Items)) { $row = $null; if ($SIAzLane.Shape -eq 'severity') { $row = ConvertTo-SIMdcSeverityPair -Item $x } else { $row = ConvertFrom-SIMdcArmAssessment -Item $x -SubscriptionId $SIAzKey }; if ($row) { $rows.Add($row) } }
            $res = @{ Failed = $false; Rows = $rows.ToArray(); Pages = [int]$r.Pages; Message = ''; Response = $null }
        } catch {
            $exr = $null; if ($_.Exception.PSObject.Properties['Response']) { $exr = $_.Exception.Response }
            $res = @{ Failed = $true; Rows = @(); Pages = 0; Message = [string]$_.Exception.Message; Response = $exr }
        }
        $res['Seconds'] = $w.Elapsed.TotalSeconds; $res['Paused'] = [double]$SIAzNow.Paused
        # stopped in the middle: not an answer
        if (-not $SIAzLane.Cancel.IsCancellationRequested) { $SIAzLane.Results[$SIAzKey] = $res }
        $SIAzKey = ''
        $null = $SIAzLane.Arrived.Release()
    }
} catch { [void]$SIAzLane.Errors.Add((([string]$_.Exception.Message) -split "`n")[0].Trim()) }
finally { try { $null = $SIAzLane.Arrived.Release() } catch { } }
'@
}

function Invoke-SIAzureReadLanes {
    <#
        Reads -Items (@{ Key = subscription; Uri }) with -Lanes lanes. Answers @{ Results (key -> @{ Failed; Rows; Pages;
        Message; Response; Seconds; Paused }); Lanes; Peak; Slowed; Seconds; Errors }. A key that is not in Results was not
        read: the caller reads it. Never throws.
        -Shape: 'assessment' (rows of ConvertFrom-SIMdcArmAssessment) | 'severity' (ConvertTo-SIMdcSeverityPair).
        -OnProgress { param($Done, $Total, $Rows, $Seconds) } at most every -ProgressSeconds.
        -Fetch: test seam, TEXT of { param($Uri, $OnRetry) } -> the parsed page, run in the lane.
    #>
    param([Parameter(Mandatory)][object[]]$Items, [Parameter(Mandatory)][int]$Lanes, [double]$TimeoutMinutes = 0, [string]$Shape = 'assessment',
          [scriptblock]$OnProgress, [double]$ProgressSeconds = 60, [string]$Fetch = '', [int]$CleanPages = 10)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $q = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    foreach ($it in $Items) { $q.Enqueue($it) }
    $gate = New-SIAzureReadGate -Max $Lanes -CleanPages $CleanPages
    $root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
    $files = New-Object System.Collections.Generic.List[string]
    $files.Add([System.IO.Path]::Combine($root, 'engine', '_shared', 'SI-AzRest.ps1'))
    $mi = [System.IO.Path]::Combine($root, 'auth', 'SI-ManagedIdentity.ps1'); if ([System.IO.File]::Exists($mi)) { $files.Add($mi) }
    $files.Add([System.IO.Path]::Combine($PSScriptRoot, 'Invoke-SIArgPaged.ps1')); $files.Add([System.IO.Path]::Combine($PSScriptRoot, 'Get-SIMdcAssessmentSources.ps1'))
    $signIn = $null; $az = Get-Variable -Scope Global -Name SI_AzRestState -ValueOnly -ErrorAction Ignore
    if ($az -is [hashtable]) { $signIn = @{ Connection = $az.Connection; SubscriptionId = $az.SubscriptionId; TenantId = $az.TenantId } }
    $s = [hashtable]::Synchronized(@{ Queue = $q; Gate = $gate; Results = [hashtable]::Synchronized(@{}); Lines = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]')
            Errors = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)); Arrived = (New-Object System.Threading.SemaphoreSlim(0)); Cancel = (New-Object System.Threading.CancellationTokenSource)
            TimeoutMinutes = $TimeoutMinutes; Shape = $Shape; Fetch = $Fetch; Files = $files.ToArray(); SignIn = $signIn; ErrorAction = 'Stop'
            Culture = [System.Globalization.CultureInfo]::CurrentCulture; UICulture = [System.Globalization.CultureInfo]::CurrentUICulture })
    # (the property list of what the lanes share is made here, before they start: two threads asking first can get nothing)
    foreach ($o in @($s, $gate, $s.Results) + @($Items)) { $null = $o.PSObject.Properties['__si_shared__'] }
    if ($signIn) { $null = $signIn.PSObject.Properties['__si_shared__']; if ($signIn.Connection) { $null = $signIn.Connection.PSObject.Properties['__si_shared__'] } }
    $list = New-Object System.Collections.Generic.List[object]
    try {
        $globals = @(Get-SILaneGlobals -Skip @('SI_AzRestState', 'InvardiaSupportState'))
        for ($i = 1; $i -le $Lanes; $i++) { $list.Add((New-SILane -Script (Get-SIAzureReadLaneText) -State $s -Number $i -Globals $globals)) }
    } catch { [void]$s.Errors.Add((([string]$_.Exception.Message) -split "`n")[0].Trim()) }
    $say = { $l = ''; while ($s.Lines.TryDequeue([ref]$l)) { Write-SIReadProgress $l } }
    $last = [datetime]::UtcNow
    try {
        while (@($list | Where-Object { -not $_.Handle.IsCompleted }).Count -gt 0) {
            if ($s.Results.Count -ge $Items.Count) { break }
            $null = $s.Arrived.Wait(500)
            & $say
            if ($OnProgress -and ($ProgressSeconds -gt 0) -and (([datetime]::UtcNow - $last).TotalSeconds -ge $ProgressSeconds)) {
                $last = [datetime]::UtcNow
                # (a lane may add its result while they are counted: this line is then left out, the next one says it)
                try { $n = 0L; foreach ($k in @($s.Results.Keys)) { $n += @($s.Results[$k].Rows).Count }; $null = & $OnProgress $s.Results.Count $Items.Count $n $sw.Elapsed.TotalSeconds } catch { }
            }
        }
    } finally {
        # (also when the run itself is stopped here: no lane goes on by itself)
        try { $s.Cancel.Cancel() } catch { }
        Close-SILanes -Lanes $list.ToArray()
        & $say
    }
    [pscustomobject]@{ Results = $s.Results; Lanes = $list.Count; Peak = [int]$gate.Peak; Slowed = [int]$gate.Slowed; Seconds = $sw.Elapsed.TotalSeconds; Errors = @($s.Errors) }
}

function Format-SIAzureReadLanesLine {
    <# PURE. The one line after the reads: how long, how many at a time, whether Azure asked to slow down, the slowest ones. #>
    param([Parameter(Mandatory)][string]$What, [Parameter(Mandatory)]$Read, [int]$Total)
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $slow = @($Read.Results.Keys | Sort-Object { - [double]$Read.Results[$_].Seconds } | Select-Object -First 3 | ForEach-Object { [string]::Format($inv, '{0} {1:N0} s', $_, [double]$Read.Results[$_].Seconds) })
    $t = [string]::Format($inv, '{0}: {1} of {2} subscription(s) read in {3:N0} s, up to {4} at a time', $What, $Read.Results.Count, $Total, [double]$Read.Seconds, [Math]::Max(1, [int]$Read.Peak))
    if ([int]$Read.Slowed -gt 0) { $t += [string]::Format($inv, '; Azure asked to slow down {0} time(s), so fewer were read at a time for a while', [int]$Read.Slowed) }
    if ($slow.Count -gt 0) { $t += '; the longest: ' + ($slow -join ', ') }
    $t
}
