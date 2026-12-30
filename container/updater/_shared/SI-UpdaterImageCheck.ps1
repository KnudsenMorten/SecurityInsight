#Requires -Version 5.1
<#
    caj-si-updater -- THE IMAGE CHECK, EVERY 15 MINUTES (SI #1344; owner IMAGE-30MIN-1 2026-11-24: "chg security agent to chk
    img every30 min" / "goal is to get img upd faster when security cve detected in img"; then "lets chg so agent checks ever
    15 min and solutions checks every 15 min"; framework SEC-LANE-1 G5: every 15 minutes).

    The job caj-si-image-check (setup\_shared\SI-ImageCheckJob.ps1) runs THIS image with SI_UPDATER_MODE = image-check, on
    '*/15 * * * *'. Such a run (Invoke-SIUpdaterImageCheckRun, called from Start-SIUpdater.ps1 right after the sign-in):
      1. steps aside -- one INFO line, nothing read from Invardia -- when the nightly update starts now (its own timer's
         slot), when an update execution of caj-si-updater runs, or an earlier image check still runs. Nothing is stopped;
      2. asks Invardia for its ring's release (the one update client, _shared\SI-UpdaterInvardia.ps1 -- the same signed
         manifest, the same ring, the same install key) and acts ONLY on an image-only release of what runs: a fourth version
         part on the running release (Get-SIImageCheckCandidate), then the image-only proof of the downloaded release
         (Get-SIUpdaterImageOnlyDecision: the patch's own What's new of type security, the same engine code). A code
         release is never applied here: a feature release stays on the normal update times (08:30 and 18:30 local time);
         a SECURITY release (the signed manifest's lane, #1722) starts the updater at once
         (Invoke-SIUpdaterSecurityStart) where updates are on. Nothing new = ONE INFO line, nothing saved;
      3. applies it AT ONCE by the updater's own image-only path (Invoke-SIUpdaterImageOnly): the images built in the
         install's registry, the engine jobs moved by digest, the web app / MCP server, the updater last -- a running
         execution keeps the image it started with (image-only is code-identical: the next execution takes the new one),
         nothing is ever stopped. A release that says it must be installed while nothing runs (UPDATE-NEEDS-QUIET.txt)
         waits -- one line, the next check tries again;
      4. moves this job's own image to the updater's (Invoke-SIUpdaterImageCheckJob) and READS BACK EVERY JOB's image
         digest against the digest its build produced in the install's registry (framework RELEASE-DRYRUN-1 case (h),
         Test-SIImageCheckBuildDigest; Get-SIImageCheckDigestProof). Not proven = the run fails and says which job;
      5. reports to Invardia as every update does (the run's stages, the failure reports).
    Until a check decides there is work, its log lines are HELD (Start-SIUpdaterQuiet): a check that finds nothing writes one
    line only; one that acts writes everything it held first. PS 5.1 and 7. No module.
#>

if (-not (Get-Command -Name Get-SIImageCheckJobNames -ErrorAction SilentlyContinue)) {
    foreach ($__siIcF in @('/si/setup/_shared/SI-ImageCheckJob.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'setup', '_shared', 'SI-ImageCheckJob.ps1'))) { if (Test-Path -LiteralPath $__siIcF) { . $__siIcF; break } }
}

function Select-SIUpdaterSizingUnsaid {
    <#
        What Azure did not give (-Lines, one per kind and reason) that this install's log has not said in the last 22 hours: the check
        runs every 15 minutes, so a read that keeps failing is said once a day per reason, as the wake report does
        (cfg.InstallState 'SizingUnreadSaid'). The jobs, their number and the ids in Azure's text do not make a new reason. No database
        to remember it in = nothing here: every update says it. Never throws.
    #>
    param($Store, [AllowEmptyCollection()][string[]]$Lines = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $in = @($Lines | Where-Object { "$_".Trim() })
    if (-not $in.Count -or -not $Store -or -not $Store.Invoke) { return @() }
    $inv = [Globalization.CultureInfo]::InvariantCulture; $now = $NowUtc.ToUniversalTime()
    $said = [ordered]@{}
    try {
        $v = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'SizingUnreadSaid'" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        $t = if ($v) { [string]$(if ($v -is [System.Collections.IDictionary]) { $v['Value'] } else { $v.Value }) } else { '' }
        if ($t.Trim()) {
            foreach ($p in ($t | ConvertFrom-Json -ErrorAction Stop).PSObject.Properties) {
                $at = ConvertTo-SISizingUtc $p.Value
                if ($at -and $at -le $now -and ($now - $at).TotalHours -lt 22) { $said[$p.Name] = $at.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
            }
        }
    } catch { $said = [ordered]@{} }
    $out = @(foreach ($l in $in) {
        $txt = $l -replace '\d+ job\(s\) could not be read \([^)]*\)', 'jobs could not be read' -replace '[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}', '' -replace '\d{4}-\d\d-\d\dT[\d:.]+Z?', ''
        $k = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($txt))) -replace '-', '').Substring(0, 16).ToLowerInvariant()
        if (-not $said.Contains($k)) { $said[$k] = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv); $l }
    })
    if ($out.Count -and (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) { $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'SizingUnreadSaid' -Value (ConvertTo-Json -Compress -InputObject $said) }
    $out
}

function Invoke-SIUpdaterSizingGuard {
    <#
        #1509 / #1510 THE AUTO-RAISE GUARD, every 15 minutes (framework SIZING-1 point 2: a product lowers no default until it
        has a guard that raises one step by itself on an out-of-memory restart). Runs inside the image check (the updater's
        identity: it may change the jobs), before Invardia is asked: every engine job's newest run since its last size change
        -- out of memory (the Container Apps system log) or a memory peak at 85 % of its reserved memory -- makes the NEXT run
        one step larger (setup\_shared\SI-SizingRule.ps1 Invoke-SISizingRule -RaiseOnly: never a lowering, never a start
        size). Each raise is a WARNING line and is added to cfg.InstallState 'Sizing' (the heartbeat's Sizing block). At most
        -BudgetSeconds; the jobs after it are looked at on the next tick. -Seams (tests): Rest, Jobs, NowUtc. Never throws.
        Returns @{ Raised; Lines; Unread = how many reads that failed are said now (a WARNING line each,
        once a day per reason: Select-SIUpdaterSizingUnsaid) }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, $Store, [hashtable]$Env = @{}, [int]$BudgetSeconds = 180, [hashtable]$Seams = @{})
    $lines = New-Object System.Collections.Generic.List[string]
    $unread = 0
    try {
        # both: the image check loads the rule by itself (SI-SizingRule.ps1), and the question to the log stands in SI-JobSizing.ps1
        if (-not (Get-Command -Name Invoke-SISizingRule -ErrorAction SilentlyContinue) -or -not (Get-Command -Name Get-SIJobSizingKql -ErrorAction SilentlyContinue)) {
            foreach ($f in @('/si/setup/_shared/SI-JobSizing.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'setup', '_shared', 'SI-JobSizing.ps1'))) { if (Test-Path -LiteralPath $f) { . $f; break } }
        }
        if (-not (Get-Command -Name Invoke-SISizingRule -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Raised = 0; Lines = @('sizing guard: not in this image -- the nightly update sizes the jobs') } }
        $rest = if ($Seams['Rest']) { $Seams.Rest } else { Get-SIUpdaterRest }
        $now = if ($Seams['NowUtc']) { [datetime]$Seams.NowUtc } else { [datetime]::UtcNow }
        $jobs = if ($Seams.ContainsKey('Jobs')) { @($Seams.Jobs) } else { @(Get-SIRestList -Rest $rest -Uri ('https://management.azure.com/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs?api-version=2025-07-01' -f $SubscriptionId, $ResourceGroup) -What 'the jobs') }
        # the runs that ended out of memory (the Container Apps system log, ONE query) -- none readable = the memory peaks only
        $oom = @(); $rows = @(); $rhRows = @(); $notRead = @()
        $ws = "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key workspaceResourceId }))"   # DATA-SI3-043: the install record
        if ($ws.Trim()) {
            try {
                $url = 'https://management.azure.com{0}/api/query?api-version=2017-10-01' -f $ws.Trim().TrimEnd('/')
                $rows = @(ConvertFrom-SILaQueryAnswer (Invoke-SIRestJson -Rest $rest -Method POST -Uri $url -Body (ConvertTo-Json -InputObject ([ordered]@{ query = (Get-SIJobSizingKql -Kind SystemLogs) }) -Compress) -What 'the Log Analytics query'))
                $oom = @($rows | ForEach-Object { [string]$_.Exec } | Where-Object { $_ } | Select-Object -Unique)
            } catch { $oom = @(); $notRead += ('WARNING: sizing: which runs ended out of memory could not be read from the log ({0}) -- a job is made larger only by its measured memory; the next check tries again' -f $_.Exception.Message) }
            # what the engines recorded of their runs: one that caught the out-of-memory error itself ends Succeeded
            try { $rhRows = @(ConvertFrom-SILaQueryAnswer (Invoke-SIRestJson -Rest $rest -Method POST -Uri $url -Body (ConvertTo-Json -InputObject ([ordered]@{ query = (Get-SIJobSizingKql -Kind RunHealthRows) }) -Compress) -What 'the Log Analytics query')) } catch { $rhRows = @() }
        }
        # the recorded state (the auto-raise history), read from the Pro database
        $state = $null
        if ($Store -and $Store.Invoke) {
            try {
                $v = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'Sizing'" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
                if ($v) { $state = ConvertFrom-SISizingStateJson -Json ([string]$(if ($v -is [System.Collections.IDictionary]) { $v['Value'] } else { $v.Value })) }
            } catch { $state = $null }
        }
        $upd = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { [string](Get-SIUpdaterInstallName -Role updater -Env $Env) } else { 'caj-si-updater' }
        # (a size write sends the job's template back, its image with it: only while the shared image update is kept away)
        $may = if (Get-Command -Name Test-SIUpdaterMayWriteImages -ErrorAction SilentlyContinue) { { Test-SIUpdaterMayWriteImages -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $upd -What 'sizing guard' } } else { $null }
        $g = Invoke-SISizingRule -Rest $rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Jobs $jobs -OomExecutions $oom -SystemLogRows $rows -RunHealthRows $rhRows -State $state -RaiseOnly -BudgetSeconds $BudgetSeconds -UpdaterName $upd -NowUtc $now -BeforeWrite $may
        $unreadLines = @(Get-SISizingUnreadLines -Unread @($g.Unread))
        foreach ($l in @($g.Lines)) { if ($unreadLines -notcontains $l) { $lines.Add($l) } }
        $sayNow = @(Select-SIUpdaterSizingUnsaid -Store $Store -Lines (@($notRead) + $unreadLines) -NowUtc $now)
        foreach ($l in $sayNow) { $lines.Add($l) }
        $unread = $sayNow.Count
        # a raise is recorded at once (the nightly update keeps the history): the item of each raised job replaced in the record
        if ([int]$g.Raised -gt 0 -and $Store -and (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) {
            $raisedNames = @($g.Results | Where-Object { $_.Action -eq 'raised' } | ForEach-Object { [string]$_.Job })
            $keep = @(); if ($state) { $keep = @(@($state.items) | Where-Object { $_ -and [string]$_.name -notin $raisedNames }) }
            $new = @(@($g.Items) | Where-Object { [string]$_.name -in $raisedNames })
            $wao = if ($state -and $state.PSObject.Properties['webAppAlwaysOn'] -and $state.webAppAlwaysOn -is [bool]) { $state.webAppAlwaysOn } else { $null }
            $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'Sizing' -Value (ConvertTo-SISizingStateJson -Items (@($new) + @($keep)) -NowUtc $now -WebAppAlwaysOn $wao -WebAppIdle $(if (Get-Command -Name Get-SIWebAppIdleKept -ErrorAction SilentlyContinue) { Get-SIWebAppIdleKept -State $state } else { $null }))
        }
        [pscustomobject]@{ Raised = [int]$g.Raised; Lines = $lines.ToArray(); Unread = $unread }
    } catch {
        $lines.Add(('sizing guard: not run this tick ({0}) -- the next tick tries again' -f $_.Exception.Message))
        [pscustomobject]@{ Raised = 0; Lines = $lines.ToArray() }
    }
}

function Test-SIImageCheckBuildDigest {
    <#
        PURE. Framework RELEASE-DRYRUN-1 case (h) for ONE job: -Name 'repo:tag' (registry stripped), -RunningDigest (the digest
        the job is pinned to; '' when it runs by tag), -Builds: the install's Succeeded registry runs of exactly that repo:tag
        (@{ Digest; Run }).
          no build of that tag                       NOT proven (fail closed)
          pinned by digest                           OK only when that digest is one this tag's build produced
          by tag, every build of the tag one digest  OK (the tag can only resolve to it)
          by tag, the tag built to several digests   NOT proven (which one runs cannot be told)
        A tag that LOOKS right never passes on its own. @{ Ok; Text }.
    #>
    param([Parameter(Mandatory)][string]$Name, [string]$RunningDigest = '', [AllowEmptyCollection()][object[]]$Builds = @())
    $rd = "$RunningDigest".Trim().ToLowerInvariant()
    $dg = @(@($Builds) | Where-Object { $_ -and "$($_.Digest)" -match '^sha256:[0-9a-f]{64}$' } | ForEach-Object { "$($_.Digest)".ToLowerInvariant() } | Select-Object -Unique)
    $short = { param($d) if ("$d".Length -gt 19) { "$d".Substring(0, 19) } else { "$d" } }
    $runs = (@(@($Builds) | Where-Object { $_ -and "$($_.Run)" } | ForEach-Object { "$($_.Run)" } | Select-Object -Unique)) -join ','
    if (-not $dg.Count) { return [pscustomobject]@{ Ok = $false; Text = ('no build of {0} was read from the install''s registry runs -- NOT proven' -f $Name) } }
    if ($rd) {
        if ($dg -contains $rd) { return [pscustomobject]@{ Ok = $true; Text = ('{0} = the digest its build produced (run {1}) -- OK' -f (& $short $rd), $runs) } }
        return [pscustomobject]@{ Ok = $false; Text = ('runs {0}, but its build produced {1} (run {2}) -- another image under the same tag; NOT proven' -f (& $short $rd), (($dg | ForEach-Object { & $short $_ }) -join ', '), $runs) }
    }
    if ($dg.Count -eq 1) { return [pscustomobject]@{ Ok = $true; Text = ('{0} (by tag; its one build produced it, run {1}) -- OK' -f (& $short $dg[0]), $runs) } }
    [pscustomobject]@{ Ok = $false; Text = ('runs by tag, and the tag was built to {0} different digests -- which one runs cannot be told; NOT proven' -f $dg.Count) }
}

function Start-SIUpdaterQuiet {
    <# From now on Write-UpdLog HOLDS its lines (with their time) instead of writing them. #>
    $global:SI_UpdaterQuiet = New-Object System.Collections.Generic.List[string]
}

function Stop-SIUpdaterQuiet {
    <# Ends the hold. -Flush: the held lines are written now (a check that acts, or fails, shows everything); without it they
       are dropped (a check that found nothing). #>
    param([switch]$Flush)
    $held = $global:SI_UpdaterQuiet
    $global:SI_UpdaterQuiet = $null
    if ($Flush -and $held) { foreach ($l in @($held)) { Write-Host $l } }
}

function Get-SIImageCheckCandidate {
    <#
        PURE. Does this image check act on the code manifest result -Result (Request-SIInvardiaManifest; $null = not asked)
        with the decision -Decision (Get-SIUpdaterInvardiaCodeDecision) for an install that runs -Deployed on ring -Ring?
        Only an IMAGE-ONLY release of what runs (Test-SIImageOnlyVersion: a fourth version part on the running release) goes on;
        everything else is one plain INFO line. Start = $true: a SECURITY code release (#1722) -- not applied here, the updater is
        started for it. @{ Go; Start; Line }.
    #>
    param($Result, $Decision, [AllowEmptyString()][string]$Deployed = '', $Ring = $null)
    $rt = if ($null -ne $Ring -and "$Ring".Trim()) { 'ring {0}' -f "$Ring".Trim() } else { 'its ring' }
    $no = { param($l, [bool]$start = $false) [pscustomobject]@{ Go = $false; Start = $start; Line = ('image check: ' + $l) } }
    if (-not $Result) { return (& $no ('Invardia was not asked this time -- the next check asks again')) }
    $act = "$($Result.Action)"
    if ($act -notin @('update', 'current')) { return (& $no ('nothing to install from {0} ({1}: {2})' -f $rt, $act, "$($Result.Reason)".Trim())) }
    # #1677: an older version refused for want of the signed rollback mark is said as that refusal, never as "nothing new"
    if ($Decision -and $Decision.PSObject.Properties['Refused'] -and $Decision.Refused) { return (& $no ('REFUSED: {0} -- nothing was changed' -f "$($Decision.Reason)".Trim())) }
    if ($Decision -and $Decision.PSObject.Properties['Hold'] -and "$($Decision.Hold)".Trim()) { return (& $no ("$($Decision.Hold)".Trim())) }
    if (-not $Decision -or -not $Decision.Act) { return (& $no ('nothing new -- this install runs the release of {0} ({1})' -f $rt, $(if ("$Deployed".Trim()) { "$Deployed".Trim() } else { "$($Result.Version)" }))) }
    $v = "$($Result.Version)".Trim()
    $io = if (Get-Command -Name Test-SIImageOnlyVersion -ErrorAction SilentlyContinue) { Test-SIImageOnlyVersion -Version $v -Running $Deployed } else { [pscustomobject]@{ Ok = $false; Why = 'this updater cannot tell an image-only release' } }
    if (-not $io.Ok -and $Result.PSObject.Properties['Lane'] -and "$($Result.Lane)" -ceq 'security') { return (& $no ('{0} has {1}, a security release (this install runs {2}) -- the updater installs it now' -f $rt, $v, "$Deployed".Trim()) $true) }
    if (-not $io.Ok) { return (& $no ('{0} has {1}, not an image-only release of the {2} this install runs ({3}) -- the nightly update installs it, this check does not' -f $rt, $v, "$Deployed".Trim(), $io.Why)) }
    [pscustomobject]@{ Go = $true; Start = $false; Line = ('image check: {0} has {1}, an image-only (security) release of the {2} this install runs -- it is installed now' -f $rt, $v, "$Deployed".Trim()) }
}

# #1722: the waits between the starts for ONE security release. A refused start (nothing ran) is tried again at the next check, three
# times; after that, and after a start whose update did not install it (it waits for a pipeline run, or failed), the wait grows to 4
# hours and stays there: a security release is never given up, until it is installed or a newer one takes its place
$script:SISecurityStart = @{ Row = 'SecurityReleaseStart'; RefusedQuick = 3; NextCheckMin = 10; WaitMin = @(60, 120, 240); Code = 'si-upd-0823' }

function Get-SISecurityStartDecision {
    <#
        PURE. Does this check start the updater for the security release -Version (sequence -Sequence)? -State: the state row
        { version, sequence, lastUtc, result (starting | started | refused), starts, refused } or $null. Another sequence or version =
        a new release: at once. @{ Go; Starts; Refused (so far, of this release); WaitMinutes; NextUtc }.
    #>
    param($State, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][long]$Sequence, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SISecurityStart
    $new = [pscustomobject]@{ Go = $true; Starts = 0; Refused = 0; WaitMinutes = 0; NextUtc = $null }
    if (-not $State) { return $new }
    $val = { param($n) if ($State.PSObject.Properties[$n]) { $State.$n } else { $null } }
    $seq = [long]-1; if (-not [long]::TryParse("$(& $val 'sequence')", [ref]$seq) -or $seq -ne $Sequence -or "$(& $val 'version')" -ne $Version) { return $new }
    $starts = 0; $null = [int]::TryParse("$(& $val 'starts')", [ref]$starts); $refused = 0; $null = [int]::TryParse("$(& $val 'refused')", [ref]$refused)
    $raw = & $val 'lastUtc'; $last = [datetime]::MinValue
    if ($raw -is [datetime]) { $last = ([datetime]$raw).ToUniversalTime() }
    elseif (-not [datetime]::TryParse("$raw", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$last)) { $last = [datetime]::MinValue }
    $step = if ("$(& $val 'result')" -eq 'refused') { $refused - $c.RefusedQuick } else { $starts - 1 }
    $wait = if ("$(& $val 'result')" -eq 'refused' -and $refused -lt $c.RefusedQuick) { $c.NextCheckMin } else { $c.WaitMin[[math]::Min([math]::Max($step, 0), $c.WaitMin.Count - 1)] }
    $now = $NowUtc.ToUniversalTime()
    # (a time in the future or none: the clock moved or the row is damaged -- never a reason to wait)
    $go = ($last -eq [datetime]::MinValue) -or ($last -gt $now.AddMinutes(5)) -or ($now -ge $last.AddMinutes($wait))
    [pscustomobject]@{ Go = $go; Starts = $starts; Refused = $refused; WaitMinutes = $wait; NextUtc = $(if ($last -eq [datetime]::MinValue) { $null } else { $last.AddMinutes($wait) }) }
}

function Invoke-SIUpdaterSecurityStart {
    <#
        #1722 (framework UPDATE-1.6 (g), SEC-LANE-1; Invardia rulings 2026-12-19): starts caj-si-updater for a SECURITY code release the
        15-minute check found (SI_UPDATER_MODE = update-now: a normal update run -- it waits for a running pipeline and installs
        between two runs, never cancels one). Recorded before the start (cfg.InstallState 'SecurityReleaseStart'), so one check after
        the other never starts it again and again (Get-SISecurityStartDecision). No database = not started here: the next normal
        update time installs it. From the third refused start in a row on it is a failure on the run report (si-upd-0823), and the tries go on.
        -Seams (tests): SecurityStart { param($Mode) } -> the execution's name; throws = refused. Never throws.
        @{ Action = started | refused | wait | no-store | error; Line; Execution }.
    #>
    param([Parameter(Mandatory)]$Result, [AllowEmptyString()][string]$Line = '', $Store, [hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$ResourceGroup, [datetime]$NowUtc = [datetime]::UtcNow, [hashtable]$Seams = @{})
    $c = $script:SISecurityStart; $v = "$($Result.Version)".Trim(); $seq = [long]$Result.Sequence
    $out = { param($a, $l, $x = '') [pscustomobject]@{ Action = $a; Line = $l; Execution = $x } }
    # one line and nothing else (the check found nothing it may do now)
    $quiet = { param($l) if (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue) { Stop-SIUpdaterQuiet }; $global:SI_ImageCheckIdle = $true; Write-UpdLog $l }
    try {
        if (-not $Store) { $l = 'image check: {0} is a security release -- not started by this check: the database is not open here; the next normal update installs it' -f $v; & $quiet $l; return (& $out 'no-store' $l) }
        $row = $null; $raw = ''
        foreach ($r in @(& $Store.Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'SecurityReleaseStart';" ([ordered]@{}) 'reader' | ForEach-Object { $_ })) {
            if ($r -is [System.Collections.IDictionary]) { $raw = [string]$r['Value'] } elseif ($r -and $r.PSObject.Properties['Value']) { $raw = [string]$r.Value } elseif ($r -is [System.Data.DataRow]) { $raw = [string]$r['Value'] }
        }
        if ("$raw".Trim()) { try { $row = $raw | ConvertFrom-Json -ErrorAction Stop } catch { $row = $null } }
        $d = Get-SISecurityStartDecision -State $row -Version $v -Sequence $seq -NowUtc $NowUtc
        if (-not $d.Go) {
            $l = 'image check: {0} is a security release and waits to be installed -- the updater was started for it {1} time(s), {2} refused; started again after {3:yyyy-MM-dd HH:mm}Z' -f $v, $d.Starts, $d.Refused, $d.NextUtc
            & $quiet $l; return (& $out 'wait' $l)
        }
        if (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue) { Stop-SIUpdaterQuiet -Flush }
        $global:SI_ImageCheckIdle = $false
        if ("$Line".Trim()) { Write-UpdLog $Line }
        $value = { param($res, $starts, $ref, $x) ConvertTo-Json -Compress -InputObject ([ordered]@{ version = $v; sequence = $seq; lastUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); result = $res; starts = [int]$starts; refused = [int]$ref; execution = [string]$x }) }
        if (-not (Save-SIUpdaterInstallStateValue -Store $Store -Name $c.Row -Value (& $value 'starting' ($d.Starts + 1) $d.Refused ''))) {
            $l = 'WARNING: the security release {0}: the updater was not started -- its start could not be recorded; the next check tries again' -f $v
            Write-UpdLog $l; return (& $out 'error' $l)
        }
        $exec = ''
        try {
            if ($Seams['SecurityStart']) { $exec = [string](& $Seams.SecurityStart 'update-now') }
            elseif (Get-Module -Name Pester) { throw 'a test session never starts a job' }
            else {
                $updJob = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { Get-SIUpdaterInstallName -Role updater -Env $Env } else { 'caj-si-updater' }
                $jp = Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + $updJob)
                $r = Invoke-SIUpdaterArm -Method POST -Path ($jp + '/start') -Body (New-SIJobStartTemplate -Job (Invoke-SIUpdaterArm -Path $jp) -Env ([ordered]@{ SI_UPDATER_MODE = 'update-now' }) -What 'the updater job')
                $exec = if ($r -and $r.PSObject.Properties['name'] -and $r.name) { [string]$r.name } elseif ($r -and $r.PSObject.Properties['id'] -and $r.id) { ([string]$r.id -split '/')[-1] } else { '(started)' }
            }
        } catch {
            $n = $d.Refused + 1
            $null = Save-SIUpdaterInstallStateValue -Store $Store -Name $c.Row -Value (& $value 'refused' $d.Starts $n '')
            $l = 'WARNING: the security release {0}: the updater could not be started ({1}; refused {2} time(s) in a row) -- tried again by the 15-minute check and at every normal update time until it is installed' -f $v, (("$($_.Exception.Message)") -split "`n")[0], $n
            Write-UpdLog $l
            if ($n -ge $c.RefusedQuick -and (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue)) { Add-SIUpdaterFailure -Step 'updater' -Text $l -Code $c.Code }
            return (& $out 'refused' $l)
        }
        $null = Save-SIUpdaterInstallStateValue -Store $Store -Name $c.Row -Value (& $value 'started' ($d.Starts + 1) 0 $exec)
        $l = 'the security release {0}: the updater was started for it -- execution {1}' -f $v, $exec
        Write-UpdLog $l; & $out 'started' $l $exec
    } catch {
        $l = 'WARNING: the security release {0}: not started this time ({1}) -- the next check tries again' -f $v, (("$($_.Exception.Message)") -split "`n")[0]
        Write-UpdLog $l; & $out 'error' $l
    }
}

function Test-SIImageCheckAtUpdaterSlot {
    <#
        PURE. Is -NowUtc within -WindowMinutes after a start of the nightly update's timer -Cron ('m h * * *'; lists like
        '30 16,17 * * *' and '*' are read; '' or anything else = $false)? Then the image check steps aside: the update that
        starts now installs what is new. The window is the check's own tick (15 minutes) and the end is EXCLUSIVE, read in
        whole minutes: of the ticks every 15 minutes exactly ONE falls inside it per nightly start (the start's own tick,
        or the one right after a start between two ticks) -- the next tick always checks. (After that a check steps aside
        only while the update itself still runs.)
    #>
    param([Parameter(Mandatory)][datetime]$NowUtc, [AllowEmptyString()][string]$Cron = '', [int]$WindowMinutes = $(if (Get-Command -Name Get-SIImageCheckJobNames -ErrorAction SilentlyContinue) { [int](Get-SIImageCheckJobNames).TickMinutes } else { 15 }))
    $p = @(("$Cron".Trim()) -split '\s+' | Where-Object { $_ })
    if ($p.Count -ne 5 -or $p[2] -ne '*' -or $p[3] -ne '*' -or $p[4] -ne '*') { return $false }
    $nums = { param($f, $max) if ($f -eq '*') { 0..$max } elseif ($f -match '^\d{1,2}(,\d{1,2})*$') { @($f.Split(',') | ForEach-Object { [int]$_ }) } else { $null } }
    $mins = & $nums $p[0] 59; $hours = & $nums $p[1] 23
    if ($null -eq $mins -or $null -eq $hours) { return $false }
    $u = $NowUtc.ToUniversalTime(); $now = $u.Hour * 60 + $u.Minute
    foreach ($h in @($hours)) { foreach ($m in @($mins)) {
        $d = $now - ([int]$h * 60 + [int]$m); if ($d -lt 0) { $d += 1440 }
        if ($d -lt $WindowMinutes) { return $true }
    } }
    $false
}

function Get-SIImageCheckRunningOther {
    <# PURE. The name of an execution in -Executions (ARM shape) that runs now (Running / Processing, no end, started within
       -WithinHours), other than -Self; '' = none. #>
    param([AllowEmptyCollection()][object[]]$Executions = @(), [string]$Self = '', [datetime]$NowUtc = [datetime]::UtcNow, [int]$WithinHours = 24)
    foreach ($e in @($Executions)) {
        if (-not $e -or [string]$e.name -eq $Self) { continue }
        $p = $e.properties
        if (-not $p -or "$($p.status)" -notin @('Running', 'Processing') -or "$($p.endTime)".Trim()) { continue }
        $st = [datetime]::MinValue
        if ("$($p.startTime)".Trim() -and -not [datetime]::TryParse("$($p.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st)) { continue }
        if ($st -ne [datetime]::MinValue -and ($NowUtc.ToUniversalTime() - $st).TotalHours -gt $WithinHours) { continue }
        return [string]$e.name
    }
    ''
}

function ConvertFrom-SIImageCheckImageRef {
    <# PURE. '<registry>/<repo>:<tag>[@sha256:<d>]' -> @{ Registry; Repo; Tag; Digest; Name ('repo:tag') }. #>
    param([AllowEmptyString()][string]$Image)
    $i = "$Image".Trim(); $dg = ''
    if ($i -match '^(?<r>[^@]+)@(?<d>sha256:[0-9a-f]{64})$') { $i = $Matches['r']; $dg = $Matches['d'] }
    $reg = ''; $path = $i
    $first = ($i -split '/')[0]
    if ($i.Contains('/') -and ($first.Contains('.') -or $first.Contains(':'))) { $reg = $first.ToLowerInvariant(); $path = $i.Substring($first.Length + 1) }
    $repo = $path; $tag = ''
    $k = $path.LastIndexOf(':'); if ($k -gt 0) { $repo = $path.Substring(0, $k); $tag = $path.Substring($k + 1) }
    [pscustomobject]@{ Registry = $reg; Repo = $repo; Tag = $tag; Digest = $dg; Name = $(if ($tag) { '{0}:{1}' -f $repo, $tag } else { $repo }) }
}

function ConvertFrom-SIImageCheckRegistryRuns {
    <# PURE. The registry's runs (ARM GET <registry>/runs: value[].properties { runId; status; outputImages[{ repository; tag;
       digest }] }) -> @(@{ Repository; Tag; Digest; Run; Status }). #>
    param($Runs)
    $items = if ($null -eq $Runs) { @() } elseif ($Runs.PSObject.Properties['value']) { @($Runs.value) } else { @($Runs) }
    @(foreach ($r in $items) {
        if (-not $r -or -not $r.properties) { continue }
        foreach ($o in @($r.properties.outputImages)) {
            if (-not $o -or -not "$($o.digest)".Trim()) { continue }
            [pscustomobject]@{ Repository = [string]$o.repository; Tag = [string]$o.tag; Digest = ([string]$o.digest).ToLowerInvariant(); Run = [string]$r.properties.runId; Status = [string]$r.properties.status }
        }
    })
}

function Get-SIImageCheckDigestProof {
    <#
        PURE. Framework RELEASE-DRYRUN-1 case (h) after an image-only swap of -Version: EVERY job (-Jobs, ARM shape) that runs
        an image of a repository this release built (a Succeeded registry run, -Builds, of a tag 'v<Version>' / 'v<Version>-...')
        must run THAT build: its tag is a build of -Version, and its image digest is the one its build produced
        (Test-SIImageCheckBuildDigest -- a tag that LOOKS right never passes on its own). A job of another image (another
        registry, a repository the release did not build) is not this release's. No build of -Version read, or no job on one
        = NOT proven (fail closed). @{ Ok; Checked; Lines; Why }.
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [AllowEmptyCollection()][object[]]$Builds = @(), [Parameter(Mandatory)][string]$Version, [string]$LoginServer = '')
    $vrx = '^v' + [regex]::Escape("$Version".Trim()) + '($|[-_+])'
    $ok = @(@($Builds) | Where-Object { $_ -and "$($_.Status)" -eq 'Succeeded' -and "$($_.Digest)" -match '^sha256:[0-9a-f]{64}$' })
    $repos = @($ok | Where-Object { "$($_.Tag)" -cmatch $vrx } | ForEach-Object { "$($_.Repository)" } | Select-Object -Unique)
    $lines = New-Object System.Collections.Generic.List[string]; $bad = New-Object System.Collections.Generic.List[string]
    if (-not $repos.Count) { return [pscustomobject]@{ Ok = $false; Checked = 0; Lines = @(); Why = ('no build of {0} was read from the install''s registry runs -- the job digests cannot be compared; NOT proven' -f $Version) } }
    $checked = 0
    foreach ($j in @($Jobs | Where-Object { $_ } | Sort-Object { [string]$_.name })) {
        $img = ''; try { $img = [string](@($j.properties.template.containers | Where-Object { $_ })[0].image) } catch { $img = '' }
        if (-not $img.Trim()) { continue }
        $r = ConvertFrom-SIImageCheckImageRef $img
        if ("$LoginServer".Trim() -and $r.Registry -and $r.Registry -ne "$LoginServer".Trim().ToLowerInvariant()) { continue }
        if ($repos -notcontains $r.Repo) { continue }
        $checked++
        # an image named by its digest alone: that digest must be one a build of -Version produced
        if (-not $r.Tag -and $r.Digest) {
            $hit = @($ok | Where-Object { "$($_.Repository)" -eq $r.Repo -and "$($_.Digest)".ToLowerInvariant() -eq $r.Digest -and "$($_.Tag)" -cmatch ('^v?' + [regex]::Escape("$Version".Trim()) + '($|[-_+])') })
            if ($hit.Count) { $lines.Add(('{0}: {1}@{2} = the digest a build of {3} produced (run {4}) -- OK' -f $j.name, $r.Repo, $r.Digest.Substring(0, 19), $Version, "$($hit[0].Run)")); continue }
        }
        if ($r.Tag -cnotmatch $vrx) { $bad.Add(('{0} runs {1}, not the build of {2}' -f $j.name, $r.Name, $Version)); $lines.Add(('{0}: {1} -- MISMATCH (not a build of {2})' -f $j.name, $r.Name, $Version)); continue }
        $mine = [object[]]@($ok | Where-Object { "$($_.Repository)" -eq $r.Repo -and "$($_.Tag)" -ceq $r.Tag } | ForEach-Object { [pscustomobject]@{ Digest = $_.Digest; Run = $_.Run } })
        $dg = Test-SIImageCheckBuildDigest -Name $r.Name -RunningDigest $r.Digest -Builds $mine
        $lines.Add(('{0}: {1} -- {2}' -f $j.name, $r.Name, $dg.Text))
        if (-not $dg.Ok) { $bad.Add(('{0}: {1}' -f $j.name, $dg.Text)) }
    }
    if (-not $checked) { return [pscustomobject]@{ Ok = $false; Checked = 0; Lines = $lines.ToArray(); Why = ('no job runs an image of {0} ({1} built) -- NOT proven' -f $Version, ($repos -join ', ')) } }
    if ($bad.Count) { return [pscustomobject]@{ Ok = $false; Checked = $checked; Lines = $lines.ToArray(); Why = ('{0} of {1} job(s) do not run the digest their build of {2} produced: {3}' -f $bad.Count, $checked, $Version, ($bad -join '; ')) } }
    [pscustomobject]@{ Ok = $true; Checked = $checked; Lines = $lines.ToArray(); Why = ('every job on an image of {0} ({1}) runs the digest its build produced -- read back' -f $Version, $checked) }
}

function Invoke-SIImageCheckDigestProof {
    <# The read-back of Get-SIImageCheckDigestProof against this install: every job of the resource group and the registry's
       runs (ARM). -Jobs { } / -Runs { } / -LoginServer: test seams. Never throws (a read that fails = NOT proven). #>
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$AcrName,
          [Parameter(Mandatory)][string]$SubscriptionId, [string]$LoginServer = '', [scriptblock]$Jobs, [scriptblock]$Runs)
    try {
        $acrId = ''
        if (-not $Runs -or -not $LoginServer) { $acr = Get-SIUpdaterRegistry -AcrName $AcrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup; $acrId = [string]$acr.id; if (-not $LoginServer) { $LoginServer = [string]$acr.loginServer } }
        $jl = if ($Jobs) { @(& $Jobs) } else { @(Get-SIUpdaterJobs -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) }
        $rl = if ($Runs) { & $Runs } else { Invoke-SIUpdaterArm -Path ($acrId.TrimEnd('/') + '/runs?$top=100') -ApiVersion '2019-06-01-preview' }
        Get-SIImageCheckDigestProof -Jobs $jl -Builds @(ConvertFrom-SIImageCheckRegistryRuns $rl) -Version $Version -LoginServer $LoginServer
    } catch { [pscustomobject]@{ Ok = $false; Checked = 0; Lines = @(); Why = ('the job digests could not be read back ({0}) -- NOT proven' -f $_.Exception.Message) } }
}

function Invoke-SIUpdaterImageCheckJob {
    <# caj-si-image-check kept present and on the updater's image (setup\_shared\SI-ImageCheckJob.ps1, read back) -- on every
       updater run and after an image check's swap. A job that is as it must be says nothing (-Quiet). Never throws. -Arm: seam. #>
    # -Rest (#1413): the SI REST seam the resource group's identities are read with (default: the updater's own; with -Arm = a test, only when given)
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$UpdaterJob = 'caj-si-updater', [scriptblock]$Arm, [switch]$Quiet, [scriptblock]$Rest)
    try {
        if (-not (Get-Command -Name Invoke-SIImageCheckJobEnsure -ErrorAction SilentlyContinue)) { return $null }
        if (-not $Rest -and -not $Arm -and (Get-Command -Name Get-SIUpdaterRest -ErrorAction SilentlyContinue)) { try { $Rest = Get-SIUpdaterRest } catch { $Rest = $null } }
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -ApiVersion (Get-SIImageCheckJobNames).AppApi -Body $Body -AllowNotFound:($Method -eq 'GET') } }
        $ensure = @{ Arm = $Arm; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; UpdaterJob = $UpdaterJob }; if ($Rest) { $ensure.Rest = $Rest }
        $r = Invoke-SIImageCheckJobEnsure @ensure
        if (-not ($Quiet -and $r.Action -eq 'kept')) { Write-UpdLog $r.Reason }
        $r
    } catch { Write-UpdLog ('WARNING: the image check job could not be checked ({0}) -- the next update tries again' -f $_.Exception.Message); $null }
}

function Invoke-SIUpdaterDeadIdentities {
    <# #1413: a deleted user-assigned identity taken off SI's jobs and apps (setup\_shared\SI-LiveIdentities.ps1,
       Invoke-SIDeadIdentityCleanup: fail closed, identity-only PATCH, read back) -- on every updater run right after the image
       check job is kept present, and after an image check's swap. Each problem is a WARNING line and an updater failure report
       (step settings). Quiet when every identity exists. Never throws. -Rest: seam. #>
    # -Switch: the off-switch's value (default: the setting SI_Updater_IdentityCleanup in the database -- DATA-SI3-B011, never the
    # job's environment; off = nothing checked)
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Rest, [AllowNull()][string]$Switch = $(if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_IdentityCleanup' } else { '' }))
    $soft = { param($t) Write-UpdLog $t; if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'settings' -Text $t } }
    try {
        if (-not (Get-Command -Name Invoke-SIDeadIdentityCleanup -ErrorAction SilentlyContinue)) { & $soft 'identities: the clean-up of deleted identities is not in this image (setup\_shared\SI-LiveIdentities.ps1 not loaded) -- nothing checked'; return $null }
        if (-not (Test-SIDeadIdentityCleanupOn $Switch)) { Write-UpdLog 'identities: the clean-up of deleted identities is switched off (SI_Updater_IdentityCleanup = off) -- nothing checked'; return $null }
        if (-not $Rest) { if (-not (Get-Command -Name Get-SIUpdaterRest -ErrorAction SilentlyContinue)) { return $null }; $Rest = Get-SIUpdaterRest }
        $r = Invoke-SIDeadIdentityCleanup -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $quiet = (-not @($r.Removed).Count -and -not @($r.Problems).Count -and -not @($r.Held).Count -and -not @($r.Soft).Count -and -not @($r.Lines | Where-Object { $_ -match 'nothing removed|exists \(its own read' }).Count)
        if (-not $quiet) { foreach ($l in @($r.Lines)) { Write-UpdLog $l } }
        if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { foreach ($p in @($r.Problems) + @($r.Soft)) { Add-SIUpdaterFailure -Step 'settings' -Text $p } }
        $r
    } catch { Write-UpdLog ('WARNING: identities: not checked ({0}) -- the next update checks again' -f $_.Exception.Message); $null }
}
function Wait-SIUpdaterImageCheckEnded {
    <# A NIGHTLY update waits for an image check that runs now to end (two runs never change the install at once; the image
       check steps aside at the update's own slot, so this is seconds -- or a swap it is finishing). Bounded by -MaxMinutes.
       -Executions { } -> caj-si-image-check's executions; -Sleep / -Now: seams. Returns the line ('' = none ran). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Executions, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow },
          [int]$PollSeconds = 15, [int]$MaxMinutes = 120)
    $t0 = & $Now; $first = ''
    while ($true) {
        $run = ''
        try { $run = Get-SIImageCheckRunningOther -Executions @(& $Executions) -NowUtc (& $Now) } catch { return '' }
        if (-not $run) { return $(if ($first) { 'the image check {0} has ended -- the update goes on' -f $first } else { '' }) }
        if (-not $first) { $first = $run }
        if (((& $Now) - $t0).TotalMinutes -ge $MaxMinutes) { return ('the image check {0} still runs after {1} min -- the update goes on (it was not stopped)' -f $run, $MaxMinutes) }
        & $Sleep $PollSeconds
    }
}

function Invoke-SIUpdaterImageCheckRun {
    <#
        ONE IMAGE CHECK (the file header, steps 1-5). Called by Start-SIUpdater.ps1 for SI_UPDATER_MODE = image-check, after
        the sign-in and the database, BEFORE every step of a normal update run (no secret hand-over, no support or identity
        step, no licence request, no size step, no template step -- the nightly update does those). Returns the exit code.
        -Seams (tests): UpdaterCron { } -> the nightly timer; UpdaterExecutions { } / OwnExecutions { } -> ARM executions;
        Deployed { } -> the release that runs; Invardia (the seams of Invoke-SIUpdaterFromInvardia). Never stops anything.
    #>
    param([hashtable]$Env = @{}, $Store, [string]$StoreError = '', [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$AcrName, [string[]]$Blocked = @(), [hashtable]$Seams = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    $get = { param($k) $v = if ($Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; if ([string]::IsNullOrWhiteSpace($v)) { '' } else { "$v".Trim() } }
    $n = Get-SIImageCheckJobNames
    $updJob = if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { Get-SIUpdaterInstallName -Role updater -Env $Env } else { 'caj-si-updater' }
    if ($null -eq $global:SI_UpdaterQuiet) { Start-SIUpdaterQuiet }
    $idle = { param($line) Stop-SIUpdaterQuiet; $global:SI_ImageCheckIdle = $true; Write-UpdLog $line; 0 }
    $global:SI_UpdaterStep = 'image-check'
    try {
        # 0. THE IMAGE UPDATE JOB, compared in full with what SecurityInsight writes on EVERY image check -- before anything makes
        # this check step aside (an update that runs or waits, updates switched off): every 15 minutes
        # ($script:SIUpdaterImageJobCheckMinutes; docs/DESIGN.md). Only that job is written here, and never while it runs
        if ($Seams['ImageJob']) { $null = & $Seams.ImageJob }
        elseif (-not (Get-Module -Name Pester) -and (Get-Command -Name Invoke-SIUpdaterImageUpdateJob -ErrorAction SilentlyContinue)) {
            $null = Invoke-SIUpdaterImageUpdateJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -UpdaterJob $updJob -Channel '' -OnlyExisting -JobOnly -Quiet -SettingsStore $Store
            # Invardia ruling 2026-12-18 (security): a NEW result of the image update job sends the full heartbeat at once
            # (with this run's own store; a send that did not happen is said, and tried again at the next check)
            if ($Store -and (Get-Command -Name Invoke-SIUpdaterImageResultHeartbeat -ErrorAction SilentlyContinue)) {
                try { if ((Invoke-SIUpdaterImageResultHeartbeat -Arm (Get-SIUpdaterImageUpdateArm) -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Store $Store).Action -eq 'failed') { Write-UpdLog 'WARNING: the new result of the security image update was not sent at once -- the next check tries again' } }
                catch { Write-UpdLog ('WARNING: the new result of the security image update was not sent at once ({0}) -- the next check tries again' -f (("$($_.Exception.Message)") -split "`n")[0]) }            }
        }
        # 1. the nightly update starts now, an update runs, or an earlier check runs: step aside (nothing is stopped)
        $cron = if ($Seams['UpdaterCron']) { [string](& $Seams.UpdaterCron) } elseif (Get-Command -Name Get-SIUpdaterOwnTimer -ErrorAction SilentlyContinue) { [string](Get-SIUpdaterOwnTimer -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $updJob).Cron } else { '' }
        if (Test-SIImageCheckAtUpdaterSlot -NowUtc $NowUtc -Cron $cron) { return (& $idle ('image check: the nightly update starts now (''{0}'' UTC) -- it installs what is new; nothing checked here' -f $cron)) }
        $execOf = { param($job) @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/{0}/executions' -f $job)) -List) }
        $updEx = if ($Seams['UpdaterExecutions']) { @(& $Seams.UpdaterExecutions) } else { @(& $execOf $updJob) }
        $run = Get-SIImageCheckRunningOther -Executions $updEx -NowUtc $NowUtc
        if ($run) { return (& $idle ('image check: the update {0} runs now -- nothing checked here; it was not stopped' -f $run)) }
        $ownEx = if ($Seams['OwnExecutions']) { @(& $Seams.OwnExecutions) } else { @(& $execOf $n.Job) }
        $run = Get-SIImageCheckRunningOther -Executions $ownEx -Self (& $get 'CONTAINER_APP_JOB_EXECUTION_NAME') -NowUtc $NowUtc
        if ($run) { return (& $idle ('image check: the earlier check {0} still runs -- nothing checked here; it was not stopped' -f $run)) }
        # 1b. SEC-LANE-1: the base of each running image as the shared job measures it, for the heartbeat (Update.runningImages[]
        # .baseRepo / .baseDigest) -- only now that no update or other check runs, and only for an image digest not measured yet (M2)
        if ($Seams['ImageBases']) { $null = & $Seams.ImageBases }
        elseif (-not (Get-Module -Name Pester) -and $Store -and (Get-Command -Name Save-SIUpdaterImageBases -ErrorAction SilentlyContinue)) {
            # only the images of the install's OWN registry count (a Microsoft image another job runs is never measured) -- by the
            # registry's real login server, as the digest proof reads it (a registry whose name is not its login server too)
            $ibLogin = ''; try { $ibLogin = [string](Get-SIUpdaterRegistry -AcrName $AcrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup).loginServer } catch { $ibLogin = '' }
            if (-not "$ibLogin".Trim()) { $ibLogin = '{0}.azurecr.io' -f "$AcrName".Trim().ToLowerInvariant() }
            $null = Save-SIUpdaterImageBases -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Store $Store -NowUtc $NowUtc -LoginServer $ibLogin
        }
        # 1a. no update runs: a rolling mark a stopped one left is set back, so the security image update goes on
        if (-not (Get-Module -Name Pester) -and (Get-Command -Name Clear-SIUpdaterStaleImageMark -ErrorAction SilentlyContinue)) { $null = Clear-SIUpdaterStaleImageMark -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $updJob }
        # 1b. #1510 THE AUTO-RAISE GUARD (its own time budget; a raise, and once a day a figure Azure did not give, is a WARNING line, said even when the check finds nothing)
        if (-not $Seams.ContainsKey('NoSizingGuard') -and (Get-Command -Name Invoke-SIUpdaterSizingGuard -ErrorAction SilentlyContinue)) {
            $sg = Invoke-SIUpdaterSizingGuard -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Store $Store -Env $Env -Seams $(if ($Seams['Sizing']) { $Seams['Sizing'] } else { @{} })
            if ([int]$sg.Raised -gt 0 -or [int]$sg.Unread -gt 0) { Stop-SIUpdaterQuiet -Flush }
            foreach ($l in @($sg.Lines)) { if ($l -match '^WARNING') { Write-UpdLog $l } }
        }
        # 2. the install's names, and the customer's switch for updates from Invardia (off = no check either)
        if (Get-Command -Name Invoke-SIUpdaterInstallNames -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterInstallNames -Env $Env -Store $Store }
        $sw = $null
        if (Get-Command -Name Get-SIUpdaterAutoSwitches -ErrorAction SilentlyContinue) { $sw = Get-SIUpdaterAutoSwitches -Env $Env -Store $Store -StoreFailed:([bool]$StoreError) -StoreError $StoreError }
        # framework UPDATE-NOW: a FORCED update is read on THIS check (Invardia's update-now signal, force + forceReason) --
        # BEFORE the off-switch's return below, so an install whose updates are off says "NOT updated: ..." once instead of
        # nothing. A force it follows starts the updater in forced mode, and this check ends (nothing else changes the install
        # at the same time). SI-UpdaterForce.ps1; a check that fails is one line, the image check goes on.
        if ($Seams['Force'] -or (Get-Command -Name Invoke-SIUpdaterForceCheck -ErrorAction SilentlyContinue)) {
            $fc = if ($Seams['Force']) { & $Seams.Force $sw } else { Invoke-SIUpdaterForceCheck -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -Switches $sw -Blocked $Blocked -NowUtc $NowUtc }
            if ($fc -and [string]$fc.Action -eq 'started') { Stop-SIUpdaterQuiet -Flush; $global:SI_ImageCheckIdle = $false; return 0 }
        }
        # #1722: switched off by the customer = only a SECURITY release is looked for (the owner's decision 6d1ec645: it passes the switch;
        # Test-SIProSecurityPassesSwitch, on) -- the client then asks with featureUpdatesOff: true; a switch that could not be read = nothing
        $offHere = [bool]($sw -and $sw['SI_InvardiaUpdate_Enabled'] -and -not $sw['SI_InvardiaUpdate_Enabled'].On)
        if ($offHere -and ("$($sw['SI_InvardiaUpdate_Enabled'].Source)" -eq 'unreadable' -or -not (Test-SIProSecurityPassesSwitch))) { return (& $idle ('image check: updates from Invardia are off on this install -- nothing checked ({0})' -f $sw['SI_InvardiaUpdate_Enabled'].Text)) }
        # 3-5. the one update client, in its image-check mode (it says the one line itself when there is nothing to do)
        $dep = if ($Seams['Deployed']) { [string](& $Seams.Deployed) } else { Get-SIUpdaterDeployed -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Env $Env }
        $fa = @{ Env = $Env; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; AcrName = $AcrName; Blocked = $Blocked; Store = $Store; Deployed = $dep }
        if ($offHere) { $fa.SecurityOnly = $true }
        if ($Seams['Invardia']) { $fa.Seams = $Seams['Invardia'] }
        if ($Seams['SIRoot']) { $fa.SIRoot = [string]$Seams['SIRoot'] }
        if ($Seams['Work']) { $fa.Work = [string]$Seams['Work'] }
        @(Invoke-SIUpdaterFromInvardia @fa)[-1]
    } catch {
        Stop-SIUpdaterQuiet -Flush
        # a refused read stops the check (it could run beside an update): which permission, and that the installed version stays
        if ("$($_.Exception.Message)" -match '(?i)HTTP 40[13]\b|\(40[13]\)|AuthorizationFailed|does not have authorization') {
            Write-UpdLog 'WARNING: image check: a permission is missing (the updater identity needs Contributor on the resource group) -- nothing was checked; the installed version stays as it is, and the next check tries again'
        }
        throw
    } finally {
        if ($global:SI_UpdaterQuiet) { Stop-SIUpdaterQuiet -Flush }
    }
}
