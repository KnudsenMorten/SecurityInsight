#Requires -Version 5.1
<#
    caj-si-updater -- THE CUSTOMER CA LAYER, every update run (#1639, framework CUSTOMER-TRUST-LAYER-1 v5 points 5, 12-16).

    The updater is the layer's self-heal path (rule point 13): it reads the install's vault secret customer-trust-ca with its
    OWN identity inside the network, decides with Invardia's helper (carry / strip / keep) and carries the layer to every SI
    app and job on its route (setup\_shared\SI-CustomerTrust.ps1 Invoke-SICustomerTrustConverge) -- the web app, the MCP app,
    the updater itself, the image check and the support query job by VALUE, the engine jobs by the Key Vault reference.
    It records:
      * cfg.InstallState 'TrustLayer'      { block (the heartbeat's TrustLayer, never the PEM), decision, private, fallback,
                                             checkedUtc[, rightsRemoved] } -- the heartbeat sends block, raises si-trust-1801..1804
                                             from it, and the web app's card reads it;
      * cfg.InstallState 'TrustLayerMail'  the mails sent (key -> sentUtc): ONE mail per condition (CT-MAIL-1..5, the shared
                                             text set) to the alert recipients (SI_GuardMail_To, else MailTo, else the SuperAdmins).
    It needs PowerShell 7.2 (the helper does); a public install is never touched. NEVER throws, never fails or holds the update.
#>

function New-SIUpdaterTrustSecretReader {
    <# The -ReadSecret block of the customer CA notice mails: { param($s) <the secret's value> } read from -VaultName, or $null
       when no vault is named or the reader is not loaded. A .GetNewClosure() block cannot see a dot-sourced function by its
       name (SIv3-RaSnapshotReaderScope), so the reader is captured first and called through & $kvRead. #>
    param([AllowEmptyString()][string]$VaultName)
    $kvRead = ${function:Get-SIKeyVaultSecretValue}
    if (-not "$VaultName".Trim() -or -not $kvRead) { return $null }
    $kv = "$VaultName".Trim()
    { param($s) & $kvRead -VaultName $kv -Name $s }.GetNewClosure()
}

function Read-SIUpdaterCustomerTrustState {
    <# One cfg.InstallState value (-Name TrustLayer | TrustLayerMail) parsed; $null when there is NONE (no row, an empty value).
       -Strict (re-check nit): a read or parse that FAILS throws 'the record <Name> could not be read' -- told apart from none, so
       the caller never saves over a record it could not read. Without -Strict a failure is $null too (never throws). #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][ValidateSet('TrustLayer', 'TrustLayerMail')][string]$Name, [switch]$Strict)
    try {
        $rows = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = @Name" @{ Name = $Name } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { return $null }
        $v = if ($rows[0] -is [System.Collections.IDictionary]) { [string]$rows[0]['Value'] } else { [string]$rows[0].Value }
        if (-not $v.Trim()) { return $null }
        $v | ConvertFrom-Json -ErrorAction Stop
    } catch { if ($Strict) { throw ('the record {0} could not be read' -f $Name) }; $null }
}

function Get-SIUpdaterCustomerTrustSupportQueryState {
    <# The support query job's accept rule for the layer, read from Azure by the updater's own identity (never from
       cfg.InstallState, which the engine can write). $null when it cannot be asked (no PowerShell 7.2, no library). -Rest / -Lib:
       test seams. Never throws. #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Rest, [string]$Lib = '')
    try {
        if ($PSVersionTable.PSVersion -lt [version]'7.2') { return $null }
        $root = if (Get-Variable -Name siAutoRoot -ValueOnly -ErrorAction SilentlyContinue) { [string](Get-Variable -Name siAutoRoot -ValueOnly) } else { '' }
        $file = if ($Lib) { $Lib } elseif ($root) { [IO.Path]::Combine($root, 'setup', '_shared', 'SI-CustomerTrust.ps1') } else { '' }
        if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
        . $file
        $names = @{}
        foreach ($role in 'web', 'mcp', 'updater') { try { $names[$role] = Get-SIUpdaterInstallName -Role $role -Env $Env } catch { } }
        if (-not $Rest) { $Rest = Get-SIUpdaterRest }
        $kv = if ($Env.ContainsKey('SI_UPDATER_KEY_VAULT')) { "$($Env['SI_UPDATER_KEY_VAULT'])".Trim() } else { "$([Environment]::GetEnvironmentVariable('SI_UPDATER_KEY_VAULT'))".Trim() }
        Get-SICustomerTrustSupportQueryState -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $kv -Names $names
    } catch { $null }
}
function Invoke-SIUpdaterCustomerTrustStep {
    <#
        The layer converged, recorded and its mails sent -- on EVERY update run (also the post-roll run, after the roll's own
        job writes). -Rest / -Lib / -Mail / -Now / -Sleep / -Converge: test seams. Returns the converge's result, or $null.
    #>
    param([hashtable]$Env = @{}, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [scriptblock]$Rest, [string]$Lib = '', [scriptblock]$Mail, [scriptblock]$Sleep, [scriptblock]$Converge, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
          # the 15-minute image check: only when the last check is at least this old (0 = always)
          [int]$MinMinutesSinceLast = 0,
          # review A-S5 (test seam): is an update run of this install going on now? (default: the updater job's executions)
          [scriptblock]$UpdateRunning)
    $prevStep = $global:SI_UpdaterStep
    try {
        if ($PSVersionTable.PSVersion -lt [version]'7.2') { return $null }
        $root = if (Get-Variable -Name siAutoRoot -ValueOnly -ErrorAction SilentlyContinue) { [string](Get-Variable -Name siAutoRoot -ValueOnly) } else { '' }
        $file = if ($Lib) { $Lib } elseif ($root) { [IO.Path]::Combine($root, 'setup', '_shared', 'SI-CustomerTrust.ps1') } else { '' }
        if (-not $Converge) {
            if (-not $file -or -not (Test-Path -LiteralPath $file)) { return $null }
            # dot-sourced HERE, in this scope (never from a .GetNewClosure() block)
            . $file
        }
        $global:SI_UpdaterStep = 'settings'
        $get = { param($k) if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
        $names = @{}
        foreach ($role in 'web', 'mcp', 'updater') { try { $names[$role] = Get-SIUpdaterInstallName -Role $role -Env $Env } catch { } }
        if (-not $Rest) { $Rest = Get-SIUpdaterRest }
        $prev = $null; $prevFailed = $false
        if ($Store) {
            try { $prev = Read-SIUpdaterCustomerTrustState -Store $Store -Name 'TrustLayer' -Strict }
            catch { $prevFailed = $true; Write-UpdLog 'customer CA certificate: the last record could not be read -- this run does not save over it' }
        }
        if ($MinMinutesSinceLast -gt 0) {
            # without a Pro database (or its record unreadable) the last check is not known here: the image check leaves it to the nightly update
            if (-not $Store -or $prevFailed) { return $null }
            $last = $null
            if ($prev -and $prev.PSObject.Properties['checkedUtc']) { $lv = $prev.checkedUtc; $last = if ($lv -is [datetime]) { $lv.ToUniversalTime() } else { $d = [datetime]::MinValue; if ([datetime]::TryParse([string]$lv, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $d } else { $null } } }
            if ($null -ne $last -and ($Now.UtcDateTime - $last).TotalMinutes -lt $MinMinutesSinceLast) { return $null }
            # review A-S5: the image check never converges while an update run is going on (two writers of the same apps and jobs);
            # executions that cannot be read count as running
            $busy = $true
            try {
                if ($UpdateRunning) { $busy = [bool](& $UpdateRunning) }
                else {
                    $updJob = Get-SIUpdaterInstallName -Role updater -Env $Env
                    $ex = @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/{0}/executions' -f $updJob)) -List)
                    $busy = @($ex | Where-Object { $_ -and [string]$_.properties.status -in 'Running', 'Processing' }).Count -gt 0
                }
            } catch { $busy = $true }
            if ($busy) { return $null }
            # its writes send whole templates back: only while the shared image update is kept away
            if ((Get-Command -Name Test-SIUpdaterMayWriteImages -ErrorAction SilentlyContinue) -and -not (Test-SIUpdaterMayWriteImages -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob $(if ($names['updater']) { [string]$names['updater'] } else { 'caj-si-updater' }) -What 'customer CA certificate')) { return $null }
        }
        $a = @{ Rest = $Rest; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; VaultName = (& $get 'SI_UPDATER_KEY_VAULT'); Names = $names; Previous = $prev; Now = $Now }
        if ($Sleep) { $a['Sleep'] = $Sleep }
        $r = if ($Converge) { & $Converge $a } else { Invoke-SICustomerTrustConverge @a }
        if (-not $r) { return $null }
        foreach ($l in @($r.Lines)) { Write-UpdLog $l }
        foreach ($f in @($r.Failures)) {
            $code = if ("$f" -match 'si-trust-1804') { 'si-trust-1804' } else { '' }
            Add-SIUpdaterFailureIf 'settings' ([string]$f) $code
        }
        if ($Store -and $null -ne $r.Record -and -not $prevFailed) {
            $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'TrustLayer' -Value (ConvertTo-Json -InputObject $r.Record -Depth 12 -Compress)
            # the customer's mails: ONE per condition, the shared texts; the record keeps only what still holds. The mails sent
            # could not be read = no mail and nothing saved this run (never a mail sent twice, never a record saved over)
            $sentObj = $null
            try { $sentObj = Read-SIUpdaterCustomerTrustState -Store $Store -Name 'TrustLayerMail' -Strict }
            catch { Write-UpdLog 'customer CA certificate: the mails sent could not be read -- no mail this run'; return $r }
            $sent = @{}; if ($sentObj) { foreach ($p in $sentObj.PSObject.Properties) { $sent[[string]$p.Name] = [string]$p.Value } }
            $due = Get-SICustomerTrustNotices -Record $r.Record -Sent $sent -Now $Now
            $keep = [ordered]@{}; foreach ($k in @($due.Keep.Keys | Sort-Object)) { $keep[$k] = $due.Keep[$k] }
            foreach ($n in @($due.Notices)) {
                $ok = $false
                if ($Mail) { try { $ok = [bool](& $Mail $n) } catch { $ok = $false } }
                elseif (Get-Command -Name Send-SIUpdaterNoticeMail -ErrorAction SilentlyContinue) {
                    $kv = & $get 'SI_UPDATER_KEY_VAULT'
                    $rs = New-SIUpdaterTrustSecretReader -VaultName $kv
                    $m = Send-SIUpdaterNoticeMail -Notice $n -Store $Store -ReadSecret $rs -SIRoot $root
                    $ok = [bool]$m.Sent
                    if (-not $ok) { Write-UpdLog ('customer CA certificate: the mail ''{0}'' was not sent: {1}' -f $n.Subject, $m.Why) }
                }
                if ($ok) { $keep[$n.Key] = $Now.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); Write-UpdLog ('customer CA certificate: mailed -- {0}' -f $n.Subject) }
            }
            $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'TrustLayerMail' -Value $(if ($keep.Count) { ConvertTo-Json -InputObject $keep -Compress } else { '{}' })
        }
        $r
    } catch {
        # never a body or a value in a line (Invardia 2026-12-11): SI's own words, else the HTTP status, else the error's type
        $said = if (Get-Command -Name Get-SICtSafeError -ErrorAction SilentlyContinue) { Get-SICtSafeError $_ } elseif ("$($_.Exception.Message)" -match 'HTTP (\d{3})') { 'HTTP ' + $Matches[1] } else { 'an unexpected error ({0})' -f $_.Exception.GetType().Name }
        try { Write-UpdLog ('customer CA certificate: not checked ({0}) -- the next update checks it' -f $said) } catch { }
        $null
    } finally { $global:SI_UpdaterStep = $prevStep }
}
