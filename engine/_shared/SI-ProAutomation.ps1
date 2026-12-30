#Requires -Version 5.1
<#
    SecurityInsight Pro -- WHAT IT DOES WITH INVARDIA BY ITSELF, and the two switches that turn it off.

    Owner decision 2026-10-05 (the same treatment as the status reports): a Pro install asks Invardia for its licence by
    itself and takes its Pro updates from Invardia by itself -- both ON by default, fresh and upgraded installs alike, and
    both switchable by the customer:

      SI_LicenseRequest_Auto      the updater job asks Invardia for a licence when there is none, it ends within 30 days,
                                  or it is in its grace period; quiet while the licence is valid.
      SI_InvardiaUpdate_Enabled   the updater job checks Invardia for this install's ring and applies a release (signed
                                  manifest, hold on a manual step or a too-old version, restore on failure).

    Where a switch comes from, first wins: the Pro settings database (cfg.Setting, scope 'solution' -- the web app's
    Settings page), else ON. DATA-SI3-B011: never the job's environment. If the Pro database cannot be READ the step is skipped for this
    run (a customer's "off" is never overruled by an unreadable database).

    The licence notice: what the updater audits and mails after a licence request (Get-SILicenceRequestNotice). Success
    (a licence installed) and failure (refused, rejected, invalid, network, error) are audited and mailed; a failure that
    keeps repeating is mailed again only after 7 days. Nothing is said while the licence is valid or a request is waiting.

    Everything here is PURE except Read-SIProSolutionSettings (one SELECT through the store's seam). Never throws.
    Customer-facing words only. PS 5.1 and 7.
#>
# (3.1.115) the settings that wait in the settings move's record: which names, and the check of such a row
$siWaitFile = Join-Path $PSScriptRoot 'SI-WaitingSettings.ps1'
if (Test-Path -LiteralPath $siWaitFile) { . $siWaitFile }

# ($script: is read in the script that CALLS a function, not in this file: a job started from another script finds the function
# there already, so this file is not loaded again and its variables are empty. The state is therefore made where it is missing.)
function Get-SIProAutoRule {
    <# The two automatic steps' switches, words and mail rule. #>
    if ($null -eq $script:SIProAuto) {
        $script:SIProAuto = @{
    # DATA-SI3-B011: both switches are settings in the database ONLY -- a job environment value is never read (the move
    # imported any that existed into cfg.Setting before this release rolled)
    Switches = [ordered]@{
        SI_LicenseRequest_Auto    = @{ Label = 'automatic licence request';  OffText = 'automatic licence request is off' }
        SI_InvardiaUpdate_Enabled = @{ Label = 'Pro updates from Invardia'; OffText = 'Pro updates from Invardia are off'; OffWhat = 'only security releases from Invardia are installed; feature releases wait until updates are on again' }
    }
    # >>> THE SWITCH (#1722, framework UPDATE-1.6 (g)): does a SECURITY release install although the customer switched updates off?
    # ON by the owner's decision 6d1ec645-6afb-f111-98e5-000d3abb1c90 (by mail 2026-12-19, to "may our own security releases install
    # where a customer has switched updates off?": "Yes, security releases install anyway"). Only a release whose SIGNED manifest says
    # lane "security" (or the signed rollback from one the install took) passes; a hold, a manual step, a minimum version and a stopped
    # updater still win. The setting's text says so everywhere it is described. $false = off means nothing is installed.
    SecurityPassesSwitch = $true
    RemailDays   = 7
    NoticeSecret = 'SI-LicenceRequest-Notice'
}
    }
    $script:SIProAuto
}
$null = Get-SIProAutoRule

function ConvertTo-SIProAutoFlag {
    <# PURE. $true / 'true' / '1' / 'on' / 'yes' -> $true; $false / 'false' / '0' / 'off' / 'no' / 'disabled' -> $false; anything else -> $null. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return $Value }
    $s = "$Value".Trim().Trim('$').Trim('"').ToLowerInvariant()
    if ($s -in @('true', '1', 'on', 'yes', 'enabled')) { return $true }
    if ($s -in @('false', '0', 'off', 'no', 'disabled')) { return $false }
    $null
}

function Get-SIProAutoSwitchNames { @((Get-SIProAutoRule).Switches.Keys) }

function Resolve-SIProAutoSwitch {
    <#
        PURE. One switch: -SettingValue (the value in the database), else ON (the default). DATA-SI3-B011: never the job's
        environment. Returns @{ Name; On; Source = setting | default; Text }.
    #>
    param([Parameter(Mandatory)][ValidateSet('SI_LicenseRequest_Auto', 'SI_InvardiaUpdate_Enabled')][string]$Name,
          [AllowNull()]$SettingValue)
    $def = (Get-SIProAutoRule).Switches[$Name]
    $on = $true; $src = 'default'
    $v = ConvertTo-SIProAutoFlag $SettingValue
    if ($null -ne $v) { $on = $v; $src = 'setting' }
    $how = if ($src -eq 'setting') { "the setting $Name" } else { 'the default' }
    $text = if ($on) { '{0} is on ({1})' -f $def.Label, $how } else { '{0} ({1}) -- {2}' -f $def.OffText, $how, $(if ($def.ContainsKey('OffWhat') -and (Test-SIProSecurityPassesSwitch)) { $def.OffWhat } else { 'nothing is asked from Invardia for it' }) }
    [pscustomobject]@{ Name = $Name; On = [bool]$on; Source = $src; Text = $text }
}

function Test-SIProSecurityPassesSwitch {
    <# PURE. #1722: does a security release install although updates are switched off ($script:SIProAuto.SecurityPassesSwitch)? #>
    [bool](Get-SIProAutoRule).SecurityPassesSwitch
}

function Read-SIProSolutionSettings {
    <#
        The Pro database's solution-wide settings (cfg.Setting, scope 'solution') through a store's (sql, params, mode)
        seam. Returns @{ Ok; Values = name -> value (parsed JSON); Secrets = name -> Key Vault secret name; Error }.
        No database = Ok with nothing in it. Never throws.
    #>
    param($Store, [scriptblock]$Invoke)
    $res = [pscustomobject]@{ Ok = $true; Values = @{}; Secrets = @{}; Error = '' }
    if (-not $Invoke -and $Store) { $Invoke = $Store.Invoke }
    if (-not $Invoke) { return $res }
    try {
        # (3.1.115) with the settings move's record in the SAME read: the values that still wait there (cfg.InstallState 'DataMove' heldRows,
        # SI-UpdaterDataMove.ps1) count where cfg.Setting has no row. A record that is not JSON = not readable (Ok $false), as for the engines
        $sql = "IF OBJECT_ID(N'cfg.Setting') IS NULL SELECT CAST(NULL AS NVARCHAR(128)) AS Name, CAST(NULL AS NVARCHAR(MAX)) AS ValueJson, CAST(NULL AS NVARCHAR(256)) AS KeyVaultSecretName WHERE 1 = 0; ELSE SELECT Name, ValueJson, KeyVaultSecretName FROM cfg.Setting WHERE Scope = N'solution' UNION ALL SELECT N'#DataMove', Value, NULL FROM cfg.InstallState WHERE Name = N'DataMove';"
        $record = ''
        foreach ($r in @(& $Invoke $sql @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })) {
            if ([string]$r['Name'] -eq '#DataMove') { $record = [string]$r['ValueJson']; continue }
            $name = [string]$r['Name']; if (-not $name) { continue }
            $kv = [string]$r['KeyVaultSecretName']
            if ($kv) { $res.Secrets[$name] = $kv; continue }
            $raw = [string]$r['ValueJson']
            $v = $null; try { $v = $raw | ConvertFrom-Json -ErrorAction Stop } catch { $v = $raw }
            $res.Values[$name] = $v
        }
        if ($record) {
            foreach ($h in @(($record | ConvertFrom-Json -ErrorAction Stop).heldRows)) {
                if (-not $h -or [string]$h.s -ne 'solution' -or $res.Values.ContainsKey([string]$h.n) -or $res.Secrets.ContainsKey([string]$h.n)) { continue }
                $def = Get-SIUpdaterSettingCatalogEntry -Name ([string]$h.n)
                $bad = Get-SIWaitingSettingProblem -Row $h -ByName $(if ($def) { @{ [string]$h.n = $def } } else { @{} })
                if (-not $bad -and $h.j) { $bad = 'its value was not copied; it arrives with the update''s own write' }
                if ($bad) { $line = 'the setting {0} waits in the update''s record and is passed over: {1}' -f $h.n, $bad; if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $line } else { Write-Host $line }; continue }
                if ($h.k) { $res.Secrets[[string]$h.n] = [string]$h.k } else { $res.Values[[string]$h.n] = [string]$h.v | ConvertFrom-Json -ErrorAction Stop }
            }
        }
    } catch { $res.Ok = $false; $res.Error = [string]$_.Exception.Message }
    $res
}

function Get-SIProAutoSwitches {
    <#
        Both switches for the updater: -Settings (Read-SIProSolutionSettings). An unreadable database (-Settings.Ok =
        $false) turns BOTH steps off for this run, saying why (a security release still passes: SecurityPassesSwitch).
        DATA-SI3-B011: -Env is accepted for the callers and never read -- a switch lives in the database only.
        Returns name -> Resolve-SIProAutoSwitch result.
    #>
    param($Settings, [hashtable]$Env = @{})
    $out = [ordered]@{}
    foreach ($n in (Get-SIProAutoSwitchNames)) {
        if ($Settings -and -not $Settings.Ok) {
            $out[$n] = [pscustomobject]@{ Name = $n; On = $false; Source = 'unreadable'
                                          Text = ('{0}: skipped this run -- the Pro settings database could not be read, so a switch set to off there cannot be seen ({1})' -f (Get-SIProAutoRule).Switches[$n].Label, $Settings.Error) }
            continue
        }
        $sv = if ($Settings -and $Settings.Values.ContainsKey($n)) { $Settings.Values[$n] } else { $null }
        $out[$n] = Resolve-SIProAutoSwitch -Name $n -SettingValue $sv
    }
    $out
}

# =====================================================================================================================
#  DATA-SI3-B011: the updater's settings -- from the database ONLY (never the job's environment)
# =====================================================================================================================
$script:SIUpdaterSettingCatalog = $null
$script:SIUpdaterFailSafeSaid = @{}

function Get-SIUpdaterSettingCatalogEntry {
    <# The catalog entry of one setting (config\settings.catalog.locked.json beside this code: /si in the updater image, the
       checkout otherwise), $null when unknown or the catalog is missing. Read once per process. Never throws. #>
    param([Parameter(Mandatory)][string]$Name, [string]$CatalogPath)
    try {
        if ($null -eq $script:SIUpdaterSettingCatalog -or $CatalogPath) {
            $p = if ($CatalogPath) { $CatalogPath } else { [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'config', 'settings.catalog.locked.json') }
            $map = @{}
            if (Test-Path -LiteralPath $p) { foreach ($s in @(([IO.File]::ReadAllText($p) | ConvertFrom-Json).settings)) { if ($s -and $s.name) { $map[[string]$s.name] = $s } } }
            $script:SIUpdaterSettingCatalog = $map
        }
        if ($script:SIUpdaterSettingCatalog.ContainsKey($Name)) { return $script:SIUpdaterSettingCatalog[$Name] }
    } catch { }
    $null
}

function Get-SIUpdaterSetting {
    <#
        One setting the updater (or a setup script run by it) decides with, from the database ONLY. -Settings: a
        Read-SIProSolutionSettings result (default $global:SI_UpdaterSettings, read once per updater run). Returns:
          * the stored value (solution scope) when there is one;
          * the database could not be read (-Settings.Ok false, or no read at all) and the setting is a CONTROL switch in the
            catalog -> its failSafe (one WARNING line per setting and process; DATA-IN-SQL-1: a path that goes on uses the safe
            value);
          * otherwise $null -- the code's own documented default applies, exactly as when the setting is not set.
        Never the job's environment. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Name, $Settings = $global:SI_UpdaterSettings, [string]$CatalogPath)
    try {
        if ($Settings -and $Settings.Ok -and $Settings.Values -and $Settings.Values.ContainsKey($Name)) { return $Settings.Values[$Name] }
        if ($Settings -and $Settings.Ok) { return $null }
        $s = Get-SIUpdaterSettingCatalogEntry -Name $Name -CatalogPath $CatalogPath
        if ($s -and $s.PSObject.Properties['control'] -and [bool]$s.control -and $s.PSObject.Properties['failSafe']) {
            if ($null -eq $script:SIUpdaterFailSafeSaid) { $script:SIUpdaterFailSafeSaid = @{} }   # the calling script's own
            if (-not $script:SIUpdaterFailSafeSaid.ContainsKey($Name)) {
                $script:SIUpdaterFailSafeSaid[$Name] = $true
                $why = if ($Settings -and $Settings.Error) { [string]$Settings.Error } else { 'the database was not read' }
                $line = 'WARNING: {0} could not be read ({1}) -- its safe value applies' -f $Name, $why
                if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog $line } else { Write-Warning $line }
            }
            return $s.failSafe
        }
    } catch { }
    $null
}

function Get-SIUpdaterBaseUrl {
    <# The Invardia address the updater asks (SI_InvardiaUpdate_BaseUrl; '' = the code's own address). Never the job's environment. #>
    Get-SIUpdaterSettingText -Name 'SI_InvardiaUpdate_BaseUrl'
}

function Test-SIUpdaterSettingOff {
    <# True when the setting is stored as off (0 / false / off / no); not set = not off (the code's default 'on'). #>
    param([Parameter(Mandatory)][string]$Name)
    (Get-SIUpdaterSettingText -Name $Name) -match '^(?i)(0|false|off|no)$'
}

function Get-SIUpdaterSettingText {
    <# Get-SIUpdaterSetting as trimmed text ('' when not set); a list is joined with ','. #>
    param([Parameter(Mandatory)][string]$Name, $Settings = $global:SI_UpdaterSettings)
    $v = Get-SIUpdaterSetting -Name $Name -Settings $Settings
    if ($null -eq $v) { return '' }
    if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { return (@($v | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ',') }
    "$v".Trim()
}

# =====================================================================================================================
#  The licence notice -- what the updater audits and mails after a licence request
# =====================================================================================================================
function Get-SILicenceRequestNotice {
    <#
        PURE. -Result: the licence request client's result (Action, Message, State). -Contacted: whether this run called
        Invardia. -Previous: the last mailed notice (@{ key; mailedUtc }) or $null.
        Returns @{ Kind = quiet | sent | success | failure; Audit (@{ Action; Outcome; Text } or $null); Mail ($true/$false);
                   Key; Subject; Lines }.
          none / pending / waiting (nothing new)                    -> quiet: no audit, no mail
          knocked (a request was sent)                              -> audit licence.request.send, no mail
          installed                                                 -> audit licence.request.install + mail (success)
          refused / rejected / invalid / network / error            -> audit licence.request.fail (when Invardia was called
                                                                       or the request could not even be made) + mail, the
                                                                       same failure at most once every 7 days
    #>
    param([AllowNull()]$Result, [bool]$Contacted = $false, [AllowNull()]$Previous, [datetime]$NowUtc = [datetime]::UtcNow)
    $q = [pscustomobject]@{ Kind = 'quiet'; Audit = $null; Mail = $false; Key = ''; Subject = ''; Lines = @() }
    if (-not $Result) { return $q }
    $a = [string]$Result.Action
    $msg = [string]$Result.Message
    $validTo = ''; try { if ($Result.State -and $Result.State.PSObject.Properties['ValidTo']) { $validTo = [string]$Result.State.ValidTo } } catch { }
    switch ($a) {
        'knocked' {
            return [pscustomobject]@{ Kind = 'sent'; Audit = @{ Action = 'licence.request.send'; Outcome = 'ok'; Text = $msg }; Mail = $false; Key = ''; Subject = ''; Lines = @() }
        }
        'installed' {
            $lines = @('SecurityInsight Pro asked Invardia for its licence by itself, and the new licence is installed.',
                       $(if ($validTo) { ' - It is valid until {0}.' -f $validTo } else { ' - ' + $msg }),
                       ' - Nothing needs to be done. To stop these automatic requests, set "Automatic licence request" (SI_LicenseRequest_Auto) to off on the Settings page.')
            return [pscustomobject]@{ Kind = 'success'; Audit = @{ Action = 'licence.request.install'; Outcome = 'ok'; Text = $msg }; Mail = $true
                                      Key = 'installed|' + $validTo; Subject = 'New Pro licence installed'; Lines = $lines }
        }
        { $_ -in @('refused', 'rejected', 'invalid', 'network', 'error') } {
            # a rejection still waiting out its 7 days, or a request not repeated yet, is not news: no call was made
            $news = $Contacted -or $a -in @('refused', 'error')
            if (-not $news) { return $q }
            $key = 'failure|' + $a
            $mail = $true
            if ($Previous -and [string]$Previous.key -eq $key -and $Previous.mailedUtc) {
                try { if ($NowUtc -lt ([datetime]$Previous.mailedUtc).ToUniversalTime().AddDays((Get-SIProAutoRule).RemailDays)) { $mail = $false } } catch { }
            }
            $what = switch ($a) {
                'rejected' { 'Invardia rejected the licence request.' }
                'invalid'  { 'Invardia refused the licence request as incomplete.' }
                'network'  { 'Invardia could not be reached for the licence request.' }
                'refused'  { 'The licence request could not be made, or the licence Invardia sent did not pass the checks and was not installed.' }
                default    { 'The licence request did not complete.' }
            }
            $lines = @(('SecurityInsight Pro asked Invardia for its licence by itself, and it did not succeed. {0}' -f $what),
                       (' - Details: {0}' -f $msg),
                       ' - The current licence (if any) stays in place; the request is tried again on the next nightly run.',
                       ' - To ask by hand, run Request-SILicense in the setup folder. To stop the automatic requests, set "Automatic licence request" (SI_LicenseRequest_Auto) to off on the Settings page.',
                       ' - Licences: https://portal.invardia.com/ > Licences. Questions: info@invardia.com.')
            return [pscustomobject]@{ Kind = 'failure'; Audit = @{ Action = 'licence.request.fail'; Outcome = $(if ($a -eq 'rejected') { 'refused' } else { 'error' }); Text = $msg }
                                      Mail = $mail; Key = $key; Subject = 'Failed: the automatic Pro licence request did not succeed'; Lines = $lines }
        }
    }
    $q
}

function ConvertTo-SIProAutoMailHtml {
    <# PURE. Notice lines -> the HTML body in the one mail layout (MAIL-2 / #573, SI-MailLayout.ps1): the first line is the
       summary, the " - " lines a list; everything encoded, real paragraphs. #>
    param([AllowEmptyCollection()][string[]]$Lines, [string]$Title = 'SecurityInsight Pro')
    if (-not (Get-Command -Name New-SIMailLayout -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-MailLayout.ps1')) }
    $first = [string]@($Lines)[0]
    $rest = @(@($Lines) | Select-Object -Skip 1 | Where-Object { "$_".Trim() } | ForEach-Object { '- ' + ($_ -replace '^\s*-\s*', '').Trim() })
    (New-SIMailLayout -Title $Title -Summary $first -Paragraphs @(($rest -join "`n"))).Html
}

# =====================================================================================================================
#  The one-time notice (first run after the update, Pro) -- SI-FirstRun.ps1 shows it
# =====================================================================================================================
function Get-SIProAutoNoticeLines {
    <# PURE. The one-time notice: what a Pro install now does with Invardia by itself, and how to switch each off. #>
    param([bool]$LicenceOn = $true, [bool]$UpdatesOn = $true)
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add('SecurityInsight Pro now works with Invardia by itself. Nothing needs to be done:')
    if ($LicenceOn) { $l.Add(' - Automatic licence request: every night the updater job asks Invardia for this installation''s licence when there is none, it ends within 30 days or it is in its grace period. The result is recorded in the audit trail and mailed to you. To turn it off, set "Automatic licence request" (SI_LicenseRequest_Auto) to off on the Settings page.') }
    if ($UpdatesOn) { $l.Add(' - Pro updates from Invardia: every night the updater job checks Invardia for a release approved for this installation''s ring, verifies its signature and applies it, restoring the previous version if anything fails. To turn it off, set "Pro updates from Invardia" (SI_InvardiaUpdate_Enabled) to off on the Settings page.') }
    $l.Add(' - This notice is shown once.')
    @($l.ToArray())
}
