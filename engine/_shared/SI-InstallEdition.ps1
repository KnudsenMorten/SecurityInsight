#Requires -Version 5.1
<#
    SecurityInsight -- THE INSTALL'S EDITION, ONE SEAM (DATA-SI3-034; the data bundle's design, section 2 "Edition").

    The edition an install IS (community | pro) is the one chosen at install and recorded -- never "it has a database"
    (since 2026-10-18 every install has one, Community too) and never the licence (the licence only unlocks Pro features:
    Get-SIEdition / Test-SIFeatureAvailable, engine\SI-FeatureCatalog.ps1). Every reader that decides by edition -- the mail
    header, the first-run notice, the telemetry edition, the updater's telemetry, the Risk Analysis AI summary default --
    asks Get-SIRecordedEdition. DATA-SI3-030 (the data bundle): the SOURCE is the database only -- the one row
    cfg.InstallState 'Edition', written only through cfg.InstallEditionSet (setup, the guided install, the updater; one way,
    community -> pro, never back). Never a file, never a job's environment, never a resource group tag.

    Source order:
      1. $global:SI_InstallEdition   the recorded row, read by the settings layer (Invoke-SIProSettingsLayer)
      2. -Store                      the recorded row read through a store (the updater and setup, which do not run the layer)
      3. none                        no record yet: the caller's own documented default applies (Resolve-SIEditionOrDefault)
    A value other than community / pro is ignored. Never throws.
#>

function ConvertTo-SIEditionName {
    <# PURE. 'pro' | 'community' for a recorded value (any case, spaces), '' for anything else. #>
    param([AllowNull()]$Value)
    $v = ([string]$Value).Trim().ToLowerInvariant()
    if ($v -in 'pro', 'community') { return $v }
    ''
}

function Get-SIRecordedEdition {
    <#
        The install's recorded edition: @{ Edition = 'pro' | 'community' | ''; Source = 'install-state' | 'none' }. -Globals:
        the settings to read instead of the live $global: ones (a caller that works on a settings table, e.g. the mail
        transport's -Globals; a test seam). -Store: a store (Invoke = { param($sql, $params, $mode) }) to read the row
        cfg.InstallState 'Edition' from when the settings layer did not run (the updater, setup). -GetEnv: accepted for the
        callers and never read (DATA-SI3-030). Never throws.
    #>
    param([System.Collections.IDictionary]$Globals, [scriptblock]$GetEnv, $Store)
    try {
        $read = { param($n) if ($Globals) { if ($Globals.Contains($n)) { $Globals[$n] } else { $null } } else { Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue } }
        $e = ConvertTo-SIEditionName (& $read 'SI_InstallEdition')
        if ($e) { return [pscustomobject]@{ Edition = $e; Source = 'install-state' } }
        if ($Store -and $Store.Invoke) {
            $e = ConvertTo-SIEditionName (Read-SIRecordedEditionRow -Store $Store)
            if ($e) { return [pscustomobject]@{ Edition = $e; Source = 'install-state' } }
        }
    } catch { }
    [pscustomobject]@{ Edition = ''; Source = 'none' }
}

function Get-SIRecordedEditionSql {
    <# PURE. The read of the recorded edition (no table / no row = nothing). #>
    "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'Edition';"
}

function Read-SIRecordedEditionRow {
    <# The row cfg.InstallState 'Edition' through -Store ('' when none). Throws when the read fails -- the caller decides. #>
    param([Parameter(Mandatory)]$Store)
    $row = @(& $Store.Invoke (Get-SIRecordedEditionSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    if ($null -eq $row) { return '' }
    if ($row -is [System.Collections.IDictionary]) { return [string]$row['Value'] }
    if ($row.PSObject.Properties['Value']) { return [string]$row.Value }
    [string]$row
}

function Get-SIInstallEditionSetSql {
    <# PURE. The one writer of the recorded edition (cfg.InstallEditionSet, DATA-SI3-B004 schema): Outcome Recorded | Same | Upgraded. #>
    'EXEC cfg.InstallEditionSet @Edition = @Edition, @SetBy = @SetBy, @Reason = @Reason, @Evidence = @Evidence;'
}

function Set-SIRecordedEdition {
    <#
        Records the install's edition through cfg.InstallEditionSet (one way: community -> pro; the procedure refuses pro ->
        community). -Evidence: a hashtable, stored as JSON with the audit row. Returns @{ Outcome (Recorded | Same | Upgraded);
        Edition; Previous }. Throws when the procedure refuses or the write fails -- the caller decides.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][ValidateSet('community', 'pro')][string]$Edition,
          [Parameter(Mandatory)][string]$SetBy, [Parameter(Mandatory)][string]$Reason, [System.Collections.IDictionary]$Evidence = @{})
    $ev = ConvertTo-Json -InputObject ([pscustomobject]$Evidence) -Depth 5 -Compress
    $p = [ordered]@{ Edition = $Edition; SetBy = $SetBy; Reason = $Reason; Evidence = $ev }
    $row = @(& $Store.Invoke (Get-SIInstallEditionSetSql) $p 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $g = { param($n) if ($row -is [System.Collections.IDictionary]) { $row[$n] } elseif ($row -and $row.PSObject.Properties[$n]) { $row.$n } else { $null } }
    [pscustomobject]@{ Outcome = [string](& $g 'Outcome'); Edition = [string](& $g 'Edition'); Previous = [string](& $g 'Previous') }
}

function Resolve-SIEditionOrDefault {
    <#
        PURE apart from -Default. The recorded edition when there is one, else the caller's "no record yet" default (-Default
        returns 'pro' / 'community'; a default that fails or answers anything else is 'community'). -Recorded: a
        Get-SIRecordedEdition result (default: read now). Returns 'pro' | 'community'.
    #>
    param($Recorded, [scriptblock]$Default)
    if ($null -eq $Recorded) { $Recorded = Get-SIRecordedEdition }
    $e = ConvertTo-SIEditionName $(if ($Recorded -and $Recorded.PSObject.Properties['Edition']) { $Recorded.Edition })
    if ($e) { return $e }
    if ($Default) { try { $d = ConvertTo-SIEditionName (& $Default); if ($d) { return $d } } catch { } }
    'community'
}

function Get-SILicenceEditionName {
    <#
        The "no record yet" default the design names for FEATURE defaults: the licence's edition ('pro' for a Pro or MSP
        edition, else 'community'), via Get-SIEdition (engine\SI-FeatureCatalog.ps1, loaded here when missing -- as
        SI-DataOut.ps1 does). Never throws; anything it cannot tell is 'community'.
    #>
    try {
        if (-not (Get-Command -Name Get-SIEdition -ErrorAction SilentlyContinue)) {
            $cat = [System.IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'SI-FeatureCatalog.ps1')
            if (Test-Path -LiteralPath $cat) { . $cat }
        }
        if (Get-Command -Name Get-SIEdition -ErrorAction SilentlyContinue) {
            $ed = [string](Get-SIEdition 3>$null)
            if ($ed -in 'Pro', 'MSP') { return 'pro' }
        }
    } catch { }
    'community'
}

# =====================================================================================================================
#  ONLY A VALID PRO LICENCE NAMING THIS TENANT MAKES PRO (DATA-SI3-030, review 3.1.112 S5 + security finding 5)
# =====================================================================================================================
function Test-SIProLicenceSummary {
    <#
        PURE. Does the install's VERIFIED licence summary -- cfg.InstallState 'Licence', written by the updater after it checked
        the licence's signature and dates (status, sku, tenantOk: the tenant proven from the identity's own token) -- prove a
        valid Pro licence that names this tenant? Status Valid or Grace, tenantOk true, a Pro / trial / MSP sku. The same rule
        as the settings move's edition backfill (container\updater\_shared\SI-UpdaterDataMove.ps1 Resolve-SIDataMoveEdition)
        and the updater's own raise (Invoke-SIUpdaterEditionFromLicence). Anything else -- none, invalid, expired, another
        tenant, not proven, a Community licence, text that is not the summary -- is $false. Install-SIUpdaterJob and
        Upgrade-SIToPro record 'pro' only when this is $true.
    #>
    param([AllowNull()]$Summary)
    $s = $Summary
    if ($s -is [string]) { try { $s = if ($s.Trim()) { ConvertFrom-Json -InputObject $s } else { $null } } catch { $s = $null } }
    if ($null -eq $s) { return $false }
    $get = { param($n) if ($s -is [System.Collections.IDictionary]) { $s[$n] } elseif ($s.PSObject.Properties[$n]) { $s.$n } else { $null } }
    $st = [string](& $get 'status'); $sku = [string](& $get 'sku'); $tenantOk = & $get 'tenantOk'
    $isPro = ($sku -match '(?i)^(pro|trial)([^a-z]|$)') -or ($sku -match '(?i)(^|[^a-z])msp([^a-z]|$)')
    [bool]($st -in 'Valid', 'Grace' -and $tenantOk -eq $true -and $isPro)
}

function Get-SILicenceHere {
    <#
        PURE. THE ONE RULE for "a licence is installed" (3.1.122): does this licence count at THIS installation? It verifies
        (Get-SILicense: signature, product, dates -- Valid, or Grace: the Pro features run in the grace period too) and it names this
        tenant (-TenantId, proven from the identity's own token; a licence that names no tenant names none). Returns @{ Counts; Why;
        NotKnown } (Why: plain words, '' when it counts; NotKnown: this installation's tenant could not be proven, so whether the
        licence is for it is not known -- it does not count, and it is not said to be for another tenant). Asked by the update's route (Get-SIUpdaterInstalledLicence), the one-way change to
        Pro (Invoke-SIUpdaterEditionFromLicence, which also needs Valid and a Pro edition) and the reports (Get-SITelemetryContext).
    #>
    param([AllowNull()]$License, [AllowNull()][AllowEmptyString()][string]$TenantId)
    $st = if ($License) { "$($License.Status)".Trim() } else { '' }
    $why = ''; $nk = $false
    if ($st -eq 'Expired') { $why = 'it has expired' }
    elseif ($st -eq 'NotYetValid') { $why = 'it is not valid yet' }
    elseif ($st -notin 'Valid', 'Grace') { $why = 'it could not be read or verified' }
    elseif ("$TenantId".Trim() -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { $why = 'the tenant this installation runs in could not be proven'; $nk = $true }
    elseif (@(@($License.TenantIds) | Where-Object { $_ } | ForEach-Object { "$_".Trim() }) -notcontains "$TenantId".Trim()) { $why = 'it does not name this tenant' }
    [pscustomobject]@{ Counts = (-not $why); Why = $why; NotKnown = $nk }
}

function Read-SIInstallLicenceSummary {
    <# The verified licence summary (cfg.InstallState 'Licence') over -Store, as text; '' when none or not readable. Never throws. #>
    param($Store)
    if (-not $Store -or -not $Store.Invoke) { return '' }
    try {
        $row = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'Licence';" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ }) | Select-Object -First 1
        if (-not $row) { return '' }
        [string]$(if ($row -is [System.Collections.IDictionary]) { $row['Value'] } else { $row.Value })
    } catch { '' }
}

function Get-SIEditionToRecordForUpdater {
    <# PURE (review 3.1.112 S5). The edition setup\Install-SIUpdaterJob.ps1 records when none is recorded yet: '' unless the person
       NAMED the source (-SourceGiven; the parameter's default never decides); 'community' for -Source community; 'pro' ONLY when
       -LicenceSummary proves a valid Pro licence for this tenant (Test-SIProLicenceSummary); else ''. #>
    param([bool]$SourceGiven, [AllowEmptyString()][string]$Source = '', [AllowNull()]$LicenceSummary)
    if (-not $SourceGiven) { return '' }
    if ("$Source".Trim().ToLowerInvariant() -eq 'community') { return 'community' }
    if (Test-SIProLicenceSummary -Summary $LicenceSummary) { return 'pro' }
    ''
}
