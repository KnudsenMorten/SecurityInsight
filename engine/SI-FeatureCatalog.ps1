#Requires -Version 5.1
<#
.SYNOPSIS
    LIC-1 -- SecurityInsight's feature catalog and the one gate its engines call.

.DESCRIPTION
    The licence FORMAT, signature and validity rules are FRAMEWORK-level (sync/_AitLicense.ps1 -- one
    implementation, every solution). This file owns only the half that is genuinely SecurityInsight's:
    WHICH FEATURES ARE PAID, where an install's licence comes from, and what a refused feature does.

    🔒 THE RULE THIS FILE EXISTS TO ENFORCE (operator, 2026-09-08):
        "license is only needed if not free" / "so license req is not for all a req"
    A FREE feature never touches the licence path at all -- Test-SIFeatureAvailable returns for a free
    feature BEFORE any licence is loaded, so a missing, expired, corrupt or wrong-tenant licence cannot
    affect anything free. Community users hold no licence and must never be able to notice licensing.

    🔒 v3 EDITIONS (operator rulings 2026-09-29, SI #159):
      * Pro = the ServiceNow connector, the CMDB in SQL and its connectors, governance (departments, governance mails,
        the task digest). Everything else is the Community edition: profilers, tier classifier, cross-engine
        correlation and the full asset properties (owner 2026-10-27, #750 (1)), every Risk Analysis report, the AI
        summary, trend, all outputs, the generic CSV CMDB, VM and container hosting, Shodan, asset tagging (#750 (2)),
        verification and data health (#750 (8)).
      * ENFORCED from v3 launch -- SI Pro is PAID. This replaces the 2026-09-08 ship-OFF default on
        purpose. There is deliberately no customer switch: the only config an install has is the
        customer's own, and a switch there would be a free Pro edition. (-Enforce stays for tests.)
      * THE DATABASE AND THE WEB APP ARE IN BOTH VERSIONS (owner 2026-10-18, #750 (a); #477, #480, #678): the settings
        database ('settings-database') and the data backend ('data-backend' -- the data sync, the Risk Analysis store, the
        CIs in SQL) are no longer paid. They are not in the catalog any more, so they are free by the rule below (their
        call sites keep their gate call: a no-op for a free feature). The paid features of the database chain are named
        instead: 'governance' (departments, governance mails, the task digest) and 'cmdb-connectors' (the CMDB in SQL).
      * Delivered as the Key Vault secret 'SI-License' (the signed file as JSON or base64), read at runtime
        on VM and container alike; a licence file in config\ is the fallback.

    🔑 TWO GATES, DIFFERENT QUESTIONS (LIC-3). ring = WHEN a version reaches you; licence = WHETHER you may
    run a feature. And a CAPABILITY is not a FEATURE: capabilities in solution.deploy.json are ring-gated
    INSTALL units; features here are licence-gated BEHAVIOUR. A required capability may never be Pro.

    🔑 THE VERIFIER IS LOADED FROM SI's OWN COPY (engine/_shared/AitLicense.ps1, byte-identical to
    sync/_AitLicense.ps1 -- a test fails on drift). sync/ is not in a container image or the public mirror,
    so the previous "search upward for sync/" found nothing there and would have refused every Pro feature.

    🔒 THE EDITION DECIDES, NOT features[] (framework §12.6a LICENCE-FEATURES, SI #510; owner 2026-10-09: "but does that
    mean we have to sign licenses when new features are released, that is not smart"). The signed licence names the
    EDITION in its `sku`; THIS file maps edition -> features:
      * a Pro edition (sku Pro / Pro-Business / Pro-DesignPartner / Trial / any Pro-*) = EVERY catalog entry with
        Edition 'Pro', current and future -- a Pro licence issued before a feature existed already covers it;
      * an MSP edition (sku naming MSP) = the Pro features + the entries with Edition 'MSP' (multi-tenant; none today);
      * Pro Business vs Pro Enterprise differ by the signed `limits`, never by features;
      * features[] is informational, and counts ONLY for an entry marked AddOn = $true (an explicit paid add-on, which
        needs its own id in features[]; '*' does not cover an add-on). There are NO add-ons today.
    A licence that is not valid / in grace, not bound to this tenant, or whose sku names no Pro edition (Community,
    Core, empty) gives Community. The shared verifier (AitLicense.ps1) is unchanged: SI asks it for the status and the
    tenant binding, and applies the edition rule here, at its own call site.

    🔴 ABSENCE IS NOT REMEDIATION (working rule 4). A refused Pro engine SKIPS and says why; it never
    publishes an empty result, and no close path acts on the absence of its output.
#>

# Azure access: plain REST, no PowerShell modules (engine/_shared/SI-AzRest.ps1).
if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '_shared/SI-AzRest.ps1') }

Set-StrictMode -Off

# ---------------------------------------------------------------------------
# THE CATALOG. Everything not listed here is FREE -- the default is free, so a
# feature can never become paid by omission or typo, only by a deliberate entry.
#
# 🪤 NAME THE CONNECTOR PRECISELY. SI's INBOUND CSV provider was called
# `servicenow-cmdb` until v2.2.421, it is FREE, and ~510 report references depend on
# it. A loosely worded "ServiceNow = Pro" would gate the free CSV importer.
#
# Edition = 'Pro' (every Pro edition has it) | 'MSP' (multi-tenant; the MSP edition only).
# AddOn   = $true only for an explicit paid add-on that the licence must LIST in features[] (#510). None today.
# ---------------------------------------------------------------------------
# (3.1.121) made by a function: a script started from another one finds these functions, but not the file's own $script: values.
function New-SIFeatureCatalog { @(
    [pscustomobject]@{
        Name        = 'servicenow-connector'
        Edition     = 'Pro'
        Built       = $true
        Title       = 'The ServiceNow CMDB connector'   # short name for the one-line skip message customers see
        Description = 'ServiceNow CMDB connector (match and create CIs, vulnerability close-loop). Distinct from the free inbound CMDB CSV import.'
    }
    # 'correlation' (cross-engine correlation and the full asset properties) is NOT here any more: it is in the Community
    # edition (owner 2026-10-27, SI #750 (1) / #678 -- "data in, data correlation, ra + data out to excel are part of
    # community"). Unknown = free, so every call site that still names it runs in both editions.
    [pscustomobject]@{
        Name        = 'governance'
        Edition     = 'Pro'
        Built       = $true
        Title       = 'Departments, governance and follow-up tasks'
        Description = 'Asset responsibility put to work: the department reports, the governance mails (exemptions, remediation flows, vendor escalation) and the daily task digest.'
    }
    [pscustomobject]@{
        Name        = 'cmdb-connectors'
        Edition     = 'Pro'
        Built       = $true
        Title       = 'The CMDB in SQL and its connectors'
        Description = 'The CMDB kept in the SecurityInsight database: the SQL CMDB connector and the CMDB import. Distinct from the free inbound CMDB CSV file.'
    }
) }
$script:SIFeatureCatalog = New-SIFeatureCatalog

function Get-SIFeatureCatalog {
    <# .SYNOPSIS Every PAID feature SI knows about. Everything else is free by default. #>
    [CmdletBinding()] param()
    if ($null -eq $script:SIFeatureCatalog) { $script:SIFeatureCatalog = New-SIFeatureCatalog }
    return @($script:SIFeatureCatalog)
}

function Test-SIFeatureIsPaid {
    <#
    .SYNOPSIS
        PURE. Is this feature paid? Unknown names are FREE.
    .DESCRIPTION
        🔒 UNKNOWN => FREE, deliberately. Guessing the other way means a typo in a call site silently
        gates a shipped free feature for every customer at once. A typo in a PAID call site costs an
        ungated paid feature -- recoverable, and the wiring tests name every paid call site.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Feature)
    foreach ($f in @(Get-SIFeatureCatalog)) {
        if ("$($f.Name)" -ieq "$Feature".Trim()) { return ("$($f.Edition)" -in @('Pro', 'MSP')) }
    }
    return $false
}

function Get-SILicenceEdition {
    <#
    .SYNOPSIS
        PURE. The EDITION a licence's signed sku names: 'MSP' | 'Pro' | 'Community' (framework §12.6a, SI #510).
    .DESCRIPTION
        Reads only the sku -- not the status, the tenant or features[] (Test-SIFeatureAvailable checks those).
        Pro = a sku that starts with 'Pro' or 'Trial' as a word: Pro, Pro-Business, Pro Enterprise, Pro-DesignPartner,
        pro-single-tenant, Trial. MSP = a sku naming 'msp' as a word (Pro-MSP, pro-msp). Anything else -- Community,
        the verifier's 'Core' for no licence, an empty sku -- is Community.
    #>
    param([AllowNull()]$License)
    if ($null -eq $License) { return 'Community' }
    $sku = "$($License.Sku)".Trim()
    if ($sku -match '(?i)(^|[^a-z])msp([^a-z]|$)') { return 'MSP' }
    if ($sku -match '(?i)^(pro|trial)([^a-z]|$)') { return 'Pro' }
    return 'Community'
}

function Test-SILicenceCoversFeature {
    <#
    .SYNOPSIS
        PURE. Does a licence that is ALREADY valid/grace and bound to this tenant cover this paid catalog entry?
        Returns @{ Allowed; Reason }. The edition decides; features[] only for an add-on (#510).
    #>
    param([AllowNull()]$License, [Parameter(Mandatory)][object]$Entry)
    $name = "$($Entry.Name)"
    if ([bool]$Entry.AddOn) {
        foreach ($f in @($License.Features | Where-Object { $_ })) {
            if ("$f".Trim() -ieq $name) { return [pscustomobject]@{ Allowed = $true; Reason = "the licence lists the add-on '$name'" } }
        }
        return [pscustomobject]@{ Allowed = $false; Reason = "'$name' is an add-on and the licence does not list it" }
    }
    $ed = Get-SILicenceEdition -License $License
    $need = if ("$($Entry.Edition)" -ieq 'MSP') { 'MSP' } else { 'Pro' }
    if ($ed -eq 'MSP' -or ($need -eq 'Pro' -and $ed -eq 'Pro')) {
        return [pscustomobject]@{ Allowed = $true; Reason = "the $ed edition covers '$name'" }
    }
    $skuText = "$($License.Sku)".Trim(); if (-not $skuText) { $skuText = 'none' }
    if ($need -eq 'MSP' -and $ed -eq 'Pro') { return [pscustomobject]@{ Allowed = $false; Reason = "'$name' is part of the MSP edition; this licence is $skuText" } }
    return [pscustomobject]@{ Allowed = $false; Reason = "the licence names no SecurityInsight Pro edition (sku $skuText)" }
}

function Get-SIFrameworkLicensePath {
    <#
    .SYNOPSIS
        The framework licence verifier for this install: SI's own copy first, then sync/ upward.
    .DESCRIPTION
        Returns $null when neither exists rather than throwing -- a free feature must still run.
    #>
    [CmdletBinding()] param([string]$StartPath)
    $own = [IO.Path]::Combine($PSScriptRoot, '_shared', 'AitLicense.ps1')
    if (-not "$StartPath".Trim() -and (Test-Path -LiteralPath $own)) { return $own }
    $p = if ("$StartPath".Trim()) { $StartPath } elseif ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    for ($i = 0; $i -lt 6; $i++) {
        # [IO.Path]::Combine, not Join-Path: Join-Path throws on a missing drive.
        $cand = [IO.Path]::Combine($p, 'sync', '_AitLicense.ps1')
        if (Test-Path -LiteralPath $cand) { return $cand }
        $parent = Split-Path -Parent $p
        if (-not $parent -or $parent -eq $p) { break }
        $p = $parent
    }
    return $null
}

function ConvertFrom-SILicenseText {
    <# The secret holds the licence file as raw JSON or base64 of it. Returns the parsed document or $null. #>
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $t = $Text.Trim()
    if (-not $t.StartsWith('{')) {
        try { $t = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t)).Trim() } catch { return $null }
    }
    try { return ($t | ConvertFrom-Json -ErrorAction Stop) } catch { return $null }
}

function Get-SILicenseUnreadText {
    <# PURE. Why the licence could not be read, in one short sentence: which Key Vault, and the status it answered with when the message names one. #>
    param([AllowNull()][AllowEmptyString()][string]$Vault, [AllowNull()][AllowEmptyString()][string]$Message)
    $m = [regex]::Match("$Message", '(?i)\b(?:HTTP|Status)\D{0,12}([45]\d\d)\b')
    "the licence could not be read from the Key Vault $("$Vault".Trim())".Trim() + $(if ($m.Success) { " (it answered $($m.Groups[1].Value))" } else { '' })
}

function Get-SILicenseSecretText {
    <# The SI-License secret, without the customer having to edit their config. Never throws. A Key Vault that did not answer (refused,
       busy, no sign-in) is not "there is none": why is kept in $script:SILicenseUnread, '' when every place answered. #>
    $script:SILicenseUnread = ''
    if ($global:SI_License) { return [string]$global:SI_License }
    # an internal install: the platform Key Vault (signed in by SecurityInsight itself -- auth/SI-PlatformConnect.ps1)
    if ($global:Context -and $global:KV_HighPriv_KeyVaultName) {
        try {
            if (-not (Get-Command -Name Get-SIPlatformSecret -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'auth', 'SI-PlatformConnect.ps1')) }
            return [string](Get-SIPlatformSecret -Context $global:Context -Name 'SI-License' -AsPlainText -ErrorAction Stop)
        } catch { if ("$($_.Exception.Message)" -notmatch 'not found') { $script:SILicenseUnread = Get-SILicenseUnreadText -Vault ([string]$global:KV_HighPriv_KeyVaultName) -Message $_.Exception.Message } }
    }
    # The vault is resolved the way every other SI component resolves it (#173): SI_KeyVaultName, then the
    # 2.2.x name SpnKeyVaultName, ... -- an upgraded install carrying only the older name was otherwise
    # "unlicensed" while its licence sat in the vault it already uses for its SPN secret.
    if (-not (Get-Command -Name Get-SIVaultName -ErrorAction SilentlyContinue)) {
        $vaultHelper = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'auth', 'Get-SIVaultName.ps1')
        if (Test-Path -LiteralPath $vaultHelper) { . $vaultHelper }
    }
    $vault = $null
    if (Get-Command -Name Get-SIVaultName -ErrorAction SilentlyContinue) { try { $vault = Get-SIVaultName -AllowMissing } catch { } }
    elseif ($global:SI_KeyVaultName) { $vault = [string]$global:SI_KeyVaultName }
    if ($vault) {
        if (-not (Get-Command -Name Get-SIKvSecret -ErrorAction SilentlyContinue)) {
            $kvHelper = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'auth', 'Get-SIKvSecret.ps1')
            if (Test-Path -LiteralPath $kvHelper) { . $kvHelper }
        }
        if (Get-Command -Name Get-SIKvSecret -ErrorAction SilentlyContinue) {
            # Get-SIKvSecret says a vault that refused as a warning and gives nothing back, the same as for a secret that is not there
            try {
                $kvSaid = $null
                $kvText = [string](Get-SIKvSecret -VaultName $vault -SecretName 'SI-License' -WarningVariable kvSaid)
                if ($kvText) { $script:SILicenseUnread = ''; return $kvText }
                if (@($kvSaid).Count) { $script:SILicenseUnread = Get-SILicenseUnreadText -Vault $vault -Message "$(@($kvSaid)[-1])" }
            } catch { $script:SILicenseUnread = Get-SILicenseUnreadText -Vault $vault -Message $_.Exception.Message }
        }
    }
    return $null
}

# Load the framework verifier ONCE, at file scope, so its functions outlive any one call. (Dot-sourcing it
# inside a function defines them in that function's scope, and they vanish when it returns.) Loading the
# verifier's CODE is not consulting a licence: a free feature still never reads one.
$script:SIFrameworkLicensePath = Get-SIFrameworkLicensePath
if ($script:SIFrameworkLicensePath) { . $script:SIFrameworkLicensePath }

$script:SILicenseCache  = $null
$script:SILicenseWarned = @{}

# Framework LICENCE-DIMENSION (owner 2026-10-08): Pro has two dimensions, decided by the SIGNED licence -- Pro Business =
# the payload carries a `limits` object (SecurityInsight reads `devices`), Pro Enterprise = no `limits`. Community has no
# limits. A limit is a WARNING, never a stop: nothing here gates a feature or a run (the web app shows the banner).
function ConvertTo-SILicenceLimits {
    <#
        PURE. The payload's `limits` value -> an ordered map name (lower-case) -> whole number, or $null when it is not an
        object (absent / null / text / a number = no limits = Pro Enterprise). A value that is not a whole number is dropped,
        never guessed; an empty object stays an empty map (the licence IS Business, without a SecurityInsight limit).
    #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -isnot [System.Management.Automation.PSCustomObject]) { return $null }
    $m = [ordered]@{}
    foreach ($p in $Value.PSObject.Properties) {
        $v = $p.Value
        if (($v -is [int] -or $v -is [long]) -and $v -ge 0 -and $v -le [int]::MaxValue) { $m[$p.Name.ToLowerInvariant()] = [int]$v }
    }
    return $m
}

function Get-SILicenceLimitsOf {
    <#
        The limits of a VERIFIED licence, read ONLY from its signed payload bytes (payloadB64): a `limits` on the outer
        document is not signed and is never read. $null for a licence that did not verify, or that names no limits.
    #>
    param([AllowNull()]$Document, [AllowNull()]$License)
    if ($null -eq $Document -or $null -eq $License) { return $null }
    if ("$($License.Status)" -notin @('Valid', 'Grace', 'NotYetValid', 'Expired')) { return $null }
    try {
        $p = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("$($Document.payloadB64)")) | ConvertFrom-Json -ErrorAction Stop
        if ("$($p.licenseId)" -ne "$($License.LicenseId)") { return $null }
        if ($p.PSObject.Properties.Name -contains 'limits') { return (ConvertTo-SILicenceLimits -Value $p.limits) }
    } catch { }
    return $null
}

function Get-SILicenceDimension {
    <# PURE. 'Pro Business' | 'Pro Enterprise' | 'Community' for a licence: Pro while it is valid or in grace. #>
    param([AllowNull()]$License)
    if ($null -eq $License -or "$($License.Status)" -notin @('Valid', 'Grace')) { return 'Community' }
    if ((Get-SILicenceEdition -License $License) -eq 'Community') { return 'Community' }   # #510: the sku names the edition
    if ($License.PSObject.Properties['Limits'] -and $null -ne $License.Limits) { return 'Pro Business' }
    return 'Pro Enterprise'
}

function Get-SILicense {
    <#
    .SYNOPSIS
        This install's licence status (cached per process): Key Vault secret first, then config\.
        Always a status object (Missing / Unreadable / Invalid / NotYetValid / Valid / Grace / Expired), never a throw.
        Unreadable = the Key Vault did not answer and there is no licence file either: whether there is a licence is not known.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][string]$SecretText,          # tests inject; absent = read the real sources
        [AllowNull()][string]$LicenseDirectory,    # tests inject; absent = the solution's config\
        [AllowNull()][string[]]$TrustedCertsB64,   # tests inject a throwaway signer
        [AllowNull()][object]$Now,
        [switch]$Refresh
    )
    $injected = $PSBoundParameters.ContainsKey('SecretText') -or $PSBoundParameters.ContainsKey('LicenseDirectory') -or
                $PSBoundParameters.ContainsKey('TrustedCertsB64') -or $PSBoundParameters.ContainsKey('Now')
    if ($script:SILicenseCache -and -not $Refresh -and -not $injected) { return $script:SILicenseCache }

    # (3.1.121) a script started from another one finds the verifier's functions, but not the certificates it checks with: load it here
    if ($null -eq $script:AitLicenseTrustedCertsB64) { $fw = Get-SIFrameworkLicensePath; if ($fw) { . $fw } }
    if (-not (Get-Command -Name Resolve-AitLicenseStatus -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Status = 'Missing'; Reason = 'the framework licence verifier is not installed'; Customer = ''; Features = @(); TenantIds = @(); Source = 'none'; Limits = $null }
    }

    $text = if ($PSBoundParameters.ContainsKey('SecretText')) { $SecretText } else { Get-SILicenseSecretText }
    if (-not [string]::IsNullOrWhiteSpace($text)) {
        $doc = ConvertFrom-SILicenseText -Text $text
        $lic = Resolve-AitLicenseStatus -Document $doc -TrustedCertsB64 $TrustedCertsB64 -Now $Now
        if ($null -eq $doc) { $lic.Status = 'Invalid'; $lic.Reason = 'the SI-License secret is neither licence JSON nor base64 of it' }
        Add-Member -InputObject $lic -NotePropertyName Source -NotePropertyValue 'Key Vault secret SI-License' -Force
        Add-Member -InputObject $lic -NotePropertyName Limits -NotePropertyValue (Get-SILicenceLimitsOf -Document $doc -License $lic) -Force
        # framework 12.6c LICENCE-PRODUCT-SIGNED: the product named INSIDE the signed payload (the verifier just checked these bytes)
        $null = Set-SILicenceProductStatus -License $lic -Document $doc
    } else {
        $dir = if ("$LicenseDirectory".Trim()) { $LicenseDirectory } else { [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'config') }
        $lic = Get-AitLicense -Directory $dir -TrustedCertsB64 $TrustedCertsB64 -Now $Now
        # not read is not "none": the paid jobs do not run on it, and the user reads why
        if (-not $PSBoundParameters.ContainsKey('SecretText') -and "$($lic.Status)" -eq 'Missing' -and "$script:SILicenseUnread") { $lic.Status = 'Unreadable'; $lic.Reason = "$script:SILicenseUnread" }
        Add-Member -InputObject $lic -NotePropertyName Source -NotePropertyValue $(if ($lic.Path) { "file $($lic.Path)" } else { 'none' }) -Force
        # the file is read again for its limits and its signed product -- and verified again, so a file swapped in between gives none
        $limits = $null; $pdoc = $null
        if ($lic.Path) {
            try {
                $fdoc = Get-Content -LiteralPath $lic.Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
                $again = Resolve-AitLicenseStatus -Document $fdoc -TrustedCertsB64 $TrustedCertsB64 -Now $Now
                if ($again.Status -eq $lic.Status) { $limits = Get-SILicenceLimitsOf -Document $fdoc -License $again; $pdoc = $fdoc }
            } catch { $limits = $null; $pdoc = $null }
        }
        Add-Member -InputObject $lic -NotePropertyName Limits -NotePropertyValue $limits -Force
        $null = Set-SILicenceProductStatus -License $lic -Document $pdoc
    }
    if (-not $injected) { $script:SILicenseCache = $lic }
    return $lic
}

function Get-SIRunTenantId {
    # #232 (operator: "validate license against the tenant so license can not be copied to other tenants" -- "must also
    # work if customer use spn"). A MANAGED IDENTITY's token always comes from its home tenant, so the tenant is the
    # 'tid' of the identity's own token (recorded by Get-SIManagedIdentityToken), never a configured value the customer
    # controls. Unprovable = a value no licence names, so a tenant-bound licence fails CLOSED.
    # An SPN's token is issued by the configured tenant, so for an SPN the configured tenant IS where the engine runs.
    if ([bool]$global:SI_UseManagedIdentity) {
        if (-not $global:SI_IdentityTokenTenantId -and (Get-Command -Name Get-SIManagedIdentityToken -ErrorAction SilentlyContinue)) {
            try { $null = Get-SIManagedIdentityToken -Resource 'https://management.azure.com/' } catch { }
        }
        if ($global:SI_IdentityTokenTenantId) { return [string]$global:SI_IdentityTokenTenantId }
        return 'unproven-managed-identity-tenant'
    }
    $t = @($global:SI_SPN_TenantId, $global:AzureTenantId, $global:TenantId) | Where-Object { $_ } | Select-Object -First 1
    if (-not $t) { try { $t = [string](Get-SIAzContext -ErrorAction Stop).Tenant.Id } catch { } }
    return [string]$t
}

function Test-SIFeatureAvailable {
    <#
    .SYNOPSIS
        THE call-site gate. May this feature run? Returns @{ Allowed; Edition; Reason }.
    .DESCRIPTION
        🔒 ORDER IS THE CONTRACT, and it is asserted in tests:
          1. FREE feature          -> allowed IMMEDIATELY. No licence is loaded, looked for, or consulted.
          2. paid, -Enforce $false -> allowed (TESTS ONLY -- production has no such switch).
          3. paid                  -> the framework verifier gives the status and the tenant binding (valid or
                                      grace, bound to this tenant); then the EDITION the sku names decides
                                      (§12.6a, #510): a Pro edition runs every Pro entry, current and future,
                                      whatever features[] says. features[] counts only for an AddOn entry.
        Grace runs, with one warning per feature per process.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Feature,
        [Parameter()][AllowNull()][string]$TenantId,
        [Parameter()][AllowNull()][string]$LicenseDirectory,
        [Parameter()][AllowNull()][object]$License,
        [Parameter()][AllowNull()][object]$Enforce
    )

    # 1. FREE -- return before anything licence-shaped happens.
    if (-not (Test-SIFeatureIsPaid -Feature $Feature)) {
        return [pscustomobject]@{ Allowed = $true; Edition = 'Free'; Reason = "'$Feature' is a free feature -- no licence is required or consulted" }
    }
    if ($null -ne $Enforce -and -not [bool]$Enforce) {
        return [pscustomobject]@{ Allowed = $true; Edition = 'Pro'; Reason = "enforcement is OFF for this call -- '$Feature' runs unlicensed" }
    }

    if ($null -eq $License) {
        $License = if ("$LicenseDirectory".Trim()) { Get-SILicense -LicenseDirectory $LicenseDirectory -SecretText '' } else { Get-SILicense }
    }
    if (-not (Get-Command -Name Test-AitLicenseTenant -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Allowed = $false; Edition = 'Pro'; Reason = "the framework licence verifier is not installed -- cannot establish entitlement for '$Feature'" }
    }
    if (-not "$TenantId".Trim()) { $TenantId = Get-SIRunTenantId }
    # the verifier's status + tenant binding, then the edition (never features[] for an edition feature -- #510)
    if ($null -eq $License -or "$($License.Status)" -notin @('Valid', 'Grace')) {
        $st = if ($License) { "$($License.Status)" } else { 'Missing' }
        $res = [pscustomobject]@{ Allowed = $false; Reason = "no entitlement: licence status is $st" }
        if ($st -eq 'Unreadable') { $res.Reason = "$($License.Reason)" }
    } elseif (@($License.TenantIds | Where-Object { $_ }).Count -and (-not "$TenantId".Trim() -or $TenantId -eq 'unproven-managed-identity-tenant')) {
        $res = [pscustomobject]@{ Allowed = $false; Reason = "the licence could not be checked: this installation's identity did not say which tenant it is in" }
    } elseif (-not (Test-AitLicenseTenant -License $License -TenantId $TenantId)) {
        $res = [pscustomobject]@{ Allowed = $false; Reason = "licence '$($License.Customer)' is not valid for tenant $TenantId" }
    } else {
        $entry = Get-SIFeatureCatalog | Where-Object { "$($_.Name)" -ieq "$Feature".Trim() } | Select-Object -First 1
        $res = Test-SILicenceCoversFeature -License $License -Entry $entry
    }
    if ($null -eq $script:SILicenseWarned) { $script:SILicenseWarned = @{} }
    if ($res.Allowed -and "$($License.Status)" -eq 'Grace' -and -not $script:SILicenseWarned[$Feature]) {
        $script:SILicenseWarned[$Feature] = $true
        Write-Warning ("Your SecurityInsight Pro licence {0}. '{1}' keeps running until the grace period ends." -f $License.Reason, $Feature)
    }
    return [pscustomobject]@{ Allowed = [bool]$res.Allowed; Edition = 'Pro'; Reason = "$($res.Reason)" }
}

function Get-SIEdition {
    <# 'Pro' when the licence entitles any paid EDITION feature for this tenant, else 'Community'. An add-on alone (#510)
       does not make an install Pro. #>
    param([AllowNull()][object]$License, [AllowNull()][string]$TenantId)
    foreach ($f in @(Get-SIFeatureCatalog | Where-Object { -not [bool]$_.AddOn })) {
        if ((Test-SIFeatureAvailable -Feature $f.Name -License $License -TenantId $TenantId).Allowed) { return 'Pro' }
    }
    return 'Community'
}

function Get-SILicenceNotRunReason {
    <#
        PURE. Why a paid job did nothing, in words for the pages ("Did not run: <this>"), from the licence as the job read it. '' = nothing
        to say: no licence was found at an install that is not RECORDED as Pro (-Edition; plain Community, or no record) -- there a paid job
        ends as it always did.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Status, [bool]$TenantOk = $true, [AllowNull()][AllowEmptyString()][string]$Edition, [switch]$TenantUnknown)
    switch -Exact ("$Status".Trim()) {
        'Expired'     { return 'the licence and its grace period have ended. Renew it with Invardia.' }
        'Invalid'     { return 'the installed licence does not verify. Install a licence from Invardia.' }
        'NotYetValid' { return 'the licence has not started yet.' }
        'Unreadable'  { if ("$Edition".Trim() -ieq 'community') { return '' }; return 'the licence could not be read from the Key Vault. The next run tries again.' }
        { $_ -in 'Valid', 'Grace' } {
            if ($TenantUnknown) { return 'the licence could not be checked: the identity of this installation did not say which tenant it is in. The next run tries again.' }
            if (-not $TenantOk) { return 'the licence is for another tenant. Ask Invardia for a licence for this tenant.' }
            return 'the installed licence does not include this job.'
        }
    }
    if ("$Edition".Trim() -ieq 'pro') { return 'no licence was found. Install a licence from Invardia.' }
    ''
}

function Set-SILicenceNotRun {
    <#
        THIS RUN DID NOTHING BECAUSE OF THE LICENCE (3.1.122): one marker line in the run's own log, and $global:SI_LicenceNotRun for the
        container's run-health record. The pages show the run by this record ("Did not run: ..."), never by the licence of today. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Feature, [AllowNull()][string]$TenantId)
    try {
        $lic = Get-SILicense 3>$null
        $st = if ($lic) { "$($lic.Status)" } else { 'Missing' }
        $tenantOk = $true; $tenantUnknown = $false
        if ($st -in 'Valid', 'Grace') {
            if (-not "$TenantId".Trim()) { $TenantId = Get-SIRunTenantId }
            $tenantOk = [bool](Test-AitLicenseTenant -License $lic -TenantId $TenantId)
            $tenantUnknown = (-not "$TenantId".Trim() -or $TenantId -eq 'unproven-managed-identity-tenant')
        }
        if (-not (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue)) {
            $edLib = [System.IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-InstallEdition.ps1')
            if (Test-Path -LiteralPath $edLib) { . $edLib }
        }
        $ed = if (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue) { [string](Get-SIRecordedEdition).Edition } else { '' }
        $why = Get-SILicenceNotRunReason -Status $st -TenantOk $tenantOk -Edition $ed -TenantUnknown:$tenantUnknown
        if (-not $why) { return }
        $global:SI_LicenceNotRun = [pscustomobject]@{ Feature = $Feature; Text = ('Did not run: {0}' -f $why) }
        Write-Host (' [LICENCE] Did not run: {0}' -f $why)
    } catch { }
}

function Assert-SIFeatureOrSkip {
    <#
    .SYNOPSIS
        The one call a paid engine makes at its start. $true = run. $false = one plain line saying the feature
        is part of SecurityInsight Pro and why it did not run; the engine then ends successfully WITHOUT
        producing output, so nothing downstream reads an empty result as "everything was resolved".
        -WholeRun: refused = the WHOLE run does nothing, and its own record says so (Set-SILicenceNotRun). A job whose free part goes on
        never passes it.
    #>
    param([Parameter(Mandatory)][string]$Feature, [AllowNull()][string]$TenantId, [switch]$WholeRun)
    $r = Test-SIFeatureAvailable -Feature $Feature -TenantId $TenantId
    # #277: a licence in its grace period, or an installed licence that does not let a Pro job run, is a guard trip
    # (mail + telemetry, once per feature per process). No licence at all is the Community edition -- not a trip.
    if (Test-SIFeatureIsPaid -Feature $Feature) { if (Get-Command -Name Send-SIGuardEvent -ErrorAction SilentlyContinue) {
        if ($null -eq $script:SILicenseGuardSent) { $script:SILicenseGuardSent = @{} }
        if (-not $script:SILicenseGuardSent.ContainsKey($Feature)) {
            try {
                $lic = Get-SILicense 3>$null
                $st = if ($lic) { [string]$lic.Status } else { 'Missing' }
                # an install that is recorded as Community never had one: a vault that did not answer is no alarm there
                if ($st -eq 'Unreadable' -and "$global:SI_InstallEdition".Trim() -ieq 'community') { $st = 'Missing' }
                if ($r.Allowed -and $st -eq 'Grace') {
                    $script:SILicenseGuardSent[$Feature] = $true
                    $null = Send-SIGuardEvent -GuardId 'licence.state.grace' -Outcome 'warning' -Subject $Feature -Detail ('The SecurityInsight Pro licence {0}.' -f $lic.Reason)
                } elseif (-not $r.Allowed -and $st -notin @('Missing', '')) {
                    $script:SILicenseGuardSent[$Feature] = $true
                    $null = Send-SIGuardEvent -GuardId 'licence.state.invalid' -Outcome 'refused' -Subject $Feature -Detail ('{0} did not run: {1}' -f $Feature, $r.Reason)
                }
            } catch { }
        }
    } else { if (-not $script:SILicenseGuardMissingSaid) { $script:SILicenseGuardMissingSaid = $true; Write-Warning 'Safety checks: the program part that records them (engine/_shared/SI-Guard.ps1) is not loaded, so the Guards page does not show what was checked here.' } } }
    if ($r.Allowed) { return $true }
    $entry = Get-SIFeatureCatalog | Where-Object { $_.Name -ieq $Feature } | Select-Object -First 1
    $what = $null
    if ($entry) { $what = $entry.Title; if (-not $what) { $what = $entry.Description } }
    if (-not $what) { $what = $Feature }
    Write-Host (" [INFO] {0} is part of SecurityInsight Pro and did not run ({1}). Nothing was changed or published; the previous results stay as they were. {2}" -f $what, $r.Reason, $(
            if ($r.Reason -match 'could not be (read|checked)') { 'The next run tries again. If it stays so, start the update of SecurityInsight: it gives the jobs their rights again.' }
            else { 'Licences come from Invardia: https://portal.invardia.com/ > Licences, or info@invardia.com.' }))
    if ($WholeRun) { Set-SILicenceNotRun -Feature $Feature -TenantId $TenantId }
    return $false
}

# ---------------------------------------------------------------------------------------------------------------------
# Framework 12.6c LICENCE-PRODUCT-SIGNED (owner 2026-12-01: "Sign the product inside"): the licence names its PRODUCT inside the
# SIGNED payload; SecurityInsight accepts only its own. The envelope's 'product' is NOT signed and decides nothing. Kept here,
# in SI's own catalog -- the shared engine/_shared/AitLicense.ps1 is not changed (isolation rule).
# ---------------------------------------------------------------------------------------------------------------------
# (3.1.121) both are functions, so a script started from another one reads the same values
function Get-SILicenceProductCode { 'SecurityInsight' }   # Invardia's catalogue licence.product -- compared exactly, case-sensitive
# Framework 12.6c TRANSITION -- a CODE DEFAULT, never a setting (review round 1, 3.1.81): a licence issued before format
# revision 2 names no product and is accepted ONLY until Invardia confirms SecurityInsight's live licences were re-issued.
# Invardia then flips the framework rule, and a SecurityInsight release makes the function below return $false -- for EVERY install at once. No
# settings row, no environment variable and no $global: can change it (a customer must not be able to keep or end it).
function Test-SILicenceAcceptWithoutProduct {
    <# Framework 12.6c: is a licence that names no product still accepted? THE ONE PLACE the transition is decided: the
       constant below (the reference verifier's option of the same meaning). #>
    $true
}

function Get-SILicenceSignedProduct {
    <# PURE. The 'product' INSIDE the signed payload (payloadB64) of a licence document -- never the envelope's field. Call it
       only for a document whose signature verified. Returns @{ Present; Product } (Present false: the payload names none). #>
    param([AllowNull()][object]$Document)
    $r = [pscustomobject]@{ Present = $false; Product = '' }
    if ($null -eq $Document -or -not $Document.PSObject.Properties['payloadB64']) { return $r }
    $p = $null
    try { $p = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("$($Document.payloadB64)")) | ConvertFrom-Json -ErrorAction Stop } catch { return $r }
    if ($null -ne $p -and $p.PSObject.Properties['product'] -and $null -ne $p.product -and "$($p.product)" -ne '') { $r.Present = $true; $r.Product = "$($p.product)" }
    $r
}

function Get-SILicenceProductProblem {
    <# PURE apart from the transition setting. Why this licence is not SecurityInsight's ('' = it is, or its product was not
       read). The signed product present and not exactly 'SecurityInsight' -> "this licence is for <product>"; absent -> accepted
       while Test-SILicenceAcceptWithoutProduct is on, else refused. #>
    param([AllowNull()][object]$License)
    if ($null -eq $License -or -not $License.PSObject.Properties['ProductPresent']) { return '' }
    # the signed payload could not be read again (a config file that failed its second read): unknown, never "names no product"
    if ($License.PSObject.Properties['ProductUnread'] -and [bool]$License.ProductUnread) { return '' }
    if ([bool]$License.ProductPresent) {
        if ("$($License.Product)" -cne (Get-SILicenceProductCode)) { return ('this licence is for {0}' -f $License.Product) }
        return ''
    }
    if (Test-SILicenceAcceptWithoutProduct) { return '' }
    'this licence does not name its product (it was issued before licences named it): ask Invardia support for a re-issued licence'
}

function Set-SILicenceProductStatus {
    <#
        Adds Product / ProductPresent / ProductProblem to a verifier result (Resolve-AitLicenseStatus / Get-AitLicense), reading
        the product from the SIGNED payload of -Document only when the signature verified (status not Invalid / Missing). A
        licence for another product -- or, after the transition, one naming none -- becomes Invalid with that reason: every
        Pro gate refuses it, free behaviour is never gated (framework 12.6c). Returns the same object.
    #>
    param([Parameter(Mandatory)][object]$License, [AllowNull()][object]$Document)
    $sp = [pscustomobject]@{ Present = $false; Product = '' }
    $verified = "$($License.Status)" -notin @('Invalid', 'Missing')
    if ($verified) { $sp = Get-SILicenceSignedProduct -Document $Document }
    Add-Member -InputObject $License -NotePropertyName Product -NotePropertyValue ([string]$sp.Product) -Force
    Add-Member -InputObject $License -NotePropertyName ProductPresent -NotePropertyValue ([bool]$sp.Present) -Force
    # review round 1 (LOW 5): a verified licence whose document is not at hand (the config file's second read failed) is
    # UNREAD for its product -- said as "could not be read", and it never costs Pro (not "names no product")
    $unread = ($verified -and $null -eq $Document)
    Add-Member -InputObject $License -NotePropertyName ProductUnread -NotePropertyValue $unread -Force
    if ($unread) { Add-Member -InputObject $License -NotePropertyName ProductNote -NotePropertyValue 'the licence file could not be read again for the product it names -- checked on the next read' -Force }
    $problem = if ($verified) { Get-SILicenceProductProblem -License $License } else { '' }
    Add-Member -InputObject $License -NotePropertyName ProductProblem -NotePropertyValue $problem -Force
    if ($problem) { $License.Status = 'Invalid'; $License.Reason = $problem }
    $License
}

function Get-SILicenceKeepReason {
    <#
        PURE. A new licence never makes an installation worse than it was: why the licence IN USE stays when this new one is put
        in, in plain words, or '' when the new one may take its place. Asked where a licence is written (setup\Set-SILicense.ps1)
        and by the licence request that fetched it (engine\_shared\SI-LicenceRequest.ps1).
          in use = Valid or in its grace period, and for this tenant. Anything else protects nothing: the new one is written.
          stays  = the new one has not started yet (Pro would stop until it does), or it ends sooner than the one in use.
          -EvenIfItEndsSooner, or a move to a higher edition (Pro Business -> Pro Enterprise): the sooner end does not count --
          that swap is asked for. A licence that has not started never replaces one that is in use.
    #>
    param([AllowNull()]$Current, [AllowNull()]$New, [AllowNull()][string]$TenantId, [switch]$EvenIfItEndsSooner)
    if ($null -eq $Current -or $null -eq $New -or "$($Current.Status)" -notin 'Valid', 'Grace') { return '' }
    if ("$TenantId".Trim() -and -not (Test-AitLicenseTenant -License $Current -TenantId $TenantId)) { return '' }
    $day = { param($d) if ($d) { ([datetime]$d).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { 'without an end date' } }
    if ("$($New.Status)" -eq 'NotYetValid') {
        return ('the new licence starts on {0} and the licence in use runs until {1} (with its grace period until {2}). The licence in use stays in use. Keep the new file and put it in on {0} or later' -f (& $day $New.ValidFrom), (& $day $Current.ValidTo), (& $day $Current.GraceUntil))
    }
    if ($EvenIfItEndsSooner -or -not $New.ValidTo) { return '' }
    $rank = @{ 'Community' = 0; 'Pro Business' = 1; 'Pro Enterprise' = 2 }
    if ($rank[(Get-SILicenceDimension -License $New)] -gt $rank[(Get-SILicenceDimension -License $Current)]) { return '' }
    if ($Current.ValidTo -and [datetime]$New.ValidTo -ge [datetime]$Current.ValidTo) { return '' }
    'the new licence ends on {0}, sooner than the licence in use ({1}). The licence in use stays in use' -f (& $day $New.ValidTo), (& $day $Current.ValidTo)
}

function Test-SILicenseForInstall {
    <#
      PURE (#173). May this licence be INSTALLED? Checked by setup\Set-SILicense.ps1 before anything is written,
      so a bad licence is refused at the desk instead of discovered as "Pro silently skipped" on the next run.
        * the signature/dates must verify: Valid, Grace (renew now) or NotYetValid (starts later) -- never
          Invalid / Expired / Missing;
        * it must unlock something (#510, framework §12.6a): its sku names a Pro edition, or it lists an add-on
          SecurityInsight has. features[] is informational for an edition licence, so a Pro licence with an empty or
          old features[] installs; feature ids SecurityInsight does not have are a NOTE, never a refusal. (The first
          licence issued granted 'SI.ServiceNow' / 'SI.Correlation' -- under the edition rule its sku Pro covers SI.)
        * it must name the tenant(s) it is for: one that names none counts nowhere (Test-AitLicenseTenant); when the tenant is
          known, this tenant must be one of them.
        * framework 12.6c LICENCE-PRODUCT-SIGNED: the product inside the SIGNED payload (Get-SILicense records it) is exactly
          'SecurityInsight' -- another product is refused with "this licence is for <product>"; none is accepted during the
          transition (Test-SILicenceAcceptWithoutProduct). -Document: the licence document, when the caller has it and the
          licence object did not come from Get-SILicense.
      Returns @{ Ok; Problems; Notes; Edition; Summary }.
    #>
    param(
        [Parameter(Mandatory)][object]$License,          # Get-SILicense / Resolve-AitLicenseStatus output
        [AllowEmptyCollection()][string[]]$KnownFeatures = @(),
        [AllowNull()][string]$TenantId,
        [AllowNull()][object]$Document
    )
    $problems = New-Object System.Collections.Generic.List[string]
    $notes = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Document -and -not $License.PSObject.Properties['ProductPresent']) { $null = Set-SILicenceProductStatus -License $License -Document $Document }
    $st = "$($License.Status)"
    $prodProblem = "$(if ($License.PSObject.Properties['ProductProblem'] -and "$($License.ProductProblem)") { $License.ProductProblem } elseif ($st -notin 'Invalid', 'Missing') { Get-SILicenceProductProblem -License $License })"
    if ($prodProblem) { $problems.Add($prodProblem) }
    elseif ($st -notin 'Valid', 'Grace', 'NotYetValid') { $problems.Add(("the licence does not verify: {0} ({1})" -f $st, $License.Reason)) }
    $feats = @($License.Features | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
    $edition = Get-SILicenceEdition -License $License
    $addOns = @(Get-SIFeatureCatalog | Where-Object { [bool]$_.AddOn } | ForEach-Object { "$($_.Name)" })
    $listedAddOns = @($feats | Where-Object { $addOns -contains $_ })
    if ($edition -eq 'Community' -and -not $listedAddOns.Count) {
        $skuText = "$($License.Sku)".Trim(); if (-not $skuText) { $skuText = 'none' }
        $problems.Add(("the licence names no SecurityInsight Pro edition (sku {0}) and lists no add-on, so it unlocks nothing" -f $skuText))
    }
    $unknown = @($feats | Where-Object { $_ -ne '*' -and ($KnownFeatures -notcontains $_) })
    if ($unknown.Count) { $notes.Add(("features[] names ids SecurityInsight does not have: {0} -- informational only, the edition decides" -f ($unknown -join ', '))) }
    $ids = @($License.TenantIds | Where-Object { $_ })
    if (-not $ids.Count) { $problems.Add('it names no company (no tenant id), so it counts nowhere -- ask Invardia for a licence that names your tenant') }
    elseif ("$TenantId".Trim() -and -not (@($ids | Where-Object { "$_".Trim() -ieq "$TenantId".Trim() }).Count)) {
        $problems.Add(("it is bound to tenant(s) {0}, not to this tenant {1}" -f ($ids -join ', '), $TenantId))
    }
    $summary = "{0} -- {1}; edition: {2}; features: {3}; tenants: {4}" -f $License.Customer, $License.Reason, $edition, $(if ($feats.Count) { $feats -join ', ' } else { 'none listed' }), $(if ($ids.Count) { $ids -join ', ' } else { 'none named' })
    [pscustomobject]@{ Ok = ($problems.Count -eq 0); Problems = $problems.ToArray(); Notes = $notes.ToArray(); Edition = $edition; Summary = $summary }
}
