#Requires -Version 5.1
<#
    #1296 -- THE INSTALL'S RESOURCE GROUP CARRIES ITS TAGS AT EXISTING INSTALLS TOO (Invardia NAM-01 alignment gap
    rg-tags-missing; Invardia ruling 2026-12-09, task ab638ef4). A new install's resource group gets seven tags from the
    guided installer (setup\_shared\SI-SetupNaming.ps1 Get-SIResourceGroupTags: product, ring, edition, hosting, tenant,
    owner, purpose; the owner = the owner given, else the person who signed in -- Get-SIInstallOwnerTag). An install made
    before 3.1.42 may miss some. The UPDATER (Invoke-SIRgTagConverge, from Start-SIUpdater.ps1 on every update run) sets a
    MISSING (absent or empty) tag with the SAME value the installer sets, merges it (no other tag changes) and READS IT BACK.
    A tag that has a value is never changed. NEVER A GUESSED VALUE (review A3 / B S7): a value the updater cannot prove is left
    missing and said.

    THE VALUES and where they come from:
      product si, purpose SecurityInsight   the installer's fixed values
      hosting ca                            the updater runs only at a Container Apps install (the installer's 'ca')
      ring, edition                         the resource group's own name when it follows the installer's pattern
                                            rg-si-<ring>-<edition>-<hosting>[-suffix] (Get-SISetupNamesFromResourceGroup's
                                            rule) -- else the edition the caller KNOWS (-Edition: Pro from the install's
                                            Pro database and licence, Community from SI_UPDATER_SOURCE); else missing
      tenant                                the tenant's default domain (ARM /tenants, the identity's own list -- no new
                                            right), else the tenant id (as the installer falls back)
      owner                                 ONLY the owner tag of the install's OWN other resources (tagged product si /
                                            securityinsight or purpose SecurityInsight -- never a customer's other resources
                                            in the group), and only when exactly ONE distinct value is found. Never the
                                            Activity Log, never a person's name from anywhere else.
    The state (Get-SIRgTagStateJson, cfg.InstallState 'RgOwnerTag'): { state missing | ok; missing (the tags left missing);
    sinceUtc; checkedUtc } -- the hourly heartbeat's Warnings carry si-upd-0807 while the owner is missing (no run result
    of the update changes).

    Seams (the tests pass fakes): -Arm { param([string]$Method, [string]$Path, $Body) } -> parsed answer ($null for a 404 on a
    GET, THROWS otherwise); -List { param([string]$Path) } -> every item (nextLink followed). No module, no az. PS 5.1 safe.
    NEVER THROWS: a failure is a line, the next update tries again.
#>

$script:SIRgTags = @{
    Api        = '2021-04-01'   # Microsoft.Resources (resource groups, their resources, tags)
    TenantsApi = '2022-12-01'   # /tenants
    Order      = @('product', 'ring', 'edition', 'hosting', 'tenant', 'owner', 'purpose')
    Fixed      = [ordered]@{ product = 'si'; hosting = 'ca'; purpose = 'SecurityInsight' }
    NamePattern = '^rg-si-(r0|r1|r2|prod)-(community|pro)-(ca|vm)(-[a-z0-9][a-z0-9-]*)?$'
    Code       = 'si-upd-0807'
    StateRow   = 'RgOwnerTag'
}

function Get-SIRgTagValue {
    <# PURE. The value of tag -Name in -Tags (a hashtable or an ARM object; the name's case ignored), '' when absent / empty. #>
    param($Tags, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Tags) { return '' }
    if ($Tags -is [System.Collections.IDictionary]) { foreach ($k in @($Tags.Keys)) { if ("$k" -ieq $Name) { return "$($Tags[$k])".Trim() } }; return '' }
    $p = @($Tags.PSObject.Properties | Where-Object { $_.Name -ieq $Name }) | Select-Object -First 1
    if ($p) { return "$($p.Value)".Trim() }
    ''
}

function Get-SIRgTagNameLabel {
    <# PURE. The ring, edition and hosting the resource group's NAME records (the installer's pattern
       rg-si-<ring>-<edition>-<hosting>[-suffix]); $null for any other name (rg-si, a customer's own name). #>
    param([AllowEmptyString()][string]$ResourceGroup)
    if ("$ResourceGroup" -cnotmatch $script:SIRgTags.NamePattern) { return $null }
    [pscustomobject]@{ Ring = $Matches[1]; Edition = $Matches[2]; Hosting = $Matches[3] }
}

function Test-SIRgTagOwnResource {
    <# PURE. Is the resource SecurityInsight's own (tag product si / securityinsight, or purpose SecurityInsight)? #>
    param($Tags)
    (Get-SIRgTagValue -Tags $Tags -Name 'product') -in 'si', 'securityinsight' -or (Get-SIRgTagValue -Tags $Tags -Name 'purpose') -ieq 'SecurityInsight'
}

function Get-SIRgTagSiblingOwner {
    <# PURE. The owner recorded on the install's OWN other resources (-Resources: ARM items with tags; only those
       Test-SIRgTagOwnResource accepts -- review A7): @{ Owner (the one distinct non-empty value, '' when none or several);
       Values (the distinct values found) }. Values compare trimmed, case ignored. #>
    param([object[]]$Resources = @())
    $seen = [ordered]@{}
    foreach ($r in @($Resources | Where-Object { $_ })) {
        $t = if ($r -is [System.Collections.IDictionary]) { $r['tags'] } elseif ($r.PSObject.Properties['tags']) { $r.tags } else { $null }
        if (-not (Test-SIRgTagOwnResource -Tags $t)) { continue }
        $v = Get-SIRgTagValue -Tags $t -Name 'owner'
        if ($v -and -not $seen.Contains($v.ToLowerInvariant())) { $seen[$v.ToLowerInvariant()] = $v }
    }
    $vals = @($seen.Values)
    [pscustomobject]@{ Owner = $(if ($vals.Count -eq 1) { [string]$vals[0] } else { '' }); Values = $vals }
}

function Get-SIRgTagPlan {
    <#
        PURE. What the updater sets on the resource group: -Current (its tags as read), -Label (Get-SIRgTagNameLabel, may be
        $null), -Edition (what the caller knows), -Tenant (the tenant tag's value), -SiblingOwner (Get-SIRgTagSiblingOwner).
        @{ Set (ordered: ONLY the tags that are missing or empty and have a PROVEN value); Missing (the names left missing);
        Why (each with why); OwnerMissing (bool) }. A tag with a value is never in Set.
    #>
    param($Current, $Label, [AllowEmptyString()][string]$Edition = '', [AllowEmptyString()][string]$Tenant = '', $SiblingOwner)
    $want = [ordered]@{}
    foreach ($k in $script:SIRgTags.Fixed.Keys) { $want[$k] = $script:SIRgTags.Fixed[$k] }
    $ed = "$Edition".Trim().ToLowerInvariant()
    $want['ring'] = $(if ($Label) { [string]$Label.Ring } else { '' })
    $want['edition'] = $(if ($Label) { [string]$Label.Edition } elseif ($ed -in 'pro', 'community') { $ed } else { '' })
    if ($Label) { $want['hosting'] = [string]$Label.Hosting }
    $want['tenant'] = "$Tenant".Trim()
    $want['owner'] = $(if ($SiblingOwner) { "$($SiblingOwner.Owner)".Trim() } else { '' })
    $set = [ordered]@{}; $missing = New-Object System.Collections.Generic.List[string]; $why = New-Object System.Collections.Generic.List[string]
    foreach ($k in $script:SIRgTags.Order) {
        if (Get-SIRgTagValue -Tags $Current -Name $k) { continue }
        if ($want[$k]) { $set[$k] = [string]$want[$k]; continue }
        $w = switch ($k) {
            'owner' { if ($SiblingOwner -and @($SiblingOwner.Values).Count -gt 1) { 'the install''s resources carry different owners ({0}) -- none is chosen' -f (@($SiblingOwner.Values) -join ', ') } else { 'no owner is recorded on the install''s own resources -- a person is never guessed' } }
            'ring' { 'the resource group''s name does not record it (rg-si-<ring>-<edition>-<hosting>) -- never guessed' }
            'edition' { 'neither the resource group''s name nor the updater proves it -- never guessed' }
            'tenant' { 'the tenant is not known to the updater' }
            default { 'no value' }
        }
        $missing.Add($k); $why.Add(('{0} ({1})' -f $k, $w))
    }
    [pscustomobject]@{ Set = $set; Missing = $missing.ToArray(); Why = $why.ToArray(); OwnerMissing = ($missing -contains 'owner') }
}

function Get-SIRgTagStateJson {
    <# PURE. The record cfg.InstallState 'RgOwnerTag' holds: { state missing | ok; missing (names); sinceUtc (the first
       check that found the owner missing, kept from -Previous); checkedUtc }. #>
    param([Parameter(Mandatory)][bool]$OwnerMissing, [string[]]$Missing = @(), [Parameter(Mandatory)][datetime]$NowUtc, $Previous)
    $iso = { param($d) ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $since = $null
    if ($OwnerMissing) {
        $since = & $iso $NowUtc
        # the record read back through ConvertFrom-Json gives a [datetime] (PowerShell 7) -- written again in the same ISO form
        if ($Previous -and "$($Previous.state)" -eq 'missing' -and $null -ne $Previous.sinceUtc -and "$($Previous.sinceUtc)".Trim()) { $ps = $Previous.sinceUtc; $since = if ($ps -is [datetime]) { & $iso $ps } else { "$ps".Trim() } }
    }
    [ordered]@{ state = $(if ($OwnerMissing) { 'missing' } else { 'ok' }); missing = @($Missing); sinceUtc = $since; checkedUtc = (& $iso $NowUtc) } | ConvertTo-Json -Compress -Depth 3
}

function Get-SIRgTagStateSql {
    <# PURE. -Read: the record (column Value, '' none); else ONE row written or replaced (@Value). #>
    param([switch]$Read)
    $n = $script:SIRgTags.StateRow
    if ($Read) { return "SELECT CASE WHEN OBJECT_ID(N'cfg.InstallState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.InstallState WHERE Name = N'$n'), N'') END AS Value;" }
    @"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$n')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$n';
    ELSE INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'$n', @Value, N'caj-si-updater');
END
"@
}

function Invoke-SIRgTagConverge {
    <#
        THE UPDATER'S STEP (see the file header): read the resource group, its resources (the owner source) and the tenant's
        default domain; MERGE only the missing tags with a proven value (Microsoft.Resources/tags/default, operation Merge);
        READ BACK. Returns @{ Ok; Set (the names set and read back); Missing; Why; OwnerMissing; Lines }. NEVER THROWS.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$List, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyString()][string]$TenantId = '', [AllowEmptyString()][string]$Edition = '')
    $lines = New-Object System.Collections.Generic.List[string]
    $res = { param($ok, $set, $plan) [pscustomobject]@{ Ok = [bool]$ok; Set = @($set); Missing = @(if ($plan) { $plan.Missing }); Why = @(if ($plan) { $plan.Why }); OwnerMissing = [bool]$(if ($plan) { $plan.OwnerMissing } else { $false }); Lines = $lines.ToArray() } }
    $first = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    try {
        $rgPath = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $api = $script:SIRgTags.Api
        $rg = & $Arm 'GET' ('{0}?api-version={1}' -f $rgPath, $api) $null
        if (-not $rg) { $lines.Add(('resource group tags: the resource group {0} could not be read -- not changed' -f $ResourceGroup)); return (& $res $false @() $null) }
        $cur = if ($rg.PSObject.Properties['tags']) { $rg.tags } else { $null }
        # the owner source: the install's own other resources
        $items = @()
        try { $items = @(if ($List) { & $List ('{0}/resources?api-version={1}' -f $rgPath, $api) } else { $x = & $Arm 'GET' ('{0}/resources?api-version={1}' -f $rgPath, $api) $null; if ($x -and $x.PSObject.Properties['value']) { $x.value } }) }
        catch { $lines.Add(('resource group tags: the install''s resources could not be read ({0}) -- the owner is not set this time' -f (& $first $_))); $items = $null }
        $sib = if ($null -ne $items) { Get-SIRgTagSiblingOwner -Resources $items } else { [pscustomobject]@{ Owner = ''; Values = @() } }
        # the tenant tag: the default domain from the identity's own tenant list, else the tenant id (as the installer)
        $tenant = "$TenantId".Trim()
        if ($tenant -and -not (Get-SIRgTagValue -Tags $cur -Name 'tenant')) {
            try {
                $ts = & $Arm 'GET' ('/tenants?api-version={0}' -f $script:SIRgTags.TenantsApi) $null
                $t = @(@(if ($ts -and $ts.PSObject.Properties['value']) { $ts.value }) | Where-Object { "$($_.tenantId)" -ieq $tenant })[0]
                if ($t -and "$($t.defaultDomain)".Trim()) { $tenant = "$($t.defaultDomain)".Trim() }
            } catch { }
        }
        $plan = Get-SIRgTagPlan -Current $cur -Label (Get-SIRgTagNameLabel -ResourceGroup $ResourceGroup) -Edition $Edition -Tenant $tenant -SiblingOwner $sib
        $done = @()
        if (@($plan.Set.Keys).Count) {
            $body = [ordered]@{ operation = 'Merge'; properties = [ordered]@{ tags = $plan.Set } }
            $null = & $Arm 'PATCH' ('{0}/providers/Microsoft.Resources/tags/default?api-version={1}' -f $rgPath, $api) $body
            # READ BACK: every tag set reads back with its value
            $back = & $Arm 'GET' ('{0}?api-version={1}' -f $rgPath, $api) $null
            $bt = if ($back -and $back.PSObject.Properties['tags']) { $back.tags } else { $null }
            $bad = @($plan.Set.Keys | Where-Object { (Get-SIRgTagValue -Tags $bt -Name $_) -cne [string]$plan.Set[$_] })
            $done = @($plan.Set.Keys | Where-Object { $_ -notin $bad })
            if ($bad.Count) { $lines.Add(('resource group tags: set on {0} but NOT read back: {1} -- the next update tries again' -f $ResourceGroup, ($bad -join ', '))) }
            if ($done.Count) { $lines.Add(('resource group tags: set on {0} and read back: {1}' -f $ResourceGroup, (@($done | ForEach-Object { '{0}={1}' -f $_, $plan.Set[$_] }) -join ', '))) }
            if ($bad.Count) { return (& $res $false $done $plan) }
        }
        & $res $true $done $plan
    } catch {
        $lines.Add(('resource group tags: not checked ({0}) -- the next update tries again' -f (& $first $_)))
        & $res $false @() $null
    }
}
