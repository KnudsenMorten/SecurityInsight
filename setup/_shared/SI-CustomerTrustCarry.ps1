#Requires -Version 5.1
<#
    SecurityInsight -- the customer CA layer KEPT by every writer that is not the layer's own (#1639, framework
    CUSTOMER-TRUST-LAYER-1 v5 point 5: "Setup and updates carry it ... a setup re-run keeps it").

    The layer itself (the Container Apps secret customer-trust-ca, the Secret volume customer-trust at /mnt/customer-trust and
    the template env SSL_CERT_DIR / NODE_EXTRA_CA_CERTS) is written ONLY by Invardia's shared helper
    (engine/_shared/vendor/customer-trust/CustomerTrust.ps1, through setup/_shared/SI-CustomerTrust.ps1). This file is for
    the OTHER writers, and it is PowerShell 5.1-safe because setup runs there too (the helper needs 7.2):
      * Copy-SICustomerTrustLayer      a whole-job PUT (Set-SIContainerAppJob, the image check job's re-PUT, the support
                                       query job's re-PUT) carries the layer the live job has -- exactly what is there,
                                       never a new one, never a changed one -- with its route tags;
      * Test-SICustomerTrustLayer*     a writer that compares a job with what it writes (the support query job, #1637) can
                                       tell the layer's OWN entries -- exactly the layer's names and values -- from anything else;
      * Get-SICustomerTrustValueSha256 the SHA-256 of a value (the helper's Get-CustomerTrustValueHash: UTF-8 bytes, 64
                                       lower-case hex) -- compared, never printed.
    The names and values are the helper's (Get-CustomerTrustConstant); SIv3-CustomerTrustCarry.Tests.ps1 holds them equal.
    They come from a FUNCTION body (never $script: state: a function defined by another script's dot-source would read an
    empty $script: there, and every check would silently answer false). Nothing here reads or writes Azure, prints a value
    or returns one to the pipeline except Copy's own result. NO Set-StrictMode here -- it leaks into the caller's scope.
#>

function Get-SICustomerTrustLayerNames {
    <# PURE. The layer's fixed names and values (a NEW table each call). #>
    @{
        SecretName = 'customer-trust-ca'
        VolumeName = 'customer-trust'
        MountPath  = '/mnt/customer-trust'
        # the env the layer sets, with its ONE value each (an env of that name with another value is not the layer's)
        Env        = [ordered]@{ SSL_CERT_DIR = '/etc/ssl/certs:/mnt/customer-trust'; NODE_EXTRA_CA_CERTS = '/mnt/customer-trust/customer-trust-ca' }
        # the route tags SI keeps on an app / job with the layer (the updater's fallback, when the reference was applied)
        RouteTag   = 'si-customer-trust-route'
        AppliedTag = 'si-customer-trust-applied'
        # the vault tag setup's -Remove sets FIRST (value removed-<UTC>): while it is there nothing carries the layer
        MarkerTag  = 'si-customer-trust-removed'
    }
}

function Get-SICtcProp {
    # one property of a hashtable / ordered dictionary / object, $null when absent (never a strict-mode error)
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] } else { return $null } }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    $null
}

function Set-SICtcProp {
    param($Object, [string]$Name, $Value)
    if ($Object -is [System.Collections.IDictionary]) { $Object[$Name] = $Value } else { $Object | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force }
}

function Get-SICustomerTrustValueSha256 {
    <# PURE. The SHA-256 of a value's UTF-8 bytes as 64 lower-case hex (the helper's Get-CustomerTrustValueHash). #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes([string]$Value)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Test-SICustomerTrustLayerSecret {
    <# PURE. Is -Secret (one configuration.secrets entry) the layer's own: named customer-trust-ca, a Key Vault reference
       (keyVaultUrl + identity) or a value -- never both. -ValueOnly: only the value route counts (no keyVaultUrl). #>
    param($Secret, [switch]$ValueOnly)
    if ($null -eq $Secret) { return $false }
    $L = Get-SICustomerTrustLayerNames
    if ([string](Get-SICtcProp $Secret 'name') -cne $L.SecretName) { return $false }
    $kv = "$(Get-SICtcProp $Secret 'keyVaultUrl')".Trim()
    if ($ValueOnly -and $kv) { return $false }
    if ($kv -and $null -ne (Get-SICtcProp $Secret 'value') -and "$(Get-SICtcProp $Secret 'value')" -ne '') { return $false }
    $true
}

function Test-SICustomerTrustLayerVolume {
    <# PURE. Is -Volume the layer's own: customer-trust, storageType Secret, EXACTLY the one secret customer-trust-ca at the
       path customer-trust-ca (a Secret volume without that list would mount every secret of the job). #>
    param($Volume)
    if ($null -eq $Volume) { return $false }
    $L = Get-SICustomerTrustLayerNames
    if ([string](Get-SICtcProp $Volume 'name') -cne $L.VolumeName) { return $false }
    if ([string](Get-SICtcProp $Volume 'storageType') -ne 'Secret') { return $false }
    $s = @(@(Get-SICtcProp $Volume 'secrets') | Where-Object { $null -ne $_ })
    if ($s.Count -ne 1) { return $false }
    ([string](Get-SICtcProp $s[0] 'secretRef') -ceq $L.SecretName) -and ([string](Get-SICtcProp $s[0] 'path') -ceq $L.SecretName)
}

function Test-SICustomerTrustLayerEnv {
    <# PURE. Is -Entry (one container env entry) the layer's own: SSL_CERT_DIR / NODE_EXTRA_CA_CERTS with EXACTLY the
       layer's value (no secret reference). #>
    param($Entry)
    if ($null -eq $Entry) { return $false }
    $L = Get-SICustomerTrustLayerNames
    $n = [string](Get-SICtcProp $Entry 'name')
    if (-not $L.Env.Contains($n)) { return $false }
    if ("$(Get-SICtcProp $Entry 'secretRef')".Trim()) { return $false }
    [string](Get-SICtcProp $Entry 'value') -ceq [string]$L.Env[$n]
}

function Test-SICustomerTrustLayerMount {
    <# PURE. Is -Mount (one container volumeMounts entry) the layer's own (customer-trust at /mnt/customer-trust)? #>
    param($Mount)
    if ($null -eq $Mount) { return $false }
    $L = Get-SICustomerTrustLayerNames
    ([string](Get-SICtcProp $Mount 'volumeName') -ceq $L.VolumeName) -and ([string](Get-SICtcProp $Mount 'mountPath') -ceq $L.MountPath)
}

function Copy-SICustomerTrustLayer {
    <#
        PURE (changes -To in place). A WHOLE-RESOURCE write (a PUT of a job built from its create arguments or its own spec)
        carries the customer CA layer the live resource (-From, as ARM returned it) has -- so a setup re-run never drops it:
          * the secret customer-trust-ca exactly as it is there: a Key Vault reference as it is, a value from -SecretValues
            (POST .../listSecrets: name -> @{ value } -- ARM GET never returns a value);
          * the Secret volume customer-trust (the one secret only);
          * in each container of -To that has the same name as a container of -From carrying the layer: the mount
            /mnt/customer-trust and the layer's env (only the layer's own values);
          * the route tags si-customer-trust-route / si-customer-trust-applied as they are on -From (a PUT replaces the tags:
            the updater's fallback to the value route and the time the reference was applied are kept with the layer).
        Nothing is carried when -From carries no layer secret, or when a value secret's value was not read back (the
        updater puts the layer back on its next run) -- never half a layer. What -To already has is kept.
        Returns @{ Carried (bool); Problem ('' or why nothing was carried -- never a value) }.
    #>
    param($From, [Parameter(Mandatory)]$To, [hashtable]$SecretValues = @{})
    $none = { param($why) [pscustomobject]@{ Carried = $false; Problem = $why } }
    if ($null -eq $From) { return (& $none '') }
    $L = Get-SICustomerTrustLayerNames
    $fp = Get-SICtcProp $From 'properties'
    $fs = @(@(Get-SICtcProp (Get-SICtcProp $fp 'configuration') 'secrets') | Where-Object { Test-SICustomerTrustLayerSecret $_ })
    if (-not $fs.Count) { return (& $none '') }
    $fv = @(@(Get-SICtcProp (Get-SICtcProp $fp 'template') 'volumes') | Where-Object { Test-SICustomerTrustLayerVolume $_ })
    if (-not $fv.Count) { return (& $none 'the live job has the secret customer-trust-ca but not its volume -- not carried (the updater puts the layer back)') }
    $kv = "$(Get-SICtcProp $fs[0] 'keyVaultUrl')".Trim()
    if ($kv) { $secret = [ordered]@{ name = $L.SecretName; keyVaultUrl = $kv; identity = [string](Get-SICtcProp $fs[0] 'identity') } }
    else {
        $known = $null; if ($SecretValues -and $SecretValues.ContainsKey($L.SecretName)) { $known = $SecretValues[$L.SecretName] }
        $v = Get-SICtcProp $known 'value'
        if ($null -eq $v -or "$v" -eq '') { return (& $none 'the value of the secret customer-trust-ca was not read back -- not carried (the updater puts the layer back)') }
        $secret = [ordered]@{ name = $L.SecretName; value = [string]$v }
    }
    $tp = Get-SICtcProp $To 'properties'
    if ($null -eq $tp) { $tp = [ordered]@{}; Set-SICtcProp $To 'properties' $tp }
    $cfg = Get-SICtcProp $tp 'configuration'
    if ($null -eq $cfg) { $cfg = [ordered]@{}; Set-SICtcProp $tp 'configuration' $cfg }
    $tpl = Get-SICtcProp $tp 'template'
    if ($null -eq $tpl) { return (& $none 'the job written has no template -- not carried') }
    $sec = @(@(Get-SICtcProp $cfg 'secrets') | Where-Object { $null -ne $_ })
    if (-not @($sec | Where-Object { [string](Get-SICtcProp $_ 'name') -ceq $L.SecretName }).Count) { Set-SICtcProp $cfg 'secrets' ([object[]]($sec + @($secret))) }
    $vols = @(@(Get-SICtcProp $tpl 'volumes') | Where-Object { $null -ne $_ })
    if (-not @($vols | Where-Object { [string](Get-SICtcProp $_ 'name') -ceq $L.VolumeName }).Count) {
        $vol = [ordered]@{ name = $L.VolumeName; storageType = 'Secret'; secrets = @([ordered]@{ secretRef = $L.SecretName; path = $L.SecretName }) }
        Set-SICtcProp $tpl 'volumes' ([object[]]($vols + @($vol)))
    }
    $fc = @{}
    foreach ($c in @(Get-SICtcProp (Get-SICtcProp $fp 'template') 'containers')) {
        if ($null -eq $c) { continue }
        if (@(@(Get-SICtcProp $c 'volumeMounts') | Where-Object { Test-SICustomerTrustLayerMount $_ }).Count) { $fc[[string](Get-SICtcProp $c 'name')] = $c }
    }
    foreach ($c in @(Get-SICtcProp $tpl 'containers')) {
        if ($null -eq $c) { continue }
        $cn = [string](Get-SICtcProp $c 'name')
        if (-not $fc.ContainsKey($cn)) { continue }
        $vm = @(@(Get-SICtcProp $c 'volumeMounts') | Where-Object { $null -ne $_ })
        if (-not @($vm | Where-Object { [string](Get-SICtcProp $_ 'volumeName') -ceq $L.VolumeName }).Count) { Set-SICtcProp $c 'volumeMounts' ([object[]]($vm + @([ordered]@{ volumeName = $L.VolumeName; mountPath = $L.MountPath }))) }
        $envList = @(@(Get-SICtcProp $c 'env') | Where-Object { $null -ne $_ })
        $add = @()
        foreach ($e in @(Get-SICtcProp $fc[$cn] 'env')) {
            if (-not (Test-SICustomerTrustLayerEnv $e)) { continue }
            $n = [string](Get-SICtcProp $e 'name')
            if (@($envList | Where-Object { [string](Get-SICtcProp $_ 'name') -ceq $n }).Count) { continue }
            $add += [ordered]@{ name = $n; value = [string]$L.Env[$n] }
        }
        if ($add.Count) { Set-SICtcProp $c 'env' ([object[]]($envList + $add)) }
    }
    # the route tags (a PUT replaces the whole tags object)
    $fromTags = Get-SICtcProp $From 'tags'
    foreach ($tn in @($L.RouteTag, $L.AppliedTag)) {
        $tv = Get-SICtcProp $fromTags $tn
        if ($null -eq $tv -or "$tv" -eq '') { continue }
        $toTags = Get-SICtcProp $To 'tags'
        if ($null -eq $toTags) { $toTags = [ordered]@{}; Set-SICtcProp $To 'tags' $toTags }
        if ($null -eq (Get-SICtcProp $toTags $tn)) {
            $text = if ($tv -is [datetime]) { $tv.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$tv }
            Set-SICtcProp $toTags $tn $text
        }
    }
    [pscustomobject]@{ Carried = $true; Problem = '' }
}

function Test-SICustomerTrustRemovalMarked {
    <# PURE. Does any of -Vaults (Key Vaults as ARM returned them) carry setup's removal marker (si-customer-trust-removed =
       removed-<UTC>)? Then a -Remove is in progress and a setup-side writer never carries the layer. #>
    param([object[]]$Vaults = @())
    $L = Get-SICustomerTrustLayerNames
    foreach ($v in @($Vaults)) {
        if ($null -eq $v) { continue }
        if ([string](Get-SICtcProp (Get-SICtcProp $v 'tags') $L.MarkerTag) -like 'removed-*') { return $true }
    }
    $false
}

function Remove-SICustomerTrustLayer {
    <# PURE (changes -Body in place). The layer's own entries taken out of a job body about to be written: the secret
       customer-trust-ca, the volume customer-trust, its mounts and the layer's env (only the layer's own values) -- what a
       write that names -RemoveSecrets customer-trust-ca must do (a volume left without its secret is refused by Azure).
       Returns how many entries were taken out. #>
    param([Parameter(Mandatory)]$Body)
    $L = Get-SICustomerTrustLayerNames
    $n = 0
    $p = Get-SICtcProp $Body 'properties'
    $cfg = Get-SICtcProp $p 'configuration'; $tpl = Get-SICtcProp $p 'template'
    if ($null -ne $cfg) {
        $s = @(@(Get-SICtcProp $cfg 'secrets') | Where-Object { $null -ne $_ }); $k = @($s | Where-Object { [string](Get-SICtcProp $_ 'name') -cne $L.SecretName })
        if ($k.Count -ne $s.Count) { $n += $s.Count - $k.Count; Set-SICtcProp $cfg 'secrets' ([object[]]$k) }
    }
    if ($null -ne $tpl) {
        $v = @(@(Get-SICtcProp $tpl 'volumes') | Where-Object { $null -ne $_ }); $k = @($v | Where-Object { [string](Get-SICtcProp $_ 'name') -cne $L.VolumeName })
        if ($k.Count -ne $v.Count) { $n += $v.Count - $k.Count; Set-SICtcProp $tpl 'volumes' ([object[]]$k) }
        foreach ($c in @(Get-SICtcProp $tpl 'containers')) {
            if ($null -eq $c) { continue }
            $m = @(@(Get-SICtcProp $c 'volumeMounts') | Where-Object { $null -ne $_ }); $k = @($m | Where-Object { [string](Get-SICtcProp $_ 'volumeName') -cne $L.VolumeName })
            if ($k.Count -ne $m.Count) { $n += $m.Count - $k.Count; Set-SICtcProp $c 'volumeMounts' ([object[]]$k) }
            $e = @(@(Get-SICtcProp $c 'env') | Where-Object { $null -ne $_ }); $k = @($e | Where-Object { -not (Test-SICustomerTrustLayerEnv $_) })
            if ($k.Count -ne $e.Count) { $n += $e.Count - $k.Count; Set-SICtcProp $c 'env' ([object[]]$k) }
        }
    }
    $n
}