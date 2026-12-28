#Requires -Version 7.2
<#
    SecurityInsight -- THE CUSTOMER CA LAYER (#1639, framework CUSTOMER-TRUST-LAYER-1 v5; owner 2026-12-09: "this is an optional
    security option that must be opt-in with support to onboard thrugh the support app + cmdlets during setup" / "no gui
    option, but info and alerts should be shown in gui. we must also get warnings when the cert expire" / "it is important that
    the setup supports future image updates").

    A PRIVATE install may trust the customer's own root / intermediate CA certificates (their firewall's TLS inspection) for
    SecurityInsight's OWN outbound calls. Off by default; set up only by Invardia support with the customer
    (setup\Set-SICustomerTrustCa.ps1). It lives OUTSIDE the image -- the install's Key Vault secret customer-trust-ca, mounted
    into SI's apps and jobs -- so an image update never needs a customer build. It only ADDS trust anchors: the public CAs
    stay (SSL_CERT_DIR=/etc/ssl/certs:/mnt/customer-trust) and no TLS check is ever switched off.

    Invardia's shared helper does the layer itself (engine/_shared/vendor/customer-trust/CustomerTrust.ps1, vendored byte for
    byte, never edited): the PEM check, the template change, the read-back, the read result, the removal marker, the updater's
    decision and the heartbeat block. THIS file is SI's wiring around it:

      * THE ROUTE PER RESOURCE (Get-SICustomerTrustRoute -- THE ONE SWITCH is $script:SICustomerTrust.RouteMode):
          'KeyVaultRef' (the rule, the default): a job that carries the ENGINE identity reads the bundle as a Key Vault
                        reference with that identity (it already holds Key Vault Secrets User on the install's vault -- no new
                        right); the web app, the MCP app, the updater, the image check and the support query job take the
                        VALUE route (their identities hold no Key Vault read, and the updater never depends on the secret it
                        repairs); a resource the updater moved to the value route (its tag si-customer-trust-route = value,
                        after a reference that did not resolve) stays there.
          'Value'       every resource on the value route (one line to change; tested).
      * THE SETUP (Invoke-SICustomerTrustSetup, the cmdlet's core): ARM ONLY (the Support app's setup level is control plane --
        Contributor + User Access Administrator, no Key Vault data-plane right): the secret written by ARM PUT and read back by
        ARM GET (metadata -- the value is never read back); -Remove takes the layer off every app and job, then DISABLES the
        secret by ARM (attributes.enabled = false) and THEN sets the removal marker tag on the vault, each read back.
      * THE UPDATER'S CONVERGE (Invoke-SICustomerTrustConverge): reads the secret with its own identity inside the network,
        decides with the helper (carry / strip / keep), carries the layer to every SI app and job (the value route by the
        helper's carry-as-is: an expired bundle never blocks an update), falls back to the value route for a resource whose
        Key Vault reference did not resolve (si-trust-1804), and builds the heartbeat's TrustLayer block. A disabled secret
        WITH the removal marker is a deliberate removal (Invardia 2026-12-11) -- exactly as an absent one with the marker.
      * PUBLIC INSTALLS never take the layer (Test-SICustomerTrustPrivate: the jobs' Container Apps environment is internal in a
        subnet -- the updater's own test for a private install, SI-PrivateNetwork.ps1).

    Every Azure call goes through ONE seam -Rest { param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers) }
    -> @{ Status; Body } (setup\_shared\SI-UpdateRest.ps1 New-SIUpdateRestSeam; tests pass a fake). REST only, no module, no az.
    NO Set-StrictMode at file level (it would leak into the caller).
#>

$script:SICtSharedRoot = $PSScriptRoot
$script:SICtSolutionRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command -Name Test-CustomerTrustPem -ErrorAction SilentlyContinue) -or -not (Get-Variable -Name CustomerTrustConst -Scope Script -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SICtSolutionRoot, 'engine', '_shared', 'vendor', 'customer-trust', 'CustomerTrust.ps1')) }
if (-not (Get-Command -Name Test-SICustomerTrustLayerSecret -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-CustomerTrustCarry.ps1')) }
$script:SICtDateKind = (Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind')

$script:SICustomerTrust = [ordered]@{
    Product      = 'si'
    ProductName  = 'SecurityInsight'
    Cmdlet       = 'Set-SICustomerTrustCa.ps1'
    Where        = 'Settings > Licence & updates'
    # >>> THE ONE SWITCH (#1639, coordinator + Invardia 2026-12-11): 'KeyVaultRef' = the rule (engine-identity jobs by the Key
    # Vault reference, the rest by value); 'Value' = every SI app and job by the value route.
    RouteMode    = 'KeyVaultRef'
    AppApi       = '2025-07-01'
    KvApi        = '2023-07-01'
    KvDataApi    = '7.4'
    ArmBase      = 'https://management.azure.com'
    ArmResource  = 'https://management.azure.com/'
    KvResource   = 'https://vault.azure.net/'
    # a resource the updater moved to the value route keeps this tag (value); the Key Vault route records when it was applied
    RouteTag     = 'si-customer-trust-route'
    AppliedTag   = 'si-customer-trust-applied'
    StateName    = 'TrustLayer'
    MailStateName = 'TrustLayerMail'
    # SI's own apps and jobs in the install's resource group (the vendor jobs never run there)
    ResourceRe   = '^(caj|ca)-si-[a-z0-9-]+$'
    # by name always the value route: the web app, the MCP app, the updater (their standard names; an install's own names come
    # in -Names), the image check and the support query job
    ValueNames   = @('ca-si-management', 'ca-si-mcp', 'caj-si-updater', 'caj-si-image-check', 'caj-si-image-update', 'caj-si-support-query')
    # the engine identity, by its standard name and its earlier ones (si-identity-rights.json engine.oldNames)
    EngineIdentityRe = '^(id-si-engine|id-si-(r0|r1|r2|prod)-(community|pro)-(ca|vm)|uami-securityinsight)$'
    # an execution that failed this fast after the reference was applied did not start: the reference did not resolve
    FailedStartMaxSeconds = 120
    # si-trust-1804 is raised this long after a fallback to the value route
    FallbackWarnDays = 7
    WriteTries   = 12
    WritePauseSeconds = 10
    Warn         = [ordered]@{ Expiring = 'si-trust-1801'; Expired = 'si-trust-1802'; NotMounted = 'si-trust-1803'; Unusable = 'si-trust-1804' }
}

function Get-SICustomerTrustConfig { $script:SICustomerTrust }

# =====================================================================================================================
#  THE TEXT SET (framework CUSTOMER-TRUST-LAYER-1 "Text set", v4/v5) -- WORD FOR WORD, only the placeholders filled in.
#  {product} SecurityInsight, {PRODUCT} SECURITYINSIGHT, {cmdlet} Set-SICustomerTrustCa.ps1, {where} Settings > Licence & updates.
# =====================================================================================================================
$script:SICustomerTrustTexts = [ordered]@{
    'CT-MAIL-1.title'   = 'The customer CA certificate is not on every part of {product}'
    'CT-MAIL-1.problem' = 'Your company''s CA certificate for the firewall is set up in {product}, but not on: {names}. Their connections through the firewall can fail.'
    'CT-MAIL-1.todo'    = 'Ask Invardia support to check the certificate setup for these parts of {product}.'
    'CT-MAIL-2.title'   = 'Part of the customer CA certificate in {product} cannot be used'
    'CT-MAIL-2.problem' = '{n} part(s) of the CA certificate file stored for your firewall cannot be used by {product}.'
    'CT-MAIL-2.todo'    = 'Ask Invardia support to set up the certificate file again.'
    'CT-MAIL-3.title'   = 'A customer CA certificate in {product} has expired'
    'CT-MAIL-3.problem' = 'The CA certificate ''{subject}'' that {product} trusts for your firewall expired on {date}. Connections through the firewall can fail.'
    'CT-MAIL-3.todo'    = 'Get the renewed CA certificate from your firewall team and ask Invardia support to update it in {product}.'
    'CT-MAIL-4.title'   = 'A customer CA certificate in {product} expires in {days} days or less'
    'CT-MAIL-4.problem' = 'The CA certificate ''{subject}'' that {product} trusts for your firewall expires on {date}.'
    'CT-MAIL-4.todo'    = 'Get the renewed CA certificate from your firewall team and ask Invardia support to update it in {product}.'
    'CT-MAIL-5.title'   = 'The customer CA certificate in {product} cannot be read'
    'CT-MAIL-5.problem' = '{product} could not read your company''s CA certificate on its last check, so it kept the current setup unchanged. Ask Invardia support to check it.'
    'CT-MAIL-LABEL'     = 'Customer CA certificate needs attention'
    'CT-MAIL-LABEL.text' = 'Your company''s CA certificate for the firewall expires in 30, 14 or 7 days, has expired, is not on every app and job, or cannot be read.'
    'CT-MAIL-JOB'       = 'Warns 30, 14 and 7 days before your company''s CA certificate for the firewall expires, and when it has expired (only when Invardia support has set one up). Reports only.'
    'CT-SCRIPT-SYNOPSIS' = 'Sets up, or removes, your company''s CA certificate for {product}, for a firewall that inspects TLS. Only with Invardia support. -WhatIf shows the plan first.'
    'CT-SCRIPT-DESCRIPTION' = 'Off by default. Invardia support runs this together with you, during setup, when your firewall inspects TLS and {product} must trust your firewall''s CA certificate. There is no switch for it in {product}. Every step is read back. Image updates keep the certificate: it lives outside the image.'
    'CT-SCRIPT-EX-WHATIF' = 'Preview: reads everything and prints what it would do. Then the same command without -WhatIf.'
    'CT-SCRIPT-EX-REMOVE' = 'Takes the certificate off every app and job, then disables the vault secret.'
    'CT-SCRIPT-BANNER'  = '{PRODUCT} -- CUSTOMER CA CERTIFICATE'
    'CT-SCRIPT-REFUSED' = 'REFUSED: {reason}'
    'CT-SCRIPT-REFUSED-END' = 'The file was refused. Nothing was written.'
    'CT-SCRIPT-NOTARGET' = 'NOT DONE: this install has no {product} app or job the layer could reach. Nothing was written.'
    'CT-SCRIPT-KEPT'    = 'NOT DONE: the secret customer-trust-ca is kept, because an app or job still carries the layer (disabling it would stop that app''s next start). Run -Remove again.'
    'CT-SCRIPT-WHATIF-WRITE' = 'What if: write the checked certificate(s) ({n}) to the secret customer-trust-ca and read it back'
    'CT-SCRIPT-WHATIF-ADD' = 'What if: add the certificate to {kind} {name}, then read it back'
    'CT-SCRIPT-WHATIF-REMOVE' = 'What if: take the certificate off {kind} {name}, then read it back'
    'CT-SCRIPT-WHATIF-DELETE' = 'What if: disable the secret customer-trust-ca once every app and job is clean, then read it back'
    'CT-SCRIPT-RECOVER' = 'NOT DONE: the secret customer-trust-ca was deleted earlier and is still in the vault''s deleted secrets, which this script cannot recover. Ask an admin of your Azure subscription to recover it (Key Vault {vault} > Secrets > Manage deleted secrets > customer-trust-ca > Recover), then run this command again. Nothing was written.'
    'CT-SCRIPT-PREVIEW' = 'Preview only: nothing was changed.'
    'CT-SCRIPT-RESULT-PREVIEW' = 'RESULT: preview only -- nothing was changed.'
    'CT-SCRIPT-RESULT-NOTDONE' = 'RESULT: NOT DONE (see above).'
    'CT-SCRIPT-RESULT-ADD' = 'RESULT: done -- the customer CA certificate is on {n} app(s) and job(s). Each step was read back.'
    'CT-SCRIPT-RESULT-NOTON' = 'Not on: {names} (see above).'
    'CT-SCRIPT-RESULT-REMOVE' = 'RESULT: done -- the customer CA certificate is off every app and job, the one-secret read rights are off, and the vault secret is disabled. Each step was read back.'
    'CT-SCRIPT-RESULT-GUI' = '{product} shows the certificate and its expiry under {where}, and warns 30, 14 and 7 days before it expires.'
    # point 8 (the printed exempt list): with the layer on, the no-decrypt list -- word for word from the framework's text set
    'CT-NET-INTRO' = 'Your company''s CA certificate is set up in {product}, so your firewall may inspect {product}''s own traffic. These hosts must still be allowed outbound and must NOT be decrypted (inspected): Azure platform traffic (image pulls and builds) and Microsoft sign-in.'
}

function Get-SICustomerTrustNoDecryptList {
    <#
        PURE. Framework CUSTOMER-TRUST-LAYER-1 point 8: the hosts the customer's TLS inspection must NOT decrypt while the layer
        is on -- Azure platform traffic (image pulls from mcr.microsoft.com / *.data.mcr.microsoft.com and the install's own
        registry + its data endpoint, the registry builds incl. api.nuget.org, the registry's VNet agent pool service tags on
        443 and 12000) and Microsoft sign-in (login.*). -Registry: the install's registry login server (<name>.azurecr.io;
        '' = named generically). One line per entry, in a fixed order.
    #>
    param([AllowEmptyString()][string]$Registry = '')
    $acr = ("$Registry".Trim().ToLowerInvariant() -replace '^https?://', '').TrimEnd('/')
    if ($acr -notmatch '^[a-z0-9]{5,50}\.azurecr\.io$') { $acr = '' }
    $name = if ($acr) { $acr -replace '\.azurecr\.io$', '' } else { '<registry>' }
    @(
        'mcr.microsoft.com (image pulls)'
        '*.data.mcr.microsoft.com (image pulls)'
        ('{0} and {1}.<region>.data.azurecr.io (the install''s own registry and its data endpoint)' -f $(if ($acr) { $acr } else { '<registry>.azurecr.io' }), $name)
        'api.nuget.org (the registry''s image builds)'
        'the registry''s VNet agent pool: service tags AzureKeyVault, Storage, EventHub, AzureActiveDirectory and AzureMonitor, TCP 443 and 12000'
        'login.microsoftonline.com and login.* (Microsoft Entra sign-in)'
    )
}

function Get-SICustomerTrustText {
    <# PURE. One text of the shared text set with its placeholders filled ({product} / {PRODUCT} / {cmdlet} / {where} always;
       the run-time ones from -Values: names, n, days, subject, date, reason, kind, name). #>
    param([Parameter(Mandatory)][string]$Id, [hashtable]$Values = @{})
    if (-not $script:SICustomerTrustTexts.Contains($Id)) { throw "no text '$Id' in the customer CA text set" }
    $t = [string]$script:SICustomerTrustTexts[$Id]
    $c = $script:SICustomerTrust
    $t = $t.Replace('{PRODUCT}', $c.ProductName.ToUpperInvariant()).Replace('{product}', $c.ProductName).Replace('{cmdlet}', $c.Cmdlet).Replace('{where}', $c.Where)
    foreach ($k in @($Values.Keys)) { $t = $t.Replace('{' + $k + '}', [string]$Values[$k]) }
    $t
}

# =====================================================================================================================
#  Azure over the one seam
# =====================================================================================================================
function ConvertTo-SICtHashtable {
    <# PURE. A JSON answer (or an object) as nested hashtables -- the shape the helper takes. $null stays $null. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    $json = if ($Value -is [string]) { $Value } else { ConvertTo-Json -InputObject $Value -Depth 64 -Compress }
    if (-not "$json".Trim()) { return $null }
    # times stay TEXT where this PowerShell can say so (7.5+: -DateKind String) -- a tag or setting is written back exactly as read
    $a = @{ InputObject = $json; AsHashtable = $true; Depth = 64; NoEnumerate = $true }
    if ($script:SICtDateKind) { $a['DateKind'] = 'String' }
    ConvertFrom-Json @a
}

function Get-SICtUri {
    <# PURE. An ARM path ('/subscriptions/...') as its full URL with -ApiVersion (a path that names one keeps it). #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion)
    $u = if ($Path -match '^https://') { $Path } else { $script:SICustomerTrust.ArmBase + $Path }
    if ($u -match '[?&]api-version=') { return $u }
    $u + $(if ($u.Contains('?')) { '&' } else { '?' }) + 'api-version=' + $ApiVersion
}

function Invoke-SICtCall {
    <# One call through -Rest. Returns @{ Status; Body (text); Json (hashtable or $null) }. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body, [string]$Resource = $script:SICustomerTrust.ArmResource, [hashtable]$Headers = @{})
    $b = $Body
    $h = @{ 'Content-Type' = 'application/json' }; foreach ($k in @($Headers.Keys)) { $h[[string]$k] = $Headers[$k] }
    if ($null -ne $b -and -not ($b -is [string])) { $b = ConvertTo-Json -InputObject $b -Depth 64 -Compress }
    $r = $null
    try { $r = & $Rest $Method $Uri $b $Resource $h } catch { return [pscustomobject]@{ Status = 0; Body = ''; Json = $null } }
    $code = 0; try { $code = [int]$r.Status } catch { $code = 0 }
    $text = [string]$r.Body
    $j = $null
    if ($text.Trim().StartsWith('{') -or $text.Trim().StartsWith('[')) { try { $j = ConvertTo-SICtHashtable $text } catch { $j = $null } }
    [pscustomobject]@{ Status = $code; Body = $text; Json = $j }
}

function Format-SICtFailure {
    <# PURE. One short line for an answer that is not a success: 'HTTP <code>' or 'no answer' -- the HTTP status ONLY (Invardia
       2026-12-11: no request or response body, no listSecrets answer, ever reaches a line, an error or a log). #>
    param($Answer)
    $code = 0; try { $code = [int]$Answer.Status } catch { $code = 0 }
    if ($code -le 0) { return 'no answer' }
    'HTTP {0}' -f $code
}

function Get-SICtSafeError {
    <# PURE. What a catch may SAY about an error: SI's own messages (they name a resource and an HTTP status), the helper's
       refusal of a certificate file (its subject and reason -- public), else the HTTP status found in it, else 'an
       unexpected error (<type>)'. Never a body, never a value. #>
    param($ErrorRecord)
    $m = ("$($ErrorRecord.Exception.Message)" -replace '\s+', ' ').Trim()
    if ($m -cmatch '^[A-Za-z][A-Za-z0-9 ''._-]{2,160} failed: (HTTP \d{3}|no answer|changed since it was read \(HTTP 412\))$') { return $m }
    if ($m -cmatch '^[a-z0-9][a-z0-9-]{0,62} was not found$') { return $m }
    if ($m -cmatch '^the read-back [a-z ]{3,80}$') { return $m }
    if ($m -cmatch '^Route Value: the (PEM|stored value) is refused') { return 'the certificate file was refused (Invardia''s helper)' }
    if ($m -match 'HTTP (\d{3})') { return ('HTTP {0}' -f $Matches[1]) }
    'an unexpected error ({0})' -f $ErrorRecord.Exception.GetType().Name
}
function Invoke-SICtArm {
    <# One ARM call. 2xx -> the answer as a hashtable ($null when empty); 404 with -AllowNotFound -> $null; else THROWS
       '<what> failed: HTTP <code>: <why>'. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Path, [string]$ApiVersion = $script:SICustomerTrust.AppApi,
          $Body, [switch]$AllowNotFound, [string]$What = '')
    $a = Invoke-SICtCall -Rest $Rest -Method $Method -Uri (Get-SICtUri -Path $Path -ApiVersion $ApiVersion) -Body $Body
    if ($a.Status -eq 404 -and $AllowNotFound) { return $null }
    if ($a.Status -lt 200 -or $a.Status -ge 300) { throw ('{0} failed: {1}' -f $(if ($What) { $What } else { '{0} {1}' -f $Method, ($Path -replace '\?.*$', '') }), (Format-SICtFailure $a)) }
    $a.Json
}

function Get-SICtArmList {
    <# Every item of an ARM list (nextLink followed, at most 20 pages). Throws when a page cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$Path, [string]$ApiVersion = $script:SICustomerTrust.AppApi)
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Path
    for ($p = 0; $next -and $p -lt 20; $p++) {
        $page = Invoke-SICtArm -Rest $Rest -Path $next -ApiVersion $ApiVersion -AllowNotFound
        if ($null -eq $page) { break }
        foreach ($v in @($page['value'])) { if ($null -ne $v) { $items.Add($v) } }
        $next = if ($page.Contains('nextLink') -and "$($page['nextLink'])".Trim()) { [string]$page['nextLink'] } else { '' }
    }
    $items.ToArray()   # enumerated: wrap the call in @( )
}

function Get-SICtMember {
    # a nested key of hashtables ($null when any step is missing)
    param($Object, [string[]]$Path)
    $o = $Object
    foreach ($k in $Path) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($k)) { $o = $o[$k] } else { return $null } }
        else { $pp = $o.PSObject.Properties[$k]; if ($pp) { $o = $pp.Value } else { return $null } }
    }
    $o
}

function Format-SICtTime { param([datetime]$Time) $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }

function Get-SICtText {
    # a value as text; a time (a PowerShell before 7.5 turns ISO text into [datetime] when it reads JSON) back as ISO UTC text
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return (Format-SICtTime (ConvertTo-SICtUtc $Value)) }
    [string]$Value
}

function ConvertTo-SICtUtc {
    # a time (text or [datetime]) as UTC [datetime], or $null
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $(if ($Value.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($Value, 'Utc') } else { $Value.ToUniversalTime() }) }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    $null
}

# =====================================================================================================================
#  The install: its apps and jobs, the route per resource, private or not, its vault
# =====================================================================================================================
function Get-SICustomerTrustResources {
    <# The install's OWN apps and jobs (ARM lists of the resource group; names caj-si-* / ca-si-*, and the install's web app,
       MCP app and updater by -Names). Each @{ Name; Kind ('job' | 'app'); Id; Resource (hashtable as ARM returned it) },
       sorted by name. Throws when a list cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [hashtable]$Names = @{})
    $c = $script:SICustomerTrust
    $rg = '/subscriptions/{0}/resourceGroups/{1}/providers' -f $SubscriptionId, $ResourceGroup
    $own = @($Names.Values | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @(@{ Type = 'Microsoft.App/jobs'; Kind = 'job' }, @{ Type = 'Microsoft.App/containerApps'; Kind = 'app' })) {
        foreach ($r in @(Get-SICtArmList -Rest $Rest -Path ('{0}/{1}' -f $rg, $k.Type))) {
            $n = ([string]$r['name']).ToLowerInvariant()
            if ($n -cnotmatch $c.ResourceRe -and $own -notcontains $n) { continue }
            $out.Add([pscustomobject]@{ Name = $n; Kind = $k.Kind; Id = [string]$r['id']; Resource = $r })
        }
    }
    @($out | Sort-Object Name)   # enumerated: wrap the call in @( )
}

function Get-SICustomerTrustEngineIdentity {
    <# PURE. The resource id of the ENGINE identity among -Resource's user-assigned identities ('' when it carries none). #>
    param([Parameter(Mandatory)]$Resource)
    $ua = Get-SICtMember $Resource @('identity', 'userAssignedIdentities')
    $keys = @(if ($ua -is [System.Collections.IDictionary]) { $ua.Keys } elseif ($ua) { $ua.PSObject.Properties | ForEach-Object { $_.Name } })
    foreach ($k in $keys) { if ((([string]$k) -split '/')[-1] -match $script:SICustomerTrust.EngineIdentityRe) { return [string]$k } }
    ''
}

function Get-SICustomerTrustRoute {
    <#
        PURE. THE ROUTE of one app / job -- THE ONE PLACE that decides it (-Mode, default the switch RouteMode):
          'Value' mode              -> every resource on the value route;
          tag si-customer-trust-route = value (the updater's fallback) -> value;
          the install's web app / MCP app / updater, caj-si-image-check, caj-si-support-query -> value (no Key Vault read on
                                       their identities; the updater never depends on the secret it repairs);
          a job / app that carries the ENGINE identity -> the Key Vault reference read with that identity;
          anything else             -> value (no identity of it may read the vault).
        Returns @{ Route ('Env' | 'Value'); Identity (resource id, Env only); Why }.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)]$Resource, [hashtable]$Names = @{}, [string]$Mode = $script:SICustomerTrust.RouteMode)
    $c = $script:SICustomerTrust
    $v = { param($why) [pscustomobject]@{ Route = 'Value'; Identity = ''; Why = $why } }
    if ($Mode -ceq 'Value') { return (& $v 'every resource on the value route (the switch)') }
    if ($Mode -cne 'KeyVaultRef') { throw "the route switch must be 'KeyVaultRef' or 'Value', not '$Mode'" }
    if ([string](Get-SICtMember $Resource @('tags', $c.RouteTag)) -ieq 'value') { return (& $v 'moved to the value route after its Key Vault reference did not resolve') }
    $n = $Name.ToLowerInvariant()
    $valueNames = @($c.ValueNames) + @(foreach ($r in 'web', 'mcp', 'updater') { if ($Names.ContainsKey($r) -and $Names[$r]) { ([string]$Names[$r]).ToLowerInvariant() } })
    if ($valueNames -contains $n) { return (& $v 'its identity holds no Key Vault read (or it is the updater)') }
    $eng = Get-SICustomerTrustEngineIdentity -Resource $Resource
    if ($eng) { return [pscustomobject]@{ Route = 'Env'; Identity = $eng; Why = 'the engine identity reads the Key Vault reference' } }
    & $v 'no identity of it reads the vault'
}

function Test-SICustomerTrustPrivate {
    <# Is the install PRIVATE -- the Container Apps environment its jobs run in internal in a subnet (the updater's own test,
       SI-PrivateNetwork.ps1 Get-SIInstallPrivateState / Test-SIEnvironmentPrivate)? @{ Private; Known; Why }. An environment
       that cannot be read is NOT known -- never taken as private. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [object[]]$Resources = @())
    $envId = @($Resources | Where-Object { $_.Kind -eq 'job' } | ForEach-Object { [string](Get-SICtMember $_.Resource @('properties', 'environmentId')) } | Where-Object { $_ } | Select-Object -Unique)[0]
    if (-not $envId) { return [pscustomobject]@{ Private = $false; Known = $false; Why = 'no job of the install names its Container Apps environment' } }
    try { $env = Invoke-SICtArm -Rest $Rest -Path $envId -AllowNotFound }
    catch { return [pscustomobject]@{ Private = $false; Known = $false; Why = ('its Container Apps environment could not be read ({0})' -f (Get-SICtSafeError $_)) } }
    if ($null -eq $env) { return [pscustomobject]@{ Private = $false; Known = $false; Why = 'its Container Apps environment was not found' } }
    $sn = [string](Get-SICtMember $env @('properties', 'vnetConfiguration', 'infrastructureSubnetId'))
    $internal = [bool](Get-SICtMember $env @('properties', 'vnetConfiguration', 'internal'))
    if ($sn -and $internal) { return [pscustomobject]@{ Private = $true; Known = $true; Why = '' } }
    [pscustomobject]@{ Private = $false; Known = $true; Why = 'the customer CA layer is for private installs only; this install is public' }
}

function Get-SICustomerTrustVaultName {
    <# The install's OWN Key Vault: -VaultName, else the updater job's SI_UPDATER_KEY_VAULT, else the one vault of the
       resource group. '' when it cannot be told. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [object[]]$Resources = @(), [string]$VaultName = '', [string]$UpdaterName = 'caj-si-updater')
    if ($VaultName -cmatch '^[a-z0-9-]{3,24}$') { return $VaultName }
    foreach ($r in @($Resources | Where-Object { $_.Name -eq $UpdaterName.ToLowerInvariant() })) {
        foreach ($ct in @(Get-SICtMember $r.Resource @('properties', 'template', 'containers'))) {
            foreach ($e in @(Get-SICtMember $ct @('env'))) { if ([string](Get-SICtMember $e @('name')) -eq 'SI_UPDATER_KEY_VAULT') { $v = ([string](Get-SICtMember $e @('value'))).Trim().ToLowerInvariant(); if ($v -cmatch '^[a-z0-9-]{3,24}$') { return $v } } }
        }
    }
    try {
        $vs = @(Get-SICtArmList -Rest $Rest -Path ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.KeyVault/vaults' -f $SubscriptionId, $ResourceGroup) -ApiVersion $script:SICustomerTrust.KvApi)
        if ($vs.Count -eq 1) { return ([string]$vs[0]['name']).ToLowerInvariant() }
    } catch { }
    ''
}

function Get-SICtVaultPath { param([string]$SubscriptionId, [string]$ResourceGroup, [string]$VaultName) '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.KeyVault/vaults/{2}' -f $SubscriptionId, $ResourceGroup, $VaultName }

# =====================================================================================================================
#  One app / job: read whole, change with the helper, write, read back
# =====================================================================================================================
function Read-SICustomerTrustResource {
    <# The resource read now (ARM GET) with every plain secret's value filled from POST .../listSecrets (ARM GET never returns
       them -- a whole-template write without them would blank them). @{ Resource (hashtable); Properties; Missing (names whose
       value did not come back) }. Throws when it cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$Id)
    $c = $script:SICustomerTrust
    $res = Invoke-SICtArm -Rest $Rest -Path $Id -What ('reading {0}' -f (($Id -split '/')[-1]))
    if ($null -eq $res) { throw ('{0} was not found' -f (($Id -split '/')[-1])) }
    $props = $res['properties']
    $missing = [System.Collections.Generic.List[string]]::new()
    $secrets = @(Get-SICtMember $props @('configuration', 'secrets') | Where-Object { $_ })
    if ($secrets.Count) {
        $ls = Invoke-SICtArm -Rest $Rest -Method POST -Path ($Id + '/listSecrets') -What ('reading the secrets of {0}' -f (($Id -split '/')[-1]))
        $vals = @{}
        foreach ($s in @(Get-SICtMember $ls @('value'))) { if ($s) { $vals[[string]$s['name']] = $s } }
        foreach ($s in $secrets) {
            if ("$($s['keyVaultUrl'])".Trim()) { continue }
            $n = [string]$s['name']
            if ($vals.ContainsKey($n) -and $null -ne $vals[$n]['value']) { $s['value'] = [string]$vals[$n]['value'] } else { $missing.Add($n) }
        }
    }
    [pscustomobject]@{ Resource = $res; Properties = $props; Missing = $missing.ToArray() }
}

function New-SICustomerTrustPatchBody {
    <# PURE. The ARM PATCH body of one app / job: its whole configuration (every secret with its value or reference) and its
       whole template as the helper returned them, minus what ARM refuses on a write (the revision suffix, a container's
       read-only ephemeralStorage, the default imageType), plus -Tags (the whole tags object) when given. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Properties, [System.Collections.IDictionary]$Tags)
    $p = ConvertTo-SICtHashtable $Properties
    $tpl = $p['template']
    if ($tpl -is [System.Collections.IDictionary] -and $tpl.Contains('revisionSuffix')) { $tpl.Remove('revisionSuffix') }
    foreach ($ct in @(@(Get-SICtMember $tpl @('containers')) + @(Get-SICtMember $tpl @('initContainers')))) {
        if (-not ($ct -is [System.Collections.IDictionary])) { continue }
        if ($ct.Contains('imageType') -and ([string]$ct['imageType'] -in '', 'ContainerImage')) { $ct.Remove('imageType') }
        if ($ct['resources'] -is [System.Collections.IDictionary] -and $ct['resources'].Contains('ephemeralStorage')) { $ct['resources'].Remove('ephemeralStorage') }
    }
    $cfg = $p['configuration']
    if ($cfg -is [System.Collections.IDictionary] -and $cfg['ingress'] -is [System.Collections.IDictionary]) { foreach ($k in 'fqdn') { if ($cfg['ingress'].Contains($k)) { $cfg['ingress'].Remove($k) } } }
    $body = [ordered]@{ properties = [ordered]@{ configuration = $cfg; template = $tpl } }
    if ($null -ne $Tags) { $body['tags'] = $Tags }
    $body
}

function Get-SICtTags {
    # the resource's tags as an ordered hashtable (a copy)
    param($Resource)
    $t = [ordered]@{}
    $have = Get-SICtMember $Resource @('tags')
    if ($have -is [System.Collections.IDictionary]) { foreach ($k in $have.Keys) { $t[[string]$k] = Get-SICtText $have[$k] } }
    $t
}

function Invoke-SICtWrite {
    <# ONE whole-template PATCH, waited out while the resource is busy (409 / an operation in progress) -- at most WriteTries
       times, WritePauseSeconds apart. -ETag (review A-S5): sent as If-Match -- the write lands only on the resource as it was
       read; a 412 (changed meanwhile) throws 'changed since it was read (HTTP 412)' for the caller to read again. Throws with the
       resource and the HTTP status only (never a body). #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)]$Body, [scriptblock]$Sleep, [string]$ETag = '')
    $c = $script:SICustomerTrust
    for ($t = 1; ; $t++) {
        $hdr = @{}; if ($ETag) { $hdr['If-Match'] = $ETag }
        $a = Invoke-SICtCall -Rest $Rest -Method PATCH -Uri (Get-SICtUri -Path $Id -ApiVersion $c.AppApi) -Body $Body -Headers $hdr
        if ($a.Status -ge 200 -and $a.Status -lt 300) { return }
        if ($a.Status -eq 412) { throw ('writing {0} failed: changed since it was read (HTTP 412)' -f (($Id -split '/')[-1])) }
        $busy = $a.Status -eq 409 -or "$($a.Body)" -match '(?i)OperationInProgress|another operation is in progress'
        if (-not $busy -or $t -ge $c.WriteTries) { throw ('writing {0} failed: {1}' -f (($Id -split '/')[-1]), (Format-SICtFailure $a)) }
        if ($Sleep) { & $Sleep $c.WritePauseSeconds } else { Start-Sleep -Seconds $c.WritePauseSeconds }
    }
}

function Set-SICustomerTrustOnResource {
    <#
        THE LAYER ON / OFF ONE app or job (-Action Add | Remove), through the helper, ONE PATCH, READ BACK:
          read whole (Read-SICustomerTrustResource: the plain secrets' values filled) -> Update-CustomerTrustTemplate (-Route
          Env with the versionless Key Vault URL of the install's OWN vault and the engine identity; -Route Value with -Pem,
          the helper's carry-as-is when the stored value is byte-identical) -> nothing to change = no write -> PATCH ->
          read back (Test-CustomerTrustMounted, the value route by SHA-256 against -Pem; Remove: no layer left).
        -Tags: the tags to set / take off with the write (name -> value, $null = take off). -WhatIf: the plan only.
        -Before: asked right before the write; a text = nothing is written, and the text says why.
        Returns @{ Name; Kind; Route; Ok; Changed; Line; Expired; Properties (as read back, plain secrets filled) }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)]$Target, [Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Action,
          [ValidateSet('Env', 'Value')][string]$Route = 'Env', [string]$Identity = '', [string]$VaultName = '', [AllowNull()][AllowEmptyString()][string]$Pem,
          [hashtable]$Tags = @{}, [switch]$WhatIf, [scriptblock]$Sleep, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow, [scriptblock]$Before)
    $c = $script:SICustomerTrust
    $kind = if ($Target.Kind -eq 'app') { 'app' } else { 'job' }
    $unguarded = $false; $sent = $false
    $out = { param($ok, $changed, $line, $expired, $props) [pscustomobject]@{ Name = $Target.Name; Kind = $kind; Route = $Route; Ok = [bool]$ok; Changed = [bool]$changed; Line = $line; Expired = @($expired); Properties = $props; Unguarded = [bool]$unguarded } }
    try {
        for ($try = 1; ; $try++) {
        $cur = Read-SICustomerTrustResource -Rest $Rest -Id $Target.Id
        if ($cur.Missing.Count) { return (& $out $false $false ('{0} {1}: not changed -- the value of its secret(s) {2} did not come back (a write would blank them)' -f $kind, $Target.Name, ($cur.Missing -join ', ')) @() $cur.Properties) }
        $a = @{ Properties = $cur.Properties; Action = $Action; Now = $Now }
        if ($Action -eq 'Add') {
            $a['Route'] = $Route
            if ($Route -eq 'Value') { $a['Pem'] = $Pem }
            else { $a['KeyVaultSecretUrl'] = ('https://{0}.vault.azure.net/secrets/{1}' -f $VaultName, 'customer-trust-ca'); $a['Identity'] = $Identity; $a['ExpectedVaultName'] = $VaultName }
        }
        $u = Update-CustomerTrustTemplate @a
        if (@($u.NeedsSecretValues).Count) { return (& $out $false $false ('{0} {1}: not changed -- its secret(s) {2} have no value to write back' -f $kind, $Target.Name, (@($u.NeedsSecretValues) -join ', ')) @() $cur.Properties) }
        # the resource's tags with -Tags applied ($tagSet: PowerShell names ignore case -- $tags would BE the parameter -Tags)
        $tagSet = Get-SICtTags $cur.Resource; $tagsChanged = $false
        foreach ($k in @($Tags.Keys)) {
            if ($null -eq $Tags[$k]) { if ($tagSet.Contains($k)) { $tagSet.Remove($k); $tagsChanged = $true } }
            elseif ([string]$tagSet[$k] -cne [string]$Tags[$k]) { $tagSet[$k] = [string]$Tags[$k]; $tagsChanged = $true }
        }
        if (-not $u.Changed -and -not $tagsChanged) {
            $okNow = if ($Action -eq 'Add') { Test-CustomerTrustMounted -Properties $cur.Properties -Route $Route -Pem $Pem } else { $true }
            return (& $out $okNow $false ('{0} {1}: {2}' -f $kind, $Target.Name, $(if ($Action -eq 'Add') { 'carries the layer already' } else { 'carries no layer' })) $u.Expired $cur.Properties)
        }
        if ($WhatIf) {
            $id = if ($Action -eq 'Add') { 'CT-SCRIPT-WHATIF-ADD' } else { 'CT-SCRIPT-WHATIF-REMOVE' }
            return (& $out $true $false (Get-SICustomerTrustText -Id $id -Values @{ kind = $kind; name = $Target.Name }) $u.Expired $cur.Properties)
        }
        $etag = [string](Get-SICtMember $cur.Resource @('etag'))
        # re-check S5: no etag on the read = this write goes without If-Match (said once per run by the caller)
        if (-not $etag) { $unguarded = $true }
        if ($Before) { $stop = [string](& $Before); if ($stop) { return (& $out $false $false ('{0} {1}: not changed -- {2}' -f $kind, $Target.Name, $stop) @() $cur.Properties) } }
        try { Invoke-SICtWrite -Rest $Rest -Id $Target.Id -Body (New-SICustomerTrustPatchBody -Properties $u.Properties -Tags $tagSet) -Sleep $Sleep -ETag $etag }
        catch { if ($try -lt 3 -and "$($_.Exception.Message)" -match 'HTTP 412') { continue }; if ("$($_.Exception.Message)" -match 'no answer|HTTP 5\d\d') { $sent = $true }; throw }
        $sent = $true
        break
        }
        # ---- read back (the write is followed until Azure has provisioned it)
        $back = $null
        for ($i = 0; $i -lt $c.WriteTries; $i++) {
            $back = Read-SICustomerTrustResource -Rest $Rest -Id $Target.Id
            $ps = [string](Get-SICtMember $back.Resource @('properties', 'provisioningState'))
            if (-not $ps -or $ps -in 'Succeeded', 'Failed', 'Canceled') { break }
            if ($Sleep) { & $Sleep $c.WritePauseSeconds } else { Start-Sleep -Seconds $c.WritePauseSeconds }
        }
        $ps = [string](Get-SICtMember $back.Resource @('properties', 'provisioningState'))
        if ($ps -eq 'Failed') { return (& $out $false $true ('{0} {1}: Azure shows the write Failed' -f $kind, $Target.Name) $u.Expired $back.Properties) }
        $mounted = Test-CustomerTrustMounted -Properties $back.Properties -Route $Route -Pem $Pem
        $hasSecret = @(@(Get-SICtMember $back.Properties @('configuration', 'secrets')) | Where-Object { $_ -and [string]$_['name'] -ceq 'customer-trust-ca' }).Count -gt 0
        if ($Action -eq 'Add' -and -not $mounted) { return (& $out $false $true ('{0} {1}: written, but the read-back does not show the whole layer' -f $kind, $Target.Name) $u.Expired $back.Properties) }
        if ($Action -eq 'Remove' -and $hasSecret) { return (& $out $false $true ('{0} {1}: written, but the read-back still shows the secret customer-trust-ca' -f $kind, $Target.Name) $u.Expired $back.Properties) }
        & $out $true $true ('{0} {1}: {2}, read back' -f $kind, $Target.Name, $(if ($Action -eq 'Add') { 'the layer is on ({0} route{1})' -f $(if ($Route -eq 'Value') { 'value' } else { 'Key Vault reference' }), $(if ($u.Carried) { ', carried as it was' } else { '' }) } else { 'the layer is off' })) $u.Expired $back.Properties
    } catch {
        & $out $false $sent ('{0} {1}: {2} -- {3}' -f $kind, $Target.Name, $(if ($sent) { 'the change was sent but could not be confirmed' } else { 'not changed' }), (Get-SICtSafeError $_)) @() $null
    }
}

function Test-SICustomerTrustRefFailed {
    <#
        PURE. Did the Key Vault reference on this app / job fail to resolve (Invardia 2026-12-11: it must never stop the pipeline
        unnoticed)? Only for a resource that CARRIES the reference (route Env, mounted):
          * Azure shows the resource Failed (provisioningState), or an app's newest revision Failed / Unhealthy (-Revision);
          * a job's NEWEST execution started after the reference was applied (its tag si-customer-trust-applied) FAILED: when Azure
            gives the failure's words, they decide (naming the secret / Key Vault = the reference; anything else = not it);
            without them, a failure within FailedStartMaxSeconds of its start (no end time counts as no start) -- a job that ran
            longer started, whatever happened in it later.
        @{ Failed; Why }.
    #>
    param([Parameter(Mandatory)]$Resource, [string]$Kind = 'job', [object[]]$Executions = @(), $Revision = $null)
    $c = $script:SICustomerTrust
    $no = [pscustomobject]@{ Failed = $false; Why = '' }
    if ([string](Get-SICtMember $Resource @('properties', 'provisioningState')) -eq 'Failed') { return [pscustomobject]@{ Failed = $true; Why = 'Azure shows it Failed' } }
    if ($Kind -eq 'app') {
        if ($null -ne $Revision) {
            $rs = [string](Get-SICtMember $Revision @('properties', 'provisioningState')); $hs = [string](Get-SICtMember $Revision @('properties', 'healthState'))
            if ($rs -eq 'Failed' -or $hs -eq 'Unhealthy') { return [pscustomobject]@{ Failed = $true; Why = ('its newest revision is {0}' -f $(if ($rs -eq 'Failed') { 'Failed' } else { 'Unhealthy' })) } }
        }
        return $no
    }
    $applied = ConvertTo-SICtUtc (Get-SICtMember $Resource @('tags', $c.AppliedTag))
    if ($null -eq $applied) { return $no }
    $since = @($Executions | Where-Object { $_ } | ForEach-Object {
        $st = ConvertTo-SICtUtc (Get-SICtMember $_ @('properties', 'startTime'))
        if ($null -ne $st -and $st -ge $applied) {
            # the failure's own words when Azure gives them (review nit): a reason naming the secret / Key Vault decides it
            $xe = $_
            $why = (@('detailedStatus', 'statusMessage', 'message', 'reason') | ForEach-Object { [string](Get-SICtMember $xe @('properties', $_)) } | Where-Object { $_ }) -join ' '
            [pscustomobject]@{ Start = $st; End = (ConvertTo-SICtUtc (Get-SICtMember $xe @('properties', 'endTime'))); Status = [string](Get-SICtMember $xe @('properties', 'status')); Reason = $why }
        }
    } | Sort-Object Start -Descending)
    if (-not $since.Count) { return $no }
    $n = $since[0]
    if ($n.Status -ne 'Failed') { return $no }
    if ($n.Reason) {
        if ($n.Reason -match '(?i)secret|key ?vault|customer-trust') { return [pscustomobject]@{ Failed = $true; Why = ('its newest execution since the reference was applied failed: Azure names the secret / Key Vault ({0})' -f (Format-SICtTime $n.Start)) } }
        return $no
    }
    if ($null -eq $n.End -or ($n.End - $n.Start).TotalSeconds -le $c.FailedStartMaxSeconds) { return [pscustomobject]@{ Failed = $true; Why = ('its newest execution since the reference was applied failed at its start ({0})' -f (Format-SICtTime $n.Start)) } }
    $no
}

# =====================================================================================================================
#  The vault: the secret's state (ARM metadata, and the value with the updater's own identity), the marker
# =====================================================================================================================
function Read-SICustomerTrustVault {
    <#
        THE UPDATER'S READ (inside the install's network, its own identity), classified by Invardia's helper (1.0.5) and decided
        by it (Get-CustomerTrustUpdaterDecision):
          1. the vault (ARM GET): its tags (the removal marker); a vault that cannot be read = 'unreadable' (change nothing);
          2. the secret's metadata (ARM GET .../vaults/<v>/secrets/customer-trust-ca) -> Get-CustomerTrustReadState: 'absent'
             (SecretNotFound / ResourceNotFound on its own path), 'disabled' (2xx with attributes.enabled = false -- what
             -Remove leaves), 'unreadable' (anything else), or 'ok' -> 3;
          3. the value (Key Vault GET https://<v>.vault.azure.net/secrets/customer-trust-ca) -> Get-CustomerTrustReadState:
             'ok' with the value, 'disabled' (403 SecretDisabled). Review A-S3: step 2 PROVED the secret exists, so any other
             answer here is 'unreadable' (kept) -- never 'absent'.
        The helper decides: ok = carry; absent / disabled + the marker = a deliberate strip (a readable off); absent / disabled
        without it = strip + unreadable (deleted / disabled outside setup); unreadable = keep (nothing changed anywhere).
        Returns @{ Decision; ReadState; Pem; Tags; Marked }. Never throws. Never prints or returns a value but the PEM itself.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$VaultName)
    $c = $script:SICustomerTrust
    $vaultPath = Get-SICtVaultPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
    $result = { param($rs, $tags, [string]$pem)
        [pscustomobject]@{ Decision = (Get-CustomerTrustUpdaterDecision -ReadState $rs -Tags $tags -Product $c.Product); ReadState = $rs; Pem = $pem; Tags = $tags
                           Marked = [bool](Test-CustomerTrustRemovalTag -Tags $tags -Product $c.Product).Marked } }
    $v = Invoke-SICtCall -Rest $Rest -Uri (Get-SICtUri -Path $vaultPath -ApiVersion $c.KvApi)
    if ($v.Status -lt 200 -or $v.Status -ge 300 -or $null -eq $v.Json) {
        return (& $result ([pscustomobject]@{ State = 'unreadable'; Absent = $false; StatusCode = $v.Status; Code = ''; Reason = ('the install''s Key Vault could not be read ({0}) - the layer is kept unchanged' -f $(if ($v.Status) { 'HTTP ' + $v.Status } else { 'no answer' })) }) $null '')
    }
    $tags = $v.Json['tags']
    $secretPath = '{0}/secrets/customer-trust-ca' -f $vaultPath
    $m = Invoke-SICtCall -Rest $Rest -Uri (Get-SICtUri -Path $secretPath -ApiVersion $c.KvApi)
    $rsm = Get-CustomerTrustReadState -StatusCode $m.Status -Uri ($c.ArmBase + $secretPath) -Body $m.Body
    if ($rsm.State -ne 'ok') { return (& $result $rsm $tags '') }
    $uri = 'https://{0}.vault.azure.net/secrets/customer-trust-ca' -f $VaultName
    $d = Invoke-SICtCall -Rest $Rest -Uri ($uri + '?api-version=' + $c.KvDataApi) -Resource $c.KvResource
    $rsd = Get-CustomerTrustReadState -StatusCode $d.Status -Uri $uri -Body $d.Body
    # A-S3: the metadata proved the secret is there -- a data-plane 404 (or anything else) is never 'absent'
    if ($rsd.State -eq 'absent') { $rsd = [pscustomobject]@{ State = 'unreadable'; Absent = $false; StatusCode = $d.Status; Code = [string]$rsd.Code; Reason = ('Key Vault answered {0} on the secret customer-trust-ca though it is there - the layer is kept unchanged' -f $d.Status) } }
    # re-check S2: the metadata said ENABLED; a data-plane 'disabled' without the removal marker is a race or a lag -- unreadable
    # (keep), never a strip. With the marker it is -Remove's own disable (a deliberate off).
    if ($rsd.State -eq 'disabled' -and -not [bool](Test-CustomerTrustRemovalTag -Tags $tags -Product $c.Product).Marked) {
        $rsd = [pscustomobject]@{ State = 'unreadable'; Absent = $false; StatusCode = $d.Status; Code = [string]$rsd.Code; Reason = 'Key Vault says the secret customer-trust-ca is disabled though its metadata says enabled - the layer is kept unchanged' }
    }
    $pem = if ($rsd.State -eq 'ok') { [string](Get-SICtMember $d.Json @('value')) } else { '' }
    if ($rsd.State -eq 'ok' -and -not $pem) { $rsd = [pscustomobject]@{ State = 'unreadable'; Absent = $false; StatusCode = $d.Status; Code = ''; Reason = 'the secret customer-trust-ca answered without a value - the layer is kept unchanged' } }
    & $result $rsd $tags $pem
}
# =====================================================================================================================
#  THE UPDATER'S CONVERGE
# =====================================================================================================================
function Update-SICustomerTrustSeen {
    <# PURE. Review B-S4: when each warning condition was FIRST seen, kept in the record (seen: expiring / expired / notMounted /
       unusable -> ISO UTC) -- a condition that still holds keeps its first time, one that ended is dropped. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Record, $Previous = $null, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $c = $script:SICustomerTrust
    $b = $Record['block']; $nowUtc = $Now.UtcDateTime
    $holds = @{}
    if ($null -ne $b) {
        foreach ($ct in @(Get-SICtMember $b @('certs'))) {
            $na = ConvertTo-SICtUtc (Get-SICtMember $ct @('notAfter')); if ($null -eq $na) { continue }
            if ($na -le $nowUtc) { $holds['expired'] = $true } elseif (($na - $nowUtc).TotalDays -le 30) { $holds['expiring'] = $true }
        }
        if (@(Get-SICtMember $b @('notMounted') | Where-Object { $_ }).Count) { $holds['notMounted'] = $true }
        if ([string](Get-SICtMember $b @('state')) -eq 'unreadable' -or [int](0 + (Get-SICtMember $b @('invalidBlocks'))) -gt 0) { $holds['unusable'] = $true }
    }
    if (@($Record['fallback']).Count) { $holds['unusable'] = $true }
    $seen = [ordered]@{}
    foreach ($k in 'expiring', 'expired', 'notMounted', 'unusable') {
        if (-not $holds.ContainsKey($k)) { continue }
        $was = ConvertTo-SICtUtc (Get-SICtMember $Previous @('seen', $k))
        $seen[$k] = Format-SICtTime $(if ($null -ne $was -and $was -le $nowUtc) { $was } else { $nowUtc })
    }
    $Record['seen'] = $seen
    $Record
}

function Invoke-SICustomerTrustConverge {
    <#
        Every updater run (before and after the roll): the layer to what the install's vault says, read back, and the heartbeat
        block. NEVER throws. -Previous: the record the last run kept (cfg.InstallState 'TrustLayer'; its fallbacks, its first-seen
        times and whether the layer was ever set are kept).
          privacy NOT KNOWN (the environment or the job list could not be read) -> nothing touched; no resource carries the
                             layer = Record $null (the previous record stays -- review B-B2); one carries it = unreadable.
          PUBLIC install  -> the layer is never added; a layer FOUND on one is reported (a warning in the run's report) and taken
                             off only where its Key Vault reference points at ANOTHER vault than the install's own (review
                             A-S7); a readable off.
          NEVER SET       -> no resource carries the layer and no earlier record shows it was ever set: a READABLE off
                             (decision 'off') whatever the vault answers -- an install that never opted in is never
                             "unreadable", never mailed CT-MAIL-5, never red (reviews A-B2 / B-B1).
          keep            -> NOTHING written anywhere; TrustLayer state 'unreadable' with short fixed words.
          strip           -> the layer off every app and job that carries it (Remove), SI's route tags with it; deliberate =
                             a readable off; deleted / disabled outside setup = 'unreadable' (rightsRemoved false: the updater
                             holds no right to remove rights and removes none).
          carry           -> every SI app / job to its route (Get-SICustomerTrustRoute); a resource whose Key Vault reference
                             did not resolve (Test-SICustomerTrustRefFailed) is moved to the value route (its tag), said, and
                             raises si-trust-1804 (FallbackWarnDays). While the vault carries the removal marker (a -Remove in
                             progress) NOTHING is carried (review A-S4): decision 'carry-held'.
        The heartbeat's reason is short fixed words; an exception's text goes to the run's log lines only (review A-S8).
        Returns @{ Record (the wrapper kept in cfg.InstallState 'TrustLayer', or $null = keep the previous one); Block; Lines;
        Failures (plain lines for the run's report); Changed }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$VaultName = '', [hashtable]$Names = @{}, $Previous = $null, [string]$Mode = $script:SICustomerTrust.RouteMode,
          [scriptblock]$Sleep, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $c = $script:SICustomerTrust
    $lines = [System.Collections.Generic.List[string]]::new(); $fails = [System.Collections.Generic.List[string]]::new()
    $fallback = [System.Collections.Generic.List[object]]::new()
    foreach ($f in @(Get-SICtMember $Previous @('fallback'))) {
        $fn = [string](Get-SICtMember $f @('name')); $fa = ConvertTo-SICtUtc (Get-SICtMember $f @('atUtc'))
        if ($fn -and $null -ne $fa -and ($Now.UtcDateTime - $fa).TotalDays -le $c.FallbackWarnDays) { $fallback.Add([ordered]@{ name = $fn; atUtc = (Format-SICtTime $fa) }) }
    }
    # evidence that the layer was ever set at this install (review B-B2): only then is "unreadable" sent and CT-MAIL-5 mailed
    $everSet = ((Get-SICtMember $Previous @('everSet')) -eq $true) -or ((Get-SICtMember $Previous @('block', 'enabled')) -eq $true)
    $changed = $false
    $record = { param($block, [string]$decision, [bool]$private, $rightsRemoved)
        # re-check S4: a deliberate off (-Remove) and a public install's off end the evidence -- the layer is no longer set
        $ev = if ($decision -in @('strip-deliberate', 'public')) { $false } else { $everSet -or ($decision -in @('carry', 'carry-held', 'strip-outside')) -or ($decision -eq 'keep' -and (Get-SICtMember $block @('enabled')) -eq $true) }
        $r = [ordered]@{ block = $block; decision = $decision; private = $private; everSet = [bool]$ev; fallback = @($fallback.ToArray()); checkedUtc = (Format-SICtTime $Now.UtcDateTime) }
        if ($null -ne $rightsRemoved) { $r['rightsRemoved'] = [bool]$rightsRemoved }
        Update-SICustomerTrustSeen -Record $r -Previous $Previous -Now $Now }
    $unguardedSaid = $false
    $done = { param($rec)
        if ($ung.Count -and -not $unguardedSaid) { $lines.Add(('customer CA certificate: Azure gave no etag when {0} was read -- the write was unguarded this run (no If-Match)' -f ($ung -join ', '))) }
        [pscustomobject]@{ Record = $rec; Block = $(if ($null -ne $rec) { $rec['block'] } else { $null }); Lines = $lines.ToArray(); Failures = $fails.ToArray(); Changed = $changed } }
    $ung = [System.Collections.Generic.List[string]]::new()
    $off = { param([string]$decision, [bool]$private) & $record (Get-CustomerTrustHeartbeat -Pem '' -Now $Now) $decision $private $null }
    $unread = { param([string]$why, $hbRes, [string]$decision, [bool]$private) & $record (Get-CustomerTrustHeartbeat -Unreadable -Reason $why -Resources @($hbRes) -Now $Now) $decision $private $null }
    $carries = { param($r) @(@(Get-SICtMember $r.Resource @('properties', 'configuration', 'secrets')) | Where-Object { $_ -and [string]$_['name'] -ceq 'customer-trust-ca' }).Count -gt 0 }
    $asEnv = { param($list) @($list | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Properties = $_.Resource['properties']; Route = 'Env' } }) }
    $carriesAny = $false
    try {
        $res = $null
        try { $res = @(Get-SICustomerTrustResources -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names) }
        catch { $lines.Add(('customer CA certificate: not checked -- the install''s apps and jobs could not be listed ({0})' -f (Get-SICtSafeError $_))); return (& $done $null) }
        $carriesAny = [bool]@($res | Where-Object { & $carries $_ }).Count
        $priv = Test-SICustomerTrustPrivate -Rest $Rest -Resources $res
        if (-not $priv.Known) {
            $lines.Add(('customer CA certificate: not checked -- {0}' -f $priv.Why))
            if (-not $carriesAny) { return (& $done $null) }
            return (& $done (& $unread 'whether the install is private could not be read - the layer is kept unchanged' (& $asEnv $res) 'unknown' $false))
        }
        if (-not $priv.Private) {
            # A-S7: never added on a public install; a layer found is reported, and taken off only when it points at ANOTHER vault
            $own = Get-SICustomerTrustVaultName -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Resources $res -VaultName $VaultName -UpdaterName $(if ($Names['updater']) { $Names['updater'] } else { 'caj-si-updater' })
            $found = [System.Collections.Generic.List[string]]::new()
            foreach ($r in @($res | Where-Object { & $carries $_ })) {
                $found.Add($r.Name)
                $sec = @(@(Get-SICtMember $r.Resource @('properties', 'configuration', 'secrets')) | Where-Object { $_ -and [string]$_['name'] -ceq 'customer-trust-ca' })[0]
                $kvu = [string](Get-SICtMember $sec @('keyVaultUrl'))
                $foreign = $kvu -and ($kvu -cnotmatch ('^https://{0}\.vault\.azure\.net/' -f [regex]::Escape([string]$own)) -or -not $own)
                if ($foreign) {
                    $x = Set-SICustomerTrustOnResource -Rest $Rest -Target $r -Action Remove -Tags @{ $c.RouteTag = $null; $c.AppliedTag = $null } -Sleep $Sleep -Now $Now; if ($x.Unguarded) { $ung.Add($r.Name) }
                    $msg = ('a customer CA layer on {0} {1} of this PUBLIC install pointed at another Key Vault -- taken off: {2}' -f $r.Kind, $r.Name, $x.Line)
                    if ($x.Changed) { $changed = $true }
                } else { $msg = ('a customer CA layer was found on {0} {1} of this PUBLIC install (the layer is for private installs only) -- reported, not changed' -f $r.Kind, $r.Name) }
                $lines.Add('customer CA certificate: ' + $msg); $fails.Add('customer CA certificate: ' + $msg)
            }
            $rec = & $off 'public' $false
            if ($found.Count) { $rec['publicLayer'] = @($found.ToArray()) }
            return (& $done $rec)
        }
        if (-not $VaultName) { $VaultName = Get-SICustomerTrustVaultName -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Resources $res -UpdaterName $(if ($Names['updater']) { $Names['updater'] } else { 'caj-si-updater' }) }
        if (-not $VaultName) {
            if (-not $carriesAny -and -not $everSet) { return (& $done (& $off 'off' $true)) }
            $lines.Add('customer CA certificate: the install''s Key Vault is not known to this run - the layer is kept unchanged')
            return (& $done (& $unread 'the install''s Key Vault is not known - the layer is kept unchanged' (& $asEnv $res) 'keep' $true))
        }
        $read = Read-SICustomerTrustVault -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
        $d = $read.Decision
        switch ([string]$d.Action) {
            'keep' {
                # A-B2: an install that never opted in is a readable off, never "unreadable"
                if (-not $carriesAny -and -not $everSet) { return (& $done (& $off 'off' $true)) }
                $lines.Add(('customer CA certificate: {0}' -f $d.Reason))
                return (& $done (& $unread ([string]$d.Reason) (& $asEnv $res) 'keep' $true))
            }
            'strip' {
                if (-not $d.Deliberate -and -not $carriesAny -and -not $everSet) { return (& $done (& $off 'off' $true)) }
                foreach ($r in @($res | Where-Object { & $carries $_ })) {
                    $x = Set-SICustomerTrustOnResource -Rest $Rest -Target $r -Action Remove -Tags @{ $c.RouteTag = $null; $c.AppliedTag = $null } -Sleep $Sleep -Now $Now; if ($x.Unguarded) { $ung.Add($r.Name) }
                    $lines.Add('customer CA certificate: ' + $x.Line); if ($x.Changed) { $changed = $true }
                    if (-not $x.Ok) { $fails.Add('customer CA certificate: ' + $x.Line) }
                }
                if ($d.Deliberate) {
                    $lines.Add(('customer CA certificate: off -- {0}' -f $d.Reason))
                    return (& $done (& $off 'strip-deliberate' $true))
                }
                $why = ('{0} - the layer was taken off what still carried it; no right was removed' -f [string]$d.Reason)
                $lines.Add('customer CA certificate: ' + $why)
                $rec = & $unread ([string]$d.Reason) @() 'strip-outside' $true
                $rec['rightsRemoved'] = $false
                return (& $done $rec)
            }
            'carry' {
                $pem = [string]$read.Pem
                if ($read.Marked) {
                    # A-S4: a -Remove is in progress (the marker is set first): nothing is carried while it is there
                    $lines.Add('customer CA certificate: the vault carries the removal marker -- nothing is carried until -Remove finishes or a new setup clears it')
                    $held = [System.Collections.Generic.List[object]]::new()
                    foreach ($r in $res) {
                        $rt = Get-SICustomerTrustRoute -Name $r.Name -Resource $r.Resource -Names $Names -Mode $Mode
                        $props = $r.Resource['properties']
                        if ($rt.Route -eq 'Value' -and (& $carries $r)) { try { $props = (Read-SICustomerTrustResource -Rest $Rest -Id $r.Id).Properties } catch { } }
                        $held.Add([pscustomobject]@{ Name = $r.Name; Properties = $props; Route = $rt.Route })
                    }
                    return (& $done (& $record (Get-CustomerTrustHeartbeat -Pem $pem -Resources $held.ToArray() -Now $Now) 'carry-held' $true $null))
                }
                if ($d.Reason) { $lines.Add('customer CA certificate: ' + $d.Reason) }
                $hbRes = [System.Collections.Generic.List[object]]::new()
                $expiredSaid = $false
                # framework CUSTOMER-TRUST-LAYER-1 point 16 "never a carry onto a disabled secret": -Remove may disable the secret
                # after this run read it, and a job with a reference to a disabled secret cannot start. So the secret is looked at
                # once more right before every write; not enabled = nothing more is written, the next run reads the vault anew
                $ctHalt = @{ Why = ''; Unread = $false }
                # (its path is made here: inside the write -VaultName is that function's own parameter)
                $ctSecretPath = (Get-SICtVaultPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName) + '/secrets/customer-trust-ca'
                $ctStillOn = {
                    $sm = Invoke-SICtCall -Rest $Rest -Uri (Get-SICtUri -Path $ctSecretPath -ApiVersion $script:SICustomerTrust.KvApi)
                    $sr = Get-CustomerTrustReadState -StatusCode $sm.Status -Uri ($script:SICustomerTrust.ArmBase + $ctSecretPath) -Body $sm.Body
                    if ($sr.State -ne 'ok') {
                        $ctHalt.Unread = $sr.State -notin 'disabled', 'absent'
                        $ctHalt.Why = $(if ($ctHalt.Unread) { 'the secret customer-trust-ca could not be read again' } else { 'the secret customer-trust-ca was switched off while this run went on' })
                    }
                    $ctHalt.Why
                }
                # switched off = a person's own step: the record before stays, the next run decides. Not read = not known: it is a
                # failure of this run and reported as 'unreadable', with the apps and jobs written so far as they are now (3.1.121)
                $ctStop = {
                    $msg = 'customer CA certificate: {0} -- nothing more is put on; the next run reads the vault anew' -f $ctHalt.Why
                    $lines.Add($msg)
                    if (-not $ctHalt.Unread) { return (& $done $null) }
                    $fails.Add($msg)
                    $written = @($hbRes | ForEach-Object { $_.Name })
                    & $done (& $unread ($ctHalt.Why + ' - the layer is kept unchanged') (@($hbRes) + @(& $asEnv @($res | Where-Object { $written -notcontains $_.Name }))) 'keep' $true)
                }
                foreach ($r in $res) {
                    $rt = Get-SICustomerTrustRoute -Name $r.Name -Resource $r.Resource -Names $Names -Mode $Mode
                    # a Key Vault reference that did not resolve: to the value route, said, si-trust-1804 (never the pipeline stopped unnoticed)
                    if ($rt.Route -eq 'Env' -and (& $carries $r) -and (Test-CustomerTrustMounted -Properties $r.Resource['properties'] -Route Env)) {
                        $ex = @(); $rev = $null
                        try {
                            if ($r.Kind -eq 'job') { $ex = @(Get-SICtArmList -Rest $Rest -Path ($r.Id + '/executions')) }
                            else { $ln = [string](Get-SICtMember $r.Resource @('properties', 'latestRevisionName')); if ($ln) { $rev = Invoke-SICtArm -Rest $Rest -Path ('{0}/revisions/{1}' -f $r.Id, $ln) -AllowNotFound } }
                        } catch { $ex = @(); $rev = $null }
                        $rf = Test-SICustomerTrustRefFailed -Resource $r.Resource -Kind $r.Kind -Executions $ex -Revision $rev
                        if ($rf.Failed) {
                            $x = Set-SICustomerTrustOnResource -Rest $Rest -Target $r -Action Add -Route Value -Pem $pem -Tags @{ $c.RouteTag = 'value'; $c.AppliedTag = $null } -Sleep $Sleep -Now $Now -Before $ctStillOn; if ($x.Unguarded) { $ung.Add($r.Name) }
                            if ($ctHalt.Why) { return (& $ctStop) }
                            $msg = ('the Key Vault reference on {0} {1} did not resolve ({2}) -- moved to the value route: {3} [{4}]' -f $r.Kind, $r.Name, $rf.Why, $x.Line, $c.Warn.Unusable)
                            $lines.Add('customer CA certificate: ' + $msg); $fails.Add('customer CA certificate: ' + $msg)
                            if ($x.Changed) { $changed = $true }
                            if (-not @($fallback | Where-Object { $_['name'] -eq $r.Name }).Count) { $fallback.Add([ordered]@{ name = $r.Name; atUtc = (Format-SICtTime $Now.UtcDateTime) }) }
                            $hbRes.Add([pscustomobject]@{ Name = $r.Name; Properties = $x.Properties; Route = 'Value' })
                            continue
                        }
                    }
                    $had = Get-SICtText (Get-SICtMember $r.Resource @('tags', $c.AppliedTag))
                    $tg = if ($rt.Route -eq 'Env') { @{ $c.AppliedTag = $(if ($had) { $had } else { Format-SICtTime $Now.UtcDateTime }) } } else { @{ $c.AppliedTag = $null } }
                    $x = Set-SICustomerTrustOnResource -Rest $Rest -Target $r -Action Add -Route $rt.Route -Identity $rt.Identity -VaultName $VaultName -Pem $pem -Tags $tg -Sleep $Sleep -Now $Now -Before $ctStillOn; if ($x.Unguarded) { $ung.Add($r.Name) }
                    if ($ctHalt.Why) { return (& $ctStop) }
                    if ($x.Changed -or -not $x.Ok) { $lines.Add('customer CA certificate: ' + $x.Line) }
                    if ($x.Changed) { $changed = $true }
                    if (-not $x.Ok) { $fails.Add('customer CA certificate: ' + $x.Line) }
                    if (@($x.Expired).Count -and -not $expiredSaid) { $expiredSaid = $true; $lines.Add('customer CA certificate: an expired certificate is carried as it is (the update is never blocked; the expiry warning stays)') }
                    $hbRes.Add([pscustomobject]@{ Name = $r.Name; Properties = $(if ($null -ne $x.Properties) { $x.Properties } else { $r.Resource['properties'] }); Route = $rt.Route })
                }
                $block = Get-CustomerTrustHeartbeat -Pem $pem -Resources $hbRes.ToArray() -Now $Now
                if (-not $changed -and -not $fails.Count) { $lines.Add(('customer CA certificate: on, {0} certificate(s), on every app and job (read back)' -f @($block['certs']).Count)) }
                # the vault bundle's SHA-256 (never the PEM): the support query job's compare accepts only this value (#1637 / #1639)
                $rec = & $record $block 'carry' $true $null
                $rec['bundleSha256'] = Get-CustomerTrustValueHash -Value $pem
                return (& $done $rec)
            }
            default { throw ('an unknown decision ''{0}''' -f $d.Action) }
        }
    } catch {
        # A-S8: the exception's text goes to the run's log only; the heartbeat gets short fixed words
        $lines.Add(('customer CA certificate: the check could not run ({0}) - the layer is kept unchanged' -f (Get-SICtSafeError $_)))
        if (-not $carriesAny -and -not $everSet) { return (& $done $null) }
        try { return (& $done (& $unread 'the check could not run - the layer is kept unchanged' @() 'keep' $true)) }
        catch { return [pscustomobject]@{ Record = $null; Block = $null; Lines = $lines.ToArray(); Failures = $fails.ToArray(); Changed = $changed } }
    }
}
# =====================================================================================================================
#  The customer's mails (the alert customer-ca-cert, ALERT-MAIL-1) -- the shared texts CT-MAIL-1..5, ONE per condition
# =====================================================================================================================
function Get-SICustomerTrustSupportQueryState {
    <#
        The support query job's accept rule (#1637 / #1639, review A-B1), read STRAIGHT FROM AZURE -- never from cfg.InstallState
        (the engine can write it): the install is private, the vault's decision is carry, no removal marker is set and the
        vault bundle is read. Returns { private; decision; bundleSha256 } for Get-SISupportQueryTrustLayerState (which checks
        it again). decision: 'carry' (with the SHA-256) | 'carry-held' (the removal marker: a -Remove in progress) | 'keep' (the
        vault could not be read -- a 429, a 5xx) | 'unknown' (privacy, the job list or the vault name not known; any error) |
        'public' | 'strip' -- the first three and 'unknown' KEEP the layer on the job as it is. The PEM never leaves: only its
        SHA-256. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$VaultName = '', [hashtable]$Names = @{})
    $no = [ordered]@{ private = $false; decision = 'unknown'; bundleSha256 = '' }
    try {
        $res = @(Get-SICustomerTrustResources -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names)
        $priv = Test-SICustomerTrustPrivate -Rest $Rest -Resources $res
        if (-not $priv.Known) { return $no }
        if (-not $priv.Private) { return [ordered]@{ private = $false; decision = 'public'; bundleSha256 = '' } }
        if (-not $VaultName) { $VaultName = Get-SICustomerTrustVaultName -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Resources $res -UpdaterName $(if ($Names['updater']) { $Names['updater'] } else { 'caj-si-updater' }) }
        if (-not $VaultName) { return $no }
        $read = Read-SICustomerTrustVault -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
        $act = [string]$read.Decision.Action
        if ($act -ceq 'carry' -and $read.Marked) { return [ordered]@{ private = $true; decision = 'carry-held'; bundleSha256 = '' } }
        if ($act -ceq 'carry' -and -not [string]$read.Pem) { return [ordered]@{ private = $true; decision = 'unknown'; bundleSha256 = '' } }
        if ($act -cne 'carry') { return [ordered]@{ private = $true; decision = $(if ($act -in 'keep', 'strip') { $act } else { 'unknown' }); bundleSha256 = '' } }
        [ordered]@{ private = $true; decision = 'carry'; bundleSha256 = (Get-CustomerTrustValueHash -Value ([string]$read.Pem)) }
    } catch { $no }
}
function Get-SICustomerTrustNotices {
    <#
        PURE. The mails due now from the converge's record (-Record) and the mails already sent (-Sent: key -> sentUtc,
        cfg.InstallState 'TrustLayerMail'): each condition is mailed ONCE (its key), and a key whose condition no longer holds is
        dropped (so it is mailed again if it comes back):
          CT-MAIL-3  a certificate expired                     key expired:<thumbprint>
          CT-MAIL-4  a certificate within 30 / 14 / 7 days     key expiring:<days>:<thumbprint>  (the tightest stage only)
          CT-MAIL-1  set but not on every app and job          key notmounted:<names>
          CT-MAIL-2  invalid blocks in the stored file         key invalid:<n>
          CT-MAIL-5  the secret cannot be read                 key unreadable
        Returns @{ Notices = @(@{ Key; Subject; Lines; Kind = 'notice' }); Keep (the keys whose condition holds, with their
        sentUtc when already sent) }.
    #>
    param($Record, [hashtable]$Sent = @{}, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $holds = [ordered]@{}
    $b = Get-SICtMember $Record @('block')
    $add = { param($key, $id, $vals) $holds[$key] = @{ Id = $id; Values = $vals } }
    if ($null -ne $b) {
        # review B-B2: CT-MAIL-5 only with evidence that the layer was ever set at this install
        if ([string](Get-SICtMember $b @('state')) -eq 'unreadable') { if ((Get-SICtMember $Record @('everSet')) -eq $true) { & $add 'unreadable' 'CT-MAIL-5' @{} } }
        elseif ((Get-SICtMember $b @('enabled')) -eq $true) {
            foreach ($ct in @(Get-SICtMember $b @('certs'))) {
                if ($null -eq $ct) { continue }
                $na = ConvertTo-SICtUtc (Get-SICtMember $ct @('notAfter')); if ($null -eq $na) { continue }
                $tp = [string](Get-SICtMember $ct @('thumbprint')); $subj = [string](Get-SICtMember $ct @('subject'))
                $date = $na.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                $left = ($na - $Now.UtcDateTime).TotalDays
                if ($left -le 0) { & $add ('expired:' + $tp) 'CT-MAIL-3' @{ subject = $subj; date = $date }; continue }
                $stage = @(7, 14, 30 | Where-Object { $left -le $_ })[0]
                if ($stage) { & $add ('expiring:{0}:{1}' -f $stage, $tp) 'CT-MAIL-4' @{ subject = $subj; date = $date; days = $stage } }
            }
            $nm = @(Get-SICtMember $b @('notMounted') | Where-Object { $_ })
            if ($nm.Count) { & $add ('notmounted:' + (($nm | Sort-Object) -join ',')) 'CT-MAIL-1' @{ names = (($nm | Sort-Object) -join ', ') } }
            $ib = [int](0 + (Get-SICtMember $b @('invalidBlocks')))
            if ($ib -gt 0) { & $add ('invalid:' + $ib) 'CT-MAIL-2' @{ n = $ib } }
        }
    }
    $notices = [System.Collections.Generic.List[object]]::new()
    $keep = @{}
    foreach ($k in $holds.Keys) {
        if ($Sent.ContainsKey($k) -and $Sent[$k]) { $keep[$k] = [string]$Sent[$k]; continue }
        $h = $holds[$k]
        $id = [string]$h.Id
        $l = [System.Collections.Generic.List[string]]::new()
        $l.Add((Get-SICustomerTrustText -Id ($id + '.problem') -Values $h.Values))
        if ($id -ne 'CT-MAIL-5') { $l.Add((Get-SICustomerTrustText -Id ($id + '.todo') -Values $h.Values)) }
        $notices.Add([pscustomobject]@{ Key = $k; Subject = (Get-SICustomerTrustText -Id ($id + '.title') -Values $h.Values); Lines = $l.ToArray(); Kind = 'notice'; Type = 'customer-ca-cert' })
    }
    [pscustomobject]@{ Notices = $notices.ToArray(); Keep = $keep }
}

# =====================================================================================================================
#  THE SETUP (Set-SICustomerTrustCa.ps1) -- ARM only
# =====================================================================================================================
function Invoke-SICustomerTrustSetup {
    <#
        THE CMDLET'S CORE. ARM ONLY (Invardia 2026-12-11: the Support app's setup level is control plane; it never grants itself
        a data-plane right). -Pem: the file's text (Add) -- checked by the helper FIRST (Test-CustomerTrustPem, never
        -AllowExpired); only its NORMALISED bundle is written. -Remove: the layer off. -WhatIf: the plan only, nothing written.
          ADD     1. the file checked; 2. the install's apps and jobs, PRIVATE only; 3. the secret written (ARM PUT, enabled) and
                  read back (ARM GET, metadata: enabled, a new version -- the value is never read back); 4. the removal
                  marker cleared (the vault's whole tags object), read back; 5. every app and job to its route, read back.
          REMOVE  1. every app and job that carries the layer: off, read back (one still carrying it = NOT DONE, nothing more);
                  2. the secret DISABLED (ARM PATCH attributes.enabled = false), read back; 3. THEN the removal marker set on
                  the vault, read back (CUSTOMER-TRUST-LAYER-1; a marker that fails after the disable = a WARNING and NOT
                  DONE: the updater reads the secret as disabled outside setup and carries nothing); 4. the apps and jobs
                  listed again, anything carrying the layer taken off. No right is granted or removed: no SI identity holds
                  a right only for the layer.
        -Out { param($Line) }. Returns @{ ExitCode (0 done / preview, 1 not done / refused); Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowNull()][AllowEmptyString()][string]$Pem, [switch]$Remove, [switch]$WhatIf, [string]$VaultName = '', [hashtable]$Names = @{},
          [string]$Mode = $script:SICustomerTrust.RouteMode, [scriptblock]$Out, [scriptblock]$Sleep, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    $c = $script:SICustomerTrust
    $lines = [System.Collections.Generic.List[string]]::new()
    $say = { param($l) $lines.Add([string]$l); if ($Out) { & $Out ([string]$l) } }
    $ung = [System.Collections.Generic.List[string]]::new()
    $end = { param([int]$code) [pscustomobject]@{ ExitCode = $code; Lines = $lines.ToArray() } }
    # -Remove that stops: what stands now and the exact command to run again. $clean: the apps and jobs without the certificate.
    $clean = [System.Collections.Generic.List[string]]::new()
    $cmdFor = { param([string]$what) '.\Set-SICustomerTrustCa.ps1 {0} -ResourceGroupName ''{1}'' -SubscriptionId ''{2}''{3}' -f $what, $ResourceGroup, $SubscriptionId, $(if ($VaultName) { " -VaultName '$VaultName'" } else { '' }) }
    $sayHowToGoOn = {
        if (-not $Remove) { return }
        if ($WhatIf) { & $say ('Then run this command again: {0} -WhatIf' -f (& $cmdFor '-Remove')); return }
        if ($clean.Count) { & $say ('Now without your company''s CA certificate: {0}. Their connections through a firewall that inspects TLS can fail until the certificate is back or the firewall no longer inspects them.' -f ($clean -join ', ')) }
        & $say ('To finish the removal, run this command again: {0}' -f (& $cmdFor '-Remove'))
        if ($clean.Count) { & $say ('To put the certificate back instead: {0}' -f (& $cmdFor "-Path '<your CA file.pem>'")) }
    }
    & $say ((Get-SICustomerTrustText -Id 'CT-SCRIPT-BANNER') + $(if ($Remove) { ' -- REMOVE' } else { '' }) + $(if ($WhatIf) { ' -- PREVIEW' } else { '' }))
    $check = $null
    if (-not $Remove) {
        $check = Test-CustomerTrustPem -Pem ([string]$Pem) -Now $Now
        if (-not $check.Ok) {
            foreach ($e in @($check.Errors)) { & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-REFUSED' -Values @{ reason = $e }) }
            & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-REFUSED-END')
            return (& $end 1)
        }
    }
    try { $res = @(Get-SICustomerTrustResources -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names) }
    catch { & $say ('NOT DONE: the install''s apps and jobs could not be read ({0}). Nothing was written.' -f (Get-SICtSafeError $_)); & $sayHowToGoOn; & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
    if (-not $res.Count) { & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-NOTARGET'); & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
    if (-not $Remove) {
        $priv = Test-SICustomerTrustPrivate -Rest $Rest -Resources $res
        if (-not $priv.Private) {
            & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-REFUSED' -Values @{ reason = $(if ($priv.Known) { $priv.Why } else { 'whether this install is private could not be told: ' + $priv.Why }) })
            & $say 'Nothing was written.'
            return (& $end 1)
        }
    }
    $VaultName = Get-SICustomerTrustVaultName -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Resources $res -VaultName $VaultName -UpdaterName $(if ($Names['updater']) { $Names['updater'] } else { 'caj-si-updater' })
    if (-not $VaultName) { & $say 'NOT DONE: the install''s Key Vault could not be told (give -VaultName). Nothing was written.'; if ($Remove) { & $say ('Run this command again: {0} -VaultName ''<the install''s Key Vault>''{1}' -f (& $cmdFor '-Remove'), $(if ($WhatIf) { ' -WhatIf' } else { '' })) }; & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
    $vaultPath = Get-SICtVaultPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName $VaultName
    $secretPath = $vaultPath + '/secrets/customer-trust-ca'
    try { $vault = Invoke-SICtArm -Rest $Rest -Path $vaultPath -ApiVersion $c.KvApi -What 'reading the install''s Key Vault' }
    catch { & $say ('NOT DONE: {0}. Nothing was written.' -f (Get-SICtSafeError $_)); & $sayHowToGoOn; & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
    if ($null -eq $vault) { & $say ('NOT DONE: the Key Vault {0} was not found in the install''s resource group. Nothing was written.' -f $VaultName); & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
    $carries = { param($r) @(@(Get-SICtMember $r.Resource @('properties', 'configuration', 'secrets')) | Where-Object { $_ -and [string]$_['name'] -ceq 'customer-trust-ca' }).Count -gt 0 }

    if ($Remove) {
        $stripAll = { param($list)
            $left = [System.Collections.Generic.List[string]]::new()
            foreach ($r in @($list | Where-Object { & $carries $_ })) {
                $x = Set-SICustomerTrustOnResource -Rest $Rest -Target $r -Action Remove -Tags @{ $c.RouteTag = $null; $c.AppliedTag = $null } -Sleep $Sleep -Now $Now; if ($x.Unguarded) { if (-not $ung.Count) { & $say ('{0} {1}: Azure gave no etag when it was read -- the write was unguarded this run (no If-Match)' -f $x.Kind, $x.Name) }; $ung.Add($r.Name) }
                & $say $x.Line
                if ($x.Ok) { if (-not $clean.Contains($r.Name)) { $clean.Add($r.Name) } }
                else { $left.Add($r.Name); $null = $clean.Remove($r.Name) }
            }
            , $left.ToArray() }
        if ($WhatIf) {
            foreach ($r in @($res | Where-Object { & $carries $_ })) { & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-WHATIF-REMOVE' -Values @{ kind = $(if ($r.Kind -eq 'app') { 'app' } else { 'job' }); name = $r.Name }) }
            & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-WHATIF-DELETE')
            & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-PREVIEW'); & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-PREVIEW')
            return (& $end 0)
        }
        # framework CUSTOMER-TRUST-LAYER-1: the secret is DISABLED and read back FIRST, THEN the removal marker is written and
        # read back -- a run that stops half-way never leaves the marker on a vault whose secret is still enabled. A disabled
        # secret without the marker is read by the updater as "disabled outside setup": nothing is carried.
        # ---- 1. off every app and job that carries it, read back (one still carrying it = NOT DONE, the secret kept, no marker)
        foreach ($r in @($res | Where-Object { -not (& $carries $_) })) { $clean.Add($r.Name) }
        $left = & $stripAll $res
        if (@($left).Count) {
            & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-KEPT')
            & $say ('Not confirmed off: {0}.' -f (@($left) -join ', '))
            & $sayHowToGoOn
            & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE')
            return (& $end 1)
        }
        # ---- 2. the secret DISABLED by ARM (never deleted, never purged), read back; an absent one is already gone
        try {
            $m = Invoke-SICtArm -Rest $Rest -Path $secretPath -ApiVersion $c.KvApi -AllowNotFound -What 'reading the secret customer-trust-ca'
            if ($null -eq $m) { & $say 'the secret customer-trust-ca is not there (nothing to disable)' }
            else {
                $null = Invoke-SICtArm -Rest $Rest -Method PATCH -Path $secretPath -ApiVersion $c.KvApi -Body ([ordered]@{ properties = [ordered]@{ attributes = [ordered]@{ enabled = $false } } }) -What 'disabling the secret customer-trust-ca'
                $mb = Invoke-SICtArm -Rest $Rest -Path $secretPath -ApiVersion $c.KvApi -What 'reading the secret customer-trust-ca back'
                if ((Get-SICtMember $mb @('properties', 'attributes', 'enabled')) -ne $false) { throw 'the read-back does not show it disabled' }
                & $say 'the secret customer-trust-ca is disabled, read back'
            }
        } catch { & $say ('NOT DONE: the secret customer-trust-ca could not be confirmed as disabled ({0}). This run wrote no removal marker.' -f (Get-SICtSafeError $_)); & $sayHowToGoOn; & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
        # ---- 3. THEN the removal marker: the vault's whole tags object, read just before the write (taking the layer off can
        #      take minutes -- a tag written meanwhile is kept), read back
        $markerSet = $false
        try {
            $vn = Invoke-SICtArm -Rest $Rest -Path $vaultPath -ApiVersion $c.KvApi -What 'reading the Key Vault'
            $mk = Update-CustomerTrustRemovalTag -Tags $vn['tags'] -Product $c.Product -Action Mark -Now $Now
            $null = Invoke-SICtArm -Rest $Rest -Method PATCH -Path $vaultPath -ApiVersion $c.KvApi -Body ([ordered]@{ tags = $mk.Tags }) -What 'setting the removal marker on the Key Vault'
            $vb = Invoke-SICtArm -Rest $Rest -Path $vaultPath -ApiVersion $c.KvApi -What 'reading the Key Vault back'
            if (-not (Test-CustomerTrustRemovalTag -Tags $vb['tags'] -Product $c.Product).Marked) { throw 'the read-back does not show the removal marker' }
            & $say ('Key Vault {0}: the removal marker {1} = {2} set, read back' -f $VaultName, $mk.Name, $mk.Value)
            $markerSet = $true
        } catch {
            & $say ('WARNING: the removal marker on the Key Vault {0} could not be confirmed ({1}); it may be set or not. The secret customer-trust-ca is disabled, so SecurityInsight does not put the certificate back.' -f $VaultName, (Get-SICtSafeError $_))
        }
        # ---- 4. listed AGAIN, and anything that carries the layer now (written while this ran) taken off, read back
        try { $again = @(Get-SICustomerTrustResources -Rest $Rest -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Names $Names) }
        catch { & $say ('NOT DONE: the secret is disabled, but the install''s apps and jobs could not be listed again ({0}), so it is not known whether one got the certificate back meanwhile.' -f (Get-SICtSafeError $_)); & $sayHowToGoOn; & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
        $left2 = & $stripAll $again
        if (@($left2).Count) { & $say ('NOT DONE: not confirmed off after the secret was disabled: {0}. Such an app or job can fail at its next start.' -f (@($left2) -join ', ')); & $sayHowToGoOn; & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
        if (-not $markerSet) { & $sayHowToGoOn; & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
        & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-REMOVE')
        return (& $end 0)
    }
    # ---- ADD
    $normal = [string]$check.NormalizedPem
    $n = @($check.Certs).Count
    if ($WhatIf) {
        & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-WHATIF-WRITE' -Values @{ n = $n })
        foreach ($r in $res) { & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-WHATIF-ADD' -Values @{ kind = $(if ($r.Kind -eq 'app') { 'app' } else { 'job' }); name = $r.Name }) }
        & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-PREVIEW'); & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-PREVIEW')
        return (& $end 0)
    }
    # ---- the secret (ARM PUT), read back by metadata
    try {
        $before = Invoke-SICtArm -Rest $Rest -Path $secretPath -ApiVersion $c.KvApi -AllowNotFound -What 'reading the secret customer-trust-ca'
        $beforeVer = [string](Get-SICtMember $before @('properties', 'secretUriWithVersion'))
        $put = Invoke-SICtCall -Rest $Rest -Method PUT -Uri (Get-SICtUri -Path $secretPath -ApiVersion $c.KvApi) -Body ([ordered]@{ properties = [ordered]@{ value = $normal; contentType = 'application/x-pem-file'; attributes = [ordered]@{ enabled = $true } } })
        if ($put.Status -lt 200 -or $put.Status -ge 300) {
            if ("$($put.Body)" -match 'ObjectIsDeletedButRecoverable') { & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RECOVER' -Values @{ vault = $VaultName }); & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
            throw ('writing the secret customer-trust-ca failed: {0}' -f (Format-SICtFailure $put))
        }
        $after = Invoke-SICtArm -Rest $Rest -Path $secretPath -ApiVersion $c.KvApi -What 'reading the secret customer-trust-ca back'
        if ((Get-SICtMember $after @('properties', 'attributes', 'enabled')) -eq $false) { throw 'the read-back shows the secret disabled' }
        $afterVer = [string](Get-SICtMember $after @('properties', 'secretUriWithVersion'))
        if (-not $afterVer -or $afterVer -eq $beforeVer) { throw 'the read-back shows no new version of the secret' }
        & $say ('the secret customer-trust-ca: {0} certificate(s) written, read back (enabled, new version)' -f $n)
    } catch { & $say ('NOT DONE: {0}' -f (Get-SICtSafeError $_)); & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
    # ---- the removal marker cleared (a new setup), read back
    try {
        $cl = Update-CustomerTrustRemovalTag -Tags $vault['tags'] -Product $c.Product -Action Clear
        if ($cl.Changed) {
            $null = Invoke-SICtArm -Rest $Rest -Method PATCH -Path $vaultPath -ApiVersion $c.KvApi -Body ([ordered]@{ tags = $cl.Tags }) -What 'clearing the removal marker on the Key Vault'
            $vb = Invoke-SICtArm -Rest $Rest -Path $vaultPath -ApiVersion $c.KvApi -What 'reading the Key Vault back'
            if ((Test-CustomerTrustRemovalTag -Tags $vb['tags'] -Product $c.Product).Marked) { throw 'the read-back still shows the removal marker' }
            & $say ('Key Vault {0}: the removal marker {1} cleared, read back' -f $VaultName, $cl.Name)
        }
    } catch { & $say ('NOT DONE: the removal marker was not cleared ({0}); the secret is written. Run the same command again.' -f (Get-SICtSafeError $_)); & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTDONE'); return (& $end 1) }
    # ---- every app and job to its route, read back
    $on = 0; $notOn = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $res) {
        $rt = Get-SICustomerTrustRoute -Name $r.Name -Resource $r.Resource -Names $Names -Mode $Mode
        $tg = if ($rt.Route -eq 'Env') { @{ $c.AppliedTag = (Format-SICtTime $Now.UtcDateTime) } } else { @{ $c.AppliedTag = $null } }
        $x = Set-SICustomerTrustOnResource -Rest $Rest -Target $r -Action Add -Route $rt.Route -Identity $rt.Identity -VaultName $VaultName -Pem $normal -Tags $tg -Sleep $Sleep -Now $Now; if ($x.Unguarded) { if (-not $ung.Count) { & $say ('{0} {1}: Azure gave no etag when it was read -- the write was unguarded this run (no If-Match)' -f $x.Kind, $x.Name) }; $ung.Add($r.Name) }
        & $say $x.Line
        if ($x.Ok) { $on++ } else { $notOn.Add($r.Name) }
    }
    # point 8: with the layer on EVERY app and job, the hosts the firewall must NOT decrypt (CT-NET-INTRO + the no-decrypt
    # list); the registry is the one the install's own images come from
    $noDecrypt = {
        if ($on -le 0) { return }
        $reg = ''
        foreach ($r in $res) {
            foreach ($ct in @(Get-SICtMember $r.Resource @('properties', 'template', 'containers'))) {
                $img = [string](Get-SICtMember $ct @('image'))
                if ($img -match '^([a-z0-9]{5,50}\.azurecr\.io)/') { $reg = $Matches[1]; break }
            }
            if ($reg) { break }
        }
        & $say (Get-SICustomerTrustText -Id 'CT-NET-INTRO')
        foreach ($h in @(Get-SICustomerTrustNoDecryptList -Registry $reg)) { & $say ('  - ' + $h) }
    }
    if ($notOn.Count) {
        & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-ADD' -Values @{ n = $on })
        & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-NOTON' -Values @{ names = ($notOn -join ', ') })
        & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-GUI')
        # review L-f: a PARTIAL set-up never says the certificate "is set up" (CT-NET-INTRO) -- only a full success does
        return (& $end 1)
    }
    & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-ADD' -Values @{ n = $on })
    & $say (Get-SICustomerTrustText -Id 'CT-SCRIPT-RESULT-GUI')
    & $noDecrypt
    & $end 0
}
