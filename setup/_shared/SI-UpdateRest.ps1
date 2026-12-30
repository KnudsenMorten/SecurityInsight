#Requires -Version 5.1
<#
    SecurityInsight -- THE UPDATE TALKS TO AZURE OVER REST ONLY (#521, operator 2026-10-09: "we dont support az modules. pure
    rest or arm only", "want to not be dependent on it", "modern single connect only"; framework section 12.17: ONE connect
    path -- the product's own REST token client; no az login, no Connect-AzAccount, not even as a fallback).

    The updater job (container/updater/Start-SIUpdater.ps1) and the update script it runs (setup/Invoke-SIContainerUpdate.ps1)
    sign in ONCE with SecurityInsight's own token client (engine/_shared/SI-AzRest.ps1 + auth/SI-ManagedIdentity.ps1):

      * SI_UPDATER_AUTH = ManagedIdentity  -> the job's user-assigned identity (SI_UPDATER_CLIENT_ID = its client id);
      * SI_UPDATER_AUTH = Certificate (the default) -> the SPN SI_UPDATER_CLIENT_ID in SI_UPDATER_TENANT_ID with the PFX in
        SI_UPDATER_CERT_PFX_B64 (+ SI_UPDATER_CERT_PASSWORD). The PFX goes into the X509 store the token signer reads; the
        temporary file is removed at once;
      * none of these set (the VM sync hook): the run's own sign-in -- the config's SI_SPN_* app or managed identity, as the
        engines sign in (Resolve-SIAzRestAuth).

    EVERY CALL goes through ONE seam with the shape setup/_shared/SI-KedaConvert.ps1 introduced:
        -Rest { param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers) } -> @{ Status; Body; Headers }
    $Resource is the token audience (https://management.azure.com/, https://storage.azure.com/, https://graph.microsoft.com/,
    https://vault.azure.net/) -- or '' for a call that must carry NO bearer token (a SAS upload, a SAS log download, the
    registry's own token exchange). Every 4xx but 401 is an ANSWER for the caller (404 = not there, 409 = busy); 401 refreshes
    the token once; 429 / 5xx / no answer are retried. The seam never throws: no answer at all is Status 0.

    PowerShell 5.1-compatible (the VM sync hook); the updater container runs pwsh 7.
#>

$script:SIUpdateRestRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIUpdateRestRoot, 'engine', '_shared', 'SI-AzRest.ps1')) }
# framework ACA-WRITE-API-1: the write check, loaded whatever REST client the caller brought (review 3.1.91 L-d: never skipped)
. ([IO.Path]::Combine($script:SIUpdateRestRoot, 'engine', '_shared', 'SI-AcaWriteApi.ps1'))
. ([IO.Path]::Combine($script:SIUpdateRestRoot, 'engine', '_shared', 'SI-OutboundTrust.ps1'))   # Test-SINextPage
if (-not (Get-Command -Name Get-SIManagedIdentityToken -ErrorAction SilentlyContinue)) {
    $siUpdMi = [IO.Path]::Combine($script:SIUpdateRestRoot, 'auth', 'SI-ManagedIdentity.ps1')
    if (Test-Path -LiteralPath $siUpdMi) { . $siUpdMi }
}
$script:SIUpdateArmBase = 'https://management.azure.com'
$script:SIUpdateArmResource = 'https://management.azure.com/'

function Get-SIUpdateRestSignIn {
    <#
        PURE. Which identity the update signs in as, from the updater job's settings (-Env first, then the process
        environment): @{ Mode = ManagedIdentity | Certificate | Config; ClientId; TenantId; PfxB64; PfxPassword; Reason }.
        Config = no updater identity is configured here: the run's own sign-in (the config's SI_SPN_* app / managed identity).
        Throws on an SI_UPDATER_AUTH that is neither ManagedIdentity nor Certificate, and on a certificate sign-in without its PFX.
    #>
    param([hashtable]$Env = @{})
    $g = { param($k) $v = if ($Env -and $Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; "$v".Trim() }
    $client = & $g 'SI_UPDATER_CLIENT_ID'
    if (-not $client) { return [pscustomobject]@{ Mode = 'Config'; ClientId = ''; TenantId = ''; PfxB64 = ''; PfxPassword = ''; Reason = 'the run''s own sign-in (the config''s SI_SPN_* app or managed identity)' } }
    $auth = & $g 'SI_UPDATER_AUTH'
    if ($auth -ieq 'ManagedIdentity') { return [pscustomobject]@{ Mode = 'ManagedIdentity'; ClientId = $client; TenantId = (& $g 'SI_UPDATER_TENANT_ID'); PfxB64 = ''; PfxPassword = ''; Reason = ('the managed identity {0}' -f $client) } }
    if ($auth -and $auth -ine 'Certificate') { throw "SI_UPDATER_AUTH must be 'ManagedIdentity' or 'Certificate', not '$auth'." }
    $pfx = & $g 'SI_UPDATER_CERT_PFX_B64'
    if (-not $pfx) { throw 'SI_UPDATER_CERT_PFX_B64 is not set on the updater job (the certificate sign-in needs it; or set SI_UPDATER_AUTH = ManagedIdentity).' }
    [pscustomobject]@{ Mode = 'Certificate'; ClientId = $client; TenantId = (& $g 'SI_UPDATER_TENANT_ID'); PfxB64 = $pfx; PfxPassword = (& $g 'SI_UPDATER_CERT_PASSWORD'); Reason = ('the service principal {0} (certificate)' -f $client) }
}

function Connect-SIUpdateRest {
    <#
        THE ONE SIGN-IN of an update: records the identity in SecurityInsight's REST client (Connect-SIAzAccountRest; tokens
        are minted per call). A sign-in this process already recorded is kept (the updater signed in before it ran the
        release's update script). Returns one plain line naming the identity. No az, no PowerShell module.
    #>
    param([string]$SubscriptionId, [hashtable]$Env = @{})
    $st = Get-SIAzRestState
    if ($st.Connection -is [hashtable]) {
        if ($SubscriptionId -and -not $st.SubscriptionId) { $st.SubscriptionId = $SubscriptionId }
        return 'the sign-in this process already has'
    }
    $s = Get-SIUpdateRestSignIn -Env $Env
    switch ($s.Mode) {
        'ManagedIdentity' {
            $null = Connect-SIAzAccountRest -Identity -AccountId $s.ClientId -Tenant $s.TenantId -Subscription $SubscriptionId
        }
        'Certificate' {
            $pfxFile = Join-Path ([IO.Path]::GetTempPath()) ('si-upd-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.pfx')
            [IO.File]::WriteAllBytes($pfxFile, [Convert]::FromBase64String($s.PfxB64))
            try {
                $c = @{ ServicePrincipal = $true; ApplicationId = $s.ClientId; CertificatePath = $pfxFile; Tenant = $s.TenantId; Subscription = $SubscriptionId }
                if ($s.PfxPassword) { $c['CertificatePassword'] = (ConvertTo-SecureString -String $s.PfxPassword -AsPlainText -Force) }
                $null = Connect-SIAzAccountRest @c
            } finally { [IO.File]::Delete($pfxFile) }
        }
        default {
            if ($SubscriptionId -and -not $st.SubscriptionId) { $st.SubscriptionId = $SubscriptionId }
        }
    }
    $s.Reason
}

function Get-SIUpdateRestSubscription {
    <# The subscription of this update: SI_UPDATER_SUBSCRIPTION_ID, else the one the sign-in recorded. '' when neither. #>
    $v = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_SUBSCRIPTION_ID'))".Trim()
    if ($v) { return $v }
    try { $st = Get-SIAzRestState; if ($st.SubscriptionId) { return [string]$st.SubscriptionId } } catch { }
    ''
}

function Get-SIUpdateRestAudience {
    <# PURE. The REST client's audience for a token resource; '' = no bearer token at all (SAS / registry token exchange). #>
    param([AllowEmptyString()][string]$Resource)
    $r = "$Resource".Trim().ToLowerInvariant()
    if (-not $r) { return '' }
    if ($r -like 'https://management.*') { return 'Arm' }
    if ($r -like 'https://storage.*') { return 'Storage' }
    if ($r -like 'https://graph.*') { return 'Graph' }
    if ($r -like 'https://vault.*') { return 'KeyVault' }
    if ($r -like 'https://api.loganalytics.*') { return 'LaQuery' }
    if ($r -like 'https://monitor.*') { return 'Monitor' }
    throw ("no token audience is known for '{0}'" -f $Resource)
}

function Invoke-SIUpdateRestCall {
    <#
        The real seam behind New-SIUpdateRestSeam. Never throws: @{ Status (0 = no answer); Body (text); Headers }.
        A Content-Type in -Headers is the request's content type; a body that is not text or bytes is sent as JSON.
        #911 (c) (live 2026-10-27: an update was silent for an hour after a step): EVERY call with a token (ARM, Graph, Key
        Vault, Log Analytics) has a timeout (-TimeoutSec, 120 s: a control-plane answer takes seconds) and a bounded retry
        (4 attempts on 408 / 429 / 5xx / no answer), and when it gives up its answer NAMES the call ("<METHOD> <url> failed
        after 4 attempts" / "... timed out after 120 s"). A call without a token (a SAS upload or download) keeps its own
        longer timeout (it carries a build context or a log).
    #>
    param([string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body, [AllowEmptyString()][string]$Resource = '', [hashtable]$Headers, [int]$TimeoutSec = 120)
    $ct = 'application/json'; $h = @{}
    if ($Headers) { foreach ($k in @($Headers.Keys)) { if ([string]$k -ieq 'Content-Type') { $ct = [string]$Headers[$k] } else { $h[[string]$k] = $Headers[$k] } } }
    if ($null -ne $Body -and -not ($Body -is [string]) -and -not ($Body -is [byte[]])) { $Body = ConvertTo-Json -InputObject $Body -Depth 60 -Compress }
    try { $aud = Get-SIUpdateRestAudience -Resource $Resource } catch { return [pscustomobject]@{ Status = 0; Body = $_.Exception.Message; Headers = @{} } }
    # #564 (PIM's install at customer I): an ARM POST action with no body (listSecrets, listBuildSourceUploadUrl, listLogSasUrl, a
    # revision restart) sends '{}' -- an empty body with a JSON content type was refused with HTTP 415
    if ($aud -eq 'Arm' -and "$Method".ToUpperInvariant() -eq 'POST' -and ($null -eq $Body -or ([string]$Body) -eq '')) { $Body = '{}' }
    # framework ACA-WRITE-API-1: a write of a Container Apps job / app below 2025-01-01 is refused BEFORE the call -- whatever
    # the audience (a call without a token too) -- an answer like ARM's own refusal (400, the reason in error.message), so
    # every caller names it and never retries it. Loaded unconditionally at the top of this file (review 3.1.91 L-d).
    $acaWhy = Test-SIAcaWriteApiVersion -Method $Method -Uri $Uri
    if ($acaWhy) { return [pscustomobject]@{ Status = 400; Body = (ConvertTo-Json -Compress -InputObject @{ error = @{ code = 'ApiVersionTooOld'; message = $acaWhy } }); Headers = @{} } }
    if (-not $aud) {
        # NO bearer token: the SAS in the URL, or the caller's own Authorization header, is the credential.
        # Inside an Invardia Support session a URL that carries its own SAS (sig=) goes through the session's recording
        # command, which adds no token to such a URL -- so an upload to, or a download from, the environment is recorded.
        $viaSupport = ([string]$Uri -match '[?&]sig=') -and (Test-Path -LiteralPath 'Function:\Test-SISupportRequestRoute') -and (Test-SISupportRequestRoute -Audience Storage)
        for ($a = 1; $a -le 4; $a++) {
            if ($viaSupport) { $r = Invoke-SISupportHttp -Method $Method -Uri $Uri -Headers $h -Body $Body -ContentType $ct -Audience Storage }
            else { $r = Invoke-SIAzRestHttp -Method $Method -Uri $Uri -Headers $h -Body $Body -ContentType $ct }
            $code = [int]$r.StatusCode
            if (($code -eq 0 -or $code -eq 408 -or $code -eq 429 -or $code -ge 500) -and $a -lt 4) { Start-Sleep -Seconds ([int][Math]::Min(30, [Math]::Pow(2, $a))); continue }
            return [pscustomobject]@{ Status = $code; Body = [string]$r.Content; Headers = $r.Headers }
        }
    }
    try {
        $what = '{0} {1}' -f $Method, ($Uri -replace '\?.*$', '')
        $r = Invoke-SIAzRestRequest -Method $Method -Uri $Uri -Audience $aud -Body $Body -ContentType $ct -Headers $h -AllowStatus (@(400) + @(402..499)) -MaxAttempts 4 -TimeoutSec $TimeoutSec -What $what
        [pscustomobject]@{ Status = [int]$r.StatusCode; Body = [string]$r.Content; Headers = $r.Headers }
    } catch {
        $st = 0; $resp = $_.Exception.PSObject.Properties['Response']
        if ($resp -and $resp.Value -and $resp.Value.PSObject.Properties['StatusCode']) { try { $st = [int]$resp.Value.StatusCode } catch { $st = 0 } }
        # #911 (c): the answer names the call that gave up (and its timeout), never only what the network said
        $m = [string]$_.Exception.Message
        $w = '{0} {1}' -f $Method, ($Uri -replace '\?.*$', '')
        if ($m -notlike "*$w*") { $m = ('{0} gave up (timeout {1} s, 4 attempts): {2}' -f $w, $TimeoutSec, $m) }
        [pscustomobject]@{ Status = $st; Body = $m; Headers = @{} }
    }
}

function New-SIUpdateRestSeam {
    <# The REST seam of an update (see the file header), over SecurityInsight's own token client. Sign in first (Connect-SIUpdateRest). #>
    { param([string]$Method, [string]$Uri, $Body, [string]$Resource, [hashtable]$Headers) Invoke-SIUpdateRestCall -Method $Method -Uri $Uri -Body $Body -Resource $Resource -Headers $Headers }
}

function Get-SIUpdateRestSeam {
    <# Signs in (Connect-SIUpdateRest: the updater job's identity, else the run's own) and returns the seam. For a caller that passed none. #>
    param([string]$SubscriptionId)
    if (-not $SubscriptionId) { $SubscriptionId = Get-SIUpdateRestSubscription }
    $null = Connect-SIUpdateRest -SubscriptionId $SubscriptionId
    New-SIUpdateRestSeam
}

function Format-SIRestFailure {
    <# PURE. One readable line for a REST answer that is not a success: 'HTTP <code>: <ARM code: message | the body>' (max 400 characters). #>
    param($Response)
    $code = 0; try { $code = [int]$Response.Status } catch { }
    $body = ("$($Response.Body)" -replace '\s+', ' ').Trim()
    try {
        $j = $body | ConvertFrom-Json -ErrorAction Stop
        if ($j -and $j.PSObject.Properties['error'] -and $j.error) { $body = ('{0}: {1}' -f $j.error.code, $j.error.message) }
    } catch { }
    if ($body.Length -gt 400) { $body = $body.Substring(0, 397) + '...' }
    if ($code -le 0) { return ('no answer: {0}' -f $body) }
    'HTTP {0}: {1}' -f $code, $body
}

function Invoke-SIRestJson {
    <#
        One call through -Rest, the answer parsed. 2xx -> the parsed body ($null when it is empty); 404 with -AllowNotFound ->
        $null; anything else THROWS '<What> failed: HTTP <code>: <reason>' (the reason is what Azure said).
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body,
          [AllowEmptyString()][string]$Resource = 'https://management.azure.com/', [hashtable]$Headers, [switch]$AllowNotFound, [string]$What = '')
    $r = & $Rest $Method $Uri $Body $Resource $Headers
    $code = 0; try { $code = [int]$r.Status } catch { }
    if ($code -eq 404 -and $AllowNotFound) { return $null }
    if ($code -lt 200 -or $code -ge 300) {
        throw ('{0} failed: {1}' -f $(if ($What) { $What } else { '{0} {1}' -f $Method, ($Uri -replace '\?.*$', '') }), (Format-SIRestFailure -Response $r))
    }
    $t = "$($r.Body)".Trim()
    if (-not $t) { return $null }
    ConvertFrom-Json -InputObject $t
}

function Get-SIRestList {
    <# Every item of an ARM list (value[]), following nextLink. Throws when a page cannot be read (Invoke-SIRestJson). #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$Uri, [string]$What = '', [int]$MaxPages = 50)
    $all = New-Object System.Collections.Generic.List[object]
    $url = $Uri; $asked = New-Object 'System.Collections.Generic.HashSet[string]'
    for ($p = 0; $url -and $p -lt $MaxPages; $p++) {
        if (-not $asked.Add($url)) { throw ('{0}: the same next page was given twice -- the list could not be read whole' -f $(if ($What) { $What } else { 'listing' })) }
        $page = Invoke-SIRestJson -Rest $Rest -Uri $url -What $What
        $url = ''
        if ($page -and $page.PSObject.Properties['value']) {
            foreach ($x in @($page.value)) { if ($null -ne $x) { $all.Add($x) } }
            if ($page.PSObject.Properties['nextLink']) { $url = [string]$page.nextLink }
            if ($url) { $pageWhy = Test-SINextPage -Next $url -Asked $Uri; if ($pageWhy) { throw ('{0}: {1}' -f $(if ($What) { $What } else { 'listing' }), $pageWhy) } }
        } elseif ($page) { $all.Add($page) }
    }
    $all.ToArray()   # enumerated: wrap the call in @( )
}

function Get-SIArmUri {
    <# PURE. https://management.azure.com<path>?api-version=<v> (a path that already names one keeps it). #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion)
    # the base is written out here, NOT read from a script variable: a script that finds these functions already defined
    # by its caller does not dot-source this file again, so this file's script variables do not exist in its scope --
    # the URL then went out without a host (a new install in a Support session stopped at the registry, 2026-10-12)
    $u = if ($Path -match '^https://') { $Path } else { 'https://management.azure.com' + $Path }
    if ($u -match '[?&]api-version=') { return $u }
    $u + $(if ($u.Contains('?')) { '&' } else { '?' }) + 'api-version=' + $ApiVersion
}

function New-SITemplateImagePatchBody {
    <#
        PURE. The ARM PATCH body that points a Container Apps job's or app's FIRST container at -Image -- what
        `az containerapp (job) update --image` did, as ONE read-modify-write of properties.template: the resource's own
        template as read, only that image changed; never the configuration (ARM returns secrets without values). The
        default imageType and the read-only ephemeralStorage are left out (the live 400 of 2026-10-06). Returns the JSON text.
        -MinCpu / -MinMemoryGi (both or neither): the first container is RAISED to at least that size; a bigger one is kept.
    #>
    # -CodeVersion (given at all): the SecurityInsight version -Image was built from -- the resource's tags go in the SAME write
    # (every tag as read, with invardia-image / invardia-code-version = this image's; Get-SIImageMarkTags). Not given = no tag sent.
    param([Parameter(Mandatory)]$Resource, [Parameter(Mandatory)][string]$Image, [double]$MinCpu = 0, [double]$MinMemoryGi = 0, [AllowEmptyString()][string]$CodeVersion)
    $tpl = ConvertTo-Json -InputObject $Resource.properties.template -Depth 60 | ConvertFrom-Json
    $first = @($tpl.containers | Where-Object { $_ }) | Select-Object -First 1
    if (-not $first) { throw 'the resource has no container to point at the image' }
    $first.image = $Image; Update-SIContainerImageDigestEnv -Container $first
    if ($MinCpu -gt 0 -and $MinMemoryGi -gt 0) {
        $inv = [Globalization.CultureInfo]::InvariantCulture
        $cpuNow = 0.0; $memNow = 0.0
        if ($first.PSObject.Properties['resources'] -and $first.resources) {
            try { $cpuNow = [double]::Parse([string]$first.resources.cpu, $inv) } catch { $cpuNow = 0.0 }
            $m = [regex]::Match([string]$first.resources.memory, '^\s*([0-9]+(?:\.[0-9]+)?)\s*Gi\s*$')
            if ($m.Success) { $memNow = [double]::Parse($m.Groups[1].Value, $inv) }
        }
        if ($cpuNow -lt $MinCpu -or $memNow -lt $MinMemoryGi) {
            # Container Apps takes a cpu / memory PAIR it supports: both are set together, to the larger of now and the minimum
            $cpu = [Math]::Max($cpuNow, $MinCpu); $mem = [Math]::Max($memNow, $MinMemoryGi)
            $res = [ordered]@{ cpu = $cpu; memory = ('{0}Gi' -f $mem.ToString($inv)) }
            if ($first.PSObject.Properties['resources']) { $first.resources = [pscustomobject]$res } else { $first | Add-Member -NotePropertyName resources -NotePropertyValue ([pscustomobject]$res) }
        }
    }
    foreach ($c in (@($tpl.containers) + @($tpl.initContainers))) {
        if (-not $c) { continue }
        if ($c.PSObject.Properties['imageType'] -and ([string]$c.imageType -in '', 'ContainerImage')) { $c.PSObject.Properties.Remove('imageType') }
        if ($c.PSObject.Properties['resources'] -and $c.resources -and $c.resources.PSObject.Properties['ephemeralStorage']) { $c.resources.PSObject.Properties.Remove('ephemeralStorage') }
    }
    $out = [ordered]@{}
    if ($PSBoundParameters.ContainsKey('CodeVersion')) { $out.tags = Get-SIImageMarkTags -Tags $(if ($Resource.PSObject.Properties['tags']) { $Resource.tags } else { $null }) -Image $Image -CodeVersion $CodeVersion }
    $out.properties = [ordered]@{ template = $tpl }
    ConvertTo-Json -InputObject $out -Depth 60 -Compress
}

<# (3.1.94: here, beside the image writes, so every caller -- and every stripped test copy of the update path -- has it)
    SecurityInsight -- IU_IMAGE_DIGEST ON EVERY IMAGE SECURITYINSIGHT WRITES (3.1.94; framework UPDATE-NOTICE-1 v3, Invardia's
    shared image-update job 0.2.17, IMAGE-NO-VERSION-1 v3).

    Invardia's shared image-update job (engine\_shared\vendor\image-update) sets the env var IU_IMAGE_DIGEST of a container to
    the digest of the image it puts on, in the same write, and reads both back. SecurityInsight's OWN image writes (the code
    roll, the image-only swap, the updater's moves of the web app, the MCP server and itself) keep the same env true, so a page
    never reads a digest the container does not run:
      * the image written is named by its digest (<registry>/<repo>@sha256:<64 hex>, optionally with a tag before the @) ->
        IU_IMAGE_DIGEST = that digest: an entry already there is replaced IN PLACE, none = appended;
      * the image is named by a tag only -> IU_IMAGE_DIGEST is REMOVED (SecurityInsight never guesses a digest for a tag);
      * every other env entry stays exactly as read, in its order (a secretRef stays a secretRef); duplicates of
        IU_IMAGE_DIGEST are reduced to the one entry.
    PURE. PS 5.1 and 7. No module.
#>

function Get-SIImageDigestEnvName { 'IU_IMAGE_DIGEST' }

function Get-SIImageRefDigest {
    <# PURE. The digest an image reference is named by ('sha256:<64 hex>', lower case), '' when it is named by a tag only. #>
    param([AllowNull()][AllowEmptyString()][string]$Image)
    $m = [regex]::Match("$Image".Trim(), '@(sha256:[0-9a-fA-F]{64})$')
    if ($m.Success) { $m.Groups[1].Value.ToLowerInvariant() } else { '' }
}

function Get-SIImageDigestEnvList {
    <#
        PURE. The env list of a container that runs -Image: -Env as read (PSCustomObjects or dictionaries), with IU_IMAGE_DIGEST
        set to the image's digest (replaced in place, else appended) or removed when the image has no digest. Returns an array
        (empty array when nothing is left).
    #>
    param([AllowNull()][object[]]$Env, [AllowNull()][AllowEmptyString()][string]$Image)
    $name = Get-SIImageDigestEnvName
    $digest = Get-SIImageRefDigest -Image $Image
    $out = [System.Collections.Generic.List[object]]::new()
    $placed = $false
    foreach ($e in @($Env)) {
        if ($null -eq $e) { continue }
        $en = if ($e -is [System.Collections.IDictionary]) { [string]$e['name'] } else { [string]$e.name }
        if ($en -ne $name) { $out.Add($e); continue }
        if ($placed -or -not $digest) { continue }
        $out.Add([pscustomobject][ordered]@{ name = $name; value = $digest }); $placed = $true
    }
    if ($digest -and -not $placed) { $out.Add([pscustomobject][ordered]@{ name = $name; value = $digest }) }
    , $out.ToArray()
}

function Update-SIContainerImageDigestEnv {
    <# PURE (it changes only -Container): the container's env made to match its image (Get-SIImageDigestEnvList). #>
    param([Parameter(Mandatory)]$Container)
    $list = Get-SIImageDigestEnvList -Env @($(if ($Container.PSObject.Properties['env']) { $Container.env } else { @() })) -Image ([string]$Container.image)
    if ($Container.PSObject.Properties['env']) { $Container.env = $list }
    elseif ($list.Count) { $Container | Add-Member -NotePropertyName env -NotePropertyValue $list }
}

# ---------------------------------------------------------------------------------------------------------------------------
# THE MARKS OF AN IMAGE ON ITS RESOURCE (the names Invardia's shared image update reads): invardia-image = which SecurityInsight
# image it is, invardia-code-version = the SecurityInsight version that image was built from. Written in the SAME write as the
# image (New-SITemplateImagePatchBody / New-SIJobImagePatchBody -CodeVersion), per resource, with the version that resource got.
# An image the shared update put on is named by its digest only -- then these marks, not a tag in the image name, say what it is.
# ---------------------------------------------------------------------------------------------------------------------------
function Get-SIImageMarkNames { [pscustomobject]@{ Image = 'invardia-image'; Code = 'invardia-code-version' } }

function Get-SIImageRepository {
    <# PURE. THE ONE way SecurityInsight reads the REPOSITORY of an image reference (lower case): a trailing @sha256:<64 hex> is
       taken off FIRST, then a trailing :tag -- never the registry's :port (a ':' before the last '/' stays). repo, repo:tag,
       repo@digest, repo:tag@digest and registry:port/repo:tag@digest all give the same repository. #>
    param([AllowNull()][AllowEmptyString()][string]$Image)
    ((("$Image").Trim() -replace '@sha256:[0-9a-fA-F]{64}$', '') -replace ':[^:/]+$', '').ToLowerInvariant()
}

function Get-SIImageMarkComponent {
    <# PURE. The component of a SecurityInsight image reference by its repository (engine | updater | web | mcp), '' = not one of SI's. #>
    param([AllowNull()][AllowEmptyString()][string]$Image)
    $r = Get-SIImageRepository -Image $Image
    switch -CaseSensitive ((($r -split '/')[-1]).ToLowerInvariant()) { 'si-orchestrator' { 'engine' } 'si-updater' { 'updater' } 'si-management' { 'web' } 'si-management-mcp' { 'mcp' } default { '' } }
}

function ConvertTo-SITagText {
    <# PURE. A tag value as the text Azure holds: ConvertFrom-Json turns an ISO time into a DateTime -- it goes back as ISO UTC, never in a culture's format. #>
    param([AllowNull()]$Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFFZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFFZ', [Globalization.CultureInfo]::InvariantCulture) }
    [string]$Value
}

function Get-SIResourceTag {
    <# PURE. One tag of an ARM resource as text, '' when it has none. #>
    param([AllowNull()]$Resource, [Parameter(Mandatory)][string]$Name)
    $t = $null
    if ($Resource -is [System.Collections.IDictionary]) { $t = $Resource['tags'] } elseif ($null -ne $Resource -and $Resource.PSObject.Properties['tags']) { $t = $Resource.tags }
    if ($null -eq $t) { return '' }
    if ($t -is [System.Collections.IDictionary]) { if ($t.Contains($Name)) { return (ConvertTo-SITagText $t[$Name]) }; return '' }
    if ($t.PSObject.Properties[$Name]) { return (ConvertTo-SITagText $t.$Name) }
    ''
}

function Get-SIImageMarkTags {
    <# PURE. Every tag of -Tags (as read) with the two marks for -Image: its component, and -CodeVersion ('' = the version is
       not known: the mark is emptied, never left naming another image's version). A foreign image: the tags as they are. #>
    param([AllowNull()]$Tags, [AllowNull()][AllowEmptyString()][string]$Image, [AllowNull()][AllowEmptyString()][string]$CodeVersion)
    $o = [ordered]@{}
    if ($Tags -is [System.Collections.IDictionary]) { foreach ($k in @($Tags.Keys)) { $o[[string]$k] = ConvertTo-SITagText $Tags[$k] } }
    elseif ($null -ne $Tags) { foreach ($p in @($Tags.PSObject.Properties)) { $o[$p.Name] = ConvertTo-SITagText $p.Value } }
    $comp = Get-SIImageMarkComponent -Image $Image
    if ($comp) { $n = Get-SIImageMarkNames; $o[$n.Image] = $comp; $o[$n.Code] = "$CodeVersion".Trim() }
    $o
}

function Set-SIBodyImageMarks {
    <# PURE (it changes only -Body, a whole job about to be PUT): the marks of the image it names -- its tags invardia-image /
       invardia-code-version (-CodeVersion, '' = left out) and IU_IMAGE_DIGEST in step with its first container's image. #>
    param([Parameter(Mandatory)]$Body, [AllowNull()][AllowEmptyString()][string]$CodeVersion)
    $get = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($null -ne $o -and $o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $set = { param($o, $k, $v) if ($o -is [System.Collections.IDictionary]) { $o[$k] = $v } elseif ($o.PSObject.Properties[$k]) { $o.$k = $v } else { $o | Add-Member -NotePropertyName $k -NotePropertyValue $v } }
    $c = @(& $get (& $get (& $get $Body 'properties') 'template') 'containers')[0]
    if ($null -eq $c) { return }
    $img = [string](& $get $c 'image')
    & $set $c 'env' ([object[]]@(Get-SIImageDigestEnvList -Env @(& $get $c 'env') -Image $img | ForEach-Object { $_ }))
    if ("$CodeVersion".Trim() -and (Get-SIImageMarkComponent -Image $img)) { & $set $Body 'tags' (Get-SIImageMarkTags -Tags (& $get $Body 'tags') -Image $img -CodeVersion $CodeVersion) }
}

function Test-SISharedImageMark {
    <#
        PURE. Does -Resource's first container LOOK like one the shared image update changed: its image named ONLY by a digest of
        -Repo in -LoginServer (no tag, no other registry or repository), and exactly one plain IU_IMAGE_DIGEST = that digest?
        Returns @{ Ok; Image; Digest; Why }. This alone accepts nothing: whoever may change the job could write both. The caller
        asks the registry which image the digest is (SI-AcrBuild.ps1 Get-SISharedImageState).
    #>
    param([AllowNull()]$Resource, [Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Image = ''; Digest = ''; Why = $w } }
    $c = $null; try { $c = @($Resource.properties.template.containers | Where-Object { $_ })[0] } catch { $c = $null }
    if (-not $c) { return (& $no 'it has no container') }
    $img = [string]$c.image
    $m = [regex]::Match($img, '^' + [regex]::Escape($LoginServer.Trim().ToLowerInvariant()) + '/' + [regex]::Escape($Repo) + '@(sha256:[0-9a-f]{64})$')
    if (-not $m.Success) { return (& $no ('its image is not named by a digest of {0} in the install''s registry' -f $Repo)) }
    $dg = $m.Groups[1].Value
    $name = Get-SIImageDigestEnvName
    $e = @(@($c.env) | Where-Object { $_ -and [string]$_.name -ceq $name })
    $sr = if ($e.Count -eq 1) { if ($e[0] -is [System.Collections.IDictionary]) { [string]$e[0]['secretRef'] } elseif ($e[0].PSObject.Properties['secretRef']) { [string]$e[0].secretRef } else { '' } } else { '' }
    if ($e.Count -ne 1 -or $sr -or [string]$e[0].value -cne $dg) { return (& $no 'its recorded image digest is not the digest it runs') }
    [pscustomobject]@{ Ok = $true; Image = $img; Digest = $dg; Why = '' }
}
