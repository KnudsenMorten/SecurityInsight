#Requires -Version 5.1
<#
    SecurityInsight -- THE VENDOR PART (framework VENDOR-ONLY-PART-1 v1, owner decision 050436a7, 2026-12-11: "A: a separate
    signed vendor part, only for our own installs"). SI's vendor-only scripts live under the top-level vendor/ of the source
    (vendor/jobs, vendor/Deploy-*.ps1) and are NEVER in a customer zip (setup/_shared/SI-ReleasePayload.ps1 excludes the
    top-level vendor/ from the Pro code archive and the Community payload). A release packs vendor/ as its own zip and hands it
    to Invardia AFTER the code archive of the same version; Invardia signs a small manifest for it and serves it ONLY to
    Invardia's own installs. A customer install always gets 404 -- never an error, never asked again.

      UPLOAD (the vendor's publisher, setup/Publish-SIRelease.ps1)
        POST <base>/api/releases/securityinsight/vendor?version=<v>   body = the zip (application/zip)
             Authorization: Bearer <publisher token>   X-Content-Sha256: <hex SHA-256 of the exact bytes>
        201 stored | 409 versionExists (a version is immutable: the part is there) | 409 noCodeRelease | 422 invalid /
        sha256Mismatch (nothing stored). An empty vendor/ uploads nothing.
      PULL (the updater, after the code it runs is fetched)
        POST <base>/api/updates/securityinsight/vendor  { version }   X-Invardia-Install-Key (+ X-Invardia-Install-Id)
        200 { manifestB64, signature, keyId, downloadUrl }   404 nothing for this install (always for a customer)
        503 notSignedYet / notConfigured -> asked again after Retry-After (Invoke-SIInvardiaRetry, by the status alone: at most 3 asks, a wait up to 120 s), then the next run
      VERIFY before anything is unpacked
        * RS256 over the base64-DECODED bytes with the EMBEDDED update-signing keys (SI-InvardiaUpdateKeys.json, keyId);
        * the signed bytes START with the line 'invardia-vendor-part/1' (the domain line: a vendor manifest never passes as a
          code manifest -- and SI's code verifier refuses one, Test-SIInvardiaManifestSignature / Test-SIInvardiaManifestContent);
        * the JSON after it carries exactly { schema 'vendor-part/1', product securityinsight, part 'vendor', version (the one
          asked for), archive, sha256, size, publishedAt };
        * the downloaded zip has the signed size and SHA-256, and every entry lies under vendor/ (no '..', no rooted path).

    🔒 NEVER THROWS (the pull): a vendor part that is missing, unsigned or refused never fails the code update -- the result
    says what happened. The install key is never in a result (Hide-SIInvardiaSecret). PS 5.1 + 7. No modules.
#>

if (-not (Get-Command -Name Get-SIInvardiaTrustedKeys -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaUpdate.ps1')) }

$script:SIVendorPartPrefix  = "invardia-vendor-part/1`n"
$script:SIVendorPartSchema  = 'vendor-part/1'
$script:SIVendorPartFields  = @('schema', 'product', 'part', 'version', 'archive', 'sha256', 'size', 'publishedAt')
$script:SIVendorPartFolder  = 'vendor'
# the pull's base address: ONLY the exact-match allow-list the security image release read uses
# (setup/_shared/SI-SecurityImageReleases.ps1 AllowedBases) -- any other SI_UPDATER_INVARDIA_BASE_URL = no pull, the install key
# is never sent. Not there (a copy without setup/) = nothing is allowed, so nothing is pulled.
if (-not $script:SISecurityImageReleases) {
    $sirLib = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'setup', '_shared', 'SI-SecurityImageReleases.ps1')
    if (Test-Path -LiteralPath $sirLib) { . $sirLib }
}

# =====================================================================================================================
#  The upload (the vendor's publisher) -- pure builders
# =====================================================================================================================
function New-SIVendorUploadRequest {
    <# PURE. POST <base>/api/releases/securityinsight/vendor?version=<v>, the zip as the body, X-Content-Sha256 = -Sha256 (64 hex,
       the hash of the exact bytes of -FilePath). Returns @{ Method; Uri; ContentType; Headers; InFile } (Send-SIRelease's shape). #>
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$FilePath, [Parameter(Mandatory)][string]$Sha256,
          [string]$BaseUrl, [string]$AccessToken)
    if ("$Version".Trim() -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { throw "not a release version: '$Version'" }
    $h256 = "$Sha256".Trim().ToLowerInvariant()
    if ($h256 -notmatch '^[0-9a-f]{64}$') { throw 'the vendor part needs the hex SHA-256 of its zip (X-Content-Sha256)' }
    $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl
    $h = [ordered]@{ Accept = 'application/json'; 'X-Content-Sha256' = $h256 }
    if ($AccessToken) { $h['Authorization'] = 'Bearer ' + $AccessToken }
    [pscustomobject]@{ Method = 'POST'; Uri = ('{0}/api/releases/{1}/vendor?version={2}' -f $base, $script:SIInvardiaUpdateProduct, [uri]::EscapeDataString($Version.Trim()))
                       ContentType = 'application/zip'; Headers = $h; InFile = $FilePath }
}

function Get-SIVendorUploadOutcome {
    <# PURE. Invardia's answer to the vendor upload in words: 200 / 201 = stored; 409 versionExists = there already (a version is
       immutable); anything else = not stored, with Invardia's reason. @{ Ok; Stored; Reason }. #>
    param([Parameter(Mandatory)]$Response)
    $j = $null; try { $j = "$($Response.Body)" | ConvertFrom-Json -ErrorAction Stop } catch { }
    $err = if ($j -and $j.PSObject.Properties['error']) { "$($j.error)" } else { '' }
    switch ([int]$Response.Status) {
        { $_ -in 200, 201 } { return [pscustomobject]@{ Ok = $true; Stored = $true; Reason = 'the vendor part is stored at Invardia' } }
        409 {
            if ($err -eq 'versionExists') { return [pscustomobject]@{ Ok = $true; Stored = $false; Reason = 'the vendor part of this version is at Invardia already (409 versionExists)' } }
            return [pscustomobject]@{ Ok = $false; Stored = $false; Reason = ('Invardia refused the vendor part (409 {0}) -- nothing stored' -f $(if ($err) { $err } else { 'conflict' })) }
        }
        default { return [pscustomobject]@{ Ok = $false; Stored = $false; Reason = ('Invardia refused the vendor part ({0}{1}) -- nothing stored' -f $Response.Status, $(if ($err) { " $err" } else { '' })) } }
    }
}

# =====================================================================================================================
#  The pull (the updater) -- verify
# =====================================================================================================================
function Test-SIVendorManifest {
    <#
        PURE (given the trusted keys). A 200 answer of the vendor pull -> @{ Ok; Reason; Manifest; DownloadUrl }. Refused: no /
        a wrong signature, signed bytes that do not start with the domain line, JSON that is not exactly the vendor-part/1
        fields, another product / part / version, no SHA-256 / size, an archive that is not a plain file name, a link that is
        not https.
    #>
    param([Parameter(Mandatory)][AllowNull()]$Response, [Parameter(Mandatory)][string]$Version, [AllowNull()][object[]]$TrustedKeys)
    $no = { param($why) [pscustomobject]@{ Ok = $false; Reason = $why; Manifest = $null; DownloadUrl = '' } }
    $g = { param($o, $n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$n] }; $pp = $o.PSObject.Properties[$n]; if ($pp) { $pp.Value } }
    $trusted = @($TrustedKeys | Where-Object { $_ })
    if (-not $trusted.Count) { return (& $no 'no trusted update-signing key is embedded in this release -- the vendor part is refused') }
    $b64 = "$(& $g $Response 'manifestB64')".Trim()
    if (-not $b64) { return (& $no 'the answer carries no signed vendor manifest') }
    $bytes = ConvertFrom-SIInvardiaBase64 $b64
    $sig = ConvertFrom-SIInvardiaBase64 "$(& $g $Response 'signature')"
    if (-not $bytes -or -not $sig) { return (& $no 'the vendor manifest or its signature is not base64') }
    $kid = "$(& $g $Response 'keyId')".Trim()
    $key = @($trusted | Where-Object { $_.KeyId -ceq $kid }) | Select-Object -First 1
    if (-not $key) { return (& $no ("the vendor manifest is signed with key '{0}', which is not a trusted update-signing key" -f $kid)) }
    $ok = $false; $rsa = $null
    try {
        $rsa = [System.Security.Cryptography.RSA]::Create(); $rsa.ImportParameters($key.Parameters)
        $ok = $rsa.VerifyData([byte[]]$bytes, [byte[]]$sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch { $ok = $false } finally { if ($rsa) { $rsa.Dispose() } }
    if (-not $ok) { return (& $no 'the vendor manifest''s signature does NOT verify -- refused') }
    $text = [System.Text.Encoding]::UTF8.GetString([byte[]]$bytes)
    if (-not $text.StartsWith($script:SIVendorPartPrefix, [StringComparison]::Ordinal)) { return (& $no 'the signed bytes do not start with the vendor-part domain line -- not a vendor manifest') }
    $m = $null; try { $m = $text.Substring($script:SIVendorPartPrefix.Length) | ConvertFrom-Json -ErrorAction Stop } catch { $m = $null }
    if ($null -eq $m -or $m -is [array] -or $m -isnot [pscustomobject]) { return (& $no 'the signed vendor manifest is not a JSON object') }
    $names = @($m.PSObject.Properties | ForEach-Object Name)
    $extra = @($names | Where-Object { $_ -cnotin $script:SIVendorPartFields }); $missing = @($script:SIVendorPartFields | Where-Object { $_ -cnotin $names })
    if ($extra.Count -or $missing.Count) { return (& $no ('the signed vendor manifest is not vendor-part/1 (unknown: {0}; missing: {1})' -f ($extra -join ', '), ($missing -join ', '))) }
    if ("$($m.schema)" -cne $script:SIVendorPartSchema) { return (& $no ("the signed vendor manifest has schema '{0}', not {1}" -f $m.schema, $script:SIVendorPartSchema)) }
    if ("$($m.part)" -cne 'vendor') { return (& $no ("the signed manifest is part '{0}', not vendor" -f $m.part)) }
    if ("$($m.product)" -cne $script:SIInvardiaUpdateProduct) { return (& $no ("the vendor part is for '{0}', not {1}" -f $m.product, $script:SIInvardiaUpdateProduct)) }
    if ("$($m.version)".Trim() -ne "$Version".Trim()) { return (& $no ("the vendor part is for version '{0}', not the {1} this install runs" -f $m.version, $Version)) }
    if ("$($m.sha256)" -cnotmatch '^[0-9a-f]{64}$') { return (& $no 'the signed vendor manifest carries no SHA-256') }
    $size = [long]0; if (-not [long]::TryParse("$($m.size)", [ref]$size) -or $size -le 0) { return (& $no 'the signed vendor manifest carries no size') }
    if ("$($m.archive)" -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' -or "$($m.archive)" -match '\.\.') { return (& $no 'the signed vendor manifest names no plain archive file') }
    $url = "$(& $g $Response 'downloadUrl')".Trim()
    if ($url -notmatch '^https://') { return (& $no 'the vendor part''s download link is not https') }
    [pscustomobject]@{ Ok = $true; Reason = ('signed vendor part {0} ({1} bytes)' -f $m.version, $size); Manifest = $m; DownloadUrl = $url }
}

function Test-SIVendorZipEntries {
    <# PURE (zip read). Every FILE entry of the vendor zip lies under vendor/ -- no '..', no rooted or drive path. @{ Ok; Reason; Files }. #>
    param([Parameter(Mandatory)][string]$Path)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        $n = 0
        foreach ($e in $zip.Entries) {
            $p = $e.FullName.Replace('\', '/')
            if ($p.EndsWith('/')) { continue }
            if ($p -notmatch '^vendor/[^/]' -or $p -match '(^|/)\.\.(/|$)' -or $p -match ':') { return [pscustomobject]@{ Ok = $false; Reason = ("the vendor zip carries '{0}', which is not under vendor/ -- refused" -f $p); Files = 0 } }
            $n++
        }
        [pscustomobject]@{ Ok = $true; Reason = ''; Files = $n }
    } catch { [pscustomobject]@{ Ok = $false; Reason = ('the vendor zip cannot be read: {0}' -f $_.Exception.Message); Files = 0 } }
    finally { if ($zip) { $zip.Dispose() } }
}

function Expand-SIVendorPart {
    <# Unpack a VERIFIED vendor zip into -SIRoot (its entries are vendor/...): the previous vendor/ is replaced. Returns the file count. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$SIRoot)
    $chk = Test-SIVendorZipEntries -Path $Path
    if (-not $chk.Ok) { throw $chk.Reason }
    $dst = [IO.Path]::Combine($SIRoot, $script:SIVendorPartFolder)
    if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Recurse -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path); $n = 0
    try {
        foreach ($e in $zip.Entries) {
            $p = $e.FullName.Replace('\', '/'); if ($p.EndsWith('/')) { continue }
            $f = [IO.Path]::Combine($SIRoot, ($p -replace '/', [IO.Path]::DirectorySeparatorChar))
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $f) | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $f, $true); $n++
        }
    } finally { $zip.Dispose() }
    $n
}

function Get-SIVendorPart {
    <#
        THE PULL (never throws). Asks Invardia for the vendor part of -Version (the code version this install runs), verifies
        the signed manifest and the zip, and unpacks it into -SIRoot\vendor. Returns @{ Action; Reason; Files }:
          applied   verified and unpacked
          none      404: no vendor part for this install (every customer install) -- nothing to do, never an error
          later     503 notSignedYet or notConfigured (after the asks Invoke-SIInvardiaRetry makes) / 429 / no answer -- the next run asks again
          refused   a signature, shape, version or archive check failed -- nothing unpacked
          error     anything else Invardia answered
        -Seams: Http { param($Uri, $Body, $InstallKey, $KeyHeader, $InstallId) } -> @{ Status; Body; RetryAfterHeader }; Download
        { param($Uri, $OutFile) } -> @{ Status; Error }; RetrySleep { param($Seconds) }; TrustedKeys (the key objects).
    #>
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][string]$SIRoot,
          [string]$BaseUrl, [AllowEmptyString()][string]$InstallId = '', [string]$WorkDir = '', [System.Collections.IDictionary]$Seams = @{})
    $res = { param($a, $why, $n = 0) [pscustomobject]@{ Action = $a; Reason = (Hide-SIInvardiaSecret $why -Secret $InstallKey); Files = $n } }
    try {
        if (-not (Test-SIInvardiaInstallKeyFormat -InstallKey $InstallKey)) { return (& $res 'none' 'this install has no Invardia install key -- no vendor part is asked for') }
        if ("$Version".Trim() -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { return (& $res 'none' ("'{0}' is not a release version -- no vendor part is asked for" -f $Version)) }
        $base = ''; try { $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl } catch { $base = "$BaseUrl".Trim() }
        $allowed = if ($script:SISecurityImageReleases) { @($script:SISecurityImageReleases.AllowedBases) } else { @() }
        if (-not ($allowed -ccontains $base)) {
            return (& $res 'refused' ("the update address '{0}' is not Invardia's ({1}) -- no vendor part is asked for and the install key is not sent; set the setting SI_InvardiaUpdate_BaseUrl to {1} or leave it empty" -f $base, $(if ($allowed.Count) { $allowed -join ', ' } else { 'no allowed address in this copy' })))
        }
        $uri = '{0}/api/updates/{1}/vendor' -f $base, $script:SIInvardiaUpdateProduct
        $body = [ordered]@{ version = "$Version".Trim() } | ConvertTo-Json -Compress
        $http = if ($Seams['Http']) { $Seams['Http'] } else { { param($u, $b, $k, $hn, $i) Invoke-SIInvardiaUpdateHttp -Uri $u -Body $b -InstallKey $k -KeyHeader $hn -InstallId $i } }
        $keyHeader = if ("$script:SIInvardiaUpdateKeyHeader".Trim()) { "$script:SIInvardiaUpdateKeyHeader" } else { 'X-Invardia-Install-Key' }
        $r = Invoke-SIInvardiaRetry -Call { & $http $uri $body $InstallKey $keyHeader $InstallId } -Sleep $Seams['RetrySleep']
        switch ([int]$r.Status) {
            200 { }
            404 { return (& $res 'none' 'Invardia has no vendor part for this install (404)') }
            { $_ -in 503, 429, 0 } { return (& $res 'later' ('the vendor part is not ready yet ({0}) -- the next update run asks again' -f $(if ($r.Status) { "HTTP $($r.Status)" } else { 'no answer' }))) }
            default { return (& $res 'error' ('Invardia answered HTTP {0} to the vendor pull' -f $r.Status)) }
        }
        $ans = $null; try { $ans = "$($r.Body)" | ConvertFrom-Json -ErrorAction Stop } catch { return (& $res 'refused' 'the vendor answer is not JSON') }
        $keys = if ($Seams.Contains('TrustedKeys')) { if ($Seams['TrustedKeys'] -is [scriptblock]) { @(& $Seams['TrustedKeys']) } else { @($Seams['TrustedKeys']) } } else { @((Get-SIInvardiaTrustedKeys).Keys) }
        $v = Test-SIVendorManifest -Response $ans -Version $Version -TrustedKeys $keys
        if (-not $v.Ok) { return (& $res 'refused' $v.Reason) }
        $dir = if ("$WorkDir".Trim()) { $WorkDir } else { [IO.Path]::GetTempPath() }
        $file = [IO.Path]::Combine($dir, ('si-vendor-{0}.zip' -f [guid]::NewGuid().ToString('N').Substring(0, 8)))
        try {
            $dl = if ($Seams['Download']) { & $Seams['Download'] $v.DownloadUrl $file } else { Invoke-SIInvardiaUpdateDownload -Uri $v.DownloadUrl -OutFile $file }
            if ([int]$dl.Status -ne 200 -or -not (Test-Path -LiteralPath $file)) { return (& $res 'later' ('the vendor part could not be downloaded ({0}) -- the next update run asks again' -f $(if ($dl.Error) { $dl.Error } else { "HTTP $($dl.Status)" }))) }
            $len = (Get-Item -LiteralPath $file).Length
            if ($len -ne [long]$v.Manifest.size) { return (& $res 'refused' ('the vendor zip is {0} bytes, the signed manifest says {1} -- refused' -f $len, $v.Manifest.size)) }
            $h = Get-SIInvardiaFileSha256 -Path $file
            if ($h -ne "$($v.Manifest.sha256)") { return (& $res 'refused' ("the vendor zip's SHA-256 ({0}) is not the signed one -- refused" -f $h)) }
            $chk = Test-SIVendorZipEntries -Path $file
            if (-not $chk.Ok) { return (& $res 'refused' $chk.Reason) }
            $n = Expand-SIVendorPart -Path $file -SIRoot $SIRoot
            & $res 'applied' ('vendor part {0}: verified and unpacked ({1} files)' -f $Version, $n) $n
        } finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    } catch { & $res 'error' ('the vendor part could not be taken: {0}' -f $_.Exception.Message) }
}
