#Requires -Version 5.1
<#
    SecurityInsight -- UPDATES FROM INVARDIA (#240). The client side of Invardia's frozen update contract v1 (owner
    2026-10-04: "licence + install key"). ONE client for both editions (framework PRO-COMMUNITY-SAME, 2026-11-11): an install
    with a licence asks the install route below; a Community install without one asks Invardia's anonymous Community route
    (container/updater/_shared/SI-UpdaterCommunity.ps1) -- the same signed-manifest checks, the same trusted keys.

    THE INSTALL KEY IS CLAIMED AUTOMATICALLY (Invardia owner decision 2026-10-04 -- nobody hands one out):
      POST <base>/api/install-keys/claim  { product, tenantId (the 'tid' of the identity's own token), licence }
        201 { key, environment, telemetryEnabled, uplink{...}, updates{ endpoint, header } } -> stored in the Key Vault
        403 licence (reason) | 409 keyExists / tenantBelongsToAnotherCompany (reported, NEVER claimed again in a loop) | 422
      at install (unless the guided install's bundle carries installKey -- then that is stored and nothing is claimed) and
      when the updater starts with no key stored. The manifest is then asked for at the returned updates.endpoint, with
      the key in updates.header; the frozen URLs below are the defaults.

    PULL (each update run, for kind 'code' and kind 'templates'):
      POST <base>/api/updates/securityinsight/manifest   body { kind, licence: <the licence file text>, ring: 0-3 }
           header X-Invardia-Install-Key: inv-...      (the install key -- read from the install's Key Vault)
           header X-Invardia-Install-Id: <guid>        (Invardia S16: the install's LASTING id, SI-InstallId -- only when the
                                                        install has one; never the anonymous telemetry id, never made up here)
        200 { manifest, manifestB64, signature, keyId, downloadUrl }
        204 nothing released for this install's ring + kind     401 the install key     403 the licence (reason)
        404 product   422 invalid request (fields; 'ring' when the pull carries none)   429 slow down (Retry-After)
        503 + 429 are asked again in the same run after Retry-After (up to 120 s; 30 s without one), at most 3 attempts in
        all (SI-InvardiaRetry.ps1, framework rule 2026-12-04: invardia.com answers 503 while it deploys); then as above. A
        Retry-After above 120 s, or unreadable, is not waited for: the answer decides at once (429 -> waiting; the next scheduled check asks)
    THE RING IS SECURITYINSIGHT'S (framework UPDATE-1.7, operator 2026-10-06: "Solution (si, pim) decides WHAT version and
      WHICH Ring to release in updates, Invardia relays only"): a Pro pull carries the ring Invardia has on record for this install
      (Resolve-SIInvardiaRingAuthority below); DATA-SI3-B011: never the job's environment. With no ring known, NO pull is
      made and the result says why (Action 'off'). Invardia answers with what SI released to that ring.
    VERIFY before anything is used:
      * the signature: RS256 (RSASSA-PKCS1-v1_5, SHA-256) over the base64-DECODED manifest bytes (UPDATE-1.2), against the TRUSTED
        public keys EMBEDDED in this release (engine/_shared/SI-InvardiaUpdateKeys.json), chosen by keyId. A key list
        fetched at run time is never trusted on its own. An EMPTY list refuses every manifest, and says so;
      * the manifest is the one asked for (product securityinsight, the kind) and well formed;
      * its sequence is not LOWER than the one this install applied for that kind (no replay of an old, validly signed
        manifest);
      * the SIGNED ring is the ring this environment asked for (UPDATE-1.7) -- a manifest for another ring, or none, is refused;
      * manualStep set = HOLD: shown, never applied automatically, until the admin accepts that exact sequence.
    DOWNLOAD: GET downloadUrl (a 15-minute token for that one file) -> the file; its size AND SHA-256 must equal the
      signed manifest's, else it is deleted and refused.

    🔒 THE INSTALL KEY IS A SECRET. It travels only in the X-Invardia-Install-Key header; it is never printed, never
    logged, never put in a result, and every text this file returns is scrubbed of it. The download URL's token is
    withheld from everything printed as well. Updates work even when telemetry is switched off.

    🔒 NEVER THROWS. A network failure, a 4xx / 5xx or a refused manifest becomes a RESULT with an Action and a Reason,
    so an update run that calls this is never failed by it. Every call that leaves the process goes through -Seams, so
    the contract test runs offline. PS 5.1 safe.
#>

# NO Set-StrictMode HERE -- a dot-sourced file that sets it leaks into the caller's scope.

# Invardia S16: the install's lasting id (SI-InstallId) as X-Invardia-Install-Id on the manifest pull
if (-not (Get-Command -Name ConvertTo-SIInvardiaInstallId -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaInstallId.ps1')) }
# 503 / 429 + Retry-After on Invardia's update calls (framework rule, 2026-12-04): the ONE rule, Invoke-SIInvardiaRetry
if (-not (Get-Command -Name Invoke-SIInvardiaRetry -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaRetry.ps1')) }

$script:SIInvardiaUpdateProduct      = 'securityinsight'
$script:SIInvardiaUpdateDefaultBase   = 'https://invardia.com'
$script:SIInvardiaUpdateKeyHeader     = 'X-Invardia-Install-Key'
$script:SIInvardiaUpdateSecretKey     = 'SI-Invardia-InstallKey'
$script:SIInvardiaUpdateSecretState   = 'SI-Update-State'
$script:SIInvardiaUpdateSecretLicence = 'SI-License'
$script:SIInvardiaUpdateKinds         = @('code', 'templates')
$script:SIInvardiaUpdateKeysFile      = [IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaUpdateKeys.json')

# =====================================================================================================================
#  Pure helpers
# =====================================================================================================================
function Get-SIInvardiaUpdateBaseUrl {
    <# Where Invardia is: -BaseUrl (the updater passes the setting SI_InvardiaUpdate_BaseUrl), else
       $global:SI_InvardiaUpdate_BaseUrl (the settings layer), else https://invardia.com -- never the job's environment
       (DATA-SI3-B011). HTTPS only (the install key travels in a header). No trailing slash. Throws on http://. #>
    param([string]$BaseUrl)
    $u = @($BaseUrl, [string]$global:SI_InvardiaUpdate_BaseUrl) | Where-Object { "$_".Trim() } | Select-Object -First 1
    if (-not $u) { $u = $script:SIInvardiaUpdateDefaultBase }
    $u = "$u".Trim().TrimEnd('/')
    if ($u -notmatch '^https://[^/\s]+') { throw ("the update address must be an https:// URL, not '{0}'" -f $u) }
    $u
}

function Get-SIInvardiaManifestUri {
    param([Parameter(Mandatory)][string]$BaseUrl)
    '{0}/api/updates/{1}/manifest' -f $BaseUrl.TrimEnd('/'), $script:SIInvardiaUpdateProduct
}

function Test-SIInvardiaInstallKeyFormat {
    <# PURE. An Invardia install key: 'inv-' and at least 8 more visible characters. Never echoes the value. #>
    param([AllowNull()][AllowEmptyString()][string]$InstallKey)
    ("$InstallKey".Trim() -match '^inv-[^\s]{8,}$')
}

function Hide-SIInvardiaSecret {
    <#
        PURE. Text with the secrets withheld: every URL query (the download token, a SAS) dropped, anything shaped like an
        install key (inv-...) masked, and each literal -Secret replaced. Everything this file returns passes through here.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [string[]]$Secret)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $t = $Text
    foreach ($s in @($Secret | Where-Object { "$_".Length -ge 4 })) { $t = $t.Replace([string]$s, '<withheld>') }
    $t = $t -replace '(https?://[^\s?"'']+)\?[^\s"'']*', '$1?<token withheld>'
    $t = $t -replace '\binv-[^\s"'',;]+', 'inv-<withheld>'
    $t
}

function New-SIInvardiaManifestBody {
    <# PURE. The pull's JSON body: { kind, licence, ring } -- the licence is the licence FILE TEXT, as installed; the ring is
       this environment's own (UPDATE-1.7: SI decides the ring; Invardia answers 422 without it).
       -RunningVersion (3.1.86, SEC-LANE-1 G8 for installs): the code version this install RUNS, sent as runningVersion -- only
       for kind code, only a release version (x.y.z or x.y.z.n), only when the caller passes it (Test-SIInvardiaSendRunningVersion:
       SI_UPDATER_SEND_RUNNING_VERSION, default ON since 3.1.87 -- framework IMAGE-PATCH-FOR-RUNNING-CODE-1 names the field
       and Invardia confirmed its manifest side serves it; 'off' turns it off). Not given = the body is exactly
       { kind, licence, ring } as before.
       -FeatureUpdatesOff (#1722, framework UPDATE-1.6 (g); owner decision 6d1ec645): the customer switched updates off -- the body
       carries featureUpdatesOff: true (a JSON boolean) and runningVersion (ConvertTo-SIInvardiaRunningVersion), whatever
       SI_UPDATER_SEND_RUNNING_VERSION says. Without a readable running version it THROWS: such a call is never made. Not given =
       the field is LEFT OUT (never false). #>
    param([Parameter(Mandatory)][ValidateSet('code', 'templates')][string]$Kind, [Parameter(Mandatory)][string]$Licence,
          [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [AllowEmptyString()][string]$RunningVersion = '', [switch]$FeatureUpdatesOff)
    $b = [ordered]@{ kind = $Kind; licence = $Licence; ring = $Ring }
    $rv = "$RunningVersion".Trim()
    if ($FeatureUpdatesOff) {
        $offRv = ConvertTo-SIInvardiaRunningVersion $RunningVersion
        if (-not $offRv) { throw 'updates are switched off and the version this install runs could not be read: no update call is made' }
        $b['featureUpdatesOff'] = $true; $b['runningVersion'] = $offRv
    } elseif ($Kind -eq 'code' -and $rv -match '^\d{1,12}(\.\d{1,12}){2,3}$') { $b['runningVersion'] = $rv }
    $b | ConvertTo-Json -Compress
}

function ConvertTo-SIInvardiaRunningVersion {
    <# PURE. #1722 (framework UPDATE-1.6 (g)): the version this install runs as an update call with updates switched off sends it:
       the release it names ('3.1.106', an image patch '3.1.106.2', 'v3.1.106', '3.1.106-dev' -> 3.1.106) in the shape Invardia
       reads (x.y.z or x.y.z.N; the parts no longer than Invardia takes). '' = none readable: no call is made with the field. #>
    param([AllowNull()][AllowEmptyString()][string]$Version)
    $m = [regex]::Match("$Version".Trim(), '^v?([0-9]+(?:\.[0-9]+){2,3})(?![0-9.])')
    if (-not $m.Success) { return '' }
    $v = $m.Groups[1].Value
    if ($v -notmatch '^\d{1,4}\.\d{1,4}\.\d{1,6}(\.\d{1,9})?$') { return '' }
    $v
}

function Test-SIInvardiaSendRunningVersion {
    <# PURE. Does the manifest pull carry runningVersion? -Value: the setting SI_Updater_SendRunningVersion; off / 0 / false / no = NO,
       anything else (absent included) = YES -- default ON since 3.1.87 (framework IMAGE-PATCH-FOR-RUNNING-CODE-1; Invardia
       confirmed its manifest side serves it). #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    -not ("$Value".Trim().ToLowerInvariant() -in @('off', '0', 'false', 'no'))
}

function ConvertTo-SIInvardiaPullRing {
    <# PURE. This environment's update ring as the pull sends it: 0..3 (number, '1', 'r1', 'ring 1'), else -1 (none / not a ring). #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [bool]) { return -1 }
    $t = ("$Value").Trim().ToLowerInvariant() -replace '^(ring\s*|r)', ''
    $n = 0
    if (-not [int]::TryParse($t, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return -1 }
    if ($n -lt 0 -or $n -gt 3) { return -1 }
    $n
}

function Test-SIInvardiaReleaseOfVersion {
    <#
        PURE. Does a release named -Released carry the code whose VERSION file says -Archive? Equal, or a BUILD of it:
        '<VERSION>.<build number>' (e.g. 3.0.0.202610061530). Ring 1 takes every build of the same VERSION, and Invardia
        keeps a version immutable, so each build is released under its own number (Publish-SIRelease.ps1 -Build).
    #>
    param([AllowEmptyString()][string]$Released, [AllowEmptyString()][string]$Archive)
    $r = "$Released".Trim(); $a = "$Archive".Trim()
    if (-not $r -or -not $a) { return $false }
    ($r -eq $a) -or ($r -match ('^' + [regex]::Escape($a) + '\.\d{1,14}$'))
}

function Get-SIInvardiaNoRingReason {
    <# PURE. Why no Pro pull is made when this environment has no update ring (UPDATE-1.7), in plain words. #>
    param([AllowNull()]$Ring)
    $what = if ($null -ne $Ring -and "$Ring".Trim()) { "'$Ring' is not 0, 1, 2 or 3" } else { 'none is set' }
    "this environment has no update ring ($what) -- no update is asked for until one is set. Pro: Invardia sets it, ask Invardia. Community: 'Update ring' on the Settings page, or setup\Set-SIInstallRing.ps1 -Ring <2 or 3>"
}

function ConvertFrom-SIInvardiaBase64 {
    <# PURE. Bytes from base64 OR base64url (padding optional). $null when it is neither. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $s = "$Text".Trim()
    if (-not $s) { return $null }
    $s = $s.Replace('-', '+').Replace('_', '/')
    while ($s.Length % 4) { $s += '=' }
    try { return , [Convert]::FromBase64String($s) } catch { return $null }
}

function Read-SIInvardiaDer {
    <# PURE. One DER TLV at -Offset: @{ Tag; Start (of the value); Length; Next }. Throws on a malformed length. #>
    param([Parameter(Mandatory)][byte[]]$Bytes, [int]$Offset = 0)
    $tag = $Bytes[$Offset]; $i = $Offset + 1
    $len = [int]$Bytes[$i]; $i++
    if ($len -band 0x80) {
        $n = $len -band 0x7F
        if ($n -lt 1 -or $n -gt 4) { throw 'unsupported DER length' }
        $len = 0
        for ($k = 0; $k -lt $n; $k++) { $len = ($len * 256) + [int]$Bytes[$i]; $i++ }
    }
    if ($i + $len -gt $Bytes.Length) { throw 'truncated DER' }
    [pscustomobject]@{ Tag = $tag; Start = $i; Length = $len; Next = ($i + $len) }
}

function Get-SIInvardiaDerInteger {
    param([byte[]]$Bytes, $Tlv)
    if ($Tlv.Tag -ne 0x02) { throw 'expected a DER INTEGER' }
    $start = $Tlv.Start; $len = $Tlv.Length
    while ($len -gt 1 -and $Bytes[$start] -eq 0) { $start++; $len-- }   # the sign byte is not part of the number
    $out = New-Object byte[] $len
    [Array]::Copy($Bytes, $start, $out, 0, $len)
    , $out
}

function ConvertFrom-SIInvardiaPublicKeyPem {
    <#
        PURE. RSAParameters (Modulus, Exponent) from a PEM public key: 'BEGIN PUBLIC KEY' (SubjectPublicKeyInfo) or
        'BEGIN RSA PUBLIC KEY' (PKCS#1). Parsed by hand: Windows PowerShell 5.1 has no ImportFromPem. Throws when unreadable.
    #>
    param([Parameter(Mandatory)][string]$Pem)
    $body = ($Pem -replace '-----[A-Z ]+-----', '' -replace '\s', '')
    $der = [Convert]::FromBase64String($body)
    $top = Read-SIInvardiaDer -Bytes $der -Offset 0
    if ($top.Tag -ne 0x30) { throw 'not a DER SEQUENCE' }
    $first = Read-SIInvardiaDer -Bytes $der -Offset $top.Start
    if ($first.Tag -eq 0x30) {
        # SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING { 0x00, RSAPublicKey } }
        $bits = Read-SIInvardiaDer -Bytes $der -Offset $first.Next
        if ($bits.Tag -ne 0x03) { throw 'expected a BIT STRING' }
        $rsaSeq = Read-SIInvardiaDer -Bytes $der -Offset ($bits.Start + 1)
    } else {
        $rsaSeq = $top
    }
    if ($rsaSeq.Tag -ne 0x30) { throw 'expected an RSAPublicKey SEQUENCE' }
    $n = Read-SIInvardiaDer -Bytes $der -Offset $rsaSeq.Start
    $e = Read-SIInvardiaDer -Bytes $der -Offset $n.Next
    $p = New-Object System.Security.Cryptography.RSAParameters
    $p.Modulus = Get-SIInvardiaDerInteger -Bytes $der -Tlv $n
    $p.Exponent = Get-SIInvardiaDerInteger -Bytes $der -Tlv $e
    $p
}

function ConvertFrom-SIInvardiaKeyEntry {
    <#
        PURE. One trusted-key entry -> @{ KeyId; Parameters (RSAParameters); Thumbprint; KeySize; Subject; NotAfter }. Accepts
        { keyId, certificateB64 [, thumbprint -- must match] } (Invardia's public certificate, base64 DER), { keyId, jwk: { kty RSA,
        n, e } } (the shape GET /api/updates/keys returns), { keyId, publicKeyPem } or { keyId, modulus, exponent }.
        Throws with the reason when the entry is unusable.
    #>
    param([Parameter(Mandatory)]$Entry)
    $id = "$($Entry.keyId)".Trim()
    if (-not $id) { throw 'an entry has no keyId' }
    $p = New-Object System.Security.Cryptography.RSAParameters
    $has = { param($o, $n) $o -and $o.PSObject.Properties[$n] -and "$($o.$n)".Trim() }
    $thumb = ''
    if (& $has $Entry 'certificateB64') {
        # Invardia's public CERTIFICATE (base64 DER): its RSA public key, and its thumbprint must be the one recorded with it.
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String(("$($Entry.certificateB64)" -replace '\s', '')))
        $thumb = $cert.Thumbprint.ToUpperInvariant()
        if ((& $has $Entry 'thumbprint') -and ("$($Entry.thumbprint)" -replace '\s', '').ToUpperInvariant() -ne $thumb) { throw ("key '{0}': the certificate's thumbprint {1} is not the one recorded with it" -f $id, $thumb) }
        $rk = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
        if (-not $rk) { throw ("key '{0}': the certificate carries no RSA public key" -f $id) }
        $p = $rk.ExportParameters($false)
    } elseif (& $has $Entry 'jwk') {
        $j = $Entry.jwk
        if ((& $has $j 'kty') -and "$($j.kty)" -ne 'RSA') { throw ("key '{0}' is not an RSA key" -f $id) }
        $p.Modulus = ConvertFrom-SIInvardiaBase64 "$($j.n)"; $p.Exponent = ConvertFrom-SIInvardiaBase64 "$($j.e)"
    } elseif (& $has $Entry 'publicKeyPem') {
        $p = ConvertFrom-SIInvardiaPublicKeyPem -Pem "$($Entry.publicKeyPem)"
    } elseif ((& $has $Entry 'modulus') -and (& $has $Entry 'exponent')) {
        $p.Modulus = ConvertFrom-SIInvardiaBase64 "$($Entry.modulus)"; $p.Exponent = ConvertFrom-SIInvardiaBase64 "$($Entry.exponent)"
    } else { throw ("key '{0}' has no jwk, publicKeyPem or modulus/exponent" -f $id) }
    if (-not $p.Modulus -or -not $p.Exponent -or $p.Modulus.Length -lt 256) { throw ("key '{0}' is not a usable RSA public key of at least 2048 bits" -f $id) }
    [pscustomobject]@{ KeyId = $id; Parameters = $p; Thumbprint = $thumb; KeySize = ($p.Modulus.Length * 8)
                       Subject = $(if (& $has $Entry 'subject') { "$($Entry.subject)" } else { '' }); NotAfter = $(if (& $has $Entry 'notAfter') { $na = $Entry.notAfter; if ($na -is [datetime]) { $na.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { "$na" } } else { '' }) }
}

function Get-SIInvardiaTrustedKeys {
    <#
        The trusted update-signing keys EMBEDDED in this release (-Path, default SI-InvardiaUpdateKeys.json next to this file).
        Returns @{ Keys; Problems }. An unreadable file or entry is a problem, never a trusted key. Never throws.
    #>
    param([string]$Path = $script:SIInvardiaUpdateKeysFile)
    $keys = New-Object System.Collections.Generic.List[object]
    $problems = New-Object System.Collections.Generic.List[string]
    try {
        if (-not (Test-Path -LiteralPath $Path)) { $problems.Add('the trusted update-signing key list is not in this release') }
        else {
            $doc = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop
            foreach ($e in @($doc.keys | Where-Object { $_ })) {
                try { $keys.Add((ConvertFrom-SIInvardiaKeyEntry -Entry $e)) } catch { $problems.Add($_.Exception.Message) }
            }
        }
    } catch { $problems.Add(('the trusted update-signing key list cannot be read: {0}' -f $_.Exception.Message)) }
    [pscustomobject]@{ Keys = $keys.ToArray(); Problems = $problems.ToArray() }
}

function Test-SIInvardiaManifestSignature {
    <#
        PURE. The signature over the base64-DECODED manifest bytes (RS256, UPDATE-1.2), against the trusted key named by keyId. Then the
        manifest is decoded FROM manifestB64 -- the unsigned 'manifest' object in the answer is never used.
        Returns @{ Ok; Reason; Manifest }. Never throws.
    #>
    param([AllowNull()][string]$ManifestB64, [AllowNull()][string]$Signature, [AllowNull()][string]$KeyId, [AllowNull()][object[]]$TrustedKeys)
    $no = { param($why) [pscustomobject]@{ Ok = $false; Reason = $why; Manifest = $null } }
    $trusted = @($TrustedKeys | Where-Object { $_ })
    if (-not $trusted.Count) { return (& $no 'no trusted update-signing keys are embedded in this release -- every manifest is refused until Invardia''s public keys are added to engine/_shared/SI-InvardiaUpdateKeys.json') }
    if (-not "$ManifestB64".Trim()) { return (& $no 'the answer carries no manifestB64') }
    $sig = ConvertFrom-SIInvardiaBase64 $Signature
    if (-not $sig) { return (& $no 'the answer carries no readable signature') }
    $key = @($trusted | Where-Object { $_.KeyId -ceq "$KeyId".Trim() }) | Select-Object -First 1
    if (-not $key) { return (& $no ("the manifest is signed with key '{0}', which is not a trusted update-signing key" -f "$KeyId".Trim())) }
    $bytes = ConvertFrom-SIInvardiaBase64 $ManifestB64
    if (-not $bytes) { return (& $no 'the answer''s manifestB64 is not base64') }
    $ok = $false
    $rsa = $null
    try {
        $rsa = [System.Security.Cryptography.RSA]::Create()
        $rsa.ImportParameters($key.Parameters)
        # #270: over the base64-DECODED manifest bytes (UPDATE-1.2, the framework verifier's rule, live-proven by PIM). Until
        # 2026-10-04 this verified the base64 TEXT, which would have refused every real Invardia manifest.
        $ok = $rsa.VerifyData([byte[]]$bytes, $sig,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } catch { $ok = $false } finally { if ($rsa) { $rsa.Dispose() } }
    if (-not $ok) { return (& $no ("the manifest's signature does NOT verify against trusted key '{0}' -- it was changed or not signed by Invardia" -f $key.KeyId)) }
    $m = $null
    $mText = [System.Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
    # framework VENDOR-ONLY-PART-1 (4): a ring manifest is PLAIN JSON (one object). A signed vendor manifest (its bytes start with
    # the line 'invardia-vendor-part/1') or anything else signed with the same key is never taken as a code / template manifest.
    if (-not $mText.TrimStart().StartsWith('{')) { return (& $no 'the signed manifest is not a JSON object') }
    try { $m = $mText | ConvertFrom-Json -ErrorAction Stop } catch { $m = $null }
    if ($null -eq $m) { return (& $no 'the signed manifest is not JSON') }
    if ($m -isnot [System.Management.Automation.PSCustomObject]) { return (& $no 'the signed manifest is not a JSON object') }
    [pscustomobject]@{ Ok = $true; Reason = ''; Manifest = $m }
}

function Compare-SIInvardiaVersion {
    <# PURE. -1 / 0 / 1, numeric per part (64-bit: a template pack version carries a yyyyMMddHHmm part). #>
    param([AllowEmptyString()][string]$A, [AllowEmptyString()][string]$B)
    $pa = @("$A".Trim().Split('.') | Where-Object { $_ -ne '' }); $pb = @("$B".Trim().Split('.') | Where-Object { $_ -ne '' })
    for ($i = 0; $i -lt [Math]::Max($pa.Count, $pb.Count); $i++) {
        $x = [long]0; $y = [long]0
        if ($i -lt $pa.Count) { [void][long]::TryParse($pa[$i], [ref]$x) }
        if ($i -lt $pb.Count) { [void][long]::TryParse($pb[$i], [ref]$y) }
        if ($x -ne $y) { if ($x -lt $y) { return -1 } else { return 1 } }
    }
    0
}

function Test-SIInvardiaSameMajor {
    <# PURE. #919 (3): do -Running and -Offered share their MAJOR (the first number)? The MAJOR only -- 3.0.1 and
       3.0.0.202610272235 do, 2.2.460 and 3.0.1 do not. $null when either is not a version. #>
    param([AllowNull()][AllowEmptyString()][string]$Running, [AllowNull()][AllowEmptyString()][string]$Offered)
    $a = [regex]::Match("$Running".Trim(), '^v?(\d+)(\.|$)'); $b = [regex]::Match("$Offered".Trim(), '^v?(\d+)(\.|$)')
    if (-not $a.Success -or -not $b.Success) { return $null }
    ([long]$a.Groups[1].Value -eq [long]$b.Groups[1].Value)
}

function Get-SIInvardiaArchiveName {
    <# PURE. The file a manifest names (archive), when it is a plain file name; else the contract's default name. #>
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Version, [AllowNull()][string]$Archive)
    $a = "$Archive".Trim()
    if ($a -and $a -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' -and $a -notmatch '\.\.') { return $a }
    if ($Kind -eq 'templates') { return ('{0}-templates-{1}.json' -f $script:SIInvardiaUpdateProduct, $Version) }
    '{0}-src-{1}.zip' -f $script:SIInvardiaUpdateProduct, $Version
}

function Test-SIInvardiaManifestContent {
    <#
        PURE. A VERIFIED manifest against what was asked and what this install applied. Returns @{ Action; Reason; Sequence;
        ManualStep }: update | current (this sequence is applied already) | hold (manualStep set, not accepted) | refused.
          * product securityinsight and the kind asked for; ring, sequence, version, sha256 and size well formed;
          * -Ring (0-3, UPDATE-1.7): the signed ring must be the one this environment asked for (the update pull always
            passes this environment's ring; -1 is only for reading a manifest's content for display);
          * a sequence LOWER than -AppliedSequence is refused (replay); -1 = nothing applied yet;
          * manualStep set = hold, unless -AcceptManualStepSequence names exactly this sequence.
          * CR3 (#657, framework 12.11e item 2) A PRE-RELEASE WAVE NEVER MOVES AN INSTALL BACK: when the code this install
            applied came from a wave (-AppliedWave, version -AppliedVersion) and the ring's manifest (no wave) has a LOWER
            sequence, it is not refused as a replay: an older or equal version = 'current' (the install keeps the wave's
            version until its ring reaches it); a newer one = 'update'.
    #>
    param([Parameter(Mandatory)]$Manifest, [Parameter(Mandatory)][string]$Kind, [long]$AppliedSequence = -1, [long]$AcceptManualStepSequence = -1,
          # minFromVersion newer than this (when known) = hold (UPDATE-1.2, #270)
          [AllowEmptyString()][string]$RunningVersion = '', [int]$Ring = -1,
          # CR3: the wave of the applied code ('' = none) and its version
          [AllowEmptyString()][string]$AppliedWave = '', [AllowEmptyString()][string]$AppliedVersion = '')
    $out = { param($a, $why, $seq = -1, $ms = '') [pscustomobject]@{ Action = $a; Reason = $why; Sequence = [long]$seq; ManualStep = $ms } }
    $prop = { param($n) if ($Manifest.PSObject.Properties[$n]) { $Manifest.$n } else { $null } }
    # framework VENDOR-ONLY-PART-1 (4): a ring manifest carries no 'schema' field (the vendor part's manifest does: vendor-part/1)
    if ($Manifest.PSObject.Properties['schema']) { return (& $out 'refused' ("the signed manifest carries a 'schema' field ('{0}') -- it is not a {1} manifest" -f (& $prop 'schema'), $Kind)) }
    if ("$(& $prop 'product')" -ne $script:SIInvardiaUpdateProduct) { return (& $out 'refused' ("the manifest is for product '{0}', not {1}" -f (& $prop 'product'), $script:SIInvardiaUpdateProduct)) }
    if ("$(& $prop 'kind')" -ne $Kind) { return (& $out 'refused' ("the manifest is for kind '{0}', not '{1}'" -f (& $prop 'kind'), $Kind)) }
    $seq = [long]-1
    if (-not [long]::TryParse("$(& $prop 'sequence')", [ref]$seq) -or $seq -lt 0) { return (& $out 'refused' 'the manifest has no usable sequence') }
    # (PowerShell names are case-blind: the manifest's ring is $mRing, the ring asked for is -Ring)
    $mRing = 0
    if (-not [int]::TryParse("$(& $prop 'ring')", [ref]$mRing) -or $mRing -lt 0) { return (& $out 'refused' $(if ($Ring -ge 0) { "the manifest names no ring (this environment asked for ring $Ring)" } else { 'the manifest has no usable ring' })) }
    if ($Ring -ge 0 -and $mRing -ne $Ring) { return (& $out 'refused' ("the manifest is for ring {0}, not ring {1} that this environment asked for" -f $mRing, $Ring)) }
    $ver = "$(& $prop 'version')".Trim()
    if ($ver -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { return (& $out 'refused' ("the manifest names '{0}', which is not a version" -f $ver)) }
    if ("$(& $prop 'sha256')".Trim() -notmatch '^[0-9a-fA-F]{64}$') { return (& $out 'refused' 'the manifest has no usable SHA-256') }
    $size = [long]0
    if (-not [long]::TryParse("$(& $prop 'size')", [ref]$size) -or $size -le 0) { return (& $out 'refused' 'the manifest has no usable size') }
    $waveOk = $false
    if ($AppliedSequence -ge 0 -and $seq -lt $AppliedSequence) {
        # CR3: after a pre-release wave the ring's own manifest may carry a lower sequence -- never a replay, never a step back
        $mWave = "$(& $prop 'wave')".Trim()
        if ("$AppliedWave".Trim() -and -not $mWave -and "$AppliedVersion".Trim()) {
            if ((Compare-SIInvardiaVersion $ver $AppliedVersion) -le 0) {
                $why = if ((Compare-SIInvardiaVersion $ver $AppliedVersion) -eq 0) { "ring {0} now has {1} {2}, the version this install took early in the pre-release wave '{3}' -- the wave has ended for this install" -f $mRing, $Kind, $ver, $AppliedWave }
                       else { "this install keeps {0} {1} from the pre-release wave '{2}': ring {3} names {4} (sequence {5}), and an install is never moved back -- it follows its ring again once the ring reaches {1}" -f $Kind, $AppliedVersion, $AppliedWave, $mRing, $ver, $seq }
                return (& $out 'current' $why $seq)
            }
            $waveOk = $true
        }
        if (-not $waveOk) { return (& $out 'refused' ("the manifest's sequence {0} is LOWER than the {1} this install applied -- an old manifest is never applied again" -f $seq, $AppliedSequence) $seq) }
    }
    $ms = "$(& $prop 'manualStep')".Trim()
    if ($ms -and $AcceptManualStepSequence -ne $seq) {
        return (& $out 'hold' ("HELD: {0} {1} (sequence {2}) needs a manual step first: {3}" -f $Kind, $ver, $seq, $ms) $seq $ms)
    }
    if ($AppliedSequence -ge 0 -and $seq -eq $AppliedSequence) { return (& $out 'current' ("{0} {1} (sequence {2}) is applied already" -f $Kind, $ver, $seq) $seq $ms) }
    $mf = "$(& $prop 'minFromVersion')".Trim()
    if ($mf -and "$RunningVersion".Trim() -and (Compare-SIInvardiaVersion "$RunningVersion" $mf) -lt 0) {
        return (& $out 'hold' ("HELD: {0} {1} (sequence {2}) needs at least {3} -- this install runs {4}" -f $Kind, $ver, $seq, $mf, "$RunningVersion".Trim()) $seq $ms)
    }
    # #919 (3) / (4): a MAJOR version is never an update (v3 is installed side by side): code of another major than the one this
    # install runs is refused (after the holds: a minFromVersion hold says it first) -- the MAJOR only is compared (3.0.1 after 3.0.0.<build> is an update; 2.2 -> 3.x never is)
    if ($Kind -eq 'code' -and "$RunningVersion".Trim()) {
        # an OLDER major (the vendor's roll-back) goes on to the forward-only rules below; a NEWER major is never an update
        $mj = Test-SIInvardiaSameMajor -Running "$RunningVersion" -Offered $ver
        if ($mj -eq $false -and [long]([regex]::Match($ver, '^\d+').Value) -gt [long]([regex]::Match("$RunningVersion".Trim(), '\d+').Value)) { return (& $out 'refused' ("{0} {1} is another major version than the {2} this install runs -- a major version is never an update (installed side by side)" -f $Kind, $ver, "$RunningVersion".Trim()) $seq) }
    }
    & $out 'update' ("ring {0} has {1} {2} (sequence {3})" -f $mRing, $Kind, $ver, $seq) $seq $ms
}

function Get-SIInvardiaFileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try { $b = $sha.ComputeHash($fs) } finally { $fs.Dispose(); $sha.Dispose() }
    -join ($b | ForEach-Object { $_.ToString('x2') })
}

# =====================================================================================================================
#  HTTP (the default seams)
# =====================================================================================================================
function Get-SIInvardiaRetryAfter {
    <# Seconds from a Retry-After header (delta seconds or an HTTP date), 0 when absent. #>
    param($Response)
    $ra = 0
    try {
        if ($Response -is [System.Net.WebResponse]) {
            $h = [string]$Response.Headers['Retry-After']
            if (-not [int]::TryParse($h, [ref]$ra)) { $d = [datetime]::MinValue; if ([datetime]::TryParse($h, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { $ra = [int][Math]::Max(0, ($d - [datetime]::UtcNow).TotalSeconds) } }
        } elseif ($Response.Headers.RetryAfter) {
            # (PowerShell unwraps the Nullables: .Delta IS the TimeSpan and .Date the DateTimeOffset -- never .Value)
            if ($null -ne $Response.Headers.RetryAfter.Delta) { $ra = [int]([TimeSpan]$Response.Headers.RetryAfter.Delta).TotalSeconds }
            elseif ($null -ne $Response.Headers.RetryAfter.Date) { $ra = [int][Math]::Max(0, (([DateTimeOffset]$Response.Headers.RetryAfter.Date).UtcDateTime - [datetime]::UtcNow).TotalSeconds) }
        }
    } catch { }
    $ra
}

function Invoke-SIInvardiaUpdateHttp {
    <#
        One POST with a JSON body and, when given, the install key in its header (-KeyHeader; the key claim sends none).
        It never follows an answer that sends it on (3xx = the status): the key would go to that server too.
        Returns @{ Status (0 = no answer); Body; RetryAfter; RetryAfterHeader (the header as sent, for Invoke-SIInvardiaRetry);
        Error }; never throws. Headers are not part of exception text, and the error text is scrubbed anyway.
    #>
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$Body, [AllowEmptyString()][string]$InstallKey,
          [string]$KeyHeader = $script:SIInvardiaUpdateKeyHeader, [int]$TimeoutSec = 60,
          # Invardia S16: the install's lasting id -> X-Invardia-Install-Id, only when it is a GUID (the manifest pull passes
          # it; the key claim never does); '' = no header
          [AllowNull()][AllowEmptyString()][string]$InstallId = '')
    $h = @{ Accept = 'application/json' }
    if ($InstallKey) { $h[$KeyHeader] = $InstallKey }
    $h = Add-SIInvardiaInstallIdHeader -Headers $h -InstallId $InstallId
    try {
        $r = Invoke-WebRequest -Method Post -Uri $Uri -Headers $h -Body $Body -ContentType 'application/json' -UseBasicParsing -TimeoutSec $TimeoutSec -MaximumRedirection 0 -ErrorAction Stop
        $content = $r.Content; if ($content -is [byte[]]) { $content = [System.Text.Encoding]::UTF8.GetString($content) }
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Body = [string]$content; RetryAfter = 0; RetryAfterHeader = ''; Error = '' }
    } catch {
        $resp = $null; try { $resp = $_.Exception.Response } catch { }
        if (-not $resp) { return [pscustomobject]@{ Status = 0; Body = ''; RetryAfter = 0; RetryAfterHeader = ''; Error = (Hide-SIInvardiaSecret "$($_.Exception.Message)" -Secret $InstallKey) } }
        $code = 0; try { $code = [int]$resp.StatusCode } catch { }
        $text = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $text = [string]$_.ErrorDetails.Message }
        elseif ($resp -is [System.Net.WebResponse]) { try { $sr = New-Object System.IO.StreamReader($resp.GetResponseStream()); $text = $sr.ReadToEnd(); $sr.Close() } catch { } }
        return [pscustomobject]@{ Status = $code; Body = (Hide-SIInvardiaSecret $text -Secret $InstallKey); RetryAfter = (Get-SIInvardiaRetryAfter $resp); RetryAfterHeader = (Get-SIInvardiaRetryAfterHeader $resp); Error = "HTTP $code" }
    }
}

function Invoke-SIInvardiaUpdateDownload {
    <# GET the download URL to a file. Returns @{ Status; Error }; never throws, and the URL's token is never in Error. #>
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$OutFile, [int]$TimeoutSec = 600)
    try {
        $r = Invoke-WebRequest -Method Get -Uri $Uri -OutFile $OutFile -PassThru -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Error = '' }
    } catch {
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        return [pscustomobject]@{ Status = $code; Error = (Hide-SIInvardiaSecret "$($_.Exception.Message)" -Secret $Uri) }
    }
}

# =====================================================================================================================
#  The pull
# =====================================================================================================================
function Get-SIInvardiaManifestWave {
    <# PURE. CR3 (#657): the signed manifest's "wave" (a name; an object's name) -- trimmed, at most 60 safe characters; '' = none. #>
    param([AllowNull()]$Manifest)
    if ($null -eq $Manifest -or -not $Manifest.PSObject.Properties['wave'] -or $null -eq $Manifest.wave) { return '' }
    $w = $Manifest.wave
    if (-not ($w -is [string]) -and $w.PSObject.Properties['name']) { $w = $w.name }
    $v = ("$w" -replace '[\r\n\t]+', ' ').Trim()
    if ($v -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,59}$') { return '' }
    $v
}

function Get-SIInvardiaManifestLane {
    <# PURE. #1722 (framework UPDATE-1.6 (g)): 'security' when the SIGNED manifest's lane is exactly that text; everything else --
       no lane, another value, another type -- is a feature release: ''. #>
    param([AllowNull()]$Manifest)
    if ($null -eq $Manifest -or -not $Manifest.PSObject.Properties['lane'] -or -not ($Manifest.lane -is [string])) { return '' }
    if ($Manifest.lane -ceq 'security') { 'security' } else { '' }
}

function Get-SIInvardiaCodeOf {
    <# PURE. #1722: the code version a release names -- its first three parts ('3.1.107.2', an image patch, -> '3.1.107'); '' = none. #>
    param([AllowNull()][AllowEmptyString()][string]$Version)
    $m = [regex]::Match("$Version".Trim(), '^v?([0-9]+\.[0-9]+\.[0-9]+)(?:\.[0-9]+)?(?![0-9.])')
    if ($m.Success) { $m.Groups[1].Value } else { '' }
}

function Get-SIInvardiaSecurityVersionAfter {
    <# PURE. #1722 (framework UPDATE-1.6 (g)): the kind state's securityVersion once -Result is APPLIED. A release whose SIGNED manifest
       says lane "security" = its version; an image patch of the version taken as a security release (the same x.y.z) keeps it;
       any other release = '' (the install no longer runs a security release it took). #>
    param([Parameter(Mandatory)]$Result, [AllowEmptyString()][AllowNull()][string]$Before = '')
    $v = "$($Result.Version)".Trim()
    $lane = if ($Result.PSObject.Properties['Lane']) { "$($Result.Lane)" } elseif ($Result.PSObject.Properties['Manifest']) { Get-SIInvardiaManifestLane $Result.Manifest } else { '' }
    if ($lane -ceq 'security' -and $v) { return $v }
    $b = "$Before".Trim()
    if ($b -and $v -and (Get-SIInvardiaCodeOf $v) -and (Get-SIInvardiaCodeOf $v) -eq (Get-SIInvardiaCodeOf $b)) { return $b }
    ''
}

function New-SIInvardiaManifestResult {
    param([string]$Kind, [string]$Action, [string]$Reason, [int]$StatusCode = 0, [int]$RetryAfter = 0, $Manifest = $null, [string]$KeyId = '',
          [string]$DownloadUrl = '', [long]$Sequence = -1, [string]$ManualStep = '', [string[]]$Fields = @(),
          # the SIGNED manifest as it came (base64 + signature): kept with a staged template pack, so the install job checks it again
          [string]$ManifestB64 = '', [string]$Signature = '')
    [pscustomobject]@{
        Kind = $Kind; Action = $Action; Ok = ($Action -in @('update', 'current')); Reason = $Reason; StatusCode = $StatusCode; RetryAfter = $RetryAfter
        Manifest = $Manifest; KeyId = $KeyId; Sequence = $Sequence; ManualStep = $ManualStep; Fields = $Fields
        ManifestB64 = $ManifestB64; Signature = $Signature
        Version = $(if ($Manifest -and $Manifest.PSObject.Properties['version']) { "$($Manifest.version)" } else { '' })
        Ring = $(if ($Manifest -and $Manifest.PSObject.Properties['ring']) { $Manifest.ring } else { $null })
        # CR3 (#657): the pre-release wave Invardia served this manifest for ('' = the ring's own release)
        Wave = (Get-SIInvardiaManifestWave $Manifest)
        # #1722: 'security' = a security release (started at the next 15-minute check where updates are on); '' = a feature release
        Lane = (Get-SIInvardiaManifestLane $Manifest)
        # the 15-minute download link: used by Save-SIInvardiaUpdateFile, never printed (Hide-SIInvardiaSecret drops its token)
        DownloadUrl = $DownloadUrl
    }
}

function Request-SIInvardiaManifest {
    <#
        Ask Invardia for this install's manifest of -Kind, verify it, and decide. NEVER throws.
        The install key and the licence text come from -InstallKey / -Licence, else from the install's Key Vault through
        -Seams.ReadSecret (SI-Invardia-InstallKey, SI-License).
        -Seams (hashtable of scriptblocks, all optional except ReadSecret when the key / licence are not given):
          Http        { param($Uri, $Body, $InstallKey, $KeyHeader, $InstallId) } -> @{ Status; Body; RetryAfter; Error }   (default Invoke-SIInvardiaUpdateHttp)
                      -- through Invoke-SIInvardiaRetry (SI-InvardiaRetry.ps1): a 503 / 429 is asked again, at most 3 attempts
          RetrySleep  { param($Seconds) } the wait between those attempts (default Start-Sleep)
          ReadSecret  { param($Name) } -> text or $null
        -InstallId (Invardia S16): the install's LASTING id; not given = read (only) from SI-InstallId through ReadSecret.
        A GUID goes as X-Invardia-Install-Id; none / not a GUID / unreadable = no header (the pull itself is unchanged).
          TrustedKeys { } -> @(@{ KeyId; Parameters })     (default: the embedded SI-InvardiaUpdateKeys.json)
        Returns New-SIInvardiaManifestResult. Action:
          update | current | hold | none (204) | refused | unauthorized (401) | forbidden (403) | notfound (404) |
          invalid (422) | waiting (429) | network (no answer / 5xx) | off (no install key, licence or ring) | error
        -Ring: this environment's OWN update ring (0-3; UPDATE-1.7). Sent with the pull; the signed manifest must name it.
        None (or not a ring) = no pull at all, Action 'off', and the reason says so.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('code', 'templates')][string]$Kind,
        [System.Collections.IDictionary]$Seams = @{},
        [string]$BaseUrl,
        [long]$AppliedSequence = -1,
        [long]$AcceptManualStepSequence = -1,
        [string]$InstallKey,
        [string]$Licence,
        # The updates endpoint + header the key claim returned (Get-SIInvardiaUpdatesEndpoint); empty = the frozen defaults.
        [string]$ManifestUri,
        [string]$KeyHeader,
        # The version this install runs (kind code): a manifest whose minFromVersion is newer HOLDS (UPDATE-1.2).
        [AllowEmptyString()][string]$RunningVersion = '',
        # UPDATE-1.7: this environment's own ring (cfg.InstallState 'Ring'); none = no pull
        [AllowNull()]$Ring = $null,
        [int]$TimeoutSec = 60,
        # CR3 (#657): the wave of the code this install applied ('' = none) and its version -- never moved back after a wave
        [AllowEmptyString()][string]$AppliedWave = '',
        [AllowEmptyString()][string]$AppliedVersion = '',
        # Invardia S16: the install's lasting id (SI-InstallId); not given = read through -Seams.ReadSecret
        [AllowNull()][AllowEmptyString()][string]$InstallId,
        # the attempts on a 503 / 429 (Invoke-SIInvardiaRetry; 1-3): 1 = asked once -- the pipeline runner's wake-up, which
        # must not wait before its run (its next wake-up asks again)
        [ValidateRange(1, 3)][int]$MaxAttempts = 3,
        # #1722 (framework UPDATE-1.6 (g)): the customer switched updates off -- the pull carries featureUpdatesOff: true and the
        # runningVersion; Invardia answers only with this ring's security release newer than it (or the signed rollback from one),
        # else 204. No readable running version = NO call: Action 'off', said in one line, nothing installed.
        [switch]$FeatureUpdatesOff
    )
    $key = $InstallKey
    if ($FeatureUpdatesOff -and ($Kind -ne 'code' -or -not (ConvertTo-SIInvardiaRunningVersion $RunningVersion))) {
        $why = if ($Kind -ne 'code') { 'updates are switched off: no template pack is asked for (only a security release of the code is installed)' }
               else { 'updates are switched off and the version this install runs could not be read -- Invardia is not asked for a security release, and nothing is installed; the next run reads it again' }
        return (New-SIInvardiaManifestResult -Kind $Kind -Action 'off' -Reason $why)
    }
    try {
        $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl
        if (-not "$KeyHeader".Trim()) { $KeyHeader = $script:SIInvardiaUpdateKeyHeader }
        if ("$ManifestUri".Trim() -and "$ManifestUri".Trim() -notmatch '^https://[^/\s]+/') { $ManifestUri = '' }
        if (-not "$ManifestUri".Trim()) { $ManifestUri = Get-SIInvardiaManifestUri -BaseUrl $base }
        if (-not "$key".Trim() -and $Seams['ReadSecret']) { try { $key = [string](& $Seams.ReadSecret $script:SIInvardiaUpdateSecretKey) } catch { $key = '' } }
        $key = "$key".Trim()
        if (-not $key) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'off' -Reason ("no Invardia install key in the install's Key Vault ({0}) -- the updater claims one on its next run" -f $script:SIInvardiaUpdateSecretKey)) }
        if (-not (Test-SIInvardiaInstallKeyFormat $key)) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'off' -Reason ("the Invardia install key in {0} is not an install key (it must start with inv-)" -f $script:SIInvardiaUpdateSecretKey)) }
        $lic = $Licence; $licUnread = ''   # a licence that could not be read is told as that, never as none
        if (-not "$lic".Trim() -and $Seams['ReadSecret']) { try { $lic = [string](& $Seams.ReadSecret $script:SIInvardiaUpdateSecretLicence) } catch { $lic = ''; $licUnread = ("$($_.Exception.Message)" -split "`n")[0].Trim() } }
        if ($licUnread) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'off' -Reason ("the SecurityInsight Pro licence could not be read from the install's Key Vault ({0}) -- updates from Invardia need it, so nothing was asked; the next run reads it again" -f $licUnread)) }
        if (-not "$lic".Trim()) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'off' -Reason 'no SecurityInsight Pro licence is installed -- updates from Invardia need one') }
        $ringN = ConvertTo-SIInvardiaPullRing $Ring
        if ($ringN -lt 0) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'off' -Reason (Get-SIInvardiaNoRingReason -Ring $Ring)) }

        # Trusted keys BEFORE the network: an empty list refuses everything, so there is nothing to ask for.
        $trusted = if ($Seams['TrustedKeys']) { @(& $Seams.TrustedKeys) } else { $tk = Get-SIInvardiaTrustedKeys; @($tk.Keys) }
        if (-not @($trusted | Where-Object { $_ }).Count) {
            return (New-SIInvardiaManifestResult -Kind $Kind -Action 'refused' -Reason 'no trusted update-signing keys are embedded in this release -- every manifest is refused until Invardia''s public keys are added to engine/_shared/SI-InvardiaUpdateKeys.json')
        }

        # Invardia S16: the lasting id, READ ONLY (never created by the pull); '' = no header
        $iid = if ($PSBoundParameters.ContainsKey('InstallId')) { ConvertTo-SIInvardiaInstallId $InstallId } elseif ($Seams['ReadSecret'] -or $Seams['ReadVersions']) { Get-SIInvardiaInstallId -ReadSecret $Seams['ReadSecret'] -ReadVersions $Seams['ReadVersions'] } else { '' }
        $http = if ($Seams['Http']) { $Seams['Http'] } else { { param($u, $b, $k, $hn, $id) Invoke-SIInvardiaUpdateHttp -Uri $u -Body $b -InstallKey $k -KeyHeader $hn -InstallId $id -TimeoutSec $TimeoutSec } }
        # 503 / 429: asked again after Retry-After (up to 120 s, 30 s without one; above 120 s or unreadable: given up -- the next scheduled check
        # applies), at most -MaxAttempts; then the last answer decides below exactly as before. The pull is a READ -- Invardia
        # changes nothing for it -- so asking again doubles nothing.
        # the running code version goes unless the setting SI_Updater_SendRunningVersion is off (default ON since 3.1.87; DATA-SI3-B011:
        # never the job's environment; -Seams.SendRunningVersion: tests)
        $sendRv = if ($Seams.Contains('SendRunningVersion')) { [bool](& $Seams.SendRunningVersion) } else { Test-SIInvardiaSendRunningVersion -Value $(if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_SendRunningVersion' } else { [string]$global:SI_Updater_SendRunningVersion }) }
        # (#1722: with updates off the running version always goes, with featureUpdatesOff: true -- the contract needs both)
        $body0 = if ($FeatureUpdatesOff) { New-SIInvardiaManifestBody -Kind $Kind -Licence ([string]$lic) -Ring $ringN -RunningVersion $RunningVersion -FeatureUpdatesOff }
                 else { New-SIInvardiaManifestBody -Kind $Kind -Licence ([string]$lic) -Ring $ringN -RunningVersion $(if ($sendRv) { $RunningVersion } else { '' }) }
        $onWait = { param($st, $s, $n) if (Get-Command -Name Write-UpdLog -ErrorAction SilentlyContinue) { Write-UpdLog ("{0} manifest: Invardia answered {1} -- asked again in {2} s (attempt {3} of {4})" -f $Kind, $st, $s, ($n + 1), $MaxAttempts) } }
        $r = Invoke-SIInvardiaRetry -Call { & $http $ManifestUri $body0 $key $KeyHeader $iid } -Sleep $Seams['RetrySleep'] -OnWait $onWait -MaxAttempts $MaxAttempts
        $code = [int]$r.Status
        # Parsed RAW (downloadUrl carries its token); every text taken from it for a reason is scrubbed in $why.
        $body = [string]$r.Body
        $j = $null; if ($body.Trim()) { try { $j = $body | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
        $why = { $t = ''; if ($j) { foreach ($n in 'reason', 'error', 'message') { if ($j.PSObject.Properties[$n] -and "$($j.$n)".Trim()) { $t = "$($j.$n)".Trim(); break } } }; if ($t.Length -gt 300) { $t = $t.Substring(0, 297) + '...' }; Hide-SIInvardiaSecret $t -Secret $key }
        switch ($code) {
            200 { break }
            204 { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'none' -StatusCode 204 -Reason $(if ($FeatureUpdatesOff) { "no security release from Invardia for this install (ring {0}; it runs {1}) -- nothing to install" -f $ringN, (ConvertTo-SIInvardiaRunningVersion $RunningVersion) } else { "nothing is released for ring {0} ({1})" -f $ringN, $Kind })) }
            401 { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'unauthorized' -StatusCode 401 -Reason ("Invardia did not accept the install key{0} -- check {1} in the install's Key Vault, or ask Invardia support for a new one" -f $(if (& $why) { " ($(& $why))" } else { '' }), $script:SIInvardiaUpdateSecretKey)) }
            403 { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'forbidden' -StatusCode 403 -Reason ("Invardia refused the licence: {0}" -f $(if (& $why) { & $why } else { 'no reason given' }))) }
            404 { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'notfound' -StatusCode 404 -Reason 'Invardia does not know this product (404)') }
            422 {
                $fields = @(); try { $fields = @($j.fields | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.PSObject.Properties['field']) { "$($_.field)" } elseif ($_.PSObject.Properties['name']) { "$($_.name)" } else { ($_ | ConvertTo-Json -Compress) } }) } catch { }
                # UPDATE-1.7: Invardia answers 422 (fields ['ring']) to a pull without a usable ring
                $ringHint = if (-not $fields.Count -or @($fields | Where-Object { "$_" -match '(?i)\bring\b' }).Count) { " -- the pull must carry this environment's update ring (0-3); it sent ring $ringN" } else { '' }
                return (New-SIInvardiaManifestResult -Kind $Kind -Action 'invalid' -StatusCode 422 -Fields $fields -Reason ("Invardia refused the request as invalid; fields: {0}{1}" -f $(if ($fields.Count) { $fields -join ', ' } else { 'none named' }), $ringHint))
            }
            429 {
                # UPDATE-RETRY-AFTER-1 (round 2 of 3.1.83): no stored wait and never a guessed default -- the check is given up
                # and the next SCHEDULED check asks again; the Retry-After Invardia sent (0 = none) is only said
                $ra = 0; try { $ra = [int]$r.RetryAfter } catch { $ra = 0 }
                if ($ra -le 0) { $x = Get-SIInvardiaRetryAfterSeconds -RetryAfter (Get-SIInvardiaRetryAfterValue -Answer $r); $ra = $(if ($x -gt 0) { $x } else { 0 }) }
                return (New-SIInvardiaManifestResult -Kind $Kind -Action 'waiting' -StatusCode 429 -RetryAfter $ra -Reason ("Invardia asked to slow down -- asked again at the next scheduled check{0}" -f $(if ($ra -gt 0) { " (Invardia asked to wait $ra seconds)" } else { '' })))
            }
            0   { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'network' -Reason ("Invardia could not be reached: {0}" -f (Hide-SIInvardiaSecret ([string]$r.Error) -Secret $key))) }
            default {
                if ($code -ge 500) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'network' -StatusCode $code -Reason ("Invardia answered {0} -- tried again on a later run" -f $code)) }
                return (New-SIInvardiaManifestResult -Kind $Kind -Action 'error' -StatusCode $code -Reason ("Invardia answered {0}{1}" -f $code, $(if (& $why) { ": $(& $why)" } else { '' })))
            }
        }
        if (-not $j) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'refused' -StatusCode 200 -Reason 'the answer is not JSON') }
        $prop = { param($n) if ($j.PSObject.Properties[$n]) { [string]$j.$n } else { '' } }
        $sig = Test-SIInvardiaManifestSignature -ManifestB64 (& $prop 'manifestB64') -Signature (& $prop 'signature') -KeyId (& $prop 'keyId') -TrustedKeys $trusted
        if (-not $sig.Ok) { return (New-SIInvardiaManifestResult -Kind $Kind -Action 'refused' -StatusCode 200 -KeyId (& $prop 'keyId') -Reason $sig.Reason) }
        $chk = Test-SIInvardiaManifestContent -Manifest $sig.Manifest -Kind $Kind -AppliedSequence $AppliedSequence -AcceptManualStepSequence $AcceptManualStepSequence `
                    -RunningVersion $(if ($Kind -eq 'code') { $RunningVersion } else { '' }) -Ring $ringN -AppliedWave $AppliedWave -AppliedVersion $AppliedVersion
        $dl = & $prop 'downloadUrl'
        if ($chk.Action -eq 'update' -and $dl -notmatch '^https://[^/\s]+/') {
            return (New-SIInvardiaManifestResult -Kind $Kind -Action 'refused' -StatusCode 200 -Manifest $sig.Manifest -KeyId (& $prop 'keyId') -Sequence $chk.Sequence -Reason 'the answer carries no https download link')
        }
        New-SIInvardiaManifestResult -Kind $Kind -Action $chk.Action -StatusCode 200 -Manifest $sig.Manifest -KeyId (& $prop 'keyId') -DownloadUrl $dl `
            -Sequence $chk.Sequence -ManualStep $chk.ManualStep -Reason (Hide-SIInvardiaSecret $chk.Reason -Secret $key) `
            -ManifestB64 (& $prop 'manifestB64') -Signature (& $prop 'signature')
    } catch {
        New-SIInvardiaManifestResult -Kind $Kind -Action 'error' -Reason (Hide-SIInvardiaSecret ("the update check did not complete: {0}" -f $_.Exception.Message) -Secret $key)
    } finally { $key = $null }
}

# ---- RING-AUTHORITY-1 (framework; owner decision 2026-11-30 "Invardia's record (Recommended)") ----------------------------
# The ring a PRO install runs is Invardia's RECORD of it -- the same rule as PIM (Resolve-PimInvardiaRingAuthority) and EPS
# (Resolve-EpsUpdateRing). The updater asks POST /head WITHOUT a ring; Invardia answers for the recorded ring and names it.
# ONE RING (decided December 2026): Invardia cannot be reached (no answer / a timeout, 408, a 5xx other than 503) = the LAST ring
# Invardia gave this install, never the install's own setting; it never gave one = nothing is asked. No ring on record (409
# noRingOnRecord, or 422 { fields: ['ring'] }) = nothing is asked either: the install keeps the version it has and says so. A 503 or 429
# that UPDATE-RETRY-AFTER-1 gave up on is BUSY: this check is given up -- no repeat, no manifest pull, no further Invardia call
# (the same EFFECT as PIM-InvardiaUpdate.ps1, "a check already met a 503 / 429 makes no further Invardia call"; but where PIM
# labels a busy 503 'own', SI reports NO ring for the run and keeps the last ringSource, and SI records the check as
# 'waiting' where PIM records it as failed). Only a Retry-After Invardia SENT is said (RetryAfter; none = 0, never a guessed
# default) and no wait is stored: the next scheduled check asks again (UPDATE-RETRY-AFTER-1). 401 / 403 /
# 404 / any other refusal: nothing is pulled, never the own ring. A 200 without a usable ring (ring missing, not a JSON whole number
# 0-3) is MALFORMED: nothing ring-dependent changes this run, no fallback, no second call; said, asked again next run.
# The anonymous Community route is out of scope: it keeps its own choice.
function Get-SIInvardiaHeadUri {
    <# PURE. The head call's address beside the manifest address the install uses: <...>/securityinsight/head. #>
    param([Parameter(Mandatory)][string]$ManifestUri)
    if ($ManifestUri -match '/manifest$') { return ($ManifestUri -replace '/manifest$', '/head') }
    '{0}/head' -f $ManifestUri.TrimEnd('/')
}

function ConvertFrom-SIInvardiaHeadRing {
    <# PURE. The ring a /head 200 answer names: only a JSON WHOLE NUMBER 0-3 ([int] on PS 5.1, [long] on PS 7) is a ring;
       '1' (text), 1.5, 2.0, 4, -1, null, a missing ring and a body that is not JSON are all -1 (malformed). Returns
       @{ Ring (-1 = none); Kind (what it was, never the raw value) }. #>
    param([AllowNull()][AllowEmptyString()][string]$Body)
    $j = $null
    if ("$Body".Trim()) { try { $j = "$Body".TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
    if ($null -eq $j -or $j -is [string] -or $j -is [ValueType] -or $j -is [array]) { return [pscustomobject]@{ Ring = -1; Kind = 'an answer that is not a JSON object' } }
    if (-not $j.PSObject.Properties['ring']) { return [pscustomobject]@{ Ring = -1; Kind = 'no ring' } }
    $rv = $j.ring
    if (($rv -is [int] -or $rv -is [long]) -and $rv -ge 0 -and $rv -le 3) { return [pscustomobject]@{ Ring = [int]$rv; Kind = 'a ring' } }
    $kind = if ($null -eq $rv) { 'no ring' } elseif ($rv -is [string]) { 'a text value' } elseif ($rv -is [int] -or $rv -is [long]) { 'a number outside 0-3' }
            elseif ($rv -is [double] -or $rv -is [decimal] -or $rv -is [single]) { 'a fractional number' } else { 'a value of another type' }
    [pscustomobject]@{ Ring = -1; Kind = $kind }
}

function Resolve-SIInvardiaRingAuthority {
    <#
        RING-AUTHORITY-1: the ring THIS run pulls for. NEVER throws. -LastRing: the last ring Invardia gave this install (0-3, or
        $null / not a ring = it never gave one). -OwnRing: the install's own ring -- only said in the line, never used. -Seams.HeadHttp { param($Uri, $Body, $InstallKey, $KeyHeader, $InstallId) } -> @{ Status; Body; RetryAfter;
        RetryAfterHeader; Error } (default Invoke-SIInvardiaUpdateHttp), through Invoke-SIInvardiaRetry (-Seams.RetrySleep).
        Returns @{ Ring (0-3 or $null = no usable ring); RingSource ('record' | ''); Refused; NoRecord; Malformed; Busy;
        RetryAfter (the seconds Invardia's Retry-After asked to wait on a busy answer; 0 = none was sent); Calls; Asked; Line }. Refused / Malformed /
        Busy: nothing is pulled this run (Ring $null, source ''). NoRecord (with Refused): Invardia said that it has no ring for this
        install. No install key / no licence / not asked = as when Invardia cannot be reached (Asked $false; without a last ring also
        NotAsked: no failure of the update). Line: plain words -- it reaches the
        Updates panel and the run record (no "head check", no "own ring" jargon).
    #>
    param([System.Collections.IDictionary]$Seams = @{}, [Parameter(Mandatory)][string]$HeadUri, [string]$KeyHeader,
          [AllowEmptyString()][string]$InstallKey = '', [AllowEmptyString()][string]$Licence = '',
          [AllowNull()][AllowEmptyString()][string]$InstallId = '', [AllowNull()]$OwnRing = $null, [AllowNull()]$LastRing = $null, [int]$TimeoutSec = 30,
          [ValidateRange(1, 3)][int]$MaxAttempts = 3,
          # #1722 (framework UPDATE-1.6 (g)): updates switched off -- the head body carries featureUpdatesOff: true and -RunningVersion;
          # Invardia then answers version null when no security release waits (NothingToInstall). No readable running version = no
          # call at all (Refused, NotAsked, said in one line)
          [switch]$FeatureUpdatesOff, [AllowEmptyString()][AllowNull()][string]$RunningVersion = '')
    $own = ConvertTo-SIInvardiaPullRing $OwnRing
    $last = ConvertTo-SIInvardiaPullRing $LastRing
    $res = [ordered]@{ Ring = $null; RingSource = ''; Refused = $false; NoRecord = $false; Malformed = $false; Busy = $false; RetryAfter = 0; Calls = 0; Asked = $false; Line = ''
                       NotAsked = $false; NothingToInstall = $false }
    $offRv = ConvertTo-SIInvardiaRunningVersion $RunningVersion
    if ($FeatureUpdatesOff -and -not $offRv) {
        $res.Refused = $true; $res.NotAsked = $true
        $res.Line = 'update ring: Invardia was not asked -- updates are switched off and the version this install runs could not be read, so no security release can be asked for; nothing is installed this run'
        return [pscustomobject]$res
    }
    # the head body: { kind, licence }, never a ring -- with updates off also { featureUpdatesOff: true, runningVersion }
    $headBody = {
        $hb = [ordered]@{ kind = 'code'; licence = [string]$lic }
        if ($FeatureUpdatesOff) { $hb['featureUpdatesOff'] = $true; $hb['runningVersion'] = $offRv }
        $hb | ConvertTo-Json -Compress }
    # Invardia did not say it this time: the last ring it gave; it never gave one = nothing is asked (what is not known never gives more)
    $useLast = { param($why)
        if ($last -ge 0) { $res.Ring = $last; $res.RingSource = 'record'; $res.Line = "update ring: $why -- this run uses ring $last, the last one Invardia gave this installation" }
        else { $res.Refused = $true; if (-not $res.Asked) { $res.NotAsked = $true }; $res.Line = "update ring: $why, and it has not given this installation an update ring before -- no update is asked for, and the installed version stays; it is checked again on the next run" } }
    $noUpd = 'no update this run; it is checked again on the next run'
    # the Retry-After Invardia SENT with the answer given up on, in seconds; 0 = none sent -- never a guessed default
    # (UPDATE-RETRY-AFTER-1): no Retry-After = this check is given up and the next run asks again
    $waitOf = { param($a)
        $n = 0; try { $n = [int]$a.RetryAfter } catch { $n = 0 }
        if ($n -le 0) { $x = Get-SIInvardiaRetryAfterSeconds -RetryAfter (Get-SIInvardiaRetryAfterValue -Answer $a); if ($x -gt 0) { $n = $x } }
        [Math]::Max(0, $n) }
    # plain words, never "HTTP 0": a 503 / 429 the retry gave up on, or a busy check whose next answer was none / another error
    $busyLine = { param([int]$stc, [string]$extra)
        $ex = if ($extra) { " ($extra)" } else { '' }
        $what = if ($stc -eq 429) { "asked to slow down (HTTP 429$(if ($extra) { ", $extra" }))" }
                elseif ($stc -eq 503) { "is busy (HTTP 503$(if ($extra) { ", $extra" }))" }
                elseif ($stc -eq 0) { "was busy and then did not answer$ex" }
                else { "was busy and then answered HTTP $stc$ex" }
        $wait = if ($res.RetryAfter -gt 0) { "; Invardia asked to wait $($res.RetryAfter) seconds" } else { '' }
        "update ring: Invardia's update service $($what): no update this run; it is checked again on a later run$wait" }
    $key = "$InstallKey".Trim()
    try {
        if (-not "$KeyHeader".Trim()) { $KeyHeader = $script:SIInvardiaUpdateKeyHeader }
        if (-not $key -and $Seams['ReadSecret']) { try { $key = "$(& $Seams.ReadSecret $script:SIInvardiaUpdateSecretKey)".Trim() } catch { $key = '' } }
        $lic = $Licence
        if (-not "$lic".Trim() -and $Seams['ReadSecret']) { try { $lic = [string](& $Seams.ReadSecret $script:SIInvardiaUpdateSecretLicence) } catch { $lic = '' } }
        if (-not (Test-SIInvardiaInstallKeyFormat $key)) { & $useLast "Invardia was not asked for this installation's update ring (no install key)"; return [pscustomobject]$res }
        if (-not "$lic".Trim()) { & $useLast "Invardia was not asked for this installation's update ring (no licence)"; return [pscustomobject]$res }
        if ($HeadUri -notmatch '^https://[^/\s]+/') { & $useLast "Invardia was not asked for this installation's update ring (the update address is not https)"; return [pscustomobject]$res }
        $http = if ($Seams['HeadHttp']) { $Seams['HeadHttp'] } else { { param($u, $b, $k, $hn, $id) Invoke-SIInvardiaUpdateHttp -Uri $u -Body $b -InstallKey $k -KeyHeader $hn -InstallId $id -TimeoutSec $TimeoutSec } }
        $iid = ConvertTo-SIInvardiaInstallId $InstallId
        # one head call (asked again on 503 / 429 by UPDATE-RETRY-AFTER-1); $siHeadCount counts every attempt and remembers
        # whether a 503 / 429 was met (Busy: once met, a later answer that is not a success makes no further call)
        $siHeadCount = @{ N = 0; Busy = $false }
        $call = { param($headBody) Invoke-SIInvardiaRetry -Call {
                      $siHeadCount.N++
                      $a = & $http $HeadUri $headBody $key $KeyHeader $iid
                      if ((Get-SIInvardiaAnswerStatus -Answer $a) -in @(429, 503)) { $siHeadCount.Busy = $true }
                      $a } -Sleep $Seams['RetrySleep'] -MaxAttempts $MaxAttempts }
        # the reason text Invardia sent, scrubbed and at most 300 characters (as Request-SIInvardiaManifest)
        $errOf = { param($jj) $t = ''; if ($jj -and -not ($jj -is [string]) -and -not ($jj -is [ValueType]) -and $jj.PSObject.Properties['error']) { $t = "$($jj.error)".Trim() }; $t = Hide-SIInvardiaSecret $t -Secret $key; if ($t.Length -gt 300) { $t = $t.Substring(0, 297) + '...' }; $t }
        $res.Asked = $true
        $h = & $call (& $headBody)
        $res.Calls = $siHeadCount.N
        $st = [int]$h.Status
        $j = $null; if ("$($h.Body)".Trim()) { try { $j = "$($h.Body)" | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
        $bErr = & $errOf $j
        $bFields = @(); try { if ($j -and $j.PSObject.Properties['fields']) { $bFields = @($j.fields | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.PSObject.Properties['field']) { "$($_.field)" } elseif ($_.PSObject.Properties['name']) { "$($_.name)" } }) } } catch { $bFields = @() }
        $why = ''
        # UPDATE-RETRY-AFTER-1: a 503 / 429 the retry gave up on -- or any later answer in this check that is not a success --
        # is BUSY: no further Invardia call (no repeat, no manifest pull; the same effect as PIM). Unlike PIM, which labels a
        # busy 503 'own', SI reports no ring and keeps the last ringSource; the check is recorded 'waiting', never failed. A
        # Retry-After Invardia sent is only said in the line; no wait is stored -- the next scheduled check asks.
        if ($siHeadCount.Busy -and -not ($st -ge 200 -and $st -lt 300)) {
            $res.Busy = $true; $res.RetryAfter = & $waitOf $h
            $res.Line = & $busyLine $st ''
            return [pscustomobject]$res
        }
        if ($st -eq 200) {
            $p = ConvertFrom-SIInvardiaHeadRing -Body ([string]$h.Body)
            if ($p.Ring -ge 0) {
                $res.Ring = $p.Ring; $res.RingSource = 'record'
                $res.Line = "update ring: $($p.Ring), as Invardia records it for this installation$(if ($own -ge 0 -and $own -ne $p.Ring) { " (this installation's own setting says $own; Invardia's record is used)" })"
                # #1722: updates off and "version": null = no security release waits for this install: nothing to install
                if ($FeatureUpdatesOff -and $j -and $j.PSObject.Properties['version'] -and $null -eq $j.version) { $res.NothingToInstall = $true }
                return [pscustomobject]$res
            }
            $res.Malformed = $true
            $res.Line = "update ring: Invardia's update service did not name a valid update ring for this installation ($($p.Kind)): $noUpd"
            return [pscustomobject]$res
        }
        elseif (($st -eq 409 -and $bErr -eq 'noRingOnRecord') -or ($st -eq 422 -and ($bFields -contains 'ring'))) {
            # no ring on record: never the own ring, no second call -- the version stays, and that is said until Invardia sets one
            $res.Refused = $true; $res.NoRecord = $true
            $res.Line = "update ring: Invardia has no update ring on record for this installation (HTTP $st) -- no update is asked for, and the installed version stays. Ask Invardia to set the update ring; it is checked again on the next run"
            return [pscustomobject]$res
        }
        elseif ($st -eq 0 -or $st -eq 408 -or $st -ge 500) {
            # no answer (a timeout, a network error), 408 or a 5xx other than a 503 the retry gave up on: Invardia not reached --
            # RING-AUTHORITY-1 4(c), the same split as PIM
            $why = if ($st -eq 0) { 'Invardia could not be reached' } else { "Invardia's update service answered HTTP $st" }
            & $useLast $why
            return [pscustomobject]$res
        }
        else {
            $res.Refused = $true
            $res.Line = "update ring: Invardia's update service did not confirm this installation's update ring (HTTP $st$(if ($bErr) { ": $bErr" })): $noUpd"
            return [pscustomobject]$res
        }
    } catch {
        # a fault inside this check is doubt: nothing ring-dependent changes this run (never the own ring)
        $res.Ring = $null; $res.RingSource = ''; $res.Refused = $true
        $em = Hide-SIInvardiaSecret "$($_.Exception.Message)" -Secret $key; if ($em.Length -gt 300) { $em = $em.Substring(0, 297) + '...' }
        $res.Line = "update ring: the check with Invardia's update service did not complete ($em): $noUpd"
        [pscustomobject]$res
    } finally { $key = $null }
}

function Save-SIInvardiaUpdateFile {
    <#
        Download what a VERIFIED manifest names into -OutDir and check it: size, then SHA-256, both from the signed manifest.
        A file that does not match is deleted. Returns @{ Ok; Path; Reason; Sha256; Size }. NEVER throws.
        -Seams.Download { param($Uri, $OutFile) } -> @{ Status; Error }  (default Invoke-SIInvardiaUpdateDownload)
    #>
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)][string]$OutDir, [System.Collections.IDictionary]$Seams = @{})
    $fail = { param($why) [pscustomobject]@{ Ok = $false; Path = ''; Reason = $why; Sha256 = ''; Size = 0 } }
    $path = ''
    try {
        # 'current' too: the release this install runs can be fetched again (the template gate checks a pack with it).
        if (-not $Result -or $Result.Action -notin @('update', 'current') -or -not $Result.Manifest) { return (& $fail 'there is no verified manifest to download') }
        $m = $Result.Manifest
        if ("$($Result.DownloadUrl)" -notmatch '^https://[^/\s]+/') { return (& $fail 'the manifest came without an https download link') }
        $name = Get-SIInvardiaArchiveName -Kind $Result.Kind -Version "$($m.version)" -Archive $(if ($m.PSObject.Properties['archive']) { "$($m.archive)" } else { '' })
        if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }
        $path = [IO.Path]::Combine($OutDir, $name)
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
        $dl = if ($Seams['Download']) { $Seams['Download'] } else { { param($u, $f) Invoke-SIInvardiaUpdateDownload -Uri $u -OutFile $f } }
        $r = & $dl ([string]$Result.DownloadUrl) $path
        $code = [int]$r.Status
        if ($code -ne 200 -or -not (Test-Path -LiteralPath $path)) {
            $why = if ($code -eq 401) { 'the download link expired (401) -- the next run asks for a new one' } elseif ($code -eq 0) { "the download did not complete: $(Hide-SIInvardiaSecret ([string]$r.Error) -Secret $Result.DownloadUrl)" } else { "the download answered $code" }
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
            return (& $fail $why)
        }
        $size = (Get-Item -LiteralPath $path).Length
        if ([long]$size -ne [long]$m.size) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            return (& $fail ("{0} is {1} bytes, the signed manifest says {2} -- refused" -f $name, $size, $m.size))
        }
        $sha = Get-SIInvardiaFileSha256 -Path $path
        if ($sha -ne "$($m.sha256)".Trim().ToLowerInvariant()) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            return (& $fail ("{0} does NOT match the signed manifest's SHA-256 (file {1}, manifest {2}) -- refused" -f $name, $sha.Substring(0, 12), "$($m.sha256)".Substring(0, 12).ToLowerInvariant()))
        }
        [pscustomobject]@{ Ok = $true; Path = $path; Reason = ("{0} verified (SHA-256 {1}, {2} bytes)" -f $name, $sha, $size); Sha256 = $sha; Size = [long]$size }
    } catch {
        if ($path -and (Test-Path -LiteralPath $path)) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
        & $fail (Hide-SIInvardiaSecret ("the download did not complete: {0}" -f $_.Exception.Message) -Secret $Result.DownloadUrl)
    }
}

function Get-SIInvardiaUpdate {
    <#
        The whole pull for one kind: the manifest (Request-SIInvardiaManifest), and when it says 'update' the verified file
        (Save-SIInvardiaUpdateFile). Returns the manifest result with File (the verified local path, '' when none) and,
        when the download failed, Action 'refused' and its reason. NEVER throws.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('code', 'templates')][string]$Kind,
        [Parameter(Mandatory)][string]$OutDir,
        [System.Collections.IDictionary]$Seams = @{},
        [string]$BaseUrl, [long]$AppliedSequence = -1, [long]$AcceptManualStepSequence = -1, [string]$InstallKey, [string]$Licence,
        [string]$ManifestUri, [string]$KeyHeader,
        # UPDATE-1.7: this environment's own ring (0-3); none = no pull (Action 'off')
        [AllowNull()]$Ring = $null,
        # Invardia S16: the install's lasting id; not given = Request-SIInvardiaManifest reads SI-InstallId through -Seams
        [AllowNull()][AllowEmptyString()][string]$InstallId
    )
    $idArg = @{}; if ($PSBoundParameters.ContainsKey('InstallId')) { $idArg.InstallId = $InstallId }
    $r = Request-SIInvardiaManifest -Kind $Kind -Seams $Seams -BaseUrl $BaseUrl -AppliedSequence $AppliedSequence -AcceptManualStepSequence $AcceptManualStepSequence `
            -InstallKey $InstallKey -Licence $Licence -ManifestUri $ManifestUri -KeyHeader $KeyHeader -Ring $Ring @idArg
    $r | Add-Member -NotePropertyName File -NotePropertyValue '' -Force
    if ($r.Action -ne 'update') { return $r }
    $f = Save-SIInvardiaUpdateFile -Result $r -OutDir $OutDir -Seams $Seams
    if (-not $f.Ok) { $r.Action = 'refused'; $r.Reason = $f.Reason; $r | Add-Member -NotePropertyName Ok -NotePropertyValue $false -Force; return $r }
    $r.File = $f.Path
    $r
}

# =====================================================================================================================
#  The install's update state (Key Vault SI-Update-State; mirrored into the Pro database for the web app)
# =====================================================================================================================
function New-SIInvardiaKindState {
    # appliedWave / lastWave (CR3 #657): the pre-release wave of the applied / last manifest ('' = the ring's own release)
    [ordered]@{ appliedSequence = -1; appliedVersion = ''; appliedRing = $null; appliedUtc = $null; appliedWave = ''
                lastSequence = -1; lastVersion = ''; lastRing = $null; lastAction = ''; lastReason = ''; lastCheckUtc = $null; lastWave = ''
                hold = ''; nextTryUtc = $null
                # (templates) the fingerprint of a release's template change that waits for an Admin while its code rolled ('' = none)
                pendingFingerprint = ''
                # (templates) the release whose code is installed but whose templates could not be written ('' = none): only they are tried again
                owedVersion = ''
                # (code) #1406: the version an update stopped part-way is finished for, and how many runs tried it ('' = none)
                # #1735: the release is installed, this later step of its update did not finish ('' = all done)
                unfinished = ''
                resumeVersion = ''; resumeTries = ''
                # (code) #1743 (3): the update run tracked at Invardia that is still open -- its id and versions only, never its
                # token (SI-UpdaterRunTrack.ps1 ConvertTo-SIUpdateTrackRecord; '' = none)
                trackRun = ''
                # (code) #1677 (ROLLBACK-MARK-1): the version a SIGNED rollback took this install back FROM, written with
                # appliedVersion in the same save ('' = the applied release was no rollback)
                rolledBackFrom = ''
                # #1726: the sequence applied per update ring ('2:917;3:918') and the highest applied on ANY ring of this manifest
                # address -- appliedSequence stays the last applied one, of appliedRing
                ringSequences = ''; highestSequence = -1
                # (code) #1722 (framework UPDATE-1.6 (g)): the version this install took AS A SECURITY RELEASE (its signed manifest said
                # lane "security") and still runs -- an image patch of it keeps it; any other release clears it ('' = none). With
                # updates off, a signed rollback is installed only while the install runs this version
                securityVersion = '' }
}

function Get-SIInvardiaRingSequence {
    <#
        PURE (#1726). What this install applied for -Ring, from one kind's state. Invardia counts one number line per product and
        kind over ALL rings, so the newest release of one ring may carry a lower number than the last one of another ring. Returns
        @{ Other; Sequence; Highest }: Other = the last applied release was of ANOTHER ring than -Ring; Sequence = the last one
        applied of -Ring (-1 = none); Highest = the highest applied on any ring. The ring asked for, or the ring of the applied
        release, not known = Other $false and the last applied sequence (the rule before #1726: the strict one).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$KindState, [AllowNull()]$Ring = $null)
    $last = [long]$KindState.appliedSequence; $map = @{}
    if ($KindState.Contains('ringSequences')) {
        foreach ($m in [regex]::Matches("$($KindState.ringSequences)", '(?:^|;)([0-3]):(\d{1,18})(?=;|$)')) { $map[[int]$m.Groups[1].Value] = [long]$m.Groups[2].Value }
    }
    $high = $last; if ($KindState.Contains('highestSequence') -and [long]$KindState.highestSequence -gt $high) { $high = [long]$KindState.highestSequence }
    foreach ($x in $map.Values) { if ($x -gt $high) { $high = $x } }
    $r = -1; $a = -1
    $known = ("$Ring" -match '^[0-3]$' -and "$($KindState.appliedRing)" -match '^[0-3]$' -and $last -ge 0)
    if ($known) { $r = [int]"$Ring"; $a = [int]"$($KindState.appliedRing)" }
    if (-not $known -or $r -eq $a) { return [pscustomobject]@{ Other = $false; Sequence = $last; Highest = $high; Map = $map } }
    [pscustomobject]@{ Other = $true; Sequence = $(if ($map.ContainsKey($r)) { [long]$map[$r] } else { [long]-1 }); Highest = $high; Map = $map }
}

function Get-SIInvardiaOtherRingVerdict {
    <#
        PURE (#1726). A VERIFIED manifest of a ring this install was MOVED to (Get-SIInvardiaRingSequence: Other), or of its own ring
        after an earlier ring applied a higher number (only the last rule below counts then). Returns @{ Action; Reason }; Action
        '' = the normal rules go on. -Rollback: the signed manifest says "rollback": true.
          * a sequence LOWER than the last one applied of THIS ring        -> refused (replay, as on an unchanged ring);
          * the same or a newer version than this install has              -> '' (taken, or recorded as applied);
          * an OLDER version without the signed rollback mark              -> current: the install keeps its version and follows the
            ring again once the ring reaches it (never moved back by a ring change);
          * an OLDER version WITH the mark: only with a sequence HIGHER than the highest ever applied on any ring -- a real rollback
            always gets a new, higher number (Invardia, 2026-12-19); else refused: an old rollback played back.
        The version this install has = the higher of -RunningVersion and -AppliedVersion; neither known = refused unless the
        sequence is higher than the highest applied (fail closed).
    #>
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][long]$Sequence, [bool]$Rollback = $false, [Parameter(Mandatory)]$RingSequence,
          [AllowEmptyString()][AllowNull()][string]$RunningVersion = '', [AllowEmptyString()][AllowNull()][string]$AppliedVersion = '', [int]$Ring = -1)
    $out = { param($a, $why) [pscustomobject]@{ Action = $a; Reason = $why } }
    if ($RingSequence.Other -and [long]$RingSequence.Sequence -ge 0 -and $Sequence -lt [long]$RingSequence.Sequence) {
        return (& $out 'refused' ("the manifest's sequence {0} is LOWER than the {1} this install applied from ring {2} -- an old manifest is never applied again" -f $Sequence, $RingSequence.Sequence, $Ring))
    }
    $have = ''
    foreach ($x in "$RunningVersion".Trim(), "$AppliedVersion".Trim()) { if ($x -match '^\d+(\.\d+)+' -and (-not $have -or (Compare-SIInvardiaVersion $x $have) -gt 0)) { $have = $x } }
    if (-not $have) {
        if ($Sequence -gt [long]$RingSequence.Highest) { return (& $out '' '') }
        return (& $out 'refused' ("ring {0} names {1} (sequence {2}), the install was moved to this ring and the version it has is not known -- nothing is installed" -f $Ring, $Version, $Sequence))
    }
    if ((Compare-SIInvardiaVersion $Version $have) -ge 0) { return (& $out '' '') }
    if (-not $Rollback -and -not $RingSequence.Other) { return (& $out '' '') }   # the ring did not change: the normal rule refuses it (ROLLBACK-MARK-1)
    if (-not $Rollback) { return (& $out 'current' ("this install was moved to ring {0}, which names {1} (sequence {2}); it keeps {3} -- an install is never moved back by a ring change, it follows its ring again once the ring reaches {3}" -f $Ring, $Version, $Sequence, $have)) }
    if ($Sequence -gt [long]$RingSequence.Highest) { return (& $out '' '') }
    & $out 'refused' ("ring {0} names a rollback to {1} (sequence {2}), not newer than the highest sequence {3} this install applied -- an old rollback is never applied after a ring change; the install stays on {4}" -f $Ring, $Version, $Sequence, $RingSequence.Highest, $have)
}

function ConvertTo-SIInvardiaUtc {
    param([AllowNull()]$Value)
    if ($null -eq $Value -or -not "$Value".Trim()) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return $d }
    $null
}

function ConvertFrom-SIInvardiaUpdateState {
    <# PURE. The stored state (JSON) as an ordered hashtable with every field; an unreadable state starts empty. #>
    param([AllowNull()][string]$Json)
    # channel (PRO-COMMUNITY-SAME): the manifest address the applied code came from -- 'invardia' (the install route) or
    # 'community' (the anonymous Community route); sequences are counted per address
    $s = [ordered]@{ source = ''; channel = ''; lastCheckUtc = $null; lastError = ''; updatesEndpoint = ''; updatesHeader = ''
                     claimResult = ''; claimReason = ''; claimUtc = $null
                     # 3.1.123: why a claim is held (Get-SIInvardiaClaimWhy); for this install's own Settings page, never sent
                     claimWhy = ''
                     claimAgainResult = ''; claimAgainBy = ''; claimAgainUtc = $null
                     # 2026-10-23: the update waits for a pipeline run (the run gate) -- since when, why, run | store
                     waitsSinceUtc = $null; waitsReason = ''; waitsKind = ''
                     # 3.1.121: runs in a row in which neither the lock of a large table's rebuild nor its record could be read
                     buildUnreadRuns = 0; buildUnreadUtc = $null   # (counted at most once an hour: when the last one was counted)
                     # RING-AUTHORITY-1 4(d): where the last run's ring came from -- 'record' (Invardia's /head), 'own', '' (none)
                     ringSource = ''
                     code = (New-SIInvardiaKindState); templates = (New-SIInvardiaKindState) }
    if ([string]::IsNullOrWhiteSpace($Json)) { return $s }
    try { $o = $Json | ConvertFrom-Json -ErrorAction Stop } catch { return $s }
    foreach ($k in 'source', 'channel', 'lastError', 'updatesEndpoint', 'updatesHeader', 'claimResult', 'claimReason', 'claimWhy', 'claimAgainResult', 'claimAgainBy', 'waitsReason', 'waitsKind', 'ringSource') { if ($o.PSObject.Properties[$k] -and $null -ne $o.$k) { $s[$k] = "$($o.$k)" } }
    if ($o.PSObject.Properties['buildUnreadRuns']) { $bn = 0; if ([int]::TryParse("$($o.buildUnreadRuns)", [ref]$bn) -and $bn -gt 0) { $s.buildUnreadRuns = $bn } }
    foreach ($k in 'lastCheckUtc', 'claimUtc', 'claimAgainUtc', 'waitsSinceUtc', 'buildUnreadUtc') { if ($o.PSObject.Properties[$k]) { $s[$k] = ConvertTo-SIInvardiaUtc $o.$k } }
    foreach ($kind in $script:SIInvardiaUpdateKinds) {
        if (-not $o.PSObject.Properties[$kind] -or $null -eq $o.$kind) { continue }
        $src = $o.$kind; $dst = $s[$kind]
        foreach ($f in @($dst.Keys)) {
            if (-not $src.PSObject.Properties[$f]) { continue }
            $v = $src.$f
            if ($f -like '*Utc') { $dst[$f] = ConvertTo-SIInvardiaUtc $v }
            elseif ($f -like '*Sequence') { $n = [long]-1; if ([long]::TryParse("$v", [ref]$n)) { $dst[$f] = $n } }
            elseif ($f -like '*Ring') { $n = 0; if ($null -ne $v -and [int]::TryParse("$v", [ref]$n)) { $dst[$f] = $n } }
            else { $dst[$f] = $(if ($null -eq $v) { '' } else { "$v" }) }
        }
    }
    $s
}

function ConvertTo-SIInvardiaUpdateStateJson {
    <#
        PURE. The state as JSON. -Compact = what the Pro database row holds (cfg.InstallState.Value is NVARCHAR(400)): per
        kind the last manifest (version, sequence, ring), the result, the applied sequence and any HOLD, shortened to fit.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$State, [switch]$Compact)
    $iso = { param($d) if ($d) { ([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null } }
    if (-not $Compact) {
        $o = [ordered]@{ source = $State.source; channel = $(if ($State.Contains('channel')) { [string]$State.channel } else { '' }); lastCheckUtc = (& $iso $State.lastCheckUtc); lastError = $State.lastError
                         updatesEndpoint = $State.updatesEndpoint; updatesHeader = $State.updatesHeader
                         claimResult = $State.claimResult; claimReason = $State.claimReason; claimUtc = (& $iso $State.claimUtc)
                         claimAgainResult = $State.claimAgainResult; claimAgainBy = $State.claimAgainBy; claimAgainUtc = (& $iso $State.claimAgainUtc) }
        if ($State.Contains('claimWhy') -and "$($State.claimWhy)") { $o['claimWhy'] = "$($State.claimWhy)" }
        if ($State.Contains('waitsSinceUtc') -and $State.waitsSinceUtc) { $o['waitsSinceUtc'] = (& $iso $State.waitsSinceUtc); $o['waitsReason'] = $State.waitsReason; $o['waitsKind'] = $State.waitsKind }
        if ($State.Contains('ringSource') -and "$($State.ringSource)".Trim()) { $o['ringSource'] = [string]$State.ringSource }
        if ($State.Contains('buildUnreadRuns') -and [int]$State.buildUnreadRuns -gt 0) { $o['buildUnreadRuns'] = [int]$State.buildUnreadRuns; $o['buildUnreadUtc'] = (& $iso $State.buildUnreadUtc) }
        foreach ($kind in $script:SIInvardiaUpdateKinds) {
            $k = [ordered]@{}
            foreach ($f in $State[$kind].Keys) { $v = $State[$kind][$f]; if ($f -like '*Utc') { $v = & $iso $v }; $k[$f] = $v }
            $o[$kind] = $k
        }
        return ($o | ConvertTo-Json -Compress -Depth 4)
    }
    # (the longest that fits: a hold names the step somebody has to do, and that must be readable in it)
    foreach ($max in 160, 120, 90, 50, 20, 0) {
        $short = { param($t) $t = "$t"; if ($t.Length -gt $max) { if ($max -le 3) { '' } else { $t.Substring(0, $max - 3) + '...' } } else { $t } }
        $c = [ordered]@{ source = $State.source; lastCheckUtc = (& $iso $State.lastCheckUtc) }
        # RING-AUTHORITY-1 4(d): where the last run's ring came from -- the heartbeat sends it as Update.ringSource (only these
        # two values; 24 characters, never dropped below)
        if ($State.Contains('ringSource') -and @('record', 'own') -ccontains "$($State.ringSource)") { $c['ringSource'] = "$($State.ringSource)" }
        foreach ($kind in $script:SIInvardiaUpdateKinds) {
            $k = $State[$kind]
            if (-not $k.lastAction -and $k.appliedSequence -lt 0) { continue }
            $c[$kind] = [ordered]@{ version = $k.lastVersion; sequence = $k.lastSequence; ring = $k.lastRing; action = $k.lastAction; applied = $k.appliedSequence; hold = (& $short $k.hold) }
            if ($k.Contains('unfinished') -and "$($k.unfinished)".Trim()) { $c[$kind]['unfinished'] = "$($k.unfinished)".Trim() }
            # CR3 (#657): the pre-release wave of the code the jobs run -- the web app's header and the heartbeat read it here
            if ("$($k.appliedWave)".Trim()) { $c[$kind]['wave'] = [ordered]@{ name = "$($k.appliedWave)"; version = $k.appliedVersion; ring = $k.appliedRing } }
        }
        if ($State.claimResult -and $State.claimResult -notin @('claimed', 'present', 'bundle')) { $c['claim'] = $State.claimResult }
        # 3.1.123: why it is held, one word, for the Settings page of this install (the heartbeat does not read it)
        if ($State.claimResult -eq 'conflict' -and $State.Contains('claimWhy') -and $script:SIInvardiaClaimWhys -ccontains "$($State.claimWhy)") { $c['claimWhy'] = "$($State.claimWhy)" }
        # the last 'claim the install key again' (an Admin on the Settings page) and its outcome
        if ($State.claimAgainResult) { $c['claimAgain'] = $State.claimAgainResult; $c['claimAgainUtc'] = (& $iso $State.claimAgainUtc) }
        $c['error'] = (& $short $State.lastError)
        # 2026-10-23: the update waits for a pipeline run -- the heartbeat warns when it has waited more than 24 hours
        if ($State.Contains('waitsSinceUtc') -and $State.waitsSinceUtc) { $c['waits'] = [ordered]@{ since = (& $iso $State.waitsSinceUtc); kind = $State.waitsKind; why = (& $short $State.waitsReason) } }
        # FLEET-STATUS-1 (Invardia 2026-11-27): an update is being installed NOW (Set-SIInvardiaUpdateInProgress) -- the
        # heartbeat then never carries the previous run's result for it (the row only; never the Key Vault state). Kept SHORT --
        # only its start time (the release being installed is code.version already): 31 characters, so the row stays within
        # its 400 (an install whose column is not widened yet refuses a longer value)
        if ($State.Contains('updatingSinceUtc') -and $State.updatingSinceUtc) { $c['updating'] = (& $iso $State.updatingSinceUtc) }
        $json = $c | ConvertTo-Json -Compress -Depth 4
        if ($json.Length -le 400) { return $json }
    }
    # FLEET-STATUS-1 (review): still over 400 with every text shortened away (both kinds held in pre-release waves, a claim
    # again, a wait...): the parts the heartbeat's update result needs least give way, in this order, until it fits -- the
    # reason of a held claim (the page then says only that it was refused), the templates' wave, the claim-again, the wait, the templates, the claim. The code's record WITH ITS WAVE, the error and
    # the "installing" mark stay: the heartbeat (Get-SIReleaseWaveFromUpdateState) and the web app's header read the code's
    # wave from this row with no other source, so it is never dropped -- as the very last step its NAME is shortened (to
    # 40, then 20, then 8 characters), never removed. The Key Vault state keeps everything; this row is the shown copy (an
    # install whose column is not widened yet refuses a longer value, and the whole save would fail).
    $drop = @(
        { $c.Remove('claimWhy') },
        { if ($c.Contains('templates') -and $c['templates'].Contains('wave')) { $c['templates'].Remove('wave') } },
        { $c.Remove('claimAgain'); $c.Remove('claimAgainUtc') },
        { $c.Remove('waits') },
        { $c.Remove('templates') },
        { $c.Remove('claim') })
    foreach ($d in $drop) {
        . $d
        $json = $c | ConvertTo-Json -Compress -Depth 4
        if ($json.Length -le 400) { return $json }
    }
    if ($c.Contains('code') -and $c['code'].Contains('wave')) {
        $full = [string]$c['code']['wave']['name']
        foreach ($n in 40, 20, 8) {
            if ($full.Length -le $n) { continue }
            $c['code']['wave']['name'] = $full.Substring(0, $n).TrimEnd()
            $json = $c | ConvertTo-Json -Compress -Depth 4
            if ($json.Length -le 400) { return $json }
        }
    }
    $json
}

function Set-SIInvardiaUpdateCheck {
    <# Record one manifest check of -Kind in the state: the last manifest, the result, a HOLD and when to try again (429). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$State, [Parameter(Mandatory)]$Result, [Parameter(Mandatory)][datetime]$NowUtc, [string]$Hold)
    $k = $State[$Result.Kind]
    $k.lastCheckUtc = $NowUtc; $State.lastCheckUtc = $NowUtc
    $k.lastAction = [string]$Result.Action; $k.lastReason = [string]$Result.Reason
    if ($Result.Manifest) { $k.lastVersion = [string]$Result.Version; $k.lastSequence = [long]$Result.Sequence; $k.lastRing = $(if ($null -ne $Result.Ring) { [int]$Result.Ring } else { $null }); $k.lastWave = $(if ($Result.PSObject.Properties['Wave']) { [string]$Result.Wave } else { '' }) }
    $k.hold = $(if ($Hold) { $Hold } elseif ($Result.Action -eq 'hold') { [string]$Result.Reason } else { '' })
    # UPDATE-RETRY-AFTER-1 (Invardia, round 2 of 3.1.83): there is NO stored wait -- a Retry-After above 120 s gives the check
    # up and the next SCHEDULED check (the nightly run, the wake-up after a pipeline run, an Update now) asks again; nothing may
    # skip or delay it. nextTryUtc stays in the state's shape (older states) and is always cleared.
    $k.nextTryUtc = $null
    # #1493 (Invardia's closed contract, 2026-11-28): an Invardia 5xx or a network error ('network') changed nothing at the
    # install and is asked again on the next run -- a RETRY, never the update's error (the heartbeat would read it as
    # "failed"). Its reason stays in this kind's lastAction / lastReason and in the log; only a real failure is the error.
    if ($Result.Action -in @('refused', 'unauthorized', 'forbidden', 'notfound', 'invalid', 'error', 'off')) { $State.lastError = ('{0}: {1}' -f $Result.Kind, $Result.Reason) }
}

function Set-SIInvardiaUpdateInProgress {
    <#
        FLEET-STATUS-1 (Invardia 2026-11-27: heartbeats on the NEW version carried the OLD "nothing-to-do" for up to 45 minutes
        after the swap, because the update state row was written only at the end of the run). -Version: the release being
        installed now -- marks the state (the compact row carries 'updating', Get-SIHeartbeatUpdate reads it as "no result
        yet" and never the previous run's); -Clear: the install is over (succeeded or failed), the mark goes. The caller saves
        the state right after either. Only in memory + the row: the Key Vault state never keeps it (a run that dies under
        the mark leaves it in the row, and the heartbeat reads an old mark as failed).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$State, [string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Clear)
    if ($Clear) { $State['updatingVersion'] = ''; $State['updatingSinceUtc'] = $null; return }
    $State['updatingVersion'] = "$Version".Trim(); $State['updatingSinceUtc'] = $NowUtc.ToUniversalTime()
}

function Set-SIInvardiaUpdateApplied {
    <#
        Record that -Kind's manifest is APPLIED (the code rolled / the templates published, or already in force), with the
        pre-release wave it was served for (CR3 #657: appliedWave; '' = the ring's own release). An older sequence is never
        recorded -- EXCEPT the end of a wave: the ring's own manifest (no wave) naming the wave's version or a later one
        under a lower sequence puts the install back on its ring's sequence (the wave is over for it).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$State, [Parameter(Mandatory)]$Result, [Parameter(Mandatory)][datetime]$NowUtc,
          # #1677: the version a signed rollback took the install back from (bound only by the rollback apply)
          [AllowEmptyString()][string]$RolledBackFrom = '')
    $k = $State[$Result.Kind]
    $wave = if ($Result.PSObject.Properties['Wave']) { "$($Result.Wave)".Trim() } else { '' }
    if ([long]$Result.Sequence -lt [long]$k.appliedSequence) {
        $waveEnd = ("$($k.appliedWave)".Trim() -and -not $wave -and "$($k.appliedVersion)".Trim() -and "$($Result.Version)".Trim() -and
                    (Compare-SIInvardiaVersion ([string]$Result.Version) ([string]$k.appliedVersion)) -ge 0)
        # #1726: a release of ANOTHER ring than the last applied one is recorded under its own (lower) number
        $otherRing = (Get-SIInvardiaRingSequence -KindState $k -Ring $Result.Ring).Other
        if (-not $waveEnd -and -not $otherRing) { return }
    }
    # #1726: the sequence per ring (the last applied release's ring is carried from before this field existed) and the highest of all
    if ($k.Contains('ringSequences')) {
        $rs = Get-SIInvardiaRingSequence -KindState $k; $map = $rs.Map
        if ("$($k.appliedRing)" -match '^[0-3]$' -and [long]$k.appliedSequence -ge 0) { $map[[int]"$($k.appliedRing)"] = [long]$k.appliedSequence }
        if ("$($Result.Ring)" -match '^[0-3]$') { $map[[int]"$($Result.Ring)"] = [long]$Result.Sequence }
        $k.ringSequences = (@($map.Keys | Sort-Object | ForEach-Object { '{0}:{1}' -f $_, $map[$_] }) -join ';')
        $k.highestSequence = [Math]::Max([long]$rs.Highest, [long]$Result.Sequence)
    }
    # #1677: a rollback apply writes where it came from; another release clears it; the same release again keeps it
    $sameRel = ("$($k.appliedVersion)" -ceq [string]$Result.Version)
    if ($k.Contains('rolledBackFrom')) { $k.rolledBackFrom = $(if ($PSBoundParameters.ContainsKey('RolledBackFrom')) { "$RolledBackFrom".Trim() } elseif ($sameRel) { [string]$k.rolledBackFrom } else { '' }) }
    # #1722: which version was taken as a security release -- the signed lane says so; an image patch of it (the same x.y.z) keeps it
    if ($k.Contains('securityVersion')) { $k.securityVersion = Get-SIInvardiaSecurityVersionAfter -Result $Result -Before ([string]$k.securityVersion) }
    $k.appliedSequence = [long]$Result.Sequence; $k.appliedVersion = [string]$Result.Version
    $k.appliedRing = $(if ($null -ne $Result.Ring) { [int]$Result.Ring } else { $null }); $k.appliedUtc = $NowUtc; $k.hold = ''
    $k.appliedWave = $wave
}

function Get-SIInvardiaUpdateStatus {
    <#
        PURE. The update state for the health check and the admin: @{ Source; LastCheckUtc; Code; Templates; Holds; Refused;
        LastError; Summary }. -Json is the stored state (SI-Update-State).
    #>
    param([AllowNull()][string]$Json)
    $s = ConvertFrom-SIInvardiaUpdateState -Json $Json
    $when = { param($d) if ($d) { ([datetime]$d).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + 'Z' } else { 'never' } }
    $line = {
        param($kind)
        $k = $s[$kind]
        if (-not $k.lastAction) { return ('{0}: not checked yet' -f $kind) }
        $m = if ($k.lastVersion) { '{0} (sequence {1}, ring {2})' -f $k.lastVersion, $k.lastSequence, $k.lastRing } else { 'no manifest' }
        '{0}: {1} -- {2}{3}' -f $kind, $m, $k.lastAction, $(if ($k.appliedSequence -ge 0) { "; applied sequence $($k.appliedSequence) ($($k.appliedVersion))" } else { '' })
    }
    $holds = @($script:SIInvardiaUpdateKinds | Where-Object { $s[$_].hold } | ForEach-Object { '{0}: {1}' -f $_, $s[$_].hold })
    $refused = @($script:SIInvardiaUpdateKinds | Where-Object { $s[$_].lastAction -eq 'refused' }).Count -gt 0
    $src = if ($s.source) { $s.source } else { 'none recorded' }
    $summary = if (-not $s.lastCheckUtc) { 'no update check recorded' } else { 'update source {0}; last check {1}; {2}; {3}' -f $src, (& $when $s.lastCheckUtc), (& $line 'code'), (& $line 'templates') }
    if ($s.claimResult -in @('conflict', 'forbidden', 'invalid', 'error', 'network', 'refused')) { $summary += ('; install key claim: {0} -- {1}' -f $s.claimResult, $s.claimReason) }
    [pscustomobject]@{ Source = $src; LastCheckUtc = $s.lastCheckUtc; Code = [pscustomobject]$s.code; Templates = [pscustomobject]$s.templates
                       Holds = $holds; Refused = $refused; LastError = $s.lastError; Summary = $summary
                       ClaimResult = $s.claimResult; ClaimReason = $s.claimReason }
}

# =====================================================================================================================
#  The install key: claimed automatically (Invardia owner decision 2026-10-04 -- nobody hands one out)
# =====================================================================================================================
function Get-SIInvardiaUpdatesEndpoint {
    <#
        PURE. Where the manifest is asked for, and in which header the key goes: what the key claim returned
        (updates.endpoint / updates.header, kept in the update state), else the frozen defaults
        (<base>/api/updates/securityinsight/manifest, X-Invardia-Install-Key). An endpoint that is not https is ignored.
        The returned endpoint may be the manifest URL itself, the product's updates root, the updates root or a bare origin.
    #>
    param([AllowNull()][System.Collections.IDictionary]$State, [string]$BaseUrl)
    $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl
    $uri = Get-SIInvardiaManifestUri -BaseUrl $base
    $hdr = $script:SIInvardiaUpdateKeyHeader
    $ep = if ($State) { "$($State['updatesEndpoint'])".Trim().TrimEnd('/') } else { '' }
    if ($ep -match '^https://[^/\s?#]+(/[^\s?#]*)?$') {
        $path = $Matches[1]
        if ($ep -match '/manifest$') { $uri = $ep }
        elseif ($ep -match ('/' + $script:SIInvardiaUpdateProduct + '$')) { $uri = $ep + '/manifest' }
        elseif (-not $path) { $uri = Get-SIInvardiaManifestUri -BaseUrl $ep }
        else { $uri = '{0}/{1}/manifest' -f $ep, $script:SIInvardiaUpdateProduct }
    }
    $h = if ($State) { "$($State['updatesHeader'])".Trim() } else { '' }
    if ($h -match '^[A-Za-z0-9-]{1,64}$') { $hdr = $h }
    [pscustomobject]@{ ManifestUri = $uri; KeyHeader = $hdr }
}

function New-SIInvardiaClaimBody {
    <# PURE. The claim's JSON body: { product, tenantId (from the identity's TOKEN), licence (the licence file text) } -- or,
       -Community (framework PRO-COMMUNITY-SAME, a Community install that said yes to "Connect this install to Invardia"):
       { product, tenantId, edition: 'community' } with NO licence. #>
    param([Parameter(Mandatory)][string]$TenantId, [AllowEmptyString()][string]$Licence = '', [switch]$Community)
    if ($Community) { return (([ordered]@{ product = $script:SIInvardiaUpdateProduct; tenantId = $TenantId.Trim().ToLowerInvariant(); edition = 'community' }) | ConvertTo-Json -Compress) }
    if (-not "$Licence".Trim()) { throw 'New-SIInvardiaClaimBody: a licence claim needs -Licence' }
    ([ordered]@{ product = $script:SIInvardiaUpdateProduct; tenantId = $TenantId.Trim().ToLowerInvariant(); licence = $Licence }) | ConvertTo-Json -Compress
}

# Invardia's own words (2026-12-25) for a claim answered "a key exists": word for word, here and in the web app
$script:SIInvardiaKeyElsewhereText = 'Another installation of SecurityInsight in this tenant already holds the key. This one will not get updates or support. Use the installation you have, or contact Invardia before you remove it.'
$script:SIInvardiaKeyLostText = 'this installation was connected to Invardia before, and its key is no longer in its Key Vault -- contact Invardia support, then claim the key again once (Settings > Updates in the web app)'

# why a claim is held: another installation has the key | this one's own key is gone | the first answer was lost | the tenant is another
# company's | anything else
$script:SIInvardiaClaimWhys = @('elsewhere', 'lost', 'busy', 'company', 'other')

function Get-SIInvardiaClaimWhy {
    <# PURE. A held claim's kept reason -> one of $script:SIInvardiaClaimWhys. #>
    param([AllowEmptyString()][string]$Reason)
    if ($Reason -ceq $script:SIInvardiaKeyElsewhereText) { 'elsewhere' }
    elseif ($Reason -ceq $script:SIInvardiaKeyLostText) { 'lost' }
    elseif ($Reason -like 'Invardia was busy at the first ask*') { 'busy' }
    elseif ($Reason -like 'this tenant belongs to another company*') { 'company' }
    else { 'other' }
}

function Get-SIInvardiaKeyExistsText {
    <#
        3.1.123. What a claim answered 409 keyExists means HERE. Invardia keeps one key per tenant and product and its answer does not
        say whose key it is; this installation's own records do when it had one: -State carries the updates endpoint only a claim
        served here writes, and -Seams.HadKey { } (the updater: cfg.InstallState 'InvardiaEnvironment', only ever written with an
        install key) says so also when the Key Vault was emptied. Neither = another installation holds it. Never throws.
    #>
    param([AllowNull()]$State, [AllowNull()]$Seams)
    $own = [bool]($State -and "$($State['updatesEndpoint'])".Trim())
    if (-not $own -and $Seams -and $Seams['HadKey']) { try { $own = [bool](& $Seams['HadKey']) } catch { $own = $false } }
    if ($own) { $script:SIInvardiaKeyLostText } else { $script:SIInvardiaKeyElsewhereText }
}

function Request-SIInvardiaInstallKey {
    <#
        Make sure the install has its Invardia install key, in the install's Key Vault (SI-Invardia-InstallKey). NEVER throws.
          1. -BundleKey (the guided install's bundle field installKey) -> stored, and NO claim;
          2. a key is stored already                                  -> nothing to do;
          3. an earlier claim answered 409                            -> NOT claimed again (no loop); -Force claims once
                                                                         anyway (Get-SIInvardiaKeyExistsText: what it means);
          4. otherwise CLAIM: POST <base>/api/install-keys/claim { product, tenantId, licence }. The tenant is the 'tid' of
             the identity's own token (-Seams.TenantId), never config. 201 -> the key is stored and read back, and the
             answer's updates.endpoint / updates.header are kept in the state for the manifest pulls.
        -State is the update state (ConvertFrom-SIInvardiaUpdateState); the claim's outcome is recorded in it.
        -Seams: ReadSecret, WriteSecret, TenantId (required); ClaimHttp { param($Uri, $Body) } (default: a POST with no key);
        RetrySleep { param($Seconds) } (the wait before a 503 / 429 claim is asked again, UPDATE-RETRY-AFTER-1; default Start-Sleep);
        RetryOnWait { param($Status, $Seconds, $Attempt) } (told before each wait -- the guided install prints it).
        Returns @{ Action; Reason; StatusCode; HasKey; Environment; TelemetryEnabled }. Action: bundle | present | claimed |
        conflict | held | forbidden | invalid | waiting | network | off | error. The key is never in it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$State,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Seams,
        [string]$BaseUrl, [string]$Licence, [string]$BundleKey, [switch]$Force, [int]$TimeoutSec = 60,
        # framework PRO-COMMUNITY-SAME: a Community install that said yes to "Connect this install to Invardia" claims WITHOUT a
        # licence ({ product, tenantId, edition: 'community' }); the caller asks the opt-in first (Test-SIInvardiaConnect)
        [switch]$Community,
        [AllowNull()][object]$NowUtc
    )
    $now = if ($NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
    $newKey = $null
    $out = {
        param($act, $why, $code = 0, $has = $false, $envName = '', $tel = $null)
        if ($act -notin @('present')) { $State.claimResult = $act; $State.claimReason = $why; $State.claimUtc = $now; $State['claimWhy'] = $(if ($act -eq 'conflict') { Get-SIInvardiaClaimWhy -Reason $why } else { '' }) }
        [pscustomobject]@{ Action = $act; Reason = $why; StatusCode = $code; HasKey = [bool]$has; Environment = $envName; TelemetryEnabled = $tel }
    }
    try {
        foreach ($req in 'ReadSecret', 'WriteSecret') { if (-not $Seams[$req]) { throw "the install key claim needs the '$req' seam" } }
        $store = {
            param([string]$k)
            & $Seams.WriteSecret $script:SIInvardiaUpdateSecretKey $k
            $back = "$(& $Seams.ReadSecret $script:SIInvardiaUpdateSecretKey)".Trim()
            if ($back -ne $k) { throw 'the install key was written to the Key Vault but did not read back identical' }
        }
        if ("$BundleKey".Trim()) {
            $newKey = "$BundleKey".Trim()
            if (-not (Test-SIInvardiaInstallKeyFormat $newKey)) { return (& $out 'invalid' 'the install key from the installation bundle is not an install key (it must start with inv-) -- nothing was stored') }
            & $store $newKey
            return (& $out 'bundle' ("the install key from the installation bundle is stored in the Key Vault ({0}); no claim was made" -f $script:SIInvardiaUpdateSecretKey) 0 $true)
        }
        $have = ''
        try { $have = "$(& $Seams.ReadSecret $script:SIInvardiaUpdateSecretKey)".Trim() } catch { $have = '' }
        if (Test-SIInvardiaInstallKeyFormat $have) { $have = $null; return (& $out 'present' 'the install key is in the Key Vault' 0 $true) }
        $have = $null
        if (-not $Force -and $State.claimResult -eq 'conflict') {
            # (the reason kept by an earlier version is said, and kept, in today's words)
            $kept = "$($State.claimReason)".Trim()
            if ($kept -match '^(the key was reset or exists|Another installation of SecurityInsight|this installation was connected to Invardia before)') { $kept = Get-SIInvardiaKeyExistsText -State $State -Seams $Seams; $State.claimReason = $kept }
            elseif ($kept -like 'Invardia was busy at the first ask*') { $kept = $kept.Replace(' (or reset it)', ''); $State.claimReason = $kept }
            $State['claimWhy'] = Get-SIInvardiaClaimWhy -Reason $kept
            if ($State['claimWhy'] -in 'company', 'other') { $kept = 'an earlier claim was refused ({0}); it can be claimed again once (Settings > Updates in the web app)' -f $kept }
            return [pscustomobject]@{ Action = 'held'; Reason = ('not claimed again: ' + $kept); StatusCode = 0; HasKey = $false; Environment = ''; TelemetryEnabled = $null }
        }
        if (-not $Seams['TenantId']) { throw "the install key claim needs the 'TenantId' seam" }
        $tenant = $null
        try { $tenant = [string](& $Seams.TenantId) } catch { $tenant = $null }
        if ("$tenant" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
            return (& $out 'off' 'the tenant this install runs in could not be proven from its identity token -- no claim was sent')
        }
        $lic = $Licence
        if (-not $Community) {
            if (-not "$lic".Trim()) {
                try { $lic = [string](& $Seams.ReadSecret $script:SIInvardiaUpdateSecretLicence) }
                catch { return (& $out 'off' ("the SecurityInsight Pro licence could not be read from the install's Key Vault ({0}) -- an install key is claimed with the licence; the next run reads it again" -f ("$($_.Exception.Message)" -split "`n")[0].Trim())) }
            }
            if (-not "$lic".Trim()) { return (& $out 'off' 'no SecurityInsight Pro licence is installed -- an install key is claimed with the licence') }
        }

        $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl
        $http = if ($Seams['ClaimHttp']) { $Seams['ClaimHttp'] } else { { param($u, $b) Invoke-SIInvardiaUpdateHttp -Uri $u -Body $b -InstallKey '' -TimeoutSec $TimeoutSec } }
        $claimUri = '{0}/api/install-keys/claim' -f $base
        $claimBody = if ($Community) { New-SIInvardiaClaimBody -TenantId $tenant -Community } else { New-SIInvardiaClaimBody -TenantId $tenant -Licence ([string]$lic) }
        # framework UPDATE-RETRY-AFTER-1 (scope 2026-12-04: the install-key claim too): a 503 / 429 is asked again after
        # Retry-After (at most 120 s; 30 s without one), 3 attempts in all; above 120 s the answer comes back at once (the
        # 'waiting' rule below). RetrySleep: the wait (tests). A 503 / 429 is meant as "not served" -- but if Invardia served the
        # claim and only its answer was lost, the ask again is answered 409 keyExists: the key exists at Invardia and never
        # reached this install. That answer cannot be told from a key claimed by someone else, so it is said for what it is
        # (review round 2, item 8): the conflict's reason names the earlier busy answer and asks for the key to be sent again.
        # (scoped review, LOW: only a 503 counts -- a 429 is "slow down", an ask that was NOT served)
        $claimSeen = @{ Waits = 0 }
        $claimOnWait = { param($st, $sec, $att) if ([int]$st -eq 503) { $claimSeen.Waits++ }; if ($Seams['RetryOnWait']) { & $Seams['RetryOnWait'] $st $sec $att } }
        $r = Invoke-SIInvardiaRetry -Call { & $http $claimUri $claimBody } -Sleep $Seams['RetrySleep'] -OnWait $claimOnWait
        $claimBody = $null
        $code = [int]$r.Status
        $j = $null; if ("$($r.Body)".Trim()) { try { $j = "$($r.Body)" | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
        $p = { param($o, $n) if ($o -and $o.PSObject.Properties[$n]) { $o.$n } else { $null } }
        $why = { $t = "$(& $p $j 'reason')".Trim(); if (-not $t) { $t = "$(& $p $j 'error')".Trim() }; if ($t.Length -gt 300) { $t = $t.Substring(0, 297) + '...' }; Hide-SIInvardiaSecret $t }
        if ($code -in @(200, 201)) {
            $newKey = "$(& $p $j 'key')".Trim()
            if (-not (Test-SIInvardiaInstallKeyFormat $newKey)) { return (& $out 'error' 'Invardia answered the claim without a usable install key' $code) }
            & $store $newKey
            $upd = & $p $j 'updates'
            $State.updatesEndpoint = "$(& $p $upd 'endpoint')".Trim()
            $State.updatesHeader = "$(& $p $upd 'header')".Trim()
            $envName = "$(& $p $j 'environment')"
            $tel = & $p $j 'telemetryEnabled'
            return (& $out 'claimed' ("the install key was claimed{0} and stored in the Key Vault ({1})" -f $(if ($envName) { " for environment $envName" } else { '' }), $script:SIInvardiaUpdateSecretKey) $code $true $envName $tel)
        }
        switch ($code) {
            403 { return (& $out 'forbidden' ("Invardia refused the licence for the install key claim: {0}" -f $(if (& $why) { & $why } else { 'no reason given' })) 403) }
            409 {
                $err = "$(& $p $j 'error')".Trim()
                # a Community claim (no licence): two answers are NOT failures -- said plainly, the install goes on
                if ($Community -and $err -eq 'tenantKnown') {
                    return [pscustomobject]@{ Action = 'tenant-known'; Reason = 'this tenant belongs to a company with a SecurityInsight licence at Invardia -- connect it with that licence (the Pro install from your installation page) instead; this install stays anonymous'; StatusCode = 409; HasKey = $false; Environment = ''; TelemetryEnabled = $null }
                }
                if ($Community -and $err -eq 'keyExists') {
                    $back = ''; try { $back = "$(& $Seams.ReadSecret $script:SIInvardiaUpdateSecretKey)".Trim() } catch { $back = '' }
                    $has = [bool](Test-SIInvardiaInstallKeyFormat $back); $back = $null
                    return [pscustomobject]@{ Action = 'exists'; Reason = $(if ($has) { 'this install is already connected to Invardia -- the key stored for it is kept' } else { Get-SIInvardiaKeyExistsText -State $State -Seams $Seams }); StatusCode = 409; HasKey = $has; Environment = ''; TelemetryEnabled = $null }
                }
                $msg = switch -Regex ($err) {
                    '^keyExists$'                     { Get-SIInvardiaKeyExistsText -State $State -Seams $Seams }
                    '^tenantBelongsToAnotherCompany$' { 'this tenant belongs to another company at Invardia -- contact Invardia support' }
                    default                           { "Invardia refused the claim (409{0}) -- contact Invardia support" -f $(if ($err) { ": $err" } else { '' }) }
                }
                if ($err -eq 'keyExists' -and $claimSeen.Waits -gt 0) {
                    $msg = 'Invardia was busy at the first ask and then answered that the key already exists: the first ask was probably served, so the key exists at Invardia but did not reach this install -- ask Invardia support to send this install''s key again, then claim it again once'
                }
                return (& $out 'conflict' $msg 409)
            }
            422 {
                $fields = @(); try { $fields = @($j.fields | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.PSObject.Properties['field']) { "$($_.field)" } else { ($_ | ConvertTo-Json -Compress) } }) } catch { }
                return (& $out 'invalid' ("Invardia refused the claim as invalid; fields: {0}" -f $(if ($fields.Count) { $fields -join ', ' } else { 'none named' })) 422)
            }
            429 { return (& $out 'waiting' 'Invardia asked to slow down -- the claim is tried again on a later run' 429) }
            0   { return (& $out 'network' ("Invardia could not be reached for the install key claim: {0}" -f (Hide-SIInvardiaSecret ([string]$r.Error)))) }
            default {
                if ($code -ge 500) { return (& $out 'network' ("Invardia answered {0} to the install key claim -- tried again on a later run" -f $code) $code) }
                return (& $out 'error' ("Invardia answered {0} to the install key claim{1}" -f $code, $(if (& $why) { ": $(& $why)" } else { '' })) $code)
            }
        }
    } catch {
        & $out 'error' (Hide-SIInvardiaSecret ("the install key claim did not complete: {0}" -f $_.Exception.Message) -Secret $newKey)
    } finally { $newKey = $null }
}

# =====================================================================================================================
#  The real seams, and the guided install's first package
# =====================================================================================================================
function New-SIInvardiaUpdateSeams {
    <#
        The seams for a real run against the install's Key Vault: ReadSecret / WriteSecret over REST through SecurityInsight's
        own sign-in (#521, no az CLI: -Mode Rest for the updater job, -Mode Az as setup names the same client). The same Key
        Vault access the licence request client uses (engine/_shared/SI-LicenceRequest.ps1), so both read the vault the same way.
    #>
    param([Parameter(Mandatory)][string]$VaultName, [ValidateSet('Az', 'Rest')][string]$Mode = 'Rest', [string]$SubscriptionId)
    if (-not (Get-Command -Name New-SILicenceRequestSeams -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-LicenceRequest.ps1')) }
    $lr = New-SILicenceRequestSeams -VaultName $VaultName -Mode $Mode -SubscriptionId $SubscriptionId
    # TenantId = the 'tid' of the identity's own token (the install key claim sends it; never config).
    $out = @{ ReadSecret = $lr.ReadSecret; WriteSecret = $lr.WriteSecret; TenantId = $lr.TenantId }
    # Invardia S16: the versions of SI-InstallId -- the pull sends the FIRST id written (Get-SIInvardiaInstallId)
    if ($lr['ReadVersions']) { $out.ReadVersions = $lr.ReadVersions }
    $out
}

function Save-SIInvardiaPackage {
    <#
        THE GUIDED INSTALL'S FIRST DOWNLOAD through the same pull (#225 hand-over contract v2): ask for the code manifest of
        -Ring (the ring the new install goes into, 0-3 -- UPDATE-1.7: SI decides it; the bootstrap passes the install's ring,
        3 for a customer install named 'prod'; none = nothing is fetched, and the reason says so) with the customer's licence, verify it, download the archive, check its size + SHA-256, check it
        holds SOLUTIONS/SecurityInsight with the VERSION the manifest names, and extract that folder into -OutDir/SecurityInsight.
        Returns @{ Ok; Action; Path (the SecurityInsight folder to run setup/Install-SecurityInsight from); Version; Sequence;
        Ring; ManualStep; Reason }. NEVER throws; the install key is never in anything it returns.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InstallKey, [Parameter(Mandatory)][string]$LicenceText, [Parameter(Mandatory)][string]$OutDir,
          [string]$BaseUrl, [System.Collections.IDictionary]$Seams = @{}, [AllowNull()]$Ring = $null)
    $res = { param($ok, $act, $why, $p = '', $r = $null) [pscustomobject]@{ Ok = $ok; Action = $act; Path = $p; Reason = $why
        Version = $(if ($r) { $r.Version } else { '' }); Sequence = $(if ($r) { $r.Sequence } else { -1 }); Ring = $(if ($r) { $r.Ring } else { $null })
        ManualStep = $(if ($r) { $r.ManualStep } else { '' }) } }
    try {
        $r = Get-SIInvardiaUpdate -Kind code -OutDir $OutDir -Seams $Seams -BaseUrl $BaseUrl -InstallKey $InstallKey -Licence $LicenceText -Ring $Ring
        if ($r.Action -ne 'update' -or -not $r.File) { return (& $res $false $r.Action $r.Reason '' $r) }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $dst = [IO.Path]::Combine($OutDir, 'SecurityInsight')
        if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Recurse -Force }
        $zip = [System.IO.Compression.ZipFile]::OpenRead($r.File)
        $n = 0; $tops = @{}
        try {
            foreach ($e in $zip.Entries) {
                $name = $e.FullName -replace '\\', '/'
                $i = $name.IndexOf('/'); if ($i -lt 0) { continue }
                $tops[$name.Substring(0, $i)] = $true
                $rel = $name.Substring($i + 1)
                if (-not $rel.StartsWith('SOLUTIONS/SecurityInsight/') -or $rel.EndsWith('/')) { continue }
                $sub = $rel.Substring('SOLUTIONS/SecurityInsight/'.Length)
                if ($sub.Contains('..')) { continue }
                $f = [IO.Path]::Combine($dst, ($sub -replace '/', [IO.Path]::DirectorySeparatorChar))
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $f) | Out-Null
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $f, $true)
                $n++
            }
        } finally { $zip.Dispose() }
        if ($tops.Count -ne 1 -or $n -eq 0) { return (& $res $false 'refused' 'the archive is not a SecurityInsight release (one folder with SOLUTIONS/SecurityInsight)' '' $r) }
        $vf = [IO.Path]::Combine($dst, 'VERSION')
        $v = if (Test-Path -LiteralPath $vf) { ([IO.File]::ReadAllText($vf)).Trim() } else { '' }
        if (-not (Test-SIInvardiaReleaseOfVersion -Released $r.Version -Archive $v)) { return (& $res $false 'refused' ("the archive holds SecurityInsight '{0}', not the {1} the manifest names" -f $v, $r.Version) '' $r) }
        & $res $true 'update' ("SecurityInsight {0} downloaded and verified ({1} files)" -f $v, $n) $dst $r
    } catch { & $res $false 'error' (Hide-SIInvardiaSecret ("the package could not be fetched: {0}" -f $_.Exception.Message) -Secret $InstallKey) }
}

# =====================================================================================================================
#  The vendor's release upload (setup/Publish-SIRelease.ps1) -- pure request builder
# =====================================================================================================================
function New-SIInvardiaReleaseRequest {
    <#
        PURE. The publish request of contract section 10: POST <base>/api/releases/securityinsight?kind=<kind>&version=<v>
        [&minFromVersion=][&image=], the raw file as the body (application/zip for code, application/json for templates),
        optional X-Release-Notes / X-Release-Manual-Step (URL-encoded), Authorization: Bearer <publisher token>.
        -Ring 0-3 (UPDATE-1.7, SI decides the ring): &ring=<n> -- published AND released to that ring in one call; -1 = only
        registered (released later with New-SIInvardiaRingReleaseRequest).
        -EngineChanged 'true' | 'false' (CR4 #654, Invardia 1.0.445): &engineChanged=<v> -- whether the release changes engine
        code, which starts the strict-guard period at the installs; '' = not said (Invardia's default).
        -ChangedScopes (CR3 #657, framework 12.11e item 3): &changedScopes=<id,id,...> | * -- the components the release
        changed (Format-SIReleaseChangedScopes: '*' = every component, a core file); '' = not sent.
        Returns @{ Method; Uri; ContentType; Headers; InFile }. The token is only ever in Headers.
    #>
    param([Parameter(Mandatory)][ValidateSet('code', 'templates')][string]$Kind, [Parameter(Mandatory)][string]$Version,
          [Parameter(Mandatory)][string]$FilePath, [string]$BaseUrl, [string]$AccessToken, [string]$Notes, [string]$ManualStep,
          [string]$MinFromVersion, [string]$Image, [ValidateRange(-1, 3)][int]$Ring = -1,
          [ValidateSet('', 'true', 'false')][string]$EngineChanged = '',
          [AllowEmptyString()][string]$ChangedScopes = '')
    if ("$Version".Trim() -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { throw "not a release version: '$Version'" }
    $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl
    $q = 'kind={0}&version={1}' -f $Kind, [uri]::EscapeDataString($Version.Trim())
    if ("$MinFromVersion".Trim()) { $q += '&minFromVersion=' + [uri]::EscapeDataString($MinFromVersion.Trim()) }
    if ("$Image".Trim()) { $q += '&image=' + [uri]::EscapeDataString($Image.Trim()) }
    if ($Ring -ge 0) { $q += '&ring=' + $Ring }
    if ($EngineChanged) { $q += '&engineChanged=' + $EngineChanged }
    if ("$ChangedScopes".Trim()) { $q += '&changedScopes=' + [uri]::EscapeDataString("$ChangedScopes".Trim()) }
    $h = [ordered]@{ Accept = 'application/json' }
    if ($AccessToken) { $h['Authorization'] = 'Bearer ' + $AccessToken }
    if ("$Notes".Trim()) { $h['X-Release-Notes'] = [uri]::EscapeDataString($Notes.Trim()) }
    if ("$ManualStep".Trim()) { $h['X-Release-Manual-Step'] = [uri]::EscapeDataString($ManualStep.Trim()) }
    [pscustomobject]@{
        Method = 'POST'; Uri = ('{0}/api/releases/{1}?{2}' -f $base, $script:SIInvardiaUpdateProduct, $q)
        ContentType = $(if ($Kind -eq 'code') { 'application/zip' } else { 'application/json' }); Headers = $h; InFile = $FilePath
    }
}

# =====================================================================================================================
#  SI decides the version AND the ring; Invardia relays (framework UPDATE-1.7, operator 2026-10-06) -- pure builders for
#  the release calls of SI's publisher identity (setup/Publish-SIRelease.ps1, setup/Publish-SICommunityRelease.ps1)
# =====================================================================================================================
function ConvertFrom-SIJsonText {
    <# PURE. JSON text -> objects, with ISO date strings KEPT as text where the shell can (pwsh 7.5+: -DateKind String), so a
       time is judged by what was written ("+02:00" stays "+02:00"), never by what ConvertFrom-Json made of it. THROWS on
       text that is not JSON. #>
    # -NoDateKind: the path a shell before pwsh 7.5 takes (tests)
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [switch]$NoDateKind)
    if (-not $NoDateKind -and (Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { return ($Text | ConvertFrom-Json -DateKind String -ErrorAction Stop) }
    # before pwsh 7.5 (review round 2): every ISO date string is marked first so ConvertFrom-Json leaves it as text, then the
    # mark is taken off again -- "+00:00" stays "+00:00" (UTC), "+02:00" stays "+02:00" (refused by the caller)
    $mark = '~si-iso~'
    $o = ([regex]::Replace($Text, '"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}[^"]*)"', ('"' + $mark + '$1"'))) | ConvertFrom-Json -ErrorAction Stop
    $un = $null
    $un = { param($v)
        if ($v -is [string]) { if ($v.StartsWith($mark)) { return $v.Substring($mark.Length) }; return $v }
        if ($v -is [System.Array]) { return ,@($v | ForEach-Object { & $un $_ }) }
        if ($v -is [System.Management.Automation.PSCustomObject]) { foreach ($pp in @($v.PSObject.Properties)) { $v.($pp.Name) = (& $un $pp.Value) }; return $v }
        $v }
    & $un $o
}

function ConvertTo-SIRingTestGate {
    <#
        PURE (framework RING-GATE-PROOF, Invardia 2026-11-11; SI #1186). A ring call's "testGate" -- from an object, a
        hashtable or JSON text -- as Invardia takes it: [ordered]@{ commit (7-40 hex, lower case); run (1-200 characters);
        result green | red; at (ISO UTC, yyyy-MM-ddTHH:mm:ssZ) }. THROWS on anything malformed (Invardia would answer 422
        and write nothing). An "at" that came back from ConvertFrom-Json as a [datetime] is made ISO UTC again, never refused
        for it (PIM 3.1.4's ring calls were refused locally by exactly that).
    #>
    param([Parameter(Mandatory)][AllowNull()]$TestGate)
    $tg = $TestGate
    if ($tg -is [string]) { try { $tg = ConvertFrom-SIJsonText -Text $tg } catch { throw 'testGate is not JSON' } }
    if ($null -eq $tg) { throw 'no testGate' }
    $g = { param($k) if ($tg -is [System.Collections.IDictionary]) { $tg[$k] } elseif ($tg.PSObject.Properties[$k]) { $tg.$k } else { $null } }
    $commit = "$(& $g 'commit')".Trim().ToLowerInvariant()
    $run = "$(& $g 'run')".Trim()
    $result = "$(& $g 'result')".Trim().ToLowerInvariant()
    $atRaw = & $g 'at'
    $at = if ($atRaw -is [datetime]) { $atRaw.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
          elseif ($atRaw -is [datetimeoffset]) { $atRaw.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
          else { "$atRaw".Trim() }
    $bad = New-Object System.Collections.Generic.List[string]
    if ($commit -notmatch '^[0-9a-f]{7,40}$') { $bad.Add('commit (7-40 hex)') }
    if (-not $run -or $run.Length -gt 200) { $bad.Add('run (1-200 characters)') }
    if ($result -notin @('green', 'red')) { $bad.Add('result (green | red)') }
    if ($at -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$') { $bad.Add('at (ISO UTC)') }
    if ($bad.Count) { throw ('testGate malformed: {0}' -f ($bad -join ', ')) }
    $out = [ordered]@{ commit = $commit; run = $run; result = $result; at = $at }
    # RELEASE-FLOW-2: the change label a testGate carries stays in it (text | logic | data | image); another value THROWS
    $cl = "$(& $g 'changeLabel')".Trim().ToLowerInvariant()
    if ($cl) { if ($cl -notin (Get-SIRingChangeLabels)) { throw ('testGate malformed: changeLabel ''{0}'' (text | logic | data | image)' -f $cl) }; $out['changeLabel'] = $cl }
    # TWO-AGENT-CHECK-1 (#1404): reviewer verdicts + findings the testGate already carries (a stored proof, a given one) stay
    # in it -- checked again against its commit (ConvertTo-SIRingReviews; a malformed set THROWS, nothing is sent)
    $rs = Get-SIRingReviewsShape
    $rvIn = & $g $rs.Reviews
    if ($null -ne $rvIn) {
        $rv = ConvertTo-SIRingReviews -Reviews @($rvIn) -Findings (& $g $rs.Findings) -Commit $commit
        $out[$rs.Reviews] = $rv[$rs.Reviews]; $out[$rs.Findings] = $rv[$rs.Findings]
    }
    # framework CONFORMANCE-SELF-CHECK-1: the self-checks the gate ran stay in it -- testGate.conformance [{ rule, version, check,
    # pass }], soft (Invardia drops what it cannot read): an item without a rule or a check, or with a pass that is not a
    # boolean, is left out; at most 400 items
    $cfIn = & $g 'conformance'
    if ($null -ne $cfIn) { $out['conformance'] = @(ConvertTo-SIRingConformance -Items @($cfIn)) }
    # PERF-REGRESS-1 point 4 (Invardia TESTGATE-PERF-1): the speed proof a testGate carries stays in it when it has Invardia's
    # exact shape; a malformed one is LEFT OUT (soft, as Invardia drops it -- never a refused ring call)
    $pfIn = & $g 'perf'
    if ($null -ne $pfIn) { $pf = ConvertTo-SIRingPerf -Perf $pfIn; if ($pf.Perf) { $out['perf'] = $pf.Perf } }
    $out
}

function ConvertTo-SIRingPerf {
    <#
        PURE (PERF-REGRESS-1 point 4; Invardia TESTGATE-PERF-1, packages/core/src/testgate.ts parsePerfWhy -- the same checks, in
        the same order). testGate.perf as Invardia keeps it:
          { state: a word ^[a-z0-9][a-z0-9-]{0,29}$ (lower-cased); proofRun: plain text 1-200; steps: 1-12 of { step: plain text
            1-60, no two the same (case ignored); medianSec: 0-604800 or null; proofSec: 0-604800 } }
        plain text = trimmed, no < >, no control character. Returns @{ Perf (the [ordered] perf, seconds to 3 decimals; $null
        when malformed); Why (Invardia's reason word: notAnObject | state | proofRun | steps | step | medianSec | proofSec |
        duplicateStep; '' when it reads); Index }.
    #>
    param([AllowNull()]$Perf)
    $no = { param($w, $i) [pscustomobject]@{ Perf = $null; Why = $w; Index = $i } }
    $p = $Perf
    if ($p -is [string]) { try { $p = ConvertFrom-SIJsonText -Text $p } catch { return (& $no 'notAnObject' $null) } }
    if ($null -eq $p -or $p -is [string] -or $p -is [ValueType] -or ($p -is [System.Collections.IEnumerable] -and $p -isnot [System.Collections.IDictionary])) { return (& $no 'notAnObject' $null) }
    $g = { param($o, $k) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $plain = { param($v, [int]$max) if ($v -isnot [string]) { return $null }; $t = $v.Trim(); if (-not $t -or $t.Length -gt $max) { return $null }
               foreach ($ch in $t.ToCharArray()) { $n = [int]$ch; if ($ch -eq '<' -or $ch -eq '>' -or $n -lt 32 -or $n -eq 127) { return $null } }; $t }
    $secs = { param($v) if ($null -eq $v -or $v -is [string] -or $v -is [bool] -or $v -isnot [ValueType]) { return $null }
              try { $d = [double]$v } catch { return $null }; if ([double]::IsNaN($d) -or [double]::IsInfinity($d) -or $d -lt 0 -or $d -gt 604800) { return $null }; [Math]::Round($d, 3) }
    $st = & $g $p 'state'
    if ($st -isnot [string] -or $st.Trim().ToLowerInvariant() -cnotmatch '^[a-z0-9][a-z0-9-]{0,29}$') { return (& $no 'state' $null) }
    $run = & $plain (& $g $p 'proofRun') 200
    if (-not $run) { return (& $no 'proofRun' $null) }
    # read by plain assignment: a scriptblock's output, or an 'if' used as a value, would unroll a one-step list into the step
    $stepsIn = $null
    if ($p -is [System.Collections.IDictionary]) { $stepsIn = $p['steps'] } elseif ($p.PSObject.Properties['steps']) { $stepsIn = $p.steps }
    if ($null -eq $stepsIn -or $stepsIn -is [string] -or $stepsIn -is [System.Collections.IDictionary] -or $stepsIn -isnot [System.Collections.IEnumerable]) { return (& $no 'steps' $null) }
    $arr = @($stepsIn)
    if (-not $arr.Count -or $arr.Count -gt 12) { return (& $no 'steps' $null) }
    $seen = @{}; $out = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $arr.Count; $i++) {
        $s = $arr[$i]
        if ($null -eq $s -or $s -is [string] -or $s -is [ValueType] -or ($s -is [System.Collections.IEnumerable] -and $s -isnot [System.Collections.IDictionary])) { return (& $no 'step' $i) }
        $name = & $plain (& $g $s 'step') 60
        if (-not $name) { return (& $no 'step' $i) }
        if ($seen.ContainsKey($name.ToLowerInvariant())) { return (& $no 'duplicateStep' $i) }
        $seen[$name.ToLowerInvariant()] = $true
        # medianSec must be THERE: a number, or null (no earlier run); left out = malformed (Invardia: undefined is no number)
        $hasM = if ($s -is [System.Collections.IDictionary]) { $s.Contains('medianSec') } else { $null -ne $s.PSObject.Properties['medianSec'] }
        $mRaw = & $g $s 'medianSec'; $m = & $secs $mRaw
        if (-not $hasM -or ($null -ne $mRaw -and $null -eq $m)) { return (& $no 'medianSec' $i) }
        $pr = & $secs (& $g $s 'proofSec')
        if ($null -eq $pr) { return (& $no 'proofSec' $i) }
        $out.Add([ordered]@{ step = $name; medianSec = $m; proofSec = $pr })
    }
    [pscustomobject]@{ Perf = [ordered]@{ state = $st.Trim().ToLowerInvariant(); proofRun = $run; steps = @($out.ToArray()) }; Why = ''; Index = $null }
}

function Test-SIRingNoteToOwner {
    <#
        PURE (framework RELEASE-ASK-PLAIN-1; Invardia packages/core/src/releaseaskplain.ts parseNoteToOwner). May -Note go as the
        ring call's noteToOwner? Plain words of 1-600 characters (no control / format character, no < >, no line break), no web
        link (no '://', no 'www.'); only on a ring 2 / 3 call and never on an image-only call (Invardia answers 422 'noteToOwner'
        otherwise). Returns @{ Ok; Why; Note (trimmed) }.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Note, [int]$Ring, [switch]$ImageOnly)
    $t = "$Note".Trim()
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w; Note = $t } }
    if (-not $t) { return (& $no 'noteToOwner is empty') }
    if ($Ring -lt 2) { return (& $no 'noteToOwner goes on a ring 2 / 3 call only') }
    if ($ImageOnly) { return (& $no 'noteToOwner never goes with an image-only call') }
    if ($t.Length -gt 600) { return (& $no 'noteToOwner is over 600 characters') }
    if ($t -match '[<>\p{Cc}\p{Cf}]') { return (& $no 'noteToOwner holds a < >, a line break or a control character') }
    if ($t.Contains('://') -or $t.ToLowerInvariant().Contains('www.')) { return (& $no 'noteToOwner holds a web link') }
    [pscustomobject]@{ Ok = $true; Why = ''; Note = $t }
}

function ConvertTo-SIRingConformance {
    <# PURE (framework CONFORMANCE-SELF-CHECK-1). The testGate.conformance list as Invardia takes it: each [ordered]{ rule; version
       (vN); check (at most 500 characters); pass (boolean) }; a malformed item is LEFT OUT (soft -- never a refused ring call);
       at most 400 items. #>
    param([AllowEmptyCollection()][AllowNull()][object[]]$Items = @())
    $g = { param($o, $k) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $n = 0
    foreach ($i in @($Items | Where-Object { $null -ne $_ })) {
        if ($n -ge 400) { break }
        $rule = "$(& $g $i 'rule')".Trim(); $ver = "$(& $g $i 'version')".Trim(); $chk = "$(& $g $i 'check')".Trim(); $pass = & $g $i 'pass'
        if ($rule -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' -or $ver -notmatch '^v\d{1,4}$' -or -not $chk -or $pass -isnot [bool]) { continue }
        if ($chk.Length -gt 500) { $chk = $chk.Substring(0, 500) }
        [ordered]@{ rule = $rule; version = $ver; check = $chk; pass = [bool]$pass }
        $n++
    }
}

function Get-SIRingChangeLabels { <# PURE. RELEASE-FLOW-2: the labels a ring call's testGate.changeLabel takes. #> @('text', 'logic', 'data', 'image') }

function Set-SIRingChangeLabel {
    <# PURE. RELEASE-FLOW-2 (framework; board task 08732024): -TestGate with testGate.changeLabel = -Label (text | logic | data |
       image: what the release's diff changes, the highest in it). THROWS on another label. #>
    param([Parameter(Mandatory)]$TestGate, [Parameter(Mandatory)][string]$Label)
    $l = "$Label".Trim().ToLowerInvariant()
    if ($l -notin (Get-SIRingChangeLabels)) { throw ("not a change label: '{0}' (text | logic | data | image)" -f $Label) }
    $tg = ConvertTo-SIRingTestGate -TestGate $TestGate
    $tg['changeLabel'] = $l
    $tg
}

function Get-SIRingReviewsShape {
    <#
        PURE. THE ONE PLACE the ring call's reviewer verdicts are named (framework TWO-AGENT-CHECK-1, Invardia bfbccf0f; SI #1404).
        Invardia's shape (2026-11-26): INSIDE the testGate object --
          "testGate": { commit, run, result, at,
                        "reviews":  [ { "agent": <text, at most 60>, "verdict": "PASS" | "FAIL", "at": <ISO-8601 UTC>,
                                        "commit": <40 hex, = testGate.commit> }, ... ],
                        "findings": { "raised": <int>, "agreedRight": <int>, "agreedWrong": <int> } }
        Reviews / Findings: the keys inside testGate. Agent / Verdict / At / Commit: an entry's keys. Raised / AgreedRight /
        AgreedWrong: the findings' keys. Pass: the verdict a ring call takes (Verdicts: every verdict Invardia knows). Min: the
        fewest DISTINCT agents with Pass. AgentMax: an agent id's longest length. Change the shape HERE only.
    #>
    [ordered]@{ Reviews = 'reviews'; Findings = 'findings'; Agent = 'agent'; Verdict = 'verdict'; At = 'at'; Commit = 'commit'
                Raised = 'raised'; AgreedRight = 'agreedRight'; AgreedWrong = 'agreedWrong'
                Pass = 'PASS'; Verdicts = @('PASS', 'FAIL'); Min = 2; AgentMax = 60 }
}

function ConvertTo-SIRingReviews {
    <#
        PURE (framework TWO-AGENT-CHECK-1, Invardia bfbccf0f; SI #1404). The reviewer verdicts + the findings a ring call's
        testGate carries (Get-SIRingReviewsShape) -- from JSON text or an object { reviews: [...], findings: {...} }, or an array
        of entries with -Findings given beside it. Returns [ordered]@{ reviews = @([ordered]@{ agent; verdict; at; commit });
        findings = [ordered]@{ raised; agreedRight; agreedWrong } }.
        THROWS -- the LOCAL refusal, before any call -- unless:
          * at least Min (2) entries, every agent id given (1-60 characters) and DISTINCT (case-insensitive);
          * every verdict PASS (a FAIL on the release commit means the two-agent check did not pass: nothing is sent);
          * every "at" ISO-8601 UTC as WRITTEN (Z or +00:00; JSON text is read with its dates kept as text, ConvertFrom-SIJsonText;
            a [datetime] is taken only when its kind is Utc), not in the future (more than 5 minutes after -Now), and not
            before -NotBefore (the reviewed commit's commit time, when the caller knows it: a review older than the commit
            it names did not review it);
          * every commit 40 hex and EXACTLY the commit the testGate names (-Commit, 40 hex; BUILD-COMMIT-1: never a prefix or a
            short form) -- a review of another tree never proves this one; all entries name the same commit;
          * findings given, each an exact JSON whole number >= 0 (never text: "3" is refused), and raised = agreedRight + agreedWrong (owner: every finding was agreed
            right -- fixed before the merge -- or wrong -- reason recorded -- by both agents and the author; no agreement = FAIL).
    #>
    param([AllowNull()]$Reviews, [AllowNull()]$Findings = $null, [AllowEmptyString()][string]$Commit = '',
          [AllowNull()][Nullable[datetime]]$NotBefore = $null, [datetime]$Now = [datetime]::UtcNow, [int]$SkewMinutes = 5)
    $s = Get-SIRingReviewsShape
    $r = $Reviews
    if ($r -is [string]) {
        if (-not "$r".Trim()) { throw 'reviews: none given' }
        try { $r = ConvertFrom-SIJsonText -Text $r } catch { throw 'reviews is not JSON' }
    }
    $g = { param($o, $k) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $fd = $Findings
    if ($fd -is [string]) { if ("$fd".Trim()) { try { $fd = ConvertFrom-SIJsonText -Text $fd } catch { throw 'findings is not JSON' } } else { $fd = $null } }
    # an object that carries the list (and the findings) under their names: { "reviews": [ ... ], "findings": { ... } }
    $wrapped = ($null -ne $r -and $r -isnot [System.Array] -and $r -isnot [System.Collections.IList] -and
                $(if ($r -is [System.Collections.IDictionary]) { $r.Contains($s.Reviews) } else { [bool]$r.PSObject.Properties[$s.Reviews] }))
    if ($wrapped) {
        if ($null -eq $fd) { $fd = & $g $r $s.Findings }
        $r = & $g $r $s.Reviews
    }
    $list = @(@($r) | Where-Object { $null -ne $_ })
    $bad = New-Object System.Collections.Generic.List[string]
    if ($list.Count -lt [int]$s.Min) { throw ('reviews refused: {0} given -- a ring call needs at least {1} independent reviewer verdicts on the release commit (TWO-AGENT-CHECK-1)' -f $list.Count, $s.Min) }
    $tc = "$Commit".Trim().ToLowerInvariant()
    if ($tc -notmatch '^[0-9a-f]{40}$') { $bad.Add('the testGate names no full 40-hex commit to match the reviews to (BUILD-COMMIT-1)') }
    $seen = @{}; $commits = @{}
    $out = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $list.Count; $i++) {
        $e = $list[$i]; $n = $i + 1
        $agent = "$(& $g $e $s.Agent)".Trim()
        $verdict = "$(& $g $e $s.Verdict)".Trim().ToUpperInvariant()
        $atRaw = & $g $e $s.At
        $at = ''; $atUtc = $null
        # a [datetime] only when it IS UTC (ConvertFrom-Json before pwsh 7.5 turns "+02:00" into a Local one: refused)
        if ($atRaw -is [datetime]) { if ($atRaw.Kind -eq [DateTimeKind]::Utc) { $atUtc = $atRaw } }
        elseif ($atRaw -is [datetimeoffset]) { if ($atRaw.Offset -eq [TimeSpan]::Zero) { $atUtc = $atRaw.UtcDateTime } }
        else {
            $t = "$atRaw".Trim()
            $o = [datetimeoffset]::MinValue
            if ($t -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|\+00:00)$' -and
                [datetimeoffset]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) {
                $atUtc = $o.UtcDateTime
            }
        }
        if ($null -ne $atUtc) { $at = $atUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        $ec = "$(& $g $e $s.Commit)".Trim().ToLowerInvariant()
        if (-not $agent -or $agent.Length -gt [int]$s.AgentMax) { $bad.Add(('review {0}: agent (1-{1} characters)' -f $n, $s.AgentMax)) }
        elseif ($seen.ContainsKey($agent.ToLowerInvariant())) { $bad.Add(('review {0}: agent {1} reviewed twice -- the reviewers must be distinct' -f $n, $agent)) }
        else { $seen[$agent.ToLowerInvariant()] = $true }
        if ($verdict -notin @($s.Verdicts)) { $bad.Add(('review {0}: verdict {1} ({2})' -f $n, $(if ($verdict) { $verdict } else { 'none' }), (@($s.Verdicts) -join ' | '))) }
        elseif ($verdict -ne $s.Pass) { $bad.Add(('review {0}: verdict {1} -- only {2} from every reviewer reaches a ring' -f $n, $verdict, $s.Pass)) }
        if (-not $at) { $bad.Add(('review {0}: at (ISO-8601 UTC, yyyy-MM-ddTHH:mm:ssZ)' -f $n)) }
        elseif ($atUtc -gt $Now.ToUniversalTime().AddMinutes([Math]::Abs($SkewMinutes))) { $bad.Add(('review {0}: at {1} is in the future' -f $n, $at)) }
        elseif ($null -ne $NotBefore -and $atUtc -lt ([datetime]$NotBefore).ToUniversalTime()) { $bad.Add(('review {0}: at {1} is before the reviewed commit was made ({2:yyyy-MM-ddTHH:mm:ssZ}) -- it did not review that commit' -f $n, $at, ([datetime]$NotBefore).ToUniversalTime())) }
        if ($ec -notmatch '^[0-9a-f]{40}$') { $bad.Add(('review {0}: commit (40 hex, the release commit)' -f $n)) }
        elseif ($tc -match '^[0-9a-f]{40}$' -and $ec -cne $tc) { $bad.Add(('review {0}: reviewed {1}, the testGate (the release commit) is {2} -- the reviewed tree is not the released tree' -f $n, $ec, $tc)) }
        else { $commits[$ec] = $true }
        $x = [ordered]@{}
        $x[$s.Agent] = $agent; $x[$s.Verdict] = $verdict; $x[$s.At] = $at; $x[$s.Commit] = $ec
        $out.Add($x)
    }
    if ($commits.Count -gt 1) { $bad.Add(('the reviews name {0} different commits' -f $commits.Count)) }
    $fo = [ordered]@{}
    if ($null -eq $fd) { $bad.Add(('findings ({0}, {1}, {2}) not given' -f $s.Raised, $s.AgreedRight, $s.AgreedWrong)) }
    else {
        $num = @{}
        foreach ($k in @($s.Raised, $s.AgreedRight, $s.AgreedWrong)) {
            $v = & $g $fd $k
            # an exact JSON whole number only: text ("3"), a fraction or a negative is refused
            if (($v -is [int] -or $v -is [long] -or $v -is [int16] -or $v -is [byte]) -and $v -ge 0 -and $v -le 999999999) { $num[$k] = [int]$v; $fo[$k] = $num[$k] }
            else { $bad.Add(('findings: {0} (a whole number >= 0)' -f $k)) }
        }
        if ($num.Count -eq 3 -and $num[$s.Raised] -ne ($num[$s.AgreedRight] + $num[$s.AgreedWrong])) {
            $bad.Add(('findings: {0} raised, but {1} agreed right + {2} agreed wrong -- every finding must be agreed right or wrong by both reviewers and the author (no agreement = FAIL)' -f $num[$s.Raised], $num[$s.AgreedRight], $num[$s.AgreedWrong]))
        }
    }
    if ($bad.Count) { throw ('reviews refused: {0}' -f ($bad -join '; ')) }
    $res = [ordered]@{}
    $res[$s.Reviews] = @($out.ToArray()); $res[$s.Findings] = $fo
    $res
}

function Add-SIRingTestGateReviews {
    <#
        PURE (TWO-AGENT-CHECK-1, SI #1404). The testGate (ConvertTo-SIRingTestGate shape) with the reviewer verdicts and the
        findings put INSIDE it (Get-SIRingReviewsShape) -- -Reviews: JSON text / object { reviews, findings } / an array (with
        -Findings). Checked against the testGate's commit (ConvertTo-SIRingReviews); THROWS on a refusal. When the testGate
        names its commit in short form, the reviews are refused (BUILD-COMMIT-1: exact 40-hex equality, never a prefix -- a plan
        shows exactly what a send would refuse).
        -Reviews $null: the testGate as it is.
    #>
    param([Parameter(Mandatory)][AllowNull()]$TestGate, [AllowNull()]$Reviews, [AllowNull()]$Findings = $null, [AllowNull()][Nullable[datetime]]$NotBefore = $null)
    $tg = ConvertTo-SIRingTestGate -TestGate $TestGate
    if ($null -eq $Reviews -or ($Reviews -is [string] -and -not "$Reviews".Trim())) { return $tg }
    $s = Get-SIRingReviewsShape
    $rv = ConvertTo-SIRingReviews -Reviews $Reviews -Findings $Findings -Commit $tg.commit -NotBefore $NotBefore
    $tg[$s.Reviews] = $rv[$s.Reviews]; $tg[$s.Findings] = $rv[$s.Findings]
    $tg
}

function Test-SIRingTestGateHasReviews {
    <# PURE. Does -TestGate (any form ConvertTo-SIRingTestGate takes) carry reviewer verdicts? Never throws. #>
    param([AllowNull()]$TestGate)
    try {
        $s = Get-SIRingReviewsShape
        $tg = ConvertTo-SIRingTestGate -TestGate $TestGate
        [bool]($tg.Contains($s.Reviews) -and @($tg[$s.Reviews]).Count)
    } catch { $false }
}

function New-SIInvardiaRingReleaseRequest {
    <#
        PURE. Release a version Invardia already holds to ONE ring:
          POST <base>/api/releases/securityinsight/<kind>/rings/<ring>   { version[, tag][, testGate] }   (kind code | templates | community)
        -TestGate (framework RING-GATE-PROOF, #1186): the green quick-gate run on exactly the release commit
        (ConvertTo-SIRingTestGate shape; setup\_shared\SI-ReleaseGateProof.ps1 decides it). A request that will be SENT (it
        carries -AccessToken) without one is refused here -- no ring call ever leaves without its proof; a plan (no token)
        shows the body without it. BUILD-COMMIT-1: a request that will be SENT whose testGate.commit is not 40 hex is refused.
        -Reviews (+ -Findings) (framework TWO-AGENT-CHECK-1, #1404): testGate.reviews [{ agent, verdict, at, commit }] and
        testGate.findings { raised, agreedRight, agreedWrong } (Get-SIRingReviewsShape) -- the /check dry run carries the same
        body (New-SIInvardiaRingCheckRequest builds it from the same arguments).
        Community: rings 0-3, as Pro (framework PRO-COMMUNITY-SAME, SI #1207). Only SI's publisher identity may call it.
        -EngineChanged 'true' | 'false' (CR4 #654): sets engineChanged on that version's record (a version published before
        SI said it); '' = not sent.
        -ChangedScopes (CR3 #657): the components the release changed, as a JSON list (changedScopes: [id, ...] or ['*']);
        '' = not sent. The same text Format-SIReleaseChangedScopes gives the publish call (comma-separated).
        -ImageOnly + -ImageDiff (framework IMAGE-PATCH-1 point 8, IMAGE-ONLY-AUTO-1; SI #1204): the version is an IMAGE-ONLY
        release (base digests / version stamps / notes only) -- the body adds "imageOnly": true and "imageDiff": { fromVersion,
        files: [ { path, removed: [...], added: [...] } ] }, every file changed since the version ring 2 runs. Invardia checks
        the diff and approves rings 2 / 3 on the owner's standing yes once rings 0 / 1 proved it. Over Invardia's limits (300
        files, 20,000 lines, 1,000 characters a line) or no fromVersion = refused here (Invardia would answer 422).
        Returns @{ Method; Uri; ContentType; Headers; Body }. The token is only ever in Headers.
    #>
    param([Parameter(Mandatory)][ValidateSet('code', 'templates', 'community')][string]$Kind, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring,
          # -Tag: '' only (2026-10-28, as PIM: the stable zip v<version>; a ring name never belongs in it)
          [Parameter(Mandatory)][string]$Version, [ValidateSet('')][string]$Tag = '', [string]$BaseUrl, [string]$AccessToken,
          [ValidateSet('', 'true', 'false')][string]$EngineChanged = '', [AllowEmptyString()][string]$ChangedScopes = '',
          [AllowNull()]$TestGate = $null, [switch]$ImageOnly, [AllowNull()]$ImageDiff = $null,
          # #1324 (framework DIGEST-PROOF-1): the rings 2/3 image patch of an older build is proven by the NEWER patch rings 0/1
          # proved -- { version; imageDiff } of that patch (ConvertTo-SIRingProvenBy); with -ImageOnly only
          [AllowNull()]$ProvenBy = $null,
          # #1404 (framework TWO-AGENT-CHECK-1): the two independent reviewers' verdicts + the findings, put INSIDE testGate
          # (Add-SIRingTestGateReviews; JSON / object { reviews, findings } / an array with -Findings). Refused here, before
          # any call, unless every check of ConvertTo-SIRingReviews passes. $null = the testGate as it is (it may carry them).
          [AllowNull()]$Reviews = $null, [AllowNull()]$Findings = $null,
          # #1404 review round 3 (H4): a roll-back to the version a ring ran before (its own stored proof as it was) -- the ONE
          # ring call that is sent (it carries -AccessToken) without reviewer verdicts, beside an image-only call
          [switch]$RollBack,
          # RELEASE-FLOW-2 (board task 08732024): testGate.changeLabel -- text | logic | data | image, what the release's diff
          # changes (setup\_shared\SI-ReleaseGateProof.ps1 Add-SIRingChangeLabel). '' = the label the testGate carries; an
          # image-only call without one is 'image'. A call that will be SENT without a label is REFUSED here.
          [ValidateSet('', 'text', 'logic', 'data', 'image')][string]$ChangeLabel = '',
          # the label the release's diff gives (Resolve-SIRingChangeLabel's Computed): the label sent (-ChangeLabel or the one the
          # testGate carries) LOWER than it is REFUSED here -- never under-label (text 0 < image 1 < logic 2 < data 3)
          [ValidateSet('', 'text', 'logic', 'data', 'image')][string]$ChangeLabelComputed = '',
          # framework RELEASE-ASK-PLAIN-1: the product's plain words, first on the owner's ring 2 / 3 question (PERF-REGRESS-1's
          # information steps, New-SIPerfOwnerNote). '' = not sent. Malformed, on ring 0 / 1 or with -ImageOnly = REFUSED here
          # (Invardia would answer 422 and release nothing) -- Test-SIRingNoteToOwner.
          [AllowEmptyString()][string]$NoteToOwner = '')
    if ("$Version".Trim() -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { throw "not a release version: '$Version'" }
    if ("$NoteToOwner".Trim()) { $nt = Test-SIRingNoteToOwner -Note $NoteToOwner -Ring $Ring -ImageOnly:$ImageOnly; if (-not $nt.Ok) { throw ("refused: the ring {0} call's {1} (RELEASE-ASK-PLAIN-1)" -f $Ring, $nt.Why) } }
    if ($null -ne $ProvenBy -and -not $ImageOnly) { throw 'provenBy goes with an image-only ring call only' }
    $hasReviews = -not ($null -eq $Reviews -or ($Reviews -is [string] -and -not "$Reviews".Trim()))
    if ($hasReviews -and $null -eq $TestGate) { throw 'refused: reviews go INSIDE testGate (TWO-AGENT-CHECK-1) -- a ring call with reviews needs its testGate' }
    # SI #1207 (framework PRO-COMMUNITY-SAME): a Community version goes to rings 0-3, the same rings as Pro
    if ($AccessToken -and $null -eq $TestGate) { throw ("refused: the ring {0} call carries no testGate -- a ring call is sent only with the green quick-gate run on exactly the release commit (RING-GATE-PROOF)" -f $Ring) }
    # BUILD-COMMIT-1 (framework; APPROVAL-STEPS-1 point 1): a ring call that will be SENT -- every kind, rings 0-3, its /check
    # dry run, an image-only call and a roll-back alike -- names its release commit in full (40 hex), as the caller gave it.
    # A short commit is never sent and never filled in from a prefix (not even from the reviews). A plan (no token) still
    # shows the body. ConvertTo-SIRingTestGate keeps Invardia's own 7-40 shape (its 422 rule); this is SI's stricter one.
    if ($AccessToken) {
        $sentCommit = "$((ConvertTo-SIRingTestGate -TestGate $TestGate).commit)"
        if ($sentCommit -notmatch '^[0-9a-f]{40}$') { throw ("refused: the ring {0} call's testGate.commit '{1}' is not a full 40-hex commit -- a ring call names its release commit in full, never a short one (BUILD-COMMIT-1)" -f $Ring, $sentCommit) }
    }
    $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl
    $b = [ordered]@{ version = $Version.Trim() }
    if ($Tag) { $b['tag'] = $Tag }
    if ($EngineChanged) { $b['engineChanged'] = ($EngineChanged -eq 'true') }
    if ("$ChangedScopes".Trim()) { $b['changedScopes'] = [string[]]@("$ChangedScopes".Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    if ($null -ne $TestGate) { $b['testGate'] = $(if ($hasReviews) { Add-SIRingTestGateReviews -TestGate $TestGate -Reviews $Reviews -Findings $Findings } else { ConvertTo-SIRingTestGate -TestGate $TestGate }) }
    # #1404 review round 3 (H4, fail closed): a ring call that will be SENT carries two PASS reviews inside testGate -- unless it
    # is image-only (Invardia's exemption decides) or an explicit roll-back. Checked on the testGate as it will go (malformed
    # ones were refused just above).
    $rsh = Get-SIRingReviewsShape
    if ($AccessToken -and -not $ImageOnly -and -not $RollBack -and -not ($b['testGate'].Contains($rsh.Reviews) -and @($b['testGate'][$rsh.Reviews]).Count)) {
        throw ("refused: the ring {0} call carries no reviewer verdicts -- two fresh independent reviewers must PASS on exactly the release commit (TWO-AGENT-CHECK-1)" -f $Ring)
    }
    if ($null -ne $b['testGate']) {
        if ($ChangeLabel) { $b['testGate']['changeLabel'] = $ChangeLabel }
        elseif ($ImageOnly -and -not $b['testGate'].Contains('changeLabel')) { $b['testGate']['changeLabel'] = 'image' }
    }
    if ($ChangeLabelComputed -and $null -ne $b['testGate'] -and $b['testGate'].Contains('changeLabel')) {
        $rank = @{ text = 0; image = 1; logic = 2; data = 3 }
        $sent = ([string]$b['testGate']['changeLabel']).ToLowerInvariant()
        if ($rank[$sent] -lt $rank[$ChangeLabelComputed.ToLowerInvariant()]) {
            throw ("refused: the ring {0} call's change label '{1}' is lower than the one the release's diff gives ('{2}') -- never under-labelled (RELEASE-FLOW-2)" -f $Ring, $sent, $ChangeLabelComputed.ToLowerInvariant())
        }
    }
    if ($AccessToken -and -not ($b['testGate'] -and $b['testGate'].Contains('changeLabel'))) {
        throw ("refused: the ring {0} call carries no testGate.changeLabel -- every ring call says what the release changes (text | logic | data | image, RELEASE-FLOW-2)" -f $Ring)
    }
    if ($ImageOnly) {
        $b['imageOnly'] = $true
        $b['imageDiff'] = ConvertTo-SIRingImageDiff -ImageDiff $ImageDiff
        if ($null -ne $ProvenBy) { $b['provenBy'] = ConvertTo-SIRingProvenBy -ProvenBy $ProvenBy -Version $Version }
    }
    if ("$NoteToOwner".Trim()) { $b['noteToOwner'] = "$NoteToOwner".Trim() }
    $h = [ordered]@{ Accept = 'application/json' }
    if ($AccessToken) { $h['Authorization'] = 'Bearer ' + $AccessToken }
    [pscustomobject]@{ Method = 'POST'; Uri = ('{0}/api/releases/{1}/{2}/rings/{3}' -f $base, $script:SIInvardiaUpdateProduct, $Kind, $Ring)
                       ContentType = 'application/json'; Headers = $h; Body = ($b | ConvertTo-Json -Compress -Depth 8) }
}

function ConvertTo-SIRingImageDiff {
    <#
        PURE (framework IMAGE-PATCH-1 point 8; SI #1204). An image-only ring call's "imageDiff" -- from an object, a hashtable
        or JSON text -- as Invardia takes it: [ordered]@{ fromVersion; files = @([ordered]@{ path; removed = @(); added = @() }) }.
        THROWS on what Invardia would refuse with 422: no fromVersion, no file, more than 300 files, more than 20,000 lines in
        all, a line over 1,000 characters.
    #>
    param([AllowNull()]$ImageDiff)
    $d = $ImageDiff
    if ($d -is [string]) { try { $d = $d | ConvertFrom-Json -ErrorAction Stop } catch { throw 'imageDiff is not JSON' } }
    if ($null -eq $d) { throw 'an image-only ring call needs its imageDiff' }
    $g = { param($o, $k) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $from = "$(& $g $d 'fromVersion')".Trim()
    if ($from -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { throw "imageDiff: fromVersion is not a release version: '$from'" }
    $files = New-Object System.Collections.Generic.List[object]
    $lines = 0
    foreach ($f in @(& $g $d 'files')) {
        if ($null -eq $f) { continue }
        $p = "$(& $g $f 'path')".Trim()
        if (-not $p) { throw 'imageDiff: a file without its path' }
        $rem = [string[]]@(@(& $g $f 'removed') | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
        $add = [string[]]@(@(& $g $f 'added') | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
        foreach ($l in @($rem) + @($add)) { if ($l.Length -gt 1000) { throw ("imageDiff: a line of {0} is over 1,000 characters" -f $p) } }
        $lines += $rem.Count + $add.Count
        $files.Add([ordered]@{ path = $p; removed = @($rem); added = @($add) })
    }
    if (-not $files.Count) { throw 'imageDiff: no file changed' }
    if ($files.Count -gt 300) { throw ("imageDiff: {0} files (Invardia takes at most 300)" -f $files.Count) }
    if ($lines -gt 20000) { throw ("imageDiff: {0} lines (Invardia takes at most 20,000)" -f $lines) }
    [ordered]@{ fromVersion = $from; files = @($files.ToArray()) }
}

function New-SIInvardiaRingCheckRequest {
    <#
        PURE (framework RELEASE-DRYRUN-1, #1327). The DRY RUN of a ring call: POST <base>/api/releases/securityinsight/<kind>/rings/
        <ring>/check with the EXACT body New-SIInvardiaRingReleaseRequest builds for the same arguments (version, testGate,
        imageOnly, imageDiff, provenBy, ...). Invardia answers { outcome, problems[], imageOnly, standing, proof } and changes
        NOTHING (no ring release, no question, no mail). Takes every argument of New-SIInvardiaRingReleaseRequest.
    #>
    param([Parameter(Mandatory)][hashtable]$RingArgs)
    $q = New-SIInvardiaRingReleaseRequest @RingArgs
    [pscustomobject]@{ Method = 'POST'; Uri = ($q.Uri + '/check'); ContentType = $q.ContentType; Headers = $q.Headers; Body = $q.Body }
}

function Get-SIInvardiaRingCheckVerdict {
    <#
        PURE (framework RELEASE-DRYRUN-1 point 2). The dry run's answer (-Response @{ Status; Body }) -> may the ring call go?
          releases / standing-approves / standing-waits-for-proof  = go (the last: Invardia approves once the proof is in)
          owner-asked = go ONLY when the call does not mean a standing-yes release (-Standing: an image-only call does) --
                        a standing-yes release that would ask the owner is a STOP
          refused, an unknown outcome, no 200 answer = STOP
        -Ring 0 / 1 (#1327: EVERY ring call is dry-run first): the one expected outcome is releases (rings 0 / 1 release at
        once at Invardia) -- anything else is a STOP; -Ring 2 / 3 or not given: the rule above.
        @{ Ok; Outcome; Problems; Line; Expected } -- Line names the outcome (and the problems), for the log.
    #>
    param($Response, [switch]$Standing, [ValidateRange(-1, 3)][int]$Ring = -1)
    $st = 0; try { $st = [int]$Response.Status } catch { }
    $j = $null; try { if ("$($Response.Body)".Trim()) { $j = "$($Response.Body)" | ConvertFrom-Json -ErrorAction Stop } } catch { }
    $outcome = if ($j -and $j.PSObject.Properties['outcome']) { "$($j.outcome)".Trim() } else { '' }
    $probs = @(if ($j -and $j.PSObject.Properties['problems']) { @($j.problems) | Where-Object { $null -ne $_ } | ForEach-Object { if ($_ -is [string]) { $_ } elseif ($_.PSObject.Properties['message']) { "$($_.message)" } else { ($_ | ConvertTo-Json -Compress -Depth 4) } } } )
    $pt = if ($probs.Count) { ' -- problems: ' + ($probs -join '; ') } else { '' }
    $expected = if ($Ring -ge 0 -and $Ring -le 1) { 'releases' } elseif ($Standing) { 'releases / standing-approves / standing-waits-for-proof' } else { 'releases / standing-approves / standing-waits-for-proof / owner-asked' }
    if ($st -ne 200 -or -not $outcome) {
        $why = if ($st -eq 0) { 'no answer' } else { "HTTP $st" }
        return [pscustomobject]@{ Ok = $false; Outcome = $(if ($outcome) { $outcome } else { 'none' }); Problems = $probs; Expected = $expected; Line = ('the dry run (/check) did not answer an outcome ({0}{1}) -- nothing was sent' -f $why, $(if ("$($Response.Body)".Trim()) { ': ' + (Hide-SIInvardiaSecret ("$($Response.Body)".Substring(0, [Math]::Min(300, "$($Response.Body)".Length)))) } else { '' })) }
    }
    $go = $outcome -in 'releases', 'standing-approves', 'standing-waits-for-proof'
    if ($outcome -eq 'owner-asked' -and -not $Standing) { $go = $true }
    # #1327: a ring 0 / 1 call releases at once -- any other answer means the real call would not do what this tool expects
    if ($Ring -ge 0 -and $Ring -le 1) { $go = ($outcome -eq 'releases') }
    $line = if ($go) { 'the dry run (/check): {0}{1}' -f $outcome, $pt }
            elseif ($Ring -ge 0 -and $Ring -le 1) { 'the dry run (/check): {0} -- a ring {1} call is expected to answer releases{2}; nothing was sent' -f $outcome, $Ring, $pt }
            elseif ($outcome -eq 'owner-asked') { 'the dry run (/check): owner-asked -- an image-only call goes under the standing yes and never asks (SECURITY-NO-ASK-1){0}; nothing was sent' -f $pt }
            else { 'the dry run (/check): {0}{1}; nothing was sent' -f $outcome, $pt }
    [pscustomobject]@{ Ok = $go; Outcome = $outcome; Problems = $probs; Line = $line; Expected = $expected }
}

function ConvertTo-SIRingProvenBy {
    <#
        PURE (#1324, framework DIGEST-PROOF-1). The "provenBy" of an image-only ring call -- from an object, a hashtable or JSON
        text -- as Invardia takes it: [ordered]@{ version = <the proving patch rings 0/1 run>; imageDiff = <its own diff,
        ConvertTo-SIRingImageDiff: fromVersion = the release it was built on> }. THROWS when the version is not a release
        version, equals the version being released (a patch cannot prove itself), or the diff is refused.
    #>
    param([AllowNull()]$ProvenBy, [string]$Version = '')
    $p = $ProvenBy
    if ($p -is [string]) { try { $p = $p | ConvertFrom-Json -ErrorAction Stop } catch { throw 'provenBy is not JSON' } }
    if ($null -eq $p) { throw 'provenBy is empty' }
    $g = { param($o, $k) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $v = "$(& $g $p 'version')".Trim()
    if ($v -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { throw "provenBy: version is not a release version: '$v'" }
    if ("$Version".Trim() -and $v -eq "$Version".Trim()) { throw "provenBy: $v cannot prove itself" }
    [ordered]@{ version = $v; imageDiff = (ConvertTo-SIRingImageDiff -ImageDiff (& $g $p 'imageDiff')) }
}

function New-SIInvardiaCommunityRegisterRequest {
    <#
        PURE. Register a Community version with Invardia: POST <base>/api/releases/securityinsight/community { version, tag }.
        Invardia fetches the PUBLIC GitHub release zip once (tag v<version>, or v<version>-ring2 with tag 'ring2') and stores
        its URL, SHA-256 and size -- the file stays on GitHub; Invardia only signs the ring entries. Returns the request shape
        of New-SIInvardiaRingReleaseRequest.
    #>
    # -EngineChanged (2026-10-28, the alignment with PIM's community-register): sent as engineChanged when given -- whether this
    # version changed engine code (Invardia's release mode); not given = the body is exactly { version, tag } as before
    # -Tag: '' only (2026-10-28, as PIM's community-register: the stable zip v<version>; a ring name never belongs in it)
    # -Sha256 (2026-10-31): the SHA-256 of the zip the publisher downloaded and checked -- Invardia signs only that exact file
    # and refuses a fetch whose hash differs (a release asset replaced between the check and Invardia's fetch is never signed)
    param([Parameter(Mandatory)][string]$Version, [ValidateSet('')][string]$Tag = '', [string]$BaseUrl, [string]$AccessToken, [AllowNull()][object]$EngineChanged = $null,
          [AllowEmptyString()][string]$Sha256 = '')
    if ("$Version".Trim() -notmatch '^\d{1,12}(\.\d{1,12}){1,5}$') { throw "not a release version: '$Version'" }
    if ("$Sha256".Trim() -and "$Sha256".Trim() -notmatch '^[0-9a-fA-F]{64}$') { throw "not a SHA-256: '$Sha256'" }
    $base = Get-SIInvardiaUpdateBaseUrl -BaseUrl $BaseUrl
    $h = [ordered]@{ Accept = 'application/json' }
    if ($AccessToken) { $h['Authorization'] = 'Bearer ' + $AccessToken }
    $b = [ordered]@{ version = $Version.Trim(); tag = $Tag }
    if ($null -ne $EngineChanged) { $b['engineChanged'] = [bool]$EngineChanged }
    if ("$Sha256".Trim()) { $b['sha256'] = "$Sha256".Trim().ToLowerInvariant() }
    [pscustomobject]@{ Method = 'POST'; Uri = ('{0}/api/releases/{1}/community' -f $base, $script:SIInvardiaUpdateProduct)
                       ContentType = 'application/json'; Headers = $h; Body = ($b | ConvertTo-Json -Compress) }
}

function Get-SIInvardiaCommunityPatchVerdict {
    <#
        PURE. COMMUNITY-IMAGE-PATCH-2 (the product dispatches and registers Community <base>.N; Invardia judges the patch): Invardia's
        verdict on what an image-only Pro patch <base>.N means for Community, from its state of that version (-State: the answer
        of GET /api/releases/securityinsight/state?kind=code&version=<base>.N, an object or its JSON text):
          version.imagePatch.community 'changed' / 'unchanged' (wins), else version.communityUnaffected true -> 'unchanged',
          false -> 'changed'; anything else (absent, null, another word, no state) -> '' = not judged yet.
        'unchanged' = Community stays level on <base> (point 6); 'changed' = Community must reach <base>.N (SI's step);
        '' = Community is held to <base>.
    #>
    param([AllowNull()]$State)
    $j = $State
    if ($j -is [string]) { $j = $null; if ("$State".Trim()) { try { $j = "$State" | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } } }
    if (-not $j -or -not $j.PSObject.Properties['version'] -or -not $j.version) { return '' }
    $v = $j.version
    if ($v.PSObject.Properties['imagePatch'] -and $v.imagePatch -and $v.imagePatch.PSObject.Properties['community']) {
        $c = "$($v.imagePatch.community)".Trim().ToLowerInvariant()
        if ($c -in 'changed', 'unchanged') { return $c }
    }
    if ($v.PSObject.Properties['communityUnaffected'] -and $v.communityUnaffected -is [bool]) { if ($v.communityUnaffected) { return 'unchanged' } else { return 'changed' } }
    ''
}

function Get-SIInvardiaNotApproved {
    <#
        PURE. CR3 (#657, framework 12.11e item 7): Invardia refuses a ring 2 / 3 release, or a wave, of a version the owner
        has not APPROVED -- 409 "notApproved" with the reason. Returns @{ NotApproved; Reason } from an answer
        (-Response: @{ Status; Body }); NotApproved $false for any other answer (a 409 "version exists" included).
    #>
    param([Parameter(Mandatory)]$Response)
    $no = [pscustomobject]@{ NotApproved = $false; Reason = '' }
    if ([int]$Response.Status -ne 409) { return $no }
    $body = "$($Response.Body)"
    $j = $null; try { $j = $body | ConvertFrom-Json -ErrorAction Stop } catch { }
    $hit = $false; $why = ''
    if ($j -and -not ($j -is [string])) {
        foreach ($n in 'error', 'code', 'status', 'title', 'kind') { if ($j.PSObject.Properties[$n] -and "$($j.$n)".Trim() -ieq 'notApproved') { $hit = $true } }
        foreach ($n in 'reason', 'detail', 'message') { if ($j.PSObject.Properties[$n] -and "$($j.$n)".Trim() -and "$($j.$n)".Trim() -ine 'notApproved') { $why = "$($j.$n)".Trim(); break } }
    } elseif ($j -is [string] -and "$j".Trim() -ieq 'notApproved') { $hit = $true }
    if (-not $hit -and $body -match '(?i)\bnotApproved\b') { $hit = $true }
    if (-not $hit) { return $no }
    $why = Hide-SIInvardiaSecret $why
    if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    # framework SECURITY-NO-ASK-1 (2026-11-23): an image-only call's 409 carries "standing", "ownerAsked" and its own text, and
    # a refused image-only claim names the task it became on SI's board (dedupe imageclaim:...)
    $g = { param($n) if ($j -and -not ($j -is [string]) -and $j.PSObject.Properties[$n]) { $j.$n } else { $null } }
    $standing = & $g 'standing'
    $oa = & $g 'ownerAsked'
    $text = ''; foreach ($n in 'hint', 'note', 'text', 'message') { $v = & $g $n; if ($v -and "$v".Trim() -and "$v".Trim() -ne $why) { $text = Hide-SIInvardiaSecret "$v".Trim(); break } }
    $task = ''; foreach ($n in 'taskId', 'task', 'dedupe', 'dedupeKey') { $v = & $g $n; if ($v) { $task = if ($v -is [string]) { "$v".Trim() } elseif ($v.PSObject.Properties['taskId']) { "$($v.taskId)".Trim() } elseif ($v.PSObject.Properties['dedupe']) { "$($v.dedupe)".Trim() } else { ($v | ConvertTo-Json -Compress -Depth 3) }; break } }
    [pscustomobject]@{ NotApproved = $true; Reason = $why
        Standing = $(if ($null -eq $standing) { '' } elseif ($standing -is [string] -or $standing -is [bool]) { "$standing" } else { ($standing | ConvertTo-Json -Compress -Depth 3) })
        OwnerAsked = $(if ($null -eq $oa) { $null } else { [bool]("$oa" -match '^(?i)true$') }); Text = $text; Task = (Hide-SIInvardiaSecret $task) }
}

function Format-SIInvardiaNotApproved {
    <# PURE. The plain words for a 409 notApproved of a CODE release to rings 2 / 3: what happened, Invardia's reason, who
       decides. An IMAGE-ONLY call never gets these words (framework SECURITY-NO-ASK-1): Format-SIInvardiaImageOnlyNotApproved. #>
    param([Parameter(Mandatory)][string]$What, [AllowEmptyString()][string]$Reason)
    ("{0}: NOT APPROVED -- Invardia refused it (409 notApproved). A release to ring 2 or 3, or a pre-release wave, needs the owner's APPROVED on this version first (Invardia's back office: Updates > the release). Invardia's reason: {1}. Nothing was released; rings 0 and 1 are not affected." -f $What, $(if ("$Reason".Trim()) { "$Reason".Trim() } else { 'none given' }))
}

function Format-SIInvardiaImageOnlyNotApproved {
    <#
        PURE. Framework SECURITY-NO-ASK-1 (owner 2026-11-23: security updates never ask; they go to rings 0-3 under the standing
        yes). An image-only ring call's 409 notApproved in Invardia's OWN fields -- standing, ownerAsked, its text -- and never a
        line that sends anyone for an approval:
          * ownerAsked false (or not said): Invardia approves under the standing yes once the proof is in -- wait (expected)
          * ownerAsked true: the image-only claim was refused; Invardia put it on SecurityInsight's task board (dedupe
            imageclaim:<version>) -- the line points to that task
        -NotApproved: Get-SIInvardiaNotApproved's answer.
    #>
    param([Parameter(Mandatory)][string]$What, [Parameter(Mandatory)]$NotApproved, [string]$Version = '')
    $na = $NotApproved
    $f = @()
    if ("$($na.Standing)".Trim()) { $f += ('standing: {0}' -f "$($na.Standing)".Trim()) }
    $f += ('ownerAsked: {0}' -f $(if ($null -eq $na.OwnerAsked) { 'not said' } else { "$([bool]$na.OwnerAsked)".ToLowerInvariant() }))
    if ("$($na.Text)".Trim()) { $f += ('Invardia: "{0}"' -f "$($na.Text)".Trim()) }
    if ("$($na.Reason)".Trim()) { $f += ('reason: {0}' -f "$($na.Reason)".Trim()) }
    $fields = $f -join '; '
    if ($na.OwnerAsked -eq $true) {
        $task = if ("$($na.Task)".Trim()) { "$($na.Task)".Trim() } else { 'imageclaim:' + $(if ($Version) { $Version } else { '<version>' }) }
        return ('{0}: the image-only claim was REFUSED (409 notApproved; {1}) -- it is a task on SecurityInsight''s board at Invardia ({2}): fix the claim there; nothing was released' -f $What, $fields, $task)
    }
    ('{0}: 409 notApproved under the standing yes (image-only; {1}) -- Invardia approves by itself once the proof is in' -f $What, $fields)
}

function Get-SIInvardiaHealthHold {
    <#
        PURE. CR2 (framework 12.11d): Invardia holds a ring 2 / 3 release of a code version while a lower-ring install that
        took it turned Unhealthy or Unknown -- 409 { error "healthHold", ring, version, reason, holding, warnings }. Returns
        @{ HealthHold; Reason; Holding } from an answer (-Response: @{ Status; Body }); HealthHold $false for any other answer.
    #>
    param([Parameter(Mandatory)]$Response)
    $no = [pscustomobject]@{ HealthHold = $false; Reason = ''; Holding = '' }
    if ([int]$Response.Status -ne 409) { return $no }
    $body = "$($Response.Body)"
    $j = $null; try { $j = $body | ConvertFrom-Json -ErrorAction Stop } catch { }
    $hit = $false; $why = ''; $who = ''
    if ($j -and -not ($j -is [string])) {
        foreach ($n in 'error', 'code', 'status', 'kind') { if ($j.PSObject.Properties[$n] -and "$($j.$n)".Trim() -ieq 'healthHold') { $hit = $true } }
        if ($j.PSObject.Properties['reason'] -and "$($j.reason)".Trim()) { $why = "$($j.reason)".Trim() }
        if ($j.PSObject.Properties['holding'] -and $null -ne $j.holding) { $who = (@($j.holding) | ForEach-Object { if ($_ -is [string]) { $_ } else { ($_ | ConvertTo-Json -Compress -Depth 4) } }) -join ', ' }
    }
    if (-not $hit -and $body -match '(?i)\bhealthHold\b') { $hit = $true }
    if (-not $hit) { return $no }
    $why = Hide-SIInvardiaSecret $why; $who = Hide-SIInvardiaSecret $who
    if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    if ($who.Length -gt 300) { $who = $who.Substring(0, 297) + '...' }
    [pscustomobject]@{ HealthHold = $true; Reason = $why; Holding = $who }
}

function Format-SIInvardiaHealthHold {
    <# PURE. The plain words for a 409 healthHold: what happened, why, which installs hold it, who decides. #>
    param([Parameter(Mandatory)][string]$What, [AllowEmptyString()][string]$Reason, [AllowEmptyString()][string]$Holding)
    ("{0}: HELD FOR DATA HEALTH -- Invardia refused it (409 healthHold): an install of a lower ring that took this version is Unhealthy or Unknown since. Invardia's reason: {1}. Holding: {2}. Fix that install's data health (or the owner overrides the hold with a reason in Invardia's back office). Nothing was released; rings 0 and 1 are not affected." -f $What, $(if ("$Reason".Trim()) { "$Reason".Trim() } else { 'none given' }), $(if ("$Holding".Trim()) { "$Holding".Trim() } else { 'not named' }))
}
function Get-SIInvardiaReleaseCallOutcome {
    <# PURE. A register / ring-release answer in words. Returns @{ Ok; Status; Reason; NotApproved }. #>
    # -ImageOnly (framework SECURITY-NO-ASK-1): the call was image-only -- a 409 notApproved is said in Invardia's own fields
    # (Format-SIInvardiaImageOnlyNotApproved), never as a release that needs an approval; -Version names its task (imageclaim:<v>)
    param([Parameter(Mandatory)]$Response, [Parameter(Mandatory)][string]$What, [switch]$ImageOnly, [string]$Version = '')
    $code = [int]$Response.Status
    $j = $null; try { $j = "$($Response.Body)" | ConvertFrom-Json -ErrorAction Stop } catch { }
    $why = ''; if ($j -and -not ($j -is [string])) { foreach ($n in 'reason', 'error', 'message') { if ($j.PSObject.Properties[$n] -and "$($j.$n)".Trim()) { $why = "$($j.$n)".Trim(); break } } }
    $o = { param($ok, $r, $na = $false) [pscustomobject]@{ Ok = $ok; Status = $code; Reason = $r; NotApproved = [bool]$na } }
    $tail = if ($why) { ": $why" } else { '' }
    # CR3: a 409 "notApproved" is said plainly -- never as "Invardia holds it already"
    $na = Get-SIInvardiaNotApproved -Response $Response
    if ($na.NotApproved) {
        if ($ImageOnly) { $r = & $o $false (Format-SIInvardiaImageOnlyNotApproved -What $What -NotApproved $na -Version $Version) $true; $r | Add-Member -NotePropertyName ClaimRefused -NotePropertyValue ($na.OwnerAsked -eq $true) -Force; return $r }
        return (& $o $false (Format-SIInvardiaNotApproved -What $What -Reason $na.Reason) $true)
    }
    # CR2: a 409 "healthHold" is said plainly too -- never as "Invardia holds it already"
    $hh = Get-SIInvardiaHealthHold -Response $Response
    if ($hh.HealthHold) { return (& $o $false (Format-SIInvardiaHealthHold -What $What -Reason $hh.Reason -Holding $hh.Holding)) }
    switch ($code) {
        { $_ -in 200, 201, 202 } { return (& $o $true ("{0}: done (HTTP {1})" -f $What, $code)) }
        401 { return (& $o $false ("{0}: Invardia did not accept the publisher token (401)" -f $What)) }
        403 { return (& $o $false ("{0}: refused (403{1}) -- only SecurityInsight's publisher identity (Invardia.Publisher.securityinsight) may release SecurityInsight" -f $What, $tail)) }
        404 { return (& $o $false ("{0}: Invardia does not hold that version (404{1}) -- publish / register it first" -f $What, $tail)) }
        409 { return (& $o $false ("{0}: Invardia holds it already (409{1})" -f $What, $tail)) }
        422 {
            $f = @(); try { $f = @($j.fields | ForEach-Object { if ($_ -is [string]) { $_ } else { ($_ | ConvertTo-Json -Compress) } }) } catch { }
            return (& $o $false ("{0}: refused as invalid (422; fields: {1}){2}" -f $What, $(if ($f.Count) { $f -join ', ' } else { 'none named' }), $tail))
        }
        0 { return (& $o $false ("{0}: Invardia could not be reached: {1}" -f $What, (Hide-SIInvardiaSecret "$($Response.Body)"))) }
        default { return (& $o $false ("{0}: Invardia answered {1}{2}" -f $What, $code, $tail)) }
    }
}

function Test-SIInvardiaScopesRecorded {
    <#
        PURE. CR3 READ-BACK: did Invardia record the changedScopes a publish / ring call sent (-Sent: the comma text sent, ''
        = none sent)? Invardia answers a call it took with the list it stored (`changedScopes` in the 201 body) and leaves the
        key out when it stored nothing. Returns @{ Sent; Recorded; Line }: Recorded $true = the answer names the same ids,
        $false = sent but not in the answer (said plainly -- never a silent null at Invardia), $null = nothing was sent.
    #>
    param([Parameter(Mandatory)]$Response, [AllowEmptyString()][string]$Sent = '')
    $want = @("$Sent".Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $want.Count) { return [pscustomobject]@{ Sent = $false; Recorded = $null; Line = '' } }
    $code = [int]$Response.Status
    if ($code -notin 200, 201, 202) { return [pscustomobject]@{ Sent = $true; Recorded = $false; Line = '' } }
    $j = $null; try { $j = "$($Response.Body)" | ConvertFrom-Json -ErrorAction Stop } catch { }
    $got = @(); if ($j -and -not ($j -is [string]) -and $j.PSObject.Properties['changedScopes']) { $got = @($j.changedScopes | ForEach-Object { "$_" }) }
    if (-not $got.Count) {
        return [pscustomobject]@{ Sent = $true; Recorded = $false
            Line = ('WARNING: changedScopes was sent ({0}) but Invardia''s answer does not carry it -- Invardia did not record the changed components of this call' -f $(if ($want.Count -gt 5) { '{0} ids' -f $want.Count } else { $want -join ',' })) }
    }
    $same = (@($want | Sort-Object) -join ',') -eq (@($got | Sort-Object) -join ',')
    [pscustomobject]@{ Sent = $true; Recorded = [bool]$same
        Line = $(if ($same) { 'Invardia recorded the changed components: {0}' -f $(if ($got.Count -gt 5) { '{0} ids' -f $got.Count } else { $got -join ',' }) } else { 'WARNING: Invardia recorded other changed components than were sent (sent {0}, recorded {1})' -f ($want -join ','), ($got -join ',') }) }
}
