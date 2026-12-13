#Requires -Version 7.2
# CUSTOMER-TRUST-LAYER-1 - the SHARED helper every product copies BY REFERENCE (framework/REQUIREMENTS.md CUSTOMER-TRUST-LAYER-1,
# SHARED-METHOD-1 point 4). Owner 2026-12-09: "it is important that the setup supports future image updates" / "this is an
# optional security option that must be opt-in with support to onboard thrugh the support app + cmdlets during setup" / "no gui
# option, but info and alerts should be shown in gui. we must also get warnings when the cert expire".
#
# A product NEVER edits this file. It vendors it byte-for-byte (with VERSION) and its own test checks the SHA-256 against
# framework/templates/customer-trust/SHA256SUMS.txt at the version it pins. A change is made HERE by Invardia, released as a new
# VERSION, and every product moves to it.
#
# Dot-source it:  . "$PSScriptRoot/vendor/customer-trust/CustomerTrust.ps1"
# REST / .NET only - no PowerShell module (framework: no module dependencies).
#
#   Test-CustomerTrustPem          the validation the setup cmdlet Set-<Product>CustomerTrustCa.ps1 runs BEFORE it writes the Key
#                                  Vault secret: every BEGIN/END block is an X.509 CA certificate (basicConstraints CA:true), no
#                                  private key, nothing expired, no repeat, at most 10, fits a Key Vault secret, a key at least
#                                  RSA 2048 / EC 256 bits and no MD5 / SHA-1 signature (SHA-1 allowed only on a self-signed
#                                  root - its own signature is not used for trust) (1.0.1). Anything else is
#                                  REFUSED (a broken block silently drops every later certificate in the runtimes - proven by SI).
#                                  Returns NormalizedPem - the only text a cmdlet writes.
#   Update-CustomerTrustTemplate   adds / removes the layer on a Container Apps app or job's `properties` (ARM JSON as a hashtable):
#                                  the Key Vault secret reference, the secret volume at /mnt/customer-trust, the mounts and the
#                                  TEMPLATE env (SSL_CERT_DIR, NODE_EXTRA_CA_CERTS; the init-container route adds SSL_CERT_FILE).
#                                  Idempotent; never mutates its input; the caller PATCHes the whole template.
#                                  -Route Value (1.0.2, the internet-facing WEB APP - framework v3 point 10): the validated,
#                                  normalised PEM as a Container Apps secret VALUE (never a Key Vault reference, no identity: the
#                                  web identity gets NO Key Vault right), the same volume / mount / env.
#   Test-CustomerTrustMounted      does one app / job carry the whole layer (the heartbeat's notMounted); on the value route the
#                                  SHA-256 of the stored value must equal the vault bundle's (-Pem).
#   Get-CustomerTrustValueHash     the SHA-256 (64 lower-case hex) of a secret value / bundle, for the value route's read-back.
#   Get-CustomerTrustHeartbeat     builds the heartbeat field TrustLayer { enabled, certs[<=10] { subject, thumbprint, notAfter },
#                                  notMounted[<=40], invalidBlocks, readUtc } - NEVER the PEM. 1.0.3 (framework v4 point 6):
#                                  -Unreadable [-Reason] when the secret cannot be read - state 'unreadable' + reason.
#   1.0.4 (framework v5, Invardia rulings 2026-12-09):
#   carry-as-is                    Update-CustomerTrustTemplate -Route Value: a stored value BYTE-IDENTICAL to the vault bundle is
#                                  carried on every re-write WITHOUT re-checking expiry (an expired certificate never blocks an
#                                  update - stability first; it is listed in Expired and the expiry warning stays red); a NEW value
#                                  is still fully checked.
#   Get-CustomerTrustReadState     classifies a read of the secret: 'ok', 'absent' (ONLY SecretNotFound / ResourceNotFound, or a
#                                  bare 404 naming no other cause, on the secret's own path) or 'unreadable' (everything else:
#                                  SubscriptionNotFound, ResourceGroupNotFound, a missing vault, 403, throttling, 5xx) - never strip
#                                  on 'unreadable'.
#   Update-CustomerTrustRemovalTag / Test-CustomerTrustRemovalTag   the deliberate-removal marker: -Remove writes the tag
#                                  <product>-customer-trust-removed = removed-<UTC> on the install's own vault (every other tag kept);
#                                  setting up again clears it.
#   Get-CustomerTrustUpdaterDecision   read state + marker -> carry / strip (deliberate removal or deleted outside setup) / keep.
#   1.0.5 (2026-12-11, framework "-Remove DISABLES the secret, never deletes it", SI #1639):
#   Get-CustomerTrustReadState     a new state 'disabled' (Absent $false): a 2xx whose body shows attributes.enabled = false (ARM
#                                  properties.attributes / data plane attributes), or a 403 SecretDisabled on the secret's own path.
#   Get-CustomerTrustUpdaterDecision   'disabled' is stripped like 'absent': + marker = deliberate (readable off), no marker =
#                                  "disabled outside setup" (Heartbeat 'unreadable'). Before 1.0.5 a disabled secret read as 'ok'
#                                  over ARM = 'carry' = a Key Vault reference to a disabled secret = the app / job does not start.
# Note: the template copy round-trips through JSON; on PowerShell before 7.5 ConvertFrom-Json turns ISO-date-looking strings into
# dates - pass the properties exactly as your own ConvertFrom-Json -AsHashtable returned them (the same conversion both ways).

# Strict mode is set INSIDE each public function (never at file level: dot-sourcing would switch it on in the product's script).

$script:CustomerTrustConst = [ordered]@{
  Version           = '1.0.5'
  SecretName        = 'customer-trust-ca'                      # the Key Vault secret AND the Container Apps secret name
  VolumeName        = 'customer-trust'
  MountPath         = '/mnt/customer-trust'
  FilePath          = '/mnt/customer-trust/customer-trust-ca'  # the secret volume's file (one PEM bundle)
  SslCertDir        = '/etc/ssl/certs:/mnt/customer-trust'     # .NET / pwsh: public CAs kept, the customer's added
  BundleVolumeName  = 'customer-trust-bundle'                  # init-container route only (native libssl callers)
  BundleMountPath   = '/mnt/customer-trust-bundle'
  BundleFile        = '/mnt/customer-trust-bundle/ca-bundle.crt'
  InitContainerName = 'customer-trust-init'
  ImageBundle       = '/etc/ssl/certs/ca-certificates.crt'     # the image's own public bundle (Ubuntu / Debian path)
  MaxCerts          = 10
  MaxPemBytes       = 24576                                    # a Key Vault secret value is at most 25 KB
  MaxNotMounted     = 40
  MaxSubject        = 256
  MinRsaBits        = 2048                                     # OpenSSL security level 2 (the Ubuntu / Debian default)
  MinEcBits         = 256                                      #   refuses anything weaker AT RUNTIME - refused here first
  RemovalTagSuffix  = '-customer-trust-removed'                # 1.0.4: the deliberate-removal marker on the install's own vault
  RemovalTagPrefix  = 'removed-'                               #   its value: removed-<UTC ISO>
}

function Get-CustomerTrustConstant {
  <# .SYNOPSIS The layer's fixed names and paths (a copy) - never hard-code them in a product. #>
  [CmdletBinding()] param()
  Set-StrictMode -Version 3.0
  $copy = [ordered]@{}
  foreach ($k in $script:CustomerTrustConst.Keys) { $copy[$k] = $script:CustomerTrustConst[$k] }
  return $copy
}

# ---------------------------------------------------------------------------------------------------------------- PEM parsing
function ConvertFrom-CustomerTrustPemBlock {
  # Every BEGIN/END block in order: { Index; Label; Cert (X509Certificate2 or $null); Error (string or $null) } + text errors.
  [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$Pem)
  $text = $Pem -replace "`r`n", "`n" -replace "`r", "`n"
  $blocks = [System.Collections.Generic.List[object]]::new()
  $outside = [System.Collections.Generic.List[string]]::new()
  $markers = [regex]::Matches($text, '-----(BEGIN|END) ([A-Z0-9 ]{1,40})-----')
  $pos = 0; $open = $null; $index = 0
  foreach ($m in $markers) {
    $between = $text.Substring($pos, $m.Index - $pos)
    if ($m.Groups[1].Value -eq 'BEGIN') {
      if ($null -ne $open) { $outside.Add("block $($open.Index): BEGIN $($open.Label) has no END before the next BEGIN"); $open = $null }
      if ($between -match '-----') { $outside.Add('text between blocks contains a broken marker (-----)') }
      $index++
      $open = [pscustomobject]@{ Index = $index; Label = $m.Groups[2].Value }
    } else {
      if ($null -eq $open) { $outside.Add("an END $($m.Groups[2].Value) with no BEGIN") }
      elseif ($open.Label -ne $m.Groups[2].Value) { $outside.Add("block $($open.Index): BEGIN $($open.Label) ends with END $($m.Groups[2].Value)"); $open = $null }
      else {
        $blocks.Add((Read-CustomerTrustBlock -Index $open.Index -Label $open.Label -Body $between))
        $open = $null
      }
    }
    $pos = $m.Index + $m.Length
  }
  if ($null -ne $open) { $outside.Add("block $($open.Index): BEGIN $($open.Label) has no END") }
  if ($text.Substring($pos) -match '-----') { $outside.Add('text after the last block contains a broken marker (-----)') }
  return [pscustomobject]@{ Blocks = $blocks.ToArray(); TextErrors = $outside.ToArray() }
}

function Read-CustomerTrustBlock {
  [CmdletBinding()] param([int]$Index, [string]$Label, [AllowEmptyString()][string]$Body)
  $r = [pscustomobject]@{ Index = $Index; Label = $Label; Cert = $null; Error = $null }
  if ($Label -match 'PRIVATE KEY') { $r.Error = "block ${Index}: a private key ($Label) - only public certificates are accepted, never a key"; return $r }
  if ($Label -ne 'CERTIFICATE') { $r.Error = "block ${Index}: '$Label' is not a CERTIFICATE block"; return $r }
  $b64 = $Body -replace '\s', ''
  if ($b64.Length -eq 0 -or $b64.Length % 4 -ne 0 -or $b64 -notmatch '^[A-Za-z0-9+/]+={0,2}$') { $r.Error = "block ${Index}: the body is not valid base64 (a header line, a cut or a stray character)"; return $r }
  try { $der = [Convert]::FromBase64String($b64) } catch { $r.Error = "block ${Index}: the body is not valid base64"; return $r }
  try { $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der) }
  catch { $r.Error = "block ${Index}: not an X.509 certificate ($($_.Exception.Message -replace '[\r\n]+', ' '))"; return $r }
  # exactly ONE DER certificate: a PFX / PKCS#7 blob under a CERTIFICATE label is refused (it may carry a key or other certs)
  if ($c.HasPrivateKey -or [Convert]::ToBase64String([byte[]]$c.RawData) -cne [Convert]::ToBase64String($der)) {
    $c.Dispose(); $r.Error = "block ${Index}: not a single DER X.509 certificate (a PFX / PKCS#7 container or a key is never accepted)"; return $r
  }
  $r.Cert = $c
  return $r
}

function Get-CustomerTrustThumbprint {
  <# .SYNOPSIS The SHA-256 thumbprint (64 lower-case hex) of a certificate - the id the heartbeat and Invardia use. #>
  [CmdletBinding()] param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  Set-StrictMode -Version 3.0
  return [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([byte[]]$Certificate.RawData)).ToLowerInvariant()
}

function Test-CustomerTrustIsCa {
  # basicConstraints CA:true, and - when the certificate has a keyUsage extension - keyCertSign (a CA that may not sign
  # certificates is no issuing CA)
  [CmdletBinding()] param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  $isCa = $false
  foreach ($e in $Certificate.Extensions) {
    if ($e.Oid.Value -eq '2.5.29.19') {
      $bc = if ($e -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) { $e }
        else { [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new([System.Security.Cryptography.AsnEncodedData]$e, $e.Critical) }
      $isCa = [bool]$bc.CertificateAuthority
    }
    if ($e.Oid.Value -eq '2.5.29.15') {
      $ku = if ($e -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]) { $e }
        else { [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([System.Security.Cryptography.AsnEncodedData]$e, $e.Critical) }
      if (-not ($ku.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign)) { return $false }
    }
  }
  return $isCa
}

function Get-CustomerTrustStrengthError {
  # $null when the key and the signature are strong enough for OpenSSL security level 2 (the Ubuntu / Debian default, which
  # REFUSES the certificate at runtime otherwise - a real customer's RSA-1024 inspection CA); else the plain reason with what to do.
  # Key: RSA (incl. RSA-PSS) and DSA >= 2048 bits, EC >= 256 bits, Ed25519 / Ed448; any other key type is refused.
  # Signature: never MD2 / MD4 / MD5; never SHA-1 - except on a self-signed root, whose own signature is not used for trust.
  [CmdletBinding()] param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  $K = $script:CustomerTrustConst
  $c = $Certificate
  $keyOid = [string]$c.PublicKey.Oid.Value
  try {
    switch ($keyOid) {
      { $_ -in '1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10' } {
        $pub = $null
        if ($keyOid -eq '1.2.840.113549.1.1.1') { $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c) }
        else {
          # an RSA-PSS key: .NET's GetRSAPublicKey reads rsaEncryption only - the key itself is the same RSAPublicKey structure
          $pub = [System.Security.Cryptography.RSA]::Create(); $read = 0
          $pub.ImportRSAPublicKey([byte[]]$c.PublicKey.EncodedKeyValue.RawData, [ref]$read)
        }
        if ($null -eq $pub) { return 'the RSA key cannot be read: reissue with an RSA key of at least 2048 bits' }
        $bits = Get-CustomerTrustKeySize $pub; $pub.Dispose()
        if ($bits -lt $K.MinRsaBits) { return "RSA $bits-bit key: reissue with at least $($K.MinRsaBits) bits" }
      }
      '1.2.840.10045.2.1' {
        $pub = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c); if ($null -eq $pub) { return 'the EC key cannot be read: reissue with an EC key of at least 256 bits (P-256 or stronger)' }
        $bits = Get-CustomerTrustKeySize $pub; $pub.Dispose()
        if ($bits -lt $K.MinEcBits) { return "EC $bits-bit key: reissue with at least $($K.MinEcBits) bits (P-256 or stronger)" }
      }
      '1.2.840.10040.4.1' {
        $pub = [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($c); if ($null -eq $pub) { return 'the DSA key cannot be read: reissue with an RSA key of at least 2048 bits' }
        $bits = Get-CustomerTrustKeySize $pub; $pub.Dispose()
        if ($bits -lt $K.MinRsaBits) { return "DSA $bits-bit key: reissue with an RSA key of at least $($K.MinRsaBits) bits" }
      }
      { $_ -in '1.3.101.112', '1.3.101.113' } { }   # Ed25519 / Ed448: fixed strength, accepted
      default { return "a key of type $keyOid ($($c.PublicKey.Oid.FriendlyName)): reissue with an RSA key of at least $($K.MinRsaBits) bits or an EC key of at least $($K.MinEcBits) bits" }
    }
  } catch {
    return "the public key cannot be read ($($_.Exception.Message -replace '[\r\n]+', ' ')): reissue with an RSA key of at least $($K.MinRsaBits) bits or an EC key of at least $($K.MinEcBits) bits"
  }

  $sigOid = [string]$c.SignatureAlgorithm.Value
  $hash = switch ($sigOid) {
    { $_ -in '1.2.840.113549.1.1.2', '1.2.840.113549.1.1.3', '1.2.840.113549.1.1.4', '1.3.14.3.2.3' } { 'MD5' }   # md2 / md4 / md5 with RSA
    { $_ -in '1.2.840.113549.1.1.5', '1.3.14.3.2.29', '1.2.840.10045.4.1', '1.2.840.10040.4.3', '1.3.14.3.2.27' } { 'SHA-1' }
    '1.2.840.113549.1.1.10' { Get-CustomerTrustPssHash -Certificate $c }   # RSA-PSS: the hash is in the parameters (default SHA-1)
    default { $null }
  }
  if ($hash -eq 'MD5') { return 'signed with MD5 (or MD2 / MD4): reissue it signed with SHA-256 or stronger' }
  if ($hash -eq 'unreadable') { return 'the RSA-PSS signature parameters cannot be read: reissue it signed with SHA-256 or stronger' }
  if ($hash -eq 'SHA-1') {
    # a self-signed root: its own signature is never checked for trust (it IS the anchor), so SHA-1 there is harmless
    # = subject and issuer the same name AND (like OpenSSL) no authority key id other than its own subject key id - a key-rollover
    # link certificate (same name, signed by the OLD key) sits in the chain and its SHA-1 signature IS checked
    $selfSigned = [Convert]::ToBase64String([byte[]]$c.SubjectName.RawData) -ceq [Convert]::ToBase64String([byte[]]$c.IssuerName.RawData)
    if ($selfSigned) {
      $ski = $null; $aki = $null
      foreach ($e in $c.Extensions) {
        if ($e.Oid.Value -eq '2.5.29.14') { $ski = [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new([System.Security.Cryptography.AsnEncodedData]$e, $e.Critical).SubjectKeyIdentifier }
        if ($e.Oid.Value -eq '2.5.29.35') {
          # AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... } (AsnReader: .NET 6 / pwsh 7.2)
          try {
            Add-Type -AssemblyName System.Formats.Asn1
            $seq = [System.Formats.Asn1.AsnReader]::new([byte[]]$e.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence($null)
            $t0 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0)
            if ($seq.HasData -and $seq.PeekTag().HasSameClassAndValue($t0)) { $aki = [Convert]::ToHexString($seq.ReadOctetString($t0)) }
          } catch { $aki = 'unreadable' }
        }
      }
      if ($null -ne $aki -and $aki -ne $ski) { $selfSigned = $false }
    }
    if (-not $selfSigned) { return 'signed with SHA-1: reissue it signed with SHA-256 or stronger (SHA-1 is accepted only on a self-signed root)' }
  }
  return $null
}
function Get-CustomerTrustKeySize {
  # AsymmetricAlgorithm.KeySize through the base property: PowerShell binds RSAOpenSsl's setter-only override and reads nothing
  param([System.Security.Cryptography.AsymmetricAlgorithm]$Key)
  return [int][System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($Key)
}
function Get-CustomerTrustPssHash {
  # RSASSA-PSS-params { [0] hashAlgorithm DEFAULT sha1, ... }: 'SHA-1', 'MD5', 'other' or 'unreadable'
  param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  try {
    Add-Type -AssemblyName System.Formats.Asn1
    $rd = [System.Formats.Asn1.AsnReader]::new([byte[]]$Certificate.RawData, [System.Formats.Asn1.AsnEncodingRules]::DER)
    $cert = $rd.ReadSequence($null)
    [void]$cert.ReadEncodedValue()                       # tbsCertificate
    $alg = $cert.ReadSequence($null)
    [void]$alg.ReadObjectIdentifier($null)
    $hashOid = '1.3.14.3.2.26'                            # absent parameters / absent [0] = SHA-1 (RFC 4055)
    if ($alg.HasData) {
      $params = $alg.ReadSequence($null)
      $tag0 = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)
      if ($params.HasData -and $params.PeekTag().HasSameClassAndValue($tag0)) {
        $h = $params.ReadSequence($tag0)
        $hashOid = $h.ReadSequence($null).ReadObjectIdentifier($null)
      }
    }
    if ($hashOid -eq '1.3.14.3.2.26') { return 'SHA-1' }
    if ($hashOid -in '1.2.840.113549.2.2', '1.2.840.113549.2.4', '1.2.840.113549.2.5') { return 'MD5' }
    return 'other'
  } catch { return 'unreadable' }
}
function Format-CustomerTrustTime {
  # ISO 8601 UTC, culture-independent
  param([datetime]$Time)
  return $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-CustomerTrustPem {
  [CmdletBinding()] param([System.Security.Cryptography.X509Certificates.X509Certificate2[]]$Certificate)
  $sb = [System.Text.StringBuilder]::new()
  foreach ($c in $Certificate) {
    $b64 = [Convert]::ToBase64String([byte[]]$c.RawData)
    [void]$sb.Append("-----BEGIN CERTIFICATE-----`n")
    for ($i = 0; $i -lt $b64.Length; $i += 64) { [void]$sb.Append($b64.Substring($i, [Math]::Min(64, $b64.Length - $i))).Append("`n") }
    [void]$sb.Append("-----END CERTIFICATE-----`n")
  }
  return $sb.ToString()
}

function Test-CustomerTrustPem {
  <#
  .SYNOPSIS
    Validates a customer CA bundle BEFORE anything is written. Ok = $true only when EVERY block is an X.509 CA certificate
    (basicConstraints CA:true), there is no private key or other block, nothing is expired, no certificate repeats, there are
    1..10 certificates and the normalised bundle fits a Key Vault secret. Since 1.0.1 also: RSA / DSA keys >= 2048 bits, EC keys
    >= 256 bits, and no MD5 / SHA-1 signature (SHA-1 allowed on a self-signed root only) - OpenSSL at security level 2 (the
    Ubuntu / Debian default) refuses a weaker certificate at runtime, so it is refused here with the subject and the reason.
  .OUTPUTS
    [pscustomobject] Ok, Errors[], Certs[] { Subject, Thumbprint (SHA-256), NotAfter (ISO UTC), NotBefore }, NormalizedPem
    (LF, one clean block per certificate - the ONLY text a cmdlet writes to the secret; $null when not Ok), Expired[] (the
    subjects + expiry of certificates past -Now; only filled with -AllowExpired).
  .PARAMETER AllowExpired
    1.0.4, the carry-as-is path ONLY (Update-CustomerTrustTemplate on a stored value byte-identical to the vault bundle): an
    expired certificate is no error - it is kept and listed in Expired. Every other check still applies. A setup cmdlet NEVER
    passes it: a NEW value is fully checked.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowEmptyString()][string]$Pem,
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
    [switch]$AllowExpired
  )
  Set-StrictMode -Version 3.0
  $K = $script:CustomerTrustConst
  $expired = [System.Collections.Generic.List[object]]::new()
  $errors = [System.Collections.Generic.List[string]]::new()
  $parsed = ConvertFrom-CustomerTrustPemBlock -Pem $Pem
  foreach ($e in $parsed.TextErrors) { $errors.Add($e) }
  $good = [System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]]::new()
  $seen = @{}
  foreach ($b in $parsed.Blocks) {
    if ($b.Error) { $errors.Add($b.Error); continue }
    $c = $b.Cert; $tp = Get-CustomerTrustThumbprint -Certificate $c
    if (-not (Test-CustomerTrustIsCa -Certificate $c)) { $errors.Add("block $($b.Index): $($c.Subject) is not a CA certificate (basicConstraints CA:true, and keyCertSign when keyUsage is present) - only root / intermediate CA certificates are trusted"); continue }
    if ($c.NotAfter.ToUniversalTime() -le $Now.UtcDateTime) {
      if (-not $AllowExpired) { $errors.Add("block $($b.Index): $($c.Subject) expired $(Format-CustomerTrustTime $c.NotAfter)"); continue }
      $expired.Add([pscustomobject]@{ Subject = $c.Subject; NotAfter = (Format-CustomerTrustTime $c.NotAfter) })
    }
    $weak = Get-CustomerTrustStrengthError -Certificate $c
    if ($weak) { $errors.Add("block $($b.Index): $($c.Subject): $weak"); continue }
    if ($seen.ContainsKey($tp)) { $errors.Add("block $($b.Index): $($c.Subject) repeats block $($seen[$tp])"); continue }
    $seen[$tp] = $b.Index
    $good.Add($c)
  }
  if ($parsed.Blocks.Count -eq 0 -and $parsed.TextErrors.Count -eq 0) { $errors.Add('no CERTIFICATE block found') }
  if ($parsed.Blocks.Count -gt $K.MaxCerts) { $errors.Add("$($parsed.Blocks.Count) blocks - at most $($K.MaxCerts) certificates") }
  $normalized = ConvertTo-CustomerTrustPem -Certificate $good.ToArray()
  if ([System.Text.Encoding]::UTF8.GetByteCount($normalized) -gt $K.MaxPemBytes) { $errors.Add("the bundle is over $($K.MaxPemBytes) bytes (a Key Vault secret holds at most 25 KB)") }
  $certs = @($good | Sort-Object NotAfter | ForEach-Object {
    [pscustomobject]@{ Subject = $_.Subject; Thumbprint = (Get-CustomerTrustThumbprint -Certificate $_)
      NotAfter = (Format-CustomerTrustTime $_.NotAfter); NotBefore = (Format-CustomerTrustTime $_.NotBefore) } })
  $ok = $errors.Count -eq 0
  return [pscustomobject]@{ Ok = $ok; Errors = $errors.ToArray(); Certs = $certs; NormalizedPem = $(if ($ok) { $normalized } else { $null }); Expired = $expired.ToArray() }
}

# ---------------------------------------------------------------------------------------------------------------- the template
function Copy-CustomerTrustHashtable {
  param($Value)
  # a deep copy as ordered hashtables / arrays (never mutate the caller's object)
  return ($Value | ConvertTo-Json -Depth 64 -Compress | ConvertFrom-Json -AsHashtable -Depth 64)
}
function Get-CustomerTrustList {
  # an ARM list as a PowerShell list (absent = empty)
  param($Parent, [string]$Key)
  $l = [System.Collections.Generic.List[object]]::new()
  if ($null -ne $Parent -and $Parent.Contains($Key) -and $null -ne $Parent[$Key]) { foreach ($x in @($Parent[$Key])) { $l.Add($x) } }
  return , $l
}
function ConvertTo-CustomerTrustSorted {
  # a canonical form for comparing: dictionaries with sorted keys, lists kept in order
  param($o)
  if ($o -is [System.Collections.IDictionary]) {
    $r = [ordered]@{}
    foreach ($k in @($o.Keys | Sort-Object)) { $r[$k] = ConvertTo-CustomerTrustSorted $o[$k] }
    return $r
  }
  if ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) { return , @(foreach ($x in $o) { ConvertTo-CustomerTrustSorted $x }) }
  return $o
}
function Test-CustomerTrustSame {
  # compares ONLY the keys the helper sets (ARM GET adds its own - e.g. resources.ephemeralStorage, probes, nulls - and key order
  # differs between PowerShell versions): a re-apply on what ARM returns is no change
  param($Have, $Want)
  return ((ConvertTo-CustomerTrustSorted (Select-CustomerTrustShape $Have $Want)) | ConvertTo-Json -Depth 32 -Compress) -ceq ((ConvertTo-CustomerTrustSorted $Want) | ConvertTo-Json -Depth 32 -Compress)
}
function Select-CustomerTrustShape {
  # $Have cut down to the shape of $Want, at every depth (a key $Want does not have is left out; lists item by item)
  param($Have, $Want)
  if ($Want -is [System.Collections.IDictionary]) {
    if ($Have -isnot [System.Collections.IDictionary]) { return $Have }
    $r = [ordered]@{}
    foreach ($k in $Want.Keys) {
      # (a plain assignment: a $( ) sub-expression would unroll a one-item list into its item)
      $hv = $null
      if ($Have.Contains($k)) { $hv = $Have[$k] }
      $r[$k] = Select-CustomerTrustShape -Have $hv -Want $Want[$k]
    }
    return $r
  }
  if ($Want -is [System.Collections.IEnumerable] -and $Want -isnot [string]) {
    if ($null -eq $Have -or $Have -is [string] -or $Have -isnot [System.Collections.IEnumerable]) { return $Have }
    $h = @($Have); $w = @($Want)
    if ($h.Count -ne $w.Count) { return , $h }
    return , @(for ($i = 0; $i -lt $w.Count; $i++) { Select-CustomerTrustShape $h[$i] $w[$i] })
  }
  return $Have
}

function Update-CustomerTrustTemplate {
  <#
  .SYNOPSIS
    Adds or removes the customer trust layer on ONE Container Apps app or job: pass its ARM `properties` (GET ... ConvertFrom-Json
    -AsHashtable).properties. Returns a NEW properties object - PATCH it whole ({ properties: { configuration, template } }).
  .DESCRIPTION
    Add: the Container Apps secret 'customer-trust-ca' as a Key Vault reference (versionless URL + the identity that reads it), the
    Secret volume 'customer-trust' (file customer-trust-ca) mounted at /mnt/customer-trust in every target container, and the
    TEMPLATE env SSL_CERT_DIR=/etc/ssl/certs:/mnt/customer-trust + NODE_EXTRA_CA_CERTS=/mnt/customer-trust/customer-trust-ca (set
    in the template so the runtime has it before its first line - never in-process). -Route InitContainer (containers whose native
    libssl callers - curl, openssl, python - do not read an unhashed file): an init container 'customer-trust-init' (the target
    container's own image, so it is patched with it) writes the image bundle + the customer PEM into the EmptyDir 'customer-trust-bundle',
    and the containers get SSL_CERT_FILE=/mnt/customer-trust-bundle/ca-bundle.crt. Re-run it after every image change: the init
    container follows the image. An env var that already holds ANOTHER value is a conflict - it throws, nothing is changed.
    -Route Value (1.0.2; the internet-facing WEB APP, framework CUSTOMER-TRUST-LAYER-1 v3 point 10): -Pem (the vault bundle) is
    validated with Test-CustomerTrustPem and its NORMALISED PEM is written as the Container Apps secret VALUE 'customer-trust-ca'
    (no keyVaultUrl, no identity - the web identity gets NO Key Vault right; -KeyVaultSecretUrl / -Identity are refused), with the
    same Secret volume, mount and TEMPLATE env as the Env route. Read it back with Test-CustomerTrustMounted -Route Value -Pem.
    Remove: takes off exactly what Add puts on (an env var only when it holds the layer's value).
    Carry-as-is (1.0.4, -Route Value): when the app / job already stores a value byte-identical to -Pem (pass the properties with
    the secret values filled from listSecrets), it is carried WITHOUT re-checking expiry - Carried = $true, Expired lists any
    expired certificate (the expiry warning stays red; the update is never blocked). A NEW value is fully checked.
    NeedsSecretValues: ARM GET never returns a plain secret's value - the caller MUST fill those (POST .../listSecrets) before the
    PATCH, or the PATCH fails / loses them. Key Vault references need nothing; the value route's own secret is filled by the helper.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Properties,
    [Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Action,
    [string]$KeyVaultSecretUrl,
    [string]$Identity,
    [ValidateSet('Env', 'InitContainer', 'Value')][string]$Route = 'Env',
    [string[]]$ContainerName,
    # the install's OWN vault (the product's naming-standard name), REQUIRED for Add: a URL into any other vault is refused
    [string]$ExpectedVaultName,
    # -Route Value only: the bundle as read from the install vault's secret customer-trust-ca (validated here, written normalised)
    [AllowNull()][AllowEmptyString()][string]$Pem,
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
  )
  Set-StrictMode -Version 3.0
  $K = $script:CustomerTrustConst
  $valuePem = $null
  $carried = $false
  $expiredCerts = @()
  if ($Action -eq 'Add' -and $Route -eq 'Value') {
    if ($KeyVaultSecretUrl -or $Identity) {
      throw 'Route Value (the web app) takes no Key Vault reference and no identity: the web identity never gets a Key Vault right (CUSTOMER-TRUST-LAYER-1 point 10)'
    }
    # 1.0.4 carry-as-is: the value already stored on this app / job, when it is byte-identical to the vault bundle, is carried
    # WITHOUT re-checking expiry (an expired certificate must never block an update - stability first). Every other check still
    # runs (public CA certificates only, never a key). A NEW value is fully checked below.
    $stored = $null
    $cfgIn = $Properties['configuration']
    if ($cfgIn -is [System.Collections.IDictionary]) {
      $sIn = @((Get-CustomerTrustList $cfgIn 'secrets') | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['name'] -eq $K.SecretName })
      if ($sIn -and -not $sIn[0]['keyVaultUrl'] -and -not $sIn[0]['identity'] -and $sIn[0]['value'] -is [string]) { $stored = [string]$sIn[0]['value'] }
    }
    if (-not [string]::IsNullOrEmpty($stored) -and $stored -ceq [string]$Pem) {
      $check = Test-CustomerTrustPem -Pem $stored -Now $Now -AllowExpired
      if (-not $check.Ok) { throw "Route Value: the stored value is refused, nothing was changed - $($check.Errors -join '; ')" }
      $valuePem = $stored; $carried = $true; $expiredCerts = @($check.Expired)
    } else {
      $check = Test-CustomerTrustPem -Pem ([string]$Pem) -Now $Now
      if (-not $check.Ok) { throw "Route Value: the PEM is refused, nothing was changed - $($check.Errors -join '; ')" }
      $valuePem = $check.NormalizedPem
    }
  } elseif ($Action -eq 'Add') {
    if ($KeyVaultSecretUrl -cnotmatch "^https://([a-z0-9-]{3,24})\.vault\.azure\.net/secrets/$([regex]::Escape($K.SecretName))/?\z") {
      throw "KeyVaultSecretUrl must be the VERSIONLESS URL of the install vault's secret '$($K.SecretName)' (https://<vault>.vault.azure.net/secrets/$($K.SecretName)) - got '$KeyVaultSecretUrl'"
    }
    if (-not $ExpectedVaultName) { throw "ExpectedVaultName is required for Add: the install's own vault name (never another vault)" }
    if ($Matches[1] -cne $ExpectedVaultName) { throw "KeyVaultSecretUrl points at vault '$($Matches[1])', not the install's own vault '$ExpectedVaultName'" }
    if ($Identity -cne 'system' -and $Identity -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[^/]+\z') {
      throw "Identity must be 'system' or the resource id of the user-assigned identity that reads the vault - got '$Identity'"
    }
  }
  $p = Copy-CustomerTrustHashtable $Properties
  if (-not $p.Contains('configuration') -or $null -eq $p['configuration']) { $p['configuration'] = [ordered]@{} }
  if (-not $p.Contains('template') -or $null -eq $p['template']) { throw 'properties.template is missing - pass the app / job properties as ARM returns them' }
  $cfg = $p['configuration']; $tpl = $p['template']
  $changes = [System.Collections.Generic.List[string]]::new()
  $containers = Get-CustomerTrustList $tpl 'containers'
  $targets = @($containers | Where-Object { -not $ContainerName -or $ContainerName -contains $_['name'] })
  if ($Action -eq 'Add' -and $targets.Count -eq 0) { throw 'no target container in properties.template.containers' }
  $envWanted = [ordered]@{ SSL_CERT_DIR = $K.SslCertDir; NODE_EXTRA_CA_CERTS = $K.FilePath }
  if ($Route -eq 'InitContainer') { $envWanted['SSL_CERT_FILE'] = $K.BundleFile }
  $ours = @{ SSL_CERT_DIR = $K.SslCertDir; NODE_EXTRA_CA_CERTS = $K.FilePath; SSL_CERT_FILE = $K.BundleFile }

  # ---- the conflict check first: nothing is changed when an env var holds another value
  if ($Action -eq 'Add') {
    foreach ($c in $targets) {
      foreach ($e in (Get-CustomerTrustList $c 'env')) {
        if ($envWanted.Contains($e['name']) -and ($null -ne $e['secretRef'] -or $e['value'] -cne $envWanted[$e['name']])) {
          throw "container '$($c['name'])': env $($e['name']) already holds another value - resolve it by hand, nothing was changed"
        }
      }
    }
  }

  # ---- configuration.secrets: the Key Vault reference (the value on the value route)
  $secrets = Get-CustomerTrustList $cfg 'secrets'
  $want = [ordered]@{ name = $K.SecretName; keyVaultUrl = $KeyVaultSecretUrl; identity = $Identity }
  if ($Route -eq 'Value') { $want = [ordered]@{ name = $K.SecretName; value = $valuePem } }
  $have = @($secrets | Where-Object { $_['name'] -eq $K.SecretName })
  if ($Action -eq 'Add' -and $Route -eq 'Value') {
    $hash = Get-CustomerTrustValueHash -Value $valuePem
    if (-not $have) { $secrets.Add($want); $changes.Add("secret $($K.SecretName) added (value, SHA-256 $hash)") }
    elseif ($have[0]['value'] -cne $valuePem -or $have[0]['keyVaultUrl'] -or $have[0]['identity']) {
      $secrets[$secrets.IndexOf($have[0])] = $want; $changes.Add("secret $($K.SecretName) set to the value (SHA-256 $hash)")
    }
  } elseif ($Action -eq 'Add') {
    if (-not $have) { $secrets.Add($want); $changes.Add("secret $($K.SecretName) added (Key Vault reference)") }
    elseif ($have[0]['keyVaultUrl'] -cne $KeyVaultSecretUrl -or $have[0]['identity'] -cne $Identity -or $null -ne $have[0]['value']) {
      $secrets[$secrets.IndexOf($have[0])] = $want; $changes.Add("secret $($K.SecretName) set to the Key Vault reference")
    }
  } elseif ($have) { [void]$secrets.Remove($have[0]); $changes.Add("secret $($K.SecretName) removed") }
  $cfg['secrets'] = $secrets.ToArray()

  # ---- template.volumes
  $volumes = Get-CustomerTrustList $tpl 'volumes'
  $vWant = [ordered]@{ name = $K.VolumeName; storageType = 'Secret'; secrets = @([ordered]@{ secretRef = $K.SecretName; path = $K.SecretName }) }
  $bWant = [ordered]@{ name = $K.BundleVolumeName; storageType = 'EmptyDir' }
  foreach ($pair in @(@($vWant, $true), @($bWant, ($Route -eq 'InitContainer')))) {
    $w = $pair[0]; $needed = ($Action -eq 'Add') -and $pair[1]
    $h = @($volumes | Where-Object { $_['name'] -eq $w['name'] })
    if ($needed -and -not $h) { $volumes.Add($w); $changes.Add("volume $($w['name']) added") }
    elseif ($needed -and -not (Test-CustomerTrustSame -Have $h[0] -Want $w)) { $volumes[$volumes.IndexOf($h[0])] = $w; $changes.Add("volume $($w['name']) set") }
    elseif (-not $needed -and $h -and ($Action -eq 'Remove' -or $w['name'] -eq $K.BundleVolumeName)) { [void]$volumes.Remove($h[0]); $changes.Add("volume $($w['name']) removed") }
  }
  $tpl['volumes'] = $volumes.ToArray()

  # ---- the containers: mounts + env
  $mounts = @([ordered]@{ volumeName = $K.VolumeName; mountPath = $K.MountPath })
  $bundleMount = [ordered]@{ volumeName = $K.BundleVolumeName; mountPath = $K.BundleMountPath }
  foreach ($c in $(if ($Action -eq 'Add') { $targets } else { $containers })) {
    $vm = Get-CustomerTrustList $c 'volumeMounts'
    foreach ($m in @(@($mounts[0], $true), @($bundleMount, ($Route -eq 'InitContainer')))) {
      $w = $m[0]; $needed = ($Action -eq 'Add') -and $m[1]
      $h = @($vm | Where-Object { $_['volumeName'] -eq $w['volumeName'] })
      if ($needed -and -not $h) { $vm.Add($w); $changes.Add("$($c['name']): mount $($w['mountPath']) added") }
      elseif ($needed -and $h[0]['mountPath'] -cne $w['mountPath']) { $vm[$vm.IndexOf($h[0])] = $w; $changes.Add("$($c['name']): mount $($w['mountPath']) set") }
      elseif (-not $needed -and $h) { [void]$vm.Remove($h[0]); $changes.Add("$($c['name']): mount $($w['mountPath']) removed") }
    }
    if ($vm.Count) { $c['volumeMounts'] = $vm.ToArray() } elseif ($c.Contains('volumeMounts')) { $c['volumeMounts'] = @() }
    $env = Get-CustomerTrustList $c 'env'
    foreach ($n in @($ours.Keys)) {
      $needed = ($Action -eq 'Add') -and $envWanted.Contains($n)
      $h = @($env | Where-Object { $_['name'] -eq $n })
      if ($needed -and -not $h) { $env.Add([ordered]@{ name = $n; value = $envWanted[$n] }); $changes.Add("$($c['name']): env $n added") }
      elseif (-not $needed -and $h -and $null -eq $h[0]['secretRef'] -and $h[0]['value'] -ceq $ours[$n]) { [void]$env.Remove($h[0]); $changes.Add("$($c['name']): env $n removed") }
    }
    if ($env.Count) { $c['env'] = $env.ToArray() } elseif ($c.Contains('env')) { $c['env'] = @() }
  }

  # ---- the init container (init route only)
  $inits = Get-CustomerTrustList $tpl 'initContainers'
  $hi = @($inits | Where-Object { $_['name'] -eq $K.InitContainerName })
  if ($Action -eq 'Add' -and $Route -eq 'InitContainer') {
    $first = $targets[0]
    $iWant = [ordered]@{
      name = $K.InitContainerName
      image = $first['image']   # the app's own image, so every image update patches it too (re-apply after the image changes)
      command = @('/bin/sh', '-c')
      args = @("cat $($K.ImageBundle) $($K.FilePath) > $($K.BundleFile)")
      # the smallest Container Apps size [TO CONFIRM: whether init containers count toward the app's CPU / memory combination]
      resources = [ordered]@{ cpu = 0.25; memory = '0.5Gi' }
      volumeMounts = @($mounts[0], $bundleMount)
    }
    if (-not $hi) { $inits.Add($iWant); $changes.Add("init container $($K.InitContainerName) added ($($iWant['image']))") }
    elseif (-not (Test-CustomerTrustSame -Have $hi[0] -Want $iWant)) { $inits[$inits.IndexOf($hi[0])] = $iWant; $changes.Add("init container $($K.InitContainerName) set ($($iWant['image']))") }
  } elseif ($hi) { [void]$inits.Remove($hi[0]); $changes.Add("init container $($K.InitContainerName) removed") }
  if ($inits.Count -or $tpl.Contains('initContainers')) { $tpl['initContainers'] = $inits.ToArray() }

  $needs = @((Get-CustomerTrustList $cfg 'secrets') | Where-Object { -not $_['keyVaultUrl'] -and $null -eq $_['value'] } | ForEach-Object { $_['name'] })
  return [pscustomobject]@{ Properties = $p; Changed = ($changes.Count -gt 0); Changes = $changes.ToArray(); NeedsSecretValues = $needs
    Carried = $carried; Expired = $expiredCerts }
}

function Test-CustomerTrustMounted {
  <# .SYNOPSIS $true when the app / job carries the whole layer (the secret reference, the volume, every target container's mount
     and env; the init container on that route). The heartbeat lists every app / job where this is $false while the layer is set.
     -Route Value (1.0.2, the web app): the secret must be a VALUE (no keyVaultUrl) whose SHA-256 equals that of -Pem, the vault
     bundle - pass the properties with the secret values filled from listSecrets (ARM GET never returns them); no -Pem = $false. #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Properties, [ValidateSet('Env', 'InitContainer', 'Value')][string]$Route = 'Env', [string[]]$ContainerName,
    [AllowNull()][AllowEmptyString()][string]$Pem)
  Set-StrictMode -Version 3.0
  $K = $script:CustomerTrustConst
  $cfg = $Properties['configuration']; $tpl = $Properties['template']
  if ($null -eq $tpl) { return $false }
  $sec = @((Get-CustomerTrustList $cfg 'secrets') | Where-Object { $_['name'] -eq $K.SecretName })
  if (-not $sec) { return $false }
  if ($Route -eq 'Value') {
    $stored = [string]$sec[0]['value']
    if ($sec[0]['keyVaultUrl'] -or [string]::IsNullOrEmpty($stored) -or [string]::IsNullOrEmpty($Pem)) { return $false }
    if ((Get-CustomerTrustValueHash -Value $stored) -cne (Get-CustomerTrustValueHash -Value $Pem)) { return $false }
  } elseif (-not $sec[0]['keyVaultUrl']) { return $false }
  # the volume holds EXACTLY the one secret (a Secret volume without a list would mount every app secret into a folder TLS reads)
  $vol = @((Get-CustomerTrustList $tpl 'volumes') | Where-Object { $_['name'] -eq $K.VolumeName -and $_['storageType'] -eq 'Secret' })
  if (-not $vol) { return $false }
  $vs = Get-CustomerTrustList $vol[0] 'secrets'
  if ($vs.Count -ne 1 -or $vs[0]['secretRef'] -cne $K.SecretName -or $vs[0]['path'] -cne $K.SecretName) { return $false }
  $targets = @((Get-CustomerTrustList $tpl 'containers') | Where-Object { -not $ContainerName -or $ContainerName -contains $_['name'] })
  if (-not $targets) { return $false }
  foreach ($c in $targets) {
    if (-not @((Get-CustomerTrustList $c 'volumeMounts') | Where-Object { $_['volumeName'] -eq $K.VolumeName -and $_['mountPath'] -eq $K.MountPath })) { return $false }
    $env = Get-CustomerTrustList $c 'env'
    $wantEnv = @{ SSL_CERT_DIR = $K.SslCertDir; NODE_EXTRA_CA_CERTS = $K.FilePath }
    if ($Route -eq 'InitContainer') { $wantEnv['SSL_CERT_FILE'] = $K.BundleFile }
    foreach ($n in $wantEnv.Keys) { if (-not @($env | Where-Object { $_['name'] -eq $n -and $_['value'] -ceq $wantEnv[$n] })) { return $false } }
  }
  if ($Route -eq 'InitContainer') {
    $init = @((Get-CustomerTrustList $tpl 'initContainers') | Where-Object { $_['name'] -eq $K.InitContainerName })
    if (-not $init) { return $false }
    # the init container follows the image (an image update without the layer's re-apply leaves it on the old image)
    if ($init[0]['image'] -cne $targets[0]['image']) { return $false }
  }
  return $true
}

function Get-CustomerTrustValueHash {
  <# .SYNOPSIS The SHA-256 of a secret value / bundle (its UTF-8 bytes) as 64 lower-case hex - the value route's read-back
     compares the web app's stored value with the vault bundle by this, never by printing either. #>
  [CmdletBinding()]
  param([AllowNull()][AllowEmptyString()][string]$Value)
  Set-StrictMode -Version 3.0
  return [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes([string]$Value))).ToLowerInvariant()
}

# ------------------------------------------------------------------------------------- 1.0.4: the read result and the removal marker
function Test-CustomerTrustSecretPath {
  # $true when the URI is the secret customer-trust-ca's OWN path: the Key Vault data plane (https://<vault>.vault.azure.net/secrets/
  # customer-trust-ca[/<version>]) or ARM (.../providers/Microsoft.KeyVault/vaults/<vault>/secrets/customer-trust-ca)
  param([AllowEmptyString()][string]$Uri)
  $u = $null
  if (-not [Uri]::TryCreate([string]$Uri, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https') { return $false }
  $path = $u.AbsolutePath
  $name = [regex]::Escape($script:CustomerTrustConst.SecretName)
  if ($u.Host -match '^[a-z0-9-]{3,24}\.vault\.azure\.net$') { return $path -match "^/secrets/$name(/[0-9a-fA-F]{32})?/?\z" }
  if ($u.Host -eq 'management.azure.com') {
    return $path -match "(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.KeyVault/vaults/[a-z0-9-]{3,24}/secrets/$name/?\z"
  }
  return $false
}
function Get-CustomerTrustErrorCode {
  # every error code in an ARM / Key Vault error body: error.code and each nested innererror.code (a JSON string or an object)
  param($Body)
  $codes = [System.Collections.Generic.List[string]]::new(); $message = ''
  $o = $Body
  if ($o -is [string]) {
    if ([string]::IsNullOrWhiteSpace($o)) { return [pscustomobject]@{ Codes = @(); Message = '' } }
    try { $o = $o | ConvertFrom-Json -AsHashtable -Depth 16 -ErrorAction Stop } catch { return [pscustomobject]@{ Codes = @(); Message = [string]$Body } }
  }
  if ($null -eq $o) { return [pscustomobject]@{ Codes = @(); Message = '' } }
  $e = Get-CustomerTrustMember $o 'error'
  if ($null -ne $e) { $message = [string](Get-CustomerTrustMember $e 'message') }
  $depth = 0
  while ($null -ne $e -and $depth -lt 8) {
    $c = [string](Get-CustomerTrustMember $e 'code'); if ($c) { $codes.Add($c) }
    $e = Get-CustomerTrustMember $e 'innererror'; $depth++
  }
  return [pscustomobject]@{ Codes = $codes.ToArray(); Message = $message }
}

function Get-CustomerTrustReadState {
  <#
  .SYNOPSIS
    1.0.4 (CUSTOMER-TRUST-LAYER-1 v5 point 14): classifies ONE read of the secret customer-trust-ca. 'absent' ONLY when the
    secret itself is gone: HTTP 404 on the secret's OWN path (Test: data plane /secrets/customer-trust-ca or ARM .../vaults/<v>/
    secrets/customer-trust-ca) whose error codes are only SecretNotFound / ResourceNotFound (a ResourceNotFound that names the
    vault and not the secret is the VAULT gone - 'unreadable'), or a bare 404 naming no other cause. Everything else -
    SubscriptionNotFound, ResourceGroupNotFound, VaultNotFound, 401 / 403, 429 throttling, 5xx, a 404 on another path, no answer
    (StatusCode 0) - is 'unreadable': the updater NEVER strips on it. 2xx = 'ok'.
    1.0.5 ("-Remove DISABLES the secret"): 'disabled' when a 2xx body shows attributes.enabled = false (ARM:
    properties.attributes.enabled; data plane: attributes.enabled), or a 403 on the secret's own path whose error codes include
    SecretDisabled (what the data plane answers for a disabled secret). A Key Vault reference to a disabled secret stops the app /
    job from starting, so the updater strips on it like on 'absent'.
  .OUTPUTS
    [pscustomobject] State ('ok' | 'absent' | 'disabled' | 'unreadable'), Absent (bool; $false for 'disabled'), StatusCode,
    Code (the first error code or ''),
    Reason (plain short words for the heartbeat's reason - no secret value, no vault name, no URL).
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][int]$StatusCode,
    [Parameter(Mandatory)][AllowEmptyString()][string]$Uri,
    [AllowNull()]$Body
  )
  Set-StrictMode -Version 3.0
  $K = $script:CustomerTrustConst
  $err = Get-CustomerTrustErrorCode $Body
  $codes = @($err.Codes)
  $first = if ($codes.Count) { [string]$codes[0] } else { '' }
  $said = if ($first -match '^[A-Za-z][A-Za-z0-9.]{0,63}$') { " ($first)" } else { '' }
  $result = { param($state, $reason) [pscustomobject]@{ State = $state; Absent = ($state -eq 'absent'); StatusCode = $StatusCode; Code = $first; Reason = $reason } }
  $disabledWords = "the secret $($K.SecretName) is disabled"
  if ($StatusCode -ge 200 -and $StatusCode -lt 300) {
    # 1.0.5: -Remove DISABLES the secret (ARM PATCH attributes.enabled = false); an ARM GET of it still answers 200 - read the flag
    # (ARM: properties.attributes.enabled; data plane: attributes.enabled). Only the flag is looked at - never the value.
    $o = $Body
    if ($o -is [string]) { $o = if ([string]::IsNullOrWhiteSpace($o)) { $null } else { try { $o | ConvertFrom-Json -AsHashtable -Depth 16 -ErrorAction Stop } catch { $null } } }
    $attr = Get-CustomerTrustMember (Get-CustomerTrustMember $o 'properties') 'attributes'
    if ($null -eq $attr) { $attr = Get-CustomerTrustMember $o 'attributes' }
    $enabled = Get-CustomerTrustMember $attr 'enabled'
    if ($null -ne $enabled -and [string]$enabled -eq 'false') { return (& $result 'disabled' $disabledWords) }
    return (& $result 'ok' '')
  }
  # 1.0.5: the data plane answers 403 with innererror SecretDisabled on a disabled secret - disabled, not unreadable
  if ($StatusCode -eq 403 -and (Test-CustomerTrustSecretPath $Uri) -and ($codes -contains 'SecretDisabled')) { return (& $result 'disabled' $disabledWords) }
  if ($StatusCode -eq 404 -and (Test-CustomerTrustSecretPath $Uri)) {
    $msg = [string]$err.Message
    if ($codes.Count -eq 0) {
      # a bare 404: absent unless its words name another cause (the subscription, the resource group, the vault)
      if ($msg -notmatch '(?i)subscription|resource ?group|vault\b.*\bnot (be )?found|VaultNotFound') {
        return (& $result 'absent' "the secret $($K.SecretName) is not there (Key Vault answered 404)")
      }
    } elseif (@($codes | Where-Object { $_ -notin 'SecretNotFound', 'ResourceNotFound' }).Count -eq 0) {
      # ResourceNotFound naming the vault but not the secret = the vault is gone, not the secret
      $vaultOnly = $msg -match '(?i)vaults/[a-z0-9-]+' -and $msg -notmatch "(?i)secrets/$([regex]::Escape($K.SecretName))|\b$([regex]::Escape($K.SecretName))\b"
      if (-not $vaultOnly) { return (& $result 'absent' "the secret $($K.SecretName) is not there (Key Vault answered 404$said)") }
    }
  }
  $what = switch ($StatusCode) { 0 { 'no answer from Key Vault' } 401 { 'Key Vault answered 401' } 403 { 'Key Vault answered 403' } 429 { 'Key Vault answered 429 (throttled)' } default { "Key Vault answered $StatusCode" } }
  if ($StatusCode -ne 429 -and $said) { $what += $said }
  return (& $result 'unreadable' "$what on the secret $($K.SecretName) - the layer is kept unchanged")
}

function Get-CustomerTrustRemovalTagName {
  <# .SYNOPSIS 1.0.4: the deliberate-removal marker's tag name for a product: <product>-customer-trust-removed (product = its
     lower-case code: si, pim, eps, sit). #>
  [CmdletBinding()] param([Parameter(Mandatory)][string]$Product)
  Set-StrictMode -Version 3.0
  if ($Product -cnotmatch '^[a-z][a-z0-9]{1,15}\z') { throw "Product must be the product's lower-case code (si, pim, eps, sit) - got '$Product'" }
  return "$Product$($script:CustomerTrustConst.RemovalTagSuffix)"
}
function ConvertTo-CustomerTrustTagTable {
  # vault tags (a hashtable, an ordered dictionary, a pscustomobject from ConvertFrom-Json, or $null) as an ordered hashtable
  param($Tags)
  $t = [ordered]@{}
  if ($null -eq $Tags) { return $t }
  if ($Tags -is [System.Collections.IDictionary]) { foreach ($k in $Tags.Keys) { $t[[string]$k] = [string]$Tags[$k] }; return $t }
  foreach ($p in $Tags.PSObject.Properties) { $t[[string]$p.Name] = [string]$p.Value }
  return $t
}
function Update-CustomerTrustRemovalTag {
  <#
  .SYNOPSIS
    1.0.4 (v5 point 15): the vault's tags with the deliberate-removal marker set (-Action Mark: `<product>-customer-trust-removed`
    = `removed-<UTC>`, what -Remove writes) or taken off (-Action Clear: what a new setup does). EVERY other tag is kept (a Key
    Vault PATCH replaces the whole tags object - send Tags whole). Pure: the caller (the product's cmdlet, through the Support-app
    session) PATCHes { tags = <Tags> } on its OWN vault and reads it back with Test-CustomerTrustRemovalTag.
  .OUTPUTS
    [pscustomobject] Tags (ordered), Changed (bool), Name, Value ($null on Clear).
  #>
  [CmdletBinding()]
  param(
    [AllowNull()]$Tags,
    [Parameter(Mandatory)][string]$Product,
    [Parameter(Mandatory)][ValidateSet('Mark', 'Clear')][string]$Action,
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
  )
  Set-StrictMode -Version 3.0
  $name = Get-CustomerTrustRemovalTagName -Product $Product
  $in = ConvertTo-CustomerTrustTagTable $Tags
  $out = [ordered]@{}
  $had = $null
  # tag names are case-insensitive in Azure: any spelling of the marker is the marker
  foreach ($k in $in.Keys) { if ($k -ieq $name) { $had = $in[$k] } else { $out[$k] = $in[$k] } }
  $value = $null
  if ($Action -eq 'Mark') {
    $value = "$($script:CustomerTrustConst.RemovalTagPrefix)$(Format-CustomerTrustTime $Now.UtcDateTime)"
    $out[$name] = $value
    $changed = $true
  } else { $changed = $null -ne $had }
  return [pscustomobject]@{ Tags = $out; Changed = $changed; Name = $name; Value = $value }
}
function Test-CustomerTrustRemovalTag {
  <# .SYNOPSIS 1.0.4: does the vault carry the deliberate-removal marker (a read-back, and the updater's check)? Marked only when
     the tag holds removed-<yyyy-MM-ddTHH:mm:ssZ>. Returns { Marked; RemovedUtc ($null when not marked) }. #>
  [CmdletBinding()] param([AllowNull()]$Tags, [Parameter(Mandatory)][string]$Product)
  Set-StrictMode -Version 3.0
  $name = Get-CustomerTrustRemovalTagName -Product $Product
  $t = ConvertTo-CustomerTrustTagTable $Tags
  foreach ($k in $t.Keys) {
    if ($k -ieq $name -and $t[$k] -cmatch "^$([regex]::Escape($script:CustomerTrustConst.RemovalTagPrefix))(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\z") {
      return [pscustomobject]@{ Marked = $true; RemovedUtc = $Matches[1] }
    }
  }
  return [pscustomobject]@{ Marked = $false; RemovedUtc = $null }
}

function Get-CustomerTrustUpdaterDecision {
  <#
  .SYNOPSIS
    1.0.4 (v5 points 13-15): what the updater does with the layer, from its read of the secret (Get-CustomerTrustReadState) and
    the install vault's tags.
  .OUTPUTS
    [pscustomobject] Action, Deliberate, Heartbeat, Reason:
      'carry'  - the secret was read: carry it (Heartbeat 'on'; a stray marker is reported in Reason - setup clears it).
      'strip'  + Deliberate $true  - absent or disabled (1.0.5) AND the marker: a removal through -Remove (which disables the
                 secret). Take the layer off what still carries it and send a READABLE off (Heartbeat 'off'); "deleted outside
                 setup" is cleared.
      'strip'  + Deliberate $false - absent or disabled (1.0.5), NO marker: deleted / disabled outside setup. Take the layer off
                 (an app / job with a Key Vault reference to a missing or disabled secret does not start) and report what was
                 REALLY removed (rightsRemoved: the updater
                 holds no right to remove rights, so false unless it truly removed one); the warning stays open (Heartbeat
                 'unreadable') until a read shows no product read right on the item.
      'keep'   - unreadable (403, throttled, the subscription / resource group / vault gone, no answer): change NOTHING anywhere;
                 Heartbeat 'unreadable' with Reason.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$ReadState,
    [AllowNull()]$Tags,
    [Parameter(Mandatory)][string]$Product
  )
  Set-StrictMode -Version 3.0
  $state = [string](Get-CustomerTrustMember $ReadState 'State')
  $mark = Test-CustomerTrustRemovalTag -Tags $Tags -Product $Product
  $out = { param($a, $d, $h, $r) [pscustomobject]@{ Action = $a; Deliberate = $d; Heartbeat = $h; Reason = $r } }
  switch ($state) {
    'ok' {
      $r = if ($mark.Marked) { "the secret is set but the vault still carries the removal marker from $($mark.RemovedUtc) - a new setup clears it" } else { '' }
      return (& $out 'carry' $false 'on' $r)
    }
    'absent' {
      if ($mark.Marked) { return (& $out 'strip' $true 'off' "removed through support on $($mark.RemovedUtc)") }
      return (& $out 'strip' $false 'unreadable' 'the secret customer-trust-ca was deleted outside setup')
    }
    'disabled' {
      # 1.0.5: -Remove disables the secret (never deletes it); a disabled secret is handled like an absent one
      if ($mark.Marked) { return (& $out 'strip' $true 'off' "removed through support on $($mark.RemovedUtc)") }
      return (& $out 'strip' $false 'unreadable' 'the secret customer-trust-ca was disabled outside setup')
    }
    default {
      $r = [string](Get-CustomerTrustMember $ReadState 'Reason'); if (-not $r) { $r = 'the secret customer-trust-ca could not be read - the layer is kept unchanged' }
      return (& $out 'keep' $false 'unreadable' $r)
    }
  }
}

# ---------------------------------------------------------------------------------------------------------------- the heartbeat
function Get-CustomerTrustHeartbeat {
  <#
  .SYNOPSIS
    The heartbeat field TrustLayer (framework HEARTBEAT-FIELDS TrustLayer): { enabled, certs[<=10] { subject, thumbprint,
    notAfter }, notMounted[<=40], invalidBlocks, state? ('unreadable' with -Unreadable), reason? (<= 200), readUtc }. NEVER the PEM.
  .PARAMETER Pem
    The install setting as read from the Key Vault secret 'customer-trust-ca' ($null / empty = not set = enabled $false).
  .PARAMETER Resources
    Every app / job of the product: @{ Name = 'caj-...'; Properties = <ARM properties as a hashtable>; Route = 'Env' | 'InitContainer' | 'Value' (the web app: its properties with the secret values filled from listSecrets);
    ContainerName = <the containers the layer was applied to, when not all> }. Name must be the Container Apps name (lower-case);
    any other name is skipped.
  .PARAMETER Unreadable
    The secret 'customer-trust-ca' could NOT be read (403 / 404 / deleted / disabled / purged, or the item-scoped role removed) - never the
    same as "not set". Sends state 'unreadable' (CUSTOMER-TRUST-LAYER-1 v4): enabled $true while an app / job in Resources still
    carries the layer (the Key Vault reference is on its template), else $false; nothing listed. Invardia shows it red.
  .PARAMETER Reason
    Optional short words for Invardia's control (e.g. 'Key Vault answered 403'): control characters become '?', at most 200.
  #>
  [CmdletBinding()]
  param(
    [AllowNull()][AllowEmptyString()][string]$Pem,
    [object[]]$Resources = @(),
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
    [switch]$Unreadable,
    [AllowNull()][AllowEmptyString()][string]$Reason
  )
  Set-StrictMode -Version 3.0
  $K = $script:CustomerTrustConst
  $read = Format-CustomerTrustTime $Now.UtcDateTime
  $said = if ($Reason) { $c = ($Reason -replace '\p{Cc}', '?').Trim(); if ($c.Length -gt 200) { $c.Substring(0, 200) } else { $c } } else { '' }
  if ($Unreadable) {
    $carried = @($Resources | Where-Object {
      $route = [string](Get-CustomerTrustMember $_ 'Route'); $props = Get-CustomerTrustMember $_ 'Properties'
      $route -ne 'Value' -and $props -is [System.Collections.IDictionary] -and (Test-CustomerTrustMounted -Properties $props -Route $(if ($route) { $route } else { 'Env' }))
    }).Count -gt 0
    $h = [ordered]@{ enabled = $carried; certs = @(); notMounted = @(); invalidBlocks = 0; state = 'unreadable' }
    if ($said) { $h['reason'] = $said }
    $h['readUtc'] = $read
    return $h
  }
  if ([string]::IsNullOrWhiteSpace($Pem)) { return [ordered]@{ enabled = $false; certs = @(); notMounted = @(); invalidBlocks = 0; readUtc = $read } }
  # lenient here (it reports what IS there): every readable CA certificate, soonest expiry first; every other block (broken, a key,
  # not a CA, a stray marker) is COUNTED in invalidBlocks - a secret edited by hand past the cmdlet shows red, never green
  $parsed = ConvertFrom-CustomerTrustPemBlock -Pem $Pem
  $ca = @($parsed.Blocks | Where-Object { $_.Cert -and (Test-CustomerTrustIsCa -Certificate $_.Cert) })
  $invalid = @($parsed.TextErrors).Count + @($parsed.Blocks).Count - $ca.Count
  $seen = @{}
  $certs = [System.Collections.Generic.List[object]]::new()
  foreach ($b in @($ca | Sort-Object { $_.Cert.NotAfter })) {
    $tp = Get-CustomerTrustThumbprint -Certificate $b.Cert
    if ($seen.ContainsKey($tp) -or $certs.Count -ge $K.MaxCerts) { continue }
    $seen[$tp] = $true
    $certs.Add([ordered]@{ subject = (ConvertTo-CustomerTrustSubject $b.Cert.Subject); thumbprint = $tp; notAfter = (Format-CustomerTrustTime $b.Cert.NotAfter) })
  }
  $notMounted = [System.Collections.Generic.List[string]]::new()
  foreach ($r in $Resources) {
    $name = [string](Get-CustomerTrustMember $r 'Name')
    if ($name -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}\z' -or $notMounted.Contains($name) -or $notMounted.Count -ge $K.MaxNotMounted) { continue }
    $route = [string](Get-CustomerTrustMember $r 'Route'); if (-not $route) { $route = 'Env' }
    $props = Get-CustomerTrustMember $r 'Properties'
    # the same containers the layer was applied to (Update-CustomerTrustTemplate -ContainerName); none named = every container
    $only = @(Get-CustomerTrustMember $r 'ContainerName' | Where-Object { $_ })
    $mountedArgs = @{ Properties = $props; Route = $route }
    if ($only.Count) { $mountedArgs['ContainerName'] = [string[]]$only }
    # the value route (the web app): its stored value must match the vault bundle read here (properties filled from listSecrets)
    if ($route -eq 'Value') { $mountedArgs['Pem'] = $Pem }
    if ($props -isnot [System.Collections.IDictionary] -or -not (Test-CustomerTrustMounted @mountedArgs)) { $notMounted.Add($name) }
  }
  return [ordered]@{ enabled = $true; certs = $certs.ToArray(); notMounted = @($notMounted | Sort-Object); invalidBlocks = [Math]::Min($invalid, 100); readUtc = $read }
}
function Get-CustomerTrustMember {
  # a key of a hashtable or a property of an object ($null when absent - never a strict-mode error)
  param($Object, [string]$Name)
  if ($null -eq $Object -or $Object -is [string] -or $Object -is [ValueType]) { return $null }
  if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] } return $null }
  $p = $Object.PSObject.Properties[$Name]
  if ($p) { return $p.Value }
  return $null
}

function ConvertTo-CustomerTrustSubject {
  # the subject as Invardia accepts it (heartbeatstate.ts TRUST_LAYER_SUBJECT): any other character becomes '?', at most 256
  param([string]$Subject)
  $s = [regex]::Replace([string]$Subject, "[^\p{L}\p{N}\p{Zs}.,:;\-_/()\[\]'`"#@+=%&*!?]", '?').Trim()
  if ($s.Length -gt $script:CustomerTrustConst.MaxSubject) { $s = $s.Substring(0, $script:CustomerTrustConst.MaxSubject) }
  if (-not $s) { $s = '?' }
  return $s
}
