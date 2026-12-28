#Requires -Version 5.1
<#
    caj-si-updater -- THE SECRET HAND-OVER (both editions) (owner 2026-10-10: "this is a security concern, can we
    commit this to the engine and then the engine commits it, so the gui keeps read only if possible"). Loaded by
    Start-SIUpdater.ps1 when present.

    The web app NEVER writes a secret and holds no Key Vault right. It encrypts a pasted secret in memory -- a random
    AES-256-GCM data key encrypts the secret, RSA-OAEP-256 with the PUBLIC half of this updater's hand-over key wraps the
    data key -- and leaves only that ciphertext in cfg.PendingSecret (pro-management/src/SI.Management.Web/Settings/
    SecretHandover.cs). This file is the other half, run on EVERY updater run and alone in the short "apply settings" run
    the web app starts (SI_UPDATER_MODE = apply-settings):

      1. THE KEY PAIR: an RSA 3072 KEY in the install's Key Vault (SI_UPDATER_KEY_VAULT), 'SI-Settings-Handover' --
         a Key Vault key is never exportable, so the private half never leaves the vault; its PUBLIC half and version are
         published in cfg.SecretHandoverKey for the web app. Read on every run (keys/get). EXPIRY (3.1.121): every version
         made here expires two years after it was made, and a new version is made once a year (a version without a date gets
         a dated successor on the first run), so a valid one is always there. A new version that cannot be made leaves the
         present one in use. An EXPIRED version still decrypts (Microsoft Learn, "About keys", Date-time controlled
         operations: decrypt and unwrap work outside the nbf / exp window), so a waiting row is never lost to a date. An
         older version without a date gets one once no waiting row was encrypted with it.
      2. APPLY: every cfg.PendingSecret row -- the data key unwrapped INSIDE the vault (keys/decrypt), the secret decrypted
         here (AES-GCM, bound to the setting, the secret name and the key version), written to Key Vault (secrets PUT, the
         same right the licence step uses), the setting pointed at the secret's NAME (cfg.Setting KeyVaultSecretName), the
         row deleted and "stored" logged in cfg.ChangeLog -- in ONE transaction. A row that cannot be stored keeps a reason in
         plain words (no commands, no resource ids, no codes) until it is stored or replaced; a row waiting for days, or for
         a key version that no longer exists, is REPORTED (the run's failure report) -- never silently dropped.
      3. CONVERGE (existing installs): the web app's identity no longer needs "Key Vault Secrets Officer". The one grant
         SecurityInsight itself told a customer to make (the Get Started refusal before this release: that role, assigned
         to the web app's identity, at EXACTLY the vault's scope) is removed. Nothing else is touched: not an inherited
         assignment, not another scope, not another role, not another identity.

    Every Azure call goes through the run's ONE REST seam (-Rest, setup/_shared/SI-UpdateRest.ps1): pure REST, Key Vault
    api-version 7.4, no az CLI, no PowerShell module. The updater's identity needs "Key Vault Crypto Officer" on the vault
    for 1 and 2 (setup\Install-SIUpdaterJob.ps1 -GrantSpnRoles gives it) and "Key Vault Secrets Officer" (it has it).
    Nothing here throws into the run: each step returns what it did, in words.
#>

# a settings write is run again as a whole when the settings' history refuses it (in the updater's image the engine files are under /si)
foreach ($siRetryLib in [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-SqlRetry.ps1'), '/si/engine/_shared/SI-SqlRetry.ps1') {
    if (-not (Get-Command -Name Invoke-SISqlWriteUnit -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $siRetryLib)) { . $siRetryLib }
}
$script:SIHandoverKeyName = 'SI-Settings-Handover'
$script:SIKvApi = '7.4'
$script:SIHandoverOverdueDays = 3
# the key's dates: a version lives two years, its successor is made one year before it ends, a warning comes from 90 days before
$script:SIHandoverKeyLifeDays = 730
$script:SIHandoverKeyRenewDays = 365
$script:SIHandoverKeyWarnDays = 90
$script:SIHandoverOldKeyMinDays = 30     # an older version's date is never nearer than this
$script:SIHandoverKeyWarnCode = 'si-upd-0833'

function ConvertTo-SIHandoverUnix {
    <# PURE. A UTC time as whole seconds since 1970 (Key Vault's date form). #>
    param([Parameter(Mandatory)][datetime]$Time)
    [long][Math]::Floor(($Time.ToUniversalTime() - [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).TotalSeconds)
}

function ConvertFrom-SIHandoverUnix {
    <# PURE. Key Vault's seconds since 1970 -> a UTC time; $null when there is none. #>
    param([AllowNull()]$Seconds)
    $n = [long]0
    if ($null -eq $Seconds -or -not [long]::TryParse("$Seconds", [ref]$n) -or $n -le 0) { return $null }
    try { [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddSeconds($n) } catch { $null }
}

function Test-SIHandoverKeyRenewalDue {
    <#
        PURE. Must a new version of the hand-over key be made now? Yes when the present one has no expiry date, or when that
        date is a year away or less (= the version is a year old). Never when the present version was made within the last day:
        a second run the same day, or a vault whose clock is a little ahead, makes no second version.
    #>
    param([AllowNull()]$Attributes, [Parameter(Mandatory)][datetime]$Now)
    $exp = ConvertFrom-SIHandoverUnix $(if ($Attributes) { $Attributes.exp } else { $null })
    $made = ConvertFrom-SIHandoverUnix $(if ($Attributes) { $Attributes.created } else { $null })
    if ($made -and ($Now - $made).TotalDays -lt 1 -and -not ($exp -and $exp -le $Now)) { return $false }
    if (-not $exp) { return $true }
    ($exp - $Now).TotalDays -le $script:SIHandoverKeyRenewDays
}

function ConvertTo-SIB64Url {
    <# PURE. base64url (no padding). #>
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-SIB64Url {
    <# PURE. base64url -> bytes. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $t = $Text.Replace('-', '+').Replace('_', '/')
    switch ($t.Length % 4) { 2 { $t += '==' } 3 { $t += '=' } }
    , [Convert]::FromBase64String($t)
}

function Get-SIHandoverAad {
    <# PURE. The AES-GCM additional data: binds a ciphertext to its setting, secret name and key version (the web app's SecretEnvelope.Aad). #>
    param([string]$SettingName, [string]$SecretName, [string]$KeyVersion)
    , [Text.Encoding]::UTF8.GetBytes(('si-secret-handover|{0}|{1}|{2}' -f $SettingName, $SecretName, $KeyVersion))
}

function Unprotect-SIHandoverPayload {
    <# AES-256-GCM decrypt of one pending secret with the unwrapped data key. Throws when the tag does not match. #>
    param([Parameter(Mandatory)][byte[]]$DataKey, [Parameter(Mandatory)][byte[]]$Nonce, [Parameter(Mandatory)][byte[]]$Tag,
          [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Ciphertext, [Parameter(Mandatory)][byte[]]$Aad)
    $aes = $null
    # .NET 8 (PowerShell 7.4+) takes the tag size; .NET 6 / 7 only the key
    try { $aes = [System.Security.Cryptography.AesGcm]::new($DataKey, 16) } catch { $aes = [System.Security.Cryptography.AesGcm]::new($DataKey) }
    $plain = New-Object byte[] $Ciphertext.Length
    try { $aes.Decrypt($Nonce, $Ciphertext, $Tag, $plain, $Aad) } finally { $aes.Dispose() }
    $text = [Text.Encoding]::UTF8.GetString($plain)
    [Array]::Clear($plain, 0, $plain.Length)
    $text
}

function Invoke-SIHandoverKv {
    <# One Key Vault data-plane call through the seam. Never throws: @{ Status; Json (parsed body or $null) }. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body)
    $b = if ($null -ne $Body -and -not ($Body -is [string])) { ConvertTo-Json -InputObject $Body -Depth 10 -Compress } else { $Body }
    $r = $null
    try { $r = & $Rest $Method $Uri $b 'https://vault.azure.net/' @{ 'Content-Type' = 'application/json' } } catch { $r = $null }
    $code = 0; try { $code = [int]$r.Status } catch { }
    $j = $null
    if ($r -and "$($r.Body)".Trim()) { try { $j = "$($r.Body)" | ConvertFrom-Json } catch { $j = $null } }
    [pscustomobject]@{ Status = $code; Json = $j }
}

function Get-SIHandoverPlainReason {
    <# PURE. A Key Vault answer in words a customer can act on -- no command, no resource id, no status code. #>
    param([int]$Status, [ValidateSet('key', 'decrypt', 'secret', 'grant')][string]$What)
    if ($Status -eq 401 -or $Status -eq 403) {
        switch ($What) {
            'key'     { return 'the updater may not create or read its hand-over key in your Key Vault yet. Run the updater setup again with its role grants -- it adds that right.' }
            'decrypt' { return 'the updater may not use its hand-over key in your Key Vault. Run the updater setup again with its role grants -- it adds that right.' }
            'secret'  { return 'the updater may not write secrets in your Key Vault. Run the updater setup again with its role grants.' }
            'grant'   { return 'the updater may not remove role assignments. The web app no longer needs to write secrets in your Key Vault: run the updater setup again with its role grants, and it removes that right.' }
        }
    }
    if ($Status -eq 404) {
        switch ($What) {
            'decrypt' { return 'the key it was encrypted with no longer exists in your Key Vault. Paste the key again.' }
            default   { return 'your Key Vault could not be found from the updater. Check the Key Vault on the Settings page.' }
        }
    }
    if ($Status -eq 0) { return 'your Key Vault could not be reached from the updater. It tries again on its next run.' }
    'your Key Vault did not accept the request. The updater tries again on its next run.'
}

function Publish-SIHandoverKey {
    <# The public half in cfg.SecretHandoverKey (current version marked, older ones kept but not current). #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$KeyVersion, [Parameter(Mandatory)][string]$KeyName, [Parameter(Mandatory)][string]$PublicJwk)
    $sql = @'
IF OBJECT_ID(N'cfg.SecretHandoverKey') IS NULL BEGIN SELECT N'Missing' AS Outcome; RETURN; END;
SET XACT_ABORT ON;
BEGIN TRAN;
IF EXISTS (SELECT 1 FROM cfg.SecretHandoverKey WITH (UPDLOCK, HOLDLOCK) WHERE KeyVersion = @KeyVersion AND IsCurrent = 1 AND PublicJwk = @Jwk)
    AND NOT EXISTS (SELECT 1 FROM cfg.SecretHandoverKey WHERE KeyVersion <> @KeyVersion AND IsCurrent = 1)
BEGIN COMMIT; SELECT N'Current' AS Outcome; RETURN; END;
UPDATE cfg.SecretHandoverKey SET IsCurrent = 0 WHERE KeyVersion <> @KeyVersion AND IsCurrent = 1;
IF EXISTS (SELECT 1 FROM cfg.SecretHandoverKey WHERE KeyVersion = @KeyVersion)
    UPDATE cfg.SecretHandoverKey SET PublicJwk = @Jwk, KeyName = @KeyName, IsCurrent = 1, PublishedAt = SYSUTCDATETIME(), PublishedBy = @By WHERE KeyVersion = @KeyVersion;
ELSE
    INSERT cfg.SecretHandoverKey (KeyVersion, KeyName, PublicJwk, IsCurrent, PublishedBy) VALUES (@KeyVersion, @KeyName, @Jwk, 1, @By);
COMMIT;
SELECT N'Published' AS Outcome;
'@
    $rows = @(& $Store.Invoke $sql ([ordered]@{ KeyVersion = $KeyVersion; KeyName = $KeyName; Jwk = $PublicJwk; By = 'caj-si-updater' }) 'reader' | ForEach-Object { $_ })
    if (-not $rows.Count) { return 'Published' }
    $r = $rows[0]; if ($r -is [System.Collections.IDictionary]) { [string]$r['Outcome'] } else { [string]$r.Outcome }
}

function Get-SIHandoverPublishedExpiry {
    <# The expiry date of the key version the web app uses now, from what was published (cfg.SecretHandoverKey) -- for a run
       that cannot read the vault. $null = no date there, or not readable. #>
    param($Store)
    if (-not $Store) { return $null }
    try {
        $rows = @(& $Store.Invoke "IF OBJECT_ID(N'cfg.SecretHandoverKey') IS NOT NULL SELECT TOP (1) PublicJwk FROM cfg.SecretHandoverKey WHERE IsCurrent = 1 ORDER BY PublishedAt DESC" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
        if (-not $rows.Count) { return $null }
        ConvertFrom-SIHandoverUnix (([string](Get-SIRowValue $rows[0] 'PublicJwk')) | ConvertFrom-Json).exp
    } catch { $null }
}

function Initialize-SIUpdaterHandoverKey {
    <#
        Step 1: the hand-over key in -VaultName and its public half, with its expiry date, published for the web app. A new
        version (RSA 3072, never exportable, expires two years from now) is made when the key is missing and when it is due
        (Test-SIHandoverKeyRenewalDue). A new version that cannot be made leaves the present one published and in use; with
        no version still valid the web app refuses to take a secret, and Ok is $false. Returns
        @{ Ok; KeyVersion; Created; Reason; NeedsSetup (the updater lacks its Key Vault right: a customer action, not a
        failure -- ring 1 2026-10-10); ExpiresUtc ($null = no date); RenewalFailed (why no new version could be made, or '') }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$VaultName, $Store, [datetime]$Now = [datetime]::UtcNow)
    $base = 'https://{0}.vault.azure.net/keys/{1}' -f $VaultName, $script:SIHandoverKeyName
    $exp = $null; $renewWhy = ''
    $out = { param($ok, $ver, $created, $why, $setup = $false) [pscustomobject]@{ Ok = $ok; KeyVersion = $ver; Created = $created; Reason = $why; NeedsSetup = [bool]$setup; ExpiresUtc = $exp; RenewalFailed = $renewWhy } }
    $good = { param($a) $a.Status -ge 200 -and $a.Status -lt 300 -and $a.Json -and $a.Json.key }
    $created = $false; $renewStatus = 0
    $g = Invoke-SIHandoverKv -Rest $Rest -Uri ('{0}?api-version={1}' -f $base, $script:SIKvApi)
    $have = & $good $g
    if ($g.Status -eq 404 -or ($have -and (Test-SIHandoverKeyRenewalDue -Attributes $g.Json.attributes -Now $Now))) {
        $body = [ordered]@{ kty = 'RSA'; key_size = 3072; key_ops = @('decrypt', 'encrypt')
            attributes = [ordered]@{ enabled = $true; exportable = $false; exp = (ConvertTo-SIHandoverUnix $Now.AddDays($script:SIHandoverKeyLifeDays)) }
            tags = [ordered]@{ purpose = 'SecurityInsight secret hand-over: the web app encrypts, the updater decrypts in the vault' } }
        $n = Invoke-SIHandoverKv -Rest $Rest -Method POST -Uri ('{0}/create?api-version={1}' -f $base, $script:SIKvApi) -Body $body
        if (-not $have -or (& $good $n)) { $g = $n; $created = [bool](& $good $n) }
        else { $renewStatus = $n.Status; $renewWhy = 'a new version of the hand-over key could not be made: ' + (Get-SIHandoverPlainReason -Status $n.Status -What key) }
    }
    if (-not (& $good $g)) {
        $exp = Get-SIHandoverPublishedExpiry -Store $Store
        return (& $out $false '' $created ('The secure hand-over is not ready: ' + (Get-SIHandoverPlainReason -Status $g.Status -What key)) ($g.Status -in @(401, 403)))
    }
    $k = $g.Json.key
    $exp = ConvertFrom-SIHandoverUnix $(if ($g.Json.attributes) { $g.Json.attributes.exp } else { $null })
    $ver = ([string]$k.kid).TrimEnd('/').Split('/')[-1]
    if (-not $ver -or -not $k.n -or -not $k.e) { return (& $out $false '' $created 'The secure hand-over is not ready: the hand-over key in your Key Vault is not an RSA key. It is made again on the next run.') }
    if ($Store) {
        # the date travels WITH the public half (one text, one write): no other column, and an older web app does not read it
        $pub = [ordered]@{ kty = 'RSA'; n = [string]$k.n; e = [string]$k.e }
        if ($exp) { $pub.exp = ConvertTo-SIHandoverUnix $exp }
        $jwk = ConvertTo-Json -InputObject $pub -Compress
        try { $null = Publish-SIHandoverKey -Store $Store -KeyVersion $ver -KeyName $script:SIHandoverKeyName -PublicJwk $jwk }
        catch { return (& $out $false $ver $created ('The secure hand-over key could not be published in the Pro database: ' + $_.Exception.Message)) }
    }
    if ($exp -and $exp -le $Now) {
        return (& $out $false $ver $created ('The secure hand-over takes no new secret: its key expired on {0:yyyy-MM-dd} and {1}' -f $exp, $(if ($renewWhy) { $renewWhy } else { 'the vault gave no new version with a later date.' })) ($renewStatus -in @(401, 403)))
    }
    & $out $true $ver $created ('secure hand-over key {0} (version {1}{2})' -f $(if ($created) { 'created' } else { 'present' }), $ver, $(if ($exp) { ', expires {0:yyyy-MM-dd}' -f $exp } else { ', without an expiry date' }))
}

function Get-SIHandoverKeyWarning {
    <# PURE. The text of the expiry warning (si-upd-0833) from 90 days before the hand-over key's date, '' before that or
       without a date. #>
    param([AllowNull()]$Key, [Parameter(Mandatory)][datetime]$Now)
    if (-not $Key -or -not $Key.PSObject.Properties['ExpiresUtc'] -or -not $Key.ExpiresUtc) { return '' }
    $left = ([datetime]$Key.ExpiresUtc - $Now).TotalDays
    if ($left -gt $script:SIHandoverKeyWarnDays) { return '' }
    $why = if ("$($Key.RenewalFailed)".Trim()) { [string]$Key.RenewalFailed } elseif (-not $Key.Ok) { [string]$Key.Reason } else { 'no new version has been made yet.' }
    if ($left -le 0) { return ('the key that protects secrets pasted in the web app expired on {0:yyyy-MM-dd}: the web app takes no new secret until it is renewed. Secrets that wait are still stored. {1}' -f $Key.ExpiresUtc, $why) }
    'the key that protects secrets pasted in the web app expires on {0:yyyy-MM-dd} and is not renewed yet; until then everything works. {1}' -f $Key.ExpiresUtc, $why
}

function Set-SIHandoverOldKeyExpiry {
    <#
        The older versions of the hand-over key WITHOUT an expiry date get one: two years after they were made, never nearer
        than 30 days from now (so never in the past). Not the version in use (-CurrentVersion), and not one that a waiting row
        (cfg.PendingSecret) was encrypted with. Waiting rows or versions that cannot be read = nothing is changed. The date of a
        version that has one is never changed. Same right as making the key. Never throws; returns the lines to log.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$VaultName, [Parameter(Mandatory)]$Store,
          [Parameter(Mandatory)][string]$CurrentVersion, [datetime]$Now = [datetime]::UtcNow)
    try {
        $open = New-Object System.Collections.Generic.List[object]
        $root = 'https://{0}.vault.azure.net/' -f $VaultName
        $next = '{0}keys/{1}/versions?api-version={2}' -f $root, $script:SIHandoverKeyName, $script:SIKvApi
        for ($page = 0; $next -and $page -lt 20; $page++) {
            $l = Invoke-SIHandoverKv -Rest $Rest -Uri $next
            if ($l.Status -lt 200 -or $l.Status -ge 300 -or -not $l.Json) { return 'the older versions of the hand-over key could not be read -- the next run looks again' }
            foreach ($i in @($l.Json.value | Where-Object { $_ })) {
                $v = ([string]$i.kid).TrimEnd('/').Split('/')[-1]
                if ($v -match '^[0-9A-Za-z]{1,64}$' -and $v -cne $CurrentVersion -and -not (ConvertFrom-SIHandoverUnix $i.attributes.exp)) { $open.Add([pscustomobject]@{ Version = $v; Created = (ConvertFrom-SIHandoverUnix $i.attributes.created) }) }
            }
            $next = [string]$l.Json.nextLink
            if ($next -and -not $next.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $next = '' }   # only ever this vault
        }
        if (-not $open.Count) { return }
        $waiting = @(Get-SIPendingSecretRows -Store $Store | ForEach-Object { [string](Get-SIRowValue $_ 'KeyVersion') })
        foreach ($o in $open) {
            if ($waiting -ccontains $o.Version) { 'version {0} of the hand-over key has no expiry date yet: a waiting secret was encrypted with it' -f $o.Version; continue }
            $date = $Now.AddDays($script:SIHandoverOldKeyMinDays)
            if ($o.Created -and $o.Created.AddDays($script:SIHandoverKeyLifeDays) -gt $date) { $date = $o.Created.AddDays($script:SIHandoverKeyLifeDays) }
            $p = Invoke-SIHandoverKv -Rest $Rest -Method PATCH -Uri ('{0}keys/{1}/{2}?api-version={3}' -f $root, $script:SIHandoverKeyName, $o.Version, $script:SIKvApi) -Body ([ordered]@{ attributes = [ordered]@{ exp = (ConvertTo-SIHandoverUnix $date) } })
            if ($p.Status -ge 200 -and $p.Status -lt 300) { 'the older version {0} of the hand-over key now expires on {1:yyyy-MM-dd}' -f $o.Version, $date }
            else { 'WARNING: the older version {0} of the hand-over key got no expiry date: {1}' -f $o.Version, (Get-SIHandoverPlainReason -Status $p.Status -What key) }
        }
    } catch { 'the older versions of the hand-over key were not dated ({0}) -- the next run looks again' -f (("$($_.Exception.Message)") -split "`n")[0] }
}

function Get-SIPendingSecretRows {
    <# Every cfg.PendingSecret row (empty when the table does not exist yet). #>
    param([Parameter(Mandatory)]$Store)
    $sql = "IF OBJECT_ID(N'cfg.PendingSecret') IS NOT NULL SELECT PendingId, SettingName, SecretName, KeyVersion, WrappedKey, Nonce, Tag, Ciphertext, CreatedBy, CreatedAt, Attempts, FailureText FROM cfg.PendingSecret ORDER BY PendingId"
    @(& $Store.Invoke $sql @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
}

function Get-SIRowValue { param($Row, [string]$Name) if ($Row -is [System.Collections.IDictionary]) { $Row[$Name] } else { $Row.$Name } }

function Set-SIPendingSecretFailure {
    <# A row that could not be stored keeps the reason (plain words, at most 400 characters) and counts the attempt. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][long]$PendingId, [Parameter(Mandatory)][string]$Reason)
    $why = $Reason.Trim(); if ($why.Length -gt 400) { $why = $why.Substring(0, 397) + '...' }
    $null = & $Store.Invoke 'UPDATE cfg.PendingSecret SET Attempts = Attempts + 1, LastAttemptAt = SYSUTCDATETIME(), FailureText = @Why WHERE PendingId = @Id' ([ordered]@{ Id = $PendingId; Why = $why }) 'nonquery'
}

# #822 THE ALLOW-LIST, the SAME rules as the web app's SecretAllowList.cs (pro-management/src/SI.Management.Web/Settings) --
# a test (SIv3-SecretAllowList.Tests.ps1) keeps the two equal. The updater checks it again BEFORE it decrypts or writes, so
# a row that did not come from the web app's handler (a hand-made INSERT) can still never set an Invardia-issued secret.
$script:SIHandoverAllowedSettings = [ordered]@{ 'OpenAI_apiKey' = 'SI-OpenAI-Key'; 'SMTPPassword' = 'SI-Smtp-Password'; 'SI_Shodan_ApiKey' = 'SI-Shodan-ApiKey'; 'SHODAN_ApiKey' = 'SI-Shodan-ApiKey' }
$script:SIHandoverConnectorRefs = @('instance', 'user', 'password', 'apikey', 'token', 'clientId', 'clientSecret')
$script:SIHandoverConnectorPrefixes = @('SI-ServiceNow-', 'SI-Connector-')
$script:SIHandoverInvardiaIssued = @('SI-Invardia-InstallKey', 'SI-InstallId', 'SI-License', 'SI-Update-State', 'SI-Settings-Handover',
    'SI-LicenceRequest-State', 'SI-LicenceRequest-Notice', 'SI-LicenceRequest-PullToken')
$script:SIHandoverConnectorTargetPrefix = 'connector:'

function Test-SIHandoverAllowed {
    <# PURE. '' = this hand-over (setting or connector:name/ref, secret name) may be written; else why not, in plain words. #>
    param([AllowEmptyString()][string]$Target, [AllowEmptyString()][string]$SecretName)
    if ($SecretName -cnotmatch '^[0-9A-Za-z-]{1,127}$') { return 'not a Key Vault secret name' }
    foreach ($n in $script:SIHandoverInvardiaIssued) { if ($SecretName -ieq $n) { return 'this secret is issued by Invardia or kept by the product itself -- it is never set from the web app' } }
    if ($SecretName -ilike 'SI-Invardia-*' -or $SecretName -ilike 'SI-LicenceRequest-*') { return 'this secret is issued by Invardia or kept by the product itself -- it is never set from the web app' }
    if ($Target.StartsWith($script:SIHandoverConnectorTargetPrefix, [StringComparison]::Ordinal)) {
        $rest = $Target.Substring($script:SIHandoverConnectorTargetPrefix.Length)
        $slash = $rest.LastIndexOf('/')
        if ($slash -le 0) { return 'not a connector secret' }
        $name = $rest.Substring(0, $slash); $ref = $rest.Substring($slash + 1)
        if ($name -cnotmatch '^[A-Za-z0-9 _.-]{1,100}$') { return 'not a connector name' }
        if (-not ($script:SIHandoverConnectorRefs | Where-Object { $_ -ieq $ref })) { return ("'{0}' is not a connector secret that can be set from the web app" -f $ref) }
        if (-not ($script:SIHandoverConnectorPrefixes | Where-Object { $SecretName.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) })) { return 'a connector secret must be named SI-ServiceNow-... or SI-Connector-...' }
        return ''
    }
    if (-not $script:SIHandoverAllowedSettings.Contains($Target)) { return ("'{0}' is not a secret that can be set from the web app" -f $Target) }
    if ([string]$script:SIHandoverAllowedSettings[$Target] -cne $SecretName) { return ("'{0}' is stored as {1}" -f $Target, $script:SIHandoverAllowedSettings[$Target]) }
    ''
}

function Complete-SIPendingSecret {
    <#
        The secret is in Key Vault: in ONE transaction the setting names the secret (cfg.Setting KeyVaultSecretName, scope
        'solution'), the change is logged "stored" (never the value) and the pending row is deleted.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][long]$PendingId, [Parameter(Mandatory)][string]$SettingName,
          [Parameter(Mandatory)][string]$SecretName, [Parameter(Mandatory)][string]$By)
    # #822: a CONNECTOR secret (connector:name/ref) -- the connector row already names the secret, so no setting is pointed
    # at it; both kinds leave the 'secret-stored' line the page reads ("set at ... by ...", never the value)
    $sql = (Get-SICompletePendingSecretSql -Connector:($SettingName.StartsWith($script:SIHandoverConnectorTargetPrefix, [StringComparison]::Ordinal)))
    $null = Invoke-SISqlWriteUnit -Invoke $Store.Invoke -Mode nonquery -Sql $sql -Params ([ordered]@{ Id = $PendingId; Name = $SettingName; Kv = $SecretName; By = $By })
}

function Get-SICompletePendingSecretSql {
    <# PURE. The one transaction that completes a stored secret: a setting is pointed at its name (not a connector secret);
       the 'secret-stored' line is written; the pending row deleted. #>
    param([switch]$Connector)
    # DATA-SI3-B004: the setting is written ONLY through cfg.SettingSet, the one writer of cfg.Setting (its change-log row in the
    # same transaction; nothing written when it already names this secret)
    $setting = if ($Connector) { '' } else { @'
EXEC cfg.SettingSet @Name = @Name, @Scope = N'solution', @Action = N'Set', @KvName = @Kv, @ChangedBy = @By,
     @Reason = N'stored in Key Vault by the updater (handed over in the web app; the value is never recorded)';
'@ }
    @"
SET XACT_ABORT ON;
BEGIN TRAN;
EXEC sys.sp_set_session_context @key = N'si.audit.actor', @value = @By;
EXEC sys.sp_set_session_context @key = N'si.cfg.source', @value = N'gui';
EXEC sys.sp_set_session_context @key = N'si.cfg.reason', @value = N'secret handed over in the web app, stored in Key Vault by the updater';
$setting
INSERT cfg.ChangeLog (Name, Scope, Action, OldValue, NewValue, ChangedBy, Reason)
VALUES (@Name, N'secret-stored', N'Set', NULL, N'keyvault:' + @Kv, @By, N'secret set in the web app, stored in Key Vault by the updater (the value is never recorded)');
DELETE FROM cfg.PendingSecret WHERE PendingId = @Id;
COMMIT;
"@
}

function Invoke-SIUpdaterPendingSecrets {
    <#
        Step 2: every pending secret -> Key Vault (-SecretVault), the data key unwrapped in -KeyVault. Returns
        @{ Stored; Failed; Overdue (texts to REPORT); Lines }. -Now: tests.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$KeyVault,
          [Parameter(Mandatory)][string]$SecretVault, [datetime]$Now = [datetime]::UtcNow)
    $stored = 0; $failed = 0
    $overdue = New-Object System.Collections.Generic.List[string]
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($row in @(Get-SIPendingSecretRows -Store $Store)) {
        $id = [long](Get-SIRowValue $row 'PendingId'); $setting = [string](Get-SIRowValue $row 'SettingName'); $secret = [string](Get-SIRowValue $row 'SecretName')
        $ver = [string](Get-SIRowValue $row 'KeyVersion'); $by = [string](Get-SIRowValue $row 'CreatedBy')
        $created = Get-SIRowValue $row 'CreatedAt'
        $why = ''
        $refused = Test-SIHandoverAllowed -Target $setting -SecretName $secret
        if ($refused) {
            # #822: never decrypted, never written -- the reason stays on the row for the page
            $why = ('it is not a secret the web app may set ({0}). Nothing was written.' -f $refused)
        } elseif ($secret -notmatch '^[0-9A-Za-z-]{1,127}$' -or $ver -notmatch '^[0-9A-Za-z]{1,64}$') {
            $why = 'it was handed over with a name the updater cannot use. Paste the key again.'
        } else {
            $dec = Invoke-SIHandoverKv -Rest $Rest -Method POST -Uri ('https://{0}.vault.azure.net/keys/{1}/{2}/decrypt?api-version={3}' -f $KeyVault, $script:SIHandoverKeyName, $ver, $script:SIKvApi) `
                       -Body ([ordered]@{ alg = 'RSA-OAEP-256'; value = [string](Get-SIRowValue $row 'WrappedKey') })
            if ($dec.Status -lt 200 -or $dec.Status -ge 300 -or -not $dec.Json -or -not $dec.Json.value) {
                $why = Get-SIHandoverPlainReason -Status $dec.Status -What decrypt
                if ($dec.Status -eq 404) { $overdue.Add(('a waiting secret for {0} was encrypted with a hand-over key version that no longer exists' -f $setting)) }
            } else {
                $dataKey = $null; $plain = $null
                try {
                    $dataKey = ConvertFrom-SIB64Url ([string]$dec.Json.value)
                    $plain = Unprotect-SIHandoverPayload -DataKey $dataKey -Nonce (ConvertFrom-SIB64Url ([string](Get-SIRowValue $row 'Nonce'))) -Tag (ConvertFrom-SIB64Url ([string](Get-SIRowValue $row 'Tag'))) `
                                 -Ciphertext (ConvertFrom-SIB64Url ([string](Get-SIRowValue $row 'Ciphertext'))) -Aad (Get-SIHandoverAad -SettingName $setting -SecretName $secret -KeyVersion $ver)
                } catch { $plain = $null }
                finally { if ($dataKey) { [Array]::Clear($dataKey, 0, $dataKey.Length) } }
                if ($null -eq $plain) {
                    $why = 'it could not be decrypted (it was changed after it was handed over). Paste the key again.'
                } else {
                    $new = [ordered]@{ value = $plain; contentType = ('SecurityInsight: {0}' -f $setting) }
                    # no end date: only the customer knows when this value ends (framework SECRET-EXPIRY-1)
                    $put = Invoke-SIHandoverKv -Rest $Rest -Method PUT -Uri ('https://{0}.vault.azure.net/secrets/{1}?api-version={2}' -f $SecretVault, $secret, $script:SIKvApi) -Body $new
                    $plain = $null; $new = $null
                    if ($put.Status -lt 200 -or $put.Status -ge 300) { $why = Get-SIHandoverPlainReason -Status $put.Status -What secret }
                    else {
                        try {
                            Complete-SIPendingSecret -Store $Store -PendingId $id -SettingName $setting -SecretName $secret -By $(if ($by) { $by } else { 'caj-si-updater' })
                            $stored++
                            $lines.Add($(if ($setting.StartsWith($script:SIHandoverConnectorTargetPrefix, [StringComparison]::Ordinal)) { 'secret for {0} stored in Key Vault as {1}; the connector names it' -f $setting, $secret } else { 'secret for {0} stored in Key Vault as {1}; the setting names it' -f $setting, $secret }))
                        } catch { $why = 'it is in your Key Vault, but the setting could not be pointed at it. The updater tries again on its next run.' }
                    }
                }
            }
        }
        if ($why) {
            $failed++
            try { Set-SIPendingSecretFailure -Store $Store -PendingId $id -Reason $why } catch { $lines.Add(('WARNING: the reason could not be recorded on the waiting secret for {0}: {1}' -f $setting, $_.Exception.Message)) }
            $lines.Add(('secret for {0} NOT stored: {1}' -f $setting, $why))
            # a secret that has waited for days is REPORTED, never silently dropped (the row stays, with its reason)
            if ($created -is [datetime] -and ($Now - $created).TotalDays -gt $script:SIHandoverOverdueDays) {
                $overdue.Add(('a secret for {0} has been waiting to be stored since {1:yyyy-MM-dd}' -f $setting, $created))
            }
        }
    }
    [pscustomobject]@{ Stored = $stored; Failed = $failed; Overdue = $overdue.ToArray(); Lines = $lines.ToArray() }
}

function Select-SIWebSecretGrant {
    <#
        PURE. Of -Assignments (ARM role assignments as listed at the vault), ONLY the grant SecurityInsight told customers to
        make for the web app: role "Key Vault Secrets Officer", principal -PrincipalId (the web app's identity), scope EXACTLY
        -VaultId. An inherited assignment (resource group, subscription), another role or another identity never matches.
    #>
    param([AllowEmptyCollection()][object[]]$Assignments, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$VaultId)
    $vid = $VaultId.TrimEnd('/')
    # The role id lives here, not in a $script: variable: setup\Install-SIUpdaterJob.ps1 calls this function from ITS script,
    # where $script: is the installer's scope -- a function loaded earlier would see no role id there and match nothing.
    $officer = 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7'   # Key Vault Secrets Officer (built-in, the same id in every tenant)
    @(@($Assignments) | Where-Object {
        $_ -and $_.properties -and
        ((([string]$_.properties.roleDefinitionId).TrimEnd('/') -split '/')[-1]) -ieq $officer -and
        ([string]$_.properties.principalId) -ieq $PrincipalId -and
        (([string]$_.properties.scope).TrimEnd('/')) -ieq $vid
    })
}

function Get-SIUpdaterWebPrincipalIds {
    <# The principal (object) ids of the web app's identities: its user-assigned identities and its system identity. #>
    param([Parameter(Mandatory)][string]$WebApp, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SubscriptionId)
    $a = $null
    try { $a = Get-SIUpdaterContainerApp -App $WebApp -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } catch { $a = $null }
    if (-not $a -or -not $a.identity) { return @() }
    $ids = New-Object System.Collections.Generic.List[string]
    if ($a.identity.PSObject.Properties['principalId'] -and $a.identity.principalId) { $ids.Add([string]$a.identity.principalId) }
    if ($a.identity.PSObject.Properties['userAssignedIdentities'] -and $a.identity.userAssignedIdentities) {
        foreach ($p in @($a.identity.userAssignedIdentities.PSObject.Properties)) { if ($p.Value -and $p.Value.principalId) { $ids.Add([string]$p.Value.principalId) } }
    }
    @($ids | Select-Object -Unique)
}

function Get-SIUpdaterVaultId {
    <# The vault's ARM id: in -ResourceGroup, else among the subscription's vaults. '' when it cannot be found. #>
    param([Parameter(Mandatory)][string]$VaultName, [Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup)
    $v = $null
    if ($ResourceGroup) { try { $v = Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.KeyVault/vaults/' + $VaultName)) -ApiVersion '2023-07-01' -AllowNotFound } catch { $v = $null } }
    if (-not $v) { try { $v = @(Invoke-SIUpdaterArm -Path ('/subscriptions/{0}/providers/Microsoft.KeyVault/vaults' -f $SubscriptionId) -ApiVersion '2023-07-01' -List | Where-Object { $_ -and ([string]$_.name) -ieq $VaultName }) | Select-Object -First 1 } catch { $v = $null } }
    if ($v) { [string]$v.id } else { '' }
}

function Remove-SIUpdaterWebSecretGrant {
    <#
        Step 3 (CONVERGE-DEFAULTS): the web app's "Key Vault Secrets Officer" at exactly the vault (Select-SIWebSecretGrant)
        is removed. Returns @{ Removed; Reason }. Never throws; a refusal is said in plain words (and reported).
    #>
    param([Parameter(Mandatory)][string]$VaultId, [AllowEmptyCollection()][string[]]$PrincipalIds, [AllowEmptyString()][string]$ResourceGroupId = '')
    $removed = 0
    foreach ($principal in @($PrincipalIds | Where-Object { $_ })) {
        $list = @()
        try { $list = @(Invoke-SIUpdaterArm -Path ($VaultId.TrimEnd('/') + '/providers/Microsoft.Authorization/roleAssignments?$filter=' + [uri]::EscapeDataString(("principalId eq '{0}'" -f $principal))) -ApiVersion '2022-04-01' -List) }
        catch { return [pscustomobject]@{ Removed = $removed; Reason = 'The web app''s old Key Vault right could not be checked from the updater. It checks again on its next run.' } }
        foreach ($a in @(Select-SIWebSecretGrant -Assignments $list -PrincipalId $principal -VaultId $VaultId)) {
            try { $null = Invoke-SIUpdaterArm -Method DELETE -Path ([string]$a.id) -ApiVersion '2022-04-01' -AllowNotFound; $removed++ }
            catch {
                $em = "$($_.Exception.Message)"
                $st = if ($em -match 'HTTP (\d{3})') { [int]$Matches[1] } else { 0 }
                # framework UPDATER-LEAST-PRIV-1: a refused delete (the updater's role-assignment right allows no delete) -- ONE
                # warning line naming the assignment; the caller logs it. The report below is unchanged.
                $warn = ''
                if ($st -in 401, 403 -or $em -match '(?i)\b(401|403)\b|AuthorizationFailed|Forbidden') {
                    $sc = ''; try { $sc = "$($a.properties.scope)".Trim() } catch { $sc = '' }; if (-not $sc) { $sc = $VaultId }
                    # (review 3.1.113 S2) 401 = a sign-in failure; 403 outside the install's resource group = no right there at all;
                    # 403 inside = the role-assignment right allows no delete
                    $rgL = "$ResourceGroupId".Trim().TrimEnd('/').ToLowerInvariant(); $scL = $sc.TrimEnd('/').ToLowerInvariant()
                    $fmt = if ($st -eq 401 -or $em -match '(?i)\b401\b') { 'WARNING: cleanup pending -- the updater could not sign in to delete the role assignment "{0}" of {1} at {2} (401); the next update tries again.' }
                           elseif ($rgL -and $scL -ne $rgL -and -not $scL.StartsWith($rgL + '/')) { 'WARNING: cleanup pending -- the role assignment "{0}" of {1} at {2} lies outside the install''s resource group, where the updater holds no right; Invardia support removes it.' }
                           else { 'WARNING: cleanup pending -- the updater may not delete the role assignment "{0}" of {1} at {2}: its role-assignment right allows no delete. A later release moves this removal to the installer; until then it stays.' }
                    $warn = $fmt -f 'Key Vault Secrets Officer', $principal, $sc
                }
                return [pscustomobject]@{ Removed = $removed; Reason = ('The web app still holds the right to write secrets in your Key Vault: ' + (Get-SIHandoverPlainReason -Status $st -What grant)); Warning = $warn }
            }
        }
    }
    [pscustomobject]@{ Removed = $removed; Reason = $(if ($removed) { 'the web app''s right to write secrets in your Key Vault was removed (it hands secrets to the updater now)' } else { '' }); Warning = '' }
}

function Get-SIUpdaterSecretVault {
    <# The vault the secrets go to: the Settings page's Key Vault name (SI_KeyVaultName, where the engines read them), else the updater's. #>
    param($Store, [Parameter(Mandatory)][string]$UpdaterVault)
    if ($Store) {
        try {
            $rows = @(& $Store.Invoke "SELECT TOP (1) ValueJson FROM cfg.Setting WHERE Name = N'SI_KeyVaultName' AND Scope = N'solution'" @{} 'reader' | ForEach-Object { $_ })
            if ($rows.Count) {
                $v = [string](Get-SIRowValue $rows[0] 'ValueJson')
                if ($v) { try { $v = [string]($v | ConvertFrom-Json) } catch { } ; $v = $v.Trim('"').Trim() }
                if ($v -match '^[A-Za-z][A-Za-z0-9-]{2,23}$') { return $v }
            }
        } catch { }
    }
    $UpdaterVault
}

function Invoke-SIUpdaterSecretHandover {
    <#
        The three steps, in order, for one run. Never throws. Returns @{ Key; Apply; Grant; Report (texts for the run's
        failure report); KeyWarning (the key's expiry warning, si-upd-0833, or '') }. -Log { param($m) }. -WebApp: the web app's
        container app (SI_UPDATER_WEB_APP, ca-si-management).
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, $Store, [Parameter(Mandatory)][string]$KeyVault, [string]$SubscriptionId, [string]$ResourceGroup,
          [string]$WebApp = 'ca-si-management', [scriptblock]$Log = { param($m) }, [datetime]$Now = [datetime]::UtcNow)
    $report = New-Object System.Collections.Generic.List[string]
    $action = New-Object System.Collections.Generic.List[string]
    $key = $null; $apply = $null; $grant = $null; $keyWarn = ''
    try {
        if (-not $Store) { & $Log 'secret hand-over: no Pro database on this install -- nothing to hand over'; return [pscustomobject]@{ Key = $null; Apply = $null; Grant = $null; Report = @(); CustomerAction = @(); KeyWarning = '' } }
        $key = Initialize-SIUpdaterHandoverKey -Rest $Rest -VaultName $KeyVault -Store $Store -Now $Now
        & $Log ('secret hand-over: {0}' -f $key.Reason)
        $keyWarn = Get-SIHandoverKeyWarning -Key $key -Now $Now
        # long before the date a refused new version is a line in the log: the present one is used, and the next run tries again
        if ($key.RenewalFailed -and -not $keyWarn) { & $Log ('secret hand-over: WARNING {0} The present version stays in use{1}.' -f $key.RenewalFailed, $(if ($key.ExpiresUtc) { ' until {0:yyyy-MM-dd}' -f $key.ExpiresUtc } else { '' })) }
        # ring 1 2026-10-10 (Invardia fix request): the updater may not use its hand-over key yet = the install has not re-run
        # the updater setup with its role grants since the hand-over arrived. EXPECTED, the customer's action -- never an
        # update failure: reported as a customer action (kv-403) with the exact command (the run's own words stay plain).
        if (-not $key.Ok -and $key.NeedsSetup) { $action.Add(('{0} Command: {1}' -f $key.Reason, (Get-SIHandoverSetupCommand -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup))) }
        elseif (-not $key.Ok -and -not $keyWarn) { $report.Add($key.Reason) }   # an expired key is said by its own warning
        $apply = Invoke-SIUpdaterPendingSecrets -Rest $Rest -Store $Store -KeyVault $KeyVault -SecretVault (Get-SIUpdaterSecretVault -Store $Store -UpdaterVault $KeyVault) -Now $Now
        foreach ($l in @($apply.Lines)) { & $Log ('secret hand-over: {0}' -f $l) }
        foreach ($o in @($apply.Overdue)) { & $Log ('secret hand-over: REPORTED -- {0}' -f $o); $report.Add($o) }
        # after the waiting secrets are stored: an older version none of them needs any more gets its date
        if ($key.Ok -and $key.ExpiresUtc) { foreach ($l in @(Set-SIHandoverOldKeyExpiry -Rest $Rest -VaultName $KeyVault -Store $Store -CurrentVersion $key.KeyVersion -Now $Now)) { if ($l) { & $Log ('secret hand-over: {0}' -f $l) } } }
        if ($SubscriptionId -and $WebApp) {
            $vid = Get-SIUpdaterVaultId -VaultName $KeyVault -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
            if ($vid) {
                $grant = Remove-SIUpdaterWebSecretGrant -VaultId $vid -PrincipalIds @(Get-SIUpdaterWebPrincipalIds -WebApp $WebApp -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) -ResourceGroupId ('/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup)
                if ($grant.Reason) { & $Log ('secret hand-over: {0}' -f $grant.Reason) }
                if ($grant.PSObject.Properties['Warning'] -and "$($grant.Warning)".Trim()) { & $Log ([string]$grant.Warning) }
                if ($grant.Reason -and -not $grant.Removed) { $report.Add($grant.Reason) }
            }
        }
    } catch {
        & $Log ('secret hand-over: WARNING {0}' -f $_.Exception.Message)
        $report.Add(('the secret hand-over step stopped: {0}' -f $_.Exception.Message))
    }
    [pscustomobject]@{ Key = $key; Apply = $apply; Grant = $grant; Report = $report.ToArray(); CustomerAction = $action.ToArray(); KeyWarning = [string]$keyWarn }
}

function Invoke-SIUpdaterWebKeyRing {
    <#
        THE WEB APP'S SIGN-IN KEYS, ENCRYPTED WITH ITS OWN KEY VAULT KEY (setup\_shared\SI-WebKeyRing.ps1, Invoke-SIWebKeyRingConverge)
        -- the updater's seams: Key Vault through the run's REST seam, ARM through Invoke-SIUpdaterArm, the web app's setting by
        one read-modify-write of its template (its first container, the others kept). Returns @{ Ok; KeyId; Lines; Report }.
    #>
    param([Parameter(Mandatory)][string]$VaultName, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$WebApp = 'ca-si-management', [scriptblock]$Rest)
    if (-not (Get-Command -Name Invoke-SIWebKeyRingConverge -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ Ok = $false; KeyId = ''; Lines = @(); Report = @() } }
    if (-not $Rest) { $Rest = Get-SIUpdaterRest }
    $kv = { param($m, $u, $b) Invoke-SIHandoverKv -Rest $Rest -Method $m -Uri $u -Body $b }
    $arm = {
        param($m, $p, $api, $b)
        try { $j = Invoke-SIUpdaterArm -Method $m -Path $p -ApiVersion $api -Body $b; [pscustomobject]@{ Status = 200; Json = $j } }
        catch { $st = if ("$($_.Exception.Message)" -match 'HTTP (\d{3})') { [int]$Matches[1] } else { 0 }; [pscustomobject]@{ Status = $st; Json = $null } }
    }
    $app = $null; try { $app = Get-SIUpdaterContainerApp -App $WebApp -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } catch { $app = $null }
    if (-not $app) { return [pscustomobject]@{ Ok = $false; KeyId = ''; Lines = @(); Report = @() } }   # no web app here: nothing to protect
    $first = @($app.properties.template.containers | Where-Object { $_ })[0]
    $cur = ''; $blobRing = ''
    foreach ($e in @($first.env | Where-Object { $_ })) {
        if ([string]$e.name -eq 'DataProtection__KeyVaultKeyId') { $cur = [string]$e.value }
        # SECURE-WEB-1: the web app keeps its keys in its own blob (after the built-in sign-in): no Key Vault grant is checked
        if ([string]$e.name -eq 'DataProtection__BlobUri') { $blobRing = [string]$e.value }
    }
    $setEnv = {
        param($name, $value)
        $a = Get-SIUpdaterContainerApp -App $WebApp -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId
        $tpl = $a.properties.template
        $cs = @($tpl.containers | Where-Object { $_ })
        $vars = New-Object System.Collections.Generic.List[object]
        foreach ($e in @($cs[0].env | Where-Object { $_ })) { if ([string]$e.name -ne $name) { $vars.Add($e) } }
        $vars.Add([pscustomobject]@{ name = $name; value = $value })
        $cs[0] | Add-Member -NotePropertyName env -NotePropertyValue $vars.ToArray() -Force
        $tpl | Add-Member -NotePropertyName containers -NotePropertyValue $cs -Force
        if ($tpl.PSObject.Properties['revisionSuffix']) { $tpl.PSObject.Properties.Remove('revisionSuffix') }
        $null = Invoke-SIUpdaterArm -Method PATCH -Path ([string]$a.id) -Body ([ordered]@{ properties = [ordered]@{ template = $tpl } })
        $true
    }
    # (no GetNewClosure: the blocks run inside Invoke-SIWebKeyRingConverge, called from here, and see this call's values)
    # the updater only CHECKS the web identity's grant on the key (it has no right to give roles): a missing one is the
    # customer's action (the setup command), never a failed update
    Invoke-SIWebKeyRingConverge -Arm $arm -KeyVault $kv -SetEnv $setEnv -VaultName $VaultName -CheckGrantOnly `
        -GrantCommand ('the web app setup with its usual values and -SigninStoreKeyVaultName {0} -Apply (pro-management\deploy\Deploy-SIManagement.ps1, as an Owner of the web app''s resource group)' -f $VaultName) `
        -VaultId (Get-SIUpdaterVaultId -VaultName $VaultName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) `
        -PrincipalIds @(Get-SIUpdaterWebPrincipalIds -WebApp $WebApp -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) `
        -SubscriptionId $SubscriptionId -CurrentEnv $cur -BlobRingEnv $blobRing
}

function Get-SIHandoverSetupCommand {
    <# PURE. The exact command that gives the updater its Key Vault rights (Key Vault Crypto Officer for the hand-over key):
       the updater setup with its role grants, for THIS install's subscription and resource group. #>
    param([AllowEmptyString()][string]$SubscriptionId, [AllowEmptyString()][string]$ResourceGroup)
    $s = if ("$SubscriptionId".Trim()) { "$SubscriptionId".Trim() } else { '<subscription id>' }
    $g = if ("$ResourceGroup".Trim()) { "$ResourceGroup".Trim() } else { '<resource group of the SecurityInsight jobs>' }
    '.\setup\Install-SIUpdaterJob.ps1 -SubscriptionId {0} -ResourceGroupName {1} -GrantSpnRoles' -f $s, $g
}

function Get-SIHandoverControlState {
    <# PURE. The setup report's secret-handover control from this run's hand-over result: ok (the key is ready), missing (the
       updater lacks its Key Vault right -- the customer re-runs the updater setup), $null (no Pro database / not known). #>
    param([AllowNull()]$Result)
    if ($null -eq $Result -or $null -eq $Result.Key) { return $null }
    if ($Result.Key.Ok) { return 'ok' }
    if ($Result.Key.PSObject.Properties['NeedsSetup'] -and $Result.Key.NeedsSetup) { return 'missing' }
    $null
}
