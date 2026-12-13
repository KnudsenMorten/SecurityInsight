#Requires -Version 7.2
# PRIVATE-SUPPORT-READ-1 - the SHARED support-query helper every product copies BY REFERENCE (framework/REQUIREMENTS.md
# PRIVATE-SUPPORT-READ-1 points 1-10, SHARED-METHOD-1). Owner 2026-12-09: "we could run sql queries in secure method for
# troubleshooting" / "design it as shared helper" / "choose best design, all use it".
#
# A product NEVER edits this file. It vendors it byte-for-byte (with VERSION and support-signing-keys.json) into its caj-<p>-support-query job image and its own
# test checks the SHA-256 against framework/templates/support-query/SHA256SUMS.txt at the version it pins. A change is made HERE
# by Invardia, released as a new VERSION, and every product moves to it.
#
# Dot-source it:  . "$PSScriptRoot/vendor/support-query/SupportQuery.ps1"
# REST / .NET only - no PowerShell module (framework: no module dependencies).
#
#   Invoke-SupportQueryRequest      the whole job: read the signed pack (-PackPath + -PackSha256), verify the signed request
#                                   (point 2, in its order), run the ONE pack query (inline or export) with the journal
#                                   procedure, and return the outcome (a result body, an export manifest + file, or a refusal) -
#                                   nothing is posted yet. It NEVER throws: every failure is a refusal ('error' for any error
#                                   not listed), whose reason is the helper's own words or an error number - never SQL text.
#   Send-SupportQueryOutcome        posts the outcome to Invardia (https only, no redirect): an export's numbered chunks, then
#                                   the result / manifest / refusal body, with the job's managed-identity token. Deletes the
#                                   export file afterwards.
#   Get-SupportQueryManagedIdentityToken   the Container Apps managed-identity token (IDENTITY_ENDPOINT / IDENTITY_HEADER) for the
#                                   Invardia Support app's audience. No SAS, no secret, no key.
#   Test-SupportQueryRequest        the verification alone (signature + keyId, schema, scope, expiry, query, params, consent) -
#                                   the nonce is checked last, by the journal procedure.
#   Test-SupportQueryConsent        recorded SUPPORT-ACCESS-1 level >= consentRequired; 'off' or not known = refuse.
#   Test-SupportQueryParams         params against the pack query's declared types and length / pattern caps; returns them BOUND.
#   Get-SupportQuerySql             the one query's SQL text, built from the SIGNED PACK only (view, columns, filters) - never
#                                   from request text; every value is a bound parameter (a prefix filter its own @pl_ one).
#   Read-SupportQueryPack / Test-SupportQueryPack   the query pack shipped in the image: SHA-256 checked at start, shape checked.
#   Test-SupportQueryExportGate     the export decisions: busy (a data-writing run, another export, offHoursOnly in business
#                                   hours) and isolation (SNAPSHOT or READ_COMMITTED_SNAPSHOT).
#   New-SupportQueryExportWriter / Add-SupportQueryExportRow / Close-SupportQueryExportWriter
#                                   the streamed gzip JSON-lines file with the 5 million rows / 500 MB caps and its sha256.
#   Get-SupportQueryJournalSql / Get-SupportQueryJournalProcedureText / Get-SupportQueryJournalTableShape / Get-SupportQueryAuditViewText
#                                   the journal the helper SHIPS: <p>supportread.usp_SupportQueryJournal (EXECUTE AS OWNER,
#                                   INSERT-only, fixed typed params, nonce + audit row in ONE transaction, fails on a seen nonce,
#                                   one final row per request), its two append-only ledger tables, and the customer-facing view
#                                   <p>supportread.SupportQueryAuditVisible (only rows the read identity committed). A product
#                                   deploys it VERBATIM - only the two schema names and the reader's user name differ; the script
#                                   itself stops on a journal object that is not the shipped table.
#   Test-SupportQueryJobSession / Test-SupportQueryJobView   the job-start re-check: the session is the read identity and the
#                                   journal is the shipped one (right after signature + scope, before ANY journal write); the
#                                   query's view matches the signed pack's viewSha256 (after the query lookup).
#   Get-SupportQueryOwnershipSql / Test-SupportQueryOwnership   the deploy read-back of point 3a / 3b: every <p>supportread
#                                   object owned by the base schema's owner, views + the procedure only, the procedure EXECUTE
#                                   AS OWNER and an EXACT match of the shipped text, the two journal objects REAL tables with
#                                   EXACTLY the shipped shape (columns, keys, defaults; no check, foreign key, computed column,
#                                   trigger or row-level policy). (No text scanning: any difference is refused.)
#   New-SupportQuerySqlSession      the default SQL seam over SqlClient (.NET) with an access token. Tests inject their own seam.
#   New-SupportQueryRefusal         the refusal body { requestId, refused, trusted } - trusted only after THIS run's nonce claim;
#                                   trusted $false (an unverified request, a replay, a failed journal write):
#                                   Invardia stores it as AUDIT ONLY, it never takes the request's one-result slot.
#   Test-SupportChangeSignature     SUPPORT-CHANGE-SIGNED-1's signature + keyId step for a PowerShell engine: verifies a change
#                                   request with the pinned support-change kid it names; any other kid is refused.
#   Get-SupportQueryConstant / Get-SupportQueryPinnedKey   the fixed names, limits, codes and the pinned keys (a copy), read
#                                   from support-signing-keys.json (SHA-256 pinned in this file; 1.0.1;
#                                   1.0.2: each PEM must be exactly one PUBLIC KEY block).
#
# TRANSACTIONS. Inline: ONE transaction - the query, then the journal row (nonce + audit); a seen nonce rolls it all back.
# Export: the nonce CLAIM in its own short transaction first (a replay reads nothing), then the read in the snapshot isolation
# (no lock held on the journal for up to 10 minutes), then the final audit row in its own short transaction.
#
# THE SQL SEAM. Every database call goes through ONE scriptblock, & $Sql @{ Op = ... }:
#   @{ Op = 'Begin'; Isolation = 'ReadCommitted' | 'Snapshot' }        start the transaction
#   @{ Op = 'Commit' } / @{ Op = 'Rollback' }
#   @{ Op = 'IsolationState' }   -> @{ ReadCommittedSnapshot = [bool]; SnapshotAllowed = [bool] }   (the database's own row)
#   @{ Op = 'Query'; Text; Parameters; TimeoutSeconds }   -> a reader: .Columns (string[]), .Read() (bool), .Current (object[]),
#                                                            .Cancel() (stop the command - called when the read stops before
#                                                            its end), .Close(). A statement timeout throws (TimeoutException / -2).
#   @{ Op = 'Journal'; Procedure; Parameters; TimeoutSeconds }   runs the journal procedure; a seen nonce throws (50001).
#   @{ Op = 'Rows'; Kind; Text; Parameters; TimeoutSeconds }   -> the rows of a read-back query (objects); Kind names it for a
#                                                            fake (SessionCheck / Objects / Tables / Dependencies / ViewDefinition).
# Parameters are @{ Name = '@x'; DbType = <a System.Data.DbType name: String, AnsiString, AnsiStringFixedLength, Guid, Int64,
# Decimal, Boolean, DateTime2>; Size (0 = none); Value ($null = DBNull) }.

# Strict mode is set INSIDE each public function (never at file level: dot-sourcing would switch it on in the product's script).

# ==================================================================================================== PINNED KEYS (point 2)
# Since 1.0.1 the public halves are a DATA file next to this script, support-signing-keys.json (SUPPORT-CHANGE-SIGNED-1 point 2:
# PEM + kid per key, so a C# web app and a PowerShell engine read the same bytes). It is part of SHA256SUMS.txt, and its
# SHA-256 is ALSO pinned below as a literal: a swapped or edited key file is never read - the helper then pins NO key and every
# request is refused 'keyId' (fails closed). Its shape (a closed field set):
#   { "schema": "invardia.support-signing-keys/1",
#     "keys": [ { "purpose": "support-query" | "support-change" | "update", "kid": "https://<vault>/keys/<name>[/<version>]",
#                 "pem": "-----BEGIN PUBLIC KEY-----..." } ] }
#   support-query   exactly ONE: verifies invardia.support-query/1 requests (this helper's job).
#   support-change  ONE or TWO (current + next, a key roll): verifies invardia.support-change/1 requests (the product's engine,
#                   Test-SupportChangeSignature here, or the product's own C# reading this same file).
#   update          at least ONE: Invardia's update-manifest key, pinned ONLY so that it is REFUSED for every support request.
# Each key is its own Key Vault key: no kid and no public key appears twice. There is NO override path: no parameter, no
# environment variable; a test injects its keys by redefining Get-SupportQueryPinnedKey in its own scope. Never a private key.
$script:SupportQueryKeyFileName = 'support-signing-keys.json'
$script:SupportQueryKeyFileSha256 = '89efcdbd82ff47dad613a5b6afe1180994212f76a3d90e179c68f8a93caee336'
$script:SupportQueryKeyFileDir = $PSScriptRoot
$script:SupportQueryPinnedKeys = $null    # read once, on the first Get-SupportQueryPinnedKey
# ========================================================================================================== END PINNED KEYS

$script:SupportQueryConst = [ordered]@{
  Version                  = '1.0.3'
  Schema                   = 'invardia.support-query/1'
  PackSchema               = 'invardia.support-query-pack/1'
  RequestValidityMaxSec    = 900          # expiresAt <= issuedAt + 15 min
  ClockSkewSec             = 120          # issuedAt may be at most this far in the future
  InlineMaxRows            = 500
  InlineMaxColumns         = 20
  InlineMaxBytes           = 262144       # 256 KB, the whole posted body
  InlineStatementTimeoutSec = 30
  InlineJobTimeoutSec      = 120          # the job's own timeout (the product's job wiring)
  ExportMaxRows            = 5000000
  ExportMaxBytes           = 524288000    # 500 MB, the gzip file
  ExportStatementTimeoutSec = 600
  ExportJobTimeoutSec      = 900
  ExportChunkBytes         = 4194304      # 4 MB per chunk
  JournalTimeoutSec        = 30
  MaxReason                = 200
  MaxStringParam           = 4000
  ConsentLevels            = @('off', 'metadata', 'troubleshoot')
  RefusalCodes             = @('signature', 'keyId', 'schema', 'scope', 'expired', 'nonce', 'query', 'params', 'consent', 'timeout', 'busy', 'isolation', 'error')
  ResultRoute              = '/api/support/{product}/query-results/{requestId}'
  ChunkRoute               = '/api/support/{product}/query-results/{requestId}/chunks/{n}'
  JournalProcedure         = 'usp_SupportQueryJournal'
  JobNameFormat            = 'caj-{product}-support-query'
  IdentityNameFormat       = 'id-{product}-support-read'
  ReadSchemaFormat         = '{product}supportread'
}

function Get-SupportQueryConstant {
  <# .SYNOPSIS The helper's fixed names, limits and refusal codes (a copy) - never hard-code them in a product. #>
  [CmdletBinding()] param()
  Set-StrictMode -Version 3.0
  $copy = [ordered]@{}
  foreach ($k in $script:SupportQueryConst.Keys) { $copy[$k] = $script:SupportQueryConst[$k] }
  return $copy
}

function Test-SupportQueryPublicKeyPem {
  # $true only for exactly one "-----BEGIN PUBLIC KEY-----" ... "-----END PUBLIC KEY-----" block: base64 lines between them
  # (no '-', so no second block can hide inside), an optional final newline, nothing before or after it.
  param([string]$Pem)
  if ([string]::IsNullOrEmpty($Pem)) { return $false }
  if (([regex]::Matches($Pem, '-----BEGIN ')).Count -ne 1 -or ([regex]::Matches($Pem, '-----END ')).Count -ne 1) { return $false }
  return ($Pem -cmatch '\A-----BEGIN PUBLIC KEY-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END PUBLIC KEY-----\n?\z')
}

function Read-SupportQueryPinnedKeyFile {
  # the shipped key file, checked against its pinned SHA-256 and its closed shape. Never throws: a problem = NO key pinned
  # (SupportRequestKeyId 'PLACEHOLDER-...', every list empty) and KeyFileProblem says why - every request is then refused 'keyId'.
  $none = [ordered]@{
    SupportRequestKeyId = 'PLACEHOLDER-no-valid-key-file'; SupportRequestKeyPem = ''; SupportChangeKeyIds = @(); SupportChangeKeyPems = @()
    UpdateKeyIds = @(); UpdateKeyPems = @(); KeyFileProblem = $null
  }
  $fail = { param($why) $none.KeyFileProblem = $why; return $none }
  try {
    if ([string]::IsNullOrEmpty($script:SupportQueryKeyFileDir)) { return (& $fail 'the helper was not loaded from its file (no folder for the key file)') }
    $path = Join-Path $script:SupportQueryKeyFileDir $script:SupportQueryKeyFileName
    if (-not [System.IO.File]::Exists($path)) { return (& $fail "the key file $($script:SupportQueryKeyFileName) is missing next to the helper") }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    if ((Get-SupportQuerySha256 -Bytes $bytes) -cne $script:SupportQueryKeyFileSha256) { return (& $fail 'the key file is not the one this helper version ships (SHA-256)') }
    $doc = ConvertFrom-SupportQueryJsonBytes -Bytes $bytes
    if ($doc -isnot [System.Collections.IDictionary] -or [string]$doc['schema'] -cne 'invardia.support-signing-keys/1' -or $doc['keys'] -isnot [array]) { return (& $fail 'the key file has another shape') }
    foreach ($f in $doc.Keys) { if ($f -cnotin 'schema', 'keys') { return (& $fail 'the key file has a field outside its closed set') } }
    $ids = @{}; $spkis = @{}
    $q = [System.Collections.Generic.List[object]]::new(); $c = [System.Collections.Generic.List[object]]::new(); $u = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $doc['keys']) {
      if ($k -isnot [System.Collections.IDictionary]) { return (& $fail 'a key entry is not an object') }
      foreach ($f in $k.Keys) { if ($f -cnotin 'purpose', 'kid', 'pem') { return (& $fail 'a key entry has a field outside its closed set') } }
      $purpose = $k['purpose']; $kid = $k['kid']; $pem = $k['pem']
      if ($purpose -isnot [string] -or $kid -isnot [string] -or $pem -isnot [string]) { return (& $fail 'a key entry lacks purpose, kid or pem') }
      $versioned = '^https://[a-z0-9-]{3,24}\.vault\.azure\.net/keys/[A-Za-z0-9-]{1,127}/[0-9a-f]{32}\z'
      $kidOk = if ($purpose -ceq 'update') { $kid -cmatch '^https://[a-z0-9-]{3,24}\.vault\.azure\.net/keys/[A-Za-z0-9-]{1,127}(/[0-9a-f]{32})?\z' } else { $kid -cmatch $versioned }
      if (-not $kidOk) { return (& $fail "a $purpose kid is not a Key Vault key id") }
      if ($ids.ContainsKey($kid)) { return (& $fail 'a kid appears twice') }
      $ids[$kid] = $true
      # 1.0.2: the PEM is EXACTLY one PUBLIC KEY block - ImportFromPem alone would also read a PRIVATE KEY / RSA PRIVATE KEY
      # PEM (and quietly pin its public half), so any other label (a private key, an encrypted private key, a CERTIFICATE),
      # text around the block or a second block pins NO key (the same fail-closed path as a changed or missing file).
      if (-not (Test-SupportQueryPublicKeyPem -Pem $pem)) { return (& $fail "the $purpose key is not exactly one PUBLIC KEY PEM block (a private key, a certificate or two blocks are refused)") }
      $rsa = [System.Security.Cryptography.RSA]::Create()
      try {
        try { $rsa.ImportFromPem($pem) } catch { return (& $fail "the $purpose key is not an RSA public key PEM") }
        if ($rsa.KeySize -lt 3072) { return (& $fail "the $purpose key is shorter than 3072 bits") }
        $spki = ConvertTo-SupportQueryHex $rsa.ExportSubjectPublicKeyInfo()
      } finally { $rsa.Dispose() }
      if ($spkis.ContainsKey($spki)) { return (& $fail 'one public key is pinned twice (one key for two purposes)') }
      $spkis[$spki] = $true
      switch -CaseSensitive ($purpose) {
        'support-query' { $q.Add(@($kid, $pem)) }
        'support-change' { $c.Add(@($kid, $pem)) }
        'update' { $u.Add(@($kid, $pem)) }
        default { return (& $fail 'a key entry has an unknown purpose') }
      }
    }
    if ($q.Count -ne 1) { return (& $fail 'the key file must pin exactly one support-query key') }
    if ($c.Count -lt 1 -or $c.Count -gt 2) { return (& $fail 'the key file must pin one or two support-change keys') }
    if ($u.Count -lt 1) { return (& $fail 'the key file must pin the update key (to refuse it)') }
    return [ordered]@{
      SupportRequestKeyId = $q[0][0]; SupportRequestKeyPem = $q[0][1]
      SupportChangeKeyIds = @($c | ForEach-Object { $_[0] }); SupportChangeKeyPems = @($c | ForEach-Object { $_[1] })
      UpdateKeyIds = @($u | ForEach-Object { $_[0] }); UpdateKeyPems = @($u | ForEach-Object { $_[1] }); KeyFileProblem = $null
    }
  } catch { return (& $fail 'the key file could not be read') }
}

function Get-SupportQueryPinnedKey {
  <#
  .SYNOPSIS
    The pinned keys (a copy), read once from the shipped support-signing-keys.json: SupportRequestKeyId + SupportRequestKeyPem
    (the support-query key), SupportChangeKeyIds + SupportChangeKeyPems (one or two), UpdateKeyIds + UpdateKeyPems (refused),
    KeyFileProblem ($null, or why NO key is pinned - then SupportRequestKeyId is 'PLACEHOLDER-...' and every list is empty).
  #>
  [CmdletBinding()] param()
  Set-StrictMode -Version 3.0
  if ($null -eq $script:SupportQueryPinnedKeys) { $script:SupportQueryPinnedKeys = Read-SupportQueryPinnedKeyFile }
  $p = $script:SupportQueryPinnedKeys
  return [ordered]@{
    SupportRequestKeyId  = $p.SupportRequestKeyId
    SupportRequestKeyPem = $p.SupportRequestKeyPem
    SupportChangeKeyIds  = @($p.SupportChangeKeyIds)
    SupportChangeKeyPems = @($p.SupportChangeKeyPems)
    UpdateKeyIds         = @($p.UpdateKeyIds)
    UpdateKeyPems        = @($p.UpdateKeyPems)
    KeyFileProblem       = $p.KeyFileProblem
  }
}

# ---------------------------------------------------------------------------------------------------------------- small helpers
function Get-SupportQueryMember {
  # a key of a hashtable or a property of an object ($null when absent - never a strict-mode error)
  param($Object, [string]$Name)
  if ($null -eq $Object) { return $null }
  if ($Object -is [System.Collections.IDictionary]) { foreach ($k in @($Object.Keys)) { if ([string]$k -ceq $Name) { return $Object[$k] } }; return $null }
  $p = $Object.PSObject.Properties[$Name]
  if ($p) { return $p.Value }
  return $null
}

function Get-SupportQueryLimit {
  # the limits; an override may only LOWER a cap (tests use small caps), never raise it
  param([System.Collections.IDictionary]$Override)
  $K = $script:SupportQueryConst
  $l = @{}
  foreach ($n in 'InlineMaxRows', 'InlineMaxColumns', 'InlineMaxBytes', 'InlineStatementTimeoutSec', 'ExportMaxRows', 'ExportMaxBytes', 'ExportStatementTimeoutSec', 'ExportChunkBytes', 'JournalTimeoutSec') {
    $v = [long]$K[$n]
    if ($Override -and @($Override.Keys) -contains $n -and $null -ne $Override[$n]) { $o = [long]$Override[$n]; if ($o -ge 1 -and $o -lt $v) { $v = $o } }
    $l[$n] = $v
  }
  return $l
}

function ConvertTo-SupportQueryHex { param([byte[]]$Bytes) return [Convert]::ToHexString($Bytes).ToLowerInvariant() }

function Get-SupportQuerySha256 {
  # 64 lower-case hex of bytes or of a file (streamed)
  param([byte[]]$Bytes, [string]$Path)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    if ($Path) { $fs = [System.IO.File]::OpenRead($Path); try { return (ConvertTo-SupportQueryHex ($sha.ComputeHash($fs))) } finally { $fs.Dispose() } }
    return (ConvertTo-SupportQueryHex ($sha.ComputeHash([byte[]]$Bytes)))
  } finally { $sha.Dispose() }
}

function ConvertFrom-SupportQueryBase64 {
  # base64 or base64url -> bytes; $null when not valid
  param([string]$Text)
  if ([string]::IsNullOrEmpty($Text)) { return $null }
  $t = $Text.Trim().Replace('-', '+').Replace('_', '/')
  if ($t -notmatch '^[A-Za-z0-9+/]+={0,2}$') { return $null }
  switch ($t.Length % 4) { 2 { $t += '==' } 3 { $t += '=' } 1 { return $null } }
  try { return , [Convert]::FromBase64String($t) } catch { return $null }
}

function ConvertFrom-SupportQueryJsonElement {
  # JSON -> ordinal (case-SENSITIVE) hashtables, object[] arrays, string / decimal / double / bool / $null. A duplicate key
  # throws. Strings are kept as strings (no date guessing, unlike ConvertFrom-Json before 7.5).
  param([System.Text.Json.JsonElement]$Element)
  switch ($Element.ValueKind.ToString()) {
    'Object' {
      $d = [hashtable]::new([StringComparer]::Ordinal)   # case-SENSITIVE keys; a missing key reads as $null
      foreach ($p in $Element.EnumerateObject()) {
        if ($d.ContainsKey($p.Name)) { throw [System.FormatException]::new("duplicate JSON key '$($p.Name)'") }
        $d[$p.Name] = ConvertFrom-SupportQueryJsonElement -Element $p.Value
      }
      return , $d
    }
    'Array' {
      $l = [System.Collections.Generic.List[object]]::new()
      foreach ($i in $Element.EnumerateArray()) { $l.Add((ConvertFrom-SupportQueryJsonElement -Element $i)) }
      return , $l.ToArray()
    }
    'String' { return $Element.GetString() }
    'Number' { $dec = [decimal]0; if ($Element.TryGetDecimal([ref]$dec)) { return $dec }; return $Element.GetDouble() }
    'True' { return $true }
    'False' { return $false }
    default { return $null }
  }
}

function ConvertFrom-SupportQueryJsonBytes {
  param([byte[]]$Bytes)
  $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($Bytes)   # invalid UTF-8 throws
  $doc = [System.Text.Json.JsonDocument]::Parse($text, [System.Text.Json.JsonDocumentOptions]::new())
  try { return , (ConvertFrom-SupportQueryJsonElement -Element $doc.RootElement) } finally { $doc.Dispose() }
}

function New-SupportQueryJsonWriter {
  $ms = [System.IO.MemoryStream]::new()
  $w = [System.Text.Json.Utf8JsonWriter]::new($ms, [System.Text.Json.JsonWriterOptions]::new())
  return @{ Stream = $ms; Writer = $w }
}
function Complete-SupportQueryJsonWriter {
  param($J)
  $J.Writer.Flush(); $b = $J.Stream.ToArray(); $J.Writer.Dispose(); $J.Stream.Dispose()
  return , $b
}

function Format-SupportQueryTime {
  param([datetime]$Time)
  $u = if ($Time.Kind -eq [DateTimeKind]::Local) { $Time.ToUniversalTime() } else { [datetime]::SpecifyKind($Time, [DateTimeKind]::Utc) }
  return $u.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [cultureinfo]::InvariantCulture)
}

function Write-SupportQueryJsonValue {
  # one SCALAR value (point 4: string / number / boolean / null / ISO date); anything else throws NotSupportedException
  param([System.Text.Json.Utf8JsonWriter]$Writer, $Value)
  if ($null -eq $Value -or $Value -is [System.DBNull]) { $Writer.WriteNullValue(); return }
  if ($Value -is [string]) { $Writer.WriteStringValue([string]$Value); return }
  if ($Value -is [bool]) { $Writer.WriteBooleanValue([bool]$Value); return }
  if ($Value -is [byte] -or $Value -is [sbyte] -or $Value -is [int16] -or $Value -is [uint16] -or $Value -is [int] -or $Value -is [uint32] -or $Value -is [long]) {
    $Writer.WriteNumberValue([long]$Value); return
  }
  if ($Value -is [uint64] -or $Value -is [decimal]) { $Writer.WriteNumberValue([decimal]$Value); return }
  if ($Value -is [double] -or $Value -is [single]) {
    $dbl = [double]$Value
    if ([double]::IsNaN($dbl) -or [double]::IsInfinity($dbl)) { $Writer.WriteNullValue() } else { $Writer.WriteNumberValue($dbl) }
    return
  }
  if ($Value -is [guid]) { $Writer.WriteStringValue($Value.ToString('D')); return }
  if ($Value -is [datetime]) { $Writer.WriteStringValue((Format-SupportQueryTime $Value)); return }
  if ($Value -is [DateTimeOffset]) { $Writer.WriteStringValue((Format-SupportQueryTime $Value.UtcDateTime)); return }
  if ($Value -is [timespan]) { $Writer.WriteStringValue($Value.ToString('c', [cultureinfo]::InvariantCulture)); return }
  if ($Value -is [char]) { $Writer.WriteStringValue([string]$Value); return }
  throw [System.NotSupportedException]::new("support-query: a value of type $($Value.GetType().FullName) is not a scalar")
}

function ConvertTo-SupportQueryRowJson {
  # one row as a compact JSON array (the inline rows[] item and the export's JSON-lines line)
  param([object[]]$Values, [int]$Count)
  $j = New-SupportQueryJsonWriter
  $j.Writer.WriteStartArray()
  for ($i = 0; $i -lt $Count; $i++) { Write-SupportQueryJsonValue -Writer $j.Writer -Value $Values[$i] }
  $j.Writer.WriteEndArray()
  return [System.Text.Encoding]::UTF8.GetString((Complete-SupportQueryJsonWriter $j))
}

function Test-SupportQueryTimeoutError {
  # a statement timeout: TimeoutException, SqlException Number -2, or the SqlClient timeout text, anywhere in the chain
  param($ErrorObject)
  $ex = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception } else { $ErrorObject }
  while ($null -ne $ex) {
    if ($ex -is [System.TimeoutException]) { return $true }
    $n = $ex.PSObject.Properties['Number']
    if ($n -and "$($n.Value)" -eq '-2') { return $true }
    if ([string]$ex.Message -match 'Execution Timeout Expired|timeout period elapsed') { return $true }
    $ex = $ex.InnerException
  }
  return $false
}

function Test-SupportQueryNonceError {
  # the journal procedure's 'nonce already seen' (THROW 50001) or the nonce table's key (2627 / 2601), anywhere in the chain
  param($ErrorObject)
  $ex = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception } else { $ErrorObject }
  while ($null -ne $ex) {
    $n = $ex.PSObject.Properties['Number']
    if ($n -and "$($n.Value)" -in '50001', '2627', '2601') { return $true }
    if ([string]$ex.Message -match 'nonce already seen') { return $true }
    $ex = $ex.InnerException
  }
  return $false
}

function Test-SupportQueryNotScalarError {
  param($ErrorObject)
  $ex = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception } else { $ErrorObject }
  while ($null -ne $ex) { if ($ex -is [System.NotSupportedException]) { return $true }; $ex = $ex.InnerException }
  return $false
}

function Test-SupportQueryIdentifier { param([string]$Name) return ($Name -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z') }

# ---------------------------------------------------------------------------------------------------------------- the refusal
function New-SupportQueryRefusal {
  <#
  .SYNOPSIS
    The refusal body of point 5: { requestId, refused: "<code>", trusted } - nothing else, never a row. trusted is $true ONLY when
    THIS run claimed the request's nonce in the journal (it is provably the first run for that requestId: the signature and
    scope verified, and the journal row - the refusal's own, or an export's claim - inserted the nonce). Every other refusal -
    an unverified request, another install's, a reused nonce, a replay refused before its claim (busy, expired ...) whose
    journal write met the seen nonce, a failed journal write - is trusted $false: Invardia stores it as AUDIT ONLY, it never
    takes the request's one-result slot (no 409 for the real result); Invardia's cmdlet then waits for the result or times out.
    'error' = the run failed for a reason other than the listed ones; its reason (job log only) is an error number, never text.
  #>
  [CmdletBinding()]
  param([AllowNull()][AllowEmptyString()][string]$RequestId, [Parameter(Mandatory)][string]$Code, [bool]$Trusted = $false)
  Set-StrictMode -Version 3.0
  if ($script:SupportQueryConst.RefusalCodes -cnotcontains $Code) { throw "support-query: '$Code' is not a refusal code" }
  return [ordered]@{ requestId = $(if ($RequestId) { $RequestId } else { $null }); refused = $Code; trusted = $Trusted }
}

function ConvertTo-SupportQueryBodyJson {
  # result / manifest / refusal body -> UTF-8 JSON bytes, keys in the given order; rows are pre-serialised JSON arrays
  param([System.Collections.IDictionary]$Body, [string[]]$RowJson)
  $j = New-SupportQueryJsonWriter; $w = $j.Writer
  $w.WriteStartObject()
  foreach ($k in $Body.Keys) {
    $v = $Body[$k]
    if ($k -eq 'rows') {
      $w.WriteStartArray('rows'); foreach ($r in @($RowJson | Where-Object { $null -ne $_ })) { $w.WriteRawValue([string]$r, $true) }; $w.WriteEndArray(); continue
    }
    if ($k -eq 'columns') { $w.WriteStartArray('columns'); foreach ($c in @($v)) { $w.WriteStringValue([string]$c) }; $w.WriteEndArray(); continue }
    $w.WritePropertyName([string]$k)
    Write-SupportQueryJsonValue -Writer $w -Value $v
  }
  $w.WriteEndObject()
  return , (Complete-SupportQueryJsonWriter $j)
}

function New-SupportQueryOutcome {
  param([string]$RequestId, [string]$Refused, [string]$Reason, [string]$Mode, [System.Collections.IDictionary]$Body, [byte[]]$Json,
    [string]$ExportPath, [long]$Chunks = 0, [long]$ChunkBytes = 0, [bool]$Trusted = $false, [bool]$NoPost = $false)
  # NoPost: the run's outcome is unknown (an export's final row is present though this run saw its commit fail) - post nothing
  return [pscustomobject]@{
    RequestId = $(if ($RequestId) { $RequestId } else { $null }); Refused = $(if ($Refused) { $Refused } else { $null })
    Reason = $Reason; Mode = $(if ($Mode) { $Mode } else { $null }); Body = $Body; Json = $Json
    ExportPath = $(if ($ExportPath) { $ExportPath } else { $null }); Chunks = $Chunks; ChunkBytes = $ChunkBytes; Trusted = $Trusted; NoPost = $NoPost
  }
}

function New-SupportQueryRefusedOutcome {
  param([string]$RequestId, [string]$Code, [string]$Reason, [bool]$Trusted = $false)
  $body = New-SupportQueryRefusal -RequestId $RequestId -Code $Code -Trusted $Trusted
  return New-SupportQueryOutcome -RequestId $RequestId -Refused $Code -Reason $Reason -Body $body -Json (ConvertTo-SupportQueryBodyJson -Body $body) -Trusted $Trusted
}

# ---------------------------------------------------------------------------------------------------------------- consent
function Test-SupportQueryConsent {
  <#
  .SYNOPSIS
    $true when the install's OWN recorded SUPPORT-ACCESS-1 level is at least the required level (off < metadata < troubleshoot).
    'off', $null, '' or any unknown level = $false; an unknown required level = $false.
  #>
  [CmdletBinding()]
  param([AllowNull()][AllowEmptyString()][string]$Recorded, [AllowNull()][AllowEmptyString()][string]$Required)
  Set-StrictMode -Version 3.0
  $levels = @($script:SupportQueryConst.ConsentLevels)
  $have = [array]::IndexOf($levels, [string]$Recorded)
  $need = [array]::IndexOf($levels, [string]$Required)
  if ($have -le 0 -or $need -le 0) { return $false }   # -1 unknown, 0 'off'
  return ($have -ge $need)
}

# ---------------------------------------------------------------------------------------------------------------- the pack
function Test-SupportQueryPack {
  <#
  .SYNOPSIS
    Checks the query pack's shape; returns the list of errors (empty = good). The pack (JSON, signed inside the image):
    { schema: 'invardia.support-query-pack/1', product, packVersion, viewSchema: '<p>supportread', queries: [ { name, view,
      columns[<=20], consent: 'metadata'|'troubleshoot', export?, offHoursOnly?, params?: { <name>: { type: string|guid|int|
      number|bool|datetime, required?, maxLength?, minLength?, pattern?, min?, max? } }, where?: [ { column, op: =|<>|<|<=|>|>=|
      prefix, param } ], orderBy?: [ { column, desc? } ] } ] }
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Pack)
  Set-StrictMode -Version 3.0
  $K = $script:SupportQueryConst
  $e = [System.Collections.Generic.List[string]]::new()
  if ([string]$Pack['schema'] -cne $K.PackSchema) { $e.Add("schema must be '$($K.PackSchema)'") }
  $product = [string]$Pack['product']
  if ($product -cnotmatch '^[a-z]{2,8}\z') { $e.Add('product must be 2-8 lower-case letters') }
  if ([string]::IsNullOrWhiteSpace([string]$Pack['packVersion'])) { $e.Add('packVersion is missing') }
  if ([string]$Pack['viewSchema'] -cne ($K.ReadSchemaFormat -replace '\{product\}', $product)) { $e.Add("viewSchema must be '$product" + "supportread'") }
  $queries = @($Pack['queries'])
  if ($queries.Count -eq 0 -or $null -eq $Pack['queries']) { $e.Add('the pack has no queries') }
  $names = @{}
  foreach ($q in $queries) {
    if ($q -isnot [System.Collections.IDictionary]) { $e.Add('a query is not an object'); continue }
    $n = [string]$q['name']
    if ($n -cnotmatch '^[a-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)*\z' -or $n.Length -gt 128) { $e.Add("query '$n': bad name"); continue }
    if ($names.ContainsKey($n)) { $e.Add("query '$n': repeated") }
    $names[$n] = $true
    $view = [string]$q['view']
    $isExport = $q['export'] -eq $true
    if (-not (Test-SupportQueryIdentifier $view)) { $e.Add("query '$n': bad view name") }
    if ($isExport -and $view -cnotmatch '_export\z') { $e.Add("query '$n': an export reads a *_export view") }
    if ([string]$q['viewSha256'] -cnotmatch '^[0-9a-f]{64}\z') { $e.Add("query '$n': viewSha256 (64 lower-case hex, Get-SupportQueryViewHash of the view's source at build) is missing") }
    if (-not $isExport -and $q['offHoursOnly'] -eq $true) { $e.Add("query '$n': offHoursOnly is for export queries only (inline stays allowed at any time)") }
    $consent = [string]$q['consent']
    if ($consent -cnotin 'metadata', 'troubleshoot') { $e.Add("query '$n': consent must be metadata or troubleshoot") }
    if ($isExport -and $consent -cne 'troubleshoot') { $e.Add("query '$n': an export needs consent troubleshoot") }
    $cols = @($q['columns'] | Where-Object { $null -ne $_ })
    if ($cols.Count -lt 1 -or $cols.Count -gt $K.InlineMaxColumns) { $e.Add("query '$n': 1 to $($K.InlineMaxColumns) columns") }
    foreach ($c in $cols) { if (-not (Test-SupportQueryIdentifier ([string]$c))) { $e.Add("query '$n': bad column '$c'") } }
    if (@($cols | Select-Object -Unique).Count -ne $cols.Count) { $e.Add("query '$n': a column repeats") }
    $params = $q['params']
    if ($null -ne $params -and $params -isnot [System.Collections.IDictionary]) { $e.Add("query '$n': params must be an object"); $params = $null }
    if ($params) {
      foreach ($pn in @($params.Keys)) {
        $pd = $params[$pn]
        if ([string]$pn -cnotmatch '^[A-Za-z][A-Za-z0-9_]{0,63}\z') { $e.Add("query '$n': bad param name '$pn'") }
        if ($pd -isnot [System.Collections.IDictionary]) { $e.Add("query '$n': param '$pn' is not an object"); continue }
        $t = [string]$pd['type']
        if ($t -cnotin 'string', 'guid', 'int', 'number', 'bool', 'datetime') { $e.Add("query '$n': param '$pn' has an unknown type '$t'") }
        if ($t -ceq 'string') {
          $ml = $pd['maxLength']
          if ($null -eq $ml -or [long]$ml -lt 1 -or [long]$ml -gt $K.MaxStringParam) { $e.Add("query '$n': string param '$pn' needs maxLength 1..$($K.MaxStringParam)") }
          if ($pd['pattern']) { try { [void][regex]::new("^(?:$($pd['pattern']))\z") } catch { $e.Add("query '$n': param '$pn' pattern does not compile") } }
        }
      }
    }
    foreach ($wh in @($q['where'] | Where-Object { $null -ne $_ })) {
      if ($wh -isnot [System.Collections.IDictionary]) { $e.Add("query '$n': a where item is not an object"); continue }
      if (-not (Test-SupportQueryIdentifier ([string]$wh['column']))) { $e.Add("query '$n': bad where column") }
      if ([string]$wh['op'] -cnotin '=', '<>', '<', '<=', '>', '>=', 'prefix') { $e.Add("query '$n': bad where op '$($wh['op'])'") }
      $wp = [string]$wh['param']
      if (-not $params -or @($params.Keys) -cnotcontains $wp) { $e.Add("query '$n': where names an undeclared param '$wp'") }
      elseif ([string]$wh['op'] -ceq 'prefix' -and [string]$params[$wp]['type'] -cne 'string') { $e.Add("query '$n': prefix needs a string param") }
    }
    foreach ($ob in @($q['orderBy'] | Where-Object { $null -ne $_ })) {
      if ($ob -isnot [System.Collections.IDictionary] -or -not (Test-SupportQueryIdentifier ([string]$ob['column']))) { $e.Add("query '$n': bad orderBy") }
    }
  }
  return , $e.ToArray()
}

function Read-SupportQueryPack {
  <#
  .SYNOPSIS
    Reads the query pack shipped INSIDE the product image, checks its SHA-256 against the value baked into the image (the
    product's own SHA256SUMS / build), parses it and checks its shape. Throws on any mismatch - the job then refuses 'query'.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Sha256)
  Set-StrictMode -Version 3.0
  $bytes = [System.IO.File]::ReadAllBytes($Path)
  $have = Get-SupportQuerySha256 -Bytes $bytes
  if ($have -cne $Sha256.Trim().ToLowerInvariant()) { throw "support-query: the query pack's SHA-256 ($have) is not the signed one" }
  # the helper's OWN strict parser: case-sensitive keys, a repeated key refused, no date guessing (ConvertFrom-Json is none of these)
  try { $pack = ConvertFrom-SupportQueryJsonBytes -Bytes $bytes } catch { throw 'support-query: the query pack is not strict JSON (a repeated key, a byte-order mark or a syntax error)' }
  if ($pack -isnot [System.Collections.IDictionary]) { throw 'support-query: the query pack is not a JSON object' }
  $errs = Test-SupportQueryPack -Pack $pack
  if ($errs.Count) { throw "support-query: the query pack is not valid: $($errs -join '; ')" }
  return $pack
}

function Get-SupportQueryPackQuery {
  param([System.Collections.IDictionary]$Pack, [string]$Name)
  foreach ($q in @($Pack['queries'])) { if ($q -is [System.Collections.IDictionary] -and [string]$q['name'] -ceq $Name) { return $q } }
  return $null
}

# ---------------------------------------------------------------------------------------------------------------- typed params
function Test-SupportQueryParams {
  <#
  .SYNOPSIS
    Checks the request's params against the pack query's declared types and caps. Returns @{ Ok; Reason; Bound } where Bound is
    the list of SQL parameters (@p_<name>, DbType, Size, Value). Unknown, missing-required, wrong-type, over-length, pattern-miss,
    control characters = not Ok (refusal 'params'). Values only ever become BOUND parameters, never SQL text.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Query, [AllowNull()][System.Collections.IDictionary]$Params)
  Set-StrictMode -Version 3.0
  $decl = $Query['params']; if ($null -eq $decl) { $decl = @{} }
  $declNames = @($decl.Keys | ForEach-Object { [string]$_ })
  $given = if ($null -eq $Params) { @{} } else { $Params }
  $bad = { param($why) return @{ Ok = $false; Reason = $why; Bound = @() } }
  foreach ($k in @($given.Keys)) { if ($declNames -cnotcontains [string]$k) { return (& $bad 'the request names a param the query does not declare') } }
  $bound = [System.Collections.Generic.List[object]]::new()
  foreach ($pn in $declNames) {
    $pd = $decl[$pn]
    $present = $false; $v = $null
    foreach ($k in @($given.Keys)) { if ([string]$k -ceq $pn) { $present = $true; $v = $given[$k] } }
    if (-not $present -or $null -eq $v) {
      if ($pd['required'] -eq $true) { return (& $bad "param '$pn' is required") }
      $bound.Add(@{ Name = "@p_$pn"; DbType = (Get-SupportQueryDbType $pd); Size = (Get-SupportQueryParamSize $pd); Value = $null })
      continue
    }
    $t = [string]$pd['type']
    $value = $null
    switch ($t) {
      'string' {
        if ($v -isnot [string]) { return (& $bad "param '$pn' must be a string") }
        $max = [long]$pd['maxLength']; $min = if ($null -ne $pd['minLength']) { [long]$pd['minLength'] } else { 1 }
        if ($v.Length -gt $max -or $v.Length -lt $min) { return (& $bad "param '$pn' length must be $min..$max") }
        if ($v -match '\p{Cc}') { return (& $bad "param '$pn' holds a control character") }
        if ($pd['pattern']) {
          try { $ok = [regex]::IsMatch($v, "^(?:$($pd['pattern']))\z", [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, [timespan]::FromMilliseconds(200)) }
          catch { $ok = $false }
          if (-not $ok) { return (& $bad "param '$pn' does not match its pattern") }
        }
        $value = $v
      }
      'guid' {
        $g = [guid]::Empty
        if ($v -isnot [string] -or -not [guid]::TryParseExact($v, 'D', [ref]$g)) { return (& $bad "param '$pn' must be a GUID") }
        $value = $g
      }
      'int' {
        if ($v -isnot [decimal] -or [decimal]::Truncate($v) -ne $v -or $v -gt [long]::MaxValue -or $v -lt [long]::MinValue) { return (& $bad "param '$pn' must be an integer") }
        $value = [long]$v
        if ($null -ne $pd['min'] -and $value -lt [long]$pd['min']) { return (& $bad "param '$pn' is below its minimum") }
        if ($null -ne $pd['max'] -and $value -gt [long]$pd['max']) { return (& $bad "param '$pn' is above its maximum") }
      }
      'number' {
        if ($v -isnot [decimal]) { return (& $bad "param '$pn' must be a number") }
        $value = [decimal]$v
        if ($null -ne $pd['min'] -and $value -lt [decimal]$pd['min']) { return (& $bad "param '$pn' is below its minimum") }
        if ($null -ne $pd['max'] -and $value -gt [decimal]$pd['max']) { return (& $bad "param '$pn' is above its maximum") }
      }
      'bool' { if ($v -isnot [bool]) { return (& $bad "param '$pn' must be true or false") }; $value = [bool]$v }
      'datetime' {
        $dto = [DateTimeOffset]::MinValue
        if ($v -isnot [string] -or $v -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?Z\z' -or
          -not [DateTimeOffset]::TryParse($v, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
          return (& $bad "param '$pn' must be an ISO UTC time (...Z)")
        }
        $value = $dto.UtcDateTime
      }
      default { return (& $bad "param '$pn' has an unknown type") }
    }
    $bound.Add(@{ Name = "@p_$pn"; DbType = (Get-SupportQueryDbType $pd); Size = (Get-SupportQueryParamSize $pd); Value = $value })
  }
  return @{ Ok = $true; Reason = $null; Bound = $bound.ToArray() }
}

function Get-SupportQueryDbType {
  param($Decl)
  switch ([string]$Decl['type']) { 'string' { 'String' } 'guid' { 'Guid' } 'int' { 'Int64' } 'number' { 'Decimal' } 'bool' { 'Boolean' } 'datetime' { 'DateTime2' } default { 'String' } }
}
function Get-SupportQueryParamSize { param($Decl) if ([string]$Decl['type'] -ceq 'string') { return [int]$Decl['maxLength'] } return 0 }

# ---------------------------------------------------------------------------------------------------------------- the SQL
function Get-SupportQuerySql {
  <#
  .SYNOPSIS
    The ONE query's SQL text, built ONLY from the signed pack: SELECT TOP (@sq_top) <pack columns> FROM [<p>supportread].[<view>]
    WHERE <pack filters on bound @p_ params> ORDER BY <pack order> [OPTION (MAXDOP 1) for an export]. Nothing of the request's
    text is ever in it - values are bound parameters. A prefix filter binds its OWN parameter @pl_<name> (LIKE's wildcards
    escaped, sized for the escaped length: up to 3 x maxLength), so an '=' filter on the same param keeps the plain value in
    @p_<name>. Returns @{ Text; Parameters }.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Pack, [Parameter(Mandatory)][System.Collections.IDictionary]$Query,
    [object[]]$Bound = @(), [Parameter(Mandatory)][long]$Top, [switch]$Export
  )
  Set-StrictMode -Version 3.0
  $nameRx = '^[A-Za-z][A-Za-z0-9_]{0,63}\z'
  $schema = [string]$Pack['viewSchema']; $view = [string]$Query['view']
  foreach ($id in @($schema, $view)) { if (-not (Test-SupportQueryIdentifier $id)) { throw "support-query: '$id' is not an identifier" } }
  $cols = foreach ($c in @($Query['columns'])) { if (-not (Test-SupportQueryIdentifier ([string]$c))) { throw "support-query: bad column" }; "[$c]" }
  $sb = [System.Text.StringBuilder]::new()
  [void]$sb.Append("SELECT TOP (@sq_top) $($cols -join ', ') FROM [$schema].[$view]")
  $conds = [System.Collections.Generic.List[string]]::new()
  $optional = @{}
  foreach ($pn in @(if ($Query['params']) { $Query['params'].Keys })) { $optional[[string]$pn] = -not ($Query['params'][$pn]['required'] -eq $true) }
  $prefixNames = [System.Collections.Generic.List[string]]::new()
  foreach ($wh in @($Query['where'] | Where-Object { $null -ne $_ })) {
    $col = [string]$wh['column']; $op = [string]$wh['op']; $pn = [string]$wh['param']
    if (-not (Test-SupportQueryIdentifier $col) -or $op -cnotin '=', '<>', '<', '<=', '>', '>=', 'prefix') { throw 'support-query: bad where' }
    if ($pn -cnotmatch $nameRx) { throw 'support-query: bad param name in the pack' }
    if ($op -ceq 'prefix') {
      $p = "@pl_$pn"; if (-not $prefixNames.Contains($pn)) { $prefixNames.Add($pn) }
      $expr = "[$col] LIKE $p + N'%'"
    } else { $p = "@p_$pn"; $expr = "[$col] $op $p" }
    if ($optional[$pn]) { $expr = "($p IS NULL OR $expr)" }
    $conds.Add($expr)
  }
  if ($conds.Count) { [void]$sb.Append(' WHERE ').Append($conds -join ' AND ') }
  $order = foreach ($ob in @($Query['orderBy'] | Where-Object { $null -ne $_ })) {
    $oc = [string]$ob['column']; if (-not (Test-SupportQueryIdentifier $oc)) { throw 'support-query: bad orderBy' }
    "[$oc]$(if ($ob['desc'] -eq $true) { ' DESC' } else { ' ASC' })"
  }
  if (@($order).Count) { [void]$sb.Append(' ORDER BY ').Append(@($order) -join ', ') }
  if ($Export) { [void]$sb.Append(' OPTION (MAXDOP 1)') }
  $params = [System.Collections.Generic.List[object]]::new()
  $params.Add(@{ Name = '@sq_top'; DbType = 'Int64'; Size = 0; Value = [long]$Top })
  foreach ($b in $Bound) {
    if ([string]$b.Name -cnotmatch '^@p_[A-Za-z][A-Za-z0-9_]{0,63}\z') { throw 'support-query: bad bound param name' }
    $params.Add(@{ Name = $b.Name; DbType = $b.DbType; Size = $b.Size; Value = $b.Value })
  }
  # a prefix filter's own parameter: LIKE's wildcards escaped (the request can never widen it); each character may become 3
  foreach ($pn in $prefixNames) {
    $b = @($Bound | Where-Object { [string]$_.Name -ceq "@p_$pn" })
    if ($b.Count -ne 1 -or [string]$b[0].DbType -cne 'String') { throw 'support-query: a prefix filter needs one bound string param' }
    $v = $b[0].Value
    if ($v -is [string]) { $v = $v.Replace('[', '[[]').Replace('%', '[%]').Replace('_', '[_]') }
    $size = if ([int]$b[0].Size -gt 0) { 3 * [int]$b[0].Size + 1 } else { 0 }
    if ($v -is [string] -and $size -gt 0 -and $v.Length -gt $size) { throw 'support-query: the escaped prefix does not fit its parameter' }
    $params.Add(@{ Name = "@pl_$pn"; DbType = 'String'; Size = $size; Value = $v })
  }
  return @{ Text = $sb.ToString(); Parameters = $params.ToArray() }
}

# ---------------------------------------------------------------------------------------------------------------- verification
function ConvertFrom-SupportQueryInput {
  # the job input { envelopeB64, signature, keyId } from a JSON string, a hashtable or an object
  param($Request)
  if ($Request -is [string]) {
    try { $Request = ConvertFrom-SupportQueryJsonBytes -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Request)) } catch { $Request = $null }
  }
  return @{
    envelopeB64 = [string](Get-SupportQueryMember $Request 'envelopeB64')
    signature   = [string](Get-SupportQueryMember $Request 'signature')
    keyId       = [string](Get-SupportQueryMember $Request 'keyId')
  }
}

function Get-SupportQueryUnverifiedRequestId {
  # ONLY to address a refusal: the requestId read from an envelope that did NOT verify (Invardia accepts a post only for a
  # requestId naming this install, so a forged id is harmless). $null when there is none.
  param([byte[]]$EnvelopeBytes)
  if (-not $EnvelopeBytes) { return $null }
  try {
    $e = ConvertFrom-SupportQueryJsonBytes -Bytes $EnvelopeBytes
    if ($e -is [System.Collections.IDictionary] -and $e.ContainsKey('requestId')) {
      $g = [guid]::Empty
      if ($e['requestId'] -is [string] -and [guid]::TryParseExact($e['requestId'], 'D', [ref]$g)) { return $g.ToString('D') }
    }
  } catch { }
  return $null
}

function Test-SupportQueryRequest {
  <#
  .SYNOPSIS
    Verifies a support request in point 2's order and STOPS at the first failure: signature + keyId (the pinned support-request
    key, never the update key) -> schema -> own product / environmentId / installId / jobName -> expiry -> query in the pack ->
    params -> consent against the install's recorded level. The nonce is NOT checked here: it is checked last, by the journal
    procedure inside the query's transaction (Invoke-SupportQueryRequest).
    Returns @{ Ok; Refused (code); Reason; RequestId; Trusted (signature, schema and scope passed); Envelope; Query; Bound; Mode }.
  .PARAMETER Install
    This job's own identity: @{ product; environmentId; installId; jobName }.
  .PARAMETER ConsentLevel
    The install's OWN recorded SUPPORT-ACCESS-1 level (what its updater keeps): 'off' | 'metadata' | 'troubleshoot' | $null.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Request,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Install,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Pack,
    [AllowNull()][AllowEmptyString()][string]$ConsentLevel,
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
  )
  Set-StrictMode -Version 3.0
  $K = $script:SupportQueryConst
  $r = @{ Ok = $false; Refused = $null; Reason = $null; RequestId = $null; Trusted = $false; Envelope = $null; Query = $null; Bound = @(); Mode = $null }
  $refuse = { param($code, $why) $r.Refused = $code; $r.Reason = $why; return $r }

  # ---- 1. signature + keyId: the pinned support-request key ONLY
  $pinned = Get-SupportQueryPinnedKey
  $in = ConvertFrom-SupportQueryInput $Request
  $envBytes = ConvertFrom-SupportQueryBase64 $in.envelopeB64
  $r.RequestId = Get-SupportQueryUnverifiedRequestId -EnvelopeBytes $envBytes
  # the keys come ONLY from the pinned block (Get-SupportQueryPinnedKey) - no parameter, no environment variable can replace them
  $kid = $pinned.SupportRequestKeyId
  $pem = $pinned.SupportRequestKeyPem
  $updateIds = @(@($pinned.UpdateKeyIds) | Where-Object { $_ })
  $updatePems = @(@($pinned.UpdateKeyPems) | Where-Object { $_ })
  $changeIds = @(@(Get-SupportQueryMember $pinned 'SupportChangeKeyIds') | Where-Object { $_ })
  if ($updateIds -ccontains $in.keyId) { return (& $refuse 'keyId' 'the request names the UPDATE key - a support request is never accepted under it') }
  if ($changeIds -ccontains $in.keyId) { return (& $refuse 'keyId' 'the request names the SUPPORT-CHANGE key - a support query is never accepted under it') }
  if ([string]::IsNullOrWhiteSpace($pem) -or [string]::IsNullOrWhiteSpace($kid) -or $kid -clike 'PLACEHOLDER*') {
    return (& $refuse 'keyId' 'no support-request key is pinned in this helper version')
  }
  # the update key's public half must be PINNED in this file too, else the update-key refusal could not be proven: fail closed.
  if ($updatePems.Count -eq 0) { return (& $refuse 'keyId' 'no update-key public half is pinned - the helper fails closed') }
  if ($updateIds -ccontains $kid) { throw 'support-query: the pinned support-request key id is an update key id - a broken copy of the helper' }
  if ([string]::IsNullOrEmpty($in.keyId) -or $in.keyId -cne $kid) { return (& $refuse 'keyId' 'the request is not signed with the pinned support-request key') }
  $rsa = [System.Security.Cryptography.RSA]::Create()
  try {
    try { $rsa.ImportFromPem($pem) } catch { throw "support-query: the pinned support-request key does not read as a public key PEM" }
    $spki = ConvertTo-SupportQueryHex $rsa.ExportSubjectPublicKeyInfo()
    foreach ($up in $updatePems) {
      $u = [System.Security.Cryptography.RSA]::Create()
      try { $u.ImportFromPem($up); if ((ConvertTo-SupportQueryHex $u.ExportSubjectPublicKeyInfo()) -ceq $spki) { throw 'support-query: the pinned support-request key IS the update key - refused' } }
      finally { $u.Dispose() }
    }
    $sig = ConvertFrom-SupportQueryBase64 $in.signature
    if ($null -eq $envBytes -or $null -eq $sig) { return (& $refuse 'signature' 'the envelope or the signature is not base64') }
    $ok = $false
    try { $ok = $rsa.VerifyData([byte[]]$envBytes, [byte[]]$sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) } catch { $ok = $false }
    if (-not $ok) { return (& $refuse 'signature' 'the signature does not verify with the pinned support-request key') }
  } finally { $rsa.Dispose() }

  # ---- 2. schema (a closed field set; never a manifest)
  $e = $null
  try { $e = ConvertFrom-SupportQueryJsonBytes -Bytes $envBytes } catch { return (& $refuse 'schema' 'the envelope is not JSON (or repeats a key)') }
  if ($e -isnot [System.Collections.IDictionary]) { return (& $refuse 'schema' 'the envelope is not a JSON object') }
  $fields = 'schema', 'requestId', 'product', 'environmentId', 'installId', 'jobName', 'query', 'params', 'reason', 'ticket', 'consentRequired', 'issuedAt', 'expiresAt', 'nonce'
  if ([string]$(if ($e.ContainsKey('schema')) { $e['schema'] }) -cne $K.Schema) { return (& $refuse 'schema' "schema is not '$($K.Schema)'") }
  foreach ($f in $fields) { if (-not $e.ContainsKey($f)) { return (& $refuse 'schema' "the envelope has no '$f'") } }
  foreach ($f in $e.Keys) { if ($fields -cnotcontains $f) { return (& $refuse 'schema' 'the envelope has a field outside the closed field set') } }
  foreach ($f in $fields) { if ($f -ne 'params' -and $e[$f] -isnot [string]) { return (& $refuse 'schema' "'$f' is not a string") } }
  if ($e['params'] -isnot [System.Collections.IDictionary]) { return (& $refuse 'schema' "'params' is not an object") }
  $g = [guid]::Empty
  if (-not [guid]::TryParseExact($e['requestId'], 'D', [ref]$g)) { return (& $refuse 'schema' 'requestId is not a uuid') }
  if ($e['nonce'] -cnotmatch '^[0-9a-f]{32}\z') { return (& $refuse 'schema' 'nonce is not 32 lower-case hex') }
  if ($e['consentRequired'] -cnotin 'metadata', 'troubleshoot') { return (& $refuse 'schema' 'consentRequired is not metadata or troubleshoot') }
  if ($e['reason'].Length -lt 1 -or $e['reason'].Length -gt $K.MaxReason -or $e['reason'] -match '\p{Cc}') { return (& $refuse 'schema' "reason must be 1..$($K.MaxReason) characters of plain text") }
  if ($e['ticket'] -cnotmatch '^SUP-[A-Za-z0-9][A-Za-z0-9-]{0,59}\z') { return (& $refuse 'schema' "ticket is not 'SUP-...'") }
  if ($e['query'].Length -lt 1 -or $e['query'].Length -gt 128) { return (& $refuse 'schema' 'query is not a pack name') }
  $times = @{}
  foreach ($f in 'issuedAt', 'expiresAt') {
    $dto = [DateTimeOffset]::MinValue
    if ($e[$f] -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z\z' -or
      -not [DateTimeOffset]::TryParse($e[$f], [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
      return (& $refuse 'schema' "$f is not an ISO UTC time")
    }
    $times[$f] = $dto
  }
  $r.RequestId = $g.ToString('D')
  $r.Envelope = $e

  # ---- 3. scope: its OWN product, environment, install AND job name
  if ($e['product'] -cne [string]$Install['product']) { return (& $refuse 'scope' 'the request names another product') }
  if (-not [string]::Equals($e['environmentId'], [string]$Install['environmentId'], [StringComparison]::OrdinalIgnoreCase) -or [string]::IsNullOrEmpty([string]$Install['environmentId'])) { return (& $refuse 'scope' 'the request names another environment') }
  if (-not [string]::Equals($e['installId'], [string]$Install['installId'], [StringComparison]::OrdinalIgnoreCase) -or [string]::IsNullOrEmpty([string]$Install['installId'])) { return (& $refuse 'scope' 'the request names another install') }
  $ownJob = $K.JobNameFormat -replace '\{product\}', [string]$Install['product']
  # this job's own name is never empty and is always caj-<product>-support-query (a misconfigured job serves nothing)
  if ([string]::IsNullOrEmpty([string]$Install['jobName']) -or [string]$Install['jobName'] -cne $ownJob) { return (& $refuse 'scope' "this job's own jobName is not '$ownJob'") }
  if ($e['jobName'] -cne [string]$Install['jobName']) { return (& $refuse 'scope' 'the request names another job') }
  if ([string]$Pack['product'] -cne [string]$Install['product']) { throw "support-query: the pack is for '$($Pack['product'])', this job is '$($Install['product'])'" }
  $r.Trusted = $true

  # ---- 4. expiry
  $issued = $times['issuedAt']; $expires = $times['expiresAt']
  if ($expires -le $issued) { return (& $refuse 'expired' 'expiresAt is not after issuedAt') }
  if (($expires - $issued).TotalSeconds -gt $K.RequestValidityMaxSec) { return (& $refuse 'expired' 'the request is valid for more than 15 minutes') }
  if (($issued - $Now).TotalSeconds -gt $K.ClockSkewSec) { return (& $refuse 'expired' 'issuedAt is in the future') }
  if ($Now -gt $expires) { return (& $refuse 'expired' 'the request has expired') }

  # ---- 5. the query is in the signed pack
  $q = Get-SupportQueryPackQuery -Pack $Pack -Name $e['query']
  if ($null -eq $q) { return (& $refuse 'query' 'the requested query is not in the pack') }
  $r.Query = $q
  $r.Mode = if ($q['export'] -eq $true) { 'export' } else { 'inline' }

  # ---- 6. typed, capped params
  $pc = Test-SupportQueryParams -Query $q -Params $e['params']
  if (-not $pc.Ok) { return (& $refuse 'params' $pc.Reason) }
  $r.Bound = $pc.Bound

  # ---- 7. consent: the request may not ask for less than the query needs, nor more than the install's recorded level
  $levels = @($K.ConsentLevels)
  if ([array]::IndexOf($levels, $e['consentRequired']) -lt [array]::IndexOf($levels, [string]$q['consent'])) { return (& $refuse 'consent' "the query needs '$($q['consent'])'") }
  if ($r.Mode -eq 'export' -and $e['consentRequired'] -cne 'troubleshoot') { return (& $refuse 'consent' "an export needs 'troubleshoot'") }
  if (-not (Test-SupportQueryConsent -Recorded $ConsentLevel -Required $e['consentRequired'])) { return (& $refuse 'consent' 'the install''s recorded support level is below the request, or off / not known') }

  # ---- 8. the nonce: next, through the journal procedure
  $r.Ok = $true
  return $r
}

function Test-SupportChangeSignature {
  <#
  .SYNOPSIS
    SUPPORT-CHANGE-SIGNED-1 point 5, its FIRST step only: the signed request { envelopeB64, signature, keyId } verifies with
    the pinned support-change key its keyId NAMES (one of the one or two pinned support-change kids). An unknown kid, the
    update key's kid or the support-query key's kid is refused 'keyId'; a signature that does not verify with the named key is
    refused 'signature'. The product's engine then checks the rest of point 5 / 6 itself (schema, install, expiry, action +
    target, bodySha256, ticket, consent, nonce) on EnvelopeBytes - this function reads nothing in the envelope.
    Returns @{ Ok; Refused ('keyId' | 'signature' | $null); Reason; KeyId (the verified kid); EnvelopeBytes (on Ok) }.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Request)
  Set-StrictMode -Version 3.0
  $r = @{ Ok = $false; Refused = $null; Reason = $null; KeyId = $null; EnvelopeBytes = $null }
  $refuse = { param($code, $why) $r.Refused = $code; $r.Reason = $why; return $r }
  $pinned = Get-SupportQueryPinnedKey
  $in = ConvertFrom-SupportQueryInput $Request
  $ids = @(Get-SupportQueryMember $pinned 'SupportChangeKeyIds')
  $pems = @(Get-SupportQueryMember $pinned 'SupportChangeKeyPems')
  $updateIds = @(@($pinned.UpdateKeyIds) | Where-Object { $_ })
  if ($ids.Count -eq 0 -or $ids.Count -ne $pems.Count) { return (& $refuse 'keyId' 'no support-change key is pinned in this helper version') }
  if ($updateIds -ccontains $in.keyId) { return (& $refuse 'keyId' 'the request names the UPDATE key - a change request is never accepted under it') }
  if ($in.keyId -ceq [string]$pinned.SupportRequestKeyId) { return (& $refuse 'keyId' 'the request names the SUPPORT-QUERY key - a change request is never accepted under it') }
  $i = [array]::IndexOf([string[]]$ids, $in.keyId)
  if ([string]::IsNullOrEmpty($in.keyId) -or $i -lt 0) { return (& $refuse 'keyId' 'the request names no pinned support-change key') }
  $envBytes = ConvertFrom-SupportQueryBase64 $in.envelopeB64
  $sig = ConvertFrom-SupportQueryBase64 $in.signature
  if ($null -eq $envBytes -or $null -eq $sig) { return (& $refuse 'signature' 'the envelope or the signature is not base64') }
  $rsa = [System.Security.Cryptography.RSA]::Create()
  try {
    try { $rsa.ImportFromPem([string]$pems[$i]) } catch { return (& $refuse 'keyId' 'the pinned support-change key does not read as a public key PEM') }
    $ok = $false
    try { $ok = $rsa.VerifyData([byte[]]$envBytes, [byte[]]$sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) } catch { $ok = $false }
    if (-not $ok) { return (& $refuse 'signature' 'the signature does not verify with the support-change key it names') }
  } finally { $rsa.Dispose() }
  $r.Ok = $true; $r.KeyId = $in.keyId; $r.EnvelopeBytes = $envBytes
  return $r
}

# ---------------------------------------------------------------------------------------------------------------- export gate
function Test-SupportQueryExportGate {
  <#
  .SYNOPSIS
    The export's load + consistency decisions; returns $null (go) or the refusal code. Unknown ($null) = refused (fails closed).
    busy: a data-writing run or step in progress, another export running on this install, or an offHoursOnly query inside the
    install's business hours. isolation: neither READ_COMMITTED_SNAPSHOT on nor SNAPSHOT allowed.
    Returns @{ Refused; Reason; Isolation ('ReadCommitted' under RCSI | 'Snapshot') }.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Query,
    [AllowNull()][Nullable[bool]]$DataWriteInProgress, [AllowNull()][Nullable[bool]]$ExportInProgress,
    [AllowNull()][Nullable[bool]]$InBusinessHours, [AllowNull()][System.Collections.IDictionary]$IsolationState
  )
  Set-StrictMode -Version 3.0
  $res = @{ Refused = $null; Reason = $null; Isolation = $null }
  if ($Query['export'] -ne $true) { $res.Refused = 'query'; $res.Reason = 'not an export query'; return $res }
  if ($DataWriteInProgress -ne $false) { $res.Refused = 'busy'; $res.Reason = 'a data-writing run is in progress (or not known) - retry after the run'; return $res }
  if ($ExportInProgress -ne $false) { $res.Refused = 'busy'; $res.Reason = 'another export is running on this install (or not known)'; return $res }
  if ($Query['offHoursOnly'] -eq $true -and $InBusinessHours -ne $false) { $res.Refused = 'busy'; $res.Reason = 'this export runs outside business hours only'; return $res }
  $rcsi = $IsolationState -and $IsolationState['ReadCommittedSnapshot'] -eq $true
  $snap = $IsolationState -and $IsolationState['SnapshotAllowed'] -eq $true
  if ($rcsi) { $res.Isolation = 'ReadCommitted' } elseif ($snap) { $res.Isolation = 'Snapshot' }
  else { $res.Refused = 'isolation'; $res.Reason = 'the database has neither READ_COMMITTED_SNAPSHOT nor SNAPSHOT isolation' }
  return $res
}

# ---------------------------------------------------------------------------------------------------------------- export file
function New-SupportQueryExportWriter {
  <# .SYNOPSIS Opens the streamed gzip JSON-lines file (rows never held in memory) with its row and byte caps. #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path, [long]$MaxRows = $script:SupportQueryConst.ExportMaxRows, [long]$MaxBytes = $script:SupportQueryConst.ExportMaxBytes)
  Set-StrictMode -Version 3.0
  $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  $gz = [System.IO.Compression.GZipStream]::new($fs, [System.IO.Compression.CompressionLevel]::Optimal, $false)
  return @{ Path = $Path; File = $fs; Gzip = $gz; MaxRows = $MaxRows; MaxBytes = $MaxBytes; Rows = [long]0; Pending = [long]0; Truncated = $false; Closed = $false }
}

function Add-SupportQueryExportRow {
  <#
  .SYNOPSIS
    Writes one JSON line; $false (and Truncated) when the row or byte cap stops the file. The byte cap is on the gzip FILE: the
    bound is the bytes already written + the uncompressed bytes still inside the compressor (deflate never grows data by more
    than a few bytes per block) + a fixed margin; near the cap the compressor is flushed so the bound is exact.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][hashtable]$Writer, [Parameter(Mandatory)][string]$Line)
  Set-StrictMode -Version 3.0
  if ($Writer.Rows -ge $Writer.MaxRows) { $Writer.Truncated = $true; return $false }
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($Line + "`n")
  $bound = { $Writer.File.Position + $Writer.Pending + $bytes.Length + 1024 + [long](($Writer.Pending + $bytes.Length) / 1000) }
  if ((& $bound) -gt $Writer.MaxBytes -and $Writer.Pending -gt 0) { $Writer.Gzip.Flush(); $Writer.Pending = 0 }
  if ((& $bound) -gt $Writer.MaxBytes) { $Writer.Truncated = $true; return $false }
  $Writer.Gzip.Write($bytes, 0, $bytes.Length)
  $Writer.Pending = $Writer.Pending + $bytes.Length
  $Writer.Rows = $Writer.Rows + 1
  return $true
}

function Close-SupportQueryExportWriter {
  <# .SYNOPSIS Closes the file; returns @{ Path; RowCount; Bytes; Sha256 (of the whole gzip file); Truncated }. #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][hashtable]$Writer)
  Set-StrictMode -Version 3.0
  if (-not $Writer.Closed) { $Writer.Gzip.Dispose(); $Writer.File.Dispose(); $Writer.Closed = $true }
  $len = ([System.IO.FileInfo]::new($Writer.Path)).Length
  return @{ Path = $Writer.Path; RowCount = $Writer.Rows; Bytes = [long]$len; Sha256 = (Get-SupportQuerySha256 -Path $Writer.Path); Truncated = [bool]$Writer.Truncated }
}

function Remove-SupportQueryExportFile {
  param($Writer, [string]$Path)
  if ($Writer -and -not $Writer.Closed) { try { $Writer.Gzip.Dispose() } catch { }; try { $Writer.File.Dispose() } catch { }; $Writer.Closed = $true }
  $p = if ($Path) { $Path } elseif ($Writer) { $Writer.Path } else { $null }
  if ($p -and [System.IO.File]::Exists($p)) { [System.IO.File]::Delete($p) }
}

# ---------------------------------------------------------------------------------------------------------------- the journal
function Get-SupportQueryJournalParameter {
  param($Verified, [string]$Phase, [string]$Outcome, [long]$Rows, [long]$Bytes, [AllowNull()][string]$ResultHash, [AllowNull()][string]$JobExecution)
  $e = $Verified.Envelope
  return @(
    @{ Name = '@RequestId'; DbType = 'Guid'; Size = 0; Value = [guid]$e['requestId'] }
    @{ Name = '@Nonce'; DbType = 'AnsiStringFixedLength'; Size = 32; Value = [string]$e['nonce'] }
    @{ Name = '@Phase'; DbType = 'AnsiString'; Size = 8; Value = $Phase }
    @{ Name = '@QueryName'; DbType = 'String'; Size = 128; Value = [string]$e['query'] }
    @{ Name = '@Ticket'; DbType = 'String'; Size = 64; Value = [string]$e['ticket'] }
    @{ Name = '@Reason'; DbType = 'String'; Size = 200; Value = [string]$e['reason'] }
    @{ Name = '@ConsentLevel'; DbType = 'AnsiString'; Size = 16; Value = [string]$e['consentRequired'] }
    @{ Name = '@Rows'; DbType = 'Int64'; Size = 0; Value = $Rows }
    @{ Name = '@Bytes'; DbType = 'Int64'; Size = 0; Value = $Bytes }
    @{ Name = '@ResultHash'; DbType = 'AnsiStringFixedLength'; Size = 64; Value = $(if ($ResultHash) { $ResultHash } else { $null }) }
    @{ Name = '@Outcome'; DbType = 'AnsiString'; Size = 32; Value = $Outcome }
    @{ Name = '@JobExecution'; DbType = 'String'; Size = 128; Value = $(if ($JobExecution) { $JobExecution } else { $null }) }
  )
}

function Invoke-SupportQueryJournal {
  param([scriptblock]$Sql, $Verified, [System.Collections.IDictionary]$Pack, [string]$Phase, [string]$Outcome, [long]$Rows = 0, [long]$Bytes = 0,
    [string]$ResultHash, [string]$JobExecution, [long]$TimeoutSeconds)
  $proc = "[$([string]$Pack['viewSchema'])].[$($script:SupportQueryConst.JournalProcedure)]"
  [void](& $Sql @{ Op = 'Journal'; Procedure = $proc; TimeoutSeconds = $TimeoutSeconds
      Parameters = (Get-SupportQueryJournalParameter -Verified $Verified -Phase $Phase -Outcome $Outcome -Rows $Rows -Bytes $Bytes -ResultHash $ResultHash -JobExecution $JobExecution) })
}

function Write-SupportQueryRefusalJournal {
  # a refusal of a request that IS signed and IS for this install still gets the install's own audit row (outcome refused-<code>,
  # zero rows) - in its own transaction; a seen nonce here is fine (the request is refused either way). -Phase 'final' when an
  # export already claimed the nonce (its claim row stays; this is its closing row)
  # Returns 'written' (this row is in), 'nonce' (a seen nonce), 'final-exists' (phase 'final': the request's final row is
  # already there - the procedure's 50004, so this call is also the re-read of whether a final commit landed) or 'failed'.
  param([scriptblock]$Sql, $Verified, [System.Collections.IDictionary]$Pack, [string]$Code, [string]$Phase = 'single', [string]$JobExecution, [long]$TimeoutSeconds)
  try {
    [void](& $Sql @{ Op = 'Begin'; Isolation = 'ReadCommitted' })
    Invoke-SupportQueryJournal -Sql $Sql -Verified $Verified -Pack $Pack -Phase $Phase -Outcome "refused-$Code" -JobExecution $JobExecution -TimeoutSeconds $TimeoutSeconds
    [void](& $Sql @{ Op = 'Commit' })
    return 'written'
  } catch {
    $err = $_
    try { [void](& $Sql @{ Op = 'Rollback' }) } catch { }
    if (Test-SupportQueryFinalExistsError $err) { return 'final-exists' }
    if (Test-SupportQueryNonceError $err) { return 'nonce' }
    return 'failed'
  }
}

function Test-SupportQueryFinalExistsError {
  # the journal procedure's 'this request already has its final row' (THROW 50004), anywhere in the chain
  param($ErrorObject)
  $ex = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception } else { $ErrorObject }
  while ($null -ne $ex) {
    $n = $ex.PSObject.Properties['Number']
    if ($n -and "$($n.Value)" -eq '50004') { return $true }
    if ([string]$ex.Message -match 'already has its final row') { return $true }
    $ex = $ex.InnerException
  }
  return $false
}

function Test-SupportQuerySchemaName {
  # a schema name the helper renders into its T-SQL: a plain identifier only
  param([string]$Name)
  return ($Name -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z')
}

function Get-SupportQueryJournalProcedureText {
  <#
  .SYNOPSIS
    The EXACT text of <p>supportread.usp_SupportQueryJournal that every product deploys (point 3 b) - only the two schema names
    differ: the read schema '<product>supportread' and the base schema. EXECUTE AS OWNER, INSERT-only into the two journal
    tables, fixed typed params, no dynamic SQL, ONE transaction for nonce + audit row, THROW 50001 on a nonce already seen.
    Phases: 'single' (inline: nonce + the audit row with rows / bytes / hash), 'claim' (export: nonce + 'export-started'),
    'final' (export: the audit row with rows / bytes / hash, only for a nonce this requestId claimed).
    The ownership read-back compares the deployed definition to THIS text (Test-SupportQueryOwnership): any difference is refused.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Product, [string]$BaseSchema = 'dbo')
  Set-StrictMode -Version 3.0
  if ($Product -cnotmatch '^[a-z]{2,8}\z') { throw 'support-query: product must be 2-8 lower-case letters' }
  $rs = "$($Product)supportread"; $bs = $BaseSchema
  if (-not (Test-SupportQuerySchemaName $rs) -or -not (Test-SupportQuerySchemaName $bs)) { throw 'support-query: a schema name is not a plain identifier' }
  $text = @"
CREATE OR ALTER PROCEDURE [$rs].[usp_SupportQueryJournal]
  @RequestId    uniqueidentifier,
  @Nonce        char(32),
  @Phase        varchar(8),
  @QueryName    nvarchar(128),
  @Ticket       nvarchar(64),
  @Reason       nvarchar(200),
  @ConsentLevel varchar(16),
  @Rows         bigint,
  @Bytes        bigint,
  @ResultHash   char(64),
  @Outcome      varchar(32),
  @JobExecution nvarchar(128)
WITH EXECUTE AS OWNER
AS
BEGIN
  SET NOCOUNT ON;
  SET XACT_ABORT ON;
  IF @RequestId IS NULL OR @Nonce IS NULL OR LEN(@Nonce) <> 32 OR @Nonce COLLATE Latin1_General_BIN2 LIKE '%[^0-9a-f]%'
     OR @Phase IS NULL OR @Phase NOT IN ('single', 'claim', 'final') OR @QueryName IS NULL OR @Ticket IS NULL OR @Reason IS NULL
     OR @ConsentLevel IS NULL OR @ConsentLevel NOT IN ('metadata', 'troubleshoot') OR @Rows IS NULL OR @Rows < 0
     OR @Bytes IS NULL OR @Bytes < 0 OR @Outcome IS NULL
    THROW 50002, 'support-query journal: a parameter is out of shape', 1;
  BEGIN TRANSACTION;
  IF @Phase IN ('single', 'claim')
  BEGIN
    IF EXISTS (SELECT 1 FROM [$bs].[SupportQueryNonce] WITH (UPDLOCK, HOLDLOCK) WHERE Nonce = @Nonce)
      THROW 50001, 'support-query nonce already seen', 1;
    INSERT INTO [$bs].[SupportQueryNonce] (Nonce, RequestId) VALUES (@Nonce, @RequestId);
  END
  ELSE
  BEGIN
    IF NOT EXISTS (SELECT 1 FROM [$bs].[SupportQueryNonce] WITH (UPDLOCK, HOLDLOCK) WHERE Nonce = @Nonce AND RequestId = @RequestId)
      THROW 50003, 'support-query journal: a final row without its claim', 1;
    IF EXISTS (SELECT 1 FROM [$bs].[SupportQueryAudit] WITH (UPDLOCK, HOLDLOCK) WHERE Nonce = @Nonce AND Phase = 'final')
      THROW 50004, 'support-query journal: this request already has its final row', 1;
  END
  INSERT INTO [$bs].[SupportQueryAudit] (RequestId, Nonce, Phase, QueryName, Ticket, Reason, ConsentLevel, RowsRead, Bytes, ResultHash, Outcome, JobExecution)
  VALUES (@RequestId, @Nonce, @Phase, @QueryName, @Ticket, @Reason, @ConsentLevel, @Rows, @Bytes, @ResultHash, @Outcome, @JobExecution);
  COMMIT TRANSACTION;
END
"@
  return $text.Replace("`r`n", "`n")
}

function Get-SupportQueryJournalTableShape {
  <#
  .SYNOPSIS
    The two journal tables' FULL shape as the helper ships them, one line per item, sorted ordinal - exactly the lines the
    read-back query (Get-SupportQueryOwnershipSql .Tables) returns for a correct deploy:
      object|<table>|<sys.objects type>                       (must be U: a real user table - never a view / synonym)
      ledger|<table>|APPEND_ONLY_LEDGER_TABLE                  (SQL ledger: no principal can UPDATE or DELETE a row)
      column|<table>|<id>|<name>|<type>|<max_length>|<precision>|<scale>|<nullable>|<collation or ->|<identity>|<computed>|
             <rowguidcol>|<sparse>|<hidden>|<generated always type>
      default|<table>|<column>|<constraint>|<definition>
      index|<table>|<name>|<type>|<primary key>|<unique>|<unique constraint>|<ignore_dup_key>|<disabled>|<filter or ->|<key columns>
      owner|<table>|schema-owner                              (the table's effective owner IS the base schema's owner)
      canverify|1                                              (the reader holds VIEW SECURITY DEFINITION: else nothing is proven)
    and NO check / foreignkey / computed / trigger / policy (row-level security) / permission line (no GRANT or DENY of any
    kind, table- or column-level, to any principal on either table) and NO broadgrant line (INSERT / UPDATE / DELETE / ALTER /
    CONTROL / TAKE OWNERSHIP granted to public or guest on the database or the base schema). Any extra, missing or changed line
    is refused. Every character column carries an explicit collation, so the shape does not depend on the database's default.
  #>
  [CmdletBinding()] param()
  Set-StrictMode -Version 3.0
  $b2 = 'Latin1_General_BIN2'; $ci = 'Latin1_General_100_CI_AS'
  $n = 'SupportQueryNonce'; $a = 'SupportQueryAudit'
  # column|table|id|name|type|max_length|precision|scale|nullable|collation|identity|computed|rowguidcol|sparse|hidden|generated
  $col = { param($t, $id, $name, $type, $ml, $p, $s, $nl, $coll, $ident = 0, $hidden = 0, $gen = 'NOT_APPLICABLE')
    "column|$t|$id|$name|$type|$ml|$p|$s|$nl|$coll|$ident|0|0|0|$hidden|$gen" }
  $lines = @(
    "object|$n|U"
    "ledger|$n|APPEND_ONLY_LEDGER_TABLE"
    (& $col $n 1 'Nonce' 'char' 32 0 0 0 $b2)
    (& $col $n 2 'RequestId' 'uniqueidentifier' 16 0 0 0 '-')
    (& $col $n 3 'SeenAtUtc' 'datetime2' 7 23 3 0 '-')
    (& $col $n 4 'ledger_start_transaction_id' 'bigint' 8 19 0 0 '-' 0 1 'AS_TRANSACTION_ID_START')
    (& $col $n 5 'ledger_start_sequence_number' 'bigint' 8 19 0 0 '-' 0 1 'AS_SEQUENCE_NUMBER_START')
    "default|$n|SeenAtUtc|DF_SupportQueryNonce_SeenAtUtc|(sysutcdatetime())"
    "index|$n|PK_SupportQueryNonce|CLUSTERED|1|1|0|0|0|-|Nonce"
    "owner|$n|schema-owner"
    "object|$a|U"
    "ledger|$a|APPEND_ONLY_LEDGER_TABLE"
    (& $col $a 1 'AuditId' 'bigint' 8 19 0 0 '-' 1)
    (& $col $a 2 'AtUtc' 'datetime2' 7 23 3 0 '-')
    (& $col $a 3 'RequestId' 'uniqueidentifier' 16 0 0 0 '-')
    (& $col $a 4 'Nonce' 'char' 32 0 0 0 $b2)
    (& $col $a 5 'Phase' 'varchar' 8 0 0 0 $b2)
    (& $col $a 6 'QueryName' 'nvarchar' 256 0 0 0 $ci)
    (& $col $a 7 'Ticket' 'nvarchar' 128 0 0 0 $ci)
    (& $col $a 8 'Reason' 'nvarchar' 400 0 0 0 $ci)
    (& $col $a 9 'ConsentLevel' 'varchar' 16 0 0 0 $b2)
    (& $col $a 10 'RowsRead' 'bigint' 8 19 0 0 '-')
    (& $col $a 11 'Bytes' 'bigint' 8 19 0 0 '-')
    (& $col $a 12 'ResultHash' 'char' 64 0 0 1 $b2)
    (& $col $a 13 'Outcome' 'varchar' 32 0 0 0 $b2)
    (& $col $a 14 'StartedBy' 'nvarchar' 128 0 0 0 $ci)
    (& $col $a 15 'JobExecution' 'nvarchar' 256 0 0 1 $ci)
    (& $col $a 16 'ledger_start_transaction_id' 'bigint' 8 19 0 0 '-' 0 1 'AS_TRANSACTION_ID_START')
    (& $col $a 17 'ledger_start_sequence_number' 'bigint' 8 19 0 0 '-' 0 1 'AS_SEQUENCE_NUMBER_START')
    "default|$a|AtUtc|DF_SupportQueryAudit_AtUtc|(sysutcdatetime())"
    "default|$a|StartedBy|DF_SupportQueryAudit_StartedBy|(N'Invardia Support app (ARM job start)')"
    "index|$a|PK_SupportQueryAudit|CLUSTERED|1|1|0|0|0|-|AuditId"
    "owner|$a|schema-owner"
    'canverify|1'
  )
  $arr = [string[]]$lines
  [Array]::Sort($arr, [StringComparer]::Ordinal)
  return , $arr
}

function Get-SupportQueryJournalShapeQuery {
  # the shape lines of every object named SupportQueryNonce / SupportQueryAudit in the base schema (ANY object type), as ONE
  # SELECT of a single column Line; the base schema is @BaseSchema. Every catalog string carries an explicit COLLATE: the
  # catalog's own collation and the database default differ (proven on SQL Server), and CONCAT refuses to mix them.
  $C = { param($x) "($x COLLATE Latin1_General_BIN2)" }
  $objJ = 'FROM sys.objects AS o JOIN sys.schemas AS s ON s.schema_id = o.schema_id'
  $objW = "s.name = @BaseSchema AND o.parent_object_id = 0 AND o.name IN (N'SupportQueryNonce', N'SupportQueryAudit')"
  $on = & $C 'o.name'
  return @"
SELECT CONVERT(nvarchar(4000), CONCAT(N'object|', $on, N'|', $(& $C 'RTRIM(o.type)'))) COLLATE Latin1_General_BIN2 AS Line
$objJ WHERE $objW
UNION ALL
SELECT CONCAT(N'column|', $on, N'|', c.column_id, N'|', $(& $C 'c.name'), N'|', $(& $C 'TYPE_NAME(c.user_type_id)'), N'|', c.max_length, N'|', c.precision, N'|', c.scale, N'|',
  CONVERT(int, c.is_nullable), N'|', COALESCE($(& $C 'c.collation_name'), N'-'), N'|', CONVERT(int, c.is_identity), N'|', CONVERT(int, c.is_computed), N'|',
  CONVERT(int, c.is_rowguidcol), N'|', CONVERT(int, c.is_sparse), N'|', CONVERT(int, c.is_hidden), N'|', $(& $C 'c.generated_always_type_desc'))
$objJ JOIN sys.columns AS c ON c.object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'default|', $on, N'|', $(& $C 'COL_NAME(d.parent_object_id, d.parent_column_id)'), N'|', $(& $C 'd.name'), N'|', $(& $C 'd.definition'))
$objJ JOIN sys.default_constraints AS d ON d.parent_object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'check|', $on, N'|', $(& $C 'k.name'), N'|', $(& $C 'k.definition'))
$objJ JOIN sys.check_constraints AS k ON k.parent_object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'foreignkey|', $on, N'|', $(& $C 'f.name'))
$objJ JOIN sys.foreign_keys AS f ON f.parent_object_id = o.object_id OR f.referenced_object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'computed|', $on, N'|', $(& $C 'cc.name'), N'|', $(& $C 'cc.definition'))
$objJ JOIN sys.computed_columns AS cc ON cc.object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'index|', $on, N'|', COALESCE($(& $C 'i.name'), N'-'), N'|', $(& $C 'i.type_desc'), N'|', CONVERT(int, i.is_primary_key), N'|', CONVERT(int, i.is_unique), N'|',
  CONVERT(int, i.is_unique_constraint), N'|', CONVERT(int, i.ignore_dup_key), N'|', CONVERT(int, i.is_disabled), N'|', COALESCE($(& $C 'i.filter_definition'), N'-'), N'|',
  COALESCE((SELECT STRING_AGG(CONVERT(nvarchar(4000), CONCAT($(& $C 'COL_NAME(ic.object_id, ic.column_id)'), CASE WHEN ic.is_descending_key = 1 THEN N' DESC' ELSE N'' END,
    CASE WHEN ic.is_included_column = 1 THEN N' INCLUDE' ELSE N'' END)) COLLATE Latin1_General_BIN2, N',') WITHIN GROUP (ORDER BY ic.is_included_column, ic.key_ordinal, ic.column_id)
    FROM sys.index_columns AS ic WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id), N'-'))
$objJ JOIN sys.indexes AS i ON i.object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'trigger|', $on, N'|', $(& $C 't.name'))
$objJ JOIN sys.triggers AS t ON t.parent_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'policy|', $on, N'|', $(& $C 'OBJECT_NAME(sp.object_id)'), N'|', $(& $C 'sp.predicate_type_desc'))
$objJ JOIN sys.security_predicates AS sp ON sp.target_object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'owner|', $on, N'|', CASE WHEN COALESCE(o.principal_id, s.principal_id) = s.principal_id THEN N'schema-owner'
  ELSE CONCAT(N'other:', $(& $C 'USER_NAME(COALESCE(o.principal_id, s.principal_id))')) END)
$objJ WHERE $objW
UNION ALL
SELECT CONCAT(N'permission|', $on, N'|', $(& $C 'p.state_desc'), N'|', $(& $C 'p.permission_name'), N'|', $(& $C 'USER_NAME(p.grantee_principal_id)'), N'|',
  COALESCE($(& $C 'COL_NAME(p.major_id, NULLIF(p.minor_id, 0))'), N'-'))
$objJ JOIN sys.database_permissions AS p ON p.class = 1 AND p.major_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'ledger|', $on, N'|', $(& $C 'tb.ledger_type_desc'))
$objJ JOIN sys.tables AS tb ON tb.object_id = o.object_id WHERE $objW
UNION ALL
SELECT CONCAT(N'broadgrant|', $(& $C 'bp.class_desc'), N'|', $(& $C 'bp.state_desc'), N'|', $(& $C 'bp.permission_name'), N'|', $(& $C 'USER_NAME(bp.grantee_principal_id)'))
FROM sys.database_permissions AS bp
WHERE (bp.class = 0 OR (bp.class = 3 AND bp.major_id = SCHEMA_ID(@BaseSchema))) AND bp.state IN ('G', 'W')
  AND bp.grantee_principal_id IN (DATABASE_PRINCIPAL_ID(N'public'), DATABASE_PRINCIPAL_ID(N'guest'))
  AND bp.permission_name IN (N'INSERT', N'UPDATE', N'DELETE', N'ALTER', N'CONTROL', N'TAKE OWNERSHIP', N'ALTER ANY SCHEMA', N'ALTER ANY ROLE')
UNION ALL
SELECT CONCAT(N'canverify|', COALESCE(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW SECURITY DEFINITION'), 0))
"@
}

function Test-SupportQueryReaderName {
  # the read identity's DATABASE USER name (e.g. id-si-support-read): letters, digits, _ . @ - only (no quote, no bracket)
  param([string]$Name)
  return ($Name -cmatch '^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}\z')
}

function Get-SupportQueryAuditViewText {
  <#
  .SYNOPSIS
    The EXACT text of <p>supportread.SupportQueryAuditVisible - the customer-facing audit view the helper ships. It shows ONLY
    the audit rows whose ledger transaction was committed by the read identity's database user (-ReaderPrincipal, from the
    install's own state): any other principal can still APPEND a row to the ledger table (never change one), and such a row
    never shows here. The deploy read-back and the job-start re-check compare the deployed view to THIS text.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Product, [string]$BaseSchema = 'dbo', [Parameter(Mandatory)][string]$ReaderPrincipal)
  Set-StrictMode -Version 3.0
  if ($Product -cnotmatch '^[a-z]{2,8}\z') { throw 'support-query: product must be 2-8 lower-case letters' }
  $rs = "$($Product)supportread"; $bs = $BaseSchema
  if (-not (Test-SupportQuerySchemaName $rs) -or -not (Test-SupportQuerySchemaName $bs)) { throw 'support-query: a schema name is not a plain identifier' }
  if (-not (Test-SupportQueryReaderName $ReaderPrincipal)) { throw 'support-query: the read identity''s user name is not valid' }
  $text = @"
CREATE OR ALTER VIEW [$rs].[SupportQueryAuditVisible]
AS
SELECT a.AuditId, a.AtUtc, a.RequestId, a.Phase, a.QueryName, a.Ticket, a.Reason, a.ConsentLevel, a.RowsRead, a.Bytes,
  a.ResultHash, a.Outcome, a.StartedBy, a.JobExecution
FROM [$bs].[SupportQueryAudit] AS a
JOIN sys.database_ledger_transactions AS t ON t.transaction_id = a.ledger_start_transaction_id
WHERE t.principal_name = N'$ReaderPrincipal';
"@
  return $text.Replace("`r`n", "`n")
}

function Get-SupportQueryJournalSql {
  <#
  .SYNOPSIS
    The whole deploy script of point 3 b, batches separated by GO lines: the read schema (owned by the base schema's owner), the
    nonce table and the audit table (in the product's BASE schema - the read identity has no right on them, DENY on the base
    schema), a shape check that FAILS the deploy (THROW 50010 / 50011) when an object of either name exists that is not a table
    of exactly the shipped shape, and the journal procedure EXACTLY as Get-SupportQueryJournalProcedureText renders it (its
    batch starts with its CREATE line, so the stored definition is that text). A product deploys this text VERBATIM - only the
    two schema names differ - as the base schema's owner, stopping at the first error (sqlcmd -b), then runs the read-back.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Product, [string]$BaseSchema = 'dbo', [Parameter(Mandatory)][string]$ReaderPrincipal)
  Set-StrictMode -Version 3.0
  $proc = Get-SupportQueryJournalProcedureText -Product $Product -BaseSchema $BaseSchema
  $auditView = Get-SupportQueryAuditViewText -Product $Product -BaseSchema $BaseSchema -ReaderPrincipal $ReaderPrincipal
  $rs = "$($Product)supportread"; $bs = $BaseSchema
  # one quoted literal per shape line (the shape comes back as ONE array object: iterate it, never pipe it whole)
  $want = (@(foreach ($l in (Get-SupportQueryJournalTableShape)) { "N'" + $l.Replace("'", "''") + "'" }) -join " + NCHAR(10)`n  + ")
  $shape = Get-SupportQueryJournalShapeQuery
  $notTable = {
    param($t)
    "IF OBJECT_ID(N'[$bs].[$t]') IS NOT NULL AND OBJECT_ID(N'[$bs].[$t]', N'U') IS NULL`n  THROW 50010, N'support-query: [$bs].[$t] exists and is not a table - remove it, then deploy again', 1;"
  }
  $head = @"
-- PRIVATE-SUPPORT-READ-1 point 3 b - the support-query journal ($rs). Generated by the shared helper support-query $($script:SupportQueryConst.Version).
-- Deploy VERBATIM, stopping at the first error. The tables live in the BASE schema [$bs]: the read identity never reads or
-- writes them directly (DENY on [$bs]); only the procedure writes them, through EXECUTE AS OWNER (owned by [$bs]'s owner).
IF SCHEMA_ID(N'$rs') IS NULL
BEGIN
  DECLARE @owner sysname = (SELECT USER_NAME(principal_id) FROM sys.schemas WHERE name = N'$bs');
  DECLARE @ddl nvarchar(400) = N'CREATE SCHEMA [$rs] AUTHORIZATION ' + QUOTENAME(@owner);
  EXEC (@ddl);
END
GO
$(& $notTable 'SupportQueryNonce')
IF OBJECT_ID(N'[$bs].[SupportQueryNonce]', N'U') IS NULL
CREATE TABLE [$bs].[SupportQueryNonce] (
  Nonce     char(32) COLLATE Latin1_General_BIN2 NOT NULL CONSTRAINT PK_SupportQueryNonce PRIMARY KEY CLUSTERED,
  RequestId uniqueidentifier NOT NULL,
  SeenAtUtc datetime2(3) NOT NULL CONSTRAINT DF_SupportQueryNonce_SeenAtUtc DEFAULT SYSUTCDATETIME()
) WITH (LEDGER = ON (APPEND_ONLY = ON));
GO
$(& $notTable 'SupportQueryAudit')
IF OBJECT_ID(N'[$bs].[SupportQueryAudit]', N'U') IS NULL
CREATE TABLE [$bs].[SupportQueryAudit] (
  AuditId      bigint IDENTITY(1,1) NOT NULL CONSTRAINT PK_SupportQueryAudit PRIMARY KEY CLUSTERED,
  AtUtc        datetime2(3) NOT NULL CONSTRAINT DF_SupportQueryAudit_AtUtc DEFAULT SYSUTCDATETIME(),
  RequestId    uniqueidentifier NOT NULL,
  Nonce        char(32) COLLATE Latin1_General_BIN2 NOT NULL,
  Phase        varchar(8) COLLATE Latin1_General_BIN2 NOT NULL,
  QueryName    nvarchar(128) COLLATE Latin1_General_100_CI_AS NOT NULL,
  Ticket       nvarchar(64) COLLATE Latin1_General_100_CI_AS NOT NULL,
  Reason       nvarchar(200) COLLATE Latin1_General_100_CI_AS NOT NULL,
  ConsentLevel varchar(16) COLLATE Latin1_General_BIN2 NOT NULL,
  RowsRead     bigint NOT NULL,
  Bytes        bigint NOT NULL,
  ResultHash   char(64) COLLATE Latin1_General_BIN2 NULL,
  Outcome      varchar(32) COLLATE Latin1_General_BIN2 NOT NULL,
  StartedBy    nvarchar(64) COLLATE Latin1_General_100_CI_AS NOT NULL CONSTRAINT DF_SupportQueryAudit_StartedBy DEFAULT N'Invardia Support app (ARM job start)',
  JobExecution nvarchar(128) COLLATE Latin1_General_100_CI_AS NULL
) WITH (LEDGER = ON (APPEND_ONLY = ON));
GO
-- an existing table of another shape is never kept silently: the deploy stops here
DECLARE @BaseSchema sysname = N'$bs';
DECLARE @want nvarchar(max) = CONVERT(nvarchar(max), N'')
  + $want;
DECLARE @have nvarchar(max) = (SELECT STRING_AGG(CONVERT(nvarchar(max), x.Line), NCHAR(10)) WITHIN GROUP (ORDER BY x.Line COLLATE Latin1_General_BIN2)
  FROM (
$shape
  ) AS x);
IF @have IS NULL OR @have COLLATE Latin1_General_BIN2 <> @want COLLATE Latin1_General_BIN2
  THROW 50011, N'support-query: the journal tables in [$bs] are not the shape the helper ships - see Test-SupportQueryOwnership', 1;
GO
"@
  # the here-string ends without its last line break: the procedure's batch starts on its OWN line after GO
  return ($head.Replace("`r`n", "`n") + "`n" + $proc + "`nGO`n" + $auditView + "`nGO`n")
}

function Get-SupportQueryOwnershipSql {
  <#
  .SYNOPSIS
    The deploy read-back of point 3 a / 3 b (run by the deploy, with VIEW DEFINITION), two queries - bind @ReadSchema and
    @BaseSchema to each, and pass the rows to Test-SupportQueryOwnership:
      Objects   one row per object in the read schema: owner, the base schema's owner, EXECUTE AS principal, the definition
      Tables    the full shape of every object named SupportQueryNonce / SupportQueryAudit in the base schema, one Line each:
                its object type, columns, defaults, checks, foreign keys, computed columns, indexes, triggers, row-level policies
  #>
  [CmdletBinding()] param()
  Set-StrictMode -Version 3.0
  return [ordered]@{
    Objects = @'
SELECT
  rs.name AS ReadSchema,
  bs.name AS BaseSchema,
  USER_NAME(rs.principal_id) AS ReadSchemaOwner,
  USER_NAME(bs.principal_id) AS BaseOwnerName,
  o.name AS ObjectName,
  o.type AS ObjectType,
  USER_NAME(COALESCE(o.principal_id, rs.principal_id)) AS OwnerName,
  m.execute_as_principal_id AS ExecuteAsPrincipalId,
  m.definition AS Definition
FROM sys.schemas AS rs
JOIN sys.schemas AS bs ON bs.name = @BaseSchema
LEFT JOIN sys.objects AS o ON o.schema_id = rs.schema_id AND o.parent_object_id = 0 AND o.is_ms_shipped = 0
LEFT JOIN sys.sql_modules AS m ON m.object_id = o.object_id
WHERE rs.name = @ReadSchema
ORDER BY o.name;
'@
    Tables = (Get-SupportQueryJournalShapeQuery) + ";`n"
    # every synonym or function a view of the read schema calls: a view's hash does not cover them - none is allowed
    Dependencies = @'
SELECT v.name AS ViewName, ro.name AS ReferencedName, RTRIM(ro.type) AS ReferencedType
FROM sys.objects AS v
JOIN sys.schemas AS s ON s.schema_id = v.schema_id
JOIN sys.sql_expression_dependencies AS d ON d.referencing_id = v.object_id
JOIN sys.objects AS ro ON ro.object_id = d.referenced_id
WHERE s.name = @ReadSchema AND v.type = 'V' AND ro.type IN ('SN', 'FN', 'IF', 'TF', 'FS', 'FT', 'AF');
'@
  }
}

function Format-SupportQueryModuleText {
  # the ONLY normalisation before the exact match: line endings (CRLF / CR -> LF), trailing whitespace per line, blank lines at
  # the very start / end, and the CREATE line's keyword. The keyword rule is NEEDED - proven on SQL Server (the RealSql tests,
  # 2026-12-10): a CREATE OR ALTER PROCEDURE is stored in sys.sql_modules.definition as 'CREATE   PROCEDURE' (OR ALTER blanked),
  # so the shipped text never matches without it. Only the leading keyword is normalised; everything after it must match.
  param([AllowEmptyString()][string]$Text)
  $t = ([string]$Text).Replace("`r`n", "`n").Replace("`r", "`n")
  $t = (@($t.Split([char]10) | ForEach-Object { $_.TrimEnd() }) -join "`n").Trim([char]10)
  $m = [regex]::Match($t, '\A(?:CREATE|ALTER)(?:[ \t]+OR[ \t]+ALTER)?[ \t]+(PROC(?:EDURE)?|VIEW)(?=[ \t])', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
  if (-not $m.Success) { return $t }
  $head = if ($m.Groups[1].Value -ceq 'VIEW') { 'CREATE VIEW' } else { 'CREATE PROCEDURE' }
  return $head + $t.Substring($m.Length)
}

function Get-SupportQueryViewHash {
  <#
  .SYNOPSIS
    The SHA-256 (64 lower-case hex) of a view's definition after Format-SupportQueryModuleText (line endings, trailing
    whitespace, outer blank lines, the CREATE line's keyword). A product computes it at BUILD time from its view's source text
    and writes it into its signed pack as the query's viewSha256; the job recomputes it from the deployed view at start.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][AllowEmptyString()][string]$Definition)
  Set-StrictMode -Version 3.0
  return Get-SupportQuerySha256 -Bytes ([System.Text.Encoding]::UTF8.GetBytes((Format-SupportQueryModuleText $Definition)))
}

function Invoke-SupportQueryRows {
  # a read-back query through the SQL seam: @{ Op = 'Rows'; Kind; Text; Parameters; TimeoutSeconds } -> rows (objects)
  param([scriptblock]$Sql, [string]$Kind, [string]$Text, [object[]]$Parameters, [long]$TimeoutSeconds = 30)
  # assign first: the seam returns its rows as ONE array object - piping that object whole would wrap it a second time
  $res = & $Sql @{ Op = 'Rows'; Kind = $Kind; Text = $Text; Parameters = $Parameters; TimeoutSeconds = $TimeoutSeconds }
  return , @($res | Where-Object { $null -ne $_ })
}

function Test-SupportQueryJobSession {
  <#
  .SYNOPSIS
    The FIRST job-start re-check (point 3), run as soon as the request's signature and scope verified - BEFORE any journal
    write, also before a refusal row: the session IS the read identity (its user name is the install's reader, it can NOT
    select, insert, update, delete or alter in the base schema, it holds no INSERT / UPDATE / DELETE / ALTER / CONTROL on either
    journal table) and can read security metadata (VIEW SECURITY DEFINITION); the journal procedure, the audit view and the
    tables are exactly the helper's (Test-SupportQueryOwnership -AtJobStart; the view-dependency check is the deploy read-back's).
    Returns $null (go) or a fixed reason - the caller refuses 'error', untrusted, writes nothing.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$Product, [string]$BaseSchema = 'dbo',
    [AllowNull()][AllowEmptyString()][string]$ReaderPrincipal)
  Set-StrictMode -Version 3.0
  if ($Product -cnotmatch '^[a-z]{2,8}\z' -or -not (Test-SupportQuerySchemaName $BaseSchema)) { return 'the install''s product or base schema name is not valid' }
  if (-not (Test-SupportQueryReaderName $ReaderPrincipal)) { return 'the install''s read identity user name is missing or not valid' }
  $rs = "$($Product)supportread"
  $pBase = @{ Name = '@BaseSchema'; DbType = 'String'; Size = 128; Value = $BaseSchema }
  $pRead = @{ Name = '@ReadSchema'; DbType = 'String'; Size = 128; Value = $rs }
  try {
    $s = Invoke-SupportQueryRows -Sql $Sql -Kind 'SessionCheck' -Text (Get-SupportQuerySessionCheckSql) -Parameters @($pBase)
    if (@($s).Count -ne 1) { return 'cannot verify: the session check returned no row' }
    # first: without security metadata nothing below can be proven (and the base schema may not even be visible)
    if ("$(Get-SupportQueryMember $s[0] 'CanViewSecurity')" -ne '1') { return 'cannot verify: the reader lacks VIEW SECURITY DEFINITION' }
    if ([string](Get-SupportQueryMember $s[0] 'UserName') -cne $ReaderPrincipal) { return 'the job does not run as the read identity: the session''s user is not the install''s reader' }
    foreach ($c in 'CanSelect', 'CanInsert', 'CanUpdate', 'CanDelete', 'CanAlter', 'TableRights') {
      if ("$(Get-SupportQueryMember $s[0] $c)" -ne '0') { return 'the job does not run as the read identity: the session can read, write or alter the base schema or a journal table' }
    }
    $q = Get-SupportQueryOwnershipSql
    $objects = Invoke-SupportQueryRows -Sql $Sql -Kind 'Objects' -Text $q.Objects -Parameters @($pRead, $pBase)
    $tables = Invoke-SupportQueryRows -Sql $Sql -Kind 'Tables' -Text $q.Tables -Parameters @($pBase)
    $own = Test-SupportQueryOwnership -Product $Product -ReaderPrincipal $ReaderPrincipal -Rows $objects -TableRows $tables -AtJobStart
    if (-not $own.Ok) { return 'the journal procedure, audit view or tables are not the ones the helper ships' }
  } catch {
    return "cannot verify: the job-start read-back failed ($(Get-SupportQueryErrorCode $_))"
  }
  return $null
}

function Test-SupportQueryJobView {
  <#
  .SYNOPSIS
    The SECOND job-start re-check, after the query lookup: the view the chosen query names hashes to the viewSha256 the signed
    pack carries for it. Returns $null (go) or a fixed reason - the caller refuses 'error', untrusted, writes nothing.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][System.Collections.IDictionary]$Query, [Parameter(Mandatory)][string]$Product)
  Set-StrictMode -Version 3.0
  $pRead = @{ Name = '@ReadSchema'; DbType = 'String'; Size = 128; Value = "$($Product)supportread" }
  $pView = @{ Name = '@View'; DbType = 'String'; Size = 128; Value = [string]$Query['view'] }
  try {
    $d = Invoke-SupportQueryRows -Sql $Sql -Kind 'ViewDefinition' -Text (Get-SupportQueryViewDefinitionSql) -Parameters @($pRead, $pView)
    if (@($d).Count -ne 1 -or -not [string](Get-SupportQueryMember $d[0] 'Definition')) { return 'the query''s view is missing or cannot be read' }
    $have = Get-SupportQueryViewHash -Definition ([string](Get-SupportQueryMember $d[0] 'Definition'))
    if ($have -cne ([string]$Query['viewSha256']).ToLowerInvariant()) { return 'the query''s view is not the one the signed pack names' }
  } catch {
    return "cannot verify: the job-start read-back failed ($(Get-SupportQueryErrorCode $_))"
  }
  return $null
}

function Get-SupportQuerySessionCheckSql {
  # one row: THIS session's user name; can it read / write / alter the base schema (all must be 0: the read identity has DENY
  # there); its rights on the two journal tables (INSERT / UPDATE / DELETE / ALTER / CONTROL - must be none); can it read
  # security metadata (must be 1). An unknown answer counts as "can" / "cannot read" - fail closed.
  return @'
SELECT
  USER_NAME() AS UserName,
  COALESCE(HAS_PERMS_BY_NAME(@BaseSchema, N'SCHEMA', N'SELECT'), 1) AS CanSelect,
  COALESCE(HAS_PERMS_BY_NAME(@BaseSchema, N'SCHEMA', N'INSERT'), 1) AS CanInsert,
  COALESCE(HAS_PERMS_BY_NAME(@BaseSchema, N'SCHEMA', N'UPDATE'), 1) AS CanUpdate,
  COALESCE(HAS_PERMS_BY_NAME(@BaseSchema, N'SCHEMA', N'DELETE'), 1) AS CanDelete,
  COALESCE(HAS_PERMS_BY_NAME(@BaseSchema, N'SCHEMA', N'ALTER'), 1) AS CanAlter,
  (SELECT COUNT(*) FROM sys.fn_my_permissions(QUOTENAME(@BaseSchema) + N'.[SupportQueryNonce]', N'OBJECT') AS p
     WHERE p.subentity_name = N'' AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE', N'ALTER', N'CONTROL'))
  + (SELECT COUNT(*) FROM sys.fn_my_permissions(QUOTENAME(@BaseSchema) + N'.[SupportQueryAudit]', N'OBJECT') AS p
     WHERE p.subentity_name = N'' AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE', N'ALTER', N'CONTROL')) AS TableRights,
  COALESCE(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW SECURITY DEFINITION'), 0) AS CanViewSecurity;
'@
}

function Get-SupportQueryViewDefinitionSql {
  return @'
SELECT m.definition AS Definition
FROM sys.sql_modules AS m
JOIN sys.objects AS o ON o.object_id = m.object_id
JOIN sys.schemas AS s ON s.schema_id = o.schema_id
WHERE s.name = @ReadSchema AND o.name = @View AND o.type = 'V';
'@
}

function Test-SupportQueryOwnership {
  <#
  .SYNOPSIS
    Checks the read-back (Get-SupportQueryOwnershipSql): the read schema exists and holds VIEWS and the journal procedure ONLY;
    every object (and the schema) is owned by the base schema's owner (ownership chaining as designed); the procedure is EXECUTE
    AS OWNER (-2) and its definition is EXACTLY the helper's own text for these two schema names (Format-SupportQueryModuleText
    on both sides, then an ordinal match); the two journal objects are REAL user tables with EXACTLY the shipped shape
    (Get-SupportQueryJournalTableShape: columns, keys, defaults, no check / foreign key / computed column / trigger / row-level
    policy). Any extra, missing or changed item is refused. Returns @{ Ok; Errors }.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Product, [Parameter(Mandatory)][string]$ReaderPrincipal, [AllowNull()][object[]]$Rows,
    [AllowNull()][object[]]$TableRows, [AllowNull()][object[]]$DependencyRows, [string]$ProcedureName = $script:SupportQueryConst.JournalProcedure,
    # -AtJobStart: the job's read identity cannot read sys.sql_expression_dependencies (SELECT on it is db_owner's by default),
    # so the dependency check is the DEPLOY read-back's; after deploy the view hash covers it (a view can only start calling a
    # synonym or function by changing its own text)
    [switch]$AtJobStart)
  Set-StrictMode -Version 3.0
  if ($Product -cnotmatch '^[a-z]{2,8}\z') { throw 'support-query: product must be 2-8 lower-case letters' }
  if (-not (Test-SupportQueryReaderName $ReaderPrincipal)) { throw 'support-query: the read identity''s user name is not valid' }
  $err = [System.Collections.Generic.List[string]]::new()
  $rows = @($Rows | Where-Object { $null -ne $_ })
  if ($rows.Count -eq 0) { $err.Add('the read schema does not exist'); return @{ Ok = $false; Errors = $err.ToArray() } }
  $base = [string](Get-SupportQueryMember $rows[0] 'BaseOwnerName')
  $baseSchema = [string](Get-SupportQueryMember $rows[0] 'BaseSchema')
  $readSchema = [string](Get-SupportQueryMember $rows[0] 'ReadSchema')
  if (-not (Test-SupportQuerySchemaName $baseSchema)) { $err.Add('the base schema name is missing or not a plain identifier') }
  # the read schema is bound to THIS product: <product>supportread, no other schema accepted
  # (PowerShell names are case-blind: never a local $product next to the $Product parameter)
  $boundProduct = $null
  if ($readSchema -cne "$($Product)supportread") { $err.Add("the read schema is not $($Product)supportread") } else { $boundProduct = $Product }
  if (-not $base) { $err.Add('the base schema does not exist') }
  $schemaOwner = [string](Get-SupportQueryMember $rows[0] 'ReadSchemaOwner')
  if ($base -and $schemaOwner -cne $base) { $err.Add("the read schema is owned by '$schemaOwner', not by the base schema's owner '$base'") }
  $objects = @($rows | Where-Object { Get-SupportQueryMember $_ 'ObjectName' })
  if ($objects.Count -eq 0) { $err.Add('the read schema holds no objects') }
  $procSeen = $false; $auditViewSeen = $false
  $compare = {
    # the deployed text against the helper's own: an ordinal match after Format-SupportQueryModuleText on both sides
    param($name, $def, $want, $label)
    $have = Format-SupportQueryModuleText $def; $want = Format-SupportQueryModuleText $want
    if ([string]::Equals($have, $want, [StringComparison]::Ordinal)) { return }
    $at = 0; $max = [Math]::Min($have.Length, $want.Length); while ($at -lt $max -and $have[$at] -ceq $want[$at]) { $at++ }
    $line = ($want.Substring(0, [Math]::Min($at, $want.Length)) -split "`n").Count
    $err.Add("'$name' does not match the helper's $label (first difference on line $line) - deploy Get-SupportQueryJournalSql verbatim")
  }
  foreach ($o in $objects) {
    $name = [string](Get-SupportQueryMember $o 'ObjectName'); $type = ([string](Get-SupportQueryMember $o 'ObjectType')).Trim()
    $owner = [string](Get-SupportQueryMember $o 'OwnerName')
    if ($base -and $owner -cne $base) { $err.Add("'$name' is owned by '$owner', not by '$base' (ownership chaining needs the same owner)") }
    if ($type -ceq 'V') {
      # the customer-facing audit view the helper ships: exact text, rows of the read identity only
      if ($name -ceq 'SupportQueryAuditVisible') {
        $auditViewSeen = $true
        $def = [string](Get-SupportQueryMember $o 'Definition')
        if (-not $def) { $err.Add("'$name': the definition cannot be read (VIEW DEFINITION needed)") }
        elseif ($boundProduct -and (Test-SupportQuerySchemaName $baseSchema)) { & $compare $name $def (Get-SupportQueryAuditViewText -Product $boundProduct -BaseSchema $baseSchema -ReaderPrincipal $ReaderPrincipal) 'audit view' }
      }
      continue
    }
    if ($type -ceq 'P' -and $name -ceq $ProcedureName) {
      $procSeen = $true
      if ("$(Get-SupportQueryMember $o 'ExecuteAsPrincipalId')" -ne '-2') { $err.Add("'$name' is not EXECUTE AS OWNER") }
      $def = [string](Get-SupportQueryMember $o 'Definition')
      if (-not $def) { $err.Add("'$name': the definition cannot be read (VIEW DEFINITION needed)"); continue }
      if ($boundProduct -and (Test-SupportQuerySchemaName $baseSchema)) { & $compare $name $def (Get-SupportQueryJournalProcedureText -Product $boundProduct -BaseSchema $baseSchema) 'journal procedure' }
      continue
    }
    $err.Add("'$name' (type $type) does not belong in the read schema: views and $ProcedureName only")
  }
  if (-not $procSeen) { $err.Add("$ProcedureName is missing") }
  if (-not $auditViewSeen) { $err.Add('SupportQueryAuditVisible (the customer-facing audit view) is missing') }
  # a view's hash covers its own text only: a synonym or function it calls is not covered, so none is allowed
  if ($AtJobStart) { }
  elseif ($null -eq $DependencyRows) { $err.Add('the read schema''s view dependencies were not read back') }
  else {
    foreach ($d in @($DependencyRows | Where-Object { $null -ne $_ })) {
      $err.Add("view '$(Get-SupportQueryMember $d 'ViewName')' calls '$(Get-SupportQueryMember $d 'ReferencedName')' (type $(Get-SupportQueryMember $d 'ReferencedType')) - a view may not call a synonym or function")
    }
  }

  # the journal tables: real user tables of EXACTLY the shipped shape - every line, nothing more
  if ($null -eq $TableRows) { $err.Add('the journal tables were not read back') }
  else {
    $have = [string[]]@($TableRows | Where-Object { $null -ne $_ } | ForEach-Object { [string](Get-SupportQueryMember $_ 'Line') })
    [Array]::Sort($have, [StringComparer]::Ordinal)
    $want = Get-SupportQueryJournalTableShape
    $haveSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$have, [StringComparer]::Ordinal)
    $wantSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$want, [StringComparer]::Ordinal)
    foreach ($w in $want) {
      if ($haveSet.Contains($w)) { continue }
      if ($w -ceq 'canverify|1') { $err.Add('cannot verify: the reader lacks VIEW SECURITY DEFINITION, so permissions cannot be read back') }
      else { $err.Add("the journal tables lack: $w") }
    }
    foreach ($h in $have) {
      if ($wantSet.Contains($h)) { continue }
      if ($h -clike 'trigger|*') { $err.Add("a trigger on a journal table is not allowed: $h") }
      elseif ($h -clike 'object|*') { $err.Add("a journal object that is not the shipped user table: $h") }
      elseif ($h -clike 'owner|*') { $err.Add("a journal table not owned by the base schema's owner: $h") }
      elseif ($h -clike 'canverify|*') { continue }
      elseif ($h -clike 'broadgrant|*') { $err.Add("a write / control right granted to public or guest on the database or the base schema is not allowed: $h") }
      elseif ($h -clike 'permission|*') { $err.Add("a permission on a journal table is not allowed (no GRANT / DENY of any kind): $h") }
      else { $err.Add("the journal tables have more than the helper ships: $h") }
    }
    if ($have.Count -ne $haveSet.Count) { $err.Add('the journal tables'' read-back repeats a line') }
  }
  return @{ Ok = ($err.Count -eq 0); Errors = $err.ToArray() }
}

# ---------------------------------------------------------------------------------------------------------------- run the query
function Read-SupportQueryRow {
  # one row from the seam's reader, with the statement timeout also enforced by the job's own clock
  param($Reader, [System.Diagnostics.Stopwatch]$Clock, [long]$TimeoutSeconds)
  if ($Clock.Elapsed.TotalSeconds -gt $TimeoutSeconds) { throw [System.TimeoutException]::new('support-query: the statement timeout elapsed') }
  $more = [bool]$Reader.Read()
  if ($Clock.Elapsed.TotalSeconds -gt $TimeoutSeconds) { throw [System.TimeoutException]::new('support-query: the statement timeout elapsed') }
  return $more
}

function Close-SupportQueryReader {
  # a reader stopped before its end (a cap, a timeout, an error) cancels its command first, so the server stops sending rows
  param($Reader, [bool]$Cancel)
  if ($null -eq $Reader) { return }
  if ($Cancel -and $Reader.PSObject.Methods['Cancel']) { try { [void]$Reader.Cancel() } catch { } }
  try { [void]$Reader.Close() } catch { }
}

function Get-SupportQueryErrorCode {
  # a SAFE description of an error for the refusal reason and the job log: the helper's OWN message (a PowerShell runtime error
  # or timeout it threw, starting 'support-query:', never a row value), else only the exception type and its error number -
  # never a SQL / driver message (it can echo row values)
  param($ErrorObject)
  $ex = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception } else { $ErrorObject }
  $top = $ex
  if (($ex -is [System.Management.Automation.RuntimeException] -and $ex -isnot [System.Management.Automation.MethodInvocationException]) -or $ex -is [System.TimeoutException]) {
    if ([string]$ex.Message -clike 'support-query:*') { return ([string]$ex.Message -replace '\p{Cc}', ' ') }
  }
  while ($null -ne $ex) {
    $n = $ex.PSObject.Properties['Number']
    if ($n -and $null -ne $n.Value -and "$($n.Value)" -match '^-?\d+\z') { return "error $($ex.GetType().Name) number $($n.Value)" }
    $ex = $ex.InnerException
  }
  return "error $($top.GetType().Name)"
}

function Get-SupportQueryRunRefusal {
  # every error of a run becomes a refusal - nothing is rethrown, no error text that could carry data leaves the job
  param($ErrorObject)
  if (Test-SupportQueryNonceError $ErrorObject) { return @{ Refused = 'nonce'; Reason = 'the nonce was already seen (a replay) - nothing is released' } }
  if (Test-SupportQueryTimeoutError $ErrorObject) { return @{ Refused = 'timeout'; Reason = 'the statement timeout elapsed - no partial result' } }
  if (Test-SupportQueryNotScalarError $ErrorObject) { return @{ Refused = 'query'; Reason = 'the query returned a value that is not a scalar' } }
  return @{ Refused = 'error'; Reason = (Get-SupportQueryErrorCode $ErrorObject) }
}

function Invoke-SupportQueryInline {
  param([scriptblock]$Sql, $Verified, [System.Collections.IDictionary]$Pack, [hashtable]$Limits, [string]$JobExecution)
  $q = $Verified.Query; $e = $Verified.Envelope
  $rowJson = [System.Collections.Generic.List[string]]::new()
  try {
    $built = Get-SupportQuerySql -Pack $Pack -Query $q -Bound $Verified.Bound -Top ($Limits.InlineMaxRows + 1)
    $readAt = Format-SupportQueryTime ([datetime]::UtcNow)
    $body = [ordered]@{ requestId = $Verified.RequestId; query = [string]$e['query']; packVersion = [string]$Pack['packVersion']; columns = @($q['columns'])
      rows = $null; rowCount = [long]0; truncated = $false; readAt = $readAt; jobExecution = $(if ($JobExecution) { $JobExecution } else { $null }) }
    # the cap is on the whole posted body: the body without rows (with room for the largest rowCount / truncated) comes off first
    $overhead = (ConvertTo-SupportQueryBodyJson -Body $body -RowJson @()).Length + 64
    $budget = $Limits.InlineMaxBytes - $overhead
    $used = [long]0; $truncated = $false; $columns = @(); $reader = $null; $done = $false
    [void](& $Sql @{ Op = 'Begin'; Isolation = 'ReadCommitted' })
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $reader = @(& $Sql @{ Op = 'Query'; Text = $built.Text; Parameters = $built.Parameters; TimeoutSeconds = $Limits.InlineStatementTimeoutSec })[-1]
    try {
      $columns = @($reader.Columns)
      if ($columns.Count -gt $Limits.InlineMaxColumns) { $columns = @($columns[0..($Limits.InlineMaxColumns - 1)]); $truncated = $true }
      while ($true) {
        if (-not (Read-SupportQueryRow -Reader $reader -Clock $clock -TimeoutSeconds $Limits.InlineStatementTimeoutSec)) { $done = $true; break }
        if ($rowJson.Count -ge $Limits.InlineMaxRows) { $truncated = $true; break }
        $vals = [object[]]$reader.Current
        $json = ConvertTo-SupportQueryRowJson -Values $vals -Count ([Math]::Min($columns.Count, $vals.Count))
        $add = [System.Text.Encoding]::UTF8.GetByteCount($json) + $(if ($rowJson.Count) { 1 } else { 0 })
        if ($used + $add -gt $budget) { $truncated = $true; break }
        $rowJson.Add($json); $used += $add
      }
    } finally { Close-SupportQueryReader -Reader $reader -Cancel (-not $done) }
    $body['columns'] = $columns; $body['rowCount'] = [long]$rowJson.Count; $body['truncated'] = $truncated
    $json = ConvertTo-SupportQueryBodyJson -Body $body -RowJson $rowJson.ToArray()
    # the final body is checked against the cap itself: rows come off the end until it fits
    while ($json.Length -gt $Limits.InlineMaxBytes -and $rowJson.Count -gt 0) {
      $rowJson.RemoveAt($rowJson.Count - 1); $body['rowCount'] = [long]$rowJson.Count; $body['truncated'] = $true
      $json = ConvertTo-SupportQueryBodyJson -Body $body -RowJson $rowJson.ToArray()
    }
    if ($json.Length -gt $Limits.InlineMaxBytes) { throw 'support-query: the result body does not fit the inline cap' }
    $hash = Get-SupportQuerySha256 -Bytes $json
    Invoke-SupportQueryJournal -Sql $Sql -Verified $Verified -Pack $Pack -Phase 'single' -Outcome 'result' -Rows $rowJson.Count -Bytes $json.Length -ResultHash $hash -JobExecution $JobExecution -TimeoutSeconds $Limits.JournalTimeoutSec
    [void](& $Sql @{ Op = 'Commit' })
  } catch {
    # a timeout, a seen nonce, a value that is not a scalar, any SQL error: roll back, every row read is discarded
    $refusal = Get-SupportQueryRunRefusal $_
    try { [void](& $Sql @{ Op = 'Rollback' }) } catch { }
    $rowJson.Clear()
    return $refusal
  }
  return @{ Refused = $null; Body = $body; Json = $json }
}

function Invoke-SupportQueryExport {
  param([scriptblock]$Sql, $Verified, [System.Collections.IDictionary]$Pack, [hashtable]$Limits, [string]$JobExecution, [string]$WorkDirectory, [string]$Isolation, [long]$ChunkBytes)
  $q = $Verified.Query; $e = $Verified.Envelope
  # 1. the nonce claim FIRST, in its OWN short transaction: a replay never reads a row, and the 10-minute read below holds no
  #    lock on the journal tables
  try {
    [void](& $Sql @{ Op = 'Begin'; Isolation = 'ReadCommitted' })
    Invoke-SupportQueryJournal -Sql $Sql -Verified $Verified -Pack $Pack -Phase 'claim' -Outcome 'export-started' -JobExecution $JobExecution -TimeoutSeconds $Limits.JournalTimeoutSec
    [void](& $Sql @{ Op = 'Commit' })
  } catch {
    $refusal = Get-SupportQueryRunRefusal $_
    try { [void](& $Sql @{ Op = 'Rollback' }) } catch { }
    $refusal['Claimed'] = $false
    return $refusal
  }
  # 2. the read (read-only, in the snapshot isolation), streamed to the file; 3. the final audit row in its own short transaction
  $path = Join-Path $WorkDirectory "support-query-$($Verified.RequestId).jsonl.gz"
  $writer = $null; $columns = @(); $reader = $null; $done = $false
  try {
    $built = Get-SupportQuerySql -Pack $Pack -Query $q -Bound $Verified.Bound -Top ($Limits.ExportMaxRows + 1) -Export
    if ([System.IO.File]::Exists($path)) { [System.IO.File]::Delete($path) }
    $readAt = Format-SupportQueryTime ([datetime]::UtcNow)
    [void](& $Sql @{ Op = 'Begin'; Isolation = $Isolation })
    $writer = New-SupportQueryExportWriter -Path $path -MaxRows $Limits.ExportMaxRows -MaxBytes $Limits.ExportMaxBytes
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $reader = @(& $Sql @{ Op = 'Query'; Text = $built.Text; Parameters = $built.Parameters; TimeoutSeconds = $Limits.ExportStatementTimeoutSec })[-1]
    try {
      $columns = @($reader.Columns)
      if ($columns.Count -gt $Limits.InlineMaxColumns) { $columns = @($columns[0..($Limits.InlineMaxColumns - 1)]); $writer.Truncated = $true }
      while ($true) {
        if (-not (Read-SupportQueryRow -Reader $reader -Clock $clock -TimeoutSeconds $Limits.ExportStatementTimeoutSec)) { $done = $true; break }
        $vals = [object[]]$reader.Current
        $line = ConvertTo-SupportQueryRowJson -Values $vals -Count ([Math]::Min($columns.Count, $vals.Count))
        if (-not (Add-SupportQueryExportRow -Writer $writer -Line $line)) { break }
      }
    } finally { Close-SupportQueryReader -Reader $reader -Cancel (-not $done) }
    [void](& $Sql @{ Op = 'Commit' })
    $file = Close-SupportQueryExportWriter -Writer $writer
    [void](& $Sql @{ Op = 'Begin'; Isolation = 'ReadCommitted' })
    Invoke-SupportQueryJournal -Sql $Sql -Verified $Verified -Pack $Pack -Phase 'final' -Outcome 'export-done' -Rows $file.RowCount -Bytes $file.Bytes -ResultHash $file.Sha256 -JobExecution $JobExecution -TimeoutSeconds $Limits.JournalTimeoutSec
    [void](& $Sql @{ Op = 'Commit' })
    # the manifest is built INSIDE the try: anything that throws here still deletes the file
    $chunks = [long][Math]::Max(1, [Math]::Ceiling($file.Bytes / [double]$ChunkBytes))
    $manifest = [ordered]@{ requestId = $Verified.RequestId; query = [string]$e['query']; packVersion = [string]$Pack['packVersion']; mode = 'export'
      columns = $columns; rowCount = [long]$file.RowCount; chunks = $chunks; bytes = [long]$file.Bytes; sha256 = $file.Sha256; truncated = [bool]$file.Truncated
      readAt = $readAt; jobExecution = $(if ($JobExecution) { $JobExecution } else { $null }) }
    $manifestJson = ConvertTo-SupportQueryBodyJson -Body $manifest
  } catch {
    $refusal = Get-SupportQueryRunRefusal $_
    try { [void](& $Sql @{ Op = 'Rollback' }) } catch { }
    Remove-SupportQueryExportFile -Writer $writer -Path $path
    $refusal['Claimed'] = $true
    return $refusal
  }
  return @{ Refused = $null; Body = $manifest; Json = $manifestJson; ExportPath = $path; Chunks = $chunks }
}

function Invoke-SupportQueryRequest {
  <#
  .SYNOPSIS
    The support-query job (point 1-5): reads the signed query pack (its SHA-256 checked), verifies the request, runs the ONE pack
    query with the journal procedure, and returns the outcome - NOTHING is posted here (Send-SupportQueryOutcome does). It never
    throws: every failure is a refusal, and any refusal releases nothing (the outcome is only { requestId, refused, trusted } and
    no export file is kept). An error's reason carries only the helper's own words or an error number - never a SQL message.
    Returns [pscustomobject]@{ RequestId; Refused (code | $null); Reason; Mode ('inline' | 'export'); Body; Json (the exact bytes
    to POST); ExportPath (export only); Chunks; ChunkBytes; Trusted }.
  .PARAMETER Request
    The job input from the ARM start override: { envelopeB64, signature, keyId } (JSON text, hashtable or object).
  .PARAMETER Install
    This job's own identity, from its own configuration (never from the request): @{ product; environmentId; installId; jobName;
    baseSchema (the product's base schema holding the journal tables, default 'dbo'); readerPrincipal (the read identity's
    database user name, e.g. id-<p>-support-read - its session must BE that user, and the audit view shows its rows only) }.
  .PARAMETER PackPath
    The query pack file shipped INSIDE the image.
  .PARAMETER PackSha256
    The pack's SHA-256 baked into the image at build (64 hex). A mismatch or a bad shape = refused 'query', nothing runs.
  .PARAMETER ConsentLevel
    The install's OWN recorded SUPPORT-ACCESS-1 level.
  .PARAMETER Sql
    The SQL seam (see the file header); New-SupportQuerySqlSession gives the real one.
  .PARAMETER DataWriteInProgress
    Export only: $true while the product's data-writing run or step is in progress; $null (not known) = busy.
  .PARAMETER ExportInProgress
    Export only: $true while another execution of this job is running an export; $null (not known) = busy.
  .PARAMETER InBusinessHours
    Export only, for an offHoursOnly query: $true inside the install's business hours; $null (not known) = busy.
  .PARAMETER JobExecution
    The execution's name for the audit row and the result body - an AUDIT LABEL only (default CONTAINER_APP_JOB_EXECUTION_NAME,
    which the platform sets); nothing is decided on it.
  .NOTES
    -Install, -ConsentLevel and -PackSha256 here, and -BaseUrl (Send-SupportQueryOutcome), -Audience and -ClientId
    (Get-SupportQueryManagedIdentityToken), come from the install's OWN stored state and the job script's build-time literals -
    NEVER from anything the ARM job-start override can set (environment variables, arguments). Only the signed request itself
    travels in the override.
  .PARAMETER Limits
    Lower caps (tests): any of InlineMaxRows, InlineMaxColumns, InlineMaxBytes, InlineStatementTimeoutSec, ExportMaxRows,
    ExportMaxBytes, ExportStatementTimeoutSec, ExportChunkBytes, JournalTimeoutSec. A cap is never raised.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Request,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Install,
    [Parameter(Mandatory)][string]$PackPath,
    [Parameter(Mandatory)][string]$PackSha256,
    [AllowNull()][AllowEmptyString()][string]$ConsentLevel,
    [Parameter(Mandatory)][scriptblock]$Sql,
    [AllowNull()][Nullable[bool]]$DataWriteInProgress, [AllowNull()][Nullable[bool]]$ExportInProgress, [AllowNull()][Nullable[bool]]$InBusinessHours,
    [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
    [AllowNull()][AllowEmptyString()][string]$JobExecution = $env:CONTAINER_APP_JOB_EXECUTION_NAME,
    [string]$WorkDirectory = [System.IO.Path]::GetTempPath(),
    [System.Collections.IDictionary]$Limits
  )
  Set-StrictMode -Version 3.0
  $L = Get-SupportQueryLimit -Override $Limits
  $v = $null; $Pack = $null; $unverifiedId = $null
  $refused = {
    param($code, $why, [string]$phase = 'single', [switch]$NoJournal)
    # TRUSTED only when THIS run claimed the request's nonce in the journal (provably the first run for that requestId): an
    # export after its claim ('final'), or the refusal's own journal row ('single' inserts the nonce). Everything else - an
    # unverified request, another install's, a seen nonce, a journal write that failed - is trusted:false (audit only at Invardia,
    # never the request's one-result slot). A signed request for THIS install gets its audit row (the customer sees it).
    # After an export's claim the refusal is trusted only if ITS final row is written now: if the request's final row is
    # already there (a final commit that failed client-side but landed), NOTHING is posted - the outcome is unknown.
    $trusted = $false
    $rid = if ($null -ne $v -and $v.RequestId) { $v.RequestId } else { $unverifiedId }
    # -NoJournal: the job-start re-check failed - the journal itself is not trusted, nothing is written, the refusal is untrusted
    if (-not $NoJournal -and $null -ne $v -and $v.Trusted -and $code -cne 'nonce') {
      $status = Write-SupportQueryRefusalJournal -Sql $Sql -Verified $v -Pack $Pack -Code $code -Phase $phase -JobExecution $JobExecution -TimeoutSeconds $L.JournalTimeoutSec
      if ($phase -ceq 'final' -and $status -ceq 'final-exists') {
        return New-SupportQueryOutcome -RequestId $rid -Refused $code -Reason 'final row present, outcome unknown - nothing is posted' -Mode 'export' -NoPost $true
      }
      $trusted = ($status -ceq 'written')
    }
    return New-SupportQueryRefusedOutcome -RequestId $rid -Code $code -Reason $why -Trusted $trusted
  }
  try {
    $in = ConvertFrom-SupportQueryInput $Request
    $unverifiedId = Get-SupportQueryUnverifiedRequestId -EnvelopeBytes (ConvertFrom-SupportQueryBase64 $in.envelopeB64)
    try { $Pack = Read-SupportQueryPack -Path $PackPath -Sha256 $PackSha256 }
    catch { return (& $refused 'query' 'the query pack failed its SHA-256 or shape check - nothing runs') }

    $v = Test-SupportQueryRequest -Request $in -Install $Install -Pack $Pack -ConsentLevel $ConsentLevel -Now $Now

    # the FIRST job-start re-check (point 3), as soon as signature + scope verified and BEFORE any journal write - also before
    # a refusal row for expired / query / params / consent: the read identity and the shipped journal
    if ($v.Trusted) {
      $baseSchema = if ($Install['baseSchema']) { [string]$Install['baseSchema'] } else { 'dbo' }
      $startErr = Test-SupportQueryJobSession -Sql $Sql -Product ([string]$Install['product']) -BaseSchema $baseSchema -ReaderPrincipal ([string]$Install['readerPrincipal'])
      if ($startErr) { return (& $refused 'error' $startErr -NoJournal) }
    }
    if (-not $v.Ok) { return (& $refused $v.Refused $v.Reason) }

    # the SECOND job-start re-check, after the query lookup: the view the query names is the one the signed pack names
    $viewErr = Test-SupportQueryJobView -Sql $Sql -Query $v.Query -Product ([string]$Install['product'])
    if ($viewErr) { return (& $refused 'error' $viewErr -NoJournal) }

    if ($v.Mode -eq 'inline') {
      $res = Invoke-SupportQueryInline -Sql $Sql -Verified $v -Pack $Pack -Limits $L -JobExecution $JobExecution
      if ($res.Refused) { return (& $refused $res.Refused $res.Reason) }
      return New-SupportQueryOutcome -RequestId $v.RequestId -Mode 'inline' -Body $res.Body -Json $res.Json -Trusted $true
    }

    # export: the gate first (busy / isolation), then the nonce claim, then the streamed read
    $iso = $null
    if ($DataWriteInProgress -eq $false -and $ExportInProgress -eq $false) { $iso = @(& $Sql @{ Op = 'IsolationState' })[-1] }
    $gate = Test-SupportQueryExportGate -Query $v.Query -DataWriteInProgress $DataWriteInProgress -ExportInProgress $ExportInProgress -InBusinessHours $InBusinessHours -IsolationState $iso
    if ($gate.Refused) { return (& $refused $gate.Refused $gate.Reason) }
    $chunkBytes = [long]$L.ExportChunkBytes
    if (-not [System.IO.Directory]::Exists($WorkDirectory)) { throw 'support-query: the work directory does not exist' }
    $res = Invoke-SupportQueryExport -Sql $Sql -Verified $v -Pack $Pack -Limits $L -JobExecution $JobExecution -WorkDirectory $WorkDirectory -Isolation $gate.Isolation -ChunkBytes $chunkBytes
    if ($res.Refused) { return (& $refused $res.Refused $res.Reason $(if ($res['Claimed']) { 'final' } else { 'single' })) }
    return New-SupportQueryOutcome -RequestId $v.RequestId -Mode 'export' -Body $res.Body -Json $res.Json -ExportPath $res.ExportPath -Chunks $res.Chunks -ChunkBytes $chunkBytes -Trusted $true
  } catch {
    # anything else (the seam, a broken helper copy): a generic refusal; never rethrown, never a message that could carry data
    return (& $refused 'error' (Get-SupportQueryErrorCode $_))
  }
}

# ---------------------------------------------------------------------------------------------------------------- HTTP + token
function Get-SupportQueryHttpArgument {
  # the Invoke-RestMethod arguments of one call: never a redirect (a 3xx is an error - a token is never sent on to another host)
  param([hashtable]$Call)
  $a = @{ Method = $Call.Method; Uri = $Call.Uri; Headers = $Call.Headers; TimeoutSec = 120; MaximumRedirection = 0; ErrorAction = 'Stop' }
  if ($null -ne $Call.Body) { $a['Body'] = $Call.Body }
  if ($Call.ContentType) { $a['ContentType'] = $Call.ContentType }
  return $a
}

function Invoke-SupportQueryHttp {
  # the default HTTP call (Invoke-RestMethod is part of PowerShell itself - no module dependency)
  param([hashtable]$Call)
  $a = Get-SupportQueryHttpArgument -Call $Call
  return Invoke-RestMethod @a
}

function Get-SupportQueryManagedIdentityToken {
  <#
  .SYNOPSIS
    The job's managed-identity token (id-<p>-support-read) for the Invardia Support app's audience, through the Container Apps
    identity endpoint: GET $env:IDENTITY_ENDPOINT?api-version=2019-08-01&resource=<audience>&client_id=<id> with header
    X-IDENTITY-HEADER: $env:IDENTITY_HEADER. No SAS, no install key, no secret. Returns the access token (never log it).
  .PARAMETER Audience
    The Invardia Support app's audience (its application id URI or client id) - the product's job configuration, never from
    anything the job-start override can set (nor -ClientId).
  .PARAMETER ClientId
    The client id of the user-assigned identity id-<p>-support-read.
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Audience, [Parameter(Mandatory)][string]$ClientId, [scriptblock]$HttpInvoker)
  Set-StrictMode -Version 3.0
  $endpoint = $env:IDENTITY_ENDPOINT; $header = $env:IDENTITY_HEADER
  if ([string]::IsNullOrEmpty($endpoint) -or [string]::IsNullOrEmpty($header)) { throw 'support-query: IDENTITY_ENDPOINT / IDENTITY_HEADER are not set - not a Container Apps job with a managed identity' }
  $uri = $endpoint + $(if ($endpoint.Contains('?')) { '&' } else { '?' }) + 'api-version=2019-08-01&resource=' + [uri]::EscapeDataString($Audience) + '&client_id=' + [uri]::EscapeDataString($ClientId)
  $call = @{ Method = 'GET'; Uri = $uri; Headers = @{ 'X-IDENTITY-HEADER' = $header }; Body = $null; ContentType = $null }
  $resp = if ($HttpInvoker) { & $HttpInvoker $call } else { Invoke-SupportQueryHttp -Call $call }
  $tok = [string](Get-SupportQueryMember $resp 'access_token')
  if (-not $tok) { throw 'support-query: the identity endpoint returned no access_token' }
  return $tok
}

function Send-SupportQueryOutcome {
  <#
  .SYNOPSIS
    Posts the outcome to Invardia's API (never to storage): an export's chunks first, in order, to
    POST /api/support/<product>/query-results/<requestId>/chunks/<n> (n = 0, 1, 2 ...), then the result / manifest / refusal body
    to POST /api/support/<product>/query-results/<requestId>. Authorization: Bearer <managed-identity token>. The export file is
    deleted afterwards (also on a failure). BaseUrl is https only, a build-time value - never from
    anything the job-start override can set; no redirect is followed. Returns the number of calls made.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Outcome, [Parameter(Mandatory)][string]$Product, [Parameter(Mandatory)][string]$Token,
    [string]$BaseUrl = 'https://invardia.com', [scriptblock]$HttpInvoker
  )
  Set-StrictMode -Version 3.0
  if ($Product -cnotmatch '^[a-z]{2,8}\z') { throw 'support-query: bad product' }
  if ($BaseUrl -cnotmatch '^https://[A-Za-z0-9.-]+(:\d{1,5})?/?\z') { throw 'support-query: BaseUrl must be https://<host> - a token is never sent over plain http' }
  # an unknown outcome (the export's final row is present though this run saw its commit fail) posts NOTHING
  if ($Outcome.PSObject.Properties['NoPost'] -and $Outcome.NoPost) {
    if ($Outcome.ExportPath) { Remove-SupportQueryExportFile -Path $Outcome.ExportPath }
    return 0
  }
  if (-not $Outcome.RequestId) { throw 'support-query: the request carries no readable requestId - there is no result route to post the refusal to' }
  $rid = [uri]::EscapeDataString([string]$Outcome.RequestId)
  $base = $BaseUrl.TrimEnd('/') + "/api/support/$Product/query-results/$rid"
  $headers = @{ Authorization = "Bearer $Token" }
  $calls = 0
  $send = { param($c) if ($HttpInvoker) { [void](& $HttpInvoker $c) } else { [void](Invoke-SupportQueryHttp -Call $c) } }
  try {
    if (-not $Outcome.Refused -and $Outcome.Mode -eq 'export') {
      $fs = [System.IO.File]::OpenRead($Outcome.ExportPath)
      try {
        $buf = [byte[]]::new([int]$Outcome.ChunkBytes)
        for ($n = 0; $n -lt $Outcome.Chunks; $n++) {
          $got = 0
          while ($got -lt $buf.Length) { $k = $fs.Read($buf, $got, $buf.Length - $got); if ($k -le 0) { break }; $got += $k }
          $part = [byte[]]::new($got); [Array]::Copy($buf, $part, $got)
          & $send @{ Method = 'POST'; Uri = "$base/chunks/$n"; Headers = $headers; Body = $part; ContentType = 'application/octet-stream' }
          $calls++
        }
      } finally { $fs.Dispose() }
    }
    & $send @{ Method = 'POST'; Uri = $base; Headers = $headers; Body = [byte[]]$Outcome.Json; ContentType = 'application/json; charset=utf-8' }
    $calls++
  } finally {
    if ($Outcome.ExportPath) { Remove-SupportQueryExportFile -Path $Outcome.ExportPath }
  }
  return $calls
}

# ---------------------------------------------------------------------------------------------------------------- the real SQL seam
function New-SupportQuerySqlSession {
  <#
  .SYNOPSIS
    The default SQL seam over SqlClient (.NET, no module): opens ONE connection as the job's read identity (pass its access token
    for https://database.windows.net/) and returns the scriptblock Invoke-SupportQueryRequest -Sql takes. Uses
    Microsoft.Data.SqlClient when loaded, else System.Data.SqlClient. Call & $seam @{ Op = 'Close' } at the end.
    -Connection: an OPEN SqlConnection the product made itself (as the read identity) instead of -ConnectionString.
  #>
  [CmdletBinding(DefaultParameterSetName = 'String')]
  param([Parameter(Mandatory, ParameterSetName = 'String')][string]$ConnectionString, [Parameter(ParameterSetName = 'String')][string]$AccessToken,
    [Parameter(Mandatory, ParameterSetName = 'Open')]$Connection)
  Set-StrictMode -Version 3.0
  if ($PSCmdlet.ParameterSetName -eq 'Open') {
    if ($null -eq $Connection -or [string]$Connection.State -ne 'Open') { throw 'support-query: -Connection must be an open SqlConnection' }
    $st = @{ Conn = $Connection; Tx = $null }
    return (New-SupportQuerySqlSeam -State $st)
  }
  # Microsoft.Data.SqlClient when the image has loaded it; else System.Data.SqlClient, which PowerShell 7 ships but (7.2) does
  # not load until asked - load it here, by its assembly name (no module, nothing downloaded)
  $type = 'Microsoft.Data.SqlClient.SqlConnection' -as [type]
  if (-not $type) { $type = 'System.Data.SqlClient.SqlConnection' -as [type] }
  if (-not $type) { try { Add-Type -AssemblyName System.Data.SqlClient -ErrorAction Stop } catch { }; $type = 'System.Data.SqlClient.SqlConnection' -as [type] }
  if (-not $type) { throw 'support-query: no SqlClient is available in this image' }
  $conn = $type::new($ConnectionString)
  if ($AccessToken) { $conn.AccessToken = $AccessToken }
  $conn.Open()
  $st = @{ Conn = $conn; Tx = $null }
  return (New-SupportQuerySqlSeam -State $st)
}

function New-SupportQuerySqlSeam {
  # the seam scriptblock over one connection ($State.Conn) - see the file header for its ops
  param([hashtable]$State)
  $st = $State
  return {
    param($Op)
    $addParams = {
      param($cmd, $list)
      foreach ($p in @($list)) {
        $sp = $cmd.CreateParameter(); $sp.ParameterName = $p.Name
        $sp.DbType = [System.Data.DbType]$p.DbType
        if ($p.Size -gt 0) { $sp.Size = [int]$p.Size }
        $sp.Value = $(if ($null -eq $p.Value) { [System.DBNull]::Value } else { $p.Value })
        [void]$cmd.Parameters.Add($sp)
      }
    }
    switch ($Op.Op) {
      'Begin' {
        $lvl = if ($Op.Isolation -eq 'Snapshot') { [System.Data.IsolationLevel]::Snapshot } else { [System.Data.IsolationLevel]::ReadCommitted }
        $st.Tx = $st.Conn.BeginTransaction($lvl)
      }
      'Commit' { $st.Tx.Commit(); $st.Tx = $null }
      'Rollback' { if ($st.Tx) { try { $st.Tx.Rollback() } catch { }; $st.Tx = $null } }
      'Close' { if ($st.Tx) { try { $st.Tx.Rollback() } catch { } }; $st.Conn.Dispose() }
      'IsolationState' {
        $cmd = $st.Conn.CreateCommand(); $cmd.CommandTimeout = 30
        $cmd.CommandText = 'SELECT is_read_committed_snapshot_on, snapshot_isolation_state FROM sys.databases WHERE database_id = DB_ID();'
        $rd = $cmd.ExecuteReader()
        try {
          if ($rd.Read()) { return @{ ReadCommittedSnapshot = [bool]$rd.GetValue(0); SnapshotAllowed = ([int]$rd.GetValue(1) -eq 1) } }
          return @{ ReadCommittedSnapshot = $false; SnapshotAllowed = $false }
        } finally { $rd.Dispose(); $cmd.Dispose() }
      }
      'Query' {
        $cmd = $st.Conn.CreateCommand(); $cmd.Transaction = $st.Tx
        $cmd.CommandText = $Op.Text; $cmd.CommandTimeout = [int]$Op.TimeoutSeconds
        & $addParams $cmd $Op.Parameters
        $rd = $cmd.ExecuteReader([System.Data.CommandBehavior]::SequentialAccess)
        $cols = for ($i = 0; $i -lt $rd.FieldCount; $i++) { $rd.GetName($i) }
        $w = [pscustomobject]@{ Reader = $rd; Command = $cmd; Columns = [string[]]@($cols); Current = $null }
        $w | Add-Member -MemberType ScriptMethod -Name Read -Value {
          if (-not $this.Reader.Read()) { $this.Current = $null; return $false }
          $vals = [object[]]::new($this.Reader.FieldCount); [void]$this.Reader.GetValues($vals); $this.Current = $vals; return $true
        }
        $w | Add-Member -MemberType ScriptMethod -Name Cancel -Value { $this.Command.Cancel() }
        $w | Add-Member -MemberType ScriptMethod -Name Close -Value { $this.Reader.Dispose(); $this.Command.Dispose() }
        return $w
      }
      'Rows' {
        $cmd = $st.Conn.CreateCommand(); $cmd.Transaction = $st.Tx
        $cmd.CommandText = $Op.Text; $cmd.CommandTimeout = [int]$Op.TimeoutSeconds
        & $addParams $cmd $Op.Parameters
        $rd = $cmd.ExecuteReader()
        $out = [System.Collections.Generic.List[object]]::new()
        try {
          while ($rd.Read()) {
            $o = [ordered]@{}
            for ($i = 0; $i -lt $rd.FieldCount; $i++) { $o[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }
            $out.Add([pscustomobject]$o)
          }
        } finally { $rd.Dispose(); $cmd.Dispose() }
        return , $out.ToArray()
      }
      'Journal' {
        $cmd = $st.Conn.CreateCommand(); $cmd.Transaction = $st.Tx
        $cmd.CommandType = [System.Data.CommandType]::StoredProcedure; $cmd.CommandText = $Op.Procedure; $cmd.CommandTimeout = [int]$Op.TimeoutSeconds
        & $addParams $cmd $Op.Parameters
        try { [void]$cmd.ExecuteNonQuery() } finally { $cmd.Dispose() }
      }
      default { throw "support-query: unknown seam op '$($Op.Op)'" }
    }
  }.GetNewClosure()
}
