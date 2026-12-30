#Requires -Version 5.1
<#
    PASSWORDLESS-ONLY ACCOUNTS ARE READ, NOT GUESSED (REQUIREMENTS #549, owner 2026-10-10: "Yes, add the permission").

    The identity discovery reads each kept user's authentication methods -- GET /users/{id}/authentication/methods --
    through Microsoft Graph $batch (20 users per request) and decides si_passwordless_only from what it gets back.
    Application permission: UserAuthenticationMethod.Read.All (config/permissions.locked.json, collection identity).

    🔒 THE RULE (docs/DESIGN.md "Passwordless-only accounts" carries the same text)
      false   the user's method list was read completely and holds a #microsoft.graph.passwordAuthenticationMethod.
              A password that exists is a password that can be used: Graph cannot say that a password is blocked by
              Conditional Access or an authentication strength, so a password that is present always counts (the
              strictest correct reading).
      true    the list was read completely, it holds NO password method, the account is a cloud-only MEMBER account
              (not synchronised from Active Directory, not a guest / external account) and it holds at least one method
              Microsoft documents as a way to sign in without a password: FIDO2 security key / passkey, Windows Hello
              for Business, Microsoft Authenticator, platform credential (macOS), certificate-based authentication,
              Temporary Access Pass, SMS sign-in (phone), QR code.
      unknown everything else: the read was refused (no permission / consent yet), throttled out, stopped part-way, the
              list was paged (not read whole), the user was not read (guest, soft-deleted, disabled while disabled
              accounts are not collected), a synchronised or guest account without a cloud password method (its password
              lives in Active Directory or in its home tenant, which this read cannot see), or a list with no password
              and no sign-in method.
      UNKNOWN IS NEVER FALSE: a report reads unknown as "may use a password".

    COMPLETENESS
      Per user: ReadComplete (this user's list was read whole). Per run: Get-SIEntraAuthMethodsState -- Requested /
      Read / Unread / Refused / Throttled / Complete / Error. The discovery stamps ENTRA_AuthMethodsReadComplete and
      ENTRA_PasswordlessOnly on every user it builds; the record part 'authenticationMethods' of the user's Entra record
      is written only for a user whose list was read whole.

    THROTTLING IS NORMAL (#532): a 429 / 503 / 504 is retried (the batch's own Retry-After, and each throttled item's
    Retry-After), the users still throttled after the last round stay unknown, and the run says so in ONE plain
    information line -- never a warning, never a failed run. A refused read (401 / 403) stops the read at once (the
    permission is tenant-wide; reading on would only collect more refusals) and says so in ONE plain line.

    Offline-testable: every Graph call goes through -Post (test seam) and every wait through -Sleep.
#>

. ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '_shared', 'SI-OutboundTrust.ps1'))   # Test-SITokenHost

$script:SIAuthMethodPasswordType = '#microsoft.graph.passwordauthenticationmethod'
# Microsoft's documented authentication method types that sign a user in WITHOUT a password (lower case, as compared)
$script:SIAuthMethodPasswordlessSignInTypes = @(
    '#microsoft.graph.fido2authenticationmethod',
    '#microsoft.graph.windowshelloforbusinessauthenticationmethod',
    '#microsoft.graph.microsoftauthenticatorauthenticationmethod',
    '#microsoft.graph.platformcredentialauthenticationmethod',
    '#microsoft.graph.x509certificateauthenticationmethod',
    '#microsoft.graph.temporaryaccesspassauthenticationmethod',
    '#microsoft.graph.phoneauthenticationmethod',
    '#microsoft.graph.qrcodepinauthenticationmethod'
)
$script:SIAuthMethodBatchSize = 20

if (-not (Get-Variable -Name _SICache -Scope Script -ErrorAction SilentlyContinue)) { $script:_SICache = @{} }

function Get-SIAuthMethodTypes {
    <# PURE. The lower-cased @odata.type of each method object (strings are taken as types). #>
    param([AllowNull()]$Methods)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($m in @($Methods)) {
        if ($null -eq $m) { continue }
        $t = $null
        if ($m -is [string]) { $t = $m }
        elseif ($m -is [System.Collections.IDictionary]) { $t = [string]$m['@odata.type'] }
        else { $p = $m.PSObject.Properties['@odata.type']; if ($p) { $t = [string]$p.Value } }
        if ($t) { $out.Add($t.Trim().ToLowerInvariant()) }
    }
    # one by one: every caller collects with @(...), and a `, $array` return read through @() nests (one element: the array)
    foreach ($t in $out) { $t }
}

function Test-SIAuthMethodUserIsCloudMember {
    <# PURE. $true for a cloud-only member account: not synchronised from AD, userType Member, no #EXT# in the UPN. #>
    param([AllowNull()]$User)
    if ($null -eq $User) { return $false }
    if ($User.PSObject.Properties['onPremisesSyncEnabled'] -and [bool]$User.onPremisesSyncEnabled) { return $false }
    $type = ''; if ($User.PSObject.Properties['userType']) { $type = [string]$User.userType }
    if ($type -and $type -ne 'Member') { return $false }
    $upn = ''; if ($User.PSObject.Properties['userPrincipalName']) { $upn = [string]$User.userPrincipalName }
    if ($upn -match '#EXT#') { return $false }
    return $true
}

function Get-SIPasswordlessOnlyVerdict {
    <#
        PURE. si_passwordless_only for ONE user: $true / $false / $null (unknown). The rule is in the header above.
          -Methods       the method objects (or their @odata.type strings) the read returned
          -ReadComplete  the user's list was read whole -- anything else is unknown, never false
          -User          the Graph user (onPremisesSyncEnabled, userType, userPrincipalName)
    #>
    param([AllowNull()]$Methods, [bool]$ReadComplete, [AllowNull()]$User)
    if (-not $ReadComplete) { return $null }
    $types = @(Get-SIAuthMethodTypes -Methods $Methods)
    if ($types -contains $script:SIAuthMethodPasswordType) { return $false }
    if (-not (Test-SIAuthMethodUserIsCloudMember -User $User)) { return $null }
    foreach ($t in $types) { if ($script:SIAuthMethodPasswordlessSignInTypes -contains $t) { return $true } }
    return $null
}

function Select-SIAuthMethodReadUsers {
    <#
        PURE. The users whose methods are read: the users the identity profile keeps and for whom the answer can be
        true or false -- not soft-deleted, not a guest / external account (their sign-in methods live in their home
        tenant), and a disabled account only while disabled accounts are collected (SI_DisabledAssets_Collect,
        -IncludeDisabled).
    #>
    param([AllowNull()]$Users, [bool]$IncludeDisabled = $true)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($u in @($Users)) {
        if ($null -eq $u -or -not $u.PSObject.Properties['id'] -or -not [string]$u.id) { continue }
        if ($u.PSObject.Properties['ENTRA_IsDeleted'] -and [bool]$u.ENTRA_IsDeleted) { continue }
        if ($u.PSObject.Properties['deletedDateTime'] -and $u.deletedDateTime) { continue }
        $type = ''; if ($u.PSObject.Properties['userType']) { $type = [string]$u.userType }
        if ($type -and $type -ne 'Member') { continue }
        if ($u.PSObject.Properties['userPrincipalName'] -and [string]$u.userPrincipalName -match '#EXT#') { continue }
        if (-not $IncludeDisabled -and $u.PSObject.Properties['accountEnabled'] -and $u.accountEnabled -eq $false) { continue }
        $out.Add($u)
    }
    # one by one (the caller collects with @(...); a `, $array` return read through @() nests)
    foreach ($u in $out) { $u }
}

function Get-SIAuthMethodItemRetryAfter {
    <# PURE. A $batch item's Retry-After in seconds ($null when absent). #>
    param([AllowNull()]$Item)
    if ($null -eq $Item -or -not $Item.PSObject.Properties['headers'] -or $null -eq $Item.headers) { return $null }
    foreach ($p in $Item.headers.PSObject.Properties) {
        if ($p.Name -ieq 'Retry-After') { $s = 0; if ([int]::TryParse([string]$p.Value, [ref]$s)) { return [Math]::Max(0, $s) } }
    }
    if ($Item.headers -is [System.Collections.IDictionary]) {
        foreach ($k in $Item.headers.Keys) { if ([string]$k -ieq 'Retry-After') { $s = 0; if ([int]::TryParse([string]$Item.headers[$k], [ref]$s)) { return [Math]::Max(0, $s) } } }
    }
    $null
}

function ConvertTo-SIAuthMethodThrottlePercent {
    <# PURE. #1144 P3: Microsoft Graph's x-ms-throttle-limit-percentage (sent only above 0.8 of the limit; 0.8 .. 1.8) as a
       fraction; a value written as a percent (85) is read as 0.85. $null when it does not read as a number. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    $v = 0.0
    if (-not [double]::TryParse(([string]$Value).Trim().TrimEnd('%'), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$v)) { return $null }
    if ($v -gt 5) { $v = $v / 100.0 }
    $v
}

function Test-SIAuthMethodWaveNearLimit {
    <#
        PURE. #1144 P3: did Microsoft say, anywhere in one wave's outcomes, that the tenant is above 0.8 of its limit -- on the
        $batch request itself (ThrottlePercent) or on one of its answers (the item's x-ms-throttle-limit-percentage header)?
    #>
    param([AllowNull()][object[]]$Outcomes, [double]$Above = 0.8)
    foreach ($o in @($Outcomes)) {
        if ($null -eq $o) { continue }
        if ($o.PSObject.Properties['ThrottlePercent'] -and $null -ne $o.ThrottlePercent -and [double]$o.ThrottlePercent -gt $Above) { return $true }
        $r = $o.Response
        if ($null -eq $r -or -not $r.PSObject.Properties['responses']) { continue }
        foreach ($it in @($r.responses)) {
            if ($null -eq $it -or -not $it.PSObject.Properties['headers'] -or $null -eq $it.headers) { continue }
            $hs = @(); if ($it.headers -is [System.Collections.IDictionary]) { $hs = @(foreach ($k in $it.headers.Keys) { [pscustomobject]@{ Name = [string]$k; Value = $it.headers[$k] } }) } else { $hs = @($it.headers.PSObject.Properties) }
            foreach ($h in $hs) {
                if ([string]$h.Name -ieq 'x-ms-throttle-limit-percentage') { $p = ConvertTo-SIAuthMethodThrottlePercent $h.Value; if ($null -ne $p -and $p -gt $Above) { return $true } }
            }
        }
    }
    $false
}

function Get-SIAuthMethodsMissingLine {
    <# PURE. The one plain line a run prints when the sign-in methods could not be read for every user. Customer text. #>
    param([Parameter(Mandatory)]$State)
    if ([bool]$State.Refused) {
        return 'Passwordless sign-in could not be checked this run: Microsoft refused to list the users'' sign-in methods. SecurityInsight''s identity needs the Microsoft Graph application permission UserAuthenticationMethod.Read.All with admin consent -- run the permission setup again (setup\Grant-SIIdentity.ps1 -Apply, or setup\Grant-SIIdentity.ps1 -AppId <client id> -Apply for an app registration). Until then "passwordless only" shows as unknown, never as no.'
    }
    $why = if ([bool]$State.Throttled) { 'Microsoft asked SecurityInsight to slow down' } elseif ([string]$State.Error) { [string]$State.Error } else { 'no reason given' }
    ('Passwordless sign-in was checked for {0:N0} of {1:N0} users this run; the rest were not read ({2}). For those users "passwordless only" shows as unknown, never as no.' -f [int]$State.Read, [int]$State.Requested, $why)
}

function Update-SIAuthMethodConcurrency {
    <#
        PURE (changes -State). #874: how many $batch requests the next wave sends -- one more after a wave Microsoft answered
        without a 429, half (never below one) after a throttled wave. Returns the new number.
        #1144 P2/P3 (the background read): while -State.Doubling is on (the background read starts so, until Microsoft first
        asks to slow down) a clean wave DOUBLES it instead; the first throttled wave turns doubling off for good (then +1 /
        half). -Hold: Microsoft said the tenant is near its limit (x-ms-throttle-limit-percentage above 0.8) -- the number
        stays as it is (counted in -State.HeldWaves). No fixed ceiling: Microsoft's answers decide.
        -Sent: how many requests the wave just answered really sent. A wave that sent FEWER than the pace allowed (there was
        no more work) does not raise the pace: the pace grows only when it was used, so it stays within twice the widest wave
        sent. Before, every clean wave doubled it whatever was sent, and across one collection's batched reads it reached
        2,147,483,648 -- past a whole number's limit -- and the whole service-principal read stopped. 0 = not said (as before).
    #>
    param([Parameter(Mandatory)]$State, [bool]$Throttled, [bool]$Hold = $false, [long]$Sent = 0)
    $c = [Math]::Max(1L, [long][Math]::Min([double][int]::MaxValue, [double]$State.Concurrency))
    $dbl = [bool]($State.PSObject.Properties['Doubling'] -and $State.Doubling)
    if ($Throttled) {
        $c = [Math]::Max(1L, [long][Math]::Floor($c / 2))
        if ($State.PSObject.Properties['ThrottledWaves']) { $State.ThrottledWaves = [int]$State.ThrottledWaves + 1 }
        if ($State.PSObject.Properties['Doubling']) { $State.Doubling = $false }
    } elseif ($Hold) {
        if ($State.PSObject.Properties['HeldWaves']) { $State.HeldWaves = [int]$State.HeldWaves + 1 }
    } elseif ($Sent -gt 0 -and $Sent -lt $c) {
        # the pace was not used up: nothing measured says Microsoft takes more -- it stays
    } elseif ($dbl) { $c = $c * 2 }
    else { $c = $c + 1 }
    # a whole number (Int32) is what every reader of the pace takes; never past it
    if ($c -gt [int]::MaxValue) { $c = [long][int]::MaxValue }
    $State.Concurrency = [int]$c
    [int]$c
}

function Invoke-SIAuthMethodBatchRequests {
    <#
        #874: the $batch bodies sent to Microsoft Graph AT ONCE (one HTTP request each, all in flight together) -- one outcome
        per body, in order: @{ Response (the parsed answer); Status (0 = no answer); RetryAfter (seconds or $null); Error }.
        Never throws. REST / .NET only.
    #>
    param([Parameter(Mandatory)][string]$Token, [string[]]$Bodies = @(), [int]$TimeoutSeconds = 100)
    $out = New-Object System.Collections.Generic.List[object]
    if (@($Bodies).Count -eq 0) { return , $out.ToArray() }
    try { Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue } catch { }
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
    try {
        $tasks = New-Object System.Collections.Generic.List[object]
        foreach ($b in @($Bodies)) {
            try {
                $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::Post), 'https://graph.microsoft.com/v1.0/$batch'
                $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $Token
                $req.Content = New-Object System.Net.Http.StringContent ([string]$b), ([System.Text.Encoding]::UTF8), 'application/json'
                $tasks.Add($client.SendAsync($req))
            } catch { $tasks.Add($_.Exception) }
        }
        foreach ($t in $tasks) {
            if ($t -is [System.Exception]) { $out.Add([pscustomobject]@{ Response = $null; Status = 0; RetryAfter = $null; Error = $t.Message }); continue }
            try {
                $resp = $t.GetAwaiter().GetResult()
                $status = [int]$resp.StatusCode
                $ra = $null
                # (PowerShell hands a Nullable<T> over as T or $null: .Delta is a TimeSpan here, .Date a DateTimeOffset)
                try { $rah = $resp.Headers.RetryAfter; if ($rah) { if ($null -ne $rah.Delta) { $ra = [int][Math]::Ceiling(([TimeSpan]$rah.Delta).TotalSeconds) } elseif ($null -ne $rah.Date) { $ra = [int][Math]::Max(0, [Math]::Ceiling((([DateTimeOffset]$rah.Date).UtcDateTime - [datetime]::UtcNow).TotalSeconds)) } } } catch { }
                # #1144 P3: how near the tenant is to Microsoft's limit (0..1, $null when Microsoft did not say)
                $pct = $null
                try { $hv = $null; if ($resp.Headers.TryGetValues('x-ms-throttle-limit-percentage', [ref]$hv)) { $pct = ConvertTo-SIAuthMethodThrottlePercent @($hv)[0] } } catch { }
                $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $parsed = $null
                if ($status -eq 200 -and $text) { try { $parsed = $text | ConvertFrom-Json } catch { $parsed = $null } }
                $err = ''; if ($status -ne 200) { $err = ('{0} {1}' -f $status, [string]$resp.ReasonPhrase) }
                $out.Add([pscustomobject]@{ Response = $parsed; Status = $status; RetryAfter = $ra; Error = $err; ThrottlePercent = $pct })
                $resp.Dispose()
            } catch {
                $m = $_.Exception.Message; if ($_.Exception.InnerException) { $m = $_.Exception.InnerException.Message }
                $out.Add([pscustomobject]@{ Response = $null; Status = 0; RetryAfter = $null; Error = $m })
            }
        }
    } finally { $client.Dispose() }
    , $out.ToArray()
}

# =====================================================================================================================
#  MANY PER-OBJECT GRAPH READS THROUGH $batch (#1383, owner 2026-11-25 "Batch the Graph calls"). Measured on the internal
#  install: the identity collection spent ~460 s on its 194 privilege-holding groups (members, PIM for Groups schedules,
#  activated memberships) and ~120 s on 1,617 service principals' application permissions -- every read one call at a time.
#  These reads now go 20 per $batch request, several requests in flight together, at the SAME pace as the sign-in methods
#  read above (Invoke-SIAuthMethodBatchRequests, Update-SIAuthMethodConcurrency, Test-SIAuthMethodWaveNearLimit,
#  Get-SIAuthMethodItemRetryAfter: a clean wave doubles the next until Microsoft first asks to slow down, then +1 / half;
#  held near Microsoft's limit; each Retry-After waited once per wave). The same path for every tenant size; no cap.
# =====================================================================================================================
function Invoke-SIGraphBatchWave {
    <# One wave: the $batch bodies sent AT ONCE with the run's current Graph token (Get-SIGraphToken when it is loaded;
       -ForceRefresh after a 401). Outcomes as Invoke-SIAuthMethodBatchRequests. The seam the tests replace. #>
    param([string]$Token, [string[]]$Bodies = @(), [switch]$ForceRefresh)
    $tk = $Token
    if (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue) {
        try { $t2 = if ($ForceRefresh) { [string](Get-SIGraphToken -Resource Graph -ForceRefresh) } else { [string](Get-SIGraphToken -Resource Graph) }; if ($t2) { $tk = $t2 } } catch { }
    }
    Invoke-SIAuthMethodBatchRequests -Token $tk -Bodies $Bodies
}

function ConvertTo-SIGraphBatchUrl {
    <# PURE. A Graph URL as one $batch item names it: relative to v1.0, a space written %20 (the text of a $filter). #>
    param([string]$Url)
    $u = [string]$Url
    if ($u -match '^https://graph\.microsoft\.com/v1\.0(/.*)$') { $u = $Matches[1] }
    $u.Replace(' ', '%20')
}

function Invoke-SIGraphBatchGet {
    <#
        GET each request's URL through Microsoft Graph $batch (20 per request; the waves as above) and answer EVERY request:
          -Requests  @( @{ Key; Url } ... )  -- Url relative to v1.0 ('/groups/<id>/transitiveMembers?$select=id')
        Returns @{ Items = @{ <Key> = @{ Status; Rows; Error; Code } }; Requests; Waves; MaxConcurrency; ThrottledWaves;
        HeldWaves; SleptSeconds; Stopped }:
          Status 200 -- Rows = the answer's value (every page: an answer with an @odata.nextLink is read on through
                        Invoke-SIGraphPaged, as the single read did); an answer that is one object = that object
          Status <the item's HTTP status> -- a permanent answer (400 / 401 after a new token / 403 / 404 ...): Error and Code
                        (the Graph error code, e.g. Request_ResourceNotFound) say what
          Status 429 / 502 / 503 / 504 / 0 -- still transient after -MaxRounds (5 = the attempts Invoke-SIGraphPaged makes)
          Status -1  -- not asked: -StopOnStatus answered first (e.g. 401 / 403: refused for the whole tenant)
        The caller handles a non-200 item exactly as it handled the failed single read it replaces. NEVER THROWS.
        The pace of the run's last batched read is where the next one starts ($script:_SICache 'GraphBatchPace').
        Seams: -PostMany { param([string[]]$Bodies) } (default Invoke-SIGraphBatchWave), -Sleep { param($Seconds) }.
    #>
    param([string]$Token, [AllowNull()][object[]]$Requests = @(), [scriptblock]$PostMany, [scriptblock]$Sleep,
          [int]$MaxRounds = 5, [int]$MaxDelaySeconds = 60, [int[]]$StopOnStatus = @(), [string]$Label = '')
    if (-not (Get-Variable -Name _SICache -Scope Script -ErrorAction SilentlyContinue) -or $null -eq $script:_SICache) { $script:_SICache = @{} }
    $start = 1; $dbl = $true
    if ($script:_SICache.ContainsKey('GraphBatchPace') -and $script:_SICache['GraphBatchPace']) {
        $start = [Math]::Max(1, [int]$script:_SICache['GraphBatchPace'].Concurrency); $dbl = [bool]$script:_SICache['GraphBatchPace'].Doubling
    }
    $res = [pscustomobject]@{ Items = @{}; Requests = 0; Waves = 0; Concurrency = $start; MaxConcurrency = 0; ThrottledWaves = 0; HeldWaves = 0
        Doubling = $dbl; SleptSeconds = 0.0; Stopped = $false }
    $byKey = @{}; $pending = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Requests)) {
        if ($null -eq $r) { continue }
        $k = [string]$r.Key; if (-not $k -or $byKey.ContainsKey($k)) { continue }
        $byKey[$k] = ConvertTo-SIGraphBatchUrl ([string]$r.Url); $pending.Add($k)
    }
    if ($pending.Count -eq 0) { return $res }
    if (-not $Sleep) { $Sleep = { param($Seconds) Start-Sleep -Seconds $Seconds } }
    $renew = $false; $renewed = $false
    if (-not $PostMany) { $PostMany = { param([string[]]$Bodies) Invoke-SIGraphBatchWave -Token $Token -Bodies $Bodies -ForceRefresh:$renew } }
    $last = @{}   # key -> the last transient answer (Status / Error), for a request still transient after the last round
    $final = { param($Key, $Status, $Rows, $Err, $Code) $res.Items[$Key] = [pscustomobject]@{ Status = [int]$Status; Rows = @($Rows); Error = [string]$Err; Code = [string]$Code } }
    $readOn = {
        param($Key, $Body)
        $rows = New-Object System.Collections.Generic.List[object]
        if ($Body -and $Body.PSObject.Properties['value']) { foreach ($v in @($Body.value)) { if ($null -ne $v) { $rows.Add($v) } } }
        elseif ($Body -and $Body.PSObject.Properties['id']) { $rows.Add($Body) }
        $next = $null; if ($Body -and $Body.PSObject.Properties['@odata.nextLink']) { $next = [string]$Body.'@odata.nextLink' }
        if ($next) {
            if (-not (Get-Command -Name Invoke-SIGraphPaged -ErrorAction SilentlyContinue)) { & $final $Key 0 @() 'an answer of more than one page could not be read on (the pager is not loaded)' ''; return }
            try { $hostWhy = Test-SITokenHost -Resource 'https://graph.microsoft.com/' -Uri $next; if ($hostWhy) { throw ('Microsoft Graph {0}' -f $hostWhy) }
                foreach ($v in @(Invoke-SIGraphPaged -RelativeUrl $next -Token $Token)) { if ($null -ne $v) { $rows.Add($v) } } }
            catch {
                $st = 0; if (Get-Command -Name Get-SIGraphHttpStatus -ErrorAction SilentlyContinue) { try { $st = [int](Get-SIGraphHttpStatus -ErrorRecord $_) } catch { $st = 0 } }
                & $final $Key $st @() ([string]$_.Exception.Message) ''; return
            }
        }
        & $final $Key 200 $rows.ToArray() '' ''
    }
    for ($round = 1; $round -le $MaxRounds -and $pending.Count -gt 0 -and -not $res.Stopped; $round++) {
        $retry = New-Object System.Collections.Generic.List[string]
        $wait = 0
        $chunks = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $pending.Count; $i += $script:SIAuthMethodBatchSize) { $chunks.Add(@($pending.GetRange($i, [Math]::Min($script:SIAuthMethodBatchSize, $pending.Count - $i)))) }
        $next = 0; $paid = $false; $lastWaveThrottled = $false
        while ($next -lt $chunks.Count -and -not $res.Stopped) {
            $width = [Math]::Max(1, [Math]::Min([int]$res.Concurrency, $chunks.Count - $next))
            $wave = $chunks.GetRange($next, $width).ToArray(); $next += $width
            $bodies = foreach ($chunk in $wave) {
                $reqs = for ($j = 0; $j -lt $chunk.Count; $j++) { @{ id = [string]($j + 1); method = 'GET'; url = $byKey[$chunk[$j]]; headers = @{ ConsistencyLevel = 'eventual' } } }
                ConvertTo-Json -InputObject @{ requests = @($reqs) } -Depth 6 -Compress
            }
            if ($width -gt [int]$res.MaxConcurrency) { $res.MaxConcurrency = $width }
            $outcomes = & $PostMany @($bodies)
            $outcomes = @($outcomes)
            $renew = $false
            $res.Requests = [int]$res.Requests + $wave.Count; $res.Waves = [int]$res.Waves + 1
            $waveThrottled = $false; $waveWait = 0
            for ($w = 0; $w -lt $wave.Count; $w++) {
                $chunk = @($wave[$w])
                $o = $null; if ($w -lt $outcomes.Count) { $o = $outcomes[$w] }
                if ($null -eq $o -or [int]$o.Status -eq -1) { foreach ($k in $chunk) { $retry.Add($k) }; continue }   # not sent
                $resp = $o.Response
                if ([int]$o.Status -ne 200 -or $null -eq $resp) {
                    $st = [int]$o.Status
                    # an answer that could not be read is no answer (never "no rows"): asked again
                    if ($st -eq 200) { $st = 0 }
                    if ($st -eq 401 -and -not $renewed) { $renewed = $true; $renew = $true; foreach ($k in $chunk) { $retry.Add($k) }; continue }
                    if ($st -in 429, 502, 503, 504 -or $st -eq 0) {
                        if ($st -eq 429) { $waveThrottled = $true }
                        if ($null -ne $o.RetryAfter -and [int]$o.RetryAfter -gt $waveWait) { $waveWait = [int]$o.RetryAfter }
                        foreach ($k in $chunk) { $retry.Add($k); $last[$k] = @{ Status = $st; Error = [string]$o.Error } }
                        continue
                    }
                    # the whole request was answered for good (400 ...): every item in it gets that answer
                    foreach ($k in $chunk) { & $final $k $st @() ('HTTP {0} {1}' -f $st, [string]$o.Error) '' }
                    if ($StopOnStatus -contains $st) { $res.Stopped = $true }
                    continue
                }
                $answered = @{}
                foreach ($item in @($resp.responses)) {
                    if ($null -eq $item) { continue }
                    $n = 0; if (-not [int]::TryParse([string]$item.id, [ref]$n) -or $n -lt 1 -or $n -gt $chunk.Count) { continue }
                    $key = $chunk[$n - 1]; $answered[$key] = $true
                    $st = [int]$item.status
                    if ($st -eq 200) {
                        # an answer without content is no answer, never "none" (an empty list is one: value is there): asked again
                        $body = $item.body
                        if ($body -and ($body.PSObject.Properties['value'] -or $body.PSObject.Properties['id'])) { & $readOn $key $body }
                        else { $retry.Add($key); $last[$key] = @{ Status = 0; Error = 'Microsoft answered without content' } }
                        continue
                    }
                    $msg = ''; $code = ''
                    if ($item.PSObject.Properties['body'] -and $item.body -and $item.body.PSObject.Properties['error'] -and $item.body.error) {
                        $code = [string]$item.body.error.code; $msg = [string]$item.body.error.message
                    }
                    if ($st -eq 401 -and -not $renewed) { $renewed = $true; $renew = $true; $retry.Add($key); continue }
                    if ($st -in 429, 502, 503, 504) {
                        if ($st -eq 429) { $waveThrottled = $true }
                        $ra = Get-SIAuthMethodItemRetryAfter -Item $item
                        if ($null -ne $ra -and $ra -gt $waveWait) { $waveWait = $ra }
                        $retry.Add($key); $last[$key] = @{ Status = $st; Error = ('HTTP {0} {1}' -f $st, $msg).Trim() }
                        continue
                    }
                    & $final $key $st @() ('HTTP {0} {1}: {2}' -f $st, $code, $msg).Trim() $code
                    if ($StopOnStatus -contains $st) { $res.Stopped = $true }
                }
                foreach ($k in $chunk) { if (-not $answered.ContainsKey($k)) { $retry.Add($k) } }
            }
            if ($waveWait -gt $wait) { $wait = $waveWait }
            if ($res.Stopped) { break }
            $null = Update-SIAuthMethodConcurrency -State $res -Throttled $waveThrottled -Hold (Test-SIAuthMethodWaveNearLimit -Outcomes $outcomes) -Sent $width
            $lastWaveThrottled = $waveThrottled
            if ($waveThrottled -and $next -lt $chunks.Count) {
                $d = if ($waveWait -gt 0) { $waveWait } else { 1 }
                if ($d -gt $MaxDelaySeconds) { $d = $MaxDelaySeconds }
                & $Sleep $d
                $res.SleptSeconds = [double]$res.SleptSeconds + [double]$d
                $paid = $true
            }
        }
        # the requests of a wave not sent after the stop are asked again only when there was no stop
        if ($res.Stopped) { foreach ($k in $chunks.GetRange($next, $chunks.Count - $next) | ForEach-Object { $_ }) { $retry.Add([string]$k) } }
        $pending = New-Object System.Collections.Generic.List[string]
        foreach ($k in $retry) { if (-not $res.Items.ContainsKey($k) -and -not $pending.Contains($k)) { $pending.Add($k) } }
        if ($res.Stopped) { break }
        if ($paid -and -not $lastWaveThrottled) { continue }
        if ($pending.Count -gt 0 -and $round -lt $MaxRounds) {
            $d = if ($wait -gt 0) { $wait } else { [int][Math]::Pow(2, $round - 1) }
            if ($d -gt $MaxDelaySeconds) { $d = $MaxDelaySeconds }
            & $Sleep $d
            $res.SleptSeconds = [double]$res.SleptSeconds + [double]$d
        }
    }
    foreach ($k in $pending) {
        if ($res.Items.ContainsKey($k)) { continue }
        if ($res.Stopped) { & $final $k -1 @() 'not asked: Microsoft refused an earlier read of the same kind' ''; continue }
        $l = $last[$k]; if ($l) { & $final $k $l.Status @() ('still not answered after {0} attempt(s): {1}' -f $MaxRounds, $l.Error) '' } else { & $final $k 0 @() ('still not answered after {0} attempt(s)' -f $MaxRounds) '' }
    }
    $script:_SICache['GraphBatchPace'] = [pscustomobject]@{ Concurrency = [int]$res.Concurrency; Doubling = [bool]$res.Doubling }
    if ($Label) {
        $line = ('[perms] {0}: {1:N0} read(s) in {2:N0} request(s) of up to 20, up to {3} at once' -f $Label, $byKey.Count, [int]$res.Requests, [int]$res.MaxConcurrency)
        if ([int]$res.ThrottledWaves -gt 0) { $line += ('; Microsoft asked to slow down {0:N0} time(s)' -f [int]$res.ThrottledWaves) }
        if ([double]$res.SleptSeconds -gt 0) { $line += ('; {0} s waited' -f ([Math]::Round([double]$res.SleptSeconds, 1)).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) }
        if (Get-Command -Name Write-SIInfo -ErrorAction SilentlyContinue) { Write-SIInfo $line } else { Write-Verbose $line }
    }
    $res
}

function Get-SIAuthMethodsPaceLine {
    <# PURE. #874: how the read went -- the requests, the most sent at once, how often Microsoft asked to slow down. Plain text. #>
    param([Parameter(Mandatory)]$State)
    if (-not $State.PSObject.Properties['Requests'] -or [int]$State.Requests -eq 0) { return $null }
    $line = ('[perms] sign-in methods: {0:N0} request(s) of 20 users, up to {1} at once; Microsoft asked to slow down {2:N0} time(s)' -f [int]$State.Requests, [int]$State.MaxConcurrency, [int]$State.ThrottledWaves)
    # #1144: where the read started (the pace the last background run ended on) and how often it held its pace because
    # Microsoft said the tenant was near its limit -- said only when it applies
    if ($State.PSObject.Properties['StartConcurrency'] -and [int]$State.StartConcurrency -gt 1) { $line += ('; started at {0} at once (where the last run ended)' -f [int]$State.StartConcurrency) }
    if ($State.PSObject.Properties['HeldWaves'] -and [int]$State.HeldWaves -gt 0) { $line += ('; held its pace {0:N0} time(s) near Microsoft''s limit' -f [int]$State.HeldWaves) }
    # #1049 F0: how long the read waited before asking again (only said when it waited at all)
    if ($State.PSObject.Properties['SleptSeconds'] -and [double]$State.SleptSeconds -gt 0) {
        $line += ('; {0} s waited before asking again' -f ([Math]::Round([double]$State.SleptSeconds, 1)).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture))
    }
    $line
}

function Get-SIEntraAuthMethodsState {
    <# The outcome of this process's authentication-methods read ($null when it has not run). #>
    if ($script:_SICache.ContainsKey('AuthMethodsState')) { return $script:_SICache['AuthMethodsState'] }
    $null
}

function Reset-SIEntraAuthMethodsState { $script:_SICache.Remove('AuthMethodsState') }

function Get-SIEntraPasswordlessByUser {
    <#
    .SYNOPSIS
        Reads GET /users/{id}/authentication/methods for the given users through Graph $batch (20 per request) and
        returns @{ <userId> = [pscustomobject]@{ ReadComplete; PasswordlessOnly; MethodTypes; Methods (every property of
        every method, ConvertTo-SIAuthMethodRaw, with its device after -ReadDevices); DevicesRead } } for every user whose
        list came back whole, and writes each such user's record part 'authenticationMethods' (New-SIAuthMethodsPart).
        A user not in the map was not read: unknown.
    .NOTES
        Never throws. Accumulates into the run state (Get-SIEntraAuthMethodsState) so a discovery that streams page by
        page calls it once per page; after a refusal it reads nothing more this run.
    #>
    param(
        [Parameter(Mandatory)][string]$Token,
        [AllowNull()]$Users,
        # test seam: { param($Body) } -> the parsed $batch response ({ responses = [...] }); throws like Invoke-RestMethod.
        # A wave's requests go through it one after another.
        [scriptblock]$Post,
        # test seam (#874): { param([string[]]$Bodies) } -> one outcome per body, in order: @{ Response (the parsed $batch
        # response); Status (200, the HTTP status, 0 = no answer, -1 = not sent); RetryAfter (seconds or $null); Error }.
        # Default: the bodies sent AT ONCE (Invoke-SIAuthMethodBatchRequests).
        [scriptblock]$PostMany,
        # test seam: { param($Seconds) }
        [scriptblock]$Sleep,
        [int]$MaxRounds = 5,
        # (no longer used: a request that did not come back is asked again in the next round, with the others -- kept so a
        # caller that passes it still runs)
        [int]$MaxAttempts = 4,
        [int]$MaxDelaySeconds = 60,
        # read the device behind each Windows Hello for Business / Microsoft Authenticator method too ($expand=device). The
        # identity discovery always asks for it; off only keeps the method read on its own (the read's own tests).
        [switch]$ReadDevices,
        # #1144 P2 (the background read): the number of requests the FIRST wave of this process sends -- the pace the last
        # run ended on; 0 / 1 = one, as before. Only used when the run state is made (later calls carry the pace on).
        [int]$StartConcurrency = 0,
        # #1144 P2: a clean wave doubles the next one until Microsoft first asks to slow down (then +1 / half, as before)
        [switch]$Doubling
    )
    $result = @{}
    if (-not $script:_SICache.ContainsKey('AuthMethodsState') -or $null -eq $script:_SICache['AuthMethodsState']) {
        $script:_SICache['AuthMethodsState'] = [pscustomobject]@{ Requested = 0; Read = 0; Unread = 0; PasswordlessOnly = 0; Refused = $false; Throttled = $false; Complete = $true; Error = '' }
    }
    $state = $script:_SICache['AuthMethodsState']
    $list = @($Users | Where-Object { $null -ne $_ -and [string]$_.id })
    if ($list.Count -eq 0) { return $result }
    $state.Requested += $list.Count
    if ($state.Refused) { $state.Unread += $list.Count; $state.Complete = $false; return $result }

    if (-not $Sleep) { $Sleep = { param($Seconds) Start-Sleep -Seconds $Seconds } }
    # in the order the users came (a plain hashtable's key order is arbitrary): the requests follow the user list
    $byId = @{}
    $pending = New-Object System.Collections.Generic.List[string]
    foreach ($u in $list) {
        $k = ([string]$u.id).ToLowerInvariant()
        if (-not $byId.ContainsKey($k)) { $pending.Add($k) }
        $byId[$k] = $u
    }
    $refused = $false; $lastError = ''
    # #874: SEVERAL $batch REQUESTS AT ONCE, AS MANY AS MICROSOFT TAKES. Measured (ring 2, 2026-10-20/21, 143,000 users):
    # one request at a time took 5 hours of the identity collection (~2.5 s a request) and still left 15-20 % of the users
    # unread. Each wave sends -Concurrency requests together (-PostMany); a wave Microsoft answered without a 429 lets the
    # next one send one more, a throttled wave halves it (never below one) -- measured and adapted on every wave, the same
    # for every tenant size, no fixed number. A throttled wave's Retry-After is waited ONCE for the whole wave (never one
    # sleep per request) before the next wave; the throttled users are asked again in the next round, as before.
    if (-not $state.PSObject.Properties['Concurrency']) {
        $start = [Math]::Max(1, $StartConcurrency)
        $state | Add-Member -NotePropertyName Concurrency -NotePropertyValue $start
        $state | Add-Member -NotePropertyName MaxConcurrency -NotePropertyValue 1
        $state | Add-Member -NotePropertyName ThrottledWaves -NotePropertyValue 0
        $state | Add-Member -NotePropertyName Requests -NotePropertyValue 0
        $state | Add-Member -NotePropertyName StartConcurrency -NotePropertyValue $start
        $state | Add-Member -NotePropertyName Doubling -NotePropertyValue ([bool]$Doubling)
        $state | Add-Member -NotePropertyName HeldWaves -NotePropertyValue 0
    }
    if (-not $state.PSObject.Properties['SleptSeconds']) { $state | Add-Member -NotePropertyName SleptSeconds -NotePropertyValue 0.0 }
    if (-not $PostMany) {
        if ($Post) {
            # the single-request seam (tests): the wave's requests one after another, a refusal stops the wave
            $one = $Post
            $PostMany = {
                param([string[]]$Bodies)
                $out = New-Object System.Collections.Generic.List[object]
                $stop = $false
                foreach ($b in $Bodies) {
                    if ($stop) { $out.Add([pscustomobject]@{ Response = $null; Status = -1; RetryAfter = $null; Error = 'not sent: the read was refused' }); continue }
                    try { $out.Add([pscustomobject]@{ Response = (& $one $b); Status = 200; RetryAfter = $null; Error = '' }) } catch {
                        $st = 0
                        try { $rr = $_.Exception.Response; if ($rr -and $rr.StatusCode) { $st = [int]$rr.StatusCode } } catch { }
                        if ($st -eq 0 -and $_.Exception.Message -match '\((\d{3})\)') { $st = [int]$Matches[1] }
                        $ra = $null
                        if (Get-Command -Name Get-SIRetryAfterSeconds -ErrorAction SilentlyContinue) { try { $ra = Get-SIRetryAfterSeconds -ErrorRecord $_ } catch { } }
                        $out.Add([pscustomobject]@{ Response = $null; Status = $st; RetryAfter = $ra; Error = [string]$_.Exception.Message })
                        if ($st -in 401, 403) { $stop = $true }
                    }
                }
                , $out.ToArray()
            }
        } else {
            # (no closure: called from here, it finds $Token and the function of this file where they are)
            # the function hands its outcomes back as ONE array already: never wrapped again (live 2026-10-22: `, @(...)` nested
            # it, so a wave of 2+ requests threw on its first outcome and only the first 20 users were ever read)
            $PostMany = { param([string[]]$Bodies) Invoke-SIAuthMethodBatchRequests -Token $Token -Bodies $Bodies }
        }
    }

    for ($round = 1; $round -le $MaxRounds -and $pending.Count -gt 0 -and -not $refused; $round++) {
        $retry = New-Object System.Collections.Generic.List[string]
        $wait = 0
        # the round's requests, 20 users each
        $chunks = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $pending.Count; $i += $script:SIAuthMethodBatchSize) {
            $chunks.Add(@($pending.GetRange($i, [Math]::Min($script:SIAuthMethodBatchSize, $pending.Count - $i))))
        }
        $next = 0; $paid = $false; $lastWaveThrottled = $false
        while ($next -lt $chunks.Count -and -not $refused) {
            $width = [Math]::Max(1, [Math]::Min([int]$state.Concurrency, $chunks.Count - $next))
            $wave = $chunks.GetRange($next, $width).ToArray(); $next += $width   # (never @(<list>): that is ONE item, the list)
            $bodies = foreach ($chunk in $wave) {
                $reqs = for ($j = 0; $j -lt $chunk.Count; $j++) { @{ id = [string]($j + 1); method = 'GET'; url = ('/users/{0}/authentication/methods' -f $chunk[$j]) } }
                ConvertTo-Json -InputObject @{ requests = @($reqs) } -Depth 5 -Compress
            }
            if ($width -gt [int]$state.MaxConcurrency) { $state.MaxConcurrency = $width }
            # the seam hands its outcomes back as ONE array (`, $list`): taken as it is, never wrapped in another array
            $outcomes = & $PostMany @($bodies)
            $outcomes = @($outcomes)
            $state.Requests = [int]$state.Requests + $wave.Count
            $waveThrottled = $false; $waveWait = 0
            for ($w = 0; $w -lt $wave.Count; $w++) {
            $chunk = @($wave[$w])
            $o = $null; if ($w -lt $outcomes.Count) { $o = $outcomes[$w] }
            if ($null -eq $o -or [int]$o.Status -eq -1) { foreach ($k in $chunk) { $retry.Add($k) }; continue }   # not sent
            $resp = $o.Response
            if ([int]$o.Status -ne 200 -or $null -eq $resp) {
                $status = [int]$o.Status
                if ($status -ne 200) { $lastError = ('HTTP {0} {1}' -f $status, [string]$o.Error) }
                if ($status -in 401, 403) { $refused = $true; break }
                if ($status -eq 429) { $state.Throttled = $true; $waveThrottled = $true }
                if ($status -in 429, 502, 503, 504 -or $status -eq 0) {
                    $ra = $o.RetryAfter
                    if ($null -ne $ra -and [int]$ra -gt $waveWait) { $waveWait = [int]$ra }
                }
                # the whole request did not come back: its users are asked again next round
                foreach ($k in $chunk) { $retry.Add($k) }
                continue
            }
            $answered = @{}
            foreach ($item in @($resp.responses)) {
                if ($null -eq $item) { continue }
                $n = 0; if (-not [int]::TryParse([string]$item.id, [ref]$n) -or $n -lt 1 -or $n -gt $chunk.Count) { continue }
                $key = $chunk[$n - 1]; $answered[$key] = $true
                $status = [int]$item.status
                if ($status -eq 200) {
                    $b = $item.body
                    # a paged list was not read whole -- unknown for this user (never decided from part of the list)
                    if ($b -and $b.PSObject.Properties['@odata.nextLink'] -and $b.'@odata.nextLink') { $state.Complete = $false; continue }
                    $methods = @(); if ($b -and $b.PSObject.Properties['value']) { $methods = @($b.value) }
                    $u = $byId[$key]
                    $types = @(Get-SIAuthMethodTypes -Methods $methods)
                    $verdict = Get-SIPasswordlessOnlyVerdict -Methods $types -ReadComplete $true -User $u
                    # every property Graph returned per method is kept (ConvertTo-SIAuthMethodRaw); the device behind a Windows
                    # Hello / Authenticator method is added by the device read below, then the record part is written
                    $raw = @(foreach ($mo in $methods) { if ($null -ne $mo) { ConvertTo-SIAuthMethodRaw -Method $mo } })
                    $result[[string]$u.id] = [pscustomobject]@{ ReadComplete = $true; PasswordlessOnly = $verdict; MethodTypes = $types; Methods = $raw; DevicesRead = $true }
                    $state.Read++
                    if ($verdict -eq $true) { $state.PasswordlessOnly++ }
                } elseif ($status -in 401, 403) {
                    $refused = $true; $lastError = ('HTTP {0}' -f $status)
                } elseif ($status -in 429, 502, 503, 504) {
                    if ($status -eq 429) { $state.Throttled = $true; $waveThrottled = $true }
                    $ra = Get-SIAuthMethodItemRetryAfter -Item $item
                    if ($null -ne $ra -and $ra -gt $waveWait) { $waveWait = $ra }
                    $retry.Add($key)
                } else {
                    # 404 (gone since the user list was read) or anything else: not read, unknown
                    $state.Complete = $false; $lastError = ('HTTP {0}' -f $status)
                }
            }
            # an item the response did not answer is read again next round
            foreach ($k in $chunk) { if (-not $answered.ContainsKey($k)) { $retry.Add($k) } }
            }
            if ($waveWait -gt $wait) { $wait = $waveWait }
            if ($refused) { break }
            # measure -> adapt: a wave Microsoft throttled halves the next one and its Retry-After is waited ONCE before the
            # next wave of this round (the round's own end waits for the last one); a clean wave lets the next send one more
            # #1144 P3: Microsoft said the tenant is above 0.8 of its limit -> the pace holds (no more requests next wave)
            $null = Update-SIAuthMethodConcurrency -State $state -Throttled $waveThrottled -Hold (Test-SIAuthMethodWaveNearLimit -Outcomes $outcomes) -Sent $width
            $lastWaveThrottled = $waveThrottled
            if ($waveThrottled -and $next -lt $chunks.Count) {
                $d = if ($waveWait -gt 0) { $waveWait } else { 1 }
                if ($d -gt $MaxDelaySeconds) { $d = $MaxDelaySeconds }
                & $Sleep $d
                $state.SleptSeconds = [double]$state.SleptSeconds + [double]$d   # #1049 F0: the time waited, said in the pace line
                $paid = $true
            }
        }
        $pending = $retry
        # the Retry-After was already waited during this round (and the waves after it took their time): the round's end does
        # not wait it again -- only when the LAST wave was throttled, or nothing was throttled (the usual short backoff)
        if ($paid -and -not $lastWaveThrottled) { continue }
        if ($pending.Count -gt 0 -and -not $refused -and $round -lt $MaxRounds) {
            $d = if ($wait -gt 0) { $wait } else { [int][Math]::Pow(2, $round - 1) }
            if ($d -gt $MaxDelaySeconds) { $d = $MaxDelaySeconds }
            & $Sleep $d
            $state.SleptSeconds = [double]$state.SleptSeconds + [double]$d
        }
    }

    $unread = $list.Count - $result.Count
    $state.Unread += $unread
    if ($unread -gt 0) { $state.Complete = $false }
    if ($refused) { $state.Refused = $true; $state.Complete = $false }
    if ($lastError -and -not $state.Error) { $state.Error = $lastError }

    # the devices behind the Windows Hello for Business and Microsoft Authenticator methods ($expand=device): only for the
    # users read whole that hold such a method; a device not read leaves that user's devices unknown (DevicesRead $false)
    if ($ReadDevices -and $result.Count -gt 0 -and -not $refused) {
        $null = Add-SIAuthMethodDevices -Result $result -PostMany $PostMany -Sleep $Sleep -MaxRounds $MaxRounds -MaxDelaySeconds $MaxDelaySeconds -State $state
    }
    # the record part of each user read whole -- the full detail of every method (Add-SIAuthMethodsRecordPart)
    $readAt = [datetime]::UtcNow
    foreach ($k in @($result.Keys)) { Add-SIAuthMethodsRecordPart -User $byId[([string]$k).ToLowerInvariant()] -Result $result[$k] -ReadAt $readAt }
    return $result
}

# ---- THE FULL DETAIL OF EVERY METHOD (owner 2026-11-05: "but i need all these details that per user covers" / "including
# device info" / "it must be covered all in si") ------------------------------------------------------------------------
# The per-user read keeps EVERY property Graph returns per method object (only the @odata.context / @odata.id / navigation
# links are left out); for a Windows Hello for Business and a Microsoft Authenticator method the device it lives on is read
# with $expand=device and kept on the method (the fields below). The record part 'authenticationMethods' carries the raw
# methods AND the SI-shaped items the data model maps to si_auth_methods (one object per method, generic names).

$script:SIAuthMethodDeviceFields = @('id', 'deviceId', 'displayName', 'operatingSystem', 'operatingSystemVersion', 'isCompliant', 'isManaged', 'trustType', 'approximateLastSignInDateTime')
# the method kinds whose device is read, and the endpoint that expands it (Microsoft Graph v1.0)
$script:SIAuthMethodDeviceKinds = [ordered]@{
    '#microsoft.graph.windowshelloforbusinessauthenticationmethod' = 'windowsHelloForBusinessMethods'
    '#microsoft.graph.microsoftauthenticatorauthenticationmethod'  = 'microsoftAuthenticatorMethods'
}

function Get-SIAuthMethodValue {
    <# PURE. A named value of a dictionary or an object ($null when it has none). #>
    param([AllowNull()]$Bag, [string]$Name)
    if ($null -eq $Bag) { return $null }
    if ($Bag -is [System.Collections.IDictionary]) { if ($Bag.Contains($Name)) { return $Bag[$Name] }; return $null }
    $p = $Bag.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    $null
}

function ConvertTo-SIAuthMethodTime {
    <# PURE. A time as ONE fixed text whatever way it came (a [datetime] -- PowerShell 7 reads ISO dates from JSON as dates --
       or ISO text): UTC, 'yyyy-MM-ddTHH:mm:ss[.fffffff]Z' (no trailing zeros). Anything else is returned as it is. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($Value -is [datetime]) {
        $d = $Value; if ($d.Kind -eq [DateTimeKind]::Unspecified) { $d = [datetime]::SpecifyKind($d, [DateTimeKind]::Utc) }
        return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFFZ', $inv).Replace('.Z', 'Z')
    }
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFFZ', $inv).Replace('.Z', 'Z') }
    if ($Value -is [string] -and $Value -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$') {
        $o = [DateTimeOffset]::MinValue
        if ([DateTimeOffset]::TryParse($Value, $inv, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$o)) { return $o.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFFZ', $inv).Replace('.Z', 'Z') }
    }
    $Value
}

function ConvertTo-SIAuthMethodDevice {
    <# PURE. The device of a method, reduced to the fields SI keeps ($null when there is none). #>
    param([AllowNull()]$Device)
    if ($null -eq $Device) { return $null }
    $o = [ordered]@{}
    foreach ($f in $script:SIAuthMethodDeviceFields) { $v = Get-SIAuthMethodValue $Device $f; if ($null -ne $v) { $o[$f] = (ConvertTo-SIAuthMethodTime $v) } }
    if ($o.Count -eq 0) { return $null }
    $o
}

function ConvertTo-SIAuthMethodRaw {
    <#
        PURE. One method object as Graph returned it -> an ordered dictionary of EVERY property (dates as ISO text), less the
        OData bookkeeping (@odata.context / @odata.id / *@odata.navigationLink). A 'device' it carries is reduced to the device
        fields SI keeps. The same object round-trips through the saved results unchanged.
    #>
    param([AllowNull()]$Method)
    $o = [ordered]@{}
    if ($null -eq $Method) { return $o }
    $props = if ($Method -is [System.Collections.IDictionary]) { @(foreach ($k in $Method.Keys) { [pscustomobject]@{ Name = [string]$k; Value = $Method[$k] } }) } else { @($Method.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = $_.Value } }) }
    foreach ($p in $props) {
        $n = [string]$p.Name
        if ($n -in '@odata.context', '@odata.id' -or $n -like '*@odata.navigationLink' -or $n -like '*@odata.associationLink') { continue }
        $v = $p.Value
        if ($n -eq 'device') { $v = ConvertTo-SIAuthMethodDevice $v; if ($null -eq $v) { continue } }
        else { $v = ConvertTo-SIAuthMethodTime $v }
        $o[$n] = $v
    }
    $o
}

function Get-SIAuthMethodShortType {
    <# PURE. '#microsoft.graph.fido2AuthenticationMethod' -> 'fido2' (a type SI does not know keeps its own name). #>
    param([AllowNull()][string]$Type)
    $t = ([string]$Type).Trim()
    if (-not $t) { return '' }
    $t = $t -replace '^#?microsoft\.graph\.', ''
    $t = $t -replace 'AuthenticationMethod$', ''
    if (-not $t) { return '' }
    $t.Substring(0, 1).ToLowerInvariant() + $t.Substring(1)
}

function ConvertTo-SIAuthMethodItem {
    <#
        PURE. One kept method (ConvertTo-SIAuthMethodRaw) -> the si_auth_methods entry: generic names, only the facts the
        method has. type (short), id, displayName, created; phone: phoneNumber, phoneType, smsSignInState; email: emailAddress;
        Authenticator: deviceTag, appVersion; FIDO2: model, aaGuid, attestationLevel, attestationCertificateCount; Windows
        Hello: keyStrength; Temporary Access Pass: lifetimeMinutes, isUsable, isUsableOnce, startDateTime; platform
        credential: platform, keyStrength; and the device (Windows Hello / Authenticator): deviceName, deviceOs,
        deviceOsVersion, deviceCompliant, deviceManaged, deviceTrustType, deviceId (Entra device id: the device CI),
        deviceObjectId, deviceLastSignIn. Phone numbers and addresses are kept as Graph returns them (personal data, like
        the user's mail: the field is marked pii).
    #>
    param([AllowNull()]$Method)
    $i = [ordered]@{}
    if ($null -eq $Method) { return $i }
    $i['type'] = Get-SIAuthMethodShortType ([string](Get-SIAuthMethodValue $Method '@odata.type'))
    $pairs = @(
        @('id', 'id'), @('displayName', 'displayName'), @('created', 'createdDateTime'),
        @('phoneNumber', 'phoneNumber'), @('phoneType', 'phoneType'), @('smsSignInState', 'smsSignInState'),
        @('emailAddress', 'emailAddress'),
        @('deviceTag', 'deviceTag'), @('appVersion', 'phoneAppVersion'),
        @('model', 'model'), @('aaGuid', 'aaGuid'), @('attestationLevel', 'attestationLevel'),
        @('keyStrength', 'keyStrength'), @('platform', 'platform'),
        @('lifetimeMinutes', 'lifetimeInMinutes'), @('isUsable', 'isUsable'), @('isUsableOnce', 'isUsableOnce'), @('startDateTime', 'startDateTime'),
        @('methodUsabilityReason', 'methodUsabilityReason')
    )
    foreach ($pr in $pairs) {
        $v = Get-SIAuthMethodValue $Method $pr[1]
        if ($null -eq $v -or ($v -is [string] -and -not $v.Trim())) { continue }
        $v = ConvertTo-SIAuthMethodTime $v
        $i[$pr[0]] = $v
    }
    $certs = Get-SIAuthMethodValue $Method 'attestationCertificates'
    if ($null -ne $certs) { $i['attestationCertificateCount'] = @($certs | Where-Object { $null -ne $_ }).Count }
    $d = Get-SIAuthMethodValue $Method 'device'
    if ($null -ne $d) {
        foreach ($pr in @(@('deviceName', 'displayName'), @('deviceOs', 'operatingSystem'), @('deviceOsVersion', 'operatingSystemVersion'), @('deviceCompliant', 'isCompliant'),
                          @('deviceManaged', 'isManaged'), @('deviceTrustType', 'trustType'), @('deviceId', 'deviceId'), @('deviceObjectId', 'id'), @('deviceLastSignIn', 'approximateLastSignInDateTime'))) {
            $v = Get-SIAuthMethodValue $d $pr[1]
            if ($null -eq $v -or ($v -is [string] -and -not $v.Trim())) { continue }
            if ($pr[0] -in 'deviceId', 'deviceObjectId') { $v = ([string]$v).ToLowerInvariant() }
            $i[$pr[0]] = $v
        }
    }
    $i
}

function New-SIAuthMethodsPart {
    <#
        PURE. The 'authenticationMethods' part of one user read whole (fresh, or from the saved results -- the same input gives
        the same part): readComplete, methodTypes (Graph types, lower case), types (short), hasPassword, passwordlessOnly (only
        when decided), items (si_auth_methods), methods (every property Graph returned), devicesRead, readAt.
    #>
    param([AllowNull()]$User, [AllowNull()][object[]]$Methods, [bool]$DevicesRead = $true, [datetime]$ReadAt = [datetime]::UtcNow)
    $ms = @(@($Methods) | Where-Object { $null -ne $_ })
    $types = @(Get-SIAuthMethodTypes -Methods $ms)
    $verdict = Get-SIPasswordlessOnlyVerdict -Methods $types -ReadComplete $true -User $User
    $part = [ordered]@{ readComplete = $true; methodTypes = $types }
    if ($null -ne $verdict) { $part['passwordlessOnly'] = [bool]$verdict }
    $part['hasPassword'] = [bool]($types -contains $script:SIAuthMethodPasswordType)
    $items = @(foreach ($m in $ms) { [pscustomobject](ConvertTo-SIAuthMethodItem -Method $m) })
    $part['types'] = @($items | ForEach-Object { [string]$_.type } | Where-Object { $_ } | Sort-Object -Unique)
    $part['items'] = $items
    $part['methods'] = @(foreach ($m in $ms) { [pscustomobject]$m })
    $part['devicesRead'] = [bool]$DevicesRead
    $part['readAt'] = $ReadAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    [pscustomobject]$part
}

function Add-SIAuthMethodsRecordPart {
    <# Writes one user's part (New-SIAuthMethodsPart) to its Entra record. Never throws. #>
    param([AllowNull()]$User, [AllowNull()]$Result, [datetime]$ReadAt = [datetime]::UtcNow)
    if ($null -eq $User -or $null -eq $Result -or -not [bool]$Result.ReadComplete) { return }
    if (-not (Test-Path -Path 'function:Add-SIRecordPart')) { return }
    $ms = @(); if ($Result.PSObject.Properties['Methods']) { $ms = @($Result.Methods) }
    $dr = $true; if ($Result.PSObject.Properties['DevicesRead']) { $dr = [bool]$Result.DevicesRead }
    try { Add-SIRecordPart -Provider 'entra' -RecordType 'user' -Key ([string]$User.id) -Part 'authenticationMethods' -Object (New-SIAuthMethodsPart -User $User -Methods $ms -DevicesRead $dr -ReadAt $ReadAt) } catch { }
}

function Add-SIAuthMethodDevices {
    <#
        Reads the device behind each Windows Hello for Business / Microsoft Authenticator method of the users in -Result
        (GET /users/{id}/authentication/<kind>?$expand=device, Graph $batch, 20 requests each, the same waves, Retry-After and
        refusal rules as the method read) and puts it on the method ('device'). A user whose device read did not complete
        gets DevicesRead = $false (its devices are unknown -- never "no device"). Answers how many requests were sent.
    #>
    param([Parameter(Mandatory)][hashtable]$Result, [Parameter(Mandatory)][scriptblock]$PostMany, [Parameter(Mandatory)][scriptblock]$Sleep,
          [int]$MaxRounds = 5, [int]$MaxDelaySeconds = 60, $State)
    $reqs = New-Object System.Collections.Generic.List[object]
    foreach ($uid in @($Result.Keys)) {
        $r = $Result[$uid]; if ($null -eq $r -or -not [bool]$r.ReadComplete) { continue }
        foreach ($kind in $script:SIAuthMethodDeviceKinds.Keys) {
            if (@($r.MethodTypes) -contains $kind) { $reqs.Add([pscustomobject]@{ User = [string]$uid; Url = ('/users/{0}/authentication/{1}?$expand=device' -f $uid, $script:SIAuthMethodDeviceKinds[$kind]) }) }
        }
    }
    if ($reqs.Count -eq 0) { return 0 }
    $byUser = @{}
    foreach ($q in $reqs) { $byUser[$q.User] = $true }
    $done = @{}
    $sent = 0
    $pending = $reqs
    $stopped = $false
    for ($round = 1; $round -le $MaxRounds -and $pending.Count -gt 0 -and -not $stopped; $round++) {
        $retry = New-Object System.Collections.Generic.List[object]
        $wait = 0
        $bodies = New-Object System.Collections.Generic.List[string]
        $chunks = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $pending.Count; $i += $script:SIAuthMethodBatchSize) {
            $chunk = @($pending.GetRange($i, [Math]::Min($script:SIAuthMethodBatchSize, $pending.Count - $i)))
            $chunks.Add($chunk)
            $rq = for ($j = 0; $j -lt $chunk.Count; $j++) { @{ id = [string]($j + 1); method = 'GET'; url = $chunk[$j].Url } }
            $bodies.Add((ConvertTo-Json -InputObject @{ requests = @($rq) } -Depth 5 -Compress))
        }
        # in waves, as many at once as the method read last measured Microsoft takes (halved after a throttled wave)
        $outcomes = New-Object System.Collections.Generic.List[object]
        $next = 0
        while ($next -lt $bodies.Count) {
            $width = 1; if ($State -and $State.PSObject.Properties['Concurrency']) { $width = [Math]::Max(1, [int]$State.Concurrency) }
            $width = [Math]::Min($width, $bodies.Count - $next)
            $wave = @(& $PostMany @($bodies.GetRange($next, $width).ToArray()))
            for ($x = 0; $x -lt $width; $x++) { if ($x -lt $wave.Count) { $outcomes.Add($wave[$x]) } else { $outcomes.Add($null) } }
            $next += $width
            $thr = @($wave | Where-Object { $null -ne $_ -and ([int]$_.Status -eq 429 -or ($null -ne $_.Response -and @($_.Response.responses | Where-Object { $null -ne $_ -and [int]$_.status -eq 429 }).Count -gt 0)) }).Count -gt 0
            if ($State -and $State.PSObject.Properties['Concurrency']) { $null = Update-SIAuthMethodConcurrency -State $State -Throttled $thr -Hold (Test-SIAuthMethodWaveNearLimit -Outcomes $wave) -Sent $width }
            if ($thr -and $next -lt $bodies.Count) { $d = [Math]::Max(1, [Math]::Min($MaxDelaySeconds, $wait)); & $Sleep $d }
        }
        $sent += $bodies.Count
        if ($State -and $State.PSObject.Properties['Requests']) { $State.Requests = [int]$State.Requests + $bodies.Count }
        for ($w = 0; $w -lt $chunks.Count; $w++) {
            $chunk = @($chunks[$w]); $o = $null; if ($w -lt $outcomes.Count) { $o = $outcomes[$w] }
            if ($null -eq $o -or [int]$o.Status -ne 200 -or $null -eq $o.Response) {
                $st = 0; if ($o) { $st = [int]$o.Status }
                if ($st -in 401, 403) { $stopped = $true; break }
                if ($o -and $null -ne $o.RetryAfter -and [int]$o.RetryAfter -gt $wait) { $wait = [int]$o.RetryAfter }
                foreach ($q in $chunk) { $retry.Add($q) }
                continue
            }
            $answered = @{}
            foreach ($item in @($o.Response.responses)) {
                if ($null -eq $item) { continue }
                $n = 0; if (-not [int]::TryParse([string]$item.id, [ref]$n) -or $n -lt 1 -or $n -gt $chunk.Count) { continue }
                $q = $chunk[$n - 1]; $answered[$n] = $true
                $status = [int]$item.status
                if ($status -eq 200) {
                    $b = $item.body
                    if ($b -and $b.PSObject.Properties['@odata.nextLink'] -and $b.'@odata.nextLink') { continue }   # not read whole: unknown
                    $dev = @{}
                    foreach ($m in @($b.value)) { if ($null -ne $m -and $m.PSObject.Properties['id'] -and $m.PSObject.Properties['device'] -and $null -ne $m.device) { $dev[([string]$m.id).ToLowerInvariant()] = ConvertTo-SIAuthMethodDevice $m.device } }
                    foreach ($km in @($Result[$q.User].Methods)) {
                        $mid = ([string](Get-SIAuthMethodValue $km 'id')).ToLowerInvariant()
                        if ($mid -and $dev.ContainsKey($mid) -and $null -ne $dev[$mid]) { $km['device'] = $dev[$mid] }
                    }
                    $done[$q.Url] = $true
                } elseif ($status -in 401, 403) { $stopped = $true }
                elseif ($status -in 429, 502, 503, 504) {
                    $ra = Get-SIAuthMethodItemRetryAfter -Item $item
                    if ($null -ne $ra -and $ra -gt $wait) { $wait = $ra }
                    $retry.Add($q)
                }
            }
            for ($n = 1; $n -le $chunk.Count; $n++) { if (-not $answered.ContainsKey($n)) { $retry.Add($chunk[$n - 1]) } }
        }
        $pending = $retry
        if ($pending.Count -gt 0 -and -not $stopped -and $round -lt $MaxRounds) {
            $d = if ($wait -gt 0) { $wait } else { [int][Math]::Pow(2, $round - 1) }
            if ($d -gt $MaxDelaySeconds) { $d = $MaxDelaySeconds }
            & $Sleep $d
            if ($State -and $State.PSObject.Properties['SleptSeconds']) { $State.SleptSeconds = [double]$State.SleptSeconds + [double]$d }
        }
    }
    foreach ($q in $reqs) { if (-not $done.ContainsKey($q.Url)) { $Result[$q.User].DevicesRead = $false } }
    if ($State) {
        if (-not $State.PSObject.Properties['DevicesUnread']) { $State | Add-Member -NotePropertyName DevicesUnread -NotePropertyValue 0 }
        $State.DevicesUnread = [int]$State.DevicesUnread + @($Result.Keys | Where-Object { $byUser.ContainsKey([string]$_) -and -not [bool]$Result[$_].DevicesRead }).Count
    }
    $sent
}

function Write-SIEntraAuthMethodsOutcome {
    <# The run's ONE line about the read: information when complete or throttled (normal), a warning when refused. #>
    param($State = (Get-SIEntraAuthMethodsState))
    if ($null -eq $State -or [int]$State.Requested -eq 0) { return }
    $info = { param($m) if (Get-Command -Name Write-SIInfo -ErrorAction SilentlyContinue) { Write-SIInfo $m } else { Write-Host $m } }
    # #874: the pace first (measured: the next run's sizing evidence), then the one outcome line
    $pace = Get-SIAuthMethodsPaceLine -State $State
    if ($pace) { & $info $pace }
    if ([bool]$State.Complete) {
        & $info ('[perms] sign-in methods read for {0:N0} users; {1:N0} sign in passwordless only' -f [int]$State.Read, [int]$State.PasswordlessOnly)
        return
    }
    $line = Get-SIAuthMethodsMissingLine -State $State
    # one plain information line, refused or not: the missing permission is shown in Get Started and the permission check;
    # a warning on every run until admin consent would be noise (owner: throttling and known gaps never alarm)
    & $info $line
}
