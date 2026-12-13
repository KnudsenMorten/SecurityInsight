#Requires -Version 5.1
<#
    SecurityInsight Pro -- THE SECURITY IMAGE RELEASE OVERVIEW, READ BY THE UPDATER (framework SEC-RELEASE-TIMELINE-1, owner
    2026-11-25/26: "both shown in invardia + solutions"; 3.1.92).

    Invardia records every step of a security image release (detected, work started, ring 0-3). The UPDATER -- the one part of
    an install that holds the install key -- reads SecurityInsight's own rows at most once an hour:
        GET <base>/api/updates/securityinsight/security-image-releases?days=365   header X-Invardia-Install-Key: <the key>
        -> 200 { generatedAt, days, rows: [ { product, version, detectedAt, startedAt, rings: [ { ring, at } ], hoursToNewestRing,
                 newestRing, inProgress, replaced, what, imageLabel? } ] }
    and records them in the Pro database (cfg.InstallState 'SecurityImageReleases'); the web app's page Operations > Security image release overview shows them. What is KEPT is only what a person may read (SEC-LANGUAGE-1):
      - never the four-part patch number (the row's version is dropped; an imageLabel naming one is dropped);
      - only a release that reached a ring (an open detection is not shown until it is fixed -- the rule's point 3);
      - a time that cannot be read is left out (the page says "not recorded", never a guess).
    Invardia unreachable, a refusal or an answer that cannot be read: the last record stays. Nothing here fails the update.
    PURE apart from the seams: -Get { param([string]$Uri, [hashtable]$Headers) } (the parsed answer; throws on a refusal),
    -Sql { param([string]$Query, $Params, [string]$Mode) } on the Pro database. PS 5.1 safe; no module.
#>

$script:SISecurityImageReleases = @{
    Name         = 'SecurityImageReleases'
    Path         = '/api/updates/securityinsight/security-image-releases?days=365'
    Header       = 'X-Invardia-Install-Key'
    Base         = 'https://invardia.com'
    # the ONLY bases SI_UPDATER_INVARDIA_BASE_URL may name (exact match): the install key is never sent anywhere else
    AllowedBases = @('https://invardia.com')
    Products     = @('securityinsight', 'si')
    EveryMinutes = 60
    MaxRows      = 200
    LabelMax     = 120
    FourPartRx   = '\d+\.\d+\.\d+\.\d+'
}

function ConvertTo-SISecurityImageReleaseUtc {
    <# PURE. An ISO time -> 'yyyy-MM-ddTHH:mm:ssZ' (UTC), '' when it cannot be read. #>
    param($Value)
    $s = "$Value".Trim()
    if (-not $s) { return '' }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { return '' }
    $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertFrom-SISecurityImageReleaseAnswer {
    <# PURE. Invardia's answer -> @{ Ok; Why; Record } -- Record = @{ readUtc; days; rows[] { detectedAt; startedAt; rings[]
       { ring; at }; hoursToNewestRing; newestRing; replaced; imageLabel } } (newest first, at most MaxRows). See the header for
       what is kept. #>
    param($Answer, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SISecurityImageReleases
    $bad = { param($w) [pscustomobject]@{ Ok = $false; Why = $w; Record = $null } }
    $get = { param($o, $n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { $o[$n] } else { $null } } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    if ($null -eq $Answer) { return (& $bad 'no answer') }
    $rows = & $get $Answer 'rows'
    if ($null -eq $rows) { return (& $bad 'the answer carries no rows') }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($rows)) {
        if ($null -eq $r) { continue }
        $prod = ("" + (& $get $r 'product')).Trim().ToLowerInvariant()
        if ($prod -and $prod -notin $c.Products) { continue }
        $rings = New-Object System.Collections.Generic.List[object]
        foreach ($g in @(& $get $r 'rings')) {
            if ($null -eq $g) { continue }
            $n = -1; if (-not [int]::TryParse(("" + (& $get $g 'ring')).Trim(), [ref]$n) -or $n -lt 0 -or $n -gt 3) { continue }
            $at = ConvertTo-SISecurityImageReleaseUtc (& $get $g 'at')
            if ($at -and -not @($rings | Where-Object { $_.ring -eq $n }).Count) { $rings.Add([ordered]@{ ring = $n; at = $at }) }
        }
        # SEC-RELEASE-TIMELINE-1 point 3: an open detection (no ring reached yet) is not shown until it is fixed
        if (-not $rings.Count) { continue }
        $label = ("" + (& $get $r 'imageLabel')).Trim()
        $label = ($label -replace '[\x00-\x1F\x7F]', ' ').Trim()
        if ($label.Length -gt $c.LabelMax -or $label -match $c.FourPartRx) { $label = '' }
        $h = $null; $hv = & $get $r 'hoursToNewestRing'; $hd = 0.0
        if ($null -ne $hv -and [double]::TryParse(("" + $hv), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$hd) -and $hd -ge 0) { $h = [math]::Round($hd, 1, [MidpointRounding]::AwayFromZero) }
        $nr = $null; $nv = 0; if ([int]::TryParse(("" + (& $get $r 'newestRing')).Trim(), [ref]$nv) -and $nv -ge 0 -and $nv -le 3) { $nr = $nv }
        $out.Add([ordered]@{
                detectedAt        = ConvertTo-SISecurityImageReleaseUtc (& $get $r 'detectedAt')
                startedAt         = ConvertTo-SISecurityImageReleaseUtc (& $get $r 'startedAt')
                rings             = @($rings.ToArray() | Sort-Object { $_.ring })
                hoursToNewestRing = $h
                newestRing        = $nr
                replaced          = [bool](& $get $r 'replaced')
                imageLabel        = $label
            })
    }
    # newest first: by the first ring time (every kept row has one)
    $sorted = @($out.ToArray() | Sort-Object -Property @{ Expression = { @($_.rings)[0].at }; Descending = $true } | Select-Object -First $c.MaxRows)
    $days = 365; $dv = 0; if ([int]::TryParse(("" + (& $get $Answer 'days')).Trim(), [ref]$dv) -and $dv -gt 0) { $days = $dv }
    [pscustomobject]@{ Ok = $true; Why = ''; Record = [ordered]@{ readUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); days = $days; rows = $sorted } }
}

function Get-SISecurityImageReleaseSql {
    <# PURE. The read of the record's age ('age') or THE write of the record (@Name, @Value, @By), then a read back ('write'). #>
    param([ValidateSet('age', 'write')][string]$Kind)
    if ($Kind -eq 'age') {
        return "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT UpdatedAt FROM cfg.InstallState WHERE Name = @Name;"
    }
    @'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name)
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = @Name;
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (@Name, @Value, NULL, @By);
    COMMIT;
    SELECT CASE WHEN Value = @Value THEN 1 ELSE 0 END AS Same FROM cfg.InstallState WHERE Name = @Name;
END
'@
}

function Invoke-SISecurityImageReleaseRead {
    <#
        The security image release overview, read from Invardia and recorded (see the header). @{ Action (recorded | skipped |
        recent | failed); Line; Rows }. At most once an hour (-EveryMinutes): a record younger than that is left as it is.
        Never throws; the last record stays when anything fails.
    #>
    param([Parameter(Mandatory)][scriptblock]$Get, [Parameter(Mandatory)][scriptblock]$Sql, [AllowEmptyString()][string]$InstallKey,
          [string]$BaseUrl = '', [datetime]$NowUtc = [datetime]::UtcNow, [int]$EveryMinutes = -1,
          # the wait between asks after a 503 / 429 (UPDATE-RETRY-AFTER-1); default Start-Sleep -- tests pass their own
          [AllowNull()][scriptblock]$Sleep = $null)
    $c = $script:SISecurityImageReleases
    $out = { param($a, $l, $n) [pscustomobject]@{ Action = $a; Line = $l; Rows = $n } }
    $every = if ($EveryMinutes -ge 0) { $EveryMinutes } else { $c.EveryMinutes }
    if (-not "$InstallKey".Trim()) { return (& $out 'skipped' 'security image release overview: not read -- this install has no install key yet' 0) }
    try {
        $age = @(& $Sql (Get-SISecurityImageReleaseSql -Kind age) @{ Name = $c.Name } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        $at = $null
        if ($age) { $v = if ($age -is [System.Collections.IDictionary]) { $age['UpdatedAt'] } else { $age.UpdatedAt }; if ($v -is [datetime]) { $at = [datetime]::SpecifyKind($v, [DateTimeKind]::Utc) } }
        if ($at -and $every -gt 0 -and ($NowUtc.ToUniversalTime() - $at).TotalMinutes -lt $every -and ($NowUtc.ToUniversalTime() - $at).TotalMinutes -ge 0) { return (& $out 'recent' '' 0) }
    } catch { return (& $out 'failed' ('security image release overview: the last record could not be read ({0}) -- the next update tries again' -f (($_.Exception.Message -split "`n")[0])) 0) }
    $cand = "$BaseUrl".Trim().TrimEnd('/')
    $base = if ($cand -and @($c.AllowedBases) -ccontains $cand) { $cand } else { $c.Base }
    # framework UPDATE-RETRY-AFTER-1: a 503 / 429 is asked again after Retry-After, at most 3 asks (engine\_shared\
    # SI-InvardiaRetry.ps1, the rule every Invardia update call uses); -Get throws on a refusal, so its HTTP status and
    # Retry-After are read from the error. No answer at all is not asked again.
    if (-not (Get-Command -Name Invoke-SIInvardiaRetry -ErrorAction SilentlyContinue)) {
        $rule = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-InvardiaRetry.ps1')
        if (Test-Path -LiteralPath $rule) { . $rule }
        else { return (& $out 'skipped' 'security image release overview: not read -- this copy carries no engine/_shared/SI-InvardiaRetry.ps1 -- the last record stays' 0) }
    }
    $uri = $base + $c.Path
    $hdr = @{ $c.Header = "$InstallKey".Trim() }
    try {
        $rt = Invoke-SIInvardiaRetry -Call {
            try { [pscustomobject]@{ Status = 200; Body = (& $Get $uri $hdr); RetryAfterHeader = '' } }
            catch {
                # the HTTP status and Retry-After of the refusal (PS 7: HttpResponseMessage; PS 5.1: HttpWebResponse; the support
                # route: its message); no status = no answer -- thrown on, never asked again
                $st = 0; $ra = $null; $resp = $_.Exception.Response
                if ($null -ne $resp) {
                    try { $st = [int]$resp.StatusCode } catch { $st = 0 }
                    try { $h = $resp.Headers; if ($null -ne $h) { if ($h.PSObject.Properties['RetryAfter'] -and $null -ne $h.RetryAfter) { $ra = $h.RetryAfter } else { $ra = $h['Retry-After'] } } } catch { $ra = $null }
                }
                if ($st -le 0 -and "$($_.Exception.Message)" -match 'HTTP Status: (\d{3})') { $st = [int]$Matches[1] }
                if ($st -le 0) { throw }
                [pscustomobject]@{ Status = $st; RetryAfter = $ra; Body = $null }
            }
        } -Sleep $Sleep
    } catch { return (& $out 'skipped' ('security image release overview: Invardia could not be read ({0}) -- the last record stays' -f (($_.Exception.Message -split "`n")[0])) 0) }
    if ([int]$rt.Status -ne 200) { return (& $out 'skipped' ('security image release overview: Invardia could not be read (HTTP {0}) -- the last record stays' -f $rt.Status) 0) }
    $ans = $rt.Body
    $p = ConvertFrom-SISecurityImageReleaseAnswer -Answer $ans -NowUtc $NowUtc
    if (-not $p.Ok) { return (& $out 'skipped' ('security image release overview: {0} -- the last record stays' -f $p.Why) 0) }
    $json = $p.Record | ConvertTo-Json -Depth 6 -Compress
    $n = @($p.Record.rows).Count
    try {
        $r = @(& $Sql (Get-SISecurityImageReleaseSql -Kind write) @{ Name = $c.Name; Value = $json; By = 'caj-si-updater' } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        $same = if ($null -eq $r) { $null } elseif ($r -is [System.Collections.IDictionary]) { $r['Same'] } else { $r.Same }
        if ("$same" -ne '1') { return (& $out 'failed' 'security image release overview: written, but the read back differs -- the next update tries again' $n) }
        & $out 'recorded' ('security image release overview: {0} release(s) recorded, read back' -f $n) $n
    } catch { & $out 'failed' ('security image release overview: not recorded ({0}) -- the next update tries again' -f (($_.Exception.Message -split "`n")[0])) $n }
}
