#Requires -Version 5.1
<#
    Get-SIMdcAssessmentSources -- Defender for Cloud's assessments read from TWO sources and combined per assessment
    (2026-11-20, priority 1).

    WHY. Since about 2026-11-10 Azure Resource Graph returns NO `microsoft.security/assessments` rows for many free-plan
    subscriptions, while the ARM assessments API still returns them (live: Resource Graph 0, the API 43 + 22 on the same
    subscriptions, same identity). SecurityInsight read Resource Graph only and took 0 rows as "complete, nothing there".
    At other installs Resource Graph holds MORE than the API. So neither source replaces the other:

      * Resource Graph: securityresources, type microsoft.security/assessments, one row per assessment (paged to the end,
        Invoke-SIArgPaged -- its retry rules);
      * the ARM API, per subscription: GET /subscriptions/{id}/providers/Microsoft.Security/assessments
        ?api-version=2021-06-01, following nextLink (Invoke-SIAzRestRequest -- the engine's own REST client and retry
        rules: 429 / 5xx retried, any other 4xx fails at once);
      * UNION per assessment: key = the assessed resource's id + the assessment's name (lower-case). An assessment in
        either source is kept; one in both is kept once (the newer status change wins, a field one side lacks is taken
        from the other). SecurityInsight never holds fewer rows than either source.

    COMPLETE per subscription (a release never makes a working install worse):
      * the API answered: the union, as above;
      * the API failed after the retries AND Resource Graph returned rows for that subscription: Resource Graph's rows
        are its answer (exactly the behaviour before the API was read) -- complete, with ONE warning naming the
        subscription and the API error (Warnings);
      * the API failed AND Resource Graph returned no rows for it: INCOMPLETE -- unknown, never "nothing there";
      * a Resource Graph read that stops early, or the subscription listing failing: INCOMPLETE.
    The caller records an incomplete pull incomplete (the resources not read keep what they had): absence is not
    remediation.

    One row per assessment: @{ ResourceId; AssessmentKey; Status; Severity; DisplayName; FirstEvaluated; StatusChanged;
    SubscriptionId }. The callers summarise it into the shapes they used before (Get-SIMdcAssessmentSummary.ps1,
    Get-SIMdcExposure.ps1, the data-health check), so every consumer and the stored collection stay as they are.

    The API's list carries no severity on every row (metadata is not always expanded): a row without one takes it from
    Defender for Cloud's assessment catalogue (GET /providers/Microsoft.Security/assessmentMetadata), read once and only
    when needed. That catalogue failing never drops a row; it is said.

    REST only, no PowerShell modules. Rights: Reader (Microsoft.Security/assessments/read) -- what the Azure collector
    already has. READ ONLY. PowerShell 5.1: no ?. / ??, no ternary.
#>

if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot '../../_shared/SI-AzRest.ps1') }
if (-not (Get-Command -Name Invoke-SIArgPaged -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'Invoke-SIArgPaged.ps1') }

# several subscriptions read at a time (SI_AzureReadLanes)
if (-not (Get-Command -Name Invoke-SIAzureReadLanes -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-AzureReadLanes.ps1') }

$script:SIMdcAssessmentApiVersion = '2021-06-01'
# one read serves both captures of a run (the exposure and the summary read the same assessments)
$script:SIMdcAssessmentReadCache = $null
$script:SIMdcAssessmentCacheMinutes = 30

function Get-SIMdcAssessmentRowsKql {
    <# PURE. The Resource Graph query: ONE row per assessment, sorted for stable paging. #>
    @"
securityresources
| where type =~ 'microsoft.security/assessments'
| extend ResourceId = tolower(tostring(properties.resourceDetails.Id))
| where isnotempty(ResourceId)
| project ResourceId, AssessmentKey = tolower(name), Status = tostring(properties.status.code), Severity = tostring(properties.metadata.severity),
          DisplayName = tostring(properties.displayName), FirstEvaluated = tostring(properties.status.firstEvaluationDate),
          StatusChanged = tostring(properties.status.statusChangeDate), SubscriptionId = tolower(subscriptionId)
| order by ResourceId asc, AssessmentKey asc
"@
}

function Get-SIMdcItemValue {
    <# PURE. A property of an object or a dictionary, case-insensitive; $null when it is not there. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { foreach ($k in @($Object.Keys)) { if ([string]$k -ieq $Name) { return $Object[$k] } }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    $null
}

function ConvertTo-SIMdcDateRaw {
    <# PURE. A date AS THE SOURCE GAVE IT (a [datetime] -- ConvertFrom-Json in PS 7 makes one -- or its text), so the stored
       value is what the Resource Graph summary stored before; $null when there is none. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $t = ([string]$Value).Trim(); if (-not $t) { return $null }
    $t
}

function ConvertTo-SIMdcDateValue {
    <# PURE. Text -> [datetime] UTC for comparing; $null when it is not a date. #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $t = ([string]$Value).Trim(); if (-not $t) { return $null }
    $d = [datetime]::MinValue
    $st = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, $st, [ref]$d)) { return $d }
    $null
}

function ConvertFrom-SIMdcGraphAssessment {
    <# PURE. One Resource Graph row (Get-SIMdcAssessmentRowsKql) -> the one-row-per-assessment shape; $null without a resource id or name. #>
    param($Row)
    if ($null -eq $Row) { return $null }
    $rid = ([string](Get-SIMdcItemValue $Row 'ResourceId')).Trim().ToLowerInvariant()
    $key = ([string](Get-SIMdcItemValue $Row 'AssessmentKey')).Trim().ToLowerInvariant()
    if (-not $rid -or -not $key) { return $null }
    [pscustomobject][ordered]@{
        ResourceId = $rid; AssessmentKey = $key
        Status = ([string](Get-SIMdcItemValue $Row 'Status')).Trim(); Severity = ([string](Get-SIMdcItemValue $Row 'Severity')).Trim()
        DisplayName = ([string](Get-SIMdcItemValue $Row 'DisplayName')).Trim()
        FirstEvaluated = (ConvertTo-SIMdcDateRaw (Get-SIMdcItemValue $Row 'FirstEvaluated')); StatusChanged = (ConvertTo-SIMdcDateRaw (Get-SIMdcItemValue $Row 'StatusChanged'))
        SubscriptionId = ([string](Get-SIMdcItemValue $Row 'SubscriptionId')).Trim().ToLowerInvariant()
    }
}

function ConvertFrom-SIMdcArmAssessment {
    <# PURE. One assessment of the ARM API (its JSON object) -> the one-row-per-assessment shape; $null without a resource id or name.
       The property names are read without case (the API writes resourceDetails.Id and .id). #>
    param($Item, [string]$SubscriptionId = '')
    if ($null -eq $Item) { return $null }
    $p = Get-SIMdcItemValue $Item 'properties'
    $rd = Get-SIMdcItemValue $p 'resourceDetails'
    $rid = ([string](Get-SIMdcItemValue $rd 'Id')).Trim().ToLowerInvariant()
    $key = ([string](Get-SIMdcItemValue $Item 'name')).Trim().ToLowerInvariant()
    if (-not $rid -or -not $key) { return $null }
    $st = Get-SIMdcItemValue $p 'status'; $md = Get-SIMdcItemValue $p 'metadata'
    [pscustomobject][ordered]@{
        ResourceId = $rid; AssessmentKey = $key
        Status = ([string](Get-SIMdcItemValue $st 'code')).Trim(); Severity = ([string](Get-SIMdcItemValue $md 'severity')).Trim()
        DisplayName = ([string](Get-SIMdcItemValue $p 'displayName')).Trim()
        FirstEvaluated = (ConvertTo-SIMdcDateRaw (Get-SIMdcItemValue $st 'firstEvaluationDate')); StatusChanged = (ConvertTo-SIMdcDateRaw (Get-SIMdcItemValue $st 'statusChangeDate'))
        SubscriptionId = ([string]$SubscriptionId).Trim().ToLowerInvariant()
    }
}

function Get-SIMdcAssessmentRowKey {
    <# PURE. The key two sources are combined by: the assessed resource's id + the assessment's name, lower-case. #>
    param($Row)
    ([string](Get-SIMdcItemValue $Row 'ResourceId')).ToLowerInvariant() + '|' + ([string](Get-SIMdcItemValue $Row 'AssessmentKey')).ToLowerInvariant()
}

function Merge-SIMdcAssessmentRow {
    <# PURE. Two rows of the SAME assessment -> one: the newer status change wins; a field the winner lacks comes from the other. #>
    param([Parameter(Mandatory)]$A, [Parameter(Mandatory)]$B)
    $da = ConvertTo-SIMdcDateValue $A.StatusChanged; $db = ConvertTo-SIMdcDateValue $B.StatusChanged
    $win = $A; $other = $B
    if ($null -ne $db -and ($null -eq $da -or $db -gt $da)) { $win = $B; $other = $A }
    $o = [ordered]@{}
    foreach ($n in 'ResourceId', 'AssessmentKey', 'Status', 'Severity', 'DisplayName', 'FirstEvaluated', 'StatusChanged', 'SubscriptionId') {
        $v = $win.$n; if ($null -eq $v -or "$v" -eq '') { $v = $other.$n }
        $o[$n] = $v
    }
    [pscustomobject]$o
}

function Merge-SIMdcAssessmentRows {
    <#
    .SYNOPSIS  PURE. The UNION of the two sources per assessment (Get-SIMdcAssessmentRowKey): every assessment of either is
               kept, one in both is kept once (Merge-SIMdcAssessmentRow). Sorted by resource, then assessment (a stable order).
    #>
    param([AllowEmptyCollection()][object[]]$Graph = @(), [AllowEmptyCollection()][object[]]$Api = @())
    $byKey = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($set in @(, @($Graph)) + @(, @($Api))) {
        foreach ($r in $set) {
            if ($null -eq $r -or -not [string]$r.ResourceId -or -not [string]$r.AssessmentKey) { continue }
            $k = Get-SIMdcAssessmentRowKey $r
            $have = $null
            if ($byKey.TryGetValue($k, [ref]$have)) { $byKey[$k] = Merge-SIMdcAssessmentRow -A $have -B $r } else { $byKey[$k] = $r }
        }
    }
    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($k in $byKey.Keys) { $keys.Add($k) }
    $keys.Sort([StringComparer]::Ordinal)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($k in $keys) { $out.Add($byKey[$k]) }
    return , $out.ToArray()
}

function Read-SIMdcArmPages {
    <# One ARM list read to its end (nextLink). -Get { param([string]$Uri) } -> the parsed page (value, nextLink); throws on an
       HTTP failure. Returns @{ Items; Pages }. Throws when a page fails -- the caller decides what that means. #>
    # AZHANG-1: -TimeoutMinutes stops the read (throws) once it has taken that long (0 = none); -OnPage { param($Pages, $Items) }
    # is told after every page (the caller's progress line). A page that hands back only items already read (a next link
    # that changes but returns the same page again) stops the read, as a repeated next link does.
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][scriptblock]$Get, [double]$TimeoutMinutes = 0, [scriptblock]$OnPage,
          # { } -> the seconds this read waited for its turn (SI-AzureReadLanes.ps1): not part of its own time
          [scriptblock]$PausedSeconds)
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri; $pages = 0
    $readStart = [datetime]::UtcNow
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $seenIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    while ($next) {
        if (-not $seen.Add([string]$next)) { throw ('the same next page was handed back twice ({0}) -- the read cannot be finished' -f (([string]$next) -replace '\?.*$', '')) }
        $paused = 0.0; if ($PausedSeconds) { $paused = [double](& $PausedSeconds) / 60 }
        if ($TimeoutMinutes -gt 0 -and (([datetime]::UtcNow - $readStart).TotalMinutes - $paused) -ge $TimeoutMinutes) {
            throw ('the read did not finish within {0} minute(s) ({1} page(s), {2} item(s) read) -- stopped' -f $TimeoutMinutes, $pages, $items.Count)
        }
        $page = & $Get ([string]$next)
        $pages++
        $vals = @(Get-SIMdcItemValue $page 'value')
        $withId = 0; $repeated = 0
        foreach ($v in $vals) {
            if ($null -eq $v) { continue }
            $items.Add($v)
            $vid = [string](Get-SIMdcItemValue $v 'id')
            if ($vid) { $withId++; if (-not $seenIds.Add($vid)) { $repeated++ } }
        }
        if ($pages -gt 1 -and $withId -gt 0 -and $repeated -eq $withId) {
            throw ('page {0} handed back only items already read ({1}) -- the read cannot be finished' -f $pages, (([string]$Uri) -replace '\?.*$', ''))
        }
        $next = [string](Get-SIMdcItemValue $page 'nextLink')
        if ($OnPage) { try { $null = & $OnPage $pages $items.Count } catch { } }
    }
    [pscustomobject]@{ Items = $items.ToArray(); Pages = $pages }
}

function Get-SIMdcReadTimeoutMinutes {
    <# AZHANG-1: how long the assessments API read of ONE subscription may take: $global:SI_MdcArmSubscriptionTimeoutMinutes,
       else 15 (it takes seconds). A subscription that runs out is treated as one whose read failed: Resource Graph's rows
       answer for it when it has some, else it is UNKNOWN -- never "nothing there". #>
    $v = 0
    try { $v = [double](Get-Variable -Scope Global -Name SI_MdcArmSubscriptionTimeoutMinutes -ValueOnly -ErrorAction Ignore) } catch { $v = 0 }
    if ($v -gt 0) { return $v }
    15
}

function Get-SIMdcArmGetDefault {
    <# The real page read: the engine's REST client (retries 429 / 5xx; any other 4xx fails at once with its body). #>
    # AZHANG-1: each page waits at most Get-SIAzureReadTimeoutSec (120 s) and is tried 4 times, each retry SAID -- it was
    # 6 x 300 s with the retries silent (Write-Verbose): at a large install the step printed nothing for over an hour
    {
        param([string]$Uri)
        $r = Invoke-SIAzRestRequest -Method GET -Uri $Uri -What 'Defender for Cloud assessments API' -TimeoutSec (Get-SIAzureReadTimeoutSec) -MaxAttempts 4 `
                 -OnRetry { param($Code, $Wait, $Attempt, $Max, $What) Write-SIReadProgress ('Defender for Cloud assessments API: no answer (HTTP {0}) on {1} -- retry {2}/{3} in {4}s' -f $Code, (([string]$Uri) -replace '\?.*$', ''), $Attempt, ($Max - 1), $Wait) }
        if ($null -eq $r -or -not [string]$r.Content) { $null } else { $r.Content | ConvertFrom-Json }
    }
}

function Get-SIMdcSubscriptionIds {
    <# The subscriptions to read the API of: the ones given, else every subscription the identity can read (Disabled /
       Deleted left out, as Resource Graph does). Throws when they cannot be listed. #>
    param([string[]]$SubscriptionIds = @(), [Parameter(Mandatory)][scriptblock]$Get)
    $given = @(@($SubscriptionIds) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Select-Object -Unique)
    if ($given.Count -gt 0) { return , $given }
    $r = Read-SIMdcArmPages -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01' -Get $Get
    $ids = @(foreach ($s in @($r.Items)) {
        $state = [string](Get-SIMdcItemValue $s 'state')
        if ($state -in 'Disabled', 'Deleted') { continue }
        $id = ([string](Get-SIMdcItemValue $s 'subscriptionId')).Trim().ToLowerInvariant()
        if ($id) { $id }
    })
    return , @($ids | Select-Object -Unique)
}

function Test-SIMdcNotUsed {
    <#
    .SYNOPSIS  PURE (3.1.85). Does a failed assessments API read say Defender for Cloud is simply not there on the
               subscription? (owner 2026-12-07: "defender for cloud is optional and controlled individually by customers. some
               enable only for prod subs others for all - others dont use it".) Such a subscription holds no assessment: its
               answer is complete, with none. It is one of Azure's answers for a provider a subscription does not use:
                 HTTP 400 / 409 with error code DisallowedProvider (the provider is not allowed there),
                 MissingSubscriptionRegistration or SubscriptionNotRegistered (the provider is not registered there -- the
                 refusal #1516 already recognises, Test-SIArmMissingRegistration),
               for Microsoft.Security (named in the answer, or -- when the answer names no provider -- the request's own).
               Anything else is $false and the read stays failed (absence is never proof): a 5xx after the retries, 429, a
               time-out, 401 / 403, another 4xx or error code, the same codes for ANOTHER provider.
    .PARAMETER Message  the whole exception text (Invoke-SIAzRestRequest: "... HTTP Status: 409 (Conflict)[ <x-ms-error-code>] Response: <body>").
    .PARAMETER Response the exception's Response (StatusCode / Content / Headers), when it carries one.
    .PARAMETER Uri      the request (its provider answers for a refusal that names none).
    #>
    param([AllowNull()][AllowEmptyString()][string]$Message, $Response, [AllowNull()][AllowEmptyString()][string]$Uri)
    $code = 0; $text = [string]$Message
    if ($null -ne $Response) {
        try { $code = [int](Get-SIMdcItemValue $Response 'StatusCode') } catch { $code = 0 }
        $c = [string](Get-SIMdcItemValue $Response 'Content'); if ($c) { $text = $text + ' ' + $c }
        try { $h = Get-SIMdcItemValue $Response 'Headers'; if ($h -and $h['x-ms-error-code']) { $text = $text + ' "code":"' + [string]$h['x-ms-error-code'] + '"' } } catch { }
    }
    if ($code -eq 0 -and $text -match 'HTTP Status:\s*(\d{3})') { $code = [int]$Matches[1] }
    if ($code -notin 400, 409) { return $false }
    if ($text -notmatch '(?i)\b(DisallowedProvider|MissingSubscriptionRegistration|SubscriptionNotRegistered)\b') { return $false }
    # the provider the refusal is about ("... for namespace 'Microsoft.Security'. List of permitted provider namespaces ...")
    if ($text -match "(?i)namespace\s+'([A-Za-z0-9]+\.[A-Za-z0-9.]+)'") { return [bool]($Matches[1] -ieq 'Microsoft.Security') }
    if ($text -match '(?i)\bMicrosoft\.Security\b') { return $true }
    # a refusal that names ANOTHER provider proves nothing about assessments; one that names none is the request's own
    if ($text -match '(?i)\bMicrosoft\.[A-Za-z]+\b') { return $false }
    [bool]("$Uri" -match '(?i)/providers/Microsoft\.Security/')
}

# =====================================================================================================================
#  DEFENDER FOR CLOUD SWITCHED OFF LATER: ITS FINDINGS ARE HELD, NEVER FIXED (framework TRUST-1 point 9, 3.1.85 review)
#
#  A subscription whose Defender for Cloud answers "not used" (Test-SIMdcNotUsed) is a complete, empty answer for the
#  COLLECTION and for data health (owner 2026-12-07). But the Defender for Cloud findings SecurityInsight already holds
#  from that subscription are not known any more -- their absence is no fix. The collection keeps its answer per
#  subscription (Save-SIMdcNotUsedState, sidata.CiBuildState) and both close paths read it -- no Azure call there -- and
#  HOLD only those Defender for Cloud findings: the close-loop per record (New-SIVulnSyncPlan -MdcNotUsed, state
#  'SourceOff') and the finding lifecycle per finding (Get-SIDataFindingStateSql -WithMdcNotUsed). Every other finding of
#  the same asset closes by the usual rules. Held = never closed, never counted absent, never mailed as fixed; it retires
#  with its asset (CI lifecycle) and carries on when Defender for Cloud answers again.
# =====================================================================================================================

function Test-SIMdcFindingReport {
    <# PURE. Is -Report (one name, or a ';' / ',' list a record carries) one of the reports that list Defender for Cloud's
       recommendations? #>
    param([AllowNull()][AllowEmptyString()][string]$Report)
    foreach ($r in @(([string]$Report) -split '[;,]')) { if ($r.Trim() -match '^(?i)Azure_(Defender)?Recommendations_(Summary|Detailed)$') { return $true } }
    $false
}

function Get-SIMdcSubscriptionOfId {
    <# PURE. The subscription id (lower case) an Azure resource id (or 'asset:<id>' owner key) names; '' when none. #>
    param([AllowNull()][AllowEmptyString()][string]$Id)
    if ([string]$Id -match '(?i)/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(/|$)') { return $Matches[1].ToLowerInvariant() }
    ''
}

function Get-SIMdcNotUsedHoldText {
    <# PURE. What a held finding says. -Since: the last complete Defender for Cloud answer for its subscription. #>
    param($Since)
    $d = 'an earlier run'
    if ($Since -is [datetime]) { $d = $Since.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
    elseif ($Since) {
        $p = [datetime]::MinValue
        if ([datetime]::TryParse([string]$Since, [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$p)) { $d = $p.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
    }
    ('Defender for Cloud is no longer used on this subscription -- its earlier recommendations are not known, never read as fixed (not known - not checked since {0})' -f $d)
}

function Get-SIMdcNotUsedStateWriteSql {
    <#
        PURE. The collection's own answer, kept for the close paths (no Azure call there): ONE row per subscription whose
        Defender for Cloud answers "not used" -- sidata.CiBuildState 'MdcNotUsed:<subscription>', its Value = the last
        complete Defender for Cloud answer before it (the previous read's time, 'MdcStateAt'), kept while it stays "not
        used" -- and a subscription that answered this run loses its row. @notUsed / @answered: JSON arrays; @now: ISO time.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.CiBuildState') IS NOT NULL
BEGIN
    DECLARE @prev NVARCHAR(400) = (SELECT Value FROM sidata.CiBuildState WHERE Name = N'MdcStateAt');
    DELETE b FROM sidata.CiBuildState AS b
    JOIN (SELECT DISTINCT N'MdcNotUsed:' + LOWER(a.s) AS Name FROM OPENJSON(ISNULL(@answered, N'[]')) WITH (s NVARCHAR(36) '$') AS a WHERE a.s IS NOT NULL) AS x ON x.Name = b.Name;
    INSERT sidata.CiBuildState (Name, Value)
    SELECT x.Name, ISNULL(@prev, @now)
    FROM (SELECT DISTINCT N'MdcNotUsed:' + LOWER(n.s) AS Name FROM OPENJSON(ISNULL(@notUsed, N'[]')) WITH (s NVARCHAR(36) '$') AS n WHERE n.s IS NOT NULL) AS x
    WHERE NOT EXISTS (SELECT 1 FROM sidata.CiBuildState AS t WHERE t.Name = x.Name);
    IF EXISTS (SELECT 1 FROM sidata.CiBuildState WHERE Name = N'MdcStateAt')
        UPDATE sidata.CiBuildState SET Value = @now, UpdatedAt = SYSUTCDATETIME() WHERE Name = N'MdcStateAt';
    ELSE
        INSERT sidata.CiBuildState (Name, Value) VALUES (N'MdcStateAt', @now);
END
'@
}

function Get-SIMdcNotUsedStateReadSql {
    <# PURE. The subscriptions kept as "not used" -- a seek on sidata.CiBuildState's key (a prefix, no leading wildcard). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'sidata.CiBuildState') IS NULL
    SELECT CAST(NULL AS NVARCHAR(64)) AS Name, CAST(NULL AS NVARCHAR(400)) AS Value WHERE 1 = 0;
ELSE
    SELECT Name, Value FROM sidata.CiBuildState WHERE Name LIKE N'MdcNotUsed:%';
'@
}

function Save-SIMdcNotUsedState {
    <# The collection keeps its answer (Get-SIMdcAssessmentSummary, after the read): -NotUsed (Azure refused the provider
       there, Test-SIMdcNotUsed) and -Answered (the API answered). -Invoke: the install database's seam ($Sql, $Params,
       $Mode). Nothing when neither list has a subscription. Never throws: $true = kept; the caller marks a read that could
       not be kept as not complete (what is not known never closes). #>
    param([scriptblock]$Invoke, [AllowEmptyCollection()][string[]]$NotUsed = @(), [AllowEmptyCollection()][string[]]$Answered = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Invoke) { return $false }
    $nu = @(@($NotUsed) | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Select-Object -Unique)
    $an = @(@($Answered) | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $nu -notcontains $_ } | Select-Object -Unique)
    if ($nu.Count -eq 0 -and $an.Count -eq 0) { return $false }
    try {
        $p = @{ notUsed = (ConvertTo-Json -InputObject @($nu) -Compress); answered = (ConvertTo-Json -InputObject @($an) -Compress)
                now = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
        $null = & $Invoke (Get-SIMdcNotUsedStateWriteSql) $p 'nonquery'
        $true
    } catch { Write-Warning ('Defender for Cloud: which subscriptions do not use it could not be kept ({0}) -- its earlier findings there are not known, and stay open until it is kept' -f $_.Exception.Message); $false }
}

function Read-SIMdcNotUsedState {
    <# The subscriptions the newest collection found "not used" -> @{ <subscription> = <the last complete answer before,
       datetime or $null> }. One read of the install database (no Azure call). Never throws: @{} = it was read and there is
       none (or there is no install database); $null = IT COULD NOT BE READ -- not known, and the caller closes nothing on it. #>
    param([scriptblock]$Invoke)
    $out = @{}
    if (-not $Invoke) { return $out }
    try {
        foreach ($r in @(& $Invoke (Get-SIMdcNotUsedStateReadSql) @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
            $n = [string](Get-SIMdcItemValue $r 'Name'); $v = [string](Get-SIMdcItemValue $r 'Value')
            if ($n -notmatch '^(?i)MdcNotUsed:([0-9a-f-]{36})$') { continue }
            $since = $null; $d = [datetime]::MinValue
            if ($v -and [datetime]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$d)) { $since = $d }
            $out[$Matches[1].ToLowerInvariant()] = $since
        }
    } catch { return $null }
    $out
}

function Read-SIMdcArmAssessments {
    <#
    .SYNOPSIS  The ARM assessments API, per subscription, every page. Returns @{ Rows; Complete; Failed (subscription ->
               error); PerSubscription (subscription -> rows read); Subscriptions; Error }. Never throws: a subscription
               whose read fails (4xx / 5xx after the retries) is named in Failed and makes Complete $false.
    .PARAMETER Get  test seam: { param([string]$Uri) } -> the parsed page; throws on an HTTP failure.
    .PARAMETER LaneFetch  test seam of the reads side by side (Invoke-SIAzureReadLanes -Fetch).
    #>
    param([string[]]$SubscriptionIds = @(), [scriptblock]$Get, [double]$ProgressSeconds = 60, [string]$LaneFetch = '')
    # (a caller's own block belongs to this runspace: one subscription after the other)
    $ownGet = [bool]$Get
    if (-not $Get) { $Get = Get-SIMdcArmGetDefault }
    $rows = New-Object System.Collections.Generic.List[object]
    $failed = [ordered]@{}; $per = @{}
    $notUsed = New-Object System.Collections.Generic.List[string]
    $subs = @()
    try { $subs = Get-SIMdcSubscriptionIds -SubscriptionIds $SubscriptionIds -Get $Get; $subs = @($subs | Where-Object { $_ }) }
    catch {
        $e = ('the subscriptions could not be listed: {0}' -f (([string]$_.Exception.Message) -split "`n")[0].Trim())
        return [pscustomobject]@{ Rows = @(); Complete = $false; Failed = [ordered]@{ '*' = $e }; PerSubscription = @{}; Subscriptions = @(); Error = $e; NotUsed = @() }
    }
    # AZHANG-1: a progress line at least every -ProgressSeconds (and at the start of a read of many subscriptions), and a
    # time-out per subscription (Get-SIMdcReadTimeoutMinutes) -- a subscription that runs out is a failed read (below)
    $started = [datetime]::UtcNow
    $clock = @{ Last = [datetime]::UtcNow }
    if ($ProgressSeconds -gt 0 -and $subs.Count -gt 1) { Write-SIReadProgress ('Defender for Cloud assessments API: reading {0} subscription(s) ...' -f $subs.Count) }
    $tmo = Get-SIMdcReadTimeoutMinutes
    # SEVERAL SUBSCRIPTIONS AT A TIME (SI-AzureReadLanes.ps1): read ahead, then taken below in the order of the list, so the
    # answer is the one of reading them one after the other. One it did not read is read by the loop itself.
    $ahead = @{}
    $laneCount = 1
    if ($LaneFetch -or (-not $ownGet -and (Test-SIAzureReadLanesAllowed))) { $laneCount = Get-SIAzureReadLanes -Items $subs.Count }
    if ($laneCount -gt 1) {
        $todo = @(foreach ($s in $subs) { @{ Key = [string]$s; Uri = ('https://management.azure.com/subscriptions/{0}/providers/Microsoft.Security/assessments?api-version={1}' -f $s, $script:SIMdcAssessmentApiVersion) } })
        $told = {
            param($Done, $Total, $N, $Sec)
            Write-SIReadProgress ('Defender for Cloud assessments: {0} of {1} subscription(s) read ({2} assessment(s) so far; {3:n0}s)' -f $Done, $Total, $N, $Sec)
            if (Test-Path -LiteralPath 'Function:\Step-SIEngineProgress') { $null = Step-SIEngineProgress -Unit 'read subscriptions' -Done ([long]$Done) -Total ([long]$Total) }
        }
        $read = Invoke-SIAzureReadLanes -Items $todo -Lanes $laneCount -TimeoutMinutes $tmo -OnProgress $told -ProgressSeconds $ProgressSeconds -Fetch $LaneFetch
        $ahead = $read.Results
        Write-SIReadProgress (Format-SIAzureReadLanesLine -What 'Defender for Cloud assessments' -Read $read -Total $subs.Count)
        if ($ahead.Count -lt $subs.Count) { Write-SIReadProgress ('Defender for Cloud assessments: {0} subscription(s) were not read side by side ({1}) -- they are read one after the other now' -f ($subs.Count - $ahead.Count), $(if (@($read.Errors).Count -gt 0) { @($read.Errors)[0] } else { 'the lanes ended' })) }
        $read = $null
    }
    $i = 0
    foreach ($s in $subs) {
        $i++
        $uri = 'https://management.azure.com/subscriptions/{0}/providers/Microsoft.Security/assessments?api-version={1}' -f $s, $script:SIMdcAssessmentApiVersion
        $say = {
            param($Pg, $N)
            if ($ProgressSeconds -gt 0 -and ([datetime]::UtcNow - $clock.Last).TotalSeconds -ge $ProgressSeconds) {
                Write-SIReadProgress ('Defender for Cloud assessments: subscription {0} of {1}, page {2} ({3} assessment(s) of it so far, {4} in all; {5:n0}s)' -f $i, $subs.Count, $Pg, $N, ($rows.Count + $N), ([datetime]::UtcNow - $started).TotalSeconds)
                $clock.Last = [datetime]::UtcNow
            }
        }
        $aheadResponse = $null
        try {
            $x = $ahead[[string]$s]
            if ($null -ne $x) {
                if ($x.Failed) { $aheadResponse = $x.Response; throw ([string]$x.Message) }
                foreach ($row in @($x.Rows)) { $rows.Add($row) }
                $per[$s] = @($x.Rows).Count
                $ahead.Remove([string]$s)
                continue
            }
            $r = Read-SIMdcArmPages -Uri $uri -Get $Get -TimeoutMinutes $tmo -OnPage $say
            $n = 0
            foreach ($it in @($r.Items)) { $row = ConvertFrom-SIMdcArmAssessment -Item $it -SubscriptionId $s; if ($row) { $rows.Add($row); $n++ } }
            $per[$s] = $n
        } catch {
            $exr = $aheadResponse; if ($_.Exception.PSObject.Properties['Response']) { $exr = $_.Exception.Response }
            # 3.1.85: Defender for Cloud is not there on this subscription (the provider not allowed / not registered) -- it
            # holds no assessment: a complete answer with none (counted once by the caller), never a failed read
            if (Test-SIMdcNotUsed -Message ([string]$_.Exception.Message) -Response $exr -Uri $uri) { $per[$s] = 0; $notUsed.Add([string]$s); continue }
            $failed[$s] = (([string]$_.Exception.Message) -split "`n")[0].Trim()
        }
    }
    $err = ''
    if ($failed.Count -gt 0) { $err = ('the assessments API did not answer for {0} of {1} subscription(s): {2}' -f $failed.Count, $subs.Count, ((@($failed.Keys) | ForEach-Object { '{0} ({1})' -f $_, $failed[$_] }) -join '; ')) }
    [pscustomobject]@{ Rows = $rows.ToArray(); Complete = ($failed.Count -eq 0); Failed = $failed; PerSubscription = $per; Subscriptions = $subs; Error = $err; NotUsed = $notUsed.ToArray() }
}

function Read-SIMdcGraphAssessments {
    <#
    .SYNOPSIS  Resource Graph, one row per assessment, paged to the end. Returns @{ Rows; Complete; Error }. Never throws.
    .PARAMETER Query  test seam: { param($Kql) } -> the rows (the whole answer); a throw = the read failed.
    #>
    param([string[]]$SubscriptionIds = @(), [scriptblock]$Query)
    $rows = New-Object System.Collections.Generic.List[object]
    $kql = Get-SIMdcAssessmentRowsKql
    try {
        if ($Query) {
            foreach ($x in @(& $Query $kql)) { $row = ConvertFrom-SIMdcGraphAssessment -Row $x; if ($row) { $rows.Add($row) } }
            return [pscustomobject]@{ Rows = $rows.ToArray(); Complete = $true; Error = '' }
        }
        # #727 page by page: each page is made slim at once, the raw page is let go
        $take = { param($PageRows) foreach ($x in @($PageRows)) { $row = ConvertFrom-SIMdcGraphAssessment -Row $x; if ($row) { $rows.Add($row) } } }
        $page = Invoke-SIArgPaged -Query $kql -SourceLabel 'Defender for Cloud assessments (Resource Graph)' -SubscriptionIds $SubscriptionIds -OnPage $take -TimeoutMinutes 30 -WarningAction SilentlyContinue
        return [pscustomobject]@{ Rows = $rows.ToArray(); Complete = [bool]$page.Complete; Error = $(if ($page.Complete) { '' } else { [string]$page.Error }) }
    } catch {
        return [pscustomobject]@{ Rows = $rows.ToArray(); Complete = $false; Error = ('Resource Graph: ' + [string]$_.Exception.Message) }
    }
}

function ConvertTo-SIMdcSeverityPair {
    <# PURE. One entry of the assessment catalogue -> @{ Name (lower case); Severity }; $null without either. #>
    param($Item)
    $n = ([string](Get-SIMdcItemValue $Item 'name')).Trim().ToLowerInvariant()
    $v = [string](Get-SIMdcItemValue (Get-SIMdcItemValue $Item 'properties') 'severity')
    if ($n -and $v) { [pscustomobject]@{ Name = $n; Severity = $v } }
}

function Add-SIMdcMissingSeverity {
    <# Rows without a severity take it from Defender for Cloud's assessment catalogue (read once, only when a row lacks one).
       Returns '' or what could not be read (said by the caller; the rows are kept either way). -Get: the page seam;
       -LaneFetch: the seam of the reads side by side. #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [scriptblock]$Get, [string[]]$SubscriptionIds = @(), [string]$LaneFetch = '')
    $ownGet = [bool]$Get
    $need = @($Rows | Where-Object { $null -ne $_ -and -not [string]$_.Severity })
    if ($need.Count -eq 0) { return '' }
    if (-not $Get) { $Get = Get-SIMdcArmGetDefault }
    $sev = @{}
    $why = ''
    $uris = New-Object System.Collections.Generic.List[string]
    $uris.Add(('https://management.azure.com/providers/Microsoft.Security/assessmentMetadata?api-version={0}' -f $script:SIMdcAssessmentApiVersion))
    # custom assessments are described per subscription
    foreach ($s in @($need | ForEach-Object { [string]$_.SubscriptionId } | Where-Object { $_ } | Select-Object -Unique)) { $uris.Add(('https://management.azure.com/subscriptions/{0}/providers/Microsoft.Security/assessmentMetadata?api-version={1}' -f $s, $script:SIMdcAssessmentApiVersion)) }
    # several at a time, taken in the order of the list: the first answer for a name wins, as when they are read one by one
    $ahead = @{}; $laneCount = 1
    if ($LaneFetch -or (-not $ownGet -and (Test-SIAzureReadLanesAllowed))) { $laneCount = Get-SIAzureReadLanes -Items $uris.Count }
    if ($laneCount -gt 1) {
        $read = Invoke-SIAzureReadLanes -Items @(foreach ($u in $uris) { @{ Key = [string]$u; Uri = [string]$u } }) -Lanes $laneCount -TimeoutMinutes (Get-SIMdcReadTimeoutMinutes) -Shape 'severity' -Fetch $LaneFetch
        $ahead = $read.Results
        Write-SIReadProgress ('Defender for Cloud assessment catalogue: {0} list(s) read in {1:n0} s, up to {2} at a time' -f $ahead.Count, $read.Seconds, [Math]::Max(1, $read.Peak))
        $read = $null
    }
    foreach ($u in $uris) {
        try {
            $x = $ahead[[string]$u]
            if ($null -ne $x) {
                if ($x.Failed) { throw ([string]$x.Message) }
                foreach ($m in @($x.Rows)) { if (-not $sev.ContainsKey($m.Name)) { $sev[$m.Name] = $m.Severity } }
                continue
            }
            foreach ($i in @((Read-SIMdcArmPages -Uri $u -Get $Get -TimeoutMinutes (Get-SIMdcReadTimeoutMinutes)).Items)) {
                $m = ConvertTo-SIMdcSeverityPair -Item $i
                if (($null -ne $m) -and -not $sev.ContainsKey($m.Name)) { $sev[$m.Name] = $m.Severity }
            }
        } catch { if (-not $why) { $why = (([string]$_.Exception.Message) -split "`n")[0].Trim() } }
    }
    $left = 0
    foreach ($r in $need) { $k = ([string]$r.AssessmentKey).ToLowerInvariant(); if ($sev.ContainsKey($k)) { $r.Severity = [string]$sev[$k] } else { $left++ } }
    if ($left -gt 0) {
        $t = ('{0} assessment(s) from the assessments API have no severity in Defender for Cloud''s catalogue' -f $left)
        if ($why) { $t = $t + (' (the catalogue could not be read whole: {0})' -f $why) }
        return $t
    }
    ''
}

function Get-SIMdcAssessmentRows {
    <#
    .SYNOPSIS  Defender for Cloud's assessments from Resource Graph AND the ARM API, combined per assessment (union).
               Returns @{ Rows; Complete; Error; GraphCount; ApiCount; GraphEmptySubscriptions (Resource Graph had none
               while the API had some); Note }. Complete only when both reads are whole. Never throws.
    .PARAMETER GraphQuery  test seam for Resource Graph: { param($Kql) } -> rows (one per assessment).
    .PARAMETER ArmGet      test seam for the ARM API: { param([string]$Uri) } -> the parsed page; a throw = that read failed.
    .PARAMETER NoCache     read again even when this run already read the same subscriptions.
    #>
    param([string[]]$SubscriptionIds = @(), [scriptblock]$GraphQuery, [scriptblock]$ArmGet, [switch]$NoCache)
    $seamed = ($GraphQuery -or $ArmGet)
    $ck = ((@($SubscriptionIds) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object) -join ',')
    if (-not $seamed -and -not $NoCache -and $null -ne $script:SIMdcAssessmentReadCache -and $script:SIMdcAssessmentReadCache.Key -eq $ck -and
        $script:SIMdcAssessmentReadCache.At -gt [datetime]::UtcNow.AddMinutes(-$script:SIMdcAssessmentCacheMinutes)) {
        return $script:SIMdcAssessmentReadCache.Result
    }
    $g = Read-SIMdcGraphAssessments -SubscriptionIds $SubscriptionIds -Query $GraphQuery
    $a = Read-SIMdcArmAssessments -SubscriptionIds $SubscriptionIds -Get $ArmGet
    $note = Add-SIMdcMissingSeverity -Rows @($a.Rows) -Get $ArmGet -SubscriptionIds $SubscriptionIds
    $rows = Merge-SIMdcAssessmentRows -Graph @($g.Rows) -Api @($a.Rows)
    # the subscriptions Resource Graph no longer answers for (it had none; the API had some) -- said, never an anomaly
    $gSubs = @{}; foreach ($r in @($g.Rows)) { if ($r.SubscriptionId) { $gSubs[[string]$r.SubscriptionId] = $true } }
    $gapSubs = @(foreach ($s in @($a.PerSubscription.Keys)) { if ([int]$a.PerSubscription[$s] -gt 0 -and -not $gSubs.ContainsKey([string]$s)) { [string]$s } })
    # PER SUBSCRIPTION (coordinator 2026-11-20 -- a release never makes a working install worse): a subscription whose API
    # read failed after the retries is answered by Resource Graph's rows when Resource Graph HAS rows for it (exactly the
    # behaviour before the API was read) -- complete, with one warning naming it and the error. Resource Graph with no rows
    # for it = unknown -> incomplete. The subscription listing failing ('*') and a failed Resource Graph read stay incomplete.
    $apiComplete = $true
    $apiErrs = New-Object System.Collections.Generic.List[string]
    $warnings = New-Object System.Collections.Generic.List[string]
    $failedCount = 0
    if ($null -ne $a.Failed) { $failedCount = @($a.Failed.Keys).Count }
    foreach ($s in @(if ($failedCount -gt 0) { $a.Failed.Keys })) {
        $why = [string]$a.Failed[$s]
        if ([string]$s -ne '*' -and [bool]$g.Complete -and $gSubs.ContainsKey(([string]$s).ToLowerInvariant())) {
            $warnings.Add(('Defender for Cloud assessments API did not answer for subscription {0} ({1}) -- Resource Graph''s rows are that subscription''s answer, as before' -f $s, $why))
        } else {
            $apiComplete = $false
            if ([string]$s -eq '*') { $apiErrs.Add($why) }
            else { $apiErrs.Add(('the assessments API did not answer for subscription {0} and Resource Graph has no rows for it -- unknown, not "nothing there" ({1})' -f $s, $why)) }
        }
    }
    # 3.1.85 (owner 2026-12-07: Defender for Cloud is optional, per subscription): the subscriptions that do not use it -- the
    # provider not allowed / not registered there (Test-SIMdcNotUsed), or an empty answer with no Resource Graph rows either
    # (a free-plan subscription) -- answered completely with none: ONE plain info line, never a warning. Resource Graph is one
    # tenant-wide query: it has no per-subscription refusal, it simply holds no assessments there.
    $nNotUsed = 0
    foreach ($s in @($a.PerSubscription.Keys)) { if ([int]$a.PerSubscription[$s] -eq 0 -and -not $gSubs.ContainsKey(([string]$s).ToLowerInvariant())) { $nNotUsed++ } }
    $info = ''
    if ($nNotUsed -gt 0) { $info = ('Defender for Cloud is not used on {0} subscription(s) -- nothing to collect there' -f $nNotUsed) }
    $errs = @(@([string]$g.Error) + @($apiErrs) | Where-Object { $_ })
    $res = [pscustomobject]@{
        Rows = $rows; Complete = ([bool]$g.Complete -and $apiComplete); Error = ($errs -join '; ')
        GraphCount = @($g.Rows).Count; ApiCount = @($a.Rows).Count; GraphEmptySubscriptions = @($gapSubs | Sort-Object); Note = $note
        Warnings = $warnings.ToArray(); Info = $info; NotUsed = @($(if ($a.PSObject.Properties['NotUsed']) { $a.NotUsed }) | Where-Object { $_ })
        # the subscriptions the API answered for (Save-SIMdcNotUsedState: their "not used" mark ends)
        Answered = @(@($(if ($a.PerSubscription) { $a.PerSubscription.Keys })) | Where-Object { $_ -and @($a.NotUsed) -notcontains $_ })
    }
    if (-not $seamed) { $script:SIMdcAssessmentReadCache = [pscustomobject]@{ Key = $ck; At = [datetime]::UtcNow; Result = $res } }
    $res
}

function Format-SIMdcSourceGapText {
    <# PURE. '' or the line that says Resource Graph no longer answers for N subscription(s) and the API's rows were used. #>
    param([AllowEmptyCollection()][string[]]$Subscriptions = @())
    $n = @($Subscriptions | Where-Object { $_ }).Count
    if ($n -eq 0) { return '' }
    'Resource Graph no longer returns Defender for Cloud assessments for {0} subscription(s) -- they were read from the Defender for Cloud assessments API (a source-read gap at Microsoft, not a gap in SecurityInsight''s data)' -f $n
}

function ConvertTo-SIMdcAssessmentSummaryRows {
    <#
    .SYNOPSIS  PURE. One row per assessment -> one row per resource in the shape the Resource Graph summary query gave
               (ResourceId, Assessed, Unhealthy, High, Medium, Low, OldestUnhealthy, NewestChange, TopHigh, TopMedium,
               TopLow), so ConvertTo-SIMdcAssessmentObjects reads it unchanged. Sorted by ResourceId.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [int]$Top = 5)
    if ($Top -lt 1) { $Top = 1 }
    $by = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $order = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Rows)) {
        if ($null -eq $r -or -not [string]$r.ResourceId) { continue }
        $id = ([string]$r.ResourceId).ToLowerInvariant()
        $s = $null
        if (-not $by.TryGetValue($id, [ref]$s)) {
            $s = @{ ResourceId = $id; Assessed = 0; Unhealthy = 0; High = 0; Medium = 0; Low = 0; Oldest = $null; OldestText = $null; Newest = $null; NewestText = $null
                    TopHigh = (New-Object System.Collections.Generic.List[object]); TopMedium = (New-Object System.Collections.Generic.List[object]); TopLow = (New-Object System.Collections.Generic.List[object]) }
            $by[$id] = $s; $order.Add($id)
        }
        $s.Assessed++
        if ([string]$r.Status -ine 'Unhealthy') { continue }
        $s.Unhealthy++
        $sev = [string]$r.Severity
        $item = [pscustomobject][ordered]@{ id = ([string]$r.AssessmentKey).ToLowerInvariant(); name = [string]$r.DisplayName; severity = $sev }
        if ($sev -ieq 'High') { $s.High++; if ($s.TopHigh.Count -lt $Top) { $s.TopHigh.Add($item) } }
        elseif ($sev -ieq 'Medium') { $s.Medium++; if ($s.TopMedium.Count -lt $Top) { $s.TopMedium.Add($item) } }
        else { if ($sev -ieq 'Low') { $s.Low++ }; if ($s.TopLow.Count -lt $Top) { $s.TopLow.Add($item) } }
        $fe = ConvertTo-SIMdcDateValue $r.FirstEvaluated
        if ($null -ne $fe -and ($null -eq $s.Oldest -or $fe -lt $s.Oldest)) { $s.Oldest = $fe; $s.OldestText = $r.FirstEvaluated }
        $sc = ConvertTo-SIMdcDateValue $r.StatusChanged
        if ($null -ne $sc -and ($null -eq $s.Newest -or $sc -gt $s.Newest)) { $s.Newest = $sc; $s.NewestText = $r.StatusChanged }
    }
    $order.Sort([StringComparer]::Ordinal)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($id in $order) {
        $s = $by[$id]
        $o = [ordered]@{ ResourceId = $s.ResourceId; Assessed = $s.Assessed; Unhealthy = $s.Unhealthy; High = $s.High; Medium = $s.Medium; Low = $s.Low }
        if ($null -ne $s.OldestText) { $o['OldestUnhealthy'] = $s.OldestText }
        if ($null -ne $s.NewestText) { $o['NewestChange'] = $s.NewestText }
        $o['TopHigh'] = $s.TopHigh.ToArray(); $o['TopMedium'] = $s.TopMedium.ToArray(); $o['TopLow'] = $s.TopLow.ToArray()
        $out.Add([pscustomobject]$o)
    }
    return , $out.ToArray()
}

function ConvertTo-SIMdcExposureRows {
    <# PURE. One row per assessment -> one row per resource with an Unhealthy internet-exposure assessment (the assessment's
       key in -AssessmentKeys, or its name has the word "internet"): @{ ResourceId; Assessments = its names }. #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [string[]]$AssessmentKeys = @())
    $keys = @{}; foreach ($k in @($AssessmentKeys)) { if ($k) { $keys[([string]$k).ToLowerInvariant()] = $true } }
    $by = [ordered]@{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r -or -not [string]$r.ResourceId) { continue }
        if ([string]$r.Status -ine 'Unhealthy') { continue }
        $dn = [string]$r.DisplayName
        if (-not ($keys.ContainsKey(([string]$r.AssessmentKey).ToLowerInvariant()) -or $dn -match '(?i)(^|[^a-z0-9])internet([^a-z0-9]|$)')) { continue }
        $id = ([string]$r.ResourceId).ToLowerInvariant()
        if (-not $by.Contains($id)) { $by[$id] = New-Object System.Collections.Generic.List[string] }
        if ($dn -and -not $by[$id].Contains($dn)) { $by[$id].Add($dn) }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($id in @($by.Keys)) { $out.Add([pscustomobject]@{ ResourceId = $id; Assessments = $by[$id].ToArray() }) }
    return , $out.ToArray()
}

function ConvertTo-SIMdcHealthRows {
    <# PURE. One row per assessment -> the data-health check's rows: @{ ResourceId; Unhealthy; Changed (the newest status change) }. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $by = [ordered]@{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r -or -not [string]$r.ResourceId) { continue }
        $id = ([string]$r.ResourceId).ToLowerInvariant()
        if (-not $by.Contains($id)) { $by[$id] = @{ U = 0; C = $null; CT = $null } }
        $s = $by[$id]
        if ([string]$r.Status -ieq 'Unhealthy') { $s.U++ }
        $sc = ConvertTo-SIMdcDateValue $r.StatusChanged
        if ($null -ne $sc -and ($null -eq $s.C -or $sc -gt $s.C)) { $s.C = $sc }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($id in @($by.Keys)) { $out.Add([pscustomobject]@{ ResourceId = $id; Unhealthy = $by[$id].U; Changed = $by[$id].C }) }
    return , $out.ToArray()
}
