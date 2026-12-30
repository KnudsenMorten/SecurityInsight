#Requires -Version 5.1
<#
.SYNOPSIS
    SecurityInsight Pro -- the daily DATA HEALTH check (CR2, REQUIREMENTS #656): is SecurityInsight's own data whole and
    right? SecurityInsight only.
.DESCRIPTION
    (a) Per source -- Entra users, Entra apps and service principals, Defender devices, Azure resources, Defender for Cloud
        recommendations (RUN-WEIGHT-1, 2026-12-01: only seconds-cost reads in a customer's run -- no source is listed
        whole): the source's COUNT (the count the collection recorded when it read the source, else the source's own cheap
        count) against the newest collection's -- what the source holds and SecurityInsight does not is missing -- and a
        fixed SAMPLE of the newest collection's records (-SampleSize, default 50, picked at random every day) read by id
        from the source: do their key fields match?
    (b) The same fixed sample of the devices that hold vulnerability findings is asked again from Defender for Endpoint
        and compared with the stored findings, per Risk Analysis report; the same answers give the 'vulnerabilities'
        source of (a).
    A source or report is anomalous when more records differ than its margin (Settings: SI_DataHealth_Margin_*). Three
    anomalous days in a row make the data Unhealthy; one good day makes it Healthy again. While Unhealthy every data-out
    channel plans and reports only (engine\_shared\SI-DataHealthHold.ps1); a SuperAdmin may let one channel through with a
    reason on Configuration > Connectors > Data-health hold, until the data is Healthy again.

    🔒 READ-ONLY toward Entra, Defender and Azure, with the rights the collection identity already has (Graph User.Read.All /
    Application.Read.All; Defender Machine.Read.All + Vulnerability.Read.All; Azure Reader). It writes only its own tables
    in the Pro database (cfg.DataHealth*). A source that cannot be read is NOT CHECKED with the reason -- never "ok".

    Runs inside the verification job (caj-si-verification), after the verification checks; its own run-health records
    (engine 'data-health'). Also ON ITS OWN (#1201): the pipeline runner starts the verification job with
    SI_DATAHEALTH_ON_OWN=1 when the last report is older than 24 h and the install is idle -- then only this check runs
    (_shared\SI-DataHealthOnOwn.ps1). Either way it says which collection it judged. Settings: SI_DataHealth_Enabled (default on), SI_DataHealth_Margin_* / _MarginMinimum,
    SI_Telemetry_SendHealth (the health record to Invardia; on by default, $false turns it off, framework §12.22).
.PARAMETER DryRun
    Run the checks and print the result; store nothing, send nothing.
.PARAMETER SampleSize
    How many stored records per source (and devices of (b)) are read by id from the source -- default 50.
#>
[CmdletBinding()]
param([switch]$DryRun, [AllowNull()]$Seed, [int]$SampleSize = 50)
$ErrorActionPreference = 'Stop'
try { Set-StrictMode -Off } catch { }

$here = $PSScriptRoot
$siRoot = Split-Path -Parent (Split-Path -Parent $here)
Write-Host '[STEP] SecurityInsight -- data health: is the newest collection whole and right?' -ForegroundColor Cyan
. (Join-Path $siRoot 'engine\SI-FeatureCatalog.ps1')
if (-not (Assert-SIFeatureOrSkip -Feature 'data-backend')) { return }

. (Join-Path $here '_shared\SI-DataHealth.ps1')
. (Join-Path $here '_shared\SI-DataHealthStore.ps1')
. (Join-Path $here '_shared\SI-DataHealthRun.ps1')
# 3.1.67: the sample's by-id reads in a few requests (Graph $batch; Defender a few at a time) -- not one request per record
. (Join-Path $here '_shared\SI-DataHealthReads.ps1')
if (-not (Test-SIDataHealthEnabled)) { Write-Host '[INFO] The data health check is switched off (SI_DataHealth_Enabled) -- nothing is checked, nothing is held.'; return }

if (-not (Get-Command -Name Invoke-SIArm -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\SI-AzRest.ps1') }
if (-not (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\data-sql\SI-DataSql.ps1') }
if (-not (Get-Command -Name Invoke-SIPagedRest -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\asset-profiling\shared\Invoke-SIPagedRest.ps1') }
if (-not (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'auth\Get-SIGraphToken.ps1') }
if (-not (Get-Command -Name Resolve-SIAzurePlacement -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\data-model\SI-AzureChildren.ps1') }
if (-not (Get-Command -Name Get-SIMdcAssessmentRows -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\asset-profiling\discovery\Get-SIMdcAssessmentSources.ps1') }
# the one rule for "is this app enabled" (Get-SIServicePrincipalEnabled), the collection's own
if (-not (Get-Command -Name Get-SIServicePrincipalEnabled -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\SI-DisabledAssets.ps1') }
# RUN-WEIGHT-1: the advanced hunting count (one number) of the Defender devices
if (-not (Get-Command -Name Get-SIHuntingCount -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\asset-profiling\shared\SI-DiscoverStream.ps1') }

if (-not $global:SI_SPN_TenantId       -and $global:HighPriv_Modern_TenantID)                    { $global:SI_SPN_TenantId       = [string]$global:HighPriv_Modern_TenantID }
if (-not $global:SI_SPN_AppId          -and $global:HighPriv_Modern_ApplicationID_Azure)         { $global:SI_SPN_AppId          = [string]$global:HighPriv_Modern_ApplicationID_Azure }
if (-not $global:SI_SPN_CertThumbprint -and $global:HighPriv_Modern_CertificateThumbprint_Azure) { $global:SI_SPN_CertThumbprint = [string]$global:HighPriv_Modern_CertificateThumbprint_Azure }

$log = {
    param([string]$level, [string]$msg)
    switch ($level) { 'OK' { Write-Host "[OK]   $msg" -ForegroundColor Green } 'WARN' { Write-Host "[WARN] $msg" -ForegroundColor Yellow } default { Write-Host "[INFO] $msg" -ForegroundColor Gray } }
}

$server = ''; $database = ''
foreach ($pair in @(@('SI_ProSqlServer', 'SI_ProSqlDatabase'), @('SI_Pro_DataSqlServer', 'SI_Pro_DataSqlDatabase'))) {
    $s = "$(Get-Variable -Name $pair[0] -Scope Global -ValueOnly -ErrorAction SilentlyContinue)".Trim()
    $d = "$(Get-Variable -Name $pair[1] -Scope Global -ValueOnly -ErrorAction SilentlyContinue)".Trim()
    if ($s -and $d) { $server = $s; $database = $d; break }
}
$invoke = $null
if ($server -and $database) { $invoke = New-SIDataSqlInvoke -Server $server -Database $database -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint }
else { & $log 'WARN' 'No Pro database (SI_ProSqlServer / SI_ProSqlDatabase) -- the newest collection cannot be read; nothing is checked.' }
# #1485 the one model ON (SI_Data_OneModel): the findings are read through the readers' seam (each collection from its history
# once it serves, else its rows); OFF: the tables directly, as before
if ($invoke -and (Get-Command -Name New-SIFindingSourceInvoke -ErrorAction SilentlyContinue)) { $invoke = New-SIFindingSourceInvoke -Invoke $invoke -OnlyOneModel }

# ---- #1201: WHICH COLLECTION IT JUDGES, and why it runs now (after the run's verification, or on its own because the last
#      report is older than 24 h -- SI-DataHealthOnOwn.ps1). Said in one line and kept with the cycle (its summary). ----
if (-not (Get-Command -Name Get-SIDataHealthJudged -ErrorAction SilentlyContinue)) { . (Join-Path $here '_shared\SI-DataHealthOnOwn.ps1') }
$judgedRow = $null; $judgedErr = ''
if ($invoke) { try { $judgedRow = @(Read-SIDataHealthRows -Invoke $invoke -Sql (Get-SIDataHealthJudgedCollectionSql)) | Select-Object -First 1 } catch { $judgedErr = $_.Exception.Message } }
$judged = Get-SIDataHealthJudged -Row $judgedRow -OnOwn (Test-SIDataHealthOnOwnRequested) -Why "$env:SI_DATAHEALTH_ON_OWN_WHY" -ReadError $judgedErr
& $log 'INFO' $judged.Line

# ---- THE READS (each one source; read-only). RUN-WEIGHT-1 (2026-12-01, owner: "then let them go" / "if they block time"):
#      no source is listed whole in a customer's run any more. Per source: a COUNT (the collection's own when it recorded
#      one -- SI-DataHealthRun.ps1 -- else the source's cheap count below: Graph $count, a Resource Graph count, an advanced
#      hunting count) and the fixed SAMPLE of stored records read BY ID. A count or a sample that cannot be read throws:
#      the source is NOT CHECKED -- never "ok", never "missing". ----
$getOne = {
    # ONE object (GET): $null = the source does not hold it (404); any other failure throws after the retries (429 / 5xx)
    param([string]$url, [string]$resource, [hashtable]$extra = @{})
    $h = @{ Authorization = ('Bearer ' + (Get-SIGraphToken -Resource $resource)) }
    foreach ($k in @($extra.Keys)) { $h[$k] = $extra[$k] }
    for ($a = 1; $a -le 3; $a++) {
        try { return (Invoke-RestMethod -TimeoutSec 300 -Uri $url -Headers $h -ErrorAction Stop) }
        catch {
            $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
            if ($code -eq 404) { return $null }
            if ($a -lt 3 -and ($code -eq 429 -or $code -ge 500)) { Start-Sleep -Seconds (5 * $a); continue }
            throw
        }
    }
}
$graphCount = {
    # Graph's own count of a collection ($count, ConsistencyLevel: eventual) -- one number, never a listing
    param([string]$path)
    $r = & $getOne ('https://graph.microsoft.com/v1.0/' + $path) 'Graph' @{ ConsistencyLevel = 'eventual' }
    $n = 0L
    if ($null -eq $r -or -not [long]::TryParse(([string]$r).Trim(), [ref]$n) -or $n -lt 0) { throw ('Graph did not answer a count for {0}' -f ($path -replace '\?.*$', '')) }
    $n
}
# a time from SQL has no kind and IS UTC (ConvertTo-SIDataHealthUtc) -- never read as local
$isoOf = { param($t) (ConvertTo-SIDataHealthUtc $t).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
# 3.1.67 (3.1.66 read the sample one record per request: ~445 s more per run on a small install). The sampled keys ->
# @{ Rows; Failed } as before (Invoke-SIDataHealthReadById): -Prefix stripped, a 404 = the source does not hold it, a read
# that fails after the retries = FAILED (left out, said) -- never missing. -Shape { param($Body) } -> the row or $null.
#   $eachBatch: Graph, 20 GETs per $batch request (Invoke-SIDataHealthGraphBatch)
#   $eachParallel: Defender, the per-device GETs $parallelCap at once (Invoke-SIDataHealthParallelGet; safe because the sample is fixed at 50 and a 429 waits for its Retry-After)
$graphBatchSend = { param($Requests) Send-SIDataHealthGraphBatch -Requests $Requests -Token (Get-SIGraphToken -Resource Graph) }
$parallelCap = 4
$parallelWorker = $null; $parallelState = $null   # $null = the real GET (Get-SIDataHealthGetWorker); tests give their own
$eachBatch = {
    param([string[]]$keys, [string]$prefix, [string]$pathFormat, [scriptblock]$shape)
    Invoke-SIDataHealthReadById -Keys $keys -Prefix $prefix -Shape $shape -Read {
        param([string[]]$Ids)
        [string[]]$urls = foreach ($i in $Ids) { $pathFormat -f $i }
        Invoke-SIDataHealthGraphBatch -Urls $urls -Send $graphBatchSend }
}
$eachParallel = {
    param([string[]]$keys, [string]$prefix, [string]$urlFormat, [string]$resource, [scriptblock]$shape)
    Invoke-SIDataHealthReadById -Keys $keys -Prefix $prefix -Shape $shape -Read {
        param([string[]]$Ids)
        $h = @{ Authorization = ('Bearer ' + (Get-SIGraphToken -Resource $resource)) }
        [string[]]$urls = foreach ($i in $Ids) { $urlFormat -f $i }
        Invoke-SIDataHealthParallelGet -Urls $urls -Headers $h -Throttle $parallelCap -Worker $parallelWorker -State $parallelState }
}
# Defender for Cloud: the assessments API of each sampled resource -> one answer per id (@{ Status = ok (Body = its
# assessments) | failed }), $parallelCap at once. Inside an Invardia support session every call goes through its RECORDING
# wrapper (#548), so there it is one at a time through the engine's REST client, as 3.1.66 read it.
$mdcWorker = $null; $mdcState = $null   # $null = the real read (Get-SIDataHealthArmPagesWorker); tests give their own
$mdcArmRead = {
    param([string[]]$Ids)
    [string[]]$urls = foreach ($i in $Ids) { 'https://management.azure.com{0}/providers/Microsoft.Security/assessments?api-version=2021-06-01' -f $i }
    if (Test-SISupportRequestRoute -Audience Arm) {
        $armGet = Get-SIMdcArmGetDefault
        $one = New-Object System.Collections.Generic.List[object]
        foreach ($u in $urls) {
            try { $one.Add(@{ Status = 'ok'; Body = (Read-SIMdcArmPages -Uri $u -Get $armGet -TimeoutMinutes 2).Items; Error = '' }) }
            catch {
                # 3.1.85: Defender for Cloud not used on the resource's subscription (Test-SIMdcNotUsed) is said as that, not a fault
                $exr = $null; if ($_.Exception.PSObject.Properties['Response']) { $exr = $_.Exception.Response }
                $nu = $false; try { $nu = [bool](Test-SIMdcNotUsed -Message ([string]$_.Exception.Message) -Response $exr -Uri $u) } catch { $nu = $false }
                $one.Add(@{ Status = 'failed'; Body = $null; Error = (([string]$_.Exception.Message) -split "`n")[0].Trim(); NotUsed = $nu })
            }
        }
        return , $one.ToArray()
    }
    $h = @{ Authorization = ('Bearer ' + (Get-SIAzureToken -Audience Arm)) }
    $w = $mdcWorker; if (-not $w) { $w = Get-SIDataHealthArmPagesWorker }
    Invoke-SIDataHealthParallelGet -Urls $urls -Headers $h -Throttle $parallelCap -Worker $w -State $mdcState -MaxAttempts 4
}
$argIn = { param([string[]]$ids) ConvertTo-Json -InputObject @(@($ids) | ForEach-Object { ([string]$_).ToLowerInvariant() }) -Compress }
$recordTypesOf = {
    # the Azure types that become CIs (collection-scope): a type is its own record when it is a top type or keeps its own
    # CI; a child type is part of its parent's record. Rows: @{ t; n } -> the sum of n over the record types.
    param($rows)
    $scope = Get-SIAzureCiScope
    $sum = 0L
    foreach ($r in @($rows)) {
        if ($null -eq $r) { continue }
        $pl = Resolve-SIAzurePlacement -Id '' -Type ([string]$r.t) -Object $null -Scope $scope
        if ($pl.Action -eq 'record') { $sum += [long]$r.n }
    }
    $sum
}
$firstParty = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
$includeFirstParty = $true; if ($null -ne $global:SI_IncludeFirstPartySpns) { $includeFirstParty = [bool]$global:SI_IncludeFirstPartySpns }
$firstPartyCount = { & $graphCount ('servicePrincipals/$count?$filter=' + [uri]::EscapeDataString("appOwnerOrganizationId eq $firstParty")) }
$sources = @{
    'entra-users' = @{
        # every user less those created after the collection (they are not expected in it yet); a user without a creation
        # time is expected
        Count = { param($nc) (& $graphCount 'users/$count') - (& $graphCount ('users/$count?$filter=' + [uri]::EscapeDataString(('createdDateTime ge {0}' -f (& $isoOf (ConvertTo-SIDataHealthUtc $nc).AddSeconds(1)))))) }
        ById  = { param([string[]]$Keys) & $eachBatch $Keys 'entra:' '/users/{0}?$select=id,userPrincipalName,accountEnabled,createdDateTime' {
            param($u)
            [pscustomobject]@{ Key = 'entra:' + ([string]$u.id).ToLowerInvariant(); Name = [string]$u.userPrincipalName; Created = $u.createdDateTime
                               Values = @{ userPrincipalName = $u.userPrincipalName; accountEnabled = $u.accountEnabled } } } }
    }
    'entra-apps' = @{
        # the same scope as the collection: Microsoft's own service principals only when SI_IncludeFirstPartySpns is on
        Count = { param($nc) $n = & $graphCount 'servicePrincipals/$count'; if (-not $includeFirstParty) { $n -= (& $firstPartyCount) }; $n }
        AdjustProducer = { param([long]$n) if ($includeFirstParty) { $n } else { $n - (& $firstPartyCount) } }
        ById  = { param([string[]]$Keys)
            $ans = & $eachBatch $Keys 'entra:' '/servicePrincipals/{0}?$select=id,appId,displayName,accountEnabled,appOwnerOrganizationId' {
                param($sp)
                if (-not $includeFirstParty -and [string]$sp.appOwnerOrganizationId -eq $firstParty) { return $null }
                [pscustomobject]@{ Key = 'entra:' + ([string]$sp.id).ToLowerInvariant(); Name = [string]$sp.displayName; Created = $null
                                   Values = @{ appId = $sp.appId; accountEnabled = $sp.accountEnabled } } }
            # the collection stores a DEACTIVATED app as disabled too (#1515): the same rule here, the two flags read by id (beta
            # only) for the sampled apps that are not off already. Flags not read = the enabled state is unknown: not compared.
            $on = @($ans.Rows | Where-Object { (ConvertTo-SIEnabledFlag $_.Values.accountEnabled) -ne $false })
            if ($on.Count -eq 0) { return $ans }
            [string[]]$urls = foreach ($r in $on) { '/servicePrincipals/{0}?$select=id,isDisabled,disabledByMicrosoftStatus' -f $r.Key.Substring(6) }
            $flags = Invoke-SIDataHealthGraphBatch -Urls $urls -Send { param($Requests) Send-SIDataHealthGraphBatch -Requests $Requests -Token (Get-SIGraphToken -Resource Graph) -ApiVersion beta }
            $unread = 0
            for ($n = 0; $n -lt $on.Count; $n++) {
                $f = $flags[$n]; $v = $on[$n].Values
                if ($f.Status -eq 'ok' -and $null -ne $f.Body) { $v.accountEnabled = Get-SIServicePrincipalEnabled -AccountEnabled $v.accountEnabled -IsDisabled $f.Body.isDisabled -DisabledByMicrosoftStatus $f.Body.disabledByMicrosoftStatus }
                else { $v.accountEnabled = $null; $unread++ }
            }
            if ($unread -gt 0) { & $log 'WARN' ('Entra apps: whether the app is deactivated could not be read for {0} of {1} sampled app(s) -- their enabled state is not compared, their other fields are' -f $unread, @($ans.Rows).Count) }
            $ans }
    }
    'devices' = @{
        # Defender has no count of its machine list: the devices advanced hunting saw in the 30 days before the collection
        # (the stored side is counted over the same window -- catalog ActiveDays)
        Count = { param($nc)
            $to = & $isoOf $nc
            Get-SIHuntingCount -Token (Get-SIGraphToken -Resource Graph) -Query ("DeviceInfo | where Timestamp between (datetime({0}) - 30d .. datetime({0})) | where isnotempty(DeviceId) | distinct DeviceId | count" -f $to) }
        ById  = { param([string[]]$Keys) & $eachParallel $Keys 'mde:' 'https://api.securitycenter.microsoft.com/api/machines/{0}' 'Defender' {
            param($m)
            [pscustomobject]@{ Key = 'mde:' + ([string]$m.id).ToLowerInvariant(); Name = [string]$m.computerDnsName; Created = $m.firstSeen
                               Values = @{ aadDeviceId = $m.aadDeviceId } } } }
    }
    'azure' = @{
        # one Resource Graph count per type (a few hundred rows at most), summed over the types that become CIs; a resource
        # created after the collection is not expected in it
        Count = { param($nc)
            & $recordTypesOf @(Search-SIResourceGraph -Query ("resources | extend created = todatetime(properties.timeCreated) | where isnull(created) or created <= datetime({0}) | summarize n = count() by t = tolower(type)" -f (& $isoOf $nc))) }
        ById  = { param([string[]]$Keys)
            $ids = @($Keys | Where-Object { $_ -like 'azure:*' } | ForEach-Object { $_.Substring(6) })
            if ($ids.Count -eq 0) { return @{ Rows = @(); Failed = @() } }
            $rows = @(Search-SIResourceGraph -Query ("resources | where tolower(id) in (dynamic({0})) | project id = tolower(id), name, type = tolower(type), location = tolower(location), created = todatetime(properties.timeCreated)" -f (& $argIn $ids)))
            @{ Rows = @(foreach ($r in $rows) { [pscustomobject]@{ Key = 'azure:' + [string]$r.id; Name = [string]$r.name; Created = $r.created; Values = @{ type = $r.type; location = $r.location } } }); Failed = @() } }
    }
    'mdc' = @{
        # the resources Resource Graph holds assessments for, counted per type (summed over the types that become CIs).
        # Resource Graph answering for fewer subscriptions than the API (the 2026-11 source-read gap) counts low -- it can
        # hide a loss there, never invent one. The collection records no count of this source (catalog ProducerCount ''), so
        # this count is the check's; when the gap covers EVERY subscription it says 0 while the collection read the records
        # from the assessments API (3.1.84) -- SampleWhenCountEmpty: the sample is then still read by id (below: Resource
        # Graph AND the assessments API per sampled resource, at most the sample size of reads), and the source is called
        # empty only when that read finds none of the sampled resources either (SI-DataHealthRun.ps1, -CountShort).
        SampleWhenCountEmpty = $true
        Count = { param($nc)
            & $recordTypesOf @(Search-SIResourceGraph -Query (@'
securityresources
| where type =~ 'microsoft.security/assessments'
| extend r = tolower(tostring(properties.resourceDetails.Id))
| where isnotempty(r)
| summarize by r
| extend s = split(extract(@'.*/providers/(.+)$', 1, r), '/')
| extend t = strcat(tostring(s[0]), '/', tostring(s[1]), iff(array_length(s) >= 5, strcat('/', tostring(s[3])), ''), iff(array_length(s) >= 7, strcat('/', tostring(s[5])), ''), iff(array_length(s) >= 9, strcat('/', tostring(s[7])), ''))
| summarize n = count() by t
'@)) }
        # Changed (#747): the newest status change of the resource's assessments -- a count that differs because an assessment
        # changed after the collection is drift, not a defect.
        # 2026-11-20: the SAME combined read as the collection, for the sampled resources only -- Resource Graph AND the ARM
        # assessments API (per resource), union per assessment (Merge-SIMdcAssessmentRows). The API failing for a resource
        # Resource Graph answers for = Resource Graph's rows (as the collection does); neither = that resource is not read.
        # A Resource Graph read that fails is NOT a read (throws: not checked).
        # 3.1.67: the API is asked for EVERY sampled resource, as 3.1.66 (the collection stores the merge of both sources,
        # the newer status winning -- Resource Graph alone could lag it), but $parallelCap at once ($mdcArmRead) instead of
        # one by one (2 min time-out, 4 tries a page each).
        ById  = { param([string[]]$Keys)
            $ids = @($Keys | Where-Object { $_ -like 'mdc:*' } | ForEach-Object { $_.Substring(4).ToLowerInvariant() })
            if ($ids.Count -eq 0) { return @{ Rows = @(); Failed = @() } }
            $g = @(foreach ($x in @(Search-SIResourceGraph -Query ((Get-SIMdcAssessmentRowsKql) -replace '\| where isnotempty\(ResourceId\)', ('| where ResourceId in (dynamic({0}))' -f (& $argIn $ids))))) { ConvertFrom-SIMdcGraphAssessment -Row $x })
            $gHas = @{}; foreach ($x in $g) { if ($x) { $gHas[[string]$x.ResourceId] = $true } }
            $api = New-Object System.Collections.Generic.List[object]; $failed = New-Object System.Collections.Generic.List[string]
            $notUsed = New-Object System.Collections.Generic.List[string]
            $answers = & $mdcArmRead $ids
            if ($null -ne $answers -and $answers -isnot [array]) { $answers = , $answers }
            for ($n = 0; $n -lt $ids.Count; $n++) {
                $rid = $ids[$n]
                $a = $null; if ($null -ne $answers -and $n -lt $answers.Count) { $a = $answers[$n] }
                if ($null -ne $a -and [string]$a.Status -eq 'ok') {
                    foreach ($it in @($a.Body)) { $row = ConvertFrom-SIMdcArmAssessment -Item $it; if ($row) { $api.Add($row) } }
                    continue
                }
                $why = 'no answer'; if ($null -ne $a -and [string]$a.Error) { $why = [string]$a.Error }
                # 3.1.85 (owner 2026-12-07: Defender for Cloud is optional per subscription): the API says it is NOT USED on the
                # resource's subscription (not allowed / not registered there) and Resource Graph holds nothing for it = the
                # resource is no longer in the source on purpose (NotUsed: taken off the stored side, never missing, never a
                # failed read). Any other failure is as before.
                if ($null -ne $a -and -not $gHas.ContainsKey($rid)) {
                    $isNu = $false
                    if ($a -is [System.Collections.IDictionary] -and $a.Contains('NotUsed')) { $isNu = [bool]$a['NotUsed'] }
                    if (-not $isNu) { try { $isNu = [bool](Test-SIMdcNotUsed -Message $why -Uri ('https://management.azure.com{0}/providers/Microsoft.Security/assessments' -f $rid)) } catch { $isNu = $false } }
                    if ($isNu) { $notUsed.Add('mdc:' + $rid); continue }
                }
                if ($gHas.ContainsKey($rid)) { & $log 'WARN' ('Defender for Cloud assessments API did not answer for a sampled resource ({0}) -- Resource Graph''s rows are its answer, as in the collection' -f $why) }
                else { $failed.Add('mdc:' + $rid) }   # neither source answered for it: not read, never "nothing there"
            }
            # 3.1.67: Merge-SIMdcAssessmentRows returns its rows as ONE array (`, $out`); @( ) around it made a list of one
            # list and every sampled resource became one row (3.1.66) -- assigned first, passed as it is
            $merged = Merge-SIMdcAssessmentRows -Graph @($g | Where-Object { $_ }) -Api $api.ToArray()
            $hr = ConvertTo-SIMdcHealthRows -Rows $merged
            $ans = @{ Rows = @(foreach ($r in $hr) { [pscustomobject]@{ Key = 'mdc:' + [string]$r.ResourceId; Name = ([string]$r.ResourceId -split '/')[-1]; Created = $null; Modified = $r.Changed; Values = @{ unhealthy = $r.Unhealthy } } }); Failed = $failed.ToArray() }
            if ($notUsed.Count -gt 0) { $ans['NotUsed'] = $notUsed.ToArray() }
            $ans }
    }
}
# (b): one read per sampled device -- its vulnerabilities as Defender reports them now ($null = the read failed: left out)
$defender = {
    param([string[]]$MdeIds)
    $out = @{}
    $tok = Get-SIGraphToken -Resource Defender
    foreach ($id in @($MdeIds)) {
        try {
            $r = Invoke-SIPagedRest -Url ('https://api.securitycenter.microsoft.com/api/machines/{0}/vulnerabilities' -f $id) -Token $tok -SourceLabel 'Defender machine vulnerabilities'
            # the CVE, the date the report's minimum age is judged by (the vulnerability's last update, else its publication),
            # its publication, and -- when the answer carries it -- when Defender first saw it on THIS device (2026-11-20: the
            # drift rule judges by that first sighting; else by the first sighting a newer collection stored; only then by
            # the publication -- Compare-SIDataHealthVulnerabilities)
            $out[$id] = $(if ($r.Complete) { , @($r.Rows | Where-Object { $_ -and [string]$_.id } | ForEach-Object {
                $fs = $null; foreach ($fn in 'firstSeenTimestamp', 'firstSeen', 'firstDetected') { $pp = $_.PSObject.Properties[$fn]; if ($pp -and $pp.Value) { $fs = $pp.Value; break } }
                [pscustomobject]@{ Cve = [string]$_.id; LastModified = $(if ($_.updatedOn) { $_.updatedOn } else { $_.publishedOn }); Published = $_.publishedOn; FirstSeen = $fs } }) } else { $null })
        } catch { $out[$id] = $null }
    }
    $out
}

# ---- (b) like with like: each report's OWN exclusions (excluded CVEs, the CVE minimum age, excluded configuration ids) through
#      Risk Analysis's one scope reader -- RA-ScopePreamble.ps1 Get-RAReportActiveScope + Test-RAInScopeFinding, never a copy.
#      Exclusions that cannot be read = every CVE is expected (said once; nothing is hidden from the check).
$inScope = $null
try {
    foreach ($dep in 'engine\_shared\SI-Yaml.ps1', 'engine\data-model\SI-DataModelTemplates.ps1', 'engine\_shared\SI-DisabledAssets.ps1') {
        $p = Join-Path $siRoot $dep; if (Test-Path -LiteralPath $p) { . $p }
    }
    if (-not (Get-Command -Name Get-SIItemValue -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\data-model\SI-Conditions.ps1') }
    . (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-ScopePreamble.ps1')
    if (-not (Get-Command -Name Write-Info -ErrorAction SilentlyContinue)) { function Write-Info ($msg) { } }
    if (-not (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue)) { function Write-Warn2 ($msg) { Write-Host "[WARN] $msg" -ForegroundColor Yellow } }
    . (Join-Path $siRoot 'engine\risk-analysis\_shared\RA-ExcludeLists.ps1')
    # the report exclusion files live beside the Risk Analysis catalog (a Pro install's database copy, SI_ProRaSettingsPath, wins)
    if ([string]::IsNullOrWhiteSpace([string]$global:SettingsPath) -or -not (Test-Path -LiteralPath (Join-Path ([string]$global:SettingsPath) 'RiskAnalysis_Queries_Locked.yaml'))) {
        $global:SI_DataHealthRaSettingsPath = Join-Path $siRoot 'risk-analysis-detection'
    }
    $scopeCache = @{}
    $inScope = {
        param([string]$Report, [string]$Cve, $LastModified)
        if (-not $scopeCache.ContainsKey($Report)) {
            $saved = $global:SettingsPath
            try {
                if ($global:SI_DataHealthRaSettingsPath) { $global:SettingsPath = $global:SI_DataHealthRaSettingsPath }
                $scopeCache[$Report] = Get-RAReportActiveScope -ReportName $Report
            } catch {
                & $log 'INFO' ('the exclusions of {0} could not be read ({1}) -- every vulnerability of it is expected' -f $Report, $_.Exception.Message)
                $scopeCache[$Report] = $null
            } finally { $global:SettingsPath = $saved }
        }
        $a = $scopeCache[$Report]
        if ($null -eq $a) { return $true }
        Test-RAInScopeFinding -Active $a -Cve $Cve -ConfigurationId $Cve -LastModified $LastModified
    }
} catch { & $log 'INFO' ('the reports'' exclusions could not be loaded ({0}) -- every vulnerability is expected' -f $_.Exception.Message); $inScope = $null }

# ---- the health record for Invardia (counts only; behind SI_Telemetry_SendHealth, ON by default -- framework §12.22) ----
# Every way the record does NOT go out is said in one line (Get-SIDataHealthSendSkipReason): the switch off, telemetry off,
# a dry run, or an install that is not identified -- with what it lacks (Get-SITelemetryContext's AnonymousReason).
$tctx = $null; $send = $null; $tskip = ''
$sendOn = [bool](Test-SIDataHealthSendEnabled)
if ($DryRun -or -not $sendOn) { $tskip = Get-SIDataHealthSendSkipReason -SendEnabled $sendOn -DryRun:$DryRun }
else {
    try {
        if (-not (Get-Command -Name Get-SITelemetryContext -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\SI-TelemetrySend.ps1') }
        # Started with `&` from a script that loaded the uplink client, this script would see its functions but not its
        # address and codes (file-level state of THAT script) -- load it here then. (The verification engine dot-sources
        # this script, so there the state is already in scope.)
        if (-not (Get-Variable -Name AitUplinkInvardiaEndpoint -Scope Script -ErrorAction SilentlyContinue)) { . (Join-Path $siRoot 'engine\_shared\AitUplink.ps1') }
        if ((Test-SITelemetryEnabled)) {
            $tctx = Get-SITelemetryContext
            $send = { param($Record) Send-SITelemetryUplink -Record $Record -Endpoint $tctx.Endpoint -AccessCode $tctx.AccessCode -TimeoutSec 5 }
        } else { $tskip = Get-SIDataHealthSendSkipReason -SendEnabled $true -TelemetryEnabled $false }
    } catch { $tctx = $null; $send = $null; $tskip = Get-SIDataHealthSendSkipReason -SendEnabled $true -ContextError $_.Exception.Message }
}

# ---- run health (SI_RunHealth_CL): START now, END once in the finally ----
$runContext = [pscustomobject]@{ RunId = [guid]::NewGuid().ToString(); Engine = 'data-health'; ShardIndex = 0; ShardCount = 1; StartedAt = [datetime]::UtcNow; CollectionTime = [datetime]::UtcNow }
$healthFile = Join-Path $siRoot 'engine\asset-profiling\shared\Send-SIRunHealthRow.ps1'
if (-not (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $healthFile)) { try { . $healthFile } catch { & $log 'WARN' ("run health is not recorded: {0}" -f $_.Exception.Message) } }
$sendHealth = {
    param([string]$phase, [string]$exit, [string]$err)
    if ($DryRun -or -not (Get-Command -Name Send-SIRunHealthRow -ErrorAction SilentlyContinue)) { return }
    try { Send-SIRunHealthRow -RunContext $runContext -Phase $phase -ExitReason $exit -ErrorMessage $err -NoTelemetry } catch { }
}
$rhEnd = @{ Exit = 'failed'; Message = '' }
& $sendHealth 'Start' '' ''
try {
    $res = Invoke-SIDataHealthCycle -Sources $sources -Defender $defender -Invoke $invoke -InScope $inScope -DryRun:$DryRun -Seed $Seed -TelemetryContext $tctx -SendTelemetry $send -TelemetrySkipReason $tskip -Judged $judged -SampleSize $SampleSize -Log $log
    $rhEnd = Get-SIDataHealthOutcome -Result $res
    & $log $(if ($res.Coverage) { 'WARN' } else { 'OK' }) ('data health done: {0}{1}{2}{3}' -f $res.State.State, $(if ($res.Coverage) { " -- $($res.Coverage)" } else { '' }), $(if ($res.Written) { " -- stored as cycle $($res.CycleId)" } elseif ($DryRun) { ' (DRY RUN -- nothing stored)' } else { '' }),
        $(if ($res.Telemetry -ne 'not-sent') { " -- health record to Invardia: $($res.Telemetry)" } else { '' }))
    $global:SI_DataHealthResult = $res
} catch {
    $rhEnd = @{ Exit = 'failed'; Message = [string]$_.Exception.Message }
    throw
} finally {
    & $sendHealth 'End' ([string]$rhEnd.Exit) ([string]$rhEnd.Message)
}
