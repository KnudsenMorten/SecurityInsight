#Requires -Version 7.2
<#
    SECURITYINSIGHT -- A REPAIR ON A SIGNED REQUEST (owner 2026-12-28; framework STANDING-REPAIRS-1 and SUPPORT-CHANGE-SIGNED-1):
    what may be asked, how the request is checked, which resources are the product's own, and the heartbeat's field Repairs.
    The acting half is engine\support-grant\SI-SupportRepairAction.ps1; the size of the database is changed by the updater
    (setup\_shared\SI-SupportRepairApply.ps1), whose identity keeps the database at the product's size anyway.

    FOUR KINDS, each target with EXACTLY its own fields:
        { kind: runs,     op: start | stop | restart, name }   the pipeline (caj-si-flow), one of its steps, or the heartbeat
        { kind: update,   name }                               the updater, started again as its own hour starts it
        { kind: mark,     name }                               a mark the product set itself (a row of cfg.PipelineLock)
        { kind: database, name, from, to }                     the install's own database, one size up or down (S2, S3, S4, S6)
    NEVER here: deleting, a right, a setting, a person, customer data, another release.

    THE CHECKS (Test-SISupportRepairRequest), stopping at the first failure: signature and key -> the closed envelope, which
    must hold 'decision' (a GUID; only a repair has it) -> this install -> its time window (the queue's own receipt time) -> the
    body's hash and shape -> action and target = the body -> an OPEN support session of level setup with the same ticket ->
    the customer's recorded level is setup.

    OWN = in the install's own resource group, one of the names below, and the product's own tag (si-build, which every job the
    product builds carries, or product = si / securityinsight). Read live right before anything is done.
    PURE except the -Arm / -Verify seams. PowerShell 7.2+; strict-mode safe; REST only.
#>

if (-not (Get-Command -Name Test-SISupportAccessAddRequest -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-SupportAccessAdd.ps1')) }
if (-not (Get-Command -Name Get-SIEngineJobScope -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-EngineJobScope.ps1')) }

$script:SISupportRepair = [ordered]@{
    Action        = 'repair'
    Kinds         = @('runs', 'update', 'mark', 'database')
    Ops           = @('start', 'stop', 'restart')
    Fields        = @{ runs = @('kind', 'op', 'name'); update = @('kind', 'name'); mark = @('kind', 'name'); database = @('kind', 'name', 'from', 'to') }
    NameRx        = '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'
    SizeRx        = '^S\d{1,2}$'
    # the published sizes, one step at a time
    Sizes         = @('S2', 'S3', 'S4', 'S6')
    # the customer's own size: any value of this tag pins it (setup\_shared\SI-SizingRule.ps1 PinTag; a test keeps the two equal)
    PinTag        = 'invardia-sql-tier-pin'
    FlowJob       = 'caj-si-flow'
    HeartbeatJob  = 'caj-si-heartbeat'
    UpdaterJob    = 'caj-si-updater'
    GrantJob      = 'caj-si-support-grant'
    # the pipeline's steps that may be asked for. The steps that send something OUT of the install (a ticket system, a mail) are not
    # here: they run as part of a run only
    Steps         = @('ptc', 'identity', 'azure', 'endpoint', 'publicip', 'asset-correlation', 'risk-analysis', 'risk-analysis-detailed', 'asset-datasync', 'verification')
    # the marks the product writes itself (cfg.PipelineLock; SI-ExecutionLiveness.ps1). A hold is never one
    Marks         = @('install', 'updater', 'updater-run', 'housekeeping', 'wakeup')
    ItemsMax      = 100
    JobsApi       = '2025-07-01'
    SqlApi        = '2021-11-01'
    PermissionApi = '2022-04-01'
    SizeRight     = 'Microsoft.Sql/servers/databases/write'
    # the size of the database: the checked request is handed to the updater in ONE row of cfg.InstallState per request
    HandoverPrefix = 'SupportRepair:'
    # what the updater last read of the database (a row only the updater writes); older than RecordHours it does not count. The updater
    # runs twice a day, so one run that was missed does not hide a database that can be repaired
    DatabaseRecord = 'SupportRepairDatabase'
    RecordHours    = 26
    # jobs that neither write what a run writes nor change the installation: they never stand in the way (the image check is not one:
    # it can move the jobs to a new image)
    QuietJobs     = @('caj-si-heartbeat', 'caj-si-support-grant', 'caj-si-support-query', 'caj-si-supportread', 'caj-si-supportsql', 'caj-si-updater-wake', 'caj-si-job-requests', 'caj-si-watch')
    # what Invardia reads as the answer
    Done          = @('done', 'started')
    NotDone       = @('notOwn', 'busy', 'pinned', 'size', 'failed')
}

function Get-SISupportRepairContract { $script:SISupportRepair }

# =====================================================================================================================
#  THE REQUEST
# =====================================================================================================================
function ConvertFrom-SISupportRepairMessage {
    <# PURE. A queue message's text whose envelope names action 'repair' (read unverified, for routing only) -> @{ Ok; Code; Why;
       RequestB64; Signed; RequestId }; $null for every other message. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    ConvertFrom-SISupportAccessAddMessage -Text $Text -Action $script:SISupportRepair.Action
}

function Test-SISupportRepairTarget {
    <# PURE. Why -Target (a dictionary) is not a repair's target, '' when it is one: exactly the fields of its kind, every value text. #>
    param($Target)
    $c = $script:SISupportRepair
    if ($Target -isnot [System.Collections.IDictionary]) { return 'the target is not an object' }
    $keys = @($Target.Keys | ForEach-Object { [string]$_ })
    if ($keys -cnotcontains 'kind' -or $Target['kind'] -isnot [string] -or $c.Kinds -cnotcontains $Target['kind']) { return ('the kind is not one of {0}' -f ($c.Kinds -join ', ')) }
    $want = @($c.Fields[[string]$Target['kind']])
    foreach ($k in $keys) { if ($want -cnotcontains $k) { return ('a {0} repair has a field it does not know' -f $Target['kind']) } }
    foreach ($f in $want) { if ($keys -cnotcontains $f -or $Target[$f] -isnot [string]) { return ("a {0} repair needs '{1}'" -f $Target['kind'], $f) } }
    if ($Target['name'] -cnotmatch $c.NameRx) { return 'the name is not a resource name' }
    if ($Target['kind'] -ceq 'runs' -and $c.Ops -cnotcontains $Target['op']) { return ('op is not one of {0}' -f ($c.Ops -join ', ')) }
    if ($Target['kind'] -ceq 'database') {
        foreach ($f in 'from', 'to') { if ($Target[$f] -cnotmatch $c.SizeRx) { return ("'{0}' is not a database size" -f $f) } }
        if ($Target['from'] -ceq $Target['to']) { return 'from and to are the same size' }
    }
    ''
}

function Get-SISupportRepairWords {
    <# PURE. The repair in a few plain words. #>
    param($Target)
    if ($Target -isnot [System.Collections.IDictionary]) { return 'a repair' }
    switch ([string]$Target['kind']) {
        'runs'     { '{0} {1}' -f $Target['op'], $Target['name'] }
        'update'   { 'start {0} again' -f $Target['name'] }
        'mark'     { "clear the mark '{0}'" -f $Target['name'] }
        'database' { 'database {0} from {1} to {2}' -f $Target['name'], $Target['from'], $Target['to'] }
        default    { 'a repair' }
    }
}

function Test-SISupportRepairRequest {
    <#
        PURE but for -Verify (the signature step; default: Invardia's own over the pinned support-change keys). The checks of the
        header in that order; nothing is done on any refusal. Returns @{ Ok; Code; Why; Trusted; RequestId; Nonce; Envelope;
        Target (the body's own values); KeyId; IssuedUtc; ExpiresUtc }.
    #>
    param([Parameter(Mandatory)]$Message, [System.Collections.IDictionary]$Install = @{}, [Parameter(Mandatory)][datetime]$ReceivedUtc,
          [Parameter(Mandatory)][datetime]$NowUtc, [AllowNull()][AllowEmptyString()][string]$Consent, [AllowNull()][AllowEmptyString()][string]$RecordedLevel,
          [AllowEmptyCollection()][object[]]$Sessions = @(), [scriptblock]$Verify)
    $c = Get-SISupportAccessAddContract
    $fields = @($c.EnvelopeFields) + 'decision'
    $r = [ordered]@{ Ok = $false; Code = ''; Why = ''; Trusted = $false; RequestId = [string]$Message.RequestId; Nonce = ''; KeyId = ''; Envelope = $null; Target = $null; IssuedUtc = $null; ExpiresUtc = $null }
    $no = { param($code, $why) $r.Code = $code; $r.Why = $why; [pscustomobject]$r }
    if (-not $Message.Ok) { return (& $no 'schema' ([string]$Message.Why)) }
    if (-not $Verify) { $Verify = { param($Signed) Test-SupportChangeSignature -Request $Signed } }

    # ---- signature + keyId
    $sig = $null
    try { $sig = & $Verify $Message.Signed } catch { return (& $no 'signature' ('the signature could not be checked: ' + (($_.Exception.Message -split "`n")[0]))) }
    if (-not $sig -or -not $sig.Ok) { return (& $no $(if ($sig -and $sig.Refused -eq 'keyId') { 'keyId' } else { 'signature' }) $(if ($sig) { [string]$sig.Reason } else { 'the signature step answered nothing' })) }
    $r.Trusted = $true; $r.KeyId = [string]$sig.KeyId

    # ---- schema: the closed envelope of a support change, plus the owner's decision
    $e = $null
    try { $e = ConvertFrom-SupportQueryJsonBytes -Bytes $sig.EnvelopeBytes } catch { return (& $no 'schema' 'the envelope is not JSON (or repeats a key)') }
    if ($e -isnot [System.Collections.IDictionary]) { return (& $no 'schema' 'the envelope is not a JSON object') }
    if ([string]$(if ($e.ContainsKey('schema')) { $e['schema'] }) -cne $c.Schema) { return (& $no 'schema' ("schema is not '{0}'" -f $c.Schema)) }
    if (-not $e.ContainsKey('decision')) { return (& $no 'schema' 'the request names no decision -- a repair without one is refused') }
    foreach ($f in $fields) { if (-not $e.ContainsKey($f)) { return (& $no 'schema' ("the envelope has no '{0}'" -f $f)) } }
    foreach ($k in @($e.Keys)) { if ($fields -cnotcontains [string]$k) { return (& $no 'schema' 'the envelope has a field outside the closed field set') } }
    foreach ($f in $fields) { if ($f -ne 'target' -and $e[$f] -isnot [string]) { return (& $no 'schema' ("'{0}' is not text" -f $f)) } }
    if ($e['target'] -isnot [System.Collections.IDictionary]) { return (& $no 'schema' "'target' is not an object") }
    $g = [guid]::Empty
    if (-not [guid]::TryParseExact($e['requestId'], 'D', [ref]$g)) { return (& $no 'schema' 'requestId is not a uuid') }
    $r.RequestId = $g.ToString('D')
    $d = [guid]::Empty
    if (-not [guid]::TryParseExact($e['decision'], 'D', [ref]$d) -or $d -eq [guid]::Empty) { return (& $no 'schema' 'decision is not a uuid') }
    if ($e['nonce'] -cnotmatch '^[0-9a-f]{32}$') { return (& $no 'schema' 'nonce is not 32 lower-case hex') }
    $r.Nonce = $e['nonce']
    if ($e['bodySha256'] -cnotmatch '^[0-9a-f]{64}$') { return (& $no 'schema' 'bodySha256 is not 64 lower-case hex') }
    if ($e['ticket'] -cnotmatch $c.TicketRx) { return (& $no 'schema' "ticket is not 'SUP-...'") }
    if ($e['reason'].Length -lt 1 -or $e['reason'].Length -gt $c.ReasonMax -or $e['reason'] -match '\p{Cc}') { return (& $no 'schema' ('reason must be 1..{0} characters of plain text' -f $c.ReasonMax)) }
    if ($e['requestedBy'].Trim().Length -lt 1 -or $e['requestedBy'].Length -gt $c.RequestedByMax -or $e['requestedBy'] -match '\p{Cc}') { return (& $no 'schema' 'requestedBy must name who asked') }
    $iss = ConvertFrom-SISupportAccessAddUtc $e['issuedAt']; $exp = ConvertFrom-SISupportAccessAddUtc $e['expiresAt']
    if ($null -eq $iss -or $null -eq $exp) { return (& $no 'schema' 'issuedAt / expiresAt is not an ISO UTC time') }
    $r.IssuedUtc = $iss; $r.ExpiresUtc = $exp; $r.Envelope = $e

    # ---- install
    $ie = [string](Get-SISupportAccessAddValue $Install 'EnvironmentId'); $ii = [string](Get-SISupportAccessAddValue $Install 'InstallId')
    if (-not $ie.Trim() -or -not $ii.Trim()) { return (& $no 'install' 'this install''s own environment / install id is not recorded -- nothing can be bound to it') }
    if ($e['product'] -cne $c.Product) { return (& $no 'install' 'the request is for another product') }
    if (-not [string]::Equals($e['environmentId'], $ie.Trim(), [StringComparison]::OrdinalIgnoreCase)) { return (& $no 'install' 'the request is for another Invardia environment') }
    if (-not [string]::Equals($e['installId'], $ii.Trim(), [StringComparison]::OrdinalIgnoreCase)) { return (& $no 'install' 'the request is for another install') }

    # ---- expiry: the receipt time is the queue's, and it is acted on now or never (nothing is kept for later)
    $now = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), 'Utc'); $rcv = [datetime]::SpecifyKind($ReceivedUtc.ToUniversalTime(), 'Utc')
    $skew = [TimeSpan]::FromMinutes($c.SkewMinutes)
    if ($iss -gt $now.Add($skew)) { return (& $no 'expired' 'issuedAt is in the future') }
    if ($exp -le $iss -or $exp -gt $iss.AddMinutes($c.MaxValidMinutes)) { return (& $no 'expired' ('expiresAt must be at most {0} minutes after issuedAt' -f $c.MaxValidMinutes)) }
    if ($rcv -lt $iss.Subtract($skew) -or $rcv -gt $exp) { return (& $no 'expired' 'the request reached the install outside its time window') }
    if ($now -gt $exp.Add($skew)) { return (& $no 'expired' 'the request''s time has ended -- ask again') }

    # ---- body: its hash, then its shape; the signed target is the same values
    $bb = ConvertFrom-SupportQueryBase64 ([string]$Message.RequestB64)
    if (-not $bb) { return (& $no 'body' 'requestB64 is not base64') }
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$bb)).ToLowerInvariant() -cne $e['bodySha256']) { return (& $no 'body' 'the body is not the one Invardia signed (bodySha256)') }
    $b = $null
    try { $b = ConvertFrom-SupportQueryJsonBytes -Bytes $bb } catch { return (& $no 'body' 'the body is not JSON (or repeats a key)') }
    $bad = Test-SISupportRepairTarget $b
    if ($bad) { return (& $no 'body' $bad) }
    if ($e['action'] -cne $script:SISupportRepair.Action) { return (& $no 'target' 'the action is not a repair') }
    $t = $e['target']; $bad = Test-SISupportRepairTarget $t
    if ($bad) { return (& $no 'target' $bad) }
    if ($t.Count -ne $b.Count) { return (& $no 'target' 'the signed target is not what the body asks') }
    foreach ($k in @($b.Keys)) { if ([string]$t[$k] -cne [string]$b[$k]) { return (& $no 'target' 'the signed target is not what the body asks') } }
    $r.Target = $b

    # ---- an open session of level setup with the same ticket
    $open = @(@($Sessions) | ForEach-Object { $_ } | Where-Object { $_ -and -not $_.Closed -and $_.UntilUtc -gt $now })
    if (-not $open.Count) { return (& $no 'session' 'no support session is open at this install -- a repair is made only inside an open session') }
    $open = @($open | Where-Object { [string]::Equals([string]$_.Ticket, $e['ticket'], [StringComparison]::OrdinalIgnoreCase) })
    if (-not $open.Count) { return (& $no 'ticket' 'the open support session is for another ticket') }

    # ---- the customer's level
    $cs = "$Consent".Trim().ToLowerInvariant(); $rl = "$RecordedLevel".Trim().ToLowerInvariant()
    if ($cs -cne $c.ConsentNeeded -or $rl -cne $c.ConsentNeeded) { return (& $no 'consent' "the customer's support level is not 'setup' -- support may not change anything here") }
    # (after the consent: where the customer agreed to look only, another session doesn't help and the reason is his agreement)
    if (-not @($open | Where-Object { [string](Get-SISupportAccessAddValue $_ 'Level') -ceq $c.ConsentNeeded }).Count) { return (& $no 'session' "the open support session is not one of level 'setup'") }
    $r.Ok = $true
    [pscustomobject]$r
}

# =====================================================================================================================
#  WHAT IS THE PRODUCT'S OWN
# =====================================================================================================================
function Test-SISupportRepairOwnTag {
    <# PURE. Does the resource (ARM shape) carry the product's own tag? A product tag that names another product is never ours. #>
    param($Resource)
    $t = Get-SIEngineJobField $Resource 'tags'
    if ($null -eq $t) { return $false }
    $tags = @{}
    if ($t -is [System.Collections.IDictionary]) { foreach ($k in @($t.Keys)) { $tags["$k".ToLowerInvariant()] = "$($t[$k])".Trim() } }
    else { foreach ($p in @($t.PSObject.Properties)) { $tags[$p.Name.ToLowerInvariant()] = "$($p.Value)".Trim() } }
    $product = "$($tags['product'])".ToLowerInvariant()
    if ($product) { return ($product -in 'si', 'securityinsight') }
    [bool]"$($tags['si-build'])"
}

function Test-SISupportRepairInGroup {
    <# PURE. Is the resource's id in exactly this subscription and resource group? #>
    param($Resource, [string]$SubscriptionId, [string]$ResourceGroup)
    if (-not $SubscriptionId -or -not $ResourceGroup) { return $false }
    "$(Get-SIEngineJobField $Resource 'id')".StartsWith(('/subscriptions/{0}/resourceGroups/{1}/providers/' -f $SubscriptionId, $ResourceGroup), [StringComparison]::OrdinalIgnoreCase)
}

function Get-SISupportRepairOwnJobs {
    <#
        PURE. The jobs a repair may act on, from the install's live job list (-Jobs, ARM shape). -OwnJob: the job that asks (it runs as
        the engine). @{ Runs (names); Update (the updater's name or ''); Why }. runs: the pipeline, its steps and the heartbeat, each
        running as the engine only. The support grant job itself must be there: without it no repair is ever read.
    #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [Parameter(Mandatory)][string]$OwnJob, [string]$SubscriptionId, [string]$ResourceGroup)
    $c = $script:SISupportRepair
    $mine = @(@($Jobs) | Where-Object { $_ -and (Test-SISupportRepairInGroup -Resource $_ -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) -and (Test-SISupportRepairOwnTag $_) })
    $names = @($mine | ForEach-Object { "$(Get-SIEngineJobField $_ 'name')" })
    $scope = Get-SIEngineJobScope -Jobs $Jobs -OwnJob $OwnJob
    $out = [ordered]@{ Runs = @(); Update = ''; Why = '' }
    if (-not $scope.Ok) { $out.Why = $scope.Why; return [pscustomobject]$out }
    if (@($scope.Own) -cnotcontains $c.GrantJob) { $out.Why = ('{0} is not a job of this install' -f $c.GrantJob); return [pscustomobject]$out }
    $may = @($c.FlowJob, $c.HeartbeatJob) + @($c.Steps | ForEach-Object { 'caj-si-' + $_ })
    # a step is asked for through the pipeline, so without the pipeline's own job there is no step
    $out.Runs = @($may | Where-Object { $names -ccontains $_ -and @($scope.Own) -ccontains $_ -and ($_ -ceq $c.HeartbeatJob -or $names -ccontains $c.FlowJob) })
    if ($names -ccontains $c.UpdaterJob) { $out.Update = $c.UpdaterJob }
    [pscustomobject]$out
}

function Test-SISupportRepairSizeRight {
    <# PURE. Does an ARM permissions answer (value[] of actions / notActions) let this identity change a database's size? Each entry
       is judged by itself, as Azure does; nothing readable = no. #>
    param([AllowEmptyCollection()][object[]]$Permissions = @())
    $hit = { param($list) foreach ($p in @($list)) { if ("$p" -and $script:SISupportRepair.SizeRight -match ('^(?i)' + ([regex]::Escape("$p") -replace '\\\*', '.*') + '$')) { return $true } }; $false }
    foreach ($e in @($Permissions)) {
        if ($null -eq $e) { continue }
        if ((& $hit (Get-SIEngineJobField $e 'actions')) -and -not (& $hit (Get-SIEngineJobField $e 'notActions'))) { return $true }
    }
    $false
}

function Test-SISupportRepairEnded {
    <# PURE. Does Azure say this execution has ENDED? Anything it does not say plainly is "still working". #>
    param($Execution)
    $p = Get-SIEngineJobField $Execution 'properties'; if ($null -eq $p) { $p = $Execution }
    if ("$(Get-SIEngineJobField $p 'endTime')".Trim()) { return $true }
    "$(Get-SIEngineJobField $p 'status')" -in 'Succeeded', 'Failed', 'Stopped'
}

function Get-SISupportRepairWorking {
    <#
        Which job of the install still works, asked of Azure itself ('' = none): a job whose runner stopped, or that shows no sign of life
        any more, may still write. Every caj-si-* job of the resource group but the QuietJobs; -Except: the execution that asks. What
        cannot be read counts as working. -Arm as in Read-SISupportRepairDatabase ('LIST'). Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Except = '')
    $c = $script:SISupportRepair
    if (-not $SubscriptionId -or -not $ResourceGroup) { return 'where the install''s own jobs are is not known' }
    $base = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup
    try {
        $jobs = @(& $Arm 'LIST' $base $c.JobsApi $null | ForEach-Object { $_ } | ForEach-Object { "$(Get-SIEngineJobField $_ 'name')" } | Where-Object { $_ -like 'caj-si-*' })
        if (-not $jobs.Count) { return 'the install''s own jobs could not be read' }
        foreach ($n in $jobs) {
            if (@($c.QuietJobs) -contains $n) { continue }
            foreach ($e in @(& $Arm 'LIST' ('{0}/{1}/executions' -f $base, $n) $c.JobsApi $null | ForEach-Object { $_ })) {
                if ($null -eq $e -or (Test-SISupportRepairEnded $e)) { continue }
                $x = "$(Get-SIEngineJobField $e 'name')"
                if ($Except -and $x -ceq $Except) { continue }
                return ('{0} still runs' -f $(if ($x) { $x } else { $n }))
            }
        }
        ''
    } catch { 'whether a job of the install still runs could not be read ({0})' -f ("$($_.Exception.Message)" -split "`n")[0] }
}

function Read-SISupportRepairDatabase {
    <#
        The install's OWN database, read live: @{ Own; Name; Id; Size; Changing; Pinned; MayChange; Why }. -Server / -Database: what the
        install itself is connected to; the name asked for must be exactly it (a caller compares). Changing: Azure is still at a change of
        its size. -Arm { param($Method, $Path, $ApiVersion, $Body) }. Throws only when Azure does not answer the database itself.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [string]$SubscriptionId, [string]$ResourceGroup, [string]$Server, [string]$Database)
    $c = $script:SISupportRepair
    $o = [ordered]@{ Own = $false; Name = [string]$Database; Id = ''; Size = ''; Changing = $false; Pinned = $false; MayChange = $false; Why = '' }
    $srv = ("$Server".Trim() -split '\.')[0]
    if (-not $srv -or "$Database" -cnotmatch $c.NameRx -or -not $SubscriptionId -or -not $ResourceGroup) { $o.Why = 'the install''s own database is not known'; return [pscustomobject]$o }
    $o.Id = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}/databases/{3}' -f $SubscriptionId, $ResourceGroup, $srv, $Database
    $d = & $Arm 'GET' $o.Id $c.SqlApi $null
    if ($null -eq $d) { $o.Why = 'the database is not in the install''s own resource group'; return [pscustomobject]$o }
    if (-not (Test-SISupportRepairInGroup -Resource $d -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup)) { $o.Why = 'the database is not in the install''s own resource group'; return [pscustomobject]$o }
    if (-not (Test-SISupportRepairOwnTag $d)) { $o.Why = 'the database does not carry the product''s own tag'; return [pscustomobject]$o }
    $o.Own = $true
    $dp = Get-SIEngineJobField $d 'properties'
    $o.Size = "$(Get-SIEngineJobField $dp 'currentServiceObjectiveName')".Trim(); $asked = "$(Get-SIEngineJobField $dp 'requestedServiceObjectiveName')".Trim()
    # (no size now, or another one asked for: a change is under way)
    $o.Changing = (-not $o.Size) -or ($asked -and $asked -cne $o.Size) -or "$(Get-SIEngineJobField $dp 'status')" -ceq 'Scaling'
    $tags = Get-SIEngineJobField $d 'tags'
    $pin = ''
    if ($tags -is [System.Collections.IDictionary]) { foreach ($k in @($tags.Keys)) { if ("$k" -ieq $c.PinTag) { $pin = "$($tags[$k])" } } }
    elseif ($tags) { foreach ($p in @($tags.PSObject.Properties)) { if ($p.Name -ieq $c.PinTag) { $pin = "$($p.Value)" } } }
    $o.Pinned = [bool]$pin.Trim()
    try { $a = & $Arm 'GET' ($o.Id + '/providers/Microsoft.Authorization/permissions') $c.PermissionApi $null; $o.MayChange = Test-SISupportRepairSizeRight -Permissions @(Get-SIEngineJobField $a 'value') }
    catch { $o.MayChange = $false }
    [pscustomobject]$o
}

# =====================================================================================================================
#  THE SIZE OF THE DATABASE: handed to the updater, and what the updater last read of it
# =====================================================================================================================
function Test-SISupportRepairStep {
    <# PURE. Is -From -> -To exactly one of the published sizes up or down? #>
    param([AllowEmptyString()][string]$From, [AllowEmptyString()][string]$To)
    $s = [string[]]$script:SISupportRepair.Sizes; $a = [Array]::IndexOf($s, $From); $b = [Array]::IndexOf($s, $To)
    $a -ge 0 -and $b -ge 0 -and [Math]::Abs($a - $b) -eq 1
}

function Get-SISupportRepairWithdrawSql {
    <# PURE. The hand-over row emptied (the updater then only clears it away): the updater could not be asked, so nothing may follow. One
       value: the rows changed (0 = the updater has taken it already, or it was not there). #>
    "SET NOCOUNT ON; UPDATE cfg.InstallState SET Value = N'{}', UpdatedAt = SYSUTCDATETIME() WHERE Name = @Name AND Name LIKE N'$($script:SISupportRepair.HandoverPrefix)%'; SELECT @@ROWCOUNT AS Withdrawn;"
}

function ConvertTo-SISupportRepairDatabaseRecord {
    <# PURE. What the updater read of the install's own database, as the value of its row: name, size, whether a repair may change it. #>
    param([Parameter(Mandatory)]$Database, [Parameter(Mandatory)][datetime]$NowUtc)
    $can = [bool]($Database.Own -and -not $Database.Pinned -and $Database.MayChange)
    ConvertTo-Json -Compress -InputObject ([ordered]@{ v = 1; checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        name = [string]$Database.Name; size = [string]$Database.Size; may = $can; pinned = [bool]$Database.Pinned })
}

function Get-SISupportRepairOwnDatabase {
    <# The database this connection is in, asked of the database itself: @{ Server; Name }, both empty when it could not be read. #>
    param([scriptblock]$Invoke)
    $a = @('', ''); try { $v = "$(& $Invoke "SELECT CONVERT(nvarchar(300), CONCAT(@@SERVERNAME, N'|', DB_NAME()));" @{} 'scalar')" -split '\|', 2; if ($v.Count -eq 2) { $a = $v } } catch { }
    [pscustomobject]@{ Server = [string]$a[0]; Name = [string]$a[1] }
}

function ConvertFrom-SISupportRepairDatabaseRecord {
    <# PURE. That row's value -> @{ Name; Size } while it is fresh and says that the size can be changed, else $null: an old one, one
       from the future and one that cannot be read do not count. #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [Parameter(Mandatory)][datetime]$NowUtc)
    $o = $null; try { $o = ConvertFrom-SupportQueryJsonBytes -Bytes ([Text.Encoding]::UTF8.GetBytes("$Value")) } catch { return $null }
    if ($o -isnot [System.Collections.IDictionary] -or $o['may'] -isnot [bool] -or -not $o['may']) { return $null }
    $at = ConvertFrom-SISupportAccessAddUtc $o['checkedUtc']; $now = $NowUtc.ToUniversalTime()
    if ($null -eq $at -or $at -gt $now.AddMinutes(5) -or $at -lt $now.AddHours(-[int]$script:SISupportRepair.RecordHours)) { return $null }
    if (@($script:SISupportRepair.Sizes) -cnotcontains "$($o['size'])" -or "$($o['name'])" -cnotmatch $script:SISupportRepair.NameRx) { return $null }
    [pscustomobject]@{ Name = [string]$o['name']; Size = [string]$o['size'] }
}

# =====================================================================================================================
#  THE HEARTBEAT'S FIELD Repairs { checkedUtc; items [ { kind; name; size? } ] }
# =====================================================================================================================
function ConvertTo-SISupportRepairsWire {
    <# PURE. Exactly Invardia's closed shape: unique on kind + name, at most 100, a size on a database only. #>
    param([Parameter(Mandatory)][datetime]$NowUtc, [AllowEmptyCollection()][object[]]$Items = @())
    $c = $script:SISupportRepair
    $seen = @{}; $list = New-Object System.Collections.Generic.List[object]
    foreach ($i in @($Items | Where-Object { $_ })) {
        $kind = "$($i.kind)"; $name = "$($i.name)"; $size = "$($i.size)"
        if ($c.Kinds -cnotcontains $kind -or $name -cnotmatch $c.NameRx -or $seen.ContainsKey("$kind|$name")) { continue }
        if ($kind -ceq 'database' -and $c.Sizes -cnotcontains $size) { continue }
        if ($list.Count -ge $c.ItemsMax) { break }
        $seen["$kind|$name"] = $true
        $e = [ordered]@{ kind = $kind; name = $name }; if ($kind -ceq 'database') { $e.size = $size }
        $list.Add([pscustomobject]$e)
    }
    [pscustomobject][ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); items = [object[]]$list.ToArray() }
}

function Get-SISupportRepairsField {
    <#
        What this install can REALLY repair now, read live by name and tag -- $null = nothing can be said (the field is left out).
        runs and update from the job list (update only while the updater's own queue is ready: the engine starts it no other way), marks
        while the lock table answers, the database only while the updater's own record says that it can change it (read within
        RecordHours) and its queue is ready; what this job itself can read of the database now (not pinned, its size) wins over the
        record. -Arm as in Read-SISupportRepairDatabase ('LIST' answers every item of a list);
        -UpdaterQueue { } -> $true when the updater's queue is ready; -Invoke the Pro database (mode 'reader').
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][scriptblock]$UpdaterQueue, [string]$SubscriptionId, [string]$ResourceGroup,
          [string]$Server, [string]$Database, [Parameter(Mandatory)][datetime]$NowUtc, [string]$OwnJob = 'caj-si-heartbeat')
    $c = $script:SISupportRepair
    if (-not $SubscriptionId -or -not $ResourceGroup) { return $null }
    $jobs = @(& $Arm 'LIST' ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs' -f $SubscriptionId, $ResourceGroup) $c.JobsApi $null | ForEach-Object { $_ })
    $own = Get-SISupportRepairOwnJobs -Jobs $jobs -OwnJob $OwnJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    if ($own.Why) { return $null }
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($n in @($own.Runs)) { $items.Add([pscustomobject]@{ kind = 'runs'; name = $n; size = '' }) }
    $q = $false
    if ($own.Update) { try { $q = [bool](& $UpdaterQueue) } catch { $q = $false }; if ($q) { $items.Add([pscustomobject]@{ kind = 'update'; name = $own.Update; size = '' }) } }
    $tab = $false
    try { $v = @(& $Invoke "SELECT CASE WHEN OBJECT_ID(N'cfg.PipelineLock') IS NULL THEN 0 ELSE ISNULL(HAS_PERMS_BY_NAME(N'cfg.PipelineLock', N'OBJECT', N'UPDATE'), 0) END AS Ready;" @{} 'scalar' | ForEach-Object { $_ })[0]; $tab = ("$v" -eq '1') } catch { $tab = $false }
    if ($tab) { foreach ($m in $c.Marks) { $items.Add([pscustomobject]@{ kind = 'mark'; name = $m; size = '' }) } }
    try {
        $rec = $null
        if ($q) { $v = @(& $Invoke "SELECT Value FROM cfg.InstallState WHERE Name = N'$($c.DatabaseRecord)';" @{} 'scalar' | ForEach-Object { $_ })[0]; $rec = ConvertFrom-SISupportRepairDatabaseRecord -Value ([string]$v) -NowUtc $NowUtc }
        if ($rec -and $rec.Name -ceq "$Database") {
            $size = $rec.Size; $show = $true
            # (the engine may not be able to read the database in Azure: the updater's record stands then)
            try { $d = Read-SISupportRepairDatabase -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $Server -Database $Database; $show = $d.Own -and -not $d.Pinned -and -not $d.Changing; $size = $d.Size } catch { }
            if ($show) { $items.Add([pscustomobject]@{ kind = 'database'; name = $rec.Name; size = $size }) }
        }
    } catch { }
    ConvertTo-SISupportRepairsWire -NowUtc $NowUtc -Items $items.ToArray()
}
