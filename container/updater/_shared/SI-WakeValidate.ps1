#Requires -Version 7.2
<#
    SecurityInsight -- THE WAKE MESSAGE CHECK of caj-si-updater-wake (owner decision d9d532f5 "A) Queue start - the existing
    wake pattern"; framework RIGHTS-1 7b, SECURE-WEB-1 wake pattern; Invardia's conditions 2026-12-11). KEPT SMALL AND
    SEPARATE ON PURPOSE: the security review reads this file, and nothing else decides what a message may do.

    The receiver (container\updater\_shared\SI-UpdaterWake.ps1) runs as the UPDATER identity. A message on one of its queues
    is a REQUEST from the engine identity (which holds only "Storage Queue Data Message Sender" on these queues), never an
    instruction: it may only ask that ONE fixed job -- the queue's own -- is STARTED with its stored template. Nothing in a
    message ever becomes an image, a command, an argument, a variable name or a free value: "values" may only PICK one of the
    FIXED choices listed below for that job, or (part B, framework RIGHTS-1 7b "bounded fields") be a BOUNDED value: a whole
    number in a fixed range, or a name that matches a fixed, anchored pattern (letters, digits, '_', '.', '-' only -- never a
    space, a quote, a ';' or a path). Anything else is refused (said, one line per message, by the receiver).

    THE ALLOW-LIST (the one data table; the release notes' reviewer section prints it as it is here):
      queue                  job (target)    action   values (name: the ONLY choices / the bound)
      si-wake-updater        updater         start    SI_UPDATER_MODE: '' (a plain run, the template as stored), update-now,
                                                      pending-update, image-only, apply-settings
      si-wake-image-check    image-check     start    (none)
      si-wake-dbinit         dbinit          start    (none)
      si-wake-index-build    index-build     start    SI_INDEXBUILD_FORCE / _PARTITIONS / _PARTITIONSWITCH / _CAP / _CLEAR: '', 0, 1
      (part B)                                        SI_INDEXBUILD_MINUTES: a whole number 0..1440; SI_INDEXBUILD_KEEP: 2..999
                                                      SI_INDEXBUILD_TABLE: '' or <schema>.<table> (^[A-Za-z0-9_]{1,128}\.[A-Za-z0-9_]{1,128}$)
                                                      SI_INDEXBUILD_INDEX: '' or an index name (^[A-Za-z0-9_]{1,128}$)
                                                      SI_INDEXBUILD_CLEARTABLES: '', sidata.*
                                                      SI_INDEXBUILD_CLEARFOR: '', the data sync, this data sync, the data sync's idle work
                                                      (the job itself builds only what its own cfg.IndexBuild row holds)
      si-wake-asset-tagging  asset-tagging   start    (none)
      (part B)                               stop     EXECUTION (REQUIRED): an execution of caj-si-asset-tagging
                                                      (^caj-si-asset-tagging-[a-z0-9]{1,16}$; the receiver stops it only when
                                                      Azure lists it as an execution of that job)

    THE MESSAGE: raw JSON, at most 4096 bytes, one object with ONLY these keys (case-sensitive), each at most once:
      v        the number 1                                           required
      action   one of the queue's actions                             required
      job      the queue's own target (above)                         required
      values   an object: name -> one of that name's choices (text)   optional
      id       the sender's request id: ^[A-Za-z0-9._:-]{1,64}$       optional (said in the log line only)
      by       who asked, at most 256 characters of text              optional (said in the log line only)
      reason   why, at most 200 characters of text                    optional (said in the log line only)
    A message put on the queue more than 15 minutes ago (the QUEUE's insertion time, checked here -- never the sender's
    time) is refused; an insertion time that cannot be read is refused too (never started on a guess).
    NAMES ARE CASE-SENSITIVE (queue, key, action, value name and choice); what the check returns is always the table's own,
    canonical name. PURE. PowerShell 7 ONLY (System.Text.Json; the updater image runs pwsh 7.6). No module.
#>

$script:SIWakeAllowList = [ordered]@{
    'si-wake-updater'     = [ordered]@{ Target = 'updater'
                                        Actions = [ordered]@{ start = [ordered]@{ SI_UPDATER_MODE = @('', 'update-now', 'pending-update', 'image-only', 'apply-settings') } } }
    'si-wake-image-check' = [ordered]@{ Target = 'image-check'; Actions = [ordered]@{ start = [ordered]@{} } }
    'si-wake-dbinit'      = [ordered]@{ Target = 'dbinit';      Actions = [ordered]@{ start = [ordered]@{} } }
    # part B: a value is a list of fixed choices, or ONE bound: @{ Min; Max } (a whole number) / @{ Pattern } (anchored)
    'si-wake-index-build' = [ordered]@{ Target = 'index-build'
                                        Actions = [ordered]@{ start = [ordered]@{
                                            SI_INDEXBUILD_TABLE           = [ordered]@{ Pattern = '^([A-Za-z0-9_]{1,128}\.[A-Za-z0-9_]{1,128})?$' }
                                            SI_INDEXBUILD_INDEX           = [ordered]@{ Pattern = '^([A-Za-z0-9_]{1,128})?$' }
                                            SI_INDEXBUILD_MINUTES         = [ordered]@{ Min = 0; Max = 1440 }
                                            SI_INDEXBUILD_KEEP            = [ordered]@{ Min = 2; Max = 999 }
                                            SI_INDEXBUILD_FORCE           = @('', '0', '1')
                                            SI_INDEXBUILD_PARTITIONS      = @('', '0', '1')
                                            SI_INDEXBUILD_PARTITIONSWITCH = @('', '0', '1')
                                            SI_INDEXBUILD_CAP             = @('', '0', '1')
                                            SI_INDEXBUILD_CLEAR           = @('', '0', '1')
                                            SI_INDEXBUILD_CLEARTABLES     = @('', 'sidata.*')
                                            SI_INDEXBUILD_CLEARFOR        = @('', 'the data sync', 'this data sync', 'the data sync''s idle work') } } }
    'si-wake-asset-tagging' = [ordered]@{ Target = 'asset-tagging'
                                          Actions = [ordered]@{ start = [ordered]@{}
                                                                stop  = [ordered]@{ EXECUTION = [ordered]@{ Pattern = '^caj-si-asset-tagging-[a-z0-9]{1,16}$' } } }
                                          # the values an action cannot go without
                                          Required = [ordered]@{ stop = @('EXECUTION') } }
}

function Test-SIWakeValueBound {
    <# PURE. Does text -Value meet ONE allow-list entry -Spec (a list of fixed choices, @{ Min; Max } or @{ Pattern })? Returns
       @{ Ok; Canon (the value as passed on); Why }. Case-sensitive; a number is digits only (no sign, no space, no leading 0s). #>
    param([AllowEmptyString()][string]$Value, $Spec)
    if ($Spec -is [System.Collections.IDictionary]) {
        if ($Spec.Contains('Pattern')) {
            if ($Value -cmatch [string]$Spec['Pattern']) { return @{ Ok = $true; Canon = $Value; Why = '' } }
            return @{ Ok = $false; Canon = ''; Why = ('must match {0}' -f $Spec['Pattern']) }
        }
        if ($Spec.Contains('Min')) {
            $n = 0
            if ($Value -cmatch '^(0|[1-9][0-9]{0,5})$' -and [int]::TryParse($Value, [ref]$n) -and $n -ge [int]$Spec['Min'] -and $n -le [int]$Spec['Max']) { return @{ Ok = $true; Canon = [string]$n; Why = '' } }
            return @{ Ok = $false; Canon = ''; Why = ('must be a whole number {0}..{1}' -f $Spec['Min'], $Spec['Max']) }
        }
        return @{ Ok = $false; Canon = ''; Why = 'has no bound' }
    }
    $canon = @(@($Spec) | Where-Object { [string]$_ -ceq $Value })
    if ($canon.Count) { return @{ Ok = $true; Canon = [string]$canon[0]; Why = '' } }
    @{ Ok = $false; Canon = ''; Why = ('must be one of: {0}' -f ((@($Spec) | ForEach-Object { if ($_ -eq '') { "''" } else { $_ } }) -join ', ')) }
}

$script:SIWakeMessage = [ordered]@{
    Schema       = 1
    MaxBytes     = 4096
    StaleMinutes = 15
    Keys         = @('v', 'action', 'job', 'values', 'id', 'by', 'reason')
    IdPattern    = '^[A-Za-z0-9._:-]{1,64}$'
    MaxBy        = 256
    MaxReason    = 200
}

function Get-SIWakeAllowList { $script:SIWakeAllowList }
function Get-SIWakeMessageContract { $script:SIWakeMessage }

function ConvertFrom-SIWakeMessage {
    <#
        PURE. One message of queue -Queue -> @{ Ok; Why; Queue; Target; Action; Values (ordered: only the names whose choice
        is not ''); Id; By; Reason }. Ok = $false with the reason in plain words for anything the allow-list does not name.
        -InsertedUtc: the queue's insertion time of the message; -NowUtc: now.
    #>
    param([Parameter(Mandatory)][string]$Queue, [AllowNull()][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][datetime]$InsertedUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    $c = $script:SIWakeMessage
    $r = [pscustomobject]@{ Ok = $false; Why = ''; Queue = $Queue; Target = ''; Action = ''; Values = [ordered]@{}; Id = ''; By = ''; Reason = '' }
    $no = { param($w) $r.Why = $w; $r.Ok = $false; $r }
    $entry = $null
    # (an [ordered] table looks keys up IGNORING case: every name is matched with -ceq, never .Contains())
    $qKey = @($script:SIWakeAllowList.Keys | Where-Object { [string]$_ -ceq $Queue })[0]
    if ($qKey) { $entry = $script:SIWakeAllowList[$qKey] }
    if (-not $entry) { return (& $no 'not a wake queue') }
    if ($InsertedUtc -eq [datetime]::MinValue -or $InsertedUtc.ToUniversalTime() -lt $NowUtc.ToUniversalTime().AddMinutes(-$c.StaleMinutes)) { return (& $no ('older than {0} minutes on the queue (or put there at an unknown time)' -f $c.StaleMinutes)) }
    if ($null -eq $Text -or -not $Text.Trim()) { return (& $no 'the message is empty') }
    if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt $c.MaxBytes) { return (& $no ('the message is larger than {0} bytes' -f $c.MaxBytes)) }
    $t = $Text.Trim()
    if (-not $t.StartsWith('{') -or -not $t.EndsWith('}')) { return (& $no 'the message is not one JSON object') }
    $doc = $null
    try { $doc = [System.Text.Json.JsonDocument]::Parse($t) } catch { return (& $no 'the message is not valid JSON') }
    try {
        $root = $doc.RootElement
        if ($root.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { return (& $no 'the message is not one JSON object') }
        $seen = @{}; $f = @{}
        foreach ($p in $root.EnumerateObject()) {
            $n = [string]$p.Name
            if ($c.Keys -cnotcontains $n) { return (& $no ('the key {0} is not allowed' -f ($n -replace '[^\w.-]', '?'))) }
            if ($seen.ContainsKey($n)) { return (& $no ('the key {0} is given twice' -f $n)) }
            $seen[$n] = $true; $f[$n] = $p.Value
        }
        foreach ($k in 'v', 'action', 'job') { if (-not $f.ContainsKey($k)) { return (& $no ('the key {0} is missing' -f $k)) } }
        $v = 0
        if ($f['v'].ValueKind -ne [System.Text.Json.JsonValueKind]::Number -or -not $f['v'].TryGetInt32([ref]$v) -or $v -ne $c.Schema) { return (& $no ('v must be the number {0}' -f $c.Schema)) }
        $str = { param($k) if ($f.ContainsKey($k) -and $f[$k].ValueKind -eq [System.Text.Json.JsonValueKind]::String) { $f[$k].GetString() } else { $null } }
        foreach ($k in 'action', 'job', 'id', 'by', 'reason') { if ($f.ContainsKey($k) -and $null -eq (& $str $k)) { return (& $no ('{0} must be text' -f $k)) } }
        # the log-only fields first (so a refusal names who asked)
        $id = [string](& $str 'id'); $by = [string](& $str 'by'); $reason = [string](& $str 'reason')
        if ($f.ContainsKey('id') -and $id -cnotmatch $c.IdPattern) { return (& $no 'id is not a request id') }
        $r.Id = $id
        if ($by.Length -gt $c.MaxBy -or $by -match '[\x00-\x1F\x7F]') { return (& $no ('by must be at most {0} characters of text' -f $c.MaxBy)) }
        $r.By = $by
        if ($reason.Length -gt $c.MaxReason -or $reason -match '[\x00-\x1F\x7F]') { return (& $no ('reason must be at most {0} characters of text' -f $c.MaxReason)) }
        $r.Reason = $reason
        # the job and the action: the queue's own, from the table
        $job = [string](& $str 'job')
        if ($job -cne [string]$entry.Target) { return (& $no ('this queue starts {0} only' -f $entry.Target)) }
        $r.Target = [string]$entry.Target
        $action = [string](& $str 'action')
        $aKey = @($entry.Actions.Keys | Where-Object { [string]$_ -ceq $action })[0]
        if (-not $aKey) { return (& $no ('the action must be {0}' -f ((@($entry.Actions.Keys) | ForEach-Object { [string]$_ }) -join ' or '))) }
        $r.Action = [string]$aKey
        $choices = $entry.Actions[$aKey]
        # the values: each name listed for this action, each value ONE of its fixed choices
        if ($f.ContainsKey('values')) {
            $vals = $f['values']
            if ($vals.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { return (& $no 'values must be an object') }
            $vSeen = @{}
            foreach ($q in $vals.EnumerateObject()) {
                $vn = [string]$q.Name
                $vKey = @($choices.Keys | Where-Object { [string]$_ -ceq $vn })[0]
                if (-not $vKey) { return (& $no ('{0} may not be set on {1}' -f ($vn -replace '[^\w.-]', '?'), $job)) }
                if ($vSeen.ContainsKey($vn)) { return (& $no ('{0} is given twice' -f $vn)) }
                $vSeen[$vn] = $true
                if ($q.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::String) { return (& $no ('the value of {0} must be text' -f $vn)) }
                $vv = $q.Value.GetString()
                $bound = Test-SIWakeValueBound -Value $vv -Spec $choices[$vKey]
                if (-not $bound.Ok) { return (& $no ('{0} {1}' -f $vKey, $bound.Why)) }
                if ($bound.Canon -ne '') { $r.Values[[string]$vKey] = [string]$bound.Canon }
            }
        }
        # part B: the values an action cannot go without (asset tagging's stop names its execution)
        $req = if ($entry.Contains('Required') -and $entry['Required'].Contains([string]$aKey)) { @($entry['Required'][[string]$aKey]) } else { @() }
        foreach ($n in $req) { if (-not $r.Values.Contains([string]$n)) { return (& $no ('{0} {1} needs {2}' -f $entry.Target, $aKey, $n)) } }
        $r.Ok = $true
        $r
    } finally { if ($doc) { $doc.Dispose() } }
}
