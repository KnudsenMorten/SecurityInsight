#Requires -Version 5.1
<#
    THE SUPPORT APP'S STANDING HOLD ON THE SQL ADMIN GROUP BEYOND A PLAIN MEMBERSHIP (framework SUPPORT-SQL-JIT-1, Invardia
    2026-12-04 from PIM's security review; SI 3.1.82): a Support app that OWNS the SQL admin group -- or holds a PIM-for-Groups
    assignment or ELIGIBILITY on it -- can add itself back at any time. Every standing-access check therefore reads, for the
    Support app's service principal (-SpId) on the group (-GroupId), besides the member-side membership:
      (a) ownership from BOTH sides (PIM's two-sided owner read, 3.1.82 review): the group's DIRECT owners (GET
          groups/{id}/owners) AND the Support app's own ownedObjects (GET servicePrincipals/{sp}/ownedObjects/
          microsoft.graph.group) -- either one naming the group = owner; either read failing = not known;
      (b) PIM for Groups: assignmentSchedules and assignmentScheduleInstances (accessId member AND owner) and
          eligibilitySchedules -- filtered by the group and the principal -- and the PENDING assignment / eligibility
          REQUESTS (a request waiting for approval or its start would put the hold back later).
    STANDING = a direct owner; a PIM assignment (schedule or active instance) WITHOUT an end, or time-limited LONGER than 8 hours
    (the support rule's maximum, 3.1.82 review); ANY eligibility (it can be activated by the Support app itself); a pending
    request. A PIM assignment of at most 8 hours is time-limited and only said.
    REMOVAL (Remove-SISupportGroupStanding), in this ORDER -- the pending requests cancelled, then the MEMBERSHIP (member
    assignments / eligibilities) BEFORE the owner hold (an owner may still change the group; 3.1.82 review) -- each READ BACK:
      * a pending request: POST {assignment|eligibility}ScheduleRequests/{id}/cancel;
      * a PIM assignment: assignmentScheduleRequests action adminRemove; refused -> selfDeactivate (PIM's form: Graph lets a
        service principal deactivate its own assignment -- it works when the caller IS the Support app);
      * an eligibility: eligibilityScheduleRequests action adminRemove;
      * a direct owner: DELETE groups/{id}/owners/{spId}/$ref -- last.
      A refusal (403 -- the caller may not change the group) is a SUPPORT-APP STEP line, never a failure of the caller.
    UNREADABLE IS UNKNOWN, NEVER "CLEAN": a read that fails leaves Known $false and names what could not be read.
    The same form as PIM (tools\setup\Grant-PimSupportAccess.ps1: owners read + DELETE owners/{sp}/$ref;
    tools\setup\_PimSupportSqlAccess.ps1: assignmentScheduleRequests adminRemove, read back).
    Seam: -Graph { param([string]$Method, [string]$Uri, $Body) } -> the parsed answer; throws on an HTTP error.
    Used by setup\Grant-SISupportAccess.ps1, setup\Remove-SISupportStandingAccess.ps1, setup\_shared\SI-SupportCutover.ps1
    (the shape) and the updater's re-check (setup\_shared\SI-SupportStandingUpdate.ps1). PS 5.1 and 7.
    Tests: tests\pester\SIv3-SupportGroupStanding.Tests.ps1.
#>

$script:SISupportGroupStandingGraph = 'https://graph.microsoft.com/v1.0'

function Get-SISupportGroupStandingProp {
    <# PURE. A property of an object or dictionary; $null when absent. #>
    param([AllowNull()]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    $null
}

function Get-SISupportGroupStandingPages {
    <# Every page of a Graph list (nextLink). Throws when a page cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$Uri)
    $out = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    while ($next) {
        $page = & $Graph 'GET' $next $null
        foreach ($v in @(Get-SISupportGroupStandingProp $page 'value')) { if ($null -ne $v) { $out.Add($v) } }
        $next = [string](Get-SISupportGroupStandingProp $page '@odata.nextLink')
    }
    $out.ToArray()   # enumerated (PS-LIST-1): callers wrap the call in @( )
}

function Test-SISupportGroupStandingNoEnd {
    <# PURE. A PIM schedule / instance with no end: scheduleInfo.expiration.type noExpiration, or no end date at all. #>
    param([AllowNull()]$Item)
    $exp = Get-SISupportGroupStandingProp (Get-SISupportGroupStandingProp $Item 'scheduleInfo') 'expiration'
    if ($exp) {
        if ([string](Get-SISupportGroupStandingProp $exp 'type') -ieq 'noExpiration') { return $true }
        return -not ("$(Get-SISupportGroupStandingProp $exp 'endDateTime')".Trim())
    }
    -not ("$(Get-SISupportGroupStandingProp $Item 'endDateTime')".Trim())
}

function Get-SISupportGroupStandingSpan {
    <# PURE. How long a PIM schedule / instance runs, in hours: its start (scheduleInfo.startDateTime | startDateTime) to its
       end, else -NowUtc to its end; $null when there is no end (no expiration). #>
    param([AllowNull()]$Item, [datetime]$NowUtc = [datetime]::UtcNow)
    if (Test-SISupportGroupStandingNoEnd $Item) { return $null }
    $si = Get-SISupportGroupStandingProp $Item 'scheduleInfo'
    $endText = "$(Get-SISupportGroupStandingProp (Get-SISupportGroupStandingProp $si 'expiration') 'endDateTime')".Trim()
    if (-not $endText) { $endText = "$(Get-SISupportGroupStandingProp $Item 'endDateTime')".Trim() }
    $startText = "$(Get-SISupportGroupStandingProp $si 'startDateTime')".Trim()
    if (-not $startText) { $startText = "$(Get-SISupportGroupStandingProp $Item 'startDateTime')".Trim() }
    $st = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    $end = [datetime]::MinValue; $start = [datetime]::MinValue
    if (-not [datetime]::TryParse($endText, [Globalization.CultureInfo]::InvariantCulture, $st, [ref]$end)) { return $null }
    $from = if ($startText -and [datetime]::TryParse($startText, [Globalization.CultureInfo]::InvariantCulture, $st, [ref]$start)) { $start } else { $NowUtc.ToUniversalTime() }
    ($end - $from).TotalHours
}

function Get-SISupportGroupStanding {
    <#
        READ ONLY. What the Support app (-SpId) holds on the group (-GroupId) beyond a membership. Returns @{ Known (every read
        answered); Owner ($true | $false | $null = not read); Pim (the PIM rows: Kind assignment | instance | eligibility;
        AccessId; Id; Standing; End); Standing (the standing items, for a removal); Unread (what could not be read); Lines }.
        Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$SpId,
          # the UPDATER: the owners only -- it holds GroupMember.Read.All but no PIM-for-Groups read (framework G5a); the PIM
          # part is read by the Support-app step (Remove-SISupportStandingAccess) and Grant-SISupportAccess
          [switch]$OwnersOnly,
          # the support rule's maximum: a time-limited PIM assignment longer than this is standing (3.1.82 review)
          [int]$MaxHours = 8, [datetime]$NowUtc = [datetime]::UtcNow)
    $g = $script:SISupportGroupStandingGraph
    $gid = "$GroupId".Trim().ToLowerInvariant(); $sp = "$SpId".Trim().ToLowerInvariant()
    $unread = [System.Collections.Generic.List[string]]::new(); $lines = [System.Collections.Generic.List[string]]::new()
    $pim = [System.Collections.Generic.List[object]]::new(); $standing = [System.Collections.Generic.List[object]]::new()
    $owner = $null
    $first = { param($e) ((("$($e.Exception.Message)") -split "`n")[0]).Trim() }
    # (a) ownership from BOTH sides: the group's direct owners, and the Support app's own ownedObjects (PIM's two-sided read)
    $ownerSeen = $false; $ownerRead = $true
    try {
        $owners = @(Get-SISupportGroupStandingPages -Graph $Graph -Uri ("$g/groups/{0}/owners?`$select=id&`$top=999" -f $gid))
        if (@($owners | Where-Object { ([string](Get-SISupportGroupStandingProp $_ 'id')).ToLowerInvariant() -eq $sp }).Count) { $ownerSeen = $true }
    } catch { $ownerRead = $false; $unread.Add(('the group''s owners ({0})' -f (& $first $_))) }
    try {
        $owned = @(Get-SISupportGroupStandingPages -Graph $Graph -Uri ("$g/servicePrincipals/{0}/ownedObjects/microsoft.graph.group?`$select=id&`$top=999" -f $sp))
        if (@($owned | Where-Object { ([string](Get-SISupportGroupStandingProp $_ 'id')).ToLowerInvariant() -eq $gid }).Count) { $ownerSeen = $true }
    } catch { $ownerRead = $false; $unread.Add(('the Support app''s owned objects ({0})' -f (& $first $_))) }
    $owner = if ($ownerSeen) { $true } elseif ($ownerRead) { $false } else { $null }
    if ($ownerSeen) { $standing.Add([pscustomobject]@{ Kind = 'owner'; AccessId = 'owner'; Id = ''; Standing = $true; End = '' }); $lines.Add('the Support app is a DIRECT OWNER of the SQL admin group -- it could add itself back') }
    # (b) PIM for Groups: assignments (schedules + active instances, member AND owner) and eligibilities
    $filter = [uri]::EscapeDataString(("groupId eq '{0}' and principalId eq '{1}'" -f $gid, $sp))
    $kinds = if ($OwnersOnly) { @() } else { @(@{ Kind = 'assignment'; Path = 'assignmentSchedules' }, @{ Kind = 'instance'; Path = 'assignmentScheduleInstances' }, @{ Kind = 'eligibility'; Path = 'eligibilitySchedules' }) }
    foreach ($k in $kinds) {
        try {
            foreach ($r in @(Get-SISupportGroupStandingPages -Graph $Graph -Uri ("$g/identityGovernance/privilegedAccess/group/{0}?`$filter={1}" -f $k.Path, $filter))) {
                if (([string](Get-SISupportGroupStandingProp $r 'principalId')).ToLowerInvariant() -ne $sp) { continue }
                $acc = ([string](Get-SISupportGroupStandingProp $r 'accessId')).ToLowerInvariant()
                $noEnd = Test-SISupportGroupStandingNoEnd $r
                $span = Get-SISupportGroupStandingSpan -Item $r -NowUtc $NowUtc
                $long = ($null -ne $span) -and ($span -gt $MaxHours)
                $isStanding = ($k.Kind -eq 'eligibility') -or $noEnd -or $long
                $end = "$(Get-SISupportGroupStandingProp (Get-SISupportGroupStandingProp (Get-SISupportGroupStandingProp $r 'scheduleInfo') 'expiration') 'endDateTime')"
                if (-not $end.Trim()) { $end = "$(Get-SISupportGroupStandingProp $r 'endDateTime')" }
                $row = [pscustomobject]@{ Kind = $k.Kind; AccessId = $acc; Id = [string](Get-SISupportGroupStandingProp $r 'id'); Standing = $isStanding; End = $end.Trim() }
                $pim.Add($row)
                if ($isStanding) {
                    # one standing item per kind of access (a schedule and its instance are the same assignment)
                    $twin = @($standing | Where-Object { $_.AccessId -eq $acc -and (($_.Kind -eq 'eligibility') -eq ($k.Kind -eq 'eligibility')) -and $_.Kind -ne 'owner' }).Count
                    if (-not $twin) { $standing.Add($row) }
                    $lines.Add($(if ($k.Kind -eq 'eligibility') { ('the Support app is ELIGIBLE (PIM for Groups) as {0} of the SQL admin group -- it could activate itself' -f $acc) }
                                 elseif ($long) { ('the Support app holds a PIM-for-Groups {0} assignment of {1:N0} hours on the SQL admin group -- longer than the {2}-hour maximum, so STANDING' -f $acc, $span, $MaxHours) }
                                 else { ('the Support app holds a STANDING PIM-for-Groups {0} assignment (no end) on the SQL admin group' -f $acc) }))
                } else { $lines.Add(('the Support app holds a time-limited PIM-for-Groups {0} assignment on the SQL admin group until {1}' -f $acc, $end.Trim())) }
            }
        } catch { $unread.Add(('PIM for Groups {0} ({1})' -f $k.Path, (& $first $_))) }
    }
    # (c) PENDING requests (waiting for approval or for their start): they would put the hold back -- cancelled first
    $reqs = if ($OwnersOnly) { @() } else { @(@{ Kind = 'pending-assignment'; Path = 'assignmentScheduleRequests' }, @{ Kind = 'pending-eligibility'; Path = 'eligibilityScheduleRequests' }) }
    foreach ($k in $reqs) {
        try {
            foreach ($r in @(Get-SISupportGroupStandingPages -Graph $Graph -Uri ("$g/identityGovernance/privilegedAccess/group/{0}?`$filter={1}" -f $k.Path, $filter))) {
                if (([string](Get-SISupportGroupStandingProp $r 'principalId')).ToLowerInvariant() -ne $sp) { continue }
                $status = [string](Get-SISupportGroupStandingProp $r 'status')
                $act = [string](Get-SISupportGroupStandingProp $r 'action')
                if ($status -notmatch '^(?i)Pending' -or $act -match '(?i)remove|deactivate') { continue }
                $acc = ([string](Get-SISupportGroupStandingProp $r 'accessId')).ToLowerInvariant()
                $row = [pscustomobject]@{ Kind = $k.Kind; AccessId = $acc; Id = [string](Get-SISupportGroupStandingProp $r 'id'); Standing = $true; End = '' }
                $pim.Add($row); $standing.Add($row)
                $lines.Add(('the Support app has a PENDING PIM-for-Groups {0} request ({1}, {2}) on the SQL admin group -- it would put the hold back' -f $acc, $(if ($k.Kind -eq 'pending-eligibility') { 'eligibility' } else { 'assignment' }), $status))
            }
        } catch { $unread.Add(('PIM for Groups {0} ({1})' -f $k.Path, (& $first $_))) }
    }
    if ($unread.Count) { $lines.Add(('NOT KNOWN -- could not be read: {0}' -f ($unread -join '; '))) }
    [pscustomobject]@{ Known = ($unread.Count -eq 0); Owner = $owner; Pim = $pim.ToArray(); Standing = $standing.ToArray(); Unread = $unread.ToArray(); Lines = $lines.ToArray() }
}

function Test-SISupportGroupStandingClean {
    <# PURE. Proven clean: every read answered and nothing standing. Unknown is never clean. #>
    param([AllowNull()]$State)
    [bool]($State -and $State.Known -and @($State.Standing).Count -eq 0)
}

function Remove-SISupportGroupStanding {
    <#
        Takes off every STANDING item of Get-SISupportGroupStanding (-State, else read here) and READS BACK. -SelfCaller: the
        caller is the Support app itself (its PIM assignments are self-deactivated). Returns @{ Ok (proven clean after);
        State (clean | removed | partial | unknown); Removed; Left; Support (the Support-app steps for what the caller may
        not remove); Lines; After }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$SpId,
          $State, [switch]$SelfCaller, [string]$GroupName = 'the SQL admin group', [string]$Reason = 'SUPPORT-SQL-JIT-1: no standing Support-app hold on the SQL admin group',
          [scriptblock]$Sleep, [int]$ReadBackTries = 4)
    $g = $script:SISupportGroupStandingGraph
    $gid = "$GroupId".Trim().ToLowerInvariant(); $sp = "$SpId".Trim().ToLowerInvariant()
    $lines = [System.Collections.Generic.List[string]]::new(); $support = [System.Collections.Generic.List[string]]::new()
    $removed = [System.Collections.Generic.List[string]]::new(); $left = [System.Collections.Generic.List[string]]::new()
    $res = { param($ok, $st, $after) [pscustomobject]@{ Ok = [bool]$ok; State = $st; Removed = $removed.ToArray(); Left = $left.ToArray(); Support = $support.ToArray(); Lines = $lines.ToArray(); After = $after } }
    if (-not $State) { $State = Get-SISupportGroupStanding -Graph $Graph -GroupId $gid -SpId $sp }
    foreach ($l in @($State.Lines)) { $lines.Add("$l") }
    if (-not @($State.Standing).Count) { return (& $res (Test-SISupportGroupStandingClean $State) $(if ($State.Known) { 'clean' } else { 'unknown' }) $State) }
    $first = { param($e) ((("$($e.Exception.Message)") -split "`n")[0]).Trim() }
    # the ORDER (3.1.82 review): pending requests first, then the MEMBERSHIP (member access), then the owner hold -- the direct
    # owner last (an owner may still change the group while its membership goes)
    $rank = { param($s) $r = switch ($s.Kind) { 'pending-assignment' { 0 } 'pending-eligibility' { 0 } 'owner' { 9 } default { 1 } }; if ($s.Kind -ne 'owner' -and $s.AccessId -eq 'owner') { $r += 4 }; $r }
    $ordered = @(foreach ($r0 in 0..13) { foreach ($s0 in @($State.Standing)) { if ((& $rank $s0) -eq $r0) { $s0 } } })   # stable on PS 5.1 too
    foreach ($s in $ordered) {
        $what = switch ($s.Kind) { 'owner' { 'direct owner' } 'eligibility' { ('PIM eligibility ({0})' -f $s.AccessId) } 'pending-assignment' { ('pending PIM assignment request ({0})' -f $s.AccessId) } 'pending-eligibility' { ('pending PIM eligibility request ({0})' -f $s.AccessId) } default { ('PIM assignment ({0})' -f $s.AccessId) } }
        try {
            switch ($s.Kind) {
                'owner' { $null = & $Graph 'DELETE' ("$g/groups/{0}/owners/{1}/`$ref" -f $gid, $sp) $null }
                'pending-assignment' { $null = & $Graph 'POST' ("$g/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/{0}/cancel" -f $s.Id) @{} }   # #1849: an empty JSON body -- a POST without a body goes with a form's content type and Graph answers 415
                'pending-eligibility' { $null = & $Graph 'POST' ("$g/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests/{0}/cancel" -f $s.Id) @{} }
                'eligibility' { $null = & $Graph 'POST' "$g/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests" ([ordered]@{ accessId = $s.AccessId; principalId = $sp; groupId = $gid; action = 'adminRemove'; justification = $Reason }) }
                default {
                    # PIM's form (_PimSupportSqlAccess.ps1 Remove-PimSupportSqlGroupSchedules): adminRemove; refused -> selfDeactivate
                    try { $null = & $Graph 'POST' "$g/identityGovernance/privilegedAccess/group/assignmentScheduleRequests" ([ordered]@{ accessId = $s.AccessId; principalId = $sp; groupId = $gid; action = 'adminRemove'; justification = $Reason }) }
                    catch {
                        $adminWhy = & $first $_
                        try { $null = & $Graph 'POST' "$g/identityGovernance/privilegedAccess/group/assignmentScheduleRequests" ([ordered]@{ accessId = $s.AccessId; principalId = $sp; groupId = $gid; action = 'selfDeactivate'; justification = $Reason }) }
                        catch { throw ('adminRemove: {0}; selfDeactivate: {1}' -f $adminWhy, (& $first $_)) }
                    }
                }
            }
            $removed.Add($what)
        } catch {
            $m = & $first $_
            $left.Add($what)
            if ($m -match '(?i)\b403\b|Authorization_RequestDenied|Insufficient privileges|Forbidden|PermissionScopeNotGranted') {
                $support.Add(('remove the Support app''s {0} of {1} (group {2}, service principal {3}) -- the caller may not change the group' -f $what, $GroupName, $gid, $sp))
                $lines.Add(('the Support app''s {0}: the caller may not remove it -- a Support-app step' -f $what))
            } else { $lines.Add(('the Support app''s {0} was NOT removed ({1})' -f $what, $m)) }
        }
    }
    # READ BACK: never "removed" from a request alone
    $after = $null
    for ($i = 0; $i -lt [Math]::Max(1, $ReadBackTries); $i++) {
        $after = Get-SISupportGroupStanding -Graph $Graph -GroupId $gid -SpId $sp
        if (Test-SISupportGroupStandingClean $after) { break }
        if ($Sleep -and $i -lt [Math]::Max(1, $ReadBackTries) - 1) { & $Sleep 10 }
    }
    if (Test-SISupportGroupStandingClean $after) { $lines.Add('the Support app holds nothing standing on the SQL admin group (read back)'); return (& $res $true 'removed' $after) }
    if (-not $after.Known) { $lines.Add('NOT proven: the read-back could not read everything'); return (& $res $false 'unknown' $after) }
    foreach ($s in @($after.Standing)) { $n = if ($s.Kind -eq 'owner') { 'direct owner' } else { ('{0} ({1})' -f $s.Kind, $s.AccessId) }; if ($left -notcontains $n) { $lines.Add(('still there after the removal: {0}' -f $n)) } }
    & $res $false 'partial' $after
}

function Get-SISupportGroupMembershipExpiry {
    <#
        Invardia 2026-12-04 (seen live: an install's database setup job membership ends 2027-04-05): an INSTALL identity's
        PIM-for-Groups membership of the SQL admin group (assignmentSchedules, accessId member, scheduleInfo.expiration) that
        ENDS within -Days (30) -- when it ends the identity loses its SQL admin path. One plain line, a Support-app step to make
        it permanent. A permanent schedule (noExpiration), or no PIM schedule at all (a direct membership), says nothing. A read
        that fails = Known $false (said once by the caller, never "fine"). Returns @{ Known; Ends ($null | [datetime]); Line }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$PrincipalId,
          [string]$Name = 'an install identity', [datetime]$NowUtc = [datetime]::UtcNow, [int]$Days = 30, [string]$GroupName = 'the SQL admin group')
    $g = $script:SISupportGroupStandingGraph
    $gid = "$GroupId".Trim().ToLowerInvariant(); $prn = "$PrincipalId".Trim().ToLowerInvariant()
    try {
        $filter = [uri]::EscapeDataString(("groupId eq '{0}' and principalId eq '{1}'" -f $gid, $prn))
        $rows = @(Get-SISupportGroupStandingPages -Graph $Graph -Uri ("$g/identityGovernance/privilegedAccess/group/assignmentSchedules?`$filter={0}" -f $filter) |
                  Where-Object { ([string](Get-SISupportGroupStandingProp $_ 'principalId')).ToLowerInvariant() -eq $prn -and ([string](Get-SISupportGroupStandingProp $_ 'accessId')) -ieq 'member' })
        if (-not $rows.Count) { return [pscustomobject]@{ Known = $true; Ends = $null; Line = '' } }
        if (@($rows | Where-Object { Test-SISupportGroupStandingNoEnd $_ }).Count) { return [pscustomobject]@{ Known = $true; Ends = $null; Line = '' } }
        $ends = @(foreach ($r in $rows) {
            $e = "$(Get-SISupportGroupStandingProp (Get-SISupportGroupStandingProp (Get-SISupportGroupStandingProp $r 'scheduleInfo') 'expiration') 'endDateTime')".Trim()
            $d = [datetime]::MinValue
            if ($e -and [datetime]::TryParse($e, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $d }
        }) | Sort-Object -Descending
        if (-not @($ends).Count) { return [pscustomobject]@{ Known = $true; Ends = $null; Line = '' } }
        $last = [datetime]@($ends)[0]
        $left = ($last - $NowUtc.ToUniversalTime()).TotalDays
        $line = if ($left -le $Days) {
            ('Support-app step: the PIM-for-Groups membership of {0} in {1} ENDS {2:yyyy-MM-dd} ({3}) -- make it permanent (an assignment without an end), or {0} loses its SQL admin path' -f $Name, $GroupName, $last, $(if ($left -lt 0) { 'already ended' } else { 'in {0:N0} day(s)' -f [Math]::Ceiling($left) }))
        } else { '' }
        [pscustomobject]@{ Known = $true; Ends = $last; Line = $line }
    } catch { [pscustomobject]@{ Known = $false; Ends = $null; Line = '' } }
}
