#Requires -Version 5.1
<#
    SUPPORT-SQL-JIT-1 (3.1.82; Invardia 2026-12-04 from PIM's security review) -- THE SUPPORT APP'S HOLD ON THE SQL ADMIN GROUP
    BEYOND A MEMBERSHIP (setup\_shared\SI-SupportGroupStanding.ps1). Against a FAKE Graph (script scope):
      * a DIRECT OWNER found (GET groups/{id}/owners, every page); a PIM-for-Groups ELIGIBILITY found; an assignment (schedule
        or active instance, member AND owner) without an end = standing; one with an end = time-limited, only said;
      * the ownership from BOTH sides (owners + the Support app's ownedObjects); PENDING requests; a time-limited assignment
        longer than 8 hours is standing (3.1.82 review);
      * removal in ORDER: pending requests cancelled, member access, owner access, the direct owner (owners/$ref) LAST;
        assignmentScheduleRequests adminRemove, refused -> selfDeactivate (PIM's form); eligibilityScheduleRequests
        adminRemove -- then READ BACK; a refusal = a Support-app step;
      * unreadable = UNKNOWN, never "clean";
      * an install identity's PIM membership ending within 30 days = ONE Support-app step line; permanent = none;
      * wired into Grant-SISupportAccess, Remove-SISupportStandingAccess, SI-SupportCutover and the updater's re-check.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SupportGroupStanding.ps1')
    $script:Gid = '99999999-8888-7777-6666-555555555555'; $script:Sp = 'aaaaaaaa-0000-0000-0000-00000000000a'
    # the fake: -Owners (ids, paged in two), -Pim @{ assignmentSchedules = @(); assignmentScheduleInstances = @(); eligibilitySchedules = @() },
    # -Fail (a regex of the URIs that throw), -Refuse (the removals answer 403)
    # 3.1.82 review: -OwnedSide (the ownership seen only from the Support app's ownedObjects), -AdminRefuse (an assignment's
    # adminRemove answers 403 -- selfDeactivate works); pending requests are Pim['assignmentScheduleRequests' | 'eligibilityScheduleRequests']
    function script:New-G([string[]]$Owners = @(), [hashtable]$Pim = @{}, [string]$Fail = '', [switch]$Refuse, [switch]$OwnedSide, [switch]$AdminRefuse) {
        $w = @{ Owners = [System.Collections.Generic.List[string]]::new([string[]]$Owners); Pim = $Pim; Calls = ([System.Collections.Generic.List[string]]::new()); PostBodies = ([System.Collections.Generic.List[string]]::new()); Fail = $Fail; Refuse = [bool]$Refuse; OwnedSide = [bool]$OwnedSide; AdminRefuse = [bool]$AdminRefuse }
        $script:GW = $w
        { param([string]$Method, [string]$Uri, $Body)
            $W = $script:GW; $W.Calls.Add(("{0} {1}{2}" -f $Method, $Uri, $(if ($Body -and $Body.action) { ' ' + [string]$Body.action } else { '' })))
            if ($Method -eq 'POST') { $W.PostBodies.Add($(if ($null -eq $Body) { '(none)' } else { $Body | ConvertTo-Json -Depth 5 -Compress })) }
            if ($W.Fail -and $Uri -match $W.Fail) { throw 'Authorization_RequestDenied: Insufficient privileges' }
            if ($Method -eq 'GET' -and $Uri -match '/owners\?') { return [pscustomobject]@{ value = @($W.Owners | Select-Object -First 1 | ForEach-Object { @{ id = $_ } }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/next-owners' } }
            if ($Method -eq 'GET' -and $Uri -match 'next-owners') { return [pscustomobject]@{ value = @($W.Owners | Select-Object -Skip 1 | ForEach-Object { @{ id = $_ } }) } }
            if ($Method -eq 'GET' -and $Uri -match '/ownedObjects/microsoft\.graph\.group\?') { return [pscustomobject]@{ value = @($(if ($W.OwnedSide) { @{ id = $script:Gid } })) } }
            if ($Method -eq 'GET' -and $Uri -match '/privilegedAccess/group/(\w+)\?') { return [pscustomobject]@{ value = @($W.Pim[$Matches[1]]) } }
            if ($W.Refuse -and $Method -ne 'GET') { throw 'Response status code does not indicate success: 403 (Forbidden). Authorization_RequestDenied' }
            if ($Method -eq 'DELETE' -and $Uri -match '/owners/([\w-]+)/\$ref$') { $null = $W.Owners.Remove($Matches[1]); $W.OwnedSide = $false; return $null }
            if ($Method -eq 'POST' -and $Uri -match '/(assignment|eligibility)ScheduleRequests/([^/]+)/cancel$') {
                $k = $Matches[1] + 'ScheduleRequests'; $rid = $Matches[2]
                $W.Pim[$k] = @(@($W.Pim[$k]) | Where-Object { $_ -and $_.id -ne $rid }); return $null
            }
            if ($W.AdminRefuse -and $Method -eq 'POST' -and $Uri -match '/assignmentScheduleRequests$' -and $Body.action -eq 'adminRemove') { throw 'Response status code does not indicate success: 403 (Forbidden). PermissionScopeNotGranted' }
            if ($Method -eq 'POST' -and $Uri -match '/(assignment|eligibility)ScheduleRequests$') {
                $keys = if ($Matches[1] -eq 'eligibility') { @('eligibilitySchedules') } else { @('assignmentSchedules', 'assignmentScheduleInstances') }
                foreach ($k in $keys) { $W.Pim[$k] = @(@($W.Pim[$k]) | Where-Object { $_ -and $_.accessId -ne $Body.accessId }) }
                return $null
            }
            throw "unexpected $Method $Uri" }
    }
    function script:Row([string]$Access, [string]$End = '', [string]$Principal = $script:Sp) {
        $exp = if ($End) { @{ type = 'afterDateTime'; endDateTime = $End } } else { @{ type = 'noExpiration' } }
        @{ id = [guid]::NewGuid().ToString(); principalId = $Principal; groupId = $script:Gid; accessId = $Access; scheduleInfo = @{ expiration = $exp } }
    }
}

Describe 'reading: owner, eligibility, assignments -- unknown never clean (red on 3.1.81: none of this was read)' -Tag 'none' {
    It 'a DIRECT OWNER is found on the second page of owners' {
        $s = Get-SISupportGroupStanding -Graph (New-G -Owners @('bbbbbbbb-0000-0000-0000-000000000001', $script:Sp)) -GroupId $script:Gid -SpId $script:Sp
        $s.Known | Should -BeTrue
        $s.Owner | Should -BeTrue
        @($s.Standing | ForEach-Object Kind) | Should -Be @('owner')
        Test-SISupportGroupStandingClean $s | Should -BeFalse
        ($s.Lines -join ' ') | Should -Match 'DIRECT OWNER'
    }
    It 'a PIM ELIGIBILITY is found (any eligibility is standing: it can activate itself); a member assignment without end is standing; one with an end is only said' {
        $pim = @{ eligibilitySchedules = @(Row 'owner' '2027-01-01T00:00:00Z'); assignmentSchedules = @((Row 'member'), (Row 'owner' '2026-12-05T12:00:00Z')); assignmentScheduleInstances = @(Row 'member') }
        $s = Get-SISupportGroupStanding -Graph (New-G -Pim $pim) -GroupId $script:Gid -SpId $script:Sp -NowUtc ([datetime]::SpecifyKind([datetime]'2026-12-05T10:00:00', [DateTimeKind]::Utc))
        $s.Known | Should -BeTrue
        @($s.Standing | ForEach-Object { '{0}:{1}' -f $_.Kind, $_.AccessId } | Sort-Object) | Should -Be @('assignment:member', 'eligibility:owner') -Because 'the instance is the same member assignment -- one item'
        ($s.Lines -join "`n") | Should -Match 'ELIGIBLE \(PIM for Groups\) as owner'
        ($s.Lines -join "`n") | Should -Match 'time-limited PIM-for-Groups owner assignment on the SQL admin group until 2026-12-05'
        # filtered by the group AND the principal
        @($script:GW.Calls | Where-Object { $_ -match 'privilegedAccess' }) | ForEach-Object { [uri]::UnescapeDataString($_) | Should -Match "groupId eq '$($script:Gid)' and principalId eq '$($script:Sp)'" }
    }
    It 'the ownership from the Support app''s OWN side (ownedObjects) counts too; its read failing = unknown (PIM''s two-sided read)' {
        $s = Get-SISupportGroupStanding -Graph (New-G -OwnedSide) -GroupId $script:Gid -SpId $script:Sp
        $s.Owner | Should -BeTrue
        @($s.Standing | ForEach-Object Kind) | Should -Be @('owner')
        @($script:GW.Calls | Where-Object { $_ -match "servicePrincipals/$($script:Sp)/ownedObjects/microsoft\.graph\.group\?" }).Count | Should -Be 1
        $u = Get-SISupportGroupStanding -Graph (New-G -Fail 'ownedObjects') -GroupId $script:Gid -SpId $script:Sp
        $u.Known | Should -BeFalse; $u.Owner | Should -BeNullOrEmpty
        ($u.Unread -join ' ') | Should -Match 'owned objects'
        # the updater's owners-only read takes both sides too
        (Get-SISupportGroupStanding -Graph (New-G -OwnedSide) -GroupId $script:Gid -SpId $script:Sp -OwnersOnly).Owner | Should -BeTrue
    }
    It 'a time-limited assignment LONGER than 8 hours is standing (the rule''s maximum); 8 hours or less is only said' {
        $now = [datetime]::SpecifyKind([datetime]'2026-12-05T10:00:00', [DateTimeKind]::Utc)
        $long = Row 'member' '2026-12-06T10:00:00Z'; $long.scheduleInfo.startDateTime = '2026-12-05T09:00:00Z'
        $short = Row 'owner' '2026-12-05T14:00:00Z'; $short.scheduleInfo.startDateTime = '2026-12-05T08:00:00Z'
        $s = Get-SISupportGroupStanding -Graph (New-G -Pim @{ assignmentSchedules = @($long, $short) }) -GroupId $script:Gid -SpId $script:Sp -NowUtc $now
        @($s.Standing | ForEach-Object { '{0}:{1}' -f $_.Kind, $_.AccessId }) | Should -Be @('assignment:member')
        ($s.Lines -join "`n") | Should -Match 'member assignment of 25 hours on the SQL admin group -- longer than the 8-hour maximum, so STANDING'
        ($s.Lines -join "`n") | Should -Match 'time-limited PIM-for-Groups owner assignment on the SQL admin group until 2026-12-05T14:00:00Z'
        # no start given: from now
        $nostart = Row 'member' '2026-12-05T20:00:00Z'
        @((Get-SISupportGroupStanding -Graph (New-G -Pim @{ assignmentSchedules = @($nostart) }) -GroupId $script:Gid -SpId $script:Sp -NowUtc $now).Standing).Count | Should -Be 1
        Get-SISupportGroupStandingSpan -Item (Row 'member') | Should -BeNullOrEmpty -Because 'no end = no span (standing for its own reason)'
    }
    It 'a PENDING request (waiting for approval or its start) is standing; a pending removal is not; its read failing = unknown' {
        $p1 = @{ id = 'r1'; principalId = $script:Sp; accessId = 'owner'; action = 'adminAssign'; status = 'PendingScheduleCreation' }
        $p2 = @{ id = 'r2'; principalId = $script:Sp; accessId = 'member'; action = 'adminRemove'; status = 'PendingProvisioning' }
        $p3 = @{ id = 'r3'; principalId = $script:Sp; accessId = 'member'; action = 'selfActivate'; status = 'Provisioned' }
        $s = Get-SISupportGroupStanding -Graph (New-G -Pim @{ eligibilityScheduleRequests = @($p1, $p2, $p3) }) -GroupId $script:Gid -SpId $script:Sp
        @($s.Standing | ForEach-Object { '{0}:{1}' -f $_.Kind, $_.Id }) | Should -Be @('pending-eligibility:r1')
        (Get-SISupportGroupStanding -Graph (New-G -Fail 'assignmentScheduleRequests') -GroupId $script:Gid -SpId $script:Sp).Known | Should -BeFalse
        # the updater (owners only) never reads them
        $null = Get-SISupportGroupStanding -Graph (New-G) -GroupId $script:Gid -SpId $script:Sp -OwnersOnly
        @($script:GW.Calls | Where-Object { $_ -match 'ScheduleRequests' }).Count | Should -Be 0
    }
    It 'nothing held = clean; a read that fails = UNKNOWN (never clean), and names what was not read' {
        Test-SISupportGroupStandingClean (Get-SISupportGroupStanding -Graph (New-G) -GroupId $script:Gid -SpId $script:Sp) | Should -BeTrue
        $s = Get-SISupportGroupStanding -Graph (New-G -Fail 'eligibilitySchedules') -GroupId $script:Gid -SpId $script:Sp
        $s.Known | Should -BeFalse
        Test-SISupportGroupStandingClean $s | Should -BeFalse
        ($s.Unread -join ' ') | Should -Match 'eligibilitySchedules'
        (Get-SISupportGroupStanding -Graph (New-G -Fail '/owners') -GroupId $script:Gid -SpId $script:Sp).Owner | Should -BeNullOrEmpty
        # the updater reads the owners only (no PIM read right, framework G5a)
        $null = Get-SISupportGroupStanding -Graph (New-G) -GroupId $script:Gid -SpId $script:Sp -OwnersOnly
        @($script:GW.Calls | Where-Object { $_ -match 'privilegedAccess' }).Count | Should -Be 0
    }
}

Describe 'removal: each standing item, then READ BACK; a refusal is a Support-app step' {
    It 'the ORDER (3.1.82 review): pending requests cancelled, then the membership (member access), then owner access, the direct owner LAST -- read back clean' {
        $pend = @{ id = 'req-1'; principalId = $script:Sp; groupId = $script:Gid; accessId = 'member'; action = 'selfActivate'; status = 'PendingApproval' }
        $g = New-G -Owners @($script:Sp) -Pim @{ assignmentSchedules = @((Row 'owner'), (Row 'member')); eligibilitySchedules = @(Row 'owner'); assignmentScheduleRequests = @($pend) }
        $r = Remove-SISupportGroupStanding -Graph $g -GroupId $script:Gid -SpId $script:Sp
        $r.Ok | Should -BeTrue; $r.State | Should -Be 'removed'
        @($script:GW.Calls | Where-Object { $_ -notmatch '^GET ' } | ForEach-Object { $_ -replace '^POST https://graph\.microsoft\.com/v1\.0/identityGovernance/privilegedAccess/group/', 'POST ' }) | Should -Be @(
            'POST assignmentScheduleRequests/req-1/cancel',
            'POST assignmentScheduleRequests adminRemove',
            'POST assignmentScheduleRequests adminRemove',
            'POST eligibilityScheduleRequests adminRemove',
            "DELETE https://graph.microsoft.com/v1.0/groups/$($script:Gid)/owners/$($script:Sp)/`$ref")
        $members = @($script:GW.Calls | Where-Object { $_ -match '^POST .*assignmentScheduleRequests adminRemove' })
        $members.Count | Should -Be 2
        ($r.Lines -join ' ') | Should -Match 'holds nothing standing on the SQL admin group \(read back\)'
        ($r.Lines -join ' ') | Should -Match 'PENDING PIM-for-Groups member request'
    }
    It '#1849 (3.1.124) every POST carries a JSON body: the cancel of a pending assignment AND eligibility request sends {} (without a body Graph answers 415)' {
        $p = { param($id) @{ id = $id; principalId = $script:Sp; groupId = $script:Gid; accessId = 'member'; action = 'selfActivate'; status = 'PendingApproval' } }
        $r = Remove-SISupportGroupStanding -Graph (New-G -Pim @{ assignmentScheduleRequests = @(& $p 'req-a'); eligibilityScheduleRequests = @(& $p 'req-e') }) -GroupId $script:Gid -SpId $script:Sp
        $r.Ok | Should -BeTrue
        @($script:GW.Calls | Where-Object { $_ -match '^POST .*/cancel$' }).Count | Should -Be 2
        @($script:GW.PostBodies) | Should -Be @('{}', '{}')
        # each seam handed to the removal adds the content type for ANY body that is not $null (an empty one too)
        foreach ($f in 'setup\Grant-SISupportAccess.ps1', 'setup\_shared\SI-SupportCutover.ps1') {
            [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)) | Should -Match 'if \(\$null -ne \$Body\) \{[^\r\n]*application/json' -Because $f
        }
    }
    It 'an assignment''s adminRemove refused falls back to selfDeactivate (PIM''s form) -- whoever calls' {
        $g = New-G -Pim @{ assignmentSchedules = @(Row 'owner') } -AdminRefuse
        $r = Remove-SISupportGroupStanding -Graph $g -GroupId $script:Gid -SpId $script:Sp
        $r.Ok | Should -BeTrue
        @($script:GW.Calls | Where-Object { $_ -match 'ScheduleRequests' -and $_ -notmatch '^GET ' }) | Should -Be @(
            'POST https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests adminRemove',
            'POST https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests selfDeactivate')
    }
    It 'refused (403): not ok, partial, ONE Support-app step per item naming the group and the service principal' {
        $r = Remove-SISupportGroupStanding -Graph (New-G -Owners @($script:Sp) -Pim @{ eligibilitySchedules = @(Row 'member') } -Refuse) -GroupId $script:Gid -SpId $script:Sp -GroupName 'grp-si-sql-admins'
        $r.Ok | Should -BeFalse; $r.State | Should -Be 'partial'
        $r.Support.Count | Should -Be 2
        @($r.Support | Where-Object { $_ -match "^remove the Support app's direct owner of grp-si-sql-admins \(group $($script:Gid), service principal $($script:Sp)\)" }).Count | Should -Be 1
        $r.Support[-1] | Should -Match 'direct owner' -Because 'the direct ownership is taken last'
    }
    It 'a read-back that cannot read = unknown, never removed' {
        $g = New-G -Owners @($script:Sp)
        $s = Get-SISupportGroupStanding -Graph $g -GroupId $script:Gid -SpId $script:Sp
        $script:GW.Fail = 'assignmentSchedules'
        $r = Remove-SISupportGroupStanding -Graph $g -GroupId $script:Gid -SpId $script:Sp -State $s -ReadBackTries 1
        $r.Ok | Should -BeFalse; $r.State | Should -Be 'unknown'
    }
}

Describe 'an install identity''s PIM membership that ends within 30 days (Invardia 2026-12-04; seen live: one ending 2027-04-05)' {
    It 'ending in 10 days = ONE Support-app step line; permanent = none; 60 days = none; no PIM schedule = none; unreadable = not known' {
        $now = [datetime]::SpecifyKind([datetime]'2026-12-05T10:00:00', [DateTimeKind]::Utc)
        $pid0 = 'cccccccc-0000-0000-0000-0000000000db'
        $x = Get-SISupportGroupMembershipExpiry -Graph (New-G -Pim @{ assignmentSchedules = @(Row 'member' '2026-12-15T10:00:00Z' $pid0) }) -GroupId $script:Gid -PrincipalId $pid0 -Name 'id-si-dbinit' -NowUtc $now -GroupName 'grp-si-sql-admins'
        $x.Line | Should -Match '^Support-app step: the PIM-for-Groups membership of id-si-dbinit in grp-si-sql-admins ENDS 2026-12-15 \(in 10 day\(s\)\) -- make it permanent'
        (Get-SISupportGroupMembershipExpiry -Graph (New-G -Pim @{ assignmentSchedules = @(Row 'member' '' $pid0) }) -GroupId $script:Gid -PrincipalId $pid0 -NowUtc $now).Line | Should -BeNullOrEmpty
        (Get-SISupportGroupMembershipExpiry -Graph (New-G -Pim @{ assignmentSchedules = @(Row 'member' '2027-02-03T10:00:00Z' $pid0) }) -GroupId $script:Gid -PrincipalId $pid0 -NowUtc $now).Line | Should -BeNullOrEmpty
        (Get-SISupportGroupMembershipExpiry -Graph (New-G) -GroupId $script:Gid -PrincipalId $pid0 -NowUtc $now).Line | Should -BeNullOrEmpty
        (Get-SISupportGroupMembershipExpiry -Graph (New-G -Fail 'assignmentSchedules') -GroupId $script:Gid -PrincipalId $pid0 -NowUtc $now).Known | Should -BeFalse
        # the live case: 2027-04-05 is not within 30 days of today, but is on 2027-03-10
        (Get-SISupportGroupMembershipExpiry -Graph (New-G -Pim @{ assignmentSchedules = @(Row 'member' '2027-04-05T00:00:00Z' $pid0) }) -GroupId $script:Gid -PrincipalId $pid0 -NowUtc ([datetime]'2027-03-10T00:00:00Z').ToUniversalTime()).Line | Should -Match 'ENDS 2027-04-05'
    }
}

Describe 'wired into every standing-access check' {
    It 'Grant-SISupportAccess reads the GROUP''s owners and PIM hold (not only the application''s owners) and removes it with -Remove' {
        $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Grant-SISupportAccess.ps1'))
        $g | Should -Match "_shared', 'SI-SupportGroupStanding\.ps1'"
        $g | Should -Match '\$gs = Get-SISupportGroupStanding -Graph \$siGsGraph -GroupId \(\[string\]\$grp\.id\) -SpId \(\[string\]\$sp\.id\)'
        $g | Should -Match '(?s)if \(\$Remove\) \{.{0,200}Remove-SISupportGroupStanding -Graph \$siGsGraph'
    }
    It 'Remove-SISupportStandingAccess (the Support app itself), the cut-over shape and the updater''s re-check use it' {
        $r = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Remove-SISupportStandingAccess.ps1'))
        $r | Should -Match 'Remove-SISupportGroupStanding -Graph \$G .{0,120}-SelfCaller'
        $r | Should -Match '\$groupStanding = Get-SISupportGroupStanding -Graph \$G'
        $c = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-SupportCutover.ps1'))
        $c | Should -Match 'AdminGroupHold'; $c | Should -Match 'Get-SISupportGroupMembershipExpiry'
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-SupportStandingUpdate.ps1'))
        $u | Should -Match 'Get-SISupportGroupStanding -Graph \$Graph -GroupId \$GroupId -SpId \$spId0 -NowUtc \$NowUtc'
    }
}
