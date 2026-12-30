#Requires -Version 7.0
<#
    The install's own container registry to admin user OFF, on every update (3.1.119).
      * the function (setup\_shared\SI-SecurityBaseline.ps1 Invoke-SIRegistryAdminConverge): what it decides, writes and says;
      * the updater's step (container\updater\Start-SIUpdater.ps1 Invoke-SIUpdaterRegistryAdminStep): log line, code, never throws;
      * the wiring: the REAL updater code calls the step on every update, and the private-registry step does not answer twice.
    Azure is a fake: no network, no sign-in.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Lib = Join-Path $script:SIRoot 'setup\_shared\SI-SecurityBaseline.ps1'
    . $script:Lib
    $script:Rg = '/subscriptions/sub-1/resourceGroups/rg-si'
    $script:RegId = "$script:Rg/providers/Microsoft.ContainerRegistry/registries/acrsix"
    $script:NoSleep = { param($s) }

    function script:New-Puller([string]$Name, [string]$Kind = 'jobs', [switch]$Password, [string]$Server = 'acrsix.azurecr.io') {
        $r = if ($Password) { [pscustomobject]@{ server = $Server; username = 'acrsix'; passwordSecretRef = 'acr-password' } } else { [pscustomobject]@{ server = $Server; identity = 'mi' } }
        [pscustomobject]@{ name = $Name; id = "$script:Rg/providers/Microsoft.App/$Kind/$Name"; properties = [pscustomobject]@{ configuration = [pscustomobject]@{ registries = @($r) } } }
    }
    # -Record*: what happens to the write of our tag. -After: what the registry reads after the change of the admin user: off | on | absent (no value) | null | throws. -AnswerLost: the PATCH
    # reaches Azure, its answer does not come back (the call throws)
    function script:New-World {
        param([object]$On = $true, [object[]]$Jobs = @((New-Puller 'caj-si-flow')), [object[]]$Apps = @((New-Puller 'ca-si-web' 'containerApps')),
              [string]$After = 'off', [switch]$PatchRefused, [string]$Refusal = 'HTTP 403: AuthorizationFailed', [switch]$AnswerLost, [hashtable]$Answer = @{},
              $Tags = ([pscustomobject]@{ costCenter = '4711' }), [switch]$RecordRefused, [switch]$RecordDropped, [switch]$RecordAnswerLost,
              [string]$MarkAfter = '')      # -MarkAfter: somebody else's record, written in the same second as the change
        $w = [pscustomobject]@{ On = $On; Patched = $false; Calls = (New-Object System.Collections.Generic.List[string]); Bodies = (New-Object System.Collections.Generic.List[string]); Arm = $null; Tags = $Tags }
        $regId = $script:RegId
        $w.Arm = {
            param($Method, $Path, $Body)
            $w.Calls.Add(('{0} {1}' -f $Method, $Path))
            foreach ($k in $Answer.Keys) { if ($Method -eq 'GET' -and $Path -like $k) { return (& $Answer[$k]) } }
            if ($Method -eq 'PATCH') {
                $text = if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Compress -Depth 5 }
                $w.Bodies.Add($text); $b = $text | ConvertFrom-Json
                if ($Path -like '*/providers/Microsoft.Resources/tags/default[?]*') {
                    if ($RecordRefused) { throw ($Refusal + "`nsecond line") }
                    if ($b.operation -cne 'Merge') { throw 'the fake knows Merge only' }
                    if (-not $RecordDropped) {
                        $m = [ordered]@{}
                        if ($w.Tags -is [System.Collections.IDictionary]) { foreach ($e in $w.Tags.GetEnumerator()) { $m[[string]$e.Key] = $e.Value } } elseif ($null -ne $w.Tags) { foreach ($e in $w.Tags.PSObject.Properties) { $m[$e.Name] = $e.Value } }
                        foreach ($e in $b.properties.tags.PSObject.Properties) { $m[$e.Name] = $e.Value }
                        $w.Tags = [pscustomobject]$m
                    }
                    if ($RecordAnswerLost) { throw 'The operation has timed out.' }
                    return $null
                }
                if ($PatchRefused) { throw ($Refusal + "`nsecond line") }
                $w.Patched = $true
                if ($After -eq 'off') { $w.On = [bool]$b.properties.adminUserEnabled }
                if ($MarkAfter) { $w.Tags = [pscustomobject]@{ 'SI-RegistryAdminUser' = $MarkAfter } }
                if ($AnswerLost) { throw 'The operation has timed out.' }
                return $null
            }
            if ($Path -like '*/jobs[?]*') { return [pscustomobject]@{ value = $Jobs } }
            if ($Path -like '*/containerApps[?]*') { return [pscustomobject]@{ value = $Apps } }
            if ($w.Patched) {
                if ($After -eq 'null') { return $null }
                if ($After -eq 'throws') { throw 'HTTP 503' }
                if ($After -eq 'absent') { return [pscustomobject]@{ id = $regId; properties = [pscustomobject]@{ loginServer = 'acrsix.azurecr.io' } } }
            }
            [pscustomobject]@{ id = $regId; name = 'acrsix'; tags = $w.Tags; properties = [pscustomobject]@{ loginServer = 'acrsix.azurecr.io'; adminUserEnabled = $w.On } }
        }.GetNewClosure()
        $w
    }
    function script:Invoke-Converge($World) { Invoke-SIRegistryAdminConverge -Arm $World.Arm -RegistryId $script:RegId -Sleep $script:NoSleep -Now $script:Day }
    # the UTC day all these runs happen on (fixed: a run over midnight must not turn a test red)
    $script:Day = [datetime]::new(2026, 12, 24, 23, 30, 0, [DateTimeKind]::Utc)
    $script:OffLine = 'container registry acrsix: the admin user was turned off and read back -- no job and no app of this installation used it; use from outside the installation is not known (recorded in the registry''s tag SI-RegistryAdminUser)'
    function script:Get-Writes($World) { @($World.Calls | Where-Object { $_ -notlike 'GET *' }) }
}

Describe 'the registry''s admin user: what one update does' -Tag 'none' {
    It 'on, and nothing pulls with its password: recorded, turned off, read back, said' {
        $w = New-World
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'off'
        Get-Writes $w | Should -Be @("PATCH $($script:RegId)/providers/Microsoft.Resources/tags/default?api-version=2021-04-01", "PATCH $($script:RegId)?api-version=2023-07-01")
        $w.Bodies[1] | Should -BeExactly '{"properties":{"adminUserEnabled":false}}'
        $w.Tags.costCenter | Should -Be '4711'
        $w.Calls[-1] | Should -BeLike 'GET *registries/acrsix*' -Because 'the change is read back'
        $r.Line | Should -Be $script:OffLine
    }
    It 'the SECOND update: already off, one line, no list read, no write; turned on again in between it is turned off again' {
        $w = New-World
        $null = Invoke-Converge $w
        $w.Calls.Clear()
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'already'
        $r.Line | Should -Be 'container registry acrsix: the admin user is off (read) -- the update''s check of 2026-12-24 found that no job and no app of this installation used it; use from outside the installation is not known'
        $w.Calls.Count | Should -Be 1
        $w.On = $true; $w.Patched = $false
        (Invoke-Converge $w).Action | Should -Be 'off'
        $w.On | Should -BeFalse
    }
    It 'a job and an app that pull with its password: left on, BOTH named, no write' {
        $w = New-World -Jobs @((New-Puller 'caj-si-flow'), (New-Puller 'caj-si-old' -Password)) -Apps @((New-Puller 'ca-si-web' 'containerApps' -Password -Server 'https://ACRSIX.azurecr.io/'))
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'kept'
        $r.Users | Should -Be @('caj-si-old', 'ca-si-web')
        $r.Line | Should -Match 'stays on -- still used to pull the image by caj-si-old, ca-si-web\. They must'
        Get-Writes $w | Should -BeNullOrEmpty
    }
    It 'a password for ANOTHER registry does not keep it on' {
        $w = New-World -Jobs @((New-Puller 'caj-si-flow'), (New-Puller 'caj-x' -Password -Server 'other.azurecr.io'))
        (Invoke-Converge $w).Action | Should -Be 'off'
    }
    It 'a password entry WITHOUT a server name could be this registry''s: left on, named, no write' {
        $w = New-World -Jobs @((New-Puller 'caj-si-flow'), (New-Puller 'caj-si-old' -Password -Server ''))
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'kept'; $r.Users | Should -Be @('caj-si-old')
        $r.Line | Should -Match 'by caj-si-old\.'
        Get-Writes $w | Should -BeNullOrEmpty
        $w.On | Should -BeTrue
    }
    It 'a password user on the SECOND page is found' {
        $p2 = New-Puller 'caj-si-old' -Password; $p1 = New-Puller 'caj-si-flow'
        $w = New-World -Answer @{
            '*/jobs[?]api-version=*' = { [pscustomobject]@{ value = @($p1); nextLink = 'https://management.azure.com/page2' } }.GetNewClosure()
            '/page2'                 = { [pscustomobject]@{ value = @($p2) } }.GetNewClosure() }
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'kept'; $r.Users | Should -Be @('caj-si-old')
        Get-Writes $w | Should -BeNullOrEmpty
    }
    It 'no container apps at all (an empty list) is a complete answer' {
        (Invoke-Converge (New-World -Apps @())).Action | Should -Be 'off'
    }
    It 'NOT CHECKED, nothing changed: <Name>' -ForEach @(
        @{ Name = 'the registry cannot be read'; What = 'the registry'; Path = '*registries/acrsix*'; Reply = { throw 'HTTP 503' } }
        @{ Name = 'the registry answer does not say whether it is on'; What = 'the registry'; Path = '*registries/acrsix*'; Reply = { [pscustomobject]@{ properties = [pscustomobject]@{ loginServer = 'acrsix.azurecr.io' } } } }
        @{ Name = 'the registry answer names no login server'; What = 'the registry'; Path = '*registries/acrsix*'; Reply = { [pscustomobject]@{ properties = [pscustomobject]@{ adminUserEnabled = $true } } } }
        @{ Name = 'the registry answer has an empty login server'; What = 'the registry'; Path = '*registries/acrsix*'; Reply = { [pscustomobject]@{ properties = [pscustomobject]@{ adminUserEnabled = $true; loginServer = ' ' } } } }
        @{ Name = 'the jobs cannot be read'; What = 'the jobs'; Path = '*/jobs[?]*'; Reply = { throw 'HTTP 403' } }
        @{ Name = 'the jobs give no answer'; What = 'the jobs'; Path = '*/jobs[?]*'; Reply = { $null } }
        @{ Name = 'the jobs answer carries no list'; What = 'the jobs'; Path = '*/jobs[?]*'; Reply = { [pscustomobject]@{ error = 'x' } } }
        @{ Name = 'a job without its configuration'; What = 'the jobs'; Path = '*/jobs[?]*'; Reply = { [pscustomobject]@{ value = @([pscustomobject]@{ name = 'caj-x'; properties = [pscustomobject]@{} }) } } }
        @{ Name = 'the apps cannot be read'; What = 'the container apps'; Path = '*/containerApps[?]*'; Reply = { throw 'HTTP 500' } }
        @{ Name = 'the apps'' next page fails'; What = 'the container apps'; Path = '*/containerApps[?]*'; Reply = { if ($args.Count -eq 0 -and -not $global:SIRAPage) { $global:SIRAPage = $true; [pscustomobject]@{ value = @(); nextLink = 'https://management.azure.com/x/containerApps?p=2' } } else { throw 'HTTP 429' } } }
        @{ Name = 'a next page that repeats'; What = 'the container apps'; Path = '*/containerApps[?]*'; Reply = { [pscustomobject]@{ value = @(); nextLink = 'https://management.azure.com/x/containerApps?p=2' } } }
        @{ Name = 'a next page at another host'; What = 'the container apps'; Path = '*/containerApps[?]*'; Reply = { [pscustomobject]@{ value = @(); nextLink = 'https://example.com/containerApps?p=2' } } }
    ) {
        $global:SIRAPage = $false
        $w = New-World -Answer @{ $Path = $Reply }
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'not-checked'
        $r.Line | Should -Match ('^container registry acrsix: the admin user was not checked -- {0} could not be read completely \(.+\)\. Nothing was changed; the next update tries again$' -f $What)
        Get-Writes $w | Should -BeNullOrEmpty
        $w.On | Should -BeTrue
    }
    It 'a registry that is not in the install''s resource group: not touched, said' {
        $w = New-World -Answer @{ '*registries/acrsix*' = { $null } }
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'not-own'
        $r.Line | Should -Be 'container registry acrsix: it is not in the install''s own resource group -- its admin user was not touched'
        Get-Writes $w | Should -BeNullOrEmpty
    }
    It 'a registry no job of the install pulls from: not touched, said' {
        $w = New-World -Jobs @((New-Puller 'caj-si-flow' -Server 'shared.azurecr.io')) -Apps @()
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'not-own'
        $r.Line | Should -Be 'container registry acrsix: no job of this install pulls its image from it -- its admin user was not touched'
        Get-Writes $w | Should -BeNullOrEmpty
    }
    It 'Azure refuses the change: said, never thrown' {
        $r = Invoke-Converge (New-World -PatchRefused)
        $r.Action | Should -Be 'refused'
        $r.Line | Should -Be 'container registry acrsix: the admin user could not be turned off (HTTP 403: AuthorizationFailed). The next update tries again'
    }
    It 'the change''s answer is lost, and the registry reads off: it IS off, said as read back' {
        $w = New-World -AnswerLost
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'off'
        $r.Line | Should -Be $script:OffLine
        @(Get-Writes $w).Count | Should -Be 2
        $w.Calls[-1] | Should -BeLike 'GET *registries/acrsix*'
    }
    It 'the change''s answer is lost, and the registry still reads on: could not be turned off' {
        $r = Invoke-Converge (New-World -AnswerLost -After 'on')
        $r.Action | Should -Be 'refused'
        $r.Line | Should -Be 'container registry acrsix: the admin user could not be turned off (The operation has timed out.). The next update tries again'
    }
    It 'the change''s answer is lost, and the registry read is <After>: not confirmed, never off and never on' -ForEach @(@{ After = 'absent' }, @{ After = 'null' }, @{ After = 'throws' }) {
        $r = Invoke-Converge (New-World -AnswerLost -After $After)
        $r.Action | Should -Be 'unconfirmed'
        $r.Line | Should -Be 'container registry acrsix: turning the admin user off is not confirmed -- the change gave an error (The operation has timed out.) and the registry could not be read after it; the next update checks again'
    }
    It 'the read-back <After>: never said as off' -ForEach @(@{ After = 'on' }, @{ After = 'absent' }, @{ After = 'null' }, @{ After = 'throws' }) {
        $r = Invoke-Converge (New-World -After $After)
        $r.Action | Should -Be 'unconfirmed'
        $r.Line | Should -Be 'container registry acrsix: the admin user was asked to be turned off, but it does not read back as off -- the next update checks again'
    }
}

Describe 'the record on the registry (the tag SI-RegistryAdminUser)' {
    It 'the record goes FIRST, as Azure''s merge of that ONE tag, read back; then the admin user, read back' {
        $w = New-World; (Invoke-Converge $w).Action | Should -Be 'off'
        $reg = "$($script:RegId)?api-version=2023-07-01"
        @($w.Calls)[-5..-1] | Should -Be @("GET $reg", "PATCH $($script:RegId)/providers/Microsoft.Resources/tags/default?api-version=2021-04-01", "GET $reg", "PATCH $reg", "GET $reg")
        @($w.Bodies) | Should -Be @('{"operation":"Merge","properties":{"tags":{"SI-RegistryAdminUser":"off by update 2026-12-24"}}}', '{"properties":{"adminUserEnabled":false}}')
    }
    It 'the ONLY tag ever sent is ours, whatever the customer''s tags are: <Name>' -ForEach @(
        @{ Name = 'named Keys, Values, Count, Item'; Json = '{"Keys":"mine","Values":"v","Count":"3","Item":"i"}' }
        @{ Name = 'one single tag'; Json = '{"costCenter":"4711"}' }
        @{ Name = 'one empty value'; Json = '{"empty":""}' }
        @{ Name = 'a time as value'; Json = '{"born":"2026-01-01T00:00:00+02:00"}' }
        @{ Name = 'letters outside ASCII'; Json = '{"ejer":"\u00c6r\u00f8 \u2603"}' }
        @{ Name = 'an empty set'; Json = '{}' }
        @{ Name = 'no tags at all'; Json = 'null' }
    ) {
        foreach ($shape in 'object', 'hashtable') {
            $w = New-World -Tags $(if ($shape -eq 'object') { $Json | ConvertFrom-Json } else { $Json | ConvertFrom-Json -AsHashtable })
            (Invoke-Converge $w).Action | Should -Be 'off' -Because $shape
            @($w.Bodies).Count | Should -Be 2
            $sent = $w.Bodies[0] | ConvertFrom-Json -AsHashtable
            $sent['operation'] | Should -BeExactly 'Merge' -Because 'Replace would take the other tags away'
            @($sent['properties']['tags'].GetEnumerator() | ForEach-Object { $_.Key }) | Should -Be @('SI-RegistryAdminUser')
            $w.Bodies[1] | Should -Not -Match 'tags'
            # support's record beside the same tags is found
            $h = $Json | ConvertFrom-Json -AsHashtable; if ($null -eq $h) { $h = @{} }; $h['SI-RegistryAdminUser'] = 'kept on by support 2026-11-02'
            $w = New-World -Tags $(if ($shape -eq 'object') { $h | ConvertTo-Json | ConvertFrom-Json } else { $h })
            (Invoke-Converge $w).Action | Should -Be 'held' -Because $shape; $w.Bodies.Count | Should -Be 0
        }
    }
    It 'kept on by support: every update leaves it on, reads no list, writes nothing, and says since when' {
        $w = New-World -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = 'kept on by support 2026-11-02' })
        foreach ($i in 1, 2) {
            $w.Calls.Clear(); $r = Invoke-Converge $w
            $r.Action | Should -Be 'held'
            $r.Line | Should -Be 'container registry acrsix: the admin user stays on, recorded as kept on by Invardia support since 2026-11-02 -- the update changes nothing while that record stands'
            $w.Calls.Count | Should -Be 1; $w.On | Should -BeTrue
        }
    }
    It 'recorded by support WHILE this update reads the lists: still left on, nothing written' {
        $w = New-World; $inner = $w.Arm
        $arm = { param($Method, $Path, $Body) if ($Path -like '*/containerApps[?]*') { $w.Tags = [pscustomobject]@{ 'SI-RegistryAdminUser' = 'kept on by support 2026-12-24' } }; & $inner $Method $Path $Body }.GetNewClosure()
        (Invoke-SIRegistryAdminConverge -Arm $arm -RegistryId $script:RegId -Sleep $script:NoSleep).Action | Should -Be 'held'
        Get-Writes $w | Should -BeNullOrEmpty
    }
    It 'any other text is no record: "<Text>" does not hold it; an "off" record while it is on is written anew' -ForEach @(
        @{ Text = 'kept on by support' }, @{ Text = 'Kept on by support 2026-11-02' }, @{ Text = 'kept on by support 2026-13-02' }, @{ Text = 'kept on by support 2026-11-02 ' }
        @{ Text = "kept on by support 2026-11-02`n" }, @{ Text = 'kept on by support 02-11-2026' }, @{ Text = 'kept on by update 2026-11-02' }, @{ Text = 'on' }, @{ Text = '' }
        @{ Text = 'off by update 2026-11-02' }, @{ Text = 'off by support 2026-11-02' }
    ) {
        $w = New-World -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = $Text })
        (Invoke-Converge $w).Action | Should -Be 'off'
        $w.Tags.'SI-RegistryAdminUser' | Should -BeExactly 'off by update 2026-12-24'
        # the private-registry step reads the same record the same way
        . (Join-Path $script:SIRoot 'setup\_shared\SI-PrivateNetwork.ps1')
        Test-SIPnRegistryAdminHeld ([pscustomobject]@{ tags = [pscustomobject]@{ 'SI-RegistryAdminUser' = $Text } }) | Should -BeFalse
        Test-SIPnRegistryAdminHeld ([pscustomobject]@{ tags = [pscustomobject]@{ 'SI-RegistryAdminUser' = 'kept on by support 2026-11-02' } }) | Should -BeTrue
    }
    It 'off already: never "off since"; what the update''s check found, with its date, only for the update''s own record (<Text>)' -ForEach @(
        @{ Text = 'off by update 2026-11-02'; Says = ' -- the update''s check of 2026-11-02 found that no job and no app of this installation used it; use from outside the installation is not known' }
        @{ Text = 'off by support 2026-11-02'; Says = '' }
        @{ Text = 'kept on by support 2026-11-02'; Says = ', but recorded as kept on by Invardia support since 2026-11-02' }
        @{ Text = 'x'; Says = '' }
    ) {
        $w = New-World -On $false -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = $Text })
        $r = Invoke-Converge $w
        $r.Action | Should -Be 'already'; $r.Line | Should -BeExactly ('container registry acrsix: the admin user is off (read)' + $Says)
        Get-Writes $w | Should -BeNullOrEmpty
    }
    It 'the record cannot be written: NOTHING is turned off, and the line says so (<Name>)' -ForEach @(
        @{ Name = 'refused'; World = { New-World -RecordRefused }; Says = 'its record could not be written first, the tag SI-RegistryAdminUser on the registry (HTTP 403: AuthorizationFailed)' }
        @{ Name = 'an Azure policy'; World = { New-World -RecordRefused -Refusal 'HTTP 403: RequestDisallowedByPolicy: Resource ''acrsix'' was disallowed by policy.' }; Says = 'an Azure policy refused its record, the tag SI-RegistryAdminUser on the registry (HTTP 403: RequestDisallowedByPolicy: Resource ''acrsix'' was disallowed by policy.)' }
        @{ Name = 'it does not read back'; World = { New-World -RecordDropped }; Says = 'its record could not be written first, the tag SI-RegistryAdminUser on the registry (it does not read back)' }
    ) {
        $w = & $World; $r = Invoke-Converge $w
        $r.Action | Should -Be 'refused'
        $r.Line | Should -BeExactly ('container registry acrsix: the admin user was left on -- {0}. Nothing was turned off; the next update tries again' -f $Says)
        $w.On | Should -BeTrue
        @(Get-Writes $w | Where-Object { $_ -notlike '*/tags/default*' }) | Should -BeNullOrEmpty
    }
    It 'the record''s answer is lost but it is there: the change goes on' {
        $w = New-World -RecordAnswerLost
        (Invoke-Converge $w).Action | Should -Be 'off'; $w.On | Should -BeFalse
    }
    It '3.1.121: support and the update in the same seconds: the record that is there after the change is said, never passed over' {
        $w = New-World -MarkAfter 'kept on by support 2026-12-24'; $r = Invoke-Converge $w
        $r.Action | Should -Be 'other-record'
        $r.Line | Should -Be 'container registry acrsix: the admin user was turned off and read back, but its record was changed at the same time and now says kept on by Invardia support since 2026-12-24 (the tag SI-RegistryAdminUser on the registry). When it is needed, support turns it on again'
        # support's change came last: it is on, with support's record
        $r = Invoke-Converge (New-World -After 'on' -MarkAfter 'kept on by support 2026-12-24')
        $r.Action | Should -Be 'held'; $r.Line | Should -Match 'recorded as kept on by Invardia support since 2026-12-24'
        # the support script's own line says it too, both ways; without another record it reads as before
        $x = Set-SIRegistryAdminRecorded -Arm (New-World -On $false -MarkAfter 'off by update 2026-12-24').Arm -RegistryId $script:RegId -Enabled $true -MarkText 'kept on by support 2026-12-24' -Sleep $script:NoSleep
        $x.Ok | Should -BeTrue; $x.Other | Should -Be 'off by update 2026-12-24'; $x.Line | Should -Match 'BUT its record was changed at the same time.*now reads "off by update 2026-12-24"'
        $x = Set-SIRegistryAdminRecorded -Arm (New-World).Arm -RegistryId $script:RegId -Enabled $false -MarkText 'off by support 2026-12-24' -Sleep $script:NoSleep
        $x.Other | Should -Be ''; $x.Line | Should -Match 'recorded on the registry as "off by support 2026-12-24"'
    }
    It '3.1.121: a refused change leaves its record; when a person turns the user off later, no line says since when it is off' {
        $w = New-World -PatchRefused; (Invoke-Converge $w).Action | Should -Be 'refused'
        $w.On = $false
        (Invoke-Converge $w).Line | Should -Not -Match 'since|used it then'
    }
    It 'the read-back ends within 2 minutes in all, each read told what it may take: <Name>' -ForEach @(
        @{ Name = 'every read takes all it may'; Fails = $true; Takes = 'all'; Reads = @(30, 30, 30, 15) }
        @{ Name = 'slow answers that disagree'; Fails = $false; Takes = 20; Reads = @(30, 30, 30, 30, 20) }
        @{ Name = 'quick failures are tried to the end'; Fails = $true; Takes = 0; Reads = @(30, 30, 30, 30, 30, 30) }
    ) {
        $c = @{ T = 0.0; Told = @() }
        $arm = { param($Method, $Path, $Body, $Seconds) $c.Told += $Seconds; $c.T += $(if ($Takes -eq 'all') { $Seconds } else { [Math]::Min($Takes, $Seconds) }); if ($Fails) { throw 'timed out' }; [pscustomobject]@{ properties = [pscustomobject]@{ adminUserEnabled = $true } } }.GetNewClosure()
        $b = Read-SIRegistryAdminBack -Arm $arm -Path '/x' -Enabled $false -Sleep { param($s) $c.T += $s }.GetNewClosure() -Clock { $c.T }.GetNewClosure()
        $c.Told | Should -Be $Reads
        $c.T | Should -BeLessOrEqual 120
        if ($Fails) { $b.On | Should -BeNullOrEmpty } else { $b.On | Should -BeTrue }
    }
}

Describe 'the updater''s step (Invoke-SIUpdaterRegistryAdminStep)' {
    BeforeAll {
        $script:Src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseInput($script:Src, [ref]$null, [ref]$null)
        $fn = $script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIUpdaterRegistryAdminStep' }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
        function script:Write-UpdLog([string]$m) { $script:UpdLog.Add($m) }
        function script:Add-SIUpdaterFailureIf($Step, $Text, $Code) { $script:Reported.Add([pscustomobject]@{ Step = $Step; Text = $Text; Code = $Code }) }
        function script:Invoke-Step($World, [string]$Acr = 'acrsix', [string]$LibFile = $script:Lib) {
            $script:UpdLog = New-Object System.Collections.Generic.List[string]; $script:Reported = New-Object System.Collections.Generic.List[object]
            Invoke-SIUpdaterRegistryAdminStep -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -AcrName $Acr -Arm $World.Arm -Lib $LibFile -Sleep $script:NoSleep
        }
    }
    AfterAll { $global:SI_UpdaterCheckNote = $null; $global:SIRAPage = $null }
    It 'turned off, already off and not the install''s own: one plain line, nothing on the run report' {
        $w = New-World
        (Invoke-Step $w).Action | Should -Be 'off'
        $w.Calls[0] | Should -Be "GET $($script:RegId)?api-version=2023-07-01"
        $script:UpdLog.Count | Should -Be 1; $script:UpdLog[0] | Should -Match '^container registry acrsix: the admin user was turned off and read back'
        $script:Reported.Count | Should -Be 0
        (Invoke-Step $w).Action | Should -Be 'already'
        $script:UpdLog.Count | Should -Be 1; $script:UpdLog[0] | Should -Match '^container registry acrsix: the admin user is off \(read\) -- the update''s check of \d{4}-\d\d-\d\d found '
        $script:Reported.Count | Should -Be 0
        (Invoke-Step (New-World -Answer @{ '*registries/acrsix*' = { $null } })).Action | Should -Be 'not-own'
        $script:UpdLog[0] | Should -Not -Match 'WARNING'; $script:Reported.Count | Should -Be 0
    }
    It '<Action>: one WARNING line and one si-upd-0832 on the run report, with the same words' -ForEach @(
        @{ Action = 'kept' }, @{ Action = 'held' }, @{ Action = 'not-checked' }, @{ Action = 'refused' }, @{ Action = 'unconfirmed' }, @{ Action = 'other-record' }
    ) {
        $w = switch ($Action) {
            'kept' { New-World -Jobs @((New-Puller 'caj-si-old' -Password)) }
            'held' { New-World -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = 'kept on by support 2026-11-02' }) }
            'not-checked' { New-World -Answer @{ '*/jobs[?]*' = { $null } } }
            'refused' { New-World -PatchRefused }
            'unconfirmed' { New-World -After 'on' }
            'other-record' { New-World -MarkAfter 'kept on by support 2026-12-24' }
        }
        $r = Invoke-Step $w
        $r.Action | Should -Be $Action
        $script:UpdLog | Should -Be @(('WARNING: {0} (si-upd-0832)' -f $r.Line))
        $script:Reported.Count | Should -Be 1
        $script:Reported[0].Step | Should -Be 'settings'; $script:Reported[0].Code | Should -Be 'si-upd-0832'; $script:Reported[0].Text | Should -Be $r.Line
    }
    It 'no registry named, or the library missing: NOT CHECKED, said with the code, nothing asked, never thrown' {
        $w = New-World
        { $null = Invoke-Step $w -Acr '' } | Should -Not -Throw
        $script:UpdLog[0] | Should -Match '^WARNING: container registry: the admin user was not checked \(the updater job names no container registry\)\. Nothing was changed'
        $script:Reported[0].Code | Should -Be 'si-upd-0832'
        { $null = Invoke-Step $w -LibFile (Join-Path $TestDrive 'none.ps1') } | Should -Not -Throw
        $script:UpdLog[0] | Should -Match 'was not checked \(the release''s security-baseline file is missing\)'
        $w.Calls.Count | Should -Be 0
    }
    It 'off and turned off are kept for the update''s run report; a warning, or a registry that is not its own, is not' {
        $w = New-World
        $r = Invoke-Step $w; $global:SI_UpdaterCheckNote | Should -Be $r.Line; $r.Action | Should -Be 'off'
        $r = Invoke-Step $w; $global:SI_UpdaterCheckNote | Should -Match 'the admin user is off \(read\) -- the update''s check of '; $global:SI_UpdaterCheckNote | Should -Be $r.Line
        $null = Invoke-Step (New-World -PatchRefused); $global:SI_UpdaterCheckNote | Should -Be ''
        $null = Invoke-Step $w; $null = Invoke-Step (New-World -Answer @{ '*registries/acrsix*' = { $null } }); $global:SI_UpdaterCheckNote | Should -Be ''
    }
    It 'EVERY line the step can say comes out of the run report''s redaction unchanged, names included' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-Telemetry.ps1')
        . (Join-Path $script:SIRoot 'engine\_shared\AitUplink.ps1')
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterRunTrack.ps1')
        # the redaction is the real one: it does take a value named after the word
        ConvertTo-AitUplinkRedacted -Text 'its password: caj-si-old' | Should -Not -Match 'caj-si-old'
        ConvertTo-SITelemetryErrorText -Text 'its password: caj-si-old' | Should -Not -Match 'caj-si-old'
        $old = New-Puller 'caj-si-old' -Password; $web = New-Puller 'ca-si-web' 'containerApps' -Password
        $worlds = @(
            @{ W = (New-World); Action = 'off' }
            @{ W = (New-World -On $false); Action = 'already' }
            @{ W = (New-World -On $false -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = 'off by update 2026-12-24' })); Action = 'already'; Names = @('2026-12-24') }
            @{ W = (New-World -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = 'kept on by support 2026-11-02' })); Action = 'held'; Names = @('2026-11-02') }
            @{ W = (New-World -On $false -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = 'off by support 2026-11-02' })); Action = 'already' }
            @{ W = (New-World -On $false -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = 'kept on by support 2026-11-02' })); Action = 'already'; Names = @('2026-11-02') }
            @{ W = (New-World -RecordRefused -Refusal 'HTTP 403: RequestDisallowedByPolicy: x'); Action = 'refused'; Names = @('SI-RegistryAdminUser') }
            @{ W = (New-World -RecordDropped); Action = 'refused'; Names = @('SI-RegistryAdminUser') }
            @{ W = (New-World -Jobs @($old)); Action = 'kept'; Names = @('caj-si-old') }
            @{ W = (New-World -Jobs @($old) -Apps @($web)); Action = 'kept'; Names = @('caj-si-old', 'ca-si-web') }
            @{ W = (New-World -Answer @{ '*registries/acrsix*' = { $null } }); Action = 'not-own' }
            @{ W = (New-World -Jobs @((New-Puller 'caj-si-flow' -Server 'shared.azurecr.io')) -Apps @()); Action = 'not-own' }
            @{ W = (New-World -Answer @{ '*registries/acrsix*' = { throw 'HTTP 503' } }); Action = 'not-checked' }
            @{ W = (New-World -Answer @{ '*/jobs[?]*' = { $null } }); Action = 'not-checked' }
            @{ W = (New-World -Answer @{ '*/containerApps[?]*' = { throw 'HTTP 403' } }); Action = 'not-checked' }
            @{ W = (New-World -PatchRefused); Action = 'refused' }
            @{ W = (New-World -After 'on'); Action = 'unconfirmed' }
            @{ W = (New-World -AnswerLost -After 'null'); Action = 'unconfirmed' }
            @{ W = (New-World -MarkAfter 'kept on by support 2026-11-02'); Action = 'other-record'; Names = @('2026-11-02', 'SI-RegistryAdminUser') }
            @{ W = (New-World -MarkAfter 'x'); Action = 'other-record'; Names = @('SI-RegistryAdminUser') }
        )
        $said = New-Object System.Collections.Generic.List[string]
        foreach ($x in $worlds) {
            $r = Invoke-Step $x.W
            $r.Action | Should -Be $x.Action
            foreach ($n in @($x.Names | Where-Object { $_ })) { $r.Line | Should -Match ([regex]::Escape($n)) }
            $said.Add($r.Line); foreach ($l in $script:UpdLog) { $said.Add($l) }; foreach ($t in $script:Reported) { $said.Add($t.Text) }
        }
        $null = Invoke-Step (New-World) -Acr ''
        foreach ($t in $script:Reported) { $said.Add($t.Text) }
        $null = Invoke-Step (New-World) -LibFile (Join-Path $TestDrive 'none.ps1')
        foreach ($t in $script:Reported) { $said.Add($t.Text) }
        foreach ($s in $said) {
            ConvertTo-AitUplinkRedacted -Text $s | Should -BeExactly $s
            ConvertTo-SITelemetryErrorText -Text $s | Should -BeExactly $s
            $s | Should -Not -Match '(?i)\b(none|nobody)\b'
        }
        # the two neutral lines are the ones sent as the update track's message (300 characters at most, the longest name too)
        foreach ($w in (New-World), (New-World -On $false -Tags ([pscustomobject]@{ 'SI-RegistryAdminUser' = 'off by update 2026-12-24' }))) {
            $l = (Invoke-Step $w).Line; $l | Should -Match 'of this installation used it'; $l | Should -Match 'use from outside the installation is not known'
            ConvertTo-SIUpdateTrackMessage -Text $l | Should -BeExactly $l
            ($l.Length - 'acrsix'.Length + 50) | Should -BeLessOrEqual 300
        }
        # nothing the function can say is missing above: one line per place that returns one (rows beside their places: 'already' +3, 'kept' +1, 'not-checked' +2, the record's refusal +1; 'held' has three places, one row; 'other-record' one, two rows)
        $fn = ([System.Management.Automation.Language.Parser]::ParseFile($script:Lib, [ref]$null, [ref]$null)).Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIRegistryAdminConverge' }, $true)
        $places = @($fn.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.CommandElements[0].Extent.Text -eq '$done' }, $true))
        $places.Count | Should -Be ($worlds.Count - 6) -Because 'a new line needs its own row here'
        (@($places | ForEach-Object { $_.CommandElements[1].Value } | Sort-Object -Unique) -join ',') | Should -Be (@($worlds.Action | Sort-Object -Unique) -join ',')
    }
    It 'without a seam it calls Azure itself: the method, the address, the body and "not found is an answer" on reads only' {
        foreach ($f in @{ File = 'container\updater\Start-SIUpdater.ps1'; Name = 'Invoke-SIUpdaterArm' }, @{ File = 'setup\_shared\SI-UpdateRest.ps1'; Name = 'Get-SIArmUri' }) {
            $a = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot $f.File), [ref]$null, [ref]$null)
            $d = $a.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $f.Name }, $true)
            . ([scriptblock]::Create($d.Extent.Text))
        }
        $script:SIUpdaterArmApi = '2000-01-01'
        $script:Sent = New-Object System.Collections.Generic.List[object]; $script:Wld = New-World
        function Get-SIUpdaterRest { 'rest' }
        $script:Bound = @(); $script:Written = @()
        function Invoke-SIAzRestRequest { param($Method, $Uri, $Audience, $Body, $TimeoutSec, $MaxAttempts, $AllowStatus, $What)
            $script:Bound += "$Method $Uri $TimeoutSec $MaxAttempts"
            if ($Method -eq 'PATCH') { $script:Written += $Body; $null = & $script:Wld.Arm $Method ($Uri -replace '^https://management\.azure\.com', '') $Body; return [pscustomobject]@{ StatusCode = 200; Content = '' } }
            [pscustomobject]@{ Content = (& $script:Wld.Arm $Method ($Uri -replace '^https://management\.azure\.com', '') $null | ConvertTo-Json -Depth 6) }
        }
        function Invoke-SIRestJson { param($Rest, $Method, $Uri, $Body, [switch]$AllowNotFound, $Headers)
            $script:Sent.Add([pscustomobject]@{ Rest = $Rest; Method = $Method; Uri = $Uri; Body = $Body; AllowNotFound = [bool]$AllowNotFound })
            $b = if ($Body) { $Body | ConvertFrom-Json }
            & $script:Wld.Arm $Method ($Uri -replace '^https://management\.azure\.com', '') $b
        }
        $script:UpdLog = New-Object System.Collections.Generic.List[string]; $script:Reported = New-Object System.Collections.Generic.List[object]
        $r = Invoke-SIUpdaterRegistryAdminStep -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -AcrName 'acrsix' -Lib $script:Lib -Sleep $script:NoSleep
        $r.Action | Should -Be 'off'
        $reg = "https://management.azure.com$($script:RegId)?api-version=2023-07-01"
        @($script:Sent | ForEach-Object { '{0} {1}' -f $_.Method, $_.Uri }) | Should -Be @(
            "GET $reg"
            "GET https://management.azure.com$($script:Rg)/providers/Microsoft.App/jobs?api-version=2025-07-01"
            "GET https://management.azure.com$($script:Rg)/providers/Microsoft.App/containerApps?api-version=2025-07-01"
            "GET $reg")
        $script:Bound | Should -Be @("PATCH https://management.azure.com$($script:RegId)/providers/Microsoft.Resources/tags/default?api-version=2021-04-01 60 2", "GET $reg 30 1", "PATCH $reg 60 2", "GET $reg 30 1") -Because 'each change has its own limit and is read back, one try within its seconds'
        $script:Written[0] | Should -Match '\A\{"operation":"Merge","properties":\{"tags":\{"SI-RegistryAdminUser":"off by update \d{4}-\d\d-\d\d"\}\}\}\z'
        $script:Written[1] | Should -BeExactly '{"properties":{"adminUserEnabled":false}}'
        @($script:Sent | Where-Object { $_.Method -eq 'GET' -and -not $_.AllowNotFound }).Count | Should -Be 0
        @($script:Sent | Where-Object { $_.Method -eq 'GET' -and $_.Body }).Count | Should -Be 0
    }
    It 'without a seam, a read-back is ONE try that ends within its seconds, a write two; every other call keeps the usual client' {
        $fn = $script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIUpdaterRegistryAdminStep' }, $true)
        $arm = $fn.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$Arm' }, $true)
        . ([scriptblock]::Create($arm.Extent.Text))
        $script:Usual = 0; $script:Bound = $null
        function Invoke-SIUpdaterArm { $script:Usual++ }
        function Invoke-SIAzRestRequest { param($Method, $Uri, $Audience, $TimeoutSec, $MaxAttempts, $What) $script:Bound = "$Method $Uri $Audience $TimeoutSec $MaxAttempts"; [pscustomobject]@{ Content = '{"properties":{"adminUserEnabled":false}}' } }
        (& $Arm 'GET' '/x?api-version=1' $null 17).properties.adminUserEnabled | Should -BeFalse
        $script:Bound | Should -Be 'GET https://management.azure.com/x?api-version=1 Arm 17 1'
        $script:Usual | Should -Be 0
        $null = & $Arm 'GET' '/x' $null; $null = & $Arm 'PATCH' '/x' @{}; $script:Usual | Should -Be 2
        # 3.1.121: a write with a limit = two tries within it; a refusal, "not found" too, is an error in the usual words
        . (Join-Path $script:SIRoot 'setup\_shared\SI-UpdateRest.ps1')
        $script:Code = 200
        function Invoke-SIAzRestRequest { param($Method, $Uri, $Audience, $Body, $TimeoutSec, $MaxAttempts, [int[]]$AllowStatus, $What) $script:Bound = "$Method $Uri $TimeoutSec $MaxAttempts $Body"; if ($script:Code -ge 400 -and $AllowStatus -notcontains $script:Code) { throw 'not taken back' }; [pscustomobject]@{ StatusCode = $script:Code; Content = '{"error":{"code":"Some","message":"why"}}' } }
        & $Arm 'PATCH' '/x?api-version=1' @{ a = 1 } 60 | Should -BeNullOrEmpty
        $script:Bound | Should -Be 'PATCH https://management.azure.com/x?api-version=1 60 2 {"a":1}'
        foreach ($c in 403, 404, 409) { $script:Code = $c; { & $Arm 'PATCH' '/x?api-version=1' @{} 60 } | Should -Throw "PATCH /x failed: HTTP ${c}: Some: why" }
        $script:Usual | Should -Be 2
        # the client takes these names
        $a = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1'), [ref]$null, [ref]$null)
        $c = $a.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIAzRestRequest' }, $true)
        $names = @($c.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($p in 'Method', 'Uri', 'Audience', 'Body', 'TimeoutSec', 'MaxAttempts', 'AllowStatus', 'What') { $names | Should -Contain $p }
    }
}

Describe 'WIRING' {
    BeforeAll {
        $script:Src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseInput($script:Src, [ref]$null, [ref]$null)
    }
    It 'the updater''s main run calls the step once, unconditionally, after apply-settings and before the force / post-roll / release parts' {
        $core = $script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIUpdaterCore' }, $true)
        $calls = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-SIUpdaterRegistryAdminStep' }, $true))
        $calls.Count | Should -Be 1
        $c = $calls[0]
        $c.Extent.StartOffset | Should -BeGreaterThan $core.Extent.StartOffset
        $c.Extent.EndOffset | Should -BeLessThan $core.Extent.EndOffset
        $p = $c.Parent
        while ($p -and $p -ne $core) { $p | Should -Not -BeOfType ([System.Management.Automation.Language.IfStatementAst]); $p = $p.Parent }
        $c.Extent.Text | Should -Be 'Invoke-SIUpdaterRegistryAdminStep -SubscriptionId $sub -ResourceGroup $rg -AcrName $acrName'
        $apply = $script:Src.IndexOf("Write-UpdLog 'apply-settings run: the settings handed over in the web app were applied -- nothing else runs'")
        $apply | Should -BeGreaterThan 0
        $c.Extent.StartOffset | Should -BeGreaterThan $apply
        $c.Extent.StartOffset | Should -BeLessThan $script:Src.IndexOf('$rcForce = Invoke-SIUpdaterForceRun')
        $c.Extent.StartOffset | Should -BeLessThan $script:Src.IndexOf('$rcInvardia = (Invoke-SIUpdaterFromInvardia')
    }
    It 'si-upd-0832 is a known code, opens no ticket, and is a warning -- never why an update failed' {
        $cat = @([IO.File]::ReadAllText((Join-Path $script:SIRoot 'data-model\errors.locked.json')) | ConvertFrom-Json)
        $e = @($cat | Where-Object code -eq 'si-upd-0832')
        $e.Count | Should -Be 1
        $e[0].opensTicket | Should -BeFalse
        # its text becomes a public page: neutral in every field, in both copies
        ($e[0] | ConvertTo-Json -Depth 8) | Should -Not -Match '(?i)regist(ry|ries)|admin|password|credential|container|\bACR\b|image'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json')) | Should -BeExactly ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'data-model\errors.locked.json')))
        . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1')
        $script:SIUpdaterWarningRecords.Codes | Should -Contain 'si-upd-0832'
    }
    It 'the release''s private-registry step (its own statement, run here) always leaves the admin user to the updater''s step' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'), [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-SIUpdatePrivateRegistry' }, $true))
        $calls.Count | Should -Be 1
        $script:Told1b = New-Object System.Collections.Generic.List[object]
        function Invoke-SIUpdatePrivateRegistry { param([scriptblock]$Arm, [string]$ResourceGroupId, [string]$RegistryId, [switch]$AdminHandled) $script:Told1b.Add([pscustomobject]@{ Registry = $RegistryId; AdminHandled = [bool]$AdminHandled }) }
        $sub = 'sub-1'; $pnArm = { }; $acr = [pscustomobject]@{ Id = $script:RegId; ResourceGroup = 'rg-si' }
        . ([scriptblock]::Create($calls[0].Extent.Text))
        $script:Told1b.Count | Should -Be 1
        $script:Told1b[0].AdminHandled | Should -BeTrue; $script:Told1b[0].Registry | Should -Be $script:RegId
        . (Join-Path $script:SIRoot 'setup\_shared\SI-PrivateNetwork.ps1')
        (Get-Item function:Invoke-SIUpdatePrivateRegistry).Parameters.Keys | Should -Contain 'AdminHandled'
    }
    It 'started by hand at a private install, the update script says that the updater''s next run handles it; inside the updater it does not' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'), [ref]$null, [ref]$null)
        $ifs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses.Count -eq 1 -and $n.Clauses[0].Item2.Extent.Text -match 'is not handled in a run started by hand' }, $true))
        $inner = $ifs | Sort-Object { $_.Extent.Text.Length } | Select-Object -First 1
        $outer = @($ifs | Where-Object { $_.Clauses[0].Item1.Extent.Text -eq '$pr.Private' }); $outer.Count | Should -Be 1 -Because 'only at a private install: a public one has no such step'
        $script:Told = New-Object System.Collections.Generic.List[string]
        function Info($m) { $script:Told.Add($m) }
        & { function Get-Command { }; . ([scriptblock]::Create($inner.Extent.Text)) }
        $script:Told | Should -Be @('the registry''s admin user is not handled in a run started by hand: the updater''s next run does it')
        $script:Told.Clear()
        & { function Write-UpdLog { }; . ([scriptblock]::Create($inner.Extent.Text)) }
        $script:Told.Count | Should -Be 0
    }
    It 'no setup script turns the admin user on at a registry that exists already' {
        $b = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'Bootstrap-ContainerAppJob.ps1'))
        @([regex]::Matches($b, '-AdminEnabled \$true')).Count | Should -Be 1
        $b | Should -Match '(?s)-AdminEnabled \$true -SubscriptionId \$subId\s+\$acrCreatedNow = \$true'
    }
}
