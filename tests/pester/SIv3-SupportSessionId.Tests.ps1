#Requires -Version 5.1
<#
    Framework SUPPORT-ACCESS-1 point 3 (Invardia 1.0.1798, additive): each SupportSessions item of the heartbeat may carry
    `sessionId` -- the supportConsent.sessionId the session was opened for, a lower-case GUID. A session reported CLOSED with it
    closes Invardia's own record on the same heartbeat; a bad id is ignored there, so SI sends it only when it is exactly a
    lower-case GUID (else the key is left off).
      * the answer's supportConsent.sessionId (heartbeat answer: Get-SISupportFromAnswer; the updater's consent call:
        ConvertFrom-SISupportPortalAnswer) is read as a lower-case GUID or ''
      * the heartbeat keeps it with the newest still-open session of the install's own record (Save-SISupportSessionIdFromAnswer)
      * the record's wire (ConvertTo-SISupportSessionsWire) carries it on every item, the closed one included
    Offline: every seam is a stub.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    if (-not (Get-Command -Name Get-SISupportFromAnswer -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1') }
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SupportPortalConsent.ps1')
    $script:Sid = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
    function script:Utc([int]$Minutes) { [datetime]::UtcNow.AddMinutes($Minutes).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    function script:Open([int]$At = -1) { [pscustomobject]@{ action = 'open'; result = 'ok'; atUtc = (Utc $At); untilUtc = (Utc 480); level = 'troubleshoot'; reason = 'ticket work'; ticket = 'T-1'; openedBy = 'support@invardia.example' } }
    # the Pro database's cfg.InstallState 'SupportSessions' (read in mode scalar; written by compare and swap)
    function script:New-Store {
        $box = @{ Value = '' }
        $inv = { param($Sql, $Params, $Mode)
            if ($Sql -match 'AS Saved') { if ([string]$Params.Prev -eq [string]$box.Value) { $box.Value = [string]$Params.Value; return 1 }; return 0 }
            if ($Sql -match "SELECT ISNULL\(\(SELECT Value FROM cfg\.InstallState WHERE Name = N'SupportSessions'\)") { return $box.Value }
            $null }.GetNewClosure()
        [pscustomobject]@{ Box = $box; Invoke = $inv }
    }
}

Describe 'SUPPORT-ACCESS-1 point 3: the support session id' -Tag 'none' {
    It 'SUPPORT-ACCESS-1 point 3: a closed session carries the sessionId it was opened for (lowercase guid); a malformed id is left off' {
        # the answers: supportConsent.sessionId read as a lower-case GUID, else ''
        $a = Get-SISupportFromAnswer ([pscustomobject]@{ supportConsent = [pscustomobject]@{ level = 'troubleshoot'; sessionId = $script:Sid.ToUpperInvariant(); openedUtc = '2026-12-11T10:00:00Z' } })
        $a.SessionId | Should -BeExactly $script:Sid
        $a.SessionOpenedUtc | Should -Be '2026-12-11T10:00:00Z'
        foreach ($bad in @('not-a-guid', ('{' + $script:Sid + '}'), ($script:Sid + 'x'), '3f2504e04f8941d39a0c0305e82c3301', '', $null)) {
            (Get-SISupportFromAnswer ([pscustomobject]@{ supportConsent = [pscustomobject]@{ level = 'setup'; sessionId = $bad } })).SessionId | Should -BeExactly '' -Because "'$bad' is not a GUID"
            (ConvertFrom-SISupportPortalAnswer -Answer ([pscustomobject]@{ supportConsent = [pscustomobject]@{ level = 'setup'; sessionId = $bad } })).SessionId | Should -BeExactly ''
        }
        (ConvertFrom-SISupportPortalAnswer -Answer ([pscustomobject]@{ supportConsent = [pscustomobject]@{ level = 'setup'; sessionId = $script:Sid.ToUpperInvariant() } })).SessionId | Should -BeExactly $script:Sid

        # the record: opened, then the answer names the session (upper case in -> lower case kept), then closed
        $rec = @(Add-SISupportSessionEvent -Sessions @() -Event (Open))
        $rec = @(Add-SISupportSessionEvent -Sessions $rec -Event ([pscustomobject]@{ action = 'session'; result = 'ok'; atUtc = (Utc 0); sessionId = $script:Sid.ToUpperInvariant(); sessionOpenedUtc = (Utc -2) }))
        $rec[0].sessionId | Should -BeExactly $script:Sid
        $rec = @(Add-SISupportSessionEvent -Sessions $rec -Event ([pscustomobject]@{ action = 'close'; result = 'ok'; atUtc = (Utc 5) }))
        $rec[0].closedUtc | Should -Not -BeNullOrEmpty
        $rec[0].sessionId | Should -BeExactly $script:Sid -Because 'the closed session reports the id it was opened for'
        (ConvertTo-Json -InputObject ([object[]]$rec) -Compress) | Should -Match ('"sessionId":"' + $script:Sid + '"')

        # a malformed id: nothing is attached; a malformed id already in the record is left off the wire (the item stays)
        $open2 = @(Add-SISupportSessionEvent -Sessions @() -Event (Open))
        $same = @(Add-SISupportSessionEvent -Sessions $open2 -Event ([pscustomobject]@{ action = 'session'; result = 'ok'; atUtc = (Utc 0); sessionId = 'not-a-guid' }))
        $same[0].PSObject.Properties['sessionId'] | Should -BeNullOrEmpty
        $stored = '[{"openedUtc":"2026-12-11T10:00:00Z","untilUtc":"2026-12-11T18:00:00Z","closedUtc":"2026-12-11T11:00:00Z","level":"setup","sessionId":"NOT-A-GUID"},{"openedUtc":"2026-12-10T10:00:00Z","untilUtc":"2026-12-10T18:00:00Z","closedUtc":null,"level":"troubleshoot","sessionId":"' + $script:Sid.ToUpperInvariant() + '"}]'
        $w = @(ConvertTo-SISupportSessionsWire -Record $stored)
        $w.Count | Should -Be 2 -Because 'a bad id never drops the session itself'
        $w[0].PSObject.Properties['sessionId'] | Should -BeNullOrEmpty
        $w[1].sessionId | Should -BeExactly $script:Sid

        # the id goes only to a session still open, with no id yet, opened at or after the session's start (10 min slack)
        $old = @(Add-SISupportSessionEvent -Sessions @() -Event (Open -At -120))
        $none = @(Add-SISupportSessionEvent -Sessions $old -Event ([pscustomobject]@{ action = 'session'; result = 'ok'; atUtc = (Utc 0); sessionId = $script:Sid; sessionOpenedUtc = (Utc -30) }))
        $none[0].PSObject.Properties['sessionId'] | Should -BeNullOrEmpty -Because 'that session opened before this support session started'
        # review L-e: no readable start -> the id goes only to the ONE open session without an id; two open = nothing attached
        $one = @(Add-SISupportSessionEvent -Sessions @() -Event (Open))
        @(Add-SISupportSessionEvent -Sessions $one -Event ([pscustomobject]@{ action = 'session'; result = 'ok'; atUtc = (Utc 0); sessionId = $script:Sid }))[0].sessionId | Should -BeExactly $script:Sid
        $two = @(Add-SISupportSessionEvent -Sessions @(Add-SISupportSessionEvent -Sessions @() -Event (Open -At -5)) -Event (Open -At -1))
        $two.Count | Should -Be 2
        $amb = @(Add-SISupportSessionEvent -Sessions $two -Event ([pscustomobject]@{ action = 'session'; result = 'ok'; atUtc = (Utc 0); sessionId = $script:Sid; sessionOpenedUtc = 'not a time' }))
        @($amb | Where-Object { $_.PSObject.Properties['sessionId'] }).Count | Should -Be 0 -Because 'which of the two cannot be told'
        $twice = @(Add-SISupportSessionEvent -Sessions $rec -Event ([pscustomobject]@{ action = 'session'; result = 'ok'; atUtc = (Utc 6); sessionId = $script:Sid }))
        @($twice | Where-Object { $_.PSObject.Properties['sessionId'] }).Count | Should -Be 1 -Because 'an id on record is never given to a second session'
    }

    It 'SUPPORT-ACCESS-1 point 3 wiring: the real heartbeat path keeps the answer''s sessionId with the session and sends it on the closed SupportSessions item' {
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
            Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.91'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 1
            InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = '' }
        $sent = New-Object System.Collections.Generic.List[string]
        $sidLower = $script:Sid; $openedAt = Utc -3
        $off = @{}; foreach ($n in 'Pipeline', 'Jobs', 'Sources', 'Database', 'Update', 'Mail', 'Warnings', 'Security') { $off[$n] = $false }
        # Invardia's answer as the sender hands it back (Send-SITelemetryRecord: Get-SISupportFromAnswer's SessionId)
        $transport = { param($Record, $Endpoint, $AccessCode, $TimeoutSec)
            $sent.Add(($Record | ConvertTo-Json -Depth 8 -Compress))
            [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = ''; SupportState = 'open'; SupportLevel = 'troubleshoot'; SupportSessionId = $sidLower; SupportSessionOpenedUtc = $openedAt } }.GetNewClosure()
        $store = New-Store
        # the grant job opened a session (its record)
        (Save-SISupportSessionEvent -Invoke $store.Invoke -Event (Open)) | Should -Match 'open is recorded'
        # the heartbeat tick: its answer names the session -> kept with it (what Invoke-SIHeartbeat.ps1 runs after the tick)
        $r = Send-SIHeartbeatTick -Context $ctx -Transport $transport -Now ([datetime]::UtcNow) -HeartbeatCounts { @{} } -Collections $false -RunProgress $false -FieldSwitch $off -SupportSessionRows @([pscustomobject]@{ Value = $store.Box.Value })
        $r.Status | Should -Be 'sent'
        $r.SupportSessionId | Should -BeExactly $script:Sid
        (Save-SISupportSessionIdFromAnswer -Invoke $store.Invoke -Result $r) | Should -Match 'support session id is recorded'
        (Save-SISupportSessionIdFromAnswer -Invoke $store.Invoke -Result $r) | Should -BeNullOrEmpty -Because 'nothing changed: nothing written again'
        # the grant job closes it; the next heartbeat sends the CLOSED item with its sessionId
        (Save-SISupportSessionEvent -Invoke $store.Invoke -Event ([pscustomobject]@{ action = 'close'; result = 'ok'; atUtc = (Utc 1) })) | Should -Match 'close is recorded'
        $null = Send-SIHeartbeatTick -Context $ctx -Transport $transport -Now ([datetime]::UtcNow) -HeartbeatCounts { @{} } -Collections $false -RunProgress $false -FieldSwitch $off -SupportSessionRows @([pscustomobject]@{ Value = $store.Box.Value })
        $body = $sent[$sent.Count - 1] | ConvertFrom-Json
        $item = @($body.SupportSessions)[0]
        $item.closedUtc | Should -Not -BeNullOrEmpty
        $item.sessionId | Should -BeExactly $script:Sid
        # a malformed id in the answer: nothing kept, nothing written
        $r2 = [pscustomobject]@{ SupportSessionId = 'bad'; SupportSessionOpenedUtc = '' }
        Save-SISupportSessionIdFromAnswer -Invoke $store.Invoke -Result $r2 | Should -BeNullOrEmpty
        # the heartbeat job script runs it right after the tick -- before the extra heartbeat's exit
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
        $call = $src.IndexOf('Save-SISupportSessionIdFromAnswer -Invoke $proInvoke -Result $r', [StringComparison]::Ordinal)
        $call | Should -BeGreaterThan $src.IndexOf('$r = Send-SIHeartbeatTick', [StringComparison]::Ordinal)
        $call | Should -BeLessThan $src.IndexOf('if ($extra) { exit 0 }', [StringComparison]::Ordinal)
        # and the tick hands the answer's id on (SI-HeartbeatJob.ps1)
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')) | Should -Match "'SupportSessionId', 'SupportSessionOpenedUtc'"
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')) | Should -Match 'SupportSessionId = \$sup\.SessionId'
    }
}
