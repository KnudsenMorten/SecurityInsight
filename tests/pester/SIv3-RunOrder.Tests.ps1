#Requires -Version 5.1
<#
    3.1.129 -- A FULL RUN INVARDIA SUPPORT ORDERS (engine\_shared\SI-RunOrder.ps1). The order comes in the answers the heartbeat job
    reads every 15 minutes. What must hold: only the signed bytes count, for this product and this installation; each id is taken once; it becomes one row of the install's own
    queue, never a second one beside a full run that waits; what became of it is said (waiting, started, refused and why) and answered to Invardia once; its
    time ends; nothing is taken at support level None. The database part runs on a real SQL Server (SI_TEST_LOCALSQL).
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL }

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-RunOrder.ps1')
    . (Join-Path $script:Root 'engine\_shared\SI-ForceUpdate.ps1'); . (Join-Path $script:Root 'engine\_shared\SI-SignedRequests.ps1')
    $script:Env0 = '11111111-2222-3333-4444-555555555555'
    $script:Rsa = [System.Security.Cryptography.RSA]::Create(2048); $script:Other = [System.Security.Cryptography.RSA]::Create(2048)
    $rp = $script:Rsa.ExportParameters($false)
    $script:Trusted = @(ConvertFrom-SIInvardiaKeyEntry -Entry ([pscustomobject]@{ keyId = 'k1'; jwk = [pscustomobject]@{ kty = 'RSA'; n = [Convert]::ToBase64String($rp.Modulus).TrimEnd('=').Replace('+', '-').Replace('/', '_'); e = 'AQAB' } }))
    $script:Ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/api/uplink/v1/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'; Edition = 'pro'; Ring = 0 }
    function script:Id([int]$N) { 'aaaaaaaa-0000-4000-8000-{0:d12}' -f $N }
    # the runNow object as Invardia signs it. -Set: other signed fields; -Beside: other readable fields beside them
    function script:Offer([int]$N = 1, [double]$AgeMinutes = 5, [double]$LeftMinutes = 600, [hashtable]$Set = @{}, [hashtable]$Beside = @{}, $Signer = $script:Rsa, [string]$KeyId = 'k1') {
        $now = [datetime]::UtcNow; $z = { param($m) $now.AddMinutes($m).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        $d = [ordered]@{ schema = 'invardia.run-now/1'; id = (Id $N); environmentId = $script:Env0; product = 'securityinsight'; runType = 'full'; orderedBy = 'Invardia (the owner)'; orderedAt = (& $z (-$AgeMinutes)); expiresAt = (& $z $LeftMinutes) }
        foreach ($k in $Set.Keys) { if ($null -eq $Set[$k]) { $d.Remove($k) } else { $d[$k] = $Set[$k] } }
        $raw = [Text.Encoding]::UTF8.GetBytes(($d | ConvertTo-Json -Compress))
        $r = [ordered]@{ id = $d.id; runType = $d.runType; orderedBy = $d.orderedBy; orderedAt = $d.orderedAt; expiresAt = $d.expiresAt; orderB64 = [Convert]::ToBase64String($raw)
                         signature = [Convert]::ToBase64String($Signer.SignData($raw, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)); keyId = $KeyId }
        foreach ($k in $Beside.Keys) { $r[$k] = $Beside[$k] }
        [pscustomobject]$r
    }
    function script:ReadOrder($Offered, $Env = $script:Env0) { ConvertFrom-SIRunOrder -Offered $Offered -TrustedKeys $script:Trusted -EnvironmentId $Env }
    if ($env:SI_TEST_LOCALSQL) {
        $base = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Pooling=false;Database="
        $script:Db = 'siro_' + [guid]::NewGuid().ToString('N').Substring(0, 8); $script:Cs = $base + 'master'
        $script:Inv = {
            param([string]$sql, $p, [string]$mode)
            $cn = New-Object System.Data.SqlClient.SqlConnection($script:Cs); $cn.Open()
            try {
                $c = $cn.CreateCommand(); $c.CommandTimeout = 120; $c.CommandText = $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $p[$k]) } }
                if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                if ($mode -ne 'reader') { [void]$c.ExecuteNonQuery(); return }
                $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $r.GetValue($i) }; $rows.Add($h) }
                $r.Close(); return , $rows.ToArray()
            } finally { $cn.Dispose() }
        }
        & $script:Inv "CREATE DATABASE [$($script:Db)]" @{} 'nonquery'; $script:Cs = $base + $script:Db
        foreach ($b in ([IO.File]::ReadAllText((Join-Path $script:Root 'sql\si-pro-settings.sql')) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() }) { & $script:Inv $b @{} 'nonquery' }
        function script:Q([string]$Sql) { & $script:Inv $Sql @{} 'scalar' }
        function script:X([string]$Sql) { & $script:Inv $Sql @{} 'nonquery' }
        $script:Sent = New-Object System.Collections.Generic.List[object]; $script:Code = 200
        function script:Look($Offered) {
            Invoke-SIRunOrderCheck -Invoke $script:Inv -Offered $Offered -Context $script:Ctx -TrustedKeys $script:Trusted -EnvironmentId $script:Env0 -Http { param($Uri, $InstallKey, $Body)
                $script:Sent.Add([pscustomobject]@{ Uri = $Uri; Key = $InstallKey; Body = ($Body | ConvertFrom-Json) }); [pscustomobject]@{ Status = $script:Code } }
        }
    }
}

AfterAll {
    if ($script:Db -and $env:SI_TEST_LOCALSQL) {
        [System.Data.SqlClient.SqlConnection]::ClearAllPools(); $script:Cs = $script:Cs.Replace($script:Db, 'master')
        try { & $script:Inv "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]" @{} 'nonquery' } catch { }
    }
}

Describe '3.1.129 the order in Invardia''s answer' {
    It 'both answers carry it, as text and as an object; an answer without one is no order' {
        $o = Offer
        foreach ($b in ([ordered]@{ updateNow = $false; runNow = $o } | ConvertTo-Json -Depth 5 -Compress), ([ordered]@{ version = '3.1.129'; runNow = $o } | ConvertTo-Json -Depth 5 -Compress), ([pscustomobject]@{ runNow = $o })) {
            (ReadOrder (Get-SIRunOrderOffered -Body $b)).Id | Should -Be (Id 1)
        }
        foreach ($b in '{"updateNow":false}', '{"runNow":null}', '{"runNow":"full"}', '', 'busy', $null) { Get-SIRunOrderOffered -Body $b | Should -BeNullOrEmpty }
    }
    It 'read from the signed bytes: what stands beside them is never used' {
        $r = ReadOrder (Offer -Beside @{ id = (Id 9); orderedBy = 'someone'; expiresAt = '2036-01-01T00:00:00Z' })
        $r.Ok | Should -BeTrue -Because $r.Reason
        $r.Id | Should -Be (Id 1); $r.OrderedBy | Should -Be 'Invardia (the owner)'; ($r.ExpiresAt - $r.OrderedAt).TotalMinutes | Should -Be 605
        $r.OrderedAt.Kind | Should -Be 'Utc'; [Math]::Abs(([datetime]::UtcNow - $r.OrderedAt).TotalMinutes - 5) | Should -BeLessThan 1
    }
    It 'not taken: <Name>' -ForEach @(
        @{ Name = 'another installation'; Set = @{ environmentId = '99999999-2222-3333-4444-555555555555' }; Why = 'another installation' }
        @{ Name = 'another product'; Set = @{ product = 'pim4entraps' }; Why = 'another product' }
        @{ Name = 'another kind of run'; Set = @{ runType = 'stage' }; Why = 'full run' }
        @{ Name = 'another form'; Set = @{ schema = 'invardia.run-now/2' }; Why = 'another form' }
        @{ Name = 'a field too many'; Set = @{ force = 'true' }; Why = 'fields' }
        @{ Name = 'a field too few'; Set = @{ orderedBy = $null }; Why = 'fields' }
        @{ Name = 'an id with other characters'; Set = @{ id = "order'0001" }; Why = 'id' }
        @{ Name = 'valid for more than 24 hours'; Set = @{ orderedAt = '2026-12-28T15:00:00Z'; expiresAt = '2026-12-29T15:00:01Z' }; Why = 'times' }
        @{ Name = 'ends before it begins'; Set = @{ orderedAt = '2026-12-28T15:00:00Z'; expiresAt = '2026-12-28T14:00:00Z' }; Why = 'times' }) {
        $r = ReadOrder (Offer -Set $Set); $r.Ok | Should -BeFalse; $r.Reason | Should -Match $Why; $r.Id | Should -BeExactly ''
    }
    It 'not taken: signed by somebody else, with a key this release does not know, changed after it was signed, not signed, an own id that is not known' {
        (ReadOrder (Offer -Signer $script:Other)).Reason | Should -Match 'signature'
        (ReadOrder (Offer -KeyId 'k2')).Reason | Should -Match 'signature'
        (ReadOrder (Offer -Beside @{ orderB64 = (Offer -N 2).orderB64 })).Reason | Should -Match 'signature'
        (ReadOrder (Offer -Beside @{ signature = '' })).Reason | Should -Match 'signature'
        $o = ReadOrder (Offer) ''; $o.Reason | Should -Match 'own id'; $o.AnswerId | Should -BeExactly '' -Because 'a read that failed never refuses a good order'
    }
    It 'the 15-minute check hands it over from the signal and from the head call, also when no update waits' {
        $o = Offer; $body = [ordered]@{ updateNow = $false; runNow = $o } | ConvertTo-Json -Depth 5 -Compress; $head = [ordered]@{ version = '3.1.129'; runNow = $o } | ConvertTo-Json -Depth 5 -Compress
        $f = @{}; $null = Invoke-SIUpdateNowCheck -Context $script:Ctx -Enabled $true -Found $f -Sleep { } -Http { [pscustomobject]@{ Status = 200; Body = $body; ETag = ''; Error = '' } }.GetNewClosure()
        $f.RunNow.id | Should -Be (Id 1)
        $f = @{}; $u = Invoke-SIUpdateNowCheck -Context $script:Ctx -Enabled $true -Found $f -Sleep { } -Licence 'x' -InstallId '' -Http { throw 'not asked' } -HeadHttp { [pscustomobject]@{ Status = 200; Body = $head; ETag = ''; Error = '' } }.GetNewClosure()
        $f.RunNow.id | Should -Be (Id 1); $u.Started | Should -BeFalse
    }
    It 'never throws: no database, a database that fails' {
        (Invoke-SIRunOrderCheck -Offered (Offer)).Line | Should -Match 'could not be opened'
        (Invoke-SIRunOrderCheck).Line | Should -BeExactly ''
        $r = Invoke-SIRunOrderCheck -Invoke { throw 'down' } -Offered (Offer) -TrustedKeys $script:Trusted -EnvironmentId $script:Env0; $r.Changed | Should -BeFalse; $r.Line | Should -Match 'the next look tries again'
    }
    It 'Invardia says it is busy: the job does not wait, the next tick sends the answer again' {
        $n = @{ N = 0; Slept = 0 }
        $http = { param($Uri, $InstallKey, $Body) $n.N++; if ($n.N -eq 1) { [pscustomobject]@{ Status = 503; RetryAfterHeader = '3' } } else { [pscustomobject]@{ Status = 200 } } }
        $send = { Send-SIRunOrderAnswer -Context $script:Ctx -Id (Id 1) -Result 'started' -Why '' -Http $http -Sleep { param($s) $n.Slept += [int]$s } }
        & $send | Should -BeFalse; $n.N | Should -Be 1; $n.Slept | Should -Be 0
        & $send | Should -BeTrue; $n.N | Should -Be 2
    }
    It 'why new runs are held is said without a name; a hold that cannot be read is no reason (the runner asks again before it starts)' {
        Mock Read-SIForceUpdateHold { [pscustomobject]@{ Held = $false } }; Mock Get-SISignedRequestHold { [pscustomobject]@{ Hold = 'a change by a.person@contoso.example waits' } }
        Get-SIRunOrderHold -Invoke { } | Should -BeExactly 'new runs are held until a change made here is confirmed'
        Mock Get-SISignedRequestHold { throw 'down' }; Get-SIRunOrderHold -Invoke { } | Should -BeExactly ''
        Mock Read-SIForceUpdateHold { [pscustomobject]@{ Held = $true } }; Get-SIRunOrderHold -Invoke { } | Should -BeExactly 'new runs are held until an update is installed'
    }
    It 'an answer goes out only from an install with its own key that is connected' {
        Test-SIRunOrderMayAnswer -Context $script:Ctx | Should -BeTrue
        foreach ($c in @{ Mode = 'anonymous'; AccessCode = 'shared' }, @{ Mode = 'identified'; AccessCode = '' }, @{ Mode = 'identified'; AccessCode = 'k'; Connected = $false }) { Test-SIRunOrderMayAnswer -Context ([pscustomobject]$c) | Should -BeFalse }
        Test-SIRunOrderMayAnswer -Context $null | Should -BeFalse
    }
    It 'the heartbeat job looks on every tick, after the update check' {
        $t = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
        $t.IndexOf('Invoke-SIRunOrderCheck -Invoke $proInvoke') | Should -BeGreaterThan $t.IndexOf('Invoke-SIUpdateNowCheck -Invoke $proInvoke -RunStore $runStore -FullTick:$fullTick -Found $found')
    }
}

Describe '3.1.129 the order in the install''s own queue -- on a real SQL Server' -Tag 'database' {
    BeforeEach { if ($env:SI_TEST_LOCALSQL) { $script:Sent.Clear(); $script:Code = 200; X "DELETE FROM cfg.PipelineQueue; DELETE FROM cfg.InstallState WHERE Name IN (N'RunOrder', N'RunOrderRefused', N'SupportConsentPortal');" } }
    It 'one row in the queue, once; started is said once, with the run' -Skip:(-not $script:LocalSql) {
        $o = Offer
        $r = Look $o; $r.State | Should -Be 'waiting' -Because $r.Line; $r.Changed | Should -BeTrue
        [string](Q "SELECT CONCAT(Scope, N'|', Target, N'|', Trg, N'|', RequestedBy, N'|', State) FROM cfg.PipelineQueue") | Should -Be 'pipeline||manual|Invardia (the owner)|Queued'
        $script:Sent.Count | Should -Be 0 -Because 'waiting is no answer'
        $r = Look $o; $r.Changed | Should -BeFalse; $r.Line | Should -BeExactly ''
        [int](Q 'SELECT COUNT(*) FROM cfg.PipelineQueue') | Should -Be 1
        X "DISABLE TRIGGER cfg.TR_PipelineQueue_Claim ON cfg.PipelineQueue; UPDATE cfg.PipelineQueue SET State = N'Running', FlowRunId = N'r-77'; ENABLE TRIGGER cfg.TR_PipelineQueue_Claim ON cfg.PipelineQueue;"
        $r = Look $null; $r.State | Should -Be 'started'; $r.Why | Should -Be 'run r-77'; $r.Reported | Should -BeTrue
        $script:Sent.Count | Should -Be 1; $script:Sent[0].Body.result | Should -Be 'started'; $script:Sent[0].Key | Should -Be $script:Ctx.AccessCode
        $script:Sent[0].Uri | Should -Be ('https://stub.example.test/api/updates/securityinsight/run-now/' + (Id 1))
        X "UPDATE cfg.PipelineQueue SET State = N'Done' WHERE State = N'Running'"
        (Look $o).Changed | Should -BeFalse -Because 'the same order is never taken again'; $script:Sent.Count | Should -Be 1 -Because 'answered once'
        [int](Q 'SELECT COUNT(*) FROM cfg.PipelineQueue') | Should -Be 1
        (Look (Offer 3 300)).Changed | Should -BeFalse -Because 'an order older than the last one'
        (Look (Offer 2 1)).State | Should -Be 'waiting'
        [int](Q 'SELECT COUNT(*) FROM cfg.PipelineQueue') | Should -Be 2
    }
    It 'a full run that waits already serves it; when the order ends, that run stays' -Skip:(-not $script:LocalSql) {
        X "INSERT cfg.PipelineQueue (Scope, Trg, RequestedBy) VALUES (N'pipeline', N'manual', N'a person')"
        (Look (Offer)).State | Should -Be 'waiting'
        [int](Q 'SELECT COUNT(*) FROM cfg.PipelineQueue') | Should -Be 1
        X "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '$.expiresAt', N'2026-01-01T00:00:00') WHERE Name = N'RunOrder'"
        (Look $null).State | Should -Be 'refused'
        [string](Q "SELECT CONCAT(RequestedBy, N'|', State) FROM cfg.PipelineQueue") | Should -Be 'a person|Queued'
    }
    It 'the support level is set to None while it waits: its own row leaves the queue, a run of a person stays' -Skip:(-not $script:LocalSql) {
        $null = Look (Offer); X "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportConsentPortal', N'{`"level`":`"none`"}', N't')"
        $r = Look $null; $r.State | Should -Be 'refused'; $r.Why | Should -Match 'support level'
        [string](Q 'SELECT State FROM cfg.PipelineQueue') | Should -Be 'Cancelled'
        X "DELETE FROM cfg.PipelineQueue; DELETE FROM cfg.InstallState WHERE Name IN (N'RunOrder', N'SupportConsentPortal'); INSERT cfg.PipelineQueue (Scope, Trg, RequestedBy) VALUES (N'pipeline', N'manual', N'a person')"
        $null = Look (Offer 2); X "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportConsentPortal', N'{`"level`":`"none`"}', N't')"
        (Look $null).State | Should -Be 'refused'; [string](Q 'SELECT State FROM cfg.PipelineQueue') | Should -Be 'Queued'
    }
    It 'an order dated in the future does not keep the next one away; an answer that never arrives does so for a day only, and it is said' -Skip:(-not $script:LocalSql) {
        (Look (Offer 1 -60 600)).State | Should -Be 'refused'
        X "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '$.orderedAt', CONVERT(nvarchar(19), DATEADD(minute, -10, SYSUTCDATETIME()), 126)) WHERE Name = N'RunOrder' AND JSON_VALUE(Value, '$.orderedAt') <= CONVERT(nvarchar(19), DATEADD(minute, 1, SYSUTCDATETIME()), 126)"
        (Look (Offer 2 1)).Id | Should -Be (Id 2) -Because 'its own date, an hour ahead, is not kept'
        X "DELETE FROM cfg.PipelineQueue; DELETE FROM cfg.InstallState WHERE Name = N'RunOrder'"; $script:Code = 400
        (Look (Offer 1 60 -1)).Reported | Should -BeFalse
        $r = Look (Offer 2 1); $r.Id | Should -Be (Id 1); $r.Line | Should -Match 'is not taken now'
        X "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '$.expiresAt', CONVERT(nvarchar(19), DATEADD(hour, -25, SYSUTCDATETIME()), 126)) WHERE Name = N'RunOrder'"
        (Look (Offer 2 1)).Id | Should -Be (Id 2)
    }
    It 'its time ends while it waits: its own row leaves the queue, refused with the reason' -Skip:(-not $script:LocalSql) {
        $null = Look (Offer)
        X "UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, '$.expiresAt', N'2026-01-01T00:00:00') WHERE Name = N'RunOrder'"
        $r = Look $null; $r.State | Should -Be 'refused'; $r.Why | Should -Match 'could not start before its time ended'
        [string](Q 'SELECT State FROM cfg.PipelineQueue') | Should -Be 'Cancelled'
    }
    It 'refused, nothing queued: <Name>' -Skip:(-not $script:LocalSql) -ForEach @(
        @{ Name = 'its time has ended'; Age = 60; Left = -1; None = $false; Why = 'time had ended' }
        @{ Name = 'dated in the future'; Age = -60; Left = 600; None = $false; Why = 'in the future' }
        @{ Name = 'the support level is None'; Age = 5; Left = 600; None = $true; Why = 'support level' }) {
        if ($None) { X "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'SupportConsentPortal', N'{`"level`":`"none`"}', N't')" }
        $r = Look (Offer 1 $Age $Left); $r.State | Should -Be 'refused' -Because $r.Line; $r.Why | Should -Match $Why
        [int](Q 'SELECT COUNT(*) FROM cfg.PipelineQueue') | Should -Be 0
        (Look (Offer 1 $Age $Left)).Changed | Should -BeFalse
    }
    It 'an answer that did not arrive is sent again; until then no new order is taken; one Invardia has already, or does not know, is not sent again' -Skip:(-not $script:LocalSql) {
        $script:Code = 500
        (Look (Offer 1 60 -1)).Reported | Should -BeFalse; (Look $null).Reported | Should -BeFalse; $script:Sent.Count | Should -Be 2
        (Look (Offer 2 1)).Id | Should -Be (Id 1)
        $script:Code = 409; (Look $null).Reported | Should -BeTrue; $script:Sent.Count | Should -Be 4
        $script:Sent[3].Body.result | Should -Be 'refused'; $script:Sent[3].Body.why | Should -Match 'time had ended'
        $null = Look $null; $script:Sent.Count | Should -Be 4
        (Look (Offer 2 1)).State | Should -Be 'waiting'
    }
    It 'an order that does not count starts nothing and is answered refused, once: <Name>' -Skip:(-not $script:LocalSql) -ForEach @(
        @{ Name = 'signed by somebody else'; Bad = { Offer -Signer $script:Other }; Why = 'signature' }
        @{ Name = 'a changed byte'; Bad = { Offer -Beside @{ orderB64 = (Offer -N 2).orderB64 } }; Why = 'signature' }
        @{ Name = 'another installation'; Bad = { Offer -Set @{ environmentId = '99999999-2222-3333-4444-555555555555' } }; Why = 'another installation' }
        @{ Name = 'another product'; Bad = { Offer -Set @{ product = 'pim4entraps' } }; Why = 'another product' }) {
        $o = & $Bad
        $r = Look $o; $r.Changed | Should -BeFalse; $r.Line | Should -Match 'is not taken'
        [int](Q "SELECT (SELECT COUNT(*) FROM cfg.PipelineQueue) + (SELECT COUNT(*) FROM cfg.InstallState WHERE Name = N'RunOrder')") | Should -Be 0
        $script:Sent.Count | Should -Be 1; $script:Sent[0].Uri | Should -BeLike "*/run-now/$(Id 1)"; $script:Sent[0].Body.result | Should -Be 'refused'; $script:Sent[0].Body.why | Should -Match $Why
        $null = Look $o; $script:Sent.Count | Should -Be 1 -Because 'answered once'
        (Look (Offer 5 1)).State | Should -Be 'waiting' -Because 'a good order is taken all the same'
    }
    It 'a refusal that did not arrive is sent again; an id that is no id is answered nowhere' -Skip:(-not $script:LocalSql) {
        $script:Code = 500; $o = Offer -Set @{ product = 'pim4entraps' }
        $null = Look $o; $null = Look $o; $script:Sent.Count | Should -Be 2
        $script:Code = 200; $null = Look $o; $null = Look $o; $script:Sent.Count | Should -Be 3
        $script:Sent.Clear(); $null = Look (Offer -Signer $script:Other -Beside @{ id = '../head' }); $script:Sent.Count | Should -Be 0
        $null = Look (Offer -Set @{ id = 'x' } -Beside @{ id = (Id 7) }); $script:Sent.Count | Should -Be 0 -Because 'the signature counts, so only the signed id does'
    }
    It 'WHILE A RUN IS GOING it is refused with the reason, nothing is queued, and the run goes on; a runner that stopped long ago is no run' -Skip:(-not $script:LocalSql) {
        X "INSERT cfg.FlowRun (FlowRunId, Day, Trg, State, StartedUtc, HeartbeatUtc) VALUES (N'r-1', N'2026-12-29', N'schedule', N'Running', DATEADD(minute, -30, SYSUTCDATETIME()), SYSUTCDATETIME())"
        try {
            $r = Look (Offer); $r.State | Should -Be 'refused' -Because $r.Line; $r.Why | Should -BeExactly 'a run is going'; $r.Reported | Should -BeTrue
            [int](Q 'SELECT COUNT(*) FROM cfg.PipelineQueue') | Should -Be 0; [string](Q "SELECT State FROM cfg.FlowRun WHERE FlowRunId = N'r-1'") | Should -Be 'Running'
            X "UPDATE cfg.FlowRun SET HeartbeatUtc = DATEADD(hour, -2, SYSUTCDATETIME())"
            (Look (Offer 2 1)).State | Should -Be 'waiting'
        } finally { X 'DELETE FROM cfg.FlowRun' }
    }
    It 'another run starts first while it waits: refused, its own row leaves the queue; a run that started a moment ago may be its own' -Skip:(-not $script:LocalSql) {
        $null = Look (Offer)
        X "INSERT cfg.FlowRun (FlowRunId, Day, Trg, State, StartedUtc, HeartbeatUtc) VALUES (N'r-2', N'2026-12-29', N'schedule', N'Running', SYSUTCDATETIME(), SYSUTCDATETIME())"
        try {
            (Look $null).State | Should -Be 'waiting'
            X "UPDATE cfg.FlowRun SET StartedUtc = DATEADD(minute, -10, SYSUTCDATETIME())"
            $r = Look $null; $r.State | Should -Be 'refused'; $r.Why | Should -BeExactly 'a run is going'; [string](Q 'SELECT State FROM cfg.PipelineQueue') | Should -Be 'Cancelled'
        } finally { X 'DELETE FROM cfg.FlowRun' }
    }
    It 'never past a hold or an update: <Name>' -Skip:(-not $script:LocalSql) -ForEach @(
        @{ Name = 'an update is being installed'; Update = $true; Why = 'an update is being installed' }
        @{ Name = 'new runs are held for an update'; Update = $false; Why = 'new runs are held until an update is installed' }) {
        if ($Update) { X "DELETE FROM cfg.PipelineLock WHERE LockId = N'install'; INSERT cfg.PipelineLock (LockId, Holder, HeartbeatUtc) VALUES (N'install', N'caj-si-updater:u1', SYSUTCDATETIME())" }
        else { Mock Get-SIRunOrderHold { 'new runs are held until an update is installed' } }
        try { $r = Look (Offer); $r.State | Should -Be 'refused' -Because $r.Line; $r.Why | Should -BeExactly $Why; [int](Q 'SELECT COUNT(*) FROM cfg.PipelineQueue') | Should -Be 0 }
        finally { X "DELETE FROM cfg.PipelineLock WHERE LockId = N'install'" }
    }
    It 'an order older than the last one is answered refused, once' -Skip:(-not $script:LocalSql) {
        $null = Look (Offer 1 60 -1); $script:Sent.Clear(); $o = Offer 3 300
        $null = Look $o; $null = Look $o; $script:Sent.Count | Should -Be 1; $script:Sent[0].Uri | Should -BeLike "*/run-now/$(Id 3)"; $script:Sent[0].Body.why | Should -Match 'newer order'
    }
    It 'the answer about the last order arrives in the very look that brings a NEWER one: that one is never refused, the next look takes it' -Skip:(-not $script:LocalSql) {
        $script:Code = 500; (Look (Offer 1 60 -1)).Reported | Should -BeFalse
        $script:Sent.Clear(); $script:Code = 200; $b = Offer 2 1
        $r = Look $b; $r.Id | Should -Be (Id 1); $r.Reported | Should -BeTrue
        $script:Sent.Count | Should -Be 1 -Because 'only the answer about the first order'; $script:Sent[0].Uri | Should -BeLike "*/run-now/$(Id 1)"
        [string](Q "SELECT Value FROM cfg.InstallState WHERE Name = N'RunOrderRefused'") | Should -BeNullOrEmpty
        $r = Look $b; $r.Id | Should -Be (Id 2); $r.State | Should -Be 'waiting' -Because $r.Why
        $script:Sent.Count | Should -Be 1
    }
    It 'a person takes it out of the queue: refused, not queued again' -Skip:(-not $script:LocalSql) {
        $o = Offer; $null = Look $o
        X "UPDATE cfg.PipelineQueue SET State = N'Cancelled', CancelledBy = N'a person'"
        $r = Look $o; $r.State | Should -Be 'refused'; $r.Why | Should -Match 'taken out of the queue'
        (Look $o).Changed | Should -BeFalse; [int](Q "SELECT COUNT(*) FROM cfg.PipelineQueue WHERE State = N'Queued'") | Should -Be 0
    }
}
