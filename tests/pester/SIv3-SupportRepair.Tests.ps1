# TEST-NEEDS: database
#Requires -Version 7.2
<#
    A REPAIR ON A SIGNED REQUEST (framework STANDING-REPAIRS-1): the support grant job takes the signed action 'repair', checks it,
    reads the resource live and does it once. What these tests keep true:
      * a good request of each kind is carried out and answered; every refusal the rule names changes nothing: a changed byte, no
        decision, a field too many, an unknown kind or op, another product's job, a job without the tag, a mark whose work still
        goes, a pinned database, a wrong size, a run that is going, a hold, a request used before, no open session of level setup;
      * the answer is the line every signed change has, the plain reason right before it, and one entry in the change log;
      * the heartbeat's Repairs holds only what can really be carried out, in Invardia's closed shape.
    The statements run on a real SQL Server too (SI_TEST_LOCALSQL).
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL }

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine/_shared/SI-SupportRepair.ps1')
    . (Join-Path $script:Root 'engine/support-grant/SI-SupportGrant.ps1')
    . (Join-Path $script:Root 'engine/_shared/SI-HeartbeatJob.ps1')
    $script:K = @{}
    foreach ($n in 'change', 'query') { $r = [System.Security.Cryptography.RSA]::Create(3072); $script:K[$n] = @{ Rsa = $r; Kid = "https://kv-test.vault.azure.net/keys/$n/0123456789abcdef"; Pem = $r.ExportSubjectPublicKeyInfoPem() } }
    # the helper's documented seam, in the scope the helper was loaded into
    function Get-SupportQueryPinnedKey {
        [ordered]@{ SupportRequestKeyId = $script:K.query.Kid; SupportRequestKeyPem = $script:K.query.Pem; SupportChangeKeyIds = @($script:K.change.Kid); SupportChangeKeyPems = @($script:K.change.Pem)
                    UpdateKeyIds = @(); UpdateKeyPems = @(); KeyFileProblem = $null }
    }
    $n0 = [datetime]::UtcNow; $script:Now = [datetime]::SpecifyKind($n0.AddTicks(-($n0.Ticks % [TimeSpan]::TicksPerSecond)), 'Utc')
    $script:Iso = { param([datetime]$d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $script:Sub = '00000000-0000-4000-8000-000000000001'; $script:Rg = 'rg-test'; $script:Base = "/subscriptions/$($script:Sub)/resourceGroups/$($script:Rg)/providers"
    $script:Ticket = 'SUP-2026-00900'; $script:Decision = 'fc8fec2c-0000-4000-8000-000000000001'

    # ONE signed repair as Invardia makes it. -Envelope: change a value before signing; -SendBody: other body bytes than the signed ones
    function script:New-Repair {
        param([Parameter(Mandatory)]$Target, [scriptblock]$Envelope, [string]$SendBody, [string]$Key = 'change', [int]$IssuedMinutesAgo = 1, [string]$Ticket = $script:Ticket)
        $bb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject $Target))
        $e = [ordered]@{ schema = 'invardia.support-change/1'; requestId = [guid]::NewGuid().ToString('D'); product = 'si'; environmentId = 'env-test-1'; installId = 'inst-test-1'; action = 'repair'; target = $Target
                         bodySha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bb)).ToLowerInvariant(); reason = 'the run stands still'; ticket = $Ticket; requestedBy = 'staff@invardia.example'
                         decision = $script:Decision; issuedAt = (& $script:Iso $script:Now.AddMinutes(-$IssuedMinutesAgo)); expiresAt = (& $script:Iso $script:Now.AddMinutes(10 - $IssuedMinutesAgo)); nonce = [guid]::NewGuid().ToString('N') }
        if ($Envelope) { & $Envelope $e }
        $eb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 5 -InputObject $e))
        $sig = $script:K[$Key].Rsa.SignData($eb, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($SendBody) { $bb = [Text.Encoding]::UTF8.GetBytes($SendBody) }
        [pscustomobject]@{ RequestId = $e.requestId; Text = (ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ requestB64 = [Convert]::ToBase64String($bb)
                    signed = [ordered]@{ envelopeB64 = [Convert]::ToBase64String($eb); signature = [Convert]::ToBase64String($sig); keyId = $script:K[$Key].Kid } })) }
    }
    function script:New-Job([string]$Name, $Tags = @{ 'si-build' = '3.1.131' }, [string]$Identity = 'p-engine', [string]$Rg = $script:Rg) {
        [pscustomobject]@{ name = $Name; id = "/subscriptions/$($script:Sub)/resourceGroups/$Rg/providers/Microsoft.App/jobs/$Name"; tags = [pscustomobject]$Tags
                           identity = [pscustomobject]@{ userAssignedIdentities = [pscustomobject]@{ "/x/$Identity" = [pscustomobject]@{ principalId = $Identity } } }
                           properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'c'; image = 'img'; env = @([pscustomobject]@{ name = 'KEEP'; value = '1' }) }) } } }
    }
    function script:New-World {
        $script:W = @{
            Jobs = @((New-Job 'caj-si-flow'), (New-Job 'caj-si-endpoint'), (New-Job 'caj-si-heartbeat'), (New-Job 'caj-si-support-grant'), (New-Job 'caj-si-close-loop-mail'), (New-Job 'caj-si-updater' @{ product = 'securityinsight' } 'p-updater'))
            Running = @{}; Posts = [System.Collections.Generic.List[object]]::new(); StopWorks = $true
            Db = [pscustomobject]@{ id = "$($script:Base)/Microsoft.Sql/servers/sql-test/databases/SecurityInsight"; name = 'SecurityInsight'; tags = [pscustomobject]@{ product = 'si' }; properties = [pscustomobject]@{ currentServiceObjectiveName = 'S3' } }
            Right = @('Microsoft.Sql/servers/databases/*'); NotRight = @()
            Run = ''; Fresh = 0; LockHolder = ''; LockFresh = 0; Build = 0; Hold = ''; Mark = $null; Cleared = 1; Used = @{}; Woken = 0; WakeOk = $true; Queue = 7; Audit = [System.Collections.Generic.List[object]]::new()
            Handed = [ordered]@{}; Withdrawn = [System.Collections.Generic.List[string]]::new(); WithdrawOk = 1; WakeMode = [System.Collections.Generic.List[string]]::new(); Record = ''
            Consent = 'setup'; Level = 'setup'; Sessions = @([ordered]@{ openedUtc = (& $script:Iso $script:Now.AddMinutes(-5)); untilUtc = (& $script:Iso $script:Now.AddHours(3)); closedUtc = $null; level = 'setup'; ticket = $script:Ticket })
        }
    }
    function script:Exec([string]$Name, [string]$Status) { [pscustomobject]@{ name = $Name; properties = [pscustomobject]@{ status = $Status } } }
    $script:Arm = {
        param($Method, $Path, $ApiVersion, $Body)
        $w = $script:W
        if ($Method -in 'POST', 'PATCH') {
            $w.Posts.Add([pscustomobject]@{ Method = $Method; Path = $Path; Body = $Body })
            if ($Path -match '/jobs/([^/]+)/executions/[^/]+/stop$' -and $w.StopWorks) { $w.Running[$Matches[1]] = @() }
            return
        }
        if ($Method -eq 'LIST') {
            if ($Path -match '/jobs/([^/]+)/executions$') { return @($w.Running[$Matches[1]] | Where-Object { $_ }) }
            return $w.Jobs
        }
        if ($Path -match '/permissions$') { return [pscustomobject]@{ value = @([pscustomobject]@{ actions = $w.Right; notActions = $w.NotRight }) } }
        if ($Path -match '/Microsoft\.Sql/') { return $w.Db }
        if ($Path -match '/jobs/([^/]+)/executions/([^/]+)$') { $x = $Matches[2]; return @($w.Running[$Matches[1]] | Where-Object { $_ -and $_.name -eq $x })[0] }
        @($w.Jobs | Where-Object { $_.name -eq ($Path -split '/')[-1] })[0]
    }
    $script:Pro = {
        param($Sql, $Params, $Mode)
        $w = $script:W
        if ($Sql -match 'SupportGrantSweep') { return , @(@{ Database = 'pro'; Closed = 0; RolesRemoved = 0; UserPresent = 1; ReadOnlyHeld = 1 }) }
        if ($Sql -match 'FROM cfg\.SupportQueryInstall') { return , @(@{ InstallId = 'inst-test-1'; EnvironmentId = 'env-test-1'; SupportLevel = $w.Level }) }
        if ($Sql -match 'SupportGrantStatus') { return , @(@{ Database = 'pro'; Signed = 1; Consent = $w.Consent }) }
        if ($Sql -match 'FROM cfg\.SupportGrant AS g') { return [string]($w.Sessions | ConvertTo-Json -Compress -Depth 5 -AsArray) }
        if ($Sql -match 'si-support-open-once') { if ($w.Used.ContainsKey($Params.RequestId) -or $w.Used.ContainsValue($Params.Nonce)) { return 'replay' }; $w.Used[$Params.RequestId] = $Params.Nonce; return 'claimed' }
        if ($Sql -match 'AS LockHolder') { return , @(@{ FlowRunId = $w.Run; Fresh = $w.Fresh; LockHolder = $w.LockHolder; LockFresh = $w.LockFresh; Build = $w.Build }) }
        if ($Sql -match 'AS AgeMin') { if ($w.Mark) { return , @($w.Mark) }; return , @() }
        if ($Sql -match 'AS Cleared') { return $w.Cleared }
        if ($Sql -match 'AS Ready') { return 1 }
        if ($Sql -match 'INSERT cfg\.PipelineQueue') { return $w.Queue }
        if ($Sql -match 'AS Saved') { if ($w.Handed.Contains($Params.Name)) { return 0 }; $w.Handed[$Params.Name] = $Params.Value; return 1 }
        if ($Sql -match 'AS Withdrawn') { $w.Withdrawn.Add($Params.Name); return $w.WithdrawOk }
        if ($Sql -match "Name = N'SupportRepairDatabase'") { return $w.Record }
        , @()
    }
    $script:Seam = {
        param($M, $C)
        Invoke-SISupportRepairIntake -Message $M -Change $C -Invoke $script:Pro -NowUtc $script:Now -Arm $script:Arm -StartUpdater { param($By, $Reason, $Mode) $script:W.Woken++; $script:W.WakeMode.Add("$Mode"); [pscustomobject]@{ Ok = $script:W.WakeOk; Why = 'no queue' } } `
            -Hold { $script:W.Hold } -Audit { param($e) $script:W.Audit.Add($e); $true } -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Server ('sql-test' + '.database.windows.net') -Database 'SecurityInsight' -Sleep { param($s) }
    }
    function script:Do-Repair($Request, [datetime]$At = $script:Now) { & $script:Seam ([pscustomobject]@{ Id = 'm'; Inserted = $At; Text = $Request.Text }) (ConvertFrom-SISupportRepairMessage -Text $Request.Text) }
    function script:T([string]$Kind, [string]$Name, [string]$A = '', [string]$B = '') {
        switch ($Kind) { 'runs' { [ordered]@{ kind = 'runs'; op = $A; name = $Name } } 'database' { [ordered]@{ kind = 'database'; name = $Name; from = $A; to = $B } } default { [ordered]@{ kind = $Kind; name = $Name } } }
    }
    function script:Env($Post) { $h = @{}; foreach ($v in @($Post.Body.containers[0].env)) { $h[$v.name] = $v.value }; $h }
}

Describe 'the checks of the signed request: every refusal changes nothing' {
    BeforeEach { New-World }
    It 'refused (<Code>): <Case>' -ForEach @(
        @{ Case = 'no decision'; Code = 'schema'; E = { param($e) $e.Remove('decision') } }
        @{ Case = 'a decision that is no uuid'; Code = 'schema'; E = { param($e) $e.decision = 'yes' } }
        @{ Case = 'a field too many in the envelope'; Code = 'schema'; E = { param($e) $e.extra = 'x' } }
        @{ Case = 'another product'; Code = 'install'; E = { param($e) $e.product = 'pim' } }
        @{ Case = 'another install'; Code = 'install'; E = { param($e) $e.installId = 'inst-other' } }
        @{ Case = 'another environment'; Code = 'install'; E = { param($e) $e.environmentId = 'env-other' } }
        @{ Case = 'a window over 15 minutes'; Code = 'expired'; E = { param($e) $e.expiresAt = (& $script:Iso $script:Now.AddMinutes(30)) } }
        @{ Case = 'issued in the future'; Code = 'expired'; E = { param($e) $e.issuedAt = (& $script:Iso $script:Now.AddMinutes(5)); $e.expiresAt = (& $script:Iso $script:Now.AddMinutes(9)) } }
        @{ Case = 'a signed target that is not the body'; Code = 'target'; E = { param($e) $e.target = [ordered]@{ kind = 'runs'; op = 'stop'; name = 'caj-si-flow' } } }
        @{ Case = 'the ticket of another session'; Code = 'ticket'; E = { param($e) $e.ticket = 'SUP-2026-00901' } }
    ) {
        $r = Do-Repair (New-Repair (T runs 'caj-si-flow' start) -Envelope $E)
        $r.Result | Should -BeExactly $Code
        $r.Line | Should -Match "^SUPPORT-CHANGE stage=intake action=repair requestId=\S+ result=$Code principal=none role=none changeId=none row=none$"
        $r.ReasonLine | Should -Not -BeNullOrEmpty
        $script:W.Posts.Count | Should -Be 0; $script:W.Used.Count | Should -Be 0
        $script:W.Audit.Count | Should -Be 1; $script:W.Audit[0].Action | Should -Be 'support.change.refuse'; $script:W.Audit[0].Outcome | Should -Be 'refused'
    }
    It 'refused: a changed byte of the body, and a key that is not the support-change key' {
        $r = Do-Repair (New-Repair (T runs 'caj-si-flow' start) -SendBody '{"kind":"runs","op":"start","name":"caj-si-flom"}'); $r.Result | Should -BeExactly 'body'
        $r = Do-Repair (New-Repair (T runs 'caj-si-flow' start) -Key 'query'); $r.Result | Should -BeIn 'keyId', 'signature'
        $q = New-Repair (T runs 'caj-si-flow' start); $o = $q.Text | ConvertFrom-Json
        $eb = [Convert]::FromBase64String($o.signed.envelopeB64); $eb[$eb.Length - 3] = $eb[$eb.Length - 3] -bxor 1; $o.signed.envelopeB64 = [Convert]::ToBase64String($eb)
        $m = [pscustomobject]@{ Ok = $true; RequestB64 = $o.requestB64; Signed = @{ envelopeB64 = $o.signed.envelopeB64; signature = $o.signed.signature; keyId = $o.signed.keyId }; RequestId = $q.RequestId }
        (Test-SISupportRepairRequest -Message $m -Install @{ EnvironmentId = 'env-test-1'; InstallId = 'inst-test-1' } -ReceivedUtc $script:Now -NowUtc $script:Now -Consent setup -RecordedLevel setup).Code | Should -Be 'signature'
        $script:W.Posts.Count | Should -Be 0
    }
    It 'refused (body): <Case>' -ForEach @(
        @{ Case = 'an unknown kind'; Target = [ordered]@{ kind = 'secret'; name = 'caj-si-flow' } }
        @{ Case = 'an unknown op'; Target = [ordered]@{ kind = 'runs'; op = 'delete'; name = 'caj-si-flow' } }
        @{ Case = 'a field too many'; Target = [ordered]@{ kind = 'update'; name = 'caj-si-updater'; version = '3.1.200' } }
        @{ Case = 'an op on an update'; Target = [ordered]@{ kind = 'update'; op = 'start'; name = 'caj-si-updater' } }
        @{ Case = 'no op'; Target = [ordered]@{ kind = 'runs'; name = 'caj-si-flow' } }
        @{ Case = 'a name with a path in it'; Target = [ordered]@{ kind = 'runs'; op = 'start'; name = 'caj-si-flow/../x' } }
        @{ Case = 'a kind in capitals'; Target = [ordered]@{ kind = 'Runs'; op = 'start'; name = 'caj-si-flow' } }
        @{ Case = 'a size that is a number'; Target = [ordered]@{ kind = 'database'; name = 'SecurityInsight'; from = 3; to = 'S4' } }
        @{ Case = 'the same size twice'; Target = [ordered]@{ kind = 'database'; name = 'SecurityInsight'; from = 'S3'; to = 'S3' } }
        @{ Case = 'a size of another kind'; Target = [ordered]@{ kind = 'database'; name = 'SecurityInsight'; from = 'S3'; to = 'P1' } }
    ) {
        (Do-Repair (New-Repair $Target)).Result | Should -BeExactly 'body'
        $script:W.Posts.Count | Should -Be 0; $script:W.Used.Count | Should -Be 0
    }
    It 'refused (session, consent): no open session, a session of a lower level, a level below setup' {
        $q = New-Repair (T runs 'caj-si-flow' start)
        $script:W.Sessions[0].closedUtc = (& $script:Iso $script:Now); (Do-Repair $q).Result | Should -Be 'session'
        New-World; $script:W.Sessions[0].level = 'troubleshoot'; (Do-Repair $q).Result | Should -Be 'session'
        New-World; $script:W.Consent = 'troubleshoot'; (Do-Repair $q).Result | Should -Be 'consent'
        New-World; $script:W.Level = 'read'; (Do-Repair $q).Result | Should -Be 'consent'
        $script:W.Posts.Count | Should -Be 0
    }
    It 'refused (expired): it reached the queue too late' { (Do-Repair (New-Repair (T runs 'caj-si-flow' start)) -At $script:Now.AddMinutes(20)).Result | Should -Be 'expired' }
    It 'used once: the same request again is a replay and does nothing' {
        $q = New-Repair (T runs 'caj-si-flow' start)
        (Do-Repair $q).Result | Should -BeExactly 'started'
        $n = $script:W.Posts.Count; $r = Do-Repair $q; $r.Result | Should -BeExactly 'replay'; $r.Line | Should -Match 'stage=intake'
        $script:W.Posts.Count | Should -Be $n
    }
    It 'the add-person envelope still has no decision, and its path never takes a repair' {
        (Get-SISupportAccessAddContract).EnvelopeFields | Should -Not -Contain 'decision'
        $q = New-Repair (T runs 'caj-si-flow' start)
        ConvertFrom-SISupportAccessAddMessage -Text $q.Text | Should -BeNullOrEmpty
        (ConvertFrom-SISupportRepairMessage -Text $q.Text).Ok | Should -BeTrue
        ConvertFrom-SISupportRepairMessage -Text '{"SI_SUPPORT_ACTION":"open"}' | Should -BeNullOrEmpty
    }
}

Describe 'runs: the normal way, never past a hold' {
    BeforeEach { New-World }
    It 'start of the pipeline: its runner is asked for a full run, every variable of the job kept, who and which ticket named' {
        $r = Do-Repair (New-Repair (T runs 'caj-si-flow' start))
        $r.Result | Should -BeExactly 'started'; $r.Line | Should -Match '^SUPPORT-CHANGE stage=apply action=repair requestId=\S+ result=started '
        $script:W.Posts.Count | Should -Be 1; $script:W.Posts[0].Path | Should -Be "$($script:Base)/Microsoft.App/jobs/caj-si-flow/start"
        $e = Env $script:W.Posts[0]; $e.SI_FLOW_FORCE | Should -Be '1'; $e.KEEP | Should -Be '1'; $e.SI_AUDIT_STARTED_BY | Should -Be "Invardia support ($($script:Ticket))"
    }
    It 'start of a step goes through the runner too, never to the step''s own job' {
        (Do-Repair (New-Repair (T runs 'caj-si-endpoint' start))).Result | Should -BeExactly 'started'
        $script:W.Posts[0].Path | Should -Match '/caj-si-flow/start$'; (Env $script:W.Posts[0]).SI_FLOW_STEP | Should -Be 'endpoint'
    }
    It 'busy: <Case>' -ForEach @(
        @{ Case = 'a run is going'; Set = { $script:W.Run = 'r1'; $script:W.Fresh = 1 } }
        @{ Case = 'an update is being installed'; Set = { $script:W.LockHolder = 'caj-si-updater:caj-si-updater-x1'; $script:W.LockFresh = 1 } }
        @{ Case = 'new runs are held'; Set = { $script:W.Hold = 'new runs are held until an update is installed' } }
        @{ Case = 'the database rebuilds a large table'; Set = { $script:W.Build = 1 } }
    ) {
        & $Set
        foreach ($n in 'caj-si-flow', 'caj-si-endpoint') { $r = Do-Repair (New-Repair (T runs $n start)); $r.Result | Should -BeExactly 'busy'; $r.Why | Should -Not -BeNullOrEmpty }
        $script:W.Posts.Count | Should -Be 0
    }
    It 'stop of the pipeline cancels exactly the run that was read; none going = done, nothing started' {
        (Do-Repair (New-Repair (T runs 'caj-si-flow' stop))).Result | Should -BeExactly 'done'; $script:W.Posts.Count | Should -Be 0
        $script:W.Run = 'r-42'
        (Do-Repair (New-Repair (T runs 'caj-si-flow' stop))).Result | Should -BeExactly 'started'
        $e = Env $script:W.Posts[0]; $e.SI_FLOW_CANCEL | Should -Be '1'; $e.SI_FLOW_CANCEL_RUN | Should -Be 'r-42'; $e.SI_FLOW_CANCEL_REASON | Should -Match 'SUP-2026-00900'; $e.Contains('SI_FLOW_FORCE') | Should -BeFalse
    }
    It 'restart of the pipeline: the run is cancelled and a new one waits in the queue; not while runs are held' {
        $script:W.Run = 'r-42'; $script:W.Fresh = 1
        $r = Do-Repair (New-Repair (T runs 'caj-si-flow' restart)); $r.Result | Should -BeExactly 'started'; $r.Why | Should -Match 'waits in the queue'; $script:W.Posts.Count | Should -Be 1
        $script:W.Hold = 'held'; (Do-Repair (New-Repair (T runs 'caj-si-flow' restart))).Result | Should -BeExactly 'busy'; $script:W.Posts.Count | Should -Be 1
        $script:W.Hold = ''; $script:W.Queue = 0; (Do-Repair (New-Repair (T runs 'caj-si-flow' restart))).Result | Should -BeExactly 'failed'
    }
    It 'stop and restart of a step: its own running executions only; one that does not stop is not started beside itself' {
        $script:W.Running['caj-si-endpoint'] = @((Exec 'caj-si-endpoint-a1' 'Running'), (Exec 'caj-si-endpoint-a0' 'Succeeded'))
        (Do-Repair (New-Repair (T runs 'caj-si-endpoint' stop))).Result | Should -BeExactly 'done'
        @($script:W.Posts.Path) | Should -Be @("$($script:Base)/Microsoft.App/jobs/caj-si-endpoint/executions/caj-si-endpoint-a1/stop")
        New-World; $script:W.Running['caj-si-endpoint'] = @(Exec 'caj-si-endpoint-a1' 'Running'); $script:W.StopWorks = $false
        (Do-Repair (New-Repair (T runs 'caj-si-endpoint' restart))).Result | Should -BeExactly 'failed'
        @($script:W.Posts | Where-Object { $_.Path -match '/start$' }).Count | Should -Be 0
        $script:W.StopWorks = $true
        (Do-Repair (New-Repair (T runs 'caj-si-endpoint' restart))).Result | Should -BeExactly 'started'
    }
    It 'the heartbeat is started and stopped by itself, also beside a run' {
        $script:W.Run = 'r1'; $script:W.Fresh = 1
        (Do-Repair (New-Repair (T runs 'caj-si-heartbeat' start))).Result | Should -BeExactly 'started'; $script:W.Posts[0].Path | Should -Match '/caj-si-heartbeat/start$'
    }
    It 'notOwn: <Case>' -ForEach @(
        @{ Case = 'a job that is not there'; Name = 'caj-si-azure'; Set = { } }
        @{ Case = 'another product''s job'; Name = 'caj-pim-engine'; Set = { $script:W.Jobs += New-Job 'caj-pim-engine' @{ product = 'pim' } } }
        @{ Case = 'a job of ours by name, tagged as another product'; Name = 'caj-si-endpoint'; Set = { $script:W.Jobs[1] = New-Job 'caj-si-endpoint' @{ product = 'pim'; 'si-build' = '1' } } }
        @{ Case = 'a job without the tag'; Name = 'caj-si-endpoint'; Set = { $script:W.Jobs[1] = New-Job 'caj-si-endpoint' @{} } }
        @{ Case = 'a job of another resource group'; Name = 'caj-si-endpoint'; Set = { $script:W.Jobs[1] = New-Job 'caj-si-endpoint' -Rg 'rg-other' } }
        @{ Case = 'a job that runs as another identity'; Name = 'caj-si-endpoint'; Set = { $script:W.Jobs[1] = New-Job 'caj-si-endpoint' @{ 'si-build' = '1' } 'p-other' } }
        @{ Case = 'the step that sends mail'; Name = 'caj-si-close-loop-mail'; Set = { } }
        @{ Case = 'the support grant job itself'; Name = 'caj-si-support-grant'; Set = { } }
        @{ Case = 'the updater as a run'; Name = 'caj-si-updater'; Set = { } }
    ) {
        & $Set
        $r = Do-Repair (New-Repair (T runs $Name start)); $r.Result | Should -BeExactly 'notOwn'; $r.Line | Should -Match ' result=notOwn '
        $script:W.Posts.Count | Should -Be 0
    }
}

Describe 'update: the updater through its own queue' {
    BeforeEach { New-World }
    It 'started; busy while one is going; failed when its queue is not ready; notOwn for any other name' {
        (Do-Repair (New-Repair (T update 'caj-si-updater'))).Result | Should -BeExactly 'started'; $script:W.Woken | Should -Be 1; $script:W.Posts.Count | Should -Be 0
        $script:W.WakeOk = $false; (Do-Repair (New-Repair (T update 'caj-si-updater'))).Result | Should -BeExactly 'failed'
        $script:W.Running['caj-si-updater'] = @(Exec 'caj-si-updater-1' 'Processing'); (Do-Repair (New-Repair (T update 'caj-si-updater'))).Result | Should -BeExactly 'busy'
        (Do-Repair (New-Repair (T update 'caj-si-flow'))).Result | Should -BeExactly 'notOwn'
        $script:W.Woken | Should -Be 2
    }
}

Describe 'mark: only one the product set itself, only when nothing works behind it any more' {
    BeforeEach { New-World; $script:W.Mark = @{ Holder = 'caj-si-flow-abc12'; AgeMin = 90 } }
    It 'cleared when Azure says the work has ended or does not know it any more' {
        (Do-Repair (New-Repair (T mark 'install'))).Result | Should -BeExactly 'done'
        $script:W.Running['caj-si-flow'] = @(Exec 'caj-si-flow-abc12' 'Failed'); (Do-Repair (New-Repair (T mark 'install'))).Result | Should -BeExactly 'done'
        $script:W.Mark = $null; $r = Do-Repair (New-Repair (T mark 'updater')); $r.Result | Should -BeExactly 'done'; $r.Why | Should -Be 'the mark was not set'
    }
    It 'the install''s lock stays while <Job> still runs in Azure, though the work that set it has ended; another mark does not wait for it' -ForEach @(@{ Job = 'caj-si-endpoint' }, @{ Job = 'caj-si-index-build' }, @{ Job = 'caj-si-asset-tagging' }) {
        if (-not @($script:W.Jobs | Where-Object { $_.name -eq $Job }).Count) { $script:W.Jobs += New-Job $Job -Identity 'p-other' }
        $script:W.Running[$Job] = @((Exec "$Job-old" 'Succeeded'), (Exec "$Job-x1" 'Running'))
        $r = Do-Repair (New-Repair (T mark 'install')); $r.Result | Should -BeExactly 'busy'; $r.Why | Should -Match "$Job-x1 still runs"
        (Do-Repair (New-Repair (T mark 'wakeup'))).Result | Should -BeExactly 'done'
    }
    It 'the install''s lock stays when the jobs cannot be read' {
        $real = $script:Arm; try { $script:Arm = { param($Method, $Path, $ApiVersion, $Body) if ($Method -eq 'LIST') { throw 'no answer' }; & $real $Method $Path $ApiVersion $Body }; $r = Do-Repair (New-Repair (T mark 'install')) } finally { $script:Arm = $real }
        $r.Result | Should -BeExactly 'busy'; $r.Why | Should -Match 'could not be read'
    }
    It 'busy: <Case>' -ForEach @(
        @{ Case = 'its work still runs'; Set = { $script:W.Running['caj-si-flow'] = @(Exec 'caj-si-flow-abc12' 'Running') } }
        @{ Case = 'Azure does not say that it ended'; Set = { $script:W.Running['caj-si-flow'] = @(Exec 'caj-si-flow-abc12' 'Unknown') } }
        @{ Case = 'a sign of life a moment ago'; Set = { $script:W.Mark.AgeMin = 3 } }
        @{ Case = 'it changed before it could be cleared'; Set = { $script:W.Cleared = 0 } }
    ) { & $Set; (Do-Repair (New-Repair (T mark 'install'))).Result | Should -BeExactly 'busy' }
    It 'failed, nothing cleared, when Azure knows neither the run nor its job here: <Case>' -ForEach @(
        @{ Case = 'the job is not there'; Set = { $script:W.Jobs = @($script:W.Jobs | Where-Object { $_.name -ne 'caj-si-flow' }) } }
        @{ Case = 'the job is in another group'; Set = { $script:W.Jobs = @((New-Job 'caj-si-flow' -Rg 'rg-other')) } }
        @{ Case = 'the job is not the product''s'; Set = { $script:W.Jobs = @((New-Job 'caj-si-flow' @{ product = 'other' })) } }
    ) { & $Set; $r = Do-Repair (New-Repair (T mark 'install')); $r.Result | Should -BeExactly 'failed'; $r.Why | Should -Match 'is not found here' }
    It 'failed when the holder names no job run; notOwn for a hold or any other name' {
        $script:W.Mark.Holder = 'SERVER01:1234'; (Do-Repair (New-Repair (T mark 'install'))).Result | Should -BeExactly 'failed'
        foreach ($n in 'ForceUpdate', 'SignedRequests', 'updater-ended') { (Do-Repair (New-Repair (T mark $n))).Result | Should -BeExactly 'notOwn' }
        (Get-SISupportRepairHolderJob 'caj-si-updater:caj-si-updater-x9').Job | Should -Be 'caj-si-updater'
    }
}

Describe 'database: this job checks, hands over to the updater and changes nothing itself' {
    BeforeEach { New-World }
    It 'one size up and one down: the request exactly as it was signed, with the queue''s receipt time, one row each, and the updater asked for a run' {
        foreach ($to in 'S4', 'S2') {
            $q = New-Repair (T database 'SecurityInsight' S3 $to); $r = Do-Repair $q $script:Now.AddSeconds(-20)
            $r.Result | Should -BeExactly 'started'; $r.Why | Should -Match 'handed to the updater.*between two runs, before \d\d:\d\d UTC or not at all; the result stands in the change log'
            $v = ConvertFrom-SISupportAccessAddHandoverValue -Value $script:W.Handed["SupportRepair:$($q.RequestId)"]
            $v.Ok | Should -BeTrue; $v.Text | Should -BeExactly $q.Text; $v.InsertedUtc | Should -Be $script:Now.AddSeconds(-20)
        }
        $script:W.Handed.Count | Should -Be 2; @($script:W.WakeMode) | Should -Be @('apply-settings', 'apply-settings')
        $script:W.Posts.Count | Should -Be 0 -Because 'the engine''s identity changes no size'
        [IO.File]::ReadAllText((Join-Path $script:Root 'engine/support-grant/SI-SupportRepairAction.ps1')) | Should -Not -Match "'PATCH'"
    }
    It 'the updater cannot be asked: the row is emptied again and it is failed; when the row was taken already it stays started' {
        $script:W.WakeOk = $false
        $q = New-Repair (T database 'SecurityInsight' S3 S4); $r = Do-Repair $q
        $r.Result | Should -BeExactly 'failed'; $r.Why | Should -Match 'nothing was changed'; @($script:W.Withdrawn) | Should -Be @("SupportRepair:$($q.RequestId)")
        $script:W.WithdrawOk = 0; $r = Do-Repair (New-Repair (T database 'SecurityInsight' S3 S4)); $r.Result | Should -BeExactly 'started'; $r.Why | Should -Match 'may have the request already'
    }
    It 'a database this identity may not read is judged by the updater, never guessed' {
        $real = $script:Arm; try { $script:Arm = { param($Method, $Path, $ApiVersion, $Body) if ($Path -match '/Microsoft\.Sql/') { throw 'HTTP 403' }; & $real $Method $Path $ApiVersion $Body }; $r = Do-Repair (New-Repair (T database 'SecurityInsight' S3 S4)) } finally { $script:Arm = $real }
        $r.Result | Should -BeExactly 'started'; $script:W.Handed.Count | Should -Be 1
    }
    It 'the engine''s own right on the database says nothing: without it the request is handed over all the same' {
        $script:W.Right = @('*/read'); (Do-Repair (New-Repair (T database 'SecurityInsight' S3 S4))).Result | Should -BeExactly 'started'
    }
    It '<Word>: <Case>' -ForEach @(
        @{ Word = 'pinned'; Case = 'the customer''s own size'; From = 'S3'; To = 'S4'; Set = { $script:W.Db.tags = [pscustomobject]@{ product = 'si'; 'Invardia-SQL-Tier-Pin' = 'S3' } } }
        @{ Word = 'size'; Case = 'the live size is another'; From = 'S4'; To = 'S6'; Set = { } }
        @{ Word = 'size'; Case = 'two steps'; From = 'S3'; To = 'S6'; Set = { } }
        @{ Word = 'size'; Case = 'below the smallest'; From = 'S2'; To = 'S1'; Set = { $script:W.Db.properties.currentServiceObjectiveName = 'S2' } }
        @{ Word = 'size'; Case = 'above the largest'; From = 'S6'; To = 'S7'; Set = { $script:W.Db.properties.currentServiceObjectiveName = 'S6' } }
        @{ Word = 'busy'; Case = 'a run is going'; From = 'S3'; To = 'S4'; Set = { $script:W.Run = 'r'; $script:W.Fresh = 1 } }
        @{ Word = 'busy'; Case = 'an update holds the install'; From = 'S3'; To = 'S4'; Set = { $script:W.LockHolder = 'caj-si-updater:x'; $script:W.LockFresh = 1 } }
        @{ Word = 'busy'; Case = 'a large table is rebuilt'; From = 'S3'; To = 'S4'; Set = { $script:W.Build = 1 } }
        @{ Word = 'notOwn'; Case = 'no tag'; From = 'S3'; To = 'S4'; Set = { $script:W.Db.tags = $null } }
        @{ Word = 'notOwn'; Case = 'not there'; From = 'S3'; To = 'S4'; Set = { $script:W.Db = $null } }
        @{ Word = 'busy'; Case = 'Azure is still changing the size'; From = 'S3'; To = 'S4'; Set = { $script:W.Db.properties | Add-Member -NotePropertyName requestedServiceObjectiveName -NotePropertyValue 'S4' } }
    ) { & $Set; (Do-Repair (New-Repair (T database 'SecurityInsight' $From $To))).Result | Should -BeExactly $Word; $script:W.Posts.Count | Should -Be 0; $script:W.Handed.Count | Should -Be 0 }
    It 'notOwn: another database, though it is on the same server' { (Do-Repair (New-Repair (T database 'Other' S3 S4))).Result | Should -BeExactly 'notOwn'; $script:W.Posts.Count | Should -Be 0 }
    It 'the pin tag is the one the sizing rule reads' {
        . (Join-Path $script:Root 'setup/_shared/SI-SizingRule.ps1')
        (Get-SISupportRepairContract).PinTag | Should -BeExactly (Get-SISizingConfig).PinTag
    }
}

Describe 'the answer and the change log' {
    BeforeEach { New-World }
    It 'the change log: Invardia support, the ticket, the reason, who asked, the decision -- done or not' {
        $null = Do-Repair (New-Repair (T runs 'caj-si-flow' start)); $script:W.Hold = 'held'; $null = Do-Repair (New-Repair (T runs 'caj-si-flow' start))
        $script:W.Audit.Count | Should -Be 2
        $a = $script:W.Audit[0]; $a.Action | Should -Be 'support.repair.apply'; $a.Actor | Should -Be 'Invardia support'; $a.Reason | Should -Be "the run stands still ($($script:Ticket))"; $a.Outcome | Should -Be 'ok'
        $a.After.ticket | Should -Be $script:Ticket; $a.After.requestedBy | Should -Be 'staff@invardia.example'; $a.After.decision | Should -Be $script:Decision; $a.After.result | Should -Be 'started'
        $script:W.Audit[1].Outcome | Should -Be 'refused'; $script:W.Audit[1].After.result | Should -Be 'busy'
        $l = Get-Content -Raw (Join-Path $script:Root 'config/audit-actions.locked.json') | ConvertFrom-Json
        @($l.actions | Where-Object { $_.action -eq 'support.repair.apply' -and $_.source -eq 'job' }).Count | Should -Be 1
    }
    It 'something unforeseen is answered failed, never thrown' {
        $real = $script:Arm; try { $script:Arm = { param($a, $b, $c, $d) throw 'Azure did not answer' }; $r = Do-Repair (New-Repair (T runs 'caj-si-flow' start)) } finally { $script:Arm = $real }
        $r.Result | Should -BeExactly 'failed'; $r.ReasonLine | Should -Match 'Azure did not answer'; $r.Line | Should -Match 'stage=apply'
    }
    It 'the job: off the queue, each repair''s reason right before its own line, no SUPPORT-GRANT line, exit code' {
        $script:Rem = [System.Collections.Generic.List[string]]::new()
        $a = New-Repair (T runs 'caj-si-flow' start); $b = New-Repair (T mark 'nothing')
        $script:Msgs = @([pscustomobject]@{ Id = '1'; PopReceipt = 'p'; Inserted = $script:Now; Text = $a.Text }, [pscustomobject]@{ Id = '2'; PopReceipt = 'p'; Inserted = $script:Now; Text = $b.Text })
        $r = Invoke-SISupportGrantJob -Databases ([ordered]@{ pro = $script:Pro }) -Receive { $script:Msgs } -Remove { param($m) $script:Rem.Add($m.Id) } -NowUtc $script:Now -Repair $script:Seam
        $r.Line | Should -BeNullOrEmpty; @($script:Rem) | Should -Be @('1', '2'); $r.ExitCode | Should -Be 4
        @($r.ChangeLines).Count | Should -Be 4
        $r.ChangeLines[0] | Should -Match "^support repair $($a.RequestId): "; $r.ChangeLines[1] | Should -Match "action=repair requestId=$($a.RequestId) result=started "
        $r.ChangeLines[2] | Should -Match "^support repair $($b.RequestId): "; $r.ChangeLines[3] | Should -Match "requestId=$($b.RequestId) result=notOwn "
        $n = Invoke-SISupportGrantJob -Databases ([ordered]@{ pro = $script:Pro }) -Receive { $script:Msgs[0] } -NowUtc $script:Now
        $n.ChangeLines[0] | Should -Match 'action=repair .*result=not-prepared '; $n.ExitCode | Should -Be 2
    }
    It 'the job''s own script hands repairs to this path' {
        [IO.File]::ReadAllText((Join-Path $script:Root 'engine/support-grant/Invoke-SISupportGrant.ps1')) | Should -Match '-Change \$change -Repair \$repair'
    }
}

Describe 'the heartbeat field Repairs: only what can really be carried out' {
    BeforeEach { New-World
        # what the updater recorded of the database two hours ago
        $script:Rec = { param([double]$Hours = 2, [hashtable]$Set = @{}) $d = @{ Own = $true; Name = 'SecurityInsight'; Size = 'S3'; Pinned = $false; MayChange = $true }; foreach ($k in $Set.Keys) { $d[$k] = $Set[$k] }; $script:W.Record = ConvertTo-SISupportRepairDatabaseRecord -Database ([pscustomobject]$d) -NowUtc $script:Now.AddHours(-$Hours) }
        & $script:Rec
        $script:Field = { param([bool]$Queue = $true, [string]$Own = 'caj-si-heartbeat') Get-SISupportRepairsField -Arm $script:Arm -Invoke $script:Pro -UpdaterQueue { $Queue } -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Server ('sql-test' + '.database.windows.net') -Database 'SecurityInsight' -NowUtc $script:Now -OwnJob $Own }
        $script:Names = { param($f, $k) @($f.items | Where-Object { $_.kind -eq $k } | ForEach-Object { $_.name }) }
    }
    It 'the shape is Invardia''s closed one' {
        $f = & $script:Field
        @($f.PSObject.Properties.Name) | Should -Be @('checkedUtc', 'items'); $f.checkedUtc | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$'
        foreach ($i in $f.items) { @($i.PSObject.Properties.Name) | Should -Be $(if ($i.kind -eq 'database') { @('kind', 'name', 'size') } else { @('kind', 'name') }); $i.name | Should -Match '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' }
        (& $script:Names $f runs) | Should -Be @('caj-si-flow', 'caj-si-heartbeat', 'caj-si-endpoint'); (& $script:Names $f update) | Should -Be @('caj-si-updater')
        (& $script:Names $f mark) | Should -Be @('install', 'updater', 'updater-run', 'housekeeping', 'wakeup')
        @($f.items | Where-Object { $_.kind -eq 'database' })[0].size | Should -Be 'S3'
        @($f.items | ForEach-Object { "$($_.kind)|$($_.name)" } | Select-Object -Unique).Count | Should -Be @($f.items).Count
        ($f | ConvertTo-Json -Depth 5 -Compress) | Should -Match '"items":\['
    }
    It 'left out: <Case>' -ForEach @(
        @{ Case = 'a pinned database'; Kind = 'database'; Set = { $script:W.Db.tags = [pscustomobject]@{ product = 'si'; 'invardia-sql-tier-pin' = 'S3' } }; Queue = $true }
        @{ Case = 'the database, when the updater recorded that it may not change it'; Kind = 'database'; Set = { & $script:Rec 2 @{ MayChange = $false } }; Queue = $true }
        @{ Case = 'the database, when the updater never recorded it (the engine''s own right counts for nothing)'; Kind = 'database'; Set = { $script:W.Record = '' }; Queue = $true }
        @{ Case = 'the database, when the updater''s record is older than 26 hours'; Kind = 'database'; Set = { & $script:Rec 26.1 }; Queue = $true }
        @{ Case = 'the database, when the record is from the future'; Kind = 'database'; Set = { & $script:Rec -1 }; Queue = $true }
        @{ Case = 'the database, when the record cannot be read'; Kind = 'database'; Set = { $script:W.Record = '{"v":1' }; Queue = $true }
        @{ Case = 'the database, when the record is about another one'; Kind = 'database'; Set = { & $script:Rec 2 @{ Name = 'Other' } }; Queue = $true }
        @{ Case = 'the database, when the updater''s queue is not ready'; Kind = 'database'; Set = { }; Queue = $false }
        @{ Case = 'the database, while Azure changes its size'; Kind = 'database'; Set = { $script:W.Db.properties | Add-Member -NotePropertyName requestedServiceObjectiveName -NotePropertyValue 'S4' }; Queue = $true }
        @{ Case = 'a database at a size that is not published'; Kind = 'database'; Set = { $script:W.Db.properties.currentServiceObjectiveName = 'P2' }; Queue = $true }
        @{ Case = 'the updater, when its queue is not ready'; Kind = 'update'; Set = { }; Queue = $false }
        @{ Case = 'every run, when the pipeline''s own job is not tagged (the heartbeat stays)'; Kind = 'runs'; Set = { $script:W.Jobs[0] = New-Job 'caj-si-flow' @{} }; Queue = $true; Left = 'caj-si-heartbeat' }
    ) { & $Set; $f = & $script:Field $Queue; @(& $script:Names $f $Kind) -join ',' | Should -BeExactly "$Left" }
    It 'the database: a record of 25 hours counts, also when the engine may not change or not even read it; the live size wins over the recorded one' {
        $script:W.Right = @('*/read'); & $script:Rec 25; & $script:Names (& $script:Field) database | Should -Be 'SecurityInsight'
        $script:W.Db.properties.currentServiceObjectiveName = 'S4'; @((& $script:Field).items | Where-Object { $_.kind -eq 'database' })[0].size | Should -Be 'S4'
        $real = $script:Arm; try { $script:Arm = { param($Method, $Path, $ApiVersion, $Body) if ($Path -match '/Microsoft\.Sql/') { throw 'HTTP 403' }; & $real $Method $Path $ApiVersion $Body }; @((& $script:Field).items | Where-Object { $_.kind -eq 'database' })[0].size | Should -Be 'S3' } finally { $script:Arm = $real }
    }
    It 'no field at all without the support grant job, or when the install''s jobs are not known' {
        $script:W.Jobs = @($script:W.Jobs | Where-Object { $_.name -ne 'caj-si-support-grant' }); & $script:Field | Should -BeNullOrEmpty
        New-World; & $script:Field $true 'caj-si-nothing' | Should -BeNullOrEmpty
        Get-SISupportRepairsField -Arm $script:Arm -Invoke $script:Pro -UpdaterQueue { $true } -SubscriptionId '' -ResourceGroup '' -NowUtc $script:Now | Should -BeNullOrEmpty
    }
    It 'which database the install has is asked of the database itself; not readable = not known, never a guess' {
        $o = Get-SISupportRepairOwnDatabase -Invoke { param($q, $p, $m) if ($m -eq 'scalar' -and $q -match '@@SERVERNAME') { 'sql-test|sqldb-x' } }; $o.Server | Should -BeExactly 'sql-test'; $o.Name | Should -BeExactly 'sqldb-x'
        foreach ($i in { throw 'no connection' }, { $null }) { $o = Get-SISupportRepairOwnDatabase -Invoke $i; "$($o.Server)$($o.Name)" | Should -BeExactly '' }
    }
    It 'it is an optional field: a refusal never costs the heartbeat, and it is dropped late when the record is too large' {
        Get-SITelemetryOptionalFields | Should -Contain 'Repairs'
        $d = @(Get-SIHeartbeatFieldDropOrder); [array]::IndexOf($d, 'Repairs') | Should -BeGreaterThan ([array]::IndexOf($d, 'Jobs'))
    }
    It 'one step list with the pipeline: every step here is one of its steps, none of them sends something out' {
        . (Join-Path $script:Root 'engine/_shared/SI-JobFlow.ps1')
        $all = @((Get-SIJobFlowMap).DefaultPipeline.Stages | ForEach-Object { $_.Steps })
        foreach ($s in (Get-SISupportRepairContract).Steps) { $all | Should -Contain $s }
        foreach ($s in 'asset-cmdb', 'asset-vulnerabilities', 'asset-vulns-servicenow', 'close-loop-mail') { (Get-SISupportRepairContract).Steps | Should -Not -Contain $s }
    }
}

Describe 'one read of the queue: support that opens or closes never waits behind a repair' {
    BeforeEach { New-World; $script:Order = [System.Collections.Generic.List[string]]::new() }
    It 'the open is answered first, the repair after it; both are off the queue before anything is done; the lines of both come back' {
        $q = New-Repair (T runs 'caj-si-flow' start)
        $script:TwoMessages = @([pscustomobject]@{ Id = 'r'; PopReceipt = 'p'; Inserted = $script:Now; Text = $q.Text }, [pscustomobject]@{ Id = 'o'; PopReceipt = 'p'; Inserted = $script:Now; Text = 'something that is no request' })
        $r = Invoke-SISupportGrantJob -Databases ([ordered]@{ pro = $script:Pro }) -Receive { $script:TwoMessages } -Remove { param($m) $script:Order.Add("off:$($m.Id)") } -NowUtc $script:Now `
                -Say { param($l, $t) $script:Order.Add('said') } -Repair { param($m, $c) $script:Order.Add('repair'); & $script:Seam $m $c }
        $script:Order.IndexOf('repair') | Should -Be ($script:Order.Count - 1) -Because ($script:Order -join ', ')
        foreach ($x in 'off:r', 'off:o') { $script:Order | Should -Contain $x }
        $r.Line | Should -Match '^SUPPORT-GRANT ' -Because 'the open or close of the same read keeps its own answer'
        @($r.ChangeLines | Where-Object { $_ -match "requestId=$($q.RequestId) result=started " }).Count | Should -Be 1
    }
    It 'a step that is started again is waited for at most a minute, well inside the two minutes the message is hidden' {
        $script:W.Running['caj-si-endpoint'] = @(Exec 'caj-si-endpoint-1' 'Running'); $script:W.StopWorks = $false; $script:Slept = 0
        $r = Invoke-SISupportRepairAct -Target (T runs 'caj-si-endpoint' restart) -Invoke $script:Pro -Arm $script:Arm -StartUpdater { } -Hold { '' } -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Server 'sql-test' -Database 'SecurityInsight' -By 'x' -Reason 'y' -Sleep { param($s) $script:Slept += $s }
        $r.Result | Should -BeExactly 'failed'; $r.Why | Should -Match 'still runs after a minute'; $script:Slept | Should -Be 60
        @($script:W.Posts | Where-Object { $_.Path -match '/stop$' -and $_.Body -is [System.Collections.IDictionary] }).Count | Should -Be 1 -Because 'a stop has a body'
        @($script:W.Posts | Where-Object { $_.Path -match '/start$' }).Count | Should -Be 0
    }
    It 'asset tagging, a job of another identity, is no job a repair may act on: never listed, never started or stopped here' {
        $script:W.Jobs += New-Job 'caj-si-asset-tagging' -Identity 'p-tagging'; $script:W.Running['caj-si-asset-tagging'] = @(Exec 'caj-si-asset-tagging-1' 'Running')
        foreach ($op in 'start', 'stop', 'restart') { (Do-Repair (New-Repair (T runs 'caj-si-asset-tagging' $op))).Result | Should -BeExactly 'notOwn' }
        $script:W.Posts.Count | Should -Be 0
        # also when it carried the engine's identity: its name is never the engine's
        $script:W.Jobs = @($script:W.Jobs | Where-Object { $_.name -ne 'caj-si-asset-tagging' }) + (New-Job 'caj-si-asset-tagging')
        (Do-Repair (New-Repair (T runs 'caj-si-asset-tagging' stop))).Result | Should -BeExactly 'notOwn'; $script:W.Posts.Count | Should -Be 0
    }
}

Describe 'the statements on a real database' -Tag 'database' {
    BeforeAll {
        if ($env:SI_TEST_LOCALSQL) {
            $base = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Pooling=false;Database="
            $script:Db = 'sirp_' + [guid]::NewGuid().ToString('N').Substring(0, 8); $script:Cs = $base + 'master'
            $script:X = {
                param([string]$sql, $p, [string]$mode)
                $cn = New-Object System.Data.SqlClient.SqlConnection($script:Cs); $cn.Open()
                try {
                    $c = $cn.CreateCommand(); $c.CommandTimeout = 120; $c.CommandText = $sql
                    if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $p[$k]) } }
                    if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                    if ($mode -ne 'rows') { [void]$c.ExecuteNonQuery(); return }
                    $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                    while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $r.GetValue($i) }; $rows.Add($h) }
                    $r.Close(); return , $rows.ToArray()
                } finally { $cn.Dispose() }
            }
            & $script:X "CREATE DATABASE [$($script:Db)]" @{} 'nonquery'; $script:Cs = $base + $script:Db
            # the columns these statements use, as the Pro schema has them
            foreach ($q in 'CREATE SCHEMA cfg', 'CREATE TABLE cfg.InstallState (Name nvarchar(128) NOT NULL PRIMARY KEY, Value nvarchar(max) NULL, UpdatedAt datetime2 NOT NULL DEFAULT SYSUTCDATETIME(), UpdatedBy nvarchar(256) NULL)',
                           'CREATE TABLE cfg.PipelineLock (LockId nvarchar(32) NOT NULL PRIMARY KEY, Holder nvarchar(128) NULL, What nvarchar(200) NULL, FlowRunId nvarchar(64) NULL, AcquiredUtc datetime2 NULL, HeartbeatUtc datetime2 NULL)',
                           'CREATE TABLE cfg.FlowRun (FlowRunId nvarchar(64) NOT NULL PRIMARY KEY, State nvarchar(16) NOT NULL, StartedUtc datetime2 NOT NULL, HeartbeatUtc datetime2 NULL, EndedUtc datetime2 NULL)',
                           "CREATE TABLE cfg.PipelineQueue (Id bigint IDENTITY PRIMARY KEY, PipelineId nvarchar(64) NOT NULL, Scope nvarchar(16) NOT NULL, Target nvarchar(64) NOT NULL, Trg nvarchar(16) NOT NULL, RequestedBy nvarchar(256) NULL, Note nvarchar(400) NULL, State nvarchar(16) NOT NULL DEFAULT N'Queued')") { & $script:X $q @{} 'nonquery' }
        }
    }
    AfterAll {
        if ($script:Db -and $env:SI_TEST_LOCALSQL) {
            [System.Data.SqlClient.SqlConnection]::ClearAllPools(); $script:Cs = $script:Cs.Replace($script:Db, 'master')
            try { & $script:X "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]" @{} 'nonquery' } catch { }
        }
    }
    It 'a request counts once: by its id and by its nonce; a record that cannot be read counts none' -Skip:(-not $script:LocalSql) {
        $exp = & $script:Iso ([datetime]::UtcNow.AddMinutes(10)); $c = { param($r, $n) [string](& $script:X (Get-SISupportRepairClaimSql) @{ RequestId = $r; Nonce = $n; ExpiresUtc = $exp } 'scalar') }
        & $c 'r1' 'n1' | Should -Be 'claimed'; & $c 'r1' 'n2' | Should -Be 'replay'; & $c 'r2' 'n1' | Should -Be 'replay'; & $c 'r2' 'n2' | Should -Be 'claimed'
        $v = @([string](& $script:X "SELECT Value FROM cfg.InstallState WHERE Name = N'SupportOpenOnce'" @{} 'scalar') | ConvertFrom-Json); $v.Count | Should -Be 2; @($v[0].PSObject.Properties.Name) | Should -Be @('r', 'n', 'x')
        & $script:X "UPDATE cfg.InstallState SET Value = N'broken'" @{} 'nonquery'; { & $c 'r3' 'n3' } | Should -Throw
        & $script:X 'DELETE cfg.InstallState' @{} 'nonquery'
    }
    It 'a mark is let go of only by its exact holder, only when it is old, and the install''s only while no index is rebuilt' -Skip:(-not $script:LocalSql) {
        & $script:X "INSERT cfg.PipelineLock (LockId, Holder, HeartbeatUtc) VALUES (N'install', N'caj-si-flow-a', DATEADD(minute, -60, SYSUTCDATETIME())), (N'wakeup', N'caj-si-flow-a', SYSUTCDATETIME())" @{} 'nonquery'
        $r = Read-SISupportGrantRow -Invoke $script:X -Sql (Get-SISupportRepairMarkSql Read) -Params @{ LockId = 'install' }; $r.Holder | Should -Be 'caj-si-flow-a'; [int]$r.AgeMin | Should -BeLessThan 2 -Because 'the newest sign of life of that holder on any mark counts'
        $c = { param($l, $h) [int](& $script:X (Get-SISupportRepairMarkSql Clear) @{ LockId = $l; Holder = $h } 'scalar') }
        & $c 'install' 'caj-si-flow-b' | Should -Be 0; & $c 'wakeup' 'caj-si-flow-a' | Should -Be 0
        $cn = New-Object System.Data.SqlClient.SqlConnection($script:Cs); $cn.Open()
        try {
            $k = $cn.CreateCommand(); $k.CommandText = "EXEC sys.sp_getapplock @Resource = N'SecurityInsight.PartitionBuild', @LockMode = N'Exclusive', @LockOwner = N'Session', @LockTimeout = 0"; [void]$k.ExecuteNonQuery()
            & $c 'install' 'caj-si-flow-a' | Should -Be 0
            [bool](Read-SISupportGrantRow -Invoke $script:X -Sql (Get-SISupportRepairStateSql)).Build | Should -BeTrue
        } finally { $cn.Dispose() }
        & $c 'install' 'caj-si-flow-a' | Should -Be 1; & $c 'install' 'caj-si-flow-a' | Should -Be 0
        & $script:X 'DELETE cfg.PipelineLock' @{} 'nonquery'
    }
    It 'the state of the runs, and the new run in the queue once' -Skip:(-not $script:LocalSql) {
        $state = { Read-SISupportGrantRow -Invoke $script:X -Sql (Get-SISupportRepairStateSql) }
        $s = & $state; $s.FlowRunId | Should -Be ''; [bool]$s.Fresh | Should -BeFalse
        & $script:X "INSERT cfg.FlowRun VALUES (N'r-old', N'Succeeded', SYSUTCDATETIME(), SYSUTCDATETIME(), SYSUTCDATETIME()), (N'r-1', N'Running', DATEADD(hour, -3, SYSUTCDATETIME()), DATEADD(hour, -2, SYSUTCDATETIME()), NULL)" @{} 'nonquery'
        $s = & $state; $s.FlowRunId | Should -Be 'r-1'; [bool]$s.Fresh | Should -BeFalse
        & $script:X 'UPDATE cfg.FlowRun SET HeartbeatUtc = SYSUTCDATETIME()' @{} 'nonquery'; [bool](& $state).Fresh | Should -BeTrue
        $q = { [long](& $script:X (Get-SISupportRepairRestartSql) @{ By = 'Invardia support (SUP-1)'; Note = 'why' } 'scalar') }
        $i = & $q; $i | Should -BeGreaterThan 0; & $q | Should -Be $i
    }
}
