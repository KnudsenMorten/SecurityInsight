#Requires -Version 7.2
<#
    SUPPORT-CHANGE-SIGNED-1 v1 (SI #1667, owner decision 500b88c4 "A) Invardia-signed requests") -- the support grant job's
    GATE (engine\support-grant\SI-SupportChangeVerify.ps1) and the job (SI-SupportGrant.ps1), OFFLINE:
      * an OPEN runs only in Invardia's signed queue form { requestB64, signed }, verified with a PINNED support-change key
        (Invardia's helper 1.0.3, vendored byte for byte; the key file's SHA-256 pinned here) -- good, tampered body, wrong key,
        replayed nonce, expired, and every other refusal code; an open in raw JSON is refused in every mode;
      * a CLOSE stays raw and unsigned (it only removes access);
      * the request id + nonce are CLAIMED ONCE in the add-person journal cfg.SupportChangeJournal -- the one replay store --
        through cfg.SupportChangeClaim, in the SAME transaction as the open (the released, signed procedure unchanged; owner
        decision a916bd92);
      * the receipt time is the QUEUE's insertion time; a row more than 24 h past its expiry is refused with its reason.
    The pinned keys are replaced by TEST keys at script scope (Get-SupportQueryPinnedKey); the helper's own check runs.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine/_shared/vendor/support-query/SupportQuery.ps1')
    . (Join-Path $script:SIRoot 'engine/support-grant/SI-SupportGrant.ps1')

    $script:Kid = @{
        Change  = 'https://kv-test01.vault.azure.net/keys/invardia-support-change/0123456789abcdef0123456789abcdef'
        Change2 = 'https://kv-test01.vault.azure.net/keys/invardia-support-change/fedcba9876543210fedcba9876543210'
        Query   = 'https://kv-test01.vault.azure.net/keys/invardia-support-query/00112233445566778899aabbccddeeff'
        Update  = 'https://kv-test01.vault.azure.net/keys/invardia-updates/ffeeddccbbaa99887766554433221100'
    }
    $script:Key = @{}
    foreach ($n in 'Change', 'Change2', 'Query', 'Update', 'Other') { $script:Key[$n] = [System.Security.Cryptography.RSA]::Create(3072) }
    $script:Pem = { param($n) $script:Key[$n].ExportSubjectPublicKeyInfoPem() }
    $script:PinChange = @('Change')
    # the helper's pinned keys, replaced by test keys (same scope as the helper: the helper's own check calls this)
    function Get-SupportQueryPinnedKey {
        [ordered]@{
            SupportRequestKeyId = $script:Kid.Query; SupportRequestKeyPem = (& $script:Pem 'Query')
            SupportChangeKeyIds = @($script:PinChange | ForEach-Object { $script:Kid[$_] }); SupportChangeKeyPems = @($script:PinChange | ForEach-Object { & $script:Pem $_ })
            UpdateKeyIds = @($script:Kid.Update); UpdateKeyPems = @((& $script:Pem 'Update')); KeyFileProblem = $null
        }
    }

    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-14T08:00:00', 'Utc')
    $script:EnvId = '11111111-2222-4333-8444-555555555555'
    $script:InstId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    $script:Install = { [pscustomobject]@{ EnvironmentId = $script:EnvId; InstallId = $script:InstId } }
    $script:Iso = { param([datetime]$d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
    $script:Request = {
        param([hashtable]$Over = @{}, [string[]]$Drop = @())
        $m = [ordered]@{ SI_SUPPORT_ACTION = 'open'; SI_SUPPORT_LEVEL = 'troubleshoot'; SI_SUPPORT_MAXUNTIL = $script:Now.AddHours(4).ToString('yyyy-MM-ddTHH:mm:ssZ')
                         SI_SUPPORT_REASON = 'SUP-2026-00812: check the data sync'; SI_SUPPORT_TICKET = 'SUP-2026-00812'; SI_AUDIT_STARTED_BY = 'Invardia Support: staff@invardia.com (session 6f1c2a7e)' }
        foreach ($k in $Over.Keys) { $m[$k] = $Over[$k] }
        foreach ($k in $Drop) { $m.Remove($k) }
        [Text.Encoding]::UTF8.GetBytes(($m | ConvertTo-Json -Compress))
    }
    # one signed queue message: -Env overrides envelope fields; -SignWith / -KeyId pick the key; -Body the request bytes
    # (default: today's open); -TamperBody changes the bytes AFTER signing; -TamperEnvelope changes the envelope after signing
    $script:Signed = {
        param([hashtable]$Env = @{}, [string]$SignWith = 'Change', [string]$KeyId = '', [byte[]]$Body, [switch]$TamperBody, [switch]$TamperEnvelope, [hashtable]$Outer = @{})
        if (-not $Body) { $Body = & $script:Request }
        $sha = [System.Security.Cryptography.SHA256]::HashData($Body)
        $e = [ordered]@{ schema = 'invardia.support-change/1'; requestId = '0b9e2c1a-5d3f-4e8a-9c71-6a2b4d8f1e03'; product = 'si'; environmentId = $script:EnvId; installId = $script:InstId
                         action = 'support-session'; target = [ordered]@{ op = 'open'; hours = 4 }; bodySha256 = [Convert]::ToHexString($sha).ToLowerInvariant()
                         reason = 'SUP-2026-00812: check the data sync'; ticket = 'SUP-2026-00812'; requestedBy = 'staff@invardia.com'
                         issuedAt = (& $script:Iso $script:Now.AddMinutes(-1)); expiresAt = (& $script:Iso $script:Now.AddMinutes(14)); nonce = '9f86d081884c7d659a2feaa0c55ad015' }
        foreach ($k in $Env.Keys) { if ($null -eq $Env[$k]) { $e.Remove($k) } else { $e[$k] = $Env[$k] } }
        $envBytes = [Text.Encoding]::UTF8.GetBytes(($e | ConvertTo-Json -Compress -Depth 4))
        $sig = $script:Key[$SignWith].SignData($envBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($TamperEnvelope) { $envBytes = [Text.Encoding]::UTF8.GetBytes(([Text.Encoding]::UTF8.GetString($envBytes)).Replace('"hours":4', '"hours":8')) }
        if ($TamperBody) { $Body = [Text.Encoding]::UTF8.GetBytes(([Text.Encoding]::UTF8.GetString($Body)).Replace('troubleshoot', 'setup')) }
        $kid = if ($KeyId) { $KeyId } else { $script:Kid[$(if ($SignWith -eq 'Other') { 'Change' } else { $SignWith })] }
        $o = [ordered]@{ requestB64 = [Convert]::ToBase64String($Body); signed = [ordered]@{ envelopeB64 = [Convert]::ToBase64String($envBytes); signature = [Convert]::ToBase64String($sig); keyId = $kid } }
        foreach ($k in $Outer.Keys) { $o[$k] = $Outer[$k] }
        $o | ConvertTo-Json -Compress -Depth 4
    }
    $script:Gate = {
        param([string]$Text, [datetime]$At = $script:Now, [datetime]$Clock = $script:Now)
        Test-SISupportGrantGate -Text $Text -InsertedUtc $At -NowUtc $Clock -Install $script:Install
    }
    # a fake Pro database: the install record, the open (claim batch), the sweep, the status; every call recorded. The claim
    # behaves as the journal's keys do: a request id seen before breaks PK_SupportChangeJournal, a nonce UQ_..._Nonce
    $script:NewDb = {
        param([hashtable]$Answers = @{})
        $state = @{ Calls = [System.Collections.Generic.List[object]]::new(); Nonces = [System.Collections.Generic.HashSet[string]]::new(); Ids = [System.Collections.Generic.HashSet[string]]::new() }
        $eid = $script:EnvId; $iid = $script:InstId   # a closure cannot read $script: of the test
        $seam = {
            param($Sql, $Params, $Mode)
            $p = @{}; if ($Params) { foreach ($k in $Params.Keys) { $p[$k] = $Params[$k] } }
            $state.Calls.Add([pscustomobject]@{ Sql = [string]$Sql; Params = $p })
            if ($Sql -match 'FROM cfg\.SupportQueryInstall') { return , @(@{ EnvironmentId = $eid; InstallId = $iid; SupportAppId = '99999999-8888-4777-8666-555555555555' }) }
            if ($Sql -match 'EXEC cfg\.SupportChangeClaim') {
                if ($state.Ids.Contains([string]$p.RequestId)) { throw "Violation of PRIMARY KEY constraint 'PK_SupportChangeJournal'. Cannot insert duplicate key in object 'cfg.SupportChangeJournal'." }
                if ($state.Nonces.Contains([string]$p.Nonce)) { throw "Violation of UNIQUE KEY constraint 'UQ_SupportChangeJournal_Nonce'. Cannot insert duplicate key in object 'cfg.SupportChangeJournal'." }
                [void]$state.Ids.Add([string]$p.RequestId); [void]$state.Nonces.Add([string]$p.Nonce)
            }
            if ($Sql -match 'SupportGrantOpen') { return , @(@{ Database = 'pro'; LevelGranted = 'troubleshoot'; RoleName = 'db_datareader'; UntilUtc = $p.MaxUntilUtc; RoleHeld = 1; ReadOnlyHeld = 1 }) }
            if ($Sql -match 'SupportGrantClose') { return , @(@{ Database = 'pro'; Closed = 1; RolesRemoved = 1; SessionsEnded = 0; StillOpen = 0; RolesStillHeld = 0; UserPresent = 1; ReadOnlyHeld = 1 }) }
            if ($Sql -match 'SupportGrantSweep') { return , @(@{ Database = 'pro'; Closed = 0; RolesRemoved = 0; UserPresent = 1; ReadOnlyHeld = 1 }) }
            if ($Sql -match 'SupportGrantStatus') { return , @(@{ Database = 'pro'; Signed = 1; Consent = 'troubleshoot'; UserPresent = 1; ReadOnlyHeld = 1; JitOpen = 1 }) }
            , @()
        }.GetNewClosure()
        [pscustomobject]@{ Seam = $seam; State = $state }
    }
    $script:Job = {
        param($Db, [string]$Text, [datetime]$At = $script:Now, [scriptblock]$Gate)
        $said = [System.Collections.Generic.List[string]]::new()
        $msg = [pscustomobject]@{ Id = [guid]::NewGuid().ToString(); PopReceipt = 'p'; Inserted = $At; Text = $Text }
        $a = @{ Databases = ([ordered]@{ pro = $Db.Seam }); Receive = { @($msg) }.GetNewClosure(); Remove = { param($m) }; NowUtc = $script:Now; Say = { param($l, $t) $said.Add("[$l] $t") }.GetNewClosure() }
        if ($Gate) { $a.Gate = $Gate }
        $r = Invoke-SISupportGrantJob @a
        [pscustomobject]@{ R = $r; Said = $said.ToArray() }
    }
    $script:Opens = { param($Db) @($Db.State.Calls | Where-Object { $_.Sql -match 'SupportGrantOpen' }).Count }
}

Describe 'the gate: a support-session open runs only on Invardia''s signature (point 5 order)' -Tag 'none' {
    It 'good: a signed open passes -- the request, the nonce, the request id, the ticket, who asked and the key come back' {
        $g = & $script:Gate (& $script:Signed)
        $g.Ok | Should -BeTrue -Because $g.Why
        $g.Request.Action | Should -Be 'open'; $g.Request.Level | Should -Be 'troubleshoot'
        $g.Signed.Nonce | Should -Be '9f86d081884c7d659a2feaa0c55ad015'; $g.Signed.RequestId | Should -Be '0b9e2c1a-5d3f-4e8a-9c71-6a2b4d8f1e03'
        $g.Signed.Ticket | Should -Be 'SUP-2026-00812'; $g.Signed.RequestedBy | Should -Be 'staff@invardia.com'; $g.Signed.KeyId | Should -Be $script:Kid.Change
        $g.Signed.ReceivedUtc | Should -Be $script:Now -Because 'the receipt time is the queue''s insertion time'
    }
    It 'unsigned: an open in raw JSON is refused (no observe for an application caller); a raw close still runs' {
        $raw = [Text.Encoding]::UTF8.GetString((& $script:Request))
        $g = & $script:Gate $raw
        $g.Ok | Should -BeFalse; $g.Code | Should -Be 'unsigned'; $g.Why | Should -Match 'must carry Invardia''s signature'
        $close = [Text.Encoding]::UTF8.GetString((& $script:Request @{ SI_SUPPORT_ACTION = 'close' }))
        $c = & $script:Gate $close
        $c.Ok | Should -BeTrue; $c.Request.Action | Should -Be 'close'; $c.Signed | Should -BeNullOrEmpty
    }
    It 'wrong key: the support-change kid named, ANOTHER key signed = refused signature' {
        $g = & $script:Gate (& $script:Signed -SignWith 'Other')
        $g.Ok | Should -BeFalse; $g.Code | Should -Be 'signature'; $g.Why | Should -Match 'does not verify'
    }
    It 'wrong key: signed with the UPDATE key, with the SUPPORT-QUERY key, or an unknown kid = refused keyid' {
        (& $script:Gate (& $script:Signed -SignWith 'Update')).Code | Should -Be 'keyid'
        (& $script:Gate (& $script:Signed -SignWith 'Update')).Why | Should -Match 'UPDATE key'
        (& $script:Gate (& $script:Signed -SignWith 'Query')).Why | Should -Match 'SUPPORT-QUERY key'
        (& $script:Gate (& $script:Signed -KeyId 'https://kv-test01.vault.azure.net/keys/other/0123456789abcdef0123456789abcdef')).Code | Should -Be 'keyid'
    }
    It 'no pinned support-change key (a changed or missing key file) = every signed open refused keyid' {
        $script:PinChange = @()
        try { (& $script:Gate (& $script:Signed)).Code | Should -Be 'keyid' } finally { $script:PinChange = @('Change') }
    }
    It 'key roll: a request signed with the SECOND pinned support-change kid verifies' {
        $script:PinChange = @('Change', 'Change2')
        try { (& $script:Gate (& $script:Signed -SignWith 'Change2')).Ok | Should -BeTrue } finally { $script:PinChange = @('Change') }
    }
    It 'tampered body: the request bytes changed after signing = refused body (the hash is over the exact bytes)' {
        $g = & $script:Gate (& $script:Signed -TamperBody)
        $g.Ok | Should -BeFalse; $g.Code | Should -Be 'body'; $g.Why | Should -Be 'bodySha256 does not match the request bytes'
        # the same request with only its whitespace changed is other bytes: refused too (never re-serialised)
        $b = & $script:Request; $spaced = [Text.Encoding]::UTF8.GetBytes(([Text.Encoding]::UTF8.GetString($b)).Replace(',', ', '))
        $m = (& $script:Signed) | ConvertFrom-Json -AsHashtable
        $m.requestB64 = [Convert]::ToBase64String($spaced)
        (& $script:Gate ($m | ConvertTo-Json -Compress -Depth 4)).Code | Should -Be 'body'
    }
    It 'a tampered envelope (hours raised after signing) = refused signature' {
        (& $script:Gate (& $script:Signed -TamperEnvelope)).Code | Should -Be 'signature'
    }
    It 'expired: reached the queue after expiresAt = refused expired with its reason' {
        $g = & $script:Gate (& $script:Signed) -At $script:Now.AddMinutes(15)
        $g.Code | Should -Be 'expired'; $g.Why | Should -Be 'the message reached the queue after the request expired'
    }
    It 'expired: a row more than 24 h past its expiry is refused with its reason, whatever its receipt time' {
        $g = & $script:Gate (& $script:Signed) -At $script:Now -Clock $script:Now.AddMinutes(14).AddHours(24).AddSeconds(1)
        $g.Code | Should -Be 'expired'; $g.Why | Should -Be 'the request expired more than 24 hours ago'
        (& $script:Gate (& $script:Signed) -At $script:Now -Clock $script:Now.AddMinutes(14).AddHours(23)).Code | Should -Not -Be 'expired'
    }
    It 'issuedAt more than 2 minutes after the message reached the queue = refused issuedat' {
        $g = & $script:Gate (& $script:Signed -Env @{ issuedAt = (& $script:Iso $script:Now.AddMinutes(3)); expiresAt = (& $script:Iso $script:Now.AddMinutes(18)) })
        $g.Code | Should -Be 'issuedat'
    }
    It 'the envelope''s expiry more than 15 minutes after issuedAt = refused envelope' {
        (& $script:Gate (& $script:Signed -Env @{ expiresAt = (& $script:Iso $script:Now.AddMinutes(20)) })).Code | Should -Be 'envelope'
    }
    It 'wrong schema = refused schema' {
        (& $script:Gate (& $script:Signed -Env @{ schema = 'invardia.support-query/1' })).Code | Should -Be 'schema'
    }
    It 'another install, another environment, another product, or no recorded ids = refused install' {
        (& $script:Gate (& $script:Signed -Env @{ installId = 'aaaaaaaa-bbbb-4ccc-8ddd-000000000000' })).Why | Should -Be 'the request is for another install'
        (& $script:Gate (& $script:Signed -Env @{ environmentId = '11111111-2222-4333-8444-000000000000' })).Why | Should -Be 'the request is for another environment'
        (& $script:Gate (& $script:Signed -Env @{ product = 'pim' })).Code | Should -Be 'install'
        $g = Test-SISupportGrantGate -Text (& $script:Signed) -InsertedUtc $script:Now -NowUtc $script:Now -Install { [pscustomobject]@{ EnvironmentId = ''; InstallId = '' } }
        $g.Code | Should -Be 'install'; $g.Why | Should -Match 'not recorded yet'
    }
    It 'action / target not the call''s = refused target: <Case>' -ForEach @(
        @{ Case = 'another action';         Env = @{ action = 'setting'; target = [ordered]@{ name = 'X' } } }
        @{ Case = 'hours 9';                Env = @{ target = [ordered]@{ op = 'open'; hours = 9 } } }
        @{ Case = 'hours as text';          Env = @{ target = [ordered]@{ op = 'open'; hours = '4' } } }
        @{ Case = 'op close';               Env = @{ target = [ordered]@{ op = 'close'; hours = 4 } } }
        @{ Case = 'maxUntil past the hours'; Env = @{ target = [ordered]@{ op = 'open'; hours = 1 } } }
    ) {
        (& $script:Gate (& $script:Signed -Env $Env)).Code | Should -Be 'target'
    }
    It 'SI_SUPPORT_MAXUNTIL in exactly yyyy-MM-ddTHH:mm:ssZ (no fraction) is read; the allowance is exactly issuedAt + hours + 2 min' {
        # issuedAt 07:59:00Z, hours 4 -> the latest maxUntil is 12:01:00Z (Invardia's sender caps at now + hours - 1 min)
        $ok = & $script:Gate (& $script:Signed -Body (& $script:Request @{ SI_SUPPORT_MAXUNTIL = '2026-12-14T11:59:00Z' }))
        $ok.Ok | Should -BeTrue -Because $ok.Why
        $ok.Request.MaxUntilUtc | Should -Be ([datetime]::SpecifyKind([datetime]'2026-12-14T11:59:00', 'Utc'))
        (& $script:Gate (& $script:Signed -Body (& $script:Request @{ SI_SUPPORT_MAXUNTIL = '2026-12-14T12:01:00Z' }))).Ok | Should -BeTrue -Because 'exactly issuedAt + hours + 2 min'
        $late = & $script:Gate (& $script:Signed -Body (& $script:Request @{ SI_SUPPORT_MAXUNTIL = '2026-12-14T12:01:01Z' }))
        $late.Code | Should -Be 'target'; $late.Why | Should -Be 'SI_SUPPORT_MAXUNTIL is later than issuedAt + 4 hours'
    }
    It 'a close inside the signed form = refused target (the envelope has no close target)' {
        (& $script:Gate (& $script:Signed -Body (& $script:Request @{ SI_SUPPORT_ACTION = 'close' }))).Why | Should -Be 'the request is not an open'
    }
    It 'the ticket: missing in the request, or not the envelope''s = refused ticket' {
        (& $script:Gate (& $script:Signed -Body (& $script:Request -Drop 'SI_SUPPORT_TICKET'))).Why | Should -Be 'SI_SUPPORT_TICKET is missing'
        (& $script:Gate (& $script:Signed -Body (& $script:Request @{ SI_SUPPORT_TICKET = 'SUP-2026-00999' }))).Why | Should -Be 'SI_SUPPORT_TICKET is not the envelope''s ticket'
    }
    It 'the request itself still follows today''s rules = refused request (e.g. an unknown key)' {
        (& $script:Gate (& $script:Signed -Body (& $script:Request @{ SI_SUPPORT_PRINCIPAL = 'x' }))).Code | Should -Be 'request'
    }
    It 'the shape: an extra key, requestB64 not base64, or larger than 8 KB = refused shape' {
        (& $script:Gate (& $script:Signed -Outer @{ extra = 'x' })).Code | Should -Be 'shape'
        (& $script:Gate (& $script:Signed -Outer @{ requestB64 = '%%%' })).Code | Should -Be 'shape'
        (& $script:Gate (& $script:Signed -Outer @{ pad = ('x' * 9000) })).Code | Should -Be 'shape'
        (& $script:Gate '{"requestB64":"e30=","signed":{"envelopeB64":"e30=","signature":"AA==","keyId":"k","more":"x"}}').Code | Should -Be 'shape'
    }
    It 'the envelope''s closed field set: an extra or a missing field = refused envelope' {
        (& $script:Gate (& $script:Signed -Env @{ extraField = 'x' })).Code | Should -Be 'envelope'
        (& $script:Gate (& $script:Signed -Env @{ nonce = $null })).Code | Should -Be 'envelope'
        (& $script:Gate (& $script:Signed -Env @{ nonce = 'NOT-HEX' })).Code | Should -Be 'envelope'
    }
}

Describe 'the job: the nonce once, in the open''s own transaction; refusals say which check' {
    It 'good: one batch on the Pro database claims the request in the journal and runs the signed open; the signed request id is the grant id' {
        $db = & $script:NewDb
        $x = & $script:Job $db (& $script:Signed)
        $x.R.Result | Should -Be 'ok'; $x.R.ExitCode | Should -Be 0
        $open = @($db.State.Calls | Where-Object { $_.Sql -match 'SupportGrantOpen' })
        $open.Count | Should -Be 1
        $open[0].Sql | Should -Match 'EXEC cfg\.SupportChangeClaim'
        $open[0].Sql | Should -Not -Match '(?i)\b(INSERT|UPDATE|DELETE)\s+(INTO\s+)?cfg\.Support' -Because 'the engine writes the journal only through the one procedure'
        $open[0].Params.Nonce | Should -Be '9f86d081884c7d659a2feaa0c55ad015'
        $open[0].Params.Hours | Should -Be 4; $open[0].Params.ClaimReason | Should -BeExactly 'SUP-2026-00812: check the data sync'
        $open[0].Params.RequestId | Should -Be '0b9e2c1a-5d3f-4e8a-9c71-6a2b4d8f1e03'
        $open[0].Params.RequestedBy | Should -Be 'staff@invardia.com'; $open[0].Params.KeyId | Should -Be $script:Kid.Change
        $open[0].Params.ReceivedUtc | Should -Be '2026-12-14T08:00:00Z'
        ($x.Said -join "`n") | Should -Match 'signed by Invardia: request 0b9e2c1a-5d3f-4e8a-9c71-6a2b4d8f1e03, ticket SUP-2026-00812, asked by staff@invardia.com'
    }
    It 'replayed nonce: the same signed open again = refused-replay (exit 4), nothing granted' {
        $db = & $script:NewDb
        (& $script:Job $db (& $script:Signed)).R.Result | Should -Be 'ok'
        $x = & $script:Job $db (& $script:Signed)
        $x.R.Result | Should -Be 'refused-replay'; $x.R.ExitCode | Should -Be 4
        $x.R.Line | Should -Match 'result=refused-replay$'
        ($x.Said -join "`n") | Should -Match 'this signed request was used before -- nothing was granted'
        # a FRESH request id with a nonce seen before (an old envelope re-signed? never -- the nonce key alone catches it)
        $y = & $script:Job $db (& $script:Signed -Env @{ requestId = '22222222-3333-4444-8555-666666666666' })
        $y.R.Result | Should -Be 'refused-replay'
        # and the same request id with a new nonce
        $z = & $script:Job $db (& $script:Signed -Env @{ nonce = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' })
        $z.R.Result | Should -Be 'refused-replay'
    }
    It 'unsigned open: refused-unsigned (exit 4), the procedure never called' {
        $db = & $script:NewDb
        $x = & $script:Job $db ([Text.Encoding]::UTF8.GetString((& $script:Request)))
        $x.R.Result | Should -Be 'refused-unsigned'; $x.R.ExitCode | Should -Be 4
        $x.R.Line | Should -BeExactly 'SUPPORT-GRANT action=none level=none until=none result=refused-unsigned'
        & $script:Opens $db | Should -Be 0
    }
    It 'tampered body / wrong key / expired through the job: refused-body / refused-signature / refused-expired, nothing opened' {
        foreach ($c in @(@{ T = (& $script:Signed -TamperBody); W = 'refused-body' }, @{ T = (& $script:Signed -SignWith 'Other'); W = 'refused-signature' })) {
            $db = & $script:NewDb; $x = & $script:Job $db $c.T
            $x.R.Result | Should -Be $c.W; $x.R.ExitCode | Should -Be 4; & $script:Opens $db | Should -Be 0
        }
        $db = & $script:NewDb; $x = & $script:Job $db (& $script:Signed -Env @{ issuedAt = (& $script:Iso $script:Now.AddMinutes(-20)); expiresAt = (& $script:Iso $script:Now.AddMinutes(-6)) }) -At $script:Now.AddMinutes(-5)
        $x.R.Result | Should -Be 'refused-expired'; & $script:Opens $db | Should -Be 0
    }
    It 'defence in depth: an open the gate passed WITHOUT signed facts is never run (refused-unsigned)' {
        $db = & $script:NewDb
        $gate = { param($Text, $At, $Now) [pscustomobject]@{ Ok = $true; Code = ''; Why = ''; Request = (ConvertFrom-SISupportGrantMessage -Text $Text -NowUtc $Now); Signed = $null } }
        $x = & $script:Job $db ([Text.Encoding]::UTF8.GetString((& $script:Request))) -Gate $gate
        $x.R.Result | Should -Be 'refused-unsigned'; & $script:Opens $db | Should -Be 0
    }
    It 'an unsigned close still runs through the job (it only removes access)' {
        $db = & $script:NewDb
        $x = & $script:Job $db ([Text.Encoding]::UTF8.GetString((& $script:Request @{ SI_SUPPORT_ACTION = 'close' })))
        $x.R.Result | Should -Be 'ok'; $x.R.Line | Should -Match '^SUPPORT-GRANT action=close '
    }
    It 'a refused open exits the container non-zero (Invardia reads a Succeeded execution as granted)' {
        # 1. the job: every refusal of an open and no-consent end with a non-zero code
        $db = & $script:NewDb
        foreach ($c in @(@{ T = ([Text.Encoding]::UTF8.GetString((& $script:Request))); X = 4 }, @{ T = (& $script:Signed -TamperBody); X = 4 }, @{ T = (& $script:Signed -SignWith 'Other'); X = 4 })) {
            (& $script:Job (& $script:NewDb) $c.T).R.ExitCode | Should -Be $c.X
        }
        Get-SISupportGrantExitCode 'no-consent' | Should -Be 3
        Get-SISupportGrantExitCode 'bad-request' | Should -Be 4
        Get-SISupportGrantExitCode 'ok' | Should -Be 0
        # 2. the job script ends the process with that code (nothing after it, no catch around it)
        $j = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/support-grant/Invoke-SISupportGrant.ps1'))
        $j.TrimEnd() | Should -Match ([regex]::Escape('exit $r.ExitCode') + '$')
        # 3. the container entry carries the script's own exit code to the process exit
        $e = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/Start-SIInContainer.ps1'))
        $e | Should -Match "elseif \(\`$engineEnv -eq 'support-grant'\) \{\s*\r?\n\s*\`$dispatchDirect = \`$true"
        $e | Should -Match ([regex]::Escape('& $script @argsForEngine') + '\s*\r?\n\s*' + [regex]::Escape('if ($LASTEXITCODE) { $directExit = $LASTEXITCODE }'))
        $e | Should -Match ([regex]::Escape('exit $directExit'))
        # 4. a start whose settings cannot load never ends early for the support grant job: it answers its request itself
        $e | Should -Match ([regex]::Escape('$sfa = Get-SIContainerSettingsFailureAction -Engine $engine'))
        # the image's entrypoint is that script, run by pwsh -File (its exit code is the container's)
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/Dockerfile')) | Should -Match ([regex]::Escape('ENTRYPOINT ["pwsh", "-NoProfile", "-File", "/app/container/Start-SIInContainer.ps1"]'))
    }
    It 'every refusal is a result word the log line keeps whole, with exit code 4' {
        foreach ($c in (Get-SISupportChangeContract).Codes) {
            Get-SISupportGrantExitCode ('refused-' + $c) | Should -Be 4
            Get-SISupportGrantLogLine -Action '' -Level '' -Until $null -Result ('refused-' + $c) | Should -Match ('result=refused-{0}$' -f $c)
        }
    }
}

Describe 'review round: the store, the audit, the answer per request, the container exit' {
    It 'the claim looked ready but refused, so the request cannot be recorded as used: refused-store (exit 4) with what to do -- nothing granted, the updater''s drift check names the missing grant' {
        foreach ($err in @("The EXECUTE permission was denied on the object 'SupportChangeClaim', database 'sqldb-si-pro', schema 'cfg'.", "Could not find stored procedure 'cfg.SupportChangeClaim'.")) {
            $db = & $script:NewDb
            $inner = $db.Seam
            $denied = { param($Sql, $Params, $Mode) if ($Sql -match 'EXEC cfg\.SupportChangeClaim') { throw $err }; & $inner $Sql $Params $Mode }.GetNewClosure()
            $x = & $script:Job ([pscustomobject]@{ Seam = $denied; State = $db.State }) (& $script:Signed)
            $x.R.Result | Should -Be 'refused-store' -Because $err; $x.R.ExitCode | Should -Be 4
            ($x.Said -join "`n") | Should -Match 'could not record the signed request as used.*nothing was granted.*caj-si-dbinit.*Start-SIDbInitJob'
        }
        # the updater's read-back: the role's real grants against this release's statements -- a missing EXECUTE is drift
        . (Join-Path $script:SIRoot 'engine/pro-settings/SI-EngineGrants.ps1')
        $req = @([pscustomobject]@{ Object = 'cfg.SupportChangeClaim'; Permission = 'EXECUTE'; Sites = @('engine/support-grant/SI-SupportChangeVerify.ps1:1') })
        $state = [pscustomobject]@{ UserPresent = $true; Roles = @('si_engine'); Granted = @(); Denied = @(); Gates = @(); Absent = @(); ObjectsRead = $true }
        $d = Get-SIEngineAccessDrift -State $state -Required $req -UserName 'id-si-engine'
        $d.Status | Should -Be 'drift'; ($d.Lines -join "`n") | Should -Match 'cfg\.SupportChangeClaim'
        $ok = [pscustomobject]@{ UserPresent = $true; Roles = @('si_engine'); Granted = @([pscustomobject]@{ Grantee = 'si_engine'; Kind = 'object'; Target = 'cfg.SupportChangeClaim'; Permission = 'EXECUTE' }); Denied = @(); Gates = @(); Absent = @(); ObjectsRead = $true }
        (Get-SIEngineAccessDrift -State $ok -Required $req -UserName 'id-si-engine').Status | Should -Be 'ok'
    }
    It 'the claim''s right not in place yet (the day of the update): the signed open goes on, used once through the install''s own record, and the log says so -- an unsigned one is refused all the same' {
        $db = & $script:NewDb; $inner = $db.Seam
        $seam = { param($Sql, $Params, $Mode) if ($Sql -match '^SELECT CONVERT\(nvarchar\(1\), ISNULL\(HAS_PERMS_BY_NAME\(N''cfg\.SupportChangeClaim''') { return '0' }; & $inner $Sql $Params $Mode }.GetNewClosure()
        $x = & $script:Job ([pscustomobject]@{ Seam = $seam; State = $db.State }) (& $script:Signed)
        $x.R.Result | Should -Be 'ok'
        ($x.Said -join "`n") | Should -Match 'cfg\.SupportChangeClaim\) is not in place here yet.*SupportOpenOnce.*Start-SIDbInitJob\.ps1 -Apply'
        $u = & $script:Job ([pscustomobject]@{ Seam = $seam; State = $db.State }) ([Text.Encoding]::UTF8.GetString((& $script:Request)))
        $u.R.Result | Should -Be 'refused-unsigned'
        # ready (or not told): nothing is said
        ((& $script:Job (& $script:NewDb) (& $script:Signed)).Said -join "`n") | Should -Not -Match 'SupportOpenOnce'
        Test-SISupportChangeReplayError ([Exception]::new('SupportOpenOnce: this signed request was used before')) | Should -BeTrue
    }
    It 'refused-store only for the claim not in place; an unrelated SQL error is not refused-store, nor a replay' {
        Test-SISupportChangeStoreError ([System.Exception]::new("The EXECUTE permission was denied on the object 'SupportChangeClaim'")) | Should -BeTrue
        Test-SISupportChangeStoreError ([System.Exception]::new("Could not find stored procedure 'cfg.SupportChangeClaim'.")) | Should -BeTrue
        Test-SISupportChangeStoreError ([System.Exception]::new("The INSERT permission was denied on the object 'SupportChangeJournal'")) | Should -BeFalse -Because 'the engine never inserts there itself'
        Test-SISupportChangeStoreError ([System.Exception]::new("Invalid column name 'Level'.")) | Should -BeFalse
        Test-SISupportChangeStoreError ([System.Exception]::new('Transaction (Process ID 61) was deadlocked')) | Should -BeFalse
        Test-SISupportChangeReplayError ([System.Exception]::new('Transaction (Process ID 61) was deadlocked')) | Should -BeFalse
    }
    It 'the audit: the claim carries who asked, the key, the ticket and the signed reason; the grant journal''s started-by names the staff person and keeps the session id' {
        $db = & $script:NewDb
        $x = & $script:Job $db (& $script:Signed -Body (& $script:Request @{ SI_AUDIT_STARTED_BY = 'Invardia Support: staff@invardia.com (session 6f1c2a7e)' }))
        $x.R.Result | Should -Be 'ok'
        $open = @($db.State.Calls | Where-Object { $_.Sql -match 'SupportGrantOpen' })[0]
        $open.Sql | Should -Match ([regex]::Escape('EXEC cfg.SupportChangeClaim @RequestId = @RequestId, @Nonce = @Nonce, @KeyId = @KeyId, @Hours = @Hours, @Ticket = @Ticket, @RequestedBy = @RequestedBy, @Reason = @ClaimReason, @IssuedUtc = @iss, @ExpiresUtc = @exp, @ReceivedUtc = @rcv;'))
        $open.Params.RequestedBy | Should -Be 'staff@invardia.com'; $open.Params.Ticket | Should -Be 'SUP-2026-00812'; $open.Params.KeyId | Should -Be $script:Kid.Change
        $open.Params.Keys | Should -Not -Contain 'AppId'
        $open.Params.StartedBy | Should -Be 'Invardia Support: staff@invardia.com (session 6f1c2a7e)'
        Get-SISupportGrantSessionKey -StartedBy $open.Params.StartedBy -MessageId 'm' | Should -Be 'session:6f1c2a7e'
    }
    It 'several requests on the queue: each signed one gets its own answer line by its requestId' {
        $db = & $script:NewDb
        $good = & $script:Signed
        $bad = & $script:Signed -SignWith 'Other' -Env @{ requestId = '11111111-2222-4333-8444-000000000001'; nonce = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }
        $said = [System.Collections.Generic.List[string]]::new()
        $msgs = @([pscustomobject]@{ Id = 'm1'; PopReceipt = 'p'; Inserted = $script:Now.AddMinutes(-2); Text = $bad }, [pscustomobject]@{ Id = 'm2'; PopReceipt = 'p'; Inserted = $script:Now; Text = $good })
        $r = Invoke-SISupportGrantJob -Databases ([ordered]@{ pro = $db.Seam }) -Receive { $msgs }.GetNewClosure() -Remove { param($m) } -NowUtc $script:Now -Say { param($l, $t) $said.Add($t) }.GetNewClosure()
        $r.Result | Should -Be 'ok'
        $r.RequestLines | Should -Contain 'SUPPORT-GRANT-REQUEST request=11111111-2222-4333-8444-000000000001 result=refused-signature verified=no'
        $r.RequestLines | Should -Contain 'SUPPORT-GRANT-REQUEST request=0b9e2c1a-5d3f-4e8a-9c71-6a2b4d8f1e03 result=ok verified=yes'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/support-grant/Invoke-SISupportGrant.ps1')) | Should -Match ([regex]::Escape('foreach ($rl in @($r.RequestLines)) { if ($rl) { Write-Host $rl } }'))
    }
    It 'the install''s ids not recorded: the reason names the remedy (the updater''s support-query step, run once); the heartbeat raises si-upd-0820' {
        $g = Test-SISupportGrantGate -Text (& $script:Signed) -InsertedUtc $script:Now -NowUtc $script:Now -Install { [pscustomobject]@{ EnvironmentId = ''; InstallId = '' } }
        $g.Code | Should -Be 'install'; $g.Why | Should -Match 'support-query step.*start the job caj-si-updater on Operations > Jobs'
        . (Join-Path $script:SIRoot 'engine/_shared/SI-HeartbeatJob.ps1')
        $rows = @([pscustomobject]@{ K = 'state'; Name = 'SupportQueryIdsMissing'; T1 = $script:Now; Txt = '' })
        $w = @(Get-SIHeartbeatWarnings -Rows $rows -NowUtc $script:Now -Catalogue @('si-upd-0820'))
        # the code is in the error catalogue (both copies)
        ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'data-model/errors.locked.json')) | ConvertFrom-Json | Where-Object { $_.code -eq 'si-upd-0820' }) | Should -Not -BeNullOrEmpty
        @($w | ForEach-Object { $_.code }) | Should -Contain 'si-upd-0820'
        (Get-SIHeartbeatFieldsCfgSql) | Should -Match "N'SupportQueryIdsMissing'"
    }
    It 'a start the guard skips (an earlier execution still runs): the support grant job exits 2 with its own result line and leaves the request on the queue' {
        . (Join-Path $script:SIRoot 'container/_shared/SI-ContainerConfig.ps1')
        $g = Get-SIContainerGuardSkipExit -Engine 'support-grant'
        $g.Exit | Should -Be 2
        ($g.Line -split "`n")[-1] | Should -BeExactly 'SUPPORT-GRANT action=none level=none until=none result=busy'
        $g.Line | Should -Match 'the request stays on the queue for the running execution'
        (Get-SIContainerGuardSkipExit -Engine 'endpoint').Exit | Should -Be 0
        $e = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/Start-SIInContainer.ps1'))
        $skip = $e.IndexOf('$gse = Get-SIContainerGuardSkipExit -Engine $engine'); $skip | Should -BeGreaterThan 0
        $e.Substring($skip, 200) | Should -Match ([regex]::Escape('exit $gse.Exit'))
        # the skip comes before the job is dispatched: the job never read (so never deleted) the queue's request
        $skip | Should -BeLessThan $e.IndexOf('& $script @argsForEngine')
    }
    It 'a start that cannot load its settings: the support grant job goes ON and answers its request itself (never an early exit 0); other jobs as before' {
        . (Join-Path $script:SIRoot 'container/_shared/SI-ContainerConfig.ps1')
        $sg = Get-SIContainerSettingsFailureAction -Engine 'support-grant' -InstallPending
        $sg.Action | Should -Be 'continue'
        (Get-SIContainerSettingsFailureAction -Engine 'flow' -InstallPending).Exit | Should -Be 0
        (Get-SIContainerSettingsFailureAction -Engine 'flow' -HousekeepingOnly).Exit | Should -Be 0
        (Get-SIContainerSettingsFailureAction -Engine 'asset-tagging' -TaggingNoAccess).Exit | Should -Be 0
        $x = Get-SIContainerSettingsFailureAction -Engine 'endpoint'; $x.Action | Should -Be 'exit'; $x.Exit | Should -Be 1
        # and a second execution while one runs is never skipped for the support grant job: it reads its own request
        $other = [pscustomobject]@{ name = 'caj-si-support-grant-x1'; properties = [pscustomobject]@{ startTime = '2026-12-14T07:59:00Z' } }
        (Get-SIExecutionGuardDecision -Engine 'support-grant' -Job 'caj-si-support-grant' -Other $other -Self 'x2').Action | Should -Be 'Run'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/Start-SIInContainer.ps1')) | Should -Match ([regex]::Escape('$sfa = Get-SIContainerSettingsFailureAction -Engine $engine'))
    }
}
Describe 'the SQL, the rights and the key file' {
    It 'the claim and the open are ONE transaction: EXEC the claim, then EXEC the unchanged signed open, XACT_ABORT on' {
        $s = Get-SISupportChangeOpenSql
        $s | Should -Match 'SET XACT_ABORT ON;'
        $i = $s.IndexOf('BEGIN TRANSACTION;'); $n = $s.IndexOf('EXEC cfg.SupportChangeClaim '); $e = $s.IndexOf('EXEC cfg.SupportGrantOpen @RequestId = @RequestId, @Level = @Level, @MaxUntilUtc = @MaxUntilUtc, @Reason = @Reason, @Ticket = @Ticket, @StartedBy = @StartedBy;'); $c = $s.IndexOf('COMMIT TRANSACTION;')
        $i | Should -BeGreaterThan -1; $n | Should -BeGreaterThan $i; $e | Should -BeGreaterThan $n; $c | Should -BeGreaterThan $e
        $s | Should -Not -Match "N'[0-9a-f]{32}'" -Because 'values travel as parameters only'
        @([regex]::Matches($s, '(?i)\b(?:INSERT|UPDATE|DELETE|MERGE)\s+(?:INTO\s+)?(cfg\.\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) | Should -Be @('cfg.InstallState') -Because 'the engine writes the journal only through the one procedure; its own used-once record is in cfg.InstallState'
        # the released, signed procedure is NOT changed (no admin re-sign at any install)
        . (Join-Path $script:SIRoot 'engine/pro-settings/SI-SupportGrantSql.ps1')
        Get-SISupportGrantProcedureText -Name Open | Should -Not -Match 'Nonce'
        @((Get-SISupportGrantContract).Earlier.Open).Count | Should -Be 2
    }
    It 'the schema: ONE replay store -- cfg.SupportChangeClaim inserts one journal row (support-session, opened) from its parameters, never updates or deletes; no separate nonce table' {
        $sql = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql/si-pro-settings.sql'))
        $sql | Should -Not -Match 'SupportChangeNonce'
        $sql | Should -Match 'CONSTRAINT PK_SupportChangeJournal PRIMARY KEY'
        $sql | Should -Match 'Nonce\s+CHAR\(32\)\s+NOT NULL CONSTRAINT UQ_SupportChangeJournal_Nonce UNIQUE'
        $a = $sql.IndexOf('CREATE TABLE cfg.SupportChangeJournal'); $p = $sql.IndexOf("EXEC (N'CREATE OR ALTER PROCEDURE cfg.SupportChangeClaim ")
        $p | Should -BeGreaterThan $a -Because 'the procedure is made right after its table'
        # the procedure's own text: from its parameter list to END (the EXEC (N'...') around it is the schema file's, not the procedure's)
        $body = $sql.Substring($p + 8, $sql.IndexOf("END');", $p) - $p - 8)
        @([regex]::Matches($body, '(?i)\bINSERT\b')).Count | Should -Be 1
        $body | Should -Not -Match '(?i)\b(UPDATE|DELETE|MERGE|TRUNCATE|EXEC|sp_executesql)\b'
        $body | Should -Match ([regex]::Escape("N''support-session''"))
        $body | Should -Match ([regex]::Escape("N''opened''"))
        $body | Should -Match ([regex]::Escape("IS_ROLEMEMBER(N''si_engine'')"))
        $body | Should -Not -Match '(?i)WITH EXECUTE AS|ADD SIGNATURE' -Because 'dbo-owned and unsigned: the INSERT runs by ownership chaining only'
        $sql | Should -Not -Match '(?i)GRANT EXECUTE ON OBJECT::cfg\.SupportChangeClaim' -Because 'never to public -- only si_engine, through the engine''s grant list'
        Test-SISupportChangeReplayError ([Exception]::new("Violation of PRIMARY KEY constraint 'PK_SupportChangeJournal'.")) | Should -BeTrue
        Test-SISupportChangeReplayError ([Exception]::new("Violation of UNIQUE KEY constraint 'UQ_SupportChangeJournal_Nonce'.")) | Should -BeTrue
        Test-SISupportChangeReplayError ([Exception]::new('Timeout expired')) | Should -BeFalse
    }
    It 'the rights: EXECUTE on cfg.SupportChangeClaim only; the DENY on every journal write stays; nothing on a nonce table' {
        . (Join-Path $script:SIRoot 'engine/pro-settings/SI-EngineGrants.ps1')
        $rows = @(Get-SIEngineGrantList | ForEach-Object { $_ })
        @($rows | Where-Object { $_.Kind -eq 'object' -and $_.Target -eq 'cfg.SupportChangeClaim' } | ForEach-Object { $_.Permission }) | Should -Be @('EXECUTE')
        @($rows | Where-Object { $_.Kind -eq 'object' -and $_.Target -eq 'cfg.SupportChangeJournal' }) | Should -BeNullOrEmpty
        @($rows | Where-Object { $_.Kind -eq 'deny' -and $_.Target -eq 'cfg.SupportChangeJournal' } | ForEach-Object { $_.Permission } | Sort-Object) | Should -Be @('DELETE', 'INSERT', 'UPDATE')
        @($rows | Where-Object { $_.Target -eq 'cfg.SupportChangeNonce' }) | Should -BeNullOrEmpty
    }
    It 'the key file is helper 1.0.3''s byte for byte (SHA-256 pinned) and the job reads it through the helper' {
        $kf = Join-Path $script:SIRoot 'engine/_shared/vendor/support-query/support-signing-keys.json'
        (Get-FileHash -LiteralPath $kf -Algorithm SHA256).Hash.ToLowerInvariant() | Should -BeExactly '89efcdbd82ff47dad613a5b6afe1180994212f76a3d90e179c68f8a93caee336'
        $j = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/support-grant/Invoke-SISupportGrant.ps1'))
        $j | Should -Match ([regex]::Escape(". (Join-Path `$siRoot 'engine/_shared/vendor/support-query/SupportQuery.ps1')"))
        $v = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/support-grant/SI-SupportChangeVerify.ps1'))
        $v | Should -Match ([regex]::Escape('$sig = Test-SupportChangeSignature -Request $signed'))
    }
    It 'WIRING: the queue''s insertion time is the receipt time; an unreadable one is never this job''s clock' {
        $xml = '<?xml version="1.0" encoding="utf-8"?><QueueMessagesList><QueueMessage><MessageId>m1</MessageId><InsertionTime>not a time</InsertionTime><PopReceipt>p</PopReceipt><MessageText>{}</MessageText></QueueMessage></QueueMessagesList>'
        (ConvertFrom-SISupportGrantQueueXml -Xml $xml)[0].Inserted | Should -Be ([datetime]::MinValue)
        $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/support-grant/SI-SupportGrant.ps1'))
        $g | Should -Match ([regex]::Escape('Test-SISupportGrantGate -Text ([string]$m.Text) -InsertedUtc $when -NowUtc $NowUtc -Install $Install'))
        $g | Should -Match ([regex]::Escape('$row = Read-SISupportGrantRow -Invoke $Databases[$db] -Sql (Get-SISupportChangeOpenSql) -Params $sp'))
    }
}

Describe 'the queue path''s caller allow-list is RBAC: read back that only the Support app may put a request (setup AND update)' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup/_shared/SI-SupportGrantUpdate.ps1')
        $script:QScope = '/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/stsi01/queueServices/default/queues/si-support-requests'
        $script:Ra = { param([string]$Principal, [string]$Role, [string]$Scope = $script:QScope) [pscustomobject]@{ id = "$Scope/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid())"; properties = [pscustomobject]@{ principalId = $Principal; roleDefinitionId = "/subscriptions/s1/providers/Microsoft.Authorization/roleDefinitions/$Role"; scope = $Scope } } }
        $script:ArmWith = {
            param([object[]]$Assignments, $SharedKey = $false)
            $list = $Assignments; $sk = $SharedKey
            { param([string]$Method, [string]$Path, $Body)
              if ($Path -match 'roleAssignments') { return [pscustomobject]@{ value = @($list) } }
              if ($Path -match '/storageAccounts/[^/?]+\?') { return [pscustomobject]@{ properties = [pscustomobject]@{ allowSharedKeyAccess = $sk } } }
              $null }.GetNewClosure()
        }
    }
    It 'only the Support app holds Message Sender at the queue: only-support, nothing said' {
        $r = Test-SISupportGrantQueueSenders -Arm (& $script:ArmWith @((& $script:Ra 'sp-support' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'))) -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01' -SupportPrincipalId 'sp-support'
        $r.State | Should -Be 'only-support'; @($r.Lines).Count | Should -Be 0
    }
    It 'another principal with Sender or Queue Data Contributor AT the queue: a WARNING naming it -- nothing removed (read only)' {
        $calls = [System.Collections.Generic.List[string]]::new()
        $list = @((& $script:Ra 'sp-support' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'), (& $script:Ra 'sp-other' '974c5e8b-45b9-4653-ba55-5f855dd0fb88'), (& $script:Ra 'sp-reader' 'acdd72a7-3385-48ef-bd42-f606fba81ae7'))
        $arm = { param([string]$Method, [string]$Path, $Body) $calls.Add($Method); if ($Path -match 'roleAssignments') { [pscustomobject]@{ value = $list } } elseif ($Path -match '/storageAccounts/[^/?]+\?') { [pscustomobject]@{ properties = [pscustomobject]@{ allowSharedKeyAccess = $false } } } else { $null } }.GetNewClosure()
        $r = Test-SISupportGrantQueueSenders -Arm $arm -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01' -SupportPrincipalId 'sp-support'
        $r.State | Should -Be 'others'; @($r.Others).Count | Should -Be 1; $r.Others[0].PrincipalId | Should -Be 'sp-other'
        $r.Lines[0].Level | Should -Be 'warn'; $r.Lines[0].Text | Should -Match 'sp-other may also put a request on the support queue -- it holds "Storage Queue Data Contributor" on the queue'
        @($calls | Where-Object { $_ -ne 'GET' }) | Should -BeNullOrEmpty -Because 'a read-back never removes a right'
    }
    It '3.1.99: the install''s own engine identity (the support grant job runs as it) is not named -- it needs the role; another holder still is' {
        $list = @((& $script:Ra 'sp-support' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'), (& $script:Ra 'p-engine' '974c5e8b-45b9-4653-ba55-5f855dd0fb88' '/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/stsi01'))
        $armE = { param([string]$Method, [string]$Path, $Body)
            if ($Path -match '/jobs/caj-si-support-grant\?') { return [pscustomobject]@{ identity = [pscustomobject]@{ userAssignedIdentities = [pscustomobject]@{ '/x/id-si-engine' = [pscustomobject]@{ principalId = 'P-ENGINE'; clientId = 'c' } } } } }
            if ($Path -match 'roleAssignments') { return [pscustomobject]@{ value = $list } }
            if ($Path -match '/storageAccounts/[^/?]+\?') { return [pscustomobject]@{ properties = [pscustomobject]@{ allowSharedKeyAccess = $false } } } }.GetNewClosure()
        $r = Test-SISupportGrantQueueSenders -Arm $armE -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01' -SupportPrincipalId 'sp-support'
        $r.State | Should -Be 'only-support'; @($r.Lines).Count | Should -Be 0
        $list += (& $script:Ra 'sp-other' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a')
        $r = Test-SISupportGrantQueueSenders -Arm (& $script:ArmWith $list) -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01' -SupportPrincipalId 'sp-support'
        @($r.Others | ForEach-Object PrincipalId) | Should -Contain 'sp-other'
    }
    It 'INHERITED assignments count too (the account, the group, the subscription, a management group); another queue''s does not; an unreadable list is said, never a pass' {
        $acct = '/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/stsi01'
        $list = @((& $script:Ra 'sp-acct' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a' $acct), (& $script:Ra 'sp-rg' '974c5e8b-45b9-4653-ba55-5f855dd0fb88' '/subscriptions/s1/resourceGroups/rg1'),
                  (& $script:Ra 'sp-sub' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a' '/subscriptions/s1'), (& $script:Ra 'sp-mg' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a' '/providers/Microsoft.Management/managementGroups/mg1'),
                  (& $script:Ra 'sp-otherq' 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a' "$acct/queueServices/default/queues/si-other"))
        $r = Test-SISupportGrantQueueSenders -Arm (& $script:ArmWith $list) -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01' -SupportPrincipalId 'sp-support'
        $r.State | Should -Be 'others'
        @($r.Others | ForEach-Object { '{0}={1}' -f $_.PrincipalId, $_.Level }) | Should -Be @('sp-acct=the storage account', 'sp-rg=the resource group', 'sp-sub=the subscription', 'sp-mg=a management group')
        $r = Test-SISupportGrantQueueSenders -Arm { param($m, $p, $b) throw 'Forbidden' } -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01'
        $r.State | Should -Be 'unread'; $r.Lines[0].Text | Should -Match 'was not read'
    }
    It 'the storage account''s shared key ON (or not stated: Azure''s default is on) is a WARNING; OFF says nothing -- nothing is changed' {
        $on = Test-SISupportGrantQueueSenders -Arm (& $script:ArmWith @() $true) -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01' -SupportPrincipalId 'sp-support'
        $on.SharedKey | Should -Be 'on'; ($on.Lines | Where-Object { $_.Text -match 'shared key access is on' }).Count | Should -Be 1
        (Test-SISupportGrantQueueSenders -Arm (& $script:ArmWith @() $null) -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01').SharedKey | Should -Be 'on'
        $off = Test-SISupportGrantQueueSenders -Arm (& $script:ArmWith @() $false) -SubscriptionId 's1' -ResourceGroup 'rg1' -StorageAccount 'stsi01'
        $off.SharedKey | Should -Be 'off'; @($off.Lines).Count | Should -Be 0
    }
    It 'WIRING: the updater''s support step and the setup step both read it back' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1'))
        $u | Should -Match ([regex]::Escape('$qs = Test-SISupportGrantQueueSenders -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SupportPrincipalId ([string]$SupportPrincipalId)'))
        $s = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/Install-SISupportGrantProcedure.ps1'))
        $s | Should -Match ([regex]::Escape('$qs = Test-SISupportGrantQueueSenders -Arm $seams.Arm'))
    }
}

Describe 'Invardia''s opener, field by field (tools\Connect-InvardiaSupport.ps1 on Invardia main ca65d6543, 2026-12-16)' {
    # The request and the queue text are built EXACTLY as Invoke-InvardiaSupportGrant builds a signed SI open: New-InvardiaSupportGrantMessage
    # (an ordered map of SI_SUPPORT_ACTION / _LEVEL / _MAXUNTIL / _REASON / _TICKET / SI_AUDIT_STARTED_BY, ConvertTo-Json -Compress), the
    # maxUntil capped to now + hours - 1 min, started-by "Invardia Support: <operator> (session <id>)" cut to 256, UTF-8 bytes signed as
    # they are; ConvertTo-InvardiaSignedQueueMessage (ONE compact object { requestB64, signed: { envelopeB64, signature, keyId } },
    # ConvertTo-Json -Compress -Depth 5, at most 8192 bytes); the envelope's target @{ op = 'open'; hours = <int> }. A change on
    # either side that breaks this shape turns this red.
    BeforeAll {
        $script:InvardiaOpen = {
            param([int]$Hours = 2, [string]$Level = 'troubleshoot', [string]$Ticket = 'SUP-2026-00812', [string]$Reason = 'sign-in check')
            $now = $script:Now
            $maxUntil = $now.AddHours($Hours).AddMinutes(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
            $startedBy = 'Invardia Support: staff@invardia.com (session 6f1c2a7e-0000-4000-8000-000000000001)'
            $m = [ordered]@{}
            $m['SI_SUPPORT_ACTION'] = 'open'; $m['SI_SUPPORT_LEVEL'] = $Level; $m['SI_SUPPORT_MAXUNTIL'] = $maxUntil; $m['SI_SUPPORT_REASON'] = $Reason
            if ($Ticket) { $m['SI_SUPPORT_TICKET'] = $Ticket }
            $m['SI_AUDIT_STARTED_BY'] = $startedBy
            $json = ConvertTo-Json -InputObject $m -Compress
            $requestBytes = [Text.Encoding]::UTF8.GetBytes($json)
            $e = [ordered]@{ schema = 'invardia.support-change/1'; requestId = [guid]::NewGuid().ToString(); product = 'si'; environmentId = $script:EnvId; installId = $script:InstId
                             action = 'support-session'; target = [ordered]@{ op = 'open'; hours = $Hours }
                             bodySha256 = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($requestBytes)).ToLowerInvariant()
                             reason = $Reason; ticket = $Ticket; requestedBy = 'staff@invardia.com'
                             issuedAt = $now.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); expiresAt = $now.AddMinutes(15).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                             nonce = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant() }
            $eb = [Text.Encoding]::UTF8.GetBytes(($e | ConvertTo-Json -Compress -Depth 4))
            $sig = $script:Key.Change.SignData($eb, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $text = ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ requestB64 = [Convert]::ToBase64String($requestBytes); signed = [ordered]@{ envelopeB64 = [Convert]::ToBase64String($eb); signature = [Convert]::ToBase64String($sig); keyId = $script:Kid.Change } })
            [pscustomobject]@{ Text = $text; RequestId = $e.requestId }
        }
    }
    It 'the gate takes Invardia''s signed open as it is sent, for 1 and 8 hours and both levels' {
        foreach ($c in @(@{ H = 1; L = 'troubleshoot' }, @{ H = 8; L = 'setup' })) {
            $o = & $script:InvardiaOpen -Hours $c.H -Level $c.L
            [Text.Encoding]::UTF8.GetByteCount($o.Text) | Should -BeLessOrEqual 8192
            $g = & $script:Gate $o.Text
            $g.Ok | Should -BeTrue -Because "$($c.H) h $($c.L): $($g.Code) $($g.Why)"
            $g.Signed.Hours | Should -Be $c.H; $g.Request.Level | Should -Be $c.L; $g.Signed.RequestId | Should -Be $o.RequestId
        }
    }
    It 'the job grants it and names Invardia''s request id in the line Invardia''s confirm text reads (request=<id> result=ok verified=yes)' {
        $db = & $script:NewDb
        $o = & $script:InvardiaOpen
        $x = & $script:Job $db $o.Text
        $x.R.Result | Should -Be 'ok'
        $x.R.RequestLines | Should -Contain ('SUPPORT-GRANT-REQUEST request={0} result=ok verified=yes' -f $o.RequestId)
        $x.R.Line | Should -Match '^SUPPORT-GRANT action=open level=troubleshoot until=\S+ result=ok$'
    }
    It 'Invardia''s raw open (-Unsigned, the same request without the signed form) is refused; its raw close runs' {
        $m = [ordered]@{ SI_SUPPORT_ACTION = 'open'; SI_SUPPORT_LEVEL = 'troubleshoot'; SI_SUPPORT_MAXUNTIL = $script:Now.AddHours(2).ToString('yyyy-MM-ddTHH:mm:ssZ'); SI_SUPPORT_REASON = 'r'; SI_AUDIT_STARTED_BY = 'Invardia Support: x' }
        (& $script:Job (& $script:NewDb) (ConvertTo-Json -InputObject $m -Compress)).R.Result | Should -Be 'refused-unsigned'
        $m.SI_SUPPORT_ACTION = 'close'
        (& $script:Job (& $script:NewDb) (ConvertTo-Json -InputObject $m -Compress)).R.Result | Should -Be 'ok'
    }
}
