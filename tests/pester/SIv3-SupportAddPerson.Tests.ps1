# TEST-NEEDS: database
#Requires -Version 7.2
<#
    THE SUPPORT ADD-PERSON ACTION (owner 2026-12-16: "build the support add-person action"; framework SUPPORT-CHANGE-SIGNED-1 + SUPPORT-SETTABLE-1). What these tests keep true:
      * THE SAME STATEMENT AS THE ACCESS PAGE: setup\_shared\SI-AccessWrite.ps1 Get-SIAccessWriteSql is SqlAccessStore.WriteSql
        character for character, sent with the same parameter names; the support path holds NO remove statement;
      * EVERY CHECK OF THE SIGNED REQUEST (Test-SISupportAccessAddRequest), one test per refusal code -- keyId (the update key,
        the support-query key, an unknown key), signature, schema, another install, expired (issuedAt in the future, a window
        over 15 minutes, a receipt outside the window, 24 h late), body (hash, shape), target, no open session, another
        ticket, consent below 'setup' -- each changes nothing; a request signed with the SECOND pinned key verifies;
      * A COUNTER-PROOF PER GUARD: each guard taken out of a copy of the code lets its bad request through (or changes the
        answer), so each test proves its guard;
      * ADD OR RAISE ONLY (Get-SISupportAccessAddPlan): add, raise, the same role = already, a higher one or a scoped one =
        refused; never a removal;
      * THE GRANT JOB: a change request never reaches the open / close selection, is deleted, answered with its own
        SUPPORT-CHANGE line and handed over AS RECEIVED; no SUPPORT-GRANT line for it; a refused one writes nothing;
      * ON A REAL SQL SERVER (TEST_SQL_*): the Pro schema; add -> the row, the change-history row naming support + ticket +
        reason, the journal row with its ChangeId and the row as read back, one mail, the report row; raise keeps the mail
        forward; the same role writes nothing; a lower role is refused; the only SuperAdmin is never lowered; the same request
        twice = replay (one write; the journal is the guard); a row changed meanwhile = read again, twice = busy; a hand-over
        row held back = expired; the Access page's "Support" mark (SqlAccessStore.SupportAddsSql) shows the row and goes
        away after a later save on the page;
      * RIGHTS: the engine is denied every write on cfg.AccessAssignment and cfg.SupportChangeJournal (its lists);
      * THE HEARTBEAT FIELD SupportChanges is ON on every ring (Invardia takes it since 2026-12-26); its switch turns it off;
      * WIRING: the grant job's entry passes the change seam; the updater runs the step before an apply-settings run ends;
        the updater image carries the files.
    PowerShell 7.2+ (Invardia's signature helper). Runs on the Linux test runner.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = -not [string]::IsNullOrWhiteSpace($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    . (Join-Path $PSScriptRoot '_SITestProgress.ps1'); Start-SITestProgress -Suite 'SIv3-SupportAddPerson'
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine/_shared/SI-SupportAccessAdd.ps1')
    . (Join-Path $script:Root 'setup/_shared/SI-AccessWrite.ps1')
    . (Join-Path $script:Root 'setup/_shared/SI-SupportAccessAddApply.ps1')
    . (Join-Path $script:Root 'engine/support-grant/SI-SupportGrant.ps1')
    . (Join-Path $script:Root 'engine/_shared/SI-HeartbeatJob.ps1')
    function script:Norm([string]$t) { ($t -replace "`r`n", "`n").Trim() }
    # ONE JSON array of the items (through the pipeline: -InputObject with -AsArray would wrap the array in a second one)
    function script:ConvertTo-SITestJsonArray([object[]]$Items) { [string]($Items | ConvertTo-Json -Compress -Depth 5 -AsArray) }
    $script:Cs = [IO.File]::ReadAllText((Join-Path $script:Root 'pro-management/src/SI.Management.Web/Auth/AccessStore.cs'))
    function script:CsConst([string]$Name) {
        $m = [regex]::Match($script:Cs, ('public const string {0} = """\r?\n(.*?)\r?\n""";' -f $Name), [System.Text.RegularExpressions.RegexOptions]::Singleline)
        $m.Success | Should -BeTrue -Because "SqlAccessStore.$Name is a raw string constant"
        Norm $m.Groups[1].Value
    }

    # ---- the test keys: two support-change keys (a key roll), the support-query key and the update key -- pinned by
    # redefining the helper's documented seam (its keys never come from a parameter or the environment)
    $script:K = @{}
    foreach ($n in 'change', 'change2', 'query', 'update', 'stranger') {
        $r = [System.Security.Cryptography.RSA]::Create(3072)
        $script:K[$n] = @{ Rsa = $r; Kid = "https://kv-test.vault.azure.net/keys/$n/0123456789abcdef"; Pem = $r.ExportSubjectPublicKeyInfoPem() }
    }
    # defined in THIS scope (no script: prefix): the helper was dot-sourced into this same scope, so this definition replaces
    # its own -- a script:-scoped one would sit behind it and never be found
    function Get-SupportQueryPinnedKey {
        [ordered]@{ SupportRequestKeyId = $script:K.query.Kid; SupportRequestKeyPem = $script:K.query.Pem
                    SupportChangeKeyIds = @($script:K.change.Kid, $script:K.change2.Kid); SupportChangeKeyPems = @($script:K.change.Pem, $script:K.change2.Pem)
                    UpdateKeyIds = @($script:K.update.Kid); UpdateKeyPems = @($script:K.update.Pem); KeyFileProblem = $null }
    }

    $n0 = [datetime]::UtcNow   # ONE reading of the clock, cut to the second
    $script:Now = [datetime]::SpecifyKind($n0.AddTicks(-($n0.Ticks % [TimeSpan]::TicksPerSecond)), 'Utc')
    $script:Iso = { param([datetime]$d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $script:Ticket = 'SUP-2026-00900'
    $script:Install = @{ EnvironmentId = 'env-test-1'; InstallId = 'inst-test-1' }
    $script:Sessions = @([pscustomobject]@{ Ticket = $script:Ticket; UntilUtc = $script:Now.AddHours(4); Closed = $false })
    $script:UserId = '1a2b3c4d-0000-4000-8000-00000000aa01'

    # ONE signed change request, as Invardia's signer and Invoke-InvardiaSupportRequest make it. -Envelope / -Body: change a
    # value before signing; -BodyBytes: send other body bytes than the signed ones; -Key: which key signs; -KeyId: the kid named.
    function script:New-ChangeRequest {
        param([string]$Principal = $script:UserId, [string]$Type = 'User', [string]$Role = 'Admin', [string]$Ticket = $script:Ticket,
              [datetime]$Issued = $script:Now.AddMinutes(-1), [int]$ValidMinutes = 10, [string]$Key = 'change', [string]$KeyId = '',
              [scriptblock]$Envelope, [scriptblock]$Body, [byte[]]$BodyBytes, [string]$RequestId = ([guid]::NewGuid().ToString('D')), [string]$Nonce = ([guid]::NewGuid().ToString('N')))
        # the body is the target itself (framework SUPPORT-ADD-PERSON-1: target { principal, principalType, role, scope })
        $b = [ordered]@{ principal = $Principal; principalType = $Type; role = $Role; scope = 'all' }
        if ($Body) { & $Body $b }
        $bb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject $b))
        $e = [ordered]@{ schema = 'invardia.support-change/1'; requestId = $RequestId; product = 'si'; environmentId = $script:Install.EnvironmentId; installId = $script:Install.InstallId
                         action = 'access-add'; target = [ordered]@{ principal = $b.principal; principalType = $b.principalType; role = $b.role; scope = $b.scope }
                         bodySha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bb)).ToLowerInvariant()
                         reason = 'a colleague needs the same access as the administrator'; ticket = $Ticket; requestedBy = 'staff@invardia.example'
                         issuedAt = (& $script:Iso $Issued); expiresAt = (& $script:Iso $Issued.AddMinutes($ValidMinutes)); nonce = $Nonce }
        if ($Envelope) { & $Envelope $e }
        $eb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 5 -InputObject $e))
        $sig = $script:K[$Key].Rsa.SignData($eb, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $send = if ($BodyBytes) { $BodyBytes } else { $bb }
        $text = ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ requestB64 = [Convert]::ToBase64String($send)
                    signed = [ordered]@{ envelopeB64 = [Convert]::ToBase64String($eb); signature = [Convert]::ToBase64String($sig); keyId = $(if ($KeyId) { $KeyId } else { $script:K[$Key].Kid }) } })
        [pscustomobject]@{ Text = $text; RequestId = $RequestId; Nonce = $Nonce }
    }
    function script:Test-Request {
        param([Parameter(Mandatory)]$Request, [datetime]$Received = $script:Now, [string]$Consent = 'setup', [string]$Level = 'setup', [object[]]$Sessions = $script:Sessions,
              [System.Collections.IDictionary]$Install = $script:Install, [scriptblock]$Function)
        $m = ConvertFrom-SISupportAccessAddMessage -Text $Request.Text
        $tp = @{ Message = $m; Install = $Install; ReceivedUtc = $Received; NowUtc = $script:Now; Consent = $Consent; RecordedLevel = $Level; Sessions = @($Sessions) }
        if ($Function) { return (& $Function @tp) }
        Test-SISupportAccessAddRequest @tp
    }
    # a COPY of a function with one guard taken out (the counter-proof): every line holding -Remove, or -From replaced by -To
    function script:New-Mutant {
        param([Parameter(Mandatory)][string]$Function, [string[]]$Remove = @(), [string]$From, [string]$To)
        $src = (Get-Command -Name $Function).ScriptBlock.ToString()
        $n = 0
        foreach ($r in $Remove) { $before = $src; $src = (($src -split "`n") | Where-Object { -not $_.Contains($r) }) -join "`n"; if ($src -ne $before) { $n++ } }
        if ($From) { if ($src.Contains($From)) { $src = $src.Replace($From, $To); $n++ } }
        $n | Should -BeGreaterThan 0 -Because "the guard to take out must be in $Function"
        [scriptblock]::Create($src)
    }
}

Describe 'the Access page''s own statement, character for character; no removal anywhere' {
    It 'Get-SIAccessWriteSql is SqlAccessStore.WriteSql' {
        Norm (Get-SIAccessWriteSql) | Should -BeExactly (CsConst 'WriteSql')
    }
    It 'the parameters the updater sends are WriteAsync''s, plus only the session context''s own two' {
        $m = [regex]::Match($script:Cs, 'public async Task<WriteResult> WriteAsync\(AccessAssignment a.*?QueryAsync\(WriteSql, new Dictionary<string, object\?>\s*\{(.*?)\}, ct\)', [System.Text.RegularExpressions.RegexOptions]::Singleline)
        $m.Success | Should -BeTrue
        $cs = @([regex]::Matches($m.Groups[1].Value, '\["(\w+)"\]') | ForEach-Object { $_.Groups[1].Value } | Sort-Object)
        $ap = [IO.File]::ReadAllText((Join-Path $script:Root 'setup/_shared/SI-SupportAccessAddApply.ps1'))
        $blk = [regex]::Match($ap, '(?s)\$p = \[ordered\]@\{(.*?)\n\s*\}')
        $blk.Success | Should -BeTrue
        $ps = @([regex]::Matches($blk.Groups[1].Value, '(?m)(?:^|;)\s*(\w+)\s*=') | ForEach-Object { $_.Groups[1].Value } | Sort-Object)
        @($ps | Where-Object { $_ -notin 'AuditCid', 'CfgReason' }) | Should -Be $cs
        $cs.Count | Should -Be 10
    }
    It 'the support path holds no remove: no DELETE but the hand-over row''s own, never RemoveSql' {
        $aw = [IO.File]::ReadAllText((Join-Path $script:Root 'setup/_shared/SI-AccessWrite.ps1'))
        $aw | Should -Not -Match '(?i)\bDELETE\b'
        $aw | Should -Not -Match 'RemoveSql'
        $ap = [IO.File]::ReadAllText((Join-Path $script:Root 'setup/_shared/SI-SupportAccessAddApply.ps1'))
        @([regex]::Matches($ap, '(?i)\bDELETE\s+FROM\s+(\S+)') | ForEach-Object { $_.Groups[1].Value }) | Should -Be @('cfg.InstallState')
        $ap | Should -Not -Match 'RemoveSql'
        # the contract offers no role below the ladder's add and no Delegated (a scoped role is set on the Access page)
        (Get-SISupportAccessAddContract).Roles | Should -Be @('Reader', 'Admin', 'SuperAdmin')
        # the only action is access-add (framework SUPPORT-ADD-PERSON-1): no field of the request can ask for a removal
        (Get-SISupportAccessAddContract).Action | Should -BeExactly 'access-add'
        (Get-SISupportAccessAddContract).BodyFields | Should -Be @('principal', 'principalType', 'role', 'scope')
    }
    It 'the engine is denied every write on cfg.AccessAssignment and on the journal; both on its never-list' {
        . (Join-Path $script:Root 'engine/pro-settings/SI-EngineGrants.ps1')
        $rows = Get-SIEngineGrantList
        foreach ($t in 'cfg.AccessAssignment', 'cfg.SupportChangeJournal') {
            @($rows | Where-Object { $_.Kind -eq 'deny' -and $_.Target -eq $t } | ForEach-Object Permission | Sort-Object) | Should -Be @('DELETE', 'INSERT', 'UPDATE')
            @($rows | Where-Object { $_.Kind -eq 'object' -and $_.Target -eq $t -and $_.Permission -in 'INSERT', 'UPDATE', 'DELETE' }).Count | Should -Be 0
        }
        $g = [IO.File]::ReadAllText((Join-Path $script:Root 'engine/pro-settings/SI-EngineGrants.ps1'))
        $never = [regex]::Match($g, '(?s)\$script:SIEngineNeverGranted = @\((.*?)\n\)').Groups[1].Value
        $never | Should -Match "cfg\.AccessAssignment';\s+Verbs = 'INSERT, UPDATE, DELETE'"
        $never | Should -Match "cfg\.SupportChangeJournal'; Verbs = 'INSERT, UPDATE, DELETE'"
    }
}

Describe 'Invardia''s REAL access-add request, built exactly as its tool and back office build it (origin/main 2026-12-16)' {
    BeforeAll {
        # Invardia's side, read 2026-12-16 (tools\Connect-InvardiaSupport.ps1 Get-InvardiaSignedSupportRequest / ConvertTo-InvardiaSupportBodyBytes /
        # ConvertTo-InvardiaSignedQueueMessage; packages\core\src\supportsign.ts buildSupportChangeEnvelope / canonicalEnvelopeBytes):
        #   * the target, from -Principal / -PrincipalType (default User) / -Role: { principal, principalType, role, scope 'all' };
        #   * the envelope's fields in SUPPORT_CHANGE_FIELDS order, the target's keys in TARGET_FIELDS order, requestId /
        #     environmentId / installId lower-case UUIDs, issuedAt / expiresAt by Date.toISOString() (MILLISECONDS, Z), 15 minutes,
        #     nonce 16 random bytes as hex, product = the product CODE ('si'), requestedBy a staff e-mail on @invardia.com;
        #   * the body: the operator's -Body through ConvertTo-InvardiaSupportBodyBytes (a hashtable -> ConvertTo-Json -Compress
        #     -Depth 20, UTF-8); bodySha256 over those exact bytes; the queue text ConvertTo-Json -Compress -Depth 5 of
        #     [ordered]{ requestB64, signed = [ordered]{ envelopeB64, signature, keyId } }.
        $script:InvInstall = @{ EnvironmentId = '7d4c2a10-5b6e-4f3a-9c8d-1e2f3a4b5c6d'; InstallId = '0f1e2d3c-4b5a-4968-8776-655443322110' }
        $script:InvTargetFields = @{ 'access-add' = @('principal', 'principalType', 'role', 'scope'); 'support-session' = @('op', 'hours') }
        function script:ConvertTo-InvardiaBodyBytes($Body) {
            if ($Body -is [byte[]]) { return , $Body }
            $text = if ($Body -is [string]) { $Body } else { ConvertTo-Json -InputObject $Body -Depth 20 -Compress }
            , [Text.Encoding]::UTF8.GetBytes($text)
        }
        function script:New-InvardiaSignedMessage {
            param([string]$Action = 'access-add', [string]$Principal = $script:UserId, [string]$PrincipalType = 'User', [string]$Role = 'SuperAdmin',
                  [hashtable]$Target, $Body, [string]$Ticket = $script:Ticket)
            if ($null -eq $Target) { $Target = @{ principal = $Principal.Trim(); principalType = $PrincipalType; role = $Role; scope = 'all' } }
            if ($null -eq $Body) { $Body = $Target }
            $bytes = ConvertTo-InvardiaBodyBytes $Body
            $tgt = [ordered]@{}; foreach ($k in $script:InvTargetFields[$Action]) { $tgt[$k] = $Target[$k] }
            $issued = $script:Now.AddSeconds(-20)
            $iso = { param([datetime]$d) $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
            $e = [ordered]@{ schema = 'invardia.support-change/1'; requestId = [guid]::NewGuid().ToString('D'); product = 'si'
                             environmentId = $script:InvInstall.EnvironmentId; installId = $script:InvInstall.InstallId; action = $Action; target = $tgt
                             bodySha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$bytes)).ToLowerInvariant()
                             reason = 'add the colleague with the same access'; ticket = $Ticket; requestedBy = 'staff@invardia.com'
                             issuedAt = (& $iso $issued); expiresAt = (& $iso $issued.AddMinutes(15)); nonce = ([Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16))).ToLowerInvariant() }
            $eb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 5 -InputObject $e))
            $sig = $script:K.change.Rsa.SignData($eb, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $text = ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ requestB64 = [Convert]::ToBase64String([byte[]]$bytes)
                        signed = [ordered]@{ envelopeB64 = [Convert]::ToBase64String($eb); signature = [Convert]::ToBase64String($sig); keyId = $script:K.change.Kid } })
            [pscustomobject]@{ Text = $text; RequestId = $e.requestId; Nonce = $e.nonce; Envelope = $e }
        }
        # the Pro database as the grant job reads it (a plain block; the state in $script:Job): this install's ids, consent setup,
        # one open session with the ticket, and the hand-over row
        $script:FakeProForInvardia = {
            param($Sql, $Params, $Mode)
            if ($Sql -match 'FROM cfg\.SupportQueryInstall') { return , @(@{ InstallId = $script:InvInstall.InstallId; EnvironmentId = $script:InvInstall.EnvironmentId; SupportLevel = 'setup' }) }
            if ($Sql -match 'SupportGrantStatus') { return , @(@{ Database = 'pro'; Signed = 1; Consent = 'setup' }) }
            if ($Sql -match 'FROM cfg\.SupportGrant AS g') { return (ConvertTo-SITestJsonArray @([ordered]@{ openedUtc = (& $script:Iso $script:Now.AddMinutes(-5)); untilUtc = (& $script:Iso $script:Now.AddHours(3)); closedUtc = $null; level = 'setup'; ticket = $script:Ticket })) }
            if ($Sql -match 'INSERT cfg\.InstallState') { if ($script:Job.Handed.ContainsKey($Params.Name)) { return 0 }; $script:Job.Handed[$Params.Name] = $Params.Value; return 1 }
            , @()
        }
        function script:Test-Invardia {
            param([Parameter(Mandatory)]$Request, [object[]]$Sessions = $script:Sessions)
            $m = ConvertFrom-SISupportAccessAddMessage -Text $Request.Text
            if (-not $m) { return $null }
            Test-SISupportAccessAddRequest -Message $m -Install $script:InvInstall -ReceivedUtc $script:Now -NowUtc $script:Now -Consent 'setup' -RecordedLevel 'setup' -Sessions @($Sessions)
        }
    }
    It 'Get-InvardiaSignedSupportRequest -Action access-add -Principal (an object id) -Role SuperAdmin, body = the target: passes every check' {
        $q = New-InvardiaSignedMessage
        $v = Test-Invardia -Request $q
        $v | Should -Not -BeNullOrEmpty -Because 'an access-add message is the add-person path''s'
        $v.Ok | Should -BeTrue -Because $v.Why
        $v.Body.Principal | Should -Be $script:UserId; $v.Body.PrincipalType | Should -Be 'User'; $v.Body.Role | Should -Be 'SuperAdmin'; $v.Body.Scope | Should -Be 'all'
        $v.RequestId | Should -Be $q.RequestId
    }
    It '-Principal (a UPN; principalType User by default) and a security group by object id pass' {
        (Test-Invardia -Request (New-InvardiaSignedMessage -Principal 'colleague@contoso.example' -Role 'Admin')).Ok | Should -BeTrue
        (Test-Invardia -Request (New-InvardiaSignedMessage -Principal '5e5e5e5e-0000-4000-8000-0000000000e5' -PrincipalType 'Group' -Role 'Reader')).Ok | Should -BeTrue
    }
    It 'a body that is not the signed target is refused target (the target is what Invardia signed and checked)' {
        $q = New-InvardiaSignedMessage -Body @{ principal = $script:UserId; principalType = 'User'; role = 'Admin'; scope = 'all' }
        (Test-Invardia -Request $q).Code | Should -Be 'target'
    }
    It 'the grant job hands Invardia''s request over, and its line names action=access-add' {
        $q = New-InvardiaSignedMessage
        $script:Job = @{ Calls = [System.Collections.Generic.List[object]]::new(); Handed = @{}; Level = 'setup'; Consent = 'setup'; Woken = [System.Collections.Generic.List[string]]::new() }
        $r = Invoke-SISupportAccessAddIntake -Message ([pscustomobject]@{ Id = 'm1'; Inserted = $script:Now; Text = $q.Text }) -Change (ConvertFrom-SISupportAccessAddMessage -Text $q.Text) `
                -Invoke $script:FakeProForInvardia -NowUtc $script:Now -Wake { param($rid) 'asked' }
        $r.Result | Should -Be 'queued' -Because $r.Why
        $r.Line | Should -Match "^SUPPORT-CHANGE stage=intake action=access-add requestId=$($q.RequestId) result=queued "
    }
    It 'a signed SESSION OPEN (action support-session, the same message shape) is never taken by the add-person path' {
        $open = '{"SI_SUPPORT_ACTION":"open","SI_SUPPORT_LEVEL":"setup","SI_SUPPORT_MAXUNTIL":"2099-01-01T00:00:00Z","SI_SUPPORT_REASON":"x","SI_SUPPORT_TICKET":"SUP-2026-00900","SI_AUDIT_STARTED_BY":"Invardia Support: staff"}'
        $q = New-InvardiaSignedMessage -Action 'support-session' -Target @{ op = 'open'; hours = 2 } -Body ([Text.Encoding]::UTF8.GetBytes($open))
        ConvertFrom-SISupportAccessAddMessage -Text $q.Text | Should -BeNullOrEmpty -Because 'the grant job''s open / close path answers a signed open'
        $s = Split-SISupportGrantChangeMessages -Messages @([pscustomobject]@{ Id = 'o1'; Inserted = $script:Now; Text = $q.Text })
        @($s.Changes).Count | Should -Be 0; @($s.Rest).Count | Should -Be 1
    }
    It 'the SUPPORT-CHANGE line carries the row as stored (framework SUPPORT-ADD-PERSON-1 point 6)' {
        $row = '{"principalId":"1a2b","role":"Admin"}'
        $l = Get-SISupportAccessAddLine -Stage apply -RequestId 'r1' -Result 'added' -Principal '1a2b' -Role 'Admin' -ChangeId 5 -Row $row
        $l | Should -Match '^SUPPORT-CHANGE stage=apply action=access-add requestId=r1 result=added principal=1a2b role=Admin changeId=5 row=(\S+)$'
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($l -replace '^.* row=', ''))) | Should -BeExactly $row
    }
    It 'the heartbeat field has the framework''s shape { count24h, last: { at, kind, ticket } }' {
        $rec = ConvertTo-SITestJsonArray @(
            [ordered]@{ requestId = 'r3'; result = 'added'; changeId = 9; atUtc = (& $script:Iso $script:Now.AddMinutes(-5)); ticket = 'SUP-3'; principal = 'p3'; role = 'Admin' }
            [ordered]@{ requestId = 'r2'; result = 'session'; changeId = $null; atUtc = (& $script:Iso $script:Now.AddHours(-1)); ticket = 'SUP-2'; principal = ''; role = 'Admin' }
            [ordered]@{ requestId = 'r1'; result = 'raised'; changeId = 7; atUtc = (& $script:Iso $script:Now.AddHours(-30)); ticket = 'SUP-1'; principal = 'p1'; role = 'SuperAdmin' })
        $f = Get-SISupportChangesField -Value $rec -NowUtc $script:Now
        $f.count24h | Should -Be 1 -Because 'one person was added or raised in the last 24 hours (a refusal changed nothing)'
        $f.last.at | Should -Be (& $script:Iso $script:Now.AddMinutes(-5)); $f.last.kind | Should -Be 'access-add'; $f.last.ticket | Should -Be 'SUP-3'
        @($f.PSObject.Properties.Name | Sort-Object) | Should -Be @('count24h', 'last')
    }
}

Describe 'the signed request: every check, in the rule''s order' {
    It 'a valid request passes; the body, the envelope and the nonce read back' {
        $q = New-ChangeRequest
        $v = Test-Request -Request $q
        $v.Ok | Should -BeTrue -Because $v.Why
        $v.Trusted | Should -BeTrue; $v.RequestId | Should -Be $q.RequestId; $v.Nonce | Should -Be $q.Nonce
        $v.Body.Principal | Should -Be $script:UserId; $v.Body.Role | Should -Be 'Admin'; $v.KeyId | Should -Be $script:K.change.Kid
    }
    It 'the SECOND pinned support-change key (a key roll) verifies' {
        (Test-Request -Request (New-ChangeRequest -Key change2)).Ok | Should -BeTrue
    }
    It 'refused <Code>: <Case>' -ForEach @(
        @{ Case = 'signed with the UPDATE key';            Code = 'keyId';     Make = { New-ChangeRequest -Key update } }
        @{ Case = 'signed with the SUPPORT-QUERY key';     Code = 'keyId';     Make = { New-ChangeRequest -Key query } }
        @{ Case = 'a key that is not pinned';              Code = 'keyId';     Make = { New-ChangeRequest -Key stranger } }
        @{ Case = 'a pinned kid, another key signed';      Code = 'signature'; Make = { New-ChangeRequest -Key stranger -KeyId $script:K.change.Kid } }
        @{ Case = 'the envelope changed after signing';    Code = 'signature'; Make = { $q = New-ChangeRequest; $o = $q.Text | ConvertFrom-Json; $e = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($o.signed.envelopeB64)).Replace('"role":"Admin"', '"role":"SuperAdmin"'); $o.signed.envelopeB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($e)); [pscustomobject]@{ Text = ($o | ConvertTo-Json -Compress -Depth 5) } } }
        @{ Case = 'another schema';                       Code = 'schema';    Make = { New-ChangeRequest -Envelope { param($e) $e.schema = 'invardia.support-query/1' } } }
        @{ Case = 'a field outside the set';              Code = 'schema';    Make = { New-ChangeRequest -Envelope { param($e) $e.extra = 'x' } } }
        @{ Case = 'a ticket that is not SUP-';            Code = 'schema';    Make = { New-ChangeRequest -Ticket 'T-1' } }
        @{ Case = 'a nonce that is not 32 hex';            Code = 'schema';    Make = { New-ChangeRequest -Nonce 'abc' } }
        @{ Case = 'another install';                      Code = 'install';   Make = { New-ChangeRequest -Envelope { param($e) $e.installId = 'inst-other' } } }
        @{ Case = 'another Invardia environment';         Code = 'install';   Make = { New-ChangeRequest -Envelope { param($e) $e.environmentId = 'env-other' } } }
        @{ Case = 'another product';                      Code = 'install';   Make = { New-ChangeRequest -Envelope { param($e) $e.product = 'pim' } } }
        @{ Case = 'issuedAt in the future';                Code = 'expired';   Make = { New-ChangeRequest -Issued $script:Now.AddMinutes(5) } }
        @{ Case = 'a window over 15 minutes';              Code = 'expired';   Make = { New-ChangeRequest -ValidMinutes 30 } }
        @{ Case = 'a body that is not the signed one';     Code = 'body';      Make = { New-ChangeRequest -BodyBytes ([Text.Encoding]::UTF8.GetBytes('{"principal":"x@contoso.example","principalType":"User","role":"SuperAdmin","scope":"all"}')) } }
        @{ Case = 'a body with a field outside the set';   Code = 'body';      Make = { New-ChangeRequest -Body { param($b) $b.op = 'remove' } } }
        @{ Case = 'a scoped role';                        Code = 'body';      Make = { New-ChangeRequest -Role 'Delegated' } }
        @{ Case = 'a scope other than all';               Code = 'body';      Make = { New-ChangeRequest -Body { param($b) $b.scope = 'domain:Identity' } } }
        @{ Case = 'a group named by name';                Code = 'body';      Make = { New-ChangeRequest -Type Group -Principal 'admins@contoso.example' } }
        @{ Case = 'a target that is not the body''s';     Code = 'target';    Make = { New-ChangeRequest -Envelope { param($e) $e.target.role = 'Reader' } } }
    ) {
        $v = Test-Request -Request (& $Make)
        $v.Ok | Should -BeFalse
        $v.Code | Should -Be $Code -Because $v.Why
    }
    It 'refused expired: the request reached the queue outside its window, or is 24 h late' {
        $q = New-ChangeRequest
        (Test-Request -Request $q -Received $script:Now.AddMinutes(20)).Code | Should -Be 'expired'
        (Test-Request -Request $q -Received $script:Now.AddMinutes(-10)).Code | Should -Be 'expired'
        $old = New-ChangeRequest -Issued $script:Now.AddHours(-26)
        (Test-Request -Request $old -Received $script:Now.AddHours(-26).AddMinutes(1)).Code | Should -Be 'expired'
    }
    It 'refused session: no open support session (none, closed, past its end)' {
        foreach ($s in @(@(), @([pscustomobject]@{ Ticket = $script:Ticket; UntilUtc = $script:Now.AddHours(2); Closed = $true }), @([pscustomobject]@{ Ticket = $script:Ticket; UntilUtc = $script:Now.AddMinutes(-1); Closed = $false }))) {
            (Test-Request -Request (New-ChangeRequest) -Sessions $s).Code | Should -Be 'session'
        }
    }
    It 'refused ticket: the open session is for another ticket' {
        (Test-Request -Request (New-ChangeRequest) -Sessions @([pscustomobject]@{ Ticket = 'SUP-2026-00001'; UntilUtc = $script:Now.AddHours(2); Closed = $false })).Code | Should -Be 'ticket'
    }
    It 'refused consent: the customer''s level or the recorded level is not setup' {
        foreach ($c in @(@('troubleshoot', 'setup'), @('setup', 'troubleshoot'), @('', 'setup'), @('setup', 'read'), @('setup', ''))) {
            (Test-Request -Request (New-ChangeRequest) -Consent $c[0] -Level $c[1]).Code | Should -Be 'consent'
        }
    }
    It 'refused install: this install''s own ids are not recorded' {
        (Test-Request -Request (New-ChangeRequest) -Install @{ EnvironmentId = ''; InstallId = '' }).Code | Should -Be 'install'
    }
    It 'not this path''s: an open / close message, text that is not JSON, an unreadable envelope, another action -- left alone' {
        ConvertFrom-SISupportAccessAddMessage -Text '{"SI_SUPPORT_ACTION":"open","SI_SUPPORT_LEVEL":"setup"}' | Should -BeNullOrEmpty
        ConvertFrom-SISupportAccessAddMessage -Text 'not json' | Should -BeNullOrEmpty
        ConvertFrom-SISupportAccessAddMessage -Text '{"requestB64":"eA==","signed":{"envelopeB64":"eA==","signature":"eA==","keyId":"k"}}' | Should -BeNullOrEmpty
        ConvertFrom-SISupportAccessAddMessage -Text (New-ChangeRequest -Envelope { param($e) $e.action = 'setting' }).Text | Should -BeNullOrEmpty
    }
    It 'an access-add message with a field outside { requestB64, signed } is refused schema' {
        $o = (New-ChangeRequest).Text | ConvertFrom-Json; $o | Add-Member -NotePropertyName extra -NotePropertyValue 1
        $x = ConvertFrom-SISupportAccessAddMessage -Text ($o | ConvertTo-Json -Compress -Depth 5)
        $x.Ok | Should -BeFalse; $x.Code | Should -Be 'schema'
    }
}

Describe 'the session record as the grant job writes it, with many sessions on record (3.1.102: the updater saw none)' {
    BeforeAll {
        # the grant job's writer shape (SI-SupportGrant.ps1: newest first; openedUtc, untilUtc, closedUtc, level, ticket,
        # sessionId): the newest one OPEN for the request's ticket, 14 older ones closed, for other tickets
        $list = [System.Collections.Generic.List[object]]::new()
        $list.Add([ordered]@{ openedUtc = (& $script:Iso $script:Now.AddMinutes(-10)); untilUtc = (& $script:Iso $script:Now.AddHours(2)); closedUtc = $null; level = 'setup'
                              ticket = $script:Ticket; sessionId = [guid]::NewGuid().ToString('D') })
        for ($i = 1; $i -le 14; $i++) {
            $o = $script:Now.AddDays(-$i)
            $list.Add([ordered]@{ openedUtc = (& $script:Iso $o); untilUtc = (& $script:Iso $o.AddHours(4)); closedUtc = (& $script:Iso $o.AddHours(1)); level = 'setup'
                                  ticket = ('SUP-2026-{0:d5}' -f (100 + $i)); sessionId = [guid]::NewGuid().ToString('D') })
        }
        $script:Rec15 = ConvertTo-SITestJsonArray $list.ToArray()
        # a fake store for the updater's step: the install's records, ONE hand-over row, the claim taken (no Entra seam,
        # so a request that passes every check ends 'failed: Entra cannot be asked from this run')
        $script:FakeApply = [pscustomobject]@{ Pending = @(); Sessions = '' }
        $script:FakeStore = [pscustomobject]@{ Invoke = {
            param($Sql, $Params, $Mode)
            if ($Sql -match 'AS Ready') { return , @(@{ Ready = 1 }) }
            if ($Sql -match "WHERE Name LIKE N'SupportChange:") { return , @($script:FakeApply.Pending) }
            if ($Sql -match 'FROM cfg\.SupportQueryInstall') { return , @(@{ InstallId = $script:Install.InstallId; EnvironmentId = $script:Install.EnvironmentId; SupportLevel = 'setup' }) }
            if ($Sql -match 'AS Consent') { return , @(@{ Consent = 'setup' }) }
            if ($Sql -match 'FROM cfg\.SupportGrant AS g') { return , @(@{ Value = $script:FakeApply.Sessions }) }
            if ($Sql -match 'AS Value') { return , @(@{ Value = '' }) }
            if ($Mode -eq 'reader') { return , @() }
            return 1
        } }
        function script:Invoke-FakeApply {
            param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)][string]$Sessions)
            $script:FakeApply.Sessions = $Sessions
            $script:FakeApply.Pending = @(@{ Name = 'SupportChange:' + $Request.RequestId; Value = (ConvertTo-SISupportAccessAddHandoverValue -Text $Request.Text -InsertedUtc $script:Now)
                                             UpdatedAt = (& $script:Iso $script:Now); UpdatedBy = 'caj-si-support-grant' })
            Invoke-SISupportAccessAddApply -Store $script:FakeStore -NowUtc $script:Now
        }
    }
    It 'the record reads as 15 entries, one of them open for the ticket' {
        $s = @(ConvertFrom-SISupportAccessAddSessions -Value $script:Rec15 | ForEach-Object { $_ })
        $s.Count | Should -Be 15
        @($s | Where-Object { -not $_.Closed -and $_.UntilUtc -gt $script:Now -and $_.Ticket -eq $script:Ticket }).Count | Should -Be 1
    }
    It 'the check finds the open session also when handed the record one array level deeper' {
        $nested = @(ConvertFrom-SISupportAccessAddSessions -Value $script:Rec15)
        (Test-Request -Request (New-ChangeRequest) -Sessions $nested).Ok | Should -BeTrue
        $flat = @(ConvertFrom-SISupportAccessAddSessions -Value $script:Rec15 | ForEach-Object { $_ })
        (Test-Request -Request (New-ChangeRequest) -Sessions $flat).Ok | Should -BeTrue
        # and still refused when that one is closed / for another ticket, whatever the shape
        $closed = @(, @($flat | ForEach-Object { [pscustomobject]@{ Ticket = $_.Ticket; UntilUtc = $_.UntilUtc; Closed = $true } }))
        (Test-Request -Request (New-ChangeRequest) -Sessions $closed).Code | Should -Be 'session'
        (Test-Request -Request (New-ChangeRequest -Ticket 'SUP-2026-00999') -Sessions $nested).Code | Should -Be 'ticket'
    }
    It 'the updater''s step: a request inside the open session passes every check (never refused session) with 15 sessions on record' {
        $q = New-ChangeRequest
        $r = Invoke-FakeApply -Request $q -Sessions $script:Rec15
        @($r.Results).Count | Should -Be 1
        $r.Results[0].Result | Should -Not -Be 'session' -Because ($r.Lines -join ' | ')
        $r.Results[0].Result | Should -Be 'failed' -Because 'past every check and the claim, this fake has no Entra seam'
        ($r.Lines -join "`n") | Should -Match 'Entra cannot be asked from this run'
    }
    It 'the updater''s step with ONE session on record, and with none open (the guard still holds)' {
        $one = ConvertTo-SITestJsonArray @([ordered]@{ openedUtc = (& $script:Iso $script:Now.AddMinutes(-5)); untilUtc = (& $script:Iso $script:Now.AddHours(2)); closedUtc = $null; level = 'setup'; ticket = $script:Ticket })
        (Invoke-FakeApply -Request (New-ChangeRequest) -Sessions $one).Results[0].Result | Should -Be 'failed'
        $none = $script:Rec15 -replace '"closedUtc":null', ('"closedUtc":"{0}"' -f (& $script:Iso $script:Now.AddMinutes(-1)))
        (Invoke-FakeApply -Request (New-ChangeRequest) -Sessions $none).Results[0].Result | Should -Be 'session'
    }
}

Describe 'a counter-proof per guard: taken out of a copy of the code, its bad request is no longer refused for that reason' {
    It 'the key / signature guard' {
        $mut = New-Mutant -Function 'Test-SISupportAccessAddRequest' -Remove @('if (-not $sig -or -not $sig.Ok)')
        foreach ($k in 'update', 'stranger') { (Test-Request -Request (New-ChangeRequest -Key $k) -Function $mut).Code | Should -Not -BeIn @('keyId', 'signature') }
    }
    It 'the <Code> guard' -ForEach @(
        @{ Code = 'schema';  Remove = @("(& `$no 'schema' (`"schema is not"); Make = { New-ChangeRequest -Envelope { param($e) $e.schema = 'invardia.support-query/1' } } }
        @{ Code = 'install'; Remove = @("(& `$no 'install'"); Make = { New-ChangeRequest -Envelope { param($e) $e.installId = 'inst-other' } } }
        @{ Code = 'expired'; Remove = @("(& `$no 'expired'"); Make = { New-ChangeRequest -Issued $script:Now.AddMinutes(5) } }
        @{ Code = 'body';    Remove = @("(& `$no 'body' 'the body is not the one"); Make = { New-ChangeRequest -BodyBytes ([Text.Encoding]::UTF8.GetBytes('{"principal":"x@contoso.example","principalType":"User","role":"SuperAdmin","scope":"all"}')) } }
        @{ Code = 'target';  Remove = @("(& `$no 'target' 'the signed target"); Make = { New-ChangeRequest -Envelope { param($e) $e.target.role = 'Reader' } } }
    ) {
        $q = & $Make
        (Test-Request -Request $q).Code | Should -Be $Code
        $mut = New-Mutant -Function 'Test-SISupportAccessAddRequest' -Remove $Remove
        (Test-Request -Request $q -Function $mut).Code | Should -Not -Be $Code
    }
    It 'the session, ticket and consent guards' {
        $q = New-ChangeRequest
        $m1 = New-Mutant -Function 'Test-SISupportAccessAddRequest' -Remove @("(& `$no 'session'")
        (Test-Request -Request $q -Sessions @() -Function $m1).Code | Should -Not -Be 'session'
        $m2 = New-Mutant -Function 'Test-SISupportAccessAddRequest' -Remove @("(& `$no 'ticket'")
        (Test-Request -Request $q -Sessions @([pscustomobject]@{ Ticket = 'SUP-2026-00001'; UntilUtc = $script:Now.AddHours(2); Closed = $false }) -Function $m2).Ok | Should -BeTrue
        $m3 = New-Mutant -Function 'Test-SISupportAccessAddRequest' -Remove @("(& `$no 'consent'")
        (Test-Request -Request $q -Consent 'troubleshoot' -Function $m3).Ok | Should -BeTrue
    }
    It 'the never-lower guard of the plan' {
        $cur = @{ Role = 'SuperAdmin'; Version = 7; ScopeJson = $null }
        (Get-SISupportAccessAddPlan -Role 'Reader' -Current $cur).Action | Should -Be 'would-lower'
        $mut = New-Mutant -Function 'Get-SISupportAccessAddPlan' -Remove @('if ($have -gt $want)')
        (& $mut -Role 'Reader' -Current $cur).Action | Should -Be 'raise' -Because 'without the guard a SuperAdmin would be lowered'
    }
}

Describe 'a guest from another tenant is refused (framework SUPPORT-ADD-PERSON-1 point 1)' {
    BeforeAll {
        $script:Member = [pscustomobject]@{ id = '1a2b3c4d-0000-4000-8000-00000000aa01'; displayName = 'Member'; userPrincipalName = 'member@contoso.example'; accountEnabled = $true; userType = 'Member'; creationType = $null; externalUserState = $null }
        $script:GuestCases = @(
            @{ Name = 'userType Guest';             User = [pscustomobject]@{ id = '1a2b3c4d-0000-4000-8000-00000000aa02'; userPrincipalName = 'x@contoso.example'; accountEnabled = $true; userType = 'Guest' } }
            @{ Name = 'a #EXT# sign-in name';      User = [pscustomobject]@{ id = '1a2b3c4d-0000-4000-8000-00000000aa03'; userPrincipalName = 'x_partner.example#EXT#@contoso.onmicrosoft.com'; accountEnabled = $true; userType = 'Member' } }
            @{ Name = 'creationType Invitation';    User = [pscustomobject]@{ id = '1a2b3c4d-0000-4000-8000-00000000aa04'; userPrincipalName = 'x@contoso.example'; accountEnabled = $true; userType = 'Member'; creationType = 'Invitation' } }
            @{ Name = 'an externalUserState';       User = [pscustomobject]@{ id = '1a2b3c4d-0000-4000-8000-00000000aa05'; userPrincipalName = 'x@contoso.example'; accountEnabled = $true; userType = 'Member'; externalUserState = 'Accepted' } }
        )
        $script:Body = [pscustomobject]@{ Principal = '1a2b3c4d-0000-4000-8000-00000000aa09'; PrincipalType = 'User'; Role = 'Admin'; Scope = 'all' }
    }
    It 'a member of the install''s own tenant is found' {
        Test-SISupportAccessAddGuest -User $script:Member | Should -BeFalse
        (Find-SISupportAccessAddPrincipal -Body $script:Body -Graph { param($u) $script:Member }).Ok | Should -BeTrue
    }
    It 'refused guest: <Name>' -ForEach @(
        @{ Name = 'userType Guest' }, @{ Name = 'a #EXT# sign-in name' }, @{ Name = 'creationType Invitation' }, @{ Name = 'an externalUserState' }
    ) {
        $u = @($script:GuestCases | Where-Object { $_.Name -eq $Name })[0].User
        Test-SISupportAccessAddGuest -User $u | Should -BeTrue
        $r = Find-SISupportAccessAddPrincipal -Body $script:Body -Graph { param($x) $u }.GetNewClosure()
        $r.Ok | Should -BeFalse; $r.Code | Should -Be 'guest'
    }
    It 'a #EXT# sign-in name in the request is refused before Entra is asked' {
        $script:Asked = 0
        $r = Find-SISupportAccessAddPrincipal -Body ([pscustomobject]@{ Principal = 'x_partner.example#EXT#@contoso.onmicrosoft.com'; PrincipalType = 'User'; Role = 'Admin'; Scope = 'all' }) -Graph { param($x) $script:Asked++; $null }
        $r.Code | Should -Be 'guest'; $script:Asked | Should -Be 0
    }
    It 'counter-proof: without the guest check a guest would be added' {
        $mut = New-Mutant -Function 'Find-SISupportAccessAddPrincipal' -Remove @('if (Test-SISupportAccessAddGuest -User $u)')
        $g = $script:GuestCases[0].User
        (& $mut -Body $script:Body -Graph { param($x) $g }.GetNewClosure()).Ok | Should -BeTrue -Because 'the guest check is what refuses it'
    }
}

Describe 'add or raise only (the plan)' {
    It '<Case>' -ForEach @(
        @{ Case = 'no row: add';                         Role = 'Admin';      Cur = $null;                                            Want = 'add' }
        @{ Case = 'Reader -> Admin: raise';              Role = 'Admin';      Cur = @{ Role = 'Reader'; Version = 3 };               Want = 'raise' }
        @{ Case = 'Delegated -> SuperAdmin: raise';      Role = 'SuperAdmin'; Cur = @{ Role = 'Delegated'; Version = 3; ScopeJson = '{"entries":[]}' }; Want = 'raise' }
        @{ Case = 'the same role: already';              Role = 'Admin';      Cur = @{ Role = 'Admin'; Version = 3 };                Want = 'already' }
        @{ Case = 'a higher role: never lowered';        Role = 'Reader';     Cur = @{ Role = 'Admin'; Version = 3 };                Want = 'would-lower' }
        @{ Case = 'the same role with a scope: refused'; Role = 'Reader';     Cur = @{ Role = 'Reader'; Version = 3; ScopeJson = '{"x":1}' }; Want = 'would-lower' }
    ) {
        $p = Get-SISupportAccessAddPlan -Role $Role -Current $Cur
        $p.Action | Should -Be $Want
        if ($Want -eq 'raise') { $p.Expected | Should -Be 3 }
        if ($Want -eq 'add') { $p.Expected | Should -BeNullOrEmpty }
    }
    It 'a raise keeps the person''s mail forward (WriteSql writes ForwardTo as given)' {
        (Get-SISupportAccessAddPlan -Role 'Admin' -Current @{ Role = 'Reader'; Version = 3; ForwardTo = 'anna@contoso.example' }).ForwardTo | Should -Be 'anna@contoso.example'
    }
    It 'the line Invardia reads has one fixed shape' {
        Get-SISupportAccessAddLine -Stage apply -RequestId 'a-b' -Result 'added' -Principal $script:UserId -Role 'Admin' -ChangeId 12 |
            Should -BeExactly "SUPPORT-CHANGE stage=apply action=access-add requestId=a-b result=added principal=$($script:UserId) role=Admin changeId=12 row=none"
        Get-SISupportAccessAddLine -Stage intake -RequestId '' -Result 'Key Id!' -Principal '' -Role '' -ChangeId $null | Should -BeExactly 'SUPPORT-CHANGE stage=intake action=access-add requestId=none result=keyid principal=none role=none changeId=none row=none'
    }
}

Describe 'the support grant job: a change request is its own request, handed over AS RECEIVED' {
    BeforeAll {
        # a fake Pro database for the grant job (plain blocks, never .GetNewClosure(): a closure cannot see this file's functions);
        # the state lives in $script:Job
        $script:FakePro = {
            param($Sql, $Params, $Mode)
            $st = $script:Job
            $st.Calls.Add([pscustomobject]@{ Sql = [string]$Sql; Params = $Params; Mode = $Mode })
            if ($Sql -match 'SupportGrantSweep') { return , @(@{ Database = 'pro'; Closed = 0; RolesRemoved = 0; UserPresent = 1; ReadOnlyHeld = 1 }) }
            if ($Sql -match 'FROM cfg\.SupportQueryInstall') { return , @(@{ InstallId = $script:Install.InstallId; EnvironmentId = $script:Install.EnvironmentId; SupportLevel = $st.Level }) }
            if ($Sql -match 'SupportGrantStatus') { return , @(@{ Database = 'pro'; Signed = 1; Consent = $st.Consent }) }
            if ($Sql -match 'FROM cfg\.SupportGrant AS g') { return (ConvertTo-SITestJsonArray @([ordered]@{ openedUtc = (& $script:Iso $script:Now.AddMinutes(-5)); untilUtc = (& $script:Iso $script:Now.AddHours(3)); closedUtc = $null; level = 'setup'; ticket = $script:Ticket })) }
            if ($Sql -match 'INSERT cfg\.AuditEvent') { $st.Audit.Add((($Params.Values | ForEach-Object { "$_" }) -join '|')); return 1 }
            if ($Sql -match 'INSERT cfg\.InstallState') { if ($st.Handed.ContainsKey($Params.Name)) { return 0 }; $st.Handed[$Params.Name] = $Params.Value; return 1 }
            , @()
        }
        $script:ChangeSeam = { param($M, $C) Invoke-SISupportAccessAddIntake -Message $M -Change $C -Invoke $script:FakePro -NowUtc $script:Now -Wake { param($rid) $script:Job.Woken.Add($rid); 'asked' } }
        $script:RunJob = {
            param([object[]]$Messages, [string]$Consent = 'setup', [switch]$NoChange)
            $script:Job = @{ Calls = [System.Collections.Generic.List[object]]::new(); Audit = [System.Collections.Generic.List[string]]::new(); Handed = @{}; Level = 'setup'; Consent = $Consent; Woken = [System.Collections.Generic.List[string]]::new()
                             Messages = @($Messages); Removed = [System.Collections.Generic.List[string]]::new(); Said = [System.Collections.Generic.List[string]]::new() }
            $r = Invoke-SISupportGrantJob -Databases ([ordered]@{ pro = $script:FakePro }) -Receive { foreach ($m in $script:Job.Messages) { $m } } -Remove { param($m) $script:Job.Removed.Add([string]$m.Id) } `
                    -NowUtc $script:Now -Say { param($l, $t) $script:Job.Said.Add("[$l] $t") } -Change $(if ($NoChange) { $null } else { $script:ChangeSeam })
            [pscustomobject]@{ R = $r; State = $script:Job; Removed = $script:Job.Removed.ToArray(); Said = $script:Job.Said.ToArray() }
        }
        $script:QM = { param([string]$Text, [datetime]$At = $script:Now) [pscustomobject]@{ Id = [guid]::NewGuid().ToString(); PopReceipt = 'pr'; Inserted = $At; Text = $Text } }
    }
    It 'valid: deleted, handed over as received (one row, the queue''s insertion time), the updater asked; no SUPPORT-GRANT line' {
        $q = New-ChangeRequest
        $m = & $script:QM $q.Text
        $x = & $script:RunJob @($m)
        $x.Removed | Should -Be @($m.Id)
        $x.R.Line | Should -BeNullOrEmpty -Because 'nothing was opened or closed'
        $x.R.ExitCode | Should -Be 0
        @($x.R.ChangeLines) | Should -HaveCount 1
        $x.R.ChangeLines[0] | Should -Match "^SUPPORT-CHANGE stage=intake action=access-add requestId=$($q.RequestId) result=queued principal=$($script:UserId) role=Admin"
        $x.State.Handed.Keys | Should -Be @("SupportChange:$($q.RequestId)")
        $hv = ConvertFrom-SISupportAccessAddHandoverValue -Value $x.State.Handed["SupportChange:$($q.RequestId)"]
        $hv.Text | Should -BeExactly $m.Text
        $hv.InsertedUtc | Should -Be $script:Now
        @($x.State.Woken) | Should -Be @($q.RequestId)
        @($x.State.Calls | Where-Object { $_.Sql -match 'SupportGrantOpen|SupportGrantClose' }).Count | Should -Be 0 -Because 'a change request is never an open or a close'
    }
    It 'refused (consent troubleshoot): nothing handed over, nobody asked, the line says why, exit 3' {
        $x = & $script:RunJob @(& $script:QM (New-ChangeRequest).Text) -Consent 'troubleshoot'
        $x.State.Handed.Count | Should -Be 0; $x.State.Woken.Count | Should -Be 0
        $x.R.ChangeLines[0] | Should -Match 'result=consent'
        $x.R.ExitCode | Should -Be 3
    }
    It 'refused (a bad signature): nothing handed over, exit 4' {
        $x = & $script:RunJob @(& $script:QM (New-ChangeRequest -Key stranger).Text)
        $x.State.Handed.Count | Should -Be 0
        $x.R.ChangeLines[0] | Should -Match 'result=keyid'
        @($x.State.Audit | Where-Object { $_ -match 'support\.change\.refuse' -and $_ -match 'keyid' }).Count | Should -Be 1 -Because '#1712 (a): a refusal at intake is on the audit trail'
        $x.R.ExitCode | Should -Be 4
    }
    It 'the same request twice: handed over once, the second is a replay' {
        $q = New-ChangeRequest
        $x = & $script:RunJob @((& $script:QM $q.Text), (& $script:QM $q.Text))
        $x.State.Handed.Count | Should -Be 1
        @($x.R.ChangeLines | Where-Object { $_ -match 'result=queued' }).Count | Should -Be 1
        @($x.R.ChangeLines | Where-Object { $_ -match 'result=replay' }).Count | Should -Be 1
        @($x.State.Audit | Where-Object { $_ -match 'support\.change\.refuse' }).Count | Should -Be 1 -Because 'the replay is recorded; the accepted one is no refusal'
    }
    It 'no change seam (an image without the change file): refused not-prepared, still deleted' {
        $m = & $script:QM (New-ChangeRequest).Text
        $x = & $script:RunJob @($m) -NoChange
        $x.Removed | Should -Be @($m.Id)
        $x.R.ChangeLines[0] | Should -Match 'result=not-prepared'
    }
    It 'an open / close message is never taken for a change request (it stays for the open / close selection)' {
        $open = '{"SI_SUPPORT_ACTION":"open","SI_SUPPORT_LEVEL":"setup","SI_SUPPORT_MAXUNTIL":"2099-01-01T00:00:00Z","SI_SUPPORT_REASON":"x"}'
        $s = Split-SISupportGrantChangeMessages -Messages @((& $script:QM $open), (& $script:QM (New-ChangeRequest).Text))
        @($s.Changes).Count | Should -Be 1
        @($s.Rest).Count | Should -Be 1
        $s.Rest[0].Text | Should -BeExactly $open
    }
}

Describe 'the heartbeat field SupportChanges: ON on every ring, off by its switch' {
    It 'auto = on for rings 0-3 and an unknown ring; off turns it off everywhere; a ring list names its rings' {
        foreach ($r in 0, 1, 2, 3, $null) {
            (Resolve-SIUplinkSupportChangesSwitch -Value $null -EnvValue '' -Ring $r -RingUnknownOn).On | Should -BeTrue -Because "ring '$r'"
            (Resolve-SIUplinkSupportChangesSwitch -Value 'off' -EnvValue '' -Ring $r -RingUnknownOn).On | Should -BeFalse -Because "the way back, ring '$r'"
            (Resolve-SIUplinkSupportChangesSwitch -Value $null -EnvValue 'off' -Ring $r -RingUnknownOn).On | Should -BeFalse -Because "the way back by the job's variable, ring '$r'"
        }
        (Resolve-SIUplinkSupportChangesSwitch -Value $null -EnvValue '0' -Ring 0).On | Should -BeTrue
        (Resolve-SIUplinkSupportChangesSwitch -Value $null -EnvValue '0' -Ring 1).On | Should -BeFalse
    }
    It 'the record: its entries, newest first, at most 20; the field left out when the record is missing or not readable' {
        $v = ConvertTo-SITestJsonArray @(1..25 | ForEach-Object { [ordered]@{ requestId = "r$_"; result = 'added'; changeId = $_; atUtc = '2026-12-16T10:00:00Z'; ticket = 'SUP-1'; principal = 'p'; role = 'Admin' } })
        $w = @(ConvertFrom-SISupportAccessAddReport -Value $v | ForEach-Object { $_ })
        $w.Count | Should -Be 20
        $w[0].requestId | Should -Be 'r1'; $w[0].changeId | Should -Be 1; $w[0].action | Should -Be 'access-add'
        Get-SISupportChangesField -Value 'not json' | Should -BeNullOrEmpty
        Get-SISupportChangesField -Value '' | Should -BeNullOrEmpty
    }
    It 'a real heartbeat: sent with no setting made (also with an unknown ring); off = not sent; no record or an unreadable one = left out; the heartbeat always goes' {
        . (Join-Path $script:Root 'engine/_shared/SI-TelemetrySend.ps1')
        $now = [datetime]::UtcNow
        $at = $now.AddHours(-1).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $record = ConvertTo-SITestJsonArray @([ordered]@{ requestId = 'r1'; result = 'added'; changeId = 1; atUtc = $at; ticket = 'SUP-1'; principal = 'p'; role = 'Admin' })
        $keep = @{ G = $global:SI_Uplink_SendSupportChanges; E = $env:SI_UPLINK_SENDSUPPORTCHANGES }
        $tick = {
            param($Ring, $Value)
            $sent = New-Object System.Collections.Generic.List[string]
            $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'; Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.91'
                Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = $Ring; InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = '' }
            $off = @{}; foreach ($n in 'Pipeline', 'Jobs', 'Sources', 'Database', 'Update', 'Mail', 'Warnings', 'Security') { $off[$n] = $false }
            $transport = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $sent.Add(($Record | ConvertTo-Json -Depth 8 -Compress)); [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = '' } }.GetNewClosure()
            $r = Send-SIHeartbeatTick -Context $ctx -Transport $transport -Now $now -HeartbeatCounts { @{} } -Collections $false -RunProgress $false -FieldSwitch $off -SupportSessionRows @() -SupportChangesValue $Value
            $r.Status | Should -Be 'sent'
            $sent[$sent.Count - 1] | ConvertFrom-Json
        }
        try {
            $global:SI_Uplink_SendSupportChanges = $null; $env:SI_UPLINK_SENDSUPPORTCHANGES = $null
            foreach ($ring in 1, 3, $null) {
                $f = (& $tick $ring $record).SupportChanges
                $f.count24h | Should -Be 1 -Because "ring '$ring'"
                $f.last.kind | Should -BeExactly 'access-add'; $f.last.ticket | Should -BeExactly 'SUP-1'
            }
            foreach ($none in '', 'not json') { (& $tick 1 $none).PSObject.Properties['SupportChanges'] | Should -BeNullOrEmpty -Because "record '$none'" }
            $global:SI_Uplink_SendSupportChanges = 'off'
            (& $tick 1 $record).PSObject.Properties['SupportChanges'] | Should -BeNullOrEmpty -Because 'the setting turns it off again'
        } finally { $global:SI_Uplink_SendSupportChanges = $keep.G; $env:SI_UPLINK_SENDSUPPORTCHANGES = $keep.E }
    }
}

Describe 'wiring' {
    It 'the grant job''s entry passes the change seam and prints each SUPPORT-CHANGE line' {
        $e = [IO.File]::ReadAllText((Join-Path $script:Root 'engine/support-grant/Invoke-SISupportGrant.ps1'))
        $e | Should -Match ([regex]::Escape('-Report $report -Change $change'))
        $e | Should -Match ([regex]::Escape('foreach ($l in @($r.ChangeLines)) { if ($l) { Write-Host $l } }'))
    }
    It 'the updater runs the step on every run, BEFORE an apply-settings run ends' {
        $u = [IO.File]::ReadAllText((Join-Path $script:Root 'container/updater/Start-SIUpdater.ps1'))
        $call = $u.IndexOf('$null = Invoke-SIUpdaterSupportChangeStep -Store $proStore -Env $Env')
        $call | Should -BeGreaterThan 0
        $end = $u.IndexOf("if (`$updMode -eq 'apply-settings') {`n", [StringComparison]::Ordinal); if ($end -lt 0) { $end = $u.IndexOf("if (`$updMode -eq 'apply-settings') {`r`n", [StringComparison]::Ordinal) }
        $call | Should -BeLessThan $end
    }
    It 'the updater image carries the step''s files (setup\ and engine\_shared\ with Invardia''s helper)' {
        $d = [IO.File]::ReadAllText((Join-Path $script:Root 'container/updater/Dockerfile'))
        $d | Should -Match '(?m)^COPY setup/ /si/setup/'
        $d | Should -Match '(?m)^COPY engine/_shared/ /si/engine/_shared/'
        foreach ($f in 'setup/_shared/SI-SupportAccessAddApply.ps1', 'setup/_shared/SI-AccessWrite.ps1', 'engine/_shared/SI-SupportAccessAdd.ps1', 'engine/_shared/vendor/support-query/SupportQuery.ps1') { Test-Path -LiteralPath (Join-Path $script:Root $f) | Should -BeTrue }
    }
    It 'the schema adds the journal additively; the configuration set lists it as not configuration' {
        $s = [IO.File]::ReadAllText((Join-Path $script:Root 'sql/si-pro-settings.sql'))
        $s | Should -Match "IF OBJECT_ID\(N'cfg\.SupportChangeJournal'\) IS NULL\r?\nCREATE TABLE cfg\.SupportChangeJournal"
        $s | Should -Match 'CONSTRAINT UQ_SupportChangeJournal_Nonce UNIQUE'
        $ce = Get-Content -Raw (Join-Path $script:Root 'config/config-entities.locked.json') | ConvertFrom-Json
        @($ce.notConfiguration | Where-Object table -eq 'cfg.SupportChangeJournal').Count | Should -Be 1
    }
}

Describe 'ON THE TEST SQL SERVER (TEST_SQL_*): the updater carries it out' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:Db = 'SIAddPerson' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        function script:New-Seam([string]$Db) {
            $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True"
            {
                param([string]$sql, $p, [string]$mode)
                $cn = New-Object System.Data.SqlClient.SqlConnection($cs); $cn.Open()
                try {
                    $c = $cn.CreateCommand(); $c.CommandText = $sql; $c.CommandTimeout = 120
                    if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                    switch ($mode) {
                        'scalar' { $v = $c.ExecuteScalar(); if ($v -is [DBNull]) { return $null }; return $v }
                        { $_ -in 'reader', 'rows' } {
                            $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                            while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $(if ($r.IsDBNull($i)) { $null } else { $r.GetValue($i) }) }; $rows.Add($h) }
                            $r.Close(); return , $rows.ToArray()
                        }
                        default { return $c.ExecuteNonQuery() }
                    }
                } finally { $cn.Close() }
            }.GetNewClosure()
        }
        $m = New-Seam 'master'
        [void](& $m "IF DB_ID(N'$($script:Db)') IS NOT NULL BEGIN ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]; END; CREATE DATABASE [$($script:Db)]; ALTER DATABASE [$($script:Db)] SET RECOVERY SIMPLE;" @{} 'nonquery')
        $script:S = New-Seam $script:Db
        $sql = [IO.File]::ReadAllText((Join-Path $script:Root 'sql/si-pro-settings.sql'))
        foreach ($bt in [regex]::Split($sql, '(?m)^\s*$') | Where-Object { ([regex]::Replace($_, '(?m)^\s*--.*$', '')).Trim() }) { [void](& $script:S $bt @{} 'nonquery') }
        $script:Store = [pscustomobject]@{ Invoke = $script:S }
        $script:Admin = '0a0a0a0a-0000-4000-8000-0000000000ad'
        # the install's own records: its ids and level (the updater writes them), the customer's consent, an open session
        [void](& $script:S "INSERT cfg.SupportQueryInstall (Id, InstallId, EnvironmentId, SupportLevel, UpdatedBy) VALUES (1, @i, @e, N'setup', N'caj-si-updater');" @{ i = $script:Install.InstallId; e = $script:Install.EnvironmentId } 'nonquery')
        [void](& $script:S "INSERT cfg.SupportConsent (Id, AppId, [Level], Source, ConsentedBy) VALUES (1, NEWID(), N'setup', N'customer', N'admin@contoso.example');" @{} 'nonquery')
        # more than one session on record, as at a real install (3.1.102: with 2+ entries the updater saw none open): the marks and grants of
        # the signed procedures, the older two closed. The list the job keeps for show is not asked.
        [void](& $script:S @"
DECLARE @a uniqueidentifier = NEWID(), @b uniqueidentifier = NEWID(), @c uniqueidentifier = NEWID(), @n datetime2(0) = SYSUTCDATETIME();
INSERT cfg.SupportJitMarker (GrantId, RoleName, Sid, PreExisting, AddedUtc, ExpiresUtc, ClosedUtc) VALUES (@a, N'db_datareader', 0x01, 0, DATEADD(day, -5, @n), DATEADD(hour, -116, @n), DATEADD(hour, -119, @n)),
  (@b, N'db_owner', 0x01, 0, DATEADD(day, -2, @n), DATEADD(hour, -44, @n), DATEADD(hour, -47, @n)), (@c, N'db_owner', 0x01, 0, DATEADD(minute, -10, @n), DATEADD(hour, 6, @n), NULL);
INSERT cfg.SupportGrant (GrantId, Action, LevelAsked, LevelGranted, MaxUntilUtc, Ticket, Outcome, AtUtc) VALUES (@a, N'open', N'troubleshoot', N'troubleshoot', DATEADD(hour, -116, @n), N'SUP-2026-00102', N'granted', DATEADD(day, -5, @n)),
  (@b, N'open', N'setup', N'setup', DATEADD(hour, -44, @n), N'SUP-2026-00101', N'granted', DATEADD(day, -2, @n)), (@c, N'open', N'setup', N'setup', DATEADD(hour, 6, @n), @t, N'granted', DATEADD(minute, -10, @n));
"@ @{ t = $script:Ticket } 'nonquery')
        # the install's one SuperAdmin, saved on the Access page (the same statement)
        $o = @(& $script:S (Get-SIAccessWriteSql) ([ordered]@{ PrincipalId = $script:Admin; PrincipalType = 'User'; DisplayName = 'Admin One'; Role = 'SuperAdmin'; ScopeJson = $null; AccountMail = 'admin@contoso.example'; ForwardTo = $null; Expected = $null; By = 'admin@contoso.example'; Reason = 'the first SuperAdmin' }) 'reader')[0]
        $o.Outcome | Should -Be 'Saved'
        # Entra (the install's own tenant): the people the tests name
        $script:Dir = @{
            $script:UserId                              = [pscustomobject]@{ id = $script:UserId; displayName = 'Colleague Two'; userPrincipalName = 'colleague@contoso.example'; mail = 'colleague@contoso.example'; accountEnabled = $true; userType = 'Member' }
            'guest_partner.example#EXT#@contoso.onmicrosoft.com' = [pscustomobject]@{ id = '2b2b2b2b-0000-4000-8000-0000000000b2'; displayName = 'Guest Three'; userPrincipalName = 'guest_partner.example#EXT#@contoso.onmicrosoft.com'; mail = 'guest@partner.example'; accountEnabled = $true; userType = 'Guest' }
            '3c3c3c3c-0000-4000-8000-0000000000c3'      = [pscustomobject]@{ id = '3c3c3c3c-0000-4000-8000-0000000000c3'; displayName = 'Disabled Four'; accountEnabled = $false }
            '4d4d4d4d-0000-4000-8000-0000000000d4'      = [pscustomobject]@{ id = '4d4d4d4d-0000-4000-8000-0000000000d4'; displayName = 'Mail list'; securityEnabled = $false }
            '5e5e5e5e-0000-4000-8000-0000000000e5'      = [pscustomobject]@{ id = '5e5e5e5e-0000-4000-8000-0000000000e5'; displayName = 'SI admins'; securityEnabled = $true }
            '6f6f6f6f-0000-4000-8000-0000000000f6'      = [pscustomobject]@{ id = '6f6f6f6f-0000-4000-8000-0000000000f6'; displayName = 'Reader Six'; userPrincipalName = 'six@contoso.example'; accountEnabled = $true }
            $script:Admin                               = [pscustomobject]@{ id = $script:Admin; displayName = 'Admin One'; userPrincipalName = 'admin@contoso.example'; mail = 'admin@contoso.example'; accountEnabled = $true }
        }
        $script:Graph = { param([string]$Uri) $k = [uri]::UnescapeDataString(($Uri -replace '^https://graph\.microsoft\.com/beta/(users|groups)/', '' -replace '\?.*$', '')); if ($script:Dir.ContainsKey($k)) { $script:Dir[$k] } else { $null } }
        $script:Mails = [System.Collections.Generic.List[object]]::new()
        $script:Mail = { param($n) $script:Mails.Add($n); $true }
        # one request through the whole path: the engine's hand-over (its own statement), then the updater's step
        function script:Invoke-Path {
            param([Parameter(Mandatory)]$Request, [datetime]$Inserted = $script:Now, $Store = $script:Store, [switch]$NoHandover)
            if (-not $NoHandover) {
                $saved = & $script:S (Get-SISupportAccessAddHandoverSql -Name Write) @{ Name = 'SupportChange:' + $Request.RequestId; Value = (ConvertTo-SISupportAccessAddHandoverValue -Text $Request.Text -InsertedUtc $Inserted) } 'scalar'
                "$saved" | Should -Be '1'
            }
            Invoke-SISupportAccessAddApply -Store $Store -Graph $script:Graph -NowUtc $script:Now -Mail $script:Mail
        }
        function script:Get-Row([string]$Id) { @(& $script:S (Get-SIAccessReadOneSql) @{ PrincipalId = $Id } 'reader')[0] }
        function script:Get-ChangeCount([string]$Id) { [int](& $script:S "SELECT COUNT(*) FROM cfg.ChangeLog WHERE Name = N'access/' + @p;" @{ p = $Id } 'scalar') }
        function script:Get-Journal([string]$Rid) { @(& $script:S 'SELECT * FROM cfg.SupportChangeJournal WHERE RequestId = @r;' @{ r = $Rid } 'reader')[0] }
    }
    AfterAll {
        if ($script:Db) { try { [void](& (New-Seam 'master') "IF DB_ID(N'$($script:Db)') IS NOT NULL BEGIN ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]; END;" @{} 'nonquery') } catch { } }
    }

    It 'add: the row, the change history naming support + ticket + reason, the journal with its ChangeId and the row read back, one mail, the report; the hand-over row gone' {
        $q = New-ChangeRequest -Role 'Admin'
        $r = Invoke-Path -Request $q
        $r.Results[0].Result | Should -Be 'added' -Because ($r.Lines -join ' | ')
        ($r.Lines -join "`n") | Should -Match "SUPPORT-CHANGE stage=apply action=access-add requestId=$($q.RequestId) result=added principal=$($script:UserId) role=Admin changeId=\d+ row=\S+"
        # the line carries the row as stored (framework SUPPORT-ADD-PERSON-1 point 6)
        $ln = @($r.Lines | Where-Object { $_ -like 'SUPPORT-CHANGE stage=apply*' })[0]
        $lr = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($ln -replace '^.* row=', ''))) | ConvertFrom-Json
        $lr.principalId | Should -Be $script:UserId; $lr.role | Should -Be 'Admin'; $lr.scope | Should -Be 'all'
        $row = Get-Row $script:UserId
        $row.Role | Should -Be 'Admin'; $row.DisplayName | Should -Be 'Colleague Two' -Because 'the name comes from Entra'; $row.AccountMail | Should -Be 'colleague@contoso.example'
        $row.UpdatedBy | Should -Match "^Invardia Support: staff@invardia\.example \($($script:Ticket), request [0-9a-f]{8}\)$"
        $cl = @(& $script:S "SELECT * FROM cfg.ChangeLog WHERE Name = N'access/' + @p;" @{ p = $script:UserId } 'reader')
        $cl.Count | Should -Be 1
        $cl[0].ChangedBy | Should -BeExactly $row.UpdatedBy
        $cl[0].Reason | Should -Be "$($script:Ticket): a colleague needs the same access as the administrator"
        $cl[0].Kind | Should -Be 'access'
        $j = Get-Journal $q.RequestId
        $j.Outcome | Should -Be 'added'; $j.Nonce | Should -Be $q.Nonce; $j.ChangeId | Should -Be $cl[0].ChangeId; $j.PrincipalId | Should -Be $script:UserId; $j.MailSent | Should -BeTrue
        ($j.RowAfterJson | ConvertFrom-Json).role | Should -Be 'Admin'
        $r.Results[0].ChangeId | Should -Be $cl[0].ChangeId
        @($script:Mails).Count | Should -Be 1
        $script:Mails[0].Subject | Should -Match 'Invardia Support gave Colleague Two SecurityInsight access as Admin'
        (@(& $script:S "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name LIKE N'SupportChange:%';" @{} 'reader')[0].N) | Should -Be 0
        $rep = @(ConvertFrom-SISupportAccessAddReport -Value ([string](& $script:S "SELECT Value FROM cfg.InstallState WHERE Name = N'SupportChanges';" @{} 'scalar')) | ForEach-Object { $_ })
        ([string](& $script:S "SELECT Value FROM cfg.InstallState WHERE Name = N'SupportChanges';" @{} 'scalar')) | Should -Match '^\[\{' -Because 'the report is ONE flat JSON array'
        $rep[0].requestId | Should -Be $q.RequestId; $rep[0].result | Should -Be 'added'; $rep[0].changeId | Should -Be $cl[0].ChangeId
        # the configuration journal names the support request as the writer
        $cj = @(& $script:S "SELECT TOP (1) InitiatedBy, Reason FROM cfg.ConfigJournal WHERE Entity = N'access' AND EntityKey = @p ORDER BY JournalId DESC;" @{ p = $script:UserId } 'reader')
        if ($cj.Count) { $cj[0].InitiatedBy | Should -BeExactly $row.UpdatedBy }
    }
    It 'the Access page''s "Support" mark (SqlAccessStore.SupportAddsSql) shows the row, and goes away after a later save on the page' {
        $sa = @(& $script:S (CsConst 'SupportAddsSql') @{} 'reader')
        @($sa | Where-Object { $_.PrincipalId -eq $script:UserId }).Count | Should -Be 1
        ($sa | Where-Object { $_.PrincipalId -eq $script:UserId }).Ticket | Should -Be $script:Ticket
        $cur = Get-Row $script:UserId
        $o = @(& $script:S (Get-SIAccessWriteSql) ([ordered]@{ PrincipalId = $script:UserId; PrincipalType = 'User'; DisplayName = 'Colleague Two'; Role = 'Admin'; ScopeJson = $null; AccountMail = $null; ForwardTo = 'two@home.example'; Expected = $cur.Version; By = 'admin@contoso.example'; Reason = 'mail forward set on the page' }) 'reader')[0]
        $o.Outcome | Should -Be 'Saved'
        @(& $script:S (CsConst 'SupportAddsSql') @{} 'reader' | Where-Object { $_.PrincipalId -eq $script:UserId }).Count | Should -Be 0
    }
    It 'raise: Reader -> SuperAdmin keeps the mail forward the page set' {
        $id = '6f6f6f6f-0000-4000-8000-0000000000f6'
        $o = @(& $script:S (Get-SIAccessWriteSql) ([ordered]@{ PrincipalId = $id; PrincipalType = 'User'; DisplayName = 'Reader Six'; Role = 'Reader'; ScopeJson = $null; AccountMail = 'six@contoso.example'; ForwardTo = 'six@home.example'; Expected = $null; By = 'admin@contoso.example'; Reason = 'a reader' }) 'reader')[0]
        $o.Outcome | Should -Be 'Saved'
        $r = Invoke-Path -Request (New-ChangeRequest -Principal $id -Role 'SuperAdmin')
        $r.Results[0].Result | Should -Be 'raised' -Because ($r.Lines -join ' | ')
        $row = Get-Row $id
        $row.Role | Should -Be 'SuperAdmin'; $row.ForwardTo | Should -Be 'six@home.example'
    }
    It 'raise Admin -> SuperAdmin (the owner''s case: an administrator made SuperAdmin at every install) -- raised, read back, one change, one mail' {
        $id = 'aa11aa11-0000-4000-8000-0000000000a1'
        $script:Dir[$id] = [pscustomobject]@{ id = $id; displayName = 'Admin Eleven'; userPrincipalName = 'eleven@contoso.example'; mail = 'eleven@contoso.example'; accountEnabled = $true; userType = 'Member' }
        $o = @(& $script:S (Get-SIAccessWriteSql) ([ordered]@{ PrincipalId = $id; PrincipalType = 'User'; DisplayName = 'Admin Eleven'; Role = 'Admin'; ScopeJson = $null; AccountMail = 'eleven@contoso.example'; ForwardTo = $null; Expected = $null; By = 'admin@contoso.example'; Reason = 'an admin' }) 'reader')[0]
        $o.Outcome | Should -Be 'Saved'
        $n = Get-ChangeCount $id; $mails = $script:Mails.Count
        $q = New-ChangeRequest -Principal $id -Role 'SuperAdmin'
        $r = Invoke-Path -Request $q
        $r.Results[0].Result | Should -Be 'raised' -Because ($r.Lines -join ' | ')
        (Get-Row $id).Role | Should -Be 'SuperAdmin'
        Get-ChangeCount $id | Should -Be ($n + 1)
        $script:Mails.Count | Should -Be ($mails + 1)
        $script:Mails[$script:Mails.Count - 1].Lines[0] | Should -Match 'as SuperAdmin \(was Admin\)'
        $ln = @($r.Lines | Where-Object { $_ -like 'SUPPORT-CHANGE stage=apply*' })[0]
        $ln | Should -Match "result=raised principal=$id role=SuperAdmin changeId=\d+ row=\S+"
        $row = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($ln -replace '^.* row=', ''))) | ConvertFrom-Json
        $row.role | Should -Be 'SuperAdmin'; $row.was | Should -Be 'Admin'
        (Get-Journal $q.RequestId).Outcome | Should -Be 'raised'
    }
    It 'the same role again: already -- nothing written, said; no mail' {
        $n = Get-ChangeCount $script:UserId; $mails = $script:Mails.Count
        $r = Invoke-Path -Request (New-ChangeRequest -Role 'Admin')
        $r.Results[0].Result | Should -Be 'already'
        Get-ChangeCount $script:UserId | Should -Be $n
        $script:Mails.Count | Should -Be $mails
        ($r.Lines -join "`n") | Should -Match 'they are Admin already -- nothing written'
    }
    It 'a lower role: refused would-lower, the row unchanged' {
        $n = Get-ChangeCount $script:UserId
        $r = Invoke-Path -Request (New-ChangeRequest -Role 'Reader')
        $r.Results[0].Result | Should -Be 'would-lower'
        (Get-Row $script:UserId).Role | Should -Be 'Admin'
        Get-ChangeCount $script:UserId | Should -Be $n
    }
    It 'the only SuperAdmin asked to become Reader: never lowered' {
        $n = Get-ChangeCount $script:Admin
        $r = Invoke-Path -Request (New-ChangeRequest -Principal $script:Admin -Role 'Reader')
        $r.Results[0].Result | Should -Be 'would-lower'
        (Get-Row $script:Admin).Role | Should -Be 'SuperAdmin'
        Get-ChangeCount $script:Admin | Should -Be $n
    }
    It 'a security group is added; a guest (by sign-in name or object id), a disabled user, a mail list and an unknown name are refused' {
        (Invoke-Path -Request (New-ChangeRequest -Principal 'guest_partner.example#EXT#@contoso.onmicrosoft.com' -Role 'Reader')).Results[0].Result | Should -Be 'guest'
        # the same guest asked for by its object id (Entra answers the guest's own record)
        $script:Dir['2b2b2b2b-0000-4000-8000-0000000000b2'] = $script:Dir['guest_partner.example#EXT#@contoso.onmicrosoft.com']
        (Invoke-Path -Request (New-ChangeRequest -Principal '2b2b2b2b-0000-4000-8000-0000000000b2' -Role 'Reader')).Results[0].Result | Should -Be 'guest'
        Get-Row '2b2b2b2b-0000-4000-8000-0000000000b2' | Should -BeNullOrEmpty -Because 'a guest from another tenant is never added (framework SUPPORT-ADD-PERSON-1 point 1)'
        (Invoke-Path -Request (New-ChangeRequest -Principal '5e5e5e5e-0000-4000-8000-0000000000e5' -Type Group -Role 'Reader')).Results[0].Result | Should -Be 'added'
        (Get-Row '5e5e5e5e-0000-4000-8000-0000000000e5').PrincipalType | Should -Be 'Group'
        (Invoke-Path -Request (New-ChangeRequest -Principal '3c3c3c3c-0000-4000-8000-0000000000c3' -Role 'Reader')).Results[0].Result | Should -Be 'disabled'
        (Invoke-Path -Request (New-ChangeRequest -Principal '4d4d4d4d-0000-4000-8000-0000000000d4' -Type Group -Role 'Reader')).Results[0].Result | Should -Be 'not-security-group'
        (Invoke-Path -Request (New-ChangeRequest -Principal 'nobody@contoso.example' -Role 'Reader')).Results[0].Result | Should -Be 'not-found'
        Get-Row '3c3c3c3c-0000-4000-8000-0000000000c3' | Should -BeNullOrEmpty
    }
    It 'the same request twice: replay, applied once -- and the counter-proof: without its journal row it is not refused as a replay' {
        $id = '7a7a7a7a-0000-4000-8000-0000000000a7'
        $script:Dir[$id] = [pscustomobject]@{ id = $id; displayName = 'Seven'; userPrincipalName = 'seven@contoso.example'; accountEnabled = $true }
        $q = New-ChangeRequest -Principal $id -Role 'Reader'
        (Invoke-Path -Request $q).Results[0].Result | Should -Be 'added'
        $n = Get-ChangeCount $id
        # (a real second use: the same message reaches the queue again, so its receipt time is another)
        (Invoke-Path -Request $q -Inserted $script:Now.AddSeconds(-20)).Results[0].Result | Should -Be 'replay'
        Get-ChangeCount $id | Should -Be $n
        [void](& $script:S 'DELETE FROM cfg.SupportChangeJournal WHERE RequestId = @r;' @{ r = $q.RequestId } 'nonquery')
        (Invoke-Path -Request $q).Results[0].Result | Should -Not -Be 'replay' -Because 'the journal''s claim is what refuses the replay'
    }
    Context 'a run stopped on the way is answered by the next one (3.1.123)' {
        BeforeAll {
            # a store that dies like a stopped run: -At chooses the call, -Cut changes its text (an error inside the transaction)
            # or, with no -Cut (or nothing in the text to cut), the call is carried out and the run dies right after it; every
            # later call fails. So the same tests stop code that claims and writes in two calls between the two.
            function script:New-DyingStore([scriptblock]$At, [scriptblock]$Cut) {
                $script:Dead = $false; $script:DieAt = $At; $script:DieCut = $Cut
                [pscustomobject]@{ Invoke = {
                    param($sql, $p, $mode)
                    if ($script:Dead) { throw 'the run is gone' }
                    if (& $script:DieAt $sql) {
                        $script:Dead = $true
                        if ($script:DieCut) { $sql = [string](& $script:DieCut $sql) }
                        [void](& $script:S $sql $p $mode); throw 'the run is gone'
                    }
                    & $script:S $sql $p $mode
                } }
            }
            function script:New-Person([string]$Id, [string]$Name) { $script:Dir[$Id] = [pscustomobject]@{ id = $Id; displayName = $Name; userPrincipalName = ($Name.ToLowerInvariant() + '@contoso.example'); mail = ($Name.ToLowerInvariant() + '@contoso.example'); accountEnabled = $true; userType = 'Member' } }
            function script:Get-Waiting([string]$Rid) { [int](& $script:S 'SELECT COUNT(*) FROM cfg.InstallState WHERE Name = @n;' @{ n = 'SupportChange:' + $Rid } 'scalar') }
            $script:IsClaim = { param($sql) $sql.Contains('INSERT cfg.SupportChangeJournal') }
            $script:IsWrite = { param($sql) $sql.Contains('si.cfg.initiatedBy') }
            # a row as an older version left it: claimed by its own statement, no outcome
            function script:Add-HalfRow($Request, [string]$Principal, [string]$Role) {
                [void](& $script:S (Get-SISupportAccessAddApplySql -Name Claim) ([ordered]@{ RequestId = $Request.RequestId; Nonce = $Request.Nonce; KeyId = $script:K.change.Kid; Action = 'access-add'
                    TargetJson = (ConvertTo-Json -Compress -InputObject ([ordered]@{ principal = $Principal; principalType = 'User'; role = $Role; scope = 'all' })); Ticket = $script:Ticket; RequestedBy = 'staff@invardia.example'
                    Reason = 'a colleague needs the same access as the administrator'; IssuedUtc = $script:Now.AddMinutes(-1); ExpiresUtc = $script:Now.AddMinutes(9); ReceivedUtc = $script:Now }) 'nonquery')
            }
            function script:Set-SessionsClosed([bool]$Closed) {
                [void](& $script:S "UPDATE cfg.SupportJitMarker SET ClosedUtc = $(if ($Closed) { 'SYSUTCDATETIME()' } else { 'NULL' }) WHERE ExpiresUtc > SYSUTCDATETIME();" @{} 'nonquery')
            }
        }
        # a test that fails leaves no request waiting for the next one
        AfterEach { $script:Dead = $false; [void](& $script:S "DELETE FROM cfg.InstallState WHERE Name LIKE N'SupportChange:%';" @{} 'nonquery') }
        It 'stopped after the claim, inside the transaction: nothing is left, and the next run carries it out' {
            $id = 'a1a1a1a1-0000-4000-8000-0000000000a1'; New-Person $id 'Anna'; $script:Mails.Clear()
            $q = New-ChangeRequest -Principal $id -Role 'Reader'
            $dying = New-DyingStore -At $script:IsClaim -Cut { param($sql) $sql.Replace('DECLARE @before bigint', ";THROW 50999, N'stopped', 1;`nDECLARE @before bigint") }
            $r = Invoke-Path -Request $q -Store $dying
            Get-Journal $q.RequestId | Should -BeNullOrEmpty -Because 'the claim goes with the write'
            @($r.Results).Count | Should -Be 0 -Because 'a stopped run says nothing'
            Get-Row $id | Should -BeNullOrEmpty
            Get-Waiting $q.RequestId | Should -Be 1
            (Invoke-Path -Request $q -NoHandover).Results[0].Result | Should -Be 'added'
            Get-ChangeCount $id | Should -Be 1; $script:Mails.Count | Should -Be 1
        }
        It 'stopped after the write, before the commit: nothing is left, and the next run carries it out once' {
            $id = 'a2a2a2a2-0000-4000-8000-0000000000a2'; New-Person $id 'Bent'
            $q = New-ChangeRequest -Principal $id -Role 'Reader'
            $dying = New-DyingStore -At $script:IsWrite -Cut { param($sql) if (-not $sql.Contains('INSERT cfg.SupportChangeJournal')) { return $sql }; $i = $sql.LastIndexOf('COMMIT;'); $sql.Substring(0, $i) + ";THROW 50999, N'stopped', 1;" }
            $null = Invoke-Path -Request $q -Store $dying
            Get-Row $id | Should -BeNullOrEmpty; Get-ChangeCount $id | Should -Be 0; Get-Journal $q.RequestId | Should -BeNullOrEmpty
            (Invoke-Path -Request $q -NoHandover).Results[0].Result | Should -Be 'added'
            Get-ChangeCount $id | Should -Be 1
        }
        It 'stopped after the commit: the next run answers done and sends the mail, also when the support session is over by then; nothing applied twice' {
            $id = 'a3a3a3a3-0000-4000-8000-0000000000a3'; New-Person $id 'Carl'; $script:Mails.Clear()
            $q = New-ChangeRequest -Principal $id -Role 'Admin'
            $null = Invoke-Path -Request $q -Store (New-DyingStore -At $script:IsWrite)
            $j = Get-Journal $q.RequestId
            $j.Outcome | Should -Be 'added' -Because 'the outcome is in the same transaction'; $j.DoneUtc | Should -Not -BeNullOrEmpty; $j.MailSent | Should -BeNullOrEmpty
            $script:Mails.Count | Should -Be 0; Get-Waiting $q.RequestId | Should -Be 1
            Set-SessionsClosed $true
            try { $r = Invoke-Path -Request $q -NoHandover } finally { Set-SessionsClosed $false }
            $r.Results[0].Result | Should -Be 'added' -Because ($r.Lines -join ' | ')
            $r.Results[0].ChangeId | Should -Be $j.ChangeId
            Get-ChangeCount $id | Should -Be 1; $script:Mails.Count | Should -Be 1; $script:Mails[0].Subject | Should -Match 'Carl'
            (Get-Journal $q.RequestId).MailSent | Should -BeTrue; Get-Waiting $q.RequestId | Should -Be 0
            # a real second use of it stays a replay, and sends nothing
            (Invoke-Path -Request $q -Inserted $script:Now.AddSeconds(-20)).Results[0].Result | Should -Be 'replay'
            $script:Mails.Count | Should -Be 1
        }
        It 'the same nonce under another request id is a replay' {
            $id = 'a4a4a4a4-0000-4000-8000-0000000000a4'; New-Person $id 'Dora'
            $q = New-ChangeRequest -Principal $id -Role 'Reader'
            (Invoke-Path -Request $q).Results[0].Result | Should -Be 'added'
            (Invoke-Path -Request (New-ChangeRequest -Principal $id -Role 'Admin' -Nonce $q.Nonce)).Results[0].Result | Should -Be 'replay'
            (Get-Row $id).Role | Should -Be 'Reader'
        }
        It 'Entra refuses: nothing applied, the request on record with its outcome in one step' {
            $q = New-ChangeRequest -Principal '3c3c3c3c-0000-4000-8000-0000000000c3' -Role 'Reader'
            (Invoke-Path -Request $q).Results[0].Result | Should -Be 'disabled'
            $j = Get-Journal $q.RequestId
            $j.Outcome | Should -Be 'disabled'; $j.DoneUtc | Should -Not -BeNullOrEmpty; $j.Detail | Should -Match 'disabled in Entra'; $j.ChangeId | Should -BeNullOrEmpty
        }
        It 'a mail that could not be sent is on record; the access stands' {
            $id = 'a5a5a5a5-0000-4000-8000-0000000000a5'; New-Person $id 'Egon'
            $q = New-ChangeRequest -Principal $id -Role 'Reader'
            $keep = $script:Mail; $script:Mail = { param($n) throw 'no mail today' }
            try { (Invoke-Path -Request $q).Results[0].Result | Should -Be 'added' } finally { $script:Mail = $keep }
            $j = Get-Journal $q.RequestId; $j.Outcome | Should -Be 'added'; $j.MailSent | Should -BeFalse; $j.MailSent | Should -Not -BeNullOrEmpty
        }
        It 'a row an older version left without an outcome, written: answered as done from the change history, once, also after the session' {
            $id = 'a6a6a6a6-0000-4000-8000-0000000000a6'; $script:Mails.Clear()
            $q = New-ChangeRequest -Principal $id -Role 'Reader'
            Add-HalfRow $q $id 'Reader'
            $by = Get-SISupportAccessAddBy -RequestedBy 'staff@invardia.example' -Ticket $script:Ticket -RequestId $q.RequestId
            @(& $script:S (Get-SIAccessWriteSql) ([ordered]@{ PrincipalId = $id; PrincipalType = 'User'; DisplayName = 'Frida'; Role = 'Reader'; ScopeJson = $null; AccountMail = 'frida@contoso.example'; ForwardTo = $null; Expected = $null; By = $by; Reason = 'x' }) 'reader')[0].Outcome | Should -Be 'Saved'
            Set-SessionsClosed $true
            try { $r = Invoke-Path -Request $q } finally { Set-SessionsClosed $false }
            $r.Results[0].Result | Should -Be 'added' -Because ($r.Lines -join ' | ')
            $j = Get-Journal $q.RequestId; $j.Outcome | Should -Be 'added'; $j.PrincipalId | Should -Be $id; $j.ChangeId | Should -Be $r.Results[0].ChangeId; $j.DoneUtc | Should -Not -BeNullOrEmpty
            Get-ChangeCount $id | Should -Be 1; $script:Mails.Count | Should -Be 1
            # the same row handed over once more: the same answer, nothing sent or written again
            (Invoke-Path -Request $q).Results[0].Result | Should -Be 'added'
            Get-ChangeCount $id | Should -Be 1; $script:Mails.Count | Should -Be 1
        }
        It 'a row an older version left without an outcome, never written: interrupted, not done, the same answer twice; the access there already: already' {
            $id = 'a7a7a7a7-0000-4000-8000-0000000000a7'; New-Person $id 'Gerd'
            $q = New-ChangeRequest -Principal $id -Role 'Reader'; Add-HalfRow $q $id 'Reader'
            foreach ($n in 1, 2) {
                $r = Invoke-Path -Request $q
                $r.Results[0].Result | Should -Be 'failed'; ($r.Lines -join "`n") | Should -Match 'interrupted, not done -- send a new request'
            }
            Get-Row $id | Should -BeNullOrEmpty; (Get-Journal $q.RequestId).Outcome | Should -Be 'failed'
            (Invoke-Path -Request (New-ChangeRequest -Principal $id -Role 'Reader')).Results[0].Result | Should -Be 'added'
            $q2 = New-ChangeRequest -Principal $id -Role 'Reader'; Add-HalfRow $q2 $id 'Reader'
            (Invoke-Path -Request $q2).Results[0].Result | Should -Be 'already'
            Get-ChangeCount $id | Should -Be 1
        }
        It 'the journal cannot be read: nothing said or removed, the next run answers it' {
            $id = 'a8a8a8a8-0000-4000-8000-0000000000a8'; New-Person $id 'Hans'
            $q = New-ChangeRequest -Principal $id -Role 'Reader'
            $blind = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) if ($sql.Contains('WHERE RequestId = @RequestId OR Nonce = @Nonce')) { throw 'not now' }; & $script:S $sql $p $mode } }
            @((Invoke-Path -Request $q -Store $blind).Results).Count | Should -Be 0
            Get-Waiting $q.RequestId | Should -Be 1; Get-Row $id | Should -BeNullOrEmpty
            (Invoke-Path -Request $q -NoHandover).Results[0].Result | Should -Be 'added'
        }
    }
    It 'a row changed between the read and the write: read again and carried out; changed every time: busy, nothing written' {
        $id = '8b8b8b8b-0000-4000-8000-0000000000b8'
        $script:BusyId = $id
        $script:Dir[$id] = [pscustomobject]@{ id = $id; displayName = 'Eight'; userPrincipalName = 'eight@contoso.example'; accountEnabled = $true }
        $script:Seed = { param($role, $ver) @(& $script:S (Get-SIAccessWriteSql) ([ordered]@{ PrincipalId = $script:BusyId; PrincipalType = 'User'; DisplayName = 'Eight'; Role = $role; ScopeJson = $null; AccountMail = $null; ForwardTo = $null; Expected = $ver; By = 'admin@contoso.example'; Reason = 'changed on the page' }) 'reader')[0].Outcome }
        & $script:Seed 'Reader' $null | Should -Be 'Saved'
        # a store that changes the row on the page right before the update's write (plain block; the count in $script:Interfere)
        $busyStore = [pscustomobject]@{ Invoke = {
            param($sql, $p, $mode)
            if ($script:Interfere -gt 0 -and $sql.Contains('si.cfg.initiatedBy') -and $p -and $p['PrincipalId'] -eq $script:BusyId) { $script:Interfere--; $v = (Get-Row $script:BusyId).Version; $null = & $script:Seed 'Reader' $v }
            & $script:S $sql $p $mode
        } }
        $script:Interfere = 1
        (Invoke-Path -Request (New-ChangeRequest -Principal $id -Role 'Admin') -Store $busyStore).Results[0].Result | Should -Be 'raised'
        & $script:Seed 'Reader' (Get-Row $id).Version | Should -Be 'Saved'
        $n = Get-ChangeCount $id
        $script:Interfere = 9
        (Invoke-Path -Request (New-ChangeRequest -Principal $id -Role 'Admin') -Store $busyStore).Results[0].Result | Should -Be 'busy'
        (Get-Row $id).Role | Should -Be 'Reader'
        [int](& $script:S 'SELECT COUNT(*) FROM cfg.SupportChangeJournal WHERE Outcome = N''busy'' AND PrincipalId = @p;' @{ p = $id } 'scalar') | Should -Be 1 -Because 'a request that could not be carried out is on record'
        Get-ChangeCount $id | Should -Be ($n + 2) -Because 'only the two changes on the page were written'
    }
    It 'a hand-over row held back (written long after the request reached the queue): expired, nothing applied -- and the counter-proof' {
        $id = '9c9c9c9c-0000-4000-8000-0000000000c9'
        $script:Dir[$id] = [pscustomobject]@{ id = $id; displayName = 'Nine'; userPrincipalName = 'nine@contoso.example'; accountEnabled = $true }
        $q = New-ChangeRequest -Principal $id -Role 'Reader' -Issued $script:Now.AddMinutes(-30) -ValidMinutes 15
        # the request reached the queue in its window (30 min ago), but the hand-over row is written only now
        [void](& $script:S (Get-SISupportAccessAddHandoverSql -Name Write) @{ Name = 'SupportChange:' + $q.RequestId; Value = (ConvertTo-SISupportAccessAddHandoverValue -Text $q.Text -InsertedUtc $script:Now.AddMinutes(-29)) } 'scalar')
        (Invoke-Path -Request $q -NoHandover).Results[0].Result | Should -Be 'expired'
        Get-Row $id | Should -BeNullOrEmpty
        $mut = New-Mutant -Function 'Invoke-SISupportAccessAddApply' -From '-or $dbAt -gt $hv.InsertedUtc.AddMinutes($c.HandoverSlackMinutes)' -To ''
        [void](& $script:S (Get-SISupportAccessAddHandoverSql -Name Write) @{ Name = 'SupportChange:' + $q.RequestId; Value = (ConvertTo-SISupportAccessAddHandoverValue -Text $q.Text -InsertedUtc $script:Now.AddMinutes(-29)) } 'scalar')
        (& $mut -Store $script:Store -Graph $script:Graph -NowUtc $script:Now -Mail $script:Mail).Results[0].Result | Should -Be 'added' -Because 'without the guard the held-back request would be applied'
    }
    It 'a request refused by its checks is never claimed (no journal row), and its hand-over row is gone' {
        $q = New-ChangeRequest -Role 'Admin' -Ticket 'SUP-2026-00001'
        (Invoke-Path -Request $q).Results[0].Result | Should -Be 'ticket'
        Get-Journal $q.RequestId | Should -BeNullOrEmpty
        (@(& $script:S "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name LIKE N'SupportChange:%';" @{} 'reader')[0].N) | Should -Be 0
    }
}
Describe 'Invardia security ruling 2026-12-18: every request REFUSED at apply time is on the audit trail (support.change.refuse)' {
    BeforeAll {
        . (Join-Path $script:Root 'engine/pro-settings/SI-Audit.ps1')
        # a fake Pro database: one hand-over row (-Value), the journal and access table there; every other read answers nothing
        function script:New-RefStore([string]$Value, [string]$UpdatedAt = '2026-12-18T10:00:00Z') {
            $script:RefCalls = [System.Collections.Generic.List[string]]::new()
            [pscustomobject]@{ Invoke = {
                param($Sql, $P, $Mode)
                $script:RefCalls.Add([string]$Sql)
                if ("$Sql" -match "LIKE N'SupportChange:%'") { return @([pscustomobject]@{ Name = 'SupportChange:req-0001'; Value = $Value; UpdatedAt = $UpdatedAt; UpdatedBy = 'caj-si-support-grant' }) }
                if ("$Sql" -match 'AS Ready') { return @([pscustomobject]@{ Ready = 1 }) }
                @() } }
        }
    }
    It 'a refusal BEFORE the claim (<Case>) writes ONE audit row: support.change.refuse, outcome refused, the request id, why -- and still no journal row' -ForEach @(
        @{ Case = 'schema: not a hand-over value'; Value = 'not json'; Code = 'schema' }
        @{ Case = 'schema: no change request in it'; Value = '{"text":"x","insertedUtc":"2026-12-18T10:00:00Z"}'; Code = 'schema' }
    ) {
        $script:Aud = [System.Collections.Generic.List[object]]::new()
        Mock Write-SIAuditEvent { $script:Aud.Add([pscustomobject]@{ Action = $Action; Outcome = $Outcome; CorrelationId = $CorrelationId; Reason = $Reason; ActorSource = $ActorSource; Target = $Target }); $true }
        $st = New-RefStore -Value $Value
        $r = Invoke-SISupportAccessAddApply -Store $st -NowUtc ([datetime]'2026-12-18T10:05:00Z')
        @($r.Results).Count | Should -Be 1
        $r.Results[0].Result | Should -Be $Code
        $script:Aud.Count | Should -Be 1
        $script:Aud[0].Action | Should -Be 'support.change.refuse'
        $script:Aud[0].Outcome | Should -Be 'refused'
        $script:Aud[0].ActorSource | Should -Be 'job'
        $script:Aud[0].CorrelationId | Should -Be 'req-0001'
        $script:Aud[0].Reason | Should -Match "^$Code"
        @($script:RefCalls | Where-Object { $_ -match 'INSERT cfg\.SupportChangeJournal' }).Count | Should -Be 0 -Because 'a refused request is never claimed'
    }
    It 'the action is on the closed list of audit actions (source job)' {
        $l = Get-Content -Raw (Join-Path $script:Root 'config/audit-actions.locked.json') | ConvertFrom-Json
        @($l.actions | Where-Object { $_.action -eq 'support.change.refuse' -and $_.source -eq 'job' }).Count | Should -Be 1
    }
    It 'a request carried out (added / raised) or already there writes no refusal row (the journal and the Access page''s own trail hold it)' {
        $src = [IO.File]::ReadAllText((Join-Path $script:Root 'setup/_shared/SI-SupportAccessAddApply.ps1'))
        $src | Should -Match ([regex]::Escape("if (`$res.Result -notin 'added', 'raised', 'already')"))
    }
}
