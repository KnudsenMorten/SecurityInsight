# TEST-NEEDS: database
#Requires -Version 7.2
<#
    THE UPDATER CHANGES THE SIZE OF THE DATABASE ON A SIGNED REQUEST (framework STANDING-REPAIRS-1). The support grant job hands the
    request over as it was signed; the updater trusts nothing in that row. What these tests keep true:
      * a wrong signature, another key, a changed body, an ended time, a closed session, another level, a second use, a row somebody
        wrote himself: refused by the updater, no lock taken, nothing changed;
      * only between two runs: each thing that may still work is one case, and so is each thing that cannot be read; the lock is
        held around the last look and the change, and let go of in every case;
      * one size, one PATCH, once; a run that stopped half-way is answered from the live size and never done again;
      * the record the heartbeat lists the database from; the rule that lowers a database counts only the load after the change;
      * the small custom role is given only where no role allows the change, only on that database, and read back.
    The statements run on a real SQL Server too (SI_TEST_LOCALSQL).
#>
if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery { $script:LocalSql = [bool]$env:SI_TEST_LOCALSQL }

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'setup/_shared/SI-SupportRepairApply.ps1')
    . (Join-Path $script:Root 'setup/_shared/SI-SqlSizeRight.ps1')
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
    $script:Ticket = 'SUP-2026-00900'; $script:Exec = 'caj-si-updater-me1'; $script:Holder = "caj-si-updater:$($script:Exec)"

    # ONE signed request as Invardia makes it
    function script:New-Repair {
        param([string]$From = 'S3', [string]$To = 'S4', [string]$Name = 'SecurityInsight', $Target, [scriptblock]$Envelope, [string]$Key = 'change', [string]$SendBody, [scriptblock]$Signature)
        if (-not $Target) { $Target = [ordered]@{ kind = 'database'; name = $Name; from = $From; to = $To } }
        $bb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject $Target))
        $e = [ordered]@{ schema = 'invardia.support-change/1'; requestId = [guid]::NewGuid().ToString('D'); product = 'si'; environmentId = 'env-test-1'; installId = 'inst-test-1'; action = 'repair'; target = $Target
                         bodySha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bb)).ToLowerInvariant(); reason = 'the runs take too long'; ticket = $script:Ticket; requestedBy = 'staff@invardia.example'
                         decision = 'fc8fec2c-0000-4000-8000-000000000001'; issuedAt = (& $script:Iso $script:Now.AddMinutes(-1)); expiresAt = (& $script:Iso $script:Now.AddMinutes(9)); nonce = [guid]::NewGuid().ToString('N') }
        if ($Envelope) { & $Envelope $e }
        $eb = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 5 -InputObject $e))
        $sig = $script:K[$Key].Rsa.SignData($eb, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        if ($Signature) { $sig = & $Signature $sig }
        if ($SendBody) { $bb = [Text.Encoding]::UTF8.GetBytes($SendBody) }
        [pscustomobject]@{ RequestId = $e.requestId; Nonce = $e.nonce; Text = (ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ requestB64 = [Convert]::ToBase64String($bb)
                    signed = [ordered]@{ envelopeB64 = [Convert]::ToBase64String($eb); signature = [Convert]::ToBase64String($sig); keyId = $script:K[$Key].Kid } })) }
    }
    function script:New-World {
        $script:W = @{
            Rows = [ordered]@{}; Journal = @{}; Clock = $script:Now; Slept = 0; Beats = 0; Record = $null; Setting = ''; Consent = 'setup'; Level = 'setup'
            Sessions = @([ordered]@{ openedUtc = (& $script:Iso $script:Now.AddMinutes(-5)); untilUtc = (& $script:Iso $script:Now.AddHours(3)); closedUtc = $null; level = 'setup'; ticket = $script:Ticket })
            Size = 'S3'; Asked = 'S3'; Tags = @{ product = 'si' }; Right = @('*'); DbThrows = $false; DbGone = $false
            Jobs = @('caj-si-flow', 'caj-si-endpoint', 'caj-si-index-build', 'caj-si-asset-tagging', 'caj-si-heartbeat', 'caj-si-updater', 'caj-other'); Running = @{ 'caj-si-updater' = @($script:Exec) }; JobsThrow = $false
            Free = @(''); FreeThrows = $false; FreeAsked = 0; GateOk = @($true); GateAsked = 0; Held = $false; Released = 0; ReleaseOk = $true; HeldAtPatch = $null; FreeAtPatch = 0
            Patches = [System.Collections.Generic.List[object]]::new(); PatchThrows = ''; Finishes = $true; ClaimThrows = $false; DoneThrows = $false; Audit = [System.Collections.Generic.List[object]]::new()
        }
    }
    function script:Hand($Request, [datetime]$Inserted = $script:Now.AddSeconds(-30), $Written) {
        $script:W.Rows["SupportRepair:$($Request.RequestId)"] = @{ Value = (ConvertTo-SISupportAccessAddHandoverValue -Text $Request.Text -InsertedUtc $Inserted); UpdatedAt = (& $script:Iso $(if ($Written) { $Written } else { $Inserted.AddSeconds(5) })) }
    }
    $script:Invoke = {
        param($Sql, $Params, $Mode)
        $w = $script:W
        if ($Sql -match 'INSERT cfg\.SupportChangeJournal') {
            if ($w.ClaimThrows -or $w.Journal.ContainsKey($Params.RequestId) -or @($w.Journal.Values | Where-Object { $_.Nonce -eq $Params.Nonce }).Count) { throw 'Violation of PRIMARY KEY constraint' }
            $w.Journal[$Params.RequestId] = @{ RequestId = $Params.RequestId; Nonce = $Params.Nonce; Action = $Params.Action; Outcome = 'claimed'; Detail = $null; ReceivedUtc = (& $script:Iso $Params.ReceivedUtc); IsDone = 0; ClaimAgeMin = 0 }; return
        }
        if ($Sql -match 'UPDATE cfg\.SupportChangeJournal') { if ($w.DoneThrows) { throw 'no connection' }; $j = $w.Journal[$Params.RequestId]; $j.Outcome = $Params.Outcome; $j.Detail = $Params.Detail; $j.IsDone = 1; return }
        if ($Sql -match 'AS ClaimAgeMin') { return @($w.Journal.Values | Where-Object { $_.RequestId -eq $Params.RequestId -or $_.Nonce -eq $Params.Nonce }) }
        if ($Sql -match 'AS Busy') {
            if ($Params.Holder -ne $script:Holder) { throw 'another holder' }
            $w.FreeAsked++; if ($w.FreeThrows) { throw 'Invalid object name cfg.FlowStepRun' }
            return @{ Busy = $w.Free[[Math]::Min($w.FreeAsked, $w.Free.Count) - 1] }
        }
        if ($Sql -match "Name = N'SupportRepairDatabase'") { $w.Record = [string]$Params.Value; return }
        if ($Sql -match 'SI_Bootstrap_SqlServiceObjective') { if ($w.Setting) { return @{ Value = (ConvertTo-Json -InputObject $w.Setting) } }; return }
        if ($Sql -match 'AS Removed') { $f = @($w.Rows.Keys | Where-Object { $_ -notmatch '^SupportRepair:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' }); foreach ($x in $f) { $w.Rows.Remove($x) }; return @{ Removed = $f.Count } }
        if ($Sql -match '^SELECT TOP \(20\) Name, Value') { return @($w.Rows.Keys | ForEach-Object { @{ Name = $_; Value = $w.Rows[$_].Value; UpdatedAt = $w.Rows[$_].UpdatedAt } }) }
        if ($Sql -match '^DELETE FROM cfg\.InstallState') { $w.Rows.Remove($Params.Name); return }
        if ($Sql -match 'cfg\.SupportConsent') { return @{ Consent = $w.Consent } }
        if ($Sql -match 'cfg\.SupportQueryInstall') { return @{ InstallId = 'inst-test-1'; EnvironmentId = 'env-test-1'; SupportLevel = $w.Level } }
        if ($Sql -match 'FROM cfg\.SupportGrant AS g') { return @{ Value = [string]($w.Sessions | ConvertTo-Json -Compress -Depth 5 -AsArray) } }
        throw "a statement this world does not know: $Sql"
    }
    $script:Arm = {
        param($Method, $Path, $ApiVersion, $Body)
        $w = $script:W
        if ($Method -eq 'LIST') {
            if ($w.JobsThrow) { throw 'HTTP 429' }
            if ($Path -match '/jobs/([^/]+)/executions$') { return @($w.Running[$Matches[1]] | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ name = $_; properties = [pscustomobject]@{ status = 'Running' } } }) }
            return @($w.Jobs | ForEach-Object { [pscustomobject]@{ name = $_ } })
        }
        if ($Method -eq 'PATCH') {
            $w.HeldAtPatch = $w.Held; $w.FreeAtPatch = $w.FreeAsked; $w.Patches.Add([pscustomobject]@{ Path = $Path; Body = $Body })
            if ($w.PatchThrows) { throw $w.PatchThrows }
            $w.Asked = [string]$Body.sku.name; if ($w.Finishes) { $w.Size = $w.Asked }; return
        }
        if ($w.DbThrows) { throw 'HTTP 503' }
        if ($Path -match '/permissions$') { return [pscustomobject]@{ value = @([pscustomobject]@{ actions = $w.Right; notActions = @() }) } }
        if ($w.DbGone) { return }
        [pscustomobject]@{ id = "$($script:Base)/Microsoft.Sql/servers/sql-test/databases/SecurityInsight"; name = 'SecurityInsight'; tags = [pscustomobject]$w.Tags
                           properties = [pscustomobject]@{ currentServiceObjectiveName = $w.Size; requestedServiceObjectiveName = $w.Asked; status = 'Online' } }
    }
    function script:Apply([hashtable]$More = @{}) {
        $a = @{ Store = @{ Invoke = $script:Invoke }; Arm = $script:Arm; Holder = $script:Holder; Execution = $script:Exec; SubscriptionId = $script:Sub; ResourceGroup = $script:Rg; Server = ('sql-test' + '.database.windows.net'); Database = 'SecurityInsight'
                Gate = { $script:W.GateAsked++; $ok = $script:W.GateOk[[Math]::Min($script:W.GateAsked, $script:W.GateOk.Count) - 1]; if ($ok) { $script:W.Held = $true }; $ok }
                Beat = { $script:W.Beats++ }; Release = { $script:W.Released++; if ($script:W.ReleaseOk) { $script:W.Held = $false }; $script:W.ReleaseOk }
                Clock = { $script:W.Clock }; Sleep = { param($s) $script:W.Slept += $s; $script:W.Clock = $script:W.Clock.AddSeconds($s) }; Audit = { param($e) $script:W.Audit.Add($e) } }
        foreach ($k in $More.Keys) { $a[$k] = $More[$k] }
        Invoke-SISupportRepairApply @a
    }
    # nothing was touched: no lock, no change, the request answered once and its row gone
    function script:Assert-Untouched { $script:W.Patches.Count | Should -Be 0; $script:W.Held | Should -BeFalse; $script:W.Rows.Count | Should -Be 0; $script:W.Audit.Count | Should -Be 1 }
}

Describe 'a good request: one PATCH while the lock is held, right after the last look' {
    BeforeEach { New-World }
    It '<From> to <To>: the size and nothing else, waited for, answered done, the lock let go of' -ForEach @(@{ From = 'S3'; To = 'S4'; Dtu = 200 }, @{ From = 'S3'; To = 'S2'; Dtu = 50 }, @{ From = 'S4'; To = 'S6'; Dtu = 400 }, @{ From = 'S6'; To = 'S4'; Dtu = 200 }) {
        $script:W.Size = $From; $script:W.Asked = $From; $q = New-Repair $From $To; Hand $q
        $r = Apply
        $r.Results.Count | Should -Be 1; $r.Results[0].Result | Should -BeExactly 'done'; $r.Results[0].Why | Should -Be "the database went from $From to $To"
        $script:W.Patches.Count | Should -Be 1; @($script:W.Patches[0].Body.Keys) | Should -Be @('sku')
        $script:W.Patches[0].Path | Should -Be "$($script:Base)/Microsoft.Sql/servers/sql-test/databases/SecurityInsight"
        $script:W.Patches[0].Body.sku.name | Should -Be $To; $script:W.Patches[0].Body.sku.tier | Should -Be 'Standard'; $script:W.Patches[0].Body.sku.capacity | Should -Be $Dtu
        $script:W.HeldAtPatch | Should -BeTrue; $script:W.FreeAtPatch | Should -Be 1 -Because 'the last look comes before the change'
        $script:W.Held | Should -BeFalse; $script:W.Rows.Count | Should -Be 0
        $script:W.Journal[$q.RequestId].Outcome | Should -Be 'done'; $script:W.Journal[$q.RequestId].IsDone | Should -Be 1
        $script:W.Audit[0].Action | Should -Be 'support.repair.apply'; $script:W.Audit[0].Outcome | Should -Be 'ok'; $script:W.Audit[0].After.decision | Should -Be 'fc8fec2c-0000-4000-8000-000000000001'
        @($r.Lines | Where-Object { $_ -match "^SUPPORT-CHANGE stage=apply action=repair requestId=$($q.RequestId) result=done " }).Count | Should -Be 1
    }
    It 'Azure is not ready in time: started, and the lock is let go of' {
        $script:W.Finishes = $false; Hand (New-Repair); $r = Apply @{ EndTries = 3 }
        $r.Results[0].Result | Should -BeExactly 'started'; $r.Results[0].Why | Should -Match 'had not finished'; $script:W.Held | Should -BeFalse; $script:W.Beats | Should -BeGreaterOrEqual 4 -Because 'the lock is kept alive while it waits'
    }
    It 'Azure refuses the change: failed with its reason, not tried again, and the lock is let go of' {
        $script:W.PatchThrows = 'HTTP 409 the size cannot be changed now'; Hand (New-Repair); $r = Apply
        $r.Results[0].Result | Should -BeExactly 'failed'; $r.Results[0].Why | Should -Match 'HTTP 409'; $script:W.Patches.Count | Should -Be 1; $script:W.Held | Should -BeFalse; $script:W.Audit[0].Outcome | Should -Be 'error'
    }
    It 'nothing waits: no lock, no change, only the record' {
        $r = Apply; $r.Results.Count | Should -Be 0; $script:W.GateAsked | Should -Be 0; $script:W.Audit.Count | Should -Be 0; $r.Recorded | Should -BeTrue
    }
}

Describe 'the row proves nothing: the updater checks the request itself' {
    BeforeEach { New-World }
    It 'refused (<Code>): <Case>' -ForEach @(
        @{ Case = 'a wrong signature the support job let through'; Code = 'signature'; Q = { New-Repair -Signature { param($s) $s[7] = $s[7] -bxor 1; $s } } }
        @{ Case = 'another key'; Code = 'keyId'; Q = { New-Repair -Key 'query' } }
        @{ Case = 'another body than the signed one'; Code = 'body'; Q = { New-Repair -SendBody '{"kind":"database","name":"SecurityInsight","from":"S4","to":"S6"}' } }
        @{ Case = 'no decision'; Code = 'schema'; Q = { New-Repair -Envelope { param($e) $e.Remove('decision') } } }
        @{ Case = 'another install'; Code = 'install'; Q = { New-Repair -Envelope { param($e) $e.installId = 'inst-other' } } }
        @{ Case = 'another action'; Code = 'schema'; Q = { New-Repair -Envelope { param($e) $e.action = 'access-add' } } }
        @{ Case = 'another kind of repair'; Code = 'target'; Q = { New-Repair -Target ([ordered]@{ kind = 'mark'; name = 'install' }) } }
    ) { Hand (& $Q); $r = Apply; $r.Results[0].Result | Should -BeExactly $Code; $script:W.GateAsked | Should -Be 0 -Because 'a request that does not pass takes no lock'; $script:W.Journal.Count | Should -Be 0; Assert-Untouched; $script:W.Audit[0].Action | Should -Be 'support.change.refuse' }

    It 'refused (<Code>): <Case>' -ForEach @(
        @{ Case = 'the session was closed meanwhile'; Code = 'session'; Set = { $script:W.Sessions[0].closedUtc = (& $script:Iso $script:Now.AddMinutes(-1)) } }
        @{ Case = 'the open session is for another ticket'; Code = 'ticket'; Set = { $script:W.Sessions[0].ticket = 'SUP-2026-00901' } }
        @{ Case = 'the customer lowered the level'; Code = 'consent'; Set = { $script:W.Consent = 'read' } }
        @{ Case = 'the level could not be read'; Code = 'consent'; Set = { $script:W.Consent = $null } }
    ) { Hand (New-Repair); & $Set; (Apply).Results[0].Result | Should -BeExactly $Code; $script:W.GateAsked | Should -Be 0; Assert-Untouched }

    It 'an ended request is never carried out late: not even in the second it ends, also when the support job was in time' {
        Hand (New-Repair); $script:W.Clock = $script:Now.AddMinutes(9); $r = Apply
        $r.Results[0].Result | Should -BeExactly 'expired'; $r.Results[0].Why | Should -Match 'ask again'; $script:W.GateAsked | Should -Be 0; Assert-Untouched
    }
    It 'a false note written straight into the table achieves nothing: <Case>' -ForEach @(
        @{ Case = 'no JSON'; Code = 'schema'; Row = { @{ Value = 'to=S6'; UpdatedAt = (& $script:Iso $script:Now) } } }
        @{ Case = 'the repair in plain words, unsigned'; Code = 'schema'; Row = { @{ Value = (ConvertTo-SISupportAccessAddHandoverValue -Text '{"kind":"database","name":"SecurityInsight","from":"S3","to":"S4"}' -InsertedUtc $script:Now); UpdatedAt = (& $script:Iso $script:Now) } } }
    ) { $script:W.Rows["SupportRepair:$([guid]::NewGuid())"] = & $Row; (Apply).Results[0].Result | Should -BeExactly $Code; $script:W.GateAsked | Should -Be 0; Assert-Untouched }
    It 'an old request written in again: with its true time it has ended; with a new time it is outside its window; with a time the row does not fit it is refused' {
        $q = New-Repair
        Hand $q; $script:W.Clock = $script:Now.AddHours(1); (Apply).Results[0].Result | Should -BeExactly 'expired'
        New-World; Hand $q $script:Now.AddHours(1); $script:W.Clock = $script:Now.AddHours(1); (Apply).Results[0].Result | Should -BeExactly 'expired'
        New-World; Hand $q $script:Now.AddSeconds(-30) $script:Now.AddMinutes(20); (Apply).Results[0].Why | Should -Match 'not written right after'; $script:W.Patches.Count | Should -Be 0
    }
    It 'a row under another request''s name is refused' {
        $q = New-Repair; Hand $q; $v = $script:W.Rows["SupportRepair:$($q.RequestId)"]; $script:W.Rows.Clear(); $script:W.Rows['SupportRepair:00000000-0000-4000-8000-0000000000ff'] = $v
        (Apply).Results[0].Result | Should -BeExactly 'schema'; $script:W.Patches.Count | Should -Be 0
    }
    It 'rows that are no request are removed unread, with one line; a good request beside them is carried out' {
        foreach ($i in 1..30) { $script:W.Rows["SupportRepair:x$i`nfree text"] = @{ Value = 'x' * 10; UpdatedAt = (& $script:Iso $script:Now) } }
        Hand (New-Repair); $r = Apply
        $r.Results.Count | Should -Be 1; $r.Results[0].Result | Should -BeExactly 'done'; $script:W.Rows.Count | Should -Be 0
        @($r.Lines | Where-Object { $_ -match '30 row\(s\) that are no request' }).Count | Should -Be 1; ($r.Lines -join '|') | Should -Not -Match 'free text'
    }
    It 'an image check at work counts as work' {
        Hand (New-Repair); $script:W.Jobs += 'caj-si-image-check'; $script:W.Running['caj-si-image-check'] = @('caj-si-image-check-abc12')
        (Apply).Results[0].Result | Should -BeIn 'busy', 'expired'; $script:W.Patches.Count | Should -Be 0; $script:W.Held | Should -BeFalse
    }
    It 'a request the support job took back is cleared away without a word' {
        $script:W.Rows['SupportRepair:00000000-0000-4000-8000-0000000000fe'] = @{ Value = '{}'; UpdatedAt = (& $script:Iso $script:Now) }
        $r = Apply; $r.Results.Count | Should -Be 0; $script:W.Rows.Count | Should -Be 0; $script:W.Audit.Count | Should -Be 0
    }
    It 'the install''s own records cannot be read: nothing is done and the request stays for the next run' {
        Hand (New-Repair); $real = $script:Invoke
        try { $script:Invoke = { param($Sql, $Params, $Mode) if ($Sql -match 'FROM cfg\.SupportGrant AS g') { throw 'no connection' }; & $real $Sql $Params $Mode }; $r = Apply } finally { $script:Invoke = $real }
        $r.Results.Count | Should -Be 0; $script:W.Rows.Count | Should -Be 1; $script:W.Patches.Count | Should -Be 0; $script:W.GateAsked | Should -Be 0
    }
}

Describe 'once per request' {
    BeforeEach { New-World }
    It 'the same request a second time changes nothing and says nothing new; its nonce under another id is a replay' {
        $q = New-Repair; Hand $q; $null = Apply; $script:W.Patches.Count | Should -Be 1
        $script:W.Size = 'S3'; $script:W.Asked = 'S3'; Hand $q; $r = Apply
        $r.Results.Count | Should -Be 0; $script:W.Patches.Count | Should -Be 1; $script:W.Rows.Count | Should -Be 0; $script:W.Audit.Count | Should -Be 1
        $q2 = New-Repair -Envelope { param($e) $e.nonce = $q.Nonce }; Hand $q2; $r = Apply; $r.Results[0].Result | Should -BeExactly 'replay'; $script:W.Patches.Count | Should -Be 1
    }
    It 'used once also when the support job''s time of receipt was another one: a replay' {
        $q = New-Repair; Hand $q; $null = Apply; Hand $q $script:Now.AddSeconds(-10); (Apply).Results[0].Result | Should -BeExactly 'replay'; $script:W.Patches.Count | Should -Be 1
    }
    It 'it cannot be recorded as used: nothing is done, the request stays' {
        $script:W.ClaimThrows = $true; Hand (New-Repair); $r = Apply; $r.Results.Count | Should -Be 0; $script:W.GateAsked | Should -Be 0; $script:W.Patches.Count | Should -Be 0; $script:W.Rows.Count | Should -Be 1
    }
    It 'a run that stopped after its claim: left alone for 30 minutes, then answered from the live size (<Size> = <Result>), never done again, also after its time' -ForEach @(@{ Size = 'S4'; Asked = 'S4'; Result = 'done' }, @{ Size = 'S3'; Asked = 'S3'; Result = 'failed' }, @{ Size = 'S3'; Asked = 'S4'; Result = 'started' }) {
        $q = New-Repair; Hand $q; $script:W.Size = $Size; $script:W.Asked = $Asked
        $script:W.Journal[$q.RequestId] = @{ RequestId = $q.RequestId; Nonce = $q.Nonce; Action = 'repair'; Outcome = 'claimed'; Detail = $null; ReceivedUtc = (& $script:Iso $script:Now.AddSeconds(-30)); IsDone = 0; ClaimAgeMin = 29 }
        (Apply).Results.Count | Should -Be 0; $script:W.Rows.Count | Should -Be 1
        $script:W.Journal[$q.RequestId].ClaimAgeMin = 31; $script:W.Clock = $script:Now.AddHours(1)
        (Apply).Results[0].Result | Should -BeExactly $Result; $script:W.Patches.Count | Should -Be 0; $script:W.Rows.Count | Should -Be 0; $script:W.Journal[$q.RequestId].IsDone | Should -Be 1
    }
    It 'the outcome cannot be recorded: the row stays, so a later run answers it' {
        $script:W.DoneThrows = $true; Hand (New-Repair); $r = Apply; $script:W.Patches.Count | Should -Be 1; $script:W.Rows.Count | Should -Be 1; $script:W.Held | Should -BeFalse
        ($r.Lines -join "`n") | Should -Match 'could not be recorded'
    }
}

Describe 'only between two runs: whatever may still work, and whatever cannot be read, is busy' {
    BeforeEach { New-World }
    It 'busy: <Case>' -ForEach @(
        @{ Case = 'the pipeline runs in Azure though its marks are old'; Set = { $script:W.Running['caj-si-flow'] = @('caj-si-flow-a') }; Why = 'caj-si-flow-a still runs' }
        @{ Case = 'a step job still writes after its runner died'; Set = { $script:W.Running['caj-si-endpoint'] = @('caj-si-endpoint-a') }; Why = 'caj-si-endpoint-a still runs' }
        @{ Case = 'an index is built'; Set = { $script:W.Running['caj-si-index-build'] = @('caj-si-index-build-a') }; Why = 'caj-si-index-build-a still runs' }
        @{ Case = 'asset tagging runs'; Set = { $script:W.Running['caj-si-asset-tagging'] = @('caj-si-asset-tagging-a') }; Why = 'caj-si-asset-tagging-a still runs' }
        @{ Case = 'ANOTHER updater execution'; Set = { $script:W.Running['caj-si-updater'] = @($script:Exec, 'caj-si-updater-other') }; Why = 'caj-si-updater-other still runs' }
        @{ Case = 'Azure does not say which jobs run'; Set = { $script:W.JobsThrow = $true }; Why = 'could not be read' }
        @{ Case = 'no job at all is seen'; Set = { $script:W.Jobs = @() }; Why = 'could not be read' }
        @{ Case = 'the lock is held by a run, an update or a rebuild'; Set = { $script:W.GateOk = @($false) }; Why = 'has the installation' }
        @{ Case = 'the last look finds another update'; Set = { $script:W.Free = @('another update is going') }; Why = 'another update is going' }
        @{ Case = 'the last look finds a step'; Set = { $script:W.Free = @('a step of a run is starting or running') }; Why = 'a step of a run' }
        @{ Case = 'the last look finds a run in the queue'; Set = { $script:W.Free = @('a run waits in the queue') }; Why = 'waits in the queue' }
        @{ Case = 'the last look finds a rebuild'; Set = { $script:W.Free = @('an index of a large table is being rebuilt or undone') }; Why = 'rebuilt or undone' }
        @{ Case = 'Azure still changes the size'; Set = { $script:W.Asked = 'S4' }; Why = 'still changing the size' }
    ) {
        Hand (New-Repair); & $Set; $r = Apply
        $r.Results[0].Result | Should -BeExactly 'busy'; $r.Results[0].Why | Should -Match $Why; $script:W.Slept | Should -BeLessOrEqual 120; Assert-Untouched
        if ($script:W.GateAsked -and $script:W.GateOk[0]) { $script:W.Released | Should -Be 1 }
    }
    It 'this very run and the short jobs that only look (the heartbeat) do not count' {
        $script:W.Running['caj-si-heartbeat'] = @('caj-si-heartbeat-a'); Hand (New-Repair); (Apply).Results[0].Result | Should -BeExactly 'done'
    }
    It 'which run this is is not known: busy, never a guess' { Hand (New-Repair); (Apply @{ Execution = '' }).Results[0].Result | Should -BeExactly 'busy'; $script:W.Patches.Count | Should -Be 0 }
    It 'a wake-up that ends in seconds: asked again, then done; the lock is taken once' {
        $script:W.Free = @('a run waits in the queue', ''); Hand (New-Repair); (Apply).Results[0].Result | Should -BeExactly 'done'; $script:W.FreeAsked | Should -Be 2; $script:W.GateAsked | Should -Be 1
        New-World; $script:W.GateOk = @($false, $false, $true); Hand (New-Repair); (Apply).Results[0].Result | Should -BeExactly 'done'; $script:W.GateAsked | Should -Be 3
    }
    It 'its time ends while it waits: expired, nothing changed, and the lock is let go of' {
        $script:W.Free = @('a run waits in the queue'); Hand (New-Repair); $script:W.Clock = $script:Now.AddMinutes(9).AddSeconds(-30)
        $r = Apply; $r.Results[0].Result | Should -BeExactly 'expired'; $r.Results[0].Why | Should -Match 'waits in the queue'; Assert-Untouched
    }
    It 'the session is closed while it waits: the second check stops it' {
        $script:W.GateOk = @($false, $true); Hand (New-Repair)
        $r = Apply @{ Sleep = { param($s) $script:W.Sessions[0].closedUtc = (& $script:Iso $script:Now.AddMinutes(-1)) } }; $r.Results[0].Result | Should -BeExactly 'session'; Assert-Untouched
    }
    It 'an error while the lock is held (<Case>): failed, nothing changed, and the lock is let go of' -ForEach @(@{ Case = 'the last look'; Set = { $script:W.FreeThrows = $true } }, @{ Case = 'the database'; Set = { $script:W.DbThrows = $true } }) {
        Hand (New-Repair); & $Set; $r = Apply; $r.Results[0].Result | Should -BeExactly 'failed'; $r.Results[0].Why | Should -Match '^nothing was changed'; $script:W.Released | Should -Be 1; Assert-Untouched
    }
    It 'the lock cannot be let go of at once: tried again, then said' {
        $script:W.ReleaseOk = $false; Hand (New-Repair); $r = Apply; $script:W.Released | Should -Be 5; ($r.Lines -join "`n") | Should -Match 'ends by itself after 15 minutes'; $r.Results[0].Result | Should -BeExactly 'done'
    }
}

Describe 'the live database decides' {
    BeforeEach { New-World }
    It '<Code>: <Case>' -ForEach @(
        @{ Case = 'the customer keeps it at its size'; Code = 'pinned'; Set = { $script:W.Tags['invardia-sql-tier-pin'] = 'S3' }; Q = @{} }
        @{ Case = 'another size than from'; Code = 'size'; Set = { $script:W.Size = 'S2'; $script:W.Asked = 'S2' }; Q = @{} }
        @{ Case = 'another name than the install''s own database'; Code = 'notOwn'; Set = { }; Q = @{ Name = 'Other' } }
        @{ Case = 'without the product''s tag'; Code = 'notOwn'; Set = { $script:W.Tags = @{ product = 'other' } }; Q = @{} }
        @{ Case = 'not in the install''s resource group'; Code = 'notOwn'; Set = { $script:W.DbGone = $true }; Q = @{} }
        @{ Case = 'this identity may not change it'; Code = 'failed'; Set = { $script:W.Right = @('*/read') }; Q = @{} }
        @{ Case = 'the installation has another size of its own set'; Code = 'failed'; Set = { $script:W.Setting = 'S3' }; Q = @{} }
    ) { Hand (New-Repair @Q); & $Set; (Apply).Results[0].Result | Should -BeExactly $Code; Assert-Untouched }
    It 'more than one size at a time never comes through: <From> to <To>' -ForEach @(@{ From = 'S2'; To = 'S4' }, @{ From = 'S3'; To = 'S3' }, @{ From = 'S3'; To = 'P1' }) {
        $script:W.Size = $From; $script:W.Asked = $From; Hand (New-Repair $From $To); (Apply).Results[0].Result | Should -Not -BeIn 'done', 'started'; Assert-Untouched
    }
    It 'a size set for the install that IS the asked one stands in no way; another one does' {
        $script:W.Setting = 'S4'; Hand (New-Repair); (Apply).Results[0].Result | Should -BeExactly 'done'
        New-World; $script:W.Setting = 'S3'; Hand (New-Repair); (Apply).Results[0].Why | Should -Match 'size of its own set \(S3\)'
    }
}

Describe 'the record the heartbeat lists the database from' {
    BeforeEach { New-World }
    It 'written on every run from what was read live: <Case>' -ForEach @(
        @{ Case = 'it may be changed'; Set = { }; May = $true; Pinned = $false }
        @{ Case = 'pinned'; Set = { $script:W.Tags['invardia-sql-tier-pin'] = 'S3' }; May = $false; Pinned = $true }
        @{ Case = 'no right'; Set = { $script:W.Right = @('*/read') }; May = $false; Pinned = $false }
        @{ Case = 'a size of its own set'; Set = { $script:W.Setting = 'S3' }; May = $false; Pinned = $false }
        @{ Case = 'not the install''s own'; Set = { $script:W.DbGone = $true }; May = $false; Pinned = $false }
    ) {
        & $Set; (Apply).Recorded | Should -BeTrue; $o = $script:W.Record | ConvertFrom-Json -DateKind String
        $o.may | Should -Be $May; $o.pinned | Should -Be $Pinned; $o.checkedUtc | Should -Be (& $script:Iso $script:Now); $o.name | Should -Be 'SecurityInsight'
        [bool](ConvertFrom-SISupportRepairDatabaseRecord -Value $script:W.Record -NowUtc $script:Now.AddHours(1)) | Should -Be $May -Because 'only a size that can be changed is listed'
    }
    It 'after a change it holds the new size; not readable = nothing is written, the old record ages out' {
        Hand (New-Repair); $null = Apply; ($script:W.Record | ConvertFrom-Json).size | Should -Be 'S4'
        New-World; $script:W.DbThrows = $true; (Apply).Recorded | Should -BeFalse; $script:W.Record | Should -BeNullOrEmpty
    }
}

Describe 'the rule that lowers a database after a quiet week counts only the load after the change' {
    BeforeAll {
        . (Join-Path $script:Root 'setup/_shared/SI-SqlTier.ps1')
        if (-not (Get-Command -Name Read-SISizingMetricPoints -ErrorAction SilentlyContinue)) { . (Join-Path $script:Root 'setup/_shared/SI-SizingRule.ps1') }
        $script:Srv = [pscustomobject]@{ id = "$($script:Base)/Microsoft.Sql/servers/sql-test"; name = 'sql-test'; properties = [pscustomobject]@{ fullyQualifiedDomainName = 'sql-test.db.example' } }
        $script:SDb = [pscustomobject]@{ id = "$($script:Base)/Microsoft.Sql/servers/sql-test/databases/sqldb-si-pro"; name = 'sqldb-si-pro'; tags = [pscustomobject]@{}
                                         sku = [pscustomobject]@{ name = 'Standard'; tier = 'Standard'; capacity = 100 }; properties = [pscustomobject]@{ currentServiceObjectiveName = 'S3' } }
        Mock Invoke-SISqlTierRead { if ($Kind -eq 'ServersInRg') { @($script:Srv) } elseif ($Kind -eq 'Databases') { @($script:SDb) } else { @() } }
        # a quiet week, one point every 30 minutes
        Mock Read-SISizingMetricPoints { @(1..336 | ForEach-Object { [pscustomobject]@{ Metric = 'dtu_consumption_percent'; At = $script:Now.AddMinutes(-30 * $_); Max = 2; Avg = 1 } }) }
        $script:Lower = { param($At) @((Invoke-SISizingSqlLower -Rest { } -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Band small -SupportChangedUtc $At -WhatIf).Results)[0].Action }
    }
    It 'never changed by support, or more than a week ago: S3 goes back to S2 as before; changed <Days> days ago: it stays' -ForEach @(@{ Days = 1 }, @{ Days = 5 }) {
        & $script:Lower $null | Should -BeLike '*lower*'; & $script:Lower $script:Now.AddDays(-8) | Should -BeLike '*lower*'
        & $script:Lower $script:Now.AddDays(-$Days) | Should -Not -BeLike '*lower*'
    }
    It 'when support changed it cannot be read: not lowered' {
        Get-SISupportRepairLastSizeChange -Invoke { throw 'no connection' } | Should -Be ([datetime]::MaxValue); & $script:Lower ([datetime]::MaxValue) | Should -Not -BeLike '*lower*'
        Get-SISupportRepairLastSizeChange -Invoke { [System.DBNull]::Value } | Should -BeNullOrEmpty
        Get-SISupportRepairLastSizeChange -Invoke { '2026-12-28T10:00:00Z' } | Should -Be ([datetime]::new(2026, 12, 28, 10, 0, 0, [DateTimeKind]::Utc))
    }
    It 'the update hands it on' {
        [IO.File]::ReadAllText((Join-Path $script:Root 'setup/Invoke-SIContainerUpdate.ps1')) | Should -Match 'Invoke-SISizingSqlLower [^\r\n]*-SupportChangedUtc \$supAt'
    }
}

Describe 'the updater''s right: given only where it is missing, only on this one database' {
    BeforeEach {
        $script:R = @{ Calls = [System.Collections.Generic.List[object]]::new(); Roles = @{ '/r/contributor' = @{ actions = @('*'); notActions = @('Microsoft.Authorization/*/Delete') }; '/r/reader' = @{ actions = @('*/read'); notActions = @() } }
                       Holds = [System.Collections.Generic.List[object]]::new(); Exists = $true; Refuse = ''; ReadsBack = $true }
        $script:RDb = "$($script:Base)/Microsoft.Sql/servers/sql-test/databases/SecurityInsight"
        $script:RArm = {
            param($Method, $Path, $ApiVersion, $Body)
            $r = $script:R; if ($Method -eq 'PUT') { $r.Calls.Add([pscustomobject]@{ Path = $Path; Body = $Body }) }
            if ($Method -eq 'LIST') { return @($r.Holds) }
            if ($Method -eq 'PUT' -and $r.Refuse) { throw $r.Refuse }
            if ($Method -eq 'PUT' -and $Path -match '/roleDefinitions/') { $r.Roles[$Path] = $Body.properties.permissions[0]; return }
            if ($Method -eq 'PUT') { if ($r.ReadsBack) { $r.Holds.Add([pscustomobject]@{ properties = [pscustomobject]@{ scope = ($Path -replace '/providers/Microsoft\.Authorization/.*$', ''); roleDefinitionId = $Body.properties.roleDefinitionId } }) }; return }
            if ($Path -eq $script:RDb) { if ($r.Exists) { return [pscustomobject]@{ name = 'SecurityInsight' } }; return }
            if ($r.Roles.ContainsKey($Path)) { return [pscustomobject]@{ properties = [pscustomobject]@{ permissions = @([pscustomobject]$r.Roles[$Path]) } } }
        }
        $script:Hold = { param($Role, $Scope) $script:R.Holds.Add([pscustomobject]@{ properties = [pscustomobject]@{ scope = $Scope; roleDefinitionId = $Role } }) }
        $script:Give = { Grant-SISqlSizeRight -Arm $script:RArm -PrincipalId 'p-updater' -SubscriptionId $script:Sub -ResourceGroup $script:Rg -Server ('sql-test' + '.database.windows.net') -Database 'SecurityInsight' -Sleep { param($s) } }
        $script:Grp = "/subscriptions/$($script:Sub)/resourceGroups/$($script:Rg)"
    }
    It 'Contributor on the resource group covers it: nothing is given' { & $script:Hold '/r/contributor' $script:Grp; (& $script:Give).State | Should -Be 'present'; $script:R.Calls.Count | Should -Be 0 }
    It 'missing (<Case>): one role with exactly read and write, assigned on the database, read back; a second run gives nothing' -ForEach @(
        @{ Case = 'no role at all'; Set = { } }, @{ Case = 'only a reader'; Set = { & $script:Hold '/r/reader' $script:Grp } }, @{ Case = 'a role on another database'; Set = { & $script:Hold '/r/contributor' "$($script:RDb)2" } }
    ) {
        & $Set; (& $script:Give).State | Should -Be 'granted'; $script:R.Calls.Count | Should -Be 2
        $d = $script:R.Calls[0].Body.properties; @($d.permissions[0].actions) | Should -Be @('Microsoft.Sql/servers/databases/read', 'Microsoft.Sql/servers/databases/write'); @($d.assignableScopes) | Should -Be @($script:Grp)
        $script:R.Calls[1].Path | Should -BeLike "$($script:RDb)/providers/Microsoft.Authorization/roleAssignments/*"; $script:R.Calls[1].Body.properties.principalId | Should -Be 'p-updater'
        (& $script:Give).State | Should -Be 'present'; $script:R.Calls.Count | Should -Be 2
    }
    It 'a database outside the install''s resource group: nothing is given' { $script:R.Exists = $false; (& $script:Give).State | Should -Be 'none'; $script:R.Calls.Count | Should -Be 0 }
    It 'refused, or not read back: said plainly, never taken for given' {
        $script:R.Refuse = 'AuthorizationFailed'; $r = & $script:Give; $r.State | Should -Be 'FAILED'; $r.Line | Should -Match 'as somebody who may give roles'
        $script:R.Refuse = ''; $script:R.ReadsBack = $false; (& $script:Give).State | Should -Be 'NO-READ'
    }
    It 'setup gives it to the updater''s identity only, and the rights list names it' {
        $s = [IO.File]::ReadAllText((Join-Path $script:Root 'setup/Install-SIUpdaterJob.ps1')); ([regex]::Matches($s, '\(Invoke-SIUpdaterSqlSizeRight -ObjectId ')).Count | Should -Be 2
        $l = [IO.File]::ReadAllText((Join-Path $script:Root ('setup/_shared/si-identity' + '-rights.json'))); $null = $l | ConvertFrom-Json; $l | Should -Match 'updater\.azure\.SqlDatabaseSize'; $l | Should -Not -Match 'engine\.azure\.SqlDatabaseSize'
        foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $script:Root 'engine') -Recurse -Filter '*.ps1')) { [IO.File]::ReadAllText($f.FullName) | Should -Not -Match 'Grant-SISqlSizeRight' -Because $f.Name }
    }
}

Describe 'the updater''s own wiring' {
    It 'every run does it before an apply-settings run ends; the gate asks for a rebuild first and takes no lock away from anybody' {
        $t = [IO.File]::ReadAllText((Join-Path $script:Root 'container/updater/Start-SIUpdater.ps1'))
        $call = $t.IndexOf('$null = Invoke-SIUpdaterSupportRepairStep -Store $proStore'); $call | Should -BeGreaterThan 0; $t.IndexOf('apply-settings run: the settings handed over in the web app were applied') | Should -BeGreaterThan $call
        $f = $t.Substring($t.IndexOf('function Invoke-SIUpdaterSupportRepairStep')); $f = $f.Substring(0, $f.IndexOf("`nfunction ", 10))
        $f | Should -Match "-TakeFrom ''"; $f.IndexOf('PartitionBuild') | Should -BeLessThan $f.IndexOf('Invoke-SIUpdaterRunGate -Store'); $f | Should -Match 'Exit-SIUpdaterRunGate'
    }
}

Describe 'the statements on a real database' -Tag 'database' {
    BeforeAll {
        if ($env:SI_TEST_LOCALSQL) {
            $base = "Server=$($env:SI_TEST_LOCALSQL);$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=True;Pooling=false;Database="
            $script:Db = 'sirz_' + [guid]::NewGuid().ToString('N').Substring(0, 8); $script:Cs = $base + 'master'
            $script:X = {
                param([string]$sql, $p, [string]$mode)
                $cn = New-Object System.Data.SqlClient.SqlConnection($script:Cs); $cn.Open()
                try {
                    $c = $cn.CreateCommand(); $c.CommandTimeout = 120; $c.CommandText = $sql
                    if ($p) { foreach ($k in $p.Keys) { [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [System.DBNull]::Value } else { $p[$k] })) } }
                    if ($mode -eq 'scalar') { return $c.ExecuteScalar() }
                    if ($mode -ne 'reader') { [void]$c.ExecuteNonQuery(); return }
                    $r = $c.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                    while ($r.Read()) { $h = @{}; for ($i = 0; $i -lt $r.FieldCount; $i++) { $h[$r.GetName($i)] = $r.GetValue($i) }; $rows.Add($h) }
                    $r.Close(); return , $rows.ToArray()
                } finally { $cn.Dispose() }
            }
            & $script:X "CREATE DATABASE [$($script:Db)]" @{} 'nonquery'; $script:Cs = $base + $script:Db
            # the columns these statements use, as the Pro schema has them; the journal is the schema's own text
            $schema = [IO.File]::ReadAllText((Join-Path $script:Root 'sql/si-pro-settings.sql')); $j = [regex]::Match($schema, '(?s)CREATE TABLE cfg\.SupportChangeJournal \(.*?\r?\n\);').Value
            foreach ($q in 'CREATE SCHEMA cfg', 'CREATE TABLE cfg.InstallState (Name nvarchar(128) NOT NULL PRIMARY KEY, Value nvarchar(max) NULL, UpdatedAt datetime2 NOT NULL DEFAULT SYSUTCDATETIME(), UpdatedBy nvarchar(256) NULL)',
                           'CREATE TABLE cfg.PipelineLock (LockId nvarchar(32) NOT NULL PRIMARY KEY, Holder nvarchar(128) NULL, HeartbeatUtc datetime2 NULL)',
                           'CREATE TABLE cfg.FlowRun (FlowRunId nvarchar(64) NOT NULL PRIMARY KEY, State nvarchar(16) NOT NULL, StartedUtc datetime2 NOT NULL, HeartbeatUtc datetime2 NULL, EndedUtc datetime2 NULL)',
                           'CREATE TABLE cfg.FlowStepRun (Id int IDENTITY PRIMARY KEY, State nvarchar(16) NOT NULL, StartedUtc datetime2(0) NULL)', "CREATE TABLE cfg.PipelineQueue (Id bigint IDENTITY PRIMARY KEY, State nvarchar(16) NOT NULL DEFAULT N'Queued')",
                           'CREATE TABLE cfg.Setting (Scope nvarchar(32) NOT NULL, Name nvarchar(128) NOT NULL, ValueJson nvarchar(max) NULL)',
                           'CREATE TABLE cfg.SupportQueryInstall (Id int NOT NULL PRIMARY KEY, SupportAppId nvarchar(64) NULL)', 'CREATE TABLE cfg.SupportConsent (Id int NOT NULL PRIMARY KEY, AppId uniqueidentifier NULL)', $j) { & $script:X $q @{} 'nonquery' }
        }
        $script:Busy = { [string]@(& $script:X (Get-SISupportRepairApplySql -Name Free) @{ Holder = 'caj-si-updater:me' } 'reader')[0].Busy }
    }
    AfterAll {
        if ($script:Db -and $env:SI_TEST_LOCALSQL) {
            [System.Data.SqlClient.SqlConnection]::ClearAllPools(); $script:Cs = $script:Cs.Replace($script:Db, 'master')
            try { & $script:X "ALTER DATABASE [$($script:Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($script:Db)]" @{} 'nonquery' } catch { }
        }
    }
    It 'the last look: free only while this run holds the lock and nothing else is there' -Skip:(-not $script:LocalSql) {
        & $script:Busy | Should -Match 'lock of the installation is not held'
        & $script:X "INSERT cfg.PipelineLock VALUES (N'install', N'caj-si-updater:me', SYSUTCDATETIME()), (N'updater', N'caj-si-updater:me', SYSUTCDATETIME()), (N'updater-run', NULL, NULL)" @{} 'nonquery'
        & $script:Busy | Should -BeExactly '' -Because 'its own marks do not count'
        foreach ($c in @(
                @{ On = "UPDATE cfg.PipelineLock SET Holder = N'caj-si-flow-a' WHERE LockId = N'install'"; Off = "UPDATE cfg.PipelineLock SET Holder = N'caj-si-updater:me' WHERE LockId = N'install'"; Want = 'not held' }
                @{ On = "UPDATE cfg.PipelineLock SET HeartbeatUtc = DATEADD(minute, -16, SYSUTCDATETIME()) WHERE LockId = N'install'"; Off = "UPDATE cfg.PipelineLock SET HeartbeatUtc = SYSUTCDATETIME() WHERE LockId = N'install'"; Want = 'not held' }
                @{ On = "UPDATE cfg.PipelineLock SET Holder = N'caj-si-updater:x', HeartbeatUtc = SYSUTCDATETIME() WHERE LockId = N'updater-run'"; Off = "UPDATE cfg.PipelineLock SET Holder = NULL WHERE LockId = N'updater-run'"; Want = 'another update' }
                @{ On = "UPDATE cfg.PipelineLock SET Holder = N'caj-si-updater:x' WHERE LockId = N'updater'"; Off = "UPDATE cfg.PipelineLock SET Holder = N'caj-si-updater:me' WHERE LockId = N'updater'"; Want = 'another update' }
                @{ On = "INSERT cfg.FlowStepRun (State) VALUES (N'Starting')"; Off = 'DELETE cfg.FlowStepRun'; Want = 'a step' }
                @{ On = "INSERT cfg.FlowStepRun (State) VALUES (N'Running')"; Off = "UPDATE cfg.FlowStepRun SET State = N'Succeeded'"; Want = 'a step' }
                @{ On = "INSERT cfg.FlowRun VALUES (N'r1', N'Running', DATEADD(hour, -3, SYSUTCDATETIME()), DATEADD(hour, -2, SYSUTCDATETIME()), NULL)"; Off = "UPDATE cfg.FlowRun SET State = N'Succeeded', EndedUtc = SYSUTCDATETIME()"; Want = 'has not ended' }
                @{ On = 'INSERT cfg.PipelineQueue DEFAULT VALUES'; Off = "UPDATE cfg.PipelineQueue SET State = N'Done'"; Want = 'waits in the queue' })) {
            & $script:X $c.On @{} 'nonquery'; & $script:Busy | Should -Match $c.Want -Because $c.On; & $script:X $c.Off @{} 'nonquery'; & $script:Busy | Should -BeExactly '' -Because $c.Off
        }
        & $script:X "INSERT cfg.FlowStepRun (State, StartedUtc) VALUES (N'Running', DATEADD(day, -2, SYSUTCDATETIME()))" @{} 'nonquery'; & $script:Busy | Should -BeExactly '' -Because 'a step row somebody left two days ago holds nothing back; Azure is asked for the jobs'
        & $script:X 'DELETE cfg.FlowStepRun' @{} 'nonquery'
        $cn = New-Object System.Data.SqlClient.SqlConnection($script:Cs); $cn.Open()
        try { $k = $cn.CreateCommand(); $k.CommandText = "EXEC sys.sp_getapplock @Resource = N'SecurityInsight.PartitionBuild', @LockMode = N'Exclusive', @LockOwner = N'Session', @LockTimeout = 0"; [void]$k.ExecuteNonQuery(); & $script:Busy | Should -Match 'rebuilt or undone' } finally { $cn.Dispose() }
        & $script:Busy | Should -BeExactly ''
        & $script:X 'EXEC sp_rename N''cfg.FlowStepRun'', N''FlowStepRunGone''' @{} 'nonquery'; { & $script:Busy } | Should -Throw -Because 'what cannot be read is never free'; & $script:X 'EXEC sp_rename N''cfg.FlowStepRunGone'', N''FlowStepRun''' @{} 'nonquery'
    }
    It 'used once in the journal, by id and by nonce; the time of the change for the size rule; the rows' -Skip:(-not $script:LocalSql) {
        $last = { Get-SISupportRepairLastSizeChange -Invoke $script:X }; & $last | Should -BeNullOrEmpty
        $claim = { param($id, $nonce) & $script:X (Get-SISupportAccessAddApplySql -Name Claim) ([ordered]@{ RequestId = $id; Nonce = $nonce; KeyId = 'k'; Action = 'repair'; TargetJson = '{}'; Ticket = 'SUP-1'; RequestedBy = 'x'; Reason = 'y'; IssuedUtc = $script:Now; ExpiresUtc = $script:Now.AddMinutes(9); ReceivedUtc = $script:Now }) 'nonquery' }
        $a = [guid]::NewGuid().ToString(); $n = [guid]::NewGuid().ToString('N'); & $claim $a $n
        { & $claim $a ([guid]::NewGuid().ToString('N')) } | Should -Throw; { & $claim ([guid]::NewGuid().ToString()) $n } | Should -Throw
        $j = @(& $script:X (Get-SISupportRepairApplySql -Name Journal) @{ RequestId = $a; Nonce = $n } 'reader' | ForEach-Object { $_ }); $j.Count | Should -Be 1; [int]$j[0].IsDone | Should -Be 0; [int]$j[0].ClaimAgeMin | Should -BeLessThan 2
        & $last | Should -BeGreaterThan ([datetime]::UtcNow.AddMinutes(-5))
        $done = { param($o) & $script:X (Get-SISupportAccessAddApplySql -Name Done) ([ordered]@{ RequestId = $a; Outcome = $o; PrincipalId = $null; ChangeId = $null; RowAfterJson = $null; MailSent = $null; Detail = 'd' }) 'nonquery' }
        & $done 'busy'; & $last | Should -BeNullOrEmpty -Because 'a request that changed nothing holds nothing back'
        $good = 'SupportRepair:00000000-0000-4000-8000-0000000000aa'
        & $script:X "INSERT cfg.InstallState (Name, Value) VALUES (N'$good', N'{}'), (N'Ring', N'1'), (N'SupportRepair:a', N'{}'), (N'SupportRepair:zzzzzzzz-0000-4000-8000-0000000000aa', N'{}'), (N'SupportRepair:00000000-0000-4000-8000-0000000000ab', REPLICATE(CONVERT(nvarchar(max), N'x'), 40000))" @{} 'nonquery'
        $p = @(& $script:X (Get-SISupportRepairApplySql -Name Pending) @{} 'reader' | ForEach-Object { $_ }); $p.Count | Should -Be 1 -Because 'only the good one is read'; [string]$p[0].Name | Should -Be $good
        [int]@(& $script:X (Get-SISupportRepairApplySql -Name Sweep) @{} 'reader' | ForEach-Object { $_ })[0].Removed | Should -Be 3
        @(& $script:X (Get-SISupportRepairApplySql -Name Pending) @{} 'reader' | ForEach-Object { $_ }).Count | Should -Be 1
        foreach ($x in 'Ring', $good) { & $script:X (Get-SISupportRepairApplySql -Name Remove) @{ Name = $x } 'nonquery' }
        [int](& $script:X 'SELECT COUNT(*) FROM cfg.InstallState' @{} 'scalar') | Should -Be 1 -Because 'only a hand-over row is ever removed'
        foreach ($v in 'one', 'two') { & $script:X (Get-SISupportRepairApplySql -Name RecordSave) @{ Value = $v } 'nonquery' }
        [string](& $script:X "SELECT Value FROM cfg.InstallState WHERE Name = N'SupportRepairDatabase'" @{} 'scalar') | Should -Be 'two'
        & $script:X "INSERT cfg.Setting VALUES (N'solution', N'SI_Bootstrap_SqlServiceObjective', N'""S3""')" @{} 'nonquery'
        [string]@(& $script:X (Get-SISupportRepairApplySql -Name SizeSetting) @{} 'reader' | ForEach-Object { $_ })[0].Value | Should -Be '"S3"'
    }
}
