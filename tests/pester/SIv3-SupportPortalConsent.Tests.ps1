#Requires -Version 5.1
<#
    THE SUPPORT LEVEL SET IN THE INVARDIA PORTAL, APPLIED BY THE UPDATER (setup\_shared\SI-SupportPortalConsent.ps1; framework
    SUPPORT ACCESS point 2). The updater -- never the engine -- reads GET /api/support/consent with the install key and applies
    the level in the Pro database (Source customer, ConsentedBy 'Invardia portal'), read back; none = the row removed;
    Invardia unreachable / no supportConsent = nothing changed; it is the ONLY source of the level -- nothing derives one from a Key Vault role.
    Offline (fake Invardia + a fake Pro database that keeps the row); PS 5.1 and 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-SupportPortalConsent.ps1'))
    $script:App = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
    # a fake Pro database that runs THE statement's logic on one kept row (what the real statement does, in PowerShell)
    function script:New-FakePro {
        param([string]$Level = '', [string]$By = '', [string]$AppId = '')
        $box = @{ Level = $Level; By = $By; AppId = $AppId; Source = $(if ($Level) { 'derived' } else { '' }); Marker = ''; Calls = 0; Modes = @() }
        $inv = {
            param($Sql, $Params, $Mode)
            $box.Calls++; $box.Modes += $Mode
            if ($Mode -ne 'reader') { return }   # the updater's store answers rows ONLY in reader mode
            $pl = $box.Level; $pb = $box.By; $pm = $box.Marker; $app = if ($Params.AppId) { $Params.AppId } else { $box.AppId }
            $box.Params = $Params
            $o = ''
            if (-not $Params.Level) { if (-not $pl) { $o = 'unchanged' } else { $box.Level = ''; $box.By = ''; $box.Source = ''; $o = 'removed' } }
            elseif (-not $app) { $o = 'no-app' }
            elseif ($pl -eq $Params.Level -and $pb -eq 'Invardia portal' -and $box.AppId -eq $app) { $o = 'unchanged' }
            else { $box.Level = $Params.Level; $box.By = 'Invardia portal'; $box.Source = 'customer'; $box.AppId = $app; $o = 'applied' }
            if ($o -ne 'no-app') { $box.Marker = $(if ($Params.Level) { $Params.Level } elseif ($Params.MarkLevel -eq 'read') { 'read' } else { 'none' }) }
            , @(@{ Outcome = $o; PrevLevel = $pl; PrevBy = $pb; PrevMark = $pm; Level = [string]$Params.Level; Consent = $(if ($box.Level) { '{0}|{1}|{2}' -f $box.Level, $box.Source, $box.By } else { '' }) })
        }.GetNewClosure()
        [pscustomobject]@{ Invoke = $inv; Box = $box }
    }
    function script:Answer($Level, $AppId) { $sc = [ordered]@{ level = $Level }; if ($AppId) { $sc.appId = $AppId }; { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]$sc } }.GetNewClosure() }
}

Describe 'the call to Invardia' -Tag 'none' {
    It 'GET <base>/api/support/consent with the install key in its header; the base defaults to invardia.com' {
        $seen = @{}
        $get = { param($Uri, $Headers) $seen.Uri = $Uri; $seen.H = $Headers; [pscustomobject]@{ supportConsent = [pscustomobject]@{ level = 'setup' } } }.GetNewClosure()
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        $null = Invoke-SISupportPortalConsent -Get $get -Sql $db.Invoke -InstallKey ' key-1 '
        $seen.Uri | Should -Be 'https://invardia.com/api/support/consent'
        $seen.H['X-Invardia-Install-Key'] | Should -Be 'key-1'
        # #1637: the SHIPPED list names Invardia only; a test host is put on it HERE, in the test, never in shipped code
        @($script:SISupportPortalConsent.AllowedBases) | Should -Be @('https://invardia.com')
        $null = Invoke-SISupportPortalConsent -Get $get -Sql $db.Invoke -InstallKey 'k' -BaseUrl 'https://test.example/'
        $seen.Uri | Should -Be 'https://invardia.com/api/support/consent' -Because 'not on the shipped list'
        $shipped = $script:SISupportPortalConsent.AllowedBases
        $script:SISupportPortalConsent.AllowedBases = @('https://invardia.com', 'https://test.example')
        try {
            $null = Invoke-SISupportPortalConsent -Get $get -Sql $db.Invoke -InstallKey 'k' -BaseUrl 'https://test.example/'
            $seen.Uri | Should -Be 'https://test.example/api/support/consent'
            # ONLY a base on the list (exact match); anything else is ignored and Invardia's own is used
            foreach ($bad in 'https://evil.example', 'http://invardia.com', 'https://invardia.com.evil.io', 'https://test.example/x', 'https://TEST.example') {
                $null = Invoke-SISupportPortalConsent -Get $get -Sql $db.Invoke -InstallKey 'k' -BaseUrl $bad
                $seen.Uri | Should -Be 'https://invardia.com/api/support/consent' -Because $bad
            }
        } finally { $script:SISupportPortalConsent.AllowedBases = $shipped }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-SupportPortalConsent.ps1')) | Should -Not -Match 'test\.example'
    }
    It '#1637: the answer''s environment id, Support app and level are handed on (the support query pins them)' {
        $db = New-FakePro
        $get = { [pscustomobject]@{ environmentId = 'DDDDDDDD-0000-0000-0000-00000000000D'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = 'troubleshoot'; appId = '3f2504e0-4f89-41d3-9a0c-0305e82c3301' } } }
        $r = Invoke-SISupportPortalConsent -Get $get -Sql $db.Invoke -InstallKey 'k'
        $r.EnvironmentId | Should -Be 'dddddddd-0000-0000-0000-00000000000d'
        $r.AppId | Should -Be $script:App
        $r.AnswerLevel | Should -Be 'troubleshoot'
        $n = Invoke-SISupportPortalConsent -Get (Answer 'none') -Sql $db.Invoke -InstallKey 'k'
        $n.EnvironmentId | Should -Be '' -Because 'e is not an environment id'
        $n.AnswerLevel | Should -Be 'none'
        (Invoke-SISupportPortalConsent -Get { throw '401' } -Sql $db.Invoke -InstallKey 'k').AnswerLevel | Should -Be '' -Because 'not read = no level from Invardia'
        # N1: a key sent EXPLICITLY empty is a clear; a key not sent is not
        $r.AppIdCleared | Should -BeFalse; $r.EnvironmentIdCleared | Should -BeFalse
        $e = Invoke-SISupportPortalConsent -Get { [pscustomobject]@{ environmentId = ''; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = 'troubleshoot'; appId = $null } } } -Sql $db.Invoke -InstallKey 'k'
        $e.AppIdCleared | Should -BeTrue; $e.EnvironmentIdCleared | Should -BeTrue; $e.AppId | Should -Be ''
        $k = Invoke-SISupportPortalConsent -Get { [pscustomobject]@{ product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = 'troubleshoot' } } } -Sql $db.Invoke -InstallKey 'k'
        $k.AppIdCleared | Should -BeFalse; $k.EnvironmentIdCleared | Should -BeFalse
    }
    It 'no install key, Invardia unreachable, or an answer without supportConsent: NOTHING is changed (the last level stays)' {
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        (Invoke-SISupportPortalConsent -Get (Answer 'none') -Sql $db.Invoke -InstallKey '').Action | Should -Be 'skipped'
        (Invoke-SISupportPortalConsent -Get { throw '401 key' } -Sql $db.Invoke -InstallKey 'k').Action | Should -Be 'skipped'
        (Invoke-SISupportPortalConsent -Get { [pscustomobject]@{ environmentId = 'e' } } -Sql $db.Invoke -InstallKey 'k').Action | Should -Be 'skipped'
        $db.Box.Calls | Should -Be 0 -Because 'the database is not touched when Invardia did not answer'
        $db.Box.Level | Should -Be 'setup'
    }
    It 'SUPPORT-ACCESS-1 point 2: a missing, empty or UNKNOWN level changes NOTHING (the database is not touched); only the word none is None' {
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        $answers = @(
            { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ appId = '3f2504e0-4f89-41d3-9a0c-0305e82c3301' } } }
            { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = $null } } }
            { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = '' } } }
            { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = '   ' } } }
            { @{ environmentId = 'e'; product = 'securityinsight'; supportConsent = @{ level = '' } } }
            { [pscustomobject]@{ environmentId = 'e'; product = 'securityinsight'; supportConsent = [pscustomobject]@{ level = 'admin' } } }
        )
        foreach ($a in $answers) {
            $r = Invoke-SISupportPortalConsent -Get $a -Sql $db.Invoke -InstallKey 'k'
            $r.Action | Should -Be 'skipped'
            $r.Line | Should -Match '(no support level|does not know \(admin\)) -- the last level stays'
            (ConvertFrom-SISupportPortalAnswer -Answer (& $a)).Ok | Should -BeFalse
        }
        $db.Box.Calls | Should -Be 0 -Because 'doubt never strips access'
        $db.Box.Level | Should -Be 'setup'
        # the word none, the customer's own choice, removes the row
        (Invoke-SISupportPortalConsent -Get (Answer 'none') -Sql $db.Invoke -InstallKey 'k').Action | Should -Be 'removed'
    }
}

Describe '#1540 (3): SI reads its OWN product''s level' {
    It 'a portal with a level per product: the call with SI''s install key gets SecurityInsight''s level, and SI applies exactly that one' {
        # a fake Invardia holding the environment's level and a level per product (DESIGN ch 7: inv.SupportAccessProductLevels);
        # the install key names the product, and the answer is that product's own level (else the environment's)
        $portal = @{ env = 'setup'; products = @{ securityinsight = 'read'; 'pim-manager' = 'troubleshoot' }; keys = @{ 'inv-si-key' = 'securityinsight'; 'inv-pim-key' = 'pim-manager' }; asked = @() }
        $get = {
            param($Uri, $Headers)
            $prod = $portal.keys[$Headers['X-Invardia-Install-Key']]; $portal.asked += $prod
            $lv = if ($portal.products.ContainsKey($prod)) { $portal.products[$prod] } else { $portal.env }
            [pscustomobject]@{ environmentId = 'e'; product = $prod; supportConsent = [pscustomobject]@{ level = $lv; appId = $script:App } }
        }.GetNewClosure()
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        $r = Invoke-SISupportPortalConsent -Get $get -Sql $db.Invoke -InstallKey 'inv-si-key'
        @($portal.asked) | Should -Be @('securityinsight') -Because 'SI asks with its OWN install key only'
        $r.Level | Should -Be 'read' -Because 'SecurityInsight''s own level, not the environment''s setup nor PIM''s troubleshoot'
        $db.Box.Marker | Should -Be 'read'; $db.Box.Level | Should -Be ''
        # no product level: the environment's
        $portal.products.Remove('securityinsight')
        (Invoke-SISupportPortalConsent -Get $get -Sql $db.Invoke -InstallKey 'inv-si-key').Level | Should -Be 'setup'
    }
    It 'an answer that names ANOTHER product is never applied (nothing is changed); securityinsight / si / no product name are SI''s' {
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        $other = { [pscustomobject]@{ environmentId = 'e'; product = 'pim-manager'; supportConsent = [pscustomobject]@{ level = 'none' } } }
        $r = Invoke-SISupportPortalConsent -Get $other -Sql $db.Invoke -InstallKey 'k'
        $r.Action | Should -Be 'skipped'; $r.Line | Should -Match 'another product'
        $db.Box.Calls | Should -Be 0; $db.Box.Level | Should -Be 'setup'
        foreach ($p in 'securityinsight', 'SecurityInsight', 'si') {
            (ConvertFrom-SISupportPortalAnswer -Answer ([pscustomobject]@{ product = $p; supportConsent = [pscustomobject]@{ level = 'read' } })).Ok | Should -BeTrue
        }
        (ConvertFrom-SISupportPortalAnswer -Answer ([pscustomobject]@{ supportConsent = [pscustomobject]@{ level = 'read' } })).Level | Should -Be 'read'
    }
}

Describe 'applying the level, read back' {
    It 'setup over a derived troubleshoot: applied as customer / Invardia portal, read back, the marker written, the change named' {
        $db = New-FakePro -Level 'troubleshoot' -By 'caj-si-updater (derived)' -AppId $script:App
        $r = Invoke-SISupportPortalConsent -Get (Answer 'setup') -Sql $db.Invoke -InstallKey 'k'
        $r.Action | Should -Be 'applied'
        $r.Line | Should -Match 'read back'
        $r.Change.To | Should -Be 'setup'
        $db.Box.Level | Should -Be 'setup'; $db.Box.By | Should -Be 'Invardia portal'; $db.Box.Source | Should -Be 'customer'
        $db.Box.Marker | Should -Be 'setup'
        @($db.Box.Modes) | Should -Be @('reader') -Because 'the updater store answers rows only in reader mode'
    }
    It 'none removes the consent (read back as removed); a level SI does not know keeps the one there is; the same level again changes nothing' {
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        (Invoke-SISupportPortalConsent -Get (Answer 'setup') -Sql $db.Invoke -InstallKey 'k').Action | Should -Be 'unchanged'
        (Invoke-SISupportPortalConsent -Get (Answer 'admin') -Sql $db.Invoke -InstallKey 'k').Action | Should -Be 'skipped'
        $db.Box.Level | Should -Be 'setup'
        $r = Invoke-SISupportPortalConsent -Get (Answer 'none') -Sql $db.Invoke -InstallKey 'k'
        $r.Action | Should -Be 'removed'; $r.Change.To | Should -Be 'none'
        $db.Box.Level | Should -Be ''
        $db.Box.Marker | Should -Be 'none'
        (Invoke-SISupportPortalConsent -Get (Answer 'none') -Sql $db.Invoke -InstallKey 'k').Action | Should -Be 'unchanged'
    }
    It '#1540 read: NO consent row (the signed open then refuses every session), the marker says read, the change is said and audited' {
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        $r = Invoke-SISupportPortalConsent -Get (Answer 'read') -Sql $db.Invoke -InstallKey 'k'
        $r.Action | Should -Be 'removed'; $r.Level | Should -Be 'read'
        $r.Change.From | Should -Match '^setup'; $r.Change.To | Should -Be 'read'
        $r.Line | Should -Match 'the standing read-only access only: no new support session can open; one still open is closed by the heartbeat at its next tick'
        $db.Box.Level | Should -Be '' -Because 'read is never written into cfg.SupportConsent'
        $db.Box.Params.Level | Should -Be ''; $db.Box.Params.MarkLevel | Should -Be 'read'
        $db.Box.Marker | Should -Be 'read'
        # the same read again: nothing changes; none after read: a change of the level (no row either way), said
        (Invoke-SISupportPortalConsent -Get (Answer 'read') -Sql $db.Invoke -InstallKey 'k').Action | Should -Be 'unchanged'
        $n = Invoke-SISupportPortalConsent -Get (Answer 'none') -Sql $db.Invoke -InstallKey 'k'
        $n.Action | Should -Be 'applied'; $n.Change.From | Should -Be 'read'; $n.Change.To | Should -Be 'none'
        $db.Box.Marker | Should -Be 'none'
        $b = Invoke-SISupportPortalConsent -Get (Answer 'read') -Sql $db.Invoke -InstallKey 'k'
        $b.Action | Should -Be 'applied'; $b.Change.From | Should -Be 'none'; $b.Change.To | Should -Be 'read'
        # read -> troubleshoot writes the row again
        $t = Invoke-SISupportPortalConsent -Get (Answer 'troubleshoot') -Sql $db.Invoke -InstallKey 'k'
        $t.Action | Should -Be 'applied'; $db.Box.Level | Should -Be 'troubleshoot'
    }
    It '#1540 a level is never written for read: the statement''s row level is only troubleshoot / setup; the marker takes read' {
        $s = Get-SISupportPortalConsentSql
        $s | Should -Match "WHEN @MarkLevel = N'read' THEN N'read'"
        $s | Should -Match 'PrevMark'
        # SQL variable names ignore case: a parameter must never also be DECLAREd (the first 3.1.81 build sent @Mark next to
        # the statement's own @mark -- "The variable name '@mark' has already been declared", caught by the REAL SQL test)
        foreach ($k in 'Level', 'MarkLevel', 'AppId', 'By') { $s | Should -Not -Match ("(?i)(DECLARE|,)\s*@{0}\s+n?varchar|DECLARE[^;]*\s@{0}\s+(n?varchar|uniqueidentifier)" -f $k) -Because "@$k is a parameter" }
        (Get-SISupportPortalAppliedLevels) | Should -Be @('none', 'read', 'troubleshoot', 'setup')
    }
    It 'the app id comes from the answer, else the recorded one; none anywhere = said, not applied' {
        $db = New-FakePro
        $r = Invoke-SISupportPortalConsent -Get (Answer 'troubleshoot') -Sql $db.Invoke -InstallKey 'k'
        $r.Action | Should -Be 'no-app'; $r.Line | Should -Match 'no Support app is known here'
        $r2 = Invoke-SISupportPortalConsent -Get (Answer 'troubleshoot' $script:App.ToUpperInvariant()) -Sql $db.Invoke -InstallKey 'k'
        $r2.Action | Should -Be 'applied'; $db.Box.AppId | Should -Be $script:App
    }
    It 'a database error is said, never thrown' {
        { Invoke-SISupportPortalConsent -Get (Answer 'setup') -Sql { throw 'refused' } -InstallKey 'k' } | Should -Not -Throw
        (Invoke-SISupportPortalConsent -Get (Answer 'setup') -Sql { throw 'refused' } -InstallKey 'k').Action | Should -Be 'failed'
    }
}

Describe '3.1.123: the install key is never sent without the yes of a Community installation' {
    It 'a level on, no yes, no licence that counts: nothing sent AND nothing removed; the log names the level, every run (<_>)' -ForEach @('read', 'troubleshoot', 'setup') {
        $lv = $_; $st = @{ Asked = 0; Sql = (New-Object System.Collections.Generic.List[string]) }
        $sql = { param($Q, $P, $M) $st.Sql.Add([string]$Q); , @(@{ LevelOn = $lv }) }.GetNewClosure()
        foreach ($run in 1, 2) {
            $r = Invoke-SISupportPortalConsent -Get { param($u, $h) $st.Asked++; throw 'never asked' }.GetNewClosure() -Sql $sql -InstallKey '' -KeyHeld 'no-yes'
            $r.Action | Should -Be 'skipped'; $r.Change | Should -BeNullOrEmpty; $r.AnswerLevel | Should -BeNullOrEmpty -Because 'no later step may take it for Invardia''s answer'
            $r.Line | Should -Match ('^WARNING: .*support level "{0}" is on here without a connection to Invardia' -f $lv); $r.Line | Should -Match 'The level stays as it is'
        }
        $st.Asked | Should -Be 0; $st.Sql.Count | Should -Be 2
        foreach ($q in $st.Sql) { $q | Should -Not -Match '(?i)\b(DELETE|UPDATE|INSERT|MERGE)\b' -Because 'only read' }
    }
    It 'no yes and no level on: quiet; the level cannot be read: said, nothing changed' {
        $r = Invoke-SISupportPortalConsent -Get { throw 'never asked' } -Sql { , @(@{ LevelOn = '' }) } -KeyHeld 'no-yes'
        $r.Action | Should -Be 'skipped'; $r.Line | Should -BeNullOrEmpty
        $r = Invoke-SISupportPortalConsent -Get { throw 'never asked' } -Sql { throw 'no database' } -KeyHeld 'no-yes'
        $r.Action | Should -Be 'skipped'; $r.Line | Should -Match 'nothing is changed, and the support level that is on here could not be read \(no database\)'
    }
    It 'not known this time (the licence could not be read): nothing is asked and nothing is changed' {
        $db = New-FakePro -Level 'setup' -By 'Invardia portal' -AppId $script:App
        $r = Invoke-SISupportPortalConsent -Get { throw 'never asked' } -Sql $db.Invoke -InstallKey 'k' -KeyHeld 'not-known'
        $r.Action | Should -Be 'skipped'; $r.Line | Should -Match 'the last level stays'
        $db.Box.Calls | Should -Be 0; $db.Box.Level | Should -Be 'setup'
    }
}

Describe 'the statement and the wiring' {
    It 'writes only row 1 as customer / Invardia portal, removes only row 1, marks SupportConsentPortal; nothing destructive beyond the row' {
        $s = Get-SISupportPortalConsentSql
        $s | Should -Match "VALUES \(1, @app, @Level, N'customer', N'Invardia portal'\)"
        $s | Should -Match "Source = N'customer', ConsentedBy = N'Invardia portal'"
        $s | Should -Match 'DELETE FROM cfg\.SupportConsent WHERE Id = 1'
        $s | Should -Match "Name = N'SupportConsentPortal'"
        $s | Should -Not -Match '(?i)DROP |TRUNCATE|ALTER (TABLE|ROLE)|sp_addrolemember'
    }
    It 'the UPDATER applies it on every run (Pro store, its own install key), audits a change; the engine never does' {
        $u = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'container', 'updater', 'Start-SIUpdater.ps1'))
        $u | Should -Match "Invoke-SISupportPortalConsent -Get \`$pcGet -Sql \`$proStore\.Invoke -InstallKey \`$sirKey -KeyHeld \`$pcHeld"
        # one rule decides the key for the overview and for the level: recorded Community, no yes, no licence that counts here = not sent
        $u.IndexOf('$sirKey = $pcKey') | Should -BeLessThan $u.IndexOf('$pcHeld = if')
        $u | Should -Match ([regex]::Escape("if (`$sirLic.NotKnown -or (`$global:SI_UpdaterSettings -and -not `$global:SI_UpdaterSettings.Ok)) { 'not-known' } else { 'no-yes' }"))
        $u | Should -Match "-Name 'SI-Invardia-InstallKey'"
        $u | Should -Match "-Action 'support\.consent\.applied'"
        foreach ($f in Get-ChildItem -LiteralPath ([IO.Path]::Combine($script:SIRoot, 'engine')) -Recurse -Filter '*.ps1') {
            [IO.File]::ReadAllText($f.FullName) | Should -Not -Match 'Invoke-SISupportPortalConsent|SI-SupportPortalConsent\.ps1' -Because "$($f.Name): the engine never applies the consent"
        }
    }
    It 'the portal is the ONLY source of the level (2026-11-27): no consent is derived from a Key Vault role, at any time' {
        . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-SupportGrantUpdate.ps1'))
        (Get-SISupportGrantConsentReadSql) | Should -Match "Name = N'SupportConsentPortal'"
        Get-Command -Name Invoke-SISupportGrantDerivedConsent -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-Command -Name Get-SISupportGrantDerivedLevel -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }
    It 'the audit action is on the closed list' {
        $acts = (Get-Content -LiteralPath ([IO.Path]::Combine($script:SIRoot, 'config', 'audit-actions.locked.json')) -Raw | ConvertFrom-Json).actions
        @($acts | Where-Object { $_.action -eq 'support.consent.applied' -and $_.source -eq 'job' }).Count | Should -Be 1
    }
}
