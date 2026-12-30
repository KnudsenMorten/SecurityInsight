#Requires -Version 5.1
<#
    SEC-RELEASE-TIMELINE-1 (3.1.92): the updater reads SecurityInsight's security image release overview from Invardia (the
    install key, at most hourly) and records it in cfg.InstallState 'SecurityImageReleases' for the web app's page
    (setup\_shared\SI-SecurityImageReleases.ps1, called from container\updater\Start-SIUpdater.ps1). Never the four-part patch
    number, never an open detection, a time that cannot be read left out; a failure never fails the update. OFFLINE.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'setup/_shared/SI-SecurityImageReleases.ps1')
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-12T10:00:00', [DateTimeKind]::Utc)
    $script:Key = 'inv-abcdefghijklmnopqrstuvwxyz0123'
    $script:Answer = {
        [pscustomobject]@{ generatedAt = '2026-12-12T09:59:00Z'; days = 365; rows = @(
                [pscustomobject]@{ product = 'securityinsight'; version = '3.1.86.1'; detectedAt = '2026-12-08T19:47:00Z'; startedAt = '2026-12-08T20:00:00Z'
                    rings = @([pscustomobject]@{ ring = 0; at = '2026-12-08T21:00:00Z' }, [pscustomobject]@{ ring = 1; at = '2026-12-09T01:00:00Z' }, [pscustomobject]@{ ring = 2; at = $null })
                    hoursToNewestRing = 5.25; newestRing = 1; inProgress = $true; replaced = $false; what = $null; imageLabel = 'Microsoft .NET 10.0.16 base images (2026-12-08)' }
                [pscustomobject]@{ product = 'securityinsight'; version = '3.1.56.1'; detectedAt = $null; startedAt = $null
                    rings = @([pscustomobject]@{ ring = 0; at = '2026-11-28T08:00:00Z' }, [pscustomobject]@{ ring = 3; at = '2026-11-29T08:00:00Z' })
                    hoursToNewestRing = $null; newestRing = 3; inProgress = $false; replaced = $false; what = $null; imageLabel = 'image 3.1.56.1' }
                # an open detection: no ring yet -- never shown (the rule's point 3)
                [pscustomobject]@{ product = 'securityinsight'; version = $null; detectedAt = '2026-12-12T09:00:00Z'; startedAt = $null; rings = @(); hoursToNewestRing = $null; newestRing = $null; inProgress = $true; what = $null }
                # another product's row is never kept
                [pscustomobject]@{ product = 'pim-manager'; version = '3.0.10.1'; detectedAt = '2026-12-08T19:47:00Z'; startedAt = $null; rings = @([pscustomobject]@{ ring = 0; at = '2026-12-09T00:00:00Z' }); inProgress = $false; what = $null }
            ) }
    }
    # a fake Pro database: cfg.InstallState as a hashtable; every call recorded
    $script:NewSql = {
        $now = $script:Now
        $state = @{ Rows = @{}; Calls = New-Object System.Collections.Generic.List[string]; FailWrite = $false; Lie = $false }
        $sb = {
            param([string]$Query, $Params, [string]$Mode)
            $state.Calls.Add($(if ($Query -match 'SELECT UpdatedAt') { 'age' } else { 'write' }))
            if ($Query -match 'SELECT UpdatedAt') { if ($state.Rows.ContainsKey($Params.Name)) { return , @(@{ UpdatedAt = $state.Rows[$Params.Name].UpdatedAt }) }; return , @() }
            if ($state.FailWrite) { throw 'permission denied' }
            $state.Rows[$Params.Name] = @{ Value = $Params.Value; UpdatedAt = $now; By = $Params.By }
            , @(@{ Same = $(if ($state.Lie) { 0 } else { 1 }) })
        }.GetNewClosure()
        [pscustomobject]@{ State = $state; Sql = $sb }
    }
}

Describe 'SEC-RELEASE-TIMELINE-1: the updater records the security image release overview' -Tag 'none' {
    It 'keeps only SecurityInsight''s released rows, never the four-part number, newest first, unreadable times left out' {
        $p = ConvertFrom-SISecurityImageReleaseAnswer -Answer (& $script:Answer) -NowUtc $script:Now
        $p.Ok | Should -BeTrue
        $rows = @($p.Record.rows)
        $rows.Count | Should -Be 2 -Because 'the open detection and the other product''s row are not kept'
        $rows[0].imageLabel | Should -BeExactly 'Microsoft .NET 10.0.16 base images (2026-12-08)'
        $rows[0].detectedAt | Should -BeExactly '2026-12-08T19:47:00Z'
        @($rows[0].rings).Count | Should -Be 2 -Because 'ring 2 has no time: left out, the page says not recorded'
        $rows[0].hoursToNewestRing | Should -Be 5.3
        $rows[1].imageLabel | Should -BeExactly '' -Because 'a label naming a four-part number is dropped'
        $rows[1].detectedAt | Should -BeExactly ''
        $json = $p.Record | ConvertTo-Json -Depth 6 -Compress
        $json | Should -Not -Match '\d+\.\d+\.\d+\.\d+' -Because 'SEC-LANGUAGE-1: the record never holds the patch number'
        $json | Should -Not -Match '"version"'
        $p.Record.readUtc | Should -BeExactly '2026-12-12T10:00:00Z'
        (ConvertFrom-SISecurityImageReleaseAnswer -Answer $null -NowUtc $script:Now).Ok | Should -BeFalse
        (ConvertFrom-SISecurityImageReleaseAnswer -Answer ([pscustomobject]@{ days = 365 }) -NowUtc $script:Now).Ok | Should -BeFalse
    }

    It 'reads with the install key from invardia.com only, records it and reads it back' {
        $db = & $script:NewSql
        $script:Seen = $null
        $get = { param([string]$Uri, [hashtable]$Headers) $script:Seen = @{ Uri = $Uri; Headers = $Headers }; & $script:Answer }
        $r = Invoke-SISecurityImageReleaseRead -Get $get -Sql $db.Sql -InstallKey $script:Key -BaseUrl 'https://evil.example' -NowUtc $script:Now
        $r.Action | Should -Be 'recorded'
        $r.Rows | Should -Be 2
        $script:Seen.Uri | Should -BeExactly 'https://invardia.com/api/updates/securityinsight/security-image-releases?days=365' -Because 'another base never receives the install key'
        $script:Seen.Headers['X-Invardia-Install-Key'] | Should -BeExactly $script:Key
        $db.State.Rows['SecurityImageReleases'].By | Should -Be 'caj-si-updater'
        ($db.State.Rows['SecurityImageReleases'].Value | ConvertFrom-Json).rows.Count | Should -Be 2
    }

    It 'at most hourly: a record younger than an hour is left as it is (Invardia is not asked)' {
        $db = & $script:NewSql
        $db.State.Rows['SecurityImageReleases'] = @{ Value = '{}'; UpdatedAt = $script:Now.AddMinutes(-20) }
        $script:Asked = 0
        $get = { param([string]$Uri, [hashtable]$Headers) $script:Asked++; & $script:Answer }
        (Invoke-SISecurityImageReleaseRead -Get $get -Sql $db.Sql -InstallKey $script:Key -NowUtc $script:Now).Action | Should -Be 'recent'
        $script:Asked | Should -Be 0
        $db.State.Rows['SecurityImageReleases'].UpdatedAt = $script:Now.AddMinutes(-61)
        (Invoke-SISecurityImageReleaseRead -Get $get -Sql $db.Sql -InstallKey $script:Key -NowUtc $script:Now).Action | Should -Be 'recorded'
        $script:Asked | Should -Be 1
    }

    It 'a failure never fails the update and the last record stays: no key, Invardia refuses, a bad answer, the write fails or reads back different' {
        $db = & $script:NewSql
        $ok = { param([string]$Uri, [hashtable]$Headers) & $script:Answer }
        (Invoke-SISecurityImageReleaseRead -Get $ok -Sql $db.Sql -InstallKey '' -NowUtc $script:Now).Action | Should -Be 'skipped'
        $db.State.Calls.Count | Should -Be 0 -Because 'no key: nothing is read or written'
        $r = Invoke-SISecurityImageReleaseRead -Get { param($Uri, $Headers) throw '401 key' } -Sql $db.Sql -InstallKey $script:Key -NowUtc $script:Now
        $r.Action | Should -Be 'skipped'; $r.Line | Should -Match 'the last record stays'
        (Invoke-SISecurityImageReleaseRead -Get { param($Uri, $Headers) [pscustomobject]@{ nothing = 1 } } -Sql $db.Sql -InstallKey $script:Key -NowUtc $script:Now).Action | Should -Be 'skipped'
        $db.State.Rows.ContainsKey('SecurityImageReleases') | Should -BeFalse
        $db.State.FailWrite = $true
        (Invoke-SISecurityImageReleaseRead -Get $ok -Sql $db.Sql -InstallKey $script:Key -NowUtc $script:Now).Action | Should -Be 'failed'
        $db.State.FailWrite = $false; $db.State.Lie = $true
        (Invoke-SISecurityImageReleaseRead -Get $ok -Sql $db.Sql -InstallKey $script:Key -NowUtc $script:Now).Action | Should -Be 'failed'
    }

    It 'UPDATE-RETRY-AFTER-1: a 503 / 429 is asked again after Retry-After (at most 3 asks), then the last record stays' {
        $mk = { param([int]$Code, [int]$After)
            $resp = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$Code)
            if ($After -gt 0) { $resp.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([TimeSpan]::FromSeconds($After)) }
            [Microsoft.PowerShell.Commands.HttpResponseException]::new(('Response status code does not indicate success: {0}' -f $Code), $resp) }
        # 503 twice (Retry-After 20), then the answer: recorded after two waits of 20 s
        $db = & $script:NewSql
        $w = @{ Asked = 0; Sleeps = (New-Object System.Collections.Generic.List[int]) }
        $ansFn = $script:Answer   # a closure has its own script: scope -- the answer goes in as a local
        $get = { param([string]$Uri, [hashtable]$Headers) $w.Asked++; if ($w.Asked -le 2) { throw (& $mk 503 20) }; & $ansFn }.GetNewClosure()
        $r = Invoke-SISecurityImageReleaseRead -Get $get -Sql $db.Sql -InstallKey $script:Key -NowUtc $script:Now -Sleep { param($s) $w.Sleeps.Add([int]$s) }.GetNewClosure()
        $r.Action | Should -Be 'recorded'
        $w.Asked | Should -Be 3
        (@($w.Sleeps) -join ',') | Should -Be '20,20'
        # 429 every time: 3 asks, then skipped -- the last record stays, never a failed update
        $db2 = & $script:NewSql
        $w2 = @{ Asked = 0; Sleeps = (New-Object System.Collections.Generic.List[int]) }
        $busy = { param([string]$Uri, [hashtable]$Headers) $w2.Asked++; throw (& $mk 429 0) }.GetNewClosure()
        $r2 = Invoke-SISecurityImageReleaseRead -Get $busy -Sql $db2.Sql -InstallKey $script:Key -NowUtc $script:Now -Sleep { param($s) $w2.Sleeps.Add([int]$s) }.GetNewClosure()
        $r2.Action | Should -Be 'skipped'; $r2.Line | Should -Match 'HTTP 429.*the last record stays'
        $w2.Asked | Should -Be 3
        (@($w2.Sleeps) -join ',') | Should -Be '30,30' -Because 'no Retry-After = the rule''s 30 s'
        $db2.State.Rows.ContainsKey('SecurityImageReleases') | Should -BeFalse
        # any other refusal (403) and no answer at all: asked once
        $w3 = @{ Asked = 0 }
        $deny = { param([string]$Uri, [hashtable]$Headers) $w3.Asked++; throw (& $mk 403 0) }.GetNewClosure()
        (Invoke-SISecurityImageReleaseRead -Get $deny -Sql (& $script:NewSql).Sql -InstallKey $script:Key -NowUtc $script:Now -Sleep { param($s) throw 'never waits' }).Action | Should -Be 'skipped'
        $w3.Asked | Should -Be 1
    }

    It 'the updater calls it once, on the Pro path, with the shared REST seam and the install key, inside a try' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container/updater/Start-SIUpdater.ps1'))
        $hits = [regex]::Matches($u, 'Invoke-SISecurityImageReleaseRead ')
        $hits.Count | Should -Be 1
        $line = @($u -split "`n" | Where-Object { $_ -match 'Invoke-SISecurityImageReleaseRead ' })[0]
        $line | Should -Match "Join-Path \`$siAutoRoot 'setup/_shared/SI-SecurityImageReleases\.ps1'"
        $line | Should -Match '-Get \$pcGet -Sql \$proStore\.Invoke -InstallKey \$sirKey'
        # 3.1.122: recorded Community without its yes and without a licence that counts here -- the stored key is not sent, the read is left out
        $at = $u.IndexOf('$sirKey = $pcKey')
        $at | Should -BeGreaterThan 0
        $part = $u.Substring($at, $hits[0].Index - $at)
        $part | Should -Match 'Get-SIUpdaterForceLicence .*-CommunityOnly'
        $part | Should -Match ([regex]::Escape('if ($sirLic -and -not $sirLic.UseKey) { $sirKey = '''' }'))
        $line | Should -Match ([regex]::Escape('($sirKey -or -not $pcKey)'))
        $line | Should -Match '\btry \{.*\} catch \{'
        # inside the Pro block (the Pro database is configured), after the shared REST seam is defined
        $u.IndexOf('$pcGet = {') | Should -BeLessThan $hits[0].Index
        $u.LastIndexOf('if ($proStore -and $updMode -ne', $hits[0].Index) | Should -BeGreaterThan 0
    }

    It 'the library has no module, no az CLI and no direct network call' {
        $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup/_shared/SI-SecurityImageReleases.ps1'))
        $t | Should -Not -Match '(?m)^\s*(Import-Module|#Requires -Modules)'
        $t | Should -Not -Match '\baz (login|rest|account)\b'
        $t | Should -Not -Match 'Invoke-RestMethod|Invoke-WebRequest'
    }
}
