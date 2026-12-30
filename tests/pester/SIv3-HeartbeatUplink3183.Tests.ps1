#Requires -Version 5.1
<#
    3.1.83 THE HEARTBEAT / UPLINK LANE (REQUIREMENTS #1567-#1569) -- what SecurityInsight sends Invardia, by the framework rules:
      #1567 HEARTBEAT-FIELDS SignIn + HB-EDGE-1; FLEET-STATUS-1 LastRun.firstOfModel
      #1568 ONE-SENDER-1 D / TELEMETRY-SAME-1: Mail.sender / mode / drift (the same three keys PIM sends)
      #1569 UPLINK-SETUP Permissions + MissingIds (+ GetStarted, built and held until Invardia's closed list holds SI's steps);
            ENV-NAME-MASTER (the web app's header: tests\SI.Management.Web.Tests\HeaderFallbackTests.cs)
    Invardia's wire contract is CLOSED (an unknown key is dropped, a refused heartbeat lost): every shape here is pinned to
    Invardia's packages/core/src/heartbeatstate.ts / setup.ts as of 2026-12-05 (555466908). Nothing contacts Azure or Invardia.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatJob.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-SetupUplink.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UpdaterStart.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-MailTransport.ps1')
    $script:Utc = { param([string]$s) [datetime]::SpecifyKind([datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc) }
    $script:Now = & $script:Utc '2026-12-05T10:00:00'
}

Describe '#1567 FLEET-STATUS-1 / RUN-HISTORY-1: LastRun.firstOfModel' -Tag 'database' {
    BeforeAll {
        $t0 = & $script:Utc '2026-12-05T01:00:00'
        $script:Run = [pscustomobject]@{ K = 'run'; Id = 'flow-20261205-0100'; S = 'Succeeded'; Trg = 'schedule'; FromStep = $null; Scope = 'pipeline'; T1 = $t0; T2 = $t0.AddHours(3); T3 = $null; N1 = $null; N2 = $null; Job = $null; Txt = $null; Ver = '3.1.83' }
        $script:Step = [pscustomobject]@{ K = 'step'; Id = 'flow-20261205-0100'; S = 'Success'; Trg = $null; FromStep = $null; Scope = $null; T1 = $t0; T2 = $t0.AddHours(1); T3 = $null; N1 = 1; N2 = 1; Job = 'identity'; Txt = $null; Ver = $null }
        $script:Model = { param($at, $prev) [pscustomobject]@{ K = 'model'; Id = 'flow-20261205-0100'; S = $null; Trg = $null; FromStep = $null; Scope = $null; T1 = $at; T2 = $prev; T3 = $null; N1 = $null; N2 = $null; Job = $null; Txt = $null; Ver = $null } }
        $script:T0 = $t0
    }
    It 'true on the first run after the schema changed; false once a run already ran on it; false for a run before it' {
        (Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc $script:T0 -ModelRow (& $script:Model $script:T0.AddHours(-2) $script:T0.AddDays(-1))) | Should -BeTrue
        (Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc $script:T0 -ModelRow (& $script:Model $script:T0.AddHours(-2) $null)) | Should -BeTrue -Because 'no run before it: the first run of a new install'
        (Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc $script:T0 -ModelRow (& $script:Model $script:T0.AddDays(-2) $script:T0.AddDays(-1))) | Should -BeFalse
        (Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc $script:T0 -ModelRow (& $script:Model $script:T0.AddHours(1) $null)) | Should -BeFalse -Because 'the run started before the change'
    }
    It 'left out (null) when the schema time or the run start is not known -- never a guess' {
        Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc $script:T0 -ModelRow $null | Should -BeNullOrEmpty
        Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc $script:T0 -ModelRow (& $script:Model $null $null) | Should -BeNullOrEmpty
        Get-SIHeartbeatLastRunFirstOfModel -RunStartedUtc $null -ModelRow (& $script:Model $script:T0 $null) | Should -BeNullOrEmpty
    }
    It 'LastRun carries firstOfModel as the LAST key after version, and passes the agreed shape' {
        $v = Get-SIHeartbeatLastRun -Rows @($script:Run, $script:Step, (& $script:Model $script:T0.AddHours(-2) $script:T0.AddDays(-1))) -PublishedRows @() -NowUtc $script:Now
        @($v.PSObject.Properties.Name)[-2..-1] | Should -Be @('version', 'firstOfModel')
        $v.firstOfModel | Should -BeTrue
        $v.version | Should -BeExactly '3.1.83'
        Test-SIHeartbeatField -Name 'LastRun' -Value $v | Should -BeNullOrEmpty
        # without the model row (an older read) the key is simply not there
        $w = Get-SIHeartbeatLastRun -Rows @($script:Run, $script:Step) -PublishedRows @() -NowUtc $script:Now
        $w.PSObject.Properties['firstOfModel'] | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'LastRun' -Value $w | Should -BeNullOrEmpty
    }
    It 'a firstOfModel that is not true / false does not pass' {
        $v = Get-SIHeartbeatLastRun -Rows @($script:Run, $script:Step, (& $script:Model $script:T0.AddHours(-2) $null)) -PublishedRows @() -NowUtc $script:Now
        $v.firstOfModel = 'yes'
        Test-SIHeartbeatField -Name 'LastRun' -Value $v | Should -Match 'firstOfModel'
    }
    It 'the read names the schema record and the run before, by key (one read, no scan)' {
        $sql = Get-SIHeartbeatLastRunSql
        $sql | Should -Match "Name = N'SchemaVersion'"
        $sql | Should -Match ([regex]::Escape("JSON_VALUE(Value, N'`$.at')"))
        $sql | Should -Match 'StartedUtc < @started ORDER BY StartedUtc DESC'
        $sql | Should -Match "SELECT N''model'', @id"
    }
}

Describe '#1568 ONE-SENDER-1 D: Mail.sender / mode / drift' {
    It 'the one sender, the mode, no drift when every recorded address is the sender (case-insensitive)' {
        $o = Get-SIHeartbeatMailOneSender -Sender 'SI@Contoso.example' -ModeSetting 'sharedMailbox' -LastSentJson '{"utc":"2026-12-05T08:00:00Z","mode":"sharedMailbox","from":"si@contoso.example"}' -RestrictionJson '{"state":"verified","mailbox":"si@contoso.example"}'
        @($o.Keys) | Should -Be @('sender', 'mode', 'drift')
        $o.sender | Should -BeExactly 'SI@Contoso.example'; $o.mode | Should -BeExactly 'graph'; $o.drift | Should -BeFalse
    }
    It 'drift = a send went out from another address, or the right was checked on another mailbox' {
        (Get-SIHeartbeatMailOneSender -Sender 'si@contoso.example' -ModeSetting 'smtp' -LastSentJson '{"utc":"x","mode":"smtp","from":"old@contoso.example"}').drift | Should -BeTrue
        (Get-SIHeartbeatMailOneSender -Sender 'si@contoso.example' -ModeSetting 'sharedMailbox' -RestrictionJson '{"mailbox":"other@contoso.example"}').drift | Should -BeTrue
        # SMTP: the Graph restriction record is not the sender's proof -- not compared
        $s = Get-SIHeartbeatMailOneSender -Sender 'si@contoso.example' -ModeSetting 'smtp' -RestrictionJson '{"mailbox":"other@contoso.example"}'
        $s.Contains('drift') | Should -BeFalse
    }
    It 'each key only when known: no sender = no sender and no drift; the mode from the newest send when the setting is not set' {
        $o = Get-SIHeartbeatMailOneSender -Sender '' -ModeSetting '' -LastSentJson '{"utc":"x","mode":"smtp","from":"a@b.example"}'
        @($o.Keys) | Should -Be @('mode'); $o.mode | Should -BeExactly 'smtp'
        @((Get-SIHeartbeatMailOneSender -Sender 'not an address' -ModeSetting 'none').Keys).Count | Should -Be 0
    }
    It 'the sender is the one key SI_Mail_From, else (SMTP only) the legacy SMTPFrom / MailFrom -- never SMTPUser' {
        Resolve-SIHeartbeatMailSender -Globals @{ SI_Mail_From = 'si@contoso.example'; SMTPFrom = 'old@contoso.example' } | Should -BeExactly 'si@contoso.example'
        Resolve-SIHeartbeatMailSender -Globals @{ SMTPFrom = ' old@contoso.example ' } | Should -BeExactly 'old@contoso.example'
        Resolve-SIHeartbeatMailSender -Globals @{ SMTPFrom = 'old@contoso.example' } -Mode 'smtp' | Should -BeExactly 'old@contoso.example'
        Resolve-SIHeartbeatMailSender -Globals @{} | Should -BeExactly ''
        # 3.1.83 review: SMTPUser is a sign-in name (often a person's) -- never reported as the sender
        Resolve-SIHeartbeatMailSender -Globals @{ SMTPUser = 'jane.doe@contoso.example' } | Should -BeExactly ''
        # Graph (shared mailbox): only SI_Mail_From is the sender; a legacy SMTP From is not it
        Resolve-SIHeartbeatMailSender -Globals @{ SMTPFrom = 'old@contoso.example'; MailFrom = 'm@contoso.example' } -Mode 'sharedMailbox' | Should -BeExactly ''
        Resolve-SIHeartbeatMailSender -Globals @{ SI_Mail_From = 'si@contoso.example'; SMTPFrom = 'old@contoso.example' } -Mode 'graph' | Should -BeExactly 'si@contoso.example'
    }
    It 'WIRING: the tick resolves the sender WITH the mode, and the heartbeat job loads the settings database layer before it runs' {
        $hf = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1'))
        $hf | Should -Match 'Resolve-SIHeartbeatMailSender -Mode \$mm'
        $hf.IndexOf('$mm = if ("$MailMode"') | Should -BeLessThan $hf.IndexOf('Resolve-SIHeartbeatMailSender -Mode $mm')
        # Start-SIInContainer: the heartbeat is a direct dispatch, and the Pro settings layer (cfg.Setting: SI_Mail_From /
        # SI_Mail_Mode) is loaded for EVERY engine before the direct dispatch runs it
        $sc = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\Start-SIInContainer.ps1'))
        $sc | Should -Match "elseif \(\`$engineEnv -eq 'heartbeat'\) \{\s*\r?\n\s*\`$dispatchDirect = \`$true"
        $layer = $sc.IndexOf('$proLayer = Invoke-SIProSettingsLayer -Engine (Get-SIProSettingsEngineName -ContainerEngine $engine)')
        $layer | Should -BeGreaterThan 0
        $layer | Should -BeLessThan $sc.IndexOf('if ($dispatchDirect) {')
        # DATA-SI3-B004: the layer is REQUIRED for every engine (no module = the job stops; no "if a database" condition)
        $sc | Should -Match 'if \(-not \(Test-Path -LiteralPath \$proSettingsModule\)\) \{' -Because 'no engine (the heartbeat included) is left out of the layer'
        $sc | Should -Not -Match '\(Test-Path -LiteralPath \$proSettingsModule\) -and \$global:SI_ProSqlServer'
    }
    It 'Mail passes the agreed shape with them (after the six, in order) and refuses a bad one' {
        $rows = @([pscustomobject]@{ K = 'state'; Name = 'MailLastSent'; S = $null; T1 = $script:Now.AddHours(-1); T2 = $null; N1 = $null; Txt = '{"utc":"2026-12-05T09:00:00Z","mode":"sharedMailbox","from":"si@contoso.example"}' })
        $m = Get-SIHeartbeatMail -Rows $rows -ArmJobs @() -Sender 'si@contoso.example' -ModeSetting 'sharedMailbox'
        @($m.PSObject.Properties.Name) | Should -Be @('mailJob', 'lastSentUtc', 'lastFailedUtc', 'lastErrorCode', 'restriction', 'queued', 'sender', 'mode', 'drift')
        Test-SIHeartbeatField -Name 'Mail' -Value $m | Should -BeNullOrEmpty
        $m.mode = 'sharedMailbox'
        Test-SIHeartbeatField -Name 'Mail' -Value $m | Should -Match 'Mail.mode'
        $n = Get-SIHeartbeatMail -Rows $rows -ArmJobs @()
        @($n.PSObject.Properties.Name)[-1] | Should -BeIn @('queued', 'mode') -Because 'no sender: no sender / drift key'
        Test-SIHeartbeatField -Name 'Mail' -Value $n | Should -BeNullOrEmpty
    }
    It 'the one transport records the address each send USED (from), never anything that is not an address' {
        $j = ConvertTo-SIMailSendRecordJson -Utc $script:Now -Mode 'smtp' -From 'si@contoso.example' | ConvertFrom-Json
        $j.from | Should -BeExactly 'si@contoso.example'
        (ConvertTo-SIMailSendRecordJson -Utc $script:Now -Mode 'smtp' -From 'svc account') | Should -Not -Match '"from"'
        (ConvertTo-SIMailSendRecordJson -Utc $script:Now -Mode 'smtp' -ErrorText ('x' * 1000) -From 'si@contoso.example').Length | Should -BeLessOrEqual 400
    }
}

Describe '#1567 HEARTBEAT-FIELDS SignIn (the same rule as PIM and EPS)' {
    BeforeAll {
        $script:App = { param([object[]]$Containers) [pscustomobject]@{ id = '/subscriptions/s/resourceGroups/r/providers/Microsoft.App/containerApps/ca-si-management'; name = 'ca-si-management'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = $Containers } } } }
    }
    It 'a signin-front container: its layer and the version from its image tag up to the first dash' {
        $s = Get-SIHeartbeatSignIn -WebApp (& $script:App @([pscustomobject]@{ name = 'web'; image = 'acr.example/si-web:3.1.83' }, [pscustomobject]@{ name = 'signin-front'; image = 'acr.example/signin-front:1.2.1-src-abc123' }))
        $s.layer | Should -BeExactly 'signin-front'; $s.version | Should -BeExactly '1.2.1'
        Test-SIHeartbeatField -Name 'SignIn' -Value $s | Should -BeNullOrEmpty
        $t = Get-SIHeartbeatSignIn -WebApp (& $script:App @([pscustomobject]@{ name = 'signin-front'; image = 'acr.example/signin-front:latest' }))
        $t.version | Should -BeExactly 'none' -Because '#1654: not a version = the literal none, never empty'
        Test-SIHeartbeatField -Name 'SignIn' -Value $t | Should -BeNullOrEmpty
    }
    It 'no front: Easy Auth when authConfigs/current is enabled, else none (an open web app is reported)' {
        $app = & $script:App @([pscustomobject]@{ name = 'web'; image = 'acr.example/si-web:3.1.83' })
        (Get-SIHeartbeatSignIn -WebApp $app -AuthConfig ([pscustomobject]@{ properties = [pscustomobject]@{ platform = [pscustomobject]@{ enabled = $true } } }) -AuthRead $true).layer | Should -BeExactly 'easyauth'
        (Get-SIHeartbeatSignIn -WebApp $app -AuthConfig $null -AuthRead $true).layer | Should -BeExactly 'none'
        Get-SIHeartbeatSignIn -WebApp $app -AuthConfig $null -AuthRead $false | Should -BeNullOrEmpty -Because 'the read did not answer: left out, never "none"'
        Get-SIHeartbeatSignIn -WebApp $null | Should -BeNullOrEmpty
    }
    It 'the shape is Invardia''s: layer from the closed list, version NEVER empty (#1654)' {
        Test-SIHeartbeatField -Name 'SignIn' -Value ([pscustomobject]@{ layer = 'aad'; version = 'none' }) | Should -Match 'layer'
        Test-SIHeartbeatField -Name 'SignIn' -Value ([pscustomobject][ordered]@{ layer = 'easyauth'; version = '1' }) | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'SignIn' -Value ([pscustomobject][ordered]@{ layer = 'easyauth'; version = 'none' }) | Should -BeNullOrEmpty
        Test-SIHeartbeatField -Name 'SignIn' -Value ([pscustomobject][ordered]@{ layer = 'none'; version = 'none' }) | Should -BeNullOrEmpty
        foreach ($bad in @($null, '', '~1', 'a b')) { Test-SIHeartbeatField -Name 'SignIn' -Value ([pscustomobject][ordered]@{ layer = 'easyauth'; version = $bad }) | Should -Match 'version' -Because "'$bad'" }
        Test-SIHeartbeatField -Name 'SignIn' -Value ([pscustomobject]@{ layer = 'easyauth' }) | Should -Match 'version' -Because 'never left out'
        Test-SIHeartbeatField -Name 'SignIn' -Value ([pscustomobject][ordered]@{ layer = 'signin-front'; version = '1' }) | Should -Match 'image version'
    }
    It '#1654: Easy Auth''s version = the authConfig''s platform.runtimeVersion (one leading ~ stripped) when readable, else none' {
        $app = & $script:App @([pscustomobject]@{ name = 'web'; image = 'acr.example/si-web:3.1.83' })
        $auth = { param($rv) [pscustomobject]@{ properties = [pscustomobject]@{ platform = [pscustomobject]@{ enabled = $true; runtimeVersion = $rv } } } }
        foreach ($case in @(@('~1', '1'), @('1.2.3', '1.2.3'), @('~2.0', '2.0'), @($null, 'none'), @('', 'none'), @('~', 'none'), @('~~1', 'none'), @('1 0', 'none'), @(('x' * 51), 'none'))) {
            $s = Get-SIHeartbeatSignIn -WebApp $app -AuthConfig (& $auth $case[0]) -AuthRead $true
            $s.layer | Should -BeExactly 'easyauth'
            $s.version | Should -BeExactly $case[1] -Because "runtimeVersion '$($case[0])'"
            Test-SIHeartbeatField -Name 'SignIn' -Value $s | Should -BeNullOrEmpty
        }
        # no runtimeVersion property at all = none; the layer none says none too
        (Get-SIHeartbeatSignIn -WebApp $app -AuthConfig ([pscustomobject]@{ properties = [pscustomobject]@{ platform = [pscustomobject]@{ enabled = $true } } }) -AuthRead $true).version | Should -BeExactly 'none'
        (Get-SIHeartbeatSignIn -WebApp $app -AuthConfig $null -AuthRead $true).version | Should -BeExactly 'none'
    }
    It 'rides on the heartbeat on every ring, read through the tick''s ARM seam (one authConfigs GET only without a front)' {
        foreach ($r in 0..3) { (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'SignIn' -Ring $r -Value $null -EnvValue $null).On | Should -BeTrue }
        (Resolve-SIUplinkHeartbeatFieldSwitch -Field 'SignIn' -Ring 2 -Value $null -EnvValue 'off').On | Should -BeFalse
        $app = & $script:App @([pscustomobject]@{ name = 'web'; image = 'acr.example/si-web:3.1.83' })
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ SignIn = $true } -SignInWebApp $app -SignInAuth $null -SignInAuthRead $true
        $f['SignIn'].layer | Should -BeExactly 'none'
        $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ SignIn = $true } -SignInWebApp $null
        $f.Contains('SignIn') | Should -BeFalse
    }
    It 'through -Arm: the containerApps page, the web app by name, then its authConfigs (an HTTP 404 = never configured = none)' {
        $global:SI_AzSubscriptionId = 's'; $global:SI_Bootstrap_ResourceGroupName = 'r'
        try {
            $script:Calls = New-Object System.Collections.Generic.List[string]
            $arm = { param($Path) $script:Calls.Add($Path)
                if ($Path -match '/containerApps\?') { return [pscustomobject]@{ value = @((& $script:App @([pscustomobject]@{ name = 'web'; image = 'x:1' }))) } }
                if ($Path -match '/authConfigs/current') { throw 'Azure Resource Manager GET authConfigs failed. HTTP Status: 404 (NotFound) Response: {}' }
                $null }
            $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ SignIn = $true } -Arm $arm
            $f['SignIn'].layer | Should -BeExactly 'none'
            @($script:Calls | Where-Object { $_ -match 'authConfigs/current\?api-version=2024-03-01' }).Count | Should -Be 1
        } finally { Remove-Variable -Name SI_AzSubscriptionId, SI_Bootstrap_ResourceGroupName -Scope Global -ErrorAction SilentlyContinue }
    }
    It '3.1.83 review: only an HTTP 404 of the setting is "never configured" -- a missing subscription / group or a "not found" word is not' {
        Test-SIHeartbeatHttpNotFound -Message 'x failed. HTTP Status: 404 (NotFound) Response: {}' | Should -BeTrue
        Test-SIHeartbeatHttpNotFound -Message 'x failed. HTTP Status: 404 (NotFound) SubscriptionNotFound Response: {"error":{"code":"SubscriptionNotFound"}}' | Should -BeFalse
        Test-SIHeartbeatHttpNotFound -Message 'x failed. HTTP Status: 404 (NotFound) ResourceGroupNotFound Response: {}' | Should -BeFalse
        Test-SIHeartbeatHttpNotFound -Message 'the token endpoint was not found' | Should -BeFalse
        Test-SIHeartbeatHttpNotFound -Message 'x failed. HTTP Status: 403 (Forbidden) Response: NotFound' | Should -BeFalse
        $global:SI_AzSubscriptionId = 's'; $global:SI_Bootstrap_ResourceGroupName = 'r'
        try {
            $arm = { param($Path)
                if ($Path -match '/containerApps\?') { return [pscustomobject]@{ value = @((& $script:App @([pscustomobject]@{ name = 'web'; image = 'x:1' }))) } }
                throw 'Azure Resource Manager GET failed. HTTP Status: 404 (NotFound) SubscriptionNotFound Response: {}' }
            $f = New-SIHeartbeatFields -Ring 1 -NowUtc $script:Now -Switch @{ SignIn = $true } -Arm $arm
            $f.Contains('SignIn') | Should -BeFalse -Because 'not read: left out, never "none"'
        } finally { Remove-Variable -Name SI_AzSubscriptionId, SI_Bootstrap_ResourceGroupName -Scope Global -ErrorAction SilentlyContinue }
    }
    It '3.1.83 review: the production SignIn reads are SHORT -- one attempt, 20 s; the authConfigs read takes a 404 as $null' {
        if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1') }
        $global:SiHbSeen = New-Object System.Collections.Generic.List[object]
        Mock Invoke-SIAzRestRequest { $global:SiHbSeen.Add([pscustomobject]@{ Uri = $Uri; MaxAttempts = $MaxAttempts; TimeoutSec = $TimeoutSec; AllowNotFound = [bool]$AllowNotFound }); $null }
        try {
            $r = New-SIHeartbeatSizingReader -AllowNotFound
            (& $r '/subscriptions/s/resourceGroups/r/providers/Microsoft.App/containerApps/ca-si-management/authConfigs/current?api-version=2024-03-01') | Should -BeNullOrEmpty
            $global:SiHbSeen.Count | Should -Be 1
            $global:SiHbSeen[0].MaxAttempts | Should -Be 1; $global:SiHbSeen[0].TimeoutSec | Should -Be 20; $global:SiHbSeen[0].AllowNotFound | Should -BeTrue
        } finally { Remove-Variable -Name SiHbSeen -Scope Global -ErrorAction SilentlyContinue }
        # WIRING: the SignIn block reads through the short readers, never the long default $Arm
        $hf = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-HeartbeatFields.ps1'))
        $sign = $hf.Substring($hf.IndexOf('            SignIn = {'))
        $sign = $sign.Substring(0, $sign.IndexOf('Get-SIHeartbeatSignIn -WebApp $wa'))
        $sign | Should -Match '\$siReader = if \(\$armBound\) \{ \$Arm \} else \{ New-SIHeartbeatSizingReader \}'
        $sign | Should -Match '\$siAuthReader = if \(\$armBound\) \{ \$Arm \} else \{ New-SIHeartbeatSizingReader -AllowNotFound \}'
        $sign | Should -Not -Match '& \$Arm '
        $sign | Should -Match 'Test-SIHeartbeatHttpNotFound'
        # round 2: no short reader (the REST client not loaded) = SignIn left out and SAID
        $sign | Should -Match "elseif \(-not \(\`$siReader -and \`$siAuthReader\)[^\r\n]*\) \{\s*\r?\n(\s+#[^\r\n]*\r?\n)*\s+\`$problems\.Add\('the short reader for the web app is not loaded -- SignIn is left out'\)"
    }
}

Describe '#1567 HB-EDGE-1: a heartbeat at each run''s start and end' {
    BeforeAll {
        $script:Job = [pscustomobject]@{ properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'hb'; image = 'acr/si:3.1.83'; env = @([pscustomobject]@{ name = 'SI_X'; value = '1' }, [pscustomobject]@{ name = 'KEY'; secretRef = 'kv-key' }) }) } } }
    }
    It 'starts ONE execution of caj-si-heartbeat with SI_HEARTBEAT_EXTRA, every variable kept; once per run and edge' {
        $script:Posts = New-Object System.Collections.Generic.List[object]
        $arm = { param($Method, $Path, $Body) if ($Method -eq 'GET') { return $script:Job }; $script:Posts.Add([pscustomobject]@{ Path = $Path; Body = $Body }); [pscustomobject]@{ name = 'caj-si-heartbeat-abc' } }
        $sent = @{}
        $r = Start-SIHeartbeatEdge -Arm $arm -Base '/subscriptions/s/resourceGroups/r/providers/Microsoft.App/jobs' -Edge 'run-start' -FlowRunId 'flow-1' -Sent $sent
        $r.Started | Should -BeTrue; $r.Execution | Should -BeExactly 'caj-si-heartbeat-abc'
        $script:Posts[0].Path | Should -BeExactly '/subscriptions/s/resourceGroups/r/providers/Microsoft.App/jobs/caj-si-heartbeat/start'
        $env = @($script:Posts[0].Body.containers[0].env)
        @($env | Where-Object { $_.name -eq 'SI_HEARTBEAT_EXTRA' })[0].value | Should -BeExactly 'run-start'
        @($env | Where-Object { $_.name -eq 'KEY' })[0].secretRef | Should -BeExactly 'kv-key'
        (Start-SIHeartbeatEdge -Arm $arm -Base '/x/jobs' -Edge 'run-start' -FlowRunId 'flow-1' -Sent $sent).Started | Should -BeFalse
        (Start-SIHeartbeatEdge -Arm $arm -Base '/x/jobs' -Edge 'run-end' -FlowRunId 'flow-1' -Sent $sent).Started | Should -BeTrue
        $script:Posts.Count | Should -Be 2
    }
    It 'never throws: a start Azure refuses is an answer, not a failed run' {
        $r = Start-SIHeartbeatEdge -Arm { param($m, $p, $b) throw 'HTTP 403' } -Base '/x/jobs' -Edge 'run-end' -FlowRunId 'f'
        $r.Started | Should -BeFalse; $r.Why | Should -Match '403'
    }
    It '3.1.83 review: without -Arm (the runner) the GET and the POST are ONE short call each -- MaxAttempts 1, TimeoutSec 20, no busy-retry' {
        if (-not (Get-Command -Name Invoke-SIAzRestRequest -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-AzRest.ps1') }
        $global:SiEdgeSeen = New-Object System.Collections.Generic.List[object]
        Mock Invoke-SIAzRestRequest {
            $global:SiEdgeSeen.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; MaxAttempts = $MaxAttempts; TimeoutSec = $TimeoutSec; Body = $Body })
            if ($Method -eq 'GET') { [pscustomobject]@{ StatusCode = 200; Content = ($script:Job | ConvertTo-Json -Depth 20 -Compress) } }
            else { [pscustomobject]@{ StatusCode = 202; Content = '{"name":"caj-si-heartbeat-x1"}' } }
        }
        if (Get-Command -Name Invoke-SIArmWriteBusyRetry -ErrorAction SilentlyContinue) { Mock Invoke-SIArmWriteBusyRetry { throw 'the busy retry must not be used' } }
        Mock Invoke-SIArm { throw 'the long ARM reader must not be used' }
        try {
            $r = Start-SIHeartbeatEdge -Base '/subscriptions/s/resourceGroups/r/providers/Microsoft.App/jobs' -Edge 'run-end' -FlowRunId 'flow-9'
            $r.Started | Should -BeTrue; $r.Execution | Should -BeExactly 'caj-si-heartbeat-x1'
            $global:SiEdgeSeen.Count | Should -Be 2
            @($global:SiEdgeSeen | ForEach-Object Method) | Should -Be @('GET', 'POST')
            foreach ($s in $global:SiEdgeSeen) { $s.MaxAttempts | Should -Be 1; $s.TimeoutSec | Should -Be 20; $s.Uri | Should -Match '^https://management\.azure\.com/subscriptions/s/.+/jobs/caj-si-heartbeat(/start)?\?api-version=2025-07-01$' }
            $global:SiEdgeSeen[1].Body | Should -Match '"SI_HEARTBEAT_EXTRA"'
            Should -Invoke Invoke-SIArm -Times 0 -Exactly
        } finally { Remove-Variable -Name SiEdgeSeen -Scope Global -ErrorAction SilentlyContinue }
    }
    It 'WIRING: the runner starts it from the run''s beat once the run has run 15 min (HB-EDGE-1 cap) and after the run''s publish (short calls, never its long ARM seam); the job sends it at once' {
        $runner = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        # HB-EDGE-1 cap (2026-12-08): no run-start at the first step any more -- a run under 15 min sends only its end
        $runner | Should -Not -Match "if \(\`$Phase -eq 'Start'[^\r\n]*& \`$siRunEdge 'run-start'"
        $runner | Should -Match "if \(Test-SIHeartbeatEdgeDue -Edge 'run-start' -State \`$SiEdgeState -NowUtc \(\[datetime\]::UtcNow\) -TickSentUtc \`$siEdgeTick\) \{ & \`$siRunEdge 'run-start'"
        $runner | Should -Match "Heartbeat = \{ param\(\`$s\) [^\r\n]*& \`$releaseTick; try \{ & \`$siEdgeStartLate \`$s \} catch \{ \} \}"
        # #1650 (3.1.88): the publish sits in an if / else (a run already shown is not published again) -- its closing brace
        # may stand between the publish and the run-end heartbeat; the heartbeat still follows the publish
        $runner | Should -Match "-Beat \`$pipeBeat -SkipCopyCatchUp \}\s*\r?\n(\s*\}\s*\r?\n)?(\s+#[^\r\n]*\r?\n)+\s+try \{ & \`$siRunEdge 'run-end'"
        $runner | Should -Match 'Start-SIHeartbeatEdge -Base \$siEdgeBase -Edge'
        $runner | Should -Not -Match 'Start-SIHeartbeatEdge -Arm'
        # round 2: a CANCELLED run (a person's or a forced update's) sends its run-end heartbeat from the cancel branch, before
        # its exit -- container only, the short seam (no -Arm), inside try
        $cb = $runner.Substring($runner.IndexOf('if ($Cancel) {'))
        $cb = $cb.Substring(0, $cb.IndexOf('exit $(if (@($cx.StopFailed).Count) { 1 } else { 0 })'))
        $cb | Should -Match "if \(\`$cx\.Outcome -eq 'Cancelled' -and \`$armSeams -and [^\r\n]*\) \{\s*\r?\n\s*try \{"
        $cb | Should -Match "\`$cxEdge = Start-SIHeartbeatEdge -Base \(\[string\]\`$armSeams\.Base\) -Edge 'run-end' -FlowRunId \(\[string\]\`$cx\.FlowRunId\)"
        $cb.IndexOf('Start-SIHeartbeatEdge') | Should -BeGreaterThan $cb.IndexOf('Send-SIForceCancelledRunRecord') -Because 'the forced cancel''s run record goes first'
        $hb = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\heartbeat\Invoke-SIHeartbeat.ps1'))
        $hb | Should -Match "\`$extraWhy -in @\('support-access', 'run-start', 'run-end', 'findings-stored', 'image-result'\)"
        $hb | Should -Match '-Extra:\$extra -ExtraReason'
    }
    It '3.1.85: the findings edge is the Detailed Risk Analysis step ending with Success -- nothing else' {
        Test-SIHeartbeatFindingsEdge -Step ([pscustomobject]@{ Job = 'risk-analysis-detailed'; State = 'Success' }) | Should -BeTrue
        foreach ($st in 'Failed', 'TimedOut', 'Skipped', 'Interrupted', 'Running', 'Starting', 'Waiting', '') {
            Test-SIHeartbeatFindingsEdge -Step ([pscustomobject]@{ Job = 'risk-analysis-detailed'; State = $st }) | Should -BeFalse -Because "state $st stored nothing new"
        }
        foreach ($j in 'risk-analysis', 'asset-datasync', 'asset-correlation', 'verification') {
            Test-SIHeartbeatFindingsEdge -Step ([pscustomobject]@{ Job = $j; State = 'Success' }) | Should -BeFalse -Because "$j is not the step that stores the findings"
        }
        Test-SIHeartbeatFindingsEdge -Step $null | Should -BeFalse
        # the job key is the pipeline's (config\job-flow.locked.json)
        $map = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\job-flow.locked.json')) | ConvertFrom-Json
        @($map.jobs | Where-Object { $_.key -eq 'risk-analysis-detailed' }).Count | Should -Be 1
    }
    It '3.1.85: findings-stored starts the SAME heartbeat job (SI_HEARTBEAT_EXTRA = findings-stored), once per run, beside run-start / run-end' {
        $script:Posts = New-Object System.Collections.Generic.List[object]
        $arm = { param($Method, $Path, $Body) if ($Method -eq 'GET') { return $script:Job }; $script:Posts.Add([pscustomobject]@{ Path = $Path; Body = $Body }); [pscustomobject]@{ name = 'caj-si-heartbeat-f1' } }
        $sent = @{}
        foreach ($e in 'run-start', 'findings-stored', 'run-end') { (Start-SIHeartbeatEdge -Arm $arm -Base '/x/jobs' -Edge $e -FlowRunId 'flow-7' -Sent $sent).Started | Should -BeTrue }
        (Start-SIHeartbeatEdge -Arm $arm -Base '/x/jobs' -Edge 'findings-stored' -FlowRunId 'flow-7' -Sent $sent).Why | Should -Be 'sent already for this run'
        $script:Posts.Count | Should -Be 3 -Because 'never more than the edges: one start, one after the findings, one end per run'
        $script:Posts[1].Path | Should -BeExactly '/x/jobs/caj-si-heartbeat/start'
        @(@($script:Posts[1].Body.containers[0].env) | Where-Object { $_.name -eq 'SI_HEARTBEAT_EXTRA' })[0].value | Should -BeExactly 'findings-stored'
        # a start Azure refuses is one answer, never a failed step
        $r = Start-SIHeartbeatEdge -Arm { param($m, $p, $b) throw 'HTTP 403' } -Base '/x/jobs' -Edge 'findings-stored' -FlowRunId 'f'
        $r.Started | Should -BeFalse; $r.Why | Should -Match '403'
    }
    It '3.1.85 WIRING: the runner sends findings-stored at a step''s END only when the findings edge holds, inside try, container only' {
        $runner = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $runner | Should -Match "if \(\`$Phase -eq 'End' -and \`$siEdgeOn -and \`$State -and [^\r\n]*\) \{\s*\r?\n\s*try \{ if \(\(Test-SIHeartbeatFindingsEdge -Step \`$StepRec\) -and \(Test-SIHeartbeatEdgeDue -Edge 'findings-stored' -State \`$State -NowUtc \(\[datetime\]::UtcNow\)\)\) \{ & \`$siRunEdge 'findings-stored' \(\[string\]\`$State\.FlowRunId\) \} \} catch \{ \}"
        $runner | Should -Match "'findings-stored' \{ 'stored findings \(Risk Analysis Detailed\)' \}"
        # the runner's edge block is the only caller; it goes through the short seam (no -Arm)
        $runner | Should -Not -Match 'Start-SIHeartbeatEdge -Arm'
    }
    It '3.1.85: the extra heartbeat after the stored findings says why' {
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
            Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.85'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 2
            InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = '' }
        $claim = { param($sql, $p, $mode) if ($sql -match 'HeartbeatJob') { @{ Claimed = 1 } } }
        $tx = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = '' } }
        $r = Send-SIHeartbeatTick -Context $ctx -Transport $tx -Now $script:Now -ClaimInvoke $claim -HeartbeatCounts { @{} } `
                -SetupStepRows @() -SupportGrantStatus { param($n) $null } -SupportSqlAccess { param($n) $null } -FieldSwitch @{} -Extra -ExtraReason 'findings-stored'
        ('{0}: {1}' -f $r.Status, $r.Reason) | Should -Match '^sent: .*the extra heartbeat after Risk Analysis Detailed stored its findings'
    }
    It 'the extra heartbeat goes outside the half hour''s claim and says why' {
        # the same stubs as SIv3-SupportAccessState (the support-access extra heartbeat)
        $ctx = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://stub.example.test/report'; AccessCode = 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz'
            Edition = 'pro'; LicenceState = 'valid'; Version = '3.1.83'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; Ring = 2
            InstallId = ''; TenantId = '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6'; StateDirectory = ''; EnvironmentName = 'Contoso'; LicenceId = ''; Endpoints = @(); AnonymousReason = '' }
        $log = New-Object System.Collections.Generic.List[string]
        $claim = { param($sql, $p, $mode) $log.Add([string]$sql); if ($sql -match 'HeartbeatJob') { @{ Claimed = 1 } } }.GetNewClosure()
        $tx = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) [pscustomobject]@{ Status = 'ok'; Reason = 'ok'; SupersededBy = '' } }
        $r = Send-SIHeartbeatTick -Context $ctx -Transport $tx -Now $script:Now -ClaimInvoke $claim -HeartbeatCounts { @{} } `
                -SetupStepRows @() -SupportGrantStatus { param($n) $null } -SupportSqlAccess { param($n) $null } -FieldSwitch @{} -Extra -ExtraReason 'run-end'
        ('{0}: {1}' -f $r.Status, $r.Reason) | Should -Match '^sent: .*the extra heartbeat at the run''s end'
    }
}

Describe '#1569 UPLINK-SETUP: Permissions + MissingIds, and the Get Started steps' {
    BeforeAll {
        $script:Catalog = Get-SISetupCatalog -SIRoot $script:SIRoot
        $script:Ctx = [pscustomobject]@{ Mode = 'identified'; Version = '3.1.83'; Ring = 1; Edition = 'pro' }
        $script:Check = [pscustomobject]@{ Engine = 'identity'; Error = ''; Checked = @(
            [pscustomobject]@{ Area = 'Microsoft Graph'; Item = 'User.Read.All'; State = 'ok' },
            [pscustomobject]@{ Area = 'Microsoft Graph'; Item = 'AuditLog.Read.All'; State = 'missing' },
            [pscustomobject]@{ Area = 'Microsoft Graph'; Item = 'AuditLog.Read.All'; State = 'missing' },
            [pscustomobject]@{ Area = 'Azure'; Item = 'Reader'; State = 'not-checked' },
            [pscustomobject]@{ Area = 'Defender'; Item = 'Machine.Read.All'; State = 'support-step' }) }
        # Invardia's validator (uplink.ts SETUP_FIELDS / setup.ts validateSetupReport)
        $script:SetupFields = @('Schema', 'Kind', 'Product', 'Version', 'Ring', 'Edition', 'LastSeenUtc', 'GetStarted', 'Findings', 'Permissions', 'MissingIds', 'Controls')
    }
    It 'counts what was CHECKED (ok + missing); not-checked and support-step roles are not counted; ids unique' {
        $p = ConvertTo-SISetupPermissions -Check $script:Check
        $p.Permissions.expected | Should -Be 3; $p.Permissions.missing | Should -Be 2
        @($p.MissingIds) | Should -Be @('AuditLog.Read.All')
        @($p.Permissions.PSObject.Properties.Name) | Should -Be @('expected', 'missing') -Because 'extra is not read: Invardia reads absent as 0'
        ConvertTo-SISetupPermissions -Check $null | Should -BeNullOrEmpty
        ConvertTo-SISetupPermissions -Check ([pscustomobject]@{ Error = 'The permission check could not run'; Checked = @() }) | Should -BeNullOrEmpty
    }
    It 'MissingIds are catalog ids Invardia''s PERMISSION_ID takes: the Azure item without its scope, the database role, fixed ids for the connection / sign-in' {
        $chk = [pscustomobject]@{ Engine = 'tagging'; Error = ''; Checked = @(
            [pscustomobject]@{ Area = 'Azure'; Item = 'Tag Contributor (/subscriptions/0000/resourceGroups/x)'; State = 'missing' },
            [pscustomobject]@{ Area = 'Azure'; Item = 'Reader (/providers/Microsoft.Management/managementGroups/root)'; State = 'missing' },
            [pscustomobject]@{ Area = 'Pro database'; Item = 'db_datareader'; State = 'missing' },
            [pscustomobject]@{ Area = 'Pro database'; Item = 'connection (the database could not be reached: its firewall refused this job)'; State = 'missing' },
            [pscustomobject]@{ Area = 'Pro database'; Item = 'sign-in (a database user for this identity)'; State = 'missing' },
            [pscustomobject]@{ Area = 'WindowsDefenderATP'; Item = 'Machine.ReadWrite.All'; State = 'missing' }) }
        $p = ConvertTo-SISetupPermissions -Check $chk
        @($p.MissingIds) | Should -Be @('Tag-Contributor', 'Reader', 'db_datareader', 'sql-connection', 'sql-sign-in', 'Machine.ReadWrite.All')
        foreach ($id in @($p.MissingIds)) { $id | Should -MatchExactly '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' }
        $p.Permissions.missing | Should -Be @($p.MissingIds).Count -Because 'every missing item has its id'
        ConvertTo-SISetupPermissionId -Area 'Azure' -Item '(/subscriptions/x)' | Should -BeExactly '' -Because 'never a scope'
    }
    It '#1624: Permissions are ON -- the INSTALL''s (every engine''s newest run-end check, newest per identity), only fields Invardia knows; the kill switch still drops them' {
        (Get-SISetupUplinkState).SendPermissions | Should -BeTrue -Because 'owner 2026-12-08: health telemetry on by default'
        $r = New-SISetupReport -Context $script:Ctx -Catalog $script:Catalog -Scope 'all' -Now $script:Now -Permissions (ConvertTo-SISetupPermissions -Check $script:Check)
        @($r.PSObject.Properties.Name | Where-Object { $script:SetupFields -cnotcontains $_ }) | Should -BeNullOrEmpty
        $r.Permissions.missing | Should -Be 2
        @($r.MissingIds) | Should -Be @('AuditLog.Read.All')
        # the run end no longer reads ONE engine's own check (the 3.1.83 review's finding): it reads the aggregate
        $ts = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1'))
        $ts | Should -Not -Match '\$pchk' -Because 'one engine''s run-end check is not the install''s'
        $ts | Should -Match ([regex]::Escape('$permSet = Get-SISetupPermissionsFromRuns -RunQuery $permQ'))
        (Get-SISetupUplinkState).SendPermissions = $false
        try {
            $held = New-SISetupReport -Context $script:Ctx -Catalog $script:Catalog -Scope 'all' -Now $script:Now -Permissions (ConvertTo-SISetupPermissions -Check $script:Check)
            $held.PSObject.Properties['Permissions'] | Should -BeNullOrEmpty
            $held.PSObject.Properties['MissingIds'] | Should -BeNullOrEmpty
        } finally { (Get-SISetupUplinkState).SendPermissions = $true }
        $m = New-SISetupReport -Context $script:Ctx -Catalog $script:Catalog -Scope 'minimum' -Now $script:Now
        $m.PSObject.Properties['Permissions'] | Should -BeNullOrEmpty
    }
    It 'GetStarted: the heartbeat''s setup steps by the catalog''s ids (ok = done, missing = open, n/a = skipped, unknown left out)' {
        $gs = ConvertTo-SISetupGetStarted -Catalog $script:Catalog -Steps @(
            [pscustomobject]@{ key = 'updater-keyvault'; state = 'ok' }, [pscustomobject]@{ key = 'db-job'; state = 'missing'; since = '2026-12-01T00:00:00Z' },
            [pscustomobject]@{ key = 'web-app-name'; state = 'n/a' }, [pscustomobject]@{ key = 'identity-names'; state = 'unknown' }, [pscustomobject]@{ key = 'not-a-step'; state = 'ok' })
        @($gs | ForEach-Object step) | Should -Be @('updater-keyvault', 'db-job', 'web-app-name')
        @($gs | ForEach-Object state) | Should -Be @('done', 'open', 'skipped')
        $gs[1].sinceUtc | Should -BeExactly '2026-12-01T00:00:00Z'; $gs[1].required | Should -BeTrue
    }
    It 'GetStarted is SENT by default (3.1.87: Invardia''s closed list holds SI''s steps); off = held' {
        (Get-SISetupUplinkState).SendGetStarted | Should -BeTrue -Because '3.1.87: Invardia imported the hand-over''s steps (#1624)'
        $gs = ConvertTo-SISetupGetStarted -Catalog $script:Catalog -Steps @([pscustomobject]@{ key = 'db-job'; state = 'ok' })
        $on = New-SISetupReport -Context $script:Ctx -Catalog $script:Catalog -Scope 'all' -Now $script:Now -GetStarted $gs
        @($on.GetStarted | ForEach-Object step) | Should -Be @('db-job')
        $st = Get-SISetupUplinkState
        try {
            $st.SendGetStarted = $false
            (New-SISetupReport -Context $script:Ctx -Catalog $script:Catalog -Scope 'all' -Now $script:Now -GetStarted $gs).PSObject.Properties['GetStarted'] | Should -BeNullOrEmpty
        } finally { $st.SendGetStarted = $true }
    }
    It 'the catalog''s steps are the heartbeat''s setup-step keys, in the shape Invardia imports (title / why / fix <= 600, required)' {
        $keys = @((Get-SISetupStepsContract).Steps.Keys)
        foreach ($s in @($script:Catalog.steps)) {
            $s.id | Should -Match '^[a-z0-9][a-z0-9.-]{0,59}$'
            $keys | Should -Contain $s.id
            foreach ($k in 'title', 'why', 'fix') { ([string]$s.$k).Trim().Length | Should -BeGreaterThan 0; ([string]$s.$k).Length | Should -BeLessOrEqual 600 }
            $s.required | Should -BeOfType [bool]
        }
        @($script:Catalog.steps).Count | Should -Be $keys.Count
    }
}

Describe '#1569 ENV-NAME-MASTER: cfg.InstallState ''InvardiaEnvironment'' has two writers -- a run''s end never writes over the heartbeat''s name' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaPortalLink.ps1')
        $script:EnvId = '3f2a9c1e-5b7d-4e8f-9a0b-1c2d3e4f5a6b'
        $script:EnvId2 = '9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d'
        $script:HbValue = New-SIInvardiaEnvironmentStateValue -Environment ([pscustomobject]@{ Name = 'Contoso production'; Id = $script:EnvId; Kind = 'Production'; Handle = 'contoso-prod'; TenantId = 't1'; DisplayName = '' }) -ReadUtc $script:Now
    }
    It 'the heartbeat''s row (its "id") is the id a run''s end already knows -- the same id is never written again' {
        Get-SIInvardiaEnvironmentIdFromValue $script:HbValue | Should -BeExactly $script:EnvId
        Get-SIInvardiaEnvironmentIdKnown -Facts ([pscustomobject]@{ InvardiaEnvironment = $script:HbValue }) | Should -BeExactly $script:EnvId
        # the run end's own shape is still read, and environmentId wins over id in a merged row
        Get-SIInvardiaEnvironmentIdFromValue ('{"environmentId":"' + $script:EnvId2 + '","seenUtc":"2026-12-05T10:00:00Z"}') | Should -BeExactly $script:EnvId2
        Get-SIInvardiaEnvironmentIdFromValue ('{"name":"n","id":"' + $script:EnvId + '","environmentId":"' + $script:EnvId2 + '"}') | Should -BeExactly $script:EnvId2
        # an UPLINK ANSWER's id is not the environment id (only its environmentId is)
        Get-SIInvardiaEnvironmentIdFromAnswer ([pscustomobject]@{ id = $script:EnvId }) | Should -BeExactly ''
    }
    It 'a run''s end MERGES environmentId into the row: only environmentId + seenUtc set, the name and the rest kept (the SQL)' {
        $script:Seen = $null
        $store = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) $script:Seen = [pscustomobject]@{ Sql = $sql; P = $p; Mode = $mode } } }
        Save-SIInvardiaEnvironmentMark -Store $store -EnvironmentId $script:EnvId2.ToUpperInvariant() -NowUtc $script:Now
        $script:Seen.Mode | Should -Be 'nonquery'
        $script:Seen.Sql | Should -Match ([regex]::Escape("JSON_MODIFY(JSON_MODIFY(Value, N'`$.environmentId', @Id), N'`$.seenUtc', @Seen)"))
        $script:Seen.Sql | Should -Match ([regex]::Escape("CASE WHEN ISJSON(Value) = 1 AND LTRIM(Value) LIKE N'{%'"))
        $script:Seen.Sql | Should -Not -Match 'SET Value = @Value,'
        $script:Seen.P.Id | Should -BeExactly $script:EnvId2
        $script:Seen.P.Seen | Should -BeExactly '2026-12-05T10:00:00Z'
        ($script:Seen.P.Value | ConvertFrom-Json).environmentId | Should -BeExactly $script:EnvId2 -Because 'no row yet: the mark''s own value'
    }
    It 'round 2: the in-process facts are MERGED too -- the heartbeat''s name and readUtc kept as written, environmentId + seenUtc set' {
        $keep = $global:SI_InstallRingFacts
        try {
            $global:SI_InstallRingFacts = [pscustomobject]@{ InvardiaEnvironment = $script:HbValue }
            Invoke-SIInvardiaEnvironmentNotice -EnvironmentId $script:EnvId2 -OnEnvironment { param($i) } -NowUtc $script:Now | Should -BeTrue
            $v = [string]$global:SI_InstallRingFacts.InvardiaEnvironment
            $v | Should -Match '"name":"Contoso production"'
            $v | Should -Match '"handle":"contoso-prod"'
            $v | Should -Match '"readUtc":"2026-12-05T10:00:00Z"' -Because 'no date re-written'
            $v | Should -Match ('"environmentId":"' + $script:EnvId2 + '"')
            $v | Should -Match '"seenUtc":"2026-12-05T10:00:00Z"'
            Get-SIInvardiaEnvironmentIdKnown | Should -BeExactly $script:EnvId2
            # no value yet / not JSON: the mark's own value, as before
            $global:SI_InstallRingFacts = [pscustomobject]@{ InvardiaEnvironment = '' }
            $null = Invoke-SIInvardiaEnvironmentNotice -EnvironmentId $script:EnvId -OnEnvironment { param($i) } -NowUtc $script:Now
            [string]$global:SI_InstallRingFacts.InvardiaEnvironment | Should -BeExactly (ConvertTo-SIInvardiaEnvironmentValue -EnvironmentId $script:EnvId -NowUtc $script:Now)
        } finally { $global:SI_InstallRingFacts = $keep }
    }
    It 'round 2: a row too long for 400 characters drops the kind BEFORE the id (the id is the run end''s "known id")' {
        # sizes chosen so the value fits only once the display name, the tenant id AND one more key are gone (661 -> 463 -> 429 -> 391)
        $big = [pscustomobject]@{ Name = ('n' * 180); Id = $script:EnvId; Kind = ('k' * 40); Handle = ('h' * 64); TenantId = ('t' * 36); DisplayName = ('d' * 200) }
        $v = New-SIInvardiaEnvironmentStateValue -Environment $big -ReadUtc $script:Now
        $v.Length | Should -BeLessOrEqual 400
        $o = $v | ConvertFrom-Json
        $o.id | Should -BeExactly $script:EnvId
        $o.handle | Should -BeExactly ('h' * 64)
        $o.kind | Should -BeNullOrEmpty -Because 'the kind goes before the id'
        Get-SIInvardiaEnvironmentIdFromValue $v | Should -BeExactly $script:EnvId
    }
}

Describe '#1569 the two writers on a real SQL Server (opt-in: SI_TEST_LOCALSQL)' -Tag 'LocalSql' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-InvardiaPortalLink.ps1')
        $script:Server = $env:SI_TEST_LOCALSQL
        $script:Db = 'sihbenv_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        function script:ExecSql([string]$database, [string]$sql, $p, [string]$mode = 'nonquery') {
            $cn = New-Object System.Data.SqlClient.SqlConnection ("Server={0};Database={1};$($env:SI_TEST_SQL_AUTH);TrustServerCertificate=true" -f $script:Server, $database)
            $cn.Open()
            try {
                $cmd = $cn.CreateCommand(); $cmd.CommandText = $sql
                if ($p) { foreach ($k in $p.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) } }
                switch ($mode) {
                    'scalar' { $cmd.ExecuteScalar() }
                    'reader' { $t = New-Object System.Data.DataTable; $t.Load($cmd.ExecuteReader()); , @($t.Rows | ForEach-Object { $h = @{}; foreach ($c in $t.Columns) { $h[$c.ColumnName] = $(if ($_[$c] -is [DBNull]) { $null } else { $_[$c] }) }; $h }) }
                    default { [void]$cmd.ExecuteNonQuery() }
                }
            } finally { $cn.Dispose() }
        }
        if ($script:Server) {
            ExecSql 'master' ("CREATE DATABASE [{0}]" -f $script:Db)
            ExecSql $script:Db 'CREATE SCHEMA cfg'
            # the table exactly as sql\si-pro-settings.sql creates it
            $ddl = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))
            $m = [regex]::Match($ddl, '(?s)CREATE TABLE cfg\.InstallState \(.*?\n\);')
            ExecSql $script:Db $m.Value
            $db = $script:Db; $fn = ${function:script:ExecSql}; $srv = $script:Server
            $script:Invoke = { param([string]$sql, $p, [string]$mode) $script:Server = $srv; & $fn $db $sql $p $mode }.GetNewClosure()
            $script:Value = { [string](@(& $script:Invoke "SELECT Value FROM cfg.InstallState WHERE Name = N'InvardiaEnvironment'" $null 'reader')[0].Value) }
        }
        $script:EnvId = '3f2a9c1e-5b7d-4e8f-9a0b-1c2d3e4f5a6b'
    }
    AfterAll {
        if ($script:Server) {
            [System.Data.SqlClient.SqlConnection]::ClearAllPools()
            ExecSql 'master' ("ALTER DATABASE [{0}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{0}]" -f $script:Db)
        }
    }
    It 'a run end AFTER a heartbeat write keeps the name; the heartbeat after it writes its own row again; a run end alone writes its mark' {
        if (-not $script:Server) { Set-ItResult -Skipped -Because 'SI_TEST_LOCALSQL is not set'; return }
        # 1. no row: the run end's mark is the row
        Save-SIInvardiaEnvironmentMark -Store ([pscustomobject]@{ Invoke = $script:Invoke }) -EnvironmentId $script:EnvId -NowUtc $script:Now
        $v0 = (& $script:Value) | ConvertFrom-Json
        $v0.environmentId | Should -BeExactly $script:EnvId
        # 2. the heartbeat keeps Invardia's environment read (its own upsert)
        $hb = New-SIInvardiaEnvironmentStateValue -Environment ([pscustomobject]@{ Name = 'Contoso production'; Id = $script:EnvId; Kind = 'Production'; Handle = 'contoso-prod'; TenantId = 't1'; DisplayName = '' }) -ReadUtc $script:Now
        $null = & $script:Invoke (Get-SIInvardiaEnvironmentSaveSql) ([ordered]@{ Value = $hb }) 'reader'
        # 3. a run's end with a NEW id (the id it has not seen): merged, the name stays
        $id2 = '9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d'
        Save-SIInvardiaEnvironmentMark -Store ([pscustomobject]@{ Invoke = $script:Invoke }) -EnvironmentId $id2 -NowUtc $script:Now.AddHours(1)
        $raw = & $script:Value
        $v = $raw | ConvertFrom-Json
        $v.name | Should -BeExactly 'Contoso production' -Because 'the run end never writes over the heartbeat''s name (3.1.83 review)'
        $v.handle | Should -BeExactly 'contoso-prod'
        $v.environmentId | Should -BeExactly $id2
        $raw | Should -Match '"seenUtc":"2026-12-05T11:00:00Z"'
        Get-SIInvardiaEnvironmentIdFromValue $raw | Should -BeExactly $id2
        # what the web header and the mails read back
        (ConvertFrom-SIInvardiaEnvironmentStateRow -Answer @([pscustomobject]@{ Value = $raw })).Name | Should -BeExactly 'Contoso production'
    }
}

Describe 'the uplink switches are job variables (none is a settings-catalog entry), and SignIn follows them' {
    It 'every SI_Uplink_Send<Field> reads its job variable SI_UPLINK_SEND<FIELD>' {
        foreach ($f in (Get-SIHeartbeatFieldsContract).Names) {
            if (@((Get-SIHeartbeatFieldsContract).AlwaysSentFields) -contains $f) { continue }
            [Environment]::SetEnvironmentVariable(('SI_UPLINK_SEND' + $f.ToUpperInvariant()), 'off')
            try { (Resolve-SIUplinkHeartbeatFieldSwitch -Field $f -Ring 1 -Value $null).On | Should -BeFalse -Because "$f follows its job variable" }
            finally { [Environment]::SetEnvironmentVariable(('SI_UPLINK_SEND' + $f.ToUpperInvariant()), $null) }
        }
    }
}
