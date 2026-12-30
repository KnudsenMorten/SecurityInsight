#Requires -Version 5.1
<#
    ONE ALLOW-LIST WHEREVER A VALUE IS PRINTED OR RECORDED (DATA-SI3-040, 2026-12-22).

    A value is shown only for a name on an allow-list -- a non-secret setting of the shipped catalog or the caller's own
    explicit list -- and only when the name does not look like a secret: ONE shared rule, engine\_shared\SI-Redact.ps1,
    used by the audit trail (engine\pro-settings\SI-Audit.ps1) and the first-run settings notice (engine\_shared\
    SI-FirstRun.ps1); the config snapshot (Initialize-LauncherConfig.ps1) and the deviation report's settings-file reader
    went with the settings file in 3.1.112 (DATA-SI3-B004 / B007). Name-based "is this a secret" patterns (a deny-list)
    missed the licence, storage keys and any free-form value.
    What this file pins:
      * THE GUARD: no shipped PowerShell (tests, diagnostics and the release kit excluded) holds a name-based secret pattern
        -- a string that joins three or more secret words with '|' -- except the one in SI-Redact.ps1, the text scrubbers
        (they match key=value INSIDE free text) and a CLOSED list of uses that do not decide what a printed value shows;
      * the shared rule itself; the first-run notice and the deviation report hide a value outside the allow-list.
    Offline: it parses files and calls pure functions.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Words = @('secret', 'password', 'passwd', 'pwd', 'token', 'apikey', 'api_key', 'credential', 'connectionstring', 'thumbprint',
                      'accountkey', 'storagekey', 'licen', 'sas', 'privatekey')
    # The CLOSED list: a name pattern that does NOT decide what a printed or recorded value shows. Path -> its one pattern's reason.
    # A Pro file is named through the ONE seam (engine\_shared\SI-ProParts.ps1), never by its path (SI-CommunityPayload).
    . ([System.IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-ProParts.ps1'))
    $script:Allowed = [ordered]@{
        'engine/_shared/SI-Redact.ps1'                   = 'THE one shared secret-name check (it can only hide)'
        'container/_shared/SI-ContainerConfig.ps1'       = 'refuses a secret as a plain env var of a job (transport, not display)'
        'setup/_shared/SI-GuidedInstall.ps1'             = 'refuses a secret key in config.json (an input check)'
        'setup/_shared/SI-SecurityBaseline.ps1'          = 'FINDS a secret in a job''s environment (a finding)'
        'engine/pro-settings/Build-SISettingsCatalog.ps1' = 'sets the catalog''s secret flag when it is built (the shared check still applies on top)'
        (Get-SIProPartRelative -Name 'cmdb.connector') = 'refuses an inline secret in a connector definition (an input check)'
        # DATA-SI3-B004: the settings move replays 3.1.110's OWN reader rules (frozen) to know what a job saw -- which job variables
        # never travelled as plain values, and which it keeps out of its snapshot. It can only HIDE a value (never show one).
        'container/updater/_shared/SI-UpdaterDataMove.ps1' = 'the settings move: 3.1.110''s frozen secret-name rule and the snapshot''s never-kept names (it can only hide)'
    }
    # a listed file holds ONE pattern, unless named here with its count and why
    $script:AllowedCount = @{ 'container/updater/_shared/SI-UpdaterDataMove.ps1' = 2 }
    function script:Find-SINameRedactPatterns {
        param([string]$Root)
        $hits = New-Object System.Collections.Generic.List[object]
        foreach ($f in Get-ChildItem -LiteralPath $Root -Recurse -File -Include '*.ps1', '*.psm1') {
            $rel = $f.FullName.Substring($Root.Length + 1).Replace('\', '/')
            if ($rel -match '^(tests|diagnostics|release)/') { continue }
            $text = [System.IO.File]::ReadAllText($f.FullName)
            if ($text -notmatch '(?i)password|secret') { continue }
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)) {
                $v = $s.Value.ToLowerInvariant()
                if ($v -notmatch '\|' -or $v.Length -gt 600) { continue }
                if (@($script:Words | Where-Object { $v.Contains($_) }).Count -lt 3) { continue }
                # a TEXT scrubber matches "key = value" / "key": "value" inside free text -- not a decision by a field's name
                if ($v.Contains('=') -or $v -match '"\\s\*:') { continue }
                $hits.Add([pscustomobject]@{ File = $rel; Line = $s.Extent.StartLineNumber })
            }
        }
        $hits.ToArray()
    }
    $script:Hits = @(Find-SINameRedactPatterns -Root $script:SIRoot)
}

Describe 'THE GUARD: no name-based redaction in shipped code (DATA-SI3-040)' -Tag 'none' {
    It 'every name-based secret pattern is the shared one or on the closed list -- one per listed file' {
        $bad = @($script:Hits | Where-Object { -not $script:Allowed.Contains($_.File) } | ForEach-Object { '{0}:{1}' -f $_.File, $_.Line })
        $bad | Should -BeNullOrEmpty -Because 'a value shown or recorded is decided by the allow-list in engine\_shared\SI-Redact.ps1, never by a name pattern of its own'
        foreach ($g in @($script:Hits | Group-Object File)) { $want = if ($script:AllowedCount.ContainsKey($g.Name)) { $script:AllowedCount[$g.Name] } else { 1 }; $g.Count | Should -Be $want -Because "$($g.Name) may hold its listed pattern(s) only" }
    }
    It 'the closed list holds nothing stale: each listed file still has its one pattern' {
        foreach ($k in $script:Allowed.Keys) { $want = if ($script:AllowedCount.ContainsKey($k)) { $script:AllowedCount[$k] } else { 1 }; @($script:Hits | Where-Object File -eq $k).Count | Should -Be $want -Because "$k is listed: $($script:Allowed[$k])" }
    }
    It 'the scan finds a name pattern when there is one (it is not blind)' {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('sinnr-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force (Join-Path $tmp 'engine') | Out-Null
        try {
            Set-Content -LiteralPath (Join-Path $tmp 'engine\x.ps1') -Value "# password`n`$re = '(?i)secret|pass' + 'word|token|apikey'`n`$re2 = '(?i)(secret|password|token|apikey)'`n`$t = '(?i)\b(password|secret|token)\s*=\s*\S+'"
            $h = @(Find-SINameRedactPatterns -Root $tmp)
            $h.Count | Should -Be 1
            $h[0].Line | Should -Be 3
        } finally { Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue }
    }
}

Describe 'the shared rule: shown only when allow-listed AND not secret-looking' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-Redact.ps1')
        $script:Cat = Get-SIRedactCatalog -SIRoot $script:SIRoot
    }
    It 'a non-secret catalog setting or a name on the caller''s list is clear; anything else is hidden' {
        Test-SIRedactClear -Name 'SI_StorageAccount' -Catalog $script:Cat | Should -BeTrue
        Test-SIRedactClear -Name 'SMTPPassword' -Catalog $script:Cat | Should -BeFalse
        Test-SIRedactClear -Name 'Custom_RelayUrl' -Catalog $script:Cat | Should -BeFalse
        Test-SIRedactClear -Name 'Custom_RelayUrl' -Catalog $script:Cat -AllowList @('Custom_RelayUrl') | Should -BeTrue
        Test-SIRedactClear -Name 'SI_StorageAccount' | Should -BeFalse -Because 'without a catalog nothing is clear'
    }
    It 'the name check only hides: a secret-looking name is never clear, even when listed or a non-secret catalog setting' {
        foreach ($n in 'SI_License', 'licence', 'SI_StorageKey', 'AccountKey', 'relayConnectionString', 'sasUrl', 'SI_SPN_CertThumbprint', 'clientCertificate', 'webhookUrl', 'SMTPPassword', 'OpenAI_apiKey', 'SI_SPN_Secret') {
            Test-SIRedactSecretName -Name $n | Should -BeTrue -Because "$n looks like a secret"
            Test-SIRedactClear -Name $n -Catalog $script:Cat -AllowList @($n) | Should -BeFalse
        }
        Test-SIRedactSecretName -Name 'SI_StorageAccount' | Should -BeFalse
    }
    It 'harmless catalog settings show: a licence request / state setting and a token LIMIT are not secrets' {
        foreach ($n in 'SI_LicenseRequest_Auto', 'SI_LicenseRequest_BaseUrl', 'SI_LicenseRequest_ContactEmail', 'SI_LicenseRequest_Edition',
                       'SI_Guard_LicenceStateGrace_Enabled', 'SI_Guard_LicenceStateInvalid_Mail', 'SI_AI_DailyTokenBudget', 'OpenAI_MaxTokensPerRequest') {
            Test-SIRedactSecretName -Name $n | Should -BeFalse -Because "$n is a harmless setting"
            Test-SIRedactClear -Name $n -Catalog $script:Cat | Should -BeTrue -Because "$n is a non-secret catalog setting"
        }
        # every non-secret catalog setting the check still hides is a certificate thumbprint -- on purpose
        $still = @($script:Cat.Keys | Where-Object { $script:Cat[$_] -and (Test-SIRedactSecretName -Name $_) } | Sort-Object)
        # (and SI_Uplink_SendLicenceWords -- a send switch the catalog gained in 3.1.112 whose name carries 'licen': hidden, the safe way)
        $still | Should -Be @('SI_SPN_CertThumbprint', 'SI_Uplink_SendLicenceWords', 'SpnCertificateThumbprint')
    }
    It 'the PowerShell check and the web app''s are the SAME word list (AuditRedaction.SecretNamePattern)' {
        $cs = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\src\SI.Management.Web\Audit\AuditCore.cs'))
        $m = [regex]::Match($cs, 'public const string SecretNamePattern = "([^"]+)";')
        $m.Success | Should -BeTrue -Because 'the web app keeps its word list in one constant'
        $ps = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-Redact.ps1'))
        $p = [regex]::Match($ps, "(?m)^\s+\`$Name -match '([^']+)'")
        $p.Success | Should -BeTrue
        $p.Groups[1].Value | Should -BeExactly $m.Groups[1].Value
        $cs | Should -Match '\[GeneratedRegex\(SecretNamePattern,' -Because 'the web app''s check uses that constant'
    }
    It 'a missing or unreadable catalog is empty (fail closed)' {
        (Get-SIRedactCatalog -Path (Join-Path ([IO.Path]::GetTempPath()) 'no-such-catalog.json')).Count | Should -Be 0
        $script:Cat.Count | Should -BeGreaterThan 400
    }
    It 'the length text: Log for the config snapshot, Trail for the audit trail' {
        Get-SIRedactedText -Value 'abcde' -Style Log | Should -Be '[REDACTED (len=5)]'
        Get-SIRedactedText -Value @('a', 'b') -Style Log | Should -Be '[REDACTED (2 items)]'
        Get-SIRedactedText -Value 'abcde' -Style Trail | Should -Be '(hidden, 5 chars)'
        Get-SIRedactedText -Value @{ a = 1; b = 2; c = 3 } -Style Trail | Should -Be '(hidden, 3 values)'
        Get-SIRedactedText -Value $null | Should -Be '(hidden, 0 chars)'
    }
}

Describe 'the first-run settings notice and the deviation report show a value only when allow-listed' {
    BeforeAll { . (Join-Path $script:SIRoot 'engine\_shared\SI-FirstRun.ps1') }
    It 'the notice hides a value outside the allow-list and shows a non-secret setting''s' {
        ConvertTo-SISettingDisplay -Name 'Custom_RelayUrl' -Value 'RELAYVAL-1' | Should -Be '(hidden)'
        ConvertTo-SISettingDisplay -Name 'SI_License' -Value 'LICVAL-1' | Should -Be '(hidden)'
        ConvertTo-SISettingDisplay -Name 'AutoBucketMax' -Value 4096 | Should -Be '4096'
        ConvertTo-SISettingDisplay -Name 'Custom_RelayUrl' -Value $null | Should -Be '(not set)'
    }
    It 'the deviation report reads no setting value from the install folder at all (DATA-SI3-B004: settings live in the database)' {
        . (Join-Path $script:SIRoot 'engine\_shared\SI-DeviationReport.ps1')
        $t = Join-Path ([IO.Path]::GetTempPath()) ('sidevr-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        try {
            New-Item -ItemType Directory -Force (Join-Path $t 'launcher\_lib'), (Join-Path $t 'config') | Out-Null
            Set-Content -LiteralPath (Join-Path $t 'launcher\_lib\SecurityInsight.shared-defaults.ps1') -Value "`$global:Custom_RelayUrl = 'https://default'`n`$global:WorkspaceName = 'log-si'"
            Set-Content -LiteralPath (Join-Path $t 'config\SecurityInsight.custom.ps1') -Value "`$global:Custom_RelayUrl = 'RELAYVAL-1'`n`$global:WorkspaceName = 'log-custom'"
            $r = Read-SICommunityDeviationInput -SIRoot $t -CatalogPath (Join-Path $script:SIRoot 'config\settings.catalog.locked.json')
            @($r.Settings) | Should -BeNullOrEmpty
            ($r | Out-String) | Should -Not -Match 'RELAYVAL|log-custom'
        } finally { Remove-Item -Recurse -Force -LiteralPath $t -ErrorAction SilentlyContinue }
    }
}
