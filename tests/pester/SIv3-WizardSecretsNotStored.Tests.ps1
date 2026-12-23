#Requires -Version 5.1
<#
    THE LOCAL SETUP WIZARD NEVER KEEPS A SENSITIVE ANSWER IN BROWSER STORAGE.

    setup\ConfigWizard\app.js mirrors the wizard's answers to localStorage so a closed tab comes back where it was.
    Passwords and API keys must never be part of that copy: they live in memory for the page session only, an
    earlier stored value is removed on load, and a feature that needs one is never applied without it.

    Static checks over app.js, the page and the README (the wizard has no JS test harness here):
      * every <input type="password" data-key> is treated as sensitive -- by its type, and its key is also in the
        central SENSITIVE_KEYS list;
      * a data-key that names a password / API key / token / client secret is a password input (a new one cannot
        be added as plain text);
      * the save path strips the sensitive keys before localStorage.setItem, and no other path writes the state;
      * the load path removes stored sensitive values (and rewrites storage) BEFORE the stored state is restored;
      * Apply refuses a feature whose sensitive answer is missing (the wizard asks for it again);
      * the page and the README say sensitive answers are not saved.
    ASCII only (PowerShell 5.1 reads a BOM-less file as Windows-1252).
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Wiz    = Join-Path $script:SIRoot 'setup\ConfigWizard'
    $script:Js     = Get-Content -Raw -LiteralPath (Join-Path $script:Wiz 'app.js')
    $script:Html   = Get-Content -Raw -LiteralPath (Join-Path $script:Wiz 'Setup-SecurityInsight.html')
    $script:Readme = Get-Content -Raw -LiteralPath (Join-Path $script:Wiz 'README.md')

    # A top-level function's text: from "function <name>(" to the first "}" at the start of a line.
    function script:Get-JsFunction([string]$Name) {
        $m = [regex]::Match($script:Js, '(?ms)^function ' + [regex]::Escape($Name) + '\s*\(.*?^\}')
        if ($m.Success) { $m.Value } else { $null }
    }

    $script:PasswordInputs = @([regex]::Matches($script:Html, '<input\b[^>]*>') | ForEach-Object { $_.Value } |
        Where-Object { $_ -match 'type="password"' })
    $script:PasswordKeys = @($script:PasswordInputs | ForEach-Object {
        if ($_ -match 'data-key="([^"]+)"') { $Matches[1] } })
    $script:AllKeys = @([regex]::Matches($script:Html, 'data-key="([^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)

    $listMatch = [regex]::Match($script:Js, "const SENSITIVE_KEYS\s*=\s*\[([^\]]*)\]")
    $script:ListedKeys = @([regex]::Matches($listMatch.Groups[1].Value, "'([^']+)'") | ForEach-Object { $_.Groups[1].Value })

    $script:SaveFn     = Get-JsFunction 'saveState'
    $script:LoadFn     = Get-JsFunction 'loadState'
    $script:StripFn    = Get-JsFunction 'stateForStorage'
    $script:KeysFn     = Get-JsFunction 'sensitiveKeys'
    $script:ValidateFn = Get-JsFunction 'validateApplyPayload'
}

Describe 'The wizard: sensitive answers are never written to browser storage' {

    It 'the page has the known password fields' {
        $script:PasswordKeys.Count | Should -BeGreaterOrEqual 3
        foreach ($k in 'smtpPassword', 'openAiApiKey', 'shodanApiKey') { $script:PasswordKeys | Should -Contain $k }
    }

    It 'every password input is sensitive by its type, and its key is in the central list' {
        $script:KeysFn | Should -Not -BeNullOrEmpty
        $script:KeysFn | Should -Match ([regex]::Escape("querySelectorAll('input[type=""password""][data-key]')"))
        $script:KeysFn | Should -Match 'SENSITIVE_KEYS'
        foreach ($k in $script:PasswordKeys) { $script:ListedKeys | Should -Contain $k -Because "$k is a password input" }
    }

    It 'a field that names a password, API key, token or client secret is a password input' {
        $named = @($script:AllKeys | Where-Object { $_ -match '(?i)(password|passwd|apikey|token|clientsecret|secretvalue)$' })
        $named.Count | Should -BeGreaterOrEqual 3
        foreach ($k in $named) { $script:PasswordKeys | Should -Contain $k -Because "$k names a sensitive value" }
        # The Key Vault secret NAME is a name, not a secret: it stays a normal, saved field.
        $script:PasswordKeys | Should -Not -Contain 'secretName'
    }

    It 'the save strips every sensitive key before it writes' {
        $script:StripFn | Should -Match 'sensitiveKeys\(\)\.forEach\(\s*k\s*=>\s*\{\s*delete copy\.data\[k\];'
        $script:SaveFn  | Should -Match 'localStorage\.setItem\(STORAGE_KEY,\s*JSON\.stringify\(stateForStorage\(state\)\)\)'
        $script:SaveFn  | Should -Not -Match 'JSON\.stringify\(state\)'
    }

    It 'no other path writes the wizard state to storage' {
        $writes = @([regex]::Matches($script:Js, 'localStorage\.setItem\([^;]*') | ForEach-Object { $_.Value })
        $writes.Count | Should -Be 2
        foreach ($w in $writes) {
            $w | Should -Match '^localStorage\.setItem\(STORAGE_KEY,\s*JSON\.stringify\((stateForStorage\(state\)|parsed)\)'
        }
        $script:Js | Should -Not -Match 'sessionStorage\.setItem'
        $script:Js | Should -Not -Match 'indexedDB'
        $script:Js | Should -Not -Match 'document\.cookie\s*='
    }

    It 'the load removes any stored sensitive value and rewrites storage before restoring the answers' {
        $script:LoadFn | Should -Not -BeNullOrEmpty
        $clean   = $script:LoadFn.IndexOf('delete parsed.data[k]')
        $rewrite = $script:LoadFn.IndexOf('localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed))')
        $restore = $script:LoadFn.IndexOf('Object.assign(state, parsed)')
        $clean   | Should -BeGreaterThan 0
        $rewrite | Should -BeGreaterThan $clean
        $restore | Should -BeGreaterThan $rewrite
        $script:LoadFn | Should -Match 'const keys = sensitiveKeys\(\);'
    }

    It 'Apply refuses a feature whose sensitive answer is missing (the wizard asks for it again)' {
        $script:ValidateFn | Should -Match "d\.smtpMode === 'auth' && !d\.smtpPassword\) problems\.push"
        $script:ValidateFn | Should -Match "d\.openAiMode === 'enabled' && d\.openAiResMode !== 'createNew' && !d\.openAiApiKey\) problems\.push"
        $script:ValidateFn | Should -Match "d\.shodanMode === 'enabled' && !d\.shodanApiKey\) problems\.push"
        $script:Js | Should -Match 'var problems = validateApplyPayload\(st\);'
    }

    It 'the page says each sensitive answer is not saved' {
        foreach ($k in $script:PasswordKeys) {
            $script:Html | Should -Match ('data-key="' + [regex]::Escape($k) + '"[^>]*/>\s*<span class="hint">Not saved by the wizard')
        }
    }

    It 'the README says sensitive answers are not saved and must be entered again' {
        $script:Readme | Should -Not -Match 'Every answer is saved'
        $script:Readme | Should -Match 'Sensitive answers -- passwords and API keys -- are NOT saved'
    }
}

# ------------------------------------------------------------------------------------------------------------------------
# DATA-SI3-B008: the SMTP password, the Azure OpenAI key and the Shodan key are stored ONLY in Key Vault. The config writer
# (setup\ConfigWizard\backend\Write-SICustomConfig.ps1) wrote them into config\SecurityInsight.custom.ps1 as text. It is RUN
# for real into TestDrive with a fake Key Vault (Invoke-SIAzRestRequest); the generated file is read by AST.
# ------------------------------------------------------------------------------------------------------------------------
Describe 'DATA-SI3-B008: the wizard keeps passwords and API keys only in Key Vault, never in the configuration file' {
    BeforeAll {
        $script:Writer = Join-Path $script:Wiz 'backend\Write-SICustomConfig.ps1'
        $KvFake = @{ Puts = [System.Collections.Generic.List[object]]::new(); Gets = 0; Store = @{}; FailPut = $false; Calls = 0 }
        function Invoke-SIAzRestRequest { param($Method, $Uri, $Audience, $Body, $What)
            $KvFake.Calls++
            $name = ([uri]$Uri).AbsolutePath -replace '^/secrets/', ''
            if ($Method -eq 'PUT') {
                if ($KvFake.FailPut) { throw 'Forbidden (403): the caller is not allowed to set secrets' }
                $KvFake.Puts.Add([pscustomobject]@{ Uri = $Uri; Audience = $Audience; Body = $Body })
                $KvFake.Store[$name] = ($Body | ConvertFrom-Json).value
                return [pscustomobject]@{ StatusCode = 200; Content = '{}' }
            }
            $KvFake.Gets++
            [pscustomobject]@{ StatusCode = 200; Content = (@{ value = $KvFake.Store[$name] } | ConvertTo-Json -Compress) }
        }
        $script:KvFake = $KvFake
        function script:Reset-KvFake { $script:KvFake.Puts.Clear(); $script:KvFake.Store.Clear(); $script:KvFake.Gets = 0; $script:KvFake.FailPut = $false; $script:KvFake.Calls = 0 }
        function script:New-TestSpn { [pscustomobject]@{ AppId = ''; TenantId = 't'; ObjectId = ''; CredKind = 'ManagedIdentity'; ManagedIdentityId = 'mi-1' } }
        function script:New-TestInfra { [pscustomobject]@{ Location = 'l'; SubscriptionId = 's'; WorkspaceName = 'w'; ResourceGroupName = 'r'; WorkspaceResourceId = '/x'; DceName = 'd'; DceIngestionUri = 'u'; DcrResourceGroupName = 'r'; StorageAccountName = 'st'; StorageResourceGroupName = 'r' } }
        $script:SmtpPw = "smtp-pw-" + [char]0x2019 + "q'1"
        $script:OaiKey = 'oai-key-value-123'
        $script:ShoKey = 'shodan-key-value-456'
        function script:New-Secrets {
            @{ Smtp = @{ Server = 'smtp.example.com'; Port = 587; User = 'u'; Password = $script:SmtpPw; From = 'a@b.c'; MailTo = @('x@example.com') }
               OpenAi = @{ Endpoint = 'https://o'; Deployment = 'd'; ApiKey = $script:OaiKey }
               Shodan = @{ ApiKey = $script:ShoKey; ExtraTargets = @('1.2.3.4') } }
        }
        # The secret name a top-level `$global:<Name> = & { ... Get-SIKvSecret ... }` reads, from the file's AST (or $null).
        function script:Get-KvReadSecretName($FileAst, [string]$Name) {
            $a = @($FileAst.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq ('$global:' + $Name) }) | Select-Object -Last 1
            if (-not $a) { return $null }
            $cmd = $a.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-SIKvSecret' }, $true) | Select-Object -First 1
            if (-not $cmd) { return $null }
            $els = @($cmd.CommandElements)
            for ($i = 0; $i -lt $els.Count - 1; $i++) { if ($els[$i].Extent.Text -eq '-SecretName') { return $els[$i + 1].Value } }
            $null
        }
    }

    It 'the file holds none of the three values; each setting is a Key Vault read of its secret' {
        Reset-KvFake
        $out = Join-Path $TestDrive 'b008-1.custom.ps1'
        $s = New-Secrets
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -OpenAi $s.OpenAi -Shodan $s.Shodan -KeyVaultName 'kv-si' *> $null
        $text = [IO.File]::ReadAllText($out)
        foreach ($v in $script:SmtpPw, $script:OaiKey, $script:ShoKey) { $text.Contains($v) | Should -BeFalse -Because 'a secret value is never written into the configuration file' }
        $errs = $null; $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errs)
        @($errs).Count | Should -Be 0
        Get-KvReadSecretName $ast 'SMTPPassword'     | Should -Be 'SI-Smtp-Password'
        Get-KvReadSecretName $ast 'OpenAI_apiKey'    | Should -Be 'SI-OpenAI-Key'
        Get-KvReadSecretName $ast 'SI_Shodan_ApiKey' | Should -Be 'SI-Shodan-ApiKey'
        $text | Should -Match ([regex]::Escape("`$global:SI_KeyVaultName     = 'kv-si'"))
        $text | Should -Match ([regex]::Escape("`$global:SI_PublicIP_ExtraTargets = @('1.2.3.4')"))
    }

    It 'each value is stored in the vault first (PUT, Key Vault audience) and read back' {
        Reset-KvFake
        $s = New-Secrets
        & $script:Writer -OutputPath (Join-Path $TestDrive 'b008-2.custom.ps1') -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -OpenAi $s.OpenAi -Shodan $s.Shodan -KeyVaultName 'kv-si' *> $null
        $script:KvFake.Puts.Count | Should -Be 3
        foreach ($p in $script:KvFake.Puts) { $p.Uri | Should -Match '^https://kv-si\.vault\.azure\.net/secrets/(SI-Smtp-Password|SI-OpenAI-Key|SI-Shodan-ApiKey)\?api-version='; $p.Audience | Should -Be 'KeyVault' }
        $script:KvFake.Store['SI-Smtp-Password'] | Should -BeExactly $script:SmtpPw
        $script:KvFake.Store['SI-OpenAI-Key']    | Should -BeExactly $script:OaiKey
        $script:KvFake.Store['SI-Shodan-ApiKey'] | Should -BeExactly $script:ShoKey
        $script:KvFake.Gets | Should -Be 3 -Because 'every stored secret is read back'
    }

    It 'the vault the sign-in names wins, then the one setup created, then -KeyVaultName' {
        Reset-KvFake
        $spn = [pscustomobject]@{ AppId = 'a'; TenantId = 't'; ObjectId = 'o'; CredKind = 'Cert'; CertThumbprint = 'AB'; KvName = 'kv-spn'; KvCertName = 'c' }
        $infra = New-TestInfra; $infra | Add-Member -NotePropertyName KeyVaultName -NotePropertyValue 'kv-infra'
        & $script:Writer -OutputPath (Join-Path $TestDrive 'b008-3.custom.ps1') -Spn $spn -Infra $infra -Shodan @{ ApiKey = 'k' } -KeyVaultName 'kv-param' *> $null
        $script:KvFake.Puts[0].Uri | Should -Match '^https://kv-spn\.'
        Reset-KvFake
        & $script:Writer -OutputPath (Join-Path $TestDrive 'b008-3b.custom.ps1') -Spn (New-TestSpn) -Infra $infra -Shodan @{ ApiKey = 'k' } -KeyVaultName 'kv-param' *> $null
        $script:KvFake.Puts[0].Uri | Should -Match '^https://kv-infra\.'
    }

    It 'no Key Vault known: stops before anything is written (no file, no Key Vault call)' {
        Reset-KvFake
        $out = Join-Path $TestDrive 'b008-4.custom.ps1'
        $s = New-Secrets
        { & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp *> $null } | Should -Throw '*kept only in Key Vault*'
        Test-Path -LiteralPath $out | Should -BeFalse
        $script:KvFake.Calls | Should -Be 0
    }

    It 'a refused Key Vault write stops before the file is written, and the message never carries the value' {
        Reset-KvFake; $script:KvFake.FailPut = $true
        $out = Join-Path $TestDrive 'b008-5.custom.ps1'
        $s = New-Secrets
        $err = $null
        try { & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -KeyVaultName 'kv-si' *> $null } catch { $err = $_.Exception.Message }
        $err | Should -Match 'Key Vault Secrets Officer'
        $err.Contains($script:SmtpPw) | Should -BeFalse
        Test-Path -LiteralPath $out | Should -BeFalse
    }

    It 'the generated file, loaded, puts the Key Vault values into the settings the engines read' {
        Reset-KvFake
        $cfgDir = Join-Path $TestDrive 'rt\config'; $authDir = Join-Path $TestDrive 'rt\auth'
        $null = New-Item -ItemType Directory -Force -Path $cfgDir, $authDir
        # a stand-in Get-SIKvSecret: what the vault would answer
        Set-Content -LiteralPath (Join-Path $authDir 'Get-SIKvSecret.ps1') -Encoding ascii -Value "function Get-SIKvSecret { [CmdletBinding()] param([string]`$VaultName, [string]`$SecretName) 'kv:' + `$VaultName + ':' + `$SecretName }"
        $out = Join-Path $cfgDir 'SecurityInsight.custom.ps1'
        $s = New-Secrets
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -OpenAi $s.OpenAi -Shodan $s.Shodan -KeyVaultName 'kv-si' *> $null
        $r = pwsh -NoProfile -Command ". '$out' *> `$null; '{0}|{1}|{2}' -f `$global:SMTPPassword, `$global:OpenAI_apiKey, `$global:SI_Shodan_ApiKey"
        @($r)[-1] | Should -Be 'kv:kv-si:SI-Smtp-Password|kv:kv-si:SI-OpenAI-Key|kv:kv-si:SI-Shodan-ApiKey'
    }

    It 'an upgrade (-Merge) adds the Key Vault reads to an existing file' {
        Reset-KvFake
        $out = Join-Path $TestDrive 'b008-7.custom.ps1'
        Set-Content -LiteralPath $out -Encoding ascii -Value "`$global:SI_Location = 'keep-me'"
        $s = New-Secrets
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -OpenAi $s.OpenAi -KeyVaultName 'kv-si' -Merge *> $null
        $text = [IO.File]::ReadAllText($out)
        $text | Should -Match ([regex]::Escape("`$global:SI_Location = 'keep-me'"))
        $text.Contains($script:SmtpPw) | Should -BeFalse
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
        Get-KvReadSecretName $ast 'SMTPPassword'  | Should -Be 'SI-Smtp-Password'
        Get-KvReadSecretName $ast 'OpenAI_apiKey' | Should -Be 'SI-OpenAI-Key'
    }

    It 'an existing file that still holds a value as text: a warning names the setting and says to rotate -- never the value' {
        Reset-KvFake
        $out = Join-Path $TestDrive 'b008-8.custom.ps1'
        $old = 'old-literal-pw-789'
        Set-Content -LiteralPath $out -Encoding ascii -Value "`$global:SMTPPassword = '$old'"
        $all = & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Merge 3>&1 6>$null
        $warn = @($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
        @($warn | Where-Object { $_ -match 'SMTPPassword' -and $_ -match 'ROTATE' }).Count | Should -Be 1
        (@($warn) -join "`n").Contains($old) | Should -BeFalse
    }

    It 'review: an upgrade REPLACES the file''s clear-text line with the Key Vault read, and no backup keeps a value' {
        Reset-KvFake
        $dir = Join-Path $TestDrive 'b008-r1'; $null = New-Item -ItemType Directory -Force -Path $dir
        $out = Join-Path $dir 'SecurityInsight.custom.ps1'
        $oldPw = 'old-literal-pw-111'; $oldSho = 'old-shodan-222'
        Set-Content -LiteralPath $out -Encoding ascii -Value @("`$global:SI_Location = 'keep-me'", "`$global:SMTPPassword = '$oldPw'", "`$global:SHODAN_ApiKey = '$oldSho'")
        $s = New-Secrets
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -Shodan $s.Shodan -KeyVaultName 'kv-si' -Merge *> $null
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File)) {
            $t = [IO.File]::ReadAllText($f.FullName)
            foreach ($v in $oldPw, $oldSho, $script:SmtpPw, $script:ShoKey) { $t.Contains($v) | Should -BeFalse -Because ('{0} must hold no secret value' -f $f.Name) }
        }
        @(Get-ChildItem -LiteralPath $dir -File -Filter '*.bak.*').Count | Should -BeGreaterThan 0
        $text = [IO.File]::ReadAllText($out)
        $text | Should -Match ([regex]::Escape("`$global:SI_Location = 'keep-me'"))
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
        Get-KvReadSecretName $ast 'SMTPPassword'     | Should -Be 'SI-Smtp-Password'
        Get-KvReadSecretName $ast 'SI_Shodan_ApiKey' | Should -Be 'SI-Shodan-ApiKey'
        @($ast.EndBlock.Statements | Where-Object { $_.Left.Extent.Text -eq '$global:SMTPPassword' }).Count | Should -Be 1 -Because 'the old line is replaced, not left beside the new one'
    }

    It 'review 2: a secret NOT given in this run is in no backup either -- top level or inside a block' {
        Reset-KvFake
        $dir = Join-Path $TestDrive 'b008-r5'; $null = New-Item -ItemType Directory -Force -Path $dir
        $out = Join-Path $dir 'SecurityInsight.custom.ps1'
        Set-Content -LiteralPath $out -Encoding ascii -Value @("`$global:SI_Location = 'keep-me'", "`$global:OpenAI_apiKey = 'old-oai-444'", "if (-not `$global:SI_SPN_Secret) { `$global:SI_SPN_Secret = 'old-spn-555' }")
        $s = New-Secrets
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -KeyVaultName 'kv-si' -Merge *> $null
        $baks = @(Get-ChildItem -LiteralPath $dir -File -Filter '*.bak.*')
        $baks.Count | Should -BeGreaterThan 0
        foreach ($f in $baks) {
            $t = [IO.File]::ReadAllText($f.FullName)
            foreach ($v in 'old-oai-444', 'old-spn-555', $script:SmtpPw) { $t.Contains($v) | Should -BeFalse -Because ('{0} must hold no secret value' -f $f.Name) }
        }
    }

    It 'review: an unreadable secret leaves the setting unset with ONE warning naming it -- the config still loads' {
        Reset-KvFake
        $cfgDir = Join-Path $TestDrive 'rt2\config'; $authDir = Join-Path $TestDrive 'rt2\auth'
        $null = New-Item -ItemType Directory -Force -Path $cfgDir, $authDir
        Set-Content -LiteralPath (Join-Path $authDir 'Get-SIKvSecret.ps1') -Encoding ascii -Value "function Get-SIKvSecret { [CmdletBinding()] param([string]`$VaultName, [string]`$SecretName) throw 'Forbidden' }"
        $out = Join-Path $cfgDir 'SecurityInsight.custom.ps1'
        $s = New-Secrets
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -KeyVaultName 'kv-si' *> $null
        $r = @(pwsh -NoProfile -Command "`$w = @(); . '$out' 3>&1 | ForEach-Object { if (`$_ -is [System.Management.Automation.WarningRecord]) { `$w += `$_.Message } }; 'LOADED|{0}|{1}' -f [string]::IsNullOrEmpty(`$global:SMTPPassword), @(`$w | Where-Object { `$_ -match 'SMTPPassword' }).Count")
        @($r | Where-Object { $_ -like 'LOADED|*' })[-1] | Should -Be 'LOADED|True|1'
    }

    It 'review: "refusing to overwrite" comes BEFORE the Key Vault write' {
        Reset-KvFake
        $out = Join-Path $TestDrive 'b008-r3.custom.ps1'
        Set-Content -LiteralPath $out -Encoding ascii -Value "`$global:SI_Location = 'x'"
        $s = New-Secrets
        { & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp $s.Smtp -KeyVaultName 'kv-si' *> $null } | Should -Throw '*Refusing to overwrite*'
        $script:KvFake.Calls | Should -Be 0
    }

    It 'review: -Force rewrites with a backup that holds no secret value' {
        Reset-KvFake
        $dir = Join-Path $TestDrive 'b008-r4'; $null = New-Item -ItemType Directory -Force -Path $dir
        $out = Join-Path $dir 'SecurityInsight.custom.ps1'
        Set-Content -LiteralPath $out -Encoding ascii -Value "`$global:OpenAI_apiKey = 'old-oai-333'"
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Force *> $null
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File)) { [IO.File]::ReadAllText($f.FullName).Contains('old-oai-333') | Should -BeFalse -Because $f.Name }
    }

    It 'review: unattended checks "password but no Key Vault" BEFORE phase 1, and says afterwards that its input file holds the password' {
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'Setup-SecurityInsight-Unattended.ps1'))
        $check = $u.IndexOf('Smtp.Password is set, but no Key Vault is named')
        $check | Should -BeGreaterThan 0
        $check | Should -BeLessThan $u.IndexOf('# Phase 1 -- SPN')
        $u | Should -Match 'still holds Smtp\.Password as text'
    }

    It 'no secret given (the v3 install''s call): no Key Vault call and no Key Vault read in the file' {
        Reset-KvFake
        $out = Join-Path $TestDrive 'b008-9.custom.ps1'
        & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Smtp @{ Server = 's'; Port = 25; From = 'a@b.c' } -OpenAi @{ Endpoint = 'https://o'; Deployment = 'd' } *> $null
        $script:KvFake.Calls | Should -Be 0
        $text = [IO.File]::ReadAllText($out)
        $text | Should -Not -Match 'Get-SIKvSecret -VaultName'
        $text | Should -Not -Match '\$global:SMTPPassword'
    }

    It 'the callers pass the install''s Key Vault to the writer' {
        (Get-Content -Raw -LiteralPath (Join-Path $script:Wiz 'Start-SetupWizard.ps1')) | Should -Match '\$cfgArgs\.KeyVaultName = \$cfgKv'
        (Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'Setup-SecurityInsight-Unattended.ps1')) | Should -Match '\$cfgArgs\.KeyVaultName = \$cfgKv'
    }

    It 'the page''s snippets never put a typed password or key into an assignment' {
        foreach ($fn in 'buildOutputSnippet', 'buildApptagSnippet', 'buildShodanSnippet') {
            $body = Get-JsFunction $fn
            $body | Should -Not -BeNullOrEmpty
            $body | Should -Not -CMatch "'(smtpPassword|openAiApiKey|shodanApiKey)'" -Because 'the state keys of a typed secret (case-sensitive: the setting SMTPPassword is a name, not the answer)'
        }
        (Get-JsFunction 'buildOutputSnippet') | Should -Match "kvSecretLine\('SMTPPassword', 'SI-Smtp-Password'\)"
        (Get-JsFunction 'buildApptagSnippet') | Should -Match "kvSecretLine\('OpenAI_apiKey', 'SI-OpenAI-Key'\)"
        (Get-JsFunction 'buildShodanSnippet') | Should -Match "kvSecretLine\('SI_Shodan_ApiKey', 'SI-Shodan-ApiKey'\)"
        $script:ValidateFn | Should -Match 'Key Vault name is required -- the mail password'
    }

    It 'Validate-SIOpenAI never prints the key' {
        $v = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'setup\Validate-SIOpenAI.ps1')
        $v | Should -Not -Match 'Write-Host[^\r\n]*-f \$AI_apiKey'
        $v | Should -Not -Match '\$__key1\s*=\s*if \(\$keys -and \$keys\.key1\) \{ \$keys\.key1 \}'
        $v | Should -Not -Match '\$__key2\s*=\s*if \(\$keys -and \$keys\.key2\) \{ \$keys\.key2 \}'
        $v | Should -Match "SecretName 'SI-OpenAI-Key'"
    }
}

# ------------------------------------------------------------------------------------------------------------------------
# DATA-SI3-B008 (release review 3.1.111): a secret setting assigned in ANY form -- a cast, ConvertTo-SecureString, a
# here-string, a concatenation -- is in no backup any SecurityInsight code makes of the configuration file (the wizard's
# upgrade, the container location save, the Settings page) and gives the rotate warning when setup is run again. A Key
# Vault read or a variable carries no value: kept as it is, no warning.
# ------------------------------------------------------------------------------------------------------------------------
Describe 'DATA-SI3-B008: every form of a value written into the file -- no backup keeps it, setup warns' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-ConfigMerge.ps1')
        . (Join-Path $script:SIRoot 'setup\_shared\SI-ContainerUpdate.ps1')
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-Settings.ps1')
        $script:Writer = Join-Path $script:Wiz 'backend\Write-SICustomConfig.ps1'
        function script:New-TestSpn { [pscustomobject]@{ AppId = ''; TenantId = 't'; ObjectId = ''; CredKind = 'ManagedIdentity'; ManagedIdentityId = 'mi-1' } }
        function script:New-TestInfra { [pscustomobject]@{ Location = 'l'; SubscriptionId = 's'; WorkspaceName = 'w'; ResourceGroupName = 'r'; WorkspaceResourceId = '/x'; DceName = 'd'; DceIngestionUri = 'u'; DcrResourceGroupName = 'r'; StorageAccountName = 'st'; StorageResourceGroupName = 'r' } }
        # each form: the line, and the text of the value that must never be kept
        $script:Forms = @(
            @{ Name = 'cast';          Line = "`$global:SMTPPassword = [string]'v-cast-111'";                                      Value = 'v-cast-111' }
            @{ Name = 'securestring';  Line = "`$global:SMTPPassword = ConvertTo-SecureString 'v-sec-222' -AsPlainText -Force";    Value = 'v-sec-222' }
            @{ Name = 'here-string';   Line = "`$global:SMTPPassword = @'`r`nv-here-333`r`n'@";                                     Value = 'v-here-333' }
            @{ Name = 'concatenation'; Line = "`$global:SMTPPassword = 'v-con' + '-444'";                                         Value = 'v-con' }
            @{ Name = 'typed left';    Line = "[string]`$global:OpenAI_apiKey = `"v-typed-555`"";                                  Value = 'v-typed-555' }
        )
    }

    It 'the shared test: every form can carry a value; a Key Vault read, a variable or an empty text cannot' {
        foreach ($f in $script:Forms) {
            $a = [System.Management.Automation.Language.Parser]::ParseInput($f.Line, [ref]$null, [ref]$null).EndBlock.Statements[0]
            Test-SIConfigSecretValue -Right $a.Right | Should -BeTrue -Because $f.Name
        }
        foreach ($line in @("`$global:SMTPPassword = `$env:SMTP_PW", "`$global:SMTPPassword = `"`$env:SMTP_PW`"", "`$global:SMTPPassword = `$null", "`$global:SMTPPassword = ''",
                            "`$global:SMTPPassword = & { try { . ([IO.Path]::Combine(`$PSScriptRoot, '..', 'auth', 'Get-SIKvSecret.ps1')); Get-SIKvSecret -VaultName 'kv' -SecretName 'SI-Smtp-Password' } catch { `$null } }",
                            "`$global:OpenAI_apiKey = Get-PlatformSecret -Context `$global:Context -Name 'SI-OpenAI-Key' -AsPlainText")) {
            $a = [System.Management.Automation.Language.Parser]::ParseInput($line, [ref]$null, [ref]$null).EndBlock.Statements[0]
            Test-SIConfigSecretValue -Right $a.Right | Should -BeFalse -Because $line
        }
    }

    It 'Protect-SIConfigSecretText removes the WHOLE assignment of every form; a Key Vault read stays as it is' {
        $kv = "`$global:SI_Shodan_ApiKey = Get-PlatformSecret -Context `$global:Context -Name 'SI-Shodan-ApiKey' -AsPlainText"
        foreach ($f in $script:Forms) {
            $out = Protect-SIConfigSecretText -Text ("`$global:SI_Location = 'keep-me'`r`n" + $f.Line + "`r`n" + $kv + "`r`n")
            $out.Contains($f.Value) | Should -BeFalse -Because $f.Name
            $out | Should -Match 'value removed by SecurityInsight setup'
            $out.Contains("`$global:SI_Location = 'keep-me'") | Should -BeTrue
            $out.Contains($kv) | Should -BeTrue -Because 'a Key Vault read holds no value'
        }
        # an assignment nested in a secret's right-hand side goes with it (one replacement, the text still parses)
        $nested = Protect-SIConfigSecretText -Text "`$global:SMTPPassword = & { `$global:SI_SPN_Secret = 'v-nest-666'; 'v-outer-777' }`r`n"
        $nested.Contains('v-nest-666') | Should -BeFalse; $nested.Contains('v-outer-777') | Should -BeFalse
        $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($nested, [ref]$null, [ref]$e); @($e).Count | Should -Be 0
    }

    It 'setup run again (-Merge): every form gives ONE rotate warning naming the setting, and no file left holds the value' {
        foreach ($f in $script:Forms) {
            $dir = Join-Path $TestDrive ('forms-' + ($f.Name -replace '\W', '')); $null = New-Item -ItemType Directory -Force -Path $dir
            $out = Join-Path $dir 'SecurityInsight.custom.ps1'
            [IO.File]::WriteAllText($out, ("`$global:SI_Location = 'keep-me'`r`n" + $f.Line + "`r`n"), [Text.UTF8Encoding]::new($true))
            $all = & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Merge 3>&1 6>$null
            $warn = @($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
            $setting = if ($f.Line -match 'OpenAI_apiKey') { 'OpenAI_apiKey' } else { 'SMTPPassword' }
            @($warn | Where-Object { $_ -match $setting -and $_ -match 'ROTATE' }).Count | Should -Be 1 -Because $f.Name
            (@($warn) -join "`n").Contains($f.Value) | Should -BeFalse -Because $f.Name
            $baks = @(Get-ChildItem -LiteralPath $dir -File -Filter '*.bak.*')
            $baks.Count | Should -BeGreaterThan 0 -Because "$($f.Name): the merge adds settings, so it keeps a backup"
            foreach ($b in $baks) { [IO.File]::ReadAllText($b.FullName).Contains($f.Value) | Should -BeFalse -Because "$($f.Name): $($b.Name)" }
        }
    }

    It 'setup with -Force: every form gives the rotate warning and the backup holds no value' {
        foreach ($f in $script:Forms) {
            $dir = Join-Path $TestDrive ('force-' + ($f.Name -replace '\W', '')); $null = New-Item -ItemType Directory -Force -Path $dir
            $out = Join-Path $dir 'SecurityInsight.custom.ps1'
            [IO.File]::WriteAllText($out, ($f.Line + "`r`n"), [Text.UTF8Encoding]::new($true))
            $all = & $script:Writer -OutputPath $out -Spn (New-TestSpn) -Infra (New-TestInfra) -Force 3>&1 6>$null
            $warn = @($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
            @($warn | Where-Object { $_ -match 'ROTATE' }).Count | Should -Be 1 -Because $f.Name
            foreach ($x in @(Get-ChildItem -LiteralPath $dir -File)) { [IO.File]::ReadAllText($x.FullName).Contains($f.Value) | Should -BeFalse -Because "$($f.Name): $($x.Name)" }
        }
    }

    It 'the container location save keeps a backup without the value (Save-SIContainerHostingConfig)' {
        foreach ($f in $script:Forms) {
            $dir = Join-Path $TestDrive ('host-' + ($f.Name -replace '\W', '')); $null = New-Item -ItemType Directory -Force -Path $dir
            $cfg = Join-Path $dir 'SecurityInsight.custom.ps1'
            [IO.File]::WriteAllText($cfg, ("`$global:SI_Location = 'keep-me'`r`n" + $f.Line + "`r`n"), [Text.UTF8Encoding]::new($true))
            $r = Save-SIContainerHostingConfig -ConfigPath $cfg -SubscriptionId 's' -ResourceGroupName 'rg' -AcrName 'acr'
            $r.Changed | Should -BeTrue
            Test-Path -LiteralPath $r.Backup | Should -BeTrue
            $bak = [IO.File]::ReadAllText($r.Backup)
            $bak.Contains($f.Value) | Should -BeFalse -Because $f.Name
            $bak.Contains("`$global:SI_Location = 'keep-me'") | Should -BeTrue -Because 'every other line is kept'
            [IO.File]::ReadAllText($cfg).Contains($f.Value) | Should -BeTrue -Because 'the live file itself is not touched beyond the hosting block'
        }
    }

    It 'the Settings page''s write keeps a backup of a PowerShell file without the value (Write-SISettingsFile); a JSON file is kept as it was' {
        foreach ($f in $script:Forms) {
            $dir = Join-Path $TestDrive ('page-' + ($f.Name -replace '\W', '')); $null = New-Item -ItemType Directory -Force -Path $dir
            $cfg = Join-Path $dir 'SecurityInsight.custom.ps1'
            $old = "`$global:SI_Location = 'keep-me'`r`n" + $f.Line + "`r`n"
            [IO.File]::WriteAllText($cfg, $old, [Text.UTF8Encoding]::new($true))
            $w = Write-SISettingsFile -Path $cfg -Text ($old + "`$global:SI_New = 1`r`n") -ExpectedHash (Get-SIFileHash -Path $cfg)
            Test-Path -LiteralPath $w.Backup | Should -BeTrue
            $bak = [IO.File]::ReadAllText($w.Backup)
            $bak.Contains($f.Value) | Should -BeFalse -Because $f.Name
            $bak.Contains("`$global:SI_Location = 'keep-me'") | Should -BeTrue
            [IO.File]::ReadAllText($cfg) | Should -Match ([regex]::Escape("`$global:SI_New = 1"))
        }
        $j = Join-Path $TestDrive 'page-json\x.json'; $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $j)
        [IO.File]::WriteAllText($j, '{"a":1}')
        $w = Write-SISettingsFile -Path $j -Text '{"a":2}' -ExpectedHash (Get-SIFileHash -Path $j) -Bom $false
        [IO.File]::ReadAllText($w.Backup) | Should -Be '{"a":1}'
    }

    It 'no SecurityInsight code backs up the configuration file with a plain copy' {
        foreach ($rel in 'setup\_shared\SI-ContainerUpdate.ps1', 'engine\pro-settings\SI-Settings.ps1', 'setup\_shared\SI-ConfigMerge.ps1', 'setup\ConfigWizard\backend\Write-SICustomConfig.ps1') {
            $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot $rel))
            $src | Should -Not -Match 'Copy-Item[^\r\n]*\.bak' -Because $rel
            $src | Should -Not -Match 'Copy-Item -LiteralPath \$ConfigPath' -Because $rel
        }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-ContainerUpdate.ps1')) | Should -Match 'Save-SIConfigBackup -Backup \$backup -Text \$old'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-Settings.ps1')) | Should -Match 'Save-SIConfigBackup -Backup \$backup -Text \$oldText'
    }
}
