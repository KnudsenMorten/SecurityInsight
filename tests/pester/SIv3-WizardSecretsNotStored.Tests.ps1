#Requires -Version 5.1
<#
    DATA-SI3-B008: NO SECRET VALUE IN A FILE SECURITYINSIGHT WRITES.

    3.1.111 made the local setup wizard keep the mail password and the Azure OpenAI / Shodan keys only in Key Vault and made
    every backup of the configuration file leave secret values out. 3.1.112 (DATA-SI3-B004 / B007) retired the settings file:
    the wizard, its file writer (Write-SICustomConfig.ps1), the unattended setup and the redacting backup writer
    (setup\_shared\SI-ConfigMerge.ps1) are gone, and the Settings page's file editor (Write-SISettingsFile) went with the
    engine's file route. What is left to hold:
      * none of the retired writers comes back;
      * the one remaining hosting-block save (Save-SIContainerHostingConfig, no setup step calls it any more) keeps NO content
        of the previous file in its backup -- never a plain copy, so never a secret value;
      * no SecurityInsight code backs up the configuration file with a plain copy;
      * Validate-SIOpenAI never prints the key.
    ASCII only (PowerShell 5.1 reads a BOM-less file as Windows-1252).
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
}

Describe 'DATA-SI3-B008 after the settings file retired: no file SecurityInsight writes keeps a secret value' -Tag 'none' {
    BeforeAll {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-ContainerUpdate.ps1')
        # each form: the line, and the text of the value that must never be kept
        $script:Forms = @(
            @{ Name = 'cast';          Line = "`$global:SMTPPassword = [string]'v-cast-111'";                                      Value = 'v-cast-111' }
            @{ Name = 'securestring';  Line = "`$global:SMTPPassword = ConvertTo-SecureString 'v-sec-222' -AsPlainText -Force";    Value = 'v-sec-222' }
            @{ Name = 'here-string';   Line = "`$global:SMTPPassword = @'`r`nv-here-333`r`n'@";                                     Value = 'v-here-333' }
            @{ Name = 'concatenation'; Line = "`$global:SMTPPassword = 'v-con' + '-444'";                                         Value = 'v-con' }
            @{ Name = 'typed left';    Line = "[string]`$global:OpenAI_apiKey = `"v-typed-555`"";                                  Value = 'v-typed-555' }
            @{ Name = 'reader with a fallback'; Line = "`$global:SMTPPassword = try { Get-SIKvSecret -VaultName 'kv' -SecretName 'x' } catch { 'v-fallback-666' }"; Value = 'v-fallback-666' }
        )
    }

    It 'the retired writers are gone: the wizard, its file writer, the unattended setup, the redacting backup writer, the Settings page file editor' {
        foreach ($rel in 'setup\ConfigWizard\app.js', 'setup\ConfigWizard\Start-SetupWizard.ps1', 'setup\ConfigWizard\backend\Write-SICustomConfig.ps1',
                         'Setup-SecurityInsight-Unattended.ps1', 'setup\_shared\SI-ConfigMerge.ps1') {
            Test-Path -LiteralPath (Join-Path $script:SIRoot $rel) | Should -BeFalse -Because "$rel retired with the settings file (DATA-SI3-B004 / B007)"
        }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\pro-settings\SI-Settings.ps1')) | Should -Not -Match 'function Write-SISettingsFile'
    }

    It 'the hosting-block save keeps NO content of the previous file in its backup -- whatever form a secret value had' {
        foreach ($f in $script:Forms) {
            $dir = Join-Path $TestDrive ('host-' + ($f.Name -replace '\W', '')); $null = New-Item -ItemType Directory -Force -Path $dir
            $cfg = Join-Path $dir 'SecurityInsight.custom.ps1'
            [IO.File]::WriteAllText($cfg, ("`$global:SI_Location = 'keep-me'`r`n" + $f.Line + "`r`n"), [Text.UTF8Encoding]::new($true))
            $r = Save-SIContainerHostingConfig -ConfigPath $cfg -SubscriptionId 's' -ResourceGroupName 'rg' -AcrName 'acr'
            $r.Changed | Should -BeTrue
            Test-Path -LiteralPath $r.Backup | Should -BeTrue
            $bak = [IO.File]::ReadAllText($r.Backup)
            $bak.Contains($f.Value) | Should -BeFalse -Because $f.Name
            $bak.Contains('keep-me') | Should -BeFalse -Because 'the backup keeps no content at all (no redacting writer is left to trust)'
            $bak | Should -Match 'not kept in this backup'
        }
    }

    It 'no SecurityInsight code backs up the configuration file with a plain copy' {
        foreach ($rel in 'setup\_shared\SI-ContainerUpdate.ps1', 'engine\pro-settings\SI-Settings.ps1') {
            $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot $rel))
            $src | Should -Not -Match 'Copy-Item[^\r\n]*\.bak' -Because $rel
            $src | Should -Not -Match 'Copy-Item -LiteralPath \$ConfigPath' -Because $rel
            $src | Should -Not -Match 'Save-SIConfigBackup\b' -Because "$rel names no retired backup writer"
        }
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-ContainerUpdate.ps1'))
        $src | Should -Not -Match '\[IO\.File\]::Copy\([^\r\n]*backup' -Because 'no plain copy by .NET either'
        $src | Should -Not -Match 'WriteAllText\(\$backup, \$old' -Because 'the backup never takes the previous text'
    }

    It 'Validate-SIOpenAI never prints the key' {
        $v = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'setup\Validate-SIOpenAI.ps1')
        $v | Should -Not -Match 'Write-Host[^\r\n]*-f \$AI_apiKey'
        $v | Should -Not -Match '\$__key1\s*=\s*if \(\$keys -and \$keys\.key1\) \{ \$keys\.key1 \}'
        $v | Should -Not -Match '\$__key2\s*=\s*if \(\$keys -and \$keys\.key2\) \{ \$keys\.key2 \}'
        $v | Should -Match "SecretName 'SI-OpenAI-Key'"
    }
}
