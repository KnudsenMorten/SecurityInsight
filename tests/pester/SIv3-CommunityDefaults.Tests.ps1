#Requires -Version 5.1
<#
    THE COMMUNITY DEFAULTS (operator decision 2026-10-07, wizard: "Tagging: report-only default" + "Sign-in: managed identity").

      1. Asset tagging is REPORT ONLY by default (the run mode decision, engine\asset-tagging\AssetTagging.Resolve.ps1). It
         writes only with -Apply or $global:SI_AssetTagging_Apply = $true; -WhatIfMode is kept (report only, wins over
         -Apply). (DATA-SI3-B007: the server launcher and its one-time notice are gone with the server route.)
      2. The sign-in: Bootstrap-ContainerAppJob.ps1 defaults to a MANAGED
         IDENTITY. A service principal with a client secret stays a supported, explicit choice (never removed); a
         certificate stays available. A server outside Azure cannot have a managed identity: certificate first, then
         secret. An existing install whose configuration carries a client secret keeps it under Bootstrap.

    Proven on the pure decisions. Offline: no Azure.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Exe    = [Diagnostics.Process]::GetCurrentProcess().Path
    . (Join-Path $script:SIRoot 'engine\_shared\SI-FirstRun.ps1')
    . (Join-Path $script:SIRoot 'engine\asset-tagging\AssetTagging.Resolve.ps1')
    . (Join-Path $script:SIRoot 'container\_shared\SI-ContainerConfig.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-SetupNaming.ps1')
    function script:Get-Code([string]$Rel) { [System.IO.File]::ReadAllText((Join-Path $script:SIRoot $Rel)) }

    function script:Count-Match([string[]]$Lines, [string]$Re) { @($Lines | Where-Object { $_ -match $Re }).Count }
    $script:NowReportOnlyRe = 'Asset tagging is now REPORT ONLY by default'
    $script:FreshNoticeRe   = 'Asset tagging is REPORT ONLY by default'
    $script:Roots = New-Object System.Collections.Generic.List[string]
}

AfterAll { foreach ($r in $script:Roots) { Remove-Item -Recurse -Force -LiteralPath $r -ErrorAction SilentlyContinue } }

# ======================================================================================================================
Describe 'asset tagging: the run mode (pure)' -Tag 'none' {
    It 'nothing asked for = REPORT ONLY (the default)' {
        $m = Resolve-SIAssetTaggingRunMode
        $m.Apply | Should -BeFalse; $m.WhatIfMode | Should -BeTrue; $m.Source | Should -Be 'default'
    }
    It '-Apply on the run writes; SI_AssetTagging_Apply = $true writes' {
        (Resolve-SIAssetTaggingRunMode -ApplySwitch $true -EnabledSetting $true).Apply | Should -BeTrue
        (Resolve-SIAssetTaggingRunMode -ApplySwitch $true -EnabledSetting $true).Source | Should -Be 'switch-apply'
        (Resolve-SIAssetTaggingRunMode -ApplySetting $true -EnabledSetting $true).Apply | Should -BeTrue
        (Resolve-SIAssetTaggingRunMode -ApplySetting 'true' -EnabledSetting 'true').Apply | Should -BeTrue
        (Resolve-SIAssetTaggingRunMode -ApplySetting $true -EnabledSetting $true).Source | Should -Be 'setting'
    }
    It '-WhatIfMode wins over -Apply and over the setting; WhatIfMode = $true in the config means report only' {
        (Resolve-SIAssetTaggingRunMode -ApplySwitch $true -WhatIfSwitch $true).Apply | Should -BeFalse
        (Resolve-SIAssetTaggingRunMode -ApplySetting $true -WhatIfSwitch $true).Source | Should -Be 'switch-whatif'
        (Resolve-SIAssetTaggingRunMode -ApplySetting $true -ConfigWhatIf $true).Apply | Should -BeFalse
        (Resolve-SIAssetTaggingRunMode -ApplySetting $true -ConfigWhatIf $true).Source | Should -Be 'config-whatif'
        # a per-run -Apply still wins over a config WhatIfMode (the run asked for it explicitly)
        (Resolve-SIAssetTaggingRunMode -ApplySwitch $true -ConfigWhatIf $true -EnabledSetting $true).Apply | Should -BeTrue
    }
    It '#643 asset tagging OFF (SI_AssetTagging_Enabled not on, the shipped default): neither -Apply nor SI_AssetTagging_Apply writes' {
        foreach ($en in @($null, $false, 'false', '', 'maybe')) {
            $m = Resolve-SIAssetTaggingRunMode -ApplySwitch $true -EnabledSetting $en
            $m.Apply | Should -BeFalse -Because "Enabled '$en'"; $m.Source | Should -Be 'tagging-off'
            (Resolve-SIAssetTaggingRunMode -ApplySetting $true -EnabledSetting $en).Apply | Should -BeFalse
        }
        (Resolve-SIAssetTaggingRunMode -EnabledSetting $true).Source | Should -Be 'default' -Because 'on, but nothing asked to write: report only'
    }
    It 'NEVER writes by accident: WhatIfMode = $false in a config, a false-ish setting, odd values -- all report only' {
        foreach ($v in @($false, 'false', '0', '', 'no', 'off', $null, 'maybe', 0)) {
            (Resolve-SIAssetTaggingRunMode -ApplySetting $v -ConfigWhatIf $false).Apply | Should -BeFalse -Because "setting '$v'"
        }
    }
    It 'the run line says report only, and how to write, when the default decided' {
        Get-SIAssetTaggingRunModeLine -Mode (Resolve-SIAssetTaggingRunMode) | Should -Match 'REPORT ONLY.*-Apply.*SI_AssetTagging_Apply'
        Get-SIAssetTaggingRunModeLine -Mode (Resolve-SIAssetTaggingRunMode -ApplySetting $true -EnabledSetting $true) | Should -Match 'WRITES ON'
        Get-SIAssetTaggingRunModeLine -Mode (Resolve-SIAssetTaggingRunMode -ApplySetting $true) | Should -Match 'asset tagging is OFF.*SI_AssetTagging_Enabled'
    }
}

# ======================================================================================================================
Describe 'sign-in: Bootstrap-ContainerAppJob.ps1 defaults to a managed identity (pure)' {
    It 'no switch, no config = the managed identity, said as the default' {
        $c = Resolve-SIBootstrapAuthChoice
        $c.Mode | Should -Be 'ManagedIdentity'; $c.Default | Should -BeTrue
    }
    It 'a client secret is a supported EXPLICIT choice: -UseClientSecret, or SI_AuthMethod = Secret' {
        (Resolve-SIBootstrapAuthChoice -UseClientSecret $true).Mode | Should -Be 'Secret'
        (Resolve-SIBootstrapAuthChoice -UseClientSecret $true).Default | Should -BeFalse
        (Resolve-SIBootstrapAuthChoice -ConfiguredMethod 'Secret').Mode | Should -Be 'Secret'
        (Resolve-SIBootstrapAuthChoice -ConfiguredMethod 'ManagedIdentity' -HasConfiguredSecret $true).Mode | Should -Be 'ManagedIdentity'
    }
    It 'an EXISTING install whose config carries a client secret keeps it (nothing changes under it by itself)' {
        $c = Resolve-SIBootstrapAuthChoice -HasConfiguredSecret $true
        $c.Mode | Should -Be 'Secret'; $c.Default | Should -BeTrue
        $c.Reason | Should -Match 'existing install keeps'
    }
    It 'the certificate stays; half of it, or two sign-ins at once, is an error' {
        (Resolve-SIBootstrapAuthChoice -CertificateKeyVaultName 'kv' -CertificateSecretName 'c').Mode | Should -Be 'Certificate'
        { Resolve-SIBootstrapAuthChoice -CertificateKeyVaultName 'kv' } | Should -Throw '*BOTH*'
        { Resolve-SIBootstrapAuthChoice -UseManagedIdentity $true -UseClientSecret $true } | Should -Throw '*ONE*'
        { Resolve-SIBootstrapAuthChoice -UseClientSecret $true -CertificateKeyVaultName 'kv' -CertificateSecretName 'c' } | Should -Throw '*ONE*'
    }
    It 'a chosen secret still produces exactly the secret job arguments it always did' {
        $a = Get-SIContainerJobAuthArgs -Mode (Resolve-SIBootstrapAuthMode -UseClientSecret $true) -SpnAppId 'app' -SpnSecret 's3cr3t' -SpnTenantId 'ten' -SpnObjectId 'obj'
        $a.Mode | Should -Be 'Secret'
        ($a.SecretArgs -join ' ') | Should -Match 'si-spn-secret'
        ($a.EnvArgs -join ' ') | Should -Match 'SI_SPN_SECRET=secretref:si-spn-secret'
    }
    It 'WIRING: Bootstrap has -UseClientSecret (+ its config switch) and passes the config''s method and secret to the decision' {
        $c = Get-Code 'Bootstrap-ContainerAppJob.ps1'
        $c | Should -Match '\[Parameter\(\)\]\[switch\]\$UseClientSecret'
        $c | Should -Match "_Apply-CustomSwitch -ParamName 'UseClientSecret'\s+-GlobalName 'SI_Bootstrap_UseClientSecret'"
        $c | Should -Match '-UseClientSecret \(\[bool\]\$UseClientSecret\) -ConfiguredMethod \(\[string\]\$global:SI_AuthMethod\)'
        $c | Should -Match '\$authMode = \$authChoice\.Mode'
    }
}
# (DATA-SI3-B007, 3.1.112: the local setup wizard and its sign-in decision are retired -- the guided install is the only way
#  to install; its sign-in is covered by SIv3-GuidedInstall.)
