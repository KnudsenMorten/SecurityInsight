#Requires -Version 5.1
<#
    SETUP WRITES THE NAMES THE ENGINES READ, AND NOTHING DEAD (#174 -- 2026-09-30 release review).

    The CLI setup wrote SubscriptionId / DceResourceGroup, while the v3 publishers (trend, Defender
    recommendations, the Pro engines) read SI_AzSubscriptionId / SI_DceResourceGroup / SI_SPN_ObjectId -- and only
    the profiling orchestrator backfilled them. So DCR/DCE pinning was skipped and a new DCR got no LogIngest
    principal. The wizard also offered a Shodan "licence tier" nothing read, and wrote a certificate name
    nothing read.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-LogIngest.ps1')
    $script:Names = 'SI_AzSubscriptionId', 'SI_DceResourceGroup', 'SI_SPN_ObjectId', 'SI_WorkspaceResourceId', 'SubscriptionId',
                    'DceResourceGroup', 'SI_DcrResourceGroup', 'SpnObjectId', 'SI_LogIngest_ObjectId'
    function script:Clear-Names { foreach ($n in $script:Names) { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue } }
    function script:Get-Code([string]$Rel) { ((Get-Content -LiteralPath (Join-Path $script:SIRoot $Rel)) | Where-Object { $_ -notmatch '^\s*#' }) -join "`n" }
}
AfterAll { Clear-Names }

Describe 'Initialize-SIIngestGlobals -- the publishers get the names they need' -Tag 'none' {
    BeforeEach { Clear-Names }

    It 'the subscription comes from the workspace resource id' {
        $global:SI_WorkspaceResourceId = '/subscriptions/1111-2222/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws'
        Initialize-SIIngestGlobals
        $global:SI_AzSubscriptionId | Should -Be '1111-2222'
    }
    It 'a config written by the 2.2.x CLI (older names only) is enough' {
        $global:SubscriptionId = 'sub-old'; $global:DceResourceGroup = 'rg-dce-old'; $global:SpnObjectId = 'obj-old'
        Initialize-SIIngestGlobals
        "$($global:SI_AzSubscriptionId)|$($global:SI_DceResourceGroup)|$($global:SI_SPN_ObjectId)" | Should -Be 'sub-old|rg-dce-old|obj-old'
    }
    It 'the DCE resource group falls back to the DCR resource group (same RG by default)' {
        $global:SI_DcrResourceGroup = 'rg-dcr'
        Initialize-SIIngestGlobals
        $global:SI_DceResourceGroup | Should -Be 'rg-dcr'
    }
    It 'a value the customer set is never overwritten' {
        $global:SI_AzSubscriptionId = 'mine'; $global:SubscriptionId = 'other'
        $global:SI_WorkspaceResourceId = '/subscriptions/ws-sub/resourceGroups/rg/providers/x/workspaces/w'
        Initialize-SIIngestGlobals
        $global:SI_AzSubscriptionId | Should -Be 'mine'
    }
    It 'nothing to go on = nothing set, no error' {
        { Initialize-SIIngestGlobals } | Should -Not -Throw
        $global:SI_AzSubscriptionId | Should -BeNullOrEmpty
    }
}

Describe 'WIRING' {
    It 'the publishers that bypass the profiling orchestrator call it' {
        Get-Code 'engine\_shared\SI-LogIngest.ps1' | Should -Match '\$authParams = Resolve-SICorrelationAuthParams\s+Initialize-SIIngestGlobals'
        Get-Code 'engine\asset-trend\Invoke-SITrend.ps1' | Should -Match 'Initialize-SIIngestGlobals'
    }
    It 'the wizard offers no setting that nothing reads' {
        # 3.1.112: the local setup wizard is retired; the guided install (its parameter file, its settings table) and Bootstrap
        # offer none of the dead settings either
        foreach ($f in 'setup\ConfigWizard\Setup-SecurityInsight.html', 'setup\ConfigWizard\app.js', 'setup\ConfigWizard\backend\Write-SICustomConfig.ps1') {
            Test-Path -LiteralPath (Join-Path $script:SIRoot $f) | Should -BeFalse -Because "$f is retired"
        }
        foreach ($f in 'setup\install-parameters.json', 'setup\_shared\SI-GuidedInstall.ps1', 'setup\_shared\SI-GuidedInstallData.ps1', 'Bootstrap-ContainerAppJob.ps1') {
            $t = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot $f)
            foreach ($dead in 'shodanLicenseTier', 'SI_Shodan_LicenseTier', 'SI_SPN_KvCertName') { $t | Should -Not -Match $dead -Because "$f offers $dead, which nothing reads" }
        }
    }
}

Describe 'the Tag Contributor opt-in is reachable from every setup path (#175)' {
    # The backend (New-SISpn -IncludeTagContributor) honoured it all along; the wizard page never sent it and the
    # unattended JSON had no field -- so Community asset-tagging could be enabled only from the CLI.
    It 'the wizard page offers it, and the state it posts carries it' {
        # 3.1.112: the wizard is retired; the guided install offers the opt-in as its parameter assetTaggingWrites (off by
        # default) and hands it to the container setup as -GrantTaggingRoles
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'setup\ConfigWizard\Start-SetupWizard.ps1') | Should -BeFalse
        $j = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'setup\install-parameters.json') | ConvertFrom-Json
        $p = @($j.parameters | Where-Object key -eq 'assetTaggingWrites')[0]
        $p | Should -Not -BeNullOrEmpty
        $p.type | Should -Be 'bool'
        $p.help | Should -Match 'Tag Contributor'
        Get-Code 'setup\_shared\SI-GuidedInstall.ps1' | Should -Match "if \(@\(\`$Ctx\.Engines\) -contains 'asset-tagging' -and \[bool\]\`$v\['assetTaggingWrites'\]\) \{ \`$a\.GrantTaggingRoles = \`$true \}"
    }
    It 'unattended setup reads it from the JSON, and the sample documents it (off by default)' {
        # 3.1.112: the unattended setup and its sample are retired; the guided install's parameter documents it, OFF by default
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'Setup-SecurityInsight-Unattended.ps1') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'config\setup-unattended.sample.json') | Should -BeFalse
        $j = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'setup\install-parameters.json') | ConvertFrom-Json
        @($j.parameters | Where-Object key -eq 'assetTaggingWrites')[0].default | Should -BeFalse
    }
    It 'it stays OPT-IN: the backend grants Tag Contributor only when asked' {
        # 3.1.112: New-SISpn (the wizard's backend) is retired; Tag Contributor is a FEATURE right of the tagging identity
        # (granted only with the asset-tagging write opt-in) and Bootstrap applies the write grants only with -GrantTaggingRoles
        Test-Path -LiteralPath (Join-Path $script:SIRoot 'setup\ConfigWizard\backend\New-SISpn.ps1') | Should -BeFalse
        # (the approved rights list is a Pro part -- named through the ONE seam, PUB-6)
        if (-not (Get-Command -Name Get-SIProPartPath -ErrorAction SilentlyContinue)) { . (Join-Path $script:SIRoot 'engine\_shared\SI-ProParts.ps1') }
        $rl = Get-SIProPartPath -Root $script:SIRoot -Name 'rights.list'
        if (-not $rl) { Set-ItResult -Skipped -Because 'the rights list is not in this copy'; return }
        $r = Get-Content -Raw -LiteralPath $rl | ConvertFrom-Json
        $tc = @(@($r.identities) | ForEach-Object { @($_.rights) } | Where-Object { $_ -and $_.value -eq 'Tag Contributor' })
        $tc.Count | Should -BeGreaterThan 0
        foreach ($x in $tc) { $x.when | Should -Be 'feature' -Because "$($x.id) is granted only on the opt-in" }
        Get-Code 'Bootstrap-ContainerAppJob.ps1' | Should -Match 'Invoke-SIIdentityGrantPlan -Plan @\(\$taggingPlan \| Where-Object \{ \$_\.Write \}\) -PrincipalId \$taggingIdentity\.principalId -Apply:\$GrantTaggingRoles'
    }
}
