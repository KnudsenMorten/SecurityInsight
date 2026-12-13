#Requires -Version 5.1
# SI-TestScope: PrivateRepo
#   checks the publish manifest and LICENSE-PRO, which a public copy does not carry (see _SITestScope.ps1)
<#
    ONE CODEBASE, TWO PAYLOADS (framework PUB-6, operator 2026-09-30).

    The public mirror is the Community edition. The paid ENGINES of SecurityInsight Pro -- the ServiceNow and CMDB
    connectors, the close-loop and governance mails -- reach paying customers only through the private sync, so every
    such path is listed in solution.publish.json `excludePaths` and removed at publish. (Cross-engine correlation and
    the full asset properties are Community since 2026-10-27; the web app ships with its paid pages gated by the licence.)

    Two ways this breaks silently, and both are what these tests are for:
      1. A FREE file loads a Pro file. The public copy then fails at runtime for ~6,000 installs,
         while every test here, run on the full tree, stays green. Found twice while building this:
         the Defender recommendations stage published through a helper that lived in the correlation
         folder, and the trend engine dot-sourced a correlation file it never used.
      2. A new Pro file is added outside the listed paths and quietly ships to the public mirror.
#>

BeforeDiscovery {
    $script:DiscRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
}

BeforeAll {
    # CR5 (#655): new installs get the new names by default (SI_Setup_NewInstallNames ON since 2026-10-18). This suite's fake
    # installs pin TODAY's names; the default itself is proven in SIv3-GuidedInstall (CR5 step 2) and SIv3-InstallNames.
    $env:SI_Setup_NewInstallNames = 'false'
    $script:SIRoot  = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Publish = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'solution.publish.json') | ConvertFrom-Json
    $script:Exclude = @($script:Publish.excludePaths | ForEach-Object { "$_".Replace('\', '/').Trim('/') })
    # Excluded because RETIRED, not because Pro (#194). The SI Analyzer was the only such entry; it is DELETED from the
    # repository (its history is in git only), so nothing is excluded for being retired any more.
    $script:Retired = @()
    $script:ProExclude = @($script:Exclude | Where-Object { $script:Retired -notcontains $_ })

    function script:Test-SIExcluded([string]$Rel) {
        $r = $Rel.Replace('\', '/').Trim('/')
        foreach ($e in $script:Exclude) { if ($r -ieq $e -or $r.StartsWith("$e/", [StringComparison]::OrdinalIgnoreCase)) { return $true } }
        $false
    }
    # 3.1.73: the same test against a given list (the negative control of the recipe check below)
    function script:Test-SIExcludedBy([string]$Rel, [string[]]$List) {
        $r = $Rel.Replace('\', '/').Trim('/')
        foreach ($e in $List) { if ($r -ieq $e -or $r.StartsWith("$e/", [StringComparison]::OrdinalIgnoreCase)) { return $true } }
        $false
    }
    # 3.1.73: the tracked files of the solution, '/' separated, relative to its root (git when there is one; else the files on disk)
    function script:Get-SITrackedFiles {
        $t = @()
        Push-Location -LiteralPath $script:SIRoot
        try { $t = @(& git -c core.quotepath=off ls-files 2>$null | Where-Object { $_ }) } catch { $t = @() } finally { Pop-Location }
        if (-not $t.Count) {
            $t = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Force |
                Where-Object { $_.FullName -notmatch '[\\/](\.git|bin|obj|node_modules)[\\/]' } |
                ForEach-Object { $_.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/') })
        }
        @($t | ForEach-Object { "$_".Replace('\', '/') } | Where-Object { Test-Path -LiteralPath (Join-Path $script:SIRoot $_) -PathType Leaf })
    }
}

Describe 'every Pro component is excluded from the public payload' {

    It '<_> is excluded by excludePaths' -ForEach @(
        'launcher/asset-cmdb', 'engine/asset-cmdb',
        'engine/asset-cmdb/Invoke-SICmdb.ps1', 'engine/asset-cmdb/Invoke-SIVulnLoop.ps1',
        'engine/asset-cmdb/Invoke-SICmdbSql.ps1', 'engine/asset-cmdb/Invoke-SICmdbImport.ps1', 'engine/asset-cmdb/_shared/SI-ServiceNowClient.ps1',
        'engine/pro-data/Invoke-SIDepartmentReport.ps1', 'engine/pro-data/Invoke-SIGovernanceMail.ps1', 'engine/pro-data/Invoke-SITaskDigest.ps1',
        'setup/Set-SIServiceNowCredential.ps1', 'setup/_shared/SI-GuidedInstallPro.ps1',
        # the vendor's rights source (role ids, file:line references, review notes) and its review sheet are internal
        'setup/_shared/si-identity-rights.json', 'docs/RIGHTS-REVIEW-DRAFT.md'
    ) {
        # 3.1.73: engine/asset-cmdb is ONE folder entry (it covers every file in it), so a file there is excluded by that entry
        Test-SIExcluded $_ | Should -BeTrue
    }
    It 'no data file under setup/_shared ships with review notes about a check that does not work (public mirror)' {
        $shipped = @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'setup\_shared') -File -Filter '*.json' | Where-Object {
            $rel = 'setup/_shared/' + $_.Name; -not @($script:Exclude | Where-Object { $rel -eq $_ -or $rel.StartsWith($_ + '/') }).Count })
        foreach ($f in $shipped) {
            [IO.File]::ReadAllText($f.FullName) | Should -Not -Match '(?i)never match|not fixed|ineffective|does not work|bypass' -Because "$($f.Name) ships in the public payload"
        }
    }

    It 'the ONE update client ships in the Community edition (framework PRO-COMMUNITY-SAME, #1207): <_>' -ForEach @(
        'engine/_shared/SI-InvardiaUpdate.ps1', 'engine/_shared/SI-InvardiaUpdateKeys.json', 'container/updater/_shared/SI-UpdaterInvardia.ps1',
        'container/updater/_shared/SI-UpdaterCommunity.ps1', 'container/updater/Start-SIUpdater.ps1', 'engine/_shared/InvardiaUpdate.verify.ps1'
    ) {
        Test-Path -LiteralPath (Join-Path $script:SIRoot $_) | Should -BeTrue
        Test-SIExcluded $_ | Should -BeFalse -Because "$_ is the update client both editions run"
    }

    It 'engine/asset-cmdb is excluded as ONE folder entry, and the close-loop helpers both editions load ship from engine/close-loop' {
        # 3.1.73: engine/asset-cmdb was listed file by file from 2026-10-18 to 3.1.72 (the free data sync, the asset properties,
        # the database setup and the mail job load some of its helpers), and the list missed the eight shared helpers -- which
        # Invardia's publish recipe (engine/asset-cmdb/** never public) would strip. The shared helpers moved to engine/close-loop;
        # engine/asset-cmdb is Pro only and excluded as a folder, so a NEW file there never ships.
        # framework PRO-COMMUNITY-SAME (2026-11-11): the mail job (Invoke-SICloseLoopMail.ps1 + the two mail helpers it loads) ships
        # in both editions -- the free mails go everywhere, its paid kinds ask the licence when it runs
        # (2026-11-16 SI-VulnFast.ps1: SI-VulnDesired.ps1's compiled helper -- loaded by it, so it ships with it)
        $script:Exclude | Should -Contain 'engine/asset-cmdb'
        @($script:Exclude | Where-Object { $_ -like 'engine/asset-cmdb/*' }) | Should -BeNullOrEmpty -Because 'the folder entry covers every file in it'
        $shared = @('engine/close-loop/_shared/SI-VulnDesired.ps1', 'engine/close-loop/_shared/SI-VulnFast.ps1', 'engine/close-loop/_shared/SI-VulnRelease.ps1', 'engine/close-loop/_shared/SI-VulnTarget.ps1', 'engine/close-loop/_shared/SI-ReconcileGuards.ps1')
        foreach ($s in $shared) {
            Test-Path -LiteralPath (Join-Path $script:SIRoot $s) | Should -BeTrue -Because "$s must exist"
            Test-SIExcluded $s | Should -BeFalse -Because "$s is loaded by the free data sync / asset properties / database setup"
        }
        # Invardia 3.1.73 (rule of 2026-10-03: SecurityInsight Pro sends the close-loop's daily mail): the mail job and its two mail
        # helpers are PRO -- they stay in engine/asset-cmdb, out of the public payload
        foreach ($s in 'engine/asset-cmdb/Invoke-SICloseLoopMail.ps1', 'engine/asset-cmdb/_shared/SI-CloseLoopMail.ps1', 'engine/asset-cmdb/_shared/SI-ExemptionMail.ps1') {
            Test-Path -LiteralPath (Join-Path $script:SIRoot $s) | Should -BeTrue -Because "$s must exist"
            Test-SIExcluded $s | Should -BeTrue -Because "$s is SecurityInsight Pro (the close-loop mail)"
        }
    }
    It 'every excludePaths entry still exists -- a renamed Pro folder would otherwise ship' {
        $missing = @($script:Exclude | Where-Object { -not (Test-Path -LiteralPath (Join-Path $script:SIRoot $_)) })
        $missing | Should -BeNullOrEmpty -Because 'an entry that names nothing protects nothing'
    }

    It 'every file that declares a Pro feature gate lives under an excluded path' {
        # A new Pro engine gates itself with Assert-SIFeatureOrSkip. If it sits outside the list, it ships.
        $gated = @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'engine') -Recurse -File -Filter '*.ps1' |
            Where-Object { $_.Name -ne 'SI-FeatureCatalog.ps1' } |
            Where-Object { (Get-Content -Raw -LiteralPath $_.FullName) -match "(Assert-SIFeatureOrSkip|Test-SIFeatureAvailable)\s+-Feature\s+'(servicenow-connector|governance|cmdb-connectors)'" } |
            ForEach-Object { $_.FullName.Substring($script:SIRoot.Length + 1).Replace('/', '\') })
        $gated | Should -Not -BeNullOrEmpty
        # SHIPPED on purpose, each with its reason: verification (Community since 2026-10-27, #750 (8)) asks the gate only to
        # SKIP its ServiceNow output check (after Test-Path finds the Pro helper) -- it gates nothing of its own
        # (the mail job is Pro since 3.1.73 -- under the excluded engine/asset-cmdb, so it is no shipped caller any more)
        $shippedGateCallers = @('engine\verification\Invoke-SIVerification.ps1')
        @($gated | Where-Object { -not (Test-SIExcluded $_) -and $shippedGateCallers -notcontains $_ }) | Should -BeNullOrEmpty
    }
}

Describe 'the free version has the database and the web app (owner 2026-10-18, #750 (a))' {

    It '<_> ships in the public payload' -ForEach @(
        'pro-management', 'pro-management/deploy/Deploy-SIManagement.ps1', 'pro-management/deploy/New-SIManagementAppRegistration.ps1',
        'pro-management/src/SI.Management.Web/Licensing/ProFeatures.cs',
        'sql/si-data-schema.sql', 'sql/si-identity-schema.sql', 'sql/si-pro-settings.sql', 'sql/si-vulnerability-target.sql', 'sql/si-cmdbsync-schema.sql',
        'engine/pro-settings', 'engine/pro-data/Invoke-SIDataSync.ps1', 'engine/pro-data/_shared/SI-DataSync.ps1', 'engine/data-model',
        'engine/close-loop/_shared/SI-VulnDesired.ps1',
        'setup/_shared/SI-GuidedInstallData.ps1', 'setup/Initialize-SIDataSql.ps1', 'setup/Initialize-SIVulnTargetSql.ps1', 'setup/Import-SIProSettings.ps1',
        'setup/Publish-SITemplates.ps1', 'setup/Install-SIUpdaterJob.ps1',
        'config/settings.catalog.locked.json', 'config/audit-actions.locked.json', 'config/config-entities.locked.json',
        # the owner's decisions of 2026-10-27 (#750): correlation and the full asset properties, the schema-update scripts,
        # verification and data health, the licence terms of the paid web pages -- all in the Community edition
        'engine/asset-correlation', 'engine/asset-properties', 'launcher/asset-correlation', 'config/correlation-decisions.custom.sample.yaml',
        'container/updater/_shared/SI-UpdaterDatabase.ps1', 'setup/Grant-SIUpdaterDatabase.ps1', 'container/updater/_shared/SI-UpdaterWebApp.ps1',
        'engine/verification', 'config/verification-checks.locked.json', 'engine/data-health/Invoke-SIDataHealth.ps1',
        'engine/asset-tagging', 'LICENSE-PRO'
    ) {
        Test-Path -LiteralPath (Join-Path $script:SIRoot $_) | Should -BeTrue -Because "$_ must exist"
        Test-SIExcluded $_ | Should -BeFalse -Because "$_ is part of the database and the web app, which the free version has"
    }

    It 'every product script the free install''s database and web app steps run ships in the public payload' {
        $src = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstallData.ps1')
        $rel = @([regex]::Matches($src, "-RelativePath '([^']+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $rel.Count | Should -BeGreaterThan 5
        foreach ($r in $rel) {
            Test-Path -LiteralPath (Join-Path $script:SIRoot $r) | Should -BeTrue -Because "$r is run by a free install step"
            Test-SIExcluded $r | Should -BeFalse -Because "$r is run by a free install step"
        }
        # ...and every engine / sql file the step bodies dot-source or read
        $loads = @([regex]::Matches($src, "Combine\(\`$ctx\.SIRoot((?:, '[^']+')+)\)") | ForEach-Object { ([regex]::Matches($_.Groups[1].Value, "'([^']+)'") | ForEach-Object { $_.Groups[1].Value }) -join '/' } | Sort-Object -Unique)
        $loads.Count | Should -BeGreaterThan 2
        foreach ($l in $loads) { Test-SIExcluded $l | Should -BeFalse -Because "$l is loaded by a free install step" }
    }

    It 'the guided install''s plan without a licence has the database and the web app steps, and no paid step' {
        . (Join-Path $script:SIRoot 'setup\_shared\SI-GuidedInstall.ps1')
        $ids = @(Get-SIInstallStepPlan -Edition 'community' | ForEach-Object Id)
        foreach ($s in 'preflight-sql-region', 'pro-sql', 'pro-schema', 'pro-templates', 'pro-settings', 'web-app', 'updater-job') { $ids | Should -Contain $s }
        $ids | Should -Not -Contain 'pro-cmdb'
        $script:SIInstallCommunityEngines | Should -Contain 'asset-datasync' -Because 'the data sync loads Risk Analysis into the database in both versions'
        # owner 2026-10-27 (#750 (1), (2)): the CI build (correlation) and asset tagging are Community edition jobs
        foreach ($e in 'asset-correlation', 'asset-tagging') { $script:SIInstallCommunityEngines | Should -Contain $e }
    }

    It 'the solution file stays out of the public copy (it names the test projects the copy leaves out) and nothing shipped needs it (2026-10-28)' {
        Test-SIExcluded 'pro-management/SI.Management.sln' | Should -BeTrue
        foreach ($p in 'pro-management/tests') { Test-SIExcluded $p | Should -BeTrue }
        # the images build their projects directly (the Dockerfiles), never the solution
        foreach ($d in 'pro-management/Dockerfile', 'pro-management/Dockerfile.mcp') { (Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot $d)) | Should -Not -Match '\.sln' -Because $d }
        # (-Include is ignored next to -LiteralPath: filter on the extension)
        $needs = @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.csproj', '.json', '.yml' } |
            Where-Object { $_.FullName -notmatch '[\\/](bin|obj|INTERNAL)[\\/]' } |
            ForEach-Object { $_.FullName.Substring($script:SIRoot.Length + 1).Replace('\', '/') } |
            Where-Object { -not (Test-SIExcluded $_) -and $_ -notlike 'tests/*' } |
            Where-Object { (Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot $_)) -match 'SI\.Management\.sln' })
        # (only the probe project's comment says it is NOT part of the solution)
        # (solution.publish.json names it in its exclude list, and is itself stripped at publish)
        @($needs | Where-Object { $_ -notin 'pro-management/deploy/probe/SI.Management.LiveProbe.csproj', 'solution.publish.json' }) | Should -BeNullOrEmpty
    }

    It 'the Community edition logo files ship, unchanged, and the web app names them (owner 2026-10-28)' {
        $dir = 'pro-management/src/SI.Management.Web/wwwroot/brand/community'
        foreach ($f in 'invardia-securityinsight-community-horizontal-reversed.svg', 'invardia-securityinsight-community-horizontal-colour.svg',
                       'invardia-securityinsight-community-stacked-colour.svg', 'favicon.ico', 'invardia-icon.svg',
                       'invardia-app-tile-180.png', 'invardia-app-tile-192.png', 'invardia-app-tile-512.png') {
            Test-Path -LiteralPath (Join-Path $script:SIRoot "$dir/$f") | Should -BeTrue -Because "$f is the Community edition's brand"
            Test-SIExcluded "$dir/$f" | Should -BeFalse -Because "$f must ship in the Community edition"
        }
        # the same files as the brand pack the README uses (Invardia's brand/products/securityinsight/community, byte for byte)
        foreach ($v in 'colour', 'reversed') {
            $a = Join-Path $script:SIRoot "$dir/invardia-securityinsight-community-horizontal-$v.svg"
            $b = Join-Path $script:SIRoot "docs/images/brand/invardia-securityinsight-community-horizontal-$v.svg"
            (Get-FileHash -LiteralPath $a).Hash | Should -Be (Get-FileHash -LiteralPath $b).Hash -Because "the $v logo is never redrawn"
        }
        $cs = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'pro-management/src/SI.Management.Web/Licensing/EditionBrand.cs')
        foreach ($p in @([regex]::Matches($cs, '"(/brand/community/[^"]+)"') | ForEach-Object { $_.Groups[1].Value })) {
            Test-Path -LiteralPath (Join-Path $script:SIRoot ('pro-management/src/SI.Management.Web/wwwroot' + $p)) | Should -BeTrue -Because "$p is named by EditionBrand.cs"
        }
        (Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'README.md')) | Should -Match 'invardia-securityinsight-community-horizontal-colour\.svg'
    }

    It 'correlation, the full asset properties, asset tagging, verification and data health carry no licence gate (#750)' {
        . (Join-Path $script:SIRoot 'engine\SI-FeatureCatalog.ps1')
        Test-SIFeatureIsPaid -Feature 'correlation' | Should -BeFalse
        foreach ($d in 'engine\asset-correlation', 'engine\asset-properties', 'engine\asset-tagging', 'engine\verification', 'engine\data-health') {
            $gated = @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot $d) -Recurse -File -Filter '*.ps1' |
                Where-Object { (Get-Content -Raw -LiteralPath $_.FullName) -match "(Assert-SIFeatureOrSkip|Test-SIFeatureAvailable)\s+-Feature\s+'(correlation|asset-tagging|verification|data-health)'" })
            $gated | Should -BeNullOrEmpty -Because "$d is in the Community edition"
        }
    }

}

Describe 'no free file loads a Pro file' {

    It 'no PowerShell file outside the Pro paths references one in code (comments do not count)' {
        # Terms: a Pro FILE by its file name; a Pro FOLDER by its name when that name is distinctive
        # (asset-correlation, ...). A folder named with a plain word -- container/updater -- is matched by its
        # last TWO segments, both separators: the bare word "updater" is in banner text and comments all
        # over the free code (2026-09-30), and matching it would bury the real signal.
        # Docs are skipped -- a dangling doc link cannot break a run.
        $terms = @($script:ProExclude | Where-Object { $_ -notlike '*.md' } | ForEach-Object {
            $leaf = Split-Path -Leaf $_
            # a vendor-only test FIXTURE folder is named after what it tests (tests/fixtures/view-context: the view context's fixtures):
            # matched as its path, never by its bare name -- the free code names that phase ('view-context') as text
            if ($_ -like 'tests/fixtures/*' -and $leaf -notmatch '\.') { 'fixtures/' + $leaf; 'fixtures\' + $leaf }
            elseif ($leaf -match '[-.]') { $leaf }
            else {
                $parts = @($_ -split '[\\/]' | Where-Object { $_ })
                # a top-level folder with a plain name (release) is matched as a path: 'release/' or 'release\'
                $two = if ($parts.Count -ge 2) { $parts[-2] + '/' + $parts[-1] } else { $leaf + '/' }
                $two; $two.Replace('/', '\')
            }
        })
        # 3.1.73: engine/asset-cmdb is ONE folder entry; each of its files stays a term of its own, as when it was listed file by file
        $terms = @(@($terms) + @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'engine\asset-cmdb') -Recurse -File -Filter '*.ps1' -ErrorAction SilentlyContinue | ForEach-Object Name) | Sort-Object -Unique)
        $skipDirs ='[\\/](internal|logs|output|staging|bin|obj|node_modules)[\\/]'
        # Free TESTS that check a Pro file only where it exists (Test-Path, then skip). Named one by one:
        # a free ENGINE is never allowed here -- it would have to run without the file.
        $guarded = @(
            'tests\pester\SIv3-LegacyAliasContract.Tests.ps1|asset-correlation'
            # the job size (#509) names the Pro job caj-si-asset-cmdb-sql to size it when it exists -- a JOB name, never a load of the folder
            'setup\_shared\SI-JobSizing.ps1|asset-cmdb'
            # #685: the update creates the Pro jobs a newer version needs (caj-si-verification) through the Pro worker, loaded
            # only after Test-Path finds it -- the Community copy has neither the worker nor the jobs
            'setup\Invoke-SIContainerUpdate.ps1|SI-MissingJobs.ps1'
            # #903: the update's ServiceNow data-out step reads a connector row with the engine's own rule (SI-Connector.ps1), loaded
            # only after Test-Path finds it -- the Community copy has no connectors and the step returns before it
            'setup\Invoke-SIContainerUpdate.ps1|asset-cmdb'
            # #681: the private-networking cut-over loads the Support app's database access only after it finds the file (Pro)
            'setup\Set-SIPrivateNetworking.ps1|SI-SupportAppDatabase.ps1'
            # framework SEC-08: the database setup job loads the Support app's database access only after Test-Path finds it (Pro)
            'setup\_shared\SI-DbInitJob.ps1|SI-SupportAppDatabase.ps1'
            # #681: the private-networking option's no-module check reads the Pro support SQL job files only where they exist
            'tests\pester\SIv3-PrivateNetwork.Tests.ps1|SI-SupportSqlJob.ps1'
            'tests\pester\SIv3-PrivateNetwork.Tests.ps1|Invoke-SISupportSqlAccessJob.ps1'
            'tests\pester\SIv3-JobSizing.Tests.ps1|asset-cmdb'
            # #756: the size settings' catalog entries are checked only after Test-Path finds the Pro settings catalog (skipped without it)
            'tests\pester\SIv3-JobSizing.Tests.ps1|settings.catalog.locked.json'
            'tests\pester\SIv3-SqlTier.Tests.ps1|settings.catalog.locked.json'
            'tests\pester\SIv3-ShippedHelpersContract.Tests.ps1|Measure-SICmdbMatchRate.ps1'
            'tests\pester\SIv3-IngestTargetPin.Tests.ps1|asset-properties'
            'tests\pester\SIv3-LogIngestRest.Tests.ps1|asset-properties'   # the wiring check reads the Pro ingest file only after Test-Path finds it
            'tests\pester\SIv3-DataFixes.Tests.ps1|asset-properties'       # the parts hand-over tests load the Pro publisher only after Test-Path finds it (skipped without it)
            # #692: the report-structure block loads the report certification only after Test-Path finds it (skipped, saying why, without it)
            'tests\pester\SIv3-ReportOutputContract.Tests.ps1|report-certification'
            'tests\pester\SIv3-SocAttackPaths.Tests.ps1|report-certification'   # the spec case runs only after Test-Path finds the folder (skipped without it)
            # the staged template pack's signed manifest is verified with the Pro update verifier, loaded only after Test-Path finds it
            'engine\pro-settings\SI-TemplatePacks.ps1|SI-InvardiaUpdate.ps1'
            # the install launcher checks the release of the ring with the update verifier in BOTH editions (framework
            # PRO-COMMUNITY-SAME, SI #1207): the published copies carry it embedded, and a repository copy loads it only after it
            # finds the file next to it (moot once the verifier ships in the Community edition)
            'setup\Install-SecurityInsight.Launcher.ps1|SI-InvardiaUpdate.ps1'
            # stop-the-run-then-update reads the version the ring serves with the Pro update client only after Test-Path finds it;
            # the Community copy says "this copy carries no Invardia update client" and goes on
            'setup\Stop-SIRunAndUpdate.ps1|SI-InvardiaUpdate.ps1'
            'tests\pester\SIv3-SqlTier.Tests.ps1|SI-UpdaterInvardia.ps1'        # #756: the Invardia update path is read only after Test-Path finds it (skipped without it)
            'tests\pester\SIv3-StepFailureCause.Tests.ps1|asset-correlation'     # a job NAME in fixture log lines -- a label, never loaded
            'tests\pester\SIv3-NoScriptSigningClaims.Tests.ps1|release\'         # the published product pages are read only after Test-Path finds the folder
            # the data sync's step NAME 'view-context' (a label in its step list) -- the Pro test fixture folder tests\fixtures\view-context is never loaded
            'engine\pro-data\_shared\SI-DataSync.ps1|view-context'
            # The container parity test NAMES Pro engines only to assert they have no launcher config of their own.
            'tests\pester\SIv3-ContainerParity.Tests.ps1|asset-correlation'
            'tests\pester\SIv3-ContainerParity.Tests.ps1|asset-cmdb'
            # #350: the updater loads the Pro web app roll only after Test-Path finds it (the Community image has no web app)
            'container\updater\Start-SIUpdater.ps1|SI-UpdaterWebApp.ps1'
            # #350 (c): the self-update test checks that the Pro web app roll builds through the build-context helper only
            # after Test-Path finds it
            'tests\pester\SIv3-UpdaterSelf.Tests.ps1|SI-UpdaterWebApp.ps1'
            # the web app move's heartbeat wiring check reads the Pro heartbeat job only after Test-Path finds it (skipped without it)
            'tests\pester\SIv3-UpdaterWebAppName.Tests.ps1|engine\heartbeat'
            # #352: the updater loads its Pro database step only after Test-Path finds it, and its installer offers the Pro
            # database rights (Grant-SIUpdaterDatabase.ps1) only after Test-Path finds that script -- the Community copy has neither.
            'container\updater\Start-SIUpdater.ps1|SI-UpdaterDatabase.ps1'
            'setup\Install-SIUpdaterJob.ps1|Grant-SIUpdaterDatabase.ps1'
            # the secret hand-over (Pro web app -> updater): the updater and its installer load it only after Test-Path finds it
            'container\updater\Start-SIUpdater.ps1|SI-UpdaterSecretHandover.ps1'
            'setup\Install-SIUpdaterJob.ps1|SI-UpdaterSecretHandover.ps1'
            # #429: the asset tagging job records its run as a connector only after Test-Path finds the Pro connector helper
            'engine\asset-tagging\Invoke-SIAssetTaggingJob.ps1|asset-cmdb'
            # V3-DATA-MODEL 2.12: the data-out writer (free: the CI build writes the CI workbook through it) records its runs as
            # a connector, and sends a ServiceNow hand-off, only after Test-Path finds the Pro connector / ServiceNow helpers
            'engine\data-out\SI-DataOut.ps1|asset-cmdb'
            # ...and NAMES the Pro script setup\Set-SIServiceNowCredential.ps1 only in the reason it returns on that Pro-only path
            # (reached only after Test-Path found the Pro ServiceNow helpers) -- a text for the admin, never loaded.
            'engine\data-out\SI-DataOut.ps1|Set-SIServiceNowCredential.ps1'
            # the CI graph (free) reads the service model from the CMDB engine only after File.Exists finds it -- an install
            # without that engine gives no model (said once, never fatal)
            'engine\data-model\SI-CiGraph.ps1|asset-cmdb'
            # the fast-gate suite checks the Pro CI build suite's scale tag only where Test-Path finds that suite
            'tests\pester\SIv3-FastGate.Tests.ps1|SIv3-CiBuildSql.Tests.ps1'
            # 2026-12-11 (#1637): the fast-gate suite names the Pro inventory suites as selection-map labels, and checks they
            # exist only in a copy that carries Pro suites (the Community copy carries none) -- never loaded
            'tests\pester\SIv3-FastGate.Tests.ps1|SIv3-ConfigJournal.Tests.ps1'
            'tests\pester\SIv3-FastGate.Tests.ps1|SIv3-EngineSqlLeastPriv.Tests.ps1'
        )
        # Container hosting (#170) NAMES the Pro engines to host them where they exist -- it never loads one.
        # Bootstrap adds a Pro job only after Test-Path finds the engine folder, and the entrypoint dispatches
        # only a job that exists; in the Community copy neither ever happens. Infrastructure, not an engine.
        foreach ($f in 'Bootstrap-ContainerAppJob.ps1', 'container\Start-SIInContainer.ps1', 'container\_shared\SI-ContainerConfig.ps1', 'tests\pester\SIv3-ContainerConfig.Tests.ps1') {
            foreach ($e in 'asset-correlation', 'asset-properties', 'asset-cmdb') { $guarded += "$f|$e" }
            # the verification service (V3-DATA-MODEL 2.11): the dispatch NAMES its script; the entrypoint hosts only a job that exists
            $guarded += "$f|engine/verification"
            # #718: the hourly status report job -- the same: named to host it where it exists, added only after Test-Path
            $guarded += "$f|engine/heartbeat"
        }
        # The licence setter (#173) is Pro tooling. Unattended setup calls it only after Test-Path finds it and
        # says so when it does not; the free licence test checks it only where it exists.
        # The missing-table test (#221) checks the Pro readers' wiring only where they exist (Test-Path, then skip).
        foreach ($e in 'asset-correlation', 'asset-cmdb') { $guarded += "tests\pester\SIv3-KqlError.Tests.ps1|$e" }
        $guarded += 'Setup-SecurityInsight-Unattended.ps1|Set-SILicense.ps1'
        # #509: the update's job sizing NAMES the CI build job (caj-si-asset-correlation) to size it where it exists -- it
        # sizes only jobs the install has, and never loads the engine; its test names it the same way.
        $guarded += 'setup\_shared\SI-JobSizing.ps1|asset-correlation'
        $guarded += 'tests\pester\SIv3-JobSizing.Tests.ps1|asset-correlation'
        # the run-limit test NAMES a job that is no step of the pipeline, to show it is left alone (a label, never loaded)
        $guarded += 'tests\pester\SIv3-JobSizing.Tests.ps1|asset-properties'
        # #269: the daily job flow is FREE; the flow test NAMES Pro jobs as steps (labels, never loaded). The RUNNER is no
        # longer allowed here (env 4 Community install, 2026-10-28): it opens the database through the settings layer both
        # editions ship -- a Pro file named in it would put a Community install's runs, lock and queue back on the blob store.
        foreach ($e in 'asset-correlation', 'asset-properties', 'asset-cmdb') { $guarded += "tests\pester\SIv3-JobFlow.Tests.ps1|$e" }
        # the self-healing test NAMES Pro jobs as steps of the pipeline and as jobs whose run limit is raised (labels, never loaded)
        foreach ($e in 'asset-correlation', 'asset-cmdb') { $guarded += "tests\pester\SIv3-RunLimitSelfHeal.Tests.ps1|$e" }
        # #306: the pipeline test NAMES Pro jobs as steps of the Correlate / Deliver stages (labels, never loaded)
        foreach ($e in 'asset-correlation', 'asset-properties', 'asset-cmdb') { $guarded += "tests\pester\SIv3-Pipeline.Tests.ps1|$e" }
        # #528: the stages test NAMES Pro jobs as pipeline steps (labels, never loaded) and reads the web app's JobFlow.cs as
        # text to prove it carries the same default layout (never loaded)
        foreach ($e in 'asset-correlation', 'asset-cmdb') { $guarded += "tests\pester\SIv3-PipelineStages.Tests.ps1|$e" }
        # the flow switch test's fake job list NAMES a Pro job (caj-si-asset-correlation) -- a label, never loaded
        $guarded += 'tests\pester\SIv3-JobFlowSetup.Tests.ps1|asset-correlation'
        # v3: the Risk Analysis CI-context test NAMES the CI-building job as a pipeline step (a label in test data, never loaded)
        $guarded += 'tests\pester\SIv3-RaCiContext.Tests.ps1|asset-correlation'
        # The guided install loads its Pro steps only after Test-Path finds them.
        # the free install's updater step asks only whether the package carries the update client (Test-Path, never loaded)
        $guarded += 'setup\_shared\SI-GuidedInstallData.ps1|SI-UpdaterInvardia.ps1'
        $guarded += 'setup\Install-SecurityInsight.ps1|SI-GuidedInstallPro.ps1'
        # #412: the profilers' full asset-metadata level loads the Pro publisher only after Test-Path finds it (and the Pro
        # licence allows it); the Community copy stays at the security level -- the source queries unchanged -- and says so.
        $guarded += 'engine\asset-profiling\shared\SI-FullAssetProperties.ps1|asset-properties'
        # ...and the job flow NAMES the retired asset-properties job (a step a stored pipeline loses) -- a label, never loaded.
        $guarded += 'engine\_shared\SI-JobFlow.ps1|asset-properties'
        # the retired-job test checks the guided install's Pro job list only after Test-Path finds it
        $guarded += 'tests\pester\SIv3-JobFlow.Tests.ps1|SI-GuidedInstallPro.ps1'
        # The telemetry contract NAMES every job id, the Pro ones included ('si-asset-properties') -- a label in a
        # closed list, never a path that is loaded.
        $guarded += 'engine\_shared\SI-Telemetry.ps1|asset-properties'
        $guarded += 'tests\pester\SIv3-ErrorClass.Tests.ps1|asset-properties'
        # The telemetry sender maps an engine NAME to its job id ('asset-cmdb' -> 'si-cmdb') -- labels, never a path loaded.
        foreach ($e in 'asset-correlation', 'asset-properties', 'asset-cmdb') { $guarded += "engine\_shared\SI-TelemetrySend.ps1|$e" }
        $guarded += 'tests\pester\SIv3-LicenseInstall.Tests.ps1|Set-SILicense.ps1'
        # #239: the licence request client installs through Set-SILicense.ps1 only after Test-Path finds it (a Community copy
        # reports that it cannot install), and names Request-SILicense.ps1 only in what it tells the admin to run.
        $guarded += 'engine\_shared\SI-LicenceRequest.ps1|Set-SILicense.ps1'
        $guarded += 'engine\_shared\SI-LicenceRequest.ps1|Request-SILicense.ps1'
        $guarded += 'diagnostics\_SIInstallDiagnostics.ps1|Request-SILicense.ps1'
        $guarded += 'tests\pester\SIv3-LicenceRequest.Tests.ps1|Set-SILicense.ps1'
        # ...and NAMES Request-SILicense.ps1 in a Describe title (the nested-script case it reproduces) -- a label, never loaded.
        $guarded += 'tests\pester\SIv3-LicenceRequest.Tests.ps1|Request-SILicense.ps1'
        # The rule-override test's SQL CMDB connector block runs only where Test-Path finds the Pro connector (skipped in a
        # Community copy); the free precedence blocks run everywhere.
        foreach ($e in 'asset-cmdb') { $guarded += "tests\pester\SIv3-CmdbRuleOverride.Tests.ps1|$e" }
        # The storage test checks the Pro guided install only where Test-Path finds it.
        $guarded += 'tests\pester\SIv3-StorageSharedKeyOff.Tests.ps1|SI-GuidedInstallPro.ps1'
        # #681 / #683: the option tests load the Pro install steps / read them only after Test-Path finds them
        $guarded += 'tests\pester\SIv3-PrivateNetwork.Tests.ps1|SI-GuidedInstallPro.ps1'
        $guarded += 'tests\pester\SIv3-CustomerKeys.Tests.ps1|SI-GuidedInstallPro.ps1'
        # The upgrade test names SI's retired feed tools only to assert they are gone (2026-10-06).
        $guarded += 'tests\pester\SIv3-ProUpgrade.Tests.ps1|Publish-SISourceArchive.ps1'
        $guarded += 'tests\pester\SIv3-ProUpgrade.Tests.ps1|Update-SISourceAccess.ps1'
        # #240: updates from Invardia are Pro. The updater loads its Invardia hook only after Test-Path finds it (and only when
        # SI_UPDATER_SOURCE is invardia), its installer refuses -Source invardia when Test-Path does not find it, and the
        # health check reads the update state only after Test-Path finds the client.
        $guarded += 'container\updater\Start-SIUpdater.ps1|SI-UpdaterInvardia.ps1'
        $guarded += 'setup\Install-SIUpdaterJob.ps1|SI-UpdaterInvardia.ps1'
        $guarded += 'diagnostics\_SIInstallDiagnostics.ps1|SI-InvardiaUpdate.ps1'
        # 2026-10-06 (SI's own feed retired, Invardia is the only Pro update source): the updater suites test the Invardia hook;
        # they are PrivateRepo-scoped (# SI-TestScope: PrivateRepo -- never run in a Community copy), and the own-schedule
        # wiring check that reads the hook is tagged PrivateRepo.
        $guarded += 'tests\pester\SIv3-Updater.Tests.ps1|SI-UpdaterInvardia.ps1'
        $guarded += 'tests\pester\SIv3-UpdateChannel.Tests.ps1|SI-UpdaterInvardia.ps1'
        $guarded += 'tests\pester\SIv3-UpdaterOwnSchedule.Tests.ps1|SI-UpdaterInvardia.ps1'
        # #275 R2: the CMDB refresh loads the Pro CMDB reader only for source 'pro-cmdb' (a Pro database is configured), and
        # only after Test-Path finds it -- a Community copy says it is not the Pro package. Never reached without a Pro database.
        $guarded += 'asset-profiling-providers\generic-cmdb\Refresh-CmdbCache.ps1|asset-cmdb'
        # ...and names the Pro migration script only in the warning it gives on that Pro-only path.
        $guarded += 'asset-profiling-providers\generic-cmdb\Refresh-CmdbCache.ps1|Import-SICmdbCsv.ps1'
        # #643: the report-scope suite checks the Pro vulnerability loop's tier reader only after Test-Path finds it
        $guarded += 'tests\pester\SIv3-ReportScopeHonest.Tests.ps1|asset-cmdb'
        # #724 (2): the portal-link suite checks the Pro close-loop and exemption mails only where Test-Path finds them
        $guarded += 'tests\pester\SIv3-InvardiaPortalLink.Tests.ps1|asset-cmdb'
        # #725: the workbook-export suite checks the Pro missing-jobs worker and the Pro settings catalog only where Test-Path finds them
        $guarded += 'tests\pester\SIv3-RaWorkbookExport.Tests.ps1|SI-MissingJobs.ps1'
        # #755: the retired-v2-scripts suite asserts a retired Pro doc (release\script-docs) is ABSENT, and reads the web app's
        $guarded += 'tests\pester\SIv3-RetiredV2SetupScripts.Tests.ps1|release\'
        # ---- 2026-10-18 (#915): engine/asset-cmdb and the governance engines are listed FILE BY FILE (the free data sync
        # needs four of asset-cmdb's helpers), so each Pro file is a term of its own. The infrastructure and the tests that
        # name them were already allowed under the folder term; each is named again under the file it names, same reason.
        foreach ($f in 'Bootstrap-ContainerAppJob.ps1', 'container\_shared\SI-ContainerConfig.ps1', 'tests\pester\SIv3-ContainerConfig.Tests.ps1') {
            foreach ($e in 'Invoke-SICmdb.ps1', 'Invoke-SIVulnLoop.ps1', 'Invoke-SICmdbSql.ps1', 'Invoke-SICloseLoopMail.ps1') { $guarded += "$f|$e" }
        }
        $guarded += 'asset-profiling-providers\generic-cmdb\Refresh-CmdbCache.ps1|SI-CmdbHome.ps1'
        $guarded += 'engine\asset-tagging\Invoke-SIAssetTaggingJob.ps1|SI-Connector.ps1'
        $guarded += 'engine\data-model\SI-CiGraph.ps1|SI-ServiceModel.ps1'
        # #903: ...and the ServiceNow output check (SI-SnowVerify.ps1), loaded the same way, only after Test-Path finds it
        foreach ($e in 'SI-Connector.ps1', 'SI-SnowImportSet.ps1', 'SI-ServiceNowClient.ps1', 'SI-SnowVerify.ps1') { $guarded += "engine\data-out\SI-DataOut.ps1|$e" }
        foreach ($e in 'SI-CmdbSqlSync.ps1') { $guarded += "tests\pester\SIv3-CmdbRuleOverride.Tests.ps1|$e" }
        foreach ($e in 'SI-CloseLoopMail.ps1', 'SI-ExemptionMail.ps1', 'Invoke-SICloseLoopMail.ps1') { $guarded += "tests\pester\SIv3-InvardiaPortalLink.Tests.ps1|$e" }
        # 2026-11-13: the mail-goes-once suite loads the Pro close-loop and exemption mails only where Test-Path finds them,
        # and skips their parts otherwise (a Community copy has neither file)
        # 2026-11-13: the What's new ships suite loads the vendor's release payload rules only where Test-Path finds them
        $guarded += 'tests\pester\SIv3-WhatsNewShips.Tests.ps1|SI-ReleasePayload.ps1'
        $guarded += 'tests\pester\SIv3-MailSendOnce.Tests.ps1|asset-cmdb'
        foreach ($e in 'SI-CloseLoopMail.ps1', 'SI-ExemptionMail.ps1', 'Invoke-SICloseLoopMail.ps1', 'SI-GovernanceMail.ps1') { $guarded += "tests\pester\SIv3-MailSendOnce.Tests.ps1|$e" }
        $guarded += 'tests\pester\SIv3-KqlError.Tests.ps1|Invoke-SIVulnLoop.ps1'
        # The close-loop helpers the free data sync, the asset properties and the database setup load SHIP -- since 3.1.73 from
        # engine\close-loop\_shared (no Pro term), so their loaders need no entry here any more.
        # #903: the update's ServiceNow data-out step loads the Pro connector rule only after Test-Path finds it (file-by-file term)
        $guarded += 'setup\Invoke-SIContainerUpdate.ps1|SI-Connector.ps1'
        # ...a held release's audit target is the text 'release/<run id>', never the release kit folder
        $guarded += 'engine\close-loop\_shared\SI-VulnRelease.ps1|release/'
        # The database layer and its setup NAME Pro things without loading them: the settings layer maps container job
        # names to engine folders (labels) and materialises the CMDB ownership map / service model under their file names
        # (read only where they exist); the grant catalog lists the Pro files the engine role covers (labels); the data
        # quality figures label their step 'asset-correlation' (the CI build job's name); the settings import runs the v2.2
        # CMDB migration and the connector store only after Test-Path finds them; the data tables' setup checks the SQL
        # CMDB connector's tables only after Test-Path finds its helper.
        foreach ($e in 'asset-cmdb') { $guarded += "engine\pro-settings\SI-ProSettings.ps1|$e" }
        foreach ($e in 'cmdb-source-ownership.locked.json', 'service-model.locked.json') { $guarded += "engine\pro-settings\SI-ProConfig.ps1|$e" }
        foreach ($e in 'asset-cmdb', 'SI-SnowTestPack.ps1', 'New-SIServiceNowTestPack.ps1', 'SI-Connector.ps1') { $guarded += "engine\pro-settings\SI-EngineGrants.ps1|$e" }
        $guarded += 'engine\pro-data\_shared\SI-DataQuality.ps1|asset-correlation'
        # 2026-10-27 (#750): the full asset properties (now Community) hold a large change through the SHIPPED release store
        # engine\close-loop\_shared\SI-VulnRelease.ps1 (3.1.73: no longer under a Pro folder, so no entry here)
        # ...and verification (now Community) runs the ServiceNow output check only after Test-Path finds it AND the licence
        # allows 'servicenow-connector' -- the Community copy has neither file
        foreach ($e in 'asset-cmdb', 'SI-SnowVerify.ps1', 'SI-Connector.ps1') { $guarded += "engine\verification\Invoke-SIVerification.ps1|$e" }
        # #750 (b): the Community update client tells the Pro package from the Community copy by Pro-only files -- Test-Path on
        # their names, never loaded (LICENSE-PRO and engine\pro-* ship in both since 2026-10-27, so they no longer tell them apart);
        # its test builds such trees in TestDrive
        foreach ($f in 'engine\_shared\SI-CommunityUpdate.ps1', 'tests\pester\SI-UpdateChannelClient.Tests.ps1') {
            foreach ($e in 'SI-GuidedInstallPro.ps1', 'SI-InvardiaUpdate.ps1', 'Invoke-SICmdb.ps1', 'asset-cmdb') { $guarded += "$f|$e" }
        }
        # ...the Community updater suite proves the Community path never loads the Pro Invardia hook (named, Test-Path only)
        $guarded += 'tests\pester\SIv3-UpdaterCommunity.Tests.ps1|SI-UpdaterInvardia.ps1'
        # ...and the updater re-states the Pro vulnerable-item hand-off view only where Test-Path finds the Pro file (a
        # Community install has neither the file nor the view's output: the step returns at once)
        foreach ($e in 'asset-cmdb', 'SI-VulnItemExtra.ps1') { $guarded += "container\updater\Start-SIUpdater.ps1|$e" }
        # ...and the Community edition suite runs its licence-record cases only where Test-Path finds the Pro install file
        $guarded += 'tests\pester\SIv3-CommunityEdition.Tests.ps1|SI-GuidedInstallPro.ps1'
        # ...and asserts the retired 2.2 hand-over folder (release\handover-2.2.x) is GONE -- named, never loaded
        $guarded += 'tests\pester\SIv3-CommunityEdition.Tests.ps1|release\'
        # the Retry-After suite checks the Community publisher's read-back, the launcher build's embedded files and the vendor job
        # image list only where Test-Path finds them (skipped in a Community copy)
        foreach ($e in 'Publish-SICommunityRelease.ps1', 'release\', 'vendor-jobs') { $guarded += "tests\pester\SIv3-UpdatesRetryAfter.Tests.ps1|$e" }
        foreach ($e in 'asset-cmdb', 'SI-Connector.ps1', 'Import-SICmdbCsv.ps1') { $guarded += "setup\Import-SIProSettings.ps1|$e" }
        foreach ($e in 'asset-cmdb', 'SI-CmdbSqlSync.ps1') { $guarded += "setup\Initialize-SIDataSql.ps1|$e" }
        # ---- framework PRO-COMMUNITY-SAME (owner 2026-11-11, #1207): the update's missing-jobs repair ships in both editions; its
        # catalog NAMES the paid engines' jobs and code files as Test-Path conditions (labels, never loaded). The mail job ships too:
        # it runs the paid department / governance / task mails and the ServiceNow checks only after Test-Path finds them (and the
        # licence allows them) -- a Community copy has neither file.
        foreach ($e in 'asset-cmdb', 'Invoke-SIVulnLoop.ps1', 'Invoke-SICmdb.ps1', 'Invoke-SICloseLoopMail.ps1') { $guarded += "setup\_shared\SI-MissingJobs.ps1|$e" }
        # 3.1.73: the mail outbox (Community) finds SecurityInsight Pro's mail job by Test-Path (Get-SIMailJobProPart) -- named, then run
        # only where it is; the mail job (engine\close-loop\Invoke-SIMailJob.ps1) runs it instead of its own outbox
        foreach ($e in 'asset-cmdb', 'Invoke-SICloseLoopMail.ps1') { $guarded += "engine\close-loop\_shared\SI-MailOutbox.ps1|$e" }
        # ...and the shared install file's engine job list (Get-SIInstallProEngines, both editions) NAMES the paid jobs (asset-cmdb,
        # asset-cmdb-sql) -- job names, never a load; a package without a paid engine's code ends that job with one line
        $guarded += 'setup\_shared\SI-GuidedInstallData.ps1|asset-cmdb'
        # 3.1.82 V1-PARITY-1: asset tagging's run-time v2.2 import check loads the Pro parity check and the connector store only
        # where Test-Path finds BOTH (no Pro database = no v2.2 import = no check) -- a Community copy skips it
        foreach ($e in 'asset-cmdb', 'SI-Connector.ps1') { $guarded += "engine\asset-tagging\AssetTagging.ps1|$e" }
        # 3.1.86 COMMUNITY-IMAGE-PATCH-2: the Community publish dispatch (Get-SICommunityPublishDispatch) NAMES the vendor command a
        # four-part Community patch is published with, as the text of its Command -- never loaded; the vendor runs it
        $guarded += 'setup\_shared\SI-ReleaseVersion.ps1|Release-SIImagePatch.ps1'
        foreach ($e in 'Invoke-SIDepartmentReport.ps1', 'Invoke-SIGovernanceMail.ps1', 'Invoke-SITaskDigest.ps1', 'SI-Connector.ps1', 'SI-SnowVerify.ps1') { $guarded += "engine\asset-cmdb\Invoke-SICloseLoopMail.ps1|$e" }
        $offenders = New-Object System.Collections.Generic.List[string]
        # -Include is silently ignored next to -LiteralPath on PS 5.1, so filter on the extension.
        Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' } | ForEach-Object {
            $rel = $_.FullName.Substring($script:SIRoot.Length + 1).Replace('/', '\')
            if (Test-SIExcluded $rel) { return }
            if ($_.FullName -match $skipDirs) { return }
            if ($rel -ieq 'tests\pester\SI-CommunityPayload.Tests.ps1') { return }
            $tokens = $null; $errs = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$tokens, [ref]$errs)
            # the stamped Community installer at the root (release\Update-SICommunityInstaller.ps1) carries copies of shipped
            # files as text ($__siLauncherFiles['<path>'] = @{ ...; Text = @'...'@ }): each of those files is scanned at its own
            # path above, and 'the stamped Community installer ships ...' below proves every one is a Community file -- so
            # only the launcher's own code is scanned here
            $isStamped = ($rel -ieq 'Install-SecurityInsight.ps1')
            foreach ($t in $tokens) {
                if ($t.Kind -eq 'Comment') { continue }
                if ($isStamped -and $t.Kind -eq 'HereStringLiteral' -and $t.Extent.StartScriptPosition.Line -match "^\`$__siLauncherFiles\['") { continue }
                if ($t.Kind -notin 'StringLiteral', 'StringExpandable', 'HereStringLiteral', 'HereStringExpandable', 'Generic') { continue }
                foreach ($term in $terms) {
                    if ($t.Text.IndexOf($term, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and "$rel|$term" -notin $guarded) {
                        $offenders.Add(('{0}:{1} -> {2}' -f $rel, $t.Extent.StartLineNumber, $term))
                    }
                }
            }
        }
        # joined on one line, so the message names every offender (an array's message shows only the first ten)
        (@($offenders) -join ' ;; ') | Should -BeNullOrEmpty -Because 'the Community edition does not contain these files'
    }
}

Describe 'the stamped Community installer is in the public payload, with Community code only' {

    It 'Install-SecurityInsight.ps1 at the root ships (no excludePaths entry strips it) and embeds only files the Community edition ships' {
        $p = Join-Path $script:SIRoot 'Install-SecurityInsight.ps1'
        Test-Path -LiteralPath $p -PathType Leaf | Should -BeTrue -Because 'the release zip carries the installer at its root (release\Update-SICommunityInstaller.ps1)'
        Test-SIExcluded 'Install-SecurityInsight.ps1' | Should -BeFalse -Because 'the public release zip must carry it'
        $keys = @([regex]::Matches([IO.File]::ReadAllText($p), "(?m)^\`$__siLauncherFiles\['(?<f>[^']+)'\] = ") | ForEach-Object { $_.Groups['f'].Value })
        $keys.Count | Should -BeGreaterThan 0 -Because 'it carries its sign-in and package check'
        @($keys | Where-Object { Test-SIExcluded $_ }) | Should -BeNullOrEmpty -Because 'the public installer carries no Pro file'
        foreach ($k in $keys) { Test-Path -LiteralPath (Join-Path $script:SIRoot $k) -PathType Leaf | Should -BeTrue -Because "$k must be a file of the tree" }
    }
}

Describe 'every free engine can actually be STARTED in the public copy (#167)' {

    It 'every launcher folder that is not a Pro path has a launcher.community-vm.ps1' {
        # Publish strips launcher.internal-*, so a free engine whose only launcher is internal-vm ships as
        # an engine nobody can start. That is how "Trend" came to be advertised for Community with no way
        # to run it (2026-09-30). Derived from the tree, not a hand-kept list, so the next engine counts.
        # Internal-only BY DECISION, each with the reason -- an entry here is a choice, not a gap:
        # (asset-tagging was the one exemption until #188 gave it a Community launcher, 2026-09-30.)
        # v3 (2026-10-08): the Community edition is container-hosted -- the CI build runs as the container job
        # caj-si-asset-correlation (Start-SIInContainer); the asset-properties job is retired (#412: the profilers publish
        # the full asset metadata themselves). Neither has a VM launcher to ship.
        $internalOnly = @{ 'asset-correlation' = 'container job caj-si-asset-correlation'; 'asset-properties' = 'retired (#412)' }
        $missing = @(Get-ChildItem -LiteralPath (Join-Path $script:SIRoot 'launcher') -Directory |
            Where-Object { $_.Name -notlike '_*' } |
            Where-Object { -not (Test-SIExcluded ('launcher/' + $_.Name)) } |
            Where-Object { -not $internalOnly.ContainsKey($_.Name) } |
            Where-Object { -not (Test-Path -LiteralPath (Join-Path $_.FullName 'launcher.community-vm.ps1')) } |
            ForEach-Object { $_.Name })
        $missing | Should -BeNullOrEmpty -Because "free engines with no Community launcher: $($missing -join ', ')"
    }
}

Describe 'the licence files match the edition split' {

    It 'publishes under PolyForm Shield 1.0.0 with the official terms and a Required Notice' {
        $script:Publish.license | Should -Be 'PolyForm-Shield-1.0.0'
        $lic = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'LICENSE')
        # \r?$: a Windows checkout (core.autocrlf) has CRLF, and (?m)$ does not match before \r.
        $lic | Should -Match '(?m)^# PolyForm Shield License 1\.0\.0\r?$'
        $lic | Should -Match '(?m)^Required Notice: Copyright'
        $lic | Should -Match 'Any purpose is a permitted purpose, except for providing any product that competes with the software'
        $lic | Should -Match '(?s)Pro components .* are NOT licensed under these terms'
    }

    It 'LICENSE-PRO ships and names every paid web page, every paid finding action and the MCP server that ship in the Community edition (owner 2026-10-27, #750 (5))' {
        Test-SIExcluded 'LICENSE-PRO' | Should -BeFalse -Because 'the public copy carries Pro components (the paid web pages), so it carries their terms'
        $pro = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'LICENSE-PRO')
        $part1 = ($pro -split 'PART 2')[0]
        $cs = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'pro-management\src\SI.Management.Web\Licensing\ProFeatures.cs')
        $pagesBlock = [regex]::Match($cs, '(?s)Pages\s*=\s*new Dictionary.*?\};').Value
        $actionsBlock = [regex]::Match($cs, '(?s)Actions\s*=\s*new Dictionary.*?\};').Value
        $pages = @([regex]::Matches($pagesBlock, '\["(/[^"]+)"\]') | ForEach-Object { $_.Groups[1].Value })
        $actions = @([regex]::Matches($actionsBlock, '\["([a-z-]+)"\]') | ForEach-Object { $_.Groups[1].Value })
        $pages.Count | Should -BeGreaterThan 10
        $actions.Count | Should -BeGreaterThan 3
        foreach ($p in $pages) { $part1 | Should -Match ('(?m)^\s+' + [regex]::Escape($p) + '\s*$') -Because "the paid page $p ships in the Community edition" }
        foreach ($a in $actions) { $part1 | Should -Match ('\b' + [regex]::Escape($a) + '\b') -Because "the paid action $a ships in the Community edition" }
        $part1 | Should -Match 'SI\.Management\.Mcp'
    }

    It 'LICENSE-PRO names every excluded Pro code/config path' {
        $pro = Get-Content -Raw -LiteralPath (Join-Path $script:SIRoot 'LICENSE-PRO')
        # a path is named by itself, or by the folder it is in (engine/asset-cmdb: one folder entry since 3.1.73)
        # (a vendored helper's own tests -- engine/_shared/vendor/<helper>/*.Tests.ps1, kept byte for byte, SHARED-METHOD-1 -- are
        #  tests, not Pro code: excluded from the public payload, never a LICENSE-PRO line, as tests/*)
        $named = { param([string]$Path) $parts = $Path -split '/'; for ($i = $parts.Count; $i -ge [Math]::Min(2, $parts.Count); $i--) { if ($pro.IndexOf(($parts[0..($i - 1)] -join '/'), [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }; $false }
        $missing = @($script:ProExclude | Where-Object { $_ -notlike 'docs/*' -and $_ -notlike 'tests/*' -and $_ -notlike 'engine/_shared/vendor/*/*.Tests.ps1' -and $_ -ne 'LICENSE-PRO' -and $_ -notin 'pro-management/tests', 'pro-management/SI.Management.sln', 'pro-management/docs-screens', 'pro-management/deploy/internal' } |
            Where-Object { -not (& $named $_) })
        $missing | Should -BeNullOrEmpty
    }
}

# ======================================================================================================================
# 3.1.73 THE PUBLIC PAYLOAD AS THE PUBLISH BUILDS IT. Until 3.1.72 engine/asset-cmdb was listed in excludePaths file by
# file and eight files there shipped on purpose (the data sync, the asset properties, the database setup and the mail job
# load them) -- while Invardia's publish recipe reads every published zip back against engine/asset-cmdb/** as NEVER
# PUBLIC. The shared helpers moved to engine/close-loop and engine/asset-cmdb became one folder entry. These two blocks
# hold both sides: (a) every never-public glob of the recipe is covered by excludePaths, read with the recipe's own glob
# rules; (b) the payload (tracked files minus excludePaths, built in a temp folder) loads only what it carries.
# ======================================================================================================================

Describe 'every never-public glob of Invardia''s publish recipe is covered by excludePaths (3.1.73)' {

    BeforeAll {
        # Invardia framework approval-steps, product securityinsight, neverPublic: the read-back of every published zip (PUB-6).
        $script:RecipeNeverPublic = @(
            'engine/asset-cmdb/**', 'engine/pro-data/**/Invoke-SIDepartmentReport*', 'engine/pro-data/**/*GovernanceMail*', 'engine/pro-data/**/*TaskDigest*',
            'setup/_shared/SI-GuidedInstallPro.ps1', 'setup/Set-SILicense.ps1', 'setup/Request-SILicense.ps1', 'docs/PRO.md', 'docs/screenshots/pro/**',
            'release/**', 'setup/Publish-SIRelease.ps1', 'setup/Publish-SICommunityRelease.ps1', 'setup/_shared/SI-InvardiaPublisher.ps1',
            'setup/_shared/SI-ReleaseGateProof.ps1', 'ops/**', 'pro-management/tests/**', 'SI.Management.sln', 'docs-screens/**', 'deploy/internal/**',
            'setup/_shared/si-identity-rights.json'
        )
        # The recipe's glob rules (Invardia packages/core approvalsteps.ts pathGlobMatch): no '/' = the NAME at any depth; with
        # '/' = from the payload root, '**' = any number of folders (none too); '*' = any run of characters in one name; case folded.
        function script:Test-SIRecipeName([string]$Glob, [string]$Name) {
            $Name.ToLowerInvariant() -match ('^' + ([regex]::Escape($Glob.ToLowerInvariant()) -replace '\\\*', '.*') + '$')
        }
        function script:Test-SIRecipeGlob([string]$Glob, [string]$Path) {
            $ps = $Path.Split('/')
            if (-not $Glob.Contains('/')) { return [bool](Test-SIRecipeName $Glob $ps[-1]) }
            $gs = $Glob.Split('/')
            $rec = $null
            $rec = {
                param([int]$i, [int]$j)
                if ($i -eq $gs.Count) { return ($j -eq $ps.Count) }
                if ($gs[$i] -eq '**') { for ($k = $j; $k -le $ps.Count; $k++) { if (& $rec ($i + 1) $k) { return $true } }; return $false }
                return (($j -lt $ps.Count) -and (Test-SIRecipeName $gs[$i] $ps[$j]) -and (& $rec ($i + 1) ($j + 1)))
            }
            [bool](& $rec 0 0)
        }
        function script:Get-SIRecipeLeaks([string[]]$Files, [string[]]$Exclude) {
            foreach ($f in $Files) {
                $g = @($script:RecipeNeverPublic | Where-Object { Test-SIRecipeGlob $_ $f } | Select-Object -First 1)
                if ($g.Count -and -not (Test-SIExcludedBy $f $Exclude)) { '{0} ({1})' -f $f, $g[0] }
            }
        }
        $script:Tracked = @(Get-SITrackedFiles)
    }

    It 'reads a glob the way the recipe does (controls)' {
        Test-SIRecipeGlob 'engine/asset-cmdb/**' 'engine/asset-cmdb/_shared/SI-Connector.ps1' | Should -BeTrue
        Test-SIRecipeGlob 'engine/asset-cmdb/**' 'engine/asset-cmdb/Invoke-SICmdb.ps1' | Should -BeTrue
        Test-SIRecipeGlob 'engine/asset-cmdb/**' 'Engine/Asset-CMDB/New.ps1' | Should -BeTrue -Because 'the recipe folds case'
        Test-SIRecipeGlob 'engine/asset-cmdb/**' 'engine/close-loop/_shared/SI-VulnDesired.ps1' | Should -BeFalse
        Test-SIRecipeGlob 'engine/asset-cmdb/**' 'engine/asset-cmdb2/x.ps1' | Should -BeFalse
        Test-SIRecipeGlob 'engine/pro-data/**/*TaskDigest*' 'engine/pro-data/Invoke-SITaskDigest.ps1' | Should -BeTrue -Because "'**' is also no folder"
        Test-SIRecipeGlob 'engine/pro-data/**/*TaskDigest*' 'engine/pro-data/_shared/SI-TaskDigest.ps1' | Should -BeTrue
        Test-SIRecipeGlob 'engine/pro-data/**/*TaskDigest*' 'engine/pro-data/_shared/SI-DataSync.ps1' | Should -BeFalse
        Test-SIRecipeGlob 'SI.Management.sln' 'pro-management/SI.Management.sln' | Should -BeTrue -Because "a glob without '/' is a NAME at any depth"
        Test-SIRecipeGlob 'release/**' 'setup/release/x.ps1' | Should -BeFalse -Because "a glob with '/' starts at the payload root"
    }

    It 'finds the tracked files, and engine/asset-cmdb/** names real files (the check is not vacuous)' {
        $script:Tracked.Count | Should -BeGreaterThan 500
        @($script:Tracked | Where-Object { Test-SIRecipeGlob 'engine/asset-cmdb/**' $_ }).Count | Should -BeGreaterThan 3
    }

    It 'no tracked file matches a never-public glob unless excludePaths excludes it' {
        $leaks = @(Get-SIRecipeLeaks -Files $script:Tracked -Exclude $script:Exclude)
        ($leaks -join ' ;; ') | Should -BeNullOrEmpty -Because 'the publish recipe reads the published zip back and stops the version on a never-public path'
    }

    It 'NEGATIVE CONTROL: without the engine/asset-cmdb folder entry, the same check finds the leak' {
        $without = @($script:Exclude | Where-Object { $_ -ne 'engine/asset-cmdb' })
        $leaks = @(Get-SIRecipeLeaks -Files @($script:Tracked | Where-Object { $_ -like 'engine/asset-cmdb/*' }) -Exclude $without)
        $leaks.Count | Should -BeGreaterThan 3
    }
}

Describe 'the public payload loads only what it carries (3.1.73)' {

    BeforeAll {
        # --- the payload, as the publish builds it: the tracked files minus excludePaths, copied to a folder of its own ---
        $script:Full = $script:SIRoot
        $script:PayRoot = Join-Path ([IO.Path]::GetTempPath()) ('si-payload-' + [guid]::NewGuid().ToString('n').Substring(0, 8))
        $script:PayFiles = @(Get-SITrackedFiles | Where-Object { -not (Test-SIExcludedBy $_ $script:Exclude) })
        foreach ($rel in $script:PayFiles) {
            $dst = Join-Path $script:PayRoot $rel
            $dir = Split-Path -Parent $dst
            if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Force -Path $dir) }
            [IO.File]::Copy((Join-Path $script:Full $rel), $dst, $true)
        }

        # --- the loads one file makes: every dot-source, with the literal path it names (static, AST) ---
        # per root: the .ps1 files by their lower-case file name
        $script:SIIndex = @{}
        function script:Get-SIPs1Index([string]$Root) {
            if (-not $script:SIIndex.ContainsKey($Root)) {
                $byLeaf = @{}
                Get-ChildItem -LiteralPath $Root -Recurse -File -Filter '*.ps1' |
                    Where-Object { $_.FullName -notmatch '[\\/](\.git|bin|obj|node_modules)[\\/]' } |
                    ForEach-Object {
                        $k = $_.Name.ToLowerInvariant()
                        if (-not $byLeaf.ContainsKey($k)) { $byLeaf[$k] = New-Object System.Collections.Generic.List[string] }
                        $byLeaf[$k].Add($_.FullName.Substring($Root.Length).TrimStart('\', '/').Replace('\', '/'))
                    }
                $script:SIIndex[$Root] = $byLeaf
            }
            $script:SIIndex[$Root]
        }
        function script:Resolve-SIPayloadLoad([string]$Root, [string]$From, [string[]]$Segments) {
            # the repo file a load names: its literal segments after the last '..', matched as a path TAIL; several = the one
            # nearest the loading file (the reading of tests\pester\_EntryPointLoads.ps1, without its PowerShell 7 calls)
            $parts = @(foreach ($s in $Segments) { foreach ($p in ($s -split '[\\/]')) { if ($p) { $p } } })
            $last = [Array]::LastIndexOf([string[]]$parts, '..')
            if ($last -ge 0) { $parts = @($parts | Select-Object -Skip ($last + 1)) }
            if (-not $parts.Count -or $parts[-1] -notlike '*.ps1') { return $null }
            $tail = ($parts -join '/').ToLowerInvariant()
            $idx = Get-SIPs1Index $Root
            $cand = $idx[$parts[-1].ToLowerInvariant()]
            $hits = @(if ($cand) { $cand | Where-Object { $_.ToLowerInvariant() -eq $tail -or $_.ToLowerInvariant().EndsWith('/' + $tail) } })
            if ($hits.Count -le 1) { return ($hits | Select-Object -First 1) }
            $dir = ($From -replace '/[^/]+$', '').ToLowerInvariant()
            $hits | Sort-Object { $h = $_.ToLowerInvariant(); $n = 0; while ($n -lt [Math]::Min($h.Length, $dir.Length) -and $h[$n] -eq $dir[$n]) { $n++ }; -$n } | Select-Object -First 1
        }
        $script:SILoads = @{}
        function script:Get-SIDotLoads([string]$Root, [string]$Rel) {
            $key = "$Root|$Rel"
            if (-not $script:SILoads.ContainsKey($key)) { $script:SILoads[$key] = @(Get-SIDotLoadsUncached -Root $Root -Rel $Rel) }
            $script:SILoads[$key]
        }
        function script:Get-SIDotLoadsUncached([string]$Root, [string]$Rel) {
            $tok = $null; $err = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Root $Rel), [ref]$tok, [ref]$err)
            $code = (([IO.File]::ReadAllText((Join-Path $Root $Rel)) -split "`r?`n") | Where-Object { $_ -notmatch '^\s*#' })
            $guardLines = @($code | Where-Object { $_ -match 'Test-Path|Exists\(' })
            $consts = { param($a) @($a.FindAll({ param($n) ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -ne [System.Management.Automation.Language.StringConstantType]::BareWord) -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true) | ForEach-Object { $_.Value }) }
            $dots = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot }, $true)
            foreach ($d in $dots) {
                $e = $d.CommandElements[0]
                $segs = @(& $consts $e); $var = ''
                if ($e -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    $var = $e.VariablePath.UserPath
                    if (-not ($segs | Where-Object { $_ -like '*.ps1' })) {
                        $asg = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -eq $var }, $true)
                        foreach ($a in $asg) { $s2 = @(& $consts $a.Right); if ($s2 | Where-Object { $_ -like '*.ps1' -or $_ -match 'asset-cmdb' }) { $segs = $s2; break } }
                    }
                }
                $i = -1; for ($k = $segs.Count - 1; $k -ge 0; $k--) { if ($segs[$k] -like '*.ps1') { $i = $k; break } }
                $named = if ($i -ge 0) { @($segs[0..$i]) } else { @($segs) }
                $leaf = if ($i -ge 0) { @($segs[$i] -split '[\\/]')[-1] } else { '' }
                # a load is GUARDED when it sits in an 'if' that asks Test-Path / File.Exists, or the file asks Test-Path /
                # Exists about the same file (its name or the variable that holds it). Get-Command is NOT a guard: it asks
                # whether a function is defined, not whether the file is there.
                $guarded = $false
                $p = $d.Parent
                while ($p) {
                    if ($p -is [System.Management.Automation.Language.IfStatementAst] -and @($p.Clauses | Where-Object { $_.Item1.Extent.Text -match 'Test-Path|Exists\(' }).Count) { $guarded = $true; break }
                    $p = $p.Parent
                }
                if (-not $guarded -and @($guardLines | Where-Object { ($leaf -and $_.IndexOf($leaf, [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($var -and $_ -match ('\$' + [regex]::Escape($var) + '\b')) }).Count) { $guarded = $true }
                [pscustomobject]@{
                    Line = $d.Extent.StartLineNumber; Named = $named; Leaf = $leaf; Guarded = $guarded
                    AssetCmdb = [bool](@($named | Where-Object { $_ -match '(^|[\\/])asset-cmdb([\\/]|$)' -or $_ -eq 'asset-cmdb' }).Count)
                    Target = $(if ($i -ge 0) { Resolve-SIPayloadLoad -Root $Root -From $Rel -Segments $named } else { $null })
                }
            }
        }
        function script:Get-SIPayloadClosure([string]$Root, [string]$Entry) {
            $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $order = New-Object System.Collections.Generic.List[string]
            $visit = $null
            $visit = { param($f) if (-not $seen.Add($f)) { return }; foreach ($l in @(Get-SIDotLoads -Root $Root -Rel $f)) { if ($l.Target -and $l.Target -ne $f) { & $visit $l.Target } }; $order.Add($f) }
            & $visit $Entry
            @($order)
        }
        # a function each moved close-loop helper defines
        $script:MovedFunctions = @('Get-SIReconcilePlan', 'Get-SIVulnRunHealthKql', 'Test-SIVulnSnapshotComplete', 'Read-SIVulnOutOfScopeKeys', 'Get-SIVulnFastType', 'New-SIVulnReleaseStore')
        # a fresh process dot-sources a file list in order (the job's shape) and reports each file and the functions defined
        $script:Loader = Join-Path ([IO.Path]::GetTempPath()) ('si-payload-loader-' + [guid]::NewGuid().ToString('n').Substring(0, 8) + '.ps1')
        [IO.File]::WriteAllText($script:Loader, @'
param([string]$__SIPLRoot, [string]$__SIPLList, [string]$__SIPLOut, [string]$__SIPLFunctions)
# the helpers are dot-sourced into THIS scope (the job's shape), so they may set any variable: the loader keeps its own in
# a constant it reads back, and writes one line per file AS IT GOES (a helper that ends the process still leaves its trail)
Set-Variable -Name __SIPL -Option Constant -Value ([pscustomobject]@{ Root = $__SIPLRoot; Out = $__SIPLOut; Functions = $__SIPLFunctions; Files = [IO.File]::ReadAllLines($__SIPLList) })
foreach ($__SIPLRel in $__SIPL.Files) {
    if (-not $__SIPLRel) { continue }
    $__SIPLItem = $__SIPLRel
    try { . (Join-Path $__SIPL.Root $__SIPLItem); $__SIPLLine = [pscustomobject]@{ Kind = 'file'; File = $__SIPLItem; Ok = $true; Error = '' } }
    catch { $__SIPLLine = [pscustomobject]@{ Kind = 'file'; File = $__SIPLItem; Ok = $false; Error = "$($_.Exception.Message)" } }
    [IO.File]::AppendAllText($__SIPL.Out, (ConvertTo-Json -Compress -InputObject $__SIPLLine) + "`n")
}
foreach ($__SIPLName in ($__SIPL.Functions -split ',')) {
    if (-not $__SIPLName) { continue }
    [IO.File]::AppendAllText($__SIPL.Out, (ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ Kind = 'function'; Name = $__SIPLName; Defined = [bool](Get-Command -Name $__SIPLName -CommandType Function -ErrorAction SilentlyContinue) })) + "`n")
}
[IO.File]::AppendAllText($__SIPL.Out, '{"Kind":"end"}' + "`n")
'@)
        function script:Invoke-SIPayloadLoad([string]$Root, [string[]]$Files) {
            $tag = [guid]::NewGuid().ToString('n').Substring(0, 8)
            $list = Join-Path ([IO.Path]::GetTempPath()) "si-payload-list-$tag.txt"; $out = Join-Path ([IO.Path]::GetTempPath()) "si-payload-out-$tag.json"
            [IO.File]::WriteAllLines($list, [string[]]$Files)
            $exe = (Get-Process -Id $PID).Path
            $said = @(& $exe -NoProfile -NonInteractive -File $script:Loader -__SIPLRoot $Root -__SIPLList $list -__SIPLOut $out -__SIPLFunctions ($script:MovedFunctions -join ',') 2>&1 | ForEach-Object { "$_" })
            try {
                $lines = @(if (Test-Path -LiteralPath $out) { [IO.File]::ReadAllLines($out) | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json } })
                [pscustomobject]@{
                    Files = @($lines | Where-Object Kind -eq 'file'); Functions = @($lines | Where-Object Kind -eq 'function')
                    Ended = [bool](@($lines | Where-Object Kind -eq 'end').Count)
                    Said = (@($said | Select-Object -Last 15) -join ' | ')
                }
            } finally { Remove-Item -LiteralPath $list, $out -Force -ErrorAction SilentlyContinue }
        }
    }
    AfterAll {
        if ($script:PayRoot -and (Test-Path -LiteralPath $script:PayRoot)) { Remove-Item -LiteralPath $script:PayRoot -Recurse -Force -ErrorAction SilentlyContinue }
        if ($script:Loader) { Remove-Item -LiteralPath $script:Loader -Force -ErrorAction SilentlyContinue }
    }

    It 'the payload is built: it carries the close-loop helpers and nothing of engine/asset-cmdb (the close-loop mail included)' {
        $script:PayFiles.Count | Should -BeGreaterThan 500
        Test-Path -LiteralPath (Join-Path $script:PayRoot 'engine/asset-cmdb') | Should -BeFalse
        foreach ($f in 'engine/close-loop/_shared/SI-VulnDesired.ps1', 'engine/close-loop/_shared/SI-VulnFast.ps1',
                       'engine/close-loop/_shared/SI-VulnRelease.ps1', 'engine/close-loop/_shared/SI-VulnTarget.ps1', 'engine/close-loop/_shared/SI-ReconcileGuards.ps1',
                       'engine/close-loop/Invoke-SIMailJob.ps1', 'engine/close-loop/_shared/SI-MailOutbox.ps1', 'engine/close-loop/_shared/SI-MailSendFrame.ps1') {
            Test-Path -LiteralPath (Join-Path $script:PayRoot $f) -PathType Leaf | Should -BeTrue -Because "$f ships in both editions"
        }
    }

    It 'the mail job: the payload SENDS the outbox (the test mail, a stubbed sender) from Community files only, and skips the Pro close-loop mail in one line' {
        # Invardia 3.1.73: the outbox (sign-in, test, management summary and exemption mails) is Community (engine\close-loop); the
        # close-loop's daily mail and the exemption planning are Pro (engine\asset-cmdb, rule of 2026-10-03)
        $exe = (Get-Process -Id $PID).Path
        $probe = Join-Path ([IO.Path]::GetTempPath()) ('si-payload-outbox-' + [guid]::NewGuid().ToString('n').Substring(0, 8) + '.ps1')
        [IO.File]::WriteAllText($probe, @'
param([string]$__SIPORoot)
. (Join-Path $__SIPORoot 'engine/close-loop/_shared/SI-MailSendFrame.ps1')
. (Join-Path $__SIPORoot 'engine/close-loop/_shared/SI-MailOutbox.ps1')
$__SIPOWrites = New-Object System.Collections.Generic.List[string]
$__SIPOSent = New-Object System.Collections.Generic.List[string]
$fake = {
    param([string]$sql, $p, [string]$mode)
    if ($mode -eq 'scalar') { return 1 }   # the claim: claimed
    if ($mode -eq 'nonquery') { $__SIPOWrites.Add($sql + ' #' + [string]$p['MailId']); return 1 }
    if ($sql -like 'SELECT CASE WHEN OBJECT_ID*') { return , @([pscustomobject]@{ Ready = 1 }) }
    if ($sql -like "IF OBJECT_ID(N'cfg.SignInMail')*") { return , @([pscustomobject]@{ MailId = 7; Kind = 'mail-test'; ToList = 'admin@contoso.example'; Subject = 'SecurityInsight: test mail'; BodyHtml = '<p>test</p>'; Attempts = 0 }) }
    return , @()
}.GetNewClosure()
$send = { param([string[]]$to, [string]$subject, [string]$html, [bool]$noPdf = $false, [string[]]$attachments = @()) $__SIPOSent.Add(($to -join ';') + '|' + $subject + '|nopdf=' + $noPdf) }.GetNewClosure()
$r = Invoke-SIExemptionMailCore -Globals @{ SI_ProSqlServer = 'sql.contoso.example'; SI_ProSqlDatabase = 'si' } -NewInvoke { param($s, $d) $fake }.GetNewClosure() -Send $send -NoPlan -Log { param($l, $m) }
$files = @(Get-ChildItem function: | ForEach-Object { $_.ScriptBlock.File } | Where-Object { $_ } | Sort-Object -Unique)
ConvertTo-Json -Compress -Depth 4 -InputObject ([pscustomobject]@{ Sent = $r.Sent; Failed = $r.Failed; Mails = @($__SIPOSent); Marked = [bool](@($__SIPOWrites | Where-Object { $_ -like 'UPDATE cfg.SignInMail SET SentAt*#7' }).Count); Files = $files; ProPart = (Get-SIMailJobProPart -Root $__SIPORoot) })
'@)
        try {
            $pay = @(& $exe -NoProfile -NonInteractive -File $probe -__SIPORoot $script:PayRoot 2>&1 | ForEach-Object { "$_" })
            $full = @(& $exe -NoProfile -NonInteractive -File $probe -__SIPORoot $script:Full 2>&1 | ForEach-Object { "$_" })
        } finally { Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue }
        $p = ($pay | Where-Object { $_ -like '{*' } | Select-Object -Last 1) | ConvertFrom-Json
        $f = ($full | Where-Object { $_ -like '{*' } | Select-Object -Last 1) | ConvertFrom-Json
        $p | Should -Not -BeNullOrEmpty -Because ('the payload''s outbox answered: ' + ($pay -join ' | '))
        $p.Sent | Should -Be 1; $p.Failed | Should -Be 0
        @($p.Mails) | Should -Be @('admin@contoso.example|SecurityInsight: test mail|nopdf=False') -Because 'the test mail goes out, with its PDF copy'
        $p.Marked | Should -BeTrue -Because 'a sent mail is marked sent (it goes once)'
        @($p.Files | Where-Object { $_ -match '[\\/]asset-cmdb[\\/]' }) | Should -BeNullOrEmpty -Because 'the outbox loads no Pro file'
        $p.ProPart | Should -BeNullOrEmpty -Because 'the payload carries no Pro mail job'
        # the full tree: the same outbox, and the Pro mail job is there to run both parts
        $f.Sent | Should -Be 1
        $f.ProPart | Should -Match '[\\/]engine[\\/]asset-cmdb[\\/]Invoke-SICloseLoopMail\.ps1$'

        # the payload's mail JOB end to end (no database, mail not set up): the skip line and a clean exit; the dispatch starts it
        $job = Join-Path $script:PayRoot 'engine/close-loop/Invoke-SIMailJob.ps1'
        $out = @(& $exe -NoProfile -NonInteractive -File $job 2>&1 | ForEach-Object { "$_" })
        $LASTEXITCODE | Should -Be 0 -Because ('the job ends cleanly: ' + ($out -join ' | '))
        ($out -join "`n") | Should -Match ([regex]::Escape('close-loop mail is a Pro feature - skipped'))
        ($out -join "`n") | Should -Match 'the mail outbox'
        $src = [IO.File]::ReadAllText($job)
        $src.IndexOf('if ($proJob) { & $proJob @PSBoundParameters; return }') | Should -BeGreaterThan 0
        $src.IndexOf('if ($proJob) { & $proJob @PSBoundParameters; return }') | Should -BeLessThan $src.IndexOf('Invoke-SIExemptionMailCore') -Because 'with the Pro job the outbox is sent ONCE, by it'
        $exe2 = (Get-Process -Id $PID).Path
        $d = @(& $exe2 -NoProfile -NonInteractive -Command ". '$((Join-Path $script:PayRoot 'container/_shared/SI-ContainerConfig.ps1').Replace("'", "''"))'; (Get-SIContainerEngineDispatch -Engine 'close-loop-mail').Script" 2>&1 | ForEach-Object { "$_" })
        $d[-1] | Should -Be 'engine/close-loop/Invoke-SIMailJob.ps1'
        Test-Path -LiteralPath (Join-Path $script:PayRoot $d[-1]) -PathType Leaf | Should -BeTrue
        [IO.File]::ReadAllText((Join-Path $script:PayRoot 'Bootstrap-ContainerAppJob.ps1')) | Should -Match ([regex]::Escape("if (Test-Path -LiteralPath (Join-Path `$PSScriptRoot 'engine\close-loop\Invoke-SIMailJob.ps1')) { `$Engines += 'close-loop-mail' }"))
    }

    It 'no shipped PowerShell file dot-sources a path under engine/asset-cmdb without asking Test-Path / File.Exists first' {
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($rel in @($script:PayFiles | Where-Object { $_ -like '*.ps1' -or $_ -like '*.psm1' })) {
            foreach ($l in @(Get-SIDotLoads -Root $script:Full -Rel $rel)) {
                if ($l.AssetCmdb -and -not $l.Guarded) { $bad.Add(('{0}:{1} -> {2}' -f $rel, $l.Line, ($l.Named -join ' | '))) }
            }
        }
        (@($bad) -join ' ;; ') | Should -BeNullOrEmpty -Because 'engine/asset-cmdb is not in the public payload: an unguarded load of it fails every Community install'
    }

    It 'no shipped PowerShell file dot-sources a Pro file (one the payload does not carry) without asking Test-Path / File.Exists first' {
        $bad = New-Object System.Collections.Generic.List[string]
        # the product code (tests\ is the job of 'no free file loads a Pro file' above: a shipped test checks a Pro file only where
        # Test-Path finds it, and a fixture's frozen copies name each other by file name -- not loads a Community install makes)
        foreach ($rel in @($script:PayFiles | Where-Object { ($_ -like '*.ps1' -or $_ -like '*.psm1') -and $_ -notlike 'tests/*' })) {
            foreach ($l in @(Get-SIDotLoads -Root $script:Full -Rel $rel)) {
                if (-not $l.Target -or $l.Guarded) { continue }
                if (Test-SIExcludedBy $l.Target $script:Exclude) { $bad.Add(('{0}:{1} -> {2}' -f $rel, $l.Line, $l.Target)) }
            }
        }
        (@($bad) -join ' ;; ') | Should -BeNullOrEmpty -Because 'a load of a file the payload does not carry fails every Community install'
    }

    It 'the load chain of <_> in the payload is the same as in the full tree, and carries the moved helpers' -ForEach @('engine/pro-data/Invoke-SIDataSync.ps1', 'engine/asset-properties/Invoke-SIAssetProperties.ps1') {
        $entry = $_
        $pay = @(Get-SIPayloadClosure -Root $script:PayRoot -Entry $entry)
        # what the job loads UNCONDITIONALLY in the private tree: from the entry point, only the loads that do not ask Test-Path /
        # File.Exists first (a guarded load is a Pro extra the Community copy goes on without) -- every one must ship
        $need = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $todo = New-Object System.Collections.Generic.Queue[string]; $todo.Enqueue($_); [void]$need.Add($_)
        while ($todo.Count) { $c = $todo.Dequeue(); foreach ($l in @(Get-SIDotLoads -Root $script:Full -Rel $c)) { if ($l.Target -and -not $l.Guarded -and $need.Add($l.Target)) { $todo.Enqueue($l.Target) } } }
        $need.Count | Should -BeGreaterThan 1
        @($need | Where-Object { $script:PayFiles -notcontains $_ } | Sort-Object) -join ', ' | Should -BeNullOrEmpty -Because 'every file the job loads unconditionally in the private tree ships in the payload'
        @($need | Where-Object { $pay -notcontains $_ } | Sort-Object) -join ', ' | Should -BeNullOrEmpty -Because 'the payload''s own load chain reaches every one of them'
        $want = if ($_ -like '*DataSync*') { @('engine/close-loop/_shared/SI-VulnDesired.ps1', 'engine/close-loop/_shared/SI-VulnFast.ps1', 'engine/close-loop/_shared/SI-ReconcileGuards.ps1') } else { @('engine/close-loop/_shared/SI-VulnRelease.ps1') }
        foreach ($w in $want) { $pay | Should -Contain $w }
    }

    It 'every file of the load chain of <_> parses, and dot-sourcing them from the payload works as from the full tree' -ForEach @('engine/pro-data/Invoke-SIDataSync.ps1', 'engine/asset-properties/Invoke-SIAssetProperties.ps1') {
        $entry = $_
        $chain = @(Get-SIPayloadClosure -Root $script:PayRoot -Entry $entry)
        foreach ($c in $chain) {
            $tok = $null; $err = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:PayRoot $c), [ref]$tok, [ref]$err)
            @($err).Count | Should -Be 0 -Because "$c must parse"
        }
        # the helpers only (dependencies first; the entry point itself would run the job)
        $helpers = @($chain | Where-Object { $_ -ne $entry })
        $helpers.Count | Should -BeGreaterThan 0
        $pay = Invoke-SIPayloadLoad -Root $script:PayRoot -Files $helpers
        $full = Invoke-SIPayloadLoad -Root $script:Full -Files $helpers
        $full.Ended | Should -BeTrue -Because "the loader ends on the full tree (it said: $($full.Said); last file: $(@($full.Files)[-1].File))"
        $pay.Ended | Should -BeTrue -Because "the loader ends on the payload (it said: $($pay.Said); last file: $(@($pay.Files)[-1].File))"
        @($pay.Files).Count | Should -Be $helpers.Count -Because 'the loader reports every file'
        $okFull = @($full.Files | Where-Object Ok | ForEach-Object File)
        $okFull.Count | Should -BeGreaterThan 0
        $failPay = @($pay.Files | Where-Object { -not $_.Ok -and $okFull -contains $_.File } | ForEach-Object { '{0}: {1}' -f $_.File, $_.Error })
        ($failPay -join ' ;; ') | Should -BeNullOrEmpty -Because 'a helper that loads from the private tree must load from the public payload'
        @($pay.Files | Where-Object { -not $_.Ok -and "$($_.Error)" -match 'asset-cmdb' } | ForEach-Object File) | Should -BeNullOrEmpty
        foreach ($fn in @($full.Functions | Where-Object Defined | ForEach-Object Name)) {
            @($pay.Functions | Where-Object { $_.Name -eq $fn -and $_.Defined }).Count | Should -Be 1 -Because "$fn (a moved close-loop helper) is defined from the payload as from the full tree"
        }
        @($pay.Functions | Where-Object Defined).Count | Should -BeGreaterThan 0
    }
}
