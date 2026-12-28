#Requires -Version 5.1
<#
    SecurityInsight -- THE ONE SEAM FOR PRO PARTS (framework PUB-6 v2 point 3, 3.1.92).

    ONE CODEBASE, TWO PAYLOADS: the Community copy carries no Pro path (solution.publish.json excludePaths). Free code that uses
    a Pro part when it is there -- a paid engine's helper, the Pro install steps, the licence tools, the release kit a test
    reads -- names it ONLY through this file, by a KEY:
        Get-SIProPartPath -Root <SecurityInsight folder> -Name <key>   the full path when the part IS there, else ''
                                                                     (the Test-Path guard every caller needs, in one place)
        Join-SIProPartPath -Root <folder> -Name <key>                  the full path whether or not it is there (a message,
                                                                     a plan that says what it would load)
        Get-SIProPartRelative -Name <key> [-Windows]                   the part's path relative to the SecurityInsight folder
                                                                     ('/' or '\'), as data: a job's script, a text for the admin
        Get-SIProPartLeaf -Name <key>                                  its file name
    So the payload gate (tests\pester\SI-CommunityPayload.Tests.ps1) allows Pro names in THIS file and no free file names a
    Pro file in code. An unknown key THROWS (a typo is never a silent "not there").

    This file SHIPS in both editions: it names Pro paths as data and loads nothing. The table is a literal inside the function
    (no $script: state: callers dot-source it from functions of other scripts). PowerShell 5.1 + 7. No modules.
#>

function Get-SIProPartTable {
    <# PURE. Every Pro part free code uses: key -> path relative to the SecurityInsight folder ('/'). #>
    [ordered]@{
        # the paid CMDB / ServiceNow engines (engine/asset-cmdb, one Pro folder since 3.1.73) and the helpers free code uses
        'cmdb.folder'            = 'engine/asset-cmdb'
        'cmdb.run'               = 'engine/asset-cmdb/Invoke-SICmdb.ps1'
        'cmdb.vulnloop'          = 'engine/asset-cmdb/Invoke-SIVulnLoop.ps1'
        'cmdb.sql'               = 'engine/asset-cmdb/Invoke-SICmdbSql.ps1'
        'cmdb.closeloopmail'     = 'engine/asset-cmdb/Invoke-SICloseLoopMail.ps1'
        'cmdb.connector'         = 'engine/asset-cmdb/_shared/SI-Connector.ps1'
        'cmdb.home'              = 'engine/asset-cmdb/_shared/SI-CmdbHome.ps1'
        'cmdb.sqlsync'           = 'engine/asset-cmdb/_shared/SI-CmdbSqlSync.ps1'
        'cmdb.servicemodel'      = 'engine/asset-cmdb/_shared/SI-ServiceModel.ps1'
        'cmdb.vulnitemextra'     = 'engine/asset-cmdb/_shared/SI-VulnItemExtra.ps1'
        'cmdb.closeloopmaillib'  = 'engine/asset-cmdb/_shared/SI-CloseLoopMail.ps1'
        'cmdb.exemptionmail'     = 'engine/asset-cmdb/_shared/SI-ExemptionMail.ps1'
        'snow.client'            = 'engine/asset-cmdb/_shared/SI-ServiceNowClient.ps1'
        'snow.importset'         = 'engine/asset-cmdb/_shared/SI-SnowImportSet.ps1'
        'snow.verify'            = 'engine/asset-cmdb/_shared/SI-SnowVerify.ps1'
        'snow.testpack'          = 'engine/asset-cmdb/_shared/SI-SnowTestPack.ps1'
        'snow.testpacktool'      = 'setup/New-SIServiceNowTestPack.ps1'
        'snow.credential'        = 'setup/Set-SIServiceNowCredential.ps1'
        'cmdb.importcsv'         = 'setup/Import-SICmdbCsv.ps1'
        'cmdb.matchrate'         = 'diagnostics/Measure-SICmdbMatchRate.ps1'
        'cmdb.ownershipmap'      = 'config/cmdb-source-ownership.locked.json'
        'cmdb.servicemodelmap'   = 'config/service-model.locked.json'
        # the paid governance mails
        'governance.mail'        = 'engine/pro-data/_shared/SI-GovernanceMail.ps1'
        # the licence tools (Pro tooling; the Community edition never consults a licence)
        'licence.set'            = 'setup/Set-SILicense.ps1'
        'licence.request'        = 'setup/Request-SILicense.ps1'
        # the Pro install steps
        'install.pro'            = 'setup/_shared/SI-GuidedInstallPro.ps1'
        # the approved rights list (SEC-CHANGE-1 point 3 / RIGHTS-1.8: the removal check and the live-rights read, data only)
        'rights.list'            = 'setup/_shared/si-identity-rights.json'
        # the web app's own tests (never in any install; #1755's guard skips them)
        'web.tests'              = 'pro-management/tests'
        # the nightly run's measured seconds (beside the suites, vendor only; the quick gate reads them where they are)
        'tests.nightlyseconds'   = 'tests/pester/suite-durations.nightly.json'
        # the vendor's release kit and tools (never in any install; free TESTS read them only where they are)
        'release.kit'            = 'release'
        'release.productinfo'    = 'release/product-info'
        'release.supportscripts' = 'release/Build-SISupportScripts.ps1'
        'release.payload'        = 'setup/_shared/SI-ReleasePayload.ps1'
        'release.communitypublish' = 'setup/Publish-SICommunityRelease.ps1'
        'ops.reportcert'         = 'ops/report-certification'
        'vendor.jobdeploy'       = 'vendor/jobs/SI-VendorJobDeploy.ps1'
    }
}

function Get-SIProPartRelative {
    <# PURE. The part -Name's path relative to the SecurityInsight folder ('/'; -Windows: '\'). THROWS on an unknown key. #>
    param([Parameter(Mandatory)][string]$Name, [switch]$Windows)
    $t = Get-SIProPartTable
    if (-not $t.Contains($Name)) { throw ("unknown Pro part '{0}' (engine/_shared/SI-ProParts.ps1 Get-SIProPartTable)" -f $Name) }
    $r = [string]$t[$Name]
    if ($Windows) { $r.Replace('/', '\') } else { $r }
}

function Get-SIProPartLeaf {
    <# PURE. The part's file (or folder) name. #>
    param([Parameter(Mandatory)][string]$Name)
    ((Get-SIProPartRelative -Name $Name) -split '/')[-1]
}

function Join-SIProPartPath {
    <# PURE. The part's full path under -Root, whether or not it is there. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Root, [Parameter(Mandatory)][string]$Name)
    [IO.Path]::Combine($Root, ((Get-SIProPartRelative -Name $Name) -replace '/', [string][IO.Path]::DirectorySeparatorChar))
}

function Get-SIProPartPath {
    <# The part's full path under -Root when it IS there (file or folder), else '' -- the Community copy has none. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Root, [Parameter(Mandatory)][string]$Name)
    if (-not "$Root".Trim()) { return '' }
    $p = Join-SIProPartPath -Root $Root -Name $Name
    if (Test-Path -LiteralPath $p) { $p } else { '' }
}
