#Requires -Version 7.0
<#
    Builds the settings move's REAL-SHAPE fixtures (DATA-SI3-B004 review 3.1.112: "build the move's fixtures from a REAL 3.1.111
    install's job env"). Run by hand when the inputs change; the outputs are committed next to it. Never run by a test.

    INPUT 1  internal-3111-shapes.json -- one read-only Support-app session at the internal install (2026-12-23), an ARM GET of
             every job's template: the job names, every env NAME, and the value's SHAPE only (flag:on, int:len3, guid, sqlhost,
             name:len12, json:[, secretRef, ...). Never a value, never a secret (a few routing words: SI_ENGINE, SI_ROLE,
             SI_UPDATER_SOURCE are kept as the word).
    INPUT 2  the 3.1.111 WRITERS at 8bdb579684 (git show): the guided install's config block (setup\_shared\SI-GuidedInstall.ps1
             Update-SIInstallConfigFile + setup\_shared\SI-GuidedInstallData.ps1 Get-SIInstallProConfigSettings -- every name
             it writes reaches every engine job as SI_CFG_<name> through Bootstrap) and setup\Install-SIUpdaterJob.ps1's $envArgs.
             Every name below is checked to be IN that code -- the generator stops when one is not.

    OUTPUT   internal-3111-jobs.json   the 20 internal jobs, synthetic values of the recorded shapes (a catalog setting gets its
                                       shipped default where it has one, so a value never fails the catalog by accident)
             guided-3111-community-jobs.json  a Community guided install made by 3.1.111 with "Connect to Invardia" = yes:
                                       the internal engine jobs' platform names + the guided-install block, and the updater
                                       job exactly as Install-SIUpdaterJob -Source community -UseManagedIdentity writes it
                                       (NO consent variable on the updater: 3.1.111 never wrote one)
#>
param([string]$Base = '8bdb579684')
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$siRoot = (Resolve-Path (Join-Path $here '..\..\..')).ProviderPath
$repo = (Resolve-Path (Join-Path $siRoot '..\..')).ProviderPath
$cat = @{}; foreach ($s in @((Get-Content -Raw (Join-Path $siRoot 'config\settings.catalog.locked.json') | ConvertFrom-Json).settings)) { $cat[[string]$s.name] = $s }
$shapes = Get-Content -Raw (Join-Path $here 'internal-3111-shapes.json') | ConvertFrom-Json

$n = 0
$memo = @{}
# ONE value per (name, shape): Bootstrap copied the same config file onto every job, so the same name with the same shape is the
# same value on every job (a value made up per job would invent a difference the install never had)
function Get-SyntheticValue([string]$Name, [string]$Shape) {
    $key = "$Name|$Shape"
    if (-not $script:memo.ContainsKey($key)) { $script:memo[$key] = Get-SyntheticValueNew -Name $Name -Shape $Shape }
    $script:memo[$key]
}
function Get-SyntheticValueNew([string]$Name, [string]$Shape) {
    $script:n++
    $k = $Name -replace '^SI_CFG_', ''
    # the names the move decides on, as a real install carries them
    $known = @{ SI_ProSqlServer = 'server.database.windows.net'; SI_ProSqlDatabase = 'sqldb-si-pro'; SI_LedgerSqlServer = 'server.database.windows.net'
                SI_LedgerDatabase = 'sqldb-si-identity'; SI_VulnSync_SqlServer = 'server.database.windows.net'; SI_VulnSync_SqlDatabase = 'sqldb-si-pro'
                SI_VulnSync_Target = 'Sql'; SI_KeyVaultName = 'kv-si-example'; SI_UPDATER_PRO_SQL_SERVER = 'server.database.windows.net'
                SI_UPDATER_PRO_SQL_DATABASE = 'sqldb-si-pro'; SI_UPDATER_KEY_VAULT = 'kv-si-example'; SI_UPDATER_RESOURCE_GROUP = 'rg-si-example'; SI_UPDATER_ACR = 'acrsiexample'
                SI_UPDATER_RING = '0'; SI_UPDATER_WEB_APP = 'ca-si-management'; SI_UPDATER_AUTH = 'ManagedIdentity'; SI_Updater_BuiltInAuth = 'false'
                # DATA-SI3-043: one install, one place -- Bootstrap sets SI_FLOW_* and SI_JOBS_* from the same subscription
                SI_FLOW_SUBSCRIPTIONID = '00000000-0000-0000-0000-000000000106'; SI_JOBS_SUBSCRIPTIONID = '00000000-0000-0000-0000-000000000106' }
    if ($known.ContainsKey($k)) { return $known[$k] }
    if ($Name -like 'SI_CFG_*' -and $cat.ContainsKey($k) -and $null -ne $cat[$k].default -and $Shape -notin 'empty', 'null') {
        $d = $cat[$k].default
        if ($d -is [bool]) { return $(if ($Shape -match '^flag:(.*)$') { $Matches[1] } elseif ($d) { 'true' } else { 'false' }) }
        if ($d -is [array] -or $d -is [System.Collections.IList]) { return (ConvertTo-Json -InputObject @($d) -Compress) }
        if ($d -is [System.Management.Automation.PSCustomObject]) { return (ConvertTo-Json -InputObject $d -Compress -Depth 8) }
        return [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $d)
    }
    # a catalog setting without a shipped default: a value of its TYPE (a made-up value of the wrong type would invent a hold
    # the install never has)
    if ($Name -like 'SI_CFG_*' -and $cat.ContainsKey($k) -and $Shape -notin 'empty', 'null') {
        $s = $cat[$k]
        switch ([string]$s.type) {
            'bool'   { return $(if ($Shape -match '^flag:(.*)$') { $Matches[1] } else { 'false' }) }
            'enum'   { $vs = @($s.values); $len = if ($Shape -match 'len(\d+)$') { [int]$Matches[1] } else { 0 }; $m = @($vs | Where-Object { "$_".Length -eq $len }); return [string]$(if ($m.Count) { $m[0] } else { $vs[0] }) }
            'int'    { $mn = if ($s.PSObject.Properties['min'] -and $null -ne $s.min) { [int64]$s.min } else { 1 }; return [string]([Math]::Max($mn, 1)) }
            'number' { return '1' }
            'list'   { if ($Shape -eq 'json:[') { return '[]' }; if ($k -match '(?i)(To|Mail|From|User|Recipients?)$') { return 'someone@example.com' }; return 'item' }
            default  { if ($k -match '(?i)(To|Mail|From|User)$') { return 'someone@example.com' } }
        }
    }
    switch -Regex ($Shape) {
        '^word:(.*)$'   { return $Matches[1] }
        '^flag:(.*)$'   { return $Matches[1] }
        '^int:len(\d+)$' { return ('1' + ('0' * ([int]$Matches[1] - 1))) }
        '^guid$'        { return ('00000000-0000-0000-0000-{0:D12}' -f $script:n) }
        '^sqlhost$'     { return 'server.database.windows.net' }
        '^armid$'       { return '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-si-example/providers/Microsoft.OperationalInsights/workspaces/law-si-example' }
        '^url$'         { return 'https://example.invalid/si' }
        '^time$'        { return '23:30' }
        '^version$'     { return '3.1.111' }
        '^json:\[$'     { return '[]' }
        '^json:\{$'     { return '{}' }
        '^comma-list$'  { return 'a,b' }
        '^name:len(\d+)$' { $l = [int]$Matches[1]; return ('n' + ('x' * [Math]::Max(0, $l - 1))) }
        '^text:len(\d+)$' { return ('text value ' + $script:n) }
        '^(empty|null)$' { return '' }
        default { return 'x' }
    }
}

function ConvertTo-FixtureJob($j, [string]$LoginServer = 'acrsiexample.azurecr.io') {
    $isUpd = $j.name -eq 'caj-si-updater'
    $conts = foreach ($c in @($j.containers)) {
        $env = foreach ($e in @($c.env)) {
            if ($e.shape -eq 'secretRef') { [ordered]@{ name = $e.name; secretRef = ($e.name.ToLowerInvariant() -replace '_', '-') } }
            else { [ordered]@{ name = $e.name; value = (Get-SyntheticValue -Name $e.name -Shape $e.shape) } }
        }
        [ordered]@{ name = 'main'; image = ('{0}/{1}:{2}' -f $LoginServer, $(if ($isUpd) { 'si-updater' } else { 'si-orchestrator' }), $c.imageTag)
                    resources = [ordered]@{ cpu = 1.0; memory = '2Gi' }; env = @($env) }
    }
    [ordered]@{ name = $j.name; type = 'Microsoft.App/jobs'; tags = [ordered]@{ product = 'si'; 'invardia-code-version' = [string]$j.tags.'invardia-code-version' }
                properties = [ordered]@{ provisioningState = 'Succeeded'; configuration = [ordered]@{ triggerType = $j.triggerType; replicaTimeout = 3600; replicaRetryLimit = 0; secrets = @() }
                                         template = [ordered]@{ containers = @($conts) } } }
}

# ---- internal ----
$internal = @(foreach ($j in $shapes.jobs) { ConvertTo-FixtureJob $j })
[ordered]@{ _source = 'tests\fixtures\data-move\New-DataMoveFixture.ps1 from internal-3111-shapes.json (names + shapes of a real 3.1.111 install; synthetic values)'; value = $internal } |
    ConvertTo-Json -Depth 30 | Set-Content -LiteralPath (Join-Path $here 'internal-3111-jobs.json') -Encoding utf8

# ---- the 3.1.111 writers ----
$gi = (git -C $repo show "${Base}:SOLUTIONS/SecurityInsight/setup/_shared/SI-GuidedInstall.ps1") -join "`n"
$gd = (git -C $repo show "${Base}:SOLUTIONS/SecurityInsight/setup/_shared/SI-GuidedInstallData.ps1") -join "`n"
$uj = (git -C $repo show "${Base}:SOLUTIONS/SecurityInsight/setup/Install-SIUpdaterJob.ps1") -join "`n"
# the guided install's block (Update-SIInstallConfigFile + Get-SIInstallProConfigSettings), Community, mail 'none', Connect = yes
$block = [ordered]@{
    SI_InstallId = '00000000-0000-0000-0000-00000000aa01'; SI_AzSubscriptionId = '00000000-0000-0000-0000-00000000aa02'
    SI_Bootstrap_SubscriptionId = '00000000-0000-0000-0000-00000000aa02'; SI_Location = 'westeurope'; SI_KeyVaultName = 'kv-si-example'
    SI_AuthMethod = 'ManagedIdentity'; SI_Bootstrap_UseManagedIdentity = 'true'; SI_Bootstrap_ManagedIdentityName = 'id-si'
    SI_Bootstrap_IdentityReaderScopes = '["/subscriptions/00000000-0000-0000-0000-00000000aa02"]'; SI_Bootstrap_TaggingIdentityName = 'id-si-tagging'
    SI_Pipeline_StartTime = '23:30'; SI_Pipeline_TimeZone = 'Romance Standard Time'; SI_Mail_Mode = 'none'
    SI_ManagedIdentityClientId = '00000000-0000-0000-0000-00000000aa03'; SI_SPN_ManagedIdentityClientId = '00000000-0000-0000-0000-00000000aa03'
    SI_ProSqlServer = 'server.database.windows.net'; SI_ProSqlDatabase = 'sqldb-si-pro'; SI_LedgerSqlServer = 'server.database.windows.net'
    SI_LedgerDatabase = 'sqldb-si-identity'; SI_VulnSync_Target = 'Sql'; SI_VulnSync_SqlServer = 'server.database.windows.net'; SI_VulnSync_SqlDatabase = 'sqldb-si-pro'
    SI_Management_AppId = '00000000-0000-0000-0000-00000000aa04'; SI_UpdateRing = '3'; SI_Bootstrap_UpdaterJob = 'caj-si-updater'
    SI_Edition = 'community'; SI_Invardia_Connect = 'on' }
foreach ($k in $block.Keys) { if (($gi + $gd) -notmatch ([regex]::Escape($k) + '\s*(=|''\]\s*=)') -and ($gi + $gd) -notmatch ("\['" + [regex]::Escape($k) + "'\]")) { throw "the 3.1.111 guided install does not write $k" } }
# Install-SIUpdaterJob (3.1.111) $envArgs, -Source community -UseManagedIdentity -UpdateRing 3 with the Pro database pointer
$updEnv = [ordered]@{ SI_UPDATER_TENANT_ID = '00000000-0000-0000-0000-00000000aa05'; SI_UPDATER_CLIENT_ID = '00000000-0000-0000-0000-00000000aa06'
    SI_UPDATER_SUBSCRIPTION_ID = '00000000-0000-0000-0000-00000000aa02'; SI_UPDATER_RESOURCE_GROUP = 'rg-si-example'; SI_UPDATER_ACR = 'acrsiexample'; SI_UPDATER_BLOCK = ''
    SI_UPDATER_KEY_VAULT = 'kv-si-example'; SI_UPDATER_SOURCE = 'community'; SI_UPDATER_AUTH = 'ManagedIdentity'; SI_UPDATER_RING = '3'
    SI_UPDATER_PRO_SQL_SERVER = 'server.database.windows.net'; SI_UPDATER_PRO_SQL_DATABASE = 'sqldb-si-pro'
    SI_UPDATER_WEB_APP = 'ca-si-management'; SI_UPDATER_MCP_APP = 'ca-si-mcp'; SI_UPDATER_JOB_NAME = 'caj-si-updater' }
foreach ($k in $updEnv.Keys) { if ($uj -notmatch ([regex]::Escape('"' + $k + '='))  -and $uj -notmatch ([regex]::Escape("'" + $k + '='))) { throw "the 3.1.111 Install-SIUpdaterJob does not write $k" } }
if ($uj -match 'SI_INVARDIA_CONNECT|SI_CFG_SI_Invardia_Connect') { throw 'the 3.1.111 Install-SIUpdaterJob writes a consent variable -- the fixture assumption is wrong' }

$community = foreach ($j in $internal) {
    $c = $j | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
    $cont = $c.properties.template.containers[0]
    if ($c.name -eq 'caj-si-updater') {
        $cont.env = @(foreach ($k in $updEnv.Keys) { [ordered]@{ name = $k; value = $updEnv[$k] } })
    } else {
        # the guided block replaces what the same names carried; every other SI_CFG_ name of the body stays as internal carries it
        $keep = @($cont.env | Where-Object { -not ($_.name -like 'SI_CFG_*' -and $block.Contains($_.name.Substring(7))) })
        $cont.env = @($keep) + @(foreach ($k in $block.Keys) { [ordered]@{ name = ('SI_CFG_' + $k); value = $block[$k] } })
    }
    $c
}
[ordered]@{ _source = 'tests\fixtures\data-move\New-DataMoveFixture.ps1: a Community guided install by the 3.1.111 writers (8bdb579684), Connect to Invardia = yes; synthetic values'; value = @($community) } |
    ConvertTo-Json -Depth 30 | Set-Content -LiteralPath (Join-Path $here 'guided-3111-community-jobs.json') -Encoding utf8
'internal: {0} jobs; community: {1} jobs' -f $internal.Count, @($community).Count
