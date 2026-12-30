#Requires -Version 5.1
<#
    SecurityInsight -- THE SETTINGS THAT WAIT (DATA-SI3-B004, 3.1.115). While an update runs, and after a rollback, a setting that the
    release on the jobs does not know is kept in the settings move's own record (cfg.InstallState 'DataMove', heldRows; written by
    container\updater\_shared\SI-UpdaterDataMove.ps1), never in cfg.Setting: the jobs of that release stop on a name they do not know.

    This file is the ONE place for the names and for the check of a waiting row. Every reader of the record uses it: the engines
    (engine\pro-settings\SI-ProSettings.ps1 Read-SIProHeldSettings), the updater (SI-ProAutomation.ps1 Read-SIProSolutionSettings), the
    update script and the move. A row that does not pass is NAMED in the log and passed over -- never a value of this run, never
    written, never a stop: the record of a LATER release may hold names this release does not know.
    Pure; no module; PowerShell 5.1 and 7.
#>
if (-not (Get-Command -Name Test-SISettingValue -ErrorAction SilentlyContinue) -or $null -eq $script:SIJsonPatterns) {
    $siWaitSettings = [IO.Path]::Combine($PSScriptRoot, '..', 'pro-settings', 'SI-Settings.ps1')
    if (Test-Path -LiteralPath $siWaitSettings) { . $siWaitSettings }
}

# THE SETTING NAMES AN EARLIER RELEASE REFUSES (3.1.115): a job of a release before -Before stops on a row with one of -Names (its
# catalogue does not know it). FROZEN from the two catalogues; a released row never changes. A release that adds a setting adds a
# row { Before = that release; Names } -- tests\pester\SIv3-DataMoveHeldRows.Tests.ps1 fails until it is there.
$script:SIDataMoveUnknownNames = @(
    [pscustomobject]@{ Before = '3.1.112'; Names = @(
            'AutoBucketMaxRampDoublings', 'AutoBucketPayloadBoundFloorBytes', 'DedupeCompletenessColumns', 'DedupeKeyCandidates',
            'DedupePriorityRules', 'EnableFilterAudit', 'RA_ParallelCulture', 'SI_AssetProperties_AdSearchBase',
            'SI_AssetProperties_DcrName', 'SI_CI_DcrName', 'SI_CiBuild_StageChunkKB', 'SI_CiParallel', 'SI_CIRelation_DcrName',
            'SI_CiWorkbook', 'SI_CmdbAssetFeed', 'SI_CmdbScenario', 'SI_Correlation_BatchRows', 'SI_Correlation_PartRows',
            'SI_CorrelationFreshnessWaitSec', 'SI_Data_HistoryFullCompare', 'SI_Data_NewestOnly', 'SI_DataModel', 'SI_DataModelCi',
            'SI_DataModelRecords', 'SI_DiscoverStreaming', 'SI_EgAdComputerPageRows', 'SI_EgIdentityPageRows', 'SI_EnableAI_publicip',
            'SI_EnrichKeyListChars', 'SI_ExportUpload_Parallel', 'SI_Finding_DcrName', 'SI_Flow_StartRetries',
            'SI_Flow_StartRetryBackoffSeconds', 'SI_Heartbeat_StatsCountRefreshable', 'SI_HuntingRequestCapBytes', 'SI_Inside_Exempt',
            'SI_Invardia_Connect', 'SI_InvardiaUpdate_BaseUrl', 'SI_LaServiceRowLimit', 'SI_LedgerBlobName', 'SI_LedgerContainer',
            'SI_LogIngest_NewColumnCheckSec', 'SI_LogIngest_NewColumnProbe', 'SI_LogIngest_NewColumnProbeSec',
            'SI_LogIngest_ParallelPosts', 'SI_ObjectMap_DcrName', 'SI_RA_BucketCountCheck', 'SI_RA_BuildCis', 'SI_RA_ChunkMemoryBudgetMB',
            'SI_RA_ChunkRows', 'SI_RA_CiContext', 'SI_RA_CiIndexKeyChunk', 'SI_RA_CiIndexPageRows', 'SI_RA_CompletenessCheck',
            'SI_RA_DefenderCveApi', 'SI_RA_DefenderCveContext', 'SI_RA_DefenderCveFilterUrlMax', 'SI_RA_DefenderCveRead',
            'SI_RA_DefenderFilterInEngine', 'SI_RA_DefenderReadTimeoutSec', 'SI_RA_DefenderRecommendationContext',
            'SI_RA_HandoffSourceLookbackDays', 'SI_RA_HuntingRowCap', 'SI_RA_LookupReleasePercent', 'SI_RA_ParallelMinRows',
            'SI_RA_PartsShareRecheckSeconds', 'SI_RA_ProgressSeconds', 'SI_RA_ScoringThreads', 'SI_RA_StageContainer', 'SI_RAGpsFastOff',
            'SI_RawData', 'SI_Record_DcrName', 'SI_RecordRaw_DcrName', 'SI_RunHealth_DcrName', 'SI_SchemaAuditRowCap',
            'SI_SecurityBaseline_KvPurgeProtection', 'SI_SecurityBaseline_NewInstall', 'SI_TagActivityRowCap',
            'SI_Telemetry_ReleaseControl', 'SI_Telemetry_SendHealthCounts', 'SI_Update_FullRunFollows', 'SI_UpdateNow_Enabled',
            'SI_Updater_AiSettings', 'SI_Updater_AllowDowngrade', 'SI_Updater_Block', 'SI_Updater_BuiltInAuth', 'SI_Updater_Hold',
            'SI_Updater_IdentityCleanup', 'SI_Updater_ImagePrune', 'SI_Updater_KedaConvert', 'SI_Updater_SelfUpdate',
            'SI_Updater_SendRunningVersion', 'SI_Updater_Source', 'SI_Updater_SqlLeastPrivilege', 'SI_Updater_WaitMinutes',
            'SI_Updater_WebAppAlwaysOn', 'SI_Updater_WebAppMove', 'SI_Uplink_SendCollections', 'SI_Uplink_SendGuardHealOutcomes',
            'SI_Uplink_SendLicenceWords', 'SI_Uplink_SendPipelineEta', 'SI_Uplink_SendPipelineQueue', 'SI_Uplink_SendPipelineStopped',
            'SI_Uplink_SendSignedRequests', 'SI_Uplink_SendSupportChanges', 'SI_Uplink_SendSupportSqlAccessJit',
            'SI_Uplink_SizingLiveRead', 'SI_VulnFastOff', 'SI_VulnSetBased', 'SI_VulnSetBasedBatchRows', 'SI_Web_SignInClientId'
    ) }
    [pscustomobject]@{ Before = '3.1.122'; Names = @('SI_Guard_SignedrequestChangeRefused_Enabled', 'SI_Guard_SignedrequestChangeRefused_Mail',
            'SI_Guard_SignedrequestKeysWait_Enabled', 'SI_Guard_SignedrequestKeysWait_Mail') }
    [pscustomobject]@{ Before = '3.1.128'; Names = @('SI_AzureReadLanes', 'SI_CiBuild_Lanes', 'SI_Data_CopyByMark', 'SI_Data_ShowFindingsFirst',
            'SI_Pro_CmdbSql_LastSeenIds') }
)

function Get-SIWaitingSettingProblem {
    <# PURE. '' = the waiting row -Row ({ n; s; v; k; j }) may be used as a setting; else why not (never the value). -ByName: this
       release's settings catalog, name -> entry. The same rules the settings' one writer checks a value with. #>
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.IDictionary]$ByName)
    $f = { param($n) if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } elseif ($Row.PSObject.Properties[$n]) { $Row.$n } else { $null } }
    $name = [string](& $f 'n'); $scope = [string](& $f 's'); $v = & $f 'v'; $kv = [string](& $f 'k')
    if (-not @($script:SIDataMoveUnknownNames | Where-Object { @($_.Names) -contains $name }).Count) { return 'this release does not know it as a setting that waits' }
    $def = $ByName[$name]
    if (-not $def) { return 'not a setting of this release' }
    if ($scope -ne 'solution' -and $scope -notmatch '^engine:[a-z0-9\-]+$') { return 'not a valid scope' }
    if (& $f 'j') { return '' }   # its value was not copied: it is read from the job again, and checked when it is written
    if ($def.PSObject.Properties['secret'] -and [bool]$def.secret) {
        if (-not $kv -or $null -ne $v) { return 'a secret setting names its Key Vault secret' }
        if (-not (Get-Command -Name Test-SISecretSettingReference -ErrorAction SilentlyContinue)) { return 'its Key Vault secret name cannot be checked here' }
        return [string](Test-SISecretSettingReference -Setting $name -SecretName $kv)
    }
    if ($kv) { return 'only a secret setting may point at Key Vault' }
    if ($v -isnot [string] -or -not $v) { return 'it has no value' }
    try { $val = $v | ConvertFrom-Json -ErrorAction Stop } catch { return 'its value is not valid JSON' }
    if ($def.type -eq 'list' -and $null -ne $val) { $val = @($val | ForEach-Object { [string]$_ }) }
    if (-not (Get-Command -Name Test-SISettingValue -ErrorAction SilentlyContinue)) { return 'its value cannot be checked here' }
    [string](Test-SISettingValue -Setting $def -Value $val)
}

function Get-SIWaitingSettingMap { <# PURE. The catalog as name -> entry. #> param([AllowEmptyCollection()][object[]]$Catalog = @())
    $m = @{}; foreach ($s in $Catalog) { if ($s -and $s.name) { $m[[string]$s.name] = $s } }
    $m
}
