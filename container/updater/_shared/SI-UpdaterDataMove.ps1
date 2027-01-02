#Requires -Version 5.1
<#
    caj-si-updater -- THE SETTINGS MOVE (DATA-SI3-B004 the move, DATA-SI3-030 the edition backfill and the consent import,
    DATA-SI3-B011 the ring import; framework DATA-IN-SQL-1 point 3: import, compare row by row, switch the reader in ONE release,
    keep the old values read-only for one cycle).

    WHY. Until 3.1.111 every job carried the customer's settings in its own environment: Bootstrap copied every name the
    customer's config file set onto every job as SI_CFG_<name>, and some settings are job values of their own (SI_ASSET_LIMIT,
    SI_RA_*, SI_UPDATER_*, ...). The release that brings this file reads settings from the database ONLY. Before a single job
    gets that release, what the jobs run with today has to be in the database, with the same value.

    WHERE IT RUNS. The release's own setup\Invoke-SIContainerUpdate.ps1 calls it -- the one piece of the NEW release every
    updater version runs before its roll (the update that installs this release runs in the OLD updater's code):
      step 1d  Invoke-SIDataMovePreRoll  -- BEFORE the build: snapshot (cfg.DataMoveSnapshot), the edition backfill, the
               import (Set-SIProSetting -IfAbsent: an existing row is never changed), the ring and the consent, the compare
               (cfg.DataMoveResult), then the database pointer added to every engine job. ANY difference, or anything that
               could not be read = HOLD: nothing is built or rolled, the update is reported as held (si-upd-0828 / 0829)
               and the next nightly update tries again (the rerun resumes: append-only records, -IfAbsent writes).
      EXPAND FIRST, CONTRACT LATER (Invardia ruling 2026-12-23): this release writes everything to the database and reads
               only the database, but it LEAVES SI_CFG_* and the moved job values on every job (unread), so a rollback to
               3.1.111 still finds them. Invoke-SIDataMoveStrip (step 4c) is kept for the later release that takes them off
               once telemetry shows every install on 3.1.112 or later; here it is SWITCHED OFF ($script:SIDataMoveStripOn).
               The move is recorded done on a clean compare and never imports again.
    The post-roll run (Start-SIUpdater.ps1, the release's own code) sends the one edition alert (si-upd-0830) the backfill
    left pending and fills the install record's wiring again from what the jobs still carry.

    THE OLD READER, FROZEN. The compare must know what a 3.1.110 job saw. The 3.1.110 rules (how an SI_CFG_ text was decoded,
    which names were refused, which job value beat the database) are copied here, frozen, with their own names -- the
    release removes them from the readers, and this file goes with the move in the release that deletes the move's records
    (accepted in the data-in-SQL guard as A8, DATA-SI3-B004).

    NEVER: a secret's value is never read, stored or compared (Key Vault references by NAME only; a secret-looking name or a
    secret-shaped value is stored as "redacted"); a setting's value never leaves the install (the hold's report carries the
    count and up to five names). No module; PowerShell 5.1 and 7.
#>

# ===================================================================================================================
#  THE FROZEN 3.1.110 READER RULES
# ===================================================================================================================
$script:SIDataMoveCfgPrefix = 'SI_CFG_'
# container\_shared\SI-ContainerConfig.ps1 $script:SIConfigProtected at 3.1.110 -- never applied from SI_CFG_
$script:SIDataMoveProtected = @(
    'SI_SPN_AppId', 'SI_SPN_Secret', 'SI_SPN_TenantId', 'SI_SPN_ObjectId',
    'SI_UseManagedIdentity', 'SI_UAMI_ClientId', 'SI_PreferUami', 'SI_SPN_CertStoreLocation',
    'SI_StorageAccount', 'SI_WorkspaceResourceId', 'SI_DceName', 'SI_DcrResourceGroup',
    'OpenAI_apiKey', 'OpenAI_endpoint', 'OpenAI_deployment', 'OpenAI_apiVersion',
    'SI_License', 'SHODAN_ApiKey', 'SI_Shodan_ApiKey', 'AutomationFramework')
# ... $script:SIConfigPassthroughRefused at 3.1.110 -- the AI switches never applied from SI_CFG_ (OPENAI-CAP)
$script:SIDataMovePassthroughRefused = @('SI_EnableAI', 'SI_EnableAI_endpoint', 'SI_EnableAI_azure', 'SI_EnableAI_identity', 'SI_EnableAI_publicip',
    'BuildSummaryByAI', 'SI_PrivilegeTierClassifier_RunAI')
# ... $script:SIConfigNotSecret at 3.1.110
$script:SIDataMoveNotSecret = @('AI_MaxTokens', 'AI_MaxTokensPerRequest', 'OpenAI_MaxTokensPerRequest', 'SI_IdentityTokenTenantId', 'SI_AI_DailyTokenBudget')
# the database pointer the jobs carried as SI_CFG_ (it becomes SI_SQL_SERVER / SI_SQL_DATABASE / SI_KEY_VAULT)
$script:SIDataMovePointerNames = @('SI_ProSqlServer', 'SI_ProSqlDatabase', 'SI_KeyVaultName')
# DATA-SI3-B004 (review 3.1.112 B2): the install's WIRING every guided install put on every engine job -- not customer settings,
# no Settings field. The identity ledger and the web app's sign-in app go to the install record (cfg.InstallState 'InstallNames',
# the keys the guided install writes); the vulnerability close-loop's SI_VulnSync_* to its connector row (cfg.Connector)
function Get-SIDataMoveWiringMap {
    <# setting name -> install record key, from THE one list (engine\_shared\SI-InstallNames.ps1 Get-SIInstallWiringKeys). Empty when
       that file is not loaded: the names then stay 'unknown' -- a hold, never a loss. #>
    $m = [ordered]@{}
    if (Get-Command -Name Get-SIInstallWiringKeys -ErrorAction SilentlyContinue) { $k = Get-SIInstallWiringKeys; foreach ($r in @($k.Keys)) { $m[[string]$k[[string]$r]] = [string]$r } }
    $m
}
$script:SIDataMoveConnectorRx = '^SI_VulnSync_[A-Za-z]+$'
# #986: the pipeline runner reads its start time from the database only -- the job copy never applied
$script:SIDataMoveDbOwned = @('SI_Pipeline_StartTime', 'SI_Pipeline_TimeZone')
$script:SIDataMoveShippedStarts = @('22:00', '23:30', '19:00')
# names whose value is never kept in the snapshot (besides the secret-looking rule): credentials and install keys
$script:SIDataMoveSecretEnvRx = '(?i)^(SI_UPDATER_SOURCE_URL$|SI_UPDATER_CERT_|.*_PFX_|.*PFX_B64$|IU_INSTALL_KEY|OPENAI_APIKEY$|SHODAN_API_KEY$|SMTP_PASSWORD$|SI_LICENSE$|.*_TOKEN$|.*_SECRET$|.*PASSWORD.*|.*CONNECTIONSTRING.*)'

function Test-SIDataMoveSecretName {
    <# PURE. 3.1.110's Test-SIConfigNameIsSecret: a name that holds a credential never travelled as a plain env var. #>
    param([Parameter(Mandatory)][string]$Name)
    if ($script:SIDataMoveNotSecret -contains $Name) { return $false }
    return ($Name -match '(?i)(secret|password|passwd|pwd|apikey|api_key|token|credential|connectionstring|sas|privatekey|pfx|thumbprint|storagekey|accountkey|license)')
}

function ConvertFrom-SIDataMoveEnvValue {
    <# PURE. 3.1.110's ConvertFrom-SIConfigEnvValue: what a job saw for an SI_CFG_ text (JSON literals decoded, plain words kept). #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($null -eq $Text) { return $null }
    $t = $Text.Trim()
    if ($t -eq 'null') { return $null }
    if ($t -eq 'true') { return $true }
    if ($t -eq 'false') { return $false }
    if ($t -match '^-?\d+$') { return [int64]$t }
    if ($t -match '^-?\d+\.\d+$') { return [double]::Parse($t, [Globalization.CultureInfo]::InvariantCulture) }
    if ($t.StartsWith('[') -or $t.StartsWith('{')) {
        if ($t -match '^\[\s*\]$') { return , @() }
        if ($t -match '^\[\s*[^\[\]{}",]+(\s*,\s*[^\[\]{}",]+)*\s*\]$') {
            $words = @($t.Substring(1, $t.Length - 2).Split(',') | ForEach-Object { $_.Trim() })
            if (@($words | Where-Object { $_ -notmatch '^(-?\d+(\.\d+)?([eE][+-]?\d+)?|true|false|null)$' }).Count -gt 0) { return , $words }
        }
        try {
            $v = ConvertFrom-Json -InputObject $t
            if ($t.StartsWith('[')) { return , @($v) }
            return $v
        } catch {
            if ($t -match '^\[\s*[^\[\]{}",]+(\s*,\s*[^\[\]{}",]+)*\s*\]$') { return , @($t.Substring(1, $t.Length - 2).Split(',') | ForEach-Object { $_.Trim() }) }
            return $Text
        }
    }
    return $Text
}

function Test-SIDataMoveTruthy {
    <# PURE. 3.1.110's Test-SITruthy: $true, 1, 'true', '1', 'yes' -> $true. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [bool]) { return [bool]$Value }
    return ("$Value".Trim() -match '^(?i)(true|1|yes)$')
}

function ConvertTo-SIDataMoveFlag {
    <# PURE. A yes / no word as the 3.1.110 switch readers read it (Test-SIGuardFlag, the auto switches, SI_Invardia_Connect):
       $true / $false, $null when not a yes / no word (not set). #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $s = ([string]$Value).Trim().Trim('$').ToLowerInvariant()
    if (-not $s) { return $null }
    if ($s -in @('on', 'true', 'yes', '1', 'connected', 'enabled')) { return $true }
    if ($s -in @('off', 'false', 'no', '0', 'disconnected', 'disabled')) { return $false }
    $null
}

function Get-SIDataMoveEngineSuffix {
    <# PURE. 3.1.110's Get-SIEngineSettingSuffix: endpoint -> Endpoint, publicip -> PublicIp, risk-analysis-detailed -> RiskAnalysisDetailed. #>
    param([Parameter(Mandatory)][string]$Engine)
    if ($Engine -ieq 'publicip') { return 'PublicIp' }
    (@(($Engine -split '[-_]') | Where-Object { $_ } | ForEach-Object { $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1).ToLowerInvariant() })) -join ''
}

function Get-SIDataMoveSettingsEngine {
    <# PURE. 3.1.110's Get-SIProSettingsEngineName: the engine folder an SI_ENGINE maps to (the scope engine:<folder>). #>
    param([Parameter(Mandatory)][string]$ContainerEngine)
    $e = $ContainerEngine.Trim().ToLowerInvariant()
    switch ($e) {
        'risk-analysis-detailed' { return 'risk-analysis' }
        'ptc'                    { return 'privilege-tier-classifier' }
        'asset-vulnerabilities'  { return 'asset-cmdb' }
        'close-loop-mail'        { return 'asset-cmdb' }
        'asset-cmdb-sql'         { return 'asset-cmdb' }
        'asset-datasync'         { return 'pro-data' }
        default                  { return $e }
    }
}

# ===================================================================================================================
#  THE JOB VALUES THAT ARE SETTINGS (the shipped map). One row per job value: the setting it moves to, which jobs read it
#  (Group: engine = per engine, the key named per engine; updater = the updater jobs; install = every job), how 3.1.110
#  decoded it, and who won when both were set (Wins: env = the job value beat the database; setting = the database (or the
#  config's SI_CFG_ global) beat the job value; envtrue = only a job value that says yes won). The readers each row comes
#  from are named. Only rows whose key is in the settings catalog are used (Get-SIDataMoveMap); a job value of this list
#  with no key is a difference when code still reads it.
# ===================================================================================================================
$script:SIDataMoveEnvMap = @(
    # container\_shared\SI-ContainerConfig.ps1 Resolve-SIContainerRunOptions (3.1.110 :447-483): the job value wins
    [pscustomobject]@{ Env = 'SI_ASSET_LIMIT';     Key = 'SI_AssetLimit_{Suffix}';   Group = 'engine';  Decode = 'digits'; Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_SINKS';           Key = 'SI_Sinks_{Suffix}';        Group = 'engine';  Decode = 'comma';  Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_FORCE_FULL_RUN';  Key = 'SI_ForceFullRun_{Suffix}'; Group = 'engine';  Decode = 'truthy'; Wins = 'env' }
    # container\Start-SIInContainer.ps1 :298: SI_ENABLE_AI=1 switches AI on whatever the setting says; 0 leaves the setting
    [pscustomobject]@{ Env = 'SI_ENABLE_AI';       Key = 'SI_EnableAI_{Engine}';     Group = 'engine';  Decode = 'truthy'; Wins = 'envtrue' }
    # container\_shared\SI-ContainerConfig.ps1 Get-SIContainerRaEnvOverrides (3.1.110 :552-584): Wins rowfirst (fix 3.1.113) -- the
    # Risk Analysis entry point (container\Start-RiskAnalysisInContainer.ps1, 3.1.110 / 3.1.111) applies SI_CFG_ (:88), THEN these
    # job values (:162-163), THEN the Pro settings layer (:380, Invoke-SIProSettingsLayer: a global for every cfg.Setting row of
    # scope solution / engine:risk-analysis). A stored row beat the job value; the job value beat only SI_CFG_. (Read as 'env'
    # until 3.1.113, every install with the #830 SendToLogAnalytics row held: "today" was the job's true, the runs used the row.)
    [pscustomobject]@{ Env = 'SI_RA_TABLE_SUMMARY';         Key = 'SI_RiskAnalysis_TableName_Summary';  Group = 'engine'; Decode = 'text';   Wins = 'rowfirst' }
    [pscustomobject]@{ Env = 'SI_RA_TABLE_DETAILED';        Key = 'SI_RiskAnalysis_TableName_Detailed'; Group = 'engine'; Decode = 'text';   Wins = 'rowfirst' }
    [pscustomobject]@{ Env = 'SI_RA_SEND_TO_LOG_ANALYTICS'; Key = 'SendToLogAnalytics';                 Group = 'engine'; Decode = 'truthy'; Wins = 'rowfirst' }
    [pscustomobject]@{ Env = 'SI_RA_SEND_MAIL';             Key = 'SendMail';                           Group = 'engine'; Decode = 'truthy'; Wins = 'rowfirst' }
    [pscustomobject]@{ Env = 'SI_RA_BUILD_SUMMARY_BY_AI';   Key = 'BuildSummaryByAI';                   Group = 'engine'; Decode = 'truthy'; Wins = 'rowfirst' }
    [pscustomobject]@{ Env = 'SI_RA_AUTO_BUCKET';           Key = 'AutoBucketCount';                    Group = 'engine'; Decode = 'truthy'; Wins = 'rowfirst' }
    [pscustomobject]@{ Env = 'SI_RA_AUTO_BUCKET_MAX';       Key = 'AutoBucketMax';                      Group = 'engine'; Decode = 'digits'; Wins = 'rowfirst' }
    [pscustomobject]@{ Env = 'SI_RA_AUTO_BUCKET_CACHE';     Key = 'AutoBucketCache';                    Group = 'engine'; Decode = 'truthy'; Wins = 'rowfirst' }
    # the updater's own job values that are settings (container\updater\**; setup\Invoke-SIContainerUpdate.ps1)
    [pscustomobject]@{ Env = 'SI_UPDATER_BLOCK';               Key = 'SI_Updater_Block';              Group = 'updater'; Decode = 'comma';  Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_SELF_UPDATE';         Key = 'SI_Updater_SelfUpdate';         Group = 'updater'; Decode = 'flag';   Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_WAIT_MINUTES';        Key = 'SI_Updater_WaitMinutes';        Group = 'updater'; Decode = 'digits'; Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_WEB_APP_MOVE';        Key = 'SI_Updater_WebAppMove';         Group = 'updater'; Decode = 'flag';   Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_SEND_RUNNING_VERSION'; Key = 'SI_Updater_SendRunningVersion'; Group = 'updater'; Decode = 'flag';  Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_KEDA_CONVERT';        Key = 'SI_Updater_KedaConvert';        Group = 'updater'; Decode = 'flag';   Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_AI_SETTINGS';         Key = 'SI_Updater_AiSettings';         Group = 'updater'; Decode = 'text';   Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_IDENTITY_CLEANUP';    Key = 'SI_Updater_IdentityCleanup';    Group = 'updater'; Decode = 'flag';   Wins = 'env' }
    [pscustomobject]@{ Env = 'SI_UPDATER_IMAGE_PRUNE';         Key = 'SI_Updater_ImagePrune';         Group = 'updater'; Decode = 'flag';   Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_UPDATER_WEBAPP_ALWAYSON';     Key = 'SI_Updater_WebAppAlwaysOn';     Group = 'updater'; Decode = 'flag';   Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_UPDATER_USE_KEDA';            Key = 'SI_Bootstrap_UseKEDA';          Group = 'updater'; Decode = 'flag';   Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_UPDATER_RA_SCALE_OUT';        Key = 'SI_Bootstrap_RaScaleOut';       Group = 'updater'; Decode = 'flag';   Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_UPDATER_SQL_SERVICE_OBJECTIVE'; Key = 'SI_Bootstrap_SqlServiceObjective'; Group = 'updater'; Decode = 'text'; Wins = 'setting' }
    # install-wide switches read by the updater AND the engine jobs: the setting first, then the job value
    # (engine\_shared\SI-ProAutomation.ps1 Resolve-SIProAutoSwitch; SI-UpdateNowSignal.ps1; SI-Guard.ps1 Test-SIGuardFlag)
    [pscustomobject]@{ Env = 'SI_INVARDIA_UPDATE_ENABLED'; Key = 'SI_InvardiaUpdate_Enabled'; Group = 'install'; Decode = 'flag'; Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_LICENSE_REQUEST_AUTO';    Key = 'SI_LicenseRequest_Auto';    Group = 'install'; Decode = 'flag'; Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_UPDATENOW_ENABLED';       Key = 'SI_UpdateNow_Enabled';      Group = 'install'; Decode = 'text'; Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_GUARDS_ENABLED';          Key = 'SI_Guards_Enabled';         Group = 'install'; Decode = 'flag'; Wins = 'setting' }
    [pscustomobject]@{ Env = 'SI_GUARDMAIL_ENABLED';       Key = 'SI_GuardMail_Enabled';      Group = 'install'; Decode = 'flag'; Wins = 'setting' }
    # consent (engine\_shared\SI-InvardiaConnect.ps1 :19-31): the setting (global), then SI_CFG_, then the plain job value
    [pscustomobject]@{ Env = 'SI_INVARDIA_CONNECT';        Key = 'SI_Invardia_Connect';       Group = 'install'; Decode = 'flag'; Wins = 'setting' }
)
# the emergency / uplink switches of catalog-missing-keys.md section B: the setting first, then the job value
# (built in a child scope: this file is dot-sourced into the update script, and a loop variable here would land in its scope)
$script:SIDataMoveEnvMap += @(& {
    foreach ($pair in @('SI_UPLINK_SIZINGLIVEREAD|SI_Uplink_SizingLiveRead', 'SI_UPLINK_SENDCOLLECTIONS|SI_Uplink_SendCollections', 'SI_UPLINK_SENDSUPPORTSQLACCESSJIT|SI_Uplink_SendSupportSqlAccessJit',
                        'SI_UPLINK_SENDSIGNEDREQUESTS|SI_Uplink_SendSignedRequests', 'SI_UPLINK_SENDSUPPORTCHANGES|SI_Uplink_SendSupportChanges', 'SI_UPLINK_SENDLICENCEWORDS|SI_Uplink_SendLicenceWords',
                        'SI_UPLINK_SENDGUARDHEALOUTCOMES|SI_Uplink_SendGuardHealOutcomes', 'SI_UPLINK_SENDPIPELINEETA|SI_Uplink_SendPipelineEta', 'SI_UPLINK_SENDPIPELINESTOPPED|SI_Uplink_SendPipelineStopped',
                        'SI_UPLINK_SENDPIPELINEQUEUE|SI_Uplink_SendPipelineQueue', 'SI_TELEMETRY_RELEASECONTROL|SI_Telemetry_ReleaseControl', 'SI_TELEMETRY_SENDHEALTHCOUNTS|SI_Telemetry_SendHealthCounts')) {
        $two = $pair.Split('|')
        [pscustomobject]@{ Env = $two[0]; Key = $two[1]; Group = 'install'; Decode = 'text'; Wins = 'setting' }
    }
})
# the ring and the edition are not settings: SI_UPDATER_RING -> cfg.InstallState 'Ring'; SI_CFG_SI_Edition / the tag /
# SI_UPDATER_SOURCE -> evidence for cfg.InstallState 'Edition'
$script:SIDataMoveRingEnv = 'SI_UPDATER_RING'
$script:SIDataMoveEditionCfg = 'SI_Edition'
$script:SIDataMoveSourceEnv = 'SI_UPDATER_SOURCE'
$script:SIDataMoveSourceUrlEnv = 'SI_UPDATER_SOURCE_URL'
$script:SIDataMoveSourceKey = 'SI_Updater_Source'
# the consent decides "is the install connected" together with the edition: one value for the whole install, or HOLD
$script:SIDataMoveSolutionOnly = @('SI_Invardia_Connect')
# (fix 3.1.113) a Risk Analysis scale-out WORKER (SI_RA_SCALEOUT_ROLE = worker, caj-si-raworker-<grain>) is a copy of its producer's
# env made once (container\_shared\SI-ContainerConfig.ps1 Get-SIRaWorkerEnvArgs) -- setup changes the producer later, not the
# worker. Its values never decide a setting. It is no reader at all of these keys (3.1.111 engine\risk-analysis\Invoke-RiskAnalysis.ps1:
# a worker runs the report loop and returns at :6719-6723; the Log Analytics copy :7004 / :10275, the AI summary :8083-8454 /
# :9744 / :9930, the table names :7049-7050 and the mail :9775-9803 all come after; before it the entry point only prints them,
# asks for the OpenAI env when BuildSummaryByAI = 1 (container\Start-RiskAnalysisInContainer.ps1:224-246) and the mail pre-flight
# may say "mail not set up" (Invoke-RiskAnalysis.ps1:2196-2210)). It DOES read AutoBucketCount / AutoBucketMax / AutoBucketCache
# (the report loop :4855-4898, :5633, :6194, :6440-6533) and every other setting the reports read: where its value there differs
# from its producer's, the difference is recorded ruled (the worker follows its producer), never a hold.
$script:SIDataMoveWorkerUnread = @('SendToLogAnalytics', 'SendMail', 'BuildSummaryByAI', 'SI_RiskAnalysis_TableName_Summary', 'SI_RiskAnalysis_TableName_Detailed')
$script:SIDataMoveRuledWorker = 'ruled: worker follows its producer'
$script:SIDataMoveRuledEngineRow = 'ruled: engine row keeps the job value'
$script:SIDataMoveRuledNoCloseLoop = 'ruled: no close-loop in this edition'
$script:SIDataMoveBy = 'data-move'
$script:SIDataMoveImportBy = 'data-move (import)'
# expand first, contract later (Invardia 2026-12-23): the strip of SI_CFG_* and the moved job values is OFF in 3.1.112 (a rollback to
# 3.1.111 must still find them on the jobs); the later release switches it on
$script:SIDataMoveStripOn = $false
$script:SIDataMoveStateName = 'DataMove'
$script:SIDataMoveFile = 'container/updater/_shared/SI-UpdaterDataMove.ps1'
# the names an earlier release refuses and the check of a waiting row: engine\_shared\SI-WaitingSettings.ps1, the ONE place for the three
# readers of the record. ALWAYS this release's own copy when it is there (a process of an earlier updater may hold an older one); in the
# updater's image Start-SIUpdater.ps1 loads it with SI-ProAutomation.ps1.
$siWaitLib = [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-WaitingSettings.ps1')
if (Test-Path -LiteralPath $siWaitLib) { . $siWaitLib }
# a settings write is run again as a whole when the settings' history refuses it (in the updater's image the engine files are under /si)
foreach ($siRetryLib in [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-SqlRetry.ps1'), '/si/engine/_shared/SI-SqlRetry.ps1') {
    if (-not (Get-Command -Name Invoke-SISqlWriteUnit -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $siRetryLib)) { . $siRetryLib }
}
function Get-SIDataMoveMap {
    <# PURE. The shipped map (see above); -Catalog given: only rows whose key family has at least one catalog key. #>
    param([object[]]$Catalog)
    if (-not $Catalog) { return @($script:SIDataMoveEnvMap) }
    $names = @{}; foreach ($s in $Catalog) { $names[[string]$s.name] = $true }
    @($script:SIDataMoveEnvMap | Where-Object {
        $k = [string]$_.Key
        if ($k -notmatch '\{') { $names.ContainsKey($k) }
        else { $rx = '^' + [regex]::Escape($k).Replace('\{Suffix}', '[A-Za-z]+').Replace('\{Engine}', '[a-z\-]+') + '$'; @($names.Keys | Where-Object { $_ -match $rx }).Count -gt 0 }
    })
}

# ===================================================================================================================
#  THE SNAPSHOT
# ===================================================================================================================
function Test-SIDataMoveSecretShape {
    <# PURE. A value that looks like a secret whatever its name: a PEM block, a JWT, a long base64 run, a connection string. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if (-not $Value) { return $false }
    if ($Value -match '-----BEGIN [A-Z ]+-----') { return $true }
    if ($Value -match '\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}') { return $true }
    if ($Value -match '[A-Za-z0-9+/=]{200,}') { return $true }
    if ($Value -match '(?i)(AccountKey|SharedAccessSignature|Password|pwd)\s*=') { return $true }
    if ($Value -match '(?i)[?&](sig|se|sv|sp|skoid)=') { return $true }   # a SAS link (a release feed URL): the link IS the secret
    $false
}

function Test-SIDataMoveRowSecret {
    <# PURE (security review 3.1.112, later list item 8). Is a compare row secret-like -- by its NAME (Test-SIDataMoveSecretName) or by the
       SHAPE of either value (Test-SIDataMoveSecretShape: a PEM, a JWT, a long base64 run, a key or password, a SAS link), as the
       snapshot already redacts? Then the result row and the update log carry no value. #>
    param([Parameter(Mandatory)]$Row)
    if (Test-SIDataMoveSecretName -Name ([string]$Row.Name)) { return $true }
    foreach ($v in @($Row.Before, $Row.After)) {
        if ($null -eq $v) { continue }
        $t = if ($v -is [string]) { $v } else { ConvertTo-SIDataMoveCanonicalJson $v }
        if (Test-SIDataMoveSecretShape -Value $t) { return $true }
    }
    $false
}

function Get-SIDataMoveJobEnv {
    <# PURE. Every env entry of a job (ARM shape), all containers: @{ Container; Name; Value; SecretRef }. #>
    param([Parameter(Mandatory)]$Job)
    $out = New-Object System.Collections.Generic.List[object]
    $tpl = $null; try { $tpl = $Job.properties.template } catch { $tpl = $null }
    if (-not $tpl) { return @() }
    foreach ($c in @($tpl.containers)) {
        if (-not $c) { continue }
        foreach ($e in @($c.env)) {
            if (-not $e) { continue }
            $sr = if ($e.PSObject.Properties['secretRef']) { [string]$e.secretRef } else { '' }
            $v = if ($e.PSObject.Properties['value']) { $e.value } else { $null }
            $out.Add([pscustomobject]@{ Container = [string]$c.name; Name = [string]$e.name; Value = $(if ($null -ne $v) { [string]$v } else { $null }); SecretRef = $sr })
        }
    }
    $out.ToArray()
}

function ConvertTo-SIDataMoveSnapshotJson {
    <# PURE. A job's env as stored in cfg.DataMoveSnapshot: names; a value only for a name and value that are not secret-like;
       a Key Vault reference as its secret NAME only. Never a secret. #>
    param([Parameter(Mandatory)]$Job)
    $rows = foreach ($e in @(Get-SIDataMoveJobEnv -Job $Job)) {
        $o = [ordered]@{ container = $e.Container; name = $e.Name }
        if ($e.SecretRef) { $o.secretRef = $e.SecretRef }
        elseif ((Test-SIDataMoveSecretName -Name ($e.Name -replace ('^' + $script:SIDataMoveCfgPrefix), '')) -or $e.Name -match $script:SIDataMoveSecretEnvRx -or (Test-SIDataMoveSecretShape -Value $e.Value)) { $o.redacted = $true }
        else { $o.value = $e.Value }
        $o
    }
    ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress
}

# ===================================================================================================================
#  WHICH JOBS READ SETTINGS, AND AS WHICH ENGINE
# ===================================================================================================================
function Get-SIDataMoveJobGroup {
    <# PURE. The group a job reads its settings as: the engine folder (engine:<x>), 'updater' for the updater's own jobs
       (the update and the image check run the updater code with its job values), or '' for a job that reads no settings
       (the index build, Invardia's image update, a job with neither). #>
    param([Parameter(Mandatory)]$Job)
    $env = @{}; foreach ($e in @(Get-SIDataMoveJobEnv -Job $Job)) { if (-not $env.ContainsKey($e.Name)) { $env[$e.Name] = $e.Value } }
    # the update job itself; the 15-minute image check runs the same code with a few values of its own (SI_UPDATER_MODE =
    # image-check) and takes the update job's values from the database after the move -- it is not a group of its own
    if ($env.ContainsKey('SI_UPDATER_RESOURCE_GROUP') -or $env.ContainsKey('SI_UPDATER_MODE')) {
        if ("$($env['SI_UPDATER_MODE'])".Trim() -and "$($env['SI_UPDATER_MODE'])".Trim() -ine 'post-roll') { return '' }
        return 'updater'
    }
    $role = "$($env['SI_ROLE'])".Trim().ToLowerInvariant()
    if ($role -eq 'index-build') { return '' }
    if ($role -eq 'ra') { return 'risk-analysis' }
    $eng = "$($env['SI_ENGINE'])".Trim()
    if ($eng) { return (Get-SIDataMoveSettingsEngine -ContainerEngine $eng) }
    ''
}

# ===================================================================================================================
#  TYPED VALUES AND THE COMPARE
# ===================================================================================================================
function ConvertTo-SIDataMoveTyped {
    <# PURE. A value as the settings layer hands it to an engine for -Type (the catalog's type; '' = untyped). Returns
       @{ Ok; Value; Text } -- Text = one canonical spelling, compared ordinally. #>
    param([AllowNull()]$Value, [AllowEmptyString()][string]$Type = '')
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $ok = { param($v, $t) [pscustomobject]@{ Ok = $true; Value = $v; Text = $t } }
    # a value the type refuses keeps one spelling of its own, so it never compares equal to a valid one
    $bad = { [pscustomobject]@{ Ok = $false; Value = $Value; Text = ('invalid:' + (ConvertTo-SIDataMoveCanonicalJson $Value)) } }
    switch ($Type) {
        'bool' {
            if ($null -eq $Value) { return (& $ok $false 'false') }
            $f = ConvertTo-SIDataMoveFlag $Value
            if ($null -eq $f) { if ($Value -is [int] -or $Value -is [long]) { $f = ([long]$Value -ne 0) } else { return (& $bad) } }
            return (& $ok ([bool]$f) $(if ($f) { 'true' } else { 'false' }))
        }
        'int' {
            if ($null -eq $Value) { return (& $ok $null 'null') }
            $n = 0L; if ([long]::TryParse(("$Value".Trim()), [ref]$n)) { return (& $ok ([int64]$n) ($n.ToString($inv))) }
            $d = 0.0; if ([double]::TryParse("$Value", [Globalization.NumberStyles]::Float, $inv, [ref]$d) -and [math]::Floor($d) -eq $d) { return (& $ok ([int64]$d) (([int64]$d).ToString($inv))) }
            return (& $bad)
        }
        'number' {
            if ($null -eq $Value) { return (& $ok $null 'null') }
            $d = 0.0; if ($Value -is [double] -or $Value -is [int] -or $Value -is [long] -or $Value -is [decimal]) { $d = [double]$Value } elseif (-not [double]::TryParse(("$Value".Trim()), [Globalization.NumberStyles]::Float, $inv, [ref]$d)) { return (& $bad) }
            return (& $ok $d ($d.ToString('R', $inv)))
        }
        'list' {
            if ($null -eq $Value) { return (& $ok $null 'null') }
            $arr = @(if ($Value -is [string]) { $Value } else { $Value }) | ForEach-Object { [string]$_ }
            return (& $ok @($arr) ('[' + ((@($arr) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }) -join ',') + ']'))
        }
        { $_ -in 'text', 'enum', 'string', 'secret' } {
            if ($null -eq $Value) { return (& $ok $null 'null') }
            if ($Value -is [bool]) { return (& $ok ($(if ($Value) { 'true' } else { 'false' })) $(if ($Value) { '"true"' } else { '"false"' })) }
            return (& $ok ([string]$Value) (ConvertTo-Json -InputObject ([string]$Value) -Compress))
        }
        default {
            if ($null -eq $Value) { return (& $ok $null 'null') }
            return (& $ok $Value (ConvertTo-SIDataMoveCanonicalJson $Value))
        }
    }
}

function Test-SIDataMoveUnset {
    <# PURE. (3.1.121) Is a job's SI_CFG_ text "not set"? The word null -- for a yes / no, a number or a choice also an empty text -- of a
       setting whose shipped default is empty (a yes / no: empty or no): the job ran as if it did not carry the name
       (Mail_SendAnonymous = null: worked out from the sign-in, never a stored "no"). Another default = not judged here. #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [AllowNull()]$Setting)
    if ($null -eq $Setting -or [string]$Setting.type -notin 'bool', 'int', 'number', 'enum') { return $false }
    $d = if ($Setting.PSObject.Properties['default']) { $Setting.default } else { $null }
    if ($null -ne $d -and -not ([string]$Setting.type -eq 'bool' -and (ConvertTo-SIDataMoveFlag $d) -eq $false)) { return $false }
    "$Text".Trim() -in '', 'null'
}

function Get-SIDataMoveOwnUnsetNames {
    <# PURE. (3.1.121) The settings whose "not set" is an answer of its own, never the shipped default: Mail_SendAnonymous not set =
       worked out from the sign-in (Get-SIMailSettings), an explicit "no" = the sign-in is required. A job without it beside a job
       with a value is a difference where the two send mail differently (Test-SIDataMoveMailUnsetSame). #>
    'Mail_SendAnonymous'
}

function Test-SIDataMoveMailUnsetSame {
    <# (3.1.121) Does "not set" send mail as Mail_SendAnonymous = -Value does, on EVERY job of a group? Asked of the mail transport's own
       rule (Get-SIMailSettings, this release's engine\_shared\SI-MailTransport.ps1), once without the setting and once with it, with
       what each job ran with: its SI_CFG_ values, a stored row over them. The same: a sign-in user on every job, the shared mailbox, no
       mail. Different: no sign-in user (not set = sent without sign-in). A rule that cannot be asked = $false: the caller holds.
       -Jobs: @{ Env; HasPassword } per job; -RowBy: "name|scope" -> the stored row. #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Jobs, [Parameter(Mandatory)][hashtable]$RowBy, [Parameter(Mandatory)][string]$Group, [AllowNull()]$Value)
    try {
        . ([IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-MailTransport.ps1'))
        $stored = @{}
        foreach ($scope in 'solution', "engine:$Group") {
            foreach ($k in @($RowBy.Keys | Where-Object { $_.EndsWith("|$scope", [StringComparison]::OrdinalIgnoreCase) })) {
                $rv = Get-SIDataMoveRowValue -Row $RowBy[$k]
                $stored[$k.Substring(0, $k.Length - $scope.Length - 1)] = $(if ($rv.Kv) { 'keyvault:' + $rv.Kv } else { $rv.Value })
            }
        }
        foreach ($j in $Jobs) {
            $mail = @{}
            foreach ($k in @($j.Env.Keys)) { if ($k.StartsWith($script:SIDataMoveCfgPrefix, [StringComparison]::OrdinalIgnoreCase)) { $mail[$k.Substring($script:SIDataMoveCfgPrefix.Length)] = ConvertFrom-SIDataMoveEnvValue -Text ([string]$j.Env[$k]) } }
            foreach ($k in @($stored.Keys)) { $mail[$k] = $stored[$k] }
            if ($j.HasPassword) { $mail['SMTPPassword'] = 'set on the job' }   # only that there is one: the value is never read
            $mail.Remove('Mail_SendAnonymous'); $unset = Get-SIMailSettings -Globals $mail
            $mail['Mail_SendAnonymous'] = $Value; $with = Get-SIMailSettings -Globals $mail
            if ($unset.Mode -eq 'smtp' -and ($unset.Anonymous -ne $with.Anonymous -or ($unset.Problems -join '|') -cne ($with.Problems -join '|'))) { return $false }
        }
        return ($Jobs.Count -gt 0)
    } catch { return $false }
}

function Get-SIDataMoveOrderedLists {
    <# PURE. (3.1.121) The lists whose ORDER decides something (the first match, the first owner, the next step): another order is another value. #>
    'DedupeCompletenessColumns', 'DedupeKeyCandidates', 'DedupePriorityRules', 'SI_Pro_Responsibility_OverdueDays', 'SI_Pro_Responsibility_Sources', 'SI_Pro_Responsibility_TagNames'
}

function Get-SIDataMoveAgreeText {
    <# PURE. (3.1.121) The spelling two jobs of one group are compared by: a list whatever its order (-Name: not one whose order decides),
       a text without blanks around it, everything else as ConvertTo-SIDataMoveTyped spells it. Only for "do these jobs agree", never for
       the stored value. #>
    param([AllowNull()]$Value, [AllowEmptyString()][string]$Type = '', [string]$Name = '')
    $t = ConvertTo-SIDataMoveTyped -Value $Value -Type $Type
    if (-not $t.Ok -or $null -eq $t.Value) { return [string]$t.Text }
    if ($Type -eq 'list') {
        $l = [System.Collections.Generic.List[string]]::new(); foreach ($x in $t.Value) { $l.Add(([string]$x).Trim()) }
        if (@(Get-SIDataMoveOrderedLists) -notcontains $Name) { $l.Sort([StringComparer]::Ordinal) }
        return (ConvertTo-SIDataMoveTyped -Value $l.ToArray() -Type 'list').Text
    }
    if ($Type -in 'text', 'enum', 'string') { return (ConvertTo-SIDataMoveTyped -Value ([string]$t.Value).Trim() -Type $Type).Text }
    [string]$t.Text
}

function ConvertTo-SIDataMoveCanonicalJson {
    <# PURE. Compact JSON with object keys sorted (ordinal) -- one spelling per value. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [string]) { return (ConvertTo-Json -InputObject $Value -Compress) }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] -or $Value -is [single]) { return ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $Value)) }
    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys | ForEach-Object { [string]$_ } | Sort-Object -CaseSensitive)
        return ('{' + ((@($keys | ForEach-Object { (ConvertTo-Json -InputObject $_ -Compress) + ':' + (ConvertTo-SIDataMoveCanonicalJson $Value[$_]) })) -join ',') + '}')
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $keys = @($Value.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object -CaseSensitive)
        return ('{' + ((@($keys | ForEach-Object { (ConvertTo-Json -InputObject $_ -Compress) + ':' + (ConvertTo-SIDataMoveCanonicalJson $Value.$_) })) -join ',') + '}')
    }
    if ($Value -is [System.Collections.IEnumerable]) { return ('[' + ((@($Value | ForEach-Object { ConvertTo-SIDataMoveCanonicalJson $_ })) -join ',') + ']') }
    ConvertTo-Json -InputObject ([string]$Value) -Compress
}

function ConvertFrom-SIDataMoveMapValue {
    <# PURE. A job value of the map as its 3.1.110 reader decoded it. @{ Applies ($false = the reader ignored it); Value }. #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Decode)
    if ([string]::IsNullOrWhiteSpace($Text)) { return [pscustomobject]@{ Applies = $false; Value = $null } }
    $t = $Text.Trim()
    switch ($Decode) {
        'digits' { if ($t -match '^\d+$') { return [pscustomobject]@{ Applies = $true; Value = [int64]$t } }; return [pscustomobject]@{ Applies = $false; Value = $null } }
        'comma'  { return [pscustomobject]@{ Applies = $true; Value = @($t.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } }
        'truthy' { return [pscustomobject]@{ Applies = $true; Value = (Test-SIDataMoveTruthy $t) } }
        'flag'   { $f = ConvertTo-SIDataMoveFlag $t; if ($null -eq $f) { return [pscustomobject]@{ Applies = $false; Value = $null } }; return [pscustomobject]@{ Applies = $true; Value = [bool]$f } }
        default  { return [pscustomobject]@{ Applies = $true; Value = $t } }
    }
}

function Get-SIDataMoveRowValue {
    <# PURE. A cfg.Setting row's value as the layer reads it: @{ Value; Kv } (the JSON parsed; a Key Vault name as is). #>
    param([Parameter(Mandatory)]$Row)
    $get = { param($n) if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $Row.$n } }
    $kv = & $get 'KeyVaultSecretName'; if ($kv -is [DBNull]) { $kv = $null }
    $vj = & $get 'ValueJson'; if ($vj -is [DBNull]) { $vj = $null }
    $v = $null
    # (review 3.1.112: a stored list stays a list -- '[]' read with ConvertFrom-Json alone is $null, and an empty list on every
    #  job, e.g. SI_CFG_MailTo = [], compared as "differs" with the row it was imported into)
    if ($null -ne $vj -and "$vj" -ne '') { $tx = ([string]$vj).Trim(); try { if ($tx.StartsWith('[')) { $v = @(ConvertFrom-Json -InputObject $tx) } else { $v = ConvertFrom-Json -InputObject $tx } } catch { $v = [string]$vj } }
    [pscustomobject]@{ Value = $v; Kv = $(if ($kv) { [string]$kv } else { '' }) }
}

# ===================================================================================================================
#  THE PLAN: per setting and group, what the job runs with today, and what has to be imported
# ===================================================================================================================
function Get-SIDataMoveClass {
    <# PURE. The class of an SI_CFG_ name (without the prefix): setting | pointer | db-owned | refused-today | retired | edition |
       secret | install-record (the install's wiring: cfg.InstallState 'InstallNames') | connector (SI_VulnSync_*: the
       vulnerability connector row) | unknown. #>
    param([Parameter(Mandatory)][string]$Name, [hashtable]$CatalogByName = @{}, [string[]]$Retired = @())
    if ($script:SIDataMovePointerNames -contains $Name) { return 'pointer' }
    if ($Name -eq $script:SIDataMoveEditionCfg) { return 'edition' }
    if ((Test-SIDataMoveSecretName -Name $Name) -or ($script:SIDataMoveProtected -contains $Name) -or ($script:SIDataMovePassthroughRefused -contains $Name) -or $Name -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { return 'refused-today' }
    if (@($Retired) -contains $Name) { return 'retired' }
    if ($script:SIDataMoveDbOwned -contains $Name) { return 'db-owned' }
    if (-not $CatalogByName.ContainsKey($Name)) {
        if ((Get-SIDataMoveWiringMap).Contains($Name)) { return 'install-record' }
        if ($Name -match $script:SIDataMoveConnectorRx) { return 'connector' }
        return 'unknown'
    }
    if ([bool]$CatalogByName[$Name].secret) { return 'secret' }
    'setting'
}

function New-SIDataMovePlan {
    <#
        PURE. -Jobs (ARM shape), -Rows (cfg.Setting: Name, Scope, ValueJson, KeyVaultSecretName), -Catalog, -Retired, -Reads
        (the names the release's code still reads: Get-SIDataMoveTreeReads), -FlowStart ($true when the stored pipeline names
        its own start time). Returns @{ Imports = [@{ Name; Scope; Value; Groups; Source }]; Items = [one per (name, group):
        @{ Name; Group; Scope; Today; TodaySource; Type; Class; Note }]; Unresolved = [@{ Name; Group; Why }]; Groups; Ring;
        Consent; EditionJobs }.
        Today, per group G (3.1.110's order): Wins=setting / SI_CFG_ names: the database row (engine:G, then solution), then the
        SI_CFG_ value, then the job value, else the shipped default; Wins=rowfirst (the Risk Analysis job values): the row, then
        the job value, then SI_CFG_; Wins=env: the job value, then the row, then SI_CFG_; Wins=envtrue: a job value that says
        yes, else as setting. Where a stored row decides (setting / rowfirst), the jobs of G need not agree: every one ran with
        the row. An import is planned where today's value came from a job
        (SI_CFG_ or a job value) and no row gives it: ONE solution row when every group that reads the name has that same
        value and no solution row exists; else one engine:G row per such group; the updater can only take a solution row (it
        reads no engine scope), so an updater value that cannot go there is unresolved -- the compare then holds.
        (fix 3.1.113) A job value that really beat a stored SOLUTION row (env / envtrue) of an engine group: the row is kept and an
        engine:G row with today's job value is imported (engine beats solution for G: nothing changes); a row at G's own
        scope, or the updater's solution row, HOLDS (a deliberate override; review 3.1.114 B1). A Risk Analysis
        scale-out worker's values never decide (see $script:SIDataMoveWorkerUnread); Ruled = the compare rows that record
        where a worker ran with another value than its producer.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Jobs, [AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][object[]]$Catalog,
          [string[]]$Retired = @(), $Reads, [bool]$FlowStart = $false)
    $catBy = @{}; foreach ($s in $Catalog) { $catBy[[string]$s.name] = $s }
    $map = @(Get-SIDataMoveMap -Catalog $Catalog)
    $rowBy = @{}; foreach ($r in @($Rows)) { if (-not $r) { continue }; $n = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Name'] } else { $r.Name }); $sc = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Scope'] } else { $r.Scope }); $rowBy["$n|$sc"] = $r }
    # group -> @{ Cfg = name -> @(values per job); Env = name -> @(values per job); Jobs }
    $groups = [ordered]@{}
    $editionJobs = New-Object System.Collections.Generic.List[object]
    $ringVals = New-Object System.Collections.Generic.List[string]
    $sourceVals = New-Object System.Collections.Generic.List[string]
    # DATA-SI3-B011: the update source the updater job ran with -> SI_Updater_Source (invardia | community | feed): 'feed' when the
    # job says feed or carries a feed URL (the URL itself is a SAS link -- a secret -- and is never copied), else its own
    # invardia / community, else nothing
    $updSource = New-Object System.Collections.Generic.List[string]
    # DATA-SI3-B004 (3.1.112 fix): the vulnerability close-loop's job(s) and whether each ran with its Pro database -- the 3.1.111
    # rule that armed the close-loop depends on it (Get-SIDataMoveVulnArming)
    $vulnJobs = 0; $vulnNoDb = 0
    foreach ($j in @($Jobs | Where-Object { $_ })) {
        $g = Get-SIDataMoveJobGroup -Job $j
        $env = @{}; foreach ($e in @(Get-SIDataMoveJobEnv -Job $j)) { if (-not $e.SecretRef -and -not $env.ContainsKey($e.Name)) { $env[$e.Name] = $e.Value } }
        if ("$($env['SI_ENGINE'])".Trim() -ieq 'asset-vulnerabilities') {
            $vulnJobs++
            if (-not ("$($env[$script:SIDataMoveCfgPrefix + $script:SIDataMovePointerNames[0]])".Trim() -and "$($env[$script:SIDataMoveCfgPrefix + $script:SIDataMovePointerNames[1]])".Trim())) { $vulnNoDb++ }
        }
        foreach ($k in @($env.Keys)) {
            if ($k -ceq ($script:SIDataMoveCfgPrefix + $script:SIDataMoveEditionCfg) -and "$($env[$k])".Trim()) { $editionJobs.Add([pscustomobject]@{ Job = [string]$j.name; Value = "$($env[$k])".Trim().ToLowerInvariant() }) }
        }
        if ($g -eq 'updater') {
            if ($env.ContainsKey($script:SIDataMoveRingEnv) -and "$($env[$script:SIDataMoveRingEnv])".Trim()) { $ringVals.Add("$($env[$script:SIDataMoveRingEnv])".Trim()) }
            $uSrc = "$($env[$script:SIDataMoveSourceEnv])".Trim().ToLowerInvariant(); $uUrl = "$($env[$script:SIDataMoveSourceUrlEnv])".Trim()
            if ($uSrc -eq 'feed' -or $uUrl) { $updSource.Add('feed') } elseif ($uSrc -in 'invardia', 'community') { $updSource.Add($uSrc) }
            if ($env.ContainsKey($script:SIDataMoveSourceEnv) -and "$($env[$script:SIDataMoveSourceEnv])".Trim()) { $sourceVals.Add("$($env[$script:SIDataMoveSourceEnv])".Trim().ToLowerInvariant()) }
        }
        if (-not $g) { continue }
        if (-not $groups.Contains($g)) { $groups[$g] = [pscustomobject]@{ Name = $g; Cfg = @{}; Env = @{}; Jobs = New-Object System.Collections.Generic.List[string]; JobEnvs = New-Object System.Collections.Generic.List[object]
                                                                         WCfg = @{}; WEnv = @{}; Workers = New-Object System.Collections.Generic.List[string] } }
        $gs = $groups[$g]
        # (fix 3.1.113) a Risk Analysis scale-out worker: its values are kept apart -- they never decide a setting
        $isWorker = ("$($env['SI_RA_SCALEOUT_ROLE'])".Trim() -ieq 'worker')
        if ($isWorker) { $gs.Workers.Add([string]$j.name); $bagC = $gs.WCfg; $bagE = $gs.WEnv } else {
            $gs.Jobs.Add([string]$j.name); $bagC = $gs.Cfg; $bagE = $gs.Env
            $gs.JobEnvs.Add([pscustomobject]@{ Env = $env; HasPassword = [bool]@(Get-SIDataMoveJobEnv -Job $j | Where-Object { $_.Name -eq 'SMTP_PASSWORD' -and ($_.SecretRef -or $_.Value) }).Count })
        }
        foreach ($k in @($env.Keys)) {
            if ($k.StartsWith($script:SIDataMoveCfgPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                $n = $k.Substring($script:SIDataMoveCfgPrefix.Length)
                if (-not $bagC.ContainsKey($n)) { $bagC[$n] = New-Object System.Collections.Generic.List[object] }
                $bagC[$n].Add($env[$k])
            } else {
                if (-not $bagE.ContainsKey($k)) { $bagE[$k] = New-Object System.Collections.Generic.List[object] }
                $bagE[$k].Add($env[$k])
            }
        }
    }
    $items = New-Object System.Collections.Generic.List[object]
    $unres = New-Object System.Collections.Generic.List[object]
    $imports = New-Object System.Collections.Generic.List[object]
    # the install's wiring (review 3.1.112 B2): name -> the distinct values the engine jobs carried
    $wiring = [ordered]@{}; $connVals = [ordered]@{}
    $addWire = { param($bag, [string]$n, [object[]]$vals) if (-not $bag.Contains($n)) { $bag[$n] = [System.Collections.Generic.List[string]]::new() }
        foreach ($x in $vals) { $t = "$x".Trim(); if ($t -and -not $bag[$n].Contains($t) -and -not ([object]::ReferenceEquals($bag, $wiring) -and $bag[$n] -contains $t)) { $bag[$n].Add($t) } } }
    $rowAt = { param($n, $g) if ($g -ne 'updater' -and $rowBy.ContainsKey("$n|engine:$g")) { return [pscustomobject]@{ Scope = "engine:$g"; Row = $rowBy["$n|engine:$g"] } }; if ($rowBy.ContainsKey("$n|solution")) { return [pscustomobject]@{ Scope = 'solution'; Row = $rowBy["$n|solution"] } }; $null }
    # every (setting name, group) the jobs carry, by the key it moves to
    $want = [ordered]@{}   # key -> group -> @{ Cfg; CfgValues; Env; EnvValues; Map }
    $addWant = { param($key, $grp, $kind, $vals, $m)
        if (-not $want.Contains($key)) { $want[$key] = [ordered]@{} }
        if (-not $want[$key].Contains($grp)) { $want[$key][$grp] = [pscustomobject]@{ Cfg = $false; CfgValues = @(); Env = $false; EnvName = ''; EnvValues = @(); Map = $null } }
        $w = $want[$key][$grp]
        if ($kind -eq 'cfg') { $w.Cfg = $true; $w.CfgValues = @(foreach ($x in $vals) { $x }) } else { $w.Env = $true; $w.EnvName = $m.Env; $w.EnvValues = @(foreach ($x in $vals) { $x }); $w.Map = $m }
    }
    foreach ($gname in @($groups.Keys)) {
        $gs = $groups[$gname]
        foreach ($n in @($gs.Cfg.Keys)) {
            $cls = Get-SIDataMoveClass -Name $n -CatalogByName $catBy -Retired $Retired
            switch ($cls) {
                'setting' { $set = @(foreach ($x in $gs.Cfg[$n]) { if (-not (Test-SIDataMoveUnset -Text ([string]$x) -Setting $catBy[$n])) { $x } }); if ($set.Count) { & $addWant $n $gname 'cfg' $set $null } }
                'secret'  { $unres.Add([pscustomobject]@{ Name = $n; Group = $gname; Why = 'a secret setting travels as a Key Vault reference, never as a job value -- its Key Vault secret name is set as the setting' }) }
                'install-record' { if ($gname -ne 'updater') { & $addWire $wiring $n $gs.Cfg[$n] } }
                'connector'      { if ($gname -ne 'updater') { & $addWire $connVals $n $gs.Cfg[$n] } }
                'unknown' {
                    $read = $false; if ($Reads) { $read = [bool](Test-SIDataMoveNameRead -Reads $Reads -Name $n) }
                    if ($read) { $unres.Add([pscustomobject]@{ Name = $n; Group = $gname; Why = 'not in the settings catalog, and this release''s code still reads it -- it cannot be stored' }) }
                    else { $items.Add([pscustomobject]@{ Name = $n; Group = $gname; Scope = ''; Today = $null; TodaySource = 'job (no reader)'; Type = ''; Class = 'unknown'; Note = 'no code of this release reads it' }) }
                }
                'db-owned' {
                    if ($n -eq 'SI_Pipeline_StartTime') {
                        $v = "$($gs.Cfg[$n][0])".Trim()
                        $rowAny = @($rowBy.Keys | Where-Object { $_ -like 'SI_Pipeline_StartTime|*' }).Count -gt 0
                        if ($v -match '^([01]\d|2[0-3]):[0-5]\d$' -and $script:SIDataMoveShippedStarts -notcontains $v -and -not $rowAny -and -not $FlowStart) {
                            & $addWant $n $gname 'cfg' $gs.Cfg[$n] $null
                            if ($gs.Cfg.ContainsKey('SI_Pipeline_TimeZone')) { & $addWant 'SI_Pipeline_TimeZone' $gname 'cfg' $gs.Cfg['SI_Pipeline_TimeZone'] $null }
                        }
                    }
                }
                default { }
            }
        }
        foreach ($m in $map) {
            if (-not $gs.Env.ContainsKey($m.Env)) { continue }
            if ($m.Group -eq 'updater' -and $gname -ne 'updater') { continue }
            if ($m.Group -eq 'engine' -and $gname -eq 'updater') { continue }
            $key = [string]$m.Key
            if ($m.Group -eq 'engine') {
                $eng = if ($gname -eq 'risk-analysis') { 'risk-analysis' } else { $gname }
                $key = $key.Replace('{Suffix}', (Get-SIDataMoveEngineSuffix -Engine $eng)).Replace('{Engine}', $eng)
                if (-not $catBy.ContainsKey($key)) {
                    # a per-engine key the catalog has not got: the job value is not stored -- a difference unless the reader ignored it
                    $ign = @(@(foreach ($x in $gs.Env[$m.Env]) { $x }) | Where-Object { (ConvertFrom-SIDataMoveMapValue -Text ([string]$_) -Decode $m.Decode).Applies }).Count -eq 0
                    if (-not $ign) { $unres.Add([pscustomobject]@{ Name = $m.Env; Group = $gname; Why = ('the job value {0} has no setting for this engine ({1} is not in the catalog)' -f $m.Env, $key) }) }
                    continue
                }
            }
            & $addWant $key $gname 'env' $gs.Env[$m.Env] $m
        }
        if ($gname -eq 'updater' -and $updSource.Count -and $catBy.ContainsKey($script:SIDataMoveSourceKey)) {
            & $addWant $script:SIDataMoveSourceKey $gname 'env' $updSource.ToArray() ([pscustomobject]@{ Env = $script:SIDataMoveSourceEnv; Key = $script:SIDataMoveSourceKey; Group = 'updater'; Decode = 'text'; Wins = 'env' })
        }
    }
    foreach ($key in @($want.Keys)) {
        $def = $catBy[$key]; $type = if ($def) { [string]$def.type } else { '' }
        $todays = [ordered]@{}
        foreach ($gname in @($want[$key].Keys)) {
            $w = $want[$key][$gname]
            # the values of one group's jobs must agree (one row per engine)
            $cfgVals = @($w.CfgValues | ForEach-Object { Get-SIDataMoveAgreeText -Value (ConvertFrom-SIDataMoveEnvValue -Text ([string]$_)) -Type $type -Name $key } | Sort-Object -Unique)
            $envDec = @($w.EnvValues | ForEach-Object { ConvertFrom-SIDataMoveMapValue -Text ([string]$_) -Decode $(if ($w.Map) { $w.Map.Decode } else { 'text' }) })
            $envVals = @($envDec | Where-Object { $_.Applies } | ForEach-Object { Get-SIDataMoveAgreeText -Value $_.Value -Type $type -Name $key } | Sort-Object -Unique)
            $jobCount = $groups[$gname].Jobs.Count
            # (review 3.1.112, a real 3.1.111 shape: SI_CFG_SI_RA_Findings on the Detailed Risk Analysis job only) a job of the
            # group that does NOT carry the name ran with the stored row, else the shipped default -- when that is the value the
            # other jobs carry, the group agrees
            $cfgPartial = $w.Cfg -and $jobCount -ne @($w.CfgValues).Count
            if ($cfgPartial -and $cfgVals.Count -eq 1) {
                $rowP = & $rowAt $key $gname
                $missText = if ($rowP) { Get-SIDataMoveAgreeText -Value (Get-SIDataMoveRowValue -Row $rowP.Row).Value -Type $type -Name $key }
                            elseif (@(Get-SIDataMoveOwnUnsetNames) -contains $key) { if (Test-SIDataMoveMailUnsetSame -Jobs $groups[$gname].JobEnvs.ToArray() -RowBy $rowBy -Group $gname -Value (ConvertFrom-SIDataMoveEnvValue -Text ([string]@($w.CfgValues)[0]))) { [string]$cfgVals[0] } }
                            elseif ($def -and $def.PSObject.Properties['default']) { Get-SIDataMoveAgreeText -Value $def.default -Type $type -Name $key }
                            else { $null }
                if ($null -ne $missText -and $missText -ceq [string]$cfgVals[0]) { $cfgPartial = $false }
            }
            $wins = if ($w.Map) { [string]$w.Map.Wins } else { 'setting' }
            $row = & $rowAt $key $gname
            # (3.1.121) the same for a job value of the map: a job without it ran with the shipped default (no stored row, no SI_CFG_ value)
            # (3.1.121) a value its reader ignored (blank, not a number) is no value: that job is one WITHOUT it. No job with a value that
            # applies = nothing to compare. What a job without it ran with: the stored row, else the SI_CFG_ value every job carries, else
            # the shipped default; a value that only counts when it is "on" (envtrue) and is not on changes nothing
            $envUsed = @($envDec | Where-Object { $_.Applies })
            $envPartial = $envUsed.Count -gt 0 -and $jobCount -ne $envUsed.Count
            if ($envPartial -and $envVals.Count -eq 1) {
                $missEnv = $null
                if ($wins -eq 'envtrue' -and -not (Test-SIDataMoveTruthy $envUsed[0].Value)) { $missEnv = [string]$envVals[0] }
                elseif ($row) { $rowE = Get-SIDataMoveRowValue -Row $row.Row; if (-not $rowE.Kv) { $missEnv = Get-SIDataMoveAgreeText -Value $rowE.Value -Type $type -Name $key } }
                elseif ($w.Cfg) { if (-not $cfgPartial -and $cfgVals.Count -eq 1) { $missEnv = [string]$cfgVals[0] } }
                elseif ($def -and $def.PSObject.Properties['default'] -and $null -ne $def.default -and @(Get-SIDataMoveOwnUnsetNames) -notcontains $key) { $missEnv = Get-SIDataMoveAgreeText -Value $def.default -Type $type -Name $key }
                if ($null -ne $missEnv -and $missEnv -ceq [string]$envVals[0]) { $envPartial = $false }
            }
            # (3.1.121) one value for the whole install (the consent): a job without the name is "not set" -- it has no say (a job an update
            # made before the install command wrote the answer on the others). Two answers that differ still hold
            if ($script:SIDataMoveSolutionOnly -contains $key -and @(@($cfgVals) + @($envVals) | Sort-Object -Unique).Count -le 1) { $cfgPartial = $false; $envPartial = $false }
            # (fix 3.1.113) a stored row that every job of the group ran with decides: the jobs' own values were never used
            $rowDecides = [bool]$row -and $wins -in 'setting', 'rowfirst'
            if (-not $rowDecides -and ($cfgVals.Count -gt 1 -or $envVals.Count -gt 1 -or $cfgPartial -or $envPartial)) {
                $unres.Add([pscustomobject]@{ Name = $key; Group = $gname; Why = ('the jobs of {0} carry different values ({1})' -f $gname, ($groups[$gname].Jobs.ToArray() -join ', ')) }); continue
            }
            $rowV = if ($row) { Get-SIDataMoveRowValue -Row $row.Row } else { $null }
            $cfgT = if ($w.Cfg) { [string]@($w.CfgValues)[0] } else { '' }
            # (jobs that differ only by blanks around a text: the one without them is kept)
            if ($type -in 'text', 'enum', 'string') { foreach ($x in $w.CfgValues) { if (([string]$x).Length -lt $cfgT.Length) { $cfgT = [string]$x } } }
            $cfgV = if ($w.Cfg) { ConvertFrom-SIDataMoveEnvValue -Text $cfgT } else { $null }
            $envApplies = $w.Env -and @($envDec | Where-Object { $_.Applies }).Count -gt 0
            $envV = if ($envApplies) { @($envDec | Where-Object { $_.Applies })[0].Value } else { $null }
            $t = $null; $src = 'default'
            if ($wins -eq 'env' -and $envApplies) { $t = $envV; $src = 'job:' + $w.EnvName }
            elseif ($wins -eq 'envtrue' -and $envApplies -and (Test-SIDataMoveTruthy $envV)) { $t = $true; $src = 'job:' + $w.EnvName }
            elseif ($row) { if ($rowV.Kv) { $t = 'keyvault:' + $rowV.Kv } else { $t = $rowV.Value }; $src = 'sql:' + $row.Scope }
            # (fix 3.1.113) the Risk Analysis job values: after the row, before SI_CFG_ (Start-RiskAnalysisInContainer.ps1 :88 / :162 / :380)
            elseif ($wins -eq 'rowfirst' -and $envApplies) { $t = $envV; $src = 'job:' + $w.EnvName }
            elseif ($w.Cfg) { $t = $cfgV; $src = 'job:SI_CFG_' + $key }
            elseif ($envApplies -and $wins -ne 'envtrue') { $t = $envV; $src = 'job:' + $w.EnvName }
            $typed = ConvertTo-SIDataMoveTyped -Value $t -Type $type
            $item = [pscustomobject]@{ Name = $key; Group = $gname; Scope = ''; Today = $t; TodayText = $typed.Text; TodaySource = $src; Type = $type; Class = 'setting'; Note = ''; Row = $row; Wins = $wins; Ruled = ''; RuledSame = $false }
            $items.Add($item)
            $todays[$gname] = $item
        }
        # what has to be imported: groups whose value came from a job and no row gives it
        $need = @($todays.Values | Where-Object { $_.TodaySource -like 'job:*' })
        if (-not $need.Count) { continue }
        # (fix 3.1.113) a job value that beat an existing row (Wins env / envtrue); the row is never changed:
        #   * the row is at SOLUTION scope and the group is an engine: an engine:<group> row with today's job value is imported --
        #     engine scope wins over solution for that engine, so it runs exactly as today and the customer's row stays as it is;
        #   * the row is at the group's own engine scope, or the group is the updater (it reads the solution scope only): today's
        #     value cannot be kept without changing that row. A job value over a row is a DELIBERATE override (a support
        #     off-switch such as SI_UPDATER_IDENTITY_CLEANUP=off, the engine-image block, the update source, an engine's sinks):
        #     it HOLDS, as in 3.1.112, and support looks at it (security review 3.1.114 B1: never switched on silently).
        $blocked = @($need | Where-Object { $_.Row })
        foreach ($b in $blocked) {
            if ($b.Group -ne 'updater' -and [string]$b.Row.Scope -eq 'solution') {
                $tv = (ConvertTo-SIDataMoveTyped -Value $b.Today -Type $type).Value
                $why = $null; if ($def) { try { $why = Test-SISettingValue -Setting $def -Value $tv } catch { $why = $null } }
                if ($why) { $b.Note = ('the job value beat the stored solution row today and does not fit the setting ({0})' -f $why); continue }
                $imports.Add([pscustomobject]@{ Name = $key; Scope = ('engine:' + $b.Group); Value = $tv; Groups = @($b.Group); Source = $b.TodaySource })
                $b.Scope = 'engine:' + $b.Group
                $b.Ruled = $script:SIDataMoveRuledEngineRow
                $b.Note = ('the job value beat the stored solution row; an engine:{0} row keeps it for this engine, the solution row is kept' -f $b.Group)
            } else {
                $b.Note = ('the job value beat the stored {0} row today (a deliberate override on the job); the row is kept -- support decides which value the install keeps' -f $b.Row.Scope)
            }
        }
        $need = @($need | Where-Object { -not $_.Row })
        if (-not $need.Count) { continue }
        $all = @($todays.Values)
        $same = @($all | ForEach-Object { $_.TodayText } | Sort-Object -Unique).Count -eq 1
        $solHas = $rowBy.ContainsKey("$key|solution")
        # a solution row reaches every group that reads the name: only when each of them carries it with this value. Who
        # reads it: an updater value -- the updater; an install-wide switch -- every group; an engine's own key -- that engine;
        # an SI_CFG_ name -- every engine group (and the updater when it carries the name)
        $grpOf = @($want[$key].Values | Where-Object { $_.Map } | ForEach-Object { [string]$_.Map.Group } | Sort-Object -Unique)
        # (a group of scale-out workers only is no reader of its own: its values never decide)
        $readGroups = @($groups.Keys | Where-Object { $groups[$_].Jobs.Count -gt 0 })
        $readers = if ($grpOf -contains 'install') { @($readGroups) }
                   elseif ($grpOf -contains 'updater') { @('updater') }
                   elseif ($grpOf -contains 'engine') { @($todays.Keys) }
                   else { @(@($readGroups | Where-Object { $_ -ne 'updater' }) + @($todays.Keys | Where-Object { $_ -eq 'updater' }) | Sort-Object -Unique) }
        # (3.1.121) one value for the whole install: an engine whose jobs do not carry it is "not set" and has no say; one whose
        # jobs disagree (unresolved above) still counts
        if ($script:SIDataMoveSolutionOnly -contains $key) { $readers = @($want[$key].Keys) }
        $everyReader = @($readers | Where-Object { -not $todays.Contains($_) }).Count -eq 0
        $valid = $true
        if ($def) { $why = $null; try { $why = Test-SISettingValue -Setting $def -Value (ConvertTo-SIDataMoveTyped -Value $need[0].Today -Type $type).Value } catch { $why = $null }; if ($why) { $valid = $false; foreach ($x in $need) { $x.Note = ('the value does not fit the setting ({0})' -f $why) } } }
        if (-not $valid) { continue }
        # a job value of one engine (SI_ASSET_LIMIT, SI_RA_SEND_MAIL, ...) applied to that engine's jobs only: always its engine's row
        $forceEngine = $grpOf -contains 'engine'
        if ($same -and -not $solHas -and $everyReader -and -not $forceEngine -and @($all).Count -eq @($need).Count) {
            $imports.Add([pscustomobject]@{ Name = $key; Scope = 'solution'; Value = (ConvertTo-SIDataMoveTyped -Value $need[0].Today -Type $type).Value; Groups = @($need | ForEach-Object { $_.Group }); Source = $need[0].TodaySource })
            foreach ($x in $need) { $x.Scope = 'solution' }
        } elseif ($script:SIDataMoveSolutionOnly -contains $key) {
            foreach ($x in $need) { $x.Note = 'one value for the whole install: the jobs disagree' }
        } else {
            foreach ($x in $need) {
                if ($x.Group -eq 'updater') { $x.Note = 'the updater reads only the install-wide value, and the jobs disagree'; continue }
                $tv = (ConvertTo-SIDataMoveTyped -Value $x.Today -Type $type).Value
                if ($def) { $why = $null; try { $why = Test-SISettingValue -Setting $def -Value $tv } catch { $why = $null }; if ($why) { $x.Note = ('the value does not fit the setting ({0})' -f $why); continue } }
                $imports.Add([pscustomobject]@{ Name = $key; Scope = ('engine:' + $x.Group); Value = $tv; Groups = @($x.Group); Source = $x.TodaySource })
                $x.Scope = 'engine:' + $x.Group
            }
        }
    }
    # (fix 3.1.113) the Risk Analysis scale-out workers: their values never decided above. Where one ran with another value than
    # its producers (no stored row decided for both) of a key it reads, the difference is recorded ruled: the worker follows its
    # producer from now on (Same = 1, never a hold). The keys a worker never reads ($script:SIDataMoveWorkerUnread) are left out.
    $ruled = New-Object System.Collections.Generic.List[object]
    foreach ($gname in @($groups.Keys)) {
        $gs = $groups[$gname]
        if (-not $gs.Workers.Count) { continue }
        $wv = [ordered]@{}
        foreach ($n in @($gs.WCfg.Keys)) {
            $wcls = Get-SIDataMoveClass -Name $n -CatalogByName $catBy -Retired $Retired
            # (review 3.1.114) a secret as a worker's job value is flagged as on any other job
            if ($wcls -eq 'secret') { if (@($unres | Where-Object { $_.Name -eq $n -and $_.Group -eq $gname }).Count) { continue }; $unres.Add([pscustomobject]@{ Name = $n; Group = $gname; Why = 'a secret setting travels as a Key Vault reference, never as a job value (on the scale-out worker) -- its Key Vault secret name is set as the setting' }); continue }
            if ($wcls -ne 'setting') { continue }
            $wt = [string]$catBy[$n].type
            $wv[$n] = [pscustomobject]@{ Cfg = @(foreach ($x in $gs.WCfg[$n]) { $v = ConvertFrom-SIDataMoveEnvValue -Text ([string]$x); [pscustomobject]@{ V = $v; T = (ConvertTo-SIDataMoveTyped -Value $v -Type $wt).Text } }); Env = @() }
        }
        foreach ($m in $map) {
            if ($m.Group -ne 'engine' -or -not $gs.WEnv.ContainsKey($m.Env)) { continue }
            $k = ([string]$m.Key).Replace('{Suffix}', (Get-SIDataMoveEngineSuffix -Engine $gname)).Replace('{Engine}', $gname)
            if (-not $catBy.ContainsKey($k)) { continue }
            $wt = [string]$catBy[$k].type
            $dec = @(foreach ($x in $gs.WEnv[$m.Env]) { $d = ConvertFrom-SIDataMoveMapValue -Text ([string]$x) -Decode $m.Decode; if ($d.Applies) { [pscustomobject]@{ V = $d.Value; T = (ConvertTo-SIDataMoveTyped -Value $d.Value -Type $wt).Text } } })
            if (-not $dec.Count) { continue }
            if (-not $wv.Contains($k)) { $wv[$k] = [pscustomobject]@{ Cfg = @(); Env = @() } }
            $wv[$k].Env = $dec
        }
        foreach ($k in @($wv.Keys)) {
            if ($script:SIDataMoveWorkerUnread -contains $k) { continue }
            if (& $rowAt $k $gname) { continue }
            # what the worker ran with: its own job value (after a row, before SI_CFG_ -- the Risk Analysis order), else its SI_CFG_
            $mine = if (@($wv[$k].Env).Count) { @($wv[$k].Env) } else { @($wv[$k].Cfg) }
            $it = @($items | Where-Object { $_.Name -eq $k -and $_.Group -eq $gname }) | Select-Object -First 1
            $theirs = if ($it) { [string]$it.TodayText } else { $null }
            $diff = @($mine | Where-Object { [string]$_.T -cne $theirs })
            if (-not $diff.Count) { continue }
            $ruled.Add([pscustomobject]@{ Name = $k; Scope = ('engine:' + $gname); Before = $diff[0].V; BeforeSource = ('job:' + ($gs.Workers.ToArray() -join ',')); After = $(if ($it) { $it.Today } else { $null })
                                          AfterSource = $script:SIDataMoveRuledWorker; Same = $true; Where = 'support'
                                          Why = ('the scale-out worker ran with another value than its producer ({0}); from now on it runs with its producer''s' -f $(if ($it) { $it.TodaySource } else { 'the stored row or the default' })) })
        }
    }
    # the ring: SI_UPDATER_RING on the updater's jobs (all the same, 0-3)
    $ringU = @($ringVals | Sort-Object -Unique)
    $ring = [pscustomobject]@{ Present = ($ringU.Count -gt 0); Values = $ringU; Ring = $null; Why = '' }
    if ($ringU.Count -eq 1) { $n = 0; if ([int]::TryParse($ringU[0], [ref]$n) -and $n -ge 0 -and $n -le 3) { $ring.Ring = $n } else { $ring.Why = ('SI_UPDATER_RING is "{0}", not 0-3' -f $ringU[0]) } }
    elseif ($ringU.Count -gt 1) { $ring.Why = ('the updater''s jobs carry different rings ({0})' -f ($ringU -join ', ')) }
    [pscustomobject]@{ Imports = $imports.ToArray(); Items = $items.ToArray(); Unresolved = $unres.ToArray(); Groups = @($groups.Keys); Ring = $ring; Ruled = $ruled.ToArray()
                       EditionJobs = $editionJobs.ToArray(); Source = @($sourceVals | Sort-Object -Unique)
                       Wiring = (ConvertTo-SIDataMoveNameValues -Bag $wiring); Connector = (ConvertTo-SIDataMoveNameValues -Bag $connVals)
                       VulnRun = [pscustomobject]@{ Jobs = $vulnJobs; ProDatabase = ($vulnJobs -gt 0 -and $vulnNoDb -eq 0) } }
}

function Get-SIDataMoveCompare {
    <#
        PURE. The row-by-row compare (cfg.DataMoveResult). -Plan (New-SIDataMovePlan, its Items: today), -RowsAfter (cfg.Setting
        read again after the import), -Catalog. After, per (name, group): the row at engine:<group>, then solution, else the
        shipped default ('default' on both sides when neither side has a value). Plus every Unresolved entry (Same = 0) and
        -Extra rows (the ring, the derived route / connected rows, the install's wiring). Returns [@{ Name; Scope; Before;
        BeforeSource; After; AfterSource; Same; Why; Where }] -- Where (review 3.1.112 B2): where a difference is put right:
        'settings' (a catalog setting: the Settings page), 'connectors' (Configuration > Connectors) or 'support' (not a customer
        setting: Invardia support).
    #>
    param([Parameter(Mandatory)]$Plan, [AllowEmptyCollection()][object[]]$RowsAfter = @(), [Parameter(Mandatory)][object[]]$Catalog, [object[]]$Extra = @())
    $rowBy = @{}; foreach ($r in @($RowsAfter)) { if (-not $r) { continue }; $n = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Name'] } else { $r.Name }); $sc = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Scope'] } else { $r.Scope }); $rowBy["$n|$sc"] = $r }
    $catNames = @{}; foreach ($s in @($Catalog)) { if ($s) { $catNames[[string]$s.name] = $true } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($it in @($Plan.Items)) {
        $scopeOf = if ($it.Group -eq 'updater') { 'solution' } else { 'engine:' + $it.Group }
        if ($it.Class -eq 'unknown') { $out.Add([pscustomobject]@{ Name = $it.Name; Scope = $scopeOf; Before = $null; BeforeSource = $it.TodaySource; After = $null; AfterSource = 'none'; Same = $true; Why = $it.Note; Where = 'support' }); continue }
        $row = $null; $rs = ''
        if ($it.Group -ne 'updater' -and $rowBy.ContainsKey("$($it.Name)|engine:$($it.Group)")) { $row = $rowBy["$($it.Name)|engine:$($it.Group)"]; $rs = 'sql:engine:' + $it.Group }
        elseif ($rowBy.ContainsKey("$($it.Name)|solution")) { $row = $rowBy["$($it.Name)|solution"]; $rs = 'sql:solution' }
        $after = $null; $afterText = 'default'
        if ($row) { $rv = Get-SIDataMoveRowValue -Row $row; if ($rv.Kv) { $after = 'keyvault:' + $rv.Kv } else { $after = $rv.Value }; $afterText = (ConvertTo-SIDataMoveTyped -Value $after -Type $it.Type).Text }
        else { $rs = 'default' }
        $beforeText = if ($it.TodaySource -eq 'default') { 'default' } else { $it.TodayText }
        $same = ($beforeText -ceq $afterText) -or ($it.TodaySource -eq 'default' -and $rs -eq 'default')
        # (fix 3.1.113) a job value that beat a stored row: ruled, never a hold -- recorded with its rule as AfterSource
        $ruledAs = if ($it.PSObject.Properties['Ruled'] -and "$($it.Ruled)") { [string]$it.Ruled } else { '' }
        if ($ruledAs -and -not $same -and $it.PSObject.Properties['RuledSame'] -and [bool]$it.RuledSame) { $same = $true }
        $why = if ($ruledAs -and $same) { [string]$it.Note } elseif ($same) { '' } elseif ($it.Note) { $it.Note } else { 'the value after the move differs' }
        $out.Add([pscustomobject]@{ Name = $it.Name; Scope = $scopeOf; Before = $it.Today; BeforeSource = $it.TodaySource; After = $after; AfterSource = $(if ($ruledAs -and $same) { $ruledAs } else { $rs }); Same = [bool]$same; Why = $why; Where = 'settings' })
    }
    # (fix 3.1.113) a scale-out worker that ran with another value than its producer: recorded ruled (Same = 1)
    if ($Plan.PSObject.Properties['Ruled']) { foreach ($r in @($Plan.Ruled)) { if ($r) { $out.Add($r) } } }
    foreach ($u in @($Plan.Unresolved)) {
        $out.Add([pscustomobject]@{ Name = $u.Name; Scope = $(if ($u.Group -eq 'updater' -or -not $u.Group) { 'solution' } else { 'engine:' + $u.Group }); Before = $null; BeforeSource = 'job'; After = $null; AfterSource = 'none'; Same = $false; Why = $u.Why
                                    Where = $(if ($catNames.ContainsKey([string]$u.Name)) { 'settings' } else { 'support' }) })
    }
    foreach ($x in @($Extra)) {
        if (-not $x) { continue }
        if (-not $x.PSObject.Properties['Where']) { $x | Add-Member -NotePropertyName Where -NotePropertyValue 'support' }
        $out.Add($x)
    }
    $out.ToArray()
}

# ===================================================================================================================
#  THE INSTALL'S WIRING (DATA-SI3-B004, review 3.1.112 B2): what every guided install put on every engine job and that is no
#  customer setting -- the identity ledger and the web app's sign-in app (the install record), the vulnerability close-loop
#  (its connector row). Never a Settings field; never a value lost; a different value already recorded = a difference.
# ===================================================================================================================
function Get-SIDataMoveRecordProp {
    <# PURE. One key of a record (object / hashtable), trimmed text; '' when it has none. #>
    param([AllowNull()]$Record, [Parameter(Mandatory)][string]$Key)
    if ($null -eq $Record) { return '' }
    if ($Record -is [System.Collections.IDictionary]) { if ($Record.Contains($Key)) { return "$($Record[$Key])".Trim() } else { return '' } }
    if ($Record.PSObject.Properties[$Key]) { return "$($Record.$Key)".Trim() }
    ''
}

function Get-SIDataMoveInstallRecord {
    <# The install record cfg.InstallState 'InstallNames' as an object ($null = none). Throws when it cannot be read. #>
    param([Parameter(Mandatory)]$Store)
    $row = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames';" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ }) | Select-Object -First 1
    if (-not $row) { return $null }
    $v = [string]$(if ($row -is [System.Collections.IDictionary]) { $row['Value'] } else { $row.Value })
    if (-not $v.Trim()) { return $null }
    try { ConvertFrom-Json -InputObject $v } catch { $null }
}

function Get-SIDataMoveRecordMergeSql {
    <# The merge of ONE key (@Key = '$.<key>', @KeyValue) into cfg.InstallState 'InstallNames' -- every other key kept. #>
@'
SET NOCOUNT ON; SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @cur NVARCHAR(MAX) = (SELECT Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'InstallNames');
IF @cur IS NULL OR ISJSON(@cur) <> 1 SET @cur = N'{}';
DECLARE @new NVARCHAR(MAX) = JSON_MODIFY(@cur, @Key, @KeyValue);
IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'InstallNames')
    UPDATE cfg.InstallState SET Value = @new, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = LEFT(@By, 256) WHERE Name = N'InstallNames' AND Value <> @new;
ELSE
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'InstallNames', @new, NULL, LEFT(@By, 256));
COMMIT;
'@
}

function ConvertTo-SIDataMoveNameValues {
    <# PURE. A name -> list bag as a plain hashtable: string key -> string[] (a value list indexes and counts the same in PowerShell 5.1 and 7). #>
    param([System.Collections.IDictionary]$Bag)
    $out = [ordered]@{}
    if ($Bag) { foreach ($k in @($Bag.Keys)) { $ks = [string]$k; $out[$ks] = [string[]]@(foreach ($x in $Bag[$ks]) { [string]$x }) } }
    $out
}

function Get-SIDataMoveWiringValues {
    <# PURE. The wiring the ENGINE jobs carry (-Jobs, ARM shape): @{ Record = name -> distinct values; Connector = name -> distinct
       values }. (The post-roll run fills the record from the jobs again: 3.1.112 leaves the values on the jobs.) #>
    param([AllowEmptyCollection()][object[]]$Jobs = @())
    $rec = [ordered]@{}; $con = [ordered]@{}; $wm = Get-SIDataMoveWiringMap
    foreach ($j in @($Jobs | Where-Object { $_ })) {
        $g = Get-SIDataMoveJobGroup -Job $j
        if (-not $g -or $g -eq 'updater') { continue }
        foreach ($e in @(Get-SIDataMoveJobEnv -Job $j)) {
            if ($e.SecretRef -or -not $e.Name.StartsWith($script:SIDataMoveCfgPrefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $n = $e.Name.Substring($script:SIDataMoveCfgPrefix.Length); $v = "$($e.Value)".Trim()
            if (-not $v) { continue }
            $bag = if ($wm.Contains($n)) { $rec } elseif ($n -match $script:SIDataMoveConnectorRx) { $con } else { $null }
            if ($null -eq $bag) { continue }
            if (-not $bag.Contains($n)) { $bag[$n] = New-Object System.Collections.Generic.List[string] }
            # (a server, database or app id in other capitals is the same one, as the compare with the record says too)
            if (-not $bag[$n].Contains($v) -and -not ($wm.Contains($n) -and $bag[$n] -contains $v)) { $bag[$n].Add($v) }
        }
    }
    [pscustomobject]@{ Record = (ConvertTo-SIDataMoveNameValues -Bag $rec); Connector = (ConvertTo-SIDataMoveNameValues -Bag $con) }
}

function Invoke-SIDataMoveRecordFill {
    <#
        The install record keys (ledgerSqlServer, ledgerDatabase, managementAppId) from the values the engine jobs carried
        (-Values: name -> distinct values): a key the record has not got is written (-Apply; the updater may write the record,
        the engine is refused by its trigger); a key it has is never changed. Returns the compare rows (Scope 'install',
        Where 'support'): Same when the record names what the jobs carried; a different value, or jobs that disagree = a
        difference. Throws when the record cannot be read or written (the caller holds si-upd-0829).
    #>
    param([Parameter(Mandatory)]$Store, [System.Collections.IDictionary]$Values = @{}, [switch]$Apply, [string]$By = 'data-move')
    $rows = New-Object System.Collections.Generic.List[object]
    if (-not $Values -or -not $Values.Count) { return @() }
    $rec = Get-SIDataMoveInstallRecord -Store $Store; $wm = Get-SIDataMoveWiringMap
    foreach ($nk in @($Values.Keys)) {
        $n = [string]$nk
        $k = [string]$wm[$n]; if (-not $k) { continue }
        $vals = [string[]]@($Values[$n])
        if ($vals.Count -ne 1) {
            $rows.Add([pscustomobject]@{ Name = $n; Scope = 'install'; Before = ($vals -join ' | '); BeforeSource = ('job:' + $script:SIDataMoveCfgPrefix + $n); After = (Get-SIDataMoveRecordProp -Record $rec -Key $k); AfterSource = 'install record ' + $k
                                         Same = $false; Why = 'the engine jobs carry different values -- one install has one'; Where = 'support' })
            continue
        }
        $v = [string]$vals[0]
        $have = Get-SIDataMoveRecordProp -Record $rec -Key $k
        $src = 'install record ' + $k
        if (-not $have) {
            if ($Apply) {
                $null = & $Store.Invoke (Get-SIDataMoveRecordMergeSql) ([ordered]@{ Key = ('$.' + $k); KeyValue = $v; By = $By }) 'nonquery'
                $rec = Get-SIDataMoveInstallRecord -Store $Store
                $have = Get-SIDataMoveRecordProp -Record $rec -Key $k
            } else { $have = $v; $src += ' (would be written)' }
        }
        $same = [string]::Equals($have, $v, [StringComparison]::OrdinalIgnoreCase)
        $rows.Add([pscustomobject]@{ Name = $n; Scope = 'install'; Before = $v; BeforeSource = ('job:' + $script:SIDataMoveCfgPrefix + $n); After = $have; AfterSource = $src; Same = $same
                                     Why = $(if ($same) { '' } else { 'the install record already names another value -- it is not changed' }); Where = 'support' })
    }
    $rows.ToArray()
}

function Get-SIDataMoveVulnArming {
    <#
        PURE. How 3.1.111 (8bdb579684) ARMED the vulnerability close-loop's settings fallback -- the run it made when no
        cfg.Connector row of the vulnerability direction existed (container\_shared\SI-ContainerConfig.ps1 'asset-vulnerabilities'
        -> engine\asset-cmdb\Invoke-SIVulnLoop.ps1 -> Resolve-SIVulnLoopConnectors / Get-SIConnectorLegacyEntry). -Values: the
        close-loop values as 3.1.111 read them (name -> value: SI_VulnSync_Run, SI_VulnSync_AllowCreate, SI_VulnSync_AllowClose,
        SI_Cmdb_Run, SI_Cmdb_AllowCreate). -ProDatabase: the close-loop job ran with SI_ProSqlServer + SI_ProSqlDatabase.
          * with its Pro database (every 3.1 install): whatif only when SI_VulnSync_Run is 'plan' (unset = apply); the job armed
            NEITHER create NOR close (it passed no -AllowCreate / -AllowClose; SI_VulnSync_AllowCreate / _AllowClose were not read);
          * without it: SI_VulnSync_Run, else SI_Cmdb_Run; anything but 'apply' (unset too) = whatif; create = SI_VulnSync_AllowCreate,
            else SI_Cmdb_AllowCreate; close = SI_VulnSync_AllowClose (unset = off).
        Returns @{ Mode ('apply' | 'whatif'); AllowCreate; AllowClose; Rule (the words) }.
    #>
    param([hashtable]$Values = @{}, [bool]$ProDatabase = $true)
    $txt = { param($n) if ($Values.ContainsKey($n) -and $null -ne $Values[$n]) { "$($Values[$n])".Trim() } else { '' } }
    $on = { param($n) $v = $(if ($Values.ContainsKey($n)) { $Values[$n] } else { $null }); if ($v -is [bool]) { $v } else { "$v".Trim() -match '^(?i)(1|true|yes|\$true)$' } }
    if ($ProDatabase) {
        $plan = ((& $txt 'SI_VulnSync_Run').ToLowerInvariant() -eq 'plan')
        return [pscustomobject]@{ Mode = $(if ($plan) { 'whatif' } else { 'apply' }); AllowCreate = $false; AllowClose = $false
            Rule = ("3.1.111 with its database: SI_VulnSync_Run '{0}' = {1}; create and close were never armed" -f (& $txt 'SI_VulnSync_Run'), $(if ($plan) { 'plan only' } else { 'apply' })) }
    }
    $run = (& $txt 'SI_VulnSync_Run').ToLowerInvariant(); if (-not $run) { $run = (& $txt 'SI_Cmdb_Run').ToLowerInvariant() }
    $create = if (& $txt 'SI_VulnSync_AllowCreate') { [bool](& $on 'SI_VulnSync_AllowCreate') } else { [bool](& $on 'SI_Cmdb_AllowCreate') }
    [pscustomobject]@{ Mode = $(if ($run -eq 'apply') { 'apply' } else { 'whatif' }); AllowCreate = $create; AllowClose = [bool](& $on 'SI_VulnSync_AllowClose')
        Rule = ("3.1.111 without a database: run '{0}' (SI_VulnSync_Run, else SI_Cmdb_Run; not apply = plan only)" -f $run) }
}

function Format-SIDataMoveVulnRow {
    <# PURE. The close-loop connector as one compare text: 'Sql: <server> / <database>; <mode>, create on|off, close on|off[, switched off]'. #>
    param([string]$Server, [string]$Database, [string]$Mode, [bool]$AllowCreate, [bool]$AllowClose, [bool]$Enabled = $true)
    'Sql: {0} / {1}; {2}, create {3}, close {4}{5}' -f $Server, $Database, ([string]$Mode).Trim().ToLowerInvariant(), $(if ($AllowCreate) { 'on' } else { 'off' }), $(if ($AllowClose) { 'on' } else { 'off' }), $(if ($Enabled) { '' } else { ', switched off' })
}

function Invoke-SIDataMoveConnectorFill {
    <#
        The vulnerability close-loop's SI_VulnSync_* (-Values: name -> distinct values, from the engine jobs) as its connector
        row. 3.1.111's rule (Resolve-SIVulnLoopConnectors): a cfg.Connector row of the vulnerability direction decides; only
        without one did the run fall back to these values. So: a row there = nothing to do (Same: the registry decided before
        and decides after); no target, or no close-loop job = nothing ran, nothing runs (no row); ServiceNow = that close-loop is
        no longer run (ruled); Sql = the row 'vulnerability-sql' with the server / database of the jobs and EXACTLY the arming
        3.1.111 ran it with (Get-SIDataMoveVulnArming: mode, create, close -- a plan-only or report-only install stays so) --
        read back; the server, database, mode, create, close and switched-on are compared, so a row that would run differently
        is a difference (hold), never a silent change. -SettingValues: the close-loop settings rows after the import
        (SI_VulnSync_Run, SI_Cmdb_Run, SI_Cmdb_AllowCreate -- a stored row beat the job value in 3.1.111 too). -ProDatabase /
        -VulnJobs: New-SIDataMovePlan's VulnRun. Returns the compare rows (Scope 'connector', Where 'connectors'). Throws when
        the registry cannot be read.
    #>
    param([Parameter(Mandatory)]$Store, [System.Collections.IDictionary]$Values = @{}, [hashtable]$SettingValues = @{}, [switch]$Apply, [string]$By = 'data-move (import)', [string]$Reason = '',
          [bool]$ProDatabase = $true, [int]$VulnJobs = 1)
    if (-not $Values -or -not $Values.Count) { return @() }
    $mk = { param($same, $before, $after, $as, $why) [pscustomobject]@{ Name = 'SI_VulnSync_* (vulnerability connector)'; Scope = 'connector'; Before = $before; BeforeSource = ('job:' + $script:SIDataMoveCfgPrefix + 'SI_VulnSync_*'); After = $after; AfterSource = $as; Same = [bool]$same; Why = $why; Where = 'connectors' } }
    $multi = @(@($Values.Keys) | ForEach-Object { [string]$_ } | Where-Object { ([string[]]@($Values[$_])).Count -ne 1 })
    if ($multi.Count) { return @(& $mk $false ($multi -join ', ') $null 'none' 'the engine jobs carry different close-loop values -- one install has one') }
    $vals = @{}; foreach ($nk in @($Values.Keys)) { $n = [string]$nk; $vals[$n] = [string]([string[]]@($Values[$n]))[0] }
    foreach ($k in @($SettingValues.Keys)) { if (-not $vals.ContainsKey($k)) { $vals[$k] = $SettingValues[$k] } }
    $target = [string]$vals['SI_VulnSync_Target']
    $arm = Get-SIDataMoveVulnArming -Values $vals -ProDatabase $ProDatabase
    $before = if ($target -eq 'Sql') { Format-SIDataMoveVulnRow -Server ([string]$vals['SI_VulnSync_SqlServer']) -Database ([string]$vals['SI_VulnSync_SqlDatabase']) -Mode $arm.Mode -AllowCreate $arm.AllowCreate -AllowClose $arm.AllowClose } else { $target }
    # (3.1.114, the Community update proof) the connector registry's code is a Pro part (the seam's key
    # PUB-6: cmdb.connector), and so is the close-loop itself (cmdb.vulnloop): the Community copy carries neither, so a Community
    # install's SI_VulnSync_* values (the guided install puts them on every job) never ran a close-loop -- nothing ran, nothing
    # runs, and the values stay on the jobs (expand first). Never a hold, never a failed update. Every connector function below
    # is reached only past this guard (SIv3-DataMove: the move calls no Pro-only function outside it).
    if (-not (Get-Command -Name Read-SIConnectorRows -ErrorAction SilentlyContinue)) { return @(& $mk $true $before $null $script:SIDataMoveRuledNoCloseLoop 'the vulnerability close-loop is not part of this edition: it never ran here, and nothing runs after the move') }
    $rows = @(Read-SIConnectorRows -Store $Store)
    $vuln = @($rows | Where-Object { $_ -and (Test-SIConnectorRowIsVulnerability -Row $_) })
    if ($vuln.Count) { return @(& $mk $true $before ('cfg.Connector: ' + ((@($vuln | ForEach-Object { [string](Get-SIConnectorRowValue $_ 'Name') })) -join ', ')) 'connector registry (decides today and after)' '') }
    if ($target -notin 'Sql', 'ServiceNow') { return @(& $mk $true $before $null 'no target: nothing runs, as before' '') }
    if ($VulnJobs -lt 1) { return @(& $mk $true $before $null 'no close-loop job: nothing ran, nothing runs (no connector row)' '') }
    if ($target -eq 'ServiceNow') { return @(& $mk $true $before $null 'ruled: the ServiceNow close-loop is no longer run' '') }
    $one = ConvertTo-SIConnectorImportDefinition -Values $vals
    if (-not $one.Definition) { return @(& $mk $false $before $null 'none' $one.Problem) }
    # the import's definition (#865 makes a NEW install's own SQL target apply + create + close); the move keeps what THIS
    # install ran with in 3.1.111 instead -- an install that planned or only reported is not armed by the move
    $def = [ordered]@{}; foreach ($k in @($one.Definition.Keys)) { $def[$k] = $one.Definition[$k] }
    $def['Mode'] = $arm.Mode; $def['AllowCreate'] = [bool]$arm.AllowCreate; $def['AllowClose'] = [bool]$arm.AllowClose; $def['Enabled'] = $true
    $as = 'connector row {0} ({1})' -f $one.Name, $arm.Rule
    if (-not $Apply) { return @(& $mk $true $before ('{0} (would be created)' -f $before) $as '') }
    try { Set-SIConnector -Store $Store -Definition $def -ChangedBy $By -Reason $Reason }
    catch { return @(& $mk $false $before $null 'none' ('the connector row could not be created: {0}' -f $_.Exception.Message)) }
    $now = @(@(Read-SIConnectorRows -Store $Store) | Where-Object { $_ -and [string](Get-SIConnectorRowValue $_ 'Name') -eq $one.Name }) | Select-Object -First 1
    $ok = $false; $after = $null
    if ($now) {
        $sj = $null; try { $sj = ConvertFrom-Json -InputObject ([string](Get-SIConnectorRowValue $now 'SettingsJson')) } catch { $sj = $null }
        $bit = { param($v) if ($v -is [bool]) { $v } else { "$v".Trim() -match '^(?i)(1|true)$' } }
        $after = Format-SIDataMoveVulnRow -Server $(if ($sj) { [string]$sj.server } else { '' }) -Database $(if ($sj) { [string]$sj.database } else { '' }) -Mode ([string](Get-SIConnectorRowValue $now 'Mode')) `
                     -AllowCreate ([bool](& $bit (Get-SIConnectorRowValue $now 'AllowCreate'))) -AllowClose ([bool](& $bit (Get-SIConnectorRowValue $now 'AllowClose'))) -Enabled ([bool](& $bit (Get-SIConnectorRowValue $now 'Enabled')))
        $ok = [string]::Equals($after, $before, [StringComparison]::OrdinalIgnoreCase)
    }
    @(& $mk $ok $before $after $as $(if ($ok) { '' } else { 'the connector row does not read back as the install ran its close-loop (target, mode, create, close)' }))
}

# ===================================================================================================================
#  THE CODE OF THIS RELEASE: which names does it still read?
# ===================================================================================================================
function Get-SIDataMoveTreeReads {
    <#
        The names this release's own code (engine, container, auth, setup; tests and this file left out; comments blanked)
        still reads: Globals ($global:<n>, Get-Variable -Name '<n>'), Cfg (SI_CFG_<n>), Env (environment reads: $env:<n>,
        GetEnvironmentVariable('<n>'), & $get / $Env['<n>'] -- the data-in-SQL guard's own patterns), CfgImport (calls of the
        SI_CFG_ reader Import-SIConfigFromEnv: a release that still has one still reads every SI_CFG_ value). -Root: the release's solution folder. -Files: the relative paths (tests).
    #>
    param([Parameter(Mandatory)][string]$Root, [string[]]$Files)
    $sets = [pscustomobject]@{ Globals = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                               Cfg = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                               Env = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                               CfgImport = 0; Files = 0 }
    if (-not $Files) {
        $Files = @(foreach ($d in 'engine', 'container', 'auth', 'setup') {
            $p = [IO.Path]::Combine($Root, $d)
            if (Test-Path -LiteralPath $p) { Get-ChildItem -LiteralPath $p -Recurse -File -Filter '*.ps1' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Substring($Root.TrimEnd('\', '/').Length + 1).Replace('\', '/') } }
        })
    }
    $envRx = @('(?i)\$\{?env:(?<n>[A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_])\}?(?!\s*=(?!=))'
               '(?i)\[(?:System\.)?Environment\]::GetEnvironmentVariable\(\s*[''"](?<n>[A-Za-z_]\w*)[''"]'
               '&\s*\$(?:get|g|read|getEnv|envGet|ev|connGet)\s+[''"](?<n>[A-Z][A-Z0-9_]+)[''"]'
               '\$Env\[\s*[''"](?<n>[A-Z][A-Z0-9_]+)[''"]\s*\]'
               '\$Env\.ContainsKey\(\s*[''"](?<n>[A-Z][A-Z0-9_]+)[''"]'
               '(?i)-EnvName\s+[''"](?<n>[A-Z][A-Z0-9_]+)[''"]'
               '(?i)Get-OptionalEnv\s+[''"](?<n>[A-Z][A-Z0-9_]+)[''"]'
               # any quoted NAME in the code (a list of names a reader walks, a variable holding the name): counted as read -- the
               # strip then leaves it, which is always safe (a value left on a job that nothing reads changes nothing)
               '[''"](?<n>[A-Z][A-Z0-9]*_[A-Z0-9_]+)[''"]')
    foreach ($rel in @($Files)) {
        $r = $rel.Replace('\', '/')
        if ($r -match '(?i)(^|/)tests/|\.Tests\.ps1$|(^|/)SI-UpdaterDataMove\.ps1$') { continue }
        $full = [IO.Path]::Combine($Root, $r)
        if (-not (Test-Path -LiteralPath $full)) { continue }
        $t = [IO.File]::ReadAllText($full)
        $t = [regex]::Replace($t, '(?s)<#.*?#>', ' ')
        $t = [regex]::Replace($t, '(?m)^[ \t]*#[^\n]*', '')
        $sets.Files++
        foreach ($m in [regex]::Matches($t, '(?i)\$global:(?<n>[A-Za-z_][A-Za-z0-9_]*)')) { [void]$sets.Globals.Add($m.Groups['n'].Value) }
        foreach ($m in [regex]::Matches($t, '(?i)Get-Variable\s+(?:-Name\s+)?[''"](?<n>[A-Za-z_][A-Za-z0-9_]*)[''"]')) { [void]$sets.Globals.Add($m.Groups['n'].Value) }
        foreach ($m in [regex]::Matches($t, 'SI_CFG_(?<n>[A-Za-z_][A-Za-z0-9_]*)')) { [void]$sets.Cfg.Add($m.Groups['n'].Value) }
        $sets.CfgImport += [regex]::Matches($t, '(?<!function\s)\bImport-SIConfigFromEnv\b').Count
        foreach ($rx in $envRx) { foreach ($m in [regex]::Matches($t, $rx)) { [void]$sets.Env.Add($m.Groups['n'].Value) } }
    }
    $sets
}

function Join-SIDataMoveReads {
    <# PURE. Two Get-SIDataMoveTreeReads results as one (the updater image keeps its own code apart from the solution's). #>
    param([Parameter(Mandatory)]$A, [Parameter(Mandatory)]$B)
    foreach ($n in 'Globals', 'Cfg', 'Env') { foreach ($x in $B.$n) { [void]$A.$n.Add($x) } }
    $A.CfgImport += $B.CfgImport; $A.Files += $B.Files
    $A
}

function Test-SIDataMoveNameRead {
    <# PURE. Does the release's code read setting -Name (as a global or as SI_CFG_<Name>)? #>
    param([Parameter(Mandatory)]$Reads, [Parameter(Mandatory)][string]$Name)
    $Reads.Globals.Contains($Name) -or $Reads.Cfg.Contains($Name)
}

# ===================================================================================================================
#  THE EDITION (DATA-SI3-030)
# ===================================================================================================================
function Resolve-SIDataMoveEdition {
    <#
        PURE. The edition backfill's decision. -Current: the recorded edition ('' none). -Licence: cfg.InstallState 'Licence'
        (the updater's offline-verified summary: status, sku, tenantOk), as an object or JSON. -JobEditions: SI_CFG_SI_Edition
        values on the jobs; -RgTag: the resource group's edition tag ('' none); -Source: SI_UPDATER_SOURCE values.
        Order (coordinator Q3): (1) a VALID Pro licence naming this tenant -> pro; (2) SI_CFG_SI_Edition; (3) the tag;
        (4) SI_UPDATER_SOURCE = community; (5) none. The first that answers decides; any other answer that disagrees = a
        conflict (one alert). A recorded edition: kept, except community + a valid Pro licence -> pro (Upgraded). Never pro ->
        community. Returns @{ Write ($true = call cfg.InstallEditionSet); Edition; Decider; Conflict; Unknown; Reason; Evidence }.
    #>
    param([AllowEmptyString()][string]$Current = '', $Licence, [string[]]$JobEditions = @(), [AllowEmptyString()][string]$RgTag = '', [string[]]$Source = @(), [bool]$HasInstallKey = $false)
    $lic = $Licence
    if ($lic -is [string]) { try { $lic = if ($lic.Trim()) { ConvertFrom-Json -InputObject $lic } else { $null } } catch { $lic = $null } }
    $licPro = $false; $licWord = 'none'
    if ($lic) {
        $st = [string]$lic.status; $sku = [string]$lic.sku
        $tenantOk = $null; if ($lic.PSObject.Properties['tenantOk']) { $tenantOk = $lic.tenantOk }
        $isPro = ($sku -match '(?i)^(pro|trial)([^a-z]|$)') -or ($sku -match '(?i)(^|[^a-z])msp([^a-z]|$)')
        if ($st -in 'Valid', 'Grace' -and $tenantOk -eq $true -and $isPro) { $licPro = $true; $licWord = 'pro' }
        elseif ($st -eq 'Missing') { $licWord = 'none' }
        else { $licWord = ('not-pro-evidence ({0}{1})' -f $st, $(if ($tenantOk -ne $true) { ', tenant not proven' } else { '' })) }
    }
    $jobs = @($JobEditions | Where-Object { $_ -in 'community', 'pro' } | Sort-Object -Unique)
    $tag = "$RgTag".Trim().ToLowerInvariant(); if ($tag -notin 'community', 'pro') { $tag = '' }
    $srcCommunity = [bool](@($Source | Where-Object { "$_".Trim().ToLowerInvariant() -eq 'community' }).Count)
    $ev = [ordered]@{ licence = $licWord; jobs = @($jobs); rgTag = $tag; source = $(if ($srcCommunity) { 'community' } else { '' }); installKey = $HasInstallKey; recorded = "$Current".Trim().ToLowerInvariant() }
    $answers = New-Object System.Collections.Generic.List[object]
    if ($licPro) { $answers.Add([pscustomobject]@{ Source = 'licence'; Edition = 'pro' }) }
    if ($jobs.Count) { $answers.Add([pscustomobject]@{ Source = 'SI_CFG_SI_Edition'; Edition = $(if ($jobs -contains 'pro') { 'pro' } else { 'community' }) }) }
    if ($jobs.Count -gt 1) { $ev.jobsDisagree = $true }
    if ($tag) { $answers.Add([pscustomobject]@{ Source = 'resource group tag'; Edition = $tag }) }
    if ($srcCommunity) { $answers.Add([pscustomobject]@{ Source = 'SI_UPDATER_SOURCE'; Edition = 'community' }) }
    $evJson = ConvertTo-Json -InputObject $ev -Depth 4 -Compress
    $cur = "$Current".Trim().ToLowerInvariant()
    if ($cur -eq 'pro') { return [pscustomobject]@{ Write = $false; Edition = 'pro'; Decider = 'recorded'; Conflict = $false; Unknown = $false; Reason = 'recorded pro: kept'; Evidence = $evJson } }
    if ($cur -eq 'community') {
        if ($licPro) { return [pscustomobject]@{ Write = $true; Edition = 'pro'; Decider = 'licence'; Conflict = $true; Unknown = $false; Reason = 'DATA-SI3-030: a valid Pro licence naming this tenant raises the recorded community edition to pro'; Evidence = $evJson } }
        return [pscustomobject]@{ Write = $false; Edition = 'community'; Decider = 'recorded'; Conflict = $false; Unknown = $false; Reason = 'recorded community: kept'; Evidence = $evJson }
    }
    if (-not $answers.Count) { return [pscustomobject]@{ Write = $false; Edition = ''; Decider = ''; Conflict = $false; Unknown = $true; Reason = 'no evidence: nothing recorded'; Evidence = $evJson } }
    $win = $answers[0]
    $other = @($answers | Where-Object { $_.Edition -ne $win.Edition })
    $conflict = [bool]$other.Count -or [bool]$ev.Contains('jobsDisagree')
    $reason = 'DATA-SI3-030 backfill: {0} says {1}' -f $win.Source, $win.Edition
    if ($other.Count) { $reason += '; conflict: ' + ((@($other | ForEach-Object { '{0} said {1}' -f $_.Source, $_.Edition })) -join ', ') }
    elseif ($ev.Contains('jobsDisagree')) { $reason += '; conflict: the jobs carry both editions' }
    [pscustomobject]@{ Write = $true; Edition = $win.Edition; Decider = $win.Source; Conflict = $conflict; Unknown = $false; Reason = $reason; Evidence = $evJson }
}

function Get-SIDataMoveConsentToday {
    <# PURE. The install-wide consent today (DATA-SI3-030, review 3.1.112 B1): the value the ENGINE jobs ran with (a stored row,
       their SI_CFG_SI_Invardia_Connect or SI_INVARDIA_CONNECT) -- one value, else $null (none carried it; jobs that disagree
       are already held by the plan). The updater's own item is never used: a 3.1.111 updater carried no consent. #>
    param([Parameter(Mandatory)]$Plan)
    $vals = @(@($Plan.Items) | Where-Object { $_.Name -eq 'SI_Invardia_Connect' -and $_.Group -ne 'updater' -and $_.TodaySource -ne 'default' } |
              ForEach-Object { ConvertTo-SIDataMoveFlag $_.Today } | Where-Object { $null -ne $_ } | Sort-Object -Unique)
    if ($vals.Count -eq 1) { return [bool]$vals[0] }
    $null
}

function Get-SIDataMoveDerivedRows {
    <#
        PURE. The compare rows for what the edition, the ring and the consent DECIDE (they are not stored settings), each
        today (3.1.110's rule) against after (the recorded state):
          (effective) update route: today = a licence installed -> invardia; else the tag community -> community; else
            SI_UPDATER_SOURCE community (no tag) -> community; else invardia. After = a licence -> invardia; else the recorded
            edition community -> community; else invardia.
          (effective) connected (DATA-SI3-030, review 3.1.112 B1 + B-11): today = the INSTALL-WIDE consent -- what the engine jobs
            carry (the heartbeat and the engines were connected by it; the 3.1.111 updater carried no consent at all) -- else the
            route's edition; after = the ruling: a pro install is ALWAYS connected (contract), a community install exactly as its
            consent row says, no row = not connected (privacy). It never holds: a difference that is only the ruling (the
            updater now follows the consent the customer chose; pro always connected) is recorded with Same = 1 and the
            AfterSource 'ruled: ...', so the change stays visible in cfg.DataMoveResult. (Engine jobs that disagree on the
            consent are held by the plan itself: one value for the whole install.)
          (effective) ring: today = SI_UPDATER_RING (0-3) else the recorded ring; after = the recorded ring after the move.
    #>
    param([bool]$HasLicence, [AllowEmptyString()][string]$RgTag = '', [bool]$SourceCommunity, [AllowEmptyString()][string]$EditionAfter = '',
          $ConsentToday, $ConsentAfter, $RingToday, $RingAfter, [bool]$RingPresent)
    $rows = New-Object System.Collections.Generic.List[object]
    $tag = "$RgTag".Trim().ToLowerInvariant()
    $routeToday = if ($HasLicence) { 'invardia' } elseif ($tag -eq 'community') { 'community' } elseif (-not $tag -and $SourceCommunity) { 'community' } else { 'invardia' }
    $edA = "$EditionAfter".Trim().ToLowerInvariant()
    $routeAfter = if ($HasLicence) { 'invardia' } elseif ($edA -eq 'community') { 'community' } elseif (-not $edA -and $routeToday -eq 'community') { 'community' } else { 'invardia' }
    $rows.Add([pscustomobject]@{ Name = '(effective) update route'; Scope = 'solution'; Before = $routeToday; BeforeSource = 'licence / tag / SI_UPDATER_SOURCE'; After = $routeAfter; AfterSource = 'licence / recorded edition'; Same = ($routeToday -eq $routeAfter); Why = $(if ($routeToday -ne $routeAfter) { 'the recorded edition would change where this install takes its updates' } else { '' }); Where = 'support' })
    $cT = ConvertTo-SIDataMoveFlag $ConsentToday; $connToday = if ($null -ne $cT) { [bool]$cT } else { $routeToday -ne 'community' }
    $cA = ConvertTo-SIDataMoveFlag $ConsentAfter
    $edEff = if ($edA) { $edA } elseif ($routeAfter -eq 'community') { 'community' } else { 'pro' }
    $connAfter = if ($edEff -eq 'pro') { $true } elseif ($null -ne $cA) { [bool]$cA } else { $false }
    $ruled = ''
    if ($connToday -ne $connAfter) {
        $ruled = if ($edEff -eq 'pro') { 'ruled: a Pro install is always connected' }
                 elseif ($null -ne $cA) { 'ruled: connected exactly as the install''s consent says' }
                 else { 'ruled: a Community install without consent is not connected' }
    }
    $rows.Add([pscustomobject]@{ Name = '(effective) connected to Invardia'; Scope = 'solution'; Before = $connToday; BeforeSource = 'consent (engine jobs) / route'; After = $connAfter
                                 AfterSource = $(if ($ruled) { $ruled } else { 'consent row / recorded edition' }); Same = $true; Why = $ruled; Where = 'support' })
    if ($RingPresent) {
        $rows.Add([pscustomobject]@{ Name = '(effective) update ring'; Scope = 'solution'; Before = $RingToday; BeforeSource = 'job:SI_UPDATER_RING'; After = $RingAfter; AfterSource = 'install state Ring'; Same = ("$RingToday" -eq "$RingAfter" -and "$RingToday" -ne ''); Why = $(if ("$RingToday" -ne "$RingAfter" -or "$RingToday" -eq '') { 'the update ring could not be recorded as the job says' } else { '' }); Where = 'settings' })
    }
    $rows.ToArray()
}

# ===================================================================================================================
#  THE HOLD'S TEXT (never a value), THE STATE ROW
# ===================================================================================================================
function Get-SIDataMoveHoldText {
    <# PURE. The line Invardia and the update status get: the count and up to five 'name (scope)' -- never a value. (fix 3.1.113)
       WHO ACTS is support, always (si-upd-0828 whoActs support): after the rules of this release a hold is left only for a real
       conflict (two producer jobs of one engine with different values and no stored row, a value the setting refuses, a name
       the code reads that has no setting, a secret as a job value, consent / ring / install record / connector) -- never a
       step for the customer, never "the Settings page". cfg.DataMoveResult keeps each row's Where for support. #>
    # -Connected (review 3.1.114 S1 / S1b): $true = the install takes its updates on Invardia's install route (Pro): connected,
    # support gets the report; $null = the Community route -- whether the report goes out is decided by the SENDING updater's own
    # check (Test-SIUpdaterInvardiaConnected of the version that runs, not this one), so the text names both cases; $false = known
    # not connected: the update waits, and where to get help.
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Differences, [string]$Kind = 'differs', [AllowNull()]$Connected = $true)
    $first = @($Differences | Select-Object -First 5 | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Scope })
    $head = 'the update is held: {0} value(s) would change after the settings move into the database (first: {1}); nothing was changed and the install keeps running the version it has -- ' -f @($Differences).Count, ($first -join ', ')
    $notConnected = 'the update waits until the values are put right; for help, send this update log to SecurityInsight support'
    if ($null -eq $Connected) { return ($head + 'if this install is connected to Invardia, nothing for you to do: Invardia support gets the names with this report and puts it right; if it is not connected, no report goes out: ' + $notConnected) }
    if (-not [bool]$Connected) { return ($head + 'this install is not connected to Invardia, so no report goes out: ' + $notConnected) }
    $head + 'nothing for you to do: Invardia support gets the names with this report and puts it right (the update log names both values); the next update goes on by itself'
}
function Get-SIDataMoveStateSql {
    <# The cfg.InstallState 'DataMove' upsert (@Value JSON, @By) and its read. #>
    param([ValidateSet('Read', 'Write')][string]$Name = 'Read')
    if ($Name -eq 'Read') { return "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove';" }
@'
SET XACT_ABORT ON;
BEGIN TRAN;
IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'DataMove')
    UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'DataMove';
ELSE
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'DataMove', @Value, NULL, @By);
COMMIT;
'@
}

function New-SIDataMoveStore {
    <# The Pro database for the move, in the store shape the settings code takes: @{ Name; Invoke(sql, params, mode) } -- a
       connection per call, the token from -Token { -> access token } (the update's own sign-in). 'reader' = rows as objects,
       'nonquery', 'scalar'. #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)][scriptblock]$Token)
    # the raw-call rule: no connection of its own -- the setup's database store (New-SISetupSqlStore over New-SIProSettingsStore:
    # the shared store, its retried open on a temporary Azure SQL answer), with the update's own token
    if (-not (Get-Command -Name New-SISetupSqlStore -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), '..', 'setup', '_shared', 'SI-SetupInstallTarget.ps1')) }
    $tok = $Token
    New-SISetupSqlStore -Component -Server $Server.Trim() -Database $Database.Trim() -Token { $t = ([string](& $tok)).Trim(); if (-not $t) { throw 'no access token for the database' }; $t }.GetNewClosure()
}

function Read-SIDataMoveState {
    <# The 'DataMove' row as an object, or $null. Never throws -- -Strict: a row that cannot be read throws (it may hold waiting rows). #>
    param([Parameter(Mandatory)]$Store, [switch]$Strict)
    try {
        $row = @(& $Store.Invoke (Get-SIDataMoveStateSql -Name Read) @{} 'reader' | ForEach-Object { $_ }) | Select-Object -First 1
        if (-not $row) { return $null }
        $v = [string]$(if ($row -is [System.Collections.IDictionary]) { $row['Value'] } else { $row.Value })
        if (-not $v.Trim()) { return $null }
        ConvertFrom-Json -InputObject $v
    } catch { if ($Strict) { throw }; $null }
}

function Save-SIDataMoveState {
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)]$State)
    $null = & $Store.Invoke (Get-SIDataMoveStateSql -Name Write) ([ordered]@{ Value = (ConvertTo-Json -InputObject $State -Depth 6 -Compress); By = $script:SIDataMoveBy }) 'nonquery'
}

function Test-SIDataMoveVersionAtLeast {
    <# PURE. Is -Version (a job's invardia-code-version, 3 or 4 parts) the same as or later than -Release? '' = no. #>
    param([AllowEmptyString()][string]$Version, [AllowEmptyString()][string]$Release)
    $a = $null; $b = $null
    if (-not [version]::TryParse(("$Version".Trim().TrimStart([char[]]"vV") -replace '[^0-9.].*$', ''), [ref]$a)) { return $false }
    if (-not [version]::TryParse(("$Release".Trim().TrimStart([char[]]"vV") -replace '[^0-9.].*$', ''), [ref]$b)) { return $false }
    $a3 = New-Object version $a.Major, $a.Minor, ([Math]::Max(0, $a.Build)); $b3 = New-Object version $b.Major, $b.Minor, ([Math]::Max(0, $b.Build))
    $a3 -ge $b3
}

# ===================================================================================================================
#  THE JOB PATCHES (only env; read back)
# ===================================================================================================================
function New-SIDataMoveEnvPatchBody {
    <# PURE. { properties: { template } }: the job's own template with every container's env changed ONLY as asked: -Pointer
       (@{ Server; Database; KeyVault }) set, and / or the names -Remove taken off (Add-SIDataMovePointerEnv / Remove-SIDataMoveSettingEnv).
       The image, the configuration (secrets come back without values) and everything else as read; read-only fields out.
       -PointerOnly (with -Pointer): branch C's ConvertTo-SIJobPointerEnv -- every SI_CFG_* entry off and the pointer set. #>
    param([Parameter(Mandatory)]$Job, $Pointer, [string[]]$Remove = @(), [switch]$PointerOnly)
    $tpl = ConvertTo-Json -InputObject $Job.properties.template -Depth 60 | ConvertFrom-Json
    foreach ($c in @($tpl.containers)) {
        if (-not $c) { continue }
        $new = @($c.env | Where-Object { $_ })
        if (@($Remove).Count) { $new = @(Remove-SIDataMoveSettingEnv -Env $new -Names $Remove) }
        # (branch C's helper returns @{ Env; Removed; Set } -- the env list is its .Env)
        if ($Pointer -and $PointerOnly) { $new = @((ConvertTo-SIJobPointerEnv -Env $new -Server $Pointer.Server -Database $Pointer.Database -KeyVault $Pointer.KeyVault).Env) }
        elseif ($Pointer) { $new = @(Add-SIDataMovePointerEnv -Env $new -Pointer $Pointer) }
        if ($c.PSObject.Properties['env']) { $c.env = $new } else { $c | Add-Member -NotePropertyName env -NotePropertyValue $new }
        if ($c.resources -and $c.resources.PSObject.Properties['ephemeralStorage']) { $c.resources.PSObject.Properties.Remove('ephemeralStorage') }
    }
    foreach ($c in (@($tpl.containers) + @($tpl.initContainers))) {
        if ($c -and $c.PSObject.Properties['imageType'] -and ([string]$c.imageType -in '', 'ContainerImage')) { $c.PSObject.Properties.Remove('imageType') }
    }
    ConvertTo-Json -InputObject ([ordered]@{ properties = [ordered]@{ template = $tpl } }) -Depth 60 -Compress
}

function Invoke-SIDataMoveEnvPatches {
    <#
        One PATCH per job (api 2025-07-01, the roll's own), sent back to back (409 / 429 / busy = again, max -MaxPasses), then
        the jobs read back until each has finished provisioning and reads as asked (Test-SIDataMoveEnvDone). -Plan: @{ Name; Body;
        Pointer; Remove }.
        -Seams: Patch { param($Name, $Body) -> @{ Status; Body } }, List { -> jobs }, Sleep. Returns @{ Ok; Failed = [names + why] }.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Plan, [Parameter(Mandatory)][hashtable]$Seams,
          [int]$MaxPasses = 18, [int]$RetrySeconds = 10, [int]$TimeoutMinutes = 8, [int]$PollSeconds = 5)
    $failed = New-Object System.Collections.Generic.List[string]
    if (-not @($Plan).Count) { return [pscustomobject]@{ Ok = $true; Failed = @() } }
    $sleep = if ($Seams['Sleep']) { $Seams.Sleep } else { { param($s) Start-Sleep -Seconds $s } }
    $pending = @($Plan); $sent = New-Object System.Collections.Generic.List[string]
    for ($pass = 1; $pending.Count -and $pass -le $MaxPasses; $pass++) {
        if ($pass -gt 1 -and $RetrySeconds -gt 0) { & $sleep $RetrySeconds }
        $again = New-Object System.Collections.Generic.List[object]
        foreach ($p in $pending) {
            $m = ''
            try {
                $a = & $Seams.Patch $p.Name $p.Body
                if ([int]$a.Status -ge 200 -and [int]$a.Status -lt 300) { $sent.Add($p.Name); continue }
                $m = '{0} {1}' -f $a.Status, $a.Body
            } catch { $m = $_.Exception.Message }
            if ($m -match '(?i)OperationInProgress|active provisioning operation|Conflict|\b409\b|\b429\b|TooManyRequests' -and $pass -lt $MaxPasses) { $again.Add($p) }
            else { $failed.Add(('{0} (the change was refused: {1})' -f $p.Name, ("$m" -replace '\s+', ' ').Substring(0, [Math]::Min(200, ("$m" -replace '\s+', ' ').Length)))) }
        }
        $pending = $again.ToArray()
    }
    foreach ($p in $pending) { $failed.Add(('{0} (busy with another operation the whole time)' -f $p.Name)) }
    $open = $sent.ToArray()
    $deadline = [datetime]::UtcNow.AddMinutes($TimeoutMinutes)
    while ($open.Count) {
        $list = @(); try { $list = @(& $Seams.List) } catch { $list = @() }
        $byName = @{}; foreach ($j in $list) { if ($j) { $byName[[string]$j.name] = $j } }
        $still = New-Object System.Collections.Generic.List[string]
        foreach ($n in $open) {
            $j = $byName[$n]
            if (-not $j) { $still.Add($n); continue }
            $st = "$($j.properties.provisioningState)"
            if ($st -in 'InProgress', 'Updating', 'Creating', 'Pending', 'Accepted') { $still.Add($n); continue }
            $pl = @($Plan | Where-Object { $_.Name -eq $n })[0]
            if ($st -eq 'Failed' -or -not (Test-SIDataMoveEnvDone -Job $j -Pointer $pl.Pointer -Remove @($pl.Remove))) { $failed.Add(('{0} (did not read back as changed)' -f $n)) }
        }
        $open = $still.ToArray()
        if (-not $open.Count) { break }
        if ([datetime]::UtcNow -ge $deadline) { foreach ($n in $open) { $failed.Add(('{0} (still provisioning after {1} min)' -f $n, $TimeoutMinutes)) }; break }
        if ($PollSeconds -gt 0) { & $sleep $PollSeconds }
    }
    [pscustomobject]@{ Ok = ($failed.Count -eq 0); Failed = $failed.ToArray() }
}

function Get-SIDataMoveJobPointer {
    <# PURE. The database pointer a job must carry: the database it used until now (its SI_CFG_SI_ProSqlServer / _Database /
       _SI_KeyVaultName), else -Default (@{ Server; Database; KeyVault } -- the updater's own). @{ Server; Database; KeyVault }. #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)]$Default)
    $env = @{}; foreach ($e in @(Get-SIDataMoveJobEnv -Job $Job)) { if (-not $e.SecretRef -and -not $env.ContainsKey($e.Name)) { $env[$e.Name] = $e.Value } }
    $pick = { param($n, $d) $v = "$($env[$script:SIDataMoveCfgPrefix + $n])".Trim(); if ($v) { $v } else { [string]$d } }
    [pscustomobject]@{ Server = (& $pick 'SI_ProSqlServer' $Default.Server); Database = (& $pick 'SI_ProSqlDatabase' $Default.Database); KeyVault = (& $pick 'SI_KeyVaultName' $Default.KeyVault) }
}

function Test-SIDataMoveOwnSettingsJob {
    <# PURE. #1853: a job whose WHOLE settings one step of its own writes and compares (the support query job): it reads no
       install setting, so it needs no pointer -- one put on it was reported on every update as changed outside SecurityInsight. #>
    param([AllowEmptyString()][string]$Name)
    "$Name" -ieq 'caj-si-support-query'
}

function Test-SIDataMoveJobHasPointer {
    <# PURE. Does the job carry the pointer -Pointer names (SI_SQL_SERVER / SI_SQL_DATABASE, SI_KEY_VAULT when given)? #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)]$Pointer)
    $want = @{}; foreach ($a in @(Get-SIJobPointerEnvArgs -Server $Pointer.Server -Database $Pointer.Database -KeyVault $Pointer.KeyVault)) { $p = $a.Split('=', 2); $want[$p[0]] = $p[1] }
    foreach ($c in @($Job.properties.template.containers)) {
        if (-not $c) { continue }
        $have = @{}; foreach ($e in @($c.env)) { if ($e -and $e.PSObject.Properties['value']) { $have[[string]$e.name] = [string]$e.value } }
        foreach ($k in $want.Keys) { if ([string]$have[$k] -cne [string]$want[$k]) { return $false } }
    }
    $true
}

function Add-SIDataMovePointerEnv {
    <# PURE. A container's env with the pointer set (added, or replaced when it differs); every other entry byte for byte. #>
    param([AllowEmptyCollection()][object[]]$Env = @(), [Parameter(Mandatory)]$Pointer)
    $want = [ordered]@{}; foreach ($a in @(Get-SIJobPointerEnvArgs -Server $Pointer.Server -Database $Pointer.Database -KeyVault $Pointer.KeyVault)) { $p = $a.Split('=', 2); $want[$p[0]] = $p[1] }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($Env)) { if ($e -and -not $want.Contains([string]$e.name)) { $out.Add($e) } }
    foreach ($k in $want.Keys) { $out.Add([pscustomobject]@{ name = $k; value = $want[$k] }) }
    $out.ToArray()
}

function Remove-SIDataMoveSettingEnv {
    <# PURE. A container's env without the names -Names (exact, case-insensitive); every other entry byte for byte. #>
    param([AllowEmptyCollection()][object[]]$Env = @(), [string[]]$Names = @())
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach ($n in @($Names)) { [void]$set.Add($n) }
    @($Env | Where-Object { $_ -and -not $set.Contains([string]$_.name) })
}

function Test-SIDataMoveEnvDone {
    <# PURE. Does a job (read back) carry -Pointer (when given) and none of -Remove, in every container? #>
    param([Parameter(Mandatory)]$Job, $Pointer, [string[]]$Remove = @())
    if ($Pointer -and -not (Test-SIDataMoveJobHasPointer -Job $Job -Pointer $Pointer)) { return $false }
    if (@($Remove).Count -and @(Get-SIDataMoveJobEnv -Job $Job | Where-Object { @($Remove) -contains $_.Name }).Count) { return $false }
    $true
}
function Get-SIDataMoveCurrentPointer {
    <# PURE. The pointer a job carries now (SI_SQL_SERVER / SI_SQL_DATABASE / SI_KEY_VAULT of its first container), or $null. #>
    param([Parameter(Mandatory)]$Job)
    $c = @($Job.properties.template.containers | Where-Object { $_ })[0]
    if (-not $c) { return $null }
    $have = @{}; foreach ($e in @($c.env)) { if ($e -and $e.PSObject.Properties['value']) { $have[[string]$e.name] = [string]$e.value } }
    if (-not "$($have['SI_SQL_SERVER'])".Trim() -or -not "$($have['SI_SQL_DATABASE'])".Trim()) { return $null }
    [pscustomobject]@{ Server = $have['SI_SQL_SERVER']; Database = $have['SI_SQL_DATABASE']; KeyVault = [string]$have['SI_KEY_VAULT'] }
}

function Get-SIDataMoveStripNames {
    <# PURE. The names to take off a job: its SI_CFG_* entries when no code of this release reads an SI_CFG_ value any more (no
       Import-SIConfigFromEnv call, no SI_CFG_<name> read), and every
       job value of the map (and SI_UPDATER_RING) that no code of this release still reads. -Reads: Get-SIDataMoveTreeReads. #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)]$Reads)
    $names = New-Object System.Collections.Generic.List[string]
    $mapEnv = @($script:SIDataMoveEnvMap | ForEach-Object { $_.Env }) + @($script:SIDataMoveRingEnv, $script:SIDataMoveSourceEnv, $script:SIDataMoveSourceUrlEnv)
    foreach ($e in @(Get-SIDataMoveJobEnv -Job $Job)) {
        if ($e.SecretRef) { continue }
        if ($e.Name.StartsWith($script:SIDataMoveCfgPrefix, [StringComparison]::OrdinalIgnoreCase)) { if ($Reads.CfgImport -eq 0 -and $Reads.Cfg.Count -eq 0) { $names.Add($e.Name) }; continue }
        if ($mapEnv -contains $e.Name -and -not $Reads.Env.Contains($e.Name)) { $names.Add($e.Name) }
    }
    @($names | Sort-Object -Unique)
}

# ===================================================================================================================
#  THE KEPT ROWS (3.1.115): nothing the running release refuses is in cfg.Setting while a job still runs it
# ===================================================================================================================
# An engine job of an earlier release STOPS on a row whose name its catalogue does not know. So until every engine job runs a
# release that knows it, such a row waits in the move's own record (cfg.InstallState 'DataMove', heldRows) -- the move's rows and
# a row a person set. The jobs of THIS release read the waiting rows too (engine\pro-settings\SI-ProSettings.ps1
# Read-SIProHeldSettings), so no run in between works with a default.
# One waiting row: n (name), s (scope), v (the value's JSON text), k (Key Vault secret NAME), by / at / why / ap (who, when, reason,
# approver), p = 1: a person's own row (its value comes back as it was, and wins over the move's), j = 1: the value looks like a
# secret and is NOT kept here -- it is read from the job that still carries it.
function Get-SIDataMoveField { <# PURE. A field of a row (a dictionary or an object); $null for none / DBNull. #> param([AllowNull()]$Row, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Row) { return $null }
    $v = if ($Row -is [System.Collections.IDictionary]) { $Row[$Name] } elseif ($Row.PSObject.Properties[$Name]) { $Row.$Name } else { $null }
    if ($v -is [DBNull]) { return $null }
    $v
}

function Get-SIDataMoveJobVersion {
    <# PURE. The release an engine or updater job runs: the OLDER of its version mark and its image's version tag ('x.y.z'); '' = not known. #>
    param([Parameter(Mandatory)]$Job)
    $mark = if (Get-Command -Name Get-SIImageMarkNames -ErrorAction SilentlyContinue) { (Get-SIImageMarkNames).Code } else { 'invardia-code-version' }
    $seen = New-Object System.Collections.Generic.List[string]
    try { if ($Job.tags -and $Job.tags.PSObject.Properties[$mark]) { $seen.Add([string]$Job.tags.$mark) } } catch { }
    try { foreach ($c in @($Job.properties.template.containers)) { if ([string]$c.image -match '/si-(?:orchestrator|updater):v?(\d+\.\d+\.\d+)') { $seen.Add($Matches[1]) } } } catch { }
    $v = @($seen | ForEach-Object { if ($_ -match '(\d+)\.(\d+)\.(\d+)') { [version]$Matches[0] } } | Sort-Object)
    if ($v.Count) { return $v[0].ToString(3) }
    ''
}

function Get-SIDataMoveReaderVersions {
    <# PURE. The releases of every job that reads the settings through the engines' reader (any job that runs an si-orchestrator image, from
       any registry -- a job whose roll failed is one of them). The web app, the MCP app and the updater look a setting up by its name and
       pass over a row they do not know: they never refuse one. #>
    param([AllowEmptyCollection()][object[]]$Jobs = @())
    @($Jobs | Where-Object { $_ -and @($_.properties.template.containers | Where-Object { [string]$_.image -match '/si-orchestrator[:@]' }).Count } | ForEach-Object { Get-SIDataMoveJobVersion -Job $_ })
}

# the first release whose updater keeps the refused rows aside before it takes the jobs back (Invoke-SIDataMoveTakeBackForRollback)
$script:SIDataMoveTakeBackSince = '3.1.115'
function Test-SIDataMoveUpdaterTakesBack {
    <# PURE. Does every job that runs the updater's image run a release that keeps the refused rows aside at a rollback? An install without
       an updater job: yes (nobody takes its jobs back). An updater whose version is not known: no. #>
    param([AllowEmptyCollection()][object[]]$Jobs = @())
    $upd = @($Jobs | Where-Object { $_ -and @($_.properties.template.containers | Where-Object { [string]$_.image -match '/si-updater[:@]' }).Count })
    -not @($upd | Where-Object { -not (Test-SIDataMoveVersionAtLeast -Version (Get-SIDataMoveJobVersion -Job $_) -Release $script:SIDataMoveTakeBackSince) }).Count
}

function Get-SIDataMoveRefusedNames {
    <# PURE. The setting names at least one of -Versions refuses ('' = a version not known: every name). No version = nobody refuses. #>
    param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Versions = @())
    $out = foreach ($l in $script:SIDataMoveUnknownNames) {
        if (@($Versions | Where-Object { -not (Test-SIDataMoveVersionAtLeast -Version $_ -Release $l.Before) }).Count) { $l.Names }
    }
    @($out | Sort-Object -Unique)
}

function Get-SIDataMoveHeldRows {
    <# PURE. The waiting rows of the move's record, as an array. #>
    param([AllowNull()]$State)
    @(@(Get-SIDataMoveField $State 'heldRows') | Where-Object { $_ -and (Get-SIDataMoveField $_ 'n') })
}

# the reason of a person's row the update writes back: the updater is the actor, the person stays named -- and is read out of it again
$script:SIDataMoveBackPattern = '^written by the update; set by (?<by>.+?)(?: on (?<at>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d) UTC)?(?:, approved by (?<ap>.+?))?(?:: (?<why>.*))?$'
function Get-SIDataMoveBackReason { <# PURE. See $script:SIDataMoveBackPattern (at most 400 characters, the column's length). #> param([Parameter(Mandatory)]$Held)
    $at = Get-SIDataMoveField $Held 'at'; if ($at -is [datetime]) { $at = $at.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }
    $t = 'written by the update; set by {0}{1}{2}{3}' -f (Get-SIDataMoveField $Held 'by'), $(if ("$at") { " on $at UTC" } else { '' }), $(if ("$(Get-SIDataMoveField $Held 'ap')") { ', approved by ' + (Get-SIDataMoveField $Held 'ap') } else { '' }), $(if ("$(Get-SIDataMoveField $Held 'why')") { ': ' + (Get-SIDataMoveField $Held 'why') } else { '' })
    $t.Substring(0, [Math]::Min(400, $t.Length))
}

function ConvertTo-SIDataMoveHeldRow {
    <# PURE. A settings row (Name, Scope, ValueJson, KeyVaultSecretName, UpdatedBy, UpdatedAt, ChangedReason, ApprovedBy) as a waiting row.
       $null for a PERSON's row whose value looks like a secret: such a value is never copied, so the row stays where it is. #>
    param([Parameter(Mandatory)]$Row)
    $vj = Get-SIDataMoveField $Row 'ValueJson'; $kv = Get-SIDataMoveField $Row 'KeyVaultSecretName'; $by = [string](Get-SIDataMoveField $Row 'UpdatedBy'); $nm = [string](Get-SIDataMoveField $Row 'Name')
    $own = $by -ne $script:SIDataMoveImportBy
    $at = Get-SIDataMoveField $Row 'UpdatedAt'; if ($at -is [datetime]) { $at = $at.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }
    $why = Get-SIDataMoveField $Row 'ChangedReason'; $ap = Get-SIDataMoveField $Row 'ApprovedBy'
    # a person's row the update wrote back once: who set it, when and why are in its reason (Get-SIDataMoveBackReason)
    if ($by -eq $script:SIDataMoveBy -and "$why" -match $script:SIDataMoveBackPattern) { $by = $Matches['by']; $at = [string]$Matches['at']; $ap = $Matches['ap']; $why = $Matches['why'] }
    $h = [ordered]@{ n = $nm; s = [string](Get-SIDataMoveField $Row 'Scope'); v = $vj; k = $kv; by = $by; at = "$at"; why = $why; ap = $ap }
    if ($own) { $h.p = 1 }
    $plain = if ($null -ne $vj) { (Get-SIDataMoveRowValue -Row $Row).Value } else { $null }
    if ($null -ne $vj -and (Test-SIDataMoveRowSecret -Row ([pscustomobject]@{ Name = $nm; Before = $plain; After = [string]$vj }))) {
        if ($own) { return $null }
        $h.v = $null; $h.j = 1
    }
    [pscustomobject]$h
}

function ConvertFrom-SIDataMoveHeldRow { <# PURE. A waiting row as a cfg.Setting row. #> param([Parameter(Mandatory)]$Held)
    [pscustomobject]@{ Name = [string](Get-SIDataMoveField $Held 'n'); Scope = [string](Get-SIDataMoveField $Held 's'); ValueJson = (Get-SIDataMoveField $Held 'v'); KeyVaultSecretName = (Get-SIDataMoveField $Held 'k') }
}

function Get-SIDataMoveSettingRowSql { "IF OBJECT_ID('cfg.Setting') IS NOT NULL SELECT Name, Scope, ValueJson, KeyVaultSecretName, UpdatedBy, UpdatedAt, ChangedReason, ApprovedBy, CONVERT(bigint, RowVersion) AS Version FROM cfg.Setting;" }

function Set-SIDataMoveStateHeld {
    <# The move's record with -Held as its waiting rows, saved and READ BACK. Throws when it is not there as written. #>
    param([Parameter(Mandatory)]$Store, [AllowNull()]$State, [AllowEmptyCollection()][object[]]$Held = @(), [string]$Release = '')
    if (-not $State) { $State = [pscustomobject]@{ release = $Release; moveId = ''; state = 'kept'; editionAlert = $null } }
    if ($State -is [System.Collections.IDictionary]) { $State['heldRows'] = @($Held) } else { $State | Add-Member -NotePropertyName heldRows -NotePropertyValue @($Held) -Force }
    Save-SIDataMoveState -Store $Store -State $State
    $key = { param($r) '{0}|{1}|{2}|{3}' -f (Get-SIDataMoveField $r 'n'), (Get-SIDataMoveField $r 's'), (Get-SIDataMoveField $r 'v'), (Get-SIDataMoveField $r 'k') }
    $back = @(Get-SIDataMoveHeldRows -State (Read-SIDataMoveState -Store $Store -Strict) | ForEach-Object { & $key $_ })
    $miss = @($Held | Where-Object { $back -cnotcontains (& $key $_) })
    if ($miss.Count -or $back.Count -ne @($Held).Count) { throw 'the move''s record was not stored as written' }
}

function Invoke-SIDataMoveTakeBack {
    <#
        Every row of -Names out of cfg.Setting and into the move's record: FIRST saved and read back, THEN removed (cfg.SettingSet Reset: the
        change log and the audit trail as for any change; only the exact row that was saved -- one changed in between stays and is not Ok).
        A person's row is kept as the person's own. A person's row whose value looks like a secret is never copied: it STAYS, named in Left.
        Returns @{ Ok; Count; Left (names); Why }. Never throws.
    #>
    param([Parameter(Mandatory)]$Store, [AllowEmptyCollection()][string[]]$Names = @(), [string]$Release = '', [string]$Reason = '', [Parameter(Mandatory)][scriptblock]$Log)
    $out = [pscustomobject]@{ Ok = $true; Count = 0; Left = @(); Why = '' }
    if (-not @($Names).Count) { return $out }
    try {
        $find = { @(& $Store.Invoke (Get-SIDataMoveSettingRowSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ -and $Names -contains [string](Get-SIDataMoveField $_ 'Name') }) }
        $rows = @(& $find)
        if (-not $rows.Count) { return $out }
        $state = Read-SIDataMoveState -Store $Store -Strict
        $held = [ordered]@{}; foreach ($h in @(Get-SIDataMoveHeldRows -State $state)) { $held[('{0}|{1}' -f $h.n, $h.s).ToLowerInvariant()] = $h }
        $take = New-Object System.Collections.Generic.List[object]; $left = New-Object System.Collections.Generic.List[string]
        foreach ($r in $rows) {
            $h = ConvertTo-SIDataMoveHeldRow -Row $r
            if (-not $h) { $left.Add([string](Get-SIDataMoveField $r 'Name')); continue }
            $key = ('{0}|{1}' -f $h.n, $h.s).ToLowerInvariant()
            # what is in the settings is the newest -- only a person's waiting row is never replaced by the move's own
            if (-not ($held.Contains($key) -and (Get-SIDataMoveField $held[$key] 'p') -and -not (Get-SIDataMoveField $h 'p'))) { $held[$key] = $h }
            $take.Add($r)
        }
        $out.Left = @($left | Sort-Object -Unique)
        if ($take.Count) {
            Set-SIDataMoveStateHeld -Store $Store -State $state -Held @($held.Values) -Release $Release
            foreach ($r in $take) {
                $null = Invoke-SISqlWriteUnit -Invoke $Store.Invoke -Mode nonquery -Sql "EXEC cfg.SettingSet @Name = @Name, @Scope = @Scope, @Action = N'Reset', @ChangedBy = @By, @Reason = @Reason, @ExpectedVersion = @Version, @CheckVersion = 1, @Quiet = 1;" -Params ([ordered]@{
                    Name = [string](Get-SIDataMoveField $r 'Name'); Scope = [string](Get-SIDataMoveField $r 'Scope'); By = $script:SIDataMoveBy; Reason = $Reason; Version = [long](Get-SIDataMoveField $r 'Version') })
            }
            $still = @(& $find | Where-Object { $out.Left -notcontains [string](Get-SIDataMoveField $_ 'Name') })
            $out.Count = $take.Count - $still.Count
            if ($still.Count) { throw ('{0} is still in the settings' -f (@($still | ForEach-Object { [string](Get-SIDataMoveField $_ 'Name') }) -join ', ')) }
            & $Log ('settings move: {0} setting(s) the running release does not know wait in the move''s record until the jobs run a release that does: {1}' -f $take.Count, (@($take | ForEach-Object { '{0}{1}' -f (Get-SIDataMoveField $_ 'Name'), $(if ([string](Get-SIDataMoveField $_ 'UpdatedBy') -ne $script:SIDataMoveImportBy) { ' (set by a person; it comes back as it was)' } else { '' }) } | Sort-Object -Unique) -join ', '))
        }
    } catch { $out.Ok = $false; $out.Why = $_.Exception.Message }
    $out
}

function Invoke-SIDataMoveTakeBackForRollback {
    <#
        BEFORE the jobs go to -TargetVersion: the rows that release refuses are kept aside, so its jobs start. A forward update refuses
        nothing and reads nothing. Returns @{ Ok; Count; Line }; not Ok = the caller rolls NOTHING (the install keeps the release it
        runs) and says Line. Never throws.
    #>
    param($Store, [AllowEmptyString()][string]$TargetVersion = '', [scriptblock]$Log = { param($m) Write-Host $m })
    $names = @(Get-SIDataMoveRefusedNames -Versions @($TargetVersion))
    if (-not $names.Count -or -not $Store) { return [pscustomobject]@{ Ok = $true; Count = 0; Line = '' } }
    $t = Invoke-SIDataMoveTakeBack -Store $Store -Names $names -Log $Log -Reason ('kept aside: release {0} does not know this setting; it comes back with the next release that does' -f $TargetVersion)
    $line = if (-not $t.Ok) { 'the rollback to {0} was not started: the settings that release does not know could not be kept aside ({1}); nothing was rolled, the install keeps the version it runs' -f $TargetVersion, $t.Why }
            elseif (@($t.Left).Count) { 'the rollback to {0} was not started: {1} is set to a value that looks like a secret, so it was not copied and not removed, and {0} does not start with it; clear it on the Settings page and try again -- nothing was rolled, the install keeps the version it runs' -f $TargetVersion, (@($t.Left) -join ', ') }
            else { '' }
    [pscustomobject]@{ Ok = (-not $line); Count = $t.Count; Line = $line }
}

function Invoke-SIDataMoveLateRows {
    <#
        THE WAITING ROWS INTO cfg.Setting, once no engine job runs a release that refuses them AND the updater is one that keeps them aside
        at a rollback: an updater of an earlier release, started again before it moved itself, takes the jobs back without doing so.
        Every row is checked first (engine\_shared\SI-WaitingSettings.ps1); one that does not pass is named, stays in the record and is
        never written. A person's row comes back with the update as its writer and the person named in its reason.
        So an update run by such an updater leaves them waiting (every reader of the new release reads them from the record), and the
        post-roll run -- the new updater's own code, -OwnUpdater -- writes them. Also tried after the roll, in the size pass and at step 1d. A row that is there stays (only a person's waiting row replaces the
        move's own). First the install record's wiring is filled again from the jobs: an older updater that wrote the record after
        step 1d keeps only the names it knows. A row that could not be written waits on and is tried again; the engines read it from the
        record meanwhile. Never throws. Returns @{ Written; Waiting }.
        -Root / -Retired: for a value that was not copied (j): it is read from the job that carries it.
    #>
    param([Parameter(Mandatory)][hashtable]$Seams, $Store, [AllowEmptyCollection()][object[]]$Catalog = @(), [string[]]$Retired = @(), [string]$Root = '', [string]$Release = '', [AllowEmptyCollection()][object[]]$JobList, $Reads,
          [switch]$OwnUpdater, [switch]$SkipRecord)   # step 1d: a move that will hold writes nothing, the record fill has its own place there
    $out = [pscustomobject]@{ Written = 0; Waiting = 0 }
    $say = { param($m) if ($Seams['Log']) { & $Seams.Log ('settings move: ' + $m) } }
    if (-not $Store) { return $out }
    try {
        $jobs = if ($PSBoundParameters.ContainsKey('JobList') -and $null -ne $JobList) { @($JobList) } else { @(& $Seams.ListJobs) }
        if (-not $SkipRecord) { try { $null = Invoke-SIDataMoveRecordFill -Store $Store -Values (Get-SIDataMoveWiringValues -Jobs $jobs).Record -Apply -By $script:SIDataMoveBy } catch { & $say ('the install record was not filled again ({0}) -- the next run does it' -f $_.Exception.Message) } }
        $state = Read-SIDataMoveState -Store $Store -Strict
        $held = @(Get-SIDataMoveHeldRows -State $state)
        if (-not $held.Count) { return $out }
        $out.Waiting = $held.Count
        $versions = @(Get-SIDataMoveReaderVersions -Jobs $jobs)
        if (-not $versions.Count) { & $say ('{0} setting(s) wait: no engine job was found' -f $held.Count); return $out }
        $refused = @(Get-SIDataMoveRefusedNames -Versions $versions)
        # a row that does not pass the check stays in the record, is named and is never written (another release's name among them)
        $byName = Get-SIWaitingSettingMap -Catalog $Catalog; $passed = New-Object System.Collections.Generic.List[object]
        # (a name this release retired ends below, with a line: no release that reads it is left to wait for)
        foreach ($h in $held) { if ($Retired -contains [string]$h.n -and $refused -notcontains [string]$h.n) { $passed.Add($h); continue }; $bad = Get-SIWaitingSettingProblem -Row $h -ByName $byName; if ($bad) { & $say ('{0} ({1}) is in the move''s record and is not written: {2}' -f $h.n, $h.s, $bad) } else { $passed.Add($h) } }
        if (-not $passed.Count) { return $out }
        $ready = @($passed | Where-Object { $refused -notcontains [string]$_.n })
        if (-not $ready.Count) { & $say ('{0} setting(s) wait until every engine job runs a release that knows them' -f $held.Count); return $out }
        if (-not $OwnUpdater -and -not (Test-SIDataMoveUpdaterTakesBack -Jobs $jobs)) { & $say ('{0} setting(s) wait until the updater runs {1} or later -- the jobs read them from the move''s record' -f $held.Count, $script:SIDataMoveTakeBackSince); return $out }
        $fromJobs = @()
        $jobsRead = $false
        if (@($ready | Where-Object { Get-SIDataMoveField $_ 'j' }).Count -and $Root) {
            $jobsRead = $true
            if (-not $Reads) { $Reads = Get-SIDataMoveTreeReads -Root $Root }
            $fromJobs = @((New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $Catalog -Retired $Retired -Reads $Reads -FlowStart $false).Imports)
        }
        $done = @{}; $gone = 0; $why = ''
        foreach ($wait in 0, 2, 5, 10) {
            if ($wait) { if ($Seams['Sleep']) { & $Seams.Sleep $wait } else { Start-Sleep -Seconds $wait } }
            $why = ''
            try {
                $now = @{}; foreach ($r in @(& $Store.Invoke (Get-SIDataMoveSettingRowSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })) { $now[('{0}|{1}' -f (Get-SIDataMoveField $r 'Name'), (Get-SIDataMoveField $r 'Scope')).ToLowerInvariant()] = $r }
            } catch { $why = $_.Exception.Message; continue }
            foreach ($h in $ready) {
                $key = ('{0}|{1}' -f $h.n, $h.s).ToLowerInvariant(); if ($done[$key]) { continue }
                if ($Retired -contains [string]$h.n) { & $say ('{0} ({1}) is not taken over: this release no longer has this setting' -f $h.n, $h.s); $done[$key] = $true; $gone++; continue }
                $person = [bool](Get-SIDataMoveField $h 'p'); $v = Get-SIDataMoveField $h 'v'
                if (Get-SIDataMoveField $h 'j') {
                    $im = @($fromJobs | Where-Object { $_.Name -eq $h.n -and $_.Scope -eq $h.s })[0]
                    if (-not $im) {
                        if ($now.ContainsKey($key)) { $done[$key] = $true; continue }
                        if (-not $jobsRead) { $why = '{0}: its value is read from the jobs by the next update' -f $h.n; continue }
                        & $say ('{0} ({1}) is not taken over: its value looked like a secret, so it was not copied, and no job carries it any more -- the default applies; set it on the Settings page if you need it' -f $h.n, $h.s)
                        $done[$key] = $true; $gone++; continue
                    }
                    $v = ConvertTo-SIJsonText $im.Value
                }
                # a person's waiting row replaces the move's own row, and only the very row read above: anything newer stays
                $replace = $person -and $now.ContainsKey($key) -and [string](Get-SIDataMoveField $now[$key] 'UpdatedBy') -eq $script:SIDataMoveImportBy
                $reason = if ($person) { Get-SIDataMoveBackReason -Held $h } else { "$($h.why)" }
                try {
                    $w = @(Invoke-SISqlWriteUnit -Invoke $Store.Invoke -Mode reader -Sql 'EXEC cfg.SettingSet @Name = @Name, @Scope = @Scope, @ValueJson = @ValueJson, @KvName = @Kv, @ChangedBy = @By, @Reason = @Reason, @ApprovedBy = @ApprovedBy, @IfAbsent = @IfAbsent, @ExpectedVersion = @Version, @CheckVersion = @Check;' ([ordered]@{
                        Name = [string]$h.n; Scope = [string]$h.s; ValueJson = $v; Kv = (Get-SIDataMoveField $h 'k'); By = $(if ($person) { $script:SIDataMoveBy } else { $script:SIDataMoveImportBy })
                        Reason = $reason.Substring(0, [Math]::Min(400, $reason.Length)); ApprovedBy = $(if ("$(Get-SIDataMoveField $h 'ap')") { $script:SIDataMoveBy } else { $null }); IfAbsent = $(if ($replace) { 0 } else { 1 })
                        Version = $(if ($replace) { [long](Get-SIDataMoveField $now[$key] 'Version') } else { $null }); Check = $(if ($replace) { 1 } else { 0 }) }) | ForEach-Object { $_ })
                    if (@($w | Where-Object { [string](Get-SIDataMoveField $_ 'Outcome') -eq 'Stale' }).Count) { & $say ('{0} ({1}) was changed meanwhile: the newer value stays' -f $h.n, $h.s) }
                    $done[$key] = $true
                } catch { $why = '{0}: {1}' -f $h.n, $_.Exception.Message }
            }
            if (-not $why) { break }
        }
        $rest = @($held | Where-Object { -not $done[('{0}|{1}' -f $_.n, $_.s).ToLowerInvariant()] })
        if ($done.Count) {
            $saved = ''
            foreach ($wait in 0, 2, 5) {
                if ($wait) { if ($Seams['Sleep']) { & $Seams.Sleep $wait } else { Start-Sleep -Seconds $wait } }
                try { Set-SIDataMoveStateHeld -Store $Store -State $state -Held $rest; $saved = ''; break } catch { $saved = $_.Exception.Message }
            }
            if ($saved) { & $say ('the move''s record could not be brought up to date ({0}) -- the next run does it' -f $saved) }
        }
        $out.Written = $done.Count - $gone; $out.Waiting = $rest.Count
        & $say ('{0} setting(s) that waited for this release are in the settings now{1}' -f ($done.Count - $gone), $(if ($rest.Count) { ('; {0} still wait{1} -- the next run tries again' -f $rest.Count, $(if ($why) { ' (' + $why + ')' } else { '' })) } else { '' }))
    } catch { & $say ('the waiting settings were not written ({0}) -- the engines read them from the move''s record; the next run tries again' -f $_.Exception.Message) }
    $out
}

# ===================================================================================================================
#  STEP 1d -- THE PRE-ROLL
# ===================================================================================================================
function Invoke-SIDataMovePreRoll {
    <#
        Step 1d of the release's own setup\Invoke-SIContainerUpdate.ps1. -Seams (the caller's real calls; tests give fakes):
          ListJobs { -> every job of the resource group, ARM shape }     PatchJob { param($Name, $Body) -> @{ Status; Body } }
          RgTag { -> the resource group's 'edition' tag on an SI group, '' none }     Sleep { param($s) }
          Log { param($line) }   (Warn / Info of the script)
        -Store: the Pro database (Invoke seam). -Catalog / -Retired: the release's settings catalog. -Root: the release's
        solution folder (the reader check). -Release: its VERSION. -EngineJobs: the names of the jobs the roll changes (the
        engine image). -Default: the updater's own pointer @{ Server; Database; KeyVault }. -Apply: without it nothing is
        written (the plan and the compare against what WOULD be imported only).
        Returns @{ Hold ($true = stop before the build); Code ('si-upd-0828' | 'si-upd-0829' | ''); Text; Differences; State }.
        Never throws: anything unexpected = a hold si-upd-0829.
    #>
    param([Parameter(Mandatory)][hashtable]$Seams, $Store, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Catalog, [string[]]$Retired = @(), [Parameter(Mandatory)][string]$Root,
          [Parameter(Mandatory)][string]$Release, [string[]]$EngineJobs = @(), $Default, [switch]$Apply, $Reads, [datetime]$NowUtc = [datetime]::UtcNow,
          # S3 (review 3.1.112): the caller's ONE job list (the same list its -EngineJobs come from); not given = read here (named -JobList: PowerShell names ignore case, and $jobs is this function's own)
          [AllowEmptyCollection()][object[]]$JobList,
          # 3.1.115 review 2 B-N2: this run's OWN place @{ jobsSubscriptionId; jobsResourceGroup; acr } (Invoke-SIDataMoveTopology)
          [System.Collections.IDictionary]$Place)
    $log = if ($Seams['Log']) { $Seams.Log } else { { param($m) Write-Host $m } }
    $say = { param($m) & $log ('settings move: ' + $m) }
    $hold = { param($code, $text, $diffs) [pscustomobject]@{ Hold = $true; Code = $code; Text = $text; Differences = @($diffs); State = 'held' } }
    $could = { param($what) & $say ('could not {0} -- nothing was changed; the next nightly update tries again' -f $what); & $hold 'si-upd-0829' ('the update is held: the settings move could not {0}; nothing was changed -- the next nightly update tries again' -f $what) @() }
    $moveId = '{0}-{1}' -f $Release, $NowUtc.ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture)
    try {
        # a. the jobs
        $jobs = $null
        if ($PSBoundParameters.ContainsKey('JobList') -and $null -ne $JobList) { $jobs = @($JobList) }
        else { try { $jobs = @(& $Seams.ListJobs) } catch { return (& $could ('read the jobs ({0})' -f $_.Exception.Message)) } }
        if (-not $Store -or -not $Store.Invoke) {
            # no database named anywhere and no job carries a setting or a database of its own: there is nothing to move and
            # nothing to point a job at (a container install without the settings channel) -- said, and the update goes on
            $anyCfg = @($jobs | Where-Object { @(Get-SIDataMoveJobEnv -Job $_ | Where-Object { -not $_.SecretRef -and ($_.Name.StartsWith($script:SIDataMoveCfgPrefix, [StringComparison]::OrdinalIgnoreCase) -or @($script:SIDataMoveEnvMap | ForEach-Object { $_.Env }) -contains $_.Name -or $_.Name -eq $script:SIDataMoveRingEnv) }).Count })
            if (-not $anyCfg.Count -and -not ($Default -and "$($Default.Server)".Trim())) { & $say 'no job carries a setting and no database is configured -- nothing to move'; return [pscustomobject]@{ Hold = $false; Code = ''; Text = ''; Differences = @(); State = 'none' } }
            return (& $could 'reach the database')
        }
        # g. (used twice) the pointer on every engine job -- additive: the old image ignores it; $null = done, else the hold
        $pointerStep = {
            if (-not $Apply -or -not @($EngineJobs).Count) { return $null }
            $byName = @{}; foreach ($j in $jobs) { $byName[[string]$j.name] = $j }
            $pp = New-Object System.Collections.Generic.List[object]
            $ptrOf = @{}
            $dflt = if ($Default) { $Default } else { [pscustomobject]@{ Server = ''; Database = ''; KeyVault = '' } }
            foreach ($n in @($EngineJobs)) {
                $j = $byName[$n]; if (-not $j) { continue }
                if (Test-SIDataMoveOwnSettingsJob -Name $n) { continue }
                $ptr = Get-SIDataMoveJobPointer -Job $j -Default $dflt
                if (-not $ptr.Server -or -not $ptr.Database) { return (& $could ('find the database for the job {0}' -f $n)) }
                $ptrOf[$n] = $ptr
                if (Test-SIDataMoveJobHasPointer -Job $j -Pointer $ptr) { continue }
                $pp.Add([pscustomobject]@{ Name = $n; Body = (New-SIDataMoveEnvPatchBody -Job $j -Pointer $ptr); Pointer = $ptr; Remove = @() })
            }
            if (-not $pp.Count) { return $null }
            $pr = Invoke-SIDataMoveEnvPatches -Plan $pp.ToArray() -Seams @{ Patch = $Seams.PatchJob; List = $Seams.ListJobs; Sleep = $Seams['Sleep'] }
            if (-not $pr.Ok) { return (& $could ('put the database pointer on every job: {0}' -f (@($pr.Failed) -join '; '))) }
            & $say ('the database pointer is on {0} more job(s)' -f $pp.Count)
            $null
        }
        # S2 (review 3.1.112, DATA-SI3-B011): a move of this release (or an earlier one) that compared clean is DONE -- it never
        # imports or compares again (the jobs keep their old values on purpose: expand first, contract later). A stale job ring
        # or switch can never be written over a Settings change made since; only the pointer is checked.
        # (3.1.115) FIRST: nothing the running release refuses is in the settings -- also what an earlier attempt left there; and what
        # waited for a release every engine job runs by now is written (an attempt that was stopped right after its roll)
        $refused = @(Get-SIDataMoveRefusedNames -Versions @(Get-SIDataMoveReaderVersions -Jobs $jobs))
        if ($Apply) {
            # the record is written only where the database keeps it for the updater alone (this release's schema: the update applies it first)
            $open = @()
            try { $open = @(& $Store.Invoke "SELECT CASE WHEN OBJECT_ID(N'cfg.TR_InstallState_UpdaterRows') IS NOT NULL AND OBJECT_ID(N'cfg.TR_InstallState_DataMove') IS NULL THEN 1 ELSE 0 END AS SchemaBehind;" @{} 'reader' | ForEach-Object { $_ } | Where-Object { [string](Get-SIDataMoveField $_ 'SchemaBehind') -eq '1' }) }
            catch { return (& $could ('read the database schema ({0})' -f $_.Exception.Message)) }
            if ($open.Count) { return (& $could 'start: the database schema of this release is not applied yet (the update applies it first)') }
            if ($refused.Count) {
                $tb = Invoke-SIDataMoveTakeBack -Store $Store -Names $refused -Release $Release -Log $log -Reason ('kept aside until the jobs run a release that knows this setting (update to {0})' -f $Release)
                if (-not $tb.Ok) { return (& $could ('keep aside the settings the running release does not know ({0})' -f $tb.Why)) }
                # (the update itself is the cure: the new release knows the setting)
                if (@($tb.Left).Count) { & $say ('{0} stays in the settings: its value looks like a secret and is not copied; the running release may not start a job with it, the release being installed does' -f (@($tb.Left) -join ', ')) }
            } else { $null = Invoke-SIDataMoveLateRows -Seams $Seams -Store $Store -Catalog $Catalog -Retired $Retired -Root $Root -Release $Release -JobList $jobs -Reads $Reads -SkipRecord }
        }
        $prior = $null
        try { $prior = Read-SIDataMoveState -Store $Store -Strict } catch { return (& $could ('read the move''s record ({0})' -f $_.Exception.Message)) }
        $heldNow = [ordered]@{}; foreach ($h in @(Get-SIDataMoveHeldRows -State $prior)) { $heldNow[('{0}|{1}' -f $h.n, $h.s).ToLowerInvariant()] = $h }
        # a waiting row that does not pass the check stays in the record, but is no setting of this install: not planned, not written
        $byName = Get-SIWaitingSettingMap -Catalog $Catalog; $passOver = @{}
        foreach ($k in @($heldNow.Keys)) { $bad = Get-SIWaitingSettingProblem -Row $heldNow[$k] -ByName $byName; if ($bad) { $passOver[$k] = $true; & $say ('{0} ({1}) is in the move''s record and is passed over: {2}' -f $heldNow[$k].n, $heldNow[$k].s, $bad) } }
        # DATA-SI3-043: the install's topology into the install record -- once, compare-or-hold. AFTER the steps above (a held update
        # leaves the old release running: it must not meet a setting it refuses, and an unreadable record holds) and BEFORE "moved already": the
        # settings move is done on a 3.1.112 install, the topology still comes in once (nothing below has run when it holds).
        # (3.1.115, with review 3.1.114 N2) COMPARED here, WRITTEN ($topoWrite) only when the settings move does not hold: a
        # held update leaves the install record as it was. -Connected $null: the route is not known yet, the text names both cases
        $topo = Invoke-SIDataMoveTopology -Store $Store -Jobs @($jobs) -Release $Release -TopologyLogger $(if ($Apply) { $null } else { $say }) -By $script:SIDataMoveBy -NowUtc $NowUtc -Connected $null -Place $Place
        # (review 2 B-N1) -LeaveOpen: the values are written, topologyMovedRelease only by $topoDone -- after the LAST point where
        # this step can still hold (the pointer, the record with the settings that wait). A held try compares again next time, so a job value corrected meanwhile counts
        $topoWrite = { Invoke-SIDataMoveTopology -Store $Store -Jobs @($jobs) -Release $Release -Apply -LeaveOpen -TopologyLogger $say -By $script:SIDataMoveBy -NowUtc $NowUtc -Connected $null -Place $Place }
        $topoDone = { if ($Apply -and $topo.State -eq 'written') { $td = Complete-SIDataMoveTopology -Store $Store -Release $Release -TopologyLogger $say -By $script:SIDataMoveBy; if ($td.Hold) { return (& $hold $td.Code $td.Text $td.Differences) } }; $null }
        # a difference: logged and kept in cfg.DataMoveResult by the writing call (it writes no record key when it holds)
        if ($topo.Hold -and $Apply) { if ($topo.Code -eq 'si-upd-0828') { $topo = & $topoWrite } else { & $say $topo.Text } }
        if ($topo.Hold) { return (& $hold $topo.Code $topo.Text $topo.Differences) }
        if ($prior -and [string]$prior.state -in 'compared', 'done' -and (Test-SIDataMoveVersionAtLeast -Version $Release -Release ([string]$prior.release))) {
            & $say ('moved already (release {0}) -- the database holds the settings; nothing is imported again' -f $prior.release)
            if ($Apply -and $topo.State -eq 'compared') { $topo = & $topoWrite; if ($topo.Hold) { return (& $hold $topo.Code $topo.Text $topo.Differences) } }
            $ph = & $pointerStep; if ($ph) { return $ph }
            $th = & $topoDone; if ($th) { return $th }
            return [pscustomobject]@{ Hold = $false; Code = ''; Text = ''; Differences = @(); State = [string]$prior.state }
        }
        # b. the snapshot (append-only; names only for Key Vault references)
        if ($Apply) {
            try {
                foreach ($j in $jobs) {
                    $null = & $Store.Invoke 'INSERT cfg.DataMoveSnapshot (MoveId, JobName, EnvJson, ReleaseVersion, TakenBy) VALUES (@MoveId, @JobName, @EnvJson, @Release, @By);' ([ordered]@{ MoveId = $moveId; JobName = [string]$j.name; EnvJson = (ConvertTo-SIDataMoveSnapshotJson -Job $j); Release = $Release; By = $script:SIDataMoveBy }) 'nonquery'
                }
            } catch { return (& $could ('keep the jobs'' settings in the database ({0})' -f $_.Exception.Message)) }
            & $say ('{0} job(s) kept as they are now (move {1})' -f @($jobs).Count, $moveId)
        }
        # the database now
        $rows = $null; $state = $null
        try {
            $rows = @(& $Store.Invoke "IF OBJECT_ID('cfg.Setting') IS NOT NULL SELECT Name, Scope, ValueJson, KeyVaultSecretName FROM cfg.Setting;" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
            $isRows = @(& $Store.Invoke "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Name, Value FROM cfg.InstallState WHERE Name IN (N'Edition', N'Licence', N'Ring');" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
            $flowRows = @(& $Store.Invoke "IF OBJECT_ID('cfg.JobFlow') IS NOT NULL SELECT TOP 1 DefinitionJson FROM cfg.JobFlow;" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ })
        } catch { return (& $could ('read the settings ({0})' -f $_.Exception.Message)) }
        # the rows that wait are the install's settings too: planned and compared like the ones in the table (a value that was not copied, j,
        # is planned from its job again)
        $waitRows = @{}
        $inTable = { param($Set, $Key) @($Set | Where-Object { ('{0}|{1}' -f (Get-SIDataMoveField $_ 'Name'), (Get-SIDataMoveField $_ 'Scope')) -eq $Key }).Count -gt 0 }
        foreach ($k in @($heldNow.Keys)) { if (-not $passOver[$k] -and -not (Get-SIDataMoveField $heldNow[$k] 'j') -and -not (& $inTable $rows $k)) { $waitRows[$k] = ConvertFrom-SIDataMoveHeldRow -Held $heldNow[$k] } }
        $rows = @($rows) + @($waitRows.Values)
        $is = @{}; foreach ($r in $isRows) { $is[[string]$(if ($r -is [System.Collections.IDictionary]) { $r['Name'] } else { $r.Name })] = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Value'] } else { $r.Value }) }
        $flowStart = [bool](@($flowRows | Where-Object { [string]$(if ($_ -is [System.Collections.IDictionary]) { $_['DefinitionJson'] } else { $_.DefinitionJson }) -match '"startTime"\s*:\s*"[^"]+"' }).Count)
        if (-not $Reads) { $Reads = Get-SIDataMoveTreeReads -Root $Root }
        $plan = New-SIDataMovePlan -Jobs $jobs -Rows $rows -Catalog $Catalog -Retired $Retired -Reads $Reads -FlowStart $flowStart
        # c. the edition backfill (before the compare: the route and the consent depend on it)
        $tag = ''; try { if ($Seams['RgTag']) { $tag = [string](& $Seams.RgTag) } } catch { $tag = '' }
        $ed = Resolve-SIDataMoveEdition -Current $(if ($is.ContainsKey('Edition')) { $is['Edition'] } else { '' }) -Licence $(if ($is.ContainsKey('Licence')) { $is['Licence'] } else { $null }) `
                  -JobEditions @($plan.EditionJobs | ForEach-Object { $_.Value }) -RgTag $tag -Source @($plan.Source)
        $editionAfter = if ($ed.Edition) { $ed.Edition } else { '' }
        $editionAlert = $null
        # an alert an earlier attempt left and no post-roll run sent yet is carried (the edition it names was recorded then)
        if ($prior -and $prior.PSObject.Properties['editionAlert'] -and $prior.editionAlert -and -not [bool]$prior.editionAlert.sent) { $editionAlert = $prior.editionAlert }
        if ($ed.Conflict -or $ed.Unknown) {
            $editionAlert = [ordered]@{ code = 'si-upd-0830'; sent = $false
                text = $(if ($ed.Unknown) { 'the install''s edition could not be decided (no licence, no recorded edition, no tag, no update source): nothing was recorded; the install works as before' } else { 'the install''s edition was recorded as {0} from {1}; another sign disagreed -- check the edition shown in the web app' -f $ed.Edition, $ed.Decider }) }
            & $say ('edition: {0}' -f $editionAlert.text)
        }
        # (review 3.1.114 N2) the settings compare FIRST, on the rows as they WOULD be: a move that will hold writes no setting -- at a
        # held install the old jobs keep reading exactly what they read (an imported engine row would make a 3.1.111 scale-out worker
        # follow its producer before the move is done)
        # (review 3.1.114 R2-N1) ... and with the route / connected / ring rows and the install's wiring (read only: -Apply off), so a
        # hold caused by those alone writes nothing either
        $virtualRows = @($rows) + @($plan.Imports | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Scope = $_.Scope; ValueJson = (ConvertTo-SIDataMoveCanonicalJson $_.Value); KeyVaultSecretName = $null } })
        $licObj = $null; try { if ($is['Licence']) { $licObj = ConvertFrom-Json -InputObject $is['Licence'] } } catch { $licObj = $null }
        $hasLicence = [bool]($licObj -and "$($licObj.status)" -and "$($licObj.status)" -ne 'Missing')
        $consentToday = Get-SIDataMoveConsentToday -Plan $plan
        # the derived rows and the wiring for -RowsAfter (-Write: the record / connector fills write; -RingAfter: the ring after)
        $extraOf = {
            param($RowsAfter, [bool]$Write, $RingAfter)
            $cRow = @($RowsAfter | Where-Object { [string]$(if ($_ -is [System.Collections.IDictionary]) { $_['Name'] } else { $_.Name }) -eq 'SI_Invardia_Connect' -and [string]$(if ($_ -is [System.Collections.IDictionary]) { $_['Scope'] } else { $_.Scope }) -eq 'solution' })[0]
            $cAfter = if ($cRow) { (Get-SIDataMoveRowValue -Row $cRow).Value } else { $null }
            $dv = @(Get-SIDataMoveDerivedRows -HasLicence $hasLicence -RgTag $tag -SourceCommunity ([bool](@($plan.Source) -contains 'community')) -EditionAfter $editionAfter `
                        -ConsentToday $consentToday -ConsentAfter $cAfter -RingToday $plan.Ring.Ring -RingAfter $RingAfter -RingPresent ([bool]$plan.Ring.Present))
            if ($plan.Ring.Present -and $plan.Ring.Why) { $dv = @($dv) + @([pscustomobject]@{ Name = $script:SIDataMoveRingEnv; Scope = 'solution'; Before = ($plan.Ring.Values -join ','); BeforeSource = 'job'; After = $RingAfter; AfterSource = 'install state Ring'; Same = $false; Why = $plan.Ring.Why; Where = 'settings' }) }
            # f. the install's WIRING (review 3.1.112 B2): the identity ledger and the web app's sign-in app into the install record,
            #    the vulnerability close-loop into its connector row -- never a Settings field, never lost
            $wr = @(Invoke-SIDataMoveRecordFill -Store $Store -Values $plan.Wiring -Apply:$Write -By $script:SIDataMoveBy)
            $sv = @{}
            foreach ($r in @($RowsAfter)) {
                $rn = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Name'] } else { $r.Name }); $rsc = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Scope'] } else { $r.Scope })
                if (($rn -like 'SI_VulnSync_*' -or $rn -in 'SI_Cmdb_Run', 'SI_Cmdb_AllowCreate') -and $rsc -in 'solution', 'engine:asset-cmdb' -and -not ($sv.ContainsKey($rn) -and $rsc -eq 'solution')) { $sv[$rn] = (Get-SIDataMoveRowValue -Row $r).Value }
            }
            $vr = if ($plan.PSObject.Properties['VulnRun'] -and $plan.VulnRun) { $plan.VulnRun } else { [pscustomobject]@{ Jobs = 1; ProDatabase = $true } }
            $wr += @(Invoke-SIDataMoveConnectorFill -Store $Store -Values $plan.Connector -SettingValues $sv -Apply:$Write -By $script:SIDataMoveImportBy `
                         -ProDatabase ([bool]$vr.ProDatabase) -VulnJobs ([int]$vr.Jobs) -Reason ('DATA-SI3-B004 from the jobs'' close-loop values, as 3.1.111 ran them (release {0})' -f $Release))
            [pscustomobject]@{ Derived = $dv; Wire = $wr }
        }
        $early = $null
        try { $early = & $extraOf $virtualRows $false $(if ($plan.Ring.Present) { $plan.Ring.Ring } else { $null }) } catch { return (& $could ('keep the install''s wiring ({0})' -f $_.Exception.Message)) }
        $preHeld = @(Get-SIDataMoveCompare -Plan $plan -RowsAfter $virtualRows -Catalog $Catalog -Extra (@($early.Derived) + @($early.Wire)) | Where-Object { -not $_.Same }).Count -gt 0
        if ($preHeld) { & $say 'a value differs -- nothing is imported or written (the update is held below)' }
        # DATA-SI3-043: nothing holds -- the topology into the install record, before the first setting is imported
        elseif ($Apply -and $topo.State -eq 'compared') { $topo = & $topoWrite; if ($topo.Hold) { return (& $hold $topo.Code $topo.Text $topo.Differences) } }
        # d. the import (an existing row is never changed)
        $written = 0; $kept = 0; $waiting = 0
        if ($Apply -and -not $preHeld) {
            foreach ($im in @($plan.Imports)) {
                $def = @($Catalog | Where-Object { $_.name -eq $im.Name })[0]
                $p = @{ Store = $Store; Catalog = $Catalog; Name = $im.Name; Scope = $im.Scope; ChangedBy = $script:SIDataMoveImportBy; IfAbsent = $true; PassThru = $true
                        Reason = ('DATA-SI3-B004 from the job value {0} (release {1})' -f $im.Source, $Release) }
                if ([string]$im.Value -like 'keyvault:*' -and $def -and $def.secret) { $p.KeyVaultSecretName = ([string]$im.Value).Substring(9) } else { $p.Value = $im.Value }
                if ($def -and $def.PSObject.Properties['control'] -and [bool]$def.control) { $p.ApprovedBy = $script:SIDataMoveBy }
                if ($refused -contains $im.Name) {
                    # (3.1.115) the running release refuses this name: checked as the writer checks it, and it WAITS in the move's record
                    $bad = if (-not $def) { 'not a known setting' }
                           elseif ($def.secret) { if ($p['KeyVaultSecretName']) { Test-SISecretSettingReference -Setting $im.Name -SecretName $p.KeyVaultSecretName } else { 'a secret needs its Key Vault secret name' } }
                           else { Test-SISettingValue -Setting $def -Value $im.Value }
                    if ($bad) { & $say ('{0} ({1}) not imported: {2}' -f $im.Name, $im.Scope, $bad); continue }
                    $row = [pscustomobject]@{ Name = $im.Name; Scope = $im.Scope; ValueJson = $(if ($p['KeyVaultSecretName']) { $null } else { ConvertTo-SIJsonText $im.Value }); KeyVaultSecretName = $p['KeyVaultSecretName']
                                              UpdatedBy = $script:SIDataMoveImportBy; UpdatedAt = $NowUtc; ChangedReason = $p.Reason; ApprovedBy = $p['ApprovedBy'] }
                    $hk = ('{0}|{1}' -f $im.Name, $im.Scope).ToLowerInvariant()
                    $heldNow[$hk] = ConvertTo-SIDataMoveHeldRow -Row $row; $waitRows[$hk] = $row; $waiting++
                    continue
                }
                try {
                    $r = Set-SIProSetting @p
                    $o = [string]$(if ($r -is [System.Collections.IDictionary]) { $r['Outcome'] } else { $r.Outcome })
                    if ($o -eq 'Saved') { $written++ } else { $kept++ }
                } catch { & $say ('{0} ({1}) not imported: {2}' -f $im.Name, $im.Scope, $_.Exception.Message) }
            }
            & $say ('{0} setting(s) imported from the jobs, {1} already there{2}' -f $written, $kept, $(if ($waiting) { ('; {0} the running release does not know wait until the jobs run {1}' -f $waiting, $Release) } else { '' }))
        }
        # the ring (DATA-SI3-B011): SI_UPDATER_RING -> cfg.InstallState 'Ring', source move
        $ringAfter = $null; $rr = $null
        if ($plan.Ring.Present -and $null -ne $plan.Ring.Ring -and $Apply -and -not $preHeld -and (Get-Command -Name Invoke-SIRecordInstallRing -ErrorAction SilentlyContinue)) {
            $rr = Invoke-SIRecordInstallRing -Store $Store -Ring $plan.Ring.Ring -RingSource move -SetBy $script:SIDataMoveBy
            if ($rr.Reason) { & $say ('update ring: {0}' -f $rr.Reason) }
        }
        try { if (Get-Command -Name Read-SIInstallRing -ErrorAction SilentlyContinue) { $rv = Read-SIInstallRing -Store $Store; if ($rv) { $ringAfter = $rv.Ring } } } catch { $ringAfter = $null }
        # the row holds the ring of Invardia's record: the job's old value decides nothing any more, so a difference never holds the move
        if ($rr -and $rr.Source -ceq 'record') { $ringAfter = $plan.Ring.Ring }
        if ((-not $Apply -or $preHeld) -and $plan.Ring.Present) { $ringAfter = $plan.Ring.Ring }
        # e. the compare
        $rowsAfter = $rows
        if ($Apply -and -not $preHeld) { try { $rowsAfter = @(& $Store.Invoke "SELECT Name, Scope, ValueJson, KeyVaultSecretName FROM cfg.Setting;" @{} 'reader' | ForEach-Object { $_ } | Where-Object { $_ }); $rowsAfter = @($rowsAfter) + @(foreach ($k in @($waitRows.Keys)) { if (-not (& $inTable $rowsAfter $k)) { $waitRows[$k] } }) } catch { return (& $could ('read the settings back ({0})' -f $_.Exception.Message)) } }
        else {
            # the plan only: the rows as they WOULD be
            $rowsAfter = $virtualRows
        }
        $late = $null
        try { $late = & $extraOf $rowsAfter ([bool]($Apply -and -not $preHeld)) $ringAfter } catch { return (& $could ('keep the install''s wiring ({0})' -f $_.Exception.Message)) }
        $derived = @($late.Derived); $wireRows = @($late.Wire)
        $result = @(Get-SIDataMoveCompare -Plan $plan -RowsAfter $rowsAfter -Catalog $Catalog -Extra (@($derived) + @($wireRows)))
        $diffs = @($result | Where-Object { -not $_.Same })
        foreach ($d in $diffs) {
            $secretish = Test-SIDataMoveRowSecret -Row $d
            & $say ('differs: {0} ({1}) -- today {2} [{3}], after the move {4} [{5}]{6}' -f $d.Name, $d.Scope, $(if ($secretish) { '(not shown)' } else { ConvertTo-SIDataMoveCanonicalJson $d.Before }), $d.BeforeSource, $(if ($secretish) { '(not shown)' } else { ConvertTo-SIDataMoveCanonicalJson $d.After }), $d.AfterSource, $(if ($d.Why) { ' -- ' + $d.Why } else { '' }))
        }
        if ($Apply) {
            try {
                $resJson = ConvertTo-Json -InputObject @($result | ForEach-Object {
                    $secretish = Test-SIDataMoveRowSecret -Row $_
                    [ordered]@{ n = $_.Name; s = $_.Scope; b = $(if ($secretish) { $null } else { ConvertTo-SIDataMoveCanonicalJson $_.Before }); bs = $_.BeforeSource; a = $(if ($secretish) { $null } else { ConvertTo-SIDataMoveCanonicalJson $_.After }); as = $_.AfterSource; same = $(if ($_.Same) { 1 } else { 0 }) } }) -Depth 4 -Compress
                $null = & $Store.Invoke @'
INSERT cfg.DataMoveResult (MoveId, Name, Scope, BeforeJson, BeforeSource, AfterJson, AfterSource, Same)
SELECT @MoveId, LEFT(j.n, 128), LEFT(j.s, 64), j.b, LEFT(j.bs, 64), j.a, LEFT(j.[as], 64), j.same
FROM OPENJSON(@Rows) WITH (n NVARCHAR(400) '$.n', s NVARCHAR(200) '$.s', b NVARCHAR(MAX) '$.b', bs NVARCHAR(200) '$.bs', a NVARCHAR(MAX) '$.a', [as] NVARCHAR(200) '$.as', same BIT '$.same') AS j;
'@ ([ordered]@{ MoveId = $moveId; Rows = $(if (@($result).Count) { $resJson } else { '[]' }) }) 'nonquery'
            } catch { return (& $could ('keep the comparison in the database ({0})' -f $_.Exception.Message)) }
        }
        & $say ('{0} value(s) compared, {1} differ' -f @($result).Count, $diffs.Count)
        $st = [ordered]@{ release = $Release; moveId = $moveId; at = $NowUtc.ToString('o'); compared = @($result).Count; differences = $diffs.Count; state = $(if ($diffs.Count) { 'held' } else { 'compared' }); editionAlert = $editionAlert; heldRows = @($heldNow.Values) }
        if ($diffs.Count) {
            if ($Apply) { try { Save-SIDataMoveState -Store $Store -State $st } catch { } }
            if ($Apply) { try { if (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) { $null = Write-SIAuditEvent -Store $Store -Action 'settings.data-move.import' -Actor $script:SIDataMoveBy -ActorSource 'setup' -NoAttribution -Target 'cfg.Setting' -Reason ('DATA-SI3-B004 move {0}' -f $moveId) -Outcome 'held' -OutcomeText ('held: {0} difference(s)' -f $diffs.Count) -After ([ordered]@{ written = $written; kept = $kept; compared = @($result).Count; differences = $diffs.Count }) } } catch { } }
            # (review 3.1.114 S1 / S1b) the install route TODAY: Invardia's install route is connected; on the Community route the sending
            # updater decides by its own check, so the text names both cases
            $routeRow = @($derived | Where-Object { $_.Name -eq '(effective) update route' }) | Select-Object -First 1
            $connNow = if ($routeRow -and [string]$routeRow.Before -eq 'community') { $null } else { $true }
            return (& $hold 'si-upd-0828' (Get-SIDataMoveHoldText -Differences $diffs -Connected $connNow) $diffs)
        }
        # the edition (DATA-SI3-030), recorded now that nothing differs -- cfg.InstallEditionSet: never pro -> community
        if ($ed.Write -and $Apply) {
            try {
                $null = & $Store.Invoke 'EXEC cfg.InstallEditionSet @Edition = @Edition, @SetBy = @By, @Reason = @Reason, @Evidence = @Evidence;' ([ordered]@{ Edition = $ed.Edition; By = $script:SIDataMoveBy; Reason = $ed.Reason.Substring(0, [Math]::Min(400, $ed.Reason.Length)); Evidence = $ed.Evidence }) 'reader'
                & $say ('edition recorded: {0} ({1})' -f $ed.Edition, $ed.Reason)
            } catch { return (& $could ('record the edition ({0})' -f $_.Exception.Message)) }
        }
        # g. the pointer on every engine job (additive: the old image ignores it)
        $ph = & $pointerStep; if ($ph) { return $ph }
        if ($Apply) {
            $st.state = 'done'   # S1 (review 3.1.112): done on a clean compare (+ the pointer); no strip in this release
            # (3.1.115) rows wait in it: the record must be there before the roll, else the new jobs would miss them
            try { Set-SIDataMoveStateHeld -Store $Store -State $st -Held @($heldNow.Values) } catch { if ($heldNow.Count) { return (& $could ('keep the settings that wait for this release ({0})' -f $_.Exception.Message)) } }
            try { if (Get-Command -Name Write-SIAuditEvent -ErrorAction SilentlyContinue) { $null = Write-SIAuditEvent -Store $Store -Action 'settings.data-move.import' -Actor $script:SIDataMoveBy -ActorSource 'setup' -NoAttribution -Target 'cfg.Setting' -Reason ('DATA-SI3-B004 move {0}' -f $moveId) -After ([ordered]@{ written = $written; kept = $kept; compared = @($result).Count; differences = 0 }) } } catch { }
        }
        # DATA-SI3-043: the very last -- the save above can hold too (settings that wait); a held try compares the topology again
        $th = & $topoDone; if ($th) { return $th }
        [pscustomobject]@{ Hold = $false; Code = ''; Text = ''; Differences = @(); State = $(if ($Apply) { 'done' } else { 'compared' }) }
    } catch {
        & $could ('finish ({0})' -f $_.Exception.Message)
    }
}

# ===================================================================================================================
#  STEP 4c -- THE STRIP (after the roll read back; also on a run with no new code)
# ===================================================================================================================
function Invoke-SIDataMoveStrip {
    <#
        Takes the moved settings off the jobs -JobNames (the engine jobs; the post-roll run passes the updater's own): only a
        job whose invardia-code-version is -Release or later (it runs code that reads the database only), only after a move of
        -Release (or earlier) compared with no difference (cfg.InstallState 'DataMove'), only names no code of this release still
        reads (Get-SIDataMoveStripNames). One PATCH per job, read back. Never throws, never fails the update: a job left as it
        is is said and taken off by the next run. -MarkDone (the engine jobs' strip): when every one of -JobNames runs this release and
        carries nothing more to take off, the move is recorded as done. Returns @{ Changed; Failed; Lines }.
    #>
    param([Parameter(Mandatory)][hashtable]$Seams, $Store, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Release, [string[]]$JobNames = @(), $Reads, [switch]$Apply, [switch]$MarkDone)
    $lines = New-Object System.Collections.Generic.List[string]
    $say = { param($m) $lines.Add($m); if ($Seams['Log']) { & $Seams.Log ('settings move: ' + $m) } }
    $out = { param($c, $f) [pscustomobject]@{ Changed = $c; Failed = @($f); Lines = $lines.ToArray() } }
    try {
        if (-not $Store) { return (& $out 0 @()) }
        $st = Read-SIDataMoveState -Store $Store
        if (-not $st -or [string]$st.state -notin 'compared', 'done' -or -not (Test-SIDataMoveVersionAtLeast -Version $Release -Release ([string]$st.release))) { return (& $out 0 @()) }
        if (-not $Reads) { $Reads = Get-SIDataMoveTreeReads -Root $Root }
        $jobs = @(& $Seams.ListJobs)
        $mark = if (Get-Command -Name Get-SIImageMarkNames -ErrorAction SilentlyContinue) { (Get-SIImageMarkNames).Code } else { 'invardia-code-version' }
        $plan = New-Object System.Collections.Generic.List[object]
        $clean = $true
        $doneStep = { if ($MarkDone -and $Apply -and [string]$st.state -ne 'done') { $st.state = 'done'; try { Save-SIDataMoveState -Store $Store -State $st } catch { } } }
        foreach ($j in $jobs) {
            if (@($JobNames) -notcontains [string]$j.name) { continue }
            $ver = ''; try { if ($j.tags -and $j.tags.PSObject.Properties[$mark]) { $ver = [string]$j.tags.$mark } } catch { $ver = '' }
            if (-not (Test-SIDataMoveVersionAtLeast -Version $ver -Release ([string]$st.release))) { $clean = $false; continue }
            $names = @(Get-SIDataMoveStripNames -Job $j -Reads $Reads)
            if (-not $names.Count) { continue }
            $cfgN = @($names | Where-Object { $_.StartsWith($script:SIDataMoveCfgPrefix, [StringComparison]::OrdinalIgnoreCase) })
            $other = @($names | Where-Object { $cfgN -notcontains $_ })
            $ptrNow = Get-SIDataMoveCurrentPointer -Job $j
            if ($cfgN.Count -and -not $ptrNow) { $clean = $false; & $say ('{0} carries no database pointer yet -- its moved values stay until it has one' -f $j.name); continue }
            $plan.Add([pscustomobject]@{ Name = [string]$j.name; Body = (New-SIDataMoveEnvPatchBody -Job $j -Pointer $ptrNow -PointerOnly:([bool]$cfgN.Count) -Remove $other); Pointer = $ptrNow; Remove = $names })
        }
        if (-not $plan.Count) {
            if ($clean) { & $doneStep }
            return (& $out 0 @())
        }
        if (-not $Apply) { & $say ('{0} job(s) would lose their moved settings: {1}' -f $plan.Count, (@($plan | ForEach-Object { $_.Name }) -join ', ')); return (& $out 0 @()) }
        $r = Invoke-SIDataMoveEnvPatches -Plan $plan.ToArray() -Seams @{ Patch = $Seams.PatchJob; List = $Seams.ListJobs; Sleep = $Seams['Sleep'] }
        if ($r.Ok) { & $say ('the moved settings are off {0} job(s); the database is their one place now' -f $plan.Count); if ($clean) { & $doneStep } }
        else { & $say ('not taken off every job yet ({0}) -- harmless (this release does not read them); the next update tries again' -f (@($r.Failed) -join '; ')) }
        & $out ($plan.Count - @($r.Failed).Count) $r.Failed
    } catch {
        & $say ('not taken off the jobs ({0}) -- harmless; the next update tries again' -f $_.Exception.Message)
        & $out 0 @(('error: {0} ({1})' -f $_.Exception.Message, $_.InvocationInfo.PositionMessage -replace '\s+', ' '))
    }
}

function Invoke-SIDataMoveEditionAlert {
    <# The post-roll run: the edition alert the move left pending, sent ONCE (-Send { param($Text, $Code) }), then marked sent.
       Never throws. Returns $true when sent now. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][scriptblock]$Send)
    try {
        $st = Read-SIDataMoveState -Store $Store
        if (-not $st -or -not $st.PSObject.Properties['editionAlert'] -or -not $st.editionAlert -or [bool]$st.editionAlert.sent) { return $false }
        & $Send ([string]$st.editionAlert.text) ([string]$st.editionAlert.code)
        $st.editionAlert.sent = $true
        Save-SIDataMoveState -Store $Store -State $st
        $true
    } catch { $false }
}

function Invoke-SIDataMovePostRoll {
    <#
        The post-roll run's two follow-ups (SI_UPDATER_MODE = post-roll: the updater on the release's own image, Start-SIUpdater.ps1):
          1. the edition alert the move left pending, sent ONCE (-Seams.Send { param($Text, $Code) } -- the run's failure report,
             a warning; a Community install that is not connected sends nothing: the report itself does not go out);
          2. the install record's wiring filled again from what the engine jobs still carry (fill only);
          3. the updater job's OWN moved values taken off -- ONLY when the strip is switched on ($script:SIDataMoveStripOn: OFF in
             3.1.112, expand first; the later release switches it on), only names no code of the release still reads.
        -Seams: ListJobs, PatchJob, Log, Send. Never throws.
    #>
    param([Parameter(Mandatory)][hashtable]$Seams, $Store, [Parameter(Mandatory)][string]$Root, [string]$UpdaterRoot = '', [Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$UpdaterJob, $Reads)
    $out = [pscustomobject]@{ AlertSent = $false; Strip = $null; Wiring = @() }
    if (-not $Store) { return $out }
    try { if ($Seams['Send']) { $out.AlertSent = Invoke-SIDataMoveEditionAlert -Store $Store -Send $Seams.Send } } catch { }
    # (3.1.115) what the update could not write right after its roll: the settings that waited for this release
    try {
        foreach ($l in @(@('Get-SISettingsCatalog', 'SI-Settings.ps1'), @('Get-SIV1ParityWriteSwitches', 'SI-V1Parity.ps1'), @('Test-SISecretSettingReference', 'SI-ProSettings.ps1'))) {
            $lp = [IO.Path]::Combine($Root, 'engine', 'pro-settings', $l[1])
            if (-not (Get-Command -Name $l[0] -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $lp)) { . $lp }
        }
        $null = Invoke-SIDataMoveLateRows -Seams $Seams -Store $Store -Catalog @(Get-SISettingsCatalog -SIRoot $Root) -Retired @(Get-SISettingsRetiredNames -SIRoot $Root) -Root $Root -Release $Release -Reads $Reads -OwnUpdater
    } catch { if ($Seams['Log']) { & $Seams.Log ('settings move: the waiting settings were not checked ({0}) -- the next run does it' -f $_.Exception.Message) } }
    # review 3.1.112 B2: the install record keeps the wiring the engine jobs still carry (fill only -- a key already there is
    # never changed), in THIS release's code: an older updater's write of the record earlier in the same update cannot drop it
    try { $wv = Get-SIDataMoveWiringValues -Jobs @(& $Seams.ListJobs); $out.Wiring = @(Invoke-SIDataMoveRecordFill -Store $Store -Values $wv.Record -Apply -By $script:SIDataMoveBy) } catch { }
    if (-not $script:SIDataMoveStripOn) { return $out }   # expand first, contract later: nothing is taken off a job in 3.1.112
    try {
        if (-not $Reads) {
            $Reads = Get-SIDataMoveTreeReads -Root $Root
            if ($UpdaterRoot -and (Test-Path -LiteralPath $UpdaterRoot)) {
                $full = (Resolve-Path -LiteralPath $UpdaterRoot).ProviderPath.TrimEnd('\', '/')
                $files = @(Get-ChildItem -LiteralPath $full -Recurse -File -Filter '*.ps1' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Substring($full.Length + 1).Replace('\', '/') })
                if ($files.Count) { $Reads = Join-SIDataMoveReads -A $Reads -B (Get-SIDataMoveTreeReads -Root $full -Files $files) }
            }
        }
        if ($script:SIDataMoveStripOn) { $out.Strip = Invoke-SIDataMoveStrip -Seams $Seams -Store $Store -Root $Root -Release $Release -JobNames @($UpdaterJob) -Reads $Reads -Apply }   # expand first: OFF in 3.1.112
    } catch { }
    $out
}

# ===================================================================================================================
#  DATA-SI3-043 -- THE INSTALL'S TOPOLOGY INTO THE INSTALL RECORD (framework DATA-IN-SQL-1 point 3)
# ===================================================================================================================
# Every job carried where the install's parts are (SI_FLOW_* / SI_JOBS_*, SI_STORAGE_ACCOUNT, SI_WORKSPACE_RESOURCEID, SI_DCE_NAME,
# SI_DCR_RESOURCEGROUP, the updater's SI_UPDATER_*). This release reads them from cfg.InstallState 'InstallNames' only
# (engine\_shared\SI-InstallNames.ps1 Get-SIInstallTopology). Before a job gets it, the values the jobs carry are imported
# ONCE (fill only: a key the record already names is never changed) and compared; any difference HOLDS the update exactly
# like the settings move (si-upd-0828). The values stay on the jobs, unread, for a rollback (expand first, contract later).
function Get-SIDataMoveTopologyNames {
    <# PURE. Record key -> the job values that carried it: THE one list (Get-SIInstallTopologyKeys) plus the role names the
       updater job carried (Get-SIInstallNameVariable: web / mcp / updater). Empty when SI-InstallNames.ps1 is not loaded. #>
    $m = [ordered]@{}
    if (Get-Command -Name Get-SIInstallTopologyKeys -ErrorAction SilentlyContinue) { $tk = Get-SIInstallTopologyKeys; foreach ($k in @($tk.Keys)) { $m[[string]$k] = [string[]]@($tk[$k]) } }
    if (Get-Command -Name Get-SIInstallNameVariable -ErrorAction SilentlyContinue) { foreach ($r in 'web', 'mcp', 'updater') { $v = Get-SIInstallNameVariable -Role $r; if ($v) { $m[$r] = [string[]]@($v) } } }
    $m
}

function Get-SIDataMoveTopologyValues {
    <# PURE. What the jobs (-Jobs, ARM shape) carry per record key: key -> distinct values (case-insensitive; a Key Vault
       reference is never read). A key no job carries is left out. #>
    param([AllowEmptyCollection()][object[]]$Jobs = @())
    $names = Get-SIDataMoveTopologyNames
    $bag = [ordered]@{}
    foreach ($j in @($Jobs | Where-Object { $_ })) {
        $env = @(Get-SIDataMoveJobEnv -Job $j)
        foreach ($k in @($names.Keys)) {
            foreach ($e in @($env | Where-Object { -not $_.SecretRef -and @($names[$k]) -contains $_.Name })) {
                $v = "$($e.Value)".Trim(); if (-not $v) { continue }
                if (-not $bag.Contains($k)) { $bag[$k] = New-Object System.Collections.Generic.List[string] }
                if (-not @($bag[$k] | Where-Object { [string]::Equals($_, $v, [StringComparison]::OrdinalIgnoreCase) }).Count) { $bag[$k].Add($v) }
            }
        }
    }
    ConvertTo-SIDataMoveNameValues -Bag $bag
}

function Invoke-SIDataMoveTopology {
    <#
        The topology step of the pre-roll (Invoke-SIDataMovePreRoll, BEFORE its "moved already" return: the settings move of
        3.1.112 is done, this one still has to run once). -Store: the Pro database; -Jobs: every job (ARM shape); -Apply: write
        (without it: the plan and the compare only). Once a clean compare recorded topologyMovedRelease in the record, it does
        nothing again. Returns @{ Hold; Code; Text; Differences; State (moved | done | compared | held) }. Never throws: a record
        that cannot be read or written = a hold si-upd-0829 (nothing changed on any job). -Connected: the hold text's
        (Get-SIDataMoveHoldText).
        3.1.115 review 2: -LeaveOpen (B-N1) = written and compared, but topologyMovedRelease is NOT recorded (State 'written'): the
        caller does that last (Complete-SIDataMoveTopology). -Place (B-N2) = the updating run's own subscription / resource group /
        registry (record key -> value): what the jobs carry, or the record already names, must be the same -- another value holds.
        Two things are left on purpose: after a ROLLBACK the record keeps topologyMovedRelease, because the jobs' old values are not
        written any more and may rightly differ from it (Get-SIDataMoveTopologyDrift names a difference that matters, every day); and
        a topology difference holds BEFORE the settings are compared, so both kinds of difference can take two updates to show --
        nothing is written in between, and the settings compare needs the place to be right.
    #>
    param($Store, [AllowEmptyCollection()][object[]]$Jobs = @(), [Parameter(Mandatory)][string]$Release, [switch]$Apply, [scriptblock]$TopologyLogger,
          [string]$By = 'data-move', [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()]$Connected = $true, [switch]$LeaveOpen, [System.Collections.IDictionary]$Place)
    # (named so that a caller's own $log / $say, resolved by dynamic scope inside the block it passes, never finds ours: PowerShell
    # names ignore case -- a parameter $Log here made the pre-roll's $say call itself until the call depth overflowed)
    $topoSay = { param($m) if ($TopologyLogger) { & $TopologyLogger ('the install''s topology: ' + $m) } }
    $res = { param($h, $c, $t, $d, $s) [pscustomobject]@{ Hold = $h; Code = $c; Text = $t; Differences = @($d); State = $s } }
    try {
        if (-not $Store -or -not $Store.Invoke) { return (& $res $false '' '' @() 'none') }
        $rec = Get-SIDataMoveInstallRecord -Store $Store
        $moved = Get-SIDataMoveRecordProp -Record $rec -Key 'topologyMovedRelease'
        if ($moved) { & $topoSay ('in the install record since {0}' -f $moved); return (& $res $false '' '' @() 'moved') }
        $vals = Get-SIDataMoveTopologyValues -Jobs $Jobs
        # 1. the plan and the compare BEFORE anything is written: a difference holds with nothing changed
        $rows = New-Object System.Collections.Generic.List[object]
        $toWrite = [ordered]@{}
        foreach ($kk in @($vals.Keys)) {
            $k = [string]$kk; $v = [string[]]@($vals[$k])
            # 3.1.115 review B-S1: a job value that does not fit its key's format (Get-SIInstallTopology's rule) is never imported
            # -- named in the log, left out as if no job carried it
            if ((Get-Command -Name Test-SIInstallTopologyValue -ErrorAction SilentlyContinue) -and (Get-SIInstallTopologyKeys).Contains($k)) {
                $bad = @($v | Where-Object { -not (Test-SIInstallTopologyValue -Key $k -Value $_) })
                if ($bad.Count) {
                    & $topoSay ('not imported: {0} -- the jobs carry {1}, which is not a valid {0} value' -f $k, ($bad -join ' | '))
                    $v = [string[]]@($v | Where-Object { Test-SIInstallTopologyValue -Key $k -Value $_ })
                    if (-not $v.Count) { continue }
                }
            }
            $have = Get-SIDataMoveRecordProp -Record $rec -Key $k
            $src = 'install record ' + $k
            if ($v.Count -ne 1) {
                $rows.Add([pscustomobject]@{ Name = $k; Scope = 'install'; Before = ($v -join ' | '); BeforeSource = 'jobs'; After = $have; AfterSource = $src; Same = $false; Why = 'the jobs carry different values -- one install has one'; Where = 'support' })
                continue
            }
            if (-not $have) { $toWrite[$k] = $v[0]; $have = $v[0]; $src += ' (written by the move)' }
            $same = [string]::Equals($have, $v[0], [StringComparison]::OrdinalIgnoreCase)
            $rows.Add([pscustomobject]@{ Name = $k; Scope = 'install'; Before = $v[0]; BeforeSource = 'jobs'; After = $have; AfterSource = $src; Same = $same
                                         Why = $(if ($same) { '' } else { 'the install record already names another value -- it is not changed' }); Where = 'support' })
        }
        # (review 2 B-N2) the place this update itself runs in: a value of the jobs, or one the record names, that is another one
        foreach ($pk in @($(if ($Place) { $Place.Keys }))) {
            $k = [string]$pk; $own = "$($Place[$pk])".Trim(); if (-not $own) { continue }
            $row = @($rows | Where-Object { $_.Name -eq $k }) | Select-Object -First 1
            if ($row) {
                if ($row.Same -and -not [string]::Equals([string]$row.Before, $own, [StringComparison]::OrdinalIgnoreCase)) { $row.Same = $false; $row.After = $own; $row.AfterSource = 'this update''s own place'; $row.Why = 'the update itself runs with another value' }
                continue
            }
            $have = Get-SIDataMoveRecordProp -Record $rec -Key $k
            if ($have -and -not [string]::Equals($have, $own, [StringComparison]::OrdinalIgnoreCase)) {
                $rows.Add([pscustomobject]@{ Name = $k; Scope = 'install'; Before = $have; BeforeSource = 'install record ' + $k; After = $own; AfterSource = 'this update''s own place'; Same = $false; Why = 'the update itself runs with another value'; Where = 'support' })
            }
        }
        $diffs = @($rows | Where-Object { -not $_.Same })
        # 2. no difference: the keys the record lacks are written (fill only) and READ BACK -- what was read back is compared
        $written = 0
        if ($Apply -and -not $diffs.Count -and $toWrite.Count) {
            foreach ($k in @($toWrite.Keys)) { $null = & $Store.Invoke (Get-SIDataMoveRecordMergeSql) ([ordered]@{ Key = ('$.' + $k); KeyValue = [string]$toWrite[$k]; By = $By }) 'nonquery'; $written++ }
            $back = Get-SIDataMoveInstallRecord -Store $Store
            foreach ($r in $rows) {
                $now = Get-SIDataMoveRecordProp -Record $back -Key $r.Name
                if (-not [string]::Equals($now, [string]$r.Before, [StringComparison]::OrdinalIgnoreCase)) { $r.After = $now; $r.Same = $false; $r.Why = 'the install record does not read back what was written' }
            }
            $diffs = @($rows | Where-Object { -not $_.Same })
        }
        foreach ($d in $diffs) { & $topoSay ('differs: {0} -- the jobs {1}, the install record {2}{3}' -f $d.Name, $d.Before, $(if ($d.After) { $d.After } else { '(none)' }), $(if ($d.Why) { ' -- ' + $d.Why } else { '' })) }
        if ($Apply -and $rows.Count) {
            $moveId = '{0}-topology-{1}' -f $Release, $NowUtc.ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture)
            $resJson = ConvertTo-Json -InputObject @($rows | ForEach-Object { [ordered]@{ n = $_.Name; s = $_.Scope; b = (ConvertTo-SIDataMoveCanonicalJson $_.Before); bs = $_.BeforeSource; a = (ConvertTo-SIDataMoveCanonicalJson $_.After); as = $_.AfterSource; same = $(if ($_.Same) { 1 } else { 0 }) } }) -Depth 4 -Compress
            $null = & $Store.Invoke @'
INSERT cfg.DataMoveResult (MoveId, Name, Scope, BeforeJson, BeforeSource, AfterJson, AfterSource, Same)
SELECT @MoveId, LEFT(j.n, 128), LEFT(j.s, 64), j.b, LEFT(j.bs, 64), j.a, LEFT(j.[as], 64), j.same
FROM OPENJSON(@Rows) WITH (n NVARCHAR(400) '$.n', s NVARCHAR(200) '$.s', b NVARCHAR(MAX) '$.b', bs NVARCHAR(200) '$.bs', a NVARCHAR(MAX) '$.a', [as] NVARCHAR(200) '$.as', same BIT '$.same') AS j;
'@ ([ordered]@{ MoveId = $moveId; Rows = $resJson }) 'nonquery'
        }
        & $topoSay ('{0} value(s) compared, {1} written, {2} differ' -f $rows.Count, $written, $diffs.Count)
        if ($diffs.Count) { return (& $res $true 'si-upd-0828' (Get-SIDataMoveHoldText -Differences $diffs -Connected $Connected) $diffs 'held') }
        if (-not $Apply) { return (& $res $false '' '' @() 'compared') }
        if ($LeaveOpen) { return (& $res $false '' '' @() 'written') }
        Complete-SIDataMoveTopology -Store $Store -Release $Release -TopologyLogger $TopologyLogger -By $By
    } catch {
        & $topoSay ('could not be recorded ({0}) -- nothing was changed; the next nightly update tries again' -f $_.Exception.Message)
        & $res $true 'si-upd-0829' ('the update is held: the settings move could not record the install''s topology ({0}); nothing was changed -- the next nightly update tries again' -f $_.Exception.Message) @() 'held'
    }
}

function Complete-SIDataMoveTopology {
    <# The topology's import is DONE: topologyMovedRelease = -Release in the install record (3.1.115 review 2 B-N1: the last thing the
       settings move writes there, once nothing can hold any more). Returns Invoke-SIDataMoveTopology's answer: State 'done', or a
       hold si-upd-0829 when it cannot be written (the next update compares and records it again). Never throws. #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][string]$Release, [scriptblock]$TopologyLogger, [string]$By = 'data-move')
    try {
        $null = & $Store.Invoke (Get-SIDataMoveRecordMergeSql) ([ordered]@{ Key = '$.topologyMovedRelease'; KeyValue = $Release; By = $By }) 'nonquery'
        [pscustomobject]@{ Hold = $false; Code = ''; Text = ''; Differences = @(); State = 'done' }
    } catch {
        if ($TopologyLogger) { & $TopologyLogger ('the install''s topology: its import could not be recorded as done ({0}) -- the next nightly update tries again' -f $_.Exception.Message) }
        [pscustomobject]@{ Hold = $true; Code = 'si-upd-0829'; Differences = @(); State = 'held'
                           Text = ('the update is held: the settings move could not record the install''s topology as moved ({0}); no container was changed to the new version -- the next nightly update tries again' -f $_.Exception.Message) }
    }
}

function Get-SIDataMoveTopologyDrift {
    <# PURE. 3.1.115 review 2 (L2): a job starts with its OWN values for where the data goes (the storage account, the workspace, the
       data collection endpoint and rule group) before the database is open; everything after reads the install record. Once the
       import is done (topologyMovedRelease) the two must stay the same: the differences @{ Key; Job; Carries; Record }, none =
       an empty list. A key the record or the job does not name, and a Key Vault reference, is no difference. #>
    param([AllowEmptyCollection()][object[]]$Jobs = @(), [AllowNull()]$Record)
    if (-not (Get-SIDataMoveRecordProp -Record $Record -Key 'topologyMovedRelease')) { return }
    foreach ($j in @($Jobs | Where-Object { $_ })) {
        $vals = Get-SIDataMoveTopologyValues -Jobs @($j)
        foreach ($k in 'storageAccount', 'workspaceResourceId', 'dceName', 'dcrResourceGroup') {
            $have = Get-SIDataMoveRecordProp -Record $Record -Key $k
            if (-not $have -or -not $vals.Contains($k)) { continue }
            foreach ($v in @($vals[$k])) {
                if (-not [string]::Equals([string]$v, $have, [StringComparison]::OrdinalIgnoreCase)) { [pscustomobject]@{ Key = $k; Job = [string]$j.name; Carries = [string]$v; Record = $have } }
            }
        }
    }
}
