#Requires -Version 5.1
<#
    SecurityInsight -- THE QUEUE START of the jobs that run as another identity, its Azure side (owner decision d9d532f5
    "A) Queue start - the existing wake pattern"; framework RIGHTS-1 7b, SECURE-WEB-1 wake pattern; Invardia's three
    conditions 2026-12-11). Part A (3.1.91): the updater, the image check and dbinit; part B: the index build and asset
    tagging -- the same steps, each of the two queues proven on its own (7). Kept by the updater on EVERY run and
    made by the installer (setup\Install-SIUpdaterJob.ps1), each step READ BACK:

      1. THE QUEUES si-wake-updater, si-wake-image-check, si-wake-dbinit, si-wake-index-build, si-wake-asset-tagging in the
         install's storage account (ARM).
      2. THE ENGINE'S ONE RIGHT on each: "Storage Queue Data Message Sender" (c6a89b2d) at the queue -- never Processor, never
         Reader, never a right on a job (stable names, read back).
      3. THE RECEIVER'S RIGHTS, READ BACK ONLY: the updater identity's "Storage Queue Data Message Processor" (8a0f0c08) and
         "Storage Queue Data Reader" (19e7f393) on each queue -- given by Invardia's Support app once per install (task 3d3bea20)
         and by the installer at a new install (-GrantReceiver, the installing person's sign-in); the UPDATER NEVER GRANTS ITSELF a
         data role. Missing = a neutral note ("waiting for Invardia's grant"), never a failure; the switch (7) stays off.
      4. THE ENGINE'S QUEUE ROLES NARROWED: its "Storage Queue Data Contributor" (974c5e8b) and "Storage Queue Data Reader"
         (19e7f393) assignments on the install's storage account (or its resource group) carry an ABAC condition so they
         NEVER apply to a queue named si-wake-* or si-support-query (Get-SIEngineQueueCondition). Every other queue of the
         engine -- the shard queues, si-job-requests, si-support-requests -- works as before. The assignment is rewritten
         under its OWN name (same role, principal and scope; only the condition is added), read back -- ONLY when it carries no condition: one with another condition is left as it is and reported. An assignment above
         the resource group is left as it is and REPORTED (5).
      5. THE READ-BACK (Invardia condition 3): every role assignment that reaches each wake queue is read; the engine holding
         ANY queue data role there other than Sender (an unconditioned Contributor / Reader, a Processor, anything at the
         queue itself) is a SECURITY FINDING -- si-upd-0811: cfg.UpdaterWakeState 'UpdaterWakeRights' (the heartbeat's Warnings)
         and the update's run report. Never removed here (a support step). The engine identity and the storage account come
         from caj-si-flow (the engine's OWN job) only at the first check: they are PINNED in that record (engine, account) and
         every later check runs against the pinned values -- a difference on caj-si-flow is a finding. A check that cannot run
         is recorded as 'not-checked' (its own code si-upd-0816: nothing was found), never a silent off.
      6. THE JOB caj-si-updater-wake, made ONLY from checked values: Get-SIUpdaterExpectedJob builds it from what SecurityInsight's
         setup writes, every value compared with a TRUSTED source -- the install's registry, Key Vaults and SQL servers read
         through ARM in its resource group (the registry pinned in the read-back record), the updater identity, the job's own
         place -- never copied from the live caj-si-updater. Its image: the release's si-updater PINNED by digest (the release
         from the updater's own record cfg.InstallState 'UpdateState', the job's tag must name the same version; the digest
         asked from the install's registry on every run -- a recorded pin that differs is reported; resolved pin recorded in
         cfg.UpdaterWakeState 'UpdaterWakeImage'); no pin = the receiver is not WRITTEN, the compares below still run. Started by
         its queues (event trigger, the queues read as the updater identity: the three of part A, and each part-B queue
         once its roles read back), SI_UPDATER_MODE = wake,
         SI_UPDATER_WAKE_ACCOUNT = the account, 0.5 CPU / 1 GiB, 5 minutes, one execution at a time.
         WHAT IS SEEN (si-upd-0812, cfg.UpdaterWakeState 'UpdaterWakeDrift'):
           * caj-si-updater's WHOLE template against what SI writes: one container, no init container, no volume / mount but
             the customer CA layer's exact own, no probes, no command / arguments, every variable name allow-listed (SI_* or
             not), no duplicate, none of the required ones missing, every value checked, secret references only to its checked
             Key Vault secrets, the install's registry only, the updater identity only -- reported, never written back here;
           * the receiver's WHOLE template against the body SI writes (containers, image, command, variables, volumes, mounts,
             probes, size, secrets, registries, queue rules, run limit, identities) -- written back;
           * every new EXECUTION of the receiver, the updater and the image check that ran with a start override
             (Compare-SIUpdaterWakeExecutions: the full image, command, arguments, containers, a variable outside the allowed
             modes / force fields).
         RESIDUAL RISK until the engine's resource-group-wide job right is removed (by Invardia, once per install): the engine can still change
         these jobs or start the updater with its own command, i.e. run code as the updater -- the checks above SEE it, they
         cannot prevent it. Documented residuals: the executions allow-list accepts the force fields (a legitimate force
         exists, B-L5); review items B-L6 and A-L8 stand as recorded; a GROUP's members are not read (reported not-checked).      7. THE SWITCH the engine reads: cfg.UpdaterWakeState 'UpdaterWakeQueue' (the engine may not write it) = the account, only when 1, 2, 3 and 6 read back;
         '' otherwise (the engine then starts as before, with its right on the resource group). The
         switch answers for the THREE queues of part A, as before part B. Each PART-B queue is proven on its own: the read-back
         record 'UpdaterWakeRights' names in "ready" every queue that is there with the engine's Sender and the receiver's two
         roles read back; the receiver gets that queue's rule, and the engine asks through a part-B queue only when it is
         named there. So an install whose roles on the part-B queues are not given yet keeps part A on, starts the index build
         and asset tagging directly as before.

    Seams: -Arm { param([string]$Method, [string]$Path, $Body) } (a path WITH its api-version; the parsed answer; $null for a
    GET that is 404; throws otherwise), -Sql { param($Query, $Params, $Mode) }, -Sleep. PS 5.1 and 7. NEVER throws.
#>

if (-not (Get-Command -Name Get-SIEngineJobScope -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-EngineJobScope.ps1')) }
if (-not (Get-Command -Name Get-SIImageCheckJobBody -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-ImageCheckJob.ps1') }
if (-not (Get-Command -Name Test-SICustomerTrustLayerVolume -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-CustomerTrustCarry.ps1') }
# the ONE reader of an image's repository (Get-SIImageRepository)
if (-not (Get-Command -Name Get-SIImageRepository -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-UpdateRest.ps1') }

$script:SIUpdaterWakeSetup = [ordered]@{
    Job          = 'caj-si-updater-wake'
    Container    = 'updater-wake'
    Mode         = 'wake'
    AccountEnv   = 'SI_UPDATER_WAKE_ACCOUNT'
    # part B adds the index build's and asset tagging's queues, each proven on its own (7)
    Queues       = @('si-wake-updater', 'si-wake-image-check', 'si-wake-dbinit', 'si-wake-index-build', 'si-wake-asset-tagging')
    QueuesPartB  = @('si-wake-index-build', 'si-wake-asset-tagging')
    TagName      = 'si-component'
    TagValue     = 'updater-wake'
    RunLimit     = 300
    Cpu          = 0.5
    Memory       = '1Gi'
    PollingInterval = 10
    FlowJob      = 'caj-si-flow'
    JobsApi      = '2025-07-01'
    StorageApi   = '2023-01-01'
    AuthApi      = '2022-04-01'
    Roles        = [ordered]@{
        Sender           = 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'   # Storage Queue Data Message Sender
        Processor        = '8a0f0c08-91a1-4084-bc3d-661d67233fed'   # Storage Queue Data Message Processor
        Reader           = '19e7f393-937e-4f77-808e-94535e297925'   # Storage Queue Data Reader
        QueueContributor = '974c5e8b-45b9-4653-ba55-5f855dd0fb88'   # Storage Queue Data Contributor
    }
    # the queue data roles: any of them held by the engine on a wake queue (other than Sender) is a finding
    QueueDataRoles = @('974c5e8b-45b9-4653-ba55-5f855dd0fb88', '19e7f393-937e-4f77-808e-94535e297925', '8a0f0c08-91a1-4084-bc3d-661d67233fed')
    # the engine's account-wide queue roles that get the condition (4)
    EngineConditionRoles = @('974c5e8b-45b9-4653-ba55-5f855dd0fb88', '19e7f393-937e-4f77-808e-94535e297925')
    ExcludePrefix = 'si-wake-'
    ExcludeNames  = @('si-support-query')
    Row          = 'UpdaterWakeQueue'
    OnTag        = 'si-wake-queue'      # on the wake job: the account, only while the switch is on (caj-si-job-requests reads it; it has no database)
    LimitRow     = 'UpdaterWakeLimit'   # since when the limit of the engine's queue roles waits for a running pipeline run ('' = nothing waits)
    FindingRow   = 'UpdaterWakeRights'
    DriftRow     = 'UpdaterWakeDrift'
    FindingCode  = 'si-upd-0811'
    OffRow       = 'UpdaterWakeOff'   # { state off | on, sinceUtc, checkedUtc, jobs, why }: the queue starts off while the engine's old right is gone
    OffCode      = 'si-upd-0817'
    GrantCode    = 'si-upd-0822'     # the updater identity's two roles on a wake queue are not there: Invardia gives them, the updater never itself
    NotDoneCode  = 'si-upd-0816'     # the check could not be completed: nothing was found, no ticket
    # review 3.1.91 item 4: the KNOWN RESIDUAL, carried in every read-back record (the heartbeat and Invardia read it there)
    Residual     = "The engine's Storage Queue Data Contributor keeps its control-plane queue actions (queues/write, queues/delete) on every queue of the account -- si-wake-* and si-support-query too; a condition cannot narrow them (known residual, review 3.1.91 item 4). 3.1.92 (with part B) moves the engine to queue-scoped data roles."
    DriftCode    = 'si-upd-0812'
    # B-M1: the variables SecurityInsight's own setup and updater put on caj-si-updater's TEMPLATE (setup\Install-SIUpdaterJob.ps1
    # step 3, the customer switches the updater reads, the legacy names the install removes). Any other SI_UPDATER_* / SI_*
    # name on the template is drift; so is a FORCE / MODE / WAKE / AUDIT value (those belong to ONE execution's start, never
    # to the template).
    UpdaterEnvKnown = @('SI_UPDATER_TENANT_ID', 'SI_UPDATER_CLIENT_ID', 'SI_UPDATER_SUBSCRIPTION_ID', 'SI_UPDATER_RESOURCE_GROUP', 'SI_UPDATER_ACR',
        'SI_UPDATER_BLOCK', 'SI_UPDATER_KEY_VAULT', 'SI_UPDATER_SOURCE', 'SI_UPDATER_AUTH', 'SI_UPDATER_CERT_PFX_B64', 'SI_UPDATER_CERT_PASSWORD', 'SI_UPDATER_RING',
        'SI_UPDATER_PRO_SQL_SERVER', 'SI_UPDATER_PRO_SQL_DATABASE', 'SI_UPDATER_WEB_APP', 'SI_UPDATER_MCP_APP', 'SI_UPDATER_JOB_NAME',
        'SI_UPDATER_SELF_UPDATE', 'SI_UPDATER_IMAGE_PRUNE', 'SI_UPDATER_SETTINGS', 'SI_UPDATER_OUTPUTS', 'SI_UPDATER_REPORTS', 'SI_UPDATER_AI_SETTINGS',
        'SI_UPDATER_SQL_LEAST_PRIVILEGE', 'SI_UPDATER_SQL_SERVICE_OBJECTIVE', 'SI_UPDATER_INVARDIA_BASE_URL', 'SI_UPDATER_COMMUNITY_BASE_URL',
        'SI_UPDATER_LICENCE_PULL', 'SI_UPDATER_IDENTITY_CLEANUP', 'SI_UPDATER_WORKSPACE_RESOURCE_ID', 'SI_UPDATER_WEB_APP_MOVE', 'SI_UPDATER_USE_KEDA',
        'SI_UPDATER_KEDA_CONVERT', 'SI_UPDATER_RA_SCALE_OUT', 'SI_UPDATER_SEND_RUNNING_VERSION', 'SI_UPDATER_WEBAPP_ALWAYSON', 'SI_UPDATER_WAIT_MINUTES',
        'SI_UPDATER_ACR_AGENT_POOL', 'SI_UPDATER_ACCEPT_MANUAL_STEP', 'SI_UPDATER_ACCEPT_TEMPLATE_FINGERPRINT', 'SI_UPDATER_STATE_IDENTITYMOVEMODE',
        'SI_UPDATER_CONTROLPLANE_REASON', 'SI_UPDATER_CLAIM_AGAIN',
        'SI_UPDATER_GITHUB_TOKEN', 'SI_UPDATER_REPO', 'SI_UPDATER_SOURCE_REF', 'SI_UPDATER_SOURCE_URL', 'SI_TELEMETRY_ENABLED',
        # the two install switches the updater reads from its own job (container\updater\_shared\SI-UpdaterDatabase.ps1 Get-SIUpdaterSqlLpEnv)
        'SI_Setup_EngineLeastPrivilege', 'SI_Setup_SignedGrantProcedure')
    # 3.1.97 (fix request 'update-failure: unknown in si-updater / updater-wake'): the RETIRED settings SecurityInsight once read from
    # (and put on) caj-si-updater's template, exact casing, from the code's history. An install may still carry them; the updater
    # ignores them. The wake check accepts them as 'retired, ignored': never drift, never copied into the receiver, one note line.
    #   SI_Updater_BuiltInAuth            the built-in sign-in switch (off / plan / redirect / apply), no longer read since 3.1.82
    #                                     (Start-SIUpdater.ps1 Invoke-SIUpdaterBuiltInAuthStep, SI-BuiltInAuth.ps1)
    #   SI_UPDATER_HOLD                   the update feed's hold flag -- the feed was retired in 3.0 (one update source, Invardia)
    #   SI_UPDATER_ALLOW_DOWNGRADE        the update feed's rollback flag -- retired with the feed
    #   SI_UPDATER_COMMUNITY_CHANNEL_URL  the Community channel override (3.0.x) -- replaced by SI_UPDATER_COMMUNITY_BASE_URL
    UpdaterEnvRetired = @('SI_Updater_BuiltInAuth', 'SI_UPDATER_HOLD', 'SI_UPDATER_ALLOW_DOWNGRADE', 'SI_UPDATER_COMMUNITY_CHANNEL_URL')
    # the variables that are ONLY secret references, the ones every updater carries, and the ONLY ones the receiver gets (checked)
    UpdaterEnvSecret   = @('SI_UPDATER_CERT_PFX_B64', 'SI_UPDATER_CERT_PASSWORD', 'SI_UPDATER_GITHUB_TOKEN')
    UpdaterEnvRequired = @('SI_UPDATER_TENANT_ID', 'SI_UPDATER_CLIENT_ID', 'SI_UPDATER_SUBSCRIPTION_ID', 'SI_UPDATER_RESOURCE_GROUP', 'SI_UPDATER_ACR', 'SI_UPDATER_KEY_VAULT')
    ReceiverEnv        = @('SI_UPDATER_TENANT_ID', 'SI_UPDATER_CLIENT_ID', 'SI_UPDATER_SUBSCRIPTION_ID', 'SI_UPDATER_RESOURCE_GROUP', 'SI_UPDATER_ACR', 'SI_UPDATER_KEY_VAULT', 'SI_UPDATER_AUTH', 'SI_UPDATER_CERT_PFX_B64', 'SI_UPDATER_CERT_PASSWORD')
    UpdaterEnvStartOnly = @('SI_UPDATER_FORCE_RAISEDAT', 'SI_UPDATER_FORCE_VERSION', 'SI_UPDATER_FORCE_REASON', 'SI_UPDATER_WAKE_ACCOUNT', 'SI_AUDIT_CID', 'SI_AUDIT_STARTED_BY')
    # B-L4: built-in roles that reach a storage account's keys (listKeys) or its queue messages without being a queue data role
    KeyRoles     = @('8e3af657-a8ff-443c-a75c-2fe8c4bcb635', 'b24988ac-6180-42a0-ab88-20f7382dd24c', '17d1049b-9a84-46fb-8f53-869881c3d3ab')   # Owner, Contributor, Storage Account Contributor
    # the key-reading action a role of the engine must NOT carry -- DETECTION ONLY, never called (SIv3-NoStorageKey allows this one line)
    KeyReadAction = 'Microsoft.Storage/storageAccounts/listKeys/action'
    # built-in roles of the engine with neither (no role definition read is needed for them)
    SafeRoles    = @('acdd72a7-3385-48ef-bd42-f606fba81ae7', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe', '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3', '3913510d-42f4-4e42-8a64-420c390055eb', '73c42c96-874c-492b-b04d-ab87d138a893')
}

function Get-SIUpdaterWakeTrustedValueCheck {
    <#
        PURE. A-M1: is the value of one KNOWN variable of caj-si-updater's template what SecurityInsight would write?
        -Trusted: what was read from the install's own resource group (ARM) -- AcrName, LoginServer, Vaults (@{ name; uri }),
        SqlServers (@{ name; fqdn }), ClientIds -- and the job's own place. Returns '' (good) or why not.
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Value, [Parameter(Mandatory)][hashtable]$Trusted)
    $v = "$Value".Trim()
    $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    switch -CaseSensitive ($Name) {
        'SI_UPDATER_TENANT_ID'       { if ($v -notmatch $guid) { return 'is not a tenant id' }; return '' }
        # N3 / F3: in certificate mode the client id is the service principal's (the installer attaches the managed identity
        # only for the Key Vault references) -- a GUID; otherwise one of the job's own identities
        'SI_UPDATER_CLIENT_ID'       { if ($Trusted.CertMode) { if ($v -notmatch $guid) { return 'is not a client id' }; return '' }; if (@($Trusted.ClientIds).Count) { if (@($Trusted.ClientIds) -notcontains $v.ToLowerInvariant()) { return 'is not one of the job''s own identities' } } elseif ($v -notmatch $guid) { return 'is not a client id' }; return '' }
        # F1: the control-plane JSON values (setup\_shared\SI-ControlPlaneValues.ps1, setup\Set-SIProSetting.ps1): a JSON object, capped
        { $_ -in @('SI_UPDATER_SETTINGS', 'SI_UPDATER_OUTPUTS', 'SI_UPDATER_REPORTS', 'SI_UPDATER_AI_SETTINGS') } {
            # B-L3: an unreadable setting is not security drift -- a NOTE (the update's control-plane step refuses it in its own line)
            if ($v.Length -gt 16384) { return 'NOTE:is longer than 16384 characters' }
            if (-not $v) { return '' }
            if (-not $v.StartsWith('{')) { return 'NOTE:is not a JSON object' }
            try { $null = $v | ConvertFrom-Json -ErrorAction Stop } catch { return 'NOTE:is not a JSON object' }
            return ''
        }
        # free text (who asked and why, an accepted step / fingerprint): printable, capped
        { $_ -in @('SI_UPDATER_CONTROLPLANE_REASON', 'SI_UPDATER_ACCEPT_MANUAL_STEP', 'SI_UPDATER_ACCEPT_TEMPLATE_FINGERPRINT', 'SI_UPDATER_CLAIM_AGAIN', 'SI_UPDATER_WEB_APP_MOVE') } {
            if ($v -cnotmatch '^[^\x00-\x1F\x7F]{0,1000}$') { return 'is not printable text of at most 1000 characters' }; return ''
        }
        { $_ -in @('SI_UPDATER_STATE_IDENTITYMOVEMODE', 'SI_UPDATER_SQL_LEAST_PRIVILEGE') } { if ($v.Trim('"').Trim() -notmatch '^(?i)(plan|apply|off)?$') { return 'is not plan, apply or off' }; return '' }
        'SI_UPDATER_LICENCE_PULL'    { if ($v -cnotmatch '^(request:(pro-business|pro-enterprise|previous))?$') { return 'is not a licence request SecurityInsight knows' }; return '' }
        # F2: the customer's documented job-level telemetry opt-out (container\updater\_shared\SI-UpdaterTelemetry.ps1)
        'SI_TELEMETRY_ENABLED'       { if ($v.Trim('$') -notmatch '^(?i)(true|false|1|0|on|off|yes|no|enabled|disabled)$') { return 'is not a telemetry switch value (true / false, 1 / 0, on / off, yes / no, enabled / disabled)' }; return '' }
        'SI_UPDATER_SUBSCRIPTION_ID' { if ($v -ine [string]$Trusted.SubscriptionId) { return ('names {0}, not {1}' -f ($v -replace '[^\w.()-]', '?'), $Trusted.SubscriptionId) }; return '' }
        'SI_UPDATER_RESOURCE_GROUP'  { if ($v -ine [string]$Trusted.ResourceGroup) { return ('names {0}, not {1}' -f ($v -replace '[^\w.()-]', '?'), $Trusted.ResourceGroup) }; return '' }
        'SI_UPDATER_JOB_NAME'        { if ($v -cne [string]$Trusted.JobName) { return ('names {0}, not {1}' -f ($v -replace '[^\w.()-]', '?'), $Trusted.JobName) }; return '' }
        'SI_UPDATER_ACR'             { if (-not $Trusted.AcrName) { return 'cannot be verified (the install''s registry is not known)' }; if ($v -ine [string]$Trusted.AcrName) { return ('names {0}, not the install''s registry {1}' -f ($v -replace '[^\w.-]', '?'), $Trusted.AcrName) }; return '' }
        'SI_UPDATER_KEY_VAULT'       { if (@($Trusted.Vaults | Where-Object { [string]$_.name -ieq $v }).Count -ne 1) { return 'is not a Key Vault of the install''s resource group' }; return '' }
        'SI_UPDATER_PRO_SQL_SERVER'  { if (@($Trusted.SqlServers | Where-Object { [string]$_.name -ieq $v -or [string]$_.fqdn -ieq $v }).Count -ne 1) { return 'is not a SQL server of the install''s resource group' }; return '' }
        'SI_UPDATER_PRO_SQL_DATABASE' { if ($v -cnotmatch '^[A-Za-z0-9_-]{1,128}$') { return 'is not a database name' }; return '' }
        'SI_UPDATER_AUTH'            { if ($v -cne 'ManagedIdentity') { return 'is not ManagedIdentity' }; return '' }
        'SI_UPDATER_SOURCE'          { if ($v -cnotin @('invardia', 'community', 'feed')) { return 'is not invardia, community or feed' }; return '' }
        'SI_UPDATER_INVARDIA_BASE_URL'  { if ($v -cnotmatch '^https://([a-z0-9-]+\.)*invardia\.com(/[A-Za-z0-9._~/-]*)?$') { return 'is not an Invardia address' }; return '' }
        'SI_UPDATER_COMMUNITY_BASE_URL' { if ($v -cnotmatch '^https://([a-z0-9-]+\.)*invardia\.com(/[A-Za-z0-9._~/-]*)?$') { return 'is not an Invardia address' }; return '' }
        'SI_UPDATER_SOURCE_URL'      { if ($v -cnotmatch '^https://((api|codeload)\.github\.com|github\.com|raw\.githubusercontent\.com|([a-z0-9-]+\.)*invardia\.com)/[A-Za-z0-9._~/?=&%-]*$') { return 'is not a GitHub or Invardia address' }; return '' }
        'SI_UPDATER_REPO'            { if ($v -cnotmatch '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$') { return 'is not owner/repository' }; return '' }
        'SI_UPDATER_SOURCE_REF'      { if ($v -cnotmatch '^[A-Za-z0-9_./-]{1,100}$') { return 'is not a branch or tag' }; return '' }
        'SI_UPDATER_RING'            { if ($v -cnotmatch '^[0-3]$') { return 'is not a ring 0..3' }; return '' }
        'SI_UPDATER_WEB_APP'         { if ($v -cnotmatch '^[a-z0-9-]{1,40}$') { return 'is not an app name' }; return '' }
        'SI_UPDATER_MCP_APP'         { if ($v -cnotmatch '^[a-z0-9-]{1,40}$') { return 'is not an app name' }; return '' }
        # every other known switch: printable, capped (it is never copied into the receiver)
        default                      { if ($v -cnotmatch '^[^\x00-\x1F\x7F]{0,1024}$') { return 'holds characters SecurityInsight never writes' }; return '' }
    }
}

function Get-SIUpdaterExpectedJob {
    <#
        PURE. B-M1 / A-H1 / A-M1 / B-H1: caj-si-updater's WHOLE template against what SecurityInsight's own setup writes
        (setup\Install-SIUpdaterJob.ps1 step 3) -- every value compared with a TRUSTED source, never with the live job itself:
        -Trusted @{ SubscriptionId; ResourceGroup; JobName; LoginServer + AcrName (the install's registry, read through ARM in its
        resource group, pinned by the updater); Vaults / SqlServers (ARM, in the resource group); IdentityId + ClientIds (the
        updater identity) }. Drift (si-upd-0812):
          * the template: more than one container, an init container, a volume or mount other than the customer CA layer's own
            (exactly its secret volume at /mnt/customer-trust), probes, a command or arguments (SI sets none: the ENTRYPOINT);
          * the environment: ANY name not in UpdaterEnvKnown (SI_* or not: DOTNET_STARTUP_HOOKS, PSModulePath, HTTPS_PROXY ...)
            other than the layer's exact pair; a start-only value (FORCE / WAKE / AUDIT) or a non-empty SI_UPDATER_MODE; a name
            given twice; a required name missing; a value Get-SIUpdaterWakeTrustedValueCheck does not accept; a secretRef that
            is not one of the job's checked secrets (or a secret where a value is expected, and the reverse);
          * the secrets: anything but Key Vault references to the install's vault (by its ARM vaultUri) as the updater identity,
            under the names SI writes (cert-pfx; the legacy gh-token / src-url), plus the layer's own;
          * the registries: anything but the ONE install registry as the updater identity -- the image: si-updater from it;
          * the identity: anything but the updater identity; the environment id outside the install's resource group.
        Returns @{ Job (a NEW job built ONLY from checked values -- the receiver is made from it: only the variables the receiver
        needs (ReceiverEnv), each one checked); Drift = @(items) }.
    #>
    param($UpdaterJob, [Parameter(Mandatory)][hashtable]$Trusted)
    $c = $script:SIUpdaterWakeSetup
    $p = { param($o, [string[]]$path) Get-SIUpdaterWakeProp $o $path }
    $drift = New-Object System.Collections.Generic.List[string]
    $props = & $p $UpdaterJob @('properties')
    # N3 / F3: certificate mode (the job carries SI_UPDATER_CERT_PFX_B64) -- the client id is the service principal's
    $Trusted = @{} + $Trusted
    $ct0 = @(Get-SIUpdaterWakeProp $props @('template', 'containers'))[0]
    # (the installer writes EITHER SI_UPDATER_AUTH=ManagedIdentity OR SI_UPDATER_CERT_PFX_B64 -- never both: both = drift, below)
    $hasCert = (@(@(Get-SIUpdaterWakeProp $ct0 @('env')) | Where-Object { $_ -and [string](Get-SIUpdaterWakeProp $_ @('name')) -ceq 'SI_UPDATER_CERT_PFX_B64' }).Count -gt 0)
    $hasMi = (@(@(Get-SIUpdaterWakeProp $ct0 @('env')) | Where-Object { $_ -and [string](Get-SIUpdaterWakeProp $_ @('name')) -ceq 'SI_UPDATER_AUTH' -and ([string](Get-SIUpdaterWakeProp $_ @('value'))).Trim() -ceq 'ManagedIdentity' }).Count -gt 0)
    $Trusted.CertMode = $hasCert -and -not $hasMi
    $notes = New-Object System.Collections.Generic.List[string]
    # residual (documented): anything shaped EXACTLY like the customer CA layer is trusted to #1639's own checks
    $tpl = & $p $props @('template'); $cfg = & $p $props @('configuration')
    $cts = @(@(& $p $tpl @('containers')) | Where-Object { $_ })
    if ($cts.Count -ne 1) { $drift.Add(('it carries {0} containers, SecurityInsight writes one' -f $cts.Count)) }
    $ct = $cts[0]
    if (@(@(& $p $tpl @('initContainers')) | Where-Object { $_ }).Count) { $drift.Add('it carries an init container') }
    $layerOk = { param($kind, $x) (Get-Command -Name ('Test-SICustomerTrustLayer' + $kind) -ErrorAction SilentlyContinue) -and (& ('Test-SICustomerTrustLayer' + $kind) $x) }
    $vols = @(@(& $p $tpl @('volumes')) | Where-Object { $_ })
    $layerVol = @($vols | Where-Object { & $layerOk 'Volume' $_ }).Count -eq 1
    foreach ($vo in @($vols | Where-Object { -not (& $layerOk 'Volume' $_) })) { $drift.Add(('it carries the volume {0}' -f ([string](& $p $vo @('name')) -replace '[^\w.-]', '?'))) }
    foreach ($m in @(@(& $p $ct @('volumeMounts')) | Where-Object { $_ })) { if (-not ($layerVol -and (& $layerOk 'Mount' $m))) { $drift.Add(('its container mounts {0} at {1}' -f ([string](& $p $m @('volumeName')) -replace '[^\w.-]', '?'), ([string](& $p $m @('mountPath')) -replace '[^\w./-]', '?'))) } }
    foreach ($k in 'probes', 'command', 'args') { $v = @(& $p $ct @($k) | Where-Object { $null -ne $_ }); if ($v.Count) { $drift.Add(('its {0} is set -- SecurityInsight sets none' -f $k)) } }
    # ---- the identity: the updater identity only ----
    $uaKeys = @(); $ua = & $p $UpdaterJob @('identity', 'userAssignedIdentities')
    if ($ua) { $uaKeys = @(if ($ua -is [System.Collections.IDictionary]) { @($ua.Keys) } else { @($ua.PSObject.Properties | ForEach-Object { $_.Name }) }) }
    if (@($uaKeys | Where-Object { [string]$_ -ine [string]$Trusted.IdentityId }).Count) { $drift.Add('it runs as an identity other than the updater identity') }
    if ([string](& $p $UpdaterJob @('identity', 'type')) -match 'SystemAssigned') { $drift.Add('it carries a system-assigned identity -- SecurityInsight gives it none') }
    $envId = [string](& $p $props @('environmentId'))
    $envOk = $envId -like ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/managedEnvironments/*' -f $Trusted.SubscriptionId, $Trusted.ResourceGroup)
    if ($envId -notlike ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/managedEnvironments/*' -f $Trusted.SubscriptionId, $Trusted.ResourceGroup)) { $drift.Add('its Container Apps environment is not in the install''s resource group') }
    # ---- the secrets ----
    $vaultName = ''
    $okSecrets = @{}
    foreach ($s in @(@(& $p $cfg @('secrets')) | Where-Object { $_ })) {
        $sn = [string](& $p $s @('name'))
        if (& $layerOk 'Secret' $s) { continue }
        $kv = [string](& $p $s @('keyVaultUrl'))
        if ($sn -cnotin @('cert-pfx', 'gh-token', 'src-url')) { $drift.Add(('it carries the secret {0} -- not one SecurityInsight writes' -f ($sn -replace '[^\w.-]', '?'))); continue }
        $vault = @($Trusted.Vaults | Where-Object { $kv -and $kv.StartsWith(([string]$_.uri).TrimEnd('/') + '/secrets/', [StringComparison]::OrdinalIgnoreCase) })
        if ($vault.Count -ne 1 -or [string](& $p $s @('identity')) -ine [string]$Trusted.IdentityId) { $drift.Add(('its secret {0} is not a reference to the install''s Key Vault as the updater identity' -f $sn)); continue }
        $okSecrets[$sn] = [ordered]@{ name = $sn; keyVaultUrl = $kv; identity = [string]$Trusted.IdentityId }
        $vaultName = [string]$vault[0].name
    }
    # ---- the registries / the image ----
    $regs = @(@(& $p $cfg @('registries')) | Where-Object { $_ })
    if (-not $Trusted.LoginServer) { $drift.Add('the install''s registry could not be verified -- the image and registries are not checked') }
    else {
        foreach ($r in $regs) { if ([string](& $p $r @('server')) -ine [string]$Trusted.LoginServer -or [string](& $p $r @('identity')) -ine [string]$Trusted.IdentityId -or [string](& $p $r @('passwordSecretRef'))) { $drift.Add(('it pulls from the registry {0} -- only the install''s {1} as the updater identity' -f ([string](& $p $r @('server')) -replace '[^\w.:-]', '?'), $Trusted.LoginServer)) } }
        if ($regs.Count -ne 1) { $drift.Add(('it names {0} registries -- SecurityInsight writes the install''s one' -f $regs.Count)) }
    }
    $img = [string](& $p $ct @('image'))
    $imgOk = [bool]($Trusted.LoginServer -and $img -cmatch ('^' + [regex]::Escape([string]$Trusted.LoginServer) + '/si-updater(:v\d+\.\d+\.\d+(\.\d+)?-([0-9a-f]{1,12}|build)|@sha256:[0-9a-f]{64})$'))
    if (-not $imgOk) { $drift.Add(('its image {0} is not si-updater from the install''s registry' -f ($img -replace '[^\w.:/@-]', '?'))) }
    # ---- the environment ----
    $seen = @{}
    $good = [ordered]@{}
    foreach ($e in @(@(& $p $ct @('env')) | Where-Object { $_ })) {
        $n = [string](& $p $e @('name')); $nShow = $n -replace '[^\w.-]', '?'
        if ($seen.ContainsKey($n)) { $drift.Add(('its variable {0} is given twice' -f $nShow)); $good.Remove($n); continue }
        $seen[$n] = $true
        if (& $layerOk 'Env' $e) { continue }
        $sr = [string](& $p $e @('secretRef')); $v = [string](& $p $e @('value'))
        if (@($c.UpdaterEnvStartOnly) -ccontains $n) { $drift.Add(('its variable {0} is on the template -- it belongs to one execution''s start only' -f $nShow)); continue }
        if ($n -ceq 'SI_UPDATER_MODE') { if ($v.Trim() -or $sr) { $drift.Add('its variable SI_UPDATER_MODE is set on the template') }; continue }
        # the digest of the image the updater runs (SecurityInsight's own image writes and Invardia's shared image update keep it):
        # exactly that value, else it is drift like any other variable
        if ($n -ceq 'IU_IMAGE_DIGEST') { if ($sr -or $v -cnotmatch '^sha256:[0-9a-f]{64}$' -or -not $img.EndsWith('@' + $v, [StringComparison]::Ordinal)) { $drift.Add('its variable IU_IMAGE_DIGEST is not the digest of the image it runs') }; continue }
        # 3.1.97: a retired setting SecurityInsight once wrote -- ignored (the updater does not read it), never drift, never copied
        if (@($c.UpdaterEnvRetired) -ccontains $n) { $notes.Add(('retired: the variable {0} is a setting SecurityInsight no longer reads -- ignored, not copied to the receiver' -f $nShow)); continue }
        if (@($c.UpdaterEnvKnown) -cnotcontains $n) { $drift.Add(('its variable {0} is not one SecurityInsight writes' -f $nShow)); continue }
        $secretOnly = @($c.UpdaterEnvSecret) -ccontains $n
        if ($sr) {
            if (-not ($secretOnly -or $n -ceq 'SI_UPDATER_SOURCE_URL')) { $drift.Add(('its variable {0} is a secret reference -- SecurityInsight writes a value' -f $nShow)); continue }
            if (-not $okSecrets.ContainsKey($sr)) { $drift.Add(('its variable {0} refers to a secret that is not one of the job''s checked secrets' -f $nShow)); continue }
            $good[$n] = [ordered]@{ name = $n; secretRef = $sr }; continue
        }
        if ($secretOnly) { $drift.Add(('its variable {0} holds a value -- SecurityInsight writes a secret reference' -f $nShow)); continue }
        $why = Get-SIUpdaterWakeTrustedValueCheck -Name $n -Value $v -Trusted $Trusted
        if ($why -like 'NOTE:*') { $notes.Add(('not-checked: the setting {0} is unreadable ({1}) -- the update''s control-plane step refuses it' -f $nShow, $why.Substring(5))); continue }
        if ($why) { $drift.Add(('its variable {0} {1}' -f $nShow, $why)); continue }
        $good[$n] = [ordered]@{ name = $n; value = $v.Trim() }
    }
    foreach ($n in @($c.UpdaterEnvRequired)) { if (-not $seen.ContainsKey($n)) { $drift.Add(('its variable {0} is missing' -f $n)) } }
    if (-not $seen.ContainsKey('SI_UPDATER_AUTH') -and -not $seen.ContainsKey('SI_UPDATER_CERT_PFX_B64')) { $drift.Add('it names neither SI_UPDATER_AUTH nor SI_UPDATER_CERT_PFX_B64') }
    if ($hasCert -and $hasMi) { $drift.Add('it names BOTH SI_UPDATER_AUTH=ManagedIdentity and SI_UPDATER_CERT_PFX_B64 -- SecurityInsight writes one of them') }
    # ---- the job the receiver is made from: ONLY checked values, ONLY what the receiver needs ----
    # (its place and registry from the TRUSTED values themselves, whatever the template says)
    $good['SI_UPDATER_SUBSCRIPTION_ID'] = [ordered]@{ name = 'SI_UPDATER_SUBSCRIPTION_ID'; value = [string]$Trusted.SubscriptionId }
    $good['SI_UPDATER_RESOURCE_GROUP'] = [ordered]@{ name = 'SI_UPDATER_RESOURCE_GROUP'; value = [string]$Trusted.ResourceGroup }
    if ($Trusted.AcrName) { $good['SI_UPDATER_ACR'] = [ordered]@{ name = 'SI_UPDATER_ACR'; value = [string]$Trusted.AcrName } }
    $env = @(foreach ($n in @($c.ReceiverEnv)) { if ($good.Contains($n)) { $good[$n] } })
    $ctX = [ordered]@{ name = [string](& $p $ct @('name')); image = $(if ($imgOk) { $img } elseif ($Trusted.LoginServer) { ([string]$Trusted.LoginServer) + '/si-updater:unverified' } else { '' }); env = $env }
    $secX = @(foreach ($sr in @($env | ForEach-Object { $_['secretRef'] } | Where-Object { $_ } | Select-Object -Unique)) { $okSecrets[$sr] })
    $cfgX = [ordered]@{ triggerType = 'Schedule' }
    if ($Trusted.LoginServer) { $cfgX.registries = @([ordered]@{ server = [string]$Trusted.LoginServer; identity = [string]$Trusted.IdentityId }) }
    if ($secX.Count) { $cfgX.secrets = $secX }
    $uaX = [ordered]@{}; $uaX[[string]$Trusted.IdentityId] = [ordered]@{ clientId = [string]@($Trusted.ClientIds)[0] }
    $tagsX = [ordered]@{}; $tg = & $p $UpdaterJob @('tags'); foreach ($tn in 'si-installed', 'si-installed-commit') { $tv = [string](& $p $tg @($tn)); if ($tv) { $tagsX[$tn] = $tv } }
    $job = [ordered]@{ name = [string]$Trusted.JobName; location = [string](& $p $UpdaterJob @('location')); tags = $tagsX
                       identity = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $uaX }
                       properties = [ordered]@{ environmentId = $(if ($envOk) { $envId } else { '' }); configuration = $cfgX; template = [ordered]@{ containers = @($ctX) } } }
    # A-L2: the job's telemetry switch as it is (recorded by the converge: a CHANGE is a line in the drift record, not drift)
    $tel = @(@(Get-SIUpdaterWakeProp $ct @('env')) | Where-Object { $_ -and [string](Get-SIUpdaterWakeProp $_ @('name')) -ceq 'SI_TELEMETRY_ENABLED' } | ForEach-Object { [string](Get-SIUpdaterWakeProp $_ @('value')) })
    [pscustomobject]@{ Job = ($job | ConvertTo-Json -Depth 20 | ConvertFrom-Json); Drift = $drift.ToArray(); VaultName = $vaultName; Notes = $notes.ToArray(); Telemetry = $(if ($tel.Count) { $tel[0].Trim() } else { '' }) }
}

function Test-SIUpdaterWakeActionMatch {
    <# PURE. Does a role definition's action list (-Allow, with wildcards) cover -Action, and -Deny (its not-list) not take it out? #>
    param([string[]]$Allow = @(), [string[]]$Deny = @(), [Parameter(Mandatory)][string]$Action)
    $m = { param($pats) foreach ($p in @($pats | Where-Object { $_ })) { if ($Action -like [string]$p) { return $true } }; $false }
    (& $m $Allow) -and -not (& $m $Deny)
}

function Get-SIUpdaterWakeDenySql {
    <# PURE. READ ONLY (A-L7 / B-L2): is the engine held off cfg.UpdaterWakeState? One row: Role (si_engine there), Denied
       ('DELETE,INSERT,UPDATE'), Member (the engine identity's user, by its client id's SID, is a member of si_engine: 1 / 0;
       -1 = no such user; -2 = no client id). The same check as the support read's (SI-SupportReadSql.ps1). #>
    param([AllowEmptyString()][string]$EngineClientId = '')
    $g = [guid]::Empty
    $sid = 'NULL'
    $member = if ([guid]::TryParse("$EngineClientId".Trim(), [ref]$g)) {
        $sid = '0x' + (($g.ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
        "ISNULL((SELECT ISNULL(IS_ROLEMEMBER(N'si_engine', dp.name), 0) FROM sys.database_principals AS dp WHERE dp.sid = $sid), -1)"
    } else { '-2' }
    @"
SET NOCOUNT ON;
DECLARE @r int = DATABASE_PRINCIPAL_ID(N'si_engine');
DECLARE @u int = (SELECT TOP (1) principal_id FROM sys.database_principals WHERE sid = $sid);
-- A-M2: what would let the engine LIFT the DENY -- a powerful role, the schema, a right on the database / schema cfg / the role,
-- IMPERSONATE, or a module it may run that writes the table through ownership chaining
DECLARE @lift nvarchar(2000) = (SELECT STRING_AGG(CONVERT(nvarchar(400), l.x) COLLATE DATABASE_DEFAULT, N'; ') FROM (
    SELECT CONVERT(nvarchar(400), N'member of ' + rp.name) COLLATE DATABASE_DEFAULT AS x FROM sys.database_role_members AS m JOIN sys.database_principals AS rp ON rp.principal_id = m.role_principal_id
     WHERE m.member_principal_id IN (@u, @r) AND rp.name IN (N'db_owner', N'db_securityadmin', N'db_ddladmin', N'db_accessadmin')
    UNION ALL SELECT CONVERT(nvarchar(400), N'owns schema cfg') COLLATE DATABASE_DEFAULT FROM sys.schemas AS s WHERE s.name = N'cfg' AND s.principal_id IN (@u, @r)
    UNION ALL SELECT CONVERT(nvarchar(400), N'holds ' + p.permission_name + CASE p.class WHEN 0 THEN N' on the database' WHEN 3 THEN N' on schema cfg' ELSE N' on a database principal' END) COLLATE DATABASE_DEFAULT
      FROM sys.database_permissions AS p
     WHERE p.state IN ('G', 'W') AND p.grantee_principal_id IN (@u, @r)
       AND ((p.class = 0 AND p.permission_name IN (N'CONTROL', N'ALTER', N'ALTER ANY ROLE', N'ALTER ANY USER', N'ALTER ANY SCHEMA', N'IMPERSONATE', N'TAKE OWNERSHIP'))
         OR (p.class = 3 AND p.major_id = SCHEMA_ID(N'cfg') AND p.permission_name IN (N'CONTROL', N'ALTER', N'TAKE OWNERSHIP'))
         OR (p.class = 4 AND p.major_id = @r AND p.permission_name IN (N'CONTROL', N'ALTER', N'TAKE OWNERSHIP'))
         OR (p.class = 4 AND p.permission_name IN (N'IMPERSONATE', N'CONTROL')))
    UNION ALL SELECT CONVERT(nvarchar(400), N'may run ' + OBJECT_SCHEMA_NAME(o.object_id) + N'.' + o.name + N' (it writes cfg.UpdaterWakeState)') COLLATE DATABASE_DEFAULT
      FROM sys.objects AS o JOIN sys.sql_modules AS sm ON sm.object_id = o.object_id
     WHERE o.type IN ('P', 'PC', 'FN', 'TF', 'IF') AND sm.definition LIKE N'%UpdaterWakeState%'
       AND (sm.definition LIKE N'%INSERT%' OR sm.definition LIKE N'%UPDATE%' OR sm.definition LIKE N'%DELETE%' OR sm.definition LIKE N'%MERGE%')
       AND EXISTS (SELECT 1 FROM sys.database_permissions AS pe WHERE pe.state IN ('G', 'W') AND pe.permission_name IN (N'EXECUTE', N'CONTROL')
                     AND pe.grantee_principal_id IN (@u, @r, 0)
                     AND (pe.class = 0 OR (pe.class = 3 AND pe.major_id = o.schema_id) OR (pe.class = 1 AND pe.major_id = o.object_id)))
    -- L-c: the trigger that keeps the engine off the updater's own cfg.InstallState rows must be there and enabled
    UNION ALL SELECT CONVERT(nvarchar(400), N'the trigger cfg.TR_InstallState_UpdaterRows is missing or disabled') COLLATE DATABASE_DEFAULT
     WHERE OBJECT_ID(N'cfg.InstallState') IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM sys.triggers AS tr WHERE tr.name = N'TR_InstallState_UpdaterRows' AND tr.parent_id = OBJECT_ID(N'cfg.InstallState') AND tr.is_disabled = 0)
    -- documented residual: a NESTED database role and an Entra GROUP's database user are not followed here
) AS l);
SELECT CASE WHEN @r IS NULL THEN 0 ELSE 1 END AS Role,
  CONVERT(nvarchar(200), ISNULL((SELECT STRING_AGG(CONVERT(nvarchar(64), p.permission_name), N',') WITHIN GROUP (ORDER BY p.permission_name)
     FROM sys.database_permissions AS p WHERE p.class = 1 AND p.major_id = o.object_id AND p.minor_id = 0 AND p.state = 'D' AND p.grantee_principal_id = @r
       AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE')), N'')) COLLATE DATABASE_DEFAULT AS Denied,
  $member AS Member, ISNULL(@lift, N'') AS Lift
FROM sys.objects AS o
WHERE o.schema_id = SCHEMA_ID(N'cfg') AND o.name = N'UpdaterWakeState' AND o.type = 'U';
"@
}

function Test-SIUpdaterWakeDenies {
    <# PURE. The rows of Get-SIUpdaterWakeDenySql -> the problems (empty = the engine cannot write cfg.UpdaterWakeState). #>
    param([object[]]$Rows = @())
    $rs = @($Rows | Where-Object { $null -ne $_ })
    if (-not $rs.Count) { return @('cfg.UpdaterWakeState is not there') }
    $r = $rs[0]
    $out = New-Object System.Collections.Generic.List[string]
    if ([int](Get-SIUpdaterWakeProp $r @('Role')) -ne 1) { $out.Add('the engine role si_engine is not there') }
    if ([string](Get-SIUpdaterWakeProp $r @('Denied')) -cne 'DELETE,INSERT,UPDATE') { $out.Add(('the engine role is not denied INSERT, UPDATE and DELETE on cfg.UpdaterWakeState ({0})' -f $(if ([string](Get-SIUpdaterWakeProp $r @('Denied'))) { [string](Get-SIUpdaterWakeProp $r @('Denied')) } else { 'none' }))) }
    $lift = [string](Get-SIUpdaterWakeProp $r @('Lift'))
    if ($lift.Trim()) { $out.Add(('the engine could lift the DENY: {0}' -f $lift.Trim())) }
    $m = Get-SIUpdaterWakeProp $r @('Member')
    switch ([int]$(if ($null -eq $m) { -2 } else { $m })) {
        1 { }
        0 { $out.Add('the engine identity''s user is not a member of si_engine') }
        -1 { $out.Add('the engine identity has no database user to check') }
        default { $out.Add('the engine identity''s client id is not known -- its membership of si_engine was not checked') }
    }
    $out.ToArray()
}

function ConvertTo-SIUpdaterWakeUtc {
    <# PURE. A recorded time, clamped (A-L7 / B-L2): unreadable = $null; a time after -NowUtc = -NowUtc (a future value is garbage). #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [Parameter(Mandatory)][datetime]$NowUtc)
    $d = [datetime]::MinValue
    if (-not "$Value".Trim() -or -not [datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $null }
    if ($d -gt $NowUtc) { return $NowUtc }
    $d
}

function Get-SIUpdaterWakeSetupContract { $script:SIUpdaterWakeSetup }

function Get-SIUpdaterWakeProp {
    <# PURE. A nested property (PSCustomObject or dictionary); $null when any step is missing. #>
    param($Object, [string[]]$Path)
    $o = $Object
    foreach ($p in $Path) {
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($p)) { $o = $o[$p] } else { return $null }; continue }
        $pp = $o.PSObject.Properties[$p]; if (-not $pp) { return $null }; $o = $pp.Value
    }
    $o
}

function Get-SIUpdaterWakeAssignmentName {
    <# PURE. The stable role assignment name (a GUID) for (scope, principal, role). #>
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$RoleId)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { $b = $md5.ComputeHash([Text.Encoding]::UTF8.GetBytes(('si-updater-wake|{0}|{1}|{2}' -f $Scope.TrimEnd('/').ToLowerInvariant(), $PrincipalId.Trim().ToLowerInvariant(), $RoleId.ToLowerInvariant()))) } finally { $md5.Dispose() }
    ([guid]::new([byte[]]$b)).ToString()
}

function Get-SIUpdaterWakeQueueScope {
    <# PURE. The scope of one wake queue: the queue itself. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][string]$Queue)
    '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Storage/storageAccounts/{2}/queueServices/default/queues/{3}' -f $SubscriptionId, $ResourceGroup, $StorageAccount.Trim(), $Queue
}

function Get-SIEngineQueueCondition {
    <#
        PURE. THE CONDITION on the engine's account-wide queue roles (Storage Queue Data Contributor / Reader): every queue
        MESSAGE action is allowed only on a queue whose name does NOT start with 'si-wake-' and is NOT 'si-support-query'
        (ABAC version 2.0, the queue name attribute). Any other action of the role is not touched by it.
        -RoleId names the role the condition is for -- it names ONLY that role's queue message data actions (Azure
        refuses a condition naming an action the role does not have: 400 InvalidRoleAssignmentCondition). Storage Queue Data
        Reader (19e7f393): messages/read only; Storage Queue Data Contributor (974c5e8b): read, write, delete, process (its write
        covers putting a message; messages/add is not one of its actions); no / any other role: those and add.
    #>
    param([string]$RoleId = '')
    $c = $script:SIUpdaterWakeSetup
    $rid = "$RoleId".Trim().ToLowerInvariant()
    $verbs = if ($rid -eq $c.Roles.Reader) { @('read') } elseif ($rid -eq $c.Roles.QueueContributor) { @('read', 'write', 'delete', 'process/action') } else { @('read', 'write', 'delete', 'add/action', 'process/action') }
    $acts = $verbs | ForEach-Object { "  !(ActionMatches{'Microsoft.Storage/storageAccounts/queueServices/queues/messages/$_'})" }
    $attr = '@Resource[Microsoft.Storage/storageAccounts/queueServices/queues:name]'
    $not = @(("  {0} StringNotStartsWithIgnoreCase '{1}'" -f $attr, $c.ExcludePrefix)) + @($c.ExcludeNames | ForEach-Object { "  {0} StringNotEqualsIgnoreCase '{1}'" -f $attr, $_ })
    @('(', ' (', ($acts -join "`n  AND`n"), ' )', ' OR', ' (', ($not -join "`n  AND`n"), ' )', ')') -join "`n"
}

function Test-SIEngineQueueConditionExcludes {
    <# PURE. Does the condition keep the engine's account-wide queue roles OFF queue -Queue? (The same rule as the text above.) #>
    param([Parameter(Mandatory)][string]$Queue)
    $c = $script:SIUpdaterWakeSetup
    $q = $Queue.Trim().ToLowerInvariant()
    $q.StartsWith($c.ExcludePrefix) -or (@($c.ExcludeNames) -contains $q)
}

function Test-SIEngineQueueConditionIsOurs {
    <# PURE. Is -Condition (as Azure returns it) exactly Get-SIEngineQueueCondition -RoleId (white space not counted)? Without
       -RoleId (or for a role other than the Reader) the full condition is required -- a Reader's read-only text never passes
       for a role that can also write. The Contributor's may also be the full text: it names one action more, so it holds off no less. #>
    param([AllowNull()][AllowEmptyString()][string]$Condition, [string]$RoleId = '')
    $n = { param($s) ([string]$s -replace '\s+', '') }
    $have = & $n $Condition
    ($have -ceq (& $n (Get-SIEngineQueueCondition -RoleId $RoleId))) -or
    ("$RoleId".Trim() -ieq $script:SIUpdaterWakeSetup.Roles.QueueContributor -and $have -ceq (& $n (Get-SIEngineQueueCondition)))
}

function Invoke-SIEngineQueueConditionStep {
    <#
        (Owner decision d9d532f5, a NARROWING of an existing right -- no new right): the engine's account-wide queue roles
        (Storage Queue Data Contributor / Reader at the install's storage account or its resource group) get the wake condition
        for THEIR role (Get-SIEngineQueueCondition -RoleId), each read back. It trusts nothing in cfg.UpdaterWakeState, so it runs
        on EVERY update -- before the wake setup's trust check and whatever the wake switch is (behind them it never ran where
        they declined or stopped first). FAIL SAFE: only the assignment's condition is written, under its own
        name -- the role stays; a refused write leaves it exactly as it was. The engine keeps every other queue (shard queues,
        si-job-requests, si-ra-detailed-items, si-support-requests). An assignment that carries another condition is left as it
        is and reported. -Engines / -Accounts: the engine principal(s) and storage account(s) (caj-si-flow's and the recorded
        ones -- narrowing only). Returns @{ State (present | set | refused | other | not-checked); Findings; Lines }. Findings: each
        such role that Azure ANSWERED without the wake condition after this step (the write refused, it did not read back, another
        condition, or given above the resource group) -- proven by that answer, whatever else of the wake setup cannot be checked.
        Unchecked: what Azure did NOT answer (the account, the list, an assignment after a write) -- never called refused, never silent.
        An account that is not in -ResourceGroup is looked up by its name in the subscription and read at its own scope.
        A RIGHT IS NEVER CHANGED UNDER A RUNNING RUN: -Enter { } -> @{ Go; Reason } is asked once, right before the first write (the
        updater's run gate: it takes the install's lock, so no pipeline run goes or starts), -Leave { } right after the last read-back.
        No Go = nothing is written: State 'waits', Waiting = each role that waits, one line. Nothing to write = never asked. Without
        -Enter (the installer, at a new install) there is no run to wait for.
        Limited: '<account>|<engine>' = $true for each pair whose roles were all read and carry the condition (no such role = nothing to limit).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [AllowEmptyCollection()][string[]]$Engines = @(), [AllowEmptyCollection()][string[]]$Accounts = @(), [int]$Tries = 12, [int]$WaitSeconds = 10, [scriptblock]$Sleep,
          [scriptblock]$Enter, [scriptblock]$Leave)
    $c = $script:SIUpdaterWakeSetup
    if (-not $Sleep) { $Sleep = { param($s) if ($s -gt 0) { Start-Sleep -Seconds $s } } }
    $lines = New-Object System.Collections.Generic.List[object]
    $say = { param($lv, $t) $lines.Add([pscustomobject]@{ Level = $lv; Text = $t }) }
    $bad = New-Object System.Collections.Generic.List[string]; $open = New-Object System.Collections.Generic.List[string]
    $short = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $notRead = { param($t0) $open.Add($t0); & $say 'warn' ('updater wake: {0}' -f $t0) }
    $proven = { param($r0, $s0, $w0) $bad.Add(('the engine holds role {0} at {1} without the wake condition -- it reaches the wake queues ({2})' -f $r0, $s0, $w0)) }
    $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
    $engs = @($Engines | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $accts = @($Accounts | Where-Object { "$_" -cmatch '^[a-z0-9]{3,24}$' } | Select-Object -Unique)
    if (-not $engs.Count -or -not $accts.Count) { return [pscustomobject]@{ State = 'not-checked'; Findings = @(); Unchecked = @(); Waiting = @(); Limited = @{}; Lines = @([pscustomobject]@{ Level = 'info'; Text = 'updater wake: the engine''s queue roles were not conditioned -- the engine identity or its storage account is not known from caj-si-flow' }) } }
    $state = 'present'
    $seen = @{}; $limited = @{}; $gate = $null; $waits = New-Object System.Collections.Generic.List[string]
    try {
    foreach ($acct in $accts) {
        # the account: in the install's resource group, else where the subscription has it
        $acctScope = ''
        try {
            $own = '{0}/providers/Microsoft.Storage/storageAccounts/{1}' -f $rg, $acct
            if (& $Arm 'GET' ('{0}?api-version=2023-05-01' -f $own) $null) { $acctScope = $own }
            else {
                $next = '/subscriptions/{0}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01' -f $SubscriptionId
                for ($pg = 0; $next -and -not $acctScope -and $pg -lt 50; $pg++) {
                    $page = & $Arm 'GET' $next $null
                    $hit = @(@(Get-SIUpdaterWakeProp $page @('value')) | Where-Object { $_ -and ([string](Get-SIUpdaterWakeProp $_ @('name'))) -ieq $acct })[0]
                    if ($hit) { $acctScope = ([string](Get-SIUpdaterWakeProp $hit @('id'))).TrimEnd('/') }
                    $next = [string](Get-SIUpdaterWakeProp $page @('nextLink')); if ($next -match '^https://management\.azure\.com(/.*)$') { $next = $Matches[1] } elseif ($next -notlike '/*') { $next = '' }
                }
            }
        } catch { $state = 'not-checked'; & $notRead ('the engine''s storage account {0} could not be read ({1}) -- its queue roles were not checked' -f $acct, (& $short $_)); continue }
        if (-not $acctScope) { $state = 'not-checked'; & $notRead ('the engine''s storage account {0} was not found in the subscription -- its queue roles were not checked' -f $acct); continue }
        $acctRg = $acctScope.Substring(0, [Math]::Max(0, $acctScope.IndexOf('/providers/', [StringComparison]::OrdinalIgnoreCase)))
        foreach ($engine in $engs) {
            $list = @()
            try {
                $f = '&$filter=' + [uri]::EscapeDataString("principalId eq '$engine'")
                $ans = & $Arm 'GET' ('{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}{2}' -f $acctScope, $c.AuthApi, $f) $null
                if ($null -eq $ans) { throw 'no answer' }
                $list = @(Get-SIUpdaterWakeProp $ans @('value') | Where-Object { $_ })
            } catch { $state = 'not-checked'; & $notRead ('the engine''s queue roles could not be read ({0})' -f (& $short $_)); continue }
            $mine = New-Object System.Collections.Generic.List[string]   # this engine's queue roles here; each is 'open' until it is known to carry the condition
            foreach ($a in $list) {
                if (([string](Get-SIUpdaterWakeProp $a @('properties', 'principalId'))).ToLowerInvariant() -ne $engine) { continue }
                $role = (([string](Get-SIUpdaterWakeProp $a @('properties', 'roleDefinitionId'))) -split '/')[-1].ToLowerInvariant()
                if (@($c.EngineConditionRoles) -notcontains $role) { continue }
                $sc = ([string](Get-SIUpdaterWakeProp $a @('properties', 'scope'))).TrimEnd('/')
                $name = [string](Get-SIUpdaterWakeProp $a @('name'))
                $sk = "$sc|$name"; $mine.Add($sk)
                if ($seen.ContainsKey($sk)) { continue }; $seen[$sk] = 'open'
                $have = [string](Get-SIUpdaterWakeProp $a @('properties', 'condition'))
                if (Test-SIEngineQueueConditionIsOurs -Condition $have -RoleId $role) { $seen[$sk] = 'limited'; continue }
                # above the resource group: never written from here, reported (below the account -- one queue -- is the read-back's)
                if ($sc -ine $acctScope -and $sc -ine $acctRg) {
                    if ($sc -eq '' -or $sc -like '/providers/Microsoft.Management/managementGroups/*' -or $acctRg.StartsWith($sc + '/', [StringComparison]::OrdinalIgnoreCase)) { & $proven $role $sc 'given above the resource group' } else { $seen[$sk] = 'limited' }
                    continue
                }
                # review 3.1.91 item 3: ONLY an assignment WITHOUT a condition is rewritten; another condition is left and reported
                if ($have.Trim()) { $state = 'other'; & $say 'warn' ('updater wake: the engine''s queue role {0} at {1} carries another condition -- left as it is; the read-back reports it' -f $role, $sc); & $proven $role $sc 'it carries another condition'; continue }
                if ($Enter -and $null -eq $gate) {
                    try { $gate = & $Enter } catch { $gate = [pscustomobject]@{ Go = $false; Reason = ('whether a pipeline run is going could not be read ({0})' -f (& $short $_)) } }
                    if ($null -eq $gate) { $gate = [pscustomobject]@{ Go = $false; Reason = 'whether a pipeline run is going could not be read' } }
                    if (-not $gate.Go) { & $say 'info' ('updater wake: the wake condition is not written to the engine''s queue roles now -- a right is never changed while a pipeline run is going: {0}; the next update does it' -f $gate.Reason) }
                }
                if ($gate -and -not $gate.Go) { $state = 'waits'; $waits.Add(('the engine holds role {0} at {1} without the wake condition -- it waits for an update without a running pipeline run' -f $role, $sc)); continue }
                $aPath = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version={2}' -f $sc, $name, $c.AuthApi
                $body = [ordered]@{ properties = [ordered]@{ roleDefinitionId = [string](Get-SIUpdaterWakeProp $a @('properties', 'roleDefinitionId')); principalId = $engine; principalType = 'ServicePrincipal'; condition = (Get-SIEngineQueueCondition -RoleId $role); conditionVersion = '2.0' } }
                $werr = ''; try { $null = & $Arm 'PUT' $aPath $body } catch { $werr = & $short $_; if (-not $werr.Trim()) { $werr = 'no reason given' } }
                # read back -- also after an error of the write: the answer may have been lost on the way, the condition be there
                $ok = $false; $read = $false; $rerr = 'no answer'; $max = [Math]::Max(1, $(if ($werr) { [Math]::Min(3, $Tries) } else { $Tries }))
                for ($i = 1; $i -le $max; $i++) {
                    $b2 = $null; try { $b2 = & $Arm 'GET' $aPath $null } catch { $b2 = $null; $rerr = & $short $_ }
                    if ($b2) { $read = $true; if (Test-SIEngineQueueConditionIsOurs -Condition ([string](Get-SIUpdaterWakeProp $b2 @('properties', 'condition'))) -RoleId $role) { $ok = $true; break } }
                    if ($i -lt $max) { & $Sleep $WaitSeconds }
                }
                if ($ok) { $seen[$sk] = 'limited'; if ($state -eq 'present') { $state = 'set' }; & $say 'info' ('updater wake: the engine''s queue role {0} at {1} now never applies to si-wake-* or si-support-query (condition read back)' -f $role, $sc) }
                elseif (-not $read) { if ($state -in 'present', 'set') { $state = 'not-checked' }; & $notRead ('whether the engine''s queue role {0} at {1} has the wake condition could not be read back ({2}){3}' -f $role, $sc, $rerr, $(if ($werr) { '; the write answered: {0}' -f $werr } else { '' })) }
                elseif ($werr) { $state = 'refused'; & $say 'warn' ('updater wake: the engine''s queue role {0} at {1} could not get the wake condition ({2}) -- the role is kept as it was; it is reported' -f $role, $sc, $werr); & $proven $role $sc ('Azure answered: {0}' -f $werr) }
                else { $state = 'refused'; & $say 'warn' ('updater wake: the engine''s queue role {0} at {1} was given the wake condition but it does not read back yet' -f $role, $sc); & $proven $role $sc 'the condition was written but does not read back' }
            }
            $limited["$acct|$engine"] = -not @($mine | Where-Object { $seen[$_] -ne 'limited' }).Count
        }
    }
    } finally { if ($gate -and $gate.Go -and $Leave) { try { $null = & $Leave } catch { } } }
    [pscustomobject]@{ State = $state; Findings = $bad.ToArray(); Unchecked = $open.ToArray(); Waiting = $waits.ToArray(); Limited = $limited; Lines = $lines.ToArray() }
}

function Get-SIUpdaterWakeIdentity {
    <#
        PURE. The UPDATER identity on the updater job (-UpdaterJob, ARM shape): the user-assigned identity whose client id is
        the job's SI_UPDATER_CLIENT_ID, else its only one. @{ Id (resource id); PrincipalId; ClientId } or $null.
    #>
    param($UpdaterJob)
    $ua = Get-SIUpdaterWakeProp $UpdaterJob @('identity', 'userAssignedIdentities')
    if ($null -eq $ua) { return $null }
    $ids = @(if ($ua -is [System.Collections.IDictionary]) { foreach ($k in $ua.Keys) { [pscustomobject]@{ Id = [string]$k; PrincipalId = [string](Get-SIUpdaterWakeProp $ua[$k] @('principalId')); ClientId = [string](Get-SIUpdaterWakeProp $ua[$k] @('clientId')) } } }
             else { foreach ($p in $ua.PSObject.Properties) { [pscustomobject]@{ Id = [string]$p.Name; PrincipalId = [string](Get-SIUpdaterWakeProp $p.Value @('principalId')); ClientId = [string](Get-SIUpdaterWakeProp $p.Value @('clientId')) } } })
    $ids = @($ids | Where-Object { $_.Id.Trim() })
    $cid = ''
    foreach ($ct in @(Get-SIUpdaterWakeProp $UpdaterJob @('properties', 'template', 'containers'))) { foreach ($e in @(Get-SIUpdaterWakeProp $ct @('env'))) { if ($e -and [string](Get-SIUpdaterWakeProp $e @('name')) -eq 'SI_UPDATER_CLIENT_ID') { $cid = [string](Get-SIUpdaterWakeProp $e @('value')) } } }
    if ($cid.Trim()) { $m = @($ids | Where-Object { $_.ClientId -and $_.ClientId -ieq $cid.Trim() })[0]; if ($m) { return $m } }
    if ($ids.Count -eq 1) { return $ids[0] }
    $null
}

function Get-SIUpdaterWakeTriggerConfig {
    <# PURE. The receiver's eventTriggerConfig: one execution at a time, an azure-queue rule per wake queue, as the updater identity. #>
    # -Queues: the queues that start it (default all five; the converge leaves out a part-B queue that is not ready yet)
    param([Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][string]$IdentityId, [string[]]$Queues = @($script:SIUpdaterWakeSetup.Queues))
    $c = $script:SIUpdaterWakeSetup
    $rules = @(foreach ($q in $Queues) { [ordered]@{ name = $q; type = 'azure-queue'; metadata = [ordered]@{ queueName = $q; accountName = $StorageAccount.Trim(); queueLength = '1'; queueLengthStrategy = 'visibleonly' }; identity = $IdentityId.Trim() } })
    [ordered]@{ parallelism = 1; replicaCompletionCount = 1; scale = [ordered]@{ minExecutions = 0; maxExecutions = 1; pollingInterval = [int]$c.PollingInterval; rules = $rules } }
}

function Get-SIUpdaterWakeJobBody {
    <#
        PURE. caj-si-updater-wake from the updater job (-UpdaterJob, ARM GET shape): the image-check job's copy of the updater
        (Get-SIImageCheckJobBody: identity, registries, Key Vault references, environment) with the updater's image and its
        command / arguments, the queue trigger, SI_UPDATER_MODE = wake and the account. Returns @{ Ok; Body; Image; Problem }.
    #>
    # -Image (review 3.1.91 item 1): the release's updater image PINNED by digest (Resolve: Get-SIUpdaterWakeRelease) -- the receiver
    # runs that, never whatever caj-si-updater runs now; '' = the updater job's image (tests of the body alone)
    param($UpdaterJob, [string]$UpdaterName = 'caj-si-updater', [Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][string]$IdentityId, $LiveIdentities = $null, [switch]$On, [string]$Image = '', [AllowEmptyString()][string]$CodeVersion = '', [string[]]$Queues = @($script:SIUpdaterWakeSetup.Queues))
    $c = $script:SIUpdaterWakeSetup
    $plan = Get-SIImageCheckJobBody -UpdaterJob $UpdaterJob -UpdaterName $UpdaterName -LiveIdentities $LiveIdentities
    if (-not $plan.Ok) { return [pscustomobject]@{ Ok = $false; Body = $null; Image = ''; Problem = $plan.Problem } }
    $b = $plan.Body
    $u0 = @(Get-SIUpdaterWakeProp $UpdaterJob @('properties', 'template', 'containers'))[0]
    $env = New-Object System.Collections.Generic.List[object]
    foreach ($e in @(Get-SIUpdaterWakeProp @(Get-SIUpdaterWakeProp $b @('properties', 'template', 'containers'))[0] @('env'))) {
        if (-not $e) { continue }
        $n = [string](Get-SIUpdaterWakeProp $e @('name'))
        if ($n -eq 'SI_UPDATER_MODE') { $env.Add([ordered]@{ name = 'SI_UPDATER_MODE'; value = $c.Mode }); continue }
        if ($n -eq $c.AccountEnv -or $n -ceq 'IU_IMAGE_DIGEST') { continue }   # (the digest of ITS image, below)
        $env.Add($e)
    }
    $env.Add([ordered]@{ name = $c.AccountEnv; value = $StorageAccount.Trim().ToLowerInvariant() })
    $img = if ("$Image".Trim()) { "$Image".Trim() } else { $plan.Image }
    if ($img -cmatch '@(sha256:[0-9a-f]{64})$') { $env.Add([ordered]@{ name = 'IU_IMAGE_DIGEST'; value = $Matches[1] }) }
    $ct = [ordered]@{ name = $c.Container; image = $img }
    $cmd = @(Get-SIUpdaterWakeProp $u0 @('command') | Where-Object { $null -ne $_ }); if ($cmd.Count) { $ct.command = @($cmd | ForEach-Object { [string]$_ }) }
    $arg = @(Get-SIUpdaterWakeProp $u0 @('args') | Where-Object { $null -ne $_ }); if ($arg.Count) { $ct.args = @($arg | ForEach-Object { [string]$_ }) }
    $ct.resources = [ordered]@{ cpu = $c.Cpu; memory = $c.Memory }
    $ct.env = $env.ToArray()
    $cfg = [ordered]@{ triggerType = 'Event'; replicaTimeout = [int]$c.RunLimit; replicaRetryLimit = 0; eventTriggerConfig = (Get-SIUpdaterWakeTriggerConfig -StorageAccount $StorageAccount -IdentityId $IdentityId -Queues $Queues) }
    $src = Get-SIUpdaterWakeProp $b @('properties', 'configuration')
    # 3.1.97 (live at internal 2026-12-16 21:33Z / 21:35Z: ARM 400 "could not be converted to ...ContainerAppRegistryCredentialsCollection"):
    # ARM takes registries / secrets ONLY as arrays. A function's answer of ONE item comes back unrolled -- a single object -- so the
    # list is rebuilt as an array here: one registry (or one secret) goes as [ { ... } ], never { ... }
    foreach ($k in 'registries', 'secrets') { $v = [object[]]@(@(Get-SIUpdaterWakeProp $src @($k)) | Where-Object { $null -ne $_ }); if ($v.Count) { $cfg[$k] = $v } }
    $tags = [ordered]@{ product = 'securityinsight' }; $tags[$c.TagName] = $c.TagValue
    if ($On) { $tags[$c.OnTag] = $StorageAccount.Trim().ToLowerInvariant() }
    # which SecurityInsight image it runs and the version that was built from (-CodeVersion): Invardia's shared image update reads them
    if ("$CodeVersion".Trim()) { $tags['invardia-image'] = 'updater'; $tags['invardia-code-version'] = "$CodeVersion".Trim() }
    $body = [ordered]@{ location = [string](Get-SIUpdaterWakeProp $b @('location')); tags = $tags }
    if (Get-SIUpdaterWakeProp $b @('identity')) { $body.identity = Get-SIUpdaterWakeProp $b @('identity') }
    $body.properties = [ordered]@{ environmentId = [string](Get-SIUpdaterWakeProp $b @('properties', 'environmentId')); configuration = $cfg; template = [ordered]@{ containers = @($ct) } }
    [pscustomobject]@{ Ok = $true; Body = $body; Image = $img; Problem = '' }
}

function Compare-SIUpdaterWakeJob {
    <#
        PURE. What differs between the job as ARM returns it (-Job) and the job SI writes (-Body), the image and the command
        compared with the UPDATER's own (-UpdaterJob): @(plain items); empty = the same. Invardia condition 1.
    #>
    # -Image: the image the receiver must run (the release's pinned digest); '' = the updater job's
    param($Job, [Parameter(Mandatory)]$Body, $UpdaterJob, [string]$Image = '')
    $c = $script:SIUpdaterWakeSetup
    if (-not $Job) { return @('the job is not there') }
    $out = New-Object System.Collections.Generic.List[string]
    $ps = [string](Get-SIUpdaterWakeProp $Job @('properties', 'provisioningState')); if ($ps -and $ps -ne 'Succeeded') { $out.Add(('Azure shows {0}' -f $ps)) }
    $j0 = @(Get-SIUpdaterWakeProp $Job @('properties', 'template', 'containers'))[0]
    $u0 = @(Get-SIUpdaterWakeProp $UpdaterJob @('properties', 'template', 'containers'))[0]
    $b0 = @(Get-SIUpdaterWakeProp $Body @('properties', 'template', 'containers'))[0]
    if (@(Get-SIUpdaterWakeProp $Job @('properties', 'template', 'containers')).Count -ne 1) { $out.Add('it does not carry exactly one container') }
    if (@(Get-SIUpdaterWakeProp $Job @('properties', 'template', 'initContainers') | Where-Object { $_ }).Count) { $out.Add('it carries an init container') }
    $img = [string](Get-SIUpdaterWakeProp $j0 @('image')); $uimg = if ("$Image".Trim()) { "$Image".Trim() } else { [string](Get-SIUpdaterWakeProp $u0 @('image')) }
    if (-not $uimg -or $img -cne $uimg) { $out.Add(('its image {0} is not the updater''s {1}' -f $img, $uimg)) }
    $seq = { param($a) (@($a | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) -join [string][char]31) }
    if ((& $seq (Get-SIUpdaterWakeProp $j0 @('command'))) -cne (& $seq (Get-SIUpdaterWakeProp $u0 @('command')))) { $out.Add('its command is not the updater''s') }
    if ((& $seq (Get-SIUpdaterWakeProp $j0 @('args'))) -cne (& $seq (Get-SIUpdaterWakeProp $u0 @('args')))) { $out.Add('its arguments are not the updater''s') }
    $isLayer = { param($kind, $x) (Get-Command -Name ('Test-SICustomerTrustLayer' + $kind) -ErrorAction SilentlyContinue) -and (& ('Test-SICustomerTrustLayer' + $kind) $x) }
    $envOf = { param($ct) $h = [ordered]@{}; foreach ($e in @(Get-SIUpdaterWakeProp $ct @('env'))) { if ($e -and -not (& $isLayer 'Env' $e)) { $sr = [string](Get-SIUpdaterWakeProp $e @('secretRef')); $h[[string](Get-SIUpdaterWakeProp $e @('name'))] = $(if ($sr) { 'secretref:' + $sr } else { [string](Get-SIUpdaterWakeProp $e @('value')) }) } }; $h }
    $je = & $envOf $j0; $be = & $envOf $b0
    # IU_IMAGE_DIGEST: one value, the digest of the image the job runs (judged above) -- or none (a job made before 3.1.96)
    $dgs = @(@(Get-SIUpdaterWakeProp $j0 @('env')) | Where-Object { $_ -and [string](Get-SIUpdaterWakeProp $_ @('name')) -ceq 'IU_IMAGE_DIGEST' })
    if ($dgs.Count -gt 1 -or ($dgs.Count -eq 1 -and -not ([string]$je['IU_IMAGE_DIGEST'] -cmatch '^sha256:[0-9a-f]{64}$' -and $img.EndsWith('@' + [string]$je['IU_IMAGE_DIGEST'], [StringComparison]::Ordinal)))) { $out.Add('its recorded image digest is not the digest it runs') }
    $je.Remove('IU_IMAGE_DIGEST'); $be.Remove('IU_IMAGE_DIGEST')
    $names = @(@($je.Keys) + @($be.Keys) | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    foreach ($n in $names) { if (-not $je.Contains($n) -or -not $be.Contains($n) -or [string]$je[$n] -cne [string]$be[$n]) { $out.Add(('its variable {0} is not what SecurityInsight writes' -f $n)) } }
    # B-H1: the WHOLE template against the body SI writes -- volumes, mounts, probes, resources, the secrets and the registries
    # (only the customer CA layer's exact own entries are not counted: Invardia's layer step keeps those)
    $jt = Get-SIUpdaterWakeProp $Job @('properties', 'template'); $bt = Get-SIUpdaterWakeProp $Body @('properties', 'template')
    $vk = { param($v) '{0}|{1}|{2}' -f [string](Get-SIUpdaterWakeProp $v @('name')), [string](Get-SIUpdaterWakeProp $v @('storageType')), ((@(Get-SIUpdaterWakeProp $v @('secrets')) | Where-Object { $_ } | ForEach-Object { '{0}>{1}' -f [string](Get-SIUpdaterWakeProp $_ @('secretRef')), [string](Get-SIUpdaterWakeProp $_ @('path')) }) -join ',') }
    $jv = @(@(Get-SIUpdaterWakeProp $jt @('volumes')) | Where-Object { $_ -and -not (& $isLayer 'Volume' $_) } | ForEach-Object { & $vk $_ } | Sort-Object)
    $bv = @(@(Get-SIUpdaterWakeProp $bt @('volumes')) | Where-Object { $_ -and -not (& $isLayer 'Volume' $_) } | ForEach-Object { & $vk $_ } | Sort-Object)
    if (($jv -join ';') -cne ($bv -join ';')) { $out.Add('its volumes are not what SecurityInsight writes') }
    $mk = { param($m) '{0}|{1}|{2}' -f [string](Get-SIUpdaterWakeProp $m @('volumeName')), [string](Get-SIUpdaterWakeProp $m @('mountPath')), [string](Get-SIUpdaterWakeProp $m @('subPath')) }
    $jm = @(@(Get-SIUpdaterWakeProp $j0 @('volumeMounts')) | Where-Object { $_ -and -not (& $isLayer 'Mount' $_) } | ForEach-Object { & $mk $_ } | Sort-Object)
    $bm = @(@(Get-SIUpdaterWakeProp $b0 @('volumeMounts')) | Where-Object { $_ -and -not (& $isLayer 'Mount' $_) } | ForEach-Object { & $mk $_ } | Sort-Object)
    if (($jm -join ';') -cne ($bm -join ';')) { $out.Add('its volume mounts are not what SecurityInsight writes') }
    if (@(@(Get-SIUpdaterWakeProp $j0 @('probes')) | Where-Object { $_ }).Count -ne @(@(Get-SIUpdaterWakeProp $b0 @('probes')) | Where-Object { $_ }).Count) { $out.Add('its probes are not what SecurityInsight writes') }
    $rk = { param($x) '{0}|{1}' -f ([double]("0$(Get-SIUpdaterWakeProp $x @('resources', 'cpu'))")), [string](Get-SIUpdaterWakeProp $x @('resources', 'memory')) }
    if ((& $rk $j0) -cne (& $rk $b0)) { $out.Add('its size is not what SecurityInsight writes') }
    $cfg = Get-SIUpdaterWakeProp $Job @('properties', 'configuration'); $bcfg = Get-SIUpdaterWakeProp $Body @('properties', 'configuration')
    $sk = { param($s) '{0}|{1}|{2}|{3}' -f [string](Get-SIUpdaterWakeProp $s @('name')), ([string](Get-SIUpdaterWakeProp $s @('keyVaultUrl'))).ToLowerInvariant(), ([string](Get-SIUpdaterWakeProp $s @('identity'))).ToLowerInvariant(), $(if ($null -ne (Get-SIUpdaterWakeProp $s @('value'))) { 'value' } else { '' }) }
    $js = @(@(Get-SIUpdaterWakeProp $cfg @('secrets')) | Where-Object { $_ -and -not (& $isLayer 'Secret' $_) } | ForEach-Object { & $sk $_ } | Sort-Object)
    $bs = @(@(Get-SIUpdaterWakeProp $bcfg @('secrets')) | Where-Object { $_ -and -not (& $isLayer 'Secret' $_) } | ForEach-Object { & $sk $_ } | Sort-Object)
    if (($js -join ';') -cne ($bs -join ';')) { $out.Add('its secrets are not what SecurityInsight writes') }
    $gk = { param($r) '{0}|{1}|{2}' -f ([string](Get-SIUpdaterWakeProp $r @('server'))).ToLowerInvariant(), ([string](Get-SIUpdaterWakeProp $r @('identity'))).ToLowerInvariant(), [string](Get-SIUpdaterWakeProp $r @('passwordSecretRef')) }
    $jg = @(@(Get-SIUpdaterWakeProp $cfg @('registries')) | Where-Object { $_ } | ForEach-Object { & $gk $_ } | Sort-Object)
    $bg = @(@(Get-SIUpdaterWakeProp $bcfg @('registries')) | Where-Object { $_ } | ForEach-Object { & $gk $_ } | Sort-Object)
    if (($jg -join ';') -cne ($bg -join ';')) { $out.Add('its registries are not what SecurityInsight writes') }
    if ([string](Get-SIUpdaterWakeProp $cfg @('triggerType')) -ne 'Event') { $out.Add('it is not started by its queues') }
    if ([string](Get-SIUpdaterWakeProp $cfg @('replicaTimeout')) -ne [string](Get-SIUpdaterWakeProp $bcfg @('replicaTimeout'))) { $out.Add('its run limit is not what SecurityInsight writes') }
    $ruleKey = { param($r) '{0}|{1}|{2}|{3}|{4}' -f [string](Get-SIUpdaterWakeProp $r @('type')), [string](Get-SIUpdaterWakeProp $r @('metadata', 'queueName')), ([string](Get-SIUpdaterWakeProp $r @('metadata', 'accountName'))).ToLowerInvariant(),
                     ([string](Get-SIUpdaterWakeProp $r @('metadata', 'queueLengthStrategy'))).ToLowerInvariant(), ([string](Get-SIUpdaterWakeProp $r @('identity'))).ToLowerInvariant() }
    $jr = @(@(Get-SIUpdaterWakeProp $cfg @('eventTriggerConfig', 'scale', 'rules')) | Where-Object { $_ } | ForEach-Object { & $ruleKey $_ } | Sort-Object)
    $br = @(@(Get-SIUpdaterWakeProp $bcfg @('eventTriggerConfig', 'scale', 'rules')) | Where-Object { $_ } | ForEach-Object { & $ruleKey $_ } | Sort-Object)
    if (($jr -join ';') -cne ($br -join ';')) { $out.Add('its queue rules are not what SecurityInsight writes') }
    if ([string](Get-SIUpdaterWakeProp $cfg @('eventTriggerConfig', 'scale', 'maxExecutions')) -ne '1') { $out.Add('it may run more than one execution at a time') }
    $ids = { param($o) (@(Get-SIImageCheckKeys (Get-SIUpdaterWakeProp $o @('identity', 'userAssignedIdentities')) | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object) -join ',') }
    if ((& $ids $Job) -cne (& $ids $Body)) { $out.Add('its identities are not the updater''s') }
    # the items one by one (a caller collects them with @(); a returned array would count as ONE item)
    $out.ToArray()
}

function Get-SIUpdaterWakeRelease {
    <#
        PURE. Review 3.1.91 item 1 / N1 / A-H1 / A-L1: the release the install runs and the tag its updater image carries in the
        install's registry -- v<version>-<commit, 12> ('build' without a commit; container\updater\_shared\SI-UpdaterSelf.ps1
        New-SIUpdaterBuildTag). -Version / -Commit: the UPDATER's own record (cfg.UpdaterWakeState 'UpdaterRelease', engine-
        denied) -- a job tag never decides where there is a database (-RequireRecord). -Version '' without -RequireRecord (the
        installer, run as a person) = the job's tags si-installed / si-installed-commit. -LoginServer: the install's registry
        as ARM names it -- never the job's. @{ Ok; Key (version|commit); Tag; LoginServer; Why }.
    #>
    param($UpdaterJob, [AllowEmptyString()][string]$LoginServer = '', [AllowEmptyString()][string]$Version = '', [AllowEmptyString()][string]$Commit = '', [switch]$RequireRecord)
    $no = { param($w) [pscustomobject]@{ Ok = $false; Key = ''; Tag = ''; LoginServer = ''; Why = $w } }
    $rv = "$Version".Trim()
    if ($RequireRecord -and -not $rv) { return (& $no 'the updater has recorded no installed release yet (cfg.UpdaterWakeState UpdaterRelease)') }
    if ($rv) { $ver = $rv; $com = "$Commit".Trim().ToLowerInvariant() }
    else {
        $ver = ([string](Get-SIUpdaterWakeProp $UpdaterJob @('tags', 'si-installed'))).Trim()
        $com = ([string](Get-SIUpdaterWakeProp $UpdaterJob @('tags', 'si-installed-commit'))).Trim().ToLowerInvariant()
    }
    if ($ver -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return (& $no 'no readable installed release (the updater''s record, else the tag si-installed)') }
    if ($com -and $com -notmatch '^[0-9a-f]{7,40}$') { return (& $no 'no readable commit of the installed release') }
    $login = "$LoginServer".Trim().ToLowerInvariant()
    # SI v3 runs in the Azure public cloud only (owner decision, review L-e): the registry is <name>.azurecr.io
    if ($login -cnotmatch '^[a-z0-9]+\.azurecr\.io$') { return (& $no 'the install''s registry is not known') }
    $tag = 'v{0}-{1}' -f $ver, $(if ($com) { $com.Substring(0, [Math]::Min(12, $com.Length)) } else { 'build' })
    [pscustomobject]@{ Ok = $true; Key = ('{0}|{1}' -f $ver, $com); Tag = $tag; LoginServer = $login; Why = '' }
}

function Get-SIUpdaterWakeSpecFingerprint {
    <#
        PURE. #1731: what a job (or an execution of it) runs with -- its first container's command, arguments and variables, not its
        image -- as one hash ('' = no container). -Skip: the variables left out (the ones a legitimate start may set, and the digest
        of the image itself), so an execution and the job it was started from give the same hash.
    #>
    param([AllowNull()]$Resource, [string[]]$Skip = @())
    $c0 = @(Get-SIUpdaterWakeProp $Resource @('properties', 'template', 'containers') | Where-Object { $_ })[0]
    if (-not $c0) { return '' }
    $seq = { param($a) (@($a | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) -join [string][char]31) }
    $vars = @(@(Get-SIUpdaterWakeProp $c0 @('env')) | Where-Object { $_ } | ForEach-Object {
        $n = [string](Get-SIUpdaterWakeProp $_ @('name')); $sr = [string](Get-SIUpdaterWakeProp $_ @('secretRef'))
        if ($n -cne 'IU_IMAGE_DIGEST' -and $Skip -cnotcontains $n) { '{0}={1}' -f $n, $(if ($sr) { 'secretref:' + $sr } else { [string](Get-SIUpdaterWakeProp $_ @('value')) }) } })
    [Array]::Sort($vars, [StringComparer]::Ordinal)
    $text = ((& $seq (Get-SIUpdaterWakeProp $c0 @('command'))), (& $seq (Get-SIUpdaterWakeProp $c0 @('args'))), ($vars -join [string][char]30)) -join [string][char]29
    $h = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))) -replace '-', '').Substring(0, 40).ToLowerInvariant() } finally { $h.Dispose() }
}

function ConvertFrom-SIUpdaterWakeOwnWrites {
    <# PURE. #1731: the recorded own writes of a job, '<hash>@<yyyyMMddHHmmss>,...' -> @{ Hash; AtUtc } -- what the job ran with BEFORE
       SecurityInsight wrote it, and when it wrote. Anything else is left out. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    foreach ($p in "$Value".Split(',')) {
        $d = [datetime]::MinValue
        if ($p -cmatch '^([0-9a-f]{40})@(\d{14})$' -and [datetime]::TryParseExact($Matches[2], 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { [pscustomobject]@{ Hash = $p.Substring(0, 40); AtUtc = $d } }
    }
}

function Add-SIUpdaterWakeOwnWrite {
    <# PURE. #1731: one own write added (the newest 12, none older than 7 days). #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string]$Hash, [Parameter(Mandatory)][datetime]$AtUtc)
    $at = $AtUtc.ToUniversalTime()
    $all = @([pscustomobject]@{ Hash = $Hash; AtUtc = $at }) + @(ConvertFrom-SIUpdaterWakeOwnWrites $Value | Where-Object { $_.AtUtc -gt $at.AddDays(-7) })
    @($all | Sort-Object AtUtc -Descending | Select-Object -First 12 | ForEach-Object { '{0}@{1}' -f $_.Hash, $_.AtUtc.ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture) }) -join ','
}

function Compare-SIUpdaterWakeExecutions {
    <#
        PURE. Review 3.1.91 item 1 (as SI-SupportQuerySetup.ps1 Compare-SISupportQueryExecutions): every execution of -Job started
        after -SinceUtc, against the job itself -- a start OVERRIDE shows as another image repository, a command or arguments the
        job does not have, an extra (init) container, or a variable whose value is not the job's. -Allow: the variables a
        legitimate start may set -- name -> the allowed values (@('*') = any value). Returns @{ Items = @('<execution>: <what>');
        NewestUtc }. An execution's container that omits a field is read as "not overridden" (the reference does not say
        whether ARM copies a field a start did not set; to be confirmed live at ring 0).
        -Images: the FULL images (repository + tag or digest) an execution may run -- the receiver's pinned digest when known,
        the job's image now and at the last check; empty = the job's image. The repository is compared without case, the tag /
        digest exactly: an execution of the same repository with another tag or digest is an override. -RepoOnly: the FIRST
        check of a job (no image recorded at an earlier check) compares the repository only -- executions of an earlier release
        are not an override.
    #>
    param([object[]]$Executions = @(), [Parameter(Mandatory)]$Job, [hashtable]$Allow = @{}, [AllowNull()]$SinceUtc = $null, [string[]]$Images = @(), [switch]$RepoOnly,
          # { param($ExecutionContainerImage) } -> $true: an image the shared image update put on this job meanwhile (asked only for one not in -Images)
          [scriptblock]$ImageOk,
          # #1731: what the job ran with before SecurityInsight itself wrote it (ConvertFrom-SIUpdaterWakeOwnWrites). An execution that
          # STARTED BEFORE such a write is compared with those values too -- exactly, all of them; one that started after it never is
          [AllowNull()][object[]]$OwnWrites = @())
    $out = New-Object System.Collections.Generic.List[string]
    $t = { param($x) $v = [string](Get-SIUpdaterWakeProp $x @('properties', 'startTime')); $d = [datetime]::MinValue
           if ([datetime]::TryParse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { $d } else { $null } }
    $j0 = @(Get-SIUpdaterWakeProp $Job @('properties', 'template', 'containers'))[0]
    $full = { param($img) $s = ([string]$img).Trim(); $at = $s.IndexOf('@'); $sl = $s.LastIndexOf('/'); $co = $s.LastIndexOf(':')
              if ($at -ge 0) { $s.Substring(0, $at).ToLowerInvariant() + $s.Substring($at) } elseif ($co -gt $sl) { $s.Substring(0, $co).ToLowerInvariant() + $s.Substring($co) } else { $s.ToLowerInvariant() } }
    $repo = { param($img) Get-SIImageRepository -Image $img }
    $okImages = @(@($Images) + @(if (-not @($Images | Where-Object { "$_".Trim() }).Count) { [string](Get-SIUpdaterWakeProp $j0 @('image')) }) | Where-Object { "$_".Trim() } | ForEach-Object { & $full $_ })
    $seq = { param($a) (@($a | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) -join [string][char]31) }
    $jenv = @{}; foreach ($e in @(Get-SIUpdaterWakeProp $j0 @('env'))) { if ($e) { $sr = [string](Get-SIUpdaterWakeProp $e @('secretRef')); $jenv[[string](Get-SIUpdaterWakeProp $e @('name'))] = $(if ($sr) { 'secretref:' + $sr } else { [string](Get-SIUpdaterWakeProp $e @('value')) }) } }
    $newest = $SinceUtc
    foreach ($x in @($Executions | Where-Object { $_ })) {
        $xt = & $t $x
        if ($SinceUtc -and $xt -and $xt -le $SinceUtc) { continue }
        if ($xt -and (-not $newest -or $xt -gt $newest)) { $newest = $xt }
        $n = [string](Get-SIUpdaterWakeProp $x @('name'))
        $tpl = Get-SIUpdaterWakeProp $x @('properties', 'template')
        $cs = @(Get-SIUpdaterWakeProp $tpl @('containers') | Where-Object { $_ })
        $why = New-Object System.Collections.Generic.List[string]
        if ($cs.Count -gt 1) { $why.Add('an extra container') }
        if (@(Get-SIUpdaterWakeProp $tpl @('initContainers') | Where-Object { $_ }).Count) { $why.Add('an init container') }
        $asBefore = $false
        if ($xt) { foreach ($ow in @($OwnWrites | Where-Object { $_ -and $xt -le $_.AtUtc })) { if ((Get-SIUpdaterWakeSpecFingerprint -Resource $x) -ceq [string]$ow.Hash) { $asBefore = $true; break } } }
        foreach ($x0 in @($cs | Select-Object -First 1)) {
            $xi = [string](Get-SIUpdaterWakeProp $x0 @('image'))
            $imgOk = if ($RepoOnly) { @($okImages | ForEach-Object { & $repo $_ }) -ccontains (& $repo $xi) } else { @($okImages) -ccontains (& $full $xi) }
            if ($xi -and -not $imgOk -and $ImageOk) { try { $imgOk = [bool](& $ImageOk $xi) } catch { $imgOk = $false } }
            if ($xi -and -not $imgOk) { $why.Add(('the image {0}' -f $xi)) }
            if ($asBefore) { continue }
            $xc = Get-SIUpdaterWakeProp $x0 @('command'); if ($null -ne $xc -and (& $seq $xc) -cne (& $seq (Get-SIUpdaterWakeProp $j0 @('command')))) { $why.Add('another command') }
            $xa = Get-SIUpdaterWakeProp $x0 @('args'); if ($null -ne $xa -and (& $seq $xa) -cne (& $seq (Get-SIUpdaterWakeProp $j0 @('args')))) { $why.Add('other arguments') }
            foreach ($e in @(Get-SIUpdaterWakeProp $x0 @('env'))) {
                if (-not $e) { continue }
                $en = [string](Get-SIUpdaterWakeProp $e @('name')); $sr = [string](Get-SIUpdaterWakeProp $e @('secretRef'))
                $ev = if ($sr) { 'secretref:' + $sr } else { [string](Get-SIUpdaterWakeProp $e @('value')) }
                if ($jenv.ContainsKey($en) -and [string]$jenv[$en] -ceq $ev) { continue }
                # the digest of the image THIS execution runs (its image is judged above)
                if ($en -ceq 'IU_IMAGE_DIGEST' -and -not $sr -and $ev -cmatch '^sha256:[0-9a-f]{64}$' -and $xi.EndsWith('@' + $ev, [StringComparison]::Ordinal)) { continue }
                $ok = @($Allow.Keys | Where-Object { [string]$_ -ceq $en } | ForEach-Object { $Allow[$_] })
                if ($ok.Count -and (@($ok) -ccontains '*' -or @($ok) -ccontains $ev)) { continue }
                $why.Add(('the variable {0}' -f ($en -replace '[^\w.-]', '?')))
            }
        }
        if ($why.Count) { $out.Add(('{0}: {1}' -f $n, ($why -join ', '))) }
    }
    [pscustomobject]@{ Items = $out.ToArray(); NewestUtc = $newest }
}

function Get-SIUpdaterWakeRowSql {
    <#
        PURE. cfg.UpdaterWakeState (review 3.1.91 item 2: written ONLY by the updater, the engine DENIED every write -- the same
        pattern as cfg.SupportQueryInstall). -Read: row -Name's value ('' when none, or when the row was not written by the
        updater); else the ONE write of that row (@Value), marked as the updater's.
    #>
    param([Parameter(Mandatory)][ValidateSet('UpdaterWakeQueue', 'UpdaterWakeRights', 'UpdaterWakeDrift', 'UpdaterWakeImage', 'UpdaterWakeExecutions', 'EngineJobGrants', 'UpdaterRelease', 'UpdaterWakeLimit', 'UpdaterWakeOff')][string]$Name, [switch]$Read)
    if ($Read) { return "SELECT CASE WHEN OBJECT_ID(N'cfg.UpdaterWakeState') IS NULL THEN N'' ELSE ISNULL((SELECT Value FROM cfg.UpdaterWakeState WHERE Name = N'$Name' AND UpdatedBy = N'caj-si-updater'), N'') END AS Value;" }
    @"
IF OBJECT_ID(N'cfg.UpdaterWakeState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.UpdaterWakeState WHERE Name = N'$Name')
        UPDATE cfg.UpdaterWakeState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = N'caj-si-updater' WHERE Name = N'$Name' AND (Value <> @Value OR UpdatedBy <> N'caj-si-updater');
    ELSE INSERT cfg.UpdaterWakeState (Name, Value, UpdatedBy) VALUES (N'$Name', @Value, N'caj-si-updater');
END
"@
}
function Get-SIUpdaterWakeFindings {
    <#
        PURE. Invardia condition 3: the role assignments that reach one wake queue (-Assignments, ARM shape: at the queue and
        above it) -> the SECURITY findings: the ENGINE principal holding a queue data role there other than Sender -- an
        account / resource-group / subscription Contributor or Reader WITHOUT the exact wake condition, a Message Processor
        anywhere, or ANY role other than Sender at the queue itself.
        3.1.107 (owner decisions 3ef43d9b + d9d532f5, framework RIGHTS-1 7b: the scope is PER QUEUE): a BROADER assignment is a
        finding too, never fine -- the engine's Sender anywhere above the queue (the storage account, the resource group, the
        subscription: it would reach every queue, si-support-query included), and the conditioned Contributor / Reader anywhere
        above the install's STORAGE ACCOUNT (the approved scope is that account, with the wake condition). @(plain items).
    #>
    param([AllowEmptyCollection()][object[]]$Assignments = @(), [Parameter(Mandatory)][string]$EnginePrincipalId, [Parameter(Mandatory)][string]$QueueScope)
    $c = $script:SIUpdaterWakeSetup
    $out = New-Object System.Collections.Generic.List[string]
    $q = ($QueueScope.TrimEnd('/') -split '/')[-1]
    # the install's storage account: the queue's scope up to storageAccounts/<name> ('' = not of that shape: nothing is above-account)
    $acctM = [regex]::Match($QueueScope.TrimEnd('/'), '(?i)^(?<a>/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Storage/storageAccounts/[^/]+)(/|$)')
    $acctScope = if ($acctM.Success) { $acctM.Groups['a'].Value } else { '' }
    foreach ($a in @($Assignments)) {
        if (-not $a) { continue }
        if (([string](Get-SIUpdaterWakeProp $a @('properties', 'principalId'))).Trim() -ine $EnginePrincipalId.Trim()) { continue }
        $role = (([string](Get-SIUpdaterWakeProp $a @('properties', 'roleDefinitionId'))) -split '/')[-1].ToLowerInvariant()
        $sc = ([string](Get-SIUpdaterWakeProp $a @('properties', 'scope'))).TrimEnd('/')
        $at = $sc -ieq $QueueScope.TrimEnd('/')
        if ($role -eq $c.Roles.Sender) {
            if (-not $at) { $out.Add(('the engine holds Storage Queue Data Message Sender at {0} -- broader than the queue {1}: it is allowed only on each si-wake-* queue itself' -f $(if ($sc) { $sc } else { '/' }), $q)) }
            continue
        }
        if ($at) { $out.Add(('the engine holds role {0} on the queue {1} itself -- only Storage Queue Data Message Sender is allowed there' -f $role, $q)); continue }
        if (@($c.QueueDataRoles) -notcontains $role) { continue }
        $cond = [string](Get-SIUpdaterWakeProp $a @('properties', 'condition'))
        if ($role -in $c.EngineConditionRoles -and (Test-SIEngineQueueConditionIsOurs -Condition $cond -RoleId $role)) {
            # the conditioned role is approved at the install's storage account ONLY -- above it (the resource group, the
            # subscription) it reaches other accounts' queues: a finding
            if (-not $acctScope -or $sc -ieq $acctScope -or $sc.StartsWith($acctScope + '/', [StringComparison]::OrdinalIgnoreCase)) { continue }
            $out.Add(('the engine holds role {0} with the wake condition at {1} -- broader than the install''s storage account: it is approved on that account only' -f $role, $(if ($sc) { $sc } else { '/' })))
            continue
        }
        $out.Add(('the engine holds role {0} at {1} without the wake condition -- it reaches the queue {2}' -f $role, $sc, $q))
    }
    # the items one by one (a caller collects them with @(); a returned array would count as ONE item)
    $out.ToArray()
}

function Test-SIUpdaterWakeAdminGroup {
    <#
        Owner decision bda69249 (2026-12-14, "B) Give SI the Graph right to read the group"): the SQL server's Entra admin is a
        GROUP -- is the engine in it, or can it put itself in it? Read with the updater's own GroupMember.Read.All (already held,
        updater.graph.GroupMember.Read.All -- no new right), READ ONLY:
          * membership, TRANSITIVE, from each engine principal's side: POST /directoryObjects/{id}/checkMemberGroups (a nested
            group counts; an active PIM-for-Groups member counts);
          * OWNERSHIP: GET /groups/{id}/owners -- an owner could add itself. A group's owners are users or service principals
            only (never a group), so the direct list is the whole list.
        Returns @{ State = clear | member | owner | unread; Detail }. 'unread' (no Graph, a 403 because the right is missing, a
        group id that is not an object id, any error) keeps the safe decline. Never throws. -Graph { param($Method, $Uri, $Body) }.
    #>
    param([scriptblock]$Graph, [string]$GroupId, [string[]]$Principals)
    $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $gid = "$GroupId".Trim().ToLowerInvariant()
    $ps = @($Principals | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ -match $guid } | Select-Object -Unique)
    if (-not $Graph) { return @{ State = 'unread'; Detail = 'the directory was not asked (no Graph sign-in in this run)' } }
    if ($gid -notmatch $guid) { return @{ State = 'unread'; Detail = 'the group''s object id is not known' } }
    if (-not $ps.Count) { return @{ State = 'unread'; Detail = 'the engine identity is not known' } }
    try {
        foreach ($p in $ps) {
            $r = & $Graph 'POST' ('https://graph.microsoft.com/v1.0/directoryObjects/{0}/checkMemberGroups' -f $p) ([ordered]@{ groupIds = @($gid) })
            if ($null -eq $r -or -not $r.PSObject.Properties['value']) { return @{ State = 'unread'; Detail = 'the directory''s answer about the membership holds no list' } }
            $hit = @(Get-SIUpdaterWakeProp $r @('value') | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
            if ($hit -contains $gid) { return @{ State = 'member'; Detail = ('the engine identity {0} is a member of the group (directly or through a nested group)' -f $p) } }
        }
        $next = 'https://graph.microsoft.com/v1.0/groups/{0}/owners?$select=id' -f $gid
        for ($i = 0; $next -and $i -lt 50; $i++) {
            $page = & $Graph 'GET' $next $null
            if ($null -eq $page -or -not $page.PSObject.Properties['value']) { return @{ State = 'unread'; Detail = 'the directory''s answer about the owners holds no list' } }
            foreach ($o in @(Get-SIUpdaterWakeProp $page @('value'))) {
                $oid = ([string](Get-SIUpdaterWakeProp $o @('id'))).ToLowerInvariant()
                if ($oid -and $ps -contains $oid) { return @{ State = 'owner'; Detail = ('the engine identity {0} owns the group -- it could add itself' -f $oid) } }
            }
            $next = [string](Get-SIUpdaterWakeProp $page @('@odata.nextLink'))
        }
        if ($next) { return @{ State = 'unread'; Detail = 'the group''s owners did not end within 50 pages' } }
    } catch {
        return @{ State = 'unread'; Detail = ('the directory could not be read ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0])) }
    }
    @{ State = 'clear'; Detail = 'the engine identity is neither a member (transitive) nor an owner of the group' }
}

function Invoke-SIUpdaterWakeConverge {
    <#
        THE STEP (see the header). Returns @{ State (on | off | no-job); Queues; Sender; Receiver; Condition; Job; Drift
        (@items); Findings (@items); Row; Checked; Declined (the trust check's reason when it declined the queue start,
        else ''); Ready (the queues proven ready; all five only when State is on too); Lines = @(@{ Level (info | warn | note); Text }) }. NEVER throws.
        -UpdaterJob: the updater job's name. -Now: a test seam for the record's time.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Sql, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$UpdaterJob = 'caj-si-updater', [int]$Tries = 12, [int]$WaitSeconds = 10, [scriptblock]$Sleep, [scriptblock]$Now,
          # the INSTALLER only (it runs as the installing person): give the receiver's two roles; the updater never does
          [switch]$GrantReceiver,
          # the registry's digest of <login>/<repo>:<tag> ('sha256:...' or ''): the updater passes Get-SIAcrManifestDigest
          [scriptblock]$ImageDigest,
          # N1 / F4: the updater's OWN release (its image's VERSION) -- writes the release record when there is none yet
          [string]$OwnVersion = '',
          # { param($Resource, $LoginServer, $Repo, $CodeVersion) } -> @{ Ok; Known; Image; Why }: is the image a job runs one the
          # shared image update put there (the registry says so; SI-AcrBuild.ps1 Get-SISharedImageState)? Not given = never
          [scriptblock]$SharedImage,
          # the updater's run gate, asked only right before the engine's queue roles are written (Invoke-SIEngineQueueConditionStep)
          [scriptblock]$Enter, [scriptblock]$Leave,
          # bda69249: the updater's Graph caller { param($Method, $Uri, $Body) } -- reads whether the engine is in (or owns) the
          # SQL admin GROUP (Test-SIUpdaterWakeAdminGroup); without it a group admin stays the safe decline
          [scriptblock]$Graph)
    $c = $script:SIUpdaterWakeSetup
    if (-not $Sleep) { $Sleep = { param($s) if ($s -gt 0) { Start-Sleep -Seconds $s } } }
    if (-not $Now) { $Now = { [datetime]::UtcNow } }
    $lineList = New-Object System.Collections.Generic.List[object]
    $driftList = New-Object System.Collections.Generic.List[string]
    $findList = New-Object System.Collections.Generic.List[string]
    # B-L4: what the read-back could not decide (a role definition or a group that could not be read) -- state not-checked
    $uncheckList = New-Object System.Collections.Generic.List[string]
    # B-L2: other principals (not the engine, not the updater) with a queue data role reaching a wake queue -- reported, kept in the record
    $otherList = New-Object System.Collections.Generic.List[string]
    $roleDefCache = @{}
    $roleDefOf = {
        # a role definition's permissions (actions, notActions, dataActions, notDataActions) by id; $null when it cannot be read
        param([string]$id)
        if ($roleDefCache.ContainsKey($id)) { return $roleDefCache[$id] }
        $d = $null
        try { $d = Get-SIUpdaterWakeProp (& $Arm 'GET' ('/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/{1}?api-version={2}' -f $SubscriptionId, $id, $c.AuthApi) $null) @('properties', 'permissions') } catch { $d = $null }
        $roleDefCache[$id] = $d
        $d
    }
    $queueMsgActions = @('read', 'write', 'delete', 'add/action', 'process/action') | ForEach-Object { "Microsoft.Storage/storageAccounts/queueServices/queues/messages/$_" }
    $hasQueueData = { param($perms) foreach ($p in @($perms)) { foreach ($qa in $queueMsgActions) { if (Test-SIUpdaterWakeActionMatch -Allow @(Get-SIUpdaterWakeProp $p @('dataActions')) -Deny @(Get-SIUpdaterWakeProp $p @('notDataActions')) -Action $qa) { return $true } } }; $false }
    $hasListKeys = { param($perms) foreach ($p in @($perms)) { if (Test-SIUpdaterWakeActionMatch -Allow @(Get-SIUpdaterWakeProp $p @('actions')) -Deny @(Get-SIUpdaterWakeProp $p @('notActions')) -Action $c.KeyReadAction) { return $true } }; $false }
    $res = [ordered]@{ State = 'off'; Queues = 'none'; Sender = 'none'; Receiver = 'none'; Condition = 'none'; Job = 'none'; Row = 'none'; Checked = 'none'; Declined = ''; Ready = @(); Waiting = @() }
    $openList = New-Object System.Collections.Generic.List[string]   # what step 0 could not check (si-upd-0816, never silent)
    $say = { param($lv, $t) $lineList.Add([pscustomobject]@{ Level = $lv; Text = $t }) }
    $done = { [pscustomobject]@{ State = $res.State; Queues = $res.Queues; Sender = $res.Sender; Receiver = $res.Receiver; Condition = $res.Condition; Job = $res.Job; Row = $res.Row; Checked = $res.Checked; Declined = $res.Declined; Ready = @(if ($res.State -eq 'on') { $res.Ready }); Waiting = @($res.Waiting)
                                 Drift = $driftList.ToArray(); Findings = $findList.ToArray(); Unchecked = $openList.ToArray(); Lines = $lineList.ToArray() } }
    $readRow = { param($n) if (-not $Sql) { return '' }; [string](@(& $Sql (Get-SIUpdaterWakeRowSql -Name $n -Read) @{} 'reader' | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_ -and $_.PSObject.Properties['Value']) { $_.Value } })[0]) }
    $writeRow = {
        param($n, [string]$value)
        if (-not $Sql) { return 'not-written' }
        try {
            $cur = & $readRow $n
            if ($cur -ceq $value) { return 'unchanged' }
            $null = & $Sql (Get-SIUpdaterWakeRowSql -Name $n) @{ Value = $value } 'nonquery'
            if ((& $readRow $n) -ceq $value) { 'written' } else { 'failed' }
        } catch { 'failed' }
    }
    $setSwitch = {
        param([string]$value)
        $res.Row = & $writeRow $c.Row $value
        if ($res.Row -eq 'failed') { & $say 'warn' ('updater wake: cfg.UpdaterWakeState ''{0}'' could not be written -- the next update tries again' -f $c.Row) }
    }
    $off = { param($why, $lv = 'warn') & $say $lv ('updater wake: {0} -- the engine starts the jobs of another identity as before; the next update tries again' -f $why); & $setSwitch ''; $res.State = 'off'; & $done }
    $rg = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
    $roleDef = { param($id) '/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f $SubscriptionId, $id }
    $listAt = { param($scope, $principal) $f = if ($principal) { '&$filter=' + [uri]::EscapeDataString("principalId eq '$principal'") } else { '&$filter=' + [uri]::EscapeDataString('atScope()') }
                $la = & $Arm 'GET' ('{0}/providers/Microsoft.Authorization/roleAssignments?api-version={1}{2}' -f $scope, $c.AuthApi, $f) $null; if ($null -eq $la) { throw ('no answer about the role assignments at {0}' -f $scope) }
                @(Get-SIUpdaterWakeProp $la @('value') | Where-Object { $_ }) }
    $grant = {
        # one role at one queue for one principal under its stable name; @{ Ok; State (present | granted | refused | no-read) }
        param($scope, $principal, $role)
        $have = @(& $listAt $scope $principal | Where-Object { ([string](Get-SIUpdaterWakeProp $_ @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $role) -and ([string](Get-SIUpdaterWakeProp $_ @('properties', 'scope'))).TrimEnd('/') -ieq $scope })
        if ($have.Count) { return @{ Ok = $true; State = 'present' } }
        if (-not $limitOk) { return @{ Ok = $false; State = 'not given'; Why = $limitWhy } }
        $aPath = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}?api-version={2}' -f $scope, (Get-SIUpdaterWakeAssignmentName -Scope $scope -PrincipalId $principal -RoleId $role), $c.AuthApi
        try { $null = & $Arm 'PUT' $aPath ([ordered]@{ properties = [ordered]@{ roleDefinitionId = (& $roleDef $role); principalId = $principal; principalType = 'ServicePrincipal' } }) }
        catch { return @{ Ok = $false; State = 'refused'; Why = (("$($_.Exception.Message)") -split "`n")[0] } }
        for ($i = 1; $i -le [Math]::Max(1, $Tries); $i++) { $a = $null; try { $a = & $Arm 'GET' $aPath $null } catch { $a = $null }; if ($a) { return @{ Ok = $true; State = 'granted' } }; if ($i -lt $Tries) { & $Sleep $WaitSeconds } }
        @{ Ok = $false; State = 'no-read'; Why = 'given but does not read back yet' }
    }
    # the read-back's previous record: its state / since, and the PINNED engine identity and storage account (M1)
    # A-L3: a record that cannot be READ (or parsed) is never "no record" -- the step then writes not-checked (below)
    $prevFailed = ''
    $prevF = $null; try { $tP = & $readRow $c.FindingRow; if ($tP) { $prevF = $tP | ConvertFrom-Json -ErrorAction Stop } } catch { $prevF = $null; $prevFailed = (("$($_.Exception.Message)") -split "`n")[0] }
    $pinReg = if ($prevF -and $prevF.PSObject.Properties['registry'] -and "$($prevF.registry)" -cmatch '^[a-z0-9]+\.azurecr\.io$') { [string]$prevF.registry } else { '' }
    $pinEngine = if ($prevF -and $prevF.PSObject.Properties['engine'] -and "$($prevF.engine)" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { "$($prevF.engine)".ToLowerInvariant() } else { '' }
    $pinAcct = if ($prevF -and $prevF.PSObject.Properties['account'] -and "$($prevF.account)" -cmatch '^[a-z0-9]{3,24}$') { [string]$prevF.account } else { '' }
    # WHAT ONLY COULD NOT BE READ KEEPS WHAT WAS PROVEN LAST: once the engine's old right on the resource group is gone it can start the
    # five jobs through their queues only -- a switch or a ready queue taken away because Azure or the database did not answer for a moment
    # would leave it without any way to start them. So the last proven switch, ready list and recorded engine / account / registry stay,
    # nothing new is trusted or recorded in that run, and it is said (Unchecked, si-upd-0816). Only a PROVEN problem clears them
    $pin0 = @{ engine = $pinEngine; account = $pinAcct; registry = $pinReg }
    $ready0 = @(if ($prevF -and $prevF.PSObject.Properties['ready']) { @($prevF.ready) | ForEach-Object { [string]$_ } | Where-Object { @($c.Queues) -ccontains $_ } })
    $switch0 = ''; $switchUnread = $false; try { $switch0 = ([string](& $readRow $c.Row)).Trim() } catch { $switchUnread = $true }
    $keepSwitch = {
        # -> the step's answer with the last proven state kept
        param($why)
        $openList.Add([string]$why)
        & $say 'warn' ('updater wake: {0} -- what was proven last stays: the queue starts of {1}; the next update checks again' -f $why, $(if ($ready0.Count) { $ready0 -join ', ' } else { 'the last check' }))
        $res.State = 'on'; $res.Ready = $ready0; $res.Row = 'kept'
        & $done
    }
    # what step 0 proved (an engine queue role without the wake condition): a finding on EVERY way out, also where the rest of the
    # read-back cannot run -- whether the records can be trusted says nothing about what Azure answered
    $condFind = New-Object System.Collections.Generic.List[string]
    $takeCondFind = { foreach ($cf in $condFind) { if (-not $findList.Contains($cf)) { $findList.Add($cf); & $say 'warn' ('SECURITY {0}: {1}' -f $c.FindingCode, $cf) } } }
    $notChecked = {
        # M1: the read-back could not run -- recorded as 'not-checked', the pins kept. NOT a finding -- si-upd-0811 is raised
        # only for a PROVEN extra right (state 'finding'); this is an info line. -Declined: the trust check declined the queue start
        # (the designed fail-safe: the engine starts the updater directly) -- a warning with its reason, never a failed stage.
        # -Unread: the reason is something that could not be READ -- with a switch that was on, everything proven last is kept
        param($why, [bool]$declined = $false, [bool]$unread = $false)
        & $takeCondFind
        $keep0 = $unread -and ($switch0 -or $switchUnread)
        $nowNc = (& $Now).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $psNc = if ($prevF -and "$($prevF.state)" -in @('finding', 'not-checked') -and $prevF.PSObject.Properties['sinceUtc']) { ConvertTo-SIUpdaterWakeUtc -Value ([string]$prevF.sinceUtc) -NowUtc ((& $Now).ToUniversalTime()) } else { $null }
        $sinceNc = if ($psNc) { $psNc.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $nowNc }
        # (the earlier record itself unreadable: it is not written over)
        if (-not ($keep0 -and $prevFailed)) {
        $kp = if ($unread) { $pin0 } else { @{ engine = $pinEngine; account = $pinAcct; registry = $pinReg } }
        $null = & $writeRow $c.FindingRow (ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ state = $(if ($condFind.Count) { 'finding' } else { 'not-checked' }); code = $(if ($condFind.Count) { $c.FindingCode } else { $c.NotDoneCode }); checkedUtc = $nowNc; sinceUtc = $sinceNc; items = @(@($why) + @($findList.ToArray())); residual = $c.Residual; engine = $kp.engine; account = $kp.account; registry = $kp.registry; ready = @(if ($keep0) { $ready0 }) }))
        }
        $res.Checked = 'not-checked'
        if ($keep0) { if ($declined) { $res.Declined = [string]$why }; return (& $keepSwitch $why) }
        if ($declined) { $res.Declined = [string]$why; & $off ('the queue start is declined: {0}' -f $why) 'warn' }
        else { & $off ('the engine''s rights on the wake queues could not be checked: {0}' -f $why) 'info' }
    }
    $notApplicable = {
        # B-L3: no queue start at this install (certificate mode, no pipeline runner) -- both records say so, fresh, so the
        # heartbeat can tell "not applicable" from a record that is missing or old (that is raised)
        param($why)
        $nowNa = (& $Now).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        & $takeCondFind
        if ($condFind.Count) { $null = & $writeRow $c.FindingRow (ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ state = 'finding'; code = $c.FindingCode; checkedUtc = $nowNa; sinceUtc = $nowNa; items = @($condFind.ToArray()); residual = $c.Residual; engine = $pinEngine; account = $pinAcct; registry = $pinReg })) }
        foreach ($row in @($(if (-not $condFind.Count) { $c.FindingRow }), $c.DriftRow | Where-Object { $_ })) { $null = & $writeRow $row (ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ state = 'not-applicable'; checkedUtc = $nowNa; items = @([string]$why) })) }
        $res.Checked = 'not-applicable'
    }
    try {
        # ---- 0. the engine's account-wide queue roles get the wake condition FIRST, on every update: it trusts nothing
        # recorded (a narrowing only), so it never waits for the trust check, the receiver or the wake switch below ----
        $flow0 = $null; try { $flow0 = & $Arm 'GET' ('{0}/providers/Microsoft.App/jobs/{1}?api-version={2}' -f $rg, $c.FlowJob, $c.JobsApi) $null } catch { $flow0 = $null; $openList.Add(('the engine''s queue roles were not checked: {0} could not be read ({1})' -f $c.FlowJob, (("$($_.Exception.Message)") -split "`n")[0])) }
        $ep0 = @(if ($flow0) { Get-SIJobIdentityPrincipals -Job $flow0 })
        # caj-si-flow's identity counts as the engine only when it is the ONE identity there; with two or more (or none) only
        # the PINNED engine principal gets the condition -- another identity on the job is never narrowed as the engine
        # (no identity on it at all: said below, once the updater is known to run as one -- certificate mode has no queue start)
        if ($ep0.Count -gt 1 -and -not $pinEngine) { $openList.Add(('the engine''s queue roles were not checked: {0} carries {1} identities and none is recorded as the engine''s' -f $c.FlowJob, $ep0.Count)) }
        $engineKnown = $ep0.Count -eq 1 -or $pinEngine
        if ($ep0.Count -ne 1) { $ep0 = @() }
        $acct0 = ''
        foreach ($ct in @(Get-SIUpdaterWakeProp $flow0 @('properties', 'template', 'containers'))) { foreach ($e in @(Get-SIUpdaterWakeProp $ct @('env'))) { if ($e -and [string](Get-SIUpdaterWakeProp $e @('name')) -ieq 'SI_STORAGE_ACCOUNT' -and "$(Get-SIUpdaterWakeProp $e @('value'))".Trim()) { $acct0 = "$(Get-SIUpdaterWakeProp $e @('value'))".Trim().ToLowerInvariant() } } }
        if ($flow0 -and $engineKnown -and $acct0 -cnotmatch '^[a-z0-9]{3,24}$' -and -not $pinAcct) { $openList.Add(('the engine''s queue roles were not checked: {0} names no storage account' -f $c.FlowJob)) }
        $cq = Invoke-SIEngineQueueConditionStep -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Engines @(@($ep0) + @($pinEngine)) -Accounts @($acct0, $pinAcct) -Tries $Tries -WaitSeconds $WaitSeconds -Sleep $Sleep -Enter $Enter -Leave $Leave
        foreach ($l in @($cq.Lines)) { $lineList.Add($l) }
        $res.Condition = [string]$cq.State
        foreach ($cf in @($cq.Findings)) { $condFind.Add([string]$cf) }
        foreach ($co in @($cq.Unchecked)) { $openList.Add([string]$co) }
        # a limit that waits for a running run is no finding -- one that still waits 20 hours after it first did is (every update since then
        # met a run): since when is the updater's own row
        if (@($cq.Waiting).Count) {
            $nowL = (& $Now).ToUniversalTime(); $sinceL = $null
            try { $sinceL = ConvertTo-SIUpdaterWakeUtc -Value ([string](& $readRow $c.LimitRow)) -NowUtc $nowL } catch { $sinceL = $null }
            if (-not $sinceL) { $sinceL = $nowL; if ((& $writeRow $c.LimitRow ($nowL.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture))) -notin 'written', 'unchanged') { $openList.Add('since when the limit of the engine''s queue roles waits could not be recorded') } }
            if (($nowL - $sinceL).TotalHours -ge 20) { foreach ($lw in @($cq.Waiting)) { $condFind.Add(('{0} (since {1:yyyy-MM-dd HH:mm} UTC)' -f $lw, $sinceL)) } }
        } elseif ($cq.State -in 'present', 'set') { $null = & $writeRow $c.LimitRow '' }
        # ---- the updater job, its identity; the engine identity and the install's storage account (caj-si-flow) ----
        $jobs = '{0}/providers/Microsoft.App/jobs' -f $rg
        $upd = $null; try { $upd = & $Arm 'GET' ('{0}/{1}?api-version={2}' -f $jobs, $UpdaterJob, $c.JobsApi) $null } catch { return (& $notChecked ('the updater job {0} could not be read ({1})' -f $UpdaterJob, $_.Exception.Message) $false $true) }
        if (-not $upd) { return (& $notChecked ('the updater job {0} is not there' -f $UpdaterJob) $false $true) }
        $uid = Get-SIUpdaterWakeIdentity -UpdaterJob $upd
        if (-not $uid -or -not $uid.PrincipalId) { & $notApplicable 'the updater job runs as no user-assigned identity (certificate mode)'; return (& $off 'the updater job runs as no user-assigned identity it can be told by (certificate mode keeps the direct starts)') }
        if ($flow0 -and -not $engineKnown -and -not @(Get-SIJobIdentityPrincipals -Job $flow0).Count) { $openList.Add(('the engine''s queue roles were not checked: {0} carries no identity' -f $c.FlowJob)) }
        # B-M1: the updater job's OWN template against what SecurityInsight writes -- a value planted there is drift (si-upd-0812),
        # and the receiver and every compare below use the EXPECTED template, never the live one
        if ($prevFailed) { return (& $notChecked ('the read-back''s own record could not be read ({0}) -- nothing recorded there is used' -f $prevFailed) $false $true) }
        # A-H1: the TRUSTED values the updater job is compared with -- read through ARM in the install's resource group, never
        # from the job: its registry (pinned in the read-back record at the first check), its Key Vaults, its SQL servers
        $listRg = { param($prov, $api) @(Get-SIUpdaterWakeProp (& $Arm 'GET' ('{0}/providers/{1}?api-version={2}' -f $rg, $prov, $api) $null) @('value') | Where-Object { $_ }) }
        $trustErr = ''
        $regsRg = @(); try { $regsRg = @(& $listRg 'Microsoft.ContainerRegistry/registries' '2023-07-01') } catch { $trustErr = ('the registries of the resource group could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]); $driftList.Add($trustErr) }
        $vaultsRg = @(); try { $vaultsRg = @(& $listRg 'Microsoft.KeyVault/vaults' '2023-07-01' | ForEach-Object { [pscustomobject]@{ name = [string]$_.name; uri = [string](Get-SIUpdaterWakeProp $_ @('properties', 'vaultUri')) } }) } catch { $trustErr = ('the Key Vaults of the resource group could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]); $driftList.Add($trustErr) }
        $sqlRg = @(); try { $sqlRg = @(& $listRg 'Microsoft.Sql/servers' '2021-11-01' | ForEach-Object { [pscustomobject]@{ name = [string]$_.name; fqdn = [string](Get-SIUpdaterWakeProp $_ @('properties', 'fullyQualifiedDomainName')); id = [string]$_.id } }) } catch { $trustErr = ('the SQL servers of the resource group could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]); $driftList.Add($trustErr) }
        if ($trustErr -and ($switch0 -or $switchUnread)) { $driftList.Clear(); return (& $notChecked $trustErr $false $true) }
        $regObjs = @($regsRg | ForEach-Object { [pscustomobject]@{ name = [string]$_.name; login = ([string](Get-SIUpdaterWakeProp $_ @('properties', 'loginServer'))).ToLowerInvariant() } } | Where-Object { $_.login -cmatch '^[a-z0-9]+\.azurecr\.io$' })
        $envAcr = ''; foreach ($e0 in @(Get-SIUpdaterWakeProp @(Get-SIUpdaterWakeProp $upd @('properties', 'template', 'containers'))[0] @('env'))) { if ($e0 -and [string](Get-SIUpdaterWakeProp $e0 @('name')) -ceq 'SI_UPDATER_ACR') { $envAcr = [string](Get-SIUpdaterWakeProp $e0 @('value')) } }
        $trustReg = $null
        if ($pinReg) { $trustReg = @($regObjs | Where-Object { $_.login -ceq $pinReg })[0]; if (-not $trustReg) { $driftList.Add(('the registry the updater recorded ({0}) is not in the install''s resource group' -f $pinReg)) } }
        elseif (@($regObjs | Where-Object { $_.name -ieq $envAcr.Trim() }).Count -eq 1) { $trustReg = @($regObjs | Where-Object { $_.name -ieq $envAcr.Trim() })[0] }
        elseif ($regObjs.Count -eq 1) { $trustReg = $regObjs[0] }
        $trusted = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; JobName = $UpdaterJob; IdentityId = [string]$uid.Id; ClientIds = @(([string]$uid.ClientId).ToLowerInvariant() | Where-Object { $_ })
                      LoginServer = $(if ($trustReg) { $trustReg.login } else { '' }); AcrName = $(if ($trustReg) { $trustReg.name } else { '' }); Vaults = $vaultsRg; SqlServers = $sqlRg }
        # B-M1 / A-M1 / B-H1: the updater job's WHOLE template against what SecurityInsight writes -- a difference is drift
        # (si-upd-0812); the receiver is made ONLY from checked values (Get-SIUpdaterExpectedJob), never copied from the live job
        $exp = Get-SIUpdaterExpectedJob -UpdaterJob $upd -Trusted $trusted
        $updX = $exp.Job
        # M1: caj-si-flow is the ENGINE's own job (it may change it) -- the engine identity and the storage account read from it
        # are PINNED in the updater's own record (cfg.UpdaterWakeState 'UpdaterWakeRights': engine, account; written only by the
        # updater) at the first check and compared on every later one. The checks run against the PINNED values; a difference
        # is a finding. A check that cannot run writes state 'not-checked' (its own code, si-upd-0816), never a
        # silent off.
        $flow = $null; try { $flow = & $Arm 'GET' ('{0}/{1}?api-version={2}' -f $jobs, $c.FlowJob, $c.JobsApi) $null } catch { return (& $notChecked ('{0} could not be read ({1})' -f $c.FlowJob, $_.Exception.Message) $false $true) }
        if (-not $flow -and -not $pinEngine -and -not $pinAcct) { $res.State = 'no-job'; & $say 'info' ('updater wake: {0} is not at this install -- nothing to wake' -f $c.FlowJob); & $notApplicable ('{0} is not at this install' -f $c.FlowJob); & $setSwitch ''; return (& $done) }
        $ep = @(if ($flow) { Get-SIJobIdentityPrincipals -Job $flow })
        $curEngine = if ($ep.Count -eq 1 -and "$($ep[0])".Trim()) { "$($ep[0])".Trim().ToLowerInvariant() } else { '' }
        $curAcct = ''
        foreach ($ct in @(Get-SIUpdaterWakeProp $flow @('properties', 'template', 'containers'))) { foreach ($e in @(Get-SIUpdaterWakeProp $ct @('env'))) { if ($e -and [string](Get-SIUpdaterWakeProp $e @('name')) -ieq 'SI_STORAGE_ACCOUNT' -and "$(Get-SIUpdaterWakeProp $e @('value'))".Trim()) { $curAcct = "$(Get-SIUpdaterWakeProp $e @('value'))".Trim().ToLowerInvariant() } } }
        if ($curAcct -notmatch '^[a-z0-9]{3,24}$') { $curAcct = '' }
        # A-L7 / B-L2: the rows are trusted only while the engine is really held off them (the role, its three DENYs, the engine's
        # user in the role -- found by its client id on caj-si-flow); otherwise nothing recorded there is trusted
        if ($Sql) {
            $engCid = ''
            $fua = Get-SIUpdaterWakeProp $flow @('identity', 'userAssignedIdentities')
            if ($fua) {
                foreach ($p in @($fua.PSObject.Properties)) {
                    $pp = ([string](Get-SIUpdaterWakeProp $p.Value @('principalId'))).ToLowerInvariant()
                    if ($pp -and ($pp -eq $pinEngine -or $pp -eq $curEngine)) { $engCid = [string](Get-SIUpdaterWakeProp $p.Value @('clientId')); if ($pp -eq $pinEngine) { break } }
                }
            }
            $denyRows = @(); $denyErr = ''; try { $denyRows = @(& $Sql (Get-SIUpdaterWakeDenySql -EngineClientId $engCid) @{} 'reader') } catch { $denyRows = @(); $denyErr = (("$($_.Exception.Message)") -split "`n")[0] }
            if ($denyErr -and ($switch0 -or $switchUnread)) { return (& $notChecked ('whether the engine is held off cfg.UpdaterWakeState could not be read ({0})' -f $denyErr) $false $true) }
            $denyBad = @(Test-SIUpdaterWakeDenies -Rows $denyRows)
            if ($denyBad.Count) { $pinEngine = ''; $pinAcct = ''; $prevF = $null; return (& $notChecked ('the engine is not held off cfg.UpdaterWakeState ({0}) -- nothing recorded there is trusted' -f ($denyBad -join '; ')) $true) }
            # A-M2: the engine must not be the SQL server's Entra admin (an admin is above every DENY) -- read through ARM
            $sqlName = ''; foreach ($e0 in @(Get-SIUpdaterWakeProp @(Get-SIUpdaterWakeProp $upd @('properties', 'template', 'containers'))[0] @('env'))) { if ($e0 -and [string](Get-SIUpdaterWakeProp $e0 @('name')) -ceq 'SI_UPDATER_PRO_SQL_SERVER') { $sqlName = [string](Get-SIUpdaterWakeProp $e0 @('value')) } }
            $srv = @($sqlRg | Where-Object { $sqlName -and ($_.name -ieq $sqlName.Trim() -or $_.fqdn -ieq $sqlName.Trim()) })
            if ($srv.Count -eq 1) {
                $adm = $null; $admErr = ''
                # the server's own Entra admin (properties.administrators: its principalType and sid); else the administrators list
                $admList = @()
                try {
                    $sv = & $Arm 'GET' ('{0}?api-version=2021-11-01' -f $srv[0].id) $null
                    $sa = Get-SIUpdaterWakeProp $sv @('properties', 'administrators')
                    if ($sa) { $admList = @([pscustomobject]@{ properties = [pscustomobject]@{ sid = [string](Get-SIUpdaterWakeProp $sa @('sid')); principalType = [string](Get-SIUpdaterWakeProp $sa @('principalType')); login = [string](Get-SIUpdaterWakeProp $sa @('login')) } }) }
                    else { $adm = & $Arm 'GET' ('{0}/administrators?api-version=2021-11-01' -f $srv[0].id) $null; $admList = @(Get-SIUpdaterWakeProp $adm @('value') | Where-Object { $_ }) }
                } catch { $admErr = (("$($_.Exception.Message)") -split "`n")[0] }
                if ($admErr) { return (& $notChecked ('the SQL server''s Entra admin could not be read ({0}) -- nothing new is trusted in this run' -f $admErr) $false $true) }
                foreach ($a in $admList) {
                    # L-d / bda69249: a GROUP as admin -- read (GroupMember.Read.All, held) whether the engine is in it (transitive)
                    # or owns it; member / owner / not readable = not-checked, nothing recorded there trusted; clear = go on
                    if ([string](Get-SIUpdaterWakeProp $a @('properties', 'principalType')) -eq 'Group') {
                        $gName = [string](Get-SIUpdaterWakeProp $a @('properties', 'login')) -replace '[^\w .@-]', '?'
                        $gChk = Test-SIUpdaterWakeAdminGroup -Graph $Graph -GroupId ([string](Get-SIUpdaterWakeProp $a @('properties', 'sid'))) -Principals @($pinEngine, $curEngine)
                        if ($gChk.State -eq 'clear') { & $say 'info' ('updater wake: the SQL server''s Entra admin is the group {0} -- {1} (read in this run)' -f $gName, $gChk.Detail); continue }
                        if ($gChk.State -in @('member', 'owner')) { $pinEngine = ''; $pinAcct = ''; $prevF = $null; return (& $notChecked ('the SQL server''s Entra admin is the group {0} and {1} -- it is above every DENY; nothing recorded there is trusted' -f $gName, $gChk.Detail) $true) }
                        return (& $notChecked ('the SQL server''s Entra admin is the group {0} -- whether the engine is a member cannot be proven ({1}); nothing new is trusted in this run' -f $gName, $gChk.Detail) $true $true)
                    }
                    $sid = ([string](Get-SIUpdaterWakeProp $a @('properties', 'sid'))).ToLowerInvariant()
                    if ($sid -and (($engCid -and $sid -eq $engCid.ToLowerInvariant()) -or $sid -eq $pinEngine -or $sid -eq $curEngine)) { $pinEngine = ''; $pinAcct = ''; $prevF = $null; return (& $notChecked 'the engine identity is the SQL server''s Entra admin -- it is above every DENY; nothing recorded there is trusted') }
                }
            } elseif ($sqlName.Trim()) { $driftList.Add('the Pro database''s SQL server is not one of the install''s resource group -- its Entra admin was not checked') }
        }
        if ($pinEngine -and $curEngine -ne $pinEngine) { $findList.Add(('{0} {1} -- not the engine identity the updater recorded ({2}); checked against the recorded one' -f $c.FlowJob, $(if (-not $flow) { 'is not there' } elseif ($curEngine) { 'runs as ' + $curEngine } else { ('carries {0} identities' -f $ep.Count) }), $pinEngine)) }
        if ($pinAcct -and $curAcct -ne $pinAcct) { $findList.Add(('{0} {1} -- not the storage account the updater recorded ({2}); checked against the recorded one' -f $c.FlowJob, $(if (-not $flow) { 'is not there' } elseif ($curAcct) { 'names the storage account ' + $curAcct } else { 'names no valid storage account (SI_STORAGE_ACCOUNT)' }), $pinAcct)) }
        $engine = if ($pinEngine) { $pinEngine } else { $curEngine }
        $acct = if ($pinAcct) { $pinAcct } else { $curAcct }
        if (-not $engine) { return (& $notChecked ('{0} carries {1} identities, not one -- the engine identity is not known' -f $c.FlowJob, $ep.Count)) }
        if (-not $acct) { return (& $notChecked ('{0} names no storage account (SI_STORAGE_ACCOUNT)' -f $c.FlowJob)) }
        # the principals the read-back (5) looks at: the recorded engine and, when caj-si-flow now runs as another one, that one too
        $engines = @(@($engine, $curEngine) | Where-Object { $_ } | Select-Object -Unique)
        $acctScope = '{0}/providers/Microsoft.Storage/storageAccounts/{1}' -f $rg, $acct

        # NO LIMIT, NO QUEUE: until every queue role of the engine (the recorded one, and the one caj-si-flow runs as) at the install's
        # storage account reads back with the condition, no wake queue, no right on one and no receiver is MADE. What another account or
        # identity named on caj-si-flow says does not decide it. Queues that are there already are read back all the same
        $limitOk = -not @($engines | Where-Object { -not ($cq.Limited.ContainsKey("$acct|$_") -and $cq.Limited["$acct|$_"]) }).Count
        $limitWhy = 'the engine''s queue roles do not all read back with the wake condition -- no wake queue, no right on one and no receiver is made before they do'
        # ---- 1. the queues ----
        # a part-B queue that cannot be read, made or proven is NOT READY (said; the engine starts that job as before) -- it never
        # takes the other queues down; a part-A queue that cannot = the whole queue start is not checked, as before
        $made = 0; $notReady = [ordered]@{}
        $keptB = New-Object System.Collections.Generic.List[string]   # part-B queues only not read in this run, proven before: they stay ready
        $unreadB = { param($q0, $why0) if (($switch0 -or $switchUnread) -and $ready0 -ccontains $q0) { if (-not $keptB.Contains($q0)) { $keptB.Add($q0); $openList.Add(('the queue {0}: {1}' -f $q0, $why0)); & $say 'warn' ('updater wake: the queue {0}: {1} -- it was proven ready and stays so; the next update checks again' -f $q0, $why0) }; $true } else { $false } }
        $partB = { param($q0, $why0) if (@($c.QueuesPartB) -cnotcontains $q0) { return $false }; if (-not $notReady.Contains($q0)) { $notReady[$q0] = [string]$why0 }; $true }
        foreach ($q in $c.Queues) {
            $qPath = '{0}/queueServices/default/queues/{1}?api-version={2}' -f $acctScope, $q, $c.StorageApi
            $have = $null; try { $have = & $Arm 'GET' $qPath $null } catch { $qe = ('the queue could not be read ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0])); if (& $unreadB $q $qe) { continue }; if (& $partB $q ('the queue could not be read ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0]))) { continue }; return (& $notChecked ('the queue {0} could not be read ({1})' -f $q, $_.Exception.Message) $false $true) }
            if ($have) { continue }
            if (-not $limitOk) { if (& $partB $q $limitWhy) { continue }; return (& $notChecked $limitWhy) }
            try { $null = & $Arm 'PUT' $qPath ([ordered]@{ properties = [ordered]@{} }) } catch { if (& $partB $q ('the queue was not made ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0]))) { continue }; return (& $notChecked ('the queue {0} was not made in {1} ({2})' -f $q, $acct, $_.Exception.Message)) }
            $back = $null; for ($i = 1; $i -le [Math]::Max(1, $Tries) -and -not $back; $i++) { try { $back = & $Arm 'GET' $qPath $null } catch { $back = $null }; if (-not $back -and $i -lt $Tries) { & $Sleep $WaitSeconds } }
            if (-not $back) { if (& $partB $q 'the queue was made but does not read back yet') { continue }; return (& $notChecked ('the queue {0} was made but does not read back yet' -f $q)) }
            $made++
        }
        $res.Queues = if ($made) { 'created' } else { 'present' }
        if ($made) { & $say 'info' ('updater wake: {0} queue(s) made in {1} and read back ({2})' -f $made, $acct, ($c.Queues -join ', ')) }

        # ---- 4. the engine's account-wide queue roles got the wake condition at the top (Invoke-SIEngineQueueConditionStep): it
        # trusts nothing recorded, so it runs on every update, before the trust check and whatever the wake switch is ----

        # ---- 2. the engine's Sender, 3. the receiver's Processor + Reader, on each queue ----
        # the receiver's two roles: Invardia's Support app grants them once per install (task 3d3bea20) and the installer at a new
        # install (-GrantReceiver: it runs as the installing person). The UPDATER NEVER GRANTS ITSELF a data role (Invardia
        # 2026-12-11): here they are only READ BACK; missing = a neutral note and the switch stays off.
        $senderOk = $true; $recvOk = $true; $recvRefused = $false
        $waitList = New-Object System.Collections.Generic.List[string]   # the queues READ without the updater identity's roles (Waiting); a failed read is never one
        # the queues that are there (a part-B queue that is not has no role to read)
        $queuesHere = @($c.Queues | Where-Object { -not $notReady.Contains($_) })
        # PART B, each queue on its own: the same roles, the same names; what does not read back leaves only THAT queue not ready
        foreach ($q in @($c.QueuesPartB | Where-Object { $queuesHere -ccontains $_ -and -not $keptB.Contains($_) })) {
            try {
                $qs = Get-SIUpdaterWakeQueueScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -StorageAccount $acct -Queue $q
                $g = & $grant $qs $engine $c.Roles.Sender
                if (-not $g.Ok) { $null = & $partB $q ('the engine''s "Storage Queue Data Message Sender": {0} ({1})' -f $g.State, $g.Why) }
                foreach ($r in @($c.Roles.Processor, $c.Roles.Reader)) {
                    if ($GrantReceiver) { $g2 = & $grant $qs $uid.PrincipalId $r; if (-not $g2.Ok) { $null = & $partB $q ('the updater identity''s role {0}: {1}' -f $r, $g2.State) } }
                    elseif (-not @(& $listAt $qs $uid.PrincipalId | Where-Object { ([string](Get-SIUpdaterWakeProp $_ @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $r) -and ([string](Get-SIUpdaterWakeProp $_ @('properties', 'scope'))).TrimEnd('/') -ieq $qs }).Count) { if (-not $waitList.Contains($q)) { $waitList.Add($q) }; $null = & $partB $q 'waiting for Invardia''s grant of "Storage Queue Data Message Processor" and "Storage Queue Data Reader" to the updater identity' }
                }
            } catch { $re = ('its roles could not be read ({0})' -f ((("$($_.Exception.Message)") -split "`n")[0])); if (-not (& $unreadB $q $re)) { $null = & $partB $q $re } }
        }
        foreach ($q in $notReady.Keys) { & $say 'note' ('updater wake: the queue {0} is not ready: {1} -- the engine starts that job as before; the next update checks again' -f $q, $notReady[$q]) }
        foreach ($q in @($c.Queues | Where-Object { @($c.QueuesPartB) -cnotcontains $_ })) {
            $qs = Get-SIUpdaterWakeQueueScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -StorageAccount $acct -Queue $q
            $g = & $grant $qs $engine $c.Roles.Sender
            if (-not $g.Ok) { $senderOk = $false; & $say 'warn' ('updater wake: the engine''s "Storage Queue Data Message Sender" on {0}: {1} ({2})' -f $q, $g.State, $g.Why) }
            foreach ($r in @($c.Roles.Processor, $c.Roles.Reader)) {
                if ($GrantReceiver) {
                    $g2 = & $grant $qs $uid.PrincipalId $r
                    if (-not $g2.Ok) { $recvOk = $false; if ($g2.State -eq 'refused') { $recvRefused = $true } else { & $say 'warn' ('updater wake: the updater identity''s role {0} on {1}: {2}' -f $r, $q, $g2.State) } }
                } else {
                    $there = @(& $listAt $qs $uid.PrincipalId | Where-Object { ([string](Get-SIUpdaterWakeProp $_ @('properties', 'roleDefinitionId'))).ToLowerInvariant().EndsWith('/' + $r) -and ([string](Get-SIUpdaterWakeProp $_ @('properties', 'scope'))).TrimEnd('/') -ieq $qs })
                    if (-not $there.Count) { $recvOk = $false; if (-not $waitList.Contains($q)) { $waitList.Add($q) } }
                }
            }
        }
        $res.Waiting = @($waitList.ToArray())
        $res.Sender = if ($senderOk) { 'present' } else { 'missing' }
        $res.Receiver = if ($recvOk) { 'present' } elseif ($GrantReceiver -and $recvRefused) { 'refused' } elseif ($GrantReceiver) { 'missing' } else { 'waiting' }
        if (-not $recvOk -and -not $GrantReceiver) { & $say 'note' 'updater wake: waiting for Invardia''s grant of "Storage Queue Data Message Processor" and "Storage Queue Data Reader" on the wake queues to the updater identity (task 3d3bea20) -- until they read back, the engine starts the updater, the image check and dbinit as before' }
        if ($GrantReceiver -and $recvRefused) { & $say 'warn' 'updater wake: the receiver''s queue roles could not be given by this sign-in -- Invardia''s Support app gives them (task 3d3bea20); until then the engine starts as before' }
        # ---- 5. THE READ-BACK of every assignment that reaches each wake queue (Invardia condition 3) ----
        $readyB = @($c.QueuesPartB | Where-Object { -not $notReady.Contains($_) })
        $res.Ready = @(@(if ($senderOk -and $recvOk) { $c.Queues | Where-Object { @($c.QueuesPartB) -cnotcontains $_ } }) + $readyB)
        foreach ($q in $queuesHere) {
            $qs = Get-SIUpdaterWakeQueueScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -StorageAccount $acct -Queue $q
            foreach ($en in $engines) {
                $all = @(); try { $all = @(& $listAt $qs $en) } catch { $findList.Add(('the engine''s rights on {0} could not be read ({1})' -f $q, (("$($_.Exception.Message)") -split "`n")[0])); continue }
                foreach ($f in @(Get-SIUpdaterWakeFindings -Assignments $all -EnginePrincipalId $en -QueueScope $qs)) { $findList.Add($f) }
                # B-L4: any OTHER role of the engine that reaches the queue (a custom role, a built-in outside the queue roles): its
                # definition is read -- queue message dataActions there are a finding (unless the wake condition holds it off)
                foreach ($a in $all) {
                    $role = (([string](Get-SIUpdaterWakeProp $a @('properties', 'roleDefinitionId'))) -split '/')[-1].ToLowerInvariant()
                    if ($role -eq $c.Roles.Sender -or @($c.QueueDataRoles) -contains $role -or @($c.SafeRoles) -contains $role -or @($c.KeyRoles) -contains $role) { continue }
                    if (([string](Get-SIUpdaterWakeProp $a @('properties', 'scope'))).TrimEnd('/') -ieq $qs) { continue }   # at the queue itself: Get-SIUpdaterWakeFindings reports it
                    if (Test-SIEngineQueueConditionIsOurs -Condition ([string](Get-SIUpdaterWakeProp $a @('properties', 'condition')))) { continue }
                    $def = & $roleDefOf $role
                    if (-not $def) { $uncheckList.Add(('the role {0} of the engine that reaches {1} could not be read -- its queue rights were not checked' -f $role, $q)); continue }
                    if (& $hasQueueData $def) { $findList.Add(('the engine holds role {0} at {1} with queue message data actions -- it reaches the queue {2}' -f $role, ([string](Get-SIUpdaterWakeProp $a @('properties', 'scope'))).TrimEnd('/'), $q)) }
                }
            }
            # B-L4: a GROUP that holds a queue data role (or a custom role with queue message actions) reaching the queue -- whether
            # the engine is a member is not read here (no directory read in this step): not-checked, said so
            $atQ = @(); try { $atQ = @(& $listAt $qs '') } catch { $uncheckList.Add(('the role assignments reaching {0} could not be read ({1}) -- group rights were not checked' -f $q, (("$($_.Exception.Message)") -split "`n")[0])); $atQ = @() }
            foreach ($a in $atQ) {
                $pid0 = ([string](Get-SIUpdaterWakeProp $a @('properties', 'principalId'))).ToLowerInvariant()
                if ($engines -contains $pid0 -or $pid0 -eq ([string]$uid.PrincipalId).ToLowerInvariant()) { continue }
                $role = (([string](Get-SIUpdaterWakeProp $a @('properties', 'roleDefinitionId'))) -split '/')[-1].ToLowerInvariant()
                if (@($c.SafeRoles) -contains $role -or @($c.KeyRoles) -contains $role) { continue }
                $isGroup = [string](Get-SIUpdaterWakeProp $a @('properties', 'principalType')) -eq 'Group'
                $qd = $role -eq $c.Roles.Sender -or @($c.QueueDataRoles) -contains $role
                if (-not $qd) { if (Test-SIEngineQueueConditionIsOurs -Condition ([string](Get-SIUpdaterWakeProp $a @('properties', 'condition')))) { continue }; $def = & $roleDefOf $role; $qd = (-not $def) -or (& $hasQueueData $def) }
                if (-not $qd) { continue }
                if ($isGroup -and $role -ne $c.Roles.Sender) { $uncheckList.Add(('the group {0} holds role {1} reaching {2} -- whether the engine is a member was not checked' -f $pid0, $role, $q)) }
                # B-L2: any OTHER principal with a queue data role on a wake queue is reported (it could send or read wake requests)
                $otherList.Add(('{0} {1} holds role {2} at {3}, reaching {4}' -f $(if ($isGroup) { 'the group' } else { 'the principal' }), $pid0, $role, ([string](Get-SIUpdaterWakeProp $a @('properties', 'scope'))).TrimEnd('/'), $q))
            }
        }
        # B-L4: the engine with a role that reads the account's KEYS (Owner, Contributor, Storage Account Contributor, or any role with
        # listKeys) at the account or above -- a key reaches every queue, past any condition
        foreach ($en in $engines) {
            $acctAs = @(); try { $acctAs = @(& $listAt $acctScope $en) } catch { $uncheckList.Add(('the engine''s rights on the storage account could not be read ({0})' -f (("$($_.Exception.Message)") -split "`n")[0])); $acctAs = @() }
            foreach ($a in $acctAs) {
                $sc = ([string](Get-SIUpdaterWakeProp $a @('properties', 'scope'))).TrimEnd('/')
                if (-not ($acctScope -ieq $sc -or $acctScope.StartsWith($sc + '/', [StringComparison]::OrdinalIgnoreCase))) { continue }
                if ([string](Get-SIUpdaterWakeProp $a @('properties', 'principalId')) -ine $en) { continue }
                $role = (([string](Get-SIUpdaterWakeProp $a @('properties', 'roleDefinitionId'))) -split '/')[-1].ToLowerInvariant()
                if ($role -eq $c.Roles.Sender -or @($c.QueueDataRoles) -contains $role -or @($c.SafeRoles) -contains $role) { continue }
                $keys = @($c.KeyRoles) -contains $role
                if (-not $keys) { $def = & $roleDefOf $role; if (-not $def) { $uncheckList.Add(('the role {0} of the engine at {1} could not be read -- whether it reads the account keys was not checked' -f $role, $sc)); continue }; $keys = & $hasListKeys $def }
                if ($keys) { $findList.Add(('the engine holds role {0} at {1} -- it can read the storage account''s keys, which reach every wake queue' -f $role, $sc)) }
            }
        }
        $nowD = (& $Now).ToUniversalTime()
        $nowUtc = $nowD.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $fState = if ($findList.Count) { 'finding' } elseif ($uncheckList.Count) { 'not-checked' } else { 'ok' }
        # the recorded 'since' is clamped (a future value is garbage -- A-L7 / B-L2)
        $prevSince = if ($prevF -and $prevF.PSObject.Properties['sinceUtc']) { ConvertTo-SIUpdaterWakeUtc -Value ([string]$prevF.sinceUtc) -NowUtc $nowD } else { $null }
        $since = if ($fState -ne 'ok' -and $prevF -and "$($prevF.state)" -in @('finding', 'not-checked') -and $prevSince) { $prevSince.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } elseif ($fState -ne 'ok') { $nowUtc } else { '' }
        # the record carries the PINNED engine identity and storage account (the first check pins them; never replaced here)
        $null = & $writeRow $c.FindingRow (ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ state = $fState; code = $(if ($fState -eq 'not-checked') { $c.NotDoneCode } else { $c.FindingCode }); checkedUtc = $nowUtc; sinceUtc = $since; items = @(@($findList.ToArray()) + @($uncheckList.ToArray())); residual = $c.Residual; engine = $engine; account = $acct; registry = $(if ($pinReg) { $pinReg } else { [string]$trusted.LoginServer }); others = @($otherList.ToArray()); ready = @($res.Ready) }))
        $res.Checked = if ($fState -eq 'not-checked') { 'not-checked' } else { 'checked' }
        foreach ($f in $findList) { & $say 'warn' ('SECURITY {0}: {1}' -f $c.FindingCode, $f) }
        foreach ($f in $uncheckList) { & $say 'info' ('updater wake: not checked: {0}' -f $f) }
        foreach ($f in $otherList) { & $say 'warn' ('updater wake: {0} -- another identity than the engine and the updater with a queue data right on a wake queue' -f $f) }

        # ---- 6a. the receiver's image (review 3.1.91 item 1): the release's own updater image PINNED by digest -- resolved
        # ONCE per release (the updater's record of what it installed) and recorded where the engine may not write
        # (cfg.UpdaterWakeState 'UpdaterWakeImage'); never whatever caj-si-updater runs now
        $pin = ''
        # F1 (live 3.1.98.1): the image the receiver was pinned to BEFORE this run's record (the previous release's updater image)
        $prevWakeImage = ''
        # N1 / A-H1 / A-L1: the release from the UPDATER's own record cfg.UpdaterWakeState 'UpdaterRelease' ({version, commit},
        # written by the updater when it records what it installed -- SI-UpdaterChannel.ps1 Save-SIUpdaterReleaseRow; the engine
        # is denied every write there). F4: no record yet (the first run of this code after the update that brought it, which
        # ran in the OLDER updater code) = written here first, from the updater's OWN release (-OwnVersion: the image's VERSION)
        # and the job tag's commit ONLY when the tag names that same version. No database (the installer) = the job's tags.
        $recVer = ''; $recCom = ''
        # 3.1.107 (fix request 5ee2ed0c): the images SecurityInsight ITSELF ran here before this run -- the receiver's previous pin, the
        # pin it moved from at the last release (the record's 'previous'), and from the last check that found nothing (the drift record
        # 'same'): the image the receiver ran then and the image the updater ran then, when the updater has moved since. Only these,
        # all from the updater's own rows (the engine is denied every write there), make a receiver that lags one roll behind SI's own step
        $recI = $null; $ownImages = New-Object System.Collections.Generic.List[string]
        if ($Sql) {
            $relRow = ''; try { $relRow = & $readRow 'UpdaterRelease' } catch { $relRow = '' }
            # A-L1: a manual / fast deploy changes only the job tags -- when this updater's OWN release names the tag's version and
            # it is NEWER than the record's, the record is written again (never moved back)
            $rowVer = ''; if ($relRow) { try { $rowVer = ([string](Get-SIUpdaterWakeProp ($relRow | ConvertFrom-Json -ErrorAction Stop) @('version'))).Trim() } catch { $rowVer = '' } }
            $ownNewer = $false
            if ($relRow -and "$OwnVersion".Trim() -match '^\d+\.\d+\.\d+(\.\d+)?$' -and $rowVer -match '^\d+\.\d+\.\d+(\.\d+)?$') { try { $ownNewer = [version]"$OwnVersion".Trim() -gt [version]$rowVer } catch { $ownNewer = $false } }
            if ((-not $relRow -or $ownNewer) -and "$OwnVersion".Trim() -and ([string](Get-SIUpdaterWakeProp $upd @('tags', 'si-installed'))).Trim() -ceq "$OwnVersion".Trim()) {
                $bootCommit = ([string](Get-SIUpdaterWakeProp $upd @('tags', 'si-installed-commit'))).Trim()
                $bootJson = ConvertTo-Json -Compress -InputObject ([ordered]@{ version = "$OwnVersion".Trim(); commit = $(if ($bootCommit -match '^[0-9a-fA-F]{7,40}$') { $bootCommit.ToLowerInvariant() } else { '' }); utc = (& $Now).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) })
                if ((& $writeRow 'UpdaterRelease' $bootJson) -in 'written', 'unchanged') { $relRow = $bootJson; & $say 'info' ('updater wake: the release record is written from this updater''s own release {0}' -f "$OwnVersion".Trim()) }
            }
            if ($relRow) { try { $ro = $relRow | ConvertFrom-Json -ErrorAction Stop; $recVer = ([string](Get-SIUpdaterWakeProp $ro @('version'))).Trim(); $recCom = ([string](Get-SIUpdaterWakeProp $ro @('commit'))).Trim() } catch { $recVer = '' } }
        }
        $rel = Get-SIUpdaterWakeRelease -UpdaterJob $updX -LoginServer ([string]$trusted.LoginServer) -Version $recVer -Commit $recCom -RequireRecord:([bool]$Sql)
        if ($rel.Ok) {
            $recI = $null; try { $tI = & $readRow 'UpdaterWakeImage'; if ($tI) { $recI = $tI | ConvertFrom-Json -ErrorAction Stop } } catch { $recI = $null }
            # (only a record of the receiver's own shape: <the install's registry>/si-updater@sha256:<64> -- anything else is no own roll)
            $ownShape = '^' + [regex]::Escape([string]$rel.LoginServer) + '/si-updater@sha256:[0-9a-f]{64}$'
            if ($recI -and $recI.PSObject.Properties['image'] -and "$($recI.image)" -cmatch $ownShape) { $prevWakeImage = [string]$recI.image }
            # the pin the receiver moved FROM at this release ('previous', kept with the record until the next release)
            $prevPrev = if ($recI -and $recI.PSObject.Properties['previous'] -and "$($recI.previous)" -cmatch $ownShape) { [string]$recI.previous } else { '' }
            foreach ($oi in @($prevWakeImage, $prevPrev)) { if ($oi) { $ownImages.Add($oi) } }
            # the last check's own record: only when it found nothing (a receiver or an updater that differed then is no own image)
            try {
                $dS = & $readRow $c.DriftRow; $xS = & $readRow 'UpdaterWakeExecutions'
                if ($dS -and $xS -and "$(($dS | ConvertFrom-Json -ErrorAction Stop).state)" -ceq 'same') {
                    $xO = $xS | ConvertFrom-Json -ErrorAction Stop
                    $updNow = [string](Get-SIUpdaterWakeProp @(Get-SIUpdaterWakeProp $upd @('properties', 'template', 'containers'))[0] @('image'))
                    if ($xO.PSObject.Properties['wake@image'] -and "$($xO.'wake@image')" -cmatch $ownShape) { $ownImages.Add([string]$xO.'wake@image') }
                    if ($xO.PSObject.Properties['updater@image'] -and "$($xO.'updater@image')" -cmatch $ownShape -and "$($xO.'updater@image')" -cne $updNow) { $ownImages.Add([string]$xO.'updater@image') }
                }
            } catch { }
            $recPin = if ($recI -and "$($recI.release)" -ceq $rel.Key -and "$($recI.image)" -cmatch ('^' + [regex]::Escape($rel.LoginServer) + '/si-updater@sha256:[0-9a-f]{64}$')) { [string]$recI.image } else { '' }
            # A-L7 / B-L2: the registry is asked on EVERY run when it can be (the recorded pin is a row; the registry is the source) --
            # a recorded pin that differs from the registry's digest is reported (si-upd-0812) and the registry's digest is used
            $dg = ''; if ($ImageDigest) { try { $dg = [string](& $ImageDigest $rel.LoginServer 'si-updater' $rel.Tag) } catch { $dg = '' } }
            if ($dg -cnotmatch '^sha256:[0-9a-f]{64}$') { $dg = '' }
            if ($recPin -and (-not $dg -or $recPin -ceq ('{0}/si-updater@{1}' -f $rel.LoginServer, $dg))) { $pin = $recPin }
            else {
                if ($recPin -and $dg) { $driftList.Add(('the recorded receiver image {0} is not the registry''s digest of si-updater:{1} ({2})' -f $recPin, $rel.Tag, $dg)) }
                if ($dg) {
                    $cand = '{0}/si-updater@{1}' -f $rel.LoginServer, $dg
                    # 3.1.107: the pin the receiver moves FROM is kept with the new record ('previous') -- a run that moves the record but
                    # cannot write the receiver leaves the next run the image SecurityInsight itself had it on
                    $recNew = [ordered]@{ release = $rel.Key; tag = $rel.Tag; image = $cand }
                    $movedFrom = if ($recI -and "$($recI.release)" -cne $rel.Key -and $prevWakeImage) { $prevWakeImage } else { $prevPrev }
                    if ($movedFrom -and $movedFrom -cne $cand) { $recNew.previous = $movedFrom }
                    $wI = & $writeRow 'UpdaterWakeImage' (ConvertTo-Json -Compress -InputObject $recNew)
                    if ($wI -in 'written', 'unchanged') { $pin = $cand; & $say 'info' ('updater wake: the receiver runs the release''s updater image {0} (si-updater:{1}, pinned, recorded)' -f $cand, $rel.Tag) }
                    else { & $say 'warn' 'updater wake: the receiver''s pinned image could not be recorded -- the next update tries again' }
                }
            }
        }
        # M2: the pin decides only whether the receiver may be WRITTEN -- its compare (6) and the executions check (6b) run and
        # the drift record is written in every case (an unknown pin never makes the checks silent)
        $jobOff = ''; $jobUnread = $false   # -> the receiver is there and only could not be read, checked or written in this run
        $jPath = '{0}/{1}?api-version={2}' -f $jobs, $c.Job, $c.JobsApi
        $recImage = ''; try { $tR = & $readRow 'UpdaterWakeImage'; if ($tR) { $oR = $tR | ConvertFrom-Json -ErrorAction Stop; if ("$($oR.image)" -cmatch '^[a-z0-9][a-z0-9.-]{2,120}/si-updater@sha256:[0-9a-f]{64}$') { $recImage = [string]$oR.image } } } catch { $recImage = '' }
        if (-not $pin) { & $say 'note' ('updater wake: the release''s updater image digest is not known yet ({0}) -- the receiver is not written; the engine starts as before' -f $(if ($rel.Ok) { 'si-updater:' + $rel.Tag + ' not read from the registry' } else { $rel.Why })); $res.Job = 'waiting-image'; $jobOff = 'waiting-image' }

        # ---- 6. the job ----
        $wantOn = ($senderOk -and $recvOk)
        $cur = $null; $curRead = $true; try { $cur = & $Arm 'GET' $jPath $null } catch { $curRead = $false; $jobUnread = $true; $driftList.Add(('{0} could not be read ({1})' -f $c.Job, (("$($_.Exception.Message)") -split "`n")[0])); if (-not $jobOff) { $jobOff = ('{0} could not be read' -f $c.Job) } }
        # 3.1.94: THE IMAGE THE SHARED IMAGE UPDATE PUT ON IT (Microsoft's newest base under the SAME release) is the image it
        # must run: kept, and no change -- only when the install's registry names that digest as the shared update's build of this
        # release; every other part of the job is compared as always. The recorded pin stays the release's own image. A digest the
        # registry could not be asked about is reported like any other image, and the job is NOT written over this run.
        $relCode = if ($rel.Ok) { ([string]$rel.Key -split '\|')[0] } else { '' }
        $swapUnread = ''
        $curImg = [string](Get-SIUpdaterWakeProp @(Get-SIUpdaterWakeProp $cur @('properties', 'template', 'containers'))[0] @('image'))
        if ($SharedImage -and $rel.Ok -and $cur -and $curImg -cne $(if ($pin) { $pin } else { $recImage })) {
            $sw = $null; try { $sw = & $SharedImage $cur $rel.LoginServer 'si-updater' $relCode } catch { $sw = $null }
            if ($sw -and $sw.Ok) { $pin = [string]$sw.Image; if ($jobOff -eq 'waiting-image') { $jobOff = ''; $res.Job = 'none' }; & $say 'note' ('updater wake: {0} runs {1} on the newer Microsoft base the security image update put in -- kept{2}' -f $c.Job, $relCode, $(if ($sw.Why) { " ($($sw.Why))" } else { '' })) }
            elseif ($sw -and -not $sw.Known) { $swapUnread = [string]$sw.Why }
        }
        $partA = @($c.Queues | Where-Object { @($c.QueuesPartB) -cnotcontains $_ })
        $jobQueues = @($partA + $readyB)
        $planArgs = @{ UpdaterJob = $updX; UpdaterName = $UpdaterJob; StorageAccount = $acct; IdentityId = $uid.Id; On = $wantOn; Image = $(if ($pin) { $pin } else { $recImage }); CodeVersion = $relCode }
        $plan = Get-SIUpdaterWakeJobBody @planArgs -Queues $jobQueues
        # a part-B queue that became ready (or stopped being so) since the last check changes the receiver's queue rules: that is
        # SecurityInsight's own change, not drift -- what the receiver is compared with for drift has the queues recorded last time
        $prevReady = @(if ($prevF -and $prevF.PSObject.Properties['ready']) { @($prevF.ready) | Where-Object { @($c.QueuesPartB) -ccontains [string]$_ } })
        $planPrev = if ((@($prevReady | Sort-Object) -join ',') -cne (@($readyB | Sort-Object) -join ',')) { Get-SIUpdaterWakeJobBody @planArgs -Queues @($partA + $prevReady) } else { $null }
        if (-not $limitOk -and -not $cur -and -not $jobOff) { $jobOff = $limitWhy }
        if (-not $plan.Ok) { if (-not $jobOff) { $jobOff = ('the wake job cannot be made: {0}' -f $plan.Problem) } }
        elseif ($curRead) {
            # no pin: the receiver is compared with the last pinned image recorded (none recorded = its image is not compared)
            $diff = @(Compare-SIUpdaterWakeJob -Job $cur -Body $plan.Body -UpdaterJob $updX -Image $(if ($pin) { $pin } else { $recImage }))
            if (-not $pin -and -not $recImage) { $diff = @($diff | Where-Object { $_ -notlike 'its image *' }) }
            $diffSaid = $diff
            if ($cur -and $diff.Count -and $planPrev -and $planPrev.Ok -and @($diff) -ccontains 'its queue rules are not what SecurityInsight writes' -and
                @(Compare-SIUpdaterWakeJob -Job $cur -Body $planPrev.Body -UpdaterJob $updX -Image $(if ($pin) { $pin } else { $recImage })) -cnotcontains 'its queue rules are not what SecurityInsight writes') { $diffSaid = @($diff | Where-Object { $_ -cne 'its queue rules are not what SecurityInsight writes' }) }
            # F1 (live 3.1.98.1, an image-only update): SecurityInsight's OWN roll moved the updater, and the receiver still runs the
            # image it was pinned to before (the previous release's updater image) -- the ONLY difference. That is no drift: it is
            # written back to the new pin below and said as INFO; reported only when the write-back does not read back.
            # 3.1.107 (fix request 5ee2ed0c): ANY image SecurityInsight itself had here before ($ownImages: the install's registry,
            # si-updater, by digest -- from the updater's own rows), never only the last pin: a receiver on the previous release's
            # shared-update image, or one a run before could not write, is the same own step. Every other difference stays si-upd-0812
            $ownRoll = [bool](-not $swapUnread -and $cur -and $pin -and @($diffSaid).Count -eq 1 -and "$(@($diffSaid)[0])" -like 'its image *' -and $curImg -cne $pin -and @($ownImages) -ccontains $curImg)
            if ($cur -and $diffSaid.Count -and -not $ownRoll) { foreach ($d in $diffSaid) { $driftList.Add($d) } }
            if ($swapUnread) { $jobUnread = $true; if (-not $jobOff) { $jobOff = ('the image {0} runs could not be checked ({1})' -f $c.Job, $swapUnread) } }
            elseif ($pin -and ($limitOk -or $cur)) {
                $tagNow = [string](Get-SIUpdaterWakeProp $cur @('tags', $c.OnTag)); $tagWant = [string](Get-SIUpdaterWakeProp $plan.Body @('tags', $c.OnTag))
                # (the marks of its image missing or of another version = written with the job; no difference of the job itself)
                $marksOk = -not @('invardia-image', 'invardia-code-version' | Where-Object { [string](Get-SIUpdaterWakeProp $plan.Body @('tags', $_)) -cne [string](Get-SIUpdaterWakeProp $cur @('tags', $_)) }).Count
                if ($diff.Count -or $tagNow -cne $tagWant -or -not $marksOk) {
                    # #1639: the customer CA layer the live receiver carries goes with the write (Invardia's layer step owns it)
                    if ($cur -and (Get-Command -Name Copy-SICustomerTrustLayer -ErrorAction SilentlyContinue)) { $null = Copy-SICustomerTrustLayer -From $cur -To $plan.Body }
                    # the receiver's own notes of what it started (SI-WakeReport.ps1) go with the write
                    # -- as they are NOW: the registry was asked in between, and the receiver may have noted a start meanwhile
                    $curNow = $null; if ($cur) { try { $curNow = & $Arm 'GET' $jPath $null } catch { $curNow = $null } }
                    $tgc = Get-SIUpdaterWakeProp $(if ($curNow) { $curNow } else { $cur }) @('tags')
                    if ($tgc) { foreach ($tn in @($tgc.PSObject.Properties | Where-Object { $_.Name -cmatch '^si-wake-(started|failed)-[a-z-]{1,20}$' })) { $plan.Body.tags[$tn.Name] = [string]$tn.Value } }
                    $wrote = $true; try { $null = & $Arm 'PUT' $jPath $plan.Body } catch { $wrote = $false; $jobUnread = [bool]$cur; $jobOff = ('{0} was not written ({1})' -f $c.Job, $_.Exception.Message) }
                    if ($wrote) {
                        $after = @('not read')
                        for ($i = 1; $i -le [Math]::Max(1, $Tries); $i++) { $j2 = $null; try { $j2 = & $Arm 'GET' $jPath $null } catch { $j2 = $null }; $after = @(Compare-SIUpdaterWakeJob -Job $j2 -Body $plan.Body -UpdaterJob $updX -Image $pin); if ([string](Get-SIUpdaterWakeProp $j2 @('tags', $c.OnTag)) -cne $tagWant) { $after += 'its on-mark is not what SecurityInsight writes' }; if (-not $after.Count) { break }; if ($i -lt $Tries) { & $Sleep $WaitSeconds } }
                        if ($after.Count -and -not $j2 -and $cur) { $jobUnread = $true }
                        if ($after.Count) { $jobOff = ('{0} does not read back as written ({1})' -f $c.Job, ($after -join '; ')) }
                        else {
                            $res.Job = if (-not $cur) { 'made' } elseif ($diff.Count) { 'updated' } else { 'marked' }
                            if ($ownRoll) { & $say 'info' ('updater wake: {0} follows the updater image of the release just applied ({1}, was {2}) -- written and read back' -f $c.Job, $pin, $curImg) }
                            else { & $say 'info' ('updater wake: {0} {1} and read back -- the updater''s image and command, started by {2} as the updater identity' -f $c.Job, $res.Job, ($jobQueues -join ', ')) }
                        }
                    }
                    # the write-back of SecurityInsight's own roll that did not go through or read back IS reported, as any difference
                    if ($ownRoll -and $jobOff) { foreach ($d in $diffSaid) { $driftList.Add($d) } }
                } else { $res.Job = 'present' }
            }
        }
        foreach ($d in $driftList) { & $say 'warn' ('updater wake: {0} differed from what SecurityInsight writes: {1}{2} ({3})' -f $c.Job, $d, $(if (-not $pin) { ' -- not written back (no pinned image yet)' } elseif ($jobOff) { ' -- not written back' } else { ' -- written back' }), $c.DriftCode) }
        # B-M1: the updater job's own template -- reported (not written back here: a support step), never copied into the receiver
        foreach ($d in @($exp.Drift)) { $driftList.Add(('{0} template: {1}' -f $UpdaterJob, $d)); & $say 'warn' ('updater wake: {0}''s own template is not what SecurityInsight writes: {1} -- not copied into the receiver ({2})' -f $UpdaterJob, $d, $c.DriftCode) }
        # ---- 6b. THE EXECUTIONS (review 3.1.91 item 1, as the support query's check): every new execution of the receiver, the
        # updater and the image check against its job -- a start override (while the engine still holds its resource-group-wide
        # job right it could start the updater with its own command) is REPORTED with the receiver's drift (si-upd-0812)
        $exAllow = @{ updater = @{ SI_UPDATER_MODE = @('', 'update-now', 'pending-update', 'image-only', 'apply-settings', 'force-update', 'second-pass', 'post-roll')
                                   SI_UPDATER_FORCE_RAISEDAT = @('*'); SI_UPDATER_FORCE_VERSION = @('*'); SI_UPDATER_FORCE_REASON = @('*'); SI_AUDIT_CID = @('*'); SI_AUDIT_STARTED_BY = @('*') }
                      'image-check' = @{ SI_AUDIT_CID = @('*'); SI_AUDIT_STARTED_BY = @('*') }; wake = @{}
                      # caj-si-image-update starts on its timer only, always as the job says: any override is reported
                      'image-update' = @{} }
        $exRec = @{}; try { $tX = & $readRow 'UpdaterWakeExecutions'; if ($tX) { $o = $tX | ConvertFrom-Json -ErrorAction Stop; foreach ($p in $o.PSObject.Properties) { $exRec[$p.Name] = [string]$p.Value } } } catch { $exRec = @{} }
        $exNew = [ordered]@{}
        foreach ($pair in @(@('wake', $c.Job), @('updater', $UpdaterJob), @('image-check', 'caj-si-image-check'), @('image-update', 'caj-si-image-update'))) {
            $k = $pair[0]; $jn = $pair[1]
            try {
                $jx = if ($jn -eq $c.Job) { & $Arm 'GET' $jPath $null } elseif ($jn -eq $UpdaterJob) { $upd } else { & $Arm 'GET' ('{0}/{1}?api-version={2}' -f $jobs, $jn, $c.JobsApi) $null }
                if (-not $jx) { continue }
                # every page of the executions (nextLink followed, at most 20 pages); a list that does not end is not checked
                $ex = New-Object System.Collections.Generic.List[object]
                $next = '{0}/{1}/executions?api-version={2}' -f $jobs, $jn, $c.JobsApi; $pages = 0
                while ($next -and $pages -lt 20) { $pages++; $page = & $Arm 'GET' $next $null; foreach ($e in @(Get-SIUpdaterWakeProp $page @('value'))) { if ($e) { $ex.Add($e) } }; $next = ([string](Get-SIUpdaterWakeProp $page @('nextLink'))).Trim() }
                if ($next) { throw 'the list of executions did not end within 20 pages' }
                # A-L7 / B-L2: the recorded time is clamped to now; one in the FUTURE is garbage -- every listed execution is checked
                # again (never skipped on its word) and the time recorded now is at most now
                $nowX = (& $Now).ToUniversalTime()
                $since = $null; if ($exRec.ContainsKey($k) -and $exRec[$k]) { $since = ConvertTo-SIUpdaterWakeUtc -Value ([string]$exRec[$k]) -NowUtc $nowX; if ($since -and $since -eq $nowX) { $since = $null; & $say 'warn' ('updater wake: the recorded time of the last checked execution of {0} was in the future -- every listed execution is checked again ({1})' -f $jn, $c.DriftCode) } }
                # the FULL image an execution may run (L1): the receiver's pinned digest when known, else the job's image -- and the
                # one recorded at the last check (a roll between two checks); the first check of a job compares the repository only
                $imNow = if ($k -eq 'wake' -and $pin) { $pin } else { [string](Get-SIUpdaterWakeProp @(Get-SIUpdaterWakeProp $jx @('properties', 'template', 'containers'))[0] @('image')) }
                $imKey = $k + '@image'
                $imPrev = if ($exRec.ContainsKey($imKey)) { [string]$exRec[$imKey] } else { '' }
                $cmp = Compare-SIUpdaterWakeExecutions -Executions $ex.ToArray() -Job $jx -Allow $exAllow[$k] -SinceUtc $since -Images @(@($imNow, $imPrev) | Where-Object { "$_".Trim() }) -RepoOnly:(-not $imPrev) -OwnWrites @(ConvertFrom-SIUpdaterWakeOwnWrites $(if ($exRec.ContainsKey($k + '@was')) { [string]$exRec[$k + '@was'] } else { '' })) -ImageOk $(if ($SharedImage -and $rel.Ok) { {
                    param($xImg)
                    # an execution that started on an image of the shared image update the job no longer names (a newer one, or one taken back)
                    if ($xImg -cnotmatch '@(sha256:[0-9a-f]{64})$') { return $false }
                    $fake = [pscustomobject]@{ name = $jn; tags = $jx.tags; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ image = $xImg; env = @([pscustomobject]@{ name = 'IU_IMAGE_DIGEST'; value = $Matches[1] }) }) } } }
                    $xs = & $SharedImage $fake $rel.LoginServer 'si-updater' $relCode
                    [bool]($xs -and $xs.Ok)
                } } else { $null })
                foreach ($it in @($cmp.Items)) { $driftList.Add(('{0} execution {1}' -f $jn, $it)); & $say 'warn' ('updater wake: {0} ran with a start override: {1} ({2})' -f $jn, $it, $c.DriftCode) }
                if ($cmp.NewestUtc) { $exNew[$k] = $(if (([datetime]$cmp.NewestUtc).ToUniversalTime() -gt $nowX) { $nowX } else { ([datetime]$cmp.NewestUtc).ToUniversalTime() }).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } elseif ($exRec.ContainsKey($k)) { $kept = ConvertTo-SIUpdaterWakeUtc -Value ([string]$exRec[$k]) -NowUtc $nowX; if ($kept) { $exNew[$k] = $kept.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } }
                if ($imNow) { $exNew[$imKey] = $imNow }
            } catch {
                & $say 'warn' ('updater wake: the executions of {0} could not be checked ({1}) -- the next update looks again ({2})' -f $jn, (("$($_.Exception.Message)") -split "`n")[0], $c.DriftCode)
                $driftList.Add(('{0}: its executions could not be checked' -f $jn))
                foreach ($kk in @($k, ($k + '@image'))) { if ($exRec.ContainsKey($kk)) { $exNew[$kk] = $exRec[$kk] } }
            }
        }
        foreach ($wasKey in @($exRec.Keys | Where-Object { $_ -like '*@was' })) { $exNew[$wasKey] = $exRec[$wasKey] }   # #1731: the own writes stay (the 15-minute check adds them)
        if ($exNew.Count) { $null = & $writeRow 'UpdaterWakeExecutions' (ConvertTo-Json -Compress -InputObject $exNew) }
        $prevD = $null; try { $t2 = & $readRow $c.DriftRow; if ($t2) { $prevD = $t2 | ConvertFrom-Json -ErrorAction Stop } } catch { $prevD = $null }
        $dState = if ($driftList.Count) { 'changed' } else { 'same' }
        $prevDS = if ($prevD -and $prevD.PSObject.Properties['sinceUtc']) { ConvertTo-SIUpdaterWakeUtc -Value ([string]$prevD.sinceUtc) -NowUtc $nowD } else { $null }
        $dSince = if ($dState -eq 'changed' -and $prevD -and "$($prevD.state)" -eq 'changed' -and $prevDS) { $prevDS.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } elseif ($dState -eq 'changed') { $nowUtc } else { '' }
        # A-L2: the job's telemetry switch -- its value is accepted, a CHANGE is kept here (engine-denied) as a 'changed' line,
        # never drift: the opt-out is honoured, and the change stays visible even when nothing is sent
        $telNow = [string]$exp.Telemetry
        $telPrev = if ($prevD -and $prevD.PSObject.Properties['telemetry'] -and $prevD.telemetry) { $prevD.telemetry } else { $null }
        $telRec = [ordered]@{ value = $telNow; changedUtc = ''; from = '' }
        if ($telPrev) {
            if ([string]$telPrev.value -cne $telNow) { $telRec.changedUtc = $nowUtc; $telRec.from = [string]$telPrev.value; & $say 'note' ('updater wake: the job''s telemetry switch SI_TELEMETRY_ENABLED changed from ''{0}'' to ''{1}'' -- recorded (the customer''s choice is honoured)' -f [string]$telPrev.value, $telNow) }
            else { $telRec.changedUtc = [string]$telPrev.changedUtc; $telRec.from = [string]$telPrev.from }
        }
        foreach ($nt in @($exp.Notes)) { & $say 'note' ('updater wake: {0}' -f $nt) }
        $null = & $writeRow $c.DriftRow (ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ state = $dState; code = $c.DriftCode; checkedUtc = $nowUtc; sinceUtc = $dSince; items = @($driftList.ToArray()); notes = @($exp.Notes); telemetry = $telRec }))
        if ($jobOff -and ($jobUnread -or ($jobOff -eq 'waiting-image' -and $cur)) -and $senderOk -and $recvOk -and ($switch0 -or $switchUnread)) {
            # (the ready list of this run stands: the queues and the rights on them read back)
            $ready0 = @($res.Ready); return (& $keepSwitch $(if ($jobOff -eq 'waiting-image') { 'the image the receiver must run could not be told' } else { $jobOff }))
        }
        if ($jobOff -eq 'waiting-image') { & $setSwitch ''; $res.State = 'off'; return (& $done) }
        if ($jobOff) { return (& $off $jobOff) }

        # ---- 7. the switch ----
        if (-not $senderOk -or -not $recvOk) { & $setSwitch ''; $res.State = 'off'; return (& $done) }
        & $setSwitch $acct
        # (not written, and it said the same before: it is on)
        $res.State = if ($res.Row -in 'written', 'unchanged' -or $switch0 -ceq $acct) { 'on' } else { 'off' }
        if ($res.Row -eq 'written') { & $say 'info' ('updater wake: the engine now starts these jobs through their queues: {1} (cfg.UpdaterWakeState ''{0}'', read back)' -f $c.Row, (@($res.Ready) -join ', ')) }
        & $done
    } catch { & $notChecked ('not checked ({0})' -f $_.Exception.Message) $false $true }
}
